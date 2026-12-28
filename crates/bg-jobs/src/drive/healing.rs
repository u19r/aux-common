//! A running host starts its dead controllers again, without a process start.

use super::constants::{
    CONTROLLER_CHECK_INTERVAL, CONTROLLERS_PER_READ, RESTART_STORE_OPERATIONS,
};
use crate::{
    budget::OperationBudget,
    codec::decode_job_record,
    engine::JobSystem,
    error::JobResult,
    keys,
    model::{JobDefinition, JobRecordV1, JobState, NewJob},
    observer::{ControllerRestarts, SafeJobErrorEvent},
    store::JobStore,
    time::{MonotonicDeadline, Timestamp},
};

/// Looks at the configured controllers of this host at a long interval. A dead
/// one gets a new execution, by the same conditional write as at a process
/// start. A fault is reported and never stops the drive.
pub(super) async fn heal_controllers<S: JobStore>(
    system: &JobSystem<S>,
    now: Timestamp,
    monotonic_now: MonotonicDeadline,
    budget: &mut OperationBudget,
) {
    let seeds = system.seeds();
    if seeds.is_empty()
        || system.is_shutdown()
        || !system
            .host
            .start_controller_check(monotonic_now, CONTROLLER_CHECK_INTERVAL)
    {
        return;
    }
    for seeds in seeds.chunks(CONTROLLERS_PER_READ) {
        if !budget.reserve(1) {
            return;
        }
        if let Err(error) = heal_page(system, seeds, now, budget).await {
            system.observe_error(SafeJobErrorEvent {
                kind: error.safe_kind(),
                queue: None,
                effect_mode: None,
            });
        }
    }
}

/// Handles every controller of the page and returns the first error.
async fn heal_page<S: JobStore>(
    system: &JobSystem<S>,
    seeds: &[NewJob],
    now: Timestamp,
    budget: &mut OperationBudget,
) -> JobResult<(), S::Error> {
    let keys = seeds
        .iter()
        .map(|seed| keys::job_key(system.namespace(), &seed.job_id))
        .collect::<Result<Vec<_>, _>>()?;
    let records = system.read_many(&keys).await?;
    let mut first_error = Ok(());
    for (seed, encoded) in seeds.iter().zip(records) {
        let Some(encoded) = encoded else {
            // A controller that completed left no job and no death behind.
            system.observe_controller(&ControllerRestarts {
                kind: &seed.kind,
                restarts: 0,
            });
            continue;
        };
        let healed = match decode_job_record(&encoded) {
            Ok(record) => heal_controller(system, seed, &record, now, budget).await,
            Err(error) => Err(error.into()),
        };
        first_error = first_error.and(healed);
    }
    first_error
}

async fn heal_controller<S: JobStore>(
    system: &JobSystem<S>,
    seed: &NewJob,
    record: &JobRecordV1,
    now: Timestamp,
    budget: &mut OperationBudget,
) -> JobResult<(), S::Error> {
    let is_dead = record.state == JobState::DeadLettered;
    system.observe_controller(&ControllerRestarts {
        kind: &record.kind,
        restarts: record.restarts.saturating_add(u32::from(is_dead)),
    });
    // A newer release that changed the controller also owns its restart.
    let is_own = is_dead
        && crate::codec::job_definition_digest(&JobDefinition::from(record))?
            == system.enqueue_definition_digest(seed)?;
    if is_own && budget.reserve(RESTART_STORE_OPERATIONS) {
        crate::admin::restart_dead_controller(system, seed.job_id, now).await?;
    }
    Ok(())
}
