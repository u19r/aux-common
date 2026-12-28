//! A periodic controller of the catalog stays alive on every host.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::Bytes;

use super::resident_outage_tests::{drive, outage_seed, record, resident_system, retry};
use crate::{
    budget::DriveRequestInput,
    observer::{ControllerRestarts, SafeJobErrorEvent},
    test_helper::{block_on, one, system},
    *,
};

const MINUTE: Duration = Duration::from_secs(60);

/// Fails the controller until its attempts are exhausted; returns that time.
fn exhaust(engine: &JobSystem<FakeStore>, id: JobId, start: Timestamp) -> Timestamp {
    let mut now = start;
    for _ in 0..3 {
        let claim = block_on(engine.claim(id, now)).unwrap();
        block_on(engine.apply_outcome(claim, retry(), now)).unwrap();
        now = now.checked_add(Duration::from_millis(200)).unwrap();
    }
    assert_eq!(record(engine, id).state, JobState::DeadLettered);
    now
}

fn ensure<S: JobStore>(engine: &JobSystem<S>, now: Timestamp) -> EnqueueDisposition {
    block_on(engine.ensure_seeds(now)).unwrap()[0].disposition
}

#[test]
fn given_a_dead_controller_when_hosts_start_again_and_again_then_one_new_execution_is_made() {
    let store = FakeStore::new();
    let seed = outage_seed();
    let engine = resident_system(store.clone(), seed.clone(), 1);
    ensure(&engine, Timestamp::ZERO);
    let now = exhaust(&engine, seed.job_id, Timestamp::ZERO);
    let dead = record(&engine, seed.job_id);

    let second = resident_system(store.clone(), seed.clone(), 2);
    assert_eq!(ensure(&second, now), EnqueueDisposition::Enqueued);
    let restarted = record(&second, seed.job_id);
    assert_eq!(restarted.state, JobState::Scheduled);
    assert_eq!(restarted.generation, dead.generation + 1);
    assert_ne!(restarted.execution_id, dead.execution_id);

    for owner in 3..6 {
        let host = resident_system(store.clone(), seed.clone(), owner);
        assert_eq!(ensure(&host, now), EnqueueDisposition::AlreadyPresent);
        assert_eq!(record(&host, seed.job_id), restarted);
    }
}

#[test]
fn given_two_hosts_that_saw_the_same_dead_controller_when_both_restart_it_then_one_write_wins() {
    let store = FakeStore::new();
    let seed = outage_seed();
    let first = resident_system(store.clone(), seed.clone(), 1);
    ensure(&first, Timestamp::ZERO);
    let now = exhaust(&first, seed.job_id, Timestamp::ZERO);
    let second = resident_system(store, seed.clone(), 2);
    let stale = record(&second, seed.job_id);
    let LifecycleObservation::Current {
        operation_id: Some(operation),
        ..
    } =
        block_on(second.observe_lifecycle(seed.job_id)).unwrap()
    else {
        panic!("the dead controller is present")
    };
    let request = RedriveRequest::new(
        stale.revision,
        operation,
        RedriveExecution::NewExecutionId,
        now,
    );
    let restart = crate::admin::restart_dead_controller(&first, seed.job_id, now);
    assert_eq!(block_on(restart).unwrap(), Some(now));
    let restarted = record(&first, seed.job_id);
    assert!(block_on(second.redrive_job(seed.job_id, request)).is_err());
    assert_eq!(record(&second, seed.job_id), restarted);
}

#[test]
fn given_an_idle_controller_past_its_age_when_a_host_does_not_own_it_then_it_is_not_expired() {
    let store = FakeStore::new();
    let seed = outage_seed();
    let owner = resident_system(store.clone(), seed.clone(), 1);
    ensure(&owner, Timestamp::ZERO);
    let claim = block_on(owner.claim(seed.job_id, Timestamp::ZERO)).unwrap();
    let outcome = JobOutcome::Continue {
        not_before: Timestamp::from_millis(100),
        checkpoint: Bytes::from_static(b"page-1"),
    };
    block_on(owner.apply_outcome(claim, outcome, Timestamp::ZERO)).unwrap();
    let idle = record(&owner, seed.job_id);

    let foreign = system(store, FairnessPolicy::low_volume(), 2);
    let much_later = Timestamp::from_millis(60_000);
    assert_eq!(
        block_on(foreign.expire_job(seed.job_id, much_later)).unwrap(),
        ExpiryResult::Unchanged
    );
    assert_eq!(record(&foreign, seed.job_id), idle);
    assert_eq!(drive(&foreign, much_later).counts.dead_lettered, 0);
}

#[test]
fn given_a_controller_that_is_cut_without_progress_when_its_attempts_end_then_it_stays_alive() {
    let store = FakeStore::new();
    let seed = outage_seed();
    let engine = resident_system(store, seed.clone(), 1);
    ensure(&engine, Timestamp::ZERO);
    let mut now = Timestamp::ZERO;
    for _ in 0..10 {
        let claim = block_on(engine.claim(seed.job_id, now)).unwrap();
        let outcome = block_on(crate::failure::retry_cut_claim(&engine, claim, now)).unwrap();
        let OutcomeResult::Retried { not_before, .. } = outcome else {
            panic!("a controller has no other owner: {outcome:?}")
        };
        now = not_before.max(now.checked_add(Duration::from_millis(1)).unwrap());
    }
    assert_eq!(record(&engine, seed.job_id).state, JobState::Scheduled);
}

#[derive(Default)]
struct Seen {
    restarts: Mutex<Vec<u32>>,
    errors: Mutex<usize>,
}

impl JobObserver for Seen {
    fn observe(&self, _: JobEvent) {}

    fn observe_error(&self, _: SafeJobErrorEvent) {
        *self.errors.lock().unwrap() += 1;
    }

    fn observe_controller(&self, _: &Namespace, controller: &ControllerRestarts<'_>) {
        self.restarts.lock().unwrap().push(controller.restarts);
    }
}

/// A drive of a host that has run for `uptime` and starts no job.
fn drive_without_claims(engine: &JobSystem<FakeStore>, now: Timestamp, uptime: Duration) {
    let uptime = MonotonicDeadline::from_duration(uptime).unwrap();
    let request = DriveRequest::try_from(DriveRequestInput {
        queues: QueueSelection::all(),
        max_claims: one(1),
        max_concurrency: std::num::NonZeroU16::MIN,
        max_payload_bytes_in_flight: std::num::NonZeroUsize::new(1_024).unwrap(),
        max_completion_details: 1,
        max_store_operations: one(1_024),
        stop_claiming_at: uptime,
        finish_by: MonotonicDeadline::from_nanos(u64::MAX),
    })
    .unwrap();
    block_on(engine.drive(request, now, || uptime)).unwrap();
}

#[test]
fn given_a_running_host_when_its_controller_dies_then_the_next_check_starts_it_again() {
    let seen = Arc::new(Seen::default());
    let seed = outage_seed();
    let engine = resident_system(FakeStore::new(), seed.clone(), 1).with_observer(seen.clone());
    ensure(&engine, Timestamp::ZERO);
    drive_without_claims(&engine, Timestamp::ZERO, Duration::ZERO);
    let now = exhaust(&engine, seed.job_id, Timestamp::ZERO);
    let dead = record(&engine, seed.job_id);

    drive_without_claims(&engine, now, 9 * MINUTE);
    assert_eq!(record(&engine, seed.job_id), dead, "no check is due yet");

    drive_without_claims(&engine, now, 10 * MINUTE);
    let restarted = record(&engine, seed.job_id);
    assert_eq!(restarted.state, JobState::Scheduled);
    assert_eq!(restarted.scheduled_at, now);
    assert_ne!(restarted.execution_id, dead.execution_id);

    drive_without_claims(&engine, now, 20 * MINUTE);
    let claim = block_on(engine.claim(seed.job_id, now)).unwrap();
    let success = JobOutcome::Continue {
        not_before: now,
        checkpoint: Bytes::from_static(b"page-1"),
    };
    block_on(engine.apply_outcome(claim, success, now)).unwrap();
    drive_without_claims(&engine, now, 30 * MINUTE);
    assert_eq!(
        *seen.restarts.lock().unwrap(),
        [0, 1, 1, 0],
        "the death shows until an execution succeeds"
    );
}

#[test]
fn given_a_controller_that_dies_each_time_when_it_starts_again_then_the_pause_grows_to_an_hour() {
    let seed = outage_seed();
    let engine = resident_system(FakeStore::new(), seed.clone(), 1);
    ensure(&engine, Timestamp::ZERO);
    let mut start = Timestamp::ZERO;
    for minutes in [0, 10, 20, 40, 60, 60] {
        let now = exhaust(&engine, seed.job_id, start);
        assert_eq!(ensure(&engine, now), EnqueueDisposition::Enqueued);
        start = record(&engine, seed.job_id).scheduled_at;
        assert_eq!(start.duration_since(now).unwrap(), minutes * MINUTE);
    }
    assert_eq!(record(&engine, seed.job_id).restarts, 6);
    let claim = block_on(engine.claim(seed.job_id, start)).unwrap();
    let success = JobOutcome::Continue {
        not_before: start,
        checkpoint: Bytes::from_static(b"page-1"),
    };
    block_on(engine.apply_outcome(claim, success, start)).unwrap();
    assert_eq!(record(&engine, seed.job_id).restarts, 0);
}

#[test]
fn given_a_controller_that_a_newer_release_changed_when_an_old_host_checks_then_it_stays_dead() {
    let store = FakeStore::new();
    let seed = outage_seed();
    let newer = resident_system(store.clone(), seed.clone(), 1);
    ensure(&newer, Timestamp::ZERO);
    let now = exhaust(&newer, seed.job_id, Timestamp::ZERO);
    let mut old_seed = seed.clone();
    old_seed.payload = Bytes::from_static(b"old");
    let old = resident_system(store, old_seed, 2);
    drive_without_claims(&old, now, Duration::ZERO);
    assert_eq!(record(&newer, seed.job_id).state, JobState::DeadLettered);
}

#[test]
fn given_an_unreadable_controller_when_a_host_checks_then_the_drive_reports_it_and_goes_on() {
    let store = FakeStore::new();
    let seen = Arc::new(Seen::default());
    let seed = outage_seed();
    let engine = resident_system(store.clone(), seed.clone(), 1).with_observer(seen.clone());
    let key = crate::keys::job_key(engine.namespace(), &seed.job_id).unwrap();
    store
        .put_raw(key, Bytes::from_static(b"not a job"))
        .unwrap();
    drive_without_claims(&engine, Timestamp::ZERO, Duration::ZERO);
    assert_eq!(*seen.errors.lock().unwrap(), 1);
}
