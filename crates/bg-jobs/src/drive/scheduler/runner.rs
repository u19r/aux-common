//! Bounded candidate scheduling, shutdown, and completion ordering.

use std::{
    collections::{BTreeMap, BTreeSet},
    future::{Future, poll_fn},
    pin::Pin,
};

use super::{
    clock::DriveClock,
    completion,
    completion::{CompletionBookkeeping, finish_report},
    owner::prepare_owner,
    reservation,
    reservation::{CandidateStartStatus, CandidateStarter},
    shutdown::ShutdownController,
};
use crate::{
    budget::{DriveReport, DriveRequest, DriveStopReason, OperationBudget},
    drive::{
        candidate::{Candidate, CandidateResult, process_candidate},
        claim_deadline_reached,
        constants::FAILED_JOB_PAUSE,
        discovery::{Discovery, discover},
        healing::heal_controllers,
        host::HostShare,
    },
    engine::JobSystem,
    error::{JobResult, JobSystemError},
    fairness::FairPermit,
    ids::JobId,
    store::JobStore,
    time::{MonotonicDeadline, Timestamp, WakeHint},
};

pub(in crate::drive::scheduler) struct InFlightCandidate<'a, S: JobStore> {
    pub(in crate::drive::scheduler) order: usize,
    pub(in crate::drive::scheduler) permit: FairPermit,
    /// Counts the candidate against the host until it settles.
    pub(in crate::drive::scheduler) _share: HostShare<'a>,
    pub(in crate::drive::scheduler) future:
        Pin<Box<dyn Future<Output = JobResult<CandidateResult, S::Error>> + Send + 'a>>,
}

pub(in crate::drive::scheduler) struct CompletedCandidate<E> {
    pub(in crate::drive::scheduler) order: usize,
    pub(in crate::drive::scheduler) result: JobResult<CandidateResult, E>,
}

pub(in crate::drive) async fn run<S, C>(
    system: &JobSystem<S>,
    request: DriveRequest,
    now: Timestamp,
    clock: C,
) -> JobResult<DriveReport, S::Error>
where
    S: JobStore,
    C: Fn() -> MonotonicDeadline + Send + Sync,
{
    let clock = DriveClock::new(clock, now);
    let mut monotonic_now = || clock.now();
    let host = system.host.load();
    if host.candidates >= u32::from(request.max_concurrency().get()) {
        return finish_full_host(system, &request).await;
    }
    // Candidates of an earlier drive still hold their part of the budget.
    let mut operation_budget = OperationBudget::new(
        request
            .max_store_operations()
            .get()
            .saturating_sub(host.store_operations),
        system.clone_observer(),
    );
    heal_controllers(system, now, clock.now(), &mut operation_budget).await;
    let recovery_wake = recover_commits(system, &request, &clock, &mut operation_budget).await?;
    let maintenance_wake = system
        .retire_expired_deduplication(now, &mut operation_budget, || {
            system.is_shutdown() || request.finish_by().is_at_or_before(clock.now())
        })
        .await?;
    let discovery = discover(
        system,
        &request,
        now,
        &mut monotonic_now,
        &mut operation_budget,
    )
    .await?;
    drive_scheduler(
        system,
        DiscoveredDrive {
            request,
            discovery,
            operation_budget,
            maintenance_wake: maintenance_wake.earliest(recovery_wake),
        },
        clock,
    )
    .await
}

/// Settles accepted writes of lost producers with at most half of the drive's
/// store budget, so that a broken or crowded journal leaves room for jobs.
async fn recover_commits<S, C>(
    system: &JobSystem<S>,
    request: &DriveRequest,
    clock: &DriveClock<C>,
    operation_budget: &mut OperationBudget,
) -> JobResult<WakeHint, S::Error>
where
    S: JobStore,
    C: Fn() -> MonotonicDeadline + Send + Sync,
{
    let mut share = operation_budget.split_recovery_share();
    let granted = share.remaining;
    let recovery = system
        .recover_pending_commits(&mut share, clock.now(), || {
            system.is_shutdown() || claim_deadline_reached(request, clock.now())
        })
        .await?;
    operation_budget.remaining -= granted - share.remaining;
    if recovery.pending {
        return Ok(WakeHint::Now);
    }
    let Some(delay) = recovery.takeover_after else {
        return Ok(WakeHint::None);
    };
    Ok(WakeHint::At(clock.wall_now()?.checked_add(delay)?))
}

/// The drives that run already use every place of this host. The caller asks
/// again after its safety delay; no store call is made.
async fn finish_full_host<S: JobStore>(
    system: &JobSystem<S>,
    request: &DriveRequest,
) -> JobResult<DriveReport, S::Error> {
    system.observe(crate::observer::JobEvent::CapacityLimited {
        resource: crate::observer::CapacityResource::Concurrency,
    });
    let mut report = completion::empty_report(request.max_completion_details());
    report.stop_reason = DriveStopReason::Capacity;
    finish_report(system, request, report, WakeHint::None).await
}

struct DiscoveredDrive {
    request: DriveRequest,
    discovery: Discovery,
    operation_budget: OperationBudget,
    maintenance_wake: WakeHint,
}

async fn drive_scheduler<S, C>(
    system: &JobSystem<S>,
    drive: DiscoveredDrive,
    clock: DriveClock<C>,
) -> JobResult<DriveReport, S::Error>
where
    S: JobStore,
    C: Fn() -> MonotonicDeadline + Send + Sync,
{
    let DiscoveredDrive {
        request,
        discovery,
        mut operation_budget,
        maintenance_wake,
    } = drive;
    let setup = SchedulerSetup::new(&request, &discovery, maintenance_wake);
    let Some((owner, candidates)) =
        prepare_owner(system, &request, discovery, &mut operation_budget).await?
    else {
        return setup.finish(system, &request, clock.wall_now()?).await;
    };
    let mut scheduler = SchedulerLoop::new(
        system,
        SchedulerInit {
            request,
            owner,
            candidates,
            operation_budget,
            setup,
        },
        clock,
    );
    scheduler.run().await?;
    scheduler.finish().await
}

struct SchedulerSetup {
    report: DriveReport,
    stop_reason: Option<DriveStopReason>,
    future_wake: Option<Timestamp>,
    immediate_candidates: u32,
    maintenance_wake: WakeHint,
}

impl SchedulerSetup {
    fn new(request: &DriveRequest, discovery: &Discovery, maintenance_wake: WakeHint) -> Self {
        let mut report = completion::empty_report(request.max_completion_details());
        if let Some(stop_reason) = discovery.stop_reason {
            report.stop_reason = stop_reason;
        }
        Self {
            report,
            stop_reason: discovery.stop_reason,
            future_wake: discovery.future_wake,
            immediate_candidates: discovery.immediate_candidates,
            maintenance_wake,
        }
    }

    async fn finish<S: JobStore>(
        self,
        system: &JobSystem<S>,
        request: &DriveRequest,
        now: Timestamp,
    ) -> JobResult<DriveReport, S::Error> {
        let next_wake = if self.immediate_candidates > 0 {
            WakeHint::Now
        } else {
            self.future_wake
                .map_or(WakeHint::None, |at| WakeHint::from_timestamp(at, now))
        };
        finish_report(
            system,
            request,
            self.report,
            next_wake.earliest(self.maintenance_wake),
        )
        .await
    }
}

struct SchedulerLoop<'system, S, C>
where
    S: JobStore,
    C: Fn() -> MonotonicDeadline + Send + Sync,
{
    system: &'system JobSystem<S>,
    request: DriveRequest,
    owner: crate::fairness::FairDispatchOwner,
    candidates: BTreeMap<JobId, Candidate>,
    eligible_ids: BTreeSet<JobId>,
    operation_budget: OperationBudget,
    clock: DriveClock<C>,
    report: DriveReport,
    completion: CompletionBookkeeping<S::Error>,
    active: Vec<InFlightCandidate<'system, S>>,
    shutdown: ShutdownController,
    maintenance_wake: WakeHint,
}

struct SchedulerInit {
    request: DriveRequest,
    owner: crate::fairness::FairDispatchOwner,
    candidates: BTreeMap<JobId, Candidate>,
    operation_budget: OperationBudget,
    setup: SchedulerSetup,
}

impl<'system, S, C> SchedulerLoop<'system, S, C>
where
    S: JobStore,
    C: Fn() -> MonotonicDeadline + Send + Sync + 'system,
{
    fn new(system: &'system JobSystem<S>, init: SchedulerInit, clock: DriveClock<C>) -> Self {
        let SchedulerInit {
            request,
            owner,
            candidates,
            operation_budget,
            setup,
        } = init;
        let eligible_ids = candidates.keys().copied().collect();
        let active_capacity = request.max_concurrency().get() as usize;
        let stop_starting = setup.stop_reason == Some(DriveStopReason::Deadline);
        let SchedulerSetup {
            report,
            stop_reason: _,
            future_wake: _,
            immediate_candidates: _,
            maintenance_wake,
        } = setup;
        Self {
            system,
            request,
            owner,
            candidates,
            eligible_ids,
            operation_budget,
            clock,
            report,
            completion: CompletionBookkeeping::new(stop_starting),
            active: Vec::with_capacity(active_capacity),
            shutdown: ShutdownController::new(),
            maintenance_wake,
        }
    }

    async fn run(&mut self) -> JobResult<(), S::Error> {
        let mut error = None;
        loop {
            let selection_idle = self.advance_candidates().await.unwrap_or_else(|cause| {
                error.get_or_insert(cause);
                self.completion.stop_starting = true;
                true
            });
            if self.active.is_empty() {
                if selection_idle
                    || self.completion.stop_starting
                    || self.report.counts.claimed >= self.request.max_claims().get()
                {
                    break;
                }
                continue;
            }
            let Some((completed, permit)) = self.poll_active().await? else {
                self.finish_shutdown();
                break;
            };
            if self.shutdown.requested() {
                self.report.stop_reason = DriveStopReason::Shutdown;
                self.completion.stop_starting = true;
            }
            if let Err(error) = &completed.result {
                self.set_aside(permit.job_id(), error)?;
            }
            self.completion.settle(&mut self.owner, completed, permit)?;
        }
        error.map_or(Ok(()), Err)
    }

    /// One job that fails in the engine or the store costs only its own place:
    /// the error is reported and this host leaves the job alone for a while.
    fn set_aside(
        &self,
        job_id: JobId,
        error: &JobSystemError<S::Error>,
    ) -> JobResult<(), S::Error> {
        self.system
            .observe_error(crate::observer::SafeJobErrorEvent {
                kind: error.safe_kind(),
                queue: None,
                effect_mode: None,
            });
        let now = self.clock.wall_now()?;
        self.system
            .host
            .defer(job_id, now, now.checked_add(FAILED_JOB_PAUSE)?);
        Ok(())
    }

    async fn advance_candidates(&mut self) -> JobResult<bool, S::Error> {
        let selection_idle = self.start_available().await?;
        self.completion.apply(
            &mut self.report,
            self.clock.wall_now()?,
            self.request.max_completion_details(),
        )?;
        Ok(selection_idle)
    }

    async fn finish(self) -> JobResult<DriveReport, S::Error> {
        let now = self.clock.wall_now()?;
        let pending_at = self
            .candidates
            .values()
            .map(|candidate| candidate.when)
            .chain(self.completion.future_wake)
            .min();
        let next_wake = if self.shutdown.requested() {
            WakeHint::None
        } else {
            pending_at
                .map_or(WakeHint::None, |at| WakeHint::from_timestamp(at, now))
                .earliest(self.maintenance_wake)
        };
        finish_report(self.system, &self.request, self.report, next_wake).await
    }

    async fn start_available(&mut self) -> JobResult<bool, S::Error> {
        let mut selection_idle = false;
        while !self.completion.stop_starting
            && self.active.len() < self.request.max_concurrency().get() as usize
        {
            if self.should_stop_starting() {
                break;
            }
            let host = self.system.host.load();
            if host.candidates >= u32::from(self.request.max_concurrency().get()) {
                // Without a candidate of its own this drive has nothing to
                // wait for: another drive holds every place.
                selection_idle = self.active.is_empty();
                break;
            }
            let start = {
                let mut starter = CandidateStarter {
                    system: self.system,
                    request: &self.request,
                    now: self.clock.wall_now()?,
                    owner: &mut self.owner,
                    candidates: &mut self.candidates,
                    eligible_ids: &self.eligible_ids,
                    operation_budget: &mut self.operation_budget,
                    active_payload_bytes: host.payload_bytes,
                };
                starter.reserve_next().await?
            };
            match start {
                Ok(reservation) => self.start_candidate(reservation),
                Err(status) => {
                    self.record_start_status(status);
                    selection_idle = true;
                    break;
                }
            }
        }
        Ok(selection_idle)
    }

    fn record_start_status(&mut self, status: CandidateStartStatus) {
        match status {
            CandidateStartStatus::Idle => {}
            CandidateStartStatus::LeaseConflict => {
                self.report.counts.lease_conflicts += 1;
                self.completion.stop_starting = true;
            }
            CandidateStartStatus::Stop(reason) => {
                self.report.stop_reason = reason;
                self.completion.stop_starting = true;
            }
        }
    }

    fn should_stop_starting(&mut self) -> bool {
        if self.system.is_shutdown() {
            self.report.stop_reason = DriveStopReason::Shutdown;
            self.completion.stop_starting = true;
            self.shutdown.request(self.system);
            return true;
        }
        if claim_deadline_reached(&self.request, self.clock.now()) {
            self.report.stop_reason = DriveStopReason::Deadline;
            self.completion.stop_starting = true;
            return true;
        }
        self.report
            .counts
            .claimed
            .saturating_add(self.completion.reserved_claims)
            >= self.request.max_claims().get()
    }

    fn start_candidate(&mut self, reservation: reservation::ReservedCandidate) {
        let job_id = reservation.candidate.record.job_id;
        self.candidates.remove(&job_id);
        self.eligible_ids.remove(&job_id);
        let order = self.completion.reserve_claim();
        let request = self.request.clone();
        let system = self.system;
        let clock = self.clock.clone();
        let future = Box::pin(async move {
            process_candidate(system, &request, reservation.candidate, clock).await
        });
        self.active.push(InFlightCandidate {
            order,
            permit: reservation.permit,
            _share: self
                .system
                .host
                .hold(reservation.payload_bytes, reservation.store_operations),
            future,
        });
    }

    async fn poll_active(
        &mut self,
    ) -> JobResult<Option<(CompletedCandidate<S::Error>, FairPermit)>, S::Error> {
        let polled =
            poll_fn(|context| self.shutdown.poll(self.system, &mut self.active, context)).await;
        match polled {
            Ok(result) => Ok(result),
            Err(error) => {
                let drained = self.shutdown.drain(&mut self.owner, &mut self.active);
                self.completion.reserved_claims =
                    self.completion.reserved_claims.saturating_sub(drained);
                Err(error)
            }
        }
    }

    fn finish_shutdown(&mut self) {
        self.report.stop_reason = DriveStopReason::Shutdown;
        let drained = self.shutdown.drain(&mut self.owner, &mut self.active);
        self.completion.reserved_claims = self.completion.reserved_claims.saturating_sub(drained);
        self.completion.future_wake = None;
    }
}
