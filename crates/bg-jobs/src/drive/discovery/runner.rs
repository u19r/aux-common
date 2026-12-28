//! Bounded due/lease discovery and item-local route decoding.

use super::{
    budget::DiscoveryBudget,
    records,
    records::{DiscoveryRoute, RecordCandidateContext, collect_due_entries, collect_lease_entries},
    scan::QueueDiscoveryContext,
};
use crate::{
    budget::{DriveRequest, DriveStopReason, OperationBudget},
    drive::{candidate::Candidate, constants},
    engine::JobSystem,
    error::JobResult,
    keys,
    store::JobStore,
    time::{MonotonicDeadline, Timestamp},
};

pub(in crate::drive) struct Discovery {
    pub(in crate::drive) candidates: Vec<Candidate>,
    pub(in crate::drive) future_wake: Option<Timestamp>,
    pub(in crate::drive) immediate_candidates: u32,
    pub(in crate::drive) stop_reason: Option<DriveStopReason>,
    /// Jobs that this drive does not start. Their fair share is given back
    /// unless another worker holds them.
    pub(in crate::drive) left_alone: Vec<LeftAlone>,
    unserved: crate::observer::UnservedJobs,
}

pub(in crate::drive) struct LeftAlone {
    pub(in crate::drive) job_id: crate::ids::JobId,
    pub(in crate::drive) when: Timestamp,
    pub(in crate::drive) is_idle: bool,
}

impl LeftAlone {
    fn from_candidate(candidate: &Candidate, now: Timestamp) -> Self {
        Self {
            job_id: candidate.record.job_id,
            when: candidate.when,
            is_idle: !matches!(
                &candidate.record.state,
                crate::model::JobState::Leased(lease) if lease.expires_at > now
            ),
        }
    }
}

struct RouteEntries {
    due_entries: Vec<records::DueDiscoveryEntry>,
    lease_entries: Vec<records::LeaseDiscoveryEntry>,
    stop_reason: Option<DriveStopReason>,
}

impl RouteEntries {
    fn new() -> Self {
        Self {
            due_entries: Vec::new(),
            lease_entries: Vec::new(),
            stop_reason: None,
        }
    }
}

impl Discovery {
    fn new(request: &DriveRequest) -> Self {
        Self {
            candidates: Vec::with_capacity(
                (request.max_claims().get() as usize).min(constants::MAX_DISCOVERY_ITEMS),
            ),
            future_wake: None,
            immediate_candidates: 0,
            stop_reason: None,
            left_alone: Vec::new(),
            unserved: crate::observer::UnservedJobs::default(),
        }
    }

    /// Takes a job as a candidate only when this host can run it now. Any
    /// other job costs the drive nothing more: no claim, no fair capacity, no
    /// immediate wake, and no expiry by a host that does not own it.
    pub(super) fn admit<S: JobStore>(
        &mut self,
        system: &JobSystem<S>,
        request: &DriveRequest,
        candidate: Candidate,
        now: Timestamp,
    ) {
        if !can_run(system, request, &candidate.record) {
            if candidate.when <= now {
                let overdue = now.duration_since(candidate.when).unwrap_or_default();
                self.unserved.jobs = self.unserved.jobs.saturating_add(1);
                self.unserved.oldest = self.unserved.oldest.max(overdue);
            }
        } else if let Some(until) = system.host.deferred_until(candidate.record.job_id, now) {
            self.wake_at(until);
        } else {
            self.record(candidate, now);
            return;
        }
        self.left_alone
            .push(LeftAlone::from_candidate(&candidate, now));
    }

    fn record(&mut self, candidate: Candidate, now: Timestamp) {
        if candidate.when <= now {
            self.immediate_candidates = self.immediate_candidates.saturating_add(1);
        } else {
            self.wake_at(candidate.when);
        }
        self.candidates.push(candidate);
    }

    fn wake_at(&mut self, at: Timestamp) {
        self.future_wake = Some(self.future_wake.map_or(at, |current| current.min(at)));
    }
}

fn can_run<S: JobStore>(
    system: &JobSystem<S>,
    request: &DriveRequest,
    record: &crate::model::JobRecordV1,
) -> bool {
    let fits =
        record.payload.total_length as usize <= request.max_payload_bytes_in_flight().get();
    if !fits {
        system.observe(crate::observer::JobEvent::CapacityLimited {
            resource: crate::observer::CapacityResource::PayloadBytes,
        });
    }
    fits && system
        .registry()
        .contains(&record.kind, record.schema_version)
}

pub(in crate::drive) async fn discover<S: JobStore>(
    system: &JobSystem<S>,
    request: &DriveRequest,
    now: Timestamp,
    clock: &mut impl FnMut() -> MonotonicDeadline,
    operation_budget: &mut OperationBudget,
) -> JobResult<Discovery, S::Error> {
    let mut discovery = Discovery::new(request);
    let mut discovery_budget = DiscoveryBudget::new(system.clone_observer());
    let routes = discover_routes(
        system,
        request,
        clock,
        operation_budget,
        &mut discovery_budget,
    )
    .await?;
    discovery.stop_reason = routes.stop_reason;
    let record_entries = routes
        .due_entries
        .into_iter()
        .map(DiscoveryRoute::Due)
        .chain(routes.lease_entries.into_iter().map(DiscoveryRoute::Lease))
        .collect::<Vec<_>>();
    let record_keys: Vec<_> = record_entries
        .iter()
        .map(|route| keys::job_key(system.namespace(), &route.job_id()))
        .collect::<Result<_, _>>()?;
    RecordCandidateContext {
        system,
        request,
        now,
        discovery: &mut discovery,
        record_entries: &record_entries,
        record_keys: &record_keys,
        discovery_budget: &mut discovery_budget,
        operation_budget,
    }
    .load()
    .await?;
    system.observe_unserved(discovery.unserved);
    Ok(discovery)
}

async fn discover_routes<S: JobStore>(
    system: &JobSystem<S>,
    request: &DriveRequest,
    clock: &mut impl FnMut() -> MonotonicDeadline,
    operation_budget: &mut OperationBudget,
    discovery_budget: &mut DiscoveryBudget,
) -> JobResult<RouteEntries, S::Error> {
    let mut routes = RouteEntries::new();
    let queues = std::iter::once(None)
        .take(if request.queues().is_all() { 1 } else { 0 })
        .chain(request.queues().iter().map(Some));
    for queue in queues {
        let queue_discovery = QueueDiscoveryContext {
            system,
            request,
            clock,
            operation_budget,
            budget: discovery_budget,
        }
        .discover(queue)
        .await?;
        collect_due_entries(
            system,
            queue,
            queue_discovery.due_entries,
            &mut routes.due_entries,
        )?;
        collect_lease_entries(
            system,
            request,
            queue_discovery.lease_entries,
            &mut routes.lease_entries,
        )?;
        if queue_discovery.stop_now {
            routes.stop_reason = queue_discovery.stop_reason;
            break;
        }
        if routes.stop_reason.is_none() {
            routes.stop_reason = queue_discovery.stop_reason;
        }
    }
    Ok(routes)
}

pub(in crate::drive) fn queue_selected(request: &DriveRequest, queue: &str) -> bool {
    request.queues().is_all() || request.queues().iter().any(|item| item.as_str() == queue)
}
