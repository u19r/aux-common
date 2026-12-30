//! One job that cannot run, hangs or fails costs only its own place.

use std::{
    future::Future,
    num::{NonZeroU16, NonZeroUsize},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
    time::Duration,
};

use bytes::Bytes;

use crate::{
    budget::{DriveRequestInput, QueueSelection},
    model::{HandlerDefinition, HandlerFuture, JobExecution, JobRecordV1},
    observer::{HandlerCut, UnservedJobs},
    test_helper::{TestProfile, block_on, job, one},
    *,
};

const HANG: &[u8] = b"hang";
const PROGRESS: &[u8] = b"progress";
const HANDLER_TIMEOUT: Duration = Duration::from_secs(1);

/// Hangs, hangs after a new checkpoint, or completes, as the payload says.
struct PayloadHandler;

impl JobHandler for PayloadHandler {
    fn execute<'a>(&'a self, _: ExecutionContext<'a>, _: &'a [u8]) -> HandlerFuture<'a> {
        unreachable!("the drive uses the checkpointed form")
    }

    fn execute_checkpointed<'a>(
        &'a self,
        mut execution: JobExecution<'a>,
        payload: &'a [u8],
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            if payload == PROGRESS {
                let mut page = execution
                    .context()?
                    .checkpoint()
                    .map(<[u8]>::to_vec)
                    .unwrap_or_default();
                page.push(1);
                execution.save_checkpoint(Bytes::from(page)).await?;
            }
            if payload == PROGRESS || payload == HANG {
                std::future::pending::<()>().await;
            }
            Ok(JobOutcome::Complete(OutcomeCode::try_new("done")?))
        })
    }
}

#[derive(Default)]
struct Signals {
    unserved: Mutex<Vec<UnservedJobs>>,
    cuts: Mutex<Vec<bool>>,
}

impl JobObserver for Signals {
    fn observe(&self, _: JobEvent) {}

    fn observe_unserved(&self, _: &Namespace, jobs: UnservedJobs) {
        self.unserved.lock().unwrap().push(jobs);
    }

    fn observe_handler_cut(&self, cut: &HandlerCut<'_>) {
        self.cuts.lock().unwrap().push(cut.progressed);
    }
}

struct Host {
    system: JobSystem<FakeStore>,
    kind: JobKind,
    signals: Arc<Signals>,
    clock: TestProfile,
}

impl Host {
    fn new(store: FakeStore) -> Self {
        Self::with_kind(store, "email")
    }

    fn with_kind(store: FakeStore, kind: &str) -> Self {
        let kind = JobKind::try_new(kind).unwrap();
        let mut handlers = HandlerRegistry::new();
        handlers
            .register(HandlerDefinition {
                kind: kind.clone(),
                schema_version: NonZeroU16::MIN,
                queue: QueueName::try_new("default").unwrap(),
                effect_mode: EffectMode::AtLeastOnce,
                cost_units: NonZeroU16::MIN,
                fairness_policy: FairnessPolicy::from(NonZeroU16::MIN),
                default_retry: RetryPreset::Interactive
                    .with_limits(NonZeroU16::new(3).unwrap(), Duration::from_secs(5))
                    .unwrap(),
                default_timeout: HANDLER_TIMEOUT,
                handler: PayloadHandler,
            })
            .unwrap();
        let signals = Arc::new(Signals::default());
        let clock = TestProfile::new();
        let system = JobSystem::new(
            store,
            JobCatalog::from_registry(handlers),
            Namespace::try_new(b"jobs").unwrap(),
            OwnerId::from([1; 16]),
            Arc::new(clock.clone()),
        )
        .with_observer(signals.clone());
        Self {
            system,
            kind,
            signals,
            clock,
        }
    }

    fn enqueue(&self, id: u8, payload: &'static [u8]) {
        let scope = FairnessPath::new(FairnessKey::try_new([id]).unwrap(), None);
        let mut input = job(
            id,
            Bytes::from_static(payload),
            FairnessClass::from(scope),
            Timestamp::ZERO,
            None,
            None,
        );
        input.kind = self.kind.clone();
        block_on(self.system.enqueue_raw(input, Timestamp::ZERO)).unwrap();
    }

    fn record(&self, id: u8) -> Option<JobRecordV1> {
        let key = crate::keys::job_key(self.system.namespace(), &JobId::from([id; 16])).unwrap();
        block_on(self.system.store().get(key))
            .unwrap()
            .map(|encoded| crate::codec::decode_job_record(&encoded).unwrap())
    }

    fn drive(&self, concurrency: u16) -> Pin<Box<dyn Future<Output = DriveReport> + '_>> {
        let elapsed = self.clock.now().remaining_until(MonotonicDeadline::ZERO);
        let wall = Timestamp::ZERO.checked_add(elapsed).unwrap();
        let request = request(concurrency, self.clock.now());
        Box::pin(async move {
            self.system
                .drive(request, wall, || self.clock.now())
                .await
                .unwrap()
        })
    }

    /// Polls a drive whose handler hangs until its time limit cuts it.
    fn drive_until_cut(&self) -> DriveReport {
        let mut drive = self.drive(1);
        assert!(poll(&mut drive).is_pending(), "the handler hangs");
        self.clock
            .advance(HANDLER_TIMEOUT - Duration::from_millis(50));
        match poll(&mut drive) {
            Poll::Ready(report) => report,
            Poll::Pending => panic!("a hanging handler must be cut before its lease ends"),
        }
    }
}

fn poll(drive: &mut Pin<Box<dyn Future<Output = DriveReport> + '_>>) -> Poll<DriveReport> {
    drive.as_mut().poll(&mut Context::from_waker(Waker::noop()))
}

fn request(concurrency: u16, now: MonotonicDeadline) -> DriveRequest {
    DriveRequest::try_from(DriveRequestInput {
        queues: QueueSelection::all(),
        max_claims: one(8),
        max_concurrency: NonZeroU16::new(concurrency).unwrap(),
        max_payload_bytes_in_flight: NonZeroUsize::new(64).unwrap(),
        max_completion_details: 8,
        max_store_operations: one(4096),
        stop_claiming_at: MonotonicDeadline::from_nanos(now.as_nanos() + 500_000_000),
        finish_by: MonotonicDeadline::from_nanos(u64::MAX),
    })
    .unwrap()
}

#[test]
fn given_due_jobs_that_this_host_cannot_run_when_driving_then_they_block_nothing_and_are_reported()
{
    static TOO_LARGE: [u8; 65] = [0; 65];
    let store = FakeStore::local();
    let newer = Host::with_kind(store.clone(), "from-a-newer-release");
    for id in 1..=20 {
        newer.enqueue(id, b"foreign");
    }
    let host = Host::new(store);
    host.enqueue(30, &TOO_LARGE);
    host.enqueue(31, b"runnable");
    host.clock.advance(Duration::from_secs(60));

    let report = block_on(host.drive(1));

    assert_eq!(report.counts.succeeded, 1);
    assert!(host.record(31).is_none(), "the runnable job is complete");
    assert_ne!(report.next_wake, WakeHint::Now, "nothing is left to start");
    assert_eq!(
        host.signals.unserved.lock().unwrap().last(),
        Some(&UnservedJobs {
            jobs: 21,
            oldest: Duration::from_secs(60)
        })
    );
    let foreign = host.record(1).expect("a job of another host is kept");
    assert_eq!(foreign.state, JobState::Scheduled);
    assert_eq!(foreign.attempts, None);
}

#[test]
fn given_a_handler_that_saves_progress_when_it_is_cut_each_time_then_it_goes_on_and_never_dies() {
    let host = Host::new(FakeStore::local());
    host.enqueue(1, PROGRESS);
    for pass in 1..=10 {
        let report = host.drive_until_cut();
        assert_eq!(report.counts.continued, 1);
        let record = host.record(1).unwrap();
        assert_eq!(record.state, JobState::Scheduled);
        assert_eq!(record.checkpoint.unwrap().len(), pass);
        assert_eq!(record.attempts, None);
    }
    assert_eq!(*host.signals.cuts.lock().unwrap(), [true; 10]);
}

#[test]
fn given_an_ordinary_job_without_progress_when_it_is_cut_then_it_backs_off_and_dies_at_its_limit() {
    let host = Host::new(FakeStore::local());
    host.enqueue(1, HANG);
    let mut dead_lettered = 0;
    for _ in 0..3 {
        let report = host.drive_until_cut();
        dead_lettered += report.counts.dead_lettered;
        host.clock.advance(Duration::from_millis(500));
    }
    assert_eq!(dead_lettered, 1);
    assert_eq!(host.record(1).unwrap().state, JobState::DeadLettered);
    assert_eq!(*host.signals.cuts.lock().unwrap(), [false; 3]);
}

#[test]
fn given_a_hanging_handler_when_other_jobs_are_due_then_they_run_beside_it() {
    let host = Host::new(FakeStore::local());
    host.enqueue(1, HANG);
    host.enqueue(2, b"short");
    host.enqueue(3, b"short");
    let mut drive = host.drive(2);
    assert!(poll(&mut drive).is_pending());
    assert!(host.record(2).is_none(), "completed beside the hanging job");
    assert!(host.record(3).is_none(), "completed beside the hanging job");
}

#[test]
fn given_overlapping_drives_when_the_host_is_full_then_the_limits_hold_for_all_of_them_together() {
    let host = Host::new(FakeStore::local());
    for id in 1..=3 {
        host.enqueue(id, HANG);
    }
    let mut first = host.drive(2);
    assert!(poll(&mut first).is_pending());
    assert_eq!(host.system.host.load().candidates, 2);

    let second = block_on(host.drive(2));

    assert_eq!(second.counts.claimed, 0);
    assert_eq!(second.stop_reason, DriveStopReason::Capacity);
    let leased = (1..=3)
        .filter(|id| matches!(host.record(*id).unwrap().state, JobState::Leased(_)))
        .count();
    assert_eq!(leased, 2);
    drop(first);
    assert_eq!(host.system.host.load().candidates, 0);
}
