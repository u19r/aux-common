use std::{
    sync::{
        Arc,
        atomic::{AtomicU8, AtomicUsize, Ordering},
    },
    time::Duration,
};

use bg_jobs::{
    DriveBudget, DriveBudgetInput, EffectMode, EnqueueOptions, ExecutionContext, FairnessClass,
    FairnessPolicy, HandlerFuture, JobCatalog, JobHandle, JobHandler, JobKind, JobOutcome, JobSpec,
    Namespace, OutcomeCode, OwnerId, QueueName, QueueSelection, RetryPreset, RetrySelection,
    Timestamp,
    store::{
        CommitOutcome, JobStore, RangePage, RangeRequest, StoreCapabilities, StoreKey,
        StoreTransaction,
    },
    test_support::FakeStore,
};
use bytes::Bytes;

use crate::{DriveLoopState, JobRuntime, loop_health::LoopHealth};

const WORKS: u8 = 0;
const FAILS: u8 = 1;
const PANICS: u8 = 2;
const HANGS: u8 = 3;

#[derive(Debug)]
struct StoreFault;

impl std::fmt::Display for StoreFault {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("store fault")
    }
}

impl std::error::Error for StoreFault {}

/// Every read has the fault that the test sets.
#[derive(Clone)]
struct FaultyStore {
    inner: FakeStore,
    fault: Arc<AtomicU8>,
}

impl JobStore for FaultyStore {
    type Error = StoreFault;

    fn capabilities(&self) -> StoreCapabilities {
        JobStore::capabilities(&self.inner)
    }

    async fn get(&self, key: StoreKey) -> Result<Option<Bytes>, StoreFault> {
        self.inner.get(key).await.map_err(|_| StoreFault)
    }

    async fn get_many(&self, keys: &[StoreKey]) -> Result<Vec<Option<Bytes>>, StoreFault> {
        self.inner.get_many(keys).await.map_err(|_| StoreFault)
    }

    async fn read_range(&self, request: RangeRequest) -> Result<RangePage, StoreFault> {
        match self.fault.load(Ordering::SeqCst) {
            FAILS => return Err(StoreFault),
            PANICS => panic!("store panic"),
            HANGS => std::future::pending().await,
            _ => {}
        }
        self.inner.read_range(request).await.map_err(|_| StoreFault)
    }

    async fn transact(&self, input: &StoreTransaction) -> Result<CommitOutcome, StoreFault> {
        self.inner.transact(input).await.map_err(|_| StoreFault)
    }
}

/// Counts its starts; the first of them hangs when the test asks for it.
struct Handler {
    started: Arc<AtomicUsize>,
    first_hangs: bool,
}

impl JobHandler for Handler {
    fn execute<'a>(&'a self, _: ExecutionContext<'a>, _: &'a [u8]) -> HandlerFuture<'a> {
        let hangs = self.started.fetch_add(1, Ordering::SeqCst) == 0 && self.first_hangs;
        Box::pin(async move {
            if hangs {
                std::future::pending::<()>().await;
            }
            Ok(JobOutcome::Complete(OutcomeCode::try_new("done")?))
        })
    }
}

struct Host {
    runtime: Arc<JobRuntime<FaultyStore>>,
    handle: JobHandle<()>,
    fault: Arc<AtomicU8>,
    started: Arc<AtomicUsize>,
}

impl Host {
    fn new(fault: u8, first_hangs: bool) -> Self {
        let fault = Arc::new(AtomicU8::new(fault));
        let started = Arc::new(AtomicUsize::new(0));
        let mut catalog = JobCatalog::new();
        let handle = catalog
            .register(
                JobSpec::unit(
                    JobKind::try_new("loop").unwrap(),
                    std::num::NonZeroU16::MIN,
                    QueueName::try_new("default").unwrap(),
                    Handler {
                        started: started.clone(),
                        first_hangs,
                    },
                )
                .policy(
                    EffectMode::Idempotent,
                    FairnessPolicy::low_volume(),
                    RetrySelection::Preset(RetryPreset::Network),
                    Duration::from_secs(300),
                ),
            )
            .unwrap();
        let store = FaultyStore {
            inner: FakeStore::local(),
            fault: fault.clone(),
        };
        let runtime = JobRuntime::local(
            store,
            catalog,
            budget(),
            Namespace::try_new("loop").unwrap(),
            OwnerId::from([1; OwnerId::BYTE_LENGTH]),
        )
        .unwrap();
        Self {
            runtime: Arc::new(runtime),
            handle,
            fault,
            started,
        }
    }

    async fn enqueue(&self) {
        let options = EnqueueOptions::new(FairnessClass::LowVolume).scheduled_at(Timestamp::ZERO);
        self.runtime
            .enqueue(&self.handle, (), options)
            .await
            .unwrap();
    }

    fn start(&self) -> tokio::task::JoinHandle<()> {
        let runtime = self.runtime.clone();
        tokio::spawn(async move { runtime.run_until_shutdown().await.unwrap() })
    }

    fn started(&self) -> usize {
        self.started.load(Ordering::SeqCst)
    }
}

fn budget() -> DriveBudget {
    DriveBudget::try_from(DriveBudgetInput {
        queues: QueueSelection::all(),
        max_claims: 4,
        max_concurrency: 4,
        max_store_operations: 2048,
        stop_claiming_after: Duration::from_secs(1),
        finish_after: Duration::from_secs(2),
    })
    .unwrap()
}

#[tokio::test(start_paused = true)]
async fn given_a_store_that_fails_panics_or_hangs_when_it_answers_again_then_the_loop_still_works()
{
    for fault in [FAILS, PANICS, HANGS] {
        let host = Host::new(WORKS, false);
        host.enqueue().await;
        host.fault.store(fault, Ordering::SeqCst);
        assert_eq!(host.runtime.drive_loop_state(), DriveLoopState::NotStarted);
        let running = host.start();
        for _ in 0..60 {
            tokio::time::sleep(Duration::from_secs(60)).await;
            assert_eq!(
                host.runtime.drive_loop_state(),
                DriveLoopState::Running,
                "a fault of the shared store is not a fault of this host: {fault}"
            );
        }
        assert_eq!(host.started(), 0);

        host.fault.store(WORKS, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(600)).await;
        assert_eq!(host.started(), 1, "fault {fault}");

        host.runtime.request_shutdown();
        running.await.unwrap();
        assert_eq!(host.runtime.drive_loop_state(), DriveLoopState::Stopped);
    }
}

#[tokio::test(start_paused = true)]
async fn given_a_hanging_handler_when_later_work_is_due_then_another_drive_runs_it() {
    let host = Host::new(WORKS, true);
    host.enqueue().await;
    let running = host.start();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(host.started(), 1);

    host.enqueue().await;
    tokio::time::sleep(Duration::from_secs(5)).await;

    assert_eq!(host.started(), 2, "one slow handler does not hold the host");
    host.runtime.request_shutdown();
    running.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn given_a_loop_whose_task_is_aborted_when_asked_then_it_is_stopped() {
    let host = Host::new(WORKS, false);
    let running = host.start();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(host.runtime.drive_loop_state(), DriveLoopState::Running);
    running.abort();
    assert!(running.await.unwrap_err().is_cancelled());
    assert_eq!(host.runtime.drive_loop_state(), DriveLoopState::Stopped);
}

#[tokio::test(start_paused = true)]
async fn given_no_drive_progress_within_the_limit_when_asked_then_the_loop_is_stuck_until_it_moves()
{
    let limit = Duration::from_secs(95);
    let health = LoopHealth::new(limit);
    let running = health.start();
    tokio::time::advance(limit).await;
    assert_eq!(health.state(), DriveLoopState::Running);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(health.state(), DriveLoopState::Stuck);
    health.record_progress();
    assert_eq!(health.state(), DriveLoopState::Running);
    drop(running);
    assert_eq!(health.state(), DriveLoopState::Stopped);
}
