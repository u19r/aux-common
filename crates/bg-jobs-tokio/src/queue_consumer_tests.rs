use std::{
    num::{NonZeroU32, NonZeroUsize},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::sync::{Notify, Semaphore, watch};

use crate::{QueueCall, QueueConsumer, QueueOutcome, QueueWorker};

struct Worker {
    received: AtomicUsize,
    started: AtomicUsize,
    settled: AtomicUsize,
    renewed: AtomicUsize,
    limit: usize,
    gate: Semaphore,
    changed: Notify,
    renewal_succeeds: bool,
    receive_failure: bool,
}

impl Worker {
    fn new(limit: usize) -> Self {
        Self {
            received: AtomicUsize::new(0),
            started: AtomicUsize::new(0),
            settled: AtomicUsize::new(0),
            renewed: AtomicUsize::new(0),
            limit,
            gate: Semaphore::new(0),
            changed: Notify::new(),
            renewal_succeeds: true,
            receive_failure: false,
        }
    }

    async fn wait_for(&self, counter: &AtomicUsize, count: usize) {
        loop {
            let changed = self.changed.notified();
            if counter.load(Ordering::SeqCst) >= count {
                return;
            }
            changed.await;
        }
    }
}

impl QueueWorker for Worker {
    type Message = usize;

    async fn receive(&self) -> Result<Option<usize>, Duration> {
        let number = self.received.fetch_add(1, Ordering::SeqCst);
        self.changed.notify_waiters();
        if self.receive_failure {
            return Err(Duration::from_secs(30));
        }
        if number >= self.limit {
            std::future::pending::<()>().await;
        }
        Ok(Some(number))
    }

    async fn execute(&self, _: &usize) -> Option<QueueOutcome> {
        self.started.fetch_add(1, Ordering::SeqCst);
        self.changed.notify_waiters();
        self.gate.acquire().await.unwrap().forget();
        Some(QueueOutcome::RetryAfter(Duration::from_secs(7)))
    }

    async fn renew(&self, _: &usize) -> bool {
        self.renewed.fetch_add(1, Ordering::SeqCst);
        self.changed.notify_waiters();
        self.renewal_succeeds
    }

    async fn settle(&self, _: &usize, outcome: QueueOutcome) {
        assert_eq!(outcome, QueueOutcome::RetryAfter(Duration::from_secs(7)));
        self.settled.fetch_add(1, Ordering::SeqCst);
        self.changed.notify_waiters();
    }

    fn time_limit(&self, _: &usize) -> Duration {
        Duration::from_secs(600)
    }

    fn settlement_after_cut(&self, _: &usize) -> QueueOutcome {
        unreachable!("the handler ends within its limit")
    }

    fn observe_cut_call(&self, _: QueueCall) {}
}

#[tokio::test]
async fn given_more_deliveries_than_workers_when_shutdown_begins_then_only_in_flight_handlers_finish()
 {
    let worker = Arc::new(Worker::new(100));
    let (shutdown, receiver) = watch::channel(false);
    let consumer = QueueConsumer::new(
        worker.clone(),
        NonZeroUsize::new(2).unwrap(),
        NonZeroU32::MIN,
    );
    let running = tokio::spawn(consumer.run_until_shutdown(receiver));
    worker.wait_for(&worker.started, 2).await;
    assert_eq!(worker.received.load(Ordering::SeqCst), 2);
    shutdown.send(true).unwrap();
    worker.gate.add_permits(2);
    running.await.unwrap().unwrap();
    assert_eq!(worker.started.load(Ordering::SeqCst), 2);
    assert_eq!(worker.settled.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn given_a_lost_visibility_lease_when_renewal_fails_then_execution_is_dropped_without_settlement()
 {
    let worker = Arc::new(Worker {
        renewal_succeeds: false,
        ..Worker::new(1)
    });
    let (shutdown, receiver) = watch::channel(false);
    let consumer = QueueConsumer::new(worker.clone(), NonZeroUsize::MIN, NonZeroU32::MIN);
    let running = tokio::spawn(consumer.run_until_shutdown(receiver));
    worker.wait_for(&worker.started, 1).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    worker.wait_for(&worker.renewed, 1).await;
    shutdown.send(true).unwrap();
    running.await.unwrap().unwrap();
    assert_eq!(worker.settled.load(Ordering::SeqCst), 0);
    assert_eq!(worker.gate.available_permits(), 0);
}

#[tokio::test(start_paused = true)]
async fn given_a_shutdown_during_execution_when_the_lease_needs_renewal_then_the_handler_drains_with_renewal()
 {
    let worker = Arc::new(Worker::new(1));
    let (shutdown, receiver) = watch::channel(false);
    let consumer = QueueConsumer::new(worker.clone(), NonZeroUsize::MIN, NonZeroU32::MIN);
    let running = tokio::spawn(consumer.run_until_shutdown(receiver));
    worker.wait_for(&worker.started, 1).await;
    shutdown.send(true).unwrap();
    tokio::time::advance(Duration::from_secs(1)).await;
    worker.wait_for(&worker.renewed, 1).await;
    worker.gate.add_permits(1);
    running.await.unwrap().unwrap();
    assert_eq!(worker.settled.load(Ordering::SeqCst), 1);
    assert_eq!(worker.received.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn given_a_receive_failure_when_shutdown_occurs_during_backoff_then_no_second_receive_runs() {
    let worker = Arc::new(Worker {
        receive_failure: true,
        ..Worker::new(0)
    });
    let (shutdown, receiver) = watch::channel(false);
    let consumer = QueueConsumer::new(worker.clone(), NonZeroUsize::MIN, NonZeroU32::MIN);
    let running = tokio::spawn(consumer.run_until_shutdown(receiver));
    worker.wait_for(&worker.received, 1).await;
    tokio::time::advance(Duration::from_secs(5)).await;
    assert_eq!(worker.received.load(Ordering::SeqCst), 1);
    shutdown.send(true).unwrap();
    running.await.unwrap().unwrap();
    assert_eq!(worker.received.load(Ordering::SeqCst), 1);
    assert_eq!(worker.started.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn given_an_aborted_consumer_when_execution_is_pending_then_no_detached_worker_remains() {
    let worker = Arc::new(Worker::new(1));
    let (_shutdown, receiver) = watch::channel(false);
    let consumer = QueueConsumer::new(worker.clone(), NonZeroUsize::MIN, NonZeroU32::MIN);
    let running = tokio::spawn(consumer.run_until_shutdown(receiver));
    worker.wait_for(&worker.started, 1).await;
    running.abort();
    assert!(running.await.unwrap_err().is_cancelled());
    tokio::time::timeout(Duration::from_secs(1), async {
        while Arc::strong_count(&worker) > 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("owned queue workers are aborted");
    assert_eq!(worker.settled.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn given_a_closed_shutdown_channel_when_the_consumer_starts_then_no_receive_or_execution_runs()
 {
    let worker = Arc::new(Worker::new(1));
    let (shutdown, receiver) = watch::channel(false);
    drop(shutdown);
    QueueConsumer::new(worker.clone(), NonZeroUsize::MIN, NonZeroU32::MIN)
        .run_until_shutdown(receiver)
        .await
        .unwrap();
    assert_eq!(worker.received.load(Ordering::SeqCst), 0);
    assert_eq!(worker.started.load(Ordering::SeqCst), 0);
}

/// Panics on its first delivery and settles each later one.
#[derive(Default)]
struct PanicsOnce {
    received: AtomicUsize,
    settled: AtomicUsize,
}

impl QueueWorker for PanicsOnce {
    type Message = usize;

    async fn receive(&self) -> Result<Option<usize>, Duration> {
        tokio::time::sleep(Duration::from_millis(10)).await;
        Ok(Some(self.received.fetch_add(1, Ordering::SeqCst)))
    }

    async fn execute(&self, message: &usize) -> Option<QueueOutcome> {
        assert_ne!(*message, 0, "the first delivery panics");
        Some(QueueOutcome::Complete)
    }

    async fn renew(&self, _: &usize) -> bool {
        true
    }

    async fn settle(&self, message: &usize, _: QueueOutcome) {
        assert_ne!(*message, 0, "a panicked delivery is left to its lease");
        self.settled.fetch_add(1, Ordering::SeqCst);
    }

    fn time_limit(&self, _: &usize) -> Duration {
        Duration::from_secs(600)
    }

    fn settlement_after_cut(&self, _: &usize) -> QueueOutcome {
        unreachable!("the handler ends within its limit")
    }

    fn observe_cut_call(&self, _: QueueCall) {}
}

#[tokio::test(start_paused = true)]
async fn given_the_only_worker_panics_when_more_deliveries_arrive_then_a_new_worker_takes_them() {
    let worker = Arc::new(PanicsOnce::default());
    let (shutdown, receiver) = watch::channel(false);
    let consumer = QueueConsumer::new(worker.clone(), NonZeroUsize::MIN, NonZeroU32::MIN);
    let running = tokio::spawn(consumer.run_until_shutdown(receiver));
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(worker.settled.load(Ordering::SeqCst) > 0);
    shutdown.send(true).unwrap();
    running.await.unwrap().unwrap();
}

const LIMIT: Duration = Duration::from_secs(60);

/// What the first message does; each later one completes at once.
#[derive(Clone, Copy, PartialEq)]
enum First {
    ReceiveHangs,
    ExecuteHangs,
    RenewalHangs,
    SettlementHangs,
    /// Takes almost its whole limit.
    IsSlow,
    /// Blocks its thread, so no limit can cut it.
    Blocks,
}

struct Scripted {
    first: First,
    received: AtomicUsize,
    settled: std::sync::Mutex<Vec<(usize, QueueOutcome)>>,
    cut: std::sync::Mutex<Vec<QueueCall>>,
    release: std::sync::Mutex<bool>,
    released: std::sync::Condvar,
}

impl Scripted {
    fn new(first: First) -> Arc<Self> {
        Arc::new(Self {
            first,
            received: AtomicUsize::new(0),
            settled: Default::default(),
            cut: Default::default(),
            release: Default::default(),
            released: Default::default(),
        })
    }

    async fn hang_if(&self, message: usize, step: First) {
        if message == 0 && self.first == step {
            std::future::pending::<()>().await;
        }
    }
}

impl QueueWorker for Scripted {
    type Message = usize;

    async fn receive(&self) -> Result<Option<usize>, Duration> {
        let number = self.received.fetch_add(1, Ordering::SeqCst);
        self.hang_if(number, First::ReceiveHangs).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        Ok(Some(number))
    }

    async fn execute(&self, message: &usize) -> Option<QueueOutcome> {
        self.hang_if(*message, First::ExecuteHangs).await;
        self.hang_if(*message, First::RenewalHangs).await;
        if *message == 0 && self.first == First::IsSlow {
            tokio::time::sleep(LIMIT - Duration::from_secs(1)).await;
        }
        if self.first == First::Blocks {
            let released = self.release.lock().unwrap();
            drop(self.released.wait_while(released, |released| !*released));
        }
        Some(QueueOutcome::Complete)
    }

    async fn renew(&self, message: &usize) -> bool {
        self.hang_if(*message, First::RenewalHangs).await;
        true
    }

    async fn settle(&self, message: &usize, outcome: QueueOutcome) {
        self.hang_if(*message, First::SettlementHangs).await;
        self.settled.lock().unwrap().push((*message, outcome));
    }

    fn time_limit(&self, _: &usize) -> Duration {
        LIMIT
    }

    fn settlement_after_cut(&self, _: &usize) -> QueueOutcome {
        QueueOutcome::RetryAfter(Duration::from_secs(7))
    }

    fn observe_cut_call(&self, call: QueueCall) {
        self.cut.lock().unwrap().push(call);
    }
}

/// Runs one worker for two minutes, looking at its health all the time.
async fn run_one_worker(first: First) -> Arc<Scripted> {
    let worker = Scripted::new(first);
    let (shutdown, receiver) = watch::channel(false);
    let consumer = QueueConsumer::new(
        worker.clone(),
        NonZeroUsize::MIN,
        NonZeroU32::new(10).unwrap(),
    );
    let health = consumer.health();
    let running = tokio::spawn(consumer.run_until_shutdown(receiver));
    for _ in 0..120 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!health.are_all_stuck(), "a worker that is cut goes on");
    }
    shutdown.send(true).unwrap();
    running.await.unwrap().unwrap();
    worker
}

#[tokio::test(start_paused = true)]
async fn given_a_handler_that_never_returns_when_its_limit_ends_then_the_worker_takes_the_next() {
    let worker = run_one_worker(First::ExecuteHangs).await;
    let settled = worker.settled.lock().unwrap();
    assert_eq!(
        settled[0],
        (0, QueueOutcome::RetryAfter(Duration::from_secs(7)))
    );
    assert_eq!(settled[1], (1, QueueOutcome::Complete));
}

#[tokio::test(start_paused = true)]
async fn given_a_slow_handler_when_it_ends_within_its_limit_then_it_is_not_cut() {
    let worker = run_one_worker(First::IsSlow).await;
    assert_eq!(
        worker.settled.lock().unwrap()[0],
        (0, QueueOutcome::Complete)
    );
    assert!(worker.cut.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn given_a_queue_call_that_never_returns_when_its_limit_ends_then_the_worker_goes_on() {
    for (first, call) in [
        (First::ReceiveHangs, QueueCall::Receive),
        (First::RenewalHangs, QueueCall::Renew),
        (First::SettlementHangs, QueueCall::Settle),
    ] {
        let worker = run_one_worker(first).await;
        assert_eq!(*worker.cut.lock().unwrap(), [call]);
        // The first message has no settlement: its lease brings it again.
        assert_eq!(
            worker.settled.lock().unwrap()[0],
            (1, QueueOutcome::Complete)
        );
    }
}

#[test]
fn given_workers_that_block_their_threads_when_all_of_them_do_then_the_consumer_is_stuck() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(3)
        .enable_all()
        .build()
        .unwrap();
    let worker = Scripted::new(First::Blocks);
    let (shutdown, receiver) = watch::channel(false);
    let consumer = QueueConsumer::new(
        worker.clone(),
        NonZeroUsize::new(2).unwrap(),
        NonZeroU32::MIN,
    );
    let health = consumer.health();
    let running = runtime.spawn(consumer.run_until_shutdown(receiver));
    // The clock of the health is this one; no real minutes pass.
    let is_stuck_after = |time| health.stuck_workers_at(tokio::time::Instant::now() + time);
    std::thread::sleep(Duration::from_secs(2));
    let within_limit = is_stuck_after(LIMIT);
    let past_limit = is_stuck_after(LIMIT + Duration::from_secs(31));

    // Free the threads before an assertion can end the test.
    *worker.release.lock().unwrap() = true;
    worker.released.notify_all();
    shutdown.send(true).unwrap();
    runtime.block_on(running).unwrap().unwrap();
    assert_eq!((within_limit, past_limit), (0, 2));
    assert_eq!(
        is_stuck_after(LIMIT * 10),
        0,
        "a stopped worker is not stuck"
    );
}
