use std::{
    future::Future,
    num::{NonZeroU32, NonZeroUsize},
    sync::Arc,
    time::Duration,
};

use tokio::{
    sync::watch,
    task::{JoinError, JoinSet},
};

use crate::{
    LeaseHeartbeat, QueueCall, QueueHealth, QueueOutcome, QueueWorker,
    constants::{MINIMUM_QUEUE_RECEIVE_RETRY, QUEUE_CALL_LIMIT, WORKER_REPLACEMENT_DELAY},
    queue_health::WorkerProgress,
};

/// Bounded consumption of an existing leased queue. Queue adapters own I/O;
/// durable job lifecycle and effect authority remain with `bg-jobs`.
///
/// Shutdown stops receives and new executions, drains in-flight handlers, and
/// renews their visibility until settlement. A worker that panics is replaced
/// and the others go on; its delivery is neither settled nor returned, so the
/// transport lease decides when it comes again. An execution that reaches the
/// time limit of its message is dropped, and a call to the queue that does not
/// return is given up, so neither holds a worker for good. Dropping this future
/// aborts its owned workers; transport leases retain unfinished deliveries.
pub struct QueueConsumer<W> {
    worker: Arc<W>,
    concurrency: NonZeroUsize,
    heartbeat: Duration,
    health: QueueHealth,
}

impl<W: QueueWorker> QueueConsumer<W> {
    pub fn new(worker: Arc<W>, concurrency: NonZeroUsize, heartbeat_seconds: NonZeroU32) -> Self {
        Self {
            worker,
            concurrency,
            heartbeat: Duration::from_secs(u64::from(heartbeat_seconds.get())),
            health: QueueHealth::new(concurrency),
        }
    }

    /// The progress of the workers, also after the consumer started to run.
    #[must_use]
    pub fn health(&self) -> QueueHealth {
        self.health.clone()
    }

    pub async fn run_until_shutdown(
        self,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(), JoinError> {
        let mut workers = JoinSet::new();
        for _ in 0..self.concurrency.get() {
            workers.spawn(run_worker(
                Arc::clone(&self.worker),
                self.heartbeat,
                self.health.clone(),
                shutdown.clone(),
            ));
        }
        while let Some(result) = workers.join_next().await {
            if result.is_ok() {
                continue;
            }
            let replacement = run_worker(
                Arc::clone(&self.worker),
                self.heartbeat,
                self.health.clone(),
                shutdown.clone(),
            );
            workers.spawn(async move {
                tokio::time::sleep(WORKER_REPLACEMENT_DELAY).await;
                replacement.await;
            });
        }
        Ok(())
    }
}

async fn run_worker<W: QueueWorker>(
    worker: Arc<W>,
    heartbeat: Duration,
    health: QueueHealth,
    mut shutdown: watch::Receiver<bool>,
) {
    // A replacement starts after the worker before it gave its place back.
    let Some(progress) = health.start_worker() else {
        return;
    };
    loop {
        if is_shutdown_requested(&shutdown) {
            return;
        }
        progress.start_step(QUEUE_CALL_LIMIT);
        let received = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown) => return,
            received = limit_call(worker.as_ref(), QueueCall::Receive, worker.receive()) => received,
        };
        let message = match received {
            Some(Ok(Some(message))) => message,
            Some(Ok(None)) | None => continue,
            Some(Err(delay)) => {
                let delay = delay.max(MINIMUM_QUEUE_RECEIVE_RETRY);
                progress.start_step(delay);
                tokio::select! {
                    _ = wait_for_shutdown(&mut shutdown) => return,
                    _ = tokio::time::sleep(delay) => {}
                }
                continue;
            }
        };
        if is_shutdown_requested(&shutdown) {
            return;
        }
        if let Some(outcome) =
            execute_delivery(worker.as_ref(), &message, heartbeat, &progress).await
        {
            progress.start_step(QUEUE_CALL_LIMIT);
            let settlement = worker.settle(&message, outcome);
            limit_call(worker.as_ref(), QueueCall::Settle, settlement).await;
        }
    }
}

async fn execute_delivery<W: QueueWorker>(
    worker: &W,
    message: &W::Message,
    heartbeat: Duration,
    progress: &WorkerProgress<'_>,
) -> Option<QueueOutcome> {
    let limit = worker.time_limit(message);
    progress.start_step(limit);
    let execution =
        LeaseHeartbeat::CancelOnLoss(heartbeat).run(worker.execute(message), || async {
            // The handler makes no progress during a renewal.
            match limit_call(worker, QueueCall::Renew, worker.renew(message)).await {
                Some(true) => Ok(()),
                Some(false) | None => Err(()),
            }
        });
    match tokio::time::timeout(limit, execution).await {
        Ok(execution) => execution.ok().flatten(),
        Err(_) => Some(worker.settlement_after_cut(message)),
    }
}

/// Gives up a call to the queue that does not return.
async fn limit_call<W: QueueWorker, T>(
    worker: &W,
    call: QueueCall,
    operation: impl Future<Output = T>,
) -> Option<T> {
    let result = tokio::time::timeout(QUEUE_CALL_LIMIT, operation).await.ok();
    if result.is_none() {
        worker.observe_cut_call(call);
    }
    result
}

async fn wait_for_shutdown(shutdown: &mut watch::Receiver<bool>) {
    loop {
        if *shutdown.borrow() || shutdown.changed().await.is_err() {
            return;
        }
    }
}

fn is_shutdown_requested(shutdown: &watch::Receiver<bool>) -> bool {
    *shutdown.borrow() || shutdown.has_changed().is_err()
}
