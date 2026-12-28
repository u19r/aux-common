//! Tells whether the workers of a [`crate::QueueConsumer`] still work.

use std::{
    num::NonZeroUsize,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use tokio::time::Instant;

use crate::constants::WORKER_STEP_SLACK;

/// Progress of each worker of one consumer, for a readiness check of this
/// host. A step that fails or is cut at its time limit is progress: the worker
/// goes on. Only a worker that does not even react to its limit is stuck.
#[derive(Clone, Debug)]
pub struct QueueHealth {
    /// The time by which each worker must end its step; `None` without a
    /// running worker.
    step_ends: Arc<[Mutex<Option<Instant>>]>,
}

impl QueueHealth {
    pub(crate) fn new(workers: NonZeroUsize) -> Self {
        Self {
            step_ends: (0..workers.get()).map(|_| Mutex::new(None)).collect(),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn with_stuck(workers: NonZeroUsize, stuck: usize) -> Self {
        let health = Self::new(workers);
        let past = Instant::now() - Duration::from_millis(1);
        for place in health.step_ends.iter().take(stuck) {
            *lock(place) = Some(past);
        }
        health
    }

    pub(crate) fn stuck_workers_at(&self, now: Instant) -> usize {
        self.step_ends
            .iter()
            .filter(|end| lock(end).is_some_and(|end| end < now))
            .count()
    }

    /// Returns whether no worker of this host can take a message.
    #[must_use]
    pub fn are_all_stuck(&self) -> bool {
        self.stuck_workers_at(Instant::now()) == self.step_ends.len()
    }

    /// Takes the place of a worker until the returned value is dropped, also
    /// by a panic or an abort.
    pub(crate) fn start_worker(&self) -> Option<WorkerProgress<'_>> {
        self.step_ends.iter().find_map(|place| {
            let mut end = lock(place);
            end.is_none().then(|| {
                *end = Some(step_end(Duration::ZERO));
                WorkerProgress(place)
            })
        })
    }
}

pub(crate) struct WorkerProgress<'a>(&'a Mutex<Option<Instant>>);

impl WorkerProgress<'_> {
    /// Notes a step that ends within `limit`.
    pub(crate) fn start_step(&self, limit: Duration) {
        *lock(self.0) = Some(step_end(limit));
    }
}

impl Drop for WorkerProgress<'_> {
    fn drop(&mut self) {
        *lock(self.0) = None;
    }
}

fn step_end(limit: Duration) -> Instant {
    Instant::now() + limit + WORKER_STEP_SLACK
}

fn lock(place: &Mutex<Option<Instant>>) -> MutexGuard<'_, Option<Instant>> {
    place.lock().unwrap_or_else(PoisonError::into_inner)
}
