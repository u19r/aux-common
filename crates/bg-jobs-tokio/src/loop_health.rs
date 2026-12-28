//! Tells whether the resident drive loop of this process still works.

use std::{
    sync::{Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use tokio::time::Instant;

/// State of a resident drive loop, for a readiness check of this host.
///
/// A drive that ends with a store error counts as work: a fault that all
/// hosts share is an alert and not a reason to take a host out of service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriveLoopState {
    /// [`crate::JobRuntime::run_until_shutdown`] was not called.
    NotStarted,
    Running,
    /// No drive has started or ended within the time limit of a drive.
    Stuck,
    /// The loop ended. After a requested shutdown this is expected.
    Stopped,
}

#[derive(Clone, Copy)]
enum Progress {
    NotStarted,
    At(Instant),
    Stopped,
}

pub(crate) struct LoopHealth {
    progress: Mutex<Progress>,
    limit: Duration,
}

impl LoopHealth {
    pub(crate) fn new(limit: Duration) -> Self {
        Self {
            progress: Mutex::new(Progress::NotStarted),
            limit,
        }
    }

    /// Marks the loop as running until the returned guard is dropped, also by
    /// a panic or by an abort of its task.
    pub(crate) fn start(&self) -> RunningLoop<'_> {
        self.record_progress();
        RunningLoop(self)
    }

    pub(crate) fn record_progress(&self) {
        *self.lock() = Progress::At(Instant::now());
    }

    pub(crate) fn state(&self) -> DriveLoopState {
        match *self.lock() {
            Progress::NotStarted => DriveLoopState::NotStarted,
            Progress::At(at) if at.elapsed() > self.limit => DriveLoopState::Stuck,
            Progress::At(_) => DriveLoopState::Running,
            Progress::Stopped => DriveLoopState::Stopped,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Progress> {
        self.progress.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub(crate) struct RunningLoop<'a>(&'a LoopHealth);

impl Drop for RunningLoop<'_> {
    fn drop(&mut self) {
        *self.0.lock() = Progress::Stopped;
    }
}
