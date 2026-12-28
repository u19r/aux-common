//! The resident loop: drives beside each other, none of which can end it.

use std::time::Duration;

use bg_jobs::{DriveReport, DriveStopReason, JobResult, WakeHint, store::JobStore};
use tokio::{
    task::{Id, JoinError, JoinSet},
    time::error::Elapsed,
};

use crate::{
    JobRuntime, WaitOutcome,
    constants::{DRIVE_HARD_LIMIT_SLACK, DRIVE_RECOVERY_WAKE},
};

type DriveEnd<E> = Result<JobResult<DriveReport, E>, Elapsed>;

impl<S: JobStore> JobRuntime<S> {
    /// Runs bounded drives until a cooperative shutdown request is observed.
    ///
    /// Nothing else ends the loop. A drive that fails, panics or passes its
    /// time limit is reported to the observer, and discovery resumes after a
    /// bounded delay. When a drive still waits for a slow handler at the end
    /// of its claim window, the next drive starts beside it; all of them share
    /// the limits of the host. A drive waits for each handler up to the
    /// longest registered timeout.
    ///
    /// The loop owns only generic drive and wake mechanics. Product callers
    /// can use [`Self::drive_once`] and [`Self::wait_for`] when they need to
    /// merge an application-specific wake hint.
    pub async fn run_until_shutdown(&self) -> JobResult<(), S::Error> {
        let _running = self.health.start();
        let mut drives = JoinSet::new();
        while !self.shutdown_requested() {
            let newest = self.spawn_drive(&mut drives);
            let Some(delay) = self.wait_for_drive(&mut drives, newest).await else {
                continue;
            };
            if self.pause(delay).await == WaitOutcome::Shutdown {
                break;
            }
        }
        // Each drive sees the shutdown and ends after its grace. One that
        // blocks its thread must not hold the process.
        let _ = tokio::time::timeout(DRIVE_RECOVERY_WAKE, async {
            while drives.join_next().await.is_some() {}
        })
        .await;
        Ok(())
    }

    fn spawn_drive(&self, drives: &mut JoinSet<DriveEnd<S::Error>>) -> Id {
        self.health.record_progress();
        let drive = self.start_drive(&self.loop_budget);
        let limit = self.loop_budget.finish_after() + DRIVE_HARD_LIMIT_SLACK;
        drives.spawn(tokio::time::timeout(limit, drive)).id()
    }

    /// Returns the delay before the next drive, or `None` when the claim
    /// window of the newest drive is over and the next one may start now.
    async fn wait_for_drive(
        &self,
        drives: &mut JoinSet<DriveEnd<S::Error>>,
        newest: Id,
    ) -> Option<Duration> {
        let places = usize::from(self.loop_budget.max_concurrency().get());
        let window = tokio::time::sleep(self.loop_budget.stop_claiming_after());
        tokio::pin!(window);
        loop {
            tokio::select! {
                biased;
                Some(ended) = drives.join_next_with_id() => {
                    self.health.record_progress();
                    let (id, delay) = self.settle_drive(ended);
                    if id == newest {
                        return Some(delay);
                    }
                }
                () = &mut window, if !window.is_elapsed() => {}
            }
            if window.is_elapsed() && drives.len() < places {
                return None;
            }
        }
    }

    fn settle_drive(
        &self,
        ended: Result<(Id, DriveEnd<S::Error>), JoinError>,
    ) -> (Id, Duration) {
        let (id, end) = match ended {
            Ok(ended) => ended,
            Err(error) => {
                self.system.observe_drive_failure(None);
                return (error.id(), DRIVE_RECOVERY_WAKE);
            }
        };
        let delay = match end {
            Ok(Ok(report)) => {
                if report.stop_reason == DriveStopReason::Shutdown {
                    self.request_shutdown();
                }
                self.wake_delay(&report, WakeHint::None)
            }
            Ok(Err(error)) => {
                self.system.observe_drive_failure(Some(&error));
                DRIVE_RECOVERY_WAKE
            }
            Err(_) => {
                self.system.observe_drive_failure(None);
                DRIVE_RECOVERY_WAKE
            }
        };
        (id, delay)
    }

    /// Waits also when the wake scheduler fails.
    async fn pause(&self, delay: Duration) -> WaitOutcome {
        if let Ok(outcome) = self.wait_after_error(delay).await {
            return outcome;
        }
        tokio::time::sleep(delay).await;
        if self.shutdown_requested() {
            WaitOutcome::Shutdown
        } else {
            WaitOutcome::Woken
        }
    }
}
