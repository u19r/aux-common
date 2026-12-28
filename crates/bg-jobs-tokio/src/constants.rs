use std::time::Duration;

pub(crate) const DRIVE_RECOVERY_WAKE: Duration = Duration::from_secs(5);
/// Time after its own deadline in which a drive settles its handlers. A drive
/// that needs more hangs in the store and is dropped.
pub(crate) const DRIVE_HARD_LIMIT_SLACK: Duration = Duration::from_secs(60);
/// Time beyond the hard limit of a drive after which a loop without any
/// progress counts as stuck.
pub(crate) const LOOP_PROGRESS_SLACK: Duration = Duration::from_secs(30);
/// Pause before a new worker takes the place of one that panicked.
pub(crate) const WORKER_REPLACEMENT_DELAY: Duration = Duration::from_secs(1);

/// Longest one receive, renewal or settlement of a queue message. It is below
/// the usual lease of a message, so a late settlement still finds it.
pub(crate) const QUEUE_CALL_LIMIT: Duration = Duration::from_secs(20);
/// Time beyond the limit of its step after which a queue worker is stuck.
pub(crate) const WORKER_STEP_SLACK: Duration = Duration::from_secs(30);

pub(crate) const MINIMUM_QUEUE_RECEIVE_RETRY: Duration = Duration::from_millis(1);
pub(crate) const MINIMUM_LEASE_RENEWAL_INTERVAL: Duration = Duration::from_millis(1);
