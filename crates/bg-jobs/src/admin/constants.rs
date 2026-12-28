use std::time::Duration;

/// The pause before a controller starts again after its second death in a row.
/// Each further death doubles it, up to the longest one.
pub(super) const FIRST_RESTART_PAUSE: Duration = Duration::from_secs(10 * 60);
pub(super) const MAX_RESTART_PAUSE: Duration = Duration::from_secs(60 * 60);
