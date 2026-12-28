//! What all drives of one system hold together: the running candidates that
//! count against the host's limits, the jobs that a failure set aside, and the
//! time of the next controller check.

use std::{
    collections::BTreeMap,
    sync::{Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use crate::{
    ids::JobId,
    time::{MonotonicDeadline, Timestamp},
};

/// The share of the host's limits that running candidates hold.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct HostLoad {
    pub(crate) candidates: u32,
    pub(crate) payload_bytes: usize,
    pub(crate) store_operations: u32,
}

#[derive(Default)]
pub(crate) struct HostDrives {
    load: Mutex<HostLoad>,
    deferred: Mutex<BTreeMap<JobId, Timestamp>>,
    next_controller_check: Mutex<Option<MonotonicDeadline>>,
}

impl HostDrives {
    pub(crate) fn load(&self) -> HostLoad {
        *lock(&self.load)
    }

    /// Counts one candidate until the returned share is dropped.
    pub(crate) fn hold(&self, payload_bytes: usize, store_operations: u32) -> HostShare<'_> {
        let mut load = lock(&self.load);
        load.candidates = load.candidates.saturating_add(1);
        load.payload_bytes = load.payload_bytes.saturating_add(payload_bytes);
        load.store_operations = load.store_operations.saturating_add(store_operations);
        HostShare {
            host: self,
            payload_bytes,
            store_operations,
        }
    }

    /// Keeps this host away from a job whose last pass failed here. Other
    /// hosts are not held back.
    pub(crate) fn defer(&self, job_id: JobId, now: Timestamp, until: Timestamp) {
        let mut deferred = lock(&self.deferred);
        deferred.retain(|_, until| *until > now);
        deferred.insert(job_id, until);
    }

    /// Returns whether the caller makes the controller check that is due now.
    /// The first drive of a host makes one, so that its metrics are complete.
    pub(crate) fn start_controller_check(&self, now: MonotonicDeadline, every: Duration) -> bool {
        let mut next = lock(&self.next_controller_check);
        if next.is_some_and(|next| !next.is_at_or_before(now)) {
            return false;
        }
        *next = Some(now.checked_add(every, "controller check").unwrap_or(now));
        true
    }

    pub(crate) fn deferred_until(&self, job_id: JobId, now: Timestamp) -> Option<Timestamp> {
        lock(&self.deferred)
            .get(&job_id)
            .copied()
            .filter(|until| *until > now)
    }
}

pub(crate) struct HostShare<'a> {
    host: &'a HostDrives,
    payload_bytes: usize,
    store_operations: u32,
}

impl Drop for HostShare<'_> {
    fn drop(&mut self) {
        let mut load = lock(&self.host.load);
        load.candidates = load.candidates.saturating_sub(1);
        load.payload_bytes = load.payload_bytes.saturating_sub(self.payload_bytes);
        load.store_operations = load.store_operations.saturating_sub(self.store_operations);
    }
}

/// The guarded values are plain counters and times, whole after each write.
fn lock<T>(value: &Mutex<T>) -> MutexGuard<'_, T> {
    value.lock().unwrap_or_else(PoisonError::into_inner)
}
