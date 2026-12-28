use core::fmt;

use crate::{
    budget::DriveStopReason,
    ids::{JobKind, Namespace, QueueName},
    model::EnqueueDisposition,
    policy::{EffectMode, OutcomeCode, Priority, RetryClass},
};

/// A bounded bucket for attempt counts in safe observer events.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AttemptBucket {
    First,
    Few,
    Many,
}

impl AttemptBucket {
    pub const fn from_attempt(attempt: u32) -> Self {
        match attempt {
            0 | 1 => Self::First,
            2..=4 => Self::Few,
            _ => Self::Many,
        }
    }
}

/// Closed error categories safe to forward to logs or metrics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SafeJobErrorKind {
    StoreUnavailable,
    StoreTimeout,
    UnknownCommit,
    LeaseLost,
    PayloadCorrupt,
    UnregisteredHandler,
    InvariantViolation,
    RepairConflict,
}

/// A typed error event with a closed error category and optional typed context.
///
/// Queue context remains available to typed observers, but [`Debug`] omits it:
/// queue names are caller-controlled and may contain customer data. Raw errors,
/// payloads, URLs, and other backend details are never part of this event.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SafeJobErrorEvent {
    pub kind: SafeJobErrorKind,
    pub queue: Option<QueueName>,
    pub effect_mode: Option<EffectMode>,
}

impl fmt::Debug for SafeJobErrorEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Queue names are caller-controlled and must not enter logs or metrics
        // through the public debug projection.
        formatter
            .debug_struct("SafeJobErrorEvent")
            .field("kind", &self.kind)
            .field("effect_mode", &self.effect_mode)
            .finish()
    }
}

/// Events emitted by the core observer boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JobEvent {
    AttemptStarted {
        queue: QueueName,
        kind: JobKind,
        due_delay: std::time::Duration,
    },
    AttemptFinished {
        queue: QueueName,
        kind: JobKind,
        duration: std::time::Duration,
    },
    CapacityLimited {
        resource: super::CapacityResource,
    },
    StoreOperationsReserved {
        operations: u32,
    },
    StoreOperation {
        operation: super::StoreOperation,
    },
    Enqueued {
        queue: QueueName,
        disposition: EnqueueDisposition,
    },
    Claimed {
        queue: QueueName,
        priority: Priority,
        attempt: AttemptBucket,
    },
    Heartbeat {
        queue: QueueName,
        coalesced: bool,
    },
    RenewalLost {
        queue: QueueName,
    },
    Checkpoint {
        queue: QueueName,
        bytes: u32,
    },
    Completed {
        queue: QueueName,
        effect_mode: EffectMode,
    },
    Continued {
        queue: QueueName,
        kind: JobKind,
    },
    Retried {
        queue: QueueName,
        class: RetryClass,
        attempt: AttemptBucket,
    },
    DeadLettered {
        queue: QueueName,
        /// Only a registered handler supplies a metric label.
        kind: Option<JobKind>,
        outcome: OutcomeCode,
    },
    CancellationRequested {
        queue: QueueName,
    },
    Cancelled {
        queue: QueueName,
    },
    Suspended {
        queue: QueueName,
    },
    Resumed {
        queue: QueueName,
    },
    Redriven {
        queue: QueueName,
        reused_execution: bool,
    },
    Repaired {
        queue: QueueName,
    },
    StoreError {
        kind: SafeJobErrorKind,
    },
    LeaseConflict {
        queue: QueueName,
    },
    DriveStopped {
        reason: DriveStopReason,
    },
}

/// Due jobs that a host found but has no handler or room for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnservedJobs {
    pub jobs: u32,
    /// The time since the oldest of them became due.
    pub oldest: std::time::Duration,
}

/// A handler that ran out of time before it returned an outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandlerCut<'a> {
    pub queue: &'a QueueName,
    pub kind: &'a JobKind,
    /// The attempt saved a new checkpoint, so the next one starts later.
    pub progressed: bool,
}

/// What a host saw of one of its configured controllers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControllerRestarts<'a> {
    pub kind: &'a JobKind,
    /// How often it died since one of its executions last succeeded.
    pub restarts: u32,
}

/// Non-blocking observer for safe lifecycle telemetry.
pub trait JobObserver: Send + Sync + 'static {
    fn observe(&self, event: JobEvent);

    fn observe_error(&self, _event: SafeJobErrorEvent) {}

    /// Reports the due jobs of one discovery that this host cannot run. The
    /// delay comes from the store, so a job without any eligible host shows
    /// here on every host that drives the namespace.
    fn observe_unserved(&self, _namespace: &Namespace, _jobs: UnservedJobs) {}

    /// Reports a handler that its time limit cut off.
    fn observe_handler_cut(&self, _cut: &HandlerCut<'_>) {}

    /// Reports each configured controller of this host at a long interval.
    fn observe_controller(&self, _namespace: &Namespace, _controller: &ControllerRestarts<'_>) {}
}

/// Default observer that deliberately discards events.
#[derive(Debug, Default)]
pub struct NoopObserver;

impl JobObserver for NoopObserver {
    fn observe(&self, _event: JobEvent) {}
}
