use super::state::Engine;
use crate::{
    buffer::{BufferInspectRequest, BufferSnapshot},
    configuration::{Deadline, OperationId},
    error::{BufferError, WriteError},
};

impl<T: Send + Sync + 'static> Engine<T> {
    pub(super) async fn wait_for_capacity(
        &self,
        deadline: Deadline,
        operation_id: Option<&OperationId>,
    ) -> Result<(), WriteError> {
        if self.cfg.capacity.backpressure_policy() == crate::BackpressurePolicy::RejectFull {
            return Err(WriteError::Full);
        }
        if self.admissions.is_closed() {
            return Err(WriteError::Closed);
        }
        let expired = || WriteError::DeadlineExceeded {
            operation_id: operation_id.cloned(),
            accepted: false,
        };
        if deadline.is_expired_at(self.cfg.clock.now_instant()) {
            return Err(expired());
        }
        self.flush_signal.request_capacity();
        self.complete_engine_operation(deadline, || {
            self.cfg
                .clock
                .sleep(self.cfg.delivery_policy.retry_base_delay)
        })
        .await
        .ok_or_else(expired)
    }

    pub(super) async fn reserve_staging_bytes(
        &self,
        deadline: Deadline,
        operation_id: Option<&OperationId>,
    ) -> Result<usize, WriteError> {
        loop {
            if self.admissions.is_closed() {
                return Err(WriteError::Closed);
            }
            self.reconcile_uncertain_admissions(deadline).await;
            let snapshot = self
                .inspect_staging_capacity(deadline, operation_id)
                .await?;
            self.validate_retained_capacity(&snapshot)?;
            if let Some(bytes) = self.available_staging_bytes(&snapshot, operation_id) {
                return Ok(bytes);
            }
            drop(snapshot);
            self.wait_for_capacity(deadline, operation_id).await?;
        }
    }

    fn available_staging_bytes(
        &self,
        snapshot: &BufferSnapshot,
        operation_id: Option<&OperationId>,
    ) -> Option<usize> {
        if snapshot.admission.is_some() {
            return Some(self.cfg.capacity.byte_limit());
        }
        let (pending_items, pending_bytes) = self.admissions.pending_capacity(operation_id);
        if snapshot.stats.items().saturating_add(pending_items) >= self.cfg.capacity.item_limit() {
            return None;
        }
        let protected = snapshot
            .stats
            .bytes()
            .saturating_sub(snapshot.reclaimable_bytes)
            .saturating_add(pending_bytes);
        let available = self.cfg.capacity.byte_limit().saturating_sub(protected);
        (available > 0).then_some(available)
    }

    async fn inspect_staging_capacity(
        &self,
        deadline: Deadline,
        operation_id: Option<&OperationId>,
    ) -> Result<BufferSnapshot, WriteError> {
        self.complete_buffer_operation(deadline, || {
            self.cfg.buffer.inspect(BufferInspectRequest {
                operation_id: operation_id.cloned(),
                now_utc_ms: crate::observer::utc_millis(self.cfg.clock.now_utc()),
                now_instant: self.cfg.clock.now_instant(),
                deadline,
            })
        })
        .await
        .map_err(|error| match error {
            BufferError::Configuration(error) => WriteError::Configuration(error),
            BufferError::DeadlineExceeded => WriteError::DeadlineExceeded {
                operation_id: operation_id.cloned(),
                accepted: false,
            },
            BufferError::Closed => WriteError::Closed,
            BufferError::CorruptStorage { reason } => WriteError::CorruptBuffer { reason },
            _ => WriteError::Unavailable {
                operation_id: operation_id.cloned(),
                accepted: false,
            },
        })
    }
}
