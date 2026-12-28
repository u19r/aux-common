use super::state::Engine;
use crate::{
    batch::AdmittedRecord,
    configuration::{Deadline, OperationId},
    error::{EncodeError, WriteError},
    retention::RetentionState,
};

impl<T: Send + Sync + 'static> Engine<T> {
    pub(super) fn check_staging_deadline(
        &self,
        requested: Deadline,
        id: Option<&OperationId>,
    ) -> Result<(), WriteError> {
        let now = self.cfg.clock.now_instant();
        if self
            .drain_deadline
            .constrain(requested, now)
            .is_expired_at(now)
        {
            return Err(WriteError::DeadlineExceeded {
                operation_id: id.cloned(),
                accepted: false,
            });
        }
        Ok(())
    }

    pub(super) fn admission_reserved_bytes(&self, record: &AdmittedRecord) -> usize {
        let requested = self.cfg.preparation.retained_reservation(
            record,
            &self.cfg.namespace,
            self.cfg.batch_strategy.strategy_version(),
        );
        RetentionState::admission_reserved_bytes(record, requested)
    }

    pub(super) fn admission_byte_charge(&self, record: &AdmittedRecord) -> usize {
        self.admission_reserved_bytes(record)
            .saturating_add(RetentionState::admission_receipt_bytes(record))
    }

    pub(super) fn encode_staged_record(
        &self,
        item: &T,
        record: &mut AdmittedRecord,
        available: usize,
    ) -> Result<(), WriteError> {
        record.payload = bytes::Bytes::new();
        let overhead = record
            .accounted_bytes()
            .saturating_add(RetentionState::admission_receipt_bytes(record));
        let single_limit = self
            .cfg
            .preparation
            .input_bytes()
            .min(self.cfg.capacity.byte_limit().saturating_sub(overhead));
        let limit = single_limit.min(available.saturating_sub(overhead));
        let payload = self.cfg.codec.encode(item, limit).and_then(|payload| {
            if payload.len() > limit {
                return Err(EncodeError::PayloadTooLarge {
                    size: payload.len(),
                    limit,
                });
            }
            Ok(payload)
        });
        record.payload = payload.map_err(|error| {
            if matches!(error, EncodeError::PayloadTooLarge { .. }) && limit < single_limit {
                return WriteError::Full;
            }
            self.cfg
                .preparation
                .admission_error(error, &self.cfg.effective_limits, limit)
        })?;
        let charge = self.admission_byte_charge(record);
        if charge > self.cfg.capacity.byte_limit() {
            return Err(WriteError::OversizedItem {
                size: charge,
                limit: self.cfg.capacity.byte_limit(),
            });
        }
        if charge > available {
            return Err(WriteError::Full);
        }
        Ok(())
    }
}
