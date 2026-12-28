//! Shared native-call admission budget for scheduling and commit recovery.

pub(crate) struct OperationBudget {
    pub(crate) remaining: u32,
    observer: std::sync::Arc<dyn crate::observer::JobObserver>,
}

impl OperationBudget {
    pub(crate) fn new(
        limit: u32,
        observer: std::sync::Arc<dyn crate::observer::JobObserver>,
    ) -> Self {
        Self {
            remaining: limit,
            observer,
        }
    }

    /// Half of what is left for commit recovery, but always enough for one
    /// command when the whole budget allows it.
    pub(crate) fn split_recovery_share(&self) -> Self {
        let one_command = crate::journal::COMMIT_WORST_CASE_STORE_OPERATIONS.saturating_add(1);
        Self {
            remaining: (self.remaining / 2)
                .max(one_command)
                .min(self.remaining),
            observer: std::sync::Arc::clone(&self.observer),
        }
    }

    pub(crate) fn reserve(&mut self, operations: u32) -> bool {
        if operations > self.remaining {
            self.observer
                .observe(crate::observer::JobEvent::CapacityLimited {
                    resource: crate::observer::CapacityResource::StoreOperations,
                });
            return false;
        }
        self.observer
            .observe(crate::observer::JobEvent::StoreOperationsReserved { operations });
        self.remaining -= operations;
        true
    }
}
