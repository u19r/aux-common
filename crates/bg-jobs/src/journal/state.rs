use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Mutex, atomic::AtomicU8},
    time::Duration,
};

use bytes::Bytes;

use super::constants::{SLOT_COUNT, TAKEOVER_GRACE};
use crate::{
    error::{StoreContractError, StoreDataError},
    ids::{CommitOperationId, LeaseToken},
    store::StoreKey,
    time::MonotonicDeadline,
};

#[derive(Default)]
pub(crate) struct CommitJournal {
    pub(super) next_slot: AtomicU8,
    pub(super) active: Mutex<BTreeSet<LeaseToken>>,
    reconciled: Mutex<BTreeMap<u8, Slot>>,
    /// Commands of this worker that ended without a known outcome. Nobody else
    /// drives them, so they need no takeover grace.
    abandoned: Mutex<BTreeSet<LeaseToken>>,
    /// Commands of other workers, with the time this worker first saw each.
    observed: Mutex<BTreeMap<u8, (Head, MonotonicDeadline)>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Phase {
    Prepared,
    Committed,
    Conflict,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct ActiveHead {
    pub(super) generation: u64,
    pub(super) command_id: CommitOperationId,
    pub(super) token: LeaseToken,
    pub(super) chunks: u32,
    pub(super) input_bytes: u32,
    pub(super) binding: [u8; 32],
    pub(super) phase: Phase,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Head {
    Vacant(u64),
    Active(ActiveHead),
}

#[derive(Clone)]
pub(super) struct Slot {
    pub(super) index: u8,
    pub(super) key: StoreKey,
    pub(super) encoded: Option<Bytes>,
    pub(super) head: Head,
}

impl Slot {
    pub(super) fn active(&self) -> Result<ActiveHead, StoreDataError> {
        match self.head {
            Head::Active(head) => Ok(head),
            Head::Vacant(_) => Err(StoreDataError::Malformed("vacant command slot")),
        }
    }

    pub(super) fn replace(&self, head: Head) -> Self {
        Self {
            index: self.index,
            key: self.key.clone(),
            encoded: Some(head.encode()),
            head,
        }
    }
}

pub(super) struct ActiveCommand<'a> {
    journal: &'a CommitJournal,
    token: LeaseToken,
    is_settled: bool,
}

impl ActiveCommand<'_> {
    /// Records that the outcome is known, so nothing is left to recover.
    pub(super) fn settled(mut self) {
        self.is_settled = true;
    }
}

impl CommitJournal {
    pub(super) fn acknowledge(&self, slot: &Slot) -> Result<(), StoreContractError> {
        self.reconciled
            .lock()
            .map_err(|_| StoreContractError::CommitJournalUnavailable)?
            .insert(slot.index, slot.clone());
        Ok(())
    }

    pub(super) fn take_reconciled(&self) -> Result<Option<Slot>, StoreContractError> {
        Ok(self
            .reconciled
            .lock()
            .map_err(|_| StoreContractError::CommitJournalUnavailable)?
            .pop_first()
            .map(|(_, slot)| slot))
    }

    pub(super) fn is_reconciled(&self, slot: &Slot) -> Result<bool, StoreContractError> {
        Ok(self
            .reconciled
            .lock()
            .map_err(|_| StoreContractError::CommitJournalUnavailable)?
            .get(&slot.index)
            .is_some_and(|known| known.head == slot.head))
    }

    pub(super) fn register(
        &self,
        token: LeaseToken,
    ) -> Result<ActiveCommand<'_>, StoreContractError> {
        self.active
            .lock()
            .map_err(|_| StoreContractError::CommitJournalUnavailable)?
            .insert(token);
        Ok(ActiveCommand {
            journal: self,
            token,
            is_settled: false,
        })
    }

    pub(super) fn is_active(&self, token: LeaseToken) -> Result<bool, StoreContractError> {
        Ok(self
            .active
            .lock()
            .map_err(|_| StoreContractError::CommitJournalUnavailable)?
            .contains(&token))
    }

    /// Returns how long this worker must still leave the command alone, or
    /// `None` when it may take it over now.
    pub(super) fn takeover_delay(
        &self,
        slot: &Slot,
        token: LeaseToken,
        now: MonotonicDeadline,
    ) -> Result<Option<Duration>, StoreContractError> {
        let abandoned = self
            .abandoned
            .lock()
            .map_err(|_| StoreContractError::CommitJournalUnavailable)?;
        if abandoned.contains(&token) {
            return Ok(None);
        }
        drop(abandoned);
        let mut observed = self
            .observed
            .lock()
            .map_err(|_| StoreContractError::CommitJournalUnavailable)?;
        let seen = observed
            .entry(slot.index)
            .and_modify(|seen| {
                if seen.0 != slot.head {
                    *seen = (slot.head, now);
                }
            })
            .or_insert((slot.head, now));
        let waited = now.remaining_until(seen.1);
        Ok(TAKEOVER_GRACE
            .checked_sub(waited)
            .filter(|left| !left.is_zero()))
    }

    /// Starts a new grace for a slot whose takeover was tried, so that a
    /// command that cannot be finished does not use up every drive.
    pub(super) fn forget_observation(
        &self,
        slot: &Slot,
        token: LeaseToken,
    ) -> Result<(), StoreContractError> {
        self.abandoned
            .lock()
            .map_err(|_| StoreContractError::CommitJournalUnavailable)?
            .remove(&token);
        self.observed
            .lock()
            .map_err(|_| StoreContractError::CommitJournalUnavailable)?
            .remove(&slot.index);
        Ok(())
    }
}

impl Drop for ActiveCommand<'_> {
    fn drop(&mut self) {
        if let Ok(mut active) = self.journal.active.lock() {
            active.remove(&self.token);
        }
        if self.is_settled {
            return;
        }
        if let Ok(mut abandoned) = self.journal.abandoned.lock() {
            // Tokens that never reached the store are not found again. The
            // grace still covers whatever is dropped here.
            if abandoned.len() >= SLOT_COUNT {
                abandoned.clear();
            }
            abandoned.insert(self.token);
        }
    }
}
