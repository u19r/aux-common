//! A command of a worker that may still be alive is left to that worker.

use std::time::Duration;

use super::{
    constants::TAKEOVER_GRACE,
    recovery::RecoveryProgress,
    recovery_tests::{command, reserve},
    state::Head,
};
use crate::{
    FairnessPolicy, JobSystem, JobSystemError,
    ids::LeaseToken,
    store::{CommitOutcome, StoreKey},
    test_helper::{FakeStore, block_on, system},
    time::MonotonicDeadline,
};

fn recover_at(engine: &JobSystem<FakeStore>, after: Duration) -> RecoveryProgress {
    let mut budget = crate::budget::OperationBudget::new(4096, engine.clone_observer());
    let now = MonotonicDeadline::from_duration(after).unwrap();
    block_on(engine.recover_pending_commits(&mut budget, now, || false)).unwrap()
}

#[test]
fn given_a_live_producer_when_another_worker_scans_then_it_waits_for_the_grace_before_a_takeover() {
    let store = FakeStore::new();
    let producer = system(store.clone(), FairnessPolicy::low_volume(), 1);
    reserve(&producer, 3, &command(1, b"slow-commit", b"value"));
    let other = system(store.clone(), FairnessPolicy::low_volume(), 2);
    let before = store.snapshot().unwrap();

    for waited in [Duration::ZERO, TAKEOVER_GRACE - Duration::from_millis(1)] {
        let progress = recover_at(&other, waited);
        assert_eq!(progress.recovered, 0);
        assert_eq!(progress.takeover_after, Some(TAKEOVER_GRACE - waited));
        assert_eq!(store.snapshot().unwrap(), before);
    }

    assert_eq!(recover_at(&other, TAKEOVER_GRACE).recovered, 1);
}

#[test]
fn given_a_producer_that_moves_on_when_another_worker_scans_then_the_grace_starts_again() {
    let store = FakeStore::new();
    let producer = system(store.clone(), FairnessPolicy::low_volume(), 1);
    let slot = reserve(&producer, 3, &command(1, b"slow-commit", b"value"));
    let other = system(store, FairnessPolicy::low_volume(), 2);
    assert_eq!(recover_at(&other, Duration::ZERO).recovered, 0);

    let mut head = slot.active().unwrap();
    head.token = LeaseToken::from([4; 16]);
    let moved = slot.replace(Head::Active(head));
    assert!(block_on(producer.write_commit_control(&slot, &moved, Vec::new())).unwrap());

    let progress = recover_at(&other, TAKEOVER_GRACE);
    assert_eq!(progress.recovered, 0);
    assert_eq!(progress.takeover_after, Some(TAKEOVER_GRACE));
}

#[test]
fn given_a_command_that_this_worker_gave_up_when_it_scans_then_it_finishes_it_at_once() {
    let store = FakeStore::new();
    let engine = system(store.clone(), FairnessPolicy::low_volume(), 1);
    let key = StoreKey::try_from(b"own-commit".as_slice()).unwrap();
    for _ in 0..3 {
        store
            .queue_commit_for_key(key.clone(), CommitOutcome::Unknown, false)
            .unwrap();
    }
    let given_up = block_on(engine.commit_durable(command(1, b"own-commit", b"value")));
    assert!(matches!(
        given_up,
        Ok(CommitOutcome::Unknown) | Err(JobSystemError::UnknownCommit)
    ));

    assert_eq!(recover_at(&engine, Duration::ZERO).recovered, 1);
    assert!(store.contains(&key).unwrap());
}
