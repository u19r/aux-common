use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::Bytes;

use crate::{
    test_helper::{block_on, low_volume_job, registry, wake_scheduler},
    *,
};

pub(super) fn outage_seed() -> NewJob {
    let mut seed = low_volume_job(91, Timestamp::ZERO);
    seed.retry_override = Some(RetrySelection::Custom(
        RetryPolicy::try_from(RetryPolicyInput {
            maximum_attempts: std::num::NonZeroU16::new(3).unwrap(),
            maximum_age: Duration::from_secs(5),
            minimum_backoff: Duration::from_millis(1),
            maximum_backoff: Duration::from_millis(100),
            multiplier: BackoffMultiplier::try_from(2).unwrap(),
        })
        .unwrap(),
    ));
    seed
}

pub(super) fn resident_system<S: JobStore>(store: S, seed: NewJob, owner: u8) -> JobSystem<S> {
    let mut catalog = JobCatalog::from_registry(registry(FairnessPolicy::low_volume()));
    let id = seed.job_id;
    catalog.add_seed_raw(seed).unwrap();
    let manifest = CatalogManifest::try_new(
        CatalogRevision::from(std::num::NonZeroU64::MIN),
        vec![id],
        Vec::new(),
    )
    .unwrap();
    JobSystem::new(
        store,
        catalog.with_manifest(manifest),
        Namespace::try_new(b"jobs").unwrap(),
        OwnerId::from([owner; 16]),
        wake_scheduler(),
    )
}

#[test]
fn given_registered_resident_after_long_outage_when_claimed_then_first_attempt_gets_fresh_budget() {
    let store = FakeStore::new();
    let seed = outage_seed();
    let engine = resident_system(store.clone(), seed.clone(), 1);
    block_on(engine.ensure_seeds(Timestamp::ZERO)).unwrap();
    assert_eq!(
        record(&engine, seed.job_id).retention_deadline,
        Timestamp::from_millis(5_000)
    );
    let now = Timestamp::from_millis(20_000);
    let replacement = resident_system(store, seed.clone(), 2);
    block_on(replacement.ensure_seeds(now)).unwrap();
    let claim = block_on(replacement.claim(seed.job_id, now))
        .expect("registered resident survives outage longer than retry maximum age");
    assert_eq!(
        claim.record().attempts.as_ref().unwrap().first_attempt_at,
        now
    );
    assert_eq!(
        claim.record().retention_deadline,
        Timestamp::from_millis(25_000)
    );
    assert_eq!(claim.record().scheduled_at, Timestamp::ZERO);
}

pub(super) fn record<S: JobStore>(engine: &JobSystem<S>, id: JobId) -> JobRecordV1 {
    let encoded = block_on(
        engine
            .store()
            .get(crate::keys::job_key(engine.namespace(), &id).unwrap()),
    )
    .unwrap()
    .unwrap();
    crate::codec::decode_job_record(&encoded).unwrap()
}

pub(super) fn retry() -> JobOutcome {
    JobOutcome::Retry {
        class: RetryClass::Transient,
        not_before: None,
        code: OutcomeCode::try_new("temporary").unwrap(),
    }
}

pub(super) fn drive<S: JobStore>(engine: &JobSystem<S>, now: Timestamp) -> DriveReport {
    let request = DriveBudget::try_resident(QueueSelection::all())
        .unwrap()
        .request_at(MonotonicDeadline::ZERO)
        .unwrap();
    block_on(engine.drive(request, now, || MonotonicDeadline::ZERO)).unwrap()
}

#[test]
fn given_continued_resident_after_long_outage_when_restarted_then_checkpoint_and_identity_survive()
{
    let store = FakeStore::new();
    let seed = outage_seed();
    let engine = resident_system(store.clone(), seed.clone(), 1);
    block_on(engine.ensure_seeds(Timestamp::ZERO)).unwrap();
    let first = block_on(engine.claim(seed.job_id, Timestamp::ZERO)).unwrap();
    let execution = first.record().execution_id;
    let fence = first.fence_high_water();
    block_on(engine.apply_outcome(
        first,
        JobOutcome::Continue {
            not_before: Timestamp::from_millis(100),
            checkpoint: Bytes::from_static(b"page-7"),
        },
        Timestamp::ZERO,
    ))
    .unwrap();
    let replacement = resident_system(store.clone(), seed.clone(), 2);
    let now = Timestamp::from_millis(20_000);
    block_on(replacement.ensure_seeds(now)).unwrap();
    let before = record(&replacement, seed.job_id);
    assert_eq!(
        block_on(replacement.expire_job(seed.job_id, now)).unwrap(),
        ExpiryResult::Unchanged
    );
    assert_eq!(record(&replacement, seed.job_id).revision, before.revision);
    let claim = block_on(replacement.claim(seed.job_id, now)).unwrap();
    assert_eq!(
        claim.context().unwrap().checkpoint(),
        Some(b"page-7".as_slice())
    );
    assert_eq!(claim.record().scheduled_at, Timestamp::from_millis(100));
    assert_eq!(claim.record().execution_id, execution);
    assert_eq!(claim.record().generation, before.generation + 1);
    assert_eq!(claim.record().revision, before.revision + 1);
    assert!(claim.fence_high_water() > fence);
    assert_eq!(claim.record().attempts.as_ref().unwrap().attempts.get(), 1);
    block_on(replacement.apply_outcome(
        claim,
        JobOutcome::Continue {
            not_before: Timestamp::from_millis(21_000),
            checkpoint: Bytes::from_static(b"page-8"),
        },
        now,
    ))
    .unwrap();
    assert_eq!(drive(&replacement, now).counts.claimed, 0);
    let resumed = block_on(replacement.claim(seed.job_id, Timestamp::from_millis(21_000))).unwrap();
    assert_eq!(
        resumed.context().unwrap().checkpoint(),
        Some(b"page-8".as_slice())
    );
}

#[test]
fn given_registered_resident_when_claimed_at_retention_boundary_then_only_that_window_is_renewed() {
    for millis in [4_999, 5_000, 5_001] {
        let store = FakeStore::new();
        let seed = outage_seed();
        let engine = resident_system(store, seed.clone(), 1);
        block_on(engine.ensure_seeds(Timestamp::ZERO)).unwrap();
        let claim = block_on(engine.claim(seed.job_id, Timestamp::from_millis(millis))).unwrap();
        let expected = if millis < 5_000 {
            5_000
        } else {
            millis + 5_000
        };
        assert_eq!(
            claim.record().retention_deadline,
            Timestamp::from_millis(expected)
        );
    }
}

#[test]
fn given_ordinary_stable_work_after_long_outage_when_claimed_then_registration_is_required() {
    let store = FakeStore::new();
    let engine = crate::test_helper::system(store, FairnessPolicy::low_volume(), 1);
    let seed = outage_seed();
    block_on(engine.ensure_seed_raw(seed.clone(), Timestamp::ZERO)).unwrap();
    assert!(matches!(
        block_on(engine.claim(seed.job_id, Timestamp::from_millis(20_000))),
        Err(JobSystemError::LeaseConflict)
    ));
    assert_eq!(
        block_on(engine.expire_job(seed.job_id, Timestamp::from_millis(20_000))).unwrap(),
        ExpiryResult::DeadLettered
    );
}

#[test]
fn given_changed_resident_definition_after_outage_when_claimed_then_old_work_is_not_revived() {
    let store = FakeStore::new();
    let seed = outage_seed();
    let engine = resident_system(store.clone(), seed.clone(), 1);
    block_on(engine.ensure_seeds(Timestamp::ZERO)).unwrap();
    let mut changed = seed.clone();
    changed.payload = Bytes::from_static(b"different");
    let replacement = resident_system(store, changed, 2);
    assert!(matches!(
        block_on(replacement.claim(seed.job_id, Timestamp::from_millis(20_000))),
        Err(JobSystemError::LeaseConflict)
    ));
}

#[test]
fn given_explicit_resident_expiry_when_outage_reaches_it_then_expiry_is_enforced() {
    let store = FakeStore::new();
    let mut seed = outage_seed();
    seed.expires_at = Some(Timestamp::from_millis(5_000));
    let engine = resident_system(store, seed.clone(), 1);
    block_on(engine.ensure_seeds(Timestamp::ZERO)).unwrap();
    assert!(matches!(
        block_on(engine.claim(seed.job_id, Timestamp::from_millis(5_000))),
        Err(JobSystemError::LeaseConflict)
    ));
    assert_eq!(
        block_on(engine.expire_job(seed.job_id, Timestamp::from_millis(5_000))).unwrap(),
        ExpiryResult::DeadLettered
    );
}

#[test]
fn given_cancelled_or_suspended_resident_when_outage_ends_then_no_schedule_is_revived() {
    for cancel in [true, false] {
        let store = FakeStore::new();
        let seed = outage_seed();
        let engine = resident_system(store.clone(), seed.clone(), 1);
        block_on(engine.ensure_seeds(Timestamp::ZERO)).unwrap();
        if cancel {
            block_on(engine.cancel_job(seed.job_id, Timestamp::ZERO)).unwrap();
        } else {
            block_on(engine.suspend_job(seed.job_id)).unwrap();
        }
        let before = store.snapshot().unwrap();
        assert!(matches!(
            block_on(engine.claim(seed.job_id, Timestamp::from_millis(20_000))),
            Err(JobSystemError::LeaseConflict)
        ));
        assert_eq!(store.snapshot().unwrap(), before);
    }
}

#[test]
fn given_resident_retry_after_outage_when_retry_age_elapsed_then_failure_budget_is_not_reset() {
    let store = FakeStore::new();
    let seed = outage_seed();
    let engine = resident_system(store, seed.clone(), 1);
    block_on(engine.ensure_seeds(Timestamp::ZERO)).unwrap();
    let now = Timestamp::from_millis(20_000);
    let claim = block_on(engine.claim(seed.job_id, now)).unwrap();
    block_on(engine.apply_outcome(claim, retry(), now)).unwrap();
    assert!(matches!(
        block_on(engine.claim(seed.job_id, Timestamp::from_millis(25_000))),
        Err(JobSystemError::LeaseConflict)
    ));
    assert_eq!(
        block_on(engine.expire_job(seed.job_id, Timestamp::from_millis(25_000))).unwrap(),
        ExpiryResult::DeadLettered
    );
    assert!(matches!(
        block_on(engine.claim(seed.job_id, Timestamp::from_millis(30_000))),
        Err(JobSystemError::LeaseConflict)
    ));
}

#[test]
fn given_recovered_resident_when_three_attempts_fail_then_exhaustion_remains_terminal() {
    let store = FakeStore::new();
    let seed = outage_seed();
    let engine = resident_system(store, seed.clone(), 1);
    block_on(engine.ensure_seeds(Timestamp::ZERO)).unwrap();
    let mut now = Timestamp::from_millis(20_000);
    for attempt in 1..=3 {
        let claim = block_on(engine.claim(seed.job_id, now)).unwrap();
        assert_eq!(
            claim.record().attempts.as_ref().unwrap().attempts.get(),
            attempt
        );
        let outcome = block_on(engine.apply_outcome(claim, retry(), now)).unwrap();
        match outcome {
            OutcomeResult::Retried { not_before, .. } if attempt < 3 => now = not_before,
            OutcomeResult::DeadLettered { .. } if attempt == 3 => {}
            other => panic!("unexpected retry result: {other:?}"),
        }
    }
    assert!(matches!(
        block_on(engine.claim(seed.job_id, Timestamp::from_millis(40_000))),
        Err(JobSystemError::LeaseConflict)
    ));
}

#[test]
fn given_expired_resident_lease_when_outage_ends_then_failed_attempt_is_not_revived() {
    let store = FakeStore::new();
    let seed = outage_seed();
    let engine = resident_system(store, seed.clone(), 1);
    block_on(engine.ensure_seeds(Timestamp::ZERO)).unwrap();
    let _old_claim = block_on(engine.claim(seed.job_id, Timestamp::ZERO)).unwrap();
    let now = Timestamp::from_millis(20_000);
    assert!(matches!(
        block_on(engine.claim(seed.job_id, now)),
        Err(JobSystemError::LeaseConflict)
    ));
    assert_eq!(
        block_on(engine.expire_job(seed.job_id, now)).unwrap(),
        ExpiryResult::DeadLettered
    );
}

#[test]
fn given_live_recovered_lease_when_another_worker_claims_then_live_authority_is_preserved() {
    let store = FakeStore::new();
    let seed = outage_seed();
    let engine = resident_system(store.clone(), seed.clone(), 1);
    block_on(engine.ensure_seeds(Timestamp::ZERO)).unwrap();
    let now = Timestamp::from_millis(20_000);
    let first = block_on(engine.claim(seed.job_id, now)).unwrap();
    let replacement = resident_system(store, seed.clone(), 2);
    assert!(matches!(
        block_on(replacement.claim(seed.job_id, now)),
        Err(JobSystemError::LeaseConflict)
    ));
    assert_eq!(
        record(&replacement, seed.job_id).generation,
        first.record().generation
    );
}

#[test]
fn given_stale_resident_when_claim_deadline_has_elapsed_then_no_recovery_write_commits() {
    let store = FakeStore::new();
    let seed = outage_seed();
    let engine = resident_system(store.clone(), seed.clone(), 1);
    block_on(engine.ensure_seeds(Timestamp::ZERO)).unwrap();
    let record = record(&engine, seed.job_id);
    let encoded = crate::codec::encode_job_record(&record).unwrap();
    let key = crate::keys::due_key(
        engine.namespace(),
        &record.queue,
        record.scheduled_at,
        &seed.job_id,
    )
    .unwrap();
    let value = block_on(store.get(key.clone())).unwrap().unwrap();
    let now = Timestamp::from_millis(20_000);
    let before = store.snapshot().unwrap();
    let result = block_on(super::claim_record_with_capacity(
        &engine,
        super::ClaimRecordInput {
            record,
            encoded,
            route: super::ClaimRoute::Due { key, value },
            now,
            capacity: std::num::NonZeroU16::MIN,
            deadline: Some(super::ClaimDeadline {
                until: now,
                wall_now: &|| Ok(now),
            }),
        },
    ));
    assert!(matches!(result, Err(JobSystemError::LeaseConflict)));
    assert_eq!(store.snapshot().unwrap(), before);
}

#[test]
fn given_stale_resident_when_claim_reply_is_lost_then_one_recovered_attempt_is_reconciled() {
    for apply in [false, true] {
        let store = FakeStore::new();
        let seed = outage_seed();
        let engine = resident_system(store.clone(), seed.clone(), 1);
        block_on(engine.ensure_seeds(Timestamp::ZERO)).unwrap();
        store
            .queue_commit_for_key(
                crate::keys::job_key(engine.namespace(), &seed.job_id).unwrap(),
                CommitOutcome::Unknown,
                apply,
            )
            .unwrap();
        let now = Timestamp::from_millis(20_000);
        match block_on(engine.claim(seed.job_id, now)) {
            Ok(claim) => {
                assert_eq!(claim.record().attempts.as_ref().unwrap().attempts.get(), 1);
                assert!(matches!(
                    block_on(engine.claim(seed.job_id, now)),
                    Err(JobSystemError::LeaseConflict)
                ));
            }
            Err(JobSystemError::UnknownCommit) => {
                block_on(engine.recover_commits()).unwrap();
                let actual = record(&engine, seed.job_id);
                assert!(
                    actual
                        .attempts
                        .as_ref()
                        .is_none_or(|attempts| attempts.attempts.get() == 1)
                );
            }
            Err(other) => panic!("unexpected claim result: {other:?}"),
        }
    }
}

#[test]
fn given_overdue_resident_due_index_when_driver_runs_then_one_claim_finishes_without_catch_up() {
    let store = FakeStore::new();
    let seed = outage_seed();
    let engine = resident_system(store.clone(), seed.clone(), 1);
    block_on(engine.ensure_seeds(Timestamp::ZERO)).unwrap();
    let now = Timestamp::from_millis(20_000);
    let report = drive(&engine, now);
    assert_eq!(report.counts.claimed, 1);
    assert_eq!(report.counts.succeeded, 1);
    assert_eq!(report.counts.dead_lettered, 0);
    assert_eq!(drive(&engine, now).counts.claimed, 0);
    let queue = QueueName::try_new("default").unwrap();
    for key in [
        crate::keys::job_key(engine.namespace(), &seed.job_id).unwrap(),
        crate::keys::due_key(engine.namespace(), &queue, Timestamp::ZERO, &seed.job_id).unwrap(),
        crate::keys::fair_key(engine.namespace(), &queue, &seed.job_id).unwrap(),
        crate::keys::lease_key(engine.namespace(), &queue, &seed.job_id).unwrap(),
    ] {
        assert!(block_on(store.get(key)).unwrap().is_none());
    }
    let replacement = resident_system(store, seed, 2);
    block_on(replacement.ensure_seeds(now)).unwrap();
    assert_eq!(drive(&replacement, now).counts.claimed, 0);
}

#[derive(Clone, Copy)]
enum ClaimInterference {
    Claim,
    Cancel,
    CancellationMarker,
}

#[derive(Clone)]
struct ObservedClaimStore {
    inner: FakeStore,
    counts: Arc<Mutex<[usize; 4]>>,
    interference: Arc<Mutex<Option<ClaimInterference>>>,
    competing: Arc<JobSystem<FakeStore>>,
    job_id: JobId,
    now: Timestamp,
}

impl JobStore for ObservedClaimStore {
    type Error = FakeStoreError;
    fn capabilities(&self) -> StoreCapabilities {
        self.inner.capabilities()
    }
    async fn get(&self, key: StoreKey) -> Result<Option<Bytes>, Self::Error> {
        self.counts.lock().unwrap()[0] += 1;
        self.inner.get(key).await
    }
    async fn get_many(&self, keys: &[StoreKey]) -> Result<Vec<Option<Bytes>>, Self::Error> {
        self.counts.lock().unwrap()[1] += 1;
        self.inner.get_many(keys).await
    }
    async fn read_range(&self, request: RangeRequest) -> Result<RangePage, Self::Error> {
        self.counts.lock().unwrap()[2] += 1;
        self.inner.read_range(request).await
    }
    async fn transact(&self, input: &StoreTransaction) -> Result<CommitOutcome, Self::Error> {
        self.counts.lock().unwrap()[3] += 1;
        let target = crate::keys::job_key(self.competing.namespace(), &self.job_id).unwrap();
        let is_claim = input.mutations().iter().any(
            |mutation| matches!(mutation, crate::store::Mutation::Put(key, _) if *key == target),
        );
        let interference = if is_claim {
            self.interference.lock().unwrap().take()
        } else {
            None
        };
        match interference {
            Some(ClaimInterference::Claim) => {
                self.competing.claim(self.job_id, self.now).await.unwrap();
            }
            Some(ClaimInterference::Cancel) => {
                self.competing
                    .cancel_job(self.job_id, self.now)
                    .await
                    .unwrap();
            }
            Some(ClaimInterference::CancellationMarker) => {
                self.inner
                    .put_raw(
                        crate::keys::cancellation_key(self.competing.namespace(), &self.job_id)
                            .unwrap(),
                        crate::keys::cancellation_value().unwrap(),
                    )
                    .unwrap();
            }
            None => {}
        }
        self.inner.transact(input).await
    }
}

fn observed_fixture(now: Timestamp) -> (JobSystem<ObservedClaimStore>, ObservedClaimStore) {
    let inner = FakeStore::new();
    let seed = outage_seed();
    let competing = Arc::new(resident_system(inner.clone(), seed.clone(), 2));
    block_on(competing.ensure_seeds(Timestamp::ZERO)).unwrap();
    let store = ObservedClaimStore {
        inner,
        counts: Arc::new(Mutex::new([0; 4])),
        interference: Arc::new(Mutex::new(None)),
        competing,
        job_id: seed.job_id,
        now,
    };
    (resident_system(store.clone(), seed, 1), store)
}

#[test]
fn given_healthy_and_overdue_resident_when_claimed_then_native_operation_counts_match() {
    let mut observations = Vec::new();
    for millis in [0, 20_000] {
        let now = Timestamp::from_millis(millis);
        let (engine, store) = observed_fixture(now);
        block_on(engine.claim(store.job_id, now)).unwrap();
        observations.push(*store.counts.lock().unwrap());
    }
    assert_eq!(
        observations[0], observations[1],
        "get/get_many/range/transact counts"
    );
}

#[test]
fn given_overdue_resident_when_claim_or_cancel_wins_native_race_then_loser_cannot_renew() {
    let now = Timestamp::from_millis(20_000);
    for interference in [
        ClaimInterference::Claim,
        ClaimInterference::Cancel,
        ClaimInterference::CancellationMarker,
    ] {
        let (engine, store) = observed_fixture(now);
        *store.interference.lock().unwrap() = Some(interference);
        assert!(matches!(
            block_on(engine.claim(store.job_id, now)),
            Err(JobSystemError::LeaseConflict)
        ));
        let actual = record(&engine, store.job_id);
        match interference {
            ClaimInterference::Claim => {
                assert!(matches!(actual.state, JobState::Leased(_)));
                assert_eq!(actual.attempts.unwrap().attempts.get(), 1);
                assert_eq!(actual.retention_deadline, Timestamp::from_millis(25_000));
            }
            ClaimInterference::Cancel => assert!(matches!(actual.state, JobState::Cancelled)),
            ClaimInterference::CancellationMarker => {
                assert!(matches!(actual.state, JobState::Scheduled));
                assert!(actual.attempts.is_none());
                assert_eq!(actual.retention_deadline, Timestamp::from_millis(5_000));
            }
        }
    }
}
