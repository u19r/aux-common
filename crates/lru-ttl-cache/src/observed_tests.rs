use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use futures_util::poll;
use tokio::sync::Semaphore;

use crate::{
    CacheConfig, FetchingLruTtlCache, LoadUnavailable, Observed, SinceError, arc_fetch_fn,
};

type Cache = FetchingLruTtlCache<u32, Observed<usize>, &'static str>;

/// Block each read until the test releases it. The first observation can
/// predate a write even though its publication comes after that write.
fn blocked_cache(first: Instant) -> (Cache, Arc<Semaphore>, Arc<AtomicUsize>) {
    let barrier = Arc::new(Semaphore::new(0));
    let starts = Arc::new(AtomicUsize::new(0));
    let fetch = {
        let barrier = Arc::clone(&barrier);
        let starts = Arc::clone(&starts);
        arc_fetch_fn(move |_key| {
            let barrier = Arc::clone(&barrier);
            let sequence = starts.fetch_add(1, Ordering::Relaxed) + 1;
            let observed = if sequence == 1 { first } else { Instant::now() };
            async move {
                barrier.acquire().await.unwrap().forget();
                Ok(Some(Observed::from_read(sequence, observed)))
            }
        })
    };
    let cache = Cache::new(CacheConfig::new().with_fetch(fetch));
    (cache, barrier, starts)
}

#[tokio::test]
async fn given_one_old_hit_when_many_readers_require_freshness_then_only_one_spends_a_permit() {
    let minimum = Instant::now();
    let (cache, barrier, starts) = blocked_cache(minimum);
    cache.insert(1, Observed::undated(0));
    let permits = Semaphore::new(1);
    let mut requests = Vec::new();
    for _ in 0..100 {
        let mut read = Box::pin(cache.get_or_fetch_since(&1, minimum, || {
            permits.try_acquire().map_err(|_| "duplicate admission")
        }));
        assert!(poll!(&mut read).is_pending());
        requests.push(read);
    }
    assert_eq!(cache.stats().load_subscribers, 100);
    assert_eq!(starts.load(Ordering::Relaxed), 1);
    assert_eq!(permits.available_permits(), 0);
    assert_eq!(
        cache.get_or_fetch(&1).await.unwrap().unwrap().into_value(),
        0
    );
    barrier.add_permits(1);
    for read in requests {
        let observed = read.await.unwrap();
        assert_eq!(observed.started_at(), Some(minimum));
        assert_eq!(observed.into_value(), 1);
    }
    assert_eq!(permits.available_permits(), 1);
    assert_eq!(cache.stats().active_loads, 0);
    for _ in 0..10_000 {
        let hit = cache
            .get_or_fetch_since(&1, minimum, || Err::<(), _>("hit"))
            .await
            .unwrap();
        assert_eq!(*hit.value(), 1);
    }
    assert_eq!(starts.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn given_pre_write_flight_when_cutoffs_differ_then_later_waiters_share_one_successor() {
    let minimum = Instant::now();
    let old = minimum - Duration::from_millis(1);
    let (cache, barrier, starts) = blocked_cache(old);
    let mut cold = Box::pin(cache.get_or_fetch(&1));
    assert!(poll!(&mut cold).is_pending());
    let mut older = Box::pin(cache.get_or_fetch_since(&1, old, || Err::<(), _>("cold")));
    assert!(poll!(&mut older).is_pending());
    let permits = AtomicUsize::new(0);
    let mut newer = Vec::new();
    for _ in 0..100 {
        let mut read = Box::pin(cache.get_or_fetch_since(&1, minimum, || {
            permits.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }));
        assert!(poll!(&mut read).is_pending());
        newer.push(read);
    }
    barrier.add_permits(1);
    assert_eq!(cold.await.unwrap().unwrap().into_value(), 1);
    assert_eq!(older.await.unwrap().into_value(), 1);
    for read in &mut newer {
        assert!(poll!(read).is_pending());
    }
    assert_eq!(starts.load(Ordering::Relaxed), 2);
    assert_eq!(permits.load(Ordering::Relaxed), 1);
    barrier.add_permits(1);
    for read in newer {
        assert_eq!(read.await.unwrap().into_value(), 2);
    }
    assert_eq!(starts.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn given_cancelled_refresh_when_a_subscriber_takes_over_then_it_gets_the_permit() {
    let minimum = Instant::now();
    let (cache, barrier, starts) = blocked_cache(minimum);
    let permits = Semaphore::new(1);
    cache.insert(1, Observed::undated(0));
    let read = || cache.get_or_fetch_since(&1, minimum, || Ok(permits.try_acquire().unwrap()));
    let mut leader = Box::pin(read());
    let mut waiter = Box::pin(read());
    assert!(poll!(&mut leader).is_pending());
    assert!(poll!(&mut waiter).is_pending());
    assert_eq!(permits.available_permits(), 0);
    drop(leader);
    assert_eq!(permits.available_permits(), 1);
    barrier.add_permits(1);
    assert_eq!(waiter.await.unwrap().into_value(), 2);
    assert_eq!(starts.load(Ordering::Relaxed), 2);
    assert_eq!(cache.stats().load_subscribers, 0);
    assert_eq!(permits.available_permits(), 1);
}

#[tokio::test]
async fn given_active_read_when_inserting_conditionally_then_only_accepted_writes_cancel_it() {
    let minimum = Instant::now();
    let (cache, barrier, starts) = blocked_cache(minimum);
    let newer = |old: &Observed<usize>, next: &Observed<usize>| next.value() > old.value();
    assert!(cache.insert_if(1, Observed::undated(1), newer));
    let mut read = Box::pin(cache.get_or_fetch_since(&1, minimum, || Ok(())));
    assert!(poll!(&mut read).is_pending());
    assert!(!cache.insert_if(1, Observed::undated(0), newer));
    barrier.add_permits(1);
    assert_eq!(read.await.unwrap().into_value(), 1);
    assert!(cache.insert_if(1, Observed::undated(2), newer));
    let mut read = Box::pin(cache.get_or_fetch_since(&1, minimum, || Ok(())));
    assert!(poll!(&mut read).is_pending());
    assert!(cache.insert_if(1, Observed::undated(3), newer));
    assert!(matches!(read.await, Err(SinceError::Source(_))));
    assert_eq!(cache.peek(&1).unwrap().into_value(), 3);
    assert_eq!(starts.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn given_a_removed_key_when_an_observed_refresh_finishes_then_it_cannot_restore_the_key() {
    let minimum = Instant::now();
    let (cache, _barrier, _) = blocked_cache(minimum);
    cache.insert(1, Observed::undated(0));
    let mut read = Box::pin(cache.get_or_fetch_since(&1, minimum, || Ok(())));
    assert!(poll!(&mut read).is_pending());
    cache.remove(&1);
    assert!(matches!(read.await, Err(SinceError::Source(_))));
    assert!(cache.peek(&1).is_none());
}

#[tokio::test]
async fn given_old_live_value_when_refresh_is_denied_or_fails_then_only_ordinary_reads_see_it() {
    let cache = Cache::new(
        CacheConfig::new().with_fetch(arc_fetch_fn(|_| async { Err("private fetch cause") })),
    );
    cache.insert_with_ttl(1, Observed::undated(0), Duration::from_millis(100));
    let minimum = Instant::now();
    let denied = cache
        .get_or_fetch_since(&1, minimum, || Err::<(), _>("private quota"))
        .await;
    assert!(matches!(
        denied,
        Err(SinceError::RefreshDenied("private quota"))
    ));
    let failed = cache.get_or_fetch_since(&1, minimum, || Ok(())).await;
    assert!(matches!(
        failed,
        Err(SinceError::Source("private fetch cause"))
    ));
    assert_eq!(cache.peek(&1).unwrap().into_value(), 0);
    assert_eq!(cache.stats().active_loads, 0);
    let error = failed.err().unwrap();
    assert!(!format!("{error:?} {error}").contains("private"));
    tokio::time::sleep(Duration::from_millis(110)).await;
    assert!(cache.peek(&1).is_none());
}

#[tokio::test]
async fn given_no_provenance_when_a_read_finishes_then_only_a_stamped_absence_qualifies() {
    for ttl in [Duration::ZERO, Duration::from_secs(10)] {
        let minimum = Instant::now();
        let cache = FetchingLruTtlCache::new(CacheConfig::new().with_ttl(ttl).with_fetch(
            arc_fetch_fn(move |key: u32| async move {
                Ok::<_, LoadUnavailable>(match key {
                    1 => None,
                    2 => Some(Observed::undated(None)),
                    3 => Some(Observed::from_read(
                        Some(1),
                        minimum - Duration::from_millis(1),
                    )),
                    _ => Some(Observed::from_read(None, minimum)),
                })
            }),
        ));
        for key in 1..=3 {
            let result = cache
                .get_or_fetch_since(&key, minimum, || Err::<(), _>(LoadUnavailable::Full))
                .await;
            assert!(matches!(result, Err(SinceError::Unconfirmed)));
        }
        let absent = cache
            .get_or_fetch_since(&4, minimum, || Err::<(), _>(LoadUnavailable::Full))
            .await
            .unwrap();
        assert_eq!(absent.into_value(), None);
        assert_eq!(cache.peek(&4).is_some(), !ttl.is_zero());
    }
}

#[tokio::test]
async fn given_old_background_read_when_a_tagged_caller_joins_then_it_rechecks_the_stamp() {
    let minimum = Instant::now();
    let old = minimum - Duration::from_millis(1);
    let barrier = Arc::new(Semaphore::new(0));
    let source_gate = Arc::clone(&barrier);
    let starts = Arc::new(AtomicUsize::new(0));
    let source_starts = Arc::clone(&starts);
    let cache = Cache::new(
        CacheConfig::new()
            .with_fetch(arc_fetch_fn(move |_| {
                let call = source_starts.fetch_add(1, Ordering::Relaxed);
                let gate = Arc::clone(&source_gate);
                async move {
                    if call == 0 {
                        gate.acquire().await.unwrap().forget();
                        Ok(Some(Observed::from_read(1, old)))
                    } else {
                        Ok(Some(Observed::from_read(2, minimum)))
                    }
                }
            }))
            .with_refresh_ttl(Duration::from_nanos(1), |_| 0),
    );
    cache.insert(1, Observed::undated(0));
    tokio::time::timeout(Duration::from_secs(3), async {
        while starts.load(Ordering::Relaxed) == 0 {
            assert_eq!(cache.cached(&1).unwrap().into_value(), 0);
            tokio::task::yield_now().await;
        }
        let mut reader = Box::pin(cache.get_or_fetch_since(&1, minimum, || Ok(())));
        assert!(poll!(&mut reader).is_pending());
        assert_eq!(cache.stats().load_subscribers, 2);
        barrier.add_permits(1);
        assert_eq!(reader.await.unwrap().into_value(), 2);
        assert_eq!(starts.load(Ordering::Relaxed), 2);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn given_a_deadline_when_a_forced_read_times_out_then_its_lease_and_permit_are_released() {
    let minimum = Instant::now();
    let (cache, _barrier, _) = blocked_cache(minimum);
    let permits = Semaphore::new(1);
    cache.insert(1, Observed::undated(0));
    let read = cache.get_or_fetch_since(&1, minimum, || Ok(permits.try_acquire().unwrap()));
    assert!(
        tokio::time::timeout(Duration::from_millis(10), read)
            .await
            .is_err()
    );
    assert_eq!(permits.available_permits(), 1);
    assert_eq!(cache.stats().active_loads, 0);
    assert_eq!(cache.peek(&1).unwrap().into_value(), 0);
}
