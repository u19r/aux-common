use super::{CacheCore, CacheExpiration, EntryState};

#[test]
fn given_a_large_cache_when_sparse_then_bucket_storage_tracks_resident_entries() {
    let cache = CacheCore::<u32, u32>::new(8_192, CacheExpiration::Never, None);
    assert_eq!(cache.lock_inner().entries.capacity(), 0);
    cache.insert(1, 42);
    assert!(cache.lock_inner().entries.capacity() < 8_192);
    let reader = cache.clone();
    assert!(matches!(reader.inspect_entry(&1), EntryState::Fresh(_)));
    assert_eq!(cache.stats().hits, 1);
}
