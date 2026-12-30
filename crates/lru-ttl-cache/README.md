# lru-ttl-cache

## Purpose

The `lru-ttl-cache` crate provides reusable in-memory caches with time-to-live expiration and optional async refresh behavior. It is designed to reduce duplicated cache code across services while preserving predictable expiration and concurrency behavior.

## What Is Non-Standard Here

The crate supports both plain TTL cache usage and fetching cache usage that can refresh stale entries asynchronously after a configurable threshold. This split behavior requires careful understanding of when requests block on fetch versus when background refresh is spawned.

## Architecture and Data Flow

`LruTtlCache` and `FetchingLruTtlCache` in `crates/lru-ttl-cache/src/cache.rs` share a `CacheCore` implemented in `crates/lru-ttl-cache/src/core.rs`. The core uses a mutex-protected map with per-entry access ordering. Cache hits update entry metadata without cloning keys. `CacheConfig` and `FetchingCacheConfig` define capacity/TTL/refresh settings. For fetching mode, cache lookups can return cached values immediately while scheduling background refresh work via `tokio::spawn` when refresh TTL has elapsed.

## Critical Invariants

- Cache capacity must never collapse below 1.
- Expired entries must be treated as misses and removed.
- Refresh tasks should never spawn concurrently for the same entry while one refresh is in flight.
- Fetching mode must store only successful fetch values and clear entries when fetch returns `None`.
- Cache stats must reflect hits/misses/refresh outcomes accurately.
- Fetching cache must never panic on fetch errors; errors should flow through result paths.
- Concurrent misses of one key share one fetch. When the caller that runs it is dropped, a waiting caller takes over. After eight dropped callers in a row, a waiter gets `LoadUnavailable::Cancelled`.
- An entry removed or replaced during a fetch cancels that fetch for every caller that shares it.

## Workflows

### Cache-Aside Fetch and Store

Fetching mode uses a cache-aside flow where misses trigger async fetch, and successful values are inserted with fresh timestamps. This workflow intentionally decouples fetch logic from storage internals.

### Reads after a change

For values that must sometimes be current, use `Observed<T>` and capture the
process-local instant **before** reading the authoritative source. The ordinary
TTL path stays available. A read with a minimum joins an existing load, checks
the returned observation and can start one replacement if that load was too
old. Only the leader replacing a live value takes an additional permit. Callers
supply the cutoff, deadline and admission policy.

```rust
use std::time::Instant;
use lru_ttl_cache::{CacheConfig, FetchingLruTtlCache, Observed, arc_fetch_fn};

async fn read_balance() -> Result<u64, &'static str> { Ok(42) }

async fn check() {
    let cache = FetchingLruTtlCache::new(CacheConfig::new().with_fetch(arc_fetch_fn(
        |_: u64| async {
            let started = Instant::now();
            let balance = read_balance().await?;
            Ok::<_, &'static str>(Some(Observed::from_read(balance, started)))
        },
    )));
    cache.insert(1, Observed::undated(10));
    let cutoff = Instant::now();
    let read = cache.get_or_fetch_since(&1, cutoff, || Ok(())).await;
    assert_eq!(read.unwrap().into_value(), 42);
}
```

A missing source record can be confirmed with `Some(Observed::from_read(None, start))`.
An outer `None` removes the value and never proves absence for a minimum.
`SinceError` distinguishes a source failure, a denied refresh and a result
without sufficient evidence. A source error never serves an old value to the
requesting caller. Use `insert_if` when a delayed explicit insert might replace
a more recent revision. Its comparator runs under the cache lock.

### Background Refresh-on-Read

When refresh TTL is configured, stale-but-not-expired entries can be served immediately while a background refresh task updates the value. This preserves low-latency reads while keeping data fresh.

## Error Semantics and Failure Modes

Plain cache APIs are infallible for in-memory operations. Fetching cache APIs propagate caller-defined fetch errors, and refresh errors are recorded in stats and tracing warnings without crashing the cache path.

## Observability and Debugging

Use `CacheStats` (`hits`, `misses`, `refreshes`, `refresh_errors`) to evaluate cache behavior. Debug public API and refresh flow in `crates/lru-ttl-cache/src/cache.rs`, entry lifecycle and eviction in `crates/lru-ttl-cache/src/core.rs`, and configuration wiring in `crates/lru-ttl-cache/src/config.rs`.

## Known Limits and Technical Debt

Background refresh currently relies on task spawning per refresh trigger, which is simple but can require tuning in very high-cardinality workloads.
