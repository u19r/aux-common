use std::{hash::Hash, sync::Arc, time::Instant};

use crate::{
    LoadUnavailable, Observed, SharedLoad, SharedLoadError, SinceError,
    cache_load::{LoadIntent, LoadPreparation, LoadPublication},
    config::{CacheConfig, InvalidationFn},
    constants::{MAX_LOAD_KEYS, MAX_LOAD_LEADERS, MAX_LOAD_WAITERS},
    core::{CacheCore, EntryState},
    fetch::FetchFn,
};

// Refresh jobs retain loading/publication state, never their execution owner.
pub(super) struct CacheLoader<K, V, E> {
    pub(super) core: CacheCore<K, V>,
    pub(super) fetch: FetchFn<K, V, E>,
    pub(super) loads: Arc<SharedLoad<K, Option<V>, E>>,
}

impl<K, V, E> Clone for CacheLoader<K, V, E>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
    E: Send + 'static,
{
    fn clone(&self) -> Self {
        Self {
            core: self.core.clone(),
            fetch: Arc::clone(&self.fetch),
            loads: Arc::clone(&self.loads),
        }
    }
}

impl<K, V, E> CacheLoader<K, V, E>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
    E: Clone + From<LoadUnavailable> + Send + Sync + 'static,
{
    pub(super) fn new(
        config: CacheConfig<K, V>,
        fetch: FetchFn<K, V, E>,
        invalidation: Option<InvalidationFn<K>>,
    ) -> Self {
        Self {
            core: CacheCore::new(config.capacity, config.expiration, invalidation),
            fetch,
            loads: Arc::new(SharedLoad::new(
                config.capacity.min(MAX_LOAD_KEYS),
                MAX_LOAD_WAITERS,
            )),
        }
    }

    pub(super) async fn fetch_and_store(&self, key: &K) -> Result<Option<V>, E> {
        if self.core.is_disabled() {
            return (self.fetch)(key.clone()).await;
        }
        self.fetch_shared(key, LoadIntent::Cold).await
    }

    /// Joins the active load of `key` or leads a new one. A leader whose
    /// caller went away takes no other caller with it: its waiters try again
    /// and one of them leads. An invalidated load is a result that every
    /// waiter shares, because its value can no longer be trusted.
    pub(super) async fn fetch_shared(
        &self,
        key: &K,
        intent: LoadIntent<V>,
    ) -> Result<Option<V>, E> {
        for _ in 0..MAX_LOAD_LEADERS {
            let load = || self.fetch_and_publish(key, self.core.prepare_load(key, intent.clone()));
            match self.loads.fetch(key, load).await {
                Err(SharedLoadError::Cancelled) => {}
                outcome => return outcome.map_err(SharedLoadError::into_owned),
            }
        }
        Err(LoadUnavailable::Cancelled.into())
    }

    async fn fetch_and_publish(
        &self,
        key: &K,
        preparation: LoadPreparation<K, V>,
    ) -> Result<Option<V>, E> {
        let load = match preparation {
            LoadPreparation::Cached(value) => return Ok(Some(value)),
            LoadPreparation::Cancelled => return Err(LoadUnavailable::Cancelled.into()),
            LoadPreparation::Fetch(load) => load,
        };
        let result = tokio::select! {
            biased;
            _ = load.cancelled() => return Err(LoadUnavailable::Cancelled.into()),
            result = (self.fetch)(key.clone()) => result?,
        };
        match load.publish(result.clone()) {
            LoadPublication::Stored | LoadPublication::NotRetained => Ok(result),
            LoadPublication::Cancelled => Err(LoadUnavailable::Cancelled.into()),
        }
    }
}

impl<K, T, E> CacheLoader<K, Observed<T>, E>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    T: Clone + Send + Sync + 'static,
    E: Clone + From<LoadUnavailable> + Send + Sync + 'static,
{
    pub(super) async fn fetch_since<P: Send>(
        &self,
        key: &K,
        minimum: Instant,
        admit_refresh: impl FnOnce() -> Result<P, E> + Send,
    ) -> Result<Observed<T>, SinceError<E>> {
        if self.core.is_disabled() {
            return (self.fetch)(key.clone())
                .await
                .map_err(SinceError::Source)?
                .filter(|value| value.meets(minimum))
                .ok_or(SinceError::Unconfirmed);
        }

        // A caller can wait out one older result and lead at most one actual
        // source read. Leader cancellations share the same bounded attempt
        // budget.
        let mut admission = Some(admit_refresh);
        let mut rechecked = false;
        for _ in 0..MAX_LOAD_LEADERS {
            let intent = match self.core.inspect_entry(key) {
                EntryState::Fresh(entry) if entry.value().meets(minimum) => {
                    return Ok(entry.value().clone());
                }
                EntryState::Fresh(entry) => LoadIntent::Refresh(entry),
                EntryState::Expired | EntryState::Missing | EntryState::Stale(_) => {
                    LoadIntent::Cold
                }
            };
            let outcome = self
                .loads
                .fetch_admitted(key, || async {
                    let replacing = matches!(intent, LoadIntent::Refresh(_));
                    let load = match self.core.prepare_load(key, intent) {
                        LoadPreparation::Cached(value) => return Ok(Ok(Some(value))),
                        LoadPreparation::Cancelled => return Err(SinceError::Unconfirmed),
                        prepared @ LoadPreparation::Fetch(_) => prepared,
                    };
                    let admit = admission.take().ok_or(SinceError::Unconfirmed)?;
                    let _permit = if replacing {
                        Some(admit().map_err(SinceError::RefreshDenied)?)
                    } else {
                        None
                    };
                    Ok(self.fetch_and_publish(key, load).await)
                })
                .await;
            match outcome {
                Err(SharedLoadError::Cancelled) => continue,
                Err(error) => return Err(SinceError::Source(error.into_owned())),
                Ok(Err(SinceError::Unconfirmed)) => continue,
                Ok(Err(error)) => return Err(error),
                Ok(Ok(Some(value))) if value.meets(minimum) => return Ok(value),
                Ok(Ok(_)) if rechecked || admission.is_none() => {
                    return Err(SinceError::Unconfirmed);
                }
                Ok(Ok(_)) => rechecked = true,
            }
        }
        Err(SinceError::Source(LoadUnavailable::Cancelled.into()))
    }
}
