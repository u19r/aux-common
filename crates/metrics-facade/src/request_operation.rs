use std::{future::Future, sync::Arc};

use crate::constants::{MAX_METRIC_LABEL_VALUE_BYTES, UNMATCHED_REQUEST_OPERATION};
#[cfg(feature = "request-cost")]
use crate::{
    HistogramMetric,
    constants::{LABEL_API_OPERATION, LABEL_STORAGE_OPERATION},
};

#[cfg(feature = "request-cost")]
tokio::task_local! {
    static REQUEST_OPERATION: Arc<str>;
}

/// A router-owned method and matched path template, scoped to one request
/// future. This context deliberately does not join request-cost or worker
/// propagation.
pub struct RequestOperation(Arc<str>);

impl From<&str> for RequestOperation {
    fn from(operation: &str) -> Self {
        let operation = if operation.is_empty() || operation.len() > MAX_METRIC_LABEL_VALUE_BYTES {
            UNMATCHED_REQUEST_OPERATION
        } else {
            operation
        };
        Self(Arc::from(operation))
    }
}

impl RequestOperation {
    /// Return the active method and template without copying their bytes.
    #[cfg(feature = "request-cost")]
    #[must_use]
    pub fn current() -> Option<Arc<str>> {
        REQUEST_OPERATION.try_with(Arc::clone).ok()
    }

    /// Attribute both synchronous service dispatch and future polls. Neither
    /// the enclosing task nor other work on the executor inherits the label.
    #[cfg(feature = "request-cost")]
    pub fn scope_call<F: Future>(
        self,
        call: impl FnOnce() -> F,
    ) -> tokio::task::futures::TaskLocalFuture<Arc<str>, F> {
        let future = REQUEST_OPERATION.sync_scope(Arc::clone(&self.0), call);
        REQUEST_OPERATION.scope(self.0, future)
    }

    pub async fn scope<F: Future>(self, future: F) -> F::Output {
        #[cfg(feature = "request-cost")]
        {
            REQUEST_OPERATION.scope(self.0, future).await
        }
        #[cfg(not(feature = "request-cost"))]
        {
            let _ = self.0;
            future.await
        }
    }
}

/// Capture the metric for a request-owned provider call before native handoff.
/// The returned handle can record its completion without propagating request
/// context. Calls outside a route have a separate bounded series so that
/// background work cannot be mistaken for a request with no storage calls.
pub fn request_storage_operation_histogram(operation: &'static str) -> metrics::Histogram {
    #[cfg(feature = "request-cost")]
    {
        // A Key takes ownership of its labels. Reuse just the empty pair
        // buffer, never the route, recorder or histogram handle.
        thread_local! {
            static LABELS: std::cell::Cell<Vec<metrics::Label>> = const { std::cell::Cell::new(Vec::new()) };
        }
        static METADATA: metrics::Metadata<'static> =
            metrics::Metadata::new(module_path!(), metrics::Level::INFO, Some(module_path!()));
        let mut labels = LABELS.try_with(std::cell::Cell::take).unwrap_or_default();
        labels.reserve_exact(2);
        let api = REQUEST_OPERATION
            .try_with(|route| metrics::Label::new(LABEL_API_OPERATION, Arc::clone(route)))
            .unwrap_or_else(|_| {
                metrics::Label::from_static_parts(LABEL_API_OPERATION, "unattributed")
            });
        labels.push(api);
        labels.push(metrics::Label::from_static_parts(
            LABEL_STORAGE_OPERATION,
            operation,
        ));
        let key = metrics::Key::from_parts(
            HistogramMetric::HttpStorageOperationDurationMs.name(),
            labels,
        );
        let histogram =
            metrics::with_recorder(|recorder| recorder.register_histogram(&key, &METADATA));
        let (_, mut labels) = key.into_parts();
        labels.clear();
        let _ = LABELS.try_with(|slot| slot.set(labels));
        histogram
    }
    #[cfg(not(feature = "request-cost"))]
    {
        let _ = operation;
        metrics::Histogram::noop()
    }
}
