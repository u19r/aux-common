use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::Response,
};
use axum_prometheus::{AXUM_HTTP_REQUESTS_PENDING, AXUM_HTTP_REQUESTS_TOTAL, metrics};
use metrics_facade::HistogramMetric;

use crate::trace_layer::{bounded_method, bounded_operation_path};

/// When diagnostic collection defers returning the response, report the
/// duration captured when the operation produced that response.
#[derive(Clone, Copy)]
pub(crate) struct ResponseReady(pub(crate) Duration);

struct PendingRequest(metrics::Gauge);

impl Drop for PendingRequest {
    fn drop(&mut self) {
        self.0.decrement(1.0);
    }
}

pub(crate) async fn measure_request(
    State(metrics_path): State<Arc<str>>,
    request: Request,
    next: Next,
) -> Response {
    if request.uri().path() == metrics_path.as_ref() {
        return next.run(request).await;
    }

    let started = Instant::now();
    let method = bounded_method(request.method());
    let endpoint = Arc::<str>::from(bounded_operation_path(&request));
    let pending = PendingRequest(metrics::gauge!(
        AXUM_HTTP_REQUESTS_PENDING,
        "method" => method, "endpoint" => Arc::clone(&endpoint)
    ));
    pending.0.increment(1.0);
    let response = next.run(request).await;
    let elapsed = response
        .extensions()
        .get::<ResponseReady>()
        .map_or_else(|| started.elapsed(), |ready| ready.0);
    let labels = [
        metrics::Label::new("method", method),
        metrics::Label::new("endpoint", endpoint),
        metrics::Label::new("status", response.status().as_str().to_owned()),
    ];
    metrics::counter!(AXUM_HTTP_REQUESTS_TOTAL, labels.iter()).increment(1);
    metrics::histogram!(
        HistogramMetric::AxumHttpRequestsDurationMs.name(),
        labels.iter()
    )
    .record(elapsed.as_secs_f64() * 1000.0);
    response
}
