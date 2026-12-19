use crate::PolicyEngine;
use axum::{extract::State, response::IntoResponse};
use jarvis_core::{HEALTH_KILL_SWITCH_BODY, HEALTH_NO_POLICY_BODY, HEALTH_OK_BODY};
use std::sync::{Arc, OnceLock};

/// Handle for the process-wide Prometheus recorder.
static METRICS_HANDLE: OnceLock<metrics_exporter_prometheus::PrometheusHandle> = OnceLock::new();

/// State gauges exported next to the existing HTTP status counter.
///
/// Names are fixed literals with no labels: no request-derived string (kill
/// switch reason, principal, approval id) ever becomes a label or a metric
/// value, so sensitive/high-cardinality data cannot reach `/metrics`.
const METRIC_KILL_SWITCH_ACTIVATED: &str = "jarvis_kill_switch_activated";
const METRIC_APPROVAL_PENDING: &str = "jarvis_approval_pending";

/// Install the Prometheus recorder exactly once per process.
///
/// Called from `main`; tests never install the global recorder so they can
/// run in parallel with other tests in the same binary. The two state gauges
/// are registered here, once, so `/metrics` renders them (at 0) even before
/// the first scrape; their values are refreshed in the `/metrics` handler.
pub fn install_metrics() -> anyhow::Result<()> {
    // Detect a second call before touching the process-global recorder: once a
    // recorder is installed, `install_recorder()?` bails out early, which made
    // the former `set(..).is_err()` warning unreachable.
    if METRICS_HANDLE.get().is_some() {
        tracing::warn!("metrics recorder already installed; keeping the first handle");
        return Ok(());
    }
    let handle = metrics_exporter_prometheus::PrometheusBuilder::new().install_recorder()?;
    // Only this function writes `METRICS_HANDLE`, after a successful install,
    // so a concurrent second caller either sees `Some` above or fails the
    // recorder install itself; the former `is_err()` branch was unreachable.
    let _ = METRICS_HANDLE.set(handle);
    metrics::describe_gauge!(
        METRIC_KILL_SWITCH_ACTIVATED,
        "Whether the policy kill switch is activated (1) or not (0)"
    );
    metrics::describe_gauge!(
        METRIC_APPROVAL_PENDING,
        "Number of approval requests currently awaiting a decision"
    );
    metrics::gauge!(METRIC_KILL_SWITCH_ACTIVATED).set(0.0);
    metrics::gauge!(METRIC_APPROVAL_PENDING).set(0.0);
    Ok(())
}

/// Refresh the state gauges just before rendering `/metrics`.
///
/// Refreshing at the scrape point (instead of in `/health` or in a single
/// request handler) keeps the values correct even when the kill switch is
/// toggled over gRPC, and keeps high-frequency health probes free of extra
/// work. Both reads are bounded and read-only: `kill_switch_status()` loads
/// atomics plus two short strings, `pending_approvals()` takes one read lock
/// over the capacity-bounded pending map. Only a 0/1 flag and a count are
/// emitted — reasons, principals and ids are never copied into the metrics.
async fn refresh_state_gauges(engine: &PolicyEngine) {
    let activated = engine.kill_switch_status().activated;
    metrics::gauge!(METRIC_KILL_SWITCH_ACTIVATED).set(if activated { 1.0 } else { 0.0 });

    let pending = engine.pending_approvals().await.len();
    metrics::gauge!(METRIC_APPROVAL_PENDING).set(pending as f64);
}

/// Count every HTTP request so `/metrics` exposes more than an empty page
/// even when the `process` feature of the exporter is disabled.
pub(super) async fn track_metrics(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let response = next.run(request).await;
    metrics::counter!(
        "jarvis_http_requests_total",
        "service" => "jarvis-policy",
        "status" => jarvis_core::status_label(response.status()),
    )
    .increment(1);
    response
}

/// Wrap one of the three fixed `/health` bodies with the stable JSON content
/// type (I64-B).
///
/// The body itself is never assembled from request data or from a serde struct:
/// it is one of the three complete literals owned by `jarvis-core`, byte for
/// byte. That lets the UI classify with an exact byte match without trimming
/// (I66-C) instead of interpreting individual JSON fields, which serde_json
/// resolves last-wins for duplicate keys. Only the status code and the fixed
/// literal are chosen here.
fn fixed_json_response(
    status: axum::http::StatusCode,
    body: &'static str,
) -> axum::response::Response {
    let mut response = (status, body).into_response();
    response.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    response
}

// I62-C / I64-B: the complete wire bodies are owned by `jarvis-core` and
// imported above, so the emit side and the UI classifier cannot drift into
// different strings or accept a rewritten shape. Both consumers pin these
// constants against their own independent wire fixtures.

/// Lightweight check that at least one configured policy source is still
/// present. `PolicyEngine` loads Cedar rules from `cedar_policy_dir` and Casbin
/// rules from `casbin_policy_path` at startup, so a file removed later is
/// exactly the "policy file missing" degradation a probe must detect.
///
/// This is a metadata-only lookup: no DB/Qdrant connection and no new
/// dependency. An empty Cedar directory is acceptable while the Casbin policy
/// file exists, because authorization stays deny-by-default in that setup
/// (the same setup used by the test engines).
fn policy_available(engine: &PolicyEngine) -> bool {
    if std::path::Path::new(&engine.config.casbin_policy_path).is_file() {
        return true;
    }
    std::fs::read_dir(&engine.config.cedar_policy_dir)
        .ok()
        .is_some_and(|entries| {
            entries.flatten().any(|entry| {
                let path = entry.path();
                path.is_file() && path.extension().and_then(|ext| ext.to_str()) == Some("cedar")
            })
        })
}

/// 200 `{"status":"ok"}` while the service is usable, otherwise 503 with one of
/// the two fixed degraded bodies. The kill switch takes precedence so an
/// operator always sees the emergency-stop state first. The normal 200 contract
/// and the `application/json` content type are unchanged for existing pollers.
pub(super) async fn health(State(engine): State<Arc<PolicyEngine>>) -> axum::response::Response {
    let (status, body) = if engine.kill_switch_status().activated {
        (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            HEALTH_KILL_SWITCH_BODY,
        )
    } else if !policy_available(&engine) {
        (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            HEALTH_NO_POLICY_BODY,
        )
    } else {
        (axum::http::StatusCode::OK, HEALTH_OK_BODY)
    };
    fixed_json_response(status, body)
}

/// Prometheus scrape endpoint. State gauges are refreshed here so the
/// exported values are current at read time (the gRPC kill-switch handlers
/// never pass through an HTTP state-change route).
pub(super) async fn metrics(State(engine): State<Arc<PolicyEngine>>) -> String {
    refresh_state_gauges(&engine).await;
    match METRICS_HANDLE.get() {
        Some(handle) => handle.render(),
        None => "# metrics recorder not installed\n".to_string(),
    }
}

/// I66-B: `jarvis_http_requests_total{status=...}` must keep body-size (413)
/// and content-type (415) rejections in their own fixed buckets. Before this
/// fix both collapsed into `other`, hiding size-limit spikes in Grafana.
/// I93-D: the mapping now lives in the shared `jarvis_core::status_label`; this
/// test keeps a local guard on the same contract for the policy service.
#[cfg(test)]
mod status_label_tests {
    use axum::http::StatusCode;

    #[test]
    fn maps_413_and_415_to_distinct_fixed_labels() {
        let too_large = StatusCode::from_u16(413).expect("valid status");
        let wrong_media_type = StatusCode::from_u16(415).expect("valid status");
        let unlisted = StatusCode::from_u16(418).expect("valid status");
        assert_eq!(jarvis_core::status_label(too_large), "413");
        assert_eq!(jarvis_core::status_label(wrong_media_type), "415");
        // Bounded vocabulary: unrelated codes must still collapse to `other`.
        assert_eq!(jarvis_core::status_label(unlisted), "other");
    }

    /// I97-D: 410 is the policy service's expired-approval outcome (no winner),
    /// distinct from the 409 winner/halt branches. It must keep its own bucket
    /// instead of collapsing into `other`, so expiry stays observable.
    #[test]
    fn maps_410_to_its_own_label() {
        let expired = StatusCode::from_u16(410).expect("valid status");
        let decided = StatusCode::from_u16(409).expect("valid status");
        assert_eq!(jarvis_core::status_label(expired), "410");
        assert_ne!(
            jarvis_core::status_label(expired),
            jarvis_core::status_label(decided)
        );
        assert_ne!(jarvis_core::status_label(expired), "other");
    }
}
