//! HTTP/REST for MCP Gateway

use crate::McpGateway;
use axum::{
    Json, Router,
    extract::State,
    response::IntoResponse,
    routing::{get, post},
};
// `INTERNAL_ERROR_MESSAGE` aliases the shared gateway failure text so HTTP,
// gRPC and the MCP surface cannot drift (R4-FIX b). The full error chain is
// logged server-side only; a 500 body must never carry paths or upstream text.
use jarvis_core::{
    BareJson, HEALTH_OK_BODY, INTERNAL_GATEWAY_ERROR_MESSAGE as INTERNAL_ERROR_MESSAGE,
};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::{StreamableHttpServerConfig, StreamableHttpService};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::{Arc, OnceLock};
use tracing::instrument;

/// Handle for the process-wide Prometheus recorder.
static METRICS_HANDLE: OnceLock<metrics_exporter_prometheus::PrometheusHandle> = OnceLock::new();

/// Install the Prometheus recorder exactly once per process.
pub fn install_metrics() -> anyhow::Result<()> {
    if METRICS_HANDLE.get().is_some() {
        tracing::warn!("metrics recorder already installed; keeping the first handle");
        return Ok(());
    }
    let handle = metrics_exporter_prometheus::PrometheusBuilder::new().install_recorder()?;
    let _ = METRICS_HANDLE.set(handle);
    Ok(())
}

#[derive(Debug, Deserialize)]
struct ExecuteToolRequest {
    tool: String,
    args: serde_json::Value,
    principal: String,
}

#[derive(Serialize, Debug)]
struct ExecuteToolResponse {
    result: serde_json::Value,
}

/// Header carrying the data-plane client token on the HTTP listener. Backed by
/// `client_token` (or its legacy `admin_token` fallback), never by the
/// administrative credential when a dedicated client token is configured.
const CLIENT_TOKEN_HEADER: &str = "x-jarvis-client-token";

/// Pre-split header, still accepted on the data plane for the migration
/// window. It is only ever compared against the data-plane credential, so it
/// does not grant any extra authority: `RegisterMcpServer` stays admin-only.
const LEGACY_ADMIN_TOKEN_HEADER: &str = "x-jarvis-admin-token";

/// Fixed wording for authorization denials, shared with the gRPC adapter so
/// both transports return the same phrase. Tool/principal names are omitted
/// as well: the caller already knows them, and interpolating backend text
/// would reopen the disclosure channel this phrase is meant to close.
pub(crate) const POLICY_DENIED_MESSAGE: &str = "request denied by policy";

pub fn router(gateway: Arc<McpGateway>) -> Router {
    // OpenCode connects to this endpoint as a remote MCP server
    // (`oauth: false`); the principal is fixed server-side.
    let mcp_server = crate::mcp_server::JarvisMcpServer::new(
        gateway.clone(),
        gateway.mcp_principal().to_string(),
    );
    let mcp_service: StreamableHttpService<
        crate::mcp_server::JarvisMcpServer,
        LocalSessionManager,
    > = StreamableHttpService::new(
        move || Ok(mcp_server.clone()),
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default().enforce_origin_validation(),
    );

    // Only the data-plane endpoints are gated. `/health`, `/metrics` and the
    // approval flow (served by jarvis-policy under its own
    // `x-jarvis-approval-token` middleware) keep their existing scope.
    let protected = Router::new()
        .route("/v1/execute", post(execute_tool))
        .nest_service("/mcp", mcp_service)
        .layer(axum::middleware::from_fn_with_state(
            gateway.clone(),
            require_client_token,
        ));

    Router::new()
        .route("/health", get(health))
        .route("/metrics", get(metrics))
        .merge(protected)
        .with_state(gateway)
        .layer(axum::middleware::from_fn(track_metrics))
}

/// Fixed-size digest comparison for the HTTP admin-token gate.
///
/// Both operands become `[u8; 32]` SHA-256 digests, so length is absorbed into
/// the digest and the XOR fold always visits exactly 32 bytes with no early
/// exit on content or length. This replaces the previous length-inclusive
/// padded XOR loop, whose iteration count depended on the input length, and
/// is equivalent to `jarvis_policy::kill_switch::constant_time_eq` and the
/// gRPC gate. The digest primitive is the shared `jarvis_core::sha256_digest`
/// (R2 / V-48), so this transport no longer hashes through `jarvis-policy`.
/// No `unsafe` code is involved and neither token value is logged.
fn fixed_size_digest_eq(a: &str, b: &str) -> bool {
    let a: [u8; 32] = jarvis_core::sha256_digest(a);
    let b: [u8; 32] = jarvis_core::sha256_digest(b);
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= *x ^ *y;
    }
    diff == 0
}

/// Optional client-token gate for the data-plane HTTP endpoints
/// (`/v1/execute` and `/mcp`).
///
/// The expected value is [`crate::config::McpGatewayConfig::data_plane_token`]:
/// `client_token` when set, else the legacy `admin_token` fallback. Keeping the
/// data plane on a separate credential means a client credential can never be
/// replayed against `RegisterMcpServer`.
///
/// When no data-plane credential is configured the listener keeps its
/// historical unauthenticated behavior so existing loopback clients keep
/// working. Unlike gRPC's administrative RPCs, the HTTP data plane is
/// deliberately *not* fail-closed when no token is configured. When a token is
/// set, callers must send the exact value in `x-jarvis-client-token`; the
/// pre-split `x-jarvis-admin-token` is still accepted for the migration
/// window. A blank or whitespace-only header is never a credential, even
/// against a blank configured value (which `load()` rejects at startup).
///
/// This gate is intentionally separate from the policy service's
/// approval-token middleware (`x-jarvis-approval-token`): the two protect
/// different hops and must not be confused.
async fn require_client_token(
    State(gateway): State<Arc<McpGateway>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Result<axum::response::Response, axum::http::StatusCode> {
    let Some(expected) = gateway.config.data_plane_token() else {
        return Ok(next.run(request).await);
    };
    // Startup validation rejects a blank configured token; this is the
    // request-time backstop for programmatically built configs.
    if expected.trim().is_empty() {
        return Err(axum::http::StatusCode::UNAUTHORIZED);
    }
    let headers = request.headers();
    let provided = [CLIENT_TOKEN_HEADER, LEGACY_ADMIN_TOKEN_HEADER]
        .iter()
        .filter_map(|header| headers.get(*header).and_then(|v| v.to_str().ok()));
    // Fixed-size digest comparison, mirroring the gRPC gate and
    // kill_switch::constant_time_eq: both operands are `[u8; 32]` SHA-256
    // digests and the XOR fold always visits 32 bytes.
    let authorized = provided.into_iter().any(|p| {
        // A blank header must not authenticate an empty expected value
        // through the digest comparison (R4-FIX a).
        if p.trim().is_empty() {
            return false;
        }
        fixed_size_digest_eq(p, expected)
    });
    if !authorized {
        return Err(axum::http::StatusCode::UNAUTHORIZED);
    }
    Ok(next.run(request).await)
}

/// Count every HTTP request so `/metrics` exposes more than an empty page.
async fn track_metrics(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let response = next.run(request).await;
    metrics::counter!(
        "jarvis_http_requests_total",
        "service" => "jarvis-mcp-gw",
        "status" => jarvis_core::status_label(response.status()),
    )
    .increment(1);
    response
}

/// I66-B: `jarvis_http_requests_total{status=...}` must keep body-size (413)
/// and content-type (415) rejections in their own fixed buckets. Before this
/// fix both collapsed into `other`, hiding size-limit spikes in Grafana.
/// I93-D: the mapping now lives in the shared `jarvis_core::status_label`; the
/// gateway previously folded 503 into `other`, hiding availability incidents.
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

    /// I93-D: a 503 must keep its own bucket instead of being rounded to
    /// `other`, so a gateway availability incident stays visible in Grafana.
    #[test]
    fn maps_503_to_its_own_label() {
        let unavailable = StatusCode::from_u16(503).expect("valid status");
        assert_eq!(jarvis_core::status_label(unavailable), "503");
    }

    /// I97-D: the shared vocabulary must expose 410 as its own bucket so an
    /// expired approval stays observable instead of collapsing to `other`.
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

/// Fixed 503 body for a gateway whose configured upstream MCP servers are not
/// registered. It mirrors `jarvis-core`'s closed health shape: the healthy body
/// is the shared `HEALTH_OK_BODY`, and a degraded answer is one complete literal
/// with `status: "degraded"` plus a fixed reason. The body is never assembled
/// from request data or upstream text, so a relay cannot turn it into a false
/// release by rewriting the wire shape.
const HEALTH_NO_UPSTREAM_BODY: &str = r#"{"status":"degraded","reason":"no_upstream"}"#;

/// Wrap one of the two fixed health bodies with the stable JSON content type
/// (same shape as `jarvis-policy::http::fixed_json_response`).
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

/// Pure status/body decision so the wire contract can be pinned in a unit test
/// without standing up a listener.
fn health_response(upstreams_ready: bool) -> axum::response::Response {
    if upstreams_ready {
        fixed_json_response(axum::http::StatusCode::OK, HEALTH_OK_BODY)
    } else {
        fixed_json_response(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            HEALTH_NO_UPSTREAM_BODY,
        )
    }
}

/// Observable upstream-registration state for this process.
///
/// A legacy/native-only deployment configures no upstreams and stays healthy.
/// When upstreams are configured, startup registers them before the listener
/// starts (`main.rs`); a registration that never happened is therefore a real
/// degraded state, not a missing capability we can silently ignore.
///
/// I101-C (a): the old probe inferred registration from *allowlisted tool
/// schemas*. That conflated two distinct states -- an upstream that did
/// register but whose tools are absent from `mcp_allowlist.toml` (registration
/// never widens the allowlist, see `gateway.rs`) was reported as permanently
/// degraded, while an unrelated registered tool could make a missing
/// configured upstream look healthy via any-match. Compare the gateway's
/// read-only registration snapshot against `config.upstreams` by name instead:
/// every configured upstream must have a live registration. The probe stays
/// read-only and never runs a tool on a health scrape.
async fn upstreams_registered(gateway: &McpGateway) -> bool {
    let configured = &gateway.config.upstreams;
    if configured.is_empty() {
        return true;
    }
    // Fast pre-check from the same snapshot contract: a shortfall already
    // fails closed before the per-name comparison below.
    if gateway.gateway.registered_server_count().await < configured.len() {
        return false;
    }
    let registered = gateway.gateway.registered_server_names().await;
    configured
        .iter()
        .all(|upstream| registered.iter().any(|name| name == &upstream.name))
}

/// 200 `{"status":"ok"}` while the gateway is usable, 503 with a fixed
/// degraded body when a configured upstream is not registered. No new endpoint
/// is added; existing pollers keep the public, token-exempt `/health` route.
async fn health(State(gateway): State<Arc<McpGateway>>) -> axum::response::Response {
    health_response(upstreams_registered(&gateway).await)
}

async fn metrics() -> String {
    match METRICS_HANDLE.get() {
        Some(handle) => handle.render(),
        None => "# metrics recorder not installed\n".to_string(),
    }
}

/// I33-B: `req` is deliberately excluded from the span. `ExecuteToolRequest`
/// derives `Debug` and its `args` carry caller payloads (file contents, URLs,
/// credentials); recording it would export those values to OTLP/Grafana.
#[instrument(skip(gateway, req))]
async fn execute_tool(
    State(gateway): State<Arc<McpGateway>>,
    req: BareJson<ExecuteToolRequest>,
) -> Result<Json<ExecuteToolResponse>, (axum::http::StatusCode, Json<Value>)> {
    // A type-mismatched body is collapsed to an empty 400 by `BareJson` before
    // this line; no `JsonRejection` detail can reach the response.
    let BareJson(Json(req)) = req;
    let result = gateway
        .execute_tool(&req.tool, req.args, &req.principal)
        .await
        .map_err(http_error)?;
    Ok(Json(ExecuteToolResponse { result }))
}

/// Reduce a caller-input failure to a fixed vocabulary of safe, static
/// phrases. Several `client_error()` messages interpolate absolute sandbox
/// paths, git stderr, egress hosts or raw URLs, so only known-static messages
/// pass through verbatim. This is the single shared helper for the HTTP, gRPC
/// and MCP surfaces; every caller must use it instead of echoing
/// `error.to_string()` into a response, so a vocabulary update cannot fork one
/// surface (I97-D).
pub(crate) fn safe_client_error_text(message: &str) -> &'static str {
    match message {
        "missing 'url' argument" => "missing 'url' argument",
        "url has no host" => "url has no host",
        "credentials in URL are not allowed" => "credentials in URL are not allowed",
        "redirect response has no Location header" => "redirect response has no Location header",
        "redirect response has an empty Location header" => {
            "redirect response has an empty Location header"
        }
        "web.fetch timed out" => "web.fetch timed out",
        "web.fetch body timed out" => "web.fetch body timed out",
        "MCP server name must not be empty" => "MCP server name must not be empty",
        "MCP server command must not be empty" => "MCP server command must not be empty",
        _ if message.starts_with("too many redirects (") => "too many redirects",
        _ if message.starts_with("file too large to read (") => "file too large to read",
        _ if message.starts_with("response too large (") => "response too large",
        _ if message.starts_with("git output too large (") => "git output too large",
        _ if message.starts_with("unsupported scheme '") => "unsupported scheme",
        _ if message.starts_with("unsupported content type:") => "unsupported content type",
        _ if message.starts_with("host '") => "host is not allowed by the egress policy",
        _ if message.starts_with("refusing to fetch non-public address") => {
            "refusing to fetch non-public address"
        }
        _ if message.contains("dns lookup") => "dns lookup failed",
        _ if message.starts_with("no native handler for tool '") => "no native handler for tool",
        _ if message.starts_with("MCP server '") => "upstream MCP server is unavailable",
        // R2 (V-114): git/path client errors that previously collapsed into the
        // generic "invalid tool arguments" default now get their own fixed,
        // distinguishable phrases. Only static prefixes are matched; the
        // interpolated path, git argument slice and git stderr are discarded
        // instead of being echoed into any caller-facing body. Generic OS
        // failures (`stat`/`read`/`read_dir`/`canonicalize <path>`) are left on
        // the default on purpose, matching the existing regression contract.
        _ if message.starts_with("git timed out") => "git timed out",
        _ if message.starts_with("git [") && message.contains("] failed: ") => "git command failed",
        _ if message.starts_with("refusing to read sensitive file:") => {
            "refusing to read a sensitive file"
        }
        _ if message.starts_with("path is a directory:") => "path is a directory",
        _ if message.starts_with("path escapes workspace:") => "path escapes workspace",
        _ => "invalid tool arguments",
    }
}

/// Build a JSON error body alongside the mapped status so callers can
/// distinguish denials (403), bad arguments (400), and internal failures.
/// Both the status and the body come from `ErrorKind`, never from the raw
/// error text (R4-FIX b): echoing `error.to_string()` leaked absolute paths
/// from the sandbox into 500 responses.
fn http_error(error: anyhow::Error) -> (axum::http::StatusCode, Json<Value>) {
    use crate::error::ErrorKind;

    let status = http_status_for(&error);
    let kind = error
        .downcast_ref::<crate::error::McpGatewayError>()
        .map(crate::error::McpGatewayError::kind)
        .unwrap_or(ErrorKind::Internal);
    let message = match kind {
        ErrorKind::ClientError => safe_client_error_text(&error.to_string()).to_string(),
        ErrorKind::Forbidden => POLICY_DENIED_MESSAGE.to_string(),
        ErrorKind::Internal => {
            let detail = format!("{error:#}");
            tracing::error!(
                error = %detail,
                "HTTP /v1/execute failed with internal gateway error"
            );
            INTERNAL_ERROR_MESSAGE.to_string()
        }
    };
    (status, Json(json!({ "error": message })))
}

/// Map an error to an HTTP status purely by its concrete type.
///
/// Unknown error types (including bare `anyhow!` values) fall back to 500.
/// This deliberately never inspects `error.to_string()`: rewording a message
/// must not change the API contract.
fn http_status_for(error: &anyhow::Error) -> axum::http::StatusCode {
    use crate::error::ErrorKind;

    let kind = error
        .downcast_ref::<crate::error::McpGatewayError>()
        .map(crate::error::McpGatewayError::kind)
        .unwrap_or(ErrorKind::Internal);
    match kind {
        ErrorKind::ClientError => axum::http::StatusCode::BAD_REQUEST,
        ErrorKind::Forbidden => axum::http::StatusCode::FORBIDDEN,
        ErrorKind::Internal => axum::http::StatusCode::INTERNAL_SERVER_ERROR,
    }
}

pub async fn serve(gateway: Arc<McpGateway>, addr: std::net::SocketAddr) -> anyhow::Result<()> {
    let app = router(gateway);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests;
