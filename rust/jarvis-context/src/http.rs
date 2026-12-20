//! HTTP/REST for Context Builder

use crate::ContextBuilder;
use crate::config::validation::{self, InvalidInput};
use crate::error::ContextError;
use axum::{
    Json, Router,
    extract::State,
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use jarvis_core::{
    BareJson, HEALTH_OK_BODY, JARVIS_CONTEXT_TOKEN_HEADER, MemoryEntry, UnifiedEvent,
    constant_time_eq,
};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, OnceLock};
use tracing::instrument;

/// Handle for the process-wide Prometheus recorder.
static METRICS_HANDLE: OnceLock<metrics_exporter_prometheus::PrometheusHandle> = OnceLock::new();

/// Install the Prometheus recorder exactly once per process.
pub fn install_metrics() -> anyhow::Result<()> {
    // Match policy/mcp-gw/event (2026-11-28): check before touching the global
    // recorder, otherwise `install_recorder()?` fails first and the warning
    // branch below is unreachable.
    if METRICS_HANDLE.get().is_some() {
        tracing::warn!("metrics recorder already installed; keeping the first handle");
        return Ok(());
    }
    let handle = metrics_exporter_prometheus::PrometheusBuilder::new().install_recorder()?;
    // Only this function writes the handle after a successful install.
    let _ = METRICS_HANDLE.set(handle);
    Ok(())
}

/// Terminal dead-letter decisions, counted with fixed labels only (I63-A).
///
/// Uses the same `metrics` crate as [`track_metrics`], so the counter is
/// rendered by `/metrics` next to `jarvis_http_requests_total`. No id, vector
/// value, content, endpoint or raw error text is attached — just the fixed
/// `service` and per-decision `error_kind` tokens.
pub(crate) fn record_dead_lettered_embedding() {
    metrics::counter!(
        "jarvis_dead_lettered_embeddings_total",
        "service" => "jarvis-context",
        "error_kind" => "embedding",
    )
    .increment(1);
}

/// Failed attempts to *persist* a dead-letter decision (I65-B).
///
/// Kept strictly separate from [`record_dead_lettered_embedding`]: the success
/// counter is only incremented after the outbox write succeeds, so a DB failure
/// can never inflate the number of durable terminal decisions. Labels remain
/// fixed vocabulary — no row id, payload, vector value or raw error text.
pub(crate) fn record_dead_letter_persistence_failure() {
    metrics::counter!(
        "jarvis_dead_letter_persistence_failures_total",
        "service" => "jarvis-context",
        "error_kind" => "persistence",
    )
    .increment(1);
}

/// Recoverable, non-dead-lettered outbox rows as a gauge (I63-A / I65-B).
///
/// `count` is a bare number produced by a `COUNT(*) FILTER`; only the numeric
/// value and fixed labels are exported, never a row id or payload. Since I65-B
/// this counts only rows whose durable `vector_state` is still `'pending'`;
/// retired rows are exported by [`observe_exhausted_embeddings`] instead, so a
/// poisoned backlog can no longer masquerade as recoverable work.
pub(crate) fn observe_pending_embeddings(count: i64) {
    metrics::gauge!(
        "jarvis_pending_embeddings",
        "service" => "jarvis-context",
    )
    .set(count as f64);
}

/// Rows that exhausted the reconcile retry budget as a gauge (I65-B).
///
/// These rows are retained for inspection but permanently excluded from future
/// batches. Exporting their count separately makes them distinguishable from
/// the recoverable backlog in [`observe_pending_embeddings`]. Only a bare
/// `COUNT(*)` value and fixed labels are exported.
pub(crate) fn observe_exhausted_embeddings(count: i64) {
    metrics::gauge!(
        "jarvis_exhausted_embeddings",
        "service" => "jarvis-context",
    )
    .set(count as f64);
}

#[derive(Debug, Deserialize)]
struct BuildContextRequest {
    event_id: String,
    event_type: String,
    payload: serde_json::Value,
    correlation_id: String,
}

#[derive(Serialize, Debug)]
struct BuildContextResponse {
    context: serde_json::Value,
}

#[derive(Debug, Deserialize)]
struct StoreMemoryRequest {
    /// Accepted for backwards compatibility only; deliberately ignored (I7-E).
    id: Option<String>,
    content: String,
    embedding: Vec<f32>,
    metadata: String,
    source: String,
    expires_at: Option<i64>,
}

#[derive(Debug, Serialize)]
struct StoreMemoryResponse {
    id: String,
}

/// Additive HTTP view of a memory entry (P1-1).
///
/// `score` comes from Qdrant ranking and is absent for entries that were never
/// ranked. Skipping it when `None` keeps responses byte-compatible with
/// pre-score clients; newer clients can read the key when present, while older
/// ones ignore it as an unknown field.
#[derive(Debug, Serialize)]
struct MemoryEntryResponse {
    id: uuid::Uuid,
    content: String,
    embedding: Vec<f32>,
    metadata: serde_json::Value,
    source: String,
    created_at: chrono::DateTime<chrono::Utc>,
    updated_at: chrono::DateTime<chrono::Utc>,
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    score: Option<f32>,
}

impl From<MemoryEntry> for MemoryEntryResponse {
    fn from(memory: MemoryEntry) -> Self {
        Self {
            id: memory.id,
            content: memory.content,
            embedding: memory.embedding,
            metadata: memory.metadata,
            source: memory.source,
            created_at: memory.created_at,
            updated_at: memory.updated_at,
            expires_at: memory.expires_at,
            score: memory.score,
        }
    }
}

/// Header carrying the shared admin token on the context HTTP API.
///
/// Aliased from `jarvis-core` so the HTTP gate reads the same canonical name as
/// the gRPC ingress and the event-side client; no transport-local literal.
const ADMIN_TOKEN_HEADER: &str = JARVIS_CONTEXT_TOKEN_HEADER;

/// The only route that stays public even when a token is configured.
const HEALTH_PATH: &str = "/health";

/// Middleware state for the optional admin-token gate.
///
/// Deliberately not `Debug`: the configured token must never appear in a log
/// or trace record.
#[derive(Clone)]
struct AuthState {
    token: Option<String>,
}

impl AuthState {
    fn new(token: Option<&str>) -> Self {
        Self {
            token: token
                .map(str::trim)
                .filter(|token| !token.is_empty())
                .map(str::to_owned),
        }
    }
}

/// Optional gate for the context HTTP API.
///
/// When no token is configured, the listener keeps its historical
/// unauthenticated behavior so existing loopback clients keep working. When a
/// token is configured, every route except [`HEALTH_PATH`] requires the exact
/// value in [`ADMIN_TOKEN_HEADER`]. Neither the expected nor the supplied value
/// is ever logged.
///
/// The comparison uses [`constant_time_eq`] from `jarvis-core`, the same shared
/// primitive as the gRPC ingress gate; the former transport-local copy (and
/// its stale "mirrors the gate" claim) is gone.
async fn require_admin_token(
    State(auth): State<AuthState>,
    request: axum::extract::Request,
    next: Next,
) -> Result<Response, axum::http::StatusCode> {
    let Some(expected) = auth.token.as_deref() else {
        return Ok(next.run(request).await);
    };
    if request.uri().path() == HEALTH_PATH {
        return Ok(next.run(request).await);
    }
    let provided = request
        .headers()
        .get(ADMIN_TOKEN_HEADER)
        .and_then(|value| value.to_str().ok());
    if !provided.is_some_and(|provided| constant_time_eq(provided, expected)) {
        // No token value (expected or supplied) is included in the response or
        // in any log record.
        return Err(axum::http::StatusCode::UNAUTHORIZED);
    }
    Ok(next.run(request).await)
}

#[derive(Debug, Deserialize)]
struct SearchMemoryRequest {
    query: String,
    /// Signed on the wire so a negative value reaches the shared validator and
    /// is rejected with the same bare 400 as gRPC's `InvalidArgument`, instead
    /// of being rejected by serde with a different response body.
    limit: i64,
}

/// Minimal backend surface used by the HTTP handlers.
///
/// The trait exists so the instrumented handlers can be exercised with an
/// in-memory stub in tests; production wiring uses the real [`ContextBuilder`].
#[async_trait::async_trait]
trait MemoryBackend: Send + Sync {
    async fn build(&self, event: &UnifiedEvent) -> anyhow::Result<serde_json::Value>;
    async fn store(&self, memory: MemoryEntry) -> anyhow::Result<()>;
    async fn search(&self, query: &str, limit: usize) -> anyhow::Result<Vec<MemoryEntry>>;
    /// Configured vector size used to validate an incoming embedding before it
    /// reaches Qdrant (I55-A). Kept on the backend so instrumented handlers can
    /// stay backend-agnostic and testable with a small in-memory stub.
    fn embedding_dim(&self) -> usize;
    /// Cheap liveness probe for this backend's own downstream dependencies.
    /// The default keeps in-memory test stubs healthy; the production
    /// [`ContextBuilder`] override checks PostgreSQL and Qdrant.
    async fn downstream_available(&self) -> bool {
        true
    }
}

#[async_trait::async_trait]
impl MemoryBackend for ContextBuilder {
    async fn build(&self, event: &UnifiedEvent) -> anyhow::Result<serde_json::Value> {
        ContextBuilder::build_context(self, event).await
    }

    async fn store(&self, memory: MemoryEntry) -> anyhow::Result<()> {
        ContextBuilder::store_memory(self, memory).await
    }

    async fn search(&self, query: &str, limit: usize) -> anyhow::Result<Vec<MemoryEntry>> {
        ContextBuilder::search_memory(self, query, limit).await
    }

    fn embedding_dim(&self) -> usize {
        self.config.embedding_dim
    }

    /// Both pools are declared in the crate root, so this child module can read
    /// them without touching unrelated files. A health scrape must not mutate
    /// data: taking one pooled connection and listing collections are read-only.
    async fn downstream_available(&self) -> bool {
        let pg_ok = self.pg_pool.get().await.is_ok();
        let qdrant_ok = self.qdrant_client.list_collections().await.is_ok();
        pg_ok && qdrant_ok
    }
}

pub fn router(builder: Arc<ContextBuilder>) -> Router {
    // `ContextBuilder.config` is visible here because `http` is a child module
    // of the crate root where that field is declared.
    let auth = AuthState::new(builder.config.admin_token());
    let backend: Arc<dyn MemoryBackend> = builder;
    // `/health` and `/metrics` stay public so Prometheus scraping keeps
    // working without credentials (same convention as jarvis-policy).
    let protected = Router::new()
        .route("/v1/context/build", post(build_context))
        .route("/v1/memory", post(store_memory))
        .route("/v1/memory/search", post(search_memory))
        .layer(axum::middleware::from_fn_with_state(
            auth,
            require_admin_token,
        ));
    Router::new()
        .route("/health", get(health))
        .route("/metrics", get(metrics))
        .merge(protected)
        .with_state(backend)
        .layer(axum::middleware::from_fn(track_metrics))
}

/// Count every HTTP request so `/metrics` exposes more than an empty page.
async fn track_metrics(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let response = next.run(request).await;
    metrics::counter!(
        "jarvis_http_requests_total",
        "service" => "jarvis-context",
        "status" => jarvis_core::status_label(response.status()),
    )
    .increment(1);
    response
}

/// I66-B: `jarvis_http_requests_total{status=...}` must keep body-size (413)
/// and content-type (415) rejections in their own fixed buckets. Before this
/// fix both collapsed into `other`, hiding size-limit spikes in Grafana.
/// I93-D: the mapping now lives in the shared `jarvis_core::status_label`; the
/// context service previously folded 503 into `other`, hiding availability
/// incidents such as a failed context build or memory persistence outage.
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
    /// `other`, so a context-service availability incident stays visible.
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

/// Fixed 503 body when a required store (PostgreSQL or Qdrant) is unavailable.
/// It mirrors `jarvis-core`'s closed health shape: healthy is the shared
/// `HEALTH_OK_BODY`, degraded is one complete literal with `status: "degraded"`
/// and a fixed reason. No connection string, error text or query reaches it.
const HEALTH_STORE_UNAVAILABLE_BODY: &str = r#"{"status":"degraded","reason":"store_unavailable"}"#;

/// Wrap a fixed health body with the stable JSON content type (same shape as
/// `jarvis-policy::http::fixed_json_response`).
fn fixed_json_response(status: axum::http::StatusCode, body: &'static str) -> Response {
    let mut response = (status, body).into_response();
    response.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    response
}

/// Pure status/body decision so the wire contract can be pinned without a live
/// database.
fn health_response(downstream_available: bool) -> Response {
    if downstream_available {
        fixed_json_response(axum::http::StatusCode::OK, HEALTH_OK_BODY)
    } else {
        fixed_json_response(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            HEALTH_STORE_UNAVAILABLE_BODY,
        )
    }
}

/// 200 `{"status":"ok"}` while both stores answer, otherwise 503 with a fixed
/// degraded body on the same public, token-exempt `/health`.
async fn health(State(backend): State<Arc<dyn MemoryBackend>>) -> Response {
    health_response(backend.downstream_available().await)
}

#[cfg(test)]
mod health_contract_tests {
    use super::*;
    use axum::http::StatusCode;

    struct UnhealthyBackend;

    #[async_trait::async_trait]
    impl MemoryBackend for UnhealthyBackend {
        async fn build(&self, _event: &UnifiedEvent) -> anyhow::Result<serde_json::Value> {
            Ok(serde_json::json!({"memories": []}))
        }

        async fn store(&self, _memory: MemoryEntry) -> anyhow::Result<()> {
            Ok(())
        }

        async fn search(&self, _query: &str, _limit: usize) -> anyhow::Result<Vec<MemoryEntry>> {
            Ok(Vec::new())
        }

        fn embedding_dim(&self) -> usize {
            3
        }

        async fn downstream_available(&self) -> bool {
            false
        }
    }

    /// I99-C: the healthy wire body is the shared `jarvis-core` literal and a
    /// degraded answer is a 503 with one complete fixed body.
    #[tokio::test]
    async fn health_uses_core_ok_body_and_fixed_503_degraded_body() {
        let ok = health_response(true);
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(
            ok.headers()
                .get(axum::http::header::CONTENT_TYPE)
                .expect("content type"),
            "application/json"
        );
        let bytes = axum::body::to_bytes(ok.into_body(), usize::MAX)
            .await
            .expect("ok body bytes");
        assert_eq!(bytes.as_ref(), HEALTH_OK_BODY.as_bytes());

        let degraded = health_response(false);
        assert_eq!(degraded.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(degraded.into_body(), usize::MAX)
            .await
            .expect("degraded body bytes");
        assert_eq!(bytes.as_ref(), HEALTH_STORE_UNAVAILABLE_BODY.as_bytes());
        let value: serde_json::Value =
            serde_json::from_slice(&bytes).expect("degraded body is JSON");
        assert_eq!(value["status"], jarvis_core::HEALTH_STATUS_DEGRADED);
        assert_eq!(value["reason"], "store_unavailable");
    }

    /// I99-C: the handler itself must consult the backend probe, not just the
    /// pure decision helper. The stub is local and touches no real service.
    #[tokio::test]
    async fn health_handler_fails_closed_for_unavailable_backend() {
        let backend: Arc<dyn MemoryBackend> = Arc::new(UnhealthyBackend);
        let response = health(State(backend)).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body bytes");
        assert_eq!(bytes.as_ref(), HEALTH_STORE_UNAVAILABLE_BODY.as_bytes());
    }
}

async fn metrics() -> String {
    match METRICS_HANDLE.get() {
        Some(handle) => handle.render(),
        None => "# metrics recorder not installed\n".to_string(),
    }
}

/// Reduce an internal error to a fixed-vocabulary category safe for logging.
///
/// Mirrors `grpc.rs::error_kind`: `ContextError`'s `Display` can embed database
/// URLs and SQL, Qdrant endpoints and responses, PII payloads, and config
/// paths. Only the variant token is logged; the error text is neither echoed to
/// the client nor written to any log record. Keeping both transports on the
/// same seven tokens makes journald/OTLP output uniform across HTTP and gRPC.
fn error_kind(err: &anyhow::Error) -> &'static str {
    match err.downcast_ref::<ContextError>() {
        Some(ContextError::Database(_)) => "database",
        Some(ContextError::Qdrant(_)) => "qdrant",
        Some(ContextError::Pii(_)) => "pii",
        Some(ContextError::Config(_)) => "config",
        Some(ContextError::Grpc(_)) => "grpc",
        Some(ContextError::Serialization(_)) => "serialization",
        None => "other",
    }
}

/// Preserve an internal failure in the server log using fixed vocabulary only,
/// then return the unchanged bare-500 contract (no error body).
///
/// `anyhow`'s `{err:#}` chain is deliberately never formatted here: it can carry
/// DB URLs/SQL, Qdrant endpoints, config paths and PII bodies straight into
/// journald -> otelcol -> OTLP/Grafana. The request is not passed in either, so
/// neither the chain nor the payload can reach this log record.
fn log_internal_error<T>(
    result: anyhow::Result<T>,
    op: &'static str,
) -> Result<T, axum::http::StatusCode> {
    result.map_err(|err| {
        // Defense-in-depth: the core store re-checks required fields and may
        // surface an `InvalidInput`. It is a client error, not an internal
        // failure, so keep the same bare-400 contract as ingress validation.
        if let Some(invalid) = err.downcast_ref::<InvalidInput>() {
            return reject_invalid_input(invalid.field);
        }
        tracing::error!(
            operation = op,
            error_kind = error_kind(&err),
            "internal error"
        );
        axum::http::StatusCode::INTERNAL_SERVER_ERROR
    })
}

/// Reject client input that used to collapse to a default value (I53-C).
///
/// A malformed `metadata` or `event_id` previously became an empty JSON value
/// / a fresh UUID via `unwrap_or_default()` / `new_v4()`, so the caller received
/// 200 while the service stored or searched something other than what was sent.
/// Input failures are now fail-closed at the boundary.
///
/// Only the static `field` label chosen at the call site is logged — together
/// with the fixed `invalid_input` category — so the offending bytes never enter
/// journald/OTLP, and no error body is returned to the caller (bare 400). This
/// mirrors the Round-49 no-leak policy used by [`log_internal_error`].
fn reject_invalid_input(field: &'static str) -> axum::http::StatusCode {
    // The log record itself is shared with the gRPC ingress so both transports
    // emit the identical fixed vocabulary for the same rejected input.
    validation::log_invalid_input(field);
    axum::http::StatusCode::BAD_REQUEST
}

// HTTP body extraction uses `jarvis_core::BareJson` (I61-A). The shared
// extractor keeps the fixed-vocabulary rejection log and the bare-status
// contract, and additionally distinguishes a missing Content-Type (415) and an
// oversized body (413) from wrong types / bad syntax (400). Keeping one
// implementation means all four services report the same rejection semantics.

#[instrument(skip(builder, req))]
async fn build_context(
    State(builder): State<Arc<dyn MemoryBackend>>,
    req: BareJson<BuildContextRequest>,
) -> Result<Json<BuildContextResponse>, axum::http::StatusCode> {
    // A type-mismatched body was already rejected with a bare 400 by the shared
    // `BareJson` (I61-A); only deserialized data reaches the handler.
    let BareJson(Json(body)) = req;
    // I53-C: a malformed event id must not be silently replaced with a fresh
    // UUID — the caller would receive 200 while the event carried an id they
    // never asked for. Reject with a bare 400 instead.
    let id = uuid::Uuid::parse_str(&body.event_id).map_err(|_| reject_invalid_input("event_id"))?;
    // C90-R2-01: bound the previously unbounded event fields through the shared
    // validator. Each failure maps to the same bare 400 / fixed field label as
    // every other `InvalidInput`; the offending bytes never reach the response.
    validation::validate_payload_value(&body.payload)
        .map_err(|invalid| reject_invalid_input(invalid.field))?;
    validation::validate_event_type(&body.event_type)
        .map_err(|invalid| reject_invalid_input(invalid.field))?;
    validation::validate_correlation_id(&body.correlation_id)
        .map_err(|invalid| reject_invalid_input(invalid.field))?;
    let event = UnifiedEvent {
        id,
        source: jarvis_core::EventSource::Manual,
        event_type: body.event_type,
        payload: body.payload,
        timestamp: chrono::Utc::now(),
        correlation_id: body.correlation_id,
    };
    let context = log_internal_error(builder.build(&event).await, "build_context")?;
    Ok(Json(BuildContextResponse { context }))
}

/// Build the entry to persist together with the response describing it.
///
/// `builder::store_memory` performs `ON CONFLICT (id) DO UPDATE`, so honoring a
/// client-supplied `id` would let any caller overwrite an existing memory
/// (I7-E). Always mint a fresh server-side UUID, ignore `req.id`, and hand the
/// generated id back so the caller can reference the new record. Every other
/// field keeps its previous handling.
fn prepare_store_memory(
    req: StoreMemoryRequest,
    embedding_dim: usize,
) -> Result<(MemoryEntry, StoreMemoryResponse), axum::http::StatusCode> {
    // I7-E: consumed and discarded so the ignore is explicit in code, not just
    // in the docs above.
    let _ignored_client_id = req.id;
    // I53-C / I55-A: all required-field checks (metadata must be an object,
    // embedding length must match the configured dimension, and a positive
    // out-of-range expires_at must be rejected) live in the shared validator.
    // Boundary note: this is *not* the additive-field path — event
    // `source`/`timestamp` and ranked `score` still degrade when absent.
    let memory = validation::prepare_memory(
        req.content,
        req.embedding,
        &req.metadata,
        req.source,
        req.expires_at.unwrap_or(0),
        embedding_dim,
    )
    .map_err(|invalid| reject_invalid_input(invalid.field))?;
    let response = StoreMemoryResponse {
        id: memory.id.to_string(),
    };
    Ok((memory, response))
}

#[instrument(skip(builder, req))]
async fn store_memory(
    State(builder): State<Arc<dyn MemoryBackend>>,
    req: BareJson<StoreMemoryRequest>,
) -> Result<Json<StoreMemoryResponse>, axum::http::StatusCode> {
    let BareJson(Json(body)) = req;
    let (memory, response) = prepare_store_memory(body, builder.embedding_dim())?;
    log_internal_error(builder.store(memory).await, "store_memory")?;
    Ok(Json(response))
}

#[instrument(skip(builder, req))]
async fn search_memory(
    State(builder): State<Arc<dyn MemoryBackend>>,
    req: BareJson<SearchMemoryRequest>,
) -> Result<Json<Vec<MemoryEntryResponse>>, axum::http::StatusCode> {
    let BareJson(Json(body)) = req;
    // C90-R2-01: bound the query string before it reaches the store/embedding
    // path; over-limit input maps to the same bare 400 as every `InvalidInput`.
    validation::validate_query(&body.query)
        .map_err(|invalid| reject_invalid_input(invalid.field))?;
    // I55-A: the signed wire value is widened/try_from-checked by the shared
    // validator, so a negative or oversized limit yields the same bare 400 as
    // gRPC's InvalidArgument and never reaches the over-fetch/Qdrant path.
    // A wrong JSON type (e.g. limit:"abc") never reaches here: the shared
    // `BareJson` already returned the same bare 400 (I61-A).
    let limit = validation::validate_search_limit(body.limit)
        .map_err(|invalid| reject_invalid_input(invalid.field))?;
    let memories = log_internal_error(builder.search(&body.query, limit).await, "search_memory")?;
    Ok(Json(
        memories
            .into_iter()
            .map(MemoryEntryResponse::from)
            .collect(),
    ))
}

pub async fn serve(builder: Arc<ContextBuilder>, addr: std::net::SocketAddr) -> anyhow::Result<()> {
    let app = router(builder);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests;
