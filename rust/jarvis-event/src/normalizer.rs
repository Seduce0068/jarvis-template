//! Event normalization core

use crate::ports::{ContextProvider, PolicyGate};
use anyhow::Result;
use axum::{
    Json, Router,
    body::{Body, HttpBody as _, to_bytes},
    extract::{Request, State},
    http::{HeaderMap, Method, StatusCode, header::CONTENT_LENGTH},
    middleware::Next,
    response::Response,
    routing::post,
};
use hmac::{Hmac, Mac};
use jarvis_core::{BareJson, EventSource, UnifiedEvent};
use serde_json::Value;
use sha2::Sha256;
use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tracing::{info, instrument};

/// Capacity of the bounded event channel. Producers never block: a full
/// queue is reported to the caller instead (see [`submit_event`]).
const EVENT_CHANNEL_CAPACITY: usize = 1024;

/// Non-blocking submission to the bounded event channel.
///
/// Returns `503 SERVICE UNAVAILABLE` when the queue is full or the receiver
/// is gone, so request/response ingress (the 8085 webhooks and `/v1/events`)
/// can ask the sender to retry instead of acknowledging a lost event. Only
/// event metadata is logged, never the payload.
pub(crate) fn submit_event(
    sender: &mpsc::Sender<UnifiedEvent>,
    event: UnifiedEvent,
) -> std::result::Result<(), StatusCode> {
    match sender.try_send(event) {
        Ok(()) => Ok(()),
        Err(mpsc::error::TrySendError::Full(event)) => {
            tracing::warn!(
                event_type = %event.event_type,
                source = %event.source,
                capacity = EVENT_CHANNEL_CAPACITY,
                "event channel full; rejecting event"
            );
            Err(StatusCode::SERVICE_UNAVAILABLE)
        }
        Err(mpsc::error::TrySendError::Closed(event)) => {
            tracing::warn!(
                event_type = %event.event_type,
                source = %event.source,
                "event channel closed; rejecting event"
            );
            Err(StatusCode::SERVICE_UNAVAILABLE)
        }
    }
}

/// Shedding wrapper for producers without a response channel.
///
/// The Home Assistant listener bridge in `sources.rs` cannot ask Home Assistant
/// to retry, so a rejected event (already logged by [`submit_event`]) is
/// dropped here.
pub(crate) fn try_emit_event(sender: &mpsc::Sender<UnifiedEvent>, event: UnifiedEvent) {
    let _ = submit_event(sender, event);
}

/// Fixed-vocabulary classification of a failed event-processing chain.
///
/// `anyhow`'s `Display` / `{:#}` can carry context-provider URLs, Qdrant
/// endpoints, policy details and raw event payloads straight into the tracing
/// pipeline. Only the static token below is logged; the error text itself is
/// never formatted, so a nested context layer cannot smuggle data into OTLP.
fn error_kind(err: &anyhow::Error) -> &'static str {
    if let Some(event_error) = err.downcast_ref::<crate::error::EventError>() {
        return match event_error {
            crate::error::EventError::HomeAssistant(_) => "home_assistant",
            crate::error::EventError::AndroidMcp(_) => "android_mcp",
            crate::error::EventError::Context(_) => "context",
            crate::error::EventError::Config(_) => "config",
            crate::error::EventError::Grpc(_) => "grpc",
            crate::error::EventError::Serialization(_) => "serialization",
            crate::error::EventError::Http(_) => "http",
        };
    }
    if err
        .downcast_ref::<jarvis_context::error::ContextError>()
        .is_some()
    {
        return "context";
    }
    "other"
}

/// Emit the single fixed-vocabulary failure record for a processing error.
fn log_processing_failure(event: &UnifiedEvent, err: &anyhow::Error) {
    tracing::error!(
        event_id = %event.id,
        correlation_id = %event.correlation_id,
        error_kind = error_kind(err),
        "event processing failed"
    );
}

pub struct Normalizer {
    config: crate::config::EventConfig,
    event_tx: mpsc::Sender<UnifiedEvent>,
}

impl Normalizer {
    pub async fn new(
        config: crate::config::EventConfig,
        policy_gate: Arc<dyn PolicyGate>,
        opencode: Arc<crate::opencode::OpenCodeClient>,
        context_provider: Arc<dyn ContextProvider>,
    ) -> Result<Self> {
        let (event_tx, mut event_rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);

        let normalizer = Self {
            config: config.clone(),
            event_tx,
        };

        tokio::spawn(async move {
            while let Some(event) = event_rx.recv().await {
                if let Err(e) =
                    Self::process_event(&context_provider, &policy_gate, &opencode, &event).await
                {
                    // Log correlation identifiers and a fixed error class only:
                    // neither the anyhow chain nor the event payload may reach
                    // journald -> otelcol -> OTLP/Grafana.
                    log_processing_failure(&event, &e);
                }
            }
        });

        Ok(normalizer)
    }

    /// Submit an event for processing without blocking.
    ///
    /// Returns 503 when the bounded channel is full or closed; see
    /// [`submit_event`]. Producers that cannot retry (the Home Assistant
    /// listener bridge) use [`try_emit_event`], which sheds instead.
    pub fn emit(&self, event: UnifiedEvent) -> std::result::Result<(), StatusCode> {
        submit_event(&self.event_tx, event)
    }

    /// Clone of the bounded channel sender used to submit events for
    /// processing. Submission is non-blocking; see [`try_emit_event`].
    pub fn event_sender(&self) -> mpsc::Sender<UnifiedEvent> {
        self.event_tx.clone()
    }

    /// Test-only constructor that avoids the client dependencies required by
    /// [`Normalizer::new`] while exercising the real `emit` path.
    #[cfg(test)]
    fn with_event_tx(event_tx: mpsc::Sender<UnifiedEvent>) -> Self {
        Self {
            config: crate::config::EventConfig::default(),
            event_tx,
        }
    }

    /// Policy-gated hand-off of a normalized event to the OpenCode agent.
    ///
    /// Context building and the authorization check go through the
    /// [`ContextProvider`] / [`PolicyGate`] ports; the default adapters delegate
    /// to `jarvis-context` and `jarvis-policy` without changing behaviour.
    ///
    /// The gate is `auto_respond` on resource `event:<type>` for the `jarvis`
    /// principal (role `agent` in the shipped Casbin policy, which grants
    /// nothing by default). Grant an event type with:
    ///
    /// ```text
    /// p, agent, event:<type>, auto_respond
    /// ```
    ///
    /// Forwarded events run through OpenCode; every tool call the agent makes
    /// is re-authorized by the MCP gateway before it executes.
    async fn process_event(
        context_provider: &Arc<dyn ContextProvider>,
        policy_gate: &Arc<dyn PolicyGate>,
        opencode: &crate::opencode::OpenCodeClient,
        event: &UnifiedEvent,
    ) -> Result<()> {
        info!(
            "Processing event: {} from {:?}",
            event.event_type, event.source
        );

        // Build context from the injected port (the default adapter delegates
        // to jarvis-context, which applies PII filtering).
        let context = context_provider.build_context(event).await?;

        // Check policy for automated response
        let resource = format!("event:{}", event.event_type);
        // `is_allowed` fails closed (returns false on transport errors), so
        // there is no `?` here: an unreachable policy service must not
        // forward the event.
        let should_act = policy_gate
            .is_allowed("jarvis", "auto_respond", &resource, &context)
            .await;

        if !should_act {
            tracing::debug!(
                event_type = %event.event_type,
                "auto_respond not granted; event not forwarded to the agent"
            );
            return Ok(());
        }

        // Hand the event to the agent runtime; tool execution stays behind
        // the MCP gateway and its policy enforcement.
        opencode.dispatch(event, &context).await?;
        Ok(())
    }

    pub async fn start_webhook_server(this: Arc<Self>) -> Result<()> {
        let app = webhook_router(this.clone(), WebhookAuth::from_process());

        let listener = tokio::net::TcpListener::bind(&this.config.webhook_addr).await?;
        info!("Webhook server listening on {}", this.config.webhook_addr);
        axum::serve(listener, app).await?;
        Ok(())
    }
}

/// Worst-case webhook body the gate will buffer. Deliberately equal to axum's
/// `DEFAULT_LIMIT`: the gate must not widen what the handlers accept.
const WEBHOOK_BODY_LIMIT: usize = 2 * 1024 * 1024;

/// Accepted clock skew for `x-jarvis-event-timestamp`, in seconds.
const WEBHOOK_TIMESTAMP_SKEW_SECS: i64 = 300;

/// Upper bound on a delivery id.
const WEBHOOK_DELIVERY_MAX_LEN: usize = 128;

/// How long an accepted delivery id stays in the replay table.
/// Strictly larger than `2 * WEBHOOK_TIMESTAMP_SKEW_SECS` (600s) so a signed
/// delivery at the future-skew edge cannot age out of the replay table while
/// its timestamp is still accepted as fresh.
const WEBHOOK_REPLAY_WINDOW: Duration = Duration::from_secs(660);

/// Hard cap on the replay table so signed traffic cannot grow it without bound.
const WEBHOOK_REPLAY_CAPACITY: usize = 4096;

#[derive(Debug, Default)]
struct ReplayTable {
    order: VecDeque<(Instant, String)>,
    seen: HashSet<String>,
}

impl ReplayTable {
    fn len(&self) -> usize {
        self.seen.len()
    }

    fn contains(&self, delivery: &str) -> bool {
        self.seen.contains(delivery)
    }

    fn purge_expired(&mut self, now: Instant) {
        while let Some((at, _)) = self.order.front() {
            if now.duration_since(*at) >= WEBHOOK_REPLAY_WINDOW {
                if let Some((_, expired)) = self.order.pop_front() {
                    self.seen.remove(&expired);
                }
            } else {
                break;
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeliveryOutcome {
    Accepted,
    Replayed,
    CapacityExhausted,
}

/// Authentication and replay-protection state for the 8085 webhook router.
///
/// Deliberately not `Debug`: the configured token and signing secret must never
/// appear in a log, trace record or error body.
#[derive(Clone)]
struct WebhookAuth {
    token: crate::http::AuthState,
    signing_secret: Option<String>,
    seen_deliveries: Arc<Mutex<ReplayTable>>,
}

impl WebhookAuth {
    fn new(token: Option<String>, signing_secret: Option<String>) -> Self {
        Self {
            token: crate::http::AuthState::new(token.as_deref()),
            signing_secret: crate::config::effective_secret(signing_secret),
            seen_deliveries: Arc::new(Mutex::new(ReplayTable::default())),
        }
    }

    /// Build the gate from the pair published by [`crate::config::webhook_auth`].
    fn from_process() -> Self {
        let (token, signing_secret) = crate::config::webhook_auth();
        Self::new(token, signing_secret)
    }

    /// `false` when no authentication factor is configured; the gate then
    /// rejects every request instead of inheriting the legacy open path.
    fn configured(&self) -> bool {
        self.token.is_configured() || self.signing_secret.is_some()
    }

    /// Record `delivery` as seen. Returns `Replayed` if already accepted inside
    /// the replay window, or `CapacityExhausted` (fail-closed) when the table
    /// is full of unexpired deliveries.
    fn accept_delivery(&self, delivery: &str) -> DeliveryOutcome {
        let now = Instant::now();
        let mut table = match self.seen_deliveries.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        table.purge_expired(now);
        if table.contains(delivery) {
            return DeliveryOutcome::Replayed;
        }
        if table.len() >= WEBHOOK_REPLAY_CAPACITY {
            return DeliveryOutcome::CapacityExhausted;
        }
        let owned = delivery.to_owned();
        table.seen.insert(owned.clone());
        table.order.push_back((now, owned));
        DeliveryOutcome::Accepted
    }
}

/// Build the 8085 webhook router.
///
/// `track_metrics` is the outermost layer so requests rejected by the gate
/// (401/409/413) are still counted in `jarvis_http_requests_total`; the
/// authentication gate runs before every handler.
///
/// INVARIANT: when both the token and the signing secret are configured the
/// gate requires both (`AND`); per-route factor selection is not supported.
fn webhook_router(normalizer: Arc<Normalizer>, auth: WebhookAuth) -> Router {
    if !auth.configured() {
        tracing::warn!(
            "webhook ingress: neither the webhook token nor the signing secret is \
             configured; rejecting every webhook request with 401"
        );
    }
    Router::new()
        .route("/webhook/ha", post(ha_webhook))
        .route("/webhook/android", post(android_webhook))
        .route("/webhook/gmail", post(gmail_webhook))
        .route("/webhook/calendar", post(calendar_webhook))
        .with_state(normalizer)
        .layer(axum::middleware::from_fn_with_state(
            auth,
            require_webhook_auth,
        ))
        .layer(axum::middleware::from_fn(crate::http::track_metrics))
}

/// Fail-closed authentication gate for the four 8085 webhook endpoints.
///
/// Factors, in order: the shared token, then (when a signing secret is set) the
/// HMAC-SHA256 signature over `timestamp.delivery.body` with a bounded clock
/// skew, then the replay check on the delivery id. Every rejection is an
/// empty-bodied status; the log record carries only the method, the path and a
/// fixed reason code, never a header value, token, signature or body byte.
async fn require_webhook_auth(
    State(auth): State<WebhookAuth>,
    request: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    if !auth.configured() {
        return Err(reject_webhook(
            request.method(),
            request.uri().path(),
            StatusCode::UNAUTHORIZED,
            "no_credentials",
        ));
    }
    if auth.token.is_configured() && !crate::http::header_token_allowed(&auth.token, &request) {
        return Err(reject_webhook(
            request.method(),
            request.uri().path(),
            StatusCode::UNAUTHORIZED,
            "invalid_token",
        ));
    }
    let Some(secret) = auth.signing_secret.as_deref() else {
        return Ok(next.run(request).await);
    };

    let Some((timestamp, delivery, signature)) = signing_headers(request.headers()) else {
        return Err(reject_webhook(
            request.method(),
            request.uri().path(),
            StatusCode::UNAUTHORIZED,
            "missing_signature_headers",
        ));
    };
    if !timestamp_is_fresh(&timestamp) {
        return Err(reject_webhook(
            request.method(),
            request.uri().path(),
            StatusCode::UNAUTHORIZED,
            "stale_timestamp",
        ));
    }
    if !valid_delivery(&delivery) {
        return Err(reject_webhook(
            request.method(),
            request.uri().path(),
            StatusCode::UNAUTHORIZED,
            "invalid_delivery",
        ));
    }

    // INVARIANT: the signature covers the raw body, so the gate buffers it
    // under its own 2 MiB ceiling and replays it unchanged downstream.
    let (parts, body) = request.into_parts();
    if declared_body_too_large(&parts.headers, &body) {
        return Err(reject_webhook(
            &parts.method,
            parts.uri.path(),
            StatusCode::PAYLOAD_TOO_LARGE,
            "body_too_large",
        ));
    }
    let bytes = match to_bytes(body, WEBHOOK_BODY_LIMIT).await {
        Ok(bytes) => bytes,
        Err(error) => {
            let status = body_buffer_failure_status(&error);
            let reason = if status == StatusCode::PAYLOAD_TOO_LARGE {
                "body_too_large"
            } else {
                "body_unreadable"
            };
            return Err(reject_webhook(
                &parts.method,
                parts.uri.path(),
                status,
                reason,
            ));
        }
    };
    if !signature_matches(secret, &timestamp, &delivery, &bytes, &signature) {
        return Err(reject_webhook(
            &parts.method,
            parts.uri.path(),
            StatusCode::UNAUTHORIZED,
            "invalid_signature",
        ));
    }
    match auth.accept_delivery(&delivery) {
        DeliveryOutcome::Accepted => {}
        DeliveryOutcome::Replayed => {
            return Err(reject_webhook(
                &parts.method,
                parts.uri.path(),
                StatusCode::CONFLICT,
                "replayed_delivery",
            ));
        }
        DeliveryOutcome::CapacityExhausted => {
            return Err(reject_webhook(
                &parts.method,
                parts.uri.path(),
                StatusCode::SERVICE_UNAVAILABLE,
                "replay_table_full",
            ));
        }
    }
    Ok(next
        .run(Request::from_parts(parts, Body::from(bytes)))
        .await)
}

/// Fixed-vocabulary rejection record: method, path and a reason code only.
fn reject_webhook(
    method: &Method,
    path: &str,
    status: StatusCode,
    reason: &'static str,
) -> StatusCode {
    tracing::warn!(
        %method,
        %path,
        reason,
        "webhook ingress: rejecting request"
    );
    status
}

/// Required signature headers, or `None` when one is absent or not valid ASCII
/// header text. Values are returned as owned strings so they outlive the split
/// of the request into parts and body.
fn signing_headers(headers: &HeaderMap) -> Option<(String, String, String)> {
    let read = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    Some((
        read(crate::config::WEBHOOK_TIMESTAMP_HEADER)?,
        read(crate::config::WEBHOOK_DELIVERY_HEADER)?,
        read(crate::config::WEBHOOK_SIGNATURE_HEADER)?,
    ))
}

/// Integer unix-seconds timestamp within the accepted skew of the wall clock.
///
/// `checked_sub` matters: `i64::MIN` / `i64::MAX` in the header would otherwise
/// overflow the subtraction (`overflow-checks` is on in the dev/test profile, so
/// that is a panic) or wrap into a "fresh" delta in an unchecked release build.
fn timestamp_is_fresh(timestamp: &str) -> bool {
    timestamp.parse::<i64>().is_ok_and(|timestamp| {
        chrono::Utc::now()
            .timestamp()
            .checked_sub(timestamp)
            .is_some_and(|delta| delta.unsigned_abs() <= WEBHOOK_TIMESTAMP_SKEW_SECS as u64)
    })
}

/// INVARIANT: a delivery id is 1..=`WEBHOOK_DELIVERY_MAX_LEN` bytes of
/// `[A-Za-z0-9_-]` and is used verbatim as the replay key.
///
/// The `.` used to separate the signing message fields is deliberately not
/// allowed: a delivery containing `.` would let two different
/// `(timestamp, delivery)` pairs produce the same signed message, so the
/// separator stays unambiguous.
fn valid_delivery(delivery: &str) -> bool {
    !delivery.is_empty()
        && delivery.len() <= WEBHOOK_DELIVERY_MAX_LEN
        && delivery
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

/// INVARIANT: a body already known to exceed [`WEBHOOK_BODY_LIMIT`] is rejected
/// before a single byte is buffered, so the gate's ceiling does not depend on
/// [`axum::body::to_bytes`] alone.
fn declared_body_too_large(headers: &HeaderMap, body: &Body) -> bool {
    let content_length = headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok());
    content_length.is_some_and(|length| length > WEBHOOK_BODY_LIMIT as u64)
        || body
            .size_hint()
            .upper()
            .is_some_and(|upper| upper > WEBHOOK_BODY_LIMIT as u64)
}

/// INVARIANT (I64-C): a body-buffer failure is a 413 only when axum reports a
/// length-limit overflow; a client disconnect or a stream read error is a 400,
/// matching `jarvis_core::BareJson`. The branch is identified by the
/// `http_body_util::LengthLimitError` type reached through `Error::source()`,
/// never by message text.
fn body_buffer_failure_status(error: &axum::Error) -> StatusCode {
    let mut source = std::error::Error::source(error);
    for _ in 0..8 {
        let Some(current) = source else {
            break;
        };
        if current
            .downcast_ref::<http_body_util::LengthLimitError>()
            .is_some()
        {
            return StatusCode::PAYLOAD_TOO_LARGE;
        }
        source = std::error::Error::source(current);
    }
    StatusCode::BAD_REQUEST
}

/// Constant-time check of `sha256=<64 hex>` against
/// `HMAC-SHA256(secret, "{timestamp}.{delivery}.{body}")`.
fn signature_matches(
    secret: &str,
    timestamp: &str,
    delivery: &str,
    body: &[u8],
    presented: &str,
) -> bool {
    let Some(presented) = presented.strip_prefix("sha256=") else {
        return false;
    };
    if presented.len() != 64 || !presented.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return false;
    }
    let mut message = Vec::with_capacity(timestamp.len() + delivery.len() + body.len() + 2);
    message.extend_from_slice(timestamp.as_bytes());
    message.push(b'.');
    message.extend_from_slice(delivery.as_bytes());
    message.push(b'.');
    message.extend_from_slice(body);

    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(&message);
    let computed = hex::encode(mac.finalize().into_bytes());
    crate::config::constant_time_eq(&computed, &presented.to_ascii_lowercase())
}

/// Pure payload -> `UnifiedEvent` conversion for Home Assistant webhooks.
///
/// Non-deterministic fields (id, timestamp, correlation id) are injected by
/// the caller so the conversion itself is deterministic and testable. The
/// webhook handler passes freshly generated values, preserving its behaviour.
fn ha_webhook_event(
    payload: Value,
    id: uuid::Uuid,
    timestamp: chrono::DateTime<chrono::Utc>,
    correlation_id: String,
) -> UnifiedEvent {
    let event_type: String = payload["event_type"].as_str().unwrap_or("unknown").into();
    UnifiedEvent {
        id,
        source: EventSource::HomeAssistant,
        event_type,
        payload,
        timestamp,
        correlation_id,
    }
}

/// Pure payload -> `UnifiedEvent` conversion for Android webhooks.
fn android_webhook_event(
    payload: Value,
    id: uuid::Uuid,
    timestamp: chrono::DateTime<chrono::Utc>,
    correlation_id: String,
) -> UnifiedEvent {
    let event_type: String = payload["type"].as_str().unwrap_or("unknown").into();
    UnifiedEvent {
        id,
        source: EventSource::Android,
        event_type,
        payload,
        timestamp,
        correlation_id,
    }
}

/// Pure payload -> `UnifiedEvent` conversion for Gmail webhooks.
fn gmail_webhook_event(
    payload: Value,
    id: uuid::Uuid,
    timestamp: chrono::DateTime<chrono::Utc>,
    correlation_id: String,
) -> UnifiedEvent {
    UnifiedEvent {
        id,
        source: EventSource::Gmail,
        event_type: "new_email".into(),
        payload,
        timestamp,
        correlation_id,
    }
}

/// Pure payload -> `UnifiedEvent` conversion for Calendar webhooks.
fn calendar_webhook_event(
    payload: Value,
    id: uuid::Uuid,
    timestamp: chrono::DateTime<chrono::Utc>,
    correlation_id: String,
) -> UnifiedEvent {
    UnifiedEvent {
        id,
        source: EventSource::Calendar,
        event_type: "event_update".into(),
        payload,
        timestamp,
        correlation_id,
    }
}

/// 8085 webhook ingress outcome: `Ok(200)` acknowledges an accepted event,
/// `Err(503)` tells the sender to retry instead of losing it.
type WebhookResult = std::result::Result<StatusCode, StatusCode>;

// Webhook spans must not record `payload`: Gmail/Calendar/HA bodies can carry
// message content and token-like strings into the tracing pipeline. Only the
// handler name remains in the span; correlation ids are generated inside.
#[instrument(skip(state, payload))]
async fn ha_webhook(
    State(state): State<Arc<Normalizer>>,
    payload: BareJson<Value>,
) -> WebhookResult {
    // `BareJson` maps rejections to bare statuses before this line: 415 for a
    // missing Content-Type, 413 for an oversized body, 400 for bad syntax or a
    // type mismatch. The raw rejection text never reaches a response or a log.
    let BareJson(Json(payload)) = payload;
    let event = ha_webhook_event(
        payload,
        uuid::Uuid::new_v4(),
        chrono::Utc::now(),
        uuid::Uuid::new_v4().to_string(),
    );
    state.emit(event)?;
    Ok(StatusCode::OK)
}

#[instrument(skip(state, payload))]
async fn android_webhook(
    State(state): State<Arc<Normalizer>>,
    payload: BareJson<Value>,
) -> WebhookResult {
    let BareJson(Json(payload)) = payload;
    let event = android_webhook_event(
        payload,
        uuid::Uuid::new_v4(),
        chrono::Utc::now(),
        uuid::Uuid::new_v4().to_string(),
    );
    state.emit(event)?;
    Ok(StatusCode::OK)
}

#[instrument(skip(state, payload))]
async fn gmail_webhook(
    State(state): State<Arc<Normalizer>>,
    payload: BareJson<Value>,
) -> WebhookResult {
    let BareJson(Json(payload)) = payload;
    let event = gmail_webhook_event(
        payload,
        uuid::Uuid::new_v4(),
        chrono::Utc::now(),
        uuid::Uuid::new_v4().to_string(),
    );
    state.emit(event)?;
    Ok(StatusCode::OK)
}

#[instrument(skip(state, payload))]
async fn calendar_webhook(
    State(state): State<Arc<Normalizer>>,
    payload: BareJson<Value>,
) -> WebhookResult {
    let BareJson(Json(payload)) = payload;
    let event = calendar_webhook_event(
        payload,
        uuid::Uuid::new_v4(),
        chrono::Utc::now(),
        uuid::Uuid::new_v4().to_string(),
    );
    state.emit(event)?;
    Ok(StatusCode::OK)
}

#[cfg(test)]
mod tests;
