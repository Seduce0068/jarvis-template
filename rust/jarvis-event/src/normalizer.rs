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

/// Capacity of the bounded event channel. Producers never block: when the
/// queue is full the event is logged and dropped (see [`try_emit_event`]).
const EVENT_CHANNEL_CAPACITY: usize = 1024;

/// Non-blocking submission to the bounded event channel.
///
/// A full channel sheds load instead of growing memory without limit or
/// blocking webhook handlers: the event is logged at WARN level and dropped.
/// This is shared by webhook `emit` calls and the Home Assistant listener
/// bridge in `lib.rs` so both paths obey the same backpressure policy.
pub(crate) fn try_emit_event(sender: &mpsc::Sender<UnifiedEvent>, event: UnifiedEvent) {
    match sender.try_send(event) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(event)) => {
            tracing::warn!(
                event_type = %event.event_type,
                source = %event.source,
                capacity = EVENT_CHANNEL_CAPACITY,
                "event channel full; dropping event"
            );
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            // Receiver gone (shutdown): keep the previous silent-drop
            // behaviour without adding noise to the shutdown path.
            tracing::debug!("event channel closed; dropping event");
        }
    }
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

    pub fn emit(&self, event: UnifiedEvent) {
        try_emit_event(&self.event_tx, event);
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

// Webhook spans must not record `payload`: Gmail/Calendar/HA bodies can carry
// message content and token-like strings into the tracing pipeline. Only the
// handler name remains in the span; correlation ids are generated inside.
#[instrument(skip(state, payload))]
async fn ha_webhook(State(state): State<Arc<Normalizer>>, payload: BareJson<Value>) {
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
    state.emit(event);
}

#[instrument(skip(state, payload))]
async fn android_webhook(State(state): State<Arc<Normalizer>>, payload: BareJson<Value>) {
    let BareJson(Json(payload)) = payload;
    let event = android_webhook_event(
        payload,
        uuid::Uuid::new_v4(),
        chrono::Utc::now(),
        uuid::Uuid::new_v4().to_string(),
    );
    state.emit(event);
}

#[instrument(skip(state, payload))]
async fn gmail_webhook(State(state): State<Arc<Normalizer>>, payload: BareJson<Value>) {
    let BareJson(Json(payload)) = payload;
    let event = gmail_webhook_event(
        payload,
        uuid::Uuid::new_v4(),
        chrono::Utc::now(),
        uuid::Uuid::new_v4().to_string(),
    );
    state.emit(event);
}

#[instrument(skip(state, payload))]
async fn calendar_webhook(State(state): State<Arc<Normalizer>>, payload: BareJson<Value>) {
    let BareJson(Json(payload)) = payload;
    let event = calendar_webhook_event(
        payload,
        uuid::Uuid::new_v4(),
        chrono::Utc::now(),
        uuid::Uuid::new_v4().to_string(),
    );
    state.emit(event);
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use serde_json::json;
    use std::io::Write;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tracing_subscriber::fmt::format::FmtSpan;

    fn fixed_id() -> uuid::Uuid {
        uuid::Uuid::from_u128(1)
    }

    fn fixed_timestamp() -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::from_timestamp(1_700_000_000, 0).expect("valid timestamp")
    }

    fn fixed_correlation_id() -> String {
        "corr-test".to_string()
    }

    /// The generated values are supplied by the caller and must reach the
    /// event unchanged; `process_event` is client-dependent and not exercised.
    fn assert_injected_fields(event: &UnifiedEvent) {
        assert_eq!(event.id, fixed_id());
        assert_eq!(event.timestamp, fixed_timestamp());
        assert_eq!(event.correlation_id, fixed_correlation_id());
    }

    #[test]
    fn ha_webhook_event_uses_event_type_field_and_keeps_payload() {
        let payload = json!({
            "event_type": "state_changed",
            "data": {"entity_id": "light.kitchen", "new_state": "on"},
        });
        let event = ha_webhook_event(
            payload.clone(),
            fixed_id(),
            fixed_timestamp(),
            fixed_correlation_id(),
        );

        assert_injected_fields(&event);
        assert_eq!(event.source, EventSource::HomeAssistant);
        assert_eq!(event.event_type, "state_changed");
        assert_eq!(event.payload, payload);
    }

    #[test]
    fn ha_webhook_event_defaults_to_unknown_for_missing_or_non_string_event_type() {
        let missing_payload = json!({"data": {"entity_id": "light.kitchen"}});
        let missing = ha_webhook_event(
            missing_payload.clone(),
            fixed_id(),
            fixed_timestamp(),
            fixed_correlation_id(),
        );
        assert_eq!(missing.source, EventSource::HomeAssistant);
        assert_eq!(missing.event_type, "unknown");
        assert_eq!(missing.payload, missing_payload);

        let non_string = ha_webhook_event(
            json!({"event_type": 42}),
            fixed_id(),
            fixed_timestamp(),
            fixed_correlation_id(),
        );
        assert_eq!(non_string.event_type, "unknown");
    }

    #[test]
    fn android_webhook_event_uses_type_field_and_keeps_payload() {
        let payload = json!({
            "type": "device_update",
            "device": {"id": "phone-1", "battery": 81},
        });
        let event = android_webhook_event(
            payload.clone(),
            fixed_id(),
            fixed_timestamp(),
            fixed_correlation_id(),
        );

        assert_injected_fields(&event);
        assert_eq!(event.source, EventSource::Android);
        assert_eq!(event.event_type, "device_update");
        assert_eq!(event.payload, payload);
    }

    #[test]
    fn android_webhook_event_defaults_to_unknown_for_missing_or_non_string_type() {
        let missing = android_webhook_event(
            json!({"event_type": "not_the_type_field"}),
            fixed_id(),
            fixed_timestamp(),
            fixed_correlation_id(),
        );
        assert_eq!(missing.source, EventSource::Android);
        assert_eq!(missing.event_type, "unknown");

        let non_string = android_webhook_event(
            json!({"type": true}),
            fixed_id(),
            fixed_timestamp(),
            fixed_correlation_id(),
        );
        assert_eq!(non_string.event_type, "unknown");
    }

    #[test]
    fn gmail_webhook_event_uses_fixed_type_and_ignores_payload_type_hints() {
        let payload = json!({
            "event_type": "ignored",
            "type": "also_ignored",
            "message": {"id": "msg-1"},
        });
        let event = gmail_webhook_event(
            payload.clone(),
            fixed_id(),
            fixed_timestamp(),
            fixed_correlation_id(),
        );

        assert_injected_fields(&event);
        assert_eq!(event.source, EventSource::Gmail);
        assert_eq!(event.event_type, "new_email");
        assert_eq!(event.payload, payload);
    }

    #[test]
    fn calendar_webhook_event_uses_fixed_type_and_ignores_payload_type_hints() {
        let payload = json!({
            "event_type": "ignored",
            "type": "also_ignored",
            "calendar": {"id": "cal-1"},
        });
        let event = calendar_webhook_event(
            payload.clone(),
            fixed_id(),
            fixed_timestamp(),
            fixed_correlation_id(),
        );

        assert_injected_fields(&event);
        assert_eq!(event.source, EventSource::Calendar);
        assert_eq!(event.event_type, "event_update");
        assert_eq!(event.payload, payload);
    }

    #[test]
    fn fixed_type_webhooks_accept_an_empty_payload() {
        let gmail = gmail_webhook_event(
            json!({}),
            fixed_id(),
            fixed_timestamp(),
            fixed_correlation_id(),
        );
        assert_eq!(gmail.event_type, "new_email");
        assert_eq!(gmail.payload, json!({}));

        let calendar = calendar_webhook_event(
            json!({}),
            fixed_id(),
            fixed_timestamp(),
            fixed_correlation_id(),
        );
        assert_eq!(calendar.event_type, "event_update");
        assert_eq!(calendar.payload, json!({}));
    }

    fn test_event(seq: u128, event_type: &str) -> UnifiedEvent {
        UnifiedEvent {
            id: uuid::Uuid::from_u128(seq),
            source: EventSource::Manual,
            event_type: event_type.into(),
            payload: json!({"seq": seq}),
            timestamp: chrono::DateTime::from_timestamp(1_700_000_000, 0).expect("valid timestamp"),
            correlation_id: format!("corr-{seq}"),
        }
    }

    #[test]
    fn emit_enqueues_event_when_channel_has_capacity() {
        assert_eq!(EVENT_CHANNEL_CAPACITY, 1024);
        let (tx, mut rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
        let normalizer = Normalizer::with_event_tx(tx);

        normalizer.emit(test_event(1, "state_changed"));

        let queued = rx.try_recv().expect("event accepted");
        assert_eq!(queued.id, uuid::Uuid::from_u128(1));
        assert_eq!(queued.source, EventSource::Manual);
        assert_eq!(queued.event_type, "state_changed");
        assert_eq!(queued.payload, json!({"seq": 1}));
    }

    #[test]
    fn emit_drops_overflow_event_instead_of_blocking() {
        let (tx, mut rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
        let normalizer = Normalizer::with_event_tx(tx);

        for seq in 0..EVENT_CHANNEL_CAPACITY {
            normalizer.emit(test_event(seq as u128, "probe"));
        }
        normalizer.emit(test_event(EVENT_CHANNEL_CAPACITY as u128, "overflow"));

        let mut received = 0;
        while let Ok(event) = rx.try_recv() {
            assert_ne!(event.event_type, "overflow");
            received += 1;
        }
        assert_eq!(received, EVENT_CHANNEL_CAPACITY);
    }

    #[test]
    fn event_sender_shares_the_same_bounded_capacity() {
        let (tx, mut rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
        let normalizer = Normalizer::with_event_tx(tx.clone());
        let cloned = normalizer.event_sender();

        for seq in 0..EVENT_CHANNEL_CAPACITY {
            normalizer.emit(test_event(seq as u128, "probe"));
        }
        try_emit_event(
            &cloned,
            test_event(EVENT_CHANNEL_CAPACITY as u128, "overflow"),
        );

        let mut received = 0;
        while let Ok(event) = rx.try_recv() {
            assert_ne!(event.event_type, "overflow");
            received += 1;
        }
        assert_eq!(received, EVENT_CHANNEL_CAPACITY);
    }

    #[test]
    fn try_emit_event_tolerates_a_closed_channel() {
        let (tx, rx) = mpsc::channel::<UnifiedEvent>(1);
        drop(rx);
        assert!(tx.is_closed());

        try_emit_event(&tx, test_event(1, "state_changed"));
    }

    #[derive(Clone, Default)]
    struct LogBuffer(Arc<Mutex<Vec<u8>>>);

    impl Write for LogBuffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let mut guard = self.0.lock().expect("log buffer mutex");
            guard.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn webhook_spans_do_not_record_raw_payloads() {
        const HA_SECRET: &str = "ha-body-secret-4f1a";
        const ANDROID_SECRET: &str = "android-body-secret-4f1a";
        const GMAIL_SECRET: &str = "gmail-body-secret-4f1a";
        const CALENDAR_SECRET: &str = "calendar-body-secret-4f1a";
        // Positive control (I37-B): an EVENT proves the thread-local subscriber
        // is capturing output. An empty log would make every `!contains`
        // assertion below vacuously pass even if `#[instrument(skip(...))]`
        // regressed. Kept distinct from the four leak canaries so capturing it
        // cannot mask a real leak.
        const SUBSCRIBER_PROBE: &str = "subscriber-sanity-probe-4f1a";

        let buffer = LogBuffer::default();
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_target(false)
            .with_span_events(FmtSpan::NEW | FmtSpan::CLOSE)
            .with_writer(move || writer.clone())
            .finish();

        crate::test_support::with_default(subscriber, || {
            tracing::info!(marker = SUBSCRIBER_PROBE, "subscriber sanity check");
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime builds");
            runtime.block_on(async {
                let (tx, _rx) = mpsc::channel(8);
                let state = || State(Arc::new(Normalizer::with_event_tx(tx.clone())));

                let ha_payload = json!({"event_type": "state_changed", "body": HA_SECRET});
                ha_webhook(state(), BareJson(Json(ha_payload))).await;
                let android_payload = json!({"type": "device_update", "body": ANDROID_SECRET});
                android_webhook(state(), BareJson(Json(android_payload))).await;
                let gmail_payload = json!({"message": {"body": GMAIL_SECRET}});
                gmail_webhook(state(), BareJson(Json(gmail_payload))).await;
                let calendar_payload = json!({"event": {"body": CALENDAR_SECRET}});
                calendar_webhook(state(), BareJson(Json(calendar_payload))).await;
            });
        });

        let captured = buffer.0.lock().expect("log buffer mutex").clone();
        let logs = String::from_utf8(captured).expect("logs are utf-8");
        assert!(
            logs.contains(SUBSCRIBER_PROBE),
            "subscriber did not capture the sanity event: {logs}"
        );
        for secret in [HA_SECRET, ANDROID_SECRET, GMAIL_SECRET, CALENDAR_SECRET] {
            assert!(!logs.contains(secret), "webhook payload leaked: {logs}");
        }
        // Do not assert that the spans themselves were captured: the
        // thread-local subscriber can miss spans under parallel execution,
        // which made this test flaky. The SUBSCRIBER_PROBE event above is the
        // deterministic liveness check; the non-leak assertions are the
        // contract being verified.
    }

    /// Static guard (I37-B): the four webhook handlers must keep skipping the
    /// raw `payload` in their `#[instrument]` spans. The expected text is
    /// assembled with `concat!` so it does not appear verbatim in this file,
    /// which `include_str!` also reads, and cannot match its own literal.
    #[test]
    fn webhook_instrument_attributes_skip_payload() {
        const SRC: &str = include_str!("normalizer.rs");
        let attribute = concat!("#[instrument(skip(state, ", "payload))]");
        assert_eq!(
            SRC.matches(attribute).count(),
            4,
            "every webhook handler must skip the raw payload in its span"
        );
    }

    /// R2: the 8085 webhook Router must be counted by the same
    /// `jarvis_http_requests_total` middleware already wired on the 8083 HTTP
    /// router. A dynamic counter assertion would require a process-global
    /// recorder (test binaries never run `main`'s `install_metrics`), so guard
    /// the wiring at the source level. The slice is limited to `webhook_router`
    /// (the extracted Router builder) so the literals in this test live outside
    /// it and cannot create a false positive.
    ///
    /// Issue #6 moved the construction out of `start_webhook_server` so the
    /// gate could be tested without binding a socket; the ordering contract is
    /// unchanged and now also pins the auth layer *inside* `track_metrics`.
    #[test]
    fn webhook_router_layers_track_metrics_after_with_state() {
        const SRC: &str = include_str!("normalizer.rs");
        const FN_MARKER: &str = "fn webhook_router";
        const END_MARKER: &str = "fn ha_webhook_event";
        const LAYER: &str = ".layer(axum::middleware::from_fn(crate::http::track_metrics))";
        const AUTH_LAYER: &str = ".layer(axum::middleware::from_fn_with_state(";

        let at = SRC.find(FN_MARKER).expect("webhook_router exists");
        let tail = &SRC[at..];
        let end_at = tail
            .find(END_MARKER)
            .expect("webhook_router body is delimited");
        let body = &tail[..end_at]; // Router construction only.

        let with_state_at = body
            .find(".with_state(")
            .expect("webhook Router has with_state");
        let layer_at = body
            .find(LAYER)
            .expect("webhook Router must layer track_metrics middleware");
        assert!(
            layer_at > with_state_at,
            "track_metrics must be layered after with_state so state is preserved"
        );

        let auth_layer_at = body
            .find(AUTH_LAYER)
            .expect("webhook Router must layer the auth middleware");
        assert!(
            auth_layer_at > with_state_at,
            "the auth gate must be layered after with_state"
        );
        assert!(
            auth_layer_at < layer_at,
            "track_metrics must stay outermost so 401/409 are counted"
        );

        // ISSUE #6: axum applies a `.layer(` only to the routes registered
        // before it, so a route added after the first layer would serve
        // unauthenticated traffic while this file still compiles. Pin that no
        // `.route(` follows any `.layer(` in the builder body.
        let first_layer_at = body
            .find(".layer(")
            .expect("webhook Router must layer middleware");
        assert!(
            !body[first_layer_at..].contains(".route("),
            "every webhook route must be registered before the outermost layer"
        );

        // The bind path must use the extracted builder, not its own Router.
        const SERVE_MARKER: &str = "pub async fn start_webhook_server";
        let serve_at = SRC.find(SERVE_MARKER).expect("start_webhook_server exists");
        let serve_tail = &SRC[serve_at..];
        let serve_end = serve_tail
            .find("axum::serve")
            .expect("webhook serve call exists");
        assert!(
            serve_tail[..serve_end].contains("webhook_router("),
            "start_webhook_server must bind the extracted webhook_router"
        );
    }

    /// Issue #6 guard for criterion (f): the rejection record must stay at
    /// method / path / reason. Assembling the message with `concat!` keeps this
    /// assertion from matching its own literal through `include_str!`.
    #[test]
    fn webhook_rejection_log_carries_no_request_values() {
        const SRC: &str = include_str!("normalizer.rs");
        const FN_MARKER: &str = "fn reject_webhook";
        const MSG: &str = concat!("webhook ingress: rejecting ", "request");

        let at = SRC.find(FN_MARKER).expect("reject_webhook exists");
        let tail = &SRC[at..];
        let msg_at = tail.find(MSG).expect("rejection record exists");
        let start = tail[..msg_at]
            .rfind("tracing::warn!(")
            .expect("rejection is a warn record");
        let record = &tail[start..msg_at + MSG.len()];

        for field in ["%method", "%path", "reason"] {
            assert!(record.contains(field), "rejection record missing {field}");
        }
        for leaked in [
            "token",
            "secret",
            "signature",
            "delivery",
            "headers",
            "body",
        ] {
            assert!(
                !record.contains(leaked),
                "rejection record must not carry {leaked}"
            );
        }
    }

    #[test]
    fn emit_preserves_correlation_id_and_timestamp_through_bounded_channel() {
        let (tx, mut rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
        let normalizer = Normalizer::with_event_tx(tx);
        let event = test_event(31, "correlation_probe");

        normalizer.emit(event.clone());

        let queued = rx.try_recv().expect("event accepted");
        assert_eq!(queued.id, event.id);
        assert_eq!(queued.correlation_id, event.correlation_id);
        assert_eq!(queued.timestamp, event.timestamp);
        assert_eq!(queued.payload, event.payload);
        assert_eq!(queued.source, event.source);
    }

    #[test]
    fn webhook_handlers_generate_distinct_ids_and_correlation_ids_per_call() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime builds");
        runtime.block_on(async {
            let (tx, mut rx) = mpsc::channel(8);
            let state = || State(Arc::new(Normalizer::with_event_tx(tx.clone())));

            ha_webhook(
                state(),
                BareJson(Json(json!({"event_type": "state_changed"}))),
            )
            .await;
            ha_webhook(
                state(),
                BareJson(Json(json!({"event_type": "state_changed"}))),
            )
            .await;

            let first = rx.try_recv().expect("first event accepted");
            let second = rx.try_recv().expect("second event accepted");
            assert_ne!(first.id, second.id);
            assert_ne!(first.correlation_id, second.correlation_id);
            assert!(!first.correlation_id.is_empty());
            assert!(!second.correlation_id.is_empty());
        });
    }

    #[test]
    fn overflow_warning_records_event_metadata_without_payload() {
        // tracing's thread-local dispatcher can be displaced by parallel tests;
        // serialize log capture the same way the context-side helper does.
        static CAPTURE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = CAPTURE_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        const OVERFLOW_SECRET: &str = "overflow-body-secret-4f1a";

        let buffer = LogBuffer::default();
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_target(false)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();

        crate::test_support::with_default(subscriber, || {
            let (tx, _rx) = mpsc::channel::<UnifiedEvent>(1);
            try_emit_event(&tx, test_event(21, "first"));

            let mut overflow = test_event(22, "overflow");
            overflow.payload = json!({"body": OVERFLOW_SECRET});
            try_emit_event(&tx, overflow);
        });

        let captured = buffer.0.lock().expect("log buffer mutex").clone();
        let logs = String::from_utf8(captured).expect("logs are utf-8");

        assert!(
            logs.contains("event channel full; dropping event"),
            "overflow warning not captured: {logs}"
        );
        assert!(logs.contains("event_type=overflow"), "event_type absent");
        assert!(logs.contains("source=manual"), "source absent");
        assert!(logs.contains("capacity="), "capacity absent");
        assert!(
            !logs.contains(OVERFLOW_SECRET),
            "dropped payload leaked: {logs}"
        );
    }

    /// The failure branch lives inside `Normalizer::new`'s spawned task and
    /// requires live policy/context clients, so it cannot run in a unit test.
    /// Guard its logging contract at the source level instead: the record must
    /// carry both correlation identifiers plus a fixed `error_kind`, and must
    /// never format the anyhow error (or the raw event body) into the log.
    #[test]
    fn processing_failure_log_keeps_correlation_ids_and_drops_payload() {
        const SRC: &str = include_str!("normalizer.rs");
        const MSG: &str = "event processing failed";

        let at = SRC.find(MSG).expect("failure log message exists");
        let start = SRC[..at].rfind("tracing::error!(");
        let start = start.expect("failure log is an error event");
        let statement = &SRC[start..at + MSG.len()];

        assert!(
            statement.contains("event_id = %event.id"),
            "failure log missing event_id"
        );
        assert!(
            statement.contains("correlation_id = %event.correlation_id"),
            "failure log missing correlation_id"
        );
        assert!(
            statement.contains("error_kind = error_kind(err)"),
            "failure log missing fixed error_kind"
        );
        assert!(!statement.contains("payload"), "failure log leaks payload");
        assert!(
            !statement.contains("{e}"),
            "anyhow Display leaked into the failure log"
        );
    }

    /// I59-C PROBE: the old `"Event processing failed: {e}"` record sent the
    /// entire anyhow chain (context text, config paths, PII-like bodies) to
    /// OTLP. A hostile chain must now reduce to a fixed `error_kind` token,
    /// with only the two correlation identifiers alongside it.
    #[test]
    fn i59_c_processing_failure_does_not_leak_error_chain() {
        const CHAIN_PROBE: &str = "I59C-PROBE-do-not-log";
        let buffer = LogBuffer::default();
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_target(false)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();

        crate::test_support::with_default(subscriber, || {
            let detail = format!("{CHAIN_PROBE} at /etc/jarvis/{CHAIN_PROBE}.toml");
            let inner = anyhow::anyhow!(detail);
            let err = anyhow::Error::from(crate::error::EventError::Config(inner))
                .context("outer chain that must also stay out of the log");
            log_processing_failure(&test_event(91, "chain_probe"), &err);
        });

        let captured = buffer.0.lock().expect("log buffer mutex").clone();
        let logs = String::from_utf8(captured).expect("logs are utf-8");
        assert!(logs.contains("event processing failed"), "{logs}");
        // Do not pin the textual rendering of structured fields: it depends on
        // the tracing-subscriber formatter version. The contract here is that
        // the raw anyhow chain never reaches the log.
        assert!(logs.contains("event_id="), "{logs}");
        assert!(logs.contains("correlation_id="), "{logs}");
        assert!(!logs.contains(CHAIN_PROBE), "error chain leaked: {logs}");
        assert!(
            !logs.contains("outer chain"),
            "anyhow context layer leaked: {logs}"
        );
    }

    /// R2: exercise every `error_kind()` branch directly. The only statically
    /// covered branch is `EventError::Http`: `reqwest::Error` has no public
    /// constructor, and the crate's `blocking`/network paths are unavailable in
    /// this unit-test context, so that arm stays guarded by the existing
    /// `include_str!` source-level checks above. All other variants are built
    /// and passed through `error_kind()` below.
    #[test]
    fn error_kind_maps_every_variant_to_its_fixed_token() {
        let serialization = serde_json::from_str::<serde_json::Value>("{").unwrap_err();
        let context = jarvis_context::error::ContextError::Pii("probe".into());

        let cases: Vec<(anyhow::Error, &str)> = vec![
            (
                anyhow::Error::from(crate::error::EventError::HomeAssistant("x".into())),
                "home_assistant",
            ),
            (
                anyhow::Error::from(crate::error::EventError::AndroidMcp("x".into())),
                "android_mcp",
            ),
            (
                anyhow::Error::from(crate::error::EventError::Context(context)),
                "context",
            ),
            (
                anyhow::Error::from(crate::error::EventError::Config(anyhow::anyhow!("x"))),
                "config",
            ),
            (
                anyhow::Error::from(crate::error::EventError::Grpc(tonic::Status::internal("x"))),
                "grpc",
            ),
            (
                anyhow::Error::from(crate::error::EventError::Serialization(serialization)),
                "serialization",
            ),
            // EventError::Http is covered by the `include_str!` source check
            // in `processing_failure_log_keeps_correlation_ids_and_drops_payload`:
            // reqwest::Error cannot be constructed here without network I/O.
            (
                anyhow::Error::from(crate::error::EventError::Context(
                    jarvis_context::error::ContextError::Config(anyhow::anyhow!("x")),
                )),
                "context",
            ),
            // Bare ContextError (without the EventError wrapper) hits the
            // second downcast branch.
            (
                anyhow::Error::from(jarvis_context::error::ContextError::Pii("probe".into())),
                "context",
            ),
            (anyhow::anyhow!("plain"), "other"),
        ];

        for (err, expected) in cases {
            assert_eq!(error_kind(&err), expected, "unexpected kind for {err:?}");
        }
    }

    /// Injected ports that record calls and always deny, so no event is
    /// dispatched to OpenCode (no network I/O in these regression tests).
    struct SeamProbe {
        context_provider: Arc<dyn ContextProvider>,
        policy_gate: Arc<dyn PolicyGate>,
        context_calls: Arc<AtomicUsize>,
        policy_calls: Arc<AtomicUsize>,
        event_types: Arc<Mutex<Vec<String>>>,
        seen_context: Arc<Mutex<Option<Value>>>,
    }

    impl SeamProbe {
        fn new() -> Self {
            let context_calls = Arc::new(AtomicUsize::new(0));
            let policy_calls = Arc::new(AtomicUsize::new(0));
            let event_types = Arc::new(Mutex::new(Vec::new()));
            let seen_context = Arc::new(Mutex::new(None));
            Self {
                context_provider: Arc::new(RecordingContextProvider::new(
                    context_calls.clone(),
                    event_types.clone(),
                )),
                policy_gate: Arc::new(DenyPolicyGate::new(
                    policy_calls.clone(),
                    seen_context.clone(),
                )),
                context_calls,
                policy_calls,
                event_types,
                seen_context,
            }
        }
    }

    struct RecordingContextProvider {
        calls: Arc<AtomicUsize>,
        event_types: Arc<Mutex<Vec<String>>>,
    }

    impl RecordingContextProvider {
        fn new(calls: Arc<AtomicUsize>, event_types: Arc<Mutex<Vec<String>>>) -> Self {
            Self { calls, event_types }
        }
    }

    #[async_trait]
    impl ContextProvider for RecordingContextProvider {
        async fn build_context(&self, event: &UnifiedEvent) -> anyhow::Result<Value> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.event_types
                .lock()
                .expect("event types mutex")
                .push(event.event_type.clone());
            Ok(json!({"provider": "recording"}))
        }
    }

    struct DenyPolicyGate {
        calls: Arc<AtomicUsize>,
        seen_context: Arc<Mutex<Option<Value>>>,
    }

    impl DenyPolicyGate {
        fn new(calls: Arc<AtomicUsize>, seen_context: Arc<Mutex<Option<Value>>>) -> Self {
            Self {
                calls,
                seen_context,
            }
        }
    }

    #[async_trait]
    impl PolicyGate for DenyPolicyGate {
        async fn is_allowed(
            &self,
            _principal: &str,
            _action: &str,
            _resource: &str,
            context: &Value,
        ) -> bool {
            self.calls.fetch_add(1, Ordering::SeqCst);
            *self.seen_context.lock().expect("context mutex") = Some(context.clone());
            false
        }
    }

    /// Construction is offline: it only builds an HTTP client and never sends.
    fn offline_opencode() -> Arc<crate::opencode::OpenCodeClient> {
        Arc::new(
            crate::opencode::OpenCodeClient::new(&crate::config::EventConfig::default())
                .expect("offline OpenCode client"),
        )
    }

    #[tokio::test]
    async fn process_event_uses_injected_context_provider_before_policy_gate() {
        let probe = SeamProbe::new();

        Normalizer::process_event(
            &probe.context_provider,
            &probe.policy_gate,
            &offline_opencode(),
            &test_event(77, "seam_probe"),
        )
        .await
        .expect("deny decision keeps processing successful");

        assert_eq!(probe.context_calls.load(Ordering::SeqCst), 1);
        assert_eq!(probe.policy_calls.load(Ordering::SeqCst), 1);
        {
            let types = probe.event_types.lock().expect("event types mutex");
            assert_eq!(types.len(), 1);
            assert_eq!(types[0], "seam_probe");
        }
        let context = probe.seen_context.lock().expect("context mutex");
        assert_eq!(*context, Some(json!({"provider": "recording"})));
    }

    #[tokio::test]
    async fn new_wires_injected_ports_into_worker_task() {
        let probe = SeamProbe::new();
        let normalizer = Normalizer::new(
            crate::config::EventConfig::default(),
            probe.policy_gate.clone(),
            offline_opencode(),
            probe.context_provider.clone(),
        )
        .await
        .expect("normalizer builds with injected ports");

        normalizer.emit(test_event(78, "worker_seam_probe"));

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while probe.context_calls.load(Ordering::SeqCst) == 0
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        assert_eq!(probe.context_calls.load(Ordering::SeqCst), 1);
        assert_eq!(probe.policy_calls.load(Ordering::SeqCst), 1);
        let types = probe.event_types.lock().expect("event types mutex");
        assert_eq!(types.len(), 1);
        assert_eq!(types[0], "worker_seam_probe");
    }

    use axum::http::HeaderValue;
    use tower::util::ServiceExt;

    const WEBHOOK_TEST_TOKEN: &str = "webhook-test-token";
    const WEBHOOK_TEST_SECRET: &str = "webhook-test-signing-secret";
    /// INVARIANT: well-formed but wrong; a request using it fails the signature
    /// check, not the header-shape check.
    const WEBHOOK_TEST_BAD_SIGNATURE: &str = concat!(
        "sha256=00000000000000000000000000000000",
        "00000000000000000000000000000000"
    );

    /// Build the real webhook router against a channel-backed `Normalizer`, so
    /// the tests never bind the 8085 socket.
    fn webhook_test_router(
        token: Option<&str>,
        signing_secret: Option<&str>,
    ) -> (Router, mpsc::Receiver<UnifiedEvent>) {
        let (tx, rx) = mpsc::channel(8);
        let normalizer = Arc::new(Normalizer::with_event_tx(tx));
        let auth = WebhookAuth::new(token.map(str::to_owned), signing_secret.map(str::to_owned));
        (webhook_router(normalizer, auth), rx)
    }

    fn webhook_request(path: &str, body: &str) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .body(Body::from(body.to_owned()))
            .expect("webhook request builds")
    }

    fn webhook_request_with_body(path: &str, body: Body) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .body(body)
            .expect("webhook request builds")
    }

    /// INVARIANT: one frame, no declared length — the gate cannot reject it
    /// before reading, so `to_bytes` classifies the failure.
    fn streamed_body(frame: Result<Vec<u8>, std::io::Error>) -> Body {
        Body::from_stream(futures_util::stream::iter(vec![frame]))
    }

    fn add_signature_headers(
        request: &mut Request<Body>,
        timestamp: i64,
        delivery: &str,
        signature: &str,
    ) {
        let timestamp = timestamp.to_string();
        request.headers_mut().insert(
            crate::config::WEBHOOK_TIMESTAMP_HEADER,
            HeaderValue::from_str(&timestamp).expect("valid timestamp header"),
        );
        request.headers_mut().insert(
            crate::config::WEBHOOK_DELIVERY_HEADER,
            HeaderValue::from_str(delivery).expect("valid delivery header"),
        );
        request.headers_mut().insert(
            crate::config::WEBHOOK_SIGNATURE_HEADER,
            HeaderValue::from_str(signature).expect("valid signature header"),
        );
    }

    /// Independent oracle for the signing contract:
    /// `HMAC-SHA256(secret, "{timestamp}.{delivery}.{body}")`.
    fn sign(key: &str, timestamp: impl std::fmt::Display, delivery: &str, body: &str) -> String {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(key.as_bytes()).expect("HMAC accepts any key length");
        mac.update(format!("{timestamp}.{delivery}.{body}").as_bytes());
        format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
    }

    /// Issue #6: with neither factor configured the gate must reject every
    /// request instead of inheriting the legacy unauthenticated path.
    #[tokio::test]
    async fn webhook_router_fails_closed_when_no_credentials_are_configured() {
        let (app, mut rx) = webhook_test_router(None, None);
        let response = app
            .oneshot(webhook_request(
                "/webhook/ha",
                r#"{"event_type":"state_changed"}"#,
            ))
            .await
            .expect("router responds");

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let body = to_bytes(response.into_body(), 1024)
            .await
            .expect("rejection body reads");
        assert!(body.is_empty(), "rejection must carry an empty body");
        assert!(rx.try_recv().is_err(), "no event may be emitted");
    }

    /// Issue #6: the token factor is enforced, and a correct token still
    /// reaches the handler and the event channel.
    #[tokio::test]
    async fn webhook_router_enforces_token_and_forwards_the_event() {
        let (app, mut rx) = webhook_test_router(Some(WEBHOOK_TEST_TOKEN), None);
        let body = r#"{"event_type":"state_changed","data":{}}"#;

        let missing = app
            .clone()
            .oneshot(webhook_request("/webhook/ha", body))
            .await
            .expect("router responds");
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

        let mut wrong = webhook_request("/webhook/ha", body);
        wrong.headers_mut().insert(
            crate::config::EVENT_TOKEN_HEADER,
            HeaderValue::from_static("not-the-token"),
        );
        let wrong = app.clone().oneshot(wrong).await.expect("router responds");
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

        let mut authorized = webhook_request("/webhook/ha", body);
        authorized.headers_mut().insert(
            crate::config::EVENT_TOKEN_HEADER,
            HeaderValue::from_static(WEBHOOK_TEST_TOKEN),
        );
        let response = app.oneshot(authorized).await.expect("router responds");
        assert_eq!(response.status(), StatusCode::OK);

        let event = rx.try_recv().expect("event forwarded to the channel");
        assert_eq!(event.source, EventSource::HomeAssistant);
        assert_eq!(event.event_type, "state_changed");
    }

    /// Issue #6: all four webhook routes sit behind the same gate. Without a
    /// credential every one answers 401 with an empty body and emits nothing;
    /// with the correct token every one reaches its handler and the channel.
    #[tokio::test]
    async fn webhook_router_gates_every_route_behind_the_token() {
        let (app, mut rx) = webhook_test_router(Some(WEBHOOK_TEST_TOKEN), None);
        let routes = [
            (
                "/webhook/ha",
                r#"{"event_type":"state_changed"}"#,
                EventSource::HomeAssistant,
                "state_changed",
            ),
            (
                "/webhook/android",
                r#"{"type":"battery_low"}"#,
                EventSource::Android,
                "battery_low",
            ),
            (
                "/webhook/gmail",
                r#"{"subject":"hello"}"#,
                EventSource::Gmail,
                "new_email",
            ),
            (
                "/webhook/calendar",
                r#"{"summary":"standup"}"#,
                EventSource::Calendar,
                "event_update",
            ),
        ];

        for (path, payload, source, event_type) in routes {
            let unauthorized = app
                .clone()
                .oneshot(webhook_request(path, payload))
                .await
                .expect("router responds");
            assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED, "{path}");
            let body = to_bytes(unauthorized.into_body(), 1024)
                .await
                .expect("rejection body reads");
            assert!(body.is_empty(), "{path} rejection must carry an empty body");
            assert!(
                rx.try_recv().is_err(),
                "{path} must not emit without a credential"
            );

            let mut authorized = webhook_request(path, payload);
            authorized.headers_mut().insert(
                crate::config::EVENT_TOKEN_HEADER,
                HeaderValue::from_static(WEBHOOK_TEST_TOKEN),
            );
            let response = app
                .clone()
                .oneshot(authorized)
                .await
                .expect("router responds");
            assert_eq!(response.status(), StatusCode::OK, "{path}");

            let event = rx.try_recv().expect("event forwarded to the channel");
            assert_eq!(event.source, source, "{path}");
            assert_eq!(event.event_type, event_type, "{path}");
        }
    }

    /// Issue #6: with both factors configured the gate is an `AND`. The token
    /// alone leaves the signature headers absent (`401`), the signature alone
    /// leaves the token absent (`401`), and only the pair reaches the handler.
    #[tokio::test]
    async fn webhook_router_requires_both_factors_when_both_are_configured() {
        let (app, mut rx) =
            webhook_test_router(Some(WEBHOOK_TEST_TOKEN), Some(WEBHOOK_TEST_SECRET));
        let body = r#"{"event_type":"state_changed"}"#;
        let now = chrono::Utc::now().timestamp();

        let mut token_only = webhook_request("/webhook/ha", body);
        token_only.headers_mut().insert(
            crate::config::EVENT_TOKEN_HEADER,
            HeaderValue::from_static(WEBHOOK_TEST_TOKEN),
        );
        let token_only = app
            .clone()
            .oneshot(token_only)
            .await
            .expect("router responds");
        assert_eq!(token_only.status(), StatusCode::UNAUTHORIZED);

        let signature = sign(WEBHOOK_TEST_SECRET, now, "delivery-and", body);
        let mut signature_only = webhook_request("/webhook/ha", body);
        add_signature_headers(&mut signature_only, now, "delivery-and", &signature);
        let signature_only = app
            .clone()
            .oneshot(signature_only)
            .await
            .expect("router responds");
        assert_eq!(signature_only.status(), StatusCode::UNAUTHORIZED);
        assert!(
            rx.try_recv().is_err(),
            "neither factor alone may emit an event"
        );

        let mut both = webhook_request("/webhook/ha", body);
        add_signature_headers(&mut both, now, "delivery-and", &signature);
        both.headers_mut().insert(
            crate::config::EVENT_TOKEN_HEADER,
            HeaderValue::from_static(WEBHOOK_TEST_TOKEN),
        );
        let both = app.oneshot(both).await.expect("router responds");
        assert_eq!(both.status(), StatusCode::OK);
        assert!(
            rx.try_recv().is_ok(),
            "the token plus signature pair must be forwarded"
        );
    }

    /// Issue #6: signature, freshness and the mandatory delivery id.
    #[tokio::test]
    async fn webhook_router_verifies_signature_freshness_and_delivery() {
        let (app, mut rx) = webhook_test_router(None, Some(WEBHOOK_TEST_SECRET));
        let body = r#"{"event_type":"state_changed"}"#;
        let now = chrono::Utc::now().timestamp();

        let signed = |delivery: &str, timestamp: i64, payload: &str| {
            let mut request = webhook_request("/webhook/ha", payload);
            let signature = sign(WEBHOOK_TEST_SECRET, timestamp, delivery, payload);
            add_signature_headers(&mut request, timestamp, delivery, &signature);
            request
        };

        let valid = app
            .clone()
            .oneshot(signed("delivery-valid", now, body))
            .await
            .expect("router responds");
        assert_eq!(valid.status(), StatusCode::OK);
        assert!(rx.try_recv().is_ok(), "signed event must be forwarded");

        let mut tampered = signed("delivery-tampered", now, body);
        tampered.headers_mut().insert(
            crate::config::WEBHOOK_SIGNATURE_HEADER,
            HeaderValue::from_static(concat!(
                "sha256=00000000000000000000000000000000",
                "00000000000000000000000000000000"
            )),
        );
        let tampered = app
            .clone()
            .oneshot(tampered)
            .await
            .expect("router responds");
        assert_eq!(tampered.status(), StatusCode::UNAUTHORIZED);

        let stale = now - 3600;
        let stale = app
            .clone()
            .oneshot(signed("delivery-stale", stale, body))
            .await
            .expect("router responds");
        assert_eq!(stale.status(), StatusCode::UNAUTHORIZED);

        let mut missing_delivery = webhook_request("/webhook/ha", body);
        let timestamp = now.to_string();
        missing_delivery.headers_mut().insert(
            crate::config::WEBHOOK_TIMESTAMP_HEADER,
            HeaderValue::from_str(&timestamp).expect("valid timestamp header"),
        );
        let signature = sign(WEBHOOK_TEST_SECRET, now, "delivery-absent", body);
        missing_delivery.headers_mut().insert(
            crate::config::WEBHOOK_SIGNATURE_HEADER,
            HeaderValue::from_str(&signature).expect("valid signature header"),
        );
        let missing_delivery = app
            .oneshot(missing_delivery)
            .await
            .expect("router responds");
        assert_eq!(missing_delivery.status(), StatusCode::UNAUTHORIZED);
    }

    /// I-extreme: a signed request whose timestamp sits at `i64::MIN`,
    /// `i64::MAX` or is not an integer must be rejected without overflowing the
    /// freshness arithmetic (the dev/test profile has `overflow-checks` on).
    #[tokio::test]
    async fn webhook_router_rejects_extreme_and_malformed_timestamps() {
        let (app, _rx) = webhook_test_router(None, Some(WEBHOOK_TEST_SECRET));
        let body = r#"{"event_type":"state_changed"}"#;

        for (index, timestamp) in [
            i64::MIN.to_string(),
            i64::MAX.to_string(),
            "not-a-number".to_owned(),
        ]
        .into_iter()
        .enumerate()
        {
            let delivery = format!("delivery-extreme-{index}");
            let mut request = webhook_request("/webhook/ha", body);
            request.headers_mut().insert(
                crate::config::WEBHOOK_TIMESTAMP_HEADER,
                HeaderValue::from_str(&timestamp).expect("valid timestamp header"),
            );
            request.headers_mut().insert(
                crate::config::WEBHOOK_DELIVERY_HEADER,
                HeaderValue::from_str(&delivery).expect("valid delivery header"),
            );
            let signature = sign(WEBHOOK_TEST_SECRET, &timestamp, &delivery, body);
            request.headers_mut().insert(
                crate::config::WEBHOOK_SIGNATURE_HEADER,
                HeaderValue::from_str(&signature).expect("valid signature header"),
            );

            let response = app.clone().oneshot(request).await.expect("router responds");
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "timestamp {timestamp:?} must be rejected"
            );
        }
    }

    /// Issue #6: a replayed delivery id is rejected with 409 Conflict.
    #[tokio::test]
    async fn webhook_router_rejects_a_replayed_delivery() {
        let (app, _rx) = webhook_test_router(None, Some(WEBHOOK_TEST_SECRET));
        let body = r#"{"event_type":"state_changed"}"#;
        let now = chrono::Utc::now().timestamp();
        let build = || {
            let mut request = webhook_request("/webhook/ha", body);
            let signature = sign(WEBHOOK_TEST_SECRET, now, "delivery-replayed", body);
            add_signature_headers(&mut request, now, "delivery-replayed", &signature);
            request
        };

        let first = app.clone().oneshot(build()).await.expect("router responds");
        assert_eq!(first.status(), StatusCode::OK);

        let replay = app.oneshot(build()).await.expect("router responds");
        assert_eq!(replay.status(), StatusCode::CONFLICT);
    }

    /// Issue #6: the gate itself applies the 2 MiB ceiling while buffering the
    /// body, so an oversized request is rejected before the handler runs.
    ///
    /// The signature is deliberately wrong: with the gate's ceiling in place
    /// the size check answers 413, while a gate that dropped its ceiling would
    /// buffer the body, fail the signature check and answer 401. The status
    /// therefore identifies the gate implementation, not axum's own 2 MiB
    /// `BareJson` limit (unreachable here because the gate rejects first).
    #[tokio::test]
    async fn webhook_router_rejects_a_body_over_two_mebibytes() {
        let (app, mut rx) = webhook_test_router(None, Some(WEBHOOK_TEST_SECRET));
        let body = "x".repeat(WEBHOOK_BODY_LIMIT + 1);
        let now = chrono::Utc::now().timestamp();

        let mut request = webhook_request("/webhook/ha", &body);
        add_signature_headers(
            &mut request,
            now,
            "delivery-oversize",
            WEBHOOK_TEST_BAD_SIGNATURE,
        );

        let response = app.oneshot(request).await.expect("router responds");
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(
            rx.try_recv().is_err(),
            "an oversized request must not emit an event"
        );
    }

    /// Issue #6 / I64-C: the ceiling holds on the declared size before any byte
    /// is buffered and on what is actually streamed otherwise. Only a real
    /// length-limit overflow is a 413; a stream read failure is a transport
    /// fault and stays 400 like `jarvis_core::BareJson`. No case reaches the
    /// handler or the channel — the signature below is wrong on purpose, so a
    /// request that reached the signature check would answer 401 instead.
    #[tokio::test]
    async fn webhook_router_classifies_body_buffer_failures() {
        let (app, mut rx) = webhook_test_router(None, Some(WEBHOOK_TEST_SECRET));
        let now = chrono::Utc::now().timestamp();

        let mut declared = webhook_request("/webhook/ha", "x");
        declared.headers_mut().insert(
            CONTENT_LENGTH,
            HeaderValue::from_str(&(WEBHOOK_BODY_LIMIT + 1).to_string())
                .expect("valid content length header"),
        );
        add_signature_headers(
            &mut declared,
            now,
            "delivery-declared-oversize",
            WEBHOOK_TEST_BAD_SIGNATURE,
        );
        let response = app
            .clone()
            .oneshot(declared)
            .await
            .expect("router responds");
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(
            rx.try_recv().is_err(),
            "a declared oversized body must not emit an event"
        );

        let oversize = streamed_body(Ok(vec![b'x'; WEBHOOK_BODY_LIMIT + 1]));
        let mut request = webhook_request_with_body("/webhook/ha", oversize);
        add_signature_headers(
            &mut request,
            now,
            "delivery-stream-oversize",
            WEBHOOK_TEST_BAD_SIGNATURE,
        );
        let response = app.clone().oneshot(request).await.expect("router responds");
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(
            rx.try_recv().is_err(),
            "a streamed oversized body must not emit an event"
        );

        let broken = streamed_body(Err(std::io::Error::other("stream read failure")));
        let mut request = webhook_request_with_body("/webhook/ha", broken);
        add_signature_headers(
            &mut request,
            now,
            "delivery-stream-broken",
            WEBHOOK_TEST_BAD_SIGNATURE,
        );
        let response = app.oneshot(request).await.expect("router responds");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(
            rx.try_recv().is_err(),
            "a failed body read must not emit an event"
        );
    }

    /// Issue #6: the replay key is `[A-Za-z0-9_-]{1,128}`. The `.` used to join
    /// the signed message fields is rejected so two different
    /// `(timestamp, delivery)` pairs can never share one signed message.
    #[test]
    fn valid_delivery_accepts_only_the_safe_charset_and_length() {
        let max_len = "a".repeat(WEBHOOK_DELIVERY_MAX_LEN);
        for accepted in ["d", "delivery-1", "A_b-9", max_len.as_str()] {
            assert!(valid_delivery(accepted), "{accepted:?} must be accepted");
        }
        let too_long = "a".repeat(WEBHOOK_DELIVERY_MAX_LEN + 1);
        for rejected in [
            "",
            "delivery.1",
            "delivery 1",
            "delivery/1",
            "délivery",
            too_long.as_str(),
        ] {
            assert!(!valid_delivery(rejected), "{rejected:?} must be rejected");
        }
    }

    /// The replay table is a hard-bounded structure: when full of unexpired
    /// deliveries, it fails closed instead of evicting unexpired entries
    /// (which would allow replaying still-fresh deliveries).
    #[test]
    fn webhook_auth_replay_table_stays_bounded_and_evicts_the_oldest() {
        let auth = WebhookAuth::new(Some(WEBHOOK_TEST_TOKEN.to_owned()), None);
        for index in 0..WEBHOOK_REPLAY_CAPACITY {
            assert_eq!(
                auth.accept_delivery(&format!("delivery-{index}")),
                DeliveryOutcome::Accepted
            );
        }
        {
            let seen = auth.seen_deliveries.lock().expect("replay mutex");
            assert_eq!(seen.len(), WEBHOOK_REPLAY_CAPACITY);
        }

        assert_eq!(
            auth.accept_delivery("delivery-overflow"),
            DeliveryOutcome::CapacityExhausted
        );
        {
            let seen = auth.seen_deliveries.lock().expect("replay mutex");
            assert_eq!(seen.len(), WEBHOOK_REPLAY_CAPACITY);
            assert!(
                seen.contains("delivery-0"),
                "unexpired deliveries must not be evicted on capacity overflow"
            );
        }
        assert_eq!(
            auth.accept_delivery("delivery-0"),
            DeliveryOutcome::Replayed,
            "an unexpired delivery id must remain rejected as replayed"
        );
    }
}
