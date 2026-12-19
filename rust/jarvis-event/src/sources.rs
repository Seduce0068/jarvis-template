//! External source clients

use anyhow::{Result, bail};
use futures_util::{SinkExt, StreamExt};
use jarvis_core::{EventSource, UnifiedEvent};
use reqwest::Client;
use serde_json::{Value, json};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

const INITIAL_RECONNECT_BACKOFF: Duration = Duration::from_secs(1);
const MAX_RECONNECT_BACKOFF: Duration = Duration::from_secs(60);
const MAX_HA_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_ANDROID_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

fn validate_path_segment(label: &str, value: &str) -> Result<()> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.contains('/')
        || value.contains('\\')
        || value.contains('?')
        || value.contains('#')
        || value.contains('%')
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        bail!("invalid {label} path segment");
    }
    Ok(())
}

async fn read_bounded_json(
    source: &str,
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Value> {
    if let Some(len) = response.content_length()
        && len > max_bytes as u64
    {
        bail!("{source} response exceeded {max_bytes} byte limit");
    }
    let mut buf = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            bail!("{source} response exceeded {max_bytes} byte limit");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(serde_json::from_slice(&buf)?)
}

type HomeAssistantSocket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

pub struct HomeAssistantClient {
    client: Client,
    base_url: String,
    token: String,
}

impl HomeAssistantClient {
    pub async fn new(config: &crate::config::EventConfig) -> Result<Self> {
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(10))
            .build()?;

        Ok(Self {
            client,
            base_url: config.ha_url.trim_end_matches('/').into(),
            token: config.ha_token().into(),
        })
    }

    pub async fn get_state(&self, entity_id: &str) -> Result<Value> {
        validate_path_segment("entity_id", entity_id)?;
        let resp = self
            .client
            .get(format!("{}/api/states/{}", self.base_url, entity_id))
            .bearer_auth(&self.token)
            .send()
            .await?;
        if !resp.status().is_success() {
            bail!("Home Assistant returned HTTP {}", resp.status().as_u16());
        }
        read_bounded_json("Home Assistant", resp, MAX_HA_RESPONSE_BYTES).await
    }

    pub async fn call_service(&self, domain: &str, service: &str, data: Value) -> Result<Value> {
        validate_path_segment("domain", domain)?;
        validate_path_segment("service", service)?;
        let resp = self
            .client
            .post(format!(
                "{}/api/services/{}/{}",
                self.base_url, domain, service
            ))
            .bearer_auth(&self.token)
            .json(&data)
            .send()
            .await?;
        if !resp.status().is_success() {
            bail!("Home Assistant returned HTTP {}", resp.status().as_u16());
        }
        read_bounded_json("Home Assistant", resp, MAX_HA_RESPONSE_BYTES).await
    }

    /// Listen to `state_changed` events over the Home Assistant WebSocket API.
    ///
    /// Connects, authenticates with the configured token, subscribes, and
    /// forwards each received event through `event_tx`. Submission is
    /// non-blocking: a full queue logs a warning and drops the event (see
    /// [`crate::normalizer::try_emit_event`]). Transient failures are retried
    /// with exponential backoff; an invalid token is classified as transient
    /// too and retried, since credentials may be refreshed out of band.
    pub async fn listen_events(&self, event_tx: mpsc::Sender<UnifiedEvent>) -> Result<()> {
        // An invalid configured URL is unrecoverable: keep the pre-existing
        // fatal behavior (stop the listener) via an explicit classification.
        let url = websocket_url(&self.base_url)
            .map_err(ListenFailure::Fatal)
            .map_err(ListenFailure::into_error)?;
        let mut backoff = INITIAL_RECONNECT_BACKOFF;
        loop {
            match self.listen_once(&url, &event_tx).await {
                Ok(()) => {
                    tracing::info!("Home Assistant WebSocket closed; reconnecting");
                    backoff = INITIAL_RECONNECT_BACKOFF;
                }
                Err(ListenFailure::Fatal(error)) => return Err(error),
                Err(ListenFailure::Transient { subscribed }) => {
                    if subscribed {
                        // The connection had been healthy; retry promptly.
                        backoff = INITIAL_RECONNECT_BACKOFF;
                    }
                    tracing::warn!(
                        error_kind = "home_assistant",
                        "home assistant websocket disconnected"
                    );
                }
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(MAX_RECONNECT_BACKOFF);
        }
    }

    async fn listen_once(
        &self,
        url: &str,
        event_tx: &mpsc::Sender<UnifiedEvent>,
    ) -> Result<(), ListenFailure> {
        let (mut socket, _) = tokio_tungstenite::connect_async(url)
            .await
            .map_err(|error| ListenFailure::transient(error, false))?;

        // 1. Auth handshake: auth_required -> auth -> auth_ok
        let hello = read_json(&mut socket)
            .await
            .map_err(|error| ListenFailure::transient(error, false))?;
        if hello["type"] != "auth_required" {
            let error = unexpected_banner_error(&hello);
            return Err(ListenFailure::transient(error, false));
        }
        send_json(
            &mut socket,
            &json!({ "type": "auth", "access_token": self.token }),
        )
        .await
        .map_err(|error| ListenFailure::transient(error, false))?;

        let auth = read_json(&mut socket)
            .await
            .map_err(|error| ListenFailure::transient(error, false))?;
        if let Some(failure) = classify_auth_response(&auth) {
            return Err(failure);
        }

        // 2. Subscribe to state_changed events.
        send_json(
            &mut socket,
            &json!({ "id": 1, "type": "subscribe_events", "event_type": "state_changed" }),
        )
        .await
        .map_err(|error| ListenFailure::transient(error, false))?;
        let subscription = read_json(&mut socket)
            .await
            .map_err(|error| ListenFailure::transient(error, false))?;
        if subscription["type"] != "result" || subscription["success"] != true {
            let error = rejected_subscription_error(&subscription);
            return Err(ListenFailure::transient(error, false));
        }
        tracing::info!("Subscribed to Home Assistant state_changed events");

        // 3. Forward events until the connection drops.
        loop {
            let message = read_json(&mut socket)
                .await
                .map_err(|_| ListenFailure::Transient { subscribed: true })?;
            if let Some(event) = parse_event_message(&message) {
                crate::normalizer::try_emit_event(event_tx, event);
            }
        }
    }
}

#[derive(Debug)]
enum ListenFailure {
    /// Unrecoverable failure (e.g. an invalid configured URL); stop listening.
    Fatal(anyhow::Error),
    /// Transient failure; `subscribed` reports whether the connection had
    /// completed the subscription before failing. An invalid token (the WebSocket
    /// equivalent of HTTP 401/403) is classified here as well and retried with
    /// backoff, since credentials may be refreshed out of band. The underlying
    /// error is deliberately not carried: only fixed-vocabulary tokens are logged.
    Transient { subscribed: bool },
}

impl ListenFailure {
    fn transient(_error: impl Into<anyhow::Error>, subscribed: bool) -> Self {
        Self::Transient { subscribed }
    }

    /// Convert a fatal failure into the error returned by `listen_events`.
    ///
    /// Transient failures never leave the reconnect loop; the fallback keeps
    /// this conversion total without recording any error payload.
    fn into_error(self) -> anyhow::Error {
        match self {
            Self::Fatal(error) => error,
            Self::Transient { subscribed } => anyhow::anyhow!(
                "transient failure escaped reconnect loop (subscribed={subscribed})"
            ),
        }
    }
}

/// Pure classification of the Home Assistant auth handshake response.
///
/// Returns `None` on `auth_ok`, otherwise the reconnect decision. `auth_invalid`
/// (the WebSocket equivalent of HTTP 401/403) is deliberately classified as
/// [`ListenFailure::Transient`] with `subscribed: false`: the listener retries
/// with backoff instead of stopping permanently, since credentials may be
/// refreshed out of band. Only the fixed-vocabulary response label is read;
/// no token value or error body is inspected or logged.
fn classify_auth_response(auth: &Value) -> Option<ListenFailure> {
    match auth["type"].as_str() {
        Some("auth_ok") => None,
        Some("auth_invalid") => Some(ListenFailure::transient(rejected_token_error(auth), false)),
        _ => Some(ListenFailure::transient(
            unexpected_auth_response_error(auth),
            false,
        )),
    }
}

/// Derive the Home Assistant WebSocket API URL from the configured base URL.
pub fn websocket_url(base_url: &str) -> Result<String> {
    let base = base_url.trim_end_matches('/');
    let ws_base = if let Some(rest) = base.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = base.strip_prefix("http://") {
        format!("ws://{rest}")
    } else if base.starts_with("ws://") || base.starts_with("wss://") {
        base.to_string()
    } else {
        bail!("unsupported Home Assistant URL scheme: {base_url}");
    };
    Ok(format!("{ws_base}/api/websocket"))
}

/// Convert a Home Assistant WebSocket `event` message into a [`UnifiedEvent`].
///
/// Returns `None` for messages that are not events or carry no `event_type`.
pub fn parse_event_message(message: &Value) -> Option<UnifiedEvent> {
    if message["type"] != "event" {
        return None;
    }
    let ha_event = &message["event"];
    let event_type = ha_event["event_type"].as_str()?;
    let timestamp = ha_event["time_fired"]
        .as_str()
        .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
        .map(|value| value.with_timezone(&chrono::Utc))
        .unwrap_or_else(chrono::Utc::now);
    let correlation_id = ha_event["context"]["id"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    Some(UnifiedEvent {
        id: uuid::Uuid::new_v4(),
        source: EventSource::HomeAssistant,
        event_type: event_type.to_string(),
        payload: ha_event.clone(),
        timestamp,
        correlation_id,
    })
}

/// Decode a Home Assistant WebSocket text frame into JSON.
///
/// The error deliberately records only metadata (source, byte length, serde
/// error category) and never the raw payload. A malformed frame can carry the
/// bearer token or device details, and the resulting error is logged via
/// `tracing` (and therefore persisted in the journal).
fn decode_ha_message(text: &str) -> Result<Value> {
    let byte_len = text.len();
    serde_json::from_str(text).map_err(|error| {
        let category = error.classify();
        anyhow::anyhow!(
            "decoding Home Assistant message failed \
             (source=home_assistant, bytes={byte_len}, category={category:?}): {error}"
        )
    })
}

/// Metadata-only description of a Home Assistant handshake frame.
///
/// Handshake frames can carry the bearer token or device details. Following
/// the same rule as [`decode_ha_message`], only a category label and the
/// serialized byte length are ever recorded - never a value from the frame.
fn handshake_context(category: &'static str, message: &Value) -> String {
    let bytes = message.to_string().len();
    format!("source=home_assistant, handshake={category}, bytes={bytes}")
}

fn unexpected_banner_error(message: &Value) -> anyhow::Error {
    let context = handshake_context("banner", message);
    anyhow::anyhow!("unexpected Home Assistant banner ({context})")
}

fn rejected_token_error(message: &Value) -> anyhow::Error {
    let context = handshake_context("auth_invalid", message);
    anyhow::anyhow!("Home Assistant rejected the access token ({context})")
}

fn unexpected_auth_response_error(message: &Value) -> anyhow::Error {
    let context = handshake_context("auth_response", message);
    anyhow::anyhow!("unexpected auth response ({context})")
}

fn rejected_subscription_error(message: &Value) -> anyhow::Error {
    let context = handshake_context("subscription", message);
    anyhow::anyhow!("Home Assistant rejected the subscription ({context})")
}

/// Read the next text message as JSON, skipping non-text frames.
///
/// Pong replies to ping frames are queued automatically by tungstenite and
/// must not be sent manually.
async fn read_json(socket: &mut HomeAssistantSocket) -> Result<Value> {
    loop {
        let Some(message) = socket.next().await else {
            bail!("Home Assistant closed the WebSocket");
        };
        match message? {
            Message::Text(text) => return decode_ha_message(&text),
            _ => continue,
        }
    }
}

async fn send_json(socket: &mut HomeAssistantSocket, value: &Value) -> Result<()> {
    socket.send(Message::Text(value.to_string().into())).await?;
    Ok(())
}

pub struct AndroidClient {
    client: Client,
    base_url: String,
}

impl AndroidClient {
    pub async fn new(config: &crate::config::EventConfig) -> Result<Self> {
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(30))
            .build()?;

        Ok(Self {
            client,
            base_url: config.android_mcp_url.trim_end_matches('/').into(),
        })
    }

    pub async fn execute_tool(&self, tool: &str, args: Value) -> Result<Value> {
        let resp = self
            .client
            .post(format!("{}/mcp/call", self.base_url))
            .json(&serde_json::json!({ "tool": tool, "args": args }))
            .send()
            .await?;
        if !resp.status().is_success() {
            bail!("Android MCP returned HTTP {}", resp.status().as_u16());
        }
        read_bounded_json("Android MCP", resp, MAX_ANDROID_RESPONSE_BYTES).await
    }

    pub async fn get_device_info(&self) -> Result<Value> {
        let resp = self
            .client
            .get(format!("{}/device/info", self.base_url))
            .send()
            .await?;
        if !resp.status().is_success() {
            bail!("Android MCP returned HTTP {}", resp.status().as_u16());
        }
        read_bounded_json("Android MCP", resp, MAX_ANDROID_RESPONSE_BYTES).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    #[test]
    fn validates_ha_path_segments() {
        for ok in ["light.kitchen", "homeassistant", "turn_on", "sensor.temp_1"] {
            assert!(
                validate_path_segment("segment", ok).is_ok(),
                "{ok} should be accepted"
            );
        }
        for bad in [
            "",
            ".",
            "..",
            "../config",
            "light/kitchen",
            "light\\kitchen",
            "light.kitchen?foo=1",
            "light.kitchen#frag",
            "light%2fkitchen",
            "light kitchen",
            "light\nkitchen",
        ] {
            assert!(
                validate_path_segment("segment", bad).is_err(),
                "{bad:?} should be rejected"
            );
        }
    }

    #[test]
    fn derives_websocket_url_from_http_base() {
        assert_eq!(
            websocket_url("http://homeassistant.local:8123").unwrap(),
            "ws://homeassistant.local:8123/api/websocket"
        );
    }

    #[test]
    fn derives_wss_url_from_https_base_and_trims_trailing_slash() {
        assert_eq!(
            websocket_url("https://ha.example.com/").unwrap(),
            "wss://ha.example.com/api/websocket"
        );
    }

    #[test]
    fn keeps_explicit_websocket_scheme() {
        assert_eq!(
            websocket_url("ws://127.0.0.1:8123").unwrap(),
            "ws://127.0.0.1:8123/api/websocket"
        );
        assert_eq!(
            websocket_url("wss://ha.example.com").unwrap(),
            "wss://ha.example.com/api/websocket"
        );
    }

    #[test]
    fn rejects_unknown_scheme() {
        assert!(websocket_url("ftp://homeassistant.local").is_err());
    }

    fn state_changed_message() -> Value {
        json!({
            "id": 1,
            "type": "event",
            "event": {
                "event_type": "state_changed",
                "data": {
                    "entity_id": "light.kitchen",
                    "old_state": {"state": "off"},
                    "new_state": {"state": "on"}
                },
                "origin": "LOCAL",
                "time_fired": "2026-10-15T12:00:00.000000+00:00",
                "context": {"id": "01JTESTCONTEXT", "parent_id": null, "user_id": null}
            }
        })
    }

    #[test]
    fn parses_state_changed_event() {
        let event = parse_event_message(&state_changed_message()).expect("event parsed");
        assert_eq!(event.source, EventSource::HomeAssistant);
        assert_eq!(event.event_type, "state_changed");
        assert_eq!(event.payload["data"]["entity_id"], "light.kitchen");
        assert_eq!(event.correlation_id, "01JTESTCONTEXT");
        assert_eq!(
            event.timestamp,
            chrono::DateTime::parse_from_rfc3339("2026-10-15T12:00:00+00:00")
                .unwrap()
                .with_timezone(&chrono::Utc)
        );
    }

    #[test]
    fn ignores_non_event_messages() {
        assert!(
            parse_event_message(&json!({"id": 1, "type": "result", "success": true})).is_none()
        );
        assert!(parse_event_message(&json!({"type": "event", "event": {}})).is_none());
    }

    #[test]
    fn missing_context_gets_fresh_correlation_id() {
        let mut message = state_changed_message();
        message["event"]["context"] = json!({});
        let event = parse_event_message(&message).expect("event parsed");
        assert!(!event.correlation_id.is_empty());
        assert_ne!(event.correlation_id, "01JTESTCONTEXT");
    }

    #[test]
    fn decode_error_context_omits_raw_message_body() {
        let body = "tokenish marker value device=living-room-sensor";
        let err = decode_ha_message(body).expect_err("plain text is not valid JSON");
        let rendered = format!("{err:#}");
        assert!(
            !rendered.contains(body),
            "error context must not contain the raw body: {rendered}"
        );
        assert!(
            !rendered.contains("tokenish marker value"),
            "token-like payload leaked into error: {rendered}"
        );
        assert!(
            rendered.contains("source=home_assistant"),
            "source metadata missing: {rendered}"
        );
        assert!(
            rendered.contains(&format!("bytes={}", body.len())),
            "length metadata missing: {rendered}"
        );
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
    fn handshake_errors_and_logs_omit_raw_frames() {
        const TOKEN_MARKER: &str = "ha-token-9c3f-should-never-be-logged";
        const DEVICE_MARKER: &str = "living-room-sensor-secret";

        let banner = json!({"type": "auth", "access_token": TOKEN_MARKER});
        let auth_invalid = json!({
            "type": "auth_invalid",
            "message": DEVICE_MARKER,
            "access_token": TOKEN_MARKER,
        });
        let auth_unexpected = json!({"type": TOKEN_MARKER, "message": DEVICE_MARKER});
        let subscription = json!({
            "type": "result",
            "success": false,
            "error": {"message": TOKEN_MARKER},
        });
        let errors = [
            unexpected_banner_error(&banner),
            rejected_token_error(&auth_invalid),
            unexpected_auth_response_error(&auth_unexpected),
            rejected_subscription_error(&subscription),
        ];

        let buffer = LogBuffer::default();
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_target(false)
            .with_writer(move || writer.clone())
            .finish();
        crate::test_support::with_default(subscriber, || {
            for error in &errors {
                tracing::warn!("Home Assistant WebSocket disconnected: {error:#}");
            }
        });

        let captured = buffer.0.lock().expect("log buffer mutex").clone();
        let logs = String::from_utf8(captured).expect("logs are utf-8");
        for marker in [TOKEN_MARKER, DEVICE_MARKER] {
            assert!(!logs.contains(marker), "handshake frame leaked: {logs}");
        }
        let categories = ["banner", "auth_invalid", "auth_response", "subscription"];
        for category in categories {
            assert!(
                logs.contains(category),
                "handshake category {category} missing: {logs}"
            );
        }
        assert!(
            logs.contains("source=home_assistant"),
            "source metadata missing: {logs}"
        );
        assert!(logs.contains("bytes="), "length metadata missing: {logs}");
    }

    #[test]
    fn auth_invalid_is_classified_transient_not_fatal() {
        let auth = json!({
            "type": "auth_invalid",
            "message": "ha-token-value-must-never-be-classified",
        });
        let failure = classify_auth_response(&auth).expect("auth_invalid is a rejection");
        assert!(
            matches!(failure, ListenFailure::Transient { subscribed: false }),
            "auth_invalid must be retried with backoff, not stop the listener: {failure:?}"
        );
        assert!(
            !matches!(failure, ListenFailure::Fatal(_)),
            "auth_invalid must never be classified as fatal: {failure:?}"
        );
    }

    #[tokio::test]
    async fn home_assistant_rest_methods_reject_non_2xx_json_responses() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let body = r#"{"message":"Unauthorized"}"#;
                let resp = format!(
                    "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).await.expect("write");
            }
        });

        let cfg = crate::config::EventConfig {
            ha_url: format!("http://{addr}"),
            ..Default::default()
        };
        let client = HomeAssistantClient::new(&cfg).await.expect("client");

        let state_err = client
            .get_state("light.kitchen")
            .await
            .expect_err("401 must fail get_state");
        assert!(state_err.to_string().contains("401"), "{state_err}");

        let service_err = client
            .call_service("light", "turn_on", json!({}))
            .await
            .expect_err("401 must fail call_service");
        assert!(service_err.to_string().contains("401"), "{service_err}");

        server.await.expect("server task");
    }
}
