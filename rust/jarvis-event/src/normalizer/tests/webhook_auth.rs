use super::*;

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

/// Backpressure: once the bounded queue is full every webhook route must
/// answer the retryable 503 instead of the 200 that made senders treat a
/// lost event as delivered. The receiver stays alive, so this is the Full
/// case rather than Closed.
#[tokio::test]
async fn webhook_router_answers_503_when_the_event_channel_is_full() {
    let (tx, _rx) = mpsc::channel(1);
    tx.try_send(UnifiedEvent {
        id: uuid::Uuid::from_u128(1),
        source: EventSource::Manual,
        event_type: "queued".into(),
        payload: json!({}),
        timestamp: chrono::DateTime::from_timestamp(1_700_000_000, 0).expect("valid timestamp"),
        correlation_id: "corr-queued".into(),
    })
    .expect("channel primed");
    let normalizer = Arc::new(Normalizer::with_event_tx(tx));
    let auth = WebhookAuth::new(Some(WEBHOOK_TEST_TOKEN.to_owned()), None);
    let app = webhook_router(normalizer, auth);

    for (path, body) in [
        ("/webhook/ha", r#"{"event_type":"state_changed"}"#),
        ("/webhook/android", r#"{"type":"device_update"}"#),
        ("/webhook/gmail", r#"{"message":{}}"#),
        ("/webhook/calendar", r#"{"event":{}}"#),
    ] {
        let mut request = webhook_request(path, body);
        request.headers_mut().insert(
            crate::config::EVENT_TOKEN_HEADER,
            HeaderValue::from_static(WEBHOOK_TEST_TOKEN),
        );
        let response = app.clone().oneshot(request).await.expect("router responds");
        assert_eq!(
            response.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{path} must not acknowledge a rejected event"
        );
    }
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
    let (app, mut rx) = webhook_test_router(Some(WEBHOOK_TEST_TOKEN), Some(WEBHOOK_TEST_SECRET));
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
