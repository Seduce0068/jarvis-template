use super::*;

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

    normalizer
        .emit(test_event(1, "state_changed"))
        .expect("event accepted");

    let queued = rx.try_recv().expect("event accepted");
    assert_eq!(queued.id, uuid::Uuid::from_u128(1));
    assert_eq!(queued.source, EventSource::Manual);
    assert_eq!(queued.event_type, "state_changed");
    assert_eq!(queued.payload, json!({"seq": 1}));
}

#[test]
fn emit_reports_overflow_instead_of_dropping_silently() {
    let (tx, mut rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);
    let normalizer = Normalizer::with_event_tx(tx);

    for seq in 0..EVENT_CHANNEL_CAPACITY {
        normalizer
            .emit(test_event(seq as u128, "probe"))
            .expect("capacity event accepted");
    }
    assert_eq!(
        normalizer.emit(test_event(EVENT_CHANNEL_CAPACITY as u128, "overflow")),
        Err(StatusCode::SERVICE_UNAVAILABLE),
        "a full channel must be reported, not silently dropped"
    );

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
        normalizer
            .emit(test_event(seq as u128, "probe"))
            .expect("capacity event accepted");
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
            ha_webhook(state(), BareJson(Json(ha_payload)))
                .await
                .expect("webhook accepted");
            let android_payload = json!({"type": "device_update", "body": ANDROID_SECRET});
            android_webhook(state(), BareJson(Json(android_payload)))
                .await
                .expect("webhook accepted");
            let gmail_payload = json!({"message": {"body": GMAIL_SECRET}});
            gmail_webhook(state(), BareJson(Json(gmail_payload)))
                .await
                .expect("webhook accepted");
            let calendar_payload = json!({"event": {"body": CALENDAR_SECRET}});
            calendar_webhook(state(), BareJson(Json(calendar_payload)))
                .await
                .expect("webhook accepted");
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
    const SRC: &str = include_str!("../../normalizer.rs");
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
    const SRC: &str = include_str!("../../normalizer.rs");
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
    const SRC: &str = include_str!("../../normalizer.rs");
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

    normalizer.emit(event.clone()).expect("event accepted");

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

        assert_eq!(
            ha_webhook(
                state(),
                BareJson(Json(json!({"event_type": "state_changed"}))),
            )
            .await,
            Ok(StatusCode::OK)
        );
        assert_eq!(
            ha_webhook(
                state(),
                BareJson(Json(json!({"event_type": "state_changed"}))),
            )
            .await,
            Ok(StatusCode::OK)
        );

        let first = rx.try_recv().expect("first event accepted");
        let second = rx.try_recv().expect("second event accepted");
        assert_ne!(first.id, second.id);
        assert_ne!(first.correlation_id, second.correlation_id);
        assert!(!first.correlation_id.is_empty());
        assert!(!second.correlation_id.is_empty());
    });
}

/// Drives every 8085 webhook handler once with a valid body so the tests
/// below can assert the shared ingress contract for all four routes.
async fn call_all_webhooks(state: impl Fn() -> State<Arc<Normalizer>>) -> [WebhookResult; 4] {
    [
        ha_webhook(
            state(),
            BareJson(Json(json!({"event_type": "state_changed"}))),
        )
        .await,
        android_webhook(state(), BareJson(Json(json!({"type": "device_update"})))).await,
        gmail_webhook(state(), BareJson(Json(json!({"message": {}})))).await,
        calendar_webhook(state(), BareJson(Json(json!({"event": {}})))).await,
    ]
}

/// Regression: a saturated queue used to be acknowledged with 200 because
/// the handlers discarded `emit`'s outcome, so senders treated the lost
/// event as delivered. Every webhook must answer 503 instead.
#[test]
fn webhook_handlers_answer_503_when_the_event_channel_is_full() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime builds");
    runtime.block_on(async {
        // Capacity 1 plus one queued event makes the next send genuinely
        // Full; the receiver stays alive so this is not the Closed case.
        let (tx, _rx) = mpsc::channel::<UnifiedEvent>(1);
        tx.try_send(test_event(1, "queued"))
            .expect("channel primed");
        let state = || State(Arc::new(Normalizer::with_event_tx(tx.clone())));

        for result in call_all_webhooks(state).await {
            assert_eq!(
                result,
                Err(StatusCode::SERVICE_UNAVAILABLE),
                "a rejected event must not be acknowledged with 200"
            );
        }
    });
}

/// Same contract once the worker is gone: ingress must not claim success
/// when no receiver can process the event.
#[test]
fn webhook_handlers_answer_503_when_the_event_channel_is_closed() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime builds");
    runtime.block_on(async {
        let (tx, rx) = mpsc::channel::<UnifiedEvent>(1);
        drop(rx);
        assert!(tx.is_closed());
        let state = || State(Arc::new(Normalizer::with_event_tx(tx.clone())));

        for result in call_all_webhooks(state).await {
            assert_eq!(result, Err(StatusCode::SERVICE_UNAVAILABLE));
        }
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
        logs.contains("event channel full; rejecting event"),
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
    const SRC: &str = include_str!("../../normalizer.rs");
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

    normalizer
        .emit(test_event(78, "worker_seam_probe"))
        .expect("event accepted");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while probe.context_calls.load(Ordering::SeqCst) == 0 && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    assert_eq!(probe.context_calls.load(Ordering::SeqCst), 1);
    assert_eq!(probe.policy_calls.load(Ordering::SeqCst), 1);
    let types = probe.event_types.lock().expect("event types mutex");
    assert_eq!(types.len(), 1);
    assert_eq!(types[0], "worker_seam_probe");
}
