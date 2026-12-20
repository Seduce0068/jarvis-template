use super::*;

#[test]
fn http_header_uses_the_shared_context_token_header() {
    assert_eq!(ADMIN_TOKEN_HEADER, jarvis_core::JARVIS_CONTEXT_TOKEN_HEADER);
}

// I53-C: invalid input used to collapse to a default (empty JSON / fresh
// UUID) and the caller still got 200. These probes are deliberately named
// `*_PROBE_*` so the repository secret scanner's credential patterns never
// match them. The malformed strings are not JSON / not UUIDs.
const HTTP_INVALID_EVENT_ID_PROBE: &str = "not-a-uuid-I53C-PROBE";
const HTTP_INVALID_METADATA_PROBE: &str = "{not-json-I53C-PROBE";

fn i53_c_test_app() -> Router {
    Router::new()
        .route("/v1/context/build", post(build_context))
        .route("/v1/memory", post(store_memory))
        .route("/v1/memory/search", post(search_memory))
        .with_state(Arc::new(StubBackend) as Arc<dyn MemoryBackend>)
}

fn i53_c_post(uri: &str, body: serde_json::Value) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .expect("request builds")
}

#[tokio::test]
async fn i53_c_invalid_event_id_is_rejected_with_bare_400() {
    let response = i53_c_test_app()
        .oneshot(i53_c_post(
            "/v1/context/build",
            serde_json::json!({
                "event_id": HTTP_INVALID_EVENT_ID_PROBE,
                "event_type": "state_changed",
                "payload": {"body": "probe"},
                "correlation_id": "corr-1",
            }),
        ))
        .await
        .expect("service responds");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body reads");
    assert!(body.is_empty(), "no error body may cross the boundary");
}

#[tokio::test]
async fn i53_c_invalid_metadata_is_rejected_with_bare_400() {
    let response = i53_c_test_app()
        .oneshot(i53_c_post(
            "/v1/memory",
            serde_json::json!({
                "content": "probe",
                "embedding": [0.1, 0.2, 0.3],
                "metadata": HTTP_INVALID_METADATA_PROBE,
                "source": "regression-test",
            }),
        ))
        .await
        .expect("service responds");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body reads");
    assert!(body.is_empty(), "no error body may cross the boundary");
}

#[tokio::test]
async fn i53_c_valid_inputs_are_still_accepted() {
    let app = i53_c_test_app();
    for (uri, body) in [
        (
            "/v1/context/build",
            serde_json::json!({
                "event_id": "00000000-0000-0000-0000-000000000001",
                "event_type": "state_changed",
                "payload": {"body": "probe"},
                "correlation_id": "corr-1",
            }),
        ),
        (
            "/v1/memory",
            serde_json::json!({
                "content": "probe",
                "embedding": [0.1, 0.2, 0.3],
                "metadata": r#"{"kind":"test"}"#,
                "source": "regression-test",
            }),
        ),
    ] {
        let status = app
            .clone()
            .oneshot(i53_c_post(uri, body))
            .await
            .expect("service responds")
            .status();
        assert_eq!(status, StatusCode::OK, "{uri} must accept valid input");
    }
}

/// Post a JSON body and return the status together with the response body,
/// so the regression tests can assert that rejections stay bare (no leak).
async fn post_and_read(app: Router, uri: &str, body: serde_json::Value) -> (StatusCode, Vec<u8>) {
    let response = app
        .oneshot(i53_c_post(uri, body))
        .await
        .expect("service responds");
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body reads")
        .to_vec();
    (status, body)
}

/// I55-A: the signed wire limit is checked by the shared validator, so a
/// negative value and an oversized positive one get the same bare 400 that
/// gRPC reports as `InvalidArgument`.
#[tokio::test]
async fn i55_a_search_limit_rejects_negative_and_oversized_values() {
    let rejected = [-1_i64, validation::MAX_SEARCH_LIMIT as i64 + 1];
    for limit in rejected {
        let (status, body) = post_and_read(
            i53_c_test_app(),
            "/v1/memory/search",
            serde_json::json!({"query": "probe", "limit": limit}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "limit {limit}");
        assert!(body.is_empty(), "no error body may cross the boundary");
    }

    let (status, _) = post_and_read(
        i53_c_test_app(),
        "/v1/memory/search",
        serde_json::json!({"query": "probe", "limit": 5}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "an in-range limit stays accepted");
}

/// I57-C: oversized content/source/metadata and deeply nested metadata are
/// rejected by the shared validator with the same bare 400 / no body.
#[tokio::test]
async fn i57_c_oversized_and_deep_fields_are_rejected_with_bare_400() {
    let deep_metadata = format!(
        "{}0{}",
        r#"{"a":"#.repeat(validation::MAX_METADATA_DEPTH + 1),
        "}".repeat(validation::MAX_METADATA_DEPTH + 1)
    );
    let cases: [(&str, serde_json::Value); 4] = [
        (
            "oversized content",
            serde_json::json!({
                "content": "x".repeat(validation::MAX_CONTENT_BYTES + 1),
                "embedding": [0.1, 0.2, 0.3],
                "metadata": "{\"kind\":\"test\"}",
                "source": "probe",
            }),
        ),
        (
            "oversized source",
            serde_json::json!({
                "content": "probe",
                "embedding": [0.1, 0.2, 0.3],
                "metadata": "{\"kind\":\"test\"}",
                "source": "s".repeat(validation::MAX_SOURCE_BYTES + 1),
            }),
        ),
        (
            "oversized metadata",
            serde_json::json!({
                "content": "probe",
                "embedding": [0.1, 0.2, 0.3],
                "metadata": format!(
                    r#"{{"k":"{}"}}"#,
                    "m".repeat(validation::MAX_METADATA_BYTES)
                ),
                "source": "probe",
            }),
        ),
        (
            "deep metadata",
            serde_json::json!({
                "content": "probe",
                "embedding": [0.1, 0.2, 0.3],
                "metadata": deep_metadata,
                "source": "probe",
            }),
        ),
    ];
    for (label, body) in cases {
        let app = i53_c_test_app();
        let (status, response_body) = post_and_read(app, "/v1/memory", body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}");
        assert!(response_body.is_empty(), "{label}: no error body may leak");
    }
}

/// I55-A: required store fields are rejected with a bare 400. Additive
/// fields keep their degrade contract; these cases are all required ones.
#[tokio::test]
async fn i55_a_store_memory_rejects_invalid_required_fields() {
    let cases: [(&str, serde_json::Value); 5] = [
        (
            "non-object metadata string",
            serde_json::json!({
                "content": "probe",
                "embedding": [0.1, 0.2, 0.3],
                "metadata": r#""text""#,
                "source": "probe",
            }),
        ),
        (
            "numeric metadata",
            serde_json::json!({
                "content": "probe",
                "embedding": [0.1, 0.2, 0.3],
                "metadata": "123",
                "source": "probe",
            }),
        ),
        (
            "wrong embedding length",
            serde_json::json!({
                "content": "probe",
                "embedding": [0.1, 0.2],
                "metadata": "{\"kind\":\"test\"}",
                "source": "probe",
            }),
        ),
        (
            "empty embedding",
            serde_json::json!({
                "content": "probe",
                "embedding": [],
                "metadata": "{\"kind\":\"test\"}",
                "source": "probe",
            }),
        ),
        (
            "out-of-range expiry",
            serde_json::json!({
                "content": "probe",
                "embedding": [0.1, 0.2, 0.3],
                "metadata": "{\"kind\":\"test\"}",
                "source": "probe",
                "expires_at": i64::MAX,
            }),
        ),
    ];
    for (label, body) in cases {
        let (status, response_body) = post_and_read(i53_c_test_app(), "/v1/memory", body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}");
        assert!(response_body.is_empty(), "{label}: no error body may leak");
    }
}

/// I57-A (b): axum's stock `Json<T>` rejection carries a detailed body that
/// bypasses the shared validator's bare-400 / fixed-vocabulary contract.
/// `BareJson` must collapse every type mismatch to an empty 400 on all
/// three routes, before any handler body runs.
#[tokio::test]
async fn i57_a_json_type_mismatch_is_rejected_with_bare_400() {
    let cases: [(&str, &str, serde_json::Value); 5] = [
        (
            "search limit as string",
            "/v1/memory/search",
            serde_json::json!({"query": "probe", "limit": "abc"}),
        ),
        (
            "search limit as fractional number",
            "/v1/memory/search",
            serde_json::json!({"query": "probe", "limit": 1.5}),
        ),
        (
            "embedding as string",
            "/v1/memory",
            serde_json::json!({
                "content": "probe",
                "embedding": "x",
                "metadata": "{\"kind\":\"test\"}",
                "source": "probe",
            }),
        ),
        (
            "non-string event_id",
            "/v1/context/build",
            serde_json::json!({
                "event_id": 42,
                "event_type": "state_changed",
                "payload": {"body": "probe"},
                "correlation_id": "corr-1",
            }),
        ),
        (
            "missing required field",
            "/v1/memory",
            serde_json::json!({
                "content": "probe",
                "embedding": [0.1, 0.2, 0.3],
            }),
        ),
    ];
    for (label, uri, body) in cases {
        let (status, response_body) = post_and_read(i53_c_test_app(), uri, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}");
        assert!(
            response_body.is_empty(),
            "{label}: JsonRejection detail leaked: {}",
            String::from_utf8_lossy(&response_body)
        );
    }
}

/// I57-A (a)+(b): `NaN` is not valid JSON, so it arrives as a
/// `JsonSyntaxError`. The bare-400 contract must hold for syntax failures
/// too; no parser detail may cross the boundary.
#[tokio::test]
async fn i57_a_invalid_json_syntax_is_rejected_with_bare_400() {
    let request = Request::builder()
        .method("POST")
        .uri("/v1/memory/search")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"query":"probe","limit":NaN}"#))
        .expect("request builds");
    let response = i53_c_test_app()
        .oneshot(request)
        .await
        .expect("service responds");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("body reads");
    assert!(
        body.is_empty(),
        "JsonSyntaxError detail leaked: {}",
        String::from_utf8_lossy(&body)
    );
}

/// I57-A (b): the rejection log must use the same `invalid_input`
/// vocabulary as the shared validator and must never contain the offending
/// value or axum's `invalid type: ...` rejection text. The shared extractor
/// lowered this record to DEBUG to avoid log amplification (I61-A), so this
/// subscriber explicitly opts into DEBUG; the fixed-token assertions are
/// unchanged.
#[test]
fn i57_a_json_rejection_logs_fixed_vocabulary_without_detail() {
    const TYPE_PROBE: &str = "abc-I57A-PROBE";
    let buffer = LogBuffer::default();
    let writer = buffer.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_target(false)
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || writer.clone())
        .finish();

    let status = crate::test_support::with_default(subscriber, || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime builds");
        runtime.block_on(async {
            i53_c_test_app()
                .oneshot(i53_c_post(
                    "/v1/memory/search",
                    serde_json::json!({"query": "probe", "limit": TYPE_PROBE}),
                ))
                .await
                .expect("service responds")
                .status()
        })
    });
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let captured = buffer.0.lock().expect("log buffer mutex").clone();
    let logs = String::from_utf8(captured).expect("logs are utf-8");
    assert!(logs.contains("invalid_input"), "{logs}");
    assert!(logs.contains("body"), "{logs}");
    assert!(logs.contains("invalid client input"), "{logs}");
    assert!(!logs.contains(TYPE_PROBE), "offending value leaked: {logs}");
    assert!(
        !logs.contains("invalid type"),
        "rejection detail leaked: {logs}"
    );
}

#[test]
fn i53_c_invalid_input_logs_fixed_vocabulary_without_offending_value() {
    let buffer = LogBuffer::default();
    let writer = buffer.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_target(false)
        .with_writer(move || writer.clone())
        .finish();

    let status = crate::test_support::with_default(subscriber, || reject_invalid_input("event_id"));
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let captured = buffer.0.lock().expect("log buffer mutex").clone();
    let logs = String::from_utf8(captured).expect("logs are utf-8");
    // Fixed classification tokens are present; no attacker-controlled text
    // ever reaches this log because only a static field label is accepted.
    assert!(logs.contains("invalid_input"), "{logs}");
    assert!(logs.contains("event_id"), "{logs}");
    assert!(logs.contains("invalid client input"), "{logs}");
}

#[test]
fn internal_error_is_logged_with_fixed_kind_and_mapped_to_bare_500() {
    let buffer = LogBuffer::default();
    let writer = buffer.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_target(false)
        .with_writer(move || writer.clone())
        .finish();

    let outcome = crate::test_support::with_default(subscriber, || {
        let detail = [
            HTTP_LOG_PROBE_URL,
            HTTP_LOG_PROBE_SQL,
            HTTP_LOG_PROBE_PATH,
            HTTP_LOG_PROBE_PII,
        ]
        .join(" ");
        let err = anyhow::Error::from(crate::error::ContextError::qdrant(
            crate::error::QdrantErrorKind::FAILED,
        ))
        .context(detail);
        let err = err.context("outer context that must also stay out of the log");
        log_internal_error::<()>(Err(err), "build_context")
    });

    assert_eq!(
        outcome.unwrap_err(),
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        "the HTTP response contract stays a bare 500"
    );

    let captured = buffer.0.lock().expect("log buffer mutex").clone();
    let logs = String::from_utf8(captured).expect("logs are utf-8");
    for probe in [
        HTTP_LOG_PROBE_URL,
        HTTP_LOG_PROBE_SQL,
        HTTP_LOG_PROBE_PATH,
        HTTP_LOG_PROBE_PII,
        "qdrant.internal",
        "SELECT",
        "/etc/jarvis",
        "outer context",
    ] {
        assert!(
            !logs.contains(probe),
            "sensitive error-chain detail leaked to logs: {probe}"
        );
    }
    // Fixed message, operation label and the fixed `qdrant` token survive;
    // the absence checks above prove the token did not arrive via the URL.
    assert!(logs.contains("ERROR"), "{logs}");
    assert!(logs.contains("build_context"), "{logs}");
    assert!(logs.contains("internal error"), "{logs}");
    assert!(logs.contains("qdrant"), "{logs}");
}

/// The HTTP vocabulary must stay identical to `grpc.rs::error_kind`:
/// database / qdrant / pii / config / grpc / serialization / other.
///
/// I55-C: compare the *return values* of both real functions on the same
/// seven errors instead of extracting string literals with `include_str!`.
/// Removing a match arm or changing a returned token can no longer pass
/// while an old literal stays somewhere in the source file.
#[test]
fn error_kind_vocabulary_matches_grpc_transport() {
    use crate::error::test_support::{ERROR_KIND_TOKENS, ErrorCase};

    let mut http_seen = std::collections::BTreeSet::new();
    let mut grpc_seen = std::collections::BTreeSet::new();

    for case in ErrorCase::ALL {
        let http = error_kind(&case.into_error());
        let grpc = crate::grpc::error_kind(&case.into_error());
        assert_eq!(http, case.token(), "HTTP mapping drifted for {case:?}");
        assert_eq!(grpc, case.token(), "gRPC mapping drifted for {case:?}");
        assert_eq!(http, grpc, "transports disagree for {case:?}");
        http_seen.insert(http);
        grpc_seen.insert(grpc);
    }

    let expected: std::collections::BTreeSet<&str> = ERROR_KIND_TOKENS.into_iter().collect();
    assert_eq!(http_seen, expected);
    assert_eq!(grpc_seen, expected);

    // anyhow context layers must not mask the typed variant on either side.
    let wrapped = ErrorCase::Qdrant.into_error().context("outer");
    assert_eq!(error_kind(&wrapped), "qdrant");
    assert_eq!(crate::grpc::error_kind(&wrapped), "qdrant");
}

fn store_request(id: Option<String>) -> StoreMemoryRequest {
    StoreMemoryRequest {
        id,
        content: "sensitive content".into(),
        embedding: vec![0.1_f32, 0.2, 0.3],
        metadata: r#"{"kind":"test"}"#.into(),
        source: "regression-test".into(),
        expires_at: Some(1_800_000_000),
    }
}

#[test]
fn store_memory_ignores_caller_id_and_returns_generated_id() {
    let supplied = uuid::Uuid::new_v4().to_string();
    let (memory, response) = prepare_store_memory(store_request(Some(supplied.clone())), 3)
        .expect("valid metadata is accepted");

    assert_ne!(
        memory.id.to_string(),
        supplied,
        "a caller-supplied id must never become the stored id (I7-E)"
    );
    assert_ne!(
        memory.id,
        uuid::Uuid::nil(),
        "the server must mint a real UUID"
    );
    assert_eq!(
        response.id,
        memory.id.to_string(),
        "the response must carry the id that was actually stored"
    );
    let expected = memory.id.to_string();
    let body = serde_json::to_value(&response).expect("response serializes");
    assert_eq!(
        body["id"].as_str(),
        Some(expected.as_str()),
        "the JSON body exposes the generated id to the caller"
    );

    let (second, _) =
        prepare_store_memory(store_request(Some(supplied)), 3).expect("valid metadata is accepted");
    assert_ne!(
        memory.id, second.id,
        "repeated requests with the same id get distinct records"
    );
}

#[test]
fn store_memory_preserves_all_other_fields() {
    let (memory, _) =
        prepare_store_memory(store_request(None), 3).expect("valid metadata is accepted");
    assert_eq!(memory.content, "sensitive content");
    assert_eq!(memory.embedding, vec![0.1_f32, 0.2, 0.3]);
    assert_eq!(memory.metadata, serde_json::json!({ "kind": "test" }));
    assert_eq!(memory.source, "regression-test");
    assert_eq!(
        memory.expires_at,
        chrono::DateTime::from_timestamp(1_800_000_000, 0)
    );
    assert_eq!(memory.score, None, "a stored (unranked) entry has no score");
}

/// P1-1 over HTTP: ranked responses carry `score`, unranked ones keep the
/// legacy JSON shape, so existing clients are unaffected either way.
#[test]
fn search_response_exposes_score_additively() {
    let (mut memory, _) =
        prepare_store_memory(store_request(None), 3).expect("valid metadata is accepted");
    memory.score = Some(0.75);

    let ranked = serde_json::to_value(MemoryEntryResponse::from(memory.clone()))
        .expect("ranked entry serializes");
    assert_eq!(ranked["score"], serde_json::json!(0.75));
    assert_eq!(ranked["content"], serde_json::json!("sensitive content"));

    memory.score = None;
    let unranked =
        serde_json::to_value(MemoryEntryResponse::from(memory)).expect("unranked entry serializes");
    assert!(
        unranked.get("score").is_none(),
        "an unranked response must not gain a null score key"
    );
}

/// Minimal router carrying only the auth layer, so the gate can be tested
/// without a live PostgreSQL/Qdrant-backed `ContextBuilder`.
fn auth_test_app(token: Option<&str>) -> Router {
    Router::new()
        .route("/health", get(|| async { "OK" }))
        .route("/metrics", get(|| async { "metrics" }))
        .route("/v1/context/build", post(|| async { "OK" }))
        .route("/v1/memory", post(|| async { "OK" }))
        .route("/v1/memory/search", post(|| async { "OK" }))
        .layer(axum::middleware::from_fn_with_state(
            AuthState::new(token),
            require_admin_token,
        ))
}

async fn response_status(app: Router, method: &str, uri: &str, token: Option<&str>) -> StatusCode {
    let mut request = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        request = request.header(ADMIN_TOKEN_HEADER, token);
    }
    app.oneshot(request.body(Body::empty()).expect("request builds"))
        .await
        .expect("service responds")
        .status()
}

#[tokio::test]
async fn configured_token_requires_exact_header() {
    let app = auth_test_app(Some("s3cr3t-token"));
    assert_eq!(
        response_status(app.clone(), "POST", "/v1/memory", None).await,
        StatusCode::UNAUTHORIZED,
        "a missing header must be rejected when a token is configured"
    );
    assert_eq!(
        response_status(app.clone(), "POST", "/v1/memory", Some("wrong-token")).await,
        StatusCode::UNAUTHORIZED,
        "a wrong header must be rejected"
    );
    assert_eq!(
        response_status(app.clone(), "GET", "/metrics", None).await,
        StatusCode::UNAUTHORIZED,
        "only /health is exempt"
    );
    for uri in ["/v1/context/build", "/v1/memory/search"] {
        assert_eq!(
            response_status(app.clone(), "POST", uri, None).await,
            StatusCode::UNAUTHORIZED,
            "{uri} must be gated too"
        );
        assert_eq!(
            response_status(app.clone(), "POST", uri, Some("s3cr3t-token")).await,
            StatusCode::OK,
            "{uri} must accept the exact token"
        );
    }
    assert_eq!(
        response_status(app, "POST", "/v1/memory", Some("s3cr3t-token")).await,
        StatusCode::OK,
        "the exact token must be accepted"
    );
}

#[tokio::test]
async fn unset_token_preserves_legacy_access() {
    let app = auth_test_app(None);
    assert_eq!(
        response_status(app.clone(), "POST", "/v1/memory", None).await,
        StatusCode::OK,
        "an unconfigured token keeps loopback clients working"
    );
    assert_eq!(
        response_status(app.clone(), "GET", "/metrics", None).await,
        StatusCode::OK,
    );
    for uri in ["/v1/context/build", "/v1/memory/search"] {
        assert_eq!(
            response_status(app.clone(), "POST", uri, None).await,
            StatusCode::OK,
            "{uri} must stay open when no token is configured"
        );
    }
}

#[tokio::test]
async fn health_is_public_with_or_without_a_token() {
    let protected = auth_test_app(Some("s3cr3t-token"));
    assert_eq!(
        response_status(protected, "GET", "/health", None).await,
        StatusCode::OK,
        "/health must stay reachable for probes even when auth is on"
    );
    let open = auth_test_app(None);
    assert_eq!(
        response_status(open, "GET", "/health", None).await,
        StatusCode::OK,
    );
}

#[test]
fn token_comparison_is_content_and_length_sensitive() {
    assert!(constant_time_eq("s3cr3t", "s3cr3t"));
    assert!(constant_time_eq("", ""));
    assert!(!constant_time_eq("s3cr3t", "s3cr3T"));
    assert!(!constant_time_eq("s3cr3t", "s3cr3t-extra"));
    assert!(!constant_time_eq("s3cr3t", "s3cr3"));
}

#[test]
fn rejected_request_never_logs_the_token() {
    const TOKEN: &str = "top-secret-token-42";
    let buffer = LogBuffer::default();
    let writer = buffer.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_target(false)
        .with_writer(move || writer.clone())
        .finish();

    crate::test_support::with_default(subscriber, || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime builds");
        runtime.block_on(async {
            let app = auth_test_app(Some(TOKEN));
            let response = app
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/memory")
                        .header(ADMIN_TOKEN_HEADER, "wrong-token")
                        .body(Body::empty())
                        .expect("request builds"),
                )
                .await
                .expect("service responds");
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        });
    });

    let captured = buffer.0.lock().expect("log buffer mutex").clone();
    let logs = String::from_utf8(captured).expect("logs are utf-8");
    assert!(
        !logs.contains(TOKEN),
        "the token must never be logged: {logs}"
    );
}
