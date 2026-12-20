use super::*;

#[test]
fn instrumented_handlers_do_not_log_request_bodies() {
    const PROBE: &str = "private-memory-content-9c3f";
    let buffer = LogBuffer::default();
    let writer = buffer.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_target(false)
        .with_span_events(FmtSpan::NEW)
        .with_writer(move || writer.clone())
        .finish();

    crate::test_support::with_default(subscriber, || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime builds");
        runtime.block_on(async {
            let app = Router::new()
                .route("/v1/context/build", post(build_context))
                .route("/v1/memory", post(store_memory))
                .route("/v1/memory/search", post(search_memory))
                .with_state(Arc::new(StubBackend) as Arc<dyn MemoryBackend>);

            let requests = [
                (
                    "/v1/context/build",
                    serde_json::json!({
                        "event_id": "00000000-0000-0000-0000-000000000001",
                        "event_type": "state_changed",
                        "payload": {"body": PROBE},
                        "correlation_id": "corr-1",
                    })
                    .to_string(),
                ),
                (
                    "/v1/memory",
                    serde_json::json!({
                        "content": PROBE,
                        "embedding": [0.1, 0.2, 0.3],
                        "metadata": "{\"kind\":\"test\"}",
                        "source": "regression-test",
                    })
                    .to_string(),
                ),
                (
                    "/v1/memory/search",
                    serde_json::json!({"query": PROBE, "limit": 5}).to_string(),
                ),
            ];

            for (uri, body) in requests {
                let status = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri(uri)
                            .header("content-type", "application/json")
                            .body(Body::from(body))
                            .expect("request builds"),
                    )
                    .await
                    .expect("service responds")
                    .status();
                assert_eq!(status, StatusCode::OK, "{uri} should succeed");
            }
        });
    });

    let captured = buffer.0.lock().expect("log buffer mutex").clone();
    let logs = String::from_utf8(captured).expect("logs are utf-8");
    assert!(!logs.contains(PROBE), "request body leaked: {logs}");
    let handlers = ["build_context", "store_memory", "search_memory"];
    for handler in handlers {
        assert!(
            logs.contains(handler),
            "span for {handler} not captured: {logs}"
        );
    }
}

/// Backend whose every operation fails with the same typed, probe-carrying
/// error. Drives all three HTTP handlers to failure so the cross-transport
/// test can prove each one logs through the shared helper instead of
/// silently discarding the error into a bare 500.
struct FailingBackend;

fn probe_error() -> anyhow::Error {
    let detail = [
        HTTP_LOG_PROBE_URL,
        HTTP_LOG_PROBE_SQL,
        HTTP_LOG_PROBE_PATH,
        HTTP_LOG_PROBE_PII,
    ]
    .join(" ");
    anyhow::Error::from(crate::error::ContextError::qdrant(
        crate::error::QdrantErrorKind::FAILED,
    ))
    .context(detail)
}

#[async_trait::async_trait]
impl MemoryBackend for FailingBackend {
    async fn build(&self, _event: &UnifiedEvent) -> anyhow::Result<serde_json::Value> {
        Err(probe_error())
    }

    async fn store(&self, _memory: MemoryEntry) -> anyhow::Result<()> {
        Err(probe_error())
    }

    async fn search(&self, _query: &str, _limit: usize) -> anyhow::Result<Vec<MemoryEntry>> {
        Err(probe_error())
    }

    fn embedding_dim(&self) -> usize {
        3
    }
}

/// Return the braced body that follows `marker` in `source`.
///
/// Brace matching (rather than a plain substring search) scopes the
/// assertion to one function body, so a mention of a helper name inside the
/// test module cannot make the cross-transport check pass vacuously.
fn body_after<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source
        .find(marker)
        .unwrap_or_else(|| panic!("marker not found: {marker}"));
    let open = source[start..]
        .find('{')
        .unwrap_or_else(|| panic!("no body after: {marker}"));
    let body_start = start + open;
    let mut depth = 0usize;
    for (offset, ch) in source[body_start..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &source[body_start..=body_start + offset];
                }
            }
            _ => {}
        }
    }
    panic!("unbalanced body after: {marker}");
}

/// Every quoted literal in an `error_kind` body is a vocabulary token;
/// comparing the two sets proves the seven tokens stayed in sync.
fn error_kind_tokens(body: &str) -> std::collections::BTreeSet<&str> {
    let mut tokens = std::collections::BTreeSet::new();
    let mut rest = body;
    while let Some(start) = rest.find('"') {
        let tail = &rest[start + 1..];
        let Some(end) = tail.find('"') else {
            break;
        };
        tokens.insert(&tail[..end]);
        rest = &tail[end + 1..];
    }
    tokens
}

/// I53-B: all six RPCs (3 HTTP + 3 gRPC) must funnel internal failures
/// through the fixed-vocabulary helper. This test keeps the original HTTP
/// behavioural check plus source-scoped checks as a *secondary* guard; the
/// primary, actual-call proof for both transports and all seven categories
/// lives in `all_six_rpcs_return_the_same_seven_vocabularies_by_real_calls`
/// and `grpc_handlers_log_fixed_kind_for_all_seven_error_vocabularies`.
/// Static checks alone are not treated as evidence of routing.
#[test]
fn all_six_rpcs_route_internal_failures_through_fixed_vocabulary() {
    const OPS: [(&str, &str); 3] = [
        ("build_context", "build_context"),
        ("store_memory", "store_memory"),
        ("search_memory", "search_memory"),
    ];

    // --- HTTP: behavioural proof for all three handlers. ---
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
            let app = Router::new()
                .route("/v1/context/build", post(build_context))
                .route("/v1/memory", post(store_memory))
                .route("/v1/memory/search", post(search_memory))
                .with_state(Arc::new(FailingBackend) as Arc<dyn MemoryBackend>);

            let requests = [
                (
                    "/v1/context/build",
                    serde_json::json!({
                        "event_id": "00000000-0000-0000-0000-000000000001",
                        "event_type": "state_changed",
                        "payload": {"body": "probe"},
                        "correlation_id": "corr-1",
                    })
                    .to_string(),
                ),
                (
                    "/v1/memory",
                    serde_json::json!({
                        "content": "probe",
                        "embedding": [0.1, 0.2, 0.3],
                        "metadata": "{\"kind\":\"test\"}",
                        "source": "regression-test",
                    })
                    .to_string(),
                ),
                (
                    "/v1/memory/search",
                    serde_json::json!({"query": "probe", "limit": 5}).to_string(),
                ),
            ];

            for (uri, body) in requests {
                let status = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri(uri)
                            .header("content-type", "application/json")
                            .body(Body::from(body))
                            .expect("request builds"),
                    )
                    .await
                    .expect("service responds")
                    .status();
                assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{uri}");
            }
        });
    });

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
    ] {
        assert!(
            !logs.contains(probe),
            "sensitive error-chain detail leaked to logs: {probe}"
        );
    }
    // A bare 500 would emit no ERROR event at all; the fixed message plus
    // the `qdrant` token can only come from `log_internal_error`.
    assert!(logs.contains("internal error"), "{logs}");
    assert!(logs.contains("qdrant"), "{logs}");
    // Every HTTP handler's operation label is present, proving none of the
    // three silently dropped its error.
    for &(_, op) in OPS.iter() {
        assert!(logs.contains(op), "missing operation label {op}: {logs}");
    }

    // --- HTTP: structural proof that no handler kept a bare-500 map_err. ---
    let http_src = include_str!("../../http.rs");
    for &(handler, op) in OPS.iter() {
        let marker = format!("async fn {handler}(");
        let body = body_after(http_src, &marker);
        assert!(
            body.contains("log_internal_error("),
            "{handler} must route through log_internal_error: {body}"
        );
        assert!(
            body.contains(&format!("\"{op}\"")),
            "{handler} must pass its operation label: {body}"
        );
        assert!(
            !body.contains("map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)"),
            "{handler} must not discard the error into a bare 500: {body}"
        );
    }

    // --- gRPC: structural proof for all three handlers. ---
    let grpc_src = include_str!("../../grpc.rs");
    for &(handler, op) in OPS.iter() {
        let marker = format!("async fn {handler}(");
        let body = body_after(grpc_src, &marker);
        assert!(
            body.contains("internal_status("),
            "{handler} must route through internal_status: {body}"
        );
        assert!(
            body.contains(&format!("\"{op}\"")),
            "{handler} must pass its operation label: {body}"
        );
        assert!(
            !body.contains("Status::internal("),
            "{handler} must not build its own status: {body}"
        );
    }

    // --- Shared seven-token vocabulary across both transports. ---
    let http_tokens = error_kind_tokens(body_after(http_src, "fn error_kind(err:"));
    let grpc_tokens = error_kind_tokens(body_after(grpc_src, "fn error_kind(err:"));
    let expected: std::collections::BTreeSet<&str> = [
        "database",
        "qdrant",
        "pii",
        "config",
        "grpc",
        "serialization",
        "other",
    ]
    .into_iter()
    .collect();
    assert_eq!(http_tokens, expected);
    assert_eq!(grpc_tokens, expected);
}

/// HTTP backend that always fails with a chosen fixed-vocabulary category.
struct ErrorCaseBackend(crate::error::test_support::ErrorCase);

#[async_trait::async_trait]
impl MemoryBackend for ErrorCaseBackend {
    async fn build(&self, _event: &UnifiedEvent) -> anyhow::Result<serde_json::Value> {
        Err(self.0.into_error())
    }

    async fn store(&self, _memory: MemoryEntry) -> anyhow::Result<()> {
        Err(self.0.into_error())
    }

    async fn search(&self, _query: &str, _limit: usize) -> anyhow::Result<Vec<MemoryEntry>> {
        Err(self.0.into_error())
    }

    fn embedding_dim(&self) -> usize {
        3
    }
}

/// gRPC backend with the same contract, defined here so one test can drive
/// all six RPCs through their real handlers.
struct GrpcErrorCaseBackend(crate::error::test_support::ErrorCase);

#[async_trait::async_trait]
impl crate::grpc::GrpcBackend for GrpcErrorCaseBackend {
    async fn build(&self, _event: &UnifiedEvent) -> anyhow::Result<serde_json::Value> {
        Err(self.0.into_error())
    }

    async fn store(&self, _memory: MemoryEntry) -> anyhow::Result<()> {
        Err(self.0.into_error())
    }

    async fn search(&self, _query: &str, _limit: usize) -> anyhow::Result<Vec<MemoryEntry>> {
        Err(self.0.into_error())
    }
}

/// I55-C / I57-B: cross-transport proof based on real calls. For each of the
/// seven categories, all six RPCs (3 HTTP + 3 gRPC) are invoked with an
/// injected error *under their own subscriber and log buffer*. For every
/// RPC we assert that the single emitted record carries the matching
/// (`operation`, `error_kind`) pair: 3 RPCs x 7 categories = 21 pairs per
/// transport, 42 in total. An aggregate token count (`matches == 3`) could
/// pass with one RPC mis-categorizing and another double-logging; per-pair
/// counting cannot. Callers still get a bare failure and no probe text. The
/// static source checks above remain only as a secondary guard.
#[test]
fn all_six_rpcs_return_the_same_seven_vocabularies_by_real_calls() {
    use crate::error::test_support::{
        ERROR_KIND_TOKENS, ErrorCase, SENSITIVE_PROBE, assert_single_operation_kind,
    };

    // (operation label, HTTP route, JSON request body) for the three RPCs.
    let http_calls = [
        (
            "build_context",
            "/v1/context/build",
            serde_json::json!({
                "event_id": "00000000-0000-0000-0000-000000000001",
                "event_type": "state_changed",
                "payload": {"body": "probe"},
                "correlation_id": "corr-1",
            })
            .to_string(),
        ),
        (
            "store_memory",
            "/v1/memory",
            serde_json::json!({
                "content": "probe",
                "embedding": [0.1, 0.2, 0.3],
                "metadata": "{\"kind\":\"test\"}",
                "source": "regression-test",
            })
            .to_string(),
        ),
        (
            "search_memory",
            "/v1/memory/search",
            serde_json::json!({"query": "probe", "limit": 5}).to_string(),
        ),
    ];

    let mut http_seen = std::collections::BTreeSet::new();
    let mut grpc_seen = std::collections::BTreeSet::new();

    for case in ErrorCase::ALL {
        // ---------- HTTP: one real handler call + one fresh buffer per RPC. ----------
        for &(op, uri, ref body) in &http_calls {
            let http_buffer = LogBuffer::default();
            let http_writer = http_buffer.clone();
            let http_subscriber = tracing_subscriber::fmt()
                .without_time()
                .with_target(false)
                .with_ansi(false)
                .with_writer(move || http_writer.clone())
                .finish();

            crate::test_support::with_default(http_subscriber, || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("runtime builds");
                runtime.block_on(async {
                    let app = Router::new()
                        .route("/v1/context/build", post(build_context))
                        .route("/v1/memory", post(store_memory))
                        .route("/v1/memory/search", post(search_memory))
                        .with_state(Arc::new(ErrorCaseBackend(case)) as Arc<dyn MemoryBackend>);

                    let response = app
                        .clone()
                        .oneshot(
                            Request::builder()
                                .method("POST")
                                .uri(uri)
                                .header("content-type", "application/json")
                                .body(Body::from(body.clone()))
                                .expect("request builds"),
                        )
                        .await
                        .expect("service responds");
                    assert_eq!(
                        response.status(),
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "{uri}"
                    );
                    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                        .await
                        .expect("body reads");
                    assert!(bytes.is_empty(), "no error body may cross the boundary");
                });
            });

            let captured = http_buffer.0.lock().expect("log buffer mutex").clone();
            let http_logs = String::from_utf8(captured).expect("logs are utf-8");
            assert_single_operation_kind(&http_logs, op, case.token(), "HTTP");
            assert!(
                !http_logs.contains(SENSITIVE_PROBE),
                "HTTP leak: {case:?}/{op}"
            );
            http_seen.insert(case.token());
        }

        // ---------- gRPC: one real handler call + one fresh buffer per RPC. ----------
        for op in ["build_context", "store_memory", "search_memory"] {
            let grpc_buffer = LogBuffer::default();
            let grpc_writer = grpc_buffer.clone();
            let grpc_subscriber = tracing_subscriber::fmt()
                .without_time()
                .with_target(false)
                .with_ansi(false)
                .with_writer(move || grpc_writer.clone())
                .finish();

            crate::test_support::with_default(grpc_subscriber, || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("runtime builds");
                runtime.block_on(async {
                    use crate::grpc::proto::context_service_server::ContextService;

                    let service = crate::grpc::GrpcContextService::with_backend(
                        Arc::new(GrpcErrorCaseBackend(case)),
                        None,
                    );

                    let status = match op {
                        "build_context" => service
                            .build_context(tonic::Request::new(
                                crate::grpc::proto::BuildContextRequest {
                                    event_id: "00000000-0000-0000-0000-000000000001".into(),
                                    event_type: "state_changed".into(),
                                    payload: r#"{"body":"probe"}"#.into(),
                                    correlation_id: "corr-1".into(),
                                    source: "manual".into(),
                                    timestamp: 0,
                                },
                            ))
                            .await
                            .expect_err("injected error must fail the RPC"),
                        "store_memory" => service
                            .store_memory(tonic::Request::new(
                                crate::grpc::proto::StoreMemoryRequest {
                                    id: "ignored".into(),
                                    content: "probe".into(),
                                    embedding: vec![0.1, 0.2, 0.3],
                                    metadata: r#"{"kind":"test"}"#.into(),
                                    source: "regression-test".into(),
                                    expires_at: 0,
                                },
                            ))
                            .await
                            .expect_err("injected error must fail the RPC"),
                        "search_memory" => service
                            .search_memory(tonic::Request::new(
                                crate::grpc::proto::SearchMemoryRequest {
                                    query: "probe".into(),
                                    limit: 5,
                                },
                            ))
                            .await
                            .expect_err("injected error must fail the RPC"),
                        other => panic!("unknown operation {other}"),
                    };
                    assert_eq!(status.code(), tonic::Code::Internal);
                    assert_eq!(status.message(), crate::grpc::INTERNAL_ERROR_MESSAGE);
                });
            });

            let captured = grpc_buffer.0.lock().expect("log buffer mutex").clone();
            let grpc_logs = String::from_utf8(captured).expect("logs are utf-8");
            assert_single_operation_kind(&grpc_logs, op, case.token(), "gRPC");
            assert!(
                !grpc_logs.contains(SENSITIVE_PROBE),
                "gRPC leak: {case:?}/{op}"
            );
            grpc_seen.insert(case.token());
        }
    }

    let expected: std::collections::BTreeSet<&str> = ERROR_KIND_TOKENS.into_iter().collect();
    assert_eq!(http_seen, expected);
    assert_eq!(grpc_seen, expected);
}
