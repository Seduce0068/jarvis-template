use super::*;

#[tokio::test]
async fn check_endpoint_allows_and_denies() {
    let (engine, dir) = test_engine("check").await;
    let base = start_server(engine).await;
    let client = reqwest::Client::new();

    let allowed: Value = client
        .post(format!("{base}/v1/check"))
        .json(&json!({
            "principal": "jarvis",
            "action": "execute",
            "resource": "tool:filesystem.read",
            "context": {},
        }))
        .send()
        .await
        .expect("check request runs")
        .json()
        .await
        .expect("check response is JSON");
    assert_eq!(allowed["allowed"], true);

    let denied: Value = client
        .post(format!("{base}/v1/check"))
        .json(&json!({
            "principal": "jarvis",
            "action": "execute",
            "resource": "tool:git.commit",
            "context": {},
        }))
        .send()
        .await
        .expect("check request runs")
        .json()
        .await
        .expect("check response is JSON");
    assert_eq!(denied["allowed"], false);

    std::fs::remove_dir_all(dir).expect("clean temp dir");
}

async fn check_body(
    client: &reqwest::Client,
    base: &str,
    principal: &str,
    resource: &str,
) -> Value {
    client
        .post(format!("{base}/v1/check"))
        .json(&json!({
            "principal": principal,
            "action": "execute",
            "resource": resource,
            "context": {},
        }))
        .send()
        .await
        .expect("check request runs")
        .json()
        .await
        .expect("check response is JSON")
}

/// I21-E: the additive `reason` field uses a fixed vocabulary, distinguishes
/// allow / RBAC deny / kill switch / evaluation failure, and never echoes
/// the principal, resource or the free-form kill-switch reason.
#[tokio::test]
async fn check_endpoint_reports_fixed_reasons() {
    let (engine, dir) = test_engine("check-reasons").await;
    let base = start_server(engine.clone()).await;
    let client = reqwest::Client::new();

    let allowed = check_body(&client, &base, "jarvis", "tool:filesystem.read").await;
    assert_eq!(allowed["allowed"], true);
    assert_eq!(allowed["reason"], "allowed");

    let rbac_denied = check_body(&client, &base, "jarvis", "tool:no.such.tool").await;
    assert_eq!(rbac_denied["allowed"], false);
    assert_eq!(rbac_denied["reason"], "rbac_denied");

    // A context that is not a JSON record cannot become a Cedar context:
    // evaluation fails and the reason stays a fixed literal.
    let failed: Value = client
        .post(format!("{base}/v1/check"))
        .json(&json!({
            "principal": "jarvis",
            "action": "execute",
            "resource": "tool:no.such.tool",
            "context": [],
        }))
        .send()
        .await
        .expect("check request runs")
        .json()
        .await
        .expect("check response is JSON");
    assert_eq!(failed["allowed"], false);
    assert_eq!(failed["reason"], "evaluation_error");

    for body in [&allowed, &rbac_denied, &failed] {
        let reason = body["reason"].as_str().expect("string reason");
        assert!(matches!(
            reason,
            "allowed"
                | "kill_switch"
                | "rbac_denied"
                | "cedar_denied"
                | "cedar_forbid_denied"
                | "evaluation_error"
        ));
        assert!(!reason.contains("jarvis"));
        assert!(!reason.contains("tool:"));
    }

    engine
        .activate_kill_switch(
            "SENTINEL-KILL-REASON-DO-NOT-LEAK".into(),
            "test-admin-token",
        )
        .expect("activate kill switch");
    let killed = check_body(&client, &base, "jarvis", "tool:filesystem.read").await;
    assert_eq!(killed["allowed"], false);
    assert_eq!(killed["reason"], "kill_switch");
    assert!(
        !killed
            .to_string()
            .contains("SENTINEL-KILL-REASON-DO-NOT-LEAK")
    );

    std::fs::remove_dir_all(dir).expect("clean temp dir");
}

/// I21-E: when the Cedar source has policies but denies the request, the
/// reason points at the deep path instead of the RBAC fast path.
#[tokio::test]
async fn check_endpoint_reports_cedar_denied_when_deep_path_denies() {
    let (engine, dir) = cedar_only_engine("check-cedar-denied").await;
    let base = start_server(engine).await;
    let response = check_body(
        &reqwest::Client::new(),
        &base,
        "jarvis",
        "tool:not.permitted",
    )
    .await;
    assert_eq!(response["allowed"], false);
    assert_eq!(response["reason"], "cedar_denied");

    std::fs::remove_dir_all(dir).expect("clean temp dir");
}

/// Guard against drift between the reason-aware helper and the engine's
/// original `is_allowed`: both transports must keep the same decision.
#[tokio::test]
async fn check_with_reason_keeps_the_engine_decision() {
    let (engine, _dir) = test_engine("reason-parity").await;
    let context = json!({});
    for resource in ["tool:filesystem.read", "tool:no.such.tool"] {
        let outcome = engine
            .check_with_reason("jarvis", "execute", resource, &context)
            .await;
        let decided = engine
            .is_allowed("jarvis", "execute", resource, &context)
            .await
            .expect("engine decision");
        assert_eq!(outcome.allowed, decided, "{resource} decision must agree");
    }
}

/// I14-B: over HTTP, a context containing `null` must be judged exactly
/// like the equivalent context with nulls removed.
#[tokio::test]
async fn null_context_matches_sanitized_context_over_http() {
    let (engine, dir) = cedar_only_engine("null-context-http").await;
    let base = start_server(engine).await;
    let client = reqwest::Client::new();
    let sanitized = json!({
        "event": { "type": "state_changed" },
        "recent": [{ "content": "x" }],
    });
    let with_nulls = json!({
        "event": { "id": null, "type": "state_changed" },
        "recent": [null, { "content": "x" }],
    });

    for (label, context) in [("sanitized", sanitized), ("with nulls", with_nulls)] {
        let response: Value = client
            .post(format!("{base}/v1/check"))
            .json(&json!({
                "principal": "jarvis",
                "action": "execute",
                "resource": "tool:cedar.only",
                "context": context,
            }))
            .send()
            .await
            .expect("check request runs")
            .json()
            .await
            .expect("check response is JSON");
        assert_eq!(
            response["allowed"], true,
            "{label} context must be allowed by the Cedar permit"
        );
    }

    std::fs::remove_dir_all(dir).expect("clean temp dir");
}

/// I14-B: the same null-bearing context must yield the same decision on
/// HTTP and gRPC. Both servers share one engine, and the gRPC side uses the
/// raw generated client so client-side normalization cannot hide a
/// transport difference.
#[tokio::test]
async fn null_context_decision_matches_between_http_and_grpc() {
    let (engine, dir) = cedar_only_engine("null-context-cross-transport").await;
    let base = start_server(engine.clone()).await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind grpc test server");
    let grpc_addr = listener.local_addr().expect("grpc test server address");
    tokio::spawn(async move {
        crate::grpc::serve_with_listener(engine, listener)
            .await
            .expect("grpc test server runs");
    });
    let channel = tonic::transport::Channel::from_shared(format!("http://{grpc_addr}"))
        .expect("grpc endpoint")
        .connect_lazy();
    use crate::grpc::proto::policy_service_client::PolicyServiceClient as GrpcClient;
    let mut grpc = GrpcClient::new(channel);

    let context = json!({
        "event": { "id": null, "type": "state_changed" },
        "recent": [null, { "content": "x" }],
    });
    let http_response: Value = reqwest::Client::new()
        .post(format!("{base}/v1/check"))
        .json(&json!({
            "principal": "jarvis",
            "action": "execute",
            "resource": "tool:cedar.only",
            "context": context.clone(),
        }))
        .send()
        .await
        .expect("http check runs")
        .json()
        .await
        .expect("http response is JSON");
    let grpc_allowed = grpc
        .check(crate::grpc::proto::CheckRequest {
            principal: "jarvis".into(),
            action: "execute".into(),
            resource: "tool:cedar.only".into(),
            context: context.to_string(),
        })
        .await
        .expect("grpc check runs")
        .into_inner()
        .allowed;

    let http_allowed = http_response["allowed"]
        .as_bool()
        .expect("http response carries a boolean");
    assert!(
        http_allowed,
        "the Cedar-only permit must allow this request"
    );
    assert_eq!(
        grpc_allowed, http_allowed,
        "HTTP and gRPC must agree on the same null-bearing context"
    );

    std::fs::remove_dir_all(dir).expect("clean temp dir");
}

#[tokio::test]
async fn health_and_check_remain_unauthenticated_when_token_is_set() {
    let (engine, _dir) =
        test_engine_with_cap_and_token("http-token-public", 10, Some("t".into())).await;
    let base = start_server(engine).await;
    let client = reqwest::Client::new();

    let health = client
        .get(format!("{base}/health"))
        .send()
        .await
        .expect("request")
        .status();
    assert_eq!(health, reqwest::StatusCode::OK);

    let check = client
        .post(format!("{base}/v1/check"))
        .json(&serde_json::json!({
            "principal": "jarvis",
            "action": "execute",
            "resource": "tool:filesystem.read",
            "context": {}
        }))
        .send()
        .await
        .expect("request")
        .status();
    assert_eq!(check, reqwest::StatusCode::OK);
}

/// I15-B: a healthy engine keeps the historical 200 contract and returns a
/// minimal JSON body without any reason field.
#[tokio::test]
async fn health_reports_ok_without_reason_when_service_is_healthy() {
    let (engine, _dir) = test_engine("http-health-ok").await;
    let base = start_server(engine).await;
    let response = reqwest::Client::new()
        .get(format!("{base}/health"))
        .send()
        .await
        .expect("health request");
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body: Value = response.json().await.expect("health body is JSON");
    assert_eq!(body, json!({ "status": "ok" }));
    assert!(body.get("reason").is_none());
}

/// I15-B: an activated kill switch is visible as 503/degraded, and the
/// free-form reason string plus configured paths never reach the body.
/// Deactivation must restore the normal 200 response.
#[tokio::test]
async fn health_reports_kill_switch_degradation_without_leaking_details() {
    let (engine, _dir) = test_engine("http-health-kill-switch").await;
    let shared = engine.clone();
    let probe_reason = "SENTINEL-KILL-REASON-DO-NOT-LEAK";
    engine
        .activate_kill_switch(probe_reason.to_string(), "test-admin-token")
        .expect("activate kill switch");

    let base = start_server(engine).await;
    let client = reqwest::Client::new();
    let response = client
        .get(format!("{base}/health"))
        .send()
        .await
        .expect("health request");
    assert_eq!(response.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    let text = response.text().await.expect("health body text");
    assert!(
        !text.contains(probe_reason),
        "kill-switch reason must not leak"
    );
    assert!(!text.contains("casbin"), "policy paths must not leak");
    let body: Value = serde_json::from_str(&text).expect("health body is JSON");
    assert_eq!(body["status"], "degraded");
    assert_eq!(body["reason"], "kill_switch");

    shared
        .deactivate_kill_switch("test-admin-token")
        .expect("deactivate kill switch");
    let recovered = client
        .get(format!("{base}/health"))
        .send()
        .await
        .expect("health request");
    assert_eq!(recovered.status(), reqwest::StatusCode::OK);
}

/// I15-B: deleting the policy file makes the probe fail closed with a
/// generic reason; the removed path itself is not echoed back.
#[tokio::test]
async fn health_reports_degraded_when_policy_file_is_missing() {
    let (engine, dir) = test_engine("http-health-no-policy").await;
    let policy_path = PathBuf::from(&engine.config.casbin_policy_path);
    std::fs::remove_file(&policy_path).expect("remove policy file");

    let base = start_server(engine).await;
    let response = reqwest::Client::new()
        .get(format!("{base}/health"))
        .send()
        .await
        .expect("health request");
    assert_eq!(response.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    let text = response.text().await.expect("health body text");
    assert!(
        !text.contains(&policy_path.to_string_lossy().into_owned()),
        "policy path must not leak"
    );
    let body: Value = serde_json::from_str(&text).expect("health body is JSON");
    assert_eq!(body["status"], "degraded");
    assert_eq!(body["reason"], "no_policy");

    std::fs::remove_dir_all(dir).expect("clean temp dir");
}

/// I62-C cross-crate pin: the emit side must serialize the exact literals
/// defined once in `jarvis-core` and used by the UI classifier. A one-sided
/// edit to either consumer's vocabulary shows up here or in the UI pin.
#[tokio::test]
async fn health_wire_vocabulary_matches_core_constants() {
    let (engine, _dir) = test_engine("http-health-core-pin").await;
    let base = start_server(engine.clone()).await;
    let client = reqwest::Client::new();

    let ok: Value = client
        .get(format!("{base}/health"))
        .send()
        .await
        .expect("health request")
        .json()
        .await
        .expect("health body is JSON");
    assert_eq!(ok["status"], jarvis_core::HEALTH_STATUS_OK);
    assert!(ok.get("reason").is_none(), "200 must omit reason");

    engine
        .activate_kill_switch("pin".into(), "test-admin-token")
        .expect("activate kill switch");
    let degraded: Value = client
        .get(format!("{base}/health"))
        .send()
        .await
        .expect("health request")
        .json()
        .await
        .expect("health body is JSON");
    assert_eq!(degraded["status"], jarvis_core::HEALTH_STATUS_DEGRADED);
    assert_eq!(degraded["reason"], jarvis_core::HEALTH_REASON_KILL_SWITCH);
}

/// I64-B cross-crate pin: the emit side writes the complete raw bodies
/// defined in `jarvis-core` byte for byte. The fixtures below are literal
/// strings independent of the constants, so a one-sided wording change in
/// core or policy fails here (or in the UI pin) instead of silently
/// changing the wire shape the UI exact-match classifier accepts.
#[tokio::test]
async fn health_wire_bodies_match_core_constants() {
    const OK_BODY: &str = r#"{"status":"ok"}"#;
    const KILL_SWITCH_BODY: &str = r#"{"status":"degraded","reason":"kill_switch"}"#;
    const NO_POLICY_BODY: &str = r#"{"status":"degraded","reason":"no_policy"}"#;

    assert_eq!(jarvis_core::HEALTH_OK_BODY, OK_BODY);
    assert_eq!(jarvis_core::HEALTH_KILL_SWITCH_BODY, KILL_SWITCH_BODY);
    assert_eq!(jarvis_core::HEALTH_NO_POLICY_BODY, NO_POLICY_BODY);

    let (engine, _dir) = test_engine("http-health-body-pin").await;
    let base = start_server(engine.clone()).await;
    let client = reqwest::Client::new();

    let ok = client
        .get(format!("{base}/health"))
        .send()
        .await
        .expect("health request");
    assert_eq!(ok.status(), reqwest::StatusCode::OK);
    assert_eq!(
        ok.text().await.expect("health body text"),
        jarvis_core::HEALTH_OK_BODY
    );

    engine
        .activate_kill_switch("pin".into(), "test-admin-token")
        .expect("activate kill switch");
    let killed = client
        .get(format!("{base}/health"))
        .send()
        .await
        .expect("health request");
    assert_eq!(killed.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        killed.text().await.expect("health body text"),
        jarvis_core::HEALTH_KILL_SWITCH_BODY
    );

    engine
        .deactivate_kill_switch("test-admin-token")
        .expect("deactivate kill switch");
    let policy_path = PathBuf::from(&engine.config.casbin_policy_path);
    std::fs::remove_file(&policy_path).expect("remove policy file");
    let no_policy = client
        .get(format!("{base}/health"))
        .send()
        .await
        .expect("health request");
    assert_eq!(no_policy.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        no_policy.text().await.expect("health body text"),
        jarvis_core::HEALTH_NO_POLICY_BODY
    );
}
