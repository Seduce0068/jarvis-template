use super::*;

#[tokio::test]
async fn kill_switch_endpoint_requires_the_admin_token() {
    let (engine, dir) = test_engine("killswitch-http").await;
    let base = start_server(engine).await;
    let client = reqwest::Client::new();

    let rejected = client
        .post(format!("{base}/v1/kill-switch/activate"))
        .json(&json!({ "reason": "test", "admin_token": "wrong-token" }))
        .send()
        .await
        .expect("activate request runs");
    assert_eq!(rejected.status(), reqwest::StatusCode::UNAUTHORIZED);

    let activated = client
        .post(format!("{base}/v1/kill-switch/activate"))
        .json(&json!({ "reason": "test", "admin_token": "test-admin-token" }))
        .send()
        .await
        .expect("activate request runs");
    assert_eq!(activated.status(), reqwest::StatusCode::OK);

    let denied: Value = client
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
    assert_eq!(denied["allowed"], false);

    let deactivated = client
        .post(format!("{base}/v1/kill-switch/deactivate"))
        .json(&json!({ "admin_token": "test-admin-token" }))
        .send()
        .await
        .expect("deactivate request runs");
    assert_eq!(deactivated.status(), reqwest::StatusCode::OK);

    std::fs::remove_dir_all(dir).expect("clean temp dir");
}

#[tokio::test]
async fn approval_token_auth_rejects_missing_and_accepts_correct_header() {
    let (engine, _dir) =
        test_engine_with_cap_and_token("http-token", 10, Some("test-token".into())).await;
    let base = start_server(engine).await;
    let client = reqwest::Client::new();

    // Missing token -> 401 on every approval route.
    let no_token = client
        .get(format!("{base}/v1/approvals"))
        .send()
        .await
        .expect("request")
        .status();
    assert_eq!(no_token, reqwest::StatusCode::UNAUTHORIZED);

    // Wrong token -> 401.
    let wrong = client
        .get(format!("{base}/v1/approvals"))
        .header("x-jarvis-approval-token", "wrong")
        .send()
        .await
        .expect("request")
        .status();
    assert_eq!(wrong, reqwest::StatusCode::UNAUTHORIZED);

    // Correct token -> 200.
    let ok = client
        .get(format!("{base}/v1/approvals"))
        .header("x-jarvis-approval-token", "test-token")
        .send()
        .await
        .expect("request")
        .status();
    assert_eq!(ok, reqwest::StatusCode::OK);
}

/// P0-1 opt-in guard: with no token configured, approval endpoints fail
/// closed with 503 while public endpoints keep working.
#[tokio::test]
async fn approval_endpoints_fail_closed_when_required_token_is_unset() {
    let (engine, _dir) =
        test_engine_with_approval_config("http-token-required-unset", 10, None, true).await;
    let base = start_server(engine).await;
    let client = reqwest::Client::new();

    for status in [
        client
            .get(format!("{base}/v1/approvals"))
            .send()
            .await
            .expect("list request")
            .status(),
        client
            .get(format!("{base}/v1/approval/{}", uuid::Uuid::new_v4()))
            .send()
            .await
            .expect("status request")
            .status(),
        client
            .post(format!("{base}/v1/approval"))
            .json(&pending_request(chrono::Utc::now().timestamp() + 60))
            .send()
            .await
            .expect("request request")
            .status(),
    ] {
        assert_eq!(status, reqwest::StatusCode::SERVICE_UNAVAILABLE);
    }

    // The guard only affects approval routes.
    let health = client
        .get(format!("{base}/health"))
        .send()
        .await
        .expect("health request")
        .status();
    assert_eq!(health, reqwest::StatusCode::OK);
    let check = client
        .post(format!("{base}/v1/check"))
        .json(&json!({
            "principal": "jarvis",
            "action": "execute",
            "resource": "tool:filesystem.read",
            "context": {}
        }))
        .send()
        .await
        .expect("check request")
        .status();
    assert_eq!(check, reqwest::StatusCode::OK);
}

/// With the guard on and a token configured, the normal token gate
/// applies as before.
#[tokio::test]
async fn approval_endpoints_enforce_token_when_guard_is_enabled() {
    let (engine, _dir) = test_engine_with_approval_config(
        "http-token-required-set",
        10,
        Some("test-token".into()),
        true,
    )
    .await;
    let base = start_server(engine).await;
    let client = reqwest::Client::new();

    let missing = client
        .get(format!("{base}/v1/approvals"))
        .send()
        .await
        .expect("request")
        .status();
    assert_eq!(missing, reqwest::StatusCode::UNAUTHORIZED);

    let wrong = client
        .get(format!("{base}/v1/approvals"))
        .header("x-jarvis-approval-token", "wrong")
        .send()
        .await
        .expect("request")
        .status();
    assert_eq!(wrong, reqwest::StatusCode::UNAUTHORIZED);

    let correct = client
        .get(format!("{base}/v1/approvals"))
        .header("x-jarvis-approval-token", "test-token")
        .send()
        .await
        .expect("request")
        .status();
    assert_eq!(correct, reqwest::StatusCode::OK);
}

/// Default stays loopback-only: no token and no guard means the routes
/// remain reachable, so existing deployments are unaffected.
#[tokio::test]
async fn approval_endpoints_stay_open_by_default_without_token() {
    let (engine, _dir) =
        test_engine_with_approval_config("http-token-default-open", 10, None, false).await;
    let base = start_server(engine).await;
    let client = reqwest::Client::new();

    let list = client
        .get(format!("{base}/v1/approvals"))
        .send()
        .await
        .expect("request")
        .status();
    assert_eq!(list, reqwest::StatusCode::OK);
}

/// I7-A separation: the gateway API token can submit and read a request,
/// but cannot approve/deny it; that requires the distinct admin token.
#[tokio::test]
async fn admin_token_splits_decision_authority_from_api_token() {
    let (engine, _dir) = test_engine_with_full_approval_config(
        "http-admin-split",
        10,
        Some("gateway-api-token".into()),
        Some("admin-secret".into()),
        false,
    )
    .await;
    let base = start_server(engine).await;
    let client = reqwest::Client::new();

    let pending = spawn_approval_request(&client, &base, "gateway-api-token");
    let id = wait_for_pending_with_token(&client, &base, "gateway-api-token").await;

    // request/list/status stay on the API token.
    let status = client
        .get(format!("{base}/v1/approval/{id}"))
        .header("x-jarvis-approval-token", "gateway-api-token")
        .send()
        .await
        .expect("status request")
        .status();
    assert_eq!(status, reqwest::StatusCode::OK);

    // The admin token does not unlock API-scoped routes.
    let list_with_admin = client
        .get(format!("{base}/v1/approvals"))
        .header("x-jarvis-approval-token", "admin-secret")
        .send()
        .await
        .expect("list request")
        .status();
    assert_eq!(list_with_admin, reqwest::StatusCode::UNAUTHORIZED);

    // Holding only the API token is not enough to decide the request.
    for action in ["approve", "deny"] {
        let payload = if action == "approve" {
            json!({ "approved_by": "insider" })
        } else {
            json!({ "reason": "insider" })
        };
        let rejected = client
            .post(format!("{base}/v1/approval/{id}/{action}"))
            .header("x-jarvis-approval-token", "gateway-api-token")
            .json(&payload)
            .send()
            .await
            .expect("decision request")
            .status();
        assert_eq!(rejected, reqwest::StatusCode::UNAUTHORIZED);
    }

    // Only the admin token can approve.
    let approved = client
        .post(format!("{base}/v1/approval/{id}/approve"))
        .header("x-jarvis-approval-token", "admin-secret")
        .json(&json!({ "approved_by": "admin" }))
        .send()
        .await
        .expect("approve request")
        .status();
    assert_eq!(approved, reqwest::StatusCode::OK);

    let decision = pending.await.expect("request task joins");
    assert_eq!(decision["decision"], "Approved");
    assert_eq!(decision["approved_by"], "admin");
}

/// I52-A (b): the read-only status route accepts both scopes so the 409
/// winner readback works whichever token the operator console holds. The
/// list route stays API-only: the admin token must not widen it.
#[tokio::test]
async fn approval_status_accepts_admin_token_without_widening_list() {
    let (engine, _dir) = test_engine_with_full_approval_config(
        "http-status-both-tokens",
        10,
        Some("gateway-api-token".into()),
        Some("admin-secret".into()),
        true,
    )
    .await;
    let base = start_server(engine).await;
    let client = reqwest::Client::new();

    let pending = spawn_approval_request(&client, &base, "gateway-api-token");
    let id = wait_for_pending_with_token(&client, &base, "gateway-api-token").await;

    for token in ["gateway-api-token", "admin-secret"] {
        let status = client
            .get(format!("{base}/v1/approval/{id}"))
            .header("x-jarvis-approval-token", token)
            .send()
            .await
            .expect("status request")
            .status();
        assert_eq!(status, reqwest::StatusCode::OK);
    }
    let list_with_admin = client
        .get(format!("{base}/v1/approvals"))
        .header("x-jarvis-approval-token", "admin-secret")
        .send()
        .await
        .expect("list request")
        .status();
    assert_eq!(list_with_admin, reqwest::StatusCode::UNAUTHORIZED);
    drop(pending);
}

/// I52-A (b): an admin-only deployment has no API token for the UI to
/// present on the status readback. Seeding the store directly keeps this
/// contract independent of the API-scoped submission/list routes.
#[tokio::test]
async fn approval_status_accepts_admin_token_in_admin_only_config() {
    let (engine, _dir) = test_engine_with_full_approval_config(
        "http-status-admin-only",
        10,
        None,
        Some("admin-only-token".into()),
        true,
    )
    .await;
    let id = uuid::Uuid::new_v4();
    let now = chrono::Utc::now();
    engine
        .request_approval_http(ApprovalRequest {
            id,
            principal: "test".into(),
            action: "execute".into(),
            resource: "tool:filesystem.read".into(),
            context: json!({}),
            requested_at: now,
            expires_at: now + chrono::Duration::seconds(60),
        })
        .await
        .expect("seed pending approval");
    let base = start_server(engine).await;
    let client = reqwest::Client::new();

    let authorized = client
        .get(format!("{base}/v1/approval/{id}"))
        .header("x-jarvis-approval-token", "admin-only-token")
        .send()
        .await
        .expect("status request")
        .status();
    assert_eq!(authorized, reqwest::StatusCode::OK);

    let unauthenticated = client
        .get(format!("{base}/v1/approval/{id}"))
        .send()
        .await
        .expect("status request")
        .status();
    assert_eq!(unauthenticated, reqwest::StatusCode::UNAUTHORIZED);
}

/// I7-A compatibility: with no admin token configured, the API token
/// still authorizes approve/deny exactly as before.
#[tokio::test]
async fn api_token_still_approves_when_admin_token_is_unset() {
    let (engine, _dir) = test_engine_with_full_approval_config(
        "http-admin-compat",
        10,
        Some("gateway-api-token".into()),
        None,
        false,
    )
    .await;
    let base = start_server(engine).await;
    let client = reqwest::Client::new();

    let pending = spawn_approval_request(&client, &base, "gateway-api-token");
    let id = wait_for_pending_with_token(&client, &base, "gateway-api-token").await;

    let approved = client
        .post(format!("{base}/v1/approval/{id}/approve"))
        .header("x-jarvis-approval-token", "gateway-api-token")
        .json(&json!({ "approved_by": "gateway-user" }))
        .send()
        .await
        .expect("approve request")
        .status();
    assert_eq!(approved, reqwest::StatusCode::OK);

    let decision = pending.await.expect("request task joins");
    assert_eq!(decision["decision"], "Approved");
    assert_eq!(decision["approved_by"], "gateway-user");

    // The token gate is still enforced on decisions.
    let missing = client
        .post(format!("{base}/v1/approval/{id}/approve"))
        .json(&json!({ "approved_by": "no-token" }))
        .send()
        .await
        .expect("approve request")
        .status();
    assert_eq!(missing, reqwest::StatusCode::UNAUTHORIZED);

    // deny keeps the same legacy fallback (404 means auth passed).
    let deny_with_api = client
        .post(format!("{base}/v1/approval/{}/deny", uuid::Uuid::new_v4()))
        .header("x-jarvis-approval-token", "gateway-api-token")
        .json(&json!({ "reason": "compat" }))
        .send()
        .await
        .expect("deny request")
        .status();
    assert_eq!(deny_with_api, reqwest::StatusCode::NOT_FOUND);

    let deny_without_token = client
        .post(format!("{base}/v1/approval/{}/deny", uuid::Uuid::new_v4()))
        .json(&json!({ "reason": "compat" }))
        .send()
        .await
        .expect("deny request")
        .status();
    assert_eq!(deny_without_token, reqwest::StatusCode::UNAUTHORIZED);
}

// ---- R4-A: blank approval token regressions ---------------------------

/// A blank presented header never authenticates, on either scope, even
/// when a real token is configured.
#[tokio::test]
async fn blank_approval_header_is_always_unauthorized() {
    let (engine, _dir) = test_engine_with_full_approval_config(
        "http-blank-presented-token",
        10,
        Some("api-token".into()),
        Some("admin-secret".into()),
        false,
    )
    .await;
    let base = start_server(engine).await;
    let client = reqwest::Client::new();

    for blank in ["", "   "] {
        let list = client
            .get(format!("{base}/v1/approvals"))
            .header("x-jarvis-approval-token", blank)
            .send()
            .await
            .expect("list request")
            .status();
        assert_eq!(list, reqwest::StatusCode::UNAUTHORIZED, "header {blank:?}");

        let decision = client
            .post(format!(
                "{base}/v1/approval/{}/approve",
                uuid::Uuid::new_v4()
            ))
            .header("x-jarvis-approval-token", blank)
            .json(&json!({ "approved_by": "attacker" }))
            .send()
            .await
            .expect("approve request")
            .status();
        assert_eq!(
            decision,
            reqwest::StatusCode::UNAUTHORIZED,
            "header {blank:?}"
        );
    }
}

/// The reported bypass: an engine built programmatically (skipping
/// `validate_approval_tokens`) with a blank admin token must still reject
/// an empty header — `constant_time_eq("", "")` must not count as auth.
#[tokio::test]
async fn blank_configured_admin_token_cannot_be_bypassed_with_empty_header() {
    let (engine, _dir) = test_engine_with_full_approval_config(
        "http-blank-configured-admin-token",
        10,
        Some("api-token".into()),
        Some(String::new()),
        false,
    )
    .await;
    let base = start_server(engine).await;
    let client = reqwest::Client::new();
    let id = uuid::Uuid::new_v4();

    for action in ["approve", "deny"] {
        let payload = if action == "approve" {
            json!({ "approved_by": "attacker" })
        } else {
            json!({ "reason": "attacker" })
        };
        let rejected = client
            .post(format!("{base}/v1/approval/{id}/{action}"))
            .header("x-jarvis-approval-token", "")
            .json(&payload)
            .send()
            .await
            .expect("decision request")
            .status();
        assert_eq!(rejected, reqwest::StatusCode::UNAUTHORIZED, "{action}");
    }
}

/// Same request-time backstop on the API scope.
#[tokio::test]
async fn blank_configured_api_token_cannot_be_bypassed_with_empty_header() {
    let (engine, _dir) = test_engine_with_approval_config(
        "http-blank-configured-api-token",
        10,
        Some(String::new()),
        false,
    )
    .await;
    let base = start_server(engine).await;
    let rejected = reqwest::Client::new()
        .get(format!("{base}/v1/approvals"))
        .header("x-jarvis-approval-token", "")
        .send()
        .await
        .expect("list request")
        .status();
    assert_eq!(rejected, reqwest::StatusCode::UNAUTHORIZED);
}

/// Unset tokens keep the legacy behavior: an unauthenticated caller
/// reaches the handler (404 for an unknown id), not the token gate (401).
#[tokio::test]
async fn unset_approval_tokens_keep_legacy_open_behavior() {
    let (engine, _dir) =
        test_engine_with_full_approval_config("http-unset-tokens", 10, None, None, false).await;
    let base = start_server(engine).await;
    let client = reqwest::Client::new();

    let list = client
        .get(format!("{base}/v1/approvals"))
        .send()
        .await
        .expect("list request")
        .status();
    assert_eq!(list, reqwest::StatusCode::OK);

    let decision = client
        .post(format!(
            "{base}/v1/approval/{}/approve",
            uuid::Uuid::new_v4()
        ))
        .json(&json!({ "approved_by": "legacy" }))
        .send()
        .await
        .expect("approve request")
        .status();
    assert_eq!(decision, reqwest::StatusCode::NOT_FOUND);
}

/// I23-E: the read-only status surface needs the dedicated admin token and
/// never returns the free-form reason/actor strings, even to a reader that
/// presents the correct token.
#[tokio::test]
async fn kill_switch_status_requires_admin_token_and_redacts_details() {
    let (engine, dir) = test_engine("http-kill-switch-status").await;
    let sentinel = "SENTINEL-KILL-STATUS-REASON-DO-NOT-LEAK";
    engine
        .activate_kill_switch(sentinel.to_string(), "test-admin-token")
        .expect("activate kill switch");
    let base = start_server(engine).await;
    let client = reqwest::Client::new();

    // No header and a wrong header are both plain authentication failures.
    let missing = client
        .get(format!("{base}/v1/kill-switch"))
        .send()
        .await
        .expect("status request");
    assert_eq!(missing.status(), reqwest::StatusCode::UNAUTHORIZED);
    assert!(!missing.text().await.expect("body").contains(sentinel));

    let wrong = client
        .get(format!("{base}/v1/kill-switch"))
        .header(KILL_SWITCH_TOKEN_HEADER, "wrong-token")
        .send()
        .await
        .expect("status request");
    assert_eq!(wrong.status(), reqwest::StatusCode::UNAUTHORIZED);
    assert!(!wrong.text().await.expect("body").contains(sentinel));

    let response = client
        .get(format!("{base}/v1/kill-switch"))
        .header(KILL_SWITCH_TOKEN_HEADER, "test-admin-token")
        .send()
        .await
        .expect("status request");
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body = response.text().await.expect("status body");
    assert!(
        !body.contains(sentinel),
        "free-form reason must not reach the wire: {body}"
    );
    let status: Value = serde_json::from_str(&body).expect("status is JSON");
    assert_eq!(status["activated"], true);
    assert_eq!(
        status["reason"],
        crate::kill_switch::status_vocabulary::REASON_OPERATOR_DEFINED
    );
    // Token-authenticated activation records `admin:token` internally;
    // the public status redacts any non-system actor to `operator`.
    assert_eq!(
        status["activated_by"],
        crate::kill_switch::status_vocabulary::ACTOR_OPERATOR
    );

    std::fs::remove_dir_all(dir).expect("clean temp dir");
}
