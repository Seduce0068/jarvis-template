use super::*;

/// POST /v1/approval blocks until a decision arrives, so the request runs
/// concurrently with the approve/deny call, exactly like a real client.
#[tokio::test]
async fn approval_request_is_approved_over_http() {
    let (engine, dir) = test_engine("approve").await;
    let base = start_server(engine).await;
    let client = reqwest::Client::new();
    let expires_at = chrono::Utc::now().timestamp() + 60;

    let pending = tokio::spawn({
        let client = client.clone();
        let url = format!("{base}/v1/approval");
        async move {
            client
                .post(url)
                .json(&pending_request(expires_at))
                .send()
                .await
                .expect("approval request runs")
                .json::<Value>()
                .await
                .expect("approval response is JSON")
        }
    });

    let id = wait_for_pending(&client, &base).await;
    let response = client
        .post(format!("{base}/v1/approval/{id}/approve"))
        .json(&json!({ "approved_by": "tester" }))
        .send()
        .await
        .expect("approve request runs");
    assert_eq!(response.status(), reqwest::StatusCode::OK);

    let decision = pending.await.expect("request task joins");
    assert_eq!(decision["decision"], "Approved");
    assert_eq!(decision["approved_by"], "tester");

    let status: Value = client
        .get(format!("{base}/v1/approval/{id}"))
        .send()
        .await
        .expect("status request runs")
        .json()
        .await
        .expect("status response is JSON");
    assert_eq!(status["decision"], "Approved");

    std::fs::remove_dir_all(dir).expect("clean temp dir");
}

#[tokio::test]
async fn approval_request_is_denied_over_http() {
    let (engine, dir) = test_engine("deny").await;
    let base = start_server(engine).await;
    let client = reqwest::Client::new();
    let expires_at = chrono::Utc::now().timestamp() + 60;

    let pending = tokio::spawn({
        let client = client.clone();
        let url = format!("{base}/v1/approval");
        async move {
            let response = client
                .post(url)
                .json(&pending_request(expires_at))
                .send()
                .await
                .expect("approval request runs");
            let status = response.status();
            let body = response
                .json::<Value>()
                .await
                .expect("approval response is JSON");
            (status, body)
        }
    });

    let id = wait_for_pending(&client, &base).await;
    let response = client
        .post(format!("{base}/v1/approval/{id}/deny"))
        .json(&json!({ "reason": "not now" }))
        .send()
        .await
        .expect("deny request runs");
    assert_eq!(response.status(), reqwest::StatusCode::OK);

    let (status, decision) = pending.await.expect("request task joins");
    // 通常のポリシー拒否はキュー枯渇 (503) と区別し、従来どおり 200。
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(decision["decision"], "Denied");
    assert_eq!(decision["reason"], "not now");

    std::fs::remove_dir_all(dir).expect("clean temp dir");
}

#[tokio::test]
async fn approval_endpoint_returns_denied_when_queue_is_full() {
    let (engine, _dir) = test_engine_with_cap("http-cap", 1).await;
    let base = start_server(engine).await;
    let client = reqwest::Client::new();
    let pending = pending_request(chrono::Utc::now().timestamp() + 60);

    // The approval POST blocks until decided, so run the first request in
    // the background and wait for it to appear in the pending list.
    let first_call = tokio::spawn({
        let base = base.clone();
        let client = client.clone();
        let pending = pending.clone();
        async move {
            client
                .post(format!("{base}/v1/approval"))
                .json(&pending)
                .send()
                .await
                .expect("first request")
                .json::<serde_json::Value>()
                .await
                .expect("json")
        }
    });
    // Poll with a deadline: if the first request never reaches Pending
    // the test must fail instead of hanging the whole test binary.
    let id = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let list: serde_json::Value = client
                .get(format!("{base}/v1/approvals"))
                .send()
                .await
                .expect("list")
                .json()
                .await
                .expect("json");
            if let Some(entry) = list["pending"].as_array().and_then(|v| v.first()) {
                break entry["id"].as_str().expect("id").to_owned();
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("approval must become pending within 5s");

    // A distinct id avoids the duplicate-id guard; the cap must trigger.
    // 期待値を更新: キュー枯渇は基盤エラーなので、従来の 200 の Denied
    // decision ではなく 503 Service Unavailable を返す（テスト名は履歴上の
    // ものを維持）。通常のポリシー拒否は引き続き 200 の decision を返す。
    let mut second_pending = pending_request(chrono::Utc::now().timestamp() + 60);
    second_pending["id"] = serde_json::json!(uuid::Uuid::new_v4().to_string());
    let second = client
        .post(format!("{base}/v1/approval"))
        .json(&second_pending)
        .send()
        .await
        .expect("second request");
    assert_eq!(second.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);

    client
        .post(format!("{base}/v1/approval/{id}/approve"))
        .json(&serde_json::json!({ "approved_by": "testuser" }))
        .send()
        .await
        .expect("approve");
    let _ = first_call.await.expect("first call task");
}

/// I9-A: a caller-supplied id / requested_at are never adopted. The server
/// generates both and echoes them in the response; the legacy decision
/// fields stay at the top level so existing consumers keep working.
#[tokio::test]
async fn approval_request_uses_server_generated_id_and_requested_at() {
    let caller_id = uuid::Uuid::new_v4().to_string();
    let mut body = pending_request(chrono::Utc::now().timestamp() + 60);
    body["id"] = json!(caller_id.clone());
    body["requested_at"] = json!(0i64); // caller claims epoch 0
    let before = chrono::Utc::now();

    let (response, dir) = submit_and_approve(body, "http-server-generated").await;

    let id = response["id"].as_str().expect("response carries id");
    assert_ne!(id, caller_id, "caller id must not be adopted");
    uuid::Uuid::parse_str(id).expect("response id is a UUID");

    let requested_at = chrono::DateTime::parse_from_rfc3339(
        response["requested_at"]
            .as_str()
            .expect("response carries requested_at"),
    )
    .expect("requested_at is RFC 3339");
    assert_ne!(requested_at.timestamp(), 0, "epoch 0 must not leak through");
    assert!(requested_at.timestamp() >= before.timestamp() - 1);
    assert!(requested_at.timestamp() <= chrono::Utc::now().timestamp() + 1);

    assert_eq!(response["decision"], "Approved");
    assert_eq!(response["approved_by"], "tester");

    std::fs::remove_dir_all(dir).expect("clean temp dir");
}

/// I9-A: malformed identity/timestamps are rejected with 400 instead of
/// being silently replaced with a new UUID or epoch 0.
#[tokio::test]
async fn approval_request_rejects_malformed_caller_fields() {
    let (engine, dir) = test_engine("http-malformed-input").await;
    let base = start_server(engine).await;
    let client = reqwest::Client::new();
    let now = chrono::Utc::now().timestamp();

    let mut bad_id = pending_request(now + 60);
    bad_id["id"] = json!("not-a-uuid");
    assert_eq!(
        post_approval(&client, &base, &bad_id).await,
        reqwest::StatusCode::BAD_REQUEST
    );

    let mut bad_requested_at = pending_request(now + 60);
    bad_requested_at["requested_at"] = json!(i64::MAX);
    assert_eq!(
        post_approval(&client, &base, &bad_requested_at).await,
        reqwest::StatusCode::BAD_REQUEST
    );

    let mut bad_expires_at = pending_request(now + 60);
    bad_expires_at["expires_at"] = json!(i64::MIN);
    assert_eq!(
        post_approval(&client, &base, &bad_expires_at).await,
        reqwest::StatusCode::BAD_REQUEST
    );

    let past_expires_at = pending_request(now - 60);
    assert_eq!(
        post_approval(&client, &base, &past_expires_at).await,
        reqwest::StatusCode::BAD_REQUEST
    );

    std::fs::remove_dir_all(dir).expect("clean temp dir");
}

/// I59-C: axum's stock `Json<T>` returned a detailed `JsonRejection` body
/// (and a 422) for a wrong JSON type, bypassing the fixed-vocabulary /
/// no-leak contract. Every JSON-accepting route must now answer a type
/// mismatch with an empty 400, before any handler body runs. I61-A keeps
/// this 400 for type mismatches while the shared extractor now reports a
/// missing Content-Type as 415 and an oversized body as 413.
#[tokio::test]
async fn json_type_mismatch_is_rejected_with_bare_400_on_every_route() {
    let (engine, dir) = test_engine("http-json-type-mismatch").await;
    let base = start_server(engine).await;
    let client = reqwest::Client::new();
    let id = uuid::Uuid::new_v4();
    let approve_uri = format!("/v1/approval/{id}/approve");
    let deny_uri = format!("/v1/approval/{id}/deny");

    let cases: [(&str, serde_json::Value); 6] = [
        (
            "/v1/check",
            json!({
                "principal": 42,
                "action": "execute",
                "resource": "tool:filesystem.read",
                "context": {},
            }),
        ),
        (
            "/v1/approval",
            json!({
                "principal": 42,
                "action": "execute",
                "resource": "tool:filesystem.write",
                "context": {},
            }),
        ),
        (&approve_uri, json!({ "approved_by": 42 })),
        (&deny_uri, json!({ "reason": 42 })),
        (
            "/v1/kill-switch/activate",
            json!({ "reason": 42, "admin_token": "I59C-PROBE-do-not-log" }),
        ),
        ("/v1/kill-switch/deactivate", json!({ "admin_token": 42 })),
    ];
    for (uri, body) in cases {
        let response = client
            .post(format!("{base}{uri}"))
            .json(&body)
            .send()
            .await
            .expect("request runs");
        assert_eq!(
            response.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "{uri}: type mismatch must be a 400"
        );
        let bytes = response.bytes().await.expect("body reads");
        assert!(
            bytes.is_empty(),
            "{uri}: rejection detail leaked: {bytes:?}"
        );
    }

    std::fs::remove_dir_all(dir).expect("clean temp dir");
}

/// I9-A: `expires_at` can never exceed the configured timeout (5s here),
/// even for a far-future hint, and the effective deadline is returned.
#[tokio::test]
async fn approval_request_caps_expires_at_to_server_timeout() {
    let before = chrono::Utc::now();
    let far_future = before + chrono::Duration::seconds(86_400);
    let mut body = pending_request(far_future.timestamp());
    body["expires_at"] = json!(far_future.timestamp());

    let (response, dir) = submit_and_approve(body, "http-expires-cap").await;

    let expires_at = chrono::DateTime::parse_from_rfc3339(
        response["expires_at"]
            .as_str()
            .expect("response carries expires_at"),
    )
    .expect("expires_at is RFC 3339");
    let cap = before
        + chrono::Duration::from_std(std::time::Duration::from_secs(5)).expect("chrono duration");
    assert!(
        expires_at.timestamp() <= cap.timestamp() + 1,
        "deadline must be capped at the server timeout"
    );
    assert!(expires_at.timestamp() > before.timestamp());

    std::fs::remove_dir_all(dir).expect("clean temp dir");
}

/// I9-A: a shorter caller hint is still honoured (min with the server cap),
/// and the stored pending request carries the same effective deadline.
#[tokio::test]
async fn approval_request_honours_shorter_expires_at_hint() {
    let before = chrono::Utc::now();
    let short = before + chrono::Duration::seconds(2);
    let mut body = pending_request(short.timestamp());
    body["expires_at"] = json!(short.timestamp());

    let (engine, dir) = test_engine("http-expires-short").await;
    let base = start_server(engine).await;
    let client = reqwest::Client::new();
    let request = tokio::spawn({
        let client = client.clone();
        let url = format!("{base}/v1/approval");
        async move {
            client
                .post(url)
                .json(&body)
                .send()
                .await
                .expect("approval request runs")
                .json::<Value>()
                .await
                .expect("approval response is JSON")
        }
    });
    let id = wait_for_pending(&client, &base).await;

    let pending: Value = client
        .get(format!("{base}/v1/approvals"))
        .send()
        .await
        .expect("list request")
        .json()
        .await
        .expect("list JSON");
    let stored = pending["pending"]
        .as_array()
        .expect("pending list")
        .iter()
        .find(|entry| entry["id"].as_str() == Some(id.as_str()))
        .expect("submitted request is pending");
    let stored_expires_at = chrono::DateTime::parse_from_rfc3339(
        stored["expires_at"]
            .as_str()
            .expect("pending carries expires_at"),
    )
    .expect("pending expires_at is RFC 3339");
    assert!(stored_expires_at.timestamp() <= short.timestamp() + 1);

    client
        .post(format!("{base}/v1/approval/{id}/approve"))
        .json(&json!({ "approved_by": "tester" }))
        .send()
        .await
        .expect("approve request");
    let response = request.await.expect("request task joins");
    let expires_at = chrono::DateTime::parse_from_rfc3339(
        response["expires_at"]
            .as_str()
            .expect("response carries expires_at"),
    )
    .expect("expires_at is RFC 3339");
    assert_eq!(expires_at.timestamp(), stored_expires_at.timestamp());

    std::fs::remove_dir_all(dir).expect("clean temp dir");
}

// ---- I32-D: persistence error HTTP mapping regressions -----------------

/// Every `ApprovalError` variant maps to a fixed status and a fixed body;
/// `Persistence` and `QueueFull` both return 503 but never share a message,
/// and I60-B `Expired` returns 410 with its own fixed body.
#[test]
fn approval_error_mapping_is_exhaustive_and_fixed() {
    let cases = [
        (
            ApprovalError::NotFound(uuid::Uuid::nil()),
            axum::http::StatusCode::NOT_FOUND,
            approval_error_reasons::NOT_FOUND,
        ),
        (
            ApprovalError::AlreadyDecided(uuid::Uuid::nil()),
            axum::http::StatusCode::CONFLICT,
            approval_error_reasons::ALREADY_DECIDED,
        ),
        (
            ApprovalError::Expired(uuid::Uuid::nil()),
            axum::http::StatusCode::GONE,
            approval_error_reasons::EXPIRED,
        ),
        (
            ApprovalError::KillSwitchActivated,
            axum::http::StatusCode::CONFLICT,
            approval_error_reasons::KILL_SWITCH,
        ),
        (
            ApprovalError::QueueFull,
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            approval_error_reasons::QUEUE_FULL,
        ),
        (
            ApprovalError::Persistence,
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            approval_error_reasons::PERSISTENCE,
        ),
    ];
    for (error, expected_status, expected_body) in cases {
        let (status, body) = approval_error_response(error);
        assert_eq!(status, expected_status);
        assert_eq!(body, expected_body);
        assert!(
            !body.contains('/'),
            "fixed body must not contain a path or URL: {body}"
        );
    }
    assert_ne!(
        approval_error_reasons::PERSISTENCE,
        approval_error_reasons::QUEUE_FULL
    );
}

/// I52-A: both errors stay on 409 for client compatibility, so callers
/// must be able to tell them apart using only the fixed response body.
#[test]
fn kill_switch_409_body_is_distinct_from_already_decided() {
    let (kill_status, kill_body) = approval_error_response(ApprovalError::KillSwitchActivated);
    let (decided_status, decided_body) =
        approval_error_response(ApprovalError::AlreadyDecided(uuid::Uuid::nil()));
    assert_eq!(kill_status, axum::http::StatusCode::CONFLICT);
    assert_eq!(decided_status, axum::http::StatusCode::CONFLICT);
    assert_eq!(kill_body, approval_error_reasons::KILL_SWITCH);
    assert_eq!(decided_body, approval_error_reasons::ALREADY_DECIDED);
    assert_ne!(kill_body, decided_body);
    // I54-C: the emitted 409 body must be the shared constant, never a
    // policy-local literal that the UI cannot observe.
    assert_eq!(
        approval_error_reasons::KILL_SWITCH,
        jarvis_core::KILL_SWITCH_409_BODY,
        "policy must emit the shared kill-switch 409 body"
    );
    // I58-B: the benign winner body is shared too, so a one-sided wording
    // change is caught here and by the UI's external contract fixture.
    assert_eq!(
        approval_error_reasons::ALREADY_DECIDED,
        jarvis_core::ALREADY_DECIDED_409_BODY,
        "policy must emit the shared already-decided 409 body"
    );
}

/// I60-B / I62-B regression: an expired approve/deny maps to 410 Gone with a
/// fixed body that is neither shared 409 literal. The UI therefore cannot
/// route it through the winner readback that produced "既に決定済み: 保留中",
/// and the two 409 contracts stay byte-for-byte intact. I62-B adds an
/// independent fixture pin so a one-sided wording change is caught here, in
/// core and in the UI.
#[test]
fn expired_approval_maps_to_gone_without_reusing_409_bodies() {
    // Independent fixture: the literal `jarvis-policy` is contracted to put
    // on the 410 wire. Not a second production definition — core owns it.
    const POLICY_EXPIRED_410_WIRE_BODY: &str = "approval request expired";

    let (status, body) = approval_error_response(ApprovalError::Expired(uuid::Uuid::nil()));
    assert_eq!(status, axum::http::StatusCode::GONE);
    assert_eq!(body, approval_error_reasons::EXPIRED);
    assert_ne!(body, approval_error_reasons::ALREADY_DECIDED);
    assert_ne!(body, approval_error_reasons::KILL_SWITCH);
    assert!(
        !body.contains('/'),
        "fixed body must not contain a path or URL"
    );
    // I62-B: the emitted 410 body must be the shared constant, never a
    // policy-local literal the UI cannot verify.
    assert_eq!(
        approval_error_reasons::EXPIRED,
        jarvis_core::APPROVAL_EXPIRED_BODY,
        "policy must emit the shared expired 410 body"
    );
    assert_eq!(
        approval_error_reasons::EXPIRED,
        POLICY_EXPIRED_410_WIRE_BODY,
        "policy must emit the contracted expired 410 wire body"
    );
    // The shared constants themselves must not have been rewritten.
    assert_eq!(
        approval_error_reasons::ALREADY_DECIDED,
        jarvis_core::ALREADY_DECIDED_409_BODY
    );
    assert_eq!(
        approval_error_reasons::KILL_SWITCH,
        jarvis_core::KILL_SWITCH_409_BODY
    );
}

/// Backend double reporting the dedicated persistence failure on the
/// durable INSERT. No database is contacted.
#[derive(Debug)]
struct PersistenceFailurePersistence;

#[async_trait::async_trait]
impl ApprovalPersistence for PersistenceFailurePersistence {
    async fn record_request(
        &self,
        _request: &ApprovalRequest,
        _deadline: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), ApprovalError> {
        Err(ApprovalError::Persistence)
    }

    async fn record_decision(
        &self,
        _id: uuid::Uuid,
        _decision: &ApprovalDecision,
        _decided_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), ApprovalError> {
        Ok(())
    }

    async fn load_pending(&self) -> Result<Vec<ApprovalRequest>, ApprovalError> {
        Ok(Vec::new())
    }

    async fn mark_expired(
        &self,
        _id: uuid::Uuid,
        _expired_at: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), ApprovalError> {
        Ok(())
    }
}

/// I32-D: a backend DB failure reaches the wire as 503 with the fixed
/// persistence message, distinct from the queue-full message and with no
/// internal detail (no URL, path or raw error text).
#[tokio::test]
async fn approval_request_persistence_failure_returns_fixed_503_body() {
    let (engine, dir) = test_engine("http-persistence-failure").await;
    let mut engine = (*engine).clone();
    engine.approvals = ApprovalStore::with_persistence(
        std::time::Duration::from_secs(5),
        crate::approval::DEFAULT_MAX_PENDING,
        Arc::new(PersistenceFailurePersistence),
    );
    let base = start_server(Arc::new(engine)).await;
    let response = reqwest::Client::new()
        .post(format!("{base}/v1/approval"))
        .json(&pending_request(chrono::Utc::now().timestamp() + 60))
        .send()
        .await
        .expect("approval request runs");

    assert_eq!(response.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    let body = response.text().await.expect("error body");
    assert_eq!(body, approval_error_reasons::PERSISTENCE);
    assert_ne!(body, approval_error_reasons::QUEUE_FULL);
    for sentinel in ["postgres", "://", "jdbc", "/etc/", "SENTINEL"] {
        assert!(!body.contains(sentinel), "internal detail leaked: {body}");
    }

    std::fs::remove_dir_all(dir).expect("clean temp dir");
}
