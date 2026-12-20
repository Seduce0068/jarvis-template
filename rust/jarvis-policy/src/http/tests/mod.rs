mod approvals_and_errors;
mod auth_and_tokens;
mod check_and_health;

pub(super) use super::approvals::approval_error_response;
pub(super) use super::*;
pub(super) use crate::approval::{ApprovalError, ApprovalPersistence, ApprovalStore};
pub(super) use crate::config::PolicyConfig;
pub(super) use crate::kill_switch::KILL_SWITCH_TOKEN_HEADER;
pub(super) use crate::policy::{ApprovalDecision, ApprovalRequest};
pub(super) use serde_json::{Value, json};
pub(super) use std::path::{Path, PathBuf};

pub(super) fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("jarvis-policy-http-{label}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

pub(super) async fn test_engine_with_approval_config(
    label: &str,
    max_pending: usize,
    token: Option<String>,
    require_token: bool,
) -> (Arc<PolicyEngine>, PathBuf) {
    test_engine_with_full_approval_config(label, max_pending, token, None, require_token).await
}

pub(super) async fn test_engine_with_full_approval_config(
    label: &str,
    max_pending: usize,
    token: Option<String>,
    admin_token: Option<String>,
    require_token: bool,
) -> (Arc<PolicyEngine>, PathBuf) {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../infra/config/policy");
    let dir = temp_dir(label);
    let model = dir.join("casbin_model.conf");
    let policy = dir.join("casbin_policy.csv");
    std::fs::copy(source.join("casbin_model.conf"), &model).expect("copy casbin model");
    std::fs::copy(source.join("casbin_policy.csv"), &policy).expect("copy casbin policy");

    let config = PolicyConfig {
        cedar_policy_dir: dir.join("cedar").to_string_lossy().into_owned(),
        casbin_model_path: model.to_string_lossy().into_owned(),
        casbin_policy_path: policy.to_string_lossy().into_owned(),
        kill_switch_admin_token: "test-admin-token".into(),
        approval_timeout_secs: 5,
        approval_max_pending: max_pending,
        approval_api_token: token,
        approval_admin_token: admin_token,
        require_approval_api_token: require_token,
        ..Default::default()
    };
    let engine = Arc::new(
        PolicyEngine::new(config)
            .await
            .expect("policy engine starts"),
    );
    (engine, dir)
}

pub(super) async fn test_engine_with_cap_and_token(
    label: &str,
    max_pending: usize,
    token: Option<String>,
) -> (Arc<PolicyEngine>, PathBuf) {
    test_engine_with_approval_config(label, max_pending, token, false).await
}

pub(super) async fn test_engine_with_cap(
    label: &str,
    max_pending: usize,
) -> (Arc<PolicyEngine>, PathBuf) {
    test_engine_with_cap_and_token(label, max_pending, None).await
}

pub(super) async fn test_engine(label: &str) -> (Arc<PolicyEngine>, PathBuf) {
    test_engine_with_cap(label, 100).await
}

/// Engine whose allow decision can only come from Cedar: the Casbin policy
/// is left empty (the engine creates it at startup), so a null-bearing
/// context used to fail `Context::from_json_value` and deny the request.
pub(super) async fn cedar_only_engine(label: &str) -> (Arc<PolicyEngine>, PathBuf) {
    let dir = std::env::temp_dir().join(format!("jarvis-policy-http-cedar-{label}"));
    let _ = std::fs::remove_dir_all(&dir);
    let cedar = dir.join("cedar");
    std::fs::create_dir_all(&cedar).expect("create cedar dir");
    std::fs::write(
        cedar.join("allow.cedar"),
        r#"permit (
principal == jarvis::Principal::"jarvis",
action == jarvis::Action::"execute",
resource == jarvis::Resource::"tool:cedar.only"
);
"#,
    )
    .expect("write cedar policy");

    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../infra/config/policy");
    let model = dir.join("casbin_model.conf");
    std::fs::copy(source.join("casbin_model.conf"), &model).expect("copy casbin model");
    let config = PolicyConfig {
        cedar_policy_dir: cedar.to_string_lossy().into_owned(),
        casbin_model_path: model.to_string_lossy().into_owned(),
        casbin_policy_path: dir.join("casbin_policy.csv").to_string_lossy().into_owned(),
        kill_switch_admin_token: "test-admin-token".into(),
        ..Default::default()
    };
    let engine = Arc::new(
        PolicyEngine::new(config)
            .await
            .expect("policy engine starts"),
    );
    (engine, dir)
}

/// Serve the real router on an ephemeral port; tests drive it with a real
/// HTTP client so the wire format is covered end to end.
pub(super) async fn start_server(engine: Arc<PolicyEngine>) -> String {
    let app = router(engine);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test server");
    let addr = listener.local_addr().expect("test server address");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("test server runs");
    });
    format!("http://{addr}")
}

pub(super) fn pending_request(expires_at: i64) -> Value {
    json!({
        "id": uuid::Uuid::new_v4().to_string(),
        "principal": "jarvis",
        "action": "execute",
        "resource": "tool:filesystem.write",
        "context": {},
        "requested_at": chrono::Utc::now().timestamp(),
        "expires_at": expires_at,
    })
}

pub(super) async fn wait_for_pending(client: &reqwest::Client, base: &str) -> String {
    for _ in 0..50 {
        let body: Value = client
            .get(format!("{base}/v1/approvals"))
            .send()
            .await
            .expect("list request runs")
            .json()
            .await
            .expect("list response is JSON");
        if let Some(id) = body["pending"]
            .as_array()
            .and_then(|pending| pending.first())
            .and_then(|request| request["id"].as_str())
        {
            return id.to_string();
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("approval request never appeared");
}

pub(super) async fn post_approval(
    client: &reqwest::Client,
    base: &str,
    body: &Value,
) -> reqwest::StatusCode {
    client
        .post(format!("{base}/v1/approval"))
        .json(body)
        .send()
        .await
        .expect("approval request runs")
        .status()
}

/// Submit a body, approve it once it is pending, and return the requester's
/// response body together with the temp dir to clean up.
pub(super) async fn submit_and_approve(body: Value, label: &str) -> (Value, PathBuf) {
    let (engine, dir) = test_engine(label).await;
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
        }
    });
    let id = wait_for_pending(&client, &base).await;
    let approved = client
        .post(format!("{base}/v1/approval/{id}/approve"))
        .json(&json!({ "approved_by": "tester" }))
        .send()
        .await
        .expect("approve request runs");
    assert_eq!(approved.status(), reqwest::StatusCode::OK);
    let response = request.await.expect("request task joins");
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body: Value = response.json().await.expect("approval response is JSON");
    (body, dir)
}

/// POST a pending approval carrying the given token and keep the blocking
/// request task alive until a decision arrives.
pub(super) fn spawn_approval_request(
    client: &reqwest::Client,
    base: &str,
    token: &str,
) -> tokio::task::JoinHandle<Value> {
    let client = client.clone();
    let url = format!("{base}/v1/approval");
    let token = token.to_string();
    tokio::spawn(async move {
        client
            .post(url)
            .header("x-jarvis-approval-token", token)
            .json(&pending_request(chrono::Utc::now().timestamp() + 60))
            .send()
            .await
            .expect("approval request runs")
            .json::<Value>()
            .await
            .expect("approval response is JSON")
    })
}

/// `/v1/approvals` is API-scoped, so the list poll must send the API token.
pub(super) async fn wait_for_pending_with_token(
    client: &reqwest::Client,
    base: &str,
    token: &str,
) -> String {
    for _ in 0..50 {
        let body: Value = client
            .get(format!("{base}/v1/approvals"))
            .header("x-jarvis-approval-token", token)
            .send()
            .await
            .expect("list request runs")
            .json()
            .await
            .expect("list response is JSON");
        if let Some(id) = body["pending"]
            .as_array()
            .and_then(|pending| pending.first())
            .and_then(|request| request["id"].as_str())
        {
            return id.to_string();
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("approval request never appeared");
}
