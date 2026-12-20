use crate::PolicyEngine;
use crate::policy::{ApprovalDecision, ApprovalRequest};
use axum::{
    Json,
    extract::{Path, State},
};
use jarvis_core::BareJson;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tracing::instrument;

///
/// `id` and `requested_at` are kept as optional legacy fields so existing
/// clients (e.g. the MCP gateway) keep working, but the server never trusts
/// them: fresh values are generated and echoed in the response. A present but
/// malformed value is rejected with 400 instead of being silently swapped for
/// a new UUID or epoch 0. `expires_at` is only a hint, clamped to the
/// configured approval timeout so no caller can extend the decision window.
#[derive(Deserialize, Debug)]
pub(super) struct ApprovalRequestHttp {
    id: Option<String>,
    principal: String,
    action: String,
    resource: String,
    context: serde_json::Value,
    requested_at: Option<i64>,
    expires_at: Option<i64>,
}

/// Server-authoritative request metadata echoed on every response so a client
/// can track a request whose id/timestamps it no longer supplies.
#[derive(Serialize, Debug)]
struct ApprovalRequestMeta {
    id: uuid::Uuid,
    requested_at: chrono::DateTime<chrono::Utc>,
    expires_at: chrono::DateTime<chrono::Utc>,
}

/// Merge the generated metadata into the decision object at the top level.
///
/// Existing consumers read `decision["decision"]` / `approved_by` / `reason`,
/// so the tagged-enum shape is preserved and only new keys are added.
fn approval_response(decision: ApprovalDecision, meta: &ApprovalRequestMeta) -> serde_json::Value {
    let mut response = serde_json::to_value(decision).unwrap_or_default();
    if let Some(object) = response.as_object_mut() {
        object.insert("id".into(), serde_json::json!(meta.id));
        object.insert("requested_at".into(), serde_json::json!(meta.requested_at));
        object.insert("expires_at".into(), serde_json::json!(meta.expires_at));
    }
    response
}

#[derive(Deserialize, Debug)]
pub(super) struct ApproveRequestHttp {
    #[serde(default = "default_approver")]
    approved_by: String,
}

fn default_approver() -> String {
    "jarvis_user".to_string()
}

#[derive(Deserialize, Debug)]
pub(super) struct DenyRequestHttp {
    #[serde(default = "default_deny_reason")]
    reason: String,
}

fn default_deny_reason() -> String {
    "denied by user".to_string()
}

/// HTTP 専用の承認受付。
///
/// `PolicyEngine::request_approval` と同じ kill-switch 判定を行った上で、
/// キュー枯渇を `ApprovalError::QueueFull` として返す。通常のポリシー拒否は
/// 従来どおり `ApprovalDecision::Denied` なので 200 の decision のままになる。
/// 公開シグネチャを変えずに区別を追加するため、このヘルパーは HTTP モジュール内
/// に置き、`request_approval` 自体は gRPC/既存クライアント互換のまま維持する。
impl PolicyEngine {
    pub(super) async fn request_approval_http(
        &self,
        request: ApprovalRequest,
    ) -> Result<ApprovalDecision, crate::approval::ApprovalError> {
        // PolicyEngine::request_approval の kill-switch ガードと同じ判定。
        if self.kill_switch.is_activated() {
            return Ok(ApprovalDecision::Denied {
                reason: "Kill switch activated".into(),
            });
        }
        self.approvals.try_request(request).await
    }
}

/// Accept an approval request without trusting client-supplied identity or
/// timestamps (I9-A).
///
/// Invalid values are rejected with 400; valid legacy values are ignored in
/// favour of server-generated ones, which are returned in the response so the
/// caller can track the request. `expires_at` is clamped to the store's
/// configured timeout, the same cap `ApprovalStore::try_request` enforces.
#[instrument(skip(engine, req))]
pub(super) async fn request_approval(
    State(engine): State<Arc<PolicyEngine>>,
    req: BareJson<ApprovalRequestHttp>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, &'static str)> {
    let BareJson(Json(req)) = req;
    if let Some(id) = req.id.as_deref() {
        uuid::Uuid::parse_str(id).map_err(|_| bad_request_response())?;
    }
    let now = chrono::Utc::now();
    if let Some(requested_at) = req.requested_at {
        chrono::DateTime::from_timestamp(requested_at, 0).ok_or_else(bad_request_response)?;
    }
    let mut expires_at = engine.approvals.max_deadline(now);
    if let Some(hint) = req.expires_at {
        let hint = chrono::DateTime::from_timestamp(hint, 0).ok_or_else(bad_request_response)?;
        if hint <= now {
            return Err(bad_request_response());
        }
        expires_at = std::cmp::min(hint, expires_at);
    }

    let meta = ApprovalRequestMeta {
        id: uuid::Uuid::new_v4(),
        requested_at: now,
        expires_at,
    };
    let approval_req = ApprovalRequest {
        id: meta.id,
        principal: req.principal,
        action: req.action,
        resource: req.resource,
        context: req.context,
        requested_at: meta.requested_at,
        expires_at: meta.expires_at,
    };
    let decision = engine
        .request_approval_http(approval_req)
        .await
        .map_err(approval_error_response)?;
    Ok(Json(approval_response(decision, &meta)))
}

#[instrument(skip(engine, req))]
pub(super) async fn approve_approval(
    State(engine): State<Arc<PolicyEngine>>,
    Path(id): Path<String>,
    req: BareJson<ApproveRequestHttp>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, &'static str)> {
    let BareJson(Json(req)) = req;
    if req.approved_by.trim().is_empty() {
        return Err(bad_request_response());
    }
    let id = uuid::Uuid::parse_str(&id).map_err(|_| bad_request_response())?;
    let decision = engine
        .approve(id, &req.approved_by)
        .await
        .map_err(approval_error_response)?;
    Ok(Json(serde_json::to_value(decision).unwrap_or_default()))
}

#[instrument(skip(engine, req))]
pub(super) async fn deny_approval(
    State(engine): State<Arc<PolicyEngine>>,
    Path(id): Path<String>,
    req: BareJson<DenyRequestHttp>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, &'static str)> {
    let BareJson(Json(req)) = req;
    if req.reason.trim().is_empty() {
        return Err(bad_request_response());
    }
    let id = uuid::Uuid::parse_str(&id).map_err(|_| bad_request_response())?;
    let decision = engine
        .deny(id, &req.reason)
        .await
        .map_err(approval_error_response)?;
    Ok(Json(serde_json::to_value(decision).unwrap_or_default()))
}

#[instrument(skip(engine))]
pub(super) async fn approval_status(
    State(engine): State<Arc<PolicyEngine>>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, (axum::http::StatusCode, &'static str)> {
    let id = uuid::Uuid::parse_str(&id).map_err(|_| bad_request_response())?;
    let decision = engine
        .approval_status(id)
        .await
        .map_err(approval_error_response)?;
    Ok(Json(serde_json::to_value(decision).unwrap_or_default()))
}

#[instrument(skip(engine))]
pub(super) async fn list_approvals(
    State(engine): State<Arc<PolicyEngine>>,
) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "pending": engine.pending_approvals().await }))
}

/// Closed vocabulary for approval error response bodies (I32-D).
///
/// These literals are the only strings ever written to an approval error body.
/// None is derived from the error's payload: no database URL, filesystem path,
/// SQL text or upstream error string can reach the caller. `QueueFull` and
/// `Persistence` share HTTP 503 but carry different fixed messages, so a
/// retrying client can tell queue exhaustion from a persistence outage.
///
/// All three fixed bodies below (the two 409 literals and the 410 literal) are
/// sourced from `jarvis-core` (I54-C, I58-B, I62-B): this module owns none of
/// them, so the approval UI can classify the exact same wire body without
/// keeping a local copy that could silently drift. Only the already-decided
/// body may resolve to a winner; every other 409 must pin the halt in the UI,
/// and an unverified 410 must fail closed instead of claiming expiry.
///
/// I60-B / I62-B: expiry is a separate 410 Gone response with its own fixed
/// body. It deliberately does not reuse either shared 409 literal: there is no
/// winner to read back, so an expired approve/deny must never take the UI's
/// already-decided path. Since I62-B this body is shared from `jarvis-core` too,
/// so the UI can confirm the exact wire body before surfacing the terminal
/// `Expired` decision.
pub(crate) mod approval_error_reasons {
    pub const BAD_REQUEST: &str = "invalid approval request";
    pub const NOT_FOUND: &str = "approval request not found";
    pub const ALREADY_DECIDED: &str = jarvis_core::ALREADY_DECIDED_409_BODY;
    pub const KILL_SWITCH: &str = jarvis_core::KILL_SWITCH_409_BODY;
    /// I60-B / I62-B: fixed 410 body for a request whose decision window
    /// elapsed. Sourced from `jarvis-core` so the UI verifies the same literal
    /// before surfacing the terminal `Expired` decision.
    pub const EXPIRED: &str = jarvis_core::APPROVAL_EXPIRED_BODY;
    pub const QUEUE_FULL: &str = "approval queue is full; retry later";
    pub const PERSISTENCE: &str = "approval persistence is unavailable; retry later";
}

/// Fixed body for an approval error. Kept exhaustive so a future variant must
/// be classified explicitly instead of silently inheriting a generic message.
fn approval_error_message(error: &crate::approval::ApprovalError) -> &'static str {
    use crate::approval::ApprovalError;
    match error {
        ApprovalError::NotFound(_) => approval_error_reasons::NOT_FOUND,
        ApprovalError::AlreadyDecided(_) => approval_error_reasons::ALREADY_DECIDED,
        ApprovalError::Expired(_) => approval_error_reasons::EXPIRED,
        ApprovalError::KillSwitchActivated => approval_error_reasons::KILL_SWITCH,
        ApprovalError::QueueFull => approval_error_reasons::QUEUE_FULL,
        ApprovalError::Persistence => approval_error_reasons::PERSISTENCE,
    }
}

/// Fixed 400 response for malformed approval fields. Uses the same wire shape
/// as `approval_error_response` so every approval error has a fixed body.
fn bad_request_response() -> (axum::http::StatusCode, &'static str) {
    (
        axum::http::StatusCode::BAD_REQUEST,
        approval_error_reasons::BAD_REQUEST,
    )
}

/// Wire response for an approval error: a fixed status plus a fixed,
/// non-sensitive body. Both mappings are applied through the same function so
/// no handler can accidentally echo an internal error string.
pub(super) fn approval_error_response(
    error: crate::approval::ApprovalError,
) -> (axum::http::StatusCode, &'static str) {
    let message = approval_error_message(&error);
    (approval_error_status(error), message)
}

fn approval_error_status(error: crate::approval::ApprovalError) -> axum::http::StatusCode {
    match error {
        crate::approval::ApprovalError::NotFound(_) => axum::http::StatusCode::NOT_FOUND,
        crate::approval::ApprovalError::AlreadyDecided(_) => axum::http::StatusCode::CONFLICT,
        // I60-B: expiry has no winner, so it is not a 409. The dedicated 410 and
        // fixed body keep it out of the UI's already-decided winner branch while
        // the two shared 409 constants stay byte-for-byte unchanged.
        crate::approval::ApprovalError::Expired(_) => axum::http::StatusCode::GONE,
        // I52-A: the emergency stop deliberately keeps HTTP 409 so the status
        // contract with existing clients is unchanged (moving it to 423 would
        // break callers that key on 409). The two cases are distinguished by
        // the fixed bodies above: `approval_error_reasons::KILL_SWITCH` vs
        // `ALREADY_DECIDED`. A 409 is only a durable "winner" when the body is
        // the already-decided literal; the UI pins its halt display otherwise.
        crate::approval::ApprovalError::KillSwitchActivated => axum::http::StatusCode::CONFLICT,
        // キュー枯渇は一時的な基盤エラー。通常の deny (200 の decision) と
        // 区別し、呼び出し側が後でリトライできるよう 503 を返す。
        crate::approval::ApprovalError::QueueFull => axum::http::StatusCode::SERVICE_UNAVAILABLE,
        // 永続化障害もリトライ可の 503 だが、キュー枯渇とは固定本文で区別する。
        // 内部の DB 詳細（URL/パス/原文）は本文にもステータスにも載せない。
        crate::approval::ApprovalError::Persistence => axum::http::StatusCode::SERVICE_UNAVAILABLE,
    }
}
