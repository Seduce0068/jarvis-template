use crate::PolicyEngine;
use axum::{Json, extract::State};
use jarvis_core::BareJson;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tracing::instrument;

#[derive(Deserialize, Debug)]
pub(super) struct CheckRequest {
    principal: String,
    action: String,
    resource: String,
    context: serde_json::Value,
}

/// Closed vocabulary for `/v1/check` and the gRPC `Check` RPC.
///
/// These literals are the only values ever returned as a decision reason. No
/// request-derived data (principal, context, kill-switch reason, policy path)
/// is included, so a caller cannot use this field to exfiltrate policy content.
pub(crate) mod check_reasons {
    pub const ALLOWED: &str = "allowed";
    pub const KILL_SWITCH: &str = "kill_switch";
    pub const RBAC_DENIED: &str = "rbac_denied";
    pub const CEDAR_DENIED: &str = "cedar_denied";
    pub const DENIED_BY_CEDAR_FORBID: &str = "cedar_forbid_denied";
    pub const EVALUATION_ERROR: &str = "evaluation_error";
}

/// Allow decision plus its fixed reason, shared by both check transports so
/// HTTP and gRPC always agree on the classification of the same request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CheckOutcome {
    pub(crate) allowed: bool,
    pub(crate) reason: &'static str,
}

#[derive(Serialize, Debug)]
pub(super) struct CheckResponse {
    allowed: bool,
    reason: &'static str,
}

/// Whether the configured Cedar source actually contains policy data.
///
/// This only labels a denial (RBAC-only vs. Cedar deep path); it never changes
/// the allow/deny decision. It mirrors the source selection in
/// `policy::CedarEngine::new` (`*.cedar` files in a directory, or a single
/// policy file), so the label matches what the engine loaded. Filesystem
/// errors are treated as "no Cedar source" and both outcomes remain deny.
pub(crate) fn cedar_policy_source_present(configured: &str) -> bool {
    let path = std::path::Path::new(configured);
    if path.is_dir() {
        std::fs::read_dir(path).ok().is_some_and(|entries| {
            entries.flatten().any(|entry| {
                let entry = entry.path();
                entry.is_file() && entry.extension().and_then(|ext| ext.to_str()) == Some("cedar")
            })
        })
    } else {
        path.is_file()
    }
}

/// Wire DTO for `POST /v1/approval`.

#[instrument(skip(engine, req))]
pub(super) async fn check(
    State(engine): State<Arc<PolicyEngine>>,
    req: BareJson<CheckRequest>,
) -> Json<CheckResponse> {
    // A type-mismatched body was already collapsed to a bare 400 by `BareJson`
    // before this line; only deserialized data reaches the handler.
    let BareJson(Json(req)) = req;
    // I14-B: same policy-side normalization as the gRPC handler. Cedar rejects
    // JSON `null`, so passing the wire context through verbatim made /v1/check
    // silently deny requests the gRPC client used to sanitize before sending.
    let context = crate::client::without_nulls(&req.context);
    let outcome = engine
        .check_with_reason(&req.principal, &req.action, &req.resource, &context)
        .await;
    Json(CheckResponse {
        allowed: outcome.allowed,
        reason: outcome.reason,
    })
}

impl PolicyEngine {
    /// Reason-aware view of [`PolicyEngine::decide`], shared by the HTTP and
    /// gRPC check handlers.
    ///
    /// INVARIANT: the allow/deny decision is the ladder's, never this
    /// function's; only an `Err` classification is added here. Evaluation
    /// failures stay fail-closed and are reported with a fixed reason instead
    /// of leaking an internal error string to the caller.
    pub(crate) async fn check_with_reason(
        &self,
        principal: &str,
        action: &str,
        resource: &str,
        context: &serde_json::Value,
    ) -> CheckOutcome {
        match self.decide(principal, action, resource, context).await {
            Ok(outcome) => outcome,
            Err(_) => CheckOutcome {
                allowed: false,
                reason: check_reasons::EVALUATION_ERROR,
            },
        }
    }
}
