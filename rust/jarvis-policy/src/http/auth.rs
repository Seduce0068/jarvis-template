use crate::PolicyEngine;
use crate::kill_switch::constant_time_eq;
use axum::extract::State;
use std::sync::Arc;

// SECURITY NOTE: the approval endpoints are unauthenticated by default for
// backward compatibility with the loopback-only deployment. Set
// `JARVIS_POLICY_APPROVAL_API_TOKEN` to require the X-Jarvis-Approval-Token header
// before exposing the listener beyond loopback. The MCP gateway and UI read
// the same value from their own configuration and send it on every call.
// P0-1 staged rollout: set `JARVIS_POLICY_REQUIRE_APPROVAL_API_TOKEN` to fail
// closed (503) when no token is configured, instead of silently staying open.
// I7-A: when `JARVIS_POLICY_APPROVAL_ADMIN_TOKEN` is set, approve/deny require
// that separate admin token. A caller holding only the API token can then no
// longer submit a request and approve it themselves. Unset keeps the legacy
// single-token contract.

/// Which token guards a given approval route.
#[derive(Clone, Copy)]
pub(super) enum ApprovalScope {
    /// request/list: gateway-facing `approval_api_token`.
    Api,
    /// approve/deny: `approval_admin_token` when configured, otherwise the
    /// legacy `approval_api_token` fallback.
    Admin,
    /// Read-only status (I52-A): either token unlocks it. A 409 winner readback
    /// follows an admin decision, and an admin-only deployment has no API token
    /// for the UI to present. Widening only this route keeps request/list on
    /// their original scope; both candidate values are already-held secrets
    /// and the header name is unchanged.
    ApiOrAdmin,
}

/// Scope-aware token gate for approval endpoints.
///
/// `Api` routes use `approval_api_token`; `Admin` routes use the separate
/// `approval_admin_token` when configured and fall back to `approval_api_token`
/// when it is not (legacy compatibility). `ApiOrAdmin` (status only) accepts
/// either configured token. When no token for the route is configured the
/// endpoint keeps its historical loopback-only behavior, unless the opt-in
/// `require_approval_api_token` guard is enabled: then it fails closed with
/// 503. A configured token must be sent in the `X-Jarvis-Approval-Token`
/// header. Health/metrics/check are not covered by this middleware.
pub(super) async fn require_approval_token(
    State((engine, scope)): State<(Arc<PolicyEngine>, ApprovalScope)>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Result<axum::response::Response, axum::http::StatusCode> {
    let api = engine.approval_api_token();
    let admin = engine.approval_admin_token();
    // A pair keeps the old one-token semantics for Api/Admin and lets the
    // status route hold both candidates without allocating per request.
    let accepted: [Option<&str>; 2] = match scope {
        ApprovalScope::Api => [api, None],
        ApprovalScope::Admin => [admin.or(api), None],
        ApprovalScope::ApiOrAdmin => [api, admin],
    };
    if accepted.iter().all(|candidate| candidate.is_none()) {
        if engine.require_approval_api_token() {
            tracing::warn!(
                "Approval endpoints are disabled: approval token is required but not configured"
            );
            return Err(axum::http::StatusCode::SERVICE_UNAVAILABLE);
        }
        return Ok(next.run(request).await);
    }
    let provided = request
        .headers()
        .get("x-jarvis-approval-token")
        .and_then(|v| v.to_str().ok());
    // A missing, non-UTF-8, or blank (empty/whitespace-only) header is never a
    // valid token. In particular an empty presented value must not match a
    // configured empty value through `constant_time_eq`: that would let any
    // caller decide approvals when `JARVIS_POLICY_APPROVAL_*_TOKEN=""`. The
    // config startup guard rejects that setting; this is the request-time
    // backstop for engines built programmatically without it. `|=` (rather
    // than `||`) checks every candidate so which token matched is not revealed
    // by short-circuit timing.
    if !provided.is_some_and(|provided| {
        if provided.trim().is_empty() {
            return false;
        }
        let mut matched = false;
        for expected in accepted.into_iter().flatten() {
            matched |= constant_time_eq(provided, expected);
        }
        matched
    }) {
        return Err(axum::http::StatusCode::UNAUTHORIZED);
    }
    Ok(next.run(request).await)
}

impl PolicyEngine {
    /// helpers so the rest of the engine is untouched.
    pub(super) fn approval_admin_token(&self) -> Option<&str> {
        self.config.approval_admin_token.as_deref()
    }
}
