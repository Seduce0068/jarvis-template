use crate::PolicyEngine;
use crate::kill_switch::KILL_SWITCH_TOKEN_HEADER;
use axum::{Json, extract::State};
use jarvis_core::BareJson;
use serde::Deserialize;
use std::sync::Arc;

/// Read-only kill-switch status, gated by the dedicated admin token.
///
/// The token is supplied in `x-jarvis-kill-switch-token` (the same metadata key
/// the gRPC surface uses), never in the URL so it is not copied into access
/// logs. A missing/wrong token is a plain 401; there is no internal error path
/// here, while activate/deactivate keep their 401 vs 5xx distinction below.
/// Even an authenticated caller receives only the fixed status vocabulary.
pub(super) async fn kill_switch_status(
    State(engine): State<Arc<PolicyEngine>>,
    headers: axum::http::HeaderMap,
) -> Result<Json<crate::kill_switch::KillSwitchStatus>, axum::http::StatusCode> {
    let provided = headers
        .get(KILL_SWITCH_TOKEN_HEADER)
        .and_then(|value| value.to_str().ok());
    if !provided.is_some_and(|token| engine.verify_kill_switch_admin_token(token)) {
        return Err(axum::http::StatusCode::UNAUTHORIZED);
    }
    Ok(Json(engine.kill_switch_status().redacted()))
}

#[derive(Deserialize, Debug)]
pub(super) struct ActivateKillSwitchRequest {
    reason: String,
    admin_token: String,
}

pub(super) async fn activate_kill_switch(
    State(engine): State<Arc<PolicyEngine>>,
    req: BareJson<ActivateKillSwitchRequest>,
) -> Result<&'static str, axum::http::StatusCode> {
    let BareJson(Json(req)) = req;
    engine
        .activate_kill_switch(req.reason, &req.admin_token)
        .map(|_| "activated")
        .map_err(|e| {
            use crate::kill_switch::KillSwitchError;
            match e.downcast_ref::<KillSwitchError>() {
                Some(KillSwitchError::InvalidAdminToken) => axum::http::StatusCode::UNAUTHORIZED,
                // Persistence failures are internal errors, not auth failures.
                _ => axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            }
        })
}

#[derive(Deserialize, Debug)]
pub(super) struct DeactivateKillSwitchRequest {
    admin_token: String,
}

pub(super) async fn deactivate_kill_switch(
    State(engine): State<Arc<PolicyEngine>>,
    req: BareJson<DeactivateKillSwitchRequest>,
) -> Result<&'static str, axum::http::StatusCode> {
    let BareJson(Json(req)) = req;
    engine
        .deactivate_kill_switch(&req.admin_token)
        .map(|_| "deactivated")
        .map_err(|e| {
            use crate::kill_switch::KillSwitchError;
            match e.downcast_ref::<KillSwitchError>() {
                Some(KillSwitchError::InvalidAdminToken) => axum::http::StatusCode::UNAUTHORIZED,
                // Persistence failures are internal errors, not auth failures.
                _ => axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            }
        })
}
