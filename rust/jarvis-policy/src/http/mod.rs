//! HTTP/REST + Metrics endpoint for Policy Engine

mod approvals;
mod auth;
mod check;
mod health_metrics;
mod kill_switch;

#[cfg(test)]
mod tests;

#[allow(unused_imports)]
pub(crate) use approvals::approval_error_reasons;
pub(crate) use check::{CheckOutcome, cedar_policy_source_present, check_reasons};
pub use health_metrics::install_metrics;

use crate::PolicyEngine;
use approvals::{
    approval_status, approve_approval, deny_approval, list_approvals, request_approval,
};
use auth::{ApprovalScope, require_approval_token};
use axum::{
    Router,
    routing::{get, post},
};
use check::check;
use health_metrics::{health, metrics, track_metrics};
use kill_switch::{activate_kill_switch, deactivate_kill_switch, kill_switch_status};
use std::sync::Arc;

pub fn router(engine: Arc<PolicyEngine>) -> Router {
    // Approval routes are split by authority so health/metrics/check and the
    // kill-switch endpoints keep their existing authentication scope. The two
    // sub-routers are merged only after their layers are applied, otherwise
    // the second layer would also wrap the first group's routes.
    let api_approvals = Router::new()
        .route("/", post(request_approval))
        .route("/list", get(list_approvals))
        .layer(axum::middleware::from_fn_with_state(
            (engine.clone(), ApprovalScope::Api),
            require_approval_token,
        ));
    let admin_approvals = Router::new()
        .route("/:id/approve", post(approve_approval))
        .route("/:id/deny", post(deny_approval))
        .layer(axum::middleware::from_fn_with_state(
            (engine.clone(), ApprovalScope::Admin),
            require_approval_token,
        ));
    // Status is split into its own sub-router so it can carry a different
    // layer without re-wrapping the API or admin routes (I52-A (b)).
    let status_approvals = Router::new().route("/:id", get(approval_status)).layer(
        axum::middleware::from_fn_with_state(
            (engine.clone(), ApprovalScope::ApiOrAdmin),
            require_approval_token,
        ),
    );
    let approvals = api_approvals.merge(admin_approvals).merge(status_approvals);

    Router::new()
        .route("/health", get(health))
        .route("/metrics", get(metrics))
        .route("/v1/check", post(check))
        .nest("/v1/approval", approvals)
        .route(
            "/v1/approvals",
            get(list_approvals).layer(axum::middleware::from_fn_with_state(
                (engine.clone(), ApprovalScope::Api),
                require_approval_token,
            )),
        )
        // Read-only status is admin-gated inside the handler: unlike /health
        // it exposes kill-switch metadata, so it must not be a public probe.
        .route("/v1/kill-switch", get(kill_switch_status))
        .route("/v1/kill-switch/activate", post(activate_kill_switch))
        .route("/v1/kill-switch/deactivate", post(deactivate_kill_switch))
        .with_state(engine)
        .layer(axum::middleware::from_fn(track_metrics))
}

pub async fn serve(engine: Arc<PolicyEngine>, addr: std::net::SocketAddr) -> anyhow::Result<()> {
    if engine.approval_admin_token().is_none() {
        tracing::warn!(
            "JARVIS_POLICY_APPROVAL_ADMIN_TOKEN is not set: approve/deny fall back to \
             JARVIS_POLICY_APPROVAL_API_TOKEN, so a caller holding that token can \
             approve its own request. Set a distinct admin token to enforce \
             separation of duties."
        );
    }
    let app = router(engine);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
