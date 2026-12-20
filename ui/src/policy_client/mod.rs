//! Loopback HTTP client for the `jarvis-policy` approval API.
//!
//! Endpoints (see `rust/jarvis-policy/src/http/`):
//! - `GET  /v1/approvals`             -> `{ "pending": [ApprovalRequest, ..] }`
//! - `POST /v1/approval/{id}/approve` -> `{ "decision": "Approved", .. }`
//! - `POST /v1/approval/{id}/deny`    -> `{ "decision": "Denied", .. }`
//!
//! The POST endpoints return a canonical tagged decision JSON. That body is
//! parsed through the core boundary on the real RUN path (never only in tests)
//! before it reaches the UI; see [`decision_from_json`] and [`PolicyClient::decide`].
//!
//! This client is intentionally **blocking**: GPUI drives its own executor,
//! so a Tokio-based client such as reqwest has no reactor here. Callers must
//! run these methods on GPUI's background executor (see `approvals.rs`).
//! The console only ever talks to the configured loopback base URL.

mod client;
mod tokens;
mod wire;

#[cfg(test)]
mod tests;

#[allow(unused_imports)]
pub use client::PolicyClient;
#[allow(unused_imports)]
pub use tokens::{
    DEFAULT_POLICY_HTTP_URL, ENV_APPROVAL_ADMIN_TOKEN, ENV_APPROVAL_API_TOKEN,
    ENV_LEGACY_APPROVAL_TOKEN, ENV_POLICY_HTTP_URL, PolicyTokens, tokens_from_env,
};
#[allow(unused_imports)]
pub use wire::{ApprovalRequest, DecisionOutcome, decision_from_json, request_to_core};
