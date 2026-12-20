use super::tokens::{PolicyTokens, RedactedToken};
use super::wire::{
    ApprovalRequest, ApproveBody, DecisionOutcome, DenyBody, HEALTH_KILL_SWITCH_BODY,
    HEALTH_NO_POLICY_BODY, HEALTH_OK_BODY, PendingResponse, decision_from_json,
    expired_body_confirms, kill_switch_body_blocks,
};
use anyhow::{Context as _, Result, bail};
use jarvis_core::approval::ApprovalDecision as Decision;
use serde::Serialize;
use std::fmt;
use std::time::Duration;

/// Overall deadline for a single policy HTTP exchange.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Connect deadline (loopback connects are immediate).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Blocking client for the policy approval endpoints.
#[derive(Clone)]
pub struct PolicyClient {
    pub(super) base_url: String,
    /// Guards the API scope (`GET /v1/approvals`).
    api_token: Option<RedactedToken>,
    /// Guards the admin scope (POST approve/deny); API token is the fallback.
    admin_token: Option<RedactedToken>,
    agent: ureq::Agent,
    /// Decision POSTs use this agent so a 409 arrives as a response whose fixed
    /// body can be classified (kill switch vs already decided, I52-A). The main
    /// agent keeps status-as-error for the list/status GETs. Same deadlines and
    /// no redirects, because this agent carries the admin token.
    decide_agent: ureq::Agent,
    /// Display-only health probe agent. Shares the main agent's deadlines
    /// (`timeout_global` / `timeout_connect`, I50-C (c)) so an unresponsive
    /// policy service cannot hang the poller, disables status-as-error so the
    /// fixed `503` degraded body stays readable (I48-D), and disables redirects
    /// so a proxied `302 -> 200` cannot be mistaken for a healthy answer
    /// (I60-A). No token is ever attached to this agent.
    probe_agent: ureq::Agent,
}

impl fmt::Debug for PolicyClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicyClient")
            .field("base_url", &self.base_url)
            .field("api_token", &self.api_token)
            .field("admin_token", &self.admin_token)
            .finish_non_exhaustive()
    }
}

impl PolicyClient {
    /// Convenience constructor (used by tests and embedders).
    #[allow(dead_code)]
    pub fn new(base_url: impl Into<String>) -> Self {
        Self::new_with_token(base_url, None)
    }

    /// Single-token constructor kept for compatibility. `token` may be a full
    /// [`PolicyTokens::encode`] bundle or a plain legacy token.
    pub fn new_with_token(base_url: impl Into<String>, token: Option<String>) -> Self {
        Self::with_tokens(
            base_url,
            PolicyTokens::decode_or_legacy(token),
            REQUEST_TIMEOUT,
            CONNECT_TIMEOUT,
        )
    }

    /// Explicit two-token constructor (API scope vs admin scope).
    /// Used by the env-name -> header contract tests and by embedders.
    #[allow(dead_code)]
    pub fn new_with_tokens(
        base_url: impl Into<String>,
        api_token: Option<String>,
        admin_token: Option<String>,
    ) -> Self {
        Self::with_tokens(
            base_url,
            PolicyTokens::new(api_token, admin_token),
            REQUEST_TIMEOUT,
            CONNECT_TIMEOUT,
        )
    }

    /// Constructor with explicit deadlines (used by timeout tests).
    #[allow(dead_code)]
    pub(super) fn with_timeouts(
        base_url: impl Into<String>,
        token: Option<String>,
        request_timeout: Duration,
        connect_timeout: Duration,
    ) -> Self {
        Self::with_tokens(
            base_url,
            PolicyTokens::decode_or_legacy(token),
            request_timeout,
            connect_timeout,
        )
    }

    fn with_tokens(
        base_url: impl Into<String>,
        tokens: PolicyTokens,
        request_timeout: Duration,
        connect_timeout: Duration,
    ) -> Self {
        // Both polling and decision posts are short; a hung policy service
        // must not occupy a GPUI background thread indefinitely.
        // REQUEST_TIMEOUT / CONNECT_TIMEOUT (via the constructor arguments) are
        // applied to *all three* agents below so neither the decision POST nor
        // the health probe can silently fall back to ureq's unbounded defaults
        // (I50-C (c)).
        let config = ureq::config::Config::builder()
            .timeout_global(Some(request_timeout))
            .timeout_connect(Some(connect_timeout))
            // Never follow redirects: ureq strips only Authorization/Cookie
            // headers on redirect, so X-Jarvis-Approval-Token would be replayed
            // to the redirect target (possibly a different host). With 0 the
            // 3xx response is returned as-is and the token stays on loopback.
            .max_redirects(0)
            .build();
        let decide_config = ureq::config::Config::builder()
            .timeout_global(Some(request_timeout))
            .timeout_connect(Some(connect_timeout))
            // A 409 is a response, not an error: the kill-switch / already-
            // decided split lives in its fixed body (I52-A).
            .http_status_as_error(false)
            // Same token-replay guard as the main agent: never follow a 3xx.
            .max_redirects(0)
            .build();
        let probe_config = ureq::config::Config::builder()
            .timeout_global(Some(request_timeout))
            .timeout_connect(Some(connect_timeout))
            // The probe reads the fixed 503 body, which the main agent's
            // status-as-error default would otherwise discard.
            .http_status_as_error(false)
            // Never follow a redirect: a reverse proxy answering 302 -> 200
            // must not be read as an explicit "switch lifted" answer. With 0
            // the 3xx arrives as-is and `kill_switch_probe` fails closed
            // (I60-A), matching the main and decide agents' guard.
            .max_redirects(0)
            .build();
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            api_token: tokens.api_token.map(RedactedToken::new),
            admin_token: tokens.admin_token.map(RedactedToken::new),
            agent: ureq::Agent::new_with_config(config),
            decide_agent: ureq::Agent::new_with_config(decide_config),
            probe_agent: ureq::Agent::new_with_config(probe_config),
        }
    }

    /// Effective token for approve/deny: admin token, else API token fallback.
    fn effective_admin_token(&self) -> Option<&RedactedToken> {
        self.admin_token.as_ref().or(self.api_token.as_ref())
    }

    /// Requests currently awaiting an operator decision.
    ///
    /// This endpoint returns only request DTOs — no decision field — so the
    /// decision JSON boundary lives on the POST approve/deny path instead;
    /// see [`PolicyClient::decide`].
    pub fn pending(&self) -> Result<Vec<ApprovalRequest>> {
        let url = format!("{}/v1/approvals", self.base_url);
        let mut request = self.agent.get(&url);
        // API scope: the list endpoint is guarded by the API token, never by
        // the admin token (jarvis-policy ApprovalScope::Api).
        if let Some(token) = &self.api_token {
            request = request.header("X-Jarvis-Approval-Token", token.expose());
        }
        let mut response = request
            .call()
            .with_context(|| format!("GET {url} failed"))?;
        // A 3xx is returned as-is because redirects are disabled; without this
        // check its (possibly empty) body could be mistaken for an empty queue.
        let status = response.status();
        if !status.is_success() {
            bail!("GET {url} returned HTTP {}", status.as_u16());
        }
        let body: PendingResponse = response
            .body_mut()
            .read_json()
            .context("invalid JSON from /v1/approvals")?;
        Ok(body.pending)
    }

    /// Read-only, unauthenticated probe of the policy service's emergency-stop
    /// state (I48-D, I60-A, I62-C, I64-B). `GET /health` answers `503` with the
    /// fixed body `{"status":"degraded","reason":"kill_switch"}` while the kill
    /// switch is active, `503` with `{"status":"degraded","reason":"no_policy"}`
    /// when a policy source is missing, and `200 {"status":"ok"}` otherwise.
    /// This is a *display* signal only: the decision POST still returns
    /// `200 Approved` when a stop lands mid-commit, while `jarvis-mcp-gw`
    /// re-checks the kill switch before the tool runs.
    ///
    /// Only three definitive answers exist, each requiring an **exact byte
    /// match of the entire body, without trimming**, against the fixed literals
    /// aliased from `jarvis-core`: the kill-switch body on `503` reports `true`;
    /// the no-policy body on `503` and the ok body on `200` report `false`.
    /// There is no partial field interpretation: an extra key, a duplicate key
    /// (serde_json keeps the last value, so a relay could rewrite
    /// `reason=no_policy` into a false release), leading/trailing whitespace,
    /// an inner-whitespace variant, an unknown shape, a read failure, a timeout,
    /// a redirect, or any status other than `200`/`503` (including a proxy
    /// `500`/`502`/`504`) is an *incomplete* probe and returns `Err`, which this
    /// method projects to `true` through `unwrap_or(true)` (I54-A, I60-A,
    /// I62-C, I64-B, I66-C). No reason text, token, or request data is
    /// surfaced.
    pub fn kill_switch_active(&self) -> bool {
        self.kill_switch_probe().unwrap_or(true)
    }

    /// Raw probe result. Kept separate from [`Self::kill_switch_active`] so a
    /// timeout regression can observe the deadline error directly instead of
    /// only seeing the `bool` projection (I52-A (c)). Errors never carry a
    /// reason body, token or request data.
    pub(super) fn kill_switch_probe(&self) -> Result<bool> {
        let url = format!("{}/health", self.base_url);
        // The probe-only agent was built in `with_tokens` with the same
        // `timeout_global` / `timeout_connect` as the main agent (I50-C (c)),
        // with status-as-error disabled so the fixed degraded body can be read,
        // and with redirects disabled so a 3xx is never followed (I60-A).
        // It carries no token and never touches the main approval agent.
        let mut response = self
            .probe_agent
            .get(&url)
            .call()
            .with_context(|| format!("GET {url} failed"))?;
        let status = response.status().as_u16();
        // Only the two documented /health states are definitive. A 3xx cannot
        // reach here as a followed 200 because the probe agent has
        // `max_redirects(0)`. A 4xx/5xx from a reverse proxy is an incomplete
        // probe, not a "switch lifted" answer (I60-A).
        if status != 200 && status != 503 {
            bail!("GET {url} returned unexpected HTTP {status}");
        }
        // I64-B / I66-C: classify the whole body, not individual JSON fields.
        // The old `read_json::<Value>()` + `get("reason")` path let a relay append
        // a second `reason` key: serde_json keeps the last value, so a rewritten
        // kill-switch body reported `no_policy` and lifted the halt pin. The old
        // `.trim()` also accepted a padded healthy body as a release. A bounded
        // exact byte match against the fixed literals has neither ambiguity.
        let body = response
            .body_mut()
            .with_config()
            .limit(256)
            .read_to_string()
            .with_context(|| format!("unreadable health body from GET {url}"))?;
        match status {
            200 if body == HEALTH_OK_BODY => Ok(false),
            503 if body == HEALTH_KILL_SWITCH_BODY => Ok(true),
            503 if body == HEALTH_NO_POLICY_BODY => Ok(false),
            // Extra keys, duplicate keys, leading/trailing whitespace, unknown
            // shapes, unknown reasons and a known body under the wrong status
            // are all incomplete probes.
            _ => bail!("unexpected health body from GET {url}"),
        }
    }

    /// Approve the request `id` as `approved_by`.
    ///
    /// Returns the canonical decision parsed from the response body. An
    /// already-decided 409 is resolved to the authoritative winner via
    /// [`Self::winner_decision`], so the legacy `Result<Decision>` signature
    /// keeps its meaning. Test-only: production call sites use
    /// `approve_outcome`, which also distinguishes a kill-switch rejection (a
    /// 409 with no decision to project).
    #[cfg(test)]
    pub fn approve(&self, id: &str, approved_by: &str) -> Result<Decision> {
        Ok(self.approve_outcome(id, approved_by)?.into_decision())
    }

    /// Deny the request `id` with `reason`.
    ///
    /// Mirrors [`Self::approve`] for the deny endpoint. Test-only.
    #[cfg(test)]
    pub fn deny(&self, id: &str, reason: &str) -> Result<Decision> {
        Ok(self.deny_outcome(id, reason)?.into_decision())
    }

    /// Approve with the full outcome, distinguishing a fresh 2xx commit from a
    /// winner-preservation 409 (I50-C (b)). Used by the approval console.
    pub fn approve_outcome(&self, id: &str, approved_by: &str) -> Result<DecisionOutcome> {
        self.decide_outcome(id, "approve", &ApproveBody { approved_by })
    }

    /// Deny with the full outcome, mirroring [`Self::approve_outcome`].
    pub fn deny_outcome(&self, id: &str, reason: &str) -> Result<DecisionOutcome> {
        self.decide_outcome(id, "deny", &DenyBody { reason })
    }

    fn decide_outcome<B: Serialize + ?Sized>(
        &self,
        id: &str,
        verb: &str,
        body: &B,
    ) -> Result<DecisionOutcome> {
        let url = format!("{}/v1/approval/{id}/{verb}", self.base_url);
        // `decide_agent` has status-as-error disabled: a 409 arrives as a
        // response whose fixed body can be classified (I52-A (a)). It keeps the
        // same deadlines and redirect guard as the main agent.
        let mut request = self.decide_agent.post(&url);
        // Admin scope: approve/deny require the separate admin token when it
        // is configured, otherwise the API token (same fallback as policy).
        // The header name is unchanged; only the value is scope-specific.
        if let Some(token) = self.effective_admin_token() {
            request = request.header("X-Jarvis-Approval-Token", token.expose());
        }
        let mut response = request
            .send_json(body)
            .with_context(|| format!("POST {url} failed"))?;
        let status = response.status();
        if status.as_u16() == 409 {
            // Bounded read: only the fixed vocabulary matters. The body is
            // never returned, displayed or logged. Keep the read as a Result:
            // `.unwrap_or_default()` turned a read error into "" and let an
            // unclassifiable kill-switch 409 fall through to the winner
            // readback — fail-open on the exact path that must fail closed
            // (I56-B).
            let error_body = response
                .body_mut()
                .with_config()
                .limit(256)
                .read_to_string();
            // I58-B: only the exact already-decided body from `jarvis-core`
            // (which `jarvis-policy` also emits) may reach `winner_decision`.
            // The kill-switch body, an empty body, a read error, and any body
            // rewritten by an older peer or a relay all pin the halt. Keeping
            // the winner path narrow prevents a genuine stop from being shown
            // as "already decided".
            if kill_switch_body_blocks(&error_body) {
                return Ok(DecisionOutcome::KillSwitchBlocked);
            }
            return Ok(DecisionOutcome::AlreadyDecided(self.winner_decision(id)?));
        }
        // I60-B / I62-B: the policy service maps a post-deadline approve/deny to
        // 410 Gone with its shared fixed body. No decision was committed and no
        // winner exists, so a *verified* 410 surfaces the canonical `Expired`
        // decision directly. Confirming the body with a trimmed exact match keeps
        // a rewritten response or a one-sided policy wording change from being
        // reported as a terminal "期限切れ" outcome, and keeps expiry out of the
        // 409 winner readback. The body itself is never surfaced or logged.
        if status.as_u16() == 410 {
            let expired_body = response
                .body_mut()
                .with_config()
                .limit(256)
                .read_to_string();
            if !expired_body_confirms(&expired_body) {
                bail!("POST {url} returned HTTP 410 with an unexpected body");
            }
            return Ok(DecisionOutcome::Decided(Decision::Expired));
        }
        // A 401/500/3xx must not be reported to the operator as a successful
        // approve/deny. The fixed error body is never surfaced.
        if !status.is_success() {
            bail!("POST {url} returned HTTP {}", status.as_u16());
        }
        // A 2xx body is the canonical tagged decision. Route it through the
        // same boundary as any other decision JSON before it reaches the UI:
        // this 2xx -> canonical decision boundary is unchanged (I50-C (b)).
        let value: serde_json::Value = response
            .body_mut()
            .read_json()
            .with_context(|| format!("invalid decision JSON from POST {url}"))?;
        Ok(DecisionOutcome::Decided(
            decision_from_json(&value)
                .with_context(|| format!("unexpected decision JSON from POST {url}"))?,
        ))
    }

    /// Token for the read-only status GET. Prefer the API token so a
    /// two-token deployment keeps its existing readback contract; fall back to
    /// the admin token when no API token exists. `jarvis-policy` now accepts
    /// either scope on this route (I52-A (b)), so an admin-only console can
    /// read the winner after a 409 instead of being rejected with 401/503.
    fn effective_status_token(&self) -> Option<&RedactedToken> {
        self.api_token.as_ref().or(self.admin_token.as_ref())
    }

    /// Read the authoritative decision from the status endpoint
    /// (`GET /v1/approval/{id}`) after a 409, parsed through the same canonical
    /// boundary as a 2xx body. No reason text, token or error body is surfaced.
    fn winner_decision(&self, id: &str) -> Result<Decision> {
        let url = format!("{}/v1/approval/{id}", self.base_url);
        let mut request = self.agent.get(&url);
        // Status accepts both scopes on the policy side (I52-A (b)); send the
        // API token when present and the admin token otherwise.
        if let Some(token) = self.effective_status_token() {
            request = request.header("X-Jarvis-Approval-Token", token.expose());
        }
        let mut response = request
            .call()
            .with_context(|| format!("GET {url} failed"))?;
        // A 3xx is returned as-is (redirects disabled) and must not be parsed
        // as a decision; other non-2xx statuses are explicit errors too.
        let status = response.status();
        if !status.is_success() {
            bail!("GET {url} returned HTTP {}", status.as_u16());
        }
        let value: serde_json::Value = response
            .body_mut()
            .read_json()
            .with_context(|| format!("invalid decision JSON from GET {url}"))?;
        decision_from_json(&value)
            .with_context(|| format!("unexpected decision JSON from GET {url}"))
    }
}
