use anyhow::{Context as _, Result};
use jarvis_core::approval::{ApprovalDecision as Decision, ApprovalRequest as CoreApprovalRequest};
use serde::{Deserialize, Serialize};

/// Fixed 409 body emitted by `jarvis-policy` when the emergency stop blocked a
/// decision. Aliased from `jarvis-core` (I54-C) so this client cannot drift from
/// `approval_error_reasons::KILL_SWITCH`. Since I58-B the halt path is the
/// default for every 409 body that is not the already-decided literal; this
/// constant stays the explicit first branch of the classifier and its wire
/// contract pin in tests.
pub(super) const KILL_SWITCH_409_BODY: &str = jarvis_core::KILL_SWITCH_409_BODY;

/// Fixed 409 body emitted by `jarvis-policy` when a competing operator already
/// decided the request. Aliased from `jarvis-core` (I58-B) so the UI and policy
/// classify the same literal: only an exact (trimmed) match to this body may
/// proceed to `winner_decision`. An unknown body from an older peer, a rolling
/// build mismatch or a rewritten relay response must never be mistaken for a
/// benign "already decided" result.
pub(super) const ALREADY_DECIDED_409_BODY: &str = jarvis_core::ALREADY_DECIDED_409_BODY;

/// Fixed 410 body emitted by `jarvis-policy` when a decision window elapsed.
/// Aliased from `jarvis-core` (I62-B) so the UI verifies the exact same literal
/// the policy emits before surfacing the terminal `Expired` decision. An
/// unverified body (read error, empty, rewritten by a relay, or a one-sided
/// wording change) must fail closed: no winner readback and no fabricated
/// "期限切れ" outcome.
pub(super) const APPROVAL_EXPIRED_BODY: &str = jarvis_core::APPROVAL_EXPIRED_BODY;

// Complete `/health` wire bodies (I62-C, hardened in I64-B/I66-C), aliased from
// `jarvis-core` so this classifier cannot drift from what `jarvis-policy`
// emits. Classification is an exact byte match on the whole body, with no
// trimming — never a partial `Value` field read — so an extra key, a duplicate
// key, leading/trailing whitespace or an unknown shape is never a release: the
// probe fails closed (Err -> `unwrap_or(true)`).
pub(super) const HEALTH_OK_BODY: &str = jarvis_core::HEALTH_OK_BODY;
pub(super) const HEALTH_KILL_SWITCH_BODY: &str = jarvis_core::HEALTH_KILL_SWITCH_BODY;
pub(super) const HEALTH_NO_POLICY_BODY: &str = jarvis_core::HEALTH_NO_POLICY_BODY;

/// Classify the bounded read of a 409 response body (I56-B, I58-B).
///
/// `true` pins the halt ([`DecisionOutcome::KillSwitchBlocked`]); only `false`
/// allows the winner readback. The emergency stop and the already-decided
/// winner share HTTP 409, so classification is by the fixed body alone:
///
/// - the known kill-switch body and every unrecognized body (including a body
///   rewritten by an older peer, a rolling build or a relay) pin the halt;
/// - a read failure (truncated or size-limited body) or an empty/whitespace
///   body is unclassifiable and pins the halt as well;
/// - only an exact match to the shared already-decided literal is benign.
///
/// This is fail-closed: a genuine emergency stop can no longer be reported as
/// "already decided" because its body changed. The body is never returned,
/// displayed or logged.
pub(super) fn kill_switch_body_blocks<E>(body: &std::result::Result<String, E>) -> bool {
    match body {
        Ok(body) => {
            let body = body.trim();
            if body == KILL_SWITCH_409_BODY {
                return true;
            }
            // I58-B: the winner path is the narrow exception, not the default.
            body != ALREADY_DECIDED_409_BODY
        }
        Err(_) => true,
    }
}

/// Confirm the bounded read of a 410 response body (I62-B).
///
/// Returns `true` only for an exact (trimmed) match to the shared expired
/// literal. Every other case — a read failure, an empty/whitespace body, or a
/// body rewritten by an older peer or a relay — returns `false` so the caller
/// fails closed. The body is never returned, displayed or logged.
pub(super) fn expired_body_confirms<E>(body: &std::result::Result<String, E>) -> bool {
    match body {
        Ok(body) => body.trim() == APPROVAL_EXPIRED_BODY,
        Err(_) => false,
    }
}

/// A pending approval request as returned by `jarvis-policy`.
#[derive(Debug, Clone, Deserialize, PartialEq)]
pub struct ApprovalRequest {
    /// Legacy peers may omit the id entirely; `""` keeps such an entry
    /// renderable instead of failing the whole poll. Canonical conversion
    /// rejects it explicitly at the boundary (see `request_to_core`).
    #[serde(default)]
    pub id: String,
    pub principal: String,
    pub action: String,
    pub resource: String,
    #[serde(default)]
    pub context: serde_json::Value,
    #[serde(default)]
    pub requested_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Thin wire DTO for decision JSON returned by `jarvis-policy`.
///
/// Same boundary pattern as `jarvis-mcp-gw`: the HTTP contract carries
/// `approved_at` as an RFC 3339 *string*, while the canonical core type stores
/// a `DateTime<Utc>`. The serde tag and field names below are the unchanged
/// wire contract; only the receiving type is thin.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(tag = "decision")]
enum DecisionWire {
    Approved {
        approved_by: String,
        approved_at: String,
    },
    Denied {
        reason: String,
    },
    Pending,
    Expired,
}

/// Boundary: incoming decision JSON -> canonical core [`Decision`].
///
/// The tagged shape is the current `jarvis-policy` contract: `approve`/`deny`
/// respond with the serialized canonical `ApprovalDecision` (see
/// `rust/jarvis-policy/src/http/`). The legacy two-variant shape
/// (`"Approved"` / `{"Denied":{"reason":".."}}`) was removed together with the
/// core legacy type (P1-7 slice 4) and is **explicitly rejected** here: an
/// unrecognized shape or a malformed RFC 3339 `approved_at` fails closed. No
/// author/timestamp is fabricated for a partially populated decision.
///
/// This boundary is on the real RUN path: [`PolicyClient::decide`] parses the
/// POST approve/deny response body through it, and `approvals.rs` projects the
/// returned core decision onto the UI-facing decision state.
pub fn decision_from_json(value: &serde_json::Value) -> Result<Decision> {
    if let Ok(wire) = serde_json::from_value::<DecisionWire>(value.clone()) {
        return match wire {
            DecisionWire::Approved {
                approved_by,
                approved_at,
            } => {
                let approved_at = chrono::DateTime::parse_from_rfc3339(&approved_at)
                    .with_context(|| format!("invalid approved_at: {approved_at}"))?
                    .with_timezone(&chrono::Utc);
                Ok(Decision::Approved {
                    approved_by,
                    approved_at,
                })
            }
            DecisionWire::Denied { reason } => Ok(Decision::Denied { reason }),
            DecisionWire::Pending => Ok(Decision::Pending),
            DecisionWire::Expired => Ok(Decision::Expired),
        };
    }
    // The legacy two-variant core type was removed with P1-7 slice 4; an
    // unrecognized tagged decision fails explicitly (fail-closed) rather than
    // being misread as a legacy shape or defaulted into an approval.
    Err(anyhow::anyhow!("unrecognized approval decision JSON"))
}

/// Outcome of an approve/deny POST.
///
/// A `2xx` body crosses the canonical decision boundary and yields [`Self::Decided`].
/// An HTTP 410 (I60-B, hardened in I62-B) is likewise reported as
/// [`Self::Decided`] carrying the canonical `Expired` decision: the store
/// stamped nothing, but expiry is a real terminal decision with no winner to
/// read back — provided its shared fixed body is confirmed. An unverified 410
/// is an error instead (fail-closed).
/// An HTTP 409 is classified by its fixed body (I52-A, I58-B): only the
/// already-decided literal means the row was settled by a competing winner, so
/// the authoritative decision is read back and reported as [`Self::AlreadyDecided`]
/// (I48-C / I50-C (b)). The kill-switch literal and *every other* body (empty,
/// unreadable, unknown) mean no decision was made at all; they are reported as
/// [`Self::KillSwitchBlocked`] so the UI pins its halt display instead of
/// claiming a false success.
#[derive(Debug, Clone, PartialEq)]
pub enum DecisionOutcome {
    Decided(Decision),
    AlreadyDecided(Decision),
    /// The decision POST was rejected by the emergency stop. No winner is
    /// consulted and no decision is fabricated: there is nothing to read back.
    KillSwitchBlocked,
}

impl DecisionOutcome {
    /// The canonical decision to display, if the service actually made one.
    /// A kill-switch rejection carries no decision by design.
    pub fn decision(&self) -> Option<&Decision> {
        match self {
            Self::Decided(decision) | Self::AlreadyDecided(decision) => Some(decision),
            Self::KillSwitchBlocked => None,
        }
    }

    /// Consume the outcome and return the canonical decision. Keeps the legacy
    /// `approve`/`deny` signatures unchanged for existing tests; production
    /// call sites use `decide_outcome` directly. A kill-switch rejection has no
    /// decision to project and must use `approve_outcome`/`deny_outcome`.
    #[cfg(test)]
    pub fn into_decision(self) -> Decision {
        match self {
            Self::Decided(decision) | Self::AlreadyDecided(decision) => decision,
            Self::KillSwitchBlocked => panic!("kill-switch 409 has no decision"),
        }
    }
}

/// Boundary: UI wire request -> canonical core [`CoreApprovalRequest`].
///
/// The UI wire DTO intentionally keeps a `String` id and nullable timestamps so
/// legacy payloads still render. Conversion constructs the canonical core type
/// directly: missing timestamps become the epoch, while a missing/malformed
/// UUID id fails explicitly instead of silently producing a canonical request
/// with a fabricated identity.
///
/// Called at decision time by `ApprovalsView::decide`: the target id is
/// resolved through this boundary before it is used in the POST URL, so a
/// tolerant-wire id can never be mistaken for a canonical one.
pub fn request_to_core(wire: &ApprovalRequest) -> Result<CoreApprovalRequest> {
    let id = uuid::Uuid::parse_str(&wire.id).context("invalid approval id at UI boundary")?;
    let epoch = chrono::DateTime::from_timestamp(0, 0).expect("epoch is valid");
    Ok(CoreApprovalRequest {
        id,
        principal: wire.principal.clone(),
        action: wire.action.clone(),
        resource: wire.resource.clone(),
        context: wire.context.clone(),
        requested_at: wire.requested_at.unwrap_or(epoch),
        expires_at: wire.expires_at.unwrap_or(epoch),
    })
}

#[derive(Debug, Deserialize)]
pub(super) struct PendingResponse {
    #[serde(default)]
    pub(super) pending: Vec<ApprovalRequest>,
}

#[derive(Serialize)]
pub(super) struct ApproveBody<'a> {
    pub(super) approved_by: &'a str,
}

#[derive(Serialize)]
pub(super) struct DenyBody<'a> {
    pub(super) reason: &'a str,
}
