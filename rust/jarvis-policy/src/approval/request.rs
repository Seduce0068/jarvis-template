use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio::sync::{RwLock, watch};
use uuid::Uuid;

use super::persistence::{
    ApprovalError, ApprovalPersistence, LoadedDecision, NoopPersistence, QUEUE_FULL_REASON,
};
use super::state::{DecidingGuard, Entry, Inner, new_deciding};
use crate::policy::{ApprovalDecision, ApprovalRequest};

#[derive(Clone)]
pub struct ApprovalStore {
    pub(super) inner: Arc<Inner>,
}

/// Default cap on simultaneously pending approval requests.
///
/// The HTTP approval endpoint is loopback-only but unauthenticated; without
/// a cap, repeated requests could grow the in-memory queue without bound.
pub const DEFAULT_MAX_PENDING: usize = 100;

/// Single grace window for the timeout recovery path (I40-A (b)): the time
/// allowed for an in-flight decision notification or the parallel durable
/// re-read to resolve after the deadline elapsed. Retains the legacy 100 ms
/// value so existing timing assumptions stay unchanged; exposed as a constant
/// so the budget is visible and assertable. It is also the hard cap for the
/// final bounded `reread.await` (I42-A (b)): once the grace budget is spent,
/// a still-pending re-read gets at most one more `RECOVERY_GRACE` before the
/// waiter falls back to `Expired`, so DB RTT can never make the wait unbounded.
pub(super) const RECOVERY_GRACE: Duration = Duration::from_millis(100);

/// Upper bound on yields to an in-flight `decide` commit before the timeout
/// path takes over. Retains the legacy value of 100; exposed so the re-check
/// budget is visible without changing behavior (I40-A (b)).
const MAX_DECIDE_YIELDS: usize = 100;

impl ApprovalStore {
    pub fn new(timeout: Duration) -> Self {
        Self::with_max_pending(timeout, DEFAULT_MAX_PENDING)
    }

    /// Constructor with an explicit pending-request cap (used by tests and
    /// operators that need a different bound).
    pub fn with_max_pending(timeout: Duration, max_pending: usize) -> Self {
        Self::with_persistence(timeout, max_pending, Arc::new(NoopPersistence))
    }

    /// Additive constructor that installs an [`ApprovalPersistence`] backend.
    ///
    /// The in-memory workflow stays authoritative for pending state; the
    /// backend receives the trait hooks. Passing [`NoopPersistence`] reproduces
    /// the default store exactly with no I/O. [`Self::new`] and
    /// [`Self::with_max_pending`] keep using it, so memory-only deployments are
    /// unchanged. A configured `pg_url` injects the PostgreSQL backend instead.
    pub fn with_persistence(
        timeout: Duration,
        max_pending: usize,
        persistence: Arc<dyn ApprovalPersistence>,
    ) -> Self {
        Self::with_commit_gate(timeout, max_pending, persistence, None)
    }

    /// Additive constructor that also installs a synchronous commit gate.
    ///
    /// `is_blocked` is re-read (never cached) exactly once per [`Self::decide`]
    /// call, before any terminal classification and before the durable write.
    /// I60-B moved that single read ahead of the deadline check so an expired
    /// request still reports the emergency stop while it is active; no second
    /// read is introduced. `PolicyEngine` injects a gate backed by the
    /// authoritative kill-switch flag; passing `None` reproduces
    /// [`Self::with_persistence`] exactly. The closure runs with the store's
    /// write guard held, so it must not await or re-enter the store.
    ///
    /// I46-A: there is intentionally no second read after the commit. A stop
    /// landing mid-commit no longer turns a successful durable write into a
    /// 409 over an un-published decision (see `commit_gate` field docs).
    pub fn with_commit_gate(
        timeout: Duration,
        max_pending: usize,
        persistence: Arc<dyn ApprovalPersistence>,
        is_blocked: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                timeout,
                max_pending,
                entries: RwLock::new(HashMap::new()),
                persistence,
                commit_gate: is_blocked,
            }),
        }
    }

    /// Re-read the authoritative emergency-stop gate. With no gate installed
    /// (every legacy constructor) decisions are never blocked here.
    pub(super) fn commit_blocked(&self) -> bool {
        self.inner.commit_gate.as_ref().is_some_and(|gate| gate())
    }

    /// Configured decision window for pending approvals.
    pub fn timeout(&self) -> Duration {
        self.inner.timeout
    }

    /// Latest deadline this store honours for a request registered at `now`.
    ///
    /// This is the authoritative cap used by [`Self::try_request`] and exposed
    /// to transports so the HTTP endpoint can clamp a caller-supplied
    /// `expires_at` to exactly the value the store enforces. Purely additive:
    /// no existing `ApprovalRequest` caller or gRPC contract changes.
    pub fn max_deadline(&self, now: DateTime<Utc>) -> DateTime<Utc> {
        let timeout = chrono::Duration::from_std(self.inner.timeout)
            .unwrap_or_else(|_| chrono::Duration::seconds(300));
        now + timeout
    }

    /// Register `request` and wait for a decision.
    ///
    /// Returns the recorded decision, or [`ApprovalDecision::Expired`] when no
    /// decision arrives within the configured timeout (or the request's own
    /// `expires_at`, whichever comes first).
    ///
    /// Queue exhaustion is mapped here to a legacy
    /// `Denied { reason: QUEUE_FULL_REASON }` decision so existing callers keep
    /// their `ApprovalDecision` return type. Every other error — including the
    /// transient [`ApprovalError::Persistence`] (e.g. a temporarily unavailable
    /// database) — is likewise flattened into `Denied { reason: <error text> }`.
    /// A caller reading that decision MUST NOT treat it as a human/operator
    /// policy denial. Callers that must distinguish infrastructure conditions
    /// (retry later) from a real policy deny should use
    /// [`ApprovalStore::try_request`], which returns the typed error instead.
    pub async fn request(&self, request: ApprovalRequest) -> ApprovalDecision {
        match self.try_request(request).await {
            Ok(decision) => decision,
            Err(ApprovalError::QueueFull) => ApprovalDecision::Denied {
                reason: QUEUE_FULL_REASON.into(),
            },
            // Other variants predate the queue-full split and were always
            // reported as a denied decision by this legacy wrapper. NOTE:
            // ApprovalError::Persistence lands here too, so a transient DB
            // failure is indistinguishable from a policy deny at this layer.
            // Use try_request() when that distinction matters (see method doc).
            Err(error) => ApprovalDecision::Denied {
                reason: error.to_string(),
            },
        }
    }

    /// Like [`ApprovalStore::request`], but reports queue exhaustion as
    /// [`ApprovalError::QueueFull`] rather than as a `Denied` decision.
    ///
    /// This lets transports such as HTTP answer with 503 (retry later) while
    /// leaving an ordinary policy `Denied` as a normal 200 decision.
    pub async fn try_request(
        &self,
        request: ApprovalRequest,
    ) -> Result<ApprovalDecision, ApprovalError> {
        let id = request.id;
        let now = Utc::now();
        let deadline = if request.expires_at > now {
            std::cmp::min(self.max_deadline(now), request.expires_at)
        } else {
            self.max_deadline(now)
        };

        let (tx, mut rx) = watch::channel(None);
        // The lazy sweep is split into three phases (R5-C): a short locked
        // classification, lock-free durable commits, then a short locked
        // apply. Holding `entries.write()` across `mark_expired` would freeze
        // `status`/`decide`/`list_pending` behind a hanging database.
        let plan = {
            let mut entries = self.inner.entries.write().await;
            Self::classify_prune(&mut entries, self.inner.timeout, now)
        };
        let sweep = Self::commit_prunes(plan, &*self.inner.persistence, now).await;
        {
            let mut entries = self.inner.entries.write().await;
            Self::apply_prune(&mut entries, sweep, now);
            // A caller-supplied id must not overwrite an existing pending
            // request: doing so would drop the original waiter's channel and
            // let a second caller hijack the operator's decision target.
            if entries.contains_key(&id) {
                return Ok(ApprovalDecision::Denied {
                    reason: "duplicate approval id".into(),
                });
            }
            // Fail closed when the queue is saturated: an attacker on
            // loopback must not be able to grow pending state without limit.
            // An explicit error distinguishes this infrastructure condition
            // from a policy deny (which remains a `Denied` decision).
            let pending = entries
                .values()
                .filter(|entry| entry.decision.is_none())
                .count();
            if pending >= self.inner.max_pending {
                return Err(ApprovalError::QueueFull);
            }
            entries.insert(
                id,
                Entry {
                    request: request.clone(),
                    decision: None,
                    decided_at: None,
                    deadline,
                    deciding: new_deciding(),
                    tx,
                },
            );
        }

        // Fail-closed on a durable INSERT failure. `NoopPersistence` always
        // returns Ok, so the memory-only default keeps its exact behavior.
        //
        // Choice (documented per R4-PERSIST): on `record_request` error we do
        // BOTH undo the in-memory registration AND return a retryable error
        // (HTTP 503). Leaving a pending entry with no durable row would make a
        // later operator `decide` hit a zero-row CAS and be reported as
        // `AlreadyDecided` (HTTP 409) with an empty audit trail. Rolling back
        // plus a retryable error closes that gap: no orphan hold survives and
        // the requester is asked to retry. This runs before the wait, so no
        // `decide` CAS can race a committed row that does not exist.
        if let Err(error) = self
            .inner
            .persistence
            .record_request(&request, deadline)
            .await
        {
            tracing::warn!(
                error = %error,
                request_id = %id,
                "failed to persist approval request; dropping in-memory entry (fail-closed)"
            );
            // Undo the registration so no orphan hold survives. A concurrent
            // `decide` cannot have published a decision here: for the Pg backend
            // the CAS needs the very row whose INSERT just failed, so `decide`
            // would itself have failed with `AlreadyDecided` without publishing.
            let mut entries = self.inner.entries.write().await;
            entries.remove(&id);
            // Keep the dedicated persistence failure (HTTP 503 with the fixed
            // "persistence" body) so callers can distinguish a DB outage from
            // queue exhaustion. Any other backend error retains the legacy
            // retryable `QueueFull` classification; both stay fail-closed.
            if matches!(error, ApprovalError::Persistence) {
                return Err(error);
            }
            return Err(ApprovalError::QueueFull);
        }

        let remaining = (deadline - Utc::now()).to_std().unwrap_or(Duration::ZERO);
        // Use a cloned receiver so the timeout future does not keep `rx`
        // borrowed: the timeout-recovery loop below must poll `rx.changed()`
        // while waiting for an in-flight `decide` commit to publish.
        let mut wait_rx = rx.clone();
        let wait = async move {
            loop {
                let current = {
                    let guard = wait_rx.borrow_and_update();
                    (*guard).clone()
                };
                if let Some(decision) = current {
                    return decision;
                }
                if wait_rx.changed().await.is_err() {
                    // Sender dropped without a decision; treat as expired.
                    return ApprovalDecision::Expired;
                }
            }
        };

        let decision = if remaining > Duration::ZERO {
            tokio::time::timeout(remaining, wait).await.ok()
        } else {
            None
        };

        let decision = match decision {
            Some(decision) => decision,
            None => {
                // The wait elapsed. A `decide` may have committed durably but
                // not yet published its result; yield to that in-flight commit
                // instead of racing it with a memory-only `Expired` marking
                // (I33-A (b)).
                enum TimeoutOutcome {
                    Decided(ApprovalDecision),
                    /// Carries the RAII claim across the durable commit so a
                    /// cancelled waiter releases it instead of leaking it.
                    Expire(DecidingGuard),
                    YieldToDecide,
                }
                // Bound the yields: a genuinely stuck `decide` commit cannot
                // hold this waiter forever. A cancelled commit is different —
                // its guard's `Drop` clears the claim immediately (R4-C).
                let mut yields = 0usize;
                loop {
                    let expired_at = Utc::now();
                    let outcome = {
                        let mut entries = self.inner.entries.write().await;
                        match entries.get_mut(&id) {
                            None => TimeoutOutcome::Decided(ApprovalDecision::Expired),
                            Some(entry) => {
                                if let Some(decision) = &entry.decision {
                                    TimeoutOutcome::Decided(decision.clone())
                                } else if entry.is_deciding() && yields < MAX_DECIDE_YIELDS {
                                    TimeoutOutcome::YieldToDecide
                                } else {
                                    if entry.is_deciding() {
                                        // Invalidate the stale claim without a
                                        // guard token, then mint a fresh
                                        // generation below. The old owner's
                                        // `Drop` can no longer clear the new
                                        // claim (I46-B).
                                        entry.release_stale();
                                        tracing::warn!(
                                            request_id = %id,
                                            "stale decide claim cleared after repeated yields"
                                        );
                                    }
                                    // I43-B (a): claim the entry for the expiry
                                    // commit, but keep it Pending until that
                                    // commit succeeds. Stamping `decision`/
                                    // `decided_at` here would make `prune` drop
                                    // the entry as already-expired even when the
                                    // durable audit write failed, losing the
                                    // retry. The `deciding` claim also keeps a
                                    // concurrent prune from racing this commit;
                                    // the guard lives across `mark_expired` so a
                                    // cancelled waiter releases it too (R4-C).
                                    TimeoutOutcome::Expire(entry.claim())
                                }
                            }
                        }
                    };
                    match outcome {
                        TimeoutOutcome::Decided(decision) => return Ok(decision),
                        TimeoutOutcome::YieldToDecide => {
                            // `decide` publishes on the watch channel once its
                            // commit finishes; the notification wakes this loop
                            // so it returns the committed decision, not Expired.
                            yields += 1;
                            let _ = tokio::time::timeout(RECOVERY_GRACE, rx.changed()).await;
                            continue;
                        }
                        TimeoutOutcome::Expire(guard) => {
                            // `guard` is held until this arm ends (or the
                            // future is dropped), then releases only its own
                            // generation (I46-B).
                            // `NoopPersistence` never errors, so the default
                            // path is unchanged. A failed `mark_expired` leaves
                            // the entry Pending (no decision/decided_at stamp),
                            // so the next `prune` (or startup reconciliation)
                            // retries the audit write instead of losing it.
                            let mark = self.inner.persistence.mark_expired(id, expired_at).await;
                            match mark {
                                // A concurrent settlement won the durable CAS.
                                // The row may already carry the real decision
                                // even though this waiter never observed the
                                // watch notification (lost-ack). Start the
                                // authoritative re-read NOW, in parallel with
                                // the single grace window, and adopt whichever
                                // produces a decision first. The old sequential
                                // path added grace + DB-RTT×3 after the deadline
                                // (I40-A (b)); DB=decided / waiter=Expired can no
                                // longer split brain.
                                Err(ApprovalError::AlreadyDecided(_)) => {
                                    let mut reread =
                                        self.inner.persistence.load_decision_with_time(id);
                                    // A decision already on the watch channel is
                                    // an immediate fast path (I36-C (3)).
                                    let published = {
                                        let guard = rx.borrow_and_update();
                                        (*guard).clone()
                                    };

                                    enum Race {
                                        Watch,
                                        Durable(Result<Option<LoadedDecision>, ApprovalError>),
                                        Grace,
                                    }

                                    // Resolve a durable re-read into the
                                    // `(decision, authoritative decided_at)` pair.
                                    // `Ok(Some(_))` is the only authoritative
                                    // outcome; `Ok(None)`/`Err` stay fail-closed.
                                    // Fixed vocabulary only: never log an id,
                                    // SQL text or decision body here.
                                    fn resolve_durable(
                                        id: Uuid,
                                        result: Result<Option<LoadedDecision>, ApprovalError>,
                                    ) -> Option<(ApprovalDecision, Option<DateTime<Utc>>)>
                                    {
                                        match result {
                                            Ok(Some(loaded)) => {
                                                Some((loaded.decision, Some(loaded.decided_at)))
                                            }
                                            Ok(None) => None,
                                            Err(error) => {
                                                tracing::warn!(
                                                    error_category = error.category(),
                                                    request_id = %id,
                                                    "durable decision re-read failed after lost expiry CAS"
                                                );
                                                None
                                            }
                                        }
                                    }

                                    // `(decision, authoritative decided_at)`; a
                                    // `None` timestamp means the backend has no
                                    // time seam and the observation time is used.
                                    let recovered = if let Some(decision) = published {
                                        Some((decision, None))
                                    } else {
                                        // One visible budget shared by the watch
                                        // re-check and the parallel re-read. A
                                        // non-authoritative durable result
                                        // (`Ok(None)`/`Err`) is recorded but never
                                        // ends the wait early: a late watch
                                        // notification may still carry the
                                        // committed decision, so resolving
                                        // `Expired` before the grace deadline
                                        // would reintroduce the DB=decided /
                                        // waiter=Expired split brain (I42-A (a)).
                                        let deadline = tokio::time::Instant::now() + RECOVERY_GRACE;
                                        let mut durable_fallback: Option<
                                            Result<Option<LoadedDecision>, ApprovalError>,
                                        > = None;

                                        loop {
                                            let remaining = deadline.saturating_duration_since(
                                                tokio::time::Instant::now(),
                                            );
                                            // I45-C (a): with `biased;` the watch
                                            // branch is polled first, so a durable
                                            // decision published in the same poll as
                                            // the grace sleep wins instead of a random
                                            // branch expiring the waiter (DB=Approved /
                                            // waiter=Expired split brain). The Grace
                                            // arm also re-checks the watch before every
                                            // break, covering a send that lands after
                                            // the poll already chose Grace.
                                            let winner = tokio::select! {
                                                biased;
                                                changed = rx.changed() => {
                                                    if changed.is_ok() { Race::Watch }
                                                    else { Race::Grace }
                                                },
                                                // Disabled once the re-read has
                                                // resolved non-authoritatively: the
                                                // watch still gets the full budget.
                                                result = &mut reread, if durable_fallback.is_none() => Race::Durable(result),
                                                _ = tokio::time::sleep(remaining) => Race::Grace,
                                            };
                                            match winner {
                                                Race::Watch => {
                                                    let guard = rx.borrow_and_update();
                                                    if let Some(decision) = (*guard).clone() {
                                                        break Some((decision, None));
                                                    }
                                                }
                                                Race::Durable(result) => match result {
                                                    Ok(Some(loaded)) => {
                                                        break Some((
                                                            loaded.decision,
                                                            Some(loaded.decided_at),
                                                        ));
                                                    }
                                                    other => durable_fallback = Some(other),
                                                },
                                                Race::Grace => {
                                                    // I45-C (a): the grace sleep and a
                                                    // concurrent commit's watch send can
                                                    // become ready in the same instant.
                                                    // `biased;` prefers Watch when both are
                                                    // ready at poll time; this final read
                                                    // also adopts a send that landed just
                                                    // after the poll chose Grace, so a
                                                    // published decision always beats
                                                    // `Expired`. `borrow_and_update` takes
                                                    // `&mut`, hence the mutable binding.
                                                    // Fixed vocabulary only: no id, SQL
                                                    // text or decision body is logged.
                                                    let mut watch_now = || {
                                                        let guard = rx.borrow_and_update();
                                                        (*guard).clone()
                                                    };
                                                    if let Some(decision) = watch_now() {
                                                        break Some((decision, None));
                                                    }
                                                    if let Some(result) = durable_fallback.take() {
                                                        break match watch_now() {
                                                            Some(decision) => {
                                                                Some((decision, None))
                                                            }
                                                            None => resolve_durable(id, result),
                                                        };
                                                    }
                                                    // The re-read is still in
                                                    // flight at budget expiry. Give
                                                    // it one final BOUNDED wait: a
                                                    // slow/stalled DB RTT must not
                                                    // hold the waiter indefinitely
                                                    // (I42-A (b)). On timeout, a
                                                    // fixed-vocabulary warn with the
                                                    // request id only, then the
                                                    // Expired fallback below.
                                                    match tokio::time::timeout(
                                                        RECOVERY_GRACE,
                                                        &mut reread,
                                                    )
                                                    .await
                                                    {
                                                        Ok(result) => {
                                                            break match watch_now() {
                                                                Some(decision) => {
                                                                    Some((decision, None))
                                                                }
                                                                None => resolve_durable(id, result),
                                                            };
                                                        }
                                                        Err(_) => {
                                                            if let Some(decision) = watch_now() {
                                                                break Some((decision, None));
                                                            }
                                                            tracing::warn!(
                                                                request_id = %id,
                                                                "durable decision re-read timed out after lost expiry CAS; waiter expires"
                                                            );
                                                            break None;
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    };

                                    if let Some((decision, authoritative_at)) = recovered {
                                        // Reconcile the still-Pending entry with
                                        // the authoritative decision so memory,
                                        // watch, waiter and the durable row agree.
                                        // The DB commit time wins over the local
                                        // timeout instant (I40-A (c)). Since
                                        // I43-B (a) no longer stamps a
                                        // provisional `Expired` before the CAS,
                                        // Pending is the expected state here;
                                        // the old `Expired`-only check is kept
                                        // for backends/third parties that still
                                        // publish one.
                                        let mut entries = self.inner.entries.write().await;
                                        if let Some(entry) = entries.get_mut(&id) {
                                            entry.release(guard.generation());
                                            if entry.decision.is_none()
                                                || matches!(
                                                    entry.decision.as_ref(),
                                                    Some(&ApprovalDecision::Expired)
                                                )
                                            {
                                                entry.decision = Some(decision.clone());
                                                entry.decided_at =
                                                    Some(authoritative_at.unwrap_or_else(Utc::now));
                                                let _ = entry.tx.send(Some(decision.clone()));
                                            }
                                        }
                                        return Ok(decision);
                                    }
                                    // No authoritative decision was visible.
                                    // Release the expiry claim and leave the
                                    // entry Pending so prune / startup
                                    // reconciliation can still settle it.
                                    {
                                        let mut entries = self.inner.entries.write().await;
                                        if let Some(entry) = entries.get_mut(&id) {
                                            entry.release(guard.generation());
                                        }
                                    }
                                    tracing::warn!(
                                        request_id = %id,
                                        "expiry CAS lost and durable re-read found no decision; waiter expires"
                                    );
                                    return Ok(ApprovalDecision::Expired);
                                }
                                Err(error) => {
                                    // The entry stays Pending and the claim is
                                    // released, so the next prune (or startup
                                    // reconciliation) can retry the audit
                                    // write. The caller still gets `Expired`.
                                    {
                                        let mut entries = self.inner.entries.write().await;
                                        if let Some(entry) = entries.get_mut(&id) {
                                            entry.release(guard.generation());
                                        }
                                    }
                                    tracing::warn!(
                                        error_category = error.category(),
                                        request_id = %id,
                                        "failed to persist approval expiration; audit row may be missing"
                                    );
                                    return Ok(ApprovalDecision::Expired);
                                }
                                Ok(()) => {
                                    // Only a committed expiry may make the
                                    // in-memory entry decided (I43-B (a)).
                                    let mut entries = self.inner.entries.write().await;
                                    if let Some(entry) = entries.get_mut(&id) {
                                        entry.release(guard.generation());
                                        if entry.decision.is_none() {
                                            entry.decision = Some(ApprovalDecision::Expired);
                                            entry.decided_at = Some(expired_at);
                                        }
                                    }
                                    return Ok(ApprovalDecision::Expired);
                                }
                            }
                        }
                    }
                }
            }
        };
        Ok(decision)
    }
}
