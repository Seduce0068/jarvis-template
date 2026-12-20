use std::collections::HashMap;
use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio::sync::watch;
use uuid::Uuid;

use super::persistence::{ApprovalError, ApprovalPersistence};
use super::request::ApprovalStore;
use super::state::{Entry, ExpiredCommit, ExpiryCommit, PrunePlan, PruneSweep, new_deciding};
use crate::policy::{ApprovalDecision, ApprovalRequest};

impl ApprovalStore {
    /// Record `decision` for a pending request and wake its waiter.
    ///
    /// Ordering (I30-A, tightened by I33-A (b)): the durable backend commits
    /// first and its result is the authority; the in-memory entry is then
    /// overwritten to match. A short write critical section claims the entry
    /// (`deciding`) before the commit so the timeout path can yield to an
    /// in-flight commit instead of racing it with a memory-only `Expired`
    /// marking. The claim is handed to an RAII [`DecidingGuard`] that is held
    /// across the commit and released on `Drop` (R4-C): cancelling this future
    /// mid-commit can no longer strand a claim that blocks `prune` and later
    /// decide attempts. The store's write lock is deliberately *not* held
    /// across the commit: `status()` and `watch_does_not_fire_before_commit`
    /// keep observing `Pending` until the commit succeeds, and a rollback
    /// publishes nothing.
    ///
    /// A request whose deadline has already passed is explicitly rejected with
    /// [`ApprovalError::Expired`] (I60-B; HTTP 410) and never reaches the
    /// persistence backend. No decision is stamped and no watch notification is
    /// sent: unlike a real winner, expiry has nothing to read back. The single
    /// commit-gate read is performed *before* this check, so a request that is
    /// both expired and stopped reports the kill switch (shared 409 body) and
    /// engages the operator's halt latch. With [`NoopPersistence`] the commit is
    /// immediate, so memory-only behavior is unchanged.
    ///
    /// R5-D / I46-A: an optional synchronous commit gate
    /// ([`Self::with_commit_gate`]) is re-read exactly once, before the
    /// deadline/decision classification (I60-B) and before the durable backend.
    /// A kill switch activation that
    /// lands after the transport's pre-check therefore cannot commit a
    /// decision. A stop landing during the commit no longer produces a 409
    /// over an already-committed row (which made later retries fail with
    /// `AlreadyDecided` and left UI/DB inconsistent). This is additive: every
    /// pre-existing constructor installs no gate, so the timeout, lost-ack,
    /// RAII-claim and prune paths are untouched.
    ///
    /// I48-C: the publish after a successful commit honours the same
    /// winner-preservation rule as the timeout and prune paths. The store
    /// lock is deliberately released across `record_decision`, so a competing
    /// timeout / prune / lost-ack recovery can stamp a decision and announce
    /// it on the watch channel first — with [`NoopPersistence`] there is no
    /// CAS to serialise the two commits. That stamp is the decision waiters
    /// already observed, so this method keeps it and reports
    /// [`ApprovalError::AlreadyDecided`] instead of overwriting it and sending
    /// a second, different decision. This matches the pre-commit
    /// `decision.is_some()` rejection and keeps the `Result<(), ApprovalError>`
    /// contract; returning the committed decision instead would be a breaking
    /// change for every transport. The kill-switch gate is still read exactly
    /// once, before the commit.
    pub async fn decide(&self, id: Uuid, decision: ApprovalDecision) -> Result<(), ApprovalError> {
        let decided_at = Utc::now();

        // Precondition + claim in one short write critical section: no `await`
        // while held, and a second `decide` fails closed without touching the
        // persistence backend. The guard outlives the lock and is released on
        // `Drop` even if this future is cancelled mid-commit (R4-C).
        let claim = {
            let mut entries = self.inner.entries.write().await;
            let entry = entries.get_mut(&id).ok_or(ApprovalError::NotFound(id))?;
            // I60-B: the emergency stop outranks expiry. Both conditions used
            // to return a 409 with the benign already-decided body, which let
            // the UI read back a `Pending` winner and never latched the halt.
            // This is the single R5-D gate read — only moved above the deadline
            // and decision checks, so the commit_gate once-per-decide contract
            // is unchanged. No `await` in the critical section.
            if self.commit_blocked() {
                tracing::warn!("decision commit blocked: kill switch activated after pre-check");
                return Err(ApprovalError::KillSwitchActivated);
            }
            if entry.decision.is_some() || entry.is_deciding() {
                return Err(ApprovalError::AlreadyDecided(id));
            }
            if decided_at > entry.deadline {
                tracing::warn!(
                    request_id = %id,
                    "decide rejected: the decision window has elapsed"
                );
                // I60-B: expiry is not a decided winner. Nothing is stamped and
                // nothing is published, so report a dedicated error (410) rather
                // than the already-decided 409 that implies a readable winner.
                return Err(ApprovalError::Expired(id));
            }
            entry.claim()
        };

        // Persist (and, for the Pg backend, commit) BEFORE publishing. The
        // store write lock is released here on purpose; the RAII claim above
        // is what serializes this path against the timeout path, and its
        // `Drop` releases the flag even when the commit is cancelled.
        let commit = self
            .inner
            .persistence
            .record_decision(id, &decision, decided_at)
            .await;

        {
            let mut entries = self.inner.entries.write().await;
            let entry = entries.get_mut(&id).ok_or(ApprovalError::NotFound(id))?;
            entry.release(claim.generation());
            // A failed commit must leave the entry pending so no waiter can
            // observe a rolled-back decision.
            commit?;
            // I46-A: no second gate read here. A post-commit stop used to
            // return `KillSwitchActivated` (409) while the DB row was already
            // `Approved`; lifting the stop then made the retry hit the CAS
            // with zero rows and become `AlreadyDecided` (409), so the
            // operator response, UI and DB disagreed. Tool execution stays
            // fail-closed: `PolicyEngine::is_allowed` re-checks the kill
            // switch independently of this publish. The error vocabulary is
            // unchanged (no id, path, URL or decision body is added).
            //
            // I48-C: winner preservation on publish. While the store lock was
            // released for `record_decision`, a concurrent timeout / prune /
            // lost-ack recovery may have stamped a decision under the lock and
            // announced it on the watch channel. With `NoopPersistence` there
            // is no CAS to serialise the two commits, so this is reachable.
            // That stamp is the winner waiters already observed: keep it, send
            // nothing, and return `AlreadyDecided(id)` — the same contract as
            // the pre-commit `decision.is_some()` rejection, with the
            // `Result<(), ApprovalError>` signature unchanged. Returning the
            // committed decision instead would be a breaking API change for
            // every transport. Overwriting here would publish a second,
            // different decision and split `status()` from the watch stream.
            if entry.decision.is_some() {
                tracing::warn!(
                    request_id = %id,
                    "decide commit lost to a concurrent settlement; keeping existing decision"
                );
                return Err(ApprovalError::AlreadyDecided(id));
            }
            entry.decision = Some(decision.clone());
            entry.decided_at = Some(decided_at);
            let _ = entry.tx.send(Some(decision));
        }
        Ok(())
    }

    /// Current decision for `id`; `Pending` while still awaiting one.
    pub async fn status(&self, id: Uuid) -> Result<ApprovalDecision, ApprovalError> {
        let entries = self.inner.entries.read().await;
        let entry = entries.get(&id).ok_or(ApprovalError::NotFound(id))?;
        Ok(entry.decision.clone().unwrap_or(ApprovalDecision::Pending))
    }

    /// Requests still awaiting a decision within their deadline.
    ///
    /// `prune()` reclaims abandoned pending entries only when a new request is
    /// registered, so a read in between can still see entries whose waiter was
    /// cancelled and whose `deadline` has passed. They can no longer produce a
    /// real decision, so hide them here as well. This is the list consumed by
    /// `PolicyEngine::pending_approvals()` and the `/metrics` pending gauge,
    /// which would otherwise over-report outstanding approvals.
    pub async fn list_pending(&self) -> Vec<ApprovalRequest> {
        let entries = self.inner.entries.read().await;
        let now = Utc::now();
        entries
            .values()
            .filter(|entry| entry.decision.is_none() && now <= entry.deadline)
            .map(|entry| entry.request.clone())
            .collect()
    }

    /// Restore durable, still-live pending holds at startup (I31-A).
    ///
    /// [`ApprovalPersistence::load_pending`] returns every row whose
    /// `decided_at` is NULL, including holds whose deadline has already passed
    /// (they must be reachable by the settlement path below). A row with
    /// `expires_at > now` is re-inserted as an [`Entry`] with a watch sender but
    /// **no receiver**: an operator can still decide it, but there is no
    /// original waiter to wake. The durable `expires_at` is reused verbatim as
    /// the deadline so recovery never extends a hold.
    ///
    /// A row whose deadline has passed is settled through
    /// [`ApprovalPersistence::mark_expired`] instead of being re-registered.
    /// For the PostgreSQL backend that commits an `Expired` decision plus its
    /// audit row atomically, so a stale hold cannot resurface in the UI (or the
    /// `/metrics` pending gauge) after a restart.
    ///
    /// Recovery honours `max_pending` (I33-A (c)): only as many live rows as
    /// there are free slots are re-registered. The chosen policy for the
    /// surplus is **fail-closed at the audit boundary** — each excess live row
    /// is settled via [`ApprovalPersistence::mark_expired`] (an `Expired`
    /// decision plus its audit row in one transaction) instead of being loaded
    /// past the cap. That keeps the queue bounded without aborting startup on a
    /// backlog: an operator cannot later approve a hold that never got a slot.
    /// Recovered, expired and over-limit counts are emitted in one `INFO` log
    /// line so a backlog is visible after every restart.
    ///
    /// Expired-row settlement is best-effort per row (I34-E): a failed
    /// [`ApprovalPersistence::mark_expired`] no longer short-circuits the loop,
    /// so every remaining expired row is still settled. `AlreadyDecided` counts
    /// as success (the row was already settled by a concurrent decision or
    /// expiry). Other failures are reported as a structured warning carrying
    /// only the request id and fixed message text — no URL, SQL or upstream
    /// error string — and the first failure is returned only after the loop.
    ///
    /// Startup policy: reconciliation still fails closed if any expired row
    /// could not be settled, so an undecided, unaudited durable row is never
    /// silently ignored by `PolicyEngine::new()`. Startup therefore fails only
    /// when unsettled rows actually remain, not merely because an earlier row
    /// failed; every other row is settled before the error reaches the caller.
    ///
    /// With [`NoopPersistence`] this is a true no-op: `load_pending` yields an
    /// empty vector, so nothing is registered and nothing is audited. No
    /// existing API's return type or behavior changes.
    pub async fn reconcile_pending(&self) -> Result<(), ApprovalError> {
        let pending = self.inner.persistence.load_pending().await?;
        let total = pending.len();
        let now = Utc::now();
        let mut expired = Vec::new();
        let mut recovered = 0usize;
        let mut over_limit = 0usize;
        let mut already_present = 0usize;
        {
            let mut entries = self.inner.entries.write().await;
            for request in pending {
                // A request that raced startup must not overwrite an existing
                // waiter's channel.
                if entries.contains_key(&request.id) {
                    already_present += 1;
                    continue;
                }
                let deadline = request.expires_at;
                let live = entries
                    .values()
                    .filter(|entry| entry.decision.is_none())
                    .count();
                let at_capacity = live >= self.inner.max_pending;
                if deadline > now && !at_capacity {
                    // The receiver is intentionally dropped: recovered holds
                    // have no original caller to notify. `decide` ignores the
                    // resulting `send` error while still recording the decision
                    // in memory and durably. Their timeout path is the lazy
                    // `prune` sweep, which settles them durably on eviction.
                    let (tx, _rx) = watch::channel(None);
                    entries.insert(
                        request.id,
                        Entry {
                            request,
                            decision: None,
                            decided_at: None,
                            deadline,
                            deciding: new_deciding(),
                            tx,
                        },
                    );
                    recovered += 1;
                } else {
                    if deadline > now {
                        over_limit += 1;
                    }
                    expired.push(request.id);
                }
            }
        }
        // Per-row settlement (I34-E): one failed `mark_expired` must not strand
        // the remaining expired rows. `AlreadyDecided` means the row was already
        // settled by a concurrent decision/expiry and counts as success. Other
        // errors are reported with only the request id and a fixed-vocabulary
        // error category (no URL, SQL or upstream error text) and are collected
        // so the loop always visits every row. `settled_expired` counts actual
        // successes, not attempts: `expired.len()` would over-report the INFO
        // total whenever any single settlement failed (I36-C (a)).
        let mut settled_expired = 0usize;
        let mut settlement_failed = 0usize;
        let mut first_error: Option<ApprovalError> = None;
        for id in expired {
            match self.inner.persistence.mark_expired(id, now).await {
                Ok(()) | Err(ApprovalError::AlreadyDecided(_)) => {
                    settled_expired += 1;
                }
                Err(error) => {
                    settlement_failed += 1;
                    // Fixed vocabulary only: the category is derived from the
                    // variant, never from an error payload or upstream text.
                    let category = error.category();
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                    tracing::warn!(
                        request_id = %id,
                        error_category = category,
                        "failed to settle expired approval; continuing with remaining rows"
                    );
                }
            }
        }
        tracing::info!(
            loaded = total,
            recovered,
            settled_expired,
            settlement_failed,
            over_limit,
            already_present,
            max_pending = self.inner.max_pending,
            "approval startup reconciliation complete"
        );
        // Fail-closed: after attempting every row, fail startup only if an
        // expired row is still unsettled. Returning here keeps
        // `PolicyEngine::new()` from silently ignoring an undecided, unaudited
        // durable row, while the loop above has already settled every other
        // row before the error reaches the caller.
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Classify expired entries under the caller's write guard (R5-C phase 1).
    ///
    /// Recovered holds re-registered by [`Self::reconcile_pending`] have no
    /// waiter and thus no timer: this lazy sweep at the head of
    /// [`Self::try_request`] is their timeout path. An unclaimed entry past its
    /// deadline is claimed for the durable expiry; a live `decide`/expiry
    /// claim is skipped, while a cancelled one is already released by its RAII
    /// [`DecidingGuard`] (R4-C). Entries already stamped `Expired` by the
    /// timeout path and decided entries past the retention window only need
    /// in-memory reclamation. No I/O happens here.
    pub(super) fn classify_prune(
        entries: &mut HashMap<Uuid, Entry>,
        timeout: Duration,
        now: DateTime<Utc>,
    ) -> PrunePlan {
        let retention = timeout.as_secs().saturating_mul(2).min(i64::MAX as u64) as i64;
        let cutoff = now - chrono::Duration::seconds(retention);

        let mut to_expire = Vec::new();
        let mut to_drop = Vec::new();
        for (id, entry) in entries.iter_mut() {
            let is_expired = matches!(entry.decision.as_ref(), Some(ApprovalDecision::Expired));
            let deadline_passed = entry.decided_at.is_none() && now > entry.deadline;
            if deadline_passed && !entry.is_deciding() {
                // Abandoned waiter or recovered hold: no timeout path will
                // settle it, so this sweep owns the durable expiry. The claim
                // is carried into the lock-free commit phase so a concurrent
                // `decide` cannot commit over the pending expiry.
                to_expire.push((*id, entry.claim()));
            } else if is_expired {
                // The timeout path already called `mark_expired` and stamped
                // `decided_at`; only the in-memory entry is reclaimed here.
                to_drop.push(*id);
            } else if entry
                .decided_at
                .is_some_and(|decided_at| decided_at <= cutoff)
            {
                to_drop.push(*id);
            }
        }
        PrunePlan { to_expire, to_drop }
    }

    /// Commit every classified expiry with the store lock released (R5-C
    /// phase 2). Each `mark_expired` may reconnect and block on a hanging
    /// database, so no `status`, `decide`, `list_pending` or other
    /// `try_request` may queue behind these awaits. With [`NoopPersistence`]
    /// every commit is an immediate `Ok`, so the memory-only default keeps its
    /// exact behavior. A failed commit drops its claim and leaves the entry
    /// Pending for the next sweep; only fixed error categories are logged.
    pub(super) async fn commit_prunes(
        plan: PrunePlan,
        persistence: &dyn ApprovalPersistence,
        now: DateTime<Utc>,
    ) -> PruneSweep {
        let mut to_settle = Vec::new();
        for (id, claim) in plan.to_expire {
            match persistence.mark_expired(id, now).await {
                Ok(()) => to_settle.push(ExpiredCommit {
                    id,
                    result: ExpiryCommit::Committed,
                    _claim: claim,
                }),
                // I43-B (b): a concurrent settlement already committed the
                // durable decision, so this ghost entry must NOT be retained
                // forever. Mirror the reconcile / timeout paths: treat it as
                // success, re-read the authoritative decision (when the backend
                // exposes it) and reflect it in memory during the apply phase.
                Err(ApprovalError::AlreadyDecided(_)) => {
                    let result = match persistence.load_decision_with_time(id).await {
                        Ok(Some(loaded)) => ExpiryCommit::Authoritative(loaded),
                        Ok(None) => ExpiryCommit::LostAck,
                        Err(error) => {
                            tracing::warn!(
                                error_category = error.category(),
                                request_id = %id,
                                "durable decision re-read failed after prune expiry CAS loss"
                            );
                            ExpiryCommit::LostAck
                        }
                    };
                    to_settle.push(ExpiredCommit {
                        id,
                        result,
                        _claim: claim,
                    });
                }
                Err(error) => {
                    tracing::warn!(
                        error_category = error.category(),
                        request_id = %id,
                        "failed to persist expiration during prune; keeping entry for retry"
                    );
                    // Release the claim so the next sweep can classify this
                    // entry again; otherwise it would stay `deciding` forever.
                    drop(claim);
                }
            }
        }
        PruneSweep {
            to_settle,
            to_drop: plan.to_drop,
        }
    }

    /// Stamp and evict committed expiries in one short write critical section
    /// (R5-C phase 3), held by the caller together with the registration of
    /// the new request. The RAII claim lives until after the eviction so a
    /// concurrent `decide` cannot publish over a committed expiry.
    ///
    /// I46-B: a competing `decide`/timeout may have stamped a decision while
    /// this sweep's durable write was in flight (its guard can even overlap
    /// this one). That stamp is the winner: preserve it without a watch send
    /// or eviction, or DB=`Approved` / waiter=`Expired` splits brain.
    pub(super) fn apply_prune(
        entries: &mut HashMap<Uuid, Entry>,
        sweep: PruneSweep,
        now: DateTime<Utc>,
    ) {
        for outcome in sweep.to_settle {
            if let Some(entry) = entries.get_mut(&outcome.id) {
                // A winner already committed and stamped this entry. Neither
                // announce `Expired` nor drop the winner's decision; the
                // losing guard still drops after this iteration, releasing
                // only its own generation.
                if entry.decided_at.is_some() {
                    continue;
                }
                match outcome.result {
                    ExpiryCommit::Committed => {
                        // The top-level `decided_at` check above proves no
                        // winner stamped this entry while the commit ran.
                        entry.decision = Some(ApprovalDecision::Expired);
                        entry.decided_at = Some(now);
                        // Wake a still-waiting receiver with the same decision
                        // the ordinary timeout path produces. Ignore send
                        // errors: no receiver means the waiter already left.
                        let _ = entry.tx.send(Some(ApprovalDecision::Expired));
                    }
                    ExpiryCommit::LostAck => {
                        // No authoritative value visible, but the CAS proved
                        // the durable row is decided. Settle locally as
                        // `Expired` so a still-waiting receiver is released.
                        entry.decision = Some(ApprovalDecision::Expired);
                        entry.decided_at = Some(now);
                        let _ = entry.tx.send(Some(ApprovalDecision::Expired));
                    }
                    ExpiryCommit::Authoritative(loaded) => {
                        entry.decision = Some(loaded.decision.clone());
                        entry.decided_at = Some(loaded.decided_at);
                        let _ = entry.tx.send(Some(loaded.decision));
                    }
                }
            }
            entries.remove(&outcome.id);
            // `outcome._claim` drops here, after eviction.
        }
        for id in sweep.to_drop {
            entries.remove(&id);
        }
    }
}
