use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio::sync::{RwLock, watch};
use uuid::Uuid;

use super::persistence::{ApprovalPersistence, LoadedDecision};
use crate::policy::{ApprovalDecision, ApprovalRequest};

/// Advance a claim token to the next odd value. Odd tokens mean "claimed";
/// every advance yields a fresh odd value, so a token from an earlier owner is
/// never reused even after an explicit invalidate (I46-B).
pub(super) fn next_claim_token(current: u64) -> u64 {
    let next = current.wrapping_add(if current & 1 == 1 { 2 } else { 1 });
    if next == 0 { 1 } else { next }
}

/// Generation-token claim for one [`Entry`] (R4-C, hardened by I46-B).
///
/// The store's `RwLock` is deliberately released across a durable commit so
/// `status()` keeps observing `Pending` until that commit succeeds. The claim
/// therefore lives behind an `Arc`: a [`DecidingGuard`] can release its own
/// generation in `Drop` without re-acquiring the async lock (impossible in
/// `Drop`), so cancelling the owning future mid-commit always releases it.
///
/// Once the three-phase prune split (R5-C) landed, a timeout could force-clear
/// a prune claim and create a second guard on the same `Arc` while the prune
/// commit was still in flight. With a plain `AtomicBool`, whichever guard was
/// dropped first cleared the flag for both, letting a `decide` commit over a
/// live owner and letting `apply_prune` publish `Expired` over the winner.
/// Releasing only a matching generation keeps overlapping guards independent.
#[derive(Debug, Default)]
pub(super) struct DecidingClaim {
    /// Odd: the token of the current owner. Even: unclaimed. Monotonically
    /// advanced so an old guard can never match a later generation.
    pub(super) generation: AtomicU64,
}

impl DecidingClaim {
    pub(super) fn is_claimed(&self) -> bool {
        self.generation.load(Ordering::Acquire) & 1 == 1
    }

    /// Start a fresh generation and return its odd token.
    pub(super) fn new_generation(&self) -> u64 {
        let previous = self
            .generation
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                Some(next_claim_token(current))
            })
            .expect("claim generation update never fails");
        next_claim_token(previous)
    }

    /// Release exactly `owner` (odd -> the following even token). A stale
    /// guard's `Drop` is therefore a no-op when a later owner is active.
    pub(super) fn release_generation(&self, owner: u64) {
        let _ = self.generation.compare_exchange(
            owner,
            owner.wrapping_add(1),
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    /// Invalidate the active claim without a guard token. Only the bounded
    /// timeout loop uses this to clear a stale claim it does not own before
    /// claiming a fresh generation; it advances the token instead of reusing
    /// one, so an older live guard still cannot clear the new owner's claim.
    pub(super) fn invalidate(&self) {
        let _ = self
            .generation
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                if current & 1 == 1 {
                    Some(current.wrapping_add(1))
                } else {
                    None
                }
            });
    }

    /// Claim this shared token and return its RAII owner.
    pub(super) fn claim_guard(self: &Arc<Self>) -> DecidingGuard {
        DecidingGuard {
            claim: Arc::clone(self),
            generation: self.new_generation(),
        }
    }
}

/// RAII owner of one generation of an entry's `deciding` claim (R4-C / I46-B).
///
/// Created under the store's write guard by [`Entry::claim`] and held across
/// `record_decision` / `mark_expired`. `Drop` releases only the generation
/// recorded in this guard — on success, on error, and on cancellation of the
/// owning future. A cancelled `decide` therefore leaves the entry `Pending`,
/// and a guard dropped by one owner never clears another owner's claim.
pub(super) struct DecidingGuard {
    pub(super) claim: Arc<DecidingClaim>,
    pub(super) generation: u64,
}

impl DecidingGuard {
    pub(super) fn generation(&self) -> u64 {
        self.generation
    }
}

impl Drop for DecidingGuard {
    fn drop(&mut self) {
        self.claim.release_generation(self.generation);
    }
}

pub(super) fn new_deciding() -> Arc<DecidingClaim> {
    Arc::new(DecidingClaim::default())
}

pub(super) struct Entry {
    pub(super) request: ApprovalRequest,
    pub(super) decision: Option<ApprovalDecision>,
    pub(super) decided_at: Option<DateTime<Utc>>,
    /// The authoritative deadline computed at registration (the min of the
    /// configured timeout and the caller's `expires_at`). Stored so `prune`
    /// can reclaim pending entries whose waiter was abandoned before it ever
    /// reached the timeout branch.
    pub(super) deadline: DateTime<Utc>,
    /// Held by a [`DecidingGuard`] while a `decide`/expiry commit is in
    /// flight. Shared through an `Arc` so the guard's `Drop` releases it
    /// synchronously even when the owning future is cancelled across the
    /// commit (R4-C). The write guard is deliberately released across that
    /// commit, so the timeout path checks this flag and yields to an
    /// in-flight decide instead of masking a successful commit with a
    /// memory-only `Expired` marking (I33-A (b)).
    pub(super) deciding: Arc<DecidingClaim>,
    pub(super) tx: watch::Sender<Option<ApprovalDecision>>,
}

impl Entry {
    /// True while a decide/expiry commit owns this entry.
    pub(super) fn is_deciding(&self) -> bool {
        self.deciding.is_claimed()
    }

    /// Start a claim and return its RAII owner. Called under the store's
    /// write guard; the returned guard may outlive that lock and is released
    /// on `Drop`, including when the owning future is cancelled (R4-C). Each
    /// call mints a fresh generation, so overlapping guards stay independent.
    pub(super) fn claim(&self) -> DecidingGuard {
        self.deciding.claim_guard()
    }

    /// Release the claim owned by `generation`. A later owner's generation is
    /// left untouched, so a guard dropped by a competing commit cannot clear
    /// the in-flight owner's flag (I46-B). The owning guard's `Drop` releases
    /// the same generation again as a no-op, keeping both paths explicit.
    pub(super) fn release(&self, generation: u64) {
        self.deciding.release_generation(generation);
    }

    /// Clear the current claim when no guard token is available. Only the
    /// bounded timeout loop uses this to invalidate a stale claim it does not
    /// own before minting a fresh generation with [`Self::claim`].
    pub(super) fn release_stale(&self) {
        self.deciding.invalidate();
    }
}

pub(super) struct Inner {
    pub(super) timeout: Duration,
    pub(super) max_pending: usize,
    pub(super) entries: RwLock<HashMap<Uuid, Entry>>,
    /// Additive seam handle. The default is [`NoopPersistence`] (no I/O);
    /// `with_persistence` injects [`crate::persistence::PgApprovalPersistence`]
    /// when a `pg_url` is configured (durable CAS + audit in one transaction).
    pub(super) persistence: Arc<dyn ApprovalPersistence>,
    /// Synchronous authoritative gate re-read at the single pre-commit
    /// boundary (R5-D, refined by I46-A). `None` — used by every pre-existing
    /// constructor — keeps the historical behavior unchanged. When present,
    /// `decide` consults it immediately before invoking the backend, so an
    /// emergency stop that lands after a caller's pre-check cannot commit a
    /// decision. The closure is called with the store's write guard held: it
    /// must not await or re-enter the store, only re-read the authority.
    ///
    /// I46-A: the gate is deliberately NOT re-read after a successful durable
    /// commit. A post-commit stop used to return `KillSwitchActivated` (HTTP
    /// 409) while the DB row was already committed; lifting the stop then made
    /// the retry fail the CAS with `AlreadyDecided` (409), leaving the operator
    /// response, UI and DB inconsistent. Once the durable commit succeeds it
    /// is the authority and is always published. Tool execution stays
    /// fail-closed because `PolicyEngine::is_allowed` re-checks the kill
    /// switch independently of this publish.
    pub(super) commit_gate: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
}

/// Classification produced under the store's write guard before any durable
/// I/O (R5-C). Each expiry carries an RAII [`DecidingGuard`] so a concurrent
/// `decide` cannot commit over it while the lock is released for the commit.
pub(super) struct PrunePlan {
    pub(super) to_expire: Vec<(Uuid, DecidingGuard)>,
    pub(super) to_drop: Vec<Uuid>,
}

/// How one expired entry was settled durably. The distinction matters to the
/// apply phase: a successful commit keeps an existing stamp, while a lost-ack
/// fallback always stamps `Expired` locally (the pre-split behavior).
pub(super) enum ExpiryCommit {
    Committed,
    LostAck,
    Authoritative(LoadedDecision),
}

/// A committed expiry still waiting for its short locked stamp/evict section.
pub(super) struct ExpiredCommit {
    pub(super) id: Uuid,
    pub(super) result: ExpiryCommit,
    pub(super) _claim: DecidingGuard,
}

/// Output of the lock-free commit phase. `to_drop` entries need no I/O: the
/// timeout path already settled them, or they aged out of the retention window.
pub(super) struct PruneSweep {
    pub(super) to_settle: Vec<ExpiredCommit>,
    pub(super) to_drop: Vec<Uuid>,
}
