use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::policy::{ApprovalDecision, ApprovalRequest};

#[derive(Debug, thiserror::Error)]
pub enum ApprovalError {
    #[error("approval request not found: {0}")]
    NotFound(Uuid),

    #[error("approval request already decided: {0}")]
    AlreadyDecided(Uuid),

    /// I60-B: the decision window elapsed before any decision was committed.
    ///
    /// This is deliberately *not* [`Self::AlreadyDecided`]: the expired path
    /// stamps no decision and sends no watch notification, so there is no
    /// winner for a transport to read back. Reporting `AlreadyDecided` here
    /// made the UI resolve the benign 409 to a still-`Pending` (or later
    /// `Expired`) status and render the misleading "既に決定済み: 保留中".
    /// Transports map this to HTTP 410 Gone with its own fixed body; the two
    /// shared 409 bodies are untouched.
    #[error("approval request expired: {0}")]
    Expired(Uuid),

    #[error("kill switch is activated; approval decisions are blocked")]
    KillSwitchActivated,

    /// The in-memory queue is at `max_pending`. This is an infrastructure
    /// exhaustion condition, not a policy decision: callers may retry later
    /// instead of reporting a user/operator denial to the requester.
    #[error("approval queue is full; the request was not enqueued")]
    QueueFull,

    /// A durable persistence backend operation failed (e.g. a database error).
    ///
    /// Like [`Self::QueueFull`] this is a transient infrastructure condition
    /// that callers may retry, but it is a distinct variant so a client can tell
    /// queue exhaustion from a persistence outage. It carries no payload: the
    /// message is fixed and safe to log or render on the wire, with no URL,
    /// path, SQL text or upstream error string.
    #[error("approval persistence is unavailable; the request was not completed")]
    Persistence,
}

impl ApprovalError {
    /// Fixed-vocabulary classification for logs and metrics.
    ///
    /// The returned literal is derived only from the variant, never from its
    /// payload: no request id, database URL, filesystem path, SQL text or
    /// upstream error string can reach a log record through this method. The
    /// match is exhaustive so a future variant must be classified explicitly
    /// instead of silently inheriting a generic category.
    pub(crate) fn category(&self) -> &'static str {
        match self {
            ApprovalError::NotFound(_) => "NotFound",
            ApprovalError::AlreadyDecided(_) => "AlreadyDecided",
            ApprovalError::Expired(_) => "Expired",
            ApprovalError::KillSwitchActivated => "KillSwitchActivated",
            ApprovalError::QueueFull => "QueueFull",
            ApprovalError::Persistence => "Persistence",
        }
    }
}

/// Reason attached to the legacy `Denied` decision returned by
/// [`ApprovalStore::request`] when the queue is exhausted.
///
/// New callers should match [`ApprovalError::QueueFull`] from
/// [`ApprovalStore::try_request`] instead of comparing this string.
pub const QUEUE_FULL_REASON: &str = "approval queue full";

/// A committed decision together with its authoritative durable commit time.
///
/// Returned by [`ApprovalPersistence::load_decision_with_time`] so the timeout
/// path can stamp the in-memory entry with the database's `decided_at` instead
/// of overwriting it with the local timeout instant (I40-A (c)). `ApprovalDecision`
/// has no `Eq` impl, so this mirrors its `PartialEq` derive only.
#[derive(Debug, Clone, PartialEq)]
pub struct LoadedDecision {
    pub decision: ApprovalDecision,
    pub decided_at: DateTime<Utc>,
}

/// Persistence seam for approval requests and decisions (I29-A / I30-A, 案A).
///
/// The in-memory store remains the source of truth for pending state. Two
/// implementations exist: [`NoopPersistence`] (the default, no I/O) and
/// [`crate::persistence::PgApprovalPersistence`] (opt-in via `pg_url`, which
/// commits a CAS plus an audit row in one transaction).
///
/// Implementations must be `Send + Sync` because [`ApprovalStore`] is cloned
/// across Tokio tasks. `record_request` and `mark_expired` errors are logged by
/// [`ApprovalStore`]; a `record_request` failure additionally rolls back the
/// in-memory registration and surfaces a retryable error so an orphan hold can
/// never later produce a zero-row CAS. A backend-reported persistence failure
/// keeps its [`ApprovalError::Persistence`] identity; other backend errors keep
/// the legacy [`ApprovalError::QueueFull`] classification. With
/// [`NoopPersistence`] none of these paths can fail, so the memory-only default
/// is unchanged. For `record_decision`, an error withholds the in-memory
/// decision: the watch channel must not announce a decision that failed to
/// commit.
#[async_trait::async_trait]
pub trait ApprovalPersistence: Send + Sync {
    /// Persist a newly registered pending request with its authoritative
    /// deadline (the same value the store enforces).
    async fn record_request(
        &self,
        request: &ApprovalRequest,
        deadline: DateTime<Utc>,
    ) -> Result<(), ApprovalError>;

    /// Persist the decision reached for `id`.
    ///
    /// For a transactional backend this must return `Ok` only after the commit
    /// succeeded: [`ApprovalStore::decide`] publishes the in-memory decision and
    /// wakes the waiter only after this method returns `Ok`. A failure withholds
    /// both, so a rolled-back transaction is never observable by a waiter.
    async fn record_decision(
        &self,
        id: Uuid,
        decision: &ApprovalDecision,
        decided_at: DateTime<Utc>,
    ) -> Result<(), ApprovalError>;

    /// Load durable rows that are still awaiting a decision.
    ///
    /// Both live holds (`expires_at > now`) and already-expired holds are
    /// returned: [`ApprovalStore::reconcile_pending`] re-registers the former in
    /// memory and settles the latter through [`Self::mark_expired`]. Filtering
    /// expired rows out here would make them invisible to that settlement path.
    /// `list_pending` still reads in-memory state, so its return type and
    /// behavior remain unchanged.
    async fn load_pending(&self) -> Result<Vec<ApprovalRequest>, ApprovalError>;

    /// Re-read the authoritative committed decision for `id`, if any (I38-A).
    ///
    /// Used by the timeout path after a lost expiry CAS: when `mark_expired`
    /// reports [`ApprovalError::AlreadyDecided`] but no watch notification
    /// arrives within the grace window, the durable row is the only source of
    /// truth. `Ok(None)` means no committed decision is visible (the row is
    /// still undecided or unknown); `Ok(Some(_))` is authoritative and wins
    /// over the provisional memory-only `Expired`. Implementations must never
    /// log the id, SQL text or decision body.
    ///
    /// The default returns [`None`], which keeps every existing backend (and
    /// the memory-only default) source-compatible: without a durable re-read
    /// capability the timeout path keeps its legacy `Expired` fallback. The Pg
    /// backend overrides it with the authoritative committed row.
    async fn load_decision(&self, _id: Uuid) -> Result<Option<ApprovalDecision>, ApprovalError> {
        Ok(None)
    }

    /// Like [`Self::load_decision`], but also returns the authoritative commit
    /// time (I40-A (c)).
    ///
    /// The default adapts the legacy [`Self::load_decision`] seam so every
    /// existing backend (and the memory-only default) stays source-compatible:
    /// when a backend has no explicit commit time, the observation time is
    /// used. A transactional backend overrides this with the durable
    /// `decided_at`, which the store copies into the entry so retention and
    /// prune use the real decision time instead of the timeout instant. As
    /// with `load_decision`, no id, SQL or decision body is logged.
    async fn load_decision_with_time(
        &self,
        id: Uuid,
    ) -> Result<Option<LoadedDecision>, ApprovalError> {
        Ok(self
            .load_decision(id)
            .await?
            .map(|decision| LoadedDecision {
                decision,
                decided_at: Utc::now(),
            }))
    }

    /// Mark a pending request as expired at `expired_at`.
    ///
    /// Used by the runtime timeout path, the lazy `prune` sweep (including
    /// recovered holds whose waiter was never restored) and startup
    /// reconciliation. The transactional backend commits the `Expired`
    /// decision and its audit row in one transaction, so a caller may use a
    /// successful return as the signal to drop its in-memory entry.
    async fn mark_expired(&self, id: Uuid, expired_at: DateTime<Utc>) -> Result<(), ApprovalError>;
}

/// Default [`ApprovalPersistence`]: does nothing.
///
/// This is what [`ApprovalStore::new`] and [`ApprovalStore::with_max_pending`]
/// use, so their in-memory-only behavior is exactly unchanged.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopPersistence;

#[async_trait::async_trait]
impl ApprovalPersistence for NoopPersistence {
    async fn record_request(
        &self,
        _request: &ApprovalRequest,
        _deadline: DateTime<Utc>,
    ) -> Result<(), ApprovalError> {
        Ok(())
    }

    async fn record_decision(
        &self,
        _id: Uuid,
        _decision: &ApprovalDecision,
        _decided_at: DateTime<Utc>,
    ) -> Result<(), ApprovalError> {
        Ok(())
    }

    async fn load_pending(&self) -> Result<Vec<ApprovalRequest>, ApprovalError> {
        Ok(Vec::new())
    }

    async fn load_decision(&self, _id: Uuid) -> Result<Option<ApprovalDecision>, ApprovalError> {
        Ok(None)
    }

    async fn mark_expired(
        &self,
        _id: Uuid,
        _expired_at: DateTime<Utc>,
    ) -> Result<(), ApprovalError> {
        Ok(())
    }
}
