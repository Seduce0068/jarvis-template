use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::*;
use crate::policy::{ApprovalDecision, ApprovalRequest};

/// Mock backend whose `record_decision` can be held open behind a gate and
/// can simulate a rolled-back transaction. No database is contacted.
struct GatedPersistence {
    entered: Arc<AtomicBool>,
    calls: Arc<AtomicUsize>,
    gate: tokio::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    rollback: bool,
}

#[async_trait::async_trait]
impl ApprovalPersistence for GatedPersistence {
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
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.entered.store(true, Ordering::SeqCst);
        if let Some(rx) = self.gate.lock().await.take() {
            // A real backend commits here. Until the gate opens, returning
            // from this method (and therefore any watch send) is impossible.
            let _ = rx.await;
        }
        if self.rollback {
            Err(ApprovalError::QueueFull)
        } else {
            Ok(())
        }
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

/// (a) A decision must not be published or sent while the durable commit is
/// still in flight.
#[tokio::test]
async fn watch_does_not_fire_before_commit() {
    let (commit_tx, commit_rx) = tokio::sync::oneshot::channel::<()>();
    let entered = Arc::new(AtomicBool::new(false));
    let calls = Arc::new(AtomicUsize::new(0));
    let persistence = Arc::new(GatedPersistence {
        entered: entered.clone(),
        calls: calls.clone(),
        gate: tokio::sync::Mutex::new(Some(commit_rx)),
        rollback: false,
    });

    let store =
        ApprovalStore::with_persistence(Duration::from_secs(5), DEFAULT_MAX_PENDING, persistence);
    let request = make_request();
    let id = request.id;
    let waiter_done = Arc::new(AtomicBool::new(false));

    let waiter = {
        let store = store.clone();
        let done = waiter_done.clone();
        tokio::spawn(async move {
            let decision = store.request(request).await;
            done.store(true, Ordering::SeqCst);
            decision
        })
    };
    wait_for_registration(&store, id).await;

    let decider = {
        let store = store.clone();
        tokio::spawn(async move { store.decide(id, approved()).await })
    };
    for _ in 0..200 {
        if entered.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        entered.load(Ordering::SeqCst),
        "record_decision was entered"
    );

    // Gate still closed: neither the in-memory view nor the waiter may see
    // the decision yet.
    assert!(matches!(
        store.status(id).await,
        Ok(ApprovalDecision::Pending)
    ));
    assert!(
        !waiter_done.load(Ordering::SeqCst),
        "waiter must stay blocked until the commit succeeds"
    );

    commit_tx.send(()).expect("release commit gate");
    decider
        .await
        .expect("decide task")
        .expect("decide succeeds");

    let decision = tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .expect("waiter completes after commit")
        .expect("waiter task");
    assert!(matches!(decision, ApprovalDecision::Approved { .. }));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// (b) A rolled-back commit must be invisible to the waiter: no in-memory
/// decision, no watch send, and an error returned to the decider.
#[tokio::test]
async fn rollback_hides_decision_from_waiters() {
    let (commit_tx, commit_rx) = tokio::sync::oneshot::channel::<()>();
    let entered = Arc::new(AtomicBool::new(false));
    let calls = Arc::new(AtomicUsize::new(0));
    let persistence = Arc::new(GatedPersistence {
        entered: entered.clone(),
        calls: calls.clone(),
        gate: tokio::sync::Mutex::new(Some(commit_rx)),
        rollback: true,
    });

    let store =
        ApprovalStore::with_persistence(Duration::from_secs(5), DEFAULT_MAX_PENDING, persistence);
    let request = make_request();
    let id = request.id;
    let waiter_done = Arc::new(AtomicBool::new(false));

    let waiter = {
        let store = store.clone();
        let done = waiter_done.clone();
        tokio::spawn(async move {
            let decision = store.request(request).await;
            done.store(true, Ordering::SeqCst);
            decision
        })
    };
    wait_for_registration(&store, id).await;

    let decider = {
        let store = store.clone();
        tokio::spawn(async move { store.decide(id, approved()).await })
    };
    for _ in 0..200 {
        if entered.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        entered.load(Ordering::SeqCst),
        "record_decision was entered"
    );
    commit_tx.send(()).expect("release rollback gate");

    assert!(
        decider.await.expect("decide task").is_err(),
        "a rolled-back commit must not be reported as success"
    );
    assert!(matches!(
        store.status(id).await,
        Ok(ApprovalDecision::Pending)
    ));
    // Give any erroneous watch send a chance to arrive before asserting.
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        !waiter_done.load(Ordering::SeqCst),
        "waiter must never observe a rolled-back decision"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    waiter.abort();
    let _ = waiter.await;
}

/// (c) With the mock persistence installed, a second decide still fails
/// closed with `AlreadyDecided` and does not hit the backend again.
#[tokio::test]
async fn double_decide_is_already_decided_with_mock_persistence() {
    let persistence = Arc::new(RecordingPersistence::default());
    let store = ApprovalStore::with_persistence(
        Duration::from_secs(5),
        DEFAULT_MAX_PENDING,
        persistence.clone(),
    );
    let request = make_request();
    let id = request.id;
    let waiter = {
        let store = store.clone();
        tokio::spawn(async move { store.request(request).await })
    };
    wait_for_registration(&store, id).await;

    store.decide(id, approved()).await.expect("first decide");
    assert!(matches!(
        store.decide(id, approved()).await,
        Err(ApprovalError::AlreadyDecided(_))
    ));
    assert_eq!(
        persistence.decisions.lock().await.len(),
        1,
        "the losing decide must not reach persistence"
    );

    let decision = waiter.await.expect("waiter task");
    assert!(matches!(decision, ApprovalDecision::Approved { .. }));
}

// ---- I31-A startup reconciliation tests (mock, no real DB) -------------

/// Mock durable backend that replays a fixed set of undecided rows and
/// mirrors the Pg backend's audit write inside `mark_expired` (one audit row
/// per settled hold). No database is contacted. The optional id fields
/// inject settlement outcomes for I34-E without any I/O.
#[derive(Debug, Default)]
struct ReconcilePersistence {
    rows: tokio::sync::Mutex<Vec<ApprovalRequest>>,
    expired: tokio::sync::Mutex<Vec<Uuid>>,
    audit: tokio::sync::Mutex<Vec<Uuid>>,
    decisions: tokio::sync::Mutex<Vec<Uuid>>,
    /// `mark_expired` for this id fails with [`ApprovalError::Persistence`]
    /// and writes no audit row, simulating a failed durable settlement.
    fail_mark_expired_for: Option<Uuid>,
    /// `mark_expired` for this id reports [`ApprovalError::AlreadyDecided`],
    /// simulating a row a concurrent decision/expiry already settled.
    already_decided_for: Option<Uuid>,
}

#[async_trait::async_trait]
impl ApprovalPersistence for ReconcilePersistence {
    async fn record_request(
        &self,
        _request: &ApprovalRequest,
        _deadline: DateTime<Utc>,
    ) -> Result<(), ApprovalError> {
        Ok(())
    }

    async fn record_decision(
        &self,
        id: Uuid,
        _decision: &ApprovalDecision,
        _decided_at: DateTime<Utc>,
    ) -> Result<(), ApprovalError> {
        self.decisions.lock().await.push(id);
        Ok(())
    }

    async fn load_pending(&self) -> Result<Vec<ApprovalRequest>, ApprovalError> {
        Ok(self.rows.lock().await.clone())
    }

    async fn load_decision(&self, _id: Uuid) -> Result<Option<ApprovalDecision>, ApprovalError> {
        Ok(None)
    }

    async fn mark_expired(
        &self,
        id: Uuid,
        _expired_at: DateTime<Utc>,
    ) -> Result<(), ApprovalError> {
        if self.already_decided_for == Some(id) {
            return Err(ApprovalError::AlreadyDecided(id));
        }
        if self.fail_mark_expired_for == Some(id) {
            return Err(ApprovalError::Persistence);
        }
        self.expired.lock().await.push(id);
        // `PgApprovalPersistence::mark_expired` commits an Expired decision
        // plus one audit row; the mock mirrors that observable effect.
        self.audit.lock().await.push(id);
        Ok(())
    }
}

/// (a) A live durable row is re-registered as a pending entry with no
/// waiter, so `list_pending()` (and `PolicyEngine::pending_approvals()` and
/// the `/metrics` gauge) exposes it to the operator UI.
#[tokio::test]
async fn reconcile_reregisters_live_row_without_waiter() {
    let mock = Arc::new(ReconcilePersistence::default());
    let live = make_request();
    mock.rows.lock().await.push(live.clone());

    let store =
        ApprovalStore::with_persistence(Duration::from_secs(5), DEFAULT_MAX_PENDING, mock.clone());
    store.reconcile_pending().await.expect("reconcile");

    let pending = store.list_pending().await;
    assert_eq!(pending.len(), 1, "the recovered hold is visible");
    assert_eq!(pending[0].id, live.id);
    assert!(matches!(
        store.status(live.id).await,
        Ok(ApprovalDecision::Pending)
    ));
    assert!(mock.expired.lock().await.is_empty());
    assert!(mock.audit.lock().await.is_empty());
}

/// A recovered entry has no receiver; deciding it must still record the
/// decision durably and expose it through `status()`.
#[tokio::test]
async fn recovered_entry_can_be_decided_without_a_receiver() {
    let mock = Arc::new(ReconcilePersistence::default());
    let live = make_request();
    mock.rows.lock().await.push(live.clone());

    let store =
        ApprovalStore::with_persistence(Duration::from_secs(5), DEFAULT_MAX_PENDING, mock.clone());
    store.reconcile_pending().await.expect("reconcile");
    store
        .decide(live.id, approved())
        .await
        .expect("decide recovered hold");

    assert!(matches!(
        store.status(live.id).await,
        Ok(ApprovalDecision::Approved { .. })
    ));
    assert!(store.list_pending().await.is_empty());
    assert_eq!(*mock.decisions.lock().await, vec![live.id]);
}

/// (b) An already-expired durable row is settled via `mark_expired`, which
/// writes one audit row, and is never re-registered in memory.
#[tokio::test]
async fn reconcile_expires_stale_row_and_writes_one_audit_row() {
    let mock = Arc::new(ReconcilePersistence::default());
    let mut stale = make_request();
    stale.expires_at = Utc::now() - chrono::Duration::seconds(1);
    mock.rows.lock().await.push(stale.clone());

    let store =
        ApprovalStore::with_persistence(Duration::from_secs(5), DEFAULT_MAX_PENDING, mock.clone());
    store.reconcile_pending().await.expect("reconcile");

    assert_eq!(*mock.expired.lock().await, vec![stale.id]);
    assert_eq!(
        mock.audit.lock().await.len(),
        1,
        "mark_expired commits the Expired decision and its audit row"
    );
    assert!(
        store.list_pending().await.is_empty(),
        "a stale hold must not reappear in the UI after restart"
    );
    assert!(
        store.status(stale.id).await.is_err(),
        "no in-memory entry is created for an expired hold"
    );
}

/// (c) Without `pg_url` the store uses `NoopPersistence`; reconciliation
/// must register nothing and audit nothing.
#[tokio::test]
async fn reconcile_is_a_noop_without_persistence() {
    let store = ApprovalStore::new(Duration::from_secs(5));
    store.reconcile_pending().await.expect("noop reconcile");
    assert!(store.list_pending().await.is_empty());

    let explicit_noop = ApprovalStore::with_persistence(
        Duration::from_secs(5),
        DEFAULT_MAX_PENDING,
        Arc::new(NoopPersistence),
    );
    explicit_noop
        .reconcile_pending()
        .await
        .expect("explicit noop reconcile");
    assert!(explicit_noop.list_pending().await.is_empty());
}

// ---- R4-PERSIST durable-write failure injection (mock, no real DB) -----

/// Failure-injecting persistence double. No database is contacted: the
/// injected `ApprovalError::QueueFull` is exactly what the Pg backend's
/// `db_failure` returns on a failed INSERT / audit write.
#[derive(Debug, Default)]
struct FailingPersistence {
    fail_record_request: AtomicBool,
    fail_mark_expired: AtomicBool,
    record_calls: AtomicUsize,
    expired: tokio::sync::Mutex<Vec<Uuid>>,
}

#[async_trait::async_trait]
impl ApprovalPersistence for FailingPersistence {
    async fn record_request(
        &self,
        _request: &ApprovalRequest,
        _deadline: DateTime<Utc>,
    ) -> Result<(), ApprovalError> {
        self.record_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_record_request.load(Ordering::SeqCst) {
            Err(ApprovalError::QueueFull)
        } else {
            Ok(())
        }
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
        id: Uuid,
        _expired_at: DateTime<Utc>,
    ) -> Result<(), ApprovalError> {
        self.expired.lock().await.push(id);
        if self.fail_mark_expired.load(Ordering::SeqCst) {
            Err(ApprovalError::QueueFull)
        } else {
            Ok(())
        }
    }
}

/// A failed durable INSERT must not leave an in-memory pending hold that a
/// later operator `decide` cannot settle (zero-row CAS -> `AlreadyDecided`
/// / HTTP 409 with an empty audit trail). The store must roll back the
/// entry and answer with the retryable `QueueFull` (HTTP 503).
#[tokio::test]
async fn record_request_failure_fails_closed() {
    let persistence = Arc::new(FailingPersistence {
        fail_record_request: AtomicBool::new(true),
        ..Default::default()
    });
    let store = ApprovalStore::with_persistence(
        Duration::from_secs(5),
        DEFAULT_MAX_PENDING,
        persistence.clone(),
    );
    let request = make_request();
    let id = request.id;

    let result = store.try_request(request).await;
    assert!(
        matches!(result, Err(ApprovalError::QueueFull)),
        "INSERT failure must surface as QueueFull (503, retry): {result:?}"
    );
    assert_eq!(persistence.record_calls.load(Ordering::SeqCst), 1);
    assert!(
        matches!(store.status(id).await, Err(ApprovalError::NotFound(_))),
        "no orphan in-memory entry may survive a failed durable INSERT"
    );
    assert!(
        store.list_pending().await.is_empty(),
        "the rolled-back hold must not be visible to operators"
    );
}

/// Backend double that reports the dedicated persistence failure on the
/// durable INSERT. No database is contacted; this mirrors what
/// `PgApprovalPersistence::db_failure` now returns.
#[derive(Debug, Default)]
struct PersistenceFailingPersistence {
    record_calls: AtomicUsize,
}

#[async_trait::async_trait]
impl ApprovalPersistence for PersistenceFailingPersistence {
    async fn record_request(
        &self,
        _request: &ApprovalRequest,
        _deadline: DateTime<Utc>,
    ) -> Result<(), ApprovalError> {
        self.record_calls.fetch_add(1, Ordering::SeqCst);
        Err(ApprovalError::Persistence)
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

/// I32-D: a backend persistence failure must reach the caller as
/// `ApprovalError::Persistence` (not be collapsed into `QueueFull`) while
/// still rolling back the in-memory hold so no orphan survives.
#[tokio::test]
async fn record_request_persistence_failure_stays_distinct() {
    let persistence = Arc::new(PersistenceFailingPersistence::default());
    let store = ApprovalStore::with_persistence(
        Duration::from_secs(5),
        DEFAULT_MAX_PENDING,
        persistence.clone(),
    );
    let request = make_request();
    let id = request.id;

    let result = store.try_request(request).await;
    assert!(
        matches!(result, Err(ApprovalError::Persistence)),
        "DB failure must stay distinct from queue exhaustion: {result:?}"
    );
    assert_eq!(persistence.record_calls.load(Ordering::SeqCst), 1);
    assert!(
        matches!(store.status(id).await, Err(ApprovalError::NotFound(_))),
        "no orphan in-memory entry may survive a failed durable INSERT"
    );
    assert!(store.list_pending().await.is_empty());
}

/// Mock that models the Pg backend's `ON CONFLICT (id) DO NOTHING`: the
/// first INSERT for an id claims it, a later INSERT for the same id writes
/// zero rows and is reported as [`ApprovalError::Persistence`] (the new
/// fail-closed mapping in `PgApprovalPersistence::record_request`). No
/// database is contacted.
#[derive(Debug, Default)]
struct ConflictPersistence {
    claimed: tokio::sync::Mutex<std::collections::HashSet<Uuid>>,
    calls: AtomicUsize,
}

#[async_trait::async_trait]
impl ApprovalPersistence for ConflictPersistence {
    async fn record_request(
        &self,
        request: &ApprovalRequest,
        _deadline: DateTime<Utc>,
    ) -> Result<(), ApprovalError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut claimed = self.claimed.lock().await;
        if claimed.insert(request.id) {
            Ok(())
        } else {
            Err(ApprovalError::Persistence)
        }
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

/// R2 / V-40: a decided durable row left under the same id makes a second
/// registration's INSERT write zero rows. That second `record_request`
/// must report `ApprovalError::Persistence`, and the store's fail-closed
/// rollback must leave no in-memory entry bound to the stale row — otherwise
/// a later operator `decide` hits a zero-row CAS and reports
/// `AlreadyDecided` (409) with no audit trail.
#[tokio::test]
async fn duplicate_id_insert_conflict_fails_closed_without_orphan() {
    let persistence = Arc::new(ConflictPersistence::default());
    let request = make_request();
    let id = request.id;
    let deadline = Utc::now() + chrono::Duration::seconds(30);

    // First INSERT claims the id (the earlier registration / stale row).
    persistence
        .record_request(&request, deadline)
        .await
        .expect("first INSERT claims the id");

    // Second INSERT with the same id writes zero rows (ON CONFLICT) and
    // must be a persistence failure, never a silent success.
    assert!(
        matches!(
            persistence.record_request(&request, deadline).await,
            Err(ApprovalError::Persistence)
        ),
        "zero-row conflict must be reported as Persistence"
    );

    // Through the store, that failure must roll back the in-memory hold.
    let store = ApprovalStore::with_persistence(
        Duration::from_secs(5),
        DEFAULT_MAX_PENDING,
        persistence.clone(),
    );
    let result = store.try_request(request).await;
    assert!(
        matches!(result, Err(ApprovalError::Persistence)),
        "duplicate-id conflict must fail closed: {result:?}"
    );
    assert_eq!(persistence.calls.load(Ordering::SeqCst), 3);
    assert!(
        matches!(store.status(id).await, Err(ApprovalError::NotFound(_))),
        "no orphan in-memory entry may survive the conflict"
    );
    assert!(
        store.list_pending().await.is_empty(),
        "the rolled-back hold must not be visible to operators"
    );
}

/// An injected `mark_expired` failure must be non-fatal for the timing-out
/// waiter, must still reach the persistence seam (where the warning is
/// emitted), and must leave the durable row undecided so startup
/// reconciliation can retry the audit write.
#[tokio::test]
async fn mark_expired_failure_is_non_fatal() {
    let persistence = Arc::new(FailingPersistence {
        fail_mark_expired: AtomicBool::new(true),
        ..Default::default()
    });
    let store = ApprovalStore::with_persistence(
        Duration::from_millis(50),
        DEFAULT_MAX_PENDING,
        persistence.clone(),
    );
    let request = make_request();
    let id = request.id;

    assert!(
        matches!(store.request(request).await, ApprovalDecision::Expired),
        "the waiter still times out normally when the audit write fails"
    );
    assert_eq!(*persistence.expired.lock().await, vec![id]);
}

// ---- I33-A regression tests (mock backends, no real DB) ---------------

/// (a) A recovered hold has no waiter, so `prune` is its only timeout
/// path. It must commit the expiry (audit row included) before evicting
/// the entry; otherwise a restart leaves an undecided, unaudited row.
#[tokio::test]
async fn prune_commits_expiry_for_recovered_hold_before_eviction() {
    let mock = Arc::new(ReconcilePersistence::default());
    let mut recovered = make_request();
    recovered.expires_at = Utc::now() + chrono::Duration::milliseconds(300);
    mock.rows.lock().await.push(recovered.clone());

    let store = ApprovalStore::with_persistence(
        Duration::from_millis(30),
        DEFAULT_MAX_PENDING,
        mock.clone(),
    );
    store.reconcile_pending().await.expect("reconcile");
    assert_eq!(store.list_pending().await.len(), 1, "hold is recovered");

    // Let the recovered deadline pass, then trigger `prune` with a fresh
    // request that itself times out quickly.
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert!(matches!(
        store.request(make_request()).await,
        ApprovalDecision::Expired
    ));

    assert!(
        mock.expired.lock().await.contains(&recovered.id),
        "prune must call mark_expired before evicting the recovered hold"
    );
    assert!(
        mock.audit.lock().await.contains(&recovered.id),
        "the expired recovered hold must have an audit row"
    );
    assert!(
        store.status(recovered.id).await.is_err(),
        "entry is removed only after the commit succeeded"
    );
}

/// (b) When the wait times out while a `decide` commit is still in flight,
/// the timeout must not publish `Expired`. The successful commit is the
/// authority: the operator gets `Ok` and the waiter observes `Approved`.
#[tokio::test]
async fn timeout_yields_to_in_flight_decide_commit() {
    let (commit_tx, commit_rx) = tokio::sync::oneshot::channel::<()>();
    let entered = Arc::new(AtomicBool::new(false));
    let calls = Arc::new(AtomicUsize::new(0));
    let persistence = Arc::new(GatedPersistence {
        entered: entered.clone(),
        calls: calls.clone(),
        gate: tokio::sync::Mutex::new(Some(commit_rx)),
        rollback: false,
    });
    let store = ApprovalStore::with_persistence(
        Duration::from_millis(400),
        DEFAULT_MAX_PENDING,
        persistence,
    );
    let request = make_request();
    let id = request.id;

    let waiter = {
        let store = store.clone();
        tokio::spawn(async move { store.request(request).await })
    };
    wait_for_registration(&store, id).await;

    let decider = {
        let store = store.clone();
        tokio::spawn(async move { store.decide(id, approved()).await })
    };
    for _ in 0..200 {
        if entered.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        entered.load(Ordering::SeqCst),
        "the decide commit must be in flight"
    );

    // The timeout fires while the commit is gated (400 ms window + slack).
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert!(
        matches!(store.status(id).await, Ok(ApprovalDecision::Pending)),
        "timeout must not publish Expired over an in-flight decide"
    );

    commit_tx.send(()).expect("release commit gate");
    decider
        .await
        .expect("decide task")
        .expect("decide succeeds");

    let decision = tokio::time::timeout(Duration::from_secs(2), waiter)
        .await
        .expect("waiter completes after the commit")
        .expect("waiter task");
    assert!(
        matches!(&decision, ApprovalDecision::Approved { .. }),
        "the committed decision is authoritative: {decision:?}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// (c) Reconciliation must not load more live rows than `max_pending`.
/// The surplus is settled as `Expired` with one audit row each instead.
#[tokio::test]
async fn reconcile_enforces_max_pending_and_audits_the_surplus() {
    let mock = Arc::new(ReconcilePersistence::default());
    for _ in 0..3 {
        mock.rows.lock().await.push(make_request());
    }
    let store = ApprovalStore::with_persistence(Duration::from_secs(5), 2, mock.clone());
    store.reconcile_pending().await.expect("reconcile");

    assert_eq!(
        store.list_pending().await.len(),
        2,
        "only max_pending live rows may be recovered"
    );
    assert_eq!(
        mock.expired.lock().await.len(),
        1,
        "the surplus live row is settled as Expired"
    );
    assert_eq!(
        mock.audit.lock().await.len(),
        1,
        "the surplus settlement writes exactly one audit row"
    );
}

/// I34-E regression: a single failed `mark_expired` must not strand the
/// remaining expired rows. Every row after the failure is still settled and
/// audited; because one row remains unsettled, reconciliation still fails
/// closed (the old `?` short-circuit stranded the later rows).
#[tokio::test]
async fn reconcile_continues_settling_after_one_mark_expired_failure() {
    let mut failing = make_request();
    failing.expires_at = Utc::now() - chrono::Duration::seconds(1);
    let mut good_a = make_request();
    good_a.expires_at = Utc::now() - chrono::Duration::seconds(1);
    let mut good_b = make_request();
    good_b.expires_at = Utc::now() - chrono::Duration::seconds(1);

    // The failing row is first: the old short-circuit never reached the
    // two rows behind it.
    let mock = Arc::new(ReconcilePersistence {
        fail_mark_expired_for: Some(failing.id),
        ..Default::default()
    });
    {
        let mut rows = mock.rows.lock().await;
        rows.push(failing.clone());
        rows.push(good_a.clone());
        rows.push(good_b.clone());
    }

    let store =
        ApprovalStore::with_persistence(Duration::from_secs(5), DEFAULT_MAX_PENDING, mock.clone());
    assert!(
        store.reconcile_pending().await.is_err(),
        "an unsettled row must keep startup fail-closed"
    );

    let settled = mock.expired.lock().await;
    assert!(
        settled.contains(&good_a.id) && settled.contains(&good_b.id),
        "a single failure must not strand later rows: {settled:?}"
    );
    assert!(!settled.contains(&failing.id));
    let audit = mock.audit.lock().await;
    assert_eq!(audit.len(), 2, "exactly the two good rows are audited");
    assert!(audit.contains(&good_a.id) && audit.contains(&good_b.id));
}

/// I34-E: `AlreadyDecided` is a success outcome for `mark_expired` (the row
/// was settled by a concurrent decision/expiry), so reconciliation succeeds
/// and the remaining expired rows are still settled.
#[tokio::test]
async fn reconcile_treats_already_decided_as_success() {
    let mut already = make_request();
    already.expires_at = Utc::now() - chrono::Duration::seconds(1);
    let mut good = make_request();
    good.expires_at = Utc::now() - chrono::Duration::seconds(1);

    let mock = Arc::new(ReconcilePersistence {
        already_decided_for: Some(already.id),
        ..Default::default()
    });
    {
        let mut rows = mock.rows.lock().await;
        rows.push(already.clone());
        rows.push(good.clone());
    }

    let store =
        ApprovalStore::with_persistence(Duration::from_secs(5), DEFAULT_MAX_PENDING, mock.clone());
    store.reconcile_pending().await.expect("reconcile");

    let settled = mock.expired.lock().await;
    assert_eq!(*settled, vec![good.id]);
    assert_eq!(*mock.audit.lock().await, vec![good.id]);
}

// ---- I38-A durable re-read after a lost expiry CAS (mock, no real DB) ---
