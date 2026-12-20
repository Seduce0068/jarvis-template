use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::super::state::{Entry, new_deciding};
use super::*;
use crate::policy::{ApprovalDecision, ApprovalRequest};

/// Each guard releases only its own generation on every exit path,
/// including a plain scope exit that models an aborted future. A later
/// owner's claim survives an earlier guard's `Drop` (R4-C / I46-B).
#[test]
fn deciding_guard_releases_only_its_own_generation() {
    let claim = new_deciding();
    assert!(!claim.is_claimed());

    let first = claim.claim_guard();
    assert!(claim.is_claimed());
    {
        let second = claim.claim_guard();
        drop(first);
        assert!(
            claim.is_claimed(),
            "an older guard's Drop must not clear the later owner's claim"
        );
        drop(second);
    }
    assert!(
        !claim.is_claimed(),
        "the last guard's Drop must release the claim"
    );

    // An explicit invalidate (the bounded-yield branch) must advance the
    // token instead of reusing one an older live guard still holds.
    let stale = claim.claim_guard();
    claim.invalidate();
    assert!(!claim.is_claimed());
    let fresh = claim.claim_guard();
    assert!(claim.is_claimed());
    drop(stale);
    assert!(
        claim.is_claimed(),
        "invalidate must not let a stale guard clear the fresh owner's claim"
    );
    drop(fresh);
    assert!(!claim.is_claimed());
}

/// Mock that (a) replays one live recovered hold with no waiter, (b) gates
/// `record_decision` so an operator `decide` can be cancelled mid-commit,
/// and (c) records `mark_expired` so the test can prove `prune` settled the
/// abandoned hold durably. No database is contacted.
#[derive(Debug, Default)]
struct CancelledDecidePersistence {
    live: tokio::sync::Mutex<Vec<ApprovalRequest>>,
    entered: Arc<AtomicBool>,
    expired: tokio::sync::Mutex<Vec<Uuid>>,
    gate: tokio::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
}

#[async_trait::async_trait]
impl ApprovalPersistence for CancelledDecidePersistence {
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
        self.entered.store(true, Ordering::SeqCst);
        if let Some(rx) = self.gate.lock().await.take() {
            // Cancelling the `decide` future drops this await, so no
            // in-memory decision is published and no audit row is written.
            let _ = rx.await;
        }
        Ok(())
    }

    async fn load_pending(&self) -> Result<Vec<ApprovalRequest>, ApprovalError> {
        Ok(self.live.lock().await.clone())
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
        Ok(())
    }
}

/// R4-C regression: a recovered hold has no waiter, so nothing runs its
/// timeout path. If an operator `decide` is cancelled while its durable
/// commit is in flight, the old raw `bool` stayed `true` forever: `prune`
/// skipped the entry and a retry got 409, leaking the slot until restart.
/// The RAII claim must clear on cancellation, leaving the entry Pending so
/// `prune` can commit `mark_expired` and evict it.
#[tokio::test]
async fn cancelled_decide_on_waiterless_entry_is_reclaimed_by_prune() {
    let (_gate_tx, gate_rx) = tokio::sync::oneshot::channel::<()>();
    let hold = make_request();
    let hold_id = hold.id;
    let persistence = Arc::new(CancelledDecidePersistence {
        live: tokio::sync::Mutex::new(vec![hold]),
        entered: Arc::new(AtomicBool::new(false)),
        expired: tokio::sync::Mutex::new(Vec::new()),
        gate: tokio::sync::Mutex::new(Some(gate_rx)),
    });
    let store = ApprovalStore::with_persistence(
        Duration::from_secs(5),
        DEFAULT_MAX_PENDING,
        persistence.clone(),
    );
    store.reconcile_pending().await.expect("reconcile");

    // No receiver: exactly the startup-recovery shape from `reconcile_pending`.
    let decider = {
        let store = store.clone();
        tokio::spawn(async move { store.decide(hold_id, approved()).await })
    };
    for _ in 0..200 {
        if persistence.entered.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        persistence.entered.load(Ordering::SeqCst),
        "the operator decide must have reached the gated commit"
    );

    // Cancel mid-commit. `record_decision` never returned, so no decision
    // was published; `Drop` of the guard must still release the claim.
    decider.abort();
    let _ = decider.await;
    {
        let entries = store.inner.entries.read().await;
        let entry = entries
            .get(&hold_id)
            .expect("recovered entry is still in the map");
        assert!(
            !entry.is_deciding(),
            "a cancelled decide must release its deciding claim"
        );
        assert!(
            entry.decision.is_none(),
            "an uncommitted decide leaves the entry Pending"
        );
    }

    // Fast-forward past the recovered deadline instead of sleeping: prune's
    // classification is purely deadline-based. A fresh request runs the
    // real lazy sweep at the head of `try_request`.
    {
        let mut entries = store.inner.entries.write().await;
        if let Some(entry) = entries.get_mut(&hold_id) {
            entry.deadline = Utc::now() - chrono::Duration::seconds(1);
        }
    }
    let next = make_request();
    let next_id = next.id;
    let store_for_waiter = store.clone();
    let waiter = tokio::spawn(async move { store_for_waiter.request(next).await });
    decide_after_registration(&store, next_id, approved()).await;
    let _ = waiter.await.expect("waiter task");

    assert!(
        persistence.expired.lock().await.contains(&hold_id),
        "prune must commit mark_expired for the abandoned recovered hold"
    );
    assert!(
        matches!(store.status(hold_id).await, Err(ApprovalError::NotFound(_))),
        "the settled entry must be evicted, not leak the approval slot"
    );
    assert!(
        store.list_pending().await.iter().all(|r| r.id != hold_id),
        "the abandoned hold must no longer count against max_pending"
    );
}

// ---- R5-C: lock-free prune commit keeps the approval API responsive ----

/// Mock whose `mark_expired` can be held open behind a gate. No database.
#[derive(Debug, Default)]
struct GatedExpiryPersistence {
    entered: Arc<AtomicBool>,
    expired: tokio::sync::Mutex<Vec<Uuid>>,
    gate: tokio::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
}

#[async_trait::async_trait]
impl ApprovalPersistence for GatedExpiryPersistence {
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
        id: Uuid,
        _expired_at: DateTime<Utc>,
    ) -> Result<(), ApprovalError> {
        self.entered.store(true, Ordering::SeqCst);
        if let Some(rx) = self.gate.lock().await.take() {
            // A real backend may reconnect and hang here. The pre-fix
            // prune held `entries.write()` across exactly this await.
            let _ = rx.await;
        }
        self.expired.lock().await.push(id);
        Ok(())
    }
}

/// R5-C regression: while prune's durable commit is blocked, `status()`
/// must still complete. The old code held the store's write guard across
/// `mark_expired`, so this call timed out behind the gate and the whole
/// approval API froze whenever the database hung.
#[tokio::test]
async fn status_responds_while_prune_commit_is_gated() {
    let (gate_tx, gate_rx) = tokio::sync::oneshot::channel::<()>();
    let entered = Arc::new(AtomicBool::new(false));
    let persistence = Arc::new(GatedExpiryPersistence {
        entered: entered.clone(),
        expired: tokio::sync::Mutex::new(Vec::new()),
        gate: tokio::sync::Mutex::new(Some(gate_rx)),
    });
    let store = ApprovalStore::with_persistence(
        Duration::from_secs(5),
        DEFAULT_MAX_PENDING,
        persistence.clone(),
    );

    // Recovered-hold shape: pending, no waiter, deadline already past.
    let hold = make_request();
    let hold_id = hold.id;
    let (tx, _rx) = watch::channel(None);
    {
        let mut entries = store.inner.entries.write().await;
        entries.insert(
            hold_id,
            Entry {
                request: hold,
                decision: None,
                decided_at: None,
                deadline: Utc::now() - chrono::Duration::seconds(1),
                deciding: new_deciding(),
                tx,
            },
        );
    }

    // A fresh request drives the lazy sweep at the head of `try_request`;
    // its own waiter is decided as soon as it is registered.
    let next = make_request();
    let next_id = next.id;
    let store_for_waiter = store.clone();
    let waiter = tokio::spawn(async move { store_for_waiter.request(next).await });

    for _ in 0..200 {
        if entered.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        entered.load(Ordering::SeqCst),
        "prune must have reached the gated mark_expired"
    );

    // This is the assertion that fails on the pre-fix code: the write guard
    // was held across the gated await, so a read guard could not be taken.
    let observed = tokio::time::timeout(Duration::from_millis(500), store.status(hold_id))
        .await
        .expect("status must respond while prune's commit is gated");
    assert!(
        matches!(observed, Ok(ApprovalDecision::Pending)),
        "the entry stays Pending until the commit succeeds: {observed:?}"
    );

    let _ = gate_tx.send(());
    decide_after_registration(&store, next_id, approved()).await;
    assert!(matches!(
        waiter.await.expect("waiter task"),
        ApprovalDecision::Approved { .. }
    ));
    assert!(
        persistence.expired.lock().await.contains(&hold_id),
        "the gated expiry must still be committed before eviction"
    );
    assert!(matches!(
        store.status(hold_id).await,
        Err(ApprovalError::NotFound(_))
    ));
}

// ---- I46-B: overlapping prune/timeout guards keep the winner's decision -

/// Mock for the prune/timeout overlap: `mark_expired` blocks on a oneshot
/// so the test can create a second guard and stamp a competing winner
/// while the prune commit is still in flight. No database is contacted.
#[derive(Debug, Default)]
struct PruneOverlapPersistence {
    entered: Arc<AtomicBool>,
    gate: tokio::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    expired: tokio::sync::Mutex<Vec<Uuid>>,
}

#[async_trait::async_trait]
impl ApprovalPersistence for PruneOverlapPersistence {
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
        id: Uuid,
        _expired_at: DateTime<Utc>,
    ) -> Result<(), ApprovalError> {
        self.entered.store(true, Ordering::SeqCst);
        if let Some(rx) = self.gate.lock().await.take() {
            let _ = rx.await;
        }
        self.expired.lock().await.push(id);
        Ok(())
    }
}

/// I46-B regression: `classify_prune` claims the expired entry and blocks
/// in `commit_prunes`. While that commit is gated, the timeout side
/// force-clears the stale claim and mints a second guard on the same `Arc`;
/// a concurrent settlement then stamps `Approved` as the winner. When the
/// prune gate opens, `apply_prune` must neither send `Expired` on the watch
/// nor evict the winner, and the still-live second guard must survive the
/// prune guard's `Drop`. Ordering is mock-controlled; no real DB is used.
#[tokio::test]
async fn prune_commit_overlaps_second_guard_and_keeps_winner_decision() {
    let (gate_tx, gate_rx) = tokio::sync::oneshot::channel::<()>();
    let entered = Arc::new(AtomicBool::new(false));
    let persistence = Arc::new(PruneOverlapPersistence {
        entered: entered.clone(),
        gate: tokio::sync::Mutex::new(Some(gate_rx)),
        expired: tokio::sync::Mutex::new(Vec::new()),
    });
    let store = ApprovalStore::with_persistence(
        Duration::from_secs(5),
        DEFAULT_MAX_PENDING,
        persistence.clone(),
    );

    // Victim: deadline already past, still pending, live watch receiver.
    let victim = make_request();
    let victim_id = victim.id;
    let (tx, rx) = watch::channel(None);
    {
        let mut entries = store.inner.entries.write().await;
        entries.insert(
            victim_id,
            Entry {
                request: victim,
                decision: None,
                decided_at: None,
                deadline: Utc::now() - chrono::Duration::seconds(1),
                deciding: new_deciding(),
                tx,
            },
        );
    }

    // A fresh request drives the lazy sweep; its `mark_expired` for the
    // victim blocks on the gate, so the prune guard stays in flight.
    let next = make_request();
    let next_id = next.id;
    let fresh_waiter = {
        let store = store.clone();
        tokio::spawn(async move { store.request(next).await })
    };
    for _ in 0..200 {
        if entered.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        entered.load(Ordering::SeqCst),
        "prune must be blocked in mark_expired for the victim"
    );
    assert!(
        matches!(store.status(victim_id).await, Ok(ApprovalDecision::Pending)),
        "the in-flight prune commit must stay invisible"
    );

    let winner = approved();
    let second_guard = {
        let mut entries = store.inner.entries.write().await;
        let entry = entries
            .get_mut(&victim_id)
            .expect("victim is still pending while prune is gated");
        assert!(
            entry.is_deciding(),
            "the prune guard must still own the claim"
        );
        // The timeout's bounded-yield branch invalidates the stale claim
        // it does not own, then mints a fresh generation on the same Arc.
        entry.release_stale();
        let guard = entry.claim();
        // A concurrent durable settlement (e.g. a lost-ack re-read that
        // recovered a committed `Approved`) stamps the winner while this
        // sweep's own commit is still blocked.
        entry.decision = Some(winner.clone());
        entry.decided_at = Some(Utc::now());
        let _ = entry.tx.send(Some(winner.clone()));
        guard
    };
    {
        let entries = store.inner.entries.read().await;
        let entry = entries.get(&victim_id).expect("winner entry is retained");
        assert!(
            entry.is_deciding(),
            "the second guard owns the claim while prune is in flight"
        );
    }

    // Release the prune commit. `apply_prune` must preserve the winner.
    let _ = gate_tx.send(());
    wait_for_registration(&store, next_id).await;

    assert_eq!(
        store.status(victim_id).await.expect("winner survives"),
        winner,
        "apply_prune must not evict or overwrite the committed winner"
    );
    assert_eq!(
        rx.borrow().as_ref(),
        Some(&winner),
        "no Expired may be sent over the winner's decision"
    );
    {
        let entries = store.inner.entries.read().await;
        let entry = entries.get(&victim_id).expect("winner entry is retained");
        assert!(
            entry.is_deciding(),
            "prune guard Drop must not clear the second guard's claim"
        );
    }
    assert!(
        persistence.expired.lock().await.contains(&victim_id),
        "the prune expiry was still committed durably"
    );

    drop(second_guard);
    {
        let entries = store.inner.entries.read().await;
        let entry = entries.get(&victim_id).expect("winner entry is retained");
        assert!(
            !entry.is_deciding(),
            "the last guard's Drop releases the claim"
        );
    }

    decide_after_registration(&store, next_id, approved()).await;
    let _ = fresh_waiter.await.expect("fresh waiter task");
}

// ---- I48-C: decide keeps the winner stamped during its commit ---------

/// Noop-like double: every durable hook succeeds immediately (no database
/// and no CAS) and `record_decision` can be held on a oneshot so the test
/// can stamp a competing winner under the store lock while the commit is
/// in flight — the shape of a timeout / prune / lost-ack recovery racing a
/// decide that used `NoopPersistence`.
#[derive(Debug, Default)]
struct WinnerRacePersistence {
    entered: Arc<AtomicBool>,
    calls: Arc<AtomicUsize>,
    gate: tokio::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
}

#[async_trait::async_trait]
impl ApprovalPersistence for WinnerRacePersistence {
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
            let _ = rx.await;
        }
        // Noop-like: always commits, never a CAS rejection.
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

/// I48-C regression: a decide whose durable commit succeeded must not
/// overwrite (or re-announce over) a decision stamped by a concurrent
/// timeout / prune winner while the store lock was released. Ordering is
/// fixed by the gated mock; no real DB is contacted.
#[tokio::test]
async fn decide_keeps_winner_stamped_during_commit_and_does_not_double_send() {
    let winners = [
        ApprovalDecision::Expired,
        ApprovalDecision::Denied {
            reason: "authoritative recovery".into(),
        },
    ];

    for winner in winners {
        let (gate_tx, gate_rx) = tokio::sync::oneshot::channel::<()>();
        let entered = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        let persistence = Arc::new(WinnerRacePersistence {
            entered: entered.clone(),
            calls: calls.clone(),
            gate: tokio::sync::Mutex::new(Some(gate_rx)),
        });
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

        // Subscribed before the race: this receiver sees exactly the
        // decisions announced on the watch channel from here on.
        let mut observer = {
            let entries = store.inner.entries.read().await;
            entries.get(&id).expect("entry registered").tx.subscribe()
        };

        let loser = ApprovalDecision::Denied {
            reason: "losing decide".into(),
        };
        let decider = {
            let store = store.clone();
            tokio::spawn(async move { store.decide(id, loser).await })
        };
        for _ in 0..200 {
            if entered.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            entered.load(Ordering::SeqCst),
            "decide must be blocked in the gated commit"
        );
        assert!(
            matches!(store.status(id).await, Ok(ApprovalDecision::Pending)),
            "an in-flight commit must stay invisible"
        );

        // A concurrent timeout / prune / lost-ack recovery wins while the
        // decide commit is in flight: stamp under the lock and announce
        // it, exactly as `apply_prune` / the recovered timeout do.
        {
            let mut entries = store.inner.entries.write().await;
            let entry = entries
                .get_mut(&id)
                .expect("entry is pending while the commit is gated");
            entry.decision = Some(winner.clone());
            entry.decided_at = Some(Utc::now());
            let _ = entry.tx.send(Some(winner.clone()));
        }
        assert!(observer.changed().await.is_ok(), "winner was announced");
        assert_eq!(
            observer.borrow_and_update().as_ref(),
            Some(&winner),
            "the watch must carry the first (winning) decision"
        );

        gate_tx.send(()).expect("release decide commit gate");
        let result = decider.await.expect("decide task");
        assert!(
            matches!(result, Err(ApprovalError::AlreadyDecided(_))),
            "the loser decide must report AlreadyDecided, not Ok: {result:?}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        {
            let entries = store.inner.entries.read().await;
            let entry = entries.get(&id).expect("winner entry is retained");
            assert!(
                !entry.is_deciding(),
                "the losing decide must still release its claim"
            );
        }

        assert_eq!(
            store.status(id).await.expect("winner survives"),
            winner,
            "the post-commit publish must not overwrite the winner"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), observer.changed())
                .await
                .is_err(),
            "the losing decide must not send a second, different decision"
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), waiter)
                .await
                .expect("waiter completes")
                .expect("waiter task"),
            winner,
            "the waiter must observe the winner, not the losing decide"
        );
    }
}

/// Noop-backend contract check: an entry already settled by the timeout
/// path stays terminal, and a later `decide` returns `AlreadyDecided`
/// without announcing a second decision. No database is involved.
#[tokio::test]
async fn noop_backend_decide_does_not_overwrite_timeout_winner() {
    let store = ApprovalStore::new(Duration::from_secs(5));
    let request = make_request();
    let id = request.id;
    let (tx, mut rx) = watch::channel(None);
    let _ = tx.send(Some(ApprovalDecision::Expired));
    {
        let mut entries = store.inner.entries.write().await;
        entries.insert(
            id,
            Entry {
                request,
                decision: Some(ApprovalDecision::Expired),
                decided_at: Some(Utc::now()),
                deadline: Utc::now() + chrono::Duration::seconds(30),
                deciding: new_deciding(),
                tx,
            },
        );
    }

    assert!(matches!(
        store.decide(id, approved()).await,
        Err(ApprovalError::AlreadyDecided(_))
    ));
    assert!(matches!(
        store.status(id).await.expect("status"),
        ApprovalDecision::Expired
    ));
    assert_eq!(
        rx.borrow_and_update().as_ref(),
        Some(&ApprovalDecision::Expired)
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(50), rx.changed())
            .await
            .is_err(),
        "the rejected decide must not announce a second decision"
    );
}

// ---- I60-B: expiry vs. already-decided, and stop precedence ------------

/// Insert a live pending entry with an explicit deadline and no waiter.
async fn insert_pending_entry_for_i60b(
    store: &ApprovalStore,
    request: ApprovalRequest,
    deadline: DateTime<Utc>,
) -> (Uuid, watch::Receiver<Option<ApprovalDecision>>) {
    let id = request.id;
    let (tx, rx) = watch::channel(None);
    {
        let mut entries = store.inner.entries.write().await;
        entries.insert(
            id,
            Entry {
                request,
                decision: None,
                decided_at: None,
                deadline,
                deciding: new_deciding(),
                tx,
            },
        );
    }
    (id, rx)
}

/// I60-B regression: a late approve/deny on an expired request must be a
/// distinct `Expired` error (HTTP 410), not the already-decided 409 that
/// makes the UI read back a `Pending` winner. Nothing is stamped, nothing
/// is committed and no watch decision is published.
#[tokio::test]
async fn expired_decide_reports_expired_without_stamping_or_committing() {
    let recorder = Arc::new(RecordingPersistence::default());
    let store = ApprovalStore::with_persistence(
        Duration::from_secs(30),
        DEFAULT_MAX_PENDING,
        recorder.clone(),
    );
    let (id, mut rx) = insert_pending_entry_for_i60b(
        &store,
        make_request(),
        Utc::now() - chrono::Duration::seconds(1),
    )
    .await;

    let result = store.decide(id, approved()).await;
    assert!(
        matches!(result, Err(ApprovalError::Expired(expired_id)) if expired_id == id),
        "expiry must be its own error variant, not AlreadyDecided: {result:?}"
    );
    assert!(
        recorder.decisions.lock().await.is_empty(),
        "an expired request must never reach record_decision"
    );
    assert!(matches!(
        store.status(id).await.expect("status"),
        ApprovalDecision::Pending
    ));
    {
        let entries = store.inner.entries.read().await;
        let entry = entries.get(&id).expect("expired entry stays in the map");
        assert!(entry.decision.is_none(), "no decision may be stamped");
        assert!(entry.decided_at.is_none(), "no commit time may be stamped");
        assert!(!entry.is_deciding(), "the claim must still be released");
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(50), rx.changed())
            .await
            .is_err(),
        "an expired decide must not announce a decision"
    );
}

/// I60-B regression: with the emergency stop active, an expired request
/// still reports `KillSwitchActivated` (the shared kill-switch 409 body),
/// so the operator's halt latch engages. The gate is read exactly once and
/// no durable commit or stamp happens.
#[tokio::test]
async fn kill_switch_pre_check_beats_expiry_with_single_gate_read() {
    let recorder = Arc::new(RecordingPersistence::default());
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_for_gate = hits.clone();
    let gate: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(move || {
        hits_for_gate.fetch_add(1, Ordering::SeqCst);
        true
    });
    let store = ApprovalStore::with_commit_gate(
        Duration::from_secs(30),
        DEFAULT_MAX_PENDING,
        recorder.clone(),
        Some(gate),
    );
    let (id, _rx) = insert_pending_entry_for_i60b(
        &store,
        make_request(),
        Utc::now() - chrono::Duration::seconds(1),
    )
    .await;

    let result = store.decide(id, approved()).await;
    assert!(
        matches!(result, Err(ApprovalError::KillSwitchActivated)),
        "the stop outranks expiry: {result:?}"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "the commit gate must still be read exactly once per decide"
    );
    assert!(
        recorder.decisions.lock().await.is_empty(),
        "a stopped request must never reach record_decision"
    );
    assert!(matches!(
        store.status(id).await.expect("status"),
        ApprovalDecision::Pending
    ));
}

#[tokio::test]
async fn decide_after_deadline_on_already_approved_returns_already_decided_not_expired() {
    let store = ApprovalStore::new(Duration::from_secs(30));
    let (id, _rx) = insert_pending_entry_for_i60b(
        &store,
        make_request(),
        Utc::now() + chrono::Duration::seconds(30),
    )
    .await;
    store
        .decide(id, approved())
        .await
        .expect("initial approval succeeds");

    // Move the entry's deadline into the past while keeping the decided
    // entry within its retention window.
    {
        let mut entries = store.inner.entries.write().await;
        let entry = entries.get_mut(&id).expect("entry retained");
        entry.deadline = Utc::now() - chrono::Duration::seconds(5);
    }

    let err = store
        .decide(id, approved())
        .await
        .expect_err("second decide must fail");
    assert!(
        matches!(err, ApprovalError::AlreadyDecided(got) if got == id),
        "already-approved entry past deadline must return AlreadyDecided (409), got: {err:?}"
    );
}
