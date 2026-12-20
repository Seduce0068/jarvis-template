use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::*;
use crate::policy::{ApprovalDecision, ApprovalRequest};

/// Lost-ack double: `mark_expired` reports `AlreadyDecided` (a concurrent
/// decider committed) while no watch notification is ever sent, and
/// `load_decision` reports the configured durable state. No I/O and no
/// watch send: exactly the shape that used to split DB=decided from
/// waiter=Expired.
#[derive(Debug)]
struct LostAckPersistence {
    committed: Option<ApprovalDecision>,
    fail_load: bool,
    load_calls: AtomicUsize,
}

#[async_trait::async_trait]
impl ApprovalPersistence for LostAckPersistence {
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
        self.load_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_load {
            Err(ApprovalError::Persistence)
        } else {
            Ok(self.committed.clone())
        }
    }

    async fn mark_expired(
        &self,
        id: Uuid,
        _expired_at: DateTime<Utc>,
    ) -> Result<(), ApprovalError> {
        Err(ApprovalError::AlreadyDecided(id))
    }
}

/// The regression: an expiry CAS loss with no watch notification must be
/// resolved from the durable decision, overwriting both the provisional
/// in-memory `Expired` and the waiter's return value.
#[tokio::test]
async fn lost_expiry_cas_rereads_durable_decision() {
    let committed = approved();
    let persistence = Arc::new(LostAckPersistence {
        committed: Some(committed.clone()),
        fail_load: false,
        load_calls: AtomicUsize::new(0),
    });
    let store = ApprovalStore::with_persistence(
        Duration::from_millis(30),
        DEFAULT_MAX_PENDING,
        persistence.clone(),
    );
    let request = make_request();
    let id = request.id;

    let decision = store.request(request).await;
    assert_eq!(
        decision, committed,
        "the durable decision must win over the provisional Expired"
    );
    assert_eq!(persistence.load_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        store.status(id).await.expect("status"),
        committed,
        "the in-memory entry must be reconciled with the durable decision"
    );
}

/// Fail-safe: no committed durable row (or a re-read outage) keeps the
/// legacy `Expired` fallback; the seam never fabricates a decision the
/// database does not have.
#[tokio::test]
async fn lost_expiry_cas_without_durable_decision_stays_expired() {
    let cases: [(Option<ApprovalDecision>, bool); 2] = [(None, false), (None, true)];
    for (committed, fail_load) in cases {
        let persistence = Arc::new(LostAckPersistence {
            committed,
            fail_load,
            load_calls: AtomicUsize::new(0),
        });
        let store = ApprovalStore::with_persistence(
            Duration::from_millis(30),
            DEFAULT_MAX_PENDING,
            persistence.clone(),
        );
        let decision = store.request(make_request()).await;
        assert!(
            matches!(decision, ApprovalDecision::Expired),
            "no authoritative row must leave the waiter Expired: {decision:?}"
        );
        assert_eq!(persistence.load_calls.load(Ordering::SeqCst), 1);
    }
}

// ---- I40-A (b)/(c) parallel re-read + authoritative decision time ------

/// Lost-expiry-CAS mock: `mark_expired` always reports `AlreadyDecided`,
/// `load_decision_with_time` records when it was called and can block on a
/// oneshot to simulate DB latency. No database and no watch notification.
#[derive(Debug)]
struct RereadDecisionPersistence {
    committed: LoadedDecision,
    started: Arc<AtomicBool>,
    gate: tokio::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
}

#[async_trait::async_trait]
impl ApprovalPersistence for RereadDecisionPersistence {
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
        Ok(Some(self.committed.decision.clone()))
    }

    async fn load_decision_with_time(
        &self,
        _id: Uuid,
    ) -> Result<Option<LoadedDecision>, ApprovalError> {
        self.started.store(true, Ordering::SeqCst);
        if let Some(rx) = self.gate.lock().await.take() {
            let _ = rx.await;
        }
        Ok(Some(self.committed.clone()))
    }

    async fn mark_expired(
        &self,
        id: Uuid,
        _expired_at: DateTime<Utc>,
    ) -> Result<(), ApprovalError> {
        Err(ApprovalError::AlreadyDecided(id))
    }
}

/// I40-A (b): the durable re-read must start in parallel with the grace
/// window, not after it, so the post-deadline wait is
/// `max(grace, DB RTT)` instead of `grace + DB RTT × 3`.
#[tokio::test]
async fn lost_expiry_cas_reread_starts_in_parallel_with_grace() {
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let committed = LoadedDecision {
        decision: approved(),
        decided_at: Utc::now(),
    };
    let started = Arc::new(AtomicBool::new(false));
    let persistence = Arc::new(RereadDecisionPersistence {
        committed: committed.clone(),
        started: started.clone(),
        gate: tokio::sync::Mutex::new(Some(release_rx)),
    });
    let store = ApprovalStore::with_persistence(
        Duration::from_millis(40),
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

    // Well inside the 100ms grace the re-read must already be running.
    tokio::time::sleep(Duration::from_millis(70)).await;
    assert!(
        started.load(Ordering::SeqCst),
        "durable re-read must start in parallel with the grace, not after it"
    );
    assert!(
        !waiter.is_finished(),
        "the waiter must await the authoritative re-read, not expire early"
    );

    release_tx.send(()).expect("release re-read");
    let decision = tokio::time::timeout(Duration::from_secs(1), waiter)
        .await
        .expect("waiter completes")
        .expect("waiter task");
    assert_eq!(decision, committed.decision);
}

/// I40-A (c): the authoritative `decided_at` from the durable row must be
/// copied into the in-memory entry; the local timeout instant must not
/// overwrite it (prune retention depends on the real decision time).
#[tokio::test]
async fn lost_expiry_cas_uses_authoritative_decided_at() {
    let authoritative_at = Utc::now() - chrono::Duration::seconds(30);
    let committed = LoadedDecision {
        decision: approved(),
        decided_at: authoritative_at,
    };
    let persistence = Arc::new(RereadDecisionPersistence {
        committed: committed.clone(),
        started: Arc::new(AtomicBool::new(false)),
        gate: tokio::sync::Mutex::new(None),
    });
    let store = ApprovalStore::with_persistence(
        Duration::from_millis(40),
        DEFAULT_MAX_PENDING,
        persistence,
    );
    let request = make_request();
    let id = request.id;

    assert_eq!(store.request(request).await, committed.decision);
    let entries = store.inner.entries.read().await;
    let entry = entries.get(&id).expect("entry survives reconciliation");
    assert_eq!(
        entry.decided_at,
        Some(authoritative_at),
        "DB commit time must win over the local timeout instant"
    );
}

// ---- I42-A (a)/(b) bounded durable re-read after a lost expiry CAS ------

/// I42-A (a): an immediately failing durable re-read must NOT resolve the
/// waiter to `Expired` before the grace window is up. A late watch
/// notification carrying the concurrently committed decision (published
/// after the transient DB error) must still be adopted, so DB=decided and
/// waiter=Expired cannot split brain. No real DB, no `decide` preconditions:
/// the watch send is injected directly into the entry's sender.
#[tokio::test]
async fn lost_expiry_cas_reread_error_then_late_watch_wins() {
    #[derive(Debug)]
    struct FailingRereadPersistence {
        load_started: Arc<AtomicBool>,
        load_calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl ApprovalPersistence for FailingRereadPersistence {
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

        async fn load_decision_with_time(
            &self,
            _id: Uuid,
        ) -> Result<Option<LoadedDecision>, ApprovalError> {
            self.load_started.store(true, Ordering::SeqCst);
            self.load_calls.fetch_add(1, Ordering::SeqCst);
            // Transient DB error resolved immediately after the CAS loss.
            Err(ApprovalError::Persistence)
        }

        async fn mark_expired(
            &self,
            id: Uuid,
            _expired_at: DateTime<Utc>,
        ) -> Result<(), ApprovalError> {
            Err(ApprovalError::AlreadyDecided(id))
        }
    }

    let load_started = Arc::new(AtomicBool::new(false));
    let persistence = Arc::new(FailingRereadPersistence {
        load_started: load_started.clone(),
        load_calls: AtomicUsize::new(0),
    });
    let store = ApprovalStore::with_persistence(
        Duration::from_millis(30),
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

    // Wait until the durable re-read has failed, proving the recovery path
    // is now re-checking the watch inside the grace window.
    for _ in 0..200 {
        if load_started.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        load_started.load(Ordering::SeqCst),
        "the durable re-read must have failed before the watch decision arrives"
    );
    assert!(
        !waiter.is_finished(),
        "a non-authoritative durable error must not expire the waiter early"
    );

    // Simulate a concurrent decider publishing slightly later. Injecting
    // directly into the watch sender avoids `decide`'s `AlreadyDecided`
    // precondition: after a lost expiry CAS the entry stays Pending until
    // the authoritative re-read resolves, so a real `decide` past the
    // deadline would still be rejected.
    let decision = approved();
    {
        let mut entries = store.inner.entries.write().await;
        let entry = entries
            .get_mut(&id)
            .expect("entry survives until recovery resolves");
        let _ = entry.tx.send(Some(decision.clone()));
    }

    let result = tokio::time::timeout(Duration::from_secs(2), waiter)
        .await
        .expect("waiter completes")
        .expect("waiter task");
    assert_eq!(
        result, decision,
        "a late watch decision must beat the non-authoritative durable error"
    );
    assert_eq!(persistence.load_calls.load(Ordering::SeqCst), 1);
}

/// I45-C (a): when the grace sleep fires at the same instant a concurrent
/// durable commit publishes its decision on the watch, the waiter must adopt
/// that decision instead of expiring (DB=Approved / waiter=Expired split
/// brain). The re-read is gated so `durable_fallback` stays `None` and the
/// only rescue path is the final watch re-check inside the Grace arm, which
/// is reached after the sleep. No real DB and no `decide` preconditions:
/// the watch send is injected directly into the entry's sender, exactly as
/// in the I42-A (a) regression.
#[tokio::test]
async fn grace_deadline_late_watch_beats_expired() {
    #[derive(Debug)]
    struct GatedRereadPersistence {
        started: Arc<AtomicBool>,
        gate: tokio::sync::Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    }

    #[async_trait::async_trait]
    impl ApprovalPersistence for GatedRereadPersistence {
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

        async fn load_decision_with_time(
            &self,
            _id: Uuid,
        ) -> Result<Option<LoadedDecision>, ApprovalError> {
            self.started.store(true, Ordering::SeqCst);
            if let Some(rx) = self.gate.lock().await.take() {
                let _ = rx.await;
            }
            // Non-authoritative: the durable re-read itself carries no
            // decision, so only the watch can rescue the waiter.
            Ok(None)
        }

        async fn mark_expired(
            &self,
            id: Uuid,
            _expired_at: DateTime<Utc>,
        ) -> Result<(), ApprovalError> {
            Err(ApprovalError::AlreadyDecided(id))
        }
    }

    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let started = Arc::new(AtomicBool::new(false));
    let persistence = Arc::new(GatedRereadPersistence {
        started: started.clone(),
        gate: tokio::sync::Mutex::new(Some(release_rx)),
    });
    let store = ApprovalStore::with_persistence(
        Duration::from_millis(30),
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

    // Wait until the lost-CAS recovery has started the gated re-read.
    for _ in 0..200 {
        if started.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        started.load(Ordering::SeqCst),
        "the durable re-read must have started"
    );

    // Let the grace deadline fire while the re-read is still blocked. The
    // waiter is now inside the Grace arm's final bounded wait; publishing
    // the decision here is the deadline-boundary race that used to resolve
    // to `Expired` without ever looking at the watch again.
    tokio::time::sleep(RECOVERY_GRACE + Duration::from_millis(70)).await;
    assert!(
        !waiter.is_finished(),
        "the waiter must still be waiting on the gated re-read"
    );

    let decision = approved();
    {
        let mut entries = store.inner.entries.write().await;
        let entry = entries
            .get_mut(&id)
            .expect("entry survives until recovery resolves");
        let _ = entry.tx.send(Some(decision.clone()));
    }
    let _ = release_tx.send(());

    let result = tokio::time::timeout(Duration::from_secs(2), waiter)
        .await
        .expect("waiter completes")
        .expect("waiter task");
    assert_eq!(
        result, decision,
        "a watch decision published at the grace boundary must beat Expired"
    );
}

/// I42-A (b): a durable re-read that never resolves (stalled DB RTT) must
/// be cut off by the timeout wrapper, converging to `Expired` instead of
/// waiting forever. The sender is deliberately kept alive, so the gate
/// future stays pending for the whole test.
#[tokio::test]
async fn lost_expiry_cas_reread_timeout_falls_back_to_expired() {
    let (_release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let committed = LoadedDecision {
        decision: approved(),
        decided_at: Utc::now(),
    };
    let started = Arc::new(AtomicBool::new(false));
    let persistence = Arc::new(RereadDecisionPersistence {
        committed,
        started: started.clone(),
        gate: tokio::sync::Mutex::new(Some(release_rx)),
    });
    let store = ApprovalStore::with_persistence(
        Duration::from_millis(30),
        DEFAULT_MAX_PENDING,
        persistence,
    );

    // Without the timeout wrapper the re-read gate never opens, so this
    // outer timeout would fire and fail the test. With the bound in place
    // the waiter returns Expired after grace + one bounded re-read wait.
    let decision = tokio::time::timeout(Duration::from_secs(1), store.request(make_request()))
        .await
        .expect("waiter must be bounded by the re-read timeout");
    assert!(
        matches!(decision, ApprovalDecision::Expired),
        "a timed-out re-read must converge to Expired: {decision:?}"
    );
    assert!(
        started.load(Ordering::SeqCst),
        "the parallel durable re-read must have started"
    );
}

// ---- I43-B (a)/(b) durable expiry regressions (mock, no real DB) -------

/// Mock that fails the first N `mark_expired` calls with the dedicated
/// `ApprovalError::Persistence` (HTTP 503 class), then commits. No DB.
#[derive(Debug, Default)]
struct FlakyExpiryPersistence {
    fail_remaining: AtomicUsize,
    mark_calls: AtomicUsize,
    expired: tokio::sync::Mutex<Vec<Uuid>>,
}

#[async_trait::async_trait]
impl ApprovalPersistence for FlakyExpiryPersistence {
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
        self.mark_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_remaining.load(Ordering::SeqCst) > 0 {
            self.fail_remaining.fetch_sub(1, Ordering::SeqCst);
            return Err(ApprovalError::Persistence);
        }
        self.expired.lock().await.push(id);
        Ok(())
    }
}

/// I43-B (a): a failed durable expiry must not stamp the in-memory entry as
/// decided. The waiter still gets `Expired` (legacy contract), but the entry
/// stays Pending so the next `prune` retries the audit write instead of
/// dropping the entry via the `is_expired` branch.
#[tokio::test]
async fn failed_expiry_commit_keeps_entry_pending_for_prune_retry() {
    let persistence = Arc::new(FlakyExpiryPersistence {
        fail_remaining: AtomicUsize::new(1),
        ..Default::default()
    });
    let store = ApprovalStore::with_persistence(
        Duration::from_millis(500),
        DEFAULT_MAX_PENDING,
        persistence.clone(),
    );
    let mut request = make_request();
    request.expires_at = Utc::now() + chrono::Duration::milliseconds(30);
    let id = request.id;

    assert!(
        matches!(store.request(request).await, ApprovalDecision::Expired),
        "the caller still receives Expired when the audit write fails"
    );
    assert_eq!(persistence.mark_calls.load(Ordering::SeqCst), 1);
    assert!(
        matches!(store.status(id).await, Ok(ApprovalDecision::Pending)),
        "a failed audit write must leave the in-memory entry Pending"
    );

    // A fresh request triggers `prune` at the head of `try_request`.
    let next = make_request();
    let next_id = next.id;
    let store_for_waiter = store.clone();
    let waiter = tokio::spawn(async move { store_for_waiter.request(next).await });
    decide_after_registration(&store, next_id, approved()).await;
    assert!(matches!(
        waiter.await.expect("waiter task"),
        ApprovalDecision::Approved { .. }
    ));

    assert_eq!(
        persistence.mark_calls.load(Ordering::SeqCst),
        2,
        "prune must retry mark_expired for the still-pending entry"
    );
    assert_eq!(
        *persistence.expired.lock().await,
        vec![id],
        "the audit write must succeed on the retry"
    );
    assert!(
        matches!(store.status(id).await, Err(ApprovalError::NotFound(_))),
        "the entry is evicted only after the commit succeeded"
    );
}

/// Ghost-entry double: `mark_expired` reports `AlreadyDecided` (a concurrent
/// settlement won the CAS) while `load_decision_with_time` returns the
/// authoritative decision. No database and no implicit watch send.
#[derive(Debug)]
struct GhostPrunePersistence {
    committed: LoadedDecision,
    reread_calls: AtomicUsize,
}

#[async_trait::async_trait]
impl ApprovalPersistence for GhostPrunePersistence {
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
        Ok(Some(self.committed.decision.clone()))
    }

    async fn load_decision_with_time(
        &self,
        _id: Uuid,
    ) -> Result<Option<LoadedDecision>, ApprovalError> {
        self.reread_calls.fetch_add(1, Ordering::SeqCst);
        Ok(Some(self.committed.clone()))
    }

    async fn mark_expired(
        &self,
        id: Uuid,
        _expired_at: DateTime<Utc>,
    ) -> Result<(), ApprovalError> {
        Err(ApprovalError::AlreadyDecided(id))
    }
}

/// I43-B (b): `prune` must treat `AlreadyDecided` as success, reflect the
/// authoritative decision into memory and evict the ghost instead of
/// retaining it forever (aligning with reconcile and timeout).
#[tokio::test]
async fn prune_evicts_ghost_on_already_decided_and_adopts_authoritative_decision() {
    let committed = LoadedDecision {
        decision: approved(),
        decided_at: Utc::now() - chrono::Duration::seconds(5),
    };
    let persistence = Arc::new(GhostPrunePersistence {
        committed: committed.clone(),
        reread_calls: AtomicUsize::new(0),
    });
    let store = ApprovalStore::with_persistence(
        Duration::from_millis(500),
        DEFAULT_MAX_PENDING,
        persistence.clone(),
    );

    // Install a pending entry whose deadline has passed but whose waiter
    // never ran the timeout path: exactly the ghost `prune` must settle.
    let ghost = make_request();
    let id = ghost.id;
    let (tx, rx) = watch::channel(None);
    {
        let mut entries = store.inner.entries.write().await;
        entries.insert(
            id,
            Entry {
                request: ghost,
                decision: None,
                decided_at: None,
                deadline: Utc::now() - chrono::Duration::seconds(1),
                deciding: new_deciding(),
                tx,
            },
        );
    }

    // A fresh request triggers `prune`; its own waiter is decided at once.
    let next = make_request();
    let next_id = next.id;
    let store_for_waiter = store.clone();
    let waiter = tokio::spawn(async move { store_for_waiter.request(next).await });
    decide_after_registration(&store, next_id, approved()).await;
    assert!(matches!(
        waiter.await.expect("waiter task"),
        ApprovalDecision::Approved { .. }
    ));

    assert_eq!(persistence.reread_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        rx.borrow().as_ref(),
        Some(&committed.decision),
        "prune must publish the authoritative decision before evicting"
    );
    assert!(
        matches!(store.status(id).await, Err(ApprovalError::NotFound(_))),
        "the ghost entry must be evicted, not retained forever"
    );
}

// ---- R4-C: RAII deciding claim / cancelled-decide recovery -------------
