use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use uuid::Uuid;

use super::*;
use crate::policy::ApprovalDecision;

/// I36-C (a): the warning/error classification is a fixed vocabulary
/// derived from the variant alone. Payload-bearing ids, DB URLs, SQL text
/// and upstream messages must never reach a log through `category()`.
#[test]
fn approval_error_category_is_fixed_vocabulary() {
    let id = Uuid::new_v4();
    let id_text = id.to_string();
    let cases: Vec<(ApprovalError, &str)> = vec![
        (ApprovalError::NotFound(id), "NotFound"),
        (ApprovalError::AlreadyDecided(id), "AlreadyDecided"),
        (ApprovalError::Expired(id), "Expired"),
        (ApprovalError::KillSwitchActivated, "KillSwitchActivated"),
        (ApprovalError::QueueFull, "QueueFull"),
        (ApprovalError::Persistence, "Persistence"),
    ];
    for (error, expected) in cases {
        let category = error.category();
        assert_eq!(category, expected);
        assert!(
            category.chars().all(|c| c.is_ascii_alphanumeric()),
            "category must be a fixed identifier: {category}"
        );
        assert!(!category.contains(id_text.as_str()));
        assert!(!category.to_ascii_lowercase().contains("postgres"));
        assert!(!category.contains("SELECT"));
    }
}

/// Decide as soon as the waiter has registered the request.

#[tokio::test]
async fn approve_completes_waiter() {
    let store = ApprovalStore::new(Duration::from_secs(5));
    let request = make_request();
    let id = request.id;

    let store_for_waiter = store.clone();
    let waiter = tokio::spawn(async move { store_for_waiter.request(request).await });
    decide_after_registration(&store, id, approved()).await;

    let decision = waiter.await.expect("waiter task");
    assert!(matches!(decision, ApprovalDecision::Approved { .. }));
}

#[tokio::test]
async fn deny_completes_waiter() {
    let store = ApprovalStore::new(Duration::from_secs(5));
    let request = make_request();
    let id = request.id;

    let store_for_waiter = store.clone();
    let waiter = tokio::spawn(async move { store_for_waiter.request(request).await });
    decide_after_registration(
        &store,
        id,
        ApprovalDecision::Denied {
            reason: "not allowed".into(),
        },
    )
    .await;

    let decision = waiter.await.expect("waiter task");
    match decision {
        ApprovalDecision::Denied { reason } => assert_eq!(reason, "not allowed"),
        other => panic!("expected denial, got {other:?}"),
    }
}

#[tokio::test]
async fn request_expires_after_timeout() {
    let store = ApprovalStore::new(Duration::from_millis(100));
    let decision = store.request(make_request()).await;
    assert!(matches!(decision, ApprovalDecision::Expired));
}

#[tokio::test]
async fn status_tracks_pending_and_decided() {
    let store = ApprovalStore::new(Duration::from_secs(5));
    let request = make_request();
    let id = request.id;

    let store_for_waiter = store.clone();
    let waiter = tokio::spawn(async move { store_for_waiter.request(request).await });

    // Wait for registration, then inspect status.
    for _ in 0..200 {
        if !store.list_pending().await.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(matches!(
        store.status(id).await.expect("status"),
        ApprovalDecision::Pending
    ));

    store.decide(id, approved()).await.expect("decide");
    assert!(matches!(
        store.status(id).await.expect("status"),
        ApprovalDecision::Approved { .. }
    ));

    let _ = waiter.await.expect("waiter task");
}

#[tokio::test]
async fn double_decision_and_unknown_id_error() {
    let store = ApprovalStore::new(Duration::from_secs(5));
    let request = make_request();
    let id = request.id;

    let store_for_waiter = store.clone();
    let waiter = tokio::spawn(async move { store_for_waiter.request(request).await });
    decide_after_registration(&store, id, approved()).await;

    assert!(matches!(
        store.decide(id, approved()).await,
        Err(ApprovalError::AlreadyDecided(_))
    ));
    assert!(matches!(
        store.status(Uuid::new_v4()).await,
        Err(ApprovalError::NotFound(_))
    ));

    let _ = waiter.await.expect("waiter task");
}

#[tokio::test]
async fn saturated_queue_denies_new_requests() {
    // One slot only: the first request waits, the second must fail closed
    // instead of growing the in-memory queue without bound.
    // 期待値を更新: キュー枯渇はポリシー拒否 (Denied) ではなく基盤エラー
    // (ApprovalError::QueueFull) として返す。旧 request() の Denied 互換は
    // queue_full_is_reported_as_denied_by_legacy_request で確認する。
    let store = ApprovalStore::with_max_pending(Duration::from_secs(5), 1);
    let first = make_request();
    let first_id = first.id;
    let store_for_waiter = store.clone();
    let waiter = tokio::spawn(async move { store_for_waiter.request(first).await });
    // Wait until the first request is registered as pending. `status`
    // returns NotFound until the spawned task inserts the entry.
    loop {
        if matches!(store.status(first_id).await, Ok(ApprovalDecision::Pending)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let second = store.try_request(make_request()).await;
    assert!(
        matches!(second, Err(ApprovalError::QueueFull)),
        "unexpected: {second:?}"
    );

    store.decide(first_id, approved()).await.expect("decide");
    let _ = waiter.await.expect("waiter task");
}

#[tokio::test]
async fn queue_full_is_reported_as_denied_by_legacy_request() {
    // request() の公開シグネチャと既存クライアント互換のため、枯渇時は
    // 従来どおり Denied { reason: QUEUE_FULL_REASON } を返す。
    let store = ApprovalStore::with_max_pending(Duration::from_secs(5), 1);
    let first = make_request();
    let first_id = first.id;
    let store_for_waiter = store.clone();
    let waiter = tokio::spawn(async move { store_for_waiter.request(first).await });
    loop {
        if matches!(store.status(first_id).await, Ok(ApprovalDecision::Pending)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let second = store.request(make_request()).await;
    assert!(
        matches!(&second, ApprovalDecision::Denied { reason } if reason == QUEUE_FULL_REASON),
        "unexpected: {second:?}"
    );

    store.decide(first_id, approved()).await.expect("decide");
    let _ = waiter.await.expect("waiter task");
}

#[tokio::test]
async fn expired_pending_entries_do_not_exhaust_the_queue() {
    // Regression: an abandoned waiter leaves a pending entry behind. Once
    // its deadline passes, prune() must reclaim the slot so a new request
    // is not rejected with QueueFull.
    let store = ApprovalStore::with_max_pending(Duration::from_millis(50), 1);
    let first = make_request();
    let first_id = first.id;
    let store_for_waiter = store.clone();
    let waiter = tokio::spawn(async move { store_for_waiter.request(first).await });

    loop {
        if matches!(store.status(first_id).await, Ok(ApprovalDecision::Pending)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // Simulate the abandoned waiter: drop the task before its timeout
    // fires, leaving the entry pending with no live decision path.
    waiter.abort();
    let _ = waiter.await;

    // Let the stale entry's deadline pass. No periodic task exists, so it
    // is still pending until the next request triggers prune().
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(matches!(
        store.status(first_id).await,
        Ok(ApprovalDecision::Pending)
    ));

    // The new request must be enqueued (and then follow the normal expiry
    // path), not rejected as QueueFull.
    let second = store.try_request(make_request()).await;
    assert!(
        matches!(second, Ok(ApprovalDecision::Expired)),
        "stale pending entry must not occupy the only slot: {second:?}"
    );
    // The abandoned entry was actually removed by prune(), not just
    // bypassed by an off-by-one in the capacity check.
    assert!(matches!(
        store.status(first_id).await,
        Err(ApprovalError::NotFound(_))
    ));
}

#[tokio::test]
async fn duplicate_id_does_not_hijack_a_pending_request() {
    let store = ApprovalStore::new(Duration::from_secs(5));
    let first = make_request();
    let id = first.id;
    let store_for_waiter = store.clone();
    let waiter = tokio::spawn(async move { store_for_waiter.request(first).await });

    loop {
        if matches!(store.status(id).await, Ok(ApprovalDecision::Pending)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // A second caller reusing the id must not overwrite the pending entry.
    let mut duplicate = make_request();
    duplicate.id = id;
    let decision = store.request(duplicate).await;
    assert!(
        matches!(&decision, ApprovalDecision::Denied { reason } if reason == "duplicate approval id"),
        "unexpected: {decision:?}"
    );
    // The original request is still pending and the operator can decide it.
    assert!(matches!(
        store.status(id).await.expect("status"),
        ApprovalDecision::Pending
    ));
    store.decide(id, approved()).await.expect("decide");
    let _ = waiter.await.expect("waiter task");
}

#[test]
fn timeout_accessor_and_max_deadline_use_the_configured_window() {
    let store = ApprovalStore::new(Duration::from_secs(7));
    assert_eq!(store.timeout(), Duration::from_secs(7));

    let now = Utc::now();
    assert_eq!(store.max_deadline(now), now + chrono::Duration::seconds(7));
}

/// A caller-supplied `expires_at` far in the future must never extend the
/// wait past the configured timeout. The HTTP layer now clamps the value
/// before storing it; this guards the store-level cap that still applies
/// to every other transport (in-process callers included).
#[tokio::test]
async fn caller_expires_at_cannot_extend_the_configured_timeout() {
    let store = ApprovalStore::new(Duration::from_millis(100));
    let now = Utc::now();
    let mut request = make_request();
    request.expires_at = now + chrono::Duration::seconds(3600);
    let id = request.id;

    let store_for_waiter = store.clone();
    let waiter = tokio::spawn(async move { store_for_waiter.request(request).await });

    loop {
        if store.status(id).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(store.max_deadline(now) < now + chrono::Duration::seconds(3600));

    let started = std::time::Instant::now();
    assert!(matches!(
        waiter.await.expect("waiter task"),
        ApprovalDecision::Expired
    ));
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "deadline must follow the configured timeout, not the caller hint"
    );
}

/// I23-E: an abandoned pending entry whose deadline has passed must not be
/// reported by `list_pending()` (and therefore must not inflate the
/// `/metrics` pending gauge). The entry is still present in the store until
/// the next `try_request()` calls `prune()`, which is why `status()` still
/// sees `Pending` here.
#[tokio::test]
async fn list_pending_hides_entries_past_their_deadline() {
    let store = ApprovalStore::with_max_pending(Duration::from_secs(60), 10);
    let active = make_request();
    let stale = make_request();
    let (active_tx, _active_rx) = watch::channel(None);
    let (stale_tx, _stale_rx) = watch::channel(None);
    let now = Utc::now();

    {
        let mut entries = store.inner.entries.write().await;
        entries.insert(
            active.id,
            Entry {
                request: active.clone(),
                decision: None,
                decided_at: None,
                deadline: now + chrono::Duration::seconds(30),
                deciding: new_deciding(),
                tx: active_tx,
            },
        );
        entries.insert(
            stale.id,
            Entry {
                request: stale.clone(),
                decision: None,
                decided_at: None,
                deadline: now - chrono::Duration::seconds(1),
                deciding: new_deciding(),
                tx: stale_tx,
            },
        );
    }

    let pending = store.list_pending().await;
    assert_eq!(pending.len(), 1, "only the live request is outstanding");
    assert_eq!(pending[0].id, active.id);
    assert!(matches!(
        store
            .status(stale.id)
            .await
            .expect("stale entry is still stored"),
        ApprovalDecision::Pending
    ));
}

// ---- I29-A persistence seam regression tests -------------------------

#[tokio::test]
async fn noop_persistence_is_a_no_op() {
    let noop = NoopPersistence;
    let request = make_request();
    noop.record_request(&request, Utc::now())
        .await
        .expect("noop record_request succeeds");
    noop.record_decision(request.id, &approved(), Utc::now())
        .await
        .expect("noop record_decision succeeds");
    let pending = noop.load_pending().await.expect("noop load_pending");
    assert!(
        pending.is_empty(),
        "noop backend reports no durable pending requests"
    );
    noop.mark_expired(request.id, Utc::now())
        .await
        .expect("noop mark_expired succeeds");
}

/// `with_persistence(NoopPersistence)` must be behaviorally identical to
/// the legacy constructors: same registration, decision and waiter result.
#[tokio::test]
async fn noop_persistence_matches_default_behavior() {
    let timeout = Duration::from_secs(5);
    let default_store = ApprovalStore::new(timeout);
    let noop_store =
        ApprovalStore::with_persistence(timeout, DEFAULT_MAX_PENDING, Arc::new(NoopPersistence));

    let request = make_request();
    let id = request.id;
    let noop_request = request.clone();
    let default_waiter = {
        let store = default_store.clone();
        tokio::spawn(async move { store.request(request).await })
    };
    let noop_waiter = {
        let store = noop_store.clone();
        tokio::spawn(async move { store.request(noop_request).await })
    };

    for _ in 0..200 {
        if default_store.status(id).await.is_ok() && noop_store.status(id).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(matches!(
        default_store.status(id).await,
        Ok(ApprovalDecision::Pending)
    ));
    assert!(matches!(
        noop_store.status(id).await,
        Ok(ApprovalDecision::Pending)
    ));

    noop_store
        .decide(id, approved())
        .await
        .expect("noop decide");
    default_store
        .decide(id, approved())
        .await
        .expect("default decide");

    assert!(matches!(
        default_waiter.await.expect("default waiter"),
        ApprovalDecision::Approved { .. }
    ));
    assert!(matches!(
        noop_waiter.await.expect("noop waiter"),
        ApprovalDecision::Approved { .. }
    ));
}

/// Test double proving the seam hooks actually fire without any I/O.

#[tokio::test]
async fn persistence_hooks_record_request_and_decision() {
    let recorder = Arc::new(RecordingPersistence::default());
    let store = ApprovalStore::with_persistence(
        Duration::from_secs(5),
        DEFAULT_MAX_PENDING,
        recorder.clone(),
    );

    let request = make_request();
    let id = request.id;
    let store_for_waiter = store.clone();
    let waiter = tokio::spawn(async move { store_for_waiter.request(request).await });
    decide_after_registration(&store, id, approved()).await;
    let decision = waiter.await.expect("waiter");
    assert!(matches!(decision, ApprovalDecision::Approved { .. }));

    assert_eq!(*recorder.requests.lock().await, vec![id]);
    assert_eq!(*recorder.decisions.lock().await, vec![id]);
    assert!(recorder.expired.lock().await.is_empty());
}

#[tokio::test]
async fn persistence_hook_records_timeout_as_expired() {
    let recorder = Arc::new(RecordingPersistence::default());
    let store = ApprovalStore::with_persistence(
        Duration::from_millis(50),
        DEFAULT_MAX_PENDING,
        recorder.clone(),
    );

    let request = make_request();
    let id = request.id;
    assert!(matches!(
        store.request(request).await,
        ApprovalDecision::Expired
    ));
    assert_eq!(*recorder.expired.lock().await, vec![id]);
    assert!(recorder.decisions.lock().await.is_empty());
}
