use super::outbox_fakes::*;
use super::*;
use serde_json::json;

#[tokio::test]
async fn qdrant_failure_queues_memory_in_outbox() {
    let memory = entry_with_expiry(None);
    let outbox = MemoryOutbox::default();
    let sink = ScriptedSink::new(vec![false]);

    let err = store_memory_with_sinks(&memory, &sink, &outbox)
        .await
        .expect_err("an injected Qdrant failure must surface");
    assert!(format!("{err:#}").contains("injected Qdrant upsert failure"));

    let queued = outbox.list(10).await.expect("list outbox");
    assert_eq!(queued.len(), 1, "the failed upsert must be queued");
    assert_eq!(queued[0].id, memory.id);
    assert_eq!(queued[0].content, memory.content);
    assert_eq!(queued[0].metadata, memory.metadata);
}

#[tokio::test]
async fn outbox_record_failure_still_returns_downcastable_qdrant_error() {
    // R2 (C66-R2-01): a Qdrant failure whose outbox enqueue also fails must
    // keep `ContextError::Qdrant` in the returned anyhow chain, because the
    // http/grpc layers classify by downcasting. Losing it would relabel the
    // incident as `other`. Only the returned error is inspected here — no
    // dynamic log capture, so the check is deterministic.
    struct QdrantIdentitySink;

    #[async_trait::async_trait]
    impl VectorSink for QdrantIdentitySink {
        async fn upsert(&self, _memory: &MemoryEntry) -> Result<()> {
            // Same error the production `QdrantVectorSink` yields via
            // `discard_qdrant_error`.
            let err: anyhow::Error =
                crate::error::ContextError::qdrant(crate::error::QdrantErrorKind::FAILED).into();
            Err(err)
        }
    }

    /// Outbox whose `record` always fails; remaining seams are no-ops.
    struct FailingRecordOutbox;

    #[async_trait::async_trait]
    impl PendingStore for FailingRecordOutbox {
        async fn record(&self, _memory: &MemoryEntry, _embedding: &[f32]) -> Result<()> {
            anyhow::bail!("injected pending_embeddings enqueue failure")
        }
        async fn list(&self, _limit: usize) -> Result<Vec<PendingEmbedding>> {
            Ok(Vec::new())
        }
        async fn remove(&self, _id: Uuid) -> Result<()> {
            Ok(())
        }
        async fn mark_failed(
            &self,
            _id: Uuid,
            _attempts: i32,
            _next_retry_at: DateTime<Utc>,
        ) -> Result<()> {
            Ok(())
        }
    }

    let err = store_memory_with_sinks(
        &entry_with_expiry(None),
        &QdrantIdentitySink,
        &FailingRecordOutbox,
    )
    .await
    .expect_err("a Qdrant failure must surface even when the enqueue also fails");

    assert!(
        matches!(
            err.downcast_ref::<crate::error::ContextError>(),
            Some(crate::error::ContextError::Qdrant(_))
        ),
        "the original Qdrant error must survive in the anyhow chain"
    );
    assert_eq!(error_kind(&err, ErrorKind::Persistence), "qdrant");
}

/// C96-R2-01: when BOTH the Qdrant upsert and the outbox enqueue fail, the
/// just-inserted `memories` row has no retry path and must be deleted, while
/// the original Qdrant error stays downcastable. A single failure must
/// leave the row untouched. Mock-based: no live service and no dynamic log
/// capture.
#[tokio::test]
async fn both_sink_failures_delete_orphan_and_keep_qdrant_error() {
    /// Sink that fails with the same downcastable error the production
    /// `QdrantVectorSink` yields via `discard_qdrant_error`.
    struct QdrantDowncastSink;

    #[async_trait::async_trait]
    impl VectorSink for QdrantDowncastSink {
        async fn upsert(&self, _memory: &MemoryEntry) -> Result<()> {
            let err: anyhow::Error =
                crate::error::ContextError::qdrant(crate::error::QdrantErrorKind::FAILED).into();
            Err(err)
        }
    }

    /// Outbox with a switchable `record` outcome; other seams are no-ops.
    struct SwitchableOutbox {
        record_fails: bool,
    }

    #[async_trait::async_trait]
    impl PendingStore for SwitchableOutbox {
        async fn record(&self, _memory: &MemoryEntry, _embedding: &[f32]) -> Result<()> {
            if self.record_fails {
                anyhow::bail!("injected pending_embeddings enqueue failure")
            }
            Ok(())
        }
        async fn list(&self, _limit: usize) -> Result<Vec<PendingEmbedding>> {
            Ok(Vec::new())
        }
        async fn remove(&self, _id: Uuid) -> Result<()> {
            Ok(())
        }
        async fn mark_failed(
            &self,
            _id: Uuid,
            _attempts: i32,
            _next_retry_at: DateTime<Utc>,
        ) -> Result<()> {
            Ok(())
        }
    }

    /// In-memory stand-in for the `memories` table: records which ids the
    /// compensating DELETE touches.
    struct RecordingMemoryTable {
        rows: std::sync::Mutex<Vec<Uuid>>,
    }

    #[async_trait::async_trait]
    impl MemoryRowDeleter for RecordingMemoryTable {
        async fn delete_memory(&self, id: Uuid) -> Result<()> {
            self.rows
                .lock()
                .expect("table lock")
                .retain(|row| *row != id);
            Ok(())
        }
    }

    fn assert_qdrant(err: &anyhow::Error) {
        assert!(
            matches!(
                err.downcast_ref::<crate::error::ContextError>(),
                Some(crate::error::ContextError::Qdrant(_))
            ),
            "the original Qdrant error must survive in the anyhow chain"
        );
    }

    // Both failures: the orphan row is deleted, the error stays Qdrant.
    let memory = entry_with_expiry(None);
    let table = RecordingMemoryTable {
        rows: std::sync::Mutex::new(vec![memory.id]),
    };
    let err = store_memory_after_insert(
        &memory,
        &QdrantDowncastSink,
        &SwitchableOutbox { record_fails: true },
        &table,
    )
    .await
    .expect_err("a Qdrant failure must surface even when the enqueue also fails");
    assert_qdrant(&err);
    assert!(
        table.rows.lock().expect("table lock").is_empty(),
        "the orphan row must be deleted when both sinks fail"
    );

    // Only the Qdrant fails (outbox recorded): keep the row for reconcile.
    let memory = entry_with_expiry(None);
    let table = RecordingMemoryTable {
        rows: std::sync::Mutex::new(vec![memory.id]),
    };
    let err = store_memory_after_insert(
        &memory,
        &QdrantDowncastSink,
        &SwitchableOutbox {
            record_fails: false,
        },
        &table,
    )
    .await
    .expect_err("a queued Qdrant failure must still surface");
    assert_qdrant(&err);
    let rows = table.rows.lock().expect("table lock");
    assert_eq!(rows.len(), 1, "a queued failure must not be compensated");
    assert_eq!(rows[0], memory.id, "the row belongs to the queued memory");
}

#[tokio::test]
async fn successful_upsert_does_not_queue_memory() {
    let memory = entry_with_expiry(None);
    let outbox = MemoryOutbox::default();
    let sink = ScriptedSink::new(vec![true]);

    store_memory_with_sinks(&memory, &sink, &outbox)
        .await
        .expect("upsert succeeds");
    assert_eq!(outbox.count(), 0, "no failure means nothing to reconcile");
}

#[tokio::test]
async fn reconcile_removes_pending_row_only_after_success() {
    let pending = pending_entry();
    let outbox = MemoryOutbox::with_rows(vec![pending.clone()]);
    let embedder = disabled_embedder();
    let dim = pending.embedding.len();

    // First pass: Qdrant still fails, the row must survive.
    reconcile_pending(
        &outbox,
        &ScriptedSink::new(vec![false]),
        Some(&embedder),
        dim,
    )
    .await;
    assert_eq!(outbox.count(), 1, "a failed retry must remain queued");

    // Second pass: upsert succeeds and the row is deleted.
    reconcile_pending(
        &outbox,
        &ScriptedSink::new(vec![true]),
        Some(&embedder),
        dim,
    )
    .await;
    assert_eq!(outbox.count(), 0, "a successful retry must clear the row");
}

/// The dimension-match replay branch of `vector_for_pending` must validate
/// the stored vector. A non-finite component (including an f32 saturation)
/// is rejected with the shared `InvalidInput` instead of being replayed into
/// Qdrant. Mock embedder only; no endpoint, DB or Qdrant is touched.
#[tokio::test]
async fn vector_for_pending_rejects_non_finite_stored_vector() {
    let embedder = disabled_embedder();
    for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 1e100_f64 as f32] {
        let mut pending = pending_entry();
        pending.embedding[0] = bad;
        let err = vector_for_pending(&pending, Some(&embedder), 384)
            .await
            .expect_err("a non-finite stored vector must not be replayed");
        assert!(
            err.downcast_ref::<crate::config::validation::InvalidInput>()
                .is_some(),
            "the fixed InvalidInput contract must be preserved: {err:#}"
        );
    }
}

/// Round 61 / migration 005: dead-lettering is an audit decision, not a
/// delete. The persistence-mirroring store must keep the row, write both
/// terminal columns, and exclude it from every later `list` while leaving
/// live rows selectable. No PostgreSQL/Qdrant connection is involved.
#[tokio::test]
async fn dead_letter_retains_row_with_markers_and_hides_it_from_list() {
    let poisoned = pending_entry();
    let poisoned_id = poisoned.id;
    let live = pending_entry();
    let live_id = live.id;
    let outbox = RetainingOutbox::new(vec![poisoned, live]);

    assert_eq!(
        outbox
            .list(10)
            .await
            .expect("list before dead-letter")
            .len(),
        2,
        "both rows must be selectable before the terminal decision"
    );

    outbox
        .dead_letter(poisoned_id, Utc::now())
        .await
        .expect("dead-letter must succeed");

    let rows = outbox.snapshot();
    assert_eq!(rows.len(), 2, "no row may be deleted by dead-letter");
    let terminal = rows
        .iter()
        .find(|row| row.pending.id == poisoned_id)
        .expect("the dead-lettered row must still be retained");
    assert!(
        terminal.dead_lettered_at.is_some(),
        "dead_lettered_at must be persisted for audit"
    );
    assert_eq!(
        terminal.vector_state, "dead_lettered",
        "vector_state must record the terminal decision"
    );

    let after = outbox.list(10).await.expect("list after dead-letter");
    assert_eq!(after.len(), 1, "only the live row may still be selected");
    assert_eq!(after[0].id, live_id, "the live row must remain selectable");
    assert!(
        !after.iter().any(|row| row.id == poisoned_id),
        "the dead-lettered id must never be returned again"
    );
}

/// I61-B / I63-B / I63-A: the stored vector is 384-dim, so
/// `vector_for_pending` only re-validates it and never re-embeds. This poison
/// is genuinely unrecoverable, so the terminal decision must RETAIN the row
/// with audit columns and the selection gate must hide it from every later
/// batch — never delete it. The persistence-mirroring outbox and mock sink
/// keep this free of live DB/Qdrant access; an empty sink script means any
/// upsert attempt would panic.
#[tokio::test]
async fn reconcile_dead_letters_pending_row_with_non_finite_vector() {
    let mut pending = pending_entry();
    pending.embedding[0] = f32::INFINITY;
    let id = pending.id;
    let outbox = RetainingOutbox::new(vec![pending]);
    let embedder = disabled_embedder();

    reconcile_pending(&outbox, &ScriptedSink::new(vec![]), Some(&embedder), 384).await;

    let rows = outbox.snapshot();
    assert_eq!(rows.len(), 1, "the poisoned row must be retained: {rows:?}");
    assert_eq!(rows[0].pending.id, id);
    assert!(
        rows[0].dead_lettered_at.is_some(),
        "the terminal decision must persist dead_lettered_at"
    );
    assert_eq!(
        rows[0].vector_state, "dead_lettered",
        "the terminal decision must persist vector_state"
    );

    let after = outbox.list(10).await.expect("list after dead-letter");
    assert!(
        !after.iter().any(|row| row.id == id),
        "a dead-lettered row must not reappear in a later batch"
    );
}

/// I63-B regression: a poisoned vector stored at an old dimension must NOT
/// be dead-lettered before the embedder gets a chance to repair it. With no
/// endpoint configured the row is deferred (retry path), not deleted, so a
/// later pass with an embedder can still recover the memory.
#[tokio::test]
async fn reconcile_defers_stale_dimension_poison_instead_of_dead_lettering() {
    let mut pending = pending_entry();
    pending.embedding = vec![f32::NAN; 1536]; // poisoned, stale dimension
    let outbox = MemoryOutbox::with_backoff_filter(vec![pending]);
    let embedder = disabled_embedder();

    reconcile_pending(&outbox, &ScriptedSink::new(vec![]), Some(&embedder), 384).await;

    let rows = outbox.snapshot();
    assert_eq!(
        rows.len(),
        1,
        "a stale-dimension poison must stay on the retry path, not be deleted: {rows:?}"
    );
    assert_eq!(
        rows[0].attempts, 1,
        "the row must be deferred for a later recovery attempt"
    );
}

/// I63-B regression: the core of `vector_for_pending` repairs a non-finite
/// snapshot at a stale dimension by re-embedding the content. The injected
/// embedder returns a finite 384-dim vector, so no endpoint, DB or Qdrant is
/// contacted and the recovery is deterministic.
#[tokio::test]
async fn stale_dimension_poison_is_repaired_by_reembedding() {
    struct FakeEmbedder {
        vector: Vec<f32>,
    }

    #[async_trait::async_trait]
    impl Reembed for FakeEmbedder {
        async fn reembed(&self, _content: &str) -> Result<Vec<f32>> {
            Ok(self.vector.clone())
        }
    }

    let fresh = vec![0.25_f32; 384];
    let fake = FakeEmbedder {
        vector: fresh.clone(),
    };
    let mut pending = pending_entry();
    pending.embedding = vec![f32::NAN; 1536];

    let vector = vector_for_pending_with(&pending, Some(&fake), 384)
        .await
        .expect("a stale-dimension poison must be repaired by re-embedding");
    assert_eq!(
        vector, fresh,
        "the fresh embedding must be replayed, not the poisoned snapshot"
    );
}

#[tokio::test]
async fn reconcile_without_vector_or_endpoint_keeps_row() {
    let mut pending = pending_entry();
    pending.embedding.clear();
    let outbox = MemoryOutbox::with_rows(vec![pending]);
    let embedder = disabled_embedder();

    // The sink is scripted empty; if it were called the test would panic.
    reconcile_pending(&outbox, &ScriptedSink::new(vec![]), Some(&embedder), 384).await;
    assert_eq!(
        outbox.count(),
        1,
        "no vector and no endpoint means retry later"
    );
}

#[tokio::test]
async fn reconcile_clears_stale_row_after_a_direct_store_success() {
    let memory = entry_with_expiry(None);
    let outbox = MemoryOutbox::with_rows(vec![PendingEmbedding {
        id: memory.id,
        content: memory.content.clone(),
        metadata: memory.metadata.clone(),
        embedding: Vec::new(),
        attempts: 0,
        next_retry_at: None,
        vector_state: "pending",
    }]);

    store_memory_with_sinks(&memory, &ScriptedSink::new(vec![true]), &outbox)
        .await
        .expect("upsert succeeds");
    assert_eq!(outbox.count(), 0, "a stale queued row must be cleared");
}

// --- I30-C: retry backoff / head-of-line blocking (pure, no live services) ---

#[test]
fn retry_backoff_doubles_and_is_capped() {
    assert_eq!(retry_backoff(1).num_minutes(), 2);
    assert_eq!(retry_backoff(2).num_minutes(), 4);
    assert_eq!(retry_backoff(3).num_minutes(), 8);
    assert_eq!(retry_backoff(64).num_minutes(), MAX_RETRY_BACKOFF_MINUTES);
    // A hostile/corrupt attempt count must not panic or overflow.
    assert_eq!(
        retry_backoff(i32::MAX).num_minutes(),
        MAX_RETRY_BACKOFF_MINUTES
    );
}

#[test]
fn next_retry_state_bumps_attempts_and_defers_into_the_future() {
    let now = fixed_now();
    let (attempts, next) = next_retry_state(0, now);
    assert_eq!(attempts, 1);
    assert_eq!(next, now + chrono::Duration::minutes(2));

    let (attempts, next) = next_retry_state(attempts, now);
    assert_eq!(attempts, 2);
    assert_eq!(next, now + chrono::Duration::minutes(4));
}

/// C65-R2-01 regression: `mark_failed` must clamp both retry columns with
/// SQL `GREATEST` so a stale, same-attempt snapshot cannot pull the next
/// retry deadline backwards and break the exponential backoff. The
/// compare-and-set on attempts must stay as well. Static scan only — a
/// live parallel-race reproduction would be flaky.
#[test]
fn mark_failed_sql_keeps_retry_columns_monotonic() {
    const SOURCE: &str = include_str!("../outbox_store.rs");
    // Build the needles at runtime: a source literal would let this scan
    // match its own text if the production SQL were ever reverted.
    let attempts_guard = String::from("GREATEST(attempts, ") + "$2)";
    let next_retry_guard = String::from("GREATEST(next_retry_at, ") + "$3)";
    let cas_guard = String::from("attempts <") + "= $2";
    assert!(
        SOURCE.contains(&attempts_guard),
        "attempts must be clamped with GREATEST to prevent rewind"
    );
    assert!(
        SOURCE.contains(&next_retry_guard),
        "next_retry_at must be clamped with GREATEST so backoff cannot regress"
    );
    assert!(
        SOURCE.contains(&cas_guard),
        "the WHERE-clause compare-and-set on attempts must be retained"
    );
}

#[test]
fn is_retry_due_respects_the_backoff_boundary() {
    let now = fixed_now();
    let past = Some(now - chrono::Duration::seconds(1));
    let future = Some(now + chrono::Duration::seconds(1));
    assert!(is_retry_due(None, now), "never failed is due");
    assert!(is_retry_due(Some(now), now), "due at the boundary");
    assert!(is_retry_due(past, now));
    assert!(!is_retry_due(future, now));
}

/// A failed retry records one attempt and defers the row, so the next
/// selection pass can skip it. Pure: no clock injection or DB involved
/// beyond the in-memory store and a future `next_retry_at`.
#[tokio::test]
async fn failed_retry_records_attempts_and_defers_the_row() {
    let pending = pending_entry();
    let outbox = MemoryOutbox::with_backoff_filter(vec![pending.clone()]);
    let embedder = disabled_embedder();
    let dim = pending.embedding.len();

    reconcile_pending(
        &outbox,
        &ScriptedSink::new(vec![false]),
        Some(&embedder),
        dim,
    )
    .await;

    let rows = outbox.snapshot();
    assert_eq!(rows.len(), 1, "a failed retry must not be deleted");
    assert_eq!(rows[0].attempts, 1, "the failure must be counted");
    assert!(
        rows[0].next_retry_at.is_some_and(|at| at > Utc::now()),
        "the row must be deferred into the future"
    );
}

/// Head-of-line blocking regression (I30-C): a full batch of permanently
/// failing rows (old-dimension vector + no embedder) must not starve a
/// later, retryable row across successive startup passes. The in-memory
/// store applies the same due-time gate as the production SQL query; no
/// PostgreSQL or Qdrant connection is involved.
#[tokio::test]
async fn reconcile_does_not_head_of_line_block_on_permanently_failing_rows() {
    let mut rows: Vec<PendingEmbedding> = (0..RECONCILE_BATCH_LIMIT)
        .map(|_| {
            let mut row = pending_entry();
            row.embedding.clear(); // stale/old-dimension vector
            row
        })
        .collect();
    let good = pending_entry(); // valid 384-dim vector: retryable
    let good_id = good.id;
    rows.push(good);

    let outbox = MemoryOutbox::with_backoff_filter(rows);
    // Disabled endpoint: the first batch can never produce a vector, the
    // exact permanent-failure scenario from the adversarial review.
    let embedder = disabled_embedder();

    // Pass 1: the whole batch of failing rows is deferred, not deleted.
    reconcile_pending(&outbox, &ScriptedSink::new(vec![]), Some(&embedder), 384).await;
    assert_eq!(
        outbox.count(),
        RECONCILE_BATCH_LIMIT + 1,
        "deferring is not deletion"
    );

    let after_first = outbox.snapshot();
    let failing: Vec<_> = after_first.iter().filter(|r| r.id != good_id).collect();
    assert_eq!(failing.len(), RECONCILE_BATCH_LIMIT);
    assert!(
        failing.iter().all(|r| r.attempts == 1),
        "each failing row must record exactly one attempt"
    );
    assert!(
        failing
            .iter()
            .all(|r| r.next_retry_at.is_some_and(|at| at > Utc::now())),
        "each failing row must be deferred out of the next batch"
    );
    assert!(
        after_first
            .iter()
            .find(|r| r.id == good_id)
            .is_some_and(|r| r.attempts == 0 && r.next_retry_at.is_none()),
        "the un-reached good row must be untouched"
    );

    // Pass 2: deferred rows are not due, so the good row reaches the sink,
    // succeeds, and is removed. Without backoff this row would be starved
    // forever by the full batch of permanent failures.
    reconcile_pending(
        &outbox,
        &ScriptedSink::new(vec![true]),
        Some(&embedder),
        384,
    )
    .await;
    let remaining = outbox.snapshot();
    assert_eq!(remaining.len(), RECONCILE_BATCH_LIMIT);
    assert!(
        !remaining.iter().any(|r| r.id == good_id),
        "a retryable row must not be starved by the failing head of the queue"
    );
}

// --- I61-B: poison dead-lettering + bounded retry attempts (pure/mock) ---

/// I63-A: the dead-letter retirement is verified behaviourally — the
/// persistence-mirroring store's `list` must hide the retained row — instead
/// of by matching `dead_lettered_at IS NULL` in the SQL text. The two
/// backoff/budget gates stay as pure query assertions. No DB is contacted.
#[tokio::test]
async fn pending_selection_query_requires_live_rows() {
    let pending = pending_entry();
    let id = pending.id;
    let outbox = RetainingOutbox::new(vec![pending]);
    outbox
        .dead_letter(id, Utc::now())
        .await
        .expect("dead-letter");
    let after = outbox.list(10).await.expect("list");
    assert!(
        !after.iter().any(|row| row.id == id),
        "a dead-lettered row must never be retried"
    );

    assert!(
        LIST_PENDING_SQL.contains("vector_state = 'pending'"),
        "a synced row must never be replayed: {LIST_PENDING_SQL}"
    );
    assert!(
        LIST_PENDING_SQL.contains("attempts < $2"),
        "exhausted rows must stay out of the batch: {LIST_PENDING_SQL}"
    );
    assert!(
        LIST_PENDING_SQL.contains("next_retry_at IS NULL OR next_retry_at <= NOW()"),
        "deferred rows must only be selected when due: {LIST_PENDING_SQL}"
    );
}

/// C61-R2-01: a corrupt embedding JSON used to be silently turned into an
/// empty vector. The pure helper exposes the failing branch so `list` can
/// emit one fixed-vocabulary warning; no log capture is needed here. The
/// empty vector still flows into the re-embed/retry path as before.
#[test]
fn corrupt_embedding_json_is_detected_for_warning() {
    assert!(
        parse_embedding_json(json!("not-an-array")).is_none(),
        "a JSON string is not a vector and must take the warn branch"
    );
    assert!(
        parse_embedding_json(json!([0.1, "oops"])).is_none(),
        "a partially invalid array must take the warn branch"
    );
    assert_eq!(
        parse_embedding_json(json!([])),
        Some(Vec::new()),
        "a valid empty array is not corrupt"
    );
    assert_eq!(
        parse_embedding_json(json!([1.0, 2.0, 3.0])),
        Some(vec![1.0_f32, 2.0, 3.0]),
        "a valid vector must still decode unchanged"
    );
}

#[test]
fn is_non_finite_vector_only_matches_actual_poison() {
    // An empty vector is the recoverable stale-dimension case and must keep
    // using the embedder/retry path, not the dead-letter branch.
    assert!(!is_non_finite_vector(&[]));
    assert!(!is_non_finite_vector(&[0.1; 384]));
    for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 1e100_f64 as f32] {
        assert!(
            is_non_finite_vector(&[bad, 0.2, 0.3]),
            "a non-finite component must be detected"
        );
    }
}

/// I63-B: the terminal decision is limited to poison at the configured
/// dimension, where no re-embed happens. Poison at a stale dimension, finite
/// vectors and empty vectors all stay on the recoverable/retry path.
#[test]
fn unrecoverable_poison_requires_matching_dimension() {
    assert!(is_unrecoverable_poison(&[f32::NAN; 384], 384));
    assert!(is_unrecoverable_poison(&[f32::INFINITY; 384], 384));
    assert!(!is_unrecoverable_poison(&[f32::NAN; 1536], 384));
    assert!(!is_unrecoverable_poison(&[0.1; 384], 384));
    assert!(!is_unrecoverable_poison(&[], 384));
}

#[test]
fn next_retry_state_caps_attempts_at_the_reconcile_limit() {
    let now = fixed_now();
    let (attempts, next) = next_retry_state(MAX_RECONCILE_ATTEMPTS - 1, now);
    assert_eq!(attempts, MAX_RECONCILE_ATTEMPTS);
    assert_eq!(next, now + retry_backoff(MAX_RECONCILE_ATTEMPTS));

    // A hostile/corrupt stored count cannot climb past the cap either.
    let (attempts, _) = next_retry_state(i32::MAX, now);
    assert_eq!(attempts, MAX_RECONCILE_ATTEMPTS);
}

/// Head-of-line regression for the Round 57 poison-row bug (I61-B): a full
/// batch of non-finite rows is dead-lettered (deleted) on pass 1, so the
/// healthy row just past `RECONCILE_BATCH_LIMIT` reaches the sink on pass 2.
/// Under the old defer policy the batch stayed full of rows retried every
/// 24h and this PG-only memory was never reflected into Qdrant.
#[tokio::test]
async fn poison_rows_do_not_starve_the_healthy_row() {
    let mut rows: Vec<PendingEmbedding> = (0..RECONCILE_BATCH_LIMIT)
        .map(|_| {
            let mut row = pending_entry();
            row.embedding[0] = f32::NAN; // unrecoverable poison
            row
        })
        .collect();
    let good = pending_entry(); // valid 384-dim vector: retryable
    let good_id = good.id;
    rows.push(good);

    let outbox = MemoryOutbox::with_backoff_filter(rows);
    let embedder = disabled_embedder();

    // Pass 1: only the first RECONCILE_BATCH_LIMIT rows are listed; all are
    // poison and are deleted. The sink script is empty, so any attempted
    // upsert would panic. The good row is past the limit and untouched.
    reconcile_pending(&outbox, &ScriptedSink::new(vec![]), Some(&embedder), 384).await;
    let after_first = outbox.snapshot();
    assert_eq!(
        after_first.len(),
        1,
        "all poison rows must be dead-lettered, not deferred"
    );
    assert_eq!(after_first[0].id, good_id);
    assert_eq!(
        after_first[0].attempts, 0,
        "the un-reached healthy row must be untouched"
    );

    // Pass 2: the healthy row is now in the batch and reaches the sink.
    reconcile_pending(
        &outbox,
        &ScriptedSink::new(vec![true]),
        Some(&embedder),
        384,
    )
    .await;
    assert!(
        outbox.snapshot().is_empty(),
        "the healthy row must be reconciled and removed"
    );
}

#[tokio::test]
async fn attempts_exhausted_rows_are_excluded_from_the_batch() {
    let mut exhausted = pending_entry();
    exhausted.attempts = MAX_RECONCILE_ATTEMPTS;
    let exhausted_id = exhausted.id;
    let good = pending_entry();
    let good_id = good.id;
    let outbox = MemoryOutbox::with_backoff_filter(vec![exhausted, good]);
    let embedder = disabled_embedder();

    // The exhausted row is never listed; only the good row reaches the sink.
    reconcile_pending(
        &outbox,
        &ScriptedSink::new(vec![true]),
        Some(&embedder),
        384,
    )
    .await;

    let rows = outbox.snapshot();
    assert_eq!(
        rows.len(),
        1,
        "the exhausted row stays in the table but out of the batch"
    );
    assert_eq!(rows[0].id, exhausted_id);
    assert!(!rows.iter().any(|row| row.id == good_id));
}

#[tokio::test]
async fn repeated_failures_stop_at_the_attempts_cap() {
    let pending = pending_entry();
    let outbox = MemoryOutbox::with_rows(vec![pending]);
    let embedder = disabled_embedder();

    for _ in 0..MAX_RECONCILE_ATTEMPTS {
        reconcile_pending(
            &outbox,
            &ScriptedSink::new(vec![false]),
            Some(&embedder),
            384,
        )
        .await;
    }
    let rows = outbox.snapshot();
    assert_eq!(rows.len(), 1, "a failed retry must not be deleted");
    assert_eq!(
        rows[0].attempts, MAX_RECONCILE_ATTEMPTS,
        "attempts must saturate at the cap"
    );
    assert_eq!(
        rows[0].vector_state, "exhausted",
        "retiring a row from retries must persist the terminal state (I65-B)"
    );

    // One more pass with an empty sink script: the exhausted row is not
    // listed, so no upsert is attempted and the row is left for inspection.
    reconcile_pending(&outbox, &ScriptedSink::new(vec![]), Some(&embedder), 384).await;
    let rows = outbox.snapshot();
    assert_eq!(rows[0].attempts, MAX_RECONCILE_ATTEMPTS);
    assert_eq!(
        rows[0].vector_state, "exhausted",
        "the durable state must survive later reconcile passes"
    );
}

/// I65-B: only a row that actually spent its whole retry budget is retired.
/// A single transient failure keeps the fixed `'pending'` state so it remains
/// part of the recoverable backlog reported by `jarvis_pending_embeddings`.
#[tokio::test]
async fn a_transient_failure_keeps_the_row_recoverable() {
    let pending = pending_entry();
    let outbox = MemoryOutbox::with_rows(vec![pending]);
    let embedder = disabled_embedder();

    reconcile_pending(
        &outbox,
        &ScriptedSink::new(vec![false]),
        Some(&embedder),
        384,
    )
    .await;

    let rows = outbox.snapshot();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].attempts, 1);
    assert_eq!(
        rows[0].vector_state, "pending",
        "a retryable row must not be counted as exhausted"
    );
}

/// I65-B: the gauge queries partition non-dead-lettered rows by durable
/// state, and the backfill retires legacy cap-reaching rows. Pure string
/// assertions keep this free of a PostgreSQL connection.
#[test]
fn outbox_state_queries_partition_pending_and_exhausted() {
    assert!(
        OUTBOX_STATE_COUNTS_SQL.contains("dead_lettered_at IS NULL"),
        "dead-lettered rows must be excluded from both gauges"
    );
    assert!(
        OUTBOX_STATE_COUNTS_SQL.contains("vector_state = 'pending'"),
        "the pending gauge must not count retired rows"
    );
    assert!(
        OUTBOX_STATE_COUNTS_SQL.contains("vector_state = 'exhausted'"),
        "a dedicated exhausted count is required: {OUTBOX_STATE_COUNTS_SQL}"
    );
    assert!(
        BACKFILL_EXHAUSTED_SQL.contains("attempts >= $1"),
        "legacy cap-reaching rows must be backfilled: {BACKFILL_EXHAUSTED_SQL}"
    );
    assert!(
        BACKFILL_EXHAUSTED_SQL.contains("vector_state = 'pending'"),
        "backfill must be idempotent: {BACKFILL_EXHAUSTED_SQL}"
    );
}
