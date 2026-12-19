use super::memory;
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use jarvis_core::MemoryEntry;
use qdrant_client::Qdrant;
use serde_json::Value;
use std::sync::Arc;
use tracing::warn;
use uuid::Uuid;

/// Maximum number of outbox rows retried in one startup pass. A larger backlog
/// is drained over successive starts instead of blocking startup indefinitely.
pub(super) const RECONCILE_BATCH_LIMIT: usize = 100;

/// Upper bound on the delay between two reconcile attempts for a single row.
pub(super) const MAX_RETRY_BACKOFF_MINUTES: i64 = 60 * 24; // 24 h

/// Maximum number of failed reconcile attempts for one `pending_embeddings`
/// row (I61-B). A row at this count is "exhausted": `PgPendingStore::list`
/// filters it out with `attempts < $limit`, so a permanently-failing row can
/// no longer occupy a slot of [`RECONCILE_BATCH_LIMIT`] on every startup.
pub(super) const MAX_RECONCILE_ATTEMPTS: i32 = 10;

/// Selection query for one reconcile batch (I30-C / I61-B / I63-A / C95-R2-01).
///
/// Named so the four eligibility gates are stated once and can be asserted in
/// a pure test without a live PostgreSQL connection. A dead-lettered row is
/// retained in the table for auditing but can never be selected again; an
/// exhausted row is excluded from retries and exported by its own gauge
/// (I65-B) rather than being counted as recoverable pending work. A row whose
/// upsert already succeeded but whose deletion failed is retired as
/// `vector_state = 'synced'`; without that gate a later startup would replay
/// its stored (possibly stale) vector into Qdrant.
pub(super) const LIST_PENDING_SQL: &str =
    "SELECT id, content, metadata, embedding, attempts, next_retry_at
                 FROM pending_embeddings
                 WHERE dead_lettered_at IS NULL
                   AND vector_state = 'pending'
                   AND attempts < $2
                   AND (next_retry_at IS NULL OR next_retry_at <= NOW())
                 ORDER BY created_at ASC LIMIT $1";

/// Partition the non-dead-lettered outbox into recoverable (`pending`) and
/// retired (`exhausted`) rows for the two gauges (I65-B). One aggregate query
/// keeps both counts consistent and, like the older single COUNT, exposes only
/// numbers to the metrics layer. Named for a pure string assertion.
pub(super) const OUTBOX_STATE_COUNTS_SQL: &str = "SELECT
       COUNT(*) FILTER (WHERE vector_state = 'pending'),
       COUNT(*) FILTER (WHERE vector_state = 'exhausted')
   FROM pending_embeddings
   WHERE dead_lettered_at IS NULL";

/// Idempotent backfill for rows that hit the attempt cap before the `exhausted`
/// state existed (I65-B). Otherwise those legacy rows would disappear from
/// both gauges once `pending` is filtered by `vector_state`. Best-effort: a
/// failed write is retried on the next reconcile pass.
pub(super) const BACKFILL_EXHAUSTED_SQL: &str = "UPDATE pending_embeddings
       SET vector_state = 'exhausted'
       WHERE dead_lettered_at IS NULL
         AND vector_state = 'pending'
         AND attempts >= $1";

/// `true` when a vector holds at least one non-finite component — NaN, a
/// signed infinity, or a finite f64 that saturated on the f32 cast (I61-B).
///
/// Detection alone is not a death sentence (I63-B): re-embedding can repair a
/// poisoned snapshot when its dimension is stale, because [`vector_for_pending`]
/// then calls the embedder instead of replaying the stored vector. Only poison
/// at the configured dimension is unrecoverable — see
/// [`is_unrecoverable_poison`]. An empty vector is deliberately *not* poison:
/// it is the recoverable "stale dimension" case too. Pure and data-free, so no
/// vector value can ever reach a log record.
pub(super) fn is_non_finite_vector(vector: &[f32]) -> bool {
    vector.iter().any(|value| !value.is_finite())
}

/// Whether a non-finite stored vector is beyond repair by re-embedding
/// (I63-B).
///
/// [`vector_for_pending`] re-embeds the content only when the stored dimension
/// differs from the configured one. When the dimensions already match it just
/// re-validates and replays the stored vector, so a non-finite value there
/// cannot be repaired and the row is dead-lettered. A stale-dimension poison is
/// *not* unrecoverable: it stays on the re-embed/retry path so a healthy
/// embedding can replace it instead of losing the memory. Pure and data-free.
pub(super) fn is_unrecoverable_poison(stored: &[f32], embedding_dim: usize) -> bool {
    is_non_finite_vector(stored) && embedding_dim > 0 && stored.len() == embedding_dim
}

/// Decode a stored `pending_embeddings.embedding` JSON column (C61-R2-01).
///
/// Returns `None` only when decoding fails. The JSON value and the `serde`
/// error are consumed here and never retained, so `list` can emit exactly one
/// fixed-vocabulary warning without any untrusted payload, row id or error
/// chain reaching a log record. Keeping the decision pure makes the corrupt
/// branch directly testable without a thread-local tracing subscriber.
///
/// `None` maps to the same empty vector as before, so the re-embed/retry path
/// is unchanged; only the previously silent conversion is now observable.
pub(super) fn parse_embedding_json(value: Value) -> Option<Vec<f32>> {
    serde_json::from_value::<Vec<f32>>(value).ok()
}

/// Exponential backoff after `attempts` failures: `2^attempts` minutes, capped
/// at [`MAX_RETRY_BACKOFF_MINUTES`]. The exponent is clamped before shifting so
/// even a hostile/corrupt attempt count cannot overflow. Pure, so the policy is
/// directly testable without a database or a clock.
pub(super) fn retry_backoff(attempts: i32) -> chrono::Duration {
    let exponent = attempts.clamp(0, 32) as u32;
    let minutes = 1_i64
        .checked_shl(exponent)
        .unwrap_or(i64::MAX)
        .min(MAX_RETRY_BACKOFF_MINUTES);
    chrono::Duration::minutes(minutes)
}

/// State to persist after a failed reconcile attempt: the capped attempt count
/// and the next eligible instant (`now + backoff`). Pure for tests.
///
/// I61-B: `attempts` saturates at [`MAX_RECONCILE_ATTEMPTS`]. Every failure site
/// goes through this helper, so no row can climb past the cap and the `list`
/// gate (`attempts < cap`) is sufficient to retire it from every future batch.
pub(super) fn next_retry_state(attempts: i32, now: DateTime<Utc>) -> (i32, DateTime<Utc>) {
    let attempts = attempts.saturating_add(1).min(MAX_RECONCILE_ATTEMPTS);
    (attempts, now + retry_backoff(attempts))
}

/// Whether an outbox row is due for a retry at `now`. `None` (never deferred)
/// is always due. This mirrors the SQL gate
/// `next_retry_at IS NULL OR next_retry_at <= NOW()` and is reused by the
/// in-memory store in tests so the head-of-line regression is testable without
/// a live PostgreSQL connection.
#[cfg(test)]
pub(super) fn is_retry_due(next_retry_at: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    next_retry_at.is_none_or(|at| at <= now)
}

/// One queued vector upsert (P1-2).
///
/// Only the fields Qdrant needs are persisted. The full row already lives in
/// `memories`, so id/content/metadata plus the captured vector are enough to
/// rebuild its point during reconcile.
#[derive(Clone, Debug)]
pub(super) struct PendingEmbedding {
    pub(super) id: Uuid,
    pub(super) content: String,
    pub(super) metadata: Value,
    pub(super) embedding: Vec<f32>,
    /// Number of failed reconcile attempts so far; drives exponential backoff.
    pub(super) attempts: i32,
    /// Earliest UTC instant at which this row may be retried. `None` means the
    /// row has never been deferred and is due immediately.
    // Mirrored for the in-memory test store; production due-checks run in SQL.
    #[allow(dead_code)]
    pub(super) next_retry_at: Option<DateTime<Utc>>,
    /// Mirrors `pending_embeddings.vector_state` for the in-memory store
    /// (I65-B / C95-R2-01). Only the fixed tokens `'pending'`, `'exhausted'`
    /// and `'synced'` are written here; dead-lettered rows are removed by the
    /// seam's default method.
    // Read by the in-memory assertions; production state lives in SQL.
    #[allow(dead_code)]
    pub(super) vector_state: &'static str,
}

/// Qdrant upsert seam. A trait keeps the outbox/reconcile decision testable
/// with an injected failure and without a live Qdrant server.
#[async_trait::async_trait]
pub(super) trait VectorSink: Send + Sync {
    async fn upsert(&self, memory: &MemoryEntry) -> Result<()>;
}

/// `pending_embeddings` persistence seam, likewise injectable in tests.
#[async_trait::async_trait]
pub(super) trait PendingStore: Send + Sync {
    async fn record(&self, memory: &MemoryEntry, embedding: &[f32]) -> Result<()>;
    async fn list(&self, limit: usize) -> Result<Vec<PendingEmbedding>>;
    async fn remove(&self, id: Uuid) -> Result<()>;
    /// Record a failed reconcile attempt: bump `attempts` and defer the row
    /// until `next_retry_at` so it stops blocking the head of the queue.
    async fn mark_failed(
        &self,
        id: Uuid,
        attempts: i32,
        next_retry_at: DateTime<Utc>,
    ) -> Result<()>;
    /// Persist a terminal dead-letter decision (I63-A).
    ///
    /// `PgPendingStore` overrides this to retain an auditable row:
    /// `dead_lettered_at`/`vector_state` are written and the `list` gate keeps
    /// the row out of every future batch without deleting the memory. The
    /// default keeps the legacy delete semantics for `MemoryOutbox`, whose
    /// outbox/reconcile regressions predate retention; test stores that mirror
    /// production override the seam so retention and the gate are asserted
    /// behaviourally (see `RetainingOutbox` and the log-safety `LeakStore`).
    async fn dead_letter(&self, id: Uuid, _at: DateTime<Utc>) -> Result<()> {
        self.remove(id).await
    }
    /// Persist the terminal `exhausted` state when a row spends its whole retry
    /// budget (I65-B). The default is a no-op so existing in-memory test stores
    /// keep their historical behaviour; `PgPendingStore` writes
    /// `vector_state = 'exhausted'` and `MemoryOutbox` retains the state so the
    /// distinction between a retired row and a recoverable backlog is testable
    /// without a live database.
    async fn mark_exhausted(&self, _id: Uuid) -> Result<()> {
        Ok(())
    }
    /// Persist the terminal `synced` state after an upsert succeeded but the
    /// row deletion failed (C95-R2-01). `PgPendingStore` reuses the existing
    /// `vector_state` column — already home to `'exhausted'` and
    /// `'dead_lettered'` — so no migration is needed. The
    /// `vector_state = 'pending'` gate in [`LIST_PENDING_SQL`] then keeps this
    /// row out of every later batch, preventing a stale stored vector from
    /// being replayed. The default no-op preserves in-memory stores that still
    /// model an always-successful delete; the four persistence-mirroring mocks
    /// override it explicitly.
    async fn mark_synced(&self, _id: Uuid) -> Result<()> {
        Ok(())
    }
    /// Re-aggregate `OUTBOX_STATE_COUNTS_SQL` and publish both gauges once
    /// after a batch of terminal outbox transitions (I69-D).
    ///
    /// `record`/`list` already refresh on their own, but a successful
    /// `dead_letter` / `mark_exhausted` / `remove` used to leave the gauges at
    /// their pre-transition values (an inflated recoverable backlog). Only the
    /// two bare COUNTs are ever read; no id, payload or vector value crosses
    /// this seam. The default no-op keeps the pre-existing in-memory test
    /// stores unchanged; `PgPendingStore` runs the aggregate and mock stores
    /// override it so the refresh ordering is testable without a database.
    async fn observe_state_counts(&self) {}
}

pub(super) struct QdrantVectorSink {
    pub(super) client: Arc<Qdrant>,
    pub(super) collection: String,
}

#[async_trait::async_trait]
impl VectorSink for QdrantVectorSink {
    async fn upsert(&self, memory: &MemoryEntry) -> Result<()> {
        memory::upsert_vector(&self.client, &self.collection, memory).await
    }
}

pub(super) struct PgPendingStore {
    pub(super) pool: Arc<deadpool_postgres::Pool>,
}

#[async_trait::async_trait]
impl PendingStore for PgPendingStore {
    async fn record(&self, memory: &MemoryEntry, embedding: &[f32]) -> Result<()> {
        let client = self.pool.get().await?;
        let embedding_json = serde_json::to_value(embedding)
            .context("serializing embedding for the pending_embeddings outbox")?;
        client
            .execute(
                "INSERT INTO pending_embeddings (id, content, metadata, embedding, created_at)
                 VALUES ($1, $2, $3, $4, NOW())
                 ON CONFLICT (id) DO UPDATE SET
                     content = EXCLUDED.content,
                     metadata = EXCLUDED.metadata,
                     embedding = EXCLUDED.embedding,
                     created_at = NOW(),
                     -- A fresh failure restarts the backoff: this row is due now.
                     attempts = 0,
                     next_retry_at = NULL,
                     -- ...and clears any earlier terminal decision (I63-A).
                     dead_lettered_at = NULL,
                     vector_state = 'pending'",
                &[
                    &memory.id,
                    &memory.content,
                    &memory.metadata,
                    &embedding_json,
                ],
            )
            .await?;
        // Best-effort observability (I63-A / I65-B): a failed aggregate must not
        // turn a successfully queued embedding into a reported store failure.
        if let Ok(row) = client.query_one(OUTBOX_STATE_COUNTS_SQL, &[]).await {
            let pending: i64 = row.get(0);
            let exhausted: i64 = row.get(1);
            crate::http::observe_pending_embeddings(pending);
            crate::http::observe_exhausted_embeddings(exhausted);
        }
        Ok(())
    }

    async fn list(&self, limit: usize) -> Result<Vec<PendingEmbedding>> {
        let client = self.pool.get().await?;
        // I65-B: retire legacy rows that exhausted the budget before the state
        // existed, so the two gauges partition the backlog correctly. This is
        // idempotent and touches only rows the `attempts < cap` gate already
        // excludes from retries; a failed backfill is retried on the next pass.
        let _ = client
            .execute(BACKFILL_EXHAUSTED_SQL, &[&MAX_RECONCILE_ATTEMPTS])
            .await;
        // Only live, due rows still inside the attempt budget are selected. A
        // deferred row drops out of the head of the batch (I30-C); once its
        // attempts reach `MAX_RECONCILE_ATTEMPTS` it drops out entirely
        // (I61-B); a dead-lettered row is never selected again (I63-A), and a
        // row already retired as `'synced'` (C95-R2-01) cannot replay its stale
        // vector. Poison rows therefore cannot starve healthy PG-only memories.
        let rows = client
            .query(
                LIST_PENDING_SQL,
                &[&(limit as i64), &MAX_RECONCILE_ATTEMPTS],
            )
            .await?;
        // Best-effort gauges (I63-A / I65-B): the list gate selects only rows
        // with `vector_state = 'pending'`, so report the retired rows
        // separately instead of presenting them as recoverable. `'synced'` rows
        // are neither recoverable nor exhausted and count in neither gauge.
        if let Ok(row) = client.query_one(OUTBOX_STATE_COUNTS_SQL, &[]).await {
            let pending: i64 = row.get(0);
            let exhausted: i64 = row.get(1);
            crate::http::observe_pending_embeddings(pending);
            crate::http::observe_exhausted_embeddings(exhausted);
        }
        rows.into_iter()
            .map(|row| {
                let embedding_json: Value = row.get(3);
                let embedding = match parse_embedding_json(embedding_json) {
                    Some(embedding) => embedding,
                    None => {
                        warn!(
                            error_kind = "embedding_json_parse_failed",
                            "pending embedding row has a corrupt embedding JSON; using empty vector"
                        );
                        Vec::new()
                    }
                };
                Ok(PendingEmbedding {
                    id: row.get(0),
                    content: row.get(1),
                    metadata: row.get(2),
                    embedding,
                    attempts: row.get(4),
                    next_retry_at: row.get(5),
                    // The selection gate only returns still-pending rows, so the
                    // mirrored state is fixed vocabulary: no row value is read.
                    vector_state: "pending",
                })
            })
            .collect()
    }

    async fn remove(&self, id: Uuid) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute("DELETE FROM pending_embeddings WHERE id = $1", &[&id])
            .await?;
        Ok(())
    }

    async fn mark_failed(
        &self,
        id: Uuid,
        attempts: i32,
        next_retry_at: DateTime<Utc>,
    ) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                // Compare-and-set with a monotonicity guard: a concurrent
                // reconciler may already have bumped `attempts` or pushed out
                // `next_retry_at`. `GREATEST` keeps both columns from moving
                // backwards when a stale snapshot is written again, so a
                // same-attempt retry can never regress the exponential backoff.
                // The WHERE-clause compare-and-set still blocks attempt rewind.
                "UPDATE pending_embeddings SET attempts = GREATEST(attempts, $2), next_retry_at = GREATEST(next_retry_at, $3)
                 WHERE id = $1 AND attempts <= $2",
                &[&id, &attempts, &next_retry_at],
            )
            .await?;
        Ok(())
    }

    async fn dead_letter(&self, id: Uuid, dead_lettered_at: DateTime<Utc>) -> Result<()> {
        let client = self.pool.get().await?;
        // Retain the row (and therefore the memory's audit trail) instead of
        // deleting it. `dead_lettered_at IS NULL` in LIST_PENDING_SQL is what
        // permanently excludes it from every future reconcile batch (I63-A).
        client
            .execute(
                "UPDATE pending_embeddings
                 SET dead_lettered_at = $2, vector_state = 'dead_lettered'
                 WHERE id = $1",
                &[&id, &dead_lettered_at],
            )
            .await?;
        Ok(())
    }

    async fn mark_exhausted(&self, id: Uuid) -> Result<()> {
        let client = self.pool.get().await?;
        // I65-B: persist the terminal state instead of leaving the row as
        // `'pending'` while it silently drops out of every retry batch. The
        // `attempts < cap` gate still excludes it; this makes the retired row
        // visible to `jarvis_exhausted_embeddings` and distinct from a removable
        // backlog. No id/payload label reaches metrics — only a bare COUNT does.
        client
            .execute(
                "UPDATE pending_embeddings
                 SET vector_state = 'exhausted'
                 WHERE id = $1 AND dead_lettered_at IS NULL",
                &[&id],
            )
            .await?;
        Ok(())
    }

    /// C95-R2-01: a successful upsert whose `DELETE` failed must still retire
    /// the row. No new column or migration: `vector_state` already carries the
    /// other terminal tokens, and `LIST_PENDING_SQL` selects only `'pending'`.
    /// The `dead_lettered_at IS NULL` guard preserves an already-audited
    /// decision. Only the id is bound; no row value is read into a log record.
    async fn mark_synced(&self, id: Uuid) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "UPDATE pending_embeddings
                 SET vector_state = 'synced'
                 WHERE id = $1 AND dead_lettered_at IS NULL",
                &[&id],
            )
            .await?;
        Ok(())
    }

    async fn observe_state_counts(&self) {
        // Best-effort by construction (I63-A / I65-B / I69-D): an aggregate
        // failure must never turn an already-durable terminal write into a
        // reported store failure. Only the two bare COUNTs reach the metrics
        // layer; no row value is ever read.
        let Ok(client) = self.pool.get().await else {
            return;
        };
        if let Ok(row) = client.query_one(OUTBOX_STATE_COUNTS_SQL, &[]).await {
            let pending: i64 = row.get(0);
            let exhausted: i64 = row.get(1);
            crate::http::observe_pending_embeddings(pending);
            crate::http::observe_exhausted_embeddings(exhausted);
        }
    }
}
