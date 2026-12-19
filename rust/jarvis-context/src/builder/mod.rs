//! Context building core

mod context;
pub(crate) mod memory;
mod outbox_store;
mod reconcile;
mod search;

#[cfg(test)]
mod log_safety_tests;
#[cfg(test)]
mod ordering_tests;
#[cfg(test)]
mod tests;

use anyhow::Result;
use chrono::{DateTime, Utc};
use jarvis_core::{MemoryEntry, UnifiedEvent};
use qdrant_client::Qdrant;
use serde_json::Value;
use std::sync::Arc;
use tracing::{instrument, warn};
use uuid::Uuid;

use context::{mask_event_payload, prepare_context};
use outbox_store::{PgPendingStore, QdrantVectorSink};
use reconcile::{reconcile_pending, store_memory_after_insert};
use search::{
    ErrorKind, attach_scores, overfetch_limit, query_embedding_outcome, reorder_by_ids,
    retain_unexpired, select_top_valid, validate_search_vector,
};

#[cfg(test)]
use context::{
    ESTIMATED_UTF8_BYTES_PER_TOKEN, apply_token_budget, build_embed_query,
    truncate_context_to_tokens,
};
#[cfg(test)]
use outbox_store::{
    BACKFILL_EXHAUSTED_SQL, LIST_PENDING_SQL, MAX_RECONCILE_ATTEMPTS, MAX_RETRY_BACKOFF_MINUTES,
    OUTBOX_STATE_COUNTS_SQL, PendingEmbedding, PendingStore, RECONCILE_BATCH_LIMIT, VectorSink,
    is_non_finite_vector, is_retry_due, is_unrecoverable_poison, next_retry_state,
    parse_embedding_json, retry_backoff,
};
#[cfg(test)]
use reconcile::{
    DeadLetterCounters, MemoryRowDeleter, Reembed, dead_letter_retry_with, store_memory_with_sinks,
    vector_for_pending, vector_for_pending_with,
};
#[cfg(test)]
use search::{
    EXPIRY_OVERFETCH_FACTOR, discard_qdrant_error, entries_from_raw_points, error_kind, is_expired,
    parse_point_id,
};

pub struct Builder {
    config: crate::config::ContextConfig,
    pg_pool: Arc<deadpool_postgres::Pool>,
    qdrant_client: Arc<Qdrant>,
    pii_filter: Arc<crate::pii::PiiFilter>,
    embedding: crate::embedding::EmbeddingClient,
}

impl Builder {
    pub async fn new(
        config: crate::config::ContextConfig,
        pg_pool: Arc<deadpool_postgres::Pool>,
        qdrant_client: Arc<Qdrant>,
        pii_filter: Arc<crate::pii::PiiFilter>,
    ) -> Result<Self> {
        // Ensure the collection exists with the configured vector size; a
        // model change alone must not silently leave a 384-dim collection.
        memory::ensure_collection(
            &qdrant_client,
            &config.collection_name,
            config.embedding_dim,
        )
        .await?;

        let embedding = crate::embedding::EmbeddingClient::from_config(&config)?;
        if !embedding.is_enabled() {
            warn!(
                "Embedding endpoint not configured; memory vector search is disabled \
                 (set JARVIS_CONTEXT_EMBEDDING_URL)"
            );
        }

        Ok(Self {
            config,
            pg_pool,
            qdrant_client,
            pii_filter,
            embedding,
        })
    }

    #[instrument(skip(self, event))]
    pub async fn build_context(&self, event: &UnifiedEvent) -> Result<Value> {
        // One UTC snapshot keeps the expiry boundary and the context timestamp
        // consistent across both memory paths.
        let now = Utc::now();

        // 1. Redact before anything derived from the payload leaves the
        // process (issue #7: the embedding request used to carry the raw
        // payload). The masked value is reused for the context body, so the
        // two paths cannot diverge.
        let (masked_payload, query) =
            mask_event_payload(self.pii_filter.as_ref(), &event.event_type, &event.payload)?;

        // 2. Search relevant memories with the masked, byte-bounded query
        let memories = self.search_memory_at(&query, 10, now).await?;

        // 3. Get recent conversation history
        let recent = self.get_recent_memories_at(20, now).await?;

        // 4. Build context object
        let context = serde_json::json!({
            "event": {
                "id": event.id,
                "source": event.source,
                "type": event.event_type,
                "payload": masked_payload,
                "timestamp": event.timestamp,
                "correlation_id": event.correlation_id,
            },
            "memories": memories,
            "recent": recent,
            "timestamp": now,
        });

        // 5/6. Redact PII again (idempotent, covers memories/recent), then
        // truncate to the token budget.
        prepare_context(
            self.pii_filter.as_ref(),
            context,
            self.config.max_context_tokens,
        )
    }

    pub async fn store_memory(&self, memory: MemoryEntry) -> Result<()> {
        // I55-A: fail closed at the core write boundary as well. Both
        // transports already reject these inputs at ingress with a bare 400 /
        // `InvalidArgument` through the shared validator; rechecking here also
        // covers direct callers that bypass an ingress. The returned
        // `InvalidInput` is mapped back to the transport's input error by
        // `internal_status` / `log_internal_error`, never to a 500.
        crate::config::validation::validate_memory_for_store(&memory, self.config.embedding_dim)?;
        // Store in PostgreSQL
        let client = self.pg_pool.get().await?;
        client.execute(
            "INSERT INTO memories (id, content, metadata, source, created_at, updated_at, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (id) DO UPDATE SET content = $2, metadata = $3, source = $4,
             updated_at = $6, expires_at = $7",
            &[
                &memory.id,
                &memory.content,
                &memory.metadata,
                &memory.source,
                &memory.created_at,
                &memory.updated_at,
                &memory.expires_at,
            ],
        ).await?;
        // Release the PG connection before Qdrant I/O and outbox/compensation
        // writes, which acquire a connection from the same pool. Holding two
        // connections per concurrent `store_memory` deadlocks the pool at N
        // concurrent writers.
        drop(client);

        // Store embedding in Qdrant. If that fails, queue the memory in
        // `pending_embeddings` so the next startup can reconcile it (P1-2).
        let sink = QdrantVectorSink {
            client: self.qdrant_client.clone(),
            collection: self.config.collection_name.clone(),
        };
        let outbox = PgPendingStore {
            pool: self.pg_pool.clone(),
        };
        // C96-R2-01: the INSERT above is auto-committed. If both the Qdrant
        // upsert and the outbox enqueue fail, the row would be orphaned (no
        // reconcile path can find it), so the compensation-aware stage deletes
        // it before returning the original Qdrant error. The public ingress
        // contract (fresh UUID per accepted memory) makes that DELETE safe.
        store_memory_after_insert(&memory, &sink, &outbox, self.pg_pool.as_ref()).await
    }

    /// Retry vector upserts queued after a Qdrant failure (P1-2).
    ///
    /// Called once from [`crate::ContextBuilder::new`] at startup. Reconcile
    /// never fails startup: a failed retry warns and leaves its row for the
    /// next start.
    pub(crate) async fn reconcile_pending_embeddings(&self) {
        let sink = QdrantVectorSink {
            client: self.qdrant_client.clone(),
            collection: self.config.collection_name.clone(),
        };
        let outbox = PgPendingStore {
            pool: self.pg_pool.clone(),
        };
        reconcile_pending(
            &outbox,
            &sink,
            Some(&self.embedding),
            self.config.embedding_dim,
        )
        .await;
    }

    pub async fn search_memory(&self, query: &str, limit: usize) -> Result<Vec<MemoryEntry>> {
        self.search_memory_at(query, limit, Utc::now()).await
    }

    /// Same as [`Builder::search_memory`] with an injectable UTC `now`, so the
    /// expiry boundary is deterministic in tests.
    async fn search_memory_at(
        &self,
        query: &str,
        limit: usize,
        now: DateTime<Utc>,
    ) -> Result<Vec<MemoryEntry>> {
        // Only an unconfigured endpoint is an intentional skip. A real
        // embed() failure is propagated, never disguised as an empty result.
        let embed_result = if self.embedding.is_enabled() {
            Some(self.embedding.embed(query).await)
        } else {
            None
        };
        let embedding = match query_embedding_outcome(embed_result, self.config.embedding_dim)? {
            Some(embedding) => embedding,
            None => return Ok(Vec::new()),
        };

        // Defense in depth: re-gate the query vector with the configured
        // dimension immediately before the Qdrant search. `query_embedding_outcome`
        // already validates it, but this keeps the sink boundary safe even if a
        // future caller bypasses that helper. The `InvalidInput` keeps the
        // fixed 400 / `InvalidArgument` mapping at both transports.
        validate_search_vector(&embedding, self.config.embedding_dim)?;

        // Search Qdrant with an over-fetched limit (Round 19 B3): expired hits
        // must not consume the caller's top-K slots. Keep the score alongside
        // each id: the PostgreSQL refetch below only returns row columns and
        // cannot recover it (P1-1).
        let results = memory::search_vectors(
            &self.qdrant_client,
            &self.config.collection_name,
            &embedding,
            overfetch_limit(limit),
        )
        .await?;
        let ids: Vec<Uuid> = results.iter().map(|(id, _)| *id).collect();
        let scores: std::collections::HashMap<Uuid, Option<f32>> = results.into_iter().collect();

        // Fetch full entries from PostgreSQL, then reassemble in Qdrant's
        // relevance order (P1-1). Expired rows are excluded by SQL and filtered
        // again in Rust so the same UTC `<=` boundary holds on both sides.
        // Both gates run on the over-fetched pool so an expired hit cannot
        // crowd out a valid memory before the final trim (Round 19 B3).
        let client = self.pg_pool.get().await?;
        let rows = client.query(
            "SELECT id, content, metadata, source, created_at, updated_at, expires_at FROM memories WHERE id = ANY($1) AND (expires_at IS NULL OR expires_at > $2)",
            &[&ids, &now],
        ).await?;

        let fetched: Vec<MemoryEntry> = rows
            .into_iter()
            .map(|row| MemoryEntry {
                id: row.get(0),
                content: row.get(1),
                embedding: vec![],
                metadata: row.get(2),
                source: row.get(3),
                created_at: row.get(4),
                updated_at: row.get(5),
                expires_at: row.get(6),
                score: None,
            })
            .collect();
        // `ids` came from the over-fetched Qdrant result, so the reordered list
        // can be longer than the caller's limit. `select_top_valid` applies the
        // expiry gate and trims back to the requested result size.
        Ok(attach_scores(
            select_top_valid(reorder_by_ids(fetched, &ids), now, limit),
            &scores,
        ))
    }

    /// Recent memories with an injectable UTC `now`; expired entries
    /// (`expires_at <= now`) never reach the assembled context.
    async fn get_recent_memories_at(
        &self,
        limit: usize,
        now: DateTime<Utc>,
    ) -> Result<Vec<MemoryEntry>> {
        let client = self.pg_pool.get().await?;
        let rows = client
            .query(
                "SELECT id, content, metadata, source, created_at, updated_at, expires_at
             FROM memories
             WHERE expires_at IS NULL OR expires_at > $1
             ORDER BY created_at DESC LIMIT $2",
                &[&now, &(limit as i64)],
            )
            .await?;

        let entries: Vec<MemoryEntry> = rows
            .into_iter()
            .map(|row| MemoryEntry {
                id: row.get(0),
                content: row.get(1),
                embedding: vec![],
                metadata: row.get(2),
                source: row.get(3),
                created_at: row.get(4),
                updated_at: row.get(5),
                expires_at: row.get(6),
                score: None,
            })
            .collect();
        Ok(retain_unexpired(entries, now))
    }
}
