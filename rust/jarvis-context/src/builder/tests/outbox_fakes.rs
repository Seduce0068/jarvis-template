use super::*;
use serde_json::json;

// --- P1-2 outbox / reconcile regression harness (no live services) ---

/// Scripted Qdrant sink. `true` = successful upsert, `false` = injected
/// failure. No network is touched, so the failure is deterministic.
pub(super) struct ScriptedSink {
    pub(super) results: std::sync::Mutex<Vec<bool>>,
}

impl ScriptedSink {
    pub(super) fn new(results: Vec<bool>) -> Self {
        Self {
            results: std::sync::Mutex::new(results),
        }
    }
}

#[async_trait::async_trait]
impl VectorSink for ScriptedSink {
    async fn upsert(&self, _memory: &MemoryEntry) -> Result<()> {
        let ok = self.results.lock().expect("script lock").remove(0);
        if ok {
            Ok(())
        } else {
            anyhow::bail!("injected Qdrant upsert failure")
        }
    }
}

/// In-memory stand-in for the `pending_embeddings` table.
///
/// `respect_backoff` selects whether `list` applies the same
/// `next_retry_at IS NULL OR next_retry_at <= NOW()` gate as the production
/// SQL. The pre-existing reconcile tests deliberately keep it off: they
/// assert the retry/removal mechanics and immediately run a second pass,
/// which would not be due under a real clock. The head-of-line regression
/// test turns it on to exercise the actual selection policy.
#[derive(Default)]
pub(super) struct MemoryOutbox {
    pub(super) rows: std::sync::Mutex<Vec<PendingEmbedding>>,
    pub(super) respect_backoff: bool,
}

impl MemoryOutbox {
    pub(super) fn with_rows(rows: Vec<PendingEmbedding>) -> Self {
        Self {
            rows: std::sync::Mutex::new(rows),
            respect_backoff: false,
        }
    }

    pub(super) fn with_backoff_filter(rows: Vec<PendingEmbedding>) -> Self {
        Self {
            rows: std::sync::Mutex::new(rows),
            respect_backoff: true,
        }
    }

    pub(super) fn count(&self) -> usize {
        self.rows.lock().expect("outbox lock").len()
    }

    pub(super) fn snapshot(&self) -> Vec<PendingEmbedding> {
        self.rows.lock().expect("outbox lock").clone()
    }
}

#[async_trait::async_trait]
impl PendingStore for MemoryOutbox {
    async fn record(&self, memory: &MemoryEntry, embedding: &[f32]) -> Result<()> {
        self.rows
            .lock()
            .expect("outbox lock")
            .push(PendingEmbedding {
                id: memory.id,
                content: memory.content.clone(),
                metadata: memory.metadata.clone(),
                embedding: embedding.to_vec(),
                attempts: 0,
                next_retry_at: None,
                vector_state: "pending",
            });
        Ok(())
    }

    async fn list(&self, limit: usize) -> Result<Vec<PendingEmbedding>> {
        let now = Utc::now();
        // Mirror the production SQL gates: only `'pending'` rows enter a
        // batch (C95-R2-01), exhausted rows never do (I61-B), and deferred
        // rows only when due (I30-C).
        Ok(self
            .rows
            .lock()
            .expect("outbox lock")
            .iter()
            .filter(|row| row.vector_state == "pending")
            .filter(|row| row.attempts < MAX_RECONCILE_ATTEMPTS)
            .filter(|row| !self.respect_backoff || is_retry_due(row.next_retry_at, now))
            .take(limit)
            .cloned()
            .collect())
    }

    async fn remove(&self, id: Uuid) -> Result<()> {
        self.rows
            .lock()
            .expect("outbox lock")
            .retain(|row| row.id != id);
        Ok(())
    }

    async fn mark_failed(
        &self,
        id: Uuid,
        attempts: i32,
        next_retry_at: DateTime<Utc>,
    ) -> Result<()> {
        let mut rows = self.rows.lock().expect("outbox lock");
        if let Some(row) = rows.iter_mut().find(|row| row.id == id) {
            row.attempts = attempts;
            row.next_retry_at = Some(next_retry_at);
        }
        Ok(())
    }

    async fn mark_exhausted(&self, id: Uuid) -> Result<()> {
        let mut rows = self.rows.lock().expect("outbox lock");
        if let Some(row) = rows.iter_mut().find(|row| row.id == id) {
            row.vector_state = "exhausted";
        }
        Ok(())
    }

    async fn mark_synced(&self, id: Uuid) -> Result<()> {
        let mut rows = self.rows.lock().expect("outbox lock");
        if let Some(row) = rows.iter_mut().find(|row| row.id == id) {
            row.vector_state = "synced";
        }
        Ok(())
    }
}

/// A row plus the terminal decision a production `dead_letter` writes. The
/// PostgreSQL table stores `dead_lettered_at`/`vector_state` as columns; the
/// test store keeps them beside the row so retention and the selection gate
/// are both observable without a database.
#[derive(Clone, Debug)]
pub(super) struct RetainedRow {
    pub(super) pending: PendingEmbedding,
    pub(super) dead_lettered_at: Option<DateTime<Utc>>,
    pub(super) vector_state: &'static str,
}

/// Persistence-mirroring outbox for the Round 61 / migration 005 policy:
/// `dead_letter` keeps the row and marks it, `list` applies the same
/// `dead_lettered_at IS NULL` exclusion as `LIST_PENDING_SQL`. This is the
/// seam the behavioural gate tests use instead of matching SQL text.
pub(super) struct RetainingOutbox {
    pub(super) rows: std::sync::Mutex<Vec<RetainedRow>>,
}

impl RetainingOutbox {
    pub(super) fn new(rows: Vec<PendingEmbedding>) -> Self {
        Self {
            rows: std::sync::Mutex::new(
                rows.into_iter()
                    .map(|pending| RetainedRow {
                        pending,
                        dead_lettered_at: None,
                        vector_state: "pending",
                    })
                    .collect(),
            ),
        }
    }

    pub(super) fn snapshot(&self) -> Vec<RetainedRow> {
        self.rows.lock().expect("outbox lock").clone()
    }
}

#[async_trait::async_trait]
impl PendingStore for RetainingOutbox {
    async fn record(&self, _memory: &MemoryEntry, _embedding: &[f32]) -> Result<()> {
        Ok(())
    }

    async fn list(&self, limit: usize) -> Result<Vec<PendingEmbedding>> {
        let now = Utc::now();
        Ok(self
            .rows
            .lock()
            .expect("outbox lock")
            .iter()
            .filter(|row| row.dead_lettered_at.is_none())
            .filter(|row| row.vector_state == "pending")
            .filter(|row| row.pending.attempts < MAX_RECONCILE_ATTEMPTS)
            .filter(|row| is_retry_due(row.pending.next_retry_at, now))
            .take(limit)
            .map(|row| row.pending.clone())
            .collect())
    }

    async fn remove(&self, id: Uuid) -> Result<()> {
        self.rows
            .lock()
            .expect("outbox lock")
            .retain(|row| row.pending.id != id);
        Ok(())
    }

    async fn mark_failed(
        &self,
        id: Uuid,
        attempts: i32,
        next_retry_at: DateTime<Utc>,
    ) -> Result<()> {
        let mut rows = self.rows.lock().expect("outbox lock");
        if let Some(row) = rows.iter_mut().find(|row| row.pending.id == id) {
            row.pending.attempts = attempts;
            row.pending.next_retry_at = Some(next_retry_at);
        }
        Ok(())
    }

    async fn mark_synced(&self, id: Uuid) -> Result<()> {
        let mut rows = self.rows.lock().expect("outbox lock");
        if let Some(row) = rows.iter_mut().find(|row| row.pending.id == id) {
            row.vector_state = "synced";
        }
        Ok(())
    }

    async fn dead_letter(&self, id: Uuid, at: DateTime<Utc>) -> Result<()> {
        let mut rows = self.rows.lock().expect("outbox lock");
        let row = rows
            .iter_mut()
            .find(|row| row.pending.id == id)
            .expect("dead-letter target must still be retained");
        row.dead_lettered_at = Some(at);
        row.vector_state = "dead_lettered";
        Ok(())
    }
}

pub(super) fn pending_entry() -> PendingEmbedding {
    PendingEmbedding {
        id: Uuid::new_v4(),
        content: "queued after a Qdrant failure".into(),
        metadata: json!({ "kind": "outbox-regression" }),
        embedding: vec![0.1; 384],
        attempts: 0,
        next_retry_at: None,
        vector_state: "pending",
    }
}

pub(super) fn disabled_embedder() -> crate::embedding::EmbeddingClient {
    let config = crate::config::ContextConfig::default();
    let client = crate::embedding::EmbeddingClient::from_config(&config)
        .expect("client builds without a configured endpoint");
    assert!(!client.is_enabled());
    client
}
