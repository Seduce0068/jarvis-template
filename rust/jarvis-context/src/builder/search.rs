use crate::config::validation::validate_embedding;
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use jarvis_core::MemoryEntry;
use tracing::warn;
use uuid::Uuid;

/// Fixed-vocabulary error categories for builder-layer warnings.
///
/// The full `anyhow` chain is deliberately never formatted into a log record:
/// it can carry Qdrant URLs and response fragments, PostgreSQL connection and
/// statement details, and outbox re-embedding content. Only these tokens reach
/// OTLP/Grafana. The `ContextError` mapping mirrors `grpc::error_kind` and the
/// transport policy; the two extra variants cover the injectable seams
/// (persistence outbox) and embedding failures, which are plain `anyhow::Error`
/// rather than `ContextError`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ErrorKind {
    Database,
    Qdrant,
    Pii,
    Config,
    Grpc,
    Serialization,
    Persistence,
    Embedding,
}

impl ErrorKind {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Database => "database",
            Self::Qdrant => "qdrant",
            Self::Pii => "pii",
            Self::Config => "config",
            Self::Grpc => "grpc",
            Self::Serialization => "serialization",
            Self::Persistence => "persistence",
            Self::Embedding => "embedding",
        }
    }
}

/// Reduce an internal error to a fixed category, never to its message.
///
/// `fallback` is the calling site's own dependency class for errors that are
/// not a `ContextError` (the `VectorSink`/`PendingStore` seams return
/// `anyhow::Result`, and embedding failures are raised with `bail!`). No part
/// of the error's `Display` or `Debug` is ever read here.
pub(super) fn error_kind(err: &anyhow::Error, fallback: ErrorKind) -> &'static str {
    match err.downcast_ref::<crate::error::ContextError>() {
        Some(crate::error::ContextError::Database(_)) => ErrorKind::Database.as_str(),
        Some(crate::error::ContextError::Qdrant(_)) => ErrorKind::Qdrant.as_str(),
        Some(crate::error::ContextError::Pii(_)) => ErrorKind::Pii.as_str(),
        Some(crate::error::ContextError::Config(_)) => ErrorKind::Config.as_str(),
        Some(crate::error::ContextError::Grpc(_)) => ErrorKind::Grpc.as_str(),
        Some(crate::error::ContextError::Serialization(_)) => ErrorKind::Serialization.as_str(),
        None => fallback.as_str(),
    }
}

/// Reduce any Qdrant client failure to the fixed `error_kind` vocabulary.
///
/// The raw error `E` is consumed by `_` and never formatted: its `Display` can
/// embed endpoint URLs and response fragments. Only the private-token newtype
/// `crate::error::QdrantErrorKind` (here: its `FAILED` constant) is accepted by
/// the `ContextError::qdrant` constructor, so the returned error chain cannot
/// carry client-supplied text into stderr/journal/OTLP. Every Qdrant call site
/// in this module uses this single mapper.
pub(super) fn discard_qdrant_error<T, E>(
    result: std::result::Result<T, E>,
) -> std::result::Result<T, crate::error::ContextError> {
    result.map_err(|_| crate::error::ContextError::qdrant(crate::error::QdrantErrorKind::FAILED))
}

/// Reassemble PostgreSQL rows in the relevance order supplied by Qdrant.
/// `WHERE id = ANY($1)` does not preserve the input order, so without this
/// the vector-search ranking is silently discarded (P1-1).
pub(super) fn reorder_by_ids(entries: Vec<MemoryEntry>, ids: &[Uuid]) -> Vec<MemoryEntry> {
    let mut by_id: std::collections::HashMap<Uuid, MemoryEntry> =
        entries.into_iter().map(|entry| (entry.id, entry)).collect();
    ids.iter().filter_map(|id| by_id.remove(id)).collect()
}

/// Attach Qdrant similarity scores captured before the PostgreSQL refetch.
///
/// The refetch only returns row columns, so the score would otherwise be lost
/// (P1-1). Kept pure so both the relevance order and the score values are
/// testable without a live Qdrant server. An id without a matching score keeps
/// `None`, which stays distinguishable from a genuine zero score.
pub(super) fn attach_scores(
    entries: Vec<MemoryEntry>,
    scores: &std::collections::HashMap<Uuid, Option<f32>>,
) -> Vec<MemoryEntry> {
    entries
        .into_iter()
        .map(|mut entry| {
            entry.score = scores.get(&entry.id).copied().flatten();
            entry
        })
        .collect()
}

/// A memory is expired once `expires_at <= now` (UTC). The boundary is
/// inclusive: an entry expiring exactly at `now` is already expired. `None`
/// means the entry never expires.
pub(super) fn is_expired(expires_at: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    expires_at.is_some_and(|expires_at| expires_at <= now)
}

/// Keep only memories still valid at `now`, preserving the input order.
pub(super) fn retain_unexpired(entries: Vec<MemoryEntry>, now: DateTime<Utc>) -> Vec<MemoryEntry> {
    entries
        .into_iter()
        .filter(|entry| !is_expired(entry.expires_at, now))
        .collect()
}

/// How many candidates to request from Qdrant for a caller limit of `limit`.
///
/// Policy for the expired-hits problem (Round 19 B3): a memory point's Qdrant
/// payload carries only `metadata` (see [`memory::upsert_vector`]) — it does
/// **not** contain `expires_at`. A server-side `expires_at` payload filter on
/// `SearchPoints` is therefore not applied: it would either match nothing on
/// legacy points that lack the field, or silently drop valid points whose
/// `metadata` happens to carry an `expires_at` key. Instead, PostgreSQL's
/// `expires_at IS NULL OR expires_at > $now` stays the authoritative expiry
/// gate, Qdrant is asked for a wider candidate pool, and the pool is filtered
/// then trimmed back to `limit`. That way an expired hit ranked in the top-K
/// cannot steal a slot from a still-valid memory.
pub(super) const EXPIRY_OVERFETCH_FACTOR: usize = 2;

/// Candidate count sent to Qdrant for a caller limit of `limit`. Pure so the
/// over-fetch policy is directly testable without a live Qdrant connection.
pub(super) fn overfetch_limit(limit: usize) -> usize {
    limit.saturating_mul(EXPIRY_OVERFETCH_FACTOR)
}

/// Final top-`limit` selection after the expiry gate.
///
/// `candidates` must be in Qdrant relevance order. Expired entries are removed
/// here with the same inclusive `<=` boundary SQL uses, *before* trimming, so
/// they cannot occupy a slot that a valid memory should fill. Kept pure so the
/// regression is testable without Qdrant/PostgreSQL.
pub(super) fn select_top_valid(
    candidates: Vec<MemoryEntry>,
    now: DateTime<Utc>,
    limit: usize,
) -> Vec<MemoryEntry> {
    retain_unexpired(candidates, now)
        .into_iter()
        .take(limit)
        .collect()
}

/// Classify the outcome of producing a query embedding.
///
/// `None` means the endpoint is intentionally unconfigured: vector search is
/// skipped by design and PostgreSQL-backed recent memories still work.
/// `Some(Err(..))` is a genuine `embed()` failure and is propagated with
/// context, so no caller can mistake a failed embedding for a search that
/// simply found no results.
///
/// `Some(Ok(vector))` is gated through the shared embedding validator with the
/// configured dimension. The embedding service is an upstream dependency, so a
/// non-finite component (including a finite f64 saturated by the f32 cast) can
/// still arrive here; letting it through would reach `search_vectors` and
/// Qdrant's distance computation. The returned `InvalidInput` keeps the fixed
/// 400 / `InvalidArgument` vocabulary instead of a bare internal failure.
pub(super) fn query_embedding_outcome(
    embed_result: Option<anyhow::Result<Vec<f32>>>,
    embedding_dim: usize,
) -> anyhow::Result<Option<Vec<f32>>> {
    match embed_result {
        None => {
            warn!("memory vector search skipped: embedding endpoint not configured");
            Ok(None)
        }
        Some(result) => {
            let embedding = result.context("producing query embedding for memory vector search")?;
            validate_embedding(&embedding, embedding_dim)?;
            Ok(Some(embedding))
        }
    }
}

/// Gate the query vector immediately before `search_vectors`. Kept as a pure
/// helper so this boundary's non-finite rejection is testable without a live
/// Qdrant client. The `InvalidInput` keeps the fixed 400 / `InvalidArgument`
/// vocabulary at both transports.
pub(super) fn validate_search_vector(embedding: &[f32], embedding_dim: usize) -> Result<()> {
    validate_embedding(embedding, embedding_dim)?;
    Ok(())
}

/// Payload fields of a Qdrant scored point, keyed by payload name.
pub(super) type QdrantPayload = std::collections::HashMap<String, qdrant_client::qdrant::Value>;

/// Map a raw Qdrant point id string to a `Uuid`.
///
/// Returns `None` for a missing or malformed id instead of fabricating a
/// `Uuid::nil()` (or a random v4). A fabricated id would silently leak into
/// the caller's search results as if Qdrant had returned a real memory.
pub(super) fn parse_point_id(id_str: Option<&str>) -> Option<Uuid> {
    Uuid::parse_str(id_str?).ok()
}

/// Convert Qdrant scored-point fields into memory entries, skipping every
/// point whose id is missing or not a valid UUID.
///
/// This is the single place a Qdrant result becomes a `MemoryEntry`, so the
/// "no invalid ids" guarantee is testable without a live Qdrant connection.
/// Skipped points are reported with a warning rather than injected as a nil
/// UUID; a nil id must never reach `reorder_by_ids` or the SQL `ANY($1)` list.
pub(super) fn entries_from_raw_points(
    points: Vec<(Option<String>, QdrantPayload)>,
) -> Vec<MemoryEntry> {
    let now = Utc::now();
    points
        .into_iter()
        .filter_map(|(id_str, payload)| {
            let id = match parse_point_id(id_str.as_deref()) {
                Some(id) => id,
                None => {
                    warn!("skipping Qdrant result with missing or invalid point id: {id_str:?}");
                    return None;
                }
            };
            Some(MemoryEntry {
                id,
                content: String::new(), // Fetched from PostgreSQL afterwards.
                embedding: vec![],
                metadata: serde_json::to_value(payload).unwrap_or_default(),
                source: String::new(),
                created_at: now,
                updated_at: now,
                expires_at: None,
                score: None, // Filled from the Qdrant score after the refetch.
            })
        })
        .collect()
}
