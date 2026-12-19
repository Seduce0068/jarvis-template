use super::{attach_scores, reorder_by_ids};
use jarvis_core::MemoryEntry;
use serde_json::json;
use uuid::Uuid;

fn entry(id: Uuid) -> MemoryEntry {
    MemoryEntry {
        id,
        content: String::new(),
        embedding: vec![],
        metadata: json!({}),
        source: String::new(),
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
        expires_at: None,
        score: None,
    }
}

#[test]
fn reorder_preserves_qdrant_relevance_order() {
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    let c = Uuid::new_v4();
    let fetched = vec![entry(c), entry(a), entry(b)];
    assert_eq!(
        reorder_by_ids(fetched, &[b, a, c])
            .iter()
            .map(|e| e.id)
            .collect::<Vec<_>>(),
        vec![b, a, c]
    );
}

#[test]
fn reorder_skips_missing_and_extra_rows() {
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    let reordered = reorder_by_ids(vec![entry(a), entry(Uuid::new_v4())], &[b, a]);
    assert_eq!(reordered.iter().map(|e| e.id).collect::<Vec<_>>(), vec![a]);
}

/// P1-1: relevance order and scores must survive the PostgreSQL refetch
/// together. Pure test: no Qdrant/PostgreSQL connection is involved.
#[test]
fn reorder_then_attach_scores_keeps_order_and_scores() {
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    let c = Uuid::new_v4();
    let fetched = vec![entry(c), entry(a), entry(b)];
    let scores =
        std::collections::HashMap::from([(a, Some(0.9_f32)), (b, Some(0.5)), (c, Some(0.7))]);

    let ordered = attach_scores(reorder_by_ids(fetched, &[b, a, c]), &scores);

    assert_eq!(
        ordered.iter().map(|e| (e.id, e.score)).collect::<Vec<_>>(),
        vec![(b, Some(0.5)), (a, Some(0.9)), (c, Some(0.7))],
        "score must follow its id after reordering"
    );
}

/// A zero score is a real vector-search result and must not be confused
/// with a missing score from a non-ranked (PostgreSQL-only) path.
#[test]
fn attach_scores_distinguishes_zero_from_missing() {
    let ranked = Uuid::new_v4();
    let unranked = Uuid::new_v4();
    let scores = std::collections::HashMap::from([(ranked, Some(0.0_f32))]);

    let attached = attach_scores(vec![entry(ranked), entry(unranked)], &scores);

    assert_eq!(attached[0].score, Some(0.0));
    assert_eq!(attached[1].score, None);
}

/// C60-R2-01: a score that Qdrant could not supply is carried as `None`
/// all the way to `MemoryEntry`; it must never be fabricated as `0.0`.
#[test]
fn attach_scores_keeps_explicit_none_from_qdrant() {
    let ranked = Uuid::new_v4();
    let unscored = Uuid::new_v4();
    let scores = std::collections::HashMap::from([(ranked, Some(0.0_f32)), (unscored, None)]);

    let attached = attach_scores(vec![entry(ranked), entry(unscored)], &scores);

    assert_eq!(attached[0].score, Some(0.0));
    assert_eq!(attached[1].score, None);
}
