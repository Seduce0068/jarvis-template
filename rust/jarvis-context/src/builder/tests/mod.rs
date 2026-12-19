mod collection_guard;
mod context_and_search;
mod outbox_fakes;
mod outbox_reconcile;

use super::*;
use serde_json::json;

pub(super) fn entry_with_expiry(expires_at: Option<DateTime<Utc>>) -> MemoryEntry {
    MemoryEntry {
        id: Uuid::new_v4(),
        content: "entry".into(),
        embedding: vec![],
        metadata: json!({}),
        source: "test".into(),
        created_at: Utc::now(),
        updated_at: Utc::now(),
        expires_at,
        score: None,
    }
}

pub(super) fn fixed_now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-11-19T00:00:00Z")
        .expect("valid RFC 3339 timestamp")
        .with_timezone(&Utc)
}
