use crate::config::validation::MAX_QUERY_BYTES;
use anyhow::Result;
use serde_json::Value;
use tracing::warn;

/// Pure composition of the two post-assembly steps in `build_context`:
/// redact PII first, then apply the token budget. Kept separate from DB and
/// Qdrant access so the ordering and its effect are directly testable.
pub(super) fn prepare_context(
    pii_filter: &crate::pii::PiiFilter,
    context: Value,
    max_tokens: usize,
) -> Result<Value> {
    let context = pii_filter.filter(context)?;
    truncate_context_to_tokens(context, max_tokens)
}

/// Redact the event payload and derive the embedding query from the masked
/// value in one step.
///
/// INVARIANT (issue #7): no embedding request may carry an unmasked payload.
/// Keeping the masking and the query construction in one pure function means
/// `build_context` cannot wire the raw payload back into `search_memory_at`,
/// and tests can assert the exact pair that production uses.
pub(super) fn mask_event_payload(
    pii_filter: &crate::pii::PiiFilter,
    event_type: &str,
    payload: &Value,
) -> Result<(Value, String)> {
    let masked = pii_filter.filter(payload.clone())?;
    let masked_type_val = pii_filter.filter(Value::String(event_type.to_owned()))?;
    let masked_event_type = masked_type_val.as_str().unwrap_or(event_type);
    let query = build_embed_query(masked_event_type, &masked);
    Ok((masked, query))
}

/// Compose the embedding query from the event type and the already-masked
/// payload, bounded to [`MAX_QUERY_BYTES`].
pub(super) fn build_embed_query(event_type: &str, masked_payload: &Value) -> String {
    let joined = format!("{event_type} {masked_payload}");
    truncate_utf8(&joined, MAX_QUERY_BYTES).to_owned()
}

/// Longest prefix of `s` that is at most `max` bytes and ends on a UTF-8
/// character boundary.
///
/// Slicing at a raw byte offset can split a multi-byte character, which
/// panics, so the end is pulled back to the previous boundary.
pub(super) fn truncate_utf8(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Estimated UTF-8 bytes per token used by the coarse budget check below.
///
/// This is a heuristic for typical (mostly ASCII / English) text, not a real
/// tokenizer count. The actual bytes-per-token ratio varies with the model,
/// language, and content, so the budget check is intentionally approximate.
pub(super) const ESTIMATED_UTF8_BYTES_PER_TOKEN: usize = 4;

/// The observable outcome of applying the token budget. `None` means the
/// context fit and no section was dropped. When truncation happens, the report
/// carries only the dropped section names and the approximate serialized sizes
/// — never content — so it is safe both to log and to assert on in tests
/// without capturing `tracing` output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TruncationReport {
    pub(super) before_bytes: usize,
    pub(super) after_bytes: usize,
    /// Whether the trimmed context still exceeds the estimated budget. Because
    /// `event.payload` is preserved, an oversized payload alone can keep the
    /// result above budget even after `memories`/`recent` were emptied.
    pub(super) still_exceeds_budget: bool,
}

/// Drop the memory arrays when the serialized context appears to exceed the
/// configured token budget.
///
/// The budget is only *estimated*: `str::len()` counts UTF-8 **bytes**, not
/// Unicode characters, and one token is approximated as roughly
/// [`ESTIMATED_UTF8_BYTES_PER_TOKEN`] bytes for typical text. A token is
/// therefore neither a character nor a byte: this is a coarse heuristic, not
/// a tokenizer, and non-ASCII text (e.g. Japanese, where a character commonly
/// occupies 3 UTF-8 bytes) will be over-counted.
///
/// `event.payload` is deliberately preserved — dropping it would lose the event
/// data callers rely on. As a result, when the payload alone is larger than the
/// budget, emptying `memories`/`recent` cannot bring the context back under it;
/// [`TruncationReport::still_exceeds_budget`] records that state. Consequently
/// `max_context_tokens` is a best-effort target, not an absolute guarantee.
pub(super) fn truncate_context_to_tokens(context: Value, max_tokens: usize) -> Result<Value> {
    let (context, report) = apply_token_budget(context, max_tokens)?;
    if let Some(report) = report {
        warn!(
            before_bytes = report.before_bytes,
            after_bytes = report.after_bytes,
            sections = "memories,recent",
            "context exceeded estimated token budget; dropped memory sections"
        );
    }
    Ok(context)
}

/// Pure core of the token-budget step. Returns the (possibly trimmed) context
/// together with a [`TruncationReport`] when the memory arrays were emptied, or
/// `None` when the context was left untouched. The decision itself depends only
/// on the inputs (no I/O and no clock), so it stays directly testable; the only
/// side effect is a single fixed-vocabulary warning when the budget is still
/// exceeded, which carries neither sizes nor payload content.
pub(super) fn apply_token_budget(
    mut context: Value,
    max_tokens: usize,
) -> Result<(Value, Option<TruncationReport>)> {
    let before_bytes = serde_json::to_string(&context)?.len();
    let budget_bytes = max_tokens.saturating_mul(ESTIMATED_UTF8_BYTES_PER_TOKEN);
    if before_bytes <= budget_bytes {
        return Ok((context, None));
    }

    context["memories"] = Value::Array(vec![]);
    context["recent"] = Value::Array(vec![]);
    let after_bytes = serde_json::to_string(&context)?.len();
    let still_exceeds_budget = after_bytes > budget_bytes;
    if still_exceeds_budget {
        // Fixed vocabulary only: never log byte counts, config values, or any
        // part of the preserved `event.payload`.
        warn!(
            reason = "still_exceeds_budget",
            "context still exceeds estimated token budget after dropping memory sections"
        );
    }
    Ok((
        context,
        Some(TruncationReport {
            before_bytes,
            after_bytes,
            still_exceeds_budget,
        }),
    ))
}
