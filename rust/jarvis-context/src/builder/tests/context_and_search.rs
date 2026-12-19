use super::*;
use crate::config::validation::MAX_QUERY_BYTES;
use serde_json::json;
use std::collections::HashMap;

#[test]
fn context_within_budget_is_unchanged() {
    let context = json!({"memories": [1, 2], "recent": [3]});
    let output = truncate_context_to_tokens(context.clone(), 1000).expect("truncate");
    assert_eq!(output, context);
}

#[test]
fn oversized_context_drops_memory_arrays_but_keeps_event_data() {
    let context = json!({
        "memories": [{"content": "x".repeat(100)}],
        "recent": [{"content": "y".repeat(100)}],
        "event": "state_changed",
    });
    let output = truncate_context_to_tokens(context, 1).expect("truncate");
    assert_eq!(output["memories"], json!([]));
    assert_eq!(output["recent"], json!([]));
    assert_eq!(output["event"], "state_changed");
}

#[test]
fn truncation_report_is_none_when_context_fits_budget() {
    let context = json!({"memories": [1, 2], "recent": [3]});
    let before = serde_json::to_string(&context).expect("serialize").len();
    let (output, report) = apply_token_budget(context.clone(), 1000).expect("budget");

    assert_eq!(output, context, "a fitting context must not be modified");
    assert_eq!(report, None, "no truncation must produce no report");
    assert!(before <= 1000 * ESTIMATED_UTF8_BYTES_PER_TOKEN);
}

#[test]
fn truncation_report_records_only_sections_and_approximate_sizes() {
    let secret = "alice@example.com";
    let context = json!({
        "memories": [{"content": format!("contact {secret}")}],
        "recent": [{"content": "y".repeat(100)}],
        "event": "state_changed",
    });
    let (output, report) = apply_token_budget(context, 1).expect("budget");
    let report = report.expect("an oversized context must be reported");

    assert_eq!(output["memories"], json!([]));
    assert_eq!(output["recent"], json!([]));
    assert_eq!(output["event"], "state_changed");

    let budget_bytes = ESTIMATED_UTF8_BYTES_PER_TOKEN;
    assert!(
        report.before_bytes > budget_bytes,
        "truncation triggers only above the estimated budget"
    );
    assert!(
        report.after_bytes < report.before_bytes,
        "emptying the memory arrays must shrink the serialized context"
    );

    // The report must carry no payload content (including PII).
    let report_debug = format!("{report:?}");
    assert!(!report_debug.contains(secret));
    assert!(!report_debug.contains("state_changed"));
}

#[test]
fn truncation_report_flags_payload_only_budget_overflow() {
    let max_tokens = 100usize;
    let budget_bytes = max_tokens * ESTIMATED_UTF8_BYTES_PER_TOKEN;

    // Case 1: the event payload alone is larger than the budget. Even with
    // memories/recent emptied, the context cannot fit, so the flag is set.
    let oversized_payload = "z".repeat(budget_bytes + 1);
    let context = json!({
        "memories": [{"content": "x".repeat(64)}],
        "recent": [{"content": "y".repeat(64)}],
        "event": {"payload": oversized_payload.clone()},
    });
    let (output, report) = apply_token_budget(context, max_tokens).expect("budget");
    let report = report.expect("an oversized context must be reported");

    assert_eq!(output["memories"], json!([]));
    assert_eq!(output["recent"], json!([]));
    assert_eq!(
        output["event"]["payload"], oversized_payload,
        "event payload must be preserved verbatim"
    );
    assert!(report.after_bytes > budget_bytes);
    assert!(
        report.still_exceeds_budget,
        "a payload above budget on its own must be flagged as still exceeding"
    );

    // Case 2: an ordinary overflow that fits once the memory arrays are
    // dropped. The preserved event stays below budget, so the flag is clear.
    let context = json!({
        "memories": [{"content": "x".repeat(budget_bytes + 1)}],
        "recent": [{"content": "y".repeat(64)}],
        "event": "state_changed",
    });
    let (output, report) = apply_token_budget(context, max_tokens).expect("budget");
    let report = report.expect("an oversized context must be reported");

    assert_eq!(
        output["event"], "state_changed",
        "event data must be preserved"
    );
    assert!(report.after_bytes <= budget_bytes);
    assert!(
        !report.still_exceeds_budget,
        "dropping memories must clear the flag when the remainder fits"
    );
}

#[test]
fn token_budget_boundary_is_inclusive() {
    // `apply_token_budget` uses `before_bytes <= budget_bytes`, so the exact
    // boundary must be a no-op while a single extra byte must truncate.
    // Find the boundary deterministically instead of hardcoding a serialized
    // length: grow one ASCII field until the JSON is exactly `budget_bytes`.
    let max_tokens = 10usize;
    let budget_bytes = max_tokens * ESTIMATED_UTF8_BYTES_PER_TOKEN;

    let mut pad = 0usize;
    let exact = loop {
        let candidate = json!({"x": "x".repeat(pad)});
        let len = serde_json::to_string(&candidate).expect("serialize").len();
        if len == budget_bytes {
            break candidate;
        }
        assert!(len < budget_bytes, "padding overshot the budget");
        pad += 1;
    };
    assert_eq!(
        serde_json::to_string(&exact).expect("serialize").len(),
        budget_bytes
    );

    // Exactly at the budget: context unchanged, no report.
    let (output, report) = apply_token_budget(exact.clone(), max_tokens).expect("budget");
    assert_eq!(
        output, exact,
        "at the boundary the context must be unchanged"
    );
    assert_eq!(report, None, "at the boundary no truncation is reported");

    // One byte over the budget: truncation fires and is reported.
    let over = json!({"x": "x".repeat(pad + 1)});
    assert_eq!(
        serde_json::to_string(&over).expect("serialize").len(),
        budget_bytes + 1
    );
    let (output, report) = apply_token_budget(over, max_tokens).expect("budget");
    assert_eq!(output["memories"], json!([]));
    assert_eq!(output["recent"], json!([]));
    let report = report.expect("one byte over the budget must be reported");
    assert_eq!(report.before_bytes, budget_bytes + 1);
}

fn email_filter() -> crate::pii::PiiFilter {
    let mut patterns = std::collections::HashMap::new();
    patterns.insert(
        "email".into(),
        r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}".into(),
    );
    crate::pii::PiiFilter::from_config(crate::pii::PiiConfig {
        patterns,
        redact_replacement: "[REDACTED]".into(),
        enabled: true,
    })
}

fn pii_context(email: &str) -> Value {
    json!({
        "event": {"type": "new_email", "payload": {"from": email}},
        "memories": [{"content": format!("contact {email}")}],
        "recent": [{"content": format!("sender {email}")}],
        "timestamp": "2026-11-18T00:00:00Z",
    })
}

#[test]
fn tc_c_pii_is_redacted_across_all_context_fields() {
    let email = "alice@example.com";
    let output = prepare_context(&email_filter(), pii_context(email), 1000).expect("prepare");
    let serialized = serde_json::to_string(&output).expect("serialize");
    assert!(!serialized.contains(email));
    assert_eq!(output["event"]["payload"]["from"], "[REDACTED]");
    assert_eq!(output["memories"][0]["content"], "contact [REDACTED]");
    assert_eq!(output["recent"][0]["content"], "sender [REDACTED]");
}

#[test]
fn tc_c_filter_runs_before_truncation() {
    let email = "very.long.email.address@example-domain.example";
    let context = pii_context(email);
    let before = serde_json::to_string(&context).expect("serialize").len();
    let filtered = email_filter().filter(context.clone()).expect("filter");
    let after = serde_json::to_string(&filtered).expect("serialize").len();
    assert!(after < before);

    // A budget the filtered context fits but the raw one does not:
    // only filter-then-truncate preserves the memory arrays.
    let max_tokens = after / 4 + 1;
    assert!(after <= max_tokens * 4 && max_tokens * 4 < before);

    let output = prepare_context(&email_filter(), context, max_tokens).expect("prepare");
    assert_eq!(output["event"]["payload"]["from"], "[REDACTED]");
    assert_ne!(output["memories"], json!([]));
    assert_ne!(output["recent"], json!([]));
}

#[test]
fn tc_c_truncation_still_applies_after_filtering() {
    let output =
        prepare_context(&email_filter(), pii_context("alice@example.com"), 1).expect("prepare");
    assert_eq!(output["memories"], json!([]));
    assert_eq!(output["recent"], json!([]));
    assert_eq!(output["event"]["payload"]["from"], "[REDACTED]");
}

/// Issue #7 defect 3: the embedding query used to be built from the raw
/// payload, so PII reached the embedding endpoint before redaction ran.
/// `mask_event_payload` is the exact production path; the query it returns
/// must already be redacted and must never exceed the query byte budget.
#[test]
fn build_embed_query_masks_pii_before_embedding() {
    let email = "alice@example.com";
    let payload = json!({
        "from": email,
        "subject": "hello",
        "body": {"note": "call 090-1234-5678"},
    });

    let (masked, query) =
        mask_event_payload(&email_filter(), "email.received", &payload).expect("mask");

    assert!(!query.contains(email), "email reached the query: {query}");
    assert!(
        query.contains("[REDACTED]"),
        "query must show the replacement: {query}"
    );
    assert!(
        query.starts_with("email.received "),
        "event type stays a query prefix: {query}"
    );
    assert!(query.len() <= MAX_QUERY_BYTES, "query exceeds budget");
    assert!(
        !serde_json::to_string(&masked)
            .expect("serialize")
            .contains(email),
        "masked payload must be safe to place in the context body"
    );
    assert_eq!(
        masked,
        json!({
            "from": "[REDACTED]",
            "subject": "hello",
            "body": {"note": "call 090-1234-5678"},
        })
    );
}

#[test]
fn build_embed_query_masks_pii_in_event_type() {
    let email = "alice@example.com";
    let payload = json!({"status": "ok"});
    let (_, query) =
        mask_event_payload(&email_filter(), &format!("alert {email}"), &payload).expect("mask");

    assert!(
        !query.contains(email),
        "email in event_type must not reach the embedding query: {query}"
    );
    assert!(
        query.starts_with("alert [REDACTED] "),
        "event_type PII must be replaced before embedding: {query}"
    );
}

#[test]
fn pg_pool_config_sets_finite_timeouts() {
    let cfg = memory::build_pg_pool_config("postgres://localhost/jarvis");
    let pool = cfg.pool.expect("pool config must be set");
    assert!(pool.timeouts.wait.is_some());
    assert!(pool.timeouts.create.is_some());
    assert!(pool.timeouts.recycle.is_some());
}

/// Issue #7 defect 3 (byte bound): a payload larger than the query budget
/// must be cut on a UTF-8 character boundary. Slicing at a raw byte offset
/// would panic on multi-byte text; the query must stay valid and within
/// [`MAX_QUERY_BYTES`].
#[test]
fn build_embed_query_truncates_at_utf8_boundary_within_max_bytes() {
    // ~30k three-byte characters plus the JSON wrapper exceed 65_536 bytes
    // while leaving the truncation point inside a multi-byte character for
    // any prefix length that is not a multiple of three.
    let payload = json!({ "text": "あ".repeat(30_000) });
    let query = build_embed_query("event.type", &payload);

    assert!(
        query.len() <= MAX_QUERY_BYTES,
        "query is {} bytes, budget is {MAX_QUERY_BYTES}",
        query.len()
    );
    assert!(
        MAX_QUERY_BYTES - query.len() < 3,
        "truncation must use the available prefix: {} of {MAX_QUERY_BYTES}",
        query.len()
    );
    assert!(
        query.is_char_boundary(query.len()),
        "truncated query must end on a character boundary"
    );
    assert!(
        query.ends_with('あ'),
        "no partial character may remain at the tail"
    );

    // Short inputs pass through byte-for-byte.
    let short = build_embed_query("t", &json!({"a": 1}));
    assert_eq!(short, r#"t {"a":1}"#);
}

/// Read one loopback HTTP request and answer with a fixed Ollama-style
/// embedding payload, returning the captured request body.
///
/// Loopback only: no external embedding API is contacted, so the test runs
/// offline and without credentials.
async fn capture_embed_request(listener: tokio::net::TcpListener) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (mut socket, _) = listener.accept().await.expect("accept embed request");
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    let (body_start, body_len) = loop {
        let read = socket.read(&mut chunk).await.expect("read request");
        assert!(read > 0, "embedding client closed before sending headers");
        raw.extend_from_slice(&chunk[..read]);
        if let Some(end) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&raw[..end]);
            let len = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())?
                })
                .expect("embedding request carries a content-length");
            break (end + 4, len);
        }
    };
    while raw.len() < body_start + body_len {
        let read = socket.read(&mut chunk).await.expect("read body");
        assert!(read > 0, "embedding client closed before sending the body");
        raw.extend_from_slice(&chunk[..read]);
    }

    let reply = r#"{"embeddings":[[0.0,0.0,0.0]]}"#;
    let response = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
        reply.len()
    );
    socket
        .write_all(response.as_bytes())
        .await
        .expect("write embedding reply");

    String::from_utf8_lossy(&raw[body_start..body_start + body_len]).into_owned()
}

/// Issue #7 defect 3, end-to-end: the query that actually reaches the
/// embedding endpoint must be masked and bounded. The builder is assembled
/// with a loopback embedding mock and an unreachable Qdrant (the search
/// fails after the embedding call), so this pins the wire request rather
/// than only the pure helper.
#[tokio::test]
async fn build_context_embeds_masked_query_within_budget() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback embedding mock");
    let addr = listener.local_addr().expect("mock address");
    let server = tokio::spawn(capture_embed_request(listener));

    let config = crate::config::ContextConfig {
        embedding_url: Some(format!("http://{addr}")),
        embedding_dim: 3,
        ..Default::default()
    };
    let mut pg = deadpool_postgres::Config::new();
    // No credentials in the URL: the pool never connects in this test.
    pg.url = Some("postgres://127.0.0.1:1/jarvis".into());
    let pg_pool = Arc::new(
        pg.create_pool(
            Some(deadpool_postgres::Runtime::Tokio1),
            tokio_postgres::NoTls,
        )
        .expect("lazy pool builds without connecting"),
    );
    let embedding =
        crate::embedding::EmbeddingClient::from_config(&config).expect("embedding client");
    let builder = Builder {
        config,
        pg_pool,
        // Port 1 is never listened on: the search fails, but only after the
        // embedding request this test captures.
        qdrant_client: Arc::new(
            Qdrant::from_url("http://127.0.0.1:1")
                .build()
                .expect("lazy Qdrant client"),
        ),
        pii_filter: Arc::new(email_filter()),
        embedding,
    };

    let email = "alice@example.com";
    let event = UnifiedEvent {
        id: Uuid::new_v4(),
        source: jarvis_core::EventSource::Manual,
        event_type: "email.received".into(),
        // `from` sorts (and is written) before `zz_payload`, so the
        // replacement stays inside the retained 64 KiB prefix while the
        // long tail is what forces truncation.
        payload: json!({ "from": email, "zz_payload": "x".repeat(70_000) }),
        timestamp: Utc::now(),
        correlation_id: "issue7-correlation".into(),
    };
    // The Qdrant mock is deliberately absent, so the build ends in an error
    // after the embedding call; the captured request is the evidence.
    assert!(builder.build_context(&event).await.is_err());

    // Bound the wait so a regression that skips the embedding call fails
    // this test instead of hanging on `accept()`.
    let body = tokio::time::timeout(std::time::Duration::from_secs(5), server)
        .await
        .expect("embedding mock received the request")
        .expect("embedding mock task");
    assert!(
        !body.contains(email),
        "unmasked PII reached the embedding endpoint: {body}"
    );
    assert!(
        body.contains("[REDACTED]"),
        "embedding request must carry the masked payload: {body}"
    );
    let request: Value = serde_json::from_str(&body).expect("embedding request is JSON");
    let input = request["input"].as_str().expect("embedding input string");
    assert!(
        input.len() <= MAX_QUERY_BYTES,
        "embedding input is {} bytes, budget is {MAX_QUERY_BYTES}",
        input.len()
    );
    assert!(input.starts_with("email.received "));
    assert_eq!(
        input.len(),
        MAX_QUERY_BYTES,
        "the over-budget query is cut exactly at the budget"
    );
}

#[test]
fn tc_e_expiry_boundary_is_inclusive() {
    let now = fixed_now();
    assert!(is_expired(Some(now), now), "expires_at == now is expired");
    assert!(is_expired(Some(now - chrono::Duration::seconds(1)), now));
    assert!(!is_expired(Some(now + chrono::Duration::seconds(1)), now));
    assert!(!is_expired(None, now), "absent expiry never expires");
}

#[test]
fn tc_e_expired_memories_are_filtered_in_original_order() {
    let now = fixed_now();
    let future = entry_with_expiry(Some(now + chrono::Duration::seconds(30)));
    let boundary = entry_with_expiry(Some(now));
    let never = entry_with_expiry(None);
    let past = entry_with_expiry(Some(now - chrono::Duration::seconds(1)));
    let future2 = entry_with_expiry(Some(now + chrono::Duration::seconds(1)));

    let kept = retain_unexpired(
        vec![
            future.clone(),
            boundary,
            never.clone(),
            past,
            future2.clone(),
        ],
        now,
    );
    assert_eq!(
        kept.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![future.id, never.id, future2.id]
    );
}

#[test]
fn tc_e_embed_failure_is_not_silently_reported_as_empty_success() {
    let failed = Err(anyhow::anyhow!("embedding endpoint returned HTTP 500"));
    let err = query_embedding_outcome(Some(failed), 3)
        .expect_err("a configured endpoint that fails must produce an error");
    let message = format!("{err:#}");
    assert!(message.contains("query embedding"), "{message}");
    assert!(message.contains("HTTP 500"), "{message}");
}

#[test]
fn tc_e_disabled_embedding_is_an_explicit_skip() {
    let outcome = query_embedding_outcome(None, 3).expect("disabled endpoint is a documented skip");
    assert_eq!(outcome, None);
}

#[test]
fn tc_e_successful_embedding_is_passed_through() {
    let vector = vec![0.1_f32, 0.2, 0.3];
    let outcome = query_embedding_outcome(Some(Ok(vector.clone())), 3).expect("embed succeeds");
    assert_eq!(outcome, Some(vector));
}

/// Non-finite query embeddings (including an f64 that saturated to f32
/// infinity) must be rejected before the vector can reach `search_vectors`
/// and Qdrant's distance computation. Pure: no DB or Qdrant is involved.
/// The rejection is a shared `InvalidInput`, so the fixed 400 /
/// `InvalidArgument` vocabulary is preserved.
#[test]
fn tc_e_non_finite_query_embedding_is_rejected() {
    for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 1e100_f64 as f32] {
        let err = query_embedding_outcome(Some(Ok(vec![bad, 0.2, 0.3])), 3)
            .expect_err("a non-finite query embedding must not reach search");
        assert!(
            err.downcast_ref::<crate::config::validation::InvalidInput>()
                .is_some(),
            "the fixed InvalidInput contract must be preserved: {err:#}"
        );
    }
}

/// The gate immediately before `search_vectors` rejects non-finite vectors
/// with the configured dimension, without needing a Qdrant connection.
#[test]
fn search_vector_gate_rejects_non_finite_vectors() {
    for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 1e100_f64 as f32] {
        let err = validate_search_vector(&[bad, 0.2, 0.3], 3)
            .expect_err("a non-finite search vector must not reach Qdrant");
        assert!(
            err.downcast_ref::<crate::config::validation::InvalidInput>()
                .is_some(),
            "the fixed InvalidInput contract must be preserved: {err:#}"
        );
    }
    assert!(validate_search_vector(&[0.1, 0.2, 0.3], 3).is_ok());
    assert!(validate_search_vector(&[0.1, 0.2], 3).is_err());
}

#[test]
fn tc_f_parse_point_id_rejects_missing_and_malformed_ids() {
    let valid = Uuid::new_v4();
    let valid_str = valid.to_string();
    assert_eq!(parse_point_id(Some(valid_str.as_str())), Some(valid));
    assert_eq!(parse_point_id(Some("not-a-uuid")), None);
    assert_eq!(parse_point_id(Some("")), None);
    assert_eq!(parse_point_id(None), None);
}

#[test]
fn tc_f_malformed_point_id_is_skipped_instead_of_nil_uuid() {
    let valid = Uuid::new_v4();
    let points = vec![
        (Some("definitely-not-a-uuid".to_string()), HashMap::new()),
        (None, HashMap::new()), // missing / numeric point id
        (Some(valid.to_string()), HashMap::new()),
    ];

    let entries = entries_from_raw_points(points);

    assert_eq!(entries.len(), 1, "invalid ids must not enter the results");
    assert_eq!(entries[0].id, valid);
    assert!(
        !entries.iter().any(|entry| entry.id.is_nil()),
        "no nil UUID fallback is allowed"
    );
}

#[test]
fn tc_f_all_invalid_point_ids_produce_no_entries() {
    let points = vec![
        (Some("bad-id".to_string()), HashMap::new()),
        (None, HashMap::new()),
        (Some("42".to_string()), HashMap::new()),
    ];
    assert!(entries_from_raw_points(points).is_empty());
}

// --- Round 19 B3: expired Qdrant hits must not occupy top-K slots ---
// Pure tests only: no live Qdrant/PostgreSQL, no unsafe code.

#[test]
fn tc_g_overfetch_limit_widens_the_candidate_pool() {
    assert_eq!(overfetch_limit(0), 0);
    assert!(overfetch_limit(1) > 1);
    assert_eq!(overfetch_limit(2), 2 * EXPIRY_OVERFETCH_FACTOR);
    assert!(overfetch_limit(10) > 10);
}

#[test]
fn tc_g_expired_top_hits_do_not_consume_the_requested_slots() {
    let now = fixed_now();
    let expired_boundary = entry_with_expiry(Some(now));
    let expired_past = entry_with_expiry(Some(now - chrono::Duration::seconds(1)));
    let valid_future = entry_with_expiry(Some(now + chrono::Duration::seconds(30)));
    let valid_never = entry_with_expiry(None);

    // Without over-fetch, the two expired hits are the whole top-2 Qdrant
    // result; after the expiry gate there is nothing left for the caller.
    let narrow = vec![expired_boundary.clone(), expired_past.clone()];
    assert!(
        select_top_valid(narrow, now, 2).is_empty(),
        "an expired top hit must never be returned"
    );

    // Over-fetch lets the same top-2 request reach valid memories ranked
    // immediately below the expired ones.
    let fetch = overfetch_limit(2);
    let ranked = vec![
        expired_boundary,
        expired_past,
        valid_future.clone(),
        valid_never.clone(),
    ];
    assert_eq!(
        ranked.len(),
        fetch,
        "the model uses the full over-fetch pool"
    );
    let selected = select_top_valid(ranked, now, 2);
    assert_eq!(
        selected.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![valid_future.id, valid_never.id],
        "valid memories must fill the slots freed by expired hits"
    );
    assert!(
        selected.iter().all(|e| !is_expired(e.expires_at, now)),
        "every returned memory must still be valid at now"
    );
}

#[test]
fn tc_g_final_result_never_exceeds_the_requested_limit() {
    let now = fixed_now();
    let ranked: Vec<_> = (0..6)
        .map(|_| entry_with_expiry(Some(now + chrono::Duration::seconds(30))))
        .collect();
    let selected = select_top_valid(ranked, now, 2);
    assert_eq!(
        selected.len(),
        2,
        "over-fetch must be trimmed back to limit"
    );
}
