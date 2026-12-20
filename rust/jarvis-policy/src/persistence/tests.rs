use super::*;

/// R2 / V-40: a zero-row INSERT (`ON CONFLICT (id) DO NOTHING`) must never
/// be treated as a successful `record_request`. Binding a new entry to a
/// stale decided row makes the later `decide` CAS report `AlreadyDecided`
/// with no audit trail, so the zero-row case is a persistence failure.
#[test]
fn record_request_zero_rows_are_a_persistence_failure() {
    assert!(matches!(
        record_request_insert_result(0),
        Err(ApprovalError::Persistence)
    ));
    assert!(record_request_insert_result(1).is_ok());
}

#[test]
fn decision_columns_match_audit_vocabulary() {
    let approved = ApprovalDecision::Approved {
        approved_by: "alice".into(),
        approved_at: Utc::now(),
    };
    let (label, by, reason) = decision_columns(&approved);
    assert_eq!(label, "approved");
    assert_eq!(by, Some("alice"));
    assert_eq!(reason, None);

    let denied = ApprovalDecision::Denied {
        reason: "policy".into(),
    };
    let (label, by, reason) = decision_columns(&denied);
    assert_eq!(label, "denied");
    assert_eq!(by, None);
    assert_eq!(reason, Some("policy"));

    let (label, by, reason) = decision_columns(&ApprovalDecision::Expired);
    assert_eq!(label, "expired");
    assert_eq!(by, None);
    assert_eq!(reason, None);
}

/// Pure retry-budget tests: no database, no connection, no mock. The budget
/// is `MAX_DB_ATTEMPTS` total tries, so reconnects happen after attempts
/// 1 and 2 and stop before attempt 3 (which reports `Persistence`).
#[test]
fn retry_budget_allows_two_reconnects_then_stops() {
    assert_eq!(MAX_DB_ATTEMPTS, 3);
    assert!(should_retry(1, MAX_DB_ATTEMPTS));
    assert!(should_retry(2, MAX_DB_ATTEMPTS));
    assert!(!should_retry(3, MAX_DB_ATTEMPTS));
    assert!(!should_retry(4, MAX_DB_ATTEMPTS));
}

/// The decision is generic over the budget: a budget of one means no
/// reconnect, and the first failure is surfaced immediately.
#[test]
fn retry_budget_respects_explicit_limits() {
    assert!(!should_retry(1, 1));
    assert!(should_retry(1, 2));
    assert!(!should_retry(2, 2));
    assert!(!should_retry(0, 0));
}

// ---- I34-D lost-commit-acknowledgement regression (pure, no real DB) ---

/// A committed row must only be accepted as "our" commit when the decision
/// label and its payload match what this call attempted. Every other
/// combination is a competing decision and must keep the `AlreadyDecided`
/// semantics (HTTP 409).
#[test]
fn recorded_decision_identity_is_decision_and_payload_only() {
    let approved = RecordedDecision {
        decision: "approved".into(),
        decided_by: Some("alice".into()),
        reason: None,
    };
    assert!(is_our_decision(&approved, "approved", Some("alice"), None));
    assert!(!is_our_decision(&approved, "denied", None, Some("policy")));
    assert!(!is_our_decision(&approved, "approved", Some("bob"), None));
    assert!(!is_our_decision(&approved, "approved", None, None));

    let denied = RecordedDecision {
        decision: "denied".into(),
        decided_by: None,
        reason: Some("policy".into()),
    };
    assert!(is_our_decision(&denied, "denied", None, Some("policy")));
    assert!(!is_our_decision(&denied, "denied", None, Some("other")));

    let expired = RecordedDecision {
        decision: "expired".into(),
        decided_by: None,
        reason: None,
    };
    assert!(is_our_decision(&expired, "expired", None, None));
    assert!(!is_our_decision(&expired, "approved", Some("alice"), None));
}

/// The exact regression: the first attempt committed `approved` but its
/// acknowledgement was lost; the retry's zero-row CAS must be classified
/// as `OurCommit` (→ `Ok`, no second audit row), not `AlreadyDecided`.
/// A different committed decision and an undecided row keep their original
/// `AlreadyDecided` / retry behavior.
#[test]
fn lost_commit_acknowledgement_is_classified_as_our_commit() {
    let committed = RecordedDecision {
        decision: "approved".into(),
        decided_by: Some("operator".into()),
        reason: None,
    };
    assert_eq!(
        classify_recorded(Some(&committed), "approved", Some("operator"), None),
        DurableResolution::OurCommit
    );
    assert_eq!(
        classify_recorded(Some(&committed), "denied", None, Some("policy")),
        DurableResolution::CompetingDecision
    );
    assert_eq!(
        classify_recorded(None, "approved", Some("operator"), None),
        DurableResolution::Undecided
    );
}

/// Simulates the durable round-trip without a database: every decision
/// projected by `decision_columns` (the very values written by the CAS and
/// the audit INSERT) must be recognised as our own commit once read back.
/// This guards the `decision` / `decided_by` / `reason` column mapping the
/// probe relies on, including the `Expired` path used by `mark_expired`.
#[test]
fn every_decision_column_projection_round_trips_as_our_commit() {
    let decisions = [
        ApprovalDecision::Approved {
            approved_by: "alice".into(),
            approved_at: Utc::now(),
        },
        ApprovalDecision::Denied {
            reason: "policy".into(),
        },
        ApprovalDecision::Expired,
        ApprovalDecision::Pending,
    ];
    for decision in &decisions {
        let (label, by, reason) = decision_columns(decision);
        let recorded = RecordedDecision {
            decision: label.into(),
            decided_by: by.map(str::to_owned),
            reason: reason.map(str::to_owned),
        };
        assert_eq!(
            classify_recorded(Some(&recorded), label, by, reason),
            DurableResolution::OurCommit,
            "a committed row must round-trip through the same projection: {decision:?}"
        );
    }
}

/// The probe SQL must key on `decided_at IS NOT NULL`: an undecided row is
/// not a commit, even if a stale `decision` value were present. This is a
/// source-level assertion that stays valid without a live database.
#[test]
fn probe_sql_uses_decided_at_as_the_commit_marker() {
    let sql = READ_DECISION_SQL.to_ascii_lowercase();
    assert!(sql.contains("decided_at is not null"));
    assert!(sql.contains("select decision, decided_by, reason"));
    assert!(sql.contains("where id = $1"));
}

// ---- I36-B / I38-A lost-ack read-back across attempts (pure, no DB) ---

/// Drive the pure per-attempt read-back decision over a sequence of
/// simulated probe outcomes (one per transaction attempt, each on its own
/// fresh generation) and return the final resolution. Mirrors the single
/// shared `MAX_DB_ATTEMPTS` budget of `commit_decision` + `read_back_once`
/// without I/O, so the retry semantics are regression-testable without a
/// database.
fn resolve_probe_sequence(
    probes: &[Result<Option<RecordedDecision>, ()>],
    label: &str,
    by: Option<&str>,
    reason: Option<&str>,
) -> DurableResolution {
    for probe in probes.iter().take(MAX_DB_ATTEMPTS) {
        if let Some(resolution) = probe_iteration_resolution(probe, label, by, reason) {
            return resolution;
        }
    }
    DurableResolution::Undecided
}

#[test]
fn probe_transport_error_then_fresh_generation_finds_our_commit() {
    let committed = Some(RecordedDecision {
        decision: "approved".into(),
        decided_by: Some("operator".into()),
        reason: None,
    });
    // Generation 1: probe/reconnect transport error -> keep trying.
    // Generation 2: a fresh generation reads the committed approved row.
    let probes = [Err(()), Ok(committed)];
    assert_eq!(
        resolve_probe_sequence(&probes, "approved", Some("operator"), None),
        DurableResolution::OurCommit
    );
}

#[test]
fn probe_keeps_trying_generations_after_each_reconnect_failure() {
    let committed = Some(RecordedDecision {
        decision: "approved".into(),
        decided_by: Some("operator".into()),
        reason: None,
    });
    // Two failed generations/reconnects, then success on the third — still
    // within MAX_DB_ATTEMPTS, so a transient outage cannot lose our commit.
    let probes = [Err(()), Err(()), Ok(committed)];
    assert_eq!(
        resolve_probe_sequence(&probes, "approved", Some("operator"), None),
        DurableResolution::OurCommit
    );
}

#[test]
fn probe_exhausting_budget_stays_undecided_for_persistence() {
    // Every generation's probe fails at the transport level: genuinely
    // undecidable after MAX_DB_ATTEMPTS -> the caller returns Persistence.
    let probes = [Err(()), Err(()), Err(())];
    assert_eq!(
        resolve_probe_sequence(&probes, "approved", Some("operator"), None),
        DurableResolution::Undecided
    );
}

#[test]
fn final_generation_probe_is_not_skipped_and_keeps_competing_semantics() {
    // A definitive read on the last available generation must resolve
    // OurCommit even when no transaction retry budget remains.
    let probes = [
        Err(()),
        Err(()),
        Ok(Some(RecordedDecision {
            decision: "approved".into(),
            decided_by: Some("operator".into()),
            reason: None,
        })),
    ];
    assert_eq!(
        resolve_probe_sequence(&probes, "approved", Some("operator"), None),
        DurableResolution::OurCommit
    );
    // A competing decision on any generation still keeps AlreadyDecided.
    let competing = Ok(Some(RecordedDecision {
        decision: "denied".into(),
        decided_by: None,
        reason: Some("policy".into()),
    }));
    assert_eq!(
        resolve_probe_sequence(&[competing], "approved", Some("operator"), None),
        DurableResolution::CompetingDecision
    );
}

// ---- I38-A durable re-read seam (pure, no DB) --------------------------

/// The re-read SQL must select only committed rows (`decided_at IS NOT
/// NULL`) and must return the columns needed to rebuild a canonical
/// decision, including `decided_at` for `Approved.approved_at`. Source-level
/// assertion that stays valid without a live database.
#[test]
fn load_decision_sql_reads_only_committed_rows() {
    let sql = LOAD_DECISION_SQL.to_ascii_lowercase();
    assert!(sql.contains("where id = $1 and decided_at is not null"));
    assert!(sql.contains("select decision, decided_by, reason, decided_at"));
    assert!(sql.contains("from approval_requests"));
}

/// Every decision projection written by the CAS must round-trip through the
/// re-read reconstruction: the value the timeout path returns is the same
/// one the operator committed. An unknown label is rejected (`None`) rather
/// than fabricated, so the caller keeps its fail-safe `Expired` fallback.
#[test]
fn decision_from_columns_round_trips_the_audit_vocabulary() {
    let decided_at = Utc::now();
    let decisions = [
        ApprovalDecision::Approved {
            approved_by: "alice".into(),
            approved_at: decided_at,
        },
        ApprovalDecision::Denied {
            reason: "policy".into(),
        },
        ApprovalDecision::Expired,
    ];
    for decision in &decisions {
        let (label, by, reason) = decision_columns(decision);
        let rebuilt = decision_from_columns(label, by, reason, decided_at);
        assert_eq!(
            rebuilt.as_ref(),
            Some(decision),
            "committed decision must round-trip through the re-read seam: {decision:?}"
        );
    }
    assert_eq!(
        decision_from_columns("unknown", None, None, decided_at),
        None,
        "an unexpected label must not fabricate a decision"
    );
}

/// A committed label whose required payload is NULL or blank must not be
/// rebuilt with a fabricated empty approver/reason (R2-DI01). `None` keeps
/// the caller's fail-safe path instead of presenting an empty actor as
/// authoritative; valid payloads still reconstruct to `Some`.
#[test]
fn decision_from_columns_rejects_missing_or_blank_required_payload() {
    let decided_at = Utc::now();

    assert_eq!(
        decision_from_columns("approved", None, None, decided_at),
        None,
        "NULL decided_by must not become an empty approver"
    );
    assert_eq!(
        decision_from_columns("approved", Some(""), None, decided_at),
        None,
        "empty decided_by must be rejected"
    );
    assert_eq!(
        decision_from_columns("approved", Some("   "), None, decided_at),
        None,
        "whitespace-only decided_by must be rejected"
    );

    assert_eq!(
        decision_from_columns("denied", None, None, decided_at),
        None,
        "NULL reason must not become an empty reason"
    );
    assert_eq!(
        decision_from_columns("denied", None, Some(""), decided_at),
        None,
        "empty reason must be rejected"
    );
    assert_eq!(
        decision_from_columns("denied", None, Some("   "), decided_at),
        None,
        "whitespace-only reason must be rejected"
    );

    assert_eq!(
        decision_from_columns("approved", Some("alice"), None, decided_at),
        Some(ApprovalDecision::Approved {
            approved_by: "alice".into(),
            approved_at: decided_at,
        }),
        "a valid approver must still round-trip"
    );
    assert_eq!(
        decision_from_columns("denied", None, Some("policy"), decided_at),
        Some(ApprovalDecision::Denied {
            reason: "policy".into(),
        }),
        "a valid reason must still round-trip"
    );

    assert_eq!(
        decision_from_columns("expired", None, None, decided_at),
        Some(ApprovalDecision::Expired),
        "expired stays unchanged"
    );
    assert_eq!(
        decision_from_columns("unknown", Some("alice"), Some("policy"), decided_at),
        None,
        "unknown labels stay unchanged"
    );
}

// ---- I40-A (a) final-attempt probe retry (pure, no real DB) -----------

/// A probe transport error on the final attempt must not degrade a lost
/// commit acknowledgement into `Persistence`. The dedicated one-shot retry
/// finds our committed row and reports success; it uses the reserved slot to
/// probe a different generation (I42-C), which this pure resolution test is
/// agnostic to.
#[test]
fn final_attempt_probe_transport_error_retry_detects_our_commit() {
    let committed = Some(RecordedDecision {
        decision: "approved".into(),
        decided_by: Some("operator".into()),
        reason: None,
    });

    // First probe lost its socket; the fresh-generation retry reads the
    // committed row -> OurCommit (reported as success, not Persistence).
    let first = Err(());
    let retry = Ok(committed);
    assert_eq!(
        probe_with_final_retry_resolution(&first, Some(&retry), "approved", Some("operator"), None),
        Some(DurableResolution::OurCommit),
        "a lost ack must still be reported as success on the final attempt"
    );

    // Earlier attempts have no retry budget: the transport error stays
    // inconclusive so the caller retries the transaction within the cap.
    assert_eq!(
        probe_with_final_retry_resolution(&first, None, "approved", Some("operator"), None),
        None
    );

    // A definitive first read is never retried, even when a retry is
    // offered: a working read that saw no row cannot be contradicted.
    let definitive_none = Ok(None);
    assert_eq!(
        probe_with_final_retry_resolution(
            &definitive_none,
            Some(&retry),
            "approved",
            Some("operator"),
            None
        ),
        Some(DurableResolution::Undecided)
    );
}

// ---- I41-D shared connection-generation budget (pure, no real DB) -----

/// The budget starts with the already-open generation, so a cap of N grants
/// at most N-1 reconnects through `take`. Ordinary probes use
/// `take_for_probe`, which never grants the last slot, so one reconnect
/// stays available for the final attempt's retry (I42-C). A failed connect
/// still consumes a slot: that is what bounds connection attempts against a
/// dead DB.
#[test]
fn generation_budget_grants_exactly_cap_minus_one_reconnects() {
    let mut budget = GenerationBudget::new(MAX_DB_ATTEMPTS);
    assert_eq!(MAX_DB_ATTEMPTS, 3);
    assert_eq!(budget.remaining_reconnects, 2);
    assert!(budget.take());
    assert!(budget.take());
    assert!(!budget.take());
    assert!(!budget.take());
}

/// Pure model of the whole `commit_decision` generation usage: one initial
/// generation plus a reconnect per granted probe refresh (which never
/// spends the reserved slot) and, on the final attempt, one extra request
/// for the I40-A retry that does spend it (I42-C). It mirrors the real
/// control flow without I/O so the connection budget stays regression
/// testable without a database.
fn operation_generations(
    max_attempts: usize,
    probe_requests: usize,
    final_retry_requested: bool,
) -> usize {
    let mut budget = GenerationBudget::new(max_attempts);
    let mut generations = 1usize; // generation opened at connect time
    for _ in 0..probe_requests {
        if budget.take_for_probe() {
            generations += 1;
        }
    }
    // The final-attempt retry is the only caller allowed to spend the
    // reserved slot (I42-C).
    if final_retry_requested && budget.take() {
        generations += 1;
    }
    generations
}

/// Worst case for a dead DB: every transaction attempt fails, every probe
/// asks for a fresh generation and the final attempt asks for the I40-A
/// retry too. The operation must touch at most MAX_DB_ATTEMPTS generations,
/// not MAX_DB_ATTEMPTS + 2 as the pre-I41-D code did; the reserved retry slot
/// is the last of those generations (I42-C).
#[test]
fn dead_db_never_exceeds_the_generation_budget() {
    let generations = operation_generations(MAX_DB_ATTEMPTS, MAX_DB_ATTEMPTS, true);
    assert_eq!(generations, MAX_DB_ATTEMPTS);
    assert!(generations <= MAX_DB_ATTEMPTS);
}

/// The cap holds for any budget size and any number of reconnect requests,
/// so extra probe/retry requests can never push the count over the limit.
#[test]
fn generation_budget_holds_for_any_requests_and_cap() {
    for total in 1..=6 {
        for requests in 0..=8 {
            for final_retry in [false, true] {
                let generations = operation_generations(total, requests, final_retry);
                assert!(
                    generations <= total,
                    "cap {total}, requests {requests}, opened {generations}"
                );
            }
        }
    }
}

/// With all MAX_DB_ATTEMPTS attempts failing, an ordinary probe may refresh
/// the generation once, but the last slot is held back so the final
/// attempt's I40-A retry still opens a fresh generation (I42-C). The total
/// stays at MAX_DB_ATTEMPTS — the off-by-two I41-D fixed is preserved.
#[test]
fn final_attempt_retry_reserves_a_fresh_generation() {
    let mut budget = GenerationBudget::new(MAX_DB_ATTEMPTS);
    // Attempt 1's probe may refresh the generation.
    assert!(budget.take_for_probe());
    // Attempt 2's probe and the final attempt's first probe leave the
    // reserved slot untouched, so both run on the current generation.
    assert!(!budget.take_for_probe());
    assert!(!budget.take_for_probe());
    // The final attempt's one-shot retry spends exactly that reserved slot.
    assert!(budget.take());
    assert!(!budget.take());
}

// ---- I42-C final-attempt retry on a different generation (pure, no DB) -

/// The exact I42-C regression on a fully broken connection: the final
/// attempt's first probe and its one-shot retry must not land on the same
/// generation. The first probe stays on the current one, the retry spends
/// the reserved slot to reach a different one, and the total still respects
/// the cap — so a lost ack is detected instead of degrading into 503.
#[test]
fn final_retry_probes_a_different_generation_within_the_cap() {
    let mut budget = GenerationBudget::new(MAX_DB_ATTEMPTS);
    let mut current_generation = 1usize; // already open at call time

    // Attempt 1: a transport error refreshes the generation for its probe.
    assert!(budget.take_for_probe());
    current_generation += 1;

    // Attempt 2: transport error, but no slot may be spent here.
    assert!(!budget.take_for_probe());

    // Final attempt: the first probe stays on the current generation ...
    let first_probe_generation = current_generation;
    assert!(!budget.take_for_probe());

    // ... and the one-shot retry opens the reserved, different generation.
    assert!(budget.take());
    let retry_generation = current_generation + 1;

    assert_ne!(retry_generation, first_probe_generation);
    assert!(retry_generation <= MAX_DB_ATTEMPTS);
}

/// A transport-failed first probe on the final attempt must still resolve
/// to `OurCommit` through the reserved-slot retry. This is the resolution
/// half of I42-C; the budget half is covered by the test above.
#[test]
fn final_retry_on_fresh_generation_recovers_lost_ack() {
    let committed = Some(RecordedDecision {
        decision: "approved".into(),
        decided_by: Some("operator".into()),
        reason: None,
    });
    // Both probes run on the same broken generation pre-fix; the reserved
    // slot guarantees the retry sees a different one and reads the row.
    let first = Err(());
    let retry = Ok(committed);
    assert_eq!(
        probe_with_final_retry_resolution(&first, Some(&retry), "approved", Some("operator"), None),
        Some(DurableResolution::OurCommit)
    );
}

// ---- I47-A fixed-vocabulary logging / PROBE non-leak regression --------

use std::io::Write;
use std::sync::{Arc, Mutex};

use tracing_subscriber::layer::SubscriberExt;

/// In-memory sink for the JSON formatter, mirroring the OTLP-bound output.
#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl Write for LogBuffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .expect("log buffer mutex poisoned")
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuffer {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Render the real JSON log lines a caller emits into an in-memory buffer.
fn capture_db_logs<F: FnOnce()>(f: F) -> String {
    let buffer = LogBuffer::default();
    {
        let subscriber = tracing_subscriber::registry().with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_writer(buffer.clone()),
        );
        tracing::subscriber::with_default(subscriber, f);
    }
    String::from_utf8(buffer.0.lock().expect("log buffer mutex poisoned").clone())
        .expect("captured log must be UTF-8")
}

/// No persistence log record may carry a token, a credential-bearing URL,
/// SQL text, a driver DETAIL or a decision payload. The control event first
/// proves the JSON capture observes those values, so the production
/// assertions cannot pass on an empty capture. This is the PROBE regression
/// for the review finding that `db_failure` (and the attempt warnings)
/// interpolated the raw `tokio_postgres::Error` into tracing.
#[test]
fn persistence_logs_never_leak_token_url_sql_or_payload() {
    const SENSITIVE: [&str; 5] = [
        "sk-jarvis-probe-token-4711",
        "postgresql://policy:probe-secret@127.0.0.1:5432/jarvis",
        "UPDATE approval_requests SET decision",
        "DETAIL:  Key (id)=(00000000-0000-0000-0000-000000000001) already exists",
        "alice@example.com",
    ];

    let (token, url, sql, detail, payload) = (
        SENSITIVE[0],
        SENSITIVE[1],
        SENSITIVE[2],
        SENSITIVE[3],
        SENSITIVE[4],
    );
    let control = capture_db_logs(|| {
        tracing::info!(token, url, sql, detail, payload, "probe control event");
    });
    assert!(
        control.contains(SENSITIVE[0]),
        "control event must be observable, otherwise this test proves nothing: {control}"
    );

    // Every production logging seam, every closed label, first and last
    // attempt numbers, plus the terminal failure helper.
    let log = capture_db_logs(|| {
        for op in DbOperation::ALL {
            db_error(op);
            db_attempt_warn(op, 1);
            db_attempt_warn(op, MAX_DB_ATTEMPTS);
            assert!(matches!(db_failure(op), ApprovalError::Persistence));
        }
    });

    assert!(log.contains("\"error_kind\":\"postgres\""), "{log}");
    assert!(log.contains("\"operation\":\"commit_decision\""), "{log}");
    assert!(log.contains("\"attempt_no\":1"), "{log}");
    assert!(log.contains("\"attempt_no\":3"), "{log}");
    for secret in SENSITIVE {
        assert!(!log.contains(secret), "log leaked {secret}: {log}");
    }
}

/// Structural guard: all production logging is routed through the two
/// fixed-vocabulary helpers. Neither accepts an error value, a URL or a SQL
/// string, so no call site can reintroduce raw interpolation (I47-A).
///
/// This is a structural check, not a raw count of `tracing::` occurrences:
/// each helper body must own exactly one logging call, and once both bodies
/// are removed the rest of production must not reach `tracing` at all. A
/// new direct log call outside the helpers therefore fails the test, while
/// adding a new *helper* no longer shifts a brittle magic number.
#[test]
fn persistence_logging_is_centralized_in_fixed_vocabulary_helpers() {
    // The probe literal lives here in the test module, i.e. past `cut`, so
    // it can never self-match against the production slice being scanned.
    const LOG_PREFIX: &str = "tracing::";

    let source = include_str!("../persistence.rs");
    // Split at the test module itself, not at the earlier `#[cfg(test)]`
    // on the test-only `DbOperation::ALL` constant.
    let cut = source
        .find("\n#[cfg(test)]\nmod tests")
        .expect("test module marker");
    let production = &source[..cut];

    // Extract one helper from its signature through its column-0 closing
    // brace. Fail closed if the definition is missing or reshaped.
    fn helper_body(production: &str, signature: &str) -> String {
        let start = production
            .find(signature)
            .unwrap_or_else(|| panic!("missing helper definition: {signature}"));
        let body_start = start + signature.len();
        let tail = &production[body_start..];
        let end = tail
            .find("\n}")
            .unwrap_or_else(|| panic!("unterminated helper body: {signature}"));
        production[start..body_start + end + "\n}".len()].to_owned()
    }

    let error_body = helper_body(production, "\nfn db_error(");
    let warn_body = helper_body(production, "\nfn db_attempt_warn(");

    // Each fixed-vocabulary helper owns exactly one logging call.
    assert_eq!(
        error_body.matches(LOG_PREFIX).count(),
        1,
        "db_error must contain exactly one logging call: {error_body}"
    );
    assert_eq!(
        warn_body.matches(LOG_PREFIX).count(),
        1,
        "db_attempt_warn must contain exactly one logging call: {warn_body}"
    );

    // With both helper bodies removed, no other production code may reach
    // tracing directly. A new log call outside the helpers fails here.
    let remainder = production
        .replace(error_body.as_str(), "")
        .replace(warn_body.as_str(), "");
    assert_eq!(
        remainder.matches(LOG_PREFIX).count(),
        0,
        "only db_error and db_attempt_warn may reach tracing: {remainder}"
    );
}
