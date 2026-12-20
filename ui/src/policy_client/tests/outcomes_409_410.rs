use super::*;

// --- I50-C: winner preservation (409) and probe deadlines ---------------

/// I50-C (b): an HTTP 409 on approve is not a failure. The authoritative
/// winner is read from the status endpoint and reported as AlreadyDecided,
/// even when it differs from the operator's intent (I48-C). No reason text
/// is printed, displayed or logged on this path.
#[test]
fn already_decided_409_returns_authoritative_winner() {
    use std::sync::{Arc, Mutex};

    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_for_thread = seen.clone();
    let mut bodies = [
        ("HTTP/1.1 409 Conflict", ALREADY_DECIDED_409_BODY),
        (
            "HTTP/1.1 200 OK",
            r#"{"decision":"Denied","reason":"competing operator"}"#,
        ),
    ]
    .into_iter();
    let (addr, handle) = spawn_test_server(
        move |stream, request| {
            seen_for_thread.lock().expect("lock").push(request);
            let (status, body) = bodies.next().expect("queued response");
            respond_json(stream, status, body);
        },
        2,
    );

    let id = "3f9a1c2e-7b4d-4a1f-9c33-0d2e5f6a7b88";
    let client = PolicyClient::new(format!("http://{addr}"));
    let outcome = client.approve_outcome(id, "testuser");
    handle.join().expect("server thread");

    let outcome = outcome.expect("409 resolves to the winner decision");
    let is_winner_denied = matches!(
        outcome,
        DecisionOutcome::AlreadyDecided(Decision::Denied { .. })
    );
    assert!(
        is_winner_denied,
        "409 must resolve to the authoritative winner"
    );

    let requests = seen.lock().expect("lock");
    assert_eq!(requests.len(), 2, "POST then status GET");
    assert!(
        requests[0].starts_with(&format!("POST /v1/approval/{id}/approve ")),
        "first request must be the decision POST"
    );
    assert!(
        requests[1].starts_with(&format!("GET /v1/approval/{id} ")),
        "second request must be the status GET"
    );
}

/// I50-C (b): the same winner-preservation path applies to a deny POST.
/// The operator's intent (Denied) cannot masquerade as the outcome when the
/// winner is Approved.
#[test]
fn already_decided_409_on_deny_returns_approved_winner() {
    let mut bodies = [
        ("HTTP/1.1 409 Conflict", ALREADY_DECIDED_409_BODY),
        (
            "HTTP/1.1 200 OK",
            r#"{"decision":"Approved","approved_by":"other","approved_at":"2026-11-15T08:00:00Z"}"#,
        ),
    ]
    .into_iter();
    let (addr, handle) = spawn_test_server(
        move |stream, _request| {
            let (status, body) = bodies.next().expect("queued response");
            respond_json(stream, status, body);
        },
        2,
    );

    let client = PolicyClient::new(format!("http://{addr}"));
    let outcome = client.deny_outcome("req-1", "because");
    handle.join().expect("server thread");

    let outcome = outcome.expect("409 resolves to the winner decision");
    let is_winner_approved = matches!(
        outcome,
        DecisionOutcome::AlreadyDecided(Decision::Approved { .. })
    );
    assert!(
        is_winner_approved,
        "the winner must win over the deny intent"
    );
}

/// I50-C (b): a 409 whose winner cannot be read is an explicit error, not
/// a silent success. The error text carries only URLs/status, never a
/// reason body or token.
#[test]
fn already_decided_winner_fetch_failure_is_an_error() {
    let mut bodies = [
        ("HTTP/1.1 409 Conflict", ALREADY_DECIDED_409_BODY),
        ("HTTP/1.1 500 Internal Server Error", "unavailable"),
    ]
    .into_iter();
    let (addr, handle) = spawn_test_server(
        move |stream, _request| {
            let (status, body) = bodies.next().expect("queued response");
            respond_json(stream, status, body);
        },
        2,
    );

    let client = PolicyClient::new(format!("http://{addr}"));
    let outcome = client.approve_outcome("req-1", "testuser");
    handle.join().expect("server thread");
    assert!(outcome.is_err(), "unreadable winner must fail closed");
}

// --- I52-A: 409 body classification and winner-token contract ----------

/// I52-A (a) / I54-C: a kill-switch 409 is not an already-decided winner.
/// No status readback is issued, no decision is fabricated, and the fixed
/// body is never carried into the outcome.
///
/// Contract pin (I54-C): the stub serves an independent fixture of the body
/// `jarvis-policy` puts on the wire, not a value derived from the
/// classification constant. Production compares against the shared
/// `jarvis-core` constant, so a policy wording change (a change to that
/// constant) fails the equality pin or the outcome assertion instead of
/// silently resolving the 409 to a false winner.
#[test]
fn kill_switch_409_pins_halt_without_winner_fetch() {
    use std::sync::{Arc, Mutex};

    // External contract fixture, not a second production definition: this
    // literal is what the policy service writes to the 409 response body.
    const POLICY_KILL_SWITCH_409_WIRE_BODY: &str =
        "approval decisions are blocked by the kill switch";
    assert_eq!(
        KILL_SWITCH_409_BODY, POLICY_KILL_SWITCH_409_WIRE_BODY,
        "shared 409 body must still match the policy wire contract"
    );

    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_for_thread = seen.clone();
    let (addr, handle) = spawn_test_server(
        move |stream, request| {
            seen_for_thread.lock().expect("lock").push(request);
            respond_json(
                stream,
                "HTTP/1.1 409 Conflict",
                POLICY_KILL_SWITCH_409_WIRE_BODY,
            );
        },
        1,
    );

    let client = PolicyClient::new(format!("http://{addr}"));
    let outcome = client.approve_outcome("req-1", "testuser");
    handle.join().expect("server thread");

    assert_eq!(
        outcome.expect("kill-switch 409 is a classified outcome"),
        DecisionOutcome::KillSwitchBlocked
    );
    let requests = seen.lock().expect("lock");
    assert_eq!(requests.len(), 1, "no winner GET after a kill-switch 409");
    assert!(
        requests[0].starts_with("POST /v1/approval/req-1/approve "),
        "only the decision POST must be sent"
    );
}

/// I56-B: an empty 409 body must not be treated as "another 409" and
/// routed to the winner readback. The old `.unwrap_or_default()` made both
/// a read error and a literal empty body fall through to `winner_decision`,
/// which is fail-open: an unreadable kill-switch body would be reported as
/// a decided winner. Now the halt is pinned and no status GET is issued.
#[test]
fn empty_409_body_pins_halt_without_winner_fetch() {
    use std::sync::{Arc, Mutex};

    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_for_thread = seen.clone();
    let (addr, handle) = spawn_test_server(
        move |stream, request| {
            seen_for_thread.lock().expect("lock").push(request);
            respond(
                stream,
                "HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        },
        1,
    );

    let client = PolicyClient::new(format!("http://{addr}"));
    let outcome = client.approve_outcome("req-1", "testuser");
    handle.join().expect("server thread");

    assert_eq!(
        outcome.expect("empty 409 is still a classified outcome"),
        DecisionOutcome::KillSwitchBlocked
    );
    let requests = seen.lock().expect("lock");
    assert_eq!(
        requests.len(),
        1,
        "no winner GET may follow an empty 409 body"
    );
}

/// I58-B: a 409 whose body is neither of the two known literals must pin the
/// halt. This is the rolling-update / relay regression: a peer on a
/// different build (or a rewritten response) must never surface a real
/// emergency stop as "already decided". No status GET is issued.
#[test]
fn unknown_409_body_pins_halt_without_winner_fetch() {
    use std::sync::{Arc, Mutex};

    const REWRITTEN_BODY: &str = "kill switch engaged; rewritten by relay";

    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_for_thread = seen.clone();
    let (addr, handle) = spawn_test_server(
        move |stream, request| {
            seen_for_thread.lock().expect("lock").push(request);
            respond_json(stream, "HTTP/1.1 409 Conflict", REWRITTEN_BODY);
        },
        1,
    );

    let client = PolicyClient::new(format!("http://{addr}"));
    let outcome = client.approve_outcome("req-1", "testuser");
    handle.join().expect("server thread");

    assert_eq!(
        outcome.expect("unknown 409 is still a classified outcome"),
        DecisionOutcome::KillSwitchBlocked
    );
    assert_eq!(
        seen.lock().expect("lock").len(),
        1,
        "no winner GET may follow an unknown 409 body"
    );
}

/// I58-B: a 409 body that cannot be decoded as UTF-8 is unreadable and must
/// pin the halt instead of falling through to the winner readback. This is
/// the wire-level counterpart of the `Err` arm of the pure classifier test.
#[test]
fn unreadable_409_body_pins_halt_without_winner_fetch() {
    use std::sync::{Arc, Mutex};

    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_for_thread = seen.clone();
    let (addr, handle) = spawn_test_server(
        move |stream, request| {
            seen_for_thread.lock().expect("lock").push(request);
            // Declared length matches the raw bytes: the read fails on
            // invalid UTF-8, not on a truncated transfer.
            stream
                .write_all(
                    b"HTTP/1.1 409 Conflict\r\nContent-Length: 2\r\nConnection: close\r\n\r\n\xff\xfe",
                )
                .expect("write");
        },
        1,
    );

    let client = PolicyClient::new(format!("http://{addr}"));
    let outcome = client.approve_outcome("req-1", "testuser");
    handle.join().expect("server thread");

    assert_eq!(
        outcome.expect("unreadable 409 is still a classified outcome"),
        DecisionOutcome::KillSwitchBlocked
    );
    assert_eq!(
        seen.lock().expect("lock").len(),
        1,
        "no winner GET may follow an unreadable 409 body"
    );
}

/// I56-B / I58-B: pure classification of the bounded 409 body read. Only
/// the exact already-decided literal is benign; a read error, an
/// empty/whitespace body and any unknown body fail closed to the halt.
#[test]
fn kill_switch_409_body_classification_fails_closed() {
    type Body = std::result::Result<String, ()>;
    let kill_switch: Body = Ok(KILL_SWITCH_409_BODY.to_string());
    let already_decided: Body = Ok(ALREADY_DECIDED_409_BODY.to_string());
    let already_decided_padded: Body = Ok(format!(" {ALREADY_DECIDED_409_BODY} "));
    let empty: Body = Ok(String::new());
    let whitespace: Body = Ok("  \n\t ".to_string());
    let read_error: Body = Err(());
    let unknown: Body = Ok("some rewritten 409 body".to_string());
    let kill_switch_rewritten: Body = Ok(format!("{KILL_SWITCH_409_BODY} (v2)"));
    assert!(kill_switch_body_blocks(&kill_switch));
    assert!(!kill_switch_body_blocks(&already_decided));
    assert!(!kill_switch_body_blocks(&already_decided_padded));
    assert!(kill_switch_body_blocks(&empty));
    assert!(kill_switch_body_blocks(&whitespace));
    assert!(kill_switch_body_blocks(&read_error));
    assert!(kill_switch_body_blocks(&unknown));
    assert!(kill_switch_body_blocks(&kill_switch_rewritten));
}

/// I58-B contract pin: the stub serves an independent fixture of the body
/// `jarvis-policy` writes for an already-decided 409. Only this literal may
/// take the winner path; a one-sided change to the shared constant fails
/// here instead of silently turning a kill-switch 409 into a false winner.
#[test]
fn already_decided_409_body_pins_winner_path_contract() {
    const POLICY_ALREADY_DECIDED_409_WIRE_BODY: &str = "approval request already decided";
    assert_eq!(
        ALREADY_DECIDED_409_BODY, POLICY_ALREADY_DECIDED_409_WIRE_BODY,
        "shared already-decided body must still match the policy wire contract"
    );
    assert_ne!(
        ALREADY_DECIDED_409_BODY, KILL_SWITCH_409_BODY,
        "the two 409 bodies must stay distinguishable"
    );
}

/// I52-A (a): the canonical already-decided literal still takes the legacy
/// winner-preservation path, so the two fixed bodies are the only split.
#[test]
fn already_decided_canonical_409_body_still_fetches_winner() {
    let mut bodies = [
        ("HTTP/1.1 409 Conflict", ALREADY_DECIDED_409_BODY),
        ("HTTP/1.1 200 OK", r#"{"decision":"Pending"}"#),
    ]
    .into_iter();
    let (addr, handle) = spawn_test_server(
        move |stream, _request| {
            let (status, body) = bodies.next().expect("queued response");
            respond_json(stream, status, body);
        },
        2,
    );

    let client = PolicyClient::new(format!("http://{addr}"));
    let outcome = client.deny_outcome("req-1", "because");
    handle.join().expect("server thread");
    assert!(
        matches!(
            outcome.expect("already-decided 409 resolves to the winner"),
            DecisionOutcome::AlreadyDecided(_)
        ),
        "the canonical already-decided body must keep the winner path"
    );
}

/// Contract helper: a 409 followed by a winner GET, returning both raw
/// requests so the header on each hop can be asserted.
fn capture_winner_readback(client_factory: impl FnOnce(String) -> PolicyClient) -> Vec<String> {
    use std::sync::{Arc, Mutex};

    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_for_thread = seen.clone();
    let mut bodies = [
        ("HTTP/1.1 409 Conflict", ALREADY_DECIDED_409_BODY),
        ("HTTP/1.1 200 OK", r#"{"decision":"Pending"}"#),
    ]
    .into_iter();
    let (addr, handle) = spawn_test_server(
        move |stream, request| {
            seen_for_thread.lock().expect("lock").push(request);
            let (status, body) = bodies.next().expect("queued response");
            respond_json(stream, status, body);
        },
        2,
    );

    let client = client_factory(format!("http://{addr}"));
    let outcome = client.approve_outcome("req-1", "testuser");
    handle.join().expect("server thread");
    assert!(outcome.is_ok(), "409 must resolve to the winner");
    let requests = seen.lock().expect("lock").clone();
    assert_eq!(requests.len(), 2, "POST then status GET");
    requests
}

/// I52-A (b) contract: with both scopes configured the winner readback
/// keeps sending the API token (no regression for existing deployments).
#[test]
fn winner_readback_sends_api_token_when_configured() {
    let requests = capture_winner_readback(|base_url| {
        PolicyClient::new_with_tokens(
            base_url,
            Some("tc-api-token".into()),
            Some("tc-admin-token".into()),
        )
    });
    assert_eq!(
        approval_token(&requests[0]).as_deref(),
        Some("tc-admin-token")
    );
    assert_eq!(
        approval_token(&requests[1]).as_deref(),
        Some("tc-api-token")
    );
}

/// I52-A (b) contract: in an admin-only configuration there is no API
/// token, so the readback must fall back to the admin token instead of
/// sending no header (which the status route now rejects).
#[test]
fn winner_readback_sends_admin_token_in_admin_only_config() {
    let requests = capture_winner_readback(|base_url| {
        PolicyClient::new_with_tokens(base_url, None, Some("tc-admin-token".into()))
    });
    assert_eq!(
        approval_token(&requests[0]).as_deref(),
        Some("tc-admin-token")
    );
    assert_eq!(
        approval_token(&requests[1]).as_deref(),
        Some("tc-admin-token")
    );
}

/// I60-B / I62-B regression: a 410 from approve/deny is a terminal expiry
/// with no winner. It must not surface as a generic transport error and must
/// never issue a status GET — the old already-decided 409 path is what
/// rendered "既に決定済み: 保留中" for an expired request. The stub serves an
/// independent fixture of the shared wire body, so a one-sided change breaks
/// this test.
#[test]
fn expired_410_reports_expired_without_winner_fetch() {
    use std::sync::{Arc, Mutex};

    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_for_thread = seen.clone();
    let (addr, handle) = spawn_test_server(
        move |stream, request| {
            seen_for_thread.lock().expect("lock").push(request);
            respond_json(stream, "HTTP/1.1 410 Gone", POLICY_EXPIRED_410_WIRE_BODY);
        },
        2,
    );

    let client = PolicyClient::new(format!("http://{addr}"));
    let approved = client.approve_outcome("req-1", "testuser");
    let denied = client.deny_outcome("req-2", "because");
    handle.join().expect("server thread");

    assert_eq!(
        approved.expect("410 is a classified outcome"),
        DecisionOutcome::Decided(Decision::Expired)
    );
    assert_eq!(
        denied.expect("410 is a classified outcome"),
        DecisionOutcome::Decided(Decision::Expired)
    );
    let requests = seen.lock().expect("lock");
    assert_eq!(requests.len(), 2, "no winner GET may follow a 410");
    assert!(
        requests.iter().all(|r| r.starts_with("POST /v1/approval/")),
        "only decision POSTs may be sent: {requests:?}"
    );
}

/// I62-B contract pin: the UI's shared 410 body must keep matching the
/// independent policy fixture, and must stay distinct from both 409 bodies
/// so expiry can never be routed into the winner readback.
#[test]
fn expired_410_body_pins_wire_contract() {
    assert_eq!(
        APPROVAL_EXPIRED_BODY, POLICY_EXPIRED_410_WIRE_BODY,
        "shared expired body must still match the policy wire contract"
    );
    assert_ne!(
        APPROVAL_EXPIRED_BODY, ALREADY_DECIDED_409_BODY,
        "the expired 410 body must not reuse the already-decided 409 body"
    );
    assert_ne!(
        APPROVAL_EXPIRED_BODY, KILL_SWITCH_409_BODY,
        "the expired 410 body must not reuse the kill-switch 409 body"
    );
}

/// I62-B: pure confirmation of the bounded 410 body read. Only the exact
/// shared literal (after trimming) confirms expiry; a read error, an
/// empty/whitespace body and any rewritten body fail closed.
#[test]
fn expired_410_body_confirmation_fails_closed() {
    type Body = std::result::Result<String, ()>;
    let canonical: Body = Ok(APPROVAL_EXPIRED_BODY.to_string());
    let canonical_padded: Body = Ok(format!(" {APPROVAL_EXPIRED_BODY} "));
    let empty: Body = Ok(String::new());
    let whitespace: Body = Ok("  \n\t ".to_string());
    let read_error: Body = Err(());
    let rewritten: Body = Ok(format!("{APPROVAL_EXPIRED_BODY} (v2)"));
    let kill_switch: Body = Ok(KILL_SWITCH_409_BODY.to_string());
    let already_decided: Body = Ok(ALREADY_DECIDED_409_BODY.to_string());
    assert!(expired_body_confirms(&canonical));
    assert!(expired_body_confirms(&canonical_padded));
    assert!(!expired_body_confirms(&empty));
    assert!(!expired_body_confirms(&whitespace));
    assert!(!expired_body_confirms(&read_error));
    assert!(!expired_body_confirms(&rewritten));
    assert!(!expired_body_confirms(&kill_switch));
    assert!(!expired_body_confirms(&already_decided));
}

/// I62-B: a 410 whose body was rewritten by a relay or an older peer is an
/// explicit error — never a fabricated "期限切れ" and never a winner GET.
#[test]
fn expired_410_rewritten_body_is_an_error() {
    use std::sync::{Arc, Mutex};

    const REWRITTEN_BODY: &str = "approval request expired (rewritten by relay)";

    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_for_thread = seen.clone();
    let (addr, handle) = spawn_test_server(
        move |stream, request| {
            seen_for_thread.lock().expect("lock").push(request);
            respond_json(stream, "HTTP/1.1 410 Gone", REWRITTEN_BODY);
        },
        1,
    );

    let client = PolicyClient::new(format!("http://{addr}"));
    let outcome = client.approve_outcome("req-1", "testuser");
    handle.join().expect("server thread");

    assert!(outcome.is_err(), "an unverified 410 must fail closed");
    assert_eq!(
        seen.lock().expect("lock").len(),
        1,
        "no winner GET may follow an unverified 410"
    );
}

/// I62-B: a 410 body that cannot be decoded as UTF-8 is unreadable and must
/// be an error, not a terminal `Expired` outcome. Wire-level counterpart of
/// the `Err` arm of the pure confirmation test.
#[test]
fn expired_410_unreadable_body_is_an_error() {
    use std::sync::{Arc, Mutex};

    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_for_thread = seen.clone();
    let (addr, handle) = spawn_test_server(
        move |stream, request| {
            seen_for_thread.lock().expect("lock").push(request);
            // Declared length matches the raw bytes: the read fails on
            // invalid UTF-8, not on a truncated transfer.
            stream
                .write_all(
                    b"HTTP/1.1 410 Gone\r\nContent-Length: 2\r\nConnection: close\r\n\r\n\xff\xfe",
                )
                .expect("write");
        },
        1,
    );

    let client = PolicyClient::new(format!("http://{addr}"));
    let outcome = client.approve_outcome("req-1", "testuser");
    handle.join().expect("server thread");

    assert!(outcome.is_err(), "an unreadable 410 must fail closed");
    assert_eq!(
        seen.lock().expect("lock").len(),
        1,
        "no winner GET may follow an unreadable 410"
    );
}
