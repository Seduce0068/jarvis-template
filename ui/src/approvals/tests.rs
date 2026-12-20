use super::{
    ApprovalsView, CoreApprovalDecision, DecisionFinish, DecisionSeam, DecisionWorkResult,
    KillSwitchProbe, UiDecision, decision_target, format_args, is_expired, operator_decision,
    status_for_decision, status_for_decision_with_kill_switch, status_for_outcome,
};
use crate::policy_client::{ApprovalRequest, DecisionOutcome, PolicyClient, request_to_core};
use serde_json::json;
use std::collections::HashSet;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

#[test]
fn approval_args_are_never_truncated() {
    let long = "あ".repeat(500);
    let context = json!({ "cmd": long });
    let rendered = format_args(&context);
    assert!(
        rendered.contains(&long),
        "full payload must be visible before approval"
    );
    assert!(rendered.starts_with("args: {"));
}

#[test]
fn simple_context_is_rendered() {
    let expected = format!(
        "args: {}",
        serde_json::to_string_pretty(&json!({"url": "https://example.com/"})).unwrap()
    );
    assert_eq!(
        format_args(&json!({"url": "https://example.com/"})),
        expected
    );
}

fn view_with(status: &str, error: Option<&str>, action_status: bool) -> ApprovalsView {
    ApprovalsView {
        client: PolicyClient::new("http://127.0.0.1:1"),
        pending: Vec::new(),
        status: status.into(),
        error: error.map(|text| text.to_string().into()),
        loaded: true,
        action_status,
        kill_switch_active: false,
        kill_switch_blocked: false,
        kill_switch_latch_generation: 0,
        halted_decision_status: false,
        in_flight: HashSet::new(),
        decision_seam: Box::new(SyncDecisionSeam::default()),
    }
}

/// I86-D: one queued decision task. Both halves come from the real
/// `decide`; only their *execution* is deferred so a test can observe the
/// in-flight window between two clicks.
struct PendingDecision {
    work: Box<dyn FnOnce() -> DecisionWorkResult + Send>,
    finish: DecisionFinish,
}

#[derive(Clone, Default)]
struct SyncDecisionSeam {
    pending: Arc<Mutex<Vec<PendingDecision>>>,
}

impl DecisionSeam for SyncDecisionSeam {
    fn dispatch(
        &self,
        work: Box<dyn FnOnce() -> DecisionWorkResult + Send>,
        finish: DecisionFinish,
    ) {
        self.pending
            .lock()
            .expect("seam queue")
            .push(PendingDecision { work, finish });
    }

    fn notify(&self) {
        // No UI to repaint in a unit test; the state is read directly.
    }
}

impl SyncDecisionSeam {
    fn pending_count(&self) -> usize {
        self.pending.lock().expect("seam queue").len()
    }

    /// Drive exactly one queued task through the real loopback and the
    /// real completion path against the borrowed view.
    fn run_one(&self, view: &mut ApprovalsView) {
        let task = self.pending.lock().expect("seam queue").remove(0);
        let result = (task.work)();
        (task.finish)(result, view);
    }
}

/// A probe observation stamped with the view's current latch generation.
fn probe(view: &ApprovalsView, active: bool) -> KillSwitchProbe {
    KillSwitchProbe {
        active,
        generation: view.kill_switch_latch_generation,
    }
}

fn request_with_expiry(
    id: &str,
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
) -> ApprovalRequest {
    ApprovalRequest {
        id: id.into(),
        principal: "jarvis".into(),
        action: "execute".into(),
        resource: "tool:git.commit".into(),
        context: json!({}),
        requested_at: None,
        expires_at,
    }
}

/// TC-U2: the decision message survives one poll; the flag clears there
/// and the queue count is reported from the following poll onward.
#[test]
fn action_status_clears_after_one_poll() {
    let mut view = view_with("承認しました", None, true);
    let pending = vec![request_with_expiry("a", None)];

    view.apply_poll(Ok(pending.clone()));
    assert!(!view.action_status);
    assert_eq!(view.status.to_string(), "承認しました");
    assert_eq!(view.pending.len(), 1);

    view.apply_poll(Ok(pending));
    assert!(!view.action_status);
    assert_eq!(view.status.to_string(), "保留中: 1 件");
}

/// TC-U3 / P0-8: a decide failure must not be cleared by the next poll.
#[test]
fn decision_error_survives_next_poll() {
    let mut view = view_with("却下に失敗しました", Some("POST returned HTTP 409"), true);

    view.apply_poll(Ok(vec![request_with_expiry("b", None)]));
    assert_eq!(view.status.to_string(), "却下に失敗しました");
    assert_eq!(
        view.error.as_ref().map(|value| value.to_string()),
        Some("POST returned HTTP 409".to_string())
    );
    assert_eq!(view.pending.len(), 1);
}

/// TC-U3: a polling error keeps the last known queue but shows the cause.
#[test]
fn poll_failure_keeps_queue_and_shows_error() {
    let mut view = view_with("保留中: 1 件", None, false);
    view.pending.push(request_with_expiry("keep", None));

    view.apply_poll(Err(anyhow::anyhow!("connection refused")));
    assert_eq!(view.pending.len(), 1);
    assert_eq!(view.status.to_string(), "jarvis-policy に接続できません");
    assert!(
        view.error
            .as_ref()
            .is_some_and(|value| value.to_string().contains("connection refused"))
    );
}

/// TC-U4: expiry is a strict less-than against the injected clock.
#[test]
fn expiry_predicate_boundaries() {
    let now = chrono::DateTime::from_timestamp(1_700_000_000, 0).expect("valid timestamp");
    let past = request_with_expiry("past", Some(now - chrono::Duration::seconds(1)));
    let exact = request_with_expiry("exact", Some(now));
    let future = request_with_expiry("future", Some(now + chrono::Duration::seconds(1)));
    let none = request_with_expiry("none", None);

    assert!(is_expired(&past, now));
    assert!(!is_expired(&exact, now));
    assert!(!is_expired(&future, now));
    assert!(!is_expired(&none, now));
}

/// TC-U9: the canonical core decision carries exactly the values the
/// unchanged approve/deny HTTP bodies use.
#[test]
fn operator_decision_keeps_http_contract_values() {
    let approved = operator_decision(true);
    match approved {
        CoreApprovalDecision::Approved { approved_by, .. } => {
            assert_eq!(approved_by, "testuser");
        }
        other => panic!("expected Approved, got {other:?}"),
    }
    let denied = operator_decision(false);
    match denied {
        CoreApprovalDecision::Denied { reason } => assert_eq!(reason, "operator denied"),
        other => panic!("expected Denied, got {other:?}"),
    }
}

/// TC-U10: every field the row renders survives the core boundary, so the
/// display projection stays faithful to the canonical domain type.
#[test]
fn core_request_keeps_display_fields() {
    let wire = request_with_expiry("3f9a1c2e-7b4d-4a1f-9c33-0d2e5f6a7b88", None);
    let core = request_to_core(&wire).expect("valid uuid converts");
    assert_eq!(core.principal, wire.principal);
    assert_eq!(core.action, wire.action);
    assert_eq!(core.resource, wire.resource);
    assert_eq!(core.context, wire.context);
}

/// I30-D regression: the decision target is canonicalized at decision
/// time through `request_to_core`; a stale or malformed wire id fails closed.
#[test]
fn decision_target_projects_wire_id_through_core_at_decision_time() {
    let id = "3f9a1c2e-7b4d-4a1f-9c33-0d2e5f6a7b88";
    let pending = vec![request_with_expiry(id, None)];
    assert_eq!(decision_target(&pending, id).expect("canonical id"), id);

    let legacy = vec![request_with_expiry("not-a-uuid", None)];
    assert!(
        decision_target(&legacy, "not-a-uuid").is_err(),
        "a non-UUID wire id must not reach the POST URL"
    );
    assert!(
        decision_target(&pending, "missing-id").is_err(),
        "a stale row must not be decided"
    );
}

/// I30-D regression: the canonical core decision parsed from the service
/// response is projected onto the UI decision and its status text.
#[test]
fn core_decision_projects_to_ui_decision_and_status() {
    let now = chrono::Utc::now();
    let cases = [
        (
            CoreApprovalDecision::Approved {
                approved_by: "testuser".into(),
                approved_at: now,
            },
            UiDecision::Approved,
            "承認しました",
        ),
        (
            CoreApprovalDecision::Denied {
                reason: "because".into(),
            },
            UiDecision::Denied,
            "却下しました",
        ),
        (CoreApprovalDecision::Pending, UiDecision::Pending, "保留中"),
        (
            CoreApprovalDecision::Expired,
            UiDecision::Expired,
            "期限切れ",
        ),
    ];
    for (core, ui, expected_status) in cases {
        assert_eq!(UiDecision::from(&core), ui);
        assert_eq!(status_for_decision(&core), expected_status);
    }
}

/// I48-D: a published approval shown while the kill switch is active must
/// report the fail-closed execution state; other decisions and an inactive
/// switch keep their existing status text.
#[test]
fn approved_status_reports_halted_execution_while_kill_switch_active() {
    let approved = CoreApprovalDecision::Approved {
        approved_by: "testuser".into(),
        approved_at: chrono::Utc::now(),
    };
    assert_eq!(status_for_decision(&approved), "承認しました");
    assert_eq!(
        status_for_decision_with_kill_switch(&approved, true),
        "承認済み・実行は非常停止中"
    );
    assert_eq!(
        status_for_decision_with_kill_switch(&approved, false),
        "承認しました"
    );

    let denied = CoreApprovalDecision::Denied {
        reason: "because".into(),
    };
    assert_eq!(
        status_for_decision_with_kill_switch(&denied, true),
        "却下しました"
    );
    assert_eq!(
        status_for_decision_with_kill_switch(&CoreApprovalDecision::Pending, true),
        "保留中"
    );
}

/// I50-C (a): the "approved, execution halted" status is pinned by an
/// independent flag while the kill switch is active. Polls must not
/// overwrite it with the queue count; lifting the switch releases the pin
/// and the ordinary one-poll `action_status` contract resumes unchanged.
#[test]
fn kill_switch_decision_status_survives_polls_and_releases() {
    let mut view = view_with("承認済み・実行は非常停止中", None, true);
    view.halted_decision_status = true;
    view.apply_kill_switch(probe(&view, true));
    let pending = vec![request_with_expiry("a", None)];

    for _ in 0..3 {
        view.apply_poll(Ok(pending.clone()));
        view.apply_kill_switch(probe(&view, true));
        assert_eq!(view.status.to_string(), "承認済み・実行は非常停止中");
        assert_eq!(view.pending.len(), 1);
    }

    // Switch lifts: the pin is released while action_status is still set,
    // so the queue count returns after the usual one-poll deferral.
    view.apply_kill_switch(probe(&view, false));
    assert!(!view.halted_decision_status);
    view.apply_poll(Ok(pending.clone()));
    assert_eq!(view.status.to_string(), "承認済み・実行は非常停止中");
    view.apply_poll(Ok(pending));
    assert_eq!(view.status.to_string(), "保留中: 1 件");
}

/// I50-C (b): a 409 winner-preservation outcome is shown as "already
/// decided" plus the authoritative winner status, never as an error and
/// never with the winner's reason body. A fresh 2xx keeps its existing text.
#[test]
fn already_decided_outcome_shows_winner_without_error_or_reason() {
    let winner = CoreApprovalDecision::Denied {
        reason: "secret reason must not be displayed".into(),
    };
    let status = status_for_outcome(&DecisionOutcome::AlreadyDecided(winner.clone()), false);
    assert_eq!(status, "既に決定済み: 却下しました");
    assert!(
        !status.contains("secret reason"),
        "reason text must never surface"
    );

    assert_eq!(
        status_for_outcome(&DecisionOutcome::Decided(winner), false),
        "却下しました"
    );

    let approved = CoreApprovalDecision::Approved {
        approved_by: "testuser".into(),
        approved_at: chrono::Utc::now(),
    };
    assert_eq!(
        status_for_outcome(&DecisionOutcome::AlreadyDecided(approved.clone()), true),
        "既に決定済み: 承認済み・実行は非常停止中"
    );
    assert_eq!(
        status_for_outcome(&DecisionOutcome::Decided(approved), true),
        "承認済み・実行は非常停止中"
    );
}

/// I60-B regression: an already-decided 409 whose winner readback is still
/// `Pending` or `Expired` is not a durable decision — the store rejected a
/// late decide without stamping one. Show the real state instead of the
/// misleading "既に決定済み: 保留中". Genuine winners keep their wording.
#[test]
fn already_decided_winner_pending_or_expired_shows_real_state() {
    for (winner, expected) in [
        (CoreApprovalDecision::Pending, "保留中"),
        (CoreApprovalDecision::Expired, "期限切れ"),
    ] {
        let status = status_for_outcome(&DecisionOutcome::AlreadyDecided(winner), false);
        assert_eq!(status, expected);
        assert!(
            !status.contains("既に決定済み"),
            "a non-terminal winner must not be reported as decided: {status}"
        );
    }

    // The 410 path projects the canonical Expired decision directly.
    let expired = DecisionOutcome::Decided(CoreApprovalDecision::Expired);
    assert_eq!(status_for_outcome(&expired, false), "期限切れ");

    // A real winner still uses the established text and remains redacted.
    let denied = CoreApprovalDecision::Denied {
        reason: "do not display".into(),
    };
    let status = status_for_outcome(&DecisionOutcome::AlreadyDecided(denied), false);
    assert_eq!(status, "既に決定済み: 却下しました");
    assert!(!status.contains("do not display"));
}

/// I52-A (a): a kill-switch 409 is neither a decision nor "already
/// decided". It pins a fixed halt display with no reason/body text.
#[test]
fn kill_switch_blocked_outcome_pins_halt_status_without_decision() {
    let outcome = DecisionOutcome::KillSwitchBlocked;
    assert!(outcome.decision().is_none());
    let status = status_for_outcome(&outcome, true);
    assert_eq!(status, "非常停止中：承認・却下は実行されません");
    assert!(!status.contains("既に決定済み"));
    assert!(!status.contains("保留中"));
    assert!(!status.contains("kill"));
    // The display is pinned from the 409 body itself, not from a probe.
    assert_eq!(status_for_outcome(&outcome, false), status);
}

/// Drive one poller iteration. `active` is the fail-closed value returned by
/// `PolicyClient::kill_switch_active` (I54-A): a timeout/error arrives as
/// `true`, an explicit healthy /health answer as `false`. No manual pin
/// re-application — the pin must hold on its own.
fn poll_with_probe(view: &mut ApprovalsView, pending: &[ApprovalRequest], active: bool) {
    view.apply_poll(Ok(pending.to_vec()));
    view.apply_kill_switch(probe(view, active));
}

/// I54-A / I52-A (a): once a kill-switch 409 latches the halt, the pin
/// survives every subsequent poll whose probe fails closed (timeout or a
/// transient loopback error). The previous version re-applied
/// `apply_kill_switch(true)` by hand, which could not reproduce the false
/// "switch lifted" bug and let the next poll overwrite the halt status.
#[test]
fn kill_switch_blocked_status_survives_polls_until_switch_lifts() {
    let mut view = view_with("非常停止中：承認・却下は実行されません", None, true);
    // Mirror `decide`: the fixed 409 body latches the halt on its own.
    view.halted_decision_status = true;
    view.latch_kill_switch_blocked();
    let pending = vec![request_with_expiry("a", None)];

    // Probe timeout / transient error is fail-closed, so it arrives as an
    // active switch. No manual re-application: the latch must hold it.
    for _ in 0..3 {
        poll_with_probe(&mut view, &pending, true);
        assert_eq!(
            view.status.to_string(),
            "非常停止中：承認・却下は実行されません"
        );
        assert!(
            view.kill_switch_active,
            "halt pin must survive a failed probe"
        );
        assert!(view.halted_decision_status);
    }

    // /health explicitly ok: the latch clears and the pin is released
    // (I54-A release contract, unchanged from I50-C (a)).
    view.apply_kill_switch(probe(&view, false));
    assert!(!view.kill_switch_blocked);
    assert!(!view.kill_switch_active);
    assert!(!view.halted_decision_status);
    view.apply_poll(Ok(pending.clone()));
    assert_eq!(
        view.status.to_string(),
        "非常停止中：承認・却下は実行されません"
    );
    poll_with_probe(&mut view, &pending, false);
    assert_eq!(view.status.to_string(), "保留中: 1 件");
}

/// I54-A: the 409 body outranks a probe that raced ahead with a healthy
/// answer. Latching from the body (as `decide` does) keeps the halt pinned
/// until a later explicit healthy /health answer releases it.
#[test]
fn kill_switch_409_body_latch_outranks_racing_healthy_probe() {
    let mut view = view_with("非常停止中：承認・却下は実行されません", None, true);
    // The poller's probe ran first and reported a definitive ok.
    view.apply_kill_switch(probe(&view, false));
    // Then the authoritative 409 body is folded in, as `decide` does.
    view.latch_kill_switch_blocked();
    view.halted_decision_status = true;

    assert!(view.kill_switch_active, "409 body must win over the probe");
    assert!(view.kill_switch_blocked);

    view.apply_kill_switch(probe(&view, false));
    assert!(!view.kill_switch_blocked);
    assert!(!view.kill_switch_active);
    assert!(!view.halted_decision_status);
}

/// I56-B: reverse-order regression. The poller's /health 200 is obtained
/// before a decide's 409 latches the halt, but its result is applied only
/// afterwards (the two run on independent background tasks). Without a
/// generation stamp the stale "ok" silently clears the latch and drops the
/// pin. Only a probe started after the latch may release it.
#[test]
fn stale_healthy_probe_applied_after_409_latch_cannot_clear_it() {
    let mut view = view_with("非常停止中：承認・却下は実行されません", None, true);
    // The probe starts while no latch exists and observes an explicit ok.
    let stale_ok = probe(&view, false);

    // A kill-switch 409 is then confirmed (the generation advances).
    view.halted_decision_status = true;
    view.latch_kill_switch_blocked();
    assert!(view.kill_switch_blocked);
    assert!(view.kill_switch_active);

    // The stale observation is folded in only now, after the latch.
    view.apply_kill_switch(stale_ok);
    assert!(
        view.kill_switch_blocked,
        "a probe started before the 409 must not clear its latch"
    );
    assert!(view.kill_switch_active, "the halt pin must stay up");
    assert!(view.halted_decision_status);

    // A probe started after the latch can still release the stop, so the
    // I54-A release contract (explicit healthy /health only) is preserved.
    view.apply_kill_switch(probe(&view, false));
    assert!(!view.kill_switch_blocked);
    assert!(!view.kill_switch_active);
    assert!(!view.halted_decision_status);
}

fn post_count(accepted: &Arc<Mutex<Vec<String>>>) -> usize {
    accepted
        .lock()
        .expect("lock accept connector")
        .iter()
        .filter(|marker| *marker == "post")
        .count()
}

/// I83-D / I86-D regression. The real `decide` is driven through all three
/// paths against a mock policy server. Removing either `finish_decision`
/// call (the `decision_target` failure branch or the task-completion
/// branch) leaves a row reserved forever and fails this test.
#[test]
fn decide_drives_duplicate_target_failure_and_release_paths() {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::thread;
    use std::time::{Duration, Instant};

    const ID: &str = "3f9a1c2e-7b4d-4a1f-9c33-0d2e5f6a7b88";
    const APPROVE_RESPONSE: &str = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 82\r\nConnection: close\r\n\r\n{\"decision\":\"Approved\",\"approved_by\":\"testuser\",\"approved_at\":\"2026-11-15T08:00:00Z\"}";
    const PENDING_RESPONSE: &str = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"pending\":[]}";
    const HEALTH_RESPONSE: &str = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"status\":\"ok\"}";

    // Accept connector: one entry per loopback connection the mock sees.
    let accepted: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock policy server");
    let addr = listener.local_addr().expect("mock address");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");

    let accepted_for_server = accepted.clone();
    let stop_for_server = stop.clone();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !stop_for_server.load(Ordering::Relaxed) && Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let request = String::from_utf8_lossy(&buf[..n]).to_string();
                    let (marker, response) = if request.starts_with("POST ") {
                        ("post", APPROVE_RESPONSE)
                    } else if request.starts_with("GET /health") {
                        ("health", HEALTH_RESPONSE)
                    } else {
                        ("pending", PENDING_RESPONSE)
                    };
                    accepted_for_server
                        .lock()
                        .expect("lock accept connector")
                        .push(marker.to_string());
                    let _ = stream.write_all(response.as_bytes());
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });

    let seam = SyncDecisionSeam::default();
    let mut view = view_with("", None, false);
    view.client = PolicyClient::new(format!("http://{addr}"));
    view.pending = vec![request_with_expiry(ID, None)];
    view.decision_seam = Box::new(seam.clone());

    // (1) Same-row double click. The second `decide` reaches the real
    // in-flight guard and is dropped before any task is queued.
    view.decide(ID.to_string(), true);
    assert!(
        view.in_flight.contains(ID),
        "the first decide must reserve the row"
    );
    view.decide(ID.to_string(), true);
    assert_eq!(
        seam.pending_count(),
        1,
        "duplicate click must not enqueue a second decision"
    );
    seam.run_one(&mut view);
    assert!(
        !view.in_flight.contains(ID),
        "the completion path must release the reservation"
    );
    assert_eq!(post_count(&accepted), 1, "only the first click may POST");

    // (2) decision_target failure. The real decide releases the row before
    // returning; deleting that release wedges the row and fails the next
    // valid click below.
    view.decide("missing-id".to_string(), true);
    assert!(
        !view.in_flight.contains("missing-id"),
        "target failure must release the reservation"
    );
    assert!(
        view.status.to_string().contains("失敗"),
        "target failure must be reported"
    );
    assert_eq!(
        seam.pending_count(),
        0,
        "target failure must not enqueue loopback work"
    );
    assert_eq!(post_count(&accepted), 1, "target failure must not POST");
    // The completed task's refresh response can clear the queue; restore
    // the row so this click exercises the reusable-after-failure contract.
    view.pending = vec![request_with_expiry(ID, None)];
    view.decide(ID.to_string(), true);
    assert_eq!(
        seam.pending_count(),
        1,
        "row must be reusable after a target failure; in_flight={:?}",
        view.in_flight
    );
    seam.run_one(&mut view);

    // (3) Re-click after a completed decision: the completion release must
    // have run, otherwise this third decide is silently dropped.
    view.pending = vec![request_with_expiry(ID, None)];
    view.decide(ID.to_string(), true);
    assert_eq!(
        seam.pending_count(),
        1,
        "row must be reusable after completion"
    );
    seam.run_one(&mut view);

    stop.store(true, Ordering::Relaxed);
    server.join().expect("mock server thread");

    assert_eq!(
        post_count(&accepted),
        3,
        "three accepted decides must produce three POSTs"
    );
}

/// C97-R2-01: the deadline is re-checked at decision time. An expired row
/// is dropped before any loopback work is queued, so it produces no POST;
/// an in-date row still dispatches through the unchanged `decide` path and
/// POSTs exactly once. No dynamic log capture — the existing accept
/// connector counts POSTs and the seam counts queued decisions.
#[test]
fn decide_blocks_expired_request_but_sends_in_date_request() {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::thread;
    use std::time::{Duration, Instant};

    const EXPIRED_ID: &str = "3f9a1c2e-7b4d-4a1f-9c33-0d2e5f6a7b88";
    const VALID_ID: &str = "a1b2c3d4-5e6f-4a7b-8c9d-0e1f2a3b4c5d";
    const APPROVE_RESPONSE: &str = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 82\r\nConnection: close\r\n\r\n{\"decision\":\"Approved\",\"approved_by\":\"testuser\",\"approved_at\":\"2026-11-15T08:00:00Z\"}";
    const PENDING_RESPONSE: &str = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"pending\":[]}";
    const HEALTH_RESPONSE: &str = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"status\":\"ok\"}";

    let accepted: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock policy server");
    let addr = listener.local_addr().expect("mock address");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");

    let accepted_for_server = accepted.clone();
    let stop_for_server = stop.clone();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !stop_for_server.load(Ordering::Relaxed) && Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let mut buf = [0u8; 4096];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let request = String::from_utf8_lossy(&buf[..n]).to_string();
                    let (marker, response) = if request.starts_with("POST ") {
                        ("post", APPROVE_RESPONSE)
                    } else if request.starts_with("GET /health") {
                        ("health", HEALTH_RESPONSE)
                    } else {
                        ("pending", PENDING_RESPONSE)
                    };
                    accepted_for_server
                        .lock()
                        .expect("lock accept connector")
                        .push(marker.to_string());
                    let _ = stream.write_all(response.as_bytes());
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    });

    let expired_at = chrono::Utc::now() - chrono::Duration::seconds(1);
    let valid_at = chrono::Utc::now() + chrono::Duration::seconds(60);
    let seam = SyncDecisionSeam::default();
    let mut view = view_with("", None, false);
    view.client = PolicyClient::new(format!("http://{addr}"));
    view.pending = vec![
        request_with_expiry(EXPIRED_ID, Some(expired_at)),
        request_with_expiry(VALID_ID, Some(valid_at)),
    ];
    view.decision_seam = Box::new(seam.clone());

    // (1) Expired row: the guard fires before `begin_decision`, so nothing
    // is reserved, no loopback work is enqueued and no POST reaches the
    // mock. The operator sees a fixed notice with no id or payload.
    view.decide(EXPIRED_ID.to_string(), true);
    assert_eq!(
        seam.pending_count(),
        0,
        "expired decide must not enqueue loopback work"
    );
    assert_eq!(post_count(&accepted), 0, "expired decide must not POST");
    assert!(!view.in_flight.contains(EXPIRED_ID));
    assert!(
        view.status.to_string().contains("期限切れ"),
        "expired decide must report the fixed deadline notice"
    );

    // (2) In-date row: the same `decide` dispatches normally; running the
    // queued task through the real loopback yields exactly one POST.
    view.decide(VALID_ID.to_string(), true);
    assert_eq!(
        seam.pending_count(),
        1,
        "in-date decide must enqueue loopback work"
    );
    seam.run_one(&mut view);
    assert_eq!(post_count(&accepted), 1, "in-date decide must POST once");

    stop.store(true, Ordering::Relaxed);
    server.join().expect("mock server thread");
}
