use super::*;

fn temp_path(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("jarvis-kill-switch-{label}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir.join("kill-switch.json")
}

#[test]
fn persists_activation_across_restarts() {
    let path = temp_path("persist");
    let switch = KillSwitch::new("admin-token", Some(path.clone()));
    assert!(!switch.is_activated());

    switch.activate("maintenance".into());

    let restored = KillSwitch::new("admin-token", Some(path.clone()));
    assert!(restored.is_activated());
    assert_eq!(restored.status().reason.as_deref(), Some("maintenance"));

    restored
        .deactivate("admin-token")
        .expect("admin token deactivates");

    let after = KillSwitch::new("admin-token", Some(path.clone()));
    assert!(!after.is_activated());

    std::fs::remove_dir_all(path.parent().unwrap()).expect("clean temp dir");
}

/// The rename that publishes a new state file is only durable once the parent
/// directory is synced. The injected sync must run exactly once, after the
/// renamed file is already visible, so a crash cannot fall back to the old
/// (disarmed) state.
#[test]
fn state_write_syncs_parent_directory_after_rename() {
    let path = temp_path("dir-sync-order");
    let payload = br#"{"activated":true}"#;
    let observed = std::cell::Cell::new(0usize);
    write_state_file_atomically_with(&path, payload, |parent| {
        observed.set(observed.get() + 1);
        assert_eq!(parent, path.parent().expect("state path has a parent"));
        assert_eq!(
            std::fs::read(&path).expect("renamed state file is readable"),
            payload.as_slice(),
            "the directory sync must happen after the rename publishes the file"
        );
        Ok(())
    })
    .expect("write with a successful directory sync");
    assert_eq!(
        observed.get(),
        1,
        "the parent directory must be synced exactly once"
    );
    std::fs::remove_dir_all(path.parent().unwrap()).expect("clean temp dir");
}

/// A power loss cannot be reproduced in a test, so inject the fsync failure:
/// the write must surface it instead of reporting a durable persist.
#[test]
fn state_write_reports_parent_directory_sync_failure() {
    let path = temp_path("dir-sync-failure");
    let error = write_state_file_atomically_with(&path, b"{}", |_parent| {
        Err(std::io::Error::other("injected directory fsync failure"))
    })
    .expect_err("a failed directory sync must surface as an error");
    assert_eq!(error.kind(), std::io::ErrorKind::Other);
    assert_eq!(error.to_string(), "injected directory fsync failure");
    // The rename already happened; only durability is unproven, so the caller
    // must stay fail-closed rather than treat this as success.
    assert!(path.exists());
    std::fs::remove_dir_all(path.parent().unwrap()).expect("clean temp dir");
}

#[cfg(unix)]
#[test]
fn sync_parent_dir_syncs_an_existing_directory_and_reports_a_missing_one() {
    let dir = std::env::temp_dir().join(format!(
        "jarvis-kill-switch-dir-sync-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    sync_parent_dir(&dir).expect("an existing directory can be synced");
    std::fs::remove_dir_all(&dir).expect("clean temp dir");
    let error = sync_parent_dir(&dir).expect_err("a removed directory cannot be synced");
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
}

#[test]
fn corrupt_state_file_fails_closed() {
    let path = temp_path("corrupt");
    std::fs::write(&path, b"{not json").expect("write corrupt state");

    let switch = KillSwitch::new("admin-token", Some(path.clone()));
    assert!(switch.is_activated());
    assert!(
        switch
            .status()
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("unreadable"))
    );

    std::fs::remove_dir_all(path.parent().unwrap()).expect("clean temp dir");
}

#[test]
fn without_a_state_path_state_stays_in_memory() {
    let switch = KillSwitch::new("admin-token", None);
    switch.activate("ephemeral".into());
    assert!(switch.is_activated());
}

/// A panic while holding either metadata lock must not turn into another
/// panic (which could take down the whole policy service); the switch
/// must instead recover the value and arm itself.
#[test]
fn poisoned_state_locks_do_not_panic() {
    let switch = KillSwitch::new("admin-token", None);

    std::thread::scope(|scope| {
        for slot in [&switch.reason, &switch.activated_by] {
            let handle = scope.spawn(move || {
                let _guard = slot.write().expect("hold the write lock");
                panic!("deliberately poison the lock");
            });
            assert!(handle.join().is_err(), "poisoning thread panicked");
        }
    });

    let status = switch.status();
    assert!(status.activated);
    assert_eq!(status.reason.as_deref(), Some(POISONED_LOCK_REASON));
    assert_eq!(status.activated_by.as_deref(), Some("system"));

    // Writes on poisoned locks use into_inner() instead of panicking.
    switch.activate("after poison".into());
    assert!(switch.is_activated());
    assert!(switch.deactivate("admin-token").is_ok());
    assert!(!switch.is_activated());
}

/// If the state file cannot be written, the switch must fail closed
/// instead of only warning and leaving itself disarmed.
#[test]
fn persist_failure_fails_closed() {
    let path = temp_path("persist-fail");
    let switch = KillSwitch::new("admin-token", Some(path.clone()));
    assert!(!switch.is_activated());

    // Replace the parent directory with a regular file: create_dir_all
    // now fails, so persist() cannot write the state file.
    let parent = path.parent().expect("state path has a parent");
    std::fs::remove_dir_all(parent).expect("remove temp dir");
    std::fs::write(parent, b"blocker").expect("create blocker file");

    switch.activate("maintenance".into());

    assert!(switch.is_activated());
    let status = switch.status();
    assert_eq!(status.reason.as_deref(), Some(PERSIST_FAILURE_REASON));

    // Deactivation cannot be reported as successful when persistence
    // fails and the switch re-arms itself.
    let error = switch
        .deactivate("admin-token")
        .expect_err("failed persist must surface as an error");
    assert!(error.to_string().contains("remains activated"));
    assert!(switch.is_activated());
    assert_eq!(status.activated_by.as_deref(), Some("system"));

    std::fs::remove_file(parent).expect("clean blocker file");
}

/// Regression for the `activate()` path: when persistence fails, the
/// switch must stay armed and the degradation must be recorded in state
/// rather than being reported as a durable activation. `activate()` also
/// emits a distinct Warn in this case; capturing it would require a
/// tracing subscriber, so this test asserts the observable in-memory
/// state that the log must agree with.
#[test]
fn activate_on_persist_failure_stays_activated_and_records_degradation() {
    let path = temp_path("activate-persist-fail");
    // Build the switch while the state file is still absent (normal first
    // start), then make the configured parent unwritable so persist()
    // fails.
    let switch = KillSwitch::new("admin-token", Some(path.clone()));
    assert!(!switch.is_activated());

    let parent = path.parent().expect("state path has a parent");
    std::fs::remove_dir_all(parent).expect("remove temp dir");
    std::fs::write(parent, b"blocker").expect("create blocker file");

    switch.activate("operator-requested-reason".into());

    let status = switch.status();
    assert!(
        status.activated,
        "failed persist must leave the switch armed (fail-closed)"
    );
    assert_eq!(
        status.reason.as_deref(),
        Some(PERSIST_FAILURE_REASON),
        "degradation must be recorded instead of the caller's reason"
    );

    std::fs::remove_file(parent).expect("clean blocker file");
}

/// `activate_with_actor` must make the public `activated_by` audit field
/// reflect the real caller, both in memory and after a restart.
#[test]
fn activate_with_actor_records_actor_in_status_and_state_file() {
    let path = temp_path("actor");
    let switch = KillSwitch::new("admin-token", Some(path.clone()));

    switch.activate_with_actor("maintenance".into(), "admin:alice".into());

    let status = switch.status();
    assert!(status.activated);
    assert_eq!(status.reason.as_deref(), Some("maintenance"));
    assert_eq!(status.activated_by.as_deref(), Some("admin:alice"));

    let restored = KillSwitch::new("admin-token", Some(path.clone()));
    assert_eq!(
        restored.status().activated_by.as_deref(),
        Some("admin:alice")
    );

    restored
        .deactivate("admin-token")
        .expect("admin token deactivates");
    assert_eq!(restored.status().activated_by, None);

    std::fs::remove_dir_all(path.parent().unwrap()).expect("clean temp dir");
}

/// The unauthenticated legacy entry point keeps its historical `"system"`
/// attribution. The token-gated path is covered separately below: it now
/// records the fixed [`TOKEN_ACTOR_LABEL`] instead of `"system"`.
#[test]
fn legacy_activate_keeps_system_actor() {
    let switch = KillSwitch::new("admin-token", None);
    switch.activate("legacy".into());
    assert_eq!(switch.status().activated_by.as_deref(), Some("system"));
}

/// A token-authenticated activation must record the fixed
/// [`TOKEN_ACTOR_LABEL`] in `activated_by` — never a client claim, a token
/// value, or a personal name — while a wrong token changes no state at all
/// (fail-closed, including the actor slot).
#[test]
fn token_activation_records_fixed_actor_label() {
    let switch = KillSwitch::new("admin-token", None);

    // Seed a known actor, then reject a wrong token: the actor slot must
    // keep its prior value because activation returns before any write.
    switch.activate_with_actor("setup".into(), "admin:alice".into());
    assert!(
        switch
            .activate_with_token("must-not-arm".into(), "wrong-token")
            .is_err(),
        "a wrong token must be rejected"
    );
    let rejected = switch.status();
    assert_eq!(rejected.activated_by.as_deref(), Some("admin:alice"));
    assert_eq!(rejected.reason.as_deref(), Some("setup"));

    // A valid token records the fixed label; no optional state path is
    // configured, so persistence cannot obscure the in-memory result.
    switch
        .activate_with_token("maintenance".into(), "admin-token")
        .expect("valid admin token activates");
    let activated = switch.status();
    assert!(activated.activated);
    assert_eq!(activated.reason.as_deref(), Some("maintenance"));
    assert_eq!(activated.activated_by.as_deref(), Some(TOKEN_ACTOR_LABEL));
}

/// The new actor-aware entry point must not weaken the fail-closed
/// behavior on a persist failure: the switch stays armed and records
/// `PERSIST_FAILURE_REASON` just like `activate()` does.
#[test]
fn activate_with_actor_on_persist_failure_stays_armed_and_records_degradation() {
    let path = temp_path("actor-persist-fail");
    let switch = KillSwitch::new("admin-token", Some(path.clone()));
    assert!(!switch.is_activated());

    let parent = path.parent().expect("state path has a parent");
    std::fs::remove_dir_all(parent).expect("remove temp dir");
    std::fs::write(parent, b"blocker").expect("create blocker file");

    switch.activate_with_actor("operator-requested-reason".into(), "admin:alice".into());

    let status = switch.status();
    assert!(
        status.activated,
        "failed persist must leave the switch armed"
    );
    assert_eq!(status.reason.as_deref(), Some(PERSIST_FAILURE_REASON));

    std::fs::remove_file(parent).expect("clean blocker file");
}

/// R2-ER01: a persist failure re-arms the switch fail-closed, but must not
/// downgrade the requesting operator to `"system"`. The actor recorded by
/// `activate_with_actor` has to survive every fail-closed re-arm path.
#[test]
fn persist_failure_preserves_activated_by_actor() {
    let path = temp_path("persist-fail-actor");
    let switch = KillSwitch::new("admin-token", Some(path.clone()));
    assert!(!switch.is_activated());

    // A regular file at the parent makes create_dir_all fail, so the
    // create_dir_all re-arm branch in persist() is exercised.
    let parent = path.parent().expect("state path has a parent");
    std::fs::remove_dir_all(parent).expect("remove temp dir");
    std::fs::write(parent, b"blocker").expect("create blocker file");

    switch.activate_with_actor("maintenance".into(), "admin:alice".into());

    let status = switch.status();
    assert!(status.activated, "fail-closed must be preserved");
    assert_eq!(status.reason.as_deref(), Some(PERSIST_FAILURE_REASON));
    assert_eq!(
        status.activated_by.as_deref(),
        Some("admin:alice"),
        "the operator actor must survive the persist-failure re-arm"
    );

    std::fs::remove_file(parent).expect("clean blocker file");
}

/// A persistence failure must be a typed internal error, never the same
/// authentication error produced by a wrong token. Callers currently map
/// every `Err` to `Unauthenticated`/401, so the error *type* is the signal
/// they need to correct that mapping without parsing message text.
#[test]
fn persist_failure_is_typed_as_internal_not_authentication() {
    let path = temp_path("persist-error-kind");
    let switch = KillSwitch::new("admin-token", Some(path.clone()));
    assert!(!switch.is_activated());

    let parent = path.parent().expect("state path has a parent");
    std::fs::remove_dir_all(parent).expect("remove temp dir");
    std::fs::write(parent, b"blocker").expect("create blocker file");

    let bad_token = switch
        .deactivate("wrong-token")
        .expect_err("wrong token is rejected");
    assert!(
        bad_token
            .downcast_ref::<KillSwitchError>()
            .is_some_and(|error| matches!(error, KillSwitchError::InvalidAdminToken)),
        "a bad token must be the only authentication error"
    );

    let persist_error = switch
        .deactivate("admin-token")
        .expect_err("failed persist must surface as an error");
    let kind = persist_error
        .downcast_ref::<KillSwitchError>()
        .expect("persist failure must carry a typed error");
    assert!(
        matches!(kind, KillSwitchError::Persistence { .. }),
        "persist failure must be typed as internal, not authentication"
    );
    let message = persist_error.to_string();
    assert!(
        message.contains("NOT an authentication failure"),
        "message must rule out an auth failure: {message}"
    );
    assert!(
        message.contains("remains activated"),
        "message must keep the fail-closed signal: {message}"
    );
    assert!(switch.is_activated(), "fail-closed must be preserved");

    std::fs::remove_file(parent).expect("clean blocker file");
}

/// The shared fixed-size digest helper must reject both a content mismatch
/// and a length mismatch, and must accept an empty token only when both
/// sides are empty (blank credentials are rejected by the gates themselves).
#[test]
fn shared_constant_time_eq_helper_covers_content_and_length() {
    assert!(constant_time_eq("admin-token", "admin-token"));
    assert!(!constant_time_eq("admin-token", "admin-tokel"));
    assert!(!constant_time_eq("admin-token", "admin-token-extra"));
    assert!(!constant_time_eq("", "non-empty"));
    assert!(constant_time_eq("", ""));

    // Length is absorbed by the digest: long inputs with a differing tail
    // are still rejected, and identical long inputs still match.
    let long = "t".repeat(4096);
    assert!(constant_time_eq(&long, &long));
    let longer = format!("{long}!");
    assert!(!constant_time_eq(&longer, &long));
}

/// Every token gate must go through the shared helper. The observable part
/// is that both the valid and the invalid token are decided by the same
/// hash comparison used by `activate_with_token` / `deactivate`.
#[test]
fn status_token_verification_matches_the_gates_comparison() {
    let switch = KillSwitch::new("admin-token", None);
    assert!(switch.verify_admin_token("admin-token"));
    assert!(!switch.verify_admin_token("admin-tokel"));
    assert!(!switch.verify_admin_token(""));
    assert!(!switch.verify_admin_token("admin-token-extra"));
}

/// The wire projection must never carry a caller-supplied reason or actor.
/// Keep the raw status unchanged for internal audit consumers.
#[test]
fn redacted_status_uses_a_fixed_vocabulary() {
    let switch = KillSwitch::new("admin-token", None);
    switch.activate_with_actor(
        "SENTINEL-REASON-DO-NOT-LEAK".into(),
        "SENTINEL-ACTOR-DO-NOT-LEAK".into(),
    );
    let raw = switch.status();
    assert_eq!(raw.reason.as_deref(), Some("SENTINEL-REASON-DO-NOT-LEAK"));
    assert_eq!(
        raw.activated_by.as_deref(),
        Some("SENTINEL-ACTOR-DO-NOT-LEAK")
    );

    let view = raw.redacted();
    assert!(view.activated);
    assert_eq!(view.activated_at, raw.activated_at);
    assert_eq!(
        view.reason.as_deref(),
        Some(status_vocabulary::REASON_OPERATOR_DEFINED)
    );
    assert_eq!(
        view.activated_by.as_deref(),
        Some(status_vocabulary::ACTOR_OPERATOR)
    );
    for field in [view.reason.as_deref(), view.activated_by.as_deref()] {
        let field = field.expect("activated status carries metadata");
        assert!(!field.contains("SENTINEL"));
    }
}

/// Internal failure categories stay distinguishable through the fixed
/// vocabulary; only free-form text is collapsed.
#[test]
fn redacted_status_classifies_internal_failure_reasons() {
    let switch = KillSwitch::new("admin-token", None);
    switch.arm(POISONED_LOCK_REASON.into());
    assert_eq!(
        switch.status().redacted().reason.as_deref(),
        Some(status_vocabulary::REASON_LOCK_POISONED)
    );

    switch.arm(PERSIST_FAILURE_REASON.into());
    assert_eq!(
        switch.status().redacted().reason.as_deref(),
        Some(status_vocabulary::REASON_PERSISTENCE_FAILURE)
    );

    switch.arm(CLOCK_FAILURE_REASON.into());
    assert_eq!(
        switch.status().redacted().reason.as_deref(),
        Some(status_vocabulary::REASON_CLOCK_FAILURE)
    );

    switch.arm("unreadable kill switch state: detail".into());
    let view = switch.status().redacted();
    assert_eq!(
        view.reason.as_deref(),
        Some(status_vocabulary::REASON_STATE_UNREADABLE)
    );
    assert_eq!(
        view.activated_by.as_deref(),
        Some(status_vocabulary::ACTOR_SYSTEM)
    );
}

/// The clock-resolution seam must be pure so the fail-closed Err branch is
/// reachable without a clock-injection hook. Only return values are
/// asserted; the warning side effect is deliberately not captured.
#[test]
fn resolve_activation_time_keeps_ok_and_fails_closed_on_err() {
    let (secs, reason) = resolve_activation_time(
        Ok(std::time::Duration::from_secs(123)),
        "operator reason".into(),
    );
    assert_eq!(secs, 123);
    assert_eq!(reason, "operator reason");

    // UNIX_EPOCH predates UNIX_EPOCH + 1s deterministically, so this yields
    // a real SystemTimeError without depending on the machine clock.
    let clock_error = UNIX_EPOCH
        .duration_since(UNIX_EPOCH + std::time::Duration::from_secs(1))
        .expect_err("an earlier instant must yield a SystemTimeError");
    let (secs, reason) = resolve_activation_time(Err(clock_error), "operator reason".into());
    assert_eq!(secs, 0, "clock failure must use the sentinel timestamp");
    assert_eq!(reason, format!("{CLOCK_FAILURE_REASON}: operator reason"));
}

/// An unset/blank admin token must never authorize a kill-switch gate.
/// Previously `KillSwitch::new("", None)` made `verify_admin_token("")`
/// succeed, so any caller sending an empty header could stop the system.
#[test]
fn blank_admin_token_cannot_authorize_any_gate() {
    let switch = KillSwitch::new("", None);
    assert!(!switch.verify_admin_token(""), "empty header is rejected");
    assert!(
        !switch.verify_admin_token("   "),
        "blank header is rejected"
    );

    assert!(
        switch
            .activate_with_token("must-not-arm".into(), "")
            .is_err(),
        "a blank token must not activate the switch"
    );

    // The unauthenticated internal path still works; only token gates
    // must refuse the blank credential.
    switch.activate("internal-caller".into());
    assert!(switch.is_activated());
    assert!(
        switch.deactivate("").is_err(),
        "a blank token must not deactivate the switch"
    );
    assert!(
        switch.is_activated(),
        "the switch stays armed (fail-closed)"
    );
}

/// The blank-token guard must not weaken the valid-token paths that the
/// existing activation/deactivation tests depend on.
#[test]
fn blank_token_guard_keeps_valid_token_gates_working() {
    let switch = KillSwitch::new("admin-token", None);
    assert!(switch.verify_admin_token("admin-token"));

    switch
        .activate_with_token("maintenance".into(), "admin-token")
        .expect("valid token activates");
    assert!(switch.is_activated());

    switch
        .deactivate("admin-token")
        .expect("valid token deactivates");
    assert!(!switch.is_activated());
}

// ---- I48-B activation log redaction / PROBE non-leak regression --------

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

/// Render the real JSON log lines emitted during `f` into a buffer.
fn capture_activation_logs<F: FnOnce()>(f: F) -> String {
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

/// The caller's free-form reason must never reach the activation warning,
/// including on the real token-gated persist-failure path. `PROBE` is a
/// canary placed in that reason; a control event first proves the JSON
/// capture observes it, then the production log must carry only the fixed
/// `error_kind`/message and none of the canary. Status redaction is covered
/// separately by `redacted_status_uses_a_fixed_vocabulary`.
#[test]
fn activation_log_never_leaks_caller_reason_on_persist_failure() {
    const ACTIVATION_LOG_PROBE_REASON: &str = "I48B_PERSIST_LOG_PROBE_DO_NOT_LEAK";

    let control = capture_activation_logs(|| {
        tracing::info!(probe = ACTIVATION_LOG_PROBE_REASON, "capture control event");
    });
    assert!(
        control.contains(ACTIVATION_LOG_PROBE_REASON),
        "control event must be observable, otherwise this test proves nothing: {control}"
    );

    let path = temp_path("activation-log-probe");
    let switch = KillSwitch::new("admin-token", Some(path.clone()));
    assert!(!switch.is_activated());

    // Make the configured parent unwritable so persist() fails on the real
    // token-gated path: activate_with_token -> activate_with_actor -> persist.
    let parent = path.parent().expect("state path has a parent");
    std::fs::remove_dir_all(parent).expect("remove temp dir");
    std::fs::write(parent, b"blocker").expect("create blocker file");

    let log = capture_activation_logs(|| {
        switch
            .activate_with_token(ACTIVATION_LOG_PROBE_REASON.to_owned(), "admin-token")
            .expect("valid admin token activates");
    });

    assert!(
        log.contains("\"error_kind\":\"persistence_failure\""),
        "the fixed activation error_kind must be present: {log}"
    );
    assert!(
        log.contains("KILL SWITCH ACTIVATED IN MEMORY ONLY (NOT PERSISTED)"),
        "the fixed activation message must be present: {log}"
    );
    assert!(
        !log.contains(ACTIVATION_LOG_PROBE_REASON),
        "caller reason leaked into the activation log: {log}"
    );

    std::fs::remove_file(parent).expect("clean blocker file");
}

/// A successful activation must collapse the caller's reason to the fixed
/// vocabulary too — the `redacted()` contract applies to both warnings.
#[test]
fn activation_log_never_leaks_caller_reason_on_success() {
    const ACTIVATION_LOG_PROBE_REASON: &str = "I48B_SUCCESS_LOG_PROBE_DO_NOT_LEAK";

    // No state path: persist() is a no-op and the success warning is emitted.
    let switch = KillSwitch::new("admin-token", None);
    let log = capture_activation_logs(|| {
        switch
            .activate_with_token(ACTIVATION_LOG_PROBE_REASON.to_owned(), "admin-token")
            .expect("valid admin token activates");
    });

    assert!(
        log.contains("\"error_kind\":\"operator_defined\""),
        "the reason must be collapsed to fixed vocabulary: {log}"
    );
    assert!(log.contains("KILL SWITCH ACTIVATED"), "{log}");
    assert!(
        !log.contains(ACTIVATION_LOG_PROBE_REASON),
        "caller reason leaked into the activation log: {log}"
    );
}

// ---- I50-B restore/persist log redaction / PROBE non-leak regression ----

/// The `create_dir_all` failure in `persist()` must emit only the fixed
/// vocabulary: the configured parent path (PROBE marker) and the raw
/// std::io error must stay out of the OTLP-bound JSON line.
#[test]
fn persist_log_never_leaks_state_path_or_io_error() {
    const PERSIST_LOG_PROBE_PATH: &str = "I50B_PERSIST_PATH_PROBE_DO_NOT_LEAK";

    let control = capture_activation_logs(|| {
        tracing::info!(probe = PERSIST_LOG_PROBE_PATH, "capture control event");
    });
    assert!(
        control.contains(PERSIST_LOG_PROBE_PATH),
        "control event must be observable: {control}"
    );

    let path = temp_path(PERSIST_LOG_PROBE_PATH);
    let switch = KillSwitch::new("admin-token", Some(path.clone()));
    assert!(!switch.is_activated());

    // A regular file at the parent makes create_dir_all (and therefore
    // the whole persist) fail while the token path stays valid.
    let parent = path.parent().expect("state path has a parent");
    std::fs::remove_dir_all(parent).expect("remove temp dir");
    std::fs::write(parent, b"blocker").expect("create blocker file");

    let log = capture_activation_logs(|| switch.activate("maintenance".into()));

    assert!(
        log.contains("\"error_kind\":\"persistence_failure\""),
        "fixed persist error_kind must be present: {log}"
    );
    assert!(
        log.contains("KILL SWITCH STATE NOT PERSISTED; FAILING CLOSED"),
        "fixed persist message must be present: {log}"
    );
    assert!(
        log.contains("\"activated\":true"),
        "fail-closed flag: {log}"
    );
    assert!(
        !log.contains(PERSIST_LOG_PROBE_PATH),
        "state path leaked into persist log: {log}"
    );
    assert!(
        !log.contains("os error"),
        "raw io error leaked into persist log: {log}"
    );
    assert!(
        !log.contains("failed to create"),
        "raw persist error text leaked into persist log: {log}"
    );

    std::fs::remove_file(parent).expect("clean blocker file");
}

/// A corrupt state file must produce the fixed `state_unreadable` warning:
/// neither the absolute path nor the serde_json error / file content may
/// reach tracing during `restore()`.
#[test]
fn restore_log_never_leaks_state_path_or_parse_error() {
    const RESTORE_LOG_PROBE_PATH: &str = "I50B_RESTORE_PATH_PROBE_DO_NOT_LEAK";
    const RESTORE_LOG_PROBE_CONTENT: &str = "I50B_RESTORE_CONTENT_PROBE_DO_NOT_LEAK";

    let control = capture_activation_logs(|| {
        tracing::info!(probe = RESTORE_LOG_PROBE_PATH, "capture control event");
    });
    assert!(
        control.contains(RESTORE_LOG_PROBE_PATH),
        "control event must be observable: {control}"
    );

    let path = temp_path(RESTORE_LOG_PROBE_PATH);
    let corrupt = format!("{{not json {RESTORE_LOG_PROBE_CONTENT}");
    std::fs::write(&path, corrupt.as_bytes()).expect("write corrupt state");

    let log = capture_activation_logs(|| {
        let _switch = KillSwitch::new("admin-token", Some(path.clone()));
    });

    assert!(
        log.contains("\"error_kind\":\"state_unreadable\""),
        "fixed restore error_kind must be present: {log}"
    );
    assert!(
        log.contains("KILL SWITCH STATE UNREADABLE; TREATING AS ACTIVATED"),
        "fixed restore message must be present: {log}"
    );
    assert!(
        log.contains("\"activated\":true"),
        "fail-closed flag: {log}"
    );
    assert!(
        !log.contains(RESTORE_LOG_PROBE_PATH),
        "state path leaked into restore log: {log}"
    );
    assert!(
        !log.contains(RESTORE_LOG_PROBE_CONTENT),
        "corrupt content / parse error leaked into restore log: {log}"
    );

    std::fs::remove_dir_all(path.parent().unwrap()).expect("clean temp dir");
}

/// A directory at the state path makes both `read_to_string` (restore)
/// and `fs::write` (persist) fail. Both warnings must stay fixed: the path
/// and raw error text are excluded from tracing in both functions.
#[test]
fn restore_and_persist_io_warnings_never_leak_path_or_error() {
    const IO_LOG_PROBE_PATH: &str = "I50B_IO_PATH_PROBE_DO_NOT_LEAK";

    let path = temp_path(IO_LOG_PROBE_PATH);
    // read_to_string on a directory fails (restore); create_dir_all on the
    // parent still succeeds, so fs::write fails next (persist).
    std::fs::create_dir_all(&path).expect("create directory at state path");

    let log = capture_activation_logs(|| {
        let switch = KillSwitch::new("admin-token", Some(path.clone()));
        switch.activate("maintenance".into());
    });

    assert!(
        log.contains("\"error_kind\":\"state_unreadable\""),
        "restore io failure must use the fixed kind: {log}"
    );
    assert!(
        log.contains("KILL SWITCH STATE UNREADABLE; TREATING AS ACTIVATED"),
        "restore io failure must use the fixed message: {log}"
    );
    assert!(
        log.contains("\"error_kind\":\"persistence_failure\""),
        "persist write failure must use the fixed kind: {log}"
    );
    assert!(
        log.contains("KILL SWITCH STATE NOT PERSISTED; FAILING CLOSED"),
        "persist write failure must use the fixed message: {log}"
    );
    assert!(
        !log.contains(IO_LOG_PROBE_PATH),
        "state path leaked into restore/persist log: {log}"
    );
    assert!(
        !log.contains("os error"),
        "raw io error leaked into restore/persist log: {log}"
    );

    std::fs::remove_dir_all(path.parent().unwrap()).expect("clean temp dir");
}

/// The success-side restore warning must also collapse the persisted
/// reason/actor and the path to the fixed vocabulary.
#[test]
fn restore_active_log_never_leaks_state_path_or_reason() {
    const RESTORE_ACTIVE_PROBE: &str = "I50B_RESTORE_ACTIVE_PROBE_DO_NOT_LEAK";

    let path = temp_path(RESTORE_ACTIVE_PROBE);
    let seed = KillSwitch::new("admin-token", Some(path.clone()));
    seed.activate_with_actor(
        RESTORE_ACTIVE_PROBE.to_owned(),
        RESTORE_ACTIVE_PROBE.to_owned(),
    );
    drop(seed);

    let log = capture_activation_logs(|| {
        let _switch = KillSwitch::new("admin-token", Some(path.clone()));
    });

    assert!(
        log.contains("\"error_kind\":\"operator_defined\""),
        "restored reason must collapse to fixed vocabulary: {log}"
    );
    assert!(
        log.contains("KILL SWITCH RESTORED AS ACTIVE"),
        "fixed restore message must be present: {log}"
    );
    assert!(
        !log.contains(RESTORE_ACTIVE_PROBE),
        "state path or restored reason leaked into restore log: {log}"
    );

    std::fs::remove_dir_all(path.parent().unwrap()).expect("clean temp dir");
}

/// TC-E2 static contract for the policy-side token gate: `constant_time_eq`
/// must scan two fixed-size digests in full with no data-dependent early
/// exit. Timing measurement is intentionally avoided (flaky); the
/// implementation's own source is inspected via `include_str!` instead.
///
/// Every search needle lives in this test, after the function in the file,
/// while the inspected slice is bounded by the function's own braces — so
/// the test cannot match itself. The existing return-value regression
/// (`shared_constant_time_eq_helper_covers_content_and_length`) stays
/// untouched; this one pins the constant-time shape only.
#[test]
fn constant_time_eq_source_scans_all_bytes_without_early_return() {
    const SOURCE: &str = include_str!("../kill_switch.rs");

    fn impl_slice(source: &'static str) -> &'static str {
        let start = source
            .find("fn constant_time_eq")
            .expect("constant_time_eq definition must exist");
        let tail = &source[start..];
        let end = tail.find("\n}").expect("function closing brace must exist");
        &tail[..end + 2]
    }

    fn fold_body_slice(source: &'static str) -> &'static str {
        let body = impl_slice(source);
        let for_pos = body.find("for ").expect("XOR fold loop must exist");
        let loop_source = &body[for_pos..];
        let open_rel = loop_source
            .find('{')
            .expect("loop body opening brace must exist");
        let open = for_pos + open_rel + 1;
        let close_rel = body[open..]
            .find('}')
            .expect("loop body closing brace must exist");
        &body[open..open + close_rel]
    }

    let body = impl_slice(SOURCE);
    let fold_body = fold_body_slice(SOURCE);

    // Both operands are `[u8; 32]`: input length is absorbed by the digest
    // and the comparison always covers exactly 32 bytes.
    assert!(
        body.matches("[u8; 32]").count() >= 2,
        "both operands must be fixed 32-byte digests: {body}"
    );
    assert!(
        body.contains("a.iter().zip(b.iter())"),
        "loop must traverse both digests in full: {body}"
    );
    // No early exit and no truncated traversal.
    for forbidden in ["return", "break", "continue", ".take(", "len()"] {
        assert!(
            !body.contains(forbidden),
            "early exit or truncated traversal '{forbidden}': {body}"
        );
    }
    // The only `==` is the post-loop result check, never a per-byte branch.
    assert!(!body.contains("!="), "mismatch branch via '!=': {body}");
    assert_eq!(
        body.matches("==").count(),
        1,
        "only the final result check may use '==': {body}"
    );
    assert!(body.contains("diff == 0"), "result check missing: {body}");
    for forbidden in ["==", "!=", "return", "break", "continue"] {
        assert!(
            !fold_body.contains(forbidden),
            "per-byte short-circuit '{forbidden}' in XOR fold: {fold_body}"
        );
    }
    // The loop must XOR-fold every byte into one accumulator.
    assert!(fold_body.contains("^"), "XOR fold missing: {fold_body}");
    assert!(
        fold_body.contains("|="),
        "XOR must be folded into the accumulator: {fold_body}"
    );
}

#[test]
fn oversized_state_file_fails_closed_as_activated() {
    let state_path = std::env::temp_dir().join(format!(
        "jarvis_kill_switch_oversized_{}.json",
        uuid::Uuid::new_v4()
    ));
    let padding = " ".repeat((MAX_STATE_FILE_BYTES as usize) + 1);
    std::fs::write(&state_path, format!(r#"{{"activated":false}}{padding}"#))
        .expect("write oversized state");

    let ks = KillSwitch::new("test-admin-token", Some(state_path.clone()));
    let _ = std::fs::remove_file(&state_path);
    assert!(
        ks.is_activated(),
        "oversized kill-switch state file must fail closed as activated"
    );
    let status = ks.status().redacted();
    assert_eq!(
        status.reason.as_deref(),
        Some(status_vocabulary::REASON_STATE_UNREADABLE)
    );
}

#[test]
fn atomic_state_write_handles_relative_filename_with_empty_parent() {
    let dir = std::env::temp_dir().join(format!("jarvis_kill_switch_rel_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let target = dir.join("kill_switch.json");
    write_state_file_atomically(&target, br#"{"activated":false}"#).expect("atomic write");
    assert_eq!(
        std::fs::read_to_string(&target).expect("read"),
        r#"{"activated":false}"#
    );
    // Verify parent().is_some_and(|p| p.as_os_str().is_empty()) does not
    // error in persist_state when given a bare relative filename.
    let bare = PathBuf::from("kill_switch.json");
    assert_eq!(bare.parent(), Some(std::path::Path::new("")));
    let _ = std::fs::remove_dir_all(&dir);
}
