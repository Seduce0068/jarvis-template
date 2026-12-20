use super::*;

// --- I48-D: post-approval execution-stop display probe -----------------

/// I48-D: only an explicit `reason=kill_switch` on a 503 reports the
/// emergency stop; a healthy service must not produce a false "halted"
/// display.
#[test]
fn kill_switch_active_reads_degraded_health_reason() {
    let (addr, server) = spawn_test_server(
        |stream, _request| {
            respond_json(
                stream,
                "HTTP/1.1 503 Service Unavailable",
                r#"{"status":"degraded","reason":"kill_switch"}"#,
            )
        },
        1,
    );
    let client = PolicyClient::new(format!("http://{addr}"));
    assert!(client.kill_switch_active());
    server.join().expect("server thread");
}

/// I48-D: `200 status=ok` and a different degraded reason are definitive
/// releases and report `false`, keeping the approval status truthful. An
/// unexpected 200 body is no longer a release; see the I60-A regression
/// `health_probe_unexpected_200_body_fails_closed` below.
#[test]
fn kill_switch_active_is_false_for_ok_and_other_reasons() {
    let mut responses = [
        ("HTTP/1.1 200 OK", r#"{"status":"ok"}"#),
        (
            "HTTP/1.1 503 Service Unavailable",
            r#"{"status":"degraded","reason":"no_policy"}"#,
        ),
    ]
    .into_iter();
    let (addr, server) = spawn_test_server(
        move |stream, _request| {
            let (status, body) = responses.next().expect("queued response");
            respond_json(stream, status, body);
        },
        2,
    );
    let client = PolicyClient::new(format!("http://{addr}"));
    for _ in 0..2 {
        assert!(!client.kill_switch_active());
    }
    server.join().expect("server thread");
}

/// I54-A: a health probe that never completes must not be projected as
/// "switch lifted". Failing closed keeps a confirmed halt pin alive after
/// a kill-switch 409; the raw deadline itself is already covered by
/// `hung_health_probe_respects_configured_deadline`.
#[test]
fn kill_switch_active_fails_closed_on_probe_timeout() {
    let (addr, server) = spawn_test_server(
        |stream, _request| {
            std::thread::sleep(Duration::from_secs(5));
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        },
        1,
    );
    let client = PolicyClient::with_timeouts(
        format!("http://{addr}"),
        None,
        Duration::from_millis(150),
        Duration::from_secs(1),
    );
    let started = std::time::Instant::now();
    assert!(
        client.kill_switch_active(),
        "probe timeout must fail closed, not lift the halt"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "deadline must fire long before the 5s server response"
    );
    let _ = server.join();
}

/// I54-A: an unreadable degraded body is also an incomplete probe and
/// fails closed, while a later explicit `200 ok` still lifts the stop.
/// This pins both halves of the release contract at the client boundary.
#[test]
fn kill_switch_active_fails_closed_on_unreadable_degraded_body_then_releases_on_ok() {
    let mut responses = [
        ("HTTP/1.1 503 Service Unavailable", "not-json"),
        ("HTTP/1.1 200 OK", r#"{"status":"ok"}"#),
    ]
    .into_iter();
    let (addr, server) = spawn_test_server(
        move |stream, _request| {
            let (status, body) = responses.next().expect("queued response");
            respond_json(stream, status, body);
        },
        2,
    );
    let client = PolicyClient::new(format!("http://{addr}"));
    assert!(
        client.kill_switch_active(),
        "unreadable 503 must fail closed, not lift the halt"
    );
    assert!(
        !client.kill_switch_active(),
        "an explicit 200 ok must still release the confirmed stop"
    );
    server.join().expect("server thread");
}

// --- I60-A: probe status/body classification regressions ----------------

/// Observe both halves of the incomplete-probe contract on one client: the
/// raw probe must return `Err`, and the public bool must fail closed.
fn assert_health_status_fails_closed(status_line: &str, body: &str) {
    let status_line = status_line.to_string();
    let body = body.to_string();
    let label = status_line.clone();
    let (addr, server) = spawn_test_server(
        move |stream, _request| respond_json(stream, status_line.as_str(), body.as_str()),
        2,
    );
    let client = PolicyClient::new(format!("http://{addr}"));
    assert!(
        client.kill_switch_probe().is_err(),
        "raw probe must return Err for {label}"
    );
    assert!(
        client.kill_switch_active(),
        "public probe must fail closed for {label}"
    );
    server.join().expect("server thread");
}

/// I60-A: a reverse proxy's 500/502/504 used to be classified as "not
/// stopped" and released the halt pin. They are incomplete probes now.
#[test]
fn health_probe_proxy_errors_fail_closed() {
    for status in [
        "HTTP/1.1 500 Internal Server Error",
        "HTTP/1.1 502 Bad Gateway",
        "HTTP/1.1 504 Gateway Timeout",
    ] {
        assert_health_status_fails_closed(status, r#"{"status":"ok"}"#);
    }
}

/// I60-A: a 3xx is not a definitive health answer either; it must fail
/// closed even when its body looks healthy.
#[test]
fn health_probe_3xx_status_fails_closed() {
    for status in [
        "HTTP/1.1 301 Moved Permanently",
        "HTTP/1.1 302 Found",
        "HTTP/1.1 307 Temporary Redirect",
    ] {
        assert_health_status_fails_closed(status, r#"{"status":"ok"}"#);
    }
}

/// I60-A: a 200 is only a release when its body carries `status=ok`. Any
/// other body is unexpected and must fail closed instead of lifting the
/// halt.
#[test]
fn health_probe_unexpected_200_body_fails_closed() {
    for body in [
        "not-json",
        r#"{"status":"degraded"}"#,
        r#"{"status":"degraded","reason":"kill_switch"}"#,
        r#"{}"#,
        "",
        // I62-C: a 200 is never a release when a `reason` key is present,
        // even if `status=ok`. Otherwise a proxy could rewrite a degraded
        // answer into a false "switch lifted" display.
        r#"{"status":"ok","reason":"kill_switch"}"#,
        r#"{"status":"ok","reason":"no_policy"}"#,
        r#"{"status":"ok","reason":null}"#,
    ] {
        let body = body.to_string();
        let label = body.clone();
        let (addr, server) = spawn_test_server(
            move |stream, _request| respond_json(stream, "HTTP/1.1 200 OK", body.as_str()),
            2,
        );
        let client = PolicyClient::new(format!("http://{addr}"));
        assert!(
            client.kill_switch_probe().is_err(),
            "raw probe must reject an unexpected 200 body: {label}"
        );
        assert!(
            client.kill_switch_active(),
            "an unexpected 200 body must fail closed: {label}"
        );
        server.join().expect("server thread");
    }
}

/// I62-C: a 503 is only definitive when `status=degraded` and the reason is
/// one of the two shared literals. A proxy dropping `status`, reusing a 200
/// body, or carrying an unknown reason must fail closed instead of being
/// read as an explicit release (Err -> `unwrap_or(true)`).
#[test]
fn health_probe_unexpected_503_body_fails_closed() {
    // Missing status, a reused 200 body, a missing reason, an unknown
    // reason, and a wrong status are all unclassifiable.
    for body in [
        r#"{"reason":"kill_switch"}"#,
        r#"{"status":"ok"}"#,
        r#"{"status":"degraded"}"#,
        r#"{"status":"degraded","reason":"x"}"#,
        r#"{"status":"ok","reason":"kill_switch"}"#,
    ] {
        let body = body.to_string();
        let label = body.clone();
        let (addr, server) = spawn_test_server(
            move |stream, _request| {
                respond_json(stream, "HTTP/1.1 503 Service Unavailable", body.as_str())
            },
            2,
        );
        let client = PolicyClient::new(format!("http://{addr}"));
        assert!(
            client.kill_switch_probe().is_err(),
            "raw probe must reject an unexpected 503 body: {label}"
        );
        assert!(
            client.kill_switch_active(),
            "an unexpected 503 body must fail closed: {label}"
        );
        server.join().expect("server thread");
    }
}

/// I64-B regression (finding (a)): serde_json's `Value` map keeps the last
/// value for a duplicate key, so a relay appending `reason=no_policy` to a
/// kill-switch body used to be read as an explicit release. Exact whole-body
/// matching rejects the rewritten body and fails closed.
#[test]
fn health_probe_duplicate_key_body_fails_closed() {
    assert_health_status_fails_closed(
        "HTTP/1.1 503 Service Unavailable",
        r#"{"status":"degraded","reason":"kill_switch","reason":"no_policy"}"#,
    );
    // The reverse rewrite must not be read as an active stop either; it is
    // simply unclassifiable.
    assert_health_status_fails_closed(
        "HTTP/1.1 503 Service Unavailable",
        r#"{"status":"degraded","reason":"no_policy","reason":"kill_switch"}"#,
    );
    // A duplicate `status` on a 200 cannot masquerade as the ok body.
    assert_health_status_fails_closed("HTTP/1.1 200 OK", r#"{"status":"ok","status":"ok"}"#);
}

/// I64-B regression (finding (b)): the old two-key check accepted extra
/// keys, e.g. `{"status":"ok","extra":1}`, even though the comment promised
/// "exact body match". Extra keys are now unclassifiable on all three shapes.
#[test]
fn health_probe_extra_key_body_fails_closed() {
    assert_health_status_fails_closed("HTTP/1.1 200 OK", r#"{"status":"ok","extra":1}"#);
    assert_health_status_fails_closed(
        "HTTP/1.1 503 Service Unavailable",
        r#"{"status":"degraded","reason":"kill_switch","extra":1}"#,
    );
    assert_health_status_fails_closed(
        "HTTP/1.1 503 Service Unavailable",
        r#"{"status":"degraded","reason":"no_policy","extra":1}"#,
    );
}

/// I64-B: an unknown shape is never definitive. Inner whitespace variants,
/// unknown reasons and a known body under the wrong status are incomplete
/// probes as well.
#[test]
fn health_probe_unknown_shape_fails_closed() {
    assert_health_status_fails_closed(
        "HTTP/1.1 503 Service Unavailable",
        r#"{"status":"degraded","reason":"unknown"}"#,
    );
    assert_health_status_fails_closed("HTTP/1.1 200 OK", r#"{ "status": "ok" }"#);
    // A known degraded body under 200 is not a release.
    assert_health_status_fails_closed(
        "HTTP/1.1 200 OK",
        r#"{"status":"degraded","reason":"kill_switch"}"#,
    );
    // A known ok body under 503 is not an active stop.
    assert_health_status_fails_closed("HTTP/1.1 503 Service Unavailable", r#"{"status":"ok"}"#);
}

/// I66-C: the `/health` classifier compares the whole body byte-for-byte
/// now that the `.trim()` is gone. Leading/trailing whitespace is an
/// incomplete probe: the raw read returns `Err` and the public bool fails
/// closed, so a padded healthy/degraded body can never lift the halt pin.
#[test]
fn health_probe_padded_body_fails_closed() {
    assert_health_status_fails_closed("HTTP/1.1 200 OK", " {\"status\":\"ok\"}");
    assert_health_status_fails_closed("HTTP/1.1 200 OK", "{\"status\":\"ok\"} ");
    assert_health_status_fails_closed("HTTP/1.1 200 OK", "\t{\"status\":\"ok\"}\n");
    assert_health_status_fails_closed(
        "HTTP/1.1 503 Service Unavailable",
        " {\"status\":\"degraded\",\"reason\":\"kill_switch\"} ",
    );
    assert_health_status_fails_closed(
        "HTTP/1.1 503 Service Unavailable",
        " {\"status\":\"degraded\",\"reason\":\"no_policy\"} ",
    );
}

/// I62-C / I64-B cross-crate pin: the classifier accepts exactly what
/// `jarvis-policy` emits from the shared `jarvis-core` constants. The literal
/// fixtures are independent of the constants, so a one-sided wording change
/// fails here (or in the core/policy pins) instead of silently flipping a
/// halt display. This pins the *whole* body, not just two field values.
#[test]
fn health_vocabulary_matches_core_wire_contract() {
    const OK_BODY: &str = r#"{"status":"ok"}"#;
    const KILL_SWITCH_BODY: &str = r#"{"status":"degraded","reason":"kill_switch"}"#;
    const NO_POLICY_BODY: &str = r#"{"status":"degraded","reason":"no_policy"}"#;

    assert_eq!(HEALTH_OK_BODY, jarvis_core::HEALTH_OK_BODY);
    assert_eq!(
        HEALTH_KILL_SWITCH_BODY,
        jarvis_core::HEALTH_KILL_SWITCH_BODY
    );
    assert_eq!(HEALTH_NO_POLICY_BODY, jarvis_core::HEALTH_NO_POLICY_BODY);
    assert_eq!(HEALTH_OK_BODY, OK_BODY);
    assert_eq!(HEALTH_KILL_SWITCH_BODY, KILL_SWITCH_BODY);
    assert_eq!(HEALTH_NO_POLICY_BODY, NO_POLICY_BODY);
    assert_ne!(HEALTH_OK_BODY, HEALTH_KILL_SWITCH_BODY);
    assert_ne!(HEALTH_OK_BODY, HEALTH_NO_POLICY_BODY);
    assert_ne!(HEALTH_KILL_SWITCH_BODY, HEALTH_NO_POLICY_BODY);

    for (status_line, body, expected) in [
        ("HTTP/1.1 200 OK", OK_BODY, false),
        ("HTTP/1.1 503 Service Unavailable", KILL_SWITCH_BODY, true),
        ("HTTP/1.1 503 Service Unavailable", NO_POLICY_BODY, false),
    ] {
        let status_line = status_line.to_string();
        let body = body.to_string();
        let label = body.clone();
        let (addr, server) = spawn_test_server(
            move |stream, _request| respond_json(stream, status_line.as_str(), body.as_str()),
            1,
        );
        let client = PolicyClient::new(format!("http://{addr}"));
        assert_eq!(
            client
                .kill_switch_probe()
                .expect("shared wire value is definitive"),
            expected,
            "shared vocabulary body must classify as {expected}: {label}"
        );
        server.join().expect("server thread");
    }
}

/// I60-A: the exact bypass from the review finding. With `max_redirects(0)`
/// a proxy 302 is returned as-is rather than followed to a 200
/// `{"status":"ok"}` release. The target must see no follow-up request.
#[test]
fn health_probe_does_not_follow_redirect() {
    use std::sync::mpsc;
    use std::time::Instant;

    let target = TcpListener::bind("127.0.0.1:0").expect("bind redirect target");
    let target_addr = target.local_addr().expect("target addr");
    let (seen_tx, seen_rx) = mpsc::channel();
    let target_thread = std::thread::spawn(move || {
        target
            .set_nonblocking(true)
            .expect("set nonblocking on target");
        let deadline = Instant::now() + Duration::from_millis(300);
        while Instant::now() < deadline {
            match target.accept() {
                Ok((mut stream, _)) => {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf);
                    // A followed redirect would otherwise answer with an
                    // explicit healthy release and drop the halt pin.
                    let body = r#"{"status":"ok"}"#;
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes());
                    let _ = seen_tx.send(true);
                    return;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return,
            }
        }
        let _ = seen_tx.send(false);
    });

    let (addr, server) = spawn_test_server(
        move |stream, _request| {
            let response = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/health\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            respond(stream, &response);
        },
        2,
    );

    let client = PolicyClient::new(format!("http://{addr}"));
    assert!(
        client.kill_switch_probe().is_err(),
        "an unfollowed 302 must be an incomplete probe"
    );
    assert!(
        client.kill_switch_active(),
        "an unfollowed 302 must not lift the halt"
    );
    server.join().expect("server thread");
    let followed = seen_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("redirect target probe result");
    target_thread.join().expect("redirect target thread");
    assert!(!followed, "the 302 must not be followed to the target");
}

/// I50-C (c) / I52-A (c): the health probe shares the main agent's
/// deadlines. The server answers only after 5s and the test observes the
/// ureq timeout directly; the old 600 ms / <3s version passed even with no
/// timeout configured. The public `bool` projection stays truthful too.
#[test]
fn hung_health_probe_respects_configured_deadline() {
    let (addr, handle) = spawn_test_server(
        |stream, _request| {
            std::thread::sleep(Duration::from_secs(5));
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        },
        1,
    );
    let client = PolicyClient::with_timeouts(
        format!("http://{addr}"),
        None,
        Duration::from_millis(150),
        Duration::from_secs(1),
    );
    let started = std::time::Instant::now();
    let error = client
        .kill_switch_probe()
        .expect_err("hung probe must hit the configured deadline");
    assert!(
        is_timeout(&error),
        "probe must fail via the timeout: {error:#}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "deadline must fire long before the 5s server response"
    );
    let _ = handle.join();
}
