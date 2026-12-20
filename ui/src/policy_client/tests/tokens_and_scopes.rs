use super::*;

// --- R4-UI: env name -> header scope contract ---------------------------

#[test]
fn canonical_env_name_resolves_to_api_token() {
    let pairs = [(ENV_APPROVAL_API_TOKEN, "canonical-api-value")];
    let tokens = tokens_from_env_with(env_getter(&pairs));
    assert_eq!(tokens.api_token.as_deref(), Some("canonical-api-value"));
    assert_eq!(tokens.admin_token, None);
    assert!(!tokens.legacy_api_env_used());
}

#[test]
fn legacy_env_name_falls_back_and_flags_deprecation() {
    let pairs = [(ENV_LEGACY_APPROVAL_TOKEN, "legacy-api-value")];
    let tokens = tokens_from_env_with(env_getter(&pairs));
    assert_eq!(tokens.api_token.as_deref(), Some("legacy-api-value"));
    assert!(tokens.legacy_api_env_used());

    // The canonical name wins when both are set; no warning is then due.
    let both_pairs = [
        (ENV_APPROVAL_API_TOKEN, "canonical-api-value"),
        (ENV_LEGACY_APPROVAL_TOKEN, "legacy-api-value"),
    ];
    let both = tokens_from_env_with(env_getter(&both_pairs));
    assert_eq!(both.api_token.as_deref(), Some("canonical-api-value"));
    assert!(!both.legacy_api_env_used());
}

#[test]
fn admin_env_token_is_scoped_and_falls_back_to_api() {
    let admin_pairs = [
        (ENV_APPROVAL_API_TOKEN, "api-value"),
        (ENV_APPROVAL_ADMIN_TOKEN, "admin-value"),
    ];
    let with_admin = tokens_from_env_with(env_getter(&admin_pairs));
    assert_eq!(with_admin.api_token.as_deref(), Some("api-value"));
    assert_eq!(with_admin.admin_token.as_deref(), Some("admin-value"));
    assert_eq!(with_admin.effective_admin_token(), Some("admin-value"));

    let api_pairs = [(ENV_APPROVAL_API_TOKEN, "api-value")];
    let without_admin = tokens_from_env_with(env_getter(&api_pairs));
    assert_eq!(without_admin.admin_token, None);
    assert_eq!(without_admin.effective_admin_token(), Some("api-value"));
}

#[test]
fn blank_env_values_are_treated_as_unset() {
    let pairs = [
        (ENV_APPROVAL_API_TOKEN, "   "),
        (ENV_LEGACY_APPROVAL_TOKEN, "legacy-api-value"),
        (ENV_APPROVAL_ADMIN_TOKEN, ""),
    ];
    let tokens = tokens_from_env_with(env_getter(&pairs));
    assert_eq!(tokens.api_token.as_deref(), Some("legacy-api-value"));
    assert!(tokens.legacy_api_env_used());
    assert_eq!(tokens.admin_token, None);
}

#[test]
fn token_bundle_round_trips_through_single_string_channel() {
    let tokens = PolicyTokens::new(Some("api".into()), Some("admin".into()));
    let encoded = tokens.encode().expect("bundle encoded");
    assert!(encoded.starts_with(TOKEN_WIRE_PREFIX));
    let decoded = PolicyTokens::decode_or_legacy(Some(encoded));
    assert_eq!(decoded.api_token.as_deref(), Some("api"));
    assert_eq!(decoded.admin_token.as_deref(), Some("admin"));

    let legacy = PolicyTokens::decode_or_legacy(Some("plain-legacy".into()));
    assert_eq!(legacy.api_token.as_deref(), Some("plain-legacy"));
    assert_eq!(legacy.admin_token, None);

    let malformed_raw = format!("{TOKEN_WIRE_PREFIX}not-json");
    let malformed = PolicyTokens::decode_or_legacy(Some(malformed_raw.clone()));
    assert_eq!(malformed.api_token.as_deref(), Some(malformed_raw.as_str()));
    assert_eq!(PolicyTokens::new(None, None).encode(), None);
}

#[test]
fn pending_sends_api_token_when_admin_token_is_separate() {
    use std::sync::{Arc, Mutex};

    let seen: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let seen_for_thread = seen.clone();
    let (addr, handle) = spawn_test_server(
        move |stream, request| {
            *seen_for_thread.lock().expect("lock") = Some(request);
            respond(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 14\r\n\r\n{\"pending\":[]}",
            );
        },
        1,
    );

    let client = PolicyClient::new_with_tokens(
        format!("http://{addr}"),
        Some("api-scope-value".to_string()),
        Some("admin-scope-value".to_string()),
    );
    assert!(client.pending().is_ok());
    handle.join().expect("server thread");
    let request = seen.lock().expect("lock").clone().expect("request seen");
    assert_eq!(approval_token(&request).as_deref(), Some("api-scope-value"));
    assert!(!request.contains("admin-scope-value"));
}

#[test]
fn approve_and_deny_send_admin_token_not_api_token() {
    use std::sync::{Arc, Mutex};

    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_for_thread = seen.clone();
    let mut responses = [
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 85\r\nConnection: close\r\n\r\n{\"decision\":\"Approved\",\"approved_by\":\"testuser\",\"approved_at\":\"2026-11-15T08:00:00Z\"}",
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 40\r\nConnection: close\r\n\r\n{\"decision\":\"Denied\",\"reason\":\"because\"}",
    ]
    .into_iter();
    let (addr, handle) = spawn_test_server(
        move |stream, request| {
            seen_for_thread.lock().expect("lock").push(request);
            respond(stream, responses.next().expect("queued response"));
        },
        2,
    );

    let client = PolicyClient::new_with_tokens(
        format!("http://{addr}"),
        Some("api-scope-value".to_string()),
        Some("admin-scope-value".to_string()),
    );
    assert!(client.approve("req-1", "testuser").is_ok());
    assert!(client.deny("req-2", "because").is_ok());
    handle.join().expect("server thread");
    let requests = seen.lock().expect("lock");
    assert_eq!(requests.len(), 2);
    for request in requests.iter() {
        assert_eq!(
            approval_token(request).as_deref(),
            Some("admin-scope-value")
        );
        assert!(!request.contains("api-scope-value"));
    }
}

#[test]
fn decide_falls_back_to_api_token_without_admin_token() {
    use std::sync::{Arc, Mutex};

    let seen: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let seen_for_thread = seen.clone();
    let (addr, handle) = spawn_test_server(
        move |stream, request| {
            *seen_for_thread.lock().expect("lock") = Some(request);
            respond(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 40\r\nConnection: close\r\n\r\n{\"decision\":\"Denied\",\"reason\":\"because\"}",
            );
        },
        1,
    );

    let client = PolicyClient::new_with_tokens(
        format!("http://{addr}"),
        Some("fallback-api-value".to_string()),
        None,
    );
    assert!(client.deny("req-2", "because").is_ok());
    handle.join().expect("server thread");
    let request = seen.lock().expect("lock").clone().expect("request seen");
    assert_eq!(
        approval_token(&request).as_deref(),
        Some("fallback-api-value")
    );
}

#[test]
fn debug_output_redacts_every_token_value() {
    let tokens = PolicyTokens::new(Some("api-secret".into()), Some("admin-secret".into()));
    let client = PolicyClient::new_with_tokens(
        "http://127.0.0.1:8081",
        Some("api-secret".into()),
        Some("admin-secret".into()),
    );
    let tokens_debug = format!("{tokens:?}");
    let client_debug = format!("{client:?}");
    for rendered in [&tokens_debug, &client_debug] {
        assert!(!rendered.contains("api-secret"), "{rendered}");
        assert!(!rendered.contains("admin-secret"), "{rendered}");
        assert!(rendered.contains("redacted"), "{rendered}");
    }
}

// --- I38-D / TC-U13: real POST send path scope resolution ---------------

/// Fixed sentinels only: real token values must never reach logs, errors
/// or assertion text. Assertions below compare values without printing
/// them, so even a failure keeps the sentinel out of the output.
const TC_U13_API_SCOPE_TOKEN: &str = "tc-u13-api-scope-token";
const TC_U13_ADMIN_SCOPE_TOKEN: &str = "tc-u13-admin-scope-token";

/// Drive both decision POSTs through a loopback stub and return the raw
/// requests in call order (`approve`, then `deny`). The factory receives
/// the stub base URL so each test picks the production wiring to exercise.
fn capture_decide_requests(client_factory: impl FnOnce(String) -> PolicyClient) -> Vec<String> {
    use std::sync::{Arc, Mutex};

    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_for_thread = seen.clone();
    let mut responses = [
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 85\r\nConnection: close\r\n\r\n{\"decision\":\"Approved\",\"approved_by\":\"testuser\",\"approved_at\":\"2026-11-15T08:00:00Z\"}",
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 40\r\nConnection: close\r\n\r\n{\"decision\":\"Denied\",\"reason\":\"because\"}",
    ]
    .into_iter();
    let (addr, handle) = spawn_test_server(
        move |stream, request| {
            seen_for_thread.lock().expect("lock").push(request);
            respond(stream, responses.next().expect("queued response"));
        },
        2,
    );

    let client = client_factory(format!("http://{addr}"));
    let approved = client.approve("req-1", "testuser");
    let denied = client.deny("req-2", "because");
    handle.join().expect("server thread");
    assert!(approved.is_ok(), "approve must succeed against the stub");
    assert!(denied.is_ok(), "deny must succeed against the stub");
    let requests = seen.lock().expect("lock").clone();
    assert_eq!(requests.len(), 2, "both POSTs must reach the stub");
    requests
}

/// TC-U13 real send path: without an admin scope, `approve` must fall back
/// to the API-scope token in `X-Jarvis-Approval-Token`.
#[test]
fn tc_u13_approve_sends_api_scope_token_when_admin_scope_is_unset() {
    let requests = capture_decide_requests(|base_url| {
        PolicyClient::new_with_tokens(base_url, Some(TC_U13_API_SCOPE_TOKEN.into()), None)
    });
    let request = &requests[0];
    assert!(
        request.starts_with("POST /v1/approval/req-1/approve "),
        "approve must POST to the approve endpoint"
    );
    assert!(
        approval_token(request).as_deref() == Some(TC_U13_API_SCOPE_TOKEN),
        "approve must send the API-scope token when admin scope is unset"
    );
}

/// TC-U13 real send path: the same fallback must apply to `deny`.
#[test]
fn tc_u13_deny_sends_api_scope_token_when_admin_scope_is_unset() {
    let requests = capture_decide_requests(|base_url| {
        PolicyClient::new_with_tokens(base_url, Some(TC_U13_API_SCOPE_TOKEN.into()), None)
    });
    let request = &requests[1];
    assert!(
        request.starts_with("POST /v1/approval/req-2/deny "),
        "deny must POST to the deny endpoint"
    );
    assert!(
        approval_token(request).as_deref() == Some(TC_U13_API_SCOPE_TOKEN),
        "deny must send the API-scope token when admin scope is unset"
    );
}

/// TC-U13 real send path through the *startup* wiring: the encoded
/// two-token bundle decoded by `new_with_token` must still resolve to the
/// admin scope on both POSTs, never the API scope.
#[test]
fn tc_u13_admin_scope_wins_on_real_send_path_via_encoded_bundle() {
    let requests = capture_decide_requests(|base_url| {
        let tokens = PolicyTokens::new(
            Some(TC_U13_API_SCOPE_TOKEN.into()),
            Some(TC_U13_ADMIN_SCOPE_TOKEN.into()),
        );
        let encoded = tokens.encode().expect("bundle encodes");
        PolicyClient::new_with_token(base_url, Some(encoded))
    });
    for request in &requests {
        assert!(
            approval_token(request).as_deref() == Some(TC_U13_ADMIN_SCOPE_TOKEN),
            "decisions must send the admin-scope token via the encoded bundle"
        );
        assert!(
            !request.contains(TC_U13_API_SCOPE_TOKEN),
            "decisions must not send the API-scope token when admin scope is set"
        );
    }
}

/// TC-U13 real send path: an admin-only configuration must send the admin
/// scope on both POSTs (no API scope to fall back to).
#[test]
fn tc_u13_admin_scope_is_sent_when_api_scope_is_unset() {
    let requests = capture_decide_requests(|base_url| {
        PolicyClient::new_with_tokens(base_url, None, Some(TC_U13_ADMIN_SCOPE_TOKEN.into()))
    });
    for request in &requests {
        assert!(
            approval_token(request).as_deref() == Some(TC_U13_ADMIN_SCOPE_TOKEN),
            "decisions must send the admin-scope token when it is the only scope"
        );
    }
}

/// TC-U13 real send path: no configured scope means no approval-token
/// header at all on either POST.
#[test]
fn tc_u13_no_token_header_when_no_scope_is_configured() {
    let requests =
        capture_decide_requests(|base_url| PolicyClient::new_with_tokens(base_url, None, None));
    for request in &requests {
        assert!(
            approval_token(request).is_none(),
            "no X-Jarvis-Approval-Token header may be sent when no scope is configured"
        );
    }
}

/// TC-U13 real send path through the *startup* wiring: an API-only
/// configuration encoded by `PolicyTokens::encode` and decoded by
/// `new_with_token` must fall back to the API scope on both POSTs. This
/// exercises `decode_or_legacy -> effective_admin_token -> POST`, the same
/// path production takes via `ApprovalsView::new`.
#[test]
fn tc_u13_api_scope_fallback_via_encoded_bundle_on_real_send_path() {
    let requests = capture_decide_requests(|base_url| {
        let tokens = PolicyTokens::new(Some(TC_U13_API_SCOPE_TOKEN.into()), None);
        let encoded = tokens.encode().expect("bundle encodes");
        PolicyClient::new_with_token(base_url, Some(encoded))
    });
    for request in &requests {
        assert!(
            approval_token(request).as_deref() == Some(TC_U13_API_SCOPE_TOKEN),
            "decisions must fall back to the API-scope token via the encoded bundle"
        );
        assert!(
            !request.contains(TC_U13_ADMIN_SCOPE_TOKEN),
            "decisions must not send the admin-scope token when it is unset"
        );
    }
}

/// TC-U13 real send path through the *startup* wiring: an admin-only
/// configuration encoded by `PolicyTokens::encode` and decoded by
/// `new_with_token` must send the admin scope on both POSTs.
#[test]
fn tc_u13_admin_only_scope_via_encoded_bundle_on_real_send_path() {
    let requests = capture_decide_requests(|base_url| {
        let tokens = PolicyTokens::new(None, Some(TC_U13_ADMIN_SCOPE_TOKEN.into()));
        let encoded = tokens.encode().expect("bundle encodes");
        PolicyClient::new_with_token(base_url, Some(encoded))
    });
    for request in &requests {
        assert!(
            approval_token(request).as_deref() == Some(TC_U13_ADMIN_SCOPE_TOKEN),
            "decisions must send the admin-scope token via the encoded bundle"
        );
        assert!(
            !request.contains(TC_U13_API_SCOPE_TOKEN),
            "decisions must not send the API-scope token when it is unset"
        );
    }
}
