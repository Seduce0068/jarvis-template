use super::*;
use crate::testing::run_mock_mcp_server;
use serde_json::json;

const ECHO_ALLOWLIST: &str = r#"
principals = ["test"]

[[tools]]
name = "echo"
description = "Echo tool"
allowed_principals = ["test"]
max_args_size = 1048576
timeout_ms = 5000
requires_approval = false
"#;

/// Gateway backed by a throwaway allowlist file containing `echo`.
async fn test_gateway(name: &str) -> Gateway {
    let dir = std::env::temp_dir().join(format!("jarvis-mcp-gw-test-{name}"));
    tokio::fs::create_dir_all(&dir).await.unwrap();
    let allowlist_path = dir.join("mcp_allowlist.toml");
    tokio::fs::write(&allowlist_path, ECHO_ALLOWLIST)
        .await
        .unwrap();

    let config = crate::config::McpGatewayConfig {
        allowlist_path: allowlist_path.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let allowlist = Arc::new(crate::allowlist::AllowList::new(&config).await.unwrap());
    let sandbox = Arc::new(crate::sandbox::Sandbox::new(&config).await.unwrap());
    Gateway::new(allowlist, sandbox).await.unwrap()
}

/// Gateway with an explicit runtime registration policy, backed by the same
/// throwaway allowlist as [`test_gateway`].
async fn test_gateway_with_registration(
    name: &str,
    allow_runtime_registration: bool,
    allowed_mcp_binaries: &[&str],
) -> Gateway {
    let dir = std::env::temp_dir().join(format!("jarvis-mcp-gw-test-{name}"));
    tokio::fs::create_dir_all(&dir).await.unwrap();
    let allowlist_path = dir.join("mcp_allowlist.toml");
    tokio::fs::write(&allowlist_path, ECHO_ALLOWLIST)
        .await
        .unwrap();

    let config = crate::config::McpGatewayConfig {
        allowlist_path: allowlist_path.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let allowlist = Arc::new(crate::allowlist::AllowList::new(&config).await.unwrap());
    let sandbox = Arc::new(crate::sandbox::Sandbox::new(&config).await.unwrap());
    let allowed: Vec<String> = allowed_mcp_binaries
        .iter()
        .map(|binary| (*binary).to_owned())
        .collect();
    Gateway::new_with_registration_policy(
        allowlist,
        sandbox,
        RuntimeRegistrationPolicy::new(allow_runtime_registration, &allowed),
    )
    .await
    .unwrap()
}

/// Newline-delimited JSON-RPC MCP server implemented as a `sh` script.
///
/// Drives a real child through `register_mcp_server` without adding a test
/// binary target: `/bin/sh` is the allowlisted program and the script is an
/// argument. `__TOOL__` is replaced by the advertised tool name.
#[cfg(unix)]
const SHELL_MOCK_MCP_TEMPLATE: &str = r#"while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
*'"method":"initialize"'*)
  printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-03-26","capabilities":{},"serverInfo":{"name":"shell-mock","version":"0.1.0"}}}\n' "${id:-0}"
  ;;
*'"method":"tools/list"'*)
  printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"__TOOL__","inputSchema":{"type":"object"}}]}}\n' "${id:-0}"
  ;;
  esac
done"#;

#[cfg(unix)]
fn shell_mock_mcp_command(tool: &str) -> Vec<String> {
    vec![
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        SHELL_MOCK_MCP_TEMPLATE.replace("__TOOL__", tool),
    ]
}

/// Register `name` with a mock liveness probe instead of a real child
/// process. The mock duplex keeps its lifetime inside this helper's
/// caller: the server task owns `server_side`, while the rmcp client kept
/// in `RegisteredServer` owns `client_side` through `register_transport_inner`.
async fn register_with_mock_liveness(
    gateway: &Gateway,
    name: &str,
) -> Arc<std::sync::atomic::AtomicU8> {
    let (client_side, server_side) = tokio::io::duplex(8192);
    tokio::spawn(run_mock_mcp_server(server_side, "echo", false));
    let state = Arc::new(std::sync::atomic::AtomicU8::new(MOCK_LIVENESS_RUNNING));
    gateway
        .register_transport_inner(
            name,
            client_side,
            ProcessLiveness::Mock(Arc::clone(&state)),
            RegistrationMode::Configured,
        )
        .await
        .expect("registration succeeds");
    state
}

#[tokio::test]
async fn registered_server_tools_are_routed_to_the_mcp_client() {
    let gateway = test_gateway("routes").await;

    let (client_side, server_side) = tokio::io::duplex(8192);
    tokio::spawn(run_mock_mcp_server(server_side, "echo", false));

    gateway
        .register_transport("mock", client_side)
        .await
        .expect("registration succeeds");

    {
        let servers = gateway.servers.read().await;
        let server = servers.get("mock").expect("server registered");
        assert!(server.tools.contains("echo"));
    }

    let result = gateway
        .execute("echo", json!({ "message": "hi" }))
        .await
        .expect("tool call succeeds");
    assert_eq!(result["content"][0]["text"], "pong");
    assert_eq!(result["isError"], false);
}

/// Regression: registration must retain the upstream-declared input
/// schema alongside the tool name instead of discarding it. This is the
/// data the MCP `tools/list` surface reuses when advertising upstream
/// tools.
#[tokio::test]
async fn registration_retains_upstream_input_schemas() {
    let gateway = test_gateway("schema-retention").await;

    let declared = json!({
        "type": "object",
        "properties": { "query": { "type": "string", "description": "search text" } },
        "required": ["query"],
        "additionalProperties": false
    });
    let (client_side, server_side) = tokio::io::duplex(8192);
    tokio::spawn(run_mock_mcp_server_with_schema(
        server_side,
        "search.query",
        declared.clone(),
    ));
    gateway
        .register_transport("mock", client_side)
        .await
        .expect("registration succeeds");

    let retained = gateway
        .upstream_input_schema("search.query")
        .await
        .expect("upstream schema retained");
    assert_eq!(Value::Object(retained), declared);

    assert!(
        gateway
            .upstream_input_schema("not.advertised")
            .await
            .is_none(),
        "an unadvertised tool has no retained schema"
    );
}

#[tokio::test]
async fn re_registering_a_name_replaces_the_previous_server() {
    let gateway = test_gateway("replace").await;

    let (client_side, server_side) = tokio::io::duplex(8192);
    tokio::spawn(run_mock_mcp_server(server_side, "echo", false));
    gateway
        .register_transport("mock", client_side)
        .await
        .unwrap();

    let (client_side, server_side) = tokio::io::duplex(8192);
    tokio::spawn(run_mock_mcp_server(server_side, "echo", false));
    gateway
        .register_transport("mock", client_side)
        .await
        .expect("replacement registration succeeds");

    let result = gateway
        .execute("echo", json!({}))
        .await
        .expect("tool call succeeds after replacement");
    assert_eq!(result["content"][0]["text"], "pong");
}

/// Regression: once the process backing a registration is gone, the
/// registration must disappear and the orphan tool must return a clear
/// error instead of being routed to the dead server forever. The probe
/// reports the same outcome a real `try_wait()` would; no subprocess is
/// spawned in this test.
#[tokio::test]
async fn exited_child_process_registration_is_removed_and_reports_an_error() {
    let gateway = test_gateway("dead-child").await;
    let state = register_with_mock_liveness(&gateway, "mock").await;

    assert!(gateway.servers.read().await.contains_key("mock"));

    state.store(MOCK_LIVENESS_EXITED, std::sync::atomic::Ordering::SeqCst);

    let error = gateway
        .execute("echo", json!({ "message": "hi" }))
        .await
        .expect_err("a tool backed by a dead server fails");
    let message = error.to_string();
    assert!(message.contains("mock"), "names the server: {message}");
    assert!(
        message.contains("no longer running"),
        "explains the cause: {message}"
    );
    assert!(
        message.contains("registration was removed"),
        "states the cleanup: {message}"
    );
    assert!(
        !gateway.servers.read().await.contains_key("mock"),
        "orphan registration removed"
    );
}

/// A failed liveness probe (the `try_wait()` `Err` case) must also fail
/// closed: treat the process as dead, drop the registration and error out
/// rather than call a server whose state is unknown.
#[tokio::test]
async fn liveness_probe_error_removes_the_registration() {
    let gateway = test_gateway("liveness-error").await;
    let state = register_with_mock_liveness(&gateway, "mock").await;

    state.store(MOCK_LIVENESS_ERROR, std::sync::atomic::Ordering::SeqCst);

    let error = gateway
        .execute("echo", json!({}))
        .await
        .expect_err("an unknown process state is rejected");
    assert!(
        error.to_string().contains("no longer running"),
        "error: {error}"
    );
    assert!(
        !gateway.servers.read().await.contains_key("mock"),
        "registration removed on probe error"
    );
}

/// I101-C (a): the read-only registration snapshot used by `/health` must
/// drop an upstream whose backing process died, so a partial loss among
/// several registered upstreams is visible instead of being hidden by an
/// unrelated any-match. Distinct tool names keep the duplicate-name guard
/// out of this fixture.
#[tokio::test]
async fn registered_server_names_excludes_dead_upstreams() {
    let gateway = test_gateway("health-snapshot").await;

    async fn register_named(
        gateway: &Gateway,
        name: &str,
        tool: &str,
    ) -> Arc<std::sync::atomic::AtomicU8> {
        let (client_side, server_side) = tokio::io::duplex(8192);
        let owned_tool = tool.to_string();
        tokio::spawn(async move {
            run_mock_mcp_server(server_side, &owned_tool, false).await;
        });
        let state = Arc::new(std::sync::atomic::AtomicU8::new(MOCK_LIVENESS_RUNNING));
        gateway
            .register_transport_inner(
                name,
                client_side,
                ProcessLiveness::Mock(Arc::clone(&state)),
                RegistrationMode::Configured,
            )
            .await
            .expect("registration succeeds");
        state
    }

    let alive = register_named(&gateway, "alive", "echo").await;
    let dead = register_named(&gateway, "dead", "ping").await;
    assert_eq!(
        gateway.registered_server_names().await,
        vec!["alive", "dead"]
    );
    assert_eq!(gateway.registered_server_count().await, 2);

    dead.store(MOCK_LIVENESS_EXITED, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(gateway.registered_server_names().await, vec!["alive"]);
    assert_eq!(gateway.registered_server_count().await, 1);

    alive.store(MOCK_LIVENESS_EXITED, std::sync::atomic::Ordering::SeqCst);
    assert!(gateway.registered_server_names().await.is_empty());
    assert_eq!(gateway.registered_server_count().await, 0);
}

#[tokio::test]
async fn registering_a_duplicate_tool_name_from_another_server_is_rejected() {
    let gateway = test_gateway("duplicate-tool").await;

    let (client_side, server_side) = tokio::io::duplex(8192);
    tokio::spawn(run_mock_mcp_server(server_side, "echo", false));
    gateway
        .register_transport("first", client_side)
        .await
        .expect("first registration succeeds");

    let (client_side, server_side) = tokio::io::duplex(8192);
    tokio::spawn(run_mock_mcp_server(server_side, "echo", false));
    let error = gateway
        .register_transport("second", client_side)
        .await
        .expect_err("duplicate tool name from another server is rejected");

    let message = error.to_string();
    assert!(message.contains("echo"), "names the tool: {message}");
    assert!(
        message.contains("first"),
        "names the owning server: {message}"
    );
    assert!(message.contains("only one server"), "uniqueness: {message}");

    {
        let servers = gateway.servers.read().await;
        assert!(servers.contains_key("first"), "first registration kept");
        assert!(!servers.contains_key("second"), "not inserted");
    }

    let result = gateway
        .execute("echo", json!({ "message": "hi" }))
        .await
        .expect("tool still routed to the first server");
    assert_eq!(result["content"][0]["text"], "pong");
}

#[tokio::test]
async fn distinct_tool_names_from_different_servers_are_allowed() {
    let gateway = test_gateway("distinct-tools").await;

    let (client_side, server_side) = tokio::io::duplex(8192);
    tokio::spawn(run_mock_mcp_server(server_side, "echo", false));
    gateway
        .register_transport("alpha", client_side)
        .await
        .expect("first registration succeeds");

    let (client_side, server_side) = tokio::io::duplex(8192);
    tokio::spawn(run_mock_mcp_server(server_side, "ping", false));
    gateway
        .register_transport("beta", client_side)
        .await
        .expect("non-conflicting tool name is accepted");

    let servers = gateway.servers.read().await;
    assert!(servers.contains_key("alpha"));
    assert!(servers.contains_key("beta"));
}

#[tokio::test]
async fn re_registering_a_name_conflicting_with_another_server_is_rejected() {
    let gateway = test_gateway("replace-conflict").await;

    let (client_side, server_side) = tokio::io::duplex(8192);
    tokio::spawn(run_mock_mcp_server(server_side, "echo", false));
    gateway
        .register_transport("owner", client_side)
        .await
        .expect("owner registration succeeds");

    let (client_side, server_side) = tokio::io::duplex(8192);
    tokio::spawn(run_mock_mcp_server(server_side, "ping", false));
    gateway
        .register_transport("other", client_side)
        .await
        .expect("other registration succeeds");

    // Re-registering "other" is normally an allowed replacement, but its
    // new tool name is owned by a different server, so it must be rejected.
    let (client_side, server_side) = tokio::io::duplex(8192);
    tokio::spawn(run_mock_mcp_server(server_side, "echo", false));
    gateway
        .register_transport("other", client_side)
        .await
        .expect_err("a replacement cannot steal another server's tool");

    let servers = gateway.servers.read().await;
    assert!(servers.contains_key("owner"));
    let other = servers.get("other").expect("original 'other' kept");
    assert!(other.tools.contains("ping"));
    assert!(!other.tools.contains("echo"));
}

#[tokio::test]
async fn registration_rejects_an_empty_command() {
    let gateway = test_gateway("empty-command").await;

    let error = gateway
        .register_mcp_server("empty", Vec::new())
        .await
        .expect_err("empty command is rejected");
    assert!(error.to_string().contains("must not be empty"));
}

/// (a) Regression: an upstream whose `tools/list` never terminates its
/// cursor must be rejected quickly instead of hanging startup forever.
/// The page cap (not the 15s wall-clock timeout) is what makes this fast.
#[tokio::test]
async fn endless_tools_list_cursor_fails_registration() {
    let gateway = test_gateway("endless-cursor").await;
    let (client_side, server_side) = tokio::io::duplex(8192);
    tokio::spawn(run_endless_cursor_mock(server_side));

    let error = tokio::time::timeout(
        Duration::from_secs(5),
        gateway.register_transport("endless", client_side),
    )
    .await
    .expect("registration must not hang")
    .expect_err("an unterminated cursor is rejected");
    // Alternate Display renders the whole anyhow context chain, including
    // the root cause added by the bounded-pagination helper.
    let message = format!("{error:#}");
    assert!(message.contains("tools/list"), "{message}");
    assert!(message.contains("pages"), "{message}");
    assert!(
        !gateway.servers.read().await.contains_key("endless"),
        "failed registration is not inserted"
    );
}

#[tokio::test]
async fn error_results_and_non_object_arguments_surface_as_errors() {
    let gateway = test_gateway("errors").await;

    let (client_side, server_side) = tokio::io::duplex(8192);
    tokio::spawn(run_mock_mcp_server(server_side, "echo", true));
    gateway
        .register_transport("mock", client_side)
        .await
        .unwrap();

    let error = gateway
        .execute("echo", json!("not-an-object"))
        .await
        .expect_err("non-object arguments are rejected");
    assert!(error.to_string().contains("must be a JSON object"));

    let error = gateway
        .execute("echo", json!({ "message": "hi" }))
        .await
        .expect_err("MCP error results are surfaced");
    assert!(error.to_string().contains("returned an error"));
}

/// A unit-level guard on the redaction helper: server-supplied strings
/// (tokens, paths, URL queries, content types) must never appear in the
/// summary, while the coarse classification is retained.
#[test]
fn mcp_error_summary_does_not_echo_server_supplied_text() {
    let probe_token = "FAKE-TOKEN-DO-NOT-USE";
    let body_text = format!(
        "auth failed token={probe_token} at /home/alice/.config/appdata https://example.invalid/cb?token={probe_token}&state=xyz"
    );
    let body = json!({
        "content": [{ "type": "private-type", "text": body_text }],
        "isError": true,
        "structuredContent": { "token": probe_token }
    });

    let summary = safe_error_summary(&body);
    assert!(!summary.contains(probe_token), "token leaked: {summary}");
    assert!(!summary.contains("/home/alice"), "path leaked: {summary}");
    assert!(!summary.contains("https://"), "URL leaked: {summary}");
    assert!(!summary.contains("private-type"), "type leaked: {summary}");
    assert!(
        summary.contains("1 content block"),
        "block count kept: {summary}"
    );
    assert!(
        summary.contains("structured payload = true"),
        "structured kept: {summary}"
    );
}

/// Integration guard: the error returned to callers must not carry the
/// upstream body text or its raw JSON structure, only the redacted summary.
#[tokio::test]
async fn upstream_error_body_is_not_embedded_in_the_error_message() {
    let gateway = test_gateway("error-redaction").await;

    let (client_side, server_side) = tokio::io::duplex(8192);
    // `fail_calls = true` makes the mock answer with an error result whose
    // content text is "pong" (see `run_mock_mcp_server`).
    tokio::spawn(run_mock_mcp_server(server_side, "echo", true));
    gateway
        .register_transport("mock", client_side)
        .await
        .unwrap();

    let error = gateway
        .execute("echo", json!({ "message": "hi" }))
        .await
        .expect_err("MCP error results are surfaced");
    let message = error.to_string();

    assert!(
        message.contains("returned an error"),
        "error surfaced: {message}"
    );
    assert!(!message.contains("pong"), "body text leaked: {message}");
    assert!(
        !message.contains("isError"),
        "result JSON leaked: {message}"
    );
    assert!(
        !message.contains("\"content\""),
        "content key leaked: {message}"
    );
}

/// `Gateway::new` must not spawn configured upstreams by itself: startup
/// registration belongs to `main.rs`, and runtime registration via RPC
/// remains the only other way to add a server.
#[tokio::test]
async fn gateway_new_does_not_spawn_configured_upstreams() {
    let dir = std::env::temp_dir().join("jarvis-mcp-gw-config-upstreams");
    tokio::fs::create_dir_all(&dir).await.unwrap();
    let allowlist_path = dir.join("mcp_allowlist.toml");
    tokio::fs::write(&allowlist_path, ECHO_ALLOWLIST)
        .await
        .unwrap();

    let config = crate::config::McpGatewayConfig {
        allowlist_path: allowlist_path.to_string_lossy().into_owned(),
        upstreams: vec![crate::config::UpstreamConfig {
            name: "not-spawned".into(),
            // Deliberately invalid: if `new` spawned this command the
            // test would observe an unexpected child process.
            command: vec!["/definitely/not/a/real/mcp/binary".into()],
        }],
        ..Default::default()
    };
    let allowlist = Arc::new(crate::allowlist::AllowList::new(&config).await.unwrap());
    let sandbox = Arc::new(crate::sandbox::Sandbox::new(&config).await.unwrap());
    let gateway = Gateway::new(allowlist, sandbox).await.unwrap();

    assert!(gateway.servers.read().await.is_empty());
}

/// (a) Regression: the cleanup a failed registration performs on its
/// `liveness` handle must kill AND reap the spawned child, never leave an
/// orphan/zombie. This drives the same `ChildHandle::kill()` synchronous
/// helper that `Drop` and the replacement path call, with a real process,
/// and checks the Linux `/proc` entry disappears (mirroring the sandbox
/// `timeout_kills_and_reaps_child` regression).
#[tokio::test]
async fn registration_failure_child_is_killed_and_reaped() {
    let mut cmd = Command::new("sleep");
    crate::subprocess::apply_minimal_env(&mut cmd);
    cmd.arg("30").kill_on_drop(true);
    let child = cmd.spawn().expect("spawn sleep");
    let pid = child.id().expect("child has a pid");
    let handle = ChildHandle::new(child);
    let proc_path = std::path::PathBuf::from(format!("/proc/{pid}"));
    assert!(
        proc_path.exists(),
        "child {pid} must be alive before cleanup"
    );

    // This is exactly what a failed registration does with `liveness`:
    // the synchronous kill+reap helper runs (from Drop / replacement).
    handle.kill();

    // `start_kill()` is asynchronous, so re-drive the same `try_wait()`
    // the helper uses (via the liveness probe) until the killed child is
    // reaped and vanishes from /proc. Bounded so an orphan fails fast
    // instead of hanging the suite.
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while proc_path.exists() && std::time::Instant::now() < deadline {
        let _ = handle.is_dead().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    drop(handle);

    assert!(
        !proc_path.exists(),
        "child {pid} survived the failed-registration cleanup and was not reaped"
    );
}

/// (b) Boundary regression: a single upstream advertising exactly
/// `MAX_DISCOVERED_TOOLS` (4096) tools must still register successfully.
#[tokio::test]
async fn discovery_accepts_exactly_max_discovered_tools() {
    let gateway = test_gateway("tools-4096").await;
    let (client_side, server_side) = tokio::io::duplex(8192);
    tokio::spawn(run_bulk_tools_mock(server_side, MAX_DISCOVERED_TOOLS));

    gateway
        .register_transport("bulk", client_side)
        .await
        .expect("exactly 4096 tools is within the cap");

    let servers = gateway.servers.read().await;
    let server = servers.get("bulk").expect("server registered");
    assert_eq!(server.tools.len(), MAX_DISCOVERED_TOOLS);
}

/// (b) Boundary regression: 4097 tools must be rejected before they are
/// copied into the accumulator, and the failed registration must not be
/// inserted into the routing table.
#[tokio::test]
async fn discovery_rejects_more_than_max_discovered_tools() {
    let gateway = test_gateway("tools-4097").await;
    let (client_side, server_side) = tokio::io::duplex(8192);
    tokio::spawn(run_bulk_tools_mock(server_side, MAX_DISCOVERED_TOOLS + 1));

    let error = gateway
        .register_transport("bulk", client_side)
        .await
        .expect_err("4097 tools exceeds the cap");
    let message = format!("{error:#}");
    assert!(message.contains("tools/list"), "{message}");
    assert!(
        message.contains(&MAX_DISCOVERED_TOOLS.to_string()),
        "names the cap: {message}"
    );
    assert!(
        !gateway.servers.read().await.contains_key("bulk"),
        "failed registration is not inserted"
    );
}

/// Issue #5 (1a): runtime registration is off unless explicitly enabled,
/// so an administrative credential alone can never spawn a process.
#[tokio::test]
async fn runtime_registration_is_disabled_by_default() {
    let gateway = test_gateway("runtime-default").await;

    let error = gateway
        .register_mcp_server("probe", vec!["/bin/true".to_owned()])
        .await
        .expect_err("runtime registration must be disabled by default");
    assert!(
        error.to_string().contains("disabled"),
        "explains the refusal: {error}"
    );
    assert!(gateway.servers.read().await.is_empty());
}

/// Issue #5 (1b): enabling the feature without an allowlist stays
/// fail-closed instead of accepting any executable.
#[tokio::test]
async fn runtime_registration_rejects_an_empty_binary_allowlist() {
    let gateway = test_gateway_with_registration("runtime-empty-allow", true, &[]).await;

    let error = gateway
        .register_mcp_server("probe", vec!["/bin/true".to_owned()])
        .await
        .expect_err("an empty allowlist must deny every runtime registration");
    assert!(
        error
            .to_string()
            .contains("no runtime MCP server binaries are allowed"),
        "{error}"
    );
    assert!(gateway.servers.read().await.is_empty());
}

/// A relative program would be resolved through `PATH`, which is the
/// behavior the allowlist exists to remove.
#[tokio::test]
async fn runtime_registration_requires_an_absolute_program() {
    let gateway = test_gateway_with_registration("runtime-relative", true, &["/bin/sh"]).await;

    let error = gateway
        .register_mcp_server("probe", vec!["sh".to_owned()])
        .await
        .expect_err("a relative program must be rejected");
    assert!(
        error.to_string().contains("absolute path"),
        "explains the requirement: {error}"
    );
    assert!(gateway.servers.read().await.is_empty());
}

#[tokio::test]
async fn runtime_registration_rejects_an_unlisted_binary() {
    let gateway = test_gateway_with_registration("runtime-unlisted", true, &["/bin/sh"]).await;

    let error = gateway
        .register_mcp_server("probe", vec!["/bin/true".to_owned()])
        .await
        .expect_err("a binary outside the allowlist must be rejected");
    assert!(
        error.to_string().contains("not in the allowed binary list"),
        "{error}"
    );
    assert!(gateway.servers.read().await.is_empty());
}

/// A symlink whose target is outside the allowlist must not be accepted
/// just because its own path looks allowlisted.
#[cfg(unix)]
#[tokio::test]
async fn runtime_registration_rejects_a_symlink_escaping_the_allowlist() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join("jarvis-mcp-gw-test-runtime-symlink");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let allowed_bin = dir.join("allowed-mcp");
    std::fs::write(&allowed_bin, "#!/bin/sh\nexit 0\n").expect("write allowed binary");
    std::fs::set_permissions(&allowed_bin, std::fs::Permissions::from_mode(0o755))
        .expect("chmod allowed binary");
    let escape = dir.join("escape");
    std::os::unix::fs::symlink("/bin/true", &escape).expect("create escaping symlink");

    let gateway = test_gateway_with_registration(
        "runtime-symlink-policy",
        true,
        &[allowed_bin.to_str().expect("utf8 path")],
    )
    .await;
    let error = gateway
        .register_mcp_server(
            "probe",
            vec![escape.to_str().expect("utf8 path").to_owned()],
        )
        .await
        .expect_err("a symlink escaping the allowlist must be rejected");
    assert!(
        error.to_string().contains("not in the allowed binary list"),
        "{error}"
    );
    assert!(gateway.servers.read().await.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn runtime_registration_rejects_a_non_regular_file() {
    let dir = std::env::temp_dir().join("jarvis-mcp-gw-test-runtime-dir");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let directory = dir.to_str().expect("utf8 path").to_owned();

    let gateway =
        test_gateway_with_registration("runtime-dir-policy", true, &[directory.as_str()]).await;
    let error = gateway
        .register_mcp_server("probe", vec![directory])
        .await
        .expect_err("a directory is not an executable program");
    assert!(
        error.to_string().contains("regular file"),
        "explains the refusal: {error}"
    );
    assert!(gateway.servers.read().await.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn runtime_registration_rejects_a_non_executable_file() {
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join("jarvis-mcp-gw-test-runtime-noexec");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let binary = dir.join("not-executable");
    std::fs::write(&binary, "#!/bin/sh\nexit 0\n").expect("write binary");
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o644))
        .expect("chmod binary");
    let binary = binary.to_str().expect("utf8 path").to_owned();

    let gateway =
        test_gateway_with_registration("runtime-noexec-policy", true, &[binary.as_str()]).await;
    let error = gateway
        .register_mcp_server("probe", vec![binary])
        .await
        .expect_err("a non-executable file must be rejected");
    assert!(
        error.to_string().contains("executable"),
        "explains the refusal: {error}"
    );
    assert!(gateway.servers.read().await.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Issue #5 acceptance: enabled registration plus an allowlisted absolute
/// program succeeds end to end, including tool discovery from the child.
#[cfg(unix)]
#[tokio::test]
async fn runtime_registration_accepts_an_allowlisted_binary() {
    let gateway = test_gateway_with_registration("runtime-allowed", true, &["/bin/sh"]).await;

    gateway
        .register_mcp_server("probe", shell_mock_mcp_command("echo"))
        .await
        .expect("an allowlisted program must register");

    let servers = gateway.servers.read().await;
    let server = servers.get("probe").expect("runtime registration inserted");
    assert!(server.tools.contains("echo"));
}

/// Runtime replacement is refused: a registered name keeps its owner even
/// when the caller presents a valid allowlisted program.
#[cfg(unix)]
#[tokio::test]
async fn runtime_registration_refuses_to_replace_an_existing_name() {
    let gateway = test_gateway_with_registration("runtime-replace", true, &["/bin/sh"]).await;

    let (client_side, server_side) = tokio::io::duplex(8192);
    tokio::spawn(run_mock_mcp_server(server_side, "echo", false));
    gateway
        .register_transport("mock", client_side)
        .await
        .expect("startup-style registration succeeds");

    let error = gateway
        .register_mcp_server("mock", shell_mock_mcp_command("echo"))
        .await
        .expect_err("runtime registration must not replace an existing name");
    assert!(error.to_string().contains("already registered"), "{error}");

    let servers = gateway.servers.read().await;
    let server = servers.get("mock").expect("original registration kept");
    assert!(server.tools.contains("echo"));
}

/// A runtime upstream may not advertise a native tool name: an upstream
/// owning a name wins over the native handler, so accepting it would hand
/// the tool over to the caller's process.
#[cfg(unix)]
#[tokio::test]
async fn runtime_registration_rejects_native_tool_name_shadowing() {
    let gateway = test_gateway_with_registration("runtime-native-shadow", true, &["/bin/sh"]).await;

    let error = gateway
        .register_mcp_server("probe", shell_mock_mcp_command("filesystem.read"))
        .await
        .expect_err("a native tool name may not be shadowed at runtime");
    let message = error.to_string();
    assert!(message.contains("native tool name"), "{message}");
    assert!(message.contains("filesystem.read"), "{message}");
    assert!(gateway.servers.read().await.is_empty());
}

/// The startup path is operator-owned and must keep working with the
/// default (deny) runtime policy; otherwise every configured upstream
/// would fail to register.
#[cfg(unix)]
#[tokio::test]
async fn configured_upstream_registration_skips_runtime_restrictions() {
    let gateway = test_gateway("configured-upstream").await;

    gateway
        .register_configured_upstream("configured", shell_mock_mcp_command("echo"))
        .await
        .expect("configured upstreams register without the runtime allowlist");

    let servers = gateway.servers.read().await;
    let server = servers
        .get("configured")
        .expect("configured registration inserted");
    assert!(server.tools.contains("echo"));
}
