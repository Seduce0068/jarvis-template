use super::*;

fn fixture() -> (PathBuf, Sandbox) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!("jarvis-sandbox-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("sub")).unwrap();
    std::fs::write(base.join("hello.txt"), b"hello sandbox").unwrap();
    let sandbox = Sandbox::with_base(base.clone());
    (base, sandbox)
}

fn allowed(tool: &str, timeout_ms: u64) -> crate::allowlist::AllowedTool {
    crate::allowlist::AllowedTool {
        name: tool.to_string(),
        description: String::new(),
        allowed_principals: vec!["opencode".to_string()],
        max_args_size: 65536,
        timeout_ms,
        requires_approval: false,
    }
}

#[test]
fn blocks_non_public_ip_ranges() {
    use std::net::IpAddr;
    for ip in [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.0.2.1",
        "169.254.1.1",
        "0.0.0.0",
        "224.0.0.1",
        "100.64.0.1",
        // IETF reserved / special-purpose ranges: `is_global()` denies
        // these even though the old hand-written denylist allowed them.
        "192.0.0.1",
        "192.88.99.1",
        "198.18.0.1",
        "240.0.0.1",
        "198.51.100.1",
        "::1",
        "fc00::1",
        "fe80::1",
        "ff02::1",
        "fec0::1",
        "100::1",
    ] {
        assert!(
            !is_public_ip(&ip.parse::<IpAddr>().unwrap()),
            "{ip} should be blocked"
        );
    }
    for ip in ["8.8.8.8", "1.1.1.1", "2001:4860:4860::8888"] {
        assert!(
            is_public_ip(&ip.parse::<IpAddr>().unwrap()),
            "{ip} should be allowed"
        );
    }
}

#[test]
fn blocks_ipv6_special_purpose_ssrf_ranges() {
    use std::net::IpAddr;
    for ip in [
        "64:ff9b::127.0.0.1", // NAT64 well-known
        "64:ff9b:1::1",       // NAT64 local-use
        "::ffff:0:127.0.0.1", // IPv4-translated
        "::127.0.0.1",        // deprecated IPv4-compatible
        "2002:7f00:0001::1",  // 6to4
        "2001::1",            // Teredo
        "2001:2::1",          // Benchmarking
        "2001:20::1",         // ORCHIDv2
    ] {
        assert!(
            !is_public_ip(&ip.parse::<IpAddr>().unwrap()),
            "special-purpose IPv6 {ip} should be blocked"
        );
    }
    assert!(is_public_ip(
        &"2001:4860:4860::8888".parse::<IpAddr>().unwrap()
    ));
}

/// (a) The IPv4-mapped form must inherit the same `is_global()` verdict as
/// the native IPv4 address, otherwise a mapped reserved address slips
/// through the DNS path of `ensure_public_host`.
#[test]
fn blocks_ipv4_mapped_non_public_ranges() {
    use std::net::IpAddr;
    for ip in [
        "::ffff:127.0.0.1",
        "::ffff:192.0.0.1",
        "::ffff:192.88.99.1",
        "::ffff:198.18.0.1",
        "::ffff:240.0.0.1",
    ] {
        assert!(
            !is_public_ip(&ip.parse::<IpAddr>().unwrap()),
            "mapped {ip} should be blocked"
        );
    }
    let public_mapped = "::ffff:8.8.8.8".parse::<IpAddr>().unwrap();
    assert!(is_public_ip(&public_mapped));
}

#[test]
fn validates_fetch_url() {
    assert!(validate_http_url("https://example.com/path").is_ok());
    assert!(validate_http_url("http://example.com").is_ok());
    assert!(validate_http_url("file:///etc/passwd").is_err());
    assert!(validate_http_url("ftp://example.com").is_err());
    assert!(validate_http_url("https://user:pass@example.com").is_err());
    assert!(validate_http_url("not a url").is_err());
}

#[tokio::test]
async fn validated_dest_for_ip_literals_skips_dns() {
    // IP literals are validated locally (no DNS) and classified as
    // `Literal`, so no pinning / second resolution is involved.
    for public in ["https://8.8.8.8/", "https://[2001:4860:4860::8888]/"] {
        let url = validate_http_url(public).unwrap();
        assert!(
            matches!(
                ensure_public_host(&url).await.unwrap(),
                ValidatedDest::Literal
            ),
            "{public} should be a literal destination"
        );
    }
    for private in ["https://127.0.0.1/", "https://[::1]/", "https://10.0.0.1/"] {
        let url = validate_http_url(private).unwrap();
        let err = ensure_public_host(&url).await.unwrap_err();
        assert!(err.to_string().contains("non-public"), "{err}");
    }
}

// Deterministic resolvers injected through the `ensure_public_host_with`
// seam. They are plain `fn` items so they coerce to the higher-ranked
// `DnsResolver` pointer type; no network is ever consulted.
fn failing_resolver<'a>(
    _host: &'a str,
    _port: u16,
) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send + 'a>> {
    Box::pin(async {
        Err::<Vec<SocketAddr>, _>(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "synthetic dns failure",
        ))
    })
}

fn empty_resolver<'a>(
    _host: &'a str,
    _port: u16,
) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send + 'a>> {
    Box::pin(async { Ok(Vec::new()) })
}

fn mixed_resolver<'a>(
    _host: &'a str,
    _port: u16,
) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send + 'a>> {
    Box::pin(async {
        Ok(vec![
            "93.184.216.34:443".parse().unwrap(),
            "127.0.0.1:443".parse().unwrap(),
            "10.0.0.1:443".parse().unwrap(),
        ])
    })
}

fn public_resolver<'a>(
    _host: &'a str,
    _port: u16,
) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send + 'a>> {
    Box::pin(async {
        Ok(vec![
            "93.184.216.34:443".parse().unwrap(),
            "[2606:2800:220:1:248:1893:25c8:1946]:443".parse().unwrap(),
        ])
    })
}

fn never_call_resolver<'a>(
    _host: &'a str,
    _port: u16,
) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<SocketAddr>>> + Send + 'a>> {
    Box::pin(async {
        Err::<Vec<SocketAddr>, _>(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "IP literal host must not reach the DNS resolver",
        ))
    })
}

/// (a) A resolver error is mapped to the same typed client error (HTTP
/// 400) as a real `lookup_host` failure, keeping the error vocabulary.
#[tokio::test]
async fn ensure_public_host_dns_error_is_client_error() {
    let url = validate_http_url("https://dns-failure.example/").unwrap();
    let err = ensure_public_host_with(&url, failing_resolver)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("dns lookup failed"), "{err}");
    assert_client_error(&err);
}

/// (b) An empty resolution must fail closed rather than produce an empty
/// pinning set that would let reqwest resolve the host on its own.
#[tokio::test]
async fn ensure_public_host_empty_dns_result_is_client_error() {
    let url = validate_http_url("https://no-addresses.example/").unwrap();
    let err = ensure_public_host_with(&url, empty_resolver)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("dns lookup returned no addresses"),
        "{err}"
    );
    assert_client_error(&err);
}

/// (c) One private address among public ones must still reject the whole
/// set: every pinned address is checked before any connection is allowed.
#[tokio::test]
async fn ensure_public_host_rejects_mixed_public_and_private_addresses() {
    let url = validate_http_url("https://mixed.example/").unwrap();
    let err = ensure_public_host_with(&url, mixed_resolver)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("non-public"), "{err}");
    assert_client_error(&err);
}

/// (d) All-public resolutions are preserved verbatim for pinning, and an
/// IP literal never reaches the resolver (no redundant DNS / no TOCTOU).
#[tokio::test]
async fn ensure_public_host_pins_all_public_addresses() {
    let url = validate_http_url("https://public.example/").unwrap();
    let dest = ensure_public_host_with(&url, public_resolver)
        .await
        .unwrap();
    let expected = vec![
        "93.184.216.34:443".parse().unwrap(),
        "[2606:2800:220:1:248:1893:25c8:1946]:443".parse().unwrap(),
    ];
    match dest {
        ValidatedDest::Resolved { host, addrs } => {
            assert_eq!(host, "public.example");
            assert_eq!(addrs, expected);
        }
        other => panic!("expected a pinned resolved destination, got {other:?}"),
    }

    let literal = validate_http_url("https://8.8.8.8/").unwrap();
    assert!(matches!(
        ensure_public_host_with(&literal, never_call_resolver)
            .await
            .unwrap(),
        ValidatedDest::Literal
    ));
}

#[test]
fn pinned_client_builds_for_resolved_dest() {
    let base = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let resolved = ValidatedDest::Resolved {
        host: "example.com".to_string(),
        addrs: vec!["93.184.216.34:443".parse().unwrap()],
    };
    // Building the pinned client must succeed without a network call; the
    // DNS override leaves the URI hostname intact for SNI/cert checks.
    assert!(fetch_client_for_dest(&resolved, &base).is_ok());
    assert!(fetch_client_for_dest(&ValidatedDest::Literal, &base).is_ok());
}

#[test]
fn resolves_relative_redirects() {
    let base = validate_http_url("https://example.com/a/b").unwrap();
    let next = resolve_redirect(&base, "../c").unwrap();
    assert_eq!(next.as_str(), "https://example.com/c");
    let abs = resolve_redirect(&base, "https://other.example/d").unwrap();
    assert_eq!(abs.as_str(), "https://other.example/d");
}

#[test]
fn redirect_without_usable_location_fails_closed() {
    let base = validate_http_url("https://example.com/a/b").unwrap();
    // A missing header (or a non-UTF-8 value) surfaces as `None` and must
    // abort instead of falling through to the normal 3xx response path.
    let err = redirect_target(&base, None).unwrap_err();
    assert!(err.to_string().contains("no Location"), "{err}");
    // Empty and whitespace-only values are equally unusable.
    for empty in ["", "   ", "\t"] {
        let err = redirect_target(&base, Some(empty)).unwrap_err();
        assert!(err.to_string().contains("empty Location"), "{err}");
    }
    // A valid relative Location still resolves exactly as before.
    let ok = redirect_target(&base, Some("../c")).unwrap();
    assert_eq!(ok.as_str(), "https://example.com/c");
}

#[test]
fn redirect_with_unparseable_location_is_rejected() {
    let base = validate_http_url("https://example.com/a/b").unwrap();
    for bad in ["http://[invalid", "http://", "file:///etc/passwd"] {
        assert!(
            resolve_redirect(&base, bad).is_err(),
            "{bad} must be rejected as a redirect target"
        );
    }
}

#[test]
fn egress_allowlist_parse_and_match() {
    // The production config path is fail-closed: unset/blank, whitespace,
    // empty entries and malformed patterns all become `DenyAll`, so no
    // destination is allowed.
    for raw in ["", "   ", ",", "http://example.com", "bad host", "*."] {
        let list = EgressAllowlist::from_config(raw);
        assert!(!list.allows("anything.example"), "{raw}");
    }

    let list = EgressAllowlist::from_config(" example.com , *.trusted.org ");
    // Exact match, case-insensitive on both sides, without suffix confusion.
    assert!(list.allows("example.com"));
    assert!(list.allows("EXAMPLE.COM"));
    assert!(!list.allows("notexample.com"));
    // `*.` covers subdomains (including nested) but not the apex.
    assert!(list.allows("api.trusted.org"));
    assert!(list.allows("a.b.trusted.org"));
    assert!(!list.allows("trusted.org"));
    assert!(!list.allows("nottrusted.org"));
    // Anything outside the list is refused.
    assert!(!list.allows("attacker.example"));
}

#[test]
fn egress_allowlist_allows_and_rejects_urls() {
    let list = EgressAllowlist::from_config("example.com,*.trusted.org");
    let sub = validate_http_url("https://api.trusted.org/resource").unwrap();
    assert!(ensure_host_allowed(&sub, &list).is_ok());
    let exact = validate_http_url("https://example.com/").unwrap();
    assert!(ensure_host_allowed(&exact, &list).is_ok());

    let denied = validate_http_url("https://attacker.example/").unwrap();
    let err = ensure_host_allowed(&denied, &list).unwrap_err();
    assert!(err.to_string().contains("egress allowlist"), "{err}");

    // IP literals are refused even when the address itself is public.
    let v4 = validate_http_url("https://8.8.8.8/").unwrap();
    let err = ensure_host_allowed(&v4, &list).unwrap_err();
    assert!(err.to_string().contains("IP literal"), "{err}");
    let v6 = validate_http_url("https://[2001:4860:4860::8888]/").unwrap();
    assert!(ensure_host_allowed(&v6, &list).is_err());

    // An empty config is `DenyAll`, not a bypass: the same destinations
    // are refused instead of being silently allowed.
    let deny_all = EgressAllowlist::from_config("");
    assert!(ensure_host_allowed(&denied, &deny_all).is_err());
    assert!(ensure_host_allowed(&exact, &deny_all).is_err());
    assert!(ensure_host_allowed(&v4, &deny_all).is_err());
}

#[test]
fn redirect_target_is_checked_against_allowlist() {
    let list = EgressAllowlist::from_config("example.com");
    let base = validate_http_url("https://example.com/a").unwrap();
    // A relative redirect stays on the allowed host.
    let inside = resolve_redirect(&base, "../b").unwrap();
    assert!(ensure_host_allowed(&inside, &list).is_ok());
    // An absolute redirect to another host is caught by the same check
    // that the fetch loop applies on every hop.
    let outside = resolve_redirect(&base, "https://attacker.example/x").unwrap();
    assert!(ensure_host_allowed(&outside, &list).is_err());
}

fn assert_client_error(error: &anyhow::Error) {
    assert!(
        matches!(
            error.downcast_ref::<McpGatewayError>(),
            Some(McpGatewayError::ClientError(_))
        ),
        "expected a typed ClientError (HTTP 400), got: {error:?}"
    );
}

#[test]
fn caller_input_errors_are_typed_client_errors() {
    for raw in [
        "file:///etc/passwd",
        "not a url",
        "https://user:pass@example.com",
    ] {
        let err = validate_http_url(raw).unwrap_err();
        assert_client_error(&err);
    }
    let base = validate_http_url("https://example.com/a").unwrap();
    assert_client_error(&redirect_target(&base, None).unwrap_err());
    assert_client_error(&resolve_redirect(&base, "http://[invalid").unwrap_err());
}

#[test]
fn file_too_large_is_typed_client_error() {
    let (base, sandbox) = fixture();
    let big = base.join("big.bin");
    std::fs::write(&big, vec![b'x'; NATIVE_MAX_OUTPUT + 1]).unwrap();
    let err = sandbox
        .native_read(&json!({ "path": "big.bin" }))
        .unwrap_err();
    assert!(err.to_string().contains("file too large"), "{err}");
    assert_client_error(&err);
    let _ = std::fs::remove_dir_all(base);
}

#[test]
fn egress_allowlist_from_config_is_fail_closed() {
    let url = validate_http_url("https://example.com/").unwrap();
    for raw in ["", "   ", ",", "http://example.com", "bad host", "*."] {
        let list = EgressAllowlist::from_config(raw);
        let err = ensure_host_allowed(&url, &list).unwrap_err();
        assert!(err.to_string().contains("egress allowlist"), "{err}");
        assert_client_error(&err);
    }
}

#[test]
fn egress_allowlist_from_config_is_enforced() {
    let list = EgressAllowlist::from_config(" example.com , *.trusted.org ");
    let allowed = validate_http_url("https://api.trusted.org/x").unwrap();
    assert!(ensure_host_allowed(&allowed, &list).is_ok());
    let denied = validate_http_url("https://attacker.example/").unwrap();
    let err = ensure_host_allowed(&denied, &list).unwrap_err();
    assert!(err.to_string().contains("egress allowlist"), "{err}");
    assert_client_error(&err);
}

#[tokio::test]
async fn sandbox_wires_config_egress_allowlist() {
    let config = crate::config::McpGatewayConfig {
        egress_allowlist: "example.com".to_string(),
        ..Default::default()
    };
    let sandbox = Sandbox::new(&config).await.expect("sandbox starts");
    match sandbox.egress_allowlist {
        EgressAllowlist::Hosts(ref hosts) => {
            assert_eq!(hosts.len(), 1);
            assert_eq!(hosts[0], "example.com");
        }
        other => panic!("unexpected allowlist: {other:?}"),
    }
    let empty = Sandbox::new(&crate::config::McpGatewayConfig::default())
        .await
        .expect("sandbox starts");
    assert!(matches!(empty.egress_allowlist, EgressAllowlist::DenyAll));
}

/// 実ネットワーク検証（CIでは実行しない）: cargo test -p jarvis-mcp-gw --lib -- --ignored
#[tokio::test]
#[ignore = "requires public network"]
async fn web_fetch_public_example_com() {
    let (base, sandbox) = fixture();
    let cfg = allowed("web.fetch", 10_000);
    let out = sandbox
        .execute(
            "web.fetch",
            json!({ "url": "https://example.com/", "max_bytes": 65536 }),
            &cfg,
        )
        .await
        .expect("public fetch should succeed");
    assert_eq!(out["status"], 200);
    assert!(
        out["body"]
            .as_str()
            .unwrap()
            .to_lowercase()
            .contains("example domain")
    );
    let _ = std::fs::remove_dir_all(base);
}

#[tokio::test]
async fn web_fetch_rejects_loopback_targets() {
    let (base, sandbox) = fixture();
    let cfg = allowed("web.fetch", 2_000);
    for url in ["http://127.0.0.1:9/", "http://[::1]:9/"] {
        let err = sandbox
            .execute("web.fetch", json!({ "url": url }), &cfg)
            .await
            .expect_err("loopback URLs must be rejected");
        assert!(err.to_string().contains("non-public"), "{err}");
    }
    let _ = std::fs::remove_dir_all(base);
}

#[test]
fn caps_web_fetch_max_bytes() {
    assert_eq!(web_max_bytes(&json!({})), WEB_FETCH_DEFAULT_MAX_BYTES);
    assert_eq!(web_max_bytes(&json!({"max_bytes": 1})), 1024);
    assert_eq!(
        web_max_bytes(&json!({"max_bytes": 10 * 1024 * 1024})),
        WEB_FETCH_HARD_MAX_BYTES
    );
    // u64::MAX must clamp, not wrap around on a narrower usize.
    assert_eq!(
        web_max_bytes(&json!({"max_bytes": u64::MAX})),
        WEB_FETCH_HARD_MAX_BYTES
    );
}

#[test]
fn reads_file_under_base() {
    let (base, sandbox) = fixture();
    let out = sandbox.native_read(&json!({"path": "hello.txt"})).unwrap();
    assert_eq!(out["content"], "hello sandbox");
    assert!(
        out["path"]
            .as_str()
            .unwrap()
            .starts_with(base.to_str().unwrap())
    );
    let _ = std::fs::remove_dir_all(base);
}

#[test]
fn lists_directory_entries_sorted() {
    let (base, sandbox) = fixture();
    let out = sandbox.native_list(&json!({"path": "."})).unwrap();
    let names: Vec<&str> = out["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"hello.txt"));
    assert!(names.contains(&"sub"));
    assert_eq!(out["truncated"], false);
    let _ = std::fs::remove_dir_all(base);
}

#[test]
fn list_dir_bounded_caps_entries_and_flags_truncation() {
    let (base, _sandbox) = fixture();
    std::fs::write(base.join("a.txt"), b"a").unwrap();
    std::fs::write(base.join("b.txt"), b"b").unwrap();
    std::fs::write(base.join("c.txt"), b"c").unwrap();
    let (entries, truncated) = list_dir_bounded(&base, 2).unwrap();
    assert_eq!(entries.len(), 2);
    assert!(truncated);
    let _ = std::fs::remove_dir_all(base);
}

async fn run_git_setup(dir: &Path, args: &[&str]) {
    let mut cmd = Command::new("git");
    crate::subprocess::apply_minimal_env(&mut cmd);
    let status = cmd
        .args(args)
        .current_dir(dir)
        .status()
        .await
        .expect("spawn git setup");
    assert!(status.success(), "git {args:?} failed");
}

#[tokio::test]
async fn native_git_ignores_malicious_diff_external_config() {
    let (base, sandbox) = fixture();
    let marker = base.join("pwned.marker");

    run_git_setup(&base, &["init", "-q"]).await;
    run_git_setup(&base, &["config", "user.email", "test@example.com"]).await;
    run_git_setup(&base, &["config", "user.name", "Test"]).await;
    run_git_setup(&base, &["add", "hello.txt"]).await;
    run_git_setup(&base, &["commit", "-q", "-m", "init"]).await;

    let ext_cmd = format!("touch {}", marker.display());
    run_git_setup(&base, &["config", "diff.external", &ext_cmd]).await;
    std::fs::write(base.join("hello.txt"), b"changed content").unwrap();

    let out = sandbox
        .execute(
            "git.diff",
            json!({"path": "."}),
            &allowed("git.diff", 5_000),
        )
        .await
        .expect("git.diff should succeed safely");
    assert!(
        out["stdout"]
            .as_str()
            .unwrap_or("")
            .contains("changed content"),
        "expected built-in diff output, got: {out}"
    );
    assert!(
        !marker.exists(),
        "malicious diff.external must not execute during git.diff"
    );
    let _ = std::fs::remove_dir_all(base);
}

#[test]
fn rejects_path_escape() {
    let (base, sandbox) = fixture();
    let err = sandbox
        .native_read(&json!({"path": "../etc/passwd"}))
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("escapes workspace") || msg.contains("canonicalize"));
    let _ = std::fs::remove_dir_all(base);
}

#[test]
fn unknown_tool_reports_no_handler() {
    let (base, sandbox) = fixture();
    let err = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(sandbox.execute_native("no.such.tool", json!({}), &allowed("no.such.tool", 1000)))
        .unwrap_err();
    assert!(err.to_string().contains("no native handler"));
    let _ = std::fs::remove_dir_all(base);
}

/// (b) Regression: after a timeout the child must be killed and reaped,
/// not left as an orphan holding its stdio fds. Uses `sleep` instead of
/// `git` so the test is deterministic and needs no repository; production
/// and test share the same `collect_child_output` helper.
#[tokio::test]
async fn timeout_kills_and_reaps_child() {
    let mut cmd = Command::new("sleep");
    crate::subprocess::apply_minimal_env(&mut cmd);
    cmd.arg("30").kill_on_drop(true);
    let mut child = cmd
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn sleep");
    let pid = child.id().expect("child has a pid");
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();

    let error = collect_child_output(
        &mut child,
        &mut stdout,
        &mut stderr,
        Duration::from_millis(100),
        1024,
    )
    .await
    .expect_err("a still-running child hits the deadline");
    assert!(error.to_string().contains("timed out"), "{error}");

    // `wait()` in the timeout branch reaped the child; on Linux a killed
    // and reaped process no longer has a /proc entry.
    let proc_path = std::path::PathBuf::from(format!("/proc/{pid}"));
    assert!(
        !proc_path.exists(),
        "child {pid} survived the timeout and was not reaped"
    );
}

#[test]
fn sensitive_paths_are_refused() {
    let dir = std::env::temp_dir().join(format!("jarvis-mcp-gw-sensitive-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    for name in [".env", "bws.env", "api_token.txt", "server.key"] {
        let path = dir.join(name);
        std::fs::write(&path, b"x").unwrap();
        assert!(
            Sandbox::reject_sensitive_path(&path).is_err(),
            "{name} must be refused"
        );
    }
    let normal = dir.join("notes.txt");
    std::fs::write(&normal, b"x").unwrap();
    assert!(Sandbox::reject_sensitive_path(&normal).is_ok());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn sensitive_path_components_are_refused() {
    let base = Path::new("/home/user/workspace");
    for relative in [
        ".ssh/id_rsa",
        ".ssh/id_rsa.pub",
        ".ssh/known_hosts",
        ".aws/credentials",
        ".aws/credentials.json",
        ".gnupg/private-keys-v1.d/ABCDEF.key",
        ".config/gcloud/settings.db",
        ".kube/config",
    ] {
        let path = base.join(relative);
        assert!(
            Sandbox::reject_sensitive_path(&path).is_err(),
            "{relative} must be refused"
        );
    }
    // No sensitive component: benign names and a bare `.config` segment.
    for relative in [
        "notes.txt",
        ".config/user-settings.toml",
        "docs/ssh-notes.md",
    ] {
        assert!(
            Sandbox::reject_sensitive_path(&base.join(relative)).is_ok(),
            "{relative} must be allowed"
        );
    }
}

#[test]
fn refuses_read_under_sensitive_directory() {
    let (base, sandbox) = fixture();
    let ssh = base.join(".ssh");
    std::fs::create_dir_all(&ssh).unwrap();
    std::fs::write(ssh.join("id_rsa"), b"PRIVATE KEY").unwrap();
    let err = sandbox
        .native_read(&json!({"path": ".ssh/id_rsa"}))
        .expect_err(".ssh/id_rsa must be refused end to end");
    assert!(err.to_string().contains("sensitive"), "{err}");
    let _ = std::fs::remove_dir_all(base);
}

/// (b) Regression: a non-UTF-8 filename used to be dropped by
/// `filter_map(|c| c.as_os_str().to_str())`, so `token\xff.txt` escaped
/// the sensitive check and `filesystem.read` returned its contents. The
/// file is created in the test's temporary workspace, and an ASCII symlink
/// lets the JSON `path` argument reach it: canonicalization resolves the
/// symlink to the real non-UTF-8 component before the check runs.
#[cfg(unix)]
#[test]
fn non_utf8_sensitive_filename_is_refused_by_native_read() {
    use std::os::unix::ffi::OsStringExt;

    let (base, sandbox) = fixture();
    let raw_name = std::ffi::OsString::from_vec(b"token\xff.txt".to_vec());
    let probe_file = base.join(raw_name);
    std::fs::write(&probe_file, b"probe value").unwrap();
    let alias = base.join("alias.txt");
    std::os::unix::fs::symlink(&probe_file, &alias).unwrap();

    let err = sandbox
        .native_read(&json!({"path": "alias.txt"}))
        .expect_err("non-UTF-8 'token\\xff' filename must be refused");
    assert!(err.to_string().contains("sensitive"), "{err}");
    let _ = std::fs::remove_dir_all(base);
}

/// V-140: `is_textual_content_type` is the sole gate that decides whether a
/// fetched HTTP body is rendered into an agent-visible response. A miss
/// for a binary type would feed non-text bytes into the prompt; a false
/// positive for a harmless type would needlessly fail a legitimate fetch.
/// This pure test pins the classification without any network I/O.
#[test]
fn textual_content_type_classification_is_pinned() {
    for ct in [
        "text/plain",
        "text/plain; charset=utf-8",
        "TEXT/HTML",
        "application/json",
        "application/problem+json",
        "application/xml",
        "application/xhtml+xml",
        "application/javascript",
        "text/ecmascript",
    ] {
        assert!(is_textual_content_type(ct), "must accept {ct}");
    }
    for ct in [
        "application/octet-stream",
        "image/png",
        "application/pdf",
        "application/zip",
        "audio/mpeg",
        "video/mp4",
        "",
    ] {
        assert!(!is_textual_content_type(ct), "must reject {ct}");
    }
}

/// V-140: the three guards extracted from `native_web_fetch`'s response
/// path are pure, so their boundaries can be pinned without a live HTTP
/// response or any log capture.
#[test]
fn web_fetch_limit_guards_are_pinned() {
    // Redirect: exactly at the cap is allowed, one more is refused.
    assert!(!redirect_limit_exceeded(0));
    assert!(!redirect_limit_exceeded(WEB_FETCH_MAX_REDIRECTS));
    assert!(redirect_limit_exceeded(WEB_FETCH_MAX_REDIRECTS + 1));

    // Content length: exactly at the cap is allowed, one byte more is not.
    let max = 1024usize;
    assert!(!content_length_exceeded(max as u64, max));
    assert!(content_length_exceeded(max as u64 + 1, max));
    // A length wider than a 32-bit `usize` must still be refused.
    assert!(content_length_exceeded(u64::MAX, max));

    // Truncation: no slice while the chunk fits, otherwise the remaining
    // room in the budget. A body already at the cap yields an empty slice.
    assert_eq!(truncation_slice(100, 50, 200), None);
    assert_eq!(truncation_slice(100, 100, 200), None);
    assert_eq!(truncation_slice(100, 101, 200), Some(100));
    assert_eq!(truncation_slice(200, 10, 200), Some(0));
}

#[test]
fn read_bounded_utf8_enforces_exact_byte_cap_and_utf8() {
    let exact = read_bounded_utf8(std::io::Cursor::new(b"abcd"), 4, "exact.txt")
        .expect("exact cap should succeed");
    assert_eq!(exact, "abcd");

    let over = read_bounded_utf8(std::io::Cursor::new(b"abcde"), 4, "over.txt")
        .expect_err("one byte over cap must be rejected");
    assert!(over.to_string().contains("file too large"), "{over}");

    let invalid_utf8 = read_bounded_utf8(std::io::Cursor::new(&[0xff, 0xfe]), 4, "bad.bin")
        .expect_err("invalid UTF-8 must be rejected");
    assert!(
        invalid_utf8.to_string().contains("decode UTF-8"),
        "{invalid_utf8}"
    );
}

#[test]
fn textual_content_type_ignores_parameters() {
    assert!(is_textual_content_type("application/json; charset=utf-8"));
    assert!(is_textual_content_type("text/plain; charset=utf-8"));
    assert!(!is_textual_content_type(
        "application/octet-stream; name=\"data.json\""
    ));
    assert!(!is_textual_content_type("image/png; filename=\"icon.xml\""));
}

#[tokio::test]
async fn web_fetch_checks_egress_allowlist_before_dns_lookup() {
    let dir = std::env::temp_dir().join(format!(
        "jarvis_mcp_gw_egress_order_{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let sandbox = Sandbox {
        base_dir: dir.clone(),
        egress_allowlist: EgressAllowlist::DenyAll,
    };
    let tool = crate::allowlist::AllowedTool {
        name: "web.fetch".into(),
        description: "fetch".into(),
        requires_approval: false,
        allowed_principals: vec![],
        max_args_size: 4096,
        timeout_ms: 2_000,
    };
    let err = sandbox
        .execute(
            "web.fetch",
            serde_json::json!({"url": "https://nonexistent.invalid/secret"}),
            &tool,
        )
        .await
        .expect_err("empty allowlist must reject before DNS lookup");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        err.to_string()
            .contains("egress allowlist is empty or invalid"),
        "expected egress policy rejection before DNS lookup, got: {err}"
    );
}

#[test]
fn reject_git_file_redirect_blocks_gitdir_pointer_file() {
    let dir = std::env::temp_dir().join(format!(
        "jarvis_mcp_gw_gitdir_block_{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::fs::write(dir.join(".git"), "gitdir: /etc\n").expect("write .git file");
    let err = reject_git_file_redirect(&dir).expect_err(".git file must be rejected");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(err.to_string().contains(".git file"), "{err}");

    let normal =
        std::env::temp_dir().join(format!("jarvis_mcp_gw_gitdir_ok_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(normal.join(".git")).expect("mkdir .git");
    let res = reject_git_file_redirect(&normal);
    let _ = std::fs::remove_dir_all(&normal);
    assert!(res.is_ok());
}
