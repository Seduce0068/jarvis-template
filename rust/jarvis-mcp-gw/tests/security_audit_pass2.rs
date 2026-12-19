use jarvis_mcp_gw::allowlist::AllowList;
use jarvis_mcp_gw::config::McpGatewayConfig;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

#[tokio::test]
async fn allowlist_rejects_oversized_and_non_regular_files() {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "jarvis-mcp-gw-audit-pass2-{}-{n}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");

    // Directory instead of regular file must fail.
    let dir_cfg = McpGatewayConfig {
        allowlist_path: dir.to_string_lossy().into_owned(),
        ..McpGatewayConfig::default()
    };
    assert!(
        AllowList::new(&dir_cfg).await.is_err(),
        "directory must be rejected as allowlist"
    );

    // Oversized file (> 1 MiB) must fail before parsing.
    let huge = dir.join("huge.toml");
    let payload = "a".repeat(1024 * 1024 + 16);
    fs::write(&huge, payload).expect("write oversized file");
    let huge_cfg = McpGatewayConfig {
        allowlist_path: huge.to_string_lossy().into_owned(),
        ..McpGatewayConfig::default()
    };
    assert!(
        AllowList::new(&huge_cfg).await.is_err(),
        "oversized allowlist must be rejected"
    );

    fs::remove_dir_all(&dir).ok();
}
