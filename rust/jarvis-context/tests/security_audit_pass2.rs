use jarvis_context::config::ContextConfig;
use jarvis_context::pii::PiiFilter;
use serde_json::{Map, Value};
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

static COUNTER: AtomicU64 = AtomicU64::new(0);

#[test]
fn pii_filter_colliding_keys_run_in_linear_time() {
    let filter = PiiFilter::from_config(jarvis_context::pii::PiiConfig {
        patterns: [(
            "email".to_string(),
            r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}".to_string(),
        )]
        .into_iter()
        .collect(),
        redact_replacement: "[REDACTED]".to_string(),
        enabled: true,
    });

    let count = 2_000usize;
    let mut obj = Map::with_capacity(count);
    for i in 0..count {
        obj.insert(format!("user{i}@example.com"), Value::from(i as u64));
    }

    let start = Instant::now();
    let redacted = filter
        .filter(Value::Object(obj))
        .expect("filter colliding keys");
    let elapsed = start.elapsed();

    let out = redacted.as_object().expect("object output");
    assert_eq!(out.len(), count);
    assert!(out.contains_key("[REDACTED]"));
    assert!(out.contains_key("[REDACTED]#1"));
    assert!(out.contains_key(&format!("[REDACTED]#{}", count - 1)));
    assert!(
        !out.keys().any(|k| k.contains('@')),
        "no unredacted email key may remain"
    );
    assert!(
        elapsed.as_secs() < 5,
        "2000 colliding keys took unexpectedly long: {elapsed:?}"
    );
}

#[tokio::test]
async fn pii_filter_falls_back_to_defaults_when_config_is_symlink() {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "jarvis-context-audit-pass2-{}-{n}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");

    // Target disables PII filtering; symlink must be rejected so fail-closed defaults apply.
    let target = dir.join("disabled.toml");
    fs::write(
        &target,
        "enabled = false\nredact_replacement = \"[NONE]\"\n[patterns]\n",
    )
    .expect("write target");
    let link = dir.join("link.toml");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, &link).expect("create symlink");

    let config = ContextConfig {
        pii_patterns_path: link.to_string_lossy().into_owned(),
        ..ContextConfig::default()
    };
    let filter = PiiFilter::new(&config).await.expect("init PiiFilter");
    let out = filter
        .filter(serde_json::json!({ "contact": "alice@example.com" }))
        .expect("filter value");
    assert_eq!(out["contact"], "[REDACTED]");

    fs::remove_dir_all(&dir).ok();
}
