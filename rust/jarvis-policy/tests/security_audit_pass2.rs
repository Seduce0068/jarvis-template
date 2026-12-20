use jarvis_policy::config::PolicyConfig;
use jarvis_policy::policy::{CasbinEnforcer, CedarEngine};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "jarvis-policy-audit-pass2-{label}-{}-{n}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[tokio::test]
async fn cedar_add_policy_rejects_dangling_symlink() {
    let dir = temp_dir("dangling-symlink");
    let target = dir.join("outside-target.txt");
    let link = dir.join("evil.cedar");

    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, &link).expect("create dangling symlink");

    let config = PolicyConfig {
        cedar_policy_dir: dir.to_string_lossy().into_owned(),
        ..PolicyConfig::default()
    };
    let engine = CedarEngine::new(&config).await.expect("init CedarEngine");
    let policy_text = r#"permit(principal == User::"alice", action == Action::"read", resource == Resource::"doc");"#;

    let res = engine.add_policy("evil", policy_text);
    assert!(res.is_err(), "dangling symlink must be rejected");
    assert!(
        !target.exists(),
        "symlink target must never be created by add_policy"
    );

    fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn cedar_add_policy_keeps_active_schema_validation_when_schema_file_disappears() {
    let dir = temp_dir("schema-vanished");
    let schema_path = dir.join("cedar_schema.cedarschema");
    fs::write(
        &schema_path,
        r#"
entity User;
entity Resource;
action "read" appliesTo {
    principal: [User],
    resource: [Resource]
};
"#,
    )
    .expect("write schema");

    let config = PolicyConfig {
        cedar_policy_dir: dir.to_string_lossy().into_owned(),
        ..PolicyConfig::default()
    };
    let engine = CedarEngine::new(&config).await.expect("init CedarEngine");

    // Delete schema file from disk after startup.
    fs::remove_file(&schema_path).expect("remove schema");

    // Action "undeclared" violates the active in-memory schema.
    let bad_policy = r#"permit(principal == User::"alice", action == Action::"undeclared", resource == Resource::"doc");"#;
    let res = engine.add_policy("bad", bad_policy);
    assert!(
        res.is_err(),
        "schema-violating policy must still be rejected even after schema file disappears"
    );

    fs::remove_dir_all(&dir).ok();
}

#[tokio::test]
async fn casbin_add_policy_rejects_csv_and_newline_injection() {
    let dir = temp_dir("casbin-csv");
    let model_path = dir.join("model.conf");
    let policy_path = dir.join("policy.csv");
    fs::write(
        &model_path,
        "[request_definition]\nr = sub, obj, act\n\
         [policy_definition]\np = sub, obj, act\n\
         [policy_effect]\ne = some(where (p.eft == allow))\n\
         [matchers]\nm = r.sub == p.sub && r.obj == p.obj && r.act == p.act\n",
    )
    .expect("write casbin model");

    let enforcer = CasbinEnforcer::new(
        model_path.to_string_lossy().into_owned(),
        policy_path.to_string_lossy().into_owned(),
    )
    .await
    .expect("init CasbinEnforcer");

    assert!(
        enforcer
            .add_policy("alice\np, bob", "read", "doc")
            .await
            .is_err()
    );
    assert!(
        enforcer
            .add_policy("alice", "read,write", "doc")
            .await
            .is_err()
    );
    assert!(
        enforcer
            .add_policy("alice", "read", "doc\r\n")
            .await
            .is_err()
    );
    assert!(enforcer.add_policy("   ", "read", "doc").await.is_err());
    assert!(enforcer.add_policy("alice", "read", "doc").await.is_ok());

    fs::remove_dir_all(&dir).ok();
}
