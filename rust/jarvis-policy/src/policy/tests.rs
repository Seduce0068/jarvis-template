use super::*;
use serde_json::json;
use std::fs;
use std::path::PathBuf;

/// Golden test: the re-exported core type must keep producing the exact
/// tagged decision JSON that the HTTP handlers and UI consumers rely on.
#[test]
fn approval_decision_keeps_its_tagged_json_contract() {
    let approved = ApprovalDecision::Approved {
        approved_by: "tester".into(),
        approved_at: chrono::DateTime::from_timestamp(0, 0).expect("valid timestamp"),
    };
    assert_eq!(
        serde_json::to_string(&approved).expect("serializes"),
        r#"{"decision":"Approved","approved_by":"tester","approved_at":"1970-01-01T00:00:00Z"}"#
    );

    let denied = ApprovalDecision::Denied {
        reason: "not now".into(),
    };
    assert_eq!(
        serde_json::to_string(&denied).expect("serializes"),
        r#"{"decision":"Denied","reason":"not now"}"#
    );
    assert_eq!(
        serde_json::to_string(&ApprovalDecision::Pending).expect("serializes"),
        r#"{"decision":"Pending"}"#
    );
    assert_eq!(
        serde_json::to_string(&ApprovalDecision::Expired).expect("serializes"),
        r#"{"decision":"Expired"}"#
    );
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "jarvis-policy-test-{}-{}",
        label,
        uuid::Uuid::new_v4()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn config_for(path: &Path) -> crate::config::PolicyConfig {
    crate::config::PolicyConfig {
        cedar_policy_dir: path.to_string_lossy().into_owned(),
        ..Default::default()
    }
}

/// Mirror of `jarvis-mcp-gw::policy_context`: exactly the four
/// server-controlled, allowlist-derived attributes the gateway sends.
fn gateway_context(tool: &str, principal: &str, resource: &str, requires_approval: bool) -> Value {
    json!({
        "tool": tool,
        "principal": principal,
        "resource": resource,
        "requires_approval": requires_approval,
    })
}

const ADMIN_POLICY: &str =
    r#"permit (principal == jarvis::Principal::"jarvis_admin", action, resource);"#;

#[tokio::test]
async fn loads_policies_from_directory() -> Result<()> {
    let dir = temp_dir("load");
    fs::write(dir.join("policies.cedar"), ADMIN_POLICY)?;

    let engine = CedarEngine::new(&config_for(&dir)).await?;
    assert!(engine.is_authorized("jarvis_admin", "execute", "tool:git.commit", &json!({}))?);
    assert!(!engine.is_authorized("jarvis", "execute", "tool:git.commit", &json!({}))?);

    fs::remove_dir_all(&dir)?;
    Ok(())
}

#[tokio::test]
async fn loads_legacy_single_cedar_file() -> Result<()> {
    let dir = temp_dir("legacy");
    let file = dir.join("single.cedar");
    fs::write(&file, ADMIN_POLICY)?;

    let engine = CedarEngine::new(&config_for(&file)).await?;
    assert!(engine.is_authorized("jarvis_admin", "read", "resource", &json!({}))?);

    fs::remove_dir_all(&dir)?;
    Ok(())
}

#[tokio::test]
async fn entities_file_is_loaded_when_present() -> Result<()> {
    let dir = temp_dir("entities");
    fs::write(dir.join("policies.cedar"), ADMIN_POLICY)?;
    fs::write(dir.join("entities.json"), "[]")?;

    let engine = CedarEngine::new(&config_for(&dir)).await?;
    assert!(engine.is_authorized("jarvis_admin", "execute", "tool:git.commit", &json!({}))?);

    fs::remove_dir_all(&dir)?;
    Ok(())
}

#[tokio::test]
async fn missing_path_and_empty_directory_deny_all() -> Result<()> {
    let missing = std::env::temp_dir().join(format!("jarvis-policy-none-{}", uuid::Uuid::new_v4()));
    let engine = CedarEngine::new(&config_for(&missing)).await?;
    assert!(!engine.is_authorized("jarvis_admin", "execute", "tool:git.commit", &json!({}))?);

    let empty = temp_dir("empty");
    let engine = CedarEngine::new(&config_for(&empty)).await?;
    assert!(!engine.is_authorized("jarvis_admin", "execute", "tool:git.commit", &json!({}))?);

    fs::remove_dir_all(&empty)?;
    Ok(())
}

#[tokio::test]
async fn invalid_policy_file_fails_startup() -> Result<()> {
    let dir = temp_dir("invalid");
    fs::write(dir.join("bad.cedar"), "this is not a cedar policy")?;

    let result = CedarEngine::new(&config_for(&dir)).await;
    assert!(result.is_err(), "invalid Cedar must fail loudly at startup");

    fs::remove_dir_all(&dir)?;
    Ok(())
}

/// A schema sitting next to the policies must be enforced on the
/// production startup path, not only in unit tests.
#[tokio::test]
async fn schema_violation_fails_startup() -> Result<()> {
    let dir = temp_dir("schema-invalid");
    fs::write(
        dir.join("policies.cedar"),
        r#"permit (principal == jarvis::Unknown::"ghost", action, resource);"#,
    )?;
    fs::write(
        dir.join(CEDAR_SCHEMA_FILE),
        include_str!("../../../../infra/config/policy/cedar_schema.cedarschema"),
    )?;

    let result = CedarEngine::new(&config_for(&dir)).await;
    assert!(
        result.is_err(),
        "a policy violating the schema must fail startup (fail-closed)"
    );

    fs::remove_dir_all(&dir)?;
    Ok(())
}

/// The same startup path must still accept policies that satisfy the
/// schema (the shipped config is covered by the dedicated test below).
#[tokio::test]
async fn schema_conforming_policy_starts() -> Result<()> {
    let dir = temp_dir("schema-valid");
    fs::write(dir.join("policies.cedar"), ADMIN_POLICY)?;
    fs::write(
        dir.join(CEDAR_SCHEMA_FILE),
        include_str!("../../../../infra/config/policy/cedar_schema.cedarschema"),
    )?;

    let engine = CedarEngine::new(&config_for(&dir)).await?;
    // A schema-conforming request must carry the gateway's four required
    // context attributes; a bare `{}` is no longer accepted (fail-closed).
    assert!(engine.is_authorized(
        "jarvis_admin",
        "execute",
        "tool:git.commit",
        &gateway_context("git.commit", "jarvis_admin", "tool:git.commit", false),
    )?);

    fs::remove_dir_all(&dir)?;
    Ok(())
}

/// Runtime context is type-checked against the deployed schema: a missing
/// or misspelled required attribute, an extra caller-supplied field, or a
/// wrong type must all fail closed instead of being silently accepted.
#[tokio::test]
async fn schema_rejects_nonconforming_runtime_context() -> Result<()> {
    let dir = temp_dir("schema-context");
    fs::write(dir.join("policies.cedar"), ADMIN_POLICY)?;
    fs::write(
        dir.join(CEDAR_SCHEMA_FILE),
        include_str!("../../../../infra/config/policy/cedar_schema.cedarschema"),
    )?;
    let engine = CedarEngine::new(&config_for(&dir)).await?;

    let valid = gateway_context("git.commit", "jarvis_admin", "tool:git.commit", false);
    assert!(engine.is_authorized("jarvis_admin", "execute", "tool:git.commit", &valid)?);

    let missing = json!({
        "tool": "git.commit",
        "principal": "jarvis_admin",
        "resource": "tool:git.commit",
    });
    let typo = json!({
        "tool": "git.commit",
        "principal": "jarvis_admin",
        "resource": "tool:git.commit",
        "requiresApproval": false,
    });
    let extra = json!({
        "tool": "git.commit",
        "principal": "jarvis_admin",
        "resource": "tool:git.commit",
        "requires_approval": false,
        "caller_role": "admin",
    });
    let wrong_type = json!({
        "tool": "git.commit",
        "principal": "jarvis_admin",
        "resource": "tool:git.commit",
        "requires_approval": "false",
    });
    for (label, context) in [
        ("missing requires_approval", &missing),
        ("misspelled requires_approval", &typo),
        ("extra caller-supplied field", &extra),
        ("wrong requires_approval type", &wrong_type),
    ] {
        let outcome = engine.is_authorized("jarvis_admin", "execute", "tool:git.commit", context);
        let denied = !matches!(&outcome, Ok(true));
        assert!(denied, "{label} must fail closed; got {outcome:?}");
    }

    fs::remove_dir_all(&dir)?;
    Ok(())
}

/// Without a deployed schema, the legacy unvalidated-context contract is
/// preserved. Installing one later is picked up by the management/reload
/// path without restarting, so the retained schema cannot drift from the
/// policies that were validated on disk.
#[tokio::test]
async fn no_schema_keeps_legacy_context_until_reload() -> Result<()> {
    let dir = temp_dir("no-schema-context");
    fs::write(dir.join("policies.cedar"), ADMIN_POLICY)?;
    let engine = CedarEngine::new(&config_for(&dir)).await?;

    assert!(engine.is_authorized("jarvis_admin", "execute", "tool:git.commit", &json!({}))?);
    assert!(engine.is_authorized(
        "jarvis_admin",
        "execute",
        "tool:git.commit",
        &json!({ "arbitrary_caller_key": "value" }),
    )?);

    fs::write(
        dir.join(CEDAR_SCHEMA_FILE),
        include_str!("../../../../infra/config/policy/cedar_schema.cedarschema"),
    )?;
    engine.reload_policies()?;
    let outcome = engine.is_authorized("jarvis_admin", "execute", "tool:git.commit", &json!({}));
    let denied = !matches!(&outcome, Ok(true));
    assert!(
        denied,
        "a schema added on disk must be synced by reload: {outcome:?}"
    );

    fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn shipped_policies_parse() {
    let text = include_str!("../../../../infra/config/policy/policies.cedar");
    let parsed = text.parse::<PolicySet>();
    assert!(
        parsed.is_ok(),
        "shipped policies.cedar must parse: {:?}",
        parsed.err().map(|err| err.to_string())
    );
}

#[test]
fn shipped_cedar_schema_parses() {
    let text = include_str!("../../../../infra/config/policy/cedar_schema.cedarschema");
    let parsed = parse_schema(text, Path::new("shipped cedar_schema.cedarschema"));
    assert!(
        parsed.is_ok(),
        "shipped cedar_schema.cedarschema must parse: {:?}",
        parsed.err().map(|err| err.to_string())
    );
}

/// The shipped policies must be well-typed against the shipped schema.
/// `CedarEngine::new` now runs this same check at startup, so this test
/// guards the shipped configuration against contract drift.
#[test]
fn shipped_policies_validate_against_shipped_schema() {
    let schema_text = include_str!("../../../../infra/config/policy/cedar_schema.cedarschema");
    let schema = parse_schema(schema_text, Path::new("shipped cedar_schema.cedarschema"))
        .expect("schema parses (covered by shipped_cedar_schema_parses)");
    let policies_text = include_str!("../../../../infra/config/policy/policies.cedar");
    let policies = policies_text
        .parse::<PolicySet>()
        .expect("policies parse (covered by shipped_policies_parse)");

    let result = validate_policies_against_schema(schema, &policies);
    assert!(
        result.is_ok(),
        "shipped policies must validate against the shipped schema: {:?}",
        result.err().map(|err| err.to_string())
    );
}

/// The Cedar management API must persist rules, refresh the in-memory
/// snapshot, and behave idempotently for duplicate add/remove.
#[tokio::test]
async fn cedar_add_and_remove_policy_round_trip() -> Result<()> {
    let dir = temp_dir("cedar-manage");
    let engine = CedarEngine::new(&config_for(&dir)).await?;
    let grant = r#"permit (principal == jarvis::Principal::"jarvis_user", action, resource);"#;

    assert!(!engine.is_authorized("jarvis_user", "execute", "tool:demo", &json!({}))?);
    assert!(engine.add_policy("grant_user", grant)?);
    assert!(engine.is_authorized("jarvis_user", "execute", "tool:demo", &json!({}))?);
    // Adding the same managed id twice must not report success.
    assert!(!engine.add_policy("grant_user", grant)?);

    // A fresh engine proves the rule was persisted to the policy directory.
    let reloaded = CedarEngine::new(&config_for(&dir)).await?;
    assert!(reloaded.is_authorized("jarvis_user", "execute", "tool:demo", &json!({}))?);

    assert!(reloaded.remove_policy("grant_user")?);
    assert!(!reloaded.is_authorized("jarvis_user", "execute", "tool:demo", &json!({}))?);
    // Removing a missing managed id must not report success.
    assert!(!reloaded.remove_policy("grant_user")?);

    let third = CedarEngine::new(&config_for(&dir)).await?;
    assert!(!third.is_authorized("jarvis_user", "execute", "tool:demo", &json!({}))?);

    fs::remove_dir_all(&dir)?;
    Ok(())
}

/// Management adds must pass the same strict schema gate as startup, and a
/// rejected add must not leave a policy file behind.
#[tokio::test]
async fn cedar_add_policy_rejects_schema_violation() -> Result<()> {
    let dir = temp_dir("cedar-manage-schema");
    fs::write(
        dir.join(CEDAR_SCHEMA_FILE),
        include_str!("../../../../infra/config/policy/cedar_schema.cedarschema"),
    )?;
    let engine = CedarEngine::new(&config_for(&dir)).await?;
    let invalid = r#"permit (principal == jarvis::Unknown::"ghost", action, resource);"#;

    assert!(engine.add_policy("bad", invalid).is_err());
    assert!(!dir.join("bad.cedar").exists());

    fs::remove_dir_all(&dir)?;
    Ok(())
}

/// Managed ids become file names; traversal attempts must be rejected.
#[tokio::test]
async fn cedar_add_policy_rejects_unsafe_id() -> Result<()> {
    let dir = temp_dir("cedar-manage-id");
    let engine = CedarEngine::new(&config_for(&dir)).await?;
    let grant = r#"permit (principal == jarvis::Principal::"jarvis_user", action, resource);"#;

    assert!(engine.add_policy("../escape", grant).is_err());
    assert_eq!(fs::read_dir(&dir)?.count(), 0);

    fs::remove_dir_all(&dir)?;
    Ok(())
}

fn casbin_files(label: &str) -> (PathBuf, PathBuf) {
    let dir = temp_dir(label);
    let model = dir.join("casbin_model.conf");
    fs::write(
        &model,
        include_str!("../../../../infra/config/policy/casbin_model.conf"),
    )
    .expect("write casbin model");
    (model, dir.join("casbin_policy.csv"))
}

fn path_string(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

#[tokio::test]
async fn casbin_add_and_remove_policy_round_trip() -> Result<()> {
    let (model, policy) = casbin_files("casbin-roundtrip");
    let enforcer = CasbinEnforcer::new(path_string(&model), path_string(&policy)).await?;

    assert!(!enforcer.enforce("alice", "execute", "tool:demo").await?);
    assert!(enforcer.add_policy("alice", "execute", "tool:demo").await?);
    assert!(enforcer.enforce("alice", "execute", "tool:demo").await?);
    // Adding the same rule twice must not report success.
    assert!(!enforcer.add_policy("alice", "execute", "tool:demo").await?);

    // A fresh enforcer reading the same files proves persistence.
    let reloaded = CasbinEnforcer::new(path_string(&model), path_string(&policy)).await?;
    assert!(reloaded.enforce("alice", "execute", "tool:demo").await?);

    assert!(
        reloaded
            .remove_policy("alice", "execute", "tool:demo")
            .await?
    );
    assert!(!reloaded.enforce("alice", "execute", "tool:demo").await?);
    // Removing a missing rule must not report success.
    assert!(
        !reloaded
            .remove_policy("alice", "execute", "tool:demo")
            .await?
    );

    let third = CasbinEnforcer::new(path_string(&model), path_string(&policy)).await?;
    assert!(!third.enforce("alice", "execute", "tool:demo").await?);

    fs::remove_dir_all(model.parent().expect("temp dir"))?;
    Ok(())
}

/// `PolicyEngine`'s public management facade must delegate to Casbin and
/// persist changes, without weakening the existing low-level round trip.
#[tokio::test]
async fn policy_engine_add_and_remove_policy_round_trip() -> Result<()> {
    let (model, policy) = casbin_files("engine-manage");
    let cedar_dir = temp_dir("engine-manage-cedar");
    let config = crate::config::PolicyConfig {
        cedar_policy_dir: path_string(&cedar_dir),
        casbin_model_path: path_string(&model),
        casbin_policy_path: path_string(&policy),
        kill_switch_admin_token: "test-admin-token".into(),
        ..Default::default()
    };
    let engine = crate::PolicyEngine::new(config.clone()).await?;
    let context = json!({});

    assert!(
        !engine
            .is_allowed("alice", "execute", "tool:demo", &context)
            .await?
    );
    assert!(engine.add_policy("alice", "execute", "tool:demo").await?);
    assert!(
        engine
            .is_allowed("alice", "execute", "tool:demo", &context)
            .await?
    );
    assert!(!engine.add_policy("alice", "execute", "tool:demo").await?);

    // A fresh engine reading the persisted CSV observes the same rule.
    let reloaded = crate::PolicyEngine::new(config).await?;
    assert!(
        reloaded
            .is_allowed("alice", "execute", "tool:demo", &context)
            .await?
    );

    assert!(
        reloaded
            .remove_policy("alice", "execute", "tool:demo")
            .await?
    );
    assert!(
        !reloaded
            .is_allowed("alice", "execute", "tool:demo", &context)
            .await?
    );
    assert!(
        !reloaded
            .remove_policy("alice", "execute", "tool:demo")
            .await?
    );

    fs::remove_dir_all(model.parent().expect("temp dir"))?;
    fs::remove_dir_all(&cedar_dir)?;
    Ok(())
}

#[tokio::test]
async fn casbin_creates_missing_policy_file() -> Result<()> {
    let (model, policy) = casbin_files("casbin-create");
    assert!(!policy.exists());

    let enforcer = CasbinEnforcer::new(path_string(&model), path_string(&policy)).await?;
    assert!(policy.exists());
    assert!(!enforcer.enforce("alice", "execute", "tool:demo").await?);

    fs::remove_dir_all(model.parent().expect("temp dir"))?;
    Ok(())
}

fn shipped_casbin_files(label: &str) -> (PathBuf, PathBuf) {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../infra/config/policy");
    let dir = temp_dir(label);
    let model = dir.join("casbin_model.conf");
    let policy = dir.join("casbin_policy.csv");
    fs::copy(source.join("casbin_model.conf"), &model).expect("copy casbin model");
    fs::copy(source.join("casbin_policy.csv"), &policy).expect("copy casbin policy");
    (model, policy)
}

#[tokio::test]
async fn shipped_casbin_policy_loads_and_enforces() -> Result<()> {
    let (model, policy) = shipped_casbin_files("casbin-shipped");
    let enforcer = CasbinEnforcer::new(path_string(&model), path_string(&policy)).await?;

    // Role assignments resolve through g(): jarvis -> agent -> exact tools.
    assert!(
        enforcer
            .enforce("jarvis", "execute", "tool:filesystem.read")
            .await?
    );
    assert!(
        enforcer
            .enforce("jarvis", "execute", "tool:web.search")
            .await?
    );
    assert!(
        enforcer
            .enforce("jarvis_user", "execute", "tool:filesystem.write")
            .await?
    );
    // The agent role must not inherit the user role's write access.
    assert!(
        !enforcer
            .enforce("jarvis", "execute", "tool:filesystem.write")
            .await?
    );
    assert!(
        !enforcer
            .enforce("unknown", "execute", "tool:filesystem.read")
            .await?
    );

    // The opencode principal carries a dedicated role mirroring the
    // `opencode` grants in mcp_allowlist.toml; the gateway exposes the
    // role to OpenCode over MCP.
    assert!(
        enforcer
            .enforce("opencode", "execute", "tool:filesystem.write")
            .await?
    );
    assert!(
        enforcer
            .enforce("opencode", "execute", "tool:shell.execute")
            .await?
    );
    assert!(
        !enforcer
            .enforce("opencode", "execute", "tool:homeassistant.call_service")
            .await?
    );
    assert!(
        !enforcer
            .enforce("opencode", "execute", "tool:android.send_notification")
            .await?
    );

    // Wildcards are effective through keyMatch: admin and system cover all.
    assert!(
        enforcer
            .enforce("jarvis_admin", "execute", "shell.execute")
            .await?
    );
    assert!(
        enforcer
            .enforce("jarvis_system", "execute", "anything:at.all")
            .await?
    );
    // The killswitch principal stays deny-by-default; the kill switch is
    // enforced out-of-band by the policy engine.
    assert!(
        !enforcer
            .enforce("jarvis_killswitch", "execute", "tool:filesystem.read")
            .await?
    );

    fs::remove_dir_all(model.parent().expect("temp dir"))?;
    Ok(())
}

/// Strings supplied by the caller are entity ids, never Cedar syntax: a
/// `"` in the principal, action or resource must still match a permit that
/// names the same id.
#[tokio::test]
async fn entity_ids_accept_quotes_in_every_component() -> Result<()> {
    let dir = temp_dir("uid-quotes");
    fs::write(
        dir.join("policies.cedar"),
        r#"permit (
principal == jarvis::Principal::"weird\"principal",
action == jarvis::Action::"exe\"cute",
resource == jarvis::Resource::"tool:quote\"d"
);
"#,
    )?;

    let engine = CedarEngine::new(&config_for(&dir)).await?;
    assert!(engine.is_authorized(
        r#"weird"principal"#,
        r#"exe"cute"#,
        r#"tool:quote"d"#,
        &json!({}),
    )?);
    // The quote is part of the id, so the truncated form is a different
    // entity and must not match.
    assert!(!engine.is_authorized("weird", "execute", r#"tool:quote"d"#, &json!({}))?);

    fs::remove_dir_all(&dir)?;
    Ok(())
}

/// Backslashes and `\u{...}`-shaped text are data too: they must denote the
/// same entity id as the raw string, not be decoded as escapes.
#[tokio::test]
async fn entity_ids_treat_escape_sequences_as_data() -> Result<()> {
    let dir = temp_dir("uid-escapes");
    fs::write(
        dir.join("policies.cedar"),
        r#"permit (principal == jarvis::Principal::"back\\slash", action, resource);
permit (principal == jarvis::Principal::"\\u{62}", action, resource);
"#,
    )?;

    let engine = CedarEngine::new(&config_for(&dir)).await?;
    assert!(engine.is_authorized(r"back\slash", "execute", "tool:demo", &json!({}))?);
    assert!(engine.is_authorized(r"\u{62}", "execute", "tool:demo", &json!({}))?);
    // Neither the decoded nor the unescaped form is the same entity.
    assert!(!engine.is_authorized("b", "execute", "tool:demo", &json!({}))?);
    assert!(!engine.is_authorized("backslash", "execute", "tool:demo", &json!({}))?);

    fs::remove_dir_all(&dir)?;
    Ok(())
}

fn forbid_policy(resource_id: &str) -> String {
    format!(
        "forbid (principal, action, resource) when {{ resource == jarvis::Resource::\"{resource_id}\" }};"
    )
}

/// Engine backed by the shipped Casbin model/policy (so the RBAC fast path
/// grants `jarvis` the agent tools) and a caller-supplied Cedar directory.
async fn engine_with_cedar(
    label: &str,
    cedar_sources: &[(&str, &str)],
) -> Result<(crate::PolicyEngine, PathBuf)> {
    let (model, policy) = casbin_files(label);
    let shipped = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../infra/config/policy");
    fs::copy(shipped.join("casbin_policy.csv"), &policy)?;
    let root = model.parent().expect("temp dir").to_path_buf();
    let cedar_dir = root.join("cedar");
    fs::create_dir_all(&cedar_dir)?;
    for (name, text) in cedar_sources {
        fs::write(cedar_dir.join(name), text)?;
    }
    let config = crate::config::PolicyConfig {
        cedar_policy_dir: path_string(&cedar_dir),
        casbin_model_path: path_string(&model),
        casbin_policy_path: path_string(&policy),
        kill_switch_admin_token: "test-admin-token".into(),
        ..Default::default()
    };
    Ok((crate::PolicyEngine::new(config).await?, root))
}

/// A Cedar `forbid` is deny-overrides: it must override the Casbin allow
/// that the fast path would otherwise return.
#[tokio::test]
async fn cedar_forbid_overrides_casbin_allow() -> Result<()> {
    let forbid = forbid_policy("tool:filesystem.read");
    let (engine, root) = engine_with_cedar(
        "forbid-override",
        &[
            ("policies.cedar", ADMIN_POLICY),
            ("forbid_read.cedar", forbid.as_str()),
        ],
    )
    .await?;
    let context = json!({});

    assert!(
        !engine
            .is_allowed("jarvis", "execute", "tool:filesystem.read", &context)
            .await?
    );
    let outcome = engine
        .check_with_reason("jarvis", "execute", "tool:filesystem.read", &context)
        .await;
    assert!(!outcome.allowed);
    assert_eq!(outcome.reason, "cedar_forbid_denied");

    fs::remove_dir_all(&root)?;
    Ok(())
}

/// A `forbid` that does not match the request only produces the implicit
/// deny of the ABAC path, so the Casbin allow must survive it.
#[tokio::test]
async fn cedar_forbid_leaves_unmatched_casbin_allow_alone() -> Result<()> {
    let forbid = forbid_policy("tool:blocked.only");
    let (engine, root) = engine_with_cedar(
        "forbid-unmatched",
        &[
            ("policies.cedar", ADMIN_POLICY),
            ("forbid_blocked.cedar", forbid.as_str()),
        ],
    )
    .await?;
    let context = json!({});

    assert!(
        engine
            .is_allowed("jarvis", "execute", "tool:filesystem.read", &context)
            .await?
    );
    let outcome = engine
        .check_with_reason("jarvis", "execute", "tool:filesystem.read", &context)
        .await;
    assert!(outcome.allowed);
    assert_eq!(outcome.reason, "allowed");

    fs::remove_dir_all(&root)?;
    Ok(())
}

/// With no `forbid` in the loaded set the gate is skipped entirely, so the
/// RBAC fast path keeps its original behavior and latency.
#[tokio::test]
async fn casbin_allow_is_unchanged_without_any_forbid() -> Result<()> {
    let (engine, root) =
        engine_with_cedar("no-forbid", &[("policies.cedar", ADMIN_POLICY)]).await?;
    let context = json!({});

    assert!(
        engine
            .is_allowed("jarvis", "execute", "tool:filesystem.read", &context)
            .await?
    );
    let outcome = engine
        .check_with_reason("jarvis", "execute", "tool:filesystem.read", &context)
        .await;
    assert!(outcome.allowed);
    assert_eq!(outcome.reason, "allowed");

    fs::remove_dir_all(&root)?;
    Ok(())
}

/// The gate is schema-independent: the event router's `auto_respond` is
/// not a declared action, and a schema-bound context would turn its
/// Casbin allow into an evaluation error.
#[tokio::test]
async fn forbid_gate_does_not_reject_actions_outside_the_schema() -> Result<()> {
    let forbid = forbid_policy("tool:blocked.only");
    let (engine, root) = engine_with_cedar(
        "forbid-schema-auto-respond",
        &[
            ("policies.cedar", ADMIN_POLICY),
            ("forbid_blocked.cedar", forbid.as_str()),
            (
                CEDAR_SCHEMA_FILE,
                include_str!("../../../../infra/config/policy/cedar_schema.cedarschema"),
            ),
        ],
    )
    .await?;

    let outcome = engine
        .check_with_reason("jarvis", "auto_respond", "event:state_changed", &json!({}))
        .await;
    assert!(
        outcome.allowed,
        "the event auto-response path must not be denied by the forbid gate"
    );
    assert_eq!(outcome.reason, "allowed");

    fs::remove_dir_all(&root)?;
    Ok(())
}

/// An unestablished gate is a deny, never an allow: the RBAC grant cannot
/// be trusted when the `forbid` check itself fails.
#[tokio::test]
async fn forbid_gate_fails_closed_on_evaluation_error() -> Result<()> {
    let forbid = forbid_policy("tool:blocked.only");
    let (engine, root) = engine_with_cedar(
        "forbid-error",
        &[
            ("policies.cedar", ADMIN_POLICY),
            ("forbid_blocked.cedar", forbid.as_str()),
        ],
    )
    .await?;
    // A JSON array cannot become a Cedar context.
    let context = json!(["not", "a", "record"]);

    assert!(
        !engine
            .is_allowed("jarvis", "execute", "tool:filesystem.read", &context)
            .await?
    );
    let outcome = engine
        .check_with_reason("jarvis", "execute", "tool:filesystem.read", &context)
        .await;
    assert!(!outcome.allowed);
    assert_eq!(outcome.reason, "evaluation_error");

    fs::remove_dir_all(&root)?;
    Ok(())
}

/// Cedar has no float and no null. The gate keeps every representable
/// value and drops exactly the unrepresentable ones, so the shape Cedar
/// sees is a strict subset of the caller's context.
#[test]
fn cedar_context_drops_only_floats_and_nulls() {
    let normalized = cedar_context_value(&json!({
        "integer": 1,
        "truthy": true,
        "text": "x",
        "list": [1, 2.5, null, "y"],
        "nested": {"keep": 2, "drop": 3.5, "nil": null},
        "drop": 0.87,
        "nil": null,
    }))
    .expect("a record is representable");

    assert_eq!(
        normalized,
        json!({
            "integer": 1,
            "truthy": true,
            "text": "x",
            "list": [1, "y"],
            "nested": {"keep": 2},
        })
    );
    assert!(cedar_context_value(&json!(0.87)).is_none());
    assert!(cedar_context_value(&json!(null)).is_none());
}

/// The event router sends `score: f32` (and optional nulls) with
/// `auto_respond`. A live `forbid` must not turn that into an evaluation
/// error that stops event delivery: the gate drops the values Cedar cannot
/// represent and the unrelated `forbid` simply does not match.
#[tokio::test]
async fn forbid_gate_accepts_float_and_null_context() -> Result<()> {
    let forbid = forbid_policy("tool:blocked.only");
    let (engine, root) = engine_with_cedar(
        "forbid-float",
        &[
            ("policies.cedar", ADMIN_POLICY),
            ("forbid_blocked.cedar", forbid.as_str()),
        ],
    )
    .await?;
    let context = json!({
        "memories": [{"score": 0.87, "label": "recent"}],
        "tool": "event.auto_respond",
        "optional": null,
    });

    let outcome = engine
        .check_with_reason("jarvis", "auto_respond", "event:state_changed", &context)
        .await;
    assert!(
        outcome.allowed,
        "a float must not deny the event auto-response path"
    );
    assert_eq!(outcome.reason, "allowed");
    assert!(!engine.cedar_engine.forbid_denies(
        "jarvis",
        "auto_respond",
        "event:state_changed",
        &context
    )?);

    fs::remove_dir_all(&root)?;
    Ok(())
}

/// A `forbid` that reads an attribute the gate had to drop cannot be
/// established, so it fails closed instead of silently not matching.
#[tokio::test]
async fn forbid_gate_fails_closed_when_a_forbid_needs_a_dropped_float() -> Result<()> {
    let forbid = "forbid (principal, action, resource) when { context.score > 0 };";
    let (engine, root) = engine_with_cedar(
        "forbid-float-ref",
        &[
            ("policies.cedar", ADMIN_POLICY),
            ("forbid_score.cedar", forbid),
        ],
    )
    .await?;
    let context = json!({"score": 0.87});

    let outcome = engine
        .check_with_reason("jarvis", "execute", "tool:filesystem.read", &context)
        .await;
    assert!(
        !outcome.allowed,
        "an unestablished forbid must deny the Casbin allow"
    );
    assert_eq!(outcome.reason, "cedar_forbid_denied");

    fs::remove_dir_all(&root)?;
    Ok(())
}

/// The gate evaluates the `forbid`-only projection, so a broken `permit`
/// condition cannot be mistaken for a deny.
#[tokio::test]
async fn unrelated_permit_error_does_not_reach_the_gate() -> Result<()> {
    let broken_permit = "permit (principal, action, resource) when { context.absent == 1 };";
    let forbid = forbid_policy("tool:blocked.only");
    let (engine, root) = engine_with_cedar(
        "permit-error",
        &[
            ("policies.cedar", ADMIN_POLICY),
            ("permit_broken.cedar", broken_permit),
            ("forbid_blocked.cedar", forbid.as_str()),
        ],
    )
    .await?;

    let outcome = engine
        .check_with_reason("jarvis", "execute", "tool:filesystem.read", &json!({}))
        .await;
    assert!(
        outcome.allowed,
        "a permit evaluation error is not a forbid match"
    );
    assert_eq!(outcome.reason, "allowed");
    assert!(!engine.cedar_engine.forbid_denies(
        "jarvis",
        "execute",
        "tool:filesystem.read",
        &json!({})
    )?);

    fs::remove_dir_all(&root)?;
    Ok(())
}

/// Deny-overrides on the ABAC path: when a `forbid` condition errors, the
/// authorizer reports `Allow` (the permit matched) plus an error that
/// `diagnostics().errors()` would otherwise be ignored for. That error is
/// forbid-origin, so the request must be denied.
#[tokio::test]
async fn abac_denies_when_a_forbid_condition_errors() -> Result<()> {
    let stranger_permit =
        r#"permit (principal == jarvis::Principal::"stranger", action, resource);"#;
    let broken_forbid = "forbid (principal, action, resource) when { context.absent == 1 };";

    // Control: with the broken `forbid` absent, the permit alone allows.
    let control_dir = temp_dir("abac-forbid-error-control");
    fs::write(control_dir.join("policies.cedar"), stranger_permit)?;
    let control = CedarEngine::new(&config_for(&control_dir)).await?;
    assert!(control.is_authorized("stranger", "execute", "tool:filesystem.read", &json!({}))?);
    fs::remove_dir_all(&control_dir)?;

    let dir = temp_dir("abac-forbid-error");
    fs::write(dir.join("policies.cedar"), stranger_permit)?;
    fs::write(dir.join("forbid_broken.cedar"), broken_forbid)?;
    let engine = CedarEngine::new(&config_for(&dir)).await?;
    assert!(
        !engine.is_authorized("stranger", "execute", "tool:filesystem.read", &json!({}))?,
        "a forbid that fails to evaluate must still override the permit"
    );

    fs::remove_dir_all(&dir)?;
    Ok(())
}

/// The deny-overrides gate must track every load path: a reload that adds
/// the only `forbid` must arm it, and a reload that removes it must return
/// the engine to the fast path.
#[tokio::test]
async fn forbid_flag_tracks_reloads() -> Result<()> {
    let dir = temp_dir("forbid-flag");
    fs::write(dir.join("policies.cedar"), ADMIN_POLICY)?;
    let engine = CedarEngine::new(&config_for(&dir)).await?;
    assert!(!engine.has_forbid());
    assert!(!engine.forbid_denies("jarvis", "read", "tool:blocked.only", &json!({}))?);

    fs::write(dir.join("forbid.cedar"), forbid_policy("tool:blocked.only"))?;
    engine.reload_policies()?;
    assert!(engine.has_forbid());
    assert!(engine.forbid_denies("jarvis", "read", "tool:blocked.only", &json!({}))?);

    fs::remove_file(dir.join("forbid.cedar"))?;
    engine.reload_policies()?;
    assert!(!engine.has_forbid());
    assert!(
        !engine.forbid_denies("jarvis", "read", "tool:blocked.only", &json!({}))?,
        "removing the only forbid must restore the fast path"
    );

    fs::remove_dir_all(&dir)?;
    Ok(())
}
