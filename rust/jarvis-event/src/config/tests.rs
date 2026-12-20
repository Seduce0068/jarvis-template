use super::*;
use figment::providers::Serialized;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// pid + counter keeps temp config files of concurrent cargo test
/// processes apart; the in-process token lock alone cannot do that.
fn unique_temp_file(tag: &str) -> std::path::PathBuf {
    let n = TEST_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "jarvis-event-{tag}-{}-{n}.toml",
        std::process::id()
    ))
}

/// A config identical to a legacy deployment: no `admin_token` key at all.
const LEGACY_TOML: &str = r#"
grpc_addr = "127.0.0.1:50053"
http_addr = "127.0.0.1:8083"
webhook_addr = "127.0.0.1:8085"
ha_url = "http://homeassistant.local:8123"
android_mcp_url = "http://127.0.0.1:8765"
opencode_url = "http://127.0.0.1:49374"
opencode_location = "/home/jarvis/repos"
policy_grpc_addr = "http://127.0.0.1:50051"
"#;

#[test]
fn legacy_config_without_admin_token_stays_open() {
    let config: EventConfig = Figment::from(Toml::string(LEGACY_TOML))
        .extract()
        .expect("legacy config parses");
    assert!(config.admin_token.is_none());
    assert!(config.admin_token().is_none());
    assert!(EventConfig::default().admin_token.is_none());
}

/// Fail-closed regression: a set-but-blank token must never silently
/// collapse to the unauthenticated path. Both the legacy unset case and a
/// real secret must still validate.
#[test]
fn admin_token_from_toml_and_blank_value_is_rejected() {
    let with_token = format!("{LEGACY_TOML}\nadmin_token = \"event-secret\"\n");
    let config: EventConfig = Figment::from(Toml::string(&with_token))
        .extract()
        .expect("config with token parses");
    assert_eq!(config.admin_token(), Some("event-secret"));
    assert!(config.validate_admin_token().is_ok());

    let blank = format!("{LEGACY_TOML}\nadmin_token = \"  \"\n");
    let config: EventConfig = Figment::from(Toml::string(&blank))
        .extract()
        .expect("blank token parses");
    let message = config
        .validate_admin_token()
        .expect_err("blank configured token must be rejected")
        .to_string();
    assert!(
        message.contains("admin_token is set but blank"),
        "{message}"
    );
}

/// `None` (unset) remains the legacy unauthenticated compatibility case;
/// a real secret is accepted. Only a present-but-blank value is an error.
#[test]
fn validate_admin_token_accepts_unset_and_non_blank() {
    assert!(EventConfig::default().validate_admin_token().is_ok());
    let config = EventConfig {
        admin_token: Some("event-secret".to_owned()),
        ..Default::default()
    };
    assert!(config.validate_admin_token().is_ok());
}

/// Empty, ASCII whitespace and visually distinct Unicode whitespace are
/// all blank after `trim()` and must abort startup. The fixed error text
/// interpolates no configuration value, so a non-breaking-space token
/// cannot be echoed back into startup logs.
#[test]
fn validate_admin_token_rejects_blank_and_never_echoes_value() {
    for token in ["", "   ", "\t\n", "\u{00a0}\u{00a0}"] {
        let config = EventConfig {
            admin_token: Some(token.to_owned()),
            ..Default::default()
        };
        let message = config
            .validate_admin_token()
            .expect_err("blank configured token must be rejected")
            .to_string();
        assert!(
            message.contains("admin_token is set but blank"),
            "{message}"
        );
    }
    let config = EventConfig {
        admin_token: Some("\u{00a0}\u{00a0}".to_owned()),
        ..Default::default()
    };
    let message = config
        .validate_admin_token()
        .expect_err("blank configured token must be rejected")
        .to_string();
    assert!(!message.contains('\u{00a0}'), "{message}");
}

/// The real startup path must enforce the guard, not just a direct helper
/// call. An empty override provider is used so no ambient
/// `JARVIS_EVENT_ADMIN_TOKEN` can mask the TOML value under test.
#[test]
fn load_from_path_rejects_blank_admin_token() {
    let toml = format!("{LEGACY_TOML}\nadmin_token = \"   \"\n");
    let path = std::env::temp_dir().join("jarvis-event-blank-admin-token.toml");
    std::fs::write(&path, &toml).expect("write temp config");
    let path_str = path.to_str().expect("utf8 temp path");
    let error = EventConfig::load_from_path_with(path_str, Figment::new())
        .expect_err("blank configured token must abort startup");
    assert!(
        error.to_string().contains("admin_token is set but blank"),
        "{error}"
    );
    std::fs::remove_file(&path).expect("clean temp config");
}

/// `JARVIS_EVENT_ADMIN_TOKEN` becomes `admin_token` through the same
/// `Env::prefixed("JARVIS_EVENT_")` chain used by `load()`. No OS env var
/// is mutated; the env-style key is merged as a figment value.
#[test]
fn admin_token_env_key_maps_to_field() {
    const KEY: &str = "JARVIS_EVENT_ADMIN_TOKEN";
    let field = KEY
        .strip_prefix(ENV_PREFIX)
        .expect("key uses the event env prefix")
        .to_ascii_lowercase();
    assert_eq!(field, "admin_token");

    let config: EventConfig = Figment::from(Toml::string(LEGACY_TOML))
        .merge(Serialized::default(field.as_str(), "env-secret"))
        .extract()
        .expect("env-style key merges into the admin token field");
    assert_eq!(config.admin_token(), Some("env-secret"));
}

#[test]
fn debug_output_never_contains_the_admin_token() {
    let config = EventConfig {
        admin_token: Some("super-secret".into()),
        ..Default::default()
    };
    let rendered = format!("{config:?}");
    assert!(!rendered.contains("super-secret"));
}

#[test]
fn token_matches_enforces_exact_value_and_keeps_legacy_open_path() {
    assert!(token_matches(None, None), "no configured token stays open");
    assert!(token_matches(None, Some("anything")));
    assert!(token_matches(Some("  "), None), "blank config stays open");
    assert!(!token_matches(Some("secret"), None));
    assert!(token_matches(Some("secret"), Some("secret")));
    assert!(!token_matches(Some("secret"), Some("secreT")));
    assert!(!token_matches(Some("secret"), Some("secret-extra")));
    assert!(!token_matches(Some("secret"), Some("")));
}

/// Serializes the two tests that reset the process-wide token snapshot.
static TOKEN_SNAPSHOT_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// A second publish is ignored: `load()` can run more than once, and the
/// first merged value is the one the HTTP/gRPC transports must use.
#[test]
fn ingress_token_snapshot_is_first_wins() {
    let _guard = match TOKEN_SNAPSHOT_TEST_LOCK.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    reset_admin_token_for_test();
    publish_admin_token(Some("first-secret".into()));
    publish_admin_token(Some("second-secret".into()));
    assert_eq!(ingress_admin_token().as_deref(), Some("first-secret"));
    reset_admin_token_for_test();
}

/// One-shot check of the real `load_from_path` publish route with TOML as
/// the sole authority: no env provider is injected, so the token can only
/// come from `Toml::file(path)`. Both the parsed config and the value
/// published to ingress are asserted, so dropping the TOML merge (or
/// relying on `ingress_admin_token()`'s env fallback) fails this test.
/// First-wins itself is covered by the test above.
#[test]
fn load_from_path_publishes_admin_token_from_toml() {
    let _guard = match TOKEN_SNAPSHOT_TEST_LOCK.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    reset_admin_token_for_test();

    let toml = format!("{LEGACY_TOML}\nadmin_token = \"from-toml\"\n");
    let path = unique_temp_file("i81d-admin-token-file");
    std::fs::write(&path, &toml).expect("write temp config");
    let path_str = path.to_str().expect("utf8 temp path");
    let overrides = Figment::new();
    let config = EventConfig::load_from_path_with(path_str, overrides).expect("config loads");
    assert_eq!(config.admin_token(), Some("from-toml"));
    assert_eq!(ingress_admin_token().as_deref(), Some("from-toml"));

    std::fs::remove_file(&path).expect("clean temp config");
    reset_admin_token_for_test();
}

/// Env-override path, kept separate from the TOML-authority test above: a
/// different value supplied through the override provider replaces the
/// file's token and is the one published to ingress. The snapshot is reset
/// first, so the ingress assertion cannot pass via `ingress_admin_token()`'s
/// env fallback (the "early return" on env presence). `Serialized` is
/// merged after the env provider so ambient CI vars cannot decide the
/// outcome.
#[test]
fn load_from_path_env_override_publishes_admin_token() {
    let _guard = match TOKEN_SNAPSHOT_TEST_LOCK.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    reset_admin_token_for_test();

    let toml = format!("{LEGACY_TOML}\nadmin_token = \"from-toml\"\n");
    let path = unique_temp_file("i81d-admin-token-env");
    std::fs::write(&path, &toml).expect("write temp config");
    let path_str = path.to_str().expect("utf8 temp path");
    let overrides = Figment::from(Env::prefixed(ENV_PREFIX).ignore(&["config_path"]))
        .merge(Serialized::default("admin_token", "from-env"));
    let config = EventConfig::load_from_path_with(path_str, overrides).expect("config loads");
    assert_eq!(config.admin_token(), Some("from-env"));
    assert_eq!(ingress_admin_token().as_deref(), Some("from-env"));

    std::fs::remove_file(&path).expect("clean temp config");
    reset_admin_token_for_test();
}

/// I31-B: a legacy deployment with no new keys keeps the in-process route
/// and the canonical sidecar endpoint; no opt-in flag is implicitly on.
#[test]
fn default_context_mode_is_in_process() {
    let default = EventConfig::default();
    assert_eq!(default.context_mode, ContextMode::InProcess);
    assert_eq!(default.context_grpc_addr, "http://127.0.0.1:50054");

    let legacy: EventConfig = Figment::from(Toml::string(LEGACY_TOML))
        .extract()
        .expect("legacy config without context keys parses");
    assert_eq!(legacy.context_mode, ContextMode::InProcess);
    assert_eq!(legacy.context_grpc_addr, "http://127.0.0.1:50054");
    assert!(legacy.context_grpc_token().is_none());
}

/// I31-B: the `grpc` mode and sidecar settings parse from TOML.
#[test]
fn context_grpc_mode_and_settings_from_toml() {
    let toml = format!(
        "{LEGACY_TOML}\ncontext_mode = \"grpc\"\n\
         context_grpc_addr = \"http://127.0.0.1:50055\"\n\
         context_grpc_token = \"ctx-secret\"\n"
    );
    let config: EventConfig = Figment::from(Toml::string(&toml))
        .extract()
        .expect("context grpc config parses");
    assert_eq!(config.context_mode, ContextMode::Grpc);
    assert_eq!(config.context_grpc_addr, "http://127.0.0.1:50055");
    assert_eq!(config.context_grpc_token(), Some("ctx-secret"));
}

/// I31-B: the figment `JARVIS_EVENT_` prefix maps the new keys to the same
/// flat snake_case fields (no OS env mutation, same chain as `load()`).
#[test]
fn context_grpc_env_keys_map_to_fields() {
    let config: EventConfig = Figment::from(Toml::string(LEGACY_TOML))
        .merge(Serialized::default("context_mode", "grpc"))
        .merge(Serialized::default(
            "context_grpc_addr",
            "http://127.0.0.1:50056",
        ))
        .merge(Serialized::default("context_grpc_token", "env-ctx-secret"))
        .extract()
        .expect("env-style context keys merge");
    assert_eq!(config.context_mode, ContextMode::Grpc);
    assert_eq!(config.context_grpc_addr, "http://127.0.0.1:50056");
    assert_eq!(config.context_grpc_token(), Some("env-ctx-secret"));
}

#[test]
fn blank_context_grpc_token_is_treated_as_unset() {
    let toml = format!("{LEGACY_TOML}\ncontext_grpc_token = \"  \"\n");
    let config: EventConfig = Figment::from(Toml::string(&toml))
        .extract()
        .expect("blank token parses");
    assert!(config.context_grpc_token().is_none());
}

#[test]
fn debug_output_never_contains_the_context_grpc_token() {
    let config = EventConfig {
        context_grpc_token: Some("ctx-top-secret".into()),
        ..Default::default()
    };
    let rendered = format!("{config:?}");
    assert!(!rendered.contains("ctx-top-secret"));
    assert!(rendered.contains("context_grpc_token: \"<redacted>\""));
}

/// The service must find its config regardless of the launch directory;
/// the former `config/event.toml` was CWD-relative.
#[test]
fn default_config_path_is_absolute() {
    use std::path::Path;
    assert!(Path::new(DEFAULT_CONFIG_PATH).is_absolute());
    assert_eq!(DEFAULT_CONFIG_PATH, "/etc/jarvis/event.toml");
}

#[test]
fn config_path_override_is_honoured() {
    const OVERRIDE: &str = "/tmp/jarvis-event-custom.toml";
    assert_eq!(resolve_config_path(Some(OVERRIDE.into())), OVERRIDE);
    assert_eq!(resolve_config_path(None), DEFAULT_CONFIG_PATH);
    assert_eq!(resolve_config_path(Some("   ".into())), DEFAULT_CONFIG_PATH);
    assert_eq!(
        resolve_config_path(Some(String::new())),
        DEFAULT_CONFIG_PATH
    );
}

/// The override variable shares the event env prefix, so verify it maps
/// to the `config_path` key that `load_from_path` filters out.
#[test]
fn config_path_env_name_matches_prefix() {
    let field = CONFIG_PATH_ENV
        .strip_prefix(ENV_PREFIX)
        .expect("override variable uses the event env prefix")
        .to_ascii_lowercase();
    assert_eq!(field, "config_path");
}

/// I100-B: the env key must live on the config side and map to the same
/// flat `opencode_url` field figment merges, so transport has no reason
/// to read the variable directly.
#[test]
fn opencode_url_env_key_maps_to_field() {
    let field = OPENCODE_URL_ENV_KEY
        .strip_prefix(ENV_PREFIX)
        .expect("override variable uses the event env prefix")
        .to_ascii_lowercase();
    assert_eq!(field, "opencode_url");
}

/// I100-B: the public getter returns the figment-resolved value for both a
/// non-default TOML URL and an env-style override, while a legacy config
/// without a custom URL keeps the shipped default.
#[test]
fn opencode_url_getter_reflects_toml_and_env_override() {
    const TOML_URL: &str = "http://toml-opencode:9101";
    const ENV_URL: &str = "http://env-opencode:9102";
    // Replace only the `opencode_url` line; `android_mcp_url` happens to
    // share the default value but must stay untouched.
    let toml = LEGACY_TOML.replace(
        "opencode_url = \"http://127.0.0.1:49374\"",
        &format!("opencode_url = \"{TOML_URL}\""),
    );

    let from_toml: EventConfig = Figment::from(Toml::string(&toml))
        .extract()
        .expect("TOML opencode url parses");
    assert_eq!(from_toml.opencode_url(), TOML_URL);

    let from_env: EventConfig = Figment::from(Toml::string(&toml))
        .merge(Serialized::default("opencode_url", ENV_URL))
        .extract()
        .expect("env-style opencode url override merges");
    assert_eq!(from_env.opencode_url(), ENV_URL);

    let legacy: EventConfig = Figment::from(Toml::string(LEGACY_TOML))
        .extract()
        .expect("legacy config parses");
    assert_eq!(legacy.opencode_url(), EventConfig::default().opencode_url());
}

/// I100-B regression: the URL the transport probes must equal the value
/// resolved from TOML at load time. Before the fix `http.rs` ignored this
/// value and probed env/default, so a non-default TOML URL was lost.
#[test]
fn load_from_path_publishes_toml_opencode_url_to_transport() {
    let _guard = match TOKEN_SNAPSHOT_TEST_LOCK.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    reset_opencode_url_for_test();

    const URL: &str = "http://toml-opencode:9101";
    let toml = LEGACY_TOML.replace(
        "opencode_url = \"http://127.0.0.1:49374\"",
        &format!("opencode_url = \"{URL}\""),
    );
    let path = unique_temp_file("i100b-opencode-toml");
    std::fs::write(&path, &toml).expect("write temp config");
    let path_str = path.to_str().expect("utf8 temp path");

    let config = EventConfig::load_from_path_with(path_str, Figment::new()).expect("config loads");
    assert_eq!(config.opencode_url(), URL);
    assert_eq!(
        opencode_probe_url(),
        URL,
        "transport must probe the TOML URL"
    );

    std::fs::remove_file(&path).expect("clean temp config");
    reset_opencode_url_for_test();
}

/// I100-B regression: an env-style override replaces the TOML URL and the
/// value published to the transport matches it exactly. The snapshot is
/// reset first, so the assertion cannot pass via the fallback env/default
/// path; `Serialized` is merged after the env provider so ambient CI vars
/// cannot decide the outcome.
#[test]
fn load_from_path_env_override_publishes_opencode_url_to_transport() {
    let _guard = match TOKEN_SNAPSHOT_TEST_LOCK.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    reset_opencode_url_for_test();

    const TOML_URL: &str = "http://toml-opencode:9101";
    const ENV_URL: &str = "http://env-opencode:9102";
    let toml = LEGACY_TOML.replace(
        "opencode_url = \"http://127.0.0.1:49374\"",
        &format!("opencode_url = \"{TOML_URL}\""),
    );
    let path = unique_temp_file("i100b-opencode-env");
    std::fs::write(&path, &toml).expect("write temp config");
    let path_str = path.to_str().expect("utf8 temp path");

    let overrides = Figment::from(Env::prefixed(ENV_PREFIX).ignore(&["config_path"]))
        .merge(Serialized::default("opencode_url", ENV_URL))
        .merge(Serialized::default("admin_token", "i100b-token"));
    let config = EventConfig::load_from_path_with(path_str, overrides).expect("config loads");
    assert_eq!(config.opencode_url(), ENV_URL);
    assert_eq!(
        opencode_probe_url(),
        ENV_URL,
        "transport must probe the env URL"
    );

    std::fs::remove_file(&path).expect("clean temp config");
    reset_opencode_url_for_test();
}

/// I105-B: a one-character typo of the ingress-token key must abort
/// startup instead of being silently ignored (which would leave the
/// unauthenticated legacy path in place). This crate has no `require_*`
/// boolean guard; `admin_token` is its opt-in security boundary.
#[test]
fn typo_guard_key_is_rejected_at_startup() {
    let toml = format!("{LEGACY_TOML}\nadmin_tokn = \"guard-secret\"\n");
    let path = unique_temp_file("i105b-typo-guard");
    std::fs::write(&path, &toml).expect("write temp config");
    let loaded =
        EventConfig::load_from_path_with(path.to_str().expect("utf8 temp path"), Figment::new());
    let error = loaded.expect_err("unknown guard key must abort startup");
    assert!(
        error.to_string().contains("admin_tokn"),
        "error must name the mistyped key: {error}"
    );
    std::fs::remove_file(&path).expect("clean temp config");
}

/// Issue #6: the 8085 webhook credentials parse from TOML like the ingress
/// token, and a legacy config without them stays valid (the gate, not the
/// parser, decides what "unset" means).
#[test]
fn webhook_credentials_parse_from_toml_and_legacy_stays_unset() {
    let legacy: EventConfig = Figment::from(Toml::string(LEGACY_TOML))
        .extract()
        .expect("legacy config parses");
    assert!(legacy.webhook_token().is_none());
    assert!(legacy.webhook_signing_secret().is_none());
    assert!(legacy.validate_webhook_auth().is_ok());

    let toml = format!(
        "{LEGACY_TOML}\nwebhook_token = \"  hook-token  \"\n\
         webhook_signing_secret = \" sign-secret \"\n"
    );
    let config: EventConfig = Figment::from(Toml::string(&toml))
        .extract()
        .expect("config with webhook credentials parses");
    assert_eq!(config.webhook_token(), Some("hook-token"));
    assert_eq!(config.webhook_signing_secret(), Some("sign-secret"));
    assert!(config.validate_webhook_auth().is_ok());
}

/// A set-but-blank webhook value must abort startup instead of silently
/// removing one authentication factor. The error names only the key.
#[test]
fn blank_webhook_credentials_are_rejected_without_echoing_the_value() {
    for (key, config) in [
        (
            "webhook_token",
            EventConfig {
                webhook_token: Some("  ".to_owned()),
                ..Default::default()
            },
        ),
        (
            "webhook_signing_secret",
            EventConfig {
                webhook_signing_secret: Some("\u{00a0}".to_owned()),
                ..Default::default()
            },
        ),
    ] {
        let message = config
            .validate_webhook_auth()
            .expect_err("blank configured webhook credential must be rejected")
            .to_string();
        assert!(message.contains(key), "{message}");
        assert!(message.contains("is set but blank"), "{message}");
        assert!(!message.contains('\u{00a0}'), "{message}");
    }
}

/// The webhook keys use the same flat snake_case mapping as the ingress
/// token (no figment `Env` split), so `JARVIS_EVENT_WEBHOOK_*` lands on the
/// fields the gate reads.
#[test]
fn webhook_env_keys_map_to_fields() {
    for (key, field) in [
        (WEBHOOK_TOKEN_ENV_KEY, "webhook_token"),
        (WEBHOOK_SIGNING_SECRET_ENV_KEY, "webhook_signing_secret"),
    ] {
        assert_eq!(
            key.strip_prefix(ENV_PREFIX)
                .expect("key uses the event env prefix")
                .to_ascii_lowercase(),
            field
        );
    }

    let config: EventConfig = Figment::from(Toml::string(LEGACY_TOML))
        .merge(Serialized::default("webhook_token", "env-hook-token"))
        .merge(Serialized::default(
            "webhook_signing_secret",
            "env-sign-secret",
        ))
        .extract()
        .expect("env-style webhook keys merge");
    assert_eq!(config.webhook_token(), Some("env-hook-token"));
    assert_eq!(config.webhook_signing_secret(), Some("env-sign-secret"));
}

#[test]
fn debug_output_never_contains_the_webhook_credentials() {
    let config = EventConfig {
        webhook_token: Some("hook-top-secret".into()),
        webhook_signing_secret: Some("sign-top-secret".into()),
        ..Default::default()
    };
    let rendered = format!("{config:?}");
    assert!(!rendered.contains("hook-top-secret"));
    assert!(!rendered.contains("sign-top-secret"));
    assert!(rendered.contains("webhook_token: \"<redacted>\""));
    assert!(rendered.contains("webhook_signing_secret: \"<redacted>\""));
}

/// `effective_secret` is the single normalizer for both the publish path
/// and the env fallback: whitespace-only values must not become HMAC keys.
#[test]
fn effective_secret_drops_blank_values_and_trims() {
    assert_eq!(effective_secret(None), None);
    assert_eq!(effective_secret(Some(String::new())), None);
    assert_eq!(effective_secret(Some("   ".to_owned())), None);
    assert_eq!(
        effective_secret(Some("  value  ".to_owned())).as_deref(),
        Some("value")
    );
}

/// The real startup path publishes the TOML-authority pair, so the
/// transport never has to read `Normalizer::config` (same pattern as the
/// ingress token). First-wins itself is covered separately.
#[test]
fn load_from_path_publishes_webhook_auth_from_toml() {
    let _guard = match TOKEN_SNAPSHOT_TEST_LOCK.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    reset_webhook_auth_for_test();

    let toml = format!(
        "{LEGACY_TOML}\nwebhook_token = \"from-toml-hook\"\n\
         webhook_signing_secret = \"from-toml-sign\"\n"
    );
    let path = unique_temp_file("issue6-webhook-auth-file");
    std::fs::write(&path, &toml).expect("write temp config");

    let config =
        EventConfig::load_from_path_with(path.to_str().expect("utf8 temp path"), Figment::new())
            .expect("config loads");
    assert_eq!(config.webhook_token(), Some("from-toml-hook"));
    assert_eq!(
        webhook_auth(),
        (
            Some("from-toml-hook".to_owned()),
            Some("from-toml-sign".to_owned())
        )
    );

    std::fs::remove_file(&path).expect("clean temp config");
    reset_webhook_auth_for_test();
}

/// A second publish is ignored, exactly like the ingress token: `load()`
/// can run more than once and the first merged pair is authoritative.
#[test]
fn webhook_auth_snapshot_is_first_wins_and_blank_collapses_to_none() {
    let _guard = match TOKEN_SNAPSHOT_TEST_LOCK.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    reset_webhook_auth_for_test();

    publish_webhook_auth(Some("first-hook".into()), Some("first-sign".into()));
    publish_webhook_auth(Some("second-hook".into()), Some("second-sign".into()));
    assert_eq!(
        webhook_auth(),
        (Some("first-hook".to_owned()), Some("first-sign".to_owned()))
    );

    reset_webhook_auth_for_test();
    publish_webhook_auth(Some("   ".into()), None);
    assert_eq!(webhook_auth(), (None, None));

    reset_webhook_auth_for_test();
}
