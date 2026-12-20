use super::*;
use figment::providers::Serialized;
use std::path::Path;

/// A config identical to a legacy deployment: no `admin_token` key at all.
const LEGACY_TOML: &str = r#"
grpc_addr = "127.0.0.1:50054"
http_addr = "127.0.0.1:8084"
pg_url = "postgres://localhost:5432/jarvis"
qdrant_url = "http://127.0.0.1:6334"
collection_name = "jarvis_memories"
embedding_model = "sentence-transformers/all-MiniLM-L6-v2"
pii_patterns_path = "/etc/jarvis/pii_patterns.toml"
max_context_tokens = 8000
"#;

#[test]
fn legacy_config_without_admin_token_still_loads() {
    let config: ContextConfig = Figment::from(Toml::string(LEGACY_TOML))
        .extract()
        .expect("legacy config parses");
    assert!(config.admin_token.is_none());
    assert!(config.admin_token().is_none());
    assert_eq!(ContextConfig::default().admin_token, None);
}

/// Fail-closed regression: a set-but-blank token must never silently
/// collapse to the unauthenticated path. Both the legacy unset case and a
/// real secret must still validate.
#[test]
fn admin_token_from_toml_and_blank_value_is_rejected() {
    let with_token = format!("{LEGACY_TOML}\nadmin_token = \"admin-secret\"\n");
    let config: ContextConfig = Figment::from(Toml::string(&with_token))
        .extract()
        .expect("config with token parses");
    assert_eq!(config.admin_token(), Some("admin-secret"));
    assert!(config.validate_admin_token().is_ok());

    let blank = format!("{LEGACY_TOML}\nadmin_token = \"  \"\n");
    let config: ContextConfig = Figment::from(Toml::string(&blank))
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
    assert!(ContextConfig::default().validate_admin_token().is_ok());
    let config = ContextConfig {
        admin_token: Some("admin-secret".to_owned()),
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
        let config = ContextConfig {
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
    let config = ContextConfig {
        admin_token: Some("\u{00a0}\u{00a0}".to_owned()),
        ..Default::default()
    };
    let message = config
        .validate_admin_token()
        .expect_err("blank configured token must be rejected")
        .to_string();
    assert!(!message.contains('\u{00a0}'), "{message}");
}

/// The real startup path (`load` -> `load_from_path`) must enforce the
/// guard, not just a directly called helper.
#[test]
fn load_from_path_rejects_blank_admin_token() {
    let dir = std::env::temp_dir().join("jarvis-context-config-blank-token");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let path = dir.join("context.toml");
    let toml = format!("{LEGACY_TOML}\nadmin_token = \"   \"\n");
    std::fs::write(&path, &toml).expect("write config");
    let error = ContextConfig::load_from_path(path.to_str().expect("utf8 path"))
        .expect_err("blank configured token must abort startup");
    assert!(
        error.to_string().contains("admin_token is set but blank"),
        "{error}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `JARVIS_CONTEXT_ADMIN_TOKEN` becomes `admin_token` through the same
/// `Env::prefixed("JARVIS_CONTEXT_")` chain used by `load()`. No OS env var
/// is mutated; the env-style key is merged as a figment value.
#[test]
fn admin_token_env_key_maps_to_field() {
    const ENV_KEY: &str = "JARVIS_CONTEXT_ADMIN_TOKEN";

    let field = ENV_KEY
        .strip_prefix(ENV_PREFIX)
        .expect("key uses the context env prefix")
        .to_ascii_lowercase();
    assert_eq!(field, "admin_token");

    let config: ContextConfig = Figment::from(Toml::string(LEGACY_TOML))
        .merge(Serialized::default(field.as_str(), "env-secret"))
        .extract()
        .expect("env-style key merges into the admin token field");
    assert_eq!(config.admin_token(), Some("env-secret"));
}

/// The gRPC metadata key must match the HTTP header literal exactly;
/// otherwise the two transports would enforce different secrets.
#[test]
fn context_token_header_is_the_shared_header_name() {
    assert_eq!(
        jarvis_core::JARVIS_CONTEXT_TOKEN_HEADER,
        "x-jarvis-context-token"
    );
}

#[test]
fn token_matches_enforces_exact_value_and_keeps_legacy_open_path() {
    assert!(token_matches(None, None), "no configured token stays open");
    assert!(token_matches(None, Some("anything")));
    assert!(token_matches(Some("  "), None), "blank config stays open");
    assert!(!token_matches(Some("context-secret"), None));
    assert!(token_matches(
        Some("context-secret"),
        Some("context-secret")
    ));
    assert!(!token_matches(
        Some("context-secret"),
        Some("Context-secret")
    ));
    assert!(!token_matches(
        Some("context-secret"),
        Some("context-secret-extra")
    ));
    assert!(!token_matches(Some("context-secret"), Some("")));
}

#[test]
fn debug_output_never_contains_the_admin_token() {
    let config = ContextConfig {
        admin_token: Some("super-secret".into()),
        ..Default::default()
    };
    let rendered = format!("{config:?}");
    assert!(!rendered.contains("super-secret"));
    assert!(rendered.contains("admin_token: \"<redacted>\""));
}

/// I86-B: a configured `pg_url` may embed userinfo, and the loader accepts
/// it verbatim for real connections. The manual `Debug` must redact the
/// whole field so a config dump cannot leak the password, while `pg_url()`
/// stays unchanged on the connection path.
#[test]
fn debug_output_never_contains_the_pg_url_password() {
    let embedded = "dummy-password-42";
    let url = format!("postgres://jarvis:{embedded}@db.internal:5432/jarvis");
    let config = ContextConfig {
        pg_url: url.clone(),
        ..Default::default()
    };
    let rendered = format!("{config:?}");
    assert!(
        !rendered.contains(embedded),
        "pg_url userinfo/password must not appear in Debug output"
    );
    assert!(rendered.contains("pg_url: \"<redacted>\""));
    assert_eq!(config.pg_url(), url, "real connection URL stays intact");
}

/// The compiled-in default must never embed a password. Auth is delegated
/// to libpq; a hardcoded `user:password@` here would leak into every config
/// dump and test snapshot. Regression guard for I12-D.
#[test]
fn default_pg_url_has_no_embedded_credentials() {
    let config = ContextConfig::default();
    let url = config.pg_url();
    assert_eq!(url, "postgres://localhost:5432/jarvis");
    assert!(
        !url.contains('@'),
        "default pg_url must not carry userinfo/password; delegate to libpq",
    );
}

/// `JARVIS_CONTEXT_PG_URL` must keep overriding the configured URL through
/// the same `Env::prefixed("JARVIS_CONTEXT_")` chain used by `load()`. No
/// OS env var is mutated; the env-style key is merged as a figment value.
#[test]
fn pg_url_env_key_overrides_configured_url() {
    const ENV_KEY: &str = "JARVIS_CONTEXT_PG_URL";

    let field = ENV_KEY
        .strip_prefix(ENV_PREFIX)
        .expect("key uses the context env prefix")
        .to_ascii_lowercase();
    assert_eq!(field, "pg_url");

    let override_url = "postgres://override-host:5432/override_db";
    let config: ContextConfig = Figment::from(Toml::string(LEGACY_TOML))
        .merge(Serialized::default(field.as_str(), override_url))
        .extract()
        .expect("env-style key merges into the pg_url field");
    assert_eq!(config.pg_url(), override_url);
}

/// An explicitly configured URL is preserved verbatim; only the compiled
/// default is passwordless. This guards against an over-broad change that
/// would reject legitimate operator-supplied libpq connection strings.
#[test]
fn explicit_pg_url_from_toml_is_preserved() {
    let toml = LEGACY_TOML.replace(
        "pg_url = \"postgres://localhost:5432/jarvis\"",
        "pg_url = \"postgres://db.internal:5432/custom_db\"",
    );
    assert_ne!(toml.as_str(), LEGACY_TOML, "fixture replacement must apply");
    let config: ContextConfig = Figment::from(Toml::string(&toml))
        .extract()
        .expect("explicit pg_url parses");
    assert_eq!(config.pg_url(), "postgres://db.internal:5432/custom_db");
}

/// A legacy config (no `embedding_dim` key) must still land on 384 rather
/// than `usize::default() == 0`, otherwise the collection would be created
/// with a zero-sized vector.
#[test]
fn legacy_config_without_embedding_dim_defaults_to_384() {
    let config: ContextConfig = Figment::from(Toml::string(LEGACY_TOML))
        .extract()
        .expect("legacy config parses");
    assert_eq!(config.embedding_dim, 384);
    assert_eq!(ContextConfig::default().embedding_dim, 384);
}

#[test]
fn embedding_dim_from_toml_is_preserved() {
    let toml = format!("{LEGACY_TOML}\nembedding_dim = 768\n");
    let config: ContextConfig = Figment::from(Toml::string(&toml))
        .extract()
        .expect("explicit embedding_dim parses");
    assert_eq!(config.embedding_dim, 768);
}

/// `JARVIS_CONTEXT_EMBEDDING_DIM` reaches the field through the same
/// `Env::prefixed("JARVIS_CONTEXT_")` chain as `load()`. Figment's Env
/// parses an unsigned-integer string into a numeric value, so a numeric
/// figment value models the env override without mutating the OS env.
#[test]
fn embedding_dim_env_key_maps_to_field() {
    const ENV_KEY: &str = "JARVIS_CONTEXT_EMBEDDING_DIM";

    let field = ENV_KEY
        .strip_prefix(ENV_PREFIX)
        .expect("key uses the context env prefix")
        .to_ascii_lowercase();
    assert_eq!(field, "embedding_dim");

    let config: ContextConfig = Figment::from(Toml::string(LEGACY_TOML))
        .merge(Serialized::default(field.as_str(), 768u64))
        .extract()
        .expect("env-style key merges into embedding_dim");
    assert_eq!(config.embedding_dim, 768);
}

/// The service must find its config regardless of the launch directory;
/// the former `config/context.toml` was CWD-relative.
#[test]
fn default_config_path_is_absolute() {
    assert!(Path::new(DEFAULT_CONFIG_PATH).is_absolute());
    assert_eq!(DEFAULT_CONFIG_PATH, "/etc/jarvis/context.toml");
}

#[test]
fn config_path_override_is_honoured() {
    const OVERRIDE: &str = "/tmp/jarvis-context-custom.toml";
    assert_eq!(resolve_config_path(Some(OVERRIDE.into())), OVERRIDE);
    assert_eq!(resolve_config_path(None), DEFAULT_CONFIG_PATH);
    assert_eq!(resolve_config_path(Some("   ".into())), DEFAULT_CONFIG_PATH);
    assert_eq!(
        resolve_config_path(Some(String::new())),
        DEFAULT_CONFIG_PATH
    );
}

/// The override variable shares the config prefix, so verify it maps to
/// the `config_path` key that `load_from_path` filters out of the provider.
#[test]
fn config_path_env_name_matches_prefix() {
    let field = CONFIG_PATH_ENV
        .strip_prefix(ENV_PREFIX)
        .expect("override variable uses the context env prefix")
        .to_ascii_lowercase();
    assert_eq!(field, "config_path");
}

/// I105-B: a one-character typo of the ingress-token key must abort
/// startup instead of being silently ignored (which would leave the
/// unauthenticated legacy path in place). This crate has no `require_*`
/// boolean guard; `admin_token` is its opt-in security boundary.
#[test]
fn typo_guard_key_is_rejected_at_startup() {
    let dir = std::env::temp_dir().join("jarvis-context-config-typo-guard");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let path = dir.join("context.toml");
    let mut toml = LEGACY_TOML.to_owned();
    // `admin_tokn` differs by one character from the real `admin_token`.
    toml.push_str("admin_tokn = \"guard-secret\"\n");
    std::fs::write(&path, &toml).expect("write config");
    let error = ContextConfig::load_from_path(path.to_str().expect("utf8 path"))
        .expect_err("unknown guard key must abort startup");
    assert!(
        error.to_string().contains("admin_tokn"),
        "error must name the mistyped key: {error}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
