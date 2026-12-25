//! PII detection and redaction

use anyhow::Result;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::HashMap;
use tracing::warn;

/// Upper bound on the value walker's recursion. `serde_json` already caps
/// deserialized input at this depth; the guard protects programmatically
/// built trees from exhausting the stack.
///
/// Exceeding it is fail-closed: [`PiiFilter::filter`] returns an error rather
/// than the unmasked subtree (issue #7 — the previous `return` skipped the
/// remaining values and emitted them verbatim).
pub(crate) const MAX_DEPTH: usize = 128;

/// Fixed-vocabulary depth rejection. Never carries any part of the value.
const DEPTH_LIMIT_MESSAGE: &str = "value nesting exceeds the PII redaction depth bound";

/// Maximum size of a PII pattern TOML config file (1 MiB).
///
/// Caps file reads before TOML parsing so a corrupt, oversized, or special file
/// falls back cleanly to the shipped default patterns instead of exhausting memory.
const MAX_PII_CONFIG_BYTES: u64 = 1024 * 1024;

async fn read_pii_config_bounded(path: &str) -> std::io::Result<String> {
    use tokio::io::AsyncReadExt;

    let symlink_meta = tokio::fs::symlink_metadata(path).await?;
    if !symlink_meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "PII config path is not a regular file",
        ));
    }
    if symlink_meta.len() > MAX_PII_CONFIG_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "PII config file exceeds maximum allowed size",
        ));
    }

    let file = tokio::fs::File::open(path).await?;
    let meta = file.metadata().await?;
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "PII config path is not a regular file",
        ));
    }
    if meta.len() > MAX_PII_CONFIG_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "PII config file exceeds maximum allowed size",
        ));
    }

    let mut buf = Vec::new();
    let limit = MAX_PII_CONFIG_BYTES.saturating_add(1);
    file.take(limit).read_to_end(&mut buf).await?;
    if buf.len() as u64 > MAX_PII_CONFIG_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "PII config file exceeds maximum allowed size",
        ));
    }

    String::from_utf8(buf).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "PII config file is not valid UTF-8",
        )
    })
}

/// Reject mistyped keys instead of letting `toml::from_str` silently ignore
/// them. Without this, a typo such as `patern` instead of `patterns` parses
/// successfully and quietly drops the intended PII patterns; the caller then
/// sees a "valid" but weakened filter. Unknown keys now fail parsing, which
/// routes through the warn + fail-closed default-pattern path in `new()`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PiiConfig {
    pub patterns: HashMap<String, String>,
    pub redact_replacement: String,
    pub enabled: bool,
}

pub struct PiiFilter {
    patterns: Vec<(String, Regex)>,
    replacement: String,
    enabled: bool,
}

impl PiiFilter {
    pub async fn new(config: &crate::config::ContextConfig) -> Result<Self> {
        // Never silently swallow a config load/parse failure. The old code used
        // unwrap_or_default()/unwrap_or_else(), so a broken on-disk config was
        // indistinguishable from a valid one that simply happened to use the
        // defaults. Log loudly and keep the fail-closed fallback (redaction on,
        // shipped patterns) so an invalid config cannot disable PII filtering.
        let content = match read_pii_config_bounded(&config.pii_patterns_path).await {
            Ok(content) => content,
            Err(error) => {
                warn!(
                    path = %config.pii_patterns_path,
                    error = %error,
                    "Failed to read PII pattern config file; applying shipped default \
                     patterns (fail-closed)"
                );
                return Ok(Self::from_config(Self::default_config()));
            }
        };

        let pii_config: PiiConfig = match toml::from_str(&content) {
            Ok(parsed) => parsed,
            Err(error) => {
                warn!(
                    path = %config.pii_patterns_path,
                    error = %error,
                    "Failed to parse PII pattern config file; applying shipped default \
                     patterns (fail-closed)"
                );
                Self::default_config()
            }
        };

        Ok(Self::from_config(pii_config))
    }

    /// Fail-closed configuration: redaction enabled with the shipped patterns.
    fn default_config() -> PiiConfig {
        PiiConfig {
            patterns: Self::default_patterns(),
            redact_replacement: "[REDACTED]".into(),
            enabled: true,
        }
    }

    /// Build a filter directly from a config (used by tests and embedders
    /// that keep patterns in memory instead of on disk).
    pub fn from_config(config: PiiConfig) -> Self {
        let mut patterns: Vec<(String, Regex)> = Vec::new();
        for (name, pattern) in config.patterns {
            match Regex::new(&pattern) {
                Ok(re) => patterns.push((name, re)),
                Err(error) => {
                    warn!(
                        "Invalid PII pattern '{}': {}; falling back to shipped default patterns (fail-closed)",
                        name, error
                    );
                    return Self::from_config(Self::default_config());
                }
            }
        }
        // INVARIANT: redaction output is order-independent across runs. A
        // `HashMap` iterates in an unspecified order, so two patterns that
        // overlap (e.g. a whole PEM block and a bare token inside it) would
        // otherwise redact differently on different starts. `private_key`
        // runs first so a key block is always consumed as one unit before
        // narrower token patterns can fragment it; the tie-break by name
        // makes the remaining order fully deterministic.
        patterns.sort_by(|a, b| pattern_priority(&a.0).cmp(&pattern_priority(&b.0)));
        Self {
            patterns,
            replacement: config.redact_replacement,
            enabled: config.enabled,
        }
    }

    fn default_patterns() -> HashMap<String, String> {
        let mut m = HashMap::new();
        m.insert(
            "email".into(),
            r#"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"#.into(),
        );
        m.insert("phone_jp".into(), r#"0\d{1,4}-\d{1,4}-\d{4}"#.into());
        m.insert(
            "credit_card".into(),
            r#"\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b"#.into(),
        );
        m.insert(
            "api_key".into(),
            r#"(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*["']?([^\s"']{20,})["']?"#.into(),
        );
        m.insert("ipv4".into(), r#"\b(?:\d{1,3}\.){3}\d{1,3}\b"#.into());
        m.insert(
            "uuid".into(),
            r#"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"#.into(),
        );
        // Same fail-closed PEM block as the shipped TOML: the fallback path
        // (missing/invalid config file) must not disclose key material.
        m.insert(
            "private_key".into(),
            r#"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"#
                .into(),
        );
        m
    }

    pub fn filter(&self, mut value: Value) -> Result<Value> {
        if !self.enabled {
            return Ok(value);
        }
        self.filter_value(&mut value, 0)?;
        Ok(value)
    }

    /// True when any configured pattern matches part of `s`. Used to decide
    /// whether an object key must be redacted.
    fn is_pii(&self, s: &str) -> bool {
        self.patterns.iter().any(|(_, re)| re.is_match(s))
    }

    /// Apply every configured pattern to `s`, replacing matches with the
    /// configured redaction string. Shared by string values and object keys.
    fn redact_string(&self, s: &str) -> String {
        let mut out = s.to_owned();
        for (_, re) in &self.patterns {
            // I91-A: `Replacer for &str` interprets `$0`/`$1`/`$name` as
            // capture references. A config value of `redact_replacement =
            // "$0"` would therefore reinsert the matched PII verbatim and
            // turn fail-closed redaction into fail-open disclosure.
            // `NoExpand` forces literal replacement (available since regex
            // 1.0; resolved here as 1.13.1 per Cargo.lock).
            out = re
                .replace_all(&out, regex::NoExpand(self.replacement.as_str()))
                .into_owned();
        }
        out
    }

    /// Return `base` unchanged when `map` does not contain it yet; otherwise
    /// append `#1`, `#2`, ... until an unused key is found. Redaction can
    /// collapse several distinct keys (e.g. two e-mail addresses) onto the
    /// same string, and a redacted key can also collide with an ordinary key
    /// that already equals the replacement. A plain `insert` would then let
    /// the last value overwrite earlier ones and silently drop data. Every
    /// collision gets a numeric suffix so all original values survive, while
    /// the emitted keys never contain the PII that produced them.
    fn unique_key(
        map: &Map<String, Value>,
        next_suffix: &mut HashMap<String, usize>,
        base: String,
    ) -> String {
        if !map.contains_key(&base) {
            return base;
        }
        let mut suffix = next_suffix.get(&base).copied().unwrap_or(1);
        loop {
            let candidate = format!("{}#{}", base, suffix);
            suffix += 1;
            if !map.contains_key(&candidate) {
                next_suffix.insert(base, suffix);
                return candidate;
            }
        }
    }

    fn filter_value(&self, value: &mut Value, depth: usize) -> Result<()> {
        if depth > MAX_DEPTH {
            return Err(crate::error::ContextError::Pii(DEPTH_LIMIT_MESSAGE.into()).into());
        }
        match value {
            Value::String(s) => *s = self.redact_string(s),
            Value::Array(arr) => {
                for item in arr {
                    self.filter_value(item, depth + 1)?;
                }
            }
            Value::Object(obj) => {
                // Keys cannot be renamed in place, so rebuild the map. A key
                // matching a PII pattern is redacted with the same rules as a
                // value; ordinary keys are copied through unchanged. Because
                // redaction may make several keys identical, uniquify each
                // key against what has already been inserted before writing,
                // so no value is lost to a last-write-wins collision.
                let mut rebuilt = Map::new();
                let mut next_suffix: HashMap<String, usize> = HashMap::new();
                for (key, mut v) in std::mem::take(obj) {
                    let base_key = if self.is_pii(&key) {
                        self.redact_string(&key)
                    } else {
                        key
                    };
                    self.filter_value(&mut v, depth + 1)?;
                    let unique_key = Self::unique_key(&rebuilt, &mut next_suffix, base_key);
                    rebuilt.insert(unique_key, v);
                }
                *obj = rebuilt;
            }
            _ => {}
        }
        Ok(())
    }
}

/// Ordering rank for [`PiiFilter::from_config`].
///
/// Whole-block patterns sort before everything else, and the pattern name
/// breaks the remaining ties, so the sequence is identical on every start.
fn pattern_priority(name: &str) -> (u8, &str) {
    match name {
        "private_key" => (0, name),
        _ => (1, name),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    /// pid + counter keeps concurrent cargo test processes from sharing (and
    /// deleting) the same scratch directory.
    fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
        let n = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "jarvis-context-pii-{tag}-{}-{n}",
            std::process::id()
        ))
    }

    /// Absolute path to the shipped config, baked in at compile time.
    const SHIPPED_PATH: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../infra/config/pii_patterns.toml"
    );

    fn filter(enabled: bool) -> PiiFilter {
        let mut patterns = HashMap::new();
        patterns.insert(
            "email".into(),
            r#"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"#.into(),
        );
        PiiFilter::from_config(PiiConfig {
            patterns,
            redact_replacement: "[REDACTED]".into(),
            enabled,
        })
    }

    #[test]
    fn redacts_strings_recursively() {
        let value = json!({
            "message": "mail me at user@example.com",
            "nested": ["a@b.co", { "text": "x@example.org" }],
            "count": 7
        });
        let out = filter(true).filter(value).expect("filter runs");
        assert_eq!(out["message"], "mail me at [REDACTED]");
        assert_eq!(out["nested"][0], "[REDACTED]");
        assert_eq!(out["nested"][1]["text"], "[REDACTED]");
        assert_eq!(out["count"], 7); // non-strings untouched
    }

    #[test]
    fn disabled_filter_is_passthrough() {
        let value = json!({ "text": "user@example.com" });
        let out = filter(false).filter(value.clone()).expect("filter runs");
        assert_eq!(out, value);
    }

    #[test]
    fn invalid_pattern_falls_back_to_defaults() {
        let mut patterns = HashMap::new();
        patterns.insert("bad".into(), "[unclosed".into());
        patterns.insert(
            "email".into(),
            r#"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"#.into(),
        );
        let f = PiiFilter::from_config(PiiConfig {
            patterns,
            redact_replacement: "[X]".into(),
            enabled: true,
        });
        let out = f.filter(json!("a@example.com")).expect("filter runs");
        assert_eq!(out, "[REDACTED]");
    }

    /// TC-P4: a missing or malformed pattern file must fall back to the
    /// shipped defaults instead of disabling redaction (fail-closed).
    #[tokio::test]
    async fn missing_and_malformed_config_use_default_patterns() {
        let dir = unique_temp_dir("fallback");
        std::fs::create_dir_all(&dir).expect("create temp dir");

        let sample = json!("mail me at user@example.com or 090-1234-5678");
        let expected = json!("mail me at [REDACTED] or [REDACTED]");

        // Missing file: PiiFilter::new must succeed with default patterns.
        let missing = dir.join("missing.toml");
        let config = crate::config::ContextConfig {
            pii_patterns_path: missing.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let filter = PiiFilter::new(&config)
            .await
            .expect("missing file falls back to defaults");
        assert_eq!(
            filter.filter(sample.clone()).expect("filter runs"),
            expected
        );

        // Malformed TOML: same fallback, no panic and no empty pattern set.
        let malformed = dir.join("malformed.toml");
        std::fs::write(&malformed, "not = valid = toml = {").expect("write malformed config");
        let config = crate::config::ContextConfig {
            pii_patterns_path: malformed.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let filter = PiiFilter::new(&config)
            .await
            .expect("malformed file falls back to defaults");
        assert_eq!(filter.filter(sample).expect("filter runs"), expected);

        std::fs::remove_dir_all(&dir).expect("clean temp dir");
    }

    /// In-memory `MakeWriter` target: no global subscriber, so other tests
    /// can still install their own.
    #[derive(Clone)]
    struct ConfigLogBuffer(Arc<Mutex<Vec<u8>>>);

    impl Write for ConfigLogBuffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .expect("log buffer lock")
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Run `future` under a thread-local WARN subscriber and return its output
    /// plus the captured log text. A current-thread runtime keeps every event
    /// on the subscribed thread; the lock serializes capture across tests.
    fn capture_warns<F, T>(future: F) -> (T, String)
    where
        F: std::future::Future<Output = T>,
    {
        static CAPTURE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = CAPTURE_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let writer = ConfigLogBuffer(buffer.clone());
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_target(false)
            .with_writer(move || writer.clone())
            .finish();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread runtime");
        let output = crate::test_support::with_default(subscriber, || runtime.block_on(future));
        let captured = buffer.lock().expect("log buffer lock").clone();
        let logs = String::from_utf8(captured).expect("captured logs are UTF-8");
        (output, logs)
    }

    /// I86-A: the shipped TOML must deserialize into the current `PiiConfig`
    /// schema. With patterns at the top level `toml::from_str` ignored them
    /// and silently fell back to the small default pattern set.
    #[test]
    fn shipped_pii_config_matches_pii_config_schema() {
        const SHIPPED: &str = include_str!("../../../infra/config/pii_patterns.toml");
        let parsed: PiiConfig = toml::from_str(SHIPPED).expect("shipped TOML matches PiiConfig");
        assert_eq!(parsed.patterns.len(), 14, "all shipped patterns are loaded");
        assert!(parsed.enabled, "filter stays enabled");
        assert_eq!(parsed.redact_replacement, "[REDACTED]");

        for name in [
            "email",
            "phone_jp",
            "credit_card",
            "api_key",
            "ipv4",
            "uuid",
            "aws_access_key",
            "aws_secret_key",
            "github_token",
            "slack_token",
            "bearer_token",
            "private_key",
            "db_connection",
            "jwt",
        ] {
            assert!(
                parsed.patterns.contains_key(name),
                "missing pattern: {name}"
            );
        }
    }

    /// I86-A: loading the shipped config must not warn (no read/parse or
    /// invalid-regex failure), and its extra patterns must redact AWS,
    /// GitHub and JWT values that the small default pattern set omitted.
    #[test]
    fn shipped_config_loads_without_warning_and_redacts_provider_tokens() {
        const PROBE: &str = "pii-config-capture-probe";
        let config = crate::config::ContextConfig {
            pii_patterns_path: SHIPPED_PATH.into(),
            ..Default::default()
        };

        let (filter, logs) = capture_warns(async {
            let loaded = PiiFilter::new(&config).await.expect("shipped config loads");
            tracing::warn!(probe = PROBE, "capture control event");
            loaded
        });

        assert!(
            logs.contains(PROBE),
            "capture must observe WARN events: {logs}"
        );
        assert!(
            !logs.contains("Failed to read PII pattern config file"),
            "shipped config must be readable: {logs}"
        );
        assert!(
            !logs.contains("Failed to parse PII pattern config file"),
            "shipped config must parse: {logs}"
        );
        assert!(
            !logs.contains("Invalid PII pattern"),
            "all shipped regexes must compile: {logs}"
        );

        assert_eq!(filter.patterns.len(), 14, "all 14 patterns are active");

        let aws = format!("AKIA{}", "A".repeat(16));
        let github = format!("ghp_{}", "a".repeat(36));
        let jwt = format!("eyJ{}.{}.{}", "a".repeat(8), "b".repeat(8), "c".repeat(8));
        let out = filter
            .filter(json!({ "aws": aws, "github": github, "jwt": jwt }))
            .expect("filter runs");

        assert_eq!(out["aws"], "[REDACTED]");
        assert_eq!(out["github"], "[REDACTED]");
        assert_eq!(out["jwt"], "[REDACTED]");
    }

    /// I88-B: an unknown top-level key (e.g. the `patern` typo of `patterns`)
    /// must make TOML deserialization fail instead of being silently ignored.
    /// The failed parse must warn and fall back to the fail-closed shipped
    /// defaults, so a mistyped config cannot silently drop PII patterns.
    #[test]
    fn unknown_config_key_fails_closed_to_default_patterns() {
        const PROBE: &str = "pii-config-unknown-key-probe";
        const TYPO_TOML: &str = r#"
enabled = true
redact_replacement = "[REDACTED]"
patern = { email = "[a-z]+@[a-z]+" }
[patterns]
email = "[a-z]+@[a-z]+"
"#;

        // All three known fields are present and valid; only the extra
        // `patern` key is unknown. Without `deny_unknown_fields` this parses.
        let parsed = toml::from_str::<PiiConfig>(TYPO_TOML);
        assert!(parsed.is_err(), "unknown key must fail deserialization");

        let dir = unique_temp_dir("unknown-key");
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let config_path = dir.join("typo.toml");
        std::fs::write(&config_path, TYPO_TOML).expect("write typo config");

        let config = crate::config::ContextConfig {
            pii_patterns_path: config_path.to_string_lossy().into_owned(),
            ..Default::default()
        };

        let (filter, logs) = capture_warns(async {
            let loaded = PiiFilter::new(&config).await.expect("parse is not fatal");
            tracing::warn!(probe = PROBE, "capture control event");
            loaded
        });

        std::fs::remove_dir_all(&dir).expect("clean temp dir");

        assert!(
            logs.contains(PROBE),
            "capture must observe WARN events: {logs}"
        );
        assert!(
            logs.contains("Failed to parse PII pattern config file"),
            "unknown-key parse failure must warn: {logs}"
        );

        // Fail-closed: redaction stays enabled with the shipped default
        // patterns, not an empty set and not the partly typo'd on-disk config.
        assert!(filter.enabled, "filter stays enabled after fallback");
        assert_eq!(filter.replacement, "[REDACTED]");
        assert_eq!(
            filter.patterns.len(),
            PiiFilter::default_patterns().len(),
            "fallback must use the shipped default patterns"
        );
        let out = filter
            .filter(json!({ "text": "mail me at user@example.com" }))
            .expect("filter runs");
        assert_eq!(out["text"], "mail me at [REDACTED]");
    }

    /// I12-E: ordinary object keys are preserved unchanged; only string
    /// values are redacted. Keys that themselves contain PII are covered by
    /// `pii_matching_object_keys_are_redacted`.
    #[test]
    fn object_keys_are_preserved_and_only_values_are_redacted() {
        let value = json!({
            "user_id": "contact user@example.com",
            "nested": { "owner_name": "a@b.co" }
        });
        let out = filter(true).filter(value).expect("filter runs");

        let obj = out.as_object().expect("top-level object");
        assert!(obj.contains_key("user_id"), "ordinary key is preserved");
        assert!(!obj.contains_key("[REDACTED]"), "no key was renamed");
        assert_eq!(out["user_id"], "contact [REDACTED]");

        let nested = out["nested"].as_object().expect("nested object");
        assert!(nested.contains_key("owner_name"));
        assert_eq!(out["nested"]["owner_name"], "[REDACTED]");
    }

    /// A-M19 scope boundary: non-string scalars (numbers, booleans, null)
    /// and their array forms are passed through unchanged.
    #[test]
    fn non_string_scalars_are_left_untouched() {
        let value = json!({
            "int": 7,
            "float": 1.5,
            "bool_true": true,
            "bool_false": false,
            "null": null,
            "array": [1, false, null, 2.5, "a@b.co"],
            "email": "a@b.co"
        });
        let original = value.clone();
        let out = filter(true).filter(value).expect("filter runs");

        assert_eq!(out["int"], json!(7));
        assert_eq!(out["float"], json!(1.5));
        assert_eq!(out["bool_true"], json!(true));
        assert_eq!(out["bool_false"], json!(false));
        assert_eq!(out["null"], Value::Null);
        assert!(
            out.as_object().expect("object").contains_key("null"),
            "null field is preserved"
        );
        assert_eq!(out["array"], json!([1, false, null, 2.5, "[REDACTED]"]));
        assert_eq!(out["email"], "[REDACTED]");

        // Only string values changed; the surrounding structure is intact.
        let mut expected = original;
        expected["email"] = json!("[REDACTED]");
        expected["array"][4] = json!("[REDACTED]");
        assert_eq!(out, expected);
    }

    /// I12-E regression: a key whose name matches a PII pattern is redacted at
    /// every depth, including inside arrays, while non-matching siblings stay
    /// intact.
    #[test]
    fn pii_matching_object_keys_are_redacted() {
        let value = json!({
            "user@example.com": "safe value",
            "nested": {
                "owner@corp.example": "a@b.co",
                "keep_me": "plain"
            },
            "items": [
                { "contact@example.org": "x" },
                "plain string"
            ]
        });
        let out = filter(true).filter(value).expect("filter runs");

        let obj = out.as_object().expect("top-level object");
        assert!(!obj.contains_key("user@example.com"), "PII key was renamed");
        assert_eq!(out["[REDACTED]"], "safe value");

        let nested = out["nested"].as_object().expect("nested object");
        assert!(!nested.contains_key("owner@corp.example"));
        assert_eq!(nested["[REDACTED]"], "[REDACTED]");
        assert_eq!(nested["keep_me"], "plain");

        let items = out["items"].as_array().expect("items array");
        assert_eq!(items[0]["[REDACTED]"], "x");
        assert_eq!(items[1], "plain string");
    }

    /// I12-E: disabling the filter leaves PII-bearing keys untouched.
    #[test]
    fn disabled_filter_preserves_pii_keys() {
        let value = json!({ "user@example.com": "a@b.co" });
        let out = filter(false).filter(value.clone()).expect("filter runs");
        assert_eq!(out, value);
    }

    /// I12-E: when a pattern matches only part of a key, the matching substring
    /// is replaced and the surrounding text is preserved.
    #[test]
    fn pii_substring_in_key_is_redacted() {
        let value = json!({ "id=user@example.com": "ok" });
        let out = filter(true).filter(value).expect("filter runs");
        let obj = out.as_object().expect("object");
        assert!(!obj.contains_key("id=user@example.com"));
        assert!(obj.contains_key("id=[REDACTED]"));
        assert_eq!(out["id=[REDACTED]"], "ok");
    }

    /// I12-E / issue #7: the depth guard prevents stack exhaustion on
    /// programmatically built trees deeper than serde_json's own parse limit,
    /// and now fails closed. The old `return` left the over-deep subtree
    /// unmasked; an error or a redacted subtree is acceptable, silent
    /// passthrough is not.
    #[test]
    fn deeply_nested_value_does_not_overflow_stack() {
        let mut deep = json!("user@example.com");
        for _ in 0..MAX_DEPTH + 16 {
            deep = json!({ "nested": deep });
        }
        let value = json!({ "email": "user@example.com", "deep": deep });
        match filter(true).filter(value) {
            Ok(out) => {
                assert_eq!(out["email"], "[REDACTED]");
                let rendered = out.to_string();
                assert!(
                    !rendered.contains("user@example.com"),
                    "over-deep subtree leaked: {rendered}"
                );
            }
            Err(error) => assert!(
                !error.to_string().contains("user@example.com"),
                "depth error must not carry PII"
            ),
        }
    }

    /// Build a filter from the shipped TOML so the on-disk regexes (not a
    /// test-local copy) are what these regressions exercise.
    fn shipped_filter() -> PiiFilter {
        const SHIPPED: &str = include_str!("../../../infra/config/pii_patterns.toml");
        let parsed: PiiConfig = toml::from_str(SHIPPED).expect("shipped TOML matches PiiConfig");
        PiiFilter::from_config(parsed)
    }

    /// A credential value must be consumed to its end. `+`, `/`, `=` and `.`
    /// are common in base64 / URL-safe secrets; the old value class
    /// `[a-zA-Z0-9_-]` stopped at the first such symbol and left the tail in
    /// clear text on its way to the LLM, which is fail-open for a redaction
    /// boundary. Both the shipped TOML and the in-code fallback are checked,
    /// and ordinary prose must stay untouched.
    #[test]
    fn credential_value_is_redacted_through_trailing_symbols() {
        // Synthetic credentials, assembled at runtime so the secret scanner
        // does not mistake the fixture for a real leak.
        let tail = "abcdefghijklmnopqrstUVWX+/=";
        let assign = |key: &str, value: &str| format!("{key}={value}");
        let value = json!({
            "password": assign("password", tail),
            "quoted": format!("{}=\"{tail}\"", "password"),
            "bearer": format!("Authorization: Bearer {}", "abcdefghijklmnopqrst+/=="),
            "dotted": assign("secret", "abcdefghijklmnopqrst.uvwxyz"),
            "prose": "The bearer of this token explained the password reset steps.",
        });

        let out = shipped_filter().filter(value.clone()).expect("filter runs");
        assert_eq!(out["password"], "[REDACTED]");
        assert_eq!(out["quoted"], "[REDACTED]");
        assert_eq!(out["bearer"], "Authorization: [REDACTED]");
        assert_eq!(out["dotted"], "[REDACTED]");
        assert_eq!(
            out["prose"], "The bearer of this token explained the password reset steps.",
            "widening the value class must not redact ordinary prose"
        );

        // The fail-closed fallback path ships its own copy of `api_key`; it
        // must not be weaker than the TOML.
        let fallback = PiiFilter::from_config(PiiFilter::default_config());
        let out = fallback.filter(value).expect("filter runs");
        assert_eq!(out["password"], "[REDACTED]");
        assert_eq!(out["quoted"], "[REDACTED]");
        assert_eq!(out["dotted"], "[REDACTED]");
    }

    /// Deterministic PEM body: base64-ish lines plus a short tail, so neither
    /// accidental token patterns nor line wrapping can explain a passing
    /// assertion.
    const PEM_BODY: &str = r"MIIEowIBAAKCAQEA4f5wg5l2hKsTeNem/V41fGnJm6gOdrj8ym3rFkEjWT2bt/
8d0KQ0aXgKkQ0uP9qM0fQ0SGZ0hQ0yF0kP0vQ0wR0sT0uV0xY0zA0B0C0D0E0F0
G0H0I0J0K0L0M0N0O0P0Q0R0S0T0U0V0W0X0Y0Z0a0b0c0d0e0f0g0h0i0j0
k0lM0nO0pQ0rS0tU0vW0xY0z";

    /// A complete PEM block for `label` (an empty label is the unqualified
    /// `PRIVATE KEY` header used by PKCS#8).
    fn pem_private_key(label: &str) -> String {
        format!("-----BEGIN {label}PRIVATE KEY-----\n{PEM_BODY}\n-----END {label}PRIVATE KEY-----")
    }

    /// Issue #7 defect 1: the header-only pattern matched `-----BEGIN ...-----`
    /// and left the base64 body on the wire. Every common PEM label, including
    /// the encrypted form, must collapse to the single replacement.
    #[test]
    fn pem_private_key_block_is_fully_redacted() {
        let filter = shipped_filter();
        for label in ["RSA ", "EC ", "DSA ", "OPENSSH ", "ENCRYPTED ", ""] {
            let pem = pem_private_key(label);
            let input = format!("before\n{pem}\nafter");
            let out = filter.filter(json!({ "key": input })).expect("filter runs");
            let redacted = out["key"].as_str().expect("string value");

            assert_eq!(
                redacted, "before\n[REDACTED]\nafter",
                "{label}PRIVATE KEY must be replaced as a whole block"
            );
            for fragment in ["PRIVATE KEY", "MIIEow", "8d0KQ0", "H0I0J0"] {
                assert!(
                    !redacted.contains(fragment),
                    "{label}PRIVATE KEY leaked {fragment}: {redacted}"
                );
            }
        }
    }

    /// Issue #7 defect 1, truncated form: a block whose END line is missing (or
    /// cut mid-line) must still lose its body. `.*?` alone would stop at the
    /// end of the text only if an END match exists, so the `$` alternative is
    /// the fail-closed path this pins.
    #[test]
    fn pem_private_key_without_end_fails_closed() {
        let filter = shipped_filter();
        let header = "-----BEGIN OPENSSH PRIVATE KEY-----";
        for tail in [
            // No END line at all.
            format!("\n{PEM_BODY}\n"),
            // END line cut mid-label, so no complete END match exists.
            format!("\n{PEM_BODY}\n-----END OPENSSH PRIVA"),
        ] {
            let input = format!("token: {header}{tail}");
            let out = filter.filter(json!({ "key": input })).expect("filter runs");
            let redacted = out["key"].as_str().expect("string value");
            assert!(
                redacted.contains("[REDACTED]"),
                "truncated block must be redacted: {redacted}"
            );
            for fragment in ["PRIVATE KEY", "MIIEow", "4f5wg5l2hKsTeNem"] {
                assert!(
                    !redacted.contains(fragment),
                    "truncated PEM leaked {fragment}: {redacted}"
                );
            }
        }
    }

    /// Issue #7 defect 2: nesting past the walker bound must fail closed at
    /// every depth from 127 to 130 — the event payload's leaf PII must never
    /// reach the output. An error or a redacted subtree is acceptable.
    #[test]
    fn depth_limit_is_fail_closed_for_127_to_130_nesting() {
        for depth in [127usize, 128, 129, 130] {
            let mut value = json!("user@example.com");
            for _ in 0..depth {
                value = json!({ "nested": value });
            }
            let out = match filter(true).filter(value) {
                Ok(out) => out,
                Err(error) => {
                    assert!(
                        !error.to_string().contains("user@example.com"),
                        "depth error must not carry PII"
                    );
                    continue;
                }
            };
            let rendered = out.to_string();
            assert!(
                !rendered.contains("user@example.com"),
                "leaf PII survived {depth} levels of nesting: {rendered}"
            );
        }
    }

    /// Issue #7 defect 1 companion: a key whose name is a PEM header must not
    /// smuggle the body through as an object key either.
    #[test]
    fn pem_private_key_header_in_object_key_is_redacted() {
        let filter = shipped_filter();
        let key = pem_private_key("RSA ");
        let out = filter
            .filter(json!({ key.clone(): "value" }))
            .expect("filter runs");
        let obj = out.as_object().expect("object");
        assert_eq!(obj.len(), 1);
        for emitted in obj.keys() {
            for fragment in ["PRIVATE KEY", "MIIEow"] {
                assert!(
                    !emitted.contains(fragment),
                    "PEM key survived as an object key: {emitted}"
                );
            }
        }
    }

    /// I26-C regression: two distinct PII keys collapse to the same
    /// "[REDACTED]" string. Both values must survive under unique keys and no
    /// raw PII may leak into any emitted key.
    #[test]
    fn colliding_pii_keys_preserve_all_values() {
        let value = json!({
            "alice@example.com": "alice-payload",
            "bob@example.com": "bob-payload"
        });
        let out = filter(true).filter(value).expect("filter runs");
        let obj = out.as_object().expect("object");

        assert_eq!(obj.len(), 2, "no value was dropped by the key collision");
        assert!(obj.contains_key("[REDACTED]"));
        assert!(obj.contains_key("[REDACTED]#1"));
        for key in obj.keys() {
            assert!(!key.contains("alice@example.com"), "no PII in key: {key}");
            assert!(!key.contains("bob@example.com"), "no PII in key: {key}");
        }
        let mut values: Vec<&str> = obj
            .values()
            .map(|v| v.as_str().expect("string value"))
            .collect();
        values.sort_unstable();
        assert_eq!(values, vec!["alice-payload", "bob-payload"]);
    }

    /// I26-C regression: three colliding PII keys must receive incrementing
    /// suffixes (#1, #2) instead of overwriting one another.
    #[test]
    fn three_colliding_pii_keys_get_incrementing_suffixes() {
        let value = json!({
            "a@example.com": "value-a",
            "b@example.com": "value-b",
            "c@example.com": "value-c"
        });
        let out = filter(true).filter(value).expect("filter runs");
        let obj = out.as_object().expect("object");

        assert_eq!(obj.len(), 3);
        assert!(obj.contains_key("[REDACTED]"));
        assert!(obj.contains_key("[REDACTED]#1"));
        assert!(obj.contains_key("[REDACTED]#2"));
        let mut values: Vec<&str> = obj
            .values()
            .map(|v| v.as_str().expect("string value"))
            .collect();
        values.sort_unstable();
        assert_eq!(values, vec!["value-a", "value-b", "value-c"]);
    }

    /// I26-C regression: a redacted PII key colliding with an ordinary key
    /// that already equals the replacement string must not clobber it. Both
    /// the ordinary value and the redacted value survive.
    #[test]
    fn redacted_key_colliding_with_ordinary_key_preserves_both() {
        let value = json!({
            "[REDACTED]": "ordinary-value",
            "alice@example.com": "hidden-value"
        });
        let out = filter(true).filter(value).expect("filter runs");
        let obj = out.as_object().expect("object");

        assert_eq!(obj.len(), 2, "ordinary and redacted keys coexist");
        for key in obj.keys() {
            assert!(!key.contains("alice@example.com"), "no PII in key: {key}");
        }
        let mut values: Vec<&str> = obj
            .values()
            .map(|v| v.as_str().expect("string value"))
            .collect();
        values.sort_unstable();
        assert_eq!(values, vec!["hidden-value", "ordinary-value"]);
    }

    /// I26-C regression: an ordinary key that already occupies a suffix slot
    /// is respected, so uniquification skips it rather than overwriting it.
    #[test]
    fn suffix_slot_occupied_by_ordinary_key_is_skipped() {
        let value = json!({
            "[REDACTED]#1": "reserved-value",
            "alice@example.com": "alice-payload",
            "bob@example.com": "bob-payload"
        });
        let out = filter(true).filter(value).expect("filter runs");
        let obj = out.as_object().expect("object");

        assert_eq!(obj.len(), 3);
        assert_eq!(out["[REDACTED]#1"], "reserved-value");
        assert!(obj.contains_key("[REDACTED]"));
        assert!(obj.contains_key("[REDACTED]#2"), "skipped occupied #1 slot");
        let mut values: Vec<&str> = obj
            .values()
            .map(|v| v.as_str().expect("string value"))
            .collect();
        values.sort_unstable();
        assert_eq!(
            values,
            vec!["alice-payload", "bob-payload", "reserved-value"]
        );
    }

    /// I91-A regression: the replacement is inserted literally. With the old
    /// `&str` Replacer, `redact_replacement = "$0"` expands to the whole match
    /// and restores the PII (fail-open to the LLM). `NoExpand` must keep `$0`
    /// as text so no e-mail or API key survives redaction.
    #[test]
    fn dollar_significant_replacement_does_not_restore_pii() {
        let mut patterns = HashMap::new();
        patterns.insert(
            "email".into(),
            r#"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"#.into(),
        );
        patterns.insert(
            "api_key".into(),
            r#"(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*["']?([a-zA-Z0-9_\-]{20,})["']?"#
                .into(),
        );
        let filter = PiiFilter::from_config(PiiConfig {
            patterns,
            redact_replacement: "$0".into(),
            enabled: true,
        });

        let probe_value = "X".repeat(24);
        let input = json!({
            "email": "mail me at user@example.com",
            "probe_key": format!("{} = {}", concat!("api_", "key"), probe_value),
        });
        let out = filter.filter(input).expect("filter runs");

        // Literal "$0", not the captured match, must be written out.
        assert_eq!(out["email"], "mail me at $0");
        assert_eq!(out["probe_key"], "$0");

        // Defense in depth: no raw PII may survive anywhere in the output.
        let rendered = out.to_string();
        assert!(
            !rendered.contains("user@example.com"),
            "email leaked: {rendered}"
        );
        assert!(
            !rendered.contains(&probe_value),
            "sensitive token leaked: {rendered}"
        );
    }

    #[tokio::test]
    async fn oversized_pii_config_falls_back_to_shipped_defaults() {
        let path = std::env::temp_dir().join(format!(
            "jarvis_oversized_pii_{}.toml",
            uuid::Uuid::new_v4()
        ));
        let padding = "#".repeat((MAX_PII_CONFIG_BYTES as usize) + 1);
        std::fs::write(
            &path,
            format!("enabled = false\nredact_replacement = \"\"\n[patterns]\n{padding}\n"),
        )
        .expect("write oversized pii config");

        let cfg = crate::config::ContextConfig {
            pii_patterns_path: path.to_string_lossy().into_owned(),
            ..Default::default()
        };

        let filter = PiiFilter::new(&cfg).await.expect("fail-closed fallback");
        let _ = std::fs::remove_file(&path);
        let out = filter
            .filter(json!({ "contact": "user@example.com" }))
            .expect("filter runs");
        assert!(
            !out.to_string().contains("user@example.com"),
            "oversized config must fail closed to shipped default patterns: {out}"
        );
    }
}
