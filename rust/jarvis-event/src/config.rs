//! Configuration for Event Normalizer

use anyhow::Result;
use figment::{
    Figment,
    providers::{Env, Format, Toml},
};
pub(crate) use jarvis_core::constant_time_eq;
use serde::{Deserialize, Serialize};
use std::sync::{Mutex, OnceLock};

/// Absolute default location of the event TOML. The former CWD-relative
/// `config/event.toml` was not found when the service was started outside
/// the repository root.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/jarvis/event.toml";

/// Environment variable that overrides [`DEFAULT_CONFIG_PATH`].
pub const CONFIG_PATH_ENV: &str = "JARVIS_EVENT_CONFIG_PATH";

const ENV_PREFIX: &str = "JARVIS_EVENT_";

/// Select the TOML path from an optional environment override. Kept pure so
/// both branches are testable without mutating the process environment
/// (edition 2024 makes `set_var` unsafe and parallel tests racy).
fn resolve_config_path(override_path: Option<String>) -> String {
    override_path
        .filter(|path| !path.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_CONFIG_PATH.to_string())
}

/// Selects how `Normalizer` obtains context for an event.
///
/// `InProcess` is the default and keeps the slice-1 `DefaultContextProvider`
/// route (an embedded `ContextBuilder`) byte-for-byte. `Grpc` is opt-in and
/// routes through `GrpcContextProvider` to the context sidecar, which is what
/// lets the additive `source` / `timestamp` fields survive the hop.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextMode {
    #[default]
    InProcess,
    Grpc,
}

/// Default endpoint of the context sidecar (its existing gRPC listen port).
fn default_context_grpc_addr() -> String {
    "http://127.0.0.1:50054".to_string()
}

/// HTTP header and gRPC metadata key carrying the event admin token.
pub(crate) const EVENT_TOKEN_HEADER: &str = "x-jarvis-event-token";

/// Unix-seconds header the 8085 webhook gate requires when
/// [`EventConfig::webhook_signing_secret`] is configured.
pub(crate) const WEBHOOK_TIMESTAMP_HEADER: &str = "x-jarvis-event-timestamp";

/// Delivery-id header the 8085 webhook gate requires when
/// [`EventConfig::webhook_signing_secret`] is configured. Doubles as the
/// replay-protection key.
pub(crate) const WEBHOOK_DELIVERY_HEADER: &str = "x-jarvis-event-delivery";

/// HMAC-SHA256 signature header (`sha256=<64 hex>`) for the 8085 webhook gate.
pub(crate) const WEBHOOK_SIGNATURE_HEADER: &str = "x-jarvis-event-signature";

/// Environment variable mapped to [`EventConfig::admin_token`] by the
/// `JARVIS_EVENT_` figment prefix. Kept as a constant so a typo cannot
/// silently disable the ingress gate.
const ADMIN_TOKEN_ENV_KEY: &str = "JARVIS_EVENT_ADMIN_TOKEN";

/// Environment variable that overrides the OpenCode probe URL. Figment's
/// `JARVIS_EVENT_` prefix maps it to [`EventConfig::opencode_url`] during
/// `load`; this key is the one place the transport-side fallback reads it so
/// `http.rs` no longer resolves the variable on its own.
pub(crate) const OPENCODE_URL_ENV_KEY: &str = "JARVIS_EVENT_OPENCODE_URL";

/// Environment variable mapped to [`EventConfig::webhook_token`] by the
/// `JARVIS_EVENT_` figment prefix. Read only as the embedded-caller fallback
/// of [`webhook_auth`], mirroring [`ADMIN_TOKEN_ENV_KEY`].
const WEBHOOK_TOKEN_ENV_KEY: &str = "JARVIS_EVENT_WEBHOOK_TOKEN";

/// Environment variable mapped to [`EventConfig::webhook_signing_secret`] by
/// the `JARVIS_EVENT_` figment prefix.
const WEBHOOK_SIGNING_SECRET_ENV_KEY: &str = "JARVIS_EVENT_WEBHOOK_SIGNING_SECRET";

/// Process-wide snapshot of the effective admin token, published by
/// [`EventConfig::load`].
///
/// `EventNormalizer` passes only an `Arc<Normalizer>` to the HTTP/gRPC
/// `serve` entry points (signatures fixed in `lib.rs`), and `Normalizer` lives
/// in a sibling module so its private `config` is not reachable from the
/// transport modules. Publishing the already-merged value here lets both TOML
/// and environment configuration drive the gate without touching those call
/// sites. `None` means "no token configured" (legacy loopback behavior).
///
/// The `Mutex` wrapper exists only so `#[cfg(test)]` can reset the snapshot;
/// production reads/writes keep the bare `OnceLock` first-wins semantics.
static INGRESS_ADMIN_TOKEN: Mutex<OnceLock<Option<String>>> = Mutex::new(OnceLock::new());

/// Publish the effective token before any listener starts. Only the first
/// value wins; the value itself is never logged.
pub(crate) fn publish_admin_token(token: Option<String>) {
    let snapshot = match INGRESS_ADMIN_TOKEN.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if snapshot.set(token).is_err() {
        tracing::warn!("event admin token already published; keeping the first value");
    }
}

/// Effective token for HTTP/gRPC ingress authentication.
///
/// Uses the value published by [`EventConfig::load`] when available, and falls
/// back to the environment for embedded callers that never invoked it.
pub(crate) fn ingress_admin_token() -> Option<String> {
    let snapshot = match INGRESS_ADMIN_TOKEN.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    match snapshot.get() {
        Some(token) => token.clone(),
        None => std::env::var(ADMIN_TOKEN_ENV_KEY)
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty()),
    }
}

/// Clear the process-wide snapshot so tests do not depend on execution order.
/// Test-only: production code has no path that unpublishes a token.
#[cfg(test)]
fn reset_admin_token_for_test() {
    let mut snapshot = match INGRESS_ADMIN_TOKEN.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    *snapshot = OnceLock::new();
}

/// Process-wide snapshot of the effective 8085 webhook credentials, published
/// by [`EventConfig::load`].
///
/// `start_webhook_server` only receives an `Arc<Normalizer>`, so the webhook
/// gate mirrors the ingress/admin-token pattern: the already-merged
/// (token, signing secret) pair is published here and read by the transport.
/// `(None, None)` means "no factor configured"; the gate then rejects every
/// request (fail-closed) instead of inheriting the legacy open path.
///
/// The `Mutex` wrapper exists only so `#[cfg(test)]` can reset the snapshot;
/// production reads/writes keep the bare `OnceLock` first-wins semantics.
static WEBHOOK_AUTH: Mutex<OnceLock<(Option<String>, Option<String>)>> =
    Mutex::new(OnceLock::new());

/// Collapse a configured value to `None` when it is unset or blank after
/// trimming. Applied on both sides (publish and read) so an embedded caller
/// cannot inject a whitespace-only secret that would otherwise be used as an
/// HMAC key. Also the single normalizer for the 8085 gate's signing secret.
pub(crate) fn effective_secret(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

/// Publish the effective webhook credentials before the 8085 listener starts.
/// Only the first pair wins; neither value is ever logged.
pub(crate) fn publish_webhook_auth(token: Option<String>, signing_secret: Option<String>) {
    let snapshot = match WEBHOOK_AUTH.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if snapshot
        .set((effective_secret(token), effective_secret(signing_secret)))
        .is_err()
    {
        tracing::warn!("webhook auth already published; keeping the first value");
    }
}

/// Effective webhook credentials for the 8085 gate.
///
/// Uses the pair published by [`EventConfig::load`] when available, and falls
/// back to the environment for embedded callers that never invoked it.
pub(crate) fn webhook_auth() -> (Option<String>, Option<String>) {
    let snapshot = match WEBHOOK_AUTH.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    match snapshot.get() {
        Some(pair) => pair.clone(),
        None => (
            effective_secret(std::env::var(WEBHOOK_TOKEN_ENV_KEY).ok()),
            effective_secret(std::env::var(WEBHOOK_SIGNING_SECRET_ENV_KEY).ok()),
        ),
    }
}

/// Clear the process-wide snapshot so tests do not depend on execution order.
/// Test-only: production code has no path that unpublishes webhook auth.
#[cfg(test)]
fn reset_webhook_auth_for_test() {
    let mut snapshot = match WEBHOOK_AUTH.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    *snapshot = OnceLock::new();
}

/// Process-wide snapshot of the effective OpenCode URL, published by
/// [`EventConfig::load`].
///
/// `EventNormalizer` passes only an `Arc<Normalizer>` to the HTTP `serve`
/// entry point and `Normalizer` lives in a sibling module, so `http.rs` cannot
/// read its private `config`. Publishing the already-merged value here lets
/// the `/health` TCP probe use the same TOML + `JARVIS_EVENT_OPENCODE_URL`
/// resolution as the rest of the service (the admin-token gate uses the same
/// pattern). An unset snapshot means "no config was loaded" (embedded callers).
///
/// The `Mutex` wrapper exists only so `#[cfg(test)]` can reset the snapshot;
/// production reads/writes keep the bare `OnceLock` first-wins semantics.
static OPENCODE_PROBE_URL: Mutex<OnceLock<String>> = Mutex::new(OnceLock::new());

/// Publish the effective OpenCode URL before any listener starts. Only the
/// first value wins; the value can be a local URL, so it is never logged.
pub(crate) fn publish_opencode_url(url: String) {
    let snapshot = match OPENCODE_PROBE_URL.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if snapshot.set(url).is_err() {
        tracing::warn!("opencode probe URL already published; keeping the first value");
    }
}

/// Effective OpenCode URL for the `/health` probe.
///
/// Returns the value published by [`EventConfig::load`] (the fully merged
/// TOML + env result) when available. Embedded callers that never loaded a
/// config fall back to `JARVIS_EVENT_OPENCODE_URL` and then the shipped
/// default, preserving the old behavior without any env access in the
/// transport layer.
pub(crate) fn opencode_probe_url() -> String {
    let snapshot = match OPENCODE_PROBE_URL.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    snapshot.get().cloned().unwrap_or_else(|| {
        std::env::var(OPENCODE_URL_ENV_KEY)
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| EventConfig::default().opencode_url().to_owned())
    })
}

/// Clear the process-wide snapshot so tests do not depend on execution order.
/// Test-only: production code has no path that unpublishes a URL.
#[cfg(test)]
fn reset_opencode_url_for_test() {
    let mut snapshot = match OPENCODE_PROBE_URL.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    *snapshot = OnceLock::new();
}

// constant_time_eq is imported from jarvis_core (shared primitive);
// do not fork a private copy here.
/// Authorize a presented token against the configured value.
///
/// A missing/blank configured token keeps the legacy unauthenticated loopback
/// path. A missing or non-UTF-8 presented value is never valid when a token is
/// configured. Neither value is logged.
pub(crate) fn token_matches(expected: Option<&str>, presented: Option<&str>) -> bool {
    let Some(expected) = expected.map(str::trim).filter(|t| !t.is_empty()) else {
        return true;
    };
    let Some(presented) = presented else {
        return false;
    };
    constant_time_eq(expected, presented)
}

/// Unknown keys are rejected at load time: a one-character typo of an
/// opt-in security key such as `admin_token` must not be silently ignored.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventConfig {
    pub grpc_addr: String,
    pub http_addr: String,
    pub webhook_addr: String,
    pub ha_url: String,
    #[serde(default)]
    pub ha_token: String,
    pub android_mcp_url: String,
    /// OpenCode server URL that receives policy-approved events.
    pub opencode_url: String,
    /// OpenCode location (working directory) used for agent sessions.
    pub opencode_location: String,
    /// OpenCode server password (when the server requires authentication).
    #[serde(default)]
    pub opencode_password: Option<String>,
    pub policy_grpc_addr: String,
    /// Optional shared secret for `/v1/events` and gRPC `EmitEvent`. The 8085
    /// webhook endpoints have their own credentials ([`Self::webhook_token`] /
    /// [`Self::webhook_signing_secret`]) and are not gated by this value.
    /// `JARVIS_EVENT_ADMIN_TOKEN` maps here through the figment env prefix.
    /// Unset keeps the legacy unauthenticated loopback behavior; a configured
    /// but blank value aborts startup (fail-closed).
    #[serde(default)]
    pub admin_token: Option<String>,
    /// Optional shared token for the four 8085 webhook endpoints, sent in
    /// `x-jarvis-event-token`. `JARVIS_EVENT_WEBHOOK_TOKEN` maps here through
    /// the figment env prefix. Unset/blank leaves the token factor off; when
    /// this and [`Self::webhook_signing_secret`] are both unset the gate
    /// rejects every webhook request (fail-closed). A configured but blank
    /// value aborts startup.
    ///
    /// INVARIANT: when both this and [`Self::webhook_signing_secret`] are set
    /// the gate requires both (`AND`); per-route factor selection is not
    /// supported, so a route can never be configured to accept one factor only.
    #[serde(default)]
    pub webhook_token: Option<String>,
    /// Optional HMAC-SHA256 secret for the four 8085 webhook endpoints. When
    /// set, `x-jarvis-event-timestamp`, `x-jarvis-event-delivery` and
    /// `x-jarvis-event-signature` are mandatory and a replayed delivery id is
    /// rejected. `JARVIS_EVENT_WEBHOOK_SIGNING_SECRET` maps here through the
    /// figment env prefix; a configured but blank value aborts startup.
    /// Requires the same `AND` with [`Self::webhook_token`] as described there.
    #[serde(default)]
    pub webhook_signing_secret: Option<String>,
    /// Context backend selection. Missing/legacy configs stay on `in_process`.
    #[serde(default)]
    pub context_mode: ContextMode,
    /// gRPC endpoint of the context sidecar (only read in `grpc` mode).
    #[serde(default = "default_context_grpc_addr")]
    pub context_grpc_addr: String,
    /// Optional `x-jarvis-context-token` value for `BuildContext` calls.
    /// Blank/unset keeps the legacy unauthenticated loopback path.
    #[serde(default)]
    pub context_grpc_token: Option<String>,
}

impl EventConfig {
    /// Load from the absolute [`DEFAULT_CONFIG_PATH`], or from the path in
    /// [`CONFIG_PATH_ENV`] when it is set and non-blank, with `JARVIS_EVENT_*`
    /// environment overrides applied on top.
    ///
    /// The default file may be absent on real hosts: configuration is supplied
    /// by the `JARVIS_EVENT_*` Env provider (`bws run` / systemd), so the
    /// service starts with no TOML on disk. `Toml::file` simply contributes no
    /// data for a missing file; every required field then comes from the
    /// environment.
    pub fn load() -> Result<Self> {
        let path = resolve_config_path(std::env::var(CONFIG_PATH_ENV).ok());
        Self::load_from_path(&path)
    }

    /// Parse a config from an explicit TOML path. Split out from [`Self::load`]
    /// so path selection is testable without touching the process environment.
    fn load_from_path(path: &str) -> Result<Self> {
        Self::load_from_path_with(path, Env::prefixed(ENV_PREFIX).ignore(&["config_path"]))
    }

    /// Same parse + publish chain as [`Self::load_from_path`], with the
    /// override provider injected. Tests merge a `Serialized` value after the
    /// env provider so an ambient `JARVIS_EVENT_ADMIN_TOKEN` cannot mask the
    /// value under test, without mutating process-wide env vars.
    fn load_from_path_with<P: figment::Provider>(path: &str, overrides: P) -> Result<Self> {
        // Flat snake_case fields: do NOT use figment's Env split, which would
        // turn JARVIS_EVENT_GRPC_ADDR into the nested key `grpc.addr`.
        // The config-path variable only selects the file, so keep it out of
        // the field provider as well.
        let config: EventConfig = Figment::new()
            .merge(Toml::file(path))
            .merge(overrides)
            .extract()?;
        // I99-A: a configured-but-blank token would otherwise collapse to
        // `None` in `admin_token()` and silently leave the `/v1/events` HTTP
        // and gRPC `EmitEvent` admin gates unauthenticated. The 8085 webhook
        // gate has its own credentials and its own check below. Fail closed at
        // startup, before any value is published.
        config.validate_admin_token()?;
        config.validate_webhook_auth()?;
        publish_admin_token(config.admin_token().map(str::to_owned));
        publish_webhook_auth(
            config.webhook_token().map(str::to_owned),
            config.webhook_signing_secret().map(str::to_owned),
        );
        // I100-B: publish the fully resolved URL so the HTTP `/health` probe
        // sees TOML values, not just the env var or the shipped default.
        publish_opencode_url(config.opencode_url().to_owned());
        Ok(config)
    }

    /// Fail-closed startup validation of the optional admin token (I99-A).
    ///
    /// A token that is present but blank (empty or whitespace-only) is
    /// rejected: `admin_token()` would otherwise treat it as unset and both
    /// the HTTP `x-jarvis-event-token` gate and the gRPC metadata gate would
    /// fall back to the legacy unauthenticated loopback path. `None` (unset)
    /// stays valid and keeps that legacy behavior for compatibility.
    ///
    /// The error is a fixed literal: no configured token value is ever
    /// interpolated, so secrets cannot reach startup logs.
    pub fn validate_admin_token(&self) -> Result<()> {
        if self
            .admin_token
            .as_deref()
            .is_some_and(|token| token.trim().is_empty())
        {
            anyhow::bail!(
                "admin_token is set but blank; set JARVIS_EVENT_ADMIN_TOKEN \
                 to a non-empty secret or unset it before starting the service"
            );
        }
        Ok(())
    }

    pub fn ha_token(&self) -> &str {
        &self.ha_token
    }

    /// Effective OpenCode base URL after TOML + `JARVIS_EVENT_OPENCODE_URL`
    /// merging. This is the single value published at load time and used by
    /// the `/health` probe; callers must not resolve the env var themselves.
    pub fn opencode_url(&self) -> &str {
        &self.opencode_url
    }

    /// Returns the trimmed token, or `None` when unset/blank. A configured
    /// blank value is rejected at startup by [`Self::validate_admin_token`];
    /// this filter only guards direct callers (defense in depth).
    pub fn admin_token(&self) -> Option<&str> {
        self.admin_token
            .as_deref()
            .map(str::trim)
            .filter(|token| !token.is_empty())
    }

    /// Trimmed token for the context gRPC sidecar; blank means "no token".
    pub fn context_grpc_token(&self) -> Option<&str> {
        self.context_grpc_token
            .as_deref()
            .map(str::trim)
            .filter(|token| !token.is_empty())
    }

    /// Trimmed webhook token, or `None` when unset/blank. A configured blank
    /// value is rejected at startup by [`Self::validate_webhook_auth`].
    pub fn webhook_token(&self) -> Option<&str> {
        self.webhook_token
            .as_deref()
            .map(str::trim)
            .filter(|token| !token.is_empty())
    }

    /// Trimmed webhook HMAC secret, or `None` when unset/blank. A configured
    /// blank value is rejected at startup by [`Self::validate_webhook_auth`].
    pub fn webhook_signing_secret(&self) -> Option<&str> {
        self.webhook_signing_secret
            .as_deref()
            .map(str::trim)
            .filter(|secret| !secret.is_empty())
    }

    /// Fail-closed startup validation of the optional webhook credentials.
    ///
    /// A present-but-blank value would otherwise collapse to "unset": a blank
    /// `webhook_signing_secret` would drop HMAC verification while leaving the
    /// token factor in place, i.e. the gate would run with fewer factors than
    /// the operator configured. Startup aborts instead. The error text only
    /// names the key; no configured value is interpolated.
    pub fn validate_webhook_auth(&self) -> Result<()> {
        for (key, configured, effective) in [
            ("webhook_token", &self.webhook_token, self.webhook_token()),
            (
                "webhook_signing_secret",
                &self.webhook_signing_secret,
                self.webhook_signing_secret(),
            ),
        ] {
            if configured.is_some() && effective.is_none() {
                anyhow::bail!(
                    "{key} is set but blank; set JARVIS_EVENT_WEBHOOK_TOKEN / \
                     JARVIS_EVENT_WEBHOOK_SIGNING_SECRET to a non-empty secret or \
                     unset it before starting the service"
                );
            }
        }
        Ok(())
    }
}

/// Redacted `Debug`: a derived implementation would print `admin_token` (and
/// other secrets) into any config dump, violating the "never log token values"
/// contract.
impl std::fmt::Debug for EventConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventConfig")
            .field("grpc_addr", &self.grpc_addr)
            .field("http_addr", &self.http_addr)
            .field("webhook_addr", &self.webhook_addr)
            .field("ha_url", &self.ha_url)
            .field("ha_token", &"<redacted>")
            .field("android_mcp_url", &self.android_mcp_url)
            .field("opencode_url", &self.opencode_url)
            .field("opencode_location", &self.opencode_location)
            .field("opencode_password", &"<redacted>")
            .field("policy_grpc_addr", &self.policy_grpc_addr)
            .field("admin_token", &"<redacted>")
            .field("webhook_token", &"<redacted>")
            .field("webhook_signing_secret", &"<redacted>")
            .field("context_mode", &self.context_mode)
            .field("context_grpc_addr", &self.context_grpc_addr)
            .field("context_grpc_token", &"<redacted>")
            .finish()
    }
}

impl Default for EventConfig {
    fn default() -> Self {
        Self {
            grpc_addr: "127.0.0.1:50053".into(),
            http_addr: "127.0.0.1:8083".into(),
            webhook_addr: "127.0.0.1:8085".into(),
            ha_url: "http://homeassistant.local:8123".into(),
            ha_token: "".into(),
            android_mcp_url: "http://127.0.0.1:8765".into(),
            opencode_url: "http://127.0.0.1:49374".into(),
            opencode_location: "/home/jarvis/repos".into(),
            opencode_password: None,
            policy_grpc_addr: "http://127.0.0.1:50051".into(),
            admin_token: None,
            webhook_token: None,
            webhook_signing_secret: None,
            context_mode: ContextMode::InProcess,
            context_grpc_addr: default_context_grpc_addr(),
            context_grpc_token: None,
        }
    }
}

#[cfg(test)]
mod tests;
