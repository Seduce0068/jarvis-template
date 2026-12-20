//! Configuration for Policy Engine

use anyhow::Result;
use figment::{
    Figment,
    providers::{Env, Format, Toml},
};
use serde::{Deserialize, Serialize};

/// Known placeholder kill-switch admin token. It is rejected at startup on
/// every path (blank tokens are rejected as well); it is not a usable secret
/// (see [`PolicyConfig::validate_kill_switch_admin_token`]).
pub const PLACEHOLDER_KILL_SWITCH_TOKEN: &str = "changeme";

/// Absolute default location of the policy TOML. The former CWD-relative
/// `config/policy.toml` was not found when the service was started outside
/// the repository root.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/jarvis/policy.toml";

/// Environment variable that overrides [`DEFAULT_CONFIG_PATH`].
pub const CONFIG_PATH_ENV: &str = "JARVIS_POLICY_CONFIG_PATH";

const ENV_PREFIX: &str = "JARVIS_POLICY_";

/// Select the TOML path from an optional environment override. Kept pure so
/// both branches are testable without mutating the process environment
/// (edition 2024 makes `set_var` unsafe and parallel tests racy).
fn resolve_config_path(override_path: Option<String>) -> String {
    override_path
        .filter(|path| !path.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_CONFIG_PATH.to_string())
}

/// Default human approval deadline, in seconds.
///
/// Aliased from [`jarvis_core::DEFAULT_APPROVAL_TIMEOUT_SECS`], the single
/// source of truth also used by the gateway's `DEFAULT_APPROVAL_WINDOW_SECS`.
/// The gateway derives `expires_at` from its window while this service expires
/// the request using `approval_timeout_secs`; a one-sided value change used to
/// silently drift the effective deadline. Keeping the alias here preserves the
/// existing `jarvis_policy::config::DEFAULT_APPROVAL_TIMEOUT_SECS` path while
/// making the agreement a compile-time fact instead of a comment.
pub const DEFAULT_APPROVAL_TIMEOUT_SECS: u64 = jarvis_core::DEFAULT_APPROVAL_TIMEOUT_SECS;

/// Unknown keys are rejected at load time: a one-character typo of an opt-in
/// guard such as `require_approval_api_token` must not silently leave it at
/// its default `false`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    pub grpc_addr: String,
    pub http_addr: String,
    pub cedar_policy_dir: String,
    pub casbin_model_path: String,
    pub casbin_policy_path: String,
    pub kill_switch_admin_token: String,
    /// Optional JSON file used to persist kill-switch state across restarts.
    /// Unset keeps the switch in memory (tests, ephemeral runs).
    pub kill_switch_state_path: Option<String>,
    /// Human approval deadline in seconds. Configure this to the same value
    /// as the gateway's `JARVIS_MCP_GW_APPROVAL_WINDOW_SECS`
    /// (see [`DEFAULT_APPROVAL_TIMEOUT_SECS`]); both sides describe one
    /// deadline and must be changed together.
    pub approval_timeout_secs: u64,
    /// Upper bound on simultaneously pending approval requests.
    #[serde(default = "default_approval_max_pending")]
    pub approval_max_pending: usize,
    /// Optional bearer token for the HTTP approval endpoints. When unset
    /// (the default), behavior is unchanged; set it before exposing the
    /// listener beyond loopback.
    #[serde(default)]
    pub approval_api_token: Option<String>,
    /// Optional separate token for the approve/deny routes only. When set,
    /// decisions must present this value in `X-Jarvis-Approval-Token` while
    /// request/list/status keep using `approval_api_token`. This prevents a
    /// caller holding the gateway API token from approving its own request.
    /// Unset (default) keeps the legacy single-token behavior.
    #[serde(default)]
    pub approval_admin_token: Option<String>,
    /// Opt-in P0-1 guard: when true, approval endpoints fail closed with 503
    /// while `approval_api_token` is unset. Default false keeps the legacy
    /// loopback-only, unauthenticated behavior.
    #[serde(default)]
    pub require_approval_api_token: bool,
    /// Legacy compatibility key. The placeholder kill-switch token is now
    /// rejected unconditionally, so this flag no longer gates that check; it
    /// stays parsed to avoid breaking older configs under
    /// `deny_unknown_fields`.
    #[serde(default)]
    pub require_kill_switch_admin_token: bool,
    /// Opt-in I8-E guard: when true, startup fails if
    /// `kill_switch_state_path` is unset (or blank). Without a durable state
    /// file an activated kill switch is lost on restart and automated actions
    /// resume. Default false keeps the legacy in-memory + warn behavior.
    #[serde(default)]
    pub require_kill_switch_state_path: bool,
    /// Optional PostgreSQL connection URL for durable approval persistence
    /// (I29-A, 案A). A non-blank URL makes `PolicyEngine::new` open the store
    /// via `PgApprovalPersistence::connect(pg_url).await?`; an unset/blank URL
    /// keeps the Noop/in-memory store (legacy behavior). With
    /// `require_approval_persistence` enabled, a missing URL fails startup
    /// closed through `validate_approval_persistence`. The URL itself is
    /// never logged or echoed into errors because it may embed credentials.
    #[serde(default)]
    pub pg_url: Option<String>,
    /// Opt-in guard: when true, startup fails closed if `pg_url` is unset (or
    /// blank), because approval decisions would otherwise be lost on restart.
    /// Default false keeps the legacy in-memory + warn-only behavior.
    #[serde(default)]
    pub require_approval_persistence: bool,
    /// Legacy compatibility key, parsed but intentionally inert: authorization
    /// is always deny-by-default and `PolicyEngine::new` warns if this is false.
    /// See `lib.rs` (`default_deny = false is ignored`) and the test
    /// `default_deny_is_kept_for_compatibility`. Do not read this as a switch.
    pub default_deny: bool,
}

fn default_approval_max_pending() -> usize {
    crate::approval::DEFAULT_MAX_PENDING
}

impl PolicyConfig {
    /// Load from the absolute [`DEFAULT_CONFIG_PATH`], or from the path in
    /// [`CONFIG_PATH_ENV`] when it is set and non-blank, with `JARVIS_POLICY_*`
    /// environment overrides applied on top.
    pub fn load() -> Result<Self> {
        let path = resolve_config_path(std::env::var(CONFIG_PATH_ENV).ok());
        Self::load_from_path(&path)
    }

    /// Parse a config from an explicit TOML path. Split out from [`Self::load`]
    /// so path selection is testable without touching the process environment.
    fn load_from_path(path: &str) -> Result<Self> {
        Self::load_from_path_with(path, Env::prefixed(ENV_PREFIX).ignore(&["config_path"]))
    }

    /// Same parse + startup-validation chain as [`Self::load_from_path`], with
    /// the override provider injected. Tests merge a `Serialized` value after
    /// the env provider so an ambient `JARVIS_POLICY_*` value cannot turn the
    /// fail-closed assertions into a vacuous pass, without mutating env vars.
    fn load_from_path_with<P: figment::Provider>(path: &str, overrides: P) -> Result<Self> {
        let config: PolicyConfig = Figment::new()
            .merge(Toml::file(path))
            // Flat snake_case fields: do NOT use figment's Env split, which
            // would turn JARVIS_POLICY_GRPC_ADDR into the nested key `grpc.addr`.
            // The config-path variable only selects the file, so keep it out
            // of the field provider as well.
            .merge(overrides)
            .extract()?;
        // I8-E fail-closed guard: enforce at load time so the real binary
        // aborts before any service starts when a durable state path is
        // required but missing.
        config.validate_kill_switch_state_path()?;
        config.validate_kill_switch_admin_token()?;
        // R4-A: a configured-but-blank approval token would let an empty
        // `X-Jarvis-Approval-Token` header match through `constant_time_eq`,
        // opening approve/deny to any caller. Fail closed at startup.
        config.validate_approval_tokens()?;
        config.validate_approval_persistence()?;
        if config
            .kill_switch_state_path
            .as_deref()
            .is_none_or(|path| path.trim().is_empty())
        {
            tracing::warn!(
                "kill_switch_state_path is unset; kill switch state is \
                 in-memory only and will not survive a restart"
            );
        }
        if config
            .pg_url
            .as_deref()
            .is_none_or(|url| url.trim().is_empty())
        {
            tracing::warn!(
                "pg_url is unset; approval requests and decisions are \
                 in-memory only and will not survive a restart"
            );
        }
        Ok(config)
    }
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            grpc_addr: "127.0.0.1:50051".into(),
            http_addr: "127.0.0.1:8081".into(),
            cedar_policy_dir: "/etc/jarvis/policy".into(),
            casbin_model_path: "/etc/jarvis/policy/casbin_model.conf".into(),
            casbin_policy_path: "/etc/jarvis/policy/casbin_policy.csv".into(),
            kill_switch_admin_token: PLACEHOLDER_KILL_SWITCH_TOKEN.into(),
            kill_switch_state_path: None,
            // Mirrored by jarvis-mcp-gw's APPROVAL_WINDOW_ENV default (300).
            approval_timeout_secs: DEFAULT_APPROVAL_TIMEOUT_SECS,
            approval_max_pending: default_approval_max_pending(),
            approval_api_token: None,
            approval_admin_token: None,
            require_approval_api_token: false,
            require_kill_switch_admin_token: false,
            require_kill_switch_state_path: false,
            pg_url: None,
            require_approval_persistence: false,
            default_deny: true,
        }
    }
}

impl PolicyConfig {
    pub fn kill_switch_admin_token(&self) -> &str {
        &self.kill_switch_admin_token
    }

    /// Fail-closed startup validation of the kill-switch admin token.
    ///
    /// A blank (unset or whitespace-only) token is rejected unconditionally:
    /// an empty admin token would make `KillSwitch::verify_admin_token("")`
    /// succeed, so any caller able to send an empty header could arm or
    /// disarm the emergency stop.
    ///
    /// The known [`PLACEHOLDER_KILL_SWITCH_TOKEN`] is now rejected on every
    /// path as well. Previously it was only rejected when
    /// `require_kill_switch_admin_token` was enabled, which left a default
    /// deployment controlling the emergency stop with a publicly known
    /// credential. The legacy flag is still parsed for compatibility but no
    /// longer gates this check.
    ///
    /// Both the file-based path (`load()` -> `load_from_path_with`) and the
    /// programmatic path (`PolicyEngine::new`) call this single validator.
    ///
    /// No configured secret is interpolated into either error: secrets must
    /// never reach logs. The errors name only the public
    /// [`PLACEHOLDER_KILL_SWITCH_TOKEN`] marker and the env override, not the
    /// configured value.
    pub fn validate_kill_switch_admin_token(&self) -> Result<()> {
        if self.kill_switch_admin_token.trim().is_empty() {
            anyhow::bail!(
                "kill_switch_admin_token is unset or blank; set \
                 JARVIS_POLICY_KILL_SWITCH_ADMIN_TOKEN to a non-empty secret \
                 before starting the policy service"
            );
        }
        if self.kill_switch_admin_token == PLACEHOLDER_KILL_SWITCH_TOKEN {
            anyhow::bail!(
                "kill switch admin token is still the known placeholder value \
                 '{}'; set JARVIS_POLICY_KILL_SWITCH_ADMIN_TOKEN to a real \
                 secret (require_kill_switch_admin_token is now unconditional)",
                PLACEHOLDER_KILL_SWITCH_TOKEN
            );
        }
        Ok(())
    }

    /// Fail-closed startup validation of the optional approval tokens (R4-A).
    ///
    /// A token that is present but blank (empty or whitespace-only) is
    /// rejected unconditionally: the HTTP `require_approval_token` gate would
    /// otherwise compare a blank presented header against a blank configured
    /// value and let any caller decide approval requests. `None` (unset) stays
    /// valid and keeps the legacy loopback-only behavior.
    ///
    /// Both errors are fixed literals: no configured token value is ever
    /// interpolated, so secrets cannot reach startup logs.
    pub fn validate_approval_tokens(&self) -> Result<()> {
        if self
            .approval_api_token
            .as_deref()
            .is_some_and(|token| token.trim().is_empty())
        {
            anyhow::bail!(
                "approval_api_token is set but blank; set \
                 JARVIS_POLICY_APPROVAL_API_TOKEN to a non-empty secret or \
                 unset it before starting the policy service"
            );
        }
        if self
            .approval_admin_token
            .as_deref()
            .is_some_and(|token| token.trim().is_empty())
        {
            anyhow::bail!(
                "approval_admin_token is set but blank; set \
                 JARVIS_POLICY_APPROVAL_ADMIN_TOKEN to a non-empty secret or \
                 unset it before starting the policy service"
            );
        }
        Ok(())
    }

    /// Fail-closed startup validation for the I8-E guard.
    ///
    /// When `require_kill_switch_state_path` is enabled, a missing or blank
    /// state path aborts startup: without a durable state file an activated
    /// kill switch is lost on restart and automated actions would resume.
    /// With the guard off this is a no-op, preserving the legacy in-memory
    /// behavior. Kept public so callers that build a `PolicyConfig`
    /// programmatically (rather than via [`Self::load`]) can enforce the same
    /// guard before constructing a `PolicyEngine`.
    pub fn validate_kill_switch_state_path(&self) -> Result<()> {
        let path_missing = self
            .kill_switch_state_path
            .as_deref()
            .is_none_or(|path| path.trim().is_empty());
        if self.require_kill_switch_state_path && path_missing {
            anyhow::bail!(
                "kill_switch_state_path is unset but \
                 require_kill_switch_state_path = true; set \
                 JARVIS_POLICY_KILL_SWITCH_STATE_PATH so an emergency stop \
                 survives a restart"
            );
        }
        Ok(())
    }

    /// Fail-closed startup validation for approval persistence (I29-A).
    ///
    /// When `require_approval_persistence` is enabled, a missing or blank
    /// `pg_url` aborts startup: decisions would otherwise be lost on restart
    /// while the operator believes they are durable. With the guard off this
    /// is a no-op, preserving the legacy in-memory + warn-only behavior.
    ///
    /// This only validates configuration: no connection is attempted here and
    /// the URL value is never interpolated into the error. The connection is
    /// opened later by `PolicyEngine::new` when a non-blank URL is configured.
    /// Kept public so callers that build a `PolicyConfig` programmatically can
    /// enforce the same guard before constructing a `PolicyEngine`.
    pub fn validate_approval_persistence(&self) -> Result<()> {
        let url_missing = self
            .pg_url
            .as_deref()
            .is_none_or(|url| url.trim().is_empty());
        if self.require_approval_persistence && url_missing {
            anyhow::bail!(
                "pg_url is unset but require_approval_persistence = true; set \
                 JARVIS_POLICY_PG_URL so approval decisions survive a restart"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
