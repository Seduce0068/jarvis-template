use serde::{Deserialize, Serialize};
use std::fmt;

/// Env var for the policy service's loopback HTTP base URL.
pub const ENV_POLICY_HTTP_URL: &str = "JARVIS_POLICY_HTTP_URL";
/// Base URL used when [`ENV_POLICY_HTTP_URL`] is unset.
pub const DEFAULT_POLICY_HTTP_URL: &str = "http://127.0.0.1:8081";

/// Canonical env var for the gateway-facing approval API token (list/request/status).
pub const ENV_APPROVAL_API_TOKEN: &str = "JARVIS_POLICY_APPROVAL_API_TOKEN";
/// Deprecated alias, honoured temporarily with a startup warning.
pub const ENV_LEGACY_APPROVAL_TOKEN: &str = "JARVIS_POLICY_APPROVAL_TOKEN";
/// Env var for the token guarding approve/deny on the policy side.
pub const ENV_APPROVAL_ADMIN_TOKEN: &str = "JARVIS_POLICY_APPROVAL_ADMIN_TOKEN";

/// A secret value whose `Debug` output never contains the secret itself.
#[derive(Clone)]
pub(super) struct RedactedToken(String);

impl RedactedToken {
    pub(super) fn new(value: String) -> Self {
        Self(value)
    }

    pub(super) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RedactedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RedactedToken(<redacted>)")
    }
}

/// Version marker for the two-token bundle transported through the single
/// `Option<String>` channel exposed by `ApprovalsView::new` (which lives in a
/// file outside this change's scope). Env values cannot contain NUL, and the
/// payload is JSON behind this marker, so plain legacy tokens stay unambiguous.
pub(super) const TOKEN_WIRE_PREFIX: &str = "jarvis-tokens-v1:";

/// Tokens resolved for the two approval scopes.
///
/// Mirrors `jarvis-policy`: API routes (request/list/status) use `api_token`,
/// while approve/deny use `admin_token` and fall back to `api_token` when no
/// admin token is configured.
#[derive(Clone)]
pub struct PolicyTokens {
    pub(super) api_token: Option<String>,
    pub(super) admin_token: Option<String>,
    /// True when only the deprecated env alias supplied the API token.
    legacy_api_env_used: bool,
}

impl PolicyTokens {
    pub(super) fn new(api_token: Option<String>, admin_token: Option<String>) -> Self {
        Self {
            api_token,
            admin_token,
            legacy_api_env_used: false,
        }
    }

    /// Effective token for approve/deny: admin token, else API token fallback.
    /// Test-only: the runtime scope resolution lives on `PolicyClient`.
    #[cfg(test)]
    pub(super) fn effective_admin_token(&self) -> Option<&str> {
        self.admin_token.as_deref().or(self.api_token.as_deref())
    }

    /// Whether startup should warn about the deprecated env alias.
    pub fn legacy_api_env_used(&self) -> bool {
        self.legacy_api_env_used
    }

    /// Serialize both tokens into the single `Option<String>` channel.
    /// Returns `None` when no token is configured at all.
    pub fn encode(&self) -> Option<String> {
        if self.api_token.is_none() && self.admin_token.is_none() {
            return None;
        }
        #[derive(Serialize)]
        struct Wire<'a> {
            api: Option<&'a str>,
            admin: Option<&'a str>,
        }
        let wire = Wire {
            api: self.api_token.as_deref(),
            admin: self.admin_token.as_deref(),
        };
        let json = serde_json::to_string(&wire).expect("token wire is infallible");
        Some(format!("{TOKEN_WIRE_PREFIX}{json}"))
    }

    /// Decode a channel value. Anything without the version marker is a plain
    /// legacy token used for both scopes (the old single-token contract).
    pub(super) fn decode_or_legacy(raw: Option<String>) -> Self {
        let Some(raw) = raw else {
            return Self::new(None, None);
        };
        if let Some(json) = raw.strip_prefix(TOKEN_WIRE_PREFIX) {
            #[derive(Deserialize)]
            struct Wire {
                api: Option<String>,
                admin: Option<String>,
            }
            if let Ok(wire) = serde_json::from_str::<Wire>(json) {
                return Self::new(wire.api, wire.admin);
            }
        }
        Self::new(Some(raw), None)
    }
}

impl fmt::Debug for PolicyTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicyTokens")
            .field("api_token", &self.api_token.as_ref().map(|_| "<redacted>"))
            .field(
                "admin_token",
                &self.admin_token.as_ref().map(|_| "<redacted>"),
            )
            .field("legacy_api_env_used", &self.legacy_api_env_used)
            .finish()
    }
}

/// Resolve tokens from `std::env`. Called once at startup by `main`, which
/// emits the deprecation warning when [`PolicyTokens::legacy_api_env_used`].
pub fn tokens_from_env() -> PolicyTokens {
    tokens_from_env_with(|key| std::env::var(key).ok())
}

/// Blank values count as unset, matching the policy service's blank-token
/// startup guard. Pure so the env-name -> scope contract is testable without
/// mutating the process environment.
pub(super) fn tokens_from_env_with(getter: impl Fn(&str) -> Option<String>) -> PolicyTokens {
    fn non_blank(value: String) -> Option<String> {
        (!value.trim().is_empty()).then_some(value)
    }
    let canonical = getter(ENV_APPROVAL_API_TOKEN).and_then(non_blank);
    let legacy = getter(ENV_LEGACY_APPROVAL_TOKEN).and_then(non_blank);
    let legacy_api_env_used = canonical.is_none() && legacy.is_some();
    PolicyTokens {
        api_token: canonical.or(legacy),
        admin_token: getter(ENV_APPROVAL_ADMIN_TOKEN).and_then(non_blank),
        legacy_api_env_used,
    }
}
