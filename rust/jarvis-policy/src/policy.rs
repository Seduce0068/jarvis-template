//! Policy evaluation: Cedar (ABAC) + Casbin (RBAC)

use anyhow::{Context as AnyhowContext, Result};
use casbin::{CoreApi, DefaultModel, Enforcer, FileAdapter, MgmtApi};
use cedar_policy::{
    AuthorizationError, Authorizer, Context, Decision, Effect, Entities, EntityId, EntityTypeName,
    EntityUid, Policy, PolicyId, PolicySet, Request as CedarRequest, Schema, ValidationMode,
    Validator,
};
use serde_json::Value;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{LazyLock, RwLock as StdRwLock};
use tokio::sync::RwLock;
use tracing::instrument;

/// Schema file shipped next to the Cedar policies. In the checkout this is
/// `infra/config/policy/cedar_schema.cedarschema`; the deploy scripts install
/// the same file as `/etc/jarvis/policy/cedar_schema.cedarschema`, i.e. next
/// to the configured `cedar_policy_dir`.
const CEDAR_SCHEMA_FILE: &str = "cedar_schema.cedarschema";

const MAX_POLICY_FILE_BYTES: u64 = 1024 * 1024;

fn read_regular_file_bounded(path: &Path, label: &str) -> Result<String> {
    use std::io::Read;

    let symlink_meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("inspecting {label} {}", path.display()))?;
    if !symlink_meta.file_type().is_file() {
        anyhow::bail!("refusing to read non-regular {label} {}", path.display());
    }
    if symlink_meta.len() > MAX_POLICY_FILE_BYTES {
        anyhow::bail!("{label} {} exceeds maximum allowed size", path.display());
    }

    let file = std::fs::OpenOptions::new()
        .read(true)
        .open(path)
        .with_context(|| format!("opening {label} {}", path.display()))?;
    let opened_meta = file
        .metadata()
        .with_context(|| format!("reading metadata for {label} {}", path.display()))?;
    if !opened_meta.file_type().is_file() {
        anyhow::bail!("refusing to read non-regular {label} {}", path.display());
    }

    let mut buf = Vec::new();
    let limit = MAX_POLICY_FILE_BYTES.saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .with_context(|| format!("reading {label} {}", path.display()))?;
    if buf.len() as u64 > MAX_POLICY_FILE_BYTES {
        anyhow::bail!("{label} {} exceeds maximum allowed size", path.display());
    }

    String::from_utf8(buf)
        .map_err(|_| anyhow::anyhow!("{label} {} is not valid UTF-8", path.display()))
}

/// Parse a Cedar schema, attaching the source to any error.
fn parse_schema(text: &str, source: &Path) -> Result<Schema> {
    text.parse::<Schema>()
        .map_err(|err| anyhow::anyhow!("parsing Cedar schema from {}: {err}", source.display()))
}

/// Type-check `policies` against `schema` in strict mode.
///
/// This is the single validation gate used by both the production startup
/// path ([`CedarEngine::new`]) and the shipped-config regression tests, so the
/// enforced contract cannot drift from the tested one. A validation error is
/// fatal: callers propagate the error with `?` and startup fails (fail-closed).
fn validate_policies_against_schema(schema: Schema, policies: &PolicySet) -> Result<()> {
    let validator = Validator::new(schema);
    let result = validator.validate(policies, ValidationMode::Strict);
    if result.validation_passed() {
        return Ok(());
    }
    let errors: Vec<String> = result
        .validation_errors()
        .map(|err| err.to_string())
        .collect();
    anyhow::bail!(
        "Cedar policy validation failed ({} error(s)): {}",
        errors.len(),
        errors.join("; ")
    )
}

/// Pre-validate the JSON types of the four server-controlled runtime context
/// attributes against the types declared by the deployed Cedar schema.
///
/// Cedar 4.13's `Context::from_json_value` applies lenient scalar coercion when
/// a schema is supplied (e.g. the JSON string `"false"` is promoted to a
/// `Bool`), so the schema check alone can silently accept a wrongly typed
/// attribute. Inspecting the plain `serde_json::Value` here closes that gap:
/// any attribute that is missing or has a type other than the declared one
/// fails closed. This is a pure function; the caller decides whether to apply
/// it based on whether a schema is deployed. The error text uses fixed wording
/// and never includes the offending value (or any caller-supplied data).
fn validate_runtime_context_json_types(context: &Value) -> Result<()> {
    // Same shape as the `context` record declared for every action in
    // `cedar_schema.cedarschema`: three strings and one boolean.
    type ExpectedType = (&'static str, fn(&Value) -> bool);
    const EXPECTED_TYPES: [ExpectedType; 4] = [
        ("tool", Value::is_string),
        ("principal", Value::is_string),
        ("resource", Value::is_string),
        ("requires_approval", Value::is_boolean),
    ];

    for (field, matches_expected_type) in EXPECTED_TYPES {
        if !context.get(field).is_some_and(matches_expected_type) {
            anyhow::bail!("Cedar runtime context does not match the deployed schema types");
        }
    }
    Ok(())
}

/// Locate the schema deployed alongside the configured Cedar policy source.
///
/// `None` means no schema is available, in which case startup keeps the
/// legacy "empty PolicySet / deny by default" behavior. A missing policy path
/// is tracked separately and is deliberately not turned into a schema
/// validation failure here.
fn schema_path_for(policy_path: &Path) -> Option<PathBuf> {
    let dir = if policy_path.is_dir() {
        Some(policy_path)
    } else if policy_path.is_file() {
        policy_path.parent()
    } else {
        None
    }?;
    let schema_path = dir.join(CEDAR_SCHEMA_FILE);
    schema_path.is_file().then_some(schema_path)
}

// P1-7 (案A): `jarvis-core` is the single source of truth for the approval
// domain. Re-exporting the canonical types keeps every existing
// `crate::policy::ApprovalRequest` / `ApprovalDecision` path source-compatible
// while removing the duplicated local definitions. The wire contract is
// unchanged: `ApprovalDecision` is still an internally tagged enum and its
// timestamps are still RFC 3339 strings.
pub use jarvis_core::approval::{ApprovalDecision, ApprovalRequest};

/// INVARIANT: the runtime entity type names are fixed, so they are parsed once
/// instead of being rebuilt (and re-parsed) from the caller's strings.
static PRINCIPAL_ENTITY_TYPE: LazyLock<EntityTypeName> = LazyLock::new(|| {
    EntityTypeName::from_str("jarvis::Principal")
        .expect("INVARIANT: jarvis::Principal is a normalized Cedar entity type name")
});
static ACTION_ENTITY_TYPE: LazyLock<EntityTypeName> = LazyLock::new(|| {
    EntityTypeName::from_str("jarvis::Action")
        .expect("INVARIANT: jarvis::Action is a normalized Cedar entity type name")
});
static RESOURCE_ENTITY_TYPE: LazyLock<EntityTypeName> = LazyLock::new(|| {
    EntityTypeName::from_str("jarvis::Resource")
        .expect("INVARIANT: jarvis::Resource is a normalized Cedar entity type name")
});

/// INVARIANT: the caller-supplied string becomes the `EntityId` verbatim, so
/// quotes, backslashes and escape-like sequences are data, never Cedar syntax.
fn entity_uid(type_name: &EntityTypeName, id: &str) -> EntityUid {
    EntityUid::from_type_name_and_id(type_name.clone(), EntityId::new(id))
}

fn request_entity_uids(
    principal: &str,
    action: &str,
    resource: &str,
) -> (EntityUid, EntityUid, EntityUid) {
    (
        entity_uid(&PRINCIPAL_ENTITY_TYPE, principal),
        entity_uid(&ACTION_ENTITY_TYPE, action),
        entity_uid(&RESOURCE_ENTITY_TYPE, resource),
    )
}

/// The `forbid`-only projection of a policy set.
///
/// INVARIANT: the deny-overrides gate evaluates this projection alone, so a
/// `permit` whose condition errors can neither deny a request nor be
/// misreported as a `forbid` match. `Policy::id` is the identity used by
/// diagnostics, and a set loaded from disk cannot repeat an id, so the
/// projection keeps every `forbid`.
fn forbid_only_policies(policies: &PolicySet) -> PolicySet {
    let mut forbids = PolicySet::new();
    for policy in policies
        .policies()
        .filter(|policy| policy.effect() == Effect::Forbid)
    {
        if let Err(err) = forbids.add(policy.clone()) {
            // Unreachable for a set parsed from disk (duplicate ids are a parse
            // error); keep the projection total instead of panicking if a
            // future caller hands in a set built another way.
            tracing::warn!("Skipping a forbid policy while building the gate set: {err}");
        }
    }
    forbids
}

/// The `PolicyId`s of a `forbid`-only projection.
fn forbid_policy_ids(forbids: &PolicySet) -> HashSet<PolicyId> {
    forbids
        .policies()
        .map(|policy| policy.id().clone())
        .collect()
}

/// `true` when the authorizer error came from a policy in the forbid set.
fn is_forbid_error(err: &AuthorizationError, forbid_ids: &HashSet<PolicyId>) -> bool {
    match err {
        AuthorizationError::PolicyEvaluationError(inner) => forbid_ids.contains(inner.policy_id()),
    }
}

/// The part of `context` that Cedar can represent.
///
/// INVARIANT: Cedar has no float and no null, so both are dropped (the whole
/// key, or the whole array element) rather than coerced: a coercion would
/// change an attribute's type, and [`Context::from_json_value`] rejects the raw
/// values outright, which would deny every request carrying one. The event
/// router sends `score: f32` (plus optional nulls), so a single unrepresentable
/// attribute must not stop event delivery. Integers, booleans, strings, arrays
/// and records keep their JSON shape. `None` means the value is itself
/// unrepresentable (only possible at the root).
fn cedar_context_value(value: &Value) -> Option<Value> {
    match value {
        Value::Null => None,
        Value::Number(number) => {
            // `as_i64`/`as_u64` are `None` exactly for fractional numbers
            // (including exponent forms that are not integral).
            (number.as_i64().is_some() || number.as_u64().is_some())
                .then(|| Value::Number(number.clone()))
        }
        Value::Bool(_) | Value::String(_) => Some(value.clone()),
        Value::Array(items) => Some(Value::Array(
            items.iter().filter_map(cedar_context_value).collect(),
        )),
        Value::Object(fields) => Some(Value::Object(
            fields
                .iter()
                .filter_map(|(key, value)| {
                    cedar_context_value(value).map(|value| (key.clone(), value))
                })
                .collect(),
        )),
    }
}

pub struct CedarEngine {
    authorizer: Authorizer,
    /// Interior mutability lets the administrative add/remove API refresh the
    /// in-memory snapshot without `&mut self` (the engine is shared behind
    /// `Arc` by `PolicyEngine`).
    policies: StdRwLock<PolicySet>,
    /// [`CedarEngine::policies`] restricted to effect `Forbid`.
    ///
    /// INVARIANT: this projection and `policies` are replaced inside one write
    /// window of `policies`, and readers take `policies` before this lock, so
    /// no reader can pair a full set with a gate set from another generation.
    /// That is what lets the gate decide emptiness from the locked snapshot
    /// itself, with no flag that a reload could lag behind.
    forbid_policies: StdRwLock<PolicySet>,
    entities: Entities,
    /// Configured Cedar policy source. Management operations persist here so a
    /// restart observes the same rules; only directory sources are mutable.
    policy_path: PathBuf,
    /// Schema deployed next to the policy source, retained after the startup
    /// type-check so `is_authorized` can type-check the runtime context too.
    /// Interior mutability lets the management/reload path refresh it from the
    /// same on-disk source. `None` preserves the legacy behavior of an
    /// unvalidated context for installations with no deployed schema.
    schema: StdRwLock<Option<Schema>>,
}

impl CedarEngine {
    pub async fn new(config: &crate::config::PolicyConfig) -> Result<Self> {
        let path = Path::new(&config.cedar_policy_dir);
        let (policies, entities) = match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_dir() => load_from_directory(path)?,
            Ok(meta) if meta.file_type().is_file() => load_from_file(path)?,
            Ok(_) => {
                anyhow::bail!(
                    "Cedar policy path {} is not a regular file or directory",
                    path.display()
                );
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                tracing::info!(
                    "Cedar policy path {} not found; starting with no policies (deny by default)",
                    path.display()
                );
                (PolicySet::new(), Entities::empty())
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("inspecting Cedar policy path {}", path.display()));
            }
        };

        tracing::info!("Loaded {} Cedar policies", policies.policies().count());

        // Type-check the policies that were actually loaded before the engine
        // can authorize anything, then retain the same parsed schema for the
        // runtime context check in `is_authorized`. The schema is deployed next
        // to the policy source, so a missing schema means this installation has
        // no schema contract yet: keep the legacy deny-by-default startup
        // rather than failing (see the separate configuration-path finding).
        let mut schema = None;
        if let Some(schema_path) = schema_path_for(path) {
            tracing::info!(
                "Validating Cedar policies against schema {}",
                schema_path.display()
            );
            let schema_text = read_regular_file_bounded(&schema_path, "Cedar schema")?;
            let parsed = parse_schema(&schema_text, &schema_path)?;
            // `Validator::new` consumes the schema; `Schema` is `Clone`, so keep
            // a copy for the per-request context check instead of re-reading
            // the file on every authorization.
            validate_policies_against_schema(parsed.clone(), &policies)?;
            schema = Some(parsed);
        } else {
            tracing::info!(
                "Cedar schema {} not found next to {}; skipping schema validation",
                CEDAR_SCHEMA_FILE,
                path.display()
            );
        }

        let forbid_policies = forbid_only_policies(&policies);

        Ok(Self {
            authorizer: Authorizer::new(),
            forbid_policies: StdRwLock::new(forbid_policies),
            policies: StdRwLock::new(policies),
            entities,
            policy_path: path.to_path_buf(),
            schema: StdRwLock::new(schema),
        })
    }

    #[instrument(skip(self, context))]
    pub fn is_authorized(
        &self,
        principal: &str,
        action: &str,
        resource: &str,
        context: &Value,
    ) -> Result<bool> {
        let (principal_uid, action_uid, resource_uid) =
            request_entity_uids(principal, action, resource);
        let context_entity = self.runtime_context(&action_uid, context)?;

        let request = CedarRequest::new(
            principal_uid,
            action_uid,
            resource_uid,
            context_entity,
            None,
        )?;

        let policies = self
            .policies
            .read()
            .map_err(|_| anyhow::anyhow!("Cedar policy set lock is poisoned"))?;
        let response = self
            .authorizer
            .is_authorized(&request, &policies, &self.entities);
        if response.decision() != Decision::Allow {
            return Ok(false);
        }

        // INVARIANT (deny-overrides): an `Allow` is reported only when no
        // `forbid` failed to evaluate. A `forbid` whose `when`/`unless` clause
        // errors would otherwise be dropped by the authorizer and let the
        // `permit` win, which is the one direction deny-overrides must never
        // take. Errors raised by `permit`s keep their legacy behavior
        // (ignored), so this only tightens the answer for forbid-origin
        // failures.
        if response.diagnostics().errors().next().is_some() {
            let forbids = self
                .forbid_policies
                .read()
                .map_err(|_| anyhow::anyhow!("Cedar forbid set lock is poisoned"))?;
            let forbid_ids = forbid_policy_ids(&forbids);
            if response
                .diagnostics()
                .errors()
                .any(|err| is_forbid_error(err, &forbid_ids))
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// `true` when the deny-overrides gate has at least one `forbid` to apply.
    ///
    /// This is a snapshot of the gate set, so the answer is the one the next
    /// [`CedarEngine::forbid_denies`] call would start from; it is not used to
    /// decide anything on its own.
    pub fn has_forbid(&self) -> bool {
        self.forbid_policies
            .read()
            .map(|forbids| !forbids.is_empty())
            .unwrap_or(false)
    }

    /// `true` when a `forbid` in the gate set matches this request.
    ///
    /// INVARIANT: this is deny-overrides — the answer can only take an allow
    /// away, and any failure to establish it is reported as `Err`, which
    /// `PolicyEngine::decide` turns into a deny. The gate evaluates the
    /// `forbid`-only projection, so a `permit` error can never deny, and the
    /// `context` is reduced to what Cedar can represent (see
    /// [`cedar_context_value`]) before conversion. An empty projection answers
    /// `Ok(false)` without building a request, so the RBAC fast path is
    /// unchanged for deployments without `forbid`.
    #[instrument(skip(self, context))]
    pub fn forbid_denies(
        &self,
        principal: &str,
        action: &str,
        resource: &str,
        context: &Value,
    ) -> Result<bool> {
        let forbids = self
            .forbid_policies
            .read()
            .map_err(|_| anyhow::anyhow!("Cedar forbid set lock is poisoned"))?;
        if forbids.is_empty() {
            return Ok(false);
        }

        let (principal_uid, action_uid, resource_uid) =
            request_entity_uids(principal, action, resource);

        // INVARIANT: the gate is schema-independent. The deployed schema
        // declares a fixed action set while callers such as the event router
        // use actions outside it (`auto_respond`), so a schema-bound context
        // would turn a legitimate request into an evaluation error.
        let normalized = cedar_context_value(context).ok_or_else(|| {
            anyhow::anyhow!("the Cedar forbid gate needs a representable context")
        })?;
        let context_entity = Context::from_json_value(normalized, None)?;
        let request = CedarRequest::new(
            principal_uid,
            action_uid,
            resource_uid,
            context_entity,
            None,
        )?;

        let response = self
            .authorizer
            .is_authorized(&request, &forbids, &self.entities);
        if response.decision() != Decision::Deny {
            return Ok(false);
        }

        let diagnostics = response.diagnostics();
        // A `Deny` with a non-empty reason names the matched `forbid`s; a
        // `Deny` with an empty reason is only the implicit deny of a set that
        // matched nothing. Evaluation errors can only come from this
        // `forbid`-only set, so they fail closed too.
        Ok(diagnostics.reason().next().is_some() || diagnostics.errors().next().is_some())
    }

    fn runtime_context(&self, action_uid: &EntityUid, context: &Value) -> Result<Context> {
        let schema = self
            .schema
            .read()
            .map_err(|_| anyhow::anyhow!("Cedar schema lock is poisoned"))?;
        let schema_ref: Option<&Schema> = (*schema).as_ref();

        // The gateway builds a fixed four-field context from server-controlled
        // attributes. When a schema is deployed, require the context to conform
        // to the declared shape of this action: a missing or misspelled field,
        // an extra caller-supplied field, a wrong type, or an undeclared action
        // is rejected (fail-closed deny). This is an intentional compatibility
        // change for callers that previously sent `{}` or arbitrary keys.
        // `CedarRequest::new` stays schema-less (5th argument `None`), so only
        // the context is checked here; installations without a schema keep the
        // legacy unvalidated-context behavior. Run the explicit JSON type check
        // before Cedar's lenient conversion so a wrong-typed attribute (e.g.
        // the string `"false"` for `requires_approval`) fails closed instead of
        // being coerced into a valid-looking value.
        if schema_ref.is_some() {
            validate_runtime_context_json_types(context)?;
        }
        Ok(Context::from_json_value(
            context.clone(),
            schema_ref.map(|schema| (schema, action_uid)),
        )?)
    }

    /// Management ids become file names, so only a conservative ASCII charset
    /// is accepted (no path separators, no leading dot, no traversal).
    fn is_safe_policy_id(id: &str) -> bool {
        !id.is_empty()
            && !id.starts_with('.')
            && id
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    }

    /// Resolve the on-disk path of a managed policy under the policy directory.
    fn managed_policy_path(&self, id: &str) -> Result<PathBuf> {
        if !self.policy_path.is_dir() {
            anyhow::bail!(
                "Cedar policy management requires a policy directory; configured path {} is not a directory",
                self.policy_path.display()
            );
        }
        if !Self::is_safe_policy_id(id) {
            anyhow::bail!("invalid Cedar policy id '{id}': use ASCII letters, digits, '-' or '_'");
        }
        Ok(self.policy_path.join(format!("{id}.cedar")))
    }

    /// Apply the same strict schema gate used at startup to policies entering
    /// through the management API, and refresh the retained schema from the
    /// same on-disk source so runtime context checks cannot drift from the
    /// policies that were just validated. A missing schema keeps the legacy
    /// behavior (no schema contract, deny by default).
    fn validate_against_deployed_schema(&self, policies: &PolicySet) -> Result<()> {
        let Some(schema_path) = schema_path_for(&self.policy_path) else {
            let active_schema = self
                .schema
                .read()
                .map_err(|_| anyhow::anyhow!("Cedar schema lock is poisoned"))?
                .clone();
            if let Some(schema) = active_schema {
                validate_policies_against_schema(schema, policies)?;
            }
            return Ok(());
        };
        let schema_text = read_regular_file_bounded(&schema_path, "Cedar schema")?;
        let schema = parse_schema(&schema_text, &schema_path)?;
        validate_policies_against_schema(schema.clone(), policies)?;
        let mut guard = self
            .schema
            .write()
            .map_err(|_| anyhow::anyhow!("Cedar schema lock is poisoned"))?;
        *guard = Some(schema);
        Ok(())
    }

    /// Reload the in-memory snapshot through the very same [`load_from_directory`]
    /// used at startup, so persisted management changes take effect immediately
    /// and cannot bypass parsing or schema validation.
    fn reload_policies(&self) -> Result<()> {
        let (policies, _entities) = load_from_directory(&self.policy_path)?;
        self.validate_against_deployed_schema(&policies)?;
        let forbid_policies = forbid_only_policies(&policies);
        // INVARIANT: both snapshots are swapped while `policies`' write lock is
        // held, and every reader takes `policies` before `forbid_policies`
        // (writer and readers share that order, so the pair cannot deadlock).
        // A reader therefore never pairs a full set with a gate set from
        // another generation, and a `forbid` that just appeared is live for
        // the very next request.
        let mut guard = self
            .policies
            .write()
            .map_err(|_| anyhow::anyhow!("Cedar policy set lock is poisoned"))?;
        let mut forbid_guard = self
            .forbid_policies
            .write()
            .map_err(|_| anyhow::anyhow!("Cedar forbid set lock is poisoned"))?;
        *guard = policies;
        *forbid_guard = forbid_policies;
        Ok(())
    }

    /// Add a Cedar policy and persist it as `<id>.cedar` in the configured
    /// policy directory. Returns `false` when that policy already exists.
    ///
    /// # Responsibility boundary (administrative API)
    ///
    /// This is a low-level management primitive: it does **not** authenticate
    /// or authorize its caller. The transport layer exposing it (HTTP/gRPC
    /// handler) MUST require an admin credential, e.g. the dedicated
    /// policy/kill-switch admin token, before calling. Keep this off any
    /// unauthenticated request path; this crate does not implement authn.
    pub fn add_policy(&self, id: &str, policy_text: &str) -> Result<bool> {
        use std::io::Write;

        let path = self.managed_policy_path(id)?;
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                anyhow::bail!(
                    "refusing to write managed Cedar policy through symlink {}",
                    path.display()
                );
            }
            Ok(_) => return Ok(false),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("inspecting managed Cedar policy {}", path.display())
                });
            }
        }
        let policy = Policy::parse(Some(PolicyId::new(id)), policy_text)
            .with_context(|| format!("parsing managed Cedar policy '{id}'"))?;
        let mut candidate = PolicySet::new();
        candidate
            .add(policy)
            .with_context(|| format!("adding managed Cedar policy '{id}'"))?;
        self.validate_against_deployed_schema(&candidate)?;

        let mut file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("creating managed Cedar policy {}", path.display()));
            }
        };
        file.write_all(policy_text.as_bytes())
            .with_context(|| format!("writing managed Cedar policy {}", path.display()))?;
        drop(file);
        if let Err(err) = self.reload_policies() {
            // Fail-closed rollback: never leave a file on disk that the engine
            // refused to load (e.g. a newly invalidated schema contract).
            if let Err(cleanup) = std::fs::remove_file(&path) {
                tracing::warn!(
                    "Failed to roll back managed Cedar policy {} after reload failure: {}",
                    path.display(),
                    cleanup
                );
            }
            return Err(err).context("reloading Cedar policies after add");
        }
        tracing::info!("Added managed Cedar policy '{id}' at {}", path.display());
        Ok(true)
    }

    /// Remove a previously added Cedar policy and persist the removal.
    /// Returns `false` when no managed policy with that id exists.
    ///
    /// # Responsibility boundary (administrative API)
    ///
    /// Same contract as [`CedarEngine::add_policy`]: no caller authentication
    /// happens here. The calling transport MUST gate this behind an admin
    /// credential; authentication is deliberately out of scope for this crate.
    pub fn remove_policy(&self, id: &str) -> Result<bool> {
        let path = self.managed_policy_path(id)?;
        match std::fs::symlink_metadata(&path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("inspecting managed Cedar policy {}", path.display())
                });
            }
            Ok(meta) if !meta.file_type().is_file() => {
                anyhow::bail!(
                    "refusing to remove non-regular managed Cedar policy {}",
                    path.display()
                );
            }
            Ok(_) => {}
        }
        let backup = read_regular_file_bounded(&path, "managed Cedar policy")?;
        std::fs::remove_file(&path)
            .with_context(|| format!("removing managed Cedar policy {}", path.display()))?;
        if let Err(err) = self.reload_policies() {
            if let Err(restore) = std::fs::write(&path, &backup) {
                tracing::warn!(
                    "Failed to restore managed Cedar policy {} after reload failure: {}",
                    path.display(),
                    restore
                );
            }
            return Err(err).context("reloading Cedar policies after removal");
        }
        tracing::info!("Removed managed Cedar policy '{id}' at {}", path.display());
        Ok(true)
    }
}

/// Load every `*.cedar` file in `dir` (sorted) as a single policy set.
///
/// Entity data is read from `entities.json` in the same directory when present.
fn load_from_directory(dir: &Path) -> Result<(PolicySet, Entities)> {
    let entries = std::fs::read_dir(dir)
        .with_context(|| format!("reading Cedar policy directory {}", dir.display()))?;

    let mut cedar_files: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| {
            format!("reading entry in Cedar policy directory {}", dir.display())
        })?;
        let file_type = entry.file_type().with_context(|| {
            format!(
                "reading entry type in Cedar policy directory {}",
                dir.display()
            )
        })?;
        let path = entry.path();
        if file_type.is_file() && path.extension().and_then(|ext| ext.to_str()) == Some("cedar") {
            cedar_files.push(path);
        }
    }
    cedar_files.sort();

    let mut combined = String::new();
    for file in &cedar_files {
        combined.push_str(&read_regular_file_bounded(file, "Cedar policy file")?);
        combined.push('\n');
    }

    let policies = if combined.trim().is_empty() {
        tracing::warn!(
            "No *.cedar policy files found in {}; all Cedar deep-path checks will be denied",
            dir.display()
        );
        PolicySet::new()
    } else {
        combined
            .parse::<PolicySet>()
            .with_context(|| format!("parsing Cedar policies from {}", dir.display()))?
    };

    let entities_path = dir.join("entities.json");
    let entities = match std::fs::symlink_metadata(&entities_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Entities::empty(),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("inspecting Cedar entities {}", entities_path.display()));
        }
        Ok(meta) if !meta.file_type().is_file() => {
            anyhow::bail!(
                "refusing to read non-regular Cedar entities {}",
                entities_path.display()
            );
        }
        Ok(_) => {
            let entities_text = read_regular_file_bounded(&entities_path, "Cedar entities")?;
            Entities::from_json_str(&entities_text, None).with_context(|| {
                format!("parsing Cedar entities from {}", entities_path.display())
            })?
        }
    };

    Ok((policies, entities))
}

/// Legacy single-file loading: `.json` files are parsed as Cedar policy-set JSON,
/// any other file is parsed as Cedar policy text.
fn load_from_file(path: &Path) -> Result<(PolicySet, Entities)> {
    let text = read_regular_file_bounded(path, "Cedar policy file")?;
    let policies = if path.extension().and_then(|ext| ext.to_str()) == Some("json") {
        PolicySet::from_json_str(&text)
            .with_context(|| format!("parsing Cedar policy JSON from {}", path.display()))?
    } else {
        text.parse::<PolicySet>()
            .with_context(|| format!("parsing Cedar policies from {}", path.display()))?
    };
    Ok((policies, Entities::empty()))
}

pub struct CasbinEnforcer {
    enforcer: RwLock<Enforcer>,
}

impl CasbinEnforcer {
    pub async fn new(model_path: String, policy_path: String) -> Result<Self> {
        // FileAdapter fails to load a missing policy file; start from an empty
        // (deny-by-default) policy file instead. `create_new(true)` avoids
        // following dangling symlinks.
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&policy_path)
        {
            Ok(_) => {
                tracing::info!("Created empty Casbin policy file {}", policy_path);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                let meta = std::fs::symlink_metadata(&policy_path)
                    .with_context(|| format!("inspecting Casbin policy file {policy_path}"))?;
                if !meta.file_type().is_file() {
                    anyhow::bail!("Casbin policy path {policy_path} is not a regular file");
                }
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("creating Casbin policy file {policy_path}"));
            }
        }

        let model = DefaultModel::from_file(&model_path).await?;
        let adapter = FileAdapter::new(policy_path);
        let enforcer = Enforcer::new(model, adapter).await?;
        Ok(Self {
            enforcer: RwLock::new(enforcer),
        })
    }

    pub async fn enforce(&self, principal: &str, action: &str, resource: &str) -> Result<bool> {
        // Casbin 2.x uses (subject, resource, action) order
        Ok(self
            .enforcer
            .read()
            .await
            .enforce((principal, resource, action))?)
    }

    /// Add a policy rule and persist it to the policy file.
    ///
    /// Returns `false` when the rule already exists.
    ///
    /// # Responsibility boundary (administrative API)
    ///
    /// This is the low-level management primitive behind `PolicyEngine`'s
    /// policy administration. It performs no caller authentication or
    /// authorization: the transport exposing it MUST require an admin
    /// credential before invoking it. Authentication belongs to the caller,
    /// not to this crate.
    pub async fn add_policy(&self, principal: &str, action: &str, resource: &str) -> Result<bool> {
        let rule = casbin_rule(principal, action, resource)?;
        let mut enforcer = self.enforcer.write().await;
        if !enforcer.add_policy(rule.clone()).await? {
            return Ok(false);
        }
        if let Err(err) = enforcer.save_policy().await {
            let _ = enforcer.remove_policy(rule).await;
            return Err(err.into());
        }
        Ok(true)
    }

    /// Remove a policy rule and persist the policy file.
    ///
    /// Returns `false` when the rule did not exist.
    ///
    /// # Responsibility boundary (administrative API)
    ///
    /// Same contract as [`CasbinEnforcer::add_policy`]: no authentication is
    /// performed here. Callers exposing this over a transport MUST gate it
    /// behind an admin credential; this is a pre-authorization management
    /// operation, not a per-request authorization check.
    pub async fn remove_policy(
        &self,
        principal: &str,
        action: &str,
        resource: &str,
    ) -> Result<bool> {
        let rule = casbin_rule(principal, action, resource)?;
        let mut enforcer = self.enforcer.write().await;
        if !enforcer.remove_policy(rule.clone()).await? {
            return Ok(false);
        }
        if let Err(err) = enforcer.save_policy().await {
            let _ = enforcer.add_policy(rule).await;
            return Err(err.into());
        }
        Ok(true)
    }
}

/// Administrative facade on [`crate::PolicyEngine`].
///
/// Kept next to the enforcer it delegates to: these methods only forward to
/// [`CasbinEnforcer`], whose `save_policy()` call already persists every change
/// to the configured policy CSV. Implementing the inherent impl here avoids
/// duplicating policy-management logic in `lib.rs`.
impl crate::PolicyEngine {
    /// Add a Casbin RBAC rule and persist it. Returns `false` if it exists.
    ///
    /// # Responsibility boundary (administrative API)
    ///
    /// This is a low-level, pre-authorization management operation and does
    /// **not** authenticate its caller. The transport layer exposing it (HTTP,
    /// gRPC, CLI) MUST require an admin credential before calling. This crate
    /// deliberately does not implement authentication.
    pub async fn add_policy(&self, principal: &str, action: &str, resource: &str) -> Result<bool> {
        self.casbin_enforcer
            .add_policy(principal, action, resource)
            .await
    }

    /// Remove a Casbin RBAC rule and persist the removal. Returns `false` if
    /// the rule did not exist.
    ///
    /// # Responsibility boundary (administrative API)
    ///
    /// Same contract as [`crate::PolicyEngine::add_policy`]: no caller
    /// authentication happens here, so the calling transport MUST gate this
    /// behind an admin credential.
    pub async fn remove_policy(
        &self,
        principal: &str,
        action: &str,
        resource: &str,
    ) -> Result<bool> {
        self.casbin_enforcer
            .remove_policy(principal, action, resource)
            .await
    }
}

/// Map the public `(principal, action, resource)` order to Casbin's
/// `(subject, object, action)` request order, rejecting CSV/newline injection.
fn casbin_rule(principal: &str, action: &str, resource: &str) -> Result<Vec<String>> {
    for (field, value) in [
        ("principal", principal),
        ("action", action),
        ("resource", resource),
    ] {
        if value.trim().is_empty()
            || value
                .bytes()
                .any(|b| matches!(b, b',' | b'\n' | b'\r' | b'\0'))
        {
            anyhow::bail!(
                "invalid Casbin {field}: must be non-empty and contain no CSV delimiters or control characters"
            );
        }
    }
    Ok(vec![
        principal.to_string(),
        resource.to_string(),
        action.to_string(),
    ])
}

#[cfg(test)]
mod tests {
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
    fn gateway_context(
        tool: &str,
        principal: &str,
        resource: &str,
        requires_approval: bool,
    ) -> Value {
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
        let missing =
            std::env::temp_dir().join(format!("jarvis-policy-none-{}", uuid::Uuid::new_v4()));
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
            include_str!("../../../infra/config/policy/cedar_schema.cedarschema"),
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
            include_str!("../../../infra/config/policy/cedar_schema.cedarschema"),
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
            include_str!("../../../infra/config/policy/cedar_schema.cedarschema"),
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
            let outcome =
                engine.is_authorized("jarvis_admin", "execute", "tool:git.commit", context);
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
            include_str!("../../../infra/config/policy/cedar_schema.cedarschema"),
        )?;
        engine.reload_policies()?;
        let outcome =
            engine.is_authorized("jarvis_admin", "execute", "tool:git.commit", &json!({}));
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
        let text = include_str!("../../../infra/config/policy/policies.cedar");
        let parsed = text.parse::<PolicySet>();
        assert!(
            parsed.is_ok(),
            "shipped policies.cedar must parse: {:?}",
            parsed.err().map(|err| err.to_string())
        );
    }

    #[test]
    fn shipped_cedar_schema_parses() {
        let text = include_str!("../../../infra/config/policy/cedar_schema.cedarschema");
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
        let schema_text = include_str!("../../../infra/config/policy/cedar_schema.cedarschema");
        let schema = parse_schema(schema_text, Path::new("shipped cedar_schema.cedarschema"))
            .expect("schema parses (covered by shipped_cedar_schema_parses)");
        let policies_text = include_str!("../../../infra/config/policy/policies.cedar");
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
            include_str!("../../../infra/config/policy/cedar_schema.cedarschema"),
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
            include_str!("../../../infra/config/policy/casbin_model.conf"),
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
                    include_str!("../../../infra/config/policy/cedar_schema.cedarschema"),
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
        assert!(control.is_authorized(
            "stranger",
            "execute",
            "tool:filesystem.read",
            &json!({})
        )?);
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
}
