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
mod tests;
