//! Kill Switch - emergency stop for all automated actions

use anyhow::Result;
use hex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::warn;

/// Reason recorded when either metadata lock is poisoned. A panic while the
/// switch was being updated leaves its state untrustworthy, so we arm it.
const POISONED_LOCK_REASON: &str = "kill switch state lock poisoned; failing closed";
/// Reason recorded when the state file cannot be written.
const PERSIST_FAILURE_REASON: &str = "failed to persist kill switch state; failing closed";
/// Reason recorded when the system clock predates UNIX_EPOCH. Reading the
/// clock is fallible (e.g. on time regression); a safety device must fail
/// closed and log the degradation rather than panic (fatal under `panic =
/// "abort"`).
const CLOCK_FAILURE_REASON: &str = "system clock is before UNIX_EPOCH; failing closed";
/// Context attached to errors from `persist()`. Even a caller
/// that only logs `Display` must see an internal storage failure here, never
/// a bad admin token.
const PERSIST_ERROR_CONTEXT: &str =
    "kill switch persistence failed (internal storage error, NOT an authentication failure)";

/// Metadata key used by every transport to carry the dedicated kill-switch
/// admin token on the read-only status surface. Keeping the name in this crate
/// module lets HTTP and gRPC agree without changing the protobuf schema.
pub(crate) const KILL_SWITCH_TOKEN_HEADER: &str = "x-jarvis-kill-switch-token";

/// Fixed actor recorded for activations that passed the admin-token gate.
///
/// The public `ActivateKillSwitchRequest` (HTTP/gRPC) has no actor field, and a
/// client-supplied actor would be an audit-spoofing risk. The admin token is a
/// shared secret that cannot identify an individual, so the audit slot records
/// this fixed label to mark the path as token-authenticated. It never carries a
/// token value, a personal name, or any caller-supplied string.
pub(crate) const TOKEN_ACTOR_LABEL: &str = "admin:token";

/// Closed vocabulary returned in place of the free-form `reason` / `activated_by`
/// strings by the status surfaces. Internal callers still see the raw values
/// (audit log, persistence); only the wire projections use these literals.
pub(crate) mod status_vocabulary {
    pub const REASON_LOCK_POISONED: &str = "lock_poisoned";
    pub const REASON_PERSISTENCE_FAILURE: &str = "persistence_failure";
    pub const REASON_CLOCK_FAILURE: &str = "clock_failure";
    pub const REASON_STATE_UNREADABLE: &str = "state_unreadable";
    pub const REASON_OPERATOR_DEFINED: &str = "operator_defined";
    pub const ACTOR_SYSTEM: &str = "system";
    pub const ACTOR_OPERATOR: &str = "operator";
}

/// Collapse a free-form reason into the fixed vocabulary shared by the status
/// projection ([`KillSwitchStatus::redacted`]) and the activation warning.
///
/// Keeping a single classifier is what makes the tracing surface obey the same
/// contract as the wire surface: a value that is safe to return over gRPC/HTTP
/// must also be safe to forward to OTLP/Grafana. Only the literals above can be
/// returned; no fragment of the input string is ever propagated.
fn reason_kind(reason: &str) -> &'static str {
    if reason == POISONED_LOCK_REASON {
        status_vocabulary::REASON_LOCK_POISONED
    } else if reason == PERSIST_FAILURE_REASON {
        status_vocabulary::REASON_PERSISTENCE_FAILURE
    } else if reason.starts_with(CLOCK_FAILURE_REASON) {
        status_vocabulary::REASON_CLOCK_FAILURE
    } else if reason.starts_with("unreadable kill switch state") {
        status_vocabulary::REASON_STATE_UNREADABLE
    } else {
        status_vocabulary::REASON_OPERATOR_DEFINED
    }
}

/// Resolve the activation timestamp and reason from a fallible clock read.
///
/// The clock is read at the call site so this helper stays pure: tests can pass
/// an `Ok`/`Err` result directly and exercise the fail-closed branch without a
/// global clock-injection hook. `Ok` keeps the elapsed seconds and the original
/// reason; `Err` keeps the sentinel timestamp and prefixes the reason with the
/// fixed [`CLOCK_FAILURE_REASON`] vocabulary. Warning wording is unchanged.
fn resolve_activation_time(
    now: Result<std::time::Duration, std::time::SystemTimeError>,
    reason: String,
) -> (u64, String) {
    match now {
        Ok(duration) => (duration.as_secs(), reason),
        Err(error) => {
            warn!("kill switch clock is before UNIX_EPOCH: {error}; failing closed");
            (0, format!("{CLOCK_FAILURE_REASON}: {reason}"))
        }
    }
}

/// Backward-compatible re-export of the canonical SHA-256 primitive, now owned
/// by `jarvis-core` (R2 / V-48). The MCP gateway calls
/// `jarvis_core::sha256_digest` directly; this alias preserves the historical
/// `jarvis_policy::kill_switch::sha256_digest` path and keeps this module's
/// internal callers unchanged.
pub use jarvis_core::sha256_digest;

/// Fixed-size digest comparison for every token gate in this crate.
///
/// Both inputs are converted to `[u8; 32]` SHA-256 digests and all 32 bytes
/// are XOR-folded into one accumulator with no early exit on content or
/// length. Unlike the previous length-inclusive padded XOR loop, the loop
/// count is a constant 32: input length is absorbed by the digest instead of
/// driving the iteration. No `unsafe` code and no extra dependency are
/// involved.
///
/// Kept `pub(crate)` here (rather than in a new top-level module) because only
/// the four policy transport/state files are in scope for this change; the
/// module placement does not affect visibility across the crate.
pub(crate) fn constant_time_eq(a: &str, b: &str) -> bool {
    let a: [u8; 32] = sha256_digest(a);
    let b: [u8; 32] = sha256_digest(b);
    // Both operands are `[u8; 32]`, so `zip` visits exactly 32 bytes.
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= *x ^ *y;
    }
    diff == 0
}

/// Error categories for the token-gated kill switch operations.
///
/// [`KillSwitchError::InvalidAdminToken`] is the only authentication failure.
/// [`KillSwitchError::Persistence`] means the token was accepted but the
/// durable state file could not be written: the switch is armed in memory
/// (fail-closed) while the change is not durable. Callers must map that
/// variant to an internal/storage status (gRPC `Internal`, HTTP 5xx), never
/// to `Unauthenticated`/401. Encoding the distinction in the type instead of
/// message text lets the out-of-scope callers fix their mapping without
/// string matching.
#[derive(Debug, thiserror::Error)]
pub enum KillSwitchError {
    /// Wrong admin token: the sole variant that is an auth failure.
    #[error("Invalid admin token")]
    InvalidAdminToken,

    /// Internal persistence/serialization failure. NOT an authentication
    /// failure: the token was valid. The switch stays activated (fail-closed)
    /// but the state file was not written, so a deactivation must not be
    /// reported as successful.
    #[error(
        "internal error (NOT an authentication failure): kill switch state could not be \
         persisted; switch remains activated: {detail}"
    )]
    Persistence { detail: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KillSwitchStatus {
    pub activated: bool,
    pub activated_at: Option<u64>,
    pub reason: Option<String>,
    pub activated_by: Option<String>,
}

impl KillSwitchStatus {
    /// Transport-safe projection of the status.
    ///
    /// `reason` and `activated_by` are free-form strings: an operator may put
    /// arbitrary text in a reason, and a persisted state file can contain
    /// attacker-controlled data. Even after the status surface is admin-gated,
    /// returning those strings verbatim would let an authenticated reader (or
    /// a log/forwarder downstream) turn the field into an exfiltration channel.
    /// Collapse them to a fixed vocabulary; the raw values remain available to
    /// internal audit code via [`KillSwitch::status`].
    pub fn redacted(&self) -> Self {
        let reason = self.reason.as_deref().map(reason_kind).map(str::to_owned);
        let activated_by = self.activated_by.as_deref().map(|actor| {
            if actor == status_vocabulary::ACTOR_SYSTEM {
                status_vocabulary::ACTOR_SYSTEM
            } else {
                status_vocabulary::ACTOR_OPERATOR
            }
        });
        Self {
            activated: self.activated,
            activated_at: self.activated_at,
            reason,
            activated_by: activated_by.map(str::to_owned),
        }
    }
}

/// JSON shape written to the state file.
#[derive(Debug, Serialize, Deserialize)]
struct PersistedState {
    activated: bool,
    activated_at: u64,
    reason: Option<String>,
    activated_by: Option<String>,
}

pub struct KillSwitch {
    activated: AtomicBool,
    activated_at: AtomicU64,
    reason: RwLock<Option<String>>,
    activated_by: RwLock<Option<String>>,
    admin_token_hash: String,
    /// Optional path used to survive process restarts. Without it the switch
    /// remains in-memory (tests and ephemeral runs).
    state_path: Option<PathBuf>,
    /// Serializes state transitions and durable persistence so concurrent
    /// activate/deactivate calls cannot invert memory vs. disk state.
    transition_lock: std::sync::Mutex<()>,
}

impl KillSwitch {
    pub fn new(admin_token: &str, state_path: Option<PathBuf>) -> Self {
        let switch = Self {
            activated: AtomicBool::new(false),
            activated_at: AtomicU64::new(0),
            reason: RwLock::new(None),
            activated_by: RwLock::new(None),
            admin_token_hash: Self::hash_token(admin_token),
            state_path,
            transition_lock: std::sync::Mutex::new(()),
        };
        switch.restore();
        switch
    }

    /// Hash the presented token and compare it with the stored SHA-256 digest
    /// using the crate-wide fixed-size digest comparison helper. A plain `!=`
    /// here leaked the match position through timing and diverged from the
    /// other token gates.
    ///
    /// Blank presented tokens are rejected before hashing. Without this, a
    /// switch configured with an empty/unset token would accept an empty
    /// header from any caller and let it arm or disarm the emergency stop.
    /// This is defense in depth for the startup validation in
    /// `config::PolicyConfig::validate_kill_switch_admin_token`; blank tokens
    /// are never legitimate credentials, so the early return cannot reject a
    /// valid caller.
    fn hash_matches(&self, token: &str) -> bool {
        if token.trim().is_empty() {
            return false;
        }
        constant_time_eq(&Self::hash_token(token), &self.admin_token_hash)
    }

    /// Verify the dedicated admin token for the read-only status surfaces.
    ///
    /// Both transports call this instead of reading the raw configured token,
    /// so the status gate and the activate/deactivate gates share one
    /// comparison implementation.
    pub fn verify_admin_token(&self, token: &str) -> bool {
        self.hash_matches(token)
    }

    /// Activate with the historical `"system"` actor. Kept as a compatibility
    /// wrapper; callers that know the requesting principal should use
    /// [`Self::activate_with_actor`].
    pub fn activate(&self, reason: String) {
        self.activate_with_actor(reason, "system".into());
    }

    /// Activate the switch and record `actor` in the audit slot.
    ///
    /// `lib.rs` / `http.rs` are outside this file's ownership, so this is
    /// added now as the future connection point: once those callers are
    /// updated they can pass the authenticated principal here. Internal and
    /// legacy callers still go through [`Self::activate`] and record
    /// `"system"`; the token-gated path passes [`TOKEN_ACTOR_LABEL`] here.
    pub fn activate_with_actor(&self, reason: String, actor: String) {
        let _guard = self
            .transition_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.arm_with_actor(reason.clone(), actor);
        if self.persist().is_err() {
            // `persist()` re-arms the switch fail-closed, so the in-memory
            // state stays activated. The state file was NOT written though:
            // never log a durable "KILL SWITCH ACTIVATED" that contradicts
            // the post-restart reality (the switch would be disarmed again).
            //
            // I48-B: the caller's free-form `reason`, the persist error's
            // anyhow chain and the state-file path all flow to OTLP/Grafana
            // via tracing. Log only the fixed `status_vocabulary` kind, a
            // fixed message and the fail-closed `activated` flag — exactly
            // the vocabulary `redacted()` exposes on the wire.
            warn!(
                error_kind = status_vocabulary::REASON_PERSISTENCE_FAILURE,
                activated = true,
                "KILL SWITCH ACTIVATED IN MEMORY ONLY (NOT PERSISTED)"
            );
        } else {
            warn!(
                error_kind = reason_kind(&reason),
                activated = true,
                "KILL SWITCH ACTIVATED"
            );
        }
    }

    /// Activate after verifying the admin token.
    ///
    /// The unauthenticated [`Self::activate`] remains for internal callers
    /// (restore, tests); every external surface must use this method so a
    /// local process cannot stop the system unilaterally. The audit slot
    /// records the fixed [`TOKEN_ACTOR_LABEL`] rather than a client claim,
    /// since the wire request carries no actor and the token is a shared
    /// secret that cannot identify an individual.
    pub fn activate_with_token(&self, reason: String, admin_token: &str) -> Result<()> {
        if !self.hash_matches(admin_token) {
            return Err(KillSwitchError::InvalidAdminToken.into());
        }
        self.activate_with_actor(reason, TOKEN_ACTOR_LABEL.into());
        Ok(())
    }

    /// Write a metadata slot even when a previous writer panicked while
    /// holding the lock. The guarded value is untrustworthy, but for a safety
    /// device completing the write is safer than panicking and leaving stale
    /// metadata behind.
    fn write_slot(slot: &RwLock<Option<String>>, value: Option<String>) {
        let mut guard = match slot.write() {
            Ok(guard) => guard,
            Err(poisoned) => {
                warn!("kill switch metadata lock is poisoned; forcing write");
                poisoned.into_inner()
            }
        };
        *guard = value;
    }

    /// Read a metadata slot, recovering the guarded value when the lock is
    /// poisoned. The flag tells callers that the state must be fail-closed.
    fn read_slot(slot: &RwLock<Option<String>>) -> (Option<String>, bool) {
        let mut poisoned = false;
        let value = slot
            .read()
            .unwrap_or_else(|error| {
                poisoned = true;
                error.into_inner()
            })
            .clone();
        (value, poisoned)
    }

    /// Read both metadata slots, arming the switch if either lock was
    /// poisoned so callers never observe a potentially disarmed state.
    fn read_state_slots(&self) -> (Option<String>, Option<String>) {
        let (_, reason_poisoned) = Self::read_slot(&self.reason);
        let (_, actor_poisoned) = Self::read_slot(&self.activated_by);
        if reason_poisoned || actor_poisoned {
            self.arm(POISONED_LOCK_REASON.into());
        }
        (
            Self::read_slot(&self.reason).0,
            Self::read_slot(&self.activated_by).0,
        )
    }

    /// Set the in-memory state without persisting, attributing the activation
    /// to the system. Used by [`Self::restore`] so a corrupt state file is not
    /// overwritten during recovery, and by the fail-closed paths in
    /// [`Self::persist`] / poisoned-lock recovery.
    fn arm(&self, reason: String) {
        self.arm_with_actor(reason, "system".into());
    }

    /// Set the in-memory state without persisting, recording `actor` in the
    /// audit slot. `arm()` delegates here with `"system"` so the existing
    /// fail-closed behavior stays unchanged; `arm_with_actor` never calls
    /// `persist()`.
    fn arm_with_actor(&self, reason: String, actor: String) {
        // `duration_since` returns Err when the clock is before UNIX_EPOCH
        // (e.g. on time regression). Never unwrap here: this is the emergency
        // stop path and a panic is fatal under `panic = "abort"`. The pure
        // helper fails closed with a sentinel timestamp and records the
        // degradation in the reason slot alongside the original reason.
        let clock = SystemTime::now().duration_since(UNIX_EPOCH);
        let (now, reason) = resolve_activation_time(clock, reason);
        self.activated.store(true, Ordering::SeqCst);
        self.activated_at.store(now, Ordering::SeqCst);
        Self::write_slot(&self.reason, Some(reason));
        Self::write_slot(&self.activated_by, Some(actor));
    }

    pub fn deactivate(&self, admin_token: &str) -> Result<()> {
        if !self.hash_matches(admin_token) {
            return Err(KillSwitchError::InvalidAdminToken.into());
        }
        let _guard = self
            .transition_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Persist the disarmed state BEFORE flipping the in-memory atomic flag
        // so a failing disk write never opens a transient fail-open window.
        let disarmed = PersistedState {
            activated: false,
            activated_at: 0,
            reason: None,
            activated_by: None,
        };
        if let Err(error) = self.persist_state(&disarmed) {
            let detail = format!("{error:#}");
            return Err(KillSwitchError::Persistence { detail }.into());
        }
        self.activated.store(false, Ordering::SeqCst);
        self.activated_at.store(0, Ordering::SeqCst);
        Self::write_slot(&self.reason, None);
        Self::write_slot(&self.activated_by, None);
        warn!("Kill switch deactivated by admin");
        Ok(())
    }

    /// Restore state from disk. A missing file is a normal first start. An
    /// unreadable file is treated as activated: a corrupt safety device must
    /// not silently disarm itself.
    ///
    /// I50-B: every warning here carries only fixed `status_vocabulary` kinds,
    /// a `bool` fail-closed flag and a literal message. The path and the raw
    /// I/O / serde error stay in the in-memory reason slot for the typed status
    /// surface, but are never interpolated into a tracing event forwarded to
    /// OTLP/Grafana.
    fn restore(&self) {
        let Some(path) = &self.state_path else {
            return;
        };
        let contents = match read_state_file_bounded(path) {
            Ok(contents) => contents,
            // A missing file is the normal first start.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) => {
                self.arm(format!("unreadable kill switch state: {error}"));
                warn!(
                    error_kind = status_vocabulary::REASON_STATE_UNREADABLE,
                    activated = true,
                    "KILL SWITCH STATE UNREADABLE; TREATING AS ACTIVATED"
                );
                return;
            }
        };
        match serde_json::from_str::<PersistedState>(&contents) {
            Ok(state) if state.activated => {
                // Classify the persisted reason before it is moved into the
                // audit slot; `reason_kind` yields only fixed literals, so the
                // (attacker-controlled) file contents cannot reach tracing.
                let restored_kind = state
                    .reason
                    .as_deref()
                    .map(reason_kind)
                    .unwrap_or(status_vocabulary::REASON_OPERATOR_DEFINED);
                self.activated.store(true, Ordering::SeqCst);
                self.activated_at
                    .store(state.activated_at, Ordering::SeqCst);
                Self::write_slot(&self.reason, state.reason);
                Self::write_slot(&self.activated_by, state.activated_by);
                warn!(
                    error_kind = restored_kind,
                    activated = true,
                    "KILL SWITCH RESTORED AS ACTIVE"
                );
            }
            Ok(_) => {}
            Err(error) => {
                self.arm(format!("unreadable kill switch state: {error}"));
                warn!(
                    error_kind = status_vocabulary::REASON_STATE_UNREADABLE,
                    activated = true,
                    "KILL SWITCH STATE UNREADABLE; TREATING AS ACTIVATED"
                );
            }
        }
    }

    /// Persist the current state when a path is configured.
    ///
    /// Returns `Ok(())` when the write succeeded, or when no path is
    /// configured (in-memory operation only). Returns `Err` when a configured
    /// path could not be written; every failure path re-arms the switch
    /// fail-closed via [`Self::arm_with_actor`] with [`PERSIST_FAILURE_REASON`],
    /// keeping the recorded operator (falling back to `"system"` when the
    /// actor slot is empty). Callers must therefore treat `Err` as
    /// "activated but degraded (not durable)".
    fn persist(&self) -> Result<()> {
        let (reason, activated_by) = self.read_state_slots();
        let state = PersistedState {
            activated: self.activated.load(Ordering::SeqCst),
            activated_at: self.activated_at.load(Ordering::SeqCst),
            reason,
            activated_by,
        };
        self.persist_state(&state)
    }

    fn persist_state(&self, state: &PersistedState) -> Result<()> {
        let Some(path) = &self.state_path else {
            return Ok(());
        };
        let activated_by = state.activated_by.clone();
        let bytes = match serde_json::to_vec_pretty(state) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.arm_with_actor(
                    PERSIST_FAILURE_REASON.into(),
                    activated_by.clone().unwrap_or_else(|| "system".into()),
                );
                // I50-B: the raw serde error stays in the typed error returned
                // to the caller; only the fixed kind/message reach tracing.
                warn!(
                    error_kind = status_vocabulary::REASON_PERSISTENCE_FAILURE,
                    activated = true,
                    "KILL SWITCH STATE NOT PERSISTED; FAILING CLOSED"
                );
                let error = anyhow::anyhow!("failed to serialize kill switch state: {error}");
                return Err(error.context(PERSIST_ERROR_CONTEXT));
            }
        };
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && let Err(error) = std::fs::create_dir_all(parent)
        {
            self.arm_with_actor(
                PERSIST_FAILURE_REASON.into(),
                activated_by.clone().unwrap_or_else(|| "system".into()),
            );
            warn!(
                error_kind = status_vocabulary::REASON_PERSISTENCE_FAILURE,
                activated = true,
                "KILL SWITCH STATE NOT PERSISTED; FAILING CLOSED"
            );
            // `parent.display()` / `{error}` remain confined to the returned
            // `KillSwitchError::Persistence.detail`, never to a log line.
            let error = anyhow::anyhow!("failed to create {}: {error}", parent.display());
            return Err(error.context(PERSIST_ERROR_CONTEXT));
        }
        if let Err(error) = write_state_file_atomically(path, &bytes) {
            // `arm_with_actor` never calls `persist`, so this cannot recurse.
            self.arm_with_actor(
                PERSIST_FAILURE_REASON.into(),
                activated_by.clone().unwrap_or_else(|| "system".into()),
            );
            warn!(
                error_kind = status_vocabulary::REASON_PERSISTENCE_FAILURE,
                activated = true,
                "KILL SWITCH STATE NOT PERSISTED; FAILING CLOSED"
            );
            let error = anyhow::anyhow!(
                "failed to persist kill switch state to {}: {error}",
                path.display()
            );
            return Err(error.context(PERSIST_ERROR_CONTEXT));
        }
        Ok(())
    }

    pub fn is_activated(&self) -> bool {
        self.activated.load(Ordering::SeqCst)
    }

    pub fn status(&self) -> KillSwitchStatus {
        let (reason, activated_by) = self.read_state_slots();
        let activated = self.activated.load(Ordering::SeqCst);
        KillSwitchStatus {
            activated,
            activated_at: if activated {
                Some(self.activated_at.load(Ordering::SeqCst))
            } else {
                None
            },
            reason,
            activated_by,
        }
    }

    fn hash_token(token: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(token.as_bytes());
        hex::encode(hasher.finalize())
    }
}

fn write_state_file_atomically(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    write_state_file_atomically_with(path, bytes, sync_parent_dir)
}

/// Make the directory entry created by the final `rename` durable.
///
/// `sync_all` on the state file only flushes its contents; the rename that
/// publishes the new name is a directory operation. Without this sync a power
/// loss right after an activation could resurrect the previous (disarmed)
/// file, which `restore` treats as a normal start.
#[cfg(unix)]
fn sync_parent_dir(parent: &std::path::Path) -> std::io::Result<()> {
    std::fs::File::open(parent)?.sync_all()
}

/// Non-Unix targets cannot fsync a directory handle; keep the previous
/// behavior there instead of failing every persist.
#[cfg(not(unix))]
fn sync_parent_dir(_parent: &std::path::Path) -> std::io::Result<()> {
    Ok(())
}

/// Atomic write with an injectable parent-directory sync so tests can observe
/// the post-rename ordering and simulate a failed fsync (a power loss cannot
/// be reproduced in a test).
fn write_state_file_atomically_with(
    path: &std::path::Path,
    bytes: &[u8],
    sync_parent: impl FnOnce(&std::path::Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    use std::io::Write;

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => std::path::Path::new("."),
    };
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("kill_switch.json");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", uuid::Uuid::new_v4()));
    let write_res = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    // The state file is in place but the rename is not durable until the
    // parent directory is synced. Report a failed sync like any other write
    // failure so the caller stays fail-closed instead of claiming success.
    sync_parent(parent)?;
    Ok(())
}

impl crate::PolicyEngine {
    /// Gate the read-only kill-switch status surfaces with the same dedicated
    /// admin token that guards activation/deactivation.
    ///
    /// Defined here (instead of `lib.rs`) because only this file and the two
    /// transport files are in scope for this change; the method is additive and
    /// keeps the raw configured token out of both transport modules.
    pub(crate) fn verify_kill_switch_admin_token(&self, token: &str) -> bool {
        self.kill_switch.verify_admin_token(token)
    }
}

/// Maximum size of a persisted kill-switch state file (64 KiB).
///
/// The persisted JSON holds only activation flags and short operator metadata;
/// capping the read prevents an oversized or special file from causing OOM
/// before the fail-closed restore path can arm the switch.
const MAX_STATE_FILE_BYTES: u64 = 64 * 1024;

fn read_state_file_bounded(path: &std::path::Path) -> std::io::Result<String> {
    use std::io::Read;

    let file = std::fs::File::open(path)?;
    if let Ok(meta) = file.metadata()
        && meta.is_file()
        && meta.len() > MAX_STATE_FILE_BYTES
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "kill switch state file exceeds maximum allowed size",
        ));
    }

    let mut buf = Vec::new();
    let limit = MAX_STATE_FILE_BYTES.saturating_add(1);
    file.take(limit).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_STATE_FILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "kill switch state file exceeds maximum allowed size",
        ));
    }

    String::from_utf8(buf).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "kill switch state file is not valid UTF-8",
        )
    })
}

#[cfg(test)]
mod tests;
