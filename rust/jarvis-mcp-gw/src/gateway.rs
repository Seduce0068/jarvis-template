//! Gateway core - orchestrates MCP tool execution.
//!
//! Tool calls are served by two backends:
//!
//! 1. **Native Rust handlers** - read-only tools (`filesystem.*`, `git.*`,
//!    `web.fetch`) implemented in the gateway itself (ADR-0002/0003).
//! 2. **Registered MCP servers** - upstream MCP servers spawned as child
//!    processes and driven by the official `rmcp` client over stdio. Tools
//!    are discovered at registration time via `tools/list`; both their names
//!    and their declared input schemas are retained so the MCP `tools/list`
//!    surface can advertise the upstream contract instead of a generic one.
//!
//! When an upstream advertises a name that also has a native handler, the
//! upstream wins both at execution time and in schema advertisement. We chose
//! to align the two orders (rather than reject such registrations) because
//! collisions are legitimate upstream deployments and both decisions now flow
//! through [`resolve_target`], which makes any future drift impossible.
//!
//! There is no agent-runtime CLI fallback (ADR-0002): tools with neither a
//! native handler nor an upstream server return a clear error. [`Gateway`]
//! is a low-level execution primitive: it routes a tool to a registered
//! server or the native handler and only requires that an allowlist entry
//! exist. It does **not** itself enforce policy, principal, argument-size
//! or approval checks. Those guarantees are applied by
//! [`crate::McpGateway::execute_tool`], the policy-enforcing entry point
//! used by the REST, gRPC and MCP surfaces. Registering a server never
//! widens the allowlist: the allowlist file remains the single source of
//! truth for which tools may run at all.
//!
//! Registration has two entry points that share discovery and routing but not
//! their authorization rules:
//!
//! - [`Gateway::register_configured_upstream`] - operator-owned
//!   `config.upstreams`, driven by `main.rs`. The config file is trusted, so
//!   this path keeps replacement semantics and no binary allowlist.
//! - [`Gateway::register_mcp_server`] - the runtime `RegisterMcpServer` gRPC
//!   RPC. It is reachable by an administrative client, so it is disabled
//!   unless configured otherwise and may only spawn an allowlisted absolute
//!   executable, may not replace an existing registration, and may not
//!   advertise a native tool name.

use crate::error::McpGatewayError;
use anyhow::{Context, Result};
use rmcp::model::{CallToolRequestParams, PaginatedRequestParams};
use rmcp::service::RunningService;
use rmcp::transport::IntoTransport;
use rmcp::{RoleClient, ServiceExt};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::process::{Child, Command};
use tokio::sync::{Mutex, RwLock};
use tracing::info;

/// Upper bound for the MCP `initialize` handshake while registering an
/// upstream server. Tool discovery is bounded separately below.
const SERVER_REGISTRATION_TIMEOUT: Duration = Duration::from_secs(15);

/// Upper bound for the `tools/list` discovery phase of registration.
///
/// `rmcp`'s `Peer::list_all_tools` follows `next_cursor` up to its own default
/// page cap, so a slow upstream can still block registration indefinitely.
/// Discovery gets its own deadline; expiry aborts the registration (fail
/// closed) instead of leaving a half-registered server.
const TOOL_DISCOVERY_TIMEOUT: Duration = SERVER_REGISTRATION_TIMEOUT;

/// Maximum number of `tools/list` pages followed during discovery. A server
/// that keeps returning a fresh `next_cursor` would otherwise loop forever
/// (bounded only by the wall-clock timeout) and grow the tool vec without end.
const MAX_DISCOVERY_PAGES: usize = 64;

/// Maximum number of tools a single upstream may advertise. Bounds memory and
/// the size of the routing/schema maps even when a server paginates quickly.
const MAX_DISCOVERED_TOOLS: usize = 4096;

/// Caller-input failures are typed as `McpGatewayError::ClientError` so the
/// transport adapters keep mapping them to HTTP 400. `ClientError` renders as
/// its message verbatim, so existing error-text expectations stay unchanged.
fn client_error(message: impl Into<String>) -> anyhow::Error {
    McpGatewayError::ClientError(message.into()).into()
}

/// Which code path a registration comes from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RegistrationMode {
    /// Operator-owned `config.upstreams` at startup: the program string is
    /// trusted and replacement of an existing name keeps its old semantics.
    Configured,
    /// Runtime `RegisterMcpServer` RPC: every input is attacker-controlled, so
    /// the spawn target must be allowlisted and existing registrations and
    /// native tool names are off limits.
    Runtime,
}

/// Guard for runtime (`RegisterMcpServer`) upstream registration.
///
/// The RPC spawns a child process, so without these constraints an
/// administrative credential is equivalent to arbitrary code execution. The
/// policy is deny-by-default and additionally requires an explicit absolute
/// path allowlist when enabled.
#[derive(Debug, Clone, Default)]
pub struct RuntimeRegistrationPolicy {
    enabled: bool,
    allowed_binaries: Vec<PathBuf>,
}

impl RuntimeRegistrationPolicy {
    /// Build the policy from validated config values (`allowed_mcp_binaries`
    /// is already known to contain only absolute paths; see
    /// [`crate::config::McpGatewayConfig::validate_allowed_mcp_binaries`]).
    pub fn new(allow_runtime_registration: bool, allowed_mcp_binaries: &[String]) -> Self {
        Self {
            enabled: allow_runtime_registration,
            allowed_binaries: allowed_mcp_binaries.iter().map(PathBuf::from).collect(),
        }
    }

    /// Resolve `program` to the canonical executable that may be spawned.
    ///
    /// Returns the canonical path so the caller spawns exactly the file that
    /// passed the checks. A relative path is refused outright: resolving it
    /// through `PATH` would let the environment choose the executable.
    fn authorize_program(&self, program: &str) -> Result<PathBuf> {
        if !self.enabled {
            return Err(client_error(
                "runtime MCP server registration is disabled; set \
                 JARVIS_MCP_GW_ALLOW_RUNTIME_REGISTRATION=true to enable it",
            ));
        }
        if self.allowed_binaries.is_empty() {
            return Err(client_error(
                "no runtime MCP server binaries are allowed; set \
                 JARVIS_MCP_GW_ALLOWED_MCP_BINARIES to an absolute path list",
            ));
        }
        if program.trim().is_empty() || !Path::new(program).is_absolute() {
            return Err(client_error(
                "runtime MCP server program must be an absolute path",
            ));
        }
        let canonical = std::fs::canonicalize(program)
            .map_err(|_| client_error("runtime MCP server program cannot be resolved to a file"))?;
        let metadata = std::fs::metadata(&canonical)
            .map_err(|_| client_error("runtime MCP server program metadata is unavailable"))?;
        if !metadata.is_file() {
            return Err(client_error(
                "runtime MCP server program must be a regular file",
            ));
        }
        if !is_executable(&metadata) {
            return Err(client_error(
                "runtime MCP server program must be executable",
            ));
        }
        // Compare canonical forms on both sides so a symlink cannot redirect an
        // allowlisted name outside the list (and so an allowlist entry that is
        // itself a symlink matches the file it points at). An allowlist entry
        // that no longer resolves simply cannot match anything (fail-closed).
        let allowed = self
            .allowed_binaries
            .iter()
            .filter_map(|allowed| std::fs::canonicalize(allowed).ok())
            .any(|allowed| allowed == canonical);
        if !allowed {
            return Err(client_error(
                "runtime MCP server program is not in the allowed binary list",
            ));
        }
        Ok(canonical)
    }
}

/// Executable-bit probe for the allowlisted program.
#[cfg(unix)]
fn is_executable(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o111 != 0
}

/// Non-Unix platforms have no executable bit; the remaining checks (regular
/// file, absolute path, canonical allowlist match) still apply.
#[cfg(not(unix))]
fn is_executable(_metadata: &std::fs::Metadata) -> bool {
    true
}

/// Owner of the OS process backing a registered MCP server.
///
/// `rmcp`'s `TokioChildProcess` consumes the `Command` and does not expose a
/// `try_wait()` handle, so the gateway spawns the child itself and keeps it
/// here. Dropping the handle kills the child, preserving the "a failed or
/// replaced registration never leaves an orphan" property that
/// `TokioChildProcess` used to provide via its own drop cleanup.
struct ChildHandle {
    child: Mutex<Child>,
}

impl ChildHandle {
    fn new(child: Child) -> Self {
        Self {
            child: Mutex::new(child),
        }
    }

    /// `true` means the process exited **or** its status could not be read.
    /// Both outcomes are treated as dead so callers fail closed.
    async fn is_dead(&self) -> bool {
        let mut child = self.child.lock().await;
        match child.try_wait() {
            Ok(None) => false,
            Ok(Some(_)) | Err(_) => true,
        }
    }

    /// Best-effort synchronous kill-and-reap for the drop/replacement paths,
    /// where an async lock cannot be awaited. `start_kill()` signals the OS
    /// process and `try_wait()` reaps it if it has already exited, so a failed
    /// or replaced registration does not leave a zombie. The command is
    /// spawned with `kill_on_drop(true)`: it covers the residual window in
    /// which `try_wait()` still reports `Ok(None)` (tokio reaps the child via
    /// its orphan queue once the `Child` is dropped). If the lock is briefly
    /// contended, the final `Drop` retries the kill once the probe releases it.
    fn kill(&self) {
        if let Ok(mut child) = self.child.try_lock() {
            let _ = child.start_kill();
            let _ = child.try_wait();
        }
    }
}

impl Drop for ChildHandle {
    fn drop(&mut self) {
        self.kill();
    }
}

/// How liveness is determined for a registered server.
// `NoChild` is used by the transport-only registration helper below, which
// is exercised by tests; keep it available without triggering dead_code.
#[allow(dead_code)]
enum ProcessLiveness {
    /// Transport-only registration (e.g. the in-memory duplex used by tests).
    /// There is no OS process, so nothing can die out from under us.
    NoChild,
    /// A real child process; checked with `try_wait()` before tool execution.
    Child(Box<ChildHandle>),
    /// Test-only probe. Holds a state code so the regression tests can
    /// simulate both "exited" and "status unknown" without spawning a real
    /// subprocess.
    #[cfg(test)]
    Mock(Arc<std::sync::atomic::AtomicU8>),
}

#[cfg(test)]
const MOCK_LIVENESS_RUNNING: u8 = 0;
#[cfg(test)]
const MOCK_LIVENESS_EXITED: u8 = 1;
#[cfg(test)]
const MOCK_LIVENESS_ERROR: u8 = 2;

impl ProcessLiveness {
    async fn is_dead(&self) -> bool {
        match self {
            Self::NoChild => false,
            Self::Child(handle) => handle.is_dead().await,
            #[cfg(test)]
            Self::Mock(state) => match state.load(std::sync::atomic::Ordering::SeqCst) {
                MOCK_LIVENESS_RUNNING => false,
                MOCK_LIVENESS_EXITED | MOCK_LIVENESS_ERROR => true,
                // Unknown probe values also fail closed.
                _ => true,
            },
        }
    }

    fn kill(&self) {
        if let Self::Child(handle) = self {
            handle.kill();
        }
    }
}

/// An upstream MCP server registered with the gateway.
struct RegisteredServer {
    /// Live rmcp client. Dropping it cancels the background task, which
    /// drops the transport and closes its side of the child's stdio.
    client: RunningService<RoleClient, ()>,
    /// Tool names advertised by the server at registration time.
    tools: HashSet<String>,
    /// Input schemas declared by the upstream server in its `tools/list`
    /// response, keyed by tool name. Kept alongside `tools` so the MCP
    /// `tools/list` surface can advertise the upstream contract verbatim
    /// instead of a permissive `additionalProperties: true` catch-all.
    input_schemas: HashMap<String, serde_json::Map<String, Value>>,
    /// Liveness probe for the backing process (if the server was spawned as
    /// a child). Consulted before every tool call.
    liveness: ProcessLiveness,
}

/// Backend that actually serves a tool, together with the schema that must be
/// advertised for it.
///
/// Both [`Gateway::execute`] (which backend runs `tools/call`) and the MCP
/// `tools/list` surface (via [`Gateway::upstream_input_schema`]) derive their
/// answer from [`resolve_target`]. This is intentional: an upstream that owns
/// a tool name is also the backend that executes it, so the shown contract
/// can never disagree with the code path that will validate the call.
struct ToolTarget<'a> {
    server: &'a Arc<RegisteredServer>,
    input_schema: Option<&'a serde_json::Map<String, Value>>,
}

/// Single source of truth for "which backend owns `tool`".
///
/// The lookup is upstream-first: a registered server advertising `tool` wins
/// over the native handler, exactly as execution routing has always done.
/// The declared schema is read from that *same* server, so schema selection
/// and routing are decided together here instead of being computed twice in
/// different modules. A native tool therefore contributes a schema only when
/// no upstream owns its name.
///
/// Registration-time conflict detection (see [`Gateway::register_transport_inner`])
/// guarantees at most one upstream can own a given name, so this lookup is
/// deterministic regardless of `HashMap` iteration order.
fn resolve_target<'a>(
    servers: &'a HashMap<String, Arc<RegisteredServer>>,
    tool: &str,
) -> Option<ToolTarget<'a>> {
    let server = servers
        .values()
        .find(|server| server.tools.contains(tool))?;
    Some(ToolTarget {
        server,
        input_schema: server.input_schemas.get(tool),
    })
}

const MAX_REGISTERED_SERVERS: usize = 64;

pub struct Gateway {
    allowlist: Arc<crate::allowlist::AllowList>,
    sandbox: Arc<crate::sandbox::Sandbox>,
    /// Upstream MCP servers keyed by registration name.
    servers: RwLock<HashMap<String, Arc<RegisteredServer>>>,
    /// Tools claimed by a `Configured` upstream (tool name -> server name).
    /// Prevents fail-open fallback to the native sandbox after a configured
    /// upstream crashes and is reaped from `servers`.
    shadowed_native_tools: RwLock<HashMap<String, String>>,
    /// Constraints for the runtime registration RPC (Issue #5).
    registration_policy: RuntimeRegistrationPolicy,
}

impl Gateway {
    pub async fn new(
        allowlist: Arc<crate::allowlist::AllowList>,
        sandbox: Arc<crate::sandbox::Sandbox>,
    ) -> Result<Self> {
        // Default policy is deny-by-default: a caller that does not supply one
        // (including in-process tests) can never spawn a runtime upstream.
        Self::new_with_registration_policy(allowlist, sandbox, RuntimeRegistrationPolicy::default())
            .await
    }

    /// Construct a gateway with an explicit runtime registration policy.
    ///
    /// `McpGateway::new` builds this from config, so the production wiring
    /// carries the operator's allowlist; [`Self::new`] keeps the deny-by-default
    /// policy for callers that do not register upstreams at runtime.
    pub async fn new_with_registration_policy(
        allowlist: Arc<crate::allowlist::AllowList>,
        sandbox: Arc<crate::sandbox::Sandbox>,
        registration_policy: RuntimeRegistrationPolicy,
    ) -> Result<Self> {
        Ok(Self {
            allowlist,
            sandbox,
            servers: RwLock::new(HashMap::new()),
            shadowed_native_tools: RwLock::new(HashMap::new()),
            registration_policy,
        })
    }

    /// Execute a tool through this low-level primitive.
    ///
    /// The allowlist config is consulted first: a tool without an allowlist
    /// entry cannot run even if a registered server advertises it. Registered
    /// servers take precedence over the sandbox fallback when they expose
    /// the tool name.
    ///
    /// Backend ownership is decided by [`resolve_target`], shared with schema
    /// advertisement so `tools/list` never shows a native contract for a tool
    /// this method routes to an upstream server.
    ///
    /// This method does not apply policy, principal, argument-size or approval
    /// checks; callers needing those guarantees must go through
    /// [`crate::McpGateway::execute_tool`].
    pub async fn execute(&self, tool: &str, args: Value) -> Result<Value> {
        let tool_config = self
            .allowlist
            .get_config(tool)
            .ok_or_else(|| anyhow::anyhow!("Tool config not found: {}", tool))?;

        let server = {
            let mut servers = self.servers.write().await;

            // Check liveness before routing. A registration whose backing
            // process has exited must be removed, otherwise its tools keep
            // being advertised and routed to a dead server forever. A
            // `try_wait()` error is handled the same way (fail closed).
            let mut dead: Vec<(String, Arc<RegisteredServer>)> = Vec::new();
            for (name, server) in servers.iter() {
                if server.liveness.is_dead().await {
                    dead.push((name.clone(), Arc::clone(server)));
                }
            }
            for (name, _) in &dead {
                servers.remove(name);
            }

            if let Some((name, _)) = dead.iter().find(|(_, server)| server.tools.contains(tool)) {
                return Err(client_error(format!(
                    "MCP server '{name}' backing tool '{tool}' is no longer running; \
                     its registration was removed"
                )));
            }

            // Upstream-first ownership comes from `resolve_target`, the same
            // helper the MCP `tools/list` surface uses to select the schema.
            // One decision point keeps the shown contract aligned with the
            // backend that actually runs the call.
            resolve_target(&servers, tool).map(|target| Arc::clone(target.server))
        };

        if let Some(server) = server {
            return call_registered_tool(&server, tool, args, &tool_config).await;
        }

        if let Some(owner) = self.shadowed_native_tools.read().await.get(tool).cloned() {
            return Err(client_error(format!(
                "MCP server '{owner}' backing tool '{tool}' is no longer running"
            )));
        }

        // Fall back to the native Rust handler (runtime-agnostic, ADR-0002).
        self.sandbox.execute(tool, args, &tool_config).await
    }

    /// Input schema clients must advertise for `tool`, captured from the
    /// `tools/list` response of the upstream server that owns the name.
    ///
    /// The schema comes from [`resolve_target`] -- the very same ownership
    /// decision [`Gateway::execute`] uses for routing -- so a tool executed by
    /// an upstream is never advertised with a native schema. Only tools owned
    /// by a registered server get an entry here; native tools are served by
    /// the hardcoded branch on the MCP surface and therefore return `None`.
    pub(crate) async fn upstream_input_schema(
        &self,
        tool: &str,
    ) -> Option<serde_json::Map<String, Value>> {
        let servers = self.servers.read().await;
        resolve_target(&servers, tool)?.input_schema.cloned()
    }

    /// Read-only snapshot of the upstream registrations this gateway actually
    /// holds, with names sorted so callers get a deterministic view.
    ///
    /// This is deliberately a *registration* view, not an allowlist inference:
    /// registering a server never widens the allowlist (see the module docs), so
    /// an upstream whose tools are absent from `mcp_allowlist.toml` still counts
    /// as present. Liveness is probed inside the same read lock and a dead
    /// backing process is reported as absent, so a partial loss among several
    /// configured upstreams becomes visible instead of hiding behind an
    /// unrelated any-match. No tool runs and the routing table is not mutated.
    pub(crate) async fn registered_server_names(&self) -> Vec<String> {
        let servers = self.servers.read().await;
        let mut names = Vec::with_capacity(servers.len());
        for (name, server) in servers.iter() {
            if !server.liveness.is_dead().await {
                names.push(name.clone());
            }
        }
        names.sort();
        names
    }

    /// Count of live registrations, derived from [`Self::registered_server_names`]
    /// so the count and the names can never disagree.
    pub(crate) async fn registered_server_count(&self) -> usize {
        self.registered_server_names().await.len()
    }

    /// Register an operator-configured upstream at startup.
    ///
    /// INVARIANT: only the in-process startup path may call this. It skips the
    /// runtime allowlist because `config.upstreams` is operator-owned, and
    /// keeps the historical replacement semantics (a later upstream with the
    /// same name replaces the earlier child). It is not reachable from any
    /// transport handler.
    pub async fn register_configured_upstream(
        &self,
        name: &str,
        command: Vec<String>,
    ) -> Result<()> {
        self.register(name, command, RegistrationMode::Configured)
            .await
    }

    /// Spawn an upstream MCP server for the runtime `RegisterMcpServer` RPC.
    ///
    /// The command runs as a child process and speaks MCP over stdio. Unlike
    /// [`Self::register_configured_upstream`], this path is constrained by the
    /// [`RuntimeRegistrationPolicy`]: registration is disabled unless
    /// configured, the program must be an allowlisted absolute executable, an
    /// existing name may not be replaced, and a native tool name may not be
    /// advertised. Discovered tools are not added to the allowlist
    /// automatically: operators must list each tool in `mcp_allowlist.toml`
    /// before it can be executed.
    ///
    /// A registration is rejected when any advertised tool name is already
    /// advertised by a *different* server (see [`Self::register_transport`]).
    pub async fn register_mcp_server(&self, name: &str, command: Vec<String>) -> Result<()> {
        self.register(name, command, RegistrationMode::Runtime)
            .await
    }

    /// Shared implementation for both registration entry points.
    async fn register(
        &self,
        name: &str,
        command: Vec<String>,
        mode: RegistrationMode,
    ) -> Result<()> {
        if name.trim().is_empty() {
            return Err(client_error("MCP server name must not be empty"));
        }
        let (program, args) = command
            .split_first()
            .ok_or_else(|| client_error("MCP server command must not be empty"))?;

        let program: PathBuf = match mode {
            RegistrationMode::Runtime => {
                // Fail before spawning anything: the caller may be replacing a
                // live registration, which runtime mode never permits.
                let servers = self.servers.read().await;
                if servers.contains_key(name) {
                    return Err(client_error(format!(
                        "MCP server '{name}' is already registered; runtime \
                         replacement is refused"
                    )));
                }
                if servers.len() >= MAX_REGISTERED_SERVERS {
                    return Err(client_error(format!(
                        "maximum registered MCP server limit ({MAX_REGISTERED_SERVERS}) reached"
                    )));
                }
                drop(servers);
                self.registration_policy.authorize_program(program)?
            }
            RegistrationMode::Configured => PathBuf::from(program),
        };

        let mut cmd = Command::new(&program);
        cmd.args(args);
        // P0-5: never hand the service's full environment (including
        // BWS_ACCESS_TOKEN from `bws run`) to an upstream MCP child. Keep
        // only the variables required to locate/run a normal subprocess.
        crate::subprocess::apply_minimal_env(&mut cmd);
        // Fail-closed backstop: tokio 1.x does not kill a child when its
        // `Child` handle is dropped. If registration aborts before the child
        // is stored (missing stdio pipes, handshake/discovery failure), the
        // synchronous `ChildHandle::kill()` reaps the common case via
        // `try_wait()`; `kill_on_drop(true)` covers the residual window where
        // the child has not exited yet, so no orphan is left behind.
        cmd.kill_on_drop(true);

        // Spawn the child ourselves so we retain a `Child` for `try_wait()`
        // liveness checks. `rmcp` does not expose the child held by its
        // `TokioChildProcess`, so the transport is built from the child's
        // stdio instead. `ChildHandle::drop` kills the child if registration
        // fails before it is stored.
        let mut child = cmd
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .with_context(|| {
                format!(
                    "Failed to spawn MCP server '{name}' ({})",
                    program.display()
                )
            })?;

        let (stdin, stdout) = match (child.stdin.take(), child.stdout.take()) {
            (Some(stdin), Some(stdout)) => (stdin, stdout),
            _ => {
                // Fail closed: without both pipes no stdio transport can be
                // built. Inspect the kill result (never discard it) and reap
                // with `try_wait()`; if signalling itself fails, surface that
                // too so a surviving child is never silent. Dropping `child`
                // afterwards is safe because the command has
                // `kill_on_drop(true)` as the residual-race backstop.
                if let Err(err) = child.start_kill() {
                    return Err(anyhow::anyhow!(
                        "MCP server '{name}' ({}) did not expose stdio pipes; \
                         additionally failed to kill spawned child: {err}",
                        program.display()
                    ));
                }
                let _ = child.try_wait();
                return Err(anyhow::anyhow!(
                    "MCP server '{name}' ({}) did not expose stdio pipes",
                    program.display()
                ));
            }
        };

        let liveness = ProcessLiveness::Child(Box::new(ChildHandle::new(child)));
        self.register_transport_inner(name, (stdout, stdin), liveness, mode)
            .await
    }

    /// Connect an already-built transport as the server `name`.
    ///
    /// Split out of [`Self::register`] so tests can drive the same protocol
    /// path with an in-memory duplex instead of a child process. It uses
    /// [`RegistrationMode::Configured`] (the startup path), so tests exercise
    /// the trusted registration semantics; the runtime RPC constraints are
    /// covered through [`Self::register_mcp_server`]. All paths share the
    /// duplicate-tool-name check below: a name advertised by another
    /// registered server is rejected instead of silently making `execute`
    /// routing order-dependent.
    #[allow(dead_code)] // transport-only registration is used by tests
    pub(crate) async fn register_transport<T, E, A>(&self, name: &str, transport: T) -> Result<()>
    where
        T: IntoTransport<RoleClient, E, A>,
        E: std::error::Error + Send + Sync + 'static,
    {
        // In-memory transports have no OS process to monitor; tests that need
        // to exercise liveness call `register_transport_inner` directly.
        self.register_transport_inner(
            name,
            transport,
            ProcessLiveness::NoChild,
            RegistrationMode::Configured,
        )
        .await
    }

    /// Connect `transport` as `name`, attaching `liveness` as the probe used
    /// by [`Self::execute`] to detect a dead backing process.
    async fn register_transport_inner<T, E, A>(
        &self,
        name: &str,
        transport: T,
        liveness: ProcessLiveness,
        mode: RegistrationMode,
    ) -> Result<()>
    where
        T: IntoTransport<RoleClient, E, A>,
        E: std::error::Error + Send + Sync + 'static,
    {
        let client = tokio::time::timeout(SERVER_REGISTRATION_TIMEOUT, ().serve(transport))
            .await
            .with_context(|| format!("MCP server '{name}' did not initialize in time"))?
            .with_context(|| format!("MCP server '{name}' initialization failed"))?;

        // `list_all_tools()` (rmcp 3.12.1) applies a default page cap, but the
        // gateway needs its own deadline plus page/tool caps, so a slow
        // upstream or one that keeps changing the cursor cannot block
        // registration forever. Drive pagination ourselves with an explicit
        // deadline plus page/tool caps. Any failure here aborts registration:
        // `client` is dropped (cancelling its background task and transport)
        // and `liveness` is dropped, killing the upstream child (fail closed).
        let peer = client.peer();
        let tools: Vec<rmcp::model::Tool> = tokio::time::timeout(TOOL_DISCOVERY_TIMEOUT, async {
            let mut tools: Vec<rmcp::model::Tool> = Vec::new();
            let mut cursor = None;
            for page in 0..MAX_DISCOVERY_PAGES {
                let result = peer
                    .list_tools(Some(PaginatedRequestParams::default().with_cursor(cursor)))
                    .await
                    .with_context(|| format!("tools/list page {page} failed"))?;
                // Check the incoming page against the cap *before* extending
                // `tools`: a single adversarial page with 4097+ tools must be
                // rejected without first allocating/copying the excess into
                // the accumulator (fail before the memory is committed).
                if tools.len().saturating_add(result.tools.len()) > MAX_DISCOVERED_TOOLS {
                    anyhow::bail!("tools/list exceeded {MAX_DISCOVERED_TOOLS} tools");
                }
                tools.extend(result.tools);
                cursor = result.next_cursor;
                if cursor.is_none() {
                    return Ok(tools);
                }
            }
            anyhow::bail!(
                "tools/list exceeded {MAX_DISCOVERY_PAGES} pages (cursor never terminated)"
            )
        })
        .await
        .with_context(|| format!("MCP server '{name}' tool discovery timed out"))?
        .with_context(|| format!("Failed to list tools from MCP server '{name}'"))?;

        // Retain both views of the discovery result: names drive routing,
        // duplicate detection and liveness-based cleanup, while the declared
        // input schemas are what clients need to validate calls against the
        // upstream contract. Discarding the schemas here was the root cause
        // of upstream tools being advertised with a generic catch-all schema.
        let tool_names: HashSet<String> = tools.iter().map(|tool| tool.name.to_string()).collect();
        let input_schemas: HashMap<String, serde_json::Map<String, Value>> = tools
            .iter()
            .map(|tool| (tool.name.to_string(), tool.input_schema.as_ref().clone()))
            .collect();
        let tool_count = tool_names.len();

        // Runtime registration is untrusted: an upstream that advertises a
        // native tool name would win over the native handler (see
        // `resolve_target`) and silently take that tool over. Operators can
        // still configure such an upstream in `config.upstreams`; the RPC may
        // not.
        if mode == RegistrationMode::Runtime
            && let Some(native) = tool_names
                .iter()
                .find(|tool| crate::sandbox::NATIVE_TOOL_NAMES.contains(&tool.as_str()))
        {
            return Err(client_error(format!(
                "MCP server '{name}' advertises native tool name '{native}'; \
                 runtime registration may not shadow a native tool"
            )));
        }

        // Hold the write lock across both the conflict check and the insert
        // so two concurrent registrations cannot both pass the check.
        let mut servers = self.servers.write().await;

        // Re-check under the lock: the pre-spawn check in `register` cannot
        // exclude a concurrent registration of the same name. Runtime mode
        // never replaces a live registration, so this registration is refused
        // and its child (dropped with `liveness`) is reaped.
        if mode == RegistrationMode::Runtime {
            if servers.contains_key(name) {
                return Err(client_error(format!(
                    "MCP server '{name}' is already registered; runtime replacement \
                     is refused"
                )));
            }
            if servers.len() >= MAX_REGISTERED_SERVERS {
                return Err(client_error(format!(
                    "maximum registered MCP server limit ({MAX_REGISTERED_SERVERS}) reached"
                )));
            }
        }

        // `execute` resolves a tool with `servers.values().find(...)`. If two
        // different servers advertised the same tool name, routing would
        // depend on HashMap iteration order. Reject the newcomer so the
        // first owner stays authoritative. A re-registration under the same
        // `name` is excluded: that is an explicit replacement of a single
        // server and keeps its existing semantics.
        let mut conflicts: Vec<String> = Vec::new();
        for (existing_name, existing_server) in servers.iter() {
            if existing_name.as_str() == name {
                continue;
            }
            for tool in &tool_names {
                if existing_server.tools.contains(tool) {
                    conflicts.push(format!("'{tool}' -> '{existing_name}'"));
                }
            }
        }
        if !conflicts.is_empty() {
            conflicts.sort();
            return Err(client_error(format!(
                "MCP server '{name}' advertises tool name(s) already registered by another server: {}. \
                 Each tool name may be advertised by only one server; the first registration wins.",
                conflicts.join(", ")
            )));
        }

        if mode == RegistrationMode::Configured {
            let mut shadowed = self.shadowed_native_tools.write().await;
            shadowed.retain(|_, owner| owner != name);
            for tool in &tool_names {
                shadowed.insert(tool.clone(), name.to_string());
            }
        }

        let previous = servers.insert(
            name.to_string(),
            Arc::new(RegisteredServer {
                client,
                tools: tool_names,
                input_schemas,
                liveness,
            }),
        );

        if let Some(previous) = previous {
            // Replace semantics: kill and reap the old child (if any), then
            // drop the old client to cancel its background task before it can
            // be routed to. `ProcessLiveness::kill` delegates to
            // `ChildHandle::kill`, which signals with `start_kill()` and reaps
            // with `try_wait()` so a replaced registration leaves no orphan.
            previous.liveness.kill();
            drop(previous);
            info!(server = name, "Replaced existing MCP server registration");
        }
        info!(server = name, tools = tool_count, "Registered MCP server");

        Ok(())
    }
}

/// Build a safe, non-echoing description of an upstream MCP error result.
///
/// The raw `CallToolResult` body can carry tokens, filesystem paths, URL query
/// strings or other server-supplied secrets. Embedding it verbatim in an error
/// leaks those values into API responses and logs. Return only a coarse
/// classification derived from structural metadata - never any string taken
/// from the body itself - so callers still learn that the tool failed and what
/// shape the result had, without a disclosure channel.
fn safe_error_summary(value: &Value) -> String {
    let content_blocks = value
        .get("content")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let has_structured = value.get("structuredContent").is_some();
    format!("{content_blocks} content block(s), structured payload = {has_structured}")
}

/// Call `tool` on a registered server, converting between the gateway's
/// JSON representation and the MCP model.
async fn call_registered_tool(
    server: &RegisteredServer,
    tool: &str,
    args: Value,
    tool_config: &crate::allowlist::AllowedTool,
) -> Result<Value> {
    let arguments = match args {
        Value::Null => None,
        Value::Object(arguments) => Some(arguments),
        // The payload came from the caller, so this is a 400-class mistake.
        other => {
            let message = format!("Tool '{tool}' arguments must be a JSON object, got: {other}");
            return Err(client_error(message));
        }
    };

    let request = match arguments {
        Some(arguments) => CallToolRequestParams::new(tool.to_string()).with_arguments(arguments),
        None => CallToolRequestParams::new(tool.to_string()),
    };

    let timeout = Duration::from_millis(tool_config.timeout_ms);
    let result = tokio::time::timeout(timeout, server.client.peer().call_tool(request))
        .await
        .with_context(|| {
            format!(
                "MCP tool '{tool}' timed out after {}ms",
                tool_config.timeout_ms
            )
        })?
        .with_context(|| format!("MCP tool '{tool}' call failed"))?;

    let value = serde_json::to_value(&result)?;
    if result.is_error.unwrap_or(false) {
        // Never embed `value` (or any of its strings) in the error: upstream
        // bodies may contain secrets that would flow to callers and logs.
        let summary = safe_error_summary(&value);
        anyhow::bail!("MCP tool '{tool}' returned an error ({summary})");
    }
    Ok(value)
}

/// Minimal MCP server advertising one tool with a caller-supplied input
/// schema. The shared `crate::testing::run_mock_mcp_server` hardcodes
/// `{ "type": "object" }`, so tests that need to verify schema propagation
/// use this fixture instead.
#[cfg(test)]
pub(crate) async fn run_mock_mcp_server_with_schema(
    stream: tokio::io::DuplexStream,
    tool_name: &str,
    schema: serde_json::Value,
) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut lines = BufReader::new(read_half).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let message: Value = serde_json::from_str(&line).expect("valid JSON-RPC line");
        let method = message["method"].as_str().unwrap_or_default();
        let id = message.get("id").cloned();
        let response = match method {
            "initialize" => Some(serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "serverInfo": { "name": "schema-mock", "version": "0.1.0" }
                }
            })),
            "notifications/initialized" => None,
            "tools/list" => Some(serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": [{
                        "name": tool_name,
                        "description": "Declared-schema tool",
                        "inputSchema": schema.clone()
                    }]
                }
            })),
            "tools/call" => Some(serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [{ "type": "text", "text": "pong" }],
                    "isError": false
                }
            })),
            _ => None,
        };
        if let Some(response) = response {
            let mut line = serde_json::to_string(&response).expect("serializable response");
            line.push('\n');
            write_half
                .write_all(line.as_bytes())
                .await
                .expect("write response");
            write_half.flush().await.expect("flush response");
        }
    }
}

/// Test-only MCP server that always returns a fresh `next_cursor` for
/// `tools/list`. A discovery implementation without a page cap would loop
/// forever against this fixture.
#[cfg(test)]
async fn run_endless_cursor_mock(stream: tokio::io::DuplexStream) {
    use serde_json::json;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut lines = BufReader::new(read_half).lines();
    let mut page = 0u64;
    while let Ok(Some(line)) = lines.next_line().await {
        let message: Value = serde_json::from_str(&line).expect("valid JSON-RPC line");
        let method = message["method"].as_str().unwrap_or_default();
        let id = message.get("id").cloned();
        let response = match method {
            "initialize" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "serverInfo": { "name": "endless-mock", "version": "0.1.0" }
                }
            })),
            "notifications/initialized" => None,
            "tools/list" => {
                page += 1;
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "tools": [{
                            "name": format!("tool-{page}"),
                            "inputSchema": { "type": "object" }
                        }],
                        "nextCursor": format!("cursor-{page}")
                    }
                }))
            }
            _ => None,
        };
        if let Some(response) = response {
            let mut line = serde_json::to_string(&response).expect("serializable response");
            line.push('\n');
            write_half
                .write_all(line.as_bytes())
                .await
                .expect("write response");
            write_half.flush().await.expect("flush response");
        }
    }
}

/// Test-only MCP server that advertises a caller-chosen number of tools,
/// paginated in fixed-size pages. Used by the `MAX_DISCOVERED_TOOLS` boundary
/// regressions (exactly 4096 accepted, 4097 rejected). Paging keeps each
/// JSON-RPC line small enough for the in-memory duplex buffer.
#[cfg(test)]
async fn run_bulk_tools_mock(stream: tokio::io::DuplexStream, count: usize) {
    use serde_json::json;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    const PAGE_SIZE: usize = 512;
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut lines = BufReader::new(read_half).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let message: Value = serde_json::from_str(&line).expect("valid JSON-RPC line");
        let method = message["method"].as_str().unwrap_or_default();
        let id = message.get("id").cloned();
        let response = match method {
            "initialize" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "serverInfo": { "name": "bulk-mock", "version": "0.1.0" }
                }
            })),
            "notifications/initialized" => None,
            "tools/list" => {
                let offset: usize = message["params"]["cursor"]
                    .as_str()
                    .and_then(|cursor| cursor.parse().ok())
                    .unwrap_or(0);
                let end = offset.saturating_add(PAGE_SIZE).min(count);
                let tools: Vec<Value> = (offset..end)
                    .map(|i| {
                        json!({
                            "name": format!("bulk.tool.{i}"),
                            "inputSchema": { "type": "object" }
                        })
                    })
                    .collect();
                let mut result = json!({ "tools": tools });
                if end < count {
                    result["nextCursor"] = json!(end.to_string());
                }
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": result
                }))
            }
            _ => None,
        };
        if let Some(response) = response {
            let mut line = serde_json::to_string(&response).expect("serializable response");
            line.push('\n');
            write_half
                .write_all(line.as_bytes())
                .await
                .expect("write response");
            write_half.flush().await.expect("flush response");
        }
    }
}

#[cfg(test)]
mod tests;
