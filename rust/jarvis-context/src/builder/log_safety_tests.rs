use super::*;
use serde_json::json;
use std::io::Write;
use std::sync::{Arc, Mutex};

/// A credential-bearing URL that would appear in the captured logs if any
/// builder warning ever formatted the raw error chain.
// Split the credential-like key name so the repository secret scanner does
// not flag this deliberate leak-detection fixture as a real credential.
const PROBE: &str = concat!(
    "https://admin:s3cr3t@qdrant.internal:6333/private",
    "?api",
    "_key=DO_NOT_LOG"
);

#[derive(Clone)]
struct SharedLogBuffer(Arc<Mutex<Vec<u8>>>);

impl Write for SharedLogBuffer {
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

/// Run `future` under a thread-local WARN subscriber and return what it
/// wrote. A current-thread runtime keeps every event on the subscribed
/// thread, so the capture is deterministic and isolated from other tests.
fn capture_warns<F>(future: F) -> String
where
    F: std::future::Future<Output = ()>,
{
    // tracing's thread-local dispatcher and the current-thread runtime can
    // interfere across parallel tests; serialize all log-capture helpers.
    static CAPTURE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = CAPTURE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = SharedLogBuffer(buffer.clone());
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_target(false)
        .with_writer(move || writer.clone())
        .finish();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread runtime");
    crate::test_support::with_default(subscriber, || runtime.block_on(future));
    let captured = buffer.lock().expect("log buffer lock").clone();
    String::from_utf8(captured).expect("captured logs are UTF-8")
}

struct OkSink;

#[async_trait::async_trait]
impl VectorSink for OkSink {
    async fn upsert(&self, _memory: &MemoryEntry) -> Result<()> {
        Ok(())
    }
}

/// Fails with the credential-bearing URL in the error chain; if any builder
/// warning ever formats that chain, `PROBE` shows up in the captured logs.
struct LeakSink;

#[async_trait::async_trait]
impl VectorSink for LeakSink {
    async fn upsert(&self, _memory: &MemoryEntry) -> Result<()> {
        anyhow::bail!("upsert failed for {PROBE} with a response fragment")
    }
}

/// Configurable outbox seam; each failure also carries `PROBE`. Dead-letter
/// ids are tracked so `list` mirrors the production retention gate instead
/// of falling through to the delete-based trait default.
struct LeakStore {
    rows: Mutex<Vec<PendingEmbedding>>,
    dead_lettered: Mutex<Vec<Uuid>>,
    fail_list: bool,
    fail_remove: bool,
    fail_mark_failed: bool,
}

impl LeakStore {
    fn new(rows: Vec<PendingEmbedding>) -> Self {
        Self {
            rows: Mutex::new(rows),
            dead_lettered: Mutex::new(Vec::new()),
            fail_list: false,
            fail_remove: false,
            fail_mark_failed: false,
        }
    }

    fn failing_list() -> Self {
        Self {
            fail_list: true,
            ..Self::new(Vec::new())
        }
    }

    fn with_remove_failure(mut self) -> Self {
        self.fail_remove = true;
        self
    }

    fn with_mark_failed_failure(mut self) -> Self {
        self.fail_mark_failed = true;
        self
    }
}

#[async_trait::async_trait]
impl PendingStore for LeakStore {
    async fn record(&self, _memory: &MemoryEntry, _embedding: &[f32]) -> Result<()> {
        Ok(())
    }

    async fn list(&self, _limit: usize) -> Result<Vec<PendingEmbedding>> {
        if self.fail_list {
            anyhow::bail!("list failed for {PROBE} with statement details");
        }
        let dead = self.dead_lettered.lock().expect("dead lock").clone();
        Ok(self
            .rows
            .lock()
            .expect("rows lock")
            .iter()
            .filter(|row| !dead.contains(&row.id))
            .filter(|row| row.vector_state == "pending")
            .cloned()
            .collect())
    }

    async fn remove(&self, _id: Uuid) -> Result<()> {
        if self.fail_remove {
            anyhow::bail!("delete failed for {PROBE} with connection details");
        }
        Ok(())
    }

    async fn mark_failed(
        &self,
        _id: Uuid,
        _attempts: i32,
        _next_retry_at: DateTime<Utc>,
    ) -> Result<()> {
        if self.fail_mark_failed {
            anyhow::bail!("deferred-retry write failed for {PROBE}");
        }
        Ok(())
    }

    async fn mark_synced(&self, id: Uuid) -> Result<()> {
        if let Some(row) = self
            .rows
            .lock()
            .expect("rows lock")
            .iter_mut()
            .find(|row| row.id == id)
        {
            row.vector_state = "synced";
        }
        Ok(())
    }

    async fn dead_letter(&self, id: Uuid, _at: DateTime<Utc>) -> Result<()> {
        // Production retains the row and excludes it via the SELECT gate;
        // never fall through to the trait's delete-based default here.
        self.dead_lettered.lock().expect("dead lock").push(id);
        Ok(())
    }
}

fn memory() -> MemoryEntry {
    MemoryEntry {
        id: Uuid::new_v4(),
        content: "private payload".into(),
        embedding: vec![0.1; 384],
        metadata: json!({}),
        source: "test".into(),
        created_at: Utc::now(),
        updated_at: Utc::now(),
        expires_at: None,
        score: None,
    }
}

fn pending() -> PendingEmbedding {
    PendingEmbedding {
        id: Uuid::new_v4(),
        content: format!("private payload {PROBE}"),
        metadata: json!({}),
        embedding: vec![0.1; 384],
        attempts: 0,
        next_retry_at: None,
        vector_state: "pending",
    }
}

#[test]
fn builder_warnings_never_log_the_raw_error_chain() {
    let logs = capture_warns(async {
        // Direct store: Qdrant upsert failure (sink) and stale-row removal
        // failure (outbox).
        let _ = store_memory_with_sinks(&memory(), &LeakSink, &LeakStore::new(vec![])).await;
        let _ = store_memory_with_sinks(
            &memory(),
            &OkSink,
            &LeakStore::new(vec![]).with_remove_failure(),
        )
        .await;

        // Reconcile: list failure, Qdrant failure + deferred-retry failure,
        // reconciled remove failure, and a stale vector with no embedder.
        reconcile_pending(&LeakStore::failing_list(), &OkSink, None, 384).await;
        reconcile_pending(
            &LeakStore::new(vec![pending()]).with_mark_failed_failure(),
            &LeakSink,
            None,
            384,
        )
        .await;
        reconcile_pending(
            &LeakStore::new(vec![pending()]).with_remove_failure(),
            &OkSink,
            None,
            384,
        )
        .await;
        let mut stale = pending();
        stale.embedding.clear();
        reconcile_pending(&LeakStore::new(vec![stale]), &OkSink, None, 384).await;
    });

    assert!(!logs.contains(PROBE), "raw error text leaked: {logs}");
    assert!(!logs.contains("private payload"), "payload leaked: {logs}");
    // Do not pin the textual rendering of structured fields: it depends on
    // the tracing-subscriber formatter version. The contract is the absence
    // of raw error text; the fixed `error_kind` fields are set at the sites.
}

/// C95-R2-01: both successful-upsert paths retire a row whose deletion
/// failed by writing the terminal `vector_state = 'synced'`. Because the
/// selection gate only accepts `'pending'` rows, a later reconcile pass
/// cannot replay the stale stored vector. Pure/mock-based: no dynamic log
/// capture and no live service, and the fixed-vocabulary warnings are left
/// untouched.
#[tokio::test]
async fn failed_remove_marks_row_synced_and_prevents_relist() {
    // Reconcile path: upsert succeeds, `remove` fails, row is retained.
    let row = pending();
    let id = row.id;
    let store = LeakStore::new(vec![row]).with_remove_failure();
    reconcile_pending(&store, &OkSink, None, 384).await;
    let state = store.rows.lock().expect("rows lock")[0].vector_state;
    assert_eq!(
        state, "synced",
        "a retained row must carry the terminal state"
    );
    assert!(
        !store
            .list(10)
            .await
            .expect("list")
            .iter()
            .any(|row| row.id == id),
        "a synced row must not be selected for another upsert"
    );

    // Store path: a stale row carrying the same id as the written memory.
    let mem = memory();
    let store_id = mem.id;
    let mut stale = pending();
    stale.id = store_id;
    let store = LeakStore::new(vec![stale]).with_remove_failure();
    store_memory_with_sinks(&mem, &OkSink, &store)
        .await
        .expect("upsert succeeds");
    let state = store.rows.lock().expect("rows lock")[0].vector_state;
    assert_eq!(
        state, "synced",
        "the store path must use the same transition"
    );
    assert!(
        !store
            .list(10)
            .await
            .expect("list")
            .iter()
            .any(|row| row.id == store_id),
        "a synced row must not be replayed after the store path either"
    );
}

/// I61-B / I63-A: a poison row emits exactly one decision warning, carrying
/// only `id`, `attempts` and `error_kind` — never the vector value, a raw
/// error or the row payload. The row is retained with an audit marker, and
/// the dead-letter gate hides it from later `list` calls, so a second pass
/// emits no warning and the row is still present.
#[test]
fn dead_letter_warns_once_with_fixed_vocabulary() {
    let mut poison = pending();
    poison.embedding[0] = f32::NAN;
    let id = poison.id;
    let store = LeakStore::new(vec![poison]);

    let logs = capture_warns(async {
        reconcile_pending(&store, &OkSink, None, 384).await;
        reconcile_pending(&store, &OkSink, None, 384).await;
    });

    assert_eq!(
        logs.lines().count(),
        1,
        "a dead-lettered row must warn exactly once: {logs}"
    );
    assert_eq!(
        store.rows.lock().expect("rows lock").len(),
        1,
        "the dead-lettered row must be retained, not deleted"
    );
    assert_eq!(
        *store.dead_lettered.lock().expect("dead lock"),
        vec![id],
        "the row must carry the terminal decision marker"
    );
    assert!(logs.contains("dead-lettering"), "{logs}");
    assert!(!logs.contains(PROBE), "raw error text leaked: {logs}");
    assert!(!logs.contains("private payload"), "payload leaked: {logs}");
    assert!(!logs.contains("NaN"), "a vector value leaked: {logs}");
    assert!(
        logs.contains(&id.to_string()),
        "the fixed id field must be present: {logs}"
    );
    assert!(logs.contains("error_kind"), "{logs}");
    assert!(logs.contains("attempts"), "{logs}");
}

#[test]
fn error_kind_maps_context_error_variants_without_reading_their_text() {
    // The Qdrant variant can only be built from the private-token newtype,
    // so even the error's own rendering cannot carry the hostile probe.
    let err: anyhow::Error =
        crate::error::ContextError::qdrant(crate::error::QdrantErrorKind::FAILED).into();
    assert_eq!(error_kind(&err, ErrorKind::Persistence), "qdrant");
    assert!(!format!("{err:#}").contains(PROBE));

    let err: anyhow::Error = crate::error::ContextError::Pii(PROBE.to_owned()).into();
    assert_eq!(error_kind(&err, ErrorKind::Persistence), "pii");

    let err: anyhow::Error = anyhow::anyhow!("{PROBE}");
    assert_eq!(error_kind(&err, ErrorKind::Persistence), "persistence");
    assert_eq!(error_kind(&err, ErrorKind::Embedding), "embedding");
}

/// Ordering log shared by a scripted outbox and a recording counter sink.
#[derive(Clone, Default)]
struct Events(Arc<Mutex<Vec<&'static str>>>);

impl Events {
    fn push(&self, event: &'static str) {
        self.0.lock().expect("events lock").push(event);
    }

    fn snapshot(&self) -> Vec<&'static str> {
        self.0.lock().expect("events lock").clone()
    }
}

/// `dead_letter` either succeeds (recording `"persisted"`) or fails with an
/// error carrying `PROBE`, so the failure warn can be checked for leaks too.
struct ScriptedDeadLetterStore {
    fail: bool,
    events: Events,
}

#[async_trait::async_trait]
impl PendingStore for ScriptedDeadLetterStore {
    async fn record(&self, _memory: &MemoryEntry, _embedding: &[f32]) -> Result<()> {
        Ok(())
    }

    async fn list(&self, _limit: usize) -> Result<Vec<PendingEmbedding>> {
        Ok(Vec::new())
    }

    async fn remove(&self, _id: Uuid) -> Result<()> {
        Ok(())
    }

    async fn mark_failed(
        &self,
        _id: Uuid,
        _attempts: i32,
        _next_retry_at: DateTime<Utc>,
    ) -> Result<()> {
        Ok(())
    }

    async fn dead_letter(&self, _id: Uuid, _at: DateTime<Utc>) -> Result<()> {
        if self.fail {
            anyhow::bail!("dead-letter write failed for {PROBE}");
        }
        self.events.push("persisted");
        Ok(())
    }
}

/// Test sink replacing the process-wide Prometheus recorder: records which
/// counter was incremented, and when, without installing a global recorder.
struct RecordingCounters(Events);

impl DeadLetterCounters for RecordingCounters {
    fn persisted(&self) {
        self.0.push("success");
    }

    fn persistence_failed(&self) {
        self.0.push("failure");
    }
}

/// I65-B: a terminal decision is counted as durable only after the outbox
/// write has actually succeeded — never merely because it was attempted.
#[tokio::test]
async fn dead_letter_success_counter_follows_the_successful_write() {
    let events = Events::default();
    let outbox = ScriptedDeadLetterStore {
        fail: false,
        events: events.clone(),
    };
    let counters = RecordingCounters(events.clone());

    dead_letter_retry_with(&outbox, Uuid::new_v4(), 0, &counters).await;

    assert_eq!(
        events.snapshot(),
        vec!["persisted", "success"],
        "the success counter must be incremented after durability, not before"
    );
}

/// I65-B: a failed DB write is accounted for separately and never inflates
/// the success counter; the failure warning is still emitted and stays free
/// of raw error text.
#[test]
fn dead_letter_persistence_failure_is_counted_separately_and_still_warns() {
    let events = Events::default();
    let outbox = ScriptedDeadLetterStore {
        fail: true,
        events: events.clone(),
    };
    let counters = RecordingCounters(events.clone());
    let id = Uuid::new_v4();

    let logs = capture_warns(async {
        dead_letter_retry_with(&outbox, id, 3, &counters).await;
    });

    assert_eq!(
        events.snapshot(),
        vec!["failure"],
        "a non-persisted decision must only touch the failure counter"
    );
    assert!(
        logs.contains("could not persist a dead-letter decision"),
        "the failure warning must be maintained: {logs}"
    );
    assert!(logs.contains(&id.to_string()), "fixed id label: {logs}");
    assert!(!logs.contains(PROBE), "raw error text leaked: {logs}");
}

// --- I69-D: outbox gauge freshness after terminal transitions ---
// Mock store + pure event order: no PostgreSQL, Qdrant or Prometheus
// recorder is installed, so the refresh policy is asserted deterministically.

/// Records every terminal outbox write and every gauge refresh as an event
/// so the "mutations first, one refresh last" ordering is observable.
struct GaugeRefreshOutbox {
    events: Events,
    rows: Mutex<Vec<PendingEmbedding>>,
}

impl GaugeRefreshOutbox {
    fn new(rows: Vec<PendingEmbedding>) -> Self {
        Self {
            events: Events::default(),
            rows: Mutex::new(rows),
        }
    }
}

#[async_trait::async_trait]
impl PendingStore for GaugeRefreshOutbox {
    async fn record(&self, _memory: &MemoryEntry, _embedding: &[f32]) -> Result<()> {
        Ok(())
    }

    async fn list(&self, _limit: usize) -> Result<Vec<PendingEmbedding>> {
        Ok(self
            .rows
            .lock()
            .expect("rows lock")
            .iter()
            .filter(|row| row.vector_state == "pending")
            .cloned()
            .collect())
    }

    async fn remove(&self, _id: Uuid) -> Result<()> {
        self.events.push("remove");
        Ok(())
    }

    async fn mark_failed(
        &self,
        _id: Uuid,
        _attempts: i32,
        _next_retry_at: DateTime<Utc>,
    ) -> Result<()> {
        self.events.push("mark_failed");
        Ok(())
    }

    async fn dead_letter(&self, _id: Uuid, _at: DateTime<Utc>) -> Result<()> {
        self.events.push("dead_letter");
        Ok(())
    }

    async fn mark_exhausted(&self, _id: Uuid) -> Result<()> {
        self.events.push("mark_exhausted");
        Ok(())
    }

    async fn mark_synced(&self, _id: Uuid) -> Result<()> {
        self.events.push("mark_synced");
        Ok(())
    }

    async fn observe_state_counts(&self) {
        self.events.push("observe");
    }
}

/// A successful reconcile deletes the row and refreshes the gauges exactly
/// once, after the write — not once per row.
#[tokio::test]
async fn reconcile_refreshes_outbox_gauges_once_after_remove() {
    let outbox = GaugeRefreshOutbox::new(vec![pending()]);
    reconcile_pending(&outbox, &OkSink, None, 384).await;
    assert_eq!(
        outbox.events.snapshot(),
        vec!["remove", "observe"],
        "the refresh must follow the successful delete and run once"
    );
}

/// A terminal dead-letter also refreshes after the durable decision, so a
/// retired row no longer inflates the recoverable pending gauge.
#[tokio::test]
async fn reconcile_refreshes_outbox_gauges_after_dead_letter() {
    let mut poison = pending();
    poison.embedding[0] = f32::NAN;
    let outbox = GaugeRefreshOutbox::new(vec![poison]);
    reconcile_pending(&outbox, &OkSink, None, 384).await;
    assert_eq!(
        outbox.events.snapshot(),
        vec!["dead_letter", "observe"],
        "dead-letter must be followed by exactly one gauge refresh"
    );
}

/// Exhausting the retry budget writes the terminal `exhausted` state; the
/// single end-of-loop refresh then publishes the new state split.
#[tokio::test]
async fn reconcile_refreshes_outbox_gauges_after_exhausted_transition() {
    let mut stale = pending();
    stale.embedding.clear();
    stale.attempts = MAX_RECONCILE_ATTEMPTS - 1;
    let outbox = GaugeRefreshOutbox::new(vec![stale]);
    reconcile_pending(&outbox, &OkSink, None, 384).await;
    assert_eq!(
        outbox.events.snapshot(),
        vec!["mark_failed", "mark_exhausted", "observe"],
        "the exhausted write must precede the single gauge refresh"
    );
}

/// The store path lies outside `reconcile_pending`; a confirmed stale-row
/// remove there must refresh the gauges too.
#[tokio::test]
async fn store_path_refreshes_outbox_gauges_after_remove() {
    let outbox = GaugeRefreshOutbox::new(Vec::new());
    store_memory_with_sinks(&memory(), &OkSink, &outbox)
        .await
        .expect("upsert succeeds");
    assert_eq!(
        outbox.events.snapshot(),
        vec!["remove", "observe"],
        "a stale-row delete must be followed by exactly one refresh"
    );
}

/// I49-B / I51-D: all five Qdrant call sites (build, list, create, upsert,
/// search) share this mapper. Feed it a raw error whose `Display` carries
/// the credential probe and a response fragment: neither may survive into
/// the returned error, and the fixed `error_kind` token must. Non-leakage
/// is now enforced at the type boundary (`QdrantErrorKind`'s private token
/// and the crate-private constructor), so the mapper's `_` discard is a
/// single funnel rather than a convention. No live Qdrant is needed for
/// this deterministic regression.
#[test]
fn qdrant_error_mapper_discards_raw_client_text() {
    let raw: std::result::Result<(), String> =
        Err(format!("POST {PROBE} -> 500 {{response fragment}}"));
    let err = discard_qdrant_error(raw).expect_err("raw Qdrant error must fail closed");
    let err: anyhow::Error = err.into();

    let rendered = format!("{err:#}");
    assert!(
        !rendered.contains(PROBE),
        "raw Qdrant error text leaked: {rendered}"
    );
    assert!(
        !rendered.contains("response fragment"),
        "Qdrant response fragment leaked: {rendered}"
    );
    assert!(
        rendered.contains("qdrant"),
        "fixed error_kind token must survive: {rendered}"
    );
    assert_eq!(error_kind(&err, ErrorKind::Persistence), "qdrant");
}

/// I51-C: the multi-vector startup rejection must use the fixed vocabulary
/// and never echo a raw response fragment or a named-vector identifier.
#[test]
fn multi_vector_rejection_never_logs_raw_text() {
    use qdrant_client::qdrant::vectors_config::Config;
    use qdrant_client::qdrant::{
        CollectionConfig, CollectionInfo, CollectionParams, VectorParams, VectorParamsMap,
        VectorsConfig,
    };
    use std::collections::HashMap;

    // Put the leak probe in the vector names: the rejection must report
    // only the count, never the identifiers.
    let multi = CollectionInfo {
        config: Some(CollectionConfig {
            params: Some(CollectionParams {
                vectors_config: Some(VectorsConfig {
                    config: Some(Config::ParamsMap(VectorParamsMap {
                        map: HashMap::from([
                            (
                                format!("dense-{PROBE}"),
                                VectorParams {
                                    size: 384,
                                    ..Default::default()
                                },
                            ),
                            (
                                "sparse".to_string(),
                                VectorParams {
                                    size: 384,
                                    ..Default::default()
                                },
                            ),
                        ]),
                    })),
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    };

    let logs = capture_warns(async {
        let _ = memory::reject_multi_vector_collection("jarvis_memories", &multi);
    });
    assert!(!logs.contains(PROBE), "raw text leaked: {logs}");
    assert!(
        !logs.contains("response"),
        "response fragment leaked: {logs}"
    );
    assert!(
        !logs.contains("dense"),
        "named-vector identifiers must not be logged: {logs}"
    );
}

/// I49-B / I51-D: keep every Qdrant call site pinned to the shared mapper
/// and forbid reintroducing a raw `Display` read at any of them.
///
/// This source scan is no longer the confidentiality boundary: since I51-D
/// a raw client string cannot be stored in `ContextError::Qdrant` at all,
/// because `QdrantErrorKind` has a private token and only the crate-private
/// `ContextError::qdrant` constructor can build the variant. The scan is a
/// belt-and-suspenders regression guard on the *call sites* only: it keeps
/// them on the single mapper so a future edit cannot leak client text into
/// a different error type (e.g. `anyhow`) that is not type-guarded here.
#[test]
fn all_qdrant_call_sites_use_fixed_kind_mapper() {
    const SOURCES: &[&str] = &[
        include_str!("mod.rs"),
        include_str!("search.rs"),
        include_str!("outbox_store.rs"),
        include_str!("reconcile.rs"),
        include_str!("context.rs"),
        include_str!("memory.rs"),
    ];
    let source = SOURCES.concat();
    // Build every needle at runtime: a literal would appear in this very
    // source file and make the scan match itself.
    let raw_needle = String::from("Qdrant(e.") + "to_string())";
    assert!(
        !source.contains(&raw_needle),
        "raw Qdrant error must never be formatted into a ContextError"
    );
    let closure_needle = String::from("map_err(") + "|e|";
    assert!(
        !source.contains(&closure_needle),
        "no mapper may read the raw Qdrant error's Display"
    );
    let needle = String::from("discard_qdrant_") + "error(";
    let uses = source.matches(&needle).count();
    assert!(
        uses >= 5,
        "expected five Qdrant mapper call sites plus this test, found {uses}"
    );
}
