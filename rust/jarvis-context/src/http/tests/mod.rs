mod logging_and_errors;
mod validation_and_auth;

pub(super) use super::{
    ADMIN_TOKEN_HEADER, AuthState, MemoryBackend, MemoryEntry, MemoryEntryResponse,
    StoreMemoryRequest, UnifiedEvent, build_context, constant_time_eq, error_kind,
    log_internal_error, prepare_store_memory, reject_invalid_input, require_admin_token,
    search_memory, store_memory, validation,
};
pub(super) use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
    routing::{get, post},
};
pub(super) use std::io::Write;
pub(super) use std::sync::{Arc, Mutex};
pub(super) use tower::util::ServiceExt;
pub(super) use tracing_subscriber::fmt::format::FmtSpan;

/// In-memory `MakeWriter` target: no new dependency and no global
/// subscriber, so other tests can still install their own.
#[derive(Clone, Default)]
pub(super) struct LogBuffer(pub(super) Arc<Mutex<Vec<u8>>>);

impl Write for LogBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut guard = self.0.lock().expect("log buffer mutex");
        guard.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// I51-A: hostile detail of the kind that used to travel through
/// `format!("{err:#}")`: a token-bearing Qdrant URL, SQL, a config path and
/// a PII body. The `*_PROBE_*` names keep these fixtures clear of the
/// repository secret scanner's credential-key patterns.
pub(super) const HTTP_LOG_PROBE_URL: &str = concat!(
    "https://admin:I51A-do-not-log@qdrant.internal:6333/private",
    "?session=I51A-do-not-log"
);
pub(super) const HTTP_LOG_PROBE_SQL: &str =
    "SELECT patient_name, diagnosis FROM decisions WHERE note = 'I51A-do-not-log'";
pub(super) const HTTP_LOG_PROBE_PATH: &str = "/etc/jarvis/I51A-do-not-log.toml";
pub(super) const HTTP_LOG_PROBE_PII: &str =
    "patient I51A-do-not-log / 090-1234-5678 / private note";

pub(super) struct StubBackend;

#[async_trait::async_trait]
impl MemoryBackend for StubBackend {
    async fn build(&self, _event: &UnifiedEvent) -> anyhow::Result<serde_json::Value> {
        Ok(serde_json::json!({"memories": []}))
    }

    async fn store(&self, _memory: MemoryEntry) -> anyhow::Result<()> {
        Ok(())
    }

    async fn search(&self, _query: &str, _limit: usize) -> anyhow::Result<Vec<MemoryEntry>> {
        Ok(Vec::new())
    }

    fn embedding_dim(&self) -> usize {
        3
    }
}
