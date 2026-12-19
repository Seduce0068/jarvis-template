mod client_and_wire;
mod health_probe;
mod outcomes_409_410;
mod tokens_and_scopes;

pub(super) use super::tokens::{TOKEN_WIRE_PREFIX, tokens_from_env_with};
pub(super) use super::wire::{
    ALREADY_DECIDED_409_BODY, APPROVAL_EXPIRED_BODY, HEALTH_KILL_SWITCH_BODY,
    HEALTH_NO_POLICY_BODY, HEALTH_OK_BODY, KILL_SWITCH_409_BODY, PendingResponse,
    expired_body_confirms, kill_switch_body_blocks,
};
pub(super) use super::*;
pub(super) use jarvis_core::approval::ApprovalDecision as Decision;
pub(super) use std::io::{Read as _, Write as _};
pub(super) use std::net::{SocketAddr, TcpListener, TcpStream};
pub(super) use std::thread::JoinHandle;
pub(super) use std::time::Duration;

/// Independent fixture for the 410 wire body `jarvis-policy` is contracted
/// to emit (I62-B). Not a second production definition: `jarvis-core` owns
/// the shared literal; this pin makes a one-sided wording change observable.
pub(super) const POLICY_EXPIRED_410_WIRE_BODY: &str = "approval request expired";

/// Bind a loopback server, accept `requests` connections and let `handle`
/// decide what to answer. Used by every mock policy endpoint below so the
/// socket setup is written only once.
pub(super) fn spawn_test_server(
    mut handle: impl FnMut(&mut TcpStream, String) + Send + 'static,
    requests: usize,
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
    let addr = listener.local_addr().expect("test address");
    let server = std::thread::spawn(move || {
        for _ in 0..requests {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).expect("read");
            let request = String::from_utf8_lossy(&buf[..n]).to_string();
            handle(&mut stream, request);
        }
    });
    (addr, server)
}

pub(super) fn respond(stream: &mut TcpStream, response: &str) {
    stream.write_all(response.as_bytes()).expect("write");
}

/// Direct observation of the configured deadline: an `anyhow` context
/// wraps the ureq error, so inspect the whole source chain. A server that
/// replies slowly produces `Ok` or `Io`, never `Timeout`.
pub(super) fn is_timeout(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<ureq::Error>(),
            Some(ureq::Error::Timeout(_))
        )
    })
}

pub(super) fn approval_token(request: &str) -> Option<String> {
    request
        .lines()
        .find(|line| {
            line.to_ascii_lowercase()
                .starts_with("x-jarvis-approval-token:")
        })
        .and_then(|line| line.split_once(':'))
        .map(|(_, value)| value.trim().to_string())
}

pub(super) fn timestamp(secs: i64) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp(secs, 0).expect("valid timestamp")
}

pub(super) fn env_getter<'a>(
    pairs: &'a [(&'a str, &'a str)],
) -> impl Fn(&str) -> Option<String> + 'a {
    move |key| {
        pairs
            .iter()
            .find(|(name, _)| *name == key)
            .map(|(_, value)| (*value).to_string())
    }
}

pub(super) fn respond_json(stream: &mut TcpStream, status_line: &str, body: &str) {
    let response = format!(
        "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    respond(stream, &response);
}
