// Relax strict clippy lints in test code where unwrap/expect/panic are idiomatic.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::print_stdout,
        clippy::print_stderr
    )
)]

//! SCM_RIGHTS FD buffer for supervisor-brokered MCP upstream sockets (04 §4).

use shared::ipc::{poll_readable, recv_fd};
use std::collections::HashMap;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::io::RawFd;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tracing::{debug, warn};

pub type PendingConnections = Arc<Mutex<HashMap<String, PendingFd>>>;

/// A brokered FD waiting for its visit, with a stash number: the OS
/// reuses descriptor numbers, so the expiry timer compares this instead.
pub struct PendingFd {
    fd: OwnedFd,
    generation: u64,
    arrived: tokio::time::Instant,
}

impl From<OwnedFd> for PendingFd {
    fn from(fd: OwnedFd) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        Self {
            fd,
            generation: NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            arrived: tokio::time::Instant::now(),
        }
    }
}

#[cfg(test)]
impl PendingFd {
    pub fn as_raw_fd(&self) -> RawFd {
        use std::os::fd::AsRawFd;
        self.fd.as_raw_fd()
    }

    pub fn arrived_ago(mut self, ago: Duration) -> Self {
        self.arrived -= ago;
        self
    }
}

pub struct FdPassingState {
    pub socket_fd: RawFd,
    pub pending: PendingConnections,
}

/// Non-blocking receive with retry (same invariant as proxy-ssh / proxy-iacs).
pub async fn receive_fd_with_retry(
    socket_fd: RawFd,
    max_retries: u32,
    delay_ms: u64,
) -> Result<OwnedFd, shared::ipc::IpcError> {
    for attempt in 0..max_retries {
        match poll_readable(&[socket_fd], 0) {
            Ok(ready) if !ready.is_empty() => return recv_fd(socket_fd),
            Ok(_) => {}
            Err(e) => warn!(attempt, error = %e, "mcp_proxy: poll_readable failed"),
        }
        if attempt < max_retries - 1 {
            tokio::time::sleep(tokio::time::Duration::from_millis(delay_ms)).await;
        }
    }
    Err(shared::ipc::IpcError::Io(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        format!(
            "mcp_proxy: receive_fd_with_retry timed out after {max_retries} attempts \
             ({delay_ms} ms each); refusing blocking recv_fd"
        ),
    )))
}

/// How long a brokered FD waits to be claimed before it is closed.
pub const PENDING_FD_TTL: Duration = Duration::from_secs(60);

/// Keep `fd` for `session_id` until claimed, at most `ttl`: an FD whose
/// open failed on web's side is closed instead of staying forever.
pub async fn stash_pending(
    pending: &PendingConnections,
    session_id: String,
    fd: OwnedFd,
    ttl: Duration,
) {
    let fd = PendingFd::from(fd);
    let generation = fd.generation;
    pending.lock().await.insert(session_id.clone(), fd);
    let pending = Arc::clone(pending);
    tokio::spawn(async move {
        tokio::time::sleep(ttl).await;
        let mut map = pending.lock().await;
        // Only this FD: a newer one for the same visit stays.
        if map
            .get(&session_id)
            .is_some_and(|f| f.generation == generation)
        {
            map.remove(&session_id);
            warn!(session_id = %session_id, "brokered upstream FD never claimed; closed");
        }
    });
}

pub async fn claim_pending(pending: &PendingConnections, session_id: &str) -> Option<OwnedFd> {
    let fd = pending.lock().await.remove(session_id).map(|p| p.fd);
    if fd.is_some() {
        debug!(session_id = %session_id, "claimed brokered upstream FD");
    }
    fd
}

/// How long a connection that came after its call gave up may serve the next
/// one: a server's name that resolves slowly would otherwise never be reached.
pub const LATE_FD_USABLE: Duration = Duration::from_secs(30);

/// Take the connection a re-broker given up left for this visit, when it can
/// serve: it came a moment ago, the server has not closed it, and said
/// nothing on it (an answer nobody asked for would be read as the next
/// one's). Any other is closed.
pub async fn claim_late(pending: &PendingConnections, session_id: &str) -> Option<OwnedFd> {
    let late = pending.lock().await.remove(session_id)?;
    let recent = late.arrived.elapsed() <= LATE_FD_USABLE;
    let stream = std::net::TcpStream::from(late.fd);
    let idle = stream.set_nonblocking(true).is_ok()
        && matches!(stream.peek(&mut [0u8; 1]), Err(e) if e.kind() == io::ErrorKind::WouldBlock);
    if recent && idle {
        debug!(session_id = %session_id, "a connection that came late serves this call");
        return Some(stream.into());
    }
    warn!(session_id = %session_id, recent, idle, "stale brokered FD closed");
    None
}

/// Poll until the supervisor-stashed FD appears (TcpConnectResponse may
/// race slightly ahead of / behind McpSessionOpen).
pub async fn claim_pending_wait(
    pending: &PendingConnections,
    session_id: &str,
    timeout: Duration,
) -> Option<OwnedFd> {
    let deadline = tokio::time::Instant::now() + timeout;
    let poll = Duration::from_millis(20);
    loop {
        if let Some(fd) = claim_pending(pending, session_id).await {
            return Some(fd);
        }
        if tokio::time::Instant::now() >= deadline {
            let timeout_ms = timeout.as_millis();
            warn!(
                session_id = %session_id,
                timeout_ms,
                "timed out waiting for brokered upstream FD"
            );
            return None;
        }
        tokio::time::sleep(poll).await;
    }
}

pub fn owned_fd_to_tcp_stream(fd: OwnedFd) -> io::Result<TcpStream> {
    let std_stream: std::net::TcpStream = fd.into();
    std_stream.set_nonblocking(true)?;
    TcpStream::from_std(std_stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;

    fn socket_pair() -> (OwnedFd, OwnedFd) {
        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        (a.into(), b.into())
    }

    /// The supervisor's brokered socket arrives over SCM_RIGHTS and is the
    /// very connection it opened: bytes written on it reach its peer.
    #[tokio::test]
    async fn a_brokered_socket_is_received_and_carries_the_upstream_bytes() {
        let (supervisor, proxy) = socket_pair();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server_side, _) = listener.accept().unwrap();
        shared::ipc::send_fd(supervisor.as_raw_fd(), upstream.as_raw_fd()).unwrap();
        drop(upstream);

        let fd = receive_fd_with_retry(proxy.as_raw_fd(), 3, 1)
            .await
            .unwrap();
        let mut tcp = owned_fd_to_tcp_stream(fd).unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut tcp, b"ping")
            .await
            .unwrap();
        let mut got = [0u8; 4];
        server_side.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ping");
        server_side.write_all(b"pong").unwrap();
        let mut back = [0u8; 4];
        tokio::io::AsyncReadExt::read_exact(&mut tcp, &mut back)
            .await
            .unwrap();
        assert_eq!(&back, b"pong");
    }

    /// No FD arrives: after its attempts the receive gives up with a
    /// timeout naming them, and never blocks on `recv_fd`.
    #[tokio::test(start_paused = true)]
    async fn no_brokered_socket_times_out_after_its_attempts() {
        let (_supervisor, proxy) = socket_pair();
        let started = tokio::time::Instant::now();
        let err = receive_fd_with_retry(proxy.as_raw_fd(), 3, 50)
            .await
            .unwrap_err();
        let shared::ipc::IpcError::Io(io) = &err else {
            panic!("an I/O timeout, got {err:?}");
        };
        assert_eq!(io.kind(), io::ErrorKind::TimedOut);
        assert!(
            io.to_string().contains("after 3 attempts (50 ms each)"),
            "{io}"
        );
        // Two pauses between three attempts, none after the last.
        assert_eq!(started.elapsed(), Duration::from_millis(100));
    }

    /// A brokered FD that never comes: the wait gives up and the log names
    /// the visit and how long it waited.
    #[tokio::test(start_paused = true)]
    async fn a_wait_for_a_missing_socket_logs_the_visit_and_the_wait() {
        let (_guard, logs) = crate::test_support::capture_logs();
        let pending: PendingConnections = Arc::default();
        let got = claim_pending_wait(&pending, "visit-42", Duration::from_millis(60)).await;
        assert!(got.is_none());
        let text = logs.text();
        assert!(
            text.contains("timed out waiting for brokered upstream FD")
                && text.contains("session_id=visit-42")
                && text.contains("timeout_ms=60"),
            "{text}"
        );
    }
}
