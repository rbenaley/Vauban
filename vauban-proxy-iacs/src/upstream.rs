//! Upstream TCP connection openers.
//!
//! `vauban-proxy-iacs` is sandboxed: post-`cap_enter` it cannot
//! `socket()` / `connect()` directly. Every upstream TCP connection
//! to an industrial asset goes through the supervisor's SCM_RIGHTS
//! broker:
//!
//! 1. The proxy emits `Message::TcpConnectRequest { host, port,
//!    target_service: ProxyIacs, session_id, session_token }` on
//!    its supervisor IPC pipe.
//! 2. The supervisor verifies the session token in
//!    `Verifier::Supervisor` role, DNS-resolves `host`, opens the
//!    TCP connection, and passes the connected FD back via
//!    SCM_RIGHTS on the FD-passing socket.
//! 3. The proxy receives the FD on its FD-passing socket,
//!    correlates it with the `request_id` of the channel that asked,
//!    and converts it to a `tokio::net::TcpStream`.

use std::collections::HashMap;
use std::io;
use std::os::unix::io::OwnedFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use shared::messages::{Message, Service};
use tokio::sync::{Mutex, mpsc, oneshot};
use tracing::{debug, warn};

use crate::auth::PendingTunnel;
use crate::server::UpstreamOpener;

/// The channels that wait for the socket they asked the supervisor for, by
/// the number of their request: a session opens several at once, and their
/// answers come in any order.
pub type PendingConnections = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<OwnedFd, String>>>>>;

/// The answer to one request, whoever waits for it. A socket nobody waits for
/// any more is closed here.
pub async fn answered(
    pending: &PendingConnections,
    request_id: u64,
    socket: Result<OwnedFd, String>,
) {
    match pending.lock().await.remove(&request_id) {
        Some(waiter) => {
            let _ = waiter.send(socket);
        }
        None => debug!(request_id, "iacs_tunnel: answer nobody waits for; closed"),
    }
}

/// Production opener: routes through the supervisor's SCM_RIGHTS
/// broker. The opener is constructed in `main_loop` after the
/// supervisor channel + pending-connections map are wired so it can:
///
/// 1. Push a `TcpConnectRequest` Message on `supervisor_tx`.
/// 2. Wait in `pending_connections` for the SCM_RIGHTS FD that the
///    main loop's `TcpConnectResponse` handler takes.
/// 3. Convert the `OwnedFd` into a `tokio::net::TcpStream`.
pub struct SupervisorBrokerOpener {
    /// Sender to push outbound `Message::TcpConnectRequest` on the
    /// supervisor IPC pipe. The main_loop owns the actual writer
    /// task; the opener never touches the pipe directly so we never
    /// race with concurrent senders.
    pub supervisor_tx: mpsc::UnboundedSender<Message>,
    /// Who waits for a `TcpConnectResponse`, answered by the main loop.
    pub pending_connections: PendingConnections,
    /// How long to wait for the answer before failing the upstream open:
    /// longer than the supervisor gives the connection itself.
    pub fd_wait: Duration,
    /// Per-process counter for the `request_id` field of
    /// `TcpConnectRequest`, which the answer and its descriptor carry.
    pub next_request_id: AtomicU64,
}

#[async_trait::async_trait]
impl UpstreamOpener for SupervisorBrokerOpener {
    async fn open(&self, pending: &PendingTunnel) -> io::Result<tokio::net::TcpStream> {
        let session_id = pending.session_uuid.to_string();
        let request_id = self.next_request_id.fetch_add(1, Ordering::SeqCst);
        let req = Message::TcpConnectRequest {
            request_id,
            session_id: session_id.clone(),
            host: pending.asset_host.clone(),
            port: pending.asset_port,
            target_service: Service::ProxyIacs,
            session_token: pending.session_token.clone(),
        };
        debug!(
            session_id = %session_id,
            host = %pending.asset_host,
            port = pending.asset_port,
            "iacs_tunnel: requesting TCP connect from supervisor"
        );
        let (waiter, answer) = oneshot::channel();
        self.pending_connections
            .lock()
            .await
            .insert(request_id, waiter);
        let asked = self
            .supervisor_tx
            .send(req)
            .map_err(|e| io::Error::other(format!("supervisor_tx send: {e}")));
        let answer = match asked {
            Ok(()) => tokio::time::timeout(self.fd_wait, answer).await,
            Err(e) => {
                self.pending_connections.lock().await.remove(&request_id);
                return Err(e);
            }
        };
        let fd = match answer {
            Ok(Ok(Ok(fd))) => fd,
            Ok(Ok(Err(why))) => {
                return Err(io::Error::other(format!("iacs_tunnel: {why}")));
            }
            Ok(Err(_)) | Err(_) => {
                self.pending_connections.lock().await.remove(&request_id);
                warn!(
                    session_id = %session_id,
                    timeout_ms = self.fd_wait.as_millis(),
                    "iacs_tunnel: timed out waiting for brokered FD"
                );
                return Err(io::Error::other(
                    "iacs_tunnel: timeout waiting for brokered upstream FD",
                ));
            }
        };
        let std_stream: std::net::TcpStream = fd.into();
        std_stream.set_nonblocking(true).map_err(|e| {
            io::Error::other(format!("iacs_tunnel: set_nonblocking on brokered FD: {e}"))
        })?;
        let stream = tokio::net::TcpStream::from_std(std_stream).map_err(|e| {
            io::Error::other(format!(
                "iacs_tunnel: tokio TcpStream::from_std on brokered FD: {e}"
            ))
        })?;
        debug!(
            session_id = %session_id,
            "iacs_tunnel: brokered upstream TCP socket converted to tokio stream"
        );
        Ok(stream)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn tunnel() -> PendingTunnel {
        PendingTunnel {
            session_uuid: uuid::Uuid::from_u128(1),
            user_uuid: uuid::Uuid::from_u128(2),
            asset_uuid: uuid::Uuid::from_u128(3),
            ews_uuid: uuid::Uuid::from_u128(4),
            ews_pubkey_fp: "0".repeat(64),
            asset_host: "192.0.2.20".into(),
            asset_port: 502,
            industrial_protocol: "modbus".into(),
            session_token: vec![1],
            deadline: std::time::Instant::now() + Duration::from_secs(60),
        }
    }

    fn opener() -> (
        Arc<SupervisorBrokerOpener>,
        mpsc::UnboundedReceiver<Message>,
    ) {
        let (supervisor_tx, asked) = mpsc::unbounded_channel();
        let opener = SupervisorBrokerOpener {
            supervisor_tx,
            pending_connections: PendingConnections::default(),
            fd_wait: Duration::from_millis(300),
            next_request_id: AtomicU64::new(40),
        };
        (Arc::new(opener), asked)
    }

    async fn pair() -> (OwnedFd, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let near = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (near.into(), listener.accept().await.unwrap().0)
    }

    /// Two channels of one session ask at once and are answered in the other
    /// order: each gets its own connection.
    #[tokio::test]
    async fn attack_two_channels_of_a_session_never_swap_their_sockets() {
        let (opener, mut asked) = opener();
        let pending = tunnel();
        let open = |opener: &Arc<SupervisorBrokerOpener>| {
            let (opener, pending) = (Arc::clone(opener), pending.clone());
            tokio::spawn(async move { opener.open(&pending).await })
        };
        let first = open(&opener);
        let Some(Message::TcpConnectRequest { request_id: a, .. }) = asked.recv().await else {
            panic!("a request");
        };
        let second = open(&opener);
        let Some(Message::TcpConnectRequest { request_id: b, .. }) = asked.recv().await else {
            panic!("a request");
        };
        assert_ne!(a, b);
        let (near_a, mut far_a) = pair().await;
        let (near_b, mut far_b) = pair().await;
        answered(&opener.pending_connections, b, Ok(near_b)).await;
        answered(&opener.pending_connections, a, Ok(near_a)).await;
        for (channel, far, word) in [(first, &mut far_a, b'A'), (second, &mut far_b, b'B')] {
            channel
                .await
                .unwrap()
                .unwrap()
                .write_all(&[word])
                .await
                .unwrap();
            assert_eq!(far.read_u8().await.unwrap(), word);
        }
    }

    /// A refusal is known at once, a silence after its time, and a socket that
    /// comes later is closed.
    #[tokio::test]
    async fn a_refused_or_late_connection_leaves_nothing_behind() {
        let (opener, mut asked) = opener();
        let pending = tunnel();
        let refused = {
            let (opener, pending) = (Arc::clone(&opener), pending.clone());
            tokio::spawn(async move { opener.open(&pending).await })
        };
        let _ = asked.recv().await;
        answered(&opener.pending_connections, 40, Err("Access denied".into())).await;
        let e = refused.await.unwrap().unwrap_err();
        assert!(e.to_string().contains("Access denied"), "{e}");

        assert!(opener.open(&pending).await.is_err());
        assert!(opener.pending_connections.lock().await.is_empty());
        let (near, mut far) = pair().await;
        answered(&opener.pending_connections, 41, Ok(near)).await;
        assert_eq!(far.read(&mut [0u8; 1]).await.unwrap(), 0, "closed");
    }
}
