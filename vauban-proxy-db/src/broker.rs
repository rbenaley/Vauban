//! The sockets this process cannot open.
//!
//! Once confined, the proxy can neither resolve a name nor connect.
//! Every connection towards an engine or an SSH gateway is asked of
//! the supervisor: it verifies the session token, resolves, refuses
//! the addresses of the bastion, connects, and passes the connected
//! descriptor back.
//!
//! The descriptor and the answer travel apart: the descriptor on the
//! descriptor-passing socket, the answer on the pipe. The supervisor
//! sends the descriptor first, and serves one request at a time, so
//! the n-th successful answer goes with the n-th descriptor. This
//! module keeps that pairing or stops:
//!
//! - one task reads the answers, in order, and takes the descriptor
//!   of each success before it reads the next answer;
//! - a descriptor nobody waits for any more is taken all the same,
//!   and closed;
//! - a success whose descriptor does not come breaks the pairing: the
//!   next descriptor could belong to another connection, and with it
//!   the credential of one asset would go to the server of another.
//!   The broker is then poisoned, every waiter fails, no connection
//!   is served any more, and the process ends to be restarted.

use std::collections::HashMap;
use std::os::fd::{OwnedFd, RawFd};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use shared::messages::{Message, Service};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, warn};

/// How long the supervisor is given to resolve, connect and answer.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// How long the descriptor of a success is waited for. The supervisor
/// sends it before the answer: it is there already, or lost.
const FD_WAIT_STEP: Duration = Duration::from_millis(20);
const FD_WAIT_STEPS: u32 = 25;

/// Why a socket was not obtained. A closed set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BrokerError {
    #[error("the supervisor refused or could not connect")]
    Refused,
    #[error("no channel to the supervisor broker")]
    Unavailable,
    #[error("the supervisor did not answer in time")]
    Timeout,
    #[error("descriptors and answers of the broker are out of step")]
    Desynchronised,
    #[error("the descriptor received is not a usable socket")]
    Socket,
}

impl BrokerError {
    /// Stable code, for the journal and the logs.
    pub const fn code(self) -> &'static str {
        match self {
            BrokerError::Refused => "broker_refused",
            BrokerError::Unavailable => "broker_unavailable",
            BrokerError::Timeout => "broker_timeout",
            BrokerError::Desynchronised => "broker_desynchronised",
            BrokerError::Socket => "broker_socket",
        }
    }
}

/// The pairing of descriptors and answers is lost: the process must
/// end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a brokered descriptor did not arrive with its answer")]
pub struct Desynchronised;

struct Waiter {
    session_id: String,
    tx: oneshot::Sender<Result<OwnedFd, BrokerError>>,
}

/// The client side of the supervisor broker.
pub struct Broker {
    supervisor_tx: mpsc::UnboundedSender<Message>,
    fd_socket: Option<RawFd>,
    next_request_id: AtomicU64,
    pending: Mutex<HashMap<u64, Waiter>>,
    poisoned: AtomicBool,
    timeout: Duration,
}

impl Broker {
    /// `supervisor_tx` is the one writer of the supervisor pipe;
    /// `fd_socket` the descriptor-passing socket, when the supervisor
    /// handed one over.
    pub fn new(supervisor_tx: mpsc::UnboundedSender<Message>, fd_socket: Option<RawFd>) -> Self {
        Self {
            supervisor_tx,
            fd_socket,
            next_request_id: AtomicU64::new(1),
            pending: Mutex::new(HashMap::new()),
            poisoned: AtomicBool::new(false),
            timeout: CONNECT_TIMEOUT,
        }
    }

    /// Another deadline (tests).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Requests waiting for an answer.
    pub fn pending(&self) -> usize {
        self.lock().len()
    }

    /// True once the pairing was lost. Nothing is served afterwards.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned.load(Ordering::SeqCst)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u64, Waiter>> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Ask the supervisor for a socket connected to `host:port`, for
    /// the SQL session `session_id`, under `session_token`.
    ///
    /// The host and the port are the ones vauban-access signed in the
    /// token; the supervisor refuses any other pair.
    pub async fn connect(
        &self,
        session_id: &str,
        host: &str,
        port: u16,
        session_token: Vec<u8>,
    ) -> Result<TcpStream, BrokerError> {
        if self.is_poisoned() {
            return Err(BrokerError::Desynchronised);
        }
        if self.fd_socket.is_none() {
            return Err(BrokerError::Unavailable);
        }
        let request_id = self.next_request_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        self.lock().insert(
            request_id,
            Waiter {
                session_id: session_id.to_string(),
                tx,
            },
        );
        let request = Message::TcpConnectRequest {
            request_id,
            session_id: session_id.to_string(),
            host: host.to_string(),
            port,
            target_service: Service::ProxyDb,
            session_token,
        };
        if self.supervisor_tx.send(request).is_err() {
            self.lock().remove(&request_id);
            return Err(BrokerError::Unavailable);
        }
        let fd = match tokio::time::timeout(self.timeout, rx).await {
            Ok(Ok(outcome)) => outcome?,
            // The waiter was dropped: the broker was poisoned.
            Ok(Err(_)) => return Err(BrokerError::Desynchronised),
            Err(_) => {
                // A late success finds no waiter: its descriptor is
                // taken and closed by the reader.
                self.lock().remove(&request_id);
                return Err(BrokerError::Timeout);
            }
        };
        let socket = std::net::TcpStream::from(fd);
        socket
            .set_nonblocking(true)
            .map_err(|_| BrokerError::Socket)?;
        // A SQL protocol is a dialogue of small messages.
        let _ = socket.set_nodelay(true);
        TcpStream::from_std(socket).map_err(|_| BrokerError::Socket)
    }

    /// Ask the supervisor for the journal file of a session, created
    /// for writing. The supervisor leases it only to the proxy that
    /// serves the session, under the name of a SQL journal, and only
    /// if the file does not exist yet.
    ///
    /// The descriptor comes back on the same socket as the brokered
    /// connections, with the same pairing: [`Broker::on_response`]
    /// takes it with its answer.
    pub async fn lease_file(
        &self,
        session_id: &str,
        relative_path: &str,
    ) -> Result<std::fs::File, BrokerError> {
        if self.is_poisoned() {
            return Err(BrokerError::Desynchronised);
        }
        if self.fd_socket.is_none() {
            return Err(BrokerError::Unavailable);
        }
        let request_id = self.next_request_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        self.lock().insert(
            request_id,
            Waiter {
                session_id: session_id.to_string(),
                tx,
            },
        );
        let request = Message::RecordingFileRequest {
            request_id,
            session_id: session_id.to_string(),
            relative_path: relative_path.to_string(),
            read_only: false,
        };
        if self.supervisor_tx.send(request).is_err() {
            self.lock().remove(&request_id);
            return Err(BrokerError::Unavailable);
        }
        match tokio::time::timeout(self.timeout, rx).await {
            Ok(Ok(outcome)) => Ok(std::fs::File::from(outcome?)),
            Ok(Err(_)) => Err(BrokerError::Desynchronised),
            Err(_) => {
                self.lock().remove(&request_id);
                Err(BrokerError::Timeout)
            }
        }
    }

    /// One answer of the supervisor. Called by the single reader of
    /// the supervisor pipe, for every `TcpConnectResponse` and every
    /// `RecordingFileResponse`, in the order they arrive, and awaited
    /// before the next one is read.
    pub async fn on_response(
        &self,
        request_id: u64,
        session_id: &str,
        success: bool,
    ) -> Result<(), Desynchronised> {
        if !success {
            // The reason is the supervisor's and stays in its log.
            if let Some(waiter) = self.lock().remove(&request_id) {
                let _ = waiter.tx.send(Err(BrokerError::Refused));
            }
            return Ok(());
        }
        // A success has a descriptor, whoever waits for it or not.
        let Some(fd) = self.take_descriptor().await else {
            self.poison();
            return Err(Desynchronised);
        };
        match self.lock().remove(&request_id) {
            Some(waiter) if waiter.session_id == session_id => {
                // If the waiter is gone the descriptor is dropped,
                // which closes the socket.
                let _ = waiter.tx.send(Ok(fd));
            }
            Some(waiter) => {
                warn!(request_id, "brokered socket for another session; closed");
                let _ = waiter.tx.send(Err(BrokerError::Refused));
            }
            None => debug!(request_id, "brokered socket nobody waits for; closed"),
        }
        Ok(())
    }

    /// Fail every waiter and serve nothing any more.
    pub fn poison(&self) {
        self.poisoned.store(true, Ordering::SeqCst);
        // Dropping the senders wakes the waiters.
        self.lock().clear();
    }

    /// The descriptor of the success being handled. Never blocks on
    /// the socket: it is polled, and read only when readable.
    async fn take_descriptor(&self) -> Option<OwnedFd> {
        let socket = self.fd_socket?;
        for _ in 0..FD_WAIT_STEPS {
            match shared::ipc::poll_readable(&[socket], 0) {
                Ok(ready) if !ready.is_empty() => {
                    return match shared::ipc::recv_fd(socket) {
                        Ok(fd) => Some(fd),
                        Err(e) => {
                            warn!(error = %e, "descriptor-passing socket failed");
                            None
                        }
                    };
                }
                Ok(_) => {}
                Err(e) => warn!(error = %e, "poll of the descriptor-passing socket failed"),
            }
            tokio::time::sleep(FD_WAIT_STEP).await;
        }
        None
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A broker, the supervisor end of its descriptor socket, and the
    /// requests it writes.
    struct Bench {
        broker: Arc<Broker>,
        supervisor_fd_socket: OwnedFd,
        _proxy_fd_socket: OwnedFd,
        requests: mpsc::UnboundedReceiver<Message>,
    }

    fn bench() -> Bench {
        let (supervisor_end, proxy_end) = shared::ipc::socketpair_for_fd_passing().unwrap();
        let (tx, requests) = mpsc::unbounded_channel();
        let broker = Arc::new(
            Broker::new(tx, Some(proxy_end.as_raw_fd())).with_timeout(Duration::from_millis(900)),
        );
        Bench {
            broker,
            supervisor_fd_socket: supervisor_end,
            _proxy_fd_socket: proxy_end,
            requests,
        }
    }

    /// A connected pair: the end the "supervisor" passes, and the far
    /// end, standing for the server.
    async fn connected_pair() -> (std::net::TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let near = std::net::TcpStream::connect(addr).unwrap();
        let (far, _) = listener.accept().await.unwrap();
        (near, far)
    }

    async fn next_request(bench: &mut Bench) -> (u64, String, String, u16, Vec<u8>) {
        match bench.requests.recv().await.expect("request") {
            Message::TcpConnectRequest {
                request_id,
                session_id,
                host,
                port,
                target_service,
                session_token,
            } => {
                assert_eq!(target_service, Service::ProxyDb);
                (request_id, session_id, host, port, session_token)
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    fn ask(
        bench: &Bench,
        session: &'static str,
    ) -> tokio::task::JoinHandle<Result<TcpStream, BrokerError>> {
        let broker = Arc::clone(&bench.broker);
        tokio::spawn(async move {
            broker
                .connect(session, "db01.contoso.com", 5432, vec![1, 2, 3])
                .await
        })
    }

    /// The request carries what was asked, for the SQL proxy, and the
    /// socket that comes back is the one the supervisor connected.
    #[tokio::test]
    async fn a_socket_is_asked_for_and_received() {
        let mut bench = bench();
        let waiting = ask(&bench, "s-1");
        let (id, session, host, port, token) = next_request(&mut bench).await;
        assert_eq!(
            (session.as_str(), host.as_str(), port),
            ("s-1", "db01.contoso.com", 5432)
        );
        assert_eq!(token, vec![1, 2, 3]);

        let (near, mut far) = connected_pair().await;
        shared::ipc::send_fd(bench.supervisor_fd_socket.as_raw_fd(), near.as_raw_fd()).unwrap();
        drop(near);
        bench.broker.on_response(id, "s-1", true).await.unwrap();

        let mut stream = waiting.await.unwrap().expect("socket");
        stream.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        far.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");
        assert_eq!(bench.broker.pending(), 0);
    }

    /// Two requests answered in the other order: each gets its own
    /// socket, because each descriptor is taken with its answer.
    #[tokio::test]
    async fn attack_answers_out_of_order_do_not_cross_sockets() {
        let mut bench = bench();
        let first = ask(&bench, "s-a");
        let (id_a, ..) = next_request(&mut bench).await;
        let second = ask(&bench, "s-b");
        let (id_b, ..) = next_request(&mut bench).await;

        // The supervisor serves b, then a.
        let (near_b, mut far_b) = connected_pair().await;
        shared::ipc::send_fd(bench.supervisor_fd_socket.as_raw_fd(), near_b.as_raw_fd()).unwrap();
        drop(near_b);
        bench.broker.on_response(id_b, "s-b", true).await.unwrap();
        let (near_a, mut far_a) = connected_pair().await;
        shared::ipc::send_fd(bench.supervisor_fd_socket.as_raw_fd(), near_a.as_raw_fd()).unwrap();
        drop(near_a);
        bench.broker.on_response(id_a, "s-a", true).await.unwrap();

        let mut a = first.await.unwrap().expect("a");
        let mut b = second.await.unwrap().expect("b");
        a.write_all(b"A").await.unwrap();
        b.write_all(b"B").await.unwrap();
        let mut byte = [0u8; 1];
        far_a.read_exact(&mut byte).await.unwrap();
        assert_eq!(&byte, b"A");
        far_b.read_exact(&mut byte).await.unwrap();
        assert_eq!(&byte, b"B");
    }

    /// A refusal gives no socket and says nothing of its reason.
    #[tokio::test]
    async fn a_refusal_gives_no_socket() {
        let mut bench = bench();
        let waiting = ask(&bench, "s-1");
        let (id, ..) = next_request(&mut bench).await;
        bench.broker.on_response(id, "s-1", false).await.unwrap();
        assert_eq!(waiting.await.unwrap().err(), Some(BrokerError::Refused));
        assert!(!bench.broker.is_poisoned());
    }

    /// The waiter gave up; the success comes late. Its descriptor is
    /// taken and closed, and the next request gets its own socket,
    /// not the stale one.
    #[tokio::test]
    async fn attack_late_socket_is_closed_and_not_given_to_the_next_request() {
        let mut bench = bench();
        let waiting = ask(&bench, "s-late");
        let (id_late, ..) = next_request(&mut bench).await;
        assert_eq!(waiting.await.unwrap().err(), Some(BrokerError::Timeout));
        assert_eq!(bench.broker.pending(), 0);

        let (near_late, mut far_late) = connected_pair().await;
        shared::ipc::send_fd(
            bench.supervisor_fd_socket.as_raw_fd(),
            near_late.as_raw_fd(),
        )
        .unwrap();
        drop(near_late);
        bench
            .broker
            .on_response(id_late, "s-late", true)
            .await
            .unwrap();
        // Closed: the far end reads the end of the stream.
        let mut byte = [0u8; 1];
        assert_eq!(far_late.read(&mut byte).await.unwrap(), 0);

        let next = ask(&bench, "s-next");
        let (id_next, ..) = next_request(&mut bench).await;
        let (near, mut far) = connected_pair().await;
        shared::ipc::send_fd(bench.supervisor_fd_socket.as_raw_fd(), near.as_raw_fd()).unwrap();
        drop(near);
        bench
            .broker
            .on_response(id_next, "s-next", true)
            .await
            .unwrap();
        let mut stream = next.await.unwrap().expect("socket");
        stream.write_all(b"N").await.unwrap();
        far.read_exact(&mut byte).await.unwrap();
        assert_eq!(&byte, b"N");
    }

    /// A success for another session than the one that asked: the
    /// socket is closed, not handed over.
    #[tokio::test]
    async fn attack_socket_answered_for_another_session_is_not_handed_over() {
        let mut bench = bench();
        let waiting = ask(&bench, "s-mine");
        let (id, ..) = next_request(&mut bench).await;
        let (near, mut far) = connected_pair().await;
        shared::ipc::send_fd(bench.supervisor_fd_socket.as_raw_fd(), near.as_raw_fd()).unwrap();
        drop(near);
        bench.broker.on_response(id, "s-other", true).await.unwrap();
        assert_eq!(waiting.await.unwrap().err(), Some(BrokerError::Refused));
        let mut byte = [0u8; 1];
        assert_eq!(far.read(&mut byte).await.unwrap(), 0);
    }

    /// A success without its descriptor: the pairing is lost. Every
    /// waiter fails and nothing is served afterwards.
    #[tokio::test]
    async fn attack_success_without_descriptor_poisons_the_broker() {
        let mut bench = bench();
        let first = ask(&bench, "s-1");
        let (id, ..) = next_request(&mut bench).await;
        let second = ask(&bench, "s-2");
        let _ = next_request(&mut bench).await;

        assert_eq!(
            bench.broker.on_response(id, "s-1", true).await,
            Err(Desynchronised)
        );
        assert!(bench.broker.is_poisoned());
        assert_eq!(
            first.await.unwrap().err(),
            Some(BrokerError::Desynchronised)
        );
        assert_eq!(
            second.await.unwrap().err(),
            Some(BrokerError::Desynchronised)
        );
        // Nothing is asked of the supervisor any more.
        assert_eq!(
            bench
                .broker
                .connect("s-3", "db01.contoso.com", 5432, vec![])
                .await
                .err(),
            Some(BrokerError::Desynchronised)
        );
        assert!(bench.requests.try_recv().is_err());
    }

    /// Without a descriptor socket, or without a writer, nothing is
    /// registered.
    #[tokio::test]
    async fn no_channel_to_the_broker_is_an_error_not_a_wait() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let broker = Broker::new(tx, None);
        assert_eq!(
            broker
                .connect("s", "db01.contoso.com", 5432, vec![])
                .await
                .err(),
            Some(BrokerError::Unavailable)
        );

        let bench = bench();
        let (tx, rx) = mpsc::unbounded_channel();
        drop(rx);
        let broker = Broker::new(tx, bench.broker.fd_socket);
        assert_eq!(
            broker
                .connect("s", "db01.contoso.com", 5432, vec![])
                .await
                .err(),
            Some(BrokerError::Unavailable)
        );
        assert_eq!(broker.pending(), 0);
    }

    /// A journal file is leased like a socket: asked for by name,
    /// received with its answer, writable.
    #[tokio::test]
    async fn a_journal_file_is_leased_and_writable() {
        use std::io::{Read, Seek, Write};
        let mut bench = bench();
        let broker = Arc::clone(&bench.broker);
        let waiting = tokio::spawn(async move {
            broker
                .lease_file("s-1", "2026/12/s-1/session.postgres.jsonl")
                .await
        });
        let (id, session, path) = match bench.requests.recv().await.expect("request") {
            Message::RecordingFileRequest {
                request_id,
                session_id,
                relative_path,
                read_only,
            } => {
                assert!(!read_only, "a journal is created for writing");
                (request_id, session_id, relative_path)
            }
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(
            (session.as_str(), path.as_str()),
            ("s-1", "2026/12/s-1/session.postgres.jsonl")
        );

        let dir = std::env::temp_dir().join(format!("vauban-db-lease-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let on_disk = dir.join("journal");
        let mut supervisor_side = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&on_disk)
            .unwrap();
        shared::ipc::send_fd(
            bench.supervisor_fd_socket.as_raw_fd(),
            supervisor_side.as_raw_fd(),
        )
        .unwrap();
        bench.broker.on_response(id, "s-1", true).await.unwrap();

        let mut leased = waiting.await.unwrap().expect("file");
        leased
            .write_all(b"{\"format\":\"postgres-jsonl-v1\"}\n")
            .unwrap();
        leased.sync_data().unwrap();
        let mut read_back = String::new();
        supervisor_side.rewind().unwrap();
        supervisor_side.read_to_string(&mut read_back).unwrap();
        assert_eq!(read_back, "{\"format\":\"postgres-jsonl-v1\"}\n");
        let _ = std::fs::remove_dir_all(&dir);

        // A refused lease gives no file.
        let broker = Arc::clone(&bench.broker);
        let waiting =
            tokio::spawn(
                async move { broker.lease_file("s-2", "2026/12/s-2/x").await.map(|_| ()) },
            );
        let Some(Message::RecordingFileRequest { request_id: id, .. }) =
            bench.requests.recv().await
        else {
            panic!("a lease request was expected");
        };
        bench.broker.on_response(id, "s-2", false).await.unwrap();
        assert_eq!(waiting.await.unwrap(), Err(BrokerError::Refused));
    }

    /// The module never blocks on the descriptor socket and opens no
    /// socket by itself.
    #[test]
    fn the_descriptor_socket_is_read_only_when_readable() {
        let src = include_str!("broker.rs");
        let shipped = src.split("#[cfg(test)]").next().unwrap();
        assert_eq!(shipped.matches("recv_fd(").count(), 1);
        let poll = shipped.find("poll_readable(&[socket], 0)").unwrap();
        let recv = shipped.find("recv_fd(socket)").unwrap();
        assert!(poll < recv);
        for forbidden in [
            "TcpStream::connect",
            "TcpSocket",
            "lookup_host",
            "to_socket_addrs",
        ] {
            assert!(!shipped.contains(forbidden), "`{forbidden}`");
        }
        for error in [
            BrokerError::Refused,
            BrokerError::Unavailable,
            BrokerError::Timeout,
            BrokerError::Desynchronised,
            BrokerError::Socket,
        ] {
            assert!(error.code().starts_with("broker_"));
        }
    }
}
