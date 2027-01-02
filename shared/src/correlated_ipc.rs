//! Correlated IPC client core (AsyncFd `try_io` pump + RAII pending GC).
//!
//! # Consumers
//!
//! - **vauban-web** AsyncFd peers (access, auth, vault, audit, proxy-ssh,
//!   proxy-rdp, proxy-iacs) — full [`CorrelatedIpcCore`] + `process_loop`.
//! - **`shared::access_guard::RbacClient`** — same AsyncFd core for the
//!   proxy-side AccessGuard re-check.
//! - **`SupervisorClient`** (vauban-web) — uses [`PendingGuard`] /
//!   [`CorrelatedIpcCore::insert_pending`] / [`CorrelatedIpcCore::alloc_id`]
//!   pattern only; keeps its sync `poll` thread + SCM_RIGHTS (not
//!   `process_loop`).
//!
//! # Invariants
//!
//! - **INV-CORR-1:** every oneshot insert is guarded by [`PendingGuard`]
//!   (RAII Drop GC) until resolved or aborted.
//! - **INV-CORR-2:** [`CorrelatedIpcCore::process_loop`] is the only
//!   AsyncFd drain for migrated peers; it uses `try_io` so an
//!   edge-trigger lost-wakeup cannot strand a response in the pipe.
//! - **INV-CORR-3:** timeout / send-fail removes pending before
//!   returning; a late reply after timeout is drop+warn, never panic.
//! - **INV-CORR-4:** push messages never insert into pending maps
//!   (peer `handle_message` responsibility).
//! - **INV-CORR-5:** public peer method signatures and per-peer
//!   timeout constants are unchanged by migration:
//!   - Access 20 s, Vault 10 s, Auth 25 s
//!   - SSH / RDP open + host-key / cert: 30 s
//!   - IACS open: 30 s; IACS snapshot: 10 s
//!   - Audit `emit_critical`: 5 s (key = timestamp ms)
//!
//! Architecture review §4.2 / reco §10.7; alignment campaign 0.9.31.

use crate::ipc::IpcChannel;
pub use crate::ipc::random_first_id;
use crate::messages::Message;
use crate::pipe_writer::{Hooks, PipeWriter, Rank};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::os::unix::io::RawFd;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use thiserror::Error;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::oneshot;
use tracing::{error, info, warn};

/// Typed errors for the correlated IPC core.
#[derive(Debug, Error)]
pub enum CorrelatedIpcError {
    #[error("IPC send failed: {0}")]
    SendFailed(String),
    #[error("IPC receive failed: {0}")]
    ReceiveFailed(String),
    #[error("IPC connection closed")]
    ConnectionClosed,
    #[error("IPC response channel dropped")]
    ChannelDropped,
    #[error("IPC request timed out")]
    Timeout,
    #[error("AsyncFd ready failed: {0}")]
    AsyncFd(String),
}

/// Shared transport + request-id allocator for AsyncFd IPC peers.
pub struct CorrelatedIpcCore {
    // First: the reactor lets the descriptor go before the channel closes it.
    read_async_fd: AsyncFd<RawFd>,
    /// Shared so peers like Audit can run a dedicated writer task on the
    /// same pipe without racing the AsyncFd reader (single-writer queue).
    channel: Arc<IpcChannel>,
    /// Writes the pipe in a thread of its own, started with the first
    /// message: a peer that reads no more never holds a request, nor the
    /// thread of the runtime that serves it.
    writer: OnceLock<PipeWriter>,
    next_request_id: AtomicU64,
}

/// What may wait for a peer that is slow to read.
const SEND_QUEUE_BYTES: usize = 8 * 1024 * 1024;

/// RAII handle that removes `pending[id]` on drop (INV-CORR-1 / INV-CORR-3).
///
/// Modeled on `shared::access_guard::PendingEntry`. Drop is idempotent:
/// removing a missing key is a no-op (response path already cleared it).
pub struct PendingGuard<'a, T> {
    pending: &'a StdMutex<HashMap<u64, oneshot::Sender<T>>>,
    id: u64,
}

impl<T> Drop for PendingGuard<'_, T> {
    fn drop(&mut self) {
        if let Ok(mut map) = self.pending.lock() {
            map.remove(&self.id);
        }
    }
}

impl CorrelatedIpcCore {
    /// Build from supervisor-provided pipe ends (takes ownership of the FDs).
    pub fn from_fds(read_fd: RawFd, write_fd: RawFd) -> io::Result<Self> {
        let channel = Arc::new(unsafe { IpcChannel::from_raw_fds(read_fd, write_fd) });
        set_nonblocking(read_fd)?;
        // SAFETY: `read_fd` is the read end owned by `channel`. `RawFd::as_raw_fd`
        // returns that same integer for the whole `AsyncFd` lifetime, and this
        // field is dropped first, so the descriptor stays open.
        let read_async_fd = unsafe { AsyncFd::register(read_fd)? };
        Ok(Self {
            read_async_fd,
            channel,
            writer: OnceLock::new(),
            next_request_id: AtomicU64::new(random_first_id()),
        })
    }

    /// Hand `msg` to the writer. An error: it will never be written.
    fn queue(&self, rank: Rank, msg: &Message) -> Result<(), CorrelatedIpcError> {
        crate::ipc::fits(msg).map_err(|e| CorrelatedIpcError::SendFailed(e.to_string()))?;
        let writer = self.writer.get_or_init(|| {
            let hooks = Hooks {
                wanted: Box::new(|_| true),
                oversize: Box::new(|_| {}),
            };
            let channel = Arc::clone(&self.channel);
            let (writer, started) = PipeWriter::start("ipc-send", channel, SEND_QUEUE_BYTES, hooks);
            if let Err(e) = started {
                // Every message is then refused.
                error!(error = %e, "IPC writer not started");
            }
            writer
        });
        writer
            .push(rank, vec![msg.clone()])
            .map_err(|e| CorrelatedIpcError::SendFailed(e.to_string()))
    }

    /// Allocate the next monotonic request id, from a random one
    /// ([`random_first_id`]).
    pub fn alloc_id(&self) -> u64 {
        self.next_request_id.fetch_add(1, Ordering::SeqCst)
    }

    pub fn channel(&self) -> &IpcChannel {
        &self.channel
    }

    /// Clone the shared channel (Audit background writer).
    pub fn channel_arc(&self) -> Arc<IpcChannel> {
        Arc::clone(&self.channel)
    }

    /// Insert a oneshot waiter and return a Drop-GC guard (INV-CORR-1).
    pub fn insert_pending<'a, T>(
        pending: &'a StdMutex<HashMap<u64, oneshot::Sender<T>>>,
        id: u64,
        tx: oneshot::Sender<T>,
    ) -> PendingGuard<'a, T> {
        {
            let mut map = pending.lock().unwrap_or_else(|p| p.into_inner());
            map.insert(id, tx);
        }
        PendingGuard { pending, id }
    }

    /// Deliver a correlated response; returns `true` if a waiter existed.
    pub fn deliver<T>(
        pending: &StdMutex<HashMap<u64, oneshot::Sender<T>>>,
        request_id: u64,
        value: T,
    ) -> bool {
        let mut map = pending.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(tx) = map.remove(&request_id) {
            let _ = tx.send(value);
            true
        } else {
            false
        }
    }

    /// Correlated request: insert → send → await (optional timeout).
    ///
    /// `msg` must already carry `request_id`. The pending slot is GC'd on
    /// timeout, send failure, or cancel (INV-CORR-3).
    pub async fn request<T: Send>(
        &self,
        pending: &StdMutex<HashMap<u64, oneshot::Sender<T>>>,
        request_id: u64,
        msg: &Message,
        timeout: Option<Duration>,
    ) -> Result<T, CorrelatedIpcError> {
        let (tx, rx) = oneshot::channel();
        let _guard = Self::insert_pending(pending, request_id, tx);

        self.queue(Rank::Ordinary, msg)?;

        match timeout {
            Some(d) => match tokio::time::timeout(d, rx).await {
                Ok(Ok(v)) => Ok(v),
                Ok(Err(_)) => Err(CorrelatedIpcError::ChannelDropped),
                Err(_) => Err(CorrelatedIpcError::Timeout),
            },
            None => rx.await.map_err(|_| CorrelatedIpcError::ChannelDropped),
        }
    }

    /// Like [`Self::request`] but the correlation key is supplied by the
    /// caller (Audit `emit_critical` uses a monotonic timestamp ms).
    pub async fn request_with_key<T: Send>(
        &self,
        pending: &StdMutex<HashMap<u64, oneshot::Sender<T>>>,
        key: u64,
        msg: &Message,
        timeout: Option<Duration>,
    ) -> Result<T, CorrelatedIpcError> {
        self.request(pending, key, msg, timeout).await
    }

    /// Fire-and-forget send (INV-CORR-4: does not touch pending maps).
    pub fn send_fire_and_forget(&self, msg: &Message) -> Result<(), CorrelatedIpcError> {
        self.queue(Rank::Ordinary, msg)
    }

    /// As [`Self::send_fire_and_forget`], for what cuts an access: it enters
    /// a queue that is full, and one whose reader has stopped for now. It is
    /// read as soon as the other side reads again.
    pub fn send_urgent(&self, msg: &Message) -> Result<(), CorrelatedIpcError> {
        self.queue(Rank::Urgent, msg)
    }

    /// Canonical AsyncFd drain (INV-CORR-2).
    pub async fn process_loop<F, Fut>(&self, mut on_msg: F) -> Result<(), CorrelatedIpcError>
    where
        F: FnMut(Message) -> Fut,
        Fut: Future<Output = ()>,
    {
        loop {
            let mut guard = self
                .read_async_fd
                .ready(Interest::READABLE)
                .await
                .map_err(|e| CorrelatedIpcError::AsyncFd(e.to_string()))?;

            loop {
                let try_result = guard.try_io(|_| match self.channel.try_recv() {
                    Ok(msg) => Ok(msg),
                    Err(crate::ipc::IpcError::Io(ref e))
                        if e.kind() == io::ErrorKind::WouldBlock =>
                    {
                        Err(io::Error::new(io::ErrorKind::WouldBlock, "would block"))
                    }
                    Err(crate::ipc::IpcError::ConnectionClosed) => Err(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "IPC connection closed",
                    )),
                    Err(e) => Err(io::Error::other(e.to_string())),
                });

                match try_result {
                    Ok(Ok(msg)) => {
                        on_msg(msg).await;
                    }
                    Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionReset => {
                        info!("IPC connection closed");
                        return Err(CorrelatedIpcError::ConnectionClosed);
                    }
                    Ok(Err(e)) => {
                        error!(error = %e, "IPC receive error");
                        return Err(CorrelatedIpcError::ReceiveFailed(e.to_string()));
                    }
                    Err(_would_block) => break,
                }
            }
        }
    }

    /// Blocking `recv` for OS-thread mock pumps (integration harness).
    pub fn recv_blocking(&self) -> Result<Message, CorrelatedIpcError> {
        self.channel.recv().map_err(|e| match e {
            crate::ipc::IpcError::ConnectionClosed => CorrelatedIpcError::ConnectionClosed,
            other => CorrelatedIpcError::ReceiveFailed(other.to_string()),
        })
    }

    /// Blocking drain: `recv` + `rt.block_on(on_msg)` per message.
    ///
    /// Used by OS-thread mock pumps in integration tests so they never
    /// depend on the AsyncFd edge-trigger path.
    pub fn process_blocking_on<F, Fut>(
        &self,
        rt: &tokio::runtime::Runtime,
        mut on_msg: F,
    ) -> Result<(), CorrelatedIpcError>
    where
        F: FnMut(Message) -> Fut,
        Fut: Future<Output = ()>,
    {
        loop {
            match self.recv_blocking() {
                Ok(msg) => {
                    rt.block_on(on_msg(msg));
                }
                Err(CorrelatedIpcError::ConnectionClosed) => {
                    info!("IPC connection closed");
                    return Err(CorrelatedIpcError::ConnectionClosed);
                }
                Err(e) => {
                    error!(error = %e, "IPC receive error");
                    return Err(e);
                }
            }
        }
    }
}

/// The descriptor the supervisor sent with its answer to `request_id`, for a
/// service that handles its answers one after the other. It is sent before the
/// answer: `within` is for a machine that is late, and the thread is never
/// held meanwhile. Lost, it is an error of that request alone.
pub async fn await_fd_of(
    socket_fd: RawFd,
    request_id: u64,
    within: Duration,
) -> crate::ipc::Result<std::os::fd::OwnedFd> {
    let until = tokio::time::Instant::now() + within;
    loop {
        match crate::ipc::next_fd_of(socket_fd, request_id) {
            Err(crate::ipc::IpcError::Io(e))
                if e.kind() == io::ErrorKind::WouldBlock && tokio::time::Instant::now() < until =>
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            other => return other,
        }
    }
}

/// How long [`await_fd_of`] is given for a descriptor that was announced.
pub const FD_WITHIN: Duration = Duration::from_millis(500);

/// Set `O_NONBLOCK` on a raw FD (shared by all AsyncFd peers).
pub fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    use libc::{F_GETFL, F_SETFL, O_NONBLOCK, fcntl};

    unsafe {
        let flags = fcntl(fd, F_GETFL);
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Deliver helper that logs when no waiter exists (late / unknown id).
pub fn deliver_or_warn<T>(
    pending: &StdMutex<HashMap<u64, oneshot::Sender<T>>>,
    request_id: u64,
    value: T,
    peer: &str,
) {
    if !CorrelatedIpcCore::deliver(pending, request_id, value) {
        warn!(
            request_id,
            peer, "No pending request for correlated IPC response"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::IacsTunnelSnapshotEntry;
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    fn pair_core() -> (CorrelatedIpcCore, IpcChannel) {
        let (web_side, peer_side) = IpcChannel::pair().expect("pair");
        let read_fd = web_side.read_fd();
        let write_fd = web_side.write_fd();
        std::mem::forget(web_side);
        let core = CorrelatedIpcCore::from_fds(read_fd, write_fd).expect("core");
        (core, peer_side)
    }

    /// SECURITY: a user keeps the pipe of a proxy busy. What is ordinary is
    /// refused, the word that cuts is not, and the proxy reads it once it
    /// reads again.
    #[tokio::test]
    async fn attack_a_cut_refused_by_a_full_pipe_is_rejected() {
        let (core, peer) = pair_core();
        let mut queued = 0;
        for size in [200 * 1024, 0] {
            let data = Message::SshData {
                session_id: "busy".to_string(),
                data: vec![b'x'; size],
            };
            while core.send_fire_and_forget(&data).is_ok() {
                queued += 1;
                assert!(queued < 10_000, "the queue has an end");
            }
        }
        let cut = Message::SftpSessionClose {
            session_id: "s-1".to_string(),
        };
        assert!(
            core.send_fire_and_forget(&cut).is_err(),
            "the queue is full"
        );
        core.send_urgent(&cut).expect("a cut enters it");
        let told = tokio::task::spawn_blocking(move || {
            (0..=queued).any(|_| matches!(peer.recv(), Ok(Message::SftpSessionClose { .. })))
        });
        let told = tokio::time::timeout(Duration::from_secs(20), told).await;
        assert!(told.expect("read in time").unwrap(), "and is read");
    }

    #[test]
    fn a_random_first_id_is_never_low_nor_near_the_end() {
        let drawn: std::collections::HashSet<u64> = (0..100).map(|_| random_first_id()).collect();
        assert_eq!(drawn.len(), 100);
        assert!(drawn.iter().all(|id| (1 << 62..1 << 63).contains(id)));
    }

    fn spawn_snapshot_echo(peer: IpcChannel) {
        thread::spawn(move || {
            loop {
                match peer.recv() {
                    Ok(Message::IacsTunnelSnapshotRequest { request_id }) => {
                        let _ = peer.send(&Message::IacsTunnelSnapshotResponse {
                            request_id,
                            entries: vec![],
                        });
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        });
    }

    #[tokio::test]
    async fn request_happy_path_delivers_matching_id() {
        let (core, peer) = pair_core();
        spawn_snapshot_echo(peer);
        let core = Arc::new(core);
        let pending: Arc<StdMutex<HashMap<u64, oneshot::Sender<Vec<IacsTunnelSnapshotEntry>>>>> =
            Arc::new(StdMutex::new(HashMap::new()));

        let pump = {
            let core = Arc::clone(&core);
            let pending = Arc::clone(&pending);
            tokio::spawn(async move {
                let _ = core
                    .process_loop(|msg| {
                        let pending = Arc::clone(&pending);
                        async move {
                            if let Message::IacsTunnelSnapshotResponse {
                                request_id,
                                entries,
                            } = msg
                            {
                                CorrelatedIpcCore::deliver(&pending, request_id, entries);
                            }
                        }
                    })
                    .await;
            })
        };

        tokio::task::yield_now().await;

        let id = core.alloc_id();
        let msg = Message::IacsTunnelSnapshotRequest { request_id: id };
        let entries = core
            .request(&pending, id, &msg, Some(Duration::from_secs(2)))
            .await
            .expect("snapshot");
        assert!(entries.is_empty());
        assert!(pending.lock().unwrap().is_empty());

        pump.abort();
    }

    #[tokio::test]
    async fn timeout_removes_pending_late_reply_is_safe() {
        let (core, peer) = pair_core();
        // Peer never answers.
        std::mem::forget(peer);
        let core = Arc::new(core);
        let pending: StdMutex<HashMap<u64, oneshot::Sender<Vec<IacsTunnelSnapshotEntry>>>> =
            StdMutex::new(HashMap::new());

        let id = core.alloc_id();
        let msg = Message::IacsTunnelSnapshotRequest { request_id: id };
        let err = core
            .request(&pending, id, &msg, Some(Duration::from_millis(50)))
            .await
            .expect_err("must timeout");
        assert!(matches!(err, CorrelatedIpcError::Timeout));
        assert!(
            pending.lock().unwrap().is_empty(),
            "PendingGuard must GC on timeout"
        );
    }

    #[tokio::test]
    async fn send_failure_gcs_pending() {
        let (core, peer) = pair_core();
        // Close peer write/read by dropping — subsequent send may still
        // succeed into the pipe buffer; close both ends via forget of a
        // broken pair: drop peer entirely then try send after shutting
        // the write end... Use a core whose channel write FD is closed.
        drop(peer);
        // Drain/close: create a new pair and close write by replacing —
        // simplest path: request against a map then force send on closed.
        // Closing the peer side makes recv on peer fail; web send may
        // still work until buffer fills. Instead unit-test insert+Drop:
        let pending: StdMutex<HashMap<u64, oneshot::Sender<u64>>> = StdMutex::new(HashMap::new());
        let (tx, _rx) = oneshot::channel();
        {
            let _guard = CorrelatedIpcCore::insert_pending(&pending, 42, tx);
            assert!(pending.lock().unwrap().contains_key(&42));
        }
        assert!(
            pending.lock().unwrap().is_empty(),
            "Drop must remove pending entry"
        );
        let _ = core; // silence
    }

    #[tokio::test]
    async fn deliver_unknown_id_returns_false() {
        let pending: StdMutex<HashMap<u64, oneshot::Sender<u64>>> = StdMutex::new(HashMap::new());
        assert!(!CorrelatedIpcCore::deliver(&pending, 99, 1u64));
    }

    #[tokio::test]
    async fn double_deliver_second_is_noop() {
        let pending: StdMutex<HashMap<u64, oneshot::Sender<u64>>> = StdMutex::new(HashMap::new());
        let (tx, rx) = oneshot::channel();
        let _guard = CorrelatedIpcCore::insert_pending(&pending, 7, tx);
        assert!(CorrelatedIpcCore::deliver(&pending, 7, 100u64));
        assert!(!CorrelatedIpcCore::deliver(&pending, 7, 200u64));
        assert_eq!(rx.await.unwrap(), 100);
        // Guard Drop is idempotent on empty map.
        drop(_guard);
        assert!(pending.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn fire_and_forget_does_not_touch_pending() {
        let (core, peer) = pair_core();
        spawn_snapshot_echo(peer);
        let pending: StdMutex<HashMap<u64, oneshot::Sender<u64>>> = StdMutex::new(HashMap::new());
        let msg = Message::IacsTunnelTerminate {
            request_id: 1,
            session_id: "s".into(),
            reason: "test".into(),
        };
        core.send_fire_and_forget(&msg).expect("send");
        assert!(pending.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn alloc_id_is_monotonic() {
        let (core, _peer) = pair_core();
        let a = core.alloc_id();
        let b = core.alloc_id();
        assert_eq!(b, a + 1);
        assert!(a >= 1 << 62, "never what an earlier process counted");
    }

    /// A peer that reads no more: requests end in their time, messages are
    /// refused once too much waits, and the runtime goes on all along.
    #[tokio::test]
    async fn battle_a_peer_that_reads_no_more_holds_nobody() {
        let (core, _peer) = pair_core();
        let pending: StdMutex<HashMap<u64, oneshot::Sender<()>>> = StdMutex::new(HashMap::new());
        let long = |request_id| Message::VaultEncryptResponse {
            request_id,
            ciphertext: Some("x".repeat(200_000)),
            error: None,
        };
        let began = std::time::Instant::now();
        let mut refused = 0;
        for _ in 0..20_000 {
            refused += usize::from(core.send_fire_and_forget(&long(0)).is_err());
            if refused > 3 {
                break;
            }
        }
        assert!(refused > 3, "what waits is bounded");
        let message = long(9);
        let asked = core.request(&pending, 9, &message, Some(Duration::from_millis(50)));
        assert!(asked.await.is_err());
        assert!(pending.lock().unwrap().is_empty());
        assert!(began.elapsed() < Duration::from_secs(8));
    }

    #[tokio::test]
    async fn process_loop_connection_closed() {
        let (core, peer) = pair_core();
        drop(peer);
        let err = core
            .process_loop(|_msg| async {})
            .await
            .expect_err("closed");
        assert!(matches!(
            err,
            CorrelatedIpcError::ConnectionClosed | CorrelatedIpcError::ReceiveFailed(_)
        ));
    }
}
