//! Hop-2 data pipe (web -> proxy-mcp).
//!
//! Distinct from the control pipe. One writer thread with a bounded queue
//! ([`crate::ipc::mcp_pipe_writer`]), correlated by `relay_id`. Bodies and
//! tunnel bytes are chunked under `MCP_PIPE_CHUNK_BYTES`.

use crate::error::{AppError, AppResult};
use crate::ipc::mcp_pipe_writer::{Hooks, PipeRefused, PipeWriter, Rank};
use shared::byte_queue;
use shared::correlated_ipc::CorrelatedIpcCore;
use shared::messages::{MCP_PIPE_CHUNK_BYTES, Message, SensitiveString};
use std::collections::HashMap;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::Duration;
use tokio::sync::oneshot;

const DEFAULT_RELAY_TIMEOUT: Duration = Duration::from_secs(120);

/// Most bytes waiting for the leaf: relays and tunnels of every client. Past
/// it a relay is answered busy and a tunnel closes. Anyone may send bytes
/// here before the leaf has read their ticket.
pub const DATA_PIPE_MAX_BYTES: usize = 32 << 20;

/// Why a relay has no answer.
#[derive(Debug, thiserror::Error)]
pub enum RelayFailed {
    /// The leaf is behind: nothing was sent, the client may retry.
    #[error("{0}")]
    NotSent(PipeRefused),
    #[error("mcp relay aborted: {0}")]
    Aborted(String),
    #[error("mcp relay timed out")]
    TimedOut,
}

#[derive(Debug)]
pub struct RelayRequest {
    pub client_ip: String,
    pub authorization: String,
    pub content_type: String,
    pub accept: String,
    pub mcp_session_id: Option<String>,
    pub mcp_protocol_version: Option<String>,
    pub body: Vec<u8>,
}

#[derive(Debug)]
pub struct RelayedHttp {
    pub status: u16,
    pub content_type: String,
    pub mcp_session_id: Option<String>,
    pub body: Vec<u8>,
}

/// Caps applied when a tunnel is registered.
#[derive(Debug, Clone, Copy)]
pub struct TunnelLimits {
    pub max_total: usize,
    pub max_per_ip: usize,
}

impl Default for TunnelLimits {
    fn default() -> Self {
        Self {
            max_total: 256,
            max_per_ip: 16,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelRefused {
    Total,
    PerIp,
    PipeClosed,
    /// The leaf is behind: the tunnel was not announced to it.
    Busy,
}

struct Inflight {
    status: Option<u16>,
    content_type: String,
    mcp_session_id: Option<String>,
    body_len: u32,
    chunks: HashMap<u32, Vec<u8>>,
    waiter: Option<oneshot::Sender<Result<RelayedHttp, RelayFailed>>>,
}

/// Leaf bytes queued for one tunnel's socket. A full queue closes the
/// tunnel: a client that stops reading cannot make web hold more than this
/// per tunnel. The longest answer fits whatever frames it comes in.
pub const TUNNEL_WEB_BYTES: usize = 16 * MCP_PIPE_CHUNK_BYTES;

struct TunnelSlot {
    /// `None` once the tunnel was closed by the leaf or by back-pressure;
    /// the slot still counts against the caps until its socket task ends.
    tx: Option<byte_queue::Sender>,
    /// The per-address cap bucket (`shared::ip_bucket`).
    client_ip: String,
}

/// Registered tunnels plus a live count per client IP. Only `insert`
/// and `remove` write `per_ip`; an IP with no tunnel has no entry.
#[derive(Default)]
struct TunnelMap {
    slots: HashMap<u64, TunnelSlot>,
    per_ip: HashMap<String, usize>,
}

impl TunnelMap {
    fn len(&self) -> usize {
        self.slots.len()
    }

    fn count_for_ip(&self, client_ip: &str) -> usize {
        self.per_ip
            .get(&shared::ip_bucket::ip_bucket(client_ip))
            .copied()
            .unwrap_or(0)
    }

    fn get_mut(&mut self, tunnel_id: u64) -> Option<&mut TunnelSlot> {
        self.slots.get_mut(&tunnel_id)
    }

    fn insert(&mut self, tunnel_id: u64, mut slot: TunnelSlot) {
        self.remove(tunnel_id);
        slot.client_ip = shared::ip_bucket::ip_bucket(&slot.client_ip);
        *self.per_ip.entry(slot.client_ip.clone()).or_insert(0) += 1;
        self.slots.insert(tunnel_id, slot);
    }

    fn remove(&mut self, tunnel_id: u64) -> Option<TunnelSlot> {
        let slot = self.slots.remove(&tunnel_id)?;
        if let Some(count) = self.per_ip.get_mut(&slot.client_ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_ip.remove(&slot.client_ip);
            }
        }
        Some(slot)
    }

    /// `per_ip` equals a recount of `slots` and holds no zero entry.
    #[cfg(test)]
    fn consistent(&self) -> bool {
        let mut recount: HashMap<&str, usize> = HashMap::new();
        for slot in self.slots.values() {
            *recount.entry(slot.client_ip.as_str()).or_insert(0) += 1;
        }
        recount.len() == self.per_ip.len()
            && recount
                .iter()
                .all(|(ip, n)| self.per_ip.get(*ip) == Some(n))
    }
}

pub struct ProxyMcpDataClient {
    core: CorrelatedIpcCore,
    next_id: AtomicU64,
    relay_timeout_ms: AtomicU64,
    inflight: StdMutex<HashMap<u64, Inflight>>,
    tunnels: StdMutex<TunnelMap>,
    writer: PipeWriter,
}

/// Forgets a relay when its caller leaves, answered or not: what it left in
/// the queue is then not written.
struct Waiting<'a> {
    client: &'a ProxyMcpDataClient,
    relay_id: u64,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.client.inflight().remove(&self.relay_id);
    }
}

impl ProxyMcpDataClient {
    pub fn new(read_fd: RawFd, write_fd: RawFd) -> std::io::Result<Arc<Self>> {
        let core = CorrelatedIpcCore::from_fds(read_fd, write_fd)?;
        let channel = core.channel_arc();
        let mut started = Ok(());
        let client = Arc::new_cyclic(|weak: &Weak<Self>| {
            let (asked, told) = (weak.clone(), weak.clone());
            let hooks = Hooks {
                wanted: Box::new(move |msg| asked.upgrade().is_some_and(|c| c.still_wanted(msg))),
                oversize: Box::new(move |msg| {
                    if let Some(client) = told.upgrade() {
                        client.on_dropped(msg);
                    }
                }),
            };
            let (writer, start) =
                PipeWriter::start("mcp-data-writer", channel, DATA_PIPE_MAX_BYTES, hooks);
            started = start;
            Self {
                core,
                next_id: AtomicU64::new(1),
                relay_timeout_ms: AtomicU64::new(DEFAULT_RELAY_TIMEOUT.as_millis() as u64),
                inflight: StdMutex::new(HashMap::new()),
                tunnels: StdMutex::new(TunnelMap::default()),
                writer,
            }
        });
        started.map(|()| client)
    }

    fn inflight(&self) -> std::sync::MutexGuard<'_, HashMap<u64, Inflight>> {
        self.inflight.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Asked by the writer when the turn of a batch comes: a relay whose
    /// client left is not carried out, and its body goes.
    fn still_wanted(&self, msg: &Message) -> bool {
        match msg {
            Message::McpRelayRequest { relay_id, .. } => self.inflight().contains_key(relay_id),
            _ => true,
        }
    }

    pub fn set_relay_timeout(&self, timeout: Duration) {
        self.relay_timeout_ms
            .store(timeout.as_millis() as u64, Ordering::Relaxed);
    }

    fn relay_timeout(&self) -> Duration {
        Duration::from_millis(self.relay_timeout_ms.load(Ordering::Relaxed))
    }

    /// The writer could not ship `msg`. Fail its relay or close its tunnel.
    fn on_dropped(&self, msg: &Message) {
        match msg {
            Message::McpRelayRequest { relay_id, .. } | Message::McpRelayBody { relay_id, .. } => {
                self.fail_relay(*relay_id, "relay message too large");
            }
            Message::McpTunnelOpen { tunnel_id, .. } | Message::McpTunnelData { tunnel_id, .. } => {
                self.close_tunnel(*tunnel_id, "oversize");
            }
            _ => {}
        }
    }

    fn fail_relay(&self, relay_id: u64, reason: &str) {
        let mut map = self.inflight();
        if let Some(mut slot) = map.remove(&relay_id)
            && let Some(waiter) = slot.waiter.take()
        {
            let _ = waiter.send(Err(RelayFailed::Aborted(reason.to_string())));
        }
    }

    pub async fn relay(&self, request: RelayRequest) -> Result<RelayedHttp, RelayFailed> {
        let relay_id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let body_len = request.body.len() as u32;
        let (tx, rx) = oneshot::channel();
        self.inflight().insert(
            relay_id,
            Inflight {
                status: None,
                content_type: String::new(),
                mcp_session_id: None,
                body_len,
                chunks: HashMap::new(),
                waiter: Some(tx),
            },
        );
        let _waiting = Waiting {
            client: self,
            relay_id,
        };
        let mut messages = vec![Message::McpRelayRequest {
            relay_id,
            client_ip: request.client_ip,
            authorization: SensitiveString::new(request.authorization),
            content_type: request.content_type,
            accept: request.accept,
            mcp_session_id: request.mcp_session_id,
            mcp_protocol_version: request.mcp_protocol_version,
            body_len,
        }];
        let pieces = request.body.len().div_ceil(MCP_PIPE_CHUNK_BYTES);
        messages.extend(request.body.chunks(MCP_PIPE_CHUNK_BYTES).enumerate().map(
            |(seq, chunk)| Message::McpRelayBody {
                relay_id,
                seq: seq as u32,
                last: seq + 1 == pieces,
                data: chunk.to_vec(),
            },
        ));
        drop(request.body);
        self.writer
            .push(Rank::Ordinary, messages)
            .map_err(RelayFailed::NotSent)?;
        match tokio::time::timeout(self.relay_timeout(), rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(RelayFailed::Aborted("waiter dropped".into())),
            Err(_) => Err(RelayFailed::TimedOut),
        }
    }

    pub fn tunnel_count(&self) -> usize {
        self.tunnels
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    pub fn tunnels_for_ip(&self, client_ip: &str) -> usize {
        self.tunnels
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .count_for_ip(client_ip)
    }

    /// Id for a tunnel that is not registered yet (log before upgrade).
    pub fn reserve_tunnel_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::SeqCst)
    }

    /// Register `tunnel_id` and tell the leaf. The caps are checked
    /// under the same lock as the insert.
    pub fn open_tunnel(
        &self,
        tunnel_id: u64,
        client_ip: String,
        limits: TunnelLimits,
    ) -> Result<byte_queue::Receiver, TunnelRefused> {
        let (tx, rx) = byte_queue::channel(TUNNEL_WEB_BYTES);
        {
            let mut map = self.tunnels.lock().unwrap_or_else(|p| p.into_inner());
            if map.len() >= limits.max_total {
                return Err(TunnelRefused::Total);
            }
            if map.count_for_ip(&client_ip) >= limits.max_per_ip {
                return Err(TunnelRefused::PerIp);
            }
            map.insert(
                tunnel_id,
                TunnelSlot {
                    tx: Some(tx),
                    client_ip: client_ip.clone(),
                },
            );
        }
        let open = Message::McpTunnelOpen {
            tunnel_id,
            client_ip,
        };
        self.writer
            .push(Rank::Ordinary, vec![open])
            .map_err(|refused| {
                self.forget_tunnel(tunnel_id);
                match refused {
                    PipeRefused::Busy => TunnelRefused::Busy,
                    PipeRefused::Closed => TunnelRefused::PipeClosed,
                }
            })?;
        Ok(rx)
    }

    /// Forward client bytes, split so no message exceeds the pipe cap. An
    /// error means they were not sent: the caller closes the tunnel.
    pub fn send_tunnel(&self, tunnel_id: u64, data: Vec<u8>) -> AppResult<()> {
        let pieces = data
            .chunks(MCP_PIPE_CHUNK_BYTES)
            .map(|piece| Message::McpTunnelData {
                tunnel_id,
                data: piece.to_vec(),
            })
            .collect();
        self.writer
            .push(Rank::Ordinary, pieces)
            .map_err(|e| AppError::Internal(e.into()))
    }

    fn forget_tunnel(&self, tunnel_id: u64) -> bool {
        self.tunnels
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(tunnel_id)
            .is_some()
    }

    /// The tunnel's socket task ended: free its slot and tell the leaf.
    /// Only this call frees a slot, so a task still running always counts.
    pub fn close_tunnel(&self, tunnel_id: u64, reason: &str) {
        if self.forget_tunnel(tunnel_id) {
            self.tell_tunnel_closed(tunnel_id, reason);
        }
    }

    /// Said even to a leaf that is behind: it would keep the tunnel.
    fn tell_tunnel_closed(&self, tunnel_id: u64, reason: &str) {
        let close = Message::McpTunnelClose {
            tunnel_id,
            reason: reason.to_string(),
        };
        if let Err(e) = self.writer.push(Rank::Urgent, vec![close]) {
            tracing::warn!(tunnel_id, error = %e, "MCP tunnel end not told to the proxy");
        }
    }

    /// Bytes waiting for the leaf.
    pub fn bytes_waiting(&self) -> usize {
        self.writer.held()
    }

    pub async fn process_incoming(&self) -> AppResult<()> {
        self.core
            .process_loop(|msg| async {
                self.on_message(msg);
            })
            .await
            .map_err(|e| AppError::Internal(anyhow::anyhow!("mcp data pump: {e}")))
    }

    fn on_message(&self, msg: Message) {
        match msg {
            Message::McpRelayResponse {
                relay_id,
                status,
                content_type,
                mcp_session_id,
                body_len,
            } => {
                let mut map = self.inflight();
                if let Some(slot) = map.get_mut(&relay_id) {
                    slot.status = Some(status);
                    slot.content_type = content_type;
                    slot.mcp_session_id = mcp_session_id;
                    slot.body_len = body_len;
                    if body_len == 0 {
                        Self::finish(&mut map, relay_id);
                    }
                }
            }
            Message::McpRelayBody {
                relay_id,
                seq,
                data,
                ..
            } => {
                let mut map = self.inflight();
                if let Some(slot) = map.get_mut(&relay_id) {
                    slot.chunks.insert(seq, data);
                    let total: usize = slot.chunks.values().map(Vec::len).sum();
                    if slot.status.is_some() && total == slot.body_len as usize {
                        Self::finish(&mut map, relay_id);
                    }
                }
            }
            Message::McpTunnelData { tunnel_id, data } => {
                let overflow = {
                    let mut map = self.tunnels.lock().unwrap_or_else(|p| p.into_inner());
                    match map.get_mut(tunnel_id) {
                        Some(slot) => match slot.tx.as_ref().map(|tx| tx.try_send(data)) {
                            Some(Err(byte_queue::SendRefused::Full)) => {
                                // The client stopped reading: close, keep the
                                // slot counted until its socket task ends.
                                slot.tx = None;
                                true
                            }
                            _ => false,
                        },
                        None => false,
                    }
                };
                if overflow {
                    tracing::warn!(tunnel_id, "MCP tunnel closed: client not reading");
                    self.tell_tunnel_closed(tunnel_id, "backpressure");
                }
            }
            Message::McpTunnelClose { tunnel_id, .. } => {
                // Ends the socket task (its queue closes); the slot is freed
                // when that task calls `close_tunnel`.
                let mut map = self.tunnels.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(slot) = map.get_mut(tunnel_id) {
                    slot.tx = None;
                }
            }
            Message::McpRelayAbort { relay_id, reason } => {
                self.fail_relay(relay_id, &reason);
            }
            _ => {}
        }
    }

    fn finish(map: &mut HashMap<u64, Inflight>, relay_id: u64) {
        let Some(mut slot) = map.remove(&relay_id) else {
            return;
        };
        let Some(waiter) = slot.waiter.take() else {
            return;
        };
        let mut body = Vec::new();
        let mut seq = 0u32;
        while let Some(chunk) = slot.chunks.remove(&seq) {
            body.extend(chunk);
            seq += 1;
        }
        let _ = waiter.send(Ok(RelayedHttp {
            status: slot.status.unwrap_or(502),
            content_type: slot.content_type,
            mcp_session_id: slot.mcp_session_id,
            body,
        }));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::ipc::mcp_pipe_writer::write_or_drop;
    use shared::ipc::{IpcChannel, IpcError};
    use std::io::ErrorKind;

    fn drain(peer: &IpcChannel) -> Vec<Message> {
        let mut out = Vec::new();
        let deadline = std::time::Instant::now() + Duration::from_millis(500);
        while std::time::Instant::now() < deadline {
            match peer.try_recv() {
                Ok(msg) => out.push(msg),
                Err(IpcError::Io(e)) if e.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
        out
    }

    fn client() -> (Arc<ProxyMcpDataClient>, IpcChannel) {
        let (web_side, peer) = IpcChannel::pair().unwrap();
        let (r, w) = (web_side.read_fd(), web_side.write_fd());
        std::mem::forget(web_side);
        (ProxyMcpDataClient::new(r, w).unwrap(), peer)
    }

    fn a_relay(len: usize) -> RelayRequest {
        RelayRequest {
            client_ip: "198.51.100.9".into(),
            authorization: "x".into(),
            content_type: "application/json".into(),
            accept: String::new(),
            mcp_session_id: None,
            mcp_protocol_version: None,
            body: vec![1; len],
        }
    }

    /// Attack: a leaf that never reads. Anyone may send relays here before
    /// the ticket is checked: they are answered, busy past the bound, web
    /// keeps serving on its only thread, and nothing is kept for them once
    /// they were given up.
    #[tokio::test]
    async fn attack_a_leaf_that_never_reads_does_not_grow_web() {
        let (data, peer) = client();
        data.set_relay_timeout(Duration::from_millis(300));
        let (mut busy, mut late) = (0, 0);
        for _ in 0..4 {
            let relays = (0..32).map(|_| data.relay(a_relay(1 << 20)));
            for answer in futures_util::future::join_all(relays).await {
                match answer.unwrap_err() {
                    RelayFailed::NotSent(PipeRefused::Busy) => busy += 1,
                    RelayFailed::TimedOut => late += 1,
                    other => panic!("{other}"),
                }
            }
            assert!(data.bytes_waiting() <= DATA_PIPE_MAX_BYTES);
            assert!(data.inflight().is_empty(), "a relay given up is forgotten");
        }
        assert!(busy > 0 && late > 0, "busy {busy}, late {late}");
        assert_eq!(busy + late, 128);

        // The leaf reads again: only the relay whose write had begun comes.
        let limit = std::time::Instant::now() + Duration::from_secs(20);
        let mut begun = 0;
        while data.bytes_waiting() > 0 {
            assert!(std::time::Instant::now() < limit, "the queue empties");
            if let Ok(Message::McpRelayRequest { .. }) = peer.try_recv() {
                begun += 1;
            }
        }
        assert!(begun <= 1, "{begun} calls carried out for nobody");
    }

    /// A tunnel is refused, and an open one closed, when the leaf is behind;
    /// the end of a tunnel still goes.
    #[tokio::test]
    async fn limit_a_tunnel_is_refused_when_the_leaf_is_behind() {
        let (data, peer) = client();
        let ip = || "198.51.100.1".to_string();
        let limits = TunnelLimits::default();
        let _open = data.open_tunnel(1, ip(), limits).unwrap();
        let mut sent = 0;
        while data.send_tunnel(1, vec![0; 1 << 20]).is_ok() {
            sent += 1;
            assert!(sent <= 34, "the queue is bounded");
        }
        assert!(data.bytes_waiting() <= DATA_PIPE_MAX_BYTES);
        // Fill the last bytes.
        while data.send_tunnel(1, vec![0]).is_ok() {}
        assert_eq!(
            data.open_tunnel(2, ip(), limits).unwrap_err(),
            TunnelRefused::Busy
        );
        assert_eq!(data.tunnel_count(), 1, "the refused one is not counted");
        data.close_tunnel(1, "send_fail");
        let limit = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            assert!(std::time::Instant::now() < limit, "the end is told");
            if let Ok(Message::McpTunnelClose { tunnel_id, .. }) = peer.try_recv() {
                assert_eq!(tunnel_id, 1);
                break;
            }
        }
    }

    /// Limit: a request no message can carry is refused by name, and the
    /// next one still goes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn limit_a_relay_too_large_for_the_pipe_is_aborted_alone() {
        let (data, peer) = client();
        let huge = RelayRequest {
            authorization: "x".repeat(shared::ipc::MAX_MESSAGE_SIZE + 1),
            ..a_relay(0)
        };
        let refused = data.relay(huge).await.unwrap_err();
        assert!(
            matches!(&refused, RelayFailed::Aborted(why) if why == "relay message too large"),
            "{refused:?}"
        );
        assert!(data.inflight().is_empty());
        let rx = data.open_tunnel(3, "198.51.100.1".into(), TunnelLimits::default());
        assert!(rx.is_ok());
        let got = tokio::task::spawn_blocking(move || drain(&peer))
            .await
            .unwrap();
        assert!(matches!(
            got.as_slice(),
            [Message::McpTunnelOpen { tunnel_id: 3, .. }]
        ));
    }

    /// A relay whose slot is gone without an answer ends, it does not wait
    /// for its time.
    #[tokio::test]
    async fn a_relay_nobody_will_answer_is_aborted() {
        let (data, _peer) = client();
        let forget = async {
            while data.inflight().is_empty() {
                tokio::task::yield_now().await;
            }
            data.inflight().clear();
        };
        let (out, ()) = tokio::join!(data.relay(a_relay(1)), forget);
        assert!(matches!(out, Err(RelayFailed::Aborted(_))), "{out:?}");
    }

    /// The proxy is gone: a tunnel is refused as such, leaves no slot, and
    /// the end of an open one frees its slot all the same.
    #[tokio::test]
    async fn a_closed_pipe_refuses_tunnels_and_keeps_no_slot() {
        let (data, peer) = client();
        let ip = || "198.51.100.1".to_string();
        let _open = data.open_tunnel(1, ip(), TunnelLimits::default()).unwrap();
        drop(peer);
        assert_eq!(
            data.open_tunnel(2, ip(), TunnelLimits::default())
                .unwrap_err(),
            TunnelRefused::PipeClosed
        );
        assert_eq!(data.tunnel_count(), 1);
        data.close_tunnel(1, "bye");
        assert_eq!(data.tunnel_count(), 0);
    }

    /// A caller that leaves takes its relay with it.
    #[tokio::test]
    async fn a_relay_whose_client_left_is_forgotten() {
        let (data, _peer) = client();
        let left = tokio::time::timeout(Duration::from_millis(20), data.relay(a_relay(10))).await;
        assert!(left.is_err());
        assert!(data.inflight().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn send_tunnel_splits_a_mebibyte_under_the_pipe_cap() {
        let (data, peer) = client();
        let reader = tokio::task::spawn_blocking(move || drain(&peer));
        let rx = data
            .open_tunnel(7, "198.51.100.1".into(), TunnelLimits::default())
            .unwrap();
        data.send_tunnel(7, vec![0xAB; 1_048_576]).unwrap();
        let msgs = reader.await.unwrap();
        let mut total = 0;
        for msg in &msgs {
            if let Message::McpTunnelData { data, .. } = msg {
                assert!(data.len() <= MCP_PIPE_CHUNK_BYTES);
                total += data.len();
            }
        }
        assert_eq!(total, 1_048_576);
        drop(rx);
    }

    #[test]
    fn write_or_drop_keeps_the_writer_alive_on_oversize() {
        let (a, b) = IpcChannel::pair().unwrap();
        let big = Message::McpTunnelData {
            tunnel_id: 1,
            data: vec![0; shared::ipc::MAX_MESSAGE_SIZE + 1],
        };
        let mut dropped = 0;
        assert!(write_or_drop(&a, &big, |_| dropped += 1).is_ok());
        assert_eq!(dropped, 1);
        let small = Message::McpTunnelClose {
            tunnel_id: 1,
            reason: "after".into(),
        };
        assert!(write_or_drop(&a, &small, |_| dropped += 1).is_ok());
        let got = drain(&b);
        assert!(matches!(
            got.as_slice(),
            [Message::McpTunnelClose { reason, .. }] if reason == "after"
        ));
    }

    #[tokio::test]
    async fn per_ip_and_total_caps_are_checked_on_open() {
        let (data, _peer) = client();
        let limits = TunnelLimits {
            max_total: 3,
            max_per_ip: 2,
        };
        assert!(data.open_tunnel(1, "a".into(), limits).is_ok());
        assert!(data.open_tunnel(2, "a".into(), limits).is_ok());
        assert_eq!(
            data.open_tunnel(3, "a".into(), limits).unwrap_err(),
            TunnelRefused::PerIp
        );
        assert!(data.open_tunnel(4, "b".into(), limits).is_ok());
        assert_eq!(
            data.open_tunnel(5, "c".into(), limits).unwrap_err(),
            TunnelRefused::Total
        );
        data.close_tunnel(1, "close");
        assert_eq!(data.tunnels_for_ip("a"), 1);
        assert!(data.open_tunnel(6, "a".into(), limits).is_ok());
    }

    /// The leaf ending a tunnel ends its stream; the slot still counts
    /// until the socket task ends and calls `close_tunnel`, so a task that
    /// is stuck sending can never escape the caps.
    #[tokio::test]
    async fn leaf_close_ends_the_stream_and_the_task_frees_the_slot() {
        let (data, peer) = client();
        let pump = Arc::clone(&data);
        tokio::spawn(async move {
            let _ = pump.process_incoming().await;
        });
        let mut rx = data
            .open_tunnel(9, "198.51.100.2".into(), TunnelLimits::default())
            .unwrap();
        peer.send(&Message::McpTunnelClose {
            tunnel_id: 9,
            reason: "handshake_failed".into(),
        })
        .unwrap();
        let end = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap();
        assert!(end.is_none());
        assert_eq!(data.tunnel_count(), 1, "the socket task still runs");
        data.close_tunnel(9, "server_close");
        assert_eq!(data.tunnel_count(), 0);
    }

    /// A client that stops reading fills its queue: the tunnel closes (the
    /// leaf is told) instead of web holding more bytes, and its slot counts
    /// until the socket task ends.
    #[tokio::test]
    async fn a_full_queue_closes_the_tunnel() {
        let (data, peer) = client();
        let mut rx = data
            .open_tunnel(5, "198.51.100.3".into(), TunnelLimits::default())
            .unwrap();
        while peer.try_recv().is_ok() {}
        let frame = 64 * 1024;
        let fits = TUNNEL_WEB_BYTES / (frame + byte_queue::FRAME_COST);
        for _ in 0..=fits {
            data.on_message(Message::McpTunnelData {
                tunnel_id: 5,
                data: vec![0u8; frame],
            });
        }
        let mut told = false;
        for _ in 0..50 {
            if let Ok(Message::McpTunnelClose {
                tunnel_id: 5,
                reason,
            }) = peer.try_recv()
            {
                assert_eq!(reason, "backpressure");
                told = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(told, "the leaf is told to close");
        let mut queued = 0;
        while rx.recv().await.is_some() {
            queued += 1;
        }
        assert_eq!(queued, fits, "no more than the queue is held");
        assert_eq!(data.tunnel_count(), 1);
        data.on_message(Message::McpTunnelData {
            tunnel_id: 5,
            data: vec![1],
        });
        data.close_tunnel(5, "server_close");
        assert_eq!(data.tunnel_count(), 0);
        // Bytes for a tunnel web no longer knows are dropped quietly.
        data.on_message(Message::McpTunnelData {
            tunnel_id: 404,
            data: vec![1],
        });
        assert_eq!(data.tunnel_count(), 0);
    }

    fn per_ip_snapshot(data: &ProxyMcpDataClient) -> (HashMap<String, usize>, bool) {
        let map = data.tunnels.lock().unwrap();
        (map.per_ip.clone(), map.consistent())
    }

    #[tokio::test]
    async fn per_ip_counter_follows_web_and_leaf_closes() {
        let (data, _peer) = client();
        let limits = TunnelLimits::default();
        let _a1 = data.open_tunnel(1, "a".into(), limits).unwrap();
        let _a2 = data.open_tunnel(2, "a".into(), limits).unwrap();
        let _b3 = data.open_tunnel(3, "b".into(), limits).unwrap();
        assert_eq!((data.tunnels_for_ip("a"), data.tunnels_for_ip("b")), (2, 1));
        data.close_tunnel(1, "close");
        data.close_tunnel(1, "close");
        assert_eq!(
            data.tunnels_for_ip("a"),
            1,
            "a second close must not decrement"
        );
        data.on_message(Message::McpTunnelClose {
            tunnel_id: 2,
            reason: "handshake_failed".into(),
        });
        assert_eq!(data.tunnels_for_ip("a"), 1, "counted until its task ends");
        data.close_tunnel(2, "server_close");
        assert_eq!(data.tunnels_for_ip("a"), 0);
        let (per_ip, consistent) = per_ip_snapshot(&data);
        assert!(!per_ip.contains_key("a"), "zero entries are dropped");
        assert_eq!(per_ip.get("b"), Some(&1));
        assert!(consistent);
    }

    /// Two hundred tunnels whose clients never read, flooded from the
    /// leaf at once: each closes on back-pressure holding at most its queue,
    /// and every slot comes back when the socket tasks end.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn battle_two_hundred_tunnels_that_never_read() {
        let (data, _peer) = client();
        let limits = TunnelLimits {
            max_total: 256,
            max_per_ip: 256,
        };
        let mut streams = Vec::new();
        for id in 0..200u64 {
            streams.push(
                data.open_tunnel(id, format!("198.51.100.{}", id % 50), limits)
                    .unwrap(),
            );
        }
        let mut joins = Vec::new();
        for id in 0..200u64 {
            let data = Arc::clone(&data);
            joins.push(tokio::spawn(async move {
                // Small frames cost their place too.
                for _ in 0..(TUNNEL_WEB_BYTES / byte_queue::FRAME_COST / 8) {
                    data.on_message(Message::McpTunnelData {
                        tunnel_id: id,
                        data: vec![0u8; 1024],
                    });
                }
            }));
        }
        for j in joins {
            j.await.unwrap();
        }
        for mut rx in streams {
            let mut held = 0;
            while let Some(frame) = rx.recv().await {
                held += frame.len() + byte_queue::FRAME_COST;
            }
            assert!(held <= TUNNEL_WEB_BYTES, "{held}");
        }
        assert_eq!(data.tunnel_count(), 200, "counted until the tasks end");
        for id in 0..200u64 {
            data.close_tunnel(id, "server_close");
        }
        assert_eq!(data.tunnel_count(), 0);
        let (per_ip, consistent) = per_ip_snapshot(&data);
        assert!(per_ip.is_empty() && consistent);
    }

    /// One IPv6 host owns a whole /64: its addresses share one cap.
    #[tokio::test]
    async fn ipv6_addresses_of_one_slash_64_share_the_per_ip_cap() {
        let (data, _peer) = client();
        let limits = TunnelLimits {
            max_total: 10,
            max_per_ip: 2,
        };
        let _a = data
            .open_tunnel(1, "2001:db8:1:2::1".into(), limits)
            .unwrap();
        let _b = data
            .open_tunnel(2, "2001:db8:1:2::ffff".into(), limits)
            .unwrap();
        assert_eq!(
            data.open_tunnel(3, "2001:db8:1:2:abcd::9".into(), limits)
                .unwrap_err(),
            TunnelRefused::PerIp
        );
        assert!(
            data.open_tunnel(4, "2001:db8:1:3::1".into(), limits)
                .is_ok()
        );
        assert_eq!(data.tunnels_for_ip("2001:db8:1:2::42"), 2);
    }

    #[test]
    fn tunnel_map_reinsert_does_not_leak_the_old_ip() {
        let mut map = TunnelMap::default();
        let slot = |ip: &str| TunnelSlot {
            tx: Some(byte_queue::channel(1).0),
            client_ip: ip.into(),
        };
        map.insert(1, slot("a"));
        map.insert(1, slot("b"));
        assert_eq!((map.count_for_ip("a"), map.count_for_ip("b")), (0, 1));
        assert!(map.remove(1).is_some());
        assert!(map.remove(1).is_none());
        assert!(map.per_ip.is_empty() && map.consistent());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn battle_sixty_four_tunnels_open_and_close_on_four_ips() {
        use std::sync::atomic::AtomicBool;
        let (data, peer) = client();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_reader = Arc::clone(&stop);
        let reader = tokio::task::spawn_blocking(move || {
            while !stop_reader.load(Ordering::SeqCst) {
                match peer.try_recv() {
                    Ok(_) => {}
                    Err(IpcError::Io(e)) if e.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => return,
                }
            }
        });
        let barrier = Arc::new(tokio::sync::Barrier::new(64));
        let mut joins = Vec::new();
        for i in 0..64u64 {
            let data = Arc::clone(&data);
            let barrier = Arc::clone(&barrier);
            joins.push(tokio::spawn(async move {
                barrier.wait().await;
                let ip = format!("198.51.100.{}", i % 4);
                let id = data.reserve_tunnel_id();
                let rx = data
                    .open_tunnel(id, ip, TunnelLimits::default())
                    .expect("16 per IP fit under the cap");
                tokio::task::yield_now().await;
                if i % 2 == 0 {
                    data.close_tunnel(id, "close");
                } else {
                    data.on_message(Message::McpTunnelClose {
                        tunnel_id: id,
                        reason: "closed".into(),
                    });
                    // The socket task sees its stream end and frees the slot.
                    data.close_tunnel(id, "server_close");
                }
                drop(rx);
            }));
        }
        for join in joins {
            join.await.unwrap();
        }
        assert_eq!(data.tunnel_count(), 0);
        let (per_ip, consistent) = per_ip_snapshot(&data);
        assert!(per_ip.is_empty(), "{per_ip:?}");
        assert!(consistent);
        stop.store(true, Ordering::SeqCst);
        reader.await.unwrap();
    }

    #[derive(Debug, Clone)]
    enum Op {
        Open(u8, u8),
        WebClose(u8),
        LeafClose(u8),
    }

    fn op() -> impl proptest::strategy::Strategy<Value = Op> {
        use proptest::prelude::*;
        prop_oneof![
            (0u8..12, 0u8..3).prop_map(|(id, ip)| Op::Open(id, ip)),
            (0u8..12).prop_map(Op::WebClose),
            (0u8..12).prop_map(Op::LeafClose),
        ]
    }

    proptest::proptest! {
        #[test]
        fn per_ip_counter_matches_a_model(ops in proptest::collection::vec(op(), 0..80)) {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let (data, _peer) = client();
                let limits = TunnelLimits { max_total: 8, max_per_ip: 3 };
                let mut model: HashMap<u64, u8> = HashMap::new();
                let mut streams = Vec::new();
                for op in ops {
                    match op {
                        Op::Open(id, ip) => {
                            let id = u64::from(id);
                            if model.contains_key(&id) {
                                continue;
                            }
                            let same = model.values().filter(|i| **i == ip).count();
                            let expect = if model.len() >= 8 {
                                Err(TunnelRefused::Total)
                            } else if same >= 3 {
                                Err(TunnelRefused::PerIp)
                            } else {
                                Ok(())
                            };
                            let got = data.open_tunnel(id, format!("ip{ip}"), limits);
                            proptest::prop_assert_eq!(got.as_ref().map(|_| ()).map_err(|e| *e), expect);
                            if let Ok(rx) = got {
                                model.insert(id, ip);
                                streams.push(rx);
                            }
                        }
                        Op::WebClose(id) => {
                            model.remove(&u64::from(id));
                            data.close_tunnel(u64::from(id), "close");
                        }
                        Op::LeafClose(id) => {
                            // Still counted: its socket task has not ended.
                            data.on_message(Message::McpTunnelClose {
                                tunnel_id: u64::from(id),
                                reason: "closed".into(),
                            });
                        }
                    }
                    let (per_ip, consistent) = per_ip_snapshot(&data);
                    proptest::prop_assert!(consistent);
                    proptest::prop_assert_eq!(per_ip.values().sum::<usize>(), model.len());
                    for ip in 0u8..3 {
                        let held = model.values().filter(|i| **i == ip).count();
                        proptest::prop_assert_eq!(data.tunnels_for_ip(&format!("ip{ip}")), held);
                    }
                }
                Ok(())
            })?;
        }

        #[test]
        fn tunnel_chunks_fit_and_concatenate(len in 0usize..1_048_576) {
            let input: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let mut joined = Vec::new();
            for piece in input.chunks(MCP_PIPE_CHUNK_BYTES) {
                // Envelope overhead is a few bytes; 64 KiB of headroom remains.
                proptest::prop_assert!(piece.len() + 1024 <= shared::ipc::MAX_MESSAGE_SIZE);
                joined.extend_from_slice(piece);
            }
            proptest::prop_assert_eq!(joined, input);
        }
    }
}
