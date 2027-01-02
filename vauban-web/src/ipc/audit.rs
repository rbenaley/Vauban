//! IPC client for emitting audit events to vauban-audit.
//!
//! `vauban-web` is the richest source of security-relevant actions (auth, MFA,
//! user/policy/asset CRUD, session lifecycle, JIT approvals, authorization
//! denials). This client ships those as typed `AuditEvent`s over the
//! supervisor-created `Web -> Audit` pipe so they land in the tamper-evident
//! WORM log.
//!
//! Two emission modes:
//!
//! - [`AuditClient::emit`] -- fire-and-forget, bounded. The event is pushed
//!   onto an in-memory queue and written by a background task; if the queue is
//!   saturated (audit wedged) the event is dropped with an `error!` rather than
//!   blocking the request path. Use for high-volume, non-critical signals.
//! - [`AuditClient::emit_critical`] -- awaits a durable `AuditAck` from the
//!   audit service (the event is hash-chained to disk before the ack). An
//!   `AuditNack`, timeout, or transport failure is surfaced as an error so the
//!   caller can fail-closed. Use for auth/escalation and other security-
//!   critical events.
//!
//! Correlation: `AuditEvent`/`AuditAck`/`AuditNack` carry no `request_id`; they
//! correlate on `timestamp`. The client stamps each emission with a strictly
//! increasing Unix-millisecond value so concurrent criticals never collide.
//!
//! Transport drain uses [`CorrelatedIpcCore`] (INV-CORR-2). Critical acks use
//! [`PendingGuard`] / `request_with_key` semantics with a 5 s timeout
//! (INV-CORR-5); the actual write still goes through the mpsc writer so
//! frames never interleave.

use crate::ipc::correlated::CorrelatedIpcCore;
use shared::messages::{AuditEventType, Message};
use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::os::unix::io::RawFd;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, error, warn};

/// Bounded fire-and-forget queue depth. Beyond this, non-critical events are
/// dropped (with an `error!`) to protect the request path.
const EMIT_QUEUE_DEPTH: usize = 2048;

/// How long `emit_critical` waits for a durable ack before failing closed.
///
/// Public so lint / proptest / cross-crate budget pins can read the same
/// constant the runtime uses (must stay above audit's
/// `SUPERVISOR_BROKER_TIMEOUT_SECS`).
pub const CRITICAL_ACK_TIMEOUT_SECS: u64 = 5;
const CRITICAL_ACK_TIMEOUT: Duration = Duration::from_secs(CRITICAL_ACK_TIMEOUT_SECS);

/// Why a critical event was not confirmed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unconfirmed {
    #[error("audit emit channel closed: {0}")]
    Closed(String),
    #[error("audit emit queue full")]
    QueueFull,
    #[error("audit service NACKed the event")]
    Refused,
    #[error("audit ack channel dropped")]
    Dropped,
    #[error("audit ack timed out")]
    Late,
}

impl Unconfirmed {
    /// The line left for the audit service and nobody said it was refused:
    /// it may be in the log.
    #[must_use]
    pub fn may_be_written(&self) -> bool {
        matches!(self, Self::Dropped | Self::Late)
    }
}

/// A fully-formed audit event ready to emit.
#[derive(Debug, Clone)]
pub struct AuditEvent {
    pub event_type: AuditEventType,
    pub user_id: Option<String>,
    pub session_id: Option<String>,
    pub source_ip: Option<IpAddr>,
    /// Structured JSON details (target, non-secret old/new values, ...).
    pub details: String,
}

impl AuditEvent {
    /// Convenience constructor.
    #[must_use]
    pub fn new(event_type: AuditEventType, details: impl Into<String>) -> Self {
        Self {
            event_type,
            user_id: None,
            session_id: None,
            source_ip: None,
            details: details.into(),
        }
    }

    #[must_use]
    pub fn user(mut self, user: impl Into<String>) -> Self {
        self.user_id = Some(user.into());
        self
    }

    #[must_use]
    pub fn session(mut self, session: impl Into<String>) -> Self {
        self.session_id = Some(session.into());
        self
    }

    #[must_use]
    pub fn ip(mut self, ip: Option<IpAddr>) -> Self {
        self.source_ip = ip;
        self
    }
}

/// Async IPC client for emitting audit events to vauban-audit.
pub struct AuditClient {
    /// Bounded sender feeding the background writer task.
    tx: mpsc::Sender<Message>,
    core: CorrelatedIpcCore,
    /// Pending critical emissions, keyed by event timestamp. The bool is
    /// `true` on `AuditAck` (durably persisted), `false` on `AuditNack`.
    pending: StdMutex<HashMap<u64, oneshot::Sender<bool>>>,
    /// Strictly-increasing millisecond clock for unique correlation stamps.
    last_ts: AtomicU64,
    /// Recordings sealed by the audit service, for whoever keeps them
    /// ([`Self::take_seals`]). They wait while web starts.
    seals: mpsc::UnboundedSender<SealedRecording>,
    seals_for: StdMutex<Option<mpsc::UnboundedReceiver<SealedRecording>>>,
}

/// What the audit service says of a recording it just described.
#[derive(Debug, Clone)]
pub struct SealedRecording {
    pub session_id: String,
    pub protocol: String,
    pub files: Vec<shared::messages::SealedFile>,
}

impl AuditClient {
    /// Create a client over the supervisor-provided `Web -> Audit` pipe and
    /// spawn the background writer task.
    pub fn new(read_fd: RawFd, write_fd: RawFd) -> io::Result<Arc<Self>> {
        let core = CorrelatedIpcCore::from_fds(read_fd, write_fd)?;
        let (tx, mut rx) = mpsc::channel::<Message>(EMIT_QUEUE_DEPTH);
        let (seals, seals_for) = mpsc::unbounded_channel();

        // Background writer: the ONLY task that writes to the pipe, so frames
        // never interleave regardless of how many handlers emit concurrently.
        let writer_channel = core.channel_arc();
        tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                if let Err(e) = writer_channel.send(&msg) {
                    error!(error = %e, "audit: failed to write event to pipe");
                }
            }
            debug!("audit writer task stopped (queue closed)");
        });

        Ok(Arc::new(Self {
            tx,
            core,
            pending: StdMutex::new(HashMap::new()),
            last_ts: AtomicU64::new(0),
            seals,
            seals_for: StdMutex::new(Some(seals_for)),
        }))
    }

    /// The recordings the audit service seals, from the first one on. Given
    /// once.
    pub fn take_seals(&self) -> Option<mpsc::UnboundedReceiver<SealedRecording>> {
        let mut seals = self.seals_for.lock().unwrap_or_else(|e| e.into_inner());
        seals.take()
    }

    /// Allocate a strictly-increasing millisecond timestamp.
    fn next_timestamp(&self) -> u64 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        // The atomic gives back the value before: this line's own time is the
        // one it wrote. Given the one before, two lines could share it, and
        // one would take the answer of the other.
        let next = |prev: u64| now.max(prev + 1);
        let prev = self
            .last_ts
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |prev| Some(next(prev)));
        next(prev.unwrap_or_else(|same| same))
    }

    fn build_message(&self, ts: u64, event: &AuditEvent) -> Message {
        Message::AuditEvent {
            timestamp: ts,
            event_type: event.event_type,
            user_id: event.user_id.clone(),
            session_id: event.session_id.clone(),
            source_ip: event.source_ip,
            details: event.details.clone(),
        }
    }

    /// Fire-and-forget emission. Never blocks the caller; drops (with an
    /// `error!`) if the bounded queue is saturated.
    pub fn emit(&self, event: AuditEvent) {
        let ts = self.next_timestamp();
        let msg = self.build_message(ts, &event);
        match self.tx.try_send(msg) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                error!(
                    event_type = ?event.event_type,
                    "audit: emit queue full; event DROPPED (audit service wedged?)"
                );
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                error!(
                    event_type = ?event.event_type,
                    "audit: emit channel closed; event DROPPED"
                );
            }
        }
    }

    /// Emit a security-critical event and await its durable `AuditAck`.
    ///
    /// Returns `Ok(())` only once the audit service has hash-chained the event
    /// to disk. An `AuditNack`, a 5 s timeout, or a transport failure is an
    /// error (the caller decides whether to fail the operation closed).
    ///
    /// Uses INV-CORR-1 PendingGuard + timestamp key (request_with_key
    /// semantics). The write still goes through the mpsc writer so it does
    /// not race other emits on the pipe.
    pub async fn emit_critical(&self, event: AuditEvent) -> Result<(), String> {
        self.send_and_wait(event, None)
            .await
            .map_err(|e| e.to_string())
    }

    /// [`Self::emit_critical`] for MCP, saying whether a line that was not
    /// confirmed may be written all the same
    /// ([`Unconfirmed::may_be_written`]). The 5 s cover the wait for a place
    /// in the queue too.
    pub async fn emit_confirmed(&self, event: AuditEvent) -> Result<(), Unconfirmed> {
        let deadline = tokio::time::Instant::now() + crate::waits::wait(CRITICAL_ACK_TIMEOUT);
        self.send_and_wait(event, Some(deadline)).await
    }

    /// `deadline`: of the whole; `None`: the answer has 5 s once the line is
    /// in the queue.
    async fn send_and_wait(
        &self,
        event: AuditEvent,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<(), Unconfirmed> {
        let ts = self.next_timestamp();
        let msg = self.build_message(ts, &event);

        let (ack_tx, ack_rx) = oneshot::channel();
        let _guard = CorrelatedIpcCore::insert_pending(&self.pending, ts, ack_tx);

        let queued = match deadline {
            Some(at) => tokio::time::timeout_at(at, self.tx.send(msg))
                .await
                .map_err(|_| Unconfirmed::QueueFull)?,
            None => self.tx.send(msg).await,
        };
        queued.map_err(|e| Unconfirmed::Closed(e.to_string()))?;

        let answered_by = deadline.unwrap_or_else(|| {
            tokio::time::Instant::now() + crate::waits::wait(CRITICAL_ACK_TIMEOUT)
        });
        match tokio::time::timeout_at(answered_by, ack_rx).await {
            Ok(Ok(true)) => Ok(()),
            Ok(Ok(false)) => Err(Unconfirmed::Refused),
            Ok(Err(_)) => Err(Unconfirmed::Dropped),
            Err(_) => Err(Unconfirmed::Late),
        }
    }

    /// Drain ack/nack replies from the audit service. Run in a background task.
    pub async fn process_incoming(&self) -> Result<(), String> {
        self.core
            .process_loop(|msg| {
                self.handle_message(msg);
                async {}
            })
            .await
            .map_err(|e| e.to_string())
    }

    fn handle_message(&self, msg: Message) {
        match msg {
            Message::AuditAck { timestamp } => {
                // No pending entry => fire-and-forget emit; nothing to do.
                let _ = CorrelatedIpcCore::deliver(&self.pending, timestamp, true);
            }
            Message::AuditNack { timestamp, error } => {
                warn!(timestamp, %error, "audit: event NACKed by audit service");
                let _ = CorrelatedIpcCore::deliver(&self.pending, timestamp, false);
            }
            Message::RecordingSealed {
                session_id,
                protocol,
                files,
            } => {
                let _ = self.seals.send(SealedRecording {
                    session_id,
                    protocol,
                    files,
                });
            }
            other => debug!(msg = ?other, "audit: ignoring unexpected reply"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared::ipc::IpcChannel;

    /// Build a client over one end of a pipe pair, returning the audit-side
    /// channel (the "mock audit service") for the test to drive. The web-side
    /// fds are transferred into the client via `forget` to avoid a double
    /// close.
    fn client_with_mock() -> (Arc<AuditClient>, IpcChannel) {
        let (web_side, audit_side) = IpcChannel::pair().unwrap();
        let r = web_side.read_fd();
        let w = web_side.write_fd();
        std::mem::forget(web_side);
        let client = AuditClient::new(r, w).unwrap();
        (client, audit_side)
    }

    /// Attack: many lines in the same millisecond. Two never share a time, by
    /// which their answers are told apart, and the first one is today's.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn battle_no_two_lines_share_a_time() {
        let (web, _mock) = IpcChannel::pair().unwrap();
        let client = AuditClient::new(web.read_fd(), web.write_fd()).unwrap();
        std::mem::forget(web);
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let given: Vec<u64> = std::thread::scope(|s| {
            let threads: Vec<_> = (0..8)
                .map(|_| {
                    s.spawn(|| {
                        (0..500)
                            .map(|_| client.next_timestamp())
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            threads
                .into_iter()
                .flat_map(|t| t.join().unwrap())
                .collect()
        });
        assert!(given.iter().all(|at| *at >= before), "the time before");
        let mut unique = given.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), given.len());
    }

    #[tokio::test]
    async fn next_timestamp_is_strictly_increasing() {
        let (client, _mock) = client_with_mock();
        let a = client.next_timestamp();
        let b = client.next_timestamp();
        let c = client.next_timestamp();
        assert!(a < b && b < c, "timestamps must be unique + increasing");
    }

    #[tokio::test]
    async fn emit_enqueues_event_for_the_writer() {
        let (client, mock) = client_with_mock();
        client.emit(AuditEvent::new(AuditEventType::AuthSuccess, "{}").user("alice"));

        // The background writer flushes it to the pipe; the mock reads it.
        let msg = tokio::task::spawn_blocking(move || mock.recv())
            .await
            .unwrap()
            .unwrap();
        match msg {
            Message::AuditEvent {
                event_type,
                user_id,
                ..
            } => {
                assert!(matches!(event_type, AuditEventType::AuthSuccess));
                assert_eq!(user_id.as_deref(), Some("alice"));
            }
            other => panic!("expected AuditEvent, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn emit_critical_resolves_on_ack() {
        let (client, mock) = client_with_mock();
        let reader = Arc::clone(&client);
        tokio::spawn(async move {
            let _ = reader.process_incoming().await;
        });

        // Mock audit service: read the event, reply with a durable ack.
        let mock_task = tokio::task::spawn_blocking(move || {
            let msg = mock.recv().unwrap();
            if let Message::AuditEvent { timestamp, .. } = msg {
                mock.send(&Message::AuditAck { timestamp }).unwrap();
            } else {
                panic!("expected AuditEvent");
            }
        });

        let res = client
            .emit_critical(AuditEvent::new(AuditEventType::AuthFailure, "{}"))
            .await;
        mock_task.await.unwrap();
        assert!(res.is_ok(), "critical emit must succeed on ack: {res:?}");
    }

    #[tokio::test]
    async fn emit_critical_errors_on_nack() {
        let (client, mock) = client_with_mock();
        let reader = Arc::clone(&client);
        tokio::spawn(async move {
            let _ = reader.process_incoming().await;
        });

        let mock_task = tokio::task::spawn_blocking(move || {
            let msg = mock.recv().unwrap();
            if let Message::AuditEvent { timestamp, .. } = msg {
                mock.send(&Message::AuditNack {
                    timestamp,
                    error: "disk full".to_string(),
                })
                .unwrap();
            }
        });

        let res = client
            .emit_critical(AuditEvent::new(AuditEventType::AuthFailure, "{}"))
            .await;
        mock_task.await.unwrap();
        assert!(res.is_err(), "critical emit must fail on nack");
    }

    /// The answer of a line sent can no longer come (its wait was dropped):
    /// the line may be in the log, so its correction follows.
    #[tokio::test]
    async fn a_line_whose_wait_is_dropped_may_be_written() {
        let (client, mock) = client_with_mock();
        let waiting = Arc::clone(&client);
        let sent = tokio::spawn(async move {
            waiting
                .emit_confirmed(AuditEvent::new(AuditEventType::AccessDenied, "{}"))
                .await
        });
        tokio::task::spawn_blocking(move || mock.recv().unwrap())
            .await
            .unwrap();
        client.pending.lock().unwrap().clear();
        let got = sent.await.unwrap();
        assert_eq!(got, Err(Unconfirmed::Dropped));
        assert!(got.unwrap_err().may_be_written());
    }

    /// A queue with no place left: an MCP line gives up after 5 s in all; any
    /// other critical line waits for its place, as it always did.
    #[tokio::test(start_paused = true)]
    async fn limit_only_an_mcp_line_gives_up_on_a_full_queue() {
        let (client, _mock) = client_with_mock();
        let (tx, mut held) = mpsc::channel(1);
        let line = || AuditEvent::new(AuditEventType::AccessDenied, "{}");
        let full = AuditClient {
            tx,
            core: Arc::try_unwrap(client).ok().unwrap().core,
            pending: StdMutex::new(HashMap::new()),
            last_ts: AtomicU64::new(0),
            seals: mpsc::unbounded_channel().0,
            seals_for: StdMutex::new(None),
        };
        full.emit(line());
        assert_eq!(
            full.emit_confirmed(line()).await,
            Err(Unconfirmed::QueueFull)
        );
        let other = full.emit_critical(line());
        tokio::pin!(other);
        let waited = tokio::time::timeout(CRITICAL_ACK_TIMEOUT * 10, &mut other).await;
        assert!(waited.is_err(), "still waiting for its place");
        held.recv().await.unwrap();
        assert_eq!(other.await, Err(Unconfirmed::Late.to_string()));
    }
}
