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

//! IACS-style re-broker: when the hop-1 upstream TCP dies, the proxy
//! asks the supervisor for a new FD (same session token / host / port).
//! No free `connect()`. One retry of the HTTP POST.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::time::Instant;

use shared::messages::{Message, Service};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::fd_passing::{PendingConnections, claim_pending_wait, owned_fd_to_tcp_stream};

/// Re-brokers one visit may ask for per minute: a server that closes its
/// connection after every answer needs one per call. A dead server is
/// slowed down by the wait after each failure.
pub const REBROKERS_PER_MINUTE: usize = 50;
/// Longest wait after failed re-brokers before the next one.
pub const REBROKER_MAX_BACKOFF: Duration = Duration::from_secs(30);

/// Re-broker history of one visit.
#[derive(Default)]
struct Budget {
    in_flight: bool,
    recent: VecDeque<Instant>,
    failures: u32,
    next_allowed: Option<Instant>,
}

pub struct McpUpstreamRebroker {
    pub supervisor_tx: mpsc::UnboundedSender<Message>,
    pub pending: PendingConnections,
    pub next_request_id: AtomicU64,
    pub fd_wait: Duration,
    budgets: Mutex<HashMap<String, Budget>>,
}

impl McpUpstreamRebroker {
    pub fn new(supervisor_tx: mpsc::UnboundedSender<Message>, pending: PendingConnections) -> Self {
        Self {
            supervisor_tx,
            pending,
            next_request_id: AtomicU64::new(1),
            fd_wait: Duration::from_secs(5),
            budgets: Mutex::new(HashMap::new()),
        }
    }

    /// One re-broker at a time per visit, at most
    /// [`REBROKERS_PER_MINUTE`], and a growing wait after failures: a dead
    /// upstream cannot turn agent calls into a storm of supervisor connects.
    fn take_budget(&self, session_id: &str, now: Instant) -> io::Result<()> {
        let mut map = self.budgets.lock().unwrap_or_else(|p| p.into_inner());
        map.retain(|_, b| {
            b.recent
                .retain(|t| now.duration_since(*t) < Duration::from_secs(60));
            b.in_flight || !b.recent.is_empty() || b.next_allowed.is_some_and(|t| t > now)
        });
        let b = map.entry(session_id.to_string()).or_default();
        if b.in_flight {
            return Err(io::Error::other(
                "another connection to the MCP server is being opened; retry in a moment",
            ));
        }
        if let Some(at) = b.next_allowed.filter(|t| now < *t) {
            return Err(io::Error::other(format!(
                "the MCP server did not answer a moment ago; retry in {} s",
                at.duration_since(now).as_secs() + 1
            )));
        }
        if b.recent.len() >= REBROKERS_PER_MINUTE {
            return Err(io::Error::other(format!(
                "the MCP server needed more than {REBROKERS_PER_MINUTE} new connections in a minute, the most Vauban opens for one session; retry in a minute"
            )));
        }
        b.in_flight = true;
        b.recent.push_back(now);
        Ok(())
    }

    fn settle_budget(&self, session_id: &str, ok: bool, now: Instant) {
        let mut map = self.budgets.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(b) = map.get_mut(session_id) {
            b.in_flight = false;
            if ok {
                b.failures = 0;
                b.next_allowed = None;
            } else {
                b.failures = b.failures.saturating_add(1);
                let wait = Duration::from_secs(1u64 << b.failures.min(5));
                b.next_allowed = Some(now + wait.min(REBROKER_MAX_BACKOFF));
            }
        }
    }

    /// Same token as hop 1. Supervisor replay is bypassed for ProxyMcp.
    pub async fn open(
        &self,
        session_id: &str,
        host: &str,
        port: u16,
        session_token: &[u8],
    ) -> io::Result<TcpStream> {
        if host.is_empty() || port == 0 || session_token.is_empty() {
            return Err(io::Error::other(
                "mcp rebroker: missing host/port/session_token",
            ));
        }
        self.take_budget(session_id, Instant::now())?;
        let slot = Slot {
            rebroker: self,
            session_id,
        };
        let out = self.open_once(session_id, host, port, session_token).await;
        slot.settle(out.is_ok());
        out
    }

    async fn open_once(
        &self,
        session_id: &str,
        host: &str,
        port: u16,
        session_token: &[u8],
    ) -> io::Result<TcpStream> {
        // A connection already waiting for this visit belongs to an
        // earlier re-broker that was given up: it may be old, and the
        // server may have closed it since. It is closed, never reused.
        if self.pending.lock().await.remove(session_id).is_some() {
            warn!(session_id = %session_id, "mcp rebroker: stale brokered FD closed");
        }
        let request_id = self.next_request_id.fetch_add(1, Ordering::SeqCst);
        let req = Message::TcpConnectRequest {
            request_id,
            session_id: session_id.to_string(),
            host: host.to_string(),
            port,
            target_service: Service::ProxyMcp,
            session_token: session_token.to_vec(),
        };
        self.supervisor_tx
            .send(req)
            .map_err(|e| io::Error::other(format!("mcp rebroker supervisor_tx: {e}")))?;
        info!(
            session_id = %session_id,
            host = %host,
            port,
            "mcp rebroker: TcpConnectRequest (IACS-style multi-use)"
        );
        match claim_pending_wait(&self.pending, session_id, self.fd_wait).await {
            Some(fd) => owned_fd_to_tcp_stream(fd),
            None => {
                warn!(
                    session_id = %session_id,
                    "mcp rebroker: timed out waiting for brokered FD"
                );
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the MCP server cannot be reached; it may be stopped or restarting",
                ))
            }
        }
    }
}

/// The re-broker slot of one visit while a re-broker runs. Settled when
/// the re-broker ends; if the future is dropped first (agent gone, relay
/// timeout), it counts as a failure, so the visit is never left
/// "already in progress".
struct Slot<'a> {
    rebroker: &'a McpUpstreamRebroker,
    session_id: &'a str,
}

impl Slot<'_> {
    fn settle(self, ok: bool) {
        self.rebroker
            .settle_budget(self.session_id, ok, Instant::now());
        std::mem::forget(self);
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.rebroker
            .settle_budget(self.session_id, false, Instant::now());
    }
}

#[cfg(test)]
#[path = "upstream_rebroker_tests.rs"]
mod tests;
