//! Connections to MCP servers, made beside the supervisor's loop.
//!
//! The loop also answers the heartbeats, the recording leases and the
//! connections of every other proxy. The name resolution and the TCP connect
//! of an MCP server, which may be slow or silent, are made in a thread of
//! their own; the loop only hands the socket over. A few at a time:
//! [`MAX_CONNECTS`] in all, [`MAX_CONNECTS_PER_SERVER`] to one server, so one
//! silent server does not hold every place.

use crate::tcp_resolve::{self, AddrDecision};
use crate::{ChildState, McpConnectBudget};
use shared::ipc::send_fd_now;
use shared::messages::Message;
use std::collections::{HashMap, VecDeque};
use std::net::{SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tracing::{debug, error, info, warn};

/// Connections being opened at once.
pub const MAX_CONNECTS: usize = 64;
/// Of these, to one `(host, port)`.
pub const MAX_CONNECTS_PER_SERVER: usize = 16;

/// What an open reads back while the MCP proxy is stopped: nobody would take
/// the connection.
pub const PROXY_STOPPED: &str = "The MCP proxy is not running";

/// What a request past one of these limits reads back.
pub const CONNECTS_BUSY: &str = "Too many MCP connections are being opened; try again";

/// A connection the token, the budget and the owner table allowed.
pub struct Asked {
    pub request_id: u64,
    pub session_id: String,
    pub host: String,
    pub port: u16,
    /// Who reads the answer, and its process when it asked.
    pub requester: String,
    pub requester_pid: i32,
    /// The MCP proxy that gets the socket, when it was asked for.
    pub proxy_pid: i32,
}

struct Done {
    asked: Asked,
    began: Instant,
    result: Result<(TcpStream, SocketAddr), String>,
}

struct Inner {
    under_way: Mutex<HashMap<(String, u16), usize>>,
    done_tx: Sender<Done>,
    done_rx: Mutex<Receiver<Done>>,
    /// Finished connections the loop has not handed over yet.
    ready: Mutex<VecDeque<Done>>,
}

/// The connections being opened, shared by the loop and their threads.
#[derive(Clone)]
pub struct McpConnects(Arc<Inner>);

impl std::fmt::Debug for McpConnects {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("McpConnects")
            .field(&self.under_way())
            .finish()
    }
}

impl Default for McpConnects {
    fn default() -> Self {
        let (done_tx, done_rx) = channel();
        Self(Arc::new(Inner {
            under_way: Mutex::default(),
            done_tx,
            done_rx: Mutex::new(done_rx),
            ready: Mutex::default(),
        }))
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One place taken, given back when dropped.
struct Place {
    connects: McpConnects,
    server: (String, u16),
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut g = lock(&self.connects.0.under_way);
        if let Some(n) = g.get_mut(&self.server) {
            *n -= 1;
            if *n == 0 {
                g.remove(&self.server);
            }
        }
    }
}

impl McpConnects {
    pub fn under_way(&self) -> usize {
        lock(&self.0.under_way).values().sum()
    }

    fn take_place(&self, server: (String, u16)) -> Option<Place> {
        let mut g = lock(&self.0.under_way);
        if g.values().sum::<usize>() >= MAX_CONNECTS
            || g.get(&server)
                .is_some_and(|n| *n >= MAX_CONNECTS_PER_SERVER)
        {
            return None;
        }
        *g.entry(server.clone()).or_default() += 1;
        Some(Place {
            connects: self.clone(),
            server,
        })
    }

    /// Open the connection `asked` for in a thread of its own, within
    /// `whole` for all its addresses, those `refused` left out. `Err`: it
    /// was not started, and why.
    pub fn start(
        &self,
        asked: Asked,
        whole: Duration,
        refused: impl Fn(SocketAddr) -> bool + Send + 'static,
    ) -> Result<(), &'static str> {
        let Some(place) = self.take_place((asked.host.clone(), asked.port)) else {
            return Err(CONNECTS_BUSY);
        };
        let done_tx = self.0.done_tx.clone();
        std::thread::Builder::new()
            .name("mcp-connect".into())
            .spawn(move || {
                // Given back after the result is queued: no place free means
                // no result still to come.
                let _place = place;
                let began = Instant::now();
                let result = open(&asked, whole, refused);
                let _ = done_tx.send(Done {
                    asked,
                    began,
                    result,
                });
            })
            .map(drop)
            .map_err(|e| {
                error!(error = %e, "mcp-connect thread not started");
                CONNECTS_BUSY
            })
    }

    /// The loop's pause: `pause`, or less when a connection is ready.
    pub fn wait(&self, pause: Duration) {
        if let Ok(done) = lock(&self.0.done_rx).recv_timeout(pause) {
            lock(&self.0.ready).push_back(done);
        }
    }

    fn take(&self) -> Vec<Done> {
        let mut done: Vec<Done> = lock(&self.0.ready).drain(..).collect();
        done.extend(lock(&self.0.done_rx).try_iter());
        done
    }

    /// Hand over the connections that are ready, and say which failed.
    pub(crate) fn finish(
        &self,
        children: &HashMap<String, ChildState>,
        budget: &Mutex<McpConnectBudget>,
    ) {
        for done in self.take() {
            hand_over(done, children, budget);
        }
    }

    /// [`Self::finish`] until nothing is under way.
    #[cfg(test)]
    pub(crate) fn settle(&self, children: &HashMap<String, ChildState>) {
        while self.under_way() > 0 {
            self.wait(Duration::from_millis(5));
        }
        self.finish(children, crate::mcp_connect_budget());
    }
}

fn open(
    asked: &Asked,
    whole: Duration,
    refused: impl Fn(SocketAddr) -> bool,
) -> Result<(TcpStream, SocketAddr), String> {
    let addrs = tcp_resolve::resolve_tcp_targets(&asked.host, asked.port)
        .map_err(|e| format!("DNS resolution failed for {}: {e}", asked.host))?;
    tcp_resolve::connect_within(&addrs, whole, |addr| {
        if !refused(addr) {
            return AddrDecision::Accept;
        }
        warn!(
            session_id = %asked.session_id,
            requested_host = %asked.host,
            requested_port = asked.port,
            target_resolved_ip = %addr.ip(),
            "mcp anti-SSRF: refused an address of the bastion or of a cloud service"
        );
        AddrDecision::Skip("Access denied".into())
    })
    .map_err(|e| {
        if e.is_access_denied() {
            "Access denied".into()
        } else {
            e.broker_message()
        }
    })
}

/// The socket to the MCP proxy, then the word that it is there; the
/// requester is told too when it is another service.
fn hand_over(done: Done, children: &HashMap<String, ChildState>, budget: &Mutex<McpConnectBudget>) {
    let Done {
        asked,
        began,
        result,
    } = done;
    let same = |key: &str, pid: i32| children.get(key).filter(|c| c.pid == pid && pid > 0);
    let (Some(requester), Some(proxy)) = (
        same(&asked.requester, asked.requester_pid),
        same("proxy_mcp", asked.proxy_pid),
    ) else {
        // The visit it was for ended with the process that held it.
        info!(session_id = %asked.session_id, "MCP connection dropped: its service restarted meanwhile");
        return;
    };
    let answer = |success: bool, error: Option<String>| Message::TcpConnectResponse {
        request_id: asked.request_id,
        session_id: asked.session_id.clone(),
        success,
        error,
    };
    let refuse = |why: String| {
        warn!(session_id = %asked.session_id, "{why}");
        if let Err(e) = requester.channel.send(&answer(false, Some(why))) {
            error!(
                "Failed to send TcpConnectResponse to {}: {e}",
                asked.requester
            );
        }
    };
    let (stream, addr) = match result {
        Ok(opened) => opened,
        Err(why) => return refuse(why),
    };
    // A poisoned lock leaves the connect counted as a failed one.
    if let Ok(mut budget) = budget.lock() {
        budget.reached(&asked.session_id);
    }
    let Some(fd_socket) = &proxy.fd_passing_socket else {
        return refuse("FD passing not available for target service".into());
    };
    // The socket first: the proxy looks for it as soon as it reads the word.
    // Never waited for: this is the loop of every service, and a proxy that
    // hangs takes no more of them.
    if let Err(e) = send_fd_now(fd_socket.as_raw_fd(), stream.as_raw_fd()) {
        return refuse(format!("Failed to pass connection to proxy: {e}"));
    }
    if let Err(e) = proxy.channel.send(&answer(true, None)) {
        return refuse(format!("Failed to notify proxy: {e}"));
    }
    if asked.requester != "proxy_mcp"
        && let Err(e) = requester.channel.send(&answer(true, None))
    {
        error!(
            "Failed to send TcpConnectResponse to {}: {e}",
            asked.requester
        );
    }
    debug!(session_id = %asked.session_id, %addr, "MCP connection handed over");
    let latency_us = began.elapsed().as_micros() as u64;
    info!(
        target_service = ?shared::messages::Service::ProxyMcp,
        host = %asked.host,
        port = asked.port,
        latency_us,
        "broker tcp connect complete"
    );
    crate::linger_brokered_stream(stream);
}
