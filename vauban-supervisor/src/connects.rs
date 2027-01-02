//! Connections made for the other services, beside the supervisor's loop.
//!
//! The loop also answers the heartbeats, the recording leases and the
//! requests of every service. The name resolution and the TCP connect of a
//! target, which may be slow or silent, are made in a thread of their own; the
//! loop only hands the socket over. A few at a time for each service that gets
//! the sockets: [`MAX_CONNECTS`] in all, [`MAX_CONNECTS_PER_SERVER`] to one
//! server, so one silent server does not hold every place, nor one protocol
//! those of the others.
//!
//! The system's resolver takes no time limit and may keep its caller for half
//! a minute. It runs in a thread apart ([`Lookups`]): a connection waits for
//! it within its own time, then gives its place back, and the connections that
//! ask for one name share one lookup. A silent DNS server holds one thread a
//! name, never the places of the other servers.

use crate::tcp_resolve::{self, AddrDecision};
use crate::{ChildState, McpConnectBudget};
use shared::messages::Message;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tracing::{debug, error, info, warn};

/// Connections being opened at once for one service.
pub const MAX_CONNECTS: usize = 64;
/// Of these, to one `(host, port)`.
pub const MAX_CONNECTS_PER_SERVER: usize = 16;

/// Names being resolved at once for one service. One stays until the system answers, also when
/// nobody waits for it any more.
pub const MAX_LOOKUPS: usize = 32;

/// What a request reads back while the service that would get the socket is
/// stopped: nobody would take it.
pub const PROXY_STOPPED: &str = "The proxy is not running";

/// What a request past one of these limits reads back.
pub const CONNECTS_BUSY: &str = "Too many connections are being opened; try again";

/// A connection the token, the budget and the owner table allowed.
pub struct Asked {
    pub request_id: u64,
    pub session_id: String,
    pub host: String,
    pub port: u16,
    /// Who reads the answer, and its process when it asked.
    pub requester: String,
    pub requester_pid: i32,
    /// The service that gets the socket, and its process when it was asked for.
    pub target: &'static str,
    pub target_pid: i32,
    pub answer: Answer,
}

/// The message that says a socket is there, or why not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Tcp,
    /// A lease of vauban-proxy-rdp: it asks and gets the socket.
    Kdc,
}

struct Done {
    asked: Asked,
    began: Instant,
    result: Result<(TcpStream, SocketAddr), String>,
}

type Found = Result<Vec<SocketAddr>, String>;
type Resolver = dyn Fn(&str, u16) -> std::io::Result<Vec<SocketAddr>> + Send + Sync;

type Waiting = HashMap<(&'static str, String), Vec<Sender<Found>>>;

/// The names being resolved, and who waits for each.
#[derive(Clone)]
struct Lookups {
    /// By the service they are for, and by name.
    waiting: Arc<Mutex<Waiting>>,
    resolver: Arc<Resolver>,
}

impl Lookups {
    /// The addresses of `host` for `target`, waited for `within` at most. The
    /// lookup goes on after that, and the next connection to `host` joins it.
    fn find(&self, target: &'static str, host: &str, port: u16, within: Duration) -> Found {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let name = (target, host.to_ascii_lowercase());
        let (tx, found) = channel();
        let first = {
            let mut waiting = lock(&self.waiting);
            if let Some(others) = waiting.get_mut(&name) {
                others.push(tx);
                false
            } else if waiting.keys().filter(|(t, _)| *t == target).count() >= MAX_LOOKUPS {
                return Err(CONNECTS_BUSY.into());
            } else {
                waiting.insert(name.clone(), vec![tx]);
                true
            }
        };
        if first {
            let (lookups, asked) = (self.clone(), name.clone());
            let started = std::thread::Builder::new()
                .name("broker-lookup".into())
                .spawn(move || {
                    let host = &asked.1;
                    let found = (lookups.resolver)(host, port)
                        .map_err(|e| format!("DNS resolution failed for {host}: {e}"));
                    let waiters = lock(&lookups.waiting).remove(&asked);
                    for waiter in waiters.into_iter().flatten() {
                        let _ = waiter.send(found.clone());
                    }
                });
            if let Err(e) = started {
                error!(error = %e, "broker-lookup thread not started");
                lock(&self.waiting).remove(&name);
                return Err(CONNECTS_BUSY.into());
            }
        }
        let mut addrs = found.recv_timeout(within).unwrap_or_else(|_| {
            Err(format!(
                "DNS resolution failed for {host}: no answer within {} s",
                within.as_secs()
            ))
        })?;
        // The others asked for the same name, maybe on another port.
        addrs.iter_mut().for_each(|a| a.set_port(port));
        Ok(addrs)
    }
}

/// A server, for the service that is to talk to it.
type Server = (&'static str, String, u16);

struct Inner {
    lookups: Lookups,
    under_way: Mutex<HashMap<Server, usize>>,
    done_tx: Sender<Done>,
    done_rx: Mutex<Receiver<Done>>,
    /// Finished connections the loop has not handed over yet.
    ready: Mutex<VecDeque<Done>>,
}

/// The connections being opened, shared by the loop and their threads.
#[derive(Clone)]
pub struct Connects(Arc<Inner>);

impl std::fmt::Debug for Connects {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Connects").field(&self.under_way()).finish()
    }
}

impl Default for Connects {
    fn default() -> Self {
        Self::resolving_with(tcp_resolve::resolve_tcp_targets)
    }
}

impl Connects {
    /// Connections whose names `resolver` resolves.
    pub(crate) fn resolving_with(
        resolver: impl Fn(&str, u16) -> std::io::Result<Vec<SocketAddr>> + Send + Sync + 'static,
    ) -> Self {
        let (done_tx, done_rx) = channel();
        Self(Arc::new(Inner {
            lookups: Lookups {
                waiting: Arc::default(),
                resolver: Arc::new(resolver),
            },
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
pub struct Place {
    connects: Connects,
    server: Server,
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

impl Connects {
    pub fn under_way(&self) -> usize {
        lock(&self.0.under_way).values().sum()
    }

    /// A place for a connection of `target` to a server; `None` when it has
    /// too many under way. Taken before a token that serves once is spent: a
    /// request refused for want of a place can be made again.
    pub fn place(&self, target: &'static str, host: &str, port: u16) -> Option<Place> {
        let server = (target, host.to_ascii_lowercase(), port);
        let mut g = lock(&self.0.under_way);
        let of_target = g.iter().filter(|((t, _, _), _)| *t == target);
        if of_target.map(|(_, n)| n).sum::<usize>() >= MAX_CONNECTS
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

    /// [`Self::start`], with the place it takes.
    #[cfg(test)]
    pub(crate) fn start_now(
        &self,
        asked: Asked,
        whole: Duration,
        refused: impl Fn(SocketAddr) -> bool + Send + 'static,
    ) -> Result<(), &'static str> {
        let place = self.place(asked.target, &asked.host, asked.port);
        self.start(place.ok_or(CONNECTS_BUSY)?, asked, whole, refused)
    }

    /// Names being resolved now.
    #[cfg(test)]
    pub(crate) fn lookups(&self) -> usize {
        lock(&self.0.lookups.waiting).len()
    }

    /// Open the connection `asked` for in a thread of its own, within
    /// `whole` for its name and all its addresses, those `refused` left out.
    /// `Err`: it was not started, and why.
    pub fn start(
        &self,
        place: Place,
        asked: Asked,
        whole: Duration,
        refused: impl Fn(SocketAddr) -> bool + Send + 'static,
    ) -> Result<(), &'static str> {
        self.run(place, asked, move |lookups, asked| {
            open(lookups, asked, whole, refused)
        })
    }

    /// Lease a connection to the first KDC that answers, in order, within
    /// `budget`. The hosts are those of the supervisor's own table.
    pub fn start_kdc(
        &self,
        place: Place,
        asked: Asked,
        endpoints: Vec<(String, u16)>,
        budget: Duration,
    ) -> Result<(), &'static str> {
        self.run(place, asked, move |lookups, asked| {
            let find = |host: &str, port, within| lookups.find("kdc", host, port, within);
            let found = crate::kdc_broker::connect_first_kdc(&endpoints, budget, find)?;
            if found.endpoint_index > 0 {
                warn!(
                    session_id = %asked.session_id,
                    realm = %asked.host,
                    kdc = %found.addr,
                    skipped = found.endpoint_index,
                    "Kerberos KDC failover: earlier KDC hosts did not answer"
                );
            }
            Ok((found.stream, found.addr))
        })
    }

    fn run(
        &self,
        place: Place,
        asked: Asked,
        work: impl FnOnce(&Lookups, &Asked) -> Result<(TcpStream, SocketAddr), String> + Send + 'static,
    ) -> Result<(), &'static str> {
        let done_tx = self.0.done_tx.clone();
        std::thread::Builder::new()
            .name("broker-connect".into())
            .spawn(move || {
                // Given back after the result is queued: no place free means
                // no result still to come.
                let place = place;
                let began = Instant::now();
                let result = work(&place.connects.0.lookups, &asked);
                let _ = done_tx.send(Done {
                    asked,
                    began,
                    result,
                });
                drop(place);
            })
            .map(drop)
            .map_err(|e| {
                error!(error = %e, "broker-connect thread not started");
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
    lookups: &Lookups,
    asked: &Asked,
    whole: Duration,
    refused: impl Fn(SocketAddr) -> bool,
) -> Result<(TcpStream, SocketAddr), String> {
    let began = Instant::now();
    let addrs = lookups.find(asked.target, &asked.host, asked.port, whole)?;
    let left = whole.saturating_sub(began.elapsed());
    tcp_resolve::connect_within(&addrs, left, |addr| {
        if !refused(addr) {
            return AddrDecision::Accept;
        }
        warn!(
            session_id = %asked.session_id,
            target = asked.target,
            requested_host = %asked.host,
            requested_port = asked.port,
            target_resolved_ip = %addr.ip(),
            "anti-SSRF: refused an address of the bastion or of a cloud service"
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

/// The socket to the service it is for, then the word that it is there; the
/// requester is told too when it is another service.
fn hand_over(done: Done, children: &HashMap<String, ChildState>, budget: &Mutex<McpConnectBudget>) {
    let Done {
        asked,
        began,
        result,
    } = done;
    let same = |key: &str, pid: i32| children.get(key).filter(|c| c.pid == pid && pid > 0);
    let (Some(requester), Some(target)) = (
        same(&asked.requester, asked.requester_pid),
        same(asked.target, asked.target_pid),
    ) else {
        // The session it was for ended with the process that held it.
        info!(session_id = %asked.session_id, "connection dropped: its service restarted meanwhile");
        return;
    };
    let answer = |success: bool, error: Option<String>| match asked.answer {
        Answer::Tcp => Message::TcpConnectResponse {
            request_id: asked.request_id,
            session_id: asked.session_id.clone(),
            success,
            error,
        },
        Answer::Kdc => Message::KerberosKdcResponse {
            request_id: asked.request_id,
            session_id: asked.session_id.clone(),
            success,
            data: shared::messages::SensitiveBytes::default(),
            error: error.map(|why| {
                shared::kerberos::KdcLeaseRefusal::Unreachable.error(&format!(
                    "KDC connect failed for realm {}: {why}",
                    asked.host
                ))
            }),
        },
    };
    let refuse = |why: String| {
        warn!(session_id = %asked.session_id, "{why}");
        if let Err(e) = requester.channel.send(&answer(false, Some(why))) {
            error!(
                "Failed to answer a connection request of {}: {e}",
                asked.requester
            );
        }
    };
    let (stream, addr) = match result {
        Ok(opened) => opened,
        Err(why) => return refuse(why),
    };
    // A poisoned lock leaves the connect counted as a failed one.
    if asked.target == "proxy_mcp"
        && let Ok(mut budget) = budget.lock()
    {
        budget.reached(&asked.session_id);
    }
    if let Err(why) = crate::answer_with_fd(
        target,
        stream.as_raw_fd(),
        asked.request_id,
        &answer(true, None),
    ) {
        return refuse(why);
    }
    // Who gets the socket for itself was told with it: a second word would
    // have it look for a second socket.
    if asked.requester != asked.target
        && let Err(e) = requester.channel.send(&answer(true, None))
    {
        error!(
            "Failed to answer a connection request of {}: {e}",
            asked.requester
        );
    }
    debug!(session_id = %asked.session_id, %addr, "connection handed over");
    let latency_us = began.elapsed().as_micros() as u64;
    info!(
        target_service = asked.target,
        host = %asked.host,
        port = asked.port,
        latency_us,
        "broker tcp connect complete"
    );
    crate::linger_brokered_stream(stream);
}
