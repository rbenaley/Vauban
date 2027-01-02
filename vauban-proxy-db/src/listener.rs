//! The sshd of the SQL listener.
//!
//! What it accepts, and nothing else:
//!
//! - a TCP connection from an address a live mandate was issued to;
//! - one password authentication, user name `vauban`, the secret of a
//!   mandate as password.
//!
//! An authenticated connection is a **transport**. It is held within
//! the quota of its mandate, until its deadline, and no longer than
//! the idle time when it carries nothing. Its end is reported to
//! vauban-access, which writes it, and to vauban-web.
//!
//! On a transport the client asks for one channel per SQL connection
//! (`direct-tcpip`). The channel is accepted, then the adapter of the
//! engine says what it is. An ordinary connection is authorized by
//! vauban-access, which checks the rights, the route and the quota
//! again and names the asset; its route is opened; then it is handed
//! to the adapter. A request about a live connection (a client that
//! cancels a statement) is not a connection: it gets an authorization
//! of its own, no session row and no journal of its own, and a line
//! in the journal of the connection it is about. Nothing the client sends chooses a destination: the
//! address it names in the channel request is not read. Every other
//! kind of channel is refused, and so is every channel while no
//! adapter is registered.
//!
//! A SQL connection is not served without its journal. Once its route
//! is open and before the client is answered, the file of the journal
//! is leased from the supervisor and its header is written; a lease
//! or a header that fails refuses the channel. While the connection
//! lives the journal reaches the disk at least once per second; if it
//! can no longer be written the connection is ended. At the end the
//! journal gets its last line and its seal goes to vauban-audit.
//!
//! A SQL connection ends with its client, its engine, its deadline, a
//! termination asked by vauban-web, its transport, or the loss of its
//! journal. Its beginning and its end are reported to vauban-web.
//!
//! Everything this file needs from the rest of the appliance goes
//! through [`Backend`]: the tests replace it with a double.

use std::net::IpAddr;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use russh::keys::PrivateKey;
use russh::server::{
    Auth, ChannelOpenHandle, Config as ServerConfig, Handler, Msg, PublicKeyOffer, Session,
    VerifiedPublicKey,
};
use russh::{Channel, ChannelOpenFailure, Disconnect, MethodKind, MethodSet};
use shared::db_mandate::{SSH_USERNAME, canonical_ip, hash_secret, limits};
use shared::mandate_listener::{
    AddressBook, Admission, Gate, Refusal as TurnedAway, Refusals, Refused, reset_on_close,
};
use shared::messages::{AuditEventType, DbChannelResolution, DbSessionEnd};
use shared::messages::{DbCloseCause, DbMandateAddress, DbTransportResolution, Message};
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::{debug, info, warn};

use crate::engine::{self, Engines, FirstWord, SessionOutcome, Technical, Who};
use crate::journal::{self, Recorder};
use crate::registry::{Closer, Refusal, Registration, Registry};
use crate::route::{BoxedStream, Routes};

/// Identification string sent to anyone who connects. Names neither
/// the library nor a version (same string as the other sshd).
pub const SSH_SERVER_ID: &str = "SSH-2.0-Vauban";

/// What the listener needs from the rest of the appliance.
///
/// Production: vauban-access (resolution, closure) and vauban-web
/// (reports). No method connects a socket.
#[async_trait::async_trait]
pub trait Backend: Send + Sync + 'static {
    /// Turn the hash a client presented into a transport. `None` for
    /// every refusal: the listener is not told why.
    async fn resolve_transport(
        &self,
        secret_hash: [u8; 32],
        peer: IpAddr,
    ) -> Option<DbTransportResolution>;

    /// Record that a transport ended. vauban-access writes the row.
    async fn close_transport(&self, transport_id: &str, cause: DbCloseCause);

    /// Authorize one SQL connection on a transport. `None` for every
    /// refusal. From a `Some` on, a session row exists.
    async fn authorize_channel(&self, transport_id: &str) -> Option<DbChannelResolution>;

    /// Authorize the socket of a cancel request about the live
    /// connection `session_id`. `None` for every refusal. No row is
    /// created.
    async fn authorize_cancel(
        &self,
        transport_id: &str,
        session_id: &str,
    ) -> Option<DbChannelResolution>;

    /// Lease the file of a journal, created for writing, from the
    /// supervisor. `None` when it cannot be had: the connection is
    /// then not served.
    async fn lease_journal(
        &self,
        session_id: &str,
        relative_path: &str,
    ) -> Option<Box<dyn journal::Sink>>;

    /// Send the seal of a journal, or a refusal, to vauban-audit.
    fn seal(&self, message: Message);

    /// Send a report to vauban-web.
    fn report(&self, message: Message);
}

/// Bounds of the listener that come from `[ssh.database]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// Transports one mandate may hold open at once.
    pub max_transports_per_mandate: usize,
    /// How long a transport may stay without carrying anything.
    pub transport_idle: Duration,
}

/// The russh configuration of the listener: password only, the short
/// algorithm list of the other sshd, and room for the `none` probe a
/// real client sends before its password.
pub fn build_server_config(host_key: PrivateKey) -> Arc<ServerConfig> {
    use std::borrow::Cow;
    Arc::new(ServerConfig {
        server_id: russh::SshId::Standard(Cow::Borrowed(SSH_SERVER_ID)),
        preferred: russh::Preferred {
            kex: Cow::Borrowed(&[
                russh::kex::MLKEM768X25519_SHA256,
                russh::kex::CURVE25519,
                russh::kex::EXTENSION_SUPPORT_AS_CLIENT,
                russh::kex::EXTENSION_SUPPORT_AS_SERVER,
                russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
                russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
            ]),
            key: Cow::Borrowed(&[russh::keys::Algorithm::Ed25519]),
            cipher: Cow::Borrowed(&[russh::cipher::AES_256_GCM]),
            mac: Cow::Borrowed(&[russh::mac::HMAC_SHA512_ETM, russh::mac::HMAC_SHA256_ETM]),
            compression: Cow::Borrowed(&[russh::compression::NONE]),
            ..russh::Preferred::default()
        },
        methods: MethodSet::from(&[MethodKind::Password][..]),
        // The `none` probe, then one password. The bound on passwords
        // is `limits::MAX_AUTH_ATTEMPTS`, enforced by the handler.
        max_auth_attempts: limits::MAX_AUTH_REQUESTS,
        auth_rejection_time: Duration::from_secs(1),
        keys: vec![host_key],
        // The idle time of a transport is the listener's own clock,
        // not the SSH layer's: keep-alives keep a quiet tunnel up.
        inactivity_timeout: None,
        keepalive_interval: Some(Duration::from_secs(60)),
        keepalive_max: 3,
        ..Default::default()
    })
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// The SQL listener: address book, counters, live transports.
pub struct Listener {
    backend: Arc<dyn Backend>,
    book: Mutex<AddressBook>,
    gate: Arc<Gate>,
    registry: Arc<Registry>,
    config: Arc<ServerConfig>,
    settings: Settings,
    /// Set when the proxy stops taking connections.
    closing: AtomicBool,
    /// Connections refused at the TCP level, for the tests and the log.
    resets: AtomicU64,
    /// What is written of those turned away.
    refusals: Refusals,
    /// What serves a channel. `None`: every channel is refused.
    sql: Option<Sql>,
    /// The live SQL connections, each with the way to stop it.
    sessions: Mutex<std::collections::HashMap<String, SessionStop>>,
    /// The places of the tests of a route.
    probes: tokio::sync::Semaphore,
}

/// What serves an authorized channel.
#[derive(Clone)]
struct Sql {
    routes: Arc<Routes>,
    engines: Engines,
}

/// A live SQL connection: the way to stop it from outside its
/// adapter, and its journal.
struct SessionStop {
    stop: tokio::sync::watch::Sender<Option<DbSessionEnd>>,
    recorder: Recorder,
}

/// Channels a transport may hold at once, authorized or not. The
/// quota of connections is vauban-access's; this bounds what a client
/// can hold open before anything is authorized.
pub const MAX_CHANNELS_HELD: usize = 64;

/// How long a client has to say what its channel is.
pub const FIRST_WORD_TIMEOUT: Duration = Duration::from_secs(30);

/// Tests of a route that may run at once. A test is asked by an
/// administrator from a page; more than a few at a time is not use.
pub const MAX_PROBES: usize = 4;

/// How long a test of a route may take, the gateway and the sign-in
/// included.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(30);

impl Listener {
    /// A listener that serves no channel: transports only.
    pub fn new(backend: Arc<dyn Backend>, host_key: PrivateKey, settings: Settings) -> Arc<Self> {
        Self::build(backend, host_key, settings, None)
    }

    /// A listener that hands authorized channels to `engines`, over
    /// `routes`. With an empty table every channel is refused.
    pub fn with_sql(
        backend: Arc<dyn Backend>,
        host_key: PrivateKey,
        settings: Settings,
        routes: Arc<Routes>,
        engines: Engines,
    ) -> Arc<Self> {
        Self::build(backend, host_key, settings, Some(Sql { routes, engines }))
    }

    fn build(
        backend: Arc<dyn Backend>,
        host_key: PrivateKey,
        settings: Settings,
        sql: Option<Sql>,
    ) -> Arc<Self> {
        Arc::new(Self {
            backend,
            book: Mutex::new(AddressBook::new()),
            gate: Gate::new(
                limits::MAX_TRANSPORTS,
                limits::MAX_UNAUTHENTICATED_PER_ADDRESS,
            ),
            registry: Registry::new(),
            config: build_server_config(host_key),
            settings,
            closing: AtomicBool::new(false),
            resets: AtomicU64::new(0),
            refusals: Refusals::default(),
            sql,
            sessions: Mutex::new(std::collections::HashMap::new()),
            probes: tokio::sync::Semaphore::new(MAX_PROBES),
        })
    }

    fn sessions(
        &self,
    ) -> std::sync::MutexGuard<'_, std::collections::HashMap<String, SessionStop>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Live SQL connections.
    pub fn sql_sessions(&self) -> usize {
        self.sessions().len()
    }

    /// Stop one SQL connection, because vauban-web asked. The tunnel
    /// that carries it stays. `true` when it was live.
    pub fn close_session(&self, session_id: &str) -> bool {
        match self.sessions().get(session_id) {
            Some(live) => {
                // First cause wins.
                live.stop.send_if_modified(|end| {
                    if end.is_none() {
                        *end = Some(DbSessionEnd::Terminated);
                        true
                    } else {
                        false
                    }
                });
                true
            }
            None => false,
        }
    }

    fn book(&self) -> std::sync::MutexGuard<'_, AddressBook> {
        self.book.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Replace the address book with what vauban-access listed.
    pub fn load_addresses(&self, entries: &[DbMandateAddress]) {
        self.book().load(
            entries
                .iter()
                .map(|e| (e.mandate_uuid.as_str(), e.ip.as_str(), e.window_ends_at)),
            unix_now(),
        );
    }

    /// Record the address of a newly issued mandate.
    pub fn announce(&self, mandate_uuid: &str, ip: &str, window_ends_at: i64) -> bool {
        self.book()
            .announce(mandate_uuid, ip, window_ends_at, unix_now())
    }

    /// A mandate was revoked: forget its address, remember the
    /// revocation and close every transport opened with it. Returns
    /// how many were asked to close.
    pub fn revoke_mandate(&self, mandate_uuid: &str) -> usize {
        self.book().revoke(mandate_uuid);
        self.registry.revoke_mandate(mandate_uuid)
    }

    /// The proxy is stopping: take no new connection and ask every
    /// transport to close. Returns how many were asked.
    pub fn shutdown(&self) -> usize {
        self.closing.store(true, Ordering::SeqCst);
        self.registry.close_all(DbCloseCause::ProxyShutdown)
    }

    /// Whether `ip` may reach the sshd now.
    pub fn permits(&self, ip: IpAddr) -> bool {
        !self.closing.load(Ordering::SeqCst) && self.book().permits(ip, unix_now())
    }

    /// Live transports.
    pub fn transports(&self) -> usize {
        self.registry.len()
    }

    /// Connections holding a place in the counters.
    pub fn admitted(&self) -> usize {
        self.gate.total()
    }

    /// Connections refused with a TCP reset since the start.
    pub fn resets(&self) -> u64 {
        self.resets.load(Ordering::SeqCst)
    }

    /// Handle a message of vauban-web addressed to the listener.
    /// `true` when it was one.
    pub fn handle_web_message(&self, message: &Message) -> bool {
        match message {
            Message::DbMandateAnnounce {
                mandate_uuid,
                ip,
                window_ends_at,
            } => {
                if !self.announce(mandate_uuid, ip, *window_ends_at) {
                    warn!(mandate_uuid = %mandate_uuid, "SQL mandate address not recorded");
                }
                true
            }
            Message::DbMandateRevoke { mandate_uuid } => {
                let closed = self.revoke_mandate(mandate_uuid);
                info!(mandate_uuid = %mandate_uuid, closed, "SQL mandate revoked");
                true
            }
            Message::DbSessionClose { session_id } => {
                let live = self.close_session(session_id);
                info!(session_id = %session_id, live, "SQL session close asked");
                true
            }
            _ => false,
        }
    }

    /// Handle a request of vauban-web to test the route of an asset.
    /// `true` when the message was one. The test runs apart from the
    /// loop that reads the pipe, and its outcome goes back to
    /// vauban-web as a code.
    pub fn handle_probe(self: &Arc<Self>, message: &Message) -> bool {
        let Message::DbProbe {
            request_id,
            resolution,
        } = message
        else {
            return false;
        };
        let request_id = *request_id;
        let resolution = (**resolution).clone();
        let listener = Arc::clone(self);
        tokio::spawn(async move {
            let asset_uuid = resolution.asset_uuid.clone();
            let code = listener.probe(resolution).await.err();
            info!(asset_uuid = %asset_uuid, code, "sql: route test done");
            listener.backend.report(Message::DbProbeResult {
                request_id,
                code: code.map(str::to_string),
            });
        });
        true
    }

    /// Test a route: open it as a SQL connection would, sign in as
    /// the role of the asset, close. Nothing is served, no journal is
    /// written and no place of a transport is taken. At most
    /// [`MAX_PROBES`] run at once.
    pub async fn probe(&self, resolution: DbChannelResolution) -> Result<(), &'static str> {
        let _permit = self.probes.try_acquire().map_err(|_| "probe_busy")?;
        if self.closing.load(Ordering::SeqCst) {
            return Err("probe_proxy_stopping");
        }
        let sql = self.sql.as_ref().ok_or("probe_unsupported")?;
        let engine = sql
            .engines
            .get(&resolution.protocol)
            .ok_or("probe_unsupported")?;
        let routes = Arc::clone(&sql.routes);
        let test = async move {
            let upstream = routes.open(resolution).await.map_err(|e| e.code())?;
            engine.probe(upstream).await
        };
        tokio::time::timeout(PROBE_TIMEOUT, test)
            .await
            .map_err(|_| "probe_timeout")?
    }

    /// Accept connections on the inherited listening socket, until the
    /// proxy stops.
    pub async fn serve(self: Arc<Self>, listener: tokio::net::TcpListener) {
        let purger = Arc::clone(&self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(30));
            loop {
                tick.tick().await;
                purger.book().purge(unix_now());
                for line in purger.refusals.due(Instant::now()) {
                    purger.say_refused(line);
                }
            }
        });
        info!("sql: accept loop started");
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    let ip = canonical_ip(peer.ip());
                    // Before a single SSH byte: an address no live
                    // mandate was issued to gets a reset, no banner.
                    if !self.permits(ip) {
                        self.turned_away(ip, TurnedAway::UnknownAddress);
                        self.refuse(stream.as_raw_fd());
                        continue;
                    }
                    let Some(admission) = self.gate.admit(ip) else {
                        debug!("sql: connection bound reached; resetting");
                        self.turned_away(ip, TurnedAway::TooMany);
                        self.refuse(stream.as_raw_fd());
                        continue;
                    };
                    let this = Arc::clone(&self);
                    tokio::spawn(async move {
                        this.handle_stream(stream, ip, admission).await;
                    });
                }
                Err(e) => {
                    warn!(error = %e, "sql: accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }

    /// A connection of `ip` was turned away. It is told nothing; the audit log
    /// is, at a bounded rate.
    fn turned_away(&self, ip: IpAddr, why: TurnedAway) {
        if let Some(line) = self.refusals.note(ip, why, Instant::now()) {
            self.say_refused(line);
        }
    }

    fn say_refused(&self, line: Refused) {
        let reason = line.why.as_str();
        warn!(ip = ?line.ip, reason, count = line.count, "sql: connections turned away");
        let details = serde_json::json!({
            "event": "mandate_refused",
            "listener": "sql",
            "reason": reason,
            "count": line.count,
        });
        self.backend.seal(Message::AuditEvent {
            // Milliseconds, as every line of the audit log.
            timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |now| u64::try_from(now.as_millis()).unwrap_or(u64::MAX)),
            event_type: AuditEventType::MandateRefused,
            user_id: None,
            session_id: None,
            source_ip: line.ip,
            details: details.to_string(),
        });
    }

    fn refuse(&self, fd: RawFd) {
        if let Err(error) = reset_on_close(fd) {
            debug!(error = %error, "SO_LINGER not set; plain close");
        }
        self.resets.fetch_add(1, Ordering::SeqCst);
    }

    /// Serve one admitted connection until it ends.
    pub async fn handle_stream<S>(self: Arc<Self>, stream: S, peer_ip: IpAddr, admission: Admission)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let conn = Arc::new(Connection::default());
        let handler = TransportHandler {
            listener: Arc::clone(&self),
            conn: Arc::clone(&conn),
            peer_ip,
            admission: Some(admission),
            attempts: 0,
        };
        // The identification exchange happens inside `run_stream`: a
        // peer that connects and says nothing is cut at the deadline.
        let started = tokio::time::Instant::now();
        let running = match tokio::time::timeout(
            limits::AUTH_TIMEOUT,
            russh::server::run_stream(Arc::clone(&self.config), stream, handler),
        )
        .await
        {
            Ok(Ok(running)) => running,
            Ok(Err(e)) => {
                debug!(error = ?e, "sql: handshake failed");
                return;
            }
            Err(_) => {
                debug!("sql: no identification within the deadline");
                return;
            }
        };
        let session = running.handle();
        tokio::pin!(running);
        let auth_deadline = tokio::time::sleep_until(started + limits::AUTH_TIMEOUT);
        tokio::pin!(auth_deadline);
        let mut deadline_checked = false;
        let mut second = tokio::time::interval(Duration::from_secs(1));
        second.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let cause = loop {
            tokio::select! {
                result = &mut running => {
                    if let Err(e) = result {
                        debug!(error = ?e, "sql: connection ended with an error");
                    }
                    break conn.closer.cause().unwrap_or(DbCloseCause::ClientClosed);
                }
                () = &mut auth_deadline, if !deadline_checked => {
                    deadline_checked = true;
                    if !conn.authenticated.load(Ordering::SeqCst) {
                        debug!("sql: not authenticated within the deadline");
                        // Wakes an opening still in progress.
                        conn.closer.close(DbCloseCause::ClientClosed);
                    }
                }
                _ = second.tick() => {
                    // The two clocks of a transport: the deadline fixed
                    // when it opened, and the idle time, which runs
                    // only while it carries no SQL connection.
                    if let Some(cause) = conn.expired(unix_now(), self.settings.transport_idle) {
                        conn.closer.close(cause);
                    }
                }
                cause = conn.closer.closed() => {
                    let _ = session
                        .disconnect(Disconnect::ByApplication, String::new(), String::new())
                        .await;
                    // How long the client is given to hang up. When the
                    // proxy itself stops there is no time to give: the
                    // supervisor waits a few seconds for the process.
                    let wait = if cause == DbCloseCause::ProxyShutdown {
                        Duration::from_millis(300)
                    } else {
                        Duration::from_secs(5)
                    };
                    let _ = tokio::time::timeout(wait, &mut running).await;
                    break cause;
                }
            }
        };
        // First cause wins. An opening still in progress sees it and
        // gives up; one that just finished closes what it established.
        conn.closer.close(cause);
        let cause = conn.closer.cause().unwrap_or(cause);
        conn.finish(self.backend.as_ref(), cause).await;
    }
}

/// What an authenticated transport holds until it ends.
struct Established {
    transport_id: String,
    mandate_uuid: String,
    user_uuid: String,
    asset_uuid: String,
    /// Engine of the asset the mandate names.
    protocol: String,
    /// Unix seconds: the deadline fixed when the transport opened.
    deadline: Option<i64>,
    /// When the transport last carried something: the instant it
    /// opened, then the end of its last SQL connection.
    last_active: tokio::time::Instant,
    /// SQL connections it carries now, being opened included.
    channels: usize,
    /// Removes the transport from the registry when dropped.
    _registration: Registration,
}

/// State shared by the russh handler and the task that owns the
/// connection.
#[derive(Default)]
struct Connection {
    closer: Closer,
    authenticated: AtomicBool,
    established: Mutex<Option<Established>>,
}

impl Connection {
    fn established(&self) -> std::sync::MutexGuard<'_, Option<Established>> {
        self.established.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Why the transport must close now, if it must: its deadline has
    /// passed, or it stayed idle too long.
    fn expired(&self, now: i64, idle: Duration) -> Option<DbCloseCause> {
        let guard = self.established();
        let est = guard.as_ref()?;
        if est.deadline.is_some_and(|deadline| now >= deadline) {
            return Some(DbCloseCause::Deadline);
        }
        (est.channels == 0 && est.last_active.elapsed() >= idle).then_some(DbCloseCause::Idle)
    }

    /// A channel is asked on this transport. `None` when the transport
    /// is not established, or is closing: no channel then.
    fn channel_started(&self) -> Option<Tunnel> {
        if self.closer.cause().is_some() {
            return None;
        }
        let mut guard = self.established();
        let est = guard.as_mut()?;
        if est.channels >= MAX_CHANNELS_HELD {
            return None;
        }
        est.channels += 1;
        Some(Tunnel {
            transport_id: est.transport_id.clone(),
            mandate_uuid: est.mandate_uuid.clone(),
            user_uuid: est.user_uuid.clone(),
            asset_uuid: est.asset_uuid.clone(),
            protocol: est.protocol.clone(),
        })
    }

    /// A channel ended: the idle clock starts again from now.
    fn channel_ended(&self) {
        if let Some(est) = self.established().as_mut() {
            est.channels = est.channels.saturating_sub(1);
            est.last_active = tokio::time::Instant::now();
        }
    }

    /// End of the connection: tell vauban-access, which writes the
    /// closure, and vauban-web. Does nothing for a connection that
    /// never authenticated.
    async fn finish(&self, backend: &dyn Backend, cause: DbCloseCause) {
        let Some(est) = self.established().take() else {
            return;
        };
        report_closed(backend, &est.transport_id, &est.mandate_uuid, cause).await;
        info!(
            transport_id = %est.transport_id,
            cause = cause.as_str(),
            "sql: transport closed"
        );
    }
}

/// Record the end of a transport and tell vauban-web.
async fn report_closed(
    backend: &dyn Backend,
    transport_id: &str,
    mandate_uuid: &str,
    cause: DbCloseCause,
) {
    backend.close_transport(transport_id, cause).await;
    backend.report(Message::DbTransportClosed {
        transport_id: transport_id.to_string(),
        mandate_uuid: mandate_uuid.to_string(),
        cause,
    });
}

/// Closes a transport that vauban-access resolved and that never got
/// established.
///
/// Armed once vauban-access created the transport row. If `open`
/// returns an error, or is dropped while it waits (authentication
/// deadline, close asked during the opening), the drop reports the
/// end. Without it the row would stay open and hold a place in the
/// quota of its mandate until that mandate is revoked.
struct OpenGuard {
    backend: Arc<dyn Backend>,
    transport_id: String,
    mandate_uuid: String,
    /// Says why, when the opening was dropped because a close was asked.
    closer: Closer,
    /// Set by the step that failed; `Internal` when none did.
    cause: DbCloseCause,
    armed: bool,
}

impl Drop for OpenGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if self.cause == DbCloseCause::Internal
            && let Some(asked) = self.closer.cause()
        {
            self.cause = asked;
        }
        let backend = Arc::clone(&self.backend);
        let transport_id = std::mem::take(&mut self.transport_id);
        let mandate_uuid = std::mem::take(&mut self.mandate_uuid);
        let cause = self.cause;
        // A drop cannot wait. The report is two sends; it runs on its
        // own task, and nothing depends on when it lands.
        tokio::spawn(async move {
            report_closed(backend.as_ref(), &transport_id, &mandate_uuid, cause).await;
        });
    }
}

/// What a channel knows of the tunnel it was opened on.
struct Tunnel {
    transport_id: String,
    mandate_uuid: String,
    user_uuid: String,
    asset_uuid: String,
    protocol: String,
}

/// One channel asked on a transport.
struct ChannelRequest {
    listener: Arc<Listener>,
    conn: Arc<Connection>,
    sql: Sql,
    tunnel: Tunnel,
    channel: Channel<Msg>,
    reply: ChannelOpenHandle,
}

/// Counts the channel out of its transport when its task ends.
struct ChannelSlot(Arc<Connection>);

impl Drop for ChannelSlot {
    fn drop(&mut self) {
        self.0.channel_ended();
    }
}

/// Reports the end of a SQL connection to vauban-web, once, whatever
/// ends its task. From the moment vauban-access authorized the
/// channel a session row exists: no path leaves it open.
struct SessionReport {
    backend: Arc<dyn Backend>,
    session_id: String,
    mandate_uuid: String,
    /// What is reported at the drop. `Internal` until a step says.
    outcome: SessionOutcome,
    /// The journal, once it is started: sealed at the drop, whatever
    /// ends the task.
    journal: Option<OpenJournal>,
}

/// A started journal and what its seal names.
struct OpenJournal {
    recorder: Recorder,
    protocol: String,
    recording_dir: String,
}

impl Drop for SessionReport {
    fn drop(&mut self) {
        if let Some(open) = self.journal.take() {
            // A journal that was lost ends its connection as such,
            // unless something already failed before it.
            if open.recorder.is_lost() && !self.outcome.end.is_failure() {
                self.outcome.end = DbSessionEnd::JournalLost;
            }
            let stats = open.recorder.finish(
                self.outcome.end,
                self.outcome.bytes_to_engine,
                self.outcome.bytes_to_client,
            );
            // A journal that could not be written to its end: said to
            // vauban-web, which marks the recording of the session.
            if stats.partial {
                self.backend.report(Message::RecordingLossObserved {
                    session_id: self.session_id.clone(),
                });
            }
            self.backend.seal(Message::DbRecordingEnd {
                session_id: self.session_id.clone(),
                protocol: open.protocol,
                blake3_hex: stats.blake3_hex,
                total_bytes: stats.total_bytes,
                total_events: stats.total_events,
                duration_ms: stats.duration_ms,
                partial: stats.partial,
                meta_json_relative_path: journal::meta_relative_path(&open.recording_dir),
            });
        }
        info!(
            session_id = %self.session_id,
            end = self.outcome.end.as_str(),
            "sql: connection ended"
        );
        self.backend.report(Message::DbSessionClosed {
            session_id: std::mem::take(&mut self.session_id),
            mandate_uuid: std::mem::take(&mut self.mandate_uuid),
            end: self.outcome.end,
            bytes_to_engine: self.outcome.bytes_to_engine,
            bytes_to_client: self.outcome.bytes_to_client,
        });
    }
}

/// Removes a SQL connection from the live ones when its task ends.
struct LiveSession {
    listener: Arc<Listener>,
    session_id: String,
}

impl Drop for LiveSession {
    fn drop(&mut self) {
        self.listener.sessions().remove(&self.session_id);
    }
}

/// Resolves when the connection is asked to stop, with why.
async fn stopped(stop: &mut tokio::sync::watch::Receiver<Option<DbSessionEnd>>) -> DbSessionEnd {
    loop {
        if let Some(end) = *stop.borrow_and_update() {
            return end;
        }
        if stop.changed().await.is_err() {
            // Nobody can ask any more.
            std::future::pending::<()>().await;
        }
    }
}

/// Resolves at `deadline` (Unix seconds); never without one.
async fn until(deadline: Option<i64>) {
    match deadline {
        Some(deadline) => {
            let left = u64::try_from(deadline.saturating_sub(unix_now())).unwrap_or(0);
            tokio::time::sleep(Duration::from_secs(left)).await;
        }
        None => std::future::pending::<()>().await,
    }
}

/// A request about a live connection, carried out without a session
/// of its own: authorized for that connection, sent on a route of its
/// own, and written in the journal of the connection it is about.
async fn serve_technical(
    listener: &Listener,
    sql: &Sql,
    engine: Arc<dyn engine::Engine>,
    tunnel: &Tunnel,
    request: Technical,
) {
    // The connection must live here: its journal is where the request
    // is written.
    let Some(recorder) = listener
        .sessions()
        .get(&request.session_id)
        .map(|live| live.recorder.clone())
    else {
        debug!("sql: technical request for a connection that is not live; dropped");
        return;
    };
    let (session_id, kind) = (request.session_id.clone(), request.kind);
    let note = |status: &str| {
        recorder.append(&serde_json::json!({
            "synthetic": true,
            "kind": kind,
            "ts": journal::rfc3339_micros(SystemTime::now()),
            "status": status,
        }));
    };
    let Some(resolution) = listener
        .backend
        .authorize_cancel(&tunnel.transport_id, &session_id)
        .await
    else {
        info!(session_id = %session_id, kind, "sql: technical request refused");
        note("refused");
        return;
    };
    // The answer is for that connection and this tunnel, or it is not
    // an answer to this request.
    if resolution.session_id != session_id
        || resolution.transport_id != tunnel.transport_id
        || resolution.protocol != tunnel.protocol
    {
        warn!(session_id = %session_id, "sql: authorization for another request; refused");
        note("refused");
        return;
    }
    let sent = match sql.routes.open(resolution).await {
        Ok(upstream) => engine.technical(upstream, request).await,
        Err(_) => false,
    };
    info!(session_id = %session_id, kind, sent, "sql: technical request handled");
    note(if sent { "sent" } else { "failed" });
}

/// One channel, from its request to its end.
async fn serve_channel(request: ChannelRequest) {
    let ChannelRequest {
        listener,
        conn,
        sql,
        tunnel,
        channel,
        reply,
    } = request;
    let _slot = ChannelSlot(Arc::clone(&conn));
    let backend = Arc::clone(&listener.backend);
    let closer = conn.closer.clone();
    let (transport_id, mandate_uuid) = (tunnel.transport_id.clone(), tunnel.mandate_uuid.clone());

    // The adapter of the engine the mandate names. Without one the
    // channel is refused, and vauban-access is asked nothing.
    let Some(engine) = sql.engines.get(&tunnel.protocol) else {
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        return;
    };

    // 1. What the channel is. The client is answered now: it must be
    // able to speak for the adapter to tell a connection from a
    // request about one. Nothing is authorized yet.
    reply.accept().await;
    let mut client: BoxedStream = Box::new(channel.into_stream());
    let who = Who {
        user_uuid: &tunnel.user_uuid,
        asset_uuid: &tunnel.asset_uuid,
    };
    let first = tokio::select! {
        biased;
        _ = closer.closed() => return,
        first = tokio::time::timeout(FIRST_WORD_TIMEOUT, engine.first_word(&mut client, who)) => first,
    };
    let replay = match first {
        Ok(FirstWord::Session { replay }) => replay,
        Ok(FirstWord::Technical(request)) => {
            tokio::select! {
                biased;
                _ = closer.closed() => {}
                () = serve_technical(&listener, &sql, Arc::clone(&engine), &tunnel, request) => {}
            }
            return;
        }
        // Refused by the adapter, or silent.
        Ok(FirstWord::Refused) | Err(_) => return,
    };

    // 2. vauban-access: rights, route and quota, read again now.
    let authorized = tokio::select! {
        biased;
        _ = closer.closed() => None,
        authorized = backend.authorize_channel(&transport_id) => authorized,
    };
    let Some(resolution) = authorized else {
        engine.refuse(&mut client, DbSessionEnd::RouteRefused).await;
        return;
    };

    // From here a session row exists.
    let mut report = SessionReport {
        backend: Arc::clone(&backend),
        session_id: resolution.session_id.clone(),
        mandate_uuid: mandate_uuid.clone(),
        outcome: SessionOutcome::ended(DbSessionEnd::Internal),
        journal: None,
    };
    // The answer is for this transport, this mandate and this engine,
    // or it is not an answer to this request.
    if resolution.transport_id != transport_id
        || resolution.mandate_uuid != mandate_uuid
        || resolution.protocol != tunnel.protocol
    {
        warn!(transport_id = %transport_id, "sql: authorization for another transport; refused");
        engine.refuse(&mut client, DbSessionEnd::Internal).await;
        return;
    }
    // The engine of the journal, from the one list of engines.
    let Some(journal_engine) = shared::db_mandate::Engine::from_protocol(&resolution.protocol)
    else {
        report.outcome = SessionOutcome::ended(DbSessionEnd::EngineRefused);
        engine
            .refuse(&mut client, DbSessionEnd::EngineRefused)
            .await;
        return;
    };
    let started = SystemTime::now();
    let journal_header = journal::header(journal_engine, &resolution, started);
    let protocol = resolution.protocol.clone();
    let deadline = resolution.session_deadline;
    if deadline.is_some_and(|deadline| unix_now() >= deadline) {
        report.outcome = SessionOutcome::ended(DbSessionEnd::Deadline);
        engine.refuse(&mut client, DbSessionEnd::Deadline).await;
        return;
    }
    let session_id = resolution.session_id.clone();
    let (stop_tx, mut stop) = tokio::sync::watch::channel(None);

    // 3. The route.
    let opened = tokio::select! {
        biased;
        _ = closer.closed() => Err(DbSessionEnd::TransportClosed),
        () = until(deadline) => Err(DbSessionEnd::Deadline),
        opened = sql.routes.open(resolution) => opened.map_err(crate::route::RouteError::end),
    };
    let upstream = match opened {
        Ok(upstream) => upstream,
        Err(end) => {
            report.outcome = SessionOutcome::ended(end);
            engine.refuse(&mut client, end).await;
            return;
        }
    };

    // 4. The journal, before anything is served: its file, then its
    // header on the disk. Without it the connection is not served.
    let recording_dir = journal::recording_dir(&session_id, started);
    let journal_path = journal::journal_relative_path(&recording_dir, journal_engine);
    let leased = tokio::select! {
        biased;
        _ = closer.closed() => None,
        leased = backend.lease_journal(&session_id, &journal_path) => leased,
    };
    let recorder = match leased.map(|sink| Recorder::start(sink, &journal_header)) {
        Some(Ok(recorder)) => recorder,
        Some(Err(_)) | None => {
            warn!(session_id = %session_id, "sql: no journal; the connection is not served");
            report.outcome = SessionOutcome::ended(DbSessionEnd::JournalLost);
            engine.refuse(&mut client, DbSessionEnd::JournalLost).await;
            return;
        }
    };
    report.journal = Some(OpenJournal {
        recorder: recorder.clone(),
        protocol,
        recording_dir: recording_dir.clone(),
    });
    // The connection lives: it can be stopped, and a request about it
    // has a journal to be written in.
    listener.sessions().insert(
        session_id.clone(),
        SessionStop {
            stop: stop_tx,
            recorder: recorder.clone(),
        },
    );
    let _live = LiveSession {
        listener: Arc::clone(&listener),
        session_id: session_id.clone(),
    };
    // The row names its journal from now, whatever ends the
    // connection and whoever closes the row.
    backend.report(Message::DbSessionRecorded {
        session_id: session_id.clone(),
        recording_dir,
    });
    backend.report(Message::DbSessionOpened {
        session_id: session_id.clone(),
        transport_id: transport_id.clone(),
        mandate_uuid: mandate_uuid.clone(),
    });
    info!(session_id = %session_id, transport_id = %transport_id, "sql: connection opened");

    // 5. The adapter, until the connection ends. Stopped from
    // outside, it is dropped: both streams close with it. The journal
    // reaches the disk at least once per interval, and its loss ends
    // the connection.
    let serving = engine.serve(engine::replayed(replay, client), upstream, recorder.clone());
    tokio::pin!(serving);
    let mut sync = tokio::time::interval(journal::SYNC_INTERVAL);
    sync.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    report.outcome = loop {
        tokio::select! {
            biased;
            _ = closer.closed() => break SessionOutcome::ended(DbSessionEnd::TransportClosed),
            end = stopped(&mut stop) => break SessionOutcome::ended(end),
            () = until(deadline) => break SessionOutcome::ended(DbSessionEnd::Deadline),
            () = recorder.lost() => break SessionOutcome::ended(DbSessionEnd::JournalLost),
            outcome = &mut serving => break outcome,
            _ = sync.tick() => recorder.sync(),
        }
    };
}

/// Per-connection russh handler.
struct TransportHandler {
    listener: Arc<Listener>,
    conn: Arc<Connection>,
    peer_ip: IpAddr,
    /// The place held in the counters; released with the handler.
    admission: Option<Admission>,
    attempts: usize,
}

impl TransportHandler {
    /// Everything that must stand before the client is told
    /// "accepted": the mandate resolved by vauban-access, then a place
    /// in the registry. The client is accepted last.
    async fn open(&mut self, secret_hash: [u8; 32]) -> Result<(), ()> {
        let backend = Arc::clone(&self.listener.backend);
        let Some(resolution) = backend.resolve_transport(secret_hash, self.peer_ip).await else {
            self.listener.turned_away(self.peer_ip, TurnedAway::Secret);
            return Err(());
        };
        // From here a transport row exists. Whatever ends this
        // function before the client is accepted reports its end.
        let mut guard = OpenGuard {
            backend: Arc::clone(&backend),
            transport_id: resolution.transport_id.clone(),
            mandate_uuid: resolution.mandate_uuid.clone(),
            closer: self.conn.closer.clone(),
            cause: DbCloseCause::Internal,
            armed: true,
        };

        // A deadline already past: nothing to open.
        if resolution
            .transport_deadline
            .is_some_and(|deadline| unix_now() >= deadline)
        {
            guard.cause = DbCloseCause::Deadline;
            return Err(());
        }

        let registration = match self.listener.registry.register(
            &resolution.transport_id,
            &resolution.mandate_uuid,
            self.conn.closer.clone(),
            self.listener.settings.max_transports_per_mandate,
        ) {
            Ok(registration) => registration,
            Err(refusal) => {
                info!(
                    transport_id = %resolution.transport_id,
                    ?refusal,
                    "sql: transport not registered"
                );
                guard.cause = match refusal {
                    Refusal::Revoked => DbCloseCause::MandateRevoked,
                    Refusal::Full => DbCloseCause::BoundExceeded,
                };
                return Err(());
            }
        };

        // A close asked while the registration was taken (revocation,
        // shutdown): the transport is not established.
        if self.conn.closer.cause().is_some() {
            return Err(());
        }

        *self.conn.established() = Some(Established {
            transport_id: resolution.transport_id.clone(),
            mandate_uuid: resolution.mandate_uuid.clone(),
            user_uuid: resolution.user_uuid.clone(),
            asset_uuid: resolution.asset_uuid.clone(),
            protocol: resolution.protocol.clone(),
            deadline: resolution.transport_deadline,
            last_active: tokio::time::Instant::now(),
            channels: 0,
            _registration: registration,
        });
        guard.armed = false;
        self.conn.authenticated.store(true, Ordering::SeqCst);
        if let Some(admission) = self.admission.as_mut() {
            admission.mark_authenticated();
        }
        backend.report(Message::DbTransportOpened {
            transport_id: resolution.transport_id.clone(),
            mandate_uuid: resolution.mandate_uuid.clone(),
        });
        info!(
            transport_id = %resolution.transport_id,
            mandate_uuid = %resolution.mandate_uuid,
            "sql: transport opened"
        );
        Ok(())
    }
}

impl Handler for TransportHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.attempts += 1;
        if self.attempts > limits::MAX_AUTH_ATTEMPTS
            || self.conn.authenticated.load(Ordering::SeqCst)
        {
            return Ok(Auth::reject());
        }
        // The user name is a constant. Another one is refused without
        // a word to vauban-access, and reads like a wrong secret.
        if user != SSH_USERNAME {
            self.listener.turned_away(self.peer_ip, TurnedAway::Secret);
            return Ok(Auth::reject());
        }
        // Only the hash goes further. A password that has not the
        // shape of a mandate secret has no hash and is refused here.
        let Some(secret_hash) = hash_secret(password) else {
            self.listener.turned_away(self.peer_ip, TurnedAway::Secret);
            return Ok(Auth::reject());
        };
        // The connection runs in a task of its own: nothing drops this
        // future when the connection is given up (authentication
        // deadline, shutdown). The opening therefore races the closer
        // itself. Dropped, it reports its end.
        let closer = self.conn.closer.clone();
        let opened = tokio::select! {
            biased;
            _ = closer.closed() => Err(()),
            opened = self.open(secret_hash.to_bytes()) => opened,
        };
        match opened {
            Ok(()) => Ok(Auth::Accept),
            Err(()) => Ok(Auth::reject()),
        }
    }

    async fn auth_keyboard_interactive(
        &mut self,
        _user: &str,
        _submethods: &str,
        _response: Option<russh::server::Response<'_>>,
    ) -> Result<Auth, Self::Error> {
        Ok(Auth::reject())
    }

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        _offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(Auth::reject())
    }

    async fn auth_publickey(
        &mut self,
        _user: &str,
        _key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(Auth::reject())
    }

    // No channel is served. Each kind is refused by name, so that a
    // kind russh adds later is not accepted by a default.

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn channel_open_x11(
        &mut self,
        _channel: Channel<Msg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    /// What a SQL client asks its tunnel for: one SQL connection.
    ///
    /// The destination the client names is not read: vauban-access
    /// names the asset of the mandate and reads its route. The answer
    /// to the client waits for the route to be open; it is given from
    /// a task of its own, so that a slow engine does not hold the
    /// other connections of the tunnel.
    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let sql = match self.listener.sql.as_ref() {
            Some(sql) if !sql.engines.is_empty() => sql.clone(),
            // Nothing serves a channel: refused before vauban-access
            // is asked, so no session row is created for nothing.
            _ => {
                reply
                    .reject(ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
                return Ok(());
            }
        };
        let Some(tunnel) = self.conn.channel_started() else {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        tokio::spawn(serve_channel(ChannelRequest {
            listener: Arc::clone(&self.listener),
            conn: Arc::clone(&self.conn),
            sql,
            tunnel,
            channel,
            reply,
        }));
        Ok(())
    }

    async fn channel_open_forwarded_tcpip(
        &mut self,
        _channel: Channel<Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn channel_open_direct_streamlocal(
        &mut self,
        _channel: Channel<Msg>,
        _socket_path: &str,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }
}
