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
//! No channel is served yet. A client that asks its tunnel for a
//! connection is refused, whatever destination it names: the routes
//! to the database and the SQL engines are not written. Nothing the
//! client sends will ever choose a destination: the mandate names the
//! asset, and vauban-access reads its route.
//!
//! Everything this file needs from the rest of the appliance goes
//! through [`Backend`]: the tests replace it with a double.

use std::net::IpAddr;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use russh::keys::PrivateKey;
use russh::server::{
    Auth, ChannelOpenHandle, Config as ServerConfig, Handler, Msg, PublicKeyOffer, Session,
    VerifiedPublicKey,
};
use russh::{Channel, ChannelOpenFailure, Disconnect, MethodKind, MethodSet};
use shared::db_mandate::{SSH_USERNAME, canonical_ip, hash_secret, limits};
use shared::mandate_listener::{AddressBook, Admission, Gate, reset_on_close};
use shared::messages::{DbCloseCause, DbMandateAddress, DbTransportResolution, Message};
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::{debug, info, warn};

use crate::registry::{Closer, Refusal, Registration, Registry};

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
}

impl Listener {
    pub fn new(backend: Arc<dyn Backend>, host_key: PrivateKey, settings: Settings) -> Arc<Self> {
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
        })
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
                // No SQL connection is served yet: there is none to
                // close. The message is accepted so that its sender
                // does not see a pipe that ignores it.
                debug!(session_id = %session_id, "SQL session close asked; none is live");
                true
            }
            _ => false,
        }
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
                        self.refuse(stream.as_raw_fd());
                        continue;
                    }
                    let Some(admission) = self.gate.admit(ip) else {
                        debug!("sql: connection bound reached; resetting");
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
                    // when it opened, and the idle time. Nothing is
                    // carried yet, so an authenticated transport is
                    // idle from the moment it opened.
                    if let Some(cause) = conn.expired(unix_now(), self.settings.transport_idle) {
                        conn.closer.close(cause);
                    }
                }
                cause = conn.closer.closed() => {
                    let _ = session
                        .disconnect(Disconnect::ByApplication, String::new(), String::new())
                        .await;
                    let _ = tokio::time::timeout(Duration::from_secs(5), &mut running).await;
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
    /// Unix seconds: the deadline fixed when the transport opened.
    deadline: Option<i64>,
    /// When the transport last carried something. It carries nothing
    /// yet: this is the instant it opened.
    last_active: tokio::time::Instant,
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
        (est.last_active.elapsed() >= idle).then_some(DbCloseCause::Idle)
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
            deadline: resolution.transport_deadline,
            last_active: tokio::time::Instant::now(),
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
            return Ok(Auth::reject());
        }
        // Only the hash goes further. A password that has not the
        // shape of a mandate secret has no hash and is refused here.
        let Some(secret_hash) = hash_secret(password) else {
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

    /// What a SQL client asks its tunnel for. Refused for now: the
    /// routes and the engines that would serve it are not written.
    /// The destination the client names is not read, and never will
    /// be used to route.
    async fn channel_open_direct_tcpip(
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
