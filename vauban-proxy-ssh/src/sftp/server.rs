//! The sshd of the SFTP listener.
//!
//! What it accepts, and nothing else:
//!
//! - a TCP connection from an address a live mandate was issued to;
//! - one password authentication, user name `vauban`, the secret of a
//!   mandate as password;
//! - `session` channels, and on them the subsystem `sftp`.
//!
//! The authentication of the client is accepted only once everything
//! behind it stands: the mandate resolved by vauban-access, the socket
//! to the target brokered by the supervisor, the journal leased, the
//! target authenticated with its pinned host key. Any failure before
//! that reads, from the client, like a wrong password.
//!
//! The target is named by the mandate. Nothing the client sends (user
//! name, channel request, path) chooses or changes it.
//!
//! Everything this file needs from the rest of the appliance goes
//! through [`Backend`]: the tests replace it with a double.

use std::collections::HashMap;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use russh::keys::PrivateKey;
use russh::server::{
    Auth, ChannelOpenHandle, Config as ServerConfig, Handler, Msg, PublicKeyOffer, Session,
    VerifiedPublicKey,
};
use russh::{
    Channel, ChannelId, ChannelMsg, ChannelOpenFailure, Disconnect, MethodKind, MethodSet,
};
use shared::mandate_listener::{Refusal, Refusals, Refused};
use shared::messages::{
    AuditEventType, Message, SftpCloseCause, SftpMandateAddress, SftpMandateResolution,
};
use shared::sftp_mandate::{SSH_USERNAME, canonical_ip, hash_secret, limits};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use super::address_book::AddressBook;
use super::gate::{Admission, Gate};
use super::journal::{self, Journal, Recorder, Sink, Verdict};
use super::registry::{Closer, Registration, Registry};
use crate::session::SshHandler;

/// The authenticated connection to the target.
pub type TargetHandle = russh::client::Handle<SshHandler>;

/// `sftp` channels one client connection may hold open. Each has its
/// own decoder state, itself bounded.
pub const MAX_SFTP_CHANNELS_PER_CONNECTION: usize = 8;

/// Authentication requests the SSH layer refuses before it disconnects:
/// the "none" probe, then the password.
///
/// OpenSSH, WinSCP and FileZilla all ask "none" first, to learn which
/// methods are offered. The SSH layer counts that refusal. With a cap
/// of one, the password that follows was never read: the client was
/// disconnected with "Too many authentication attempts". The bound on
/// passwords is not this one: it is [`limits::MAX_AUTH_ATTEMPTS`],
/// enforced by the handler, which refuses a second password without a
/// lookup whatever came before.
pub const MAX_AUTH_REQUESTS: usize = limits::MAX_AUTH_ATTEMPTS + 1;

/// How long opening the `sftp` subsystem on the target may take.
pub const TARGET_CHANNEL_TIMEOUT: Duration = Duration::from_secs(15);

/// How often an open connection asks vauban-access whether the rule
/// still grants `sftp`. Same period as the terminal.
pub const RECHECK_INTERVAL: Duration = Duration::from_secs(30);

/// Identification string sent to anyone who connects. Names neither the
/// library nor a version (same string as the IACS sshd).
pub const SSH_SERVER_ID: &str = "SSH-2.0-Vauban";

/// What the listener needs from the rest of the appliance.
///
/// Production: vauban-access (resolution, recheck), the supervisor
/// (socket, journal lease), vauban-vault (credential), vauban-web and
/// vauban-audit (reports). No method connects a socket by itself.
#[async_trait::async_trait]
pub trait Backend: Send + Sync + 'static {
    /// Turn the hash a client presented into a target. `None` for every
    /// refusal: the listener is not told why.
    async fn resolve(&self, secret_hash: [u8; 32], peer: IpAddr) -> Option<SftpMandateResolution>;

    /// The connected socket to the target of `resolution`, brokered by
    /// the supervisor against the session token.
    async fn broker_connect(&self, resolution: &SftpMandateResolution) -> Result<OwnedFd, String>;

    /// The journal file of the session, leased by the supervisor.
    async fn lease_journal(
        &self,
        session_id: &str,
        relative_path: &str,
    ) -> Result<Box<dyn Sink>, String>;

    /// Authenticate to the target over `socket`, pinned host key
    /// verified. Opens no channel.
    async fn authenticate(
        &self,
        resolution: &SftpMandateResolution,
        socket: OwnedFd,
    ) -> Result<TargetHandle, NotAuthenticated>;

    /// Whether the access rule still grants `sftp` to this user for
    /// this asset.
    async fn still_authorized(&self, user_uuid: &str, asset_uuid: &str) -> bool;

    /// Send a session report to vauban-web.
    fn report(&self, message: Message);

    /// Send the sealed journal's metadata, or a refusal, to vauban-audit.
    fn recording_end(&self, message: Message);
}

/// Why the target was not signed in to, and how the connection ends.
#[derive(Debug)]
pub struct NotAuthenticated {
    pub cause: SftpCloseCause,
    why: String,
}

impl std::fmt::Display for NotAuthenticated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

impl From<String> for NotAuthenticated {
    fn from(why: String) -> Self {
        let cause = SftpCloseCause::TargetFailed;
        Self { cause, why }
    }
}

impl From<crate::error::SessionError> for NotAuthenticated {
    fn from(e: crate::error::SessionError) -> Self {
        let cause = match e {
            crate::error::SessionError::HostKeyMismatch => SftpCloseCause::HostKeyMismatch,
            _ => SftpCloseCause::TargetFailed,
        };
        let why = e.to_string();
        Self { cause, why }
    }
}

/// The russh configuration of the listener.
///
/// Same short algorithm list as the IACS sshd. Three differences:
/// password only, one attempt, and the authentication deadline is
/// enforced by the listener ([`limits::AUTH_TIMEOUT`]).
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
        max_auth_attempts: MAX_AUTH_REQUESTS,
        auth_rejection_time: Duration::from_secs(1),
        keys: vec![host_key],
        inactivity_timeout: Some(Duration::from_secs(600)),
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

/// Make the next `close` of this socket send a TCP reset. See
/// [`shared::mandate_listener::reset_on_close`].
pub fn reset_on_close(fd: RawFd) {
    if let Err(error) = shared::mandate_listener::reset_on_close(fd) {
        debug!(error = %error, "SO_LINGER not set; plain close");
    }
}

/// The SFTP listener: address book, counters, live connections.
pub struct Listener {
    backend: Arc<dyn Backend>,
    book: Mutex<AddressBook>,
    gate: Arc<Gate>,
    registry: Arc<Registry>,
    config: Arc<ServerConfig>,
    max_per_mandate: usize,
    recheck_interval: Duration,
    /// Connections refused at the TCP level, for the tests and the log.
    resets: AtomicU64,
    /// What is written of those turned away.
    refusals: Refusals,
}

impl Listener {
    pub fn new(
        backend: Arc<dyn Backend>,
        host_key: PrivateKey,
        max_per_mandate: usize,
    ) -> Arc<Self> {
        Self::with_recheck_interval(backend, host_key, max_per_mandate, RECHECK_INTERVAL)
    }

    /// As [`Listener::new`], with another recheck period (tests).
    pub fn with_recheck_interval(
        backend: Arc<dyn Backend>,
        host_key: PrivateKey,
        max_per_mandate: usize,
        recheck_interval: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            backend,
            book: Mutex::new(AddressBook::new()),
            gate: super::gate::new(),
            registry: Registry::new(),
            config: build_server_config(host_key),
            max_per_mandate,
            recheck_interval,
            resets: AtomicU64::new(0),
            refusals: Refusals::default(),
        })
    }

    fn book(&self) -> std::sync::MutexGuard<'_, AddressBook> {
        self.book.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Replace the address book with what vauban-access listed.
    pub fn load_addresses(&self, entries: &[SftpMandateAddress]) {
        super::address_book::load(&mut self.book(), entries, unix_now());
    }

    /// Record the address of a newly issued mandate.
    pub fn announce(&self, mandate_uuid: &str, ip: &str, window_ends_at: i64) -> bool {
        self.book()
            .announce(mandate_uuid, ip, window_ends_at, unix_now())
    }

    /// A mandate was revoked: forget its address and close every
    /// connection opened with it. Returns how many were asked to close.
    pub fn revoke_mandate(&self, mandate_uuid: &str) -> usize {
        self.book().revoke(mandate_uuid);
        self.registry
            .close_mandate(mandate_uuid, SftpCloseCause::MandateRevoked)
    }

    /// vauban-web asks one connection to close.
    pub fn close_session(&self, session_id: &str) -> bool {
        self.registry
            .close_session(session_id, SftpCloseCause::Terminated)
    }

    /// The proxy is stopping: ask every connection to close.
    pub fn shutdown(&self) -> usize {
        self.registry.close_all(SftpCloseCause::ProxyShutdown)
    }

    /// Whether `ip` may reach the sshd now.
    pub fn permits(&self, ip: IpAddr) -> bool {
        self.book().permits(ip, unix_now())
    }

    /// Live connections.
    pub fn connections(&self) -> usize {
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

    /// Handle a message of vauban-web addressed to the listener. `true`
    /// when it was one.
    pub fn handle_web_message(&self, message: &Message) -> bool {
        match message {
            Message::SftpMandateAnnounce {
                mandate_uuid,
                ip,
                window_ends_at,
            } => {
                if !self.announce(mandate_uuid, ip, *window_ends_at) {
                    warn!(mandate_uuid = %mandate_uuid, "SFTP mandate address not recorded");
                }
                true
            }
            Message::SftpMandateRevoke { mandate_uuid } => {
                let closed = self.revoke_mandate(mandate_uuid);
                info!(mandate_uuid = %mandate_uuid, closed, "SFTP mandate revoked");
                true
            }
            Message::SftpSessionClose { session_id } => {
                let found = self.close_session(session_id);
                debug!(session_id = %session_id, found, "SFTP session close requested");
                true
            }
            _ => false,
        }
    }

    /// Accept connections on the inherited listening socket, forever.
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
        info!("sftp: accept loop started");
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    let ip = canonical_ip(peer.ip());
                    // Before a single SSH byte: an address no live
                    // mandate was issued to gets a reset, no banner.
                    if !self.permits(ip) {
                        self.turned_away(ip, Refusal::UnknownAddress);
                        self.refuse(stream.as_raw_fd());
                        continue;
                    }
                    let Some(admission) = self.gate.admit(ip) else {
                        debug!("sftp: connection bound reached; resetting");
                        self.turned_away(ip, Refusal::TooMany);
                        self.refuse(stream.as_raw_fd());
                        continue;
                    };
                    let this = Arc::clone(&self);
                    tokio::spawn(async move {
                        this.handle_stream(stream, ip, admission).await;
                    });
                }
                Err(e) => {
                    warn!(error = %e, "sftp: accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }

    /// A connection of `ip` was turned away. It is told nothing; the audit log
    /// is, at a bounded rate.
    fn turned_away(&self, ip: IpAddr, why: Refusal) {
        if let Some(line) = self.refusals.note(ip, why, Instant::now()) {
            self.say_refused(line);
        }
    }

    fn say_refused(&self, line: Refused) {
        let reason = line.why.as_str();
        warn!(ip = ?line.ip, reason, count = line.count, "sftp: connections turned away");
        let details = serde_json::json!({
            "event": "mandate_refused",
            "listener": "sftp",
            "reason": reason,
            "count": line.count,
        });
        self.backend.recording_end(Message::AuditEvent {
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
        reset_on_close(fd);
        self.resets.fetch_add(1, Ordering::SeqCst);
    }

    /// Serve one admitted connection until it ends.
    pub async fn handle_stream<S>(self: Arc<Self>, stream: S, peer_ip: IpAddr, admission: Admission)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let conn = Arc::new(Connection::default());
        let handler = SftpHandler {
            listener: Arc::clone(&self),
            conn: Arc::clone(&conn),
            peer_ip,
            admission: Some(admission),
            attempts: 0,
            channels: HashMap::new(),
            sftp_channels: 0,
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
                debug!(error = ?e, "sftp: handshake failed");
                return;
            }
            Err(_) => {
                debug!("sftp: no identification within the deadline");
                return;
            }
        };
        let session = running.handle();
        tokio::pin!(running);
        let auth_deadline = tokio::time::sleep_until(started + limits::AUTH_TIMEOUT);
        tokio::pin!(auth_deadline);
        let mut deadline_checked = false;

        let cause = loop {
            tokio::select! {
                result = &mut running => {
                    if let Err(e) = result {
                        debug!(error = ?e, "sftp: session ended with an error");
                    }
                    break conn.closer.cause().unwrap_or(SftpCloseCause::ClientClosed);
                }
                () = &mut auth_deadline, if !deadline_checked => {
                    deadline_checked = true;
                    if !conn.authenticated.load(Ordering::SeqCst) {
                        debug!("sftp: not authenticated within the deadline");
                        // Wakes an opening still in progress.
                        conn.closer.close(SftpCloseCause::ClientClosed);
                        let _ = session
                            .disconnect(Disconnect::ByApplication, String::new(), String::new())
                            .await;
                        let _ = tokio::time::timeout(Duration::from_secs(5), &mut running).await;
                        break SftpCloseCause::ClientClosed;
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
        conn.finish(self.backend.as_ref(), cause).await;
    }
}

/// What an authenticated connection holds until it ends.
struct Established {
    session_id: String,
    target: Arc<TargetHandle>,
    recorder: Arc<Mutex<Recorder>>,
    recording_dir: String,
    meta_path: String,
    watchdog: JoinHandle<()>,
    /// Removes the connection from the registry when dropped.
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

    /// End of the connection: close the target, seal the journal, tell
    /// vauban-audit and vauban-web. Does nothing for a connection that
    /// never authenticated.
    async fn finish(&self, backend: &dyn Backend, cause: SftpCloseCause) {
        let Some(est) = self.established().take() else {
            return;
        };
        est.watchdog.abort();
        let _ = est
            .target
            .disconnect(Disconnect::ByApplication, "", "")
            .await;
        seal(
            backend,
            &est.session_id,
            &est.recorder,
            &est.recording_dir,
            &est.meta_path,
            cause,
        );
        info!(session_id = %est.session_id, cause = cause.as_str(), "sftp: connection closed");
    }
}

/// Seal a journal and send the two end-of-session messages.
fn seal(
    backend: &dyn Backend,
    session_id: &str,
    recorder: &Mutex<Recorder>,
    recording_dir: &str,
    meta_path: &str,
    cause: SftpCloseCause,
) {
    let report = recorder
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .finish(cause);
    if report.partial {
        backend.report(Message::RecordingLossObserved {
            session_id: session_id.to_string(),
        });
    }
    backend.recording_end(Message::SftpRecordingEnd {
        session_id: session_id.to_string(),
        blake3_hex: report.stats.blake3_hex,
        total_bytes: report.stats.total_bytes,
        total_events: report.stats.total_events,
        duration_ms: report.stats.duration_ms,
        partial: report.partial,
        meta_json_relative_path: meta_path.to_string(),
    });
    backend.report(Message::SftpSessionClosed {
        session_id: session_id.to_string(),
        cause,
        bytes_read: report.counters.bytes_read,
        bytes_written: report.counters.bytes_written,
        requests: report.counters.requests,
        recording_dir: recording_dir.to_string(),
    });
}

/// Tell vauban-web that a resolved session never became a connection.
fn report_failed_open(backend: &dyn Backend, session_id: &str, cause: SftpCloseCause) {
    backend.report(Message::SftpSessionClosed {
        session_id: session_id.to_string(),
        cause,
        bytes_read: 0,
        bytes_written: 0,
        requests: 0,
        recording_dir: String::new(),
    });
}

/// Reports the end of a connection that never got established.
///
/// Armed once vauban-access created the session row. If `open` returns
/// an error, or is dropped while it waits (authentication deadline,
/// close asked during the opening), the drop seals the journal when one
/// was leased and tells vauban-web the session is over. Without it the
/// row would stay `connecting` and a leased journal would have a header,
/// no end line and no seal.
struct OpenGuard {
    backend: Arc<dyn Backend>,
    session_id: String,
    /// Recorder, recording directory, `meta.json` path.
    journal: Option<(Arc<Mutex<Recorder>>, String, String)>,
    /// Says why, when the opening was dropped because a close was asked.
    closer: Closer,
    /// Set by the step that failed; `Internal` when none did.
    cause: SftpCloseCause,
    armed: bool,
}

impl Drop for OpenGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        // No step failed: the future was dropped. A close that was
        // asked (revocation, termination) names the cause.
        if self.cause == SftpCloseCause::Internal
            && let Some(asked) = self.closer.cause()
        {
            self.cause = asked;
        }
        match self.journal.take() {
            Some((recorder, recording_dir, meta_path)) => seal(
                self.backend.as_ref(),
                &self.session_id,
                &recorder,
                &recording_dir,
                &meta_path,
                self.cause,
            ),
            None => report_failed_open(self.backend.as_ref(), &self.session_id, self.cause),
        }
    }
}

/// Per-connection russh handler.
struct SftpHandler {
    listener: Arc<Listener>,
    conn: Arc<Connection>,
    peer_ip: IpAddr,
    /// The place held in the counters; released with the handler.
    admission: Option<Admission>,
    attempts: usize,
    /// `session` channels opened and not yet turned into a bridge.
    channels: HashMap<ChannelId, Channel<Msg>>,
    sftp_channels: usize,
}

impl SftpHandler {
    /// Everything that must stand before the client is told "accepted".
    ///
    /// Order, pinned by a test: resolution, place in the registry,
    /// socket brokered against the token, journal leased, target
    /// authenticated. The client is accepted last.
    async fn open(&mut self, secret_hash: [u8; 32]) -> Result<(), ()> {
        let backend = Arc::clone(&self.listener.backend);
        let Some(resolution) = backend.resolve(secret_hash, self.peer_ip).await else {
            self.listener.turned_away(self.peer_ip, Refusal::Secret);
            return Err(());
        };
        let session_id = resolution.session_id.clone();
        // From here a session row exists. Whatever ends this function
        // before the client is accepted, an error or the future being
        // dropped by the authentication deadline, reports its end.
        let mut guard = OpenGuard {
            backend: Arc::clone(&backend),
            session_id: session_id.clone(),
            journal: None,
            closer: self.conn.closer.clone(),
            cause: SftpCloseCause::Internal,
            armed: true,
        };

        let registration = match self.listener.registry.register(
            &session_id,
            &resolution.mandate_uuid,
            self.conn.closer.clone(),
            self.listener.max_per_mandate,
        ) {
            Ok(registration) => registration,
            Err(_) => {
                info!(session_id = %session_id, "sftp: mandate full or revoked, not registered");
                guard.cause = SftpCloseCause::BoundExceeded;
                return Err(());
            }
        };

        let socket = match backend.broker_connect(&resolution).await {
            Ok(socket) => socket,
            Err(e) => {
                warn!(session_id = %session_id, error = %e, "sftp: no socket to the target");
                guard.cause = SftpCloseCause::TargetFailed;
                return Err(());
            }
        };

        // The journal before the target hears anything from us: a
        // connection whose journal cannot be opened relays nothing.
        let now = SystemTime::now();
        let journal_path = journal::journal_relative_path(&session_id, now);
        let recording_dir = journal::recording_dir(&session_id, now);
        let meta_path = journal::meta_relative_path(&session_id, now);
        let journal = match backend.lease_journal(&session_id, &journal_path).await {
            Ok(sink) => Journal::start(sink, &session_id, now).map_err(|e| e.to_string()),
            Err(e) => Err(e),
        };
        let journal = match journal {
            Ok(journal) => journal,
            Err(e) => {
                warn!(session_id = %session_id, error = %e, "sftp: journal not available");
                guard.cause = SftpCloseCause::JournalLost;
                return Err(());
            }
        };
        let recorder = Arc::new(Mutex::new(Recorder::new(journal)));
        guard.journal = Some((
            Arc::clone(&recorder),
            recording_dir.clone(),
            meta_path.clone(),
        ));

        let target = match backend.authenticate(&resolution, socket).await {
            Ok(target) => Arc::new(target),
            Err(e) => {
                warn!(session_id = %session_id, error = %e, "sftp: target not authenticated");
                guard.cause = e.cause;
                return Err(());
            }
        };

        let watchdog = tokio::spawn(watch(
            Arc::clone(&backend),
            self.conn.closer.clone(),
            Arc::clone(&target),
            Arc::clone(&recorder),
            resolution.user_uuid.clone(),
            resolution.asset_uuid.clone(),
            resolution.connection_deadline,
            self.listener.recheck_interval,
        ));
        // Established: the end is now reported by `Connection::finish`.
        guard.armed = false;
        *self.conn.established() = Some(Established {
            session_id: session_id.clone(),
            target,
            recorder,
            recording_dir,
            meta_path,
            watchdog,
            _registration: registration,
        });
        // A close asked while the last step ran: the owner of the
        // connection may already have finished it and found nothing to
        // close. What was just established is closed here.
        if let Some(cause) = self.conn.closer.cause() {
            self.conn.finish(backend.as_ref(), cause).await;
            return Err(());
        }
        self.conn.authenticated.store(true, Ordering::SeqCst);
        if let Some(admission) = self.admission.as_mut() {
            admission.mark_authenticated();
        }
        backend.report(Message::SftpSessionOpened {
            session_id: session_id.clone(),
            mandate_uuid: resolution.mandate_uuid.clone(),
            peer_ip: self.peer_ip.to_string(),
        });
        info!(session_id = %session_id, "sftp: connection opened");
        Ok(())
    }

    /// Open the `sftp` subsystem on the target and bridge the two
    /// channels. `false` when the channel must be refused.
    async fn bridge(&mut self, client: Channel<Msg>) -> bool {
        let (target, recorder) = match self.conn.established().as_ref() {
            Some(est) => (Arc::clone(&est.target), Arc::clone(&est.recorder)),
            None => return false,
        };
        if self.sftp_channels >= MAX_SFTP_CHANNELS_PER_CONNECTION {
            return false;
        }
        let opened = tokio::time::timeout(TARGET_CHANNEL_TIMEOUT, async {
            let channel = target.channel_open_session().await?;
            channel.request_subsystem(true, "sftp").await?;
            Ok::<_, russh::Error>(channel)
        })
        .await;
        let upstream = match opened {
            Ok(Ok(channel)) => channel,
            Ok(Err(e)) => {
                warn!(error = %e, "sftp: target refused the sftp subsystem");
                return false;
            }
            Err(_) => {
                warn!("sftp: target did not open the sftp subsystem in time");
                return false;
            }
        };
        let index = recorder
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .open_channel();
        self.sftp_channels += 1;
        tokio::spawn(relay(
            client,
            upstream,
            recorder,
            index,
            self.conn.closer.clone(),
        ));
        true
    }
}

/// Which side of the bridge a chunk comes from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Client,
    Target,
}

/// Relay one `sftp` channel in both directions.
///
/// The bytes forwarded are the bytes received, unchanged. The recorder
/// sees a copy first; when it answers [`Verdict::Close`] (a bound was
/// reached, or the journal can no longer be written) the chunk is not
/// forwarded and the connection is asked to close on both sides.
async fn relay(
    client: Channel<Msg>,
    target: Channel<russh::client::Msg>,
    recorder: Arc<Mutex<Recorder>>,
    index: usize,
    closer: Closer,
) {
    let (mut client_rx, client_tx) = client.split();
    let (mut target_rx, target_tx) = target.split();
    let observe = move |side: Side, data: &[u8]| -> Verdict {
        let mut recorder = recorder.lock().unwrap_or_else(|e| e.into_inner());
        match side {
            Side::Client => recorder.client_bytes(index, data),
            Side::Target => recorder.target_bytes(index, data),
        }
    };
    let observe_up = observe.clone();
    let closer_up = closer.clone();
    let upward = async move {
        while let Some(msg) = client_rx.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    if let Verdict::Close(cause) = observe_up(Side::Client, &data) {
                        closer_up.close(cause);
                        break;
                    }
                    if target_tx.data_bytes(data).await.is_err() {
                        break;
                    }
                }
                ChannelMsg::Eof => {
                    let _ = target_tx.eof().await;
                }
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        let _ = target_tx.close().await;
    };
    let downward = async move {
        while let Some(msg) = target_rx.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    if let Verdict::Close(cause) = observe(Side::Target, &data) {
                        closer.close(cause);
                        break;
                    }
                    if client_tx.data_bytes(data).await.is_err() {
                        break;
                    }
                }
                ChannelMsg::Eof => {
                    let _ = client_tx.eof().await;
                }
                ChannelMsg::ExitStatus { exit_status } => {
                    let _ = client_tx.exit_status(exit_status).await;
                }
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        let _ = client_tx.close().await;
    };
    // A side that ends closes the other: when one future completes its
    // write half is closed, which ends the read loop of the other.
    tokio::join!(upward, downward);
}

/// Watch an open connection: deadline, journal sync, target liveness,
/// access rule. Each one that fails asks the connection to close.
#[allow(clippy::too_many_arguments)] // one task, eight independent inputs
async fn watch(
    backend: Arc<dyn Backend>,
    closer: Closer,
    target: Arc<TargetHandle>,
    recorder: Arc<Mutex<Recorder>>,
    user_uuid: String,
    asset_uuid: String,
    deadline: Option<i64>,
    recheck_interval: Duration,
) {
    let mut second = tokio::time::interval(Duration::from_secs(1));
    second.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_recheck = tokio::time::Instant::now();
    loop {
        second.tick().await;
        if deadline.is_some_and(|d| unix_now() >= d) {
            closer.close(SftpCloseCause::Deadline);
            return;
        }
        let verdict = recorder.lock().unwrap_or_else(|e| e.into_inner()).tick();
        if let Verdict::Close(cause) = verdict {
            closer.close(cause);
            return;
        }
        if target.is_closed() {
            closer.close(SftpCloseCause::TargetClosed);
            return;
        }
        if last_recheck.elapsed() >= recheck_interval {
            last_recheck = tokio::time::Instant::now();
            if !backend.still_authorized(&user_uuid, &asset_uuid).await {
                closer.close(SftpCloseCause::AccessRevoked);
                return;
            }
        }
    }
}

impl Handler for SftpHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.attempts += 1;
        if self.attempts > limits::MAX_AUTH_ATTEMPTS
            || self.conn.authenticated.load(Ordering::SeqCst)
        {
            return Ok(Auth::reject());
        }
        // The user name is a constant. Another one is refused without a
        // word to vauban-access, and reads like a wrong secret.
        if user != SSH_USERNAME {
            self.listener.turned_away(self.peer_ip, Refusal::Secret);
            return Ok(Auth::reject());
        }
        // Only the hash goes further. A password that has not the shape
        // of a mandate secret has no hash and is refused here.
        let Some(secret_hash) = hash_secret(password) else {
            self.listener.turned_away(self.peer_ip, Refusal::Secret);
            return Ok(Auth::reject());
        };
        // The session runs in a task of its own: nothing drops this
        // future when the connection is given up (authentication
        // deadline, close asked by vauban-web). The opening therefore
        // races the closer itself. Dropped, it reports its end.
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

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self.conn.authenticated.load(Ordering::SeqCst)
            || self.channels.len() >= MAX_SFTP_CHANNELS_PER_CONNECTION
        {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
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

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.remove(&channel);
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // One subsystem, by its exact name.
        let accepted = if name == "sftp" {
            match self.channels.remove(&channel) {
                Some(client) => self.bridge(client).await,
                None => false,
            }
        } else {
            false
        };
        if accepted {
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        _variable_name: &str,
        _variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn x11_request(
        &mut self,
        channel: ChannelId,
        _single_connection: bool,
        _x11_auth_protocol: &str,
        _x11_auth_cookie: &str,
        _x11_screen_number: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn agent_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        session.channel_failure(channel)?;
        Ok(false)
    }

    async fn tcpip_forward(
        &mut self,
        _address: &str,
        _port: &mut u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        Ok(false)
    }

    async fn streamlocal_forward(
        &mut self,
        _socket_path: &str,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        Ok(false)
    }
}
