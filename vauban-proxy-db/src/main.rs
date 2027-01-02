//! vauban-proxy-db: the sshd SQL clients open their tunnel on.
//!
//! Started by vauban-supervisor, which binds the listening socket and
//! prepares the host key before it drops privileges. This process
//! reads its hand-over, loads what must be loaded from a file, then
//! confines itself: from there it reads and writes its pipes, accepts
//! on the inherited socket, and receives the descriptors the
//! supervisor passes. It opens no socket and no file by itself.
//!
//! It says it is ready only once the addresses of the live mandates
//! were read from vauban-access. Until then its address book is empty,
//! which closes everything, and vauban-web issues no mandate.

use std::net::IpAddr;
use std::os::fd::{FromRawFd, OwnedFd};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use shared::messages::{
    ControlMessage, DbCloseCause, DbTransportResolution, Message, ServiceStats,
};
use shared::sandbox as capsicum;
use shared::session_token::proxy_gate as session_token_gate;
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};
use vauban_proxy_db::access::AccessClient;
use vauban_proxy_db::boot::{self, Handover};
use vauban_proxy_db::broker::Broker;
use vauban_proxy_db::engine::Engines;
use vauban_proxy_db::ipc::AsyncIpcChannel;
use vauban_proxy_db::listener::{Backend, Listener, Settings};
use vauban_proxy_db::mysql::MysqlEngine;
use vauban_proxy_db::postgres::PostgresEngine;
use vauban_proxy_db::route::{NoVault, ProxyGate, Routes, Secrets};
use vauban_proxy_db::vault::VaultClient;

/// How long the address list is waited for before it is asked again.
const SYNC_RETRY: Duration = Duration::from_secs(2);

/// How long the transports are given to close when the proxy stops.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

// The supervisor kills a child that has not left five seconds after
// it was asked to stop. The wait above, and what follows it, must
// end well before: a tunnel whose client does not hang up, or whose
// end vauban-access no longer records because it is stopping too,
// must not turn a clean stop into a kill. What is left open then is
// closed by the next instance when it starts.
const _: () = assert!(SHUTDOWN_GRACE.as_secs() <= 3);

/// Counters of the process, for the heartbeat.
struct ServiceState {
    start_time: Instant,
    requests_processed: AtomicU64,
    requests_failed: AtomicU64,
    shutdown_requested: AtomicBool,
}

impl ServiceState {
    fn new() -> Self {
        Self {
            start_time: Instant::now(),
            requests_processed: AtomicU64::new(0),
            requests_failed: AtomicU64::new(0),
            shutdown_requested: AtomicBool::new(false),
        }
    }

    fn stats(&self, active: u32, pending: u32) -> ServiceStats {
        ServiceStats {
            uptime_secs: self.start_time.elapsed().as_secs(),
            requests_processed: self.requests_processed.load(Ordering::SeqCst),
            requests_failed: self.requests_failed.load(Ordering::SeqCst),
            active_connections: active,
            pending_requests: pending,
            ..ServiceStats::default()
        }
    }
}

/// The listener's view of the appliance, in production: vauban-access
/// for the decisions, vauban-web for the reports.
struct IpcBackend {
    access: Arc<AccessClient>,
    web_tx: mpsc::UnboundedSender<Message>,
    /// The seals of the journals, to vauban-audit.
    audit_tx: Option<mpsc::UnboundedSender<Message>>,
    /// The journal files, leased by the supervisor.
    broker: Arc<Broker>,
    state: Arc<ServiceState>,
}

#[async_trait::async_trait]
impl Backend for IpcBackend {
    async fn resolve_transport(
        &self,
        secret_hash: [u8; 32],
        peer: IpAddr,
    ) -> Option<DbTransportResolution> {
        let resolved = self.access.resolve_transport(secret_hash, peer).await;
        let counter = if resolved.is_some() {
            &self.state.requests_processed
        } else {
            &self.state.requests_failed
        };
        counter.fetch_add(1, Ordering::SeqCst);
        resolved
    }

    async fn authorize_channel(
        &self,
        transport_id: &str,
    ) -> Option<shared::messages::DbChannelResolution> {
        self.access.authorize_channel(transport_id).await
    }

    async fn authorize_cancel(
        &self,
        transport_id: &str,
        session_id: &str,
    ) -> Option<shared::messages::DbChannelResolution> {
        self.access.authorize_cancel(transport_id, session_id).await
    }

    async fn close_transport(&self, transport_id: &str, cause: DbCloseCause) {
        if !self.access.close_transport(transport_id, cause).await {
            // Already closed, or vauban-access did not answer. The
            // transport is gone here either way; a row left open is
            // closed when its mandate is revoked or by the
            // reconciliation of the supervisor.
            debug!(
                transport_id,
                cause = cause.as_str(),
                "transport closure not recorded now"
            );
        }
    }

    async fn lease_journal(
        &self,
        session_id: &str,
        relative_path: &str,
    ) -> Option<Box<dyn vauban_proxy_db::journal::Sink>> {
        // Without a pipe to vauban-audit the journal could not be
        // sealed: it is not started, and the connection not served.
        self.audit_tx.as_ref()?;
        match self.broker.lease_file(session_id, relative_path).await {
            Ok(file) => Some(Box::new(file)),
            Err(e) => {
                warn!(session_id, code = e.code(), "journal file not leased");
                None
            }
        }
    }

    fn seal(&self, message: Message) {
        match self.audit_tx.as_ref() {
            Some(audit_tx) if audit_tx.send(message).is_ok() => {}
            _ => warn!("journal seal or refusal dropped: no writer to vauban-audit"),
        }
    }

    fn report(&self, message: Message) {
        if self.web_tx.send(message).is_err() {
            warn!("report to vauban-web dropped: the writer is gone");
        }
    }
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(shared::log_line::SingleLine)
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive(tracing::Level::INFO.into()),
        )
        .init();

    info!("vauban-proxy-db starting");

    #[allow(clippy::expect_used)]
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Failed to create Tokio runtime");

    match runtime.block_on(run_service()) {
        Ok(()) => {
            info!("vauban-proxy-db exiting normally");
            ExitCode::SUCCESS
        }
        Err(e) => {
            error!("vauban-proxy-db error: {:#}", e);
            ExitCode::FAILURE
        }
    }
}

async fn run_service() -> Result<()> {
    // === 1. The hand-over, and the verifying key of session tokens.
    // This process holds no key that signs a token.
    let handover = Handover::from_env().context("hand-over from the supervisor")?;
    session_token_gate::init_from_env().context(
        "Failed to load the session-token verifying key - vauban-proxy-db refuses to start \
         without it: a SQL connection could not be bound to a decision of vauban-access",
    )?;
    // SAFETY: nothing has started a thread that reads the environment;
    // the runtime workers do not.
    unsafe { boot::clear_environment() };

    // === 2. What must be read from a file, before the sandbox.
    // SAFETY: the supervisor opened this descriptor for this process
    // and nothing else here owns it.
    let host_key = shared::sshd_host_key::read_host_key_from_fd(unsafe {
        OwnedFd::from_raw_fd(handover.host_key)
    })
    .context("Failed to read the host key of the SQL listener from its descriptor")?;

    let ca_bundle = match handover.ca_bundle {
        Some(fd) => {
            use std::io::Read;
            // SAFETY: as above; the file is closed when `file` drops,
            // before the sandbox is entered.
            let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
            let mut bytes = Vec::new();
            file.by_ref()
                .take(shared::db_mandate::MAX_CA_PEM_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
                .context("Failed to read the operator CA bundle")?;
            Some(boot::checked_ca_bundle(bytes).context("operator CA bundle")?)
        }
        None => None,
    };
    info!(
        operator_ca_bundle = ca_bundle.is_some(),
        "trust anchors loaded"
    );
    // Loaded and checked now, so that a bad bundle stops the boot
    // instead of the first connection. It goes to the verifier of the
    // TLS of the engines, for the assets without a CA of their own.

    // === 3. The pipes, switched to non-blocking before the sandbox:
    // it grants no right to change a descriptor's flags afterwards.
    // SAFETY: each pair is a pipe the supervisor created for this
    // process; each is wrapped once.
    let supervisor = Arc::new(
        AsyncIpcChannel::new(unsafe {
            shared::ipc::IpcChannel::from_raw_fds(
                handover.supervisor.read,
                handover.supervisor.write,
            )
        })
        .context("supervisor pipe")?,
    );
    let web = Arc::new(
        AsyncIpcChannel::new(unsafe {
            shared::ipc::IpcChannel::from_raw_fds(handover.web.read, handover.web.write)
        })
        .context("vauban-web pipe")?,
    );
    let access = Arc::new(
        AccessClient::from_fds(handover.access.read, handover.access.write)
            .context("vauban-access pipe")?,
    );

    // vauban-audit seals the journals.
    let audit = match handover.audit {
        Some(pipe) => Some(Arc::new(
            AsyncIpcChannel::new(unsafe {
                shared::ipc::IpcChannel::from_raw_fds(pipe.read, pipe.write)
            })
            .context("vauban-audit pipe")?,
        )),
        None => None,
    };

    // The vault decrypts the credentials a SQL connection signs in
    // with.
    let vault = match handover.vault {
        Some(pipe) => Some(Arc::new(
            VaultClient::from_fds(pipe.read, pipe.write).context("vauban-vault pipe")?,
        )),
        None => None,
    };

    // === 4. The sandbox. After this point: read and write on the
    // pipes, accept on the inherited listener, receive on the
    // descriptor-passing socket. Nothing else.
    let fd_receiver: Option<Vec<i32>> = handover.fd_passing.map(|fd| vec![fd]);
    let sealed = capsicum::setup_service_sandbox_with_listeners(
        &handover.ipc_fds(),
        None,
        fd_receiver.as_deref(),
        Some(&[handover.listener]),
    )
    .context("Failed to setup sandbox")?;
    capsicum::log_main_loop_start(&sealed, "starting main loop");

    // === 5. The listener.
    let state = Arc::new(ServiceState::new());
    // One writer for the pipe to vauban-web: every transport reports
    // through this queue, so two reports never interleave on the wire.
    let (web_tx, mut web_rx) = mpsc::unbounded_channel::<Message>();
    {
        let web = Arc::clone(&web);
        tokio::spawn(async move {
            while let Some(message) = web_rx.recv().await {
                if let Err(e) = web.send(&message) {
                    error!(error = %e, "send to vauban-web failed");
                    break;
                }
            }
        });
    }
    // One writer for the supervisor pipe too: the heartbeat answers
    // and the requests for a socket never interleave.
    let (supervisor_tx, mut supervisor_rx) = mpsc::unbounded_channel::<Message>();
    {
        let supervisor = Arc::clone(&supervisor);
        tokio::spawn(async move {
            while let Some(message) = supervisor_rx.recv().await {
                if let Err(e) = supervisor.send(&message) {
                    error!(error = %e, "send to the supervisor failed");
                    break;
                }
            }
        });
    }
    // The sockets towards the engines and the gateways. Its answers
    // are read by the main loop, in order.
    let broker = Arc::new(Broker::new(supervisor_tx.clone(), handover.fd_passing));
    {
        let access = Arc::clone(&access);
        tokio::spawn(async move {
            if let Err(e) = access.run().await {
                warn!(error = %e, "the pipe to vauban-access ended");
            }
        });
    }
    if let Some(vault) = vault.clone() {
        tokio::spawn(async move {
            if let Err(e) = vault.run().await {
                warn!(error = %e, "the pipe to vauban-vault ended");
            }
        });
    }
    // One writer for the pipe to vauban-audit: the seals of the
    // journals.
    let audit_tx = audit.map(|audit| {
        let (audit_tx, mut audit_rx) = mpsc::unbounded_channel::<Message>();
        tokio::spawn(async move {
            while let Some(message) = audit_rx.recv().await {
                if let Err(e) = audit.send(&message) {
                    error!(error = %e, "send to vauban-audit failed");
                    break;
                }
            }
        });
        audit_tx
    });
    let backend = Arc::new(IpcBackend {
        access: Arc::clone(&access),
        web_tx: web_tx.clone(),
        audit_tx,
        broker: Arc::clone(&broker),
        state: Arc::clone(&state),
    });
    // The routes to the engines: the token gate of this process, the
    // supervisor broker, the vault. Without a vault pipe no credential
    // can be read and every route fails closed.
    let secrets: Arc<dyn Secrets> = match vault.clone() {
        Some(vault) => vault,
        None => Arc::new(NoVault),
    };
    let routes = Arc::new(Routes::new(
        Arc::new(ProxyGate),
        Arc::clone(&broker) as Arc<dyn vauban_proxy_db::route::Dialer>,
        secrets,
        ca_bundle,
    ));
    // The adapters of the engines. MariaDB assets are MySQL assets.
    let engines = Engines::new()
        .with(
            shared::db_mandate::Engine::Postgres,
            Arc::new(PostgresEngine::default()),
        )
        .with(
            shared::db_mandate::Engine::Mysql,
            Arc::new(MysqlEngine::default()),
        );
    let listener = Listener::with_sql(
        backend,
        host_key,
        Settings {
            max_transports_per_mandate: handover.max_transports_per_mandate,
            transport_idle: handover.transport_idle,
        },
        routes,
        engines,
    );

    // SAFETY: the supervisor bound this socket for this process and
    // set it non-blocking; nothing else here owns it.
    let std_listener = unsafe { std::net::TcpListener::from_raw_fd(handover.listener) };
    let tcp = tokio::net::TcpListener::from_std(std_listener)
        .context("tokio listener on the inherited SQL socket")?;
    tokio::spawn(Arc::clone(&listener).serve(tcp));

    // === 6. Ready only once the state left by a previous instance is
    // cleared and the addresses of the live mandates are known. This
    // instance holds no transport yet: every row still open belonged
    // to one that is gone. Silence from vauban-access is neither a
    // clean table nor an empty list.
    {
        let listener = Arc::clone(&listener);
        let access = Arc::clone(&access);
        let web_tx = web_tx.clone();
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            let mut reconciled = false;
            loop {
                if state.shutdown_requested.load(Ordering::SeqCst) {
                    return;
                }
                if !reconciled {
                    let Some(closed) = access.close_orphan_transports().await else {
                        warn!("previous transports not reconciled; the listener stays closed");
                        tokio::time::sleep(SYNC_RETRY).await;
                        continue;
                    };
                    reconciled = true;
                    info!(closed, "transports of a previous instance closed");
                }
                if let Some(entries) = access.list_addresses().await {
                    listener.load_addresses(&entries);
                    info!(
                        mandates = entries.len(),
                        "addresses of the live mandates loaded"
                    );
                    let _ = web_tx.send(Message::DbProxyReady { ready: true });
                    return;
                }
                warn!("address list not received; the listener stays closed");
                tokio::time::sleep(SYNC_RETRY).await;
            }
        });
    }

    // === 7. Control and announcements.
    let end = main_loop(
        &supervisor,
        &supervisor_tx,
        &web,
        &listener,
        &state,
        &access,
        &broker,
    )
    .await;

    // === 8. Stop: no new connection, every transport asked to close,
    // vauban-web told. The transports report their end on their own
    // tasks; give them a moment.
    let _ = web_tx.send(Message::DbProxyReady { ready: false });
    let asked = listener.shutdown();
    let deadline = tokio::time::Instant::now() + SHUTDOWN_GRACE;
    while listener.transports() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    info!(
        asked,
        left = listener.transports(),
        "transports closed for shutdown"
    );
    // Let the last reports leave.
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(sealed);
    if end == LoopEnd::Desynchronised {
        // Ending in error has the supervisor start a new instance,
        // whose descriptor socket is new.
        bail!("brokered descriptors and answers out of step; restart needed");
    }
    Ok(())
}

/// Why the main loop ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoopEnd {
    /// Asked to stop, or a pipe ended.
    Stopped,
    /// The broker lost the pairing of descriptors and answers.
    Desynchronised,
}

async fn main_loop(
    supervisor: &AsyncIpcChannel,
    supervisor_tx: &mpsc::UnboundedSender<Message>,
    web: &AsyncIpcChannel,
    listener: &Arc<Listener>,
    state: &ServiceState,
    access: &AccessClient,
    broker: &Broker,
) -> LoopEnd {
    info!("main loop started");
    loop {
        if state.shutdown_requested.load(Ordering::SeqCst) {
            return LoopEnd::Stopped;
        }
        tokio::select! {
            result = supervisor.recv() => match result {
                Ok(Message::Control(ControlMessage::Ping { seq })) => {
                    let stats = state.stats(
                        u32::try_from(listener.transports()).unwrap_or(u32::MAX),
                        u32::try_from(access.pending()).unwrap_or(u32::MAX),
                    );
                    if supervisor_tx.send(Message::Control(ControlMessage::Pong { seq, stats })).is_err() {
                        warn!("failed to send Pong: the writer is gone");
                    }
                }
                Ok(Message::Control(ControlMessage::Drain)) => {
                    info!("drain requested");
                    let _ = supervisor_tx.send(Message::Control(ControlMessage::DrainComplete {
                        pending_requests: u32::try_from(listener.transports()).unwrap_or(u32::MAX),
                    }));
                }
                Ok(Message::Control(ControlMessage::Shutdown)) => {
                    info!("shutdown requested");
                    state.shutdown_requested.store(true, Ordering::SeqCst);
                }
                // Awaited here, before the next answer is read: each
                // descriptor is taken with its own answer.
                Ok(Message::TcpConnectResponse { request_id, session_id, success, .. }
                    | Message::RecordingFileResponse { request_id, session_id, success, .. }) => {
                    if broker.on_response(request_id, &session_id, success).await.is_err() {
                        error!("a brokered descriptor did not come with its answer; stopping");
                        return LoopEnd::Desynchronised;
                    }
                }
                Ok(_) => debug!("unhandled supervisor message"),
                Err(e) => {
                    warn!(error = %e, "supervisor pipe ended");
                    return LoopEnd::Stopped;
                }
            },
            result = web.recv() => match result {
                Ok(message) => {
                    if !listener.handle_web_message(&message) && !listener.handle_probe(&message) {
                        debug!("unhandled message from vauban-web");
                    }
                }
                Err(e) => {
                    warn!(error = %e, "vauban-web pipe ended");
                    return LoopEnd::Stopped;
                }
            },
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    const MAIN: &str = include_str!("main.rs");

    fn production() -> &'static str {
        MAIN.split("#[cfg(test)]").next().expect("production half")
    }

    fn position(needle: &str) -> usize {
        production()
            .find(needle)
            .unwrap_or_else(|| panic!("`{needle}` not found"))
    }

    /// The order the boot depends on: the hand-over is read and the
    /// environment cleared first; the files are read and the pipes are
    /// switched to non-blocking before the sandbox; the listener
    /// accepts only after it.
    #[test]
    fn boot_steps_are_in_the_pinned_order() {
        let steps = [
            position("Handover::from_env()"),
            position("session_token_gate::init_from_env()"),
            position("boot::clear_environment()"),
            position("read_host_key_from_fd("),
            position("boot::checked_ca_bundle("),
            position("AsyncIpcChannel::new("),
            position("AccessClient::from_fds("),
            position("VaultClient::from_fds("),
            position("capsicum::setup_service_sandbox_with_listeners("),
            position("tokio::net::TcpListener::from_std("),
            position(".serve(tcp)"),
            position("Message::DbProxyReady { ready: true }"),
        ];
        assert!(steps.is_sorted(), "{steps:?}");
    }

    /// The transports a previous instance left open are closed before
    /// anything else of the synchronization: before the address list
    /// is read, and so before "ready" is said. A reconciliation that
    /// got no answer does not fall through to the list.
    #[test]
    fn orphans_are_closed_before_the_listener_opens() {
        let reconcile = position("access.close_orphan_transports().await");
        let list = position("access.list_addresses().await");
        let ready = position("Message::DbProxyReady { ready: true }");
        assert!(reconcile < list && list < ready);
        let failure = production()
            .split("let Some(closed) = access.close_orphan_transports().await else {")
            .nth(1)
            .and_then(|rest| rest.split("};").next())
            .expect("failure branch");
        assert!(failure.contains("continue;"));
        assert!(!failure.contains("list_addresses"));
    }

    /// "Ready" is said after the address list was received, on the
    /// branch that received it, and nowhere else.
    #[test]
    fn ready_follows_the_address_list() {
        assert_eq!(
            production().matches("DbProxyReady { ready: true }").count(),
            1
        );
        let branch = production()
            .split("if let Some(entries) = access.list_addresses().await {")
            .nth(1)
            .and_then(|rest| rest.split("return;").next())
            .expect("sync branch");
        assert!(branch.contains("listener.load_addresses(&entries)"));
        assert!(branch.contains("DbProxyReady { ready: true }"));
        let load = branch.find("load_addresses").unwrap();
        let ready = branch.find("DbProxyReady").unwrap();
        assert!(load < ready, "the book is loaded before ready is said");
    }

    /// This process verifies tokens. It names no key that signs one.
    #[test]
    fn the_process_names_no_issuer_key() {
        for file in [
            MAIN,
            include_str!("lib.rs"),
            include_str!("listener.rs"),
            include_str!("registry.rs"),
            include_str!("access.rs"),
            include_str!("boot.rs"),
            include_str!("ipc.rs"),
            include_str!("tls.rs"),
            include_str!("vault.rs"),
            include_str!("broker.rs"),
            include_str!("gateway.rs"),
            include_str!("route.rs"),
            include_str!("engine.rs"),
            include_str!("postgres/mod.rs"),
            include_str!("postgres/wire.rs"),
            include_str!("postgres/startup.rs"),
            include_str!("postgres/upstream.rs"),
            include_str!("postgres/relay.rs"),
            include_str!("postgres/tracker.rs"),
            include_str!("postgres/cancel.rs"),
            include_str!("postgres/mask.rs"),
            include_str!("postgres/record.rs"),
            include_str!("journal.rs"),
            include_str!("mysql/mod.rs"),
            include_str!("mysql/mask.rs"),
            include_str!("mysql/wire.rs"),
            include_str!("mysql/auth.rs"),
            include_str!("mysql/handshake.rs"),
            include_str!("mysql/kill.rs"),
            include_str!("mysql/relay.rs"),
        ] {
            let shipped = file.split("#[cfg(test)]").next().unwrap();
            for forbidden in [
                concat!("TokenIssuer", "Key"),
                concat!("SESSION_TOKEN_", "ISSUER_KEY"),
                concat!("SessionToken::", "mint"),
            ] {
                assert!(!shipped.contains(forbidden), "`{forbidden}`");
            }
        }
    }

    /// After the sandbox the process opens no socket and no file: the
    /// shipped code names neither `connect` nor `bind` nor a file open
    /// outside the two descriptors read before it.
    #[test]
    fn the_process_opens_nothing_by_itself() {
        for file in [
            MAIN,
            include_str!("listener.rs"),
            include_str!("registry.rs"),
            include_str!("access.rs"),
            include_str!("ipc.rs"),
            include_str!("tls.rs"),
            include_str!("vault.rs"),
            include_str!("broker.rs"),
            include_str!("gateway.rs"),
            include_str!("route.rs"),
            include_str!("engine.rs"),
            include_str!("postgres/mod.rs"),
            include_str!("postgres/wire.rs"),
            include_str!("postgres/startup.rs"),
            include_str!("postgres/upstream.rs"),
            include_str!("postgres/relay.rs"),
            include_str!("postgres/tracker.rs"),
            include_str!("postgres/cancel.rs"),
            include_str!("postgres/mask.rs"),
            include_str!("postgres/record.rs"),
            include_str!("journal.rs"),
            include_str!("mysql/mod.rs"),
            include_str!("mysql/mask.rs"),
            include_str!("mysql/wire.rs"),
            include_str!("mysql/auth.rs"),
            include_str!("mysql/handshake.rs"),
            include_str!("mysql/kill.rs"),
            include_str!("mysql/relay.rs"),
        ] {
            let shipped = file.split("#[cfg(test)]").next().unwrap();
            for forbidden in [
                concat!("TcpStream", "::connect"),
                concat!("TcpListener", "::bind"),
                concat!("File", "::open"),
                concat!("OpenOptions", "::new"),
                concat!("UdpSocket", "::bind"),
            ] {
                assert!(!shipped.contains(forbidden), "`{forbidden}`");
            }
        }
    }

    /// Stopping tells vauban-web first, so that no mandate is issued
    /// for a listener that is closing.
    #[test]
    fn shutdown_says_not_ready_before_it_closes_the_transports() {
        let not_ready = position("Message::DbProxyReady { ready: false }");
        let close = position("listener.shutdown()");
        assert!(not_ready < close);
    }
}
