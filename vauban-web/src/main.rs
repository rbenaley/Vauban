// Relax strict clippy lints in test code where unwrap/expect/panic are idiomatic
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

/// VAUBAN Web - Main application entry point.
///
/// Rust web application using Axum, Diesel, and Askama.
/// Runs exclusively over HTTPS with TLS 1.3.
use axum::{
    Router,
    extract::Path,
    response::Redirect,
    routing::{get, post},
};
use axum_server::tls_rustls::RustlsConfig;
use rustls::server::ResolvesServerCert;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tower::ServiceBuilder;
use tower_http::{timeout::TimeoutLayer, trace::TraceLayer};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

// Import for supervisor, vault, and Access IPC clients
use vauban_web::ipc::{
    AccessIpcClient, AuthIpcClient, PumpCtx, SupervisorClient, VaultCryptoClient, spawn_ipc_pump,
    web_exit_code,
};

/// Initialize the supervisor client if running under supervisor.
///
/// Returns the supervisor client and pre-seal boot channels if IPC is available.
fn init_supervisor_client(
    server_handle: axum_server::Handle<std::net::SocketAddr>,
) -> (
    Option<Arc<SupervisorClient>>,
    Option<vauban_web::ipc::SupervisorBootChannels>,
) {
    use std::os::unix::io::RawFd;

    let ipc_read_fd: RawFd = match std::env::var("VAUBAN_IPC_READ") {
        Ok(val) => match val.parse() {
            Ok(fd) => fd,
            Err(_) => return (None, None),
        },
        Err(_) => return (None, None),
    };

    let ipc_write_fd: RawFd = match std::env::var("VAUBAN_IPC_WRITE") {
        Ok(val) => match val.parse() {
            Ok(fd) => fd,
            Err(_) => return (None, None),
        },
        Err(_) => return (None, None),
    };

    let fd_passing_socket: Option<RawFd> = std::env::var("VAUBAN_FD_PASSING_SOCKET")
        .ok()
        .and_then(|val| val.parse().ok());

    // SAFETY: We are early in startup, before spawning async tasks
    unsafe {
        std::env::remove_var("VAUBAN_IPC_READ");
        std::env::remove_var("VAUBAN_IPC_WRITE");
        std::env::remove_var("VAUBAN_FD_PASSING_SOCKET");
    }

    let (client, boot) = SupervisorClient::new(
        ipc_read_fd,
        ipc_write_fd,
        fd_passing_socket,
        Some(server_handle),
    );
    tracing::info!(
        fd_passing = fd_passing_socket.is_some(),
        "Supervisor client initialized (running under supervisor)"
    );
    (Some(Arc::new(client)), Some(boot))
}

use vauban_web::{
    AppState,
    cache::create_cache_client,
    config::{Config, LogFormat},
    db::create_pool_sandboxed,
    error::AppError,
    handlers,
    ipc::{ProxyIacsClient, ProxyRdpClient, ProxySshClient},
    middleware, services,
    services::auth::AuthService,
    services::broadcast::BroadcastService,
    services::rate_limit::RateLimiter,
    tasks::{self, start_cleanup_tasks, start_dashboard_tasks},
};

/// Initialize SSH proxy client if IPC environment variables are set.
///
/// Returns Some(Arc<ProxySshClient>) if VAUBAN_PROXY_SSH_IPC_READ and VAUBAN_PROXY_SSH_IPC_WRITE
/// environment variables are set (running under supervisor), None otherwise.
fn init_ssh_proxy_client() -> Option<Arc<ProxySshClient>> {
    use std::os::unix::io::RawFd;

    let read_fd: RawFd = match std::env::var("VAUBAN_PROXY_SSH_IPC_READ") {
        Ok(val) => match val.parse() {
            Ok(fd) => fd,
            Err(_) => return None,
        },
        Err(_) => return None,
    };

    let write_fd: RawFd = match std::env::var("VAUBAN_PROXY_SSH_IPC_WRITE") {
        Ok(val) => match val.parse() {
            Ok(fd) => fd,
            Err(_) => return None,
        },
        Err(_) => return None,
    };

    // Clear environment variables immediately for security
    // SAFETY: We are early in startup, before spawning async tasks
    unsafe {
        std::env::remove_var("VAUBAN_PROXY_SSH_IPC_READ");
        std::env::remove_var("VAUBAN_PROXY_SSH_IPC_WRITE");
    }

    match ProxySshClient::new(read_fd, write_fd) {
        Ok(client) => {
            tracing::info!("SSH proxy client initialized (running under supervisor)");
            Some(client)
        }
        Err(e) => {
            tracing::warn!("Failed to initialize SSH proxy client: {}", e);
            None
        }
    }
}

/// Initialize RDP proxy client if IPC environment variables are set.
///
/// Returns Some(Arc<ProxyRdpClient>) if VAUBAN_PROXY_RDP_IPC_READ and VAUBAN_PROXY_RDP_IPC_WRITE
/// environment variables are set (running under supervisor), None otherwise.
fn init_rdp_proxy_client() -> Option<Arc<ProxyRdpClient>> {
    use std::os::unix::io::RawFd;

    let read_fd: RawFd = match std::env::var("VAUBAN_PROXY_RDP_IPC_READ") {
        Ok(val) => match val.parse() {
            Ok(fd) => fd,
            Err(_) => return None,
        },
        Err(_) => return None,
    };

    let write_fd: RawFd = match std::env::var("VAUBAN_PROXY_RDP_IPC_WRITE") {
        Ok(val) => match val.parse() {
            Ok(fd) => fd,
            Err(_) => return None,
        },
        Err(_) => return None,
    };

    // SAFETY: We are early in startup, before spawning async tasks
    unsafe {
        std::env::remove_var("VAUBAN_PROXY_RDP_IPC_READ");
        std::env::remove_var("VAUBAN_PROXY_RDP_IPC_WRITE");
    }

    match ProxyRdpClient::new(read_fd, write_fd) {
        Ok(client) => {
            tracing::info!("RDP proxy client initialized (running under supervisor)");
            Some(client)
        }
        Err(e) => {
            tracing::warn!("Failed to initialize RDP proxy client: {}", e);
            None
        }
    }
}

/// Initialize IACS proxy client if IPC environment variables are set.
///
/// Returns `Some(Arc<ProxyIacsClient>)` when both
/// `VAUBAN_PROXY_IACS_IPC_READ` and `VAUBAN_PROXY_IACS_IPC_WRITE` are
/// set by the supervisor, `None` otherwise (dev / test mode -- IACS
/// connect is fail-closed without this client).
/// The client of the SQL proxy, from the pipe the supervisor created.
///
/// `None` when the SQL listener is off or the pipe is absent (no
/// supervisor): no SQL mandate is issued then. The variables are
/// removed in every case. With the listener on, the service stays
/// unavailable until the proxy says it is ready.
fn init_db_proxy_client(enabled: bool) -> Option<Arc<vauban_web::ipc::ProxyDbClient>> {
    use std::os::unix::io::RawFd;

    let read = std::env::var("VAUBAN_PROXY_DB_IPC_READ").ok();
    let write = std::env::var("VAUBAN_PROXY_DB_IPC_WRITE").ok();
    unsafe {
        std::env::remove_var("VAUBAN_PROXY_DB_IPC_READ");
        std::env::remove_var("VAUBAN_PROXY_DB_IPC_WRITE");
    }
    if !enabled {
        return None;
    }
    let read_fd: RawFd = read?.parse().ok()?;
    let write_fd: RawFd = write?.parse().ok()?;
    match vauban_web::ipc::ProxyDbClient::new(read_fd, write_fd) {
        Ok(client) => {
            tracing::info!("SQL proxy client initialized (running under supervisor)");
            Some(client)
        }
        Err(e) => {
            tracing::warn!("Failed to initialize SQL proxy client: {}", e);
            None
        }
    }
}

fn init_mcp_proxy_client() -> Option<Arc<vauban_web::ipc::ProxyMcpClient>> {
    use std::os::unix::io::RawFd;

    let read_fd: RawFd = match std::env::var("VAUBAN_PROXY_MCP_IPC_READ") {
        Ok(val) => val.parse().ok()?,
        Err(_) => return None,
    };
    let write_fd: RawFd = match std::env::var("VAUBAN_PROXY_MCP_IPC_WRITE") {
        Ok(val) => val.parse().ok()?,
        Err(_) => return None,
    };
    unsafe {
        std::env::remove_var("VAUBAN_PROXY_MCP_IPC_READ");
        std::env::remove_var("VAUBAN_PROXY_MCP_IPC_WRITE");
    }
    match vauban_web::ipc::ProxyMcpClient::new(read_fd, write_fd) {
        Ok(client) => {
            tracing::info!("MCP proxy client initialized (running under supervisor)");
            Some(client)
        }
        Err(e) => {
            tracing::warn!("Failed to initialize MCP proxy client: {}", e);
            None
        }
    }
}

fn init_mcp_data_client() -> Option<Arc<vauban_web::ipc::proxy_mcp_data::ProxyMcpDataClient>> {
    use std::os::unix::io::RawFd;
    let read_fd: RawFd = match std::env::var("VAUBAN_PROXY_MCP_DATA_IPC_READ") {
        Ok(val) => val.parse().ok()?,
        Err(_) => return None,
    };
    let write_fd: RawFd = match std::env::var("VAUBAN_PROXY_MCP_DATA_IPC_WRITE") {
        Ok(val) => val.parse().ok()?,
        Err(_) => return None,
    };
    unsafe {
        std::env::remove_var("VAUBAN_PROXY_MCP_DATA_IPC_READ");
        std::env::remove_var("VAUBAN_PROXY_MCP_DATA_IPC_WRITE");
    }
    match vauban_web::ipc::proxy_mcp_data::ProxyMcpDataClient::new(read_fd, write_fd) {
        Ok(client) => {
            tracing::info!("MCP data pipe initialized");
            Some(client)
        }
        Err(e) => {
            tracing::warn!("Failed to initialize MCP data pipe: {}", e);
            None
        }
    }
}

fn init_iacs_proxy_client() -> Option<Arc<ProxyIacsClient>> {
    use std::os::unix::io::RawFd;

    let read_fd: RawFd = match std::env::var("VAUBAN_PROXY_IACS_IPC_READ") {
        Ok(val) => match val.parse() {
            Ok(fd) => fd,
            Err(_) => return None,
        },
        Err(_) => return None,
    };

    let write_fd: RawFd = match std::env::var("VAUBAN_PROXY_IACS_IPC_WRITE") {
        Ok(val) => match val.parse() {
            Ok(fd) => fd,
            Err(_) => return None,
        },
        Err(_) => return None,
    };

    // SAFETY: We are early in startup, before spawning async tasks.
    unsafe {
        std::env::remove_var("VAUBAN_PROXY_IACS_IPC_READ");
        std::env::remove_var("VAUBAN_PROXY_IACS_IPC_WRITE");
    }

    match ProxyIacsClient::new(read_fd, write_fd) {
        Ok(client) => {
            tracing::info!("IACS proxy client initialized (running under supervisor)");
            Some(client)
        }
        Err(e) => {
            tracing::warn!("Failed to initialize IACS proxy client: {}", e);
            None
        }
    }
}

/// Initialize the Access IPC client if running under supervisor.
///
/// Returns `Ok(Arc<AccessIpcClient>)` when both `VAUBAN_ACCESS_IPC_READ` and
/// `VAUBAN_ACCESS_IPC_WRITE` are set by the supervisor. Vauban-web cannot run
/// in a standalone mode: Casbin is the single source of truth for
/// authorization, so if the IPC channel to vauban-access is not available the
/// binary refuses to start.
fn init_access_client() -> anyhow::Result<Arc<AccessIpcClient>> {
    use std::os::unix::io::RawFd;

    let read_fd: RawFd = std::env::var("VAUBAN_ACCESS_IPC_READ")
        .map_err(|_| anyhow::anyhow!(
            "VAUBAN_ACCESS_IPC_READ is not set. vauban-web must be launched under vauban-supervisor \
             with vauban-access wired up; standalone execution is not supported."
        ))?
        .parse()
        .map_err(|e| anyhow::anyhow!("VAUBAN_ACCESS_IPC_READ must be a valid file descriptor: {}", e))?;

    let write_fd: RawFd = std::env::var("VAUBAN_ACCESS_IPC_WRITE")
        .map_err(|_| anyhow::anyhow!(
            "VAUBAN_ACCESS_IPC_WRITE is not set. vauban-web must be launched under vauban-supervisor \
             with vauban-access wired up; standalone execution is not supported."
        ))?
        .parse()
        .map_err(|e| anyhow::anyhow!("VAUBAN_ACCESS_IPC_WRITE must be a valid file descriptor: {}", e))?;

    // SAFETY: We are early in startup, before spawning async tasks
    unsafe {
        std::env::remove_var("VAUBAN_ACCESS_IPC_READ");
        std::env::remove_var("VAUBAN_ACCESS_IPC_WRITE");
    }

    let client = AccessIpcClient::new(read_fd, write_fd)
        .map_err(|e| anyhow::anyhow!("Failed to initialize Access IPC client: {}", e))?;
    tracing::info!("Access IPC client initialized (running under supervisor)");
    Ok(client)
}

/// Initialize the auth IPC client.
///
/// Returns `Ok(Arc<AuthIpcClient>)` when both `VAUBAN_AUTH_IPC_READ` and
/// `VAUBAN_AUTH_IPC_WRITE` are set by the supervisor. Password hashing and
/// LDAPS have no in-process fallback: if the channel is missing or the
/// descriptor does not parse, vauban-web refuses to start.
fn init_auth_client() -> anyhow::Result<Arc<AuthIpcClient>> {
    let read_fd = required_ipc_fd("VAUBAN_AUTH_IPC_READ")?;
    let write_fd = required_ipc_fd("VAUBAN_AUTH_IPC_WRITE")?;

    // SAFETY: We are early in startup, before spawning async tasks.
    // Both descriptors are parsed before either variable is removed, so a
    // parse error leaves the environment intact for the process exit path.
    unsafe {
        std::env::remove_var("VAUBAN_AUTH_IPC_READ");
        std::env::remove_var("VAUBAN_AUTH_IPC_WRITE");
    }

    let client = AuthIpcClient::new(read_fd, write_fd).map_err(|e| {
        let err = anyhow::anyhow!("Failed to initialize Auth IPC client: {e}");
        tracing::error!("{err:#}");
        err
    })?;
    tracing::info!("Auth IPC client initialized (running under supervisor)");
    Ok(client)
}

/// Read one supervisor-injected IPC descriptor.
fn required_ipc_fd(var: &str) -> anyhow::Result<std::os::unix::io::RawFd> {
    let raw = match std::env::var(var) {
        Ok(raw) => raw,
        Err(_) => {
            let err = anyhow::anyhow!(
                "{var} is not set. vauban-web must be launched under vauban-supervisor \
                 with every service wired up; standalone execution is not supported."
            );
            tracing::error!("{err:#}");
            return Err(err);
        }
    };
    parse_raw_fd(&raw).map_err(|e| {
        let err = anyhow::anyhow!("{var} must be a valid file descriptor: {e}");
        tracing::error!("{err:#}");
        err
    })
}

/// Parse a raw file descriptor. Non-numeric input is rejected.
fn parse_raw_fd(raw: &str) -> Result<std::os::unix::io::RawFd, std::num::ParseIntError> {
    raw.parse()
}

/// Initialize the vault crypto client if running under supervisor.
///
/// Returns Some(Arc<VaultCryptoClient>) if VAUBAN_VAULT_IPC_READ and VAUBAN_VAULT_IPC_WRITE
/// environment variables are set (running under supervisor), None otherwise.
fn init_vault_client() -> Option<Arc<VaultCryptoClient>> {
    use std::os::unix::io::RawFd;

    let read_fd: RawFd = match std::env::var("VAUBAN_VAULT_IPC_READ") {
        Ok(val) => match val.parse() {
            Ok(fd) => fd,
            Err(_) => return None,
        },
        Err(_) => return None,
    };

    let write_fd: RawFd = match std::env::var("VAUBAN_VAULT_IPC_WRITE") {
        Ok(val) => match val.parse() {
            Ok(fd) => fd,
            Err(_) => return None,
        },
        Err(_) => return None,
    };

    // Clear environment variables immediately for security
    // SAFETY: We are early in startup, before spawning async tasks
    unsafe {
        std::env::remove_var("VAUBAN_VAULT_IPC_READ");
        std::env::remove_var("VAUBAN_VAULT_IPC_WRITE");
    }

    match VaultCryptoClient::new(read_fd, write_fd) {
        Ok(client) => {
            tracing::info!("Vault crypto client initialized (running under supervisor)");
            Some(client)
        }
        Err(e) => {
            tracing::warn!("Failed to initialize vault crypto client: {}", e);
            None
        }
    }
}

/// Initialize the audit client.
///
/// Without `VAUBAN_AUDIT_IPC_READ` and `VAUBAN_AUDIT_IPC_WRITE`, set by the
/// supervisor, vauban-web refuses to start: an action whose audit line must
/// come first would otherwise run and leave no trace.
fn init_audit_client() -> anyhow::Result<Arc<vauban_web::ipc::AuditClient>> {
    let read_fd = required_ipc_fd("VAUBAN_AUDIT_IPC_READ")?;
    let write_fd = required_ipc_fd("VAUBAN_AUDIT_IPC_WRITE")?;

    // SAFETY: We are early in startup, before spawning async tasks.
    unsafe {
        std::env::remove_var("VAUBAN_AUDIT_IPC_READ");
        std::env::remove_var("VAUBAN_AUDIT_IPC_WRITE");
    }

    let client = vauban_web::ipc::AuditClient::new(read_fd, write_fd).map_err(|e| {
        let err = anyhow::anyhow!("Failed to initialize Audit IPC client: {e}");
        tracing::error!("{err:#}");
        err
    })?;
    tracing::info!("Audit client initialized (running under supervisor)");
    Ok(client)
}

// Early startup uses eprintln! because tracing may not be initialized yet.
// These are critical error paths that must be visible even without structured logging.
#[allow(clippy::print_stderr)]
fn main() -> ExitCode {
    match async_main() {
        Ok(respawn) => web_exit_code(respawn),
        Err(e) => {
            eprintln!("{e:#}");
            ExitCode::FAILURE
        }
    }
}

#[allow(clippy::print_stderr)]
#[tokio::main]
async fn async_main() -> Result<bool, Box<dyn std::error::Error>> {
    // Create server handle early for graceful shutdown.
    // The handle is shared with the supervisor IPC thread so it can trigger
    // graceful HTTP server shutdown instead of calling process::exit(0).
    let server_handle = axum_server::Handle::new();

    // Initialize supervisor client if running under supervisor
    // This must be done early, before any async runtime setup
    let (supervisor_client, boot_channels) = init_supervisor_client(server_handle.clone());
    let respawn_requested = Arc::new(AtomicBool::new(false));
    let shutdown_flag = supervisor_client
        .as_ref()
        .map(|s| s.shutdown_flag())
        .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    let pump_ctx = PumpCtx {
        server_handle: server_handle.clone(),
        shutdown: shutdown_flag,
        respawn_requested: Arc::clone(&respawn_requested),
    };
    let (tls_cert_rx, ldap_mapping_rx) = match boot_channels {
        Some(c) => (Some(c.tls_cert_rx), Some(c.ldap_mapping_rx)),
        None => (None, None),
    };

    // Install the default crypto provider for rustls (aws-lc-rs)
    // This must be done before any TLS operations
    // SAFETY: This is a startup invariant - the app cannot run without TLS
    #[allow(clippy::expect_used)]
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("Failed to install rustls crypto provider");

    // Load configuration from TOML files
    let config = Config::load().map_err(|e| {
        eprintln!("Failed to load configuration: {}", e);
        e
    })?;

    // Initialize tracing based on configuration
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| format!("vauban_web={},tower_http=info", config.logging.level).into());

    match config.logging.format {
        LogFormat::Json => {
            tracing_subscriber::registry()
                .with(filter)
                .with(
                    tracing_subscriber::fmt::layer()
                        .with_writer(shared::log_line::SingleLine)
                        .json(),
                )
                .init();
        }
        LogFormat::Text => {
            tracing_subscriber::registry()
                .with(filter)
                .with(tracing_subscriber::fmt::layer().with_writer(shared::log_line::SingleLine))
                .init();
        }
    }

    tracing::info!(
        environment = %config.environment.as_str(),
        "Starting VAUBAN Web"
    );

    // Install the configured brand name (`[product.brand].name`) into
    // the process-wide template cell so every Askama page picks up
    // the white-label wordmark in the sidebar's top-left corner. The
    // call is idempotent: only the first value wins, matching the
    // boot-config-only contract documented on `set_brand_name`.
    vauban_web::templates::base::set_brand_name(config.product.brand.name.clone());
    tracing::info!(brand = %config.product.brand.name, "Brand name installed");

    // ========================================================================
    // PHASE 1: Open all resources BEFORE entering Capsicum sandbox
    // After cap_enter(), no new file descriptors can be opened.
    // ========================================================================

    // 1. Obtain listening socket: either from supervisor (SCM_RIGHTS) or bind directly
    let addr: SocketAddr = format!("{}:{}", config.server.host, config.server.port)
        .parse()
        .map_err(|e| format!("Invalid address: {}", e))?;

    let std_listener = if let Some(ref sup) = supervisor_client {
        if let Some(fd_socket) = sup.fd_passing_socket() {
            use shared::ipc::recv_fd;
            let owned_fd = recv_fd(fd_socket).map_err(|e| {
                format!("Failed to receive listening socket from supervisor: {}", e)
            })?;
            let listener = unsafe {
                use std::os::unix::io::FromRawFd;
                std::net::TcpListener::from_raw_fd(std::os::unix::io::IntoRawFd::into_raw_fd(
                    owned_fd,
                ))
            };
            tracing::info!(address = %addr, "Received pre-bound listening socket from supervisor");
            listener
        } else {
            tracing::warn!("Running under supervisor but no FD passing socket, binding directly");
            let tokio_listener = tokio::net::TcpListener::bind(addr).await.map_err(|e| {
                eprintln!("Failed to bind to {}: {}", addr, e);
                e
            })?;
            tokio_listener.into_std().map_err(|e| {
                eprintln!("Failed to convert listener: {}", e);
                e
            })?
        }
    } else {
        let tokio_listener = tokio::net::TcpListener::bind(addr).await.map_err(|e| {
            eprintln!("Failed to bind to {}: {}", addr, e);
            e
        })?;
        let listener = tokio_listener.into_std().map_err(|e| {
            eprintln!("Failed to convert listener: {}", e);
            e
        })?;
        tracing::info!(address = %addr, "Socket bound for HTTPS");
        listener
    };

    // 2. Load TLS configuration
    //    Under supervisor: wait for TlsCertProvision from IPC (cert data in memory).
    //    In dev mode: read certificate files from disk.
    //    When ACME is enabled, returns a dynamic resolver for zero-downtime
    //    certificate rotation and TLS-ALPN-01 challenge support.
    let tls_cert_data = if let Some(rx) = tls_cert_rx {
        use std::time::Duration;
        match rx.recv_timeout(Duration::from_secs(10)) {
            Ok(data) => {
                tracing::info!("Received TLS certificate data from supervisor via IPC");
                Some(data)
            }
            Err(e) => {
                tracing::warn!(
                    "Failed to receive TLS certificate from supervisor: {e}, falling back to files"
                );
                None
            }
        }
    } else {
        None
    };

    // LDAPS mapping: when LDAP is enabled, the supervisor always sends
    // WebLdapMappingProvision pre-seal. Missing provision refuses boot
    // (web does not treat its own TOML aggregation_enabled as authority).
    let ldap_mapping = if config.auth.ldaps.enabled {
        use std::time::Duration;
        let rx = ldap_mapping_rx
            .ok_or("auth.ldaps.enabled but no supervisor mapping channel (refuse boot)")?;
        match rx.recv_timeout(Duration::from_secs(10)) {
            Ok(data) => {
                let rt =
                    vauban_web::services::ldap_aggregation::LdapMappingRuntime::from_provision(
                        data.aggregation_enabled,
                        &data.file_bytes,
                        config.auth.ldaps.aggregation_fail_closed_threshold,
                    )?;
                tracing::info!(
                    aggregation_enabled = rt.aggregation_enabled,
                    "LDAP mapping provision compiled"
                );
                Some(Arc::new(rt))
            }
            Err(e) => {
                return Err(format!("timed out waiting for WebLdapMappingProvision: {e}").into());
            }
        }
    } else {
        let _ = ldap_mapping_rx;
        None
    };

    // Keep a copy of the cert PEM for extract_cert_info (needed for ACME scheduling)
    let supervisor_cert_pem = tls_cert_data.as_ref().map(|d| d.cert_pem.clone());

    let (tls_config, acme_resolver) =
        load_tls_config(&config, tls_cert_data).await.map_err(|e| {
            eprintln!("Failed to load TLS configuration: {}", e);
            e
        })?;
    tracing::debug!(
        acme_resolver = acme_resolver.is_some(),
        "TLS configuration loaded"
    );

    // Register ACME resolver with supervisor IPC handler (if both are available).
    // This allows the supervisor to send ACME challenge/cert messages to the resolver.
    if let Some(ref resolver) = acme_resolver
        && let Some(ref sup) = supervisor_client
    {
        sup.set_acme_resolver(Arc::clone(resolver));
    }

    // Extract certificate metadata BEFORE cap_enter() (file I/O forbidden after).
    // Under supervisor: use PEM data received via IPC. Otherwise: read from file.
    let cert_expiry = if config.server.tls.acme.as_ref().is_some_and(|a| a.enabled) {
        let cert_info_result = if let Some(ref pem) = supervisor_cert_pem {
            tasks::extract_cert_info_from_pem(pem)
        } else {
            tasks::extract_cert_info(&config.server.tls.cert_path)
        };
        match cert_info_result {
            Ok(info) => {
                let self_signed = info.self_signed;
                let expiry = Arc::new(tasks::CertExpiry::new(info));
                tracing::info!(
                    days_remaining = expiry.days_remaining(),
                    self_signed = self_signed,
                    cert_path = %config.server.tls.cert_path,
                    "Certificate metadata extracted before sandbox"
                );
                Some(expiry)
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "Failed to extract certificate metadata, renewal will be requested immediately"
                );
                let info = tasks::CertInfo {
                    not_after_epoch: 0,
                    self_signed: true,
                };
                Some(Arc::new(tasks::CertExpiry::new(info)))
            }
        }
    } else {
        None
    };

    // Register cert expiry tracker with supervisor so AcmeCertActivate updates it.
    if let Some(ref expiry) = cert_expiry
        && let Some(ref sup) = supervisor_client
    {
        sup.set_cert_expiry(Arc::clone(expiry));
    }

    // 3. Create database pool with all connections pre-established (sandbox mode)
    // Uses fixed-size pool where all connections are validated at startup
    let db_pool = create_pool_sandboxed(&config).await.map_err(|e| {
        eprintln!("Failed to create database pool: {}", e);
        e
    })?;

    vauban_web::services::asset_membership::warn_if_single_group_mode_inconsistent_with_data(
        &db_pool,
        config.assets.allow_multiple_groups_per_asset,
    )
    .await;

    // SECURITY (boot invariant): the singleton "All assets" virtual group
    // MUST exist before we serve traffic. Without it, list_accessible_asset_ids
    // and can_access_asset would silently degrade (every virtual rule would
    // have no effect), making policy evaluation diverge from vauban-access's
    // own view -- the proxy-side AccessGuard would then disagree with the
    // UI-side decision, which is a hard "fail loud" condition.
    {
        let mut conn = db_pool.get().await.map_err(|e| {
            eprintln!(
                "Failed to acquire DB connection for virtual-group boot check: {}",
                e
            );
            e
        })?;
        vauban_web::services::virtual_group::init_or_die(&mut conn)
            .await
            .map_err(|e| {
                eprintln!(
                    "Boot-time virtual 'All assets' group invariant check failed: {}. \
                     Re-run migration 20260424000000_virtual_asset_group_all to recover.",
                    e
                );
                e
            })?;
    }

    // Register DB pool and Tokio handle with supervisor for admin command processing.
    // The supervisor IPC thread (sync) uses block_on(handle) to run async DB ops.
    if let Some(ref sup) = supervisor_client {
        sup.set_admin_pool(db_pool.clone());
        sup.set_tokio_handle(tokio::runtime::Handle::current());
    }

    // 4. Create cache client (in-memory no-op; opens no socket).
    let cache = create_cache_client(&config).await.map_err(|e| {
        eprintln!("Failed to create cache client: {}", e);
        e
    })?;
    tracing::info!("Cache initialized (in-memory no-op)");

    // 5. Create auth service (may open files for key material)
    let auth_service = AuthService::new(config.clone()).map_err(|e| {
        eprintln!("Failed to create auth service: {}", e);
        e
    })?;

    // 5a. Global client IP ACL: parsed ONCE at boot (fail-closed -- an
    // invalid CIDR already stopped `Config::load_with_environment`, this
    // re-parse can only fail if the config was mutated in between).
    let client_acl = Arc::new(config.security.parsed_client_acl().map_err(|e| {
        eprintln!("Failed to parse [security] allowed_client_networks: {}", e);
        vauban_web::error::AppError::Config(e)
    })?);
    if client_acl.is_enabled() {
        tracing::info!(networks = client_acl.len(), "client IP ACL enabled");
    }
    // 5b. The one proxy header the client address is read from.
    vauban_web::middleware::set_client_ip_header(
        config
            .security
            .parsed_client_ip_header()
            .map_err(vauban_web::error::AppError::Config)?,
    );

    // 6. Create other services (no file access needed)
    let broadcast = BroadcastService::new();
    tracing::debug!("Broadcast service initialized");

    let user_connections = vauban_web::services::connections::UserConnectionRegistry::new();
    let ws_counter = vauban_web::services::connections::WsConnectionCounter::new(
        config.websocket.max_connections_per_user,
    );
    tracing::info!(
        max_per_user = config.websocket.max_connections_per_user,
        "WebSocket connection counter initialized"
    );

    // 7. Create rate limiter. In-memory, single-process, sandbox-safe: it
    // never opens a socket, so there is nothing to pre-establish before the
    // sandbox gate below.
    let rate_limiter = RateLimiter::in_memory();
    tracing::info!(
        "Rate limiter initialized (backend: in-memory, login limit: {}/min)",
        config.security.rate_limit_per_minute
    );

    // 8. Static files are embedded in the binary (see static_assets module).
    //    No filesystem access needed - files are compiled in via include_bytes!().
    tracing::info!(
        files = vauban_web::static_assets::STATIC_FILES.len(),
        "Static assets compiled into binary"
    );

    // ========================================================================
    // PHASE 2: Enter Capsicum sandbox (point of no return)
    // After this, no new file descriptors can be opened.
    // ========================================================================

    let _sealed = enter_sandbox(
        &std_listener,
        supervisor_client
            .as_ref()
            .and_then(|s| s.fd_passing_socket()),
    )?;

    // ========================================================================
    // PHASE 3: Build application and serve requests
    // All resources are now pre-opened, running in sandbox mode.
    // ========================================================================

    // Create SSH proxy client if running under supervisor
    let ssh_proxy = init_ssh_proxy_client();

    if let Some(ref client) = ssh_proxy {
        let client_clone = Arc::clone(client);
        spawn_ipc_pump(
            "ssh_proxy",
            async move { client_clone.process_incoming().await },
            pump_ctx.clone(),
        );
        tracing::info!("SSH proxy IPC processing task started");
    }

    // Create RDP proxy client if running under supervisor
    let rdp_proxy = init_rdp_proxy_client();

    // Spawn RDP proxy IPC processing task if client is available
    if let Some(ref client) = rdp_proxy {
        let client_clone = Arc::clone(client);
        spawn_ipc_pump(
            "rdp_proxy",
            async move { client_clone.process_incoming().await },
            pump_ctx.clone(),
        );
        tracing::info!("RDP proxy IPC processing task started");
    }

    // Create IACS proxy client if running under supervisor
    // (per-asset target resolution). IPC processing starts after
    // `AppState` is built so tunnel-close can enqueue hydration.
    // Boot Snapshot resync runs AFTER the IPC pump is started (below).
    let proxy_iacs = init_iacs_proxy_client();

    // Create MCP proxy client if running under supervisor.
    // IPC pump starts after AppState so McpProxyReady can reap leftover rows.
    let proxy_mcp = init_mcp_proxy_client();
    let proxy_db = init_db_proxy_client(config.ssh.database.enabled);

    // Create vault crypto client if running under supervisor
    let vault_client = init_vault_client();

    // Spawn vault IPC processing task if client is available
    if let Some(ref client) = vault_client {
        let client_clone = Arc::clone(client);
        spawn_ipc_pump(
            "vault",
            async move { client_clone.process_incoming().await },
            pump_ctx.clone(),
        );
        tracing::info!("Vault IPC processing task started");
    }

    // Create audit client if running under supervisor and spawn its ack/nack
    // reader. Emissions flow through `services::audit::emit_audit{,_critical}`.
    let audit_client = init_audit_client()?;
    vauban_web::services::audit::needs_the_audit(true);
    if let Some(sup) = &supervisor_client {
        sup.set_admin_audit(Arc::clone(&audit_client));
    }
    {
        let client_clone = Arc::clone(&audit_client);
        spawn_ipc_pump(
            "audit",
            async move { client_clone.process_incoming().await },
            pump_ctx.clone(),
        );
        tracing::info!("Audit IPC processing task started");
    }

    // Create Access IPC client (mandatory - hard fail if not running under
    // supervisor). Casbin is essential; there is no standalone fallback.
    let access_client = init_access_client()?;

    // Spawn Access IPC processing task (always present in production).
    {
        let client_clone = Arc::clone(&access_client);
        spawn_ipc_pump(
            "access",
            async move { client_clone.process_incoming().await },
            pump_ctx.clone(),
        );
        tracing::info!("Access IPC processing task started");
    }

    // Auth IPC is mandatory. Password hashing and LDAPS have no local fallback.
    let auth_ipc_client = init_auth_client()?;

    {
        let client_clone = Arc::clone(&auth_ipc_client);
        spawn_ipc_pump(
            "auth",
            async move { client_clone.process_incoming().await },
            pump_ctx.clone(),
        );
        tracing::info!("Auth IPC processing task started");
    }

    // Sacrifice Argon2 hash for login timing equalization. Minted by
    // vauban-auth (after the pump is running) from a random throwaway
    // password, so the PHC parameters match stored user hashes. A login
    // failure that skips the real credential check (unknown user,
    // ACL-denied IP) then pays the same verification cost (SEC-04/05).
    let login_timing_sacrifice_hash = Arc::new(
        auth_ipc_client
            .hash_password(&uuid::Uuid::new_v4().to_string())
            .await
            .map_err(|e| {
                eprintln!("Failed to mint login timing sacrifice hash via auth IPC: {e}");
                e
            })?,
    );

    // Build mailer (Issue #10). The dispatcher task owns the same
    // Notify; HTTP handlers fire `notify_one()` after a successful
    // `Mailer::queue` to wake the task. When `[mailer]` is disabled,
    // the Mailer turns into a no-op (queue() returns Ok without
    // touching the DB) so handlers do not need to special-case it.
    let mailer = vauban_web::services::mailer::Mailer::new(
        std::sync::Arc::new(tokio::sync::Notify::new()),
        config.mailer.enabled,
        config.mailer.max_attempts,
    );

    // Bastion Watch dashboard plumbing. Both trackers are cheap to
    // create (a few atomics) and shared across the SYSTEM HEALTH
    // tile, the HTTP middleware, and the dashboard pusher.
    let http_rate =
        std::sync::Arc::new(vauban_web::services::system_health::HttpRateTracker::new());
    let live_session_history =
        std::sync::Arc::new(vauban_web::services::system_health::LiveSessionHistory::default());
    let broker_latency_tracker = supervisor_client
        .as_ref()
        .map(|c| std::sync::Arc::clone(c.broker_latency()))
        .unwrap_or_else(|| {
            // Dev mode without supervisor: stand-alone tracker that
            // never receives samples (snapshot stays empty / "n/a").
            std::sync::Arc::new(
                vauban_web::services::broker_latency::BrokerLatencyTracker::default(),
            )
        });
    let iacs_recording_telemetry =
        vauban_web::services::system_health::IacsRecordingTelemetry::default();
    let system_health_cache = std::sync::Arc::new(
        vauban_web::services::system_health::SystemHealthCache::new(
            db_pool.clone(),
            broker_latency_tracker,
            http_rate.clone(),
            Some(iacs_recording_telemetry.clone()),
        )
        .with_sql_listener(config.ssh.database.enabled, proxy_db.clone()),
    );

    // Create application state
    let app_state = AppState {
        config: config.clone(),
        db_pool: db_pool.clone(),
        cache,
        auth_service,
        broadcast: broadcast.clone(),
        user_connections,
        ws_counter,
        rate_limiter,
        ssh_proxy: ssh_proxy.clone(),
        rdp_proxy: rdp_proxy.clone(),
        proxy_iacs,
        // Off, no proxy runs and nobody reads the pipe.
        proxy_mcp: proxy_mcp.filter(|_| config.mcp.enabled),
        proxy_db: proxy_db.clone(),
        supervisor: supervisor_client.clone(),
        vault_client,
        audit_client: Some(audit_client),
        access_client,
        auth_ipc_client: Some(auth_ipc_client),
        mailer,
        http_rate,
        live_session_history,
        system_health_cache,
        iacs_recording_telemetry,
        pending_mfa: vauban_web::services::pending_mfa::PendingMfaStore::new(),
        live_observation: vauban_web::services::live_observation::LiveObservationHub::new(
            &config.live_observation,
        ),
        client_acl,
        login_timing_sacrifice_hash,
        host_identity_verifier: Arc::new(
            vauban_web::services::vault_provenance::ProxyHostIdentityVerifier,
        ),
        vault_provenance: vauban_web::services::vault_provenance::ProvenanceCache::new(),
        ldap_mapping,
    };

    // Bind DB pool for SSH/RDP RecordingLossObserved (process_incoming already running).
    if let Some(ref client) = app_state.ssh_proxy {
        client.set_db_pool(db_pool.clone()).await;
        // Reports of the SFTP listener need the whole state (session
        // row, lists, journal hydration).
        client.set_app_state(app_state.clone()).await;
    }
    if let Some(ref client) = app_state.rdp_proxy {
        client.set_db_pool(db_pool.clone()).await;
    }

    // MCP control pipe. `set_runtime` needs the finished AppState (drift
    // and envelope notifies write `proxy_sessions`). The pump must run
    // before any hop-1 `open_session`: without it `McpSessionOpened`
    // is never delivered and the correlated request times out.
    if let Some(ref client) = app_state.proxy_mcp {
        client.set_runtime(app_state.clone());
        if let Some(data) = init_mcp_data_client() {
            data.set_relay_timeout(std::time::Duration::from_secs(
                app_state.config.mcp.relay_timeout_seconds,
            ));
            client.set_data(Arc::clone(&data));
            spawn_ipc_pump(
                "mcp_data",
                async move { data.process_incoming().await },
                pump_ctx.clone(),
            );
        }
        // Exactly one reader on this pipe: a second pump would split frames.
        let client_clone = Arc::clone(client);
        let reap_state = app_state.clone();
        spawn_ipc_pump(
            "mcp_proxy",
            async move {
                // Beside the pump: a slow database does not keep the answers
                // of the first opens waiting, and those visits are not cut.
                let boot_state = reap_state.clone();
                let since = client_clone.linked_at();
                tokio::spawn(async move {
                    // First: such a visit ends for its drift, not for the restart.
                    vauban_web::services::mcp_drift::finish_left_over_sanctions(&boot_state).await;
                    vauban_web::services::mcp_recheck::reap_left_over_visits(&boot_state, since)
                        .await;
                });
                let result = client_clone.process_incoming().await;
                vauban_web::services::mcp_recheck::terminate_live_mcp_on_proxy_restart(&reap_state)
                    .await;
                result
            },
            pump_ctx.clone(),
        );
        tracing::info!("MCP proxy IPC processing task started");
    }
    vauban_web::services::mcp_recheck::settle_when_off(&app_state);

    // SQL proxy pipe: its state ("ready") and its reports. Exactly one
    // reader. When the pipe ends the service is unavailable again and
    // the linked restart is asked, as for the other proxies.
    if let Some(ref client) = app_state.proxy_db {
        let client_clone = Arc::clone(client);
        let event_state = app_state.clone();
        spawn_ipc_pump(
            "db_proxy",
            async move {
                client_clone
                    .process_incoming(|message| {
                        let state = event_state.clone();
                        async move {
                            vauban_web::services::db_mandate::on_proxy_event(&state, message).await;
                        }
                    })
                    .await
            },
            pump_ctx.clone(),
        );
        tracing::info!("SQL proxy IPC processing task started");
    }

    // VAU-008: periodically evict abandoned MFA enrolment candidates so the
    // in-memory store cannot grow unbounded. Lazy eviction on read already
    // covers correctness; this sweep just bounds memory.
    {
        let pending_mfa = app_state.pending_mfa.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(300));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                pending_mfa.sweep();
            }
        });
    }

    if let Some(ref client) = app_state.proxy_iacs {
        let client_clone = Arc::clone(client);
        let state_for_iacs = app_state.clone();
        spawn_ipc_pump(
            "iacs_proxy",
            async move {
                client_clone
                    .process_incoming_with_state(
                        state_for_iacs.broadcast.clone(),
                        state_for_iacs.db_pool.clone(),
                        state_for_iacs,
                    )
                    .await
            },
            pump_ctx.clone(),
        );
        tracing::info!("IACS proxy IPC processing task started");
    }

    // ========================================================================
    // IACS tunnel boot resync via Snapshot IPC
    // ========================================================================
    // Must run AFTER the proxy_iacs pump is spawned so
    // `snapshot_tunnels` can receive `IacsTunnelSnapshotResponse`.
    // Proxy is the authority for which tunnels are alive; DB rows
    // are rehydrated or terminated to match.
    if config.industrial.enabled {
        if let Some(ref client) = app_state.proxy_iacs {
            match vauban_web::services::iacs_tunnel::reconcile_iacs_from_proxy_snapshot(
                &db_pool,
                client.as_ref(),
            )
            .await
            {
                Ok(stats) => tracing::info!(
                    rehydrated = stats.rehydrated,
                    terminated_db = stats.terminated_db,
                    terminated_proxy = stats.terminated_proxy,
                    "iacs_tunnel: boot resync from proxy snapshot complete"
                ),
                Err(e) => tracing::error!(
                    error = %e,
                    "iacs_tunnel: boot resync from proxy snapshot failed"
                ),
            }
        } else {
            tracing::error!("industrial.enabled but proxy_iacs absent — IACS boot resync skipped");
        }
    }

    // IACS tunnels are served exclusively by `vauban-proxy-iacs`.
    // The revocation / TTL watchdog runs in vauban-web (DB pool) and
    // dispatches `IacsTunnelTerminate` over IPC when a client is wired.
    if config.industrial.enabled {
        if app_state.proxy_iacs.is_none() {
            tracing::error!(
                "iacs_tunnel: industrial.enabled but proxy-iacs IPC client is \
                 absent -- IACS tunnels cannot be served (fail-closed). Run \
                 under vauban-supervisor so vauban-proxy-iacs is attached."
            );
        }
        let pool = app_state.db_pool.clone();
        let tunnel_cfg = config.industrial.iacs_tunnel.clone();
        let proxy_iacs_for_wd = app_state.proxy_iacs.clone();
        let _watchdog = vauban_web::services::iacs_tunnel::spawn_watchdog_with_proxy_iacs(
            pool,
            tunnel_cfg,
            proxy_iacs_for_wd,
        );
        tracing::info!("iacs_tunnel: revocation watchdog spawned (proxy-iacs IPC mode)");
    } else {
        tracing::info!(
            industrial_enabled = config.industrial.enabled,
            "iacs_tunnel: surface idle (industrial.enabled = false)"
        );
    }

    // Start background tasks for WebSocket updates
    start_dashboard_tasks(broadcast, db_pool.clone(), config.industrial.enabled).await;

    // Start cleanup tasks for expired/idle sessions and API keys
    // (Issue #8: idle_timeout drives the auth_sessions purge predicate).
    // Issue #29 v1.4: cleanup also enqueues recording hydration for
    // every session it transitions to terminated/disconnected, hence
    // the `app_state.clone()` instead of just `db_pool`.
    start_cleanup_tasks(app_state.clone(), config.security.session_idle_timeout_secs).await;
    // Safety net for every protocol: re-asks access for live sessions and
    // resends lost terminates. Instant cuts happen at the mutation site.
    vauban_web::services::policy_recheck::spawn_policy_recheck(app_state.clone());
    if config.mcp.enabled {
        vauban_web::services::mcp_recheck::spawn_recheck(app_state.clone());
        // Drift mails left due by a restart or a failed send.
        vauban_web::services::mcp_drift_mail::spawn_sweep(app_state.clone());
    }

    // Recording integrity hydrator (issue #29 / UX-28 v1.4):
    // recomputes the dashboard snapshot every second and broadcasts
    // per-tile HTML fragments via `WsChannel::DashboardStats`. It
    // self-throttles when no subscriber is connected, so the cost is
    // zero on an idle bastion.
    vauban_web::tasks::dashboard_pusher::start_dashboard_pusher(app_state.clone());

    // Recording integrity hydrator (issue #29 / UX-28 v1.4):
    // event-driven. PRIMARY path = per-call-site `enqueue_hydration`
    // after every UPDATE disconnected_at (~5s latency). At boot we
    // run a one-shot bootstrap to rattrape the backlog (legacy
    // recordings + sessions in-flight during a downtime), then
    // schedule a daily reconciliation cron in the configured IANA timezone
    // as SAFETY NET. Requires the supervisor (FD passing for `meta.json`);
    // silently skipped without one (development mode).
    if config.recording.hydration_enabled
        && let Some(ref sup) = supervisor_client
        && let Ok(cron_tz) = config.recording.daily_cron_timezone()
    {
        let handle = tokio::runtime::Handle::current();
        let missing_meta_grace =
            std::time::Duration::from_secs(config.recording.hydration_missing_meta_grace_secs);
        // Boot bootstrap: detached, one-shot, exits when backlog empty.
        // Pass the live broadcast handle so any hydration the bootstrap
        // performs at boot also fires `recording_hydrated` WS events
        // (Recording Details / List pages auto-refresh without polling).
        std::mem::drop(vauban_web::tasks::run_bootstrap_hydration(
            &handle,
            db_pool.clone(),
            Arc::clone(sup),
            config.recording.hydration_batch_size,
            config.recording.storage_path.clone(),
            missing_meta_grace,
            app_state.broadcast.clone(),
            app_state.audit_client.clone(),
        ));
        // Daily reconciliation: SAFETY NET, runs once a day.
        vauban_web::tasks::start_daily_reconciliation(
            handle,
            db_pool.clone(),
            Arc::clone(sup),
            config.recording.hydration_batch_size,
            config.recording.storage_path.clone(),
            missing_meta_grace,
            cron_tz,
            config.recording.hydration_daily_cron_hour,
            app_state.broadcast.clone(),
            app_state.audit_client.clone(),
        );
    } else if config.recording.hydration_enabled {
        tracing::info!(
            "recording hydrator disabled: no supervisor (development mode without SCM_RIGHTS)"
        );
    } else {
        tracing::info!("recording hydrator disabled by config");
    }

    // Recording retention reaper: purge aged / quota-exceeded recordings
    // (TOML-only config). At boot we run a one-shot bootstrap (mirrors
    // the hydrator), then schedule a daily cron as SAFETY NET.
    // Requires supervisor for disk delete.
    if config.recording.retention_enabled
        && let Some(ref sup) = supervisor_client
        && let Ok(cron_tz) = config.recording.daily_cron_timezone()
    {
        let handle = tokio::runtime::Handle::current();
        let retention_config = vauban_web::tasks::RecordingRetentionTaskConfig {
            retention_days: config.recording.retention_days,
            max_size_gib: config.recording.retention_max_size_gib,
            batch_size: config.recording.retention_batch_size,
            storage_base: config.recording.storage_path.clone(),
            cron_tz,
            cron_hour: config.recording.retention_daily_cron_hour,
            audit: app_state.audit_client.clone(),
        };
        std::mem::drop(vauban_web::tasks::run_bootstrap_retention(
            &handle,
            db_pool.clone(),
            Arc::clone(sup),
            retention_config.clone(),
        ));
        vauban_web::tasks::start_recording_retention(
            handle,
            db_pool.clone(),
            Arc::clone(sup),
            retention_config,
        );
    } else if config.recording.retention_enabled {
        tracing::info!(
            "recording retention disabled: no supervisor (development mode without SCM_RIGHTS)"
        );
    } else {
        tracing::info!("recording retention disabled by config");
    }

    // Start ACME certificate monitoring task (if enabled)
    if let Some(ref acme_config) = config.server.tls.acme
        && acme_config.enabled
        && let (Some(resolver), Some(expiry)) = (&acme_resolver, &cert_expiry)
    {
        tasks::start_acme_monitoring(
            acme_config.clone(),
            config.server.tls.cert_path.clone(),
            config.server.tls.key_path.clone(),
            supervisor_client.clone(),
            Arc::clone(resolver),
            Arc::clone(expiry),
        )
        .await;
    }

    // The seals of recordings, those that came while web was starting first.
    if let Some(seals) = app_state
        .audit_client
        .as_ref()
        .and_then(|audit| audit.take_seals())
    {
        tokio::spawn(vauban_web::services::recording_evidence::follow(
            app_state.clone(),
            seals,
        ));
    }

    // Build application router
    let app = create_app(app_state).await?;

    tracing::info!(
        address = %addr,
        cert = %config.server.tls.cert_path,
        sandbox = %cfg!(target_os = "freebsd"),
        "HTTPS server listening (TLS 1.3 only)"
    );

    // Ensure non-blocking mode: tokio's into_std() may reset to blocking,
    // and SCM_RIGHTS sockets are blocking by default. axum-server panics
    // if the socket is blocking when registering with the tokio reactor.
    std_listener
        .set_nonblocking(true)
        .map_err(|e| format!("Failed to set listener to non-blocking: {}", e))?;

    axum_server::from_tcp_rustls(std_listener, tls_config)?
        .handle(server_handle)
        .serve(app.into_make_service_with_connect_info::<SocketAddr>())
        .await?;

    Ok(respawn_requested.load(Ordering::SeqCst)
        || vauban_web::ipc::pump::RESPAWN_REQUESTED.load(Ordering::SeqCst))
}

/// Enter the process sandbox (point of no return).
///
/// Delegates to the multi-OS [`shared::sandbox`] abstraction via the
/// canonical `web_server` profile:
/// - FreeBSD: Capsicum `cap_enter()`. We deliberately do NOT limit per-fd
///   rights on the listener -- tokio/axum need a hard-to-enumerate right set
///   (accept, fcntl, ioctl, poll events, ...), so `cap_enter()` is the wall.
/// - Linux: `PR_SET_NO_NEW_PRIVS` + Landlock + seccomp (the listener drives
///   the `accept4` allowance).
/// - OpenBSD: `pledge` + `unveil`.
/// - dev platforms (macOS): warns and continues unconfined.
///
/// Returns the [`shared::sandbox::Entered`] witness; the caller holds it for
/// the lifetime of the server so the request loop cannot run un-sandboxed.
fn enter_sandbox(
    listener: &std::net::TcpListener,
    fd_passing_socket: Option<std::os::unix::io::RawFd>,
) -> Result<shared::sandbox::Entered, Box<dyn std::error::Error>> {
    use std::os::unix::io::AsRawFd;

    // The fd-passing socket receives delegated fds (recordings, SMTP) via
    // SCM_RIGHTS after the sandbox is sealed: it must be declared as an
    // fd receiver so OpenBSD keeps the `recvfd` pledge promise.
    let profile = shared::sandbox::profiles::web_server(listener.as_raw_fd(), fd_passing_socket);
    let sealed = shared::sandbox::enter_sandbox(profile)
        .map_err(|e| format!("Failed to enter sandbox: {}", e))?;

    if sealed.is_active() {
        tracing::info!("Entered sandbox");
    }
    Ok(sealed)
}

/// TLS 1.3 only, with the aws-lc-rs provider the process installs at startup.
///
/// `builder_with_protocol_versions` took that provider implicitly and is
/// deprecated. The explicit builder fails only when the provider does not
/// offer TLS 1.3.
fn tls13_server_builder() -> Result<
    rustls::ConfigBuilder<rustls::ServerConfig, rustls::server::WantsServerCert>,
    rustls::Error,
> {
    rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map(|builder| builder.with_no_client_auth())
}

/// Load TLS configuration from certificate files.
/// Configures rustls for TLS 1.3 only (no TLS 1.2 or lower).
///
/// When ACME is enabled, returns an `AcmeResolver` that supports dynamic
/// certificate rotation and TLS-ALPN-01 challenges. The resolver is wrapped
/// in an `Arc` so it can be shared with the IPC handler for certificate updates.
///
/// When ACME is disabled, uses a static certificate configuration.
/// When `tls_cert_data` is provided (from supervisor IPC), uses the PEM data directly
/// without any filesystem access to certificate files.
async fn load_tls_config(
    config: &Config,
    tls_cert_data: Option<vauban_web::ipc::TlsCertData>,
) -> Result<
    (
        RustlsConfig,
        Option<Arc<vauban_web::acme::resolver::AcmeResolver>>,
    ),
    Box<dyn std::error::Error>,
> {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};
    use vauban_web::acme::resolver::AcmeResolver;

    let acme_enabled = config.server.tls.acme.as_ref().is_some_and(|a| a.enabled);

    // Resolve PEM data: either from supervisor IPC or from files.
    // The private key stays inside SensitiveString (zeroized on drop) and is
    // only briefly exposed via as_str() for parsing into PrivateKeyDer.
    let (cert_pem_data, key_pem_sensitive) = if let Some(cert_data) = tls_cert_data {
        (cert_data.cert_pem, cert_data.key_pem)
    } else {
        // Dev mode: read from files
        let cert_path = &config.server.tls.cert_path;
        let key_path = &config.server.tls.key_path;

        let cert_exists = std::path::Path::new(cert_path).exists();
        let key_exists = std::path::Path::new(key_path).exists();

        if !cert_exists || !key_exists {
            if let Some(acme_config) = config.server.tls.acme.as_ref()
                && acme_config.enabled
            {
                tracing::warn!(
                    cert_path = %cert_path,
                    key_path = %key_path,
                    "Certificate files not found, generating self-signed bootstrap certificate for ACME"
                );
                let resolver = Arc::new(AcmeResolver::new(Arc::new(
                    vauban_web::acme::resolver::generate_self_signed_cert(
                        &acme_config.domains,
                        cert_path,
                        key_path,
                    )?,
                )));

                let mut server_config = tls13_server_builder()?
                    .with_cert_resolver(Arc::clone(&resolver) as Arc<dyn ResolvesServerCert>);

                server_config.alpn_protocols =
                    vec![b"h2".to_vec(), b"http/1.1".to_vec(), b"acme-tls/1".to_vec()];

                tracing::info!(
                    "TLS configured with self-signed bootstrap certificate (ACME will replace it)"
                );

                return Ok((
                    RustlsConfig::from_config(Arc::new(server_config)),
                    Some(resolver),
                ));
            }

            if !cert_exists {
                return Err(format!(
                    "TLS certificate not found: {}. Run scripts/generate-dev-certs.sh for development.",
                    cert_path
                )
                .into());
            }
            return Err(format!("TLS private key not found: {}", key_path).into());
        }

        use shared::messages::SensitiveString;
        use zeroize::Zeroize;

        let cert_pem = std::fs::read_to_string(cert_path)?;
        let mut key_pem = std::fs::read_to_string(key_path)?;
        let key_sensitive = SensitiveString::new(key_pem.clone());
        key_pem.zeroize();
        (cert_pem, key_sensitive)
    };

    // Parse PEM data into cert chain and private key
    let cert_pem_bytes = cert_pem_data.as_bytes();
    let cert_chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem_bytes)
        .filter_map(|cert| cert.ok())
        .collect();

    if cert_chain.is_empty() {
        return Err("No valid certificates found in certificate data".into());
    }

    // Load CA chain if provided (for intermediate certificates, file-based only)
    let mut full_chain = cert_chain;
    if let Some(ca_path) = &config.server.tls.ca_chain_path
        && std::path::Path::new(ca_path).exists()
    {
        use std::fs::File;
        use std::io::BufReader;
        let ca_file = File::open(ca_path)?;
        let mut ca_reader = BufReader::new(ca_file);
        let ca_certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_reader_iter(&mut ca_reader)
                .filter_map(|cert| cert.ok())
                .collect();
        full_chain.extend(ca_certs);
    }

    // Parse private key from PEM data -- brief exposure via as_str(),
    // key_pem_sensitive is zeroized when it goes out of scope.
    let key_pem_bytes = key_pem_sensitive.as_str().as_bytes();
    let private_key = PrivateKeyDer::from_pem_slice(key_pem_bytes)
        .map_err(|e| format!("No valid private key found in key data: {}", e))?;
    drop(key_pem_sensitive);

    if acme_enabled {
        // ACME mode: use dynamic resolver for zero-downtime cert rotation
        // and TLS-ALPN-01 challenge support.
        let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&private_key)
            .map_err(|e| format!("Unsupported key type: {}", e))?;
        let certified_key = Arc::new(rustls::sign::CertifiedKey::new(full_chain, signing_key));

        let resolver = Arc::new(AcmeResolver::new(certified_key));

        let mut server_config = tls13_server_builder()?
            .with_cert_resolver(Arc::clone(&resolver) as Arc<dyn ResolvesServerCert>);

        // Advertise both h2 and acme-tls/1 ALPN protocols
        server_config.alpn_protocols =
            vec![b"h2".to_vec(), b"http/1.1".to_vec(), b"acme-tls/1".to_vec()];

        tracing::info!(
            "TLS configured with ACME dynamic resolver (TLS 1.3 only, TLS-ALPN-01 enabled)"
        );

        Ok((
            RustlsConfig::from_config(Arc::new(server_config)),
            Some(resolver),
        ))
    } else {
        // Static mode: standard certificate, no ACME support.
        let server_config = tls13_server_builder()?.with_single_cert(full_chain, private_key)?;

        tracing::debug!(
            "TLS configured: TLS 1.3 only, {} cipher suites available",
            server_config.crypto_provider().cipher_suites.len()
        );

        Ok((RustlsConfig::from_config(Arc::new(server_config)), None))
    }
}

/// Create Axum application.
///
/// Routes are organized into:
/// - Web routes: Always active, serve HTML pages for human users
/// - API routes: Conditionally active based on config.api.enabled, serve JSON for M2M
async fn create_app(state: AppState) -> Result<Router, AppError> {
    use secrecy::ExposeSecret;

    // VAU-010: the CORS decision is driven EXCLUSIVELY by the fixed
    // `server.public_origins` allowlist, never by the client-controlled
    // `Host` header. `AllowOrigin::list` performs an exact match and, by
    // construction, has no access to the request `Host`.
    //
    // INV-HDR-5: the layer is mounted on the web and WS branches only
    // (see below) -- the M2M API zone never carries CORS headers.
    let cors = middleware::cors::build_cors_layer(&state.config.server.parsed_public_origins());

    // Get flash secret key from config
    let flash_secret = state.config.secret_key.expose_secret().as_bytes().to_vec();

    // ==========================================================================
    // WEBSOCKET ROUTES - No timeout (long-lived connections)
    // ==========================================================================

    // Session ownership middleware: verifies the authenticated user owns the
    // session (or is staff/superuser) before allowing WebSocket upgrade.
    let session_guard =
        axum::middleware::from_fn_with_state(state.clone(), handlers::websocket::ws_session_guard);

    // Interactive data plane (`/ws/terminal`, `/ws/rdp`): the session
    // owner ONLY. These sockets relay input to the target, their output
    // channel is single-consumer and their teardown closes the proxy
    // session, so `sessions:supervise` is not honored here. Supervisors
    // observe through the `/ws/session/{id}` push feed above.
    let session_owner_guard = axum::middleware::from_fn_with_state(
        state.clone(),
        handlers::websocket::ws_session_owner_guard,
    );

    // ws_connection_limit middleware enforces per-user WebSocket connection limit
    // on ALL WS routes. Every current and future handler added to ws_routes is
    // automatically protected.
    let ws_limit_layer = axum::middleware::from_fn_with_state(
        state.clone(),
        handlers::websocket::ws_connection_limit,
    );

    // SECURITY: gate the admin-only WS broadcasts (`/ws/sessions/list`
    // and `/ws/sessions/active`) on the `admin:view` Casbin
    // permission BEFORE the `WebSocketUpgrade` extractor runs.
    // Otherwise unauthorised users get a 400 (extractor rejection on
    // missing upgrade headers) instead of the canonical 403 and the
    // endpoint leaks to unauthenticated network probes.
    let ws_admin_view_layer = axum::middleware::from_fn(handlers::websocket::ws_admin_view_guard);

    // Outer gate of the live observation socket.
    let ws_live_observe_layer = axum::middleware::from_fn_with_state(
        state.clone(),
        handlers::websocket::ws_live_observe_guard,
    );

    let ws_routes = Router::new()
        .route("/ws/dashboard", get(handlers::websocket::dashboard_ws))
        // SECURITY (Bastion Watch isolation): the per-user dashboard
        // endpoint subscribes to `dashboard:user:<uuid>` -- a
        // parametric, high-cardinality channel -- and is the
        // fan-out for the L2 SQL-filtered snapshot computed by the
        // pusher under `DashboardScope::User(self.id)`. Non-
        // supervisor users land here; supervisors land on
        // `/ws/dashboard` (singleton `DashboardStats`).
        .route(
            "/ws/dashboard/personal",
            get(handlers::websocket::dashboard_personal_ws),
        )
        // Session-specific routes get the ownership guard middleware
        .route(
            "/ws/session/{id}",
            get(handlers::websocket::session_ws).layer(session_guard),
        )
        .route(
            "/ws/notifications",
            get(handlers::websocket::notifications_ws),
        )
        .route(
            "/ws/sessions/active",
            get(handlers::websocket::active_sessions_ws).layer(ws_admin_view_layer.clone()),
        )
        .route(
            "/ws/sessions/list",
            get(handlers::websocket::session_list_ws).layer(ws_admin_view_layer),
        )
        // Live observation: passive view of one SSH / RDP session. The
        // guard checks the feature switch and the rights before the
        // upgrade; the handler adds the single-use ticket and the
        // session-access seam (`Observe`).
        .route(
            "/ws/sessions/{uuid}/live",
            get(handlers::websocket::live_observation_ws).layer(ws_live_observe_layer),
        )
        .route(
            "/ws/terminal/{session_id}",
            get(handlers::websocket::terminal_ws).layer(session_owner_guard.clone()),
        )
        .route(
            "/ws/rdp/{session_id}",
            get(handlers::websocket::rdp_ws).layer(session_owner_guard),
        )
        // Apply per-user connection limit to ALL WebSocket routes
        .layer(ws_limit_layer);

    // ==========================================================================
    // WEB ROUTES - Always active (HTML pages for human users)
    // ==========================================================================
    let web_routes = Router::new()
        // Health check
        .route("/health", get(health_check))
        // Static files (served from static/ directory)
        .route("/static/{*path}", get(serve_static))
        // HTMX utility routes
        .route("/htmx/empty", get(handlers::web::htmx_empty))
        // Authentication pages and form handlers
        .route("/login", get(handlers::web::login_page))
        .route("/auth/login", post(handlers::auth::login_web))
        .route("/auth/logout", post(handlers::auth::logout_web))
        // MFA setup and verification (after login, before dashboard access)
        .route(
            "/mfa/setup",
            get(handlers::auth::mfa_setup_page).post(handlers::auth::mfa_setup_submit),
        )
        // VAU-008: secret (re)generation is gated behind a CSRF + password
        // step-up POST, split out of the (now read-only) GET above.
        .route("/mfa/setup/init", post(handlers::auth::mfa_setup_init))
        .route(
            "/mfa/verify",
            get(handlers::auth::mfa_verify_page).post(handlers::auth::mfa_verify_submit),
        )
        // Dashboard pages
        .route("/", get(handlers::web::dashboard_home))
        .route("/dashboard", get(handlers::web::dashboard_home))
        .route("/dashboard/", get(handlers::web::dashboard_home))
        .route("/admin", get(handlers::web::dashboard_admin))
        // Accounts pages
        // User management now lives in the `/accounts/users` nest
        // fenced by `require_users_read` (BAC hardening) -- see the
        // nest declarations after this router.
        .route("/accounts/profile", get(handlers::web::profile))
        // Self-service password rotation, opened from a modal on the profile
        // page. Step-up TOTP enforced inside the handler (single-use within
        // its 30-second window, RFC 6238 §5.2). No GET counterpart on
        // purpose: the form is rendered inline by the profile template, so a
        // direct GET would only encourage stray bookmarks to a non-existent
        // page.
        .route(
            "/accounts/profile/password",
            post(handlers::web::change_own_password_web),
        )
        .route("/accounts/mfa", get(handlers::web::mfa_setup))
        // Issue #8: renamed from /accounts/sessions to disambiguate web
        // login sessions from bastion proxy sessions in the UI.
        .route(
            "/accounts/login-sessions",
            get(handlers::web::user_sessions),
        )
        .route(
            "/accounts/login-sessions/{uuid}/revoke",
            post(handlers::web::revoke_session),
        )
        // Admin: all users' web login sessions (renamed from /admin/sessions
        // for the same reason).
        .route(
            "/accounts/all-login-sessions",
            get(handlers::web::admin_user_sessions),
        )
        .route(
            "/accounts/all-login-sessions/{uuid}/revoke",
            post(handlers::web::admin_revoke_session),
        )
        // 301 redirects for backward compatibility (bookmarks, external
        // links). Safe to drop after one release cycle.
        .route(
            "/accounts/sessions",
            get(|| async { Redirect::permanent("/accounts/login-sessions") }),
        )
        .route(
            "/accounts/sessions/{uuid}/revoke",
            post(|Path(uuid): Path<String>| async move {
                Redirect::permanent(&format!("/accounts/login-sessions/{uuid}/revoke"))
            }),
        )
        .route(
            "/admin/sessions",
            get(|| async { Redirect::permanent("/accounts/all-login-sessions") }),
        )
        .route(
            "/admin/sessions/{uuid}/revoke",
            post(|Path(uuid): Path<String>| async move {
                Redirect::permanent(&format!("/accounts/all-login-sessions/{uuid}/revoke"))
            }),
        )
        // SQL access (`[ssh.database]`): the caller's mandates, and
        // every mandate for a holder of `sessions:supervise`.
        .route(
            "/accounts/db-mandates",
            get(handlers::web::db_mandates_page),
        )
        .route(
            "/accounts/db-mandates/rows",
            get(handlers::web::db_mandate_rows),
        )
        .route(
            "/accounts/db-mandates/{uuid}/revoke",
            post(handlers::web::revoke_db_mandate),
        )
        .route(
            "/accounts/sftp-mandates",
            get(handlers::web::sftp_mandates_page),
        )
        .route(
            "/accounts/sftp-mandates/rows",
            get(handlers::web::sftp_mandate_rows),
        )
        .route(
            "/accounts/sftp-mandates/{uuid}/revoke",
            post(handlers::web::revoke_sftp_mandate),
        )
        .route("/accounts/apikeys", get(handlers::web::api_keys))
        .route(
            "/accounts/apikeys/create",
            get(handlers::web::create_api_key_form).post(handlers::web::create_api_key),
        )
        .route(
            "/accounts/apikeys/{uuid}/revoke",
            post(handlers::web::revoke_api_key),
        )
        // Group management now lives in the `/accounts/groups` nest
        // fenced by `require_groups_read` (BAC hardening) -- see the
        // nest declarations after this router.
        // Assets pages - GET for viewing only (issue #27: user zone is
        // session-only, no CRUD). All asset CRUD lives under
        // `/assets/manage/*`, gated by `require_assets_manage`. The
        // user zone exposes a single GET on `/assets` (list filtered
        // by access rules, with the connect / request-access controls
        // on each row); `/assets/{uuid}` is a constant 410 tombstone
        // (see below) and every other verb is in the admin nest. There is intentionally NO legacy-URL
        // redirect because v1.0 has not shipped, so we do not have any
        // bookmarks or external clients to preserve compatibility for.
        .route("/assets", get(handlers::web::asset_list))
        // Asset groups moved to `/assets/manage/groups/*` (BAC
        // hardening): the whole asset-group surface is catalogue
        // administration and now lives inside the `require_assets_manage`
        // nest below. No legacy redirect is mounted (v1.0 has not
        // shipped), pinned by `boot_smoke_test`.
        //
        // Access rules now live in the `/assets/access` nest fenced by
        // `require_access_rules_read` (BAC hardening) -- see the nest
        // declarations after this router.
        // Issue #34: the user-zone `/assets/{uuid}` detail page has
        // been REMOVED. It used to load `description`, dates,
        // ssh-host-key fingerprint and the full UUID for any caller
        // with `assets:read` (ie. every user) -- including users who
        // were about to OPEN the "Request Access" modal, which only
        // needs `uuid`, `asset_type` and `require_mfa`. Those three
        // fields now travel inside `AssetListItem` so the modaux
        // (Request Access + Justification) are inlined on the
        // `/assets` list and never require a detail page.  The
        // legacy URL is parked on a constant 410 Gone (anti-enum,
        // audit-friendly) -- see `gone_asset_user_view`.
        .route("/assets/{uuid}", get(handlers::web::gone_asset_user_view))
        // Sessions pages
        .route("/sessions", get(handlers::web::session_list))
        .route(
            "/sessions/{uuid}/terminate",
            post(handlers::web::terminate_session_web),
        )
        // Live view of a session in progress: reason form, then the
        // viewer page with its single-use ticket. Both gates are
        // re-checked inside the handlers.
        .route(
            "/sessions/{uuid}/live",
            get(handlers::web::session_live_page).layer(axum::middleware::from_fn(
                middleware::require_permission::require_sessions_observe,
            )),
        )
        .route(
            "/sessions/{uuid}/live/start",
            post(handlers::web::session_live_start).layer(axum::middleware::from_fn(
                middleware::require_permission::require_sessions_observe,
            )),
        )
        .route("/sessions/recordings", get(handlers::web::recording_list))
        // Recording-centric detail page (issue #29 / UX-28). UUID-keyed
        // to avoid sequential ID enumeration.
        .route(
            "/sessions/recordings/{uuid}",
            get(handlers::web::recording_detail),
        )
        .route(
            "/sessions/recordings/{uuid}/download",
            get(handlers::web::download_recording),
        )
        // Journal of an SFTP session, as a table. `admin_view`, 404
        // otherwise.
        .route(
            "/sessions/recordings/{uuid}/journal",
            get(handlers::web::sftp_journal),
        )
        // Journal of a SQL connection, as a table. `admin_view`, 404
        // otherwise.
        .route(
            "/sessions/recordings/{uuid}/sql-journal",
            get(handlers::web::db_journal),
        )
        .route(
            "/sessions/recordings/{id}/play",
            get(handlers::web::recording_play),
        )
        // IACS Inspect Capture (in-browser packet analyzer).
        // UUID-keyed; gated on `admin_view` with anti-enumeration 404.
        // Path-based channel + frame index keep the URL space readable
        // and the routes free from JS-driven query rewriting.
        .route(
            "/sessions/recordings/{uuid}/inspect",
            get(handlers::web::inspect_capture),
        )
        .route(
            "/sessions/recordings/{uuid}/inspect/channels/{n}/packets",
            get(handlers::web::inspect_capture_packet_list),
        )
        .route(
            "/sessions/recordings/{uuid}/inspect/channels/{n}/packets/{idx}",
            get(handlers::web::inspect_capture_packet_detail),
        )
        .route(
            "/recordings/{session_uuid}",
            get(handlers::web::serve_recording),
        )
        .route(
            "/recordings/{session_uuid}/manifest.mpd",
            get(handlers::web::serve_manifest),
        )
        .route(
            "/recordings/{session_uuid}/session.cast",
            get(handlers::web::serve_ssh_recording),
        )
        .route(
            "/recordings/{session_uuid}/{segment}",
            get(handlers::web::serve_segment),
        )
        .route("/sessions/{id}", get(handlers::web::session_detail))
        .route("/audit/approvals", get(handlers::web::approval_audit_list))
        .nest(
            "/sessions/mcp",
            Router::new()
                .route("/", get(handlers::web::mcp_hitl_list))
                .route(
                    "/access",
                    get(handlers::web::mcp_access_list)
                        .post(handlers::web::create_mcp_access_rule_web),
                )
                .route("/access/new", get(handlers::web::mcp_access_create_form))
                .route("/access/matrix", get(handlers::web::mcp_access_matrix))
                .route("/access/{uuid}", get(handlers::web::mcp_access_detail))
                .route(
                    "/access/{uuid}/edit",
                    get(handlers::web::mcp_access_edit_form)
                        .post(handlers::web::update_mcp_access_rule_web),
                )
                .route(
                    "/access/{uuid}/delete",
                    post(handlers::web::delete_mcp_access_rule_web),
                )
                .route("/contestations", get(handlers::web::contestation_list))
                .route(
                    "/contestations/{uuid}",
                    get(handlers::web::contestation_detail),
                )
                .route(
                    "/contestations/{uuid}/claim",
                    post(handlers::web::contestation_claim_web),
                )
                .route(
                    "/contestations/{uuid}/take-over",
                    post(handlers::web::contestation_take_over_web),
                )
                .route(
                    "/contestations/{uuid}/uphold",
                    post(handlers::web::contestation_uphold_web),
                )
                .route(
                    "/contestations/{uuid}/overturn",
                    post(handlers::web::contestation_overturn_web),
                )
                .route(
                    "/{session_id}/{pending_id}/approve",
                    post(handlers::web::mcp_hitl_approve_web),
                )
                .route(
                    "/{session_id}/{pending_id}/deny",
                    post(handlers::web::mcp_hitl_deny_web),
                )
                .route_layer(axum::middleware::from_fn(
                    middleware::require_permission::require_mcp_zone,
                )),
        )
        .route(
            "/sessions/mcp-hitl",
            get(|| async { Redirect::to("/sessions/mcp") }),
        )
        .route(
            "/sessions/mcp-hitl/{session_id}/{pending_id}/approve",
            post(handlers::web::mcp_hitl_approve_web),
        )
        .route(
            "/sessions/mcp-hitl/{session_id}/{pending_id}/deny",
            post(handlers::web::mcp_hitl_deny_web),
        )
        .route(
            "/sessions/contestations",
            get(|| async { Redirect::to("/sessions/my-requests") }),
        )
        .route(
            "/sessions/contestations/{uuid}",
            get(handlers::web::contestation_detail_user_zone),
        )
        .route(
            "/sessions/{uuid}/contest",
            post(handlers::web::contestation_open_web),
        )
        .route("/sessions/approvals", get(handlers::web::approval_list))
        .route(
            "/sessions/approvals/{uuid}",
            get(handlers::web::approval_detail),
        )
        .route(
            "/sessions/approvals/{uuid}/approve",
            post(handlers::web::approve_access_request),
        )
        .route(
            "/sessions/approvals/{uuid}/reject",
            post(handlers::web::reject_access_request),
        )
        .route(
            "/sessions/approvals/{uuid}/revoke",
            post(handlers::web::revoke_access_request),
        )
        .route(
            "/sessions/approvals/{uuid}/duration",
            post(handlers::web::update_access_duration),
        )
        .route(
            "/sessions/request",
            post(handlers::web::submit_access_request),
        )
        .route("/sessions/my-requests", get(handlers::web::my_requests))
        .route(
            "/sessions/my-requests/{uuid}/cancel",
            post(handlers::web::cancel_access_request),
        )
        // IACS / EWS user-zone routes (palier 6).
        //
        // The kill-switch is enforced via `perms.iacs_request`
        // (collapsed to `false` by `permission_context_middleware`
        // when `[industrial].enabled = false`); each handler
        // re-asserts the flag and returns 404 on a deny path so the
        // module's existence is not leaked via 403s. Admin-zone
        // routes (gated by `iacs:manage`) land in palier 7.
        .route(
            "/iacs/onboard",
            get(handlers::web::iacs::iacs_onboard_form)
                .post(handlers::web::iacs::iacs_submit_onboarding),
        )
        .route(
            "/iacs/onboard/{uuid}/edit-form",
            get(handlers::web::iacs::iacs_edit_form),
        )
        .route(
            "/iacs/onboard/{uuid}/edit",
            post(handlers::web::iacs::iacs_edit_request),
        )
        .route(
            "/iacs/onboard/{uuid}/cancel",
            post(handlers::web::iacs::iacs_cancel_request),
        )
        .route(
            "/iacs/{uuid}/offboard-self",
            post(handlers::web::iacs::iacs_offboard_self),
        )
        .route("/sessions/active", get(handlers::web::active_sessions))
        // IACS tunnel session endpoints (user zone). Both gates are
        // re-checked inside the handlers; the route layer just makes
        // them addressable. The status page is intentionally NOT
        // gated by `assets:read` -- once a session is created, the
        // owner must always be able to see the connection details
        // even if their `assets:read` was revoked between sessions.
        .route(
            "/assets/{uuid}/connect-iacs",
            post(handlers::web::connect_iacs),
        )
        .route(
            "/sessions/{uuid}/iacs/status",
            get(handlers::web::iacs_tunnel_status_page),
        )
        // SSH connection endpoints (user zone: opening sessions)
        .route("/assets/{uuid}/connect", post(handlers::web::connect_ssh))
        .route(
            "/assets/{uuid}/connect-mcp",
            post(handlers::web::connect_mcp),
        )
        // SSH host key verification stays in the user zone because it
        // is part of the connect flow (refuses to open a session when
        // the stored fingerprint does not match). The administrative
        // counterpart (`fetch-host-key`, which writes the trusted key
        // into the asset record) lives under `/assets/manage/*`.
        .route(
            "/assets/{uuid}/verify-host-key",
            get(handlers::web::verify_ssh_host_key),
        )
        // VAU-001: RDP server-certificate live verification stays in the
        // user zone (it powers the connect-flow mismatch indicator and the
        // fail-closed pre-flight). The administrative counterpart
        // (`fetch-rdp-cert`, which pins the certificate) lives under
        // `/assets/manage/*`. Mirrors the SSH host-key split.
        .route(
            "/assets/{uuid}/verify-rdp-cert",
            get(handlers::web::verify_rdp_server_cert),
        )
        .route(
            "/sessions/terminal/{session_id}",
            get(handlers::web::terminal_page),
        )
        // SFTP access for native clients (`[ssh.sftp]`). User zone: a
        // mandate is for the caller, never for someone else. Both routes
        // answer 404 while the listener is off or without
        // `assets:connect_sftp`.
        .route(
            "/assets/{uuid}/sftp-mandate",
            post(handlers::web::issue_sftp_mandate_for_asset),
        )
        // SQL access for native clients (`[ssh.database]`). User zone:
        // a mandate is for the caller. Answers 404 while the listener
        // is off or without the permission of the engine of the asset.
        .route(
            "/assets/{uuid}/db-mandate",
            post(handlers::web::issue_db_mandate_for_asset),
        )
        .route(
            "/sessions/terminal/{session_id}/sftp-mandate",
            post(handlers::web::issue_sftp_mandate_from_terminal),
        )
        // RDP connection endpoints
        .route(
            "/assets/{uuid}/connect-rdp",
            post(handlers::web::connect_rdp),
        )
        .route("/sessions/rdp/{session_id}", get(handlers::web::rdp_page));

    // --------------------------------------------------------------------
    // Issue #27 -- ADMIN ASSET MANAGEMENT (`/assets/manage/*`)
    // --------------------------------------------------------------------
    //
    // Defence-in-depth: a `Router::nest` carrying the
    // `require_assets_manage` middleware makes every route under
    // `/assets/manage/*` return 403 BEFORE the handler is called when
    // the caller lacks the `assets:manage` Casbin permission. Each
    // handler in `crate::handlers::web::manage_assets` (and
    // `fetch_ssh_host_key` in `crate::handlers::web::ssh`) ALSO
    // re-asserts the same flag inside its body. The two checks are
    // intentional: one would catch a routing misconfiguration that
    // bypassed the other, and the test suite asserts that both layers
    // exist (`tests::manage_assets_gate_in_signature_test` and
    // `tests::require_assets_manage_failclosed_test`).
    //
    // The literal `/deleted`, `/new`, `/search` and `/groups*` paths
    // are declared BEFORE the parameterized `{uuid}` paths so the axum
    // router does not attempt to parse them as a UUID.
    let manage_assets_routes = Router::new()
        .route("/", get(handlers::web::manage_asset_list))
        .route(
            "/new",
            get(handlers::web::asset_create_form).post(handlers::web::create_asset_web),
        )
        .route("/deleted", get(handlers::web::asset_deleted_list))
        .route("/search", get(handlers::web::asset_search))
        // Asset groups (BAC hardening): catalogue administration,
        // fenced by the same `require_assets_manage` route_layer as
        // the rest of the admin zone. Each handler in
        // `handlers::web::asset_groups` ALSO re-asserts
        // `perms.assets_manage` in its body (defence-in-depth).
        .route("/groups/new", get(handlers::web::asset_group_create_form))
        .route(
            "/groups",
            get(handlers::web::asset_group_list).post(handlers::web::create_asset_group_web),
        )
        .route("/groups/{uuid}", get(handlers::web::asset_group_detail))
        .route(
            "/groups/{uuid}/edit",
            get(handlers::web::asset_group_edit).post(handlers::web::update_asset_group),
        )
        .route(
            "/groups/{uuid}/delete",
            post(handlers::web::delete_asset_group_web),
        )
        .route(
            "/groups/{uuid}/add-asset",
            get(handlers::web::asset_group_add_asset_form)
                .post(handlers::web::asset_group_add_asset),
        )
        .route(
            "/groups/{uuid}/remove-asset",
            post(handlers::web::asset_group_remove_asset),
        )
        .route("/{uuid}", get(handlers::web::asset_detail))
        .route(
            "/{uuid}/edit",
            get(handlers::web::asset_edit).post(handlers::web::update_asset_web),
        )
        .route("/{uuid}/delete", post(handlers::web::delete_asset_web))
        .route(
            "/{uuid}/fetch-host-key",
            post(handlers::web::fetch_ssh_host_key),
        )
        // SSH key-auth onboarding (issue: ssh_key-auth redesign). Both
        // are one-shot admin operations (no proxy_sessions row created),
        // mirroring `fetch-host-key`: host-key pinning is mandatory.
        .route(
            "/{uuid}/push-public-key",
            post(handlers::web::push_ssh_public_key),
        )
        .route(
            "/{uuid}/test-key-auth",
            post(handlers::web::test_ssh_key_auth),
        )
        // Test of the route of a SQL asset: one-shot, no session row,
        // no journal. `assets:manage`, decided again by vauban-access.
        .route("/{uuid}/test-db-route", post(handlers::web::test_db_route))
        // VAU-001: admin fetch + pin of the RDP server TLS certificate
        // (TOFU). Mirrors `fetch-host-key`. Lives under `/assets/manage/*`
        // (gated by `require_assets_manage` + an in-handler re-check).
        .route(
            "/{uuid}/fetch-rdp-cert",
            post(handlers::web::fetch_rdp_server_cert),
        )
        .route(
            "/{uuid}/discover-mcp-tools",
            post(handlers::web::discover_mcp_tools_web),
        )
        .route(
            "/{uuid}/approve-mcp-tools",
            post(handlers::web::approve_mcp_tools_web),
        )
        .route(
            "/{uuid}/disapprove-mcp-tool",
            post(handlers::web::disapprove_mcp_tool_web),
        )
        .route_layer(axum::middleware::from_fn(
            middleware::require_assets_manage::require_assets_manage,
        ));

    let web_routes = web_routes.nest("/assets/manage", manage_assets_routes);

    // --------------------------------------------------------------------
    // USER MANAGEMENT (`/accounts/users/*`) -- BAC hardening
    // --------------------------------------------------------------------
    //
    // Mirrors the `/assets/manage` defence-in-depth pattern: the entire
    // sub-tree is fenced by `route_layer(require_users_read)` -- the
    // MINIMUM permission of the sub-tree -- so a `role:user` gets 403
    // BEFORE any handler / DB lookup runs (anti-enumeration). Mutation
    // handlers ALSO re-assert their stronger flag (`users_write`) in
    // their body, and the read handlers re-assert `users_read`.
    //
    // The literal `/new` path is declared BEFORE the parameterized
    // `{uuid}` paths so the axum router does not attempt to parse it
    // as a UUID.
    let accounts_users_routes = Router::new()
        .route("/new", get(handlers::web::user_create_form))
        .route(
            "/",
            get(handlers::web::user_list).post(handlers::web::create_user_web),
        )
        .route("/{uuid}/edit", get(handlers::web::user_edit_form))
        .route("/{uuid}/delete", post(handlers::web::delete_user_web))
        .route("/{uuid}/unlock", post(handlers::web::unlock_user_web))
        .route(
            "/directory",
            get(handlers::web::directory_holds::directory_holds_page),
        )
        .route(
            "/directory/accounts/{hold}/allow",
            post(handlers::web::directory_holds::allow_directory_account),
        )
        .route(
            "/directory/groups/{user}/{group}/allow",
            post(handlers::web::directory_holds::allow_directory_group),
        )
        .route(
            "/{uuid}",
            get(handlers::web::user_detail).post(handlers::web::update_user_web),
        )
        .route_layer(axum::middleware::from_fn(
            middleware::require_permission::require_users_read,
        ));

    let web_routes = web_routes.nest("/accounts/users", accounts_users_routes);

    // --------------------------------------------------------------------
    // GROUP MANAGEMENT (`/accounts/groups/*`) -- BAC hardening
    // --------------------------------------------------------------------
    //
    // Same pattern, fenced by `require_groups_read` (the minimum
    // permission of the sub-tree). Handlers re-assert `groups_read`,
    // `groups_write` or `groups_manage_members` in their body.
    let accounts_groups_routes = Router::new()
        .route(
            "/",
            get(handlers::web::group_list).post(handlers::web::create_vauban_group_web),
        )
        .route("/new", get(handlers::web::vauban_group_create_form))
        .route("/{uuid}/edit", get(handlers::web::vauban_group_edit_form))
        .route(
            "/{uuid}/members/add",
            get(handlers::web::group_add_member_form),
        )
        .route(
            "/{uuid}/members/search",
            get(handlers::web::group_member_search),
        )
        .route("/{uuid}/members", post(handlers::web::add_group_member_web))
        .route(
            "/{uuid}/members/{user_uuid}/remove",
            post(handlers::web::remove_group_member_web),
        )
        .route(
            "/{uuid}/delete",
            post(handlers::web::delete_vauban_group_web),
        )
        .route(
            "/{uuid}",
            get(handlers::web::group_detail).post(handlers::web::update_vauban_group_web),
        )
        .route_layer(axum::middleware::from_fn(
            middleware::require_permission::require_groups_read,
        ));

    let web_routes = web_routes.nest("/accounts/groups", accounts_groups_routes);

    // --------------------------------------------------------------------
    // ACCESS RULES (`/assets/access/*`) -- BAC hardening
    // --------------------------------------------------------------------
    //
    // Same pattern, fenced by `require_access_rules_read` (the minimum
    // permission of the sub-tree). Handlers re-assert
    // `access_rules_read` / `access_rules_write` in their body.
    let access_rules_routes = Router::new()
        .route("/new", get(handlers::web::access_rule_create_form))
        .route(
            "/",
            get(handlers::web::access_rules_list).post(handlers::web::create_access_rule_web),
        )
        .route("/{uuid}", get(handlers::web::access_rule_detail))
        .route(
            "/{uuid}/edit",
            get(handlers::web::access_rule_edit).post(handlers::web::update_access_rule_web),
        )
        .route(
            "/{uuid}/delete",
            post(handlers::web::delete_access_rule_web),
        )
        .route_layer(axum::middleware::from_fn(
            middleware::require_permission::require_access_rules_read,
        ));

    let web_routes = web_routes.nest("/assets/access", access_rules_routes);

    // --------------------------------------------------------------------
    // VAULT SECRETS ADMIN (`/vault/secrets/*`)
    // --------------------------------------------------------------------
    //
    // Mirrors the `/assets/manage` defence-in-depth pattern: the entire
    // sub-tree is fenced by `route_layer(require_vault_secrets_manage)`
    // so a caller without the `vault_secrets:manage` Casbin permission
    // gets 403 BEFORE the handler runs (anti-enumeration: a random UUID
    // cannot be used as an existence oracle). Each handler ALSO
    // re-asserts `perms.vault_secrets_manage` at the top of its body so
    // a routing misconfiguration that hoists a handler outside of the
    // nest still fails closed (pinned by
    // `tests/web/vault_secrets_pins_test`).
    //
    // The literal `new`, `groups` and `access` segments are declared
    // BEFORE the parameterized `{uuid}` so axum does not attempt to
    // parse them as a UUID.
    let vault_secrets_routes = Router::new()
        .route(
            "/",
            get(handlers::web::vault_secrets_list).post(handlers::web::create_vault_secret_web),
        )
        .route("/new", get(handlers::web::vault_secret_create_form))
        // Secret groups sub-CRUD (entity via IPC, membership via the
        // local `secret_secret_groups` junction).
        .route(
            "/groups",
            get(handlers::web::secret_group_list).post(handlers::web::create_secret_group_web),
        )
        .route("/groups/new", get(handlers::web::secret_group_create_form))
        .route("/groups/{uuid}", get(handlers::web::secret_group_detail))
        .route(
            "/groups/{uuid}/edit",
            get(handlers::web::secret_group_edit).post(handlers::web::update_secret_group_web),
        )
        .route(
            "/groups/{uuid}/delete",
            post(handlers::web::delete_secret_group_web),
        )
        .route(
            "/groups/{uuid}/secrets/add",
            post(handlers::web::secret_group_add_secret),
        )
        .route(
            "/groups/{uuid}/secrets/{secret_uuid}/remove",
            post(handlers::web::secret_group_remove_secret),
        )
        // Secret access rules sub-CRUD (100% IPC: vauban-access is the
        // single oracle for `secret_access_rules`).
        .route(
            "/access",
            get(handlers::web::secret_access_rules_list)
                .post(handlers::web::create_secret_access_rule_web),
        )
        .route(
            "/access/new",
            get(handlers::web::secret_access_rule_create_form),
        )
        .route(
            "/access/{uuid}",
            get(handlers::web::secret_access_rule_detail),
        )
        .route(
            "/access/{uuid}/edit",
            get(handlers::web::secret_access_rule_edit)
                .post(handlers::web::update_secret_access_rule_web),
        )
        .route(
            "/access/{uuid}/delete",
            post(handlers::web::delete_secret_access_rule_web),
        )
        // Individual secrets (value write-only, sealed via the vault
        // `secrets` domain at persistence time).
        .route("/{uuid}", get(handlers::web::vault_secret_detail))
        .route(
            "/{uuid}/edit",
            get(handlers::web::vault_secret_edit).post(handlers::web::update_vault_secret_web),
        )
        .route(
            "/{uuid}/delete",
            post(handlers::web::delete_vault_secret_web),
        )
        .route_layer(axum::middleware::from_fn(
            middleware::require_vault_secrets_manage::require_vault_secrets_manage,
        ));

    let web_routes = web_routes.nest("/vault/secrets", vault_secrets_routes);

    // --------------------------------------------------------------------
    // Palier 7 -- IACS ADMIN MANAGEMENT (`/iacs/admin/*`)
    // --------------------------------------------------------------------
    //
    // Mirrors the `/assets/manage` defence-in-depth pattern: the
    // entire sub-tree is fenced by `route_layer(require_iacs_manage)`
    // so a non-admin gets 403 BEFORE the handler runs (anti-
    // enumeration: `/iacs/admin/{random-uuid}` cannot be used as an
    // oracle for EWS / request existence). Each handler ALSO
    // re-asserts `perms.iacs_manage` at the top of its body so a
    // routing misconfiguration that hoists a handler outside of the
    // nest still fails closed.
    //
    // Kill-switch interaction: when `[industrial].enabled = false`
    // the `permission_context_middleware` collapses `iacs_manage` to
    // `false`; the route_layer then refuses every admin-zone request
    // exactly as if the caller lacked the Casbin permission.
    let iacs_admin_routes = Router::new()
        .route("/", get(handlers::web::iacs::iacs_admin_list))
        .route(
            "/request/{uuid}",
            get(handlers::web::iacs::iacs_admin_request_detail),
        )
        .route(
            "/request/{uuid}/approve",
            post(handlers::web::iacs::iacs_admin_approve),
        )
        .route(
            "/request/{uuid}/reject",
            post(handlers::web::iacs::iacs_admin_reject),
        )
        .route(
            "/ews/{uuid}",
            get(handlers::web::iacs::iacs_admin_ews_detail),
        )
        .route(
            "/ews/{uuid}/disable",
            post(handlers::web::iacs::iacs_admin_disable),
        )
        .route(
            "/ews/{uuid}/enable",
            post(handlers::web::iacs::iacs_admin_enable),
        )
        .route(
            "/ews/{uuid}/offboard",
            post(handlers::web::iacs::iacs_admin_offboard),
        )
        .route_layer(axum::middleware::from_fn(
            middleware::require_iacs_manage::require_iacs_manage,
        ));

    let web_routes = web_routes.nest("/iacs/admin", iacs_admin_routes);

    // ==========================================================================
    // API ROUTES - Conditionally active based on config.api.enabled
    // These are M2M (Machine-to-Machine) endpoints returning JSON only
    // ==========================================================================
    let api_enabled = state.config.api.enabled;

    let api_routes = if api_enabled {
        tracing::info!("API routes enabled at {}", state.config.api.prefix);
        Router::new()
            // Authentication API
            .route("/api/v1/auth/login", post(handlers::auth::login))
            .route("/api/v1/auth/logout", post(handlers::auth::logout))
            // Note: MFA setup is only available via web interface (/mfa/setup), not API
            // Accounts API
            .route("/api/v1/accounts", get(handlers::api::list_users))
            .route("/api/v1/accounts", post(handlers::api::create_user))
            // DELETE stub returns 501 Not Implemented (not 200 OK)
            .route(
                "/api/v1/accounts/{uuid}",
                get(handlers::api::get_user)
                    .put(handlers::api::update_user)
                    .delete(|| async { AppError::NotImplemented("Not implemented".to_string()) }),
            )
            // Assets API -- USER ZONE (read-only listing).
            // Issue #27: every write operation lives under
            // `/api/v1/assets/manage/*` (admin nest below). v1.0 has
            // not shipped, so there are no legacy `/api/v1/assets/*`
            // verbs to preserve compatibility for; M2M clients (CLI,
            // IaC, orchestrators) target the canonical admin URLs
            // directly. The DELETE stub stays at the legacy path so
            // unsupported verbs get a canonical "not implemented"
            // answer instead of falling through to the global 404.
            .route("/api/v1/assets", get(handlers::api::list_assets))
            .route(
                "/api/v1/assets/{uuid}",
                axum::routing::delete(|| async {
                    AppError::NotImplemented("Not implemented".to_string())
                }),
            )
            // Sessions API
            .route("/api/v1/sessions", get(handlers::api::list_sessions))
            .route("/api/v1/sessions", post(handlers::api::create_session))
            .route(
                "/api/v1/mcp/sessions",
                post(handlers::api::mcp_sessions::open_mcp_session),
            )
            // DELETE stub returns 501 Not Implemented (not 200 OK)
            .route(
                "/api/v1/sessions/{uuid}",
                get(handlers::api::get_session)
                    .delete(|| async { AppError::NotImplemented("Not implemented".to_string()) }),
            )
            .route(
                "/api/v1/sessions/{uuid}/terminate",
                post(handlers::api::terminate_session),
            )
            // Groups API (read-only)
            .route(
                "/api/v1/groups/{uuid}/members",
                get(handlers::api::list_group_members),
            )
            // Access rules API
            .route(
                "/api/v1/access-rules",
                get(handlers::api::list_access_rules).post(handlers::api::create_access_rule),
            )
            .route(
                "/api/v1/access-rules/{uuid}",
                get(handlers::api::get_access_rule)
                    .put(handlers::api::update_access_rule)
                    .delete(handlers::api::delete_access_rule),
            )
            // Vault Secrets API -- M2M READ-ONLY zone.
            // The whole `/api/v1/vault/*` sub-tree requires the
            // dedicated `secrets` API-key scope (outside the
            // read/write/admin hierarchy) via `api_scope_enforcement`.
            // GET-only by design: every mutation lives in the web admin
            // zone `/vault/secrets` (pinned by
            // `tests/web/vault_secrets_pins_test`).
            .route(
                "/api/v1/vault/secrets",
                get(handlers::api::list_vault_secrets),
            )
            .route(
                "/api/v1/vault/secrets/{uuid}",
                get(handlers::api::get_vault_secret),
            )
            .route(
                "/api/v1/vault/secrets/{uuid}/value",
                get(handlers::api::get_vault_secret_value),
            )
            // Issue #27 -- ADMIN ASSET MANAGEMENT API
            // (`/api/v1/assets/manage/*`)
            //
            // Same defence-in-depth as the web nest above: the
            // `require_assets_manage` middleware fences the entire
            // sub-tree at the routing layer and every handler in
            // `crate::handlers::api::manage_assets` re-asserts the
            // flag inside its body. The literal `groups` segment is
            // declared BEFORE the parameterized `{uuid}` so axum does
            // not attempt to parse it as a UUID.
            .nest(
                "/api/v1/assets/manage",
                Router::new()
                    .route("/", post(handlers::api::create_asset))
                    .route("/groups", get(handlers::api::list_asset_groups))
                    .route(
                        "/groups/{uuid}/assets",
                        get(handlers::api::list_group_assets),
                    )
                    .route(
                        "/{uuid}",
                        get(handlers::api::get_asset).put(handlers::api::update_asset),
                    )
                    .route(
                        "/{uuid}/ssh-host-key",
                        get(handlers::api::get_ssh_host_key_status)
                            .post(handlers::api::fetch_ssh_host_key_api),
                    )
                    // VAU-001: RDP server-certificate status + fetch/pin.
                    .route(
                        "/{uuid}/rdp-server-cert",
                        get(handlers::api::get_rdp_server_cert_status)
                            .post(handlers::api::fetch_rdp_server_cert_api),
                    )
                    .route(
                        "/{uuid}/test-connection",
                        post(handlers::api::test_connection),
                    )
                    .route_layer(axum::middleware::from_fn(
                        middleware::require_assets_manage::require_assets_manage,
                    )),
            )
            // VAU-007 (INV-3): enforce the API key scope (read/write/admin)
            // on every request authenticated by an API key. Runs after
            // `auth_middleware` (which sets `ApiKeyAuth`) since it is inner
            // to the shared `common_layers`. No-op for requests without an
            // `ApiKeyAuth` extension (the downstream `AuthUser` extractor
            // then yields 401). Applied to the ENABLED branch only:
            // INV-API-1 requires the disabled tree to answer 501 for every
            // caller, scope checks included.
            .layer(axum::middleware::from_fn(
                middleware::api_key::api_scope_enforcement,
            ))
    } else {
        tracing::info!("API routes disabled by configuration");
        // INV-API-1: the whole `/api/v1` tree answers 501 Not
        // Implemented (JSON), every method included. Single seam shared
        // with the test router (`handlers::api::api_disabled_router`).
        handlers::api::api_disabled_router()
    };

    // Common middleware layers (applied to all routes)
    let flash_key = middleware::flash::FlashSecretKey(flash_secret);
    let common_layers = ServiceBuilder::new()
        // The default on_failure logs every 5xx at ERROR. 501 Not
        // Implemented is a deliberate contract response (the whole
        // `/api/v1` tree when `api.enabled = false`, or an
        // unimplemented verb stub), not a malfunction: keep it at WARN
        // so operators are not paged for a configuration choice.
        .layer(TraceLayer::new_for_http().on_failure(
            |class: tower_http::classify::ServerErrorsFailureClass,
             latency: std::time::Duration,
             _span: &tracing::Span| {
                use tower_http::classify::ServerErrorsFailureClass;
                match class {
                    ServerErrorsFailureClass::StatusCode(code)
                        if code == axum::http::StatusCode::NOT_IMPLEMENTED =>
                    {
                        tracing::warn!(
                            classification = %class,
                            latency = format_args!("{} ms", latency.as_millis()),
                            "response not implemented"
                        );
                    }
                    _ => {
                        tracing::error!(
                            classification = %class,
                            latency = format_args!("{} ms", latency.as_millis()),
                            "response failed"
                        );
                    }
                }
            },
        ))
        // Security headers (XSS, clickjacking, MIME sniffing protection)
        .layer(axum::middleware::from_fn(
            middleware::security::security_headers_middleware,
        ))
        // Bastion Watch HTTP rate accounting. Counts every request
        // into a 60-bucket sliding window so the System Health
        // tile's `req/s (60s avg)` reflects real traffic. The
        // tracker is process-wide and shared with the dashboard
        // pusher via `AppState.http_rate`. Mounted on the global
        // common_layers so it covers EVERY route -- web, api, and
        // ws -- and bench traffic (`wrk`, `oha`, ...) is counted.
        .layer(axum::middleware::from_fn_with_state(
            state.http_rate.clone(),
            services::system_health::record_http_request,
        ))
        // INV-HDR-5: NO CorsLayer here. CORS is browser-only and is
        // mounted on the web and WS branches below; the API branch
        // (enabled or 501-disabled) never carries it.
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::csrf::csrf_cookie_middleware,
        ))
        .layer(axum::middleware::from_fn_with_state(
            flash_key.clone(),
            middleware::flash::flash_middleware,
        ))
        // Global client IP ACL (allowed_client_networks). MUST run BEFORE
        // auth_middleware: a denied IP is downgraded to anonymous (its
        // credentials are stripped) or short-circuited on the login
        // endpoints, so no credential from outside the allowlist is ever
        // evaluated. Covers web + API + WS via common_layers. ACME stays
        // exempt by construction (TLS-ALPN-01 below the HTTP layer).
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::ip_acl::ip_acl_middleware,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::auth::auth_middleware,
        ))
        // Pre-compute Casbin-backed PermissionContext once per authenticated
        // request, after the auth middleware has populated AuthUser. Templates
        // and handlers consume the result via the FromRequestParts extractor.
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::permissions::permission_context_middleware,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::audit::audit_middleware,
        ));

    // WebSocket routes - NO timeout (long-lived connections).
    // INV-HDR-5: CORS on the WS branch (browser-facing surface).
    let ws_app = ws_routes.layer(cors.clone()).layer(common_layers.clone());

    // Web and API routes - WITH 30s timeout for regular HTTP requests.
    // INV-HDR-5: `Router::layer` only wraps the routes registered so
    // far, so `web_routes.layer(cors)` scopes CORS to the web branch;
    // `api_routes` merged afterwards stays CORS-free (M2M zone).
    let http_app = web_routes
        .layer(cors)
        .merge(api_routes)
        // Inside every layer below: its answer has their headers too.
        .fallback(handlers::web::fallback_handler)
        // Innermost: what runs to its end is the action on MCP itself, once
        // the caller is known and allowed in.
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            middleware::run_to_end::run_to_end,
        ))
        .layer(common_layers.layer(TimeoutLayer::with_status_code(
            axum::http::StatusCode::REQUEST_TIMEOUT,
            std::time::Duration::from_secs(30),
        )))
        // Outermost: the refusals of every layer are pages for a person.
        .layer(axum::middleware::from_fn(
            middleware::error_page::error_page_middleware,
        ));

    // Hop 2. Outside common_layers: no cookie, CSRF, auth or Casbin.
    let mcp_bare = handlers::mcp_relay::mcp_bare_router(&state);

    // Merge all routes
    let app = ws_app.merge(http_app).merge(mcp_bare).with_state(state);

    Ok(app)
}

/// Health check endpoint.
/// Health check endpoint that verifies database and cache connectivity.
///
/// Returns:
/// - 200 OK with "OK" if all services are healthy
/// - 503 Service Unavailable if the database is unreachable
///
/// In sandbox mode, a failing health check may indicate the service
/// needs to be respawned.
async fn health_check(
    axum::extract::State(state): axum::extract::State<AppState>,
) -> impl axum::response::IntoResponse {
    use axum::http::StatusCode;

    // Check database connectivity
    if let Err(e) = state.db_pool.get().await {
        tracing::warn!("Health check failed: database unavailable: {}", e);
        return (StatusCode::SERVICE_UNAVAILABLE, "DB unavailable");
    }

    // Cache is an in-memory no-op (no external dependency to probe).

    (StatusCode::OK, "OK")
}

/// Serve static files from the compiled-in asset registry.
///
/// All static files are embedded in the binary via `include_bytes!()` (see
/// the [`vauban_web::static_assets`] module).  This handler performs a simple
/// lookup in the compile-time registry -- no filesystem access at all.
///
/// Security:
/// - Only files explicitly listed in `static_assets::STATIC_FILES` can be served.
/// - An attacker who compromises the filesystem cannot inject new assets.
/// - Rejects paths containing `..` or null bytes as an extra precaution.
async fn serve_static(
    axum::extract::Path(path): axum::extract::Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<axum::response::Response, axum::http::StatusCode> {
    use axum::body::Body;
    use axum::http::{Response, header};

    if path.contains("..") || path.contains('\0') {
        return Err(axum::http::StatusCode::FORBIDDEN);
    }

    let asset =
        vauban_web::static_assets::lookup(&path).ok_or(axum::http::StatusCode::NOT_FOUND)?;

    let etag = asset.etag();

    if let Some(inm) = headers.get(header::IF_NONE_MATCH)
        && inm.as_bytes() == etag.as_bytes()
    {
        return Response::builder()
            .status(axum::http::StatusCode::NOT_MODIFIED)
            .header(header::ETAG, &etag)
            .body(Body::empty())
            .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    }

    Response::builder()
        .status(axum::http::StatusCode::OK)
        .header(header::CONTENT_TYPE, asset.content_type)
        .header(
            header::CACHE_CONTROL,
            "public, max-age=300, must-revalidate",
        )
        .header(header::ETAG, &etag)
        .body(Body::from(asset.content))
        .map_err(|_| axum::http::StatusCode::INTERNAL_SERVER_ERROR)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vauban_web::unwrap_ok;

    // ==================== health_check Tests ====================
    // Note: Full health_check tests require a database connection.
    // These are covered by integration tests. Here we test related functionality.

    #[test]
    fn test_health_check_status_codes_exist() {
        // Verify the status codes we use are valid
        assert_eq!(axum::http::StatusCode::OK.as_u16(), 200);
        assert_eq!(axum::http::StatusCode::SERVICE_UNAVAILABLE.as_u16(), 503);
    }

    // ==================== serve_static Tests ====================

    #[test]
    fn test_static_assets_registry_not_empty() {
        assert!(
            !vauban_web::static_assets::STATIC_FILES.is_empty(),
            "Static assets registry must contain at least one file"
        );
    }

    #[test]
    fn test_static_assets_lookup_known_files() {
        assert!(
            vauban_web::static_assets::lookup("js/tailwind-config.js").is_some(),
            "tailwind-config.js must be in the compiled registry"
        );
        assert!(
            vauban_web::static_assets::lookup("css/vauban.css").is_some(),
            "vauban.css must be in the compiled registry"
        );
    }

    #[test]
    fn test_static_assets_lookup_rejects_unknown() {
        assert!(vauban_web::static_assets::lookup("malicious.php").is_none());
        assert!(vauban_web::static_assets::lookup("../../../etc/passwd").is_none());
    }

    // ==================== Configuration Tests ====================

    #[test]
    fn test_socket_addr_parsing() {
        let addr: Result<SocketAddr, _> = "127.0.0.1:8080".parse();
        assert!(addr.is_ok());
        assert_eq!(unwrap_ok!(addr).port(), 8080);
    }

    #[test]
    fn test_socket_addr_parsing_invalid() {
        let addr: Result<SocketAddr, _> = "invalid:address".parse();
        assert!(addr.is_err());
    }

    #[test]
    fn test_socket_addr_ipv6() {
        let addr: Result<SocketAddr, _> = "[::1]:8443".parse();
        assert!(addr.is_ok());
    }

    // ==================== serve_static Security Tests ====================

    #[tokio::test]
    async fn test_serve_static_rejects_traversal() {
        let path = axum::extract::Path("../../../etc/passwd".to_string());
        let headers = axum::http::HeaderMap::new();
        let result = serve_static(path, headers).await;
        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), axum::http::StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_serve_static_rejects_null_byte() {
        let path = axum::extract::Path("js/app\0.js".to_string());
        let headers = axum::http::HeaderMap::new();
        let result = serve_static(path, headers).await;
        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), axum::http::StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_serve_static_returns_not_found_for_unknown() {
        let path = axum::extract::Path("nonexistent.js".to_string());
        let headers = axum::http::HeaderMap::new();
        let result = serve_static(path, headers).await;
        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), axum::http::StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_serve_static_serves_compiled_js() {
        let path = axum::extract::Path("js/tailwind-config.js".to_string());
        let headers = axum::http::HeaderMap::new();
        let result = serve_static(path, headers).await;
        assert!(result.is_ok(), "Must serve compiled-in JS file");
        let response = result.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        assert_eq!(
            response.headers().get("content-type").unwrap(),
            "application/javascript; charset=utf-8"
        );
        assert!(
            response.headers().get("etag").is_some(),
            "Must include ETag"
        );
    }

    #[tokio::test]
    async fn test_serve_static_serves_compiled_css() {
        let path = axum::extract::Path("css/vauban.css".to_string());
        let headers = axum::http::HeaderMap::new();
        let result = serve_static(path, headers).await;
        assert!(result.is_ok(), "Must serve compiled-in CSS file");
        let response = result.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        assert_eq!(
            response.headers().get("content-type").unwrap(),
            "text/css; charset=utf-8"
        );
        assert!(
            response.headers().get("etag").is_some(),
            "Must include ETag"
        );
    }

    #[tokio::test]
    async fn test_serve_static_304_with_matching_etag() {
        use axum::http::header;

        let path = axum::extract::Path("js/tailwind-config.js".to_string());
        let headers = axum::http::HeaderMap::new();
        let first = serve_static(path, headers).await.unwrap();
        let etag = first.headers().get("etag").unwrap().clone();

        let path2 = axum::extract::Path("js/tailwind-config.js".to_string());
        let mut headers2 = axum::http::HeaderMap::new();
        headers2.insert(header::IF_NONE_MATCH, etag);
        let second = serve_static(path2, headers2).await.unwrap();
        assert_eq!(second.status(), axum::http::StatusCode::NOT_MODIFIED);
    }

    // ==================== SocketAddr Tests ====================

    #[test]
    fn test_socket_addr_format_string() {
        let host = "127.0.0.1";
        let port = 8443u16;
        let addr_str = format!("{}:{}", host, port);
        let addr: SocketAddr = unwrap_ok!(addr_str.parse());
        assert_eq!(addr.port(), 8443);
    }

    #[test]
    fn test_socket_addr_ipv6_full() {
        let addr: Result<SocketAddr, _> = "[2001:db8:85a3::8a2e:370:7334]:443".parse();
        assert!(addr.is_ok());
    }

    #[test]
    fn test_socket_addr_any_interface() {
        let addr: SocketAddr = unwrap_ok!("0.0.0.0:8080".parse());
        assert!(addr.ip().is_unspecified());
    }

    #[test]
    fn test_socket_addr_localhost_variations() {
        let localhost: SocketAddr = unwrap_ok!("127.0.0.1:80".parse());
        assert!(localhost.ip().is_loopback());

        let ipv6_localhost: SocketAddr = unwrap_ok!("[::1]:80".parse());
        assert!(ipv6_localhost.ip().is_loopback());
    }

    // ==================== Port Tests ====================

    #[test]
    fn test_common_https_port() {
        let addr: SocketAddr = unwrap_ok!("0.0.0.0:443".parse());
        assert_eq!(addr.port(), 443);
    }

    #[test]
    fn test_development_port() {
        let addr: SocketAddr = unwrap_ok!("127.0.0.1:3000".parse());
        assert_eq!(addr.port(), 3000);
    }

    #[test]
    fn test_high_port() {
        let addr: SocketAddr = unwrap_ok!("127.0.0.1:65535".parse());
        assert_eq!(addr.port(), 65535);
    }

    // ==================== CORS scoping pin (INV-HDR-5) ====================
    //
    // The CORS origin tests (VAU-010) live with the seam in
    // `middleware/cors.rs`. Here we only pin the per-surface mounting.

    /// INV-HDR-5 drift guard: CORS must stay scoped to the web and WS
    /// branches, out of `common_layers` (which also wraps the API zone).
    /// The source is whitespace-stripped so the pin survives rustfmt;
    /// every needle is built from fragments so this test's own source
    /// (read back via include_str!) cannot match itself.
    #[test]
    fn cors_layer_is_scoped_to_web_and_ws_branches() {
        let src: String = include_str!("main.rs")
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();

        let web_needle = ["web_routes", ".layer(cors)", ".merge(api_routes)"].concat();
        assert!(
            src.contains(&web_needle),
            "web_routes must carry the CORS layer BEFORE merging api_routes (INV-HDR-5)."
        );

        let ws_needle = ["ws_routes", ".layer(cors.clone())"].concat();
        assert!(
            src.contains(&ws_needle),
            "ws_routes must carry the CORS layer (INV-HDR-5)."
        );

        // CORS inside the common ServiceBuilder stack would wrap the API
        // zone too: scan the block between the builder and `let ws_app`.
        let builder_marker = ["ServiceBuilder", "::new()"].concat();
        let end_marker = ["let", "ws_app"].concat();
        let banned = ["layer", "(cors"].concat();
        let service_builder_block = src
            .split(&builder_marker)
            .nth(1)
            .and_then(|rest| rest.split(&end_marker).next())
            .unwrap_or_default();
        assert!(
            !service_builder_block.contains(&banned),
            "common_layers must NOT contain the CORS layer: /api/* is a \
             CORS-free M2M zone (INV-HDR-5)."
        );
    }

    // ==================== HeartbeatState Tests ====================

    #[test]
    fn test_init_supervisor_client_without_env_vars() {
        // Without IPC environment variables, should return (None, None)
        // (service not running under supervisor)
        let handle = axum_server::Handle::new();
        let (client, boot) = init_supervisor_client(handle);
        assert!(client.is_none());
        assert!(boot.is_none());
    }

    /// Test IPC message handling for Drain/DrainComplete cycle.
    /// This tests the IPC protocol without needing the SupervisorClient.
    #[test]
    fn test_ipc_drain_message_cycle() {
        use shared::ipc::IpcChannel;
        use shared::messages::{ControlMessage, Message};

        let (supervisor_channel, service_channel) = IpcChannel::pair().unwrap();

        // Send Drain message
        let drain = Message::Control(ControlMessage::Drain);
        supervisor_channel.send(&drain).unwrap();

        // Handle on service side
        let msg = service_channel.recv().unwrap();
        if let Message::Control(ControlMessage::Drain) = msg {
            let response = Message::Control(ControlMessage::DrainComplete {
                pending_requests: 0,
            });
            service_channel.send(&response).unwrap();
        }

        // Verify DrainComplete on supervisor side
        let response = supervisor_channel.recv().unwrap();
        if let Message::Control(ControlMessage::DrainComplete { pending_requests }) = response {
            assert_eq!(pending_requests, 0, "No pending requests during drain");
        } else {
            panic!("Expected DrainComplete message");
        }
    }

    /// Test IPC message handling for Ping/Pong cycle.
    #[test]
    fn test_ipc_ping_pong_cycle() {
        use shared::ipc::IpcChannel;
        use shared::messages::{ControlMessage, Message, ServiceStats};

        let (supervisor_channel, service_channel) = IpcChannel::pair().unwrap();

        // Send Ping from "supervisor"
        let ping = Message::Control(ControlMessage::Ping { seq: 42 });
        supervisor_channel.send(&ping).unwrap();

        // Handle on service side
        let msg = service_channel.recv().unwrap();
        if let Message::Control(ControlMessage::Ping { seq }) = msg {
            let stats = ServiceStats {
                uptime_secs: 123,
                requests_processed: 100,
                requests_failed: 5,
                active_connections: 0,
                pending_requests: 0,
                recording_ack_timeouts: 0,
                recording_ack_dropped: 0,
                recording_try_send_full: 0,
                recording_ack_wait_ms_max: 0,
                audit_events_dropped: 0,
            };
            let pong = Message::Control(ControlMessage::Pong { seq, stats });
            service_channel.send(&pong).unwrap();
        }

        // Verify response on supervisor side
        let response = supervisor_channel.recv().unwrap();
        if let Message::Control(ControlMessage::Pong { seq, stats }) = response {
            assert_eq!(seq, 42, "Pong seq should match Ping seq");
            assert_eq!(stats.requests_processed, 100);
            assert_eq!(stats.requests_failed, 5);
        } else {
            panic!("Expected Pong message");
        }
    }

    // ==================== TLS Certificate Provisioning Tests ====================

    #[test]
    fn test_load_tls_config_accepts_tls_cert_data_parameter() {
        let source = include_str!("main.rs");
        assert!(
            source.contains("tls_cert_data: Option<vauban_web::ipc::TlsCertData>"),
            "load_tls_config must accept optional TlsCertData"
        );
    }

    #[test]
    fn test_supervisor_mode_receives_tls_cert_via_ipc() {
        let source = include_str!("main.rs");
        assert!(
            source.contains("recv_timeout"),
            "main must wait for TlsCertProvision with a timeout"
        );
        assert!(
            source.contains("supervisor_cert_pem"),
            "main must store cert PEM for extract_cert_info_from_pem"
        );
    }

    #[test]
    fn test_extract_cert_info_uses_pem_from_supervisor() {
        let source = include_str!("main.rs");
        assert!(
            source.contains("extract_cert_info_from_pem"),
            "main must use extract_cert_info_from_pem when running under supervisor"
        );
    }

    // ==================== SSH Recording Route & Static Assets Tests ====================

    #[test]
    fn test_ssh_recording_route_exists() {
        let source = include_str!("main.rs");
        assert!(
            source.contains("/recordings/{session_uuid}/session.cast"),
            "SSH recording route must exist"
        );
        assert!(
            source.contains("serve_ssh_recording"),
            "route must point to serve_ssh_recording handler"
        );
    }

    #[test]
    fn test_asciinema_static_assets_registered() {
        assert!(
            vauban_web::static_assets::lookup("js/asciinema-player.min.js").is_some(),
            "asciinema-player.min.js must be in the static assets registry"
        );
        assert!(
            vauban_web::static_assets::lookup("js/asciinema-init.js").is_some(),
            "asciinema-init.js must be in the static assets registry"
        );
        assert!(
            vauban_web::static_assets::lookup("css/asciinema-player.css").is_some(),
            "asciinema-player.css must be in the static assets registry"
        );
    }

    #[tokio::test]
    async fn test_serve_static_serves_asciinema_js() {
        let path = axum::extract::Path("js/asciinema-player.min.js".to_string());
        let headers = axum::http::HeaderMap::new();
        let result = serve_static(path, headers).await;
        assert!(result.is_ok(), "Must serve asciinema player JS");
        let response = result.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        assert_eq!(
            response.headers().get("content-type").unwrap(),
            "application/javascript; charset=utf-8"
        );
    }

    #[tokio::test]
    async fn test_serve_static_serves_asciinema_css() {
        let path = axum::extract::Path("css/asciinema-player.css".to_string());
        let headers = axum::http::HeaderMap::new();
        let result = serve_static(path, headers).await;
        assert!(result.is_ok(), "Must serve asciinema player CSS");
        let response = result.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        assert_eq!(
            response.headers().get("content-type").unwrap(),
            "text/css; charset=utf-8"
        );
    }

    #[tokio::test]
    async fn test_serve_static_serves_asciinema_init() {
        let path = axum::extract::Path("js/asciinema-init.js".to_string());
        let headers = axum::http::HeaderMap::new();
        let result = serve_static(path, headers).await;
        assert!(result.is_ok(), "Must serve asciinema init JS");
        let response = result.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
    }
}

#[cfg(test)]
mod mcp_boot_tests {
    /// Attack: with MCP off no proxy runs. web holds no link to it, so
    /// nothing a client sends can wait for a reader that never comes.
    #[test]
    fn attack_mcp_that_is_off_has_no_link() {
        let boot = include_str!("main.rs");
        let state = boot
            .split("let app_state = AppState {")
            .nth(1)
            .and_then(|s| s.split("};").next())
            .unwrap();
        assert!(state.contains("proxy_mcp: proxy_mcp.filter(|_| config.mcp.enabled)"));
        assert!(state.contains("audit_client: Some(audit_client)"));
    }
}

#[cfg(test)]
mod auth_ipc_boot_tests {
    use super::{init_auth_client, parse_raw_fd};

    fn with_auth_ipc_env<T>(
        read: Option<&str>,
        write: Option<&str>,
        body: impl FnOnce() -> T,
    ) -> T {
        with_ipc_env("AUTH", read, write, body)
    }

    fn with_ipc_env<T>(
        service: &str,
        read: Option<&str>,
        write: Option<&str>,
        body: impl FnOnce() -> T,
    ) -> T {
        let read_var = &format!("VAUBAN_{service}_IPC_READ");
        let write_var = &format!("VAUBAN_{service}_IPC_WRITE");
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = LOCK.lock().unwrap_or_else(|err| err.into_inner());
        let prev_read = std::env::var(read_var).ok();
        let prev_write = std::env::var(write_var).ok();
        apply_env(read_var, read);
        apply_env(write_var, write);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(body));
        restore_env(read_var, prev_read);
        restore_env(write_var, prev_write);
        match result {
            Ok(value) => value,
            Err(payload) => std::panic::resume_unwind(payload),
        }
    }

    fn apply_env(var: &str, value: Option<&str>) {
        // SAFETY: `with_ipc_env` holds the env lock and restores the
        // previous values before releasing it.
        match value {
            Some(value) => unsafe { std::env::set_var(var, value) },
            None => unsafe { std::env::remove_var(var) },
        }
    }

    fn restore_env(var: &str, value: Option<String>) {
        // SAFETY: `with_ipc_env` holds the env lock and restores the
        // previous values before releasing it.
        match value {
            Some(value) => unsafe { std::env::set_var(var, value) },
            None => unsafe { std::env::remove_var(var) },
        }
    }

    fn expect_init_err() -> anyhow::Error {
        match init_auth_client() {
            Ok(_) => panic!("init_auth_client succeeded"),
            Err(err) => err,
        }
    }

    #[test]
    fn init_auth_client_missing_var_is_rejected() {
        let err = with_auth_ipc_env(None, None, expect_init_err);
        let message = format!("{err:#}");
        assert!(
            message.contains("VAUBAN_AUTH_IPC_READ is not set"),
            "{message}"
        );
    }

    /// Without its audit channel web does not start: it never serves actions
    /// that leave no trace.
    #[test]
    fn attack_a_web_without_its_audit_channel_is_rejected() {
        for (read, write, expected) in [
            (None, None, "VAUBAN_AUDIT_IPC_READ is not set"),
            (Some("4"), None, "VAUBAN_AUDIT_IPC_WRITE is not set"),
            (
                Some("x"),
                Some("4"),
                "VAUBAN_AUDIT_IPC_READ must be a valid",
            ),
        ] {
            let refused = with_ipc_env("AUDIT", read, write, || {
                super::init_audit_client().map(|_| ()).unwrap_err()
            });
            assert!(format!("{refused:#}").contains(expected), "{refused:#}");
        }
    }

    #[test]
    fn init_auth_client_non_numeric_fd_is_rejected() {
        let err = with_auth_ipc_env(Some("abc"), Some("4"), expect_init_err);
        let message = format!("{err:#}");
        assert!(
            message.contains("VAUBAN_AUTH_IPC_READ must be a valid file descriptor"),
            "{message}"
        );
    }

    #[tokio::test]
    async fn init_auth_client_unopenable_fd_is_rejected() {
        // A directory is a live descriptor that cannot carry the IPC pump.
        // A closed integer aborts in `OwnedFd`'s drop (EBADF close), so this
        // test uses an open but unusable fd and still expects `new` to fail.
        use std::os::fd::IntoRawFd;
        let read = std::fs::File::open("/")
            .expect("open /")
            .into_raw_fd()
            .to_string();
        let write = std::fs::File::open("/")
            .expect("open /")
            .into_raw_fd()
            .to_string();
        let err = with_auth_ipc_env(Some(&read), Some(&write), expect_init_err);
        let message = format!("{err:#}");
        assert!(
            message.contains("Failed to initialize Auth IPC client"),
            "{message}"
        );
    }

    #[test]
    fn parse_raw_fd_rejects_sign_and_whitespace() {
        assert!(parse_raw_fd("4").is_ok());
        assert!(parse_raw_fd("-1").is_ok());
        assert!(parse_raw_fd("+4").is_ok());
        for raw in ["", "abc", "++4", " 4", "4 ", "4.0", "0x4"] {
            assert!(parse_raw_fd(raw).is_err(), "{raw}");
        }
    }
}

#[cfg(test)]
mod auth_ipc_fd_proptest {
    use proptest::prelude::*;

    use super::parse_raw_fd;

    fn non_numeric_fd(raw: &str) -> bool {
        let digits = raw
            .strip_prefix('+')
            .or_else(|| raw.strip_prefix('-'))
            .unwrap_or(raw);
        digits.is_empty() || digits.chars().any(|c| !c.is_ascii_digit())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn non_numeric_fd_is_rejected(raw in "\\PC{0,24}") {
            if non_numeric_fd(&raw) {
                prop_assert!(parse_raw_fd(&raw).is_err());
            }
        }

        #[test]
        fn overlong_digit_fd_is_rejected(n in 11usize..24) {
            let raw = "9".repeat(n);
            prop_assert!(parse_raw_fd(&raw).is_err());
        }
    }
}
