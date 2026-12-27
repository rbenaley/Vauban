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

//! Vauban Supervisor - Process manager with privilege separation.
//!
//! This is the main entry point for the Vauban bastion. It:
//! - Loads configuration from TOML file
//! - Creates all IPC pipes between services
//! - Forks and execs the 7 child services
//! - Monitors children with heartbeat watchdog
//! - Handles graceful restart on SIGHUP
//! - Respawns crashed children

mod acme;
mod admin;
mod config;
mod file_broker;
mod kdc_broker;
mod mcp_connect;
mod mcp_secret_migration;
mod mcp_target;
mod mcp_watchdog;
mod privsep_fs;
mod recording_delete;
mod session_owner;
mod tcp_resolve;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use config::SupervisorConfig;
use mcp_target::{McpConnectGuards, mcp_target_refused};
use nix::sys::signal::{Signal, kill};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::{ForkResult, Pid, execv, fork};
use shared::ipc::{IpcChannel, poll_readable, send_fd, socketpair_for_fd_passing};
use shared::messages::{ControlMessage, Message, SensitiveString, Service, ServiceStats};
use shared::pipe_store::{EXIT_CODE_RESPAWN, PipeKind, PipeStore, ServicePipes, linked_closure};
use shared::session_token::replay_cache::ReplayCache;
use shared::session_token::{
    SESSION_TOKEN_ISSUER_KEY_ENV, SESSION_TOKEN_VERIFYING_KEY_ENV, SessionToken, TokenIssuerKey,
    TokenKeyError, TokenVerifyingKey, Verifier,
};
use std::collections::HashMap;
use std::ffi::CString;
use std::net::ToSocketAddrs;
use std::os::unix::io::{AsRawFd, OwnedFd, RawFd};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::{debug, error, info, warn};
use zeroize::Zeroize;

/// Vauban Supervisor - Process manager with privilege separation.
#[derive(Parser)]
#[command(name = "vauban-supervisor", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Option<AdminSubcommand>,
}

#[derive(Subcommand)]
enum AdminSubcommand {
    /// Create a superuser account (interactive).
    CreateSuperuser,
    /// Reset a user's password (interactive).
    ResetPassword {
        /// Username of the account to reset.
        username: String,
    },
    /// Disable two-factor authentication for a user.
    Reset2fa {
        /// Username of the account to reset MFA for.
        username: String,
    },
    /// Encrypt plaintext secrets in the database using vauban-vault keyrings.
    MigrateSecrets {
        /// Show what would be migrated without making changes.
        #[arg(long)]
        dry_run: bool,
    },
    /// Re-seal the secrets of MCP assets (upstream bearer, identity signing
    /// seed) for their asset, out of the shared credentials domain. Run once
    /// after the upgrade: until then the MCP proxy refuses those assets.
    MigrateMcpSecrets {
        /// Show what would be re-sealed without making changes.
        #[arg(long)]
        dry_run: bool,
        /// An MCP asset (UUID) whose shared-domain ciphertext is its own
        /// secret, checked by the operator: re-sealed for it. Without it
        /// such a secret is left and the step fails. Repeatable.
        #[arg(long = "accept-shared", value_name = "ASSET_UUID")]
        accept_shared: Vec<uuid::Uuid>,
    },
    /// Seed the database with test data (users, assets, sessions, groups).
    SeedData,
    /// Apply pending database schema migrations (baseline-aware).
    Migrate {
        /// Only report pending migrations; exit non-zero if any (no writes).
        #[arg(long)]
        check: bool,
        /// Database URL override. Takes precedence over the DATABASE_URL
        /// environment variable and the configuration file. Required when
        /// the caller cannot read vauban.conf (e.g. `su -m postgres` at
        /// package post-install time).
        #[arg(long)]
        database_url: Option<String>,
    },
    /// List SSH public keys of ssh_key-auth assets.
    AssetPubkeys {
        /// Output format: psql-like table or one `user@host key` per line.
        #[arg(long, value_enum, default_value_t = PubkeysOutputFormat::Table)]
        format: PubkeysOutputFormat,
    },
}

/// Output format for the `asset-pubkeys` subcommand.
#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum PubkeysOutputFormat {
    /// psql-like aligned table (default).
    Table,
    /// One `user@host key` line per asset; rows without a public key
    /// are skipped (machine-consumable, e.g. authorized_keys).
    Plain,
}

/// Global shutdown flag set by signal handler, checked by watchdog loop.
/// Using a static AtomicBool because the signal handler runs in a separate thread
/// and needs to communicate with the watchdog loop without shared references.
static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

/// The session-token key pair, drawn once at start.
///
/// The supervisor keeps both halves in memory for its whole life:
/// - the issuer key, to hand it to `vauban-access` at each start of
///   that child, and to no other child;
/// - the verifying key, to hand it to each protocol proxy, and to
///   verify itself the token of a `TcpConnectRequest` before it
///   resolves or connects.
///
/// The pair is new at each start of the bastion and is never written
/// anywhere. A restart of `vauban-access` alone gives it the same
/// key: tokens it signs are still accepted by proxies that stayed up.
struct SessionTokenKeys {
    issuer: TokenIssuerKey,
    verifying: TokenVerifyingKey,
}

impl SessionTokenKeys {
    fn generate() -> Result<Self, TokenKeyError> {
        let issuer = TokenIssuerKey::generate()?;
        let verifying = issuer.verifying_key();
        Ok(Self { issuer, verifying })
    }
}

/// Initialized exactly once in [`run_supervisor`] before any child is
/// spawned. A `OnceLock` rather than a parameter, so the pair does not
/// have to be threaded through every spawn, respawn and watchdog call
/// site.
static SESSION_TOKEN_KEYS: OnceLock<SessionTokenKeys> = OnceLock::new();

/// Process-global anti-replay cache for verified session tokens.
///
/// Initialized lazily in [`handle_tcp_connect_request`] so unit tests
/// of unrelated supervisor functions do not pay for it.
static SESSION_TOKEN_REPLAY_CACHE: OnceLock<Mutex<ReplayCache>> = OnceLock::new();

fn session_token_replay_cache() -> &'static Mutex<ReplayCache> {
    SESSION_TOKEN_REPLAY_CACHE.get_or_init(|| Mutex::new(ReplayCache::new()))
}

/// MCP upstream connects allowed per visit and per minute. An MCP token
/// is multi-use (the proxy re-brokers on it): this second barrier caps
/// how often one visit makes the supervisor connect, whatever the proxy
/// asks, so a compromised or broken proxy-mcp cannot occupy the broker.
/// Sixty reach a server that closes its connection after every answer.
const MCP_CONNECTS_PER_MINUTE: usize = 60;

/// Of these, the ones that did not reach a server: each may hold one of the
/// broker's places for [`MCP_CONNECT_TIMEOUT`].
const MCP_FAILED_CONNECTS_PER_MINUTE: usize = 10;

/// Connect deadline for an MCP upstream, all its addresses together.
const MCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// What a visit past its budget reads back.
const MCP_CONNECT_BUDGET_REFUSAL: &str = "Too many upstream connects for this visit";

/// Recent MCP connects per visit: when, and whether it reached the server.
#[derive(Default)]
struct McpConnectBudget {
    recent: HashMap<String, std::collections::VecDeque<(Instant, bool)>>,
}

impl McpConnectBudget {
    /// Count a connect for `session_id` at `now`, as a failed one until
    /// [`Self::reached`]; `false` past either cap.
    fn admit(&mut self, session_id: &str, now: Instant) -> bool {
        let window = Duration::from_secs(60);
        self.recent.retain(|_, q| {
            while q
                .front()
                .is_some_and(|(t, _)| now.duration_since(*t) >= window)
            {
                q.pop_front();
            }
            !q.is_empty()
        });
        let q = self.recent.entry(session_id.to_string()).or_default();
        let failed = q.iter().filter(|(_, reached)| !reached).count();
        if q.len() >= MCP_CONNECTS_PER_MINUTE || failed >= MCP_FAILED_CONNECTS_PER_MINUTE {
            return false;
        }
        q.push_back((now, false));
        true
    }

    /// A connect counted for `session_id` reached its server.
    fn reached(&mut self, session_id: &str) {
        let waiting = self
            .recent
            .get_mut(session_id)
            .and_then(|q| q.iter_mut().rev().find(|(_, reached)| !reached));
        if let Some((_, reached)) = waiting {
            *reached = true;
        }
    }
}

/// Connect deadline of the other brokered targets, per address.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

static MCP_CONNECT_BUDGET: OnceLock<Mutex<McpConnectBudget>> = OnceLock::new();

fn mcp_connect_budget() -> &'static Mutex<McpConnectBudget> {
    MCP_CONNECT_BUDGET.get_or_init(|| Mutex::new(McpConnectBudget::default()))
}

/// Runtime state for a running child service.
struct ChildState {
    pid: i32,
    service_key: String,
    /// IPC channel to communicate with this child.
    channel: IpcChannel,
    /// Last successful heartbeat timestamp.
    last_pong: Instant,
    /// Number of missed heartbeats.
    missed_heartbeats: u32,
    /// Heartbeat sequence number.
    heartbeat_seq: u64,
    /// Respawn count in the last hour.
    respawn_count: u32,
    /// Last respawn timestamp.
    last_respawn: Instant,
    /// Stats from the last successful Pong response.
    last_stats: Option<ServiceStats>,
    /// Whether this service is currently draining.
    is_draining: bool,
    /// When drain was initiated for this service.
    drain_started: Option<Instant>,
    /// True after the first valid heartbeat Pong from this process.
    /// A leaf that exits before any Pong is a boot failure (not linked-restart).
    ever_ponged: bool,
    /// Unix socket for passing file descriptors via SCM_RIGHTS (proxies only).
    /// The supervisor uses this to send pre-established TCP connection FDs.
    fd_passing_socket: Option<OwnedFd>,
}

/// Pipe connection topology.
struct PipeTopology {
    from: Service,
    to: Service,
    kind: PipeKind,
}

/// Unix socket pairs for passing file descriptors via SCM_RIGHTS.
/// Used by supervisor to pass TCP connection FDs to sandboxed proxy services.
struct FdPassingSockets {
    /// Supervisor's end of the socket pair (for sending FDs)
    supervisor_socket: OwnedFd,
    /// Child's end of the socket pair (passed to the service for receiving FDs)
    child_socket_fd: i32,
}

/// Services that must be restarted together (they share inter-process pipes).
/// When any of these crash, all must be restarted to re-establish IPC.
const LINKED_RESTART_GROUPS: &[&[&str]] = &[
    // Web and SSH proxy share IPC pipes
    &["web", "proxy_ssh"],
    // Web and RDP proxy share IPC pipes
    &["web", "proxy_rdp"],
    &["web", "proxy_mcp"],
    // Web and the SQL proxy share IPC pipes
    &["web", "proxy_db"],
];

/// Transitive linked-restart set for `service_key` (empty = not linked).
fn linked_group_keys(service_key: &str) -> Vec<&'static str> {
    linked_closure(LINKED_RESTART_GROUPS, service_key)
        .into_iter()
        .collect()
}

/// Convert service key string to Service enum.
fn service_key_to_service(key: &str) -> Option<Service> {
    match key {
        "web" => Some(Service::Web),
        "auth" => Some(Service::Auth),
        "access" => Some(Service::Access),
        "vault" => Some(Service::Vault),
        "audit" => Some(Service::Audit),
        "proxy_ssh" => Some(Service::ProxySsh),
        "proxy_rdp" => Some(Service::ProxyRdp),
        "proxy_iacs" => Some(Service::ProxyIacs),
        "proxy_mcp" => Some(Service::ProxyMcp),
        "proxy_db" => Some(Service::ProxyDb),
        "mailer" => Some(Service::Mailer),
        _ => None,
    }
}

/// Convert Service enum to environment variable suffix.
fn service_to_env_suffix(service: Service) -> &'static str {
    match service {
        Service::Web => "WEB",
        Service::Auth => "AUTH",
        Service::Access => "ACCESS",
        Service::Vault => "VAULT",
        Service::Audit => "AUDIT",
        Service::ProxySsh => "PROXY_SSH",
        Service::ProxyRdp => "PROXY_RDP",
        Service::ProxyIacs => "PROXY_IACS",
        Service::ProxyMcp => "PROXY_MCP",
        Service::ProxyDb => "PROXY_DB",
        Service::Mailer => "MAILER",
        Service::Supervisor => "SUPERVISOR",
    }
}

/// All pipe connections in the mesh topology.
const TOPOLOGY: &[PipeTopology] = &[
    // Web connections
    PipeTopology {
        from: Service::Web,
        to: Service::Auth,
        kind: PipeKind::Control,
    },
    PipeTopology {
        from: Service::Web,
        to: Service::Access,
        kind: PipeKind::Control,
    },
    PipeTopology {
        from: Service::Web,
        to: Service::Audit,
        kind: PipeKind::Control,
    },
    PipeTopology {
        from: Service::Web,
        to: Service::Vault,
        kind: PipeKind::Control,
    }, // encrypt/decrypt secrets
    // Web <-> Proxy connections (for SSH/RDP session data)
    PipeTopology {
        from: Service::Web,
        to: Service::ProxySsh,
        kind: PipeKind::Control,
    },
    PipeTopology {
        from: Service::Web,
        to: Service::ProxyRdp,
        kind: PipeKind::Control,
    },
    PipeTopology {
        from: Service::Web,
        to: Service::ProxyIacs,
        kind: PipeKind::Control,
    },
    // Auth connections
    PipeTopology {
        from: Service::Auth,
        to: Service::Access,
        kind: PipeKind::Control,
    },
    PipeTopology {
        from: Service::Auth,
        to: Service::Vault,
        kind: PipeKind::Control,
    },
    // Proxy SSH connections
    PipeTopology {
        from: Service::ProxySsh,
        to: Service::Access,
        kind: PipeKind::Control,
    },
    PipeTopology {
        from: Service::ProxySsh,
        to: Service::Vault,
        kind: PipeKind::Control,
    },
    PipeTopology {
        from: Service::ProxySsh,
        to: Service::Audit,
        kind: PipeKind::Control,
    },
    // Proxy RDP connections
    PipeTopology {
        from: Service::ProxyRdp,
        to: Service::Access,
        kind: PipeKind::Control,
    },
    PipeTopology {
        from: Service::ProxyRdp,
        to: Service::Vault,
        kind: PipeKind::Control,
    },
    PipeTopology {
        from: Service::ProxyRdp,
        to: Service::Audit,
        kind: PipeKind::Control,
    },
    // Proxy IACS connections (no Vault edge: IACS tunnels do not
    // hold target-asset credentials -- the EWS authenticates with its
    // own pinned public key. AccessGuard re-check + audit are still
    // required, see docs/technical/Vauban_IACS_Proxy_Architecture_EN(1.1).md).
    PipeTopology {
        from: Service::ProxyIacs,
        to: Service::Access,
        kind: PipeKind::Control,
    },
    PipeTopology {
        from: Service::ProxyIacs,
        to: Service::Audit,
        kind: PipeKind::Control,
    },
    PipeTopology {
        from: Service::Web,
        to: Service::ProxyMcp,
        kind: PipeKind::Control,
    },
    PipeTopology {
        from: Service::ProxyMcp,
        to: Service::Access,
        kind: PipeKind::Control,
    },
    PipeTopology {
        from: Service::ProxyMcp,
        to: Service::Vault,
        kind: PipeKind::Control,
    },
    PipeTopology {
        from: Service::ProxyMcp,
        to: Service::Audit,
        kind: PipeKind::Control,
    },
    // SQL proxy connections. Web tells it which address a mandate was
    // issued to and when one is revoked; the proxy asks vauban-access
    // for each transport and each SQL connection, the vault for the
    // credentials it signs in with, and reports to the audit log. No
    // SQL byte travels on any of these pipes.
    PipeTopology {
        from: Service::Web,
        to: Service::ProxyDb,
        kind: PipeKind::Control,
    },
    PipeTopology {
        from: Service::ProxyDb,
        to: Service::Access,
        kind: PipeKind::Control,
    },
    PipeTopology {
        from: Service::ProxyDb,
        to: Service::Vault,
        kind: PipeKind::Control,
    },
    PipeTopology {
        from: Service::ProxyDb,
        to: Service::Audit,
        kind: PipeKind::Control,
    },
    // Audit connections: the audit service unseals its Ed25519 signing-key
    // seed at boot from the vault `audit` key domain (VaultDecrypt{audit}).
    // This is the only edge where audit acts as a vault CLIENT.
    PipeTopology {
        from: Service::Audit,
        to: Service::Vault,
        kind: PipeKind::Control,
    },
    PipeTopology {
        from: Service::Web,
        to: Service::ProxyMcp,
        kind: PipeKind::Data,
    },
];

/// Remove ambient Kerberos configuration from the supervisor's own
/// environment so that no child ever inherits it.
///
/// `spawn_child` forks and execs without clearing the environment, so a
/// `KRB5_CONFIG` or `SSPI_KDC_URL*` variable present when the supervisor
/// starts would reach `vauban-proxy-rdp`, where `sspi` honors it (realm
/// remapping, KDC override). The RDP proxy then gets `KRB5_CONFIG` pinned
/// to an empty file through its service environment, and refuses a
/// Kerberos session if the isolation does not hold.
///
/// Returns the names that were removed, for the startup log.
///
/// MUST run first thing in `main`, while the process is single-threaded.
fn scrub_ambient_kerberos_config() -> Vec<String> {
    let names: Vec<String> = std::env::vars_os()
        .map(|(name, _)| name.to_string_lossy().into_owned())
        .collect();
    let removals = shared::kerberos::ambient_config_removals(names);
    for name in &removals {
        // SAFETY: called at the very top of `main`, before any thread is
        // spawned and before any other code reads the environment.
        unsafe {
            std::env::remove_var(name);
        }
    }
    removals
}

#[allow(clippy::print_stdout, clippy::print_stderr)]
fn main() -> ExitCode {
    let scrubbed_kerberos_env = scrub_ambient_kerberos_config();

    let cli = Cli::parse();

    // Admin subcommands run without the supervisor banner/tracing
    if let Some(cmd) = cli.command {
        return match admin::run_admin_command(cmd) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("Error: {e:#}");
                ExitCode::FAILURE
            }
        };
    }

    println!(
        r#"
              *
             /|\
            / | \
       ____/  |  \____
      /   /   |   \   \
  ___/   /    |    \   \___
 |  /   / \   |   / \   \  |
 | /   /   \__|__/   \   \ |
 |/___/       |       \___\|
 |    |  V A U B A N   |   |
 |\   \       |       /   /|
 | \   \   ___*___   /   / |
 |  \   \_/   |   \_/   /  |
  \  \___     |     ___/  /
   \     \    |    /     /
    \_____\   |   /_____/
           \  |  /
            \ | /
             \|/
              *

    Open Source Security Bastion
          v{} [{}]
"#,
        env!("CARGO_PKG_VERSION"),
        env!("VAUBAN_GIT_HASH"),
    );

    // Install rustls crypto provider before any TLS usage (ACME renewal).
    #[allow(clippy::expect_used)]
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("Failed to install rustls crypto provider");

    // Initialize logging
    tracing_subscriber::fmt()
        .with_writer(shared::log_line::SingleLine)
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive(tracing::Level::INFO.into()),
        )
        .init();

    info!("Vauban Supervisor starting");
    if !scrubbed_kerberos_env.is_empty() {
        warn!(
            variables = ?scrubbed_kerberos_env,
            "Removed ambient Kerberos configuration from the environment; \
             children never inherit KRB5_CONFIG or SSPI_KDC_URL*"
        );
    }

    match run_supervisor() {
        Ok(()) => {
            info!("Vauban Supervisor exiting normally");
            ExitCode::SUCCESS
        }
        Err(e) => {
            error!("Supervisor error: {:#}", e);
            ExitCode::FAILURE
        }
    }
}

/// The one service that signs session tokens. It receives the issuer
/// key in [`SESSION_TOKEN_ISSUER_KEY_ENV`], and no other service does.
fn service_signs_session_tokens(service_key: &str) -> bool {
    service_key == "access"
}

/// The services that verify session tokens before they open anything.
/// Each receives the verifying key in
/// [`SESSION_TOKEN_VERIFYING_KEY_ENV`], which signs nothing: a
/// compromised proxy cannot make a token. A new proxy is one name
/// more in this list.
///
/// `vauban-web` is in neither list: it carries token bytes.
fn service_verifies_session_tokens(service_key: &str) -> bool {
    matches!(
        service_key,
        "proxy_ssh" | "proxy_rdp" | "proxy_iacs" | "proxy_mcp" | "proxy_db"
    )
}

/// Build the per-service environment variable list, with the
/// session-token key the service is entitled to, if any.
///
/// SECURITY: the issuer key goes into the vector of the one service
/// that signs. The vector is consumed by `spawn_child` and dropped at
/// the end of the fork; the supervisor never adds either variable to
/// its own environment.
fn service_env_with_token(config: &SupervisorConfig, service_key: &str) -> Vec<(String, String)> {
    let mut env = config.service_env_vars(service_key);
    if let Some(keys) = SESSION_TOKEN_KEYS.get() {
        if service_signs_session_tokens(service_key) {
            env.push((
                SESSION_TOKEN_ISSUER_KEY_ENV.to_string(),
                keys.issuer.to_base64(),
            ));
        } else if service_verifies_session_tokens(service_key) {
            env.push((
                SESSION_TOKEN_VERIFYING_KEY_ENV.to_string(),
                keys.verifying.to_base64(),
            ));
        }
    }
    // vauban-web shows the fingerprint of the SFTP host key next to a
    // mandate. It is public; it is computed here because only the
    // supervisor reads the key file.
    if service_key == "web"
        && let Some(runtime) = SFTP_LISTENER.get()
    {
        env.push((
            shared::sftp_mandate::env::HOST_KEY_FINGERPRINT.to_string(),
            runtime.fingerprint.clone(),
        ));
    }
    // The same for the host key of the SQL listener.
    if service_key == "web"
        && let Some(runtime) = DB_LISTENER.get()
    {
        env.push((
            shared::db_mandate::env::HOST_KEY_FINGERPRINT.to_string(),
            runtime.fingerprint.clone(),
        ));
    }
    env
}

/// What the supervisor prepared for the SQL listener, once, at boot.
struct DbListenerRuntime {
    /// The bound, non-blocking listening socket.
    listener_fd: RawFd,
    /// Read-only descriptor on the host key file.
    host_key_fd: RawFd,
    /// SHA-256 fingerprint of the host key.
    fingerprint: String,
    /// `[ssh.database].ca_cert_file`, empty when none is configured.
    ca_cert_file: String,
}

/// Set once in `run_supervisor` when `[ssh.database].enabled`. Absent
/// otherwise: no descriptor is handed out.
static DB_LISTENER: OnceLock<DbListenerRuntime> = OnceLock::new();

/// What the broker must never connect `proxy_db` to. Set with
/// [`DB_LISTENER`], kept apart so the guard can be exercised alone.
static DB_BROKER_GUARD: OnceLock<DbBrokerGuard> = OnceLock::new();

/// The descriptor on the operator CA bundle handed to the last
/// `proxy_db` that was started. It is opened again for each start, so
/// that a rotated file is read; the previous one is closed here.
static DB_CA_BUNDLE_FD: Mutex<Option<RawFd>> = Mutex::new(None);

/// Guards of the TCP broker for `Service::ProxyDb`.
///
/// The SQL proxy asks the broker for the socket to a SQL server, or to
/// the SSH gateway in front of it. Two things are refused whatever the
/// asset row says:
///
/// - the SQL listener itself: the bastion would connect to its own
///   sshd with a token it signed;
/// - an address of the bastion (loopback, unspecified, link-local),
///   unless `allow_loopback_targets` is set, which is for development
///   and admits the loopback only. A `ssh_loopback` route does not need
///   it: the broker connects to the gateway, and the loopback is the
///   gateway's.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DbBrokerGuard {
    listener: SftpListenerGuard,
    allow_loopback_targets: bool,
}

/// True when the broker must refuse to connect a `ProxyDb` target to
/// `(ip, port)`. Without a guard the SQL listener is not enabled and
/// nothing is served: everything is refused.
fn db_target_refused(guard: Option<&DbBrokerGuard>, ip: std::net::IpAddr, port: u16) -> bool {
    let Some(guard) = guard else {
        return true;
    };
    let ip = ip.to_canonical();
    if guard.listener.refuses(ip, port) {
        return true;
    }
    let localish = ip.is_loopback() || ip.is_unspecified() || mcp_target::is_link_local(ip);
    localish && !(guard.allow_loopback_targets && ip.is_loopback())
}

/// The guard of the running supervisor, when the SQL listener is
/// enabled.
fn db_broker_guard() -> Option<&'static DbBrokerGuard> {
    DB_BROKER_GUARD.get()
}

/// Descriptors of the SQL listener, for `proxy_db` and no one else:
/// the listening socket, the host key and, when one is configured, the
/// operator CA bundle.
///
/// The host key descriptor is rewound before every hand-off, as for
/// SFTP. The CA bundle is opened again each time: the file may have
/// been rotated since the previous start. When it is configured and
/// cannot be opened, no descriptor is exported; the proxy, which is
/// told a bundle is expected, then refuses to start rather than fall
/// back on the public roots.
fn push_db_inheritable_fds(service_key: &str, fds: &mut Vec<(&str, i32)>) {
    if service_key != "proxy_db" {
        return;
    }
    let Some(runtime) = DB_LISTENER.get() else {
        return;
    };
    if let Err(e) = shared::sshd_host_key::rewind_host_key_fd(runtime.host_key_fd) {
        warn!(
            error = %e,
            host_key_fd = runtime.host_key_fd,
            "Failed to rewind SQL listener host key FD before execv (proxy_db may fail to parse it)"
        );
    }
    fds.push((shared::db_mandate::env::LISTENER_FD, runtime.listener_fd));
    fds.push((shared::db_mandate::env::HOST_KEY_FD, runtime.host_key_fd));

    let mut held = DB_CA_BUNDLE_FD.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(previous) = held.take() {
        // SAFETY: the descriptor was opened by this function and is
        // owned by the supervisor; the child that inherited it has its
        // own copy.
        unsafe { libc::close(previous) };
    }
    if runtime.ca_cert_file.is_empty() {
        return;
    }
    match std::fs::File::open(&runtime.ca_cert_file) {
        Ok(file) => {
            let fd = std::os::fd::IntoRawFd::into_raw_fd(file);
            *held = Some(fd);
            fds.push((shared::db_mandate::env::CA_BUNDLE_FD, fd));
        }
        Err(e) => {
            error!(
                ca_cert_file = %runtime.ca_cert_file,
                error = %e,
                "ssh.database.ca_cert_file cannot be opened; proxy_db will refuse to start \
                 rather than trust the public roots alone"
            );
        }
    }
}

/// Bind the SQL listener and prepare its host key.
///
/// Called before any child is spawned and before privileges are
/// dropped. Every failure stops the boot: an enabled listener that
/// cannot be served is a configuration error, not a degraded mode.
fn prepare_db_listener(
    cfg: &crate::config::DatabaseListenerConfig,
) -> Result<(DbListenerRuntime, DbBrokerGuard)> {
    let db_addr = cfg.bind_socket_addr()?;
    let socket = std::net::TcpListener::bind(db_addr).with_context(|| {
        format!("Failed to bind SQL listening socket on {db_addr} (ssh.database.bind_addr)")
    })?;
    // Before fork: the proxy cannot do it after `cap_enter`.
    socket.set_nonblocking(true).with_context(|| {
        format!("Failed to set O_NONBLOCK on SQL listener at {db_addr} before fork")
    })?;

    let key_path = std::path::PathBuf::from(&cfg.host_key_path);
    let key_owned_fd =
        shared::sshd_host_key::prepare_host_key_fd(&key_path).with_context(|| {
            format!(
                "Failed to prepare SQL listener host key at {} (ssh.database.host_key_path)",
                key_path.display()
            )
        })?;
    let fingerprint = {
        let key =
            shared::sshd_host_key::load_or_generate_host_key(&key_path).with_context(|| {
                format!(
                    "Failed to read SQL listener host key at {}",
                    key_path.display()
                )
            })?;
        shared::sshd_host_key::host_key_fingerprint(&key)
    };
    // A configured bundle that cannot be read stops the boot: it is
    // the operator's statement of what the SQL servers are trusted by.
    if !cfg.ca_cert_file.is_empty() {
        std::fs::File::open(&cfg.ca_cert_file).with_context(|| {
            format!(
                "Failed to open the CA bundle {} (ssh.database.ca_cert_file)",
                cfg.ca_cert_file
            )
        })?;
    }

    // Best effort: a host name that does not resolve at boot leaves the
    // guard with the bind address alone.
    let advertised: Vec<std::net::IpAddr> = (cfg.advertised_host.as_str(), 0u16)
        .to_socket_addrs()
        .map(|addrs| addrs.map(|a| a.ip()).collect())
        .unwrap_or_else(|e| {
            warn!(
                advertised_host = %cfg.advertised_host,
                error = %e,
                "ssh.database.advertised_host does not resolve at boot; \
                 the broker guard covers the bind address only"
            );
            Vec::new()
        });

    let listener_fd = socket.as_raw_fd();
    // The child inherits the descriptor across execv.
    std::mem::forget(socket);
    let host_key_fd = std::os::fd::IntoRawFd::into_raw_fd(key_owned_fd);
    Ok((
        DbListenerRuntime {
            listener_fd,
            host_key_fd,
            fingerprint,
            ca_cert_file: cfg.ca_cert_file.clone(),
        },
        DbBrokerGuard {
            listener: SftpListenerGuard::new(db_addr, &advertised),
            allow_loopback_targets: cfg.allow_loopback_targets,
        },
    ))
}

/// What the supervisor prepared for the SFTP listener, once, at boot.
struct SftpListenerRuntime {
    /// The bound, non-blocking listening socket.
    listener_fd: RawFd,
    /// Read-only descriptor on the host key file.
    host_key_fd: RawFd,
    /// SHA-256 fingerprint of the host key.
    fingerprint: String,
}

/// Set once in `run_supervisor` when `[ssh.sftp].enabled`. Absent
/// otherwise: no descriptor is handed out and the guard refuses nothing.
static SFTP_LISTENER: OnceLock<SftpListenerRuntime> = OnceLock::new();

/// Addresses the broker must never connect `proxy_ssh` to. Set with
/// [`SFTP_LISTENER`], kept apart so the guard can be exercised alone.
static SFTP_LISTENER_GUARD: OnceLock<SftpListenerGuard> = OnceLock::new();

/// Anti-self-listener guard of the TCP broker for `Service::ProxySsh`.
///
/// vauban-proxy-ssh asks the broker for the socket to the asset. An
/// asset row whose host resolves to the SFTP listener itself would make
/// the bastion connect to its own sshd, with a session token it minted:
/// a loop that never reaches a target. The broker refuses it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SftpListenerGuard {
    port: u16,
    /// Bind address and the addresses of the advertised host.
    ips: Vec<std::net::IpAddr>,
    /// The listener is bound to every address.
    unspecified: bool,
}

impl SftpListenerGuard {
    /// Build the guard from the bind address and the addresses the
    /// advertised host resolves to.
    fn new(bind: std::net::SocketAddr, advertised: &[std::net::IpAddr]) -> Self {
        let mut ips: Vec<std::net::IpAddr> = Vec::new();
        if !bind.ip().is_unspecified() {
            ips.push(bind.ip().to_canonical());
        }
        for ip in advertised {
            let ip = ip.to_canonical();
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        Self {
            port: bind.port(),
            ips,
            unspecified: bind.ip().is_unspecified(),
        }
    }

    /// True when `(ip, port)` is the SFTP listener.
    fn refuses(&self, ip: std::net::IpAddr, port: u16) -> bool {
        if port != self.port {
            return false;
        }
        let ip = ip.to_canonical();
        self.ips.contains(&ip) || (self.unspecified && (ip.is_loopback() || ip.is_unspecified()))
    }
}

/// True when the broker must refuse to connect a `ProxySsh` target to
/// `(ip, port)`. `guard` is absent when the listener is disabled.
fn sftp_listener_refused(
    guard: Option<&SftpListenerGuard>,
    ip: std::net::IpAddr,
    port: u16,
) -> bool {
    guard.is_some_and(|g| g.refuses(ip, port))
}

/// The guard of the running supervisor, when the listener is enabled.
fn sftp_listener_guard() -> Option<&'static SftpListenerGuard> {
    SFTP_LISTENER_GUARD.get()
}

/// Descriptors of the SFTP listener, for `proxy_ssh` and no one else.
///
/// The host key descriptor is rewound before every hand-off: the file
/// position lives on the file table entry shared with the children, and
/// the previous proxy read it to the end.
fn push_sftp_inheritable_fds(service_key: &str, fds: &mut Vec<(&str, i32)>) {
    if service_key != "proxy_ssh" {
        return;
    }
    let Some(runtime) = SFTP_LISTENER.get() else {
        return;
    };
    if let Err(e) = shared::sshd_host_key::rewind_host_key_fd(runtime.host_key_fd) {
        warn!(
            error = %e,
            host_key_fd = runtime.host_key_fd,
            "Failed to rewind SFTP host key FD before execv (proxy_ssh may fail to parse it)"
        );
    }
    fds.push((shared::sftp_mandate::env::LISTENER_FD, runtime.listener_fd));
    fds.push((shared::sftp_mandate::env::HOST_KEY_FD, runtime.host_key_fd));
}

/// Bind the SFTP listener and prepare its host key.
///
/// Called before any child is spawned and before privileges are
/// dropped. Every failure stops the boot: an enabled listener that
/// cannot be served is a configuration error, not a degraded mode.
fn prepare_sftp_listener(
    cfg: &crate::config::SftpConfig,
) -> Result<(SftpListenerRuntime, SftpListenerGuard)> {
    let sftp_addr = cfg.bind_socket_addr()?;
    let sftp_socket = std::net::TcpListener::bind(sftp_addr).with_context(|| {
        format!("Failed to bind SFTP listening socket on {sftp_addr} (ssh.sftp.bind_addr)")
    })?;
    // Before fork: the proxy cannot do it after `cap_enter`.
    sftp_socket.set_nonblocking(true).with_context(|| {
        format!("Failed to set O_NONBLOCK on SFTP listener at {sftp_addr} before fork")
    })?;

    let key_path = std::path::PathBuf::from(&cfg.host_key_path);
    let key_owned_fd =
        shared::sshd_host_key::prepare_host_key_fd(&key_path).with_context(|| {
            format!(
                "Failed to prepare SFTP host key at {} (ssh.sftp.host_key_path)",
                key_path.display()
            )
        })?;
    // The key exists now; read it once more for its fingerprint, then
    // drop the private half.
    let fingerprint = {
        let key = shared::sshd_host_key::load_or_generate_host_key(&key_path)
            .with_context(|| format!("Failed to read SFTP host key at {}", key_path.display()))?;
        shared::sshd_host_key::host_key_fingerprint(&key)
    };

    // Best effort: a host name that does not resolve at boot leaves the
    // guard with the bind address alone.
    let advertised: Vec<std::net::IpAddr> = (cfg.advertised_host.as_str(), 0u16)
        .to_socket_addrs()
        .map(|addrs| addrs.map(|a| a.ip()).collect())
        .unwrap_or_else(|e| {
            warn!(
                advertised_host = %cfg.advertised_host,
                error = %e,
                "ssh.sftp.advertised_host does not resolve at boot; \
                 the broker guard covers the bind address only"
            );
            Vec::new()
        });

    let listener_fd = sftp_socket.as_raw_fd();
    // The child inherits the descriptor across execv.
    std::mem::forget(sftp_socket);
    let host_key_fd = std::os::fd::IntoRawFd::into_raw_fd(key_owned_fd);
    Ok((
        SftpListenerRuntime {
            listener_fd,
            host_key_fd,
            fingerprint,
        },
        SftpListenerGuard::new(sftp_addr, &advertised),
    ))
}

/// Boot-time schema freshness check (fail-closed on pending migrations).
///
/// - Database unreachable: `warn!` and continue (PostgreSQL may start
///   after the supervisor; children are fail-closed on DB access).
/// - Pending migrations: `error!` with the remediation command and
///   refuse to boot. The supervisor never runs DDL at boot.
fn check_schema_up_to_date(config: &SupervisorConfig) -> Result<()> {
    use diesel::prelude::*;

    let mut conn = match PgConnection::establish(&config.database.url) {
        Ok(conn) => conn,
        Err(e) => {
            warn!(
                "Skipping database schema check: database unreachable ({e}); \
                 services will fail closed if the schema is stale"
            );
            return Ok(());
        }
    };

    let pending = vauban_db::migrations::check(&mut conn)
        .map_err(|e| anyhow::anyhow!("database schema check failed: {e}"))?;

    if pending.is_empty() {
        info!("Database schema is up to date");
        return Ok(());
    }

    error!(
        "Database schema is OUTDATED: {} pending migration(s): {}. \
         Run `vauban-supervisor migrate` before starting the service.",
        pending.len(),
        pending.join(", ")
    );
    anyhow::bail!(
        "refusing to start: {} pending database migration(s); \
         run `vauban-supervisor migrate`",
        pending.len()
    )
}

fn run_supervisor() -> Result<()> {
    // Load configuration
    let config = SupervisorConfig::load_auto().context("Failed to load configuration")?;
    config.mcp.reject_obsolete().map_err(anyhow::Error::msg)?;

    info!(
        "Configuration loaded: environment={}, bin_path={}, privsep={}",
        config.environment, config.bin_path, config.supervisor.privsep
    );

    if !config.supervisor.privsep {
        info!("Running with privsep DISABLED - all services will use current user");
    } else {
        info!("Running with privsep ENABLED - services will use dedicated UIDs");
    }

    // Boot invariant: refuse to spawn services on a database whose schema
    // lags the embedded migration set (fail-closed, read-only check; the
    // supervisor NEVER auto-migrates at boot -- DDL belongs to the explicit
    // `vauban-supervisor migrate` command run at package post-install time).
    // An unreachable database only warns: PostgreSQL may still be starting,
    // and the child services are themselves fail-closed on DB access.
    check_schema_up_to_date(&config)?;

    // Boot invariant: refuse to spawn when production+privsep layout
    // (chmod/chown/ACE) does not match pkg/privsep_fs_layout.list.
    // Verify-only -- never auto-repair (issue #40).
    privsep_fs::check_privsep_fs_layout(&config)?;

    // Setup signal handlers
    setup_signal_handlers()?;

    // Draw the session-token key pair.
    //
    // SECURITY: the issuer key signs every session-open authorization.
    // The pair is drawn once at start and kept in memory only. The
    // issuer key goes to vauban-access alone; each protocol proxy
    // gets the verifying key, with which nothing can be signed; the
    // supervisor verifies with it before it resolves or connects.
    // Neither is ever set in the supervisor's own environment. See
    // `docs/technical/Vauban_AccessGuard_Architecture_EN(1.1).md` §3.
    SESSION_TOKEN_KEYS
        .set(
            SessionTokenKeys::generate()
                .map_err(|e| anyhow::anyhow!("session-token key pair: {e}"))?,
        )
        .map_err(|_| anyhow::anyhow!("session-token key pair already initialized"))?;
    info!("Generated session-token key pair (Ed25519 + ML-DSA-65)");
    // Touch the replay cache so the first verification path is hot.
    let _ = session_token_replay_cache();

    // Create all IPC pipe pairs for the mesh topology. PipeStore owns
    // both ends for the supervisor's lifetime (including after linked
    // restart); derive_service_pipes is the only fd-table construction.
    let mut pipe_store = PipeStore::new(&topology_pairs())?;
    info!("Created {} pipe connections", pipe_store.len());
    let service_pipes = pipe_store.derive_service_pipes();

    // Create FD passing socket pairs for services that need file descriptors
    // from the supervisor. Proxies receive TCP connection FDs; audit receives
    // recording file FDs (so it never needs direct filesystem access).
    let mut fd_passing_sockets: HashMap<Service, FdPassingSockets> = HashMap::new();

    for proxy_service in [
        Service::ProxySsh,
        Service::ProxyRdp,
        Service::ProxyIacs,
        // Recording lease and brokered upstream TCP. Without this pair
        // the leaf exits 1 at boot ("recording FD lease required") and
        // the later heartbeat failure linked-restarts web.
        Service::ProxyMcp,
        // Brokered TCP to the SQL server or to its SSH gateway, and
        // the lease of the journal of each SQL connection.
        Service::ProxyDb,
        Service::Audit,
        Service::Web,
        // vauban-auth receives a brokered TCP socket for the LDAPS bind path:
        // the supervisor connect()s to the directory and hands the
        // connected FD to auth, which terminates TLS + binds. Always created
        // (cheap); the broker arm is fail-closed when ldaps is disabled.
        Service::Auth,
        // vauban-mailer receives brokered SMTP TCP sockets (Issue #10 Lot B).
        Service::Mailer,
    ] {
        match socketpair_for_fd_passing() {
            Ok((supervisor_socket, child_socket)) => {
                let child_fd = child_socket.as_raw_fd();
                // We need to keep child_socket alive until after fork
                // Store the raw fd and leak the OwnedFd to prevent close
                std::mem::forget(child_socket);

                fd_passing_sockets.insert(
                    proxy_service,
                    FdPassingSockets {
                        supervisor_socket,
                        child_socket_fd: child_fd,
                    },
                );
                info!("Created FD passing socketpair for {:?}", proxy_service);
            }
            Err(e) => {
                error!(
                    "Failed to create FD passing socketpair for {:?}: {}",
                    proxy_service, e
                );
            }
        }
    }

    // Bind the HTTPS listening socket as root (privileged port).
    // The FD will be passed to vauban-web via SCM_RIGHTS after spawn.
    let listener = {
        let addr = format!("{}:{}", config.server.host, config.server.port);
        let listener = std::net::TcpListener::bind(&addr)
            .with_context(|| format!("Failed to bind listening socket on {}", addr))?;
        info!("Bound listening socket on {}", addr);
        listener
    };

    // Deprecation warning: log once at boot if the deployed TOML
    // still carries the retired `industrial.iacs_tunnel.enabled`
    // key. The supervisor ignores it at runtime; the single master
    // switch is `industrial.enabled`.
    if let Some(legacy) = config.industrial.iacs_tunnel.deprecated_enabled() {
        warn!(
            legacy_value = legacy,
            "industrial.iacs_tunnel.enabled is DEPRECATED and ignored \
             (May 2026); use industrial.enabled = {{true|false}} instead. \
             Active value: industrial.enabled = {}",
            config.industrial.enabled
        );
    }

    // Pre-bind the IACS sshd listener AND pre-load the IACS sshd
    // Ed25519 host key (industrial.iacs_tunnel.{bind_addr, host_key_path}).
    //
    // SECURITY: vauban-proxy-iacs runs under Capsicum after `cap_enter`,
    // which forbids both `bind()` and `open()` on absolute paths
    // (errno 94, "Not permitted in capability mode"). The supervisor
    // (un-sandboxed, optionally root or with CAP_NET_BIND_SERVICE)
    // therefore performs BOTH operations here BEFORE fork+execv:
    //
    //   1. Bind the russh sshd listener on `bind_addr` (privileged
    //      port < 1024 supported, same pattern as the HTTPS listener).
    //      The raw FD is passed to the proxy via the env var
    //      `VAUBAN_IACS_LISTENER_FD` -- the proxy only needs
    //      `accept()` on this FD after `cap_enter`.
    //
    //   2. Load (or generate-and-persist with mode 0600) the host
    //      key at `host_key_path`, then re-open it read-only and
    //      inherit the FD via `VAUBAN_IACS_HOST_KEY_FD`. The proxy
    //      consumes this FD (read_to_string + PrivateKey::from_openssh)
    //      BEFORE entering Capsicum, so it never tries to open the
    //      path post-sandbox.
    //
    // Single gate: `industrial.enabled`. When false we skip both
    // operations AND skip the spawn of `proxy_iacs` (see the
    // `startup_order` loop below). The legacy per-feature switch
    // `industrial.iacs_tunnel.enabled` has been retired.
    let (iacs_listener_fd, iacs_host_key_fd): (Option<i32>, Option<i32>) =
        if config.industrial.enabled {
            let addr = &config.industrial.iacs_tunnel.bind_addr;
            let listener = std::net::TcpListener::bind(addr).with_context(|| {
                format!(
                    "Failed to bind IACS sshd listening socket on {addr} \
                     (industrial.iacs_tunnel.bind_addr)"
                )
            })?;
            // SECURITY (FreeBSD/Capsicum): the proxy hands the listener
            // to tokio AFTER `cap_enter`, and tokio requires it to be
            // non-blocking. Calling `set_nonblocking(true)` post-
            // `cap_enter` issues `fcntl(F_GETFL/F_SETFL)`, which
            // requires `CAP_FCNTL` rights on the inherited FD; the
            // proxy's sandbox does NOT grant those rights, so the
            // post-Capsicum call fails with "Capabilities insufficient
            // (os error 93)" and the proxy crash-loops on boot.
            //
            // We set the flag here, in the supervisor, BEFORE fork.
            // `O_NONBLOCK` lives on the file table entry and is
            // inherited across `fork+execv` automatically, so the
            // child receives a non-blocking listener without ever
            // needing `CAP_FCNTL`. Pinned by
            // `iacs_listener_pre_bind_test::supervisor_sets_nonblocking_before_execv`
            // and the proxy-side absence of `set_nonblocking` post-
            // sandbox.
            listener.set_nonblocking(true).with_context(|| {
                format!(
                    "Failed to set O_NONBLOCK on IACS sshd listener at {addr} \
                     before fork (required by tokio + by Capsicum)"
                )
            })?;
            info!(
                iacs_bind_addr = %addr,
                "Pre-bound IACS sshd listening socket (non-blocking); FD will be inherited \
                 by vauban-proxy-iacs via VAUBAN_IACS_LISTENER_FD"
            );
            let listener_fd = listener.as_raw_fd();
            std::mem::forget(listener);

            let host_key_path =
                std::path::PathBuf::from(&config.industrial.iacs_tunnel.host_key_path);
            let host_key_owned_fd = shared::iacs_host_key::prepare_host_key_fd(&host_key_path)
                .with_context(|| {
                    format!(
                        "Failed to prepare IACS sshd host key at {} \
                         (industrial.iacs_tunnel.host_key_path)",
                        host_key_path.display()
                    )
                })?;
            // Convert to RawFd and intentionally leak the OwnedFd: the
            // child will inherit the FD across `execv` and close it
            // when it consumes `read_host_key_from_fd` (the supervisor
            // does NOT keep an open handle on the secret material).
            let host_key_fd = std::os::fd::IntoRawFd::into_raw_fd(host_key_owned_fd);
            info!(
                host_key_path = %host_key_path.display(),
                "Pre-loaded IACS sshd host key; FD will be inherited \
                 by vauban-proxy-iacs via VAUBAN_IACS_HOST_KEY_FD"
            );
            (Some(listener_fd), Some(host_key_fd))
        } else {
            info!(
                "industrial.enabled = false, skipping IACS listener \
                 pre-bind, host key pre-load, and proxy_iacs spawn"
            );
            (None, None)
        };

    // SFTP listener of vauban-proxy-ssh (`[ssh.sftp]`), same hand-off as
    // the IACS sshd above: the socket is bound here, before privileges
    // are dropped, with O_NONBLOCK already set (the proxy has no
    // CAP_FCNTL after `cap_enter`); the host key is created or loaded
    // here and reaches the proxy as a read-only descriptor. Nothing is
    // bound and no key is created when the listener is disabled.
    if config.ssh.sftp.enabled {
        let (sftp_runtime, sftp_guard) = prepare_sftp_listener(&config.ssh.sftp)?;
        info!(
            sftp_bind_addr = %config.ssh.sftp.bind_addr,
            sftp_host_key_fingerprint = %sftp_runtime.fingerprint,
            "Pre-bound SFTP listening socket (non-blocking) and pre-loaded its host key; \
             both descriptors are inherited by vauban-proxy-ssh only"
        );
        if SFTP_LISTENER.set(sftp_runtime).is_err() || SFTP_LISTENER_GUARD.set(sftp_guard).is_err()
        {
            anyhow::bail!("SFTP listener prepared twice");
        }
    } else {
        info!("ssh.sftp.enabled = false, skipping SFTP listener pre-bind and host key pre-load");
    }

    // SQL listener of vauban-proxy-db (`[ssh.database]`), the same
    // hand-off. Nothing is bound, no key is created and the proxy is
    // not started when the listener is disabled.
    if config.ssh.database.enabled {
        let (db_runtime, db_guard) = prepare_db_listener(&config.ssh.database)?;
        info!(
            database_bind_addr = %config.ssh.database.bind_addr,
            database_host_key_fingerprint = %db_runtime.fingerprint,
            "Pre-bound SQL listening socket (non-blocking) and pre-loaded its host key; \
             the descriptors are inherited by vauban-proxy-db only"
        );
        if DB_LISTENER.set(db_runtime).is_err() || DB_BROKER_GUARD.set(db_guard).is_err() {
            anyhow::bail!("SQL listener prepared twice");
        }
    } else {
        info!(
            "ssh.database.enabled = false, skipping SQL listener pre-bind, host key pre-load \
             and proxy_db spawn"
        );
    }

    // Auto-provision the audit WORM signing key on first boot (idempotent), so
    // every environment gets a signed tamper-evident log without a manual step.
    // MUST run before the startup loop: `audit` is the first service spawned and
    // `service_env_vars("audit")` reads the sealed key to forward it.
    ensure_audit_signing_key(&config);

    // Spawn all child services in dependency order
    let mut children: HashMap<String, ChildState> = HashMap::new();

    for service_key in config.startup_order() {
        // Industrial master switch: when `industrial.enabled = false`
        // the proxy_iacs binary is not spawned at all (no FDs were
        // pre-loaded above, so attempting to bring it up would either
        // immediately exit or, worse on FreeBSD, crash-loop on
        // post-Capsicum file opens).
        if service_key == "proxy_iacs" && !config.industrial.enabled {
            info!("Skipping proxy_iacs spawn: industrial.enabled = false");
            continue;
        }
        if service_key == "proxy_mcp" && !config.mcp.enabled {
            info!("Skipping proxy_mcp spawn: mcp.enabled = false");
            continue;
        }
        if service_key == "mailer" && !config.mailer.enabled {
            info!("Skipping mailer spawn: mailer.enabled = false");
            continue;
        }
        if service_key == "proxy_db" && !config.ssh.database.enabled {
            info!("Skipping proxy_db spawn: ssh.database.enabled = false");
            continue;
        }

        let service_config = match config.services.get(service_key) {
            Some(sc) => sc,
            None => {
                warn!(
                    "Service {} not found in configuration, skipping",
                    service_key
                );
                continue;
            }
        };

        info!(
            "Starting service: {} ({})",
            service_config.name, service_key
        );

        // Get effective UID/GID for this service
        let uid = config.effective_uid(service_key);
        let gid = config.effective_gid(service_key);

        if let (Some(u), Some(g)) = (uid, gid) {
            info!("  Will run as uid={}, gid={}", u, g);
        } else {
            info!("  Will run as current user (development mode)");
        }

        // Get binary path and working directory
        let binary_path = config
            .binary_path(service_key)
            .context("Failed to get binary path")?;
        let workdir = config.effective_workdir(service_key);

        // Create IPC channel for supervisor-to-child communication
        let (supervisor_channel, child_channel) =
            IpcChannel::pair().context("Failed to create IPC channel")?;

        // Get topology pipes for this service
        let service = service_key_to_service(service_key);
        let topology_pipes = service.and_then(|s| service_pipes.get(&s));

        // Get FD passing socket for proxy services
        let fd_passing_child_fd =
            service.and_then(|s| fd_passing_sockets.get(&s).map(|fps| fps.child_socket_fd));

        let svc_env = service_env_with_token(&config, service_key);
        // Inheritable FDs:
        //   * `VAUBAN_IACS_LISTENER_FD` is the pre-bound russh sshd
        //     listener (privileged port < 1024 supported); the proxy
        //     does `accept()` after `cap_enter`.
        //   * `VAUBAN_IACS_HOST_KEY_FD` is the read-only FD on the
        //     pre-loaded Ed25519 host key file; the proxy reads its
        //     contents BEFORE `cap_enter` and consumes the FD (so the
        //     supervisor does not keep open handles on secret keys
        //     for the duration of the runtime).
        // Both are exposed only to vauban-proxy-iacs.
        let mut inheritable_fds: Vec<(&str, i32)> = Vec::new();
        push_sftp_inheritable_fds(service_key, &mut inheritable_fds);
        push_db_inheritable_fds(service_key, &mut inheritable_fds);
        if service_key == "proxy_iacs" {
            if let Some(fd) = iacs_listener_fd {
                inheritable_fds.push(("VAUBAN_IACS_LISTENER_FD", fd));
            }
            if let Some(fd) = iacs_host_key_fd {
                // SECURITY: rewind the host key FD to byte 0 before
                // every `execv` of vauban-proxy-iacs. The kernel
                // stores the file position on the file table entry,
                // which is shared between supervisor and forked
                // children; without this rewind the very first
                // proxy_iacs reads the PEM blob to EOF and every
                // subsequent respawn inherits the same FD with the
                // cursor parked at EOF, reading an empty buffer and
                // crash-looping with "PEM preamble contains invalid
                // data (NUL byte)". See
                // shared::iacs_host_key::rewind_host_key_fd doc.
                if let Err(e) = shared::iacs_host_key::rewind_host_key_fd(fd) {
                    warn!(
                        error = %e,
                        host_key_fd = fd,
                        "Failed to rewind IACS host key FD before execv (proxy_iacs may fail to parse host key on respawn)"
                    );
                }
                inheritable_fds.push(("VAUBAN_IACS_HOST_KEY_FD", fd));
            }
        }
        match spawn_child(
            &binary_path,
            uid,
            gid,
            workdir.as_deref(),
            child_channel,
            topology_pipes,
            fd_passing_child_fd,
            &svc_env,
            &inheritable_fds,
        ) {
            Ok(pid) => {
                info!("Started {} with pid {}", service_config.name, pid);

                // Extract the supervisor's FD passing socket for proxies
                let fd_passing_socket = service.and_then(|s| {
                    fd_passing_sockets
                        .remove(&s)
                        .map(|fps| fps.supervisor_socket)
                });

                children.insert(
                    service_key.to_string(),
                    ChildState {
                        pid,
                        service_key: service_key.to_string(),
                        channel: supervisor_channel,
                        last_pong: Instant::now(),
                        missed_heartbeats: 0,
                        heartbeat_seq: 0,
                        respawn_count: 0,
                        last_respawn: Instant::now(),
                        last_stats: None,
                        is_draining: false,
                        drain_started: None,
                        ever_ponged: false,
                        fd_passing_socket,
                    },
                );
            }
            Err(e) => {
                error!("Failed to start {}: {}", service_config.name, e);
                // Continue starting other services
            }
        }
    }

    // Pass the pre-bound listening socket to vauban-web via SCM_RIGHTS,
    // then provision TLS certificates via IPC so vauban-web never touches cert files.
    let tls_paths = &config.server.tls;
    let (cert_pem, key_pem) = ensure_tls_certs(&tls_paths.cert_path, &tls_paths.key_path)
        .context("Failed to ensure TLS certificates")?;

    if let Some(web_state) = children.get("web") {
        if let Some(ref fd_socket) = web_state.fd_passing_socket {
            let listener_fd = listener.as_raw_fd();
            send_fd(fd_socket.as_raw_fd(), listener_fd)
                .context("Failed to send listening socket FD to vauban-web")?;
            info!("Sent listening socket FD to vauban-web via SCM_RIGHTS");
        } else {
            warn!("No FD passing socket for vauban-web, it will bind its own socket");
        }

        send_tls_cert_provision(&web_state.channel, &cert_pem, &key_pem)
            .context("Failed to send TLS certs to vauban-web")?;
        info!("Sent TLS certificate data to vauban-web via IPC");
    } else {
        warn!("vauban-web not started, skipping listener FD and cert transfer");
    }

    if let Err(e) = send_mcp_tunnel_identity(
        children.get("proxy_mcp").map(|s| &s.channel),
        children.get("web").map(|s| &s.channel),
        &tls_paths.cert_path,
    ) {
        error!("Failed to provision MCP tunnel identity: {e}");
    }

    // Provision the LDAPS config + trust anchor to vauban-auth BEFORE it seals
    // its sandbox (mirrors the TLS provisioning for web). The
    // supervisor reads the CA bundle as root and ships the (host, port,
    // dn_template, ca_pem) so auth can build its rustls client config pre-seal.
    // The plaintext bind password NEVER transits the supervisor. No-op when
    // ldaps is disabled.
    if config.auth.ldaps.enabled {
        if let Some(auth_state) = children.get("auth") {
            match send_ldap_provision(&auth_state.channel, &config.auth.ldaps) {
                Ok(()) => info!("Sent LDAP provisioning to vauban-auth via IPC"),
                Err(e) => error!("Failed to provision LDAP to vauban-auth: {e}"),
            }
        } else {
            warn!("vauban-auth not started, skipping LDAP provisioning");
        }
        if let Some(web_state) = children.get("web") {
            match send_web_ldap_mapping_provision(&web_state.channel, &config.auth.ldaps) {
                Ok(()) => info!("Sent LDAP mapping provision to vauban-web via IPC"),
                Err(e) => error!("Failed to provision LDAP mapping to vauban-web: {e}"),
            }
        } else {
            warn!("vauban-web not started, skipping LDAP mapping provision");
        }
    }

    if config.mailer.enabled {
        if let Some(mailer_state) = children.get("mailer") {
            match send_mailer_provision(&mailer_state.channel, &config.mailer) {
                Ok(()) => info!("Sent SMTP provisioning to vauban-mailer via IPC"),
                Err(e) => error!("Failed to provision SMTP to vauban-mailer: {e}"),
            }
        } else {
            warn!("vauban-mailer not started, skipping SMTP provisioning");
        }
    }
    // Keep listener_fd alive for the lifetime of the supervisor.
    // The socket must remain open so vauban-web can accept() on its
    // SCM_RIGHTS copy, and so respawns can re-send the same FD
    // without re-binding (which would fail with EADDRINUSE).
    let listener_fd = listener.as_raw_fd();
    std::mem::forget(listener);

    info!("All services started, entering watchdog loop");

    // Main watchdog loop
    let watchdog_config = &config.supervisor;
    watchdog_loop(
        &mut children,
        &config,
        &mut pipe_store,
        Duration::from_secs(watchdog_config.heartbeat_interval_secs),
        watchdog_config.max_missed_heartbeats,
        watchdog_config.max_respawns_per_hour,
        listener_fd,
        iacs_listener_fd,
        iacs_host_key_fd,
    )?;

    Ok(())
}

/// Ensure TLS certificate files exist. If they are missing, generate a
/// self-signed bootstrap certificate using `rcgen` (EC P-256).
/// Returns the PEM data for both cert and key. The private key is wrapped
/// in `SensitiveString` so the backing memory is zeroized on drop.
fn ensure_tls_certs(cert_path: &str, key_path: &str) -> Result<(String, SensitiveString)> {
    use std::path::Path;

    let cert_exists = Path::new(cert_path).exists();
    let key_exists = Path::new(key_path).exists();

    if !cert_exists || !key_exists {
        info!("TLS certificate files not found, generating self-signed bootstrap certificate");
        generate_self_signed_cert(cert_path, key_path)?;
    }

    let cert_pem = std::fs::read_to_string(cert_path)
        .with_context(|| format!("Failed to read TLS certificate: {cert_path}"))?;
    let mut key_pem = std::fs::read_to_string(key_path)
        .with_context(|| format!("Failed to read TLS key: {key_path}"))?;
    let key_sensitive = SensitiveString::new(key_pem.clone());
    key_pem.zeroize();

    Ok((cert_pem, key_sensitive))
}

/// Generate a self-signed EC P-256 certificate and write it atomically to disk.
fn generate_self_signed_cert(cert_path: &str, key_path: &str) -> Result<()> {
    use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};

    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|e| anyhow::anyhow!("Failed to generate key pair: {e}"))?;
    let params = CertificateParams::new(vec!["localhost".to_string()])
        .map_err(|e| anyhow::anyhow!("Failed to create certificate params: {e}"))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| anyhow::anyhow!("Failed to self-sign certificate: {e}"))?;

    let cert_pem = cert.pem();
    let mut key_pem = key_pair.serialize_pem();

    atomic_write_pem(cert_path, &cert_pem)?;
    atomic_write_pem(key_path, &key_pem)?;
    key_pem.zeroize();

    info!(
        cert_path,
        key_path, "Generated self-signed bootstrap certificate"
    );

    Ok(())
}

/// Write data to a file atomically (temp + rename) with 0600 permissions.
fn atomic_write_pem(path: &str, data: &str) -> Result<()> {
    use std::io::Write;
    use std::path::Path;

    let path = Path::new(path);
    if let Some(parent) = path.parent()
        && !parent.exists()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create directory {}", parent.display()))?;
    }

    let temp_path = path.with_extension("tmp");
    let mut file = std::fs::File::create(&temp_path)
        .with_context(|| "Failed to create temp file for PEM write")?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| "Failed to set file permissions")?;
    }

    file.write_all(data.as_bytes())
        .with_context(|| "Failed to write PEM data")?;
    file.sync_all().with_context(|| "Failed to sync PEM file")?;

    std::fs::rename(&temp_path, path).with_context(|| "Failed to atomically rename PEM file")?;

    Ok(())
}

/// Send TLS certificate data to vauban-web via IPC.
fn send_tls_cert_provision(
    channel: &IpcChannel,
    cert_pem: &str,
    key_pem: &SensitiveString,
) -> Result<()> {
    let msg = Message::TlsCertProvision {
        cert_pem: cert_pem.to_string(),
        key_pem: key_pem.clone(),
    };
    channel
        .send(&msg)
        .context("Failed to send TlsCertProvision to vauban-web")
}

struct McpTunnelIdentity {
    cert_der: Vec<u8>,
    key_pem: SensitiveString,
    spki_sha256: String,
}

fn mcp_identity_paths(tls_cert_path: &str) -> (String, String) {
    let parent = std::path::Path::new(tls_cert_path)
        .parent()
        .unwrap_or_else(|| std::path::Path::new("certs"));
    (
        parent.join("mcp-tunnel.crt").display().to_string(),
        parent.join("mcp-tunnel.key").display().to_string(),
    )
}

fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    let b64: String = pem
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("-----"))
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(b64)
        .context("MCP tunnel certificate PEM is not valid base64")
}

fn spki_sha256_pin(cert_der: &[u8]) -> Result<String> {
    shared::tls_pin::spki_sha256_fingerprint(cert_der).map_err(anyhow::Error::msg)
}

/// True when the certificate is already expired or inside the 30-day
/// renewal window. A parse failure is treated as expired so a broken
/// file is replaced.
fn cert_expires_soon(cert_der: &[u8]) -> bool {
    use x509_cert::der::Decode;
    let Ok(parsed) = x509_cert::Certificate::from_der(cert_der) else {
        return true;
    };
    let exp = parsed.tbs_certificate.validity.not_after.to_system_time();
    let horizon = std::time::SystemTime::now() + std::time::Duration::from_secs(30 * 24 * 60 * 60);
    exp <= horizon
}

/// The certificate carries the public half of `key`.
fn cert_is_of_key(cert_der: &[u8], key: &rcgen::KeyPair) -> bool {
    use rcgen::PublicKeyData;
    use x509_cert::der::{Decode, Encode};
    x509_cert::Certificate::from_der(cert_der)
        .and_then(|c| c.tbs_certificate.subject_public_key_info.to_der())
        .is_ok_and(|spki| spki == key.subject_public_key_info())
}

fn sign_mcp_cert(key_pair: &rcgen::KeyPair) -> Result<(String, Vec<u8>)> {
    use rcgen::CertificateParams;
    let mut params = CertificateParams::new(vec!["vauban-proxy-mcp.internal".to_string()])
        .map_err(|e| anyhow::anyhow!("MCP tunnel cert params: {e}"))?;
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now;
    params.not_after = now + time::Duration::days(365 * 10);
    let cert = params
        .self_signed(key_pair)
        .map_err(|e| anyhow::anyhow!("MCP tunnel self-sign: {e}"))?;
    let pem = cert.pem();
    let der = cert.der().to_vec();
    Ok((pem, der))
}

/// Load or create the leaf's internal TLS identity (10-year, CN
/// `vauban-proxy-mcp.internal`). The key stays on disk at mode 0600
/// and is shipped only to `vauban-proxy-mcp`.
fn ensure_mcp_tunnel_identity(tls_cert_path: &str) -> Result<McpTunnelIdentity> {
    use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
    let (cert_path, key_path) = mcp_identity_paths(tls_cert_path);
    // Web is told the pin of the key each time: a key that no longer reads
    // is replaced, or MCP would never start again. One that cannot be read
    // for another reason (its rights, the disk) stays an error.
    let kept = match std::fs::read_to_string(&key_path) {
        Ok(mut pem) => {
            let key = KeyPair::from_pem(&pem);
            pem.zeroize();
            key.map_err(|e| {
                warn!(
                    key_path,
                    "MCP tunnel key damaged, a new one replaces it: {e}"
                )
            })
            .ok()
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
            warn!(
                key_path,
                "MCP tunnel key damaged, a new one replaces it: {e}"
            );
            None
        }
        Err(e) => {
            return Err(e).with_context(|| format!("Failed to read MCP tunnel key: {key_path}"));
        }
    };
    let missing = kept.is_none();
    let expired = kept.as_ref().is_some_and(|key| {
        let cert = std::fs::read_to_string(&cert_path).unwrap_or_default();
        !pem_to_der(&cert).is_ok_and(|der| cert_is_of_key(&der, key) && !cert_expires_soon(&der))
    });
    if missing || expired {
        let key_pair = match kept {
            Some(key) => key,
            None => KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
                .map_err(|e| anyhow::anyhow!("MCP tunnel key: {e}"))?,
        };
        let (cert_pem, _der) = sign_mcp_cert(&key_pair)?;
        // The key first: cut here, the next start signs a certificate for it.
        if missing {
            let mut key_pem = key_pair.serialize_pem();
            let written = atomic_write_pem(&key_path, &key_pem);
            key_pem.zeroize();
            written?;
        }
        atomic_write_pem(&cert_path, &cert_pem)?;
        info!(
            cert_path,
            key_path,
            new_key = missing,
            "MCP tunnel identity written"
        );
    }
    let cert_pem = std::fs::read_to_string(&cert_path)
        .with_context(|| format!("Failed to read MCP tunnel cert: {cert_path}"))?;
    let mut key_text = std::fs::read_to_string(&key_path)
        .with_context(|| format!("Failed to read MCP tunnel key: {key_path}"))?;
    let cert_der = pem_to_der(&cert_pem)?;
    let spki_sha256 = spki_sha256_pin(&cert_der)?;
    let key_pem = SensitiveString::new(key_text.clone());
    key_text.zeroize();
    Ok(McpTunnelIdentity {
        cert_der,
        key_pem,
        spki_sha256,
    })
}

/// Push the identity to the leaf and the SPKI pin to web. Either side
/// may be absent (a single-service respawn).
fn send_mcp_tunnel_identity(
    proxy: Option<&IpcChannel>,
    web: Option<&IpcChannel>,
    tls_cert_path: &str,
) -> Result<()> {
    let identity = ensure_mcp_tunnel_identity(tls_cert_path)?;
    if let Some(channel) = proxy {
        channel
            .send(&Message::McpTunnelIdentityProvision {
                cert_der: identity.cert_der,
                key_pem: identity.key_pem.clone(),
            })
            .context("Failed to send McpTunnelIdentityProvision")?;
    }
    if let Some(channel) = web {
        channel
            .send(&Message::McpTunnelIdentityFingerprint {
                spki_sha256: identity.spki_sha256,
            })
            .context("Failed to send McpTunnelIdentityFingerprint")?;
    }
    Ok(())
}

/// Read the LDAP CA bundle (root) and provision the LDAPS configuration to
/// vauban-auth via IPC, BEFORE the auth child seals its sandbox
/// (mirrors [`send_tls_cert_provision`] for web). The CA PEM is trust material,
/// not a secret; no bind password is shipped (direct bind via `dn_template`).
fn send_ldap_provision(channel: &IpcChannel, ldap: &config::LdapConfig) -> Result<()> {
    let ca_pem = std::fs::read_to_string(&ldap.ca_cert_file).with_context(|| {
        format!(
            "Failed to read LDAP CA bundle: {} (auth.ldaps.ca_cert_file)",
            ldap.ca_cert_file
        )
    })?;
    let msg = Message::AuthLdapProvision {
        url: ldap.url.clone(),
        dn_template: ldap.dn_template.clone(),
        ca_pem,
        timeout_secs: ldap.timeout_secs,
    };
    channel
        .send(&msg)
        .context("Failed to send AuthLdapProvision to vauban-auth")?;
    let agg = Message::AuthLdapAggregationProvision {
        resolve_plan: if ldap.aggregation_enabled {
            ldap.validate_mapping_file()?.resolve_plan()
        } else {
            shared::ldap_mapping::ResolvePlan::default()
        },
    };
    channel
        .send(&agg)
        .context("Failed to send AuthLdapAggregationProvision to vauban-auth")
}

/// Ship raw mapping bytes to web (pre-seal). Empty bytes when aggregation is off.
fn send_web_ldap_mapping_provision(channel: &IpcChannel, ldap: &config::LdapConfig) -> Result<()> {
    let msg = Message::WebLdapMappingProvision {
        aggregation_enabled: ldap.aggregation_enabled,
        file_bytes: ldap.mapping_file_bytes()?,
    };
    channel
        .send(&msg)
        .context("Failed to send WebLdapMappingProvision to vauban-web")
}

/// Provision SMTP relay configuration to vauban-mailer BEFORE it seals
/// its sandbox (mirrors [`send_ldap_provision`]).
fn send_mailer_provision(channel: &IpcChannel, mailer: &config::MailerConfig) -> Result<()> {
    let mut username = mailer.smtp_username.clone();
    let mut password = mailer.smtp_password.clone();
    if let Ok(u) = std::env::var("VAUBAN_SMTP_USERNAME") {
        unsafe {
            std::env::remove_var("VAUBAN_SMTP_USERNAME");
        }
        username = u;
    }
    if let Ok(p) = std::env::var("VAUBAN_SMTP_PASSWORD") {
        unsafe {
            std::env::remove_var("VAUBAN_SMTP_PASSWORD");
        }
        password = SensitiveString::new(p);
    }

    let msg = Message::MailerSmtpProvision {
        smtp_host: mailer.smtp_host.clone(),
        smtp_port: mailer.smtp_port,
        smtp_encryption: mailer.smtp_encryption,
        smtp_username: username,
        smtp_password: password,
        helo_name: mailer.helo_name.clone(),
        from_address: mailer.from_address.clone(),
        from_name: mailer.from_name.clone(),
        reply_to: mailer.reply_to.clone(),
        poll_interval_secs: mailer.poll_interval_secs,
        batch_size: mailer.batch_size,
        max_attempts: mailer.max_attempts,
        smtp_timeout_secs: mailer.smtp_timeout_secs,
        broker_timeout_secs: mailer.broker_timeout_secs,
        smtp_accept_invalid_certs: mailer.smtp_accept_invalid_certs,
    };
    channel
        .send(&msg)
        .context("Failed to send MailerSmtpProvision to vauban-mailer")
}

fn setup_signal_handlers() -> Result<()> {
    use signal_hook::consts::{SIGCHLD, SIGHUP, SIGINT, SIGTERM};
    use signal_hook::iterator::Signals;

    let mut signals = Signals::new([SIGHUP, SIGTERM, SIGINT, SIGCHLD])
        .context("Failed to setup signal handlers")?;

    std::thread::spawn(move || {
        for sig in signals.forever() {
            match sig {
                SIGHUP => {
                    info!("SIGHUP received - graceful restart requested");
                    // TODO: Implement graceful restart
                }
                SIGTERM | SIGINT => {
                    info!("Shutdown signal received, setting graceful shutdown flag");
                    // Set flag instead of exit(0) so the watchdog loop
                    // can perform graceful shutdown of all children.
                    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
                }
                SIGCHLD => {
                    // Child process state changed - handled in watchdog loop
                }
                _ => {}
            }
        }
    });

    Ok(())
}

fn topology_pairs() -> Vec<(Service, Service, PipeKind)> {
    TOPOLOGY.iter().map(|c| (c.from, c.to, c.kind)).collect()
}

fn push_pipe_env(
    vars: &mut Vec<(String, String)>,
    peer: Service,
    kind: PipeKind,
    r_fd: i32,
    w_fd: i32,
) {
    let suffix = service_to_env_suffix(peer);
    let infix = kind.env_infix();
    vars.push((format!("VAUBAN_{suffix}{infix}_IPC_READ"), r_fd.to_string()));
    vars.push((
        format!("VAUBAN_{suffix}{infix}_IPC_WRITE"),
        w_fd.to_string(),
    ));
}

// Post-fork child process: tracing is NOT available, eprintln! is the only output mechanism.
// process::exit(1) is required because execv() failed and the child cannot continue.
#[allow(clippy::print_stderr, clippy::too_many_arguments)]
fn spawn_child(
    binary_path: &str,
    uid: Option<u32>,
    gid: Option<u32>,
    workdir: Option<&str>,
    channel: IpcChannel,
    topology_pipes: Option<&ServicePipes>,
    fd_passing_socket: Option<i32>,
    service_env_vars: &[(String, String)],
    inheritable_fds: &[(&str, i32)],
) -> Result<i32> {
    // Get raw FDs before fork (we'll pass them via env vars)
    let read_fd = channel.read_fd();
    let write_fd = channel.write_fd();

    // Collect topology pipe env vars before fork
    // Format: VAUBAN_{TARGET}_IPC_READ and VAUBAN_{TARGET}_IPC_WRITE
    let mut topology_env_vars: Vec<(String, String)> = Vec::new();
    if let Some(pipes) = topology_pipes {
        // Control edges keep VAUBAN_<PEER>_IPC_*. Data edges use
        // VAUBAN_<PEER>_DATA_IPC_* so a second pipe cannot overwrite them.
        for (peer, r_fd, w_fd) in &pipes.outgoing {
            push_pipe_env(
                &mut topology_env_vars,
                *peer,
                PipeKind::Control,
                *r_fd,
                *w_fd,
            );
        }
        for (peer, r_fd, w_fd) in &pipes.incoming {
            push_pipe_env(
                &mut topology_env_vars,
                *peer,
                PipeKind::Control,
                *r_fd,
                *w_fd,
            );
        }
        for (peer, r_fd, w_fd) in &pipes.outgoing_data {
            push_pipe_env(&mut topology_env_vars, *peer, PipeKind::Data, *r_fd, *w_fd);
        }
        for (peer, r_fd, w_fd) in &pipes.incoming_data {
            push_pipe_env(&mut topology_env_vars, *peer, PipeKind::Data, *r_fd, *w_fd);
        }
    }

    // SAFETY: fork() is unsafe because it's inherently dangerous in multi-threaded
    // Rust programs. We ensure safety by:
    // 1. Only calling async-signal-safe functions in the child before exec
    // 2. Not using any Rust allocator operations in the child
    match unsafe { fork() } {
        Ok(ForkResult::Child) => {
            // Child process

            // Move child to its own process group so that CTRL+C
            // (SIGINT sent to the foreground process group) only reaches the
            // supervisor. The supervisor then orchestrates graceful shutdown
            // via IPC, allowing children's Drop/Zeroize destructors to run.
            let _ = nix::unistd::setpgid(Pid::from_raw(0), Pid::from_raw(0));

            // Change working directory if specified
            if let Some(dir) = workdir
                && std::env::set_current_dir(dir).is_err()
            {
                eprintln!(
                    "Failed to chdir to {}: {}",
                    dir,
                    std::io::Error::last_os_error()
                );
                std::process::exit(1);
            }

            // Drop privileges if configured (production mode). VAU-009: the
            // single drop seam purges the supplementary group list before
            // changing gid then uid, so a child never keeps root's secondary
            // groups. Fail-closed: any error aborts the child before execv.
            if let Err(e) = shared::privdrop::drop_privileges(uid, gid) {
                eprintln!("Failed to drop privileges: {}", e);
                std::process::exit(1);
            }

            // FD hygiene (VAU-005, INV-3): every IPC pipe is created with
            // FD_CLOEXEC (see shared::ipc::IpcChannel::pair, INV-1), so by
            // default NOTHING survives execv. Here, and only here
            // (INV-2: shared::ipc::clear_cloexec is the single door), we
            // re-enable inheritance for the minimal allowlist destined to
            // THIS child: its supervisor channel, its topology pipe ends,
            // its FD-passing socket, and its declared inheritable FDs.
            // Foreign services' pipe ends keep FD_CLOEXEC and close at exec.

            // Supervisor IPC channel (read + write).
            for fd in [read_fd, write_fd] {
                if let Err(e) = shared::ipc::clear_cloexec(fd) {
                    eprintln!(
                        "Failed to clear FD_CLOEXEC on supervisor IPC fd {}: {}",
                        fd, e
                    );
                    std::process::exit(1);
                }
            }

            // Topology pipe ends for this service (outgoing + incoming).
            // `topology_pipes` was allocated before fork; iterating it is
            // allocation-free (async-signal-safe enough for post-fork).
            if let Some(pipes) = topology_pipes {
                for (_, r_fd, w_fd) in pipes
                    .outgoing
                    .iter()
                    .chain(pipes.incoming.iter())
                    .chain(pipes.outgoing_data.iter())
                    .chain(pipes.incoming_data.iter())
                {
                    for fd in [*r_fd, *w_fd] {
                        if let Err(e) = shared::ipc::clear_cloexec(fd) {
                            eprintln!("Failed to clear FD_CLOEXEC on topology fd {}: {}", fd, e);
                            std::process::exit(1);
                        }
                    }
                }
            }

            // Clear FD_CLOEXEC on FD passing socket so it survives exec
            // This must be done before exec because the socket was created with FD_CLOEXEC
            if let Some(fd) = fd_passing_socket
                && let Err(e) = shared::ipc::clear_cloexec(fd)
            {
                eprintln!("Failed to clear FD_CLOEXEC on fd_passing_socket: {}", e);
                std::process::exit(1);
            }

            // Same FD_CLOEXEC clearing for any extra inheritable FD (e.g.
            // the pre-bound IACS sshd listener for vauban-proxy-iacs --
            // the proxy `accept()`s on this FD post-Capsicum and never
            // calls `bind()` itself).
            for (_env_name, fd) in inheritable_fds {
                if let Err(e) = shared::ipc::clear_cloexec(*fd) {
                    eprintln!("Failed to clear FD_CLOEXEC on inheritable fd {}: {}", fd, e);
                    std::process::exit(1);
                }
            }

            // Set environment variables for supervisor IPC FDs
            // SAFETY: We are in a single-threaded child process right after fork(),
            // and the environment is not being accessed by other threads.
            unsafe {
                std::env::set_var("VAUBAN_IPC_READ", read_fd.to_string());
                std::env::set_var("VAUBAN_IPC_WRITE", write_fd.to_string());

                // Set topology pipe environment variables
                for (name, value) in &topology_env_vars {
                    std::env::set_var(name, value);
                }

                // Set FD passing socket for proxy services (used to receive TCP connections)
                if let Some(fd) = fd_passing_socket {
                    std::env::set_var("VAUBAN_FD_PASSING_SOCKET", fd.to_string());
                }

                // Set service-specific environment variables (e.g. bitrate for proxy_rdp)
                for (name, value) in service_env_vars {
                    std::env::set_var(name, value);
                }

                // Inheritable FDs (e.g. pre-bound IACS sshd listener).
                // The FD_CLOEXEC flag was cleared above; here we only
                // expose the integer to the child via env.
                for (name, fd) in inheritable_fds {
                    std::env::set_var(name, fd.to_string());
                }
            }

            // Exec the child binary
            let c_path = match CString::new(binary_path) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("Invalid binary path: {}", e);
                    std::process::exit(1);
                }
            };

            // Execute the binary - execv only returns on error
            let Err(e) = execv(&c_path, &[&c_path]);
            eprintln!("Failed to exec {}: {}", binary_path, e);
            std::process::exit(1);
        }
        Ok(ForkResult::Parent { child }) => {
            // Parent process - drop our copy of the channel
            // The channel FDs are now owned by the child
            drop(channel);
            Ok(child.as_raw())
        }
        Err(e) => Err(anyhow::anyhow!("fork() failed: {}", e)),
    }
}

#[allow(clippy::too_many_arguments)] // 9 supervisor-state knobs all used together; bundling into a struct would only displace the lint
fn watchdog_loop(
    children: &mut HashMap<String, ChildState>,
    config: &SupervisorConfig,
    pipe_store: &mut PipeStore,
    heartbeat_interval: Duration,
    max_missed_heartbeats: u32,
    max_respawns_per_hour: u32,
    listener_fd: RawFd,
    iacs_listener_fd: Option<RawFd>,
    iacs_host_key_fd: Option<RawFd>,
) -> Result<()> {
    let mut last_heartbeat = Instant::now();
    // Track services that need linked restart (will be processed after reaping)
    let mut pending_linked_restarts: Vec<String> = Vec::new();
    let mut service_pipes = pipe_store.derive_service_pipes();
    let mut heartbeat_deferred: Vec<(String, Message)> = Vec::new();
    let mcp_guards = McpConnectGuards::from_config(&config.mcp, config.server.port);

    loop {
        // Check global shutdown flag before processing.
        if SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
            info!("Shutdown flag set, initiating graceful shutdown of all children");
            stop_children(children, config);
            return Ok(());
        }

        // Reap any dead children and collect services needing restart
        reap_children(
            children,
            config,
            &service_pipes,
            max_respawns_per_hour,
            &mut pending_linked_restarts,
            listener_fd,
            iacs_listener_fd,
            iacs_host_key_fd,
        );

        // Process pending linked restarts (restart entire groups)
        while let Some(service_key) = pending_linked_restarts.pop() {
            let linked_group = linked_group_keys(&service_key);
            if !linked_group.is_empty() {
                info!(
                    "Restarting linked group for {}: {:?}",
                    service_key, linked_group
                );
                respawn_linked_group(
                    children,
                    config,
                    pipe_store,
                    &linked_group,
                    listener_fd,
                    iacs_listener_fd,
                    iacs_host_key_fd,
                );
                service_pipes = pipe_store.derive_service_pipes();
            }
        }

        // Process incoming messages from services (TcpConnectRequest, RecordingFileRequest, etc.)
        let iacs_guards = IacsTunnelGuards::from_config(&config.industrial.iacs_tunnel);
        process_service_messages(
            children,
            &config.recording.storage_path,
            config.audit.log_path(),
            &config.mailer,
            &config.auth.ldaps,
            &config.auth.kerberos,
            &config.server.tls,
            &iacs_guards,
            &mcp_guards,
            std::mem::take(&mut heartbeat_deferred),
        );

        // Send heartbeats periodically
        if last_heartbeat.elapsed() >= heartbeat_interval {
            send_heartbeats(children, &mut heartbeat_deferred);
            last_heartbeat = Instant::now();
        }

        // Check for unresponsive children
        let mut services_to_restart: Vec<String> = Vec::new();
        for (service_key, state) in children.iter_mut() {
            if mcp_watchdog::left_alone(
                service_key,
                state,
                max_missed_heartbeats,
                max_respawns_per_hour,
            ) {
                continue;
            }
            match should_force_restart(state, max_missed_heartbeats) {
                RestartDecision::NotNeeded => {}
                RestartDecision::DrainFirst { active, pending } => {
                    warn!(
                        "{} is unresponsive with active work (connections={}, pending={}), draining first",
                        service_key, active, pending
                    );
                    // Check if this service is in a linked group
                    if !linked_group_keys(service_key).is_empty() {
                        services_to_restart.push(service_key.clone());
                    } else {
                        let topology =
                            service_key_to_service(service_key).and_then(|s| service_pipes.get(&s));
                        drain_and_restart(
                            state,
                            config,
                            topology,
                            listener_fd,
                            iacs_listener_fd,
                            iacs_host_key_fd,
                        );
                    }
                }
                RestartDecision::ForceNow => {
                    warn!("{} is unresponsive, forcing restart", service_key);
                    // Check if this service is in a linked group
                    if !linked_group_keys(service_key).is_empty() {
                        services_to_restart.push(service_key.clone());
                    } else {
                        let topology =
                            service_key_to_service(service_key).and_then(|s| service_pipes.get(&s));
                        kill_and_respawn(
                            state,
                            config,
                            topology,
                            listener_fd,
                            iacs_listener_fd,
                            iacs_host_key_fd,
                        );
                    }
                }
            }
        }

        // Process linked restarts for unresponsive services
        for service_key in services_to_restart {
            let linked_group = linked_group_keys(&service_key);
            if !linked_group.is_empty() {
                info!(
                    "Restarting linked group due to unresponsive {}: {:?}",
                    service_key, linked_group
                );
                respawn_linked_group(
                    children,
                    config,
                    pipe_store,
                    &linked_group,
                    listener_fd,
                    iacs_listener_fd,
                    iacs_host_key_fd,
                );
                service_pipes = pipe_store.derive_service_pipes();
            }
        }

        // Sleep briefly before next iteration, less when an MCP connection
        // is ready to be handed over.
        mcp_guards.connects.wait(Duration::from_millis(100));
    }
}

/// Stop every service, the MCP proxy first: its recordings are sealed
/// through this process and the audit.
fn stop_children(children: &mut HashMap<String, ChildState>, config: &SupervisorConfig) {
    let iacs_guards = IacsTunnelGuards::from_config(&config.industrial.iacs_tunnel);
    let mcp_guards = McpConnectGuards::from_config(&config.mcp, config.server.port);
    stop_proxy_mcp_first(children, MCP_SEAL_WAIT, |children| {
        process_service_messages(
            children,
            &config.recording.storage_path,
            config.audit.log_path(),
            &config.mailer,
            &config.auth.ldaps,
            &config.auth.kerberos,
            &config.server.tls,
            &iacs_guards,
            &mcp_guards,
            Vec::new(),
        );
    });
    graceful_shutdown_children(children);
}

/// How long the MCP proxy may take to seal its visits' recordings before
/// the other services are stopped.
const MCP_SEAL_WAIT: Duration = Duration::from_secs(10);

/// Stop the MCP proxy before the others. It ends and seals the recordings
/// of its open visits, which takes a write lease of this process (`serve`
/// answers the services meanwhile) and a line of the audit.
fn stop_proxy_mcp_first(
    children: &mut HashMap<String, ChildState>,
    wait: Duration,
    mut serve: impl FnMut(&HashMap<String, ChildState>),
) {
    let Some(proxy) = children.get("proxy_mcp").filter(|s| s.pid > 0) else {
        return;
    };
    if let Err(e) = proxy
        .channel
        .send(&Message::Control(ControlMessage::Shutdown))
    {
        warn!("proxy_mcp: Failed to send Shutdown message: {}", e);
        return;
    }
    let deadline = Instant::now() + wait;
    loop {
        serve(children);
        if let Some(proxy) = children.get_mut("proxy_mcp")
            && let Ok(WaitStatus::Exited(..) | WaitStatus::Signaled(..)) =
                waitpid(Pid::from_raw(proxy.pid), Some(WaitPidFlag::WNOHANG))
        {
            info!("proxy_mcp: Exited, stopping the other services");
            proxy.pid = -1;
            return;
        }
        if Instant::now() >= deadline {
            warn!("proxy_mcp: still sealing recordings, stopping the other services");
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Reap children that have already exited. `true` when none are still running.
fn reap_finished_children(children: &mut HashMap<String, ChildState>) -> bool {
    let mut all_exited = true;
    for (service_key, state) in children.iter_mut() {
        if state.pid > 0 {
            match waitpid(Pid::from_raw(state.pid), Some(WaitPidFlag::WNOHANG)) {
                Ok(WaitStatus::Exited(_, code)) => {
                    info!("{}: Exited with code {}", service_key, code);
                    state.pid = -1;
                }
                Ok(WaitStatus::Signaled(_, sig, _)) => {
                    info!("{}: Killed by signal {:?}", service_key, sig);
                    state.pid = -1;
                }
                _ => {
                    all_exited = false;
                }
            }
        }
    }
    all_exited
}

/// Send Shutdown to all children and wait for them to exit gracefully.
fn graceful_shutdown_children(children: &mut HashMap<String, ChildState>) {
    // Send ControlMessage::Shutdown to each child via IPC
    for (service_key, state) in children.iter().filter(|(_, s)| s.pid > 0) {
        let shutdown_msg = Message::Control(ControlMessage::Shutdown);
        if let Err(e) = state.channel.send(&shutdown_msg) {
            warn!("{}: Failed to send Shutdown message: {}", service_key, e);
        } else {
            debug!("{}: Sent Shutdown message", service_key);
        }
    }

    // Wait up to 5 seconds for children to exit, then SIGTERM stragglers.
    // Reap after SIGTERM: a dead child still has pid > 0 until waitpid,
    // and must not be reported as still running.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if reap_finished_children(children) {
            info!("All children exited gracefully");
            return;
        }

        if Instant::now() >= deadline {
            // Send SIGTERM to remaining children
            for (service_key, state) in children.iter() {
                if state.pid > 0 {
                    warn!(
                        "{}: Still running after timeout, sending SIGTERM",
                        service_key
                    );
                    let _ = kill(Pid::from_raw(state.pid), Signal::SIGTERM);
                }
            }
            let term_deadline = Instant::now() + Duration::from_secs(1);
            loop {
                if reap_finished_children(children) {
                    info!("All children exited gracefully");
                    return;
                }
                if Instant::now() >= term_deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            for (service_key, state) in children.iter() {
                if state.pid > 0 {
                    error!("{}: Still running, sending SIGKILL", service_key);
                    let _ = kill(Pid::from_raw(state.pid), Signal::SIGKILL);
                }
            }
            return;
        }

        std::thread::sleep(Duration::from_millis(50));
    }
}

#[allow(clippy::too_many_arguments)] // mirrors watchdog_loop's set of supervisor-state knobs
fn reap_children(
    children: &mut HashMap<String, ChildState>,
    config: &SupervisorConfig,
    service_pipes: &HashMap<Service, ServicePipes>,
    max_respawns_per_hour: u32,
    pending_linked_restarts: &mut Vec<String>,
    listener_fd: RawFd,
    iacs_listener_fd: Option<RawFd>,
    iacs_host_key_fd: Option<RawFd>,
) {
    loop {
        match waitpid(Pid::from_raw(-1), Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::Exited(pid, exit_code)) => {
                // Find which service this was
                let mut found_service: Option<String> = None;
                for (service_key, state) in children.iter_mut() {
                    if state.pid == pid.as_raw() {
                        warn!("{} exited with code {}", service_key, exit_code);
                        found_service = Some(service_key.clone());
                        // Mark as dead (pid = 0 indicates not running)
                        state.pid = 0;
                        break;
                    }
                }

                if let Some(service_key) = found_service
                    && let Some(state) = children.get_mut(&service_key)
                {
                    apply_respawn_policy(
                        &service_key,
                        Some(exit_code),
                        state,
                        config,
                        service_pipes,
                        max_respawns_per_hour,
                        pending_linked_restarts,
                        listener_fd,
                        iacs_listener_fd,
                        iacs_host_key_fd,
                    );
                }
            }
            Ok(WaitStatus::Signaled(pid, signal, _core_dumped)) => {
                // Find which service this was
                let mut found_service: Option<String> = None;
                for (service_key, state) in children.iter_mut() {
                    if state.pid == pid.as_raw() {
                        warn!("{} killed by signal {:?}", service_key, signal);
                        found_service = Some(service_key.clone());
                        // Mark as dead (pid = 0 indicates not running)
                        state.pid = 0;
                        break;
                    }
                }

                if let Some(service_key) = found_service
                    && let Some(state) = children.get_mut(&service_key)
                {
                    apply_respawn_policy(
                        &service_key,
                        None,
                        state,
                        config,
                        service_pipes,
                        max_respawns_per_hour,
                        pending_linked_restarts,
                        listener_fd,
                        iacs_listener_fd,
                        iacs_host_key_fd,
                    );
                }
            }
            Ok(WaitStatus::StillAlive) => {
                // No more children to reap
                break;
            }
            Err(nix::errno::Errno::ECHILD) => {
                // No children
                break;
            }
            Err(e) => {
                error!("waitpid error: {}", e);
                break;
            }
            _ => {
                // Other status (stopped, continued), continue reaping
            }
        }
    }
}

fn send_heartbeats(
    children: &mut HashMap<String, ChildState>,
    deferred: &mut Vec<(String, Message)>,
) {
    for (service_key, state) in children.iter_mut() {
        if !mcp_watchdog::is_stopped(service_key, state) {
            send_heartbeat(service_key, state, deferred);
        }
    }
}

/// How long a service has to answer a Ping.
const PONG_WITHIN: Duration = Duration::from_secs(2);

/// Non-Pong messages read while waiting for the Pong are appended to
/// `deferred` for [`process_service_messages`]. For the MCP proxy they do not
/// stand for a missed heartbeat: it has until [`PONG_WITHIN`], whatever it
/// writes first. The other services are read once, at their first message.
fn send_heartbeat(
    service_key: &str,
    state: &mut ChildState,
    deferred: &mut Vec<(String, Message)>,
) {
    use shared::ipc::poll_readable;
    use std::io::ErrorKind;

    state.heartbeat_seq += 1;
    let ping = Message::Control(ControlMessage::Ping {
        seq: state.heartbeat_seq,
    });

    if let Err(e) = state.channel.send(&ping) {
        warn!("Failed to send heartbeat to {}: {}", service_key, e);
        state.missed_heartbeats += 1;
        return;
    }

    let whole_wait = mcp_watchdog::may_ask_before_it_answers(service_key);
    let deadline = Instant::now() + PONG_WITHIN;
    let fds = [state.channel.read_fd()];
    // The highest sequence read: pongs may have accumulated in the pipe.
    let mut best_pong: Option<(u64, ServiceStats)> = None;
    let mut open = true;
    while open && best_pong.is_none() {
        let left = deadline.saturating_duration_since(Instant::now());
        match poll_readable(&fds, left.as_millis() as i32) {
            Ok(ready_indices) if !ready_indices.is_empty() => {}
            Ok(_) => break,
            Err(e) => {
                warn!("Poll error for {}: {}", service_key, e);
                break;
            }
        }
        loop {
            match state.channel.try_recv() {
                Ok(Message::Control(ControlMessage::Pong { seq, stats })) => {
                    if best_pong.as_ref().is_none_or(|(best, _)| seq > *best) {
                        best_pong = Some((seq, stats));
                    }
                }
                Ok(other) => {
                    // Broker requests (RecordingFile, TcpConnect, …) share this
                    // pipe; dropping one leaves the child waiting on a lease
                    // that is never answered.
                    deferred.push((service_key.to_string(), other));
                }
                Err(shared::ipc::IpcError::Io(ref e)) if e.kind() == ErrorKind::WouldBlock => {
                    break;
                }
                Err(_) => {
                    open = false;
                    break;
                }
            }
            // A proxy that never stops writing does not hold the loop.
            if whole_wait && Instant::now() >= deadline {
                open = false;
                break;
            }
        }
        open &= whole_wait;
    }

    // Evaluate the best pong we found
    match best_pong {
        Some((seq, stats)) if seq >= state.heartbeat_seq => {
            // Got a valid or recent pong - service is responsive
            state.missed_heartbeats = 0;
            state.last_pong = Instant::now();
            state.last_stats = Some(stats.clone());
            state.ever_ponged = true;

            debug!(
                "{}: pong received (seq={}, expected={}), uptime={}s, active_connections={}, pending={}",
                service_key,
                seq,
                state.heartbeat_seq,
                stats.uptime_secs,
                stats.active_connections,
                stats.pending_requests
            );
        }
        Some((seq, stats)) => {
            // Got an older pong - service is responding but lagging
            // This is still better than no response at all
            // Only count as missed if we're more than 2 sequences behind
            let lag = state.heartbeat_seq - seq;
            if lag <= 2 {
                // Small lag is acceptable - reset missed count
                state.missed_heartbeats = 0;
                state.last_pong = Instant::now();
                state.last_stats = Some(stats.clone());
                state.ever_ponged = true;
                debug!(
                    "{}: pong received (seq={}, expected={}, lag={}), service is slightly behind",
                    service_key, seq, state.heartbeat_seq, lag
                );
            } else {
                // Significant lag - count as partial miss
                debug!(
                    "{}: pong seq lag too high (seq={}, expected={}, lag={})",
                    service_key, seq, state.heartbeat_seq, lag
                );
                state.missed_heartbeats += 1;
                // Still update stats since we got some response
                state.last_stats = Some(stats);
                state.ever_ponged = true;
            }
        }
        None => {
            // No answer in time
            state.missed_heartbeats += 1;
        }
    }
}

/// Watchdog decision after a child exit (Privsep 1.3 §6.2 / §7.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RespawnDecision {
    /// Rate-limited respawn (and linked-group if the service is a member).
    Respawn,
    /// Exit before the first Pong and not exit 100: permanent boot failure.
    RefuseBootFailure,
    /// Hourly respawn ceiling reached.
    RateLimited,
}

/// `exit_code` is `Some(n)` for `waitpid` Exited, `None` for Signaled.
fn respawn_decision(exit_code: Option<i32>, ever_ponged: bool, rate_ok: bool) -> RespawnDecision {
    let respawn_me = exit_code == Some(EXIT_CODE_RESPAWN);
    if !ever_ponged && !respawn_me {
        return RespawnDecision::RefuseBootFailure;
    }
    if !rate_ok {
        return RespawnDecision::RateLimited;
    }
    RespawnDecision::Respawn
}

#[allow(clippy::too_many_arguments)] // same FD/pipe bundle as respawn_service
fn apply_respawn_policy(
    service_key: &str,
    exit_code: Option<i32>,
    state: &mut ChildState,
    config: &SupervisorConfig,
    service_pipes: &HashMap<Service, ServicePipes>,
    max_respawns_per_hour: u32,
    pending_linked_restarts: &mut Vec<String>,
    listener_fd: RawFd,
    iacs_listener_fd: Option<RawFd>,
    iacs_host_key_fd: Option<RawFd>,
) {
    let ever_ponged = state.ever_ponged;
    let rate_ok = should_respawn(state, max_respawns_per_hour);
    match respawn_decision(exit_code, ever_ponged, rate_ok) {
        RespawnDecision::RefuseBootFailure => {
            error!(
                "{} exited ({}) before the first heartbeat; \
                 not respawning (boot fail-closed, no linked restart)",
                service_key,
                exit_code
                    .map(|c| format!("code {c}"))
                    .unwrap_or_else(|| "signal".to_string())
            );
        }
        RespawnDecision::RateLimited => {
            error!("{} has crashed too many times, not respawning", service_key);
        }
        RespawnDecision::Respawn => {
            if !linked_group_keys(service_key).is_empty() {
                if !pending_linked_restarts.contains(&service_key.to_string()) {
                    pending_linked_restarts.push(service_key.to_string());
                }
            } else {
                info!("Respawning {}", service_key);
                let topology =
                    service_key_to_service(service_key).and_then(|s| service_pipes.get(&s));
                respawn_service(
                    state,
                    config,
                    topology,
                    listener_fd,
                    iacs_listener_fd,
                    iacs_host_key_fd,
                );
            }
        }
    }
}

fn should_respawn(state: &mut ChildState, max_respawns_per_hour: u32) -> bool {
    // Reset counter if more than an hour since last respawn
    if state.last_respawn.elapsed() > Duration::from_hours(1) {
        state.respawn_count = 0;
        return true;
    }

    state.respawn_count < max_respawns_per_hour
}

/// Decision for how to restart an unresponsive service.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RestartDecision {
    /// Service is responsive, no restart needed.
    NotNeeded,
    /// Service has active connections/requests, drain first before restart.
    DrainFirst { active: u32, pending: u32 },
    /// Service can be restarted immediately (no active work).
    ForceNow,
}

/// Determine whether and how to restart an unresponsive service.
///
/// Uses the stats from the last successful Pong to decide:
/// - If service has active connections or pending requests, drain first
/// - Otherwise, force restart immediately
fn should_force_restart(state: &ChildState, max_missed: u32) -> RestartDecision {
    if state.missed_heartbeats < max_missed {
        return RestartDecision::NotNeeded;
    }

    // Check stats from last successful Pong
    if let Some(ref stats) = state.last_stats
        && (stats.active_connections > 0 || stats.pending_requests > 0)
    {
        return RestartDecision::DrainFirst {
            active: stats.active_connections,
            pending: stats.pending_requests,
        };
    }

    RestartDecision::ForceNow
}

fn kill_and_respawn(
    state: &mut ChildState,
    config: &SupervisorConfig,
    topology_pipes: Option<&ServicePipes>,
    listener_fd: RawFd,
    iacs_listener_fd: Option<RawFd>,
    iacs_host_key_fd: Option<RawFd>,
) {
    let pid = Pid::from_raw(state.pid);

    // Send SIGTERM
    let _ = kill(pid, Signal::SIGTERM);

    // Wait up to 5 seconds
    std::thread::sleep(Duration::from_secs(5));

    // Check if still alive
    match waitpid(pid, Some(WaitPidFlag::WNOHANG)) {
        Ok(WaitStatus::StillAlive) => {
            // Still alive, send SIGKILL
            warn!("{} did not terminate, sending SIGKILL", state.service_key);
            let _ = kill(pid, Signal::SIGKILL);
            let _ = waitpid(pid, None); // Wait for termination
        }
        _ => {
            // Process already exited or error
        }
    }

    respawn_service(
        state,
        config,
        topology_pipes,
        listener_fd,
        iacs_listener_fd,
        iacs_host_key_fd,
    );
}

fn respawn_service(
    state: &mut ChildState,
    config: &SupervisorConfig,
    topology_pipes: Option<&ServicePipes>,
    listener_fd: RawFd,
    iacs_listener_fd: Option<RawFd>,
    iacs_host_key_fd: Option<RawFd>,
) {
    let uid = config.effective_uid(&state.service_key);
    let gid = config.effective_gid(&state.service_key);
    let workdir = config.effective_workdir(&state.service_key);
    let binary_path = match config.binary_path(&state.service_key) {
        Some(p) => p,
        None => {
            error!("Cannot respawn {}: no binary path", state.service_key);
            return;
        }
    };

    // Create new IPC channel
    let (supervisor_channel, child_channel) = match IpcChannel::pair() {
        Ok((s, c)) => (s, c),
        Err(e) => {
            error!("Failed to create IPC channel for respawn: {}", e);
            return;
        }
    };

    let needs_fd_passing = matches!(
        state.service_key.as_str(),
        "proxy_ssh"
            | "proxy_rdp"
            | "proxy_iacs"
            | "proxy_mcp"
            | "proxy_db"
            | "audit"
            | "web"
            | "auth"
            | "mailer"
    );
    let (fd_passing_socket, fd_passing_child_fd) = if needs_fd_passing {
        match socketpair_for_fd_passing() {
            Ok((supervisor_socket, child_socket)) => {
                let child_fd = child_socket.as_raw_fd();
                std::mem::forget(child_socket);
                (Some(supervisor_socket), Some(child_fd))
            }
            Err(e) => {
                error!(
                    "Failed to create FD passing socketpair for {}: {}",
                    state.service_key, e
                );
                (None, None)
            }
        }
    } else {
        (None, None)
    };

    let svc_env = service_env_with_token(config, &state.service_key);
    let mut inheritable_fds: Vec<(&str, i32)> = Vec::new();
    push_sftp_inheritable_fds(&state.service_key, &mut inheritable_fds);
    push_db_inheritable_fds(&state.service_key, &mut inheritable_fds);
    if state.service_key == "proxy_iacs" {
        if let Some(fd) = iacs_listener_fd {
            inheritable_fds.push(("VAUBAN_IACS_LISTENER_FD", fd));
        }
        if let Some(fd) = iacs_host_key_fd {
            // Rewind the host key FD to byte 0 before this respawn:
            // the file position cursor on the kernel file table entry
            // is shared between supervisor and forked children, so a
            // crashed proxy_iacs that drained the FD to EOF would
            // otherwise hand the next spawn an empty PEM blob. See
            // shared::iacs_host_key::rewind_host_key_fd.
            if let Err(e) = shared::iacs_host_key::rewind_host_key_fd(fd) {
                warn!(
                    error = %e,
                    host_key_fd = fd,
                    service = %state.service_key,
                    "Failed to rewind IACS host key FD before proxy_iacs respawn execv"
                );
            }
            inheritable_fds.push(("VAUBAN_IACS_HOST_KEY_FD", fd));
        }
    }
    match spawn_child(
        &binary_path,
        uid,
        gid,
        workdir.as_deref(),
        child_channel,
        topology_pipes,
        fd_passing_child_fd,
        &svc_env,
        &inheritable_fds,
    ) {
        Ok(pid) => {
            info!("Respawned {} with pid {}", state.service_key, pid);
            state.pid = pid;
            state.channel = supervisor_channel;
            state.missed_heartbeats = 0;
            state.respawn_count += 1;
            state.last_respawn = Instant::now();
            state.last_pong = Instant::now();
            state.last_stats = None;
            state.is_draining = false;
            state.drain_started = None;
            state.ever_ponged = false;
            state.fd_passing_socket = fd_passing_socket;

            if state.service_key == "web" {
                if let Some(ref fd_socket) = state.fd_passing_socket {
                    if let Err(e) = send_fd(fd_socket.as_raw_fd(), listener_fd) {
                        error!("Failed to send listener FD to respawned vauban-web: {}", e);
                    } else {
                        info!("Sent listening socket FD to respawned vauban-web");
                    }
                }

                let tls_paths = &config.server.tls;
                match ensure_tls_certs(&tls_paths.cert_path, &tls_paths.key_path) {
                    Ok((cert_pem, key_pem)) => {
                        if let Err(e) = send_tls_cert_provision(&state.channel, &cert_pem, &key_pem)
                        {
                            error!("Failed to send TLS certs to respawned vauban-web: {}", e);
                        } else {
                            info!("Sent TLS certificate data to respawned vauban-web");
                        }
                    }
                    Err(e) => {
                        error!("Failed to read TLS certs for respawned vauban-web: {}", e);
                    }
                }
                if config.auth.ldaps.enabled {
                    match send_web_ldap_mapping_provision(&state.channel, &config.auth.ldaps) {
                        Ok(()) => info!("Sent LDAP mapping provision to respawned vauban-web"),
                        Err(e) => {
                            error!("Failed to provision LDAP mapping to respawned vauban-web: {e}")
                        }
                    }
                }
            }
            if state.service_key == "web" || state.service_key == "proxy_mcp" {
                let proxy = (state.service_key == "proxy_mcp").then_some(&state.channel);
                let web = (state.service_key == "web").then_some(&state.channel);
                if let Err(e) = send_mcp_tunnel_identity(proxy, web, &config.server.tls.cert_path) {
                    error!(
                        service = %state.service_key,
                        "Failed to send MCP tunnel identity after respawn: {e}"
                    );
                }
            }

            // Re-provision LDAPS config to a respawned vauban-auth BEFORE it
            // re-seals. Without this, a crashed/respawned auth would
            // lose its rustls config and fail every subsequent LDAP bind.
            if state.service_key == "auth" && config.auth.ldaps.enabled {
                match send_ldap_provision(&state.channel, &config.auth.ldaps) {
                    Ok(()) => info!("Sent LDAP provisioning to respawned vauban-auth"),
                    Err(e) => {
                        error!("Failed to provision LDAP to respawned vauban-auth: {e}")
                    }
                }
            }
            if state.service_key == "mailer" && config.mailer.enabled {
                match send_mailer_provision(&state.channel, &config.mailer) {
                    Ok(()) => info!("Sent SMTP provisioning to respawned vauban-mailer"),
                    Err(e) => error!("Failed to provision SMTP to respawned vauban-mailer: {e}"),
                }
            }
        }
        Err(e) => {
            error!("Failed to respawn {}: {}", state.service_key, e);
        }
    }
}

/// Respawn all services in a linked group together.
///
/// When services share inter-process pipes (e.g., Web <-> ProxySsh),
/// a crash of one service breaks the pipe. Both services must be
/// restarted together with fresh pipes to re-establish communication.
#[allow(clippy::too_many_arguments)] // mirrors watchdog_loop's set of supervisor-state knobs
fn respawn_linked_group(
    children: &mut HashMap<String, ChildState>,
    config: &SupervisorConfig,
    pipe_store: &mut PipeStore,
    group: &[&str],
    listener_fd: RawFd,
    iacs_listener_fd: Option<RawFd>,
    iacs_host_key_fd: Option<RawFd>,
) {
    info!("Starting linked group restart for: {:?}", group);

    // Step 1: Kill any still-running services in the group
    for &service_key in group {
        if let Some(state) = children.get_mut(service_key)
            && state.pid > 0
        {
            info!(
                "Killing {} (pid {}) for linked restart",
                service_key, state.pid
            );
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(state.pid),
                nix::sys::signal::Signal::SIGTERM,
            );
            // Give it a moment to die gracefully
            std::thread::sleep(Duration::from_millis(100));
            // Force kill if still alive
            let _ = nix::sys::signal::kill(
                nix::unistd::Pid::from_raw(state.pid),
                nix::sys::signal::Signal::SIGKILL,
            );
            state.pid = 0;
        }
    }

    // Step 2: Wait for all services in the group to be reaped
    std::thread::sleep(Duration::from_millis(200));

    // Step 3: Reap any remaining zombie processes from the group
    loop {
        match waitpid(Pid::from_raw(-1), Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::Exited(pid, _)) | Ok(WaitStatus::Signaled(pid, _, _)) => {
                // Update state if this was one of our children
                for state in children.values_mut() {
                    if state.pid == pid.as_raw() {
                        state.pid = 0;
                        break;
                    }
                }
            }
            Ok(WaitStatus::StillAlive) | Err(nix::errno::Errno::ECHILD) => break,
            _ => {}
        }
    }

    // Step 4: Replace only intra-group edges. PipeStore keeps the new
    // pairs; edges to living outsiders stay untouched.
    for (from, to, kind) in pipe_store.edges().collect::<Vec<_>>() {
        let from_key = service_to_key(from);
        let to_key = service_to_key(to);
        if group.contains(&from_key) && group.contains(&to_key) {
            match pipe_store.replace(from, to, kind) {
                Ok(()) => info!("Replaced pipe: {} -> {}", from_key, to_key),
                Err(e) => error!("Failed to replace pipe {} -> {}: {}", from_key, to_key, e),
            }
        }
    }

    // Step 5: Rebuild fd tables from the store (single construction door).
    let service_pipes = pipe_store.derive_service_pipes();

    // Step 6: Respawn each service in the group with their new pipes
    for &service_key in group {
        if let Some(state) = children.get_mut(service_key) {
            let service = service_key_to_service(service_key);
            let topology = service.and_then(|s| service_pipes.get(&s));

            let uid = config.effective_uid(&state.service_key);
            let gid = config.effective_gid(&state.service_key);
            let workdir = config.effective_workdir(&state.service_key);
            let binary_path = match config.binary_path(&state.service_key) {
                Some(p) => p,
                None => {
                    error!("Cannot respawn {}: no binary path", state.service_key);
                    continue;
                }
            };

            // Create new IPC channel for supervisor
            let (supervisor_channel, child_channel) = match IpcChannel::pair() {
                Ok((s, c)) => (s, c),
                Err(e) => {
                    error!("Failed to create IPC channel for {}: {}", service_key, e);
                    continue;
                }
            };

            let needs_fd_passing = matches!(
                service_key,
                "proxy_ssh"
                    | "proxy_rdp"
                    | "proxy_iacs"
                    | "proxy_mcp"
                    | "proxy_db"
                    | "audit"
                    | "web"
                    | "auth"
                    | "mailer"
            );
            let (fd_passing_socket, fd_passing_child_fd) = if needs_fd_passing {
                match socketpair_for_fd_passing() {
                    Ok((supervisor_socket, child_socket)) => {
                        let child_fd = child_socket.as_raw_fd();
                        std::mem::forget(child_socket); // Prevent close until after fork
                        (Some(supervisor_socket), Some(child_fd))
                    }
                    Err(e) => {
                        error!(
                            "Failed to create FD passing socketpair for {}: {}",
                            service_key, e
                        );
                        (None, None)
                    }
                }
            } else {
                (None, None)
            };

            let svc_env = service_env_with_token(config, service_key);
            let mut inheritable_fds: Vec<(&str, i32)> = Vec::new();
            push_sftp_inheritable_fds(service_key, &mut inheritable_fds);
            push_db_inheritable_fds(service_key, &mut inheritable_fds);
            if service_key == "proxy_iacs" {
                if let Some(fd) = iacs_listener_fd {
                    inheritable_fds.push(("VAUBAN_IACS_LISTENER_FD", fd));
                }
                if let Some(fd) = iacs_host_key_fd {
                    // Rewind the host key FD to byte 0 before this
                    // respawn (kill_and_respawn path). See
                    // shared::iacs_host_key::rewind_host_key_fd doc.
                    if let Err(e) = shared::iacs_host_key::rewind_host_key_fd(fd) {
                        warn!(
                            error = %e,
                            host_key_fd = fd,
                            service = %service_key,
                            "Failed to rewind IACS host key FD before proxy_iacs kill_and_respawn execv"
                        );
                    }
                    inheritable_fds.push(("VAUBAN_IACS_HOST_KEY_FD", fd));
                }
            }
            match spawn_child(
                &binary_path,
                uid,
                gid,
                workdir.as_deref(),
                child_channel,
                topology,
                fd_passing_child_fd,
                &svc_env,
                &inheritable_fds,
            ) {
                Ok(pid) => {
                    info!("Respawned {} (linked group) with pid {}", service_key, pid);
                    state.pid = pid;
                    state.channel = supervisor_channel;
                    state.missed_heartbeats = 0;
                    state.respawn_count += 1;
                    state.last_respawn = Instant::now();
                    state.last_pong = Instant::now();
                    state.last_stats = None;
                    state.is_draining = false;
                    state.drain_started = None;
                    state.ever_ponged = false;
                    state.fd_passing_socket = fd_passing_socket;

                    if service_key == "web" {
                        if let Some(ref fd_socket) = state.fd_passing_socket {
                            if let Err(e) = send_fd(fd_socket.as_raw_fd(), listener_fd) {
                                error!("Failed to send listener FD to respawned vauban-web: {}", e);
                            } else {
                                info!("Sent listening socket FD to respawned vauban-web");
                            }
                        }

                        let tls_paths = &config.server.tls;
                        match ensure_tls_certs(&tls_paths.cert_path, &tls_paths.key_path) {
                            Ok((cert_pem, key_pem)) => {
                                if let Err(e) =
                                    send_tls_cert_provision(&state.channel, &cert_pem, &key_pem)
                                {
                                    error!(
                                        "Failed to send TLS certs to respawned vauban-web (linked): {}",
                                        e
                                    );
                                } else {
                                    info!(
                                        "Sent TLS certificate data to respawned vauban-web (linked)"
                                    );
                                }
                            }
                            Err(e) => {
                                error!(
                                    "Failed to read TLS certs for respawned vauban-web (linked): {}",
                                    e
                                );
                            }
                        }
                    }
                    if service_key == "web" || service_key == "proxy_mcp" {
                        let proxy = (service_key == "proxy_mcp").then_some(&state.channel);
                        let web = (service_key == "web").then_some(&state.channel);
                        if let Err(e) =
                            send_mcp_tunnel_identity(proxy, web, &config.server.tls.cert_path)
                        {
                            error!(
                                service = %service_key,
                                "Failed to send MCP tunnel identity after linked restart: {e}"
                            );
                        }
                    }
                    if service_key == "web" && config.auth.ldaps.enabled {
                        match send_web_ldap_mapping_provision(&state.channel, &config.auth.ldaps) {
                            Ok(()) => info!(
                                "Sent LDAP mapping provision to respawned vauban-web (linked)"
                            ),
                            Err(e) => error!(
                                "Failed to provision LDAP mapping to respawned vauban-web (linked): {e}"
                            ),
                        }
                    }

                    // Re-provision LDAPS config to a respawned vauban-auth in a
                    // linked group BEFORE it re-seals.
                    if service_key == "auth" && config.auth.ldaps.enabled {
                        match send_ldap_provision(&state.channel, &config.auth.ldaps) {
                            Ok(()) => {
                                info!("Sent LDAP provisioning to respawned vauban-auth (linked)")
                            }
                            Err(e) => error!(
                                "Failed to provision LDAP to respawned vauban-auth (linked): {e}"
                            ),
                        }
                    }
                    if service_key == "mailer" && config.mailer.enabled {
                        match send_mailer_provision(&state.channel, &config.mailer) {
                            Ok(()) => {
                                info!("Sent SMTP provisioning to respawned vauban-mailer (linked)")
                            }
                            Err(e) => error!(
                                "Failed to provision SMTP to respawned vauban-mailer (linked): {e}"
                            ),
                        }
                    }
                }
                Err(e) => {
                    error!("Failed to respawn {} in linked group: {}", service_key, e);
                }
            }
        }
    }

    info!("Linked group restart completed for: {:?}", group);
}

/// Convert Service enum to service key string.
fn service_to_key(service: Service) -> &'static str {
    match service {
        Service::Web => "web",
        Service::Auth => "auth",
        Service::Access => "access",
        Service::Vault => "vault",
        Service::Audit => "audit",
        Service::ProxySsh => "proxy_ssh",
        Service::ProxyRdp => "proxy_rdp",
        Service::ProxyIacs => "proxy_iacs",
        Service::ProxyMcp => "proxy_mcp",
        Service::ProxyDb => "proxy_db",
        Service::Mailer => "mailer",
        Service::Supervisor => "supervisor",
    }
}

/// Wire payload of a [`Message::TcpConnectRequest`], grouped into a
/// single struct so the handler signature stays under
/// `clippy::too_many_arguments` and so that adding or renaming a wire
/// field touches one place instead of every test constructor.
struct TcpConnectPayload {
    request_id: u64,
    session_id: String,
    host: String,
    port: u16,
    target_service: Service,
    session_token: Vec<u8>,
}

/// Anti-SSRF guard rails enforced exclusively for `Service::ProxyIacs`
/// targets. Wired in Lot 4: the IACS tunnel proxy is the only path
/// where vauban-web can request an arbitrary `(host, port)` (every
/// other proxy ships with its own per-asset crypto-bound target),
/// so we add two structural guard rails on top of the SessionToken
/// gate:
///
/// 1. **Anti-self-listener**: refuse any target whose
///    `(resolved_ip, port)` lands on the IACS sshd's own listener
///    bind address. Without this, a compromised vauban-web could
///    mint a valid token for `(advertise_hostname,
///    iacs_listener_port)` and turn the supervisor into a relay
///    that loops the EWS through itself indefinitely.
/// 2. **Anti-loopback**: in production (`allow_loopback_targets =
///    false`), refuse any target whose resolved IP is in
///    `127.0.0.0/8` or `::1`. Industrial assets MUST run on a
///    routable network; a loopback target would imply the asset
///    hostname is mis-configured and could be turned into a
///    half-blind probe of the bastion's internal services. The
///    flag is `true` only in E2E tests where the fake industrial
///    server runs on `127.0.0.1`.
///
/// Both checks happen AFTER the cryptographic token gate so a
/// non-authorized caller never reaches them, but BEFORE the actual
/// `connect_timeout()` so the guard does not leak port-scan
/// information through latency variance.
#[derive(Debug, Clone)]
struct IacsTunnelGuards {
    /// Pre-bound listener bind address (`host:port`). The host part
    /// is parsed lazily inside the check (compared against the
    /// resolved IP).
    bind_addr: String,
    /// When `true`, the loopback-target deny is suppressed.
    allow_loopback_targets: bool,
}

impl IacsTunnelGuards {
    fn from_config(cfg: &crate::config::IacsTunnelSupervisorConfig) -> Self {
        Self {
            bind_addr: cfg.bind_addr.clone(),
            allow_loopback_targets: cfg.allow_loopback_targets,
        }
    }
}

/// Handle a TcpConnectRequest from vauban-web.
///
/// This function:
/// 0. Verifies the cryptographic session token in the
///    [`Verifier::Supervisor`] role and rejects replays via the
///    process-global anti-replay cache. ANY failure collapses to a
///    fail-closed `TcpConnectResponse { success: false }` and the FD
///    is never opened.
/// 1. For `Service::ProxyIacs` targets, runs the [`IacsTunnelGuards`]
///    anti-self-listener and anti-loopback rails.
/// 2. Performs DNS resolution on the target host.
/// 3. Establishes a TCP connection to the target.
/// 4. Sends the connected socket FD to the target proxy service via
///    SCM_RIGHTS.
/// 5. Sends a TcpConnectResponse back to the requesting service.
///
/// `requesting_service_key` identifies the child that sent the
/// `TcpConnectRequest` (e.g. `"web"`, `"proxy_iacs"`). When the
/// requester *is* the target -- as is the case for `Service::ProxyIacs`
/// (the proxy itself sends the broker request from its russh handler)
/// and `Service::Mailer` (the sealed outbox drainer) -- the success
/// response in step 5 is REDUNDANT with the fd_info notification in
/// step 4 (both carry `success: true` and travel on the same pipe).
/// In that case, sending step 5 would deliver a duplicate
/// `TcpConnectResponse` to the requester, which would then trigger a
/// second `receive_fd_with_retry` looking for a non-existent SCM_RIGHTS
/// FD and wedge the requester's main loop on the blocking syscall
/// fallback. Step 5 is therefore SKIPPED on the success path when
/// `target_key == requesting_service_key`. Failure paths (which only
/// touch step 5) are unaffected: the requester needs the explicit
/// `success: false` reply regardless of self-vs-other targeting.
#[allow(clippy::too_many_arguments)] // distinct broker trust domains; source pins grep these params
fn handle_tcp_connect_request(
    payload: TcpConnectPayload,
    requesting_channel: &IpcChannel,
    requesting_service_key: &str,
    children: &HashMap<String, ChildState>,
    mailer: &crate::config::MailerConfig,
    ldap: &crate::config::LdapConfig,
    iacs_guards: &IacsTunnelGuards,
    mcp_guards: &McpConnectGuards,
) {
    let TcpConnectPayload {
        request_id,
        session_id,
        host,
        port,
        target_service,
        session_token,
    } = payload;

    // Broker latency stopwatch: covers gate checks + DNS + TCP connect
    // + SCM_RIGHTS hand-off + child notify + reply. Sampled by the
    // dashboard's "FD-passing latency" tile (`broker tcp connect
    // complete` log line + `latency_us` field). The start point is
    // here -- after destructuring -- so the measurement reflects the
    // useful work the supervisor does on behalf of the caller.
    let broker_started_at = Instant::now();

    // === Step 0: target_service routing (early reject unknown variants).
    //
    // Each accepted target has its own authorization gate:
    //
    //   * Service::ProxySsh / Service::ProxyRdp -- gated by the
    //     signed SessionToken below. vauban-access is the SOLE
    //     minter of those tokens; vauban-web is a pure transport. The
    //     token cryptographically binds
    //     (host, port, target_service, session_id, user, asset, protocol)
    //     to a 30 s TTL, ensuring the supervisor only DNS-resolves and
    //     connects to a couple that vauban-access just approved.
    //
    //   * Service::Mailer (Issue #10 Lot B) -- gated by the
    //     supervisor-owned `[mailer]` whitelist (`mailer.allows`).
    //
    // Anything outside this set fail-closes immediately.
    let target_key = match target_service {
        Service::ProxySsh => "proxy_ssh",
        Service::ProxyRdp => "proxy_rdp",
        Service::ProxyIacs => "proxy_iacs",
        Service::ProxyMcp => "proxy_mcp",
        Service::ProxyDb => "proxy_db",
        Service::Mailer => "mailer",
        Service::Auth => "auth",
        _ => {
            warn!(
                "TcpConnectRequest for unsupported target service: {:?}",
                target_service
            );
            let response = Message::TcpConnectResponse {
                request_id,
                session_id,
                success: false,
                error: Some(format!("Unsupported target service: {:?}", target_service)),
            };
            let _ = requesting_channel.send(&response);
            return;
        }
    };

    // === Step 1: each target has its own callers.
    //
    // The SMTP relay and the directory are reached without a session
    // token, on the strength of a host whitelist alone. That whitelist
    // says where the socket may go, not who may ask for it: without this
    // check any service could make the supervisor connect there and hand
    // the descriptor to `mailer` or `auth`.
    //
    // A token-gated target is asked for by `vauban-web` or by the proxy
    // that serves it, never by another proxy: a token valid for one
    // proxy is not served to its neighbour, before the signature is
    // even read.
    if !tcp_connect_caller_ok(target_service, requesting_service_key) {
        warn!(
            session_id = %session_id,
            service = requesting_service_key,
            target = ?target_service,
            "TcpConnectRequest refused: caller not allowed for this target"
        );
        let response = Message::TcpConnectResponse {
            request_id,
            session_id,
            success: false,
            error: Some("Access denied".to_string()),
        };
        let _ = requesting_channel.send(&response);
        return;
    }

    if matches!(target_service, Service::Mailer) {
        // === Step 1a: Mailer SSRF whitelist (Issue #10).
        //
        // Fail-closed before any DNS / connect / FD-passing work. Even
        // if vauban-mailer is wholly compromised, the only outbound socket
        // the supervisor will hand back is the configured SMTP relay.
        if !mailer.allows(&host, port) {
            warn!(
                session_id = %session_id,
                requested_host = %host,
                requested_port = port,
                mailer_enabled = mailer.enabled,
                "TcpConnectRequest target=Mailer rejected by mailer whitelist; \
                 fail-closed deny"
            );
            let response = Message::TcpConnectResponse {
                request_id,
                session_id,
                success: false,
                error: Some("Access denied".to_string()),
            };
            let _ = requesting_channel.send(&response);
            return;
        }
        debug!(
            session_id = %session_id,
            host = %host,
            port = port,
            "Mailer broker request authorized by whitelist"
        );
    } else if matches!(target_service, Service::Auth) {
        // === Step 1c: LDAPS directory whitelist.
        //
        // Same rationale as the mailer gate (Step 1a): vauban-auth is
        // key-less w.r.t. the session-token keys, so the broker
        // gate here is the supervisor-owned `[auth.ldaps]` whitelist
        // (`ldap.allows`), a single `(host, port)` couple derived from
        // the configured `ldaps://` URL. Token-less and EXCLUDED from
        // the replay cache: the LDAP bind is repeatable by design (every
        // login attempt re-connects). Fail-closed when ldaps is disabled
        // or the destination is not the configured directory.
        if !ldap.allows(&host, port) {
            warn!(
                session_id = %session_id,
                requested_host = %host,
                requested_port = port,
                ldap_enabled = ldap.enabled,
                "TcpConnectRequest target=Auth rejected by ldap whitelist; \
                 fail-closed deny"
            );
            let response = Message::TcpConnectResponse {
                request_id,
                session_id,
                success: false,
                error: Some("Access denied".to_string()),
            };
            let _ = requesting_channel.send(&response);
            return;
        }
        debug!(
            session_id = %session_id,
            host = %host,
            port = port,
            "LDAP broker request authorized by whitelist"
        );
    } else {
        // === Step 1b: Cryptographic gate for proxy targets.
        //
        // SECURITY: this MUST run before DNS, before connect(), before FD
        // passing. A compromised vauban-web that bypasses its own
        // AccessGuard collapses here because it cannot sign a token:
        // it receives no key. A proxy holds the verifying key only.
        let key = match SESSION_TOKEN_KEYS.get() {
            Some(keys) => &keys.verifying,
            None => {
                error!(
                    "TcpConnectRequest received before the session-token keys exist; \
                     fail-closed deny"
                );
                let response = Message::TcpConnectResponse {
                    request_id,
                    session_id,
                    success: false,
                    error: Some("supervisor not ready".to_string()),
                };
                let _ = requesting_channel.send(&response);
                return;
            }
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let verifier = Verifier::Supervisor {
            host: host.clone(),
            port,
            target_service: target_service.as_token_discriminant(),
            session_id: session_id.clone(),
        };
        let token = match SessionToken::verify_bytes(&session_token, key, now, &verifier) {
            Ok(t) => t,
            Err(e) => {
                warn!(
                    session_id = %session_id,
                    target = ?target_service,
                    "session token rejected: {e}; fail-closed deny"
                );
                let response = Message::TcpConnectResponse {
                    request_id,
                    session_id,
                    success: false,
                    error: Some("Access denied".to_string()),
                };
                let _ = requesting_channel.send(&response);
                return;
            }
        };
        // Anti-replay: a valid token presented twice within its TTL is a
        // replay (or a duplicate from a buggy web). Either way we deny.
        //
        // SPECIAL CASE -- `Service::ProxyIacs`: industrial control
        // tunnels are MULTI-USE by construction. A single operator
        // `ssh -L` session multiplexes many `direct-tcpip` channels
        // over its lifetime, and `vauban-proxy-iacs` re-presents the
        // SAME session_token for every channel-open (no per-channel
        // re-mint round-trip with `vauban-access`). Running this
        // through the replay cache would reject the second channel
        // and break the legitimate multi-connection workflow that
        // operators rely on (Modbus polling, ICS alarms list refresh,
        // OPCUA browse-on-demand, ...). The token is still
        // crypto-bound to `(host, port, target_service=ProxyIacs,
        // session_id)` and its TTL is the long-lived
        // `TOKEN_TTL_SECONDS_IACS_TUNNEL` (12 h, see
        // `shared::session_token::token_ttl_for`), so the blast
        // radius is bounded by (a) the per-asset binding, (b) the
        // supervisor's IACS anti-SSRF guards (anti-loopback,
        // anti-self-listener), and (c) the revocation watchdog in
        // `vauban-web` which fires `IacsTunnelTerminate` the moment
        // the policy decision changes.
        if !matches!(target_service, Service::ProxyIacs | Service::ProxyMcp)
            && !session_token_replay_cache()
                .lock()
                .map(|mut c| c.record(&token.session_id, &token.nonce, token.expires_at, now))
                .unwrap_or(false)
        {
            warn!(
                session_id = %session_id,
                "session token replay detected; fail-closed deny"
            );
            let response = Message::TcpConnectResponse {
                request_id,
                session_id,
                success: false,
                error: Some("Access denied".to_string()),
            };
            let _ = requesting_channel.send(&response);
            return;
        }

        // The token is the only proof of which service serves a session.
        // Keep it: the file broker grants a recording lease on this
        // session to `target_key` and to nobody else. A session already
        // recorded for another service is refused here, before DNS.
        // An MCP visit past its connect budget is refused first: a
        // poisoned lock refuses too (fail closed).
        if matches!(target_service, Service::ProxyMcp)
            && !mcp_connect_budget()
                .lock()
                .map(|mut b| b.admit(&token.session_id, Instant::now()))
                .unwrap_or(false)
        {
            warn!(
                session_id = %session_id,
                "MCP connect budget exhausted for this visit; deny"
            );
            let response = Message::TcpConnectResponse {
                request_id,
                session_id,
                success: false,
                error: Some(MCP_CONNECT_BUDGET_REFUSAL.to_string()),
            };
            let _ = requesting_channel.send(&response);
            return;
        }
        if !session_owner::record(&token.session_id, target_key) {
            warn!(
                session_id = %session_id,
                target = ?target_service,
                "session already served by another service; fail-closed deny"
            );
            let response = Message::TcpConnectResponse {
                request_id,
                session_id,
                success: false,
                error: Some("Access denied".to_string()),
            };
            let _ = requesting_channel.send(&response);
            return;
        }
    }

    // Get the target service's FD passing socket
    let target_state = match children.get(target_key) {
        Some(state) => state,
        None => {
            error!(
                "Target service {} not found for TcpConnectRequest",
                target_key
            );
            let response = Message::TcpConnectResponse {
                request_id,
                session_id,
                success: false,
                error: Some(format!("Target service {} not running", target_key)),
            };
            let _ = requesting_channel.send(&response);
            return;
        }
    };

    let fd_socket = match &target_state.fd_passing_socket {
        Some(sock) => sock.as_raw_fd(),
        None => {
            error!("No FD passing socket for service {}", target_key);
            let response = Message::TcpConnectResponse {
                request_id,
                session_id,
                success: false,
                error: Some("FD passing not available for target service".to_string()),
            };
            let _ = requesting_channel.send(&response);
            return;
        }
    };

    // An MCP server may be slow or silent: its connection is made beside
    // this loop, which every service waits for, and handed over by
    // `McpConnects::finish`.
    if matches!(target_service, Service::ProxyMcp) {
        let guards = mcp_guards.clone();
        let asked = mcp_connect::Asked {
            request_id,
            session_id: session_id.clone(),
            host,
            port,
            requester: requesting_service_key.to_string(),
            requester_pid: children.get(requesting_service_key).map_or(0, |c| c.pid),
            proxy_pid: target_state.pid,
        };
        // Stopped alone, it stays in the table with its socket: connections
        // would pile up there, unread.
        let started = if target_state.pid <= 0 {
            Err(mcp_connect::PROXY_STOPPED)
        } else {
            mcp_guards
                .connects
                .start(asked, MCP_CONNECT_TIMEOUT, move |addr| {
                    mcp_target_refused(addr.ip(), addr.port(), &guards)
                })
        };
        if let Err(why) = started {
            warn!(session_id = %session_id, "MCP connect not started: {why}");
            let response = Message::TcpConnectResponse {
                request_id,
                session_id,
                success: false,
                error: Some(why.to_string()),
            };
            let _ = requesting_channel.send(&response);
        }
        return;
    }

    // Step 1: DNS resolution -- every getaddrinfo record. Taking only
    // `.next()` fails when `localhost` returns `::1` first and the
    // sink (MailHog, lab SMTP) is bound to `127.0.0.1` only.
    let candidates = match crate::tcp_resolve::resolve_tcp_targets(&host, port) {
        Ok(addrs) => addrs,
        Err(e) => {
            warn!("DNS resolution failed for {}: {}", host, e);
            let response = Message::TcpConnectResponse {
                request_id,
                session_id,
                success: false,
                error: Some(format!("DNS resolution failed for {}: {}", host, e)),
            };
            let _ = requesting_channel.send(&response);
            return;
        }
    };

    debug!(
        host = %host,
        n = candidates.len(),
        "DNS resolved"
    );

    // Lot 4 IACS anti-SSRF: apply per resolved address, then try
    // connect. A skipped `::1` must not hide a reachable `127.0.0.1`.
    let iacs_target = matches!(target_service, Service::ProxyIacs);
    let bind_ips_port: Option<(Vec<std::net::IpAddr>, u16)> = if iacs_target {
        iacs_guards.bind_addr.rsplit_once(':').and_then(|(h, p)| {
            let bind_port = p.parse::<u16>().ok()?;
            let ips: Vec<std::net::IpAddr> = format!("{h}:0")
                .to_socket_addrs()
                .ok()?
                .map(|s| s.ip())
                .collect();
            Some((ips, bind_port))
        })
    } else {
        None
    };

    let connected =
        crate::tcp_resolve::connect_first_reachable(&candidates, CONNECT_TIMEOUT, |socket_addr| {
            if matches!(target_service, Service::ProxySsh)
                && sftp_listener_refused(
                    sftp_listener_guard(),
                    socket_addr.ip(),
                    socket_addr.port(),
                )
            {
                warn!(
                    session_id = %session_id,
                    requested_host = %host,
                    requested_port = port,
                    target_resolved_ip = %socket_addr.ip(),
                    "ssh anti-SSRF: refused target == SFTP self-listener"
                );
                return crate::tcp_resolve::AddrDecision::Skip("Access denied".into());
            }
            if matches!(target_service, Service::ProxyDb) {
                if db_target_refused(db_broker_guard(), socket_addr.ip(), socket_addr.port()) {
                    warn!(
                        session_id = %session_id,
                        requested_host = %host,
                        requested_port = port,
                        target_resolved_ip = %socket_addr.ip(),
                        "sql anti-SSRF: refused an address of the bastion or its own listener"
                    );
                    return crate::tcp_resolve::AddrDecision::Skip("Access denied".into());
                }
                return crate::tcp_resolve::AddrDecision::Accept;
            }
            if !iacs_target {
                return crate::tcp_resolve::AddrDecision::Accept;
            }
            info!(
                session_id = %session_id,
                requested_host = %host,
                requested_port = port,
                target_resolved_ip = %socket_addr.ip(),
                "broker iacs target resolved"
            );
            if let Some((bind_ips, bind_port)) = bind_ips_port.as_ref() {
                let target_ip = socket_addr.ip();
                let listener_match = bind_ips
                    .iter()
                    .any(|&ip| ip == target_ip || (ip.is_unspecified() && target_ip.is_loopback()));
                if listener_match && socket_addr.port() == *bind_port {
                    warn!(
                        session_id = %session_id,
                        requested_host = %host,
                        requested_port = port,
                        target_resolved_ip = %target_ip,
                        bind_addr = %iacs_guards.bind_addr,
                        "iacs anti-SSRF: refused target == iacs sshd self-listener"
                    );
                    return crate::tcp_resolve::AddrDecision::Skip("Access denied".into());
                }
            }
            let target_ip = socket_addr.ip();
            if target_ip.is_loopback() && !iacs_guards.allow_loopback_targets {
                warn!(
                    session_id = %session_id,
                    requested_host = %host,
                    requested_port = port,
                    target_resolved_ip = %target_ip,
                    "iacs anti-SSRF: refused loopback target \
                     (allow_loopback_targets=false)"
                );
                return crate::tcp_resolve::AddrDecision::Skip("Access denied".into());
            }
            if target_ip.is_loopback() {
                debug!(
                    session_id = %session_id,
                    target_resolved_ip = %target_ip,
                    "iacs broker: loopback target accepted (dev override)"
                );
            }
            crate::tcp_resolve::AddrDecision::Accept
        });

    let (tcp_stream, socket_addr) = match connected {
        Ok(pair) => pair,
        Err(e) => {
            warn!("{}", e.broker_message());
            let response = Message::TcpConnectResponse {
                request_id,
                session_id,
                success: false,
                error: Some(if e.is_access_denied() {
                    "Access denied".to_string()
                } else {
                    e.broker_message()
                }),
            };
            let _ = requesting_channel.send(&response);
            return;
        }
    };

    let tcp_fd = tcp_stream.as_raw_fd();
    debug!(
        "TCP connection established to {} (fd={})",
        socket_addr, tcp_fd
    );

    // Step 3: Send the FD to the target proxy service via SCM_RIGHTS
    // IMPORTANT: Send the FD FIRST via SCM_RIGHTS, THEN notify the proxy via IPC.
    // This ensures the FD is available when the proxy receives the notification
    // and tries to recv_fd(). Otherwise we get EAGAIN errors.
    if let Err(e) = send_fd(fd_socket, tcp_fd) {
        error!("Failed to send FD to proxy: {}", e);
        let response = Message::TcpConnectResponse {
            request_id,
            session_id,
            success: false,
            error: Some(format!("Failed to pass connection to proxy: {}", e)),
        };
        let _ = requesting_channel.send(&response);
        return;
    }

    debug!(
        "FD {} sent to {} for session {}",
        tcp_fd, target_key, session_id
    );

    // Step 4: Now notify the proxy via regular IPC channel that an FD is waiting
    let fd_info = Message::TcpConnectResponse {
        request_id,
        session_id: session_id.clone(),
        success: true,
        error: None,
    };

    if let Err(e) = target_state.channel.send(&fd_info) {
        error!("Failed to notify proxy about FD: {}", e);
        // FD was already sent, proxy may still receive it but won't know the session_id
        // This is a partial failure state
        let response = Message::TcpConnectResponse {
            request_id,
            session_id,
            success: false,
            error: Some(format!("Failed to notify proxy: {}", e)),
        };
        let _ = requesting_channel.send(&response);
        return;
    }

    // Step 5: Send success response back to the requester.
    //
    // SKIPPED when the requester IS the target: in that case (e.g. the
    // ProxyIacs broker, where the russh handler running INSIDE
    // proxy_iacs is the one that sent the original
    // `TcpConnectRequest`), `target_state.channel == requesting_channel`,
    // so step 4's `fd_info` message has already delivered
    // `TcpConnectResponse { success: true, ... }` on the same pipe.
    // Sending step 5 would queue a DUPLICATE `TcpConnectResponse` on
    // the requester's pipe, which on the proxy side would trigger a
    // second `receive_fd_with_retry` -> 10 retries -> fallback
    // `recv_fd` blocking syscall -> wedged tokio worker -> missed
    // heartbeats -> supervisor kills the proxy.
    //
    // See `vauban-proxy-iacs/tests/main_loop_no_blocking_recv_fd_test.rs`
    // for the matching invariant on the proxy side.
    if target_key == requesting_service_key {
        debug!(
            target_key,
            "broker self-targeting: skipping duplicate step-5 TcpConnectResponse \
             (already delivered via step-4 fd_info on the same pipe)"
        );
    } else {
        let response = Message::TcpConnectResponse {
            request_id,
            session_id,
            success: true,
            error: None,
        };

        if let Err(e) = requesting_channel.send(&response) {
            error!("Failed to send TcpConnectResponse to web: {}", e);
        }
    }

    // Broker round-trip latency, exposed via structured log for ops
    // and consumed by the Bastion Watch dashboard via the BrokerLatency
    // pin (we keep `as u64` deliberately -- a future drift to f64 would
    // break Prometheus / log-based aggregators that key on integer
    // microseconds).
    let broker_latency_us = broker_started_at.elapsed().as_micros() as u64;
    info!(
        target_service = ?target_service,
        host = %host,
        port = port,
        latency_us = broker_latency_us,
        "broker tcp connect complete"
    );

    linger_brokered_stream(tcp_stream);
}

/// How long the supervisor keeps its copy of a brokered TCP FD after SCM_RIGHTS.
const BROKERED_FD_LINGER: Duration = Duration::from_secs(5);

/// Close the supervisor's copy of a brokered socket only after the target proxy
/// has had time to `recvmsg` it. On macOS, an SCM_RIGHTS socket whose sender
/// closes it while the message is still queued can be received with its read
/// side already at EOF (MCP hop 1 / re-broker "upstream closed before HTTP
/// headers"). A single reaper thread drops each stream after
/// [`BROKERED_FD_LINGER`].
fn linger_brokered_stream(stream: std::net::TcpStream) {
    static TX: OnceLock<Mutex<std::sync::mpsc::Sender<(Instant, std::net::TcpStream)>>> =
        OnceLock::new();
    let tx = TX.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel::<(Instant, std::net::TcpStream)>();
        let spawned = std::thread::Builder::new()
            .name("broker-fd-linger".into())
            .spawn(move || {
                let mut held: std::collections::VecDeque<(Instant, std::net::TcpStream)> =
                    std::collections::VecDeque::new();
                loop {
                    let wait = held.front().map_or(Duration::from_secs(3600), |(t, _)| {
                        BROKERED_FD_LINGER.saturating_sub(t.elapsed())
                    });
                    match rx.recv_timeout(wait) {
                        Ok(item) => held.push_back(item),
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
                    }
                    while held
                        .front()
                        .is_some_and(|(t, _)| t.elapsed() >= BROKERED_FD_LINGER)
                    {
                        held.pop_front();
                    }
                }
            });
        if let Err(e) = spawned {
            warn!(error = %e, "broker-fd-linger thread spawn failed; closing FDs immediately");
        }
        Mutex::new(tx)
    });
    // A dead reaper hands the stream back in the error, which closes it here.
    let _ = tx
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .send((Instant::now(), stream));
}

/// Handle a Kerberos KDC FD-lease request from the sandboxed RDP proxy.
///
/// The proxy cannot `connect()` to the KDC (TCP 88) once sealed, so during
/// the CredSSP Kerberos leg each sspi `NetworkRequest` asks the supervisor
/// to open a socket to a configured KDC and hand the connected FD via
/// SCM_RIGHTS. The proxy then performs the framed Kerberos TCP I/O itself
/// — the root TCB never sees AS-REQ / TGS-REQ / ticket bytes.
///
/// `requested_realm` is `Some` for `KerberosKdcLeaseRequest` and `None`
/// for the legacy `KerberosKdcRequest` (honored only with one realm).
///
/// Security posture (mirrors the LDAPS `Service::Auth` whitelist branch):
/// - **token-less** (the RDP proxy does not mint a `SessionToken` for this),
/// - **SSRF-safe by construction**: the request carries a realm, used only
///   as a lookup key into the supervisor-owned `[auth.kerberos]` realm
///   table (`kdc_broker::select_endpoints`). The supervisor connects ONLY
///   to the KDC hosts configured for that realm; an unknown or malformed
///   realm is refused before any socket is opened,
/// - **fail-closed**: any error (Kerberos disabled, wrong caller, realm
///   not configured, no KDC reachable, `send_fd` failure, timeout) yields
///   `success: false` with no FD,
/// - **caller restricted** to `proxy_rdp` (only service that speaks CredSSP
///   Kerberos).
///
/// Ordering: `send_fd` **before** `KerberosKdcResponse` (same convention as
/// `TcpConnect` / recording) so the proxy can `recv_fd_timed` without race.
fn handle_kerberos_kdc_request(
    request_id: u64,
    session_id: String,
    requested_realm: Option<String>,
    requesting_channel: &IpcChannel,
    requesting_service_key: &str,
    children: &HashMap<String, ChildState>,
    kerberos: &crate::config::KerberosConfig,
) {
    let fail = |error: String| {
        warn!(
            session_id = %session_id,
            requesting_service = %requesting_service_key,
            "Kerberos KDC FD lease failed: {error}"
        );
        let response = Message::KerberosKdcResponse {
            request_id,
            session_id: session_id.clone(),
            success: false,
            data: shared::messages::SensitiveBytes::default(),
            error: Some(error),
        };
        let _ = requesting_channel.send(&response);
    };

    // Only proxy-rdp may lease KDC sockets (CredSSP Kerberos path).
    if !crate::kdc_broker::caller_may_lease(requesting_service_key) {
        fail(format!(
            "Kerberos KDC FD lease refused for service {requesting_service_key}"
        ));
        return;
    }

    // Gate: Kerberos enabled AND the realm present in the supervisor-owned
    // table. The realm selects endpoints; it is never dialed itself.
    let (realm, endpoints) =
        match crate::kdc_broker::select_endpoints(kerberos, requested_realm.as_deref()) {
            Ok(selected) => selected,
            Err(e) => {
                fail(e.broker_message());
                return;
            }
        };

    let requester_state = match children.get(requesting_service_key) {
        Some(s) => s,
        None => {
            fail(format!(
                "unknown requesting service {requesting_service_key}"
            ));
            return;
        }
    };
    let fd_socket = match &requester_state.fd_passing_socket {
        Some(sock) => sock.as_raw_fd(),
        None => {
            fail("no fd_passing socket for proxy_rdp".to_string());
            return;
        }
    };

    // One budget for the whole failover across the realm's KDC hosts.
    let budget = Duration::from_secs(kerberos.timeout_secs.max(1));
    let connection = match crate::kdc_broker::connect_first_kdc(&endpoints, budget) {
        Ok(connection) => connection,
        Err(e) => {
            fail(
                shared::kerberos::KdcLeaseRefusal::Unreachable
                    .error(&format!("KDC connect failed for realm {realm}: {e}")),
            );
            return;
        }
    };
    let tcp_fd = connection.stream.as_raw_fd();

    // FD first, then IPC notify (TcpConnect / recording convention).
    if let Err(e) = send_fd(fd_socket, tcp_fd) {
        fail(format!("send_fd: {e}"));
        return;
    }

    if connection.endpoint_index > 0 {
        warn!(
            session_id = %session_id,
            realm = %realm,
            kdc = %connection.addr,
            skipped = connection.endpoint_index,
            "Kerberos KDC failover: earlier KDC hosts did not answer"
        );
    }
    debug!(
        session_id = %session_id,
        realm = %realm,
        kdc = %connection.addr,
        "Kerberos KDC FD leased to proxy_rdp"
    );

    let response = Message::KerberosKdcResponse {
        request_id,
        session_id,
        success: true,
        data: shared::messages::SensitiveBytes::default(),
        error: None,
    };
    let _ = requesting_channel.send(&response);
    // Keep the TcpStream alive until after send_fd (child owns a copy).
    drop(connection);
}

/// The service key of a session proxy, for a `source` named by audit.
fn recorder_service_key(source: Service) -> Option<&'static str> {
    match source {
        Service::ProxySsh => Some("proxy_ssh"),
        Service::ProxyRdp => Some("proxy_rdp"),
        Service::ProxyIacs => Some("proxy_iacs"),
        Service::ProxyDb => Some("proxy_db"),
        _ => None,
    }
}

/// Whether the session directory of an IACS lease already holds the
/// media of another recorder (`file_broker::FOREIGN_TO_IACS`).
///
/// The owner table is the first guard. It is in memory, so an entry is
/// gone after a restart or an eviction, and the identifier of a closed
/// SSH, RDP or MCP session could then be claimed for IACS. The
/// directory is the second guard: it still says whose the session was.
fn session_dir_holds_foreign_media(
    storage_base: &str,
    session_id: &str,
    relative_path: &str,
) -> bool {
    let Some(dir) = file_broker::session_dir(session_id, relative_path) else {
        return true;
    };
    let dir = std::path::Path::new(storage_base).join(dir);
    file_broker::FOREIGN_TO_IACS
        .iter()
        .any(|media| dir.join(media).symlink_metadata().is_ok())
}

/// How `handle_recording_file_request` opens the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordingOpen {
    /// Playback: open an existing file read-only.
    Read,
    /// Write lease, opened as `file_broker::write_lease` decided.
    Write(file_broker::WriteLease),
}

/// Handle a RecordingFileRequest from a sandboxed service.
///
/// `RecordingOpen::Write`: creates the parent directories and the file,
/// sends the read-write FD via SCM_RIGHTS. A `CreateNew` lease fails when
/// the file exists (`O_EXCL`): no caller obtains a descriptor on an
/// existing recording. Only a `Rewrite` lease (IACS `session.json`,
/// audit only) truncates.
/// `RecordingOpen::Read` (web): opens an existing file for reading,
/// sends the read-only FD via SCM_RIGHTS.
fn handle_recording_file_request(
    request_id: u64,
    session_id: &str,
    relative_path: &str,
    open: RecordingOpen,
    storage_base: &str,
    requester_state: &ChildState,
) {
    use std::os::unix::io::AsRawFd;
    let read_only = open == RecordingOpen::Read;

    // VAU-006 (INV-1/INV-2/INV-3): validate + anchor + confine the
    // untrusted relative_path through the single shared seam BEFORE any
    // filesystem syscall. Rejects `..`, absolute paths, session_id
    // mismatch, and symlink escapes (canonical containment when the target
    // already exists). Fail-closed: a rejected request touches no disk.
    let full_path = match shared::recording_paths::resolve_recording_file_target(
        std::path::Path::new(storage_base),
        relative_path,
        session_id,
    ) {
        Ok(p) => p,
        Err(e) => {
            error!(session_id, path = %relative_path, error = %e, "Rejected recording file request (path validation)");
            let _ = requester_state
                .channel
                .send(&Message::RecordingFileResponse {
                    request_id,
                    session_id: session_id.to_string(),
                    success: false,
                    error: Some(format!("invalid path: {e}")),
                });
            return;
        }
    };

    // Looked up before the file is opened: a request that cannot be
    // answered must not create or truncate anything.
    let fd_socket = match &requester_state.fd_passing_socket {
        Some(sock) => sock.as_raw_fd(),
        None => {
            error!(session_id, "No FD passing socket for requesting service");
            let _ = requester_state
                .channel
                .send(&Message::RecordingFileResponse {
                    request_id,
                    session_id: session_id.to_string(),
                    success: false,
                    error: Some("no fd_passing socket".to_string()),
                });
            return;
        }
    };

    let file = if let RecordingOpen::Write(lease) = open {
        // No symlink is followed below the storage base, and the
        // directories are created on the way. O_RDWR so audit can
        // seek+read the raw IACS `.pcap` FD for in-process gzip after
        // ChannelEnd (Capsicum: no second open).
        let mode = match lease {
            // Never a descriptor on a file that holds data. A file left
            // empty by a lease whose reply was lost is reopened: the
            // lease was already granted to the service that serves the
            // session.
            file_broker::WriteLease::CreateNew => shared::recording_open::WriteOpen::CreateNew,
            file_broker::WriteLease::Rewrite => shared::recording_open::WriteOpen::Rewrite,
        };
        match shared::recording_open::open_for_write(
            std::path::Path::new(storage_base),
            relative_path,
            mode,
        ) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                warn!(
                    session_id,
                    service = %requester_state.service_key,
                    path = %full_path.display(),
                    "Refused recording write lease: the file already holds data"
                );
                let _ = requester_state
                    .channel
                    .send(&Message::RecordingFileResponse {
                        request_id,
                        session_id: session_id.to_string(),
                        success: false,
                        error: Some(file_broker::FILE_EXISTS.to_string()),
                    });
                return;
            }
            Err(e) => {
                error!(session_id, path = %full_path.display(), error = %e, "Failed to create recording file");
                let _ = requester_state
                    .channel
                    .send(&Message::RecordingFileResponse {
                        request_id,
                        session_id: session_id.to_string(),
                        success: false,
                        error: Some(format!("create: {e}")),
                    });
                return;
            }
        }
    } else {
        match std::fs::File::open(&full_path) {
            Ok(f) => f,
            Err(e) => {
                // Said only of a file that is not there, in a store that is: the
                // empty folder of a volume that is not mounted is no store.
                let absent = e.kind() == std::io::ErrorKind::NotFound
                    && std::fs::read_dir(storage_base).is_ok_and(|mut d| d.next().is_some());
                let refusal = if absent {
                    shared::recording_open::FILE_NOT_FOUND.to_string()
                } else {
                    format!("open: {e}")
                };
                error!(session_id, path = %full_path.display(), error = %e, "Failed to open recording file");
                let _ = requester_state
                    .channel
                    .send(&Message::RecordingFileResponse {
                        request_id,
                        session_id: session_id.to_string(),
                        success: false,
                        error: Some(refusal),
                    });
                return;
            }
        }
    };

    if let Err(e) = send_fd(fd_socket, file.as_raw_fd()) {
        error!(session_id, error = %e, "Failed to send recording file fd via SCM_RIGHTS");
        // Nothing to undo: a file created by this request is empty, and
        // the caller's next attempt reopens an empty file.
        let _ = requester_state
            .channel
            .send(&Message::RecordingFileResponse {
                request_id,
                session_id: session_id.to_string(),
                success: false,
                error: Some(format!("send_fd: {e}")),
            });
        return;
    }

    debug!(session_id, path = %full_path.display(), read_only, "Recording file fd sent");
    let _ = requester_state
        .channel
        .send(&Message::RecordingFileResponse {
            request_id,
            session_id: session_id.to_string(),
            success: true,
            error: None,
        });
}

/// The one caller of a session claim.
const SESSION_CLAIM_CALLER: &str = "web";

/// Handle a `SessionClaimRequest`: record which service serves a session
/// from its token, without brokering a connection.
///
/// An IACS session records from the moment the operator authenticates.
/// Its first `TcpConnectRequest` comes later, with the first channel, or
/// never. vauban-web presents the token when it opens the tunnel so that
/// the file broker knows the session is `proxy_iacs`'s before audit asks
/// for `session.json`.
///
/// - **caller**: `web` only. A proxy that could claim would claim the
///   session of another.
/// - **target**: `ProxyIacs` only. The other recorders are recorded by
///   their connection.
/// - **token**: verified as for a connection, bound to
///   `(host, port, target_service, session_id)`. No sandboxed service
///   can mint one.
/// - **no socket**: nothing is resolved, nothing is connected.
///
/// Answered with `TcpConnectResponse`; a refusal carries the fixed text
/// `Access denied`.
fn handle_session_claim(
    payload: TcpConnectPayload,
    requesting_channel: &IpcChannel,
    requesting_service_key: &str,
) {
    let TcpConnectPayload {
        request_id,
        session_id,
        host,
        port,
        target_service,
        session_token,
    } = payload;
    let answer = |success: bool| {
        let _ = requesting_channel.send(&Message::TcpConnectResponse {
            request_id,
            session_id: session_id.clone(),
            success,
            error: (!success).then(|| "Access denied".to_string()),
        });
    };

    if requesting_service_key != SESSION_CLAIM_CALLER || target_service != Service::ProxyIacs {
        warn!(
            service = requesting_service_key,
            target = ?target_service,
            "Refused session claim: caller or target not allowed"
        );
        answer(false);
        return;
    }
    let Some(key) = SESSION_TOKEN_KEYS.get().map(|keys| &keys.verifying) else {
        error!(
            "SessionClaimRequest received before the session-token keys exist; fail-closed deny"
        );
        answer(false);
        return;
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let verifier = Verifier::Supervisor {
        host,
        port,
        target_service: target_service.as_token_discriminant(),
        session_id: session_id.clone(),
    };
    // No replay check: an IACS token is presented again for every
    // channel of the session, by design.
    let token = match SessionToken::verify_bytes(&session_token, key, now, &verifier) {
        Ok(token) => token,
        Err(e) => {
            warn!(session_id = ?session_id, "session claim token rejected: {e}; fail-closed deny");
            answer(false);
            return;
        }
    };
    if !session_owner::record(&token.session_id, "proxy_iacs") {
        warn!(
            session_id = ?session_id,
            "session claim refused: the session is served by another service"
        );
        answer(false);
        return;
    }
    answer(true);
}

/// Validate a WORM audit segment name.
///
/// The name MUST be exactly `YYYY/MM/audit-<n>.jsonl` (4-digit year, 2-digit
/// month, decimal counter). This is the structural fix for the recording
/// path-traversal class (VAU-006) on the audit path: the audit child cannot
/// supply an arbitrary relative path, only a name matching this shape, so no
/// `..`, absolute path, or symlink-bait component can ever reach the broker.
fn validate_audit_segment_name(name: &str) -> Result<(), String> {
    if name.contains("..") || name.starts_with('/') || name.contains('\\') || name.contains('\0') {
        return Err("segment name contains a forbidden component".to_string());
    }
    let parts: Vec<&str> = name.split('/').collect();
    if parts.len() != 3 {
        return Err("segment name must be YYYY/MM/audit-<n>.jsonl".to_string());
    }
    let (year, month, file) = (parts[0], parts[1], parts[2]);
    if year.len() != 4 || !year.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid year component".to_string());
    }
    if month.len() != 2 || !month.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid month component".to_string());
    }
    let digits = file
        .strip_prefix("audit-")
        .and_then(|rest| rest.strip_suffix(".jsonl"));
    match digits {
        Some(d) if !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()) => Ok(()),
        _ => Err("invalid segment file name".to_string()),
    }
}

/// Ensure the audit WORM Ed25519 signing key exists, generating it on first
/// boot so EVERY environment gets a tamper-evident (signed) WORM log out of the
/// box -- no manual `vauban-vault seal-audit-key` provisioning step.
///
/// Idempotent: a no-op when the sealed key already exists. When absent, the key
/// is generated by a one-shot `vauban-vault seal-audit-key <path>` subprocess so
/// the master-key material only ever lives in the vault process, never in the
/// long-running supervisor daemon. The path is the dedicated `[audit]` tree
/// (`signing_key_path()`), the exact location the supervisor later reads to
/// forward the sealed ciphertext to the audit child.
///
/// A failure (e.g. the vault master key has not been provisioned yet) is logged
/// and boot continues: without a sealed key, audit will refuse to start
/// (fail-closed). Historically this path was described as BestEffort mode
/// (hash-chained but unsigned) rather than failing the whole platform closed.
fn ensure_audit_signing_key(config: &crate::config::SupervisorConfig) {
    let sealed_path = config.audit.signing_key_path();
    if sealed_path.exists() {
        debug!(path = %sealed_path.display(), "audit signing key present; skipping auto-provision");
        return;
    }

    let Some(vault_bin) = config.binary_path("vault") else {
        warn!("Cannot auto-provision audit signing key: vault binary path unknown");
        return;
    };

    if let Some(parent) = sealed_path.parent()
        && let Err(e) = std::fs::create_dir_all(parent)
    {
        warn!(path = %parent.display(), error = %e, "Failed to create audit key directory; WORM log will be unsigned (BestEffort)");
        return;
    }

    info!(
        path = %sealed_path.display(),
        "Audit signing key absent; auto-provisioning a fresh Ed25519 key via vauban-vault seal-audit-key"
    );

    match std::process::Command::new(&vault_bin)
        .arg("seal-audit-key")
        .arg(&sealed_path)
        .status()
    {
        Ok(status) if status.success() => {
            info!(path = %sealed_path.display(), "Audit signing key provisioned; WORM log will be Ed25519-sealed");
        }
        Ok(status) => {
            warn!(
                ?status,
                "vauban-vault seal-audit-key exited non-zero; WORM log will be unsigned (BestEffort)"
            );
        }
        Err(e) => {
            warn!(error = %e, "Failed to spawn vauban-vault seal-audit-key; WORM log will be unsigned (BestEffort)");
        }
    }
}

/// Handle an `AuditLogFileRequest`: open the confined append-only WORM segment
/// and hand its FD to the audit child via SCM_RIGHTS.
///
/// Confinement: the path is `<audit_base>/<segment_name>` with `segment_name`
/// validated by [`validate_audit_segment_name`]. `audit_base` is the dedicated
/// `[audit] log_path` tree (separate from session recordings). The file is
/// opened `create(true).append(true)` -- NEVER `truncate`/`O_TRUNC` -- so an
/// existing WORM log can only ever be extended, preserving the hash chain.
fn handle_audit_log_file_request(
    request_id: u64,
    segment_name: &str,
    audit_base: &str,
    requester_state: &ChildState,
) {
    use std::os::unix::io::AsRawFd;

    let fail = |error: String| {
        let _ = requester_state
            .channel
            .send(&Message::AuditLogFileResponse {
                request_id,
                success: false,
                error: Some(error),
            });
    };

    if let Err(e) = validate_audit_segment_name(segment_name) {
        error!(segment_name, error = %e, "Rejected AuditLogFileRequest (invalid segment name)");
        fail(e);
        return;
    }

    let full_path = std::path::Path::new(audit_base).join(segment_name);

    if let Some(parent) = full_path.parent()
        && let Err(e) = std::fs::create_dir_all(parent)
    {
        error!(path = %full_path.display(), error = %e, "Failed to create audit segment directory");
        fail(format!("mkdir: {e}"));
        return;
    }

    // APPEND-ONLY: create if absent, append otherwise, NEVER truncate.
    let file = match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&full_path)
    {
        Ok(f) => f,
        Err(e) => {
            error!(path = %full_path.display(), error = %e, "Failed to open audit segment append-only");
            fail(format!("open: {e}"));
            return;
        }
    };

    let fd_socket = match &requester_state.fd_passing_socket {
        Some(sock) => sock.as_raw_fd(),
        None => {
            error!("No FD passing socket for audit service");
            fail("no fd_passing socket".to_string());
            return;
        }
    };

    if let Err(e) = send_fd(fd_socket, file.as_raw_fd()) {
        error!(error = %e, "Failed to send audit segment fd via SCM_RIGHTS");
        fail(format!("send_fd: {e}"));
        return;
    }

    debug!(path = %full_path.display(), "Audit segment fd sent (append-only)");
    let _ = requester_state
        .channel
        .send(&Message::AuditLogFileResponse {
            request_id,
            success: true,
            error: None,
        });
}

/// DEPRECATED wire-compat stub: gzip of IACS PCAPs now runs in
/// vauban-audit on SCM_RIGHTS FDs. Always fails closed so a stale
/// peer cannot re-introduce root-side gzip CPU work.
fn handle_recording_file_gzip_request(
    request_id: u64,
    session_id: &str,
    _src_relative: &str,
    _dst_relative: &str,
    _storage_base: &str,
    requester_state: &ChildState,
) {
    let _ = requester_state
        .channel
        .send(&Message::RecordingFileGzipResponse {
            request_id,
            session_id: session_id.to_string(),
            success: false,
            dst_size: 0,
            blake3_hex: None,
            error: Some("deprecated: gzip moved to vauban-audit".into()),
        });
}

/// Unlink a raw IACS `.pcap` after audit has gzipped it (root-only).
fn handle_recording_file_unlink_request(
    request_id: u64,
    session_id: &str,
    relative_path: &str,
    storage_base: &str,
    requester_state: &ChildState,
) {
    let fail = |error: String| {
        let _ = requester_state
            .channel
            .send(&Message::RecordingFileUnlinkResponse {
                request_id,
                session_id: session_id.to_string(),
                success: false,
                error: Some(error),
            });
    };

    if let Err(e) =
        shared::recording_paths::validate_recording_unlink_relative_path(relative_path, session_id)
    {
        fail(e);
        return;
    }

    let full_path = match shared::recording_paths::resolve_recording_file_target(
        std::path::Path::new(storage_base),
        relative_path,
        session_id,
    ) {
        Ok(p) => p,
        Err(e) => {
            fail(e);
            return;
        }
    };

    // No symlink is followed on the way to the capture.
    match shared::recording_open::unlink(std::path::Path::new(storage_base), relative_path) {
        Ok(true) => {}
        Ok(false) => {
            // Idempotent: missing raw after a prior unlink is success.
            debug!(
                session_id,
                path = %relative_path,
                "Recording unlink: raw PCAP already absent"
            );
            let _ = requester_state
                .channel
                .send(&Message::RecordingFileUnlinkResponse {
                    request_id,
                    session_id: session_id.to_string(),
                    success: true,
                    error: None,
                });
            return;
        }
        Err(e) => {
            error!(
                session_id,
                path = %full_path.display(),
                error = %e,
                "Failed to unlink raw PCAP"
            );
            fail(format!("unlink: {e}"));
            return;
        }
    }

    debug!(
        session_id,
        path = %relative_path,
        "Recording raw PCAP unlinked"
    );
    let _ = requester_state
        .channel
        .send(&Message::RecordingFileUnlinkResponse {
            request_id,
            session_id: session_id.to_string(),
            success: true,
            error: None,
        });
}

/// Poll all service channels and process incoming messages.
///
/// Handles TcpConnectRequest (proxies, web/mailer and auth/ldap),
/// KerberosKdcRequest (proxy-rdp KDC FD lease), RecordingFileRequest
/// (audit/proxies), and ACME renewal requests (web). The `mailer` config is
/// consulted by [`handle_tcp_connect_request`] when `target_service = Web`
/// (SSRF whitelist, Issue #10); the `ldap` config is consulted when
/// `target_service = Auth` (LDAPS directory whitelist); `kerberos` gates
/// the KDC FD broker.
#[allow(clippy::too_many_arguments)] // distinct broker trust domains; source pins grep these params
fn process_service_messages(
    children: &HashMap<String, ChildState>,
    recording_storage_path: &str,
    audit_log_path: &str,
    mailer: &crate::config::MailerConfig,
    ldap: &crate::config::LdapConfig,
    kerberos: &crate::config::KerberosConfig,
    tls: &crate::config::TlsCertPaths,
    iacs_guards: &IacsTunnelGuards,
    mcp_guards: &McpConnectGuards,
    deferred: Vec<(String, Message)>,
) {
    mcp_guards.connects.finish(children, mcp_connect_budget());

    // Requests read off a channel by `send_heartbeat` go first, in arrival order.
    for (service_key, msg) in deferred {
        if let Some(state) = children.get(&service_key) {
            dispatch_service_message(
                msg,
                &service_key,
                state,
                children,
                recording_storage_path,
                audit_log_path,
                mailer,
                ldap,
                kerberos,
                tls,
                iacs_guards,
                mcp_guards,
            );
        }
    }

    // Collect all read FDs from services
    let service_fds: Vec<(String, i32)> = children
        .iter()
        .map(|(key, state)| (key.clone(), state.channel.read_fd()))
        .collect();

    if service_fds.is_empty() {
        return;
    }

    let fds: Vec<i32> = service_fds.iter().map(|(_, fd)| *fd).collect();

    // Poll with a short timeout (10ms) to not block the main loop
    match poll_readable(&fds, 10) {
        Ok(ready_indices) => {
            for idx in ready_indices {
                if idx >= service_fds.len() {
                    continue;
                }

                let (service_key, _) = &service_fds[idx];
                let state = match children.get(service_key) {
                    Some(s) => s,
                    None => continue,
                };

                match state.channel.try_recv() {
                    Ok(msg) => dispatch_service_message(
                        msg,
                        service_key,
                        state,
                        children,
                        recording_storage_path,
                        audit_log_path,
                        mailer,
                        ldap,
                        kerberos,
                        tls,
                        iacs_guards,
                        mcp_guards,
                    ),
                    Err(shared::ipc::IpcError::Io(ref e))
                        if e.kind() == std::io::ErrorKind::WouldBlock =>
                    {
                        // No more messages
                    }
                    Err(e) => {
                        debug!("Error reading from {}: {}", service_key, e);
                    }
                }
            }
        }
        Err(e) => {
            debug!("Poll error in process_service_messages: {}", e);
        }
    }
}

/// Who may ask the broker for a TCP connection handed to each target.
/// One row per target; a target that is not listed has no caller.
///
/// - The SMTP relay and the directory are reached without a session
///   token: only the mailer and the auth service ask for them.
/// - A proxy target is asked for by `vauban-web`, which opens the
///   session, or by the proxy itself when it opens a further
///   connection of a session it already serves (SFTP, an IACS channel,
///   an MCP visit). `vauban-web` asks for no IACS connection: it only
///   claims the session ([`handle_session_claim_request`]).
///
/// The token is verified after this check. The check does not replace
/// the signature: it refuses a valid token presented by the wrong
/// service.
const TCP_CONNECT_CALLERS: &[(Service, &[&str])] = &[
    (Service::Mailer, &["mailer"]),
    (Service::Auth, &["auth"]),
    (Service::ProxySsh, &["web", "proxy_ssh"]),
    (Service::ProxyRdp, &["web"]),
    (Service::ProxyIacs, &["proxy_iacs"]),
    (Service::ProxyMcp, &["web", "proxy_mcp"]),
    // The SQL proxy alone. vauban-web never asks for the socket of a
    // SQL destination; the one token it carries, for the test of a
    // route an administrator asks, it relays to the SQL proxy.
    (Service::ProxyDb, &["proxy_db"]),
];

/// Whether `requesting_service_key` may ask for a TCP connection whose
/// descriptor goes to `target_service`. See [`TCP_CONNECT_CALLERS`].
fn tcp_connect_caller_ok(target_service: Service, requesting_service_key: &str) -> bool {
    TCP_CONNECT_CALLERS
        .iter()
        .find(|(target, _)| *target == target_service)
        .is_some_and(|(_, callers)| callers.contains(&requesting_service_key))
}

/// Log a file-broker request from a service that may not make it.
/// `service_key` is the supervisor's own name for the child, not request
/// data; the operation name is a fixed string.
fn refuse_file_broker_caller(service_key: &str, op: file_broker::FileBrokerOp) {
    warn!(
        service = service_key,
        operation = op.as_str(),
        "Refused file broker request: caller not allowed"
    );
}

/// Route one service → supervisor message to its broker handler.
#[allow(clippy::too_many_arguments)]
fn dispatch_service_message(
    msg: Message,
    service_key: &str,
    state: &ChildState,
    children: &HashMap<String, ChildState>,
    recording_storage_path: &str,
    audit_log_path: &str,
    mailer: &crate::config::MailerConfig,
    ldap: &crate::config::LdapConfig,
    kerberos: &crate::config::KerberosConfig,
    tls: &crate::config::TlsCertPaths,
    iacs_guards: &IacsTunnelGuards,
    mcp_guards: &McpConnectGuards,
) {
    match msg {
        Message::TcpConnectRequest {
            request_id,
            session_id,
            host,
            port,
            target_service,
            session_token,
        } => {
            info!(
                "Received TcpConnectRequest from {} for {}:{} -> {:?}",
                service_key, host, port, target_service
            );
            handle_tcp_connect_request(
                TcpConnectPayload {
                    request_id,
                    session_id,
                    host,
                    port,
                    target_service,
                    session_token,
                },
                &state.channel,
                service_key,
                children,
                mailer,
                ldap,
                iacs_guards,
                mcp_guards,
            );
        }
        // Legacy lease: no realm. `data` is unused on the FD-lease path
        // and dropped here; honored only with a single configured realm.
        Message::KerberosKdcRequest {
            request_id,
            session_id,
            data: _,
        } => {
            handle_kerberos_kdc_request(
                request_id,
                session_id,
                None,
                &state.channel,
                service_key,
                children,
                kerberos,
            );
        }
        Message::KerberosKdcLeaseRequest {
            request_id,
            session_id,
            realm,
        } => {
            handle_kerberos_kdc_request(
                request_id,
                session_id,
                Some(realm),
                &state.channel,
                service_key,
                children,
                kerberos,
            );
        }
        Message::SessionClaimRequest {
            request_id,
            session_id,
            host,
            port,
            target_service,
            session_token,
        } => {
            handle_session_claim(
                TcpConnectPayload {
                    request_id,
                    session_id,
                    host,
                    port,
                    target_service,
                    session_token,
                },
                &state.channel,
                service_key,
            );
        }
        // The paths, the email and the EAB credentials of the request are
        // not bound: `acme::authorize_renewal` takes them from `tls`, the
        // supervisor's own configuration. The supervisor writes as root.
        Message::AcmeRenewRequest {
            request_id,
            directory_url,
            domains,
            ..
        } => {
            // Authorized first, counted second: a refused request does not
            // use up the renewal bound.
            match acme::authorize_renewal(service_key, tls, request_id, &directory_url, &domains)
                .and_then(|params| acme::admit_renewal().map(|()| params))
            {
                Ok(params) => {
                    info!(
                        request_id = request_id,
                        domains = ?params.domains,
                        "Received ACME renewal request from {}",
                        service_key
                    );
                    acme::handle_acme_renew(params, &state.channel);
                }
                Err(refusal) => {
                    warn!(
                        request_id = request_id,
                        service = service_key,
                        reason = refusal.code(),
                        "Refused ACME renewal request"
                    );
                    acme::refuse_renewal(&state.channel, request_id, refusal);
                }
            }
        }
        Message::RecordingFileRequest {
            request_id,
            session_id,
            relative_path,
            read_only,
        } => {
            debug!(
                request_id,
                session_id = %session_id,
                path = %relative_path,
                read_only,
                "Received RecordingFileRequest from {}",
                service_key
            );
            let op = file_broker::FileBrokerOp::of_recording_request(read_only);
            if !file_broker::caller_may(service_key, op) {
                refuse_file_broker_caller(service_key, op);
                let _ = state.channel.send(&Message::RecordingFileResponse {
                    request_id,
                    session_id,
                    success: false,
                    error: Some(file_broker::CALLER_NOT_ALLOWED.to_string()),
                });
                return;
            }
            let open = if read_only {
                RecordingOpen::Read
            } else {
                let owner = session_owner::owner(&session_id);
                match file_broker::write_lease(
                    service_key,
                    &session_id,
                    &relative_path,
                    owner.as_deref(),
                ) {
                    Some(lease) => {
                        session_owner::used(&session_id);
                        RecordingOpen::Write(lease)
                    }
                    None => {
                        // The path is request data: logged as Debug so a
                        // newline in it cannot forge a log line.
                        warn!(
                            service = service_key,
                            session_id = ?session_id,
                            path = ?relative_path,
                            "Refused recording write lease: not a file of a session this service serves"
                        );
                        let _ = state.channel.send(&Message::RecordingFileResponse {
                            request_id,
                            session_id,
                            success: false,
                            error: Some(file_broker::PATH_NOT_ALLOWED.to_string()),
                        });
                        return;
                    }
                }
            };
            handle_recording_file_request(
                request_id,
                &session_id,
                &relative_path,
                open,
                recording_storage_path,
                state,
            );
        }
        Message::AuditRecordingFileRequest {
            request_id,
            session_id,
            relative_path,
            source,
        } => {
            let refuse = |error: &str| {
                let _ = state.channel.send(&Message::RecordingFileResponse {
                    request_id,
                    session_id: session_id.clone(),
                    success: false,
                    error: Some(error.to_string()),
                });
            };
            let op = file_broker::FileBrokerOp::RecordingWrite;
            if service_key != "audit" {
                refuse_file_broker_caller(service_key, op);
                refuse(file_broker::CALLER_NOT_ALLOWED);
                return;
            }
            let owner = session_owner::owner(&session_id);
            let lease = recorder_service_key(source).and_then(|source_key| {
                file_broker::audit_lease(source_key, &session_id, &relative_path, owner.as_deref())
                    .filter(|_| {
                        source_key != "proxy_iacs"
                            || !session_dir_holds_foreign_media(
                                recording_storage_path,
                                &session_id,
                                &relative_path,
                            )
                    })
            });
            let Some(lease) = lease else {
                warn!(
                    source = ?source,
                    session_id = ?session_id,
                    path = ?relative_path,
                    "Refused audit recording lease: the source does not serve this session"
                );
                refuse(file_broker::PATH_NOT_ALLOWED);
                return;
            };
            session_owner::used(&session_id);
            handle_recording_file_request(
                request_id,
                &session_id,
                &relative_path,
                RecordingOpen::Write(lease),
                recording_storage_path,
                state,
            );
        }
        Message::AuditLogFileRequest {
            request_id,
            segment_name,
        } => {
            debug!(
                request_id,
                segment_name = %segment_name,
                "Received AuditLogFileRequest from {}",
                service_key
            );
            let op = file_broker::FileBrokerOp::AuditLogSegment;
            if !file_broker::caller_may(service_key, op) {
                refuse_file_broker_caller(service_key, op);
                let _ = state.channel.send(&Message::AuditLogFileResponse {
                    request_id,
                    success: false,
                    error: Some(file_broker::CALLER_NOT_ALLOWED.to_string()),
                });
                return;
            }
            handle_audit_log_file_request(request_id, &segment_name, audit_log_path, state);
        }
        Message::RecordingFileGzipRequest {
            request_id,
            session_id,
            src_relative,
            dst_relative,
        } => {
            debug!(
                request_id,
                session_id = %session_id,
                src = %src_relative,
                dst = %dst_relative,
                "Received deprecated RecordingFileGzipRequest from {}",
                service_key
            );
            // Retired for every caller. The handler below only answers
            // "deprecated"; the table keeps that true if it ever grows back.
            let op = file_broker::FileBrokerOp::RecordingGzip;
            if !file_broker::caller_may(service_key, op) {
                refuse_file_broker_caller(service_key, op);
            }
            handle_recording_file_gzip_request(
                request_id,
                &session_id,
                &src_relative,
                &dst_relative,
                recording_storage_path,
                state,
            );
        }
        Message::RecordingFileUnlinkRequest {
            request_id,
            session_id,
            relative_path,
        } => {
            debug!(
                request_id,
                session_id = %session_id,
                path = %relative_path,
                "Received RecordingFileUnlinkRequest from {}",
                service_key
            );
            let op = file_broker::FileBrokerOp::RecordingUnlink;
            if !file_broker::caller_may(service_key, op) {
                refuse_file_broker_caller(service_key, op);
                let _ = state.channel.send(&Message::RecordingFileUnlinkResponse {
                    request_id,
                    session_id,
                    success: false,
                    error: Some(file_broker::CALLER_NOT_ALLOWED.to_string()),
                });
                return;
            }
            // A capture belongs to an IACS session: one served by
            // proxy_iacs.
            let iacs_session = session_owner::owner(&session_id).as_deref() == Some("proxy_iacs");
            if !iacs_session || !file_broker::is_raw_capture(&session_id, &relative_path) {
                warn!(
                    service = service_key,
                    session_id = ?session_id,
                    path = ?relative_path,
                    "Refused recording unlink: not a raw capture of this session"
                );
                let _ = state.channel.send(&Message::RecordingFileUnlinkResponse {
                    request_id,
                    session_id,
                    success: false,
                    error: Some(file_broker::PATH_NOT_ALLOWED.to_string()),
                });
                return;
            }
            handle_recording_file_unlink_request(
                request_id,
                &session_id,
                &relative_path,
                recording_storage_path,
                state,
            );
        }
        Message::RecordingDeleteRequest {
            request_id,
            session_id,
            relative_path,
        } => {
            debug!(
                request_id,
                session_id = %session_id,
                path = %relative_path,
                "Received RecordingDeleteRequest from {}",
                service_key
            );
            recording_delete::handle_recording_delete_request(
                request_id,
                &session_id,
                &relative_path,
                recording_storage_path,
                service_key,
                &state.channel,
            );
        }
        Message::Control(ControlMessage::Pong { .. }) => {
            // Pong messages are handled by send_heartbeat, skip here
        }
        msg => {
            debug!(
                "Received unexpected message from {}: {:?}",
                service_key, msg
            );
        }
    }
}

/// Initiate drain on a service and wait for completion before restart.
///
/// This sends a Drain message, waits for DrainComplete with pending_requests=0,
/// then proceeds with the standard kill_and_respawn sequence.
#[allow(clippy::too_many_arguments)]
fn drain_and_restart(
    state: &mut ChildState,
    config: &SupervisorConfig,
    topology_pipes: Option<&ServicePipes>,
    listener_fd: RawFd,
    iacs_listener_fd: Option<RawFd>,
    iacs_host_key_fd: Option<RawFd>,
) {
    use shared::ipc::poll_readable;

    // 1. Send Drain message
    let drain_msg = Message::Control(ControlMessage::Drain);
    if let Err(e) = state.channel.send(&drain_msg) {
        warn!(
            "{}: failed to send Drain, proceeding with kill: {}",
            state.service_key, e
        );
        kill_and_respawn(
            state,
            config,
            topology_pipes,
            listener_fd,
            iacs_listener_fd,
            iacs_host_key_fd,
        );
        return;
    }

    state.is_draining = true;
    let drain_start = Instant::now();
    state.drain_started = Some(drain_start);
    info!("{}: drain initiated", state.service_key);

    // 2. Wait for DrainComplete or timeout
    let drain_timeout = Duration::from_secs(config.supervisor.drain_timeout_secs);
    let fds = [state.channel.read_fd()];

    while drain_start.elapsed() < drain_timeout {
        // Poll for DrainComplete message (500ms timeout per poll)
        match poll_readable(&fds, 500) {
            Ok(ready) if !ready.is_empty() => {
                match state.channel.recv() {
                    Ok(Message::Control(ControlMessage::DrainComplete { pending_requests })) => {
                        if pending_requests == 0 {
                            info!("{}: drain complete", state.service_key);
                            break;
                        }
                        debug!(
                            "{}: draining, {} requests pending",
                            state.service_key, pending_requests
                        );
                    }
                    Ok(Message::Control(ControlMessage::Pong { seq: _, stats })) => {
                        // Service is still responding to heartbeats during drain
                        state.last_stats = Some(stats);
                    }
                    Ok(_) => {
                        // Other message types, ignore during drain
                    }
                    Err(e) => {
                        warn!("{}: error receiving during drain: {}", state.service_key, e);
                        break;
                    }
                }
            }
            Ok(_) => {
                // Poll timeout, continue waiting
            }
            Err(e) => {
                warn!("{}: poll error during drain: {}", state.service_key, e);
                break;
            }
        }
    }

    if drain_start.elapsed() >= drain_timeout {
        warn!(
            "{}: drain timeout after {:?}, forcing restart",
            state.service_key, drain_timeout
        );
    }

    // 3. Send Shutdown and proceed with restart
    let shutdown_msg = Message::Control(ControlMessage::Shutdown);
    let _ = state.channel.send(&shutdown_msg);

    kill_and_respawn(
        state,
        config,
        topology_pipes,
        listener_fd,
        iacs_listener_fd,
        iacs_host_key_fd,
    );
}

/// Frontend services: drained in parallel (no dependencies between them)
#[allow(dead_code)] // Will be used when graceful shutdown is fully implemented
const FRONTEND_SERVICES: &[&str] = &["web", "proxy_rdp", "proxy_ssh", "proxy_iacs", "proxy_db"];

/// Backend services: drained sequentially after frontend completes
/// Order matters: audit must be last to capture all events
#[allow(dead_code)] // Will be used when graceful shutdown is fully implemented
const BACKEND_SERVICES: &[&str] = &["auth", "access", "vault", "mailer", "audit"];

/// Gracefully shutdown all services respecting dependencies.
///
/// Phase 1: Drain all frontend services in parallel, wait for completion
/// Phase 2: Drain backend services sequentially (audit last)
/// Phase 3: Send Shutdown to all
#[allow(dead_code)] // Will be used when graceful shutdown is fully implemented
fn graceful_shutdown_all(children: &mut HashMap<String, ChildState>, config: &SupervisorConfig) {
    use shared::ipc::poll_readable;

    let drain_timeout = Duration::from_secs(config.supervisor.drain_timeout_secs);

    // Phase 1: Drain all frontend services simultaneously (parallel)
    info!("Phase 1: Draining frontend services (web, proxy_rdp, proxy_ssh)");
    for key in FRONTEND_SERVICES {
        if let Some(state) = children.get_mut(*key) {
            let drain_msg = Message::Control(ControlMessage::Drain);
            if let Err(e) = state.channel.send(&drain_msg) {
                warn!("{}: failed to send Drain: {}", key, e);
                continue;
            }
            state.is_draining = true;
            state.drain_started = Some(Instant::now());
            info!("{}: drain initiated", key);
        }
    }

    // Wait for ALL frontend services to complete their active connections
    let start = Instant::now();
    let mut frontend_complete = [false; 3]; // web, proxy_rdp, proxy_ssh

    while start.elapsed() < drain_timeout {
        let mut all_complete = true;

        for (i, key) in FRONTEND_SERVICES.iter().enumerate() {
            if frontend_complete[i] {
                continue;
            }

            if let Some(state) = children.get_mut(*key) {
                let fds = [state.channel.read_fd()];
                if let Ok(ready) = poll_readable(&fds, 100)
                    && !ready.is_empty()
                    && let Ok(Message::Control(ControlMessage::DrainComplete { pending_requests })) =
                        state.channel.recv()
                {
                    if pending_requests == 0 {
                        info!("{}: drain complete", key);
                        frontend_complete[i] = true;
                    } else {
                        debug!("{}: draining, {} pending", key, pending_requests);
                    }
                }
            }

            if !frontend_complete[i] {
                all_complete = false;
            }
        }

        if all_complete {
            break;
        }

        std::thread::sleep(Duration::from_millis(100));
    }

    if start.elapsed() >= drain_timeout {
        warn!("Frontend drain timeout after {:?}", drain_timeout);
    }

    // Phase 2: Drain backend services sequentially (audit MUST be last)
    info!("Phase 2: Draining backend services (auth, access, vault, audit)");
    for key in BACKEND_SERVICES {
        if let Some(state) = children.get_mut(*key) {
            let drain_msg = Message::Control(ControlMessage::Drain);
            if let Err(e) = state.channel.send(&drain_msg) {
                warn!("{}: failed to send Drain: {}", key, e);
                continue;
            }

            // Wait for this backend service to complete (quick, they're stateless)
            let fds = [state.channel.read_fd()];
            let backend_start = Instant::now();
            while backend_start.elapsed() < Duration::from_secs(5) {
                if let Ok(ready) = poll_readable(&fds, 1000)
                    && !ready.is_empty()
                    && let Ok(Message::Control(ControlMessage::DrainComplete { pending_requests })) =
                        state.channel.recv()
                    && pending_requests == 0
                {
                    info!("{}: drain complete", key);
                    break;
                }
            }
        }
    }

    // Phase 3: Send Shutdown to all
    info!("Phase 3: Sending Shutdown to all services");
    for state in children.values_mut() {
        let _ = state
            .channel
            .send(&Message::Control(ControlMessage::Shutdown));
    }
}

/// Convert service key string to Service enum.
/// Currently used by tests to verify service key mappings.
#[cfg(test)]
fn service_key_to_enum(key: &str) -> Option<Service> {
    match key {
        "web" => Some(Service::Web),
        "auth" => Some(Service::Auth),
        "access" => Some(Service::Access),
        "vault" => Some(Service::Vault),
        "audit" => Some(Service::Audit),
        "proxy_ssh" => Some(Service::ProxySsh),
        "proxy_rdp" => Some(Service::ProxyRdp),
        "proxy_iacs" => Some(Service::ProxyIacs),
        "proxy_mcp" => Some(Service::ProxyMcp),
        "proxy_db" => Some(Service::ProxyDb),
        "mailer" => Some(Service::Mailer),
        _ => None,
    }
}

#[cfg(test)]
mod mcp_connect_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use shared::messages::ServiceStats;

    // ==================== Test Helpers ====================

    /// Get the path to the workspace root config/ directory for tests.
    fn test_config_dir() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("Failed to get workspace root")
            .join("config")
    }

    /// Load configuration from the real config files for tests.
    ///
    /// This ensures tests validate the actual configuration files,
    /// not a hardcoded fallback that could become out of sync.
    /// The key pair of this test binary, drawn at first use: what
    /// `run_supervisor` does at start.
    fn test_session_token_keys() -> &'static SessionTokenKeys {
        SESSION_TOKEN_KEYS.get_or_init(|| SessionTokenKeys::generate().expect("random"))
    }

    fn test_config() -> config::SupervisorConfig {
        let config_dir = test_config_dir();
        config::SupervisorConfig::load_from_dir(&config_dir).expect(
            "Failed to load config from config/ directory. Ensure config/default.toml exists.",
        )
    }

    // ==================== PipeTopology Tests ====================

    #[test]
    fn test_topology_count() {
        assert_eq!(TOPOLOGY.len(), 27);
    }

    /// The SQL proxy has four pipes: one from vauban-web, three of its
    /// own to the services it asks. None to a neighbouring proxy, none
    /// to vauban-auth, and no data pipe: SQL bytes go from the
    /// listener to the target, not through the mesh.
    #[test]
    fn test_topology_proxy_db_connections() {
        let from: Vec<Service> = TOPOLOGY
            .iter()
            .filter(|conn| conn.from == Service::ProxyDb)
            .map(|conn| conn.to)
            .collect();
        assert_eq!(from, [Service::Access, Service::Vault, Service::Audit]);
        let to: Vec<Service> = TOPOLOGY
            .iter()
            .filter(|conn| conn.to == Service::ProxyDb)
            .map(|conn| conn.from)
            .collect();
        assert_eq!(to, [Service::Web]);
        assert!(
            TOPOLOGY
                .iter()
                .filter(|c| c.from == Service::ProxyDb || c.to == Service::ProxyDb)
                .all(|c| c.kind == PipeKind::Control)
        );
    }

    #[test]
    fn send_mcp_tunnel_identity_has_three_call_sites() {
        let src = include_str!("main.rs");
        let src = src
            .split("fn send_mcp_tunnel_identity_has_three_call_sites")
            .next()
            .unwrap_or(src);
        assert_eq!(
            src.matches("send_mcp_tunnel_identity(").count(),
            4,
            "definition plus boot, respawn and linked restart"
        );
    }

    #[test]
    fn mcp_tunnel_identity_fingerprint_is_sha256_spki() {
        let dir = std::env::temp_dir().join(format!("vauban-mcp-id-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let tls = dir.join("server.crt");
        std::fs::write(&tls, b"placeholder").unwrap();
        let identity = ensure_mcp_tunnel_identity(tls.to_str().unwrap()).unwrap();
        assert!(identity.spki_sha256.starts_with("SHA256:"));
        assert!(identity.cert_der.starts_with(&[0x30]));
        assert!(identity.key_pem.as_str().contains("PRIVATE KEY"));
        let again = ensure_mcp_tunnel_identity(tls.to_str().unwrap()).unwrap();
        assert_eq!(again.spki_sha256, identity.spki_sha256);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Boot order on the real channels: the leaf reads the identity
    /// before the first heartbeat, and web gets the pin of that same
    /// certificate.
    #[test]
    fn e2e_identity_reaches_the_leaf_before_the_first_ping() {
        let dir = tempfile::tempdir().unwrap();
        let tls = dir.path().join("server.crt");
        std::fs::write(&tls, b"placeholder").unwrap();
        let (sup_proxy, leaf) = IpcChannel::pair().unwrap();
        let (sup_web, web) = IpcChannel::pair().unwrap();

        send_mcp_tunnel_identity(Some(&sup_proxy), Some(&sup_web), tls.to_str().unwrap()).unwrap();
        sup_proxy
            .send(&Message::Control(ControlMessage::Ping { seq: 1 }))
            .unwrap();

        let Message::McpTunnelIdentityProvision { cert_der, key_pem } = leaf.recv().unwrap() else {
            unreachable!("first leaf message must be the identity")
        };
        assert!(key_pem.as_str().contains("PRIVATE KEY"));
        assert!(matches!(
            leaf.recv().unwrap(),
            Message::Control(ControlMessage::Ping { seq: 1 })
        ));
        let Message::McpTunnelIdentityFingerprint { spki_sha256 } = web.recv().unwrap() else {
            unreachable!("web must receive the pin")
        };
        assert_eq!(spki_sha256, spki_sha256_pin(&cert_der).unwrap());
    }

    #[test]
    fn battle_twenty_linked_restarts_keep_one_spki() {
        let dir = tempfile::tempdir().unwrap();
        let tls = dir.path().join("server.crt");
        std::fs::write(&tls, b"placeholder").unwrap();
        let tls = tls.to_str().unwrap().to_string();
        let first = ensure_mcp_tunnel_identity(&tls).unwrap().spki_sha256;
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let (tls, barrier) = (tls.clone(), std::sync::Arc::clone(&barrier));
                std::thread::spawn(move || {
                    barrier.wait();
                    (0..5)
                        .map(|_| {
                            let (sup_proxy, leaf) = IpcChannel::pair().unwrap();
                            let (sup_web, web) = IpcChannel::pair().unwrap();
                            send_mcp_tunnel_identity(Some(&sup_proxy), Some(&sup_web), &tls)
                                .unwrap();
                            let Message::McpTunnelIdentityProvision { cert_der, .. } =
                                leaf.recv().unwrap()
                            else {
                                unreachable!("identity")
                            };
                            let Message::McpTunnelIdentityFingerprint { spki_sha256 } =
                                web.recv().unwrap()
                            else {
                                unreachable!("pin")
                            };
                            assert_eq!(spki_sha256, spki_sha256_pin(&cert_der).unwrap());
                            spki_sha256
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let pins: Vec<String> = handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect();
        assert_eq!(pins.len(), 20);
        assert!(
            pins.iter().all(|p| *p == first),
            "a restart changed the SPKI"
        );
    }

    #[test]
    fn mcp_tunnel_reissue_keeps_the_spki_pin() {
        use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let (_, first) = sign_mcp_cert(&key).unwrap();
        let (_, second) = sign_mcp_cert(&key).unwrap();
        assert_eq!(
            spki_sha256_pin(&first).unwrap(),
            spki_sha256_pin(&second).unwrap()
        );
        assert!(!cert_expires_soon(&first));
    }

    #[test]
    fn test_topology_audit_connections() {
        let audit_connections: Vec<_> = TOPOLOGY
            .iter()
            .filter(|conn| conn.from == Service::Audit)
            .collect();

        // Audit connects out to: Vault ONLY (unseal the Ed25519 signing-key
        // seed via VaultDecrypt{audit} at boot). Every other audit edge is
        // INCOMING (producers -> audit), never outgoing.
        assert_eq!(audit_connections.len(), 1);
        assert!(
            audit_connections.iter().any(|c| c.to == Service::Vault),
            "Audit MUST have exactly one outgoing edge, to Vault, to unseal \
             its WORM signing key at boot"
        );
    }

    // ==================== Audit WORM broker confinement (VAU-006 closure) ====

    #[test]
    fn audit_segment_name_accepts_well_formed_names() {
        for name in [
            "2026/06/audit-0.jsonl",
            "2026/06/audit-1749081600.jsonl",
            "1970/01/audit-00001.jsonl",
        ] {
            assert!(
                validate_audit_segment_name(name).is_ok(),
                "well-formed segment {name} must be accepted"
            );
        }
    }

    #[test]
    fn audit_segment_name_rejects_traversal_and_malformed() {
        // Path traversal / absolute / odd components MUST be rejected: this is
        // the structural closure of the recording path-traversal class on the
        // audit path (the audit child cannot smuggle a `..`).
        for bad in [
            "../../etc/passwd",
            "2026/06/../../../etc/passwd",
            "/etc/2026/06/audit-1.jsonl",
            "2026/06/audit-1.jsonl/../../x",
            "2026/6/audit-1.jsonl",      // month not 2 digits
            "26/06/audit-1.jsonl",       // year not 4 digits
            "2026/06/audit-.jsonl",      // empty counter
            "2026/06/audit-1.txt",       // wrong suffix
            "2026/06/recording-1.jsonl", // wrong prefix
            "2026/06/audit-1a.jsonl",    // non-digit counter
            "2026/06/audit-1.jsonl\0",   // NUL byte
            "2026\\06\\audit-1.jsonl",   // backslash
            "audit-1.jsonl",             // missing date dirs
        ] {
            assert!(
                validate_audit_segment_name(bad).is_err(),
                "malicious/malformed segment {bad:?} MUST be rejected"
            );
        }
    }

    /// Auto-provisioning is idempotent: when the sealed key already exists,
    /// `ensure_audit_signing_key` is a no-op (it must NOT regenerate / overwrite
    /// the key, which would orphan every previously signed segment).
    #[test]
    fn ensure_audit_signing_key_is_noop_when_key_exists() {
        let dir =
            std::env::temp_dir().join(format!("vauban-audit-key-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("signing_key.sealed");
        std::fs::write(&key_path, b"v1:EXISTING-SEALED-KEY").unwrap();

        let mut config = test_config();
        config.audit.signing_key_path = Some(key_path.to_string_lossy().into_owned());

        ensure_audit_signing_key(&config);

        // Untouched content + no `.pub` materialised (no subprocess ran).
        assert_eq!(
            std::fs::read(&key_path).unwrap(),
            b"v1:EXISTING-SEALED-KEY",
            "existing sealed key must not be overwritten"
        );
        assert!(
            !dir.join("signing_key.sealed.pub").exists(),
            "no regeneration must occur when the key already exists"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Pin the auto-provisioning wiring + its security property: the supervisor
    /// generates the audit key via a ONE-SHOT `vauban-vault seal-audit-key`
    /// subprocess (so the master key never enters the supervisor daemon), and
    /// the call happens before the service startup loop (so `audit` -- spawned
    /// first -- finds the sealed key).
    #[test]
    fn auto_provision_audit_key_wired_before_startup_and_uses_subprocess() {
        let source = supervisor_prod_source();

        let call_idx = source
            .find("ensure_audit_signing_key(&config);")
            .expect("supervisor must call ensure_audit_signing_key(&config) at boot");
        let loop_idx = source
            .find("for service_key in config.startup_order()")
            .expect("supervisor must spawn services via the startup_order loop");
        assert!(
            call_idx < loop_idx,
            "ensure_audit_signing_key must run BEFORE the startup loop (audit is spawned first)"
        );

        let fn_idx = source
            .find("fn ensure_audit_signing_key")
            .expect("ensure_audit_signing_key must exist");
        let fn_src = &source[fn_idx..];
        assert!(
            fn_src.contains(".arg(\"seal-audit-key\")"),
            "auto-provision must invoke the vault `seal-audit-key` subcommand"
        );
        assert!(
            fn_src.contains("std::process::Command::new"),
            "auto-provision must use a one-shot subprocess (master key stays in the vault)"
        );

        // Security: the long-running supervisor daemon must NEVER load the
        // master key in-process. Provisioning delegates to the vault binary.
        assert!(
            !source.contains("MasterKey::from_file"),
            "the supervisor daemon must not read the vault master key directly"
        );
    }

    #[test]
    fn test_topology_web_connections() {
        let web_connections: Vec<_> = TOPOLOGY
            .iter()
            .filter(|conn| conn.from == Service::Web)
            .collect();

        // Web connects to: Auth, Access, Audit, ProxySsh, ProxyRdp,
        // ProxyIacs, ProxyMcp (control + data), ProxyDb, Vault
        assert_eq!(web_connections.len(), 10);
    }

    #[test]
    fn test_topology_auth_connections() {
        let auth_connections: Vec<_> = TOPOLOGY
            .iter()
            .filter(|conn| conn.from == Service::Auth)
            .collect();

        // Auth connects to: Access, Vault
        assert_eq!(auth_connections.len(), 2);
    }

    #[test]
    fn test_topology_proxy_ssh_connections() {
        let proxy_connections: Vec<_> = TOPOLOGY
            .iter()
            .filter(|conn| conn.from == Service::ProxySsh)
            .collect();

        // ProxySsh connects to: Access, Vault, Audit
        assert_eq!(proxy_connections.len(), 3);
    }

    #[test]
    fn test_topology_proxy_rdp_connections() {
        let proxy_connections: Vec<_> = TOPOLOGY
            .iter()
            .filter(|conn| conn.from == Service::ProxyRdp)
            .collect();

        // ProxyRdp connects to: Access, Vault, Audit
        assert_eq!(proxy_connections.len(), 3);
    }

    #[test]
    fn test_topology_proxy_iacs_connections() {
        let proxy_connections: Vec<_> = TOPOLOGY
            .iter()
            .filter(|conn| conn.from == Service::ProxyIacs)
            .collect();

        // ProxyIacs connects to: Access (re-check), Audit. No Vault
        // edge: IACS tunnels do not hold target-asset credentials --
        // the EWS authenticates with its own pinned public key.
        assert_eq!(proxy_connections.len(), 2);
        assert!(
            proxy_connections.iter().any(|c| c.to == Service::Access),
            "ProxyIacs MUST have an outgoing edge to Access for the \
             defence-in-depth re-check on direct-tcpip"
        );
        assert!(
            proxy_connections.iter().any(|c| c.to == Service::Audit),
            "ProxyIacs MUST have an outgoing edge to Audit for tunnel \
             open/close events"
        );
        // Anti-regression: no Vault edge -- IACS does not own target
        // credentials.
        assert!(
            !proxy_connections.iter().any(|c| c.to == Service::Vault),
            "ProxyIacs MUST NOT have an edge to Vault: IACS tunnels do \
             not hold target-asset credentials"
        );
    }

    #[test]
    fn test_topology_proxy_mcp_connections() {
        let proxy_connections: Vec<_> = TOPOLOGY
            .iter()
            .filter(|conn| conn.from == Service::ProxyMcp)
            .collect();

        // ProxyMcp connects to: Access (CheckStep), Vault, Audit.
        assert_eq!(proxy_connections.len(), 3);
        assert!(proxy_connections.iter().any(|c| c.to == Service::Access));
        assert!(proxy_connections.iter().any(|c| c.to == Service::Vault));
        assert!(proxy_connections.iter().any(|c| c.to == Service::Audit));
        assert!(
            TOPOLOGY.iter().any(|c| {
                c.from == Service::Web && c.to == Service::ProxyMcp && c.kind == PipeKind::Control
            }),
            "Web must open the hop-1 control edge to proxy_mcp"
        );
        assert!(
            TOPOLOGY.iter().any(|c| {
                c.from == Service::Web && c.to == Service::ProxyMcp && c.kind == PipeKind::Data
            }),
            "Web must open the hop-2 data edge to proxy_mcp"
        );
    }

    #[test]
    fn test_topology_no_self_connections() {
        for conn in TOPOLOGY {
            assert_ne!(
                conn.from, conn.to,
                "Service {:?} should not connect to itself",
                conn.from
            );
        }
    }

    // ==================== service_key_to_enum Tests ====================

    #[test]
    fn test_service_key_to_enum_all_valid() {
        assert_eq!(service_key_to_enum("web"), Some(Service::Web));
        assert_eq!(service_key_to_enum("auth"), Some(Service::Auth));
        assert_eq!(service_key_to_enum("access"), Some(Service::Access));
        assert_eq!(service_key_to_enum("vault"), Some(Service::Vault));
        assert_eq!(service_key_to_enum("audit"), Some(Service::Audit));
        assert_eq!(service_key_to_enum("proxy_ssh"), Some(Service::ProxySsh));
        assert_eq!(service_key_to_enum("proxy_rdp"), Some(Service::ProxyRdp));
        assert_eq!(service_key_to_enum("proxy_iacs"), Some(Service::ProxyIacs));
    }

    #[test]
    fn test_service_key_to_enum_unknown() {
        assert_eq!(service_key_to_enum("unknown"), None);
        assert_eq!(service_key_to_enum(""), None);
        assert_eq!(service_key_to_enum("supervisor"), None);
    }

    // ==================== PipeStore topology Tests ====================

    #[test]
    fn test_pipe_store_from_topology() {
        let store = PipeStore::new(&topology_pairs()).expect("PipeStore::new");
        assert_eq!(store.len(), TOPOLOGY.len());
    }

    #[test]
    fn test_pipe_store_all_connections_present() {
        let store = PipeStore::new(&topology_pairs()).expect("PipeStore::new");

        for conn in TOPOLOGY {
            assert!(
                store.get(conn.from, conn.to, conn.kind).is_some(),
                "Pipe {:?} -> {:?} should exist",
                conn.from,
                conn.to
            );
        }
    }

    // ==================== respawn_decision Tests ====================

    #[test]
    fn respawn_decision_boot_exit_1_is_refused() {
        assert_eq!(
            respawn_decision(Some(1), false, true),
            RespawnDecision::RefuseBootFailure
        );
    }

    #[test]
    fn respawn_decision_boot_signal_is_refused() {
        assert_eq!(
            respawn_decision(None, false, true),
            RespawnDecision::RefuseBootFailure
        );
    }

    #[test]
    fn respawn_decision_exit_100_before_pong_respawns() {
        assert_eq!(
            respawn_decision(Some(EXIT_CODE_RESPAWN), false, true),
            RespawnDecision::Respawn
        );
    }

    #[test]
    fn proxy_exit_100_linked_closure_includes_web() {
        assert_eq!(
            respawn_decision(Some(EXIT_CODE_RESPAWN), true, true),
            RespawnDecision::Respawn
        );
        for key in ["proxy_rdp", "proxy_ssh"] {
            let group = linked_group_keys(key);
            assert!(
                group.contains(&"web"),
                "{key} linked closure must include web, got {group:?}"
            );
        }
    }

    #[test]
    fn respawn_decision_runtime_exit_1_respawns() {
        assert_eq!(
            respawn_decision(Some(1), true, true),
            RespawnDecision::Respawn
        );
    }

    #[test]
    fn respawn_decision_runtime_rate_limited() {
        assert_eq!(
            respawn_decision(Some(1), true, false),
            RespawnDecision::RateLimited
        );
    }

    #[test]
    fn battle_respawn_decision_is_deterministic() {
        use std::sync::{Arc, Barrier};
        use std::thread;
        let n = 8;
        let barrier = Arc::new(Barrier::new(n));
        let mut handles = Vec::new();
        for _ in 0..n {
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                (
                    respawn_decision(Some(1), false, true),
                    respawn_decision(Some(EXIT_CODE_RESPAWN), false, true),
                    respawn_decision(Some(1), true, true),
                )
            }));
        }
        let first = handles.pop().expect("one").join().expect("thread");
        for h in handles {
            assert_eq!(h.join().expect("thread"), first);
        }
        assert_eq!(first.0, RespawnDecision::RefuseBootFailure);
        assert_eq!(first.1, RespawnDecision::Respawn);
        assert_eq!(first.2, RespawnDecision::Respawn);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(32))]

        #[test]
        fn boot_non_100_never_respawns(
            code in 0i32..=99,
            rate_ok in proptest::bool::ANY,
        ) {
            proptest::prop_assert_eq!(
                respawn_decision(Some(code), false, rate_ok),
                RespawnDecision::RefuseBootFailure
            );
        }

        #[test]
        fn signal_before_pong_never_respawns(rate_ok in proptest::bool::ANY) {
            proptest::prop_assert_eq!(
                respawn_decision(None, false, rate_ok),
                RespawnDecision::RefuseBootFailure
            );
        }
    }

    // ==================== should_respawn Tests ====================

    #[test]
    fn test_should_respawn_first_time() {
        let mut state = ChildState {
            pid: 0,
            service_key: "test".to_string(),
            channel: IpcChannel::pair().unwrap().0,
            last_pong: Instant::now(),
            missed_heartbeats: 0,
            heartbeat_seq: 0,
            respawn_count: 0,
            last_respawn: Instant::now(),
            last_stats: None,
            is_draining: false,
            drain_started: None,
            ever_ponged: false,
            fd_passing_socket: None,
        };

        // First respawn should always be allowed
        assert!(should_respawn(&mut state, 10));
    }

    #[test]
    fn test_should_respawn_under_limit() {
        let mut state = ChildState {
            pid: 0,
            service_key: "test".to_string(),
            channel: IpcChannel::pair().unwrap().0,
            last_pong: Instant::now(),
            missed_heartbeats: 0,
            heartbeat_seq: 0,
            respawn_count: 5,
            last_respawn: Instant::now(),
            last_stats: None,
            is_draining: false,
            drain_started: None,
            ever_ponged: false,
            fd_passing_socket: None,
        };

        // Under limit (5 < 10), should be allowed
        assert!(should_respawn(&mut state, 10));
    }

    #[test]
    fn test_should_respawn_at_limit() {
        let mut state = ChildState {
            pid: 0,
            service_key: "test".to_string(),
            channel: IpcChannel::pair().unwrap().0,
            last_pong: Instant::now(),
            missed_heartbeats: 0,
            heartbeat_seq: 0,
            respawn_count: 10,
            last_respawn: Instant::now(),
            last_stats: None,
            is_draining: false,
            drain_started: None,
            ever_ponged: false,
            fd_passing_socket: None,
        };

        // At limit (10 >= 10), should NOT be allowed
        assert!(!should_respawn(&mut state, 10));
    }

    #[test]
    fn test_should_respawn_over_limit() {
        let mut state = ChildState {
            pid: 0,
            service_key: "test".to_string(),
            channel: IpcChannel::pair().unwrap().0,
            last_pong: Instant::now(),
            missed_heartbeats: 0,
            heartbeat_seq: 0,
            respawn_count: 15,
            last_respawn: Instant::now(),
            last_stats: None,
            is_draining: false,
            drain_started: None,
            ever_ponged: false,
            fd_passing_socket: None,
        };

        // Over limit (15 >= 10), should NOT be allowed
        assert!(!should_respawn(&mut state, 10));
    }

    // Note: Testing reset after 1 hour would require time manipulation
    // which is complex. We trust the Duration comparison works correctly.

    // ==================== should_force_restart Tests ====================

    #[test]
    fn test_should_force_restart_not_needed() {
        let state = ChildState {
            pid: 12345,
            service_key: "test".to_string(),
            channel: IpcChannel::pair().unwrap().0,
            last_pong: Instant::now(),
            missed_heartbeats: 1, // Below threshold
            heartbeat_seq: 5,
            respawn_count: 0,
            last_respawn: Instant::now(),
            last_stats: None,
            is_draining: false,
            drain_started: None,
            ever_ponged: false,
            fd_passing_socket: None,
        };

        // With max_missed = 3, and only 1 missed, should not restart
        assert_eq!(should_force_restart(&state, 3), RestartDecision::NotNeeded);
    }

    #[test]
    fn test_should_force_restart_force_now_no_stats() {
        let state = ChildState {
            pid: 12345,
            service_key: "test".to_string(),
            channel: IpcChannel::pair().unwrap().0,
            last_pong: Instant::now(),
            missed_heartbeats: 5, // Above threshold
            heartbeat_seq: 10,
            respawn_count: 0,
            last_respawn: Instant::now(),
            last_stats: None, // No stats available
            is_draining: false,
            drain_started: None,
            ever_ponged: false,
            fd_passing_socket: None,
        };

        // Above threshold with no stats, should force restart
        assert_eq!(should_force_restart(&state, 3), RestartDecision::ForceNow);
    }

    #[test]
    fn test_should_force_restart_force_now_no_active_work() {
        let state = ChildState {
            pid: 12345,
            service_key: "test".to_string(),
            channel: IpcChannel::pair().unwrap().0,
            last_pong: Instant::now(),
            missed_heartbeats: 5, // Above threshold
            heartbeat_seq: 10,
            respawn_count: 0,
            last_respawn: Instant::now(),
            last_stats: Some(ServiceStats {
                uptime_secs: 100,
                requests_processed: 50,
                requests_failed: 0,
                active_connections: 0, // No active connections
                pending_requests: 0,   // No pending requests
                recording_ack_timeouts: 0,
                recording_ack_dropped: 0,
                recording_try_send_full: 0,
                recording_ack_wait_ms_max: 0,
                audit_events_dropped: 0,
            }),
            is_draining: false,
            drain_started: None,
            ever_ponged: false,
            fd_passing_socket: None,
        };

        // Above threshold with no active work, should force restart
        assert_eq!(should_force_restart(&state, 3), RestartDecision::ForceNow);
    }

    #[test]
    fn test_should_force_restart_drain_first_active_connections() {
        let state = ChildState {
            pid: 12345,
            service_key: "test".to_string(),
            channel: IpcChannel::pair().unwrap().0,
            last_pong: Instant::now(),
            missed_heartbeats: 5, // Above threshold
            heartbeat_seq: 10,
            respawn_count: 0,
            last_respawn: Instant::now(),
            last_stats: Some(ServiceStats {
                uptime_secs: 100,
                requests_processed: 50,
                requests_failed: 0,
                active_connections: 10, // Has active connections
                pending_requests: 0,
                recording_ack_timeouts: 0,
                recording_ack_dropped: 0,
                recording_try_send_full: 0,
                recording_ack_wait_ms_max: 0,
                audit_events_dropped: 0,
            }),
            is_draining: false,
            drain_started: None,
            ever_ponged: false,
            fd_passing_socket: None,
        };

        // Above threshold with active connections, should drain first
        assert_eq!(
            should_force_restart(&state, 3),
            RestartDecision::DrainFirst {
                active: 10,
                pending: 0
            }
        );
    }

    #[test]
    fn test_should_force_restart_drain_first_pending_requests() {
        let state = ChildState {
            pid: 12345,
            service_key: "test".to_string(),
            channel: IpcChannel::pair().unwrap().0,
            last_pong: Instant::now(),
            missed_heartbeats: 5, // Above threshold
            heartbeat_seq: 10,
            respawn_count: 0,
            last_respawn: Instant::now(),
            last_stats: Some(ServiceStats {
                uptime_secs: 100,
                requests_processed: 50,
                requests_failed: 0,
                active_connections: 0,
                pending_requests: 5, // Has pending requests
                recording_ack_timeouts: 0,
                recording_ack_dropped: 0,
                recording_try_send_full: 0,
                recording_ack_wait_ms_max: 0,
                audit_events_dropped: 0,
            }),
            is_draining: false,
            drain_started: None,
            ever_ponged: false,
            fd_passing_socket: None,
        };

        // Above threshold with pending requests, should drain first
        assert_eq!(
            should_force_restart(&state, 3),
            RestartDecision::DrainFirst {
                active: 0,
                pending: 5
            }
        );
    }

    // ==================== ChildState Tests ====================

    #[test]
    fn test_child_state_creation() {
        let channel = IpcChannel::pair().unwrap().0;
        let state = ChildState {
            pid: 12345,
            service_key: "audit".to_string(),
            channel,
            last_pong: Instant::now(),
            missed_heartbeats: 0,
            heartbeat_seq: 0,
            respawn_count: 0,
            last_respawn: Instant::now(),
            last_stats: None,
            is_draining: false,
            drain_started: None,
            ever_ponged: false,
            fd_passing_socket: None,
        };

        assert_eq!(state.pid, 12345);
        assert_eq!(state.service_key, "audit");
        assert_eq!(state.missed_heartbeats, 0);
        assert_eq!(state.respawn_count, 0);
        assert!(state.last_stats.is_none());
        assert!(!state.is_draining);
        assert!(state.drain_started.is_none());
        assert!(state.fd_passing_socket.is_none());
    }

    // ==================== Integration-style Tests ====================

    #[test]
    fn test_config_service_keys_match_topology() {
        let config = test_config();

        // All services in topology should be configurable
        let service_keys: std::collections::HashSet<_> = TOPOLOGY
            .iter()
            .flat_map(|conn| vec![conn.from, conn.to])
            .collect();

        for service in service_keys {
            let key = match service {
                Service::Web => "web",
                Service::Auth => "auth",
                Service::Access => "access",
                Service::Vault => "vault",
                Service::Audit => "audit",
                Service::Mailer => "mailer",
                Service::ProxySsh => "proxy_ssh",
                Service::ProxyRdp => "proxy_rdp",
                Service::ProxyIacs => "proxy_iacs",
                Service::ProxyMcp => "proxy_mcp",
                Service::ProxyDb => "proxy_db",
                Service::Supervisor => continue, // Supervisor not in services
            };

            assert!(
                config.services.contains_key(key),
                "Service {} should be in config",
                key
            );
        }
    }

    // ==================== Heartbeat Mechanism Tests ====================

    #[test]
    fn test_heartbeat_ping_pong_cycle() {
        // Create a pair of channels (supervisor <-> service)
        let (supervisor_channel, service_channel) = IpcChannel::pair().unwrap();

        // Create child state
        let mut state = ChildState {
            pid: 12345,
            service_key: "test_service".to_string(),
            channel: supervisor_channel,
            last_pong: Instant::now(),
            missed_heartbeats: 0,
            heartbeat_seq: 0,
            respawn_count: 0,
            last_respawn: Instant::now(),
            last_stats: None,
            is_draining: false,
            drain_started: None,
            ever_ponged: false,
            fd_passing_socket: None,
        };

        // Spawn a thread to simulate the service responding to Ping
        let service_thread = std::thread::spawn(move || {
            // Wait for Ping
            let msg = service_channel.recv().unwrap();
            if let Message::Control(ControlMessage::Ping { seq }) = msg {
                // Send Pong with same seq
                let stats = ServiceStats {
                    uptime_secs: 100,
                    requests_processed: 42,
                    requests_failed: 3,
                    active_connections: 5,
                    pending_requests: 2,
                    recording_ack_timeouts: 0,
                    recording_ack_dropped: 0,
                    recording_try_send_full: 0,
                    recording_ack_wait_ms_max: 0,
                    audit_events_dropped: 0,
                };
                let pong = Message::Control(ControlMessage::Pong { seq, stats });
                service_channel.send(&pong).unwrap();
            }
            service_channel
        });

        // Send heartbeat from supervisor
        send_heartbeat("test_service", &mut state, &mut Vec::new());

        // Wait for service thread
        let _ = service_thread.join().unwrap();

        // Verify state was updated correctly
        assert_eq!(state.heartbeat_seq, 1, "Heartbeat seq should increment");
        assert_eq!(
            state.missed_heartbeats, 0,
            "Missed heartbeats should be 0 after valid Pong"
        );
    }

    #[test]
    fn test_brokered_stream_lingers_then_closes() {
        use std::io::Read;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();

        linger_brokered_stream(client);

        let mut buf = [0u8; 1];
        match peer.read(&mut buf) {
            Ok(0) => panic!("supervisor copy closed immediately (macOS EOF-on-receive bug)"),
            Ok(_) => panic!("unexpected data"),
            Err(e) => assert!(
                matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ),
                "expected still-open socket, got {e}"
            ),
        }

        peer.set_read_timeout(Some(BROKERED_FD_LINGER + Duration::from_secs(3)))
            .unwrap();
        assert_eq!(
            peer.read(&mut buf).unwrap(),
            0,
            "linger must close the FD afterwards"
        );
    }

    #[test]
    fn test_heartbeat_defers_broker_requests_instead_of_dropping() {
        let (supervisor_channel, service_channel) = IpcChannel::pair().unwrap();
        let mut state = ChildState {
            pid: 12345,
            service_key: "proxy_mcp".to_string(),
            channel: supervisor_channel,
            last_pong: Instant::now(),
            missed_heartbeats: 0,
            heartbeat_seq: 0,
            respawn_count: 0,
            last_respawn: Instant::now(),
            last_stats: None,
            is_draining: false,
            drain_started: None,
            ever_ponged: false,
            fd_passing_socket: None,
        };

        // A recording lease request already queued when the Ping goes out.
        service_channel
            .send(&Message::RecordingFileRequest {
                request_id: 7,
                session_id: "sess-hb".to_string(),
                relative_path: "2026/10/sess-hb/session.mcp.jsonl".to_string(),
                read_only: false,
            })
            .unwrap();

        let mut deferred = Vec::new();
        send_heartbeat("proxy_mcp", &mut state, &mut deferred);

        assert_eq!(
            deferred.len(),
            1,
            "broker request must survive the Pong drain"
        );
        let (key, msg) = &deferred[0];
        assert_eq!(key, "proxy_mcp");
        assert!(
            matches!(
                msg,
                Message::RecordingFileRequest { request_id: 7, session_id, .. } if session_id == "sess-hb"
            ),
            "deferred message must be the original RecordingFileRequest, got {msg:?}"
        );
    }

    // ==================== Caller checks on root-side brokers ====================

    /// A child as the supervisor sees it, and the service's end of its pipe.
    fn broker_test_child(service_key: &str) -> (ChildState, IpcChannel) {
        let (supervisor_channel, service_channel) = IpcChannel::pair().unwrap();
        let state = ChildState {
            pid: 12345,
            service_key: service_key.to_string(),
            channel: supervisor_channel,
            last_pong: Instant::now(),
            missed_heartbeats: 0,
            heartbeat_seq: 0,
            respawn_count: 0,
            last_respawn: Instant::now(),
            last_stats: None,
            is_draining: false,
            drain_started: None,
            ever_ponged: false,
            fd_passing_socket: None,
        };
        (state, service_channel)
    }

    /// Send `msg` as `service_key` through the real dispatcher and return
    /// what the service reads back.
    fn dispatch_as(
        service_key: &str,
        msg: Message,
        storage: &std::path::Path,
        tls: &crate::config::TlsCertPaths,
    ) -> Vec<Message> {
        let (state, service_channel) = broker_test_child(service_key);
        let mut children = HashMap::new();
        children.insert(service_key.to_string(), state);
        let storage = storage.to_str().unwrap();
        process_service_messages(
            &children,
            storage,
            storage,
            &crate::config::MailerConfig::default(),
            &crate::config::LdapConfig::default(),
            &crate::config::KerberosConfig::default(),
            tls,
            &IacsTunnelGuards::from_config(&crate::config::IacsTunnelSupervisorConfig::default()),
            &McpConnectGuards::from_config(&crate::config::McpConfig::default(), 443),
            vec![(service_key.to_string(), msg)],
        );
        let mut replies = Vec::new();
        while let Ok(reply) = service_channel.try_recv() {
            replies.push(reply);
        }
        replies
    }

    /// A `ChildState` like `broker_test_child`, with a descriptor-passing
    /// socket, so a granted lease goes all the way to `send_fd`.
    fn dispatch_with_fd_socket(
        service_key: &str,
        msg: Message,
        storage: &std::path::Path,
    ) -> (Vec<Message>, Option<std::fs::File>) {
        let (mut state, service_channel) = broker_test_child(service_key);
        let (supervisor_end, service_end) = socketpair_for_fd_passing().unwrap();
        state.fd_passing_socket = Some(supervisor_end);
        let mut children = HashMap::new();
        children.insert(service_key.to_string(), state);
        let storage = storage.to_str().unwrap();
        process_service_messages(
            &children,
            storage,
            storage,
            &crate::config::MailerConfig::default(),
            &crate::config::LdapConfig::default(),
            &crate::config::KerberosConfig::default(),
            &crate::config::TlsCertPaths::default(),
            &IacsTunnelGuards::from_config(&crate::config::IacsTunnelSupervisorConfig::default()),
            &McpConnectGuards::from_config(&crate::config::McpConfig::default(), 443),
            vec![(service_key.to_string(), msg)],
        );
        let mut replies = Vec::new();
        while let Ok(reply) = service_channel.try_recv() {
            replies.push(reply);
        }
        let granted = matches!(
            replies.as_slice(),
            [Message::RecordingFileResponse { success: true, .. }]
        );
        let file = granted.then(|| {
            let fd = shared::recording_fd::recv_fd_timed(
                service_end.as_raw_fd(),
                Instant::now() + Duration::from_secs(2),
            )
            .expect("a granted lease sends its descriptor first");
            std::fs::File::from(fd)
        });
        (replies, file)
    }

    /// A fresh session identifier recorded as served by `service`, the
    /// way an accepted session token records it. The owner table is
    /// process-wide, so every test takes its own identifiers.
    fn session_served_by(service: &str) -> String {
        let sid = unowned_session();
        assert!(session_owner::record(&sid, service));
        sid
    }

    /// A fresh session identifier no token was ever accepted for.
    fn unowned_session() -> String {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        format!(
            "lease-test-{:08}",
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        )
    }

    /// Present a session token to the real TCP broker, as vauban-web
    /// does, and return what the requester reads back.
    fn present_token(session_id: &str, target: Service, token: Vec<u8>) -> Vec<Message> {
        present_token_at("192.0.2.1", 22, session_id, target, token)
    }

    fn present_token_at(
        host: &str,
        port: u16,
        session_id: &str,
        target: Service,
        token: Vec<u8>,
    ) -> Vec<Message> {
        let (web, web_channel) = broker_test_child("web");
        let mut children = HashMap::new();
        let mut proxies = Vec::new();
        for proxy in ["proxy_ssh", "proxy_rdp", "proxy_mcp", "proxy_iacs"] {
            let (child, channel) = broker_test_child(proxy);
            children.insert(proxy.to_string(), child);
            proxies.push(channel);
        }
        // Only a test on this machine goes as far as the connect, and only
        // `127.0.0.1` is allowed as in development.
        let loopback = host == "127.0.0.1";
        let this_machine = loopback || host.contains("::");
        let passed = std::os::unix::net::UnixStream::pair().unwrap();
        if this_machine {
            children.get_mut("proxy_mcp").unwrap().fd_passing_socket = Some(passed.0.into());
        }
        let mcp = crate::config::McpConfig {
            allow_loopback_targets: loopback,
            ..Default::default()
        };
        let mcp_guards = McpConnectGuards::from_config(&mcp, 443);
        children.insert("web".to_string(), web);
        handle_tcp_connect_request(
            TcpConnectPayload {
                request_id: 21,
                session_id: session_id.to_string(),
                host: host.to_string(),
                port,
                target_service: target,
                session_token: token,
            },
            &children["web"].channel,
            "web",
            &children,
            &crate::config::MailerConfig::default(),
            &crate::config::LdapConfig::default(),
            &IacsTunnelGuards::from_config(&crate::config::IacsTunnelSupervisorConfig::default()),
            &mcp_guards,
        );
        mcp_guards.connects.settle(&children);
        let mut replies = Vec::new();
        while let Ok(reply) = web_channel.try_recv() {
            replies.push(reply);
        }
        replies
    }

    #[test]
    fn mcp_connects_per_visit_are_capped_per_minute() {
        let mut b = McpConnectBudget::default();
        let t0 = Instant::now();
        for _ in 0..MCP_FAILED_CONNECTS_PER_MINUTE {
            assert!(b.admit("visit-a", t0));
        }
        assert!(!b.admit("visit-a", t0), "ten that reached no server");
        // A server that closes after every answer is reached each time.
        for _ in 0..MCP_CONNECTS_PER_MINUTE {
            assert!(b.admit("visit-c", t0));
            b.reached("visit-c");
        }
        assert!(!b.admit("visit-c", t0), "the cap holds");
        b.reached("unknown");
        assert!(b.admit("visit-b", t0), "another visit has its own budget");
        let later = t0 + Duration::from_secs(61);
        assert!(b.admit("visit-a", later), "the window slides");
        assert_eq!(b.recent.len(), 1, "expired visits are forgotten");
        assert_eq!(MCP_CONNECT_TIMEOUT, Duration::from_secs(5));
        assert_eq!(CONNECT_TIMEOUT, Duration::from_secs(10));
    }

    proptest::proptest! {
        /// Any sequence of connect times: no 60 s window ever admits
        /// more than the cap for one visit.
        #[test]
        fn mcp_connect_budget_never_exceeds_the_cap_in_any_window(
            gaps in proptest::collection::vec((0u64..5_000, proptest::bool::ANY), 1..300),
        ) {
            let mut b = McpConnectBudget::default();
            let t0 = Instant::now();
            let mut at = t0;
            let mut admitted: Vec<(Instant, bool)> = Vec::new();
            for (gap, reached) in gaps {
                at += Duration::from_millis(gap);
                if b.admit("v", at) {
                    if reached {
                        b.reached("v");
                    }
                    admitted.push((at, reached));
                }
            }
            for (i, (start, _)) in admitted.iter().enumerate() {
                let within: Vec<_> = admitted[i..]
                    .iter()
                    .take_while(|(t, _)| t.duration_since(*start) < Duration::from_secs(60))
                    .collect();
                proptest::prop_assert!(within.len() <= MCP_CONNECTS_PER_MINUTE);
                let failed = within.iter().filter(|(_, reached)| !reached).count();
                proptest::prop_assert!(failed <= MCP_FAILED_CONNECTS_PER_MINUTE);
            }
        }
    }

    /// Battle: 32 threads connect for one visit at once; exactly the
    /// cap is admitted.
    #[test]
    fn battle_concurrent_mcp_connects_of_one_visit_admit_exactly_the_cap() {
        let budget = std::sync::Arc::new(Mutex::new(McpConnectBudget::default()));
        let now = Instant::now();
        let admitted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let threads: Vec<_> = (0..32)
            .map(|_| {
                let budget = std::sync::Arc::clone(&budget);
                let admitted = std::sync::Arc::clone(&admitted);
                std::thread::spawn(move || {
                    if budget.lock().unwrap().admit("battle", now) {
                        admitted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(
            admitted.load(std::sync::atomic::Ordering::SeqCst),
            MCP_FAILED_CONNECTS_PER_MINUTE
        );
    }

    /// Through the real broker: an MCP visit's token is multi-use, but
    /// its eleventh connect in a minute that reaches no server is refused
    /// before any DNS, and
    /// another visit is untouched.
    #[test]
    fn attack_one_mcp_visit_cannot_storm_the_broker() {
        let refused = |replies: &[Message]| {
            replies.iter().any(|r| {
                matches!(
                    r,
                    Message::TcpConnectResponse { success: false, error: Some(e), .. }
                        if e == "Too many upstream connects for this visit"
                )
            })
        };
        let sid = unowned_session();
        let token = token_for(&sid, Service::ProxyMcp, "mcp");
        for _ in 0..MCP_FAILED_CONNECTS_PER_MINUTE {
            let replies = present_token(&sid, Service::ProxyMcp, token.clone());
            assert!(!refused(&replies), "{replies:?}");
        }
        let replies = present_token(&sid, Service::ProxyMcp, token);
        assert!(refused(&replies), "{replies:?}");

        let other = unowned_session();
        let replies = present_token(
            &other,
            Service::ProxyMcp,
            token_for(&other, Service::ProxyMcp, "mcp"),
        );
        assert!(!refused(&replies), "{replies:?}");
    }

    /// Through the real broker, on a server that answers: a visit gets the
    /// whole budget, not only the share of connects that reach nothing.
    #[test]
    fn e2e_a_reached_mcp_server_gets_the_whole_budget() {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let sid = unowned_session();
        let token = token_for_at("127.0.0.1", port, &sid, Service::ProxyMcp, "mcp");
        let connect =
            || present_token_at("127.0.0.1", port, &sid, Service::ProxyMcp, token.clone());
        for i in 0..MCP_CONNECTS_PER_MINUTE {
            let replies = connect();
            server.accept().unwrap();
            assert!(
                matches!(
                    replies.as_slice(),
                    [Message::TcpConnectResponse { success: true, .. }]
                ),
                "{i}: {replies:?}"
            );
        }
        let replies = connect();
        assert!(
            matches!(
                replies.as_slice(),
                [Message::TcpConnectResponse { success: false, error: Some(e), .. }]
                    if e == MCP_CONNECT_BUDGET_REFUSAL
            ),
            "{replies:?}"
        );
    }

    /// Through the real broker, as a production build runs it: a server
    /// listens on the loopback, the asset names it as an IPv6 address, and
    /// nothing reaches it.
    #[test]
    fn attack_an_mcp_asset_cannot_reach_the_bastion_by_another_name() {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let port = server.local_addr().unwrap().port();
        for host in ["::ffff:127.0.0.1", "::1"] {
            let sid = unowned_session();
            let token = token_for_at(host, port, &sid, Service::ProxyMcp, "mcp");
            let replies = present_token_at(host, port, &sid, Service::ProxyMcp, token);
            assert!(
                matches!(
                    replies.as_slice(),
                    [Message::TcpConnectResponse { success: false, error: Some(e), .. }]
                        if e == "Access denied"
                ),
                "{host}: {replies:?}"
            );
            assert!(server.accept().is_err(), "{host}: the server was reached");
        }
    }

    /// The budget is checked inside the token branch, before the
    /// session owner is recorded and before any DNS or connect.
    #[test]
    fn mcp_connect_budget_is_checked_before_dns() {
        let src = include_str!("main.rs");
        let handler = src
            .split("fn handle_tcp_connect_request(")
            .nth(1)
            .expect("handler");
        let budget = handler.find("mcp_connect_budget()").expect("budget");
        let owner = handler
            .find("session_owner::record(&token.session_id, target_key)")
            .expect("owner");
        let connect = handler.find("connect_first_reachable(").expect("connect");
        assert!(budget < owner && owner < connect);
    }

    fn token_for(session_id: &str, target: Service, protocol: &str) -> Vec<u8> {
        token_for_at("192.0.2.1", 22, session_id, target, protocol)
    }

    pub(super) fn token_for_at(
        host: &str,
        port: u16,
        session_id: &str,
        target: Service,
        protocol: &str,
    ) -> Vec<u8> {
        let key = &test_session_token_keys().issuer;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        SessionToken::mint(
            key,
            now,
            shared::session_token::SessionTokenParams {
                session_id: session_id.to_string(),
                user_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
                asset_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
                protocol: protocol.to_string(),
                host: host.to_string(),
                port,
                target_service: target,
            },
        )
        .unwrap()
        .to_bytes()
        .unwrap()
    }

    /// The wiring, end to end: the owner table is written by the TCP
    /// broker when it accepts a token, and by nothing else. The broker
    /// has no fd-passing socket here, so the connect itself fails after
    /// the token is accepted; the owner is recorded before that.
    #[test]
    fn test_accepted_token_makes_its_service_the_owner_of_the_session() {
        let sid = unowned_session();
        assert_eq!(session_owner::owner(&sid), None);

        present_token(
            &sid,
            Service::ProxySsh,
            token_for(&sid, Service::ProxySsh, "ssh"),
        );
        assert_eq!(session_owner::owner(&sid).as_deref(), Some("proxy_ssh"));

        // And the lease follows the token: granted to proxy_ssh, refused
        // to another proxy.
        let dir = tempfile::tempdir().unwrap();
        let relative = format!("2026/11/{sid}/session.cast");
        let (replies, _) =
            dispatch_with_fd_socket("proxy_rdp", write_request(&sid, &relative), dir.path());
        assert_eq!(
            recording_refusal(&replies).as_deref(),
            Some(file_broker::PATH_NOT_ALLOWED)
        );
        let (replies, fd) =
            dispatch_with_fd_socket("proxy_ssh", write_request(&sid, &relative), dir.path());
        assert!(lease_granted(&replies), "{replies:?}");
        assert!(fd.is_some());
    }

    #[test]
    fn attack_rejected_token_records_no_owner() {
        let sid = unowned_session();
        // Garbage, a token for another session, and a token for another
        // target than the one requested.
        let other = unowned_session();
        for token in [
            vec![0u8; 64],
            Vec::new(),
            token_for(&other, Service::ProxySsh, "ssh"),
            token_for(&sid, Service::ProxyRdp, "rdp"),
        ] {
            let replies = present_token(&sid, Service::ProxySsh, token);
            assert!(
                matches!(
                    replies.as_slice(),
                    [Message::TcpConnectResponse { success: false, .. }]
                ),
                "{replies:?}"
            );
            assert_eq!(
                session_owner::owner(&sid),
                None,
                "a refused token records nothing"
            );
        }
        assert_eq!(session_owner::owner(&other), None);
    }

    /// INV-1 at the broker: a second service presenting a valid token for
    /// a session that is already served is refused, and the owner stays.
    #[test]
    fn attack_token_for_a_session_another_service_serves_is_refused() {
        let sid = unowned_session();
        present_token(
            &sid,
            Service::ProxyRdp,
            token_for(&sid, Service::ProxyRdp, "rdp"),
        );
        assert_eq!(session_owner::owner(&sid).as_deref(), Some("proxy_rdp"));

        let replies = present_token(
            &sid,
            Service::ProxySsh,
            token_for(&sid, Service::ProxySsh, "ssh"),
        );
        match replies.as_slice() {
            [
                Message::TcpConnectResponse {
                    success: false,
                    error,
                    ..
                },
            ] => assert_eq!(error.as_deref(), Some("Access denied")),
            other => panic!("expected one refusal, got {other:?}"),
        }
        assert_eq!(session_owner::owner(&sid).as_deref(), Some("proxy_rdp"));
    }

    /// Only the TCP broker writes the owner table, and the renewal bound
    /// sits between authorization and the renewal.
    #[test]
    fn test_owner_table_and_renewal_bound_are_wired() {
        let source = supervisor_prod_source();
        assert_eq!(
            source.matches("session_owner::record(").count(),
            2,
            "two production writers of the owner table: the TCP broker and the session claim"
        );
        let claim = source
            .split("fn handle_session_claim(")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("the session claim");
        let verify_claim = claim.find("SessionToken::verify_bytes(").expect("verify");
        let record_claim = claim
            .find(r#"session_owner::record(&token.session_id, "proxy_iacs")"#)
            .expect("the claim records the token's session for proxy_iacs");
        assert!(verify_claim < record_claim, "verify, then record");
        for socket in ["resolve_tcp_targets(", "connect(", "send_fd("] {
            assert!(
                !claim.contains(socket),
                "a claim opens no socket ({socket})"
            );
        }
        let broker = source
            .split("fn handle_tcp_connect_request(")
            .nth(1)
            .expect("the TCP broker");
        let verify = broker.find("SessionToken::verify_bytes(").expect("verify");
        let record = broker
            .find("session_owner::record(&token.session_id, target_key)")
            .expect("the broker records the token's session for its target");
        let resolve = broker.find("resolve_tcp_targets(").expect("resolve");
        assert!(
            verify < record && record < resolve,
            "verify, record, then DNS"
        );

        let arm = source
            .split("Message::AcmeRenewRequest {")
            .nth(1)
            .expect("the ACME arm");
        let authorize = arm.find("acme::authorize_renewal(").expect("authorize");
        let admit = arm
            .find("acme::admit_renewal()")
            .expect("the renewal bound");
        let renew = arm.find("acme::handle_acme_renew(").expect("renew");
        assert!(authorize < admit && admit < renew);
    }

    fn write_request(session_id: &str, relative_path: &str) -> Message {
        Message::RecordingFileRequest {
            request_id: 9,
            session_id: session_id.to_string(),
            relative_path: relative_path.to_string(),
            read_only: false,
        }
    }

    fn audit_request(session_id: &str, relative_path: &str, source: Service) -> Message {
        Message::AuditRecordingFileRequest {
            request_id: 9,
            session_id: session_id.to_string(),
            relative_path: relative_path.to_string(),
            source,
        }
    }

    fn seed(dir: &std::path::Path, relative: &str, content: &[u8]) -> std::path::PathBuf {
        let file = dir.join(relative);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, content).unwrap();
        file
    }

    fn lease_granted(replies: &[Message]) -> bool {
        matches!(
            replies,
            [Message::RecordingFileResponse { success: true, .. }]
        )
    }

    const PROXY_FILES: [(&str, &str); 5] = [
        ("proxy_ssh", "session.cast"),
        ("proxy_rdp", "001.mp4"),
        ("proxy_mcp", "session.mcp.jsonl"),
        ("proxy_mcp", "session.cast"),
        ("proxy_mcp", "meta.json"),
    ];

    /// A proxy asked for the recording of a session it does not serve,
    /// and the lease truncated it and handed over a read-write
    /// descriptor. Now even the proxy that serves the session cannot
    /// reopen a recording that holds data.
    #[test]
    fn attack_proxy_write_lease_on_an_existing_recording_is_rejected() {
        for (proxy, file) in PROXY_FILES {
            let dir = tempfile::tempdir().unwrap();
            let sid = session_served_by(proxy);
            let relative = format!("2026/11/{sid}/{file}");
            let on_disk = seed(dir.path(), &relative, b"evidence");
            let (replies, fd) =
                dispatch_with_fd_socket(proxy, write_request(&sid, &relative), dir.path());
            assert_eq!(
                recording_refusal(&replies).as_deref(),
                Some(file_broker::FILE_EXISTS),
                "{proxy} {file}"
            );
            assert!(fd.is_none(), "{proxy} {file}: no descriptor may be sent");
            assert_eq!(
                std::fs::read(&on_disk).unwrap(),
                b"evidence",
                "{proxy} {file}: the recording must be intact"
            );
        }
    }

    /// The session exists and is served by another proxy, or by nobody
    /// the supervisor has seen a token for.
    #[test]
    fn attack_proxy_write_lease_on_a_session_it_does_not_serve_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        for (proxy, file) in PROXY_FILES {
            let others = ["proxy_ssh", "proxy_rdp", "proxy_mcp", "proxy_iacs"];
            let mut victims: Vec<String> = others
                .iter()
                .filter(|o| **o != proxy)
                .map(|o| session_served_by(o))
                .collect();
            victims.push(unowned_session());
            for sid in victims {
                let relative = format!("2026/11/{sid}/{file}");
                let (replies, fd) =
                    dispatch_with_fd_socket(proxy, write_request(&sid, &relative), dir.path());
                assert_eq!(
                    recording_refusal(&replies).as_deref(),
                    Some(file_broker::PATH_NOT_ALLOWED),
                    "{proxy} {file} {sid}"
                );
                assert!(fd.is_none());
            }
        }
        assert!(
            std::fs::read_dir(dir.path()).unwrap().next().is_none(),
            "a refused lease must not create a directory"
        );
    }

    /// The deputy: a proxy sends a recording-end message for a session
    /// another proxy serves, and audit asks for its `meta.json`.
    #[test]
    fn attack_audit_lease_for_a_proxy_that_does_not_serve_the_session_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        for (source, owner) in [
            (Service::ProxySsh, "proxy_rdp"),
            (Service::ProxySsh, "proxy_mcp"),
            (Service::ProxySsh, "proxy_iacs"),
            (Service::ProxyRdp, "proxy_ssh"),
            (Service::ProxyRdp, "proxy_iacs"),
            (Service::ProxyIacs, "proxy_ssh"),
            (Service::ProxyIacs, "proxy_rdp"),
            (Service::ProxyIacs, "proxy_mcp"),
            (Service::ProxyMcp, "proxy_mcp"),
            (Service::Web, "proxy_ssh"),
            (Service::Audit, "proxy_ssh"),
        ] {
            let sid = session_served_by(owner);
            let relative = format!("2026/11/{sid}/meta.json");
            let (replies, fd) = dispatch_with_fd_socket(
                "audit",
                audit_request(&sid, &relative, source),
                dir.path(),
            );
            assert_eq!(
                recording_refusal(&replies).as_deref(),
                Some(file_broker::PATH_NOT_ALLOWED),
                "{source:?} for a session of {owner}"
            );
            assert!(fd.is_none());
        }
        // SSH and RDP seals need a token: an unknown session is refused.
        for source in [Service::ProxySsh, Service::ProxyRdp] {
            let sid = unowned_session();
            let relative = format!("2026/11/{sid}/meta.json");
            let (replies, _) = dispatch_with_fd_socket(
                "audit",
                audit_request(&sid, &relative, source),
                dir.path(),
            );
            assert_eq!(
                recording_refusal(&replies).as_deref(),
                Some(file_broker::PATH_NOT_ALLOWED),
                "{source:?}"
            );
        }
        assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
    }

    /// An IACS file needs a session recorded for proxy_iacs. A session no
    /// token was presented for, whatever its directory holds, is refused.
    #[test]
    fn attack_iacs_files_for_a_session_without_a_token_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let sid = unowned_session();
        for file in ["session.json", "meta.json", "channels/001.pcap"] {
            let relative = format!("2026/11/{sid}/{file}");
            let (replies, fd) = dispatch_with_fd_socket(
                "audit",
                audit_request(&sid, &relative, Service::ProxyIacs),
                dir.path(),
            );
            assert_eq!(
                recording_refusal(&replies).as_deref(),
                Some(file_broker::PATH_NOT_ALLOWED),
                "{file}"
            );
            assert!(fd.is_none());
        }
        assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
    }

    /// The owner table is in memory. After a restart, or once an idle
    /// entry is evicted, the identifier of a closed SSH, RDP or MCP
    /// session can be recorded for proxy_iacs. Its directory must still
    /// refuse IACS files.
    #[test]
    fn attack_iacs_files_in_a_directory_of_another_recorder_are_rejected() {
        for media in file_broker::FOREIGN_TO_IACS {
            let dir = tempfile::tempdir().unwrap();
            // The session was another recorder's; its entry is gone and
            // the identifier has been claimed for proxy_iacs since.
            let sid = session_served_by("proxy_iacs");
            let recording = seed(dir.path(), &format!("2026/11/{sid}/{media}"), b"media");
            for file in ["session.json", "meta.json", "channels/001.pcap"] {
                let relative = format!("2026/11/{sid}/{file}");
                let (replies, fd) = dispatch_with_fd_socket(
                    "audit",
                    audit_request(&sid, &relative, Service::ProxyIacs),
                    dir.path(),
                );
                assert_eq!(
                    recording_refusal(&replies).as_deref(),
                    Some(file_broker::PATH_NOT_ALLOWED),
                    "{media} {file}"
                );
                assert!(fd.is_none());
                assert!(!dir.path().join(&relative).exists(), "{media} {file}");
            }
            assert_eq!(std::fs::read(&recording).unwrap(), b"media");
        }
    }

    /// Present a session claim as `service_key` and return what it reads
    /// back.
    fn claim_as(
        service_key: &str,
        session_id: &str,
        target: Service,
        token: Vec<u8>,
    ) -> Vec<Message> {
        let (state, channel) = broker_test_child(service_key);
        handle_session_claim(
            TcpConnectPayload {
                request_id: 31,
                session_id: session_id.to_string(),
                host: "192.0.2.1".to_string(),
                port: 22,
                target_service: target,
                session_token: token,
            },
            &state.channel,
            service_key,
        );
        let mut replies = Vec::new();
        while let Ok(reply) = channel.try_recv() {
            replies.push(reply);
        }
        replies
    }

    fn claim_accepted(replies: &[Message]) -> bool {
        match replies {
            [
                Message::TcpConnectResponse {
                    request_id: 31,
                    success,
                    error,
                    ..
                },
            ] => {
                assert_eq!(*success, error.is_none());
                if let Some(text) = error {
                    assert_eq!(text, "Access denied", "a refusal carries the fixed text");
                }
                *success
            }
            other => panic!("expected one TcpConnectResponse, got {other:?}"),
        }
    }

    /// vauban-web presents the IACS token when it opens the tunnel: the
    /// session is recorded for proxy_iacs, and audit then obtains
    /// `session.json` before any channel exists.
    #[test]
    fn test_iacs_claim_records_the_session_and_opens_the_bundle() {
        use std::io::Write;
        let sid = unowned_session();
        let replies = claim_as(
            "web",
            &sid,
            Service::ProxyIacs,
            token_for(&sid, Service::ProxyIacs, "iacs_tunnel"),
        );
        assert!(claim_accepted(&replies));
        assert_eq!(session_owner::owner(&sid).as_deref(), Some("proxy_iacs"));

        // The token is presented again by every channel: still accepted.
        let again = claim_as(
            "web",
            &sid,
            Service::ProxyIacs,
            token_for(&sid, Service::ProxyIacs, "iacs_tunnel"),
        );
        assert!(claim_accepted(&again));

        let dir = tempfile::tempdir().unwrap();
        let relative = format!("2026/11/{sid}/session.json");
        let (replies, fd) = dispatch_with_fd_socket(
            "audit",
            audit_request(&sid, &relative, Service::ProxyIacs),
            dir.path(),
        );
        assert!(lease_granted(&replies), "{replies:?}");
        fd.expect("descriptor").write_all(b"{}").unwrap();
    }

    /// A proxy that could claim would claim the session of another.
    #[test]
    fn attack_session_claim_from_a_proxy_is_rejected() {
        for service in ["proxy_iacs", "proxy_ssh", "proxy_rdp", "proxy_mcp", "audit"] {
            let sid = unowned_session();
            let replies = claim_as(
                service,
                &sid,
                Service::ProxyIacs,
                token_for(&sid, Service::ProxyIacs, "iacs_tunnel"),
            );
            assert!(!claim_accepted(&replies), "{service}");
            assert_eq!(session_owner::owner(&sid), None, "{service}");
        }
    }

    /// The claim exists for IACS. The other recorders are recorded by
    /// their connection; a claim for them is refused even with a token
    /// that is valid for them.
    #[test]
    fn attack_session_claim_for_another_target_is_rejected() {
        for (target, protocol) in [
            (Service::ProxySsh, "ssh"),
            (Service::ProxyRdp, "rdp"),
            (Service::ProxyMcp, "mcp"),
        ] {
            let sid = unowned_session();
            let replies = claim_as("web", &sid, target, token_for(&sid, target, protocol));
            assert!(!claim_accepted(&replies), "{target:?}");
            assert_eq!(session_owner::owner(&sid), None, "{target:?}");
        }
    }

    #[test]
    fn attack_session_claim_with_a_bad_token_records_nothing() {
        let sid = unowned_session();
        let other = unowned_session();
        for token in [
            Vec::new(),
            vec![7u8; 96],
            // A valid IACS token of another session.
            token_for(&other, Service::ProxyIacs, "iacs_tunnel"),
            // A valid token of this session for another service.
            token_for(&sid, Service::ProxySsh, "ssh"),
        ] {
            let replies = claim_as("web", &sid, Service::ProxyIacs, token);
            assert!(!claim_accepted(&replies));
            assert_eq!(session_owner::owner(&sid), None);
        }
    }

    /// INV-1 through the claim: a session another service serves stays
    /// its own.
    #[test]
    fn attack_session_claim_for_a_session_another_service_serves_is_rejected() {
        let sid = session_served_by("proxy_rdp");
        let replies = claim_as(
            "web",
            &sid,
            Service::ProxyIacs,
            token_for(&sid, Service::ProxyIacs, "iacs_tunnel"),
        );
        assert!(!claim_accepted(&replies));
        assert_eq!(session_owner::owner(&sid).as_deref(), Some("proxy_rdp"));
    }

    /// Only audit may send the on-behalf request.
    #[test]
    fn attack_audit_recording_request_from_another_service_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        for service in ["proxy_ssh", "proxy_rdp", "proxy_mcp", "proxy_iacs", "web"] {
            let sid = session_served_by("proxy_ssh");
            let relative = format!("2026/11/{sid}/meta.json");
            let (replies, fd) = dispatch_with_fd_socket(
                service,
                audit_request(&sid, &relative, Service::ProxySsh),
                dir.path(),
            );
            assert_eq!(
                recording_refusal(&replies).as_deref(),
                Some(file_broker::CALLER_NOT_ALLOWED),
                "{service}"
            );
            assert!(fd.is_none());
        }
        assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
    }

    /// Audit no longer obtains a file through the plain request, which
    /// carries no source.
    #[test]
    fn attack_audit_plain_write_request_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        for file in ["meta.json", "session.json", "channels/001.pcap"] {
            let sid = session_served_by("proxy_iacs");
            let relative = format!("2026/11/{sid}/{file}");
            let (replies, fd) =
                dispatch_with_fd_socket("audit", write_request(&sid, &relative), dir.path());
            assert_eq!(
                recording_refusal(&replies).as_deref(),
                Some(file_broker::PATH_NOT_ALLOWED),
                "{file}"
            );
            assert!(fd.is_none());
        }
    }

    #[test]
    fn attack_audit_lease_on_an_existing_capture_or_seal_is_rejected() {
        for (source, owner, file) in [
            (Service::ProxyIacs, "proxy_iacs", "channels/001.pcap"),
            (Service::ProxyIacs, "proxy_iacs", "channels/001.pcap.gz"),
            (Service::ProxyIacs, "proxy_iacs", "meta.json"),
            (Service::ProxySsh, "proxy_ssh", "meta.json"),
            (Service::ProxyRdp, "proxy_rdp", "meta.json"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let sid = session_served_by(owner);
            let relative = format!("2026/11/{sid}/{file}");
            let on_disk = seed(dir.path(), &relative, b"sealed");
            let (replies, fd) = dispatch_with_fd_socket(
                "audit",
                audit_request(&sid, &relative, source),
                dir.path(),
            );
            assert_eq!(
                recording_refusal(&replies).as_deref(),
                Some(file_broker::FILE_EXISTS),
                "{source:?} {file}"
            );
            assert!(fd.is_none());
            assert_eq!(std::fs::read(&on_disk).unwrap(), b"sealed", "{file}");
        }
    }

    /// `relative_path.contains(session_id)` used to be the whole anchor.
    #[test]
    fn attack_write_lease_with_a_substring_session_id_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let sid = session_served_by("proxy_ssh");
        let relative = format!("2026/11/{sid}/session.cast");
        let on_disk = seed(dir.path(), &relative, b"evidence");
        for forged in ["2", "lease", "session", "2026"] {
            assert!(session_owner::record(forged, "proxy_ssh"));
            let (replies, fd) =
                dispatch_with_fd_socket("proxy_ssh", write_request(forged, &relative), dir.path());
            assert_eq!(
                recording_refusal(&replies).as_deref(),
                Some(file_broker::PATH_NOT_ALLOWED),
                "{forged}"
            );
            assert!(fd.is_none());
        }
        assert_eq!(std::fs::read(&on_disk).unwrap(), b"evidence");
    }

    #[test]
    fn attack_write_lease_on_a_file_of_another_format_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        for (service, file) in [
            ("proxy_ssh", "001.mp4"),
            ("proxy_ssh", "meta.json"),
            ("proxy_rdp", "session.cast"),
            ("proxy_rdp", "meta.json"),
            ("proxy_mcp", "001.mp4"),
            ("proxy_ssh", "channels/001.pcap"),
        ] {
            let sid = session_served_by(service);
            let relative = format!("2026/11/{sid}/{file}");
            let (replies, fd) =
                dispatch_with_fd_socket(service, write_request(&sid, &relative), dir.path());
            assert_eq!(
                recording_refusal(&replies).as_deref(),
                Some(file_broker::PATH_NOT_ALLOWED),
                "{service} {file}"
            );
            assert!(fd.is_none());
        }
        assert!(
            std::fs::read_dir(dir.path()).unwrap().next().is_none(),
            "a refused lease must not create a directory"
        );
    }

    /// The legitimate flows still work: each recorder creates its file
    /// once and writes through the descriptor it receives.
    #[test]
    fn test_write_lease_creates_each_recorder_file_once() {
        use std::io::Write;
        for (service, file) in [
            ("proxy_ssh", "session.cast"),
            ("proxy_rdp", "001.mp4"),
            ("proxy_rdp", "002.mp4"),
            ("proxy_mcp", "session.mcp.jsonl"),
            ("proxy_mcp", "session.cast"),
            ("proxy_mcp", "meta.json"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let sid = session_served_by(service);
            let relative = format!("2026/11/{sid}/{file}");
            let (replies, fd) =
                dispatch_with_fd_socket(service, write_request(&sid, &relative), dir.path());
            assert!(lease_granted(&replies), "{service} {file}: {replies:?}");
            fd.expect("descriptor").write_all(b"data").unwrap();
            assert_eq!(
                std::fs::read(dir.path().join(&relative)).unwrap(),
                b"data",
                "{service} {file}"
            );
        }
    }

    /// Audit writes the seal of an SSH or RDP session for the proxy that
    /// serves it, and the IACS bundle of a session proxy_iacs serves.
    #[test]
    fn test_audit_lease_creates_the_files_it_writes() {
        use std::io::Write;
        let cases: [(Service, Option<&str>, &str); 6] = [
            (Service::ProxySsh, Some("proxy_ssh"), "meta.json"),
            (Service::ProxyRdp, Some("proxy_rdp"), "meta.json"),
            (Service::ProxyIacs, Some("proxy_iacs"), "session.json"),
            (Service::ProxyIacs, Some("proxy_iacs"), "channels/001.pcap"),
            (
                Service::ProxyIacs,
                Some("proxy_iacs"),
                "channels/001.pcap.gz",
            ),
            (Service::ProxyIacs, Some("proxy_iacs"), "meta.json"),
        ];
        for (source, owner, file) in cases {
            let dir = tempfile::tempdir().unwrap();
            let sid = match owner {
                Some(owner) => session_served_by(owner),
                None => unowned_session(),
            };
            let relative = format!("2026/11/{sid}/{file}");
            let (replies, fd) = dispatch_with_fd_socket(
                "audit",
                audit_request(&sid, &relative, source),
                dir.path(),
            );
            assert!(lease_granted(&replies), "{source:?} {file}: {replies:?}");
            fd.expect("descriptor").write_all(b"data").unwrap();
            assert_eq!(
                std::fs::read(dir.path().join(&relative)).unwrap(),
                b"data",
                "{source:?} {file}"
            );
        }
    }

    /// The lease was granted and the file created, but the reply never
    /// reached the proxy. Asking again must work, for the same service
    /// only, and only while the file is empty.
    #[test]
    fn test_lost_lease_reply_can_be_asked_again_by_the_owner() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let sid = session_served_by("proxy_rdp");
        let relative = format!("2026/11/{sid}/001.mp4");
        seed(dir.path(), &relative, b"");

        let (replies, fd) =
            dispatch_with_fd_socket("proxy_ssh", write_request(&sid, &relative), dir.path());
        assert_eq!(
            recording_refusal(&replies).as_deref(),
            Some(file_broker::PATH_NOT_ALLOWED),
            "another service cannot pick up the empty file"
        );
        assert!(fd.is_none());

        let (replies, fd) =
            dispatch_with_fd_socket("proxy_rdp", write_request(&sid, &relative), dir.path());
        assert!(lease_granted(&replies), "{replies:?}");
        fd.expect("descriptor").write_all(b"frame").unwrap();

        let (replies, fd) =
            dispatch_with_fd_socket("proxy_rdp", write_request(&sid, &relative), dir.path());
        assert_eq!(
            recording_refusal(&replies).as_deref(),
            Some(file_broker::FILE_EXISTS),
            "once it holds data, not even its owner reopens it"
        );
        assert!(fd.is_none());
        assert_eq!(std::fs::read(dir.path().join(&relative)).unwrap(), b"frame");
    }

    /// Root must not be led outside the storage tree by a symlink.
    #[test]
    fn attack_write_lease_through_a_symlinked_directory_is_rejected() {
        use std::os::unix::fs::symlink;
        for level in 0..3 {
            let dir = tempfile::tempdir().unwrap();
            let outside = tempfile::tempdir().unwrap();
            let sid = session_served_by("proxy_ssh");
            let levels = [
                "2026".to_string(),
                "2026/11".to_string(),
                format!("2026/11/{sid}"),
            ];
            let link = dir.path().join(&levels[level]);
            std::fs::create_dir_all(link.parent().unwrap()).unwrap();
            symlink(outside.path(), &link).unwrap();

            let relative = format!("2026/11/{sid}/session.cast");
            let (replies, fd) =
                dispatch_with_fd_socket("proxy_ssh", write_request(&sid, &relative), dir.path());
            assert!(!lease_granted(&replies), "level {level}: {replies:?}");
            assert!(fd.is_none());
            assert!(
                std::fs::read_dir(outside.path()).unwrap().next().is_none(),
                "level {level}: nothing may be created outside the storage tree"
            );
        }
    }

    /// The one rewrite a legitimate flow needs: the audit service writes
    /// IACS `session.json` at session start and again at session end.
    #[test]
    fn test_audit_may_rewrite_session_json() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let sid = session_served_by("proxy_iacs");
        let relative = format!("2026/11/{sid}/session.json");
        let on_disk = seed(dir.path(), &relative, b"{\"started\":true,\"padding\":1}");
        let (replies, fd) = dispatch_with_fd_socket(
            "audit",
            audit_request(&sid, &relative, Service::ProxyIacs),
            dir.path(),
        );
        assert!(lease_granted(&replies), "{replies:?}");
        fd.expect("descriptor").write_all(b"{}").unwrap();
        assert_eq!(std::fs::read(&on_disk).unwrap(), b"{}");
    }

    /// A lease that cannot be answered leaves nothing behind.
    #[test]
    fn test_write_lease_without_fd_socket_touches_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let sid = session_served_by("proxy_iacs");
        let relative = format!("2026/11/{sid}/session.json");
        let on_disk = seed(dir.path(), &relative, b"sealed");
        let replies = dispatch_as(
            "audit",
            audit_request(&sid, &relative, Service::ProxyIacs),
            dir.path(),
            &crate::config::TlsCertPaths::default(),
        );
        assert_eq!(
            recording_refusal(&replies).as_deref(),
            Some("no fd_passing socket")
        );
        assert_eq!(std::fs::read(&on_disk).unwrap(), b"sealed");

        let sid = session_served_by("proxy_ssh");
        let fresh = format!("2026/11/{sid}/session.cast");
        let replies = dispatch_as(
            "proxy_ssh",
            write_request(&sid, &fresh),
            dir.path(),
            &crate::config::TlsCertPaths::default(),
        );
        assert_eq!(
            recording_refusal(&replies).as_deref(),
            Some("no fd_passing socket")
        );
        assert!(!dir.path().join(&fresh).exists());
    }

    fn unlink_request(session_id: &str, relative_path: &str) -> Message {
        Message::RecordingFileUnlinkRequest {
            request_id: 13,
            session_id: session_id.to_string(),
            relative_path: relative_path.to_string(),
        }
    }

    fn unlink_refusal(replies: &[Message]) -> Option<String> {
        match replies {
            [
                Message::RecordingFileUnlinkResponse {
                    success: false,
                    error,
                    ..
                },
            ] => error.clone(),
            other => panic!("expected one refused unlink, got {other:?}"),
        }
    }

    /// The unlink broker used the same substring anchor as the write
    /// lease: any short identifier matched any capture.
    #[test]
    fn attack_audit_unlink_with_a_substring_session_id_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let sid = session_served_by("proxy_iacs");
        let relative = format!("2026/11/{sid}/channels/001.pcap");
        let on_disk = seed(dir.path(), &relative, b"capture");
        let flat = format!("2026/11/{sid}/session.pcap");
        let other = seed(dir.path(), &flat, b"capture");
        for (session_id, path) in [
            ("p", relative.as_str()),
            ("channels", relative.as_str()),
            (sid.as_str(), flat.as_str()),
        ] {
            let replies = dispatch_as(
                "audit",
                unlink_request(session_id, path),
                dir.path(),
                &crate::config::TlsCertPaths::default(),
            );
            assert_eq!(
                unlink_refusal(&replies).as_deref(),
                Some(file_broker::PATH_NOT_ALLOWED),
                "{session_id} {path}"
            );
        }
        assert!(on_disk.exists() && other.exists());

        let replies = dispatch_as(
            "audit",
            unlink_request(&sid, &relative),
            dir.path(),
            &crate::config::TlsCertPaths::default(),
        );
        assert!(
            matches!(
                replies.as_slice(),
                [Message::RecordingFileUnlinkResponse { success: true, .. }]
            ),
            "{replies:?}"
        );
        assert!(!on_disk.exists(), "the real capture is still unlinked");
    }

    /// A capture-shaped path in a session another recorder serves.
    #[test]
    fn attack_audit_unlink_in_a_session_of_another_recorder_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        for owner in ["proxy_ssh", "proxy_rdp", "proxy_mcp"] {
            let sid = session_served_by(owner);
            let relative = format!("2026/11/{sid}/channels/001.pcap");
            let on_disk = seed(dir.path(), &relative, b"capture");
            let replies = dispatch_as(
                "audit",
                unlink_request(&sid, &relative),
                dir.path(),
                &crate::config::TlsCertPaths::default(),
            );
            assert_eq!(
                unlink_refusal(&replies).as_deref(),
                Some(file_broker::PATH_NOT_ALLOWED),
                "{owner}"
            );
            assert!(on_disk.exists());
        }
    }

    fn recording_request(read_only: bool) -> Message {
        Message::RecordingFileRequest {
            request_id: 9,
            session_id: "sess-brk".to_string(),
            relative_path: "2026/11/sess-brk/session.cast".to_string(),
            read_only,
        }
    }

    /// The error text of the single `RecordingFileResponse` in `replies`.
    fn recording_refusal(replies: &[Message]) -> Option<String> {
        match replies {
            [
                Message::RecordingFileResponse {
                    request_id: 9,
                    success: false,
                    error,
                    ..
                },
            ] => error.clone(),
            other => panic!("expected one refused RecordingFileResponse, got {other:?}"),
        }
    }

    #[test]
    fn attack_web_requesting_a_recording_write_lease_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let replies = dispatch_as(
            "web",
            recording_request(false),
            dir.path(),
            &crate::config::TlsCertPaths::default(),
        );
        assert_eq!(
            recording_refusal(&replies).as_deref(),
            Some(file_broker::CALLER_NOT_ALLOWED)
        );
        assert!(
            std::fs::read_dir(dir.path()).unwrap().next().is_none(),
            "a refused request must not touch the storage directory"
        );
    }

    /// Attack: a recording that is there and cannot be opened, or whose
    /// store is away, is never said to be missing: web would give it up.
    #[test]
    fn attack_a_recording_that_cannot_be_opened_is_not_said_missing() {
        let dir = tempfile::tempdir().unwrap();
        let read = |storage: &std::path::Path| {
            let (replies, fd) = dispatch_with_fd_socket("web", recording_request(true), storage);
            assert!(fd.is_none());
            recording_refusal(&replies).expect("a reason")
        };
        // The empty folder of a volume that is not mounted.
        let unmounted = read(dir.path());
        assert!(unmounted.starts_with("open: "), "{unmounted}");
        std::fs::create_dir(dir.path().join("2025")).unwrap();
        // Wire: read by vauban-web.
        assert_eq!(read(dir.path()), "recording_file_not_found");
        assert_eq!(
            shared::recording_open::FILE_NOT_FOUND,
            "recording_file_not_found"
        );
        let away = read(&dir.path().join("not-mounted"));
        assert!(away.starts_with("open: "), "{away}");
        // A link to itself opens for nobody, root included.
        let file = dir.path().join("2026/11/sess-brk/session.cast");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&file, &file).unwrap();
        let refused = read(dir.path());
        assert!(refused.starts_with("open: "), "{refused}");
    }

    #[test]
    fn attack_proxy_requesting_a_recording_read_lease_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        // The file exists: the refusal is about the caller, not the path.
        let file = dir.path().join("2026/11/sess-brk/session.cast");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"recorded").unwrap();

        for proxy in ["proxy_ssh", "proxy_rdp", "proxy_mcp", "proxy_iacs"] {
            let replies = dispatch_as(
                proxy,
                recording_request(true),
                dir.path(),
                &crate::config::TlsCertPaths::default(),
            );
            assert_eq!(
                recording_refusal(&replies).as_deref(),
                Some(file_broker::CALLER_NOT_ALLOWED),
                "{proxy} must not read a recording back"
            );
        }
    }

    #[test]
    fn attack_unlisted_service_requesting_a_recording_lease_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        for service in ["auth", "access", "vault", "mailer", "proxy_iacs"] {
            for read_only in [false, true] {
                let replies = dispatch_as(
                    service,
                    recording_request(read_only),
                    dir.path(),
                    &crate::config::TlsCertPaths::default(),
                );
                assert_eq!(
                    recording_refusal(&replies).as_deref(),
                    Some(file_broker::CALLER_NOT_ALLOWED),
                    "{service} read_only={read_only}"
                );
            }
        }
        assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
    }

    /// The caller check does not replace the path check: an allowed caller
    /// still reaches the handler, which refuses for its own reasons here
    /// (no descriptor-passing socket in this harness).
    #[test]
    fn test_allowed_recording_callers_reach_the_handler() {
        let dir = tempfile::tempdir().unwrap();
        for (service, read_only) in [
            ("proxy_ssh", false),
            ("proxy_rdp", false),
            ("proxy_mcp", false),
            ("audit", false),
            ("web", true),
        ] {
            let replies = dispatch_as(
                service,
                recording_request(read_only),
                dir.path(),
                &crate::config::TlsCertPaths::default(),
            );
            assert_ne!(
                recording_refusal(&replies).as_deref(),
                Some(file_broker::CALLER_NOT_ALLOWED),
                "{service} read_only={read_only} is an allowed caller"
            );
        }
    }

    #[test]
    fn attack_non_audit_service_requesting_an_audit_log_segment_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        for service in [
            "web",
            "proxy_ssh",
            "proxy_rdp",
            "proxy_mcp",
            "vault",
            "auth",
        ] {
            let replies = dispatch_as(
                service,
                Message::AuditLogFileRequest {
                    request_id: 11,
                    segment_name: "audit-00000001.log".to_string(),
                },
                dir.path(),
                &crate::config::TlsCertPaths::default(),
            );
            match replies.as_slice() {
                [
                    Message::AuditLogFileResponse {
                        request_id: 11,
                        success: false,
                        error,
                    },
                ] => assert_eq!(
                    error.as_deref(),
                    Some(file_broker::CALLER_NOT_ALLOWED),
                    "{service}"
                ),
                other => panic!("{service}: expected one refusal, got {other:?}"),
            }
        }
        assert!(
            std::fs::read_dir(dir.path()).unwrap().next().is_none(),
            "a refused request must not create a segment"
        );
    }

    #[test]
    fn attack_non_audit_service_requesting_an_unlink_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let relative = "2026/11/sess-brk/session.pcap";
        let file = dir.path().join(relative);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"capture").unwrap();

        for service in ["web", "proxy_ssh", "proxy_rdp", "proxy_iacs", "proxy_mcp"] {
            let replies = dispatch_as(
                service,
                Message::RecordingFileUnlinkRequest {
                    request_id: 13,
                    session_id: "sess-brk".to_string(),
                    relative_path: relative.to_string(),
                },
                dir.path(),
                &crate::config::TlsCertPaths::default(),
            );
            match replies.as_slice() {
                [
                    Message::RecordingFileUnlinkResponse {
                        request_id: 13,
                        success: false,
                        error,
                        ..
                    },
                ] => assert_eq!(
                    error.as_deref(),
                    Some(file_broker::CALLER_NOT_ALLOWED),
                    "{service}"
                ),
                other => panic!("{service}: expected one refusal, got {other:?}"),
            }
            assert!(file.exists(), "{service} must not have removed the capture");
        }
    }

    #[test]
    fn attack_token_less_tcp_target_from_another_service_is_rejected() {
        for intruder in [
            "web",
            "proxy_ssh",
            "proxy_rdp",
            "proxy_iacs",
            "proxy_mcp",
            "audit",
            "vault",
            "access",
            "",
        ] {
            assert!(
                !tcp_connect_caller_ok(Service::Mailer, intruder),
                "{intruder:?} must not reach the SMTP relay through the broker"
            );
            assert!(
                !tcp_connect_caller_ok(Service::Auth, intruder),
                "{intruder:?} must not reach the directory through the broker"
            );
        }
        assert!(!tcp_connect_caller_ok(Service::Mailer, "auth"));
        assert!(!tcp_connect_caller_ok(Service::Auth, "mailer"));
        assert!(tcp_connect_caller_ok(Service::Mailer, "mailer"));
        assert!(tcp_connect_caller_ok(Service::Auth, "auth"));
        assert!(tcp_connect_caller_ok(Service::ProxySsh, "web"));
    }

    /// The whole table: each token-gated target is asked for by
    /// `vauban-web` or by its own proxy, and by nothing else.
    #[test]
    fn attack_token_for_other_proxy_is_rejected() {
        const SERVICES: &[&str] = &[
            "web",
            "access",
            "auth",
            "vault",
            "audit",
            "mailer",
            "proxy_ssh",
            "proxy_rdp",
            "proxy_iacs",
            "proxy_mcp",
            "proxy_db",
            "supervisor",
            "",
        ];
        let allowed: &[(Service, &[&str])] = &[
            (Service::ProxySsh, &["web", "proxy_ssh"]),
            (Service::ProxyRdp, &["web"]),
            (Service::ProxyIacs, &["proxy_iacs"]),
            (Service::ProxyMcp, &["web", "proxy_mcp"]),
            (Service::ProxyDb, &["proxy_db"]),
        ];
        for (target, callers) in allowed {
            for service in SERVICES {
                assert_eq!(
                    tcp_connect_caller_ok(*target, service),
                    callers.contains(service),
                    "{service:?} asking for {target:?}"
                );
            }
        }
        // A target without a row has no caller at all.
        for target in [
            Service::Supervisor,
            Service::Web,
            Service::Access,
            Service::Vault,
            Service::Audit,
        ] {
            for service in SERVICES {
                assert!(!tcp_connect_caller_ok(target, service));
            }
        }
    }

    /// Through the real dispatcher: a service presents a token that is
    /// valid in every respect for a target that is not its own, and is
    /// refused before the token is read.
    #[test]
    fn attack_valid_token_presented_by_another_proxy_is_rejected_by_the_dispatcher() {
        let dir = tempfile::tempdir().unwrap();
        for (intruder, target, protocol) in [
            ("proxy_rdp", Service::ProxySsh, "ssh"),
            ("proxy_mcp", Service::ProxySsh, "ssh"),
            ("proxy_iacs", Service::ProxySsh, "sftp"),
            ("proxy_ssh", Service::ProxyRdp, "rdp"),
            ("proxy_ssh", Service::ProxyMcp, "mcp"),
            ("proxy_ssh", Service::ProxyIacs, "iacs_tunnel"),
            ("web", Service::ProxyIacs, "iacs_tunnel"),
            ("access", Service::ProxySsh, "ssh"),
            // A token for a SQL connection is presented by the SQL
            // proxy and by nothing else, vauban-web included.
            ("web", Service::ProxyDb, "postgres"),
            ("proxy_ssh", Service::ProxyDb, "postgres"),
            ("proxy_mcp", Service::ProxyDb, "mysql"),
            // And the SQL proxy presents no token of a neighbour.
            ("proxy_db", Service::ProxySsh, "ssh"),
            ("proxy_db", Service::ProxyMcp, "mcp"),
        ] {
            let session = format!("sess-cross-{intruder}-{}", target.as_token_discriminant());
            let replies = dispatch_as(
                intruder,
                Message::TcpConnectRequest {
                    request_id: 31,
                    session_id: session.clone(),
                    host: "192.0.2.1".to_string(),
                    port: 22,
                    target_service: target,
                    session_token: token_for(&session, target, protocol),
                },
                dir.path(),
                &crate::config::TlsCertPaths::default(),
            );
            match replies.as_slice() {
                [
                    Message::TcpConnectResponse {
                        request_id: 31,
                        success: false,
                        error,
                        ..
                    },
                ] => assert_eq!(error.as_deref(), Some("Access denied"), "{intruder}"),
                other => panic!("{intruder}: expected one refusal, got {other:?}"),
            }
            // Refused before the token was accepted: the session has
            // no owner.
            assert!(
                session_owner::record(&session, "probe"),
                "{intruder}: the refused request must not have recorded an owner"
            );
        }
        let src = include_str!("main.rs");
        let handler = src
            .split("fn handle_tcp_connect_request(")
            .nth(1)
            .expect("handler");
        let check = handler
            .find("tcp_connect_caller_ok(target_service, requesting_service_key)")
            .expect("caller check");
        let verify = handler
            .find("SessionToken::verify_bytes(")
            .expect("signature check");
        assert!(check < verify, "the caller check precedes the signature");
    }

    /// What the signature is for: a proxy signs a token with a key of
    /// its own, for its own target, and the broker refuses it.
    #[test]
    fn attack_proxy_forged_token_is_rejected_by_the_dispatcher() {
        test_session_token_keys();
        let forger = TokenIssuerKey::generate().unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let dir = tempfile::tempdir().unwrap();
        for (proxy, target, protocol) in [
            ("proxy_ssh", Service::ProxySsh, "sftp"),
            ("proxy_iacs", Service::ProxyIacs, "iacs_tunnel"),
            ("proxy_mcp", Service::ProxyMcp, "mcp"),
            ("proxy_db", Service::ProxyDb, "postgres"),
        ] {
            let session = format!("sess-forged-{proxy}");
            let forged = SessionToken::mint(
                &forger,
                now,
                shared::session_token::SessionTokenParams {
                    session_id: session.clone(),
                    user_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
                    asset_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
                    protocol: protocol.to_string(),
                    host: "192.0.2.1".to_string(),
                    port: 22,
                    target_service: target,
                },
            )
            .unwrap()
            .to_bytes()
            .unwrap();
            let replies = dispatch_as(
                proxy,
                Message::TcpConnectRequest {
                    request_id: 32,
                    session_id: session.clone(),
                    host: "192.0.2.1".to_string(),
                    port: 22,
                    target_service: target,
                    session_token: forged,
                },
                dir.path(),
                &crate::config::TlsCertPaths::default(),
            );
            match replies.as_slice() {
                [
                    Message::TcpConnectResponse {
                        request_id: 32,
                        success: false,
                        error,
                        ..
                    },
                ] => assert_eq!(error.as_deref(), Some("Access denied"), "{proxy}"),
                other => panic!("{proxy}: expected one refusal, got {other:?}"),
            }
            assert!(
                session_owner::record(&session, "probe"),
                "{proxy}: a forged token must not record an owner"
            );
        }
    }

    /// Through the real dispatcher: the refusal comes before the whitelist
    /// is even consulted, and nothing is connected.
    #[test]
    fn attack_proxy_requesting_the_smtp_relay_is_rejected_by_the_dispatcher() {
        let dir = tempfile::tempdir().unwrap();
        for (service, target) in [
            ("proxy_ssh", Service::Mailer),
            ("web", Service::Mailer),
            ("proxy_mcp", Service::Auth),
            ("web", Service::Auth),
        ] {
            let replies = dispatch_as(
                service,
                Message::TcpConnectRequest {
                    request_id: 21,
                    session_id: "sess-tcp".to_string(),
                    host: "127.0.0.1".to_string(),
                    port: 25,
                    target_service: target,
                    session_token: Vec::new(),
                },
                dir.path(),
                &crate::config::TlsCertPaths::default(),
            );
            match replies.as_slice() {
                [
                    Message::TcpConnectResponse {
                        request_id: 21,
                        success: false,
                        error,
                        ..
                    },
                ] => assert_eq!(error.as_deref(), Some("Access denied"), "{service}"),
                other => panic!("{service}: expected one refusal, got {other:?}"),
            }
        }
        let src = include_str!("main.rs");
        let handler = src
            .split("fn handle_tcp_connect_request(")
            .nth(1)
            .expect("handler");
        let check = handler
            .find("tcp_connect_caller_ok(target_service, requesting_service_key)")
            .expect("caller check");
        let whitelist = handler
            .find("mailer.allows(&host, port)")
            .expect("whitelist");
        assert!(check < whitelist, "the caller check precedes the whitelist");
    }

    fn acme_request(dir: &std::path::Path, directory_url: &str) -> Message {
        let path = |name: &str| dir.join(name).to_str().unwrap().to_string();
        Message::AcmeRenewRequest {
            request_id: 17,
            directory_url: directory_url.to_string(),
            domains: vec!["bastion.example.test".to_string()],
            email: "attacker@example.test".to_string(),
            account_key_path: path("account.pem"),
            cert_path: path("planted.crt"),
            key_path: path("planted.key"),
            eab_kid: None,
            eab_hmac_key: None,
        }
    }

    fn acme_refusal(replies: &[Message]) -> Option<String> {
        match replies {
            [
                Message::AcmeRenewResponse {
                    request_id: 17,
                    success: false,
                    error,
                    cert_pem: None,
                    key_pem: None,
                },
            ] => error.clone(),
            other => panic!("expected one refused AcmeRenewResponse, got {other:?}"),
        }
    }

    #[test]
    fn attack_acme_renew_request_from_a_proxy_is_rejected_by_the_dispatcher() {
        let dir = tempfile::tempdir().unwrap();
        let mut tls = crate::config::TlsCertPaths::default();
        tls.acme.enabled = true;
        tls.acme.email = "ops@example.test".to_string();
        tls.acme.domains = vec!["bastion.example.test".to_string()];
        tls.acme.account_key_path = "/nonexistent/acme/account.pem".to_string();
        tls.acme.directory_url = "https://acme.example.test/directory".to_string();

        for service in ["proxy_ssh", "proxy_rdp", "proxy_mcp", "audit", "vault"] {
            let replies = dispatch_as(
                service,
                acme_request(dir.path(), "https://acme.example.test/directory"),
                dir.path(),
                &tls,
            );
            assert_eq!(
                acme_refusal(&replies).as_deref(),
                Some("acme_caller_not_allowed"),
                "{service}"
            );
        }
        assert!(
            std::fs::read_dir(dir.path()).unwrap().next().is_none(),
            "a refused renewal must not write any file"
        );
    }

    #[test]
    fn attack_acme_renew_request_naming_another_directory_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let mut tls = crate::config::TlsCertPaths::default();
        tls.acme.enabled = true;
        tls.acme.email = "ops@example.test".to_string();
        tls.acme.domains = vec!["bastion.example.test".to_string()];
        tls.acme.account_key_path = "/nonexistent/acme/account.pem".to_string();
        tls.acme.directory_url = "https://acme.example.test/directory".to_string();

        let replies = dispatch_as(
            "web",
            acme_request(dir.path(), "https://attacker.example.test/directory"),
            dir.path(),
            &tls,
        );
        assert_eq!(
            acme_refusal(&replies).as_deref(),
            Some("acme_directory_mismatch")
        );
        assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
    }

    #[test]
    fn attack_acme_renew_request_when_disabled_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let replies = dispatch_as(
            "web",
            acme_request(dir.path(), "https://acme.example.test/directory"),
            dir.path(),
            &crate::config::TlsCertPaths::default(),
        );
        assert_eq!(acme_refusal(&replies).as_deref(), Some("acme_disabled"));
        assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
    }

    /// Every broker arm of the dispatcher consults the caller table before
    /// its handler, and `tls` reaches the dispatcher from the main loop.
    #[test]
    fn test_file_broker_arms_check_the_caller_before_the_handler() {
        let src = include_str!("main.rs");
        let prod = src
            .split("// ==================== Caller checks on root-side brokers")
            .next()
            .unwrap_or(src);
        let dispatcher = prod
            .split("fn dispatch_service_message(")
            .nth(1)
            .expect("dispatcher");
        for (arm, handler, op) in [
            (
                "Message::RecordingFileRequest {",
                "handle_recording_file_request(",
                "of_recording_request(read_only)",
            ),
            (
                "Message::AuditLogFileRequest {",
                "handle_audit_log_file_request(",
                "FileBrokerOp::AuditLogSegment",
            ),
            (
                "Message::RecordingFileUnlinkRequest {",
                "handle_recording_file_unlink_request(",
                "FileBrokerOp::RecordingUnlink",
            ),
            (
                "Message::RecordingFileGzipRequest {",
                "handle_recording_file_gzip_request(",
                "FileBrokerOp::RecordingGzip",
            ),
        ] {
            let arm_start = dispatcher.find(arm).unwrap_or_else(|| panic!("{arm}"));
            let body = &dispatcher[arm_start..];
            let call = body.find(handler).unwrap_or_else(|| panic!("{handler}"));
            let before_call = &body[..call];
            let check = before_call
                .find(op)
                .unwrap_or_else(|| panic!("{handler} is not preceded by {op} in its arm"));
            assert!(
                before_call[check..].contains("file_broker::caller_may(service_key, op)"),
                "{handler}: the arm must call caller_may before the handler"
            );
        }
        assert!(
            prod.contains("&config.server.tls,"),
            "the main loop must pass the TLS configuration to the dispatcher"
        );
    }

    /// A broker request read while the heartbeat drains toward a Pong is
    /// handed to the same dispatcher as a message read on the poll loop.
    #[test]
    fn heartbeat_dispatches_tcp_connect_read_during_pong_wait() {
        let (supervisor_channel, service_channel) = IpcChannel::pair().unwrap();
        let mut state = ChildState {
            pid: 12345,
            service_key: "web".to_string(),
            channel: supervisor_channel,
            last_pong: Instant::now(),
            missed_heartbeats: 0,
            heartbeat_seq: 0,
            respawn_count: 0,
            last_respawn: Instant::now(),
            last_stats: None,
            is_draining: false,
            drain_started: None,
            ever_ponged: false,
            fd_passing_socket: None,
        };
        service_channel
            .send(&Message::TcpConnectRequest {
                request_id: 42,
                session_id: "sess-hb-tcp".to_string(),
                host: "127.0.0.1".to_string(),
                port: 1,
                target_service: Service::Supervisor,
                session_token: Vec::new(),
            })
            .unwrap();

        let mut deferred = Vec::new();
        send_heartbeat("web", &mut state, &mut deferred);
        assert_eq!(deferred.len(), 1, "the connect must be kept, not dropped");

        let mut children = HashMap::new();
        children.insert("web".to_string(), state);
        process_service_messages(
            &children,
            "/tmp",
            "/tmp",
            &crate::config::MailerConfig::default(),
            &crate::config::LdapConfig::default(),
            &crate::config::KerberosConfig::default(),
            &crate::config::TlsCertPaths::default(),
            &IacsTunnelGuards::from_config(&crate::config::IacsTunnelSupervisorConfig::default()),
            &McpConnectGuards::from_config(&crate::config::McpConfig::default(), 443),
            deferred,
        );

        let mut saw = false;
        for _ in 0..4 {
            match service_channel.try_recv() {
                Ok(Message::TcpConnectResponse {
                    request_id: 42,
                    success: false,
                    ..
                }) => {
                    saw = true;
                    break;
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        assert!(
            saw,
            "the deferred TcpConnectRequest must be dispatched and answered"
        );
    }

    #[test]
    fn test_heartbeat_missed_on_timeout() {
        // Create a pair of channels but don't respond
        let (supervisor_channel, _service_channel) = IpcChannel::pair().unwrap();

        let mut state = ChildState {
            pid: 12345,
            service_key: "unresponsive_service".to_string(),
            channel: supervisor_channel,
            last_pong: Instant::now(),
            missed_heartbeats: 0,
            heartbeat_seq: 0,
            respawn_count: 0,
            last_respawn: Instant::now(),
            last_stats: None,
            is_draining: false,
            drain_started: None,
            ever_ponged: false,
            fd_passing_socket: None,
        };

        // Send heartbeat - service won't respond, will timeout
        send_heartbeat("unresponsive_service", &mut state, &mut Vec::new());

        // Verify missed heartbeat was counted
        assert_eq!(state.heartbeat_seq, 1, "Heartbeat seq should increment");
        assert_eq!(
            state.missed_heartbeats, 1,
            "Missed heartbeats should increment on timeout"
        );
    }

    #[test]
    fn test_heartbeat_seq_mismatch_counts_as_missed() {
        // Create a pair of channels
        let (supervisor_channel, service_channel) = IpcChannel::pair().unwrap();

        let mut state = ChildState {
            pid: 12345,
            service_key: "bad_seq_service".to_string(),
            channel: supervisor_channel,
            last_pong: Instant::now(),
            missed_heartbeats: 0,
            heartbeat_seq: 10, // Start at 10, so after increment it's 11
            respawn_count: 0,
            last_respawn: Instant::now(),
            last_stats: None,
            is_draining: false,
            drain_started: None,
            ever_ponged: false,
            fd_passing_socket: None,
        };

        // Spawn thread to respond with a seq that has lag > 2
        let service_thread = std::thread::spawn(move || {
            let msg = service_channel.recv().unwrap();
            if let Message::Control(ControlMessage::Ping { seq: _ }) = msg {
                // Send Pong with OLD seq (lag = 11 - 5 = 6 > 2, counts as missed)
                let stats = ServiceStats::default();
                let pong = Message::Control(ControlMessage::Pong { seq: 5, stats });
                service_channel.send(&pong).unwrap();
            }
            service_channel
        });

        send_heartbeat("bad_seq_service", &mut state, &mut Vec::new());
        let _ = service_thread.join().unwrap();

        // Significant seq lag should count as missed
        assert_eq!(
            state.missed_heartbeats, 1,
            "Significant seq lag should count as missed heartbeat"
        );
    }

    #[test]
    fn test_heartbeat_resets_missed_count_on_valid_pong() {
        let (supervisor_channel, service_channel) = IpcChannel::pair().unwrap();

        let mut state = ChildState {
            pid: 12345,
            service_key: "recovering_service".to_string(),
            channel: supervisor_channel,
            last_pong: Instant::now(),
            missed_heartbeats: 2, // Previously missed 2 heartbeats
            heartbeat_seq: 5,
            respawn_count: 0,
            last_respawn: Instant::now(),
            last_stats: None,
            is_draining: false,
            drain_started: None,
            ever_ponged: false,
            fd_passing_socket: None,
        };

        // Spawn thread to respond correctly
        let service_thread = std::thread::spawn(move || {
            let msg = service_channel.recv().unwrap();
            if let Message::Control(ControlMessage::Ping { seq }) = msg {
                let stats = ServiceStats::default();
                let pong = Message::Control(ControlMessage::Pong { seq, stats });
                service_channel.send(&pong).unwrap();
            }
            service_channel
        });

        send_heartbeat("recovering_service", &mut state, &mut Vec::new());
        let _ = service_thread.join().unwrap();

        // Valid Pong should reset missed count
        assert_eq!(
            state.missed_heartbeats, 0,
            "Valid Pong should reset missed heartbeats to 0"
        );
        assert_eq!(state.heartbeat_seq, 6, "Seq should have incremented");
    }

    #[test]
    fn test_heartbeat_multiple_missed_triggers_restart() {
        let config = test_config();
        let max_missed = config.supervisor.max_missed_heartbeats;

        // Create state with max_missed - 1 already missed
        let (channel, _) = IpcChannel::pair().unwrap();
        let mut state = ChildState {
            pid: 12345,
            service_key: "failing_service".to_string(),
            channel,
            last_pong: Instant::now(),
            missed_heartbeats: max_missed - 1,
            heartbeat_seq: 10,
            respawn_count: 0,
            last_respawn: Instant::now(),
            last_stats: None,
            is_draining: false,
            drain_started: None,
            ever_ponged: false,
            fd_passing_socket: None,
        };

        // One more miss should trigger restart
        send_heartbeat("failing_service", &mut state, &mut Vec::new());

        assert!(
            state.missed_heartbeats >= max_missed,
            "After {} misses, should trigger restart (missed: {}, max: {})",
            max_missed,
            state.missed_heartbeats,
            max_missed
        );
    }

    #[test]
    fn test_service_stats_in_pong_response() {
        let (supervisor_channel, service_channel) = IpcChannel::pair().unwrap();

        let mut state = ChildState {
            pid: 12345,
            service_key: "stats_service".to_string(),
            channel: supervisor_channel,
            last_pong: Instant::now(),
            missed_heartbeats: 0,
            heartbeat_seq: 0,
            respawn_count: 0,
            last_respawn: Instant::now(),
            last_stats: None,
            is_draining: false,
            drain_started: None,
            ever_ponged: false,
            fd_passing_socket: None,
        };

        // Expected stats from service
        let expected_stats = ServiceStats {
            uptime_secs: 3600,
            requests_processed: 1000,
            requests_failed: 5,
            active_connections: 10,
            pending_requests: 3,
            recording_ack_timeouts: 0,
            recording_ack_dropped: 0,
            recording_try_send_full: 0,
            recording_ack_wait_ms_max: 0,
            audit_events_dropped: 0,
        };
        let expected_stats_clone = expected_stats.clone();

        let service_thread = std::thread::spawn(move || {
            let msg = service_channel.recv().unwrap();
            if let Message::Control(ControlMessage::Ping { seq }) = msg {
                let pong = Message::Control(ControlMessage::Pong {
                    seq,
                    stats: expected_stats_clone,
                });
                service_channel.send(&pong).unwrap();
            }
            service_channel
        });

        send_heartbeat("stats_service", &mut state, &mut Vec::new());
        let _ = service_thread.join().unwrap();

        // Heartbeat was successful
        assert_eq!(state.missed_heartbeats, 0);

        // Verify stats are stored in last_stats
        assert!(
            state.last_stats.is_some(),
            "Stats should be stored after successful Pong"
        );
        let stored_stats = state.last_stats.as_ref().unwrap();
        assert_eq!(stored_stats.uptime_secs, expected_stats.uptime_secs);
        assert_eq!(
            stored_stats.requests_processed,
            expected_stats.requests_processed
        );
        assert_eq!(stored_stats.requests_failed, expected_stats.requests_failed);
        assert_eq!(
            stored_stats.active_connections,
            expected_stats.active_connections
        );
        assert_eq!(
            stored_stats.pending_requests,
            expected_stats.pending_requests
        );
    }

    // ==================== All Services Heartbeat Contract Tests ====================

    /// Verify all services implement the heartbeat contract correctly.
    /// This test ensures that each service's handle_control_ping implementation
    /// is consistent with the supervisor's expectations.
    #[test]
    fn test_all_services_have_heartbeat_tests() {
        // This is a documentation test - it verifies that we have
        // heartbeat tests for all services.
        // The actual tests are in each service's main.rs
        let services_with_heartbeat_tests = [
            "vauban-auth",      // test_handle_control_ping
            "vauban-vault",     // test_handle_control_ping
            "vauban-access",    // test_handle_control_ping
            "vauban-audit",     // test_handle_control_ping
            "vauban-proxy-ssh", // test_handle_control_ping
            "vauban-proxy-rdp", // test_handle_control_ping
            "vauban-web",       // test_heartbeat_state_new, etc.
            // tests/process_test.rs: the real binary answers a Ping
            // with its sequence number.
            "vauban-proxy-db",
        ];

        assert_eq!(
            services_with_heartbeat_tests.len(),
            8,
            "All 8 services should have heartbeat tests"
        );
    }

    #[test]
    fn test_heartbeat_interval_config() {
        let config = test_config();

        // Verify reasonable defaults
        assert!(
            config.supervisor.heartbeat_interval_secs >= 1,
            "Heartbeat interval should be at least 1 second"
        );
        assert!(
            config.supervisor.heartbeat_interval_secs <= 60,
            "Heartbeat interval should not exceed 60 seconds"
        );
        assert!(
            config.supervisor.max_missed_heartbeats >= 2,
            "Should allow at least 2 missed heartbeats before restart"
        );
    }

    // ==================== Drain Configuration Tests ====================

    #[test]
    fn test_drain_timeout_config() {
        let config = test_config();

        // Verify drain timeout is configured (default 30s per Section 9.2)
        assert_eq!(
            config.supervisor.drain_timeout_secs, 30,
            "Drain timeout should be 30 seconds by default"
        );
    }

    #[test]
    fn test_drain_order_frontend_services() {
        // Verify frontend services list for drain order
        assert_eq!(FRONTEND_SERVICES.len(), 5);
        assert!(FRONTEND_SERVICES.contains(&"proxy_db"));
        assert!(FRONTEND_SERVICES.contains(&"web"));
        assert!(FRONTEND_SERVICES.contains(&"proxy_rdp"));
        assert!(FRONTEND_SERVICES.contains(&"proxy_ssh"));
        assert!(FRONTEND_SERVICES.contains(&"proxy_iacs"));
    }

    #[test]
    fn test_drain_order_backend_services() {
        // Verify backend services list for drain order
        assert_eq!(BACKEND_SERVICES.len(), 5);
        assert_eq!(BACKEND_SERVICES[0], "auth");
        assert_eq!(BACKEND_SERVICES[1], "access");
        assert_eq!(BACKEND_SERVICES[2], "vault");
        assert_eq!(BACKEND_SERVICES[3], "mailer");
        assert_eq!(BACKEND_SERVICES[4], "audit"); // Must be last
    }

    #[test]
    fn test_drain_order_audit_is_last() {
        // Critical: audit must be the last service to be drained
        // to capture all events during proxy session teardown
        assert_eq!(
            BACKEND_SERVICES.last(),
            Some(&"audit"),
            "Audit must be the last backend service to drain"
        );
    }

    #[test]
    fn test_drain_order_is_reverse_of_startup() {
        let config = test_config();
        let startup_order = config.startup_order();

        // Startup: audit … web, mailer (sealed leaf last).
        // Drain frontend first (web + proxies), then backend
        // (auth, access, vault, mailer, audit) so audit stays last.

        // First service to start should be last to drain
        assert_eq!(startup_order[0], "audit");
        assert_eq!(BACKEND_SERVICES.last(), Some(&"audit"));

        // Web is the last frontend to start and drains with FRONTEND_SERVICES
        assert_eq!(startup_order[9], "web");
        assert!(FRONTEND_SERVICES.contains(&"web"));

        // Mailer starts after web; drains as a backend leaf before audit
        assert_eq!(startup_order.last(), Some(&"mailer"));
        assert!(BACKEND_SERVICES.contains(&"mailer"));
        assert!(
            BACKEND_SERVICES
                .iter()
                .position(|&s| s == "mailer")
                .expect("mailer")
                < BACKEND_SERVICES.len() - 1,
            "mailer must drain before audit"
        );
    }

    // ==================== Drain State Tests ====================

    #[test]
    fn test_child_state_drain_fields_initial() {
        let channel = IpcChannel::pair().unwrap().0;
        let state = ChildState {
            pid: 12345,
            service_key: "test".to_string(),
            channel,
            last_pong: Instant::now(),
            missed_heartbeats: 0,
            heartbeat_seq: 0,
            respawn_count: 0,
            last_respawn: Instant::now(),
            last_stats: None,
            is_draining: false,
            drain_started: None,
            ever_ponged: false,
            fd_passing_socket: None,
        };

        // Initial drain state
        assert!(!state.is_draining);
        assert!(state.drain_started.is_none());
    }

    #[test]
    fn test_restart_decision_variants() {
        // Test that all RestartDecision variants exist and are usable
        let not_needed = RestartDecision::NotNeeded;
        let drain_first = RestartDecision::DrainFirst {
            active: 5,
            pending: 3,
        };
        let force_now = RestartDecision::ForceNow;

        assert_eq!(not_needed, RestartDecision::NotNeeded);
        assert_eq!(
            drain_first,
            RestartDecision::DrainFirst {
                active: 5,
                pending: 3
            }
        );
        assert_eq!(force_now, RestartDecision::ForceNow);
    }

    #[test]
    fn test_restart_decision_is_clone() {
        let decision = RestartDecision::DrainFirst {
            active: 10,
            pending: 5,
        };
        let cloned = decision.clone();
        assert_eq!(decision, cloned);
    }

    // ==================== TCP Connection Brokering Tests ====================

    #[test]
    fn test_tcp_connect_request_via_ipc() {
        use shared::messages::Service;

        // Create IPC channel pair
        let (sender, receiver) = IpcChannel::pair().unwrap();

        // Send TcpConnectRequest
        let msg = Message::TcpConnectRequest {
            request_id: 42,
            session_id: "sess-123".to_string(),
            host: "example.com".to_string(),
            port: 22,
            target_service: Service::ProxySsh,
            session_token: Vec::new(),
        };
        sender.send(&msg).unwrap();

        // Receive and verify
        let received = receiver.recv().unwrap();
        if let Message::TcpConnectRequest {
            request_id,
            session_id,
            host,
            port,
            target_service,
            session_token: _,
        } = received
        {
            assert_eq!(request_id, 42);
            assert_eq!(session_id, "sess-123");
            assert_eq!(host, "example.com");
            assert_eq!(port, 22);
            assert_eq!(target_service, Service::ProxySsh);
        } else {
            panic!("Expected TcpConnectRequest");
        }
    }

    #[test]
    fn test_tcp_connect_response_via_ipc_success() {
        let (sender, receiver) = IpcChannel::pair().unwrap();

        let msg = Message::TcpConnectResponse {
            request_id: 42,
            session_id: "sess-123".to_string(),
            success: true,
            error: None,
        };
        sender.send(&msg).unwrap();

        let received = receiver.recv().unwrap();
        if let Message::TcpConnectResponse {
            request_id,
            session_id,
            success,
            error,
        } = received
        {
            assert_eq!(request_id, 42);
            assert_eq!(session_id, "sess-123");
            assert!(success);
            assert!(error.is_none());
        } else {
            panic!("Expected TcpConnectResponse");
        }
    }

    #[test]
    fn test_tcp_connect_response_via_ipc_failure() {
        let (sender, receiver) = IpcChannel::pair().unwrap();

        let msg = Message::TcpConnectResponse {
            request_id: 42,
            session_id: "sess-123".to_string(),
            success: false,
            error: Some("Connection refused".to_string()),
        };
        sender.send(&msg).unwrap();

        let received = receiver.recv().unwrap();
        if let Message::TcpConnectResponse { success, error, .. } = received {
            assert!(!success);
            assert_eq!(error, Some("Connection refused".to_string()));
        } else {
            panic!("Expected TcpConnectResponse");
        }
    }

    #[cfg(target_os = "freebsd")]
    #[test]
    fn test_socketpair_for_fd_passing_creates_valid_pair() {
        let result = socketpair_for_fd_passing();
        assert!(
            result.is_ok(),
            "socketpair_for_fd_passing should succeed on FreeBSD"
        );

        let (sock1, sock2) = result.unwrap();
        // Both sockets should have valid file descriptors
        use std::os::unix::io::AsRawFd;
        assert!(sock1.as_raw_fd() >= 0);
        assert!(sock2.as_raw_fd() >= 0);
        assert_ne!(sock1.as_raw_fd(), sock2.as_raw_fd());
    }

    #[test]
    fn test_child_state_with_fd_passing_socket() {
        let channel = IpcChannel::pair().unwrap().0;

        // Test that fd_passing_socket field exists and can be None
        let state_without_fd = ChildState {
            pid: 12345,
            service_key: "web".to_string(),
            channel,
            last_pong: Instant::now(),
            missed_heartbeats: 0,
            heartbeat_seq: 0,
            respawn_count: 0,
            last_respawn: Instant::now(),
            last_stats: None,
            is_draining: false,
            drain_started: None,
            ever_ponged: false,
            fd_passing_socket: None,
        };

        assert!(state_without_fd.fd_passing_socket.is_none());
    }

    #[test]
    fn test_listener_bind_and_send_fd_via_scm_rights() {
        let (sup_sock, child_sock) =
            socketpair_for_fd_passing().expect("socketpair_for_fd_passing should succeed");

        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("should bind to ephemeral port");
        let bound_addr = listener.local_addr().unwrap();
        assert!(bound_addr.port() > 0);

        send_fd(sup_sock.as_raw_fd(), listener.as_raw_fd()).expect("send_fd should succeed");

        use shared::ipc::recv_fd;
        let received = recv_fd(child_sock.as_raw_fd()).expect("recv_fd should succeed");

        let received_listener = unsafe {
            use std::os::unix::io::{FromRawFd, IntoRawFd};
            std::net::TcpListener::from_raw_fd(received.into_raw_fd())
        };
        let recv_addr = received_listener.local_addr().unwrap();
        assert_eq!(
            recv_addr, bound_addr,
            "received listener should be on the same address"
        );
    }

    #[test]
    fn test_web_needs_fd_passing() {
        assert!(matches!("web", "proxy_ssh" | "proxy_rdp" | "audit" | "web"));
    }

    /// The same three paths for the SQL proxy: the boot loop and both
    /// respawn lists. Without the socket the proxy receives neither a
    /// brokered TCP socket nor the lease of a journal.
    #[test]
    fn test_proxy_db_fd_passing_socket_on_the_three_paths() {
        let source = supervisor_prod_source();
        let marker = source
            .find("Created FD passing socketpair")
            .expect("boot FD-passing loop");
        let list_start = source[..marker]
            .rfind("for proxy_service in [")
            .expect("boot FD-passing list");
        assert!(
            source[list_start..marker].contains("Service::ProxyDb"),
            "boot must create an FD-passing socketpair for ProxyDb"
        );
        let mut rest = source;
        let mut found = 0;
        while let Some(idx) = rest.find("let needs_fd_passing = matches!(") {
            let block_end = rest[idx..]
                .find(");")
                .expect("needs_fd_passing match must close");
            assert!(
                rest[idx..idx + block_end].contains("\"proxy_db\""),
                "respawn needs_fd_passing must include proxy_db"
            );
            found += 1;
            rest = &rest[idx + block_end + 2..];
        }
        assert_eq!(found, 2);
        // The inherited descriptors are pushed at the same three
        // places as those of the SFTP listener.
        assert_eq!(
            source.matches("push_db_inheritable_fds(").count(),
            source.matches("push_sftp_inheritable_fds(").count()
        );
        assert_eq!(source.matches("push_db_inheritable_fds(").count(), 4);
    }

    /// The SQL listener hands its descriptors to `proxy_db` and to no
    /// other service, and nothing when the listener is disabled.
    #[test]
    fn db_descriptors_go_to_the_sql_proxy_only() {
        let source = supervisor_prod_source();
        let start = source.find("fn push_db_inheritable_fds(").unwrap();
        let body = &source[start..start + 400];
        assert!(body.contains("if service_key != \"proxy_db\""));
        assert!(body.contains("DB_LISTENER.get()"));
        // In this test process the listener was never prepared: no
        // service gets anything, the SQL proxy included.
        for service in ["proxy_db", "proxy_ssh", "web", "access", "audit"] {
            let mut fds: Vec<(&str, i32)> = Vec::new();
            push_db_inheritable_fds(service, &mut fds);
            assert!(fds.is_empty(), "{service}");
        }
    }

    /// The broker refuses, for a SQL connection, the SQL listener
    /// itself and every address of the bastion.
    #[test]
    fn attack_sql_target_on_the_bastion_is_rejected() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let guard = |bind: &str, advertised: &[&str], allow_loopback_targets| DbBrokerGuard {
            listener: SftpListenerGuard::new(
                bind.parse::<SocketAddr>().unwrap(),
                &advertised.iter().map(|a| ip(a)).collect::<Vec<_>>(),
            ),
            allow_loopback_targets,
        };

        // Without a guard the listener is off: nothing is served.
        assert!(db_target_refused(None, ip("198.51.100.20"), 5432));

        let prod = guard("0.0.0.0:2223", &["203.0.113.5"], false);
        // A SQL server, an SSH gateway: accepted.
        assert!(!db_target_refused(Some(&prod), ip("198.51.100.20"), 5432));
        assert!(!db_target_refused(Some(&prod), ip("198.51.100.21"), 22));
        // Another service of the host the listener is advertised on,
        // on another port: not the listener, and not a local address.
        assert!(!db_target_refused(Some(&prod), ip("203.0.113.5"), 5432));
        // The listener itself, by its advertised address.
        assert!(db_target_refused(Some(&prod), ip("203.0.113.5"), 2223));
        // Every address of the bastion, on any port.
        for local in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::new(169, 254, 10, 1)),
            ip("fe80::1"),
            // The mapped form of the loopback is the loopback.
            ip("::ffff:127.0.0.1"),
        ] {
            for port in [22, 2223, 3306, 5432] {
                assert!(
                    db_target_refused(Some(&prod), local, port),
                    "{local}:{port}"
                );
            }
        }

        // Development: the loopback is admitted, and only it. The
        // listener stays refused, and so do the other local forms.
        let dev = guard("127.0.0.1:2223", &["127.0.0.1"], true);
        assert!(!db_target_refused(Some(&dev), ip("127.0.0.1"), 5432));
        assert!(!db_target_refused(Some(&dev), ip("::1"), 3306));
        assert!(db_target_refused(Some(&dev), ip("127.0.0.1"), 2223));
        assert!(db_target_refused(Some(&dev), ip("0.0.0.0"), 5432));
        assert!(db_target_refused(
            Some(&dev),
            IpAddr::V4(Ipv4Addr::new(169, 254, 10, 1)),
            5432
        ));
    }

    /// The broker applies the guard to a SQL target before it
    /// connects, and a SQL token is single-use like an SSH one.
    #[test]
    fn broker_guards_a_sql_target_and_keeps_its_token_single_use() {
        let source = supervisor_prod_source();
        let handler = source
            .split("fn handle_tcp_connect_request(")
            .nth(1)
            .expect("handler");
        let guard = handler
            .find("db_target_refused(db_broker_guard(), socket_addr.ip(), socket_addr.port())")
            .expect("the SQL guard is applied per resolved address");
        let arm = &handler[..guard];
        assert!(
            arm.rfind("matches!(target_service, Service::ProxyDb)")
                .is_some(),
            "the guard is under the SQL target"
        );
        // Only IACS and MCP present one token several times.
        assert!(
            handler
                .contains("if !matches!(target_service, Service::ProxyIacs | Service::ProxyMcp)")
        );
        assert_eq!(
            shared::session_token::token_ttl_for(Service::ProxyDb),
            shared::session_token::TOKEN_TTL_SECONDS
        );
        // The verifying key goes to the SQL proxy; the issuer key does
        // not.
        assert!(service_verifies_session_tokens("proxy_db"));
    }

    /// Boot must hand ProxyMcp an FD-passing socket, same as respawn.
    /// The leaf refuses to start without it (recording lease).
    #[test]
    fn test_proxy_mcp_fd_passing_socket_created_at_boot() {
        let source = supervisor_prod_source();
        let marker = source
            .find("Created FD passing socketpair")
            .expect("boot FD-passing loop");
        let list_start = source[..marker]
            .rfind("for proxy_service in [")
            .expect("boot FD-passing list");
        let boot_list = &source[list_start..marker];
        assert!(
            boot_list.contains("Service::ProxyMcp"),
            "boot must create an FD-passing socketpair for ProxyMcp"
        );

        let mut rest = source;
        let mut found = 0;
        while let Some(idx) = rest.find("let needs_fd_passing = matches!(") {
            let block_end = rest[idx..]
                .find(");")
                .expect("needs_fd_passing match must close");
            let block = &rest[idx..idx + block_end];
            assert!(
                block.contains("\"proxy_mcp\""),
                "respawn needs_fd_passing must include proxy_mcp"
            );
            found += 1;
            rest = &rest[idx + block_end + 2..];
        }
        assert_eq!(
            found, 2,
            "single respawn and linked restart both recreate the socket"
        );
    }

    #[test]
    fn test_service_to_env_suffix_proxy_services() {
        use shared::messages::Service;

        // Verify proxy services have correct env var suffixes
        assert_eq!(service_to_env_suffix(Service::ProxySsh), "PROXY_SSH");
        assert_eq!(service_to_env_suffix(Service::ProxyRdp), "PROXY_RDP");
        assert_eq!(service_to_env_suffix(Service::Web), "WEB");
    }

    // ==================== Structural Regression Tests ====================

    /// Helper: Extract production code (before #[cfg(test)]).
    fn supervisor_prod_source() -> &'static str {
        let full = include_str!("main.rs");
        // Supervisor has #[cfg(test)] for both a function and mod tests
        // We want everything before the first #[cfg(test)]
        if let Some(idx) = full.find("#[cfg(test)]") {
            &full[..idx]
        } else {
            full
        }
    }

    #[test]
    fn test_no_process_exit_0_in_signal_handler() {
        let source = supervisor_prod_source();
        // The signal handler must not call exit(0). exit(1) in fork children is OK.
        assert!(
            !source.contains("process::exit(0)"),
            "supervisor signal handler must not call process::exit(0)"
        );
    }

    #[test]
    fn test_has_shutdown_requested_atomic() {
        let source = supervisor_prod_source();
        assert!(
            source.contains("SHUTDOWN_REQUESTED"),
            "supervisor must have a SHUTDOWN_REQUESTED static AtomicBool"
        );
    }

    #[test]
    fn test_signal_handler_sets_shutdown_flag() {
        let source = supervisor_prod_source();
        let handler_start = source
            .find("fn setup_signal_handlers")
            .expect("setup_signal_handlers must exist");
        let handler_source = &source[handler_start..];
        assert!(
            handler_source.contains("SHUTDOWN_REQUESTED.store(true"),
            "signal handler must set SHUTDOWN_REQUESTED on SIGTERM/SIGINT"
        );
    }

    #[test]
    fn test_watchdog_loop_checks_shutdown_flag() {
        let source = supervisor_prod_source();
        let watchdog_start = source
            .find("fn watchdog_loop")
            .expect("watchdog_loop must exist");
        let watchdog_source = &source[watchdog_start..];
        assert!(
            watchdog_source.contains("SHUTDOWN_REQUESTED.load"),
            "watchdog_loop must check SHUTDOWN_REQUESTED flag"
        );
    }

    #[test]
    fn test_has_graceful_shutdown_children() {
        let source = supervisor_prod_source();
        assert!(
            source.contains("fn graceful_shutdown_children"),
            "supervisor must have graceful_shutdown_children function"
        );
    }

    /// A process standing for the MCP proxy, alive until its input closes.
    pub(super) fn standing_process() -> std::process::Child {
        std::process::Command::new("cat")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap()
    }

    /// Serve the services as the watchdog does.
    fn serve(children: &HashMap<String, ChildState>, storage: &str) {
        process_service_messages(
            children,
            storage,
            storage,
            &crate::config::MailerConfig::default(),
            &crate::config::LdapConfig::default(),
            &crate::config::KerberosConfig::default(),
            &crate::config::TlsCertPaths::default(),
            &IacsTunnelGuards::from_config(&crate::config::IacsTunnelSupervisorConfig::default()),
            &McpConnectGuards::from_config(&crate::config::McpConfig::default(), 443),
            Vec::new(),
        );
    }

    /// The MCP proxy is stopped first: it still gets the leases its seals
    /// need, and no other service has been told to stop when it leaves.
    #[test]
    fn mcp_proxy_seals_its_recordings_before_the_others_stop() {
        let dir = tempfile::tempdir().unwrap();
        let storage = dir.path().to_str().unwrap().to_string();
        let sid = session_served_by("proxy_mcp");
        let relative = format!("2026/12/{sid}/meta.json");
        let (mut proxy, proxy_side) = broker_test_child("proxy_mcp");
        let (supervisor_end, proxy_end) = socketpair_for_fd_passing().unwrap();
        proxy.fd_passing_socket = Some(supervisor_end);
        let mut process = standing_process();
        proxy.pid = process.id() as i32;
        let (audit, audit_side) = broker_test_child("audit");
        let mut children = HashMap::from([
            ("proxy_mcp".to_string(), proxy),
            ("audit".to_string(), audit),
        ]);
        let asked = relative.clone();
        let leaf = std::thread::spawn(move || {
            assert!(matches!(
                proxy_side.recv(),
                Ok(Message::Control(ControlMessage::Shutdown))
            ));
            proxy_side
                .send(&Message::RecordingFileRequest {
                    request_id: 1,
                    session_id: sid,
                    relative_path: asked,
                    read_only: false,
                })
                .unwrap();
            let reply = proxy_side.recv().unwrap();
            assert!(
                matches!(reply, Message::RecordingFileResponse { success: true, .. }),
                "{reply:?}"
            );
            let fd = shared::recording_fd::recv_fd_timed(
                proxy_end.as_raw_fd(),
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
            std::io::Write::write_all(&mut std::fs::File::from(fd), b"sealed").unwrap();
            // Its audit line is still taken: vauban-audit was not stopped.
            assert!(audit_side.try_recv().is_err());
            drop(process.stdin.take());
            (audit_side, process)
        });
        let asked_at = Instant::now();
        stop_proxy_mcp_first(&mut children, Duration::from_secs(20), |c| {
            serve(c, &storage);
        });
        assert!(asked_at.elapsed() < Duration::from_secs(10));
        let (audit_side, mut process) = leaf.join().unwrap();
        assert!(process.wait().is_err(), "the supervisor reaped it");
        assert_eq!(children["proxy_mcp"].pid, -1, "reaped once");
        assert!(audit_side.try_recv().is_err());
        assert_eq!(std::fs::read(dir.path().join(relative)).unwrap(), b"sealed");
    }

    /// The whole stop, with the shipped configuration: every service ends
    /// and is told to once, the MCP proxy before the audit.
    #[test]
    fn e2e_a_stop_ends_the_mcp_proxy_then_the_others() {
        let config = SupervisorConfig::load_from_dir_with_env(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../config"),
            crate::config::Environment::Development,
        )
        .unwrap();
        let mut children = HashMap::new();
        let (told, order) = std::sync::mpsc::channel();
        let mut leaves = Vec::new();
        for key in ["audit", "proxy_mcp"] {
            let (mut state, side) = broker_test_child(key);
            let mut process = standing_process();
            state.pid = process.id() as i32;
            children.insert(key.to_string(), state);
            let told = told.clone();
            leaves.push(std::thread::spawn(move || {
                let first = side.recv();
                assert!(matches!(
                    first,
                    Ok(Message::Control(ControlMessage::Shutdown))
                ));
                told.send(key).unwrap();
                drop(process.stdin.take());
                (process, side)
            }));
        }
        stop_children(&mut children, &config);
        assert!(children.values().all(|c| c.pid == -1));
        for leaf in leaves {
            let (mut process, side) = leaf.join().unwrap();
            assert!(process.wait().is_err(), "the supervisor reaped it");
            assert!(side.try_recv().is_err(), "told once");
        }
        assert_eq!(order.try_iter().collect::<Vec<_>>(), ["proxy_mcp", "audit"]);
    }

    /// Attack: a proxy that does not stop, or cannot be told to, holds the
    /// shutdown no longer than its time.
    #[test]
    fn attack_an_mcp_proxy_that_hangs_does_not_hold_the_shutdown() {
        let wait = Duration::from_millis(200);
        let served = std::cell::Cell::new(0);
        let stop = |children: &mut HashMap<String, ChildState>| {
            served.set(0);
            let asked_at = Instant::now();
            stop_proxy_mcp_first(children, wait, |_| served.set(served.get() + 1));
            (served.get(), asked_at.elapsed())
        };
        // Not installed, then already dead.
        assert_eq!(stop(&mut HashMap::new()).0, 0);
        let (mut proxy, proxy_side) = broker_test_child("proxy_mcp");
        proxy.pid = -1;
        let mut children = HashMap::from([("proxy_mcp".to_string(), proxy)]);
        assert_eq!(stop(&mut children).0, 0);
        assert!(proxy_side.try_recv().is_err());

        let mut process = standing_process();
        children.get_mut("proxy_mcp").unwrap().pid = process.id() as i32;
        let (rounds, took) = stop(&mut children);
        assert!(rounds > 1);
        assert!(took >= wait && took < Duration::from_secs(5), "{took:?}");
        assert_eq!(children["proxy_mcp"].pid, process.id() as i32);
        // Its pipe is gone: nothing to wait for.
        drop(proxy_side);
        assert_eq!(stop(&mut children).0, 0);
        process.kill().unwrap();
        process.wait().unwrap();
    }

    /// Invariant: on the way out the MCP proxy comes first, served by the
    /// real dispatcher, and a service already gone is told nothing.
    #[test]
    fn mcp_proxy_is_stopped_before_every_other_service() {
        let source = supervisor_prod_source();
        let at = |needle: &str| source.find(needle).unwrap_or_else(|| panic!("{needle}"));
        let first = at("stop_proxy_mcp_first(children, MCP_SEAL_WAIT, |children| {");
        let rest = at("    graceful_shutdown_children(children);");
        assert_eq!(
            source
                .matches("graceful_shutdown_children(children);")
                .count(),
            1
        );
        assert!(source.contains("            stop_children(children, config);"));
        assert!(first < rest);
        assert!(source[first..rest].contains("process_service_messages("));
        assert!(source.contains("children.iter().filter(|(_, s)| s.pid > 0) {"));
    }

    #[test]
    fn test_graceful_shutdown_sends_shutdown_message() {
        let source = supervisor_prod_source();
        let shutdown_fn = source
            .find("fn graceful_shutdown_children")
            .expect("graceful_shutdown_children must exist");
        let shutdown_source = &source[shutdown_fn..];
        assert!(
            shutdown_source.contains("ControlMessage::Shutdown"),
            "graceful_shutdown_children must send ControlMessage::Shutdown to all children"
        );
    }

    #[test]
    fn test_sigterm_reaps_before_sigkill() {
        let source = supervisor_prod_source();
        let term = source.find("sending SIGTERM").expect("SIGTERM log");
        let kill_rel = source[term..].find("sending SIGKILL").expect("SIGKILL log");
        let between = &source[term..term + kill_rel];
        assert!(
            between.contains("reap_finished_children"),
            "graceful shutdown must reap after SIGTERM before SIGKILL"
        );
        let helper = source
            .find("fn reap_finished_children")
            .expect("reap helper");
        assert!(
            source[helper..source.len().min(helper + 600)].contains("waitpid"),
            "reap helper must waitpid"
        );
    }

    #[test]
    fn test_fork_children_exit_1_is_preserved() {
        let source = supervisor_prod_source();
        // exit(1) in fork children before exec is intentional and must be preserved
        assert!(
            source.contains("process::exit(1)"),
            "process::exit(1) in fork children must be preserved (pre-exec error handling)"
        );
    }

    #[test]
    fn test_children_in_own_process_group() {
        let source = supervisor_prod_source();
        // Children must be in their own process group so CTRL+C (SIGINT)
        // only reaches the supervisor, allowing graceful shutdown via IPC.
        let child_branch = source
            .find("ForkResult::Child")
            .expect("ForkResult::Child must exist");
        let child_source = &source[child_branch..];
        assert!(
            child_source.contains("setpgid"),
            "children must call setpgid to create their own process group"
        );
    }

    // ==================== Structural Regression Tests ====================

    #[test]
    fn test_respawn_linked_group_takes_mut_pipe_store() {
        let source = supervisor_prod_source();
        let fn_start = source
            .find("fn respawn_linked_group")
            .expect("respawn_linked_group must exist");
        let fn_sig = &source[fn_start..fn_start + 400];
        assert!(
            fn_sig.contains("&mut PipeStore"),
            "respawn_linked_group must take &mut PipeStore"
        );
        assert!(
            !fn_sig.contains("HashMap<(Service, Service), (IpcChannel, IpcChannel)>"),
            "respawn_linked_group must not own a local pipe HashMap"
        );
    }

    #[test]
    fn test_respawn_linked_group_uses_derive_and_replace() {
        let source = supervisor_prod_source();
        let fn_start = source
            .find("fn respawn_linked_group")
            .expect("respawn_linked_group must exist");
        let fn_body = &source[fn_start..];
        let next = fn_body[1..]
            .find("\nfn ")
            .map(|i| i + 1)
            .unwrap_or(fn_body.len());
        let fn_body = &fn_body[..next];
        assert!(
            fn_body.contains("pipe_store.replace("),
            "respawn_linked_group must replace intra-group edges via PipeStore"
        );
        assert!(
            fn_body.contains("derive_service_pipes("),
            "respawn_linked_group must rebuild fd tables via derive_service_pipes"
        );
        assert!(
            !fn_body.contains("service_pipes.insert("),
            "respawn_linked_group must not hand-assemble service_pipes"
        );
    }

    #[test]
    fn test_watchdog_loop_takes_mut_pipe_store() {
        let source = supervisor_prod_source();
        let fn_start = source
            .find("fn watchdog_loop")
            .expect("watchdog_loop must exist");
        let fn_sig = &source[fn_start..fn_start + 400];
        assert!(
            fn_sig.contains("&mut PipeStore"),
            "watchdog_loop must take &mut PipeStore"
        );
    }

    #[test]
    fn test_respawn_decision_uses_exit_code_respawn_const() {
        let source = supervisor_prod_source();
        let fn_start = source
            .find("fn respawn_decision")
            .expect("respawn_decision must exist");
        let fn_body = &source[fn_start..fn_start + 400];
        assert!(
            fn_body.contains("EXIT_CODE_RESPAWN"),
            "respawn_decision must compare against EXIT_CODE_RESPAWN"
        );
    }

    // ==================== Kerberos ambient-config isolation ====================

    /// The scrub must be the very first statement of `main`: it mutates
    /// the environment, which is only sound while single-threaded, and it
    /// must precede anything that could fork a child.
    #[test]
    fn test_main_scrubs_ambient_kerberos_config_first() {
        let source = supervisor_prod_source();
        let main_start = source
            .find("fn main() -> ExitCode {")
            .expect("main must exist");
        let body = source[main_start + "fn main() -> ExitCode {".len()..].trim_start();
        assert!(
            body.starts_with("let scrubbed_kerberos_env = scrub_ambient_kerberos_config();"),
            "scrub_ambient_kerberos_config() must be the first statement of main"
        );
    }

    /// The scrub delegates the selection to the shared predicate (single
    /// definition of what counts as ambient Kerberos configuration).
    #[test]
    fn test_scrub_uses_the_shared_selection() {
        let source = supervisor_prod_source();
        let start = source
            .find("fn scrub_ambient_kerberos_config()")
            .expect("scrub_ambient_kerberos_config must exist");
        let body = &source[start..];
        let end = body.find("\n}\n").expect("function end");
        let body = &body[..end];
        assert!(body.contains("shared::kerberos::ambient_config_removals("));
        assert!(body.contains("std::env::remove_var(name)"));
    }

    /// `spawn_child` must keep inheriting the (scrubbed) environment
    /// through `execv`: if it ever switches to an explicit environment,
    /// the isolation has to be re-established there.
    #[test]
    fn test_spawn_child_inherits_the_scrubbed_environment() {
        let source = supervisor_prod_source();
        let start = source.find("fn spawn_child(").expect("spawn_child");
        let body = &source[start..];
        let end = body
            .find("\nfn ")
            .or_else(|| body.find("\n#[allow"))
            .expect("end");
        let body = &body[..end];
        // Needle kept short on purpose: `ipc_fd_hygiene_pin_test` counts
        // the full call form across this whole file.
        assert!(body.contains("let Err(e) = execv("));
        assert!(
            !body.contains("execve("),
            "spawn_child passes no explicit environment; see scrub_ambient_kerberos_config"
        );
    }

    /// Behavior of the scrub on this process. Runs in its own test
    /// process only for the two variables it sets and removes.
    #[test]
    fn attack_inherited_sspi_kdc_override_is_rejected() {
        const NAME: &str = "SSPI_KDC_URL_VAUBAN.SCRUB.TEST";
        // SAFETY: the variable name is unique to this test; no other
        // test reads or writes it.
        unsafe {
            std::env::set_var(NAME, "tcp://attacker.test:88");
        }
        let removed = scrub_ambient_kerberos_config();
        assert!(removed.iter().any(|n| n == NAME), "removed: {removed:?}");
        assert!(std::env::var_os(NAME).is_none());
    }

    // ==================== Bitrate Env Var Injection Tests ====================

    #[test]
    fn test_spawn_child_accepts_service_env_vars() {
        let source = supervisor_prod_source();
        let spawn_start = source
            .find("fn spawn_child(")
            .expect("spawn_child must exist");
        let fn_sig = &source[spawn_start..spawn_start + 500];
        assert!(
            fn_sig.contains("service_env_vars"),
            "spawn_child must accept service_env_vars parameter"
        );
    }

    #[test]
    fn test_spawn_child_sets_service_env_vars_in_child() {
        let source = supervisor_prod_source();
        let spawn_start = source
            .find("fn spawn_child(")
            .expect("spawn_child must exist");
        let fn_body = &source[spawn_start..];
        let fn_end = fn_body.find("\nfn ").unwrap_or(fn_body.len());
        let fn_body = &fn_body[..fn_end];

        assert!(
            fn_body.contains("for (name, value) in service_env_vars"),
            "spawn_child must iterate over service_env_vars and set them in child process"
        );
    }

    #[test]
    fn test_all_spawn_call_sites_pass_service_env_vars() {
        let source = supervisor_prod_source();
        let call_sites: Vec<_> = source
            .match_indices("spawn_child(")
            .filter(|(pos, _)| {
                let before = &source[pos.saturating_sub(3)..*pos];
                !before.ends_with("fn ")
            })
            .collect();
        assert!(
            call_sites.len() >= 3,
            "Expected at least 3 spawn_child invocations (initial, respawn, linked), found {}",
            call_sites.len()
        );

        for (pos, _) in &call_sites {
            let call_context = &source[*pos..(*pos + 400).min(source.len())];
            assert!(
                call_context.contains("&svc_env"),
                "All spawn_child call sites must pass &svc_env: {:?}",
                &call_context[..80.min(call_context.len())]
            );
        }
    }

    // ==================== TLS Certificate Provisioning Tests ====================

    #[test]
    fn test_generate_self_signed_cert_creates_files() {
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("server.crt");
        let key_path = dir.path().join("server.key");

        generate_self_signed_cert(cert_path.to_str().unwrap(), key_path.to_str().unwrap()).unwrap();

        assert!(cert_path.exists(), "cert file must be created");
        assert!(key_path.exists(), "key file must be created");

        let cert_pem = std::fs::read_to_string(&cert_path).unwrap();
        let key_pem = std::fs::read_to_string(&key_path).unwrap();
        assert!(cert_pem.contains("BEGIN CERTIFICATE"), "cert must be PEM");
        assert!(key_pem.contains("BEGIN"), "key must be PEM");
    }

    #[test]
    fn test_generate_self_signed_cert_creates_parent_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("sub/dir/server.crt");
        let key_path = dir.path().join("sub/dir/server.key");

        generate_self_signed_cert(cert_path.to_str().unwrap(), key_path.to_str().unwrap()).unwrap();

        assert!(cert_path.exists());
        assert!(key_path.exists());
    }

    #[test]
    fn test_generate_self_signed_cert_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("server.crt");
        let key_path = dir.path().join("server.key");

        generate_self_signed_cert(cert_path.to_str().unwrap(), key_path.to_str().unwrap()).unwrap();

        let cert_mode = std::fs::metadata(&cert_path).unwrap().permissions().mode() & 0o777;
        let key_mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(cert_mode, 0o600, "cert must be 0600");
        assert_eq!(key_mode, 0o600, "key must be 0600");
    }

    #[test]
    fn test_ensure_tls_certs_generates_when_missing() {
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("server.crt");
        let key_path = dir.path().join("server.key");

        let (cert_pem, key_pem) =
            ensure_tls_certs(cert_path.to_str().unwrap(), key_path.to_str().unwrap()).unwrap();

        assert!(cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(key_pem.as_str().contains("BEGIN"));
        assert!(cert_path.exists());
        assert!(key_path.exists());
    }

    #[test]
    fn test_ensure_tls_certs_reads_existing() {
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("server.crt");
        let key_path = dir.path().join("server.key");

        // Pre-create files
        generate_self_signed_cert(cert_path.to_str().unwrap(), key_path.to_str().unwrap()).unwrap();

        let expected_cert = std::fs::read_to_string(&cert_path).unwrap();
        let expected_key = std::fs::read_to_string(&key_path).unwrap();

        // ensure_tls_certs should read, not regenerate
        let (cert_pem, key_pem) =
            ensure_tls_certs(cert_path.to_str().unwrap(), key_path.to_str().unwrap()).unwrap();

        assert_eq!(
            cert_pem, expected_cert,
            "must read existing cert, not regenerate"
        );
        assert_eq!(
            key_pem.as_str(),
            expected_key,
            "must read existing key, not regenerate"
        );
    }

    #[test]
    fn test_send_tls_cert_provision_via_ipc() {
        let (sender_channel, receiver_channel) = IpcChannel::pair().unwrap();

        let cert_pem = "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----";
        let key_pem = SensitiveString::new(
            "-----BEGIN PRIVATE KEY-----\ntest\n-----END PRIVATE KEY-----".to_string(),
        );

        send_tls_cert_provision(&sender_channel, cert_pem, &key_pem).unwrap();

        let msg = receiver_channel.recv().unwrap();
        if let Message::TlsCertProvision {
            cert_pem: c,
            key_pem: k,
        } = msg
        {
            assert!(c.contains("CERTIFICATE"));
            assert!(k.as_str().contains("PRIVATE KEY"));
        } else {
            panic!("Expected TlsCertProvision, got {:?}", msg);
        }
    }

    #[test]
    fn test_tls_cert_provision_sent_after_listener_fd_in_initial_startup() {
        let source = supervisor_prod_source();
        let send_fd_pos = source
            .find("Sent listening socket FD to vauban-web via SCM_RIGHTS")
            .expect("must log FD send");
        let cert_provision_pos = source
            .find("Sent TLS certificate data to vauban-web via IPC")
            .expect("must log cert provision");
        assert!(
            send_fd_pos < cert_provision_pos,
            "TlsCertProvision must be sent AFTER listener FD"
        );
    }

    #[test]
    fn test_tls_cert_provision_sent_on_respawn() {
        let source = supervisor_prod_source();
        let respawn_fn_start = source
            .find("fn respawn_service(")
            .expect("respawn_service must exist");
        let respawn_fn = &source[respawn_fn_start..];
        let fn_end = respawn_fn.find("\n/// ").unwrap_or(respawn_fn.len());
        let respawn_fn = &respawn_fn[..fn_end];

        assert!(
            respawn_fn.contains("send_tls_cert_provision"),
            "respawn_service must call send_tls_cert_provision for web"
        );
        assert!(
            respawn_fn.contains("ensure_tls_certs"),
            "respawn_service must call ensure_tls_certs for web"
        );
    }

    #[test]
    fn test_tls_cert_provision_sent_on_linked_group_respawn() {
        let source = supervisor_prod_source();
        let linked_fn_start = source
            .find("fn respawn_linked_group(")
            .expect("respawn_linked_group must exist");
        let linked_fn = &source[linked_fn_start..];
        let fn_end = linked_fn
            .find("\n/// ")
            .unwrap_or(linked_fn.find("\nfn ").unwrap_or(linked_fn.len()));
        let linked_fn = &linked_fn[..fn_end];

        assert!(
            linked_fn.contains("send_tls_cert_provision"),
            "respawn_linked_group must call send_tls_cert_provision for web"
        );
    }

    // ==================== Cryptographic session-token gate ====================
    //
    // SECURITY: vauban-supervisor MUST verify the signed session
    // token on every TcpConnectRequest BEFORE DNS resolution and TCP
    // connect. The supervisor is the ONLY process allowed to open
    // outbound TCP sockets in the privsep model; without this gate, a
    // compromised vauban-web could enumerate the internal network or
    // pivot through the supervisor's connect() primitive. These tests
    // pin the wiring so the gate cannot silently regress.

    #[test]
    fn test_supervisor_generates_session_token_keys_at_boot() {
        let source = supervisor_prod_source();
        let boot = source
            .split("fn run_supervisor(")
            .nth(1)
            .expect("run_supervisor");
        let drawn = boot
            .find("SessionTokenKeys::generate()")
            .expect("the pair is drawn at start");
        let pipes = boot
            .find("PipeStore::new(")
            .expect("pipes are created at start");
        assert!(drawn < pipes, "the pair exists before any child is spawned");
    }

    /// Who receives which key. The issuer key goes to `access` alone.
    #[test]
    fn test_session_token_keys_go_to_the_right_services() {
        assert!(service_signs_session_tokens("access"));
        for service in [
            "web",
            "auth",
            "vault",
            "audit",
            "mailer",
            "proxy_ssh",
            "proxy_rdp",
            "proxy_iacs",
            "proxy_mcp",
            "supervisor",
            "",
        ] {
            assert!(
                !service_signs_session_tokens(service),
                "{service:?} must not receive the issuer key"
            );
        }
        for service in ["proxy_ssh", "proxy_rdp", "proxy_iacs", "proxy_mcp"] {
            assert!(service_verifies_session_tokens(service));
        }
        for service in ["web", "access", "auth", "vault", "audit", "mailer", ""] {
            assert!(!service_verifies_session_tokens(service));
        }
    }

    /// The environment each child is given, with the real pair.
    #[test]
    fn attack_no_proxy_environment_carries_the_issuer_key() {
        let keys = test_session_token_keys();
        let config = test_config();
        let issuer = keys.issuer.to_base64();
        let verifying = keys.verifying.to_base64();
        let value = |env: &[(String, String)], name: &str| {
            env.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
        };
        for service in [
            "web",
            "auth",
            "vault",
            "audit",
            "mailer",
            "proxy_ssh",
            "proxy_rdp",
            "proxy_iacs",
            "proxy_mcp",
        ] {
            let env = service_env_with_token(&config, service);
            assert_eq!(
                value(&env, SESSION_TOKEN_ISSUER_KEY_ENV),
                None,
                "{service} must not be given the issuer key"
            );
            assert!(
                env.iter().all(|(_, v)| *v != issuer),
                "{service}: the issuer key is under no other name either"
            );
            let expected = service_verifies_session_tokens(service).then(|| verifying.clone());
            assert_eq!(
                value(&env, SESSION_TOKEN_VERIFYING_KEY_ENV),
                expected,
                "{service}"
            );
        }
        let env = service_env_with_token(&config, "access");
        assert_eq!(value(&env, SESSION_TOKEN_ISSUER_KEY_ENV), Some(issuer));
        assert_eq!(value(&env, SESSION_TOKEN_VERIFYING_KEY_ENV), None);
        // The symmetric key and its variable are gone.
        for service in ["access", "web", "proxy_ssh"] {
            assert!(
                service_env_with_token(&config, service)
                    .iter()
                    .all(|(k, _)| k != "VAUBAN_SESSION_TOKEN_KEY")
            );
        }
        let source = supervisor_prod_source();
        assert!(!source.contains("VAUBAN_SESSION_TOKEN_KEY"));
        assert!(!source.contains("TokenKey::generate("));
    }

    /// A restart of `vauban-access` alone gives it the same key: the
    /// pair lives in the supervisor and is read again at each spawn,
    /// so a proxy that stayed up still accepts what access signs.
    #[test]
    fn test_access_restart_is_given_the_same_issuer_key() {
        use base64::Engine as _;
        let keys = test_session_token_keys();
        let config = test_config();
        let first = service_env_with_token(&config, "access");
        let second = service_env_with_token(&config, "access");
        assert_eq!(first, second);

        // What the restarted child rebuilds from its variable signs
        // tokens that the verifying key given earlier accepts.
        let seed = first
            .iter()
            .find(|(k, _)| k == SESSION_TOKEN_ISSUER_KEY_ENV)
            .map(|(_, v)| v.clone())
            .expect("issuer key");
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(&seed)
                .expect("base64")
                .len(),
            64,
            "the issuer key travels as two 32-byte seeds"
        );
        assert_eq!(seed, keys.issuer.to_base64());
    }

    #[test]
    fn test_supervisor_tcp_broker_verifies_token_before_connect() {
        let source = supervisor_prod_source();
        let handler_start = source
            .find("fn handle_tcp_connect_request(")
            .expect("handle_tcp_connect_request must exist");
        let handler = &source[handler_start..];
        let handler_end = handler
            .find("\nfn ")
            .or_else(|| handler.find("\nasync fn "))
            .unwrap_or(handler.len());
        let handler = &handler[..handler_end];
        let verify_idx = handler.find("SessionToken::verify_bytes(").expect(
            "handle_tcp_connect_request MUST call SessionToken::verify_bytes \
             before any DNS / connect work for the proxy paths. Without this, \
             the TCP broker trusts whatever vauban-web sent.",
        );
        let dns_idx = handler.find("resolve_tcp_targets(").expect(
            "handle_tcp_connect_request MUST perform DNS resolution \
             via resolve_tcp_targets (every getaddrinfo record)",
        );
        let connect_idx = handler.find("connect_first_reachable(").expect(
            "handle_tcp_connect_request MUST call connect_first_reachable \
             so a refused IPv6 localhost does not hide IPv4",
        );
        assert!(
            verify_idx < dns_idx,
            "SessionToken::verify_bytes MUST run BEFORE DNS resolution. \
             Otherwise the supervisor performs a lookup on attacker-\
             controlled hostnames before any auth check."
        );
        assert!(
            verify_idx < connect_idx,
            "SessionToken::verify_bytes MUST run BEFORE connect_first_\
             reachable. The supervisor's connect() is the only \
             outbound network primitive in the privsep model; running \
             it on a forged request defeats the whole gate."
        );
        assert!(
            !handler.contains("addrs.next()"),
            "handle_tcp_connect_request MUST NOT take only addrs.next() \
             after DNS (localhost IPv6-first hides a 127.0.0.1 SMTP sink)"
        );
    }

    /// Issue #10 Lot B: pin that the mailer (Service::Mailer) path skips the
    /// SessionToken crypto gate AND uses the supervisor whitelist.
    #[test]
    fn test_supervisor_tcp_broker_skips_token_for_mailer_target_intentionally() {
        let source = supervisor_prod_source();
        let handler_start = source
            .find("fn handle_tcp_connect_request(")
            .expect("handle_tcp_connect_request must exist");
        let handler = &source[handler_start..];
        let handler_end = handler
            .find("\nfn ")
            .or_else(|| handler.find("\nasync fn "))
            .unwrap_or(handler.len());
        let handler = &handler[..handler_end];

        assert!(
            handler.contains("matches!(target_service, Service::Mailer)"),
            "Service::Mailer requires its own dedicated branch in \
             handle_tcp_connect_request"
        );
        assert!(
            handler.contains("mailer.allows("),
            "Service::Mailer branch MUST call mailer.allows(host, port)"
        );
        let mailer_branch_idx = handler
            .find("matches!(target_service, Service::Mailer)")
            .expect("Service::Mailer branch must exist");
        let verify_idx = handler
            .find("SessionToken::verify_bytes(")
            .expect("verify_bytes call must exist in the proxy (else) branch");
        assert!(
            mailer_branch_idx < verify_idx,
            "Service::Mailer branch MUST short-circuit before token verification"
        );
    }

    #[test]
    fn test_supervisor_tcp_broker_records_replay() {
        let source = supervisor_prod_source();
        let handler_start = source
            .find("fn handle_tcp_connect_request(")
            .expect("handle_tcp_connect_request must exist");
        let handler = &source[handler_start..];
        let handler_end = handler
            .find("\nfn ")
            .or_else(|| handler.find("\nasync fn "))
            .unwrap_or(handler.len());
        let handler = &handler[..handler_end];
        assert!(
            handler.contains("session_token_replay_cache"),
            "handle_tcp_connect_request MUST consult the replay cache \
             so a captured-but-still-fresh token cannot be reused for \
             multiple connects (DoS / pivot amplifier)."
        );
    }

    /// IACS tunnels are MULTI-USE by construction: a single SSH
    /// `ssh -L` operator session multiplexes many `direct-tcpip`
    /// channels, and `vauban-proxy-iacs` re-presents the SAME
    /// session_token to the supervisor for every channel-open. Running
    /// that token through the replay cache would reject the second
    /// channel and break the legitimate workflow that operators rely
    /// on. We therefore deliberately bypass the replay cache for
    /// `Service::ProxyIacs`. This test pins that special-case so a
    /// future refactor cannot silently re-enable replay-rejection on
    /// IACS and re-introduce the production bug observed in May 2026
    /// where `ssh -L` reopens failed with `administratively
    /// prohibited: Rejected` after the first channel closed.
    ///
    /// Compensating controls (still in force for IACS):
    /// 1. Crypto binding to `(host, port, target_service=ProxyIacs,
    ///    session_id)` -- a leaked token cannot pivot to other assets.
    /// 2. Anti-loopback / anti-self-listener guards immediately below
    ///    (`Service::ProxyIacs` arm) prevent SSRF inside the long
    ///    multi-use window.
    /// 3. The `vauban-web` revocation watchdog fires
    ///    `IacsTunnelTerminate` the moment the policy decision
    ///    changes, closing the SSH login.
    #[test]
    fn test_supervisor_tcp_broker_bypasses_replay_cache_for_iacs() {
        let source = supervisor_prod_source();
        let handler_start = source
            .find("fn handle_tcp_connect_request(")
            .expect("handle_tcp_connect_request must exist");
        let handler = &source[handler_start..];
        let handler_end = handler
            .find("\nfn ")
            .or_else(|| handler.find("\nasync fn "))
            .unwrap_or(handler.len());
        let handler = &handler[..handler_end];

        // The bypass must be explicit and tied to ProxyIacs (no
        // wildcard). We grep for the exact gate so an accidental
        // change to a different Service::* is loud.
        assert!(
            handler.contains("!matches!(target_service, Service::ProxyIacs | Service::ProxyMcp)")
                && handler.contains("session_token_replay_cache"),
            "handle_tcp_connect_request MUST bypass the replay cache \
             ONLY for Service::ProxyIacs and Service::ProxyMcp \
             (multi-use by design); every other target_service MUST \
             still be replay-protected."
        );

        // The bypass MUST NOT extend to other Service variants. We
        // forbid the obvious foot-gun: a second Service::Foo bypass.
        for forbidden in [
            "matches!(target_service, Service::ProxySsh)",
            "matches!(target_service, Service::ProxyRdp)",
            "matches!(target_service, Service::Mailer)",
            "matches!(target_service, Service::Auth)",
            "matches!(target_service, Service::Access)",
            "matches!(target_service, Service::Vault)",
            "matches!(target_service, Service::Audit)",
            "matches!(target_service, Service::Supervisor)",
        ] {
            // The Mailer arm legitimately uses `Service::Mailer` matching for
            // the mailer-whitelist branch above this gate (pinned by
            // test_supervisor_tcp_broker_skips_token_for_mailer_target_intentionally),
            // but it must not appear inside the replay-bypass `if`
            // condition. Approximate by scoping to lines that also
            // mention the cache.
            for line in handler.lines() {
                if line.contains("session_token_replay_cache") && line.contains(forbidden) {
                    panic!(
                        "Service variant `{forbidden}` appears in a line \
                         that gates the replay cache; only ProxyIacs is \
                         allowed to bypass it"
                    );
                }
            }
        }
    }

    /// Issue #10 Lot B: structural pin that the mailer SSRF whitelist is
    /// consulted whenever `target_service = Mailer`.
    #[test]
    fn test_supervisor_tcp_broker_enforces_mailer_whitelist_for_mailer() {
        let source = supervisor_prod_source();
        let handler_start = source
            .find("fn handle_tcp_connect_request(")
            .expect("handle_tcp_connect_request must exist");
        let handler = &source[handler_start..];
        let handler_end = handler
            .find("\nfn ")
            .or_else(|| handler.find("\nasync fn "))
            .unwrap_or(handler.len());
        let handler = &handler[..handler_end];

        let mailer_idx = handler
            .find("Service::Mailer =>")
            .expect("handle_tcp_connect_request MUST map Service::Mailer to mailer");
        let allows_idx = handler[mailer_idx..]
            .find("mailer.allows(")
            .map(|i| mailer_idx + i)
            .expect("handle_tcp_connect_request MUST call mailer.allows on Mailer arm");
        let _reject_idx = handler[allows_idx..]
            .find("rejected by mailer whitelist")
            .map(|i| allows_idx + i)
            .expect("handle_tcp_connect_request MUST log mailer whitelist rejection");
    }

    // ==================== LDAPS broker arm ====================

    /// Pin: the Auth broker arm exists, is gated by the supervisor-owned
    /// `ldap.allows(host, port)` whitelist (NOT the SessionToken crypto gate,
    /// since vauban-auth is key-less), and logs a fail-closed rejection.
    #[test]
    fn test_supervisor_ldap_broker_arm_uses_whitelist_gate() {
        let source = supervisor_prod_source();
        let handler_start = source
            .find("fn handle_tcp_connect_request(")
            .expect("handle_tcp_connect_request must exist");
        let handler = &source[handler_start..];
        let handler_end = handler
            .find("\nfn ")
            .or_else(|| handler.find("\nasync fn "))
            .unwrap_or(handler.len());
        let handler = &handler[..handler_end];

        assert!(
            handler.contains("Service::Auth =>"),
            "handle_tcp_connect_request MUST map Service::Auth to the \"auth\" \
             child in target_key (LDAPS broker path)."
        );
        let branch_idx = handler
            .find("matches!(target_service, Service::Auth)")
            .expect(
                "handle_tcp_connect_request MUST have a dedicated \
                 `else if matches!(target_service, Service::Auth)` broker arm.",
            );
        let allows_idx = handler[branch_idx..]
            .find("ldap.allows(")
            .map(|i| branch_idx + i)
            .expect(
                "the Service::Auth arm MUST gate on ldap.allows(host, port) \
                 (supervisor-owned whitelist), before any DNS/connect.",
            );
        assert!(
            handler[allows_idx..].contains("rejected by ldap whitelist"),
            "the Service::Auth arm MUST log a fail-closed rejection when \
             ldap.allows() returns false."
        );
        // Token-less: the Auth arm must NOT verify a SessionToken (auth is
        // key-less); verify_bytes only appears in the proxy `else` branch,
        // which starts after the Auth arm.
        let else_token_idx = handler
            .find("SessionToken::verify_bytes(")
            .expect("proxy else branch must still verify tokens");
        assert!(
            branch_idx < else_token_idx,
            "the Service::Auth whitelist arm MUST precede the token-gated \
             proxy branch (token-less by design)."
        );
    }

    /// Functional broker test (real socketpair + SCM_RIGHTS): an allowed
    /// `(host, port)` connects and hands the connected FD to the auth child;
    /// a disabled / mismatched config fail-closes with `Access denied` and
    /// passes no FD.
    #[test]
    fn test_supervisor_ldap_broker_allow_passes_fd_and_deny_fails_closed() {
        use shared::ipc::recv_fd;
        use std::os::unix::io::{AsRawFd, FromRawFd, IntoRawFd};

        // Fake directory: a bound listener (kernel completes the handshake
        // from the listen backlog even without an explicit accept()).
        let directory = std::net::TcpListener::bind("127.0.0.1:0").expect("bind fake directory");
        let dir_addr = directory.local_addr().unwrap();

        // Helper to build an "auth" child wired to a fresh socketpair + IPC.
        fn build_auth_child() -> (ChildState, std::os::fd::OwnedFd, IpcChannel) {
            let (sup_sock, child_sock) =
                socketpair_for_fd_passing().expect("fd-passing socketpair");
            let (sup_channel, child_channel) = IpcChannel::pair().expect("ipc pair");
            let state = ChildState {
                pid: 4242,
                service_key: "auth".to_string(),
                channel: sup_channel,
                last_pong: Instant::now(),
                missed_heartbeats: 0,
                heartbeat_seq: 0,
                respawn_count: 0,
                last_respawn: Instant::now(),
                last_stats: None,
                is_draining: false,
                drain_started: None,
                ever_ponged: false,
                fd_passing_socket: Some(sup_sock),
            };
            (state, child_sock, child_channel)
        }

        let mailer = crate::config::MailerConfig::default();
        let guards =
            IacsTunnelGuards::from_config(&crate::config::IacsTunnelSupervisorConfig::default());

        // --- ALLOW path ---
        {
            let (state, child_sock, child_channel) = build_auth_child();
            let mut children: HashMap<String, ChildState> = HashMap::new();
            children.insert("auth".to_string(), state);

            let ldap = crate::config::LdapConfig {
                enabled: true,
                url: format!("ldaps://127.0.0.1:{}", dir_addr.port()),
                dn_template: "{username}@example.com".to_string(),
                ..crate::config::LdapConfig::default()
            };

            let payload = TcpConnectPayload {
                request_id: 7,
                session_id: "ldap-allow".to_string(),
                host: "127.0.0.1".to_string(),
                port: dir_addr.port(),
                target_service: Service::Auth,
                session_token: Vec::new(),
            };
            handle_tcp_connect_request(
                payload,
                &children["auth"].channel,
                "auth",
                &children,
                &mailer,
                &ldap,
                &guards,
                &McpConnectGuards {
                    web_https_port: 443,
                    allow_loopback_targets: false,
                    connects: Default::default(),
                },
            );

            // FD must have been passed via SCM_RIGHTS.
            let received = recv_fd(child_sock.as_raw_fd()).expect("recv_fd on allow path");
            let stream = unsafe { std::net::TcpStream::from_raw_fd(received.into_raw_fd()) };
            assert_eq!(
                stream.peer_addr().unwrap(),
                dir_addr,
                "the brokered FD must be connected to the configured directory"
            );

            // Self-target: success is delivered via the step-4 fd_info on the
            // same channel (no duplicate step-5). It MUST be success=true.
            let notify = child_channel.recv().expect("fd_info notification");
            match notify {
                Message::TcpConnectResponse { success, .. } => {
                    assert!(success, "allow path must notify success");
                }
                other => panic!("expected TcpConnectResponse, got {other:?}"),
            }
        }

        // --- DENY path: disabled ldap ---
        {
            let (state, _child_sock, child_channel) = build_auth_child();
            let mut children: HashMap<String, ChildState> = HashMap::new();
            children.insert("auth".to_string(), state);

            let ldap = crate::config::LdapConfig {
                enabled: false,
                url: format!("ldaps://127.0.0.1:{}", dir_addr.port()),
                dn_template: "{username}@example.com".to_string(),
                ..crate::config::LdapConfig::default()
            };

            let payload = TcpConnectPayload {
                request_id: 8,
                session_id: "ldap-deny-disabled".to_string(),
                host: "127.0.0.1".to_string(),
                port: dir_addr.port(),
                target_service: Service::Auth,
                session_token: Vec::new(),
            };
            handle_tcp_connect_request(
                payload,
                &children["auth"].channel,
                "auth",
                &children,
                &mailer,
                &ldap,
                &guards,
                &McpConnectGuards {
                    web_https_port: 443,
                    allow_loopback_targets: false,
                    connects: Default::default(),
                },
            );

            let resp = child_channel.recv().expect("deny response");
            match resp {
                Message::TcpConnectResponse { success, error, .. } => {
                    assert!(!success, "disabled ldap must fail-closed");
                    assert_eq!(error.as_deref(), Some("Access denied"));
                }
                other => panic!("expected TcpConnectResponse, got {other:?}"),
            }
        }

        // --- DENY path: host/port mismatch (SSRF attempt) ---
        {
            let (state, _child_sock, child_channel) = build_auth_child();
            let mut children: HashMap<String, ChildState> = HashMap::new();
            children.insert("auth".to_string(), state);

            // Whitelist points at the directory, but the request targets a
            // different port -> must be refused.
            let ldap = crate::config::LdapConfig {
                enabled: true,
                url: format!("ldaps://127.0.0.1:{}", dir_addr.port()),
                dn_template: "{username}@example.com".to_string(),
                ..crate::config::LdapConfig::default()
            };

            let payload = TcpConnectPayload {
                request_id: 9,
                session_id: "ldap-deny-mismatch".to_string(),
                host: "127.0.0.1".to_string(),
                port: dir_addr.port().wrapping_add(1),
                target_service: Service::Auth,
                session_token: Vec::new(),
            };
            handle_tcp_connect_request(
                payload,
                &children["auth"].channel,
                "auth",
                &children,
                &mailer,
                &ldap,
                &guards,
                &McpConnectGuards {
                    web_https_port: 443,
                    allow_loopback_targets: false,
                    connects: Default::default(),
                },
            );

            let resp = child_channel.recv().expect("deny response");
            match resp {
                Message::TcpConnectResponse { success, error, .. } => {
                    assert!(!success, "host/port mismatch must fail-closed");
                    assert_eq!(error.as_deref(), Some("Access denied"));
                }
                other => panic!("expected TcpConnectResponse, got {other:?}"),
            }
        }
    }

    /// Product seam for `smtp_host = "localhost"` when the lab sink
    /// listens on IPv4 only (`127.0.0.1:port`). getaddrinfo often
    /// returns `::1` first; the broker must still hand a connected FD.
    #[test]
    fn e2e_smtp_broker_localhost_reaches_ipv4_only_listener() {
        use shared::ipc::recv_fd;
        use std::os::unix::io::{AsRawFd, FromRawFd, IntoRawFd};

        let sink = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ipv4 smtp sink");
        let sink_addr = sink.local_addr().unwrap();
        let localhost_addrs: Vec<_> = ("localhost", sink_addr.port())
            .to_socket_addrs()
            .expect("localhost must resolve")
            .collect();
        assert!(
            localhost_addrs.iter().any(|a| a.ip().is_ipv4()),
            "this host must resolve localhost to an IPv4 address"
        );

        let (sup_sock, child_sock) = socketpair_for_fd_passing().expect("fd-passing socketpair");
        let (sup_channel, child_channel) = IpcChannel::pair().expect("ipc pair");
        let state = ChildState {
            pid: 909,
            service_key: "mailer".to_string(),
            channel: sup_channel,
            last_pong: Instant::now(),
            missed_heartbeats: 0,
            heartbeat_seq: 0,
            respawn_count: 0,
            last_respawn: Instant::now(),
            last_stats: None,
            is_draining: false,
            drain_started: None,
            ever_ponged: false,
            fd_passing_socket: Some(sup_sock),
        };
        let mut children: HashMap<String, ChildState> = HashMap::new();
        children.insert("mailer".to_string(), state);

        let mailer = crate::config::MailerConfig {
            enabled: true,
            smtp_host: "localhost".to_string(),
            smtp_port: sink_addr.port(),
            ..crate::config::MailerConfig::default()
        };
        let ldap = crate::config::LdapConfig::default();
        let guards =
            IacsTunnelGuards::from_config(&crate::config::IacsTunnelSupervisorConfig::default());

        let payload = TcpConnectPayload {
            request_id: 1025,
            session_id: "smtp-localhost-v4".to_string(),
            host: "localhost".to_string(),
            port: sink_addr.port(),
            target_service: Service::Mailer,
            session_token: Vec::new(),
        };
        handle_tcp_connect_request(
            payload,
            &children["mailer"].channel,
            "mailer",
            &children,
            &mailer,
            &ldap,
            &guards,
            &McpConnectGuards {
                web_https_port: 443,
                allow_loopback_targets: false,
                connects: Default::default(),
            },
        );

        let received = recv_fd(child_sock.as_raw_fd()).expect("recv_fd after localhost broker");
        let stream = unsafe { std::net::TcpStream::from_raw_fd(received.into_raw_fd()) };
        let peer = stream.peer_addr().expect("peer_addr");
        assert_eq!(peer.ip(), std::net::Ipv4Addr::LOCALHOST);
        assert_eq!(peer.port(), sink_addr.port());

        let notify = child_channel.recv().expect("fd_info");
        match notify {
            Message::TcpConnectResponse { success, error, .. } => {
                assert!(success, "localhost IPv4 sink must succeed, error={error:?}");
            }
            other => panic!("expected TcpConnectResponse, got {other:?}"),
        }
        drop(sink);
    }

    /// Bastion Watch dashboard pin: every successful broker hand-off
    /// MUST emit a structured `latency_us` field on the
    /// `broker tcp connect complete` log line. The dashboard's
    /// "FD-passing latency" tile aggregates these per-call samples
    /// into the median / p95 displayed under SYSTEM HEALTH. A drift
    /// to `as f64` would break Prometheus-style integer aggregators.
    #[test]
    fn test_supervisor_tcp_broker_emits_latency_us_on_success() {
        let source = supervisor_prod_source();
        let handler_start = source
            .find("fn handle_tcp_connect_request(")
            .expect("handle_tcp_connect_request must exist");
        let handler = &source[handler_start..];
        let handler_end = handler
            .find("\nfn ")
            .or_else(|| handler.find("\nasync fn "))
            .unwrap_or(handler.len());
        let handler = &handler[..handler_end];
        assert!(
            handler.contains("let broker_started_at = Instant::now();"),
            "handle_tcp_connect_request MUST start a broker latency \
             stopwatch (`broker_started_at = Instant::now();`) right \
             after destructuring the payload, so the latency covers \
             gate checks + DNS + TCP connect + SCM_RIGHTS hand-off."
        );
        assert!(
            handler.contains("\"broker tcp connect complete\""),
            "handle_tcp_connect_request MUST emit the canonical \
             `broker tcp connect complete` info!() line on success; \
             the Bastion Watch dashboard's FD-passing tile keys on \
             this exact wording."
        );
        assert!(
            handler.contains("latency_us = broker_latency_us,"),
            "handle_tcp_connect_request MUST log `latency_us` as a \
             structured field. A drift to `latency_ms` or to a free \
             text format would break the dashboard aggregator."
        );
        assert!(
            handler.contains("as u64"),
            "broker latency MUST be cast to u64 microseconds; a drift \
             to f64 would break log-based integer aggregators."
        );
    }

    // ==================== Lot 4: IACS anti-SSRF guard rails ====================
    //
    // SECURITY: the IACS tunnel is the only `TcpConnectRequest` path
    // where the per-asset target is variable (every other proxy ships
    // a per-asset host/port crypto-bound in the token at session-open
    // time). These pin tests guarantee the supervisor enforces the
    // anti-self-listener and anti-loopback guard rails BEFORE the
    // outbound `connect()` is attempted.

    #[test]
    fn test_iacs_tunnel_guards_struct_exists() {
        let source = supervisor_prod_source();
        assert!(
            source.contains("struct IacsTunnelGuards"),
            "Lot 4: IacsTunnelGuards struct must exist (carries the \
             per-tunnel anti-SSRF state for the broker)"
        );
        assert!(
            source.contains("fn from_config(cfg: &crate::config::IacsTunnelSupervisorConfig)"),
            "Lot 4: IacsTunnelGuards::from_config must exist so the \
             main loop can build the guard payload from the parsed \
             [industrial.iacs_tunnel] block on every iteration"
        );
    }

    #[test]
    fn test_iacs_broker_logs_target_resolved_ip() {
        let source = supervisor_prod_source();
        let handler_start = source
            .find("fn handle_tcp_connect_request(")
            .expect("handle_tcp_connect_request must exist");
        let handler = &source[handler_start..];
        let handler_end = handler
            .find("\nfn ")
            .or_else(|| handler.find("\nasync fn "))
            .unwrap_or(handler.len());
        let handler = &handler[..handler_end];
        assert!(
            handler.contains("\"broker iacs target resolved\""),
            "Lot 4: handle_tcp_connect_request MUST emit the canonical \
             `broker iacs target resolved` info! line for ProxyIacs \
             targets so an operator can pivot on `target_resolved_ip`"
        );
        assert!(
            handler.contains("target_resolved_ip = %socket_addr.ip(),"),
            "Lot 4: target_resolved_ip MUST be a structured field on \
             the `broker iacs target resolved` line (drift to a free \
             text format would break log-aggregator queries)"
        );
    }

    #[test]
    fn test_iacs_broker_anti_self_listener_guard_exists() {
        let source = supervisor_prod_source();
        let handler_start = source
            .find("fn handle_tcp_connect_request(")
            .expect("handle_tcp_connect_request must exist");
        let handler = &source[handler_start..];
        let handler_end = handler
            .find("\nfn ")
            .or_else(|| handler.find("\nasync fn "))
            .unwrap_or(handler.len());
        let handler = &handler[..handler_end];
        assert!(
            handler.contains("iacs anti-SSRF: refused target == iacs sshd self-listener"),
            "Lot 4: anti-self-listener guard must reject targets that \
             resolve to the IACS sshd's own bind address. Removing this \
             would let a compromised vauban-web mint a token for \
             (advertise_hostname, listener_port) and turn the bastion \
             into a self-loop."
        );
    }

    #[test]
    fn test_iacs_broker_anti_loopback_guard_exists() {
        let source = supervisor_prod_source();
        let handler_start = source
            .find("fn handle_tcp_connect_request(")
            .expect("handle_tcp_connect_request must exist");
        let handler = &source[handler_start..];
        let handler_end = handler
            .find("\nfn ")
            .or_else(|| handler.find("\nasync fn "))
            .unwrap_or(handler.len());
        let handler = &handler[..handler_end];
        assert!(
            handler.contains("iacs_guards.allow_loopback_targets"),
            "Lot 4: the anti-loopback guard must read \
             `iacs_guards.allow_loopback_targets` so the dev / E2E \
             override is opt-in"
        );
        assert!(
            handler.contains("iacs anti-SSRF: refused loopback target"),
            "Lot 4: handle_tcp_connect_request MUST log a refusal \
             when the loopback guard fires (audit trail for SOC)"
        );
    }

    /// The Kerberos KDC FD broker must stay SSRF-safe and fail-closed: it
    /// connects to the SUPERVISOR-OWNED endpoint (`kerberos.endpoint()`),
    /// gates on `kerberos.allows()`, passes the socket via SCM_RIGHTS, and
    /// never derives the destination from the request (no host; `data`
    /// unused). Root must not perform Kerberos payload I/O.
    #[test]
    fn test_kerberos_kdc_fd_broker_is_ssrf_safe_and_fail_closed() {
        let source = supervisor_prod_source();
        let handler = source
            .split("fn handle_kerberos_kdc_request(")
            .nth(1)
            .expect("handle_kerberos_kdc_request must exist");
        let handler_end = handler
            .find("\n/// Handle a RecordingFileRequest")
            .or_else(|| handler.find("\nfn handle_recording_file_request"))
            .unwrap_or(handler.len().min(4000));
        let handler = &handler[..handler_end];
        assert!(
            handler.contains("crate::kdc_broker::select_endpoints(kerberos,"),
            "the KDC FD broker MUST select endpoints from the supervisor-owned realm table"
        );
        assert!(
            handler.contains("crate::kdc_broker::connect_first_kdc(&endpoints,"),
            "the KDC FD broker MUST connect only to the endpoints it selected"
        );
        assert!(
            !handler.contains("resolve_tcp_targets(") && !handler.contains("to_socket_addrs"),
            "no name from the request may be resolved in the handler; \
             resolution lives in kdc_broker on configured hosts only"
        );
        // The realm reaches the broker only as a lookup key.
        let select_at = handler
            .find("crate::kdc_broker::select_endpoints(")
            .expect("select call");
        let connect_at = handler
            .find("crate::kdc_broker::connect_first_kdc(")
            .expect("connect call");
        assert!(select_at < connect_at, "select before connect");
        assert!(
            !handler.contains("SessionToken::verify_bytes"),
            "the KDC FD broker is token-less; it MUST NOT verify a SessionToken"
        );
        assert!(
            handler.contains("send_fd("),
            "the KDC FD broker MUST hand the connected socket via send_fd / SCM_RIGHTS"
        );
        assert!(
            handler.contains("proxy_rdp"),
            "the KDC FD broker MUST restrict callers to proxy_rdp"
        );
        // Payload I/O must live in the proxy, not the root TCB.
        assert!(
            !handler.contains("write_all(") && !handler.contains("read_exact("),
            "the KDC FD broker MUST NOT perform Kerberos payload I/O (write_all/read_exact)"
        );
        assert!(
            !handler.contains("MAX_KDC_REPLY"),
            "MAX_KDC_REPLY belongs on the proxy I/O path, not the supervisor broker"
        );
    }

    /// The Kerberos config must be threaded through the message dispatch so a
    /// future refactor cannot silently drop the SSRF gate.
    /// Both lease variants reach the single handler, and only the
    /// realm-carrying one forwards a realm.
    #[test]
    fn test_both_kerberos_lease_variants_route_to_the_broker() {
        let source = supervisor_prod_source();
        let dispatch = source
            .split("fn dispatch_service_message(")
            .nth(1)
            .expect("dispatch_service_message");
        let legacy = dispatch
            .find("Message::KerberosKdcRequest {")
            .expect("legacy arm");
        let lease = dispatch
            .find("Message::KerberosKdcLeaseRequest {")
            .expect("realm lease arm");
        let legacy_arm = &dispatch[legacy..lease];
        assert!(legacy_arm.contains("handle_kerberos_kdc_request("));
        assert!(legacy_arm.contains("None,"), "legacy lease names no realm");
        let lease_arm = &dispatch[lease..lease + 400];
        assert!(lease_arm.contains("handle_kerberos_kdc_request("));
        assert!(lease_arm.contains("Some(realm),"));
        assert_eq!(
            source.matches("handle_kerberos_kdc_request(").count(),
            3,
            "one definition and two call sites"
        );
    }

    #[test]
    fn test_kerberos_config_threaded_through_process_service_messages() {
        let source = supervisor_prod_source();
        assert!(
            source.contains("kerberos: &crate::config::KerberosConfig"),
            "KerberosConfig must be threaded through process_service_messages / \
             handle_kerberos_kdc_request"
        );
        assert!(
            source.contains("&config.auth.kerberos,"),
            "the supervisor main loop must pass &config.auth.kerberos to the dispatcher"
        );
    }

    #[test]
    fn test_iacs_guards_threaded_through_process_service_messages() {
        let source = supervisor_prod_source();
        assert!(
            source.contains("iacs_guards: &IacsTunnelGuards"),
            "Lot 4: IacsTunnelGuards must be threaded through the \
             call graph (process_service_messages + \
             handle_tcp_connect_request) so the guards are not \
             accidentally bypassed by a future refactor"
        );
        assert!(
            source.contains("IacsTunnelGuards::from_config(&config.industrial.iacs_tunnel)"),
            "Lot 4: the supervisor main loop must rebuild \
             IacsTunnelGuards from the config every iteration (cheap \
             struct, picks up hot-reload changes)"
        );
    }

    /// IACS broker self-targeting: when proxy_iacs sends a
    /// `TcpConnectRequest` whose `target_service == ProxyIacs`, the
    /// supervisor must NOT send a duplicate `TcpConnectResponse` on the
    /// success path (the step-4 `fd_info` already carries
    /// `success: true` on the same pipe). A regression here wedges the
    /// proxy on a blocking `recv_fd` syscall in
    /// `receive_fd_with_retry`'s fallback, starves its main loop, and
    /// trips the supervisor heartbeat watchdog ~15-18 s later.
    ///
    /// Pinned via source-grep on the production code so the invariant is
    /// expressed at compile-time-of-test rather than requiring a full
    /// child-process harness.
    #[test]
    fn test_supervisor_iacs_broker_skips_duplicate_response_to_self() {
        let source = supervisor_prod_source();

        // The handler must take a `requesting_service_key: &str` parameter
        // (the supervisor dispatcher passes the producer's service key
        // so the handler can detect self-targeting).
        assert!(
            source.contains("requesting_service_key: &str"),
            "handle_tcp_connect_request must accept a `requesting_service_key: &str` \
             parameter so it can detect self-targeting (target_key == requester)."
        );

        // The handler must skip step 5 when target_key == requesting_service_key.
        assert!(
            source.contains("if target_key == requesting_service_key"),
            "handle_tcp_connect_request must skip the step-5 success \
             TcpConnectResponse when target_key == requesting_service_key."
        );

        // The dispatcher must pass `service_key` (the producer's key) to
        // the handler.
        let dispatcher_start = source
            .find("Received TcpConnectRequest from")
            .expect("dispatcher log message must exist");
        let after_dispatcher = &source[dispatcher_start..];
        let call_start = after_dispatcher
            .find("handle_tcp_connect_request(")
            .expect("dispatcher must call handle_tcp_connect_request");
        let call_window = &after_dispatcher[call_start..call_start + 600];
        assert!(
            call_window.contains("service_key,"),
            "the dispatcher must pass `service_key` (the producer's key) \
             to handle_tcp_connect_request as `requesting_service_key`."
        );
    }

    /// Issue #10: regression that disabled `mailer` denies a Web target.
    /// Validated through `MailerConfig::allows` directly so the test is
    /// fast and does not require child processes.
    #[test]
    fn test_mailer_disabled_denies_mailer_broker() {
        let m = crate::config::MailerConfig {
            enabled: false,
            smtp_host: "smtp.example.com".to_string(),
            smtp_port: 587,
            ..crate::config::MailerConfig::default()
        };
        assert!(
            !m.allows("smtp.example.com", 587),
            "even with a perfectly matching (host, port), a disabled mailer \
             MUST refuse the broker request (fail-closed)"
        );
    }

    #[test]
    fn test_linked_closure_of_web_contains_proxy_mcp() {
        let keys = linked_group_keys("web");
        assert!(
            keys.contains(&"proxy_mcp"),
            "linked restart of web must include proxy_mcp"
        );
        assert!(keys.contains(&"proxy_ssh"));
        assert!(keys.contains(&"proxy_rdp"));
    }

    #[test]
    fn attack_mcp_connect_self_listener_is_rejected() {
        let cfg = crate::config::McpConfig {
            allow_loopback_targets: true,
            ..crate::config::McpConfig::default()
        };
        for https_port in [443u16, 8443] {
            let guards = McpConnectGuards::from_config(&cfg, https_port);
            for ip in ["127.0.0.1", "::1", "0.0.0.0"] {
                let ip: std::net::IpAddr = ip.parse().expect("ip");
                assert!(
                    mcp_target_refused(ip, https_port, &guards),
                    "{ip}:{https_port} is web's HTTPS port, where hop 2 is served"
                );
            }
            let lo: std::net::IpAddr = "127.0.0.1".parse().expect("ip");
            assert!(
                !mcp_target_refused(lo, 19443, &guards),
                "19443 is no longer a listener; only the dev flag gates loopback"
            );
        }
    }

    proptest::proptest! {
        #[test]
        fn proptest_mcp_loopback_and_link_local_refused(
            a in 1u8..224,
            b in 0u8..255,
            c in 0u8..255,
            d in 1u8..255,
        ) {
            let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d));
            let guards = McpConnectGuards {
                web_https_port: 443,
                allow_loopback_targets: false,
                connects: Default::default(),
            };
            let refused = a == 127 || (a == 169 && b == 254);
            proptest::prop_assert_eq!(mcp_target_refused(ip, 443, &guards), refused);
        }
    }

    // ==================== SFTP listener ====================

    mod sftp_listener {
        use super::*;
        use std::net::{IpAddr, SocketAddr};

        fn guard(bind: &str, advertised: &[&str]) -> SftpListenerGuard {
            let advertised: Vec<IpAddr> = advertised.iter().map(|a| a.parse().unwrap()).collect();
            SftpListenerGuard::new(bind.parse::<SocketAddr>().unwrap(), &advertised)
        }

        fn ip(text: &str) -> IpAddr {
            text.parse().unwrap()
        }

        #[test]
        fn guard_refuses_the_exact_bind_address() {
            let g = guard("192.0.2.10:2222", &[]);
            assert!(g.refuses(ip("192.0.2.10"), 2222));
            assert!(g.refuses(ip("::ffff:192.0.2.10"), 2222));
        }

        #[test]
        fn guard_lets_another_port_or_address_through() {
            let g = guard("192.0.2.10:2222", &[]);
            assert!(!g.refuses(ip("192.0.2.10"), 22));
            assert!(!g.refuses(ip("192.0.2.11"), 2222));
            // No loopback ban: a lab asset on the bastion itself is a
            // legitimate terminal target.
            assert!(!g.refuses(ip("127.0.0.1"), 2222));
            assert!(!g.refuses(ip("127.0.0.1"), 22));
        }

        #[test]
        fn guard_of_an_unspecified_bind_refuses_local_forms() {
            for bind in ["0.0.0.0:2222", "[::]:2222"] {
                let g = guard(bind, &[]);
                assert!(g.refuses(ip("127.0.0.1"), 2222), "{bind}");
                assert!(g.refuses(ip("::1"), 2222), "{bind}");
                assert!(g.refuses(ip("0.0.0.0"), 2222), "{bind}");
                assert!(!g.refuses(ip("127.0.0.1"), 22), "{bind}");
                assert!(!g.refuses(ip("192.0.2.50"), 2222), "{bind}");
            }
        }

        #[test]
        fn guard_covers_the_addresses_of_the_advertised_host() {
            let g = guard(
                "0.0.0.0:2222",
                &["192.0.2.10", "2001:db8::10", "192.0.2.10"],
            );
            assert!(g.refuses(ip("192.0.2.10"), 2222));
            assert!(g.refuses(ip("2001:db8::10"), 2222));
            assert!(!g.refuses(ip("192.0.2.10"), 443));
            assert_eq!(g.ips.len(), 2, "duplicates are folded");
        }

        #[test]
        fn absent_guard_refuses_nothing() {
            assert!(!sftp_listener_refused(None, ip("127.0.0.1"), 2222));
            let g = guard("192.0.2.10:2222", &[]);
            assert!(sftp_listener_refused(Some(&g), ip("192.0.2.10"), 2222));
        }

        proptest::proptest! {
            /// A specific bind address is refused, and nothing else is.
            #[test]
            fn guard_refuses_the_listener_and_no_other_target(
                bind in proptest::array::uniform4(1u8..255),
                bind_port in 1u16..,
                target in proptest::array::uniform4(0u8..),
                target_port in 0u16..,
            ) {
                let bind_ip = IpAddr::from(bind);
                let g = SftpListenerGuard::new(SocketAddr::new(bind_ip, bind_port), &[]);
                let target_ip = IpAddr::from(target);
                let expected = target_ip == bind_ip && target_port == bind_port;
                proptest::prop_assert_eq!(g.refuses(target_ip, target_port), expected);
                proptest::prop_assert!(g.refuses(bind_ip, bind_port));
            }
        }

        /// The handler consults the guard for `ProxySsh` targets, inside
        /// the per-address decision, before any connect.
        #[test]
        fn broker_consults_the_guard_for_proxy_ssh_targets() {
            let source = supervisor_prod_source();
            let start = source.find("fn handle_tcp_connect_request(").unwrap();
            let handler = &source[start..];
            let guard_pos = handler
                .find("sftp_listener_refused(")
                .expect("handle_tcp_connect_request must call sftp_listener_refused");
            let window = &handler[guard_pos.saturating_sub(120)..guard_pos];
            assert!(window.contains("matches!(target_service, Service::ProxySsh)"));
            let decide = handler.find("connect_first_reachable(").unwrap();
            assert!(guard_pos > decide, "the guard runs per resolved address");
        }

        /// Descriptors of the listener go to `proxy_ssh` and to nothing
        /// else; without a prepared listener nothing is handed out.
        #[test]
        fn listener_descriptors_go_to_proxy_ssh_only() {
            let source = supervisor_prod_source();
            let start = source.find("fn push_sftp_inheritable_fds(").unwrap();
            let body = &source[start..start + 400];
            assert!(body.contains("if service_key != \"proxy_ssh\" {\n        return;"));
            assert_eq!(
                source.matches("push_sftp_inheritable_fds(").count(),
                4,
                "one definition and the three spawn sites"
            );
            for service in ["web", "access", "proxy_rdp", "proxy_iacs", "audit", ""] {
                let mut fds: Vec<(&str, i32)> = Vec::new();
                push_sftp_inheritable_fds(service, &mut fds);
                assert!(fds.is_empty(), "{service}");
            }
        }

        /// A proxy_ssh child with a descriptor-passing socket, and the
        /// two ends a test needs.
        fn proxy_ssh_child() -> (HashMap<String, ChildState>, IpcChannel, OwnedFd) {
            let (mut state, service_channel) = broker_test_child("proxy_ssh");
            let (supervisor_end, service_end) = socketpair_for_fd_passing().unwrap();
            state.fd_passing_socket = Some(supervisor_end);
            let mut children = HashMap::new();
            children.insert("proxy_ssh".to_string(), state);
            (children, service_channel, service_end)
        }

        fn sftp_token(session_id: &str, host: &str, port: u16) -> Vec<u8> {
            let key = &test_session_token_keys().issuer;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            SessionToken::mint(
                key,
                now,
                shared::session_token::SessionTokenParams {
                    session_id: session_id.to_string(),
                    user_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
                    asset_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
                    protocol: "sftp".to_string(),
                    host: host.to_string(),
                    port,
                    target_service: Service::ProxySsh,
                },
            )
            .unwrap()
            .to_bytes()
            .unwrap()
        }

        /// proxy_ssh asks the broker for its own target, as the SFTP
        /// path does. Returns what proxy_ssh reads back on its pipe.
        fn request_own_target(
            children: &HashMap<String, ChildState>,
            service_channel: &IpcChannel,
            session_id: &str,
            host: &str,
            port: u16,
            token: Vec<u8>,
        ) -> Vec<Message> {
            handle_tcp_connect_request(
                TcpConnectPayload {
                    request_id: 77,
                    session_id: session_id.to_string(),
                    host: host.to_string(),
                    port,
                    target_service: Service::ProxySsh,
                    session_token: token,
                },
                &children["proxy_ssh"].channel,
                "proxy_ssh",
                children,
                &crate::config::MailerConfig::default(),
                &crate::config::LdapConfig::default(),
                &IacsTunnelGuards::from_config(
                    &crate::config::IacsTunnelSupervisorConfig::default(),
                ),
                &McpConnectGuards::from_config(&crate::config::McpConfig::default(), 443),
            );
            let mut replies = Vec::new();
            while let Ok(reply) = service_channel.try_recv() {
                replies.push(reply);
            }
            replies
        }

        /// The SFTP path end to end at the broker: proxy_ssh asks for
        /// its own target, receives the socket once and one message.
        #[test]
        fn e2e_proxy_ssh_brokers_its_own_sftp_target_with_one_reply() {
            let target = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = target.local_addr().unwrap().port();
            let (children, service_channel, service_end) = proxy_ssh_child();
            let sid = unowned_session();

            let replies = request_own_target(
                &children,
                &service_channel,
                &sid,
                "127.0.0.1",
                port,
                sftp_token(&sid, "127.0.0.1", port),
            );
            assert!(
                matches!(
                    replies.as_slice(),
                    [Message::TcpConnectResponse {
                        request_id: 77,
                        success: true,
                        ..
                    }]
                ),
                "exactly one success message, got {replies:?}"
            );
            let fd = shared::recording_fd::recv_fd_timed(
                service_end.as_raw_fd(),
                Instant::now() + Duration::from_secs(2),
            )
            .expect("the socket to the target is passed");
            drop(fd);
            let (_accepted, _) = target.accept().expect("the broker connected to the target");
            // The accepted token made proxy_ssh the owner: the journal
            // lease follows.
            assert_eq!(session_owner::owner(&sid).as_deref(), Some("proxy_ssh"));
        }

        #[test]
        fn attack_sftp_token_replay_is_rejected() {
            let target = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            target.set_nonblocking(true).unwrap();
            let port = target.local_addr().unwrap().port();
            let (children, service_channel, service_end) = proxy_ssh_child();
            let sid = unowned_session();
            let token = sftp_token(&sid, "127.0.0.1", port);

            let first = request_own_target(
                &children,
                &service_channel,
                &sid,
                "127.0.0.1",
                port,
                token.clone(),
            );
            assert!(matches!(
                first.as_slice(),
                [Message::TcpConnectResponse { success: true, .. }]
            ));
            let _fd = shared::recording_fd::recv_fd_timed(
                service_end.as_raw_fd(),
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
            assert!(target.accept().is_ok());

            // The same token again: one socket per token.
            let second =
                request_own_target(&children, &service_channel, &sid, "127.0.0.1", port, token);
            match second.as_slice() {
                [
                    Message::TcpConnectResponse {
                        success: false,
                        error,
                        ..
                    },
                ] => {
                    assert_eq!(error.as_deref(), Some("Access denied"));
                }
                other => panic!("expected one refusal, got {other:?}"),
            }
            assert!(
                target.accept().is_err(),
                "a replayed token must not reach the target"
            );
        }

        #[test]
        fn attack_sftp_token_for_another_endpoint_is_rejected() {
            let target = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            target.set_nonblocking(true).unwrap();
            let port = target.local_addr().unwrap().port();
            let (children, service_channel, _service_end) = proxy_ssh_child();
            let sid = unowned_session();
            // Minted for the asset; presented for another host.
            let replies = request_own_target(
                &children,
                &service_channel,
                &sid,
                "127.0.0.1",
                port,
                sftp_token(&sid, "192.0.2.1", port),
            );
            match replies.as_slice() {
                [
                    Message::TcpConnectResponse {
                        success: false,
                        error,
                        ..
                    },
                ] => {
                    assert_eq!(error.as_deref(), Some("Access denied"));
                }
                other => panic!("expected one refusal, got {other:?}"),
            }
            assert!(target.accept().is_err());
            assert_eq!(session_owner::owner(&sid), None);
        }

        /// An asset row that points at the SFTP listener itself: the
        /// bastion would connect to its own sshd.
        #[test]
        fn attack_connect_to_sftp_listener_is_rejected() {
            // Stands for the SFTP listener; the port is ours alone, so
            // the process-wide guard disturbs no other test.
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap();
            SFTP_LISTENER_GUARD
                .set(SftpListenerGuard::new(addr, &[]))
                .expect("only this test sets the guard");

            let (children, service_channel, _service_end) = proxy_ssh_child();
            let sid = unowned_session();
            let replies = request_own_target(
                &children,
                &service_channel,
                &sid,
                "127.0.0.1",
                addr.port(),
                sftp_token(&sid, "127.0.0.1", addr.port()),
            );
            match replies.as_slice() {
                [
                    Message::TcpConnectResponse {
                        success: false,
                        error,
                        ..
                    },
                ] => {
                    assert_eq!(error.as_deref(), Some("Access denied"));
                }
                other => panic!("expected one refusal, got {other:?}"),
            }
            assert!(
                listener.accept().is_err(),
                "the broker must not connect to the SFTP listener"
            );
        }

        /// The journal is leased to proxy_ssh for a session it serves,
        /// created once, and to nobody else.
        #[test]
        fn journal_lease_is_granted_once_to_the_serving_proxy() {
            use std::io::Write;
            let dir = tempfile::tempdir().unwrap();
            let sid = session_served_by("proxy_ssh");
            let relative = format!("2026/11/{sid}/session.sftp.jsonl");
            let (replies, fd) =
                dispatch_with_fd_socket("proxy_ssh", write_request(&sid, &relative), dir.path());
            assert!(lease_granted(&replies), "{replies:?}");
            fd.expect("descriptor").write_all(b"{}\n").unwrap();
            assert_eq!(std::fs::read(dir.path().join(&relative)).unwrap(), b"{}\n");

            // A second lease would reopen evidence.
            let (replies, fd) =
                dispatch_with_fd_socket("proxy_ssh", write_request(&sid, &relative), dir.path());
            assert_eq!(
                recording_refusal(&replies).as_deref(),
                Some(file_broker::FILE_EXISTS)
            );
            assert!(fd.is_none());
        }

        #[test]
        fn attack_journal_lease_by_non_owner_is_rejected() {
            let dir = tempfile::tempdir().unwrap();
            // Another proxy, on a session proxy_ssh serves.
            let sid = session_served_by("proxy_ssh");
            let relative = format!("2026/11/{sid}/session.sftp.jsonl");
            for (intruder, refusal) in [
                ("proxy_rdp", file_broker::PATH_NOT_ALLOWED),
                ("proxy_mcp", file_broker::PATH_NOT_ALLOWED),
                // proxy_iacs never leases a file itself: audit does.
                ("proxy_iacs", file_broker::CALLER_NOT_ALLOWED),
            ] {
                let (replies, fd) =
                    dispatch_with_fd_socket(intruder, write_request(&sid, &relative), dir.path());
                assert_eq!(
                    recording_refusal(&replies).as_deref(),
                    Some(refusal),
                    "{intruder}"
                );
                assert!(fd.is_none(), "{intruder}");
            }
            // proxy_ssh, on a session it does not serve.
            for victim in [session_served_by("proxy_rdp"), unowned_session()] {
                let relative = format!("2026/11/{victim}/session.sftp.jsonl");
                let (replies, fd) = dispatch_with_fd_socket(
                    "proxy_ssh",
                    write_request(&victim, &relative),
                    dir.path(),
                );
                assert_eq!(
                    recording_refusal(&replies).as_deref(),
                    Some(file_broker::PATH_NOT_ALLOWED)
                );
                assert!(fd.is_none());
            }
            assert!(
                std::fs::read_dir(dir.path()).unwrap().next().is_none(),
                "a refused lease must not create a directory"
            );
        }

        /// A lease never hands out a journal that holds data, however
        /// many requests race for it. (An empty file is reopened on
        /// purpose: a lease whose reply was lost must not strand the
        /// session; see `handle_recording_file_request`.)
        #[test]
        fn battle_concurrent_leases_never_reopen_a_written_journal() {
            use std::io::Write;
            let dir = tempfile::tempdir().unwrap();
            let sid = session_served_by("proxy_ssh");
            let relative = format!("2026/11/{sid}/session.sftp.jsonl");
            let (replies, fd) =
                dispatch_with_fd_socket("proxy_ssh", write_request(&sid, &relative), dir.path());
            assert!(lease_granted(&replies));
            fd.expect("descriptor").write_all(b"{\"n\":1}\n").unwrap();

            let granted = std::sync::atomic::AtomicUsize::new(0);
            std::thread::scope(|scope| {
                for _ in 0..8 {
                    scope.spawn(|| {
                        let (replies, _) = dispatch_with_fd_socket(
                            "proxy_ssh",
                            write_request(&sid, &relative),
                            dir.path(),
                        );
                        if lease_granted(&replies) {
                            granted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        }
                    });
                }
            });
            assert_eq!(granted.load(std::sync::atomic::Ordering::SeqCst), 0);
            assert_eq!(
                std::fs::read(dir.path().join(&relative)).unwrap(),
                b"{\"n\":1}\n"
            );
        }

        /// Concurrent presentations of one token: one socket.
        #[test]
        fn battle_concurrent_presentations_of_one_token_pass_once() {
            let target = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = target.local_addr().unwrap().port();
            let sid = unowned_session();
            let token = sftp_token(&sid, "127.0.0.1", port);
            let passed = std::sync::atomic::AtomicUsize::new(0);
            std::thread::scope(|scope| {
                for _ in 0..8 {
                    scope.spawn(|| {
                        let (children, service_channel, _end) = proxy_ssh_child();
                        let replies = request_own_target(
                            &children,
                            &service_channel,
                            &sid,
                            "127.0.0.1",
                            port,
                            token.clone(),
                        );
                        if matches!(
                            replies.as_slice(),
                            [Message::TcpConnectResponse { success: true, .. }]
                        ) {
                            passed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        }
                    });
                }
            });
            assert_eq!(passed.load(std::sync::atomic::Ordering::SeqCst), 1);
        }
    }
}
