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

//! Vauban Access Control Service
//!
//! Handles:
//! - Role-Based Access Control using Casbin (feature-level)
//! - Instance-level access rules (SQL-based, per-asset authorization)
//! - Policy evaluation and caching
//! - Authorization decisions

use vauban_access::peer_authz::{self, AccessPeer};
use vauban_access::{admin_count, db, handlers, virtual_group, virtual_secret_group};

use anyhow::{Context, Result};
use casbin::prelude::*;
use shared::ipc::{IpcChannel, poll_readable};
use shared::messages::{
    AccessRequest, AccessResponse, ControlMessage, Message, RbacResult, ServiceStats,
};
use shared::sandbox as capsicum;
use shared::session_token::TokenIssuerKey;
use std::os::unix::io::RawFd;
use std::process::ExitCode;
use std::time::Instant;
use tracing::{debug, error, info, warn};

/// Service runtime state.
struct ServiceState {
    start_time: Instant,
    requests_processed: u64,
    requests_failed: u64,
    /// Requests refused by the `peer_authz` matrix (anomaly counter).
    requests_denied: u64,
    draining: bool,
    /// Flag set by ControlMessage::Shutdown to break the main loop
    /// and allow destructors to run.
    shutdown_requested: bool,
    /// Casbin policy enforcer, loaded before sandbox entry.
    /// None only in tests or when env vars are not set (dev without supervisor).
    enforcer: Option<Enforcer>,
    /// Database connection pool for access rules and groups.
    /// None only in tests or dev mode without DATABASE_URL.
    db_pool: Option<db::DbPool>,
    /// Tokio runtime for running async DB queries in the sync main loop.
    /// Created once at startup; None only in tests without DB.
    rt: Option<tokio::runtime::Runtime>,
    /// Key that signs session tokens (Ed25519 + ML-DSA-65). This
    /// service is the only child of the supervisor that holds it.
    /// Loaded from `VAUBAN_SESSION_TOKEN_ISSUER_KEY` at boot, BEFORE
    /// entering the Capsicum sandbox. None only in tests or when
    /// running standalone without the supervisor.
    session_token_key: Option<TokenIssuerKey>,
}

impl Default for ServiceState {
    fn default() -> Self {
        Self {
            start_time: Instant::now(),
            requests_processed: 0,
            requests_failed: 0,
            requests_denied: 0,
            draining: false,
            shutdown_requested: false,
            enforcer: None,
            db_pool: None,
            rt: None,
            session_token_key: None,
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

    info!("vauban-access starting");

    match run_service() {
        Ok(()) => {
            info!("vauban-access exiting normally");
            ExitCode::SUCCESS
        }
        Err(e) => {
            error!("vauban-access error: {:#}", e);
            ExitCode::FAILURE
        }
    }
}

fn run_service() -> Result<()> {
    let ipc_read_fd: RawFd = std::env::var("VAUBAN_IPC_READ")
        .unwrap_or_else(|_| "0".to_string())
        .parse()
        .context("Invalid VAUBAN_IPC_READ")?;
    let ipc_write_fd: RawFd = std::env::var("VAUBAN_IPC_WRITE")
        .unwrap_or_else(|_| "1".to_string())
        .parse()
        .context("Invalid VAUBAN_IPC_WRITE")?;

    let model_path = std::env::var("VAUBAN_ACCESS_MODEL_PATH").ok();
    let policy_path = std::env::var("VAUBAN_ACCESS_POLICY_PATH").ok();
    let database_url = std::env::var("VAUBAN_DATABASE_URL").ok();

    // Bind every TOPOLOGY incoming peer that the supervisor declares to
    // reach Access. If we miss one, that peer's writes silently sit in the
    // kernel pipe buffer forever -- callers timeout, fail-closed denials
    // appear, and the symptom is invisible from the access logs (no recv,
    // no log). vauban-supervisor exports VAUBAN_<PEER>_IPC_READ/WRITE for
    // every TOPOLOGY edge ending at Access; we MUST poll all of them.
    //
    // Pre-existing bug: only "WEB" used to be wired, which was harmless
    // until vauban-proxy-ssh started issuing CheckAccessByUuid requests
    // (security audit finding #6). Now wired exhaustively.
    let web_channel = parse_topology_channel("WEB");
    let proxy_ssh_channel = parse_topology_channel("PROXY_SSH");
    let proxy_rdp_channel = parse_topology_channel("PROXY_RDP");
    let proxy_iacs_channel = parse_topology_channel("PROXY_IACS");
    let proxy_mcp_channel = parse_topology_channel("PROXY_MCP");
    let proxy_db_channel = parse_topology_channel("PROXY_DB");
    let auth_channel = parse_topology_channel("AUTH");

    // SECURITY: load and CLEAR the session-token issuer key before
    // any other env access or thread spawn. `TokenIssuerKey::from_env`
    // removes the variable internally so descendants and the rest of
    // the process never see the secret in their env.
    //
    // The key is mandatory in production (it is what binds every
    // session-open to a fresh authorization). We tolerate its absence
    // here only when running without the supervisor (dev / unit
    // tests), and surface that as a `warn!` so the operator knows
    // session-token issuance is dead in this mode.
    let session_token_key = match TokenIssuerKey::from_env() {
        Ok(k) => {
            info!("Loaded session-token issuer key from environment");
            Some(k)
        }
        Err(e) => {
            warn!(
                error = %e,
                "VAUBAN_SESSION_TOKEN_ISSUER_KEY not loaded; IssueSessionToken \
                 requests will fail-closed (dev mode without supervisor?)"
            );
            None
        }
    };

    // SAFETY: We are the only thread at this point, no concurrent access.
    unsafe {
        std::env::remove_var("VAUBAN_IPC_READ");
        std::env::remove_var("VAUBAN_IPC_WRITE");
        std::env::remove_var("VAUBAN_ACCESS_MODEL_PATH");
        std::env::remove_var("VAUBAN_ACCESS_POLICY_PATH");
        std::env::remove_var("VAUBAN_DATABASE_URL");
        std::env::remove_var("VAUBAN_WEB_IPC_READ");
        std::env::remove_var("VAUBAN_WEB_IPC_WRITE");
        std::env::remove_var("VAUBAN_PROXY_SSH_IPC_READ");
        std::env::remove_var("VAUBAN_PROXY_SSH_IPC_WRITE");
        std::env::remove_var("VAUBAN_PROXY_RDP_IPC_READ");
        std::env::remove_var("VAUBAN_PROXY_RDP_IPC_WRITE");
        std::env::remove_var("VAUBAN_PROXY_IACS_IPC_READ");
        std::env::remove_var("VAUBAN_PROXY_IACS_IPC_WRITE");
        std::env::remove_var("VAUBAN_PROXY_MCP_IPC_READ");
        std::env::remove_var("VAUBAN_PROXY_MCP_IPC_WRITE");
        std::env::remove_var("VAUBAN_PROXY_DB_IPC_READ");
        std::env::remove_var("VAUBAN_PROXY_DB_IPC_WRITE");
        std::env::remove_var("VAUBAN_AUTH_IPC_READ");
        std::env::remove_var("VAUBAN_AUTH_IPC_WRITE");
    }

    let supervisor_channel = unsafe { IpcChannel::from_raw_fds(ipc_read_fd, ipc_write_fd) };

    let enforcer = Some(load_casbin_enforcer(
        model_path.as_deref(),
        policy_path.as_deref(),
    )?);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("Failed to create tokio runtime")?;

    let db_pool = if let Some(ref url) = database_url {
        let pool_size = 4;
        let pool = db::create_pool_sandboxed(url, pool_size)?;
        rt.block_on(db::force_create_all_connections(&pool, pool_size))?;
        info!(
            "Database pool ready ({} connections pre-established)",
            pool_size
        );
        // SECURITY (boot invariant): the singleton virtual "All assets"
        // group MUST exist BEFORE we close the sandbox. If it is missing,
        // every cryptographic / RBAC path that tries to OR-aggregate a
        // virtual rule would silently degrade to "no virtual rule applies",
        // which is a fail-closed behavior (no spurious grant) but masks a
        // serious DB-state corruption. We refuse to serve traffic in that
        // state. Recovery: re-run the migration (it's ON CONFLICT-safe).
        rt.block_on(virtual_group::init_or_die(&pool))
            .context("Boot-time virtual group invariant check failed")?;

        // Same boot invariant for the singleton virtual "All secrets"
        // group (vault-secrets machinery). Recovery: re-run the
        // 20260711000000_vault_secrets migration (ON CONFLICT-safe).
        rt.block_on(virtual_secret_group::init_or_die(&pool))
            .context("Boot-time virtual secret group invariant check failed")?;

        // Rule tool columns hold approved names only: clear names left by
        // assets deleted or tools quarantined while this check did not run.
        rt.block_on(vauban_access::mcp_rule_tools::prune_at_boot(&pool));

        // SECURITY (operational visibility): warn loudly if the
        // deployment cannot honor separation-of-duties end-to-end
        // because there is fewer than 2 active admins. The check
        // is best-effort and never fails the boot -- a degraded
        // SoD posture is a warning, not a hard error.
        rt.block_on(admin_count::check_at_boot(&pool));
        // Periodic re-check survives the sandbox close because
        // tokio tasks run on the runtime that owns the open DB
        // socket; no new file descriptors are required. We hand the
        // runtime handle explicitly because we are NOT inside a
        // `block_on` here -- `tokio::spawn` would panic with
        // "no reactor running".
        admin_count::spawn_periodic(rt.handle(), pool.clone());
        // Missions are bounded in time: expired ones leave memory and the
        // `mcp_mandates` table, at boot and every minute.
        if let Err(e) = rt.block_on(vauban_access::mcp_pdp::sweep_expired(
            &pool,
            chrono::Utc::now(),
        )) {
            warn!(error = %e, "boot sweep of expired MCP missions failed");
        }
        vauban_access::mcp_pdp::spawn_expiry_sweep(rt.handle(), pool.clone());

        Some(pool)
    } else {
        warn!("VAUBAN_DATABASE_URL not set, running without database (dev mode)");
        None
    };

    info!("Resources opened, preparing to enter sandbox");

    let mut all_fds = vec![ipc_read_fd, ipc_write_fd];
    let mut peer_channels: Vec<(&str, &IpcChannel)> = Vec::new();

    if let Some(ref ch) = web_channel {
        all_fds.push(ch.read_fd());
        all_fds.push(ch.write_fd());
        peer_channels.push(("web", ch));
    }
    if let Some(ref ch) = proxy_ssh_channel {
        all_fds.push(ch.read_fd());
        all_fds.push(ch.write_fd());
        peer_channels.push(("proxy_ssh", ch));
    }
    if let Some(ref ch) = proxy_rdp_channel {
        all_fds.push(ch.read_fd());
        all_fds.push(ch.write_fd());
        peer_channels.push(("proxy_rdp", ch));
    }
    if let Some(ref ch) = proxy_iacs_channel {
        all_fds.push(ch.read_fd());
        all_fds.push(ch.write_fd());
        peer_channels.push(("proxy_iacs", ch));
    }
    if let Some(ref ch) = proxy_mcp_channel {
        all_fds.push(ch.read_fd());
        all_fds.push(ch.write_fd());
        peer_channels.push(("proxy_mcp", ch));
    }
    if let Some(ref ch) = proxy_db_channel {
        all_fds.push(ch.read_fd());
        all_fds.push(ch.write_fd());
        peer_channels.push(("proxy_db", ch));
    }
    if let Some(ref ch) = auth_channel {
        all_fds.push(ch.read_fd());
        all_fds.push(ch.write_fd());
        peer_channels.push(("auth", ch));
    }

    // The PostgreSQL connections are pre-opened by this service itself
    // (r2d2 pool warm-up above) BEFORE entering the sandbox, and are
    // intentionally NOT rights-limited per fd: the wall is cap_enter /
    // seccomp itself (no `socket()`/`connect()` post-sandbox means no
    // reconnection is ever possible). The supervisor never delegates a DB
    // fd to access, so no `VAUBAN_DB_FD` env contract exists.
    let sealed =
        capsicum::setup_service_sandbox(&all_fds, None).context("Failed to setup sandbox")?;

    let attached_peer_names: Vec<&str> = peer_channels.iter().map(|(n, _)| *n).collect();

    // SECURITY / LIVENESS: When running under vauban-supervisor (the only
    // supported production mode), TOPOLOGY declares 7 incoming edges to
    // Service::Access. If even ONE of them is silently absent, that peer's
    // CheckAccess* requests pile up in the kernel pipe buffer, callers hit
    // the RBAC timeout, fail-closed denials reach end users, and the symptom
    // is invisible from access logs (no recv -> no log line). We refuse to
    // proceed in that asymmetric state -- the supervisor will respawn us
    // and surface the topology mismatch in its own logs.
    //
    // We detect "running under supervisor" by the presence of at least one
    // peer channel: pure dev mode (manually launched, no env vars) keeps 0
    // peers and is allowed but completely useless for RBAC -- the operator
    // is on their own.
    // web, proxy_ssh, proxy_rdp, proxy_iacs, proxy_mcp, proxy_db, auth.
    // The pipes exist whether or not a proxy is started: the count
    // follows the declared edges, not the enabled services.
    const EXPECTED_PEER_COUNT: usize = 7;
    if !peer_channels.is_empty() && peer_channels.len() != EXPECTED_PEER_COUNT {
        let attached: Vec<&str> = attached_peer_names.clone();
        anyhow::bail!(
            "vauban-access TOPOLOGY mismatch: expected {} incoming peers \
             (web, proxy_ssh, proxy_rdp, proxy_iacs, proxy_mcp, proxy_db, auth) but got {}: {:?}. \
             Refusing to start in an asymmetric state -- callers from \
             missing peers would silently time out at the RBAC layer. \
             Check that vauban-supervisor exports \
             VAUBAN_<PEER>_IPC_READ/WRITE for every TOPOLOGY edge ending \
             at Access.",
            EXPECTED_PEER_COUNT,
            peer_channels.len(),
            attached
        );
    }

    if sealed.is_active() {
        info!(
            peers = ?attached_peer_names,
            peer_count = peer_channels.len(),
            expected_peer_count = EXPECTED_PEER_COUNT,
            "Entered sandbox, starting main loop"
        );
    } else {
        info!(
            peers = ?attached_peer_names,
            peer_count = peer_channels.len(),
            expected_peer_count = EXPECTED_PEER_COUNT,
            "starting main loop"
        );
    }

    let mut state = ServiceState {
        enforcer,
        db_pool,
        rt: Some(rt),
        session_token_key,
        ..ServiceState::default()
    };
    main_loop(sealed, &supervisor_channel, &peer_channels, &mut state)
}

/// Parse topology channel env vars for a peer service.
/// Returns None if the env vars are not set (dev mode without full topology).
fn parse_topology_channel(service_suffix: &str) -> Option<IpcChannel> {
    let read_var = format!("VAUBAN_{}_IPC_READ", service_suffix);
    let write_var = format!("VAUBAN_{}_IPC_WRITE", service_suffix);

    let read_fd: RawFd = std::env::var(&read_var).ok()?.parse().ok()?;
    let write_fd: RawFd = std::env::var(&write_var).ok()?.parse().ok()?;

    let mut channel = unsafe { IpcChannel::from_raw_fds(read_fd, write_fd) };
    // This loop serves every peer: one that reads no more must not stop it.
    if let Err(e) = channel.limit_sends(shared::ipc::ANSWER_WITHIN) {
        warn!("IPC pipe of a peer still waits for its reader: {e}");
    }
    Some(channel)
}

/// Load the Casbin enforcer from model and policy files.
///
/// Must be called BEFORE entering the Capsicum sandbox, since file access
/// is required to read model.conf and policy.csv.
///
/// Hard requirement: both environment variables must be set. vauban-access
/// is the sole source of truth for authorization and cannot run without an
/// enforcer; there is no fallback policy.
fn load_casbin_enforcer(model_path: Option<&str>, policy_path: Option<&str>) -> Result<Enforcer> {
    let (model, policy) = match (model_path, policy_path) {
        (Some(m), Some(p)) => (m, p),
        _ => anyhow::bail!(
            "VAUBAN_ACCESS_MODEL_PATH and VAUBAN_ACCESS_POLICY_PATH must both be set; \
             vauban-access refuses to start without a Casbin model and policy."
        ),
    };
    info!(model = %model, policy = %policy, "Loading Casbin model and policies");
    let model_string = model.to_string();
    let policy_string = policy.to_string();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("Failed to create Casbin tokio runtime")?;
    let casbin_model = rt
        .block_on(DefaultModel::from_file(model_string))
        .map_err(|e| anyhow::anyhow!("Failed to load Casbin model: {}", e))?;
    let adapter = FileAdapter::new(policy_string);
    let enforcer = rt
        .block_on(Enforcer::new(casbin_model, adapter))
        .map_err(|e| anyhow::anyhow!("Failed to create Casbin enforcer: {}", e))?;
    info!(
        policies = enforcer.get_all_policy().len(),
        roles = enforcer.get_all_roles().len(),
        "Casbin enforcer loaded"
    );
    Ok(enforcer)
}

fn main_loop(
    _sealed: capsicum::Entered,
    supervisor: &IpcChannel,
    peers: &[(&str, &IpcChannel)],
    state: &mut ServiceState,
) -> Result<()> {
    let mut poll_fds: Vec<RawFd> = vec![supervisor.read_fd()];
    for (_, ch) in peers {
        poll_fds.push(ch.read_fd());
    }
    let mut idle_sweep = vauban_access::mcp_pdp::IdleSweep::default();

    loop {
        if state.shutdown_requested {
            info!("Shutdown flag set, exiting main loop to run destructors");
            return Ok(());
        }

        let ready_indices = poll_readable(&poll_fds, 1000)?;

        if ready_indices.is_empty() {
            idle_sweep.turn(state.rt.as_ref(), state.db_pool.as_ref());
            background_turn(state.rt.as_ref());
            continue;
        }

        for &idx in &ready_indices {
            if idx == 0 {
                match supervisor.recv() {
                    Ok(msg) => {
                        if let Err(e) = dispatch_authorized(
                            supervisor,
                            state,
                            msg,
                            Some(AccessPeer::Supervisor),
                            "supervisor",
                        ) {
                            warn!("Error handling supervisor message: {}", e);
                            state.requests_failed += 1;
                        }
                    }
                    Err(shared::ipc::IpcError::ConnectionClosed) => {
                        info!("Supervisor IPC connection closed, exiting");
                        return Ok(());
                    }
                    Err(e) => {
                        error!("Supervisor IPC receive error: {}", e);
                        state.requests_failed += 1;
                    }
                }
            } else {
                let peer_idx = idx - 1;
                if peer_idx < peers.len() {
                    let (name, channel) = peers[peer_idx];
                    match channel.recv() {
                        Ok(msg) => {
                            let peer = AccessPeer::from_channel_label(name);
                            if let Err(e) = dispatch_authorized(channel, state, msg, peer, name) {
                                warn!("Error handling message from {}: {}", name, e);
                                state.requests_failed += 1;
                            }
                        }
                        Err(shared::ipc::IpcError::ConnectionClosed) => {
                            info!("IPC connection from {} closed", name);
                            // Asked again, a closed pipe is always ready: the
                            // loop would turn without a pause.
                            poll_fds[idx] = -1;
                        }
                        Err(e) => {
                            error!("IPC receive error from {}: {}", name, e);
                            state.requests_failed += 1;
                        }
                    }
                }
            }
        }
    }
}

/// How long the background tasks may run each second without a request.
const BACKGROUND_TURN: std::time::Duration = std::time::Duration::from_millis(20);

/// Let the background tasks of the runtime move on. They only do while it is
/// driven: on a quiet bastion nothing else drives it, and the alert about a
/// single administrator would wait for the next request.
fn background_turn(rt: Option<&tokio::runtime::Runtime>) {
    if let Some(rt) = rt {
        rt.block_on(async { tokio::time::sleep(BACKGROUND_TURN).await });
    }
}

/// Answer an access request. One too large for a message is answered as an
/// error: the caller waits without a limit.
fn send_reply(channel: &IpcChannel, request_id: u64, response: AccessResponse) -> Result<()> {
    let reply = |response| Message::AccessResponse {
        request_id,
        response,
    };
    match channel.send(&reply(response)) {
        Err(shared::ipc::IpcError::MessageTooLarge { size }) => {
            error!(request_id, size, "access answer too large for a message");
            channel.send(&reply(AccessResponse::Error("answer too large".into())))?;
        }
        sent => sent?,
    }
    Ok(())
}

/// Authorize `(peer, verb)` on the supervisor-attested channel
/// label BEFORE any handler runs (`peer_authz` matrix). An unknown label is
/// `None` and denies everything.
fn dispatch_authorized(
    channel: &IpcChannel,
    state: &mut ServiceState,
    msg: Message,
    peer: Option<AccessPeer>,
    label: &str,
) -> Result<()> {
    if !peer.is_some_and(|p| peer_authz::is_authorized(p, &msg)) {
        state.requests_denied += 1;
        let verb = peer_authz::verb_name(&msg);
        warn!(peer = label, verb = %verb, "access request denied (peer x verb matrix)");
        if let Some(resp) = peer_authz::denied_response(&msg) {
            channel.send(&resp)?;
        }
        return Ok(());
    }
    handle_message(channel, state, msg)
}

fn handle_message(channel: &IpcChannel, state: &mut ServiceState, msg: Message) -> Result<()> {
    match msg {
        Message::Control(ctrl) => handle_control(channel, state, ctrl),

        Message::RbacCheck {
            request_id,
            subject,
            object,
            action,
        } => {
            state.requests_processed += 1;

            let result = if let Some(ref enforcer) = state.enforcer {
                match enforcer.enforce(vec![subject.clone(), object.clone(), action.clone()]) {
                    Ok(allowed) => {
                        debug!(
                            subject = %subject,
                            object = %object,
                            action = %action,
                            allowed,
                            "RBAC check"
                        );
                        RbacResult {
                            allowed,
                            reason: if allowed {
                                None
                            } else {
                                Some("Policy denied".to_string())
                            },
                        }
                    }
                    Err(e) => {
                        error!(
                            subject = %subject,
                            object = %object,
                            action = %action,
                            error = %e,
                            "Casbin enforce error, denying by default"
                        );
                        RbacResult {
                            allowed: false,
                            reason: Some(format!("Enforcer error: {}", e)),
                        }
                    }
                }
            } else {
                // No enforcer loaded: this should only happen in unit tests that
                // explicitly build a `ServiceState::default()`. Production always
                // has an enforcer because `load_casbin_enforcer` hard-fails when
                // model/policy paths are missing.
                error!(
                    subject = %subject,
                    object = %object,
                    action = %action,
                    "RBAC policy engine not loaded - denying by default"
                );
                RbacResult {
                    allowed: false,
                    reason: Some("RBAC policy engine not configured".to_string()),
                }
            };

            let response = Message::RbacResponse { request_id, result };
            channel.send(&response)?;
            Ok(())
        }

        Message::AccessRequest {
            request_id,
            request,
        } => {
            state.requests_processed += 1;

            let response = match (&state.db_pool, &state.rt) {
                (Some(pool), Some(rt)) => match request {
                    // SECURITY: IssueSessionToken needs the issuer key; route
                    // it to the dedicated handler instead of the generic
                    // dispatch. Any path that fails to obtain the key
                    // collapses to SessionTokenDenied (fail-closed).
                    AccessRequest::IssueSessionToken {
                        user_uuid,
                        asset_uuid,
                        protocol,
                        host,
                        port,
                        target_service,
                        session_id,
                    } => match &state.session_token_key {
                        Some(key) => rt.block_on(handlers::handle_issue_session_token(
                            pool,
                            key,
                            shared::session_token::SessionTokenParams {
                                session_id,
                                user_uuid,
                                asset_uuid,
                                protocol,
                                host,
                                port,
                                target_service,
                            },
                        )),
                        None => {
                            warn!(
                                "IssueSessionToken request received but no \
                                 issuer key loaded; fail-closed deny"
                            );
                            AccessResponse::SessionTokenDenied
                        }
                    },
                    // SECURITY: IssueDiagnosticToken issues a session-token-
                    // shaped credential for a strictly read-only diagnostic
                    // operation (today: SSH host-key verify and fetch). Same
                    // issuer key as IssueSessionToken so the supervisor and the
                    // proxy accept the token without modification, but the
                    // authorisation check skips the access-rule re-run and
                    // gates only on `caller_has_assets_manage`. See the
                    // shared::messages::AccessRequest::IssueDiagnosticToken
                    // doc-comment for the full contract.
                    AccessRequest::IssueDiagnosticToken {
                        user_uuid,
                        asset_uuid,
                        protocol,
                        host,
                        port,
                        target_service,
                        session_id,
                        caller_has_assets_manage: _,
                    } => match &state.session_token_key {
                        Some(key) => rt.block_on(handlers::handle_issue_diagnostic_token(
                            pool,
                            state.enforcer.as_ref(),
                            key,
                            shared::session_token::SessionTokenParams {
                                session_id,
                                user_uuid,
                                asset_uuid,
                                protocol,
                                host,
                                port,
                                target_service,
                            },
                        )),
                        None => {
                            warn!(
                                "IssueDiagnosticToken request received but no \
                                 issuer key loaded; fail-closed deny"
                            );
                            AccessResponse::SessionTokenDenied
                        }
                    },
                    // SECURITY: ResolveSftpMandate mints a session token
                    // for the connection it accepts; it needs the MAC
                    // key. Without the key the answer is the fieldless
                    // refusal (fail-closed).
                    AccessRequest::ResolveSftpMandate {
                        secret_hash,
                        peer_ip,
                    } => match &state.session_token_key {
                        Some(key) => rt.block_on(vauban_access::sftp_mandate::handle_resolve(
                            pool,
                            key,
                            secret_hash,
                            &peer_ip,
                        )),
                        None => {
                            warn!(
                                "ResolveSftpMandate request received but no \
                                 issuer key loaded; fail-closed refusal"
                            );
                            AccessResponse::SftpMandateRefused
                        }
                    },
                    // SECURITY: AuthorizeDbChannel signs a session token
                    // for the SQL connection it accepts; it needs the
                    // issuer key. Without the key the answer is the
                    // fieldless refusal (fail-closed).
                    AccessRequest::AuthorizeDbChannel { transport_id } => {
                        match &state.session_token_key {
                            Some(key) => {
                                rt.block_on(vauban_access::db_mandate::handle_authorize_channel(
                                    pool,
                                    key,
                                    &transport_id,
                                ))
                            }
                            None => {
                                warn!(
                                    "AuthorizeDbChannel request received but no \
                                     issuer key loaded; fail-closed refusal"
                                );
                                AccessResponse::DbChannelRefused
                            }
                        }
                    }
                    // SECURITY: same key, same fail-closed answer. The
                    // token is signed for a session that already lives.
                    AccessRequest::AuthorizeDbCancel {
                        transport_id,
                        session_id,
                    } => match &state.session_token_key {
                        Some(key) => {
                            rt.block_on(vauban_access::db_mandate::handle_authorize_cancel(
                                pool,
                                key,
                                &transport_id,
                                &session_id,
                            ))
                        }
                        None => {
                            warn!(
                                "AuthorizeDbCancel request received but no \
                                 issuer key loaded; fail-closed refusal"
                            );
                            AccessResponse::DbChannelRefused
                        }
                    },
                    // SECURITY: a test of the route of a SQL asset.
                    // Web asks, the administrator is checked here
                    // again, and the token is signed for the stored
                    // destination only.
                    AccessRequest::IssueDbProbe {
                        user_uuid,
                        asset_uuid,
                    } => match &state.session_token_key {
                        Some(key) => rt.block_on(vauban_access::db_mandate::handle_issue_probe(
                            pool,
                            state.enforcer.as_ref(),
                            key,
                            &user_uuid,
                            &asset_uuid,
                        )),
                        None => {
                            warn!(
                                "IssueDbProbe request received but no \
                                 issuer key loaded; fail-closed refusal"
                            );
                            AccessResponse::DbChannelRefused
                        }
                    },
                    other => rt.block_on(handlers::handle_access_request(pool, other)),
                },
                _ => {
                    warn!("AccessRequest received but no DB pool available");
                    AccessResponse::Error("Database not configured".to_string())
                }
            };

            send_reply(channel, request_id, response)
        }

        _ => {
            warn!("Unexpected message type");
            Ok(())
        }
    }
}

fn handle_control(
    channel: &IpcChannel,
    state: &mut ServiceState,
    ctrl: ControlMessage,
) -> Result<()> {
    match ctrl {
        ControlMessage::Ping { seq } => {
            let stats = ServiceStats {
                uptime_secs: state.start_time.elapsed().as_secs(),
                requests_processed: state.requests_processed,
                requests_failed: state.requests_failed,
                active_connections: 0,
                pending_requests: 0,
                recording_ack_timeouts: 0,
                recording_ack_dropped: 0,
                recording_try_send_full: 0,
                recording_ack_wait_ms_max: 0,
                audit_events_dropped: 0,
            };
            let pong = Message::Control(ControlMessage::Pong { seq, stats });
            channel.send(&pong)?;
        }
        ControlMessage::Drain => {
            info!("Drain requested");
            state.draining = true;
            let response = Message::Control(ControlMessage::DrainComplete {
                pending_requests: 0,
            });
            channel.send(&response)?;
        }
        ControlMessage::Shutdown => {
            info!("Shutdown requested, setting graceful shutdown flag");
            // Set flag instead of exit(0) so the main loop breaks
            // and all destructors run.
            state.shutdown_requested = true;
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A background task moves on although nobody asks anything.
    #[test]
    fn background_tasks_run_while_nothing_is_asked() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let ran = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = ran.clone();
        let period = std::time::Duration::from_millis(5);
        shared::tasks::spawn_periodic(rt.handle(), "test", period, move || {
            let ran = seen.clone();
            async move {
                ran.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });
        for _ in 0..3 {
            background_turn(Some(&rt));
        }
        assert!(ran.load(std::sync::atomic::Ordering::SeqCst) > 0);
        background_turn(None);
        // The main loop gives the turn, and only when it has nothing to serve.
        let main_loop = include_str!("main.rs");
        let idle = main_loop
            .split("if ready_indices.is_empty() {")
            .nth(1)
            .and_then(|rest| rest.split("continue;").next())
            .expect("idle branch");
        assert!(idle.contains("background_turn("));
    }

    // ==================== Helpers ====================

    fn test_config_dir() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root")
            .join("config")
            .join("access")
    }

    fn test_enforcer() -> Enforcer {
        let dir = test_config_dir();
        let model = dir.join("model.conf");
        let policy = dir.join("default_policy.csv");
        load_casbin_enforcer(
            Some(model.to_str().unwrap()),
            Some(policy.to_str().unwrap()),
        )
        .expect("Failed to load test enforcer")
    }

    fn state_with_enforcer() -> ServiceState {
        ServiceState {
            enforcer: Some(test_enforcer()),
            ..ServiceState::default()
        }
    }

    /// The caller waits without a limit: an answer no message can carry is
    /// told as an error, under its own request.
    #[test]
    fn limit_an_answer_too_large_for_a_message_is_an_error_not_a_silence() {
        let (web, service) = IpcChannel::pair().unwrap();
        let long = AccessResponse::Error("x".repeat(shared::ipc::MAX_MESSAGE_SIZE + 1));
        send_reply(&service, 7, long).unwrap();
        let Message::AccessResponse {
            request_id,
            response: AccessResponse::Error(said),
        } = web.recv().unwrap()
        else {
            panic!("an error");
        };
        assert_eq!((request_id, said.as_str()), (7, "answer too large"));
        // A caller that is gone is an error of the pipe.
        drop(web);
        assert!(send_reply(&service, 8, AccessResponse::Error("x".into())).is_err());
    }

    /// Without a database every request is answered, under its own number.
    #[test]
    fn a_request_without_a_database_is_answered_an_error() {
        let (web, service) = IpcChannel::pair().unwrap();
        let request = Message::AccessRequest {
            request_id: 9,
            request: shared::messages::AccessRequest::ListAccessRules {
                page: shared::messages::IpcPageParams {
                    limit: 0,
                    offset: 0,
                },
            },
        };
        handle_message(&service, &mut ServiceState::default(), request).unwrap();
        let Message::AccessResponse {
            request_id,
            response: AccessResponse::Error(said),
        } = web.recv().unwrap()
        else {
            panic!("an error");
        };
        assert_eq!((request_id, said.as_str()), (9, "Database not configured"));
    }

    // ==================== Basic Tests ====================

    #[test]
    fn test_service_state_default() {
        let state = ServiceState::default();
        assert_eq!(state.requests_processed, 0);
        assert_eq!(state.requests_failed, 0);
        assert!(!state.draining);
        assert!(state.enforcer.is_none());
    }

    #[test]
    fn test_handle_control_ping() {
        let (supervisor, service) = IpcChannel::pair().unwrap();
        let mut state = ServiceState {
            requests_processed: 50,
            ..ServiceState::default()
        };

        let ping = ControlMessage::Ping { seq: 10 };
        handle_control(&service, &mut state, ping).unwrap();

        let response: Message = supervisor.recv().unwrap();
        if let Message::Control(ControlMessage::Pong { seq, stats }) = response {
            assert_eq!(seq, 10);
            assert_eq!(stats.requests_processed, 50);
        } else {
            panic!("Expected Pong");
        }
    }

    #[test]
    fn test_handle_control_drain() {
        let (supervisor, service) = IpcChannel::pair().unwrap();
        let mut state = ServiceState::default();

        handle_control(&service, &mut state, ControlMessage::Drain).unwrap();
        assert!(state.draining);

        let response: Message = supervisor.recv().unwrap();
        assert!(matches!(
            response,
            Message::Control(ControlMessage::DrainComplete { .. })
        ));
    }

    #[test]
    fn test_handle_message_control() {
        let (supervisor, service) = IpcChannel::pair().unwrap();
        let mut state = ServiceState::default();

        let msg = Message::Control(ControlMessage::Ping { seq: 5 });
        handle_message(&service, &mut state, msg).unwrap();

        let response: Message = supervisor.recv().unwrap();
        assert!(matches!(
            response,
            Message::Control(ControlMessage::Pong { seq: 5, .. })
        ));
    }

    // ==================== MCP peer x verb gate ====================

    #[test]
    fn test_dispatch_denies_diagnostic_token_from_proxy_mcp() {
        let (client, service) = IpcChannel::pair().unwrap();
        let mut state = ServiceState::default();
        let msg = Message::AccessRequest {
            request_id: 77,
            request: shared::messages::AccessRequest::IssueDiagnosticToken {
                user_uuid: "u".into(),
                asset_uuid: "a".into(),
                protocol: "mcp".into(),
                host: "h".into(),
                port: 1,
                target_service: shared::messages::Service::ProxyMcp,
                session_id: "s".into(),
                caller_has_assets_manage: true,
            },
        };
        dispatch_authorized(
            &service,
            &mut state,
            msg,
            Some(AccessPeer::ProxyMcp),
            "proxy_mcp",
        )
        .unwrap();
        match client.recv().unwrap() {
            Message::AccessResponse {
                request_id: 77,
                response: shared::messages::AccessResponse::SessionTokenDenied,
            } => {}
            other => panic!("expected SessionTokenDenied, got {other:?}"),
        }
        assert_eq!(state.requests_denied, 1);
        assert_eq!(state.requests_processed, 0, "handler must not run");
    }

    #[test]
    fn test_dispatch_unknown_label_and_control_from_peer_denied() {
        let (_client, service) = IpcChannel::pair().unwrap();
        let mut state = ServiceState::default();
        let ping = Message::Control(ControlMessage::Ping { seq: 1 });
        dispatch_authorized(&service, &mut state, ping.clone(), None, "bogus").unwrap();
        dispatch_authorized(&service, &mut state, ping, Some(AccessPeer::Web), "web").unwrap();
        assert_eq!(state.requests_denied, 2);
    }

    #[test]
    fn test_dispatch_allows_supervisor_control_and_web_rbac() {
        let (client, service) = IpcChannel::pair().unwrap();
        let mut state = ServiceState::default();
        let ping = Message::Control(ControlMessage::Ping { seq: 4 });
        dispatch_authorized(
            &service,
            &mut state,
            ping,
            Some(AccessPeer::Supervisor),
            "supervisor",
        )
        .unwrap();
        assert!(matches!(
            client.recv().unwrap(),
            Message::Control(ControlMessage::Pong { seq: 4, .. })
        ));
        let rbac = Message::RbacCheck {
            request_id: 5,
            subject: "s".into(),
            object: "o".into(),
            action: "a".into(),
        };
        dispatch_authorized(&service, &mut state, rbac, Some(AccessPeer::Web), "web").unwrap();
        assert!(matches!(
            client.recv().unwrap(),
            Message::RbacResponse { request_id: 5, .. }
        ));
        assert_eq!(state.requests_denied, 0);
        assert_eq!(state.requests_processed, 1);
    }

    #[test]
    fn test_main_loop_routes_every_channel_through_peer_gate() {
        let src = include_str!("main.rs");
        let start = src.find("fn main_loop(").unwrap();
        let end = start + src[start..].find("\nfn dispatch_authorized").unwrap();
        let body = &src[start..end];
        assert!(
            !body.contains("handle_message("),
            "main_loop must not bypass the gate"
        );
        assert_eq!(body.matches("dispatch_authorized(").count(), 2);
        // The sweep of expired missions has its turn only when no request,
        // of any protocol, is waiting.
        let idle = body.split("ready_indices.is_empty()").nth(1).unwrap();
        assert!(idle.find("idle_sweep.turn(").unwrap() < idle.find("continue;").unwrap());
        assert_eq!(body.matches("idle_sweep.turn(").count(), 1);
    }

    /// Expired missions leave the database at boot, whatever its answer, and
    /// then every minute; MCP rules lose the names of tools gone meanwhile.
    #[test]
    fn a_start_sweeps_the_expired_missions_and_prunes_the_rules() {
        let src = include_str!("main.rs");
        let src = &src[..src.find("\nmod tests {").unwrap()];
        let ready = src.find("Resources opened, preparing to enter").unwrap();
        for step in [
            "rt.block_on(vauban_access::mcp_rule_tools::prune_at_boot(&pool));",
            "rt.block_on(vauban_access::mcp_pdp::sweep_expired(",
            "vauban_access::mcp_pdp::spawn_expiry_sweep(rt.handle(), pool.clone());",
        ] {
            assert_eq!(src.matches(step).count(), 1, "{step}");
            assert!(src.find(step).unwrap() < ready, "{step}");
        }
    }

    // ==================== No-enforcer deny-by-default test ====================

    #[test]
    fn test_rbac_denies_when_no_enforcer_configured() {
        // The hardcoded fallback has been removed: if the enforcer is missing
        // (which can only happen inside unit tests that intentionally build a
        // `ServiceState::default()`), the handler must deny the request.
        let (client, service) = IpcChannel::pair().unwrap();
        let mut state = ServiceState::default();

        let request = Message::RbacCheck {
            request_id: 42,
            subject: "role:superuser".to_string(),
            object: "users".to_string(),
            action: "write".to_string(),
        };
        handle_message(&service, &mut state, request).unwrap();

        let response: Message = client.recv().unwrap();
        if let Message::RbacResponse { request_id, result } = response {
            assert_eq!(request_id, 42);
            assert!(
                !result.allowed,
                "RBAC must deny when no Casbin enforcer is loaded (no debug fallback)"
            );
        } else {
            panic!("Expected RbacResponse");
        }
    }

    // ==================== Casbin Enforcer Tests ====================

    #[test]
    fn test_load_casbin_enforcer_success() {
        let enforcer = test_enforcer();
        assert!(
            !enforcer.get_all_policy().is_empty(),
            "Enforcer must have loaded policies"
        );
    }

    #[test]
    fn test_load_casbin_enforcer_error_when_no_paths() {
        // No fallback: missing paths must be a hard startup error.
        let result = load_casbin_enforcer(None, None);
        assert!(result.is_err());
    }

    #[test]
    fn test_load_casbin_enforcer_error_when_partial_paths() {
        let result = load_casbin_enforcer(Some("model.conf"), None);
        assert!(result.is_err());
    }

    #[test]
    fn test_casbin_superuser_has_full_access() {
        let (client, service) = IpcChannel::pair().unwrap();
        let mut state = state_with_enforcer();

        let request = Message::RbacCheck {
            request_id: 1,
            subject: "role:superuser".to_string(),
            object: "users".to_string(),
            action: "write".to_string(),
        };
        handle_message(&service, &mut state, request).unwrap();

        let response: Message = client.recv().unwrap();
        if let Message::RbacResponse { result, .. } = response {
            assert!(result.allowed, "superuser must have full access");
        } else {
            panic!("Expected RbacResponse");
        }
    }

    #[test]
    fn test_casbin_superuser_wildcard() {
        let (client, service) = IpcChannel::pair().unwrap();
        let mut state = state_with_enforcer();

        for (obj, act) in [
            ("anything", "any_action"),
            ("admin", "delete"),
            ("users", "write"),
        ] {
            let request = Message::RbacCheck {
                request_id: 100,
                subject: "role:superuser".to_string(),
                object: obj.to_string(),
                action: act.to_string(),
            };
            handle_message(&service, &mut state, request).unwrap();

            let response: Message = client.recv().unwrap();
            if let Message::RbacResponse { result, .. } = response {
                assert!(result.allowed, "superuser must be allowed for {obj}/{act}");
            } else {
                panic!("Expected RbacResponse");
            }
        }
    }

    #[test]
    fn test_casbin_staff_allowed_permissions() {
        let (client, service) = IpcChannel::pair().unwrap();
        let mut state = state_with_enforcer();

        let allowed = [
            ("users", "read"),
            ("users", "write"),
            ("assets", "read"),
            ("assets", "read_all"),
            ("assets", "manage"),
            ("assets", "connect_iacs"),
            ("assets", "connect_sftp"),
            ("assets", "connect_mysql"),
            ("assets", "connect_postgres"),
            ("sessions", "read"),
            ("sessions", "write"),
            ("sessions", "supervise"),
            ("groups", "read"),
            ("groups", "write"),
            ("groups", "manage_members"),
            ("access_rules", "read"),
            ("access_rules", "write"),
            ("admin", "view"),
            ("profile", "read"),
            ("profile", "write"),
            ("iacs", "request"),
            ("iacs", "read"),
            ("iacs", "manage"),
            ("vault_secrets", "read"),
            ("vault_secrets", "manage"),
        ];

        for (obj, act) in allowed {
            let request = Message::RbacCheck {
                request_id: 200,
                subject: "role:staff".to_string(),
                object: obj.to_string(),
                action: act.to_string(),
            };
            handle_message(&service, &mut state, request).unwrap();

            let response: Message = client.recv().unwrap();
            if let Message::RbacResponse { result, .. } = response {
                assert!(result.allowed, "staff must be allowed for {obj}/{act}");
            } else {
                panic!("Expected RbacResponse");
            }
        }

        let denied = [
            ("sessions", "bypass_access_rules"),
            ("users", "manage_admins"),
        ];

        for (obj, act) in denied {
            let request = Message::RbacCheck {
                request_id: 201,
                subject: "role:staff".to_string(),
                object: obj.to_string(),
                action: act.to_string(),
            };
            handle_message(&service, &mut state, request).unwrap();

            let response: Message = client.recv().unwrap();
            if let Message::RbacResponse { result, .. } = response {
                assert!(!result.allowed, "staff must be denied for {obj}/{act}");
            } else {
                panic!("Expected RbacResponse");
            }
        }
    }

    #[test]
    fn test_casbin_staff_denied_unknown_resource() {
        let (client, service) = IpcChannel::pair().unwrap();
        let mut state = state_with_enforcer();

        let request = Message::RbacCheck {
            request_id: 300,
            subject: "role:staff".to_string(),
            object: "superadmin_panel".to_string(),
            action: "delete".to_string(),
        };
        handle_message(&service, &mut state, request).unwrap();

        let response: Message = client.recv().unwrap();
        if let Message::RbacResponse { result, .. } = response {
            assert!(
                !result.allowed,
                "staff must be denied for unknown resources"
            );
        } else {
            panic!("Expected RbacResponse");
        }
    }

    #[test]
    fn test_casbin_user_limited_access() {
        let (client, service) = IpcChannel::pair().unwrap();
        let mut state = state_with_enforcer();

        let allowed = [
            ("assets", "read"),
            ("profile", "read"),
            ("profile", "write"),
            // SECURITY: regular users may list and read their own
            // sessions via the API. Cross-user visibility is gated
            // at the instance level by the session_access service in
            // vauban-web; see config/access/default_policy.csv.
            ("sessions", "read"),
        ];

        for (obj, act) in allowed {
            let request = Message::RbacCheck {
                request_id: 400,
                subject: "role:user".to_string(),
                object: obj.to_string(),
                action: act.to_string(),
            };
            handle_message(&service, &mut state, request).unwrap();

            let response: Message = client.recv().unwrap();
            if let Message::RbacResponse { result, .. } = response {
                assert!(result.allowed, "user must be allowed for {obj}/{act}");
            } else {
                panic!("Expected RbacResponse");
            }
        }
    }

    #[test]
    fn test_casbin_user_denied_admin() {
        let (client, service) = IpcChannel::pair().unwrap();
        let mut state = state_with_enforcer();

        let denied = [
            ("admin", "view"),
            ("users", "write"),
            ("groups", "write"),
            ("assets", "manage"),
            ("sessions", "create"),
            ("sessions", "supervise"),
            ("sessions", "write"),
        ];

        for (obj, act) in denied {
            let request = Message::RbacCheck {
                request_id: 500,
                subject: "role:user".to_string(),
                object: obj.to_string(),
                action: act.to_string(),
            };
            handle_message(&service, &mut state, request).unwrap();

            let response: Message = client.recv().unwrap();
            if let Message::RbacResponse { result, .. } = response {
                assert!(!result.allowed, "user must be denied for {obj}/{act}");
            } else {
                panic!("Expected RbacResponse");
            }
        }
    }

    #[test]
    fn test_casbin_unknown_role_denied() {
        let (client, service) = IpcChannel::pair().unwrap();
        let mut state = state_with_enforcer();

        let request = Message::RbacCheck {
            request_id: 600,
            subject: "role:unknown".to_string(),
            object: "assets".to_string(),
            action: "read".to_string(),
        };
        handle_message(&service, &mut state, request).unwrap();

        let response: Message = client.recv().unwrap();
        if let Message::RbacResponse { result, .. } = response {
            assert!(!result.allowed, "unknown role must be denied");
        } else {
            panic!("Expected RbacResponse");
        }
    }

    /// Verify that the RBAC response preserves the request_id correctly.
    #[test]
    fn test_rbac_check_preserves_request_id() {
        let (client, service) = IpcChannel::pair().unwrap();
        let mut state = state_with_enforcer();

        for id in [0, 1, 100, u64::MAX] {
            let request = Message::RbacCheck {
                request_id: id,
                subject: "role:superuser".to_string(),
                object: "resource:test".to_string(),
                action: "read".to_string(),
            };
            handle_message(&service, &mut state, request).unwrap();

            let response: Message = client.recv().unwrap();
            if let Message::RbacResponse { request_id, .. } = response {
                assert_eq!(request_id, id, "RBAC response must echo request_id={id}");
            } else {
                panic!("Expected RbacResponse for request_id={id}");
            }
        }
    }

    /// Verify that each RBAC check increments the requests_processed counter.
    #[test]
    fn test_rbac_check_increments_counter() {
        let (client, service) = IpcChannel::pair().unwrap();
        let mut state = state_with_enforcer();

        assert_eq!(state.requests_processed, 0);

        for i in 1..=5 {
            let request = Message::RbacCheck {
                request_id: i,
                subject: "role:superuser".to_string(),
                object: "resource:any".to_string(),
                action: "read".to_string(),
            };
            handle_message(&service, &mut state, request).unwrap();
            assert_eq!(state.requests_processed, i);

            let _ = client.recv().unwrap();
        }
    }

    // ==================== Structural Regression Tests ====================

    /// Non-regression: the historical `#[cfg(debug_assertions)]` allow-all
    /// fallback has been removed. `vauban-access` is now mandatory at
    /// runtime — if the enforcer is missing, every request is denied.
    ///
    /// The forbidden substrings are reconstructed at runtime so that the
    /// assertion strings never match themselves.
    #[test]
    fn test_rbac_fallback_has_been_removed_from_prod_source() {
        let source = prod_source();

        let forbidden_dbg_cfg = format!("#[{}(debug_assertions)]", "cfg");
        assert!(
            !source.contains(&forbidden_dbg_cfg),
            "vauban-access production code must not contain debug-gated RBAC fallbacks"
        );

        let forbidden_not_dbg_cfg = format!("#[{}(not(debug_assertions))]", "cfg");
        assert!(
            !source.contains(&forbidden_not_dbg_cfg),
            "vauban-access production code must not split RBAC behavior by build profile"
        );

        let forbidden_fallback_str = format!("RBAC {}", "fallback");
        assert!(
            !source.contains(&forbidden_fallback_str),
            "vauban-access production code must not reference the legacy RBAC fallback"
        );

        // Production code MUST contain at least one deny-by-default path.
        assert!(
            source.contains("allowed: false"),
            "vauban-access production code must keep at least one deny-by-default path"
        );
    }

    /// Verify that Casbin enforcer loading is present in the source.
    #[test]
    fn test_casbin_integration_structural() {
        let source = include_str!("main.rs");

        assert!(
            source.contains("Enforcer::new"),
            "vauban-access must create a Casbin Enforcer"
        );
        assert!(
            source.contains("VAUBAN_ACCESS_MODEL_PATH"),
            "vauban-access must read VAUBAN_ACCESS_MODEL_PATH"
        );
        assert!(
            source.contains("VAUBAN_ACCESS_POLICY_PATH"),
            "vauban-access must read VAUBAN_ACCESS_POLICY_PATH"
        );
        assert!(
            source.contains("enforcer.enforce"),
            "vauban-access must call enforcer.enforce()"
        );
    }

    // ==================== Structural Regression Tests ====================

    fn prod_source() -> &'static str {
        let full = include_str!("main.rs");
        if let Some(idx) = full.find("#[cfg(test)]") {
            &full[..idx]
        } else {
            full
        }
    }

    #[test]
    fn test_no_process_exit_in_production_code() {
        let source = prod_source();
        assert!(
            !source.contains("process::exit"),
            "service must not call process::exit() in production code"
        );
    }

    #[test]
    fn test_has_shutdown_requested_flag() {
        let source = prod_source();
        assert!(
            source.contains("shutdown_requested"),
            "ServiceState must have a shutdown_requested flag"
        );
    }

    #[test]
    fn test_main_loop_checks_shutdown_flag() {
        let source = prod_source();
        let main_loop_start = source.find("fn main_loop").expect("main_loop must exist");
        let main_loop_source = &source[main_loop_start..];
        assert!(
            main_loop_source.contains("shutdown_requested"),
            "main_loop must check shutdown_requested flag"
        );
    }

    #[test]
    fn test_handle_control_sets_shutdown_flag() {
        let source = prod_source();
        let handle_ctrl_start = source
            .find("fn handle_control")
            .expect("handle_control must exist");
        let handle_ctrl_source = &source[handle_ctrl_start..];
        assert!(
            handle_ctrl_source.contains("shutdown_requested = true"),
            "handle_control must set shutdown_requested = true on Shutdown"
        );
    }

    #[test]
    fn test_access_main_binds_all_topology_incoming_peers() {
        // POST-INCIDENT REGRESSION GUARD: vauban-supervisor's TOPOLOGY
        // declares 6 incoming edges to Service::Access -- web, auth,
        // proxy_ssh, proxy_rdp, proxy_iacs, proxy_mcp. vauban-access MUST bind every one of
        // them; if any peer is missed, that peer's writes pile up in
        // the kernel pipe buffer, callers timeout, and the symptom is
        // invisible from the access logs (no recv -> no log).
        //
        // The exact bug: only "WEB" used to be wired. proxy_ssh's
        // CheckAccessByUuid requests timed out at 5s and crashed the
        // proxy under supervisor's unresponsive-restart watchdog.
        // Found via security-audit finding #6 follow-up.
        //
        // Triple-defense (the grep alone is fragile):
        //   1. parse_topology_channel(<SUFFIX>) must appear,
        //   2. the channel must be assigned to a non-underscore binding
        //      so it isn't dropped immediately,
        //   3. peer_channels.push(("<lower>", ch)) must appear so the
        //      main_loop poll set actually watches its read_fd.
        let source = prod_source();
        for peer_suffix in [
            "WEB",
            "PROXY_SSH",
            "PROXY_RDP",
            "PROXY_IACS",
            "PROXY_MCP",
            "PROXY_DB",
            "AUTH",
        ] {
            let lower = peer_suffix.to_lowercase();
            let parse_needle = format!("parse_topology_channel(\"{}\")", peer_suffix);
            assert!(
                source.contains(&parse_needle),
                "vauban-access MUST call {} (TOPOLOGY incoming edge from {})",
                parse_needle,
                lower,
            );
            // Reject `let _xxx = parse_topology_channel(...)` patterns
            // (underscore-prefix bindings get dropped immediately, which
            // would silently re-introduce the bug).
            let drop_pattern = format!("let _{}_channel = parse_topology_channel", lower);
            assert!(
                !source.contains(&drop_pattern),
                "Channel for {} is parsed into an underscore-prefixed binding \
                 ({}) which Rust drops immediately. The pipe is closed before \
                 main_loop ever polls it. Use a normal binding instead.",
                lower,
                drop_pattern,
            );
            // The channel must be inserted into peer_channels with the
            // right name string so main_loop polls its read_fd.
            let push_needle = format!("peer_channels.push((\"{}\"", lower);
            assert!(
                source.contains(&push_needle),
                "Channel {} parsed but never inserted into peer_channels: \
                 main_loop will not poll its FD",
                lower
            );
        }
        // The constant that the boot-time check uses MUST stay aligned
        // with the actual peer count.
        assert!(
            source.contains("EXPECTED_PEER_COUNT: usize = 7"),
            "EXPECTED_PEER_COUNT must reflect the 7 TOPOLOGY incoming peers"
        );
        assert!(
            source.contains("anyhow::bail!") && source.contains("TOPOLOGY mismatch"),
            "vauban-access must bail! at boot when peer_count drifts from \
             EXPECTED_PEER_COUNT (asymmetric topology = silent timeouts)"
        );
    }

    #[test]
    fn test_access_main_remove_var_for_all_peers() {
        // Hygiene: every VAUBAN_<PEER>_IPC_* env var that we read MUST
        // be cleared before children spawn or sandbox closes -- otherwise
        // raw FDs leak into descendant address spaces (information
        // disclosure / sandbox bypass risk).
        let source = prod_source();
        for peer_suffix in [
            "WEB",
            "PROXY_SSH",
            "PROXY_RDP",
            "PROXY_IACS",
            "PROXY_MCP",
            "PROXY_DB",
            "AUTH",
        ] {
            for direction in ["READ", "WRITE"] {
                let needle = format!("remove_var(\"VAUBAN_{}_IPC_{}\")", peer_suffix, direction);
                assert!(
                    source.contains(&needle),
                    "vauban-access must remove env var VAUBAN_{}_IPC_{} \
                     after reading it (FD-leak hygiene)",
                    peer_suffix,
                    direction
                );
            }
        }
    }
}
