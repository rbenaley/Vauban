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

//! Vauban Audit Service
//!
//! Handles:
//! - WORM (Write Once Read Many) audit storage
//! - Session recording storage (fMP4 for RDP)
//! - Real-time alerts
//! - Audit log queries

// Retained temporarily for on-disk format regression tests while RDP media
// ownership moves to vauban-proxy-rdp. Production handlers no longer call it.
#[allow(dead_code)]
mod fmp4_writer;
#[allow(dead_code)]
mod recording_manager;
mod ssh_recording_manager;

use anyhow::{Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::SigningKey;
use recording_manager::RecordingManager;
use shared::ipc::{IpcChannel, poll_readable};
use shared::messages::{AuditEventType, ControlMessage, Message, Service, ServiceStats};
use shared::pipe_writer::{Hooks, PipeWriter, Rank};
use shared::recording_fd::{DEFAULT_BROKER_TIMEOUT, lease_write_fd, next_request_id, recv_fd_of};
use shared::sandbox as capsicum;
use ssh_recording_manager::{SshEndSessionResult, SshRecordingManager};
use std::collections::HashMap;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::io::{FromRawFd, IntoRawFd, RawFd};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::{debug, error, info, warn};
use vauban_audit::iacs_gzip_worker::{
    GzipCpuJob, GzipCpuOutcome, PendingGzipTracker, drain_wakeup, spawn_gzip_worker, wakeup_pipe,
};
use vauban_audit::iacs_recording_manager::{self, IacsRecordingManager};
use vauban_audit::mfa_hol_budget::SUPERVISOR_BROKER_TIMEOUT_SECS;
use vauban_audit::worm::{AuditRecord, GENESIS_HASH, WormLog};

/// Seal the chain (Ed25519) every N persisted records inside a segment.
const SEAL_THRESHOLD: u64 = 64;
/// Rotate to a fresh segment every M persisted records.
const ROTATION_THRESHOLD: u64 = 10_000;
/// Max time to wait for a supervisor broker reply (FD / unlink) while the
/// audit main loop is blocked. MUST stay below web's
/// `CRITICAL_ACK_TIMEOUT` (see [`vauban_audit::WEB_CRITICAL_ACK_TIMEOUT_SECS`]):
/// a wedged broker or version-skewed peer used to wait forever, HOL-blocking
/// WORM `AuditAck` and failing MFA closed with `audit ack timed out`.
const SUPERVISOR_BROKER_TIMEOUT: Duration = Duration::from_secs(SUPERVISOR_BROKER_TIMEOUT_SECS);

/// Service runtime state.
struct ServiceState {
    start_time: Instant,
    requests_processed: u64,
    requests_failed: u64,
    draining: bool,
    /// Flag set by ControlMessage::Shutdown to break the main loop
    /// and allow destructors to run.
    shutdown_requested: bool,

    // ===== WORM audit log (tamper-evident, append-only) =====
    /// Current append-only WORM segment (FD brokered by the supervisor).
    /// Opened at boot (mandatory). Lazy open in `handle_audit_event` remains
    /// as defense-in-depth if `worm` is somehow still `None`.
    worm: Option<WormLog>,
    /// Ed25519 signing key (seed unsealed from the vault at boot).
    /// Mandatory: boot fails if unseal does not succeed.
    signing_key: Option<SigningKey>,
    /// Events durably persisted to the WORM log (hash-chained).
    events_persisted: u64,
    /// Events that could NOT be persisted (broker/write failure) -> `AuditNack`.
    events_failed: u64,
    /// Monotonic base for unique segment file names within this process run.
    segment_counter: u64,
    /// Number of segment rotations performed so far this run.
    rotations: u64,
    /// When a segment asked for after a failed write was refused.
    segment_refused_at: Option<Instant>,
    /// Recordings just described, not said yet in the log or to web.
    sealed: std::collections::VecDeque<SealedRecording>,
    /// When the log refused one of them.
    seal_refused_at: Option<Instant>,
}

/// A recording whose `meta.json` was just written.
struct SealedRecording {
    session_id: String,
    protocol: String,
    files: Vec<shared::messages::SealedFile>,
    /// Its line is in the log.
    logged: bool,
    /// How many of its files web was told.
    told: usize,
}

/// `producer` of the lines this service writes for itself.
const SEALER: &str = "audit";

/// Recordings that may wait for the log. Past it the oldest is given up: its
/// digests are in its `meta.json`.
const SEALS_WAITING: usize = 10_000;

/// How long the log is left alone after it refused the line of a recording.
const SEAL_AGAIN_AFTER: Duration = Duration::from_secs(5);

/// Nobody waits for the answer to a line this service writes for itself.
struct NoReply;

impl Peer for NoReply {
    fn read_fd(&self) -> RawFd {
        -1
    }

    fn recv(&self) -> shared::ipc::Result<Message> {
        Err(shared::ipc::IpcError::ConnectionClosed)
    }

    fn answer(&self, _: &Message) -> Result<()> {
        Ok(())
    }
}

/// Keep what a `meta.json` just written says of its files, itself included.
fn note_sealed(
    state: &mut ServiceState,
    (session_id, protocol): (&str, &str),
    files: impl IntoIterator<Item = (String, String)>,
    meta_json: &str,
) {
    use shared::messages::SealedFile;
    let manifest = (
        shared::recording_seal::MANIFEST.to_string(),
        blake3::hash(meta_json.as_bytes()).to_hex().to_string(),
    );
    let files: Vec<SealedFile> = files
        .into_iter()
        .chain([manifest])
        .map(|(name, blake3)| SealedFile { name, blake3 })
        .collect();
    // From a proxy: a digest that is none would be refused by web, and a name
    // that is none is not written in the log.
    if !shared::recording_seal::are_well_formed(&files) {
        error!(session_id = ?session_id, files = files.len(), "recording not sealed: a file is not well described");
        state.requests_failed += 1;
        return;
    }
    if state.sealed.len() >= SEALS_WAITING
        && let Some(lost) = state.sealed.pop_front()
    {
        error!(session_id = %lost.session_id, "seal given up: too many wait for the log");
    }
    state.sealed.push_back(SealedRecording {
        session_id: session_id.to_string(),
        protocol: protocol.to_string(),
        files,
        logged: false,
        told: 0,
    });
}

/// Write the line of each recording that waits, then tell web: the log does not
/// wait for a web that reads nothing. A line the log refuses is tried again
/// later, and web is not told before.
fn say_sealed(
    supervisor_channel: &IpcChannel,
    fd_passing_socket: Option<RawFd>,
    web_channel: Option<&dyn Peer>,
    state: &mut ServiceState,
) {
    if state
        .seal_refused_at
        .is_some_and(|at| at.elapsed() < SEAL_AGAIN_AFTER)
    {
        return;
    }
    let mut again = false;
    for at in 0..state.sealed.len() {
        let Some(sealed) = state.sealed.get(at).filter(|s| !s.logged) else {
            continue;
        };
        let (session_id, details) = (sealed.session_id.clone(), seal_details(sealed));
        let before = state.events_persisted;
        let written = handle_audit_event(
            &NoReply,
            supervisor_channel,
            fd_passing_socket,
            state,
            now_millis(),
            AuditEventType::RecordingSealed,
            None,
            Some(session_id),
            None,
            details,
            SEALER,
        );
        if written.is_err() || state.events_persisted == before {
            again = true;
            break;
        }
        if let Some(sealed) = state.sealed.get_mut(at) {
            sealed.logged = true;
        }
    }
    while let Some(sealed) = state.sealed.front_mut().filter(|s| s.logged) {
        if !tell_web(web_channel, sealed) {
            again = true;
            break;
        }
        state.sealed.pop_front();
    }
    state.seal_refused_at = again.then(Instant::now);
}

/// Tell web the files of a recording it was not told yet. `false`: it does not
/// read, and the rest waits.
fn tell_web(web_channel: Option<&dyn Peer>, sealed: &mut SealedRecording) -> bool {
    let Some(web) = web_channel else {
        return true;
    };
    while sealed.told < sealed.files.len() {
        let next =
            (sealed.told + shared::recording_seal::FILES_PER_MESSAGE).min(sealed.files.len());
        let message = Message::RecordingSealed {
            session_id: sealed.session_id.clone(),
            protocol: sealed.protocol.clone(),
            files: sealed.files[sealed.told..next].to_vec(),
        };
        if web.answer(&message).is_err() {
            return false;
        }
        sealed.told = next;
    }
    true
}

/// The line of a recording: each digest when they are few, and always the
/// digest of their list, which binds them all.
fn seal_details(sealed: &SealedRecording) -> String {
    const LISTED: usize = 64;
    let mut list = blake3::Hasher::new();
    for file in &sealed.files {
        list.update(format!("{}\0{}\n", file.name, file.blake3).as_bytes());
    }
    let files: serde_json::Map<String, serde_json::Value> = sealed
        .files
        .iter()
        .take(LISTED)
        .map(|f| (f.name.clone(), f.blake3.clone().into()))
        .collect();
    serde_json::json!({
        "event": "recording_sealed",
        "protocol": sealed.protocol,
        "files": files,
        "count": sealed.files.len(),
        "list_blake3": list.finalize().to_hex().to_string(),
    })
    .to_string()
}

impl Default for ServiceState {
    fn default() -> Self {
        Self {
            start_time: Instant::now(),
            requests_processed: 0,
            requests_failed: 0,
            draining: false,
            shutdown_requested: false,
            worm: None,
            signing_key: None,
            events_persisted: 0,
            events_failed: 0,
            segment_counter: 0,
            rotations: 0,
            segment_refused_at: None,
            sealed: Default::default(),
            seal_refused_at: None,
        }
    }
}

/// Current Unix time in seconds (0 if the clock is before the epoch).
fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Civil (year, month) from a Unix timestamp, dependency-free
/// (Howard Hinnant's `civil_from_days`). Used to lay out WORM segments under
/// a `YYYY/MM/` subtree the supervisor broker validates.
fn epoch_to_year_month(secs: u64) -> (i64, u32) {
    let days = (secs / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32)
}

/// Build a WORM segment name (`YYYY/MM/audit-<n>.jsonl`) for the given rotation
/// index. `n` starts from the start of the service in milliseconds, so two runs
/// never share a name; the broker refuses one that exists anyway. The supervisor broker re-validates this shape (no `..`, fixed
/// subtree) before opening it append-only.
fn segment_name_for(state: &ServiceState, rotation_index: u64) -> String {
    let (y, m) = epoch_to_year_month(now_secs());
    let n = state.segment_counter.wrapping_add(rotation_index);
    format!("{y:04}/{m:02}/audit-{n}.jsonl")
}

fn main() -> ExitCode {
    // Offline admin subcommand: `vauban-audit verify <segment.jsonl>`.
    // Replays the hash chain and verifies every Ed25519 seal. Runs WITHOUT the
    // service tracing banner so its output is script-friendly.
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("verify") {
        return run_verify(&args[2..]);
    }

    tracing_subscriber::fmt()
        .with_writer(shared::log_line::SingleLine)
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive(tracing::Level::INFO.into()),
        )
        .init();

    info!("vauban-audit starting");

    match run_service() {
        Ok(()) => {
            info!("vauban-audit exiting normally");
            ExitCode::SUCCESS
        }
        Err(e) => {
            error!("vauban-audit error: {:#}", e);
            ExitCode::FAILURE
        }
    }
}

/// Offline integrity verification of a WORM segment file.
///
/// Exit code 0 = chain + seals valid against the pinned key; 2 = tamper/usage.
#[allow(clippy::print_stdout, clippy::print_stderr)]
fn run_verify(args: &[String]) -> ExitCode {
    let Some((pubkey_path, segment_paths)) = parse_verify_args(args) else {
        eprintln!("usage: vauban-audit verify --pubkey <signing_key.pub> <segment.jsonl>...");
        return ExitCode::from(2);
    };
    let pubkey_raw = match std::fs::read_to_string(pubkey_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("verify: cannot read pinned pubkey {pubkey_path}: {e}");
            return ExitCode::from(2);
        }
    };
    let expected = match vauban_audit::worm::parse_pinned_verifying_key(&pubkey_raw) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("verify: {e}");
            return ExitCode::from(2);
        }
    };
    let mut segments = Vec::with_capacity(segment_paths.len());
    for path in segment_paths {
        match std::fs::File::open(path) {
            Ok(f) => segments.push(std::io::BufReader::new(f)),
            Err(e) => {
                eprintln!("verify: cannot open {path}: {e}");
                return ExitCode::from(2);
            }
        }
    }
    match vauban_audit::worm::verify_chain(segments, &expected) {
        Ok(said) => {
            let report = said.report;
            println!(
                "OK: {} records ({} events, {} seals), head={}, next_seq={}",
                report.records,
                report.events,
                report.seals,
                hex::encode(report.head),
                report.next_seq
            );
            for (next_seq, head) in &said.ends {
                println!(
                    "WARNING: a run of the service ends at next_seq={next_seq}, head={}; \
                     nothing ties it to the next one, and its end may have been removed",
                    hex::encode(head)
                );
            }
            if said.abandoned > 0 {
                println!(
                    "NOTE: {} segment(s) end with a line that could not be written; \
                     its sender was told so",
                    said.abandoned
                );
            }
            if report.unsealed > 0 {
                println!(
                    "WARNING: {} event(s) after the last seal: no signature covers them, \
                     and later ones may have been removed",
                    report.unsealed
                );
            }
            ExitCode::SUCCESS
        }
        Err((n, e)) => {
            let path = segment_paths.get(n).or(segment_paths.last());
            eprintln!("TAMPER/INVALID: {}: {e}", path.map_or("", String::as_str));
            if n == 0
                && matches!(
                    e,
                    vauban_audit::worm::VerifyError::SequenceGap {
                        line: 1,
                        expected: 0,
                        ..
                    }
                )
            {
                eprintln!(
                    "verify: this segment continues another one: name the earlier ones first"
                );
            }
            ExitCode::from(2)
        }
    }
}

/// `verify --pubkey <file> <segment.jsonl>...`: the segments in the order
/// they were written.
fn parse_verify_args(args: &[String]) -> Option<(&str, &[String])> {
    match args {
        [flag, pubkey, segments @ ..] if flag == "--pubkey" && !segments.is_empty() => {
            Some((pubkey, segments))
        }
        _ => None,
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

    let recording_enabled: bool = std::env::var("VAUBAN_RECORDING_ENABLED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(false);

    // Interval (ms) between periodic `fdatasync` sweeps of the active SSH/RDP
    // recordings. 0 disables the sweep entirely (legacy behaviour, instant
    // rollback knob). Default 1000 ms => at most ~1 s of media lost on a
    // power loss / kernel panic.
    let recording_fsync_interval_ms: u64 = std::env::var("VAUBAN_RECORDING_FSYNC_INTERVAL_MS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1000);

    let fd_passing_socket: Option<RawFd> = std::env::var("VAUBAN_FD_PASSING_SOCKET")
        .ok()
        .and_then(|s| s.parse().ok());

    let proxy_rdp_fds: Option<(RawFd, RawFd)> = if recording_enabled {
        let r: Option<RawFd> = std::env::var("VAUBAN_PROXY_RDP_IPC_READ")
            .ok()
            .and_then(|s| s.parse().ok());
        let w: Option<RawFd> = std::env::var("VAUBAN_PROXY_RDP_IPC_WRITE")
            .ok()
            .and_then(|s| s.parse().ok());
        match (r, w) {
            (Some(r), Some(w)) => {
                info!("Proxy-RDP IPC channel available for recording");
                Some((r, w))
            }
            _ => {
                debug!("VAUBAN_PROXY_RDP_IPC_READ/WRITE not set (RDP recording disabled)");
                None
            }
        }
    } else {
        None
    };

    let proxy_ssh_fds: Option<(RawFd, RawFd)> = if recording_enabled {
        let r: Option<RawFd> = std::env::var("VAUBAN_PROXY_SSH_IPC_READ")
            .ok()
            .and_then(|s| s.parse().ok());
        let w: Option<RawFd> = std::env::var("VAUBAN_PROXY_SSH_IPC_WRITE")
            .ok()
            .and_then(|s| s.parse().ok());
        match (r, w) {
            (Some(r), Some(w)) => {
                info!("Proxy-SSH IPC channel available for recording");
                Some((r, w))
            }
            _ => {
                debug!("VAUBAN_PROXY_SSH_IPC_READ/WRITE not set (SSH recording disabled)");
                None
            }
        }
    } else {
        None
    };

    let proxy_mcp_fds: Option<(RawFd, RawFd)> = if recording_enabled {
        let r: Option<RawFd> = std::env::var("VAUBAN_PROXY_MCP_IPC_READ")
            .ok()
            .and_then(|s| s.parse().ok());
        let w: Option<RawFd> = std::env::var("VAUBAN_PROXY_MCP_IPC_WRITE")
            .ok()
            .and_then(|s| s.parse().ok());
        match (r, w) {
            (Some(r), Some(w)) => {
                info!("Proxy-MCP IPC channel available for WORM events");
                Some((r, w))
            }
            _ => {
                debug!("VAUBAN_PROXY_MCP_IPC_READ/WRITE not set (MCP WORM events disabled)");
                None
            }
        }
    } else {
        None
    };

    // The SQL proxy sends WORM events here. Its journal bytes go to a
    // file the supervisor leases, not through this pipe.
    let proxy_db_fds: Option<(RawFd, RawFd)> = if recording_enabled {
        let r: Option<RawFd> = std::env::var("VAUBAN_PROXY_DB_IPC_READ")
            .ok()
            .and_then(|s| s.parse().ok());
        let w: Option<RawFd> = std::env::var("VAUBAN_PROXY_DB_IPC_WRITE")
            .ok()
            .and_then(|s| s.parse().ok());
        match (r, w) {
            (Some(r), Some(w)) => {
                info!("Proxy-DB IPC channel available for WORM events");
                Some((r, w))
            }
            _ => {
                debug!("VAUBAN_PROXY_DB_IPC_READ/WRITE not set (SQL WORM events disabled)");
                None
            }
        }
    } else {
        None
    };

    let proxy_iacs_fds: Option<(RawFd, RawFd)> = if recording_enabled {
        let r: Option<RawFd> = std::env::var("VAUBAN_PROXY_IACS_IPC_READ")
            .ok()
            .and_then(|s| s.parse().ok());
        let w: Option<RawFd> = std::env::var("VAUBAN_PROXY_IACS_IPC_WRITE")
            .ok()
            .and_then(|s| s.parse().ok());
        match (r, w) {
            (Some(r), Some(w)) => {
                info!("Proxy-IACS IPC channel available for recording");
                Some((r, w))
            }
            _ => {
                debug!("VAUBAN_PROXY_IACS_IPC_READ/WRITE not set (IACS recording disabled)");
                None
            }
        }
    } else {
        None
    };

    // Web -> Audit pipe: the source of the broad AuditEvent stream (always
    // present, independent of recording). On the audit side the supervisor
    // labels this edge VAUBAN_WEB_IPC_*.
    let web_fds: Option<(RawFd, RawFd)> = {
        let r: Option<RawFd> = std::env::var("VAUBAN_WEB_IPC_READ")
            .ok()
            .and_then(|s| s.parse().ok());
        let w: Option<RawFd> = std::env::var("VAUBAN_WEB_IPC_WRITE")
            .ok()
            .and_then(|s| s.parse().ok());
        match (r, w) {
            (Some(r), Some(w)) => {
                info!("Web IPC channel available for audit events");
                Some((r, w))
            }
            _ => {
                debug!("VAUBAN_WEB_IPC_READ/WRITE not set (no web audit producer)");
                None
            }
        }
    };

    // Audit -> Vault pipe: used ONCE at boot to unseal the Ed25519 signing-key
    // seed (VaultDecrypt{domain=audit}).
    let vault_fds: Option<(RawFd, RawFd)> = {
        let r: Option<RawFd> = std::env::var("VAUBAN_VAULT_IPC_READ")
            .ok()
            .and_then(|s| s.parse().ok());
        let w: Option<RawFd> = std::env::var("VAUBAN_VAULT_IPC_WRITE")
            .ok()
            .and_then(|s| s.parse().ok());
        match (r, w) {
            (Some(r), Some(w)) => Some((r, w)),
            _ => None,
        }
    };

    // Sealed Ed25519 signing-key seed (ciphertext `v1:...`), provisioned by
    // the supervisor. Unseal is mandatory at boot (PAM bastion posture).
    let sealed_signing_key: Option<String> = std::env::var("VAUBAN_AUDIT_SIGNING_KEY_SEALED").ok();

    // SAFETY: We are the only thread at this point, no concurrent access.
    unsafe {
        std::env::remove_var("VAUBAN_IPC_READ");
        std::env::remove_var("VAUBAN_IPC_WRITE");
        std::env::remove_var("VAUBAN_RECORDING_ENABLED");
        std::env::remove_var("VAUBAN_RECORDING_FSYNC_INTERVAL_MS");
        std::env::remove_var("VAUBAN_FD_PASSING_SOCKET");
        std::env::remove_var("VAUBAN_PROXY_RDP_IPC_READ");
        std::env::remove_var("VAUBAN_PROXY_RDP_IPC_WRITE");
        std::env::remove_var("VAUBAN_PROXY_SSH_IPC_READ");
        std::env::remove_var("VAUBAN_PROXY_SSH_IPC_WRITE");
        std::env::remove_var("VAUBAN_PROXY_IACS_IPC_READ");
        std::env::remove_var("VAUBAN_PROXY_IACS_IPC_WRITE");
        std::env::remove_var("VAUBAN_PROXY_MCP_IPC_READ");
        std::env::remove_var("VAUBAN_PROXY_MCP_IPC_WRITE");
        std::env::remove_var("VAUBAN_PROXY_DB_IPC_READ");
        std::env::remove_var("VAUBAN_PROXY_DB_IPC_WRITE");
        std::env::remove_var("VAUBAN_WEB_IPC_READ");
        std::env::remove_var("VAUBAN_WEB_IPC_WRITE");
        std::env::remove_var("VAUBAN_VAULT_IPC_READ");
        std::env::remove_var("VAUBAN_VAULT_IPC_WRITE");
        std::env::remove_var("VAUBAN_AUDIT_SIGNING_KEY_SEALED");
    }

    let channel = unsafe { IpcChannel::from_raw_fds(ipc_read_fd, ipc_write_fd) };

    let proxy_rdp_channel = proxy_rdp_fds.map(|(r, w)| unsafe { IpcChannel::from_raw_fds(r, w) });
    let proxy_ssh_channel = proxy_ssh_fds.map(|(r, w)| unsafe { IpcChannel::from_raw_fds(r, w) });
    let proxy_iacs_channel = proxy_iacs_fds.map(|(r, w)| unsafe { IpcChannel::from_raw_fds(r, w) });
    let proxy_mcp_channel = proxy_mcp_fds.map(|(r, w)| unsafe { IpcChannel::from_raw_fds(r, w) });
    let proxy_db_channel = proxy_db_fds.map(|(r, w)| unsafe { IpcChannel::from_raw_fds(r, w) });
    let web_channel = web_fds.map(|(r, w)| unsafe { IpcChannel::from_raw_fds(r, w) });
    let vault_channel = vault_fds.map(|(r, w)| unsafe { IpcChannel::from_raw_fds(r, w) });

    // Every service that sends events has a writer of its own for the
    // answers: one that does not read them stops nobody else.
    let proxy_rdp_channel = Producer::of("audit-to-rdp", proxy_rdp_channel)?;
    let proxy_ssh_channel = Producer::of("audit-to-ssh", proxy_ssh_channel)?;
    let proxy_iacs_channel = Producer::of("audit-to-iacs", proxy_iacs_channel)?;
    let proxy_mcp_channel = Producer::of("audit-to-mcp", proxy_mcp_channel)?;
    let proxy_db_channel = Producer::of("audit-to-db", proxy_db_channel)?;
    let web_channel = Producer::of("audit-to-web", web_channel)?;

    info!("Resources opened, preparing to enter sandbox");

    let mut ipc_fds = vec![ipc_read_fd, ipc_write_fd];
    if let Some((r, w)) = proxy_rdp_fds {
        ipc_fds.push(r);
        ipc_fds.push(w);
    }
    if let Some((r, w)) = proxy_ssh_fds {
        ipc_fds.push(r);
        ipc_fds.push(w);
    }
    if let Some((r, w)) = proxy_iacs_fds {
        ipc_fds.push(r);
        ipc_fds.push(w);
    }
    if let Some((r, w)) = proxy_mcp_fds {
        ipc_fds.push(r);
        ipc_fds.push(w);
    }
    if let Some((r, w)) = proxy_db_fds {
        ipc_fds.push(r);
        ipc_fds.push(w);
    }
    if let Some((r, w)) = web_fds {
        ipc_fds.push(r);
        ipc_fds.push(w);
    }
    if let Some((r, w)) = vault_fds {
        ipc_fds.push(r);
        ipc_fds.push(w);
    }
    // The fd_passing socket only ever receives fds via SCM_RIGHTS (recvmsg):
    // declare it as a dedicated fd-receiver so Capsicum narrows it to
    // fd_receiver_socket rights (no write) and OpenBSD gets the `recvfd`
    // pledge promise. It MUST NOT also appear in `ipc_fds` (one fd, one kind).
    let fd_receiver_fds: Option<Vec<RawFd>> = fd_passing_socket.map(|fd| vec![fd]);

    let sealed =
        capsicum::setup_service_sandbox_extended(&ipc_fds, None, fd_receiver_fds.as_deref())
            .context("Failed to setup sandbox")?;

    if recording_enabled {
        capsicum::log_main_loop_start(
            &sealed,
            &format!(
                "starting main loop with recording enabled (fd_passing = {})",
                fd_passing_socket.is_some()
            ),
        );
    } else {
        capsicum::log_main_loop_start(&sealed, "starting main loop");
    }

    let mut state = ServiceState {
        segment_counter: now_millis(),
        ..ServiceState::default()
    };

    // Unseal the Ed25519 signing-key seed from the vault. Fail-closed: a
    // bastion/PAM must not run without a sealed, verifiable WORM chain.
    let Some(key) = unseal_signing_key(vault_channel.as_ref(), sealed_signing_key.as_deref())
    else {
        return Err(anyhow::anyhow!(
            "audit signing key could not be unsealed; refusing to start without Ed25519 WORM seals"
        ));
    };
    info!(
        verifying_key_hex = %hex::encode(key.verifying_key().to_bytes()),
        "Audit signing key unsealed; WORM segments will be Ed25519-sealed"
    );
    state.signing_key = Some(key);

    // Eager WORM open: first fail-closed MFA critical must not pay the
    // supervisor broker wait on the Ack path. Fail-closed if open fails.
    open_initial_worm_segment(&channel, fd_passing_socket, &mut state).context(
        "initial WORM segment could not be opened; refusing to start without durable audit log",
    )?;
    info!("WORM segment opened at boot");

    let mut recording_mgr = if recording_enabled {
        Some(RecordingManager::new())
    } else {
        None
    };

    let mut ssh_recording_mgr = if recording_enabled {
        Some(SshRecordingManager::new())
    } else {
        None
    };

    let mut iacs_recording_mgr = if recording_enabled {
        Some(IacsRecordingManager::new())
    } else {
        None
    };

    main_loop(
        MainLoopContext {
            channel: &channel,
            proxy_rdp_channel: proxy_rdp_channel.as_ref().map(|p| p as &dyn Peer),
            proxy_ssh_channel: proxy_ssh_channel.as_ref().map(|p| p as &dyn Peer),
            proxy_iacs_channel: proxy_iacs_channel.as_ref().map(|p| p as &dyn Peer),
            proxy_mcp_channel: proxy_mcp_channel.as_ref().map(|p| p as &dyn Peer),
            proxy_db_channel: proxy_db_channel.as_ref().map(|p| p as &dyn Peer),
            web_channel: web_channel.as_ref().map(|p| p as &dyn Peer),
            state: &mut state,
            recording_mgr: &mut recording_mgr,
            ssh_recording_mgr: &mut ssh_recording_mgr,
            iacs_recording_mgr: &mut iacs_recording_mgr,
            fd_passing_socket,
            recording_fsync_interval_ms,
        },
        sealed,
    )
}

/// A service that sends events and recordings here, and reads the answers.
trait Peer {
    fn read_fd(&self) -> RawFd;
    fn recv(&self) -> shared::ipc::Result<Message>;
    /// Never waits for the peer: what it does not read is given up, and its
    /// own wait then ends without an answer.
    fn answer(&self, msg: &Message) -> Result<()>;
    /// Let the last answers go, for a while, before the service ends.
    fn finish(&self) {}
}

/// The supervisor's own channel: it reads at all times, and the service ends
/// with it.
impl Peer for IpcChannel {
    fn read_fd(&self) -> RawFd {
        IpcChannel::read_fd(self)
    }

    fn recv(&self) -> shared::ipc::Result<Message> {
        IpcChannel::recv(self)
    }

    fn answer(&self, msg: &Message) -> Result<()> {
        Ok(self.send(msg)?)
    }
}

/// Most bytes of answers that wait for one service.
const ANSWERS_WAITING: usize = 1 << 20;

struct Producer {
    channel: std::sync::Arc<IpcChannel>,
    answers: PipeWriter,
}

impl Producer {
    fn of(name: &str, channel: Option<IpcChannel>) -> Result<Option<Self>> {
        let Some(channel) = channel else {
            return Ok(None);
        };
        let channel = std::sync::Arc::new(channel);
        let hooks = Hooks {
            wanted: Box::new(|_| true),
            oversize: Box::new(|_| {}),
        };
        let (answers, started) = PipeWriter::start(
            name,
            std::sync::Arc::clone(&channel),
            ANSWERS_WAITING,
            hooks,
        );
        started.with_context(|| format!("thread {name}"))?;
        Ok(Some(Self { channel, answers }))
    }
}

impl Peer for Producer {
    fn read_fd(&self) -> RawFd {
        self.channel.read_fd()
    }

    fn recv(&self) -> shared::ipc::Result<Message> {
        self.channel.recv()
    }

    fn answer(&self, msg: &Message) -> Result<()> {
        self.answers
            .push(Rank::Ordinary, vec![msg.clone()])
            .context("answer not sent")
    }

    fn finish(&self) {
        if !self.answers.flush(Duration::from_millis(500)) {
            warn!("audit: a service ended without reading its last answers");
        }
    }
}

struct MainLoopContext<'a> {
    channel: &'a IpcChannel,
    proxy_rdp_channel: Option<&'a dyn Peer>,
    proxy_ssh_channel: Option<&'a dyn Peer>,
    proxy_iacs_channel: Option<&'a dyn Peer>,
    proxy_mcp_channel: Option<&'a dyn Peer>,
    proxy_db_channel: Option<&'a dyn Peer>,
    web_channel: Option<&'a dyn Peer>,
    state: &'a mut ServiceState,
    recording_mgr: &'a mut Option<RecordingManager>,
    ssh_recording_mgr: &'a mut Option<SshRecordingManager>,
    iacs_recording_mgr: &'a mut Option<IacsRecordingManager>,
    fd_passing_socket: Option<RawFd>,
    /// Period (ms) between `fdatasync` sweeps; 0 disables the sweep.
    recording_fsync_interval_ms: u64,
}

/// Off-thread IACS gzip orchestration (main owns supervisor IPC).
struct IacsGzipRuntime {
    job_tx: Sender<GzipCpuJob>,
    outcome_rx: Receiver<GzipCpuOutcome>,
    /// Read end of the wakeup pipe (polled by main_loop).
    wake_read: OwnedFd,
    pending: PendingGzipTracker,
    /// SessionEnd deferred until pending gzip for that session hits 0.
    deferred_session_ends: HashMap<String, String>,
}

impl IacsGzipRuntime {
    fn try_start() -> Result<Self> {
        let (wake_read, wake_write) = wakeup_pipe().context("IACS gzip wakeup pipe")?;
        let (job_tx, job_rx) = mpsc::channel();
        let (outcome_tx, outcome_rx) = mpsc::channel();
        let _handle =
            spawn_gzip_worker(job_rx, outcome_tx, wake_write).context("spawn IACS gzip worker")?;
        // Detach: worker outlives main_loop only until process exit.
        std::mem::forget(_handle);
        Ok(Self {
            job_tx,
            outcome_rx,
            wake_read,
            pending: PendingGzipTracker::new(),
            deferred_session_ends: HashMap::new(),
        })
    }

    fn wake_read_fd(&self) -> RawFd {
        self.wake_read.as_raw_fd()
    }
}

fn main_loop(ctx: MainLoopContext<'_>, _sealed: capsicum::Entered) -> Result<()> {
    let MainLoopContext {
        channel,
        proxy_rdp_channel,
        proxy_ssh_channel,
        proxy_iacs_channel,
        proxy_mcp_channel,
        proxy_db_channel,
        web_channel,
        state,
        recording_mgr,
        ssh_recording_mgr,
        iacs_recording_mgr,
        fd_passing_socket,
        recording_fsync_interval_ms,
    } = ctx;
    let mut poll_fds: Vec<RawFd> = vec![channel.read_fd()];

    // Wake at least every `fsync` interval so the periodic durability sweep
    // runs even when no IPC traffic arrives (capped at 1 s, the legacy value).
    let poll_timeout_ms: i32 = if recording_fsync_interval_ms == 0 {
        1000
    } else {
        recording_fsync_interval_ms.min(1000) as i32
    };
    let mut last_sync_sweep = Instant::now();

    let rdp_poll_idx = if let Some(rdp_ch) = proxy_rdp_channel {
        poll_fds.push(rdp_ch.read_fd());
        Some(poll_fds.len() - 1)
    } else {
        None
    };

    let ssh_poll_idx = if let Some(ssh_ch) = proxy_ssh_channel {
        poll_fds.push(ssh_ch.read_fd());
        Some(poll_fds.len() - 1)
    } else {
        None
    };

    let iacs_poll_idx = if let Some(iacs_ch) = proxy_iacs_channel {
        poll_fds.push(iacs_ch.read_fd());
        Some(poll_fds.len() - 1)
    } else {
        None
    };

    let mcp_poll_idx = if let Some(mcp_ch) = proxy_mcp_channel {
        poll_fds.push(mcp_ch.read_fd());
        Some(poll_fds.len() - 1)
    } else {
        None
    };

    let db_poll_idx = if let Some(db_ch) = proxy_db_channel {
        poll_fds.push(db_ch.read_fd());
        Some(poll_fds.len() - 1)
    } else {
        None
    };

    let web_poll_idx = if let Some(web_ch) = web_channel {
        poll_fds.push(web_ch.read_fd());
        Some(poll_fds.len() - 1)
    } else {
        None
    };

    // Off-thread IACS gzip: only when the IACS recording path is live.
    let mut gzip_runtime = if proxy_iacs_channel.is_some() && iacs_recording_mgr.is_some() {
        match IacsGzipRuntime::try_start() {
            Ok(rt) => {
                info!("IACS gzip worker started (CPU off main poll loop)");
                Some(rt)
            }
            Err(e) => {
                error!(error = %e, "Failed to start IACS gzip worker; IACS ChannelEnd will fail");
                None
            }
        }
    } else {
        None
    };

    let gzip_wake_idx = if let Some(rt) = gzip_runtime.as_ref() {
        poll_fds.push(rt.wake_read_fd());
        Some(poll_fds.len() - 1)
    } else {
        None
    };

    loop {
        // Check shutdown flag before blocking on poll.
        if state.shutdown_requested {
            info!("Shutdown flag set, exiting main loop to run destructors");
            // Final durability sweep: flush + fdatasync any session that still
            // has buffered bytes so a clean shutdown never loses recording tail.
            run_fsync_sweep(recording_mgr, ssh_recording_mgr);
            close_log(web_channel, channel, fd_passing_socket, state);
            return Ok(());
        }

        let ready = poll_readable(&poll_fds, poll_timeout_ms)?;

        // Periodic durability sweep. Runs before the `ready.is_empty()`
        // early-continue so an idle service (poll timed out, no IPC traffic)
        // still flushes + fdatasyncs sessions that received data just before
        // going quiet. Time-gated, so it is a cheap no-op most iterations.
        if recording_fsync_interval_ms > 0
            && last_sync_sweep.elapsed() >= Duration::from_millis(recording_fsync_interval_ms)
        {
            run_fsync_sweep(recording_mgr, ssh_recording_mgr);
            last_sync_sweep = Instant::now();
        }

        // Priority drain: WORM / fail-closed producers (MFA, auth) must not
        // wait behind a long IACS gzip or a stuck recording FD broker wait.
        // Runs even when `ready` is empty so a web event that arrived during
        // the previous handler still gets a chance before the next poll.
        if !drain_web_audit_channel(web_channel, channel, fd_passing_socket, state)
            && let Some(idx) = web_poll_idx
        {
            poll_fds[idx] = -1;
        }

        say_sealed(channel, fd_passing_socket, web_channel, state);

        // Apply off-thread gzip completions (unlink + finalize + deferred SessionEnd).
        if let Some(idx) = gzip_wake_idx
            && (ready.contains(&idx)
                || gzip_runtime
                    .as_ref()
                    .is_some_and(|r| r.pending.total_pending() > 0))
            && let Some(rt) = gzip_runtime.as_mut()
        {
            drain_gzip_completions(
                rt,
                channel,
                fd_passing_socket,
                iacs_recording_mgr,
                web_channel,
                state,
            );
        }

        if ready.is_empty() {
            continue;
        }

        // Index 0 is always the supervisor channel
        if ready.contains(&0) {
            match channel.recv() {
                Ok(msg) => {
                    if let Err(e) = handle_message(
                        channel,
                        state,
                        recording_mgr,
                        ssh_recording_mgr,
                        fd_passing_socket,
                        msg,
                    ) {
                        warn!("Error handling message: {}", e);
                        state.requests_failed += 1;
                    }
                }
                Err(shared::ipc::IpcError::ConnectionClosed) => {
                    info!("IPC connection closed, exiting");
                    run_fsync_sweep(recording_mgr, ssh_recording_mgr);
                    close_log(web_channel, channel, fd_passing_socket, state);
                    return Ok(());
                }
                Err(e) => {
                    error!("IPC receive error: {}", e);
                    state.requests_failed += 1;
                }
            }
        }

        // Proxy-RDP channel (if present)
        if let Some(idx) = rdp_poll_idx
            && ready.contains(&idx)
        {
            // SAFETY: rdp_poll_idx is only Some when proxy_rdp_channel is Some
            #[allow(clippy::unwrap_used)]
            let rdp_ch = proxy_rdp_channel.unwrap();
            match rdp_ch.recv() {
                Ok(msg) => {
                    let result = if matches!(msg, Message::AuditEvent { .. }) {
                        route_audit_event(
                            rdp_ch,
                            channel,
                            fd_passing_socket,
                            state,
                            msg,
                            "proxy_rdp",
                        )
                    } else {
                        handle_recording_message(
                            state,
                            recording_mgr,
                            channel,
                            fd_passing_socket,
                            msg,
                        )
                    };
                    if let Err(e) = result {
                        warn!("Error handling recording message: {}", e);
                        state.requests_failed += 1;
                    }
                }
                Err(shared::ipc::IpcError::ConnectionClosed) => {
                    info!("Proxy-RDP IPC connection closed");
                    // Asked again, a closed pipe is always ready.
                    poll_fds[idx] = -1;
                }
                Err(e) => {
                    debug!(error = %e, "Proxy-RDP IPC receive error");
                }
            }
        }

        // Proxy-SSH channel (if present)
        if let Some(idx) = ssh_poll_idx
            && ready.contains(&idx)
        {
            // SAFETY: ssh_poll_idx is only Some when proxy_ssh_channel is Some
            #[allow(clippy::unwrap_used)]
            let ssh_ch = proxy_ssh_channel.unwrap();
            match ssh_ch.recv() {
                Ok(msg) => {
                    let result = if matches!(msg, Message::AuditEvent { .. }) {
                        route_audit_event(
                            ssh_ch,
                            channel,
                            fd_passing_socket,
                            state,
                            msg,
                            "proxy_ssh",
                        )
                    } else {
                        handle_ssh_recording_message(
                            state,
                            ssh_recording_mgr,
                            channel,
                            fd_passing_socket,
                            msg,
                        )
                    };
                    if let Err(e) = result {
                        warn!("Error handling SSH recording message: {}", e);
                        state.requests_failed += 1;
                    }
                }
                Err(shared::ipc::IpcError::ConnectionClosed) => {
                    info!("Proxy-SSH IPC connection closed");
                    // Asked again, a closed pipe is always ready.
                    poll_fds[idx] = -1;
                }
                Err(e) => {
                    debug!(error = %e, "Proxy-SSH IPC receive error");
                }
            }
        }

        // Proxy-IACS channel (if present)
        if let Some(idx) = iacs_poll_idx
            && ready.contains(&idx)
        {
            #[allow(clippy::unwrap_used)]
            let iacs_ch = proxy_iacs_channel.unwrap();
            match iacs_ch.recv() {
                Ok(msg) => {
                    let result = if matches!(msg, Message::AuditEvent { .. }) {
                        route_audit_event(
                            iacs_ch,
                            channel,
                            fd_passing_socket,
                            state,
                            msg,
                            "proxy_iacs",
                        )
                    } else {
                        handle_iacs_recording_message(
                            IacsRecordingHandlerCtx {
                                state,
                                iacs_recording_mgr,
                                supervisor_channel: channel,
                                proxy_iacs_channel: iacs_ch,
                                fd_passing_socket,
                                web_channel,
                                gzip_runtime: gzip_runtime.as_mut(),
                            },
                            msg,
                        )
                    };
                    if let Err(e) = result {
                        warn!("Error handling IACS recording message: {}", e);
                        state.requests_failed += 1;
                    }
                }
                Err(shared::ipc::IpcError::ConnectionClosed) => {
                    info!("Proxy-IACS IPC connection closed");
                    // Asked again, a closed pipe is always ready.
                    poll_fds[idx] = -1;
                }
                Err(e) => {
                    debug!(error = %e, "Proxy-IACS IPC receive error");
                }
            }
        }

        // Proxy-MCP channel: WORM AuditEvent only. JSONL bytes stay on the
        // supervisor recording-lease socket, not on this pipe.
        if let Some(idx) = mcp_poll_idx
            && ready.contains(&idx)
        {
            #[allow(clippy::unwrap_used)]
            let mcp_ch = proxy_mcp_channel.unwrap();
            match mcp_ch.recv() {
                Ok(msg) => {
                    let result = if matches!(msg, Message::AuditEvent { .. }) {
                        route_audit_event(
                            mcp_ch,
                            channel,
                            fd_passing_socket,
                            state,
                            msg,
                            "proxy_mcp",
                        )
                    } else {
                        warn!("unexpected message on Proxy-MCP audit channel");
                        state.requests_failed += 1;
                        Ok(())
                    };
                    if let Err(e) = result {
                        warn!(error = %e, "Error handling MCP audit event");
                        state.requests_failed += 1;
                    }
                }
                Err(shared::ipc::IpcError::ConnectionClosed) => {
                    info!("Proxy-MCP IPC connection closed");
                    // Asked again, a closed pipe is always ready.
                    poll_fds[idx] = -1;
                }
                Err(e) => {
                    debug!(error = %e, "Proxy-MCP IPC receive error");
                }
            }
        }

        // Proxy-DB channel: WORM AuditEvent, and the seal of a SQL
        // journal. The producer label is the channel's, never a field
        // of the event.
        if let Some(idx) = db_poll_idx
            && ready.contains(&idx)
        {
            #[allow(clippy::unwrap_used)]
            let db_ch = proxy_db_channel.unwrap();
            match db_ch.recv() {
                Ok(msg) => {
                    let result = if matches!(msg, Message::AuditEvent { .. }) {
                        route_audit_event(db_ch, channel, fd_passing_socket, state, msg, "proxy_db")
                    } else if matches!(msg, Message::DbRecordingEnd { .. }) {
                        handle_db_recording_end(channel, fd_passing_socket, state, msg);
                        Ok(())
                    } else {
                        warn!("unexpected message on Proxy-DB audit channel");
                        state.requests_failed += 1;
                        Ok(())
                    };
                    if let Err(e) = result {
                        warn!(error = %e, "Error handling SQL audit event");
                        state.requests_failed += 1;
                    }
                }
                Err(shared::ipc::IpcError::ConnectionClosed) => {
                    info!("Proxy-DB IPC connection closed");
                    // Asked again, a closed pipe is always ready.
                    poll_fds[idx] = -1;
                }
                Err(e) => {
                    debug!(error = %e, "Proxy-DB IPC receive error");
                }
            }
        }

        // Web AuditEvents are drained at the top of every iteration via
        // `drain_web_audit_channel` (priority over recording/IACS work).
        // `web_poll_idx` remains in `poll_fds` so traffic wakes `poll`.
        let _ = web_poll_idx;
    }
}

/// Drain every pending `AuditEvent` on the web→audit pipe.
///
/// Invoked at the start of each main-loop iteration so fail-closed
/// producers (MFA `emit_critical`, auth escalation) are not stuck behind
/// IACS gzip / recording FD broker work on the same thread. `false`: web
/// closed its pipe.
fn drain_web_audit_channel(
    web_channel: Option<&dyn Peer>,
    supervisor_channel: &IpcChannel,
    fd_passing_socket: Option<RawFd>,
    state: &mut ServiceState,
) -> bool {
    let Some(web_ch) = web_channel else {
        return true;
    };
    // Bounded: a web that never stops sending does not hold the recordings.
    for _ in 0..WEB_EVENTS_PER_PASS {
        match poll_readable(&[web_ch.read_fd()], 0) {
            Ok(ready) if !ready.is_empty() => {}
            _ => break,
        }
        match web_ch.recv() {
            Ok(msg) => {
                if let Err(e) = route_audit_event(
                    web_ch,
                    supervisor_channel,
                    fd_passing_socket,
                    state,
                    msg,
                    "web",
                ) {
                    warn!("Error handling web audit message: {e}");
                    state.requests_failed += 1;
                }
            }
            Err(shared::ipc::IpcError::ConnectionClosed) => {
                info!("Web IPC connection closed");
                return false;
            }
            Err(e) => {
                debug!(error = %e, "Web IPC receive error");
                break;
            }
        }
    }
    true
}

/// Write what vauban-web sent and nobody read yet, then seal: the last line
/// of a log that ends well is a signature, whichever way the loop ends.
fn close_log(
    web_channel: Option<&dyn Peer>,
    supervisor_channel: &IpcChannel,
    fd_passing_socket: Option<RawFd>,
    state: &mut ServiceState,
) {
    drain_web_audit_channel(web_channel, supervisor_channel, fd_passing_socket, state);
    // Now or never.
    state.seal_refused_at = None;
    say_sealed(supervisor_channel, fd_passing_socket, web_channel, state);
    seal_now(state, "exit");
    if let Some(web) = web_channel {
        web.finish();
    }
}

/// Flush + `fdatasync` every dirty SSH/RDP recording session (best-effort).
///
/// Aggregates both managers' [`SyncStats`] and emits one debug line per sweep
/// when anything was synced or errored. IACS is intentionally untouched: it
/// already runs its own per-batch `fdatasync` with backpressure.
fn run_fsync_sweep(
    recording_mgr: &mut Option<RecordingManager>,
    ssh_recording_mgr: &mut Option<SshRecordingManager>,
) {
    let mut stats = recording_manager::SyncStats::default();
    if let Some(mgr) = recording_mgr.as_mut() {
        stats.merge(mgr.sync_dirty());
    }
    if let Some(mgr) = ssh_recording_mgr.as_mut() {
        stats.merge(mgr.sync_dirty());
    }
    if stats.synced > 0 || stats.errors > 0 {
        debug!(
            synced = stats.synced,
            skipped = stats.skipped,
            errors = stats.errors,
            "Recording fdatasync sweep"
        );
    }
}

fn handle_message(
    channel: &IpcChannel,
    state: &mut ServiceState,
    recording_mgr: &mut Option<RecordingManager>,
    ssh_recording_mgr: &mut Option<SshRecordingManager>,
    fd_passing_socket: Option<RawFd>,
    msg: Message,
) -> Result<()> {
    match msg {
        Message::Control(ctrl) => handle_control(channel, state, ctrl),

        Message::AuditEvent {
            timestamp,
            event_type,
            user_id,
            session_id,
            source_ip,
            details,
        } => {
            // Persist to the WORM log; ack ONLY after a durable append, nack on
            // failure (fail-closed). On the supervisor channel the reply and
            // broker channel are the same.
            handle_audit_event(
                channel,
                channel,
                fd_passing_socket,
                state,
                timestamp,
                event_type,
                user_id,
                session_id,
                source_ip,
                details,
                "supervisor",
            )
        }

        Message::SessionRecordingChunk {
            session_id,
            sequence,
            data,
        } => {
            info!(
                "Session recording chunk: session={} seq={} size={}",
                session_id,
                sequence,
                data.len()
            );
            state.requests_processed += 1;

            // TODO: Write to S3/MinIO storage
            Ok(())
        }

        // RDP recording messages can also arrive on the supervisor channel
        Message::RdpRecordingStart { .. }
        | Message::RdpVideoFrame { .. }
        | Message::RdpRecordingEnd { .. } => {
            handle_recording_message(state, recording_mgr, channel, fd_passing_socket, msg)
        }

        // SSH recording messages can also arrive on the supervisor channel
        Message::SshRecordingStart { .. }
        | Message::SshRecordingData { .. }
        | Message::SshRecordingEnd { .. } => {
            handle_ssh_recording_message(state, ssh_recording_mgr, channel, fd_passing_socket, msg)
        }

        _ => {
            warn!("Unexpected message type");
            Ok(())
        }
    }
}

/// Types emitted by production web / proxy code. A variant that is only in
/// the catalogue (`SessionStart`, `SessionEnd`, `CommandExecuted`,
/// `PolicyChange`, `MfaReset`) is rejected before any seal.
fn audit_event_type_allowed(event_type: AuditEventType) -> bool {
    matches!(
        event_type,
        AuditEventType::AuthSuccess
            | AuditEventType::AuthFailure
            | AuditEventType::AccessDenied
            | AuditEventType::Logout
            | AuditEventType::MfaEnrolled
            | AuditEventType::MfaChallengePassed
            | AuditEventType::MfaChallengeFailed
            | AuditEventType::SessionRequested
            | AuditEventType::SessionTerminated
            | AuditEventType::UserCreated
            | AuditEventType::UserUpdated
            | AuditEventType::UserDeleted
            | AuditEventType::UserActivated
            | AuditEventType::UserDeactivated
            | AuditEventType::RoleChanged
            | AuditEventType::PasswordChanged
            | AuditEventType::AccessRuleCreated
            | AuditEventType::AccessRuleUpdated
            | AuditEventType::AccessRuleDeleted
            | AuditEventType::GroupCreated
            | AuditEventType::GroupUpdated
            | AuditEventType::GroupDeleted
            | AuditEventType::GroupMemberAdded
            | AuditEventType::GroupMemberRemoved
            | AuditEventType::AssetGroupCreated
            | AuditEventType::AssetGroupUpdated
            | AuditEventType::AssetGroupDeleted
            | AuditEventType::AssetGroupMemberAdded
            | AuditEventType::AssetGroupMemberRemoved
            | AuditEventType::AssetCreated
            | AuditEventType::AssetUpdated
            | AuditEventType::AssetDeleted
            | AuditEventType::ApprovalRequested
            | AuditEventType::ApprovalGranted
            | AuditEventType::ApprovalDenied
            | AuditEventType::ApprovalCancelled
            | AuditEventType::MfaSecretGenerated
            | AuditEventType::ApprovalRevoked
            | AuditEventType::ApprovalDurationUpdated
            | AuditEventType::VaultSecretCreated
            | AuditEventType::VaultSecretUpdated
            | AuditEventType::VaultSecretDeleted
            | AuditEventType::VaultSecretRead
            | AuditEventType::SecretGroupCreated
            | AuditEventType::SecretGroupUpdated
            | AuditEventType::SecretGroupDeleted
            | AuditEventType::SecretGroupMemberAdded
            | AuditEventType::SecretGroupMemberRemoved
            | AuditEventType::SecretAccessRuleCreated
            | AuditEventType::SecretAccessRuleUpdated
            | AuditEventType::SecretAccessRuleDeleted
            | AuditEventType::VaultProvenanceDenied
            | AuditEventType::VaultHostIdentityMismatch
            | AuditEventType::McpSessionOpened
            | AuditEventType::McpToolCallAllowed
            | AuditEventType::McpToolCallDenied
            | AuditEventType::McpToolCallThrottled
            | AuditEventType::McpPrivilegeEscalationAttempt
            | AuditEventType::McpRecordingFinalized
            | AuditEventType::McpEnvelopeThreshold
            | AuditEventType::McpSessionSuspended
            | AuditEventType::McpSessionResumed
            | AuditEventType::McpHitlPending
            | AuditEventType::McpHitlDecided
            | AuditEventType::McpHitlExpired
            | AuditEventType::McpClientinfoDrift
            | AuditEventType::McpAccessDecision
            | AuditEventType::McpContestationOpened
            | AuditEventType::McpContestationResolved
            | AuditEventType::ApiKeyRevoked
            | AuditEventType::ApiKeyRotated
            | AuditEventType::LdapAggregationReplaced
            | AuditEventType::LdapAggregationEmptied
            | AuditEventType::LdapAggregationPurgedFailsafe
            | AuditEventType::McpToolCallUpstreamFailed
            | AuditEventType::McpToolDefinitionDrift
            | AuditEventType::RdpAuthFailed
            | AuditEventType::SftpMandateIssued
            | AuditEventType::SftpMandateRevoked
            | AuditEventType::McpContestationClaimChanged
            | AuditEventType::DbMandateIssued
            | AuditEventType::DbMandateRevoked
            | AuditEventType::SessionObservationStarted
            | AuditEventType::SessionObservationStopped
            | AuditEventType::SessionObservationDenied
            | AuditEventType::SessionObservationRevoked
            | AuditEventType::ApiKeyIssued
            | AuditEventType::AssetAnchorPinned
            | AuditEventType::AssetConnectionTested
            | AuditEventType::AuthSessionRevoked
            | AuditEventType::AccountLocked
            | AuditEventType::AccountUnlocked
            | AuditEventType::ApiKeyPurged
            | AuditEventType::RecordingDeleted
            | AuditEventType::WorkstationDecided
            | AuditEventType::DirectoryHoldReleased
            | AuditEventType::RecordingSealed
            | AuditEventType::RecordingAltered
            | AuditEventType::MandateRefused
    )
}

/// Route an `AuditEvent` that arrived on a producer channel into the WORM log.
///
/// `reply_channel` is the channel the event arrived on (where the
/// `AuditAck`/`AuditNack` correlation reply is sent); `supervisor_channel` is
/// always the supervisor control channel (where segment FDs are brokered).
fn route_audit_event(
    reply_channel: &dyn Peer,
    supervisor_channel: &IpcChannel,
    fd_passing_socket: Option<RawFd>,
    state: &mut ServiceState,
    msg: Message,
    producer: &'static str,
) -> Result<()> {
    if let Message::AuditEvent {
        timestamp,
        event_type,
        user_id,
        session_id,
        source_ip,
        details,
    } = msg
    {
        handle_audit_event(
            reply_channel,
            supervisor_channel,
            fd_passing_socket,
            state,
            timestamp,
            event_type,
            user_id,
            session_id,
            source_ip,
            details,
            producer,
        )
    } else {
        debug!("Non-audit message on audit producer channel, ignoring");
        Ok(())
    }
}

/// Most events of vauban-web written before the other work has its turn.
const WEB_EVENTS_PER_PASS: usize = 256;

/// Persist one audit event to the tamper-evident WORM log, then reply.
///
/// Fail-closed: an `AuditAck` is sent ONLY after the event has been durably
/// appended (and `sync_all`'d) to the hash chain. Any failure to open a
/// segment or write the record yields an `AuditNack` (the producer treats the
/// event as not recorded) and increments the `events_failed` anomaly counter.
#[allow(clippy::too_many_arguments)]
fn handle_audit_event(
    reply_channel: &dyn Peer,
    supervisor_channel: &IpcChannel,
    fd_passing_socket: Option<RawFd>,
    state: &mut ServiceState,
    timestamp: u64,
    event_type: AuditEventType,
    user_id: Option<String>,
    session_id: Option<String>,
    source_ip: Option<IpAddr>,
    details: String,
    producer: &'static str,
) -> Result<()> {
    info!(
        category = event_type.category(),
        ?event_type,
        user = ?user_id,
        session = ?session_id,
        producer,
        "Audit event received"
    );

    // What this service says of its own work: from another, a recording
    // nobody sealed would have its line.
    // Only web compares a recording with its seal.
    let of_another = match event_type {
        AuditEventType::RecordingSealed => producer != SEALER,
        AuditEventType::RecordingAltered => producer != "web",
        _ => false,
    };
    if of_another || !audit_event_type_allowed(event_type) {
        state.events_failed += 1;
        state.requests_failed += 1;
        warn!(
            ?event_type,
            producer, "audit: event type is not allowlisted"
        );
        reply_channel.answer(&Message::AuditNack {
            timestamp,
            error: format!("event type is not allowlisted: {event_type:?}"),
        })?;
        return Ok(());
    }

    // Defense-in-depth: boot must have opened the segment; retry if None.
    if state.worm.is_none()
        && let Err(e) = open_initial_worm_segment(supervisor_channel, fd_passing_socket, state)
    {
        state.events_failed += 1;
        state.requests_failed += 1;
        warn!(error = %e, "audit: failed to open WORM segment; event NOT persisted");
        reply_channel.answer(&Message::AuditNack {
            timestamp,
            error: format!("worm segment open failed: {e}"),
        })?;
        return Ok(());
    }

    // A write failed in the current segment: nothing is written until
    // another one is there.
    if state.worm.as_ref().is_some_and(|w| w.is_abandoned())
        && let Err(e) = segment_again(supervisor_channel, fd_passing_socket, state)
    {
        state.events_failed += 1;
        state.requests_failed += 1;
        warn!(error = %e, "audit: no segment after a failed write; event NOT persisted");
        reply_channel.answer(&Message::AuditNack {
            timestamp,
            error: format!("no WORM segment after a failed write: {e}"),
        })?;
        return Ok(());
    }

    let record = AuditRecord {
        timestamp,
        event_type: format!("{event_type:?}"),
        user_id,
        session_id,
        source_ip: source_ip.map(|ip| ip.to_string()),
        details,
        producer: Some(producer.to_string()),
    };

    let append_result = match state.worm.as_mut() {
        Some(worm) => worm.append_event(&record),
        None => {
            // Unreachable: we just ensured a segment above.
            state.events_failed += 1;
            reply_channel.answer(&Message::AuditNack {
                timestamp,
                error: "worm not initialized".to_string(),
            })?;
            return Ok(());
        }
    };

    match append_result {
        Ok(_) => {
            state.events_persisted += 1;
            state.requests_processed += 1;

            // Ack immediately after the durable append. Seal / rotate may
            // block on the supervisor FD broker; delaying the Ack behind
            // that work HOL-blocks web's fail-closed `emit_critical` (MFA).
            let told = reply_channel.answer(&Message::AuditAck { timestamp });

            // Seal on the threshold (Ed25519), when a key is available.
            let should_seal = state
                .worm
                .as_ref()
                .is_some_and(|w| w.records_in_segment().is_multiple_of(SEAL_THRESHOLD));
            if should_seal
                && let (Some(worm), Some(key)) = (state.worm.as_mut(), state.signing_key.as_ref())
                && let Err(e) = worm.seal(key, now_millis())
            {
                warn!(error = %e, "audit: failed to seal WORM segment");
            }

            // Rotate to a fresh segment past the size threshold (chain
            // continues across files).
            let should_rotate = state
                .worm
                .as_ref()
                .is_some_and(|w| w.records_in_segment() >= ROTATION_THRESHOLD);
            if should_rotate {
                rotate_segment(supervisor_channel, fd_passing_socket, state);
            }

            // Whatever became of the answer, the log is sealed and rotated.
            told
        }
        Err(e) => {
            state.events_failed += 1;
            state.requests_failed += 1;
            warn!(error = %e, "audit: WORM append failed; event NOT persisted");
            reply_channel.answer(&Message::AuditNack {
                timestamp,
                error: format!("worm append failed: {e}"),
            })?;
            Ok(())
        }
    }
}

/// Milliseconds since the epoch: the clock of every line, seals included.
fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Seal (if a key is available) and rotate the WORM log into a fresh segment.
fn rotate_segment(
    supervisor_channel: &IpcChannel,
    fd_passing_socket: Option<RawFd>,
    state: &mut ServiceState,
) {
    // Seal the closing segment first.
    seal_now(state, "rotation");
    if let Err(e) = next_segment(supervisor_channel, fd_passing_socket, state) {
        warn!(error = %e, "audit: failed to open next WORM segment; staying on current");
    }
}

/// Continue the chain in a new segment. Each try has a name of its own: the
/// file of one whose answer came too late is never written to.
fn next_segment(
    supervisor_channel: &IpcChannel,
    fd_passing_socket: Option<RawFd>,
    state: &mut ServiceState,
) -> Result<()> {
    state.rotations += 1;
    let segment_name = segment_name_for(state, state.rotations);
    let file = request_audit_log_file_from_supervisor(
        supervisor_channel,
        fd_passing_socket,
        &segment_name,
    )?;
    if let Some(worm) = state.worm.as_mut() {
        worm.rotate(file, segment_name);
    }
    Ok(())
}

/// Least time between two requests for a segment after a failed write: each may
/// wait for the supervisor, and the other services would wait with it.
const SEGMENT_RETRY: Duration = Duration::from_secs(1);

/// [`next_segment`] after a failed write; refused at once when the last request
/// has just failed.
fn segment_again(
    supervisor_channel: &IpcChannel,
    fd_passing_socket: Option<RawFd>,
    state: &mut ServiceState,
) -> Result<()> {
    if state
        .segment_refused_at
        .is_some_and(|at| at.elapsed() < SEGMENT_RETRY)
    {
        return Err(anyhow::anyhow!(
            "the last request for a segment has just failed"
        ));
    }
    let asked = next_segment(supervisor_channel, fd_passing_socket, state);
    state.segment_refused_at = asked.is_err().then(Instant::now);
    asked
}

/// Seal the current segment, when a signing key and a segment are there.
fn seal_now(state: &mut ServiceState, reason: &str) {
    if let (Some(worm), Some(key)) = (state.worm.as_mut(), state.signing_key.as_ref()) {
        match worm.seal(key, now_millis()) {
            Ok(_) => info!(reason, "audit: WORM segment sealed"),
            Err(e) => warn!(reason, error = %e, "audit: failed to seal WORM segment"),
        }
    }
}

/// Zeroed `ServiceStats` for Ping→Pong while blocked in a broker wait.
fn broker_wait_stats() -> ServiceStats {
    ServiceStats {
        uptime_secs: 0,
        requests_processed: 0,
        requests_failed: 0,
        active_connections: 0,
        pending_requests: 0,
        recording_ack_timeouts: 0,
        recording_ack_dropped: 0,
        recording_try_send_full: 0,
        recording_ack_wait_ms_max: 0,
        audit_events_dropped: 0,
    }
}

/// Wait for a matching supervisor reply, answering Pings, until `deadline`.
///
/// Prevents an infinite `recv` when the peer is wedged or a version-skewed
/// supervisor drops an unrecognised request (bytes consumed, no response).
fn recv_from_supervisor_until(
    channel: &IpcChannel,
    deadline: Instant,
    mut pred: impl FnMut(&Message) -> bool,
) -> Result<Message> {
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(anyhow::anyhow!("supervisor broker reply timed out"));
        }
        let remaining_ms = (deadline - now).as_millis().min(i32::MAX as u128) as i32;
        let ready = poll_readable(&[channel.read_fd()], remaining_ms.max(1))?;
        if ready.is_empty() {
            if Instant::now() >= deadline {
                return Err(anyhow::anyhow!("supervisor broker reply timed out"));
            }
            continue;
        }
        match channel.recv() {
            Ok(Message::Control(ControlMessage::Ping { seq })) => {
                let _ = channel.send(&Message::Control(ControlMessage::Pong {
                    seq,
                    stats: broker_wait_stats(),
                }));
            }
            Ok(msg) if pred(&msg) => return Ok(msg),
            Ok(other) => {
                warn!(
                    msg = ?other,
                    "Unexpected message while waiting for supervisor broker reply"
                );
            }
            Err(e) => {
                return Err(anyhow::anyhow!(
                    "IPC error waiting for supervisor broker reply: {e}"
                ));
            }
        }
    }
}

/// Broker-open segment 0 and install it on `state.worm`.
///
/// Called at boot (eager, mandatory) and as defense-in-depth lazy open if
/// `worm` is still `None`. Idempotent if `state.worm` is already `Some`.
fn open_initial_worm_segment(
    channel: &IpcChannel,
    fd_passing_socket: Option<RawFd>,
    state: &mut ServiceState,
) -> Result<()> {
    if state.worm.is_some() {
        return Ok(());
    }
    let segment_name = segment_name_for(state, state.rotations);
    let file = request_audit_log_file_from_supervisor(channel, fd_passing_socket, &segment_name);
    // A name is asked for once.
    state.rotations += 1;
    state.worm = Some(WormLog::new(file?, segment_name, GENESIS_HASH, 0));
    Ok(())
}

/// Request an APPEND-ONLY WORM segment FD from the supervisor broker.
///
/// Unlike `request_file_from_supervisor`, the path is a confined `segment_name`
/// under the fixed `audit/` subtree (the supervisor opens it `O_APPEND`, never
/// truncating, and rejects any `..`).
fn request_audit_log_file_from_supervisor(
    channel: &IpcChannel,
    fd_passing_socket: Option<RawFd>,
    segment_name: &str,
) -> Result<std::fs::File> {
    let fd_socket =
        fd_passing_socket.ok_or_else(|| anyhow::anyhow!("no fd_passing socket available"))?;
    let deadline = Instant::now() + SUPERVISOR_BROKER_TIMEOUT;

    let asked = next_request_id();
    channel.send(&Message::AuditLogFileRequest {
        request_id: asked,
        segment_name: segment_name.to_string(),
    })?;

    let msg = recv_from_supervisor_until(
        channel,
        deadline,
        |m| matches!(m, Message::AuditLogFileResponse { request_id, .. } if *request_id == asked),
    )?;

    match msg {
        Message::AuditLogFileResponse { success, error, .. } => {
            if !success {
                return Err(anyhow::anyhow!(
                    "supervisor refused audit segment: {}",
                    error.unwrap_or_default()
                ));
            }
            let owned_fd = recv_fd_of(fd_socket, asked, deadline)?;
            Ok(unsafe { std::fs::File::from_raw_fd(owned_fd.into_raw_fd()) })
        }
        other => Err(anyhow::anyhow!(
            "internal: expected AuditLogFileResponse, got {other:?}"
        )),
    }
}

/// Unseal the Ed25519 signing-key seed via `VaultDecrypt{domain=audit}`.
///
/// Bounded retry over the vault channel. Returns `None` when the vault is
/// unavailable, the env ciphertext is absent, or the decrypted seed is not 32
/// bytes (boot treats `None` as a hard failure).
fn unseal_signing_key(
    vault_channel: Option<&IpcChannel>,
    sealed_ciphertext: Option<&str>,
) -> Option<SigningKey> {
    let vault = vault_channel?;
    let ciphertext = sealed_ciphertext?;
    if ciphertext.is_empty() {
        return None;
    }

    const MAX_ATTEMPTS: u32 = 5;
    for attempt in 1..=MAX_ATTEMPTS {
        if vault
            .send(&Message::VaultDecrypt {
                request_id: attempt as u64,
                domain: "audit".to_string(),
                ciphertext: ciphertext.to_string(),
            })
            .is_err()
        {
            warn!(
                attempt,
                "audit: failed to send VaultDecrypt for signing key"
            );
            continue;
        }
        match vault.recv() {
            Ok(Message::VaultDecryptResponse {
                plaintext: Some(seed),
                error: None,
                ..
            }) => {
                // The vault decrypts to a UTF-8 String, so the 32-byte seed is
                // transported base64-encoded; decode it back to raw bytes.
                let decoded = BASE64.decode(seed.as_str().trim()).ok();
                if let Some(arr) = decoded.and_then(|v| <[u8; 32]>::try_from(v).ok()) {
                    return Some(SigningKey::from_bytes(&arr));
                }
                warn!("audit: unsealed signing seed is not 32 bytes (base64)");
                return None;
            }
            Ok(Message::VaultDecryptResponse { error, .. }) => {
                warn!(attempt, error = ?error, "audit: vault refused signing-key decrypt");
            }
            Ok(other) => {
                debug!(msg = ?other, "audit: unexpected vault reply while unsealing");
            }
            Err(e) => {
                warn!(attempt, error = %e, "audit: vault IPC error while unsealing");
            }
        }
    }
    None
}

fn handle_recording_message(
    state: &mut ServiceState,
    recording_mgr: &mut Option<RecordingManager>,
    supervisor_channel: &IpcChannel,
    fd_passing_socket: Option<RawFd>,
    msg: Message,
) -> Result<()> {
    if recording_mgr.is_none() {
        debug!("Recording not enabled, ignoring recording message");
        return Ok(());
    }

    match msg {
        Message::RdpRecordingStart {
            session_id,
            width: _,
            height: _,
        } => {
            debug!(
                session_id,
                "RDP proxy owns media files; start is metadata-only"
            );
            state.requests_processed += 1;
        }
        Message::RdpVideoFrame { session_id, .. } => {
            warn!(
                session_id,
                "Ignoring legacy RdpVideoFrame on audit recording channel"
            );
            state.requests_processed += 1;
        }
        Message::RdpRecordingEnd {
            session_id,
            segments,
            meta_json_relative_path,
            total_frames,
            total_bytes,
        } => {
            // The path comes from the proxy. This handler writes metadata
            // and nothing else: without the check a proxy could have the
            // audit service rewrite `session.json` of an IACS session.
            if !names_meta_json(&meta_json_relative_path) {
                error!(
                    session_id = ?session_id,
                    path = ?meta_json_relative_path,
                    "Refused recording end: the metadata path is not a meta.json"
                );
                state.requests_failed += 1;
                return Ok(());
            }
            #[derive(serde::Serialize)]
            struct RdpMeta<'a> {
                /// The digests are those of the files. Before, they were those
                /// of the pictures in them, and nobody could compare a file.
                digest_of: &'static str,
                segments: &'a [shared::messages::RdpRecordingSegment],
            }
            let meta_json = serde_json::to_string_pretty(&RdpMeta {
                digest_of: "file",
                segments: &segments,
            })?;
            match request_file_from_supervisor(
                supervisor_channel,
                fd_passing_socket,
                &session_id,
                &meta_json_relative_path,
                Service::ProxyRdp,
            ) {
                Ok(meta_file) => {
                    use std::io::Write;
                    let mut meta_file = meta_file;
                    if let Err(e) = meta_file
                        .write_all(meta_json.as_bytes())
                        .and_then(|_| meta_file.flush())
                    {
                        error!(session_id, error = %e, "Failed to write meta.json");
                    } else {
                        info!(
                            session_id,
                            segments = segments.len(),
                            total_frames,
                            total_bytes,
                            "RDP meta.json written from proxy seal"
                        );
                        let files = segments
                            .iter()
                            .map(|s| (format!("{:03}.mp4", s.index), s.blake3_hex.clone()));
                        note_sealed(state, (&session_id, "rdp"), files, &meta_json);
                    }
                }
                Err(e) => {
                    error!(session_id, error = %e, "Failed to obtain meta.json file from supervisor");
                }
            }
            state.requests_processed += 1;
        }
        _ => {
            debug!("Non-recording message on recording handler");
        }
    }

    Ok(())
}

/// Recording format of an SFTP journal, as `proxy_sessions` and
/// `meta.json` name it. Same value as `shared::sftp_mandate`.
const SFTP_RECORDING_FORMAT: &str = "sftp-jsonl-v1";

/// `meta.json` of an SFTP session: the seal of `session.sftp.jsonl`.
///
/// `partial` is true when the proxy could not write the journal to its
/// end: the hash then covers what reached the writer.
fn serialize_sftp_meta_json(
    blake3_hex: &str,
    total_bytes: u64,
    total_events: u64,
    duration_ms: u64,
    partial: bool,
) -> String {
    #[derive(serde::Serialize)]
    struct Meta<'a> {
        format: &'a str,
        blake3_hex: &'a str,
        total_bytes: u64,
        total_events: u64,
        duration_secs: f64,
        duration_ms: u64,
        partial: bool,
    }
    let meta = Meta {
        format: SFTP_RECORDING_FORMAT,
        blake3_hex,
        total_bytes,
        total_events,
        duration_secs: duration_ms as f64 / 1000.0,
        duration_ms,
        partial,
    };
    serde_json::to_string_pretty(&meta).unwrap_or_else(|_| "{}".to_string())
}

/// `meta.json` of a SQL connection: the seal of its journal, in the
/// format of its engine. Same shape as the SFTP seal.
fn serialize_db_meta_json(
    format: &str,
    blake3_hex: &str,
    total_bytes: u64,
    total_events: u64,
    duration_ms: u64,
    partial: bool,
) -> String {
    #[derive(serde::Serialize)]
    struct Meta<'a> {
        format: &'a str,
        blake3_hex: &'a str,
        total_bytes: u64,
        total_events: u64,
        duration_secs: f64,
        duration_ms: u64,
        partial: bool,
    }
    let meta = Meta {
        format,
        blake3_hex,
        total_bytes,
        total_events,
        duration_secs: duration_ms as f64 / 1000.0,
        duration_ms,
        partial,
    };
    serde_json::to_string_pretty(&meta).unwrap_or_else(|_| "{}".to_string())
}

/// The seal of a SQL journal, from the SQL proxy.
///
/// The engine names the format, from the one list of engines: an
/// unknown protocol writes nothing. The path comes from the proxy and
/// this handler writes a `meta.json`, nothing else; the supervisor
/// leases it only for a session the SQL proxy serves.
fn handle_db_recording_end(
    supervisor_channel: &IpcChannel,
    fd_passing_socket: Option<RawFd>,
    state: &mut ServiceState,
    msg: Message,
) {
    let Message::DbRecordingEnd {
        session_id,
        protocol,
        blake3_hex,
        total_bytes,
        total_events,
        duration_ms,
        partial,
        meta_json_relative_path,
    } = msg
    else {
        return;
    };
    let Some(engine) = shared::db_mandate::Engine::from_protocol(&protocol) else {
        error!(session_id = ?session_id, "Refused SQL recording end: unknown engine");
        state.requests_failed += 1;
        return;
    };
    if !names_meta_json(&meta_json_relative_path) {
        error!(
            session_id = ?session_id,
            path = ?meta_json_relative_path,
            "Refused SQL recording end: the metadata path is not a meta.json"
        );
        state.requests_failed += 1;
        return;
    }
    let meta_json = serialize_db_meta_json(
        engine.recording_format(),
        &blake3_hex,
        total_bytes,
        total_events,
        duration_ms,
        partial,
    );
    match request_file_from_supervisor(
        supervisor_channel,
        fd_passing_socket,
        &session_id,
        &meta_json_relative_path,
        Service::ProxyDb,
    ) {
        Ok(meta_file) => {
            use std::io::Write;
            let mut meta_file = meta_file;
            if let Err(e) = meta_file
                .write_all(meta_json.as_bytes())
                .and_then(|_| meta_file.flush())
            {
                error!(session_id, error = %e, "Failed to write SQL meta.json");
            } else {
                info!(session_id, partial, "SQL meta.json written successfully");
                let journal = (engine.journal_file_name().to_string(), blake3_hex);
                note_sealed(state, (&session_id, &protocol), [journal], &meta_json);
            }
        }
        Err(e) => {
            error!(session_id, error = %e, "Failed to obtain SQL meta.json file from supervisor");
        }
    }
    state.requests_processed += 1;
}

fn handle_ssh_recording_message(
    state: &mut ServiceState,
    ssh_recording_mgr: &mut Option<SshRecordingManager>,
    supervisor_channel: &IpcChannel,
    fd_passing_socket: Option<RawFd>,
    msg: Message,
) -> Result<()> {
    if ssh_recording_mgr.is_none() {
        debug!("SSH recording not enabled, ignoring SSH recording message");
        return Ok(());
    }

    match msg {
        Message::SshRecordingStart {
            session_id,
            width: _,
            height: _,
            asset_name: _,
            username: _,
        } => {
            info!(
                session_id,
                "SSH recording media is proxy-owned; audit awaits sealed metadata"
            );
            state.requests_processed += 1;
        }
        Message::SshRecordingData { session_id, .. } => {
            static LEGACY_DATA_MESSAGES: AtomicU64 = AtomicU64::new(0);
            let count = LEGACY_DATA_MESSAGES.fetch_add(1, Ordering::Relaxed) + 1;
            if count % 1024 == 1 {
                warn!(
                    session_id,
                    legacy_messages_seen = count,
                    "Ignoring legacy SSH recording data; media is proxy-owned"
                );
            }
            state.requests_processed += 1;
        }
        Message::SshRecordingEnd {
            session_id,
            blake3_hex,
            total_bytes,
            total_events,
            duration_secs,
            width,
            height,
            meta_json_relative_path,
        } => {
            // The path comes from the proxy. This handler writes metadata
            // and nothing else: without the check a proxy could have the
            // audit service rewrite `session.json` of an IACS session.
            if !names_meta_json(&meta_json_relative_path) {
                error!(
                    session_id = ?session_id,
                    path = ?meta_json_relative_path,
                    "Refused recording end: the metadata path is not a meta.json"
                );
                state.requests_failed += 1;
                return Ok(());
            }
            let result = SshEndSessionResult {
                relative_path: String::new(),
                meta_json_relative_path,
                blake3_hex,
                total_bytes,
                total_events,
                duration_secs,
                width,
                height,
            };
            let meta_json = SshRecordingManager::serialize_meta_json(&result);
            match request_file_from_supervisor(
                supervisor_channel,
                fd_passing_socket,
                &session_id,
                &result.meta_json_relative_path,
                Service::ProxySsh,
            ) {
                Ok(meta_file) => {
                    use std::io::Write;
                    let mut meta_file = meta_file;
                    if let Err(e) = meta_file
                        .write_all(meta_json.as_bytes())
                        .and_then(|_| meta_file.flush())
                    {
                        error!(session_id, error = %e, "Failed to write SSH meta.json");
                    } else {
                        info!(session_id, "SSH meta.json written successfully");
                        let cast = ("session.cast".to_string(), result.blake3_hex.clone());
                        note_sealed(state, (&session_id, "ssh"), [cast], &meta_json);
                    }
                }
                Err(e) => {
                    error!(session_id, error = %e, "Failed to obtain SSH meta.json file from supervisor");
                }
            }
            state.requests_processed += 1;
        }
        Message::SftpRecordingEnd {
            session_id,
            blake3_hex,
            total_bytes,
            total_events,
            duration_ms,
            partial,
            meta_json_relative_path,
        } => {
            // Same rule as for a terminal: the path comes from the proxy
            // and this handler writes a `meta.json`, nothing else.
            if !names_meta_json(&meta_json_relative_path) {
                error!(
                    session_id = ?session_id,
                    path = ?meta_json_relative_path,
                    "Refused SFTP recording end: the metadata path is not a meta.json"
                );
                state.requests_failed += 1;
                return Ok(());
            }
            let meta_json = serialize_sftp_meta_json(
                &blake3_hex,
                total_bytes,
                total_events,
                duration_ms,
                partial,
            );
            match request_file_from_supervisor(
                supervisor_channel,
                fd_passing_socket,
                &session_id,
                &meta_json_relative_path,
                Service::ProxySsh,
            ) {
                Ok(meta_file) => {
                    use std::io::Write;
                    let mut meta_file = meta_file;
                    if let Err(e) = meta_file
                        .write_all(meta_json.as_bytes())
                        .and_then(|_| meta_file.flush())
                    {
                        error!(session_id, error = %e, "Failed to write SFTP meta.json");
                    } else {
                        info!(session_id, partial, "SFTP meta.json written successfully");
                        let name = shared::sftp_mandate::JOURNAL_FILE_NAME.to_string();
                        note_sealed(
                            state,
                            (&session_id, "sftp"),
                            [(name, blake3_hex)],
                            &meta_json,
                        );
                    }
                }
                Err(e) => {
                    error!(session_id, error = %e, "Failed to obtain SFTP meta.json file from supervisor");
                }
            }
            state.requests_processed += 1;
        }
        _ => {
            debug!("Non-SSH-recording message on SSH recording handler");
        }
    }

    Ok(())
}

/// Bundled deps for the IACS recording IPC handler (keeps the fn under
/// clippy's `too_many_arguments` threshold after gzip-runtime wiring).
struct IacsRecordingHandlerCtx<'a> {
    state: &'a mut ServiceState,
    iacs_recording_mgr: &'a mut Option<IacsRecordingManager>,
    supervisor_channel: &'a IpcChannel,
    proxy_iacs_channel: &'a dyn Peer,
    fd_passing_socket: Option<RawFd>,
    web_channel: Option<&'a dyn Peer>,
    gzip_runtime: Option<&'a mut IacsGzipRuntime>,
}

fn handle_iacs_recording_message(ctx: IacsRecordingHandlerCtx<'_>, msg: Message) -> Result<()> {
    let IacsRecordingHandlerCtx {
        state,
        iacs_recording_mgr,
        supervisor_channel,
        proxy_iacs_channel,
        fd_passing_socket,
        web_channel,
        mut gzip_runtime,
    } = ctx;
    let Some(mgr) = iacs_recording_mgr.as_mut() else {
        debug!("IACS recording not enabled, ignoring IACS recording message");
        return Ok(());
    };

    match msg {
        Message::IacsRecordingSessionStart {
            session_id,
            user_uuid,
            asset_uuid,
            ews_fingerprint,
            peer_ip,
            authenticated_at_us,
            connected_at_us,
        } => {
            let info = crate::iacs_recording_manager::IacsSessionStartInfo {
                user_uuid,
                asset_uuid,
                ews_fingerprint,
                peer_ip,
                authenticated_at_us,
                connected_at_us,
            };
            let session_json_relative = mgr.start_session(&session_id, info.clone());
            let session_json =
                IacsRecordingManager::serialize_session_json(&session_id, &info, None);
            match request_file_from_supervisor(
                supervisor_channel,
                fd_passing_socket,
                &session_id,
                &session_json_relative,
                Service::ProxyIacs,
            ) {
                Ok(mut file) => {
                    use std::io::Write;
                    if let Err(e) = file
                        .write_all(session_json.as_bytes())
                        .and_then(|_| file.flush())
                    {
                        error!(session_id, error = %e, "Failed to write IACS session.json");
                    } else {
                        info!(session_id, "IACS session.json written at auth");
                    }
                }
                Err(e) => {
                    error!(
                        session_id,
                        error = %e,
                        "Failed to obtain IACS session.json file from supervisor"
                    );
                }
            }
            state.requests_processed += 1;
        }
        Message::IacsRecordingChannelStart {
            session_id,
            channel_id,
            target_host,
            target_port,
            opened_at_us,
            client_ip,
            client_port,
            server_ip,
            server_port,
            connected_at_us,
        } => {
            let relative_path = IacsRecordingManager::compute_channel_pcap_path(
                &session_id,
                channel_id,
                connected_at_us,
            );
            match request_file_from_supervisor(
                supervisor_channel,
                fd_passing_socket,
                &session_id,
                &relative_path,
                Service::ProxyIacs,
            ) {
                Ok(file) => {
                    let endpoints = crate::iacs_recording_manager::IacsChannelEndpoints {
                        client_ip,
                        client_port,
                        server_ip,
                        server_port,
                    };
                    mgr.start_channel(
                        &session_id,
                        channel_id,
                        file,
                        target_host,
                        target_port,
                        opened_at_us,
                        connected_at_us,
                        endpoints,
                    );
                }
                Err(e) => {
                    error!(
                        session_id,
                        channel_id,
                        error = %e,
                        "Failed to obtain IACS PCAP file from supervisor"
                    );
                }
            }
            state.requests_processed += 1;
        }
        Message::IacsRecordingData {
            session_id,
            channel_id,
            batch_seq,
            direction,
            timestamp_us,
            data,
        } => {
            match mgr.handle_data(
                &session_id,
                channel_id,
                batch_seq,
                direction,
                timestamp_us,
                &data,
            ) {
                Ok(acked_seq) => {
                    proxy_iacs_channel.answer(&Message::IacsRecordingDataAck {
                        session_id: session_id.clone(),
                        channel_id,
                        batch_seq: acked_seq,
                    })?;
                }
                Err(e) => {
                    warn!(
                        session_id,
                        channel_id,
                        batch_seq,
                        error = ?e,
                        "IACS recording batch rejected"
                    );
                    state.requests_failed += 1;
                }
            }
            state.requests_processed += 1;
        }
        Message::IacsRecordingChannelEnd {
            session_id,
            channel_id,
            closed_at_us,
        } => {
            if let Some(paths) = mgr.end_channel(&session_id, channel_id, closed_at_us) {
                // Drain fail-closed WORM events before the short broker wait
                // that opens the `.pcap.gz` FD (CPU gzip runs off-thread).
                drain_web_audit_channel(web_channel, supervisor_channel, fd_passing_socket, state);
                enqueue_iacs_gzip_job(
                    gzip_runtime,
                    supervisor_channel,
                    fd_passing_socket,
                    session_id,
                    channel_id,
                    paths,
                );
            }
            state.requests_processed += 1;
        }
        Message::IacsRecordingSessionEnd { session_id, reason } => {
            if let Some(rt) = gzip_runtime.as_mut()
                && !rt.pending.session_end_unblocked(&session_id)
            {
                info!(
                    session_id,
                    pending = rt.pending.pending_for(&session_id),
                    "Deferring IACS SessionEnd until inflight gzip completes"
                );
                rt.deferred_session_ends.insert(session_id, reason);
            } else {
                finish_iacs_session_end(
                    mgr,
                    state,
                    supervisor_channel,
                    fd_passing_socket,
                    &session_id,
                    &reason,
                );
            }
            state.requests_processed += 1;
        }
        _ => {
            debug!("Non-IACS-recording message on IACS recording handler");
        }
    }

    Ok(())
}

/// Broker-open the `.pcap.gz` FD and enqueue CPU gzip on the worker.
///
/// Main keeps exclusive supervisor IPC; the worker never sees pipes.
fn enqueue_iacs_gzip_job(
    gzip_runtime: Option<&mut IacsGzipRuntime>,
    supervisor_channel: &IpcChannel,
    fd_passing_socket: Option<RawFd>,
    session_id: String,
    channel_id: u32,
    paths: vauban_audit::iacs_recording_manager::IacsChannelEndPaths,
) {
    let Some(rt) = gzip_runtime else {
        error!(
            session_id,
            channel_id, "IACS gzip worker unavailable; ChannelEnd dropped"
        );
        return;
    };

    let dst = match request_file_from_supervisor(
        supervisor_channel,
        fd_passing_socket,
        &session_id,
        &paths.dst_relative,
        Service::ProxyIacs,
    ) {
        Ok(f) => f,
        Err(e) => {
            error!(
                session_id,
                channel_id,
                error = %e,
                "Failed to obtain IACS pcap.gz FD from supervisor"
            );
            return;
        }
    };

    let job = GzipCpuJob {
        session_id: session_id.clone(),
        channel_id,
        src: paths.raw_file,
        dst,
        src_relative: paths.src_relative,
        dst_relative: paths.dst_relative,
    };
    rt.pending.enqueue(&session_id);
    if let Err(e) = rt.job_tx.send(job) {
        error!(
            session_id,
            channel_id,
            error = %e,
            "Failed to enqueue IACS gzip CPU job"
        );
        let _ = rt.pending.complete(&session_id);
    }
}

/// Drain wakeup + apply all ready gzip outcomes (unlink + finalize).
fn drain_gzip_completions(
    rt: &mut IacsGzipRuntime,
    supervisor_channel: &IpcChannel,
    fd_passing_socket: Option<RawFd>,
    iacs_recording_mgr: &mut Option<IacsRecordingManager>,
    web_channel: Option<&dyn Peer>,
    state: &mut ServiceState,
) {
    drain_wakeup(rt.wake_read_fd());
    while let Ok(outcome) = rt.outcome_rx.try_recv() {
        let session_id = outcome.session_id.clone();
        let channel_id = outcome.channel_id;
        match outcome.result {
            Ok((dst_size, blake3_hex)) => {
                match request_unlink_from_supervisor(
                    supervisor_channel,
                    &session_id,
                    &outcome.src_relative,
                ) {
                    Ok(()) => {
                        if let Some(mgr) = iacs_recording_mgr.as_mut() {
                            mgr.finalize_channel_gzip(
                                &session_id,
                                channel_id,
                                blake3_hex,
                                dst_size,
                            );
                        }
                    }
                    Err(e) => {
                        error!(
                            session_id,
                            channel_id,
                            error = %e,
                            "Failed to unlink raw IACS PCAP after gzip; not finalizing"
                        );
                    }
                }
            }
            Err(e) => {
                error!(
                    session_id,
                    channel_id,
                    error = %e,
                    "IACS gzip CPU failed; leaving raw PCAP, not finalizing"
                );
            }
        }
        let left = rt.pending.complete(&session_id);
        if left == 0
            && let Some(reason) = rt.deferred_session_ends.remove(&session_id)
        {
            drain_web_audit_channel(web_channel, supervisor_channel, fd_passing_socket, state);
            if let Some(mgr) = iacs_recording_mgr.as_mut() {
                finish_iacs_session_end(
                    mgr,
                    state,
                    supervisor_channel,
                    fd_passing_socket,
                    &session_id,
                    &reason,
                );
            }
        }
    }
}

/// Write meta.json / finalize session.json after SessionEnd (or deferred).
fn finish_iacs_session_end(
    mgr: &mut IacsRecordingManager,
    state: &mut ServiceState,
    supervisor_channel: &IpcChannel,
    fd_passing_socket: Option<RawFd>,
    session_id: &str,
    reason: &str,
) {
    let Some(result) = mgr.end_session(session_id) else {
        return;
    };
    // `meta.json` is written even with `channels: []`:
    // a zero-channel authenticated login still leaves a
    // complete, hydratable audit bundle.
    let meta_json = IacsRecordingManager::serialize_meta_json(&result);
    match request_file_from_supervisor(
        supervisor_channel,
        fd_passing_socket,
        session_id,
        &result.meta_json_relative_path,
        Service::ProxyIacs,
    ) {
        Ok(meta_file) => {
            use std::io::Write;
            let mut meta_file = meta_file;
            if let Err(e) = meta_file
                .write_all(meta_json.as_bytes())
                .and_then(|_| meta_file.flush())
            {
                error!(session_id, error = %e, "Failed to write IACS meta.json");
            } else {
                info!(session_id, "IACS meta.json written successfully");
                // One that could not be compressed has no digest, and no file to
                // show.
                let files = result
                    .channels
                    .iter()
                    .filter(|c| !c.blake3_hex.is_empty())
                    .map(|c| (c.file.clone(), c.blake3_hex.clone()));
                note_sealed(state, (session_id, "iacs_tunnel"), files, &meta_json);
            }
        }
        Err(e) => {
            error!(
                session_id,
                error = %e,
                "Failed to obtain IACS meta.json file from supervisor"
            );
        }
    }

    if let (Some(rel), Some(info)) = (&result.session_json_relative_path, &result.start_info) {
        let ended_at_us = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_micros() as u64;
        let session_json = IacsRecordingManager::serialize_session_json(
            session_id,
            info,
            Some((ended_at_us, reason)),
        );
        match request_file_from_supervisor(
            supervisor_channel,
            fd_passing_socket,
            session_id,
            rel,
            Service::ProxyIacs,
        ) {
            Ok(mut file) => {
                use std::io::Write;
                if let Err(e) = file
                    .write_all(session_json.as_bytes())
                    .and_then(|_| file.flush())
                {
                    error!(session_id, error = %e, "Failed to rewrite IACS session.json");
                } else {
                    info!(session_id, reason, "IACS session.json finalized");
                }
            }
            Err(e) => {
                error!(
                    session_id,
                    error = %e,
                    "Failed to obtain IACS session.json file from supervisor"
                );
            }
        }
    }
}

/// Request unlink of a raw `.pcap` from the supervisor via IPC.
fn request_unlink_from_supervisor(
    channel: &IpcChannel,
    session_id: &str,
    relative_path: &str,
) -> Result<()> {
    let deadline = Instant::now() + SUPERVISOR_BROKER_TIMEOUT;
    channel.send(&Message::RecordingFileUnlinkRequest {
        request_id: 0,
        session_id: session_id.to_string(),
        relative_path: relative_path.to_string(),
    })?;

    loop {
        let msg = recv_from_supervisor_until(channel, deadline, |m| {
            matches!(m, Message::RecordingFileUnlinkResponse { .. })
        })?;
        match msg {
            Message::RecordingFileUnlinkResponse {
                session_id: sid,
                success,
                error,
                ..
            } => {
                if sid != session_id {
                    warn!(
                        expected = session_id,
                        got = %sid,
                        "Mismatched RecordingFileUnlinkResponse session_id"
                    );
                    continue;
                }
                if !success {
                    return Err(anyhow::anyhow!(
                        "supervisor refused unlink: {}",
                        error.unwrap_or_default()
                    ));
                }
                return Ok(());
            }
            other => {
                return Err(anyhow::anyhow!(
                    "internal: expected RecordingFileUnlinkResponse, got {other:?}"
                ));
            }
        }
    }
}

/// Whether a proxy-supplied metadata path names a `meta.json`.
fn names_meta_json(relative_path: &str) -> bool {
    relative_path.ends_with("/meta.json")
}

/// Request a file from the supervisor via IPC + SCM_RIGHTS.
///
/// Sends an `AuditRecordingFileRequest`, waits for the
/// `RecordingFileResponse`, and receives the file descriptor on the
/// fd_passing socket.
///
/// `source` is the proxy whose pipe carried the message being handled.
/// It is fixed by the handler, never read from the message: the
/// supervisor grants the file only if that proxy serves the session.
fn request_file_from_supervisor(
    channel: &IpcChannel,
    fd_passing_socket: Option<RawFd>,
    session_id: &str,
    relative_path: &str,
    source: Service,
) -> Result<std::fs::File> {
    let fd_socket =
        fd_passing_socket.ok_or_else(|| anyhow::anyhow!("no fd_passing socket available"))?;
    lease_write_fd(
        channel,
        fd_socket,
        session_id,
        relative_path,
        source,
        DEFAULT_BROKER_TIMEOUT,
    )
    .map_err(Into::into)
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
            seal_now(state, "drain");
            let response = Message::Control(ControlMessage::DrainComplete {
                pending_requests: 0,
            });
            channel.send(&response)?;
        }
        ControlMessage::Shutdown => {
            info!("Shutdown requested, setting graceful shutdown flag");
            // Set flag instead of exit(0) so the main loop breaks, writes
            // what still waits, seals the log and runs every destructor.
            state.shutdown_requested = true;
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(timestamp: u64) -> Message {
        Message::AuditEvent {
            timestamp,
            event_type: AuditEventType::AuthSuccess,
            user_id: None,
            session_id: None,
            source_ip: None,
            details: "{}".into(),
        }
    }

    /// A state that writes to `file`, and a sealing key.
    fn logging_to(file: std::fs::File) -> ServiceState {
        ServiceState {
            worm: Some(WormLog::new(file, "a.jsonl".into(), GENESIS_HASH, 0)),
            signing_key: Some(ed25519_dalek::SigningKey::from_bytes(&[7; 32])),
            ..ServiceState::default()
        }
    }

    /// Attack: a service floods the audit and never reads an answer. The
    /// audit goes on with the others, and what waits is bounded.
    #[test]
    fn attack_a_service_that_reads_no_answer_stops_nobody() {
        let (mute, mute_side) = IpcChannel::pair().unwrap();
        let (_supervisor, broker) = IpcChannel::pair().unwrap();
        let producer = Producer::of("t-mute", Some(mute_side)).unwrap().unwrap();
        let mut state = logging_to(tempfile::tempfile().unwrap());
        let begun = Instant::now();
        // Far more answers than a pipe holds. They are refusals: nothing is
        // written, so that the disk does not set the pace of the test.
        for n in 0..6000 {
            let mut refused = event(n);
            if let Message::AuditEvent { event_type, .. } = &mut refused {
                *event_type = AuditEventType::RecordingSealed;
            }
            let _ = route_audit_event(&producer, &broker, None, &mut state, refused, "proxy_ssh");
            assert!(producer.answers.held() <= ANSWERS_WAITING);
        }
        assert_eq!(state.events_failed, 6000);
        assert!(
            begun.elapsed() < Duration::from_secs(60),
            "the audit waited"
        );

        let (web, web_side) = IpcChannel::pair().unwrap();
        let other = Producer::of("t-web", Some(web_side)).unwrap().unwrap();
        route_audit_event(&other, &broker, None, &mut state, event(1), "web").unwrap();
        assert!(matches!(
            web.recv().unwrap(),
            Message::AuditAck { timestamp: 1 }
        ));
        drop(mute);
    }

    /// Both ways out of the loop end the log with a seal, after the last
    /// event vauban-web had sent.
    #[test]
    fn e2e_the_log_ends_with_a_seal_after_what_was_waiting() {
        let (web, web_side) = IpcChannel::pair().unwrap();
        let (_supervisor, broker) = IpcChannel::pair().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.jsonl");
        let mut state = logging_to(std::fs::File::create(&path).unwrap());
        for n in 0..3 {
            web.send(&event(n)).unwrap();
        }
        close_log(Some(&web_side), &broker, None, &mut state);
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key();
        let file = std::io::BufReader::new(std::fs::File::open(&path).unwrap());
        let said = vauban_audit::worm::verify_chain([file], &key).unwrap();
        assert_eq!((said.report.events, said.report.unsealed), (3, 0));
        for n in 0..3 {
            assert!(
                matches!(web.recv().unwrap(), Message::AuditAck { timestamp } if timestamp == n)
            );
        }

        let src = include_str!("main.rs");
        let prod = src.split("#[cfg(test)]\nmod tests {").next().unwrap();
        let (_, lp) = prod.split_once("fn main_loop(").unwrap();
        let lp = lp.split("\n}\n").next().unwrap();
        assert_eq!(lp.matches("return Ok(())").count(), 2);
        assert_eq!(lp.matches("close_log(").count(), 2);
        assert!(
            !prod.contains("seal(key, timestamp)"),
            "one clock for every line"
        );
    }

    /// After a failed write, events are refused until another segment is
    /// there; the next one goes on from the last confirmed line.
    #[test]
    fn attack_a_failed_write_is_refused_until_a_new_segment() {
        let (web, web_side) = IpcChannel::pair().unwrap();
        let (supervisor, broker) = IpcChannel::pair().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.jsonl");
        std::fs::write(&path, "").unwrap();
        // Opened to be read: every write fails.
        let mut state = logging_to(std::fs::File::open(&path).unwrap());
        route_audit_event(&web_side, &broker, None, &mut state, event(1), "web").unwrap();
        assert!(matches!(web.recv().unwrap(), Message::AuditNack { .. }));
        // No supervisor to ask: refused, and nothing is written.
        route_audit_event(&web_side, &broker, None, &mut state, event(2), "web").unwrap();
        assert!(matches!(web.recv().unwrap(), Message::AuditNack { .. }));
        assert_eq!(state.events_persisted, 0);

        let (ours, theirs) = shared::ipc::socketpair_for_fd_passing().unwrap();
        let next = dir.path().join("b.jsonl");
        let file = std::fs::File::create(&next).unwrap();
        let answer = std::thread::spawn(move || {
            let asked = supervisor.recv().unwrap();
            let Message::AuditLogFileRequest { request_id, .. } = asked else {
                panic!("{asked:?}");
            };
            shared::ipc::send_fd(ours.as_raw_fd(), file.as_raw_fd(), request_id).unwrap();
            supervisor
                .send(&Message::AuditLogFileResponse {
                    request_id,
                    success: true,
                    error: None,
                })
                .unwrap();
            (supervisor, ours)
        });
        // Not asked again at once.
        let waited = Instant::now() + SEGMENT_RETRY;
        while Instant::now() < waited {
            std::thread::sleep(Duration::from_millis(20));
        }
        let fd = Some(theirs.as_raw_fd());
        route_audit_event(&web_side, &broker, fd, &mut state, event(3), "web").unwrap();
        drop(answer.join().unwrap());
        assert!(matches!(
            web.recv().unwrap(),
            Message::AuditAck { timestamp: 3 }
        ));
        let text = std::fs::read_to_string(&next).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert!(text.contains("\"seq\":0"));
    }
    use proptest::prelude::*;
    use shared::messages::AuditEventType;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn test_service_state_default() {
        let state = ServiceState::default();
        assert_eq!(state.requests_processed, 0);
        assert!(!state.draining);
    }

    #[test]
    fn test_handle_control_ping() {
        let (supervisor, service) = IpcChannel::pair().unwrap();
        let mut state = ServiceState::default();

        handle_control(&service, &mut state, ControlMessage::Ping { seq: 99 }).unwrap();

        let response: Message = supervisor.recv().unwrap();
        assert!(matches!(
            response,
            Message::Control(ControlMessage::Pong { seq: 99, .. })
        ));
    }

    /// Attack: a service that sends audit lines asks the audit to stop. None
    /// of their channels leads to `handle_control`.
    #[test]
    fn attack_a_peer_cannot_stop_the_audit() {
        let (web, web_side) = IpcChannel::pair().unwrap();
        let (_supervisor, broker) = IpcChannel::pair().unwrap();
        let mut state = ServiceState::default();
        for ctrl in [ControlMessage::Shutdown, ControlMessage::Drain] {
            web.send(&Message::Control(ctrl)).unwrap();
        }
        drain_web_audit_channel(Some(&web_side), &broker, None, &mut state);
        assert!(!state.shutdown_requested && !state.draining);
        assert!(web.try_recv().is_err(), "no answer");

        let src = include_str!("main.rs");
        let prod = src.split("\nmod tests {").next().unwrap();
        assert_eq!(
            prod.matches("handle_control(").count(),
            2,
            "its own and one call"
        );
        assert_eq!(
            prod.matches("handle_message(\n").count(),
            2,
            "the supervisor's channel"
        );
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

    /// Build a WormLog backed by a fresh tempfile (skips the broker so the
    /// append path can be exercised in-process).
    fn tempfile_worm() -> WormLog {
        let f = tempfile::tempfile().unwrap();
        WormLog::new(f, "test/seg.jsonl".to_string(), GENESIS_HASH, 0)
    }

    /// Defense-in-depth: no open segment AND no fd_passing socket -> broker
    /// open fails -> event is NACKed (never ACKed) and counted failed.
    /// Production boot refuses to start without a worm; this covers the
    /// in-process handler path used by unit tests.
    #[test]
    fn test_audit_event_fail_closed_without_broker() {
        let (client, service) = IpcChannel::pair().unwrap();
        let mut state = ServiceState::default();

        let event = Message::AuditEvent {
            timestamp: 1706140800,
            event_type: AuditEventType::AuthFailure,
            user_id: Some("alice".to_string()),
            session_id: None,
            source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
            details: "bad password".to_string(),
        };
        handle_message(&service, &mut state, &mut None, &mut None, None, event).unwrap();

        assert_eq!(state.events_persisted, 0);
        assert_eq!(state.events_failed, 1);

        let response: Message = client.recv().unwrap();
        assert!(
            matches!(
                response,
                Message::AuditNack {
                    timestamp: 1706140800,
                    ..
                }
            ),
            "expected AuditNack, got {response:?}"
        );
    }

    /// Success path: with an open WORM segment, an event is durably appended,
    /// the chain head advances, and the producer is ACKed.
    #[test]
    fn test_audit_event_appends_and_acks() {
        let (client, service) = IpcChannel::pair().unwrap();
        let mut state = ServiceState {
            worm: Some(tempfile_worm()),
            ..ServiceState::default()
        };
        let head_before = state.worm.as_ref().unwrap().head();

        let event = Message::AuditEvent {
            timestamp: 1706140800,
            event_type: AuditEventType::AuthSuccess,
            user_id: Some("alice".to_string()),
            session_id: Some("sess123".to_string()),
            source_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
            details: "SSH session started".to_string(),
        };
        handle_message(&service, &mut state, &mut None, &mut None, None, event).unwrap();

        assert_eq!(state.events_persisted, 1);
        assert_eq!(state.events_failed, 0);
        assert_ne!(
            state.worm.as_ref().unwrap().head(),
            head_before,
            "chain head must advance after a persisted event"
        );

        let response: Message = client.recv().unwrap();
        assert!(
            matches!(
                response,
                Message::AuditAck {
                    timestamp: 1706140800
                }
            ),
            "expected AuditAck, got {response:?}"
        );
    }

    /// Eager open succeeds when the supervisor brokers a segment FD.
    #[test]
    fn test_boot_opens_worm_before_first_event() {
        use shared::ipc::{send_fd, socketpair_for_fd_passing};
        use std::os::unix::io::AsRawFd;

        let (sup_ch, audit_ch) = IpcChannel::pair().unwrap();
        let (sup_fd, audit_fd) = socketpair_for_fd_passing().unwrap();
        let audit_fd_raw = audit_fd.as_raw_fd();

        let handle = std::thread::spawn(move || {
            let msg = sup_ch.recv().unwrap();
            let Message::AuditLogFileRequest { request_id, .. } = msg else {
                panic!("{msg:?}");
            };
            let file = tempfile::tempfile().unwrap();
            send_fd(sup_fd.as_raw_fd(), file.as_raw_fd(), request_id).unwrap();
            sup_ch
                .send(&Message::AuditLogFileResponse {
                    request_id,
                    success: true,
                    error: None,
                })
                .unwrap();
        });

        let mut state = ServiceState {
            segment_counter: now_millis(),
            ..ServiceState::default()
        };
        open_initial_worm_segment(&audit_ch, Some(audit_fd_raw), &mut state).unwrap();
        assert!(state.worm.is_some(), "eager boot must install worm");

        // First event must Ack without needing another broker round-trip.
        let (client, service) = IpcChannel::pair().unwrap();
        handle_audit_event(
            &service,
            &audit_ch,
            Some(audit_fd_raw),
            &mut state,
            1706140800,
            AuditEventType::MfaChallengePassed,
            Some("alice".into()),
            None,
            None,
            "mfa ok".into(),
            "web",
        )
        .unwrap();
        assert_eq!(state.events_persisted, 1);
        assert!(matches!(
            client.recv().unwrap(),
            Message::AuditAck {
                timestamp: 1706140800
            }
        ));
        handle.join().unwrap();
    }

    /// Silent supervisor: eager open times out inside the broker budget
    /// (boot maps this Err to process exit).
    #[test]
    fn test_boot_open_fails_when_broker_silent() {
        use std::os::unix::io::AsRawFd;
        let (audit_ch, _sup_ch) = IpcChannel::pair().unwrap();
        let (fd_sock, _peer) = shared::ipc::socketpair_for_fd_passing().unwrap();
        let mut state = ServiceState {
            segment_counter: now_millis(),
            ..ServiceState::default()
        };
        let start = Instant::now();
        let err = open_initial_worm_segment(&audit_ch, Some(fd_sock.as_raw_fd()), &mut state)
            .unwrap_err();
        assert!(
            err.to_string().contains("timed out"),
            "expected timeout, got: {err}"
        );
        assert!(state.worm.is_none());
        let elapsed = start.elapsed();
        assert!(elapsed >= SUPERVISOR_BROKER_TIMEOUT);
        assert!(elapsed < Duration::from_secs(vauban_audit::WEB_CRITICAL_ACK_TIMEOUT_SECS));
    }

    /// A silent supervisor must not wedge the audit main loop forever.
    #[test]
    fn test_request_audit_log_file_times_out_when_supervisor_silent() {
        use std::os::unix::io::AsRawFd;
        let (audit_ch, _sup_ch) = IpcChannel::pair().unwrap();
        let (fd_sock, _peer) = shared::ipc::socketpair_for_fd_passing().unwrap();
        let start = Instant::now();
        let err = request_audit_log_file_from_supervisor(
            &audit_ch,
            Some(fd_sock.as_raw_fd()),
            "2026/07/audit-1.jsonl",
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("timed out"),
            "expected timeout error, got: {err}"
        );
        let elapsed = start.elapsed();
        assert!(
            elapsed >= SUPERVISOR_BROKER_TIMEOUT,
            "timeout fired too early: {elapsed:?}"
        );
        assert!(
            elapsed < SUPERVISOR_BROKER_TIMEOUT + Duration::from_secs(2),
            "timeout took too long: {elapsed:?}"
        );
    }

    #[test]
    fn test_handle_message_session_recording() {
        let (_client, service) = IpcChannel::pair().unwrap();
        let mut state = ServiceState::default();
        let mut recording_mgr = None;

        let chunk = Message::SessionRecordingChunk {
            session_id: "sess123".to_string(),
            sequence: 1,
            data: vec![0; 1024],
        };
        handle_message(
            &service,
            &mut state,
            &mut recording_mgr,
            &mut None,
            None,
            chunk,
        )
        .unwrap();

        assert_eq!(state.requests_processed, 1);
    }

    #[test]
    fn test_handle_message_control() {
        let (supervisor, service) = IpcChannel::pair().unwrap();
        let mut state = ServiceState::default();
        let mut recording_mgr = None;

        let msg = Message::Control(ControlMessage::Ping { seq: 11 });
        handle_message(
            &service,
            &mut state,
            &mut recording_mgr,
            &mut None,
            None,
            msg,
        )
        .unwrap();

        let response: Message = supervisor.recv().unwrap();
        assert!(matches!(
            response,
            Message::Control(ControlMessage::Pong { seq: 11, .. })
        ));
    }

    #[test]
    fn test_multiple_audit_events() {
        let (client, service) = IpcChannel::pair().unwrap();
        let mut state = ServiceState {
            worm: Some(tempfile_worm()),
            ..ServiceState::default()
        };

        for i in 0..5 {
            let event = Message::AuditEvent {
                timestamp: 1000 + i,
                event_type: AuditEventType::AuthSuccess,
                user_id: Some(format!("user{}", i)),
                session_id: None,
                source_ip: None,
                details: "Login".to_string(),
            };
            handle_message(&service, &mut state, &mut None, &mut None, None, event).unwrap();
        }

        assert_eq!(state.events_persisted, 5);
        assert_eq!(state.requests_processed, 5);

        for i in 0..5 {
            let response: Message = client.recv().unwrap();
            if let Message::AuditAck { timestamp } = response {
                assert_eq!(timestamp, 1000 + i);
            } else {
                panic!("Expected AuditAck");
            }
        }
    }

    #[test]
    fn test_handle_recording_message_without_manager() {
        let (_sup, service) = IpcChannel::pair().unwrap();
        let mut state = ServiceState::default();
        let mut recording_mgr = None;

        let msg = Message::RdpRecordingStart {
            session_id: "test".to_string(),
            width: 1920,
            height: 1080,
        };
        handle_recording_message(&mut state, &mut recording_mgr, &service, None, msg).unwrap();
        assert_eq!(state.requests_processed, 0);
    }

    #[test]
    fn test_rdp_recording_start_does_not_lease_media_fd() {
        let (supervisor_channel, audit_channel) = IpcChannel::pair().unwrap();
        let mut state = ServiceState::default();
        let mut recording_mgr = Some(RecordingManager::new());

        let msg = Message::RdpRecordingStart {
            session_id: "rec-test".to_string(),
            width: 1920,
            height: 1080,
        };
        handle_recording_message(&mut state, &mut recording_mgr, &audit_channel, None, msg)
            .unwrap();
        assert_eq!(state.requests_processed, 1);
        assert!(
            shared::ipc::poll_readable(&[supervisor_channel.read_fd()], 0)
                .unwrap()
                .is_empty(),
            "RdpRecordingStart must not request a media file"
        );
    }

    // ==================== Structural Regression Tests ====================

    /// Helper: Extract production code (before #[cfg(test)]).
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

    // ==================== SSH Recording Integration Tests ====================

    #[test]
    fn test_handle_ssh_recording_message_without_manager() {
        let (_sup, service) = IpcChannel::pair().unwrap();
        let mut state = ServiceState::default();
        let mut ssh_mgr = None;

        let msg = Message::SshRecordingStart {
            session_id: "test".to_string(),
            width: 80,
            height: 24,
            asset_name: "host".to_string(),
            username: "user".to_string(),
        };
        handle_ssh_recording_message(&mut state, &mut ssh_mgr, &service, None, msg).unwrap();
        assert_eq!(state.requests_processed, 0);
    }

    #[test]
    fn test_handle_ssh_recording_full_ipc_flow() {
        use shared::ipc::{send_fd, socketpair_for_fd_passing};
        use shared::messages::SshRecordingEvent;
        use std::os::unix::io::AsRawFd;

        let dir = tempfile::tempdir().unwrap();
        let (supervisor_channel, audit_channel) = IpcChannel::pair().unwrap();
        let (supervisor_fd_sock, audit_fd_sock) = socketpair_for_fd_passing().unwrap();

        let audit_fd_sock_raw = audit_fd_sock.as_raw_fd();

        let mut state = ServiceState::default();
        let mut ssh_mgr = Some(SshRecordingManager::new());

        let dir_path = dir.path().to_path_buf();

        // Audit only leases meta.json; session.cast is proxy-owned.
        let handle = std::thread::spawn(move || {
            let msg = supervisor_channel.recv().unwrap();
            if let Message::AuditRecordingFileRequest {
                request_id,
                session_id,
                relative_path,
                source,
            } = msg
            {
                assert_eq!(source, Service::ProxySsh, "the SSH handler names its pipe");
                assert!(relative_path.ends_with("/meta.json"));
                let full_path = dir_path.join(&relative_path);
                if let Some(parent) = full_path.parent() {
                    std::fs::create_dir_all(parent).unwrap();
                }
                let file = std::fs::File::create(&full_path).unwrap();
                send_fd(supervisor_fd_sock.as_raw_fd(), file.as_raw_fd(), request_id).unwrap();
                supervisor_channel
                    .send(&Message::RecordingFileResponse {
                        request_id,
                        session_id,
                        success: true,
                        error: None,
                    })
                    .unwrap();
            } else {
                panic!("Expected AuditRecordingFileRequest, got {:?}", msg);
            }
        });

        // Start is informational and must not lease session.cast.
        handle_ssh_recording_message(
            &mut state,
            &mut ssh_mgr,
            &audit_channel,
            Some(audit_fd_sock_raw),
            Message::SshRecordingStart {
                session_id: "ssh-ipc-test".to_string(),
                width: 120,
                height: 40,
                asset_name: "prod-server".to_string(),
                username: "admin".to_string(),
            },
        )
        .unwrap();
        assert_eq!(state.requests_processed, 1);

        // Legacy data is ignored during mixed-version deployments.
        handle_ssh_recording_message(
            &mut state,
            &mut ssh_mgr,
            &audit_channel,
            Some(audit_fd_sock_raw),
            Message::SshRecordingData {
                session_id: "ssh-ipc-test".to_string(),
                timestamp_us: 0,
                event_type: SshRecordingEvent::Output,
                data: b"$ ".to_vec(),
            },
        )
        .unwrap();

        // End carries the proxy-computed seal and triggers only meta.json.
        handle_ssh_recording_message(
            &mut state,
            &mut ssh_mgr,
            &audit_channel,
            Some(audit_fd_sock_raw),
            Message::SshRecordingEnd {
                session_id: "ssh-ipc-test".to_string(),
                blake3_hex: "ab".repeat(32),
                total_bytes: 4096,
                total_events: 3,
                duration_secs: 1.0,
                width: 120,
                height: 40,
                meta_json_relative_path: "2026/07/ssh-ipc-test/meta.json".to_string(),
            },
        )
        .unwrap();

        handle.join().unwrap();

        // Audit must never create or write the proxy-owned media file.
        let cast_files: Vec<_> = walkdir(dir.path(), "session.cast");
        assert!(cast_files.is_empty(), "audit must not create session.cast");

        // Verify meta.json faithfully contains the proxy-provided seal.
        let meta_files: Vec<_> = walkdir(dir.path(), "meta.json");
        assert_eq!(meta_files.len(), 1, "Exactly one meta.json file");

        let meta_content = std::fs::read_to_string(&meta_files[0]).unwrap();
        let meta: serde_json::Value = serde_json::from_str(&meta_content).unwrap();
        assert_eq!(meta["format"], "asciicast-v2");
        assert_eq!(meta["blake3_hex"], "ab".repeat(32));
        assert_eq!(meta["total_bytes"], 4096);
        assert_eq!(meta["total_events"], 3);
        assert_eq!(meta["width"], 120);
        assert_eq!(meta["height"], 40);

        // Its digests wait for the log, `meta.json` with them.
        let sealed = state.sealed.pop_front().expect("noted");
        assert_eq!(
            (sealed.session_id.as_str(), sealed.protocol.as_str()),
            ("ssh-ipc-test", "ssh")
        );
        let of_meta = blake3::hash(meta_content.as_bytes()).to_hex().to_string();
        let named: Vec<_> = sealed
            .files
            .iter()
            .map(|f| (f.name.clone(), f.blake3.clone()))
            .collect();
        assert_eq!(
            named,
            [
                ("session.cast".to_string(), "ab".repeat(32)),
                ("meta.json".to_string(), of_meta)
            ]
        );
    }

    fn note(state: &mut ServiceState, session: &str, files: usize) {
        let files = (0..files).map(|n| (format!("{n:03}.mp4"), "ab".repeat(32)));
        note_sealed(state, (session, "rdp"), files, "{}");
    }

    /// The line of a recording is in the log before web hears of it, and a log
    /// that refuses it is asked again: web is told nothing meanwhile.
    #[test]
    fn attack_a_seal_the_log_does_not_hold_is_rejected() {
        let (_supervisor, broker) = IpcChannel::pair().unwrap();
        let (web, web_side) = IpcChannel::pair().unwrap();
        let to_web = Producer::of("t-seals", Some(web_side)).unwrap().unwrap();
        let path = tempfile::NamedTempFile::new().unwrap();
        // Opened for reading: every write fails.
        let mut state = logging_to(std::fs::File::open(path.path()).unwrap());
        note(&mut state, "s-1", 2);
        say_sealed(&broker, None, Some(&to_web), &mut state);
        assert_eq!(state.sealed.len(), 1, "it waits");
        assert!(to_web.answers.flush(Duration::from_secs(5)));
        assert!(web.try_recv().is_err(), "and web is not told");
        // Not asked again at once.
        let failed = state.events_failed;
        say_sealed(&broker, None, Some(&to_web), &mut state);
        assert_eq!(state.events_failed, failed);

        state.worm = logging_to(std::fs::File::create(path.path()).unwrap()).worm;
        state.seal_refused_at = None;
        note(&mut state, "s-2", shared::recording_seal::FILES_PER_MESSAGE);
        say_sealed(&broker, None, Some(&to_web), &mut state);
        assert!(state.sealed.is_empty());
        let log = std::fs::read_to_string(path.path()).unwrap();
        let lines: Vec<_> = log
            .lines()
            .filter(|l| l.contains("RecordingSealed"))
            .collect();
        assert_eq!(lines.len(), 2, "{log}");
        assert!(lines[0].contains("s-1") && lines[1].contains("s-2"));
        assert!(lines.iter().all(|l| l.contains("list_blake3")));
        // A long list comes in several messages.
        let told: Vec<(String, usize)> = (0..3)
            .map(|_| match web.recv().unwrap() {
                Message::RecordingSealed {
                    session_id,
                    protocol,
                    files,
                } => {
                    assert_eq!(protocol, "rdp");
                    (session_id, files.len())
                }
                other => panic!("{other:?}"),
            })
            .collect();
        let most = shared::recording_seal::FILES_PER_MESSAGE;
        assert_eq!(
            told,
            [
                ("s-1".to_string(), 3),
                ("s-2".to_string(), most),
                ("s-2".to_string(), 1)
            ]
        );
    }

    /// SECURITY: a web that reads nothing holds no line back, and what it was
    /// told already is not told again.
    #[test]
    fn attack_a_web_that_does_not_read_holds_no_line_back() {
        let (_supervisor, broker) = IpcChannel::pair().unwrap();
        struct Deaf(std::cell::Cell<usize>, std::cell::RefCell<Vec<usize>>);
        impl Peer for Deaf {
            fn read_fd(&self) -> RawFd {
                -1
            }
            fn recv(&self) -> shared::ipc::Result<Message> {
                Err(shared::ipc::IpcError::ConnectionClosed)
            }
            fn answer(&self, message: &Message) -> Result<()> {
                let left = self.0.get();
                if left == 0 {
                    anyhow::bail!("full");
                }
                self.0.set(left - 1);
                if let Message::RecordingSealed { files, .. } = message {
                    self.1.borrow_mut().push(files.len());
                }
                Ok(())
            }
        }
        let path = tempfile::NamedTempFile::new().unwrap();
        let mut state = logging_to(std::fs::File::create(path.path()).unwrap());
        let most = shared::recording_seal::FILES_PER_MESSAGE;
        note(&mut state, "long", 2 * most);
        note(&mut state, "next", 1);
        let web = Deaf(1.into(), Vec::new().into());
        say_sealed(&broker, None, Some(&web), &mut state);
        let log = std::fs::read_to_string(path.path()).unwrap();
        assert_eq!(log.matches("recording_sealed").count(), 2, "{log}");
        assert_eq!(state.sealed.len(), 2, "both wait for web");
        web.0.set(10);
        state.seal_refused_at = None;
        say_sealed(&broker, None, Some(&web), &mut state);
        assert!(state.sealed.is_empty());
        assert_eq!(*web.1.borrow(), [most, most, 1, 2]);
        assert_eq!(state.events_persisted, 2, "one line each");
    }

    /// SECURITY: nobody else says that a recording was sealed, and a name or a
    /// digest that is none seals nothing. Nor does a proxy say that one was
    /// altered.
    #[test]
    fn forged_seals_are_rejected() {
        let (_supervisor, broker) = IpcChannel::pair().unwrap();
        for producer in [
            "web",
            "proxy_ssh",
            "proxy_rdp",
            "proxy_db",
            "proxy_mcp",
            "supervisor",
        ] {
            let (ours, theirs) = IpcChannel::pair().unwrap();
            let mut state = logging_to(tempfile::tempfile().unwrap());
            for event_type in [
                AuditEventType::RecordingSealed,
                AuditEventType::RecordingAltered,
            ] {
                let forged = Message::AuditEvent {
                    timestamp: 1,
                    event_type,
                    user_id: None,
                    session_id: Some("s".into()),
                    source_ip: None,
                    details: "{}".into(),
                };
                route_audit_event(&theirs, &broker, None, &mut state, forged, producer).unwrap();
                let taken = matches!(ours.recv().unwrap(), Message::AuditAck { .. });
                let web_found_it =
                    producer == "web" && event_type == AuditEventType::RecordingAltered;
                assert_eq!(taken, web_found_it, "{producer} {event_type:?}");
            }
            assert_eq!(state.events_persisted, u64::from(producer == "web"));
        }
        let mut state = ServiceState::default();
        for (name, digest) in [("../x", "ab".repeat(32)), ("001.mp4", "AB".repeat(32))] {
            let file = (name.to_string(), digest);
            note_sealed(&mut state, ("s", "rdp"), [file], "{}");
        }
        let twice = ["ab", "cd"].map(|d| ("001.mp4".to_string(), d.repeat(32)));
        note_sealed(&mut state, ("s", "rdp"), twice, "{}");
        assert!(state.sealed.is_empty());
        for n in 0..SEALS_WAITING + 5 {
            note(&mut state, &n.to_string(), 0);
        }
        assert_eq!(state.sealed.len(), SEALS_WAITING, "what waits is bounded");
        assert_eq!(state.sealed[0].session_id, "5");
    }

    /// A proxy supplies the metadata path. Without the check it could
    /// point the audit service, which may rewrite metadata, at the
    /// `session.json` of an IACS session or at a capture.
    #[test]
    fn attack_recording_end_with_a_non_meta_path_requests_no_file() {
        let (supervisor_channel, audit_channel) = IpcChannel::pair().unwrap();
        let mut state = ServiceState::default();
        let mut ssh_mgr = Some(SshRecordingManager::new());

        for path in [
            "2026/07/victim/session.json",
            "2026/07/victim/channels/001.pcap.gz",
            "2026/07/victim/session.cast",
            "2026/07/victim/meta.json.bak",
            "meta.json",
        ] {
            handle_ssh_recording_message(
                &mut state,
                &mut ssh_mgr,
                &audit_channel,
                None,
                Message::SshRecordingEnd {
                    session_id: "victim".to_string(),
                    blake3_hex: "ab".repeat(32),
                    total_bytes: 1,
                    total_events: 1,
                    duration_secs: 1.0,
                    width: 80,
                    height: 24,
                    meta_json_relative_path: path.to_string(),
                },
            )
            .unwrap();
            assert!(
                supervisor_channel.try_recv().is_err(),
                "{path}: no file may be requested from the supervisor"
            );
        }
        assert_eq!(state.requests_failed, 5);
        assert!(names_meta_json("2026/07/victim/meta.json"));
    }

    #[test]
    fn attack_rdp_recording_end_with_a_non_meta_path_requests_no_file() {
        let (supervisor_channel, audit_channel) = IpcChannel::pair().unwrap();
        let mut state = ServiceState::default();
        let mut recording_mgr = Some(RecordingManager::new());
        handle_recording_message(
            &mut state,
            &mut recording_mgr,
            &audit_channel,
            None,
            Message::RdpRecordingEnd {
                session_id: "victim".to_string(),
                segments: Vec::new(),
                meta_json_relative_path: "2026/07/victim/session.json".to_string(),
                total_frames: 0,
                total_bytes: 0,
            },
        )
        .unwrap();
        assert!(supervisor_channel.try_recv().is_err());
        assert_eq!(state.requests_failed, 1);
    }

    /// The source of a lease is the pipe, fixed by the handler. No
    /// handler may take it from a message.
    #[test]
    fn test_lease_source_is_fixed_per_handler() {
        let source = prod_source();
        let handlers = [
            ("\nfn handle_recording_message(", "Service::ProxyRdp"),
            ("\nfn handle_ssh_recording_message(", "Service::ProxySsh"),
            ("\nfn handle_iacs_recording_message(", "Service::ProxyIacs"),
            ("\nfn finish_iacs_session_end(", "Service::ProxyIacs"),
        ];
        for (handler, expected) in handlers {
            let body = source.split(handler).nth(1).expect(handler);
            let end = body.find("\n}\n").expect("the function closes");
            let body = &body[..end];
            let leases = body.matches("request_file_from_supervisor(").count();
            assert!(leases > 0, "{handler} leases a file");
            assert_eq!(
                body.matches(expected).count(),
                leases,
                "{handler}: every lease names {expected}"
            );
            for other in [
                "Service::ProxyRdp",
                "Service::ProxySsh",
                "Service::ProxyIacs",
            ] {
                if other != expected {
                    assert!(!body.contains(other), "{handler} must not name {other}");
                }
            }
        }
        assert!(
            !source.contains("Message::RecordingFileRequest"),
            "audit asks through AuditRecordingFileRequest only"
        );
    }

    /// Both handlers that take a metadata path from a proxy check it.
    #[test]
    fn test_proxy_supplied_meta_paths_are_checked() {
        let source = prod_source();
        // The body of each match arm, up to the next arm of the same match.
        for arm in [
            "\n        Message::RdpRecordingEnd {\n",
            "\n        Message::SshRecordingEnd {\n",
            "\n        Message::SftpRecordingEnd {\n",
        ] {
            assert_eq!(source.matches(arm).count(), 1, "one arm for {arm:?}");
            let body = source.split(arm).nth(1).expect("counted above");
            let end = body.find("\n        }\n").expect("the arm closes");
            let body = &body[..end];
            let lease = body
                .find("request_file_from_supervisor(")
                .unwrap_or_else(|| panic!("{arm:?} leases a file"));
            let check = body
                .find("names_meta_json(&meta_json_relative_path)")
                .unwrap_or_else(|| panic!("{arm:?} must check the path"));
            assert!(check < lease, "{arm:?}: check before lease");
        }
    }

    fn walkdir(root: &std::path::Path, filename: &str) -> Vec<std::path::PathBuf> {
        let mut results = Vec::new();
        fn visit(dir: &std::path::Path, filename: &str, results: &mut Vec<std::path::PathBuf>) {
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        visit(&path, filename, results);
                    } else if path.file_name().and_then(|n| n.to_str()) == Some(filename) {
                        results.push(path);
                    }
                }
            }
        }
        visit(root, filename, &mut results);
        results
    }

    // ==================== SSH Recording Structural Tests ====================

    #[test]
    fn test_ssh_recording_handler_exists() {
        let source = prod_source();
        assert!(
            source.contains("fn handle_ssh_recording_message"),
            "handle_ssh_recording_message function must exist"
        );
    }

    #[test]
    fn test_ssh_recording_main_loop_polls_ssh_channel() {
        let source = prod_source();
        let main_loop = source.find("fn main_loop").expect("main_loop must exist");
        let main_loop_source = &source[main_loop..];
        assert!(
            main_loop_source.contains("ssh_poll_idx"),
            "main_loop must poll the SSH recording channel"
        );
    }

    #[test]
    fn test_ssh_recording_env_vars_cleaned() {
        let source = prod_source();
        assert!(
            source.contains("remove_var(\"VAUBAN_PROXY_SSH_IPC_READ\")"),
            "SSH IPC env vars must be cleaned up"
        );
        assert!(
            source.contains("remove_var(\"VAUBAN_PROXY_SSH_IPC_WRITE\")"),
            "SSH IPC env vars must be cleaned up"
        );
    }

    #[test]
    fn test_iacs_recording_handler_exists() {
        let source = prod_source();
        assert!(
            source.contains("fn handle_iacs_recording_message"),
            "handle_iacs_recording_message function must exist"
        );
    }

    #[test]
    fn test_iacs_recording_main_loop_polls_iacs_channel() {
        let source = prod_source();
        let main_loop = source.find("fn main_loop").expect("main_loop must exist");
        let main_loop_source = &source[main_loop..];
        assert!(
            main_loop_source.contains("iacs_poll_idx"),
            "main_loop must poll the IACS recording channel"
        );
    }

    /// MFA fail-closed (`emit_critical`, 5 s) must not hang forever when the
    /// supervisor broker is wedged: broker waits are capped below that budget.
    #[test]
    fn test_supervisor_broker_timeout_below_web_critical_ack() {
        assert!(
            vauban_audit::production_broker_budget_is_safe(),
            "lib budget pair must stay safe"
        );
        assert!(
            SUPERVISOR_BROKER_TIMEOUT.as_secs() < vauban_audit::WEB_CRITICAL_ACK_TIMEOUT_SECS,
            "SUPERVISOR_BROKER_TIMEOUT must be < web CRITICAL_ACK_TIMEOUT"
        );
        let source = prod_source();
        assert!(
            source.contains("SUPERVISOR_BROKER_TIMEOUT"),
            "broker waits must use SUPERVISOR_BROKER_TIMEOUT"
        );
        assert!(
            source.contains("fn recv_from_supervisor_until"),
            "timed supervisor recv helper must exist"
        );
        assert!(
            source.contains("fn drain_web_audit_channel"),
            "web AuditEvent priority drain must exist"
        );
    }

    /// Durable append Ack must not wait on seal/rotate (supervisor FD broker).
    #[test]
    fn test_audit_ack_sent_before_rotate_segment() {
        let source = prod_source();
        let fn_start = source
            .find("fn handle_audit_event")
            .expect("handle_audit_event must exist");
        let body = &source[fn_start..];
        let ack = body
            .find("Message::AuditAck")
            .expect("AuditAck send must exist");
        let rotate = body
            .find("rotate_segment(")
            .expect("rotate_segment call must exist");
        assert!(
            ack < rotate,
            "AuditAck must be sent before rotate_segment to avoid HOL-blocking MFA"
        );
    }

    #[test]
    fn test_iacs_recording_env_vars_cleaned() {
        let source = prod_source();
        assert!(
            source.contains("remove_var(\"VAUBAN_PROXY_IACS_IPC_READ\")"),
            "IACS IPC env vars must be cleaned up"
        );
    }

    #[test]
    fn test_mcp_worm_channel_is_polled() {
        let source = prod_source();
        assert!(
            source.contains("VAUBAN_PROXY_MCP_IPC_READ"),
            "audit must open the ProxyMcp -> Audit pipe"
        );
        assert!(
            source.contains("remove_var(\"VAUBAN_PROXY_MCP_IPC_READ\")"),
            "MCP IPC env vars must be cleaned up"
        );
        assert!(
            source.contains("Proxy-MCP IPC channel available for WORM events"),
            "MCP WORM channel must be logged when attached"
        );
        let poll = source
            .find("let mcp_poll_idx")
            .expect("MCP audit channel must be polled");
        let arm = &source[poll..];
        // rustfmt splits the call once the producer label is an argument.
        let compact: String = arm.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(
            compact.contains("route_audit_event(mcp_ch,"),
            "MCP AuditEvent must be sealed on the WORM path"
        );
        assert!(
            arm.contains("\"proxy_mcp\""),
            "MCP channel must stamp the proxy_mcp producer"
        );
    }

    #[test]
    fn test_db_worm_channel_is_polled() {
        let source = prod_source();
        assert!(
            source.contains("VAUBAN_PROXY_DB_IPC_READ"),
            "audit must open the ProxyDb -> Audit pipe"
        );
        for direction in ["READ", "WRITE"] {
            assert!(
                source.contains(&format!("remove_var(\"VAUBAN_PROXY_DB_IPC_{direction}\")")),
                "SQL IPC env vars must be cleaned up ({direction})"
            );
        }
        assert!(
            source.contains("Proxy-DB IPC channel available for WORM events"),
            "SQL WORM channel must be logged when attached"
        );
        let poll = source
            .find("let db_poll_idx")
            .expect("SQL audit channel must be polled");
        let arm = &source[poll..];
        let compact: String = arm.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(
            compact.contains("route_audit_event(db_ch,"),
            "SQL AuditEvent must be sealed on the WORM path"
        );
        assert!(
            arm.contains("\"proxy_db\""),
            "SQL channel must stamp the proxy_db producer"
        );
        // Anything else on that pipe is refused, not routed.
        assert!(arm.contains("unexpected message on Proxy-DB audit channel"));
    }

    #[test]
    fn handle_audit_event_receives_channel_label() {
        let source = prod_source();
        let start = source
            .find("fn handle_audit_event")
            .expect("handle_audit_event");
        let body = &source[start..];
        assert!(
            body.contains("producer: &'static str"),
            "the handler must take the channel label"
        );
        assert!(
            body.contains("producer: Some(producer.to_string())"),
            "the label must be stored on the WORM record"
        );
        for label in [
            "proxy_rdp",
            "proxy_ssh",
            "proxy_iacs",
            "proxy_mcp",
            "proxy_db",
            "web",
        ] {
            assert!(
                source.contains(&format!("\"{label}\"")),
                "route_audit_event must pass {label}"
            );
        }
    }

    #[test]
    fn forged_audit_event_type_is_rejected() {
        let (client, service) = IpcChannel::pair().unwrap();
        let mut state = ServiceState {
            worm: Some(tempfile_worm()),
            ..ServiceState::default()
        };
        handle_audit_event(
            &service,
            &service,
            None,
            &mut state,
            7,
            AuditEventType::SessionStart,
            None,
            None,
            None,
            "{}".into(),
            "web",
        )
        .unwrap();
        assert_eq!(state.events_persisted, 0);
        assert_eq!(state.worm.as_ref().unwrap().records_in_segment(), 0);
        assert!(
            matches!(
                client.recv().unwrap(),
                Message::AuditNack { timestamp: 7, .. }
            ),
            "an off-list type must be nacked"
        );
    }

    #[test]
    fn e2e_web_and_proxy_events_remain_sealed() {
        use std::io::Cursor;
        use vauban_audit::worm::verify_reader;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("seg.jsonl");
        let file = std::fs::File::create(&path).unwrap();
        let key = SigningKey::from_bytes(&[9u8; 32]);
        let mut state = ServiceState {
            worm: Some(WormLog::new(file, "seg.jsonl".into(), GENESIS_HASH, 0)),
            ..ServiceState::default()
        };
        let (client, service) = IpcChannel::pair().unwrap();
        for (producer, event_type) in [
            ("web", AuditEventType::AuthSuccess),
            ("proxy_ssh", AuditEventType::AuthFailure),
        ] {
            handle_audit_event(
                &service,
                &service,
                None,
                &mut state,
                42,
                event_type,
                None,
                None,
                None,
                producer.into(),
                producer,
            )
            .unwrap();
            assert!(matches!(
                client.recv().unwrap(),
                Message::AuditAck { timestamp: 42 }
            ));
        }
        state.worm.as_mut().unwrap().seal(&key, 43).unwrap();
        drop(state.worm.take());
        let bytes = std::fs::read(&path).unwrap();
        let report = verify_reader(
            Cursor::new(bytes.as_slice()),
            GENESIS_HASH,
            0,
            &key.verifying_key(),
        )
        .expect("web and proxy events must still seal");
        assert_eq!(report.events, 2);
        assert_eq!(report.seals, 1);
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains("\"producer\":\"web\""));
        assert!(text.contains("\"producer\":\"proxy_ssh\""));
    }

    #[test]
    fn production_emitters_are_allowlisted() {
        let found = production_audit_event_types();
        assert!(
            found.len() > 20,
            "inventory walk found too few emitters: {found:?}"
        );
        assert!(
            !found.contains("SessionStart"),
            "SessionStart is the forged type and must stay off the production inventory"
        );
        let mut missing = Vec::new();
        for name in &found {
            let Some(event_type) = audit_event_type_from_name(name) else {
                missing.push(name.clone());
                continue;
            };
            if !audit_event_type_allowed(event_type) {
                missing.push(name.clone());
            }
        }
        assert!(
            missing.is_empty(),
            "production emitters missing from the allowlist: {missing:?}"
        );
    }

    fn production_audit_event_types() -> std::collections::BTreeSet<String> {
        let workspace = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let roots = [
            "vauban-web/src",
            "vauban-proxy-ssh/src",
            "vauban-proxy-rdp/src",
            "vauban-proxy-iacs/src",
            "vauban-proxy-mcp/src",
            "vauban-access/src",
            "vauban-vault/src",
            "vauban-supervisor/src",
        ];
        let mut found = std::collections::BTreeSet::new();
        for rel in roots {
            let dir = workspace.join(rel);
            assert!(dir.is_dir(), "missing emitter tree {}", dir.display());
            walk_audit_types(&dir, &mut found);
        }
        found
    }

    fn walk_audit_types(dir: &std::path::Path, found: &mut std::collections::BTreeSet<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if path.is_dir() {
                walk_audit_types(&path, found);
                continue;
            }
            if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
                continue;
            }
            let Ok(src) = std::fs::read_to_string(&path) else {
                continue;
            };
            let src = strip_cfg_test(&src);
            let needle = "AuditEventType::";
            let mut rest = src.as_str();
            while let Some(idx) = rest.find(needle) {
                let after = &rest[idx + needle.len()..];
                let name: String = after
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if name.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                    && name != "ALL"
                    && name != "COUNT"
                {
                    found.insert(name);
                }
                rest = &rest[idx + needle.len()..];
            }
        }
    }

    fn strip_cfg_test(src: &str) -> String {
        let mut out = String::with_capacity(src.len());
        let mut i = 0;
        let marker = "#[cfg(test)]";
        while i < src.len() {
            if src[i..].starts_with(marker)
                && let Some(rel) = src[i + marker.len()..].find('{')
                && !src[i + marker.len()..i + marker.len() + rel].contains(';')
            {
                let start = i + marker.len() + rel;
                let bytes = src.as_bytes();
                let mut depth = 0;
                let mut j = start;
                while j < bytes.len() {
                    match bytes[j] {
                        b'{' => depth += 1,
                        b'}' => {
                            depth -= 1;
                            if depth == 0 {
                                j += 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                    j += 1;
                }
                i = j;
                continue;
            }
            let ch = src[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn audit_event_type_from_name(name: &str) -> Option<AuditEventType> {
        AuditEventType::ALL
            .iter()
            .copied()
            .find(|event| format!("{event:?}") == name)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(5))]

        #[test]
        fn proptest_off_list_event_types_are_nacked(idx in 0usize..5) {
            use super::*;
            let event_type = [
                AuditEventType::SessionStart,
                AuditEventType::SessionEnd,
                AuditEventType::CommandExecuted,
                AuditEventType::PolicyChange,
                AuditEventType::MfaReset,
            ][idx];
            let (client, service) = IpcChannel::pair().unwrap();
            let mut state = ServiceState {
                worm: Some(tempfile_worm()),
                ..ServiceState::default()
            };
            handle_audit_event(
                &service,
                &service,
                None,
                &mut state,
                11,
                event_type,
                None,
                None,
                None,
                "{}".into(),
                "proxy_rdp",
            )
            .unwrap();
            let nacked = matches!(
                client.recv().unwrap(),
                Message::AuditNack { timestamp: 11, .. }
            );
            prop_assert!(nacked);
            prop_assert_eq!(state.events_persisted, 0);
            prop_assert_eq!(state.worm.as_ref().unwrap().records_in_segment(), 0);
        }
    }

    // ==================== SFTP journal seal ====================

    #[test]
    fn sftp_meta_json_carries_the_seal_of_the_journal() {
        let text = serialize_sftp_meta_json(&"cd".repeat(32), 2048, 17, 61_500, false);
        let meta: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(meta["format"], "sftp-jsonl-v1");
        assert_eq!(meta["blake3_hex"], "cd".repeat(32));
        assert_eq!(meta["total_bytes"], 2048);
        assert_eq!(meta["total_events"], 17);
        assert_eq!(meta["duration_ms"], 61_500);
        assert_eq!(meta["duration_secs"], 61.5);
        assert_eq!(meta["partial"], false);
        let partial = serialize_sftp_meta_json("00", 1, 1, 0, true);
        assert!(partial.contains("\"partial\": true"));
    }

    /// The seal of a SQL journal names the format of its engine, the
    /// one the hydrator expects for that engine, and has the fields of
    /// the SFTP seal.
    #[test]
    fn sql_seal_names_the_format_of_its_engine() {
        for engine in shared::db_mandate::Engine::ALL {
            let seal =
                serialize_db_meta_json(engine.recording_format(), "ab12", 2048, 17, 1500, false);
            let value: serde_json::Value = serde_json::from_str(&seal).unwrap();
            assert_eq!(value["format"], engine.recording_format());
            assert_eq!(value["blake3_hex"], "ab12");
            assert_eq!(value["total_bytes"], 2048);
            assert_eq!(value["total_events"], 17);
            assert_eq!(value["duration_ms"], 1500);
            assert_eq!(value["partial"], false);
        }
        let partial = serialize_db_meta_json("postgres-jsonl-v1", "", 0, 0, 0, true);
        assert!(partial.contains("\"partial\": true"));
    }

    /// The handler writes a seal for a known engine and a `meta.json`
    /// path, and refuses the rest before asking for any file.
    #[test]
    fn attack_forged_sql_seal_is_refused_before_any_file_is_asked() {
        let src = include_str!("main.rs");
        let body = src
            .split("fn handle_db_recording_end(")
            .nth(1)
            .and_then(|rest| rest.split("\nfn ").next())
            .unwrap();
        let engine = body.find("Engine::from_protocol(&protocol)").unwrap();
        let path = body
            .find("names_meta_json(&meta_json_relative_path)")
            .unwrap();
        let lease = body.find("request_file_from_supervisor(").unwrap();
        assert!(engine < lease && path < lease);
        assert!(body.contains("Service::ProxyDb"));
        assert!(names_meta_json("2026/12/s-1/meta.json"));
        assert!(!names_meta_json("2026/12/s-1/session.postgres.jsonl"));
    }

    #[test]
    fn sftp_recording_format_matches_the_shared_constant() {
        let shared_src = include_str!("../../shared/src/sftp_mandate.rs");
        assert!(shared_src.contains(&format!(
            "pub const RECORDING_FORMAT: &str = \"{SFTP_RECORDING_FORMAT}\";"
        )));
    }

    #[test]
    fn forged_sftp_meta_path_is_rejected() {
        // A proxy that names another file than a meta.json gets nothing
        // written: the handler returns before any lease.
        let (audit_channel, supervisor_channel) = shared::ipc::IpcChannel::pair().unwrap();
        let mut state = ServiceState::default();
        let mut ssh_mgr = Some(SshRecordingManager::new());
        for path in [
            "2026/11/sess/session.sftp.jsonl",
            "2026/11/sess/session.json",
            "../../etc/meta.json.d/x",
            "2026/11/sess/meta.json.bak",
        ] {
            handle_ssh_recording_message(
                &mut state,
                &mut ssh_mgr,
                &audit_channel,
                None,
                Message::SftpRecordingEnd {
                    session_id: "sess".to_string(),
                    blake3_hex: "ab".repeat(32),
                    total_bytes: 10,
                    total_events: 2,
                    duration_ms: 5,
                    partial: false,
                    meta_json_relative_path: path.to_string(),
                },
            )
            .unwrap();
        }
        assert_eq!(state.requests_failed, 4);
        assert_eq!(state.requests_processed, 0);
        assert!(
            supervisor_channel.try_recv().is_err(),
            "no lease was requested for a forged path"
        );
    }
}
