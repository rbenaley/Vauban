// Relax strict clippy lints in test code where unwrap/expect/panic are idiomatic.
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

//! Vauban MCP L7 proxy — Streamable HTTP gateway.
//!
//! Capsicum leaf. Upstream bytes travel only on a supervisor-brokered FD.
//! When spawned by vauban-supervisor, also services the control channel
//! (Ping/Pong/Drain/Shutdown) on a background task.

#[cfg(test)]
mod mcp_attack_e2e_tests;
#[cfg(test)]
mod mcp_client_tests;
#[cfg(test)]
mod mcp_control_tests;
#[cfg(test)]
mod mcp_discover_e2e_tests;
#[cfg(test)]
mod mcp_fix_e2e_tests;
#[cfg(test)]
mod mcp_gap_tests;
#[cfg(test)]
mod mcp_limits_tests;
#[cfg(test)]
mod mcp_main_tests;
#[cfg(test)]
mod mcp_mission_tests;
#[cfg(test)]
mod mcp_pyramid_tests;
#[cfg(test)]
mod mcp_relay_tests;
#[cfg(test)]
mod mcp_secret_binding_tests;
#[cfg(test)]
mod mcp_stop_tests;
#[cfg(test)]
mod mcp_visit_tests;
#[cfg(test)]
mod mcp_watch_tests;
#[cfg(test)]
mod mcp_wire_tests;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod test_upstream;

mod agent_view;
mod asset_holds;
mod async_ipc;
mod audit;
mod data_pipe;
mod discover_list;
mod drift_report;
mod fd_passing;
mod hitl_requests;
mod identity_jwt;
mod mandate;
mod mcp_recording;
mod mission_drift;
mod mission_memory;
mod protocol_version;
mod refusal_flood;
mod relay_busy;
mod relay_recheck;
mod request_body;
mod rpc_codes;
mod sealed_step;
mod server_compare;
mod server_error;
mod server_watch;
mod spelling;
mod tls_pin;
mod tool_constraints;
mod tool_drift;
mod tool_pages;
mod tunnel;
mod upstream_http;
mod upstream_rebroker;
mod vault;
mod visit_policy;

use anyhow::Result;
use audit::{McpAudit, open_audit_channel, spawn_audit_writer};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Extension, Request, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use data_pipe::{DataLoopPoll, McpIngress};
use fd_passing::{FdPassingState, PendingConnections, claim_pending_wait, owned_fd_to_tcp_stream};
use hitl_requests::handle_mcp_hitl_decision;
use mcp_recording::RecordingLeaseReq;
use serde_json::{Value, json};
#[cfg(test)]
use server_compare::compare_server_cards;
use server_compare::{
    SERVER_SESSION_RENEWED, raise_signal, record_on_visits, report_instructions_drift,
    watch_periodically,
};
use shared::access_guard::{AccessGuard, AccessGuardMetrics, AccessGuardWiring, PROTOCOL_MCP};
use shared::ipc::IpcChannel;
use shared::mcp_policy::OPEN_TERMINATED;
use shared::messages::{ControlMessage, Message, ServiceStats};
use shared::pipe_store::EXIT_CODE_RESPAWN;
use shared::sandbox as capsicum;
use shared::session_token::proxy_gate as session_token_gate;
use std::collections::{HashMap, HashSet, VecDeque};
use std::os::unix::io::RawFd;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, mpsc, oneshot};
use tool_constraints::{
    ArgsRefusal, ToolConstraint, merge_constraints_tighten, parse_constraints_json,
    validate_tool_args,
};
use tracing::{debug, error, info, warn};
use upstream_http::UpstreamError;
use upstream_rebroker::McpUpstreamRebroker;
use vault::{UpstreamBearer, VaultDecryptClient, materialise_upstream_bearer};
use visit_policy::{
    ClientInfo, HITL_MAX_PENDING_PER_SESSION, HitlPending, HitlStatus, args_blake3,
    extract_pending_id, hitl_decision_blocked, hitl_pending_ttl_secs, purge_expired_hitl,
    retire_spent_plan_tickets, validate_on_exceed,
};

/// Lightweight AccessGuard metrics for the MCP proxy (Droits / M4).
struct McpAccessMetrics {
    granted: AtomicU64,
    denied: AtomicU64,
    timeout: AtomicU64,
    ipc_error: AtomicU64,
}

impl McpAccessMetrics {
    fn new() -> Self {
        Self {
            granted: AtomicU64::new(0),
            denied: AtomicU64::new(0),
            timeout: AtomicU64::new(0),
            ipc_error: AtomicU64::new(0),
        }
    }
}

impl AccessGuardMetrics for McpAccessMetrics {
    fn record_granted(&self) {
        self.granted.fetch_add(1, Ordering::Relaxed);
    }
    fn record_denied(&self) {
        self.denied.fetch_add(1, Ordering::Relaxed);
    }
    fn record_timeout(&self) {
        self.timeout.fetch_add(1, Ordering::Relaxed);
    }
    fn record_ipc_error(&self) {
        self.ipc_error.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
use protocol_version::PROTOCOL_VERSIONS;
/// The methods an agent may send. `tools/list` and `ping` are answered by
/// Vauban; the others reach the server.
const SUPPORTED_METHODS: &[&str] = &[
    "initialize",
    "notifications/initialized",
    PING,
    "tools/list",
    "tools/call",
];

/// Is the connection alive (MCP base protocol): the receiver must answer
/// at once with an empty result.
const PING: &str = "ping";

#[derive(Debug)]
struct Session {
    session_id: String,
    vbw_hash: String,
    expires_at: f64,
    allowed_tools: Option<Vec<String>>,
    envelope_max: u32,
    envelope_window: u32,
    on_exceed: String,
    call_times: VecDeque<f64>,
    /// When the visit's policy refusals of the last minute happened
    /// (`refusal_flood`).
    policy_refusals: VecDeque<f64>,
    terminated: bool,
    /// Sentence shown on the next call when an access rule change closed
    /// this visit. Other cuts leave this empty and answer `session_terminated`.
    close_message: Option<String>,
    /// Reversible pause (`tools/call` → `-32031`).
    suspended: bool,
    /// Pauses asked, one asked by a person during another included: a pause
    /// that could not be recorded undoes itself only when it is the last.
    pauses_asked: u64,
    justification: String,
    /// Web user UUID when opened via supervisor IPC; empty for local register.
    user_id: Option<String>,
    api_key_id: Option<String>,
    /// Access-rule asset UUID (Mission Seal `sealed_digest` bind). Lab
    /// HTTP register may leave this empty.
    asset_id: Option<String>,
    /// Per-session upstream MCP URL (`http://host:port/mcp`). Falls
    /// back to the process-wide `UPSTREAM_URL` when empty.
    upstream_url: Option<String>,
    /// Upstream bearer materialised via VaultDecrypt at open (never
    /// plaintext from web IPC). Forwarded as `Authorization: Bearer`.
    /// `None` when the asset has no secret. Hop 1 materialises it via Vault.
    upstream_bearer: Option<UpstreamBearer>,
    /// Brokered upstream (SCM_RIGHTS): plaintext HTTP or TLS+SPKI.
    upstream_stream: Option<Arc<upstream_http::Upstream>>,
    /// Hop-1 SessionToken bytes — re-presented on IACS-style re-broker.
    session_token: zeroize::Zeroizing<Vec<u8>>,
    upstream_host: String,
    upstream_port: u16,
    /// SPKI pin (`SHA256:<b64>`) when TLS is enabled; None for lab HTTP.
    upstream_tls_spki_pin: Option<String>,
    /// Per-tool arg constraints for destructive tools (M10). Empty = no extra gate.
    tool_constraints: HashMap<String, ToolConstraint>,
    /// Pin from first successful `initialize` (09 §6).
    client_info: Option<ClientInfo>,
    /// ClientInfo pin is always on.
    clientinfo_pin: bool,
    /// In-flight HITL pendings keyed by pending_id.
    hitl_pendings: HashMap<String, HitlPending>,
    /// Active Mission Seal mandate (post-Approve). Display / lab fallback.
    /// Supervised CheckStep SoT is vauban-access.
    mandate: Option<mandate::MandateState>,
    /// Approved tools whose live definition drifted this visit:
    /// hidden from `tools/list`, `tools/call` → `-32002`.
    quarantined: HashSet<String>,
    /// Approved upstream-instructions fingerprint frozen at open.
    approved_instructions_fp: Option<String>,
    /// Approved upstream-instructions text frozen at open: what the agent
    /// reads, whatever the server sends now.
    approved_instructions_text: Option<String>,
    /// Server card kept at discovery: each agent's `initialize` is
    /// compared with it (a change is a signal).
    server_card: Option<Value>,
    /// Instructions drift already reported to web for this visit.
    instructions_drift_notified: bool,
    /// The first `initialize` of this visit started its comparison.
    compared_at_open: bool,
    /// `direct` or `tunnel`. Frozen at `McpSessionOpen`.
    transport: String,
    /// Production visits treat every unsealed `tools/call` as Require plan.
    require_seal: bool,
    /// Who the upstream is told is calling, when the asset asks for it.
    /// Frozen at `McpSessionOpen`; `None` sends nothing.
    identity: Option<Arc<upstream_http::ForwardedIdentity>>,
    /// When the visit ended (unix seconds); the sweep forgets it later.
    ended_at: Option<f64>,
    /// What its missions left behind: calls held back, calls barred, the
    /// drift ([`mission_memory`]).
    memory: mission_memory::MissionMemory,
    /// Set on a request's copy only: the server cannot be verified, every
    /// tool is refused (`asset_holds`).
    server_unverifiable: bool,
}

/// How long an ended visit's row is kept so its old bearer still reads
/// `-32004` with its sentence; then it is forgotten (`-32003`).
const ENDED_VISIT_KEEP_SECS: f64 = 900.0;

impl Session {
    /// A copy of the visit for one request (`Session` holds no handle
    /// that must stay unique, but is not `Clone` so copies stay explicit).
    fn clone_snapshot(&self) -> Session {
        Session {
            session_id: self.session_id.clone(),
            vbw_hash: self.vbw_hash.clone(),
            expires_at: self.expires_at,
            allowed_tools: self.allowed_tools.clone(),
            envelope_max: self.envelope_max,
            envelope_window: self.envelope_window,
            on_exceed: self.on_exceed.clone(),
            call_times: self.call_times.clone(),
            policy_refusals: self.policy_refusals.clone(),
            terminated: self.terminated,
            close_message: self.close_message.clone(),
            suspended: self.suspended,
            pauses_asked: self.pauses_asked,
            justification: self.justification.clone(),
            user_id: self.user_id.clone(),
            api_key_id: self.api_key_id.clone(),
            asset_id: self.asset_id.clone(),
            upstream_url: self.upstream_url.clone(),
            upstream_bearer: self.upstream_bearer.clone(),
            upstream_stream: self.upstream_stream.clone(),
            session_token: self.session_token.clone(),
            upstream_host: self.upstream_host.clone(),
            upstream_port: self.upstream_port,
            upstream_tls_spki_pin: self.upstream_tls_spki_pin.clone(),
            tool_constraints: self.tool_constraints.clone(),
            client_info: self.client_info.clone(),
            clientinfo_pin: self.clientinfo_pin,
            hitl_pendings: self.hitl_pendings.clone(),
            mandate: self.mandate.clone(),
            quarantined: self.quarantined.clone(),
            approved_instructions_fp: self.approved_instructions_fp.clone(),
            approved_instructions_text: self.approved_instructions_text.clone(),
            server_card: self.server_card.clone(),
            instructions_drift_notified: self.instructions_drift_notified,
            compared_at_open: self.compared_at_open,
            transport: self.transport.clone(),
            require_seal: self.require_seal,
            identity: self.identity.clone(),
            ended_at: self.ended_at,
            server_unverifiable: self.server_unverifiable,
            memory: self.memory.clone(),
        }
    }

    /// The row stays a while (old bearer → -32004 with its sentence);
    /// what the visit could still act with goes now: the brokered FD,
    /// the upstream secret, the hop-1 token, the identity it signs with,
    /// HITL calls, the mission, the per-tool constraints and the
    /// quarantine list.
    fn mark_terminated(&mut self) {
        self.terminated = true;
        self.ended_at.get_or_insert_with(unix_now);
        self.upstream_stream = None;
        self.upstream_bearer = None;
        self.identity = None;
        zeroize::Zeroize::zeroize(&mut *self.session_token);
        self.hitl_pendings.clear();
        self.mandate = None;
        self.memory.end();
        self.tool_constraints.clear();
        self.quarantined.clear();
        self.call_times.clear();
        self.policy_refusals.clear();
    }

    /// The sweep may drop this row: ended long enough ago, or expired
    /// long enough ago without anyone noticing.
    fn forgettable(&self, now: f64) -> bool {
        let ended = self
            .ended_at
            .is_some_and(|t| now - t > ENDED_VISIT_KEEP_SECS);
        ended || now - self.expires_at > ENDED_VISIT_KEEP_SECS
    }
}

#[derive(Clone)]
struct GatewayState {
    inner: Arc<Mutex<GatewayInner>>,
    audit: McpAudit,
    /// Fire-and-forget notifies toward vauban-web (HITL pending, etc.).
    web_notify_tx: Option<mpsc::UnboundedSender<Message>>,
    /// When wired (supervisor), Mission Seal PDP is vauban-access.
    access_guard: Option<Arc<AccessGuard>>,
    /// Mid-visit TcpConnect (same token). Set after FD socket is ready.
    rebroker: Arc<OnceLock<Arc<McpUpstreamRebroker>>>,
    upstream_timeouts: upstream_http::Timeouts,
    /// `VAUBAN_MCP_REQUIRE_SEAL` as read at boot. Web can only add a seal.
    require_seal_policy: bool,
    /// When each MCP server's cards may next be compared.
    server_watch: Arc<server_watch::ServerWatch>,
    /// Stale approvals and unverifiable servers, applied to every visit.
    asset_holds: Arc<asset_holds::AssetHolds>,
    /// Drift reports waiting for web's acknowledgement.
    drift_reports: Arc<drift_report::DriftReports>,
    /// How often an open server's cards are compared
    /// ([`server_watch::COMPARE_PERIOD`]; tests shorten it).
    compare_period: Duration,
    /// A few comparisons at a time in the whole proxy.
    compare_gate: Arc<tokio::sync::Semaphore>,
    /// How long one comparison may read (tests shorten it).
    compare_deadline: Duration,
    /// How long a discovery may take (`discover_list::DISCOVER_DEADLINE`).
    discover_deadline: Duration,
    /// Requests of each visit in flight ([`relay_busy::MAX_INFLIGHT_PER_VISIT`]).
    visit_slots: Arc<relay_busy::VisitSlots>,
}

/// Leaf seal policy from `VAUBAN_MCP_REQUIRE_SEAL`. Only an explicit
/// `false` / `0` turns it off; a missing value under the supervisor
/// is `true`.
fn require_seal_policy(env: Option<&str>, supervised: bool) -> bool {
    match env.map(str::trim) {
        Some("false") | Some("0") => false,
        Some(_) => true,
        None => supervised,
    }
}

fn effective_require_seal(policy: bool, from_web: bool) -> bool {
    policy || from_web
}

#[derive(Default)]
struct GatewayInner {
    sessions: HashMap<String, Session>,
    by_hash: HashMap<String, String>,
    alert_dedup: HashMap<String, f64>,
    /// `McpSessionCards` parts waiting for their open or update, by visit,
    /// with when the first part arrived.
    constraint_parts: HashMap<String, (shared::mcp_constraint_parts::Assembler, f64)>,
    /// `McpSessionSigningKey` blobs (vault ciphertext) waiting for their
    /// open, by visit, with when they arrived.
    signing_keys: HashMap<String, (vault::IdentityKey, f64)>,
    /// `McpDiscoverIdentity` waiting for their discovery.
    discover_identities: discover_list::WaitingIdentities,
    /// When one was last dropped, too many being waiting.
    discover_identity_dropped: Option<f64>,
    /// Visits with a message of web being applied (an open, an update, a
    /// HITL decision...), with web's later messages for them in arrival
    /// order, applied once it is done.
    busy_visits: HashMap<String, Vec<Message>>,
    /// HITL calls whose decision is being recorded: one decision at a
    /// time per call, so two never both reach the audit.
    hitl_deciding: HashSet<String>,
}

/// Most visits with constraint parts waiting at once.
const MAX_PENDING_PARTS_VISITS: usize = 64;
/// Parts not claimed by an open or update within this time are dropped.
const PARTS_KEEP_SECS: f64 = 120.0;

impl GatewayState {
    fn new(audit: McpAudit, web_notify_tx: Option<mpsc::UnboundedSender<Message>>) -> Self {
        if let Some(tx) = &web_notify_tx {
            audit.tell_web(tx.clone());
        }
        Self {
            inner: Arc::new(Mutex::new(GatewayInner::default())),
            audit,
            web_notify_tx,
            access_guard: None,
            rebroker: Arc::new(OnceLock::new()),
            upstream_timeouts: upstream_http::Timeouts::default(),
            require_seal_policy: false,
            server_watch: Arc::default(),
            asset_holds: Arc::default(),
            drift_reports: Arc::default(),
            compare_period: server_watch::COMPARE_PERIOD,
            compare_gate: Arc::new(tokio::sync::Semaphore::new(
                server_compare::COMPARE_CONCURRENCY,
            )),
            compare_deadline: server_compare::COMPARE_DEADLINE,
            discover_deadline: discover_list::DISCOVER_DEADLINE,
            visit_slots: Arc::default(),
        }
    }

    fn drop_session(&self, session_id: &str) {
        let mut g = self.lock_inner();
        if let Some(sess) = g.sessions.remove(session_id) {
            g.by_hash.remove(&sess.vbw_hash);
        }
    }

    /// Keep one `McpSessionCards` part. Old or excess waiting visits are
    /// dropped; a bad part spoils its visit's parts (the open is refused).
    fn keep_constraint_part(&self, msg: Message, now: f64) {
        let Message::McpSessionCards {
            session_id,
            part,
            parts,
            chunk,
        } = msg
        else {
            return;
        };
        let mut g = self.lock_inner();
        g.constraint_parts
            .retain(|_, (_, at)| now - *at <= PARTS_KEEP_SECS);
        if !g.constraint_parts.contains_key(&session_id)
            && g.constraint_parts.len() >= MAX_PENDING_PARTS_VISITS
        {
            warn!(session_id = %session_id, "constraint parts dropped: too many visits waiting");
            return;
        }
        let entry = g
            .constraint_parts
            .entry(session_id.clone())
            .or_insert_with(|| (Default::default(), now));
        if let Err(e) = entry.0.add(part, parts, chunk) {
            warn!(session_id = %session_id, error = %e, "constraint part refused");
            // A spoiled set can never finish: its open is refused.
            entry.0.spoil();
        }
    }

    /// Keep the signing key sent for a visit's coming open. Old or excess
    /// waiting keys are dropped (the open is then refused).
    fn keep_signing_key(&self, session_id: String, key: impl Into<vault::IdentityKey>, now: f64) {
        let mut g = self.lock_inner();
        g.signing_keys
            .retain(|_, (_, at)| now - *at <= PARTS_KEEP_SECS);
        if !g.signing_keys.contains_key(&session_id)
            && g.signing_keys.len() >= MAX_PENDING_PARTS_VISITS
        {
            warn!(session_id = %session_id, "signing key dropped: too many visits waiting");
            return;
        }
        g.signing_keys.insert(session_id, (key.into(), now));
    }

    /// The signing key sent for this visit, if one came; taken once.
    fn take_signing_key(&self, session_id: &str) -> vault::IdentityKey {
        self.lock_inner()
            .signing_keys
            .remove(session_id)
            .map(|(key, _)| key)
            .unwrap_or_default()
    }

    /// The constraints an open or update meant: itself, or the parts its
    /// marker names, whole and matching their digest.
    fn take_constraints(&self, session_id: &str, raw: String) -> Result<String, String> {
        let parts = self.lock_inner().constraint_parts.remove(session_id);
        let Some((n, digest)) = shared::mcp_constraint_parts::parse_marker(&raw) else {
            return Ok(raw);
        };
        let (assembler, _) = parts.ok_or_else(|| format!("0 of {n} constraint parts arrived"))?;
        assembler.finish(n, &digest)
    }

    /// Web's message for a visit busy with an earlier one waits for it;
    /// for a visit with nothing under way, the visit is marked busy and
    /// the message handed back, to be applied now.
    fn claim_visit(&self, session_id: &str, msg: Message) -> Option<Message> {
        let mut g = self.lock_inner();
        match g.busy_visits.get_mut(session_id) {
            Some(waiting) => {
                waiting.push(msg);
                None
            }
            None => {
                g.busy_visits.insert(session_id.to_string(), Vec::new());
                Some(msg)
            }
        }
    }

    /// A terminate for this visit arrived while it was opening.
    fn open_terminated(&self, session_id: &str) -> bool {
        self.lock_inner()
            .busy_visits
            .get(session_id)
            .is_some_and(|w| {
                w.iter()
                    .any(|m| matches!(m, Message::McpSessionTerminate { .. }))
            })
    }

    /// Why the visit ended while its recording was being created: the
    /// reason of the terminate that waits, or of its closed row. `None`
    /// while it lives.
    fn ended_while_recording(&self, session_id: &str) -> Option<String> {
        let g = self.lock_inner();
        let waiting = g.busy_visits.get(session_id).and_then(|w| {
            w.iter().find_map(|m| match m {
                Message::McpSessionTerminate { reason, .. } => Some(reason.clone()),
                _ => None,
            })
        });
        waiting.or_else(|| match g.sessions.get(session_id) {
            Some(sess) if !sess.terminated => None,
            _ => Some("terminated_while_opening".to_string()),
        })
    }

    /// The messages that waited for this visit; none left ends its busy
    /// mark (in the same lock, so no later message is left behind).
    fn next_waiting(&self, session_id: &str) -> Vec<Message> {
        let mut g = self.lock_inner();
        match g.busy_visits.get_mut(session_id) {
            Some(waiting) if !waiting.is_empty() => std::mem::take(waiting),
            _ => {
                g.busy_visits.remove(session_id);
                Vec::new()
            }
        }
    }

    fn notify_web(&self, msg: Message) {
        if let Some(ref tx) = self.web_notify_tx
            && let Err(e) = tx.send(msg)
        {
            warn!(error = %e, "MCP web notify dropped");
        }
    }

    fn lock_inner(&self) -> std::sync::MutexGuard<'_, GatewayInner> {
        match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn vbw_hash(token: &str) -> String {
        let hash = blake3::hash(token.as_bytes());
        hash.to_hex().to_string()
    }

    fn resolve_session(&self, headers: &HeaderMap) -> Result<Session, (StatusCode, Json<Value>)> {
        let auth = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !auth.starts_with("Bearer ") {
            return Err(session_error(
                rpc_codes::SESSION_UNKNOWN,
                "session_expired_or_unknown",
                StatusCode::UNAUTHORIZED,
            ));
        }
        let token = auth.strip_prefix("Bearer ").unwrap_or("").trim();
        if !token.starts_with("vbw_") {
            return Err(session_error(
                rpc_codes::SESSION_UNKNOWN,
                "session_expired_or_unknown",
                StatusCode::UNAUTHORIZED,
            ));
        }
        let digest = Self::vbw_hash(token);
        let mut guard = self.lock_inner();
        let inner = &mut *guard;
        let sess = inner
            .by_hash
            .get(&digest)
            .and_then(|sid| inner.sessions.get_mut(sid))
            .ok_or_else(|| {
                session_error(
                    rpc_codes::SESSION_UNKNOWN,
                    "session_expired_or_unknown",
                    StatusCode::UNAUTHORIZED,
                )
            })?;

        if let Some(hdr_sid) = headers.get("Mcp-Session-Id").and_then(|v| v.to_str().ok())
            && hdr_sid != sess.session_id
        {
            let sid = sess.session_id.clone();
            drop(guard);
            self.terminate_session(&sid, FOREIGN_MCP_SESSION_ID);
            return Err(session_error(
                rpc_codes::SESSION_TERMINATED,
                "session_terminated",
                StatusCode::UNAUTHORIZED,
            ));
        }
        // A drift ends the visit: its line is being recorded.
        if sess.terminated || sess.memory.drifted() {
            let close = sess.close_message.clone();
            return Err(terminated_http_error(close.as_deref()));
        }
        // The recording lock never waits on this one: taken under it.
        if self.audit.recording_full(&sess.session_id) {
            let sid = sess.session_id.clone();
            drop(guard);
            return Err(self.end_on_recording_limit(&sid));
        }
        let now = unix_now();
        if now > sess.expires_at {
            let sid = sess.session_id.clone();
            drop(guard);
            // Ended like any other end: mission cleared, recording sealed,
            // web told.
            self.terminate_session(&sid, SESSION_EXPIRED);
            return Err(session_error(
                rpc_codes::SESSION_UNKNOWN,
                "session_expired_or_unknown",
                StatusCode::UNAUTHORIZED,
            ));
        }

        let mut snap = sess.clone_snapshot();
        drop(guard);
        self.apply_asset_holds(&mut snap);
        Ok(snap)
    }

    /// What the server of `sess` refuses beyond the visit's own copy: a
    /// stale approval, or every tool while the server is unverifiable.
    fn apply_asset_holds(&self, sess: &mut Session) {
        let Some(asset) = sess.asset_id.as_deref() else {
            return;
        };
        let refused = self.asset_holds.refused(
            asset,
            sess.tool_constraints
                .iter()
                .map(|(t, c)| (t.as_str(), tool_drift::approved_fp(c))),
        );
        sess.quarantined.extend(refused.tools);
        sess.server_unverifiable = refused.all;
    }

    /// `Err(Cut)` when the visit can no longer send `method` upstream:
    /// ended, gone, or paused for a `tools/call`. Asked by the request
    /// once it holds the upstream connection.
    fn still_live(&self, session_id: &str, method: &str) -> Result<(), UpstreamError> {
        match self.visit_live(session_id) {
            VisitLive::Gone | VisitLive::Ended(_) => Err(UpstreamError::Cut("terminated")),
            VisitLive::Suspended if method == "tools/call" => Err(UpstreamError::Cut("suspended")),
            VisitLive::Suspended | VisitLive::Live => Ok(()),
        }
    }

    /// The visit's state now, read once under the lock: the one answer
    /// [`Self::still_live`] and [`live_relay_refusal`] give in their forms.
    fn visit_live(&self, session_id: &str) -> VisitLive {
        let guard = self.lock_inner();
        match guard.sessions.get(session_id) {
            None => VisitLive::Gone,
            Some(s) if s.terminated || s.memory.drifted() || unix_now() > s.expires_at => {
                VisitLive::Ended(s.close_message.clone())
            }
            Some(s) if s.suspended => VisitLive::Suspended,
            Some(_) => VisitLive::Live,
        }
    }

    /// Forget visits ended or expired more than
    /// [`ENDED_VISIT_KEEP_SECS`] ago. Returns how many rows went.
    fn sweep_ended(&self, now: f64) -> usize {
        // A visit that expired without another request was never ended:
        // end it now (its secrets go, its recording is sealed), not when
        // its row is forgotten.
        let silent: Vec<String> = self
            .lock_inner()
            .sessions
            .iter()
            .filter(|(_, s)| !s.terminated && now > s.expires_at)
            .map(|(id, _)| id.clone())
            .collect();
        for id in &silent {
            self.terminate_session(id, SESSION_EXPIRED);
        }
        let mut guard = self.lock_inner();
        let gone: Vec<String> = guard
            .sessions
            .iter()
            .filter(|(_, s)| s.forgettable(now))
            .map(|(id, _)| id.clone())
            .collect();
        let mut assets = HashSet::new();
        for id in &gone {
            guard.alert_dedup.remove(id);
            if let Some(mut s) = guard.sessions.remove(id) {
                s.mark_terminated();
                guard.by_hash.remove(&s.vbw_hash);
                assets.extend(s.asset_id.clone());
            }
        }
        // A server with no visit left needs no comparison timer.
        for asset in assets {
            if !guard
                .sessions
                .values()
                .any(|s| s.asset_id.as_deref() == Some(asset.as_str()))
            {
                self.server_watch.forget(&asset);
            }
        }
        gone.len()
    }

    fn spawn_clear_mcp_mandate(&self, session_id: &str) {
        let Some(guard) = self.access_guard.clone() else {
            return;
        };
        let sid = session_id.to_string();
        tokio::spawn(async move {
            guard.clear_mcp_mandate(&sid).await;
        });
    }

    fn terminate_session(&self, session_id: &str, reason: &str) {
        let (user_id, waiting) = {
            let mut guard = self.lock_inner();
            match guard.sessions.get_mut(session_id) {
                Some(sess) if !sess.terminated => {
                    sess.close_message = closing_message(reason).map(str::to_string);
                    let waiting = hitl_requests::waiting(sess);
                    sess.mark_terminated();
                    (sess.user_id.clone(), waiting)
                }
                _ => return,
            }
        };
        hitl_requests::close_ended(self, session_id, waiting);
        self.spawn_clear_mcp_mandate(session_id);
        self.audit
            .finalize_recording(session_id, user_id.as_deref(), reason, false);
        // A mission drift is ended by web's drift response, which needs the
        // visit still live to apply its sanction: the drift notice is the
        // only one sent (the two would race on web).
        if reason == "mandate_drift" {
            return;
        }
        // Web records the end and its reason (a repeat for a visit web
        // already ended changes nothing there).
        self.notify_web(Message::McpSessionStateNotify {
            session_id: session_id.to_string(),
            status: "terminated".into(),
            reason: reason.split('\n').next().unwrap_or(reason).to_string(),
        });
    }

    /// The visit's recording is full: nothing more can be traced, so the
    /// visit ends (never a call without a record). The answer, and every
    /// later one, says why.
    fn end_on_recording_limit(&self, session_id: &str) -> (StatusCode, Json<Value>) {
        self.terminate_session(session_id, mcp_recording::RECORDING_LIMIT);
        terminated_http_error(Some(mcp_recording::RECORDING_LIMIT_SENTENCE))
    }

    /// Perimeter CheckStep deny: kill the live ticket immediately, then
    /// notify web for IAM + contestable `D-` (async hook must not be the
    /// only cut).
    fn emit_mandate_perimeter_drift(
        &self,
        session_id: &str,
        tool: &str,
        reason: &str,
        mandate_id: &str,
        sealed_digest: &str,
        requester_user_id: &str,
    ) {
        self.terminate_session(session_id, "mandate_drift");
        self.notify_web(Message::McpMandateDriftNotify {
            session_id: session_id.to_string(),
            tool: tool.to_string(),
            reason: reason.to_string(),
            mandate_id: mandate_id.to_string(),
            sealed_digest: sealed_digest.to_string(),
            requester_user_id: requester_user_id.to_string(),
        });
    }

    fn mandate_asset_id(sess: &Session) -> String {
        sess.asset_id
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "mcp".into())
    }

    /// Enter `suspended` if not already terminated. Returns true when newly
    /// suspended. In a task of its own: the call that caused it may be left
    /// while the audit is waited for, and web must be told all the same.
    async fn suspend_session(
        &self,
        session_id: &str,
        reason: &str,
        actor_user_id: Option<&str>,
    ) -> bool {
        let state = self.clone();
        let (sid, reason) = (session_id.to_string(), reason.to_string());
        let actor = actor_user_id.map(str::to_string);
        tokio::spawn(async move { state.suspend_now(&sid, &reason, actor.as_deref()).await })
            .await
            .unwrap_or(false)
    }

    async fn suspend_now(
        &self,
        session_id: &str,
        reason: &str,
        actor_user_id: Option<&str>,
    ) -> bool {
        let (user_id, asked) = {
            let mut guard = self.lock_inner();
            let Some(sess) = guard.sessions.get_mut(session_id) else {
                return false;
            };
            if sess.terminated {
                return false;
            }
            if sess.suspended {
                // An administrator's holds even if the one under way does not.
                if let Some(by) = actor_user_id {
                    sess.pauses_asked += 1;
                    self.record_second_pause(session_id, sess.user_id.clone(), reason, by);
                }
                return false;
            }
            sess.suspended = true;
            sess.pauses_asked += 1;
            (sess.user_id.clone(), sess.pauses_asked)
        };
        if let Err(e) = self
            .audit
            .record_session_suspended(session_id, user_id.as_deref(), reason, actor_user_id)
            .await
        {
            error!(session_id, error = %e, "MCP suspend refused: audit pipe did not accept the event");
            let undone = {
                let mut guard = self.lock_inner();
                let own = guard.sessions.get_mut(session_id);
                own.filter(|s| s.pauses_asked == asked)
                    .map(|s| s.suspended = false)
                    .is_some()
            };
            if !undone {
                return false;
            }
            // Web may show the pause it asked for.
            self.notify_web(Message::McpSessionStateNotify {
                session_id: session_id.to_string(),
                status: "active".to_string(),
                reason: "audit_not_confirmed".to_string(),
            });
            // The line may be written later all the same.
            if let Err(e) = self
                .audit
                .record_session_suspend_not_applied(session_id, user_id.as_deref(), actor_user_id)
                .await
            {
                error!(session_id, error = %e, "MCP suspend correction was refused by the audit pipe");
            }
            return false;
        }
        info!(session_id, reason, "MCP session suspended");
        self.notify_web(Message::McpSessionStateNotify {
            session_id: session_id.to_string(),
            status: "suspended".to_string(),
            reason: reason.to_string(),
        });
        true
    }

    /// An administrator pauses a visit that is paused already: it holds even
    /// if the pause under way does not, so the record names who asked.
    fn record_second_pause(&self, sid: &str, user: Option<String>, reason: &str, by: &str) {
        let audit = self.audit.clone();
        let (sid, reason, by) = (sid.to_string(), reason.to_string(), by.to_string());
        tokio::spawn(async move {
            let line = audit.record_session_suspended(&sid, user.as_deref(), &reason, Some(&by));
            if let Err(e) = line.await {
                error!(session_id = %sid, error = %e, "second MCP pause was refused by the audit pipe");
            }
        });
    }

    /// Leave `suspended`, reset envelope counter. Returns true when resumed.
    ///
    /// Recorded before it applies: the visit stays suspended (no call
    /// passes) until the audit confirmed the resume; refused, nothing
    /// changes. A visit that ended (or was resumed) while the resume was
    /// recorded stays as it is, and the record is corrected
    /// (`mcp_session_resume_not_applied`).
    async fn resume_session(&self, session_id: &str, actor_user_id: &str) -> bool {
        let user_id = {
            let guard = self.lock_inner();
            let Some(sess) = guard.sessions.get(session_id) else {
                return false;
            };
            if sess.terminated || !sess.suspended {
                return false;
            }
            sess.user_id.clone()
        };
        if let Err(e) = self
            .audit
            .record_session_resumed(session_id, user_id.as_deref(), actor_user_id)
            .await
        {
            error!(session_id, error = %e, "MCP resume refused: vauban-audit did not write the event");
            // The line may still be written, late: it is corrected.
            let (audit, sid, actor) = (
                self.audit.clone(),
                session_id.to_string(),
                actor_user_id.to_string(),
            );
            tokio::spawn(async move {
                if let Err(e) = audit
                    .record_session_resume_not_applied(&sid, user_id.as_deref(), &actor)
                    .await
                {
                    error!(session_id = %sid, error = %e, "MCP resume correction was refused by the audit pipe");
                }
            });
            return false;
        }
        let applied = {
            let mut guard = self.lock_inner();
            match guard.sessions.get_mut(session_id) {
                Some(sess) if !sess.terminated && sess.suspended => {
                    sess.suspended = false;
                    sess.call_times.clear();
                    true
                }
                _ => false,
            }
        };
        if !applied {
            warn!(
                session_id,
                "MCP resume not applied: the visit changed while it was recorded"
            );
            if let Err(e) = self
                .audit
                .record_session_resume_not_applied(session_id, user_id.as_deref(), actor_user_id)
                .await
            {
                error!(session_id, error = %e, "MCP resume correction was refused by the audit pipe");
            }
            return false;
        }
        info!(session_id, actor_user_id, "MCP session resumed");
        self.notify_web(Message::McpSessionStateNotify {
            session_id: session_id.to_string(),
            status: "active".to_string(),
            reason: "resume".to_string(),
        });
        true
    }

    /// B-4 / règle d'or: `on_exceed=suspend` only when Resume recours is reachable
    /// (web IPC notify channel attached). Lab HTTP-only must stay throttle|alert.
    fn resume_recours_available(&self) -> bool {
        self.web_notify_tx.is_some()
    }

    /// Insert unless a session with the same id exists (live, suspended or
    /// terminated): one lock for the check and the insert.
    /// Its recording comes next: once the visit is known, a comparison
    /// another visit started may already record of it.
    fn insert_opening_session(&self, sess: Session) -> bool {
        let mut guard = self.lock_inner();
        if guard.sessions.contains_key(&sess.session_id) {
            return false;
        }
        self.audit.expect_recording(&sess.session_id);
        guard
            .by_hash
            .insert(sess.vbw_hash.clone(), sess.session_id.clone());
        guard.sessions.insert(sess.session_id.clone(), sess);
        true
    }

    /// Count one call against the visit's envelope, on the live row and
    /// under one lock: concurrent calls cannot each see the same old count.
    /// `None` = within the envelope; `Some(n)` = over it, `n` calls in the
    /// window (a forgotten visit is over, with `0`).
    fn envelope_admit(&self, session_id: &str, now: f64) -> Option<usize> {
        let mut g = self.lock_inner();
        let Some(sess) = g.sessions.get_mut(session_id) else {
            return Some(0);
        };
        let window = f64::from(sess.envelope_window);
        while sess
            .call_times
            .front()
            .is_some_and(|front| now - front > window)
        {
            sess.call_times.pop_front();
        }
        sess.call_times.push_back(now);
        let n = sess.call_times.len();
        (n > sess.envelope_max as usize).then_some(n)
    }

    /// Every `tools/call` line goes through here: the line is recorded,
    /// then a policy refusal counts towards the refusal flood
    /// ([`Self::count_refusal`]).
    #[allow(clippy::too_many_arguments)]
    async fn record_tool_call(
        &self,
        session_id: &str,
        user_id: Option<&str>,
        tool_name: &str,
        decision: &str,
        reason: &str,
        args: Option<&Value>,
        response: Option<&Value>,
    ) -> std::io::Result<()> {
        // Its agent may leave while the audit is waited for.
        let _counted = Always(|| self.count_refusal(session_id, decision, reason));
        self.audit
            .record_tool_call(
                session_id, user_id, tool_name, decision, reason, args, response,
            )
            .await
    }

    /// A refusal recorded for the visit: a policy refusal counts, and the
    /// one past the limit ends the visit (`refusal_flood`, once; later
    /// requests read the closing sentence). A refusal Vauban, the server
    /// or the visit's state causes never counts, nor does a perimeter
    /// drift: its own sanction follows, and needs the visit live on web.
    /// Counted whether or not its line was recorded: the refusal happened.
    fn count_refusal(&self, session_id: &str, decision: &str, reason: &str) {
        match refusal_flood::classify(decision, reason) {
            refusal_flood::Class::NotPolicy | refusal_flood::Class::PerimeterDrift => return,
            refusal_flood::Class::Policy => {}
            refusal_flood::Class::Unlisted => {
                error!(
                    session_id,
                    decision,
                    reason,
                    "MCP refusal reason not classified: counted as a policy refusal"
                );
            }
        }
        let flood = {
            let mut g = self.lock_inner();
            match g.sessions.get_mut(session_id) {
                Some(sess) if !sess.terminated => {
                    refusal_flood::note(&mut sess.policy_refusals, unix_now())
                }
                _ => false,
            }
        };
        if flood {
            warn!(session_id, "MCP refusal flood: visit ended");
            self.terminate_session(session_id, refusal_flood::REFUSAL_FLOOD);
        }
    }

    fn record_alert(&self, session_id: &str, now: f64) {
        self.lock_inner()
            .alert_dedup
            .insert(session_id.to_string(), now);
    }

    fn last_alert(&self, session_id: &str) -> f64 {
        self.lock_inner()
            .alert_dedup
            .get(session_id)
            .copied()
            .unwrap_or(0.0)
    }
}

fn session_error(code: i32, message: &str, status: StatusCode) -> (StatusCode, Json<Value>) {
    session_error_with(code, message, None, status)
}

fn session_error_with(
    code: i32,
    message: &str,
    data: Option<Value>,
    status: StatusCode,
) -> (StatusCode, Json<Value>) {
    let mut error = json!({ "code": code, "message": message });
    if let Some(d) = data {
        error["data"] = d;
    }
    (
        status,
        Json(json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": error
        })),
    )
}

/// The sentence a visit ended for `reason` tells the agent: an
/// administrator's cut (`access_rule_revoke`) or the recording cap.
fn closing_message(reason: &str) -> Option<&str> {
    if reason == mcp_recording::RECORDING_LIMIT {
        return Some(mcp_recording::RECORDING_LIMIT_SENTENCE);
    }
    if reason == refusal_flood::REFUSAL_FLOOD {
        return Some(refusal_flood::REFUSAL_FLOOD_SENTENCE);
    }
    shared::access_rule_revoke::client_message(reason)
}

/// Machine code of a closing sentence (`access_rule_changed`,
/// `tool_disapproved`, `recording_limit`, `refusal_flood`). Only those
/// sentences are stored as a close message.
fn close_reason_code(sentence: &str) -> &'static str {
    if sentence == mcp_recording::RECORDING_LIMIT_SENTENCE {
        return mcp_recording::RECORDING_LIMIT;
    }
    if sentence == refusal_flood::REFUSAL_FLOOD_SENTENCE {
        return refusal_flood::REFUSAL_FLOOD;
    }
    shared::access_rule_revoke::reason_code(sentence).unwrap_or(shared::access_rule_revoke::REASON)
}

/// `-32004` with the closing sentence, or the bare `session_terminated` token.
fn terminated_http_error(close_message: Option<&str>) -> (StatusCode, Json<Value>) {
    match close_message {
        Some(sentence) => session_error_with(
            rpc_codes::SESSION_TERMINATED,
            sentence,
            Some(json!({ "reason": close_reason_code(sentence) })),
            StatusCode::UNAUTHORIZED,
        ),
        None => session_error(
            rpc_codes::SESSION_TERMINATED,
            "session_terminated",
            StatusCode::UNAUTHORIZED,
        ),
    }
}

#[derive(Debug, PartialEq)]
struct RelayRefusal {
    code: i32,
    message: String,
    data: Option<Value>,
}

fn terminated_refusal(close_message: Option<&str>) -> RelayRefusal {
    match close_message {
        Some(sentence) => RelayRefusal {
            code: rpc_codes::SESSION_TERMINATED,
            message: sentence.to_string(),
            data: Some(json!({ "reason": close_reason_code(sentence) })),
        },
        None => RelayRefusal {
            code: rpc_codes::SESSION_TERMINATED,
            message: "session_terminated".into(),
            data: None,
        },
    }
}

/// Why the proxy ended a visit on its own clock, or on a request that
/// named another visit.
const SESSION_EXPIRED: &str = "session_expired";
const FOREIGN_MCP_SESSION_ID: &str = "foreign_mcp_session_id";

/// How often ended or expired visits are looked for: an expired visit
/// keeps its secrets at most this long.
const SWEEP_PERIOD: Duration = Duration::from_secs(15);

/// Forget ended or long-expired visits every `period`.
fn spawn_ended_visit_sweep(state: GatewayState, period: Duration) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(period);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let gone = state.sweep_ended(unix_now());
            hitl_requests::close_expired(&state, unix_now());
            if gone > 0 {
                debug!(gone, "MCP ended visits forgotten");
            }
        }
    })
}

fn clientinfo_pin_from_env() -> bool {
    true
}

fn unix_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Fail-closed PEP: JSONL append failure is `-32010`, never a silent deny.
/// A recording that is full ends the visit, and the agent is told so.
fn jsonl_sync_failed(
    state: &GatewayState,
    session_id: &str,
    req_id: Value,
    err: std::io::Error,
) -> Response {
    error!(error = %err, "audit JSONL sync failed");
    if state.audit.recording_full(session_id) {
        return state.end_on_recording_limit(session_id).into_response();
    }
    Json(jsonrpc_err(
        req_id,
        rpc_codes::UPSTREAM_OR_RECORDING,
        "recording_sync_failed",
        Some(json!({ "detail": err.to_string() })),
    ))
    .into_response()
}

fn patch_jsonrpc_id(mut body: Value, id: &Value) -> Value {
    if let Some(obj) = body.as_object_mut() {
        obj.insert("id".to_string(), id.clone());
    }
    body
}

/// Settle the sealed step this call was allowed as (`step`), in
/// vauban-access and in the local mirror: that run of that mission, and no
/// other. A call that may have run, or that stopped its mission, is barred
/// until a new plan is approved, even when its mission is already gone.
/// Returns `true` when the mission is now interrupted.
async fn finalize_mandate_upstream(
    state: &GatewayState,
    session_id: &str,
    step: &sealed_step::RunningStep,
    outcome: mandate::StepOutcome,
) -> bool {
    let outcome = sealed_step::replayable(outcome);
    // access never confirmed the settle: its copy may still hold the step
    // in flight, or may have applied it. The two copies must not part ways
    // with the local one handing the step back, so the mission ends here
    // as interrupted: the step is never run again.
    let outcome = match state.access_guard.as_ref() {
        Some(guard)
            if !guard
                .settle_mcp_mandate_step(session_id, step.run(), &step.digest, &outcome)
                .await =>
        {
            mandate::StepOutcome::Unknown
        }
        _ => outcome,
    };
    let unknown = outcome == mandate::StepOutcome::Unknown;
    let mut g = state.lock_inner();
    let Some(live) = g.sessions.get_mut(session_id) else {
        return false;
    };
    let interrupted = live.mandate.as_mut().is_some_and(|m| {
        mandate::settle_run(m, &step.mandate_id, &step.run_id, &step.digest, outcome)
    });
    live.memory.settled(&step.key, unknown || interrupted);
    interrupted
}

/// `data` of an upstream failure; names the interruption of the mission
/// when the failed call was a sealed step that may have run.
fn upstream_failure_data(detail: &str, interrupted: bool) -> Value {
    if interrupted {
        json!({
            "detail": detail,
            "reason": mandate::REASON_STEP_OUTCOME_UNKNOWN,
            "mission": "interrupted",
        })
    } else {
        json!({ "detail": detail })
    }
}

/// Mirror a local seal into vauban-access when AccessGuard is wired.
/// `false` when access did not install it: access then judges the visit's
/// calls without this mission, and would take them for a drift.
async fn pdp_mirror_seal(
    state: &GatewayState,
    session_id: &str,
    mandate_id: &str,
    asset_id: &str,
    contract_json: &str,
    now: f64,
) -> bool {
    let Some(guard) = state.access_guard.as_ref() else {
        return true;
    };
    let Err(e) = guard
        .seal_mcp_mandate(session_id, mandate_id, asset_id, contract_json, now)
        .await
    else {
        return true;
    };
    error!(session_id, mandate_id, error = %e, "access did not install the mission");
    // Its answer may have been lost, or an older mission may still be there.
    guard.clear_mcp_mandate(session_id).await;
    false
}

fn rfc3339_from_secs(secs: f64) -> String {
    let total = secs as i64;
    let days = total.div_euclid(86_400);
    let rem = total.rem_euclid(86_400);
    let hours = rem / 3600;
    let minutes = (rem % 3600) / 60;
    let seconds = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hours:02}:{minutes:02}:{seconds:02}Z")
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if mp < 10 { y } else { y + 1 };
    (year, m, d)
}

mod hex {
    pub fn encode(bytes: [u8; 32]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}

fn jsonrpc_err(id: Value, code: i32, message: &str, data: Option<Value>) -> Value {
    let mut err = json!({ "code": code, "message": message });
    if let Some(d) = data {
        err["data"] = d;
    }
    json!({ "jsonrpc": "2.0", "id": id, "error": err })
}

/// `sess` is a snapshot taken when the request arrived; the PDP wait may
/// have outlived a suspend or terminate. Re-read the live state under the
/// lock right before the relay.
fn live_relay_refusal(state: &GatewayState, session_id: &str) -> Option<RelayRefusal> {
    match state.visit_live(session_id) {
        VisitLive::Gone => Some(RelayRefusal {
            code: rpc_codes::SESSION_UNKNOWN,
            message: "session_unknown".into(),
            data: None,
        }),
        VisitLive::Ended(close_message) => Some(terminated_refusal(close_message.as_deref())),
        VisitLive::Suspended => Some(RelayRefusal {
            code: rpc_codes::SESSION_SUSPENDED,
            message: "session_suspended".into(),
            data: None,
        }),
        VisitLive::Live => None,
    }
}

/// The same re-read for the tool a `tools/call` names: a quarantine, a
/// stale approval, an unverifiable server or a narrowed grant that landed
/// while the request waited stops it too. Returns the refusal and the
/// reason recorded for it.
fn live_tool_refusal(
    state: &GatewayState,
    session_id: &str,
    tool: &str,
) -> Option<(RelayRefusal, String)> {
    let (asset, quarantined, not_allowed, approved_fp) = {
        let g = state.lock_inner();
        let live = g.sessions.get(session_id)?;
        (
            live.asset_id.clone(),
            live.quarantined.contains(tool),
            (!tool_allowed(live, tool)).then(|| not_allowed_refusal(live, tool)),
            live.tool_constraints
                .get(tool)
                .and_then(tool_drift::approved_fp),
        )
    };
    let held = asset
        .as_deref()
        .map_or_else(asset_holds::Refused::default, |a| {
            state
                .asset_holds
                .refused(a, std::iter::once((tool, approved_fp)))
        });
    let drift = |status: &str, message: &str| RelayRefusal {
        code: rpc_codes::TOOL_PENDING_OR_DRIFT,
        message: "tool_pending_or_drift".into(),
        data: Some(json!({ "tool": tool, "status": status, "message": message })),
    };
    if held.all {
        return Some((
            drift("unverifiable", asset_holds::UNVERIFIABLE_MESSAGE),
            "server_unverifiable".into(),
        ));
    }
    if quarantined || !held.tools.is_empty() {
        return Some((
            drift("quarantined", tool_drift::DRIFT_MESSAGE),
            "tool_definition_drift".into(),
        ));
    }
    not_allowed.map(|r| {
        let reason = r.message.clone();
        (r, reason)
    })
}

/// The refusal of a tool [`tool_allowed`] refuses: `-32002` while it
/// waits for approval or is gone, `-32001` otherwise, with its status and
/// a sentence the agent can relay.
fn not_allowed_refusal(sess: &Session, name: &str) -> RelayRefusal {
    let status = refusal_status(sess, name);
    let (code, reason) = match status {
        Some("pending") | Some("tombstone") => {
            (rpc_codes::TOOL_PENDING_OR_DRIFT, "tool_pending_or_drift")
        }
        _ => (rpc_codes::TOOL_NOT_ALLOWED, "tool_not_allowed"),
    };
    RelayRefusal {
        code,
        message: reason.into(),
        data: Some(json!({
            "tool": name,
            "status": status,
            "schema_fingerprint": sess
                .tool_constraints
                .get(name)
                .and_then(|c| c.schema_fingerprint.as_ref()),
            // Plain text the agent can relay: why this tool is refused.
            "message": tool_drift::refusal_message(status),
        })),
    }
}

/// Where a visit stands when a request is about to leave for the server.
enum VisitLive {
    Gone,
    /// Ended or expired, with the sentence it closed on.
    Ended(Option<String>),
    Suspended,
    Live,
}

fn tool_granted(sess: &Session, name: &str) -> bool {
    // Fail-closed (M4 / Droits): missing whitelist never means allow-all.
    sess.allowed_tools
        .as_ref()
        .is_some_and(|tools| tools.iter().any(|t| t == name))
}

/// Granted, and approved with a pinned fingerprint. A card whose status
/// says it is not approved (pending, tombstone, disapproved), a card
/// without a fingerprint (names-only catalogue) or no card at all is
/// refused even if web left the name in the grant: such a tool is never
/// compared with the server, so it must not be callable either.
fn tool_allowed(sess: &Session, name: &str) -> bool {
    tool_granted(sess, name)
        && sess
            .tool_constraints
            .get(name)
            .and_then(tool_drift::approved_fp)
            .is_some()
}

/// `data.status` of a refused `tools/call`: the catalogue status, or
/// `not_approved` for a granted tool with no approved fingerprint.
fn refusal_status<'a>(sess: &'a Session, name: &str) -> Option<&'a str> {
    let status = sess
        .tool_constraints
        .get(name)
        .and_then(|c| c.status.as_deref());
    match status {
        Some(s @ ("pending" | "tombstone" | "disapproved")) => Some(s),
        _ if tool_granted(sess, name) => Some(tool_drift::NOT_APPROVED),
        other => other,
    }
}

async fn check_envelope(state: &GatewayState, sess: &mut Session) -> Option<Value> {
    let now = unix_now();
    let count = state.envelope_admit(&sess.session_id, now)?;
    if sess.on_exceed == "alert" {
        let last = state.last_alert(&sess.session_id);
        if now - last >= 60.0 {
            state.record_alert(&sess.session_id, now);
            warn!(
                session_id = %sess.session_id,
                count,
                "MCP envelope threshold (alert mode)"
            );
            if let Err(e) = state
                .audit
                .record_envelope_threshold(
                    &sess.session_id,
                    sess.user_id.as_deref(),
                    count,
                    sess.envelope_max,
                    sess.envelope_window,
                )
                .await
            {
                warn!(session_id = %sess.session_id, error = %e, "MCP envelope alert was not accepted by the audit pipe");
            }
        }
        return None;
    }
    if sess.on_exceed == "suspend" {
        if !state
            .suspend_session(&sess.session_id, "envelope", None)
            .await
        {
            // Another call paused the visit first, or it ended meanwhile;
            // otherwise the audit refused the pause.
            let live = live_relay_refusal(state, &sess.session_id);
            sess.suspended |= live
                .as_ref()
                .is_some_and(|r| r.code == rpc_codes::SESSION_SUSPENDED);
            return Some(match live {
                Some(r) => jsonrpc_err(Value::Null, r.code, &r.message, r.data),
                None => jsonrpc_err(
                    Value::Null,
                    rpc_codes::UPSTREAM_OR_RECORDING,
                    "recording_sync_failed",
                    None,
                ),
            });
        }
        sess.suspended = true;
        return Some(jsonrpc_err(
            Value::Null,
            rpc_codes::SESSION_SUSPENDED,
            "session_suspended",
            None,
        ));
    }
    Some(jsonrpc_err(
        Value::Null,
        rpc_codes::RATE_LIMITED,
        "rate_limited",
        None,
    ))
}

/// The decision and the reason recorded for an answer of
/// [`check_envelope`]: what the agent was told, never another cause.
fn envelope_label(answer: &Value) -> (&'static str, String) {
    let code = answer.pointer("/error/code").and_then(Value::as_i64);
    let is = |c: i32| code == Some(i64::from(c));
    let decision = if is(rpc_codes::SESSION_SUSPENDED) {
        "suspended"
    } else if is(rpc_codes::SESSION_TERMINATED) {
        "deny"
    } else {
        "throttle"
    };
    let said = answer.pointer("/error/data/reason");
    let reason = said.or_else(|| answer.pointer("/error/message"));
    (
        decision,
        reason.and_then(Value::as_str).unwrap_or_default().into(),
    )
}

/// `true` once per visit of a known server: its first `initialize`.
fn opened_for_comparison(state: &GatewayState, sess: &Session) -> bool {
    if sess.asset_id.as_deref().is_none_or(str::is_empty) {
        return false;
    }
    state
        .lock_inner()
        .sessions
        .get_mut(&sess.session_id)
        .is_some_and(|live| !std::mem::replace(&mut live.compared_at_open, true))
}

/// The granted, approved, not quarantined tools, each as its approved
/// card, in the order of the visit's allow-list.
fn served_tools_list(sess: &Session) -> Value {
    let tools: Vec<Value> = sess
        .allowed_tools
        .iter()
        .flatten()
        .filter(|_| !sess.server_unverifiable)
        .filter(|n| !sess.quarantined.contains(*n))
        .filter_map(|n| {
            sess.tool_constraints
                .get(n)
                .and_then(|c| tool_constraints::served_card(n, c))
        })
        .collect();
    filter_tools_list(sess, json!({ "tools": tools }))
}

fn filter_tools_list(sess: &Session, result: Value) -> Value {
    let require_vauban = match &sess.mandate {
        None => true,
        Some(m) => mandate::all_steps_done(m),
    };
    agent_view::filter_and_enrich_tools(
        result,
        sess.allowed_tools.as_deref(),
        &sess.tool_constraints,
        require_vauban,
    )
}

enum PdpGate {
    /// Deny / replay / expired — do not continue HITL or upstream.
    Stop(Response),
    /// Access CheckStep Allow — skip local CheckStep, go upstream.
    AllowUpstream(sealed_step::RunningStep),
    /// No mandate in access (or no guard work) — keep local / HITL path.
    ContinueLocal,
}

/// Forget the local mandate and the Approved plan ticket that authorized it.
/// The next Story + Contract opens a new approval instead of `-32032`.
fn clear_local_mandate(live: &mut Session, mandate_id: &str) -> usize {
    // Another mission may have started while access was asked.
    if live
        .mandate
        .as_ref()
        .is_some_and(|m| m.mandate_id != mandate_id)
    {
        return 0;
    }
    if let Some(m) = live.mandate.take() {
        live.memory.mission_left(&m);
    }
    retire_spent_plan_tickets(&mut live.hitl_pendings)
}

/// Ask access to take the next step as `step`, in a task of its own: the
/// request may be dropped while access answers. An Allow nobody will use
/// gives the step back (`NotSent`) instead of leaving it in flight, and a
/// drift is sanctioned all the same. An answer that never came is given
/// back too: access may have allowed the step after the wait was over.
async fn check_step_owned(
    state: &GatewayState,
    guard: &Arc<AccessGuard>,
    sess: &Session,
    step: &sealed_step::RunningStep,
    args: Option<&Value>,
    sealed_digest: &str,
    now: f64,
) -> mandate::CheckStepOutcome {
    use mandate::CheckStepOutcome::{Allow, Deny};
    let (tx, rx) = tokio::sync::oneshot::channel();
    let guard = Arc::clone(guard);
    let state = state.clone();
    let sess = sess.clone_snapshot();
    let step = step.clone();
    let args = args.cloned();
    let sealed_digest = sealed_digest.to_string();
    let answered = state
        .lock_inner()
        .sessions
        .get(&sess.session_id)
        .and_then(|live| live.mandate.as_ref())
        .map_or(0, runs_known);
    tokio::spawn(async move {
        let sid = &sess.session_id;
        let tool = &step.key.0;
        let sent = args.clone().unwrap_or(Value::Null);
        let outcome = guard
            .check_step_authorized(sid, step.run(), tool, &sent, now)
            .await;
        let unanswered = outcome
            == Deny {
                reason: "pdp_unavailable",
            };
        // Sent is not read: the request may be dropped in between. It says
        // so by keeping `read` until it holds the outcome.
        let (read, was_read) = tokio::sync::oneshot::channel::<()>();
        let delivered = tx.send((outcome.clone(), read)).is_ok() && was_read.await.is_ok();
        let unread = (!delivered).then_some(outcome);
        if unanswered || matches!(unread, Some(Allow { .. })) {
            warn!(session_id = %sid, tool = %tool, unanswered, "step not used by its request: given back");
            let given_back = guard
                .settle_mcp_mandate_step(
                    sid,
                    step.run(),
                    &step.digest,
                    &mandate::StepOutcome::NotSent,
                )
                .await;
            // Access may hold the step in flight until the mission expires:
            // the mission ends here, and a new plan can be asked for.
            if !given_back {
                step_not_given_back(&state, sid, &step, args.as_ref(), answered);
            }
        }
        if let Some(Deny { reason }) = unread
            && mandate::is_perimeter_drift(reason)
            && !mission_memory::held_back(&state, &sess, &step.key, &step.mandate_id)
        {
            let drift = mission_drift::Drift {
                session_id: sid.clone(),
                user_id: sess.user_id.clone(),
                tool: tool.clone(),
                args,
                reason: reason.to_string(),
                mandate_id: step.mandate_id.clone(),
                sealed_digest,
            };
            if drift.claim(&state) {
                drift.sanction(&state);
            }
        }
    });
    match rx.await {
        Ok((outcome, read)) => {
            let _ = read.send(());
            outcome
        }
        Err(_) => Deny {
            reason: "pdp_unavailable",
        },
    }
}

/// Mirror an access PDP Allow onto `Session.mandate` (consumed + inflight).
fn sync_local_mandate_after_pdp_allow(
    state: &GatewayState,
    session_id: &str,
    step: &sealed_step::RunningStep,
    args: Option<&Value>,
) {
    let mut g = state.lock_inner();
    let Some(live) = g.sessions.get_mut(session_id) else {
        return;
    };
    let Some(m) = live.mandate.as_mut() else {
        return;
    };
    // Access decided; the local copy only follows. A disagreement means
    // the mirror drifted from the PDP and must be visible to operators.
    if let shared::mcp_mandate::CheckStepOutcome::Deny { reason } =
        mandate::check_run(m, &step.mandate_id, &step.run_id, &step.key.0, args)
    {
        warn!(
            session_id = %session_id,
            tool = %step.key.0,
            reason,
            "local mandate mirror disagrees with the access PDP Allow"
        );
    }
}

/// Access says `mandate_id` is over. The local copy may have missed how: a
/// step allowed while it still held another one. Left as it is, it would
/// send every call, and every new plan, back to a mission that is no more.
fn end_local_copy(state: &GatewayState, session_id: &str, mandate_id: &str, reason: &str) {
    let mut g = state.lock_inner();
    let Some(live) = g.sessions.get_mut(session_id) else {
        return;
    };
    if reason == mandate::REASON_MISSION_DONE {
        clear_local_mandate(live, mandate_id);
    } else if let Some(m) = live.mandate.as_mut()
        && m.mandate_id == mandate_id
        && m.interrupted.is_none()
    {
        let left = m.steps.iter().find(|s| !m.answered.contains(&s.step_id));
        m.interrupted = Some(left.map_or_else(String::new, |s| s.step_id.clone()));
    }
}

/// `step` never ran, and access did not confirm that it took it back: its
/// mission is interrupted, and only a new plan runs that call. Not when
/// access holds nothing of it: the mission would not have allowed this call,
/// or access allowed a run since (`answered`: [`runs_known`] when this one
/// was asked), and one step runs at a time.
fn step_not_given_back(
    state: &GatewayState,
    session_id: &str,
    step: &sealed_step::RunningStep,
    args: Option<&Value>,
    answered: usize,
) {
    if let Some(live) = state.lock_inner().sessions.get_mut(session_id)
        && let Some(m) = live.mandate.as_mut()
        && m.mandate_id == step.mandate_id
        && m.answered.len() <= answered
        && let mandate::CheckStepOutcome::Allow { step_id, .. } =
            shared::mcp_mandate::check_step(&mut m.clone(), &step.key.0, args)
    {
        m.interrupted = Some(step_id);
        live.memory.settled(&step.key, true);
    }
}

/// The runs access is known to have allowed: the steps answered, and the one
/// in flight, whose answer says nothing of a run asked for after it.
fn runs_known(m: &mandate::MandateState) -> usize {
    m.answered.len() + usize::from(m.inflight.is_some())
}

/// Refuse a call the mission refuses: the visit's mission is `mission` (its
/// id and sealed digest).
///
/// A call outside the mission (perimeter drift) ends the visit with its
/// sanction, once ([`mission_drift`]), unless it is only held back: the
/// visit asked for it before the mission, or an earlier one ran it
/// ([`mission_memory`]). A call the mission's end overtook is sent again.
async fn refuse_step(
    state: &GatewayState,
    sess: &Session,
    req_id: &Value,
    name: &str,
    args: Option<&Value>,
    reason: &str,
    mission: (&str, &str),
) -> Response {
    let sid = &sess.session_id;
    if mandate::is_perimeter_drift(reason) {
        let key = mission_memory::key(name, args);
        if mission_memory::held_back(state, sess, &key, mission.0) {
            let reason = mission_memory::MISSION_IN_PROGRESS;
            let refusal = held_refusal(name, reason, mission_memory::MISSION_IN_PROGRESS_MESSAGE);
            return refuse_relay(state, sess, req_id.clone(), name, args, refusal, reason).await;
        }
        let drift = mission_drift::Drift {
            session_id: sid.clone(),
            user_id: sess.user_id.clone(),
            tool: name.to_string(),
            args: args.cloned(),
            reason: reason.to_string(),
            mandate_id: mission.0.to_string(),
            sealed_digest: mission.1.to_string(),
        };
        if !drift.claim(state) {
            // Sent beside the visit's drift: one drift, one sanction.
            let refusal = terminated_refusal(None);
            let reason = refusal.message.clone();
            return refuse_relay(state, sess, req_id.clone(), name, args, refusal, &reason).await;
        }
        let recorded = drift
            .sanction(state)
            .await
            .unwrap_or_else(|e| Err(std::io::Error::other(e)));
        return match recorded {
            Err(e) => jsonl_sync_failed(state, sid, req_id.clone(), e),
            Ok(()) => Json(step_denied(req_id, name, reason, mission)).into_response(),
        };
    }
    if reason == mandate::REASON_MISSION_DONE || reason == mandate::REASON_MISSION_INTERRUPTED {
        end_local_copy(state, sid, mission.0, reason);
    }
    if reason == mandate::REASON_MISSION_DONE || reason == mandate::REASON_MISSION_CHANGED {
        let reason = relay_recheck::REFUSED_WHILE_WAITING;
        let refusal = held_refusal(name, reason, relay_recheck::RETRY_MESSAGE);
        return refuse_relay(state, sess, req_id.clone(), name, args, refusal, reason).await;
    }
    let user_id = sess.user_id.as_deref();
    match state
        .record_tool_call(sid, user_id, name, "deny", reason, args, None)
        .await
    {
        Err(e) => jsonl_sync_failed(state, sid, req_id.clone(), e),
        Ok(()) => Json(step_denied(req_id, name, reason, mission)).into_response(),
    }
}

/// `-32010` of a call that was not sent and may be sent again.
fn held_refusal(name: &str, reason: &str, message: &str) -> RelayRefusal {
    RelayRefusal {
        code: rpc_codes::UPSTREAM_OR_RECORDING,
        message: "upstream_or_recording_sync".into(),
        data: Some(json!({ "tool": name, "reason": reason, "message": message })),
    }
}

/// The answer to a call the mission refuses.
fn step_denied(req_id: &Value, name: &str, reason: &str, mission: (&str, &str)) -> Value {
    let (code, message) = if reason == "step_inflight" || reason == "pdp_unavailable" {
        (
            rpc_codes::UPSTREAM_OR_RECORDING,
            "upstream_or_recording_sync",
        )
    } else {
        (mandate::ERR_MANDATE_STEP_DENIED, "mandate_step_denied")
    };
    let mut data = json!({ "tool": name, "reason": reason });
    if !mission.0.is_empty() {
        data["mandate_id"] = json!(mission.0);
        data["sealed_digest"] = json!(mission.1);
    }
    if reason == mandate::REASON_MISSION_INTERRUPTED {
        data["message"] = json!(mission_memory::INTERRUPTED_MESSAGE);
    }
    jsonrpc_err(req_id.clone(), code, message, Some(data))
}

/// The refusal of a call too large for any plan: no step can match it, and
/// over the limit of the pipe access would never read it. It is judged on
/// the local copy, by the rule access applies, instead of passing for an
/// outage the agent may repeat. `None`: access decides.
fn outside_any_plan(
    state: &GatewayState,
    sess: &Session,
    step: &sealed_step::RunningStep,
    args: Option<&Value>,
) -> Option<mandate::CheckStepOutcome> {
    if args?.to_string().len() <= sealed_step::MAX_PLAN_BYTES {
        return None;
    }
    let g = state.lock_inner();
    let live = g.sessions.get(&sess.session_id)?;
    let mut copy = live.mandate.clone()?;
    let judged = mandate::check_step(&mut copy, &step.key.0, args);
    let refused = matches!(judged, mandate::CheckStepOutcome::Deny { .. });
    (refused && copy.mandate_id == step.mandate_id).then_some(judged)
}

/// Supervised PDP: CheckStep lives in vauban-access (same class as
/// AccessGuard for SSH/RDP). Local `Session.mandate` is display/fallback.
#[allow(clippy::too_many_arguments)]
async fn pdp_check_via_access(
    state: &GatewayState,
    sess: &Session,
    req_id: &Value,
    name: &str,
    args: Option<&Value>,
    params: &Value,
    require_plan: bool,
    now: f64,
) -> PdpGate {
    let Some(guard) = state.access_guard.as_ref() else {
        return PdpGate::ContinueLocal;
    };
    let (plan, mandate_id, sealed_digest, expired) = {
        let g = state.lock_inner();
        match g
            .sessions
            .get(&sess.session_id)
            .and_then(|live| live.mandate.as_ref())
        {
            Some(m) => (
                mandate::plan_mandate_pdp(Some(m), require_plan, params),
                m.mandate_id.clone(),
                m.sealed_digest.clone(),
                mandate::is_expired(m, now),
            ),
            None => (
                mandate::MandatePdpPlan::NoMandate,
                String::new(),
                String::new(),
                false,
            ),
        }
    };
    if matches!(plan, mandate::MandatePdpPlan::Replace) {
        // Access keeps the finished mission until the next seal replaces it: a
        // clear names no mission, and could erase the one sealed meanwhile.
        let retired = {
            let mut g = state.lock_inner();
            g.sessions
                .get_mut(&sess.session_id)
                .map_or(0, |live| clear_local_mandate(live, &mandate_id))
        };
        info!(
            session_id = %sess.session_id,
            retired,
            "Mission Seal complete; accepting new seal"
        );
        return PdpGate::ContinueLocal;
    }
    // An expired mission is ended here (local copy and access both), and
    // the agent told so: access may hold it no more, and its "no mission"
    // would read as an outage at every call until the visit's end.
    if expired || !matches!(plan, mandate::MandatePdpPlan::CheckStep) {
        return PdpGate::ContinueLocal;
    }

    let step = sealed_step::RunningStep::new(&mandate_id, name, args);
    let outcome = match outside_any_plan(state, sess, &step, args) {
        Some(deny) => deny,
        None => check_step_owned(state, guard, sess, &step, args, &sealed_digest, now).await,
    };
    match outcome {
        mandate::CheckStepOutcome::Allow { .. } => {
            info!(
                session_id = %sess.session_id,
                tool = %name,
                "Mission Seal CheckStep allow (access PDP)"
            );
            // Access consumed the step; keep Session.mandate in lockstep
            // so all_steps_done is true after commit. Otherwise a later
            // Story+Contract is planned as CheckStep and -32033s.
            sync_local_mandate_after_pdp_allow(state, &sess.session_id, &step, args);
            PdpGate::AllowUpstream(step)
        }
        mandate::CheckStepOutcome::Replay { cached, .. } => {
            info!(
                session_id = %sess.session_id,
                tool = %name,
                "Mission Seal CheckStep replay (access PDP)"
            );
            let body = patch_jsonrpc_id(cached, req_id);
            if let Err(e) = state
                .record_tool_call(
                    &sess.session_id,
                    sess.user_id.as_deref(),
                    name,
                    "mandate_replay",
                    "ok",
                    args,
                    Some(&body),
                )
                .await
            {
                return PdpGate::Stop(jsonl_sync_failed(
                    state,
                    &sess.session_id,
                    req_id.clone(),
                    e,
                ));
            }
            PdpGate::Stop(Json(body).into_response())
        }
        mandate::CheckStepOutcome::Deny { reason } => {
            // Local session has a mandate (we only CheckStep when
            // `has_mandate`); access miss = PDP unavailable, not HITL.
            if reason == "no_mandate" {
                let deny = jsonrpc_err(
                    req_id.clone(),
                    rpc_codes::UPSTREAM_OR_RECORDING,
                    "upstream_or_recording_sync",
                    Some(json!({
                        "tool": name,
                        "reason": "pdp_unavailable",
                        "mandate_id": mandate_id,
                        "sealed_digest": sealed_digest,
                    })),
                );
                if let Err(e) = state
                    .record_tool_call(
                        &sess.session_id,
                        sess.user_id.as_deref(),
                        name,
                        "deny",
                        "pdp_unavailable",
                        args,
                        None,
                    )
                    .await
                {
                    return PdpGate::Stop(jsonl_sync_failed(
                        state,
                        &sess.session_id,
                        req_id.clone(),
                        e,
                    ));
                }
                return PdpGate::Stop(Json(deny).into_response());
            }
            if reason == "mission_expired" {
                {
                    let mut g = state.lock_inner();
                    if let Some(live) = g.sessions.get_mut(&sess.session_id) {
                        clear_local_mandate(live, &mandate_id);
                    }
                }
                let deny = jsonrpc_err(
                    req_id.clone(),
                    mandate::ERR_MISSION_EXPIRED,
                    "mission_expired",
                    Some(json!({ "tool": name, "reason": "mission_expired" })),
                );
                if let Err(e) = state
                    .record_tool_call(
                        &sess.session_id,
                        sess.user_id.as_deref(),
                        name,
                        "deny",
                        "mission_expired",
                        args,
                        None,
                    )
                    .await
                {
                    return PdpGate::Stop(jsonl_sync_failed(
                        state,
                        &sess.session_id,
                        req_id.clone(),
                        e,
                    ));
                }
                return PdpGate::Stop(Json(deny).into_response());
            }
            let mission = (mandate_id.as_str(), sealed_digest.as_str());
            PdpGate::Stop(refuse_step(state, sess, req_id, name, args, reason, mission).await)
        }
    }
}

/// What let a gated `tools/call` through to the upstream.
#[derive(Debug, Clone)]
pub(crate) enum HitlAllow {
    /// A step of the active mission (access PDP or local CheckStep, or the
    /// first step of an approved plan): the step is in flight, and the
    /// relay settles it.
    Step(sealed_step::RunningStep),
    /// A classic approval (one-shot ticket), spent by this call. It names
    /// no step: the relay must never settle one for it, even one with the
    /// same digest. Kept so a call not sent can give it back.
    Ticket(HitlPending),
}

/// Ask access for a step of a mission approved after the call had passed
/// [`pdp_check_via_access`] without one. The local copy alone would let the
/// step run and leave it to be run again in access. A mission that ended in
/// between is not judged here: the call was not sent and can be sent again.
#[allow(clippy::result_large_err)]
async fn ask_access_again(
    state: &GatewayState,
    sess: &Session,
    req_id: &Value,
    name: &str,
    args: Option<&Value>,
    params: &Value,
    require_plan: bool,
) -> Result<HitlAllow, Response> {
    let now = unix_now();
    match pdp_check_via_access(state, sess, req_id, name, args, params, require_plan, now).await {
        PdpGate::Stop(resp) => Err(resp),
        PdpGate::AllowUpstream(step) => Ok(HitlAllow::Step(step)),
        PdpGate::ContinueLocal => {
            let reason = relay_recheck::REFUSED_WHILE_WAITING;
            let refusal = held_refusal(name, reason, relay_recheck::RETRY_MESSAGE);
            Err(refuse_relay(state, sess, req_id.clone(), name, args, refusal, reason).await)
        }
    }
}

/// The visit of a call waiting for a human ended meanwhile: the agent hears
/// it, and the call is recorded as refused.
async fn refuse_ended(
    state: &GatewayState,
    sess: &Session,
    req_id: &Value,
    name: &str,
    args: Option<&Value>,
) -> Response {
    let refusal =
        live_relay_refusal(state, &sess.session_id).unwrap_or_else(|| terminated_refusal(None));
    let reason = refusal.message.clone();
    refuse_relay(state, sess, req_id.clone(), name, args, refusal, &reason).await
}

/// HITL / Mission Seal for `tools/call`. `Ok` = proceed to upstream, with
/// what allowed it; `Err` = the answer to the agent.
///
/// Classic HITL: one-shot Approve then re-emit (pending_id or tool+digest match).
/// Mission Seal (`require_plan`): first call seals Contract → -32030; after
/// Approve, CheckStep enforces literal bindings (-32033 on drift).
/// A finished mission's Approved ticket is not a deny: the next Story and
/// Contract opens a new approval.
// The answer to the agent is the error side: an axum `Response`, as every
// handler of the relay returns it.
#[allow(
    clippy::too_many_arguments,
    clippy::let_and_return,
    clippy::result_large_err
)]
async fn handle_hitl_tools_call(
    state: &GatewayState,
    sess: &Session,
    req_id: &Value,
    name: &str,
    args: Option<&Value>,
    params: &Value,
    pending_id: Option<&str>,
    require_plan: bool,
) -> Result<HitlAllow, Response> {
    let digest = args_blake3(args);
    let now = unix_now();

    if state.access_guard.is_some() {
        match pdp_check_via_access(state, sess, req_id, name, args, params, require_plan, now).await
        {
            PdpGate::Stop(resp) => return Err(resp),
            PdpGate::AllowUpstream(step) => return Ok(HitlAllow::Step(step)),
            PdpGate::ContinueLocal => {}
        }
    }

    // Active mandate: CheckStep before upstream (PEP).
    // Lock is released before terminate+notify (avoid deadlock).
    let mut mandate_early: Option<Response> = None;
    let mut mandate_allow = None;
    let mut ask_access = false;
    enum MandateAudit {
        None,
        Expired,
        Replay(Value),
        Deny {
            reason: &'static str,
            mandate_id: String,
            sealed_digest: String,
        },
    }
    let mut mandate_audit = MandateAudit::None;
    {
        let mut guard = state.lock_inner();
        if let Some(live) = guard.sessions.get_mut(&sess.session_id) {
            if live
                .mandate
                .as_ref()
                .is_some_and(|m| mandate::pep_mandate_active(m) && mandate::is_expired(m, now))
            {
                info!(
                    session_id = %sess.session_id,
                    "Mission Seal mandate expired; clearing"
                );
                let id = live.mandate.as_ref().map(|m| m.mandate_id.clone());
                clear_local_mandate(live, &id.unwrap_or_default());
                // Access forgets it by itself.
                mandate_audit = MandateAudit::Expired;
            } else {
                match mandate::plan_mandate_pdp(live.mandate.as_ref(), require_plan, params) {
                    mandate::MandatePdpPlan::Replace => {
                        let id = live.mandate.as_ref().map(|m| m.mandate_id.clone());
                        let retired = clear_local_mandate(live, &id.unwrap_or_default());
                        info!(
                            session_id = %sess.session_id,
                            retired,
                            "Mission Seal complete; accepting new seal"
                        );
                    }
                    mandate::MandatePdpPlan::CheckStep
                    | mandate::MandatePdpPlan::Inactive
                    | mandate::MandatePdpPlan::NoMandate => {}
                }
                if let Some(ref mut mandate) = live.mandate
                    && mandate::pep_mandate_active(mandate)
                    && state.access_guard.is_some()
                {
                    // Approved since access was asked.
                    ask_access = true;
                } else if let Some(ref mut mandate) = live.mandate
                    && mandate::pep_mandate_active(mandate)
                {
                    let step = sealed_step::RunningStep::new(&mandate.mandate_id, name, args);
                    match mandate::check_run(mandate, &step.mandate_id, &step.run_id, name, args) {
                        mandate::CheckStepOutcome::Allow { .. } => {
                            info!(
                                session_id = %sess.session_id,
                                tool = %name,
                                "Mission Seal CheckStep allow"
                            );
                            mandate_allow = Some(step);
                        }
                        mandate::CheckStepOutcome::Replay { cached, .. } => {
                            info!(
                                session_id = %sess.session_id,
                                tool = %name,
                                "Mission Seal CheckStep replay (cached; no upstream)"
                            );
                            mandate_audit = MandateAudit::Replay(patch_jsonrpc_id(cached, req_id));
                        }
                        mandate::CheckStepOutcome::Deny { reason } => {
                            mandate_audit = MandateAudit::Deny {
                                reason,
                                mandate_id: mandate.mandate_id.clone(),
                                sealed_digest: mandate.sealed_digest.clone(),
                            };
                        }
                    }
                }
            }
        }
    }
    if ask_access {
        return ask_access_again(state, sess, req_id, name, args, params, require_plan).await;
    }
    match mandate_audit {
        MandateAudit::None => {}
        MandateAudit::Expired => {
            let deny = jsonrpc_err(
                req_id.clone(),
                mandate::ERR_MISSION_EXPIRED,
                "mission_expired",
                Some(json!({
                    "tool": name,
                    "reason": "mission_expired",
                })),
            );
            mandate_early = Some(
                match state
                    .record_tool_call(
                        &sess.session_id,
                        sess.user_id.as_deref(),
                        name,
                        "deny",
                        "mission_expired",
                        args,
                        None,
                    )
                    .await
                {
                    Err(e) => jsonl_sync_failed(state, &sess.session_id, req_id.clone(), e),
                    Ok(()) => Json(deny).into_response(),
                },
            );
        }
        MandateAudit::Replay(body) => {
            mandate_early = Some(
                match state
                    .record_tool_call(
                        &sess.session_id,
                        sess.user_id.as_deref(),
                        name,
                        "mandate_replay",
                        "ok",
                        args,
                        Some(&body),
                    )
                    .await
                {
                    Err(e) => jsonl_sync_failed(state, &sess.session_id, req_id.clone(), e),
                    Ok(()) => Json(body).into_response(),
                },
            );
        }
        MandateAudit::Deny {
            reason,
            mandate_id,
            sealed_digest,
        } => {
            let mission = (mandate_id.as_str(), sealed_digest.as_str());
            mandate_early =
                Some(refuse_step(state, sess, req_id, name, args, reason, mission).await);
        }
    }
    if let Some(resp) = mandate_early {
        return Err(resp);
    }
    if let Some(step) = mandate_allow {
        return Ok(HitlAllow::Step(step));
    }

    enum HitlCallOutcome {
        /// A step of the mission (an approved plan's ticket, checked).
        AllowStep(sealed_step::RunningStep),
        /// The plan was approved while this call was judged: its steps are
        /// allowed by access, never by the local copy.
        AskAccess,
        /// A classic approval, spent by this call.
        AllowTicket(HitlPending),
        ReplayCached(Value),
        Created(HitlPending),
        StillPending(HitlPending),
        ArgsMismatch,
        DeniedExhausted,
        QuotaExceeded,
        BadContract(String),
        MissingContract,
        MissingStory,
        /// The call stopped a mission, and no new plan came with it.
        Interrupted,
        BadStory(String),
        MandateDeny(String),
        /// The visit was cut after this call passed the door.
        VisitEnded,
    }

    // Expired pendings are dropped and recorded first: no `.await` may run
    // between a step put in flight below and the guard the relay arms. So
    // is an approval of this one call, once the tool requires a plan: it
    // was given under a rule that no longer applies. A refused one leaves no
    // line: it was decided, it did not expire.
    let key = mission_memory::key(name, args);
    let barred = mission_memory::is_barred(state, &sess.session_id, &key);
    let expired = {
        let mut guard = state.lock_inner();
        guard
            .sessions
            .get_mut(&sess.session_id)
            .map(|live| {
                let mut gone = purge_expired_hitl(&mut live.hitl_pendings, now);
                if require_plan {
                    let outdated = |p: &HitlPending| {
                        p.tool == name
                            && p.plan_contract_json.is_empty()
                            && (!barred || p.args_blake3 == digest)
                    };
                    let dropped = live.hitl_pendings.values().filter(|p| outdated(p));
                    gone.extend(dropped.filter(|p| p.status != HitlStatus::Denied).cloned());
                    live.hitl_pendings.retain(|_, p| !outdated(p));
                }
                gone
            })
            .unwrap_or_default()
    };
    // The agent may still name that approval: it is asked for a plan.
    let pending_id = pending_id.filter(|pid| {
        !expired
            .iter()
            .any(|p| p.pending_id == *pid && p.expires_at >= now)
    });
    hitl_requests::record_expired(state, &sess.session_id, sess.user_id.as_deref(), &expired).await;

    let (outcome, created) = 'judged: {
        let mut guard = state.lock_inner();
        let Some(live) = guard.sessions.get_mut(&sess.session_id) else {
            return Err(Json(jsonrpc_err(
                req_id.clone(),
                rpc_codes::SESSION_UNKNOWN,
                "session_expired_or_unknown",
                None,
            ))
            .into_response());
        };

        // An ended visit opens nothing and spends nothing: no end would
        // close it.
        if live.terminated || live.memory.drifted() {
            break 'judged (HitlCallOutcome::VisitEnded, false);
        }

        // A retry without pending_id reuses the matching pending (Approved
        // first, else still Pending) so agent retries do not flood approvers.
        let resolved_pid = pending_id.map(str::to_string).or_else(|| {
            let same =
                |p: &&HitlPending| p.tool == name && p.args_blake3 == digest && p.expires_at >= now;
            let values = || live.hitl_pendings.values().filter(same);
            values()
                .find(|p| p.status == HitlStatus::Approved)
                .or_else(|| values().find(|p| p.status == HitlStatus::Pending))
                .map(|p| p.pending_id.clone())
        });

        let plan_of =
            |p: &&HitlPending| p.status == HitlStatus::Approved && !p.plan_contract_json.is_empty();
        let named = resolved_pid
            .as_deref()
            .map(|pid| live.hitl_pendings.get(pid).filter(plan_of));
        // A done mission runs nothing more: each of its steps gives its
        // answer again, for as long as the approval lasts. Access is not
        // asked, it judges no step of a done mission.
        let approval = named.unwrap_or_else(|| {
            let mission = live.mandate.as_ref()?;
            let of_it = |p: &&HitlPending| plan_of(p) && p.mandate_id == mission.mandate_id;
            live.hitl_pendings.values().find(of_it)
        });
        let done = approval
            .filter(|p| p.expires_at >= now)
            .and_then(|p| {
                let of_it = |m: &&mut mandate::MandateState| m.mandate_id == p.mandate_id;
                live.mandate.as_mut().filter(of_it)
            })
            .filter(|m| mandate::all_steps_done(m))
            .map(|m| mandate::check_step(m, name, args));
        if let Some(mandate::CheckStepOutcome::Replay { cached, .. }) = done {
            break 'judged (HitlCallOutcome::ReplayCached(cached), false);
        }

        // Approved plan ticket whose mission is over, or is not the visit's
        // any more: it is never judged by the next one. Drop it and seal
        // again in this same call.
        let spent_plan = named.flatten().is_some_and(|p| {
            let its_call = p.args_blake3 == digest && p.tool == name;
            (done.is_some() && its_call)
                || live
                    .mandate
                    .as_ref()
                    .is_none_or(|m| m.mandate_id != p.mandate_id)
        });
        if spent_plan && let Some(pid) = resolved_pid.as_deref() {
            live.hitl_pendings.remove(pid);
            info!(
                session_id = %sess.session_id,
                tool = %name,
                "spent Mission Seal approval dropped; opening a new seal"
            );
            // The agent reads once why its mission stopped, then is asked
            // for a new plan.
            if let Some(mandate::CheckStepOutcome::Deny { reason }) = done
                && reason == mandate::REASON_MISSION_INTERRUPTED
            {
                break 'judged (HitlCallOutcome::MandateDeny(reason.to_string()), false);
            }
        }

        if let Some(pid) = resolved_pid.filter(|_| !spent_plan) {
            let outcome = match live.hitl_pendings.get(&pid).cloned() {
                None => HitlCallOutcome::DeniedExhausted,
                Some(p) if p.tool != name => HitlCallOutcome::DeniedExhausted,
                Some(p) if p.args_blake3 != digest => HitlCallOutcome::ArgsMismatch,
                Some(p) if p.status == HitlStatus::Denied || p.expires_at < now => {
                    live.hitl_pendings.remove(&pid);
                    HitlCallOutcome::DeniedExhausted
                }
                Some(p)
                    if p.status == HitlStatus::Approved
                        && !p.plan_contract_json.is_empty()
                        && state.access_guard.is_some() =>
                {
                    HitlCallOutcome::AskAccess
                }
                Some(p) if p.status == HitlStatus::Approved => {
                    live.hitl_pendings.remove(&pid);
                    if !p.plan_contract_json.is_empty() {
                        // A plan ticket whose mandate is gone was dropped
                        // above (`spent_plan`); fail closed all the same.
                        live.mandate
                            .as_mut()
                            .map_or(HitlCallOutcome::DeniedExhausted, |mandate| {
                                let step = sealed_step::RunningStep::new(&p.mandate_id, name, args);
                                let run = (step.mandate_id.as_str(), step.run_id.as_str());
                                match mandate::check_run(mandate, run.0, run.1, name, args) {
                                    mandate::CheckStepOutcome::Allow { .. } => {
                                        HitlCallOutcome::AllowStep(step)
                                    }
                                    mandate::CheckStepOutcome::Replay { cached, .. } => {
                                        HitlCallOutcome::ReplayCached(cached)
                                    }
                                    mandate::CheckStepOutcome::Deny { reason } => {
                                        HitlCallOutcome::MandateDeny(reason.to_string())
                                    }
                                }
                            })
                    } else {
                        live.memory.forget(&key);
                        HitlCallOutcome::AllowTicket(p)
                    }
                }
                // Denied and Approved are handled above: it is Pending.
                Some(p) => HitlCallOutcome::StillPending(p),
            };
            (outcome, false)
        } else if require_plan {
            let story = match mandate::extract_story(params) {
                None if barred && mandate::extract_contract(params).is_none() => {
                    (HitlCallOutcome::Interrupted, false)
                }
                None => (HitlCallOutcome::MissingStory, false),
                Some(raw) => match mandate::parse_story(&raw) {
                    Err(e) => (HitlCallOutcome::BadStory(e), false),
                    Ok(story) => match mandate::extract_contract(params) {
                        None => (HitlCallOutcome::MissingContract, false),
                        Some(raw_c) => match mandate::parse_contract(&raw_c)
                            .and_then(sealed_step::plan_fits)
                        {
                            Err(e) => (HitlCallOutcome::BadContract(e), false),
                            Ok(contract) => {
                                let matches_call = contract.steps.iter().any(|s| {
                                    s.operation == name
                                        && mandate::digest_args_raw(Some(&s.arguments)) == digest
                                });
                                if !matches_call {
                                    (
                                        HitlCallOutcome::BadContract(
                                            "call_not_in_contract_or_args_mismatch".into(),
                                        ),
                                        false,
                                    )
                                } else {
                                    let active = live
                                        .hitl_pendings
                                        .values()
                                        .filter(|p| {
                                            p.status == HitlStatus::Pending && p.expires_at >= now
                                        })
                                        .count();
                                    if active >= HITL_MAX_PENDING_PER_SESSION {
                                        (HitlCallOutcome::QuotaExceeded, false)
                                    } else {
                                        let mandate_id = uuid::Uuid::new_v4().to_string();
                                        let asset_id = GatewayState::mandate_asset_id(sess);
                                        match mandate::seal_mandate(
                                            &mandate_id,
                                            &sess.session_id,
                                            &asset_id,
                                            &contract,
                                            now,
                                        ) {
                                            Err(e) => (HitlCallOutcome::BadContract(e), false),
                                            Ok(sealed) => {
                                                let pending_id = uuid::Uuid::new_v4().to_string();
                                                let expires_at = now + hitl_pending_ttl_secs();
                                                let pending = HitlPending {
                                                    pending_id: pending_id.clone(),
                                                    tool: name.to_string(),
                                                    args_blake3: digest.clone(),
                                                    expires_at,
                                                    status: HitlStatus::Pending,
                                                    plan_contract_json: sealed
                                                        .contract_json
                                                        .clone(),
                                                    plan_story_json: mandate::story_to_json(&story),
                                                    mandate_id: sealed.mandate_id.clone(),
                                                    sealed_digest: sealed.sealed_digest.clone(),
                                                };
                                                live.memory.remember(key.clone());
                                                live.hitl_pendings
                                                    .insert(pending_id.clone(), pending.clone());
                                                (HitlCallOutcome::Created(pending), true)
                                            }
                                        }
                                    }
                                }
                            }
                        },
                    },
                },
            };
            story
        } else {
            let active = live
                .hitl_pendings
                .values()
                .filter(|p| p.status == HitlStatus::Pending && p.expires_at >= now)
                .count();
            if active >= HITL_MAX_PENDING_PER_SESSION {
                (HitlCallOutcome::QuotaExceeded, false)
            } else {
                let pending_id = uuid::Uuid::new_v4().to_string();
                let expires_at = now + hitl_pending_ttl_secs();
                let pending = HitlPending {
                    pending_id: pending_id.clone(),
                    tool: name.to_string(),
                    args_blake3: digest.clone(),
                    expires_at,
                    status: HitlStatus::Pending,
                    plan_contract_json: String::new(),
                    plan_story_json: String::new(),
                    mandate_id: String::new(),
                    sealed_digest: String::new(),
                };
                live.memory.remember(key.clone());
                live.hitl_pendings
                    .insert(pending_id.clone(), pending.clone());
                (HitlCallOutcome::Created(pending), true)
            }
        }
    };

    Err(match outcome {
        HitlCallOutcome::AllowStep(step) => return Ok(HitlAllow::Step(step)),
        HitlCallOutcome::AskAccess => {
            return ask_access_again(state, sess, req_id, name, args, params, require_plan).await;
        }
        HitlCallOutcome::AllowTicket(p) => return Ok(HitlAllow::Ticket(p)),
        HitlCallOutcome::ReplayCached(cached) => {
            let body = patch_jsonrpc_id(cached, req_id);
            if let Err(e) = state
                .record_tool_call(
                    &sess.session_id,
                    sess.user_id.as_deref(),
                    name,
                    "mandate_replay",
                    "ok",
                    args,
                    Some(&body),
                )
                .await
            {
                return Err(jsonl_sync_failed(
                    state,
                    &sess.session_id,
                    req_id.clone(),
                    e,
                ));
            }
            Json(body).into_response()
        }
        HitlCallOutcome::ArgsMismatch => {
            let deny = jsonrpc_err(
                req_id.clone(),
                rpc_codes::INVALID_PARAMS,
                "invalid_params",
                Some(json!({ "tool": name, "reason": "hitl_args_mismatch" })),
            );
            if let Err(e) = state
                .record_tool_call(
                    &sess.session_id,
                    sess.user_id.as_deref(),
                    name,
                    "deny",
                    "hitl_args_mismatch",
                    args,
                    None,
                )
                .await
            {
                return Err(jsonl_sync_failed(
                    state,
                    &sess.session_id,
                    req_id.clone(),
                    e,
                ));
            }
            Json(deny).into_response()
        }
        HitlCallOutcome::VisitEnded => refuse_ended(state, sess, req_id, name, args).await,
        HitlCallOutcome::MandateDeny(reason) => {
            refuse_step(state, sess, req_id, name, args, &reason, ("", "")).await
        }
        HitlCallOutcome::Interrupted => {
            let reason = mandate::REASON_MISSION_INTERRUPTED;
            refuse_step(state, sess, req_id, name, args, reason, ("", "")).await
        }
        HitlCallOutcome::MissingContract => {
            let reason = "require_plan_missing_contract";
            let data = json!({ "tool": name, "reason": reason });
            refuse_plan(state, sess, req_id, name, args, reason, data).await
        }
        HitlCallOutcome::MissingStory => {
            let reason = "require_plan_story_for_human";
            let data = json!({
                "tool": name,
                "reason": reason,
                "detail": "Story is required: a human supervisor will read it before Approve/Deny. Provide arguments.vauban.story (or _meta.vauban.story for curl) with summary, context, objective, risks.",
            });
            refuse_plan(state, sess, req_id, name, args, reason, data).await
        }
        HitlCallOutcome::BadStory(reason) | HitlCallOutcome::BadContract(reason) => {
            let data = json!({ "tool": name, "reason": reason });
            refuse_plan(state, sess, req_id, name, args, &reason, data).await
        }
        HitlCallOutcome::DeniedExhausted | HitlCallOutcome::QuotaExceeded => {
            let deny = jsonrpc_err(
                req_id.clone(),
                rpc_codes::HITL_DENIED,
                "hitl_denied_or_exhausted",
                None,
            );
            if let Err(e) = state
                .record_tool_call(
                    &sess.session_id,
                    sess.user_id.as_deref(),
                    name,
                    "hitl_deny",
                    "hitl_denied_or_exhausted",
                    args,
                    None,
                )
                .await
            {
                return Err(jsonl_sync_failed(
                    state,
                    &sess.session_id,
                    req_id.clone(),
                    e,
                ));
            }
            Json(deny).into_response()
        }
        HitlCallOutcome::StillPending(p) | HitlCallOutcome::Created(p) => {
            let mut data = json!({
                "pending_id": p.pending_id,
                "tool": p.tool,
                "args_blake3": p.args_blake3,
                "expires_at": rfc3339_from_secs(p.expires_at),
            });
            if !p.mandate_id.is_empty() {
                data["mandate_id"] = json!(p.mandate_id);
                data["sealed_digest"] = json!(p.sealed_digest);
            }
            if !created
                && mission_memory::plan_is_unread(params, &p.plan_contract_json, &p.plan_story_json)
            {
                data["plan"] = json!(mission_memory::PLAN_NOT_READ);
                data["message"] = json!(mission_memory::PLAN_NOT_READ_MESSAGE);
            }
            if created {
                // Not recorded, or its agent left meanwhile, so not opened:
                // web is never told of it, an approver can never approve
                // it, and the call sent again opens another. Its line may be
                // written all the same: another one closes it.
                let told = AtomicBool::new(false);
                let opened_or_not = Always(|| {
                    if !told.load(Ordering::SeqCst)
                        && let Some(live) = state.lock_inner().sessions.get_mut(&sess.session_id)
                        && live.hitl_pendings.remove(&p.pending_id).is_some()
                    {
                        live.memory.forget(&key);
                        let audit = state.audit.clone();
                        let (sid, user) = (sess.session_id.clone(), sess.user_id.clone());
                        let id = p.pending_id.clone();
                        tokio::spawn(async move {
                            let line = audit.record_hitl_not_opened(&sid, user.as_deref(), &id);
                            if let Err(e) = line.await {
                                error!(session_id = %sid, error = %e, "HITL correction was refused by the audit pipe");
                            }
                        });
                    }
                });
                if let Err(e) = state
                    .audit
                    .record_hitl_pending(
                        &sess.session_id,
                        sess.user_id.as_deref(),
                        &p.pending_id,
                        &p.tool,
                        &p.args_blake3,
                        &rfc3339_from_secs(p.expires_at),
                    )
                    .await
                {
                    drop(opened_or_not);
                    return Err(jsonl_sync_failed(
                        state,
                        &sess.session_id,
                        req_id.clone(),
                        e,
                    ));
                }
                let opened = Message::McpHitlPendingNotify {
                    session_id: sess.session_id.clone(),
                    pending_id: p.pending_id.clone(),
                    tool: p.tool.clone(),
                    args_blake3: p.args_blake3.clone(),
                    expires_at: rfc3339_from_secs(p.expires_at),
                    requester_user_id: sess.user_id.clone().unwrap_or_default(),
                    requester_api_key_id: sess.api_key_id.clone().unwrap_or_default(),
                    plan_contract_json: p.plan_contract_json.clone(),
                    plan_story_json: p.plan_story_json.clone(),
                    mandate_id: p.mandate_id.clone(),
                    sealed_digest: p.sealed_digest.clone(),
                    arguments_view: if p.plan_contract_json.is_empty() {
                        shared::mcp_args_view::args_view(args)
                    } else {
                        String::new()
                    },
                };
                told.store(true, Ordering::SeqCst);
                drop(opened_or_not);
                // Told under the lock that ends a visit: web never hears of a
                // request after the end that closed it.
                let still_waits = {
                    let inner = state.lock_inner();
                    let waits = inner
                        .sessions
                        .get(&sess.session_id)
                        .is_some_and(|s| s.hitl_pendings.contains_key(&p.pending_id));
                    if waits {
                        state.notify_web(opened);
                    }
                    waits
                };
                // Its visit ended while it was recorded: web never lists it.
                if !still_waits {
                    return Err(refuse_ended(state, sess, req_id, name, args).await);
                }
            }
            let err = jsonrpc_err(
                req_id.clone(),
                rpc_codes::APPROVAL_REQUIRED,
                "tool_approval_required",
                Some(data),
            );
            if let Err(e) = state
                .record_tool_call(
                    &sess.session_id,
                    sess.user_id.as_deref(),
                    name,
                    "hitl_pending",
                    "tool_approval_required",
                    args,
                    None,
                )
                .await
            {
                return Err(jsonl_sync_failed(
                    state,
                    &sess.session_id,
                    req_id.clone(),
                    e,
                ));
            }
            Json(err).into_response()
        }
    })
}

/// Compare `info` with the visit's pinned client; with `pin`, pin it when
/// none is. Another client ends the visit (`clientinfo_drift`).
async fn compare_client_info(
    state: &GatewayState,
    sess: &Session,
    info: &ClientInfo,
    pin: bool,
    req_id: &Value,
) -> Option<Response> {
    let drift = {
        let mut guard = state.lock_inner();
        let live = guard.sessions.get_mut(&sess.session_id)?;
        match &live.client_info {
            None => {
                if pin {
                    live.client_info = Some(info.clone());
                }
                None
            }
            Some(pinned) if pinned == info => None,
            Some(pinned) => Some((pinned.label(), info.label())),
        }
    };
    let (pinned_l, got_l) = drift?;
    let ended = Always(|| state.terminate_session(&sess.session_id, "clientinfo_drift"));
    if let Err(e) = state
        .audit
        .record_clientinfo_drift(&sess.session_id, sess.user_id.as_deref(), &pinned_l, &got_l)
        .await
    {
        // The visit ends all the same: a lost audit line never keeps a
        // swapped client running.
        warn!(session_id = %sess.session_id, error = %e, "MCP clientinfo drift was not accepted by the audit pipe");
    }
    drop(ended);
    Some(
        (
            StatusCode::BAD_REQUEST,
            Json(jsonrpc_err(
                req_id.clone(),
                rpc_codes::INVALID_REQUEST,
                "clientinfo_drift",
                None,
            )),
        )
            .into_response(),
    )
}

/// A request other than `tools/call`: refused while the visit is paused;
/// `initialize` and its notification, which reach the server, count
/// against the envelope. Each refusal is recorded.
async fn gate_other_method(
    state: &GatewayState,
    sess: &mut Session,
    method: &str,
    req_id: &Value,
) -> Option<Response> {
    let refused = if sess.suspended {
        Some(jsonrpc_err(
            req_id.clone(),
            rpc_codes::SESSION_SUSPENDED,
            "session_suspended",
            None,
        ))
    } else if matches!(method, "initialize" | "notifications/initialized") {
        check_envelope(state, sess).await.map(|mut err| {
            err["id"] = req_id.clone();
            err
        })
    } else {
        None
    }?;
    // Recorded like a `tools/call` meeting the envelope.
    let (decision, reason) = envelope_label(&refused);
    warn!(session_id = %sess.session_id, method = logged_method(method), decision, "request refused");
    if let Err(e) = record_method_refusal(state, sess, method, decision, &reason).await {
        return Some(jsonl_sync_failed(
            state,
            &sess.session_id,
            req_id.clone(),
            e,
        ));
    }
    Some(Json(refused).into_response())
}

/// A refused request other than `tools/call`: one line, in the visit's
/// JSONL and the WORM log (coalesced like a refused call when it may be
/// retried), under its method, or [`UNKNOWN_METHOD_EVENT`] for a method
/// Vauban does not relay.
async fn record_method_refusal(
    state: &GatewayState,
    sess: &Session,
    method: &str,
    decision: &str,
    reason: &str,
) -> std::io::Result<()> {
    let (event, mut extra) = recorded_method(method);
    extra.insert("decision".into(), json!(decision));
    extra.insert("reason".into(), json!(reason));
    let _counted = Always(|| state.count_refusal(&sess.session_id, decision, reason));
    state
        .audit
        .record_method_refused(
            &sess.session_id,
            sess.user_id.as_deref(),
            event,
            Value::Object(extra),
        )
        .await
}

/// What must follow the wait it is held across, also when the request is
/// dropped in the middle: its agent left.
struct Always<F: Fn()>(F);

impl<F: Fn()> Drop for Always<F> {
    fn drop(&mut self) {
        (self.0)();
    }
}

/// `event` of a refused request's line: its method when Vauban relays
/// it, else [`UNKNOWN_METHOD_EVENT`] with the method as sent (a short
/// printable one) or its size and BLAKE3.
fn recorded_method(method: &str) -> (&str, serde_json::Map<String, Value>) {
    if SUPPORTED_METHODS.contains(&method) {
        return (method, serde_json::Map::new());
    }
    let label = if method.len() <= MAX_RECORDED_METHOD_BYTES
        && method.chars().all(|c| c.is_ascii_graphic())
    {
        json!(method)
    } else {
        audit::args_digest(&json!(method))
    };
    let mut extra = serde_json::Map::new();
    extra.insert("method".into(), label);
    (UNKNOWN_METHOD_EVENT, extra)
}

/// `method` as the service log names it: never the text of the agent, which
/// may be a secret and has no bound of its own.
fn logged_method(method: &str) -> &str {
    recorded_method(method).0
}

/// The tool as the service log names it: one the visit knows, never another
/// name the agent wrote.
fn logged_tool<'a>(sess: &Session, name: &'a str) -> &'a str {
    if sess.tool_constraints.contains_key(name) || tool_granted(sess, name) {
        name
    } else {
        "unknown_tool"
    }
}

/// `event` of the line of a refused request whose method Vauban does not
/// relay (JSONL and WORM, frozen).
const UNKNOWN_METHOD_EVENT: &str = "unknown_method";
/// Longest method recorded as sent; a longer one is recorded as a digest.
const MAX_RECORDED_METHOD_BYTES: usize = 64;

/// A Require plan call without a whole, matching plan: `-32602` with its
/// reason, recorded as a policy refusal.
async fn refuse_plan(
    state: &GatewayState,
    sess: &Session,
    req_id: &Value,
    name: &str,
    args: Option<&Value>,
    reason: &str,
    data: Value,
) -> Response {
    if let Err(e) = state
        .record_tool_call(
            &sess.session_id,
            sess.user_id.as_deref(),
            name,
            "deny",
            reason,
            args,
            None,
        )
        .await
    {
        return jsonl_sync_failed(state, &sess.session_id, req_id.clone(), e);
    }
    Json(jsonrpc_err(
        req_id.clone(),
        rpc_codes::INVALID_PARAMS,
        "invalid_params",
        Some(data),
    ))
    .into_response()
}

/// A `tools/call` the gates refuse with `refusal`: one `deny` line
/// (`reason`), then the refusal.
async fn refuse_relay(
    state: &GatewayState,
    sess: &Session,
    req_id: Value,
    name: &str,
    args: Option<&Value>,
    refusal: RelayRefusal,
    reason: &str,
) -> Response {
    if let Err(e) = state
        .record_tool_call(
            &sess.session_id,
            sess.user_id.as_deref(),
            name,
            "deny",
            reason,
            args,
            None,
        )
        .await
    {
        return jsonl_sync_failed(state, &sess.session_id, req_id, e);
    }
    Json(jsonrpc_err(
        req_id,
        refusal.code,
        refusal.message.as_str(),
        refusal.data,
    ))
    .into_response()
}

/// Arguments outside the approved schema or forbidden keys: `-32602`
/// with the reason, recorded as a policy refusal.
async fn refuse_args(
    state: &GatewayState,
    sess: &Session,
    req_id: Value,
    name: &str,
    args: Option<&Value>,
    refusal: &ArgsRefusal,
) -> Response {
    let wire = refusal.wire_reason();
    // The detail names keys the agent wrote: for the agent only.
    warn!(
        session_id = %sess.session_id,
        tool = %name,
        wire,
        "tools/call args rejected"
    );
    let data = match refusal {
        ArgsRefusal::Invalid(detail) => json!({ "tool": name, "reason": detail }),
        ArgsRefusal::Unsupported(detail) => {
            json!({ "tool": name, "reason": wire, "message": detail })
        }
    };
    let refusal = RelayRefusal {
        code: rpc_codes::INVALID_PARAMS,
        message: wire.to_string(),
        data: Some(data),
    };
    refuse_relay(state, sess, req_id, name, args, refusal, wire).await
}

/// A request with a key the server could read differently from Vauban:
/// recorded as refused, answered `-32600 unknown_key`, never relayed.
async fn refuse_unknown_key(
    state: &GatewayState,
    sess: &Session,
    method: &str,
    params: &Value,
    req_id: Value,
    refused: request_body::KeyRefusal,
) -> Response {
    warn!(session_id = %sess.session_id, method = logged_method(method), "request refused: unknown key");
    let refusal = RelayRefusal {
        code: rpc_codes::INVALID_REQUEST,
        message: request_body::UNKNOWN_KEY.into(),
        data: Some(json!({
            "reason": request_body::UNKNOWN_KEY,
            "key": refused.key,
            "message": refused.message,
        })),
    };
    refuse_request(
        state,
        sess,
        method,
        params,
        req_id,
        StatusCode::BAD_REQUEST,
        refusal,
    )
    .await
}

/// A request of a visit already holding
/// [`relay_busy::MAX_INFLIGHT_PER_VISIT`] in flight: recorded as a
/// throttle (a `tools/call` as a refused call, any other method as a
/// refused request), then answered 503 `relay_busy`, to retry.
async fn refuse_busy_visit(
    state: &GatewayState,
    sess: &Session,
    method: &str,
    params: &Value,
    req_id: Value,
) -> Response {
    warn!(session_id = %sess.session_id, method = logged_method(method), "request refused: too many in flight");
    let recorded = if method == "tools/call" {
        let name = params.get("name").and_then(Value::as_str).unwrap_or("");
        let args = params.get("arguments").map(mandate::strip_vauban_args);
        state
            .record_tool_call(
                &sess.session_id,
                sess.user_id.as_deref(),
                name,
                "throttle",
                relay_busy::RELAY_BUSY,
                args.as_ref(),
                None,
            )
            .await
    } else {
        record_method_refusal(state, sess, method, "throttle", relay_busy::RELAY_BUSY).await
    };
    if let Err(e) = recorded {
        return jsonl_sync_failed(state, &sess.session_id, req_id, e);
    }
    (
        ANSWERED,
        Json(relay_busy::body(req_id, relay_busy::VISIT_BUSY_SENTENCE)),
    )
        .into_response()
}

/// A request refused before it is relayed, with `refusal`: recorded (a
/// `tools/call` as a refused call, any other method as a refused
/// request) under the refusal's message as reason, then answered.
async fn refuse_request(
    state: &GatewayState,
    sess: &Session,
    method: &str,
    params: &Value,
    req_id: Value,
    status: StatusCode,
    refusal: RelayRefusal,
) -> Response {
    let reason = refusal.message.as_str();
    let recorded = if method == "tools/call" {
        let name = params.get("name").and_then(Value::as_str).unwrap_or("");
        let args = params.get("arguments").map(mandate::strip_vauban_args);
        state
            .record_tool_call(
                &sess.session_id,
                sess.user_id.as_deref(),
                request_body::recorded_tool_name(name),
                "deny",
                reason,
                args.as_ref(),
                None,
            )
            .await
    } else {
        record_method_refusal(state, sess, method, "deny", reason).await
    };
    if let Err(e) = recorded {
        return jsonl_sync_failed(state, &sess.session_id, req_id, e);
    }
    (
        status,
        Json(jsonrpc_err(req_id, refusal.code, reason, refusal.data)),
    )
        .into_response()
}

async fn handle_mcp(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    ingress: Option<Extension<McpIngress>>,
    verified: Option<Extension<tunnel::TicketVerified>>,
    request: Request,
) -> Response {
    let Some(Extension(ingress)) = ingress else {
        return Json(jsonrpc_err(
            Value::Null,
            rpc_codes::UPSTREAM_OR_RECORDING,
            "ingress_required",
            None,
        ))
        .into_response();
    };
    if let Err(resp) = state.resolve_session(&headers) {
        return resp.into_response();
    }
    // The body is parsed only for a visit: a caller without a live ticket
    // reaches no parser.
    let read = request_body::read_json(request).await;
    // The visit as it is once the whole request is here: a body kept back
    // is judged by the rules and the mission of now, not of its first byte.
    let mut sess = match state.resolve_session(&headers) {
        Ok(s) => s,
        Err(resp) => return resp.into_response(),
    };
    let mut body = match read {
        Ok(body) => body,
        Err(request_body::Unread::Rejected(rejection)) => return *rejection,
        // Refused before it is parsed, so its method is not known.
        Err(request_body::Unread::TooManyValues(b)) => {
            warn!(session_id = %sess.session_id, "request refused: too many JSON values");
            let refusal = RelayRefusal {
                code: rpc_codes::INVALID_REQUEST,
                message: b.reason.into(),
                data: Some(json!({ "reason": b.reason, "key": b.key, "message": b.message })),
            };
            let status = StatusCode::BAD_REQUEST;
            return refuse_request(
                &state,
                &sess,
                "",
                &Value::Null,
                Value::Null,
                status,
                refusal,
            )
            .await;
        }
    };
    request_body::drop_client_meta(&mut body);
    // The ticket verified: this request may renew its tunnel's activity.
    if let Some(Extension(verified)) = &verified {
        verified.mark();
    }
    let method = body
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    // Read in place, never copied: a request may weigh several megabytes, and
    // it is kept until the server answers.
    let nothing = json!({});
    let params = body.get("params").unwrap_or(&nothing);
    // A tunnel visit reached on the direct door is refused before
    // anything else reads the request: no bound, no slot, no policy
    // refusal is counted for it. Recorded (coalesced like any retryable
    // refusal); an `id` Vauban would refuse is answered `null`.
    if sess.transport == "tunnel" && matches!(ingress, McpIngress::Direct { .. }) {
        warn!(session_id = %sess.session_id, method = logged_method(&method), "request refused: tunnel_required");
        let req_id = body
            .get("id")
            .filter(|id| request_body::bounded_token(id))
            .cloned()
            .unwrap_or(Value::Null);
        let refusal = RelayRefusal {
            code: rpc_codes::SESSION_UNKNOWN,
            message: "tunnel_required".into(),
            data: None,
        };
        let status = StatusCode::UNAUTHORIZED;
        return refuse_request(&state, &sess, &method, params, req_id, status, refusal).await;
    }
    // What the server would receive unbounded, or could not answer, is
    // refused before anything echoes it: a refused or missing `id` gets
    // `id: null`.
    if let Err(b) = request_body::check_bounds(&method, &body) {
        warn!(session_id = %sess.session_id, method = logged_method(&method), reason = b.reason, "request refused: id or bound");
        let req_id = if b.about_id() {
            Value::Null
        } else {
            body.get("id").cloned().unwrap_or(Value::Null)
        };
        let refusal = RelayRefusal {
            code: rpc_codes::INVALID_REQUEST,
            message: b.reason.into(),
            data: Some(json!({ "reason": b.reason, "key": b.key, "message": b.message })),
        };
        let status = StatusCode::BAD_REQUEST;
        return refuse_request(&state, &sess, &method, params, req_id, status, refusal).await;
    }
    let req_id = body.get("id").cloned().unwrap_or(Value::Null);
    // One visit holds a bounded share of the relay: past it the request is
    // answered busy at once, recorded, and never counted as a policy
    // refusal. The slot is given back when the request ends.
    let Some(_slot) = state.visit_slots.take(&sess.session_id) else {
        return refuse_busy_visit(&state, &sess, &method, params, req_id).await;
    };

    // Refused before any gate reads the request, and recorded like any
    // other refusal.
    let early = if !SUPPORTED_METHODS.contains(&method.as_str()) {
        Some((
            StatusCode::OK,
            rpc_codes::METHOD_NOT_FOUND,
            "method_not_found",
            Some(json!({ "method": method })),
        ))
    } else if sess.clientinfo_pin
        && sess.client_info.is_none()
        && !matches!(method.as_str(), "initialize" | PING)
    {
        // Nothing but `initialize` before the client said who it is: the
        // pin is set by the first `initialize`, so no call runs unpinned.
        // A `ping` runs nothing, and MCP allows it before `initialize`.
        Some((
            StatusCode::BAD_REQUEST,
            rpc_codes::INVALID_REQUEST,
            "initialize_required",
            None,
        ))
    } else {
        None
    };
    if let Some((status, code, message, data)) = early {
        warn!(session_id = %sess.session_id, method = logged_method(&method), reason = message, "request refused");
        let refusal = RelayRefusal {
            code,
            message: message.into(),
            data,
        };
        return refuse_request(&state, &sess, &method, params, req_id, status, refusal).await;
    }

    // A key the server could read differently from Vauban never passes:
    // the request is refused before the visit reads its fields.
    if let Err(refused) = request_body::check_request_keys(&method, &body) {
        return refuse_unknown_key(&state, &sess, &method, params, req_id, refused).await;
    }

    // Answered by Vauban, paused visit included: it says this connection
    // works, nothing about the server, which never sees it.
    if method == PING {
        let line = json!({ "decision": "allow" });
        if let Err(e) = state.audit.record_method(&sess.session_id, PING, line) {
            return jsonl_sync_failed(&state, &sess.session_id, req_id, e);
        }
        return Json(json!({ "jsonrpc": "2.0", "id": req_id, "result": {} })).into_response();
    }

    let mut pin_on_success: Option<ClientInfo> = None;
    // The version the server is asked for: one Vauban speaks, the latest
    // when the agent asked for another (MCP lifecycle, version
    // negotiation). What is not a version at all closes the visit.
    let mut asked_version: Option<&'static str> = None;
    if method == "initialize" {
        if let Ok(version) = protocol_version::negotiate(params.get("protocolVersion")) {
            asked_version = Some(version);
        } else {
            let reason = "unsupported_protocol_version";
            let ended = Always(|| state.terminate_session(&sess.session_id, reason));
            let recorded = record_method_refusal(&state, &sess, &method, "deny", reason).await;
            drop(ended);
            if let Err(e) = recorded {
                return jsonl_sync_failed(&state, &sess.session_id, req_id, e);
            }
            return (
                StatusCode::BAD_REQUEST,
                Json(jsonrpc_err(
                    req_id,
                    rpc_codes::INVALID_REQUEST,
                    "unsupported_protocol_version",
                    None,
                )),
            )
                .into_response();
        }
        if sess.clientinfo_pin {
            match ClientInfo::from_params(params) {
                None => {
                    let reason = "missing_client_info";
                    let ended = Always(|| state.terminate_session(&sess.session_id, reason));
                    let recorded =
                        record_method_refusal(&state, &sess, &method, "deny", reason).await;
                    drop(ended);
                    if let Err(e) = recorded {
                        return jsonl_sync_failed(&state, &sess.session_id, req_id, e);
                    }
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(jsonrpc_err(
                            req_id,
                            rpc_codes::INVALID_REQUEST,
                            "missing_client_info",
                            None,
                        )),
                    )
                        .into_response();
                }
                Some(info) => {
                    // Compared now; pinned only once the server accepted
                    // this initialize (below).
                    if let Some(resp) =
                        compare_client_info(&state, &sess, &info, false, &req_id).await
                    {
                        return resp;
                    }
                    pin_on_success = Some(info);
                }
            }
        }
    }

    // A paused visit sends nothing upstream, whatever the method; the
    // methods that reach the server meet the envelope like a call.
    if method != "tools/call"
        && let Some(resp) = gate_other_method(&state, &mut sess, &method, &req_id).await
    {
        return resp;
    }

    // tools/list is answered by Vauban from the approved cards: the agent
    // reads only what a human approved, and the upstream is never asked
    // . A change on the server is found by a signal (§5.4).
    if method == "tools/list" {
        let list = match tool_pages::page(served_tools_list(&sess), params.get("cursor")) {
            Ok(list) => list,
            Err(why) => {
                let refusal = RelayRefusal {
                    code: rpc_codes::INVALID_PARAMS,
                    message: "invalid_params".into(),
                    data: Some(json!({ "reason": why })),
                };
                let status = StatusCode::OK;
                return refuse_request(&state, &sess, &method, params, req_id, status, refusal)
                    .await;
            }
        };
        if let Err(e) = state.audit.record_method(
            &sess.session_id,
            "tools/list",
            json!({ "decision": "allow" }),
        ) {
            return jsonl_sync_failed(&state, &sess.session_id, req_id, e);
        }
        return Json(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": list,
        }))
        .into_response();
    }

    // What let a gated call through (HITL, a plan, a mission step).
    let mut hitl_allow: Option<HitlAllow> = None;

    if method == "tools/call" {
        let name = params.get("name").and_then(Value::as_str).unwrap_or("");
        let args = params
            .get("arguments")
            .cloned()
            .map(|a| mandate::strip_vauban_args(&a));

        if sess.suspended {
            let deny = jsonrpc_err(
                req_id.clone(),
                rpc_codes::SESSION_SUSPENDED,
                "session_suspended",
                None,
            );
            if let Err(e) = state
                .record_tool_call(
                    &sess.session_id,
                    sess.user_id.as_deref(),
                    name,
                    "suspended",
                    "session_suspended",
                    args.as_ref(),
                    None,
                )
                .await
            {
                return jsonl_sync_failed(&state, &sess.session_id, req_id.clone(), e);
            }
            return Json(deny).into_response();
        }

        if let Some(mut err) = check_envelope(&state, &mut sess).await {
            if let Some(obj) = err.as_object_mut() {
                obj.insert("id".into(), req_id.clone());
            }
            let (decision, reason) = envelope_label(&err);
            warn!(session_id = %sess.session_id, tool = logged_tool(&sess, name), decision, "tools/call envelope");
            if let Err(e) = state
                .record_tool_call(
                    &sess.session_id,
                    sess.user_id.as_deref(),
                    name,
                    decision,
                    &reason,
                    args.as_ref(),
                    None,
                )
                .await
            {
                return jsonl_sync_failed(&state, &sess.session_id, req_id.clone(), e);
            }
            return Json(err).into_response();
        }
        if sess.server_unverifiable {
            warn!(session_id = %sess.session_id, tool = logged_tool(&sess, name), "tools/call while the server cannot be verified");
            let deny = jsonrpc_err(
                req_id.clone(),
                rpc_codes::TOOL_PENDING_OR_DRIFT,
                "tool_pending_or_drift",
                Some(json!({
                    "tool": name,
                    "status": "unverifiable",
                    "message": asset_holds::UNVERIFIABLE_MESSAGE,
                })),
            );
            if let Err(e) = state
                .record_tool_call(
                    &sess.session_id,
                    sess.user_id.as_deref(),
                    name,
                    "deny",
                    "server_unverifiable",
                    args.as_ref(),
                    None,
                )
                .await
            {
                return jsonl_sync_failed(&state, &sess.session_id, req_id.clone(), e);
            }
            return Json(deny).into_response();
        }
        if sess.quarantined.contains(name) {
            warn!(session_id = %sess.session_id, tool = %name, "tools/call on quarantined tool");
            let deny = jsonrpc_err(
                req_id.clone(),
                rpc_codes::TOOL_PENDING_OR_DRIFT,
                "tool_pending_or_drift",
                Some(json!({
                    "tool": name,
                    "status": "quarantined",
                    "message": tool_drift::DRIFT_MESSAGE,
                })),
            );
            if let Err(e) = state
                .record_tool_call(
                    &sess.session_id,
                    sess.user_id.as_deref(),
                    name,
                    "deny",
                    "tool_definition_drift",
                    args.as_ref(),
                    None,
                )
                .await
            {
                return jsonl_sync_failed(&state, &sess.session_id, req_id.clone(), e);
            }
            return Json(deny).into_response();
        }
        if !tool_allowed(&sess, name) {
            let refusal = not_allowed_refusal(&sess, name);
            warn!(
                session_id = %sess.session_id,
                tool = logged_tool(&sess, name),
                reason = %refusal.message,
                "tools/call denied"
            );
            if let Err(e) = state
                .record_tool_call(
                    &sess.session_id,
                    sess.user_id.as_deref(),
                    name,
                    "deny",
                    &refusal.message,
                    args.as_ref(),
                    None,
                )
                .await
            {
                return jsonl_sync_failed(&state, &sess.session_id, req_id.clone(), e);
            }
            return Json(jsonrpc_err(
                req_id.clone(),
                refusal.code,
                &refusal.message,
                refusal.data,
            ))
            .into_response();
        }
        if let Some(constraint) = sess.tool_constraints.get(name)
            && let Some(a) = args.as_ref()
            && let Err(refused) = request_body::check_declared_spelling(a, &constraint.input_schema)
        {
            return refuse_unknown_key(&state, &sess, &method, params, req_id, refused).await;
        }
        if let Some(constraint) = sess.tool_constraints.get(name)
            && let Err(refusal) = validate_tool_args(constraint, args.as_ref())
        {
            return refuse_args(&state, &sess, req_id, name, args.as_ref(), &refusal).await;
        }

        // HITL / Mission Seal gate: no upstream until approved.
        let live_mandate = {
            let g = state.lock_inner();
            g.sessions
                .get(&sess.session_id)
                .and_then(|s| s.mandate.clone())
        };
        let (needs_hitl, require_plan) =
            relay_recheck::hitl_gate(&sess, live_mandate.as_ref(), name);
        // A call that may have run in a mission that stopped needs a new
        // plan, whatever its tool's mode.
        let key = mission_memory::key(name, args.as_ref());
        let barred = mission_memory::is_barred(&state, &sess.session_id, &key);
        let (needs_hitl, require_plan) = (needs_hitl || barred, require_plan || barred);
        if mandate::pep_enter_hitl(needs_hitl, live_mandate.as_ref()) {
            let pending_id = extract_pending_id(params);
            let gate = handle_hitl_tools_call(
                &state,
                &sess,
                &req_id,
                name,
                args.as_ref(),
                params,
                pending_id.as_deref(),
                mandate::pep_treat_as_require_plan(require_plan, live_mandate.as_ref()),
            )
            .await;
            match gate {
                Err(resp) => return resp,
                // Approved one-shot / CheckStep allow → fall through to upstream.
                Ok(allow) => hitl_allow = Some(allow),
            }
        }
    }

    // Only what Vauban checked goes to the server.
    let mut upstream_body = request_body::upstream_request_body(&method, &body);
    if let Some(version) = asked_version {
        upstream_body["params"]["protocolVersion"] = json!(version);
    }
    // What else of the body the server receives (`id`, `progressToken`,
    // the `initialize` parameters) is recorded before it is sent: in the
    // intent line of a call, in its own line for any other method. A line
    // that cannot be written sends nothing (and pins no client). The
    // `initialize` line is its intent: it claims no decision, its outcome
    // is recorded once the answer is checked.
    let forwarded = request_body::recorded_fields(&method, &upstream_body);
    if method != "tools/call" {
        let mut line = forwarded.clone();
        if method == "initialize" {
            line.insert("phase".into(), json!(audit::TOOL_CALL_PHASE_INTENT));
        }
        if let Err(e) = state
            .audit
            .record_method(&sess.session_id, &method, Value::Object(line))
        {
            return jsonl_sync_failed(&state, &sess.session_id, req_id, e);
        }
    }

    let call_tool_name = params
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    // Settled on every way this call ends, including a dropped request: the
    // step it was allowed as, and only that one. A classic approval names no
    // step (a call it let through never settles one, even one of a mission
    // with the same digest); unused, it is given back.
    let (running, ticket) = match &hitl_allow {
        Some(HitlAllow::Step(step)) => (Some(step.clone()), None),
        Some(HitlAllow::Ticket(p)) => (None, Some(p.clone())),
        None => (None, None),
    };
    let mission = running.as_ref().map(|r| r.mandate_id.clone());
    let mut step = sealed_step::SealedStep::arm(&state, &sess, running).holding(ticket.clone());
    let stopped = (method == "tools/call")
        .then(|| {
            live_relay_refusal(&state, &sess.session_id)
                .map(|r| {
                    let reason = r.message.clone();
                    (r, reason)
                })
                .or_else(|| live_tool_refusal(&state, &sess.session_id, &call_tool_name))
        })
        .flatten();
    // As the server gets them: without `vauban`.
    let call_args = upstream_body.pointer("/params/arguments");
    if let Some((refusal, reason)) = stopped {
        warn!(session_id = %sess.session_id, tool = %call_tool_name, reason = %reason, "tools/call stopped before relay");
        step.settle(mandate::StepOutcome::NotSent).await;
        return refuse_relay(
            &state,
            &sess,
            req_id,
            &call_tool_name,
            call_args,
            refusal,
            &reason,
        )
        .await;
    }
    if method == "tools/call" && sess.upstream_stream.is_some() {
        let decision = if hitl_allow.is_some() {
            "hitl_allow"
        } else {
            "allow"
        };
        // The intent is written first, then the audit is waited for: the agent
        // may leave meanwhile, and the intent still needs its result.
        step.owe_result(&call_tool_name, &req_id);
        if let Err(e) = state
            .audit
            .record_tool_call_intent(
                &sess.session_id,
                sess.user_id.as_deref(),
                &call_tool_name,
                decision,
                call_args,
                forwarded,
            )
            .await
        {
            error!(error = %e, "audit JSONL intent sync failed; tools/call not sent");
            step.result_given();
            if state.audit.recording_full(&sess.session_id) {
                step.settle(mandate::StepOutcome::NotSent).await;
                return state
                    .end_on_recording_limit(&sess.session_id)
                    .into_response();
            }
            // The intent may be on record (only its WORM line failed): the
            // record must say that the call was not sent.
            if let Err(w) = state
                .audit
                .record_tool_call_result(
                    &sess.session_id,
                    sess.user_id.as_deref(),
                    &call_tool_name,
                    audit::ToolCallOutcome::Refused,
                    "recording_sync_failed",
                    None,
                    &req_id,
                )
                .await
            {
                error!(error = %w, "audit JSONL result sync failed for a call not sent");
            }
            step.settle(mandate::StepOutcome::NotSent).await;
            return Json(jsonrpc_err(
                req_id,
                rpc_codes::UPSTREAM_OR_RECORDING,
                "recording_sync_failed",
                Some(json!({ "detail": e.to_string() })),
            ))
            .into_response();
        }
    }

    // A call is checked again once it holds the connection.
    let recheck = (method == "tools/call").then(|| {
        relay_recheck::CallRecheck::new(&call_tool_name, call_args, hitl_allow.is_some())
            .with_ticket(ticket.is_some())
            .with_step(mission.clone())
            .marking(step.sent_mark())
    });
    let (status, payload) = if sess.upstream_stream.is_some() {
        let rc = recheck.as_ref();
        match post_json_on_brokered_fd(&state, &sess, &method, &upstream_body, rc, None).await {
            Ok(v) => v,
            Err(UpstreamError::Cut(why)) => {
                // Ended, paused or refused while waiting its turn: nothing
                // was sent, the agent gets the answer a later request would
                // get.
                info!(session_id = %sess.session_id, method = logged_method(&method), why, "request cut before the upstream");
                if method == "tools/call" {
                    let (outcome, code) = if why == relay_recheck::CUT_REFUSED {
                        (
                            audit::ToolCallOutcome::Refused,
                            relay_recheck::REFUSED_WHILE_WAITING,
                        )
                    } else {
                        (
                            audit::ToolCallOutcome::UpstreamError,
                            UpstreamError::Cut(why).reason_code(),
                        )
                    };
                    step.result_given();
                    if let Err(w) = state
                        .audit
                        .record_tool_call_result(
                            &sess.session_id,
                            sess.user_id.as_deref(),
                            &call_tool_name,
                            outcome,
                            code,
                            None,
                            &req_id,
                        )
                        .await
                    {
                        error!(error = %w, "audit JSONL result sync failed after a cut");
                    }
                }
                step.settle(mandate::StepOutcome::NotSent).await;
                if let Some(found) = recheck.as_ref().and_then(relay_recheck::CallRecheck::take) {
                    return relay_recheck::answer(
                        &state, &headers, &sess, req_id, &method, params, found, call_args,
                    )
                    .await;
                }
                if why == "suspended" {
                    return Json(jsonrpc_err(
                        req_id,
                        rpc_codes::SESSION_SUSPENDED,
                        "session_suspended",
                        None,
                    ))
                    .into_response();
                }
                let close = state
                    .lock_inner()
                    .sessions
                    .get(&sess.session_id)
                    .and_then(|s| s.close_message.clone());
                return terminated_http_error(close.as_deref()).into_response();
            }
            Err(e) => {
                let detail = e.to_string();
                warn!(session_id = %sess.session_id, error = %detail, "upstream on brokered FD failed");
                if method == "tools/call" {
                    let outcome = if matches!(e, UpstreamError::Timeout(_)) {
                        audit::ToolCallOutcome::Timeout
                    } else {
                        audit::ToolCallOutcome::UpstreamError
                    };
                    step.result_given();
                    if let Err(w) = state
                        .audit
                        .record_tool_call_result(
                            &sess.session_id,
                            sess.user_id.as_deref(),
                            &call_tool_name,
                            outcome,
                            e.reason_code(),
                            Some(&json!({ "detail": detail })),
                            &req_id,
                        )
                        .await
                    {
                        error!(error = %w, "audit JSONL result sync failed after upstream error");
                    }
                }
                // The recording holds the intent of `initialize`: its failure
                // goes next to it.
                if method == "initialize"
                    && let Err(w) = record_method_refusal(
                        &state,
                        &sess,
                        &method,
                        "upstream_error",
                        e.reason_code(),
                    )
                    .await
                {
                    return jsonl_sync_failed(&state, &sess.session_id, req_id, w);
                }
                // Only a call that never left Vauban gives its step, or its
                // approval, back.
                let interrupted = step
                    .settle(if e.never_sent() {
                        mandate::StepOutcome::NotSent
                    } else {
                        mandate::StepOutcome::Unknown
                    })
                    .await;
                return (
                    ANSWERED,
                    Json(jsonrpc_err(
                        req_id,
                        rpc_codes::UPSTREAM_OR_RECORDING,
                        e.reason_code(),
                        Some(upstream_failure_data(&detail, interrupted)),
                    )),
                )
                    .into_response();
            }
        }
    } else {
        warn!(
            session_id = %sess.session_id,
            method = logged_method(&method),
            "refusing upstream without brokered FD"
        );
        step.settle(mandate::StepOutcome::NotSent).await;
        return (
            ANSWERED,
            Json(jsonrpc_err(
                req_id,
                rpc_codes::UPSTREAM_OR_RECORDING,
                "upstream_fd_required",
                Some(json!({
                    "detail": "no brokered upstream FD"
                })),
            )),
        )
            .into_response();
    };

    // The call matched the approved card, yet the server says the tool or its
    // arguments are unknown: read in the server's own words.
    let card_may_have_changed = method == "tools/call" && conforming_call_refused(&payload);
    // From here on an error of the server cannot be taken for one of Vauban's.
    let mut out = server_error::as_the_servers(payload);
    if method == "initialize"
        && let Some(result) = out.get_mut("result")
    {
        // The agent is told a version Vauban speaks, never another.
        let sent = asked_version.unwrap_or(protocol_version::LATEST);
        let Ok(told) = protocol_version::answered(result.get("protocolVersion"), sent) else {
            warn!(session_id = %sess.session_id, "upstream answered a protocol version Vauban does not speak");
            let ended = Always(|| {
                state.terminate_session(&sess.session_id, "upstream_protocol_version");
            });
            let recorded = record_method_refusal(
                &state,
                &sess,
                &method,
                "upstream_error",
                "upstream_protocol_error",
            )
            .await;
            drop(ended);
            if let Err(e) = recorded {
                return jsonl_sync_failed(&state, &sess.session_id, req_id, e);
            }
            return (
                ANSWERED,
                Json(jsonrpc_err(
                    req_id,
                    rpc_codes::UPSTREAM_OR_RECORDING,
                    "upstream_protocol_error",
                    Some(json!({
                        "detail": "upstream answered a protocol version Vauban does not speak"
                    })),
                )),
            )
                .into_response();
        };
        // The server accepted this initialize: the client is pinned
        // now, and only now may the visit call tools.
        if let Some(info) = pin_on_success.take()
            && let Some(resp) = compare_client_info(&state, &sess, &info, true, &req_id).await
        {
            return resp;
        }
        // The first initialize of a visit compares the cards, and the
        // server is then compared periodically while a visit is open:
        // a server that changes without saying so is caught.
        let first_open = opened_for_comparison(&state, &sess);
        // A server card other than the one kept at discovery is a
        // change signal: the cards are compared.
        if sess.server_card.as_ref().is_some_and(|kept| {
            use shared::mcp_tool_fingerprint::{server_card, server_card_signal_part};
            server_card_signal_part(kept) != server_card_signal_part(&server_card(result))
        }) {
            raise_signal(&state, &sess, server_watch::Signal::ServerCardChanged);
        } else if sess
            .asset_id
            .as_deref()
            .is_some_and(|a| state.server_watch.take_owed(a))
        {
            // A comparison no visit could run before: this one does.
            raise_signal(&state, &sess, server_watch::Signal::Retry);
        } else if first_open {
            raise_signal(&state, &sess, server_watch::Signal::VisitOpened);
        }
        if first_open && let Some(asset) = sess.asset_id.as_deref() {
            watch_periodically(&state, asset);
        }
        let verdict = agent_view::attach_visit_instructions(
            result,
            sess.allowed_tools.as_deref(),
            &sess.tool_constraints,
            sess.approved_instructions_fp.as_deref(),
            sess.approved_instructions_text.as_deref(),
        );
        let instructions = result
            .get("instructions")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        *result = agent_view::rebuild_initialize(result, instructions, sess.server_card.as_ref());
        result["protocolVersion"] = json!(told);
        if let agent_view::UpstreamInstructions::Omitted { live_fp, text } = verdict {
            report_instructions_drift(&state, &sess, live_fp, &text).await;
            raise_signal(&state, &sess, server_watch::Signal::InstructionsChanged);
        }
    }

    // The answer passed every check: the `initialize` is allowed, its
    // result line says so (a refusal above wrote its own line instead).
    if method == "initialize" {
        let outcome = if out.get("result").is_some() {
            audit::ToolCallOutcome::Ok
        } else {
            audit::ToolCallOutcome::UpstreamError
        };
        let line = json!({
            "phase": audit::TOOL_CALL_PHASE_RESULT,
            "decision": "allow",
            "outcome": outcome.as_str(),
            "rpc_id": req_id,
        });
        if let Err(e) = state.audit.record_method(&sess.session_id, &method, line) {
            return jsonl_sync_failed(&state, &sess.session_id, req_id, e);
        }
    }

    if method == "tools/call" {
        if card_may_have_changed {
            raise_signal(&state, &sess, server_watch::Signal::ConformingCallRefused);
        }
        let (outcome, reason_code) = if status >= 400 {
            (audit::ToolCallOutcome::UpstreamError, "upstream_http_error")
        } else {
            (audit::ToolCallOutcome::Ok, "ok")
        };
        step.result_given();
        if let Err(e) = state
            .audit
            .record_tool_call_result(
                &sess.session_id,
                sess.user_id.as_deref(),
                &call_tool_name,
                outcome,
                reason_code,
                Some(&out),
                &req_id,
            )
            .await
        {
            error!(error = %e, "audit JSONL sync failed after tools/call");
            // The upstream ran the call; without its recorded result the step
            // cannot be replayed honestly nor run again.
            let interrupted = step.settle(mandate::StepOutcome::Unknown).await;
            return Json(jsonrpc_err(
                req_id,
                rpc_codes::UPSTREAM_OR_RECORDING,
                "recording_sync_failed",
                Some(upstream_failure_data(&e.to_string(), interrupted)),
            ))
            .into_response();
        }
        step.settle(sealed_step::answered(status, &out)).await;
    }

    if method == "notifications/initialized" {
        return StatusCode::NO_CONTENT.into_response();
    }

    (ANSWERED, Json(out)).into_response()
}

/// HTTP status of an answer that names the request it is for, a JSON-RPC
/// error included. The request failed, not the exchange: over a 4xx or 5xx
/// an MCP client drops the connection and every call on it (the official
/// Python SDK 1.x), or takes a refusal of the MCP server for one of its own
/// ticket. Refusals of the ticket, of the visit or of a body Vauban does
/// not read keep their 4xx.
const ANSWERED: StatusCode = StatusCode::OK;

/// JSON-RPC "method not found" and "invalid params": what a server answers
/// a call whose tool or arguments it no longer knows.
fn conforming_call_refused(out: &Value) -> bool {
    out.pointer("/error/code")
        .and_then(Value::as_i64)
        .is_some_and(|c| {
            c == i64::from(rpc_codes::METHOD_NOT_FOUND) || c == i64::from(rpc_codes::INVALID_PARAMS)
        })
}

fn appliance_session_ttl_secs() -> f64 {
    appliance_session_ttl_secs_from(std::env::var("SESSION_TTL_SECONDS").ok().as_deref())
}

fn appliance_session_ttl_secs_from(raw: Option<&str>) -> f64 {
    raw.and_then(|v| v.parse::<f64>().ok())
        .filter(|d| *d > 0.0)
        .map(|d| d.clamp(30.0, 28_800.0))
        .unwrap_or(3600.0)
}

/// Open refusal when web's `expires_at` is not a strict RFC 3339 time.
const INVALID_EXPIRES_AT: &str = "Invalid expires_at";

fn clamp_visit_expires_at(raw: f64, now: f64, appliance_ttl: f64) -> f64 {
    let cap = appliance_ttl.clamp(30.0, 28_800.0);
    raw.min(now + cap)
}

/// Strict RFC 3339 date-time (`YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`),
/// as unix seconds. Anything else, including a day the month does not
/// have, is `None`: a visit's end is never guessed. chrono reads it;
/// refused first is what chrono also takes and web never sends: a space
/// for `T`, a leap second, more than nanosecond precision.
fn parse_rfc3339_strict(s: &str) -> Option<f64> {
    let b = s.as_bytes();
    let frac_digits = b.iter().skip(20).take_while(|c| c.is_ascii_digit()).count();
    if b.len() < 20
        || !matches!(b[10], b'T' | b't')
        || b[17..19] == *b"60"
        || (b[19] == b'.' && frac_digits > 9)
    {
        return None;
    }
    let t = chrono::DateTime::parse_from_rfc3339(s).ok()?;
    Some(t.timestamp() as f64 + f64::from(t.timestamp_subsec_nanos()) / 1e9)
}

const TLS_PIN_REQUIRED: &str =
    "TLS pin required for MCP upstream (connection_config.mcp_upstream_tls_spki)";

/// Brokered FD → pinned TLS → HTTP/1.1 client. No plaintext path, loopback
/// included (ADR 010).
async fn upstream_over_tls(
    tcp: tokio::net::TcpStream,
    host: &str,
    port: u16,
    pin: Option<&str>,
) -> Result<upstream_http::Upstream, String> {
    let pin = pin
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(TLS_PIN_REQUIRED)?;
    let tls = tls_pin::connect_pinned(tcp, host.trim(), pin).await?;
    let authority = upstream_http::upstream_authority(host, port);
    upstream_http::Upstream::handshake(tls, &authority)
        .await
        .map_err(|e| e.to_string())
}

fn build_router(state: GatewayState) -> Router {
    Router::new()
        .route("/mcp", post(handle_mcp))
        .layer(DefaultBodyLimit::max(
            upstream_http::MAX_UPSTREAM_BODY_BYTES,
        ))
        .with_state(state)
}

#[allow(clippy::too_many_arguments)]
fn apply_session_update(
    sess: &mut Session,
    allowed_tools: Option<Vec<String>>,
    tool_constraints_json: Option<&str>,
    envelope_max_calls: Option<u32>,
    envelope_window_seconds: Option<u32>,
    envelope_on_exceed: Option<String>,
    expires_at: Option<String>,
    resume_recours: bool,
) -> bool {
    let mut widened = false;
    if let Some(new_tools) = allowed_tools {
        widened = match &sess.allowed_tools {
            None => !new_tools.is_empty(),
            Some(current) => new_tools.iter().any(|t| !current.contains(t)),
        };
        if widened {
            warn!(
                session_id = %sess.session_id,
                "mcp_privilege_escalation_attempt: update tried to add a tool \
                 absent from the current whitelist -- addition ignored"
            );
            let allowed_and_current: Vec<String> = match &sess.allowed_tools {
                Some(current) => new_tools
                    .into_iter()
                    .filter(|t| current.contains(t))
                    .collect(),
                // Fail-closed: no current whitelist → refuse to install tools via update.
                None => Vec::new(),
            };
            sess.allowed_tools = Some(allowed_and_current);
        } else {
            sess.allowed_tools = Some(new_tools);
        }
    }
    if let Some(raw) = tool_constraints_json {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && trimmed != "{}" {
            match parse_constraints_json(trimmed) {
                Ok(incoming) if !incoming.is_empty() => {
                    merge_constraints_tighten(&mut sess.tool_constraints, incoming);
                }
                Ok(_) => {}
                Err(e) => {
                    // A tightening we cannot read must not leave the old,
                    // looser constraints in force.
                    error!(
                        session_id = %sess.session_id,
                        error = %e,
                        "McpSessionUpdate: unreadable tool constraints, no tool callable"
                    );
                    sess.allowed_tools = Some(Vec::new());
                }
            }
        }
    }
    if let Some(v) = envelope_max_calls {
        sess.envelope_max = v;
    }
    if let Some(v) = envelope_window_seconds {
        sess.envelope_window = v;
    }
    if let Some(v) = envelope_on_exceed {
        let v = v.trim();
        if v.is_empty() {
            // Leave on_exceed unchanged (recheck / partial updates).
        } else if validate_on_exceed(v).is_ok() {
            if v == "suspend" && !resume_recours {
                warn!(
                    session_id = %sess.session_id,
                    "ignoring envelope_on_exceed=suspend without Resume recours (B-4)"
                );
            } else {
                sess.on_exceed = v.to_string();
            }
        } else {
            warn!(
                session_id = %sess.session_id,
                on_exceed = %v,
                "McpSessionUpdate: ignoring invalid envelope_on_exceed"
            );
        }
    }
    // An end that cannot be read ends the visit now: an update can only
    // shorten, so the shortest reading wins.
    if let Some(raw) = expires_at {
        let new_expiry = parse_rfc3339_strict(&raw).unwrap_or_else(|| {
            warn!(session_id = %sess.session_id, expires_at = %raw, "McpSessionUpdate: unreadable expires_at; visit expires now");
            unix_now()
        });
        if new_expiry < sess.expires_at {
            sess.expires_at = new_expiry;
        }
    }
    widened
}

struct ControlLoopState {
    start_time: Instant,
    requests_processed: u64,
    shutdown: bool,
}

fn handle_control(ctrl: ControlMessage, st: &mut ControlLoopState) -> Option<Message> {
    match ctrl {
        ControlMessage::Ping { seq } => {
            st.requests_processed = st.requests_processed.saturating_add(1);
            Some(Message::Control(ControlMessage::Pong {
                seq,
                stats: ServiceStats {
                    uptime_secs: st.start_time.elapsed().as_secs(),
                    requests_processed: st.requests_processed,
                    audit_events_dropped: audit::worm_dropped_total(),
                    recording_try_send_full: audit::jsonl_append_failed_total(),
                    ..ServiceStats::default()
                },
            }))
        }
        ControlMessage::Drain => Some(Message::Control(ControlMessage::DrainComplete {
            pending_requests: 0,
        })),
        ControlMessage::Shutdown => {
            st.shutdown = true;
            None
        }
        ControlMessage::Pong { .. } | ControlMessage::DrainComplete { .. } => None,
    }
}

/// Re-broker once (IACS-style) when the hop-1 FD is dead. A `tools/call`
/// already written to the wire is never replayed (no double execution).
fn should_rebroker(method: &str, err: &UpstreamError) -> bool {
    err.retry_safe() || (err.is_dead() && method != "tools/call")
}

/// POST on the hop-1 FD. The method's time covers the whole request: the
/// wait for its turn, a new connection if it needs one, and the answer.
async fn post_json_on_brokered_fd(
    state: &GatewayState,
    sess: &Session,
    method: &str,
    body: &Value,
    recheck: Option<&relay_recheck::CallRecheck<'_>>,
    turn: Option<Duration>,
) -> Result<(u16, Value), UpstreamError> {
    let stream = sess
        .upstream_stream
        .as_ref()
        .ok_or_else(|| UpstreamError::Unavailable("no brokered upstream stream".into()))?;
    let bearer = sess.upstream_bearer.as_deref().map(|b| b.as_str());
    let identity = sess.identity.as_deref();
    let timeout = state.upstream_timeouts.for_method(method);
    let deadline = tokio::time::Instant::now() + timeout;
    let left = || deadline.saturating_duration_since(tokio::time::Instant::now());
    // The comparison waits a short turn behind an agent's call, then reads
    // through another visit or later (`UpstreamError::Busy`); an agent's
    // request waits as long as it may run.
    let turn = turn.unwrap_or(timeout);
    // Once it holds the connection, a call is checked again against the
    // visit as it is now (`relay_recheck`).
    let live = || {
        state.still_live(&sess.session_id, method)?;
        recheck.map_or(Ok(()), |c| c.check(state, &sess.session_id))
    };
    let mut stream = Arc::clone(stream);
    let (mut announced, mut renewed) = (false, false);
    let mut attempt = 0;
    let out = loop {
        let out = stream
            .post_guarded(bearer, identity, body, turn, left(), live)
            .await
            // What is said is the time the request had, not what was left.
            .map_err(|e| match e {
                UpstreamError::Timeout(_) => UpstreamError::Timeout(timeout),
                UpstreamError::Busy(_) => UpstreamError::Busy(turn.min(timeout)),
                other => other,
            });
        // The server announced a tool list change in its answer.
        announced |= stream.take_list_changed();
        renewed |= stream.take_renewed();
        let Err(e) = &out else { break out };
        // After the first retry, only a request that was not sent goes on
        // again: another request of the visit used the new connection up.
        let again = match attempt {
            0 => should_rebroker(method, e),
            _ => e.retry_safe() && attempt < relay_busy::MAX_INFLIGHT_PER_VISIT,
        };
        if !again {
            break out;
        }
        if let Some(call) = recheck.filter(|_| e.never_sent()) {
            call.not_sent();
        }
        attempt += 1;
        info!(
            session_id = %sess.session_id,
            error = %e,
            "mcp rebroker: hop-1 FD dead — supervisor TcpConnect retry"
        );
        let next = tokio::time::timeout_at(deadline, next_connection(state, sess, &stream, left()))
            .await
            .unwrap_or_else(|_| {
                Err(anyhow::anyhow!(
                    "no new connection within {} s",
                    timeout.as_secs()
                ))
            })
            .map_err(|e| UpstreamError::Unavailable(format!("{e:#}")));
        // What the dead connection learned is still told below.
        stream = match next {
            Ok(next) => next,
            Err(e) => break Err(e),
        };
    };
    if renewed {
        info!(session_id = %sess.session_id, "the MCP server forgot its session; `initialize` said again");
        record_on_visits(
            state,
            std::slice::from_ref(sess),
            SERVER_SESSION_RENEWED,
            &json!({ "method": method }),
        );
    }
    // A server that announced a change, or restarted and may serve other
    // cards: a signal.
    if announced {
        raise_signal(state, sess, server_watch::Signal::ListChanged);
    } else if renewed {
        raise_signal(state, sess, server_watch::Signal::SessionRenewed);
    }
    out
}

/// The connection that replaces `dead` for this visit: the one another of
/// its requests just opened, or a new one. One request asks for it, the
/// others wait, `within` at most.
async fn next_connection(
    state: &GatewayState,
    sess: &Session,
    dead: &Arc<upstream_http::Upstream>,
    within: Duration,
) -> anyhow::Result<Arc<upstream_http::Upstream>> {
    let _one = tokio::time::timeout(within, dead.replacing.lock())
        .await
        .map_err(|_| anyhow::anyhow!("no new connection within {} s", within.as_secs()))?;
    let current = state
        .lock_inner()
        .sessions
        .get(&sess.session_id)
        .filter(|s| !s.terminated)
        .and_then(|s| s.upstream_stream.clone());
    if let Some(current) = current
        && !Arc::ptr_eq(&current, dead)
    {
        return Ok(current);
    }
    replace_brokered_upstream(state, sess, dead.mcp_session()).await
}

async fn replace_brokered_upstream(
    state: &GatewayState,
    sess: &Session,
    mcp_session: upstream_http::McpSession,
) -> anyhow::Result<Arc<upstream_http::Upstream>> {
    // An ended visit gets no new connection.
    state
        .still_live(&sess.session_id, "initialize")
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let rb = state
        .rebroker
        .get()
        .ok_or_else(|| anyhow::anyhow!("rebroker not wired (no supervisor FD socket)"))?;
    let tcp = rb
        .open(
            &sess.session_id,
            &sess.upstream_host,
            sess.upstream_port,
            &sess.session_token,
        )
        .await
        .map_err(|e| anyhow::anyhow!("no new connection to the MCP server: {e}"))?;
    let io = upstream_over_tls(
        tcp,
        &sess.upstream_host,
        sess.upstream_port,
        sess.upstream_tls_spki_pin.as_deref(),
    )
    .await
    .map_err(anyhow::Error::msg)?
    .with_session(mcp_session);
    let arc = Arc::new(io);
    {
        // Installed only on a visit still running: one ended during the
        // handshake keeps no connection.
        install_if_live(&mut state.lock_inner(), &sess.session_id, &arc)?;
    }
    Ok(arc)
}

/// Give a running visit its new upstream connection; an ended or
/// forgotten one gets none.
fn install_if_live(
    g: &mut GatewayInner,
    session_id: &str,
    io: &Arc<upstream_http::Upstream>,
) -> anyhow::Result<()> {
    let live = g
        .sessions
        .get_mut(session_id)
        .filter(|s| !s.terminated)
        .ok_or_else(|| anyhow::anyhow!("visit ended during the re-broker"))?;
    live.upstream_stream = Some(Arc::clone(io));
    Ok(())
}

/// The asset's signing key for this visit: vault ciphertext only, decrypted
/// here, never kept in clear beyond the signer.
async fn sign_identity(
    vault: Option<&Arc<VaultDecryptClient>>,
    signing_key: vault::IdentityKey,
    user_id: &str,
    user_name: &str,
    session_id: &str,
    asset_id: &str,
) -> Result<identity_jwt::IdentitySigner, vault::SecretError> {
    let seed = vault::materialise_identity_seed(vault, signing_key.blob, asset_id).await?;
    let signer = identity_jwt::IdentitySigner::from_seed_b64(
        &seed, user_id, user_name, session_id, asset_id,
    )
    .map_err(vault::SecretError::Failed)?;
    vault::check_public_key(&signer, &signing_key.public_key)?;
    Ok(signer)
}

/// Write the WORM line of a refused secret;
/// a line the audit cannot write is logged, the refusal stands.
async fn audit_secret_refused(
    audit: &McpAudit,
    ids: (&str, &str, &str),
    refused: &vault::SecretRefused,
    discovery: bool,
) {
    let (session_id, user_id, asset_id) = ids;
    let written = if discovery {
        audit
            .record_discover_secret_refused(session_id, user_id, asset_id, refused)
            .await
    } else {
        audit
            .record_secret_refused(session_id, user_id, asset_id, refused)
            .await
    };
    if let Err(e) = written {
        error!(session_id = %session_id, error = %e, "refused secret not audited");
    }
}

/// Log a secret that was not opened and audit it: one whose label is not
/// this asset's, or that the vault's key does not open, is a forgery
/// (critical line), a vault error (`vault_error`) or
/// a vault that did not answer (`vault_unavailable`) a line that is no
/// forgery, anything else only a warning.
async fn report_secret_error(
    audit: &McpAudit,
    ids: (&str, &str, &str),
    err: &vault::SecretError,
    discovery: bool,
) {
    let (session_id, user_id, asset_id) = ids;
    match err {
        vault::SecretError::Refused(refused) => {
            let kind = refused.secret.as_str();
            warn!(session_id = %session_id, kind, reason = refused.reason, discovery, "MCP secret refused");
            audit_secret_refused(audit, ids, refused, discovery).await;
        }
        vault::SecretError::VaultError(unopened) | vault::SecretError::Unavailable(unopened) => {
            let kind = unopened.secret.as_str();
            warn!(session_id = %session_id, kind, reason = unopened.reason, discovery, "MCP secret not opened by the vault");
            if let Err(e) = audit
                .record_secret_unopened(session_id, user_id, asset_id, unopened, discovery)
                .await
            {
                error!(session_id = %session_id, error = %e, "unopened secret not audited");
            }
        }
        vault::SecretError::Failed(e) => {
            warn!(session_id = %session_id, error = %e, discovery, "MCP secret not opened");
        }
    }
}

/// The sentence of a bearer that was not opened: `refused` when the secret
/// itself was, `failed` otherwise.
fn bearer_refusal(refused: &str, failed: &str, err: &vault::SecretError) -> String {
    match err {
        vault::SecretError::Refused(_) => identity_refusal(refused, err),
        _ => identity_refusal(failed, err),
    }
}

/// Why an open refused for an asset that forwards identity: the caller
/// cannot be named in the headers.
const IDENTITY_NOT_FORWARDED: &str = "Identity cannot be forwarded";
/// Same, when the identity cannot be signed with the asset's key.
const IDENTITY_NOT_SIGNED: &str = "Identity cannot be signed";

/// The sentence web stores for an open refused on the caller's identity.
fn identity_refusal(why: &str, detail: &impl std::fmt::Display) -> String {
    format!("{why}: {detail}")
}

/// Why an open refused on its upstream bearer: not sealed for the asset,
/// or a seal the vault refuses (a forgery).
const CREDENTIAL_REFUSED: &str = "Credential refused";

/// Why an open refused on an upstream bearer the vault did not open (a
/// vault error, or a vault that did not answer: try again).
const CREDENTIAL_NOT_OPENED: &str = "Credential decrypt failed";

/// The same, on an admin's discovery.
const DISCOVER_CREDENTIAL_NOT_OPENED: &str = "credential decrypt";

/// The asset forwards identity and the discovery cannot be signed.
const DISCOVER_NOT_SIGNED: &str = "discovery cannot be signed";

/// Handle `McpSessionOpen` (contract §2, IPC `Web -> ProxyMcp`).
///
/// Fail-closed gates (04 §4 / M3–M5), in order:
/// 1. SessionToken MAC verify (`verify_proxy`, protocol `"mcp"`)
/// 2. non-empty `allowed_tools`
/// 3. AccessGuard live RBAC re-check
/// 4. the vault opens the secrets (seal checked, deadline), then claim the brokered upstream FD
///
/// Capsicum prevents free `connect()` after seal; the brokered FD is
/// the only upstream path.
async fn handle_mcp_session_open(
    state: &GatewayState,
    access_guard: Option<Arc<shared::access_guard::AccessGuard>>,
    pending: Option<PendingConnections>,
    vault: Option<Arc<VaultDecryptClient>>,
    msg: Message,
) -> Option<Message> {
    let taken = OpenParts::take(state, &msg);
    open_with_parts(state, access_guard, pending, vault, msg, taken).await
}

/// What an open claims from the messages sent before it (its signing key,
/// its constraint parts): taken when the open is read, so a message sent
/// after it (an update's parts) is never mixed into it.
struct OpenParts {
    signing_key: vault::IdentityKey,
    constraints: Result<String, String>,
}

impl OpenParts {
    fn take(state: &GatewayState, msg: &Message) -> Self {
        match msg {
            Message::McpSessionOpen {
                session_id,
                tool_constraints_json,
                ..
            } => Self {
                signing_key: state.take_signing_key(session_id),
                constraints: state.take_constraints(session_id, tool_constraints_json.clone()),
            },
            _ => Self {
                signing_key: Default::default(),
                constraints: Err("not an open".into()),
            },
        }
    }
}

async fn open_with_parts(
    state: &GatewayState,
    access_guard: Option<Arc<shared::access_guard::AccessGuard>>,
    pending: Option<PendingConnections>,
    vault: Option<Arc<VaultDecryptClient>>,
    msg: Message,
    taken: OpenParts,
) -> Option<Message> {
    let Message::McpSessionOpen {
        request_id,
        session_id,
        asset_id,
        user_id,
        api_key_id,
        expires_at,
        vbw_hash,
        allowed_tools,
        envelope_max_calls,
        envelope_window_seconds,
        envelope_on_exceed,
        upstream_host,
        upstream_port,
        upstream_tls_spki_pin,
        credential_blob,
        justification,
        max_body_bytes,
        session_token,
        recording_open_unix,
        transport,
        require_seal: web_require_seal,
        forward_identity_headers,
        user_name,
        ..
    } = msg
    else {
        return None;
    };
    // Taken when the open was read, so a refused open leaves no key behind.
    let OpenParts {
        signing_key,
        constraints,
    } = taken;
    let require_seal = effective_require_seal(state.require_seal_policy, web_require_seal);
    if require_seal != web_require_seal {
        warn!(
            session_id = %session_id,
            "McpSessionOpen asked for require_seal = false; leaf policy keeps the visit sealed"
        );
    }

    // 1) Cryptographic session-token gate BEFORE AccessGuard / FD claim.
    if !session_token_gate::verify_proxy(&session_token, &user_id, &asset_id, "mcp", &session_id) {
        warn!(
            session_id = %session_id,
            "McpSessionOpen refused: session token verify failed"
        );
        return Some(Message::McpSessionOpened {
            request_id,
            session_id,
            success: false,
            error: Some("Access denied".to_string()),
        });
    }

    // Fail-closed: never fall back to process-wide ALLOWED_TOOLS / None allow-all.
    let tools = match allowed_tools {
        Some(t) if !t.is_empty() => t,
        _ => {
            warn!(
                session_id = %session_id,
                "McpSessionOpen refused: empty or missing allowed_tools"
            );
            return Some(Message::McpSessionOpened {
                request_id,
                session_id,
                success: false,
                error: Some("No MCP tools granted (empty whitelist)".to_string()),
            });
        }
    };

    if user_id.is_empty() || asset_id.is_empty() {
        warn!(
            session_id = %session_id,
            "McpSessionOpen refused: missing user_id or asset_id"
        );
        return Some(Message::McpSessionOpened {
            request_id,
            session_id,
            success: false,
            error: Some("Access denied".to_string()),
        });
    }

    // The asset asks who calls it: a caller that cannot be named refuses
    // the visit, so no call leaves without its identity.
    let identity = if forward_identity_headers {
        match upstream_http::ForwardedIdentity::new(&user_id, &user_name, &session_id) {
            Ok(who) => Some(who),
            Err(e) => {
                warn!(
                    session_id = %session_id,
                    error = %e,
                    "McpSessionOpen refused: identity cannot be forwarded"
                );
                return Some(Message::McpSessionOpened {
                    request_id,
                    session_id,
                    success: false,
                    error: Some(identity_refusal(IDENTITY_NOT_FORWARDED, &e)),
                });
            }
        }
    } else {
        None
    };

    // Every secret must be there and be ciphertext before the vault is
    // asked. Audited.
    let identity_key = identity.is_some().then_some(signing_key.blob.as_slice());
    if let Err(refused) = vault::check_open_secrets(&credential_blob, identity_key) {
        let kind = refused.secret.as_str();
        warn!(
            session_id = %session_id,
            kind,
            reason = refused.reason,
            "McpSessionOpen refused: secret missing or in clear"
        );
        let ids = (session_id.as_str(), user_id.as_str(), asset_id.as_str());
        audit_secret_refused(&state.audit, ids, &refused, false).await;
        let why = match refused.secret {
            vault::SecretKind::Bearer => CREDENTIAL_REFUSED,
            vault::SecretKind::IdentityKey => IDENTITY_NOT_SIGNED,
        };
        return Some(Message::McpSessionOpened {
            request_id,
            session_id,
            success: false,
            error: Some(identity_refusal(why, &refused)),
        });
    }

    match access_guard {
        Some(guard) => {
            let decision = guard.authorize(&user_id, &asset_id).await;
            if !decision.is_granted() {
                debug!(
                    session_id = %session_id,
                    user_id = %user_id,
                    asset_id = %asset_id,
                    ?decision,
                    "RBAC re-check denied MCP session"
                );
                return Some(Message::McpSessionOpened {
                    request_id,
                    session_id,
                    success: false,
                    error: Some("Access denied".to_string()),
                });
            }
            debug!(
                session_id = %session_id,
                user_id = %user_id,
                asset_id = %asset_id,
                "RBAC re-check granted MCP session"
            );
        }
        None => {
            // Supervisor always wires Access → ProxyMcp. Missing guard under
            // IPC open = misconfig → fail closed.
            error!(
                session_id = %session_id,
                "McpSessionOpen refused: AccessGuard not wired"
            );
            return Some(Message::McpSessionOpened {
                request_id,
                session_id,
                success: false,
                error: Some("Access denied".to_string()),
            });
        }
    }

    // The secrets are opened, and their label compared with the asset the
    // token names, before the upstream connection is claimed: an SSH
    // password, another asset's secret or the bearer and the key swapped
    // are refused, audited, and never sent nor signed with; a vault that
    // does not answer fails the open within its deadline.
    let ids = (session_id.as_str(), user_id.as_str(), asset_id.as_str());
    let bearer = materialise_upstream_bearer(vault.as_ref(), credential_blob, &asset_id).await;
    let upstream_bearer = match bearer {
        Ok(b) => b,
        Err(e) => {
            report_secret_error(&state.audit, ids, &e, false).await;
            return Some(Message::McpSessionOpened {
                request_id,
                session_id,
                success: false,
                error: Some(bearer_refusal(
                    CREDENTIAL_REFUSED,
                    CREDENTIAL_NOT_OPENED,
                    &e,
                )),
            });
        }
    };
    // What an upstream may trust is the signed identity: a visit whose
    // identity cannot be signed with its asset's key is refused.
    let signer = match identity {
        Some(_) => {
            let signed = sign_identity(
                vault.as_ref(),
                signing_key,
                &user_id,
                &user_name,
                &session_id,
                &asset_id,
            )
            .await;
            match signed {
                Ok(signer) => Some(signer),
                Err(e) => {
                    report_secret_error(&state.audit, ids, &e, false).await;
                    return Some(Message::McpSessionOpened {
                        request_id,
                        session_id,
                        success: false,
                        error: Some(identity_refusal(IDENTITY_NOT_SIGNED, &e)),
                    });
                }
            }
        }
        None => None,
    };

    // Claim brokered upstream TCP (web already issued TcpConnect).
    let Some(pending_map) = pending else {
        warn!(
            session_id = %session_id,
            "McpSessionOpen refused: FD passing not configured"
        );
        return Some(Message::McpSessionOpened {
            request_id,
            session_id,
            success: false,
            error: Some(shared::mcp_policy::OPEN_UPSTREAM_UNAVAILABLE.to_string()),
        });
    };
    let tcp = match claim_pending_wait(&pending_map, &session_id, Duration::from_secs(2)).await {
        Some(fd) => match owned_fd_to_tcp_stream(fd) {
            Ok(stream) => stream,
            Err(e) => {
                error!(
                    session_id = %session_id,
                    error = %e,
                    "McpSessionOpen refused: brokered FD not usable as TcpStream"
                );
                return Some(Message::McpSessionOpened {
                    request_id,
                    session_id,
                    success: false,
                    error: Some(shared::mcp_policy::OPEN_UPSTREAM_UNAVAILABLE.to_string()),
                });
            }
        },
        None => {
            error!(
                session_id = %session_id,
                "McpSessionOpen refused: no brokered upstream FD"
            );
            return Some(Message::McpSessionOpened {
                request_id,
                session_id,
                success: false,
                error: Some(shared::mcp_policy::OPEN_UPSTREAM_UNAVAILABLE.to_string()),
            });
        }
    };

    // A visit whose end cannot be read is not opened.
    let Some(requested_end) = parse_rfc3339_strict(&expires_at) else {
        warn!(
            session_id = %session_id,
            expires_at = %expires_at,
            "McpSessionOpen refused: unreadable expires_at"
        );
        return Some(Message::McpSessionOpened {
            request_id,
            session_id,
            success: false,
            error: Some(INVALID_EXPIRES_AT.to_string()),
        });
    };
    let expires_at_secs =
        clamp_visit_expires_at(requested_end, unix_now(), appliance_session_ttl_secs());
    let host_l = upstream_host.trim().to_ascii_lowercase();
    if host_l.starts_with("https://") || host_l.starts_with("http://") {
        warn!(
            session_id = %session_id,
            host = %upstream_host,
            "McpSessionOpen: scheme in upstream_host refused (bare hostname only)"
        );
        return Some(Message::McpSessionOpened {
            request_id,
            session_id,
            success: false,
            error: Some("upstream_host must be a bare hostname (no URL scheme)".into()),
        });
    }

    // Hop-2 ingress / upstream reads are capped at 1 MiB. Never raise
    // the wire `max_body_bytes` above that (web sends MAX_BODY_BYTES).
    if max_body_bytes == 0 || max_body_bytes > upstream_http::MAX_UPSTREAM_BODY_BYTES as u64 {
        warn!(
            session_id = %session_id,
            max_body_bytes,
            "McpSessionOpen: max_body_bytes out of range; hop-2 stays at 1 MiB"
        );
    }

    let authority = upstream_http::upstream_authority(&upstream_host, upstream_port);
    let upstream_io = match upstream_over_tls(
        tcp,
        &upstream_host,
        upstream_port,
        upstream_tls_spki_pin.as_deref(),
    )
    .await
    {
        Ok(io) => io,
        Err(e) => {
            warn!(
                session_id = %session_id,
                host = %upstream_host,
                error = %e,
                "McpSessionOpen refused: upstream TLS"
            );
            return Some(Message::McpSessionOpened {
                request_id,
                session_id,
                success: false,
                error: Some(e),
            });
        }
    };
    let upstream_url = format!("https://{authority}/mcp");
    let upstream_stream = Some(Arc::new(upstream_io));
    let identity = identity
        .zip(signer)
        .map(|(who, signer)| Arc::new(who.signed(signer)));
    let api_key_id_opt = if api_key_id.is_empty() {
        None
    } else {
        Some(api_key_id)
    };
    let tool_constraints_json = match constraints {
        Ok(j) => j,
        Err(e) => {
            warn!(session_id = %session_id, error = %e, "McpSessionOpen refused: tool constraints incomplete");
            return Some(Message::McpSessionOpened {
                request_id,
                session_id,
                success: false,
                error: Some(format!("Tool constraints incomplete: {e}")),
            });
        }
    };
    let tool_constraints = match parse_constraints_json(&tool_constraints_json) {
        Ok(c) => c,
        Err(e) => {
            warn!(session_id = %session_id, error = %e, "McpSessionOpen refused: tool constraints");
            return Some(Message::McpSessionOpened {
                request_id,
                session_id,
                success: false,
                error: Some(e),
            });
        }
    };
    if let Err(e) = validate_on_exceed(&envelope_on_exceed) {
        return Some(Message::McpSessionOpened {
            request_id,
            session_id,
            success: false,
            error: Some(e),
        });
    }
    if envelope_on_exceed == "suspend" && !state.resume_recours_available() {
        return Some(Message::McpSessionOpened {
            request_id,
            session_id,
            success: false,
            error: Some(
                "envelope_on_exceed=suspend requires Resume recours (web IPC); use throttle|alert"
                    .into(),
            ),
        });
    }

    // A terminate that arrived during the open wins: nothing is opened.
    if state.open_terminated(&session_id) {
        info!(session_id = %session_id, "McpSessionOpen refused: terminated while opening");
        return Some(Message::McpSessionOpened {
            request_id,
            session_id,
            success: false,
            error: Some(OPEN_TERMINATED.to_string()),
        });
    }
    let inserted = state.insert_opening_session(Session {
        session_id: session_id.clone(),
        vbw_hash: hex::encode(vbw_hash),
        expires_at: expires_at_secs,
        allowed_tools: Some(tools),
        envelope_max: envelope_max_calls,
        envelope_window: envelope_window_seconds,
        on_exceed: envelope_on_exceed,
        call_times: VecDeque::new(),
        policy_refusals: VecDeque::new(),
        terminated: false,
        close_message: None,
        suspended: false,
        pauses_asked: 0,
        justification,
        user_id: Some(user_id.clone()),
        api_key_id: api_key_id_opt.clone(),
        asset_id: Some(asset_id.clone()),
        upstream_url: Some(upstream_url.clone()),
        upstream_bearer,
        upstream_stream,
        session_token: session_token.into(),
        upstream_host: upstream_host.trim().to_string(),
        upstream_port,
        upstream_tls_spki_pin,
        tool_constraints,
        client_info: None,
        clientinfo_pin: clientinfo_pin_from_env(),
        ended_at: None,
        hitl_pendings: HashMap::new(),
        mandate: None,
        quarantined: HashSet::new(),
        server_unverifiable: false,
        memory: Default::default(),
        approved_instructions_fp: tool_constraints::approved_instructions_fp(
            &tool_constraints_json,
        ),
        approved_instructions_text: tool_constraints::approved_instructions_text(
            &tool_constraints_json,
        ),
        server_card: tool_constraints::server_card(&tool_constraints_json),
        instructions_drift_notified: false,
        compared_at_open: false,
        transport: if transport == "tunnel" {
            "tunnel".to_string()
        } else {
            "direct".to_string()
        },
        require_seal,
        identity,
    });
    if !inserted {
        warn!(
            session_id = %session_id,
            "McpSessionOpen refused: session id already in use"
        );
        return Some(Message::McpSessionOpened {
            request_id,
            session_id,
            success: false,
            error: Some("Session already open".to_string()),
        });
    }

    if let Err(e) = state
        .audit
        .record_session_opened(
            &session_id,
            Some(user_id.as_str()),
            json!({
                "source": "ipc",
                "upstream": upstream_url,
                "api_key_id": api_key_id_opt,
            }),
            if recording_open_unix > 0 {
                recording_open_unix
            } else {
                unix_now() as u64
            },
        )
        .await
    {
        error!(
            session_id = %session_id,
            error = %e,
            "McpSessionOpen refused: recording open failed"
        );
        state.drop_session(&session_id);
        // What was created of the recording is ended and sealed.
        state.audit.finalize_recording(
            &session_id,
            Some(user_id.as_str()),
            "recording_open_failed",
            true,
        );
        return Some(Message::McpSessionOpened {
            request_id,
            session_id,
            success: false,
            error: Some("recording_open_failed".to_string()),
        });
    }
    // A terminate applied while the recording was being created found
    // none to end: it is ended here, and the open is refused.
    if let Some(reason) = state.ended_while_recording(&session_id) {
        info!(session_id = %session_id, reason = %reason, "McpSessionOpen refused: terminated while its recording opened");
        state.drop_session(&session_id);
        state
            .audit
            .finalize_recording(&session_id, Some(user_id.as_str()), &reason, false);
        return Some(Message::McpSessionOpened {
            request_id,
            session_id,
            success: false,
            error: Some(OPEN_TERMINATED.to_string()),
        });
    }

    info!(
        session_id = %session_id,
        upstream = %upstream_url,
        "MCP session opened via supervisor IPC"
    );

    Some(Message::McpSessionOpened {
        request_id,
        session_id,
        success: true,
        error: None,
    })
}

/// Handle `McpSessionUpdate` (contract §3). Rule T1: only ever
/// TIGHTENS the copy already held -- an update that tries to add a
/// tool name absent from the current whitelist has that addition
/// dropped (the rest of the update still applies).
async fn handle_mcp_session_update(state: &GatewayState, msg: Message) {
    let Message::McpSessionUpdate {
        session_id,
        allowed_tools,
        tool_constraints_json,
        envelope_max_calls,
        envelope_window_seconds,
        envelope_on_exceed,
        expires_at,
        ..
    } = msg
    else {
        return;
    };

    let (widened, user_id, attempted) = {
        let resume_ok = state.resume_recours_available();
        let mut guard = state.lock_inner();
        let Some(sess) = guard.sessions.get_mut(&session_id) else {
            debug!(session_id = %session_id, "McpSessionUpdate: unknown session, ignored");
            return;
        };
        let attempted = allowed_tools.clone();
        let widened = apply_session_update(
            sess,
            allowed_tools,
            Some(&tool_constraints_json),
            Some(envelope_max_calls),
            Some(envelope_window_seconds),
            Some(envelope_on_exceed),
            expires_at,
            resume_ok,
        );
        (widened, sess.user_id.clone(), attempted)
    };
    if widened
        && let Err(e) = state
            .audit
            .record_privilege_escalation(
                &session_id,
                user_id.as_deref(),
                json!({ "source": "ipc_update", "attempted_tools": attempted }),
            )
            .await
    {
        error!(session_id = %session_id, error = %e, "MCP privilege-escalation audit was refused");
    }
    info!(session_id = %session_id, "MCP session envelope updated via supervisor IPC");
}

/// Handle `McpSessionTerminate` (contract §3 + revocation watchdog).
fn handle_mcp_session_terminate(state: &GatewayState, msg: Message) {
    let Message::McpSessionTerminate {
        session_id, reason, ..
    } = msg
    else {
        return;
    };
    // Web resends the terminate for visits whose first IPC may have been
    // lost, so a repeat must not finalize the recording a second time.
    let (user_id, waiting) = {
        let mut guard = state.lock_inner();
        match guard.sessions.get_mut(&session_id) {
            Some(sess) if !sess.terminated => {
                sess.close_message = closing_message(&reason).map(str::to_string);
                let waiting = hitl_requests::waiting(sess);
                sess.mark_terminated();
                info!(session_id = %session_id, reason = %reason, "MCP session terminated via supervisor IPC");
                (sess.user_id.clone(), waiting)
            }
            _ => return,
        }
    };
    hitl_requests::close_ended(state, &session_id, waiting);
    state.spawn_clear_mcp_mandate(&session_id);
    state
        .audit
        .finalize_recording(&session_id, user_id.as_deref(), &reason, false);
}

async fn handle_mcp_session_suspend(state: &GatewayState, msg: Message) {
    let Message::McpSessionSuspend {
        session_id,
        reason,
        actor_user_id,
        ..
    } = msg
    else {
        return;
    };
    let actor = if actor_user_id.is_empty() {
        None
    } else {
        Some(actor_user_id.as_str())
    };
    if !state.suspend_session(&session_id, &reason, actor).await {
        warn!(
            session_id = %session_id,
            reason = %reason,
            "McpSessionSuspend: no live, unsuspended visit with this id"
        );
    }
}

async fn handle_mcp_session_resume(state: &GatewayState, msg: Message) {
    let Message::McpSessionResume {
        session_id,
        actor_user_id,
        ..
    } = msg
    else {
        return;
    };
    if !state.resume_session(&session_id, &actor_user_id).await {
        warn!(
            session_id = %session_id,
            "McpSessionResume: no live, suspended visit with this id"
        );
    }
}

type RecordingLeaseReply = tokio::sync::oneshot::Sender<Result<std::fs::File, String>>;

/// In-flight recording FD leases keyed by IPC `request_id`, not session:
/// a response whose requester already timed out must still consume its FD
/// (and close it) rather than be handed to a newer lease for the same session.
#[derive(Default)]
struct RecordingLeases {
    next_request_id: u64,
    pending: HashMap<u64, RecordingLeaseReply>,
}

impl RecordingLeases {
    fn register(&mut self, reply: RecordingLeaseReply) -> u64 {
        self.pending.retain(|_, r| !r.is_closed());
        self.next_request_id = self.next_request_id.wrapping_add(1);
        self.pending.insert(self.next_request_id, reply);
        self.next_request_id
    }

    fn take(&mut self, request_id: u64) -> Option<RecordingLeaseReply> {
        self.pending.remove(&request_id)
    }
}

/// How long the proxy may take to seal its visits' recordings once Vauban
/// stops. Under the supervisor's own wait (`MCP_SEAL_WAIT`, 10 s).
const STOP_WORK_LIMIT: Duration = Duration::from_secs(9);

/// Vauban stops: every open visit ends, and its recording is ended and
/// sealed like any other. The next proxy may not read a recording back,
/// so what is not sealed now can only be sealed by web, as incomplete.
async fn end_visits_on_stop(state: GatewayState) {
    let mut sealed = 0;
    loop {
        let ended: Vec<(String, Option<String>)> = state
            .lock_inner()
            .sessions
            .values_mut()
            .filter(|s| !s.terminated)
            .map(|s| {
                s.mark_terminated();
                (s.session_id.clone(), s.user_id.clone())
            })
            .collect();
        // Web may have opened a visit meanwhile: it is ended too.
        if ended.is_empty() {
            break;
        }
        sealed += ended.len();
        seal_all(state.audit.clone(), ended).await;
    }
    state.audit.sealed().await;
    info!(sealed, "Vauban stops: open visits ended, recordings sealed");
}

/// Seal the recordings of `ended`, on threads of their own: a seal waits on
/// the disk, and must neither hold the loop that brings it its file nor,
/// once the time is over, the end of the process.
async fn seal_all(audit: McpAudit, ended: Vec<(String, Option<String>)>) {
    let (done, finished) = tokio::sync::oneshot::channel::<()>();
    let work = move || {
        let _done = done;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(SEALS_AT_ONCE)
            .enable_time()
            .build();
        let _ = threads_to_seal(runtime).map(|runtime| {
            runtime.block_on(async {
                let mut running = tokio::task::JoinSet::new();
                for (session_id, user_id) in ended {
                    if running.len() >= SEALS_AT_ONCE {
                        running.join_next().await;
                    }
                    let audit = audit.clone();
                    running.spawn(async move {
                        audit.seal(session_id, user_id, PROXY_RESTART, false).await;
                    });
                }
                while running.join_next().await.is_some() {}
            });
        });
    };
    let _ = threads_to_seal(
        std::thread::Builder::new()
            .name("mcp-seals".into())
            .spawn(work),
    );
    // Closed when the work is over, or never began.
    let _ = finished.await;
}

fn threads_to_seal<T>(started: std::io::Result<T>) -> Option<T> {
    started
        .inspect_err(|e| error!(error = %e, "no thread to seal the recordings; web seals them"))
        .ok()
}

/// The supervisor announced a descriptor that did not come (none left to
/// receive it with, for one). Nothing names a descriptor: the next visit
/// would get this one, and each after it its neighbour's connection or
/// recording. A new process has a new socket.
fn pairing_lost() -> ExitCode {
    error!("descriptors no longer follow their announcements, requesting respawn");
    ExitCode::from(EXIT_CODE_RESPAWN as u8)
}

/// Recordings sealed at once when Vauban stops: with little time left,
/// some are sealed whole rather than all half-way.
const SEALS_AT_ONCE: usize = 8;

/// Why a visit open when Vauban stopped ended: web's reason for the same
/// visit (wire, frozen).
const PROXY_RESTART: &str = "mcp_proxy_restart";

/// Supervisor's own control channel (`VAUBAN_IPC_READ/WRITE`):
/// Ping/Drain/Shutdown + `TcpConnectResponse` + recording FD leases.
async fn supervisor_control_loop(
    channel: IpcChannel,
    shutdown_tx: broadcast::Sender<()>,
    fd_passing: Option<Arc<FdPassingState>>,
    mut lease_rx: tokio::sync::mpsc::Receiver<RecordingLeaseReq>,
    mut tcp_connect_rx: mpsc::UnboundedReceiver<Message>,
    on_stop: impl Future<Output = ()> + Send + 'static,
) -> ExitCode {
    use std::fs::File;

    // Vauban stops: `on_stop` runs while this loop still brokers its
    // leases and answers the supervisor, for a bounded time.
    let mut on_stop = Some(on_stop);
    let mut stopping: Option<(tokio::task::JoinHandle<()>, Instant)> = None;

    let mut st = ControlLoopState {
        start_time: Instant::now(),
        requests_processed: 0,
        shutdown: false,
    };
    let mut leases = RecordingLeases::default();

    loop {
        while let Ok(msg) = tcp_connect_rx.try_recv() {
            if let Err(e) = channel.send(&msg) {
                warn!(error = %e, "failed to send TcpConnectRequest (mcp rebroker)");
            }
        }

        // Outbound recording lease requests from McpRecording.
        while let Ok(req) = lease_rx.try_recv() {
            if fd_passing.is_none() {
                let _ = req.reply.send(Err("FD passing not configured".into()));
                continue;
            }
            let request_id = leases.register(req.reply);
            let msg = Message::RecordingFileRequest {
                request_id,
                session_id: req.session_id,
                relative_path: req.relative_path,
                read_only: req.read_only,
            };
            if let Err(e) = channel.send(&msg) {
                warn!(error = %e, "failed to send RecordingFileRequest");
                if let Some(reply) = leases.take(request_id) {
                    let _ = reply.send(Err(format!("RecordingFileRequest send failed: {e}")));
                }
            }
        }

        // A message was read: read the next one at once. Under load the pipe
        // holds many broker replies, and a Ping behind them must be answered
        // before the supervisor's heartbeat wait ends.
        let mut idle = false;
        match channel.try_recv() {
            Ok(Message::Control(ctrl)) => {
                if let Some(reply) = handle_control(ctrl, &mut st) {
                    let _ = channel.send(&reply);
                }
            }
            Ok(Message::TcpConnectResponse {
                request_id,
                session_id,
                success,
                error,
            }) => {
                if success {
                    if let Some(ref fp) = fd_passing {
                        match shared::correlated_ipc::await_fd_of(
                            fp.socket_fd,
                            request_id,
                            shared::correlated_ipc::FD_WITHIN,
                        )
                        .await
                        {
                            Ok(fd) => {
                                debug!(
                                    session_id = %session_id,
                                    "Received MCP upstream TCP FD from supervisor"
                                );
                                crate::fd_passing::stash_pending(
                                    &fp.pending,
                                    session_id,
                                    fd,
                                    crate::fd_passing::PENDING_FD_TTL,
                                )
                                .await;
                            }
                            Err(e) => {
                                error!(
                                    session_id = %session_id,
                                    error = %e,
                                    "Failed to receive MCP upstream FD from supervisor"
                                );
                                return pairing_lost();
                            }
                        }
                    } else {
                        warn!(
                            session_id = %session_id,
                            "TcpConnectResponse received but FD passing not configured"
                        );
                    }
                } else {
                    warn!(
                        session_id = %session_id,
                        error = ?error,
                        "MCP upstream TCP connect failed"
                    );
                }
            }
            Ok(Message::RecordingFileResponse {
                request_id,
                session_id,
                success,
                error,
            }) => {
                let reply = leases.take(request_id);
                if success {
                    // Always consume the FD (even with no live requester) so it
                    // cannot shift onto the next brokered TCP / recording FD.
                    let file_result = if let Some(ref fp) = fd_passing {
                        shared::correlated_ipc::await_fd_of(
                            fp.socket_fd,
                            request_id,
                            shared::correlated_ipc::FD_WITHIN,
                        )
                        .await
                        .map(File::from)
                        .map_err(|e| e.to_string())
                    } else {
                        Err("FD passing is not configured".to_string())
                    };
                    let lost = fd_passing.is_some() && file_result.is_err();
                    if let Some(reply) = reply {
                        let _ = reply.send(file_result);
                    } else {
                        warn!(
                            session_id = %session_id,
                            request_id,
                            "RecordingFileResponse has no pending lease (late reply); FD closed"
                        );
                    }
                    if lost {
                        return pairing_lost();
                    }
                } else if let Some(reply) = reply {
                    let _ =
                        reply.send(Err(error.unwrap_or_else(|| "recording open failed".into())));
                }
            }
            Ok(Message::McpTunnelIdentityProvision { cert_der, key_pem }) => {
                if let Err(e) = tunnel::install_identity(cert_der, key_pem.as_str()) {
                    error!(error = %e, "rejected MCP tunnel identity");
                } else {
                    info!("MCP tunnel identity installed");
                }
            }
            Ok(other) => {
                debug!(
                    ?other,
                    "ignored non-control IPC message in MCP proxy control loop"
                );
            }
            Err(shared::ipc::IpcError::Io(e)) if e.kind() == std::io::ErrorKind::WouldBlock => {
                // No control traffic yet.
                idle = true;
            }
            Err(shared::ipc::IpcError::ConnectionClosed) => {
                info!("Supervisor connection closed, exiting");
                break;
            }
            Err(e) => {
                warn!(error = %e, "IPC try_recv in MCP proxy control loop, exiting");
                break;
            }
        }
        if st.shutdown {
            if let Some(work) = on_stop.take() {
                stopping = Some((tokio::spawn(work), Instant::now()));
            }
            let late = stopping
                .as_ref()
                .is_some_and(|(_, since)| since.elapsed() >= STOP_WORK_LIMIT);
            if late {
                warn!("the visits' recordings were not all sealed in time; web seals the rest");
            }
            if late || stopping.as_ref().is_none_or(|(work, _)| work.is_finished()) {
                info!("Shutdown flag set, exiting main loop to run destructors");
                break;
            }
        }
        if idle {
            let pause = if st.shutdown { 5 } else { 50 };
            tokio::time::sleep(Duration::from_millis(pause)).await;
        } else {
            tokio::task::yield_now().await;
        }
    }
    let _ = shutdown_tx.send(());
    ExitCode::SUCCESS
}

/// What a discovery needs to ask the supervisor for another connection
/// to the same upstream: the fields of its `McpDiscover`, nothing more.
struct DiscoverTarget<'a> {
    session_id: &'a str,
    host: &'a str,
    port: u16,
    session_token: &'a [u8],
    tls_spki_pin: Option<&'a str>,
    /// Who asks, when the asset forwards identity.
    identity: Option<upstream_http::ForwardedIdentity>,
}

/// One POST of a discovery.
///
/// When the connection is dead (`NotSent` or `Lost`), ask the
/// supervisor once for a new one, with the same session identifier,
/// host, port and diagnostic token, redo the pinned TLS handshake, carry
/// the upstream `Mcp-Session-Id` over and send the same body once more.
/// `stream` then holds the new connection for the posts that follow.
///
/// A discovery has no row in the session table, so this does not go
/// through `replace_brokered_upstream`, which updates that row. It uses
/// the same re-broker and the same `upstream_over_tls`: no `connect()`
/// here. The three methods of a discovery (`initialize`,
/// `notifications/initialized`, `tools/list`) are safe to send twice.
///
/// Without a re-broker wired, the failure is returned as it is.
async fn discover_post(
    state: &GatewayState,
    target: &DiscoverTarget<'_>,
    stream: &mut upstream_http::Upstream,
    bearer: Option<&str>,
    body: &Value,
    timeout: Duration,
) -> Result<(u16, Value), UpstreamError> {
    let who = target.identity.as_ref();
    let dead = match stream.post_as(bearer, who, body, timeout).await {
        Err(e) if e.is_dead() => e,
        other => return other,
    };
    let Some(rebroker) = state.rebroker.get() else {
        return Err(dead);
    };
    info!(
        session_id = %target.session_id,
        error = %dead,
        "mcp discover: upstream connection dead; supervisor TcpConnect retry"
    );
    let tcp = rebroker
        .open(
            target.session_id,
            target.host,
            target.port,
            target.session_token,
        )
        .await
        .map_err(|e| {
            UpstreamError::Unavailable(format!("no new connection to the MCP server: {e}"))
        })?;
    let fresh = upstream_over_tls(tcp, target.host, target.port, target.tls_spki_pin)
        .await
        .map_err(UpstreamError::Unavailable)?
        .with_session_id(stream.session_id());
    *stream = fresh;
    stream.post_as(bearer, who, body, timeout).await
}

/// Admin discover (Phase 2.1): check the bearer is sealed for the asset,
/// VaultDecrypt, claim brokered FD, run initialize + tools/list — no
/// durable session, no AccessGuard connect rule (diagnostic token already
/// gated by assets:manage).
///
/// An upstream may answer in an SSE stream it keeps open. The answer is
/// read and that connection is then unusable; each of the three posts
/// re-brokers once when it finds the connection dead (`discover_post`).
async fn handle_mcp_discover(
    state: &GatewayState,
    pending: Option<PendingConnections>,
    vault: Option<Arc<VaultDecryptClient>>,
    msg: Message,
) -> Option<Message> {
    let Message::McpDiscover {
        request_id,
        ref session_id,
        ..
    } = msg
    else {
        return None;
    };
    let session_id = session_id.clone();
    let work = discover_catalogue(state, pending, vault, msg);
    match tokio::time::timeout(state.discover_deadline, work).await {
        Ok(reply) => reply,
        Err(_elapsed) => {
            warn!(session_id = %session_id, "McpDiscover given up: the server did not answer in time");
            Some(Message::McpDiscovered {
                request_id,
                session_id,
                success: false,
                tools_json: None,
                error: Some(shared::mcp_policy::DISCOVER_TOO_SLOW.to_string()),
            })
        }
    }
}

async fn discover_catalogue(
    state: &GatewayState,
    pending: Option<PendingConnections>,
    vault: Option<Arc<VaultDecryptClient>>,
    msg: Message,
) -> Option<Message> {
    let audit = &state.audit;
    let Message::McpDiscover {
        request_id,
        session_id,
        asset_id,
        user_id,
        upstream_host,
        upstream_port,
        credential_blob,
        session_token,
        upstream_tls_spki_pin,
    } = msg
    else {
        return None;
    };

    let fail = |error: String| {
        Some(Message::McpDiscovered {
            request_id,
            session_id: session_id.clone(),
            success: false,
            tools_json: None,
            error: Some(discover_list::bounded(error)),
        })
    };

    if !session_token_gate::verify_proxy(&session_token, &user_id, &asset_id, "mcp", &session_id) {
        warn!(
            session_id = %session_id,
            "McpDiscover refused: session token verify failed"
        );
        return fail("Access denied".into());
    }

    // The secrets must be there and be ciphertext before the vault is
    // asked, as on an open. Audited; a refusal the audit cannot record
    // still refuses.
    let who = match state.take_discover_identity(&session_id, unix_now()) {
        Ok(who) => who,
        Err(why) => {
            warn!(session_id = %session_id, "McpDiscover refused: its identity was dropped");
            return fail(identity_refusal(DISCOVER_NOT_SIGNED, &why));
        }
    };
    let identity_key = who.as_ref().map(|w| w.key_blob.as_slice());
    if let Err(refused) = vault::check_open_secrets(&credential_blob, identity_key) {
        warn!(
            session_id = %session_id,
            reason = refused.reason,
            "McpDiscover refused: secret missing or in clear"
        );
        let ids = (session_id.as_str(), user_id.as_str(), asset_id.as_str());
        audit_secret_refused(audit, ids, &refused, true).await;
        let why = match refused.secret {
            vault::SecretKind::Bearer => CREDENTIAL_REFUSED,
            vault::SecretKind::IdentityKey => DISCOVER_NOT_SIGNED,
        };
        return fail(identity_refusal(why, &refused));
    }

    // Opened, and its label compared with the asset the token names, before
    // the upstream is touched: any other secret is refused and audited.
    let ids = (session_id.as_str(), user_id.as_str(), asset_id.as_str());
    let bearer = materialise_upstream_bearer(vault.as_ref(), credential_blob, &asset_id).await;
    let bearer_secret = match bearer {
        Ok(b) => b,
        Err(e) => {
            report_secret_error(audit, ids, &e, true).await;
            return fail(bearer_refusal(
                CREDENTIAL_REFUSED,
                DISCOVER_CREDENTIAL_NOT_OPENED,
                &e,
            ));
        }
    };
    // The server must know who asks, as in a visit: it may list its tools
    // per caller. A discovery that cannot be signed is not made.
    let identity = match who {
        Some(who) => {
            let seed =
                vault::materialise_identity_seed(vault.as_ref(), who.key_blob.clone(), &asset_id)
                    .await;
            let signed = seed.and_then(|seed| {
                discover_list::sign(&who, &seed, &user_id, &session_id, &asset_id)
            });
            match signed {
                Ok(id) => Some(id),
                Err(e) => {
                    report_secret_error(audit, ids, &e, true).await;
                    return fail(identity_refusal(DISCOVER_NOT_SIGNED, &e));
                }
            }
        }
        None => None,
    };

    let Some(pending_map) = pending else {
        return fail("FD passing not configured".into());
    };
    let tcp = match claim_pending_wait(&pending_map, &session_id, Duration::from_secs(2)).await {
        Some(fd) => match owned_fd_to_tcp_stream(fd) {
            Ok(s) => s,
            Err(e) => return fail(format!("FD to TcpStream: {e}")),
        },
        None => return fail("claim brokered FD timed out".into()),
    };

    let host_l = upstream_host.trim().to_ascii_lowercase();
    if host_l.starts_with("https://") || host_l.starts_with("http://") {
        return fail("upstream_host must be a bare hostname (no URL scheme)".into());
    }

    let mut stream = match upstream_over_tls(
        tcp,
        &upstream_host,
        upstream_port,
        upstream_tls_spki_pin.as_deref(),
    )
    .await
    {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let target = DiscoverTarget {
        session_id: &session_id,
        host: &upstream_host,
        port: upstream_port,
        session_token: &session_token,
        tls_spki_pin: upstream_tls_spki_pin.as_deref(),
        identity,
    };

    let bearer = bearer_secret.as_deref().map(|b| b.as_str());

    let init_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "vauban-discover", "version": "0.9.33" }
        }
    });
    let timeout = upstream_http::DEFAULT_TIMEOUT;
    let (instructions, card) =
        match discover_post(state, &target, &mut stream, bearer, &init_body, timeout).await {
            Ok((_, init)) if discover_list::unknown_version(&init) => {
                return fail(shared::mcp_policy::DISCOVER_UNKNOWN_VERSION.into());
            }
            Ok((_, init)) => {
                let result = init.get("result").cloned().unwrap_or(Value::Null);
                (
                    shared::mcp_tool_fingerprint::upstream_instructions(&result)
                        .map(str::to_string),
                    shared::mcp_tool_fingerprint::server_card(&result),
                )
            }
            Err(e) => return fail(format!("initialize: {e}")),
        };

    // Best-effort notifications/initialized: its failure does not stop
    // the discovery, but it gets the same single re-broker first, so
    // that a connection left dead by `initialize` is replaced here and
    // not found dead again by `tools/list`.
    let initialized = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
        "params": {}
    });
    let _ = discover_post(state, &target, &mut stream, bearer, &initialized, timeout).await;

    let whole = async {
        let stream = tokio::sync::Mutex::new(&mut stream);
        let (stream, target) = (&stream, &target);
        discover_list::read_whole_list(|body| async move {
            let mut stream = stream.lock().await;
            discover_post(state, target, &mut stream, bearer, &body, timeout).await
        })
        .await
    };
    let mut listed = match whole.await {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    if let Value::Object(map) = &mut listed {
        if let Some(text) = instructions {
            map.insert(
                shared::mcp_tool_fingerprint::INSTRUCTIONS_KEY.to_string(),
                Value::String(text),
            );
        }
        map.insert(
            shared::mcp_tool_fingerprint::SERVER_CARD_KEY.to_string(),
            card,
        );
    }
    // A `Value` always serializes (its keys are strings).
    let tools_json = listed.to_string();
    if tools_json.len() > discover_list::MAX_DISCOVERED_BYTES {
        return fail(shared::mcp_policy::DISCOVER_TEXT_TOO_LARGE.into());
    }

    info!(
        session_id = %session_id,
        host = %upstream_host,
        port = upstream_port,
        "McpDiscover completed"
    );
    Some(Message::McpDiscovered {
        request_id,
        session_id,
        success: true,
        tools_json: Some(tools_json),
        error: None,
    })
}

/// What the web channel's handlers need, shared with the opens and
/// discoveries it runs on their own tasks.
#[derive(Clone)]
struct WebIpc {
    state: GatewayState,
    access_guard: Option<Arc<AccessGuard>>,
    pending: Option<PendingConnections>,
    vault: Option<Arc<VaultDecryptClient>>,
    /// Replies of those tasks, sent to web by the loop.
    replies: mpsc::UnboundedSender<Message>,
}

impl WebIpc {
    fn reply(&self, reply: Option<Message>) {
        if let Some(reply) = reply {
            // The loop only stops at shutdown: a reply then is moot.
            let _ = self.replies.send(reply);
        }
    }
}

/// The visit a message of web acts on, for those that must keep their
/// order with the visit's open.
fn visit_of(msg: &Message) -> Option<&str> {
    match msg {
        Message::McpSessionOpen { session_id, .. }
        | Message::McpSessionUpdate { session_id, .. }
        | Message::McpSessionTerminate { session_id, .. }
        | Message::McpSessionSuspend { session_id, .. }
        | Message::McpSessionResume { session_id, .. }
        | Message::McpHitlDecision { session_id, .. } => Some(session_id),
        _ => None,
    }
}

/// An update with the constraint parts sent just before it: taken when it is
/// read, as an open's are ([`OpenParts`]). It may then wait for its visit's
/// turn while the parts of the next update arrive.
fn with_its_constraints(state: &GatewayState, mut msg: Message) -> Message {
    if let Message::McpSessionUpdate {
        session_id,
        tool_constraints_json,
        ..
    } = &mut msg
    {
        match state.take_constraints(session_id, tool_constraints_json.clone()) {
            Ok(whole) => *tool_constraints_json = whole,
            // The marker stays: it cannot be read as constraints, and the
            // update then leaves no tool callable.
            Err(e) => {
                error!(session_id = %session_id, error = %e, "McpSessionUpdate: constraints incomplete");
            }
        }
    }
    msg
}

/// Handle one message of web. Each visit's messages run on a task of
/// their own, one after the other in the order web sent them: an open
/// (vault, access, TLS: seconds) or a decision waiting for its audit
/// never holds back a terminate of another visit, and a terminate of the
/// visit itself is applied at once as well. A discovery runs on its own
/// task too.
async fn on_web_message(ctx: &WebIpc, msg: Message) {
    let state = &ctx.state;
    let msg = with_its_constraints(state, msg);
    if let Some(sid) = visit_of(&msg).map(str::to_string) {
        // The kill switch never waits behind the visit's earlier messages
        // (a decision or a resume waiting for its WORM line, seconds): it
        // is applied now, and it also keeps its place in line, where it
        // refuses an open still under way and is a no-op otherwise
        // (terminate is idempotent).
        let kill = matches!(msg, Message::McpSessionTerminate { .. }).then(|| msg.clone());
        let Some(msg) = state.claim_visit(&sid, msg) else {
            if let Some(kill) = kill {
                handle_mcp_session_terminate(state, kill);
            }
            return;
        };
        // An open's constraint parts and signing key are taken now, in
        // the order web sent them (an update's were, above).
        let taken =
            matches!(msg, Message::McpSessionOpen { .. }).then(|| OpenParts::take(state, &msg));
        let ctx = ctx.clone();
        tokio::spawn(async move {
            match taken {
                Some(taken) => {
                    let reply = open_with_parts(
                        &ctx.state,
                        ctx.access_guard.clone(),
                        ctx.pending.clone(),
                        ctx.vault.clone(),
                        msg,
                        taken,
                    )
                    .await;
                    ctx.reply(reply);
                }
                None => apply_visit_message(&ctx, msg).await,
            }
            loop {
                let waiting = ctx.state.next_waiting(&sid);
                if waiting.is_empty() {
                    break;
                }
                for msg in waiting {
                    apply_visit_message(&ctx, msg).await;
                }
            }
        });
        return;
    }
    match msg {
        msg @ Message::McpDiscover { .. } => {
            let ctx = ctx.clone();
            tokio::spawn(async move {
                let reply =
                    handle_mcp_discover(&ctx.state, ctx.pending.clone(), ctx.vault.clone(), msg)
                        .await;
                ctx.reply(reply);
            });
        }
        msg @ Message::McpSessionCards { .. } => {
            state.keep_constraint_part(msg, unix_now());
        }
        Message::McpDiscoverIdentity {
            session_id,
            user_name,
            key_blob,
            public_key,
        } => {
            let who = discover_list::DiscoverIdentity {
                user_name,
                key_blob,
                public_key,
            };
            state.keep_discover_identity(session_id, who, unix_now());
        }
        Message::McpSessionSigningKey {
            session_id,
            key_blob: blob,
            public_key,
        } => {
            let key = vault::IdentityKey { blob, public_key };
            state.keep_signing_key(session_id, key, unix_now());
        }
        Message::McpToolDefinitionDriftAck {
            asset_id,
            tool,
            live_fp,
            approved_fp,
        } => {
            let key = (asset_id, tool.clone(), live_fp, approved_fp);
            if !state.drift_reports.ack(&key) {
                debug!(tool = %tool, "drift acknowledgement for no waiting report");
            }
        }
        other => {
            debug!(?other, "ignored unexpected message on MCP web IPC channel");
        }
    }
}

/// Apply a message of web that acts on one visit (its task's turn).
async fn apply_visit_message(ctx: &WebIpc, msg: Message) {
    let state = &ctx.state;
    match msg {
        msg @ Message::McpSessionOpen { .. } => {
            let reply = handle_mcp_session_open(
                state,
                ctx.access_guard.clone(),
                ctx.pending.clone(),
                ctx.vault.clone(),
                msg,
            )
            .await;
            ctx.reply(reply);
        }
        msg @ Message::McpSessionUpdate { .. } => handle_mcp_session_update(state, msg).await,
        msg @ Message::McpSessionTerminate { .. } => handle_mcp_session_terminate(state, msg),
        msg @ Message::McpSessionSuspend { .. } => handle_mcp_session_suspend(state, msg).await,
        msg @ Message::McpSessionResume { .. } => handle_mcp_session_resume(state, msg).await,
        msg @ Message::McpHitlDecision { .. } => handle_mcp_hitl_decision(state, msg).await,
        other => debug!(?other, "not a visit message"),
    }
}

/// `Web -> ProxyMcp` pipe (`VAUBAN_WEB_IPC_READ/WRITE`, topology edge
/// set up by the supervisor): `McpSessionOpen` / `McpSessionUpdate` /
/// `McpSessionTerminate` (contract §2-3). Separate from the
/// supervisor's own control channel above -- same split every other
/// proxy (SSH/RDP/IACS) uses. Every message waiting is handled before
/// the loop sleeps.
///
/// Returns at shutdown, or with [`EXIT_CODE_RESPAWN`] once the pipe is
/// closed or a frame cannot be read: nothing after such a frame can be
/// trusted to be the start of another, and a lost cut would leave a
/// visit open. The supervisor then starts web and this proxy again.
async fn web_ipc_loop(
    channel: IpcChannel,
    mut shutdown_rx: broadcast::Receiver<()>,
    state: GatewayState,
    access_guard: Option<Arc<AccessGuard>>,
    pending: Option<PendingConnections>,
    vault: Option<Arc<VaultDecryptClient>>,
    mut web_notify_rx: mpsc::UnboundedReceiver<Message>,
) -> ExitCode {
    let channel = Arc::new(channel);
    let to_web = web_writer(Arc::clone(&channel));
    // Web reaps the live rows a former proxy left.
    let _ = to_web.send(Message::McpProxyReady);
    let (replies, mut replies_rx) = mpsc::unbounded_channel::<Message>();
    let ctx = WebIpc {
        state,
        access_guard,
        pending,
        vault,
        replies,
    };
    loop {
        if data_pipe::shutdown_is_ready(&mut shutdown_rx) {
            return ExitCode::SUCCESS;
        }
        while let Ok(msg) = web_notify_rx.try_recv() {
            let _ = to_web.send(msg);
        }
        while let Ok(msg) = replies_rx.try_recv() {
            let _ = to_web.send(msg);
        }
        let read = if to_web.is_closed() {
            Err(shared::ipc::IpcError::ConnectionClosed)
        } else {
            read_web_messages(&channel, &ctx).await
        };
        if let Err(e) = read {
            let stopping = data_pipe::shutdown_is_ready(&mut shutdown_rx);
            if data_pipe::classify_data_poll(stopping, true) == DataLoopPoll::Shutdown {
                return ExitCode::SUCCESS;
            }
            error!(error = %e, "MCP control pipe of web closed or unreadable, requesting respawn");
            return ExitCode::from(EXIT_CODE_RESPAWN as u8);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Handle every message web sent. `Err`: the pipe is lost.
async fn read_web_messages(
    channel: &IpcChannel,
    ctx: &WebIpc,
) -> Result<(), shared::ipc::IpcError> {
    loop {
        match channel.try_recv() {
            Ok(msg) => on_web_message(ctx, msg).await,
            Err(shared::ipc::IpcError::Io(e)) if e.kind() == std::io::ErrorKind::WouldBlock => {
                return Ok(());
            }
            Err(e) => return Err(e),
        }
    }
}

/// The one writer of the pipe to web, on a thread of its own: a web that is
/// slow to read never stops the reading of its cuts, and the two never wait
/// for each other with both pipes full. A message too large is refused
/// before its first byte: it is dropped and the pipe still holds. Any other
/// failure may have cut a message short: the writer ends, which closes the
/// queue it returns.
fn web_writer(channel: Arc<IpcChannel>) -> mpsc::UnboundedSender<Message> {
    let (to_web, mut queue) = mpsc::unbounded_channel::<Message>();
    std::thread::spawn(move || {
        while let Some(msg) = queue.blocking_recv() {
            match channel.send(&msg) {
                Ok(()) => {}
                Err(e @ shared::ipc::IpcError::MessageTooLarge { .. }) => {
                    warn!(error = %e, "MCP message for web dropped");
                }
                Err(e) => {
                    warn!(error = %e, "MCP control pipe to web lost");
                    return;
                }
            }
        }
    });
    to_web
}

/// How this process ends: with the code of `main_work`, or at once with the
/// one of a control pipe (web's, the supervisor's) that was lost. A control loop that died
/// without a word is a lost one: MCP would run on without its cuts. One that
/// ended well (a shutdown) leaves `main_work` to end. Without that pipe
/// (`link` is none), `main_work` alone decides.
async fn until_a_link_ends(
    main_work: impl Future<Output = ExitCode>,
    link: Option<oneshot::Receiver<ExitCode>>,
) -> ExitCode {
    tokio::pin!(main_work);
    if let Some(link) = link {
        let ended = tokio::select! {
            code = &mut main_work => return code,
            ended = link => ended,
        };
        match ended {
            Ok(ExitCode::SUCCESS) => {}
            Ok(code) => return code,
            Err(_) => {
                error!("MCP control loop died, requesting respawn");
                return ExitCode::from(EXIT_CODE_RESPAWN as u8);
            }
        }
    }
    main_work.await
}

/// Block until the supervisor has pushed the tunnel identity. Heartbeats
/// that arrive first are answered so the wait cannot stall the parent.
fn wait_for_mcp_identity(channel: &IpcChannel) -> Result<(), String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        if std::time::Instant::now() > deadline {
            return Err("timed out waiting for McpTunnelIdentityProvision".into());
        }
        match channel.try_recv() {
            Ok(Message::McpTunnelIdentityProvision { cert_der, key_pem }) => {
                tunnel::install_identity(cert_der, key_pem.as_str())?;
                info!("MCP tunnel identity installed before the sandbox");
                return Ok(());
            }
            Ok(Message::Control(shared::messages::ControlMessage::Ping { seq })) => {
                let stats = shared::messages::ServiceStats {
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
                };
                let _ = channel.send(&Message::Control(shared::messages::ControlMessage::Pong {
                    seq,
                    stats,
                }));
            }
            Ok(_) => {}
            Err(shared::ipc::IpcError::Io(e)) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(shared::log_line::SingleLine)
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive(tracing::Level::INFO.into()),
        )
        .init();

    info!("vauban-proxy-mcp starting");

    // Same as proxy-rdp: aws-lc-rs CryptoProvider for rustls SPKI pinning.
    // Nothing installs one before this first line of `main`.
    let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();

    // Parse IPC / FD-passing FDs before the token gate / AccessGuard consume env.
    let supervisor_fds: Option<(RawFd, RawFd)> = match (
        std::env::var("VAUBAN_IPC_READ"),
        std::env::var("VAUBAN_IPC_WRITE"),
    ) {
        (Ok(r), Ok(w)) => match (r.parse(), w.parse()) {
            (Ok(r), Ok(w)) => Some((r, w)),
            _ => None,
        },
        _ => None,
    };
    let web_fds: Option<(RawFd, RawFd)> = match (
        std::env::var("VAUBAN_WEB_IPC_READ"),
        std::env::var("VAUBAN_WEB_IPC_WRITE"),
    ) {
        (Ok(r), Ok(w)) => match (r.parse(), w.parse()) {
            (Ok(r), Ok(w)) => Some((r, w)),
            _ => None,
        },
        _ => None,
    };
    let fd_passing_socket: Option<RawFd> = std::env::var("VAUBAN_FD_PASSING_SOCKET")
        .ok()
        .and_then(|s| s.parse().ok());
    let data_fds: Option<(RawFd, RawFd)> = match (
        std::env::var("VAUBAN_WEB_DATA_IPC_READ"),
        std::env::var("VAUBAN_WEB_DATA_IPC_WRITE"),
    ) {
        (Ok(r), Ok(w)) => match (r.parse(), w.parse()) {
            (Ok(r), Ok(w)) => Some((r, w)),
            _ => None,
        },
        _ => None,
    };

    // ProxyMcp → Vault (decrypt-only). Same env names as proxy-ssh.
    let vault_fds: Option<(RawFd, RawFd)> = {
        let r: Option<RawFd> = std::env::var("VAUBAN_VAULT_IPC_READ")
            .ok()
            .and_then(|s| s.parse().ok());
        let w: Option<RawFd> = std::env::var("VAUBAN_VAULT_IPC_WRITE")
            .ok()
            .and_then(|s| s.parse().ok());
        match (r, w) {
            (Some(r), Some(w)) => Some((r, w)),
            _ => {
                if supervisor_fds.is_some() || web_fds.is_some() {
                    warn!(
                        "Vault IPC channel not configured (VAUBAN_VAULT_IPC_READ/WRITE); \
                         credential decryption will be unavailable"
                    );
                }
                None
            }
        }
    };

    let supervised = supervisor_fds.is_some() || web_fds.is_some();
    if supervised && data_fds.is_none() {
        error!("MCP data pipe required under supervisor (refusing to start)");
        return ExitCode::FAILURE;
    }

    // Session-token verifying key BEFORE Capsicum (env mutation
    // impossible after). This process holds no key that signs.
    match session_token_gate::init_from_env() {
        Ok(()) => info!("session-token verifying key loaded"),
        Err(e) if supervised => {
            error!(
                error = %e,
                "VAUBAN_SESSION_TOKEN_VERIFYING_KEY required under supervisor (refusing to start)"
            );
            return ExitCode::FAILURE;
        }
        Err(e) => {
            warn!(
                error = %e,
                "session-token key not loaded — IPC opens fail closed; HTTP lab register still works"
            );
        }
    }

    // AccessGuard: required under supervisor (ProxyMcp → Access topology).
    // Optional in standalone HTTP lab (`cargo run` without IPC FDs).
    let mut access_fds: Vec<RawFd> = Vec::new();
    let access_guard: Option<Arc<AccessGuard>> =
        match AccessGuard::from_env(PROTOCOL_MCP, Arc::new(McpAccessMetrics::new())) {
            Ok(AccessGuardWiring { guard, fds }) => {
                access_fds = fds;
                guard.spawn_dispatcher();
                info!("AccessGuard initialised (MCP RBAC re-check)");
                Some(guard)
            }
            Err(e) if supervised => {
                error!(
                    error = %e,
                    "AccessGuard required under supervisor (refusing to start)"
                );
                return ExitCode::FAILURE;
            }
            Err(e) => {
                warn!(
                    error = %e,
                    "AccessGuard not wired — IPC McpSessionOpen will fail closed; \
                     HTTP lab register still works for local-tools"
                );
                None
            }
        };

    // Clear FD env vars (same invariant as other proxies).
    unsafe {
        std::env::remove_var("VAUBAN_IPC_READ");
        std::env::remove_var("VAUBAN_IPC_WRITE");
        std::env::remove_var("VAUBAN_WEB_IPC_READ");
        std::env::remove_var("VAUBAN_WEB_IPC_WRITE");
        std::env::remove_var("VAUBAN_WEB_DATA_IPC_READ");
        std::env::remove_var("VAUBAN_WEB_DATA_IPC_WRITE");
        std::env::remove_var("VAUBAN_FD_PASSING_SOCKET");
        std::env::remove_var("VAUBAN_VAULT_IPC_READ");
        std::env::remove_var("VAUBAN_VAULT_IPC_WRITE");
    }

    let audit_fds: Option<(RawFd, RawFd)> = match (
        std::env::var("VAUBAN_AUDIT_IPC_READ"),
        std::env::var("VAUBAN_AUDIT_IPC_WRITE"),
    ) {
        (Ok(r), Ok(w)) => match (r.parse(), w.parse()) {
            (Ok(r), Ok(w)) => Some((r, w)),
            _ => None,
        },
        _ => None,
    };

    let (lease_tx, lease_rx) = tokio::sync::mpsc::channel::<RecordingLeaseReq>(32);
    if supervisor_fds.is_some() && fd_passing_socket.is_none() {
        error!("recording FD lease required under supervisor (refusing to start)");
        return ExitCode::FAILURE;
    }
    let lease_for_audit = if fd_passing_socket.is_some() && supervisor_fds.is_some() {
        Some(lease_tx)
    } else {
        drop(lease_tx);
        None
    };

    let mut audit = McpAudit::from_env(lease_for_audit);
    if let Some(ch) = open_audit_channel() {
        let tx = spawn_audit_writer(ch, &audit);
        audit = audit.with_audit_tx(tx);
    }
    info!(
        recording_dir = %audit.recording_dir().display(),
        "MCP JSONL recording enabled (YYYY/MM/uuid/session.mcp.jsonl)"
    );

    let (web_notify_tx, web_notify_rx) = mpsc::unbounded_channel::<Message>();
    let mut state = GatewayState::new(audit, Some(web_notify_tx));
    state.access_guard = access_guard.clone();
    state.require_seal_policy = require_seal_policy(
        std::env::var("VAUBAN_MCP_REQUIRE_SEAL").ok().as_deref(),
        supervised,
    );
    info!(require_seal = state.require_seal_policy, "MCP seal policy");
    let router = build_router(state.clone());

    let fd_passing = fd_passing_socket.map(|fd| {
        info!(fd, "FD passing socket available");
        Arc::new(FdPassingState {
            socket_fd: fd,
            pending: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        })
    });
    if supervised && fd_passing.is_none() {
        error!("FD passing socket required under supervisor (recording lease + brokered upstream)");
        return ExitCode::FAILURE;
    }

    // Vault decrypt client BEFORE Capsicum (AsyncFd registration).
    let vault_client: Option<Arc<VaultDecryptClient>> = match vault_fds {
        Some((r, w)) => {
            let ch = unsafe { IpcChannel::from_raw_fds(r, w) };
            match VaultDecryptClient::new(ch) {
                Ok(client) => {
                    info!("Vault decrypt-only IPC client initialised");
                    Some(client)
                }
                Err(e) => {
                    error!(error = %e, "Failed to initialise Vault IPC client");
                    None
                }
            }
        }
        None => None,
    };

    // Capsicum / pledge seal (noop on macOS lab). Enrol IPC + Access +
    // Audit + Vault + FD-receiver + Streamable HTTP listener (PROXY_MCP_KINDS).
    let supervisor_channel = supervisor_fds.map(|(r, w)| unsafe { IpcChannel::from_raw_fds(r, w) });
    if supervised {
        match supervisor_channel.as_ref() {
            Some(channel) => {
                if let Err(e) = wait_for_mcp_identity(channel) {
                    error!(error = %e, "MCP tunnel identity required before the sandbox");
                    return ExitCode::FAILURE;
                }
            }
            None => {
                error!("supervisor channel required before the sandbox");
                return ExitCode::FAILURE;
            }
        }
    }

    let mut ipc_fds: Vec<RawFd> = Vec::new();
    if let Some(ref channel) = supervisor_channel {
        ipc_fds.extend([channel.read_fd(), channel.write_fd()]);
    }
    if let Some((r, w)) = web_fds {
        ipc_fds.extend([r, w]);
    }
    if let Some((r, w)) = data_fds {
        ipc_fds.extend([r, w]);
    }
    if let Some((r, w)) = audit_fds {
        ipc_fds.extend([r, w]);
    }
    if let Some((r, w)) = vault_fds {
        ipc_fds.extend([r, w]);
    }
    ipc_fds.extend(access_fds.iter().copied());
    let fd_receiver_fds: Option<Vec<RawFd>> = fd_passing_socket.map(|fd| vec![fd]);
    let sealed = match capsicum::setup_service_sandbox_with_listeners(
        &ipc_fds,
        None,
        fd_receiver_fds.as_deref(),
        None,
    ) {
        Ok(sealed) => sealed,
        Err(e) => {
            error!(error = %e, "failed to setup service sandbox");
            return ExitCode::FAILURE;
        }
    };
    capsicum::log_main_loop_start(&sealed, "MCP gateway sealed, no listener");
    let _sealed: capsicum::Entered = sealed;

    // Vault reader after seal (mirrors AccessGuard / proxy-ssh).
    if let Some(ref vc) = vault_client {
        tokio::spawn(Arc::clone(vc).process_incoming());
    }

    info!("MCP gateway ready (hop 2 arrives on the data pipe)");

    let (shutdown_tx, _) = tokio::sync::broadcast::channel(1);
    let mut shutdown_rx = shutdown_tx.subscribe();

    let (tcp_tx, tcp_rx) = mpsc::unbounded_channel::<Message>();
    if let Some(ref fp) = fd_passing {
        let _ = state.rebroker.set(Arc::new(McpUpstreamRebroker::new(
            tcp_tx,
            Arc::clone(&fp.pending),
        )));
    } else {
        drop(tcp_tx);
    }

    spawn_ended_visit_sweep(state.clone(), SWEEP_PERIOD);

    let mut broker = None;
    if let Some(channel) = supervisor_channel {
        let (broker_ended, ended) = oneshot::channel::<ExitCode>();
        broker = Some(ended);
        let shutdown_tx_ctrl = shutdown_tx.clone();
        let fd_passing_ctrl = fd_passing.clone();
        let on_stop = end_visits_on_stop(state.clone());
        tokio::spawn(async move {
            let code = supervisor_control_loop(
                channel,
                shutdown_tx_ctrl,
                fd_passing_ctrl,
                lease_rx,
                tcp_rx,
                on_stop,
            )
            .await;
            let _ = broker_ended.send(code);
        });
        info!("Supervisor control channel attached");
    } else {
        drop(lease_rx);
        drop(tcp_rx);
    }

    // `Web -> ProxyMcp` topology edge (see vauban-supervisor's TOPOLOGY):
    // vauban-web gets `VAUBAN_PROXY_MCP_IPC_{READ,WRITE}`, this process
    // gets the peer end named from ITS perspective, `VAUBAN_WEB_IPC_*`
    // -- identical convention to vauban-proxy-ssh/-rdp/-iacs.
    let mut link = None;
    if let Some((read_fd, write_fd)) = web_fds {
        let (link_ended, ended) = oneshot::channel::<ExitCode>();
        link = Some(ended);
        let channel = unsafe { IpcChannel::from_raw_fds(read_fd, write_fd) };
        let shutdown_rx_web = shutdown_tx.subscribe();
        let state_for_ipc = state.clone();
        let guard_for_ipc = access_guard.clone();
        let vault_for_ipc = vault_client.clone();
        let pending_for_ipc = fd_passing.as_ref().map(|fp| Arc::clone(&fp.pending));
        tokio::spawn(async move {
            let code = web_ipc_loop(
                channel,
                shutdown_rx_web,
                state_for_ipc,
                guard_for_ipc,
                pending_for_ipc,
                vault_for_ipc,
                web_notify_rx,
            )
            .await;
            let _ = link_ended.send(code);
        });
        info!("Web IPC channel attached (McpSessionOpen/Update/Terminate/Suspend/Resume/HITL)");
    } else {
        drop(web_notify_rx);
        debug!(
            "VAUBAN_WEB_IPC_READ/WRITE not set -- running without supervisor (dev HTTP-only mode)"
        );
    }

    if let Some((read_fd, write_fd)) = data_fds {
        let audit_at_exit = state.audit.clone();
        let channel = unsafe { IpcChannel::from_raw_fds(read_fd, write_fd) };
        let config = data_pipe::DataLoopConfig::from_env(|name| std::env::var(name).ok());
        info!(?config, "MCP data loop limits");
        let shutdown_rx_data = shutdown_tx.subscribe();
        let data = data_pipe::data_ipc_loop(channel, router, config, shutdown_rx_data);
        let served = until_a_link_ends(data, broker);
        let code = until_a_link_ends(served, link).await;
        // Nothing of what the visits did is lost with this process.
        if code != ExitCode::SUCCESS && !audit_at_exit.all_told(audit::LAST_WORDS).await {
            error!("vauban-audit has not answered every event before the respawn");
        }
        let _ = shutdown_tx.send(());
        return code;
    }

    let _ = shutdown_rx.recv().await;
    let _ = shutdown_tx.send(());
    ExitCode::SUCCESS
}

#[cfg(test)]
mod gwt_tests {
    //! Phase 5.1 automated acceptance pins (docs/specs/vauban-mcp/08 + 09).
    //! Named `gwt_*` so `just test gwt_` can filter them.

    use super::*;
    use axum::body::to_bytes;
    use shared::access_guard::AccessDecision;
    use tool_constraints::ToolConstraint;
    use visit_policy::HitlStatus;

    /// This file without its tests: a pin never finds its own words.
    fn production() -> &'static str {
        let whole = include_str!("main.rs");
        whole.split("mod gwt_tests {").next().unwrap_or(whole)
    }

    #[test]
    fn appliance_session_ttl_from_env_and_defaults() {
        assert_eq!(appliance_session_ttl_secs_from(None), 3600.0);
        assert_eq!(appliance_session_ttl_secs_from(Some("7200")), 7200.0);
        assert_eq!(appliance_session_ttl_secs_from(Some("10")), 30.0);
        assert_eq!(appliance_session_ttl_secs_from(Some("999999")), 28_800.0);
        assert_eq!(appliance_session_ttl_secs_from(Some("nope")), 3600.0);
    }

    #[test]
    fn leaf_has_no_listener_and_requires_the_data_pipe() {
        let src = production();
        let prod = src.split("mod gwt_tests").next().unwrap_or(src);
        assert!(
            !prod.contains(concat!("TcpListener::", "bind")),
            "the leaf must not bind a socket; hop 2 arrives on the data pipe"
        );
        assert!(
            !prod.contains(concat!("VAUBAN_MCP_", "BIND_ADDR")),
            "the supervisor must not tell the leaf an address to bind"
        );
        assert!(
            prod.contains("VAUBAN_WEB_DATA_IPC_READ")
                && prod.contains("MCP data pipe required under supervisor"),
            "supervised boot is fail-closed without the data pipe"
        );
        assert!(
            prod.contains("capsicum::setup_service_sandbox_with_listeners")
                && prod.contains("let _sealed: capsicum::Entered"),
            "sandbox entry must be the capsicum helper and keep the Entered witness"
        );
    }

    #[test]
    fn data_loop_observes_supervisor_shutdown() {
        let src = production();
        let prod = src.split("mod gwt_tests").next().unwrap_or(src);
        let call = prod
            .find("data_pipe::data_ipc_loop(")
            .expect("data_ipc_loop call");
        let window = &prod[call..prod.len().min(call + 500)];
        assert!(
            window.contains("shutdown_rx_data"),
            "the data pipe loop must observe supervisor shutdown"
        );
        let ctrl = prod
            .find("if st.shutdown")
            .expect("control-loop shutdown flag");
        let ctrl_window = &prod[ctrl..];
        let ctrl_window = &ctrl_window[..ctrl_window.find("if idle {").expect("the loop's sleep")];
        assert!(
            ctrl_window.contains("Shutdown flag set, exiting main loop to run destructors"),
            "control loop must log shutdown and leave the poll before the next sleep"
        );
    }

    #[test]
    fn shutdown_control_sets_the_flag() {
        let mut st = ControlLoopState {
            start_time: Instant::now(),
            requests_processed: 0,
            shutdown: false,
        };
        assert!(handle_control(ControlMessage::Shutdown, &mut st).is_none());
        assert!(st.shutdown);
    }

    #[test]
    fn visit_expires_at_cannot_beat_appliance() {
        let now = 1_000_000.0;
        assert_eq!(
            clamp_visit_expires_at(now + 99_999.0, now, 3600.0),
            now + 3600.0
        );
        assert_eq!(
            clamp_visit_expires_at(now + 600.0, now, 3600.0),
            now + 600.0
        );
        assert_eq!(clamp_visit_expires_at(now - 10.0, now, 3600.0), now - 10.0);
        assert_eq!(
            clamp_visit_expires_at(now + 10_000.0, now, 7200.0),
            now + 7200.0
        );
    }

    #[test]
    fn gwt_mcp_session_open_reclamps_expires_at() {
        let src = production();
        let start = src
            .find("async fn open_with_parts(")
            .expect("handle_mcp_session_open");
        let body = &src[start..];
        assert!(
            body.contains("clamp_visit_expires_at") && body.contains("appliance_session_ttl_secs"),
            "IPC McpSessionOpen must cap expires_at at [mcp].session_ttl_seconds"
        );
    }

    fn test_audit() -> McpAudit {
        McpAudit::from_env(None).attach_blackhole()
    }

    #[tokio::test]
    async fn heartbeat_reports_worm_refusals() {
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        let audit = McpAudit::from_env(None).with_audit_tx(tx);
        audit
            .record_hitl_expired("s", None, "t", "p")
            .await
            .expect_err("closed audit pipe");
        let mut st = ControlLoopState {
            start_time: Instant::now(),
            requests_processed: 0,
            shutdown: false,
        };
        let Some(Message::Control(ControlMessage::Pong { seq, stats })) =
            handle_control(ControlMessage::Ping { seq: 7 }, &mut st)
        else {
            panic!("expected Pong");
        };
        assert_eq!((seq, stats.requests_processed), (7, 1));
        assert!(stats.audit_events_dropped >= audit.worm_dropped());
        assert_eq!(audit.worm_dropped(), 1);
    }

    #[test]
    fn recording_leases_late_reply_not_assigned_to_newer_same_session_lease() {
        let mut leases = RecordingLeases::default();
        let (old_tx, old_rx) = tokio::sync::oneshot::channel();
        let old_id = leases.register(old_tx);
        // Requester times out (open_write_file drops the receiver).
        drop(old_rx);

        let (new_tx, mut new_rx) = tokio::sync::oneshot::channel();
        let new_id = leases.register(new_tx);
        assert_ne!(old_id, new_id);
        assert!(
            !leases.pending.contains_key(&old_id),
            "timed-out lease must be pruned"
        );

        // Late response for the timed-out request: no requester, FD gets closed.
        assert!(leases.take(old_id).is_none());
        assert!(
            new_rx.try_recv().is_err(),
            "newer lease must not receive the stale FD"
        );
        assert!(leases.take(new_id).is_some());
    }

    #[test]
    fn recording_leases_allow_concurrent_requests_same_session() {
        let mut leases = RecordingLeases::default();
        let (a_tx, _a_rx) = tokio::sync::oneshot::channel();
        let (b_tx, _b_rx) = tokio::sync::oneshot::channel();
        let a = leases.register(a_tx);
        let b = leases.register(b_tx);
        assert_ne!(a, b);
        assert!(leases.take(b).is_some());
        assert!(leases.take(a).is_some());
        assert!(leases.take(a).is_none());
    }

    async fn failing_lease_state() -> GatewayState {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<RecordingLeaseReq>(8);
        tokio::spawn(async move {
            while let Some(req) = rx.recv().await {
                let _ = req.reply.send(Err("test lease refused".into()));
            }
        });
        let dir = std::env::temp_dir().join(format!(
            "mcp-gwt-lease-{}-{}",
            std::process::id(),
            unix_now() as u64
        ));
        let rec = crate::mcp_recording::McpRecording::with_storage_base_and_lease(dir, tx);
        GatewayState::new(McpAudit::with_recording(rec), None)
    }

    fn test_state() -> GatewayState {
        GatewayState::new(test_audit(), None)
    }

    fn base_session(id: &str) -> Session {
        Session {
            session_id: id.to_string(),
            vbw_hash: "deadbeef".into(),
            expires_at: unix_now() + 3600.0,
            allowed_tools: Some(vec!["echo".into()]),
            envelope_max: 3,
            envelope_window: 60,
            on_exceed: "throttle".into(),
            call_times: VecDeque::new(),
            policy_refusals: VecDeque::new(),
            terminated: false,
            close_message: None,
            suspended: false,
            pauses_asked: 0,
            justification: "gwt".into(),
            user_id: Some("user-1".into()),
            api_key_id: None,
            asset_id: Some("asset-1".into()),
            upstream_url: None,
            upstream_bearer: None,
            upstream_stream: None,
            session_token: Vec::new().into(),
            upstream_host: String::new(),
            upstream_port: 0,
            upstream_tls_spki_pin: None,
            // Each tool these tests call is approved with its fingerprint.
            tool_constraints: ["echo", "read_demo_file", "hitl_demo"]
                .into_iter()
                .map(|t| (t.to_string(), crate::mcp_fix_e2e_tests::approved(t)))
                .collect(),
            // An initialized visit: the client already said who it is.
            client_info: ClientInfo::from_params(
                &json!({"clientInfo": {"name": "gwt", "version": "1"}}),
            ),
            clientinfo_pin: true,
            ended_at: None,
            hitl_pendings: HashMap::new(),
            mandate: None,
            quarantined: HashSet::new(),
            server_unverifiable: false,
            memory: Default::default(),
            approved_instructions_fp: None,
            approved_instructions_text: None,
            server_card: None,
            instructions_drift_notified: false,
            compared_at_open: false,
            transport: "direct".into(),
            require_seal: false,
            identity: None,
        }
    }

    fn insert_session(state: &GatewayState, sess: Session) {
        let mut g = state.lock_inner();
        g.by_hash
            .insert(sess.vbw_hash.clone(), sess.session_id.clone());
        g.sessions.insert(sess.session_id.clone(), sess);
    }

    #[test]
    fn gwt_successful_tools_call_jsonl_strips_vauban_args() {
        let src = production();
        let start = src
            .find("audit JSONL intent sync failed; tools/call not sent")
            .expect("tools/call intent JSONL sync path");
        let window = &src[start.saturating_sub(1_000)..start];
        // What is recorded is what is sent: the arguments of the body rebuilt
        // for the server, which carries no `arguments.vauban`.
        assert!(
            window.contains("call_args,") && window.contains("record_tool_call_intent"),
            "tools/call intent JSONL must record arguments after stripping arguments.vauban"
        );
        let sent = r#"let call_args = upstream_body.pointer("/params/arguments");"#;
        assert!(src[..start].contains(sent));
        let body = json!({"id": 1, "params": {"name": "t", "arguments": {"a": 1, "vauban": {}}}});
        let rebuilt = request_body::upstream_request_body("tools/call", &body);
        assert_eq!(rebuilt.pointer("/params/arguments"), Some(&json!({"a": 1})));
    }

    /// Findings 1/8: the intent line is synced before the upstream POST, and
    /// both upstream failure and success write a result line.
    #[test]
    fn gwt_tools_call_two_phase_order() {
        let src = production();
        let sig = "async fn handle_mcp(";
        let rest = &src[src.find(sig).unwrap() + sig.len()..];
        let body = &rest[..rest.find("\n}\n").unwrap()];
        let intent = body.find("record_tool_call_intent(").expect("intent");
        let post = body
            .find("post_json_on_brokered_fd(&state, &sess, &method")
            .expect("upstream post");
        assert!(
            intent < post,
            "intent must be synced before the upstream POST"
        );
        assert_eq!(
            body.matches("record_tool_call_result(").count(),
            4,
            "result line on an intent the audit refused, on upstream error, on a cut before the send, and on the response"
        );
    }

    /// V-1: tools/call hors whitelist → deny path `-32001` (no allow).
    #[test]
    fn gwt_v1_tools_call_outside_whitelist_denied() {
        let mut sess = base_session("s-v1");
        sess.allowed_tools = Some(vec!["echo".into()]);
        assert!(tool_allowed(&sess, "echo"));
        for status in ["pending", "tombstone", "disapproved"] {
            sess.tool_constraints.insert(
                "echo".into(),
                ToolConstraint {
                    status: Some(status.into()),
                    ..Default::default()
                },
            );
            assert!(!tool_allowed(&sess, "echo"), "{status} is never callable");
        }
        sess.tool_constraints.remove("echo");
        assert!(
            !tool_allowed(&sess, "delete_vm"),
            "V-1: tool outside whitelist must be denied"
        );
        sess.allowed_tools = None;
        assert!(
            !tool_allowed(&sess, "echo"),
            "V-1/M4: missing whitelist is fail-closed, never allow-all"
        );
        let err = jsonrpc_err(json!(1), -32001, "tool_not_allowed", None);
        assert_eq!(err["error"]["code"], -32001);
    }

    /// V-15 substrate: AccessGuard Timeout is never Granted (proxy open must deny).
    #[test]
    fn gwt_v15_accessguard_timeout_is_not_granted() {
        assert!(
            !AccessDecision::Timeout.is_granted(),
            "V-15: AccessGuard timeout must deny (no upstream)"
        );
        let src = production();
        assert!(
            src.contains("!decision.is_granted()") || src.contains("decision.is_granted()"),
            "proxy-mcp open must gate on AccessGuard is_granted"
        );
    }

    /// B-5: envelope on_exceed=suspend → `-32031` and session.suspended.
    #[tokio::test]
    async fn gwt_b5_envelope_suspend_returns_32031() {
        let state = test_state();
        let mut sess = base_session("s-b5");
        sess.envelope_max = 2;
        sess.envelope_window = 60;
        sess.on_exceed = "suspend".into();
        let now = unix_now();
        sess.call_times.push_back(now);
        sess.call_times.push_back(now);
        insert_session(&state, sess);

        // Production path: work on a snapshot, never lock+recurse into GatewayState.
        let mut snap = {
            let g = state.inner.lock().unwrap();
            g.sessions.get("s-b5").unwrap().clone_snapshot()
        };
        let err = check_envelope(&state, &mut snap)
            .await
            .expect("B-5: exceed+suspend must error");
        assert_eq!(err["error"]["code"], -32031);
        assert_eq!(err["error"]["message"], "session_suspended");
        let g = state.inner.lock().unwrap();
        assert!(
            g.sessions.get("s-b5").unwrap().suspended,
            "B-5: session must be suspended in gateway map"
        );
    }

    /// B-5 suite: Resume clears suspended so tools/call can proceed past gate.
    #[tokio::test]
    async fn gwt_b5_resume_clears_suspended() {
        let state = test_state();
        let mut sess = base_session("s-b5r");
        sess.suspended = true;
        insert_session(&state, sess);
        assert!(state.resume_session("s-b5r", "admin-1").await);
        let g = state.inner.lock().unwrap();
        assert!(!g.sessions.get("s-b5r").unwrap().suspended);
    }

    /// B-7: HITL tool → first call creates pending, returns Some (blocks upstream).
    #[tokio::test]
    async fn gwt_b7_hitl_first_call_blocks_upstream() {
        let state = test_state();
        let mut sess = base_session("s-b7");
        sess.tool_constraints.insert(
            "delete_vm".into(),
            ToolConstraint {
                card_fingerprint: None,
                compiled: Default::default(),
                description: None,
                extras: None,
                input_schema: json!({"type": "object"}),
                forbidden_keys: vec![],
                hitl: true,
                require_plan: false,
                status: Some("approved".into()),
                schema_fingerprint: Some("fp-test".into()),
            },
        );
        insert_session(&state, sess.clone_snapshot());

        let snap = {
            let g = state.inner.lock().unwrap();
            g.sessions.get("s-b7").unwrap().clone_snapshot()
        };
        let resp = handle_hitl_tools_call(
            &state,
            &snap,
            &json!(1),
            "delete_vm",
            Some(&json!({"id": "vm-1"})),
            &json!({}),
            None,
            false,
        )
        .await
        .err();
        assert!(
            resp.is_some(),
            "B-7: HITL must return JSON-RPC error (no upstream fallthrough)"
        );
        let body = to_bytes(resp.unwrap().into_body(), 64 * 1024)
            .await
            .unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["error"]["code"], -32030);
        assert_eq!(v["error"]["message"], "tool_approval_required");
        assert!(v["error"]["data"]["pending_id"].as_str().is_some());

        let g = state.inner.lock().unwrap();
        assert_eq!(
            g.sessions.get("s-b7").unwrap().hitl_pendings.len(),
            1,
            "B-7: pending store must hold one entry"
        );
        let p = g
            .sessions
            .get("s-b7")
            .unwrap()
            .hitl_pendings
            .values()
            .next()
            .unwrap();
        assert_eq!(p.status, HitlStatus::Pending);
        assert_eq!(p.tool, "delete_vm");
    }

    /// B-11: clientInfo drift detection + terminate.
    #[tokio::test]
    async fn gwt_b11_clientinfo_drift_terminates() {
        let a = ClientInfo {
            name: "agent".into(),
            version: "1.0".into(),
        };
        let b = ClientInfo {
            name: "agent".into(),
            version: "2.0".into(),
        };
        assert_ne!(a, b, "B-11: different clientInfo must not compare equal");

        let state = test_state();
        let mut sess = base_session("s-b11");
        sess.client_info = Some(a);
        sess.clientinfo_pin = true;
        insert_session(&state, sess);
        state.terminate_session("s-b11", "clientinfo_drift");
        let g = state.inner.lock().unwrap();
        assert!(g.sessions.get("s-b11").unwrap().terminated);

        let src = production();
        assert!(
            src.contains("clientinfo_drift") && src.contains("terminate_session"),
            "B-11: initialize path must terminate on clientInfo drift"
        );
    }

    async fn assert_terminate_releases_upstream_fd(via_ipc: bool) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(); // allow-post-sandbox: test fake upstream
        let addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap(); // allow-post-sandbox: test fake upstream
        let (mut server_side, _) = listener.accept().await.unwrap();

        let state = test_state();
        let mut sess = base_session("s-leak");
        sess.upstream_stream = Some(wrap_plain(client).await);
        insert_session(&state, sess);
        if via_ipc {
            handle_mcp_session_terminate(
                &state,
                Message::McpSessionTerminate {
                    request_id: 1,
                    session_id: "s-leak".into(),
                    reason: "user_terminated".into(),
                },
            );
        } else {
            state.terminate_session("s-leak", "user_terminated");
        }

        {
            let g = state.lock_inner();
            let s = g.sessions.get("s-leak").unwrap();
            assert!(s.terminated);
            assert!(
                s.upstream_stream.is_none(),
                "terminate must drop the upstream FD"
            );
        }
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tokio::io::AsyncReadExt::read(&mut server_side, &mut buf),
        )
        .await
        .expect("upstream sees close")
        .unwrap_or(0);
        assert_eq!(
            n, 0,
            "upstream must observe EOF once the proxy drops its FD"
        );
    }

    #[tokio::test]
    async fn terminate_releases_brokered_upstream_fd() {
        assert_terminate_releases_upstream_fd(false).await;
    }

    #[tokio::test]
    async fn ipc_terminate_releases_brokered_upstream_fd() {
        assert_terminate_releases_upstream_fd(true).await;
    }

    /// A discovery whose connection is dead asks the supervisor for
    /// another one. It never opens a socket itself, and each post
    /// re-brokers at most once.
    #[test]
    fn discover_rebrokers_through_the_supervisor_and_never_connects() {
        // The definitions come before this test in the file: the first
        // match of a signature is the function itself.
        let src = production();
        let body_of = |sig: &str| {
            let start = src.find(sig).unwrap_or_else(|| panic!("{sig} not found"));
            let rest = &src[start + sig.len()..];
            &rest[..rest.find("\nasync fn ").unwrap_or(rest.len())]
        };
        let post = body_of("async fn discover_post(");
        assert!(post.contains("state.rebroker.get()"));
        assert!(post.contains("upstream_over_tls("));
        assert!(post.contains(".with_session_id(stream.session_id())"));
        assert_eq!(
            post.matches("rebroker\n        .open(").count()
                + post.matches("rebroker.open(").count(),
            1,
            "one re-broker per post"
        );
        assert!(!post.contains("loop") && !post.contains("while "));
        let discover = body_of("async fn discover_catalogue(");
        assert_eq!(discover.matches("discover_post(").count(), 3);
        assert!(
            !discover.contains("stream.post("),
            "every post of a discovery goes through discover_post"
        );
        // The first needle is built in two parts: written whole, this
        // line would itself be a direct connect in the eyes of the
        // sandbox invariant of `shared`, which reads this file.
        let direct_connect = concat!("TcpStream", "::connect");
        for body in [post, discover] {
            for forbidden in [direct_connect, "TcpSocket", "connect_pinned("] {
                assert!(!body.contains(forbidden), "`{forbidden}` in a discovery");
            }
        }
    }

    #[test]
    fn gwt_tls_pin_required_everywhere() {
        let src = production();
        let body_of = |sig: &str| {
            let start = src.find(sig).unwrap();
            let rest = &src[start + sig.len()..];
            &rest[..rest.find("\nasync fn ").unwrap_or(rest.len())]
        };
        for sig in [
            "async fn open_with_parts(",
            "async fn discover_catalogue(",
            "async fn replace_brokered_upstream(",
        ] {
            assert!(
                body_of(sig).contains("upstream_over_tls("),
                "{sig} must go through upstream_over_tls (ADR 010)"
            );
        }
        assert!(
            !src.contains(concat!("fn is_loopback", "_upstream_host")),
            "HTTPS + SPKI pin on every upstream, loopback included (ADR 010)"
        );
        let http = include_str!("upstream_http.rs");
        let http_prod = http.split("#[cfg(test)]").next().unwrap_or(http);
        assert!(
            !http_prod.contains("Plain("),
            "no plaintext upstream transport"
        );
        assert!(
            src.contains("max_body_bytes") && src.contains("DefaultBodyLimit::max"),
            "McpSessionOpen must bind max_body_bytes; hop-2 ingress must be capped"
        );
    }

    #[test]
    fn attack_lab_escape_strings_are_absent() {
        let src = production();
        for needle in [
            concat!("MCP_ALLOW_", "REQWEST_UPSTREAM"),
            concat!("MCP_DEV_", "CONTROL_PLANE"),
            concat!("MCP_LAB_", "AUTO_APPROVE_HITL"),
            concat!("MCP_CLIENTINFO_", "PIN"),
            concat!("route(\"/", "health\""),
            concat!("route(\"/", "session\""),
        ] {
            assert!(!src.contains(needle), "lab escape must be absent: {needle}");
        }
    }

    #[test]
    fn gwt_b5_empty_on_exceed_preserves_suspend() {
        let mut sess = base_session("s-b5-preserve");
        sess.on_exceed = "suspend".into();
        let widened = apply_session_update(
            &mut sess,
            None,
            Some("{}"),
            Some(120),
            Some(60),
            Some(String::new()),
            None,
            true,
        );
        assert!(!widened);
        assert_eq!(
            sess.on_exceed, "suspend",
            "empty envelope_on_exceed must not clobber suspend (recheck path)"
        );
    }

    #[test]
    fn unreadable_constraint_update_leaves_no_tool_callable() {
        let mut sess = base_session("s-bad-constraints");
        sess.allowed_tools = Some(vec!["echo".into()]);
        let widened = apply_session_update(
            &mut sess,
            None,
            Some("not json"),
            None,
            None,
            None,
            None,
            false,
        );
        assert!(!widened);
        assert!(
            !tool_allowed(&sess, "echo"),
            "a tightening the proxy cannot read must not keep the old grants"
        );

        let mut sess = base_session("s-empty-constraints");
        sess.allowed_tools = Some(vec!["echo".into()]);
        apply_session_update(&mut sess, None, Some("{ }"), None, None, None, None, false);
        assert!(
            tool_allowed(&sess, "echo"),
            "an empty constraints object tightens nothing"
        );
    }

    #[test]
    fn local_mandate_mirror_disagreeing_with_the_pdp_is_logged_not_enforced() {
        let state = test_state();
        let mut sess = base_session("s-mirror");
        sess.allowed_tools = Some(vec!["read_demo_file".into(), "echo".into()]);
        sess.mandate = Some(
            mandate::seal_mandate(
                "m-mirror",
                "s-mirror",
                "asset-1",
                &one_step_read_contract(),
                unix_now(),
            )
            .unwrap(),
        );
        insert_session(&state, sess);
        let step = sealed_step::RunningStep::new("m-mirror", "echo", None);
        sync_local_mandate_after_pdp_allow(&state, "s-mirror", &step, None);
        sync_local_mandate_after_pdp_allow(&state, "s-gone", &step, None);
        let g = state.lock_inner();
        assert!(
            g.sessions["s-mirror"].mandate.is_some(),
            "access decides: a local Deny never ends the mandate"
        );
    }

    #[test]
    fn update_never_installs_tools_on_a_session_without_whitelist() {
        let mut sess = base_session("s-no-list");
        sess.allowed_tools = None;
        let widened = apply_session_update(
            &mut sess,
            Some(vec!["echo".into()]),
            None,
            None,
            None,
            None,
            None,
            false,
        );
        assert!(widened);
        assert_eq!(sess.allowed_tools, Some(Vec::new()));
        assert!(!tool_allowed(&sess, "echo"));
    }

    #[test]
    fn gwt_hitl_merge_on_update() {
        let mut sess = base_session("s-hitl-mid");
        sess.tool_constraints.insert(
            "danger".into(),
            ToolConstraint {
                card_fingerprint: None,
                compiled: Default::default(),
                description: None,
                extras: None,
                input_schema: serde_json::json!({}),
                forbidden_keys: vec![],
                hitl: false,
                require_plan: false,
                status: None,
                schema_fingerprint: None,
            },
        );
        let _ = apply_session_update(
            &mut sess,
            None,
            Some(r#"{"danger":{"hitl":true,"input_schema":{}}}"#),
            None,
            None,
            None,
            None,
            true,
        );
        assert!(
            sess.tool_constraints["danger"].hitl,
            "McpSessionUpdate must enable HITL mid-session"
        );
    }

    #[test]
    fn gwt_b11_clientinfo_pin_defaults_on() {
        assert!(clientinfo_pin_from_env(), "clientInfo pin is always on");
        let src = production();
        assert!(
            src.contains("missing_client_info") && src.contains("clientinfo_drift"),
            "initialize must terminate on missing/drift clientInfo when pinned"
        );
    }

    #[test]
    fn gwt_step_inflight_is_not_perimeter_drift() {
        assert!(!mandate::is_perimeter_drift("step_inflight"));
        let src = production();
        assert!(
            src.contains("emit_mandate_perimeter_drift") && src.contains("is_perimeter_drift"),
            "IAM notify must filter CheckStep deny reasons"
        );
        assert!(
            src.contains("ERR_MISSION_EXPIRED"),
            "TTL expiry must use -32034, not the drift code"
        );
    }

    #[tokio::test]
    async fn gwt_perimeter_drift_terminates_session_immediately() {
        let state = test_state();
        let mut sess = base_session("s-drift");
        let contract = mandate::parse_contract(&serde_json::json!({
            "approval": "mission",
            "edges": [],
            "steps": [{
                "step_id": "1",
                "intent": "Echo the sealed lab message",
                "operation": "echo",
                "mode": "literal",
                "arguments": {"message": "seal-ok"}
            }]
        }))
        .unwrap();
        sess.mandate = Some(
            mandate::seal_mandate("m-d", "s-drift", "asset-1", &contract, unix_now()).unwrap(),
        );
        insert_session(&state, sess.clone_snapshot());
        let snap = {
            let g = state.inner.lock().unwrap();
            g.sessions.get("s-drift").unwrap().clone_snapshot()
        };
        let resp = handle_hitl_tools_call(
            &state,
            &snap,
            &json!(1),
            "echo",
            Some(&json!({"message": "DRIFT"})),
            &json!({}),
            None,
            true,
        )
        .await
        .err();
        assert!(resp.is_some());
        let body = to_bytes(resp.unwrap().into_body(), 64 * 1024)
            .await
            .unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["error"]["code"], -32033);
        let g = state.inner.lock().unwrap();
        assert!(
            g.sessions.get("s-drift").unwrap().terminated,
            "perimeter drift must terminate the proxy session before web IAM"
        );
    }

    #[tokio::test]
    async fn gwt_step_inflight_does_not_terminate() {
        let state = test_state();
        let mut sess = base_session("s-inf");
        let contract = mandate::parse_contract(&serde_json::json!({
            "approval": "mission",
            "edges": [],
            "steps": [{
                "step_id": "1",
                "intent": "Echo the sealed lab message",
                "operation": "echo",
                "mode": "literal",
                "arguments": {"message": "seal-ok"}
            }]
        }))
        .unwrap();
        let mut m =
            mandate::seal_mandate("m-i", "s-inf", "asset-1", &contract, unix_now()).unwrap();
        let _ = mandate::check_step(&mut m, "echo", Some(&json!({"message": "seal-ok"})));
        sess.mandate = Some(m);
        insert_session(&state, sess.clone_snapshot());
        let snap = {
            let g = state.inner.lock().unwrap();
            g.sessions.get("s-inf").unwrap().clone_snapshot()
        };
        let resp = handle_hitl_tools_call(
            &state,
            &snap,
            &json!(2),
            "echo",
            Some(&json!({"message": "seal-ok"})),
            &json!({}),
            None,
            true,
        )
        .await
        .err();
        assert!(resp.is_some());
        let body = to_bytes(resp.unwrap().into_body(), 64 * 1024)
            .await
            .unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["error"]["code"], -32010);
        let g = state.inner.lock().unwrap();
        assert!(
            !g.sessions.get("s-inf").unwrap().terminated,
            "step_inflight must not IAM-cut the session"
        );
    }

    #[test]
    fn gwt_mcp_rebroker_is_iacs_style() {
        let src = production();
        assert!(
            src.contains("post_json_on_brokered_fd")
                && src.contains("replace_brokered_upstream")
                && src.contains("fn should_rebroker"),
            "hop 2 MUST re-broker a dead FD instead of failing closed on first EPIPE"
        );
        let rb = include_str!("upstream_rebroker.rs");
        let impl_rb = rb.split("#[cfg(test)]").next().unwrap_or(rb);
        assert!(
            impl_rb.contains("target_service: Service::ProxyMcp")
                && impl_rb.contains("TcpConnectRequest")
                && !impl_rb.contains("TcpStream::connect"), // allow-post-sandbox: assertion text, not a connect
            "re-broker MUST use supervisor TcpConnect, never free connect"
        );
        assert!(
            !impl_rb.contains("std::net::TcpStream::connect") // allow-post-sandbox: assertion text, not a connect
                && !impl_rb.contains("tokio::net::TcpStream::connect"), // allow-post-sandbox: assertion text, not a connect
            "impl must not name a free connect"
        );
    }

    async fn http_peer(response_body: &'static str) -> tokio::net::TcpStream {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(); // allow-post-sandbox: test fake upstream
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let mut buf = vec![0u8; 8192];
            let _ = s.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{response_body}",
                response_body.len()
            );
            let _ = s.write_all(resp.as_bytes()).await;
        });
        tokio::net::TcpStream::connect(addr).await.unwrap() // allow-post-sandbox: test fake upstream
    }

    async fn dead_peer() -> tokio::net::TcpStream {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(); // allow-post-sandbox: test fake upstream
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            drop(s);
        });
        let client = tokio::net::TcpStream::connect(addr).await.unwrap(); // allow-post-sandbox: test fake upstream
        accept.await.unwrap();
        client
    }

    /// Test-only plaintext transport: production always wraps the FD in TLS.
    async fn wrap_plain(tcp: tokio::net::TcpStream) -> Arc<upstream_http::Upstream> {
        Arc::new(
            upstream_http::Upstream::handshake(tcp, "127.0.0.1:19001")
                .await
                .unwrap(),
        )
    }

    fn wire_rebroker_that_injects(
        state: &GatewayState,
        pending: PendingConnections,
        session_id: &'static str,
        fd: std::os::fd::OwnedFd,
    ) {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let pending_inject = Arc::clone(&pending);
        tokio::spawn(async move {
            let _ = rx.recv().await;
            pending_inject
                .lock()
                .await
                .insert(session_id.to_string(), fd.into());
        });
        let _ = state
            .rebroker
            .set(Arc::new(McpUpstreamRebroker::new(tx, pending)));
    }

    /// First POST on a live hop-1 FD succeeds; no supervisor round-trip.
    #[tokio::test]
    async fn gwt_mcp_rebroker_e2e_first_post_ok() {
        let tcp = http_peer(r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#).await;
        let state = test_state();
        let mut sess = base_session("s-rb-ok");
        sess.upstream_stream = Some(wrap_plain(tcp).await);
        insert_session(&state, sess.clone_snapshot());
        let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
        let (status, v) = post_json_on_brokered_fd(&state, &sess, "ping", &ping, None, None)
            .await
            .expect("live FD");
        assert_eq!(status, 200);
        assert_eq!(v["result"]["ok"], true);
    }

    /// Dead hop-1 FD → supervisor TcpConnect → pinned TLS → one POST retry → 200,
    /// with the upstream `Mcp-Session-Id` and the forwarded identity carried
    /// onto the new connection.
    #[tokio::test]
    async fn gwt_mcp_rebroker_e2e_retries_once() {
        use crate::test_upstream::{FakeUpstream, Mode};
        use std::os::fd::OwnedFd;
        let up = FakeUpstream::start(Mode::default()).await;
        let dead = dead_peer().await;
        let fd = OwnedFd::from(up.tcp().await.into_std().unwrap());

        let state = test_state();
        let pending: PendingConnections = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
        wire_rebroker_that_injects(&state, pending, "s-rb-retry", fd);

        let mut sess = base_session("s-rb-retry");
        let old = wrap_plain(dead).await;
        let old = Arc::new(
            Arc::into_inner(old)
                .unwrap()
                .with_session_id(Some(hyper::header::HeaderValue::from_static("sid-1"))),
        );
        sess.upstream_stream = Some(old);
        sess.session_token = vec![7u8; 16].into();
        sess.upstream_host = "localhost".into();
        sess.upstream_port = up.addr.port();
        sess.upstream_tls_spki_pin = Some(up.spki_pin.clone());
        sess.identity = Some(Arc::new(
            upstream_http::ForwardedIdentity::new("user-1", "alice", "s-rb-retry").unwrap(),
        ));
        insert_session(&state, sess.clone_snapshot());

        let list = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"});
        let (status, v) = post_json_on_brokered_fd(&state, &sess, "tools/list", &list, None, None)
            .await
            .expect("rebroker retry");
        assert_eq!(status, 200);
        assert!(v["result"]["tools"].is_array(), "{v}");
        let resent = &up.received()[0].headers;
        assert_eq!(
            resent.get("mcp-session-id").map(String::as_str),
            Some("sid-1")
        );
        assert_eq!(
            resent.get("x-vauban-user-name").map(String::as_str),
            Some("alice")
        );
        assert_eq!(
            resent.get("x-vauban-session-id").map(String::as_str),
            Some("s-rb-retry")
        );
        let g = state.inner.lock().unwrap();
        let live = g.sessions.get("s-rb-retry").unwrap();
        assert!(
            live.upstream_stream
                .as_ref()
                .is_some_and(|s| !Arc::ptr_eq(s, sess.upstream_stream.as_ref().unwrap())),
            "live session must keep the new FD"
        );
    }

    #[test]
    fn rebroker_never_replays_a_sent_tools_call() {
        let lost = UpstreamError::Lost("eof".into());
        let not_sent = UpstreamError::NotSent("closed".into());
        assert!(!should_rebroker("tools/call", &lost));
        assert!(should_rebroker("tools/list", &lost));
        assert!(should_rebroker("tools/call", &not_sent));
        assert!(!should_rebroker(
            "tools/list",
            &UpstreamError::Timeout(Duration::ZERO)
        ));
    }

    #[tokio::test]
    async fn gwt_mcp_rebroker_e2e_unwired_fail_closed() {
        let dead = dead_peer().await;
        let state = test_state();
        let mut sess = base_session("s-rb-unwired");
        sess.upstream_stream = Some(wrap_plain(dead).await);
        sess.session_token = vec![1u8; 8].into();
        sess.upstream_host = "127.0.0.1".into();
        sess.upstream_port = 19001;
        insert_session(&state, sess.clone_snapshot());
        let err = post_json_on_brokered_fd(&state, &sess, "ping", &json!({}), None, None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("rebroker not wired"), "{err:#}");
    }

    #[tokio::test]
    async fn gwt_mcp_rebroker_e2e_no_stream() {
        let state = test_state();
        let sess = base_session("s-rb-none");
        let err = post_json_on_brokered_fd(&state, &sess, "ping", &json!({}), None, None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("no brokered upstream stream"));
    }

    #[tokio::test]
    async fn gwt_mcp_rebroker_e2e_non_dead_does_not_retry() {
        let tcp = http_peer("not-json").await;
        let state = test_state();
        let mut sess = base_session("s-rb-json");
        sess.upstream_stream = Some(wrap_plain(tcp).await);
        insert_session(&state, sess.clone_snapshot());
        let err = post_json_on_brokered_fd(&state, &sess, "ping", &json!({"id": 1}), None, None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, UpstreamError::Protocol(ref m) if m.contains("upstream JSON body")),
            "{err:#}"
        );
        assert!(
            state.rebroker.get().is_none(),
            "must not wire / call rebroker"
        );
    }

    #[tokio::test]
    async fn gwt_mcp_rebroker_e2e_tls_pin_fail_closed() {
        use std::os::fd::OwnedFd;
        let live = http_peer("{}").await;
        let fd = OwnedFd::from(live.into_std().unwrap());
        let state = test_state();
        let pending: PendingConnections = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
        wire_rebroker_that_injects(&state, pending, "s-rb-tls", fd);
        let mut sess = base_session("s-rb-tls");
        sess.session_token = vec![2u8; 8].into();
        sess.upstream_host = "127.0.0.1".into();
        sess.upstream_port = 19001;
        sess.upstream_tls_spki_pin = Some("not-a-pin".into());
        insert_session(&state, sess.clone_snapshot());
        let err = replace_brokered_upstream(&state, &sess, Default::default())
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("SHA256") || err.to_string().contains("TLS"),
            "{err:#}"
        );
    }

    #[tokio::test]
    async fn gwt_mcp_rebroker_e2e_replace_without_session_row() {
        use crate::test_upstream::{FakeUpstream, Mode};
        use std::os::fd::OwnedFd;
        let up = FakeUpstream::start(Mode::default()).await;
        let fd = OwnedFd::from(up.tcp().await.into_std().unwrap());
        let state = test_state();
        let pending: PendingConnections = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
        wire_rebroker_that_injects(&state, pending, "ghost", fd);
        let mut sess = base_session("ghost");
        sess.session_token = vec![3u8; 8].into();
        sess.upstream_host = "localhost".into();
        sess.upstream_port = up.addr.port();
        sess.upstream_tls_spki_pin = Some(up.spki_pin.clone());
        // A visit the proxy no longer holds gets no connection.
        let err = replace_brokered_upstream(&state, &sess, Default::default())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("terminated"), "{err:#}");
    }

    #[tokio::test]
    async fn attack_missing_tls_pin_is_rejected() {
        use crate::test_upstream::{FakeUpstream, Mode};
        let up = FakeUpstream::start(Mode::default()).await;
        let port = up.addr.port();
        for pin in [None, Some(""), Some("  ")] {
            let err = upstream_over_tls(up.tcp().await, "localhost", port, pin)
                .await
                .unwrap_err();
            assert_eq!(err, TLS_PIN_REQUIRED);
        }
    }

    #[tokio::test]
    async fn upstream_over_tls_requires_a_matching_pin() {
        use crate::test_upstream::{FakeUpstream, Mode};
        let up = FakeUpstream::start(Mode::default()).await;
        let port = up.addr.port();
        for pin in [None, Some("  ")] {
            let err = upstream_over_tls(up.tcp().await, "localhost", port, pin)
                .await
                .unwrap_err();
            assert_eq!(err, TLS_PIN_REQUIRED);
        }
        let wrong = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        assert!(
            upstream_over_tls(up.tcp().await, "localhost", port, Some(wrong))
                .await
                .is_err()
        );
        let io = upstream_over_tls(up.tcp().await, "localhost", port, Some(&up.spki_pin))
            .await
            .unwrap();
        let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});
        let (status, _) = io
            .post(None, &list, upstream_http::DEFAULT_TIMEOUT)
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(
            up.received()[0].headers.get("host").cloned(),
            Some(format!("localhost:{port}"))
        );
    }

    /// Re-broker never downgrades to plaintext when the session has no pin.
    #[tokio::test]
    async fn gwt_mcp_rebroker_e2e_no_pin_fail_closed() {
        use std::os::fd::OwnedFd;
        let live = http_peer("{}").await;
        let fd = OwnedFd::from(live.into_std().unwrap());
        let state = test_state();
        let pending: PendingConnections = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
        wire_rebroker_that_injects(&state, pending, "s-rb-nopin", fd);
        let mut sess = base_session("s-rb-nopin");
        sess.session_token = vec![4u8; 8].into();
        sess.upstream_host = "127.0.0.1".into();
        sess.upstream_port = 19001;
        sess.upstream_tls_spki_pin = None;
        insert_session(&state, sess.clone_snapshot());
        let err = replace_brokered_upstream(&state, &sess, Default::default())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("TLS pin required"), "{err:#}");
    }

    #[test]
    fn gwt_seal_uses_asset_id_not_upstream_url() {
        let src = production();
        assert!(
            src.contains("fn mandate_asset_id") && src.contains("asset_id: Some(asset_id.clone())"),
            "IPC open must persist asset UUID; seal must bind it"
        );
        assert!(
            !src.contains("sess.upstream_url.as_deref().unwrap_or(\"mcp\")"),
            "sealed_digest must not bind upstream_url"
        );
    }

    /// A visit of an asset seals its missions to it; a lab session, which
    /// has none, seals them to a name no asset can have.
    #[test]
    fn a_mission_is_bound_to_the_asset_of_its_visit() {
        let mut sess = base_session("s-asset");
        for (asset, bound) in [
            (Some("5d6f0b8e-1111-4222-8333-444455556666"), None),
            (None, Some("mcp")),
            (Some(""), Some("mcp")),
        ] {
            sess.asset_id = asset.map(str::to_string);
            let expected = bound.or(asset).unwrap();
            assert_eq!(GatewayState::mandate_asset_id(&sess), expected);
        }
    }

    #[test]
    fn gwt_allow_upstream_short_circuits_hitl() {
        let src = production();
        assert!(
            src.contains("PdpGate::AllowUpstream(step) => return Ok(HitlAllow::Step(step))"),
            "access CheckStep Allow must go upstream, not fall into require_plan HITL"
        );
        assert!(
            src.contains("sync_local_mandate_after_pdp_allow"),
            "PDP Allow must consume Session.mandate or the next Seal is -32033"
        );
        assert!(
            src.contains("spawn_clear_mcp_mandate"),
            "session end must clear the access PDP store"
        );
    }

    #[test]
    fn gwt_agent_view_lists_arguments_vauban() {
        let src = production();
        assert!(
            src.contains("mod agent_view")
                && src.contains("filter_and_enrich_tools")
                && src.contains("request_body::upstream_request_body")
                && src.contains("attach_visit_instructions"),
            "proxy must enrich tools/list and strip arguments.vauban before upstream"
        );
        let view = include_str!("agent_view.rs");
        assert!(
            view.contains("VAUBAN_ARGS_KEY")
                && view.contains("vauban_plan_schema")
                && view.contains("arguments.vauban.story"),
            "agent_view must advertise Story + Contract on Require plan tools"
        );
        assert!(
            view.contains("VISIT_IDENTITY")
                && view.contains("Callable tools are those in tools/list")
                && !view.contains("Allowed this visit:"),
            "initialize.instructions is identity, not a tool inventory"
        );
    }

    #[test]
    fn filter_tools_list_adds_vauban_on_require_plan() {
        let mut sess = base_session("s-list");
        sess.allowed_tools = Some(vec!["read_demo_file".into()]);
        sess.tool_constraints.insert(
            "read_demo_file".into(),
            ToolConstraint {
                card_fingerprint: None,
                compiled: Default::default(),
                description: None,
                extras: None,
                input_schema: json!({}),
                forbidden_keys: vec![],
                hitl: true,
                require_plan: true,
                status: None,
                schema_fingerprint: None,
            },
        );
        let out = filter_tools_list(
            &sess,
            json!({
                "tools": [{
                    "name": "read_demo_file",
                    "inputSchema": {
                        "type": "object",
                        "required": ["name"],
                        "properties": { "name": { "type": "string" } }
                    }
                }]
            }),
        );
        assert!(
            out["tools"][0]["inputSchema"]["properties"]
                .get("vauban")
                .is_some()
        );
        assert!(
            out["tools"][0]["inputSchema"]["required"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "vauban")
        );
    }

    fn one_step_read_contract() -> mandate::Contract {
        mandate::parse_contract(&serde_json::json!({
            "approval": "mission",
            "edges": [],
            "steps": [{
                "step_id": "1",
                "intent": "Read the sealed lab hello file",
                "operation": "read_demo_file",
                "mode": "literal",
                "arguments": {"name": "hello.txt"}
            }]
        }))
        .unwrap()
    }

    fn complete_one_step_read(session_id: &str) -> mandate::MandateState {
        let mut m = mandate::seal_mandate(
            "m-done",
            session_id,
            "asset-1",
            &one_step_read_contract(),
            unix_now(),
        )
        .unwrap();
        let args = json!({"name": "hello.txt"});
        match mandate::check_step(&mut m, "read_demo_file", Some(&args)) {
            mandate::CheckStepOutcome::Allow {
                step_id,
                call_digest,
            } => {
                mandate::commit_step_result(&mut m, &step_id, &call_digest, json!({"ok": true}));
            }
            other => panic!("expected Allow, got {other:?}"),
        }
        assert!(mandate::all_steps_done(&m));
        assert!(!mandate::pep_mandate_active(&m));
        m
    }

    /// A sealed call dropped before it could reach the server gives its
    /// step back; dropped after, it interrupts the mission. Either way the
    /// step never stays in flight.
    #[tokio::test]
    async fn gwt_a_dropped_sealed_call_never_leaves_its_step_in_flight() {
        let state = test_state();
        let mut sess = base_session("s-drop");
        sess.mandate = Some(
            mandate::seal_mandate(
                "m-drop",
                "s-drop",
                "asset-1",
                &one_step_read_contract(),
                unix_now(),
            )
            .unwrap(),
        );
        insert_session(&state, sess);
        let args = json!({"name": "hello.txt"});
        let take = || {
            let step = sealed_step::RunningStep::new("m-drop", "read_demo_file", Some(&args));
            sync_local_mandate_after_pdp_allow(&state, "s-drop", &step, Some(&args));
            let g = state.lock_inner();
            let m = g.sessions["s-drop"].mandate.as_ref().unwrap();
            assert_eq!(m.inflight.clone().unwrap().1, step.digest);
            assert_eq!(m.inflight_run, step.run_id);
            step
        };
        let mandate_of = |state: &GatewayState| {
            state.lock_inner().sessions["s-drop"]
                .mandate
                .clone()
                .unwrap()
        };
        let settled = |state: &GatewayState| mandate_of(state).inflight.is_none();

        drop(sealed_step::SealedStep::arm(
            &state,
            &base_session("s-drop"),
            Some(take()),
        ));
        for _ in 0..200 {
            if settled(&state) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let m = mandate_of(&state);
        assert!(m.inflight.is_none() && m.interrupted.is_none());
        assert!(
            m.steps.iter().all(|s| !s.consumed),
            "the step is given back"
        );

        let step = sealed_step::SealedStep::arm(&state, &base_session("s-drop"), Some(take()));
        step.sent_mark().store(true, Ordering::SeqCst);
        drop(step);
        for _ in 0..200 {
            if settled(&state) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            mandate_of(&state).interrupted.is_some(),
            "the mission is interrupted"
        );

        // Settled normally, then dropped: nothing more happens.
        let step = sealed_step::SealedStep::arm(&state, &base_session("s-gone"), None);
        assert!(!step.settle(mandate::StepOutcome::NotSent).await);
    }

    /// Dropped outside a runtime (process shutting down) the guard does
    /// nothing.
    #[test]
    fn gwt_a_dropped_call_without_runtime_stays_quiet() {
        let state = test_state();
        drop(sealed_step::SealedStep::arm(
            &state,
            &base_session("s-quiet"),
            Some(sealed_step::RunningStep::new("m", "t", None)),
        ));
    }

    #[test]
    fn gwt_pdp_allow_sync_lets_next_seal_replace() {
        let state = test_state();
        let mut sess = base_session("s-sync-replace");
        let fresh = mandate::seal_mandate(
            "m-fresh",
            "s-sync-replace",
            "asset-1",
            &one_step_read_contract(),
            unix_now(),
        )
        .unwrap();
        assert!(mandate::pep_mandate_active(&fresh));
        sess.mandate = Some(fresh);
        insert_session(&state, sess);
        let args = json!({"name": "hello.txt"});
        let step = sealed_step::RunningStep::new("m-fresh", "read_demo_file", Some(&args));
        sync_local_mandate_after_pdp_allow(&state, "s-sync-replace", &step, Some(&args));
        {
            let mut g = state.inner.lock().unwrap();
            let m = g
                .sessions
                .get_mut("s-sync-replace")
                .unwrap()
                .mandate
                .as_mut()
                .unwrap();
            assert!(m.inflight.is_some(), "PDP Allow must set local inflight");
            if let Some((sid, dig)) = m.inflight.clone() {
                mandate::commit_step_result(m, &sid, &dig, json!({"ok": true}));
            }
            assert!(mandate::all_steps_done(m));
            let params = json!({
                "name": "read_demo_file",
                "arguments": {
                    "name": "secret.txt",
                    "vauban": {
                        "story": {
                            "summary": "Read the lab secret file after hello.",
                            "context": "Local MCP lab after all_steps_done of hello.txt.",
                            "objective": "Queue a new HITL for secret.txt only.",
                            "risks": "Reusing the hello mandate would -32033 this call."
                        },
                        "contract": {
                            "approval": "mission",
                            "steps": [{
                                "step_id": "1",
                                "operation": "read_demo_file",
                                "intent": "Read the sealed lab secret file now",
                                "mode": "literal",
                                "arguments": {"name": "secret.txt"}
                            }]
                        }
                    }
                }
            });
            assert_eq!(
                mandate::plan_mandate_pdp(Some(m), true, &params),
                mandate::MandatePdpPlan::Replace,
                "after PDP Allow+commit, a new Story/Contract must replace"
            );
        }
    }

    /// Without the PDP-Allow sync, Session.mandate stays unconsumed:
    /// the next Story+Contract is planned as CheckStep → -32033.
    #[test]
    fn gwt_stale_local_mandate_without_sync_stays_checkstep() {
        let fresh = mandate::seal_mandate(
            "m-stale",
            "s-stale",
            "asset-1",
            &one_step_read_contract(),
            unix_now(),
        )
        .unwrap();
        assert!(mandate::pep_mandate_active(&fresh));
        let params = json!({
            "name": "read_demo_file",
            "arguments": {
                "name": "secret.txt",
                "vauban": {
                    "story": {
                        "summary": "Read the lab secret file after hello.",
                        "context": "Local MCP lab after hello.txt finished.",
                        "objective": "This Seal must not CheckStep the stale hello mandate.",
                        "risks": "Unsynced Session.mandate after PDP Allow is -32033."
                    },
                    "contract": {
                        "approval": "mission",
                        "steps": [{
                            "step_id": "1",
                            "operation": "read_demo_file",
                            "intent": "Read the sealed lab secret file now",
                            "mode": "literal",
                            "arguments": {"name": "secret.txt"}
                        }]
                    }
                }
            }
        });
        assert_eq!(
            mandate::plan_mandate_pdp(Some(&fresh), true, &params),
            mandate::MandatePdpPlan::CheckStep,
            "unconsumed local mandate + new Seal must stay CheckStep (why sync exists)"
        );
    }

    #[test]
    fn gwt_filter_tools_list_rerequires_vauban_after_done() {
        let mut sess = base_session("s-list-done");
        sess.allowed_tools = Some(vec!["read_demo_file".into()]);
        sess.tool_constraints.insert(
            "read_demo_file".into(),
            ToolConstraint {
                card_fingerprint: None,
                compiled: Default::default(),
                description: None,
                extras: None,
                input_schema: json!({}),
                forbidden_keys: vec![],
                hitl: true,
                require_plan: true,
                status: None,
                schema_fingerprint: None,
            },
        );
        sess.mandate = Some(complete_one_step_read("s-list-done"));
        let out = filter_tools_list(
            &sess,
            json!({
                "tools": [{
                    "name": "read_demo_file",
                    "inputSchema": {
                        "type": "object",
                        "required": ["name"],
                        "properties": { "name": { "type": "string" } }
                    }
                }]
            }),
        );
        assert!(
            out["tools"][0]["inputSchema"]["required"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "vauban"),
            "after all_steps_done, tools/list must re-require arguments.vauban"
        );
    }

    #[tokio::test]
    async fn require_plan_accepts_arguments_vauban() {
        let state = test_state();
        let mut sess = base_session("s-args-vauban");
        sess.allowed_tools = Some(vec!["echo".into()]);
        sess.tool_constraints.insert(
            "echo".into(),
            ToolConstraint {
                card_fingerprint: None,
                compiled: Default::default(),
                description: None,
                extras: None,
                input_schema: json!({}),
                forbidden_keys: vec![],
                hitl: true,
                require_plan: true,
                status: None,
                schema_fingerprint: None,
            },
        );
        insert_session(&state, sess.clone_snapshot());
        let snap = {
            let g = state.inner.lock().unwrap();
            g.sessions.get("s-args-vauban").unwrap().clone_snapshot()
        };
        let params = json!({
            "name": "echo",
            "arguments": {
                "message": "seal-ok",
                "vauban": {
                    "story": {
                        "summary": "Run a short lab echo then clock check.",
                        "context": "Local MCP lab asset used for Mission Seal demos.",
                        "objective": "Prove sealed steps succeed and drift is denied.",
                        "risks": "Wrong Approve would allow the declared echo only here."
                    },
                    "contract": {
                        "approval": "mission",
                        "edges": [],
                        "steps": [{
                            "step_id": "1",
                            "intent": "Echo the sealed lab message",
                            "operation": "echo",
                            "mode": "literal",
                            "arguments": { "message": "seal-ok" }
                        }]
                    }
                }
            }
        });
        let args = mandate::strip_vauban_args(&params["arguments"]);
        let resp = handle_hitl_tools_call(
            &state,
            &snap,
            &json!(1),
            "echo",
            Some(&args),
            &params,
            None,
            true,
        )
        .await
        .err();
        assert!(resp.is_some());
        let body = to_bytes(resp.unwrap().into_body(), 64 * 1024)
            .await
            .unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            v["error"]["code"], -32030,
            "arguments.vauban must queue HITL pending: {v}"
        );
    }

    #[tokio::test]
    async fn gwt_during_mission_echo_outside_contract_is_drift() {
        let state = test_state();
        let mut sess = base_session("s-echo-mid");
        sess.allowed_tools = Some(vec!["echo".into(), "read_demo_file".into()]);
        sess.mandate = Some(
            mandate::seal_mandate(
                "m-mid",
                "s-echo-mid",
                "asset-1",
                &one_step_read_contract(),
                unix_now(),
            )
            .unwrap(),
        );
        insert_session(&state, sess.clone_snapshot());
        let snap = {
            let g = state.inner.lock().unwrap();
            g.sessions.get("s-echo-mid").unwrap().clone_snapshot()
        };
        let resp = handle_hitl_tools_call(
            &state,
            &snap,
            &json!(1),
            "echo",
            Some(&json!({"message": "hello"})),
            &json!({}),
            None,
            true,
        )
        .await
        .err();
        let body = to_bytes(resp.unwrap().into_body(), 64 * 1024)
            .await
            .unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["error"]["code"], -32033);
    }

    #[tokio::test]
    async fn gwt_after_done_plan_tool_without_vauban_is_missing_story_not_drift() {
        let state = test_state();
        let mut sess = base_session("s-done-story");
        sess.allowed_tools = Some(vec!["read_demo_file".into()]);
        sess.tool_constraints.insert(
            "read_demo_file".into(),
            ToolConstraint {
                card_fingerprint: None,
                compiled: Default::default(),
                description: None,
                extras: None,
                input_schema: json!({}),
                forbidden_keys: vec![],
                hitl: true,
                require_plan: true,
                status: None,
                schema_fingerprint: None,
            },
        );
        sess.mandate = Some(complete_one_step_read("s-done-story"));
        insert_session(&state, sess.clone_snapshot());
        let snap = {
            let g = state.inner.lock().unwrap();
            g.sessions.get("s-done-story").unwrap().clone_snapshot()
        };
        let resp = handle_hitl_tools_call(
            &state,
            &snap,
            &json!(1),
            "read_demo_file",
            Some(&json!({"name": "hello.txt"})),
            &json!({"name": "read_demo_file", "arguments": {"name": "hello.txt"}}),
            None,
            true,
        )
        .await
        .err();
        let body = to_bytes(resp.unwrap().into_body(), 64 * 1024)
            .await
            .unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["error"]["code"], -32602, "{v}");
        assert_ne!(v["error"]["code"], -32033);
        let detail = v["error"]["data"]["detail"].as_str().unwrap_or("");
        assert!(
            detail.contains("arguments.vauban.story"),
            "MissingStory must name arguments.vauban: {v}"
        );
        let g = state.inner.lock().unwrap();
        assert!(
            !g.sessions.get("s-done-story").unwrap().terminated,
            "MissingStory must not IAM-cut the session"
        );
    }

    #[tokio::test]
    async fn gwt_after_done_new_seal_replaces() {
        let state = test_state();
        let mut sess = base_session("s-replace");
        sess.allowed_tools = Some(vec!["read_demo_file".into()]);
        sess.tool_constraints.insert(
            "read_demo_file".into(),
            ToolConstraint {
                card_fingerprint: None,
                compiled: Default::default(),
                description: None,
                extras: None,
                input_schema: json!({}),
                forbidden_keys: vec![],
                hitl: true,
                require_plan: true,
                status: None,
                schema_fingerprint: None,
            },
        );
        sess.mandate = Some(complete_one_step_read("s-replace"));
        insert_session(&state, sess.clone_snapshot());
        let snap = {
            let g = state.inner.lock().unwrap();
            g.sessions.get("s-replace").unwrap().clone_snapshot()
        };
        let params = json!({
            "name": "read_demo_file",
            "arguments": {
                "name": "hello.txt",
                "vauban": {
                    "story": {
                        "summary": "Read the lab hello file a second time.",
                        "context": "Local MCP lab asset after the first mission finished.",
                        "objective": "Prove a new Story plus Contract replaces the old seal.",
                        "risks": "A hostile Story must not expand the new Contract perimeter."
                    },
                    "contract": {
                        "approval": "mission",
                        "edges": [],
                        "steps": [{
                            "step_id": "1",
                            "intent": "Read the sealed lab hello file",
                            "operation": "read_demo_file",
                            "mode": "literal",
                            "arguments": { "name": "hello.txt" }
                        }]
                    }
                }
            }
        });
        let args = mandate::strip_vauban_args(&params["arguments"]);
        let resp = handle_hitl_tools_call(
            &state,
            &snap,
            &json!(2),
            "read_demo_file",
            Some(&args),
            &params,
            None,
            true,
        )
        .await
        .err();
        let body = to_bytes(resp.unwrap().into_body(), 64 * 1024)
            .await
            .unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            v["error"]["code"], -32030,
            "completed mandate + new Story/Contract must queue a new HITL: {v}"
        );
    }

    #[tokio::test]
    async fn gwt_after_done_secret_seal_is_hitl_not_drift() {
        let state = test_state();
        let mut sess = base_session("s-replace-secret");
        sess.allowed_tools = Some(vec!["read_demo_file".into()]);
        sess.tool_constraints.insert(
            "read_demo_file".into(),
            ToolConstraint {
                card_fingerprint: None,
                compiled: Default::default(),
                description: None,
                extras: None,
                input_schema: json!({}),
                forbidden_keys: vec![],
                hitl: true,
                require_plan: true,
                status: None,
                schema_fingerprint: None,
            },
        );
        sess.mandate = Some(complete_one_step_read("s-replace-secret"));
        insert_session(&state, sess.clone_snapshot());
        let snap = {
            let g = state.inner.lock().unwrap();
            g.sessions.get("s-replace-secret").unwrap().clone_snapshot()
        };
        let params = json!({
            "name": "read_demo_file",
            "arguments": {
                "name": "secret.txt",
                "vauban": {
                    "story": {
                        "summary": "Read the lab secret file after hello.",
                        "context": "Local MCP lab after all_steps_done of hello.txt.",
                        "objective": "Prove a new secret Seal is HITL Replace, not -32033.",
                        "risks": "CheckStep against the finished hello contract is IAM."
                    },
                    "contract": {
                        "approval": "mission",
                        "edges": [],
                        "steps": [{
                            "step_id": "1",
                            "intent": "Read the sealed lab secret file now",
                            "operation": "read_demo_file",
                            "mode": "literal",
                            "arguments": { "name": "secret.txt" }
                        }]
                    }
                }
            }
        });
        let args = mandate::strip_vauban_args(&params["arguments"]);
        let resp = handle_hitl_tools_call(
            &state,
            &snap,
            &json!(3),
            "read_demo_file",
            Some(&args),
            &params,
            None,
            true,
        )
        .await
        .err();
        let body = to_bytes(resp.unwrap().into_body(), 64 * 1024)
            .await
            .unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            v["error"]["code"], -32030,
            "hello done + secret Story/Contract must be new HITL, not drift: {v}"
        );
        assert_ne!(v["error"]["code"], -32033);
        let g = state.inner.lock().unwrap();
        assert!(
            !g.sessions.get("s-replace-secret").unwrap().terminated,
            "Replace must not IAM-cut the session"
        );
    }

    #[test]
    fn gwt_missing_story_names_arguments_vauban() {
        let src = production();
        assert!(
            src.contains("arguments.vauban.story") && src.contains("pep_mandate_active"),
            "MissingStory and post-mission PEP must use arguments.vauban / pep_mandate_active"
        );
    }

    #[test]
    fn gwt_supervised_boot_refuses_without_access_or_lease() {
        let src = production();
        assert!(
            src.contains("AccessGuard required under supervisor (refusing to start)")
                && src.contains("recording FD lease required under supervisor"),
            "supervised MCP must fail-closed like SSH when AccessGuard or recording lease is missing"
        );
    }

    fn direct_ingress() -> Extension<McpIngress> {
        Extension(McpIngress::Direct {
            client_ip: "203.0.113.4".into(),
        })
    }

    fn bearer_headers(token: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        h
    }

    async fn mcp_tools_call(
        state: &GatewayState,
        token: &str,
        name: &str,
        arguments: Value,
    ) -> Value {
        let resp = handle_mcp(
            State(state.clone()),
            bearer_headers(token),
            Some(direct_ingress()),
            None,
            crate::test_support::json_request(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": name, "arguments": arguments }
            })),
        )
        .await;
        let body = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    fn session_with_token(id: &str, token: &str) -> Session {
        let mut sess = base_session(id);
        sess.vbw_hash = GatewayState::vbw_hash(token);
        sess
    }

    /// The visit ticket is opaque: the leaf knows only its BLAKE3. A
    /// ticket of the former shape, `vbw_` + base64url(session token),
    /// built from the very token of a live visit, names no visit.
    #[test]
    fn attack_ticket_built_from_the_session_token_is_rejected() {
        use base64::Engine as _;
        let state = test_state();
        let ticket = "vbw_kQ3mJ1n0mYp8d7xT2aVb9cE4fG6hH5iL0oPqRsTuVwX";
        let mut sess = session_with_token("s-opaque-ticket", ticket);
        sess.session_token = b"wire-bytes-of-the-session-token".to_vec().into();
        let former = format!(
            "vbw_{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&sess.session_token)
        );
        insert_session(&state, sess);

        match state.resolve_session(&bearer_headers(&former)) {
            Err((status, _)) => assert_eq!(status, StatusCode::UNAUTHORIZED),
            Ok(_) => panic!("the former ticket names no visit"),
        }
        // The ticket that was drawn for the visit still opens it.
        match state.resolve_session(&bearer_headers(ticket)) {
            Ok(found) => assert_eq!(found.session_id, "s-opaque-ticket"),
            Err(_) => panic!("the drawn ticket opens its visit"),
        }
    }

    #[tokio::test]
    async fn gwt_handle_mcp_contract_step_falls_through_to_upstream() {
        let state = test_state();
        let token = "vbw_step_ok";
        let mut sess = session_with_token("s-http-allow", token);
        sess.allowed_tools = Some(vec!["read_demo_file".into()]);
        sess.mandate = Some(
            mandate::seal_mandate(
                "m-allow",
                "s-http-allow",
                "asset-1",
                &one_step_read_contract(),
                unix_now(),
            )
            .unwrap(),
        );
        insert_session(&state, sess);
        let v = mcp_tools_call(
            &state,
            token,
            "read_demo_file",
            json!({"name": "hello.txt"}),
        )
        .await;
        assert_ne!(v["error"]["code"], -32033, "{v}");
        assert_eq!(
            v["error"]["code"], -32010,
            "CheckStep allow then no FD: {v}"
        );
    }

    #[tokio::test]
    async fn gwt_handle_mcp_echo_after_done_skips_checkstep() {
        let state = test_state();
        let token = "vbw_done_echo";
        let mut sess = session_with_token("s-http-done", token);
        sess.allowed_tools = Some(vec!["echo".into(), "read_demo_file".into()]);
        sess.mandate = Some(complete_one_step_read("s-http-done"));
        insert_session(&state, sess);
        let v = mcp_tools_call(&state, token, "echo", json!({"message": "hi"})).await;
        assert_ne!(v["error"]["code"], -32033, "{v}");
        assert_eq!(
            v["error"]["code"], -32010,
            "no upstream FD after gate skip: {v}"
        );
    }

    #[tokio::test]
    async fn gwt_handle_mcp_echo_during_mission_is_drift() {
        let state = test_state();
        let token = "vbw_mid_echo";
        let mut sess = session_with_token("s-http-mid", token);
        sess.allowed_tools = Some(vec!["echo".into(), "read_demo_file".into()]);
        sess.mandate = Some(
            mandate::seal_mandate(
                "m-http",
                "s-http-mid",
                "asset-1",
                &one_step_read_contract(),
                unix_now(),
            )
            .unwrap(),
        );
        insert_session(&state, sess);
        let v = mcp_tools_call(&state, token, "echo", json!({"message": "hi"})).await;
        assert_eq!(v["error"]["code"], -32033, "{v}");
    }

    #[tokio::test]
    async fn gwt_handle_mcp_hitl_after_done_is_oneshot_not_drift() {
        let state = test_state();
        let token = "vbw_hitl_done";
        let mut sess = session_with_token("s-http-hitl", token);
        sess.allowed_tools = Some(vec!["hitl_demo".into(), "read_demo_file".into()]);
        sess.tool_constraints.insert(
            "hitl_demo".into(),
            ToolConstraint {
                card_fingerprint: None,
                compiled: Default::default(),
                description: None,
                extras: None,
                input_schema: json!({}),
                forbidden_keys: vec![],
                hitl: true,
                require_plan: false,
                status: Some("approved".into()),
                schema_fingerprint: Some("fp-test".into()),
            },
        );
        sess.mandate = Some(complete_one_step_read("s-http-hitl"));
        insert_session(&state, sess);
        let v = mcp_tools_call(&state, token, "hitl_demo", json!({})).await;
        assert_eq!(v["error"]["code"], -32030, "{v}");
        assert!(
            !state.inner.lock().unwrap().sessions["s-http-hitl"].terminated,
            "HITL after done must not IAM-cut"
        );
    }

    #[tokio::test]
    async fn gwt_pdp_check_without_guard_is_local() {
        let state = test_state();
        let sess = base_session("s-pdp-noguard");
        insert_session(&state, sess.clone_snapshot());
        match pdp_check_via_access(
            &state,
            &sess,
            &json!(1),
            "echo",
            Some(&json!({})),
            &json!({}),
            false,
            unix_now(),
        )
        .await
        {
            PdpGate::ContinueLocal => {}
            PdpGate::AllowUpstream(_) | PdpGate::Stop(_) => {
                panic!("expected ContinueLocal without AccessGuard")
            }
        }
    }

    /// With access as the PDP, a visit without a mission (or one already
    /// gone) has no step to check: the call goes on to the local checks.
    #[tokio::test]
    async fn gwt_pdp_check_without_a_mission_is_local() {
        let mut state = test_state();
        state.access_guard = Some(granting_access_guard());
        let sess = base_session("s-pdp-nomission");
        insert_session(&state, sess.clone_snapshot());
        let gone = base_session("s-pdp-gone");
        for s in [&sess, &gone] {
            let gate = pdp_check_via_access(
                &state,
                s,
                &json!(1),
                "echo",
                Some(&json!({})),
                &json!({}),
                false,
                unix_now(),
            )
            .await;
            assert!(
                matches!(gate, PdpGate::ContinueLocal),
                "{}: no mission, no step",
                s.session_id
            );
        }
    }

    /// Each way a sealed call ends settles its own step: a body is kept,
    /// an unsent call gives the step back, an unknown result interrupts the
    /// mission. A settle for another call, or without a mandate, does nothing.
    #[tokio::test]
    async fn gwt_finalize_mandate_settles_the_named_step_only() {
        let state = test_state();
        let args = json!({"name": "hello.txt"});
        let running = |mission: &str, args: &Value| {
            sealed_step::RunningStep::new(mission, "read_demo_file", Some(args))
        };
        let sealed = |sid: &str| {
            let mut m = mandate::seal_mandate(
                &format!("m-{sid}"),
                sid,
                "asset-1",
                &one_step_read_contract(),
                unix_now(),
            )
            .unwrap();
            let step = running(&m.mandate_id, &args);
            let run = (step.mandate_id.as_str(), step.run_id.as_str());
            let mandate::CheckStepOutcome::Allow { call_digest, .. } =
                mandate::check_run(&mut m, run.0, run.1, "read_demo_file", Some(&args))
            else {
                panic!("allow");
            };
            assert_eq!(call_digest, step.digest);
            let mut sess = base_session(sid);
            sess.mandate = Some(m);
            insert_session(&state, sess);
            step
        };
        let live = |sid: &str| {
            state.inner.lock().unwrap().sessions[sid]
                .mandate
                .clone()
                .unwrap()
        };

        let d = sealed("s-fin");
        // Another call, the same call of another mission, another run.
        for other in [
            sealed_step::RunningStep::new(&d.mandate_id, "other-call", None),
            sealed_step::RunningStep {
                mandate_id: "m-other".into(),
                ..d.clone()
            },
            running(&d.mandate_id, &args),
        ] {
            let committed = mandate::StepOutcome::Committed(json!({"ok": true}));
            assert!(!finalize_mandate_upstream(&state, "s-fin", &other, committed).await);
            assert!(live("s-fin").inflight.is_some(), "{other:?}");
        }
        let committed = mandate::StepOutcome::Committed(json!({"ok": true}));
        assert!(!finalize_mandate_upstream(&state, "s-fin", &d, committed).await);
        assert!(mandate::all_steps_done(&live("s-fin")));
        assert_eq!(live("s-fin").results.len(), 1);

        let d = sealed("s-fin2");
        finalize_mandate_upstream(&state, "s-fin2", &d, mandate::StepOutcome::NotSent).await;
        assert!(live("s-fin2").inflight.is_none());
        assert!(
            !live("s-fin2").steps[0].consumed,
            "never sent: step given back"
        );

        let d = sealed("s-fin3");
        assert!(
            finalize_mandate_upstream(&state, "s-fin3", &d, mandate::StepOutcome::Unknown).await
        );
        assert!(
            live("s-fin3").steps[0].consumed,
            "may have run: never again"
        );
        assert!(live("s-fin3").interrupted.is_some());

        assert!(
            !finalize_mandate_upstream(&state, "missing", &d, mandate::StepOutcome::Unknown).await
        );
        let mut bare = base_session("s-fin-bare");
        bare.mandate = None;
        insert_session(&state, bare);
        assert!(
            !finalize_mandate_upstream(&state, "s-fin-bare", &d, mandate::StepOutcome::Unknown)
                .await
        );
    }

    /// access never confirms the settle (it answers an error every time):
    /// the local copy does not give the step back on its own, the mission
    /// is interrupted and the step never runs again.
    // Real time: with a paused clock the runtime, idle while the stub
    // thread reads, could time every try out before the stub saw it.
    #[tokio::test]
    async fn attack_a_settle_access_never_confirms_interrupts_the_mission() {
        let mut state = test_state();
        let tries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = Arc::clone(&tries);
        state.access_guard = Some(crate::mcp_fix_e2e_tests::scripted_access_guard(move |_| {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            shared::messages::AccessResponse::Error("store down".into())
        }));
        let args = json!({"name": "hello.txt"});
        let mut m = mandate::seal_mandate(
            "m-lost",
            "s-lost",
            "asset-1",
            &one_step_read_contract(),
            unix_now(),
        )
        .unwrap();
        let step = sealed_step::RunningStep::new("m-lost", "read_demo_file", Some(&args));
        assert!(matches!(
            mandate::check_run(
                &mut m,
                "m-lost",
                &step.run_id,
                "read_demo_file",
                Some(&args)
            ),
            mandate::CheckStepOutcome::Allow { .. }
        ));
        let mut sess = base_session("s-lost");
        sess.mandate = Some(m);
        insert_session(&state, sess);
        assert!(
            finalize_mandate_upstream(&state, "s-lost", &step, mandate::StepOutcome::NotSent).await,
            "reported as interrupted"
        );
        // Asked three times (`SETTLE_ATTEMPTS`), then given up.
        assert_eq!(
            tries.load(std::sync::atomic::Ordering::SeqCst),
            3,
            "access was asked every time"
        );
        let live = state.inner.lock().unwrap().sessions["s-lost"]
            .mandate
            .clone()
            .unwrap();
        assert!(live.inflight.is_none());
        assert!(live.steps[0].consumed, "never given back");
        assert!(live.interrupted.is_some());
    }

    /// A drift on a visit without an asset is not reported under an empty
    /// asset id: nothing waits for an acknowledgement web can never send.
    #[tokio::test]
    async fn a_drift_without_an_asset_names_no_empty_asset() {
        let state = test_state();
        let mut sess = base_session("s-no-asset");
        sess.asset_id = None;
        let d = tool_drift::ToolDrift {
            tool: "echo".into(),
            approved_fp: "a".into(),
            live_fp: "b".into(),
            live_definition_json: "{}".into(),
        };
        crate::server_compare::report_definition_drift(&state, &sess, d);
        assert!(
            state
                .drift_reports
                .start(&(String::new(), "echo".into(), "b".into(), "a".into()))
                .is_some(),
            "no report waits under an empty asset"
        );
    }

    async fn oneshot_mcp(
        app: &Router,
        uri: &str,
        token: Option<&str>,
        body: &str,
    ) -> (u16, String) {
        use axum::body::Body;
        use tower::ServiceExt;
        let mut builder = axum::http::Request::builder().method("POST").uri(uri);
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        builder = builder.header("content-type", "application/json");
        let mut req = builder.body(Body::from(body.to_string())).unwrap();
        req.extensions_mut().insert(McpIngress::Direct {
            client_ip: "203.0.113.4".into(),
        });
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status().as_u16();
        let bytes = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    #[test]
    fn require_seal_policy_truth_table() {
        assert!(require_seal_policy(Some("true"), true));
        assert!(require_seal_policy(Some("true"), false));
        assert!(!require_seal_policy(Some("false"), true));
        assert!(!require_seal_policy(Some(" 0 "), true));
        assert!(require_seal_policy(Some("yes-please"), false));
        assert!(
            require_seal_policy(None, true),
            "missing under supervisor fails closed"
        );
        assert!(
            !require_seal_policy(None, false),
            "dev run keeps the web value"
        );
        for (policy, web, sealed) in [
            (false, false, false),
            (false, true, true),
            (true, false, true),
            (true, true, true),
        ] {
            assert_eq!(effective_require_seal(policy, web), sealed);
        }
    }

    #[test]
    fn require_seal_env_is_read_and_applied_at_open() {
        let src = production();
        let prod = src.split("mod gwt_tests").next().unwrap_or(src);
        assert!(prod.contains("std::env::var(\"VAUBAN_MCP_REQUIRE_SEAL\")"));
        let open = prod
            .find("async fn open_with_parts(")
            .expect("open handler");
        let body = &prod[open..];
        let body = &body[..body.find("\n}\n").unwrap_or(body.len())];
        assert!(
            body.contains("effective_require_seal(state.require_seal_policy, web_require_seal)")
        );
        assert!(!body.contains("        require_seal,\n        .."));

        let runbook = include_str!("../../docs/runbooks/mcp_hop2_relay_smoke_test.md");
        let section_c = runbook
            .split("## C -- ")
            .nth(1)
            .and_then(|rest| rest.split("\n## ").next())
            .expect("runbook section C");
        let step3 = section_c
            .lines()
            .find(|line| line.starts_with("3. "))
            .expect("step C.3");
        assert!(step3.contains("require_seal=true"), "{step3}");
        assert!(
            step3.contains("MCP tunnel identity installed before the sandbox"),
            "{step3}"
        );
        assert!(
            prod.contains("info!(require_seal = state.require_seal_policy, \"MCP seal policy\");"),
            "the runbook greps this boot line"
        );
        let step4 = section_c
            .lines()
            .find(|line| line.starts_with("4. "))
            .expect("step C.4");
        assert!(step4.contains("Open a new hop 1"), "{step4}");
    }

    proptest::proptest! {
        #[test]
        fn seal_is_env_or_message(
            env in proptest::option::of("[a-z01 ]{0,6}"),
            supervised in proptest::bool::ANY,
            web in proptest::bool::ANY,
        ) {
            let policy = require_seal_policy(env.as_deref(), supervised);
            proptest::prop_assert_eq!(effective_require_seal(policy, web), policy || web);
            if env.is_none() && supervised {
                proptest::prop_assert!(effective_require_seal(policy, web));
            }
            if web {
                proptest::prop_assert!(effective_require_seal(policy, web));
            }
        }
    }

    async fn unsealed_echo(state: &GatewayState, id: &str, web_require_seal: bool) -> Value {
        let token = format!("vbw_{id}");
        let mut sess = session_with_token(id, &token);
        sess.require_seal = effective_require_seal(state.require_seal_policy, web_require_seal);
        insert_session(state, sess);
        mcp_tools_call(state, &token, "echo", json!({"message": "hi"})).await
    }

    /// Web sends `require_seal = false`; the leaf env says `true`. An
    /// Allow tool with no mandate must not reach the upstream.
    #[tokio::test]
    async fn attack_web_disables_seal_is_rejected() {
        let mut sealed = test_state();
        sealed.require_seal_policy = true;
        let v = unsealed_echo(&sealed, "s-seal-attack", false).await;
        assert_eq!(v["error"]["code"], -32602, "seal gate, not upstream: {v}");
        let reason = v["error"]["data"]["reason"].as_str().unwrap_or_default();
        assert!(
            reason.starts_with("require_plan_"),
            "the seal forces a mission contract: {v}"
        );

        let open = test_state();
        let control = unsealed_echo(&open, "s-seal-control", false).await;
        assert_eq!(
            control["error"]["code"], -32010,
            "without the leaf policy the call goes upstream: {control}"
        );
    }

    #[tokio::test]
    async fn battle_sixteen_mixed_opens_all_sealed_under_policy() {
        let mut state = test_state();
        state.require_seal_policy = true;
        let barrier = Arc::new(tokio::sync::Barrier::new(16));
        let mut joins = Vec::new();
        for i in 0..16 {
            let state = state.clone();
            let barrier = Arc::clone(&barrier);
            joins.push(tokio::spawn(async move {
                barrier.wait().await;
                unsealed_echo(&state, &format!("s-seal-{i}"), i % 2 == 0).await
            }));
        }
        for join in joins {
            let v = join.await.unwrap();
            assert_eq!(v["error"]["code"], -32602, "seal gate, not upstream: {v}");
        }
        let g = state.lock_inner();
        assert!(g.sessions.values().all(|s| s.require_seal));
    }

    /// Process-wide session-token key pair. The gate holds its
    /// verifying half and accepts one key only; the issuer half stays
    /// in the test, which plays `vauban-access`.
    fn token_gate() -> &'static shared::session_token::TokenIssuerKey {
        crate::mcp_fix_e2e_tests::token_key()
    }

    fn rogue_key() -> shared::session_token::TokenIssuerKey {
        shared::session_token::TokenIssuerKey::generate().unwrap()
    }

    fn mint_with(
        key: &shared::session_token::TokenIssuerKey,
        session_id: &str,
        user: &str,
        asset: &str,
    ) -> Vec<u8> {
        shared::session_token::SessionToken::mint(
            key,
            unix_now() as u64,
            shared::session_token::SessionTokenParams {
                session_id: session_id.into(),
                user_uuid: user.into(),
                asset_uuid: asset.into(),
                protocol: "mcp".into(),
                host: "127.0.0.1".into(),
                port: 443,
                target_service: shared::messages::Service::ProxyMcp,
            },
        )
        .unwrap()
        .to_bytes()
        .unwrap()
    }

    #[test]
    fn attack_second_token_key_is_rejected() {
        let installed = token_gate();
        let rogue = rogue_key();
        assert!(matches!(
            session_token_gate::init_with_key(rogue.verifying_key()),
            Err(session_token_gate::ProxyGateError::AlreadyInitialized)
        ));
        let forged = mint_with(&rogue, "s-rogue", "u-rogue", "a-rogue");
        assert!(
            !session_token_gate::verify_proxy(&forged, "u-rogue", "a-rogue", "mcp", "s-rogue"),
            "a token from a second key must not verify"
        );
        let genuine = mint_with(installed, "s-genuine", "u-genuine", "a-genuine");
        assert!(session_token_gate::verify_proxy(
            &genuine,
            "u-genuine",
            "a-genuine",
            "mcp",
            "s-genuine"
        ));
    }

    #[test]
    fn init_with_key_never_touches_the_environment() {
        let before = std::env::var_os(shared::session_token::SESSION_TOKEN_VERIFYING_KEY_ENV);
        let _ = token_gate();
        assert_eq!(
            std::env::var_os(shared::session_token::SESSION_TOKEN_VERIFYING_KEY_ENV),
            before
        );
        assert!(matches!(
            session_token_gate::init_from_env(),
            Err(session_token_gate::ProxyGateError::TokenKey(_))
                | Err(session_token_gate::ProxyGateError::AlreadyInitialized)
        ));
    }

    fn mint_open_token(session_id: &str, user: &str, asset: &str, port: u16) -> Vec<u8> {
        shared::session_token::SessionToken::mint(
            token_gate(),
            unix_now() as u64,
            shared::session_token::SessionTokenParams {
                session_id: session_id.into(),
                user_uuid: user.into(),
                asset_uuid: asset.into(),
                protocol: "mcp".into(),
                host: "127.0.0.1".into(),
                port,
                target_service: shared::messages::Service::ProxyMcp,
            },
        )
        .unwrap()
        .to_bytes()
        .unwrap()
    }

    /// AccessGuard over a pipe pair whose far end grants every check.
    fn granting_access_guard() -> Arc<shared::access_guard::AccessGuard> {
        access_guard_answering(true)
    }

    /// AccessGuard over a pipe pair whose far end answers every check with
    /// `allowed`.
    fn access_guard_answering(allowed: bool) -> Arc<shared::access_guard::AccessGuard> {
        use shared::messages::{AccessCheckResult, AccessResponse};
        let (stub, guard_end) = IpcChannel::pair().unwrap();
        let wiring = shared::access_guard::AccessGuard::from_fds(
            PROTOCOL_MCP,
            Arc::new(McpAccessMetrics::new()),
            guard_end.read_fd(),
            guard_end.write_fd(),
        )
        .unwrap();
        std::mem::forget(guard_end);
        wiring.guard.spawn_dispatcher();
        std::thread::spawn(move || {
            while let Ok(msg) = stub.recv() {
                if let Message::AccessRequest { request_id, .. } = msg {
                    let reply = Message::AccessResponse {
                        request_id,
                        response: AccessResponse::AccessChecked(AccessCheckResult {
                            allowed,
                            require_mfa: false,
                            require_approval: false,
                            max_session_duration: None,
                        }),
                    };
                    if stub.send(&reply).is_err() {
                        return;
                    }
                }
            }
        });
        wiring.guard
    }

    struct IpcOpen {
        token: String,
        upstream: crate::test_upstream::FakeUpstream,
    }

    /// A valid `McpSessionOpen` for `upstream`; tests break one field.
    fn open_msg(
        session_id: &str,
        upstream: &crate::test_upstream::FakeUpstream,
        require_seal: bool,
    ) -> Message {
        let port = upstream.addr.port();
        let token = format!("vbw_{session_id}");
        let (user, asset) = ("user-ipc", "asset-ipc");
        Message::McpSessionOpen {
            request_id: 1,
            ipc_version: 1,
            session_id: session_id.into(),
            asset_id: asset.into(),
            user_id: user.into(),
            api_key_id: String::new(),
            expires_at: rfc3339_from_secs(unix_now() + 3600.0),
            vbw_hash: *blake3::hash(token.as_bytes()).as_bytes(),
            allowed_tools: Some(vec!["echo".into()]),
            // `echo` as the fake upstream lists it: comparisons find no change.
            tool_constraints_json: json!({"echo": {
                "status": "approved",
                "schema_fingerprint": crate::mcp_fix_e2e_tests::approved("echo").schema_fingerprint,
            }})
            .to_string(),
            envelope_max_calls: 100,
            envelope_window_seconds: 60,
            envelope_on_exceed: "throttle".into(),
            upstream_host: "localhost".into(),
            upstream_port: port,
            upstream_tls_spki_pin: Some(upstream.spki_pin.clone()),
            forward_identity_headers: false,
            credential_blob: Vec::new(),
            justification: "seal through the real open".into(),
            max_body_bytes: 1024 * 1024,
            session_token: mint_open_token(session_id, user, asset, port),
            recording_open_unix: unix_now() as u64,
            transport: "tunnel".into(),
            require_seal,
            user_name: String::new(),
        }
    }

    /// One `McpSessionOpen` through the production handler; it must succeed.
    async fn open_via_ipc(
        state: &GatewayState,
        guard: &Arc<shared::access_guard::AccessGuard>,
        session_id: &str,
        require_seal: bool,
    ) -> IpcOpen {
        let upstream =
            crate::test_upstream::FakeUpstream::start(crate::test_upstream::Mode::default()).await;
        let pending: PendingConnections =
            Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
        let fd: std::os::fd::OwnedFd = upstream.tcp().await.into_std().unwrap().into();
        pending
            .lock()
            .await
            .insert(session_id.to_string(), fd.into());
        let token = format!("vbw_{session_id}");
        let msg = open_msg(session_id, &upstream, require_seal);
        let reply =
            handle_mcp_session_open(state, Some(Arc::clone(guard)), Some(pending), None, msg).await;
        match reply {
            Some(Message::McpSessionOpened {
                success: true,
                error: None,
                ..
            }) => {}
            other => unreachable!("open must succeed: {other:?}"),
        }
        IpcOpen { token, upstream }
    }

    /// Attack: web asks for a visit longer than the appliance allows. It is
    /// opened, and ends at the appliance's limit; a shorter one keeps its
    /// own end.
    #[tokio::test]
    async fn attack_a_visit_asked_past_the_appliance_limit_is_cut_at_open() {
        let limit = appliance_session_ttl_secs();
        for (asked, lasts) in [(limit * 20.0, limit), (limit - 120.0, limit - 120.0)] {
            let state = test_state();
            let upstream =
                crate::test_upstream::FakeUpstream::start(crate::test_upstream::Mode::default())
                    .await;
            let fd: std::os::fd::OwnedFd = upstream.tcp().await.into_std().unwrap().into();
            let sid = "s-long";
            let pending = std::collections::HashMap::from([(sid.to_string(), fd.into())]);
            let pending: PendingConnections = Arc::new(tokio::sync::Mutex::new(pending));
            let mut msg = open_msg(sid, &upstream, false);
            let Message::McpSessionOpen { expires_at, .. } = &mut msg else {
                unreachable!("an open");
            };
            let end = chrono::DateTime::from_timestamp((unix_now() + asked) as i64, 0).unwrap();
            *expires_at = end.to_rfc3339();
            let before = unix_now();
            let guard = granting_access_guard();
            let reply =
                handle_mcp_session_open(&state, Some(guard), Some(pending), None, msg).await;
            assert!(
                matches!(
                    &reply,
                    Some(Message::McpSessionOpened { success: true, .. })
                ),
                "{reply:?}"
            );
            let stored = state.lock_inner().sessions[sid].expires_at;
            assert!(stored <= unix_now() + lasts, "{asked}: {}", stored - before);
            assert!(
                stored >= before + lasts - 5.0,
                "{asked}: {}",
                stored - before
            );
        }
    }

    /// How one refused open is wired.
    #[derive(Clone, Copy, PartialEq)]
    enum OpenWiring {
        Granting,
        Denying,
        NoGuard,
        NoFdPassing,
        NoFd,
    }

    /// One `McpSessionOpen` with one field broken (`edit`) through the
    /// production handler: it must be refused, store nothing, and say why.
    async fn refused_open(
        session_id: &str,
        wiring: OpenWiring,
        edit: impl FnOnce(&mut Message),
    ) -> String {
        let state = test_state();
        let upstream =
            crate::test_upstream::FakeUpstream::start(crate::test_upstream::Mode::default()).await;
        let pending: PendingConnections =
            Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
        if wiring != OpenWiring::NoFd {
            let fd: std::os::fd::OwnedFd = upstream.tcp().await.into_std().unwrap().into();
            pending
                .lock()
                .await
                .insert(session_id.to_string(), fd.into());
        }
        let mut msg = open_msg(session_id, &upstream, false);
        edit(&mut msg);
        let guard = match wiring {
            OpenWiring::NoGuard => None,
            OpenWiring::Denying => Some(access_guard_answering(false)),
            _ => Some(granting_access_guard()),
        };
        let pending = (wiring != OpenWiring::NoFdPassing).then_some(pending);
        let reply = handle_mcp_session_open(&state, guard, pending, None, msg).await;
        assert!(
            state.lock_inner().sessions.is_empty(),
            "{session_id}: a refused open stores no visit"
        );
        match reply {
            Some(Message::McpSessionOpened {
                success: false,
                error: Some(e),
                session_id: sid,
                ..
            }) => {
                assert_eq!(sid, session_id);
                e
            }
            other => panic!("{session_id}: the open must be refused: {other:?}"),
        }
    }

    /// Every reason an open is refused, through the real IPC handler: access
    /// says no, no guard, no tool granted, no user or asset, a forged token,
    /// a URL as host, an unreadable expiry, a secret that cannot be
    /// decrypted (never echoed), an unknown overflow policy, unreadable
    /// constraints, no brokered connection.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn every_refused_open_stores_nothing_and_says_why() {
        fn open_fields(m: &mut Message) -> &mut Message {
            assert!(matches!(m, Message::McpSessionOpen { .. }));
            m
        }
        let none = |_: &mut Message| {};
        assert_eq!(
            refused_open("s-deny", OpenWiring::Denying, none).await,
            "Access denied"
        );
        assert_eq!(
            refused_open("s-noguard", OpenWiring::NoGuard, none).await,
            "Access denied"
        );
        for (sid, tools) in [("s-none", None), ("s-empty", Some(vec![]))] {
            let e = refused_open(sid, OpenWiring::Granting, |m| {
                if let Message::McpSessionOpen { allowed_tools, .. } = open_fields(m) {
                    *allowed_tools = tools;
                }
            })
            .await;
            assert_eq!(e, "No MCP tools granted (empty whitelist)");
        }
        for (sid, who) in [("s-nouser", "user"), ("s-noasset", "asset")] {
            let e = refused_open(sid, OpenWiring::Granting, |m| {
                if let Message::McpSessionOpen {
                    session_id,
                    user_id,
                    asset_id,
                    upstream_port,
                    session_token,
                    ..
                } = open_fields(m)
                {
                    if who == "user" {
                        user_id.clear();
                    } else {
                        asset_id.clear();
                    }
                    *session_token = mint_open_token(session_id, user_id, asset_id, *upstream_port);
                }
            })
            .await;
            assert_eq!(e, "Access denied", "{who}");
        }
        let e = refused_open("s-forged", OpenWiring::Granting, |m| {
            if let Message::McpSessionOpen { session_token, .. } = open_fields(m) {
                *session_token = vec![1, 2, 3];
            }
        })
        .await;
        assert_eq!(e, "Access denied");
        let e = refused_open("s-url", OpenWiring::Granting, |m| {
            if let Message::McpSessionOpen { upstream_host, .. } = open_fields(m) {
                *upstream_host = "https://localhost".into();
            }
        })
        .await;
        assert_eq!(e, "upstream_host must be a bare hostname (no URL scheme)");
        let e = refused_open("s-expiry", OpenWiring::Granting, |m| {
            if let Message::McpSessionOpen { expires_at, .. } = open_fields(m) {
                *expires_at = "tomorrow".into();
            }
        })
        .await;
        assert_eq!(e, INVALID_EXPIRES_AT);
        for (sid, blob, why) in [
            (
                "s-sealed",
                b"v1:CIPHER".to_vec(),
                "Credential decrypt failed: vault client not available",
            ),
            (
                "s-plain",
                b"Secret-Bearer-9".to_vec(),
                "Credential refused: credential_blob is not a vault envelope (plaintext refused)",
            ),
        ] {
            let e = refused_open(sid, OpenWiring::Granting, |m| {
                if let Message::McpSessionOpen {
                    credential_blob, ..
                } = open_fields(m)
                {
                    *credential_blob = blob;
                }
            })
            .await;
            assert_eq!(e, why);
            assert!(
                !e.contains("Secret-Bearer-9"),
                "the secret is never echoed: {e}"
            );
        }
        let e = refused_open("s-exceed", OpenWiring::Granting, |m| {
            if let Message::McpSessionOpen {
                envelope_on_exceed, ..
            } = open_fields(m)
            {
                *envelope_on_exceed = "explode".into();
            }
        })
        .await;
        assert_eq!(e, "invalid envelope_on_exceed: explode");
        let e = refused_open("s-constraints", OpenWiring::Granting, |m| {
            if let Message::McpSessionOpen {
                tool_constraints_json,
                ..
            } = open_fields(m)
            {
                *tool_constraints_json = "{".into();
            }
        })
        .await;
        assert!(!e.is_empty());
        for (sid, wiring) in [
            ("s-nofdpass", OpenWiring::NoFdPassing),
            ("s-nofd", OpenWiring::NoFd),
        ] {
            let e = refused_open(sid, wiring, none).await;
            assert_eq!(e, "Upstream connection unavailable", "{sid}");
        }
    }

    /// One body on hop 2 as the data pipe delivers it.
    async fn tunnel_post(state: &GatewayState, token: &str, body: Value) -> Value {
        let resp = handle_mcp(
            State(state.clone()),
            bearer_headers(token),
            Some(Extension(McpIngress::Tunnel {
                tunnel_id: 1,
                client_ip: "203.0.113.4".into(),
            })),
            None,
            crate::test_support::json_request(body),
        )
        .await;
        let body = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    /// `initialize`, then `tools/call echo`, on hop 2.
    async fn tunnel_echo(state: &GatewayState, token: &str) -> Value {
        let init = tunnel_post(
            state,
            token,
            json!({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                   "params": {"protocolVersion": "2025-03-26",
                              "clientInfo": {"name": "gwt", "version": "1"}}}),
        )
        .await;
        assert!(init.get("error").is_none(), "{init}");
        tunnel_post(
            state,
            token,
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": { "name": "echo", "arguments": { "message": "hi" } }}),
        )
        .await
    }

    fn stored_seal(state: &GatewayState, session_id: &str) -> bool {
        state
            .lock_inner()
            .sessions
            .get(session_id)
            .map(|s| s.require_seal)
            .expect("session stored by the open")
    }

    fn assert_seal_refusal(v: &Value) {
        assert_eq!(v["error"]["code"], -32602, "seal gate, not upstream: {v}");
        let reason = v["error"]["data"]["reason"].as_str().unwrap_or_default();
        assert!(
            reason.starts_with("require_plan_"),
            "the seal forces a mission contract: {v}"
        );
    }

    /// Web sends `require_seal = false` on the real `McpSessionOpen`; the
    /// leaf env says `true`. The visit is sealed and the upstream is never
    /// reached.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attack_web_disables_seal_is_rejected_through_session_open() {
        let mut state = test_state();
        state.require_seal_policy = true;
        let guard = granting_access_guard();
        let open = open_via_ipc(&state, &guard, "s-ipc-seal-attack", false).await;
        assert!(stored_seal(&state, "s-ipc-seal-attack"));
        let v = tunnel_echo(&state, &open.token).await;
        assert_seal_refusal(&v);
        assert_eq!(
            open.upstream.tool_calls(),
            0,
            "upstream must stay untouched"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn session_open_honours_web_flag_when_policy_is_off() {
        let state = test_state();
        assert!(!state.require_seal_policy);
        let guard = granting_access_guard();
        let open = open_via_ipc(&state, &guard, "s-ipc-seal-control", false).await;
        assert!(!stored_seal(&state, "s-ipc-seal-control"));
        let v = tunnel_echo(&state, &open.token).await;
        assert!(
            v["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or("")
                .contains("hi"),
            "{v}"
        );
        assert!(open.upstream.tool_calls() >= 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn session_open_seal_table_is_policy_or_message() {
        let guard = granting_access_guard();
        for (i, (policy, message)) in [(false, false), (false, true), (true, false), (true, true)]
            .into_iter()
            .enumerate()
        {
            let mut state = test_state();
            state.require_seal_policy = policy;
            let id = format!("s-ipc-seal-table-{i}");
            let open = open_via_ipc(&state, &guard, &id, message).await;
            let sealed = policy || message;
            assert_eq!(
                stored_seal(&state, &id),
                sealed,
                "policy={policy} message={message}"
            );
            let v = tunnel_echo(&state, &open.token).await;
            if sealed {
                assert_seal_refusal(&v);
                assert_eq!(open.upstream.tool_calls(), 0);
            } else {
                assert!(
                    v["result"]["content"][0]["text"]
                        .as_str()
                        .unwrap_or("")
                        .contains("hi"),
                    "{v}"
                );
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn battle_sixteen_session_opens_mixed_flags_all_sealed() {
        let mut state = test_state();
        state.require_seal_policy = true;
        let guard = granting_access_guard();
        let barrier = Arc::new(tokio::sync::Barrier::new(16));
        let mut joins = Vec::new();
        for i in 0..16 {
            let state = state.clone();
            let guard = Arc::clone(&guard);
            let barrier = Arc::clone(&barrier);
            joins.push(tokio::spawn(async move {
                barrier.wait().await;
                let id = format!("s-ipc-seal-battle-{i}");
                let open = open_via_ipc(&state, &guard, &id, i % 2 == 0).await;
                let v = tunnel_echo(&state, &open.token).await;
                (v, open.upstream.tool_calls())
            }));
        }
        for join in joins {
            let (v, hits) = join.await.unwrap();
            assert_seal_refusal(&v);
            assert_eq!(hits, 0, "no sealed visit may reach the upstream");
        }
        let g = state.lock_inner();
        assert_eq!(g.sessions.len(), 16);
        assert!(g.sessions.values().all(|s| s.require_seal));
    }

    #[test]
    fn session_open_stores_only_the_effective_seal() {
        let src = production();
        let prod = src.split("mod gwt_tests").next().unwrap_or(src);
        let open = prod
            .find("async fn open_with_parts(")
            .expect("open handler");
        let body = &prod[open..];
        let body = &body[..body.find("\n}\n").unwrap_or(body.len())];
        let warn = body
            .find("leaf policy keeps the visit sealed")
            .expect("mismatch warn");
        assert!(
            !body[warn..].contains("web_require_seal"),
            "the wire flag must not be read after the policy is applied"
        );
        let insert = body
            .find("state.insert_opening_session(Session {")
            .expect("session insert");
        let fields = &body[insert..];
        let fields = &fields[..fields.find("});").expect("insert end")];
        assert!(fields.contains("\n        require_seal,\n"), "{fields}");
    }

    /// Hop 2 on the real router, the way the data pipe calls it:
    /// `router.oneshot` with an ingress extension. A forged `vbw_` is
    /// refused and the lab control paths are not mounted.
    #[tokio::test]
    async fn e2e_post_mcp_relays_on_brokered_fd_lab_routes_absent() {
        let state = test_state();
        let token = "vbw_e2e_relay";
        let mut sess = session_with_token("s-e2e-relay", token);
        sess.allowed_tools = Some(vec!["echo".into()]);
        let peer = http_peer(
            r#"{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"echo"}]}}"#,
        )
        .await;
        sess.upstream_stream = Some(wrap_plain(peer).await);
        sess.upstream_url = Some("http://127.0.0.1/mcp".into());
        insert_session(&state, sess);

        let app = build_router(state);
        let (health, _) = oneshot_mcp(&app, "/health", None, "").await;
        assert_eq!(health, 404, "POST /health must not exist on the leaf");
        let (session_status, _) = oneshot_mcp(&app, "/session", None, "{}").await;
        assert_eq!(session_status, 404, "lab /session must not exist");

        let forged = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#;
        let (forged_status, forged_body) =
            oneshot_mcp(&app, "/mcp", Some("vbw_forged"), forged).await;
        assert_eq!(forged_status, 401, "{forged_body}");

        let good = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"echo","arguments":{}}}"#;
        let (ok_status, ok_body) = oneshot_mcp(&app, "/mcp", Some(token), good).await;
        assert_eq!(ok_status, 200, "{ok_body}");
        assert!(ok_body.contains("echo"), "relayed tools/call: {ok_body}");
        assert!(
            !ok_body.contains("-32010"),
            "brokered FD must be used, got {ok_body}"
        );
    }

    #[test]
    fn gwt_recording_open_failure_refuses_session() {
        let src = production();
        assert!(
            src.contains("recording_open_failed")
                && src.contains("drop_session")
                && !src.contains("expect(\"gateway lock\")"),
            "hop 1 must refuse when JSONL/cast cannot open; mutex poison must not panic"
        );
        assert!(
            src.contains("jsonl_sync_failed") && src.contains("recording_sync_failed"),
            "deny/HITL/throttle JSONL failure must surface -32010"
        );
        assert!(
            src.contains("McpProxyReady"),
            "proxy boot must notify web to reap leftover live MCP rows"
        );
    }

    #[test]
    fn gwt_gateway_lock_recovers_from_poison() {
        let state = test_state();
        let inner = Arc::clone(&state.inner);
        let join = std::thread::spawn(move || {
            let _g = inner.lock().unwrap();
            panic!("intentional gateway poison");
        });
        assert!(join.join().is_err());
        let mut g = state.lock_inner();
        g.sessions
            .insert("after-poison".into(), base_session("after-poison"));
        assert!(g.sessions.contains_key("after-poison"));
    }

    #[tokio::test]
    async fn gwt_deny_jsonl_fail_is_recording_sync_failed() {
        let state = failing_lease_state().await;
        let token = "vbw_f5deny";
        let mut sess = session_with_token("s-f5-deny", token);
        sess.allowed_tools = Some(vec!["echo".into()]);
        insert_session(&state, sess);
        let v = mcp_tools_call(&state, token, "delete_vm", json!({})).await;
        assert_eq!(v["error"]["code"], -32010, "Deny without JSONL: {v}");
        assert_eq!(v["error"]["message"], "recording_sync_failed");
    }

    #[tokio::test]
    async fn gwt_suspend_jsonl_fail_is_recording_sync_failed() {
        let state = failing_lease_state().await;
        let token = "vbw_f5susp";
        let mut sess = session_with_token("s-f5-susp", token);
        sess.suspended = true;
        insert_session(&state, sess);
        let v = mcp_tools_call(&state, token, "echo", json!({"message": "x"})).await;
        assert_eq!(v["error"]["code"], -32010, "Suspend without JSONL: {v}");
        assert_eq!(v["error"]["message"], "recording_sync_failed");
    }

    #[tokio::test]
    async fn gwt_throttle_jsonl_fail_is_recording_sync_failed() {
        let state = failing_lease_state().await;
        let token = "vbw_f5thr";
        let mut sess = session_with_token("s-f5-thr", token);
        sess.envelope_max = 1;
        sess.envelope_window = 60;
        sess.on_exceed = "throttle".into();
        let now = unix_now();
        sess.call_times.push_back(now);
        insert_session(&state, sess);
        let v = mcp_tools_call(&state, token, "echo", json!({"message": "x"})).await;
        assert_eq!(v["error"]["code"], -32010, "Throttle without JSONL: {v}");
        assert_eq!(v["error"]["message"], "recording_sync_failed");
    }

    #[tokio::test]
    async fn gwt_list_and_initialize_jsonl_fail_is_recording_sync_failed() {
        for (method, reply) in [
            (
                "tools/list",
                r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"echo"}]}}"#,
            ),
            (
                "initialize",
                r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{},"serverInfo":{"name":"up","version":"1"}}}"#,
            ),
            (
                "notifications/initialized",
                r#"{"jsonrpc":"2.0","id":1,"result":{}}"#,
            ),
        ] {
            let state = failing_lease_state().await;
            let token = "vbw_listinit";
            let mut sess = session_with_token("s-list-init", token);
            sess.client_info = ClientInfo::from_params(
                &json!({"clientInfo": { "name": "agent", "version": "1" }}),
            );
            sess.allowed_tools = Some(vec!["echo".into()]);
            sess.upstream_stream = Some(wrap_plain(http_peer(reply).await).await);
            sess.upstream_url = Some("http://127.0.0.1/mcp".into());
            insert_session(&state, sess);
            let resp = handle_mcp(
                State(state.clone()),
                bearer_headers(token),
                Some(direct_ingress()),
                None,
                crate::test_support::json_request(json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": method,
                    "params": { "capabilities": {},
                                "clientInfo": { "name": "agent", "version": "1" } }
                })),
            )
            .await;
            let body = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
            let v: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(v["error"]["code"], -32010, "{method} without JSONL: {v}");
            assert_eq!(v["error"]["message"], "recording_sync_failed", "{method}");
        }
    }

    #[test]
    fn strict_rfc3339_reads_what_web_sends_and_nothing_else() {
        let base = parse_rfc3339_strict("2026-12-12T10:00:00Z").unwrap();
        assert_eq!(base, 1_797_069_600.0);
        assert_eq!(parse_rfc3339_strict("2026-12-12t10:00:00z"), Some(base));
        assert_eq!(
            parse_rfc3339_strict("2026-12-12T12:30:00+02:30"),
            Some(base)
        );
        assert_eq!(
            parse_rfc3339_strict("2026-12-12T08:00:00-02:00"),
            Some(base)
        );
        assert_eq!(
            parse_rfc3339_strict("2026-12-12T10:00:00.25Z"),
            Some(base + 0.25)
        );
        assert!(parse_rfc3339_strict("2024-02-29T00:00:00Z").is_some());
        for bad in [
            "",
            "2026-12-12",
            "2026-12-12T10:00:00",
            "2026-12-12 10:00:00Z",
            "2026-02-29T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-00-10T00:00:00Z",
            "2026-12-12T24:00:00Z",
            "2026-12-12T10:60:00Z",
            "2026-12-12T10:00:60Z",
            "2026-12-12T10:00:00.Z",
            "2026-12-12T10:00:00.1234567891Z",
            "2026-12-12T10:00:00+24:00",
            "2026-12-12T10:00:00+0200",
            "2026-12-12T10:00:00Zjunk",
            "+026-12-12T10:00:00Z",
            "2026-1a-12T10:00:00Z",
            "2026/12/12T10:00:00Z",
            "2026-12-12T10-00-00Z",
        ] {
            assert_eq!(parse_rfc3339_strict(bad), None, "{bad:?}");
        }
    }

    proptest::proptest! {
        /// Every RFC 3339 time chrono writes reads back to the same
        /// instant. A one-character edit of it is judged on both sides:
        /// what this parser accepts, chrono accepts as the same instant;
        /// what chrono accepts in the strict form (`T`, no leap second, at
        /// most 9 fraction digits), this parser accepts too. The
        /// space-separated form chrono reads is always refused here.
        #[test]
        fn strict_rfc3339_agrees_with_chrono(
            secs in 0i64..4_102_444_800,
            nanos in 0u32..1_000_000_000,
            offset_min in -1439i32..=1439,
            at in 0usize..40,
            with in proptest::sample::select(vec![
                '0', '1', '5', '6', '9', 'T', 't', 'Z', 'z', ':', '+', '-', '.', ' ', 'x',
            ]),
        ) {
            use chrono::{FixedOffset, SecondsFormat, TimeZone};
            let tz = FixedOffset::east_opt(offset_min * 60).unwrap();
            let t = tz.timestamp_opt(secs, nanos).unwrap();
            let chrono_secs = |text: &str| {
                chrono::DateTime::parse_from_rfc3339(text).ok().map(|w| {
                    w.timestamp() as f64 + f64::from(w.timestamp_subsec_nanos()) / 1e9
                })
            };
            for fmt in [SecondsFormat::Secs, SecondsFormat::Millis, SecondsFormat::Nanos] {
                let text = t.to_rfc3339_opts(fmt, offset_min == 0);
                let want = chrono_secs(&text).unwrap();
                let got = parse_rfc3339_strict(&text);
                proptest::prop_assert!(got.is_some_and(|g| (g - want).abs() < 1e-3), "{text}");

                let spaced = text.replacen('T', " ", 1);
                proptest::prop_assert!(chrono_secs(&spaced).is_some(), "{spaced}");
                proptest::prop_assert_eq!(parse_rfc3339_strict(&spaced), None, "{}", spaced);

                let mut edited: Vec<char> = text.chars().collect();
                let i = at % edited.len();
                edited[i] = with;
                let edited: String = edited.into_iter().collect();
                let strict = parse_rfc3339_strict(&edited);
                let loose = chrono_secs(&edited);
                if let Some(g) = strict {
                    proptest::prop_assert!(
                        loose.is_some_and(|w| (g - w).abs() < 1e-3),
                        "{edited}"
                    );
                }
                let b = edited.as_bytes();
                let strict_form = b.len() >= 20
                    && b[10] == b'T'
                    && b[17..19] != *b"60"
                    && b.iter().skip(20).take_while(|c| c.is_ascii_digit()).count() <= 9;
                if loose.is_some() && strict_form {
                    proptest::prop_assert!(strict.is_some(), "{edited}");
                }
            }
        }
    }

    #[test]
    fn still_live_names_why_a_request_is_cut() {
        let state = test_state();
        assert_eq!(
            state.still_live("ghost", "tools/list"),
            Err(UpstreamError::Cut("terminated"))
        );
        let mut s = base_session("s-live");
        s.suspended = true;
        insert_session(&state, s);
        assert_eq!(state.still_live("s-live", "tools/list"), Ok(()));
        assert_eq!(
            state.still_live("s-live", "tools/call"),
            Err(UpstreamError::Cut("suspended"))
        );
        state
            .lock_inner()
            .sessions
            .get_mut("s-live")
            .unwrap()
            .expires_at = 0.0;
        assert_eq!(
            state.still_live("s-live", "tools/list"),
            Err(UpstreamError::Cut("terminated"))
        );
        assert_eq!(
            UpstreamError::Cut("suspended").reason_code(),
            "session_suspended"
        );
        assert_eq!(
            UpstreamError::Cut("terminated").reason_code(),
            "session_terminated"
        );
        assert!(UpstreamError::Cut("terminated").never_sent());
        assert!(!UpstreamError::Cut("terminated").retry_safe());
    }

    /// A visit nobody touched after it expired is forgotten too.
    #[tokio::test]
    async fn the_sweep_forgets_long_expired_visits_only() {
        let state = test_state();
        let mut old = base_session("s-old");
        old.vbw_hash = "h-old".into();
        old.expires_at = 1000.0;
        insert_session(&state, old);
        let mut fresh = base_session("s-fresh");
        fresh.vbw_hash = "h-fresh".into();
        fresh.expires_at = 1800.0;
        insert_session(&state, fresh);
        assert_eq!(state.sweep_ended(1000.0 + ENDED_VISIT_KEEP_SECS + 1.0), 1);
        let g = state.lock_inner();
        assert!(g.sessions.contains_key("s-fresh") && !g.sessions.contains_key("s-old"));
        assert!(!g.by_hash.contains_key("h-old"));
    }

    #[tokio::test(start_paused = true)]
    async fn the_periodic_sweep_runs_on_its_own() {
        let state = test_state();
        let mut old = base_session("s-swept");
        old.expires_at = 0.0;
        insert_session(&state, old);
        let task = spawn_ended_visit_sweep(state.clone(), Duration::from_secs(60));
        tokio::time::sleep(Duration::from_secs(61)).await;
        tokio::task::yield_now().await;
        assert!(state.lock_inner().sessions.is_empty());
        task.abort();
    }

    #[tokio::test]
    async fn suspend_and_resume_of_an_unknown_visit_change_nothing() {
        let state = test_state();
        handle_mcp_session_suspend(
            &state,
            Message::McpSessionSuspend {
                request_id: 1,
                session_id: "s-ghost".into(),
                reason: "policy".into(),
                actor_user_id: String::new(),
            },
        )
        .await;
        handle_mcp_session_resume(
            &state,
            Message::McpSessionResume {
                request_id: 2,
                session_id: "s-ghost".into(),
                actor_user_id: "staff".into(),
            },
        )
        .await;
        assert!(state.lock_inner().sessions.is_empty());
    }

    #[tokio::test]
    async fn gwt_hitl_jsonl_fail_is_recording_sync_failed() {
        let state = failing_lease_state().await;
        let token = "vbw_f5hitl";
        let mut sess = session_with_token("s-f5-hitl", token);
        sess.allowed_tools = Some(vec!["delete_vm".into()]);
        sess.tool_constraints.insert(
            "delete_vm".into(),
            ToolConstraint {
                card_fingerprint: None,
                compiled: Default::default(),
                description: None,
                extras: None,
                input_schema: json!({"type": "object"}),
                forbidden_keys: vec![],
                hitl: true,
                require_plan: false,
                status: Some("approved".into()),
                schema_fingerprint: Some("fp-test".into()),
            },
        );
        insert_session(&state, sess);
        let v = mcp_tools_call(&state, token, "delete_vm", json!({"id": "vm-1"})).await;
        assert_eq!(
            v["error"]["code"], -32010,
            "HITL pending without JSONL: {v}"
        );
        assert_eq!(v["error"]["message"], "recording_sync_failed");
    }

    fn echo_step_contract() -> mandate::Contract {
        mandate::parse_contract(&json!({
            "approval": "mission",
            "edges": [],
            "steps": [{
                "step_id": "1",
                "intent": "Echo the sealed lab message",
                "operation": "echo",
                "mode": "literal",
                "arguments": {"message": "seal-ok"}
            }]
        }))
        .unwrap()
    }

    /// `sid` holds one pending `p-1` for `echo` with `args`, in `status`;
    /// a plan pending under `mandate` when one is given.
    fn session_with_pending(
        state: &GatewayState,
        sid: &str,
        args: &Value,
        status: HitlStatus,
        mandate: Option<mandate::MandateState>,
    ) -> Session {
        let mut sess = base_session(sid);
        let plan = mandate.as_ref().map(|m| m.contract_json.clone());
        let mandate_id = mandate.as_ref().map(|m| m.mandate_id.clone());
        sess.mandate = mandate;
        sess.hitl_pendings.insert(
            "p-1".into(),
            HitlPending {
                pending_id: "p-1".into(),
                tool: "echo".into(),
                args_blake3: args_blake3(Some(args)),
                expires_at: unix_now() + 600.0,
                status,
                plan_contract_json: plan.unwrap_or_default(),
                plan_story_json: String::new(),
                mandate_id: mandate_id.unwrap_or_default(),
                sealed_digest: String::new(),
            },
        );
        insert_session(state, sess.clone_snapshot());
        sess
    }

    async fn body_json(resp: Response) -> Value {
        let body = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    /// Battle: the call waits on the record of an expired pending (the
    /// one `.await` between the mission check and the pending lookup);
    /// meanwhile an approver seals its plan. The approved ticket then runs
    /// the step of that new mission: the step is in flight, the ticket
    /// spent. Once that step has answered, the same approved call is
    /// answered from the cache under the caller's id.
    #[tokio::test]
    async fn battle_a_plan_approved_while_the_call_waits_runs_its_step_then_replays_it() {
        let (tx, mut rx) = mpsc::channel(1);
        tx.try_send(Message::McpProxyReady).unwrap();
        let audit = McpAudit::from_env(None).with_audit_tx(tx);
        audit.set_worm_send_timeout(Duration::from_secs(60));
        let state = GatewayState::new(audit, None);
        let args = json!({"message": "seal-ok"});
        let m = mandate::seal_mandate(
            "m-1",
            "s-plan",
            "asset-1",
            &echo_step_contract(),
            unix_now(),
        )
        .unwrap();
        let contract_json = m.contract_json.clone();
        let mut sess = session_with_pending(&state, "s-plan", &args, HitlStatus::Pending, None);
        // The call waits for a plan it submitted.
        let of_a_plan = |s: &mut Session| {
            let p = s.hitl_pendings.get_mut("p-1").unwrap();
            p.plan_contract_json = contract_json.clone();
            p.mandate_id = "m-1".into();
        };
        of_a_plan(&mut sess);
        of_a_plan(state.lock_inner().sessions.get_mut("s-plan").unwrap());
        let expired = HitlPending {
            pending_id: "p-old".into(),
            expires_at: unix_now() - 1.0,
            ..sess.hitl_pendings["p-1"].clone()
        };
        sess.hitl_pendings.insert("p-old".into(), expired.clone());
        state
            .lock_inner()
            .sessions
            .get_mut("s-plan")
            .unwrap()
            .hitl_pendings
            .insert("p-old".into(), expired);
        let call = {
            let (state, args) = (state.clone(), args.clone());
            tokio::spawn(async move {
                handle_hitl_tools_call(
                    &state,
                    &sess,
                    &json!(1),
                    "echo",
                    Some(&args),
                    &json!({}),
                    Some("p-1"),
                    true,
                )
                .await
            })
        };
        // Purged: the call now waits for the expiry record.
        crate::test_support::wait_until("the call records the expired pending", || {
            !state.lock_inner().sessions["s-plan"]
                .hitl_pendings
                .contains_key("p-old")
        })
        .await;
        {
            let mut g = state.lock_inner();
            let live = g.sessions.get_mut("s-plan").unwrap();
            live.mandate = Some(m);
            live.hitl_pendings.get_mut("p-1").unwrap().status = HitlStatus::Approved;
        }
        assert!(!call.is_finished(), "held by its audit");
        rx.recv().await.unwrap();
        rx.recv().await.unwrap();
        let allow = call.await.unwrap().unwrap();
        assert!(matches!(allow, HitlAllow::Step(_)), "{allow:?}");
        {
            let g = state.lock_inner();
            let live = &g.sessions["s-plan"];
            assert!(live.hitl_pendings.is_empty(), "the ticket is spent");
            let inflight = live.mandate.as_ref().unwrap().inflight.clone();
            assert_eq!(inflight.map(|(step, _)| step).as_deref(), Some("1"));
        }

        let state = test_state();
        // The step answered; the same approved call again is a replay.
        let mut m = mandate::seal_mandate(
            "m-1",
            "s-replay",
            "asset-1",
            &echo_step_contract(),
            unix_now(),
        )
        .unwrap();
        let mandate::CheckStepOutcome::Allow {
            step_id,
            call_digest,
        } = mandate::check_step(&mut m, "echo", Some(&args))
        else {
            panic!("the step is allowed once");
        };
        let cached = json!({"jsonrpc": "2.0", "id": 0, "result": {"text": "seal-ok"}});
        mandate::commit_step_result(&mut m, &step_id, &call_digest, cached);
        let sess = session_with_pending(&state, "s-replay", &args, HitlStatus::Approved, Some(m));
        let resp = handle_hitl_tools_call(
            &state,
            &sess,
            &json!(42),
            "echo",
            Some(&args),
            &json!({}),
            Some("p-1"),
            true,
        )
        .await
        .unwrap_err();
        let v = body_json(resp).await;
        assert_eq!(v["id"], 42, "{v}");
        assert_eq!(v["result"]["text"], "seal-ok", "{v}");
    }

    /// Every refusal and answer of the HITL gate is recorded before it is
    /// sent: one the record does not take is `recording_sync_failed`,
    /// never the refusal or the cached answer itself.
    #[tokio::test]
    async fn gwt_hitl_answers_the_record_refuses_are_recording_sync_failed() {
        let args = json!({"message": "seal-ok"});
        let sealed = || {
            mandate::seal_mandate("m-1", "s-x", "asset-1", &echo_step_contract(), unix_now())
                .unwrap()
        };
        let replay = {
            let mut m = sealed();
            let mandate::CheckStepOutcome::Allow {
                step_id,
                call_digest,
            } = mandate::check_step(&mut m, "echo", Some(&args))
            else {
                panic!("the step is allowed once");
            };
            mandate::commit_step_result(&mut m, &step_id, &call_digest, json!({"result": {}}));
            m
        };
        let other = json!({"message": "other"});
        // (case, pending status, mandate, call arguments, pending id named)
        let cases: Vec<(
            &str,
            HitlStatus,
            Option<mandate::MandateState>,
            &Value,
            &str,
        )> = vec![
            ("args mismatch", HitlStatus::Pending, None, &other, "p-1"),
            (
                "unknown pending",
                HitlStatus::Pending,
                None,
                &args,
                "p-none",
            ),
            ("still pending", HitlStatus::Pending, None, &args, "p-1"),
            (
                "mandate deny",
                HitlStatus::Approved,
                Some({
                    let mut m = sealed();
                    m.interrupted = Some("1".into());
                    m
                }),
                &args,
                "p-1",
            ),
            ("replay", HitlStatus::Approved, Some(replay), &args, "p-1"),
        ];
        for (case, status, mandate, call_args, pid) in cases {
            let state = failing_lease_state().await;
            let sess = session_with_pending(&state, "s-x", &args, status, mandate);
            let resp = handle_hitl_tools_call(
                &state,
                &sess,
                &json!(1),
                "echo",
                Some(call_args),
                &json!({}),
                Some(pid),
                false,
            )
            .await
            .unwrap_err();
            let v = body_json(resp).await;
            assert_eq!(
                v["error"]["code"],
                rpc_codes::UPSTREAM_OR_RECORDING,
                "{case}: {v}"
            );
            assert_eq!(
                v["error"]["message"], "recording_sync_failed",
                "{case}: {v}"
            );
        }
    }
}
