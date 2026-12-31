//! IPC client for communication with vauban-proxy-mcp.
//!
//! `vauban-proxy-mcp` is the MCP Streamable-HTTP L7 proxy
//! (see `docs/specs/vauban-mcp/`). vauban-web is the **control plane**:
//! it computes the authorization envelope once (via vauban-access),
//! mints the SessionToken / `vbw_` bearer, and pushes a frozen copy of
//! the whitelist / constraints / envelope / **vault ciphertext** to the
//! proxy via `McpSessionOpen`. The proxy VaultDecrypts credentials once
//! at open. Every `tools/call` afterwards is decided by the proxy alone
//! (fail-closed, no RPC back to Access).
//!
//! The wire surface is intentionally small: a single open verb
//! (`McpSessionOpen` -> `McpSessionOpened`), an update verb
//! (`McpSessionUpdate`, fire-and-forget, used by the 30 s recheck),
//! and a terminate verb (`McpSessionTerminate`, fire-and-forget, used
//! by session-close / the revocation watchdog). See
//! `shared/src/messages.rs` for the full wire definitions.

use crate::error::AppResult;
use crate::ipc::correlated::{
    CorrelatedIpcCore, CorrelatedIpcError, CorrelatedIpcErrorExt, deliver_or_warn,
};
use crate::ipc::mcp_hitl_queue::{HitlOutcome, HitlQueue, SentDecision};
use crate::ipc::mcp_pipe_writer::{Hooks, PipeWriter, Rank};
use shared::messages::Message;
use std::collections::HashMap;
use std::io;
use std::os::unix::io::RawFd;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::time::Duration;
use tokio::sync::oneshot;
use tracing::{debug, error, warn};

const MCP_OPEN_TIMEOUT: Duration = Duration::from_secs(30);

/// Request to open an MCP session on `vauban-proxy-mcp`.
///
/// Every field here becomes the proxy's frozen, in-memory copy of the
/// authorization decision (contract §2, IPC `McpSessionOpen`). The
/// proxy never re-asks Access for a `tools/call` decision.
#[derive(Clone, Debug)]
pub struct McpSessionOpenRequest {
    pub session_id: String,
    pub asset_id: String,
    pub user_id: String,
    /// UUID of the `api_keys` row that opened the session, or empty when
    /// the open came from Connect UI (human JWT — no API token).
    /// Never a user UUID (M7 / docs/specs/vauban-mcp/05-contrats.md).
    pub api_key_id: String,
    /// RFC3339 timestamp.
    pub expires_at: String,
    /// BLAKE3 (or SHA-256; fixed by the proxy implementation) of the
    /// raw `vbw_` bearer. vauban-web never re-sends the bearer itself.
    pub vbw_hash: [u8; 32],
    /// `None` = every `approved` tool in the catalogue; `Some([])` =
    /// deny-all; `Some([...])` = exactly these tools.
    pub allowed_tools: Option<Vec<String>>,
    /// JSON object mapping tool name -> arg constraints. `"{}"` when
    /// no destructive tool is in scope.
    pub tool_constraints_json: String,
    pub envelope_max_calls: u32,
    pub envelope_window_seconds: u32,
    /// `"throttle"` | `"alert"` | `"suspend"` (09 Phase C; suspend
    /// requires Resume/Terminate recours shipped in the same jalon).
    pub envelope_on_exceed: String,
    pub upstream_host: String,
    pub upstream_port: u16,
    /// SPKI pin `SHA256:<b64>` (RDP fingerprint format). `None`: the
    /// proxy refuses the open (ADR 010).
    pub upstream_tls_spki_pin: Option<String>,
    pub forward_identity_headers: bool,
    /// Vault ciphertext bytes of the upstream credential (e.g. bearer
    /// token). Decrypted by the proxy exactly once, at open.
    pub credential_blob: Vec<u8>,
    pub justification: String,
    pub max_body_bytes: u64,
    /// Signed session token (Ed25519 + ML-DSA-65) issued by
    /// vauban-access, verified by vauban-proxy-mcp BEFORE trusting
    /// the rest of this payload -- same invariant as SSH/RDP/IACS.
    pub session_token: Vec<u8>,
    /// Frozen hop-1 unix seconds for YYYY/MM recording dir.
    pub recording_open_unix: u64,
    /// `direct` or `tunnel`. Frozen for the visit.
    pub transport: String,
    /// When true the leaf refuses a `tools/call` outside a sealed mandate.
    pub require_seal: bool,
    /// Vauban username of `user_id`, told to an upstream whose asset
    /// forwards identity.
    pub user_name: String,
    /// The asset's identity signing seed, vault ciphertext only; empty
    /// when the asset does not forward identity. Sent first, as
    /// `McpSessionSigningKey`.
    pub identity_signing_key: Vec<u8>,
    /// The public key the asset page shows, sent with it: the proxy refuses
    /// a visit whose seed has another.
    pub identity_public_key: String,
}

/// Response from opening an MCP session.
#[derive(Debug, Clone)]
pub struct McpSessionOpened {
    pub request_id: u64,
    pub session_id: String,
    pub success: bool,
    pub error: Option<String>,
}

/// Update pushed on the 30 s Access recheck (contract §3). The proxy
/// REPLACES its copy; it never widens a whitelist unilaterally sent
/// by a (potentially compromised) web -- new tool names absent from
/// the current copy are dropped server-side and audited as
/// `mcp_privilege_escalation_attempt` (rule T1).
#[derive(Clone, Debug)]
pub struct McpSessionUpdateRequest {
    pub session_id: String,
    pub allowed_tools: Option<Vec<String>>,
    pub tool_constraints_json: String,
    pub envelope_max_calls: u32,
    pub envelope_window_seconds: u32,
    pub envelope_on_exceed: String,
    /// Only ever tightens (`Some(t)` with `t <= current`); the proxy
    /// ignores any attempt to extend a session's lifetime here.
    pub expires_at: Option<String>,
}

/// Async client for communicating with vauban-proxy-mcp.
///
/// Transport/correlation is owned by [`CorrelatedIpcCore`] (30 s open
/// timeout, matching SSH/RDP/IACS -- INV-CORR-5).
/// In-memory HITL pending mirrored from proxy notifies (UI/API listing).
#[derive(Debug, Clone)]
pub struct McpHitlPendingEntry {
    pub session_id: String,
    pub pending_id: String,
    pub tool: String,
    pub args_blake3: String,
    pub expires_at: String,
    pub requester_user_id: String,
    pub requester_api_key_id: String,
    pub plan_contract_json: String,
    pub plan_story_json: String,
    pub mandate_id: String,
    pub sealed_digest: String,
    pub arguments_view: String,
}

#[derive(Debug, Clone)]
pub struct McpDiscoverRequest {
    pub session_id: String,
    pub asset_id: String,
    pub user_id: String,
    pub upstream_host: String,
    pub upstream_port: u16,
    pub credential_blob: Vec<u8>,
    pub session_token: Vec<u8>,
    /// `SHA256:<base64>` SPKI pin → HTTPS discover. `None` = lab HTTP.
    pub upstream_tls_spki_pin: Option<String>,
    /// When the asset forwards identity: the administrator's name, the
    /// asset's signing key (vault ciphertext) and the public key its page
    /// shows, sent as `McpDiscoverIdentity`.
    pub identity: Option<(String, Vec<u8>, String)>,
}

#[derive(Debug, Clone)]
pub struct McpDiscovered {
    pub request_id: u64,
    pub session_id: String,
    pub success: bool,
    pub tools_json: Option<String>,
    pub error: Option<String>,
}

pub struct ProxyMcpClient {
    core: CorrelatedIpcCore,
    /// When this link was made: web and the proxy start together, so a
    /// visit opened since is one the proxy at the other end knows.
    linked_at: chrono::DateTime<chrono::Utc>,
    /// The only write on this pipe. The parts of one open or update and the
    /// message that names them are one batch: nothing lands between them.
    writer: PipeWriter,
    pending_open_requests: StdMutex<HashMap<u64, oneshot::Sender<McpSessionOpened>>>,
    pending_discover_requests: StdMutex<HashMap<u64, oneshot::Sender<McpDiscovered>>>,
    hitl: HitlQueue,
    /// Set after AppState is built — applies envelope auto-suspend DB updates.
    runtime: StdMutex<Option<crate::AppState>>,
    /// Hop-2 data pipe. `None` until the supervisor fds are attached.
    data: StdMutex<Option<Arc<crate::ipc::proxy_mcp_data::ProxyMcpDataClient>>>,
}

/// Most bytes waiting for the proxy on this pipe: two of the largest opens
/// (128 parts of constraints).
pub const CONTROL_PIPE_MAX_BYTES: usize = 48 << 20;

/// Constraints too large for one message go first, in `McpSessionCards`
/// parts; the open or update then carries only their marker (count and
/// digest). Small ones are returned as they are.
fn constraint_parts(session_id: &str, json: &str) -> (Vec<Message>, String) {
    use shared::mcp_constraint_parts::{INLINE_BYTES, plan};
    let (parts, inline) = plan(json, INLINE_BYTES);
    let n = u32::try_from(parts.len()).unwrap_or(u32::MAX);
    let cards = parts
        .into_iter()
        .enumerate()
        .map(|(i, chunk)| Message::McpSessionCards {
            session_id: session_id.to_string(),
            part: u32::try_from(i).unwrap_or(u32::MAX),
            parts: n,
            chunk,
        })
        .collect();
    (cards, inline)
}

/// The proxy's answer to one request, within [`MCP_OPEN_TIMEOUT`].
async fn answered<T>(answer: oneshot::Receiver<T>) -> AppResult<T> {
    match tokio::time::timeout(MCP_OPEN_TIMEOUT, answer).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(_)) => Err(CorrelatedIpcError::ChannelDropped.into_app_ipc()),
        Err(_) => Err(CorrelatedIpcError::Timeout.into_app_ipc()),
    }
}

impl ProxyMcpClient {
    /// Create a new MCP proxy client. File descriptors are passed by
    /// the supervisor.
    pub fn new(read_fd: RawFd, write_fd: RawFd) -> io::Result<Arc<Self>> {
        let core = CorrelatedIpcCore::from_fds(read_fd, write_fd)?;
        let hooks = Hooks {
            wanted: Box::new(|_| true),
            // The writer has logged it; whoever waits for an answer times out.
            oversize: Box::new(|_| {}),
        };
        let (writer, started) = PipeWriter::start(
            "mcp-control-writer",
            core.channel_arc(),
            CONTROL_PIPE_MAX_BYTES,
            hooks,
        );
        started?;
        Ok(Arc::new(Self {
            core,
            linked_at: chrono::Utc::now(),
            writer,
            pending_open_requests: StdMutex::new(HashMap::new()),
            pending_discover_requests: StdMutex::new(HashMap::new()),
            hitl: HitlQueue::default(),
            runtime: StdMutex::new(None),
            data: StdMutex::new(None),
        }))
    }

    /// When the link to this proxy was made.
    pub fn linked_at(&self) -> chrono::DateTime<chrono::Utc> {
        self.linked_at
    }

    pub fn set_data(&self, data: Arc<crate::ipc::proxy_mcp_data::ProxyMcpDataClient>) {
        if let Ok(mut g) = self.data.lock() {
            *g = Some(data);
        }
    }

    pub fn data(&self) -> Option<Arc<crate::ipc::proxy_mcp_data::ProxyMcpDataClient>> {
        self.data.lock().ok().and_then(|g| g.clone())
    }

    /// Push a frozen authorization envelope to proxy-mcp for a new
    /// session. Sends `McpSessionOpen`, waits for `McpSessionOpened`,
    /// times out after 30 s.
    /// Bind AppState so proxy→web state notifies can update `proxy_sessions`.
    pub fn set_runtime(&self, state: crate::AppState) {
        if let Ok(mut g) = self.runtime.lock() {
            *g = Some(state);
        }
    }

    pub async fn open_session(
        &self,
        request: McpSessionOpenRequest,
    ) -> AppResult<McpSessionOpened> {
        let request_id = self.core.alloc_id();
        let session_id = request.session_id.clone();

        debug!(
            request_id = request_id,
            session_id = %session_id,
            upstream_host = %request.upstream_host,
            upstream_port = request.upstream_port,
            "Opening MCP session"
        );

        let (tx, answer) = oneshot::channel();
        let _pending =
            CorrelatedIpcCore::insert_pending(&self.pending_open_requests, request_id, tx);
        {
            let (mut batch, tool_constraints_json) =
                constraint_parts(&session_id, &request.tool_constraints_json);
            if !request.identity_signing_key.is_empty() {
                // Same pipe, before the open: the proxy holds it for that open.
                batch.push(Message::McpSessionSigningKey {
                    session_id: session_id.clone(),
                    key_blob: request.identity_signing_key.clone(),
                    public_key: request.identity_public_key.clone(),
                });
            }
            batch.push(Message::McpSessionOpen {
                request_id,
                ipc_version: 1,
                session_id,
                asset_id: request.asset_id,
                user_id: request.user_id,
                api_key_id: request.api_key_id,
                expires_at: request.expires_at,
                vbw_hash: request.vbw_hash,
                allowed_tools: request.allowed_tools,
                tool_constraints_json,
                envelope_max_calls: request.envelope_max_calls,
                envelope_window_seconds: request.envelope_window_seconds,
                envelope_on_exceed: request.envelope_on_exceed,
                upstream_host: request.upstream_host,
                upstream_port: request.upstream_port,
                upstream_tls_spki_pin: request.upstream_tls_spki_pin,
                forward_identity_headers: request.forward_identity_headers,
                credential_blob: request.credential_blob,
                justification: request.justification,
                max_body_bytes: request.max_body_bytes,
                session_token: request.session_token,
                recording_open_unix: request.recording_open_unix,
                transport: request.transport,
                require_seal: request.require_seal,
                user_name: request.user_name,
            });
            self.send(Rank::Ordinary, batch)?;
        }
        answered(answer).await
    }

    /// The only way to this pipe. Never waits: an error means nothing of
    /// `batch` is sent.
    fn send(&self, rank: Rank, batch: Vec<Message>) -> AppResult<()> {
        self.writer
            .push(rank, batch)
            .map_err(|e| CorrelatedIpcError::SendFailed(e.to_string()).into_app_ipc())
    }

    /// Admin TOFU discover (Phase 2.1): proxy runs initialize+tools/list
    /// on a brokered FD. No free reqwest from web.
    pub async fn discover_tools(&self, request: McpDiscoverRequest) -> AppResult<McpDiscovered> {
        let request_id = self.core.alloc_id();
        let session_id = request.session_id.clone();
        debug!(
            request_id = request_id,
            session_id = %session_id,
            host = %request.upstream_host,
            port = request.upstream_port,
            "MCP discover via proxy"
        );
        let (tx, answer) = oneshot::channel();
        let _pending =
            CorrelatedIpcCore::insert_pending(&self.pending_discover_requests, request_id, tx);
        {
            let mut batch = Vec::new();
            if let Some((user_name, key_blob, public_key)) = request.identity {
                // Same pipe, before the discovery: the proxy holds it for it.
                batch.push(Message::McpDiscoverIdentity {
                    session_id: session_id.clone(),
                    user_name,
                    key_blob,
                    public_key,
                });
            }
            batch.push(Message::McpDiscover {
                request_id,
                session_id,
                asset_id: request.asset_id,
                user_id: request.user_id,
                upstream_host: request.upstream_host,
                upstream_port: request.upstream_port,
                credential_blob: request.credential_blob,
                session_token: request.session_token,
                upstream_tls_spki_pin: request.upstream_tls_spki_pin,
            });
            self.send(Rank::Ordinary, batch)?;
        }
        answered(answer).await
    }

    /// Push a tightened envelope on the 30 s Access recheck.
    /// Fire-and-forget: the proxy applies rule T1 (never widen) and
    /// audits any dropped addition on its own.
    pub fn update_session(&self, request: McpSessionUpdateRequest) -> AppResult<()> {
        let (mut batch, tool_constraints_json) =
            constraint_parts(&request.session_id, &request.tool_constraints_json);
        let request_id = self.core.alloc_id();
        batch.push(Message::McpSessionUpdate {
            request_id,
            session_id: request.session_id,
            allowed_tools: request.allowed_tools,
            tool_constraints_json,
            envelope_max_calls: request.envelope_max_calls,
            envelope_window_seconds: request.envelope_window_seconds,
            envelope_on_exceed: request.envelope_on_exceed,
            expires_at: request.expires_at,
        });
        self.send(Rank::Ordinary, batch)
    }

    /// Web wrote the catalogue change of a drift report: the proxy stops
    /// resending it.
    pub fn ack_tool_drift(
        &self,
        asset_id: String,
        tool: String,
        live_fp: String,
        approved_fp: String,
    ) -> AppResult<()> {
        let ack = Message::McpToolDefinitionDriftAck {
            asset_id,
            tool,
            live_fp,
            approved_fp,
        };
        self.send(Rank::Ordinary, vec![ack])
    }

    /// Force-terminate a live MCP session (session close, revocation
    /// watchdog, or Access-down x3). Fire-and-forget: the proxy stops
    /// accepting `tools/call` on this `vbw_` and finalizes recording.
    pub fn terminate_session(&self, session_id: &str, reason: &str) -> AppResult<()> {
        // A cut visit's HITL calls die with it, even if the IPC below is
        // lost: staff must not be able to approve them afterwards.
        self.hitl.forget_visit(session_id);
        let request_id = self.core.alloc_id();
        let msg = Message::McpSessionTerminate {
            request_id,
            session_id: session_id.to_string(),
            reason: reason.to_string(),
        };
        self.send(Rank::Urgent, vec![msg])
    }

    /// Phase C: suspend live MCP session (`tools/call` → `-32031`).
    pub fn suspend_session(
        &self,
        session_id: &str,
        reason: &str,
        actor_user_id: &str,
    ) -> AppResult<()> {
        let request_id = self.core.alloc_id();
        let msg = Message::McpSessionSuspend {
            request_id,
            session_id: session_id.to_string(),
            reason: reason.to_string(),
            actor_user_id: actor_user_id.to_string(),
        };
        self.send(Rank::Urgent, vec![msg])
    }

    /// Phase C: resume from suspended (resets envelope counter).
    pub fn resume_session(&self, session_id: &str, actor_user_id: &str) -> AppResult<()> {
        let request_id = self.core.alloc_id();
        let msg = Message::McpSessionResume {
            request_id,
            session_id: session_id.to_string(),
            actor_user_id: actor_user_id.to_string(),
        };
        self.send(Rank::Ordinary, vec![msg])
    }

    /// Phase C: HITL approve|deny. What the proxy did comes back on the
    /// receiver ([`Self::hitl_outcome`]); an `Err` was not sent, and the
    /// request waits again.
    pub fn hitl_decision(&self, sent: SentDecision) -> AppResult<oneshot::Receiver<HitlOutcome>> {
        let request_id = self.core.alloc_id();
        let pending_id = sent.entry.pending_id.clone();
        let msg = Message::McpHitlDecision {
            request_id,
            session_id: sent.entry.session_id.clone(),
            pending_id: pending_id.clone(),
            decision: sent.decision.clone(),
            actor_user_id: sent.actor_user_id.clone(),
        };
        // Noted before the write: the answer may come before it returns.
        let answer = self.hitl.sending(request_id, sent);
        self.send(Rank::Ordinary, vec![msg])
            .inspect_err(|_| self.hitl.not_sent(&pending_id))?;
        Ok(answer)
    }

    pub fn list_hitl_pendings(&self) -> Vec<McpHitlPendingEntry> {
        self.hitl.list()
    }

    pub fn get_hitl_pending(&self, pending_id: &str) -> Option<McpHitlPendingEntry> {
        self.hitl.get(pending_id)
    }

    /// Takes the pending out of the queue so only one decider can act on
    /// it. Callers that do not forward a decision must `restore_hitl_pending`.
    pub fn claim_hitl_pending(&self, pending_id: &str) -> Option<McpHitlPendingEntry> {
        self.hitl.claim(pending_id)
    }

    pub fn restore_hitl_pending(&self, entry: McpHitlPendingEntry) {
        self.hitl.restore(entry);
    }

    /// The proxy says what became of a request: the queue follows, then
    /// the pages, the audit and the mail.
    fn hitl_outcome(&self, request_id: u64, pending_id: &str, outcome: HitlOutcome) {
        let sent = self.hitl.outcome(request_id, pending_id, &outcome);
        let runtime = self.runtime.lock().ok().and_then(|g| g.clone());
        if let Some(state) = runtime {
            tokio::spawn(async move {
                crate::services::mcp_hitl_outcome::follow(&state, sent, &outcome).await;
            });
        }
    }

    /// Drain incoming messages from the proxy. Run forever in a
    /// dedicated task. Closes the loop on a `ConnectionClosed` IPC
    /// error (proxy-mcp respawn).
    pub async fn process_incoming(&self) -> AppResult<()> {
        self.core
            .process_loop(|msg| async {
                self.handle_message(msg).await;
            })
            .await
            .map_err(|e| e.into_app_ipc())
    }

    async fn handle_message(&self, msg: Message) {
        match msg {
            Message::McpSessionOpened {
                request_id,
                session_id,
                success,
                error,
            } => {
                debug!(
                    request_id = request_id,
                    session_id = %session_id,
                    success = success,
                    "MCP session opened response"
                );
                let response = McpSessionOpened {
                    request_id,
                    session_id,
                    success,
                    error,
                };
                deliver_or_warn(
                    &self.pending_open_requests,
                    request_id,
                    response,
                    "proxy_mcp",
                );
            }
            Message::McpDiscovered {
                request_id,
                session_id,
                success,
                tools_json,
                error,
            } => {
                debug!(
                    request_id = request_id,
                    session_id = %session_id,
                    success = success,
                    "MCP discover response"
                );
                deliver_or_warn(
                    &self.pending_discover_requests,
                    request_id,
                    McpDiscovered {
                        request_id,
                        session_id,
                        success,
                        tools_json,
                        error,
                    },
                    "proxy_mcp",
                );
            }
            Message::McpHitlPendingNotify {
                session_id,
                pending_id,
                tool,
                args_blake3,
                expires_at,
                requester_user_id,
                requester_api_key_id,
                plan_contract_json,
                plan_story_json,
                mandate_id,
                sealed_digest,
                arguments_view,
            } => {
                debug!(
                    session_id = %session_id,
                    pending_id = %pending_id,
                    tool = %tool,
                    "MCP HITL pending notify"
                );
                let has_mission_seal =
                    !plan_story_json.trim().is_empty() || !plan_contract_json.trim().is_empty();
                let requester_for_mail = requester_user_id.clone();
                self.hitl.add(McpHitlPendingEntry {
                    session_id: session_id.clone(),
                    pending_id: pending_id.clone(),
                    tool: tool.clone(),
                    args_blake3,
                    expires_at,
                    requester_user_id,
                    requester_api_key_id,
                    plan_contract_json,
                    plan_story_json,
                    mandate_id,
                    sealed_digest,
                    arguments_view,
                });
                let runtime = self.runtime.lock().ok().and_then(|g| g.clone());
                if let Some(state) = runtime {
                    let sid = session_id;
                    let pid = pending_id;
                    let tool_name = tool;
                    tokio::spawn(async move {
                        // Supervisors only, and no text from the upstream:
                        // the HITL list reloads under the viewer's rights.
                        let _ = state
                            .broadcast
                            .send(
                                &crate::services::broadcast::WsChannel::AdminMcpSupervision,
                                crate::services::broadcast::WsMessage::signal(
                                    "jit-notification",
                                    &serde_json::json!({"type": "mcp_hitl_pending"}),
                                ),
                            )
                            .await;
                        crate::handlers::web::broadcast_mcp_hitl_badge(&state).await;
                        if let Err(e) = crate::services::mcp_mail::queue_hitl_pending(
                            &state,
                            &sid,
                            &pid,
                            &tool_name,
                            &requester_for_mail,
                            has_mission_seal,
                        )
                        .await
                        {
                            error!(
                                session_id = %sid,
                                pending_id = %pid,
                                error = %e,
                                "HITL reviewers NOT mailed: failed to queue mcp.hitl_pending emails"
                            );
                        }
                    });
                }
            }
            Message::McpHitlOutcome {
                request_id,
                session_id,
                pending_id,
                outcome,
                reason,
                still_pending,
            } => {
                debug!(session_id = %session_id, pending_id = %pending_id, outcome = %outcome, reason = %reason, still_pending, "MCP HITL outcome");
                let outcome = HitlOutcome {
                    outcome,
                    reason,
                    still_pending,
                };
                self.hitl_outcome(request_id, &pending_id, outcome);
            }
            Message::McpMandateDriftNotify {
                session_id,
                tool,
                reason,
                mandate_id,
                sealed_digest: _,
                requester_user_id,
            } => {
                debug!(
                    session_id = %session_id,
                    tool = %tool,
                    reason = %reason,
                    "MCP Mission Seal drift notify"
                );
                let runtime = self.runtime.lock().ok().and_then(|g| g.clone());
                if let Some(state) = runtime {
                    tokio::spawn(async move {
                        if let Err(e) = crate::services::mcp_drift::apply_mandate_drift(
                            &state,
                            &session_id,
                            &tool,
                            &reason,
                            &mandate_id,
                            &requester_user_id,
                        )
                        .await
                        {
                            warn!(
                                session_id = %session_id,
                                error = %e,
                                "failed to apply MCP mandate drift"
                            );
                        }
                    });
                } else {
                    warn!(
                        session_id = %session_id,
                        "MCP mandate drift dropped: runtime AppState not bound yet"
                    );
                }
            }
            Message::McpSessionStateNotify {
                session_id,
                status,
                reason,
            } => {
                debug!(
                    session_id = %session_id,
                    status = %status,
                    reason = %reason,
                    "MCP session state notify"
                );
                let runtime = self.runtime.lock().ok().and_then(|g| g.clone());
                if let Some(state) = runtime {
                    let turn = crate::services::mcp_notice_order::Turn::take(&session_id);
                    tokio::spawn(async move {
                        if let Err(e) = crate::services::mcp_control::apply_in_turn(
                            &state,
                            turn,
                            &session_id,
                            &status,
                            &reason,
                        )
                        .await
                        {
                            warn!(
                                session_id = %session_id,
                                status = %status,
                                error = %e,
                                "failed to apply MCP session state notify"
                            );
                        }
                    });
                } else {
                    warn!(
                        session_id = %session_id,
                        "MCP state notify dropped: runtime AppState not bound yet"
                    );
                }
            }
            Message::McpRecordingSealed {
                session_id,
                journal_blake3,
                replay_blake3,
            } => {
                let runtime = self.runtime.lock().ok().and_then(|g| g.clone());
                let Some(state) = runtime else {
                    warn!(session_id = %session_id, "MCP recording digests dropped: web is starting; meta.json gives them");
                    return;
                };
                tokio::spawn(async move {
                    if let Err(e) = crate::services::mcp_evidence::keep_from_proxy(
                        &state,
                        &session_id,
                        &journal_blake3,
                        &replay_blake3,
                    )
                    .await
                    {
                        error!(session_id = %session_id, error = %e, "MCP recording digests not kept; meta.json gives them");
                    }
                });
            }
            Message::McpToolDefinitionDrift {
                session_id,
                asset_id,
                tool,
                approved_fp,
                live_fp,
                live_definition_json,
            } => {
                debug!(
                    session_id = %session_id,
                    asset_id = %asset_id,
                    tool = %tool,
                    "MCP tool definition drift"
                );
                let runtime = self.runtime.lock().ok().and_then(|g| g.clone());
                if let Some(state) = runtime {
                    tokio::spawn(async move {
                        let report = crate::services::mcp_tool_drift::DriftReport {
                            session_id,
                            asset_id,
                            tool,
                            approved_fp,
                            live_fp,
                            live_definition_json,
                        };
                        let (sid, tool) = (report.session_id.clone(), report.tool.clone());
                        let ack = (
                            report.asset_id.clone(),
                            report.tool.clone(),
                            report.live_fp.clone(),
                            report.approved_fp.clone(),
                        );
                        match crate::services::mcp_tool_drift::handle_drift(&state, report).await {
                            // Written (or already there): the proxy stops
                            // resending it.
                            Ok(()) => {
                                if let Some(proxy) = state.proxy_mcp.as_ref()
                                    && let Err(e) = proxy.ack_tool_drift(ack.0, ack.1, ack.2, ack.3)
                                {
                                    warn!(tool = %tool, error = %e, "MCP drift acknowledgement not sent; the proxy resends");
                                }
                            }
                            // Not acknowledged: the proxy resends it later.
                            Err(e) => warn!(
                                session_id = %sid,
                                tool = %tool,
                                error = %e,
                                "failed to apply MCP tool definition drift"
                            ),
                        }
                    });
                } else {
                    warn!(
                        session_id = %session_id,
                        "MCP tool drift dropped: runtime AppState not bound yet"
                    );
                }
            }
            Message::McpServerUnverifiable {
                session_id,
                asset_id,
                detail,
            } => {
                warn!(session_id = %session_id, asset_id = %asset_id, "MCP server cannot be verified");
                let runtime = self.runtime.lock().ok().and_then(|g| g.clone());
                if let Some(state) = runtime {
                    tokio::spawn(async move {
                        match crate::services::mcp_tool_drift::handle_unverifiable(
                            &state,
                            &session_id,
                            &asset_id,
                            &detail,
                        )
                        .await
                        {
                            // Noted for the mail: the proxy stops resending.
                            Ok(()) => {
                                if let Some(proxy) = state.proxy_mcp.as_ref()
                                    && let Err(e) = proxy.ack_tool_drift(
                                        asset_id.clone(),
                                        shared::mcp_tool_fingerprint::SERVER_UNVERIFIABLE_KEY
                                            .to_string(),
                                        String::new(),
                                        String::new(),
                                    )
                                {
                                    warn!(asset_id = %asset_id, error = %e, "unverifiable acknowledgement not sent; the proxy resends");
                                }
                            }
                            // Not acknowledged: the proxy resends it later.
                            Err(e) => {
                                warn!(asset_id = %asset_id, error = %e, "unverifiable MCP server not recorded");
                            }
                        }
                    });
                } else {
                    warn!(asset_id = %asset_id, "MCP unverifiable dropped: runtime AppState not bound yet");
                }
            }
            Message::McpProxyReady => {
                debug!("MCP proxy ready — reaping leftover live MCP rows");
                self.hitl.clear();
                let runtime = self.runtime.lock().ok().and_then(|g| g.clone());
                let since = self.linked_at;
                if let Some(state) = runtime {
                    tokio::spawn(async move {
                        crate::services::mcp_recheck::reap_left_over_visits(&state, since).await;
                    });
                } else {
                    warn!("McpProxyReady dropped: runtime AppState not bound yet");
                }
            }
            other => {
                warn!(?other, "Ignoring unexpected message from proxy-mcp");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mcp_session_opened_clone() {
        let r = McpSessionOpened {
            request_id: 7,
            session_id: "s".to_string(),
            success: true,
            error: None,
        };
        let c = r.clone();
        assert_eq!(c.request_id, 7);
        assert!(c.success);
    }

    fn an_open() -> McpSessionOpenRequest {
        McpSessionOpenRequest {
            session_id: "s".to_string(),
            asset_id: "a".to_string(),
            user_id: "u".to_string(),
            api_key_id: "k".to_string(),
            expires_at: "2026-01-01T00:00:00Z".to_string(),
            vbw_hash: [0u8; 32],
            allowed_tools: Some(vec!["echo".to_string()]),
            tool_constraints_json: "{}".to_string(),
            envelope_max_calls: 120,
            envelope_window_seconds: 60,
            envelope_on_exceed: "throttle".to_string(),
            upstream_host: "127.0.0.1".to_string(),
            upstream_port: 19001,
            upstream_tls_spki_pin: None,
            forward_identity_headers: false,
            credential_blob: vec![],
            justification: "demo".to_string(),
            max_body_bytes: 1_048_576,
            session_token: vec![1, 2, 3],
            recording_open_unix: 1_700_000_000,
            transport: "direct".to_string(),
            require_seal: false,
            user_name: "alice".to_string(),
            identity_signing_key: Vec::new(),
            identity_public_key: String::new(),
        }
    }

    fn an_update(tool_constraints_json: String) -> McpSessionUpdateRequest {
        McpSessionUpdateRequest {
            session_id: "s".into(),
            allowed_tools: None,
            tool_constraints_json,
            envelope_max_calls: 10,
            envelope_window_seconds: 60,
            envelope_on_exceed: "throttle".into(),
            expires_at: None,
        }
    }

    fn a_discovery() -> McpDiscoverRequest {
        McpDiscoverRequest {
            session_id: "d".into(),
            asset_id: "a".into(),
            user_id: "u".into(),
            upstream_host: "127.0.0.1".into(),
            upstream_port: 19001,
            credential_blob: vec![7; 100 * 1024],
            session_token: vec![1],
            upstream_tls_spki_pin: None,
            identity: None,
        }
    }

    fn a_decision() -> SentDecision {
        SentDecision {
            entry: McpHitlPendingEntry {
                session_id: "s".into(),
                pending_id: "p".into(),
                tool: "echo".into(),
                args_blake3: String::new(),
                expires_at: String::new(),
                requester_user_id: String::new(),
                requester_api_key_id: String::new(),
                plan_contract_json: String::new(),
                plan_story_json: String::new(),
                mandate_id: String::new(),
                sealed_digest: String::new(),
                arguments_view: String::new(),
            },
            decision: "approve".into(),
            actor_user_id: "a".into(),
            actor_username: "admin".into(),
        }
    }

    #[test]
    fn test_open_request_clone_roundtrip() {
        let r = an_open();
        let c = r.clone();
        assert_eq!(c.session_id, r.session_id);
        assert_eq!(c.upstream_port, r.upstream_port);
        assert_eq!(c.allowed_tools, r.allowed_tools);
    }

    /// A proxy that never answers, or whose link ends, holds no open for
    /// ever: the visit is told refused, and nobody waits any more.
    #[tokio::test(start_paused = true)]
    async fn attack_a_proxy_that_never_answers_an_open_holds_nobody() {
        let (web_side, peer) = shared::ipc::IpcChannel::pair().unwrap();
        let client = ProxyMcpClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
        std::mem::forget(web_side);
        let begun = tokio::time::Instant::now();
        let late = client.open_session(an_open()).await.unwrap_err();
        assert!(late.to_string().contains("timed out"), "{late}");
        assert_eq!(begun.elapsed().as_secs(), MCP_OPEN_TIMEOUT.as_secs());
        assert!(client.pending_open_requests.lock().unwrap().is_empty());
        let limit = std::time::Instant::now() + Duration::from_secs(20);
        let sent = loop {
            match peer.try_recv() {
                Ok(msg) => break msg,
                Err(e) => assert!(std::time::Instant::now() < limit, "{e}"),
            }
        };
        assert!(matches!(sent, Message::McpSessionOpen { .. }));

        let ended = async {
            while client.pending_open_requests.lock().unwrap().is_empty() {
                tokio::task::yield_now().await;
            }
            client.pending_open_requests.lock().unwrap().clear();
        };
        let (cut, ()) = tokio::join!(client.open_session(an_open()), ended);
        let cut = cut.unwrap_err().to_string();
        assert!(!cut.contains("timed out"), "{cut}");
    }

    /// Attack: a proxy that is stopped while web serves. No verb waits for
    /// it: each returns at once, sent or refused, and the runtime goes on.
    #[tokio::test]
    async fn attack_a_stopped_proxy_holds_no_task_of_web() {
        let (web_side, _peer) = shared::ipc::IpcChannel::pair().unwrap();
        let client = ProxyMcpClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
        std::mem::forget(web_side);
        let big = serde_json::json!({"t": {"description": "x".repeat(2 << 20)}}).to_string();
        let (done, all) = oneshot::channel();
        std::thread::spawn({
            let client = Arc::clone(&client);
            move || {
                let mut refused = 0;
                for _ in 0..60 {
                    refused += usize::from(client.update_session(an_update(big.clone())).is_err());
                }
                let cut = client.terminate_session("s", "cut").is_ok();
                let _ = done.send((refused, cut));
            }
        });
        let (refused, cut) = tokio::time::timeout(Duration::from_secs(30), all)
            .await
            .expect("a verb waits for a proxy that is stopped")
            .unwrap();
        assert!(refused > 0, "what waits is bounded");
        assert!(cut, "a cut still enters");
        assert!(client.writer.held() <= CONTROL_PIPE_MAX_BYTES + 4096);
    }

    /// One way to this pipe, the queue of its writer: a message sent beside
    /// it could land inside another, and could wait for ever.
    #[test]
    fn every_message_to_the_proxy_takes_its_turn() {
        let src = include_str!("proxy_mcp.rs");
        let src = src.split("mod tests {").next().unwrap();
        assert_eq!(src.matches(".push(rank, batch)").count(), 1);
        assert_eq!(src.matches("channel_arc").count(), 1);
        for beside in [
            "send_fire_and_forget",
            ".request(",
            ".channel()",
            "request_with_key",
        ] {
            assert!(!src.contains(beside), "{beside}");
        }
    }

    type Sending = Box<dyn Fn(&ProxyMcpClient) -> AppResult<()> + Send>;

    /// Cuts, pauses, decisions, acks and discoveries leave while opens and
    /// updates larger than the pipe are being written: the proxy reads every
    /// message whole, and not one cut is lost.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn battle_a_terminate_sent_during_a_large_open_is_received_whole() {
        const ROUNDS: usize = 40;
        const PER_ROUND: usize = 8;
        let (web_side, peer) = shared::ipc::IpcChannel::pair().unwrap();
        let client = ProxyMcpClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
        std::mem::forget(web_side);
        let reader = std::thread::spawn(move || {
            let mut seen: HashMap<&'static str, usize> = HashMap::new();
            let mut left = ROUNDS * PER_ROUND;
            let limit = std::time::Instant::now() + Duration::from_secs(60);
            while left > 0 {
                assert!(std::time::Instant::now() < limit, "{left} lost: {seen:?}");
                let kind = match peer.try_recv() {
                    Ok(Message::McpSessionOpen { .. }) => "open",
                    Ok(Message::McpSessionUpdate { .. }) => "update",
                    Ok(Message::McpSessionTerminate { .. }) => "terminate",
                    Ok(Message::McpSessionSuspend { .. }) => "suspend",
                    Ok(Message::McpSessionResume { .. }) => "resume",
                    Ok(Message::McpToolDefinitionDriftAck { .. }) => "ack",
                    Ok(Message::McpDiscover { .. }) => "discover",
                    Ok(Message::McpHitlDecision { .. }) => "decision",
                    Ok(Message::McpSessionCards { .. }) => continue,
                    Err(shared::ipc::IpcError::Io(e))
                        if e.kind() == std::io::ErrorKind::WouldBlock =>
                    {
                        std::thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                    other => panic!("not a whole message: {other:?}"),
                };
                *seen.entry(kind).or_insert(0) += 1;
                left -= 1;
            }
            seen
        });
        let big = serde_json::json!({"t": {"description": "x".repeat(200 * 1024)}}).to_string();
        let mut waiting = Vec::new();
        for _ in 0..ROUNDS {
            let mut open = an_open();
            open.tool_constraints_json = big.clone();
            let c = Arc::clone(&client);
            waiting.push(tokio::spawn(
                async move { drop(c.open_session(open).await) },
            ));
            let c = Arc::clone(&client);
            waiting.push(tokio::spawn(async move {
                drop(c.discover_tools(a_discovery()).await);
            }));
            let sends: [Sending; 6] = [
                Box::new({
                    let big = big.clone();
                    move |c| c.update_session(an_update(big.clone()))
                }),
                Box::new(|c| c.terminate_session("s", "cut")),
                Box::new(|c| c.suspend_session("s", "pause", "a")),
                Box::new(|c| c.resume_session("s", "a")),
                Box::new(|c| c.ack_tool_drift("a".into(), "t".into(), "f".into(), "p".into())),
                Box::new(|c| c.hitl_decision(a_decision()).map(drop)),
            ];
            for send in sends {
                let c = Arc::clone(&client);
                std::thread::spawn(move || send(&c).unwrap());
            }
        }
        let seen = tokio::task::spawn_blocking(move || reader.join().unwrap())
            .await
            .unwrap();
        assert_eq!(seen.len(), PER_ROUND, "{seen:?}");
        assert!(seen.values().all(|n| *n == ROUNDS), "{seen:?}");
        for w in waiting {
            w.abort();
        }
    }

    /// Constraints above one message leave as `McpSessionCards` parts
    /// before the update, which carries only their marker; small ones
    /// travel inside the update.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn large_constraints_leave_in_parts_before_the_update() {
        use shared::ipc::IpcChannel;
        use shared::mcp_constraint_parts::{Assembler, INLINE_BYTES, parse_marker};
        let (web_side, peer) = IpcChannel::pair().unwrap();
        let client = ProxyMcpClient::new(web_side.read_fd(), web_side.write_fd()).unwrap();
        std::mem::forget(web_side);
        // The proxy reads while web writes: a pipe holds less than a part.
        let reader = std::thread::spawn(move || {
            let mut got = Vec::new();
            let mut updates = 0;
            while updates < 2 {
                match peer.try_recv() {
                    Ok(m) => {
                        updates += usize::from(matches!(m, Message::McpSessionUpdate { .. }));
                        got.push(m);
                    }
                    Err(_) => std::thread::sleep(std::time::Duration::from_millis(1)),
                }
            }
            got
        });
        let big =
            serde_json::json!({"echo": {"description": "x".repeat(INLINE_BYTES * 2)}}).to_string();
        for json in [big.clone(), "{}".to_string()] {
            client
                .update_session(McpSessionUpdateRequest {
                    session_id: "s1".into(),
                    allowed_tools: None,
                    tool_constraints_json: json,
                    envelope_max_calls: 10,
                    envelope_window_seconds: 60,
                    envelope_on_exceed: "throttle".into(),
                    expires_at: None,
                })
                .unwrap();
        }
        let got = reader.join().unwrap();
        let mut a = Assembler::default();
        let mut iter = got.into_iter();
        let marker = loop {
            match iter.next().unwrap() {
                Message::McpSessionCards {
                    session_id,
                    part,
                    parts,
                    chunk,
                } => {
                    assert_eq!(session_id, "s1");
                    a.add(part, parts, chunk).unwrap();
                }
                Message::McpSessionUpdate {
                    tool_constraints_json,
                    ..
                } => break tool_constraints_json,
                other => panic!("{other:?}"),
            }
        };
        let (n, digest) = parse_marker(&marker).unwrap();
        assert_eq!(a.finish(n, &digest).unwrap(), big);
        let Some(Message::McpSessionUpdate {
            tool_constraints_json,
            ..
        }) = iter.next()
        else {
            panic!("the small update follows")
        };
        assert_eq!(tool_constraints_json, "{}");
    }

    /// Phase C: Suspend IPC verb is present (recours with Resume).
    #[test]
    fn suspend_resume_ipc_verbs_present() {
        let src = include_str!("proxy_mcp.rs");
        assert!(src.contains("McpSessionSuspend"));
        assert!(src.contains("McpSessionResume"));
        assert!(src.contains("McpHitlDecision"));
    }

    #[test]
    fn pending_notify_broadcasts_sidebar_badge() {
        let src = include_str!("proxy_mcp.rs");
        let start = src
            .find("Message::McpHitlPendingNotify")
            .expect("McpHitlPendingNotify arm must exist");
        let body = &src[start..];
        let end = body
            .find("Message::McpSessionStateNotify")
            .unwrap_or(body.len());
        let arm = &body[..end];
        assert!(
            arm.contains("broadcast_mcp_hitl_badge"),
            "HITL pending notify must push the sidebar badge"
        );
        assert!(
            arm.contains("queue_hitl_pending"),
            "HITL pending notify must queue mcp.hitl_pending"
        );
        // What an operator reads when the reviewers could not be told
        // (the policy did not answer): an error, literally this sentence.
        assert!(
            arm.contains(concat!(
                "error!(\n",
                "                                session_id = %sid,\n",
                "                                pending_id = %pid,\n",
                "                                error = %e,\n",
                "                                \"HITL reviewers NOT mailed: failed to queue mcp.hitl_pending emails\""
            )),
            "a HITL mail that could not be queued is logged as an error"
        );
    }
}
