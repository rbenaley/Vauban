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

//! MCP audit + JSONL session recording (06 — Preuves).
//!
//! - Typed audit events over the supervisor `ProxyMcp -> Audit` pipe.
//!   A client-visible success waits until the event is accepted in the
//!   queue of that pipe. A full, closed, or timed-out queue refuses the
//!   visit; the event stays at the head of a bounded queue and is not
//!   discarded. A process that ends by itself waits for the answers to what
//!   it accepted (`McpAudit::all_told`).
//! - Per-session JSONL under `YYYY/MM/{uuid}/session.mcp.jsonl` (+ `meta.json`),
//!   via supervisor FD lease when wired (fail-closed; no local open escape),
//!   else local lab open when no lease channel.
//! - On terminate: blake3 → `meta.json` + `McpRecordingFinalized` WORM event.

#[cfg(test)]
use crate::mcp_recording::RecordingLeaseReq;
use crate::mcp_recording::{FinalizeStats, McpRecording, RecordingLeaseTx};
use serde_json::{Value, json};
use shared::json_redact::redact_sensitive_json;
use shared::messages::{AuditEventType, Message};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::os::unix::io::RawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Notify, oneshot};
use tracing::{debug, error, info, warn};

/// Longest a full Audit queue may hold one WORM event before the visit is refused.
/// The event stays queued; it is not discarded.
pub const WORM_SEND_TIMEOUT: Duration = Duration::from_secs(5);
/// WORM events waiting for room in the Audit queue. A further event is refused
/// and does not enter.
pub const WORM_OVERFLOW_MAX: usize = 4096;

static WORM_DROPPED_TOTAL: AtomicU64 = AtomicU64::new(0);

/// WORM refusals in this process (heartbeat `ServiceStats`).
///
/// Each count is a visit the caller was told did not record. Accepted
/// events are not included.
pub fn worm_dropped_total() -> u64 {
    WORM_DROPPED_TOTAL.load(Ordering::Relaxed)
}

static JSONL_APPEND_FAILED_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Security events (drift, escalation) that could not be appended to a
/// visit's JSONL (heartbeat `ServiceStats::recording_try_send_full`).
pub fn jsonl_append_failed_total() -> u64 {
    JSONL_APPEND_FAILED_TOTAL.load(Ordering::Relaxed)
}

pub const TOOL_CALL_PHASE_INTENT: &str = "intent";
pub const TOOL_CALL_PHASE_RESULT: &str = "result";

/// `outcome` of a `phase:"result"` tools/call line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolCallOutcome {
    Ok,
    UpstreamError,
    Timeout,
    /// Refused while it waited for the connection: never sent.
    Refused,
    /// The agent left before the answer: the call may have run.
    Unknown,
}

impl ToolCallOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::UpstreamError => "upstream_error",
            Self::Timeout => "timeout",
            Self::Refused => "refused",
            Self::Unknown => "unknown",
        }
    }
}

/// Why a call is refused while vauban-audit writes no event
/// (`data.detail` of `recording_sync_failed`, frozen).
pub const AUDIT_REFUSES_EVENTS: &str = "vauban-audit refuses audit events";

/// Decisions of a refused `tools/call`: its arguments are kept as a digest.
pub const REFUSED_DECISIONS: [&str; 4] = ["deny", "hitl_deny", "suspended", "throttle"];

/// A decision that stops the call: its WORM line is true even when the
/// visit's journal misses it. An allowed or replayed call whose line is lost
/// is refused instead, so the WORM log must not say it was served.
fn is_refusal(decision: &str) -> bool {
    REFUSED_DECISIONS.contains(&decision) || decision == "hitl_pending"
}

/// A refusal the visit's journal could not take (full, sealed, disk error)
/// still goes to the WORM log, saying why the journal misses it.
fn note_missed_line(session_id: &str, e: &std::io::Error, event: &mut Value) {
    JSONL_APPEND_FAILED_TOTAL.fetch_add(1, Ordering::Relaxed);
    error!(session_id, error = %e, "refusal not appended to the visit JSONL");
    event["jsonl_error"] = json!(e.to_string());
}

/// Size and BLAKE3 of the arguments a refused call sent.
pub fn args_digest(args: &Value) -> Value {
    let s = args.to_string();
    json!({
        "bytes": s.len(),
        "blake3": blake3::hash(s.as_bytes()).to_hex().to_string(),
    })
}

/// Largest `details` of a WORM event. The pipe to vauban-audit refuses a
/// message over [`shared::ipc::MAX_MESSAGE_SIZE`]; the rest of the message
/// (ids, type) fits in the margin.
const MAX_WORM_DETAILS_BYTES: usize = shared::ipc::MAX_MESSAGE_SIZE - 8 * 1024;
/// A field over this is recorded in the WORM log by its size and BLAKE3
/// once the event is over [`MAX_WORM_DETAILS_BYTES`].
const MAX_WORM_FIELD_BYTES: usize = 4 * 1024;

/// The `details` text of a WORM event, or `None` when even its digest form
/// cannot be carried. An event over the bound keeps its short fields; each
/// long one becomes `{bytes, blake3, oversized: true}`, the digest being
/// of the redacted value the visit's JSONL holds.
fn worm_details(redacted: Value) -> Option<String> {
    let whole = redacted.to_string();
    if whole.len() <= MAX_WORM_DETAILS_BYTES {
        return Some(whole);
    }
    let Value::Object(mut fields) = redacted else {
        return None;
    };
    for value in fields.values_mut() {
        if value.to_string().len() > MAX_WORM_FIELD_BYTES {
            let mut digest = args_digest(value);
            digest["oversized"] = json!(true);
            *value = digest;
        }
    }
    let short = Value::Object(fields).to_string();
    (short.len() <= MAX_WORM_DETAILS_BYTES).then_some(short)
}

/// Objects/arrays are redacted in place; scalars are replaced by a digest.
fn redact_response(r: &Value) -> Value {
    match r {
        Value::Object(_) | Value::Array(_) => redact_sensitive_json(r),
        other => {
            let s = other.to_string();
            json!({
                "content_type": "application/json",
                "byte_length": s.len(),
                "blake3": blake3::hash(s.as_bytes()).to_hex().to_string(),
            })
        }
    }
}

/// Shared audit + recording hub cloned into axum / IPC tasks.
#[derive(Clone)]
pub struct McpAudit {
    inner: Arc<McpAuditInner>,
}

struct McpAuditInner {
    audit_tx: Option<mpsc::Sender<Message>>,
    recording: McpRecording,
    last_ts: AtomicU64,
    worm: Arc<WormOverflow>,
    coalesced: Arc<RefusalCoalescer>,
    /// The same windows for the visit's JSONL ([`is_coalesced_jsonl_refusal`]).
    jsonl_coalesced: Arc<RefusalCoalescer>,
    clock: Clock,
    /// Recordings being ended and sealed right now.
    sealing: Arc<AtomicU64>,
    /// Web, told the digests of each recording once sealed.
    web: Arc<OnceLock<mpsc::UnboundedSender<Message>>>,
}

/// One recording being sealed: counted until dropped.
struct Sealing(Arc<AtomicU64>);

impl Sealing {
    fn start(count: &Arc<AtomicU64>) -> Self {
        count.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(count))
    }
}

impl Drop for Sealing {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Retryable refused lines of one visit ([`is_retryable_refusal`]: a
/// throttle, a paused visit, a refusal Vauban or the server causes, a
/// poll of a pending call, a replay from the cache) that reach the WORM
/// log in a window. The rest are counted in one coalesced WORM line: an
/// agent retrying in a loop cannot fill the WORM queue every proxy
/// shares. The visit's JSONL keeps as many of its retryable refusals
/// ([`is_coalesced_jsonl_refusal`]) a window, and counts the rest in the
/// same coalesced line: an agent retrying in a loop cannot fill its own
/// recording and end on `recording_limit` (wire, frozen).
pub const THROTTLE_WORM_PER_WINDOW: u32 = 10;
/// The window of [`THROTTLE_WORM_PER_WINDOW`], in seconds.
pub const THROTTLE_WORM_WINDOW_SECS: u32 = 60;
/// `event` of the coalesced line when every line it counts was throttled
/// (wire, frozen).
pub const THROTTLE_COALESCED_EVENT: &str = "mcp_throttle_coalesced";
/// `event` of the coalesced line when it counts other retryable refusals
/// too, with a count per decision and reason (wire, frozen).
pub const REFUSALS_COALESCED_EVENT: &str = "mcp_refusals_coalesced";
/// `event` of the WORM line of a secret the vault did not open for a
/// reason other than its seal: a vault error or a vault that did not
/// answer (wire, frozen).
pub const SECRET_UNOPENED_EVENT: &str = "mcp_secret_unopened";
/// How long a finished visit is remembered, so a refused line racing its
/// end opens no window that nothing would ever close.
const FINISHED_VISIT_KEEP_SECS: f64 = 600.0;

/// Refusals Vauban or the server cause, which an agent is right to
/// retry: access unreachable or without the mission, a step still in
/// flight, a server that changed or cannot be verified, a paused visit,
/// a call whose rules changed while it waited, a request of a tunnel
/// visit sent on the direct door, a request past the visit's share of
/// the relay. Also what a client that does not speak like Vauban sends
/// again and again: a method Vauban does not relay, a request before
/// `initialize`.
pub(crate) const RETRYABLE_DENY_REASONS: [&str; 11] = [
    "pdp_unavailable",
    "step_inflight",
    "server_unverifiable",
    "tool_definition_drift",
    "session_suspended",
    crate::relay_recheck::REFUSED_WHILE_WAITING,
    "tunnel_required",
    crate::relay_busy::RELAY_BUSY,
    "method_not_found",
    "initialize_required",
    crate::mission_memory::MISSION_IN_PROGRESS,
];

/// A line an agent retrying in a loop repeats: a throttle, a paused
/// visit, a refusal listed in [`RETRYABLE_DENY_REASONS`], a poll of a
/// call still waiting for approval (`hitl_pending`) or a done step
/// answered from the cache (`mandate_replay`): the pending and the
/// step's own line already reached the WORM log. Their WORM copies are
/// coalesced; the JSONL coalesces only the refusals among them
/// ([`is_coalesced_jsonl_refusal`]). A policy refusal never is.
pub(crate) fn is_retryable_refusal(decision: &str, reason: &str) -> bool {
    match decision {
        "throttle" | "suspended" | "hitl_pending" | "mandate_replay" => true,
        "deny" | "hitl_deny" => RETRYABLE_DENY_REASONS.contains(&reason),
        _ => false,
    }
}

/// A refused line whose JSONL copy is coalesced: a throttle (the
/// envelope's or `relay_busy`), a paused visit, or a refusal listed in
/// [`RETRYABLE_DENY_REASONS`]. A poll of a pending call and a replay
/// from the cache are no refusal and are always written; a policy
/// refusal is always written in full.
pub(crate) fn is_coalesced_jsonl_refusal(decision: &str, reason: &str) -> bool {
    match decision {
        "throttle" | "suspended" => true,
        "deny" | "hitl_deny" => RETRYABLE_DENY_REASONS.contains(&reason),
        _ => false,
    }
}

/// Lines kept out of the WORM log, by decision and reason.
type Suppressed = BTreeMap<(String, String), u64>;

/// One visit's window of retryable refused WORM lines.
#[derive(Debug, Default, Clone, PartialEq)]
struct RefusalWindow {
    start: f64,
    /// The last line seen: an idle window with nothing counted is swept.
    last: f64,
    sent: u32,
    suppressed: Suppressed,
    /// The visit ended then: its lines go to the WORM log uncounted and
    /// no window is opened for it again.
    finished_at: Option<f64>,
}

/// What becomes of one retryable refused line's WORM copy.
#[derive(Debug, PartialEq, Eq)]
enum CoalescedWorm {
    Send,
    /// Kept out: counted for the window's summary.
    Skip,
    /// A new window: the last one's counts first, then this line.
    SummaryThenSend(Suppressed),
}

#[derive(Default)]
struct CoalescerState {
    windows: HashMap<String, RefusalWindow>,
    last_sweep: f64,
}

#[derive(Default)]
struct RefusalCoalescer {
    state: Mutex<CoalescerState>,
}

impl RefusalCoalescer {
    fn lock(&self) -> std::sync::MutexGuard<'_, CoalescerState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn gate(&self, session_id: &str, decision: &str, reason: &str, now: f64) -> CoalescedWorm {
        let mut st = self.lock();
        st.sweep(now);
        let win = st
            .windows
            .entry(session_id.to_string())
            .or_insert(RefusalWindow {
                start: now,
                ..RefusalWindow::default()
            });
        if win.finished_at.is_some() {
            return CoalescedWorm::Send;
        }
        win.last = now;
        if now - win.start >= f64::from(THROTTLE_WORM_WINDOW_SECS) {
            let suppressed = std::mem::take(&mut win.suppressed);
            win.start = now;
            win.sent = 1;
            return if suppressed.is_empty() {
                CoalescedWorm::Send
            } else {
                CoalescedWorm::SummaryThenSend(suppressed)
            };
        }
        if win.sent < THROTTLE_WORM_PER_WINDOW {
            win.sent += 1;
            CoalescedWorm::Send
        } else {
            *win.suppressed
                .entry((decision.to_string(), reason.to_string()))
                .or_default() += 1;
            CoalescedWorm::Skip
        }
    }

    /// A summary the audit pipe lost: its counts go back to the visit's
    /// window, for the next summary. False when the visit has ended.
    fn restore(&self, session_id: &str, counts: Suppressed) -> bool {
        let mut st = self.lock();
        match st.windows.get_mut(session_id) {
            Some(win) if win.finished_at.is_none() => {
                for (kind, n) in counts {
                    *win.suppressed.entry(kind).or_default() += n;
                }
                true
            }
            _ => false,
        }
    }

    /// The visit ended: what its last window kept out. The visit is
    /// remembered as finished, so a line racing its end opens no window.
    fn take(&self, session_id: &str, now: f64) -> Suppressed {
        let finished = RefusalWindow {
            finished_at: Some(now),
            ..RefusalWindow::default()
        };
        self.lock()
            .windows
            .insert(session_id.to_string(), finished)
            .map(|w| w.suppressed)
            .unwrap_or_default()
    }
}

impl CoalescerState {
    /// Once a window: forget the visits finished long ago, and the idle
    /// windows with nothing counted (a later line opens a fresh one).
    fn sweep(&mut self, now: f64) {
        let window = f64::from(THROTTLE_WORM_WINDOW_SECS);
        if now - self.last_sweep < window {
            return;
        }
        self.last_sweep = now;
        self.windows.retain(|_, w| match w.finished_at {
            Some(at) => now - at < FINISHED_VISIT_KEEP_SECS,
            None => !w.suppressed.is_empty() || now - w.last < 2.0 * window,
        });
    }
}

/// The coalesced line of `counts`: `mcp_throttle_coalesced` when every
/// line was throttled, else `mcp_refusals_coalesced` with a count per
/// decision and reason.
fn coalesced_summary(session_id: &str, counts: &Suppressed) -> (AuditEventType, Value) {
    let total: u64 = counts.values().sum();
    let mut ev = json!({
        "ts": McpAudit::rfc3339_now(),
        "session_id": session_id,
        "suppressed": total,
        "window_seconds": THROTTLE_WORM_WINDOW_SECS,
    });
    if counts.keys().all(|(decision, _)| decision == "throttle") {
        ev["event"] = json!(THROTTLE_COALESCED_EVENT);
        return (AuditEventType::McpToolCallThrottled, ev);
    }
    ev["event"] = json!(REFUSALS_COALESCED_EVENT);
    ev["counts"] = counts
        .iter()
        .map(|((decision, reason), n)| {
            json!({"decision": decision, "reason": reason, "suppressed": n})
        })
        .collect();
    (AuditEventType::McpToolCallDenied, ev)
}

/// A WORM event refused to its caller; `kept` when it still waits in the
/// queue and a later drain may deliver it.
#[derive(Debug)]
struct WormRefused {
    why: &'static str,
    kept: bool,
}

impl From<WormRefused> for std::io::Error {
    fn from(r: WormRefused) -> Self {
        std::io::Error::other(r.why)
    }
}

/// Seconds since the epoch, as the WORM coalescing reads them. Tests
/// freeze or move it; production reads the system clock.
#[derive(Clone, Default)]
pub(crate) struct Clock {
    #[cfg(test)]
    frozen: Arc<Mutex<Option<f64>>>,
}

impl Clock {
    pub(crate) fn now(&self) -> f64 {
        #[cfg(test)]
        if let Some(t) = *self.frozen.lock().unwrap_or_else(|p| p.into_inner()) {
            return t;
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0.0, |d| d.as_secs_f64())
    }

    /// Stop the clock at `at` (tests only).
    #[cfg(test)]
    pub(crate) fn freeze(&self, at: f64) {
        *self.frozen.lock().unwrap() = Some(at);
    }

    /// Move a frozen clock forward (tests only).
    #[cfg(test)]
    pub(crate) fn advance(&self, secs: f64) {
        let mut t = self.frozen.lock().unwrap();
        *t = Some(t.expect("a frozen clock") + secs);
    }
}

/// Events waiting for room on the Audit pipe, kept in emission order.
/// A caller is told only after `send` accepts the event. On timeout or a
/// closed pipe the event is put back at the head and every waiter is refused.
#[derive(Default)]
struct WormOverflow {
    state: Mutex<OverflowState>,
    dropped: AtomicU64,
    send_timeout_ms: AtomicU64,
    /// vauban-audit refused an event (`AuditNack`) and has accepted none
    /// since.
    refusing: AtomicBool,
    /// An event was accepted after a refusal.
    accepting: Notify,
    /// Events, by timestamp, whose answer from vauban-audit is waited for:
    /// `true` once it is written.
    awaited: Mutex<HashMap<u64, oneshot::Sender<bool>>>,
    /// Events written on the pipe and not answered yet, in order.
    unanswered: Mutex<VecDeque<(u64, std::time::Instant)>>,
    /// Events go to a real pipe, which answers them.
    #[cfg(test)]
    piped: AtomicBool,
}

/// Longest time vauban-audit may leave an event unanswered. Past it no call
/// runs: the pipe outlives a stopped vauban-audit (the supervisor keeps both
/// ends for the next one), so nothing else says that nobody reads it.
const AUDIT_ANSWER_WITHIN: Duration = Duration::from_secs(5);

/// Longest wait for vauban-audit's answer to a seal.
const SEAL_ANSWER_WAIT: Duration = Duration::from_secs(2);

/// Longest wait for vauban-audit's answer to a decision or a resume, which
/// is applied only once it is written.
const DECISION_ANSWER_WAIT: Duration = Duration::from_secs(2);

/// Wait before a refused seal is sent again: doubled each time, between
/// these two.
const SEAL_RETRY_FIRST: Duration = Duration::from_secs(1);
const SEAL_RETRY_LAST: Duration = Duration::from_secs(60);

/// The WORM line of a sealed recording, kept until vauban-audit wrote it.
struct SealLine {
    session_id: String,
    user_id: Option<String>,
    details: Value,
}

struct Queued {
    event_type: AuditEventType,
    msg: Message,
    /// `None` once the original caller has already been refused. The event
    /// stays so a later drain can still deliver it.
    ack: Option<oneshot::Sender<Result<(), &'static str>>>,
}

#[derive(Default)]
struct OverflowState {
    queue: VecDeque<Queued>,
    running: bool,
}

impl WormOverflow {
    fn new() -> Arc<Self> {
        let w = Self::default();
        w.send_timeout_ms
            .store(WORM_SEND_TIMEOUT.as_millis() as u64, Ordering::Relaxed);
        Arc::new(w)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, OverflowState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn lock_awaited(&self) -> std::sync::MutexGuard<'_, HashMap<u64, oneshot::Sender<bool>>> {
        self.awaited.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Ask to be told when vauban-audit answers the event `timestamp`.
    fn await_answer(&self, timestamp: u64) -> oneshot::Receiver<bool> {
        let (tx, rx) = oneshot::channel();
        self.lock_awaited().insert(timestamp, tx);
        rx
    }

    /// vauban-audit wrote the event, or it is lost.
    fn answered(&self, timestamp: u64, written: bool) {
        if let Some(waiting) = self.lock_awaited().remove(&timestamp) {
            let _ = waiting.send(written);
        }
    }

    /// A test sink reads the events and has no pipe to answer on: it writes
    /// every one, unless the test says that vauban-audit refuses them.
    #[cfg(test)]
    fn answer_without_a_pipe(&self, timestamp: u64) {
        if !self.piped.load(Ordering::SeqCst) {
            self.answered(timestamp, !self.refusing.load(Ordering::SeqCst));
        }
    }

    /// No answer comes any more: who waits for one is told so.
    fn no_more_answers(&self) {
        self.lock_awaited().clear();
    }

    /// A caller was told the event is not recorded. The event itself stays queued.
    fn note_refused(&self, event_type: AuditEventType, why: &'static str) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
        let total = WORM_DROPPED_TOTAL.fetch_add(1, Ordering::Relaxed) + 1;
        error!(?event_type, why, total, "MCP audit event refused");
    }

    /// vauban-audit did not write an event it was sent: the event is lost,
    /// and no call runs until it writes one again ([`Self::confirmed`]).
    fn note_nack(&self, timestamp: u64, why: &str) {
        self.refusing.store(true, Ordering::SeqCst);
        self.dropped.fetch_add(1, Ordering::Relaxed);
        let total = WORM_DROPPED_TOTAL.fetch_add(1, Ordering::Relaxed) + 1;
        error!(timestamp, error = %why, total, "vauban-audit refused an MCP audit event: calls wait for one it accepts");
    }

    fn note_ack(&self) {
        if self.refusing.swap(false, Ordering::SeqCst) {
            info!("vauban-audit accepts MCP audit events again");
        }
        self.accepting.notify_waiters();
    }

    fn lock_unanswered(&self) -> std::sync::MutexGuard<'_, VecDeque<(u64, std::time::Instant)>> {
        self.unanswered.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The event `timestamp` goes on the pipe.
    fn on_the_pipe(&self, timestamp: u64) {
        self.lock_unanswered()
            .push_back((timestamp, std::time::Instant::now()));
    }

    /// vauban-audit answers in order: the events before `timestamp` still
    /// without an answer went with a vauban-audit that stopped.
    fn off_the_pipe(&self, timestamp: u64) {
        let mut lost = {
            let mut q = self.lock_unanswered();
            match q.iter().position(|(t, _)| *t == timestamp) {
                Some(at) => q.drain(..=at).collect::<Vec<_>>(),
                None => return,
            }
        };
        lost.pop();
        for (timestamp, _) in lost {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            let total = WORM_DROPPED_TOTAL.fetch_add(1, Ordering::Relaxed) + 1;
            error!(
                timestamp,
                total, "vauban-audit stopped without answering an MCP audit event"
            );
            self.answered(timestamp, false);
        }
    }

    /// Nothing waits for `tx`, in it, or for an answer.
    fn is_all_told(&self, tx: &mpsc::Sender<Message>) -> bool {
        self.lock().queue.is_empty()
            && tx.capacity() == tx.max_capacity()
            && self.lock_unanswered().is_empty()
    }

    /// vauban-audit has left an event unanswered for too long.
    fn is_mute(&self) -> bool {
        self.lock_unanswered()
            .front()
            .is_some_and(|(_, since)| since.elapsed() > AUDIT_ANSWER_WITHIN)
    }

    /// `true` unless vauban-audit is refusing events, or answers none. Then the event just
    /// sent is its chance to answer: waits for an accepted one, for at
    /// most the time an event may wait for room.
    async fn confirmed(&self) -> bool {
        let wait = Duration::from_millis(self.send_timeout_ms.load(Ordering::Relaxed));
        tokio::time::timeout(wait, async {
            loop {
                let accepted = self.accepting.notified();
                tokio::pin!(accepted);
                accepted.as_mut().enable();
                if !self.refusing.load(Ordering::SeqCst) && !self.is_mute() {
                    return;
                }
                accepted.await;
            }
        })
        .await
        .is_ok()
    }

    /// Keep an event the closed channel refused. True when it is queued.
    fn park_locked(
        &self,
        st: &mut OverflowState,
        event_type: AuditEventType,
        msg: Message,
    ) -> bool {
        if st.queue.len() >= WORM_OVERFLOW_MAX {
            self.note_refused(event_type, "overflow full");
            return false;
        }
        st.queue.push_back(Queued {
            event_type,
            msg,
            ack: None,
        });
        self.note_refused(event_type, "audit channel closed");
        true
    }

    fn fail_waiters(&self, st: &mut OverflowState, why: &'static str) {
        for queued in &mut st.queue {
            if let Some(ack) = queued.ack.take() {
                let event_type = queued.event_type;
                let _ = ack.send(Err(why));
                self.note_refused(event_type, why);
            }
        }
    }

    async fn accept(
        self: &Arc<Self>,
        tx: &mpsc::Sender<Message>,
        event_type: AuditEventType,
        mut msg: Message,
    ) -> Result<(), WormRefused> {
        let (ack_rx, start_drain) = {
            let mut st = self.lock();
            if st.queue.is_empty() && !st.running {
                match tx.try_send(msg) {
                    Ok(()) => return Ok(()),
                    Err(TrySendError::Closed(returned)) => {
                        let kept = self.park_locked(&mut st, event_type, returned);
                        return Err(WormRefused {
                            why: "audit channel closed",
                            kept,
                        });
                    }
                    Err(TrySendError::Full(returned)) => msg = returned,
                }
            }
            if st.queue.len() >= WORM_OVERFLOW_MAX {
                drop(st);
                self.note_refused(event_type, "overflow full");
                return Err(WormRefused {
                    why: "overflow full",
                    kept: false,
                });
            }
            let (ack_tx, ack_rx) = oneshot::channel();
            st.queue.push_back(Queued {
                event_type,
                msg,
                ack: Some(ack_tx),
            });
            if st.running {
                (ack_rx, false)
            } else if tokio::runtime::Handle::try_current().is_err() {
                self.fail_waiters(&mut st, "no runtime to wait for room");
                return Err(WormRefused {
                    why: "no runtime to wait for room",
                    kept: true,
                });
            } else {
                st.running = true;
                (ack_rx, true)
            }
        };
        if start_drain {
            let this = Arc::clone(self);
            let tx = tx.clone();
            tokio::spawn(async move { this.drain(tx).await });
        }
        // A waiter is refused only with its event put back in the queue.
        match ack_rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(why)) => Err(WormRefused { why, kept: true }),
            Err(_closed) => Err(WormRefused {
                why: "audit drain dropped the waiter",
                kept: false,
            }),
        }
    }

    async fn drain(self: &Arc<Self>, tx: mpsc::Sender<Message>) {
        let wait = Duration::from_millis(self.send_timeout_ms.load(Ordering::Relaxed));
        loop {
            {
                let mut st = self.lock();
                if st.queue.is_empty() {
                    st.running = false;
                    return;
                }
            }
            // An event leaves the queue once there is room for it.
            match tokio::time::timeout(wait, tx.reserve()).await {
                Ok(Ok(permit)) => {
                    let Some(queued) = self.lock().queue.pop_front() else {
                        continue;
                    };
                    permit.send(queued.msg);
                    if let Some(ack) = queued.ack {
                        let _ = ack.send(Ok(()));
                    }
                }
                Ok(Err(_closed)) => {
                    let mut st = self.lock();
                    self.fail_waiters(&mut st, "audit channel closed");
                    st.running = false;
                    return;
                }
                Err(_elapsed) => {
                    // Their callers are refused; the events still leave, in
                    // order, once there is room: nothing else may come after
                    // them to push them out.
                    let mut st = self.lock();
                    self.fail_waiters(&mut st, "timed out waiting for room");
                }
            }
        }
    }

    #[cfg(test)]
    fn queued_len(&self) -> usize {
        self.lock().queue.len()
    }
}

/// How long a process that ends by itself waits for vauban-audit.
pub(crate) const LAST_WORDS: Duration = Duration::from_secs(2);

impl McpAudit {
    pub fn from_env(lease_tx: Option<RecordingLeaseTx>) -> Self {
        Self::with_recording(McpRecording::from_env(lease_tx))
    }

    /// Wait until vauban-audit has answered every event this process
    /// accepted, `within` at most. `false`: some may be lost with it.
    pub(crate) async fn all_told(&self, within: Duration) -> bool {
        let Some(tx) = &self.inner.audit_tx else {
            return true;
        };
        let told = async {
            // Twice: an event is in neither place while the writer takes it.
            let mut looks = 0;
            while looks < 2 {
                looks = if self.inner.worm.is_all_told(tx) {
                    looks + 1
                } else {
                    0
                };
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(within, told).await.is_ok()
    }

    /// Hub over an explicit recording root, without the environment.
    #[cfg(test)]
    pub(crate) fn with_recording_dir(dir: std::path::PathBuf) -> Self {
        Self::with_recording(McpRecording::with_storage(dir, None))
    }

    /// As when vauban-audit refuses events: they leave, none is accepted.
    #[cfg(test)]
    pub(crate) fn refuse_events(&self) {
        let worm = &self.inner.worm;
        worm.send_timeout_ms.store(50, Ordering::Relaxed);
        worm.refusing.store(true, Ordering::SeqCst);
    }

    /// Test helper: inject a recording hub (failing FD lease, temp dir, …).
    /// Also how `from_env` builds the production hub.
    pub(crate) fn with_recording(recording: McpRecording) -> Self {
        Self {
            inner: Arc::new(McpAuditInner {
                audit_tx: None,
                recording,
                last_ts: AtomicU64::new(0),
                worm: WormOverflow::new(),
                coalesced: Arc::default(),
                jsonl_coalesced: Arc::default(),
                clock: Clock::default(),
                sealing: Arc::default(),
                web: Arc::default(),
            }),
        }
    }

    /// Test sink: a background thread accepts every audit message.
    /// Success-path tests need a reader or `emit_worm` refuses the visit.
    #[cfg(test)]
    pub(crate) fn attach_blackhole(self) -> Self {
        let (tx, mut rx) = mpsc::channel(256);
        std::thread::Builder::new()
            .name("mcp-audit-blackhole".into())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("audit blackhole runtime");
                rt.block_on(async move { while rx.recv().await.is_some() {} });
            })
            .expect("audit blackhole thread");
        self.with_audit_tx(tx)
    }

    /// Attach the Audit IPC writer. Replaces a hub that had no channel.
    pub fn with_audit_tx(self, tx: mpsc::Sender<Message>) -> Self {
        Self {
            inner: Arc::new(McpAuditInner {
                audit_tx: Some(tx),
                recording: self.inner.recording.clone(),
                last_ts: AtomicU64::new(self.inner.last_ts.load(Ordering::SeqCst)),
                worm: Arc::clone(&self.inner.worm),
                coalesced: Arc::clone(&self.inner.coalesced),
                jsonl_coalesced: Arc::clone(&self.inner.jsonl_coalesced),
                clock: self.inner.clock.clone(),
                sealing: Arc::clone(&self.inner.sealing),
                web: Arc::clone(&self.inner.web),
            }),
        }
    }

    /// Tell web the digests of every recording sealed from now on.
    pub fn tell_web(&self, tx: mpsc::UnboundedSender<Message>) {
        let _ = self.inner.web.set(tx);
    }

    /// The visit's recording reached its cap.
    pub fn recording_full(&self, session_id: &str) -> bool {
        self.inner.recording.is_full(session_id)
    }

    #[cfg(test)]
    pub(crate) fn worm_dropped(&self) -> u64 {
        self.inner.worm.dropped.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn set_worm_send_timeout(&self, d: Duration) {
        self.inner
            .worm
            .send_timeout_ms
            .store(d.as_millis() as u64, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub fn recording(&self) -> &McpRecording {
        &self.inner.recording
    }

    pub fn recording_dir(&self) -> &Path {
        self.inner.recording.storage_base()
    }

    fn next_timestamp(&self) -> u64 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        // The atomic gives back the value before: this line's own time is the
        // one it wrote.
        let last = &self.inner.last_ts;
        let next = |prev: u64| now.max(prev + 1);
        let prev = last.try_update(Ordering::SeqCst, Ordering::SeqCst, |prev| Some(next(prev)));
        next(prev.unwrap_or_else(|same| same))
    }

    /// The clock the WORM coalescing reads.
    #[cfg(test)]
    pub(crate) fn clock(&self) -> &Clock {
        &self.inner.clock
    }

    /// The WORM copy of a line, unless it is a retryable refusal
    /// ([`is_retryable_refusal`]) past the visit's share of the window
    /// ([`THROTTLE_WORM_PER_WINDOW`]); the first such line of a new window
    /// brings the last one's counts. Counts the audit pipe lost go back to
    /// the window. The line itself is already in the visit's JSONL.
    async fn emit_worm_coalesced(
        &self,
        event_type: AuditEventType,
        user_id: Option<String>,
        session_id: &str,
        decision: &str,
        reason: &str,
        details: Value,
    ) -> std::io::Result<()> {
        if is_retryable_refusal(decision, reason) {
            let now = self.inner.clock.now();
            match self.inner.coalesced.gate(session_id, decision, reason, now) {
                CoalescedWorm::Skip => return Ok(()),
                CoalescedWorm::SummaryThenSend(counts) => {
                    if let Err(refused) = self
                        .emit_coalesced_summary(session_id, user_id.clone(), &counts)
                        .await
                    {
                        // This line did not leave either: it is counted.
                        let mut owed = if refused.kept {
                            Suppressed::new()
                        } else {
                            counts
                        };
                        let own = (decision.to_string(), reason.to_string());
                        *owed.entry(own).or_default() += 1;
                        self.give_back(session_id, owed);
                        return Err(refused.into());
                    }
                }
                CoalescedWorm::Send => {}
            }
        }
        self.emit_worm(event_type, user_id, Some(session_id.to_string()), details)
            .await
    }

    /// The counts of a summary the audit pipe lost go back to the visit's
    /// window. A visit that ended meanwhile takes none back: the count is
    /// logged as lost, never dropped silently. Returns the count lost.
    fn give_back(&self, session_id: &str, counts: Suppressed) -> u64 {
        let suppressed: u64 = counts.values().sum();
        if self.inner.coalesced.restore(session_id, counts) {
            return 0;
        }
        error!(
            session_id,
            suppressed, "MCP coalesced count lost: the visit ended before the audit pipe took it"
        );
        suppressed
    }

    /// The counts of the retryable refused lines a window kept out of the
    /// WORM log.
    async fn emit_coalesced_summary(
        &self,
        session_id: &str,
        user_id: Option<String>,
        counts: &Suppressed,
    ) -> Result<(), WormRefused> {
        let (event_type, ev) = coalesced_summary(session_id, counts);
        self.send_worm(event_type, user_id, Some(session_id.to_string()), ev)
            .await
    }

    async fn emit_worm(
        &self,
        event_type: AuditEventType,
        user_id: Option<String>,
        session_id: Option<String>,
        details: Value,
    ) -> std::io::Result<()> {
        if self.inner.audit_tx.is_none() {
            self.inner
                .worm
                .note_refused(event_type, "audit ipc not attached");
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "audit ipc not attached",
            ));
        }
        self.send_worm(event_type, user_id, session_id, details)
            .await
            .map_err(Into::into)
    }

    /// [`Self::emit_worm`], and wait until vauban-audit wrote the event: for
    /// what is applied only once it is recorded. An error does not say the
    /// line will never be written (it may still be queued, or answered
    /// late): the caller corrects it.
    async fn emit_worm_written(
        &self,
        event_type: AuditEventType,
        user_id: Option<String>,
        session_id: Option<String>,
        details: Value,
    ) -> std::io::Result<()> {
        let worm = &self.inner.worm;
        let timestamp = self.next_timestamp();
        let answer = worm.await_answer(timestamp);
        if let Err(refused) = self
            .send_worm_at(timestamp, event_type, user_id, session_id, details)
            .await
        {
            worm.answered(timestamp, false);
            return Err(refused.into());
        }
        #[cfg(test)]
        worm.answer_without_a_pipe(timestamp);
        match tokio::time::timeout(DECISION_ANSWER_WAIT, answer).await {
            Ok(Ok(true)) => Ok(()),
            Ok(_) => Err(std::io::Error::other("vauban-audit did not write it")),
            Err(_) => {
                worm.answered(timestamp, false);
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "vauban-audit did not answer",
                ))
            }
        }
    }

    /// [`Self::emit_worm`], saying whether a refused event is still queued.
    async fn send_worm(
        &self,
        event_type: AuditEventType,
        user_id: Option<String>,
        session_id: Option<String>,
        details: Value,
    ) -> Result<(), WormRefused> {
        let timestamp = self.next_timestamp();
        self.send_worm_at(timestamp, event_type, user_id, session_id, details)
            .await
    }

    async fn send_worm_at(
        &self,
        timestamp: u64,
        event_type: AuditEventType,
        user_id: Option<String>,
        session_id: Option<String>,
        details: Value,
    ) -> Result<(), WormRefused> {
        let Some(tx) = self.inner.audit_tx.clone() else {
            self.inner
                .worm
                .note_refused(event_type, "audit ipc not attached");
            return Err(WormRefused {
                why: "audit ipc not attached",
                kept: false,
            });
        };
        let Some(details_s) = worm_details(redact_sensitive_json(&details)) else {
            let why = "audit event too large";
            self.inner.worm.note_refused(event_type, why);
            return Err(WormRefused { why, kept: false });
        };
        let msg = Message::AuditEvent {
            timestamp,
            event_type,
            user_id,
            session_id,
            source_ip: None,
            details: details_s,
        };
        self.inner.worm.accept(&tx, event_type, msg).await
    }

    /// Append one redacted JSONL line and sync. Spec: sync before client success.
    pub fn append_jsonl(&self, session_id: &str, event: Value) -> std::io::Result<()> {
        self.inner.recording.append_jsonl(session_id, event)
    }

    /// The JSONL line of a refused request, unless it is a retryable
    /// refusal ([`is_coalesced_jsonl_refusal`]) past the visit's share of
    /// the window ([`THROTTLE_WORM_PER_WINDOW`]): then it is only counted.
    /// The first such line of a new window brings the last one's counts,
    /// in the coalesced line the WORM log reads; counts a refused write
    /// lost go back to the window.
    fn append_refusal_jsonl(
        &self,
        session_id: &str,
        decision: &str,
        reason: &str,
        event: Value,
    ) -> std::io::Result<()> {
        if is_coalesced_jsonl_refusal(decision, reason) {
            let now = self.inner.clock.now();
            match self
                .inner
                .jsonl_coalesced
                .gate(session_id, decision, reason, now)
            {
                CoalescedWorm::Skip => return Ok(()),
                CoalescedWorm::SummaryThenSend(counts) => {
                    let (_, summary) = coalesced_summary(session_id, &counts);
                    if let Err(e) = self.append_jsonl(session_id, summary) {
                        self.inner.jsonl_coalesced.restore(session_id, counts);
                        return Err(e);
                    }
                }
                CoalescedWorm::Send => {}
            }
        }
        self.append_jsonl(session_id, event)
    }

    /// Security events also reach the WORM log, so the relay goes on; a lost
    /// JSONL line is logged and counted, never silent.
    fn append_security_event(&self, session_id: &str, event: Value) {
        if let Err(e) = self.append_jsonl(session_id, event) {
            JSONL_APPEND_FAILED_TOTAL.fetch_add(1, Ordering::Relaxed);
            error!(session_id, error = %e, "security event not appended to the visit JSONL");
        }
    }

    /// The visit is about to be known and its recording is not open yet
    /// (`McpRecording::expect_session`).
    pub fn expect_recording(&self, session_id: &str) {
        self.inner.recording.expect_session(session_id);
    }

    pub async fn record_session_opened(
        &self,
        session_id: &str,
        user_id: Option<&str>,
        details: Value,
        open_unix: u64,
    ) -> std::io::Result<()> {
        if let Err(e) = self
            .inner
            .recording
            .open_session_at(session_id, open_unix)
            .await
        {
            error!(session_id, error = %e, "MCP recording open failed");
            return Err(e);
        }
        let mut ev = details;
        if let Value::Object(ref mut m) = ev {
            m.insert("ts".into(), json!(Self::rfc3339_now()));
            m.insert("session_id".into(), json!(session_id));
            m.insert("event".into(), json!("session_open"));
        }
        if let Err(e) = self.inner.recording.opened(session_id, ev.clone()) {
            JSONL_APPEND_FAILED_TOTAL.fetch_add(1, Ordering::Relaxed);
            error!(session_id, error = %e, "JSONL session_open write failed");
            self.inner.recording.abort_session(session_id);
            return Err(e);
        }
        self.emit_worm(
            AuditEventType::McpSessionOpened,
            user_id.map(str::to_string),
            Some(session_id.to_string()),
            ev,
        )
        .await?;
        if !self.inner.worm.confirmed().await {
            return Err(std::io::Error::other(AUDIT_REFUSES_EVENTS));
        }
        Ok(())
    }

    fn rfc3339_now() -> String {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let days = secs / 86_400;
        let rem = secs % 86_400;
        let h = rem / 3600;
        let m = (rem % 3600) / 60;
        let s = rem % 60;
        let (y, mo, d) = civil_from_days(days as i64);
        format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
    }

    /// tools/call allow / deny / throttle. Returns Err if JSONL sync failed.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_tool_call(
        &self,
        session_id: &str,
        user_id: Option<&str>,
        tool_name: &str,
        decision: &str,
        reason_code: &str,
        args: Option<&Value>,
        response: Option<&Value>,
    ) -> std::io::Result<()> {
        // A refused call keeps only the size and digest of what was sent:
        // a secret tried on a refused tool is never recorded, and a flood
        // of refused calls cannot fill the record with payloads.
        let args_r = match args {
            Some(a) if REFUSED_DECISIONS.contains(&decision) => Some(args_digest(a)),
            Some(a) => Some(redact_sensitive_json(a)),
            None => None,
        };
        let resp_r = response.map(redact_response);
        let event = json!({
            "ts": Self::rfc3339_now(),
            "session_id": session_id,
            "event": "tools/call",
            "tool_name": tool_name,
            "decision": decision,
            "reason_code": reason_code,
            "args": args_r,
            "response": resp_r,
        });
        let mut event = event;
        let line = event.clone();
        let written = self.append_refusal_jsonl(session_id, decision, reason_code, line);
        if let Err(e) = &written {
            if !is_refusal(decision) {
                return written;
            }
            note_missed_line(session_id, e, &mut event);
        }

        let event_type = match decision {
            "deny" | "hitl_deny" | "suspended" => AuditEventType::McpToolCallDenied,
            "throttle" => AuditEventType::McpToolCallThrottled,
            "hitl_pending" => AuditEventType::McpHitlPending,
            _ => AuditEventType::McpToolCallAllowed,
        };
        let told = self.emit_worm_coalesced(
            event_type,
            user_id.map(str::to_string),
            session_id,
            decision,
            reason_code,
            event,
        );
        // The journal's own error first: it is why the caller refuses.
        let told = told.await;
        written.and(told)
    }

    /// Phase 1 of an allowed tools/call: synced before any upstream byte.
    /// Err → the caller must refuse without contacting the upstream, also
    /// while vauban-audit refuses events.
    /// `forwarded`: what else of the body the server receives
    /// (`request_body::recorded_fields`).
    pub async fn record_tool_call_intent(
        &self,
        session_id: &str,
        user_id: Option<&str>,
        tool_name: &str,
        decision: &str,
        args: Option<&Value>,
        forwarded: serde_json::Map<String, Value>,
    ) -> std::io::Result<()> {
        let mut event = json!({
            "ts": Self::rfc3339_now(),
            "session_id": session_id,
            "event": "tools/call",
            "phase": TOOL_CALL_PHASE_INTENT,
            "tool_name": tool_name,
            "decision": decision,
            "args": args.map(redact_sensitive_json),
        });
        // The agent writes the text the masks are found in: the record says
        // how much they hide, and whether it reads like a command.
        if let Some((chars, commands)) = args.and_then(shared::mcp_args_view::masked_part) {
            event["args_masked_chars"] = json!(chars);
            event["args_masked_commands"] = json!(commands);
        }
        if let Value::Object(m) = &mut event {
            m.extend(forwarded);
        }
        self.append_jsonl(session_id, event.clone())?;
        self.emit_worm(
            AuditEventType::McpToolCallAllowed,
            user_id.map(str::to_string),
            Some(session_id.to_string()),
            event,
        )
        .await?;
        if !self.inner.worm.confirmed().await {
            return Err(std::io::Error::other(AUDIT_REFUSES_EVENTS));
        }
        Ok(())
    }

    /// Phase 2: what the upstream did with the call announced by the intent.
    /// `rpc_id` is the request's: with it, two identical calls made at once
    /// each keep their own result.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_tool_call_result(
        &self,
        session_id: &str,
        user_id: Option<&str>,
        tool_name: &str,
        outcome: ToolCallOutcome,
        reason_code: &str,
        response: Option<&Value>,
        rpc_id: &Value,
    ) -> std::io::Result<()> {
        let event = json!({
            "ts": Self::rfc3339_now(),
            "session_id": session_id,
            "event": "tools/call",
            "phase": TOOL_CALL_PHASE_RESULT,
            "rpc_id": crate::request_body::recorded_id(rpc_id),
            "tool_name": tool_name,
            "outcome": outcome.as_str(),
            "reason_code": reason_code,
            "response": response.map(redact_response),
        });
        let event_type = match outcome {
            ToolCallOutcome::Ok => AuditEventType::McpToolCallAllowed,
            ToolCallOutcome::Refused => AuditEventType::McpToolCallDenied,
            ToolCallOutcome::UpstreamError
            | ToolCallOutcome::Timeout
            | ToolCallOutcome::Unknown => AuditEventType::McpToolCallUpstreamFailed,
        };
        // Owed whatever the cap: the intent is on record, so is its result.
        if let Err(e) = self.inner.recording.append_owed(session_id, event.clone()) {
            // The recording was sealed while the call ran (the visit ended,
            // its recording full): the result still reaches the WORM log,
            // saying why it is missing from the visit's JSONL.
            JSONL_APPEND_FAILED_TOTAL.fetch_add(1, Ordering::Relaxed);
            error!(session_id, error = %e, "tool call result not appended to the visit JSONL");
            let mut kept = event;
            kept["jsonl_error"] = json!(e.to_string());
            if let Err(w) = self
                .emit_worm(
                    event_type,
                    user_id.map(str::to_string),
                    Some(session_id.to_string()),
                    kept,
                )
                .await
            {
                error!(session_id, error = %w, "tool call result refused by the WORM log too");
            }
            return Err(e);
        }
        if matches!(outcome, ToolCallOutcome::Ok) {
            return Ok(());
        }
        self.emit_worm(
            event_type,
            user_id.map(str::to_string),
            Some(session_id.to_string()),
            event,
        )
        .await
    }

    /// A live upstream definition no longer matches the approved
    /// fingerprint. The tool is already quarantined; JSONL and WORM record it.
    pub async fn record_tool_definition_drift(
        &self,
        session_id: &str,
        user_id: Option<&str>,
        tool: &str,
        approved_fp: &str,
        live_fp: &str,
    ) -> std::io::Result<()> {
        let ev = json!({
            "ts": Self::rfc3339_now(),
            "session_id": session_id,
            "event": "mcp_tool_definition_drift",
            "tool": tool,
            "approved_fp": approved_fp,
            "live_fp": live_fp,
        });
        self.append_security_event(session_id, ev.clone());
        self.emit_worm(
            AuditEventType::McpToolDefinitionDrift,
            user_id.map(str::to_string),
            Some(session_id.to_string()),
            ev,
        )
        .await?;
        Ok(())
    }

    /// A server sent more change signals in a minute than
    /// `server_watch::NOISY_SIGNALS_PER_MINUTE` (once per hour per server).
    pub async fn record_server_noisy(
        &self,
        session_id: &str,
        user_id: Option<&str>,
        asset_id: &str,
        per_minute_above: u32,
    ) -> std::io::Result<()> {
        let ev = json!({
            "ts": Self::rfc3339_now(),
            "session_id": session_id,
            "event": "mcp_server_noisy",
            "asset_id": asset_id,
            "signals_per_minute_above": per_minute_above,
        });
        self.append_security_event(session_id, ev.clone());
        self.emit_worm(
            AuditEventType::McpToolDefinitionDrift,
            user_id.map(str::to_string),
            Some(session_id.to_string()),
            ev,
        )
        .await
    }

    /// A server whose tools cannot be compared: every tool of it is
    /// refused until a comparison succeeds. JSONL and WORM.
    pub async fn record_server_unverifiable(
        &self,
        session_id: &str,
        user_id: Option<&str>,
        asset_id: &str,
        detail: &str,
    ) -> std::io::Result<()> {
        let ev = json!({
            "ts": Self::rfc3339_now(),
            "session_id": session_id,
            "event": "mcp_server_unverifiable",
            "asset_id": asset_id,
            "detail": detail,
        });
        self.append_security_event(session_id, ev.clone());
        self.emit_worm(
            AuditEventType::McpToolDefinitionDrift,
            user_id.map(str::to_string),
            Some(session_id.to_string()),
            ev,
        )
        .await
    }

    pub fn record_method(
        &self,
        session_id: &str,
        method: &str,
        extra: Value,
    ) -> std::io::Result<()> {
        let mut event = json!({
            "ts": Self::rfc3339_now(),
            "session_id": session_id,
            "event": method,
        });
        if let (Value::Object(dst), Value::Object(src)) = (&mut event, extra) {
            for (k, v) in src {
                dst.insert(k, v);
            }
        }
        self.append_jsonl(session_id, event)
    }

    /// A refused request other than `tools/call`: its line (as
    /// [`Self::record_method`]) also reaches the WORM log, coalesced like a
    /// refused call ([`is_retryable_refusal`]), so a refusal is never
    /// traced in the visit's JSONL alone. `extra` carries `decision` and
    /// `reason`.
    pub async fn record_method_refused(
        &self,
        session_id: &str,
        user_id: Option<&str>,
        event: &str,
        extra: Value,
    ) -> std::io::Result<()> {
        let mut line = json!({
            "ts": Self::rfc3339_now(),
            "session_id": session_id,
            "event": event,
        });
        if let (Value::Object(dst), Value::Object(src)) = (&mut line, extra) {
            dst.extend(src);
        }
        let decision = line["decision"].as_str().unwrap_or_default().to_string();
        let reason = line["reason"].as_str().unwrap_or_default().to_string();
        let written = self.append_refusal_jsonl(session_id, &decision, &reason, line.clone());
        if let Err(e) = &written {
            note_missed_line(session_id, e, &mut line);
        }
        let event_type = match decision.as_str() {
            "throttle" => AuditEventType::McpToolCallThrottled,
            "upstream_error" => AuditEventType::McpToolCallUpstreamFailed,
            _ => AuditEventType::McpToolCallDenied,
        };
        let told = self.emit_worm_coalesced(
            event_type,
            user_id.map(str::to_string),
            session_id,
            &decision,
            &reason,
            line,
        );
        // The journal's own error first: it is why the caller refuses.
        let told = told.await;
        written.and(told)
    }

    pub async fn record_privilege_escalation(
        &self,
        session_id: &str,
        user_id: Option<&str>,
        details: Value,
    ) -> std::io::Result<()> {
        let mut ev = details;
        if let Value::Object(ref mut m) = ev {
            m.insert("ts".into(), json!(Self::rfc3339_now()));
            m.insert("session_id".into(), json!(session_id));
            m.insert("event".into(), json!("privilege_escalation_attempt"));
            m.insert(
                "reason_code".into(),
                json!("mcp_privilege_escalation_attempt"),
            );
        }
        self.append_security_event(session_id, ev.clone());
        self.emit_worm(
            AuditEventType::McpPrivilegeEscalationAttempt,
            user_id.map(str::to_string),
            Some(session_id.to_string()),
            ev,
        )
        .await?;
        Ok(())
    }

    /// An open whose bearer or identity key is not sealed for its asset
    /// (a shared-domain ciphertext such as an SSH password, another
    /// asset's secret, plaintext): refused before any decryption; or one
    /// whose header names the asset but that the vault refuses to open
    /// (`reason: "vault_refused_seal"`, a forged header). WORM only: the
    /// visit has no recording.
    pub async fn record_secret_refused(
        &self,
        session_id: &str,
        user_id: &str,
        asset_id: &str,
        refused: &crate::vault::SecretRefused,
    ) -> std::io::Result<()> {
        self.emit_secret_refused(session_id, user_id, asset_id, refused, false)
            .await
    }

    /// The same refusal on an admin's discovery (`McpDiscover`): the line
    /// of an open plus `"discovery": true`. Never the ciphertext.
    pub async fn record_discover_secret_refused(
        &self,
        session_id: &str,
        user_id: &str,
        asset_id: &str,
        refused: &crate::vault::SecretRefused,
    ) -> std::io::Result<()> {
        self.emit_secret_refused(session_id, user_id, asset_id, refused, true)
            .await
    }

    async fn emit_secret_refused(
        &self,
        session_id: &str,
        user_id: &str,
        asset_id: &str,
        refused: &crate::vault::SecretRefused,
        discovery: bool,
    ) -> std::io::Result<()> {
        let mut ev = json!({
            "ts": Self::rfc3339_now(),
            "session_id": session_id,
            "event": "mcp_secret_refused",
            "reason_code": "mcp_secret_not_sealed_for_asset",
            "asset_id": asset_id,
            "secret_kind": refused.secret.as_str(),
            "reason": refused.reason,
        });
        if discovery {
            ev["discovery"] = json!(true);
        }
        self.emit_worm(
            AuditEventType::McpPrivilegeEscalationAttempt,
            Some(user_id.to_string()),
            Some(session_id.to_string()),
            ev,
        )
        .await
    }

    /// A secret the vault did not open for a reason other than its seal:
    /// `reason: "vault_error"` (a capability denied, an unknown key
    /// version) or `"vault_unavailable"` (its pipe closed or stalled past
    /// the deadline). The open fails closed and this line says so, as an
    /// access denied, never as a forgery. `"discovery": true` on an
    /// admin's discovery. Never the ciphertext nor the vault's sentence.
    pub async fn record_secret_unopened(
        &self,
        session_id: &str,
        user_id: &str,
        asset_id: &str,
        unopened: &crate::vault::SecretRefused,
        discovery: bool,
    ) -> std::io::Result<()> {
        let mut ev = json!({
            "ts": Self::rfc3339_now(),
            "session_id": session_id,
            "event": SECRET_UNOPENED_EVENT,
            "asset_id": asset_id,
            "secret_kind": unopened.secret.as_str(),
            "reason": unopened.reason,
        });
        if discovery {
            ev["discovery"] = json!(true);
        }
        self.emit_worm(
            AuditEventType::AccessDenied,
            Some(user_id.to_string()),
            Some(session_id.to_string()),
            ev,
        )
        .await
    }

    /// Envelope `alert` path: WORM `mcp_envelope_threshold` (dedup done by caller).
    pub async fn record_envelope_threshold(
        &self,
        session_id: &str,
        user_id: Option<&str>,
        count: usize,
        max_calls: u32,
        window_seconds: u32,
    ) -> std::io::Result<()> {
        let ev = json!({
            "ts": Self::rfc3339_now(),
            "session_id": session_id,
            "event": "mcp_envelope_threshold",
            "count": count,
            "max_calls": max_calls,
            "window_seconds": window_seconds,
        });
        self.append_security_event(session_id, ev.clone());
        self.emit_worm(
            AuditEventType::McpEnvelopeThreshold,
            user_id.map(str::to_string),
            Some(session_id.to_string()),
            ev,
        )
        .await?;
        Ok(())
    }

    pub async fn record_session_suspended(
        &self,
        session_id: &str,
        user_id: Option<&str>,
        reason: &str,
        actor_user_id: Option<&str>,
    ) -> std::io::Result<()> {
        let ev = json!({
            "ts": Self::rfc3339_now(),
            "session_id": session_id,
            "event": "mcp_session_suspended",
            "reason": reason,
            "actor_user_id": actor_user_id,
        });
        self.append_security_event(session_id, ev.clone());
        self.emit_worm(
            AuditEventType::McpSessionSuspended,
            user_id.map(str::to_string),
            Some(session_id.to_string()),
            ev,
        )
        .await?;
        Ok(())
    }

    /// Corrects a pause recorded before it applied, which the audit did not
    /// confirm: the visit goes on.
    pub async fn record_session_suspend_not_applied(
        &self,
        session_id: &str,
        user_id: Option<&str>,
        actor_user_id: Option<&str>,
    ) -> std::io::Result<()> {
        let ev = json!({
            "ts": Self::rfc3339_now(),
            "session_id": session_id,
            "event": "mcp_session_suspend_not_applied",
            "actor_user_id": actor_user_id,
        });
        self.append_security_event(session_id, ev.clone());
        self.emit_worm(
            AuditEventType::McpSessionSuspended,
            user_id.map(str::to_string),
            Some(session_id.to_string()),
            ev,
        )
        .await
    }

    pub async fn record_session_resumed(
        &self,
        session_id: &str,
        user_id: Option<&str>,
        actor_user_id: &str,
    ) -> std::io::Result<()> {
        let ev = json!({
            "ts": Self::rfc3339_now(),
            "session_id": session_id,
            "event": "mcp_session_resumed",
            "actor_user_id": actor_user_id,
        });
        self.append_security_event(session_id, ev.clone());
        self.emit_worm_written(
            AuditEventType::McpSessionResumed,
            user_id.map(str::to_string),
            Some(session_id.to_string()),
            ev,
        )
        .await?;
        Ok(())
    }

    /// Corrects a resume recorded before it applied whose visit ended (or
    /// was resumed) meanwhile: nothing was resumed.
    pub async fn record_session_resume_not_applied(
        &self,
        session_id: &str,
        user_id: Option<&str>,
        actor_user_id: &str,
    ) -> std::io::Result<()> {
        let ev = json!({
            "ts": Self::rfc3339_now(),
            "session_id": session_id,
            "event": "mcp_session_resume_not_applied",
            "actor_user_id": actor_user_id,
        });
        self.append_security_event(session_id, ev.clone());
        self.emit_worm(
            AuditEventType::McpSessionResumed,
            user_id.map(str::to_string),
            Some(session_id.to_string()),
            ev,
        )
        .await
    }

    pub async fn record_hitl_pending(
        &self,
        session_id: &str,
        user_id: Option<&str>,
        pending_id: &str,
        tool: &str,
        args_blake3: &str,
        expires_at: &str,
    ) -> std::io::Result<()> {
        let ev = json!({
            "ts": Self::rfc3339_now(),
            "session_id": session_id,
            "event": "mcp_hitl_pending",
            "pending_id": pending_id,
            "tool": tool,
            "args_blake3": args_blake3,
            "expires_at": expires_at,
        });
        self.append_security_event(session_id, ev.clone());
        self.emit_worm(
            AuditEventType::McpHitlPending,
            user_id.map(str::to_string),
            Some(session_id.to_string()),
            ev,
        )
        .await?;
        Ok(())
    }

    /// Closes a request recorded and never opened: the audit did not confirm
    /// it, or its agent left meanwhile.
    pub async fn record_hitl_not_opened(
        &self,
        session_id: &str,
        user_id: Option<&str>,
        pending_id: &str,
    ) -> std::io::Result<()> {
        let ev = json!({
            "ts": Self::rfc3339_now(),
            "session_id": session_id,
            "event": "mcp_hitl_pending_not_opened",
            "pending_id": pending_id,
        });
        self.append_security_event(session_id, ev.clone());
        self.emit_worm(
            AuditEventType::McpHitlPending,
            user_id.map(str::to_string),
            Some(session_id.to_string()),
            ev,
        )
        .await
    }

    /// `overridden`: why an approval was recorded as a denial (the plan
    /// could not be sealed, another mission of the visit is active).
    #[allow(clippy::too_many_arguments)]
    pub async fn record_hitl_decided(
        &self,
        session_id: &str,
        user_id: Option<&str>,
        pending_id: &str,
        decision: &str,
        actor_user_id: &str,
        mandate_id: &str,
        sealed_digest: &str,
        overridden: Option<&str>,
    ) -> std::io::Result<()> {
        let mut ev = json!({
            "ts": Self::rfc3339_now(),
            "session_id": session_id,
            "event": "mcp_hitl_decided",
            "pending_id": pending_id,
            "decision": decision,
            "actor_user_id": actor_user_id,
            "mandate_id": mandate_id,
            "sealed_digest": sealed_digest,
        });
        if let Some(why) = overridden {
            ev["overridden"] = json!(why);
        }
        self.append_security_event(session_id, ev.clone());
        self.emit_worm_written(
            AuditEventType::McpHitlDecided,
            user_id.map(str::to_string),
            Some(session_id.to_string()),
            ev,
        )
        .await?;
        Ok(())
    }

    /// Corrects a HITL decision recorded before it applied whose call
    /// stopped waiting meanwhile (the visit ended, the call expired):
    /// nothing was decided.
    pub async fn record_hitl_decided_not_applied(
        &self,
        session_id: &str,
        user_id: Option<&str>,
        pending_id: &str,
        decision: &str,
        actor_user_id: &str,
    ) -> std::io::Result<()> {
        let ev = json!({
            "ts": Self::rfc3339_now(),
            "session_id": session_id,
            "event": "mcp_hitl_decided_not_applied",
            "pending_id": pending_id,
            "decision": decision,
            "actor_user_id": actor_user_id,
        });
        self.append_security_event(session_id, ev.clone());
        self.emit_worm(
            AuditEventType::McpHitlDecided,
            user_id.map(str::to_string),
            Some(session_id.to_string()),
            ev,
        )
        .await
    }

    pub async fn record_hitl_expired(
        &self,
        session_id: &str,
        user_id: Option<&str>,
        pending_id: &str,
        tool: &str,
    ) -> std::io::Result<()> {
        let ev = json!({
            "ts": Self::rfc3339_now(),
            "session_id": session_id,
            "event": "mcp_hitl_expired",
            "pending_id": pending_id,
            "tool": tool,
        });
        self.append_security_event(session_id, ev.clone());
        self.emit_worm(
            AuditEventType::McpHitlExpired,
            user_id.map(str::to_string),
            Some(session_id.to_string()),
            ev,
        )
        .await?;
        Ok(())
    }

    pub async fn record_clientinfo_drift(
        &self,
        session_id: &str,
        user_id: Option<&str>,
        pinned: &str,
        got: &str,
    ) -> std::io::Result<()> {
        let ev = json!({
            "ts": Self::rfc3339_now(),
            "session_id": session_id,
            "event": "mcp_clientinfo_drift",
            "pinned": pinned,
            "got": got,
        });
        self.append_security_event(session_id, ev.clone());
        self.emit_worm(
            AuditEventType::McpClientinfoDrift,
            user_id.map(str::to_string),
            Some(session_id.to_string()),
            ev,
        )
        .await?;
        Ok(())
    }

    /// Wait until every recording being ended is sealed.
    pub async fn sealed(&self) {
        while self.inner.sealing.load(Ordering::SeqCst) > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    /// [`Self::seal`] in a task of its own.
    pub fn finalize_recording(
        &self,
        session_id: &str,
        user_id: Option<&str>,
        reason: &str,
        partial: bool,
    ) {
        let this = self.clone();
        let sid = session_id.to_string();
        let uid = user_id.map(str::to_string);
        let reason = reason.to_string();
        let sealing = Sealing::start(&self.inner.sealing);
        tokio::spawn(async move {
            let _sealing = sealing;
            this.seal(sid, uid, &reason, partial).await;
        });
    }

    /// Finalize JSONL + meta.json → WORM `McpRecordingFinalized`.
    pub async fn seal(&self, sid: String, uid: Option<String>, reason: &str, partial: bool) {
        // The refused lines the visit's last window kept out of the
        // WORM log are counted before its end is.
        let counts = self.inner.coalesced.take(&sid, self.inner.clock.now());
        if !counts.is_empty()
            && let Err(e) = self
                .emit_coalesced_summary(&sid, uid.clone(), &counts)
                .await
        {
            let suppressed: u64 = counts.values().sum();
            error!(session_id = %sid, why = e.why, suppressed, "MCP coalesced count refused by the audit pipe");
        }
        // The refused lines its JSONL only counted are on record
        // before its end, whatever the recording's cap.
        let counts = self
            .inner
            .jsonl_coalesced
            .take(&sid, self.inner.clock.now());
        if !counts.is_empty() {
            let (_, summary) = coalesced_summary(&sid, &counts);
            if let Err(e) = self.inner.recording.append_owed(&sid, summary) {
                JSONL_APPEND_FAILED_TOTAL.fetch_add(1, Ordering::Relaxed);
                let suppressed: u64 = counts.values().sum();
                error!(session_id = %sid, error = %e, suppressed, "MCP coalesced count not appended to the visit JSONL");
            }
        }
        let stats = self.inner.recording.finalize(&sid, reason, partial).await;
        let Some(FinalizeStats {
            blake3_hex,
            cast_blake3_hex,
            relative_jsonl,
            relative_cast,
            relative_meta,
            total_bytes,
            total_events,
            partial,
            equivalence_verified,
            refused_events,
        }) = stats
        else {
            debug!(session_id = %sid, "MCP finalize produced no stats (already finalized)");
            return;
        };
        if let Some(web) = self.inner.web.get() {
            // A web that is gone reads them in `meta.json` when it is back.
            let _ = web.send(Message::McpRecordingSealed {
                session_id: sid.clone(),
                journal_blake3: blake3_hex.clone(),
                replay_blake3: cast_blake3_hex.clone(),
            });
        }
        let details = json!({
            "session_id": sid,
            "path": relative_jsonl,
            "cast_path": relative_cast,
            "meta_path": relative_meta,
            "blake3": blake3_hex,
            "cast_blake3": cast_blake3_hex,
            "equivalence_verified": equivalence_verified,
            "total_bytes": total_bytes,
            "total_events": total_events,
            "partial": partial,
            "refused_events": refused_events,
            "reason": reason,
        });
        let line = SealLine {
            session_id: sid,
            user_id: uid,
            details,
        };
        let Some(mut answer) = self.send_seal(&line).await else {
            self.insist(line, None);
            return;
        };
        // Sealed once vauban-audit has it: a proxy that stops now would
        // leave with the line still in its queue.
        match tokio::time::timeout(SEAL_ANSWER_WAIT, &mut answer).await {
            Ok(Ok(true)) => {}
            Ok(_) => self.insist(line, None),
            Err(_) => self.insist(line, Some(answer)),
        }
    }

    /// Send the line of a seal. Its answer, unless it is lost already.
    async fn send_seal(&self, line: &SealLine) -> Option<oneshot::Receiver<bool>> {
        let timestamp = self.next_timestamp();
        let answer = self.inner.worm.await_answer(timestamp);
        let sent = self
            .send_worm_at(
                timestamp,
                AuditEventType::McpRecordingFinalized,
                line.user_id.clone(),
                Some(line.session_id.clone()),
                line.details.clone(),
            )
            .await;
        let sid = line.session_id.as_str();
        match sent {
            Ok(()) => info!(session_id = %sid, "MCP recording WORM finalize emitted"),
            Err(e) => {
                error!(session_id = %sid, error = %e.why, kept = e.kept, "MCP recording WORM finalize refused");
                // Kept, it still leaves the queue once: it is not sent twice.
                if !e.kept {
                    self.inner.worm.answered(timestamp, false);
                    return None;
                }
            }
        }
        Some(answer)
    }

    /// Send the line of a seal again until vauban-audit wrote it: without
    /// it nothing says the recording was not changed since. In a task of its
    /// own, which neither a visit nor the stop of the proxy waits for.
    fn insist(&self, line: SealLine, mut answer: Option<oneshot::Receiver<bool>>) {
        let Some(tx) = self.inner.audit_tx.clone() else {
            return;
        };
        let this = self.clone();
        tokio::spawn(async move {
            let mut wait = SEAL_RETRY_FIRST;
            loop {
                // Bounded: a vauban-audit that stopped took the line with it.
                if let Some(answer) = answer.take()
                    && matches!(
                        tokio::time::timeout(SEAL_RETRY_LAST, answer).await,
                        Ok(Ok(true))
                    )
                {
                    info!(session_id = %line.session_id, "MCP recording seal written by vauban-audit");
                    return;
                }
                if tx.is_closed() {
                    error!(session_id = %line.session_id, "MCP recording seal lost: vauban-audit is gone");
                    return;
                }
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(SEAL_RETRY_LAST);
                answer = this.send_seal(&line).await;
            }
        });
    }
}

/// Days since Unix epoch → (year, month, day) Gregorian (Howard Hinnant).
fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as i32, m as u32, d as u32)
}

/// Open Audit IPC FDs the same way proxy-ssh does.
pub fn open_audit_channel() -> Option<shared::ipc::IpcChannel> {
    let r: Option<RawFd> = std::env::var("VAUBAN_AUDIT_IPC_READ")
        .ok()
        .and_then(|s| s.parse().ok());
    let w: Option<RawFd> = std::env::var("VAUBAN_AUDIT_IPC_WRITE")
        .ok()
        .and_then(|s| s.parse().ok());
    match (r, w) {
        (Some(read_fd), Some(write_fd)) => {
            // SAFETY: FDs handed by supervisor; exclusive to this process.
            let ch = unsafe { shared::ipc::IpcChannel::from_raw_fds(read_fd, write_fd) };
            // SAFETY: single-threaded at boot before sandbox; matches proxy-ssh.
            unsafe {
                std::env::remove_var("VAUBAN_AUDIT_IPC_READ");
                std::env::remove_var("VAUBAN_AUDIT_IPC_WRITE");
            }
            info!("Audit IPC channel attached (MCP WORM events)");
            Some(ch)
        }
        _ => {
            warn!("VAUBAN_AUDIT_IPC_READ/WRITE not set — MCP session open will fail closed");
            None
        }
    }
}

/// Spawn the Audit IPC drain task; return an mpsc sender for emitters.
///
/// vauban-audit answers every event with `AuditAck` or `AuditNack` on the
/// same pipe. A reader thread consumes them: left unread, they fill the pipe
/// and vauban-audit blocks on its write, which stops the audit of every
/// service. A Nack is an event lost: it is counted, and `audit` lets no
/// call through until vauban-audit accepts an event again.
pub fn spawn_audit_writer(
    channel: shared::ipc::IpcChannel,
    audit: &McpAudit,
) -> mpsc::Sender<Message> {
    let worm = Arc::clone(&audit.inner.worm);
    let sent = Arc::clone(&worm);
    #[cfg(test)]
    worm.piped.store(true, Ordering::SeqCst);
    let channel = std::sync::Arc::new(channel);
    let reader = std::sync::Arc::clone(&channel);
    let spawned = std::thread::Builder::new()
        .name("mcp-audit-acks".into())
        .spawn(move || drain_audit_replies(&reader, &worm));
    if let Err(e) = spawned {
        warn!(error = %e, "MCP audit ack reader not started");
    }
    let (tx, mut rx) = mpsc::channel::<Message>(512);
    // A thread of its own: a write waits as long as nobody reads the pipe.
    let writing = move || {
        while let Some(msg) = rx.blocking_recv() {
            // Before the write: it may wait for a vauban-audit that reads
            // nothing, and that time counts.
            let event = match &msg {
                Message::AuditEvent { timestamp, .. } => Some(*timestamp),
                _ => None,
            };
            if let Some(timestamp) = event {
                sent.on_the_pipe(timestamp);
            }
            match channel.send(&msg) {
                Ok(()) => {}
                // One event the pipe cannot carry says nothing of the next
                // ones: the pipe is fine. `worm_details` bounds every event
                // before it is accepted, so this is a defect to report.
                Err(e @ shared::ipc::IpcError::MessageTooLarge { .. }) => {
                    error!(error = %e, "MCP audit event too large for vauban-audit: event lost");
                    if let Some(timestamp) = event {
                        sent.lock_unanswered().retain(|(t, _)| *t != timestamp);
                        sent.answered(timestamp, false);
                    }
                }
                Err(e) => {
                    warn!(error = %e, "Failed to send MCP audit event to vauban-audit");
                    break;
                }
            }
        }
        debug!("MCP audit IPC writer task exiting");
    };
    let spawned = std::thread::Builder::new()
        .name("mcp-audit-events".into())
        .spawn(writing);
    if let Err(e) = spawned {
        // Its receiver is dropped: every event is refused, and every call.
        error!(error = %e, "MCP audit writer not started");
    }
    tx
}

/// Read vauban-audit's replies until the pipe closes.
fn drain_audit_replies(channel: &shared::ipc::IpcChannel, worm: &WormOverflow) {
    loop {
        match channel.recv() {
            Ok(Message::AuditAck { timestamp }) => {
                worm.off_the_pipe(timestamp);
                worm.note_ack();
                worm.answered(timestamp, true);
            }
            Ok(Message::AuditNack { timestamp, error }) => {
                worm.off_the_pipe(timestamp);
                worm.note_nack(timestamp, &error);
                worm.answered(timestamp, false);
            }
            Ok(other) => debug!(?other, "unexpected message on the MCP audit pipe"),
            Err(e) => {
                debug!(error = %e, "MCP audit ack reader exiting");
                worm.no_more_answers();
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;

    fn counts(list: &[(&str, &str, u64)]) -> Suppressed {
        list.iter()
            .map(|(d, r, n)| ((d.to_string(), r.to_string()), *n))
            .collect()
    }

    fn full_window(start: f64, suppressed: Suppressed) -> RefusalWindow {
        RefusalWindow {
            start,
            last: start,
            sent: THROTTLE_WORM_PER_WINDOW,
            suppressed,
            finished_at: None,
        }
    }

    fn sent_details(rx: &mut mpsc::Receiver<Message>) -> Vec<Value> {
        let mut got = Vec::new();
        while let Ok(Message::AuditEvent { details, .. }) = rx.try_recv() {
            got.push(serde_json::from_str::<Value>(&details).unwrap());
        }
        got
    }

    async fn throttled_list(audit: &McpAudit, sid: &str) -> std::io::Result<()> {
        audit
            .record_tool_call(
                sid,
                Some("u-1"),
                "echo",
                "throttle",
                "rate_limited",
                None,
                None,
            )
            .await
    }

    /// A retryable refused line in a new window brings the last window's
    /// counts to the WORM log first; a count the audit pipe refuses at
    /// the visit's end is logged, the end goes on.
    #[tokio::test]
    async fn a_new_refusal_window_sends_the_last_ones_count_first() {
        let (tx, mut rx) = mpsc::channel(16);
        let audit = McpAudit::with_recording_dir(temp_dir("throttle-window")).with_audit_tx(tx);
        audit.clock().freeze(1_000.0);
        audit.inner.coalesced.lock().windows.insert(
            "s-win".into(),
            full_window(0.0, counts(&[("throttle", "rate_limited", 7)])),
        );
        throttled_list(&audit, "s-win").await.unwrap();
        let got = sent_details(&mut rx);
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!(got[0]["event"], THROTTLE_COALESCED_EVENT);
        assert_eq!(got[0]["suppressed"], 7);
        assert!(got[0].get("counts").is_none(), "{got:?}");
        assert_eq!(got[1]["event"], "tools/call");
        assert_eq!(got[1]["decision"], "throttle");

        // No audit pipe: the count is refused, the visit still ends.
        let bare = McpAudit::with_recording_dir(temp_dir("throttle-bare"));
        bare.inner.coalesced.lock().windows.insert(
            "s-bare".into(),
            full_window(0.0, counts(&[("suspended", "session_suspended", 3)])),
        );
        bare.finalize_recording("s-bare", None, "user_terminated", false);
        crate::test_support::wait_until("the count is taken", || {
            bare.inner.coalesced.lock().windows["s-bare"]
                .finished_at
                .is_some()
        })
        .await;
    }

    /// Unit: a visit's retryable refused WORM lines, window by window:
    /// the first ten of a minute go whatever their kind, the rest are
    /// counted by decision and reason; the next window's first line
    /// brings the counts; another visit has its own share; the end of the
    /// visit takes the last counts.
    #[test]
    fn retryable_worm_lines_are_coalesced_per_visit_and_window() {
        let c = RefusalCoalescer::default();
        for i in 0..THROTTLE_WORM_PER_WINDOW {
            let (d, r) = if i % 2 == 0 {
                ("throttle", "rate_limited")
            } else {
                ("suspended", "session_suspended")
            };
            assert_eq!(c.gate("s-1", d, r, 100.0), CoalescedWorm::Send);
        }
        assert_eq!(
            c.gate("s-1", "throttle", "rate_limited", 101.0),
            CoalescedWorm::Skip
        );
        assert_eq!(
            c.gate("s-1", "deny", "step_inflight", 159.9),
            CoalescedWorm::Skip
        );
        assert_eq!(
            c.gate("s-1", "deny", "step_inflight", 159.9),
            CoalescedWorm::Skip
        );
        assert_eq!(
            c.gate("s-2", "throttle", "rate_limited", 159.9),
            CoalescedWorm::Send,
            "own share"
        );
        assert_eq!(
            c.gate("s-1", "throttle", "rate_limited", 160.0),
            CoalescedWorm::SummaryThenSend(counts(&[
                ("deny", "step_inflight", 2),
                ("throttle", "rate_limited", 1),
            ]))
        );
        for _ in 1..THROTTLE_WORM_PER_WINDOW {
            assert_eq!(
                c.gate("s-1", "throttle", "rate_limited", 161.0),
                CoalescedWorm::Send
            );
        }
        assert_eq!(
            c.gate("s-1", "throttle", "rate_limited", 162.0),
            CoalescedWorm::Skip
        );
        assert_eq!(
            c.take("s-1", 163.0),
            counts(&[("throttle", "rate_limited", 1)])
        );
        assert!(c.take("s-1", 163.0).is_empty(), "forgotten once taken");
        // A quiet window rolls over without a count.
        assert_eq!(
            c.gate("s-2", "throttle", "rate_limited", 300.0),
            CoalescedWorm::Send
        );
        assert!(c.take("s-2", 300.0).is_empty());
        // Wire: the names and numbers an auditor reads.
        assert_eq!(THROTTLE_COALESCED_EVENT, "mcp_throttle_coalesced");
        assert_eq!(REFUSALS_COALESCED_EVENT, "mcp_refusals_coalesced");
        assert_eq!(THROTTLE_WORM_PER_WINDOW, 10);
        assert_eq!(THROTTLE_WORM_WINDOW_SECS, 60);
    }

    /// Unit: the refusals an agent is right to retry are the coalesced
    /// ones; a policy refusal, an allowed call or a server's error is not.
    #[test]
    fn only_retryable_refusals_are_coalesced() {
        for (decision, reason, retryable) in [
            ("throttle", "rate_limited", true),
            ("suspended", "session_suspended", true),
            ("deny", "pdp_unavailable", true),
            ("deny", "step_inflight", true),
            ("deny", "server_unverifiable", true),
            ("deny", "tool_definition_drift", true),
            ("deny", "session_suspended", true),
            ("deny", "refused_while_waiting", true),
            ("hitl_deny", "step_inflight", true),
            ("deny", "tool_not_allowed", false),
            ("hitl_deny", "hitl_denied_or_exhausted", false),
            ("allow", "ok", false),
            ("hitl_pending", "tool_approval_required", true),
            ("mandate_replay", "ok", true),
            ("upstream_error", "upstream_protocol_error", false),
            ("deny", "tunnel_required", true),
            ("deny", "relay_busy", true),
        ] {
            assert_eq!(
                is_retryable_refusal(decision, reason),
                retryable,
                "{decision} {reason}"
            );
        }
    }

    /// Unit: the refused lines whose JSONL copy is coalesced: a throttle,
    /// a paused visit and the retryable refusals; never a policy refusal,
    /// a poll of a pending call, a replay or an allowed call.
    #[test]
    fn only_retryable_refusals_are_coalesced_in_the_jsonl() {
        for (decision, reason, coalesced) in [
            ("throttle", "rate_limited", true),
            ("throttle", "relay_busy", true),
            ("suspended", "session_suspended", true),
            ("deny", "tunnel_required", true),
            ("deny", "relay_busy", true),
            ("deny", "pdp_unavailable", true),
            ("hitl_deny", "step_inflight", true),
            ("deny", "tool_not_allowed", false),
            ("deny", "invalid_id", false),
            ("hitl_deny", "hitl_denied_or_exhausted", false),
            ("hitl_pending", "tool_approval_required", false),
            ("mandate_replay", "ok", false),
            ("allow", "ok", false),
            ("upstream_error", "upstream_protocol_error", false),
        ] {
            assert_eq!(
                is_coalesced_jsonl_refusal(decision, reason),
                coalesced,
                "{decision} {reason}"
            );
            if coalesced {
                assert!(
                    is_retryable_refusal(decision, reason),
                    "{decision} {reason}"
                );
            }
        }
    }

    /// A visit's retryable refused JSONL lines: ten a minute are written,
    /// the rest counted; the first one of the next minute brings the
    /// count in its coalesced line; a policy refusal and a poll are
    /// always written; the end of the visit writes the last count, even
    /// past the recording's cap; a count whose write is refused goes back
    /// to the window.
    #[tokio::test]
    async fn retryable_refusals_fill_the_jsonl_by_window_only() {
        let dir = temp_dir("jsonl-window");
        let audit = McpAudit::with_recording(
            crate::mcp_recording::McpRecording::with_storage_base(dir.clone())
                .with_max_bytes(9_000),
        );
        let sid = "s-jsonl-win";
        audit
            .inner
            .recording
            .open_session_at(sid, 1_700_000_000)
            .await
            .unwrap();
        audit.clock().freeze(1_000.0);
        for _ in 0..25 {
            audit
                .append_refusal_jsonl(
                    sid,
                    "throttle",
                    "relay_busy",
                    json!({"event": "x", "decision": "throttle"}),
                )
                .unwrap();
        }
        audit
            .append_refusal_jsonl(sid, "deny", "tool_not_allowed", json!({"event": "policy"}))
            .unwrap();
        audit
            .append_refusal_jsonl(
                sid,
                "hitl_pending",
                "tool_approval_required",
                json!({"event": "poll"}),
            )
            .unwrap();
        audit.clock().advance(60.0);
        audit
            .append_refusal_jsonl(
                sid,
                "deny",
                "tunnel_required",
                json!({"event": "x", "decision": "deny"}),
            )
            .unwrap();
        let lines = jsonl_lines(&dir);
        let events: Vec<&str> = lines.iter().map(|v| v["event"].as_str().unwrap()).collect();
        assert_eq!(
            events.iter().filter(|e| **e == "x").count(),
            11,
            "{events:?}"
        );
        assert!(events.contains(&"policy") && events.contains(&"poll"));
        let summary = lines
            .iter()
            .find(|v| v["event"] == THROTTLE_COALESCED_EVENT)
            .expect("the count of the first minute");
        assert_eq!(summary["suppressed"], 15);
        assert_eq!(events.last(), Some(&"x"), "the count comes before the line");

        // The window's counts are kept when their write is refused (the
        // cap is reached), and the end writes them past the cap.
        for _ in 0..9 {
            audit
                .append_refusal_jsonl(sid, "deny", "tunnel_required", json!({"event": "x"}))
                .unwrap();
        }
        audit
            .append_refusal_jsonl(sid, "deny", "tunnel_required", json!({"event": "x"}))
            .unwrap();
        let big = json!({"event": "policy", "pad": "p".repeat(10_000)});
        assert!(
            audit
                .append_refusal_jsonl(sid, "deny", "invalid_params", big)
                .is_err()
        );
        assert!(audit.recording_full(sid));
        audit.clock().advance(60.0);
        assert!(
            audit
                .append_refusal_jsonl(sid, "deny", "tunnel_required", json!({"event": "x"}))
                .is_err()
        );
        assert_eq!(
            audit.inner.jsonl_coalesced.lock().windows[sid].suppressed,
            counts(&[("deny", "tunnel_required", 1)]),
            "the refused count went back"
        );
        audit.finalize_recording(sid, None, "ops", false);
        crate::test_support::wait_until("the end is written", || {
            jsonl_lines(&dir)
                .iter()
                .any(|v| v["event"] == "session_end")
        })
        .await;
        let last = jsonl_lines(&dir);
        let end_count = last
            .iter()
            .rev()
            .find(|v| v["event"] == REFUSALS_COALESCED_EVENT)
            .expect("the last count");
        assert_eq!(end_count["suppressed"], 1, "{end_count}");
        assert_eq!(
            end_count["counts"],
            json!([{"decision": "deny", "reason": "tunnel_required", "suppressed": 1}])
        );
    }

    /// A visit's last JSONL count that cannot be appended at its end (no
    /// recording for it under the lease) is logged and counted, and the
    /// end goes on.
    #[tokio::test]
    async fn a_last_jsonl_count_that_cannot_be_appended_is_logged() {
        let audit = McpAudit::with_recording(
            crate::mcp_fix_e2e_tests::refusing_lease_recording_at(temp_dir("jsonl-count-lost")),
        );
        audit.inner.jsonl_coalesced.lock().windows.insert(
            "s-lost".into(),
            full_window(0.0, counts(&[("throttle", "relay_busy", 4)])),
        );
        let before = jsonl_append_failed_total();
        audit.finalize_recording("s-lost", None, "ops", false);
        // The failure counter is shared by every test: wait on this
        // visit's own window, then check the counter moved.
        crate::test_support::wait_until("the count is taken and refused", || {
            audit.inner.jsonl_coalesced.lock().windows["s-lost"]
                .finished_at
                .is_some()
        })
        .await;
        crate::test_support::wait_until("the refusal is counted", || {
            jsonl_append_failed_total() > before
        })
        .await;
    }

    /// Unit + wire: the coalesced line keeps its throttle-only shape, and
    /// names each decision and reason once other refusals are counted.
    #[test]
    fn the_coalesced_line_counts_each_decision_and_reason() {
        let (kind, mut ev) = coalesced_summary("s-1", &counts(&[("throttle", "rate_limited", 4)]));
        assert_eq!(kind, AuditEventType::McpToolCallThrottled);
        assert!(ev.as_object_mut().unwrap().remove("ts").is_some());
        assert_eq!(
            ev,
            json!({"session_id": "s-1", "event": "mcp_throttle_coalesced",
                   "suppressed": 4, "window_seconds": 60})
        );
        let (kind, mut ev) = coalesced_summary(
            "s-1",
            &counts(&[
                ("throttle", "rate_limited", 4),
                ("deny", "step_inflight", 2),
                ("suspended", "session_suspended", 1),
            ]),
        );
        assert_eq!(kind, AuditEventType::McpToolCallDenied);
        assert!(ev.as_object_mut().unwrap().remove("ts").is_some());
        assert_eq!(
            ev,
            json!({"session_id": "s-1", "event": "mcp_refusals_coalesced",
            "suppressed": 7, "window_seconds": 60,
            "counts": [
                {"decision": "deny", "reason": "step_inflight", "suppressed": 2},
                {"decision": "suspended", "reason": "session_suspended", "suppressed": 1},
                {"decision": "throttle", "reason": "rate_limited", "suppressed": 4}
            ]})
        );
    }

    /// A summary the audit pipe lost (no pipe) gives its count back to
    /// the window: the next window's summary carries it, nothing is lost.
    #[tokio::test]
    async fn a_lost_summary_keeps_its_count_for_the_next_window() {
        let bare = McpAudit::with_recording_dir(temp_dir("summary-lost"));
        bare.clock().freeze(1_000.0);
        bare.inner.coalesced.lock().windows.insert(
            "s-lost".into(),
            full_window(0.0, counts(&[("throttle", "rate_limited", 5)])),
        );
        assert!(throttled_list(&bare, "s-lost").await.is_err());
        assert_eq!(
            bare.inner.coalesced.lock().windows["s-lost"].suppressed,
            counts(&[("throttle", "rate_limited", 6)]),
            "the count is back in the window, with the line that brought it"
        );
        let (tx, mut rx) = mpsc::channel(16);
        let audit = bare.with_audit_tx(tx);
        audit.clock().advance(f64::from(THROTTLE_WORM_WINDOW_SECS));
        throttled_list(&audit, "s-lost").await.unwrap();
        let got = sent_details(&mut rx);
        assert_eq!(got[0]["event"], THROTTLE_COALESCED_EVENT, "{got:?}");
        assert_eq!(got[0]["suppressed"], 6);
        // A visit that ended takes no count back: the count is logged as
        // lost, a live one takes it back.
        assert!(
            !audit
                .inner
                .coalesced
                .restore("s-gone", counts(&[("throttle", "x", 1)]))
        );
        assert!(audit.inner.coalesced.take("s-ended", 1_000.0).is_empty());
        assert_eq!(
            audit.give_back(
                "s-ended",
                counts(&[
                    ("throttle", "rate_limited", 2),
                    ("hitl_pending", "tool_approval_required", 3)
                ])
            ),
            5
        );
        assert_eq!(
            audit.give_back("s-lost", counts(&[("throttle", "rate_limited", 4)])),
            0
        );
        assert_eq!(
            audit.inner.coalesced.lock().windows["s-lost"].suppressed,
            counts(&[("throttle", "rate_limited", 4)])
        );
    }

    /// A summary refused but kept in the queue is delivered by the next
    /// drain; its count is not given back, so it is never counted twice.
    #[tokio::test]
    async fn a_queued_summary_is_delivered_once() {
        let (tx, mut rx) = mpsc::channel(1);
        let audit =
            McpAudit::with_recording_dir(temp_dir("summary-kept")).with_audit_tx(tx.clone());
        audit.set_worm_send_timeout(Duration::from_millis(10));
        audit.clock().freeze(1_000.0);
        let filler = Message::AuditEvent {
            timestamp: 0,
            event_type: AuditEventType::McpToolCallThrottled,
            user_id: None,
            session_id: None,
            source_ip: None,
            details: "{}".into(),
        };
        tx.try_send(filler).unwrap();
        audit.inner.coalesced.lock().windows.insert(
            "s-kept".into(),
            full_window(0.0, counts(&[("throttle", "rate_limited", 6)])),
        );
        assert!(throttled_list(&audit, "s-kept").await.is_err());
        assert_eq!(
            audit.inner.coalesced.lock().windows["s-kept"].suppressed,
            counts(&[("throttle", "rate_limited", 1)]),
            "only the line that brought it is still owed"
        );
        assert_eq!(audit.inner.worm.queued_len(), 1, "the summary waits");
        assert!(matches!(
            rx.recv().await,
            Some(Message::AuditEvent { timestamp: 0, .. })
        ));
        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            while let Some(Message::AuditEvent { details, .. }) = rx.recv().await {
                got.push(serde_json::from_str::<Value>(&details).unwrap());
                if got.len() == 4 {
                    break;
                }
            }
            got
        });
        throttled_list(&audit, "s-kept").await.unwrap();
        audit.clock().advance(f64::from(THROTTLE_WORM_WINDOW_SECS));
        throttled_list(&audit, "s-kept").await.unwrap();
        let got = reader.await.unwrap();
        let summaries: Vec<_> = got
            .iter()
            .filter(|d| d["event"] == THROTTLE_COALESCED_EVENT)
            .collect();
        let said: Vec<_> = summaries.iter().map(|d| &d["suppressed"]).collect();
        assert_eq!(said, [6, 1], "{got:?}");
    }

    /// Battle: refused lines racing the visit's end. The end is forced
    /// first, then a late line: it goes to the WORM log and opens no
    /// window. Then thirty-two writers race the end for real: whatever
    /// the order, no live window of the finished visit is left.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn battle_a_refused_line_racing_the_end_opens_no_window() {
        let c = RefusalCoalescer::default();
        assert!(c.take("s-late", 10.0).is_empty());
        assert_eq!(
            c.gate("s-late", "throttle", "rate_limited", 11.0),
            CoalescedWorm::Send
        );
        assert_eq!(c.lock().windows["s-late"].finished_at, Some(10.0));

        let audit = McpAudit::with_recording_dir(temp_dir("race-end")).attach_blackhole();
        let barrier = Arc::new(tokio::sync::Barrier::new(33));
        let mut writers = Vec::new();
        for _ in 0..32 {
            let (audit, barrier) = (audit.clone(), Arc::clone(&barrier));
            writers.push(tokio::spawn(async move {
                barrier.wait().await;
                for _ in 0..4 {
                    let _ = throttled_list(&audit, "s-race").await;
                }
            }));
        }
        barrier.wait().await;
        audit.finalize_recording("s-race", None, "user_terminated", false);
        for w in writers {
            w.await.unwrap();
        }
        crate::test_support::wait_until("the visit is finished", || {
            audit
                .inner
                .coalesced
                .lock()
                .windows
                .get("s-race")
                .is_some_and(|w| w.finished_at.is_some())
        })
        .await;
        let _ = throttled_list(&audit, "s-race").await;
        let st = audit.inner.coalesced.lock();
        let w = &st.windows["s-race"];
        assert!(w.finished_at.is_some() && w.suppressed.is_empty(), "{w:?}");
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig {
            cases: 64, failure_persistence: None, ..Default::default()
        })]

        /// Any sequence of retryable refused lines over two visits: at most
        /// the share per visit and window reaches the WORM log, and every
        /// line kept out is counted once, in a summary or at the end.
        #[test]
        fn every_line_kept_out_is_counted_once(
            steps in proptest::collection::vec(
                (0usize..2, 0usize..5, 0u32..40), 1..300),
        ) {
            const KINDS: [(&str, &str); 5] = [
                ("throttle", "rate_limited"),
                ("suspended", "session_suspended"),
                ("deny", "step_inflight"),
                ("hitl_pending", "tool_approval_required"),
                ("mandate_replay", "ok"),
            ];
            for (d, r) in KINDS {
                proptest::prop_assert!(is_retryable_refusal(d, r), "{} {}", d, r);
            }
            let c = RefusalCoalescer::default();
            let mut now = 0.0;
            let mut skipped: HashMap<&str, u64> = HashMap::new();
            let mut counted: HashMap<&str, u64> = HashMap::new();
            // The model's windows: (start, lines sent in it).
            let mut windows: HashMap<&str, (f64, u32)> = HashMap::new();
            for (visit, kind, gap) in steps {
                now += f64::from(gap) * 0.5;
                let sid = ["s-a", "s-b"][visit];
                let (d, r) = KINDS[kind];
                let w = windows.entry(sid).or_insert((now, 0));
                if now - w.0 >= f64::from(THROTTLE_WORM_WINDOW_SECS) {
                    *w = (now, 0);
                }
                match c.gate(sid, d, r, now) {
                    CoalescedWorm::Skip => *skipped.entry(sid).or_default() += 1,
                    CoalescedWorm::Send => w.1 += 1,
                    CoalescedWorm::SummaryThenSend(n) => {
                        *counted.entry(sid).or_default() += n.values().sum::<u64>();
                        w.1 += 1;
                    }
                }
                proptest::prop_assert!(w.1 <= THROTTLE_WORM_PER_WINDOW);
            }
            for sid in ["s-a", "s-b"] {
                *counted.entry(sid).or_default() += c.take(sid, now).values().sum::<u64>();
                proptest::prop_assert_eq!(counted.get(sid), skipped.get(sid).or(Some(&0)));
            }
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig {
            cases: 16, failure_persistence: None, ..Default::default()
        })]

        /// Any sequence of refused requests on one visit's JSONL: every
        /// policy refusal and every poll is written; at most the share per
        /// window of retryable refusals is written; every one kept out is
        /// counted once, in a coalesced line or at the end.
        #[test]
        fn the_jsonl_writes_every_policy_refusal_and_counts_every_retry(
            steps in proptest::collection::vec((0usize..7, 0u32..40), 1..200),
        ) {
            const KINDS: [(&str, &str, bool); 7] = [
                ("throttle", "rate_limited", true),
                ("throttle", "relay_busy", true),
                ("deny", "tunnel_required", true),
                ("deny", "step_inflight", true),
                ("deny", "tool_not_allowed", false),
                ("hitl_deny", "hitl_denied", false),
                ("hitl_pending", "tool_approval_required", false),
            ];
            let dir = temp_dir("jsonl-prop");
            let audit = McpAudit::with_recording(
                crate::mcp_recording::McpRecording::with_storage_base(dir.clone()),
            );
            let sid = "s-jsonl-prop";
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            rt.block_on(audit.inner.recording.open_session_at(sid, 1_700_000_000)).unwrap();
            audit.clock().freeze(1_000.0);
            let mut now = 1_000.0;
            let (mut kept_sent, mut retries) = (0u64, 0u64);
            for (kind, gap) in &steps {
                let step = f64::from(*gap) * 0.5;
                audit.clock().advance(step);
                now += step;
                let (d, r, retry) = KINDS[*kind];
                proptest::prop_assert_eq!(is_coalesced_jsonl_refusal(d, r), retry, "{} {}", d, r);
                if retry { retries += 1 } else { kept_sent += 1 }
                audit
                    .append_refusal_jsonl(sid, d, r, json!({"event": "line", "retry": retry}))
                    .unwrap();
            }
            let lines = jsonl_lines(&dir);
            let line = |retry: bool| lines.iter()
                .filter(|v| v["event"] == "line" && v["retry"] == retry).count() as u64;
            proptest::prop_assert_eq!(line(false), kept_sent);
            let counted: u64 = lines.iter()
                .filter(|v| v["event"] == THROTTLE_COALESCED_EVENT
                    || v["event"] == REFUSALS_COALESCED_EVENT)
                .map(|v| v["suppressed"].as_u64().unwrap())
                .sum::<u64>()
                + audit.inner.jsonl_coalesced.take(sid, now).values().sum::<u64>();
            proptest::prop_assert_eq!(line(true) + counted, retries);
            let st = audit.inner.jsonl_coalesced.lock();
            proptest::prop_assert!(
                st.windows.values().all(|w| w.sent <= THROTTLE_WORM_PER_WINDOW),
                "{:?}", st.windows
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Unit: once a window, finished visits past their keep and idle
    /// windows with nothing counted are forgotten; a window still holding
    /// a count stays until a summary takes it.
    #[test]
    fn the_sweep_forgets_finished_visits_and_idle_windows() {
        let c = RefusalCoalescer::default();
        assert!(c.take("s-done", 0.0).is_empty());
        c.gate("s-idle", "throttle", "rate_limited", 0.0);
        c.lock().windows.insert(
            "s-held".into(),
            full_window(0.0, counts(&[("throttle", "x", 1)])),
        );
        // Within a window of the last sweep: nothing is swept.
        c.lock().last_sweep = 100.0;
        c.gate("s-other", "throttle", "rate_limited", 2.0 * 60.0);
        assert!(c.lock().windows.contains_key("s-idle"));
        c.gate(
            "s-other",
            "throttle",
            "rate_limited",
            FINISHED_VISIT_KEEP_SECS,
        );
        let st = c.lock();
        assert!(!st.windows.contains_key("s-done"));
        assert!(!st.windows.contains_key("s-idle"));
        assert!(st.windows.contains_key("s-held"));
        assert!(st.windows.contains_key("s-other"));
    }

    /// Invariant: every retryable deny reason is one the relay really
    /// records (a typo would leave its loop uncoalesced), and the list is
    /// frozen; a `tools/call` line reaches the WORM log only through the
    /// coalescing gate.
    #[test]
    fn retryable_reasons_are_recorded_and_tool_calls_are_gated() {
        assert_eq!(
            RETRYABLE_DENY_REASONS,
            [
                "pdp_unavailable",
                "step_inflight",
                "server_unverifiable",
                "tool_definition_drift",
                "session_suspended",
                "refused_while_waiting",
                "tunnel_required",
                "relay_busy",
                "method_not_found",
                "initialize_required",
                "mission_in_progress",
            ]
        );
        let main = include_str!("main.rs");
        let memory = include_str!("mission_memory.rs");
        let relay = include_str!("relay_recheck.rs");
        let busy = include_str!("relay_busy.rs");
        for r in RETRYABLE_DENY_REASONS {
            let lit = format!("\"{r}\"");
            assert!(
                [main, relay, busy, memory]
                    .iter()
                    .any(|src| src.contains(&lit)),
                "{r}"
            );
        }
        let src = include_str!("audit.rs");
        let body = src
            .split("pub async fn record_tool_call(")
            .nth(1)
            .and_then(|b| b.split("pub async fn record_tool_call_intent(").next())
            .unwrap();
        assert!(body.contains("self.emit_worm_coalesced("), "{body}");
        assert!(!body.contains("self.emit_worm("), "{body}");
        assert!(body.contains("self.append_refusal_jsonl("), "{body}");
        assert!(!body.contains("self.append_jsonl("), "{body}");
    }

    /// Invariant: a refused request other than `tools/call` reaches the
    /// WORM log through the same coalescing gate as a refused call, and
    /// every refusal of `handle_mcp` other than a call's goes through it
    /// (never the JSONL-only `record_method` with a `deny`).
    #[test]
    fn refused_requests_reach_the_worm_through_the_coalescing_gate() {
        let src = include_str!("audit.rs");
        let body = src
            .split("pub async fn record_method_refused(")
            .nth(1)
            .and_then(|b| b.split("pub async fn record_privilege_escalation(").next())
            .unwrap();
        assert!(body.contains("self.append_refusal_jsonl("), "{body}");
        assert!(!body.contains("self.append_jsonl("), "{body}");
        assert!(body.contains("self.emit_worm_coalesced("), "{body}");
        assert!(!body.contains("self.emit_worm("), "{body}");
        let main = include_str!("main.rs");
        let prod = main.split("mod gwt_tests {").next().unwrap();
        for (i, chunk) in prod.split(".record_method(").enumerate().skip(1) {
            let call = chunk.split(';').next().unwrap_or_default();
            assert!(
                !call.contains("\"deny\"")
                    && !call.contains("\"throttle\"")
                    && !call.contains("decision, \"reason\": reason"),
                "record_method #{i} records a refusal: use record_method_refusal: {call}"
            );
        }
    }

    /// Invariant: only the result of a call already announced, and the
    /// one count of the refusals a visit's JSONL coalesced, written as it
    /// ends, write past the recording's cap; every visit's request is
    /// checked against the cap before it is served.
    #[test]
    fn only_an_announced_result_writes_past_the_cap() {
        let src = include_str!("audit.rs");
        let prod = src.split("#[cfg(test)]\nmod tests").next().unwrap();
        assert_eq!(prod.matches(".append_owed(").count(), 2);
        let finalize = prod
            .split("pub fn finalize_recording(")
            .nth(1)
            .and_then(|b| b.split("this.inner.recording.finalize(").next())
            .unwrap();
        assert_eq!(finalize.matches(".append_owed(").count(), 1, "{finalize}");
        assert!(finalize.contains("jsonl_coalesced"), "{finalize}");
        let body = prod
            .split("pub async fn record_tool_call_result(")
            .nth(1)
            .and_then(|b| b.split("pub async fn record_tool_definition_drift(").next())
            .unwrap();
        assert!(body.contains(".append_owed("), "{body}");
        let main = include_str!("main.rs");
        let prod_main = main.split("mod gwt_tests {").next().unwrap();
        assert_eq!(prod_main.matches(".append_owed(").count(), 0);
        let resolve = prod_main
            .split("fn resolve_session(")
            .nth(1)
            .and_then(|b| b.split("\n    }\n").next())
            .unwrap();
        assert!(resolve.contains("self.audit.recording_full("), "{resolve}");
        let rec = include_str!("mcp_recording.rs");
        let prod_rec = rec.split("#[cfg(test)]\nmod tests").next().unwrap();
        assert_eq!(
            prod_rec
                .matches("self.append(session_id, event, false)")
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn append_redacts_token_before_disk() {
        let dir =
            std::env::temp_dir().join(format!("vauban-mcp-audit-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let audit = McpAudit::with_recording_dir(dir.clone()).attach_blackhole();
        audit
            .record_session_opened("sess-1", None, json!({}), 1_700_000_000)
            .await
            .unwrap();
        audit
            .record_tool_call(
                "sess-1",
                None,
                "read_file",
                "allow",
                "ok",
                Some(&json!({ "path": "a", "token": "SECRET" })),
                Some(&json!({ "content": "x", "api_key": "k" })),
            )
            .await
            .unwrap();
        // Find session.mcp.jsonl under YYYY/MM/sess-1/
        let found = walkdir_jsonl(&dir)
            .into_iter()
            .find(|p| p.parent().and_then(|d| d.file_name()) == Some("sess-1".as_ref()));
        let text = fs::read_to_string(found.expect("jsonl written")).unwrap();
        assert!(!text.contains("SECRET"));
        assert!(!text.contains("\"api_key\":\"k\""));
        assert!(text.contains("***"));
        assert!(text.contains("\"decision\":\"allow\""));
        let _ = fs::remove_dir_all(&dir);
    }

    fn walkdir_jsonl(dir: &Path) -> Vec<std::path::PathBuf> {
        let mut out = Vec::new();
        let Ok(rd) = fs::read_dir(dir) else {
            return out;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(walkdir_jsonl(&p));
            } else if p.file_name().and_then(|n| n.to_str()) == Some("session.mcp.jsonl") {
                out.push(p);
            }
        }
        out
    }

    async fn refusing_lease_audit() -> McpAudit {
        let (tx, mut rx) = mpsc::channel::<RecordingLeaseReq>(4);
        tokio::spawn(async move {
            while let Some(req) = rx.recv().await {
                let _ = req.reply.send(Err("test lease refused".into()));
            }
        });
        let dir = std::env::temp_dir().join(format!(
            "vauban-mcp-lease-fail-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let rec = crate::mcp_recording::McpRecording::with_storage_base_and_lease(dir, tx);
        McpAudit::with_recording(rec)
    }

    /// A call that ran while its visit's recording was sealed (the visit
    /// ended, its recording full) keeps its result in the WORM log, with
    /// why the JSONL misses it; the caller still learns the line failed.
    #[tokio::test]
    async fn a_result_after_the_seal_still_reaches_the_worm() {
        let (tx, mut rx) = mpsc::channel(4);
        let audit = refusing_lease_audit().await.with_audit_tx(tx);
        let err = audit
            .record_tool_call_result(
                "sess-sealed",
                Some("u1"),
                "echo",
                ToolCallOutcome::Ok,
                "ok",
                Some(&json!({"content": []})),
                &json!(1),
            )
            .await
            .expect_err("no recording is open");
        let mut got = None;
        while let Ok(Message::AuditEvent {
            event_type,
            details,
            ..
        }) = rx.try_recv()
        {
            got = Some((event_type, serde_json::from_str::<Value>(&details).unwrap()));
        }
        let (event_type, details) = got.expect("the result reaches the WORM log");
        assert_eq!(event_type, AuditEventType::McpToolCallAllowed);
        assert_eq!(details["phase"], "result", "{details}");
        assert_eq!(details["outcome"], "ok", "{details}");
        assert_eq!(details["jsonl_error"], err.to_string(), "{details}");
        // The lease stub ends once the recording that held its channel goes.
        drop(audit);
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(walkdir_jsonl(Path::new("/nonexistent/vauban-mcp-none")).is_empty());
    }

    #[tokio::test]
    async fn record_session_opened_fails_when_lease_refused() {
        let audit = refusing_lease_audit().await;
        let err = audit
            .record_session_opened("sess-f3", None, json!({}), 1_767_139_200)
            .await
            .expect_err("hop 1 must fail-closed if JSONL/cast cannot open");
        assert!(
            err.to_string().contains("lease") || err.kind() == std::io::ErrorKind::Other,
            "{err}"
        );
    }

    #[tokio::test]
    async fn record_tool_call_fails_when_lease_session_missing() {
        let audit = refusing_lease_audit().await;
        let err = audit
            .record_tool_call(
                "sess-f5",
                None,
                "delete_vm",
                "deny",
                "tool_not_allowed",
                None,
                None,
            )
            .await
            .expect_err("deny JSONL must fail-closed without an open recording");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }

    /// A directory of its own for each call. The process id and the
    /// clock are not enough: tests run in parallel in one process, and
    /// two of them asking within the clock's resolution got the same
    /// directory, then removed it under each other.
    fn temp_dir(tag: &str) -> std::path::PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "vauban-mcp-{tag}-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ))
    }

    async fn two_phase_audit(sid: &str) -> (McpAudit, mpsc::Receiver<Message>, std::path::PathBuf) {
        let dir = temp_dir("two-phase");
        let (tx, rx) = mpsc::channel(16);
        let audit = McpAudit::with_recording(
            crate::mcp_recording::McpRecording::with_storage_base(dir.clone()),
        )
        .with_audit_tx(tx);
        audit
            .record_session_opened(sid, Some("u1"), json!({}), 1_767_139_200)
            .await
            .unwrap();
        (audit, rx, dir)
    }

    /// The WORM seal of a capped recording tells auditors it is partial,
    /// why it ended, and how many events were refused; the result of a
    /// call already announced is written past the cap (the visit's own
    /// line and its WORM line).
    #[tokio::test]
    async fn a_capped_recording_is_sealed_partial_in_the_worm() {
        let sid = "17171717-3434-5656-7878-909090909090";
        let dir = temp_dir("capped-seal");
        let (tx, mut rx) = mpsc::channel(16);
        let audit = McpAudit::with_recording(
            crate::mcp_recording::McpRecording::with_storage_base(dir.clone()).with_max_bytes(600),
        )
        .with_audit_tx(tx);
        audit
            .record_session_opened(sid, Some("u1"), json!({}), 1_767_139_200)
            .await
            .unwrap();
        let args = json!({"msg": "a".repeat(200)});
        audit
            .record_tool_call_intent(
                sid,
                Some("u1"),
                "echo",
                "allow",
                Some(&args),
                Default::default(),
            )
            .await
            .unwrap();
        audit
            .record_tool_call_result(
                sid,
                Some("u1"),
                "echo",
                ToolCallOutcome::UpstreamError,
                "upstream_http_error",
                Some(&json!({"error": "b".repeat(800)})),
                &json!(1),
            )
            .await
            .expect("an owed result is written past the cap");
        let refused = audit
            .record_tool_call_intent(
                sid,
                Some("u1"),
                "echo",
                "allow",
                Some(&args),
                Default::default(),
            )
            .await
            .unwrap_err();
        assert_eq!(refused.to_string(), "recording_limit");
        assert!(audit.recording_full(sid));
        let _ = sent_details(&mut rx);
        audit.finalize_recording(sid, Some("u1"), "recording_limit", false);
        let mut seal = None;
        for _ in 0..500 {
            if let Ok(Message::AuditEvent {
                event_type: AuditEventType::McpRecordingFinalized,
                details,
                ..
            }) = rx.try_recv()
            {
                seal = Some(serde_json::from_str::<Value>(&details).unwrap());
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let seal = seal.expect("the seal reaches the WORM log");
        assert_eq!(seal["partial"], true, "{seal}");
        assert_eq!(seal["reason"], "recording_limit", "{seal}");
        assert_eq!(seal["refused_events"], 1, "{seal}");
        let lines = jsonl_lines(&dir);
        assert_eq!(
            lines.iter().filter(|v| v["phase"] == "result").count(),
            1,
            "{lines:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    fn worm_types(rx: &mut mpsc::Receiver<Message>) -> Vec<AuditEventType> {
        let mut out = Vec::new();
        while let Ok(Message::AuditEvent { event_type, .. }) = rx.try_recv() {
            out.push(event_type);
        }
        out
    }

    fn jsonl_lines(dir: &Path) -> Vec<Value> {
        let path = walkdir_jsonl(dir).into_iter().next().expect("jsonl");
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn outcome_labels() {
        assert_eq!(ToolCallOutcome::Ok.as_str(), "ok");
        assert_eq!(ToolCallOutcome::UpstreamError.as_str(), "upstream_error");
        assert_eq!(ToolCallOutcome::Timeout.as_str(), "timeout");
    }

    #[test]
    fn scalar_response_is_digested() {
        let r = redact_response(&json!("plain text"));
        assert_eq!(r["byte_length"], 12);
        assert!(r["blake3"].as_str().unwrap().len() == 64);
        assert_eq!(redact_response(&json!({"token": "t"}))["token"], "***");
    }

    #[tokio::test]
    async fn intent_then_ok_result_is_two_lines_one_worm_event() {
        let (audit, mut rx, dir) = two_phase_audit("sess-2p-ok").await;
        audit
            .record_tool_call_intent(
                "sess-2p-ok",
                Some("u1"),
                "create_task",
                "allow",
                Some(&json!({ "title": "x", "password": "p" })),
                Default::default(),
            )
            .await
            .unwrap();
        audit
            .record_tool_call_result(
                "sess-2p-ok",
                Some("u1"),
                "create_task",
                ToolCallOutcome::Ok,
                "ok",
                Some(&json!({ "result": { "ok": true } })),
                &json!(1),
            )
            .await
            .unwrap();
        let lines = jsonl_lines(&dir);
        let calls: Vec<&Value> = lines
            .iter()
            .filter(|l| l["event"] == "tools/call")
            .collect();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0]["phase"], "intent");
        assert_eq!(calls[0]["decision"], "allow");
        assert_eq!(calls[0]["args"]["password"], "***");
        assert!(calls[0].get("response").is_none());
        assert_eq!(calls[1]["phase"], "result");
        assert_eq!(calls[1]["outcome"], "ok");
        assert_eq!(calls[1]["response"]["result"]["ok"], true);
        assert_eq!(
            worm_types(&mut rx),
            vec![
                AuditEventType::McpSessionOpened,
                AuditEventType::McpToolCallAllowed
            ]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn failed_result_emits_upstream_failed_worm_event() {
        let (audit, mut rx, dir) = two_phase_audit("sess-2p-ko").await;
        let _ = worm_types(&mut rx);
        for outcome in [ToolCallOutcome::Timeout, ToolCallOutcome::UpstreamError] {
            audit
                .record_tool_call_result(
                    "sess-2p-ko",
                    None,
                    "t",
                    outcome,
                    "upstream_timeout",
                    None,
                    &json!(1),
                )
                .await
                .unwrap();
        }
        assert_eq!(
            worm_types(&mut rx),
            vec![
                AuditEventType::McpToolCallUpstreamFailed,
                AuditEventType::McpToolCallUpstreamFailed
            ]
        );
        let outcomes: Vec<Value> = jsonl_lines(&dir)
            .into_iter()
            .filter(|l| l["phase"] == "result")
            .map(|l| l["outcome"].clone())
            .collect();
        assert_eq!(outcomes, vec![json!("timeout"), json!("upstream_error")]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn every_record_helper_writes_jsonl_and_worm() {
        let (audit, mut rx, dir) = two_phase_audit("sess-helpers").await;
        assert_eq!(audit.recording_dir(), dir.as_path());
        let sid = "sess-helpers";
        audit
            .record_privilege_escalation(sid, Some("u1"), json!({ "tool": "x" }))
            .await
            .unwrap();
        audit
            .record_privilege_escalation(sid, None, json!("not-an-object"))
            .await
            .unwrap();
        audit
            .record_envelope_threshold(sid, None, 5, 4, 60)
            .await
            .unwrap();
        audit
            .record_session_suspended(sid, None, "manual", Some("admin"))
            .await
            .unwrap();
        audit
            .record_session_resumed(sid, None, "admin")
            .await
            .unwrap();
        audit
            .record_hitl_pending(sid, None, "p1", "t", "b3", "2026-01-01T00:00:00Z")
            .await
            .unwrap();
        audit
            .record_hitl_decided(sid, None, "p1", "approve", "admin", "m1", "d1", None)
            .await
            .unwrap();
        audit
            .record_hitl_expired(sid, None, "p2", "t")
            .await
            .unwrap();
        audit
            .record_clientinfo_drift(sid, None, "a/1", "b/2")
            .await
            .unwrap();
        audit.record_method(sid, "ping", json!({ "x": 1 })).unwrap();
        audit.record_method(sid, "ping", json!(null)).unwrap();
        let events: Vec<String> = jsonl_lines(&dir)
            .iter()
            .filter_map(|l| l["event"].as_str().map(str::to_string))
            .collect();
        for want in [
            "privilege_escalation_attempt",
            "mcp_envelope_threshold",
            "mcp_hitl_decided",
            "mcp_hitl_expired",
            "mcp_clientinfo_drift",
            "ping",
        ] {
            assert!(events.iter().any(|e| e == want), "{want} in {events:?}");
        }
        let types = worm_types(&mut rx);
        for want in [
            AuditEventType::McpPrivilegeEscalationAttempt,
            AuditEventType::McpEnvelopeThreshold,
            AuditEventType::McpSessionSuspended,
            AuditEventType::McpSessionResumed,
            AuditEventType::McpHitlPending,
            AuditEventType::McpHitlDecided,
            AuditEventType::McpHitlExpired,
            AuditEventType::McpClientinfoDrift,
        ] {
            assert!(types.contains(&want), "{want:?}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// Wire: the corrections of a resume and of a HITL decision recorded
    /// but not applied, as an auditor reads them in the JSONL and the
    /// WORM log (literals frozen).
    #[tokio::test]
    async fn not_applied_corrections_keep_their_wire_shape() {
        let (audit, mut rx, dir) = two_phase_audit("sess-fix").await;
        let sid = "sess-fix";
        audit
            .record_session_resume_not_applied(sid, Some("u1"), "ops-1")
            .await
            .unwrap();
        audit
            .record_hitl_decided_not_applied(sid, None, "p1", "deny", "admin")
            .await
            .unwrap();
        let lines = jsonl_lines(&dir);
        let find = |name: &str| {
            let mut v = lines
                .iter()
                .find(|l| l["event"] == name)
                .unwrap_or_else(|| panic!("no {name}"))
                .clone();
            v.as_object_mut().unwrap().remove("ts");
            v
        };
        assert_eq!(
            find("mcp_session_resume_not_applied"),
            json!({"session_id": "sess-fix", "event": "mcp_session_resume_not_applied",
                   "actor_user_id": "ops-1"})
        );
        assert_eq!(
            find("mcp_hitl_decided_not_applied"),
            json!({"session_id": "sess-fix", "event": "mcp_hitl_decided_not_applied",
                   "pending_id": "p1", "decision": "deny", "actor_user_id": "admin"})
        );
        let types = worm_types(&mut rx);
        assert!(types.contains(&AuditEventType::McpSessionResumed));
        assert!(types.contains(&AuditEventType::McpHitlDecided));
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn worm_closed_or_detached_returns_promptly() {
        let (audit, rx) = worm_audit(1);
        emit(&audit).await.unwrap();
        drop(rx);
        let err = tokio::time::timeout(Duration::from_secs(2), emit(&audit))
            .await
            .expect("closed channel must not block the caller");
        assert!(err.is_err());
        assert!(
            audit.inner.worm.queued_len() >= 1,
            "refused event stays queued"
        );
        let err = McpAudit::from_env(None)
            .emit_worm(AuditEventType::McpHitlExpired, None, None, json!({}))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotConnected);
    }

    fn worm_audit(cap: usize) -> (McpAudit, mpsc::Receiver<Message>) {
        let (tx, rx) = mpsc::channel(cap);
        let audit = McpAudit::with_recording(
            crate::mcp_recording::McpRecording::with_storage_base(temp_dir("worm")),
        )
        .with_audit_tx(tx);
        (audit, rx)
    }

    async fn emit(audit: &McpAudit) -> std::io::Result<()> {
        audit
            .emit_worm(AuditEventType::McpHitlExpired, None, None, json!({}))
            .await
    }

    async fn until(mut done: impl FnMut() -> bool) {
        for _ in 0..200 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("condition not reached");
    }

    /// A full Audit queue delays events, in order, instead of
    /// discarding them; once drained the fast path is used again.
    #[tokio::test]
    async fn worm_full_queue_waits_and_keeps_order() {
        let (audit, mut rx) = worm_audit(1);
        let writer = audit.clone();
        let emitter = tokio::spawn(async move {
            for _ in 0..4 {
                emit(&writer).await.unwrap();
            }
        });
        let mut stamps = Vec::new();
        for _ in 0..4 {
            match tokio::time::timeout(Duration::from_secs(5), rx.recv()).await {
                Ok(Some(Message::AuditEvent { timestamp, .. })) => stamps.push(timestamp),
                other => panic!("expected AuditEvent, got {other:?}"),
            }
        }
        emitter.await.unwrap();
        assert!(stamps.windows(2).all(|w| w[0] < w[1]), "{stamps:?}");
        assert_eq!(audit.worm_dropped(), 0);
        let worm = Arc::clone(&audit.inner.worm);
        until(|| !worm.lock().running).await;
        emit(&audit).await.unwrap();
        assert!(rx.try_recv().is_ok(), "fast path after drain");
    }

    #[tokio::test]
    async fn worm_timeout_or_close_refuses_and_keeps_the_event() {
        let (audit, mut rx) = worm_audit(1);
        audit.set_worm_send_timeout(Duration::from_millis(30));
        emit(&audit).await.unwrap();
        let err = tokio::time::timeout(Duration::from_secs(2), emit(&audit))
            .await
            .expect("timeout must return");
        assert!(err.is_err(), "full pipe refuses");
        assert!(audit.worm_dropped() >= 1);
        assert!(
            audit.inner.worm.queued_len() >= 1,
            "timed-out event stays at the head"
        );
        let _ = rx.recv().await;
        audit.set_worm_send_timeout(Duration::from_secs(5));
        let retry = {
            let audit = audit.clone();
            tokio::spawn(async move { emit(&audit).await })
        };
        assert!(
            rx.recv().await.is_some(),
            "kept event is sent once there is room"
        );
        assert!(rx.recv().await.is_some(), "the retry follows it");
        retry.await.unwrap().unwrap();

        let (audit, rx) = worm_audit(1);
        emit(&audit).await.unwrap();
        let pending = {
            let audit = audit.clone();
            tokio::spawn(async move { emit(&audit).await })
        };
        drop(rx);
        let err = tokio::time::timeout(Duration::from_secs(2), pending)
            .await
            .expect("close must not block")
            .unwrap();
        assert!(err.is_err());
        assert!(audit.inner.worm.queued_len() >= 1);

        let (audit, rx) = worm_audit(1);
        drop(rx);
        let err = emit(&audit).await.unwrap_err();
        assert!(err.to_string().contains("closed"));
        assert_eq!(audit.worm_dropped(), 1, "closed channel on the fast path");
        assert_eq!(audit.inner.worm.queued_len(), 1, "parked, not discarded");
    }

    /// Emit `per` events from each of `tasks` tasks released together.
    /// Each call reports whether the audit pipe accepted it.
    async fn emit_race(audit: &McpAudit, tasks: usize, per: usize) -> Vec<std::io::Result<()>> {
        let barrier = Arc::new(tokio::sync::Barrier::new(tasks));
        let handles: Vec<_> = (0..tasks)
            .map(|t| {
                let (audit, barrier) = (audit.clone(), Arc::clone(&barrier));
                tokio::spawn(async move {
                    barrier.wait().await;
                    let mut out = Vec::with_capacity(per);
                    for i in 0..per {
                        out.push(
                            audit
                                .emit_worm(
                                    AuditEventType::McpHitlExpired,
                                    None,
                                    None,
                                    json!({ "t": t, "i": i }),
                                )
                                .await,
                        );
                        tokio::task::yield_now().await;
                    }
                    out
                })
            })
            .collect();
        let mut all = Vec::new();
        for h in handles {
            all.extend(h.await.unwrap());
        }
        all
    }

    fn task_seq(msg: &Message) -> (u64, u64) {
        let Message::AuditEvent { details, .. } = msg else {
            panic!("expected AuditEvent, got {msg:?}");
        };
        let v: Value = serde_json::from_str(details).unwrap();
        (v["t"].as_u64().unwrap(), v["i"].as_u64().unwrap())
    }

    /// Battle: many emitters against a one-slot Audit queue. Nothing is
    /// refused while the reader keeps up, and each emitter's events arrive
    /// in the order it emitted them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn battle_worm_overflow_keeps_order_under_contention() {
        let (audit, mut rx) = worm_audit(1);
        let (tasks, per) = (8usize, 64usize);
        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            while got.len() < tasks * per {
                match tokio::time::timeout(Duration::from_secs(10), rx.recv()).await {
                    Ok(Some(m)) => got.push(task_seq(&m)),
                    other => panic!("reader stalled after {}: {other:?}", got.len()),
                }
            }
            got
        });
        let results = emit_race(&audit, tasks, per).await;
        let got = reader.await.unwrap();
        assert!(results.iter().all(|r| r.is_ok()), "reader kept up");
        assert_eq!(audit.worm_dropped(), 0);
        let mut next = vec![0u64; tasks];
        for (t, i) in got {
            assert_eq!(i, next[t as usize], "task {t} reordered");
            next[t as usize] += 1;
        }
    }

    /// Battle: the reader drops the pipe mid-stream. Every emit either was
    /// accepted by `send` or the caller was refused. Refused events stay queued.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn battle_worm_closed_channel_refuses_without_discarding() {
        let (audit, mut rx) = worm_audit(1);
        let (tasks, per) = (8usize, 32usize);
        let reader = tokio::spawn(async move {
            let mut n = 0u64;
            while n < 40 {
                if rx.recv().await.is_none() {
                    break;
                }
                n += 1;
            }
            drop(rx);
            n
        });
        let results = emit_race(&audit, tasks, per).await;
        let delivered = reader.await.unwrap();
        let ok = results.iter().filter(|r| r.is_ok()).count();
        let err = results.iter().filter(|r| r.is_err()).count();
        assert_eq!(ok + err, tasks * per);
        assert!(err > 0, "closing the pipe must refuse the rest");
        assert!(delivered <= ok as u64);
        assert_eq!(audit.worm_dropped(), err as u64);
        assert_eq!(audit.inner.worm.queued_len(), err);
    }

    #[test]
    fn worm_overflow_refuses_without_entering() {
        let (audit, _rx) = worm_audit(1);
        fn block_on<F: std::future::Future>(fut: F) -> F::Output {
            let mut fut = std::pin::pin!(fut);
            let waker = std::task::Waker::noop();
            let mut cx = std::task::Context::from_waker(waker);
            match fut.as_mut().poll(&mut cx) {
                std::task::Poll::Ready(v) => v,
                std::task::Poll::Pending => panic!("no-runtime path must not wait"),
            }
        }
        block_on(emit(&audit)).unwrap();
        for _ in 0..WORM_OVERFLOW_MAX {
            assert!(block_on(emit(&audit)).is_err());
        }
        assert_eq!(audit.inner.worm.queued_len(), WORM_OVERFLOW_MAX);
        let before = audit.worm_dropped();
        assert!(
            block_on(emit(&audit)).is_err(),
            "a full queue does not take the new event"
        );
        assert_eq!(audit.inner.worm.queued_len(), WORM_OVERFLOW_MAX);
        assert_eq!(audit.worm_dropped(), before + 1);
    }

    #[test]
    fn worm_full_without_runtime_is_refused_and_kept() {
        let (audit, _rx) = worm_audit(1);
        fn block_on<F: std::future::Future>(fut: F) -> F::Output {
            let mut fut = std::pin::pin!(fut);
            let waker = std::task::Waker::noop();
            let mut cx = std::task::Context::from_waker(waker);
            match fut.as_mut().poll(&mut cx) {
                std::task::Poll::Ready(v) => v,
                std::task::Poll::Pending => panic!("no-runtime path must not wait"),
            }
        }
        block_on(emit(&audit)).unwrap();
        let err = block_on(emit(&audit)).unwrap_err();
        assert!(err.to_string().contains("runtime"));
        assert_eq!(audit.worm_dropped(), 1);
        assert_eq!(audit.inner.worm.queued_len(), 1);
        assert!(!audit.inner.worm.lock().running);
    }

    #[tokio::test]
    async fn worm_poisoned_overflow_lock_still_delivers() {
        let (audit, mut rx) = worm_audit(1);
        let worm = Arc::clone(&audit.inner.worm);
        let _ = std::thread::spawn(move || {
            let _g = worm.state.lock().unwrap();
            panic!("poison");
        })
        .join();
        emit(&audit).await.unwrap();
        assert_eq!(audit.worm_dropped(), 0, "a poisoned lock is recovered");
        assert!(rx.recv().await.is_some());
    }

    /// Source shape: a refused event is not cleared out of the queue, and
    /// production `emit_worm` does not return after a silent skip.
    #[test]
    fn worm_source_does_not_drop_a_queued_event() {
        let src = include_str!("audit.rs");
        let prod = src.split("mod tests").next().unwrap_or(src);
        assert!(!prod.contains("queue.clear()"));
        assert!(!prod.contains("WORM emit skipped"));
        assert!(src.contains("fn emit_worm"));
        assert!(src.contains("push_front(queued)"));
    }

    #[tokio::test]
    async fn session_open_fails_closed_when_jsonl_is_not_writable() {
        let (tx, mut rx) = mpsc::channel::<RecordingLeaseReq>(4);
        let base = temp_dir("ro-jsonl");
        let lease_base = base.clone();
        tokio::spawn(async move {
            while let Some(req) = rx.recv().await {
                let path = lease_base.join(&req.relative_path);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)
                    .unwrap();
                let read_only = req.relative_path.ends_with(".jsonl");
                let f = fs::OpenOptions::new()
                    .read(true)
                    .append(!read_only)
                    .open(&path)
                    .map_err(|e| e.to_string());
                let _ = req.reply.send(f);
            }
        });
        let audit = McpAudit::with_recording(
            crate::mcp_recording::McpRecording::with_storage_base_and_lease(base.clone(), tx),
        );
        audit
            .record_session_opened("sess-ro", None, json!({}), 1_767_139_200)
            .await
            .expect_err("session_open line must be synced");
        let err = audit
            .record_tool_call_intent("sess-ro", None, "t", "allow", None, Default::default())
            .await
            .expect_err("recording aborted after failed session_open");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn finalize_emits_once_then_noops() {
        let (audit, mut rx, dir) = two_phase_audit("sess-fin").await;
        let _ = worm_types(&mut rx);
        audit.finalize_recording("sess-fin", Some("u1"), "terminate", false);
        let first = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
            .await
            .unwrap();
        assert!(matches!(
            first,
            Some(Message::AuditEvent {
                event_type: AuditEventType::McpRecordingFinalized,
                ..
            })
        ));
        let _ = fs::remove_dir_all(&dir);

        let (tx, mut rx) = mpsc::channel(4);
        let leased = refusing_lease_audit().await.with_audit_tx(tx);
        leased.finalize_recording("sess-fin", Some("u1"), "terminate", false);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(300), rx.recv())
                .await
                .is_err(),
            "lease mode: finalize of a closed recording must not emit"
        );
    }

    /// A stand-in for vauban-audit on the real pipe: `answer` says what it
    /// does with the n-th seal (`None`: nothing). Gives the seals it reads.
    fn seals_answered(
        audit: McpAudit,
        answer: impl Fn(usize, &shared::ipc::IpcChannel, u64) + Send + 'static,
    ) -> (McpAudit, std::sync::mpsc::Receiver<Value>) {
        let (audit_side, proxy_side) = shared::ipc::IpcChannel::pair().unwrap();
        let writer = spawn_audit_writer(proxy_side, &audit);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut n = 0;
            while let Ok(Message::AuditEvent {
                timestamp,
                event_type,
                details,
                ..
            }) = audit_side.recv()
            {
                if event_type != AuditEventType::McpRecordingFinalized {
                    let _ = audit_side.send(&Message::AuditAck { timestamp });
                    continue;
                }
                n += 1;
                answer(n, &audit_side, timestamp);
                if tx.send(serde_json::from_str(&details).unwrap()).is_err() {
                    return;
                }
            }
        });
        (audit.with_audit_tx(writer), rx)
    }

    async fn sealed_visit(audit: &McpAudit, sid: &str) -> Duration {
        audit
            .record_session_opened(sid, Some("u1"), json!({}), 1_767_139_200)
            .await
            .unwrap();
        let ended = std::time::Instant::now();
        audit.finalize_recording(sid, Some("u1"), "terminate", false);
        audit.sealed().await;
        ended.elapsed()
    }

    /// vauban-audit refuses the line of a seal, then accepts it: the line is
    /// sent again until it is written, once, and the stop of the proxy does
    /// not wait for it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn e2e_a_seal_the_audit_refuses_is_sent_again_until_written() {
        let dir = temp_dir("seal-nack");
        let (audit, seals) = seals_answered(
            McpAudit::with_recording_dir(dir.clone()),
            |n, pipe, timestamp| {
                let answer = if n < 3 {
                    Message::AuditNack {
                        timestamp,
                        error: "disk full".into(),
                    }
                } else {
                    Message::AuditAck { timestamp }
                };
                pipe.send(&answer).unwrap();
            },
        );
        let stop = sealed_visit(&audit, "s-nack").await;
        assert!(stop < Duration::from_secs(1), "{stop:?}");
        let mut got = Vec::new();
        while got.len() < 3 {
            got.push(seals.recv_timeout(Duration::from_secs(10)).expect("again"));
        }
        assert!(got.iter().all(|s| *s == got[0]), "the same line: {got:?}");
        let more =
            tokio::task::spawn_blocking(move || seals.recv_timeout(SEAL_RETRY_FIRST * 5).is_ok());
        assert!(!more.await.unwrap(), "written: not sent again");
        let _ = fs::remove_dir_all(&dir);
    }

    /// vauban-audit answers late: the line is not sent twice, and the stop
    /// waits the bounded time for it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn limit_a_seal_answered_late_is_written_once() {
        let dir = temp_dir("seal-late");
        let late = SEAL_ANSWER_WAIT + Duration::from_millis(500);
        let (audit, seals) = seals_answered(
            McpAudit::with_recording_dir(dir.clone()),
            move |_, pipe, timestamp| {
                std::thread::sleep(late);
                pipe.send(&Message::AuditAck { timestamp }).unwrap();
            },
        );
        let stop = sealed_visit(&audit, "s-late").await;
        assert!(stop >= SEAL_ANSWER_WAIT && stop < late, "{stop:?}");
        assert_eq!(seals.recv_timeout(late).unwrap()["session_id"], "s-late");
        let more =
            tokio::task::spawn_blocking(move || seals.recv_timeout(SEAL_RETRY_FIRST * 3).is_ok());
        assert!(!more.await.unwrap(), "one line");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A seal kept while the pipe was full leaves once there is room, with
    /// no other event to push it.
    #[tokio::test]
    async fn a_seal_kept_during_an_outage_leaves_alone() {
        let dir = temp_dir("seal-kept");
        let (tx, mut rx) = mpsc::channel(1);
        let audit = McpAudit::with_recording_dir(dir.clone()).with_audit_tx(tx.clone());
        audit.set_worm_send_timeout(Duration::from_millis(50));
        audit
            .record_session_opened("s-kept", Some("u1"), json!({}), 1_767_139_200)
            .await
            .unwrap();
        // The open's own line fills the channel: vauban-audit is stuck.
        audit.finalize_recording("s-kept", Some("u1"), "terminate", false);
        audit.sealed().await;
        assert!(audit.worm_dropped() > 0, "its caller was told");
        rx.recv().await.expect("the open");
        let seal = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("the seal leaves by itself")
            .unwrap();
        assert!(
            matches!(
                seal,
                Message::AuditEvent {
                    event_type: AuditEventType::McpRecordingFinalized,
                    ..
                }
            ),
            "{seal:?}"
        );
        let again = tokio::time::timeout(SEAL_RETRY_FIRST * 2, rx.recv()).await;
        assert!(again.is_err(), "once: {again:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// vauban-audit gone for good: a seal is not sent for ever, and the log
    /// names the recording that has none.
    #[tokio::test]
    async fn a_seal_without_an_audit_channel_is_given_up_and_named() {
        let (_guard, logs) = crate::test_support::capture_logs();
        let dir = temp_dir("seal-gone");
        let (tx, mut rx) = mpsc::channel(8);
        let audit = McpAudit::with_recording_dir(dir.clone()).with_audit_tx(tx);
        audit.set_worm_send_timeout(Duration::from_millis(50));
        audit
            .record_session_opened("s-gone", Some("u1"), json!({}), 1_767_139_200)
            .await
            .unwrap();
        rx.recv().await.expect("the open");
        drop(rx);
        audit.finalize_recording("s-gone", Some("u1"), "terminate", false);
        audit.sealed().await;
        // The answer is waited for one minute: the clock jumps over it.
        tokio::time::pause();
        tokio::time::sleep(SEAL_RETRY_LAST * 2).await;
        let text = logs.text();
        let lost = text
            .lines()
            .filter(|l| l.contains("seal lost: vauban-audit is gone"));
        assert_eq!(lost.count(), 1, "{text}");
        assert!(text.contains("session_id=s-gone"), "{text}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_channel_from_env() {
        unsafe {
            std::env::remove_var("VAUBAN_AUDIT_IPC_READ");
            std::env::remove_var("VAUBAN_AUDIT_IPC_WRITE");
        }
        assert!(open_audit_channel().is_none());
    }

    /// `park_locked` runs on the fast path, where the queue is empty; its
    /// own cap still refuses when called on a full queue.
    #[test]
    fn worm_park_on_a_full_queue_refuses_without_growing() {
        let (audit, mut rx) = worm_audit(1);
        fn block_on<F: std::future::Future>(fut: F) -> F::Output {
            let mut fut = std::pin::pin!(fut);
            let waker = std::task::Waker::noop();
            let mut cx = std::task::Context::from_waker(waker);
            match fut.as_mut().poll(&mut cx) {
                std::task::Poll::Ready(v) => v,
                std::task::Poll::Pending => panic!("no-runtime path must not wait"),
            }
        }
        block_on(emit(&audit)).unwrap();
        let msg = rx.try_recv().unwrap();
        block_on(emit(&audit)).unwrap();
        for _ in 0..WORM_OVERFLOW_MAX {
            assert!(block_on(emit(&audit)).is_err());
        }
        let before = audit.worm_dropped();
        let worm = &audit.inner.worm;
        let mut st = worm.lock();
        assert!(!worm.park_locked(&mut st, AuditEventType::McpHitlExpired, msg));
        assert_eq!(st.queue.len(), WORM_OVERFLOW_MAX);
        drop(st);
        assert_eq!(audit.worm_dropped(), before + 1);
    }

    /// A waiter whose queued event disappears without an answer is
    /// refused, not left hanging.
    #[tokio::test]
    async fn worm_waiter_dropped_by_the_drain_is_refused() {
        let (audit, _rx) = worm_audit(1);
        audit.inner.worm.lock().running = true;
        let waiter = {
            let audit = audit.clone();
            tokio::spawn(async move { emit(&audit).await })
        };
        until(|| audit.inner.worm.queued_len() == 1).await;
        audit.inner.worm.lock().queue.clear();
        let err = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("the waiter must not hang")
            .unwrap()
            .unwrap_err();
        assert!(err.to_string().contains("dropped the waiter"), "{err}");
    }

    /// Finalizing with the Audit pipe gone: the WORM event is refused and
    /// counted, the recording is still closed.
    #[tokio::test]
    async fn finalize_with_audit_gone_is_refused_and_counted() {
        let (audit, rx, dir) = two_phase_audit("sess-fin-gone").await;
        drop(rx);
        let before = audit.worm_dropped();
        audit.finalize_recording("sess-fin-gone", Some("u1"), "terminate", false);
        until(|| audit.worm_dropped() > before).await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_worm_event_over_the_pipe_keeps_its_short_fields_and_digests_the_rest() {
        let small = json!({"event": "tools/call", "args": {"a": 1}});
        assert_eq!(worm_details(small.clone()).unwrap(), small.to_string());
        let args = json!({"text": "x".repeat(MAX_WORM_DETAILS_BYTES)});
        let big = json!({"event": "tools/call", "tool_name": "echo", "args": args});
        let got: Value = serde_json::from_str(&worm_details(big).unwrap()).unwrap();
        assert_eq!(got["tool_name"], "echo");
        assert_eq!(got["args"]["oversized"], true);
        assert_eq!(got["args"]["blake3"], args_digest(&args)["blake3"]);
        assert_eq!(got["args"]["bytes"], args.to_string().len());
        // A field of the bound keeps its text, quotes included; one more
        // character and it becomes a digest.
        for (long, digested) in [
            (MAX_WORM_FIELD_BYTES - 2, false),
            (MAX_WORM_FIELD_BYTES - 1, true),
        ] {
            let event = json!({"args": args, "text": "x".repeat(long)});
            let got: Value = serde_json::from_str(&worm_details(event).unwrap()).unwrap();
            assert_eq!(got["text"]["oversized"] == true, digested, "{long}");
        }
        // Nothing left to shorten: refused, never cut silently.
        assert!(worm_details(json!("x".repeat(MAX_WORM_DETAILS_BYTES))).is_none());
        let many: serde_json::Map<String, Value> = (0..300)
            .map(|i| (format!("k{i}"), json!("x".repeat(1024))))
            .collect();
        assert!(worm_details(Value::Object(many)).is_none());
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(48))]
        /// Any sizes of the fields: an accepted event always fits the pipe.
        #[test]
        fn an_accepted_worm_event_always_fits_the_pipe(
            sizes in proptest::collection::vec(0usize..200_000, 1..6),
        ) {
            let fields: serde_json::Map<String, Value> = sizes
                .iter()
                .enumerate()
                .map(|(i, n)| (format!("f{i}"), json!("x".repeat(*n))))
                .collect();
            let details = worm_details(Value::Object(fields)).unwrap();
            let (ours, theirs) = shared::ipc::IpcChannel::pair().unwrap();
            let reader = std::thread::spawn(move || ours.recv().is_ok());
            let sent = theirs.send(&Message::AuditEvent {
                timestamp: u64::MAX,
                event_type: AuditEventType::McpToolCallAllowed,
                user_id: Some("u".repeat(36)),
                session_id: Some("s".repeat(36)),
                source_ip: None,
                details,
            });
            proptest::prop_assert!(sent.is_ok(), "{:?}", sent);
            proptest::prop_assert!(reader.join().unwrap());
        }
    }

    /// An event that cannot be carried is refused to the caller, so the
    /// call it describes does not go through unrecorded.
    #[tokio::test]
    async fn a_worm_event_that_cannot_be_carried_is_refused() {
        let (audit, mut rx) = worm_audit(4);
        let huge = json!("x".repeat(MAX_WORM_DETAILS_BYTES));
        let before = audit.worm_dropped();
        let err = audit
            .emit_worm(AuditEventType::McpHitlExpired, None, None, huge)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("too large"), "{err}");
        assert!(audit.worm_dropped() > before);
        assert!(rx.try_recv().is_err());
    }

    /// One message over the pipe's limit does not stop the audit of the
    /// visits that follow.
    #[tokio::test]
    async fn attack_an_oversized_event_does_not_stop_the_audit_writer() {
        let (ours, theirs) = shared::ipc::IpcChannel::pair().unwrap();
        let tx = spawn_audit_writer(theirs, &McpAudit::with_recording_dir(std::env::temp_dir()));
        let ev = |details: String| Message::AuditEvent {
            timestamp: 7,
            event_type: AuditEventType::McpHitlExpired,
            user_id: None,
            session_id: None,
            source_ip: None,
            details,
        };
        tx.send(ev("x".repeat(shared::ipc::MAX_MESSAGE_SIZE + 1)))
            .await
            .unwrap();
        tx.send(ev("{}".into())).await.unwrap();
        let got = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::task::spawn_blocking(move || ours.recv()),
        )
        .await
        .expect("the writer is still alive")
        .unwrap()
        .unwrap();
        assert!(matches!(got, Message::AuditEvent { ref details, .. } if details == "{}"));
        assert!(!tx.is_closed());
    }

    #[tokio::test]
    async fn audit_writer_forwards_then_stops_on_broken_pipe() {
        let (ours, theirs) = shared::ipc::IpcChannel::pair().unwrap();
        let tx = spawn_audit_writer(theirs, &McpAudit::with_recording_dir(std::env::temp_dir()));
        let ev = || Message::AuditEvent {
            timestamp: 1,
            event_type: AuditEventType::McpHitlExpired,
            user_id: None,
            session_id: None,
            source_ip: None,
            details: "{}".into(),
        };
        tx.send(ev()).await.unwrap();
        let got = tokio::task::spawn_blocking(move || {
            let msg = loop {
                match ours.try_recv() {
                    Ok(m) => break m,
                    Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
                }
            };
            drop(ours);
            msg
        })
        .await
        .unwrap();
        assert!(matches!(got, Message::AuditEvent { .. }));
        let _ = tx.send(ev()).await;
        tokio::time::timeout(std::time::Duration::from_secs(5), tx.closed())
            .await
            .expect("writer exits after the peer is gone");
    }

    /// The process ends by itself while vauban-audit reads slowly: it waits
    /// until every event it accepted is written, and no longer than told
    /// when nobody answers.
    #[tokio::test]
    async fn battle_the_last_events_are_written_before_the_process_ends() {
        let dir = tempfile::tempdir().unwrap();
        let (audit_side, proxy_side) = shared::ipc::IpcChannel::pair().unwrap();
        let audit = McpAudit::with_recording_dir(dir.path().to_path_buf());
        assert!(
            audit.all_told(LAST_WORDS).await,
            "no pipe, nothing to wait for"
        );
        let tx = spawn_audit_writer(proxy_side, &audit);
        let audit = audit.with_audit_tx(tx);
        assert!(audit.all_told(LAST_WORDS).await, "nothing was said");
        for i in 0..20 {
            audit
                .record_session_opened(&format!("s-{i}"), None, json!({}), 1_700_000_000)
                .await
                .unwrap();
        }
        let short = Duration::from_millis(100);
        assert!(!audit.all_told(short).await, "nobody has read them");
        let written = Arc::new(AtomicU64::new(0));
        let count = Arc::clone(&written);
        let reader = std::thread::spawn(move || {
            for _ in 0..20 {
                let Ok(Message::AuditEvent { timestamp, .. }) = audit_side.recv() else {
                    panic!("an event");
                };
                std::thread::sleep(Duration::from_millis(10));
                count.fetch_add(1, Ordering::SeqCst);
                audit_side.send(&Message::AuditAck { timestamp }).unwrap();
            }
            audit_side
        });
        assert!(audit.all_told(Duration::from_secs(20)).await);
        assert_eq!(written.load(Ordering::SeqCst), 20);
        drop(reader.join().unwrap());
    }

    /// Attack: vauban-audit is stopped (killed, or it stopped too often to
    /// be started again). Its pipe stays open, since the supervisor holds
    /// both ends, and nobody answers: no visit opens and no call runs, until
    /// one writes again. What the first one took with it is counted lost,
    /// and a seal among it is told so.
    #[tokio::test]
    async fn attack_no_call_runs_while_vauban_audit_is_stopped() {
        let dir = tempfile::tempdir().unwrap();
        let (audit_side, proxy_side) = shared::ipc::IpcChannel::pair().unwrap();
        let audit = McpAudit::with_recording_dir(dir.path().to_path_buf());
        let tx = spawn_audit_writer(proxy_side, &audit);
        let audit = audit.with_audit_tx(tx);
        let worm = Arc::clone(&audit.inner.worm);
        audit.set_worm_send_timeout(Duration::from_millis(100));
        let open = async |sid: &str| {
            audit
                .record_session_opened(sid, None, json!({}), 1_700_000_000)
                .await
        };
        let intent = async || {
            audit
                .record_tool_call_intent("s-mute", None, "echo", "allow", None, Default::default())
                .await
        };
        open("s-mute").await.unwrap();
        // Read, and gone before it answered.
        let Ok(Message::AuditEvent { timestamp, .. }) = audit_side.recv() else {
            panic!("the open");
        };
        let lost = worm.await_answer(timestamp);
        intent().await.unwrap();
        // The time it may take, passed.
        for (_, since) in worm.lock_unanswered().iter_mut() {
            *since -= AUDIT_ANSWER_WITHIN + Duration::from_secs(1);
        }
        for _ in 0..3 {
            let refused = intent().await.unwrap_err();
            assert_eq!(refused.to_string(), AUDIT_REFUSES_EVENTS);
        }
        assert!(open("s-other").await.is_err(), "nor does a visit open");

        // The next vauban-audit reads what waits in the pipe.
        std::thread::spawn(move || {
            while let Ok(Message::AuditEvent { timestamp, .. }) = audit_side.recv() {
                let _ = audit_side.send(&Message::AuditAck { timestamp });
            }
        });
        audit.set_worm_send_timeout(Duration::from_secs(2));
        intent().await.unwrap();
        assert_eq!(lost.await, Ok(false));
        assert_eq!(audit.worm_dropped(), 1, "the one it took with it");
        assert!(!worm.is_mute());
    }

    /// Each line has the time it is written at, the first one too, not the
    /// time of the line before; two lines never have the same.
    #[test]
    fn wire_an_event_carries_its_own_time() {
        let audit = McpAudit::with_recording_dir(std::env::temp_dir());
        let now = || {
            let since = SystemTime::now().duration_since(UNIX_EPOCH);
            since.unwrap().as_millis() as u64
        };
        let mut last = 0;
        for _ in 0..3 {
            let before = now();
            let at = audit.next_timestamp();
            assert!(at >= before.max(last + 1), "{at} is before {before}");
            assert!(at <= now() + 2, "{at}");
            last = at;
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// An event is answered in time: calls go on, whatever their number.
    #[test]
    fn limit_an_answer_may_take_five_seconds() {
        assert_eq!(AUDIT_ANSWER_WITHIN, Duration::from_secs(5));
        let audit = McpAudit::with_recording_dir(std::env::temp_dir());
        let worm = &audit.inner.worm;
        worm.on_the_pipe(1);
        worm.on_the_pipe(2);
        let age = |by: Duration| worm.lock_unanswered()[0].1 -= by;
        age(AUDIT_ANSWER_WITHIN - Duration::from_secs(1));
        assert!(!worm.is_mute());
        age(Duration::from_secs(2));
        assert!(worm.is_mute());
        worm.off_the_pipe(1);
        assert!(!worm.is_mute(), "the next one has its own time");
        worm.off_the_pipe(9);
        assert_eq!(worm.lock_unanswered().len(), 1, "an unknown answer");
    }

    /// vauban-audit answers every event with an `AuditAck` on the same pipe.
    /// Left unread, the acks fill the pipe after a few thousand events and
    /// vauban-audit blocks on its write: the whole bastion's audit stops.
    #[tokio::test]
    async fn battle_twenty_thousand_audit_acks_never_block_vauban_audit() {
        let (audit_side, proxy_side) = shared::ipc::IpcChannel::pair().unwrap();
        let audit = McpAudit::with_recording_dir(std::env::temp_dir());
        let _tx = spawn_audit_writer(proxy_side, &audit);
        let sent = tokio::task::spawn_blocking(move || {
            for timestamp in 0..20_000 {
                audit_side.send(&Message::AuditAck { timestamp }).unwrap();
            }
            audit_side.send(&Message::Control(shared::messages::ControlMessage::Ping {
                seq: 1,
            }))?;
            audit_side.send(&Message::AuditNack {
                timestamp: 20_000,
                error: "worm full".into(),
            })
        });
        tokio::time::timeout(std::time::Duration::from_secs(10), sent)
            .await
            .expect("vauban-audit never blocks on its acks")
            .unwrap()
            .unwrap();
        crate::test_support::wait_until("the refusal is counted", || {
            audit.inner.worm.refusing.load(Ordering::SeqCst)
        })
        .await;
        assert_eq!(audit.inner.worm.dropped.load(Ordering::Relaxed), 1);
    }

    /// Audit: a refusal by vauban-audit was one log line, and the calls
    /// went on without a trace. Now a call goes only once vauban-audit
    /// writes events again; the call's own line is what asks it.
    #[tokio::test]
    async fn attack_no_call_runs_while_vauban_audit_refuses_events() {
        let dir = tempfile::tempdir().unwrap();
        let (audit_side, proxy_side) = shared::ipc::IpcChannel::pair().unwrap();
        let audit = McpAudit::with_recording_dir(dir.path().to_path_buf());
        let tx = spawn_audit_writer(proxy_side, &audit);
        let audit = audit.with_audit_tx(tx);
        audit
            .inner
            .worm
            .send_timeout_ms
            .store(2_000, Ordering::Relaxed);
        let working = Arc::new(AtomicBool::new(true));
        let works = Arc::clone(&working);
        std::thread::spawn(move || {
            while let Ok(Message::AuditEvent { timestamp, .. }) = audit_side.recv() {
                let reply = if works.load(Ordering::SeqCst) {
                    Message::AuditAck { timestamp }
                } else {
                    Message::AuditNack {
                        timestamp,
                        error: "disk full".into(),
                    }
                };
                if audit_side.send(&reply).is_err() {
                    return;
                }
            }
        });
        audit
            .record_session_opened("s-nack", None, json!({}), 1_700_000_000)
            .await
            .unwrap();
        let intent = async || {
            audit
                .record_tool_call_intent("s-nack", None, "echo", "allow", None, Default::default())
                .await
        };
        intent().await.unwrap();
        working.store(false, Ordering::SeqCst);
        // The first refused line is learned of just after it was sent.
        let _ = intent().await;
        crate::test_support::wait_until("the refusal is known", || {
            audit.inner.worm.refusing.load(Ordering::SeqCst)
        })
        .await;
        audit
            .inner
            .worm
            .send_timeout_ms
            .store(100, Ordering::Relaxed);
        for _ in 0..3 {
            let refused = intent().await.unwrap_err();
            assert_eq!(refused.to_string(), "vauban-audit refuses audit events");
        }
        // It writes again: the next call goes, with nothing to restart.
        working.store(true, Ordering::SeqCst);
        audit
            .inner
            .worm
            .send_timeout_ms
            .store(2_000, Ordering::Relaxed);
        intent().await.unwrap();
        assert!(!audit.inner.worm.refusing.load(Ordering::SeqCst));
    }

    /// Web is told the digests of what the files hold, once.
    #[tokio::test]
    async fn e2e_web_is_told_the_digests_of_a_sealed_recording() {
        let dir = temp_dir("tell-web");
        let audit = McpAudit::with_recording_dir(dir.clone()).attach_blackhole();
        let (tx, mut web) = mpsc::unbounded_channel();
        audit.tell_web(tx);
        audit
            .recording()
            .append_jsonl("s-told", json!({"event": "tools/call"}))
            .unwrap();
        audit
            .seal("s-told".into(), None, "owner_ended", false)
            .await;
        let Ok(Message::McpRecordingSealed {
            session_id,
            journal_blake3,
            replay_blake3,
        }) = web.try_recv()
        else {
            panic!("web was not told");
        };
        assert_eq!(session_id, "s-told");
        let journal = walkdir_jsonl(&dir).remove(0);
        let digest_of = |file: &Path| blake3::hash(&fs::read(file).unwrap()).to_hex().to_string();
        assert_eq!(journal_blake3, digest_of(&journal));
        assert_eq!(
            replay_blake3,
            digest_of(&journal.with_file_name("session.cast"))
        );
        assert!(web.try_recv().is_err(), "told once");
        let _ = fs::remove_dir_all(&dir);

        // A recording already sealed, leases as in production: no second word.
        let leased = refusing_lease_audit().await;
        let (tx, mut web) = mpsc::unbounded_channel();
        leased.tell_web(tx);
        leased
            .seal("s-told".into(), None, "owner_ended", false)
            .await;
        assert!(
            web.try_recv().is_err(),
            "a sealed recording is not resealed"
        );
    }

    #[tokio::test]
    async fn intent_and_result_fail_closed_without_recording() {
        let audit = refusing_lease_audit().await;
        let err = audit
            .record_tool_call_intent("sess-none", None, "t", "allow", None, Default::default())
            .await
            .expect_err("intent must fail without an open recording");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
        let err = audit
            .record_tool_call_result(
                "sess-none",
                None,
                "t",
                ToolCallOutcome::Ok,
                "ok",
                None,
                &json!(1),
            )
            .await
            .expect_err("result must fail without an open recording");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }

    /// A random prefix is accepted, in order, only because `send` took it.
    /// Everything after the pipe is closed is an error and stays queued.
    #[test]
    fn proptest_worm_ok_is_a_send_and_accepted_order_holds() {
        use proptest::prelude::*;
        let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig::with_cases(32));
        runner
            .run(&(0usize..8, 1usize..6), |(before, after)| {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async {
                    let (audit, mut rx) = worm_audit(8);
                    for i in 0..before {
                        audit
                            .emit_worm(
                                AuditEventType::McpHitlExpired,
                                None,
                                None,
                                json!({ "i": i }),
                            )
                            .await
                            .unwrap();
                    }
                    let mut got = Vec::new();
                    while let Ok(Message::AuditEvent { details, .. }) = rx.try_recv() {
                        let v: Value = serde_json::from_str(&details).unwrap();
                        got.push(v["i"].as_u64().unwrap());
                    }
                    drop(rx);
                    let mut refused = 0usize;
                    for i in 0..after {
                        let err = audit
                            .emit_worm(
                                AuditEventType::McpHitlExpired,
                                None,
                                None,
                                json!({ "i": before + i }),
                            )
                            .await;
                        if err.is_err() {
                            refused += 1;
                        }
                    }
                    prop_assert_eq!(got, (0..before as u64).collect::<Vec<_>>());
                    prop_assert_eq!(refused, after);
                    prop_assert_eq!(audit.worm_dropped(), after as u64);
                    prop_assert_eq!(audit.inner.worm.queued_len(), after);
                    Ok(())
                })
            })
            .unwrap();
    }
}
