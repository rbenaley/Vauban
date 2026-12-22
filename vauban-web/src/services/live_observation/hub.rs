//! In-memory hub between the owner of a session and those who watch it.
//!
//! # Who holds what
//!
//! - The **owner's socket loop** holds an [`OwnerHandle`]. It gives the
//!   hub a copy of every output it forwards to the owner's browser, and
//!   learns from it what to tell that browser (how many operators are
//!   watching) and when to ask the proxy for a complete picture.
//! - Each **observer's socket loop** holds an [`ObserverHandle`]. It
//!   reads events from a bounded queue and writes them to the operator's
//!   browser. It has no way to send anything towards the session.
//!
//! # Guarantees
//!
//! - **The owner is never slowed down.** Every call made by the owner's
//!   loop is synchronous and only ever does `try_send` on bounded
//!   queues. An observer that does not read is dropped alone
//!   ([`EndCause::SlowObserver`]).
//! - **Nothing is shown before the owner's page said it showed the
//!   notice.** An observer is counted in the notice as soon as it joins,
//!   but receives nothing until the owner's page acknowledged a notice
//!   at least as recent ([`ObserverHandle::wait_owner_ack`]).
//! - **No output is lost or doubled between the initial state and what
//!   follows.** The initial state is captured and the observer is opened
//!   under the same lock that orders the outputs.
//! - **Everything is bounded.** Tickets expire, quotas cap the observers,
//!   each queue is capped in frames and bytes, and a global budget caps
//!   the bytes the feature holds. The budget is two pools of equal
//!   size: the terminal states of the SSH sessions, and the frames
//!   queued for observers. The size of a terminal is chosen by its
//!   owner: with one pool, a few very large terminals would have left
//!   no room for a single frame and ended every view of the instance.
//!
//! # Locks
//!
//! `sessions` then one session's `state`; `tickets` is never taken with
//! a session's `state`; `quota` and `denied_audit` are leaves, taken
//! last and never held while taking another. No lock is held across an
//! await.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use rand::RngCore;
use tokio::sync::{mpsc, watch};
use tracing::warn;
use uuid::Uuid;

use super::cause::EndCause;
use super::ssh_screen::{self, SshScreen};
use crate::config::LiveObservationConfig;

/// Lifetime of a ticket between the start request and the socket.
pub const TICKET_TTL: Duration = Duration::from_secs(30);
/// Frames one observer may have waiting before it is dropped as slow.
pub const OBSERVER_QUEUE_FRAMES: usize = 512;
/// Bytes one observer may have waiting before it is dropped as slow.
pub const OBSERVER_QUEUE_MAX_BYTES: usize = 8 * 1024 * 1024;
/// Minimum delay between two `Denied` audit events of one operator.
pub const DENIED_AUDIT_MIN_INTERVAL: Duration = Duration::from_secs(10);
/// Operators remembered by the `Denied` audit limiter before a purge.
const DENIED_AUDIT_MAX_ENTRIES: usize = 4096;
/// Sessions one operator may have a refusal journaled about within
/// [`DENIED_AUDIT_MIN_INTERVAL`]. Naming sessions at random neither
/// fills the journal nor takes the room of another operator.
pub const DENIED_AUDIT_MAX_PER_OPERATOR: usize = 8;

/// Length of the header in front of every binary frame sent to an
/// observer: kind (1), stream generation (4, LE), sequence (8, LE).
pub const FRAME_HEADER_LEN: usize = 13;
/// RDP: H.264 frame of the main stream.
pub const FRAME_RDP_VIDEO: u8 = 0x01;
/// RDP: H.264 frame of the auxiliary chroma stream (AVC444).
pub const FRAME_RDP_VIDEO_AUX: u8 = 0x02;
/// RDP: PNG update of one region.
pub const FRAME_RDP_REGION: u8 = 0x03;
/// RDP: PNG tile of a complete picture asked for an observer.
pub const FRAME_RDP_TILE: u8 = 0x04;
/// SSH: the visible screen at the moment the observer was opened.
pub const FRAME_SSH_SNAPSHOT: u8 = 0x10;
/// SSH: output bytes.
pub const FRAME_SSH_OUTPUT: u8 = 0x11;
/// SSH: the owner's terminal changed size.
pub const FRAME_SSH_RESIZE: u8 = 0x12;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Protocol of an observed session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Ssh,
    Rdp,
}

impl Protocol {
    /// `"ssh"` or `"rdp"`, as stored in `proxy_sessions.session_type`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Protocol::Ssh => "ssh",
            Protocol::Rdp => "rdp",
        }
    }

    /// The protocol of a `session_type`, if it can be observed.
    pub fn from_session_type(session_type: &str) -> Option<Self> {
        match session_type {
            "ssh" => Some(Protocol::Ssh),
            "rdp" => Some(Protocol::Rdp),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Memory budget
// ---------------------------------------------------------------------------

struct MemoryBudget {
    limit: usize,
    used: AtomicUsize,
}

impl MemoryBudget {
    fn try_charge(self: &Arc<Self>, bytes: usize) -> Option<MemoryCharge> {
        let mut used = self.used.load(Ordering::Relaxed);
        loop {
            let next = used.checked_add(bytes)?;
            if next > self.limit {
                return None;
            }
            match self
                .used
                .compare_exchange_weak(used, next, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => {
                    return Some(MemoryCharge {
                        budget: Arc::clone(self),
                        bytes,
                    });
                }
                Err(current) => used = current,
            }
        }
    }
}

/// Bytes charged to the budget, given back when dropped.
struct MemoryCharge {
    budget: Arc<MemoryBudget>,
    bytes: usize,
}

impl Drop for MemoryCharge {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

// ---------------------------------------------------------------------------
// Quotas
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Quota {
    total: usize,
    per_session: HashMap<Uuid, usize>,
    per_operator: HashMap<Uuid, usize>,
}

/// One observation slot, counted against the three quotas from the
/// start request until the observation is over. Given back when dropped.
struct Reservation {
    quota: Arc<Mutex<Quota>>,
    session: Uuid,
    operator: Uuid,
}

impl Reservation {
    fn take(
        quota: &Arc<Mutex<Quota>>,
        config: &LiveObservationConfig,
        session: Uuid,
        operator: Uuid,
    ) -> Result<Self, EndCause> {
        let mut q = lock(quota);
        let on_session = q.per_session.get(&session).copied().unwrap_or(0);
        if on_session >= limit(config.max_observers_per_session) {
            return Err(EndCause::QuotaSession);
        }
        let by_operator = q.per_operator.get(&operator).copied().unwrap_or(0);
        if by_operator >= limit(config.max_observations_per_operator) {
            return Err(EndCause::QuotaOperator);
        }
        if q.total >= limit(config.max_total_observations) {
            return Err(EndCause::QuotaTotal);
        }
        q.total += 1;
        q.per_session.insert(session, on_session + 1);
        q.per_operator.insert(operator, by_operator + 1);
        Ok(Self {
            quota: Arc::clone(quota),
            session,
            operator,
        })
    }
}

fn limit(value: u32) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

fn decrement(map: &mut HashMap<Uuid, usize>, key: Uuid) {
    if let Some(count) = map.get_mut(&key) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            map.remove(&key);
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut q = lock(&self.quota);
        q.total = q.total.saturating_sub(1);
        decrement(&mut q.per_session, self.session);
        decrement(&mut q.per_operator, self.operator);
    }
}

// ---------------------------------------------------------------------------
// Tickets
// ---------------------------------------------------------------------------

/// What an operator asks when starting an observation.
#[derive(Debug, Clone)]
pub struct TicketRequest {
    pub session: Uuid,
    pub operator: Uuid,
    /// The operator's login session: the ticket only works from it.
    pub auth_session: Uuid,
    /// The validated motive.
    pub reason: String,
}

/// A ticket handed to the operator's page.
#[derive(Debug)]
pub struct IssuedTicket {
    /// 64 hexadecimal characters. Shown once, never logged.
    pub token: String,
    pub observation_id: Uuid,
}

struct Ticket {
    observation_id: Uuid,
    session: Uuid,
    operator: Uuid,
    auth_session: Uuid,
    reason: String,
    expires_at: Instant,
    reservation: Reservation,
}

/// The right to join one session once, obtained by redeeming a ticket.
pub struct Admission {
    observation_id: Uuid,
    session: Uuid,
    operator: Uuid,
    auth_session: Uuid,
    reason: String,
    reservation: Reservation,
}

impl Admission {
    pub fn observation_id(&self) -> Uuid {
        self.observation_id
    }

    pub fn session(&self) -> Uuid {
        self.session
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }
}

fn ticket_key(token: &str) -> [u8; 32] {
    *blake3::hash(token.as_bytes()).as_bytes()
}

// ---------------------------------------------------------------------------
// Session state
// ---------------------------------------------------------------------------

/// What the owner's page must show: how many operators are watching.
///
/// `generation` grows with every change. The page answers each notice
/// with the generation it displayed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OwnerNotice {
    pub generation: u64,
    pub observer_count: u32,
}

impl OwnerNotice {
    /// The text frame sent on the owner's socket.
    pub fn to_json(self) -> String {
        format!(
            r#"{{"type":"observation_notice","generation":{},"observer_count":{}}}"#,
            self.generation, self.observer_count
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SessionStatus {
    acked: u64,
    owner_attached: bool,
    ended: bool,
}

/// What an observer must see before it is given the stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gate {
    /// Nothing is sent: not opened yet, or the owner is away.
    Closed,
    /// Everything is sent.
    Open,
    /// RDP video: wait for a key frame of the main stream.
    WaitKeyframe,
    /// RDP PNG: wait for the first tile of a recent enough picture.
    WaitTiles { min_sync: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Counted in the notice, waiting for the owner's page and the audit.
    Pending,
    /// Receiving, subject to its gate.
    Live(Gate),
}

enum Queued {
    Sync(String),
    Paused,
    Frame { bytes: Bytes, _charge: FrameCharge },
}

struct FrameCharge {
    _memory: MemoryCharge,
    queued: Arc<AtomicUsize>,
    bytes: usize,
}

impl Drop for FrameCharge {
    fn drop(&mut self) {
        self.queued.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

struct Slot {
    tx: mpsc::Sender<Queued>,
    end: watch::Sender<Option<EndCause>>,
    phase: Phase,
    operator: Uuid,
    auth_session: Uuid,
    queued_bytes: Arc<AtomicUsize>,
    _reservation: Reservation,
}

impl Slot {
    fn push(&self, item: Queued) -> Result<(), EndCause> {
        self.tx.try_send(item).map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => EndCause::SlowObserver,
            mpsc::error::TrySendError::Closed(_) => EndCause::OperatorDisconnected,
        })
    }

    fn push_frame(&self, budget: &Arc<MemoryBudget>, bytes: &Bytes) -> Result<(), EndCause> {
        let len = bytes.len();
        if self.queued_bytes.load(Ordering::Acquire) + len > OBSERVER_QUEUE_MAX_BYTES {
            return Err(EndCause::SlowObserver);
        }
        let memory = budget.try_charge(len).ok_or(EndCause::MemoryLimit)?;
        self.queued_bytes.fetch_add(len, Ordering::AcqRel);
        self.push(Queued::Frame {
            bytes: bytes.clone(),
            _charge: FrameCharge {
                _memory: memory,
                queued: Arc::clone(&self.queued_bytes),
                bytes: len,
            },
        })
    }
}

enum Screen {
    Ssh {
        screen: Box<SshScreen>,
        charge: Option<MemoryCharge>,
    },
    Rdp {
        width: u16,
        height: u16,
        video: bool,
        avc444: bool,
    },
}

/// A frame on its way to the observers.
enum Outgoing<'a> {
    SshOutput(&'a [u8]),
    SshResize {
        cols: u16,
        rows: u16,
    },
    RdpVideo {
        keyframe: bool,
        payload: &'a [u8],
    },
    RdpAux(&'a [u8]),
    RdpRegion(&'a [u8]),
    RdpTile {
        sync_id: u64,
        last: bool,
        payload: &'a [u8],
    },
}

impl Outgoing<'_> {
    fn kind(&self) -> u8 {
        match self {
            Outgoing::SshOutput(_) => FRAME_SSH_OUTPUT,
            Outgoing::SshResize { .. } => FRAME_SSH_RESIZE,
            Outgoing::RdpVideo { .. } => FRAME_RDP_VIDEO,
            Outgoing::RdpAux(_) => FRAME_RDP_VIDEO_AUX,
            Outgoing::RdpRegion(_) => FRAME_RDP_REGION,
            Outgoing::RdpTile { .. } => FRAME_RDP_TILE,
        }
    }

    /// Whether an observer behind `gate` takes this frame. Opens the
    /// gate when the frame is the one it was waiting for.
    fn passes(&self, gate: &mut Gate) -> bool {
        match (*gate, self) {
            (Gate::Open, _) => true,
            (Gate::WaitKeyframe, Outgoing::RdpVideo { keyframe: true, .. }) => {
                *gate = Gate::Open;
                true
            }
            (Gate::WaitTiles { min_sync }, Outgoing::RdpTile { sync_id, .. })
                if *sync_id >= min_sync =>
            {
                *gate = Gate::Open;
                true
            }
            _ => false,
        }
    }

    fn encode(&self, stream_generation: u32, seq: u64) -> Bytes {
        let mut buf = Vec::with_capacity(FRAME_HEADER_LEN + 9 + self.payload_len());
        push_header(&mut buf, self.kind(), stream_generation, seq);
        match self {
            Outgoing::SshOutput(payload)
            | Outgoing::RdpAux(payload)
            | Outgoing::RdpRegion(payload)
            | Outgoing::RdpVideo { payload, .. } => buf.extend_from_slice(payload),
            Outgoing::SshResize { cols, rows } => {
                buf.extend_from_slice(&cols.to_le_bytes());
                buf.extend_from_slice(&rows.to_le_bytes());
            }
            Outgoing::RdpTile { last, payload, .. } => {
                buf.push(u8::from(*last));
                buf.extend_from_slice(payload);
            }
        }
        Bytes::from(buf)
    }

    fn payload_len(&self) -> usize {
        match self {
            Outgoing::SshOutput(p)
            | Outgoing::RdpAux(p)
            | Outgoing::RdpRegion(p)
            | Outgoing::RdpVideo { payload: p, .. }
            | Outgoing::RdpTile { payload: p, .. } => p.len(),
            Outgoing::SshResize { .. } => 4,
        }
    }
}

fn push_header(buf: &mut Vec<u8>, kind: u8, stream_generation: u32, seq: u64) {
    buf.push(kind);
    buf.extend_from_slice(&stream_generation.to_le_bytes());
    buf.extend_from_slice(&seq.to_le_bytes());
}

struct SessionState {
    /// The attachment whose socket currently owns the proxy stream.
    owner: Option<u64>,
    ended: bool,
    /// Generation of the last notice.
    generation: u64,
    /// Highest generation the current owner's page acknowledged.
    acked: u64,
    /// Generation the owner's page must acknowledge before anything is
    /// streamed: raised each time a new socket takes the session over.
    stream_floor: u64,
    /// Grows each time every observer is given a new initial state.
    stream_generation: u32,
    /// Sequence of the last frame sent to at least one observer.
    seq: u64,
    /// Identifier of the last complete picture asked from the proxy.
    sync_id: u64,
    observers: HashMap<u64, Slot>,
    screen: Screen,
}

impl SessionState {
    fn streaming(&self) -> bool {
        !self.ended && self.owner.is_some() && self.acked >= self.stream_floor
    }
}

struct Session {
    uuid: Uuid,
    protocol: Protocol,
    state: Mutex<SessionState>,
    notice: watch::Sender<OwnerNotice>,
    sync: watch::Sender<u64>,
    status: watch::Sender<SessionStatus>,
}

impl Session {
    fn publish_status(&self, st: &SessionState) {
        self.status.send_replace(SessionStatus {
            acked: st.acked,
            owner_attached: st.owner.is_some(),
            ended: st.ended,
        });
    }

    /// Tell the owner's page how many operators are watching now.
    fn announce(&self, st: &mut SessionState) -> u64 {
        st.generation += 1;
        self.notice.send_replace(OwnerNotice {
            generation: st.generation,
            observer_count: u32::try_from(st.observers.len()).unwrap_or(u32::MAX),
        });
        st.generation
    }

    /// Remove observers and tell each why. Returns whether any left.
    fn evict(&self, st: &mut SessionState, evictions: Vec<(u64, EndCause)>) -> bool {
        let mut removed = false;
        for (id, cause) in evictions {
            if let Some(slot) = st.observers.remove(&id) {
                slot.end.send_replace(Some(cause));
                removed = true;
            }
        }
        if removed {
            self.announce(st);
        }
        removed
    }

    /// Send `frame` to every observer whose gate lets it through.
    fn fan_out(&self, budget: &Arc<MemoryBudget>, st: &mut SessionState, frame: &Outgoing<'_>) {
        if !st.streaming() {
            return;
        }
        let mut recipients = Vec::new();
        for (id, slot) in &mut st.observers {
            if let Phase::Live(gate) = &mut slot.phase
                && frame.passes(gate)
            {
                recipients.push(*id);
            }
        }
        if recipients.is_empty() {
            return;
        }
        st.seq += 1;
        let bytes = frame.encode(st.stream_generation, st.seq);
        let mut evictions = Vec::new();
        for id in recipients {
            if let Some(slot) = st.observers.get(&id)
                && let Err(cause) = slot.push_frame(budget, &bytes)
            {
                evictions.push((id, cause));
            }
        }
        self.evict(st, evictions);
    }

    /// Give one observer the current state, then open it.
    ///
    /// Returns whether a complete picture must be asked from the proxy.
    fn sync_slot(
        &self,
        budget: &Arc<MemoryBudget>,
        st: &mut SessionState,
        id: u64,
    ) -> Result<bool, EndCause> {
        let (stream_generation, seq, next_sync) = (st.stream_generation, st.seq, st.sync_id + 1);
        let Some(slot) = st.observers.get_mut(&id) else {
            return Ok(false);
        };
        match &st.screen {
            Screen::Ssh { screen, .. } => {
                let (cols, rows) = screen.size().ok_or(EndCause::ScreenUnavailable)?;
                // One that would not fit in an empty queue is not a slow
                // operator.
                let snapshot = screen
                    .snapshot()
                    .filter(|bytes| FRAME_HEADER_LEN + bytes.len() <= OBSERVER_QUEUE_MAX_BYTES)
                    .ok_or(EndCause::ScreenUnavailable)?;
                slot.push(Queued::Sync(
                    serde_json::json!({
                        "type": "sync",
                        "protocol": "ssh",
                        "cols": cols,
                        "rows": rows,
                        "stream_generation": stream_generation,
                        "seq": seq,
                    })
                    .to_string(),
                ))?;
                let mut buf = Vec::with_capacity(FRAME_HEADER_LEN + snapshot.len());
                push_header(&mut buf, FRAME_SSH_SNAPSHOT, stream_generation, seq);
                buf.extend_from_slice(&snapshot);
                slot.push_frame(budget, &Bytes::from(buf))?;
                slot.phase = Phase::Live(Gate::Open);
                Ok(false)
            }
            Screen::Rdp {
                width,
                height,
                video,
                avc444,
            } => {
                slot.push(Queued::Sync(
                    serde_json::json!({
                        "type": "sync",
                        "protocol": "rdp",
                        "width": width,
                        "height": height,
                        "video": video,
                        "avc444": avc444,
                        "stream_generation": stream_generation,
                        "seq": seq,
                    })
                    .to_string(),
                ))?;
                slot.phase = Phase::Live(if *video {
                    Gate::WaitKeyframe
                } else {
                    Gate::WaitTiles {
                        min_sync: next_sync,
                    }
                });
                Ok(true)
            }
        }
    }

    fn request_picture(&self, st: &mut SessionState) {
        st.sync_id += 1;
        self.sync.send_replace(st.sync_id);
    }

    /// Give every live observer a new initial state.
    fn resync_all(&self, budget: &Arc<MemoryBudget>, st: &mut SessionState) {
        if !st.streaming() {
            return;
        }
        let live: Vec<u64> = st
            .observers
            .iter()
            .filter(|(_, slot)| matches!(slot.phase, Phase::Live(_)))
            .map(|(id, _)| *id)
            .collect();
        if live.is_empty() {
            return;
        }
        st.stream_generation = st.stream_generation.wrapping_add(1);
        let mut evictions = Vec::new();
        let mut need_picture = false;
        for id in live {
            match self.sync_slot(budget, st, id) {
                Ok(needs) => need_picture |= needs,
                Err(cause) => evictions.push((id, cause)),
            }
        }
        if need_picture {
            self.request_picture(st);
        }
        self.evict(st, evictions);
    }

    /// Stop sending to every live observer and tell them the stream is
    /// suspended.
    fn pause_all(&self, st: &mut SessionState) {
        let mut evictions = Vec::new();
        for (id, slot) in &mut st.observers {
            if let Phase::Live(gate) = &mut slot.phase
                && *gate != Gate::Closed
            {
                *gate = Gate::Closed;
                if let Err(cause) = slot.push(Queued::Paused) {
                    evictions.push((*id, cause));
                }
            }
        }
        self.evict(st, evictions);
    }

    fn end(&self, st: &mut SessionState, cause: EndCause) {
        st.ended = true;
        let had_observers = !st.observers.is_empty();
        for (_, slot) in st.observers.drain() {
            slot.end.send_replace(Some(cause));
        }
        if had_observers {
            self.announce(st);
        }
        self.publish_status(st);
    }
}

// ---------------------------------------------------------------------------
// Hub
// ---------------------------------------------------------------------------

struct HubInner {
    config: LiveObservationConfig,
    /// Frames queued for observers.
    budget: Arc<MemoryBudget>,
    /// Terminal states of the SSH sessions.
    screens: Arc<MemoryBudget>,
    quota: Arc<Mutex<Quota>>,
    tickets: Mutex<HashMap<[u8; 32], Ticket>>,
    sessions: Mutex<HashMap<Uuid, Arc<Session>>>,
    /// By operator: the sessions a refusal was journaled about, and when.
    denied_audit: Mutex<HashMap<Uuid, Vec<(Uuid, Instant)>>>,
    next_id: AtomicU64,
}

impl HubInner {
    fn next_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Forget a session nobody is attached to any more.
    fn collect(&self, session: &Arc<Session>) {
        let mut sessions = lock(&self.sessions);
        let Some(current) = sessions.get(&session.uuid) else {
            return;
        };
        if !Arc::ptr_eq(current, session) {
            return;
        }
        let st = lock(&session.state);
        if st.owner.is_none() && st.observers.is_empty() {
            drop(st);
            sessions.remove(&session.uuid);
        }
    }

    fn leave(&self, session: &Arc<Session>, id: u64) {
        {
            let mut st = lock(&session.state);
            if st.observers.remove(&id).is_some() {
                session.announce(&mut st);
            }
        }
        self.collect(session);
    }
}

/// Counters for diagnostics and tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HubStats {
    pub sessions: usize,
    pub observers: usize,
    pub tickets: usize,
    pub reserved: usize,
    pub memory_bytes: usize,
}

/// The hub. Cheap to clone; one per process, held by `AppState`.
#[derive(Clone)]
pub struct LiveObservationHub {
    inner: Arc<HubInner>,
}

impl LiveObservationHub {
    pub fn new(config: &LiveObservationConfig) -> Self {
        let total = usize::try_from(config.max_memory_bytes).unwrap_or(usize::MAX);
        Self {
            inner: Arc::new(HubInner {
                config: config.clone(),
                budget: Arc::new(MemoryBudget {
                    limit: total - total / 2,
                    used: AtomicUsize::new(0),
                }),
                screens: Arc::new(MemoryBudget {
                    limit: total / 2,
                    used: AtomicUsize::new(0),
                }),
                quota: Arc::new(Mutex::new(Quota::default())),
                tickets: Mutex::new(HashMap::new()),
                sessions: Mutex::new(HashMap::new()),
                denied_audit: Mutex::new(HashMap::new()),
                next_id: AtomicU64::new(1),
            }),
        }
    }

    /// Whether live observation is enabled on this instance.
    pub fn enabled(&self) -> bool {
        self.inner.config.enabled
    }

    pub fn config(&self) -> &LiveObservationConfig {
        &self.inner.config
    }

    pub fn stats(&self) -> HubStats {
        let sessions = lock(&self.inner.sessions);
        let observers = sessions
            .values()
            .map(|session| lock(&session.state).observers.len())
            .sum();
        HubStats {
            sessions: sessions.len(),
            observers,
            tickets: lock(&self.inner.tickets).len(),
            reserved: lock(&self.inner.quota).total,
            memory_bytes: self.inner.budget.used.load(Ordering::Acquire)
                + self.inner.screens.used.load(Ordering::Acquire),
        }
    }

    // ----- tickets ---------------------------------------------------------

    /// Reserve a slot and mint a single-use ticket for it.
    pub fn issue_ticket(&self, request: TicketRequest) -> Result<IssuedTicket, EndCause> {
        self.issue_ticket_at(request, Instant::now())
    }

    fn issue_ticket_at(
        &self,
        request: TicketRequest,
        now: Instant,
    ) -> Result<IssuedTicket, EndCause> {
        if !self.enabled() {
            return Err(EndCause::Disabled);
        }
        let mut tickets = lock(&self.inner.tickets);
        // Expired tickets give their slot back before the quotas are read.
        tickets.retain(|_, ticket| ticket.expires_at > now);
        let reservation = Reservation::take(
            &self.inner.quota,
            &self.inner.config,
            request.session,
            request.operator,
        )?;
        let mut raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let token = hex::encode(raw);
        let observation_id = Uuid::new_v4();
        tickets.insert(
            ticket_key(&token),
            Ticket {
                observation_id,
                session: request.session,
                operator: request.operator,
                auth_session: request.auth_session,
                reason: request.reason,
                expires_at: now + TICKET_TTL,
                reservation,
            },
        );
        Ok(IssuedTicket {
            token,
            observation_id,
        })
    }

    /// Exchange a ticket for the right to join.
    ///
    /// The ticket is destroyed whatever the outcome: presenting it from
    /// the wrong login session, for the wrong session or too late burns
    /// it, and the answer does not say which.
    pub fn redeem_ticket(
        &self,
        token: &str,
        session: Uuid,
        operator: Uuid,
        auth_session: Uuid,
    ) -> Result<Admission, EndCause> {
        self.redeem_ticket_at(token, session, operator, auth_session, Instant::now())
    }

    fn redeem_ticket_at(
        &self,
        token: &str,
        session: Uuid,
        operator: Uuid,
        auth_session: Uuid,
        now: Instant,
    ) -> Result<Admission, EndCause> {
        let ticket = lock(&self.inner.tickets)
            .remove(&ticket_key(token))
            .ok_or(EndCause::TicketInvalid)?;
        if ticket.expires_at <= now
            || ticket.session != session
            || ticket.operator != operator
            || ticket.auth_session != auth_session
        {
            return Err(EndCause::TicketInvalid);
        }
        Ok(Admission {
            observation_id: ticket.observation_id,
            session: ticket.session,
            operator: ticket.operator,
            auth_session: ticket.auth_session,
            reason: ticket.reason,
            reservation: ticket.reservation,
        })
    }

    /// Whether a `Denied` audit event may be written for `operator`
    /// about `session` now. At most one per [`DENIED_AUDIT_MIN_INTERVAL`]
    /// for each pair, so that an account cannot flood the journal with
    /// refusals, nor hide a refusal on one session behind a harmless
    /// one on another. At most [`DENIED_AUDIT_MAX_PER_OPERATOR`] sessions
    /// per operator in that time: past it, the refusal stays in the log
    /// of the service.
    pub fn allow_denied_audit(&self, operator: Uuid, session: Uuid) -> bool {
        self.allow_denied_audit_at(operator, session, Instant::now())
    }

    fn allow_denied_audit_at(&self, operator: Uuid, session: Uuid, now: Instant) -> bool {
        let recent = |at: &Instant| now.saturating_duration_since(*at) < DENIED_AUDIT_MIN_INTERVAL;
        let mut seen = lock(&self.inner.denied_audit);
        if seen.len() >= DENIED_AUDIT_MAX_ENTRIES && !seen.contains_key(&operator) {
            seen.retain(|_, sessions| sessions.iter().any(|(_, at)| recent(at)));
            // As many accounts refused within the interval: not journaled.
            if seen.len() >= DENIED_AUDIT_MAX_ENTRIES {
                return false;
            }
        }
        let sessions = seen.entry(operator).or_default();
        sessions.retain(|(_, at)| recent(at));
        if sessions.len() >= DENIED_AUDIT_MAX_PER_OPERATOR
            || sessions.iter().any(|(known, _)| *known == session)
        {
            return false;
        }
        sessions.push((session, now));
        true
    }

    // ----- owner -----------------------------------------------------------

    /// Register the socket that owns the proxy stream of `session`.
    ///
    /// `None` when the feature is disabled: the owner's loop then does
    /// nothing more than before. A second socket for the same session
    /// takes it over, as it takes over the proxy subscription.
    pub fn attach_owner(&self, session: Uuid, protocol: Protocol) -> Option<OwnerHandle> {
        if !self.enabled() {
            return None;
        }
        let attachment = self.inner.next_id();
        let mut sessions = lock(&self.inner.sessions);
        let reusable = sessions
            .get(&session)
            .filter(|existing| existing.protocol == protocol && !lock(&existing.state).ended)
            .cloned();
        let entry = match reusable {
            Some(existing) => existing,
            None => {
                let screen = match protocol {
                    Protocol::Ssh => {
                        let (cols, rows) = (ssh_screen::DEFAULT_COLS, ssh_screen::DEFAULT_ROWS);
                        let charge = self
                            .inner
                            .screens
                            .try_charge(ssh_screen::memory_estimate(cols, rows));
                        // No room: the screen is not tracked, and a
                        // view of this session is refused, not served
                        // from a state that was never kept.
                        let screen = if charge.is_some() {
                            SshScreen::new(cols, rows)
                        } else {
                            warn!(session = %session, "live observation: no memory left for the \
                                   terminal state; this session cannot be watched");
                            SshScreen::lost()
                        };
                        Screen::Ssh {
                            screen: Box::new(screen),
                            charge,
                        }
                    }
                    Protocol::Rdp => Screen::Rdp {
                        width: 0,
                        height: 0,
                        video: false,
                        avc444: false,
                    },
                };
                let created = Arc::new(Session {
                    uuid: session,
                    protocol,
                    state: Mutex::new(SessionState {
                        owner: None,
                        ended: false,
                        generation: 0,
                        acked: 0,
                        stream_floor: 0,
                        stream_generation: 0,
                        seq: 0,
                        sync_id: 0,
                        observers: HashMap::new(),
                        screen,
                    }),
                    notice: watch::Sender::new(OwnerNotice::default()),
                    sync: watch::Sender::new(0),
                    status: watch::Sender::new(SessionStatus {
                        acked: 0,
                        owner_attached: false,
                        ended: false,
                    }),
                });
                sessions.insert(session, Arc::clone(&created));
                created
            }
        };
        let notice_rx = entry.notice.subscribe();
        let sync_rx = entry.sync.subscribe();
        {
            let mut st = lock(&entry.state);
            st.owner = Some(attachment);
            st.acked = 0;
            if st.observers.is_empty() {
                st.stream_floor = 0;
            } else {
                // A new page took the session over: it must show the
                // notice before anything is streamed again.
                entry.pause_all(&mut st);
                st.stream_floor = entry.announce(&mut st);
            }
            entry.publish_status(&st);
        }
        drop(sessions);
        Some(OwnerHandle {
            hub: Arc::clone(&self.inner),
            session: entry,
            attachment,
            notice_rx,
            sync_rx,
        })
    }

    /// Whether a socket currently owns the stream of `session`.
    pub fn owner_attached(&self, session: Uuid) -> bool {
        lock(&self.inner.sessions)
            .get(&session)
            .is_some_and(|entry| lock(&entry.state).owner.is_some())
    }

    // ----- observers -------------------------------------------------------

    /// Count a new observer in the owner's notice. It receives nothing
    /// until [`ObserverHandle::go_live`].
    pub fn join(&self, admission: Admission) -> Result<ObserverHandle, EndCause> {
        let session = lock(&self.inner.sessions)
            .get(&admission.session)
            .cloned()
            .ok_or(EndCause::OwnerAbsent)?;
        let id = self.inner.next_id();
        let (tx, rx) = mpsc::channel(OBSERVER_QUEUE_FRAMES);
        let (end, end_rx) = watch::channel(None);
        let status_rx = session.status.subscribe();
        let required_generation = {
            let mut st = lock(&session.state);
            if st.ended {
                return Err(EndCause::SessionEnded);
            }
            if st.owner.is_none() {
                return Err(EndCause::OwnerAbsent);
            }
            st.observers.insert(
                id,
                Slot {
                    tx,
                    end,
                    phase: Phase::Pending,
                    operator: admission.operator,
                    auth_session: admission.auth_session,
                    queued_bytes: Arc::new(AtomicUsize::new(0)),
                    _reservation: admission.reservation,
                },
            );
            session.announce(&mut st)
        };
        Ok(ObserverHandle {
            hub: Arc::clone(&self.inner),
            session,
            id,
            rx,
            end_rx,
            status_rx,
            required_generation,
            observation_id: admission.observation_id,
            reason: admission.reason,
        })
    }

    /// End every observation of `session`: it was terminated or closed.
    pub fn end_session(&self, session: Uuid, cause: EndCause) {
        let Some(entry) = lock(&self.inner.sessions).get(&session).cloned() else {
            return;
        };
        entry.end(&mut lock(&entry.state), cause);
        self.inner.collect(&entry);
    }

    /// End every observation run by `operator`: logged out, deactivated
    /// or stripped of a permission.
    pub fn end_operator(&self, operator: Uuid, cause: EndCause) {
        // A ticket not redeemed yet must not outlive what ends here.
        lock(&self.inner.tickets).retain(|_, ticket| ticket.operator != operator);
        self.end_where(cause, |slot| slot.operator == operator);
    }

    /// End the observations `operator` opened from any login session
    /// but `kept`: the others were revoked.
    pub fn end_operator_except(&self, operator: Uuid, kept: Uuid, cause: EndCause) {
        lock(&self.inner.tickets)
            .retain(|_, ticket| ticket.operator != operator || ticket.auth_session == kept);
        self.end_where(cause, |slot| {
            slot.operator == operator && slot.auth_session != kept
        });
    }

    /// End every observation opened from one login session: it was
    /// closed or revoked. The operator's other login sessions keep
    /// theirs.
    pub fn end_auth_session(&self, auth_session: Uuid, cause: EndCause) {
        lock(&self.inner.tickets).retain(|_, ticket| ticket.auth_session != auth_session);
        self.end_where(cause, |slot| slot.auth_session == auth_session);
    }

    fn end_where(&self, cause: EndCause, matches: impl Fn(&Slot) -> bool) {
        let entries: Vec<Arc<Session>> = lock(&self.inner.sessions).values().cloned().collect();
        for entry in entries {
            {
                let mut st = lock(&entry.state);
                let evictions: Vec<(u64, EndCause)> = st
                    .observers
                    .iter()
                    .filter(|(_, slot)| matches(slot))
                    .map(|(id, _)| (*id, cause))
                    .collect();
                entry.evict(&mut st, evictions);
            }
            self.inner.collect(&entry);
        }
    }
}

// ---------------------------------------------------------------------------
// Owner handle
// ---------------------------------------------------------------------------

/// What the hub asks of the owner's socket loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerEvent {
    /// Send this notice to the owner's page.
    Notice(OwnerNotice),
    /// RDP: ask the proxy for a complete picture, with this identifier.
    /// SSH sessions never get one: the screen is rebuilt in `vauban-web`.
    SyncRequested(u64),
}

/// The owner's socket loop's view of the hub.
///
/// Every method is synchronous and never waits on an observer. Dropping
/// the handle detaches the owner: observers are suspended, not ended.
pub struct OwnerHandle {
    hub: Arc<HubInner>,
    session: Arc<Session>,
    attachment: u64,
    notice_rx: watch::Receiver<OwnerNotice>,
    sync_rx: watch::Receiver<u64>,
}

impl OwnerHandle {
    /// Wait for the next thing the owner's loop must do.
    pub async fn next_event(&mut self) -> OwnerEvent {
        tokio::select! {
            changed = self.notice_rx.changed() => {
                if changed.is_err() {
                    std::future::pending::<()>().await;
                }
                OwnerEvent::Notice(*self.notice_rx.borrow_and_update())
            }
            changed = self.sync_rx.changed() => {
                if changed.is_err() {
                    std::future::pending::<()>().await;
                }
                OwnerEvent::SyncRequested(*self.sync_rx.borrow_and_update())
            }
        }
    }

    /// Run `f` on the state if this handle still owns the session.
    fn with_state(&self, f: impl FnOnce(&Session, &Arc<MemoryBudget>, &mut SessionState)) {
        let mut st = lock(&self.session.state);
        if st.owner == Some(self.attachment) && !st.ended {
            f(&self.session, &self.hub.budget, &mut st);
        }
    }

    /// The owner's page displayed the notice of `generation`.
    ///
    /// A generation never announced, or older than one already
    /// acknowledged, is ignored.
    pub fn ack(&self, generation: u64) {
        self.with_state(|session, budget, st| {
            if generation > st.generation || generation <= st.acked {
                return;
            }
            let was_streaming = st.streaming();
            st.acked = generation;
            session.publish_status(st);
            if !was_streaming {
                session.resync_all(budget, st);
            }
        });
    }

    /// SSH: output bytes just forwarded to the owner.
    pub fn publish_ssh_output(&self, data: &[u8]) {
        self.with_state(|session, budget, st| {
            if let Screen::Ssh { screen, charge } = &mut st.screen
                && screen.is_available()
            {
                screen.feed(data);
                if !screen.is_available() {
                    // The operators already watching go on: they get the
                    // bytes the owner gets. Nobody else can join.
                    warn!(session = %session.uuid, "live observation: the output asked too much \
                           of the terminal emulator; this session can no longer be watched");
                    *charge = None;
                }
            }
            session.fan_out(budget, st, &Outgoing::SshOutput(data));
        });
    }

    /// SSH: the owner's terminal changed size.
    pub fn ssh_resize(&self, cols: u16, rows: u16) {
        let screens = Arc::clone(&self.hub.screens);
        self.with_state(|session, budget, st| {
            let Screen::Ssh { screen, charge } = &mut st.screen else {
                return;
            };
            // A lost screen stays lost: a blank one would be shown as
            // the session's.
            if !screen.is_available() {
                return;
            }
            // Charge the new size before giving the old one back, so the
            // budget is never under-counted.
            let wanted = screens.try_charge(ssh_screen::memory_estimate(cols, rows));
            if wanted.is_none() {
                // No room for this size: the screen is no longer tracked.
                warn!(session = %session.uuid, cols, rows, "live observation: no memory left \
                       for the terminal state; this session can no longer be watched");
                **screen = SshScreen::lost();
                *charge = None;
                let ids: Vec<(u64, EndCause)> = st
                    .observers
                    .keys()
                    .map(|id| (*id, EndCause::MemoryLimit))
                    .collect();
                session.evict(st, ids);
                return;
            }
            *charge = wanted;
            screen.resize(cols, rows);
            if let Some((cols, rows)) = screen.size() {
                session.fan_out(budget, st, &Outgoing::SshResize { cols, rows });
            }
        });
    }

    /// RDP: a frame of the main H.264 stream, as sent to the owner.
    pub fn publish_rdp_video(&self, keyframe: bool, width: u16, height: u16, frame: &[u8]) {
        self.with_state(|session, budget, st| {
            if let Screen::Rdp {
                width: w,
                height: h,
                ..
            } = &mut st.screen
            {
                (*w, *h) = (width, height);
            }
            session.fan_out(
                budget,
                st,
                &Outgoing::RdpVideo {
                    keyframe,
                    payload: frame,
                },
            );
        });
    }

    /// RDP: a frame of the auxiliary chroma stream, as sent to the owner.
    pub fn publish_rdp_aux(&self, frame: &[u8]) {
        self.with_state(|session, budget, st| {
            session.fan_out(budget, st, &Outgoing::RdpAux(frame));
        });
    }

    /// RDP: a PNG region update, as sent to the owner.
    pub fn publish_rdp_region(&self, frame: &[u8]) {
        self.with_state(|session, budget, st| {
            session.fan_out(budget, st, &Outgoing::RdpRegion(frame));
        });
    }

    /// RDP: one tile of a complete picture. Never sent to the owner.
    pub fn publish_rdp_tile(&self, sync_id: u64, last: bool, tile: &[u8]) {
        self.with_state(|session, budget, st| {
            session.fan_out(
                budget,
                st,
                &Outgoing::RdpTile {
                    sync_id,
                    last,
                    payload: tile,
                },
            );
        });
    }

    /// RDP: the owner's page negotiated its display mode.
    pub fn rdp_mode(&self, video: bool, avc444: bool) {
        self.with_state(|session, budget, st| {
            if let Screen::Rdp {
                video: v,
                avc444: a,
                ..
            } = &mut st.screen
            {
                if (*v, *a) == (video, avc444) {
                    return;
                }
                (*v, *a) = (video, avc444);
            }
            session.resync_all(budget, st);
        });
    }

    /// RDP: the remote desktop changed size.
    pub fn rdp_desktop_resize(&self, width: u16, height: u16) {
        self.with_state(|session, budget, st| {
            if let Screen::Rdp {
                width: w,
                height: h,
                ..
            } = &mut st.screen
            {
                (*w, *h) = (width, height);
            }
            session.resync_all(budget, st);
        });
    }

    /// The session is over: end every observation of it.
    ///
    /// Without effect from a socket that no longer owns the session.
    pub fn session_ended(&self) {
        self.with_state(|session, _, st| session.end(st, EndCause::SessionEnded));
    }
}

/// Next event for the owner's loop. Never resolves without a handle, so
/// a `select!` arm built on it is inert while the feature is off.
pub async fn next_owner_event(handle: &mut Option<OwnerHandle>) -> OwnerEvent {
    match handle {
        Some(handle) => handle.next_event().await,
        None => std::future::pending().await,
    }
}

impl Drop for OwnerHandle {
    fn drop(&mut self) {
        {
            let mut st = lock(&self.session.state);
            if st.owner == Some(self.attachment) {
                st.owner = None;
                self.session.pause_all(&mut st);
                self.session.publish_status(&st);
            }
        }
        self.hub.collect(&self.session);
    }
}

// ---------------------------------------------------------------------------
// Observer handle
// ---------------------------------------------------------------------------

/// What an observer's socket loop reads from the hub.
#[derive(Debug)]
pub enum ObserverEvent {
    /// A new initial state follows: reset the viewer. JSON text frame.
    Sync(String),
    /// The owner's socket is away: nothing is live.
    Paused,
    /// A binary frame, header included.
    Frame(Bytes),
    /// The observation is over.
    Ended(EndCause),
}

/// One observer's view of the hub. Dropping it leaves the session and
/// updates the owner's notice.
pub struct ObserverHandle {
    hub: Arc<HubInner>,
    session: Arc<Session>,
    id: u64,
    rx: mpsc::Receiver<Queued>,
    end_rx: watch::Receiver<Option<EndCause>>,
    status_rx: watch::Receiver<SessionStatus>,
    required_generation: u64,
    observation_id: Uuid,
    reason: String,
}

impl ObserverHandle {
    pub fn observation_id(&self) -> Uuid {
        self.observation_id
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }

    pub fn protocol(&self) -> Protocol {
        self.session.protocol
    }

    /// Whether a socket currently owns the session.
    pub fn owner_attached(&self) -> bool {
        self.status_rx.borrow().owner_attached
    }

    fn ended_cause(&self) -> Option<EndCause> {
        *self.end_rx.borrow()
    }

    /// Wait until the owner's page acknowledged a notice that counts
    /// this observer.
    pub async fn wait_owner_ack(&mut self, timeout: Duration) -> Result<(), EndCause> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(cause) = self.ended_cause() {
                return Err(cause);
            }
            let status = *self.status_rx.borrow_and_update();
            if status.ended {
                return Err(EndCause::SessionEnded);
            }
            if !status.owner_attached {
                return Err(EndCause::OwnerAbsent);
            }
            if status.acked >= self.required_generation {
                return Ok(());
            }
            tokio::select! {
                changed = self.status_rx.changed() => {
                    if changed.is_err() {
                        return Err(EndCause::SessionEnded);
                    }
                }
                _ = self.end_rx.changed() => {}
                () = tokio::time::sleep_until(deadline) => {
                    return Err(EndCause::OwnerClientUnsupported);
                }
            }
        }
    }

    /// Start receiving: the initial state is captured and this observer
    /// is opened in one step, so no output falls between the two.
    pub fn go_live(&mut self) -> Result<(), EndCause> {
        let mut st = lock(&self.session.state);
        if st.ended {
            return Err(EndCause::SessionEnded);
        }
        // The caller waited for the acknowledgement. Checked here as
        // well, under the lock that orders the outputs: the guarantee
        // does not rest on the order of two calls elsewhere.
        if st.streaming() && st.acked < self.required_generation {
            return Err(EndCause::OwnerClientUnsupported);
        }
        let Some(slot) = st.observers.get_mut(&self.id) else {
            return Err(self.ended_cause().unwrap_or(EndCause::SessionEnded));
        };
        slot.phase = Phase::Live(Gate::Closed);
        let outcome = if st.streaming() {
            self.session
                .sync_slot(&self.hub.budget, &mut st, self.id)
                .map(|needs_picture| {
                    if needs_picture {
                        self.session.request_picture(&mut st);
                    }
                })
        } else {
            st.observers
                .get(&self.id)
                .map_or(Ok(()), |slot| slot.push(Queued::Paused))
        };
        if let Err(cause) = outcome {
            self.session.evict(&mut st, vec![(self.id, cause)]);
            return Err(cause);
        }
        Ok(())
    }

    /// Next event to write to the operator's page.
    pub async fn next_event(&mut self) -> ObserverEvent {
        if let Some(cause) = self.ended_cause() {
            return ObserverEvent::Ended(cause);
        }
        tokio::select! {
            biased;
            _ = self.end_rx.changed() => {
                ObserverEvent::Ended(self.ended_cause().unwrap_or(EndCause::SessionEnded))
            }
            item = self.rx.recv() => match item {
                Some(Queued::Sync(json)) => ObserverEvent::Sync(json),
                Some(Queued::Paused) => ObserverEvent::Paused,
                Some(Queued::Frame { bytes, .. }) => ObserverEvent::Frame(bytes),
                None => ObserverEvent::Ended(
                    self.ended_cause().unwrap_or(EndCause::SessionEnded),
                ),
            },
        }
    }
}

#[cfg(test)]
impl ObserverHandle {
    /// Next event already available, without waiting.
    pub(crate) fn try_next_event(&mut self) -> Option<ObserverEvent> {
        if let Some(cause) = self.ended_cause() {
            return Some(ObserverEvent::Ended(cause));
        }
        match self.rx.try_recv().ok()? {
            Queued::Sync(json) => Some(ObserverEvent::Sync(json)),
            Queued::Paused => Some(ObserverEvent::Paused),
            Queued::Frame { bytes, .. } => Some(ObserverEvent::Frame(bytes)),
        }
    }

    pub(crate) fn required_generation(&self) -> u64 {
        self.required_generation
    }
}

impl Drop for ObserverHandle {
    fn drop(&mut self) {
        // Give the queued bytes back before the slot is counted out.
        self.rx.close();
        while self.rx.try_recv().is_ok() {}
        self.hub.leave(&self.session, self.id);
    }
}

#[cfg(test)]
#[path = "hub_tests.rs"]
mod tests;
