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

//! MCP recording — JSONL source of truth + bit-faithful asciicast v2 mirror.
//!
//! Layout (06 + solution E):
//! ```text
//! {storage}/YYYY/MM/{uuid}/
//!   session.mcp.jsonl   ← integrity / WORM (blake3)
//!   session.cast        ← same payloads in asciicast frames (player SSH)
//!   meta.json
//! ```
//!
//! Each event is serialized once (`redact` → compact JSON). That exact string
//! is appended to the JSONL (plus `\n`) and embedded as the asciicast `o`
//! payload, in its visible form ([`visible_controls`]: DEL and C1
//! controls written as `\u009b` text, so a player shows them and never
//! obeys them). Finalize re-reads both files and refuses a clean seal
//! unless `join(cast_o_payloads, "\n") + "\n" == visible(jsonl_bytes)`.
//!
//! **FD lease vs local open:** when a supervisor recording lease channel is
//! wired (`lease_tx = Some`), all opens/writes go through that channel and
//! **fail closed** on lease error/timeout — never fall back to a local
//! `OpenOptions` (Capsicum leaf must not open recording paths itself).
//! Local open remains the lab path when `lease_tx` is `None`.

use serde_json::{Value, json};
use shared::json_redact::redact_sensitive_json;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, error, info, warn};

pub const FORMAT_MCP_JSONL_V1: &str = "mcp-jsonl-v1";
pub const PLAYBACK_ASCIICAST_V2: &str = "asciicast-v2";
pub const PAYLOAD_ENCODING_JSON_EVENTS_V1: &str = "json-events-v1";
pub const JSONL_FILE_NAME: &str = "session.mcp.jsonl";
pub const CAST_FILE_NAME: &str = "session.cast";
pub const META_FILE_NAME: &str = "meta.json";
const CAST_WIDTH: u16 = 120;
const CAST_HEIGHT: u16 = 40;
/// Playback spacing between MCP events in the asciicast mirror.
/// Wall-clock session time is often under 10 ms (unplayable in asciinema);
/// payloads stay bit-identical — only frame timestamps stretch.
const CAST_EVENT_SPACING_SECS: f64 = 0.35;

/// Request a recording file FD from the supervisor control loop.
pub struct RecordingLeaseReq {
    pub session_id: String,
    pub relative_path: String,
    pub read_only: bool,
    pub reply: oneshot::Sender<Result<File, String>>,
}

pub type RecordingLeaseTx = mpsc::Sender<RecordingLeaseReq>;

/// Date-partitioned session directory relative to storage root.
/// `open_unix` is the visit start (seconds since epoch), frozen at hop 1.
pub fn compute_base_dir(session_id: &str, open_unix: u64) -> String {
    let days = open_unix / 86_400;
    let (year, month) = unix_days_to_year_month(days);
    let safe = sanitize_session_id(session_id);
    format!("{year}/{month:02}/{safe}")
}

pub fn compute_jsonl_relative_path(session_id: &str, open_unix: u64) -> String {
    format!(
        "{}/{}",
        compute_base_dir(session_id, open_unix),
        JSONL_FILE_NAME
    )
}

pub fn compute_cast_relative_path(session_id: &str, open_unix: u64) -> String {
    format!(
        "{}/{}",
        compute_base_dir(session_id, open_unix),
        CAST_FILE_NAME
    )
}

pub fn compute_meta_relative_path(session_id: &str, open_unix: u64) -> String {
    format!(
        "{}/{}",
        compute_base_dir(session_id, open_unix),
        META_FILE_NAME
    )
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn sanitize_session_id(session_id: &str) -> String {
    session_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn unix_days_to_year_month(days: u64) -> (i32, u32) {
    let z = days as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as i32, m as u32)
}

/// Build one asciicast v2 header line (includes trailing newline).
pub fn cast_header_line(session_id: &str) -> String {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let title = format!("MCP:{session_id}");
    let title_json = serde_json::to_string(&title).unwrap_or_else(|_| "\"MCP\"".to_string());
    format!(
        "{{\"version\":2,\"width\":{CAST_WIDTH},\"height\":{CAST_HEIGHT},\
         \"timestamp\":{timestamp},\"title\":{title_json}}}\n"
    )
}

/// Encode one event payload string as an asciicast `o` frame (trailing
/// newline), in its visible form ([`visible_controls`]): text an agent or
/// a server put in an event can never drive a player through CSI or OSC.
pub fn cast_frame_line(t_rel_secs: f64, payload: &str) -> io::Result<String> {
    let payload_json =
        serde_json::to_string(&*visible_controls(payload)).map_err(io::Error::other)?;
    Ok(format!("[{t_rel_secs:.6},\"o\",{payload_json}]\n"))
}

/// A recorded line as the cast shows it: DEL and the C1 controls
/// (U+007F..U+009F, e.g. U+009B, an 8-bit CSI a terminal obeys) are
/// written as the six characters `\u009b` in the text itself, so a player
/// displays them and never runs them (a JSON escape alone would decode
/// back to the raw control). C0 controls never appear raw in a line: JSON
/// escapes them. A JSONL line never holds these six characters for a C1
/// control (JSON writes C1 raw), so the form is unambiguous.
pub fn visible_controls(line: &str) -> std::borrow::Cow<'_, str> {
    let c1 = |c: char| ('\u{7f}'..='\u{9f}').contains(&c);
    if !line.chars().any(c1) {
        return std::borrow::Cow::Borrowed(line);
    }
    let mut out = String::with_capacity(line.len() + 8);
    for c in line.chars() {
        if c1(c) {
            out.push_str(&format!("\\u{:04x}", c as u32));
        } else {
            out.push(c);
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Extract `o` payload strings from an asciicast v2 file (skips header).
pub fn extract_payloads_from_cast(cast_bytes: &[u8]) -> Result<Vec<String>, String> {
    let text = std::str::from_utf8(cast_bytes).map_err(|e| format!("cast utf8: {e}"))?;
    let mut lines = text.lines().filter(|l| !l.is_empty());
    let header = lines
        .next()
        .ok_or_else(|| "cast missing header".to_string())?;
    let header_v: Value =
        serde_json::from_str(header).map_err(|e| format!("cast header json: {e}"))?;
    let version = header_v
        .get("version")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "cast header missing version".to_string())?;
    if version != 2 {
        return Err(format!("cast unsupported version {version}"));
    }
    let mut out = Vec::new();
    for (idx, line) in lines.enumerate() {
        let v: Value =
            serde_json::from_str(line).map_err(|e| format!("cast event {idx} json: {e}"))?;
        let arr = v
            .as_array()
            .ok_or_else(|| format!("cast event {idx}: not an array"))?;
        if arr.len() < 3 {
            return Err(format!("cast event {idx}: short array"));
        }
        let code = arr[1]
            .as_str()
            .ok_or_else(|| format!("cast event {idx}: code not string"))?;
        if code != "o" {
            return Err(format!("cast event {idx}: expected o, got {code}"));
        }
        let payload = arr[2]
            .as_str()
            .ok_or_else(|| format!("cast event {idx}: payload not string"))?;
        out.push(payload.to_string());
    }
    Ok(out)
}

/// Rebuild JSONL bytes from cast `o` payloads (each payload + `\n`).
pub fn jsonl_bytes_from_payloads(payloads: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in payloads {
        out.extend_from_slice(p.as_bytes());
        out.push(b'\n');
    }
    out
}

/// True iff cast `o` payloads reconstruct `jsonl_bytes` exactly, in its
/// visible form ([`visible_controls`]).
pub fn cast_mirrors_jsonl(jsonl_bytes: &[u8], cast_bytes: &[u8]) -> Result<bool, String> {
    let payloads = extract_payloads_from_cast(cast_bytes)?;
    let Ok(jsonl) = std::str::from_utf8(jsonl_bytes) else {
        return Ok(false);
    };
    Ok(jsonl_bytes_from_payloads(&payloads) == visible_controls(jsonl).as_bytes())
}

/// What a line-by-line pass over a finished recording found.
pub struct StreamCheck {
    pub digest: String,
    pub cast_digest: String,
    pub bytes: u64,
    pub events: u64,
    /// The cast's `o` payloads rebuild the JSONL exactly, in its visible
    /// form ([`visible_controls`]); `Err` when the cast does not parse.
    pub mirrors: Result<bool, String>,
}

/// The `o` payload of one cast event line.
fn cast_payload(line: &[u8], idx: usize) -> Result<String, String> {
    let v: Value =
        serde_json::from_slice(line).map_err(|e| format!("cast event {idx} json: {e}"))?;
    let arr = v
        .as_array()
        .ok_or_else(|| format!("cast event {idx}: not an array"))?;
    match (
        arr.get(1).and_then(Value::as_str),
        arr.get(2).and_then(Value::as_str),
    ) {
        (Some("o"), Some(p)) => Ok(p.to_string()),
        _ => Err(format!("cast event {idx}: not an o frame")),
    }
}

/// `true`: the first `len` bytes of `file` have the digest `want`.
fn begins_with(file: &mut File, len: u64, want: &str) -> io::Result<bool> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = blake3::Hasher::new();
    let read = io::copy(&mut io::Read::take(&*file, len), &mut hasher)?;
    Ok(read == len && hasher.finalize().to_hex().as_str() == want)
}

/// Hash both files and check that the cast mirrors the JSONL, reading one
/// line at a time from the start of each: a large recording is never held
/// in memory.
pub fn verify_streaming(jsonl: &mut File, cast: &mut File) -> io::Result<StreamCheck> {
    jsonl.seek(SeekFrom::Start(0))?;
    cast.seek(SeekFrom::Start(0))?;
    let mut jr = io::BufReader::new(&*jsonl);
    let mut cr = io::BufReader::new(&*cast);
    let (mut jh, mut ch) = (blake3::Hasher::new(), blake3::Hasher::new());
    let (mut bytes, mut events) = (0u64, 0u64);
    let mut header = Vec::new();
    cr.read_until(b'\n', &mut header)?;
    ch.update(&header);
    let mut mirrors: Result<bool, String> = match serde_json::from_slice::<Value>(&header) {
        Ok(h) if h.get("version").and_then(Value::as_u64) == Some(2) => Ok(true),
        Ok(_) => Err("cast header: not asciicast v2".into()),
        Err(e) => Err(format!("cast header json: {e}")),
    };
    let (mut jline, mut cline) = (Vec::new(), Vec::new());
    let mut idx = 0usize;
    loop {
        jline.clear();
        let jn = jr.read_until(b'\n', &mut jline)?;
        if jn > 0 {
            jh.update(&jline);
            bytes += jn as u64;
            events += u64::from(jline.ends_with(b"\n"));
        }
        let payload = loop {
            cline.clear();
            let cn = cr.read_until(b'\n', &mut cline)?;
            if cn == 0 {
                break None;
            }
            ch.update(&cline);
            if cline.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            idx += 1;
            break Some(cast_payload(&cline, idx));
        };
        match (jn, payload) {
            (0, None) => break,
            (_, Some(Err(e))) => {
                if mirrors.is_ok() {
                    mirrors = Err(e);
                }
            }
            (0, Some(Ok(_))) | (_, None) => {
                if mirrors == Ok(true) {
                    mirrors = Ok(false);
                }
            }
            (_, Some(Ok(p))) => {
                let mut expect = p.into_bytes();
                expect.push(b'\n');
                let shown = std::str::from_utf8(&jline).map(visible_controls);
                if mirrors == Ok(true) && shown.map_or(true, |j| expect != j.as_bytes()) {
                    mirrors = Ok(false);
                }
            }
        }
    }
    Ok(StreamCheck {
        digest: jh.finalize().to_hex().to_string(),
        cast_digest: ch.finalize().to_hex().to_string(),
        bytes,
        events,
        mirrors,
    })
}

/// Cap on one visit's recorded JSONL bytes (the cast mirrors the same
/// lines): 256 MiB. Not configurable yet: the supervisor emits no setting
/// for it.
pub const DEFAULT_MAX_RECORDING_BYTES: u64 = 256 * 1024 * 1024;

/// The limit the supervisor emits (`[mcp].max_recording_bytes`), or the
/// default when it is missing or is no number.
fn max_recording_bytes(given: Option<&str>) -> u64 {
    given
        .and_then(|v| v.trim().parse().ok())
        .filter(|v| *v > 0)
        .unwrap_or(DEFAULT_MAX_RECORDING_BYTES)
}

/// Why a visit ends when its recording reached its cap (`data.reason`,
/// web's stored reason, the `session_end` reason).
pub const RECORDING_LIMIT: &str = "recording_limit";

/// What the agent reads when its visit ended on the recording cap.
pub const RECORDING_LIMIT_SENTENCE: &str =
    "Session closed because its recording reached the size limit. Open a new session to continue.";

struct ActiveRecording {
    /// Events this recording misses: refused once it was full or while it
    /// was being created, or not written (disk error). The end line says how
    /// many, so the cut is never silent.
    refused_events: u64,
    /// A line was cut and could not be taken back: nothing more is written
    /// behind it, where it would be read as part of that line.
    broken: bool,
    /// Bytes of the cast, for the same purpose as `total_bytes`.
    cast_len: u64,
    jsonl: File,
    cast: File,
    hasher: blake3::Hasher,
    cast_hasher: blake3::Hasher,
    total_bytes: u64,
    total_events: u64,
    started: Instant,
    /// Next asciicast timestamp (stretched for playability).
    cast_t_rel: f64,
    relative_jsonl: String,
    relative_cast: String,
    relative_meta: String,
}

/// One visit's recording under a lock of its own: a disk that is slow for
/// one visit holds no other. `None` once the end line is written, so an
/// append that comes late finds no recording.
type Recording = Arc<VisitRecording>;
struct VisitRecording {
    /// The cap was reached: no new event is written; only the results of
    /// calls already announced and the end line still are. Read without the lock below: every request asks,
    /// under the lock of all visits, and must not wait for this one's disk.
    full: AtomicBool,
    active: Mutex<Option<ActiveRecording>>,
}
/// `None` once the recording is open, or will not be.
type Early = Arc<Mutex<Option<EarlyLines>>>;

fn hold<T>(lock: &Mutex<T>) -> MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(|e| e.into_inner())
}

/// Run `work`, which waits on the disk, without taking a worker of the async
/// runtime away from the other visits.
fn off_the_workers<T>(work: impl FnOnce() -> T) -> T {
    use tokio::runtime::{Handle, RuntimeFlavor};
    match Handle::try_current().map(|h| h.runtime_flavor()) {
        Ok(RuntimeFlavor::MultiThread) => tokio::task::block_in_place(work),
        _ => work(),
    }
}

/// Per-process recording hub (JSONL + cast mirror).
#[derive(Clone)]
pub struct McpRecording {
    inner: Arc<McpRecordingInner>,
}

struct McpRecordingInner {
    storage_base: PathBuf,
    /// Most JSONL bytes one visit may write (results owed and the end
    /// line excepted).
    max_bytes: u64,
    lease_tx: Option<RecordingLeaseTx>,
    /// Held to find a recording, never while a disk is waited for.
    sessions: Mutex<HashMap<String, Recording>>,
    /// Lines of visits whose recording is being created, written after its
    /// `session_open`. A visit's early lines are locked before its recording.
    opening: Mutex<HashMap<String, Early>>,
}

/// What was recorded of a visit before its recording was open.
#[derive(Default)]
struct EarlyLines {
    lines: Vec<Value>,
    /// Lines past [`MAX_EARLY_LINES`]: the recording misses them.
    refused: u64,
}

/// Most lines kept for one visit while its recording is being created.
pub(crate) const MAX_EARLY_LINES: usize = 64;

/// See [`McpRecording::busy_disk`]: free again once dropped.
#[cfg(test)]
pub(crate) struct BusyDisk(Option<(std::sync::mpsc::Sender<()>, std::thread::JoinHandle<()>)>);

#[cfg(test)]
impl Drop for BusyDisk {
    fn drop(&mut self) {
        if let Some((go, thread)) = self.0.take() {
            drop(go);
            let _ = thread.join();
        }
    }
}

impl McpRecording {
    pub fn from_env(lease_tx: Option<RecordingLeaseTx>) -> Self {
        let storage_base = std::env::var("VAUBAN_RECORDING_STORAGE_PATH")
            .or_else(|_| std::env::var("MCP_RECORDING_DIR"))
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("recordings"));
        Self::with_storage(storage_base, lease_tx)
    }

    /// Test helper: the same fresh hub with a cap of `max_bytes` per visit.
    #[cfg(test)]
    pub(crate) fn with_max_bytes(mut self, max_bytes: u64) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.max_bytes = max_bytes;
        }
        self
    }

    /// The visit's recording reached its cap: the visit must end.
    pub fn is_full(&self, session_id: &str) -> bool {
        self.recording(session_id)
            .is_some_and(|rec| rec.full.load(Ordering::Acquire))
    }

    pub(crate) fn with_storage(storage_base: PathBuf, lease_tx: Option<RecordingLeaseTx>) -> Self {
        // With the lease wired, every file is opened by the supervisor
        // and handed over as a descriptor: this process opens no path
        // under the storage root, and must not try to create it. It runs
        // under its own user, which has no right to, so the attempt only
        // logged "Permission denied" at every start. The root is then a
        // name for the logs. Without a lease (lab, tests) files are
        // opened here and the directory is needed.
        if lease_tx.is_none()
            && let Err(e) = fs::create_dir_all(&storage_base)
        {
            let dir = storage_base.display();
            warn!(
                dir = %dir,
                error = %e,
                "MCP recording storage create failed"
            );
        }
        Self {
            inner: Arc::new(McpRecordingInner {
                storage_base,
                max_bytes: max_recording_bytes(
                    std::env::var("VAUBAN_MCP_MAX_RECORDING_BYTES")
                        .ok()
                        .as_deref(),
                ),
                lease_tx,
                sessions: Mutex::new(HashMap::new()),
                opening: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// Test / lab helper with an explicit storage root (no FD lease).
    #[cfg(test)]
    pub fn with_storage_base(storage_base: PathBuf) -> Self {
        Self::with_storage(storage_base, None)
    }

    /// Test helper: storage root + FD lease channel (production-shaped).
    #[cfg(test)]
    pub fn with_storage_base_and_lease(storage_base: PathBuf, lease_tx: RecordingLeaseTx) -> Self {
        Self::with_storage(storage_base, Some(lease_tx))
    }

    /// When a lease channel is wired, local `open` is forbidden (Capsicum).
    fn fd_lease_required(&self) -> bool {
        self.inner.lease_tx.is_some()
    }

    pub fn storage_base(&self) -> &Path {
        &self.inner.storage_base
    }

    /// Open JSONL + cast for a session. Idempotent. Uses wall clock as the
    /// YYYY/MM anchor (lab HTTP register / tests).
    #[cfg(test)]
    pub async fn open_session(&self, session_id: &str) -> io::Result<()> {
        self.open_session_at(session_id, unix_now_secs()).await
    }

    /// Open JSONL + cast using a frozen hop-1 unix timestamp (seconds).
    pub async fn open_session_at(&self, session_id: &str, open_unix: u64) -> io::Result<()> {
        {
            if self.recording(session_id).is_some() {
                return Ok(());
            }
        }
        let relative_jsonl = compute_jsonl_relative_path(session_id, open_unix);
        let relative_cast = compute_cast_relative_path(session_id, open_unix);
        let relative_meta = compute_meta_relative_path(session_id, open_unix);
        let jsonl = self.open_write_file(session_id, &relative_jsonl).await?;
        let mut cast = self.open_write_file(session_id, &relative_cast).await?;

        let header = cast_header_line(session_id);
        let header_bytes = header.as_bytes();
        off_the_workers(|| {
            cast.write_all(header_bytes)?;
            to_disk(&cast)
        })?;

        let mut cast_hasher = blake3::Hasher::new();
        cast_hasher.update(header_bytes);

        let rec = ActiveRecording {
            refused_events: 0,
            broken: false,
            cast_len: header_bytes.len() as u64,
            jsonl,
            cast,
            hasher: blake3::Hasher::new(),
            cast_hasher,
            total_bytes: 0,
            total_events: 0,
            started: Instant::now(),
            cast_t_rel: 0.0,
            relative_jsonl,
            relative_cast,
            relative_meta,
        };
        let rec = Arc::new(VisitRecording {
            full: AtomicBool::new(false),
            active: Mutex::new(Some(rec)),
        });
        hold(&self.inner.sessions).insert(session_id.to_string(), rec);
        info!(session_id = %session_id, "MCP JSONL+cast recording opened");
        Ok(())
    }

    fn recording(&self, session_id: &str) -> Option<Recording> {
        hold(&self.inner.sessions).get(session_id).cloned()
    }

    fn early(&self, session_id: &str) -> Option<Early> {
        hold(&self.inner.opening).get(session_id).cloned()
    }

    /// No line is kept for later any more; waits for [`Self::opened`] when it
    /// runs. Says how many lines are lost with it.
    fn forget_early(&self, session_id: &str) -> u64 {
        let early = hold(&self.inner.opening).remove(session_id);
        early
            .and_then(|early| off_the_workers(|| hold(&early).take()))
            .map_or(0, |early| early.lines.len() as u64 + early.refused)
    }

    /// Test helper: the disk of this visit does not answer until the end of
    /// what is returned.
    #[cfg(test)]
    pub(crate) fn busy_disk(&self, session_id: &str) -> BusyDisk {
        let disk = self.recording(session_id).expect("a recording");
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let (held, is_held) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let _disk = hold(&disk.active);
            held.send(()).expect("the test waits");
            wait.recv_timeout(Duration::from_secs(20)).ok();
        });
        is_held.recv().expect("the disk is held");
        BusyDisk(Some((go, thread)))
    }

    #[cfg(test)]
    fn with_active<T>(&self, session_id: &str, f: impl FnOnce(&mut ActiveRecording) -> T) -> T {
        let rec = self.recording(session_id).expect("a recording");
        f(hold(&rec.active).as_mut().expect("an open recording"))
    }

    /// The visit is known and its recording comes next: until
    /// [`Self::opened`], what others record of it (a comparison of its
    /// server that another visit started) is kept instead of refused.
    pub fn expect_session(&self, session_id: &str) {
        hold(&self.inner.opening)
            .entry(session_id.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(Some(EarlyLines::default()))));
    }

    /// Write `first`, the visit's `session_open`, then the lines kept
    /// meanwhile.
    pub fn opened(&self, session_id: &str, first: Value) -> io::Result<()> {
        let entry = self.early(session_id);
        let written = off_the_workers(|| {
            // Held to the end: a line that comes now is written after these.
            let mut held = entry.as_ref().map(|early| hold(early));
            let early = held.as_mut().and_then(|e| e.take()).unwrap_or_default();
            if early.refused > 0
                && let Some(rec) = self.recording(session_id)
                && let Some(rec) = hold(&rec.active).as_mut()
            {
                rec.refused_events += early.refused;
            }
            self.append_now(session_id, first, true)?;
            for line in early.lines {
                self.append_now(session_id, line, true)?;
            }
            Ok(())
        });
        hold(&self.inner.opening).remove(session_id);
        written
    }

    /// Drop an opened recording without finalize (hop-1 rollback).
    pub fn abort_session(&self, session_id: &str) {
        self.forget_early(session_id);
        let rec = hold(&self.inner.sessions).remove(session_id);
        if let Some(rec) = rec {
            off_the_workers(|| hold(&rec.active).take());
        }
    }

    async fn open_write_file(&self, session_id: &str, relative_path: &str) -> io::Result<File> {
        if let Some(ref tx) = self.inner.lease_tx {
            let (reply_tx, reply_rx) = oneshot::channel();
            let req = RecordingLeaseReq {
                session_id: session_id.to_string(),
                relative_path: relative_path.to_string(),
                read_only: false,
                reply: reply_tx,
            };
            if tx.send(req).await.is_err() {
                return Err(io::Error::other(
                    "recording lease channel closed (fail-closed; no local open)",
                ));
            }
            match tokio::time::timeout(Duration::from_secs(3), reply_rx).await {
                Ok(Ok(Ok(file))) => return Ok(file),
                Ok(Ok(Err(e))) => {
                    return Err(io::Error::other(format!(
                        "FD recording lease failed (fail-closed; no local open): {e}"
                    )));
                }
                Ok(Err(_)) => {
                    return Err(io::Error::other(
                        "recording lease reply dropped (fail-closed; no local open)",
                    ));
                }
                Err(_) => {
                    return Err(io::Error::other(
                        "recording lease timed out (fail-closed; no local open)",
                    ));
                }
            }
        }
        // Lab path only: no lease channel wired.
        let abs = self.inner.storage_base.join(relative_path);
        create_parent_dir(&abs)?;
        OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&abs)
    }

    /// Append one redacted event to JSONL + cast (same payload). Maps to `-32010` on failure.
    /// Past the visit's cap nothing more is written: `Err(recording_limit)`.
    pub fn append_jsonl(&self, session_id: &str, event: Value) -> io::Result<()> {
        self.append(session_id, event, true)
    }

    /// Append an event the recording owes whatever its size: the result of
    /// a call whose intent it already holds. Bounded, since no new intent
    /// is written once the recording is full.
    pub fn append_owed(&self, session_id: &str, event: Value) -> io::Result<()> {
        self.append(session_id, event, false)
    }

    fn append(&self, session_id: &str, event: Value, capped: bool) -> io::Result<()> {
        if let Some(early) = self.early(session_id)
            && let Some(early) = off_the_workers(|| hold(&early)).as_mut()
        {
            if early.lines.len() >= MAX_EARLY_LINES {
                early.refused += 1;
                return Err(io::Error::other(
                    "too many lines before the recording is open",
                ));
            }
            early.lines.push(event);
            return Ok(());
        }
        self.append_now(session_id, event, capped)
    }

    fn append_now(&self, session_id: &str, event: Value, capped: bool) -> io::Result<()> {
        let redacted = redact_sensitive_json(&event);
        let payload = redacted.to_string();
        let mut jsonl_line = payload.clone();
        jsonl_line.push('\n');
        let jsonl_bytes = jsonl_line.into_bytes();

        off_the_workers(|| self.write_line(session_id, &payload, &jsonl_bytes, capped))
    }

    fn write_line(
        &self,
        session_id: &str,
        payload: &str,
        jsonl_bytes: &[u8],
        capped: bool,
    ) -> io::Result<()> {
        let visit = self.recording(session_id);
        let mut held = visit.as_ref().map(|visit| (visit, hold(&visit.active)));
        let Some((visit, rec)) = held
            .as_mut()
            .and_then(|(visit, rec)| rec.as_mut().map(|rec| (visit, rec)))
        else {
            if self.fd_lease_required() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "no active MCP recording session (fail-closed; FD lease mode forbids local fallback)",
                ));
            }
            return self.append_fallback(session_id, payload, jsonl_bytes);
        };
        let full = visit.full.load(Ordering::Acquire);
        if capped && (full || rec.total_bytes + jsonl_bytes.len() as u64 > self.inner.max_bytes) {
            if !full {
                warn!(session_id, "MCP recording reached its cap; the visit ends");
            }
            visit.full.store(true, Ordering::Release);
            rec.refused_events += 1;
            return Err(io::Error::other(RECORDING_LIMIT));
        }
        Self::append_or_miss(rec, payload, jsonl_bytes)
    }

    /// [`Self::append_to_active`]; a line that cannot be written is counted
    /// as missing and what was written of it is taken back, so the next line
    /// is whole.
    fn append_or_miss(
        rec: &mut ActiveRecording,
        payload: &str,
        jsonl_bytes: &[u8],
    ) -> io::Result<()> {
        if rec.broken {
            rec.refused_events += 1;
            return Err(io::Error::other("the recording holds a cut line"));
        }
        let written = Self::append_to_active(rec, payload, jsonl_bytes);
        if written.is_err() {
            rec.refused_events += 1;
            let back = |f: &mut File, len: u64| {
                f.set_len(len)?;
                f.seek(SeekFrom::Start(len)).map(drop)
            };
            let taken_back = back(&mut rec.jsonl, rec.total_bytes)
                .and_then(|()| back(&mut rec.cast, rec.cast_len));
            rec.broken = taken_back.is_err();
        }
        written
    }

    fn append_to_active(
        rec: &mut ActiveRecording,
        payload: &str,
        jsonl_bytes: &[u8],
    ) -> io::Result<()> {
        let t_rel = rec.cast_t_rel;
        let cast_line = cast_frame_line(t_rel, payload)?;
        let cast_bytes = cast_line.as_bytes();

        rec.jsonl.write_all(jsonl_bytes)?;
        rec.cast.write_all(cast_bytes)?;
        to_disk(&rec.jsonl)?;
        to_disk(&rec.cast)?;
        rec.hasher.update(jsonl_bytes);
        rec.cast_hasher.update(cast_bytes);
        rec.total_bytes += jsonl_bytes.len() as u64;
        rec.cast_len += cast_bytes.len() as u64;
        rec.total_events += 1;
        rec.cast_t_rel += CAST_EVENT_SPACING_SECS;
        Ok(())
    }

    /// Lab-only: append when no in-memory session (lease channel not wired).
    fn append_fallback(
        &self,
        session_id: &str,
        payload: &str,
        jsonl_bytes: &[u8],
    ) -> io::Result<()> {
        debug_assert!(
            !self.fd_lease_required(),
            "append_fallback must not run when FD lease is wired"
        );
        let rel_j = compute_jsonl_relative_path(session_id, unix_now_secs());
        let rel_c = compute_cast_relative_path(session_id, unix_now_secs());
        let abs_j = self.inner.storage_base.join(&rel_j);
        let abs_c = self.inner.storage_base.join(&rel_c);
        create_parent_dir(&abs_j)?;

        let mut fj = OpenOptions::new().create(true).append(true).open(&abs_j)?;
        fj.write_all(jsonl_bytes)?;
        to_disk(&fj)?;

        let cast_exists = abs_c.exists() && abs_c.metadata().map(|m| m.len() > 0).unwrap_or(false);
        let mut fc = OpenOptions::new().create(true).append(true).open(&abs_c)?;
        if !cast_exists {
            let header = cast_header_line(session_id);
            fc.write_all(header.as_bytes())?;
        }
        // Fallback: space events by counting existing o-frames.
        let n_events = std::fs::read_to_string(&abs_c)
            .map(|s| s.lines().skip(1).filter(|l| !l.is_empty()).count())
            .unwrap_or(0);
        let t_rel = n_events as f64 * CAST_EVENT_SPACING_SECS;
        let cast_line = cast_frame_line(t_rel, payload)?;
        fc.write_all(cast_line.as_bytes())?;
        to_disk(&fc)?;
        debug!(session_id = %session_id, "MCP JSONL+cast appended via lab local-open path");
        Ok(())
    }

    /// Write session_end, verify cast≡jsonl, seal meta.json.
    ///
    /// Exactly once per session under FD lease: the first caller claims the
    /// active recording; later callers (duplicate terminate) get `None`.
    pub async fn finalize(
        &self,
        session_id: &str,
        reason: &str,
        partial: bool,
    ) -> Option<FinalizeStats> {
        let end = json!({
            "ts": rfc3339_now(),
            "session_id": session_id,
            "event": "session_end",
            "reason": reason,
            "partial": partial,
        });

        let missed = self.forget_early(session_id);

        // The end line is written before the recording is let go, and it stays
        // in the map until then: a late append finds it closed and never writes between the last event
        // and the end (where the end, written at its own offset, would
        // overwrite it and break a JSONL line).
        let claimed = self.recording(session_id);
        let extracted = off_the_workers(|| {
            let claimed = claimed?;
            let mut held = hold(&claimed.active);
            held.take().map(|mut rec| {
                rec.refused_events += missed;
                let full = claimed.full.load(Ordering::Acquire);
                let mut end = end.clone();
                if full || rec.refused_events > 0 {
                    // A recording that hit its cap, or could not write a
                    // line, misses events: the end says so, and how many.
                    end["partial"] = json!(true);
                    end["refused_events"] = json!(rec.refused_events);
                }
                let end_payload = redact_sensitive_json(&end).to_string();
                let mut end_line = end_payload.clone();
                end_line.push('\n');
                if let Err(e) = Self::append_or_miss(&mut rec, &end_payload, end_line.as_bytes()) {
                    error!(session_id = %session_id, error = %e, "JSONL session_end write failed");
                }
                let partial = partial || full || rec.refused_events > 0;
                (rec, partial)
            })
        });
        if extracted.is_some() {
            hold(&self.inner.sessions).remove(session_id);
        }

        let Some((mut rec, partial)) = extracted else {
            if self.fd_lease_required() {
                debug!(session_id = %session_id, "MCP recording already finalized (or never opened)");
                return None;
            }
            if let Err(e) = self.append_jsonl(session_id, end) {
                error!(session_id = %session_id, error = %e, "JSONL session_end write failed");
            }
            return self.finalize_from_disk(session_id, partial).await;
        };

        let refused_events = rec.refused_events;
        let duration_ms = rec.started.elapsed().as_millis() as u64;
        // Up to the cap is read again: never on a worker the others need.
        let read = off_the_workers(|| reread(session_id, &mut rec, partial));
        self.seal_after_read(
            session_id,
            &rec.relative_jsonl,
            &rec.relative_cast,
            &rec.relative_meta,
            read.digest,
            read.cast_digest,
            read.bytes,
            read.events,
            duration_ms,
            read.partial,
            read.equivalence_verified,
            refused_events,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn seal_after_read(
        &self,
        session_id: &str,
        relative_jsonl: &str,
        relative_cast: &str,
        relative_meta: &str,
        digest: String,
        cast_digest: String,
        total_bytes: u64,
        total_events: u64,
        duration_ms: u64,
        partial: bool,
        equivalence_verified: bool,
        refused_events: u64,
    ) -> Option<FinalizeStats> {
        let meta = json!({
            "format": FORMAT_MCP_JSONL_V1,
            "playback": PLAYBACK_ASCIICAST_V2,
            "payload_encoding": PAYLOAD_ENCODING_JSON_EVENTS_V1,
            "blake3_hex": digest,
            "cast_blake3_hex": cast_digest,
            "cast_path": relative_cast,
            "equivalence_verified": equivalence_verified,
            "total_bytes": total_bytes,
            "total_events": total_events,
            "duration_ms": duration_ms,
            "partial": partial,
            "refused_events": refused_events,
        });
        if let Err(e) = self.write_meta(session_id, relative_meta, &meta).await {
            error!(session_id = %session_id, error = %e, "MCP meta.json write failed");
        } else {
            info!(
                session_id = %session_id,
                blake3 = %digest,
                cast_blake3 = %cast_digest,
                equivalence_verified,
                path = %relative_jsonl,
                "MCP recording finalized"
            );
        }

        Some(FinalizeStats {
            blake3_hex: digest,
            cast_blake3_hex: cast_digest,
            relative_jsonl: relative_jsonl.to_string(),
            relative_cast: relative_cast.to_string(),
            relative_meta: relative_meta.to_string(),
            total_bytes,
            total_events,
            partial,
            equivalence_verified,
            refused_events,
        })
    }

    async fn finalize_from_disk(&self, session_id: &str, partial: bool) -> Option<FinalizeStats> {
        let relative_jsonl = compute_jsonl_relative_path(session_id, unix_now_secs());
        let relative_cast = compute_cast_relative_path(session_id, unix_now_secs());
        let relative_meta = compute_meta_relative_path(session_id, unix_now_secs());
        let abs_j = self.inner.storage_base.join(&relative_jsonl);
        let abs_c = self.inner.storage_base.join(&relative_cast);
        let jsonl_bytes = fs::read(&abs_j).ok()?;
        let digest = blake3::hash(&jsonl_bytes).to_hex().to_string();
        let total_events = jsonl_bytes.iter().filter(|&&b| b == b'\n').count() as u64;

        // Orphan path: rebuild cast from JSONL so player + equivalence hold.
        let (cast_bytes, equivalence_verified, forced_partial) =
            match rebuild_cast_from_jsonl(session_id, &jsonl_bytes) {
                Ok(bytes) => {
                    if let Err(e) = write_bytes_synced(&abs_c, &bytes) {
                        error!(
                            session_id = %session_id,
                            error = %e,
                            "orphan cast rebuild write failed"
                        );
                        (Vec::new(), false, true)
                    } else {
                        (bytes, true, partial)
                    }
                }
                Err(e) => {
                    error!(
                        session_id = %session_id,
                        error = %e,
                        "orphan cast rebuild failed"
                    );
                    (Vec::new(), false, true)
                }
            };
        let cast_digest = if cast_bytes.is_empty() {
            String::new()
        } else {
            blake3::hash(&cast_bytes).to_hex().to_string()
        };
        self.seal_after_read(
            session_id,
            &relative_jsonl,
            &relative_cast,
            &relative_meta,
            digest,
            cast_digest,
            jsonl_bytes.len() as u64,
            total_events,
            0,
            forced_partial,
            equivalence_verified,
            0,
        )
        .await
    }

    async fn write_meta(
        &self,
        session_id: &str,
        relative_meta: &str,
        meta: &Value,
    ) -> io::Result<()> {
        let payload = serde_json::to_vec_pretty(meta).map_err(io::Error::other)?;
        if let Some(ref tx) = self.inner.lease_tx {
            let (reply_tx, reply_rx) = oneshot::channel();
            let req = RecordingLeaseReq {
                session_id: session_id.to_string(),
                relative_path: relative_meta.to_string(),
                read_only: false,
                reply: reply_tx,
            };
            if tx.send(req).await.is_err() {
                return Err(io::Error::other(
                    "meta.json lease channel closed (fail-closed; no local open)",
                ));
            }
            match tokio::time::timeout(Duration::from_secs(3), reply_rx).await {
                Ok(Ok(Ok(mut file))) => {
                    return off_the_workers(|| {
                        file.write_all(&payload)?;
                        to_disk(&file)
                    });
                }
                Ok(Ok(Err(e))) => {
                    return Err(io::Error::other(format!(
                        "meta.json FD lease failed (fail-closed; no local open): {e}"
                    )));
                }
                Ok(Err(_)) => {
                    return Err(io::Error::other(
                        "meta.json lease reply dropped (fail-closed; no local open)",
                    ));
                }
                Err(_) => {
                    return Err(io::Error::other(
                        "meta.json lease timed out (fail-closed; no local open)",
                    ));
                }
            }
        }
        let path = self.inner.storage_base.join(relative_meta);
        off_the_workers(|| write_bytes_synced(&path, &payload))
    }
}

/// What the files of an ended recording hold, for its seal.
struct Reread {
    digest: String,
    cast_digest: String,
    bytes: u64,
    events: u64,
    partial: bool,
    equivalence_verified: bool,
}

/// Read both files again, whole, against what this proxy wrote.
fn reread(session_id: &str, rec: &mut ActiveRecording, partial: bool) -> Reread {
    let _ = to_disk(&rec.jsonl);
    let _ = to_disk(&rec.cast);

    let written = (
        rec.hasher.finalize().to_hex().to_string(),
        rec.cast_hasher.finalize().to_hex().to_string(),
    );
    // One line at a time: a large recording is never held in memory.
    let check = match verify_streaming(&mut rec.jsonl, &mut rec.cast) {
        Ok(check) => check,
        Err(e) => {
            error!(session_id = %session_id, error = %e, "recording re-read failed at finalize");
            return Reread {
                digest: written.0,
                cast_digest: written.1,
                bytes: rec.total_bytes,
                events: rec.total_events,
                partial: true,
                equivalence_verified: false,
            };
        }
    };
    // The files must still hold what this proxy wrote. When they do not,
    // the seal carries the digests of what was written: no reading of
    // the changed files can match them.
    // A line the disk cut and kept is no change by someone else: the
    // files are sealed as they are, and said incomplete. What stands
    // before that line must still be what was written.
    let untouched = if rec.broken {
        begins_with(&mut rec.jsonl, rec.total_bytes, &written.0).unwrap_or(false)
            && begins_with(&mut rec.cast, rec.cast_len, &written.1).unwrap_or(false)
    } else {
        check.digest == written.0 && check.cast_digest == written.1
    };
    let written = if rec.broken && untouched {
        (check.digest.clone(), check.cast_digest.clone())
    } else {
        written
    };
    let (equivalence_verified, forced_partial) = match check.mirrors {
        _ if !untouched => {
            error!(
                session_id = %session_id,
                "MCP recording changed on disk during the visit — sealed with the digests of what was written"
            );
            (false, true)
        }
        Ok(true) => (true, partial),
        Ok(false) => {
            error!(
                session_id = %session_id,
                "MCP cast≢jsonl at finalize — sealing as partial"
            );
            (false, true)
        }
        Err(e) => {
            error!(
                session_id = %session_id,
                error = %e,
                "MCP cast parse failed at finalize — sealing as partial"
            );
            (false, true)
        }
    };

    Reread {
        digest: written.0,
        cast_digest: written.1,
        bytes: check.bytes,
        events: check.events,
        partial: forced_partial,
        equivalence_verified,
    }
}

/// Create the folder that holds `path`. Every recording path is the
/// storage root joined with a dated relative path, so it has one.
fn create_parent_dir(path: &Path) -> io::Result<()> {
    path.parent().map_or(Ok(()), fs::create_dir_all)
}

/// Return once what was written to `file` is on the disk.
#[cfg(not(all(test, target_os = "macos")))]
fn to_disk(file: &File) -> io::Result<()> {
    file.sync_all()
}

/// macOS alone also empties the cache of the drive in `sync_all`: several
/// milliseconds for each line the unit tests record. They call `fsync`, which
/// is what `sync_all` is on every other system.
#[cfg(all(test, target_os = "macos"))]
fn to_disk(file: &File) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: the descriptor is the one of an open file, borrowed here.
    let synced = unsafe { libc::fsync(file.as_raw_fd()) } == 0;
    synced.then_some(()).ok_or_else(io::Error::last_os_error)
}

fn write_bytes_synced(path: &Path, bytes: &[u8]) -> io::Result<()> {
    create_parent_dir(path)?;
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)?;
    f.write_all(bytes)?;
    to_disk(&f)
}

/// Rebuild a cast file from JSONL lines (orphan / recovery). Timestamps are
/// synthetic (0.0, 0.001, …) — payloads are byte-identical to JSONL lines.
pub fn rebuild_cast_from_jsonl(session_id: &str, jsonl_bytes: &[u8]) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(jsonl_bytes).map_err(|e| format!("jsonl utf8: {e}"))?;
    let mut out = Vec::new();
    out.extend_from_slice(cast_header_line(session_id).as_bytes());
    let mut t = 0.0_f64;
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let frame = cast_frame_line(t, line).map_err(|e| e.to_string())?;
        out.extend_from_slice(frame.as_bytes());
        t += CAST_EVENT_SPACING_SECS;
    }
    // A blank line or a last line without its newline has no frame: the
    // cast would not mirror the JSONL byte for byte.
    if !cast_mirrors_jsonl(jsonl_bytes, &out).unwrap_or(false) {
        return Err("rebuild_cast_from_jsonl: equivalence check failed".into());
    }
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct FinalizeStats {
    pub blake3_hex: String,
    pub cast_blake3_hex: String,
    pub relative_jsonl: String,
    pub relative_cast: String,
    pub relative_meta: String,
    pub total_bytes: u64,
    pub total_events: u64,
    pub partial: bool,
    pub equivalence_verified: bool,
    /// Events refused once the recording reached its cap.
    pub refused_events: u64,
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    /// The end line cannot be written (a read-only handle): the recording
    /// is still sealed, never reported as checked, and nothing panics.
    #[tokio::test]
    async fn finalize_seals_when_the_end_line_cannot_be_written() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vauban-mcp-rec-no-end-{stamp}"));
        fs::create_dir_all(&dir).unwrap();
        let rec = McpRecording::with_storage_base(dir.clone());
        let sid = "efefefef-abab-0101-cdcd-454545454545";
        rec.open_session(sid).await.unwrap();
        rec.append_jsonl(sid, json!({"event": "initialize"}))
            .unwrap();
        {
            let held = rec.recording(sid).unwrap();
            let mut guard = held.active.lock().unwrap();
            let active = guard.as_mut().unwrap();
            let ro = dir.join("read-only");
            fs::write(&ro, b"").unwrap();
            active.jsonl = fs::OpenOptions::new().read(true).open(&ro).unwrap();
        }
        let stats = rec.finalize(sid, "test", false).await.unwrap();
        assert!(stats.partial || !stats.equivalence_verified);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Attack: both files are rewritten alike while the visit is open. The
    /// seal carries the digests of what the proxy wrote, not of the files.
    #[tokio::test]
    async fn attack_a_recording_rewritten_during_the_visit_is_not_what_is_sealed() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vauban-mcp-rec-rewritten-{stamp}"));
        for rewritten in [false, true] {
            let rec = McpRecording::with_storage_base(dir.join(rewritten.to_string()));
            let sid = "efefefef-abab-0101-cdcd-474747474747";
            rec.open_session(sid).await.unwrap();
            rec.append_jsonl(sid, json!({"event": "tools/call", "tool": "drop"}))
                .unwrap();
            let day = unix_now_secs();
            let base = &rec.inner.storage_base;
            let files = [
                base.join(compute_jsonl_relative_path(sid, day)),
                base.join(compute_cast_relative_path(sid, day)),
            ];
            if rewritten {
                for file in &files {
                    let text = fs::read_to_string(file).unwrap();
                    assert!(text.contains("drop"));
                    fs::write(file, text.replace("drop", "ping")).unwrap();
                }
            }
            let stats = rec.finalize(sid, "owner_ended", false).await.unwrap();
            let sealed = [&stats.blake3_hex, &stats.cast_blake3_hex];
            for (file, sealed) in files.iter().zip(sealed) {
                let on_disk = blake3::hash(&fs::read(file).unwrap()).to_hex().to_string();
                assert_eq!(*sealed == on_disk, !rewritten, "{}", file.display());
            }
            assert_eq!(stats.partial, rewritten);
            assert_eq!(stats.equivalence_verified, !rewritten);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// One visit waits on its disk, on a proxy with one worker: another one's
    /// line is written, and the worker goes on serving.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn a_visit_held_by_its_disk_holds_no_other() {
        let dir = cap_dir("slow-disk");
        let rec = McpRecording::with_storage_base(dir.clone());
        let (slow, other) = ("slow-visit", "other-visit");
        rec.open_session(slow).await.unwrap();
        rec.open_session(other).await.unwrap();
        let line = json!({"event": "tools/call"});
        for ends in [false, true] {
            let disk = rec.busy_disk(slow);
            let (r, l) = (rec.clone(), line.clone());
            let waits = tokio::spawn(async move {
                if ends {
                    r.finalize(slow, "test", false).await.is_some()
                } else {
                    r.append_jsonl(slow, l).is_ok()
                }
            });
            tokio::time::sleep(Duration::from_millis(50)).await;
            let (r, l) = (rec.clone(), line.clone());
            let passes = tokio::spawn(async move { r.append_jsonl(other, l) });
            let passed = tokio::time::timeout(Duration::from_secs(5), passes).await;
            assert!(!waits.is_finished());
            drop(disk);
            passed.expect("held by the other visit").unwrap().unwrap();
            assert!(waits.await.unwrap());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// Attack: a visit whose recording is being opened on a slow disk. The
    /// lines of the others, open or opening, do not wait for it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn attack_a_recording_being_opened_holds_no_other() {
        let dir = cap_dir("slow-open");
        let rec = McpRecording::with_storage_base(dir.clone());
        let (slow, other) = ("slow-open", "other-open");
        rec.expect_session(slow);
        rec.open_session(slow).await.unwrap();
        rec.expect_session(other);
        let disk = rec.busy_disk(slow);
        let r = rec.clone();
        let opens = tokio::spawn(async move { r.opened(slow, json!({"event": "session_open"})) });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let r = rec.clone();
        let passes = tokio::spawn(async move { r.append_jsonl(other, json!({"event": "early"})) });
        let passed = tokio::time::timeout(Duration::from_secs(5), passes).await;
        // One that comes for the visit being opened waits, and comes after.
        let r = rec.clone();
        let late = tokio::spawn(async move { r.append_jsonl(slow, json!({"event": "late"})) });
        assert!(!opens.is_finished());
        drop(disk);
        passed.expect("held by the other visit").unwrap().unwrap();
        opens.await.unwrap().unwrap();
        late.await.unwrap().unwrap();
        let path = dir.join(rec.with_active(slow, |r| r.relative_jsonl.clone()));
        let text = fs::read_to_string(path).unwrap();
        assert!(text.find("session_open").unwrap() < text.find("late").unwrap());
        let _ = fs::remove_dir_all(&dir);
    }

    /// Up to the cap is read again when a visit ends: the only worker of the
    /// runtime still serves the others meanwhile.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn sealing_a_large_recording_leaves_the_worker_to_the_others() {
        let dir = cap_dir("large-seal");
        let rec = McpRecording::with_storage_base(dir.clone());
        rec.open_session("large").await.unwrap();
        // Many short lines: slow to compare, whatever the disk.
        let lines = json!({"event": "x", "text": "a".repeat(200)}).to_string() + "\n";
        rec.with_active("large", |r| {
            for f in [&mut r.jsonl, &mut r.cast] {
                f.write_all(lines.repeat(60_000).as_bytes()).unwrap();
            }
        });
        let seals = {
            let rec = rec.clone();
            tokio::spawn(async move { rec.finalize("large", "test", false).await })
        };
        let ticks = tokio::spawn(async move {
            let mut ticks = 0;
            while !seals.is_finished() {
                tokio::time::sleep(Duration::from_millis(1)).await;
                ticks += 1;
            }
            assert!(seals.await.unwrap().is_some());
            ticks
        });
        let ticks = ticks.await.unwrap();
        assert!(ticks > 3, "the worker was taken: {ticks}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// The test above passes most of the time without it: the end line, just
    /// before, often leaves the worker already. The source says it always.
    #[test]
    fn a_recording_is_read_again_off_the_workers_only() {
        let src = include_str!("mcp_recording.rs");
        let prod = src.split("#[cfg(test)]\nmod tests").next().unwrap();
        assert_eq!(prod.matches("reread(").count(), 2, "its body and one call");
        assert_eq!(prod.matches("off_the_workers(|| reread(").count(), 1);
    }

    /// A visit that ends before its first line: what was kept for it is not
    /// in its recording, and the seal says so.
    #[tokio::test]
    async fn lines_kept_for_a_visit_that_ends_first_are_counted() {
        let dir = cap_dir("early-lost");
        let rec = McpRecording::with_storage_base(dir.clone());
        rec.expect_session("early");
        rec.open_session("early").await.unwrap();
        for n in 0..MAX_EARLY_LINES + 1 {
            let kept = rec.append_jsonl("early", json!({"event": "x", "n": n}));
            assert_eq!(kept.is_ok(), n < MAX_EARLY_LINES);
        }
        let stats = rec.finalize("early", "test", false).await.unwrap();
        assert!(stats.partial);
        assert_eq!(stats.refused_events, MAX_EARLY_LINES as u64 + 1);
        let _ = fs::remove_dir_all(&dir);
    }

    fn far_end(f: &mut File) {
        f.seek(SeekFrom::Start(i64::MAX as u64 - 1)).unwrap();
    }

    /// A line the disk refuses is counted, what was written of it is taken
    /// back, the lines after it are whole, and the seal says the recording
    /// is not complete.
    #[tokio::test]
    async fn attack_a_line_the_disk_refuses_leaves_an_incomplete_recording() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vauban-mcp-rec-lost-{stamp}"));
        let rec = McpRecording::with_storage_base(dir.clone());
        let sid = "efefefef-abab-0101-cdcd-464646464646";
        rec.open_session(sid).await.unwrap();
        let line = |n: u32| rec.append_jsonl(sid, json!({"event": "tools/call", "n": n}));
        line(1).unwrap();
        // No write passes there: the JSONL takes its line, the cast does not.
        rec.with_active(sid, |r| far_end(&mut r.cast));
        line(2).unwrap_err();
        line(3).unwrap();
        rec.with_active(sid, |r| far_end(&mut r.jsonl));
        line(4).unwrap_err();
        line(5).unwrap();
        let stats = rec.finalize(sid, "test", false).await.unwrap();
        assert!(stats.partial, "two lines are missing");
        assert_eq!(stats.refused_events, 2);
        assert!(stats.equivalence_verified, "what is there is whole");
        let lines: Vec<Value> = fs::read_to_string(dir.join(&stats.relative_jsonl))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let ns: Vec<_> = lines.iter().map(|l| l["n"].as_u64()).collect();
        assert_eq!(ns, [Some(1), Some(3), Some(5), None]);
        let end = lines.last().unwrap();
        assert_eq!(
            (&end["partial"], &end["refused_events"]),
            (&json!(true), &json!(2))
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// A cut line that cannot be taken back: nothing is written behind it,
    /// each line refused is counted.
    #[tokio::test]
    async fn a_cut_line_that_stays_takes_no_other_behind_it() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vauban-mcp-rec-cut-{stamp}"));
        let rec = McpRecording::with_storage_base(dir.clone());
        let sid = "efefefef-abab-0101-cdcd-474747474747";
        rec.open_session(sid).await.unwrap();
        rec.append_jsonl(sid, json!({"event": "a"})).unwrap();
        let cast = dir.join(rec.with_active(sid, |r| r.relative_cast.clone()));
        rec.with_active(sid, |r| r.cast = File::open(&cast).unwrap());
        rec.append_jsonl(sid, json!({"event": "b"})).unwrap_err();
        let whole = fs::OpenOptions::new().append(true).read(true).open(&cast);
        rec.with_active(sid, |r| r.cast = whole.unwrap());
        let cut = rec.append_jsonl(sid, json!({"event": "c"})).unwrap_err();
        assert!(cut.to_string().contains("cut line"), "{cut}");
        let stats = rec.finalize(sid, "test", false).await.unwrap();
        assert!(stats.partial);
        assert_eq!(stats.refused_events, 3, "b, c and the end line");
        let on_disk = |path: &str| {
            let bytes = fs::read(dir.join(path)).unwrap();
            blake3::hash(&bytes).to_hex().to_string()
        };
        assert_eq!(stats.blake3_hex, on_disk(&stats.relative_jsonl));
        assert_eq!(stats.cast_blake3_hex, on_disk(&stats.relative_cast));
        let _ = fs::remove_dir_all(&dir);
    }

    /// The disk kept half a line of the cast: the files are sealed as they
    /// are on the disk, the recording is said incomplete, and it is not said
    /// that somebody changed it.
    #[tokio::test]
    async fn attack_a_half_line_kept_by_the_disk_is_sealed_as_incomplete() {
        let (_guard, logs) = crate::test_support::capture_logs();
        let dir = cap_dir("half-line");
        let rec = McpRecording::with_storage_base(dir.clone());
        let sid = "efefefef-abab-0101-cdcd-575757575757";
        rec.open_session(sid).await.unwrap();
        rec.append_jsonl(sid, json!({"event": "a"})).unwrap();
        let cast = dir.join(rec.with_active(sid, |r| r.relative_cast.clone()));
        let mut half = fs::OpenOptions::new().append(true).open(&cast).unwrap();
        half.write_all(b"[0.2,\"o\",\"{\\\"ev").unwrap();
        // Read only from now on: nothing is written nor taken back.
        rec.with_active(sid, |r| r.cast = File::open(&cast).unwrap());
        rec.append_jsonl(sid, json!({"event": "b"})).unwrap_err();
        let stats = rec.finalize(sid, "test", false).await.unwrap();
        assert!(stats.partial && !stats.equivalence_verified);
        let on_disk = blake3::hash(&fs::read(&cast).unwrap());
        assert_eq!(stats.cast_blake3_hex, on_disk.to_hex().to_string());
        let text = logs.text();
        assert!(text.contains("cast parse failed at finalize"), "{text}");
        assert!(!text.contains("changed on disk"), "{text}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// The disk kept the last line in the JSONL and not in the cast: both
    /// files are well formed, they do not say the same thing, and the seal
    /// says so instead of vouching for the cast.
    #[tokio::test]
    async fn attack_a_line_only_one_file_kept_is_sealed_as_incomplete() {
        let (_guard, logs) = crate::test_support::capture_logs();
        let dir = cap_dir("one-file-line");
        let rec = McpRecording::with_storage_base(dir.clone());
        let sid = "efefefef-abab-0101-cdcd-585858585858";
        rec.open_session(sid).await.unwrap();
        rec.append_jsonl(sid, json!({"event": "a"})).unwrap();
        let paths = rec.with_active(sid, |r| {
            [dir.join(&r.relative_jsonl), dir.join(&r.relative_cast)]
        });
        // The next line cannot be written to the cast nor taken back.
        rec.with_active(sid, |r| r.cast = File::open(&paths[1]).unwrap());
        rec.append_jsonl(sid, json!({"event": "b"})).unwrap_err();
        let mut kept = fs::OpenOptions::new().append(true).open(&paths[0]).unwrap();
        kept.write_all(b"{\"event\":\"b\"}\n").unwrap();
        let stats = rec.finalize(sid, "test", false).await.unwrap();
        assert!(stats.partial && !stats.equivalence_verified);
        for (sealed, path) in [&stats.blake3_hex, &stats.cast_blake3_hex]
            .iter()
            .zip(&paths)
        {
            let on_disk = blake3::hash(&fs::read(path).unwrap());
            assert_eq!(**sealed, on_disk.to_hex().to_string());
        }
        let text = logs.text();
        assert!(text.contains("MCP cast≢jsonl at finalize"), "{text}");
        assert!(!text.contains("changed on disk"), "{text}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A recording the disk had already cut, whose earlier lines somebody
    /// changes: the seal does not take the changed files for what was
    /// written, in the JSONL nor in the cast.
    #[tokio::test]
    async fn attack_a_change_under_a_broken_recording_is_reported() {
        for (n, changed) in [None, Some("jsonl"), Some("cast")].into_iter().enumerate() {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let dir = std::env::temp_dir().join(format!("vauban-mcp-rec-chg-{n}-{stamp}"));
            let rec = McpRecording::with_storage_base(dir.clone());
            let sid = "efefefef-abab-0101-cdcd-484848484848";
            rec.open_session(sid).await.unwrap();
            rec.append_jsonl(sid, json!({"event": "drop"})).unwrap();
            let paths = rec.with_active(sid, |r| {
                [dir.join(&r.relative_jsonl), dir.join(&r.relative_cast)]
            });
            // The next line cannot be written nor taken back.
            rec.with_active(sid, |r| r.cast = File::open(&paths[1]).unwrap());
            rec.append_jsonl(sid, json!({"event": "b"})).unwrap_err();
            assert!(rec.with_active(sid, |r| r.broken));
            if let Some(which) = changed {
                let file = &paths[usize::from(which == "cast")];
                let text = fs::read_to_string(file).unwrap();
                assert!(text.contains("drop"));
                fs::write(file, text.replace("drop", "ping")).unwrap();
            }
            let stats = rec.finalize(sid, "test", false).await.unwrap();
            assert!(stats.partial);
            let as_found = [&stats.blake3_hex, &stats.cast_blake3_hex]
                .iter()
                .zip(&paths)
                .all(|(sealed, p)| {
                    **sealed == blake3::hash(&fs::read(p).unwrap()).to_hex().to_string()
                });
            assert_eq!(as_found, changed.is_none(), "{changed:?}");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    /// Battle: events appended while the recording is finalized never
    /// break a line: the end line is written before a late append can
    /// reach the file, so every line of the JSONL stays whole.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn battle_appends_racing_the_end_never_break_a_line() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vauban-mcp-rec-race-{stamp}"));
        let rec = McpRecording::with_storage_base(dir.clone());
        for round in 0..8 {
            let sid = format!("11111111-2222-3333-4444-{round:012}");
            rec.open_session(&sid).await.unwrap();
            let writers: Vec<_> = (0..4)
                .map(|w| {
                    let (rec, sid) = (rec.clone(), sid.clone());
                    tokio::spawn(async move {
                        for i in 0..12 {
                            let _ = rec.append_jsonl(
                                &sid,
                                json!({"event": "tools/call", "writer": w, "i": i,
                                       "pad": "x".repeat(200)}),
                            );
                            tokio::task::yield_now().await;
                        }
                    })
                })
                .collect();
            tokio::task::yield_now().await;
            let _ = rec.finalize(&sid, "test", false).await;
            for w in writers {
                w.await.unwrap();
            }
            let rel = compute_jsonl_relative_path(&sid, unix_now_secs());
            let text = fs::read_to_string(dir.join(rel)).unwrap();
            for line in text.lines() {
                assert!(
                    serde_json::from_str::<Value>(line).is_ok(),
                    "round {round}: broken line {line:?}"
                );
            }
            assert!(text.contains("\"session_end\""));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn layout_contains_session_and_filenames() {
        let sid = "550e8400-e29b-41d4-a716-446655440000";
        let open_unix = 1_767_139_200; // 2025-12-31 00:00:00 UTC
        let j = compute_jsonl_relative_path(sid, open_unix);
        let c = compute_cast_relative_path(sid, open_unix);
        let m = compute_meta_relative_path(sid, open_unix);
        assert!(j.contains(sid));
        assert!(j.ends_with(JSONL_FILE_NAME));
        assert!(c.ends_with(CAST_FILE_NAME));
        assert!(m.ends_with(META_FILE_NAME));
        assert_eq!(compute_base_dir(sid, open_unix), format!("2025/12/{sid}"));
        // Frozen unix must not follow wall clock (month-boundary pin).
        let jan = 1_767_225_600; // 2026-01-01 00:00:00 UTC
        assert_eq!(compute_base_dir(sid, jan), format!("2026/01/{sid}"));
    }

    #[test]
    fn cast_frame_round_trip_payload() {
        let payload = r#"{"event":"tools/call","args":{"secret":"***"},"msg":"a\"b"}"#;
        let line = cast_frame_line(1.5, payload).unwrap();
        let mut fake = cast_header_line("sid");
        fake.push_str(&line);
        let got = extract_payloads_from_cast(fake.as_bytes()).unwrap();
        assert_eq!(got, vec![payload.to_string()]);
    }

    /// DEL and C1 controls replay as text: the cast payload names them,
    /// holds none raw, and still mirrors the JSONL line (visible form).
    #[test]
    fn controls_replay_as_text() {
        let line = "{\"msg\":\"\u{9b}31mred\u{7f}\u{85}x\u{9d}0;t\u{7}\u{a0}\"}";
        let frame = cast_frame_line(0.5, line).unwrap();
        assert!(!frame.chars().any(|c| ('\u{7f}'..='\u{9f}').contains(&c)));
        let mut cast = cast_header_line("sid");
        cast.push_str(&frame);
        let got = extract_payloads_from_cast(cast.as_bytes()).unwrap();
        assert_eq!(
            got,
            vec!["{\"msg\":\"\\u009b31mred\\u007f\\u0085x\\u009d0;t\u{7}\u{a0}\"}".to_string()]
        );
        let jsonl = format!("{line}\n");
        assert!(cast_mirrors_jsonl(jsonl.as_bytes(), cast.as_bytes()).unwrap());
        // The raw line in the cast no longer mirrors: the check compares
        // visible forms, never the raw control.
        let raw = format!(
            "{}[0.500000,\"o\",{}]\n",
            cast_header_line("sid"),
            serde_json::to_string(line).unwrap()
        );
        assert!(!cast_mirrors_jsonl(jsonl.as_bytes(), raw.as_bytes()).unwrap());
        assert!(matches!(
            visible_controls("plain"),
            std::borrow::Cow::Borrowed(_)
        ));
        // A JSONL that is not UTF-8 mirrors nothing.
        assert!(!cast_mirrors_jsonl(b"\xff\n", cast.as_bytes()).unwrap());
        // The streaming check agrees, and refuses a JSONL line that is not
        // UTF-8.
        let dir = cap_dir("visible");
        let (mut j, mut c) = files_with(&dir, jsonl.as_bytes(), cast.as_bytes());
        assert_eq!(verify_streaming(&mut j, &mut c).unwrap().mirrors, Ok(true));
        let (mut j, mut c) = files_with(&dir, jsonl.as_bytes(), raw.as_bytes());
        assert_eq!(verify_streaming(&mut j, &mut c).unwrap().mirrors, Ok(false));
        let (mut j, mut c) = files_with(&dir, b"\xff\n", cast.as_bytes());
        assert_eq!(verify_streaming(&mut j, &mut c).unwrap().mirrors, Ok(false));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mirrors_detects_tamper() {
        let jsonl = b"{\"a\":1}\n{\"b\":2}\n";
        let cast = rebuild_cast_from_jsonl("sid", jsonl).unwrap();
        assert!(cast_mirrors_jsonl(jsonl, &cast).unwrap());
        let mut bad = cast.clone();
        // Flip a byte inside a payload frame (not the header).
        let idx = bad.len() - 5;
        bad[idx] ^= 0x01;
        assert!(!cast_mirrors_jsonl(jsonl, &bad).unwrap_or(true));
    }

    fn absent_dir(tag: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vauban-mcp-rec-{tag}-{stamp}"));
        let _ = fs::remove_dir_all(&dir);
        assert!(!dir.exists());
        dir
    }

    /// With the lease wired, the recorder opens no path and creates no
    /// directory: files come from the supervisor as descriptors.
    #[test]
    fn storage_root_is_not_created_when_the_lease_is_wired() {
        let dir = absent_dir("lease");
        let (tx, _rx) = tokio::sync::mpsc::channel(1);
        let rec = McpRecording::with_storage_base_and_lease(dir.clone(), tx);
        assert!(rec.fd_lease_required());
        assert!(!dir.exists(), "no mkdir under a lease");
        // The root is still known, for the logs.
        assert_eq!(rec.storage_base(), dir.as_path());
    }

    /// Without a lease (lab, tests) files are opened here: the
    /// directory is created, as before.
    #[test]
    fn storage_root_is_created_without_a_lease() {
        let dir = absent_dir("local");
        let rec = McpRecording::with_storage_base(dir.clone());
        assert!(!rec.fd_lease_required());
        assert!(dir.is_dir());
        let _ = fs::remove_dir_all(&dir);
    }

    /// The constructor is the only place that creates the storage root,
    /// and it does so behind the lease test.
    #[test]
    fn storage_root_creation_is_gated_on_the_lease() {
        let src = include_str!("mcp_recording.rs");
        let body = src
            .split("pub(crate) fn with_storage(")
            .nth(1)
            .and_then(|rest| rest.split("\n    }\n").next())
            .expect("with_storage body");
        assert!(body.contains("if lease_tx.is_none()"));
        assert_eq!(body.matches("create_dir_all").count(), 1);
    }

    #[tokio::test]
    async fn dual_write_finalize_equivalence() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vauban-mcp-rec-{stamp}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let rec = McpRecording::with_storage_base(dir.clone());
        let sid = "11111111-2222-3333-4444-555555555555";
        rec.open_session(sid).await.unwrap();
        rec.append_jsonl(
            sid,
            json!({"event":"session_open","session_id":sid,"secret":"should-redact"}),
        )
        .unwrap();
        rec.append_jsonl(
            sid,
            json!({"event":"tools/call","decision":"allow","tool_name":"echo","args":{"message":"hi"}}),
        )
        .unwrap();
        let stats = rec.finalize(sid, "test", false).await.unwrap();
        assert!(stats.equivalence_verified, "cast must mirror jsonl");
        assert!(!stats.partial);
        assert!(!stats.blake3_hex.is_empty());
        assert!(!stats.cast_blake3_hex.is_empty());

        let jsonl_path = dir.join(&stats.relative_jsonl);
        let cast_path = dir.join(&stats.relative_cast);
        let jsonl_bytes = fs::read(&jsonl_path).unwrap();
        let cast_bytes = fs::read(&cast_path).unwrap();
        assert!(cast_mirrors_jsonl(&jsonl_bytes, &cast_bytes).unwrap());
        // Redaction applied before both planes.
        let text = String::from_utf8_lossy(&jsonl_bytes);
        assert!(text.contains("***"));
        assert!(!text.contains("should-redact"));

        let meta: Value =
            serde_json::from_slice(&fs::read(dir.join(&stats.relative_meta)).unwrap()).unwrap();
        assert_eq!(meta["format"], FORMAT_MCP_JSONL_V1);
        assert_eq!(meta["playback"], PLAYBACK_ASCIICAST_V2);
        assert_eq!(meta["equivalence_verified"], true);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn finalize_marks_partial_when_cast_tampered() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vauban-mcp-rec-tamper-{stamp}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let rec = McpRecording::with_storage_base(dir.clone());
        let sid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        rec.open_session(sid).await.unwrap();
        rec.append_jsonl(sid, json!({"event":"initialize","decision":"allow"}))
            .unwrap();

        // Tamper cast while session still open.
        {
            let held = rec.recording(sid).unwrap();
            let mut guard = held.active.lock().unwrap();
            let active = guard.as_mut().unwrap();
            active.cast.write_all(b"TAMPER\n").unwrap();
            active.cast.sync_all().unwrap();
        }

        let stats = rec.finalize(sid, "test", false).await.unwrap();
        assert!(!stats.equivalence_verified);
        assert!(stats.partial);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn lease_failure_fail_closed_no_local_open() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vauban-mcp-rec-failclosed-{stamp}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let (tx, mut rx) = mpsc::channel::<RecordingLeaseReq>(8);
        let lease_task = tokio::spawn(async move {
            while let Some(req) = rx.recv().await {
                let _ = req.reply.send(Err("supervisor denied".into()));
            }
        });

        let rec = McpRecording::with_storage_base_and_lease(dir.clone(), tx);
        let sid = "ffffffff-eeee-dddd-cccc-bbbbbbbbbbbb";
        let err = rec
            .open_session(sid)
            .await
            .expect_err("lease denial must fail closed");
        let msg = err.to_string();
        assert!(
            msg.contains("fail-closed") || msg.contains("lease failed"),
            "unexpected error: {msg}"
        );

        // No session dir / files created under storage (no local open escape).
        let entries: Vec<_> = walkdir_shallow(&dir);
        assert!(
            entries.is_empty(),
            "fail-closed must not create recording files via local open, got {entries:?}"
        );

        // Append without open also fail-closed (no append_fallback).
        let append_err = rec
            .append_jsonl(sid, json!({"event":"tools/call"}))
            .expect_err("append without session must fail closed under lease mode");
        assert!(
            append_err.to_string().contains("fail-closed"),
            "unexpected: {append_err}"
        );

        drop(rec);
        lease_task.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn duplicate_finalize_under_lease_seals_exactly_once() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vauban-mcp-rec-dupfin-{stamp}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Supervisor stand-in: opens the leased path and counts requests.
        let (tx, mut rx) = mpsc::channel::<RecordingLeaseReq>(8);
        let base = dir.clone();
        let leased = Arc::new(Mutex::new(Vec::<String>::new()));
        let leased_srv = leased.clone();
        let lease_task = tokio::spawn(async move {
            while let Some(req) = rx.recv().await {
                leased_srv.lock().unwrap().push(req.relative_path.clone());
                let abs = base.join(&req.relative_path);
                fs::create_dir_all(abs.parent().unwrap()).unwrap();
                let f = OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .read(true)
                    .write(true)
                    .open(&abs)
                    .map_err(|e| e.to_string());
                let _ = req.reply.send(f);
            }
        });

        let rec = McpRecording::with_storage_base_and_lease(dir.clone(), tx);
        let sid = "dddddddd-1111-2222-3333-444444444444";
        rec.open_session(sid).await.unwrap();
        rec.append_jsonl(sid, json!({"event":"session_open"}))
            .unwrap();

        let (a, b) = tokio::join!(
            rec.finalize(sid, "user_terminated", false),
            rec.finalize(sid, "user_terminated", false)
        );
        assert_eq!(
            [a.is_some(), b.is_some()].iter().filter(|x| **x).count(),
            1,
            "duplicate terminate must finalize exactly once"
        );
        let stats = a.or(b).unwrap();
        assert!(stats.equivalence_verified);

        let paths = leased.lock().unwrap().clone();
        let meta_leases = paths.iter().filter(|p| p.ends_with(META_FILE_NAME)).count();
        assert_eq!(meta_leases, 1, "exactly one meta.json lease, got {paths:?}");

        let jsonl = fs::read_to_string(dir.join(&stats.relative_jsonl)).unwrap();
        assert_eq!(jsonl.matches("\"session_end\"").count(), 1);

        drop(rec);
        lease_task.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_cap_is_256_mib() {
        assert_eq!(DEFAULT_MAX_RECORDING_BYTES, 268_435_456);
        let rec = McpRecording::with_storage_base(std::env::temp_dir());
        assert_eq!(rec.inner.max_bytes, DEFAULT_MAX_RECORDING_BYTES);
        assert_eq!(max_recording_bytes(Some(" 33554432 ")), 33_554_432);
        for none in [None, Some(""), Some("0"), Some("-1"), Some("lots")] {
            assert_eq!(max_recording_bytes(none), DEFAULT_MAX_RECORDING_BYTES);
        }
    }

    fn cap_dir(tag: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("vauban-mcp-rec-{tag}-{stamp}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Past the cap nothing new is written; the end line still is, says
    /// the recording is partial and how many events were refused, and the
    /// seal hashes what is on disk.
    #[tokio::test]
    async fn the_cap_stops_writing_and_the_seal_says_partial() {
        let dir = cap_dir("cap");
        let rec = McpRecording::with_storage_base(dir.clone()).with_max_bytes(400);
        let sid = "12121212-3434-5656-7878-909090909090";
        rec.open_session(sid).await.unwrap();
        assert!(!rec.is_full(sid));
        let mut written = 0;
        let err = loop {
            match rec.append_jsonl(sid, json!({"event":"tools/call","pad":"x".repeat(60)})) {
                Ok(()) => written += 1,
                Err(e) => break e,
            }
            assert!(written < 100, "the cap never bit");
        };
        assert_eq!(err.to_string(), RECORDING_LIMIT);
        assert!(rec.is_full(sid));
        // Once full, even a small event is refused, and counted.
        assert!(rec.append_jsonl(sid, json!({"e":1})).is_err());
        let stats = rec.finalize(sid, RECORDING_LIMIT, false).await.unwrap();
        assert!(stats.partial, "a capped recording is partial");
        assert!(stats.equivalence_verified);
        assert_eq!(stats.refused_events, 2);
        let jsonl = fs::read_to_string(dir.join(&stats.relative_jsonl)).unwrap();
        assert_eq!(jsonl.lines().count(), written + 1, "session_end sealed");
        let last: Value = serde_json::from_str(jsonl.lines().last().unwrap()).unwrap();
        assert_eq!(last["event"], "session_end");
        assert_eq!(last["reason"], RECORDING_LIMIT);
        assert_eq!(last["partial"], true);
        assert_eq!(last["refused_events"], 2);
        let meta: Value =
            serde_json::from_slice(&fs::read(dir.join(&stats.relative_meta)).unwrap()).unwrap();
        assert_eq!(meta["partial"], true);
        assert_eq!(meta["refused_events"], 2);
        let cast = fs::read(dir.join(&stats.relative_cast)).unwrap();
        assert_eq!(
            blake3::hash(&cast).to_hex().to_string(),
            stats.cast_blake3_hex
        );
        assert_eq!(
            blake3::hash(jsonl.as_bytes()).to_hex().to_string(),
            stats.blake3_hex
        );
        assert_eq!(stats.total_bytes, jsonl.len() as u64);
        let _ = fs::remove_dir_all(&dir);
    }

    /// The result of a call already announced is written past the cap:
    /// a call that ran is never left without its result.
    #[tokio::test]
    async fn an_owed_result_is_written_past_the_cap() {
        let dir = cap_dir("owed");
        let rec = McpRecording::with_storage_base(dir.clone()).with_max_bytes(200);
        let sid = "13131313-3434-5656-7878-909090909090";
        rec.open_session(sid).await.unwrap();
        rec.append_jsonl(sid, json!({"phase":"intent","pad":"i".repeat(100)}))
            .unwrap();
        rec.append_owed(sid, json!({"phase":"result","pad":"r".repeat(300)}))
            .unwrap();
        assert!(!rec.is_full(sid), "an owed line fills nothing by itself");
        assert!(rec.append_jsonl(sid, json!({"phase":"intent"})).is_err());
        assert!(rec.is_full(sid));
        rec.append_owed(sid, json!({"phase":"result","late":true}))
            .unwrap();
        let stats = rec.finalize(sid, "test", false).await.unwrap();
        let jsonl = fs::read_to_string(dir.join(&stats.relative_jsonl)).unwrap();
        let phases: Vec<Value> = jsonl
            .lines()
            .map(|l| serde_json::from_str::<Value>(l).unwrap()["phase"].clone())
            .collect();
        assert_eq!(
            phases,
            vec![
                json!("intent"),
                json!("result"),
                json!("result"),
                Value::Null
            ]
        );
        assert_eq!(stats.refused_events, 1);
        assert!(stats.partial);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A visit under its cap is sealed as before: not partial, nothing refused.
    #[tokio::test]
    async fn a_recording_under_its_cap_is_whole() {
        let dir = cap_dir("whole");
        let rec = McpRecording::with_storage_base(dir.clone()).with_max_bytes(10_000);
        let sid = "14141414-3434-5656-7878-909090909090";
        rec.open_session(sid).await.unwrap();
        rec.append_jsonl(sid, json!({"event":"initialize"}))
            .unwrap();
        let stats = rec.finalize(sid, "agent_closed", false).await.unwrap();
        assert!(!stats.partial && stats.equivalence_verified);
        assert_eq!(stats.refused_events, 0);
        let jsonl = fs::read_to_string(dir.join(&stats.relative_jsonl)).unwrap();
        let last: Value = serde_json::from_str(jsonl.lines().last().unwrap()).unwrap();
        assert!(last.get("refused_events").is_none(), "{last}");
        let _ = fs::remove_dir_all(&dir);
    }

    fn files_with(dir: &Path, jsonl: &[u8], cast: &[u8]) -> (File, File) {
        let (j, c) = (dir.join("j"), dir.join("c"));
        fs::write(&j, jsonl).unwrap();
        fs::write(&c, cast).unwrap();
        (File::open(j).unwrap(), File::open(c).unwrap())
    }

    #[test]
    fn streaming_check_reports_a_bad_cast() {
        let dir = cap_dir("stream-bad");
        let jsonl = b"{\"a\":1}\n";
        for (cast, want) in [
            (b"not json\n".to_vec(), "header"),
            (b"{\"version\":3}\n".to_vec(), "asciicast v2"),
            (
                [cast_header_line("s").as_bytes(), b"[0.0,\"i\",\"x\"]\n"].concat(),
                "not an o frame",
            ),
            (
                [cast_header_line("s").as_bytes(), b"{\"o\":1}\n"].concat(),
                "not an array",
            ),
            (
                [cast_header_line("s").as_bytes(), b"[0.0,\n"].concat(),
                "json",
            ),
        ] {
            let (mut j, mut c) = files_with(&dir, jsonl, &cast);
            let got = verify_streaming(&mut j, &mut c).unwrap();
            assert!(got.mirrors.unwrap_err().contains(want), "{want}");
            assert_eq!(got.bytes, jsonl.len() as u64);
        }
        // One frame too many, one too few, a blank line, another payload.
        let good = rebuild_cast_from_jsonl("s", jsonl).unwrap();
        let mut extra = good.clone();
        extra.extend_from_slice(cast_frame_line(9.0, "extra").unwrap().as_bytes());
        let mut blank = good.clone();
        blank.extend_from_slice(b"\n");
        let other = rebuild_cast_from_jsonl("s", b"{\"a\":2}\n").unwrap();
        let header_only = cast_header_line("s").into_bytes();
        for (cast, want) in [
            (extra, Ok(false)),
            (header_only, Ok(false)),
            (other, Ok(false)),
            (blank, Ok(true)),
        ] {
            let (mut j, mut c) = files_with(&dir, jsonl, &cast);
            assert_eq!(verify_streaming(&mut j, &mut c).unwrap().mirrors, want);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// A recording file that cannot be read back at finalize is sealed
    /// partial with the running hashes, never reported as checked.
    #[tokio::test]
    async fn finalize_seals_partial_when_the_files_cannot_be_read_back() {
        let dir = cap_dir("no-read");
        let rec = McpRecording::with_storage_base(dir.clone());
        let sid = "15151515-3434-5656-7878-909090909090";
        rec.open_session(sid).await.unwrap();
        rec.append_jsonl(sid, json!({"event":"initialize"}))
            .unwrap();
        {
            let held = rec.recording(sid).unwrap();
            let mut guard = held.active.lock().unwrap();
            let active = guard.as_mut().unwrap();
            let wo = dir.join("write-only");
            active.jsonl = fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&wo)
                .unwrap();
        }
        let stats = rec.finalize(sid, "test", false).await.unwrap();
        assert!(stats.partial && !stats.equivalence_verified);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A session id is never a path: whatever it holds, the recording
    /// stays in its dated folder under the storage root.
    #[test]
    fn a_session_id_never_leaves_its_dated_folder() {
        // 2026-03-15.
        let base = compute_base_dir("../../etc/pass wd", 1_773_532_800);
        assert_eq!(base, "2026/03/______etc_pass_wd");
        let jsonl = compute_jsonl_relative_path("a/b", 1_773_532_800);
        assert_eq!(jsonl, "2026/03/a_b/session.mcp.jsonl");
    }

    /// A cast a player cannot read is never taken for a mirror of the
    /// JSONL: another asciicast version, a short frame, a frame that is no
    /// output.
    #[test]
    fn a_cast_the_player_cannot_read_never_mirrors() {
        let jsonl = b"{\"e\":1}\n";
        let after_header = |line: &str| format!("{}{line}\n", cast_header_line("s"));
        let v3 = "{\"version\":3}\n[0.0,\"o\",\"{\\\"e\\\":1}\"]\n";
        let short = format!("{}[0.0,\"o\"]\n", cast_header_line("s"));
        let input = format!("{}[0.0,\"i\",\"{{\\\"e\\\":1}}\"]\n", cast_header_line("s"));
        for (cast, want) in [
            (v3.to_string(), "cast unsupported version 3"),
            ("{}\n".to_string(), "cast header missing version"),
            (short, "cast event 0: short array"),
            (input, "cast event 0: expected o, got i"),
            (String::new(), "cast missing header"),
            (after_header("{\"o\":1}"), "cast event 0: not an array"),
            (
                after_header("[0.0,5,\"x\"]"),
                "cast event 0: code not string",
            ),
            (
                after_header("[0.0,\"o\",5]"),
                "cast event 0: payload not string",
            ),
        ] {
            assert_eq!(
                cast_mirrors_jsonl(jsonl, cast.as_bytes()),
                Err(want.to_string())
            );
        }
    }

    /// A JSONL a cast cannot rebuild byte for byte (a blank line, a last
    /// line cut before its newline) gets no rebuilt cast; a whole one does.
    #[test]
    fn only_a_whole_jsonl_gets_a_rebuilt_cast() {
        let whole = b"{\"e\":1}\n{\"e\":2}\n";
        let cast = rebuild_cast_from_jsonl("s", whole).unwrap();
        assert_eq!(cast_mirrors_jsonl(whole, &cast), Ok(true));
        assert_eq!(extract_payloads_from_cast(&cast).unwrap().len(), 2);
        for broken in [&b"{\"e\":1}\n\n{\"e\":2}\n"[..], b"{\"e\":1}\n{\"e\":2}"] {
            assert_eq!(
                rebuild_cast_from_jsonl("s", broken),
                Err("rebuild_cast_from_jsonl: equivalence check failed".into())
            );
        }
    }

    /// Opening a visit's recording twice keeps what it already holds: the
    /// second open is a no-op, never a truncation.
    #[tokio::test]
    async fn reopening_a_recording_keeps_what_it_holds() {
        let dir = cap_dir("reopen");
        let rec = McpRecording::with_storage_base(dir.clone());
        let sid = "21212121-3434-5656-7878-909090909090";
        rec.open_session(sid).await.unwrap();
        rec.append_jsonl(sid, json!({"event": "initialize"}))
            .unwrap();
        rec.open_session(sid).await.unwrap();
        rec.append_jsonl(sid, json!({"event": "tools/list"}))
            .unwrap();
        let stats = rec.finalize(sid, "test", false).await.unwrap();
        assert!(stats.equivalence_verified && !stats.partial);
        assert_eq!(stats.total_events, 3);
        let jsonl = fs::read_to_string(dir.join(&stats.relative_jsonl)).unwrap();
        assert!(jsonl.contains("\"initialize\"") && jsonl.contains("\"tools/list\""));
        let _ = fs::remove_dir_all(&dir);
    }

    /// How the stand-in supervisor answers one lease request.
    #[derive(Clone, Copy, Debug)]
    enum Lease {
        /// Opens the leased path under the storage root.
        Grant,
        Deny,
        /// Takes the request and drops it unanswered.
        DropReply,
        /// Keeps the request and never answers.
        Hold,
        /// Stops reading the lease channel.
        Close,
    }

    /// A supervisor stand-in that answers lease `n` with `plan[n]`.
    fn lease_server(base: PathBuf, plan: Vec<Lease>) -> RecordingLeaseTx {
        let (tx, mut rx) = mpsc::channel::<RecordingLeaseReq>(8);
        tokio::spawn(async move {
            let mut held = Vec::new();
            for step in plan {
                if matches!(step, Lease::Close) {
                    return;
                }
                let Some(req) = rx.recv().await else { return };
                match step {
                    Lease::Grant => {
                        let abs = base.join(&req.relative_path);
                        fs::create_dir_all(abs.parent().unwrap()).unwrap();
                        let f = OpenOptions::new()
                            .create(true)
                            .truncate(true)
                            .read(true)
                            .write(true)
                            .open(&abs)
                            .map_err(|e| e.to_string());
                        let _ = req.reply.send(f);
                    }
                    Lease::Deny => {
                        let _ = req.reply.send(Err("supervisor denied".into()));
                    }
                    Lease::DropReply => drop(req),
                    Lease::Hold | Lease::Close => held.push(req),
                }
            }
            // Keep held requests (and the channel) open until the test ends.
            std::future::pending::<()>().await;
            drop((held, rx));
        });
        tx
    }

    /// Under the FD lease a recording that cannot be leased is never
    /// opened, whatever the supervisor does: the channel is gone, the
    /// answer is dropped, or it never comes (3 s). Nothing is opened
    /// locally instead.
    #[tokio::test(start_paused = true)]
    async fn an_open_the_supervisor_never_leases_fails_closed() {
        for (lease, want) in [
            (
                Lease::Close,
                "recording lease channel closed (fail-closed; no local open)",
            ),
            (
                Lease::DropReply,
                "recording lease reply dropped (fail-closed; no local open)",
            ),
            (
                Lease::Hold,
                "recording lease timed out (fail-closed; no local open)",
            ),
        ] {
            let dir = cap_dir("lease-open");
            let rec = McpRecording::with_storage_base_and_lease(
                dir.clone(),
                lease_server(dir.clone(), vec![lease]),
            );
            tokio::task::yield_now().await;
            let err = rec
                .open_session("31313131-3434-5656-7878-909090909090")
                .await
                .unwrap_err();
            assert_eq!(err.to_string(), want, "{lease:?}");
            assert!(walkdir_shallow(&dir).is_empty(), "{lease:?}: no local open");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    /// The seal's meta.json cannot be leased: the recording is still
    /// sealed and checked, no meta.json is written locally, and the log
    /// says why.
    #[tokio::test(start_paused = true)]
    async fn a_meta_the_supervisor_never_leases_is_logged_not_written() {
        for (lease, why) in [
            (
                Lease::Deny,
                "meta.json FD lease failed (fail-closed; no local open): supervisor denied",
            ),
            (
                Lease::Close,
                "meta.json lease channel closed (fail-closed; no local open)",
            ),
            (
                Lease::DropReply,
                "meta.json lease reply dropped (fail-closed; no local open)",
            ),
            (
                Lease::Hold,
                "meta.json lease timed out (fail-closed; no local open)",
            ),
        ] {
            let (guard, logs) = crate::test_support::capture_logs();
            let dir = cap_dir("lease-meta");
            let rec = McpRecording::with_storage_base_and_lease(
                dir.clone(),
                lease_server(dir.clone(), vec![Lease::Grant, Lease::Grant, lease]),
            );
            let sid = "41414141-3434-5656-7878-909090909090";
            rec.open_session(sid).await.unwrap();
            rec.append_jsonl(sid, json!({"event": "initialize"}))
                .unwrap();
            let stats = rec.finalize(sid, "test", false).await.unwrap();
            assert!(stats.equivalence_verified && !stats.partial, "{lease:?}");
            assert!(!dir.join(&stats.relative_meta).exists(), "{lease:?}");
            let text = logs.text();
            assert!(
                text.contains("MCP meta.json write failed") && text.contains(why),
                "{lease:?}: {text}"
            );
            drop(guard);
            let _ = fs::remove_dir_all(&dir);
        }
    }

    /// A storage root that cannot be created is logged at start, and no
    /// visit can open a recording there.
    #[tokio::test]
    async fn a_storage_root_that_cannot_be_made_refuses_every_recording() {
        let (_guard, logs) = crate::test_support::capture_logs();
        let dir = cap_dir("no-root");
        let file = dir.join("a-file");
        fs::write(&file, b"").unwrap();
        let root = file.join("recordings");
        let rec = McpRecording::with_storage_base(root.clone());
        let text = logs.text();
        assert!(
            text.contains("MCP recording storage create failed")
                && text.contains(&root.display().to_string()),
            "{text}"
        );
        assert!(
            rec.open_session("51515151-3434-5656-7878-909090909090")
                .await
                .is_err()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// A recording left on disk without its visit in memory (orphan) whose
    /// cast cannot be rebuilt is sealed partial, never as checked, with no
    /// cast digest: its cast path is not writable, or its JSONL is no text.
    #[tokio::test]
    async fn an_orphan_whose_cast_cannot_be_rebuilt_is_sealed_partial() {
        let (_guard, logs) = crate::test_support::capture_logs();
        let sid = "61616161-3434-5656-7878-909090909090";
        let now = unix_now_secs();

        let dir = cap_dir("orphan-cast-dir");
        let jsonl = dir.join(compute_jsonl_relative_path(sid, now));
        fs::create_dir_all(jsonl.parent().unwrap()).unwrap();
        fs::write(&jsonl, b"{\"event\":\"initialize\"}\n").unwrap();
        fs::create_dir_all(dir.join(compute_cast_relative_path(sid, now)).join("x")).unwrap();
        let rec = McpRecording::with_storage_base(dir.clone());
        let stats = rec.finalize(sid, "test", false).await.unwrap();
        assert!(stats.partial && !stats.equivalence_verified);
        assert_eq!(stats.cast_blake3_hex, "");
        assert!(
            dir.join(&stats.relative_meta).exists(),
            "the seal is written"
        );
        let text = logs.text();
        assert!(text.contains("JSONL session_end write failed"), "{text}");
        assert!(text.contains("orphan cast rebuild write failed"), "{text}");
        let _ = fs::remove_dir_all(&dir);

        let dir = cap_dir("orphan-not-text");
        let jsonl = dir.join(compute_jsonl_relative_path(sid, now));
        fs::create_dir_all(jsonl.parent().unwrap()).unwrap();
        fs::write(&jsonl, b"\xff\xfe\n").unwrap();
        let rec = McpRecording::with_storage_base(dir.clone());
        let stats = rec.finalize(sid, "test", false).await.unwrap();
        assert!(stats.partial && !stats.equivalence_verified);
        assert_eq!(stats.cast_blake3_hex, "");
        assert_eq!(stats.total_events, 2, "the end line is still appended");
        assert!(logs.text().contains("orphan cast rebuild failed"));
        let _ = fs::remove_dir_all(&dir);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]

        /// No DEL or C1 control ever reaches a cast line, nor its payload
        /// once read back (what a player gets), and the payload reads back
        /// as the visible form of the line.
        #[test]
        fn no_c1_control_reaches_the_cast(payload in "\\PC*|[\\x00-\\u{a0}]{0,40}") {
            let c1 = |c: char| ('\u{7f}'..='\u{9f}').contains(&c);
            let line = cast_frame_line(1.0, &payload).unwrap();
            proptest::prop_assert!(!line.chars().any(c1), "raw C1 in {:?}", line);
            let mut cast = cast_header_line("sid");
            cast.push_str(&line);
            let back = extract_payloads_from_cast(cast.as_bytes()).unwrap();
            proptest::prop_assert!(!back[0].chars().any(c1), "raw C1 read back from {:?}", line);
            proptest::prop_assert_eq!(back, vec![visible_controls(&payload).into_owned()]);
        }

        /// The line-by-line pass decides exactly what the whole-file
        /// check decides, and hashes what is on disk.
        #[test]
        fn streaming_check_equals_the_full_read(
            lines in proptest::collection::vec("[ -~\\u{80}-\\u{a0}]{0,30}", 0..12),
            tamper in proptest::option::of((0usize..400, 1u8..=255)),
        ) {
            let dir = cap_dir("stream-prop");
            let jsonl: Vec<u8> = lines
                .iter()
                .flat_map(|l| {
                    let mut b = serde_json::to_string(l).unwrap().into_bytes();
                    b.push(b'\n');
                    b
                })
                .collect();
            let mut cast = rebuild_cast_from_jsonl("s", &jsonl).unwrap();
            if let Some((at, bit)) = tamper {
                let at = at % cast.len();
                cast[at] ^= bit;
            }
            let (mut j, mut c) = files_with(&dir, &jsonl, &cast);
            let got = verify_streaming(&mut j, &mut c).unwrap();
            proptest::prop_assert_eq!(&got.digest, &blake3::hash(&jsonl).to_hex().to_string());
            proptest::prop_assert_eq!(&got.cast_digest, &blake3::hash(&cast).to_hex().to_string());
            proptest::prop_assert_eq!(got.bytes, jsonl.len() as u64);
            proptest::prop_assert_eq!(got.events, lines.len() as u64);
            let full = cast_mirrors_jsonl(&jsonl, &cast);
            match (&got.mirrors, &full) {
                (Ok(a), Ok(b)) => proptest::prop_assert_eq!(a, b),
                // The whole-file reader stops at invalid UTF-8 or bad JSON;
                // the stream pass must not call such a cast a mirror.
                (s, _) => proptest::prop_assert!(s != &Ok(true), "{:?} vs {:?}", s, full),
            }
            if tamper.is_none() {
                proptest::prop_assert_eq!(&got.mirrors, &Ok(true));
            }
            let _ = fs::remove_dir_all(&dir);
        }

        /// Invariant: whatever the sizes, the capped lines never exceed the
        /// cap, every refused one is counted, and owed lines are all kept.
        #[test]
        fn capped_lines_never_pass_the_cap(
            ops in proptest::collection::vec((proptest::bool::ANY, 0usize..300), 1..30),
            cap in 200u64..2000,
        ) {
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            let dir = cap_dir("cap-prop");
            let rec = McpRecording::with_storage_base(dir.clone()).with_max_bytes(cap);
            let sid = "16161616-3434-5656-7878-909090909090";
            rt.block_on(rec.open_session(sid)).unwrap();
            let (mut capped_bytes, mut refused, mut owed) = (0u64, 0u64, 0usize);
            for (is_owed, n) in &ops {
                let ev = json!({"pad": "p".repeat(*n), "owed": is_owed});
                let len = ev.to_string().len() as u64 + 1;
                if *is_owed {
                    rec.append_owed(sid, ev).unwrap();
                    owed += 1;
                } else if rec.append_jsonl(sid, ev).is_ok() {
                    capped_bytes += len;
                } else {
                    refused += 1;
                }
            }
            let stats = rt.block_on(rec.finalize(sid, "test", false)).unwrap();
            proptest::prop_assert!(capped_bytes <= cap);
            proptest::prop_assert_eq!(stats.refused_events, refused);
            proptest::prop_assert_eq!(stats.partial, refused > 0);
            let jsonl = fs::read_to_string(dir.join(&stats.relative_jsonl)).unwrap();
            let kept_owed = jsonl.lines().filter(|l| l.contains("\"owed\":true")).count();
            proptest::prop_assert_eq!(kept_owed, owed);
            let _ = fs::remove_dir_all(&dir);
        }
    }

    fn walkdir_shallow(root: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let Ok(rd) = fs::read_dir(root) else {
            return out;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                out.extend(walkdir_shallow(&p));
            } else {
                out.push(p);
            }
        }
        out
    }
}
