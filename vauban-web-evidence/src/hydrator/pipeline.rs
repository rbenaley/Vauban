//! Recording integrity hydrator pipeline (trait-parameterized, no web deps).

use std::sync::Arc;
use std::time::Duration;

use blake3::Hasher;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use super::deps::{
    Cursor, HydratorDb, MetaFd, MetaFdOutcome, Notify, PendingCandidate, SessionKind,
};
use super::mcp_pace::McpPace;

/// Stable identifier used by [`shared::tasks::spawn_periodic`] for
/// the recording hydrator's daily reconciliation cron.
pub const TASK_NAME: &str = "recording_hydrator";

pub const FORMAT_ASCIICAST_V2: &str = "asciicast-v2";
pub const FORMAT_FMP4_DASH: &str = "fmp4-dash";
pub const FORMAT_FMP4_FLAT: &str = "fmp4-flat";
pub const FORMAT_PCAP_BUNDLE: &str = "pcap-bundle";
pub const FORMAT_MCP_JSONL: &str = "mcp-jsonl-v1";
/// One JSON line per SFTP request, written by vauban-proxy-ssh.
pub const FORMAT_SFTP_JSONL: &str = "sftp-jsonl-v1";
/// One JSON line per SQL event, written by vauban-proxy-db. One format
/// per engine: the two journals do not hold the same events.
pub const FORMAT_MYSQL_JSONL: &str = "mysql-jsonl-v1";
pub const FORMAT_POSTGRES_JSONL: &str = "postgres-jsonl-v1";

#[derive(Debug, Deserialize)]
struct SshMeta {
    #[serde(default)]
    format: Option<String>,
    blake3_hex: String,
    total_bytes: u64,
    total_events: u64,
    duration_secs: f64,
    width: u16,
    height: u16,
}

#[derive(Debug, Deserialize)]
struct RdpSegment {
    #[allow(dead_code)]
    index: u32,
    width: u16,
    height: u16,
    duration_ticks: u64,
    #[allow(dead_code)]
    init_size: u64,
    file_size: u64,
    blake3_hex: String,
    codec_string: String,
}

#[derive(Debug, Deserialize)]
struct RdpMeta {
    /// `file` when the digests are those of the files. Absent from older
    /// recordings: they are those of the pictures, before they were put in one.
    #[serde(default)]
    digest_of: Option<String>,
    segments: Vec<RdpSegment>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct IacsChannelMeta {
    index: u32,
    target_host: String,
    target_port: u16,
    file: String,
    blake3_hex: String,
    file_size: u64,
    packet_count: u64,
}

#[derive(Debug, Deserialize)]
struct McpJsonlMeta {
    format: Option<String>,
    blake3_hex: String,
    total_bytes: u64,
    duration_ms: u64,
    /// vauban-proxy-mcp writes `total_events` in `meta.json`.
    #[serde(alias = "event_count")]
    total_events: u64,
    /// The visit was not closed by its proxy: what came last may miss.
    #[serde(default)]
    partial: bool,
    /// Events the recording did not take.
    #[serde(default)]
    refused_events: u64,
    /// The replay was compared with the journal. Absent before it was
    /// recorded: unknown, not false.
    equivalence_verified: Option<bool>,
    /// Empty when the visit has no replay file.
    #[serde(default)]
    cast_blake3_hex: String,
}

/// `meta.json` of a session journaled as JSON lines with a mandatory
/// format: SFTP and the two SQL engines. Written by vauban-audit.
#[derive(Debug, Deserialize)]
struct SftpJsonlMeta {
    /// Required: a seal without its format is not accepted.
    format: String,
    blake3_hex: String,
    total_bytes: u64,
    total_events: u64,
    duration_ms: u64,
}

#[derive(Debug, Deserialize)]
struct IacsPcapMeta {
    format: Option<String>,
    blake3_hex: String,
    total_bytes: u64,
    total_packets: u64,
    duration_ms: u64,
    channels: Vec<IacsChannelMeta>,
}

/// Bundle persisted on `proxy_sessions` after a successful tick.
#[derive(Debug, Clone, PartialEq)]
pub struct IntegrityBundle {
    pub blake3_hex: String,
    pub size_bytes: i64,
    pub duration_ms: i64,
    pub event_count: Option<i32>,
    pub format: String,
    pub width: i16,
    pub height: i16,
    pub segment_count: Option<i32>,
    pub codec: Option<String>,
    /// The seal itself says the recording is not whole.
    pub incomplete: bool,
    /// Digest of the replay file next to the journal (MCP only).
    pub replay_blake3: Option<String>,
    /// Digest of the `meta.json` all this was read from.
    pub manifest_blake3: Option<String>,
    /// The files of the recording and their digests, `meta.json` included, when
    /// it gives all of them (not of an MCP visit).
    pub files: Vec<shared::messages::SealedFile>,
}

/// Outcome of a single tick (used by tests and metrics).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HydrationReport {
    pub scanned: usize,
    pub finalized: usize,
    pub skipped_missing_meta: usize,
    pub marked_finalized_lost: usize,
    pub marked_finalized_legacy_flat: usize,
    pub marked_finalized_corrupt: usize,
    pub errored: usize,
}

/// Errors raised by the hydrator's tick loop.
#[derive(Debug, thiserror::Error)]
pub enum HydrationError {
    #[error("database error: {0}")]
    Database(String),
    #[error("supervisor unavailable")]
    SupervisorMissing,
}

/// Lazy background hydrator parameterized over DB, meta FD, and notify seams.
pub struct RecordingHydrator<D, F, N> {
    db: D,
    meta_fd: F,
    batch_size: i64,
    storage_base: String,
    missing_meta_grace: Duration,
    notify: Option<Arc<N>>,
    mcp_pace: tokio::sync::Mutex<McpPace>,
    /// The next pass begins after the last row of this one: recordings that
    /// cannot be finalized for now do not hide the ones behind them.
    cursor: std::sync::Mutex<Option<Cursor>>,
}

impl<D, F, N> RecordingHydrator<D, F, N>
where
    D: HydratorDb,
    F: MetaFd,
    N: Notify,
{
    pub fn new(
        db: D,
        meta_fd: F,
        batch_size: i64,
        storage_base: String,
        missing_meta_grace: Duration,
        notify: Option<Arc<N>>,
    ) -> Self {
        Self {
            db,
            meta_fd,
            batch_size,
            storage_base,
            missing_meta_grace,
            notify,
            mcp_pace: tokio::sync::Mutex::default(),
            cursor: std::sync::Mutex::default(),
        }
    }

    pub async fn tick(&self) -> Result<HydrationReport, HydrationError> {
        let after = *self.cursor.lock().unwrap_or_else(|e| e.into_inner());
        let candidates = self
            .db
            .load_pending_candidates(after, self.batch_size)
            .await
            .map_err(HydrationError::Database)?;
        // None left: the next pass begins again with the oldest.
        *self.cursor.lock().unwrap_or_else(|e| e.into_inner()) =
            candidates.last().map(|c| (c.created_at, c.id));

        let mut report = HydrationReport {
            scanned: candidates.len(),
            ..Default::default()
        };

        let now = Utc::now();
        for candidate in candidates {
            if candidate.session_kind == SessionKind::Mcp {
                let rest = self
                    .mcp_pace
                    .lock()
                    .await
                    .rest_before_next(std::time::Instant::now());
                if let Some(rest) = rest {
                    tokio::time::sleep(rest).await;
                }
            }
            self.process_candidate(&mut report, &candidate, now).await;
        }

        Ok(report)
    }

    pub async fn hydrate_session_id(
        &self,
        session_id: i32,
    ) -> Result<HydrationReport, HydrationError> {
        let mut report = HydrationReport::default();
        let candidate = self
            .db
            .load_pending_by_id(session_id)
            .await
            .map_err(HydrationError::Database)?;

        let candidate = match candidate {
            Some(c) => c,
            None => {
                debug!(
                    session_id,
                    "hydrator: nothing to hydrate (already finalized, not recorded, or no path)"
                );
                return Ok(report);
            }
        };
        report.scanned = 1;
        self.process_candidate(&mut report, &candidate, Utc::now())
            .await;
        Ok(report)
    }

    async fn process_candidate(
        &self,
        report: &mut HydrationReport,
        candidate: &PendingCandidate,
        now: DateTime<Utc>,
    ) {
        let PendingCandidate {
            id,
            uuid,
            session_kind,
            recording_path,
            disconnected_at,
            created_at,
        } = candidate;

        if !recording_path.ends_with('/') {
            match self.db.mark_finalized_legacy_flat(*id).await {
                Ok(()) => {
                    info!(
                        session_uuid = %uuid,
                        recording_path = %recording_path,
                        "hydrator: legacy flat .mp4 recording, marking finalized as fmp4-flat"
                    );
                    report.marked_finalized_legacy_flat += 1;
                    self.notify_hydrated(uuid).await;
                }
                Err(e) => {
                    error!(
                        session_uuid = %uuid,
                        error = %e,
                        "hydrator: failed to mark legacy flat .mp4 as finalized"
                    );
                    report.errored += 1;
                }
            }
            return;
        }

        match self.hydrate_one(uuid, *session_kind, recording_path).await {
            HydrationOutcome::Bundle(bundle) => {
                if let Err(e) = self.db.persist_bundle(*id, &bundle).await {
                    error!(
                        session_uuid = %uuid,
                        error = %e,
                        "hydrator: failed to persist integrity bundle"
                    );
                    report.errored += 1;
                } else {
                    if report.scanned == 1 {
                        info!(
                            session_uuid = %uuid,
                            "hydration_finalized: integrity bundle persisted"
                        );
                    }
                    report.finalized += 1;
                    self.notify_hydrated(uuid).await;
                }
            }
            HydrationOutcome::MissingMeta => {
                let reference = disconnected_at.unwrap_or(*created_at);
                let age = now.signed_duration_since(reference);
                let grace = chrono::Duration::from_std(self.missing_meta_grace)
                    .unwrap_or(chrono::Duration::seconds(300));
                if age > grace {
                    if *session_kind == SessionKind::Mcp {
                        match self.seal_unsealed(*id, uuid, recording_path).await {
                            Ok(true) => {
                                report.finalized += 1;
                                self.notify_hydrated(uuid).await;
                                return;
                            }
                            Ok(false) => {}
                            Err(e) => {
                                error!(
                                    session_uuid = %uuid,
                                    error = %e,
                                    "hydrator: unsealed MCP recording not sealed, will retry"
                                );
                                report.errored += 1;
                                return;
                            }
                        }
                    }
                    match self.db.mark_finalized_corrupt(*id).await {
                        Ok(()) => {
                            warn!(
                                session_uuid = %uuid,
                                age_secs = age.num_seconds(),
                                "hydrator: meta.json missing past grace period, marking finalized (integrity unavailable)"
                            );
                            report.marked_finalized_lost += 1;
                            self.notify_hydrated(uuid).await;
                        }
                        Err(e) => {
                            error!(
                                session_uuid = %uuid,
                                error = %e,
                                "hydrator: failed to mark lost recording as finalized"
                            );
                            report.errored += 1;
                        }
                    }
                } else {
                    debug!(
                        session_uuid = %uuid,
                        age_secs = age.num_seconds(),
                        "hydrator: meta.json missing within grace period, will retry next tick"
                    );
                    report.skipped_missing_meta += 1;
                }
            }
            HydrationOutcome::CorruptMeta(reason) => {
                error!(
                    session_uuid = %uuid,
                    reason = %reason,
                    "hydrator: meta.json corrupt, marking finalized with NULL format"
                );
                if let Err(e) = self.db.mark_finalized_corrupt(*id).await {
                    error!(
                        session_uuid = %uuid,
                        error = %e,
                        "hydrator: failed to mark corrupt row as finalized"
                    );
                    report.errored += 1;
                } else {
                    report.marked_finalized_corrupt += 1;
                    self.notify_hydrated(uuid).await;
                }
            }
            HydrationOutcome::Error(e) => {
                error!(
                    session_uuid = %uuid,
                    error = %e,
                    "hydrator: unrecoverable error on session"
                );
                report.errored += 1;
            }
        }
    }

    /// Seal an MCP recording its proxy left without a seal. `false`: it
    /// has no journal.
    async fn seal_unsealed(
        &self,
        id: i32,
        uuid: &Uuid,
        recording_path: &str,
    ) -> Result<bool, String> {
        let Some(meta_relative) = meta_relative_for(&self.storage_base, recording_path) else {
            return Ok(false);
        };
        // One task seals a visit at a time (the look after its end, the
        // start-up pass and the daily one may meet), and reads again that it
        // still has no seal: a recording has one audit line, not two.
        let Some(_sealing) = Sealing::claim(*uuid) else {
            return Err("another task is sealing it".to_string());
        };
        if self.db.load_pending_by_id(id).await?.is_none() {
            return Ok(true);
        }
        let Some(bundle) = self.meta_fd.seal_journal(uuid, &meta_relative).await? else {
            return Ok(false);
        };
        self.db.persist_bundle(id, &bundle).await?;
        warn!(session_uuid = %uuid, "hydrator: MCP recording sealed as incomplete, its proxy left no seal");
        Ok(true)
    }

    async fn hydrate_one(
        &self,
        uuid: &Uuid,
        session_kind: SessionKind,
        recording_path: &str,
    ) -> HydrationOutcome {
        let meta_relative = match meta_relative_for(&self.storage_base, recording_path) {
            Some(p) => p,
            None => {
                return HydrationOutcome::Error(
                    "recording_path does not yield a meta.json relative path (flat .mp4?)"
                        .to_string(),
                );
            }
        };

        // Never read past the most a seal needs, whoever wrote the file.
        let most = match session_kind {
            SessionKind::Mcp => MCP_META_MAX_BYTES,
            _ => META_MAX_BYTES,
        };
        let outcome = match self.meta_fd.read_meta(uuid, &meta_relative, most).await {
            Ok(o) => o,
            Err(e) => return HydrationOutcome::Error(format!("meta fd: {e}")),
        };

        let json = match outcome {
            MetaFdOutcome::Found(open) => open.json,
            // A recording is never given up, nor sealed a second time, on a
            // refusal: it is looked at again.
            MetaFdOutcome::Refused(e) => {
                return HydrationOutcome::Error(format!("meta fd: {e}"));
            }
            MetaFdOutcome::Missing => return HydrationOutcome::MissingMeta,
            MetaFdOutcome::TooLarge => {
                return HydrationOutcome::CorruptMeta(format!(
                    "meta.json larger than {most} bytes"
                ));
            }
        };

        // The proxy leases the file, then writes it: caught in between, or
        // killed there, the visit has no seal yet.
        if session_kind == SessionKind::Mcp && json.trim().is_empty() {
            return HydrationOutcome::MissingMeta;
        }

        match parse_meta(session_kind, &json) {
            Ok(mut bundle) => {
                let digest = blake3::hash(json.as_bytes()).to_hex().to_string();
                let named = match session_kind {
                    SessionKind::Mcp => vec![(MCP_JOURNAL.to_string(), None)],
                    _ => match sealed_files(session_kind, &json) {
                        Ok((_, named)) => named,
                        // Two files of one name, or none that is one: what it
                        // says of the recording cannot be held to.
                        Err(reason) => return HydrationOutcome::CorruptMeta(reason),
                    },
                };
                // What they take, not what the proxy said: the quota deletes
                // recordings on that count.
                let names: Vec<&str> = named.iter().map(|(name, _)| name.as_str()).collect();
                let dir = meta_relative.strip_suffix("meta.json").unwrap_or_default();
                match self.meta_fd.size_of(uuid, dir, &names).await {
                    Ok(Some(size)) => {
                        bundle.size_bytes = i64::try_from(size).unwrap_or(i64::MAX);
                    }
                    Ok(None) => {}
                    Err(e) => return HydrationOutcome::Error(format!("size: {e}")),
                }
                let sealed = |(name, blake3): (String, Option<String>)| {
                    blake3.map(|blake3| shared::messages::SealedFile { name, blake3 })
                };
                let manifest = ("meta.json".to_string(), Some(digest.clone()));
                if session_kind != SessionKind::Mcp && !named.is_empty() {
                    let all = named.into_iter().chain([manifest]).map(sealed);
                    bundle.files = all.collect::<Option<_>>().unwrap_or_default();
                }
                bundle.manifest_blake3 = Some(digest);
                HydrationOutcome::Bundle(bundle)
            }
            Err(reason) => HydrationOutcome::CorruptMeta(reason),
        }
    }

    async fn notify_hydrated(&self, session_uuid: &Uuid) {
        if let Some(n) = &self.notify {
            n.recording_hydrated(session_uuid).await;
        }
    }
}

/// The visits a task of this process is sealing.
static SEALING: std::sync::Mutex<std::collections::BTreeSet<Uuid>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// The right to seal one visit, given back when dropped.
struct Sealing(Uuid);

impl Sealing {
    fn claim(visit: Uuid) -> Option<Self> {
        let first = SEALING
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(visit);
        first.then(|| Self(visit))
    }
}

impl Drop for Sealing {
    fn drop(&mut self) {
        SEALING
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.0);
    }
}

/// Largest `meta.json` of an MCP visit read: a real one is under a kibibyte.
pub const MCP_META_MAX_BYTES: u64 = 64 * 1024;

/// Largest `meta.json` of another recording read. A list of ten thousand files
/// is a few mebibytes.
pub const META_MAX_BYTES: u64 = 8 * 1024 * 1024;

enum HydrationOutcome {
    Bundle(IntegrityBundle),
    MissingMeta,
    CorruptMeta(String),
    Error(String),
}

/// The journal of an MCP visit.
const MCP_JOURNAL: &str = "session.mcp.jsonl";

pub fn recording_dir_for_session(
    storage_path: &str,
    session_uuid: &str,
    anchor: chrono::DateTime<chrono::Utc>,
) -> String {
    format!(
        "{}/{}/{:02}/{}/",
        storage_path.trim_end_matches('/'),
        anchor.format("%Y"),
        anchor.format("%m"),
        session_uuid
    )
}

pub fn meta_relative_for(storage_base: &str, recording_path: &str) -> Option<String> {
    if !recording_path.ends_with('/') {
        return None;
    }
    let stripped = recording_path
        .strip_prefix(storage_base)
        .unwrap_or(recording_path)
        .trim_start_matches('/');
    Some(format!("{stripped}meta.json"))
}

pub fn parse_meta(session_kind: SessionKind, buf: &str) -> Result<IntegrityBundle, String> {
    match session_kind {
        SessionKind::Ssh => {
            let meta: SshMeta =
                serde_json::from_str(buf).map_err(|e| format!("invalid SSH meta.json: {e}"))?;
            if !is_valid_blake3_hex(&meta.blake3_hex) {
                return Err(format!(
                    "SSH blake3_hex is not 64-char lowercase hex: {}",
                    meta.blake3_hex
                ));
            }
            Ok(IntegrityBundle {
                blake3_hex: meta.blake3_hex,
                size_bytes: i64::try_from(meta.total_bytes).unwrap_or(i64::MAX),
                duration_ms: (meta.duration_secs * 1000.0).round() as i64,
                event_count: i32::try_from(meta.total_events).ok(),
                format: meta
                    .format
                    .unwrap_or_else(|| FORMAT_ASCIICAST_V2.to_string()),
                width: meta.width as i16,
                height: meta.height as i16,
                segment_count: None,
                codec: None,
                incomplete: false,
                replay_blake3: None,
                manifest_blake3: None,
                files: Vec::new(),
            })
        }
        SessionKind::Rdp => {
            let meta: RdpMeta =
                serde_json::from_str(buf).map_err(|e| format!("invalid RDP meta.json: {e}"))?;
            if meta.segments.is_empty() {
                return Err("RDP meta.json has no segments".to_string());
            }
            for seg in &meta.segments {
                if !is_valid_blake3_hex(&seg.blake3_hex) {
                    return Err(format!(
                        "RDP segment {} blake3_hex not 64-char hex",
                        seg.index
                    ));
                }
            }
            let aggregated = aggregate_rdp_blake3(&meta.segments);
            let size_bytes: i64 = meta
                .segments
                .iter()
                .map(|s| i64::try_from(s.file_size).unwrap_or(i64::MAX))
                .fold(0, i64::saturating_add);
            let total_ticks = meta
                .segments
                .iter()
                .fold(0u64, |all, s| all.saturating_add(s.duration_ticks));
            let duration_ms = i64::try_from(total_ticks / 90).unwrap_or(i64::MAX);
            let last = meta
                .segments
                .last()
                .ok_or_else(|| "unreachable: empty after non-empty check".to_string())?;
            let first = &meta.segments[0];
            let segment_count = i32::try_from(meta.segments.len()).unwrap_or(i32::MAX);
            Ok(IntegrityBundle {
                blake3_hex: aggregated,
                size_bytes,
                duration_ms,
                event_count: None,
                format: FORMAT_FMP4_DASH.to_string(),
                width: last.width as i16,
                height: last.height as i16,
                segment_count: Some(segment_count),
                codec: Some(first.codec_string.clone()),
                incomplete: false,
                replay_blake3: None,
                manifest_blake3: None,
                files: Vec::new(),
            })
        }
        SessionKind::Iacs => {
            let meta: IacsPcapMeta =
                serde_json::from_str(buf).map_err(|e| format!("iacs meta.json parse: {e}"))?;
            if !is_valid_blake3_hex(&meta.blake3_hex) {
                return Err("iacs meta.json: invalid blake3_hex".to_string());
            }
            let format = meta
                .format
                .unwrap_or_else(|| FORMAT_PCAP_BUNDLE.to_string());
            if format != FORMAT_PCAP_BUNDLE {
                return Err(format!("iacs meta.json: unexpected format {format}"));
            }
            Ok(IntegrityBundle {
                blake3_hex: meta.blake3_hex,
                size_bytes: i64::try_from(meta.total_bytes).unwrap_or(i64::MAX),
                duration_ms: i64::try_from(meta.duration_ms).unwrap_or(i64::MAX),
                event_count: Some(i32::try_from(meta.total_packets).unwrap_or(i32::MAX)),
                format,
                width: 0,
                height: 0,
                segment_count: Some(meta.channels.len() as i32),
                codec: None,
                // A capture that could not be compressed has no file.
                incomplete: meta.channels.iter().any(|c| c.blake3_hex.is_empty()),
                replay_blake3: None,
                manifest_blake3: None,
                files: Vec::new(),
            })
        }
        SessionKind::Mcp => {
            let meta: McpJsonlMeta =
                serde_json::from_str(buf).map_err(|e| format!("mcp meta.json parse: {e}"))?;
            if !is_valid_blake3_hex(&meta.blake3_hex) {
                return Err("mcp meta.json: invalid blake3_hex".to_string());
            }
            let format = meta.format.unwrap_or_else(|| FORMAT_MCP_JSONL.to_string());
            if format != FORMAT_MCP_JSONL {
                return Err(format!("mcp meta.json: unexpected format {format}"));
            }
            Ok(IntegrityBundle {
                blake3_hex: meta.blake3_hex,
                size_bytes: meta.total_bytes as i64,
                duration_ms: meta.duration_ms as i64,
                event_count: Some(i32::try_from(meta.total_events).unwrap_or(i32::MAX)),
                format,
                width: 0,
                height: 0,
                segment_count: None,
                codec: None,
                incomplete: meta.partial
                    || meta.refused_events > 0
                    || meta.equivalence_verified == Some(false),
                replay_blake3: Some(meta.cast_blake3_hex).filter(|h| is_valid_blake3_hex(h)),
                manifest_blake3: None,
                files: Vec::new(),
            })
        }
        SessionKind::Sftp => {
            let meta: SftpJsonlMeta =
                serde_json::from_str(buf).map_err(|e| format!("sftp meta.json parse: {e}"))?;
            if !is_valid_blake3_hex(&meta.blake3_hex) {
                return Err("sftp meta.json: invalid blake3_hex".to_string());
            }
            // The seal of another format under an SFTP session is a
            // file that was swapped: refused, not coerced.
            if meta.format != FORMAT_SFTP_JSONL {
                return Err(format!("sftp meta.json: unexpected format {}", meta.format));
            }
            Ok(IntegrityBundle {
                blake3_hex: meta.blake3_hex,
                size_bytes: i64::try_from(meta.total_bytes).unwrap_or(i64::MAX),
                duration_ms: i64::try_from(meta.duration_ms).unwrap_or(i64::MAX),
                event_count: Some(i32::try_from(meta.total_events).unwrap_or(i32::MAX)),
                format: meta.format,
                width: 0,
                height: 0,
                segment_count: None,
                codec: None,
                incomplete: false,
                replay_blake3: None,
                manifest_blake3: None,
                files: Vec::new(),
            })
        }
        SessionKind::Mysql | SessionKind::Postgres => {
            let expected = if session_kind == SessionKind::Mysql {
                FORMAT_MYSQL_JSONL
            } else {
                FORMAT_POSTGRES_JSONL
            };
            let meta: SftpJsonlMeta =
                serde_json::from_str(buf).map_err(|e| format!("sql meta.json parse: {e}"))?;
            if !is_valid_blake3_hex(&meta.blake3_hex) {
                return Err("sql meta.json: invalid blake3_hex".to_string());
            }
            // The seal of the other engine, or of another recorder,
            // under this session is a file that was swapped: refused.
            if meta.format != expected {
                return Err(format!("sql meta.json: unexpected format {}", meta.format));
            }
            Ok(IntegrityBundle {
                blake3_hex: meta.blake3_hex,
                size_bytes: i64::try_from(meta.total_bytes).unwrap_or(i64::MAX),
                duration_ms: i64::try_from(meta.duration_ms).unwrap_or(i64::MAX),
                event_count: Some(i32::try_from(meta.total_events).unwrap_or(i32::MAX)),
                format: meta.format,
                width: 0,
                height: 0,
                segment_count: None,
                codec: None,
                incomplete: false,
                replay_blake3: None,
                manifest_blake3: None,
                files: Vec::new(),
            })
        }
    }
}

/// The digest of a recording, and its files but `meta.json`, each with its
/// digest, as that file gives them. `None`: what it gives is not the digest of
/// the file.
pub fn sealed_files(kind: SessionKind, json: &str) -> Result<SealedFiles, String> {
    let bundle = parse_meta(kind, json)?;
    let only = |name: &str| vec![(name.to_string(), Some(bundle.blake3_hex.clone()))];
    let files = match kind {
        SessionKind::Ssh => only("session.cast"),
        SessionKind::Sftp => only("session.sftp.jsonl"),
        SessionKind::Mysql => only("session.mysql.jsonl"),
        SessionKind::Postgres => only("session.postgres.jsonl"),
        SessionKind::Rdp => {
            let meta: RdpMeta = serde_json::from_str(json).map_err(|e| e.to_string())?;
            let of_files = meta.digest_of.as_deref() == Some("file");
            let digest = |s: &RdpSegment| of_files.then(|| s.blake3_hex.clone());
            meta.segments
                .iter()
                .map(|s| (format!("{:03}.mp4", s.index), digest(s)))
                .collect()
        }
        SessionKind::Iacs => {
            let meta: IacsPcapMeta = serde_json::from_str(json).map_err(|e| e.to_string())?;
            // Nobody has checked that the digest of the whole is the one of
            // its parts.
            if aggregate_rdp_blake3(&meta.channels) != bundle.blake3_hex {
                return Err("the digest of the channels is not the one of the capture".to_string());
            }
            meta.channels
                .into_iter()
                .filter(|c| !c.blake3_hex.is_empty())
                .map(|c| (c.file, Some(c.blake3_hex)))
                .collect()
        }
        SessionKind::Mcp => return Err("an MCP visit has its own seal".to_string()),
    };
    let described: Vec<_> = files
        .iter()
        .map(
            |(name, digest): &(String, Option<String>)| shared::messages::SealedFile {
                name: name.clone(),
                blake3: digest.clone().unwrap_or_else(|| "0".repeat(64)),
            },
        )
        .collect();
    if !shared::recording_seal::are_well_formed(&described) {
        return Err("a file of the recording is not well described".to_string());
    }
    Ok((bundle.blake3_hex, files))
}

/// See [`sealed_files`].
pub type SealedFiles = (String, Vec<(String, Option<String>)>);

pub fn aggregate_rdp_blake3<S: HasSegmentHash>(segments: &[S]) -> String {
    aggregate_blake3(segments.iter().map(HasSegmentHash::blake3_hex))
}

/// The digest of a whole from the digests of its parts, in their order.
pub fn aggregate_blake3<'a>(digests: impl IntoIterator<Item = &'a str>) -> String {
    let mut hasher = Hasher::new();
    for digest in digests {
        hasher.update(digest.as_bytes());
    }
    hasher.finalize().to_hex().to_string()
}

pub trait HasSegmentHash {
    fn blake3_hex(&self) -> &str;
}

impl HasSegmentHash for IacsChannelMeta {
    fn blake3_hex(&self) -> &str {
        &self.blake3_hex
    }
}

impl HasSegmentHash for RdpSegment {
    fn blake3_hex(&self) -> &str {
        &self.blake3_hex
    }
}

pub fn is_valid_blake3_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub const RECORDING_HYDRATED_RETRY_SECS: u64 = 2;
pub const RECORDING_HYDRATED_EVENT: &str = "recording_hydrated";

pub fn recording_hydrated_json_payload(session_uuid: &Uuid) -> String {
    format!(
        r#"{{"type":"{}","session_uuid":"{}"}}"#,
        RECORDING_HYDRATED_EVENT, session_uuid
    )
}

pub fn recording_detail_ws_filter_matches(message: &str, session_uuid: &Uuid) -> bool {
    message.contains(RECORDING_HYDRATED_EVENT) && message.contains(&session_uuid.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    struct TestSegment {
        hex: String,
    }

    impl HasSegmentHash for TestSegment {
        fn blake3_hex(&self) -> &str {
            &self.hex
        }
    }

    #[test]
    fn test_is_valid_blake3_hex_accepts_lowercase_64_hex() {
        let s = "0".repeat(64);
        assert!(is_valid_blake3_hex(&s));
        let s2: String = (0..64).map(|i| (b'a' + (i % 6) as u8) as char).collect();
        assert!(is_valid_blake3_hex(&s2));
    }

    #[test]
    fn test_is_valid_blake3_hex_rejects_uppercase() {
        let s = "A".repeat(64);
        assert!(!is_valid_blake3_hex(&s));
    }

    #[test]
    fn test_is_valid_blake3_hex_rejects_wrong_length() {
        assert!(!is_valid_blake3_hex(&"a".repeat(63)));
        assert!(!is_valid_blake3_hex(&"a".repeat(65)));
        assert!(!is_valid_blake3_hex(""));
    }

    #[test]
    fn test_is_valid_blake3_hex_rejects_non_hex_chars() {
        let mut s = "a".repeat(63);
        s.push('z');
        assert!(!is_valid_blake3_hex(&s));
    }

    #[test]
    fn test_meta_relative_for_directory_path() {
        let r = meta_relative_for("recordings", "recordings/2026/04/abc-123/").unwrap();
        assert_eq!(r, "2026/04/abc-123/meta.json");
    }

    #[test]
    fn test_meta_relative_for_directory_path_no_prefix_strip() {
        let r = meta_relative_for("/var/vauban", "recordings/2026/04/abc-123/").unwrap();
        assert_eq!(r, "recordings/2026/04/abc-123/meta.json");
    }

    #[test]
    fn test_meta_relative_for_flat_mp4_returns_none() {
        assert_eq!(
            meta_relative_for("recordings", "recordings/legacy/abc.mp4"),
            None
        );
    }

    #[test]
    fn test_aggregate_rdp_blake3_is_deterministic() {
        let segs = vec![
            TestSegment {
                hex: "11".repeat(32),
            },
            TestSegment {
                hex: "22".repeat(32),
            },
        ];
        let h1 = aggregate_rdp_blake3(&segs);
        let h2 = aggregate_rdp_blake3(&segs);
        assert_eq!(h1, h2);
        assert!(is_valid_blake3_hex(&h1));
    }

    #[test]
    fn test_aggregate_rdp_blake3_is_order_sensitive() {
        let a = vec![
            TestSegment {
                hex: "11".repeat(32),
            },
            TestSegment {
                hex: "22".repeat(32),
            },
        ];
        let b = vec![
            TestSegment {
                hex: "22".repeat(32),
            },
            TestSegment {
                hex: "11".repeat(32),
            },
        ];
        assert_ne!(aggregate_rdp_blake3(&a), aggregate_rdp_blake3(&b));
    }

    #[test]
    fn test_parse_meta_mcp_proxy_shape() {
        let json = r#"{
            "blake3_hex": "4cad24c50f7fdbce88c18387664e9f92c98444f2036b51b9c21c93ceda5ae8f8",
            "cast_blake3_hex": "a00ae25d5251ba640d8522dbba2b68383411fb1deb8e6d2913895f14fa009db1",
            "cast_path": "2026/10/ed8ccf90-e71c-4574-b039-3151c58f5b11/session.cast",
            "duration_ms": 1006,
            "equivalence_verified": true,
            "format": "mcp-jsonl-v1",
            "partial": false,
            "payload_encoding": "json-events-v1",
            "playback": "asciicast-v2",
            "total_bytes": 743,
            "total_events": 4
        }"#;
        let bundle = parse_meta(SessionKind::Mcp, json).unwrap();
        assert_eq!(bundle.format, FORMAT_MCP_JSONL);
        assert_eq!(bundle.size_bytes, 743);
        assert_eq!(bundle.duration_ms, 1006);
        assert_eq!(bundle.event_count, Some(4));
    }

    /// Audit: a recording cut short was shown with every check green.
    #[test]
    fn an_mcp_seal_that_is_not_whole_is_said() {
        let seal = |extra: &str| {
            format!(
                r#"{{"blake3_hex":"{}","duration_ms":1,"total_bytes":1,"total_events":1{extra}}}"#,
                "a".repeat(64)
            )
        };
        for (extra, incomplete) in [
            ("", false),
            (
                r#","partial":false,"refused_events":0,"equivalence_verified":true"#,
                false,
            ),
            (r#","partial":true"#, true),
            (r#","refused_events":1"#, true),
            (r#","equivalence_verified":false"#, true),
        ] {
            let bundle = parse_meta(SessionKind::Mcp, &seal(extra)).unwrap();
            assert_eq!(bundle.incomplete, incomplete, "{extra}");
        }
        // Only the MCP seal carries these fields: another is unchanged.
        let sftp = seal(r#","partial":true,"format":"sftp-jsonl-v1""#);
        assert!(!parse_meta(SessionKind::Sftp, &sftp).unwrap().incomplete);
    }

    #[test]
    fn test_parse_meta_sftp_audit_shape() {
        // What vauban-audit writes for `SftpRecordingEnd`.
        let json = r#"{
            "format": "sftp-jsonl-v1",
            "blake3_hex": "4cad24c50f7fdbce88c18387664e9f92c98444f2036b51b9c21c93ceda5ae8f8",
            "total_bytes": 2048,
            "total_events": 17,
            "duration_secs": 61.5,
            "duration_ms": 61500,
            "partial": false
        }"#;
        let bundle = parse_meta(SessionKind::Sftp, json).unwrap();
        assert_eq!(bundle.format, FORMAT_SFTP_JSONL);
        assert_eq!(bundle.size_bytes, 2048);
        assert_eq!(bundle.duration_ms, 61_500);
        assert_eq!(bundle.event_count, Some(17));
        assert_eq!((bundle.width, bundle.height), (0, 0));
        assert_eq!(bundle.segment_count, None);
    }

    #[test]
    fn forged_meta_json_is_rejected() {
        let hash = "4cad24c50f7fdbce88c18387664e9f92c98444f2036b51b9c21c93ceda5ae8f8";
        let with = |format: &str, hash: &str| {
            format!(
                r#"{{"format":"{format}","blake3_hex":"{hash}","total_bytes":1,"total_events":1,"duration_ms":1}}"#
            )
        };
        assert!(parse_meta(SessionKind::Sftp, &with("sftp-jsonl-v1", hash)).is_ok());
        // The seal of another recorder.
        for format in [
            "asciicast-v2",
            "mcp-jsonl-v1",
            "pcap-bundle",
            "",
            "SFTP-JSONL-V1",
        ] {
            assert!(
                parse_meta(SessionKind::Sftp, &with(format, hash)).is_err(),
                "{format}"
            );
        }
        // A hash that is not one.
        for bad in ["", "abc", &hash.to_uppercase(), &format!("{hash}00")] {
            assert!(
                parse_meta(SessionKind::Sftp, &with("sftp-jsonl-v1", bad)).is_err(),
                "{bad}"
            );
        }
        // No format at all, or not JSON.
        assert!(
            parse_meta(
                SessionKind::Sftp,
                &format!(
                    r#"{{"blake3_hex":"{hash}","total_bytes":1,"total_events":1,"duration_ms":1}}"#
                )
            )
            .is_err()
        );
        assert!(parse_meta(SessionKind::Sftp, "not json").is_err());
        // And an SFTP seal is not accepted for another kind of session.
        assert!(parse_meta(SessionKind::Mcp, &with("sftp-jsonl-v1", hash)).is_err());
    }

    #[test]
    fn sql_seal_is_accepted_for_its_own_engine_only() {
        let hash = "4cad24c50f7fdbce88c18387664e9f92c98444f2036b51b9c21c93ceda5ae8f8";
        let with = |format: &str| {
            format!(
                r#"{{"format":"{format}","blake3_hex":"{hash}","total_bytes":512,"total_events":9,"duration_ms":2500}}"#
            )
        };
        let kinds = [
            (SessionKind::Mysql, FORMAT_MYSQL_JSONL),
            (SessionKind::Postgres, FORMAT_POSTGRES_JSONL),
        ];
        for (kind, format) in kinds {
            let bundle = parse_meta(kind, &with(format)).unwrap();
            assert_eq!(bundle.format, format);
            assert_eq!(bundle.size_bytes, 512);
            assert_eq!(bundle.event_count, Some(9));
            assert_eq!(bundle.duration_ms, 2500);
            assert_eq!((bundle.width, bundle.height), (0, 0));
            // Every other seal is refused, the other engine's first.
            for other in [
                FORMAT_MYSQL_JSONL,
                FORMAT_POSTGRES_JSONL,
                FORMAT_SFTP_JSONL,
                FORMAT_MCP_JSONL,
                FORMAT_ASCIICAST_V2,
                "",
                "sql-jsonl-v1",
            ] {
                if other != format {
                    assert!(parse_meta(kind, &with(other)).is_err(), "{kind:?} {other}");
                }
            }
            // And a SQL seal is not accepted for an SFTP or MCP session.
            assert!(parse_meta(SessionKind::Sftp, &with(format)).is_err());
            assert!(parse_meta(SessionKind::Mcp, &with(format)).is_err());
            // No format, a bad hash, not JSON.
            assert!(
                parse_meta(
                    kind,
                    &format!(
                        r#"{{"blake3_hex":"{hash}","total_bytes":1,"total_events":1,"duration_ms":1}}"#
                    )
                )
                .is_err()
            );
            assert!(parse_meta(kind, &with(format).replace(hash, "abc")).is_err());
            assert!(parse_meta(kind, "not json").is_err());
        }
    }

    #[test]
    fn sql_formats_match_the_shared_engine_table() {
        // `Engine::recording_format` in shared builds the same names.
        let shared_src = include_str!("../../../shared/src/db_mandate.rs");
        for format in [FORMAT_MYSQL_JSONL, FORMAT_POSTGRES_JSONL] {
            assert!(shared_src.contains(&format!("\"{format}\"")), "{format}");
        }
    }

    #[test]
    fn sftp_format_matches_the_shared_constant() {
        let shared_src = include_str!("../../../shared/src/sftp_mandate.rs");
        assert!(shared_src.contains(&format!(
            "pub const RECORDING_FORMAT: &str = \"{FORMAT_SFTP_JSONL}\";"
        )));
    }

    #[test]
    fn test_parse_meta_iacs_happy_path() {
        let json = r#"{
            "format": "pcap-bundle",
            "blake3_hex": "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
            "total_bytes": 4096,
            "total_packets": 42,
            "duration_ms": 13000,
            "channels": [{
                "index": 1,
                "target_host": "127.0.0.1",
                "target_port": 502,
                "file": "channels/001.pcap.gz",
                "blake3_hex": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
                "file_size": 4096,
                "packet_count": 42
            }]
        }"#;
        let bundle = parse_meta(SessionKind::Iacs, json).unwrap();
        assert_eq!(bundle.format, "pcap-bundle");
        assert_eq!(bundle.size_bytes, 4096);
        assert_eq!(bundle.duration_ms, 13000);
        assert_eq!(bundle.event_count, Some(42));
        assert_eq!(bundle.segment_count, Some(1));
        assert_eq!(bundle.width, 0);
        assert_eq!(bundle.codec, None);
    }

    #[test]
    fn test_parse_meta_iacs_zero_channel_bundle() {
        let empty_agg = blake3::Hasher::new().finalize().to_hex().to_string();
        let json = format!(
            r#"{{
            "format": "pcap-bundle",
            "blake3_hex": "{empty_agg}",
            "total_bytes": 0,
            "total_packets": 0,
            "duration_ms": 0,
            "channels": []
        }}"#
        );
        let bundle = parse_meta(SessionKind::Iacs, &json).unwrap();
        assert_eq!(bundle.format, "pcap-bundle");
        assert_eq!(bundle.size_bytes, 0);
        assert_eq!(bundle.event_count, Some(0));
        assert_eq!(bundle.segment_count, Some(0));
    }

    #[test]
    fn test_recording_dir_for_session_uses_anchor_month() {
        let anchor = chrono::Utc.with_ymd_and_hms(2026, 4, 15, 12, 0, 0).unwrap();
        let path =
            recording_dir_for_session("recordings", "00000000-0000-0000-0000-000000000001", anchor);
        assert_eq!(
            path,
            "recordings/2026/04/00000000-0000-0000-0000-000000000001/"
        );
    }

    /// Attack: a count no `i32` holds is shown as the largest, never negative.
    #[test]
    fn attack_a_count_of_events_out_of_range_is_not_negative() {
        let hash = "a".repeat(64);
        let meta = format!(
            r#"{{"blake3_hex":"{hash}","total_bytes":1,"total_events":3000000000,"duration_ms":1}}"#
        );
        let bundle = parse_meta(SessionKind::Mcp, &meta).unwrap();
        assert_eq!(bundle.event_count, Some(i32::MAX));
    }

    #[test]
    fn test_parse_meta_ssh_happy_path() {
        let json = r#"{
            "format": "asciicast-v2",
            "blake3_hex": "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
            "total_bytes": 91234,
            "total_events": 1847,
            "duration_secs": 14.567,
            "width": 132,
            "height": 43
        }"#;
        let bundle = parse_meta(SessionKind::Ssh, json).unwrap();
        assert_eq!(bundle.blake3_hex.len(), 64);
        assert_eq!(bundle.size_bytes, 91234);
        assert_eq!(bundle.duration_ms, 14567);
        assert_eq!(bundle.event_count, Some(1847));
        assert_eq!(bundle.format, "asciicast-v2");
        assert_eq!(bundle.width, 132);
        assert_eq!(bundle.height, 43);
        assert_eq!(bundle.segment_count, None);
        assert_eq!(bundle.codec, None);
    }

    #[test]
    fn test_parse_meta_ssh_rejects_uppercase_hash() {
        let json = r#"{
            "blake3_hex": "ABCDEF7890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
            "total_bytes": 1,
            "total_events": 1,
            "duration_secs": 1.0,
            "width": 80,
            "height": 24
        }"#;
        let r = parse_meta(SessionKind::Ssh, json);
        assert!(r.is_err(), "uppercase blake3_hex must be rejected");
    }

    #[test]
    fn test_parse_meta_ssh_rejects_invalid_json() {
        let r = parse_meta(SessionKind::Ssh, "{not json");
        assert!(r.is_err());
    }

    #[test]
    fn test_parse_meta_rdp_happy_path() {
        let json = r#"{
            "segments": [
                {
                    "index": 1,
                    "width": 1920,
                    "height": 1080,
                    "duration_ticks": 900000,
                    "init_size": 1024,
                    "file_size": 50000,
                    "blake3_hex": "11111111111111111111111111111111111111111111111111111111111111aa",
                    "codec_string": "avc1.42c01e"
                },
                {
                    "index": 2,
                    "width": 1920,
                    "height": 1080,
                    "duration_ticks": 900000,
                    "init_size": 1024,
                    "file_size": 60000,
                    "blake3_hex": "22222222222222222222222222222222222222222222222222222222222222bb",
                    "codec_string": "avc1.42c01e"
                }
            ]
        }"#;
        let bundle = parse_meta(SessionKind::Rdp, json).unwrap();
        assert_eq!(bundle.size_bytes, 110_000);
        assert_eq!(bundle.duration_ms, 20_000);
        assert_eq!(bundle.format, "fmp4-dash");
        assert_eq!(bundle.width, 1920);
        assert_eq!(bundle.height, 1080);
        assert_eq!(bundle.segment_count, Some(2));
        assert_eq!(bundle.codec.as_deref(), Some("avc1.42c01e"));
        assert_eq!(bundle.event_count, None);
        assert!(is_valid_blake3_hex(&bundle.blake3_hex));
    }

    #[test]
    fn test_parse_meta_rdp_rejects_empty_segments() {
        let r = parse_meta(SessionKind::Rdp, r#"{"segments":[]}"#);
        assert!(r.is_err());
    }

    #[test]
    fn test_parse_meta_rdp_rejects_segment_with_bad_hash() {
        let json = r#"{
            "segments": [{
                "index": 1, "width": 1, "height": 1, "duration_ticks": 1,
                "init_size": 1, "file_size": 1,
                "blake3_hex": "TOOSHORT",
                "codec_string": "avc1.42c01e"
            }]
        }"#;
        assert!(parse_meta(SessionKind::Rdp, json).is_err());
    }

    #[test]
    fn test_parse_meta_rdp_geometry_uses_last_segment() {
        let json = r#"{
            "segments": [
                {"index": 1, "width": 800, "height": 600, "duration_ticks": 90000,
                 "init_size": 100, "file_size": 1000,
                 "blake3_hex": "11111111111111111111111111111111111111111111111111111111111111aa",
                 "codec_string": "avc1.42c01e"},
                {"index": 2, "width": 1920, "height": 1080, "duration_ticks": 90000,
                 "init_size": 100, "file_size": 1000,
                 "blake3_hex": "22222222222222222222222222222222222222222222222222222222222222bb",
                 "codec_string": "avc1.640028"}
            ]
        }"#;
        let bundle = parse_meta(SessionKind::Rdp, json).unwrap();
        assert_eq!(bundle.width, 1920);
        assert_eq!(bundle.height, 1080);
        assert_eq!(bundle.codec.as_deref(), Some("avc1.42c01e"));
    }

    #[test]
    fn test_format_constants_match_check_constraint() {
        assert_eq!(FORMAT_ASCIICAST_V2, "asciicast-v2");
        assert_eq!(FORMAT_FMP4_DASH, "fmp4-dash");
        assert_eq!(FORMAT_FMP4_FLAT, "fmp4-flat");
        assert_eq!(FORMAT_PCAP_BUNDLE, "pcap-bundle");
    }

    fn fn_body(source: &str, signature: &str) -> String {
        let start = source
            .find(signature)
            .unwrap_or_else(|| panic!("signature `{signature}` not found in source"));
        let tail = &source[start..];
        let open = tail
            .find('{')
            .unwrap_or_else(|| panic!("no `{{` after signature `{signature}`"));
        let mut depth: i32 = 0;
        let mut end = tail.len();
        for (i, ch) in tail[open..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = open + i + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        tail[..end].to_string()
    }

    fn line_before(body: &str, from: usize, needle: &str) -> String {
        let idx = body[from..]
            .find(needle)
            .map(|i| from + i)
            .unwrap_or_else(|| panic!("`{needle}` not found from offset {from}"));
        let prefix = &body[..idx];
        let line_end = prefix
            .rfind('\n')
            .unwrap_or_else(|| panic!("no newline before `{needle}`"));
        let line_start = prefix[..line_end].rfind('\n').map(|i| i + 1).unwrap_or(0);
        prefix[line_start..line_end].trim().to_string()
    }

    #[test]
    fn tick_broadcasts_after_every_finalization_transition() {
        let src = include_str!("pipeline.rs");
        let body = fn_body(src, "async fn process_candidate(");
        let count = body.matches("self.notify_hydrated(").count();
        assert_eq!(
            count, 5,
            "tick() must notify on EXACTLY 5 transitions; found {count}"
        );
        let mut cursor = 0usize;
        let mut visited = 0usize;
        while let Some(found) = body[cursor..].find("self.notify_hydrated(") {
            let prev = line_before(&body, cursor, "self.notify_hydrated(");
            assert!(
                prev.starts_with("report.") && prev.contains("+= 1;"),
                "tick() notify call #{} must follow a success counter; found: `{prev}`",
                visited + 1
            );
            assert!(
                !prev.contains("errored"),
                "tick() must NOT notify in an error branch; found: `{prev}`"
            );
            cursor += found + "self.notify_hydrated(".len();
            visited += 1;
        }
        assert_eq!(visited, 5);
    }

    #[test]
    fn hydrate_session_id_delegates_to_shared_process_path() {
        let src = include_str!("pipeline.rs");
        let body = fn_body(src, "pub async fn hydrate_session_id(");
        assert!(
            body.contains("self.process_candidate("),
            "hydrate_session_id must delegate to process_candidate (shared notify paths)"
        );
    }
}

#[cfg(test)]
mod unsealed_tests {
    //! An MCP visit whose proxy left no seal.

    use super::super::deps::MetaOpen;
    use super::*;
    use std::sync::Mutex;

    /// `meta` of a `meta.json` that cannot be opened.
    const REFUSED: &str = "too many open files";
    /// `meta` of a `meta.json` past the most asked for.
    const HUGE: &str = "huge";

    /// What `meta.json` holds and what sealing the journal gives.
    struct Files {
        meta: Option<&'static str>,
        seal: Result<Option<IntegrityBundle>, String>,
        asked: Mutex<Vec<String>>,
        most: Mutex<Vec<u64>>,
    }

    #[async_trait::async_trait]
    impl MetaFd for Files {
        async fn read_meta(&self, _: &Uuid, _: &str, most: u64) -> Result<MetaFdOutcome, String> {
            self.most.lock().unwrap().push(most);
            Ok(match self.meta {
                Some(HUGE) => MetaFdOutcome::TooLarge,
                Some(REFUSED) => MetaFdOutcome::Refused(REFUSED.into()),
                Some(json) => MetaFdOutcome::Found(MetaOpen { json: json.into() }),
                None => MetaFdOutcome::Missing,
            })
        }
        async fn seal_journal(
            &self,
            _: &Uuid,
            meta_relative: &str,
        ) -> Result<Option<IntegrityBundle>, String> {
            self.asked.lock().unwrap().push(meta_relative.into());
            self.seal.clone()
        }
    }

    #[derive(Default)]
    struct Db {
        candidate: Mutex<Option<PendingCandidate>>,
        persisted: Mutex<Vec<IntegrityBundle>>,
        lost: Mutex<usize>,
        down: bool,
        /// Sealed by another pass since the list was read.
        sealed_since: bool,
    }

    #[async_trait::async_trait]
    impl HydratorDb for Db {
        async fn load_pending_candidates(
            &self,
            _: Option<Cursor>,
            _: i64,
        ) -> Result<Vec<PendingCandidate>, String> {
            Ok(self.candidate.lock().unwrap().iter().cloned().collect())
        }
        async fn load_pending_by_id(&self, _: i32) -> Result<Option<PendingCandidate>, String> {
            if self.sealed_since {
                return Ok(None);
            }
            Ok(self.candidate.lock().unwrap().clone())
        }
        async fn persist_bundle(&self, _: i32, bundle: &IntegrityBundle) -> Result<(), String> {
            if self.down {
                return Err("database down".into());
            }
            self.persisted.lock().unwrap().push(bundle.clone());
            *self.candidate.lock().unwrap() = None;
            Ok(())
        }
        async fn mark_finalized_corrupt(&self, _: i32) -> Result<(), String> {
            *self.lost.lock().unwrap() += 1;
            Ok(())
        }
        async fn mark_finalized_legacy_flat(&self, _: i32) -> Result<(), String> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct Told(Mutex<usize>);

    #[async_trait::async_trait]
    impl Notify for Told {
        async fn recording_hydrated(&self, _: &Uuid) {
            *self.0.lock().unwrap() += 1;
        }
    }

    fn sealed() -> IntegrityBundle {
        IntegrityBundle {
            blake3_hex: "ab".repeat(32),
            size_bytes: 10,
            duration_ms: 5,
            event_count: Some(2),
            format: FORMAT_MCP_JSONL.into(),
            width: 0,
            height: 0,
            segment_count: None,
            codec: None,
            incomplete: true,
            replay_blake3: None,
            manifest_blake3: None,
            files: Vec::new(),
        }
    }

    struct Seen {
        report: HydrationReport,
        persisted: Vec<IntegrityBundle>,
        lost: usize,
        told: usize,
        asked: Vec<String>,
        most: Vec<u64>,
    }

    async fn hydrate(
        kind: SessionKind,
        ended_secs_ago: i64,
        meta: Option<&'static str>,
        seal: Result<Option<IntegrityBundle>, String>,
        down: bool,
    ) -> Seen {
        let ended = Utc::now() - chrono::Duration::seconds(ended_secs_ago);
        let db = Db {
            down,
            ..Db::default()
        };
        *db.candidate.lock().unwrap() = Some(PendingCandidate {
            id: 1,
            uuid: Uuid::new_v4(),
            session_kind: kind,
            recording_path: "/rec/2026/12/visit/".into(),
            disconnected_at: Some(ended),
            created_at: ended,
        });
        let files = Files {
            meta,
            seal,
            asked: Mutex::default(),
            most: Mutex::default(),
        };
        let told = Arc::new(Told::default());
        let hydrator = RecordingHydrator::new(
            db,
            files,
            10,
            "/rec".into(),
            Duration::from_secs(300),
            Some(Arc::clone(&told)),
        );
        let report = hydrator.hydrate_session_id(1).await.unwrap();
        let persisted = hydrator.db.persisted.lock().unwrap().clone();
        let lost = *hydrator.db.lost.lock().unwrap();
        let asked = hydrator.meta_fd.asked.lock().unwrap().clone();
        let told = *told.0.lock().unwrap();
        let most = hydrator.meta_fd.most.lock().unwrap().clone();
        Seen {
            most,
            report,
            persisted,
            lost,
            told,
            asked,
        }
    }

    /// No `meta.json`, or an empty one: sealed once none can come.
    #[tokio::test]
    async fn an_unsealed_mcp_recording_is_sealed_past_the_grace() {
        for meta in [None, Some(""), Some(" \n")] {
            let seen = hydrate(SessionKind::Mcp, 301, meta, Ok(Some(sealed())), false).await;
            assert_eq!(seen.persisted, [sealed()], "{meta:?}");
            assert_eq!((seen.report.finalized, seen.lost, seen.told), (1, 0, 1));
            assert_eq!(seen.asked, ["2026/12/visit/meta.json"]);

            let seen = hydrate(SessionKind::Mcp, 60, meta, Ok(Some(sealed())), false).await;
            assert!(seen.asked.is_empty(), "the proxy may still seal it");
            assert_eq!((seen.report.skipped_missing_meta, seen.lost), (1, 0));
        }
    }

    /// Attack: a seal the audit or the database refuses is tried again, not
    /// given up; only a visit without a journal is lost.
    #[tokio::test]
    async fn attack_a_refused_seal_is_never_taken_for_a_lost_recording() {
        let refused = Err("audit: refused".to_string());
        for (seal, down) in [(refused, false), (Ok(Some(sealed())), true)] {
            let seen = hydrate(SessionKind::Mcp, 301, None, seal, down).await;
            assert_eq!((seen.report.errored, seen.lost, seen.told), (1, 0, 0));
            assert!(seen.persisted.is_empty());
        }
        let seen = hydrate(SessionKind::Mcp, 301, None, Ok(None), false).await;
        assert_eq!((seen.report.marked_finalized_lost, seen.lost), (1, 1));
    }

    /// Attack: a `meta.json` that could not be opened is not a missing one:
    /// the MCP recording is neither sealed again nor given up, however old.
    /// The other kinds are dealt with as before.
    #[tokio::test]
    async fn attack_a_refused_open_is_never_taken_for_a_missing_seal() {
        for ago in [60, 301, 1_000_000] {
            let seal = Ok(Some(sealed()));
            let seen = hydrate(SessionKind::Mcp, ago, Some(REFUSED), seal, false).await;
            assert_eq!((seen.report.errored, seen.lost, seen.told), (1, 0, 0));
            assert!(seen.asked.is_empty() && seen.persisted.is_empty());
        }
        for kind in [
            SessionKind::Ssh,
            SessionKind::Rdp,
            SessionKind::Iacs,
            SessionKind::Sftp,
            SessionKind::Mysql,
            SessionKind::Postgres,
        ] {
            let seen = hydrate(kind, 301, Some(REFUSED), Ok(None), false).await;
            assert_eq!((seen.report.errored, seen.lost), (1, 0), "{kind:?}");
        }
    }

    /// Attack: a proxy writes a `meta.json` without end. It is asked for
    /// bounded, refused as corrupt, and its row leaves the list of those
    /// looked at again. The other kinds are
    /// bounded too.
    #[tokio::test]
    async fn attack_a_huge_meta_json_leaves_the_pending_list() {
        let seal = Ok(Some(sealed()));
        let seen = hydrate(SessionKind::Mcp, 60, Some(HUGE), seal, false).await;
        let corrupt = seen.report.marked_finalized_corrupt;
        assert_eq!((corrupt, seen.lost, seen.told), (1, 1, 1));
        assert!(seen.asked.is_empty() && seen.persisted.is_empty());
        assert_eq!(seen.most, [MCP_META_MAX_BYTES]);
        for kind in [SessionKind::Ssh, SessionKind::Rdp, SessionKind::Iacs] {
            let seen = hydrate(kind, 60, Some(HUGE), Ok(None), false).await;
            assert_eq!(seen.report.marked_finalized_corrupt, 1, "{kind:?}");
            assert_eq!(seen.most, [META_MAX_BYTES]);
        }
    }

    /// Files whose sealing lasts until the test lets it end.
    struct SlowSeal {
        asked: Arc<tokio::sync::Notify>,
        go: Arc<tokio::sync::Notify>,
        seals: Arc<Mutex<usize>>,
    }

    #[async_trait::async_trait]
    impl MetaFd for SlowSeal {
        async fn read_meta(&self, _: &Uuid, _: &str, _: u64) -> Result<MetaFdOutcome, String> {
            Ok(MetaFdOutcome::Missing)
        }
        async fn seal_journal(&self, _: &Uuid, _: &str) -> Result<Option<IntegrityBundle>, String> {
            *self.seals.lock().unwrap() += 1;
            self.asked.notify_one();
            self.go.notified().await;
            Ok(Some(sealed()))
        }
    }

    /// Battle: two passes meet on one recording. One seals it, the other
    /// leaves it at once, and a later look finds it sealed.
    #[tokio::test]
    async fn battle_a_recording_is_sealed_by_one_task() {
        let ended = Utc::now() - chrono::Duration::seconds(301);
        let db = Db::default();
        *db.candidate.lock().unwrap() = Some(PendingCandidate {
            id: 1,
            uuid: Uuid::new_v4(),
            session_kind: SessionKind::Mcp,
            recording_path: "/rec/2026/12/visit/".into(),
            disconnected_at: Some(ended),
            created_at: ended,
        });
        let (asked, go) = (
            Arc::new(tokio::sync::Notify::new()),
            Arc::new(tokio::sync::Notify::new()),
        );
        let seals = Arc::new(Mutex::new(0));
        let hydrator = RecordingHydrator::new(
            db,
            SlowSeal {
                asked: Arc::clone(&asked),
                go: Arc::clone(&go),
                seals: Arc::clone(&seals),
            },
            10,
            "/rec".into(),
            Duration::from_secs(300),
            None::<Arc<Told>>,
        );
        let second = async {
            asked.notified().await;
            let late = tokio::time::timeout(Duration::from_secs(5), hydrator.hydrate_session_id(1))
                .await
                .expect("the second does not wait for the first");
            go.notify_one();
            late
        };
        let (first, late) = tokio::join!(hydrator.hydrate_session_id(1), second);
        assert_eq!(first.unwrap().finalized, 1);
        assert_eq!(late.unwrap().errored, 1, "tried again later");
        let _ = hydrator.hydrate_session_id(1).await;
        assert_eq!(*seals.lock().unwrap(), 1);
        assert_eq!(hydrator.db.persisted.lock().unwrap().len(), 1);
    }

    /// Battle: the daily pass reads its list, and another task seals one of
    /// the recordings before its turn. It is not sealed again: a recording
    /// has one audit line.
    #[tokio::test]
    async fn battle_a_recording_sealed_since_the_list_was_read_is_not_sealed_again() {
        let ended = Utc::now() - chrono::Duration::seconds(301);
        for sealed_since in [true, false] {
            let candidate = PendingCandidate {
                id: 1,
                uuid: Uuid::new_v4(),
                session_kind: SessionKind::Mcp,
                recording_path: "/rec/2026/12/visit/".into(),
                disconnected_at: Some(ended),
                created_at: ended,
            };
            let db = Db {
                candidate: Mutex::new(Some(candidate)),
                sealed_since,
                ..Db::default()
            };
            let files = Files {
                meta: None,
                seal: Ok(Some(sealed())),
                asked: Mutex::default(),
                most: Mutex::default(),
            };
            let hydrator = RecordingHydrator::new(
                db,
                files,
                10,
                "/rec".into(),
                Duration::from_secs(300),
                None::<Arc<Told>>,
            );
            hydrator.tick().await.unwrap();
            let once = usize::from(!sealed_since);
            assert_eq!(hydrator.meta_fd.asked.lock().unwrap().len(), once);
            assert_eq!(hydrator.db.persisted.lock().unwrap().len(), once);
            assert_eq!(*hydrator.db.lost.lock().unwrap(), 0, "nor said lost");
        }
    }

    /// The other kinds keep their own rule, and a written `meta.json` that
    /// does not read is still corrupt.
    #[tokio::test]
    async fn only_an_unsealed_mcp_recording_is_sealed_here() {
        let seen = hydrate(SessionKind::Ssh, 301, None, Ok(Some(sealed())), false).await;
        assert!(seen.asked.is_empty() && seen.persisted.is_empty());
        assert_eq!(seen.report.marked_finalized_lost, 1);
        for (kind, meta) in [(SessionKind::Ssh, ""), (SessionKind::Mcp, "{")] {
            let seen = hydrate(kind, 301, Some(meta), Ok(Some(sealed())), false).await;
            assert!(seen.asked.is_empty());
            assert_eq!(seen.report.marked_finalized_corrupt, 1);
        }
    }

    /// SECURITY: fifty recordings that cannot be finalized do not hide the one
    /// behind them: each pass begins where the last one stopped, and the next
    /// run begins again with the oldest.
    #[tokio::test]
    async fn attack_blocked_recordings_do_not_hide_the_others() {
        struct Rows(Vec<PendingCandidate>, Mutex<Vec<i32>>);
        #[async_trait::async_trait]
        impl HydratorDb for Rows {
            async fn load_pending_candidates(
                &self,
                after: Option<Cursor>,
                n: i64,
            ) -> Result<Vec<PendingCandidate>, String> {
                let next = |c: &&PendingCandidate| after.is_none_or(|a| (c.created_at, c.id) > a);
                Ok(self
                    .0
                    .iter()
                    .filter(next)
                    .take(n as usize)
                    .cloned()
                    .collect())
            }
            async fn load_pending_by_id(&self, _: i32) -> Result<Option<PendingCandidate>, String> {
                Ok(None)
            }
            async fn persist_bundle(&self, id: i32, _: &IntegrityBundle) -> Result<(), String> {
                self.1.lock().unwrap().push(id);
                // The last one alone can be written.
                if id == 120 {
                    Ok(())
                } else {
                    Err("refused".into())
                }
            }
            async fn mark_finalized_corrupt(&self, _: i32) -> Result<(), String> {
                Err("refused".into())
            }
            async fn mark_finalized_legacy_flat(&self, _: i32) -> Result<(), String> {
                Ok(())
            }
        }
        let created = Utc::now();
        let row = |id: i32| PendingCandidate {
            id,
            uuid: Uuid::new_v4(),
            session_kind: SessionKind::Ssh,
            recording_path: "/rec/2026/12/x/".into(),
            disconnected_at: Some(created),
            // Several rows of one instant are told apart by their id.
            created_at: created + chrono::Duration::seconds(i64::from(id / 10)),
        };
        const META: &str = r#"{"blake3_hex":"abababababababababababababababababababababababababababababababab","total_bytes":1,"total_events":1,"duration_secs":1.0,"width":80,"height":24}"#;
        let files = Files {
            meta: Some(META),
            seal: Ok(None),
            asked: Mutex::default(),
            most: Mutex::default(),
        };
        let rows = Rows((1..=120).map(row).collect(), Mutex::default());
        let grace = Duration::from_secs(300);
        let hydrator =
            RecordingHydrator::new(rows, files, 50, "/rec".into(), grace, None::<Arc<Told>>);
        let mut scanned = Vec::new();
        for _ in 0..5 {
            let report = hydrator.tick().await.unwrap();
            scanned.push((report.scanned, report.finalized));
        }
        assert_eq!(scanned, [(50, 0), (50, 0), (20, 1), (0, 0), (50, 0)]);
        let seen = hydrator.db.1.lock().unwrap();
        assert_eq!(seen[..120], (1..=120).collect::<Vec<_>>()[..]);
    }

    /// The files a `meta.json` describes, each with its digest.
    #[test]
    fn attack_a_capture_whose_parts_are_not_its_whole_is_rejected() {
        let (a, b) = ("aa".repeat(32), "bb".repeat(32));
        let channel = |index: u32, digest: &str| {
            serde_json::json!({"index": index, "target_host": "192.0.2.1", "target_port": 502,
                "file": format!("channels/{index:03}.pcap.gz"), "blake3_hex": digest,
                "file_size": 1, "packet_count": 1})
        };
        let whole = aggregate_rdp_blake3(&[
            serde_json::from_value::<IacsChannelMeta>(channel(2, &b)).unwrap(),
            serde_json::from_value::<IacsChannelMeta>(channel(1, &a)).unwrap(),
        ]);
        let capture = |digest: &str, channels: Vec<serde_json::Value>| {
            serde_json::json!({"format": FORMAT_PCAP_BUNDLE, "blake3_hex": digest,
                "total_bytes": 2, "total_packets": 2, "duration_ms": 1, "channels": channels})
            .to_string()
        };
        // In the order the channels were closed, which is not the one of names.
        let good = capture(&whole, vec![channel(2, &b), channel(1, &a)]);
        let (digest, files) = sealed_files(SessionKind::Iacs, &good).unwrap();
        assert_eq!(digest, whole);
        assert_eq!(
            files,
            [
                ("channels/002.pcap.gz".to_string(), Some(b.clone())),
                ("channels/001.pcap.gz".to_string(), Some(a.clone()))
            ]
        );
        // One digest changed, the whole left as it was.
        let forged = capture(&whole, vec![channel(2, &a), channel(1, &a)]);
        assert!(sealed_files(SessionKind::Iacs, &forged).is_err());
        let mut outside = channel(1, &a);
        outside["file"] = "../../other/001.pcap.gz".into();
        let one = serde_json::from_value::<IacsChannelMeta>(outside.clone()).unwrap();
        let outside = capture(&aggregate_rdp_blake3(&[one]), vec![outside]);
        assert!(sealed_files(SessionKind::Iacs, &outside).is_err());
        assert!(sealed_files(SessionKind::Mcp, "{}").is_err());
    }

    /// Many MCP recordings in a row leave the supervisor alone in between;
    /// the other kinds keep their pace.
    #[tokio::test(start_paused = true)]
    async fn battle_only_many_mcp_recordings_rest_between_bursts() {
        struct Slow;
        #[async_trait::async_trait]
        impl MetaFd for Slow {
            async fn read_meta(&self, _: &Uuid, _: &str, _: u64) -> Result<MetaFdOutcome, String> {
                std::thread::sleep(super::super::mcp_pace::BURST / 10);
                Ok(MetaFdOutcome::Missing)
            }
            async fn seal_journal(
                &self,
                _: &Uuid,
                _: &str,
            ) -> Result<Option<IntegrityBundle>, String> {
                Ok(None)
            }
        }
        struct Many(SessionKind);
        #[async_trait::async_trait]
        impl HydratorDb for Many {
            async fn load_pending_candidates(
                &self,
                _: Option<Cursor>,
                n: i64,
            ) -> Result<Vec<PendingCandidate>, String> {
                let one = |id| PendingCandidate {
                    id,
                    uuid: Uuid::new_v4(),
                    session_kind: self.0,
                    recording_path: "/rec/2026/12/visit/".into(),
                    disconnected_at: Some(Utc::now()),
                    created_at: Utc::now(),
                };
                Ok((0..n as i32).map(one).collect())
            }
            async fn load_pending_by_id(&self, _: i32) -> Result<Option<PendingCandidate>, String> {
                Ok(None)
            }
            async fn persist_bundle(&self, _: i32, _: &IntegrityBundle) -> Result<(), String> {
                Ok(())
            }
            async fn mark_finalized_corrupt(&self, _: i32) -> Result<(), String> {
                Ok(())
            }
            async fn mark_finalized_legacy_flat(&self, _: i32) -> Result<(), String> {
                Ok(())
            }
        }
        for (kind, rests) in [(SessionKind::Mcp, 1), (SessionKind::Ssh, 0)] {
            let grace = Duration::from_secs(300);
            let hydrator = RecordingHydrator::new(
                Many(kind),
                Slow,
                13,
                "/rec".into(),
                grace,
                None::<Arc<Told>>,
            );
            let t0 = tokio::time::Instant::now();
            assert_eq!(hydrator.tick().await.unwrap().skipped_missing_meta, 13);
            // The clock is paused: only a rest moves it.
            assert_eq!(
                t0.elapsed().as_secs() / super::super::mcp_pace::REST.as_secs(),
                rests
            );
        }
    }
}
