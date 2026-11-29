//! The SFTP journal: `session.sftp.jsonl`, format `sftp-jsonl-v1`.
//!
//! One JSON object per line. The first line is a header that names the
//! format; every other line is an SFTP request with its status, or a
//! line made by the proxy (marked `synthetic`). Timestamps are UTC.
//! File content is never written.
//!
//! The file is a descriptor leased by the supervisor: nothing here
//! opens a path. A BLAKE3 runs over the bytes written; vauban-audit
//! records it in `meta.json` when the connection ends.
//!
//! Durability: the buffer is flushed and synced once per second by the
//! caller ([`Recorder::tick`]) and at every `SSH_FXP_CLOSE` line. A
//! write or a sync that fails is not survivable: the journal is the
//! only trace of what was read or dropped, so the caller is told to
//! close the connection ([`Verdict::Close`]).

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use shared::messages::SftpCloseCause;
use shared::sftp_mandate::RECORDING_FORMAT;

use super::tracker::{ChannelTracker, Counters, Event, Line};

/// Where the journal is written.
pub trait Sink: Write + Send + 'static {
    /// Push what was written to stable storage.
    fn sync(&mut self) -> io::Result<()>;
}

impl Sink for File {
    fn sync(&mut self) -> io::Result<()> {
        self.sync_data()
    }
}

/// Integrity metadata of a sealed journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalStats {
    pub blake3_hex: String,
    pub total_bytes: u64,
    /// Lines, header included.
    pub total_events: u64,
    pub duration_ms: u64,
}

/// Relative directory of a session's recording, `YYYY/MM/<session>`.
pub fn recording_dir(session_id: &str, now: SystemTime) -> String {
    let secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let (year, month, _) = civil_from_days((secs / 86_400) as i64);
    format!("{year:04}/{month:02}/{session_id}")
}

/// Relative path of the journal of a session.
pub fn journal_relative_path(session_id: &str, now: SystemTime) -> String {
    format!(
        "{}/{}",
        recording_dir(session_id, now),
        shared::sftp_mandate::JOURNAL_FILE_NAME
    )
}

/// Relative path of the `meta.json` vauban-audit writes next to it.
pub fn meta_relative_path(session_id: &str, now: SystemTime) -> String {
    format!("{}/meta.json", recording_dir(session_id, now))
}

/// Days since 1970-01-01 to `(year, month, day)`, proleptic Gregorian.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// `2026-11-29T10:05:01.123456Z`.
pub fn rfc3339_micros(at: SystemTime) -> String {
    let since = at.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = since.as_secs();
    let (year, month, day) = civil_from_days((secs / 86_400) as i64);
    let rem = secs % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:06}Z",
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60,
        since.subsec_micros()
    )
}

/// Writer of one journal file.
pub struct Journal {
    sink: BufWriter<Box<dyn Sink>>,
    hasher: blake3::Hasher,
    total_bytes: u64,
    total_events: u64,
    started: Instant,
    /// Lines written since the last sync.
    dirty: bool,
}

impl Journal {
    /// Start a journal on a leased descriptor and write its header.
    pub fn start(sink: Box<dyn Sink>, session_id: &str, now: SystemTime) -> io::Result<Self> {
        let mut journal = Self {
            sink: BufWriter::new(sink),
            hasher: blake3::Hasher::new(),
            total_bytes: 0,
            total_events: 0,
            started: Instant::now(),
            dirty: false,
        };
        let header = format!(
            "{{\"format\":{},\"session_id\":{},\"started\":{}}}\n",
            json_string(RECORDING_FORMAT)?,
            json_string(session_id)?,
            json_string(&rfc3339_micros(now))?,
        );
        journal.write_raw(header.as_bytes())?;
        // The header reaches the disk before any request is relayed.
        journal.sync()?;
        Ok(journal)
    }

    fn write_raw(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.sink.write_all(bytes)?;
        self.hasher.update(bytes);
        self.total_bytes = self.total_bytes.saturating_add(bytes.len() as u64);
        self.total_events = self.total_events.saturating_add(1);
        self.dirty = true;
        Ok(())
    }

    /// Append one line. `channel` is absent for a line about the
    /// connection as a whole.
    pub fn append(
        &mut self,
        now: SystemTime,
        channel: Option<usize>,
        line: &Line,
    ) -> io::Result<()> {
        let mut text = String::with_capacity(160);
        text.push_str("{\"ts\":");
        text.push_str(&json_string(&rfc3339_micros(now))?);
        if let Some(channel) = channel {
            text.push_str(",\"ch\":");
            text.push_str(&channel.to_string());
        }
        for (key, value) in line.fields() {
            text.push(',');
            text.push_str(&json_string(key)?);
            text.push(':');
            text.push_str(&serde_json::to_string(value).map_err(io::Error::other)?);
        }
        text.push_str("}\n");
        self.write_raw(text.as_bytes())
    }

    /// Flush and sync, when something was written since the last time.
    pub fn sync(&mut self) -> io::Result<()> {
        if !self.dirty {
            return Ok(());
        }
        self.sink.flush()?;
        self.sink.get_mut().sync()?;
        self.dirty = false;
        Ok(())
    }

    /// What was written so far.
    pub fn stats(&self) -> JournalStats {
        JournalStats {
            blake3_hex: self.hasher.finalize().to_hex().to_string(),
            total_bytes: self.total_bytes,
            total_events: self.total_events,
            duration_ms: u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
        }
    }
}

fn json_string(text: &str) -> io::Result<String> {
    serde_json::to_string(text).map_err(io::Error::other)
}

/// What the relay must do after the recorder saw some bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Continue,
    /// Close the connection on both sides, for this cause.
    Close(SftpCloseCause),
}

/// What a finished connection reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecorderReport {
    pub stats: JournalStats,
    /// True when the journal stopped on a write failure: the hash covers
    /// what reached the writer, not a complete trace.
    pub partial: bool,
    pub counters: Counters,
}

/// Ties the decoders of a connection to its journal.
///
/// The relay calls it with a copy of the bytes it relays. The recorder
/// never sees a channel; it answers with a [`Verdict`].
pub struct Recorder {
    journal: Journal,
    channels: Vec<ChannelTracker>,
    /// First reason to close, once there is one. Sticky.
    verdict: Option<SftpCloseCause>,
    journal_failed: bool,
    finished: bool,
    last_sync: Instant,
}

/// The journal is synced at most this far apart while lines are written.
pub const SYNC_INTERVAL: Duration = Duration::from_secs(1);

impl Recorder {
    pub fn new(journal: Journal) -> Self {
        Self {
            journal,
            channels: Vec::new(),
            verdict: None,
            journal_failed: false,
            finished: false,
            last_sync: Instant::now(),
        }
    }

    /// Register a new `sftp` channel and return its index.
    pub fn open_channel(&mut self) -> usize {
        self.channels.push(ChannelTracker::new());
        self.channels.len() - 1
    }

    /// Bytes the client sent on channel `ch`.
    pub fn client_bytes(&mut self, ch: usize, data: &[u8]) -> Verdict {
        self.feed(ch, data, true)
    }

    /// Bytes the target sent on channel `ch`.
    pub fn target_bytes(&mut self, ch: usize, data: &[u8]) -> Verdict {
        self.feed(ch, data, false)
    }

    fn feed(&mut self, ch: usize, data: &[u8], from_client: bool) -> Verdict {
        if let Some(cause) = self.verdict {
            return Verdict::Close(cause);
        }
        // The journal is sealed: its hash was reported. A relay task
        // that still holds bytes must not add a line after the seal.
        if self.finished {
            return Verdict::Close(SftpCloseCause::Internal);
        }
        let mut events = Vec::new();
        let outcome = match self.channels.get_mut(ch) {
            Some(tracker) if from_client => tracker.on_client_bytes(data, &mut events),
            Some(tracker) => tracker.on_target_bytes(data, &mut events),
            None => {
                self.verdict = Some(SftpCloseCause::Internal);
                return Verdict::Close(SftpCloseCause::Internal);
            }
        };
        let now = SystemTime::now();
        let mut closed_a_handle = false;
        for event in &events {
            let line = match event {
                Event::Line(line) | Event::Bound(line) => line,
            };
            closed_a_handle |= line.str("packet") == Some("SSH_FXP_CLOSE");
            if self.write(now, Some(ch), line).is_err() {
                return self.fail_journal();
            }
        }
        if outcome.is_err() {
            // The line that says which bound is on disk before the close.
            if self.journal.sync().is_err() {
                return self.fail_journal();
            }
            self.verdict = Some(SftpCloseCause::BoundExceeded);
            return Verdict::Close(SftpCloseCause::BoundExceeded);
        }
        if closed_a_handle && self.sync_now().is_err() {
            return self.fail_journal();
        }
        Verdict::Continue
    }

    fn write(&mut self, now: SystemTime, ch: Option<usize>, line: &Line) -> io::Result<()> {
        if self.journal_failed {
            return Err(io::Error::other("journal already failed"));
        }
        self.journal.append(now, ch, line)
    }

    fn sync_now(&mut self) -> io::Result<()> {
        self.last_sync = Instant::now();
        self.journal.sync()
    }

    fn fail_journal(&mut self) -> Verdict {
        self.journal_failed = true;
        self.verdict = Some(SftpCloseCause::JournalLost);
        Verdict::Close(SftpCloseCause::JournalLost)
    }

    /// Called about once per second: sync what was written.
    pub fn tick(&mut self) -> Verdict {
        if let Some(cause) = self.verdict {
            return Verdict::Close(cause);
        }
        if self.last_sync.elapsed() >= SYNC_INTERVAL && self.sync_now().is_err() {
            return self.fail_journal();
        }
        Verdict::Continue
    }

    /// True once the journal could not be written.
    pub fn journal_failed(&self) -> bool {
        self.journal_failed
    }

    /// Totals over every channel.
    pub fn counters(&self) -> Counters {
        self.channels
            .iter()
            .fold(Counters::default(), |mut acc, t| {
                let c = t.counters();
                acc.requests = acc.requests.saturating_add(c.requests);
                acc.bytes_read = acc.bytes_read.saturating_add(c.bytes_read);
                acc.bytes_written = acc.bytes_written.saturating_add(c.bytes_written);
                acc
            })
    }

    /// End of the connection: the lines made for what was left open,
    /// one last line with the cause and the totals, then a sync.
    ///
    /// Idempotent: the second call returns the same report and writes
    /// nothing.
    pub fn finish(&mut self, cause: SftpCloseCause) -> RecorderReport {
        if !self.finished {
            self.finished = true;
            let now = SystemTime::now();
            let mut ok = !self.journal_failed;
            for ch in 0..self.channels.len() {
                let mut events = Vec::new();
                self.channels[ch].finish(cause.as_str(), &mut events);
                for event in &events {
                    let (Event::Line(line) | Event::Bound(line)) = event;
                    ok = ok && self.journal.append(now, Some(ch), line).is_ok();
                }
            }
            let counters = self.counters();
            let end = Line::new("VAUBAN_SESSION_END")
                .with("synthetic", true)
                .with("cause", cause.as_str())
                .with("requests", counters.requests)
                .with("bytes_read", counters.bytes_read)
                .with("bytes_written", counters.bytes_written);
            ok = ok && self.journal.append(now, None, &end).is_ok();
            ok = ok && self.journal.sync().is_ok();
            if !ok {
                self.journal_failed = true;
            }
        }
        RecorderReport {
            stats: self.journal.stats(),
            partial: self.journal_failed,
            counters: self.counters(),
        }
    }
}

#[cfg(test)]
#[path = "journal_tests.rs"]
mod tests;
