//! The journal of one SQL connection.
//!
//! One file per connection, `session.<engine>.jsonl`, one JSON object
//! per line: a header that names the connection, one line per
//! statement and per transaction outcome as the adapter reports them,
//! and a last line written by the proxy with how the connection
//! ended. What a line holds is decided by the adapter; this module
//! writes it, bounds it, hashes it and says when it can no longer be
//! written.
//!
//! - The file is a descriptor leased by the supervisor: this process
//!   opens nothing.
//! - BLAKE3 is computed over every byte as it is written; the seal
//!   vauban-audit writes carries it.
//! - A line is bounded, and so is the file. A statement too long for
//!   a line is the adapter's to shorten (it omits the text and says
//!   why). When the file is full the journal says so in a last line
//!   and stops: the connection it records must stop with it.
//! - A write or a sync that fails loses the journal. From then on
//!   nothing is written, [`Recorder::is_lost`] is true and the
//!   connection is ended: a SQL connection is not served without its
//!   journal.

use std::io::{BufWriter, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};
use shared::db_mandate::Engine;
use shared::messages::{DbChannelResolution, DbSessionEnd};

/// Largest line, terminator included.
pub const MAX_LINE_BYTES: usize = 16 * 1024;

/// Largest journal. Beyond it the journal stops, and its connection.
pub const MAX_JOURNAL_BYTES: u64 = 64 * 1024 * 1024;

/// The journal reaches the disk at least this often.
pub const SYNC_INTERVAL: Duration = Duration::from_secs(1);

/// Where a journal is written.
pub trait Sink: Write + Send + 'static {
    /// Push what was written to stable storage.
    fn sync(&mut self) -> std::io::Result<()>;
}

impl Sink for std::fs::File {
    fn sync(&mut self) -> std::io::Result<()> {
        self.sync_data()
    }
}

/// What the seal of a journal carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalStats {
    pub blake3_hex: String,
    pub total_bytes: u64,
    /// Lines, header and last line included.
    pub total_events: u64,
    pub duration_ms: u64,
    /// True when the journal could not be written to its end.
    pub partial: bool,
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

/// `2026-12-19T10:05:01.123456Z`.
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

/// Relative directory of the recording of a session,
/// `YYYY/MM/<session>`.
pub fn recording_dir(session_id: &str, now: SystemTime) -> String {
    let secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let (year, month, _) = civil_from_days((secs / 86_400) as i64);
    format!("{year:04}/{month:02}/{session_id}")
}

/// Relative path of the journal in its directory.
pub fn journal_relative_path(recording_dir: &str, engine: Engine) -> String {
    format!("{recording_dir}/{}", engine.journal_file_name())
}

/// Relative path of the `meta.json` vauban-audit writes next to it.
pub fn meta_relative_path(recording_dir: &str) -> String {
    format!("{recording_dir}/meta.json")
}

/// The first line: what the journal is the journal of.
pub fn header(engine: Engine, resolution: &DbChannelResolution, started: SystemTime) -> Value {
    let mut line = Map::new();
    line.insert("format".into(), json!(engine.recording_format()));
    line.insert("engine".into(), json!(engine.protocol()));
    line.insert("route".into(), json!(resolution.route_mode.as_str()));
    line.insert("session_id".into(), json!(resolution.session_id));
    line.insert("transport_id".into(), json!(resolution.transport_id));
    line.insert("mandate_id".into(), json!(resolution.mandate_uuid));
    line.insert("user_id".into(), json!(resolution.user_uuid));
    line.insert("asset_id".into(), json!(resolution.asset_uuid));
    line.insert("role".into(), json!(resolution.sql_role));
    // Absent means "not known": the asset names no database.
    if let Some(database) = resolution.sql_database.as_deref() {
        line.insert("database".into(), json!(database));
    }
    line.insert("started".into(), json!(rfc3339_micros(started)));
    Value::Object(line)
}

struct Journal {
    writer: BufWriter<Box<dyn Sink>>,
    hasher: blake3::Hasher,
    total_bytes: u64,
    total_events: u64,
    started: Instant,
    last_sync: Instant,
    dirty: bool,
    /// The file is full: its last ordinary line was written.
    full: bool,
    /// The last line was written.
    finished: bool,
}

impl Journal {
    fn write_line(&mut self, line: &Value) -> std::io::Result<()> {
        let mut bytes = serde_json::to_vec(line)?;
        bytes.push(b'\n');
        if bytes.len() > MAX_LINE_BYTES {
            // The caller bounds what it puts in a line; a line that is
            // still too long is replaced, never cut.
            bytes = serde_json::to_vec(&json!({
                "synthetic": true,
                "bound": "line_size",
                "ts": rfc3339_micros(SystemTime::now()),
            }))?;
            bytes.push(b'\n');
        }
        self.writer.write_all(&bytes)?;
        self.hasher.update(&bytes);
        self.total_bytes += bytes.len() as u64;
        self.total_events += 1;
        self.dirty = true;
        Ok(())
    }

    fn sync(&mut self) -> std::io::Result<()> {
        if self.dirty {
            self.writer.flush()?;
            self.writer.get_mut().sync()?;
            self.dirty = false;
        }
        self.last_sync = Instant::now();
        Ok(())
    }
}

/// The journal of one connection, shared by the adapter that reports
/// and the listener that ends it.
#[derive(Clone)]
pub struct Recorder {
    journal: Arc<Mutex<Journal>>,
    lost: Arc<AtomicBool>,
    stop: Arc<tokio::sync::Notify>,
}

impl Recorder {
    /// Start a journal on `sink` with its header, written and synced
    /// before anything else happens on the connection.
    pub fn start(sink: Box<dyn Sink>, header: &Value) -> std::io::Result<Self> {
        let now = Instant::now();
        let mut journal = Journal {
            writer: BufWriter::new(sink),
            hasher: blake3::Hasher::new(),
            total_bytes: 0,
            total_events: 0,
            started: now,
            last_sync: now,
            dirty: false,
            full: false,
            finished: false,
        };
        journal.write_line(header)?;
        journal.sync()?;
        Ok(Self {
            journal: Arc::new(Mutex::new(journal)),
            lost: Arc::new(AtomicBool::new(false)),
            stop: Arc::new(tokio::sync::Notify::new()),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Journal> {
        self.journal.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn lose(&self) {
        self.lost.store(true, Ordering::SeqCst);
        self.stop.notify_waiters();
    }

    /// True once the journal could not be written, or is full. The
    /// connection must end.
    pub fn is_lost(&self) -> bool {
        self.lost.load(Ordering::SeqCst)
    }

    /// Resolves when the journal can no longer record: the listener
    /// ends the connection.
    pub async fn lost(&self) {
        loop {
            let notified = self.stop.notified();
            if self.is_lost() {
                return;
            }
            notified.await;
        }
    }

    /// Write one line. After a loss, or after the end, nothing is
    /// written.
    pub fn append(&self, line: &Value) {
        if self.is_lost() {
            return;
        }
        let mut journal = self.lock();
        if journal.finished || journal.full {
            return;
        }
        let mut outcome = journal.write_line(line);
        if outcome.is_ok() && journal.total_bytes >= MAX_JOURNAL_BYTES {
            journal.full = true;
            outcome = journal.write_line(&json!({
                "synthetic": true,
                "bound": "journal_size",
                "ts": rfc3339_micros(SystemTime::now()),
            }));
        }
        if outcome.is_ok() && journal.last_sync.elapsed() >= SYNC_INTERVAL {
            outcome = journal.sync();
        }
        let full = journal.full;
        drop(journal);
        if outcome.is_err() || full {
            self.lose();
        }
    }

    /// Push what was written to the disk. Called at least once per
    /// [`SYNC_INTERVAL`] while the connection lives.
    pub fn sync(&self) {
        if self.is_lost() {
            return;
        }
        let outcome = self.lock().sync();
        if outcome.is_err() {
            self.lose();
        }
    }

    /// Write the last line and return the seal. Idempotent: the first
    /// call ends the journal, the next ones return the same seal.
    pub fn finish(
        &self,
        end: DbSessionEnd,
        bytes_to_engine: u64,
        bytes_to_client: u64,
    ) -> JournalStats {
        let mut journal = self.lock();
        let was_full = journal.full;
        let mut failed = self.lost.load(Ordering::SeqCst) && !was_full;
        if !journal.finished {
            journal.finished = true;
            if !failed {
                let line = json!({
                    "synthetic": true,
                    "kind": "end",
                    "ts": rfc3339_micros(SystemTime::now()),
                    "cause": end.as_str(),
                    "bytes_to_engine": bytes_to_engine,
                    "bytes_to_client": bytes_to_client,
                });
                if journal
                    .write_line(&line)
                    .and_then(|()| journal.sync())
                    .is_err()
                {
                    failed = true;
                }
            }
        }
        if failed {
            self.lost.store(true, Ordering::SeqCst);
        }
        JournalStats {
            blake3_hex: journal.hasher.finalize().to_hex().to_string(),
            total_bytes: journal.total_bytes,
            total_events: journal.total_events,
            duration_ms: u64::try_from(journal.started.elapsed().as_millis()).unwrap_or(u64::MAX),
            partial: failed,
        }
    }
}

/// Sinks for the tests of this crate and of its adapters.
pub mod testing {
    use super::Sink;
    use std::sync::{Arc, Mutex};

    /// A sink in memory, readable from outside, that can be made to
    /// fail.
    #[derive(Clone, Default)]
    pub struct MemorySink {
        pub bytes: Arc<Mutex<Vec<u8>>>,
        pub fail_writes: Arc<std::sync::atomic::AtomicBool>,
        pub syncs: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl MemorySink {
        pub fn text(&self) -> String {
            String::from_utf8_lossy(&self.bytes.lock().unwrap_or_else(|e| e.into_inner()))
                .to_string()
        }

        pub fn lines(&self) -> Vec<serde_json::Value> {
            self.text()
                .lines()
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect()
        }
    }

    impl std::io::Write for MemorySink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.fail_writes.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(std::io::Error::other("disk gone"));
            }
            self.bytes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Sink for MemorySink {
        fn sync(&mut self) -> std::io::Result<()> {
            if self.fail_writes.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(std::io::Error::other("disk gone"));
            }
            self.syncs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::testing::MemorySink;
    use super::*;
    use shared::messages::DbRouteMode;

    fn resolution() -> DbChannelResolution {
        DbChannelResolution {
            mandate_uuid: "m-1".into(),
            transport_id: "t-1".into(),
            session_id: "s-1".into(),
            user_uuid: "u-1".into(),
            asset_uuid: "a-1".into(),
            protocol: "postgres".into(),
            route_mode: DbRouteMode::SshLoopback,
            route_revision: 1,
            broker_host: "gw.contoso.com".into(),
            broker_port: 22,
            sql_host: "127.0.0.1".into(),
            sql_port: 5432,
            tls_server_name: None,
            tls_ca_pem: None,
            tls_cert_pin: None,
            sql_role: "app_ro".into(),
            sql_database: Some("appdb".into()),
            sql_password_ciphertext: Some("v1:never-written".into()),
            gateway: None,
            session_token: vec![7; 16],
            session_deadline: None,
        }
    }

    fn started() -> (Recorder, MemorySink) {
        let sink = MemorySink::default();
        let head = header(Engine::Postgres, &resolution(), SystemTime::now());
        let recorder = Recorder::start(Box::new(sink.clone()), &head).unwrap();
        (recorder, sink)
    }

    /// The adapter that reports and the listener that ends a
    /// connection write the same journal from different tasks. Under
    /// contention no line is cut or lost, each is whole on its own
    /// row, and the seal is the hash of what the file holds.
    #[test]
    fn battle_concurrent_appends_never_cut_a_line_and_the_seal_holds() {
        const WRITERS: usize = 8;
        const LINES: usize = 250;
        let (recorder, sink) = started();
        let barrier = Arc::new(std::sync::Barrier::new(WRITERS));
        let writers: Vec<_> = (0..WRITERS)
            .map(|writer| {
                let (recorder, barrier) = (recorder.clone(), Arc::clone(&barrier));
                std::thread::spawn(move || {
                    barrier.wait();
                    for n in 0..LINES {
                        recorder.append(&json!({
                            "writer": writer,
                            "n": n,
                            "sql": "SELECT ? FROM t WHERE c = ?".repeat(1 + n % 7),
                        }));
                        if n % 40 == 0 {
                            recorder.sync();
                        }
                    }
                })
            })
            .collect();
        for writer in writers {
            writer.join().unwrap();
        }
        let stats = recorder.finish(DbSessionEnd::ClientClosed, 1, 2);
        assert!(!stats.partial && !recorder.is_lost());

        // Every row parses on its own: `lines` fails on a cut one.
        let lines = sink.lines();
        assert_eq!(lines.len(), 1 + WRITERS * LINES + 1);
        assert_eq!(stats.total_events as usize, lines.len());
        let mut seen = std::collections::HashSet::new();
        let mut last = [None::<u64>; WRITERS];
        for line in &lines[1..lines.len() - 1] {
            let writer = line["writer"].as_u64().unwrap() as usize;
            let n = line["n"].as_u64().unwrap();
            assert!(seen.insert((writer, n)), "a line was written twice");
            // The lines of one writer keep their order.
            assert!(last[writer].is_none_or(|previous| previous < n));
            last[writer] = Some(n);
        }
        assert_eq!(seen.len(), WRITERS * LINES);
        assert_eq!(lines.last().unwrap()["kind"], "end");
        let bytes = sink.bytes.lock().unwrap().clone();
        assert_eq!(stats.blake3_hex, blake3::hash(&bytes).to_hex().to_string());
        assert_eq!(stats.total_bytes, bytes.len() as u64);
    }

    #[test]
    fn times_and_paths_have_the_layout_every_recorder_uses() {
        let at = UNIX_EPOCH + Duration::new(1_797_674_701, 123_456_000);
        assert_eq!(rfc3339_micros(at), "2026-12-19T10:05:01.123456Z");
        let dir = recording_dir("s-1", at);
        assert_eq!(dir, "2026/12/s-1");
        assert_eq!(
            journal_relative_path(&dir, Engine::Postgres),
            "2026/12/s-1/session.postgres.jsonl"
        );
        assert_eq!(
            journal_relative_path(&dir, Engine::Mysql),
            "2026/12/s-1/session.mysql.jsonl"
        );
        assert_eq!(meta_relative_path(&dir), "2026/12/s-1/meta.json");
        assert_eq!(rfc3339_micros(UNIX_EPOCH), "1970-01-01T00:00:00.000000Z");
        // A leap day.
        let leap = UNIX_EPOCH + Duration::from_secs(1_709_164_800);
        assert!(rfc3339_micros(leap).starts_with("2024-02-29T"));
    }

    /// The header names the connection and holds no credential, no
    /// token and no address of the route.
    #[test]
    fn the_header_names_the_connection_and_no_secret() {
        let (_recorder, sink) = started();
        let lines = sink.lines();
        assert_eq!(lines.len(), 1);
        let head = &lines[0];
        for (field, expected) in [
            ("format", "postgres-jsonl-v1"),
            ("engine", "postgres"),
            ("route", "ssh_loopback"),
            ("session_id", "s-1"),
            ("transport_id", "t-1"),
            ("mandate_id", "m-1"),
            ("user_id", "u-1"),
            ("asset_id", "a-1"),
            ("role", "app_ro"),
            ("database", "appdb"),
        ] {
            assert_eq!(head[field], expected, "{field}");
        }
        let text = sink.text();
        for absent in [
            "never-written",
            "gw.contoso.com",
            "session_token",
            "127.0.0.1",
        ] {
            assert!(!text.contains(absent), "{absent}");
        }
        assert_eq!(sink.syncs.load(Ordering::SeqCst), 1, "synced at once");

        // An asset without a database: the field is absent, not empty.
        let mut no_db = resolution();
        no_db.sql_database = None;
        let head = header(Engine::Postgres, &no_db, SystemTime::now());
        assert!(head.get("database").is_none());
    }

    /// The seal is the BLAKE3 of the file as written, with its size
    /// and its line count; the last line says how it ended.
    #[test]
    fn the_seal_is_the_hash_of_what_was_written() {
        let (recorder, sink) = started();
        recorder.append(&json!({"seq": 1, "kind": "query", "status": "ok"}));
        recorder.append(&json!({"seq": 2, "kind": "query", "status": "error", "code": "22012"}));
        let stats = recorder.finish(DbSessionEnd::ClientClosed, 120, 4096);
        assert!(!stats.partial);
        let bytes = sink.bytes.lock().unwrap().clone();
        assert_eq!(stats.blake3_hex, blake3::hash(&bytes).to_hex().to_string());
        assert_eq!(stats.total_bytes, bytes.len() as u64);
        assert_eq!(stats.total_events, 4);
        let lines = sink.lines();
        let last = lines.last().unwrap();
        assert_eq!(last["synthetic"], true);
        assert_eq!(last["kind"], "end");
        assert_eq!(last["cause"], "client_closed");
        assert_eq!(last["bytes_to_engine"], 120);
        assert_eq!(last["bytes_to_client"], 4096);

        // Finished: nothing more is written, and the seal is the same.
        recorder.append(&json!({"seq": 3}));
        assert_eq!(
            recorder.finish(DbSessionEnd::Internal, 0, 0).blake3_hex,
            stats.blake3_hex
        );
        assert_eq!(sink.lines().len(), 4);
    }

    /// A write that fails loses the journal: the recorder says so,
    /// writes nothing more, and the seal is marked partial.
    #[tokio::test]
    async fn attack_journal_that_cannot_be_written_is_lost_and_says_so() {
        let (recorder, sink) = started();
        recorder.append(&json!({"seq": 1}));
        assert!(!recorder.is_lost());
        sink.fail_writes.store(true, Ordering::SeqCst);
        // Larger than the buffer, so that the write reaches the sink.
        recorder.append(&json!({"seq": 2, "sql": "x".repeat(MAX_LINE_BYTES / 2)}));
        recorder.sync();
        assert!(recorder.is_lost());
        // The waiter is released.
        tokio::time::timeout(Duration::from_secs(1), recorder.lost())
            .await
            .expect("the loss is signalled");
        sink.fail_writes.store(false, Ordering::SeqCst);
        recorder.append(&json!({"seq": 3}));
        let stats = recorder.finish(DbSessionEnd::JournalLost, 0, 0);
        assert!(stats.partial);
        assert!(!sink.text().contains("\"seq\":3"));
        assert!(!sink.text().contains("\"kind\":\"end\""));
    }

    /// A line is never cut: one that is too long is replaced by a line
    /// that says so.
    #[test]
    fn attack_line_beyond_the_bound_is_replaced_not_cut() {
        let (recorder, sink) = started();
        recorder.append(&json!({"seq": 1, "sql": "S3CR3T".repeat(MAX_LINE_BYTES)}));
        let lines = sink_after_sync(&recorder, &sink);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1]["synthetic"], true);
        assert_eq!(lines[1]["bound"], "line_size");
        assert!(!sink.text().contains("S3CR3T"));
        assert!(sink.text().lines().all(|l| l.len() < MAX_LINE_BYTES));
    }

    fn sink_after_sync(recorder: &Recorder, sink: &MemorySink) -> Vec<Value> {
        recorder.sync();
        sink.lines()
    }

    /// A full journal says so, stops, and has its connection stopped;
    /// its seal is whole.
    #[test]
    fn a_full_journal_stops_and_stops_its_connection() {
        let (recorder, sink) = started();
        let filler = "x".repeat(MAX_LINE_BYTES - 200);
        let mut written = 0u64;
        while !recorder.is_lost() {
            recorder.append(&json!({"seq": written, "sql": filler}));
            written += 1;
            assert!(written < 10_000, "the bound must be reached");
        }
        let stats = recorder.finish(DbSessionEnd::JournalLost, 0, 0);
        assert!(!stats.partial, "what was written is whole");
        assert!(stats.total_bytes >= MAX_JOURNAL_BYTES);
        assert!(stats.total_bytes < MAX_JOURNAL_BYTES + 2 * MAX_LINE_BYTES as u64);
        // The line that says the bound was reached, then how the
        // connection ended.
        let text = sink.text();
        let tail: Vec<&str> = text.lines().rev().take(2).collect();
        assert!(
            tail[1].contains("\"bound\":\"journal_size\""),
            "{}",
            tail[1]
        );
        assert!(
            tail[0].contains("\"cause\":\"journal_lost\""),
            "{}",
            tail[0]
        );
        let bytes = sink.bytes.lock().unwrap().clone();
        assert_eq!(stats.blake3_hex, blake3::hash(&bytes).to_hex().to_string());
    }
}
