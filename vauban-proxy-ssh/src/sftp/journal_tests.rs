//! Tests of the journal file and of the recorder.

use super::*;
use crate::sftp::testkit as tk;
use crate::sftp::tracker::PACKET_BOUND;
use proptest::prelude::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// A sink in memory, shared with the test, that can be told to fail.
#[derive(Clone, Default)]
struct MemorySink {
    bytes: Arc<Mutex<Vec<u8>>>,
    syncs: Arc<AtomicUsize>,
    /// Writes fail once this many bytes are stored.
    fail_write_after: Arc<Mutex<Option<usize>>>,
    fail_sync: Arc<Mutex<bool>>,
}

impl MemorySink {
    fn text(&self) -> String {
        String::from_utf8(self.bytes.lock().unwrap().clone()).unwrap()
    }

    fn lines(&self) -> Vec<serde_json::Value> {
        self.text()
            .lines()
            .map(|l| {
                serde_json::from_str(l).unwrap_or_else(|e| panic!("line is not JSON: {e}: {l}"))
            })
            .collect()
    }

    fn syncs(&self) -> usize {
        self.syncs.load(Ordering::SeqCst)
    }

    fn fail_writes_now(&self) {
        let len = self.bytes.lock().unwrap().len();
        *self.fail_write_after.lock().unwrap() = Some(len);
    }

    fn fail_syncs(&self) {
        *self.fail_sync.lock().unwrap() = true;
    }
}

impl Write for MemorySink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut bytes = self.bytes.lock().unwrap();
        if let Some(limit) = *self.fail_write_after.lock().unwrap()
            && bytes.len() + buf.len() > limit
        {
            return Err(io::Error::other("no space left on device"));
        }
        bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Sink for MemorySink {
    fn sync(&mut self) -> io::Result<()> {
        if *self.fail_sync.lock().unwrap() {
            return Err(io::Error::other("sync failed"));
        }
        self.syncs.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

const SESSION: &str = "5b0f2a3c-1111-4222-8333-444455556666";

fn recorder() -> (Recorder, MemorySink) {
    let sink = MemorySink::default();
    let journal = Journal::start(Box::new(sink.clone()), SESSION, SystemTime::now()).unwrap();
    (Recorder::new(journal), sink)
}

fn at(secs: u64, micros: u32) -> SystemTime {
    UNIX_EPOCH + Duration::new(secs, micros * 1_000)
}

// ---------------------------------------------------------------------
// Time and paths
// ---------------------------------------------------------------------

#[test]
fn timestamp_is_rfc3339_utc_with_microseconds() {
    assert_eq!(rfc3339_micros(UNIX_EPOCH), "1970-01-01T00:00:00.000000Z");
    assert_eq!(
        rfc3339_micros(at(951_782_400, 0)),
        "2000-02-29T00:00:00.000000Z"
    );
    assert_eq!(
        rfc3339_micros(at(1_795_946_701, 123_456)),
        "2026-11-29T10:05:01.123456Z"
    );
    assert_eq!(
        rfc3339_micros(at(4_102_444_799, 999_999)),
        "2099-12-31T23:59:59.999999Z"
    );
}

#[test]
fn recording_paths_follow_the_shared_layout() {
    let now = at(1_795_946_701, 0);
    assert_eq!(recording_dir(SESSION, now), format!("2026/11/{SESSION}"));
    assert_eq!(
        journal_relative_path(SESSION, now),
        format!("2026/11/{SESSION}/session.sftp.jsonl")
    );
    assert_eq!(
        meta_relative_path(SESSION, now),
        format!("2026/11/{SESSION}/meta.json")
    );
}

proptest! {
    /// The date written is the date of the instant, for any instant of
    /// the next centuries.
    #[test]
    fn civil_date_round_trips(days in 0i64..150_000) {
        let (year, month, day) = civil_from_days(days);
        prop_assert!((1..=12).contains(&month));
        prop_assert!((1..=31).contains(&day));
        // Days from civil, the inverse algorithm.
        let y = if month <= 2 { year - 1 } else { year };
        let era = y.div_euclid(400);
        let yoe = y.rem_euclid(400);
        let mp = (i64::from(month) + 9) % 12;
        let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        prop_assert_eq!(era * 146_097 + doe - 719_468, days);
    }

    /// Timestamps sort like the instants they name.
    #[test]
    fn timestamps_are_ordered(a in 0u64..4_000_000_000, b in 0u64..4_000_000_000) {
        let (ta, tb) = (rfc3339_micros(at(a, 0)), rfc3339_micros(at(b, 0)));
        prop_assert_eq!(a.cmp(&b), ta.cmp(&tb));
        prop_assert_eq!(ta.len(), 27);
    }
}

// ---------------------------------------------------------------------
// Journal file
// ---------------------------------------------------------------------

#[test]
fn header_names_the_format_and_is_synced_before_any_request() {
    let sink = MemorySink::default();
    let _journal = Journal::start(Box::new(sink.clone()), SESSION, at(1_795_946_701, 0)).unwrap();
    let lines = sink.lines();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["format"], "sftp-jsonl-v1");
    assert_eq!(lines[0]["session_id"], SESSION);
    assert_eq!(lines[0]["started"], "2026-11-29T10:05:01.000000Z");
    assert_eq!(sink.syncs(), 1);
}

#[test]
fn a_line_starts_with_its_timestamp_and_channel() {
    let sink = MemorySink::default();
    let mut journal = Journal::start(Box::new(sink.clone()), SESSION, UNIX_EPOCH).unwrap();
    let line = Line::new("SSH_FXP_STAT")
        .with("id", 4u32)
        .with("path", "/etc/hosts");
    journal
        .append(at(1_795_946_701, 5), Some(2), &line)
        .unwrap();
    journal.sync().unwrap();
    let text = sink.text();
    let last = text.lines().last().unwrap();
    assert_eq!(
        last,
        r#"{"ts":"2026-11-29T10:05:01.000005Z","ch":2,"packet":"SSH_FXP_STAT","id":4,"path":"/etc/hosts"}"#
    );
}

#[test]
fn a_path_with_markup_or_control_characters_stays_one_json_line() {
    let sink = MemorySink::default();
    let mut journal = Journal::start(Box::new(sink.clone()), SESSION, UNIX_EPOCH).unwrap();
    let hostile = "/x\n{\"ts\":\"forged\"}\r\n<script>alert(1)</script>\u{0}\"";
    journal
        .append(
            UNIX_EPOCH,
            Some(0),
            &Line::new("SSH_FXP_STAT").with("path", hostile),
        )
        .unwrap();
    journal.sync().unwrap();
    let lines = sink.lines();
    assert_eq!(lines.len(), 2, "the path cannot forge a line");
    assert_eq!(lines[1]["path"], hostile);
}

#[test]
fn stats_hash_is_the_blake3_of_the_file() {
    let sink = MemorySink::default();
    let mut journal = Journal::start(Box::new(sink.clone()), SESSION, UNIX_EPOCH).unwrap();
    for n in 0..20u32 {
        journal
            .append(
                UNIX_EPOCH,
                Some(0),
                &Line::new("SSH_FXP_STAT").with("id", n),
            )
            .unwrap();
    }
    journal.sync().unwrap();
    let stats = journal.stats();
    let file = sink.bytes.lock().unwrap().clone();
    assert_eq!(stats.blake3_hex, blake3::hash(&file).to_hex().to_string());
    assert_eq!(stats.total_bytes, file.len() as u64);
    assert_eq!(stats.total_events, 21);
}

#[test]
fn forged_journal_fails_integrity_check() {
    let (mut rec, sink) = recorder();
    let ch = rec.open_channel();
    rec.client_bytes(ch, &tk::remove(1, b"/evidence"));
    rec.target_bytes(ch, &tk::status(1, 0));
    let report = rec.finish(SftpCloseCause::ClientClosed);
    let sealed = sink.bytes.lock().unwrap().clone();
    assert_eq!(
        report.stats.blake3_hex,
        blake3::hash(&sealed).to_hex().to_string()
    );

    // Someone rewrites the path of the removed file.
    let forged = String::from_utf8(sealed)
        .unwrap()
        .replace("/evidence", "/harmless");
    assert_ne!(
        blake3::hash(forged.as_bytes()).to_hex().to_string(),
        report.stats.blake3_hex
    );
    // Or drops the line.
    let dropped: String = sink
        .text()
        .lines()
        .filter(|l| !l.contains("SSH_FXP_REMOVE"))
        .map(|l| format!("{l}\n"))
        .collect();
    assert_ne!(
        blake3::hash(dropped.as_bytes()).to_hex().to_string(),
        report.stats.blake3_hex
    );
}

#[test]
fn journal_opens_no_path() {
    // The file is a descriptor leased by the supervisor.
    let src = include_str!("journal.rs");
    for forbidden in [
        "File::open",
        "File::create",
        "OpenOptions",
        "create_dir",
        "std::path",
    ] {
        assert!(!src.contains(forbidden), "`{forbidden}` in journal.rs");
    }
}

// ---------------------------------------------------------------------
// Recorder
// ---------------------------------------------------------------------

#[test]
fn a_session_is_journaled_line_by_line_in_order() {
    let (mut rec, sink) = recorder();
    let ch = rec.open_channel();
    assert_eq!(rec.client_bytes(ch, &tk::init(3)), Verdict::Continue);
    rec.target_bytes(ch, &tk::version(3));
    rec.client_bytes(ch, &tk::mkdir(1, b"/data", tk::mode_attrs(0o775)));
    rec.target_bytes(ch, &tk::status(1, 0));
    rec.client_bytes(ch, &tk::open(2, b"/data.txt", 0x1a, tk::mode_attrs(0o644)));
    rec.target_bytes(ch, &tk::handle(2, b"h"));
    rec.client_bytes(ch, &tk::write(3, b"h", 0, b"payload"));
    rec.target_bytes(ch, &tk::status(3, 0));
    rec.client_bytes(ch, &tk::close(4, b"h"));
    rec.target_bytes(ch, &tk::status(4, 0));
    rec.client_bytes(ch, &tk::remove(5, b"/report.dat"));
    rec.target_bytes(ch, &tk::status(5, 3));
    let report = rec.finish(SftpCloseCause::ClientClosed);

    let lines = sink.lines();
    let packets: Vec<&str> = lines[1..]
        .iter()
        .map(|l| l["packet"].as_str().unwrap())
        .collect();
    assert_eq!(
        packets,
        [
            "SSH_FXP_INIT",
            "SSH_FXP_MKDIR",
            "SSH_FXP_OPEN",
            "SSH_FXP_CLOSE",
            "SSH_FXP_REMOVE",
            "VAUBAN_SESSION_END",
        ]
    );
    assert_eq!(
        lines[4]["blake3_written"],
        blake3::hash(b"payload").to_hex().to_string()
    );
    assert_eq!(lines[5]["status"], "SSH_FX_PERMISSION_DENIED");
    let end = &lines[6];
    assert_eq!(end["synthetic"], true);
    assert_eq!(end["cause"], "client_closed");
    assert_eq!(end["requests"], 6);
    assert_eq!(end["bytes_written"], 7);
    assert!(
        end.get("ch").is_none(),
        "the end line is about the connection"
    );
    assert_eq!(report.counters.requests, 6);
    assert_eq!(report.counters.bytes_written, 7);
    assert!(!report.partial);
    assert_eq!(report.stats.total_events, 7);
    assert!(
        !sink.text().contains("payload"),
        "no file content in the journal"
    );
}

#[test]
fn every_line_has_a_timestamp() {
    let (mut rec, sink) = recorder();
    let ch = rec.open_channel();
    rec.client_bytes(ch, &tk::stat(1, b"/a"));
    rec.target_bytes(ch, &tk::status(1, 2));
    rec.finish(SftpCloseCause::Terminated);
    for line in &sink.lines()[1..] {
        let ts = line["ts"].as_str().expect("ts");
        assert_eq!(ts.len(), 27);
        assert!(ts.ends_with('Z'));
    }
}

#[test]
fn channels_are_told_apart() {
    let (mut rec, sink) = recorder();
    let a = rec.open_channel();
    let b = rec.open_channel();
    assert_eq!((a, b), (0, 1));
    // The same identifier on two channels is two requests.
    rec.client_bytes(a, &tk::stat(1, b"/on-a"));
    rec.client_bytes(b, &tk::stat(1, b"/on-b"));
    rec.target_bytes(b, &tk::status(1, 0));
    rec.target_bytes(a, &tk::status(1, 2));
    rec.finish(SftpCloseCause::ClientClosed);
    let lines = sink.lines();
    assert_eq!(lines[1]["ch"], 1);
    assert_eq!(lines[1]["path"], "/on-b");
    assert_eq!(lines[2]["ch"], 0);
    assert_eq!(lines[2]["path"], "/on-a");
}

#[test]
fn bytes_for_a_channel_never_opened_close_the_connection() {
    let (mut rec, _sink) = recorder();
    assert_eq!(
        rec.client_bytes(3, &tk::stat(1, b"/a")),
        Verdict::Close(SftpCloseCause::Internal)
    );
}

#[test]
fn a_close_line_is_synced_at_once() {
    let (mut rec, sink) = recorder();
    let ch = rec.open_channel();
    rec.client_bytes(ch, &tk::open(1, b"/f", 0x1a, tk::no_attrs()));
    rec.target_bytes(ch, &tk::handle(1, b"h"));
    rec.client_bytes(ch, &tk::write(2, b"h", 0, b"x"));
    rec.target_bytes(ch, &tk::status(2, 0));
    let before = sink.syncs();
    assert!(!sink.text().contains("SSH_FXP_OPEN"), "still buffered");
    rec.client_bytes(ch, &tk::close(3, b"h"));
    rec.target_bytes(ch, &tk::status(3, 0));
    assert_eq!(sink.syncs(), before + 1);
    assert!(sink.text().contains("SSH_FXP_CLOSE"));
}

#[test]
fn tick_syncs_once_the_interval_has_passed() {
    let (mut rec, sink) = recorder();
    let ch = rec.open_channel();
    rec.client_bytes(ch, &tk::stat(1, b"/a"));
    rec.target_bytes(ch, &tk::status(1, 0));
    let before = sink.syncs();
    assert_eq!(rec.tick(), Verdict::Continue);
    assert_eq!(sink.syncs(), before, "not yet a second");
    rec.last_sync = Instant::now() - SYNC_INTERVAL;
    assert_eq!(rec.tick(), Verdict::Continue);
    assert_eq!(sink.syncs(), before + 1);
    assert!(sink.text().contains("SSH_FXP_STAT"));
    // Nothing new: nothing to sync.
    rec.last_sync = Instant::now() - SYNC_INTERVAL;
    rec.tick();
    assert_eq!(sink.syncs(), before + 1);
}

#[test]
fn sync_interval_is_one_second() {
    assert_eq!(SYNC_INTERVAL, Duration::from_secs(1));
}

#[test]
fn a_bound_reached_closes_and_its_line_is_on_disk() {
    let (mut rec, sink) = recorder();
    let ch = rec.open_channel();
    let verdict = rec.client_bytes(ch, &(300_000u32).to_be_bytes());
    assert_eq!(verdict, Verdict::Close(SftpCloseCause::BoundExceeded));
    let lines = sink.lines();
    let bound = lines.last().unwrap();
    assert_eq!(bound["packet"], PACKET_BOUND);
    assert_eq!(bound["announced"], 300_000);
    assert_eq!(bound["limit"], 262_144);
    // Sticky: nothing is relayed after that.
    assert_eq!(
        rec.target_bytes(ch, &tk::status(1, 0)),
        Verdict::Close(SftpCloseCause::BoundExceeded)
    );
    assert_eq!(rec.tick(), Verdict::Close(SftpCloseCause::BoundExceeded));
}

#[test]
fn attack_unwritable_journal_stops_transfer() {
    let (mut rec, sink) = recorder();
    let ch = rec.open_channel();
    rec.client_bytes(ch, &tk::open(1, b"/f", 0x1a, tk::no_attrs()));
    rec.target_bytes(ch, &tk::handle(1, b"h"));
    // The disk fills up.
    sink.fail_writes_now();
    // Writes are buffered: the failure shows at the next sync at the
    // latest, here the close of the handle.
    rec.client_bytes(ch, &tk::write(2, b"h", 0, b"data"));
    rec.target_bytes(ch, &tk::status(2, 0));
    rec.client_bytes(ch, &tk::close(3, b"h"));
    let verdict = rec.target_bytes(ch, &tk::status(3, 0));
    assert_eq!(verdict, Verdict::Close(SftpCloseCause::JournalLost));
    assert!(rec.journal_failed());
    // Sticky, in every entry point.
    assert_eq!(
        rec.client_bytes(ch, &tk::stat(4, b"/a")),
        Verdict::Close(SftpCloseCause::JournalLost)
    );
    assert_eq!(rec.tick(), Verdict::Close(SftpCloseCause::JournalLost));
    let report = rec.finish(SftpCloseCause::JournalLost);
    assert!(report.partial, "a journal that failed is reported partial");
}

#[test]
fn failed_sync_closes_the_connection() {
    let (mut rec, sink) = recorder();
    let ch = rec.open_channel();
    rec.client_bytes(ch, &tk::stat(1, b"/a"));
    rec.target_bytes(ch, &tk::status(1, 0));
    sink.fail_syncs();
    rec.last_sync = Instant::now() - SYNC_INTERVAL;
    assert_eq!(rec.tick(), Verdict::Close(SftpCloseCause::JournalLost));
}

#[test]
fn journal_that_cannot_start_is_an_error() {
    let sink = MemorySink::default();
    sink.fail_writes_now();
    assert!(Journal::start(Box::new(sink.clone()), SESSION, UNIX_EPOCH).is_err());
    let sink = MemorySink::default();
    sink.fail_syncs();
    assert!(Journal::start(Box::new(sink), SESSION, UNIX_EPOCH).is_err());
}

#[test]
fn interrupted_transfer_leaves_its_volume() {
    let (mut rec, sink) = recorder();
    let ch = rec.open_channel();
    rec.client_bytes(ch, &tk::open(1, b"/exfil.tar", 0x01, tk::no_attrs()));
    rec.target_bytes(ch, &tk::handle(1, b"h"));
    rec.client_bytes(ch, &tk::read(2, b"h", 0, 8));
    rec.target_bytes(ch, &tk::data(2, b"12345678"));
    // The connection is cut here.
    rec.finish(SftpCloseCause::Deadline);
    let lines = sink.lines();
    let close = &lines[lines.len() - 2];
    assert_eq!(close["packet"], "SSH_FXP_CLOSE");
    assert_eq!(close["synthetic"], true);
    assert_eq!(close["cause"], "deadline");
    assert_eq!(close["bytes_read"], 8);
    assert_eq!(lines.last().unwrap()["cause"], "deadline");
}

#[test]
fn finish_is_idempotent() {
    let (mut rec, sink) = recorder();
    let ch = rec.open_channel();
    rec.client_bytes(ch, &tk::stat(1, b"/a"));
    let first = rec.finish(SftpCloseCause::Terminated);
    let size = sink.bytes.lock().unwrap().len();
    let second = rec.finish(SftpCloseCause::ClientClosed);
    assert_eq!(sink.bytes.lock().unwrap().len(), size);
    assert_eq!(first.stats.blake3_hex, second.stats.blake3_hex);
    assert_eq!(first.stats.total_events, second.stats.total_events);
}

#[test]
fn every_close_cause_can_end_a_journal() {
    for cause in SftpCloseCause::ALL {
        let (mut rec, sink) = recorder();
        rec.open_channel();
        rec.finish(cause);
        assert_eq!(sink.lines().last().unwrap()["cause"], cause.as_str());
    }
}

// ---------------------------------------------------------------------
// Battle
// ---------------------------------------------------------------------

#[test]
fn battle_requests_sent_ahead_and_answered_out_of_order_lose_no_line() {
    let (mut rec, sink) = recorder();
    let ch = rec.open_channel();
    let mut expected = 0usize;
    for round in 0..50u32 {
        let base = round * 100;
        for n in 0..90u32 {
            let path = format!("/dir/file-{}", base + n);
            assert_eq!(
                rec.client_bytes(ch, &tk::stat(base + n, path.as_bytes())),
                Verdict::Continue
            );
        }
        // Answered from the last to the first.
        for n in (0..90u32).rev() {
            assert_eq!(
                rec.target_bytes(ch, &tk::status(base + n, n % 4)),
                Verdict::Continue
            );
            expected += 1;
        }
    }
    let report = rec.finish(SftpCloseCause::ClientClosed);
    let lines = sink.lines();
    assert_eq!(lines.len(), expected + 2);
    let mut paths: Vec<String> = lines[1..=expected]
        .iter()
        .map(|l| l["path"].as_str().unwrap().to_string())
        .collect();
    paths.sort();
    paths.dedup();
    assert_eq!(paths.len(), expected, "one line per request, none twice");
    assert_eq!(report.counters.requests, expected as u64);
}

#[test]
fn battle_large_transfer_is_two_lines_and_the_right_hash() {
    let (mut rec, sink) = recorder();
    let ch = rec.open_channel();
    rec.client_bytes(ch, &tk::open(1, b"/big.bin", 0x1a, tk::no_attrs()));
    rec.target_bytes(ch, &tk::handle(1, b"h"));
    let block = vec![0xa5u8; 32 * 1024];
    let mut hasher = blake3::Hasher::new();
    // 64 MiB in 32 KiB blocks, sixteen writes in flight.
    let blocks = 2048u32;
    for window in 0..blocks / 16 {
        for n in 0..16u32 {
            let i = window * 16 + n;
            let verdict =
                rec.client_bytes(ch, &tk::write(10 + i, b"h", u64::from(i) * 32_768, &block));
            assert_eq!(verdict, Verdict::Continue);
            hasher.update(&block);
        }
        for n in 0..16u32 {
            rec.target_bytes(ch, &tk::status(10 + window * 16 + n, 0));
        }
        rec.tick();
    }
    rec.client_bytes(ch, &tk::close(9, b"h"));
    rec.target_bytes(ch, &tk::status(9, 0));
    let report = rec.finish(SftpCloseCause::ClientClosed);
    let lines = sink.lines();
    assert_eq!(lines.len(), 4, "header, open, close, end");
    assert_eq!(lines[2]["writes"], blocks);
    assert_eq!(lines[2]["bytes_written"], u64::from(blocks) * 32_768);
    assert_eq!(
        lines[2]["blake3_written"],
        hasher.finalize().to_hex().to_string()
    );
    assert_eq!(report.counters.bytes_written, u64::from(blocks) * 32_768);
    assert!(
        sink.bytes.lock().unwrap().len() < 2_000,
        "the journal does not grow with the file"
    );
}

proptest! {
    /// Whatever bytes arrive, the journal stays a sequence of JSON
    /// lines and its hash is the hash of the file.
    #[test]
    fn journal_is_always_well_formed(
        chunks in proptest::collection::vec(
            (any::<bool>(), proptest::collection::vec(any::<u8>(), 0..200)),
            0..24,
        ),
    ) {
        let (mut rec, sink) = recorder();
        let ch = rec.open_channel();
        for (from_client, chunk) in &chunks {
            let verdict = if *from_client {
                rec.client_bytes(ch, chunk)
            } else {
                rec.target_bytes(ch, chunk)
            };
            if verdict != Verdict::Continue {
                break;
            }
        }
        let report = rec.finish(SftpCloseCause::Internal);
        let file = sink.bytes.lock().unwrap().clone();
        prop_assert_eq!(report.stats.blake3_hex, blake3::hash(&file).to_hex().to_string());
        let text = String::from_utf8(file).unwrap();
        prop_assert!(text.ends_with('\n'));
        for line in text.lines() {
            prop_assert!(serde_json::from_str::<serde_json::Value>(line).is_ok());
        }
        prop_assert_eq!(text.lines().count() as u64, report.stats.total_events);
    }
}
