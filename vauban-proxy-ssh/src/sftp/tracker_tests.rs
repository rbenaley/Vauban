//! Tests of the request tracker: which line each exchange produces.

use super::*;
use crate::sftp::testkit as tk;
use proptest::prelude::*;

const OK: u32 = 0;
const EOF: u32 = 1;
const DENIED: u32 = 3;

/// A tracker and the events it produced so far.
#[derive(Default)]
struct Bench {
    tracker: ChannelTracker,
    events: Vec<Event>,
}

impl Bench {
    fn client(&mut self, raw: Vec<u8>) -> &mut Self {
        self.tracker
            .on_client_bytes(&raw, &mut self.events)
            .expect("no bound reached");
        self
    }

    fn target(&mut self, raw: Vec<u8>) -> &mut Self {
        self.tracker
            .on_target_bytes(&raw, &mut self.events)
            .expect("no bound reached");
        self
    }

    fn lines(&self) -> Vec<&Line> {
        self.events
            .iter()
            .map(|e| match e {
                Event::Line(l) | Event::Bound(l) => l,
            })
            .collect()
    }

    fn last(&self) -> &Line {
        self.lines().last().copied().expect("a line")
    }

    /// Open a file and return with the handle registered.
    fn open_file(&mut self, id: u32, path: &[u8], pflags: u32, handle: &[u8]) -> &mut Self {
        self.client(tk::open(id, path, pflags, tk::no_attrs()))
            .target(tk::handle(id, handle))
    }
}

fn blake3_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

// ---------------------------------------------------------------------
// One line per request, written at the answer
// ---------------------------------------------------------------------

#[test]
fn a_request_has_no_line_before_its_answer() {
    let mut b = Bench::default();
    b.client(tk::stat(1, b"/etc/hosts"));
    assert!(b.events.is_empty());
    assert_eq!(b.tracker.pending_requests(), 1);
    b.target(tk::attrs(1, tk::no_attrs()));
    assert_eq!(b.lines().len(), 1);
    assert_eq!(b.tracker.pending_requests(), 0);
}

#[test]
fn init_line_carries_both_versions() {
    let mut b = Bench::default();
    b.client(tk::init(3)).target(tk::version(3));
    let line = b.last();
    assert_eq!(line.str("packet"), Some("SSH_FXP_INIT"));
    assert_eq!(line.get("version"), Some(&Value::from(3u32)));
    assert_eq!(line.get("server_version"), Some(&Value::from(3u32)));
    assert_eq!(line.str("status"), Some("SSH_FX_OK"));
}

#[test]
fn open_line_has_path_flags_and_mode_when_present() {
    let mut b = Bench::default();
    b.client(tk::open(7, b"/data.txt", 0x1a, tk::mode_attrs(0o644)))
        .target(tk::handle(7, b"h1"));
    let line = b.last();
    assert_eq!(line.str("packet"), Some("SSH_FXP_OPEN"));
    assert_eq!(line.str("path"), Some("/data.txt"));
    assert_eq!(
        line.get("pflags"),
        Some(&serde_json::json!([
            "SSH_FXF_WRITE",
            "SSH_FXF_CREAT",
            "SSH_FXF_TRUNC"
        ]))
    );
    assert_eq!(
        line.get("attrs"),
        Some(&serde_json::json!({"permissions": "0644"}))
    );
    assert_eq!(line.str("status"), Some("SSH_FX_OK"));
    assert_eq!(b.tracker.open_handles(), 1);
}

#[test]
fn open_line_has_no_attrs_when_the_client_sent_none() {
    let mut b = Bench::default();
    b.open_file(1, b"/f", 0x01, b"h");
    assert_eq!(b.last().get("attrs"), None);
}

#[test]
fn refused_open_is_a_line_with_its_status_and_no_handle() {
    let mut b = Bench::default();
    b.client(tk::open(1, b"/root/secret", 0x01, tk::no_attrs()))
        .target(tk::status(1, DENIED));
    assert_eq!(b.last().str("status"), Some("SSH_FX_PERMISSION_DENIED"));
    assert_eq!(b.last().str("path"), Some("/root/secret"));
    assert_eq!(b.tracker.open_handles(), 0);
}

#[test]
fn each_path_request_has_its_packet_name_and_path() {
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (tk::lstat(1, b"/p"), "SSH_FXP_LSTAT"),
        (tk::stat(1, b"/p"), "SSH_FXP_STAT"),
        (tk::remove(1, b"/p"), "SSH_FXP_REMOVE"),
        (tk::rmdir(1, b"/p"), "SSH_FXP_RMDIR"),
        (tk::realpath(1, b"/p"), "SSH_FXP_REALPATH"),
        (tk::readlink(1, b"/p"), "SSH_FXP_READLINK"),
        (tk::opendir(1, b"/p"), "SSH_FXP_OPENDIR"),
        (tk::mkdir(1, b"/p", tk::no_attrs()), "SSH_FXP_MKDIR"),
        (tk::setstat(1, b"/p", tk::no_attrs()), "SSH_FXP_SETSTAT"),
    ];
    for (raw, name) in cases {
        let mut b = Bench::default();
        b.client(raw).target(tk::status(1, OK));
        assert_eq!(b.last().str("packet"), Some(name));
        assert_eq!(b.last().str("path"), Some("/p"), "{name}");
        assert_eq!(b.last().str("status"), Some("SSH_FX_OK"), "{name}");
    }
}

#[test]
fn mkdir_reports_the_mode_and_setstat_every_attribute() {
    let mut b = Bench::default();
    b.client(tk::mkdir(1, b"/data", tk::mode_attrs(0o775)))
        .target(tk::status(1, OK));
    assert_eq!(
        b.last().get("attrs"),
        Some(&serde_json::json!({"permissions": "0775"}))
    );

    b.client(tk::setstat(
        2,
        b"/f",
        tk::full_attrs(10, 1000, 100, 0o640, 5, 6),
    ))
    .target(tk::status(2, OK));
    assert_eq!(
        b.last().get("attrs"),
        Some(&serde_json::json!({
            "permissions": "0640", "size": 10, "uid": 1000, "gid": 100, "atime": 5, "mtime": 6
        }))
    );
}

#[test]
fn rename_and_symlink_carry_both_paths() {
    let mut b = Bench::default();
    b.client(tk::rename(1, b"/report.dat", b"/report.data"))
        .target(tk::status(1, OK));
    assert_eq!(b.last().str("oldpath"), Some("/report.dat"));
    assert_eq!(b.last().str("newpath"), Some("/report.data"));

    b.client(tk::symlink(2, b"/link", b"/target"))
        .target(tk::status(2, OK));
    assert_eq!(b.last().str("linkpath"), Some("/link"));
    assert_eq!(b.last().str("targetpath"), Some("/target"));
}

#[test]
fn extension_line_names_the_extension_and_its_paths() {
    let mut b = Bench::default();
    let two = [tk::s(b"/a"), tk::s(b"/b")].concat();
    b.client(tk::extended(1, "posix-rename@openssh.com", two))
        .target(tk::status(1, OK));
    let line = b.last();
    assert_eq!(line.str("packet"), Some("SSH_FXP_EXTENDED"));
    assert_eq!(line.str("ext"), Some("posix-rename@openssh.com"));
    assert_eq!(line.str("oldpath"), Some("/a"));
    assert_eq!(line.str("newpath"), Some("/b"));

    b.client(tk::extended(2, "statvfs@openssh.com", tk::s(b"/srv")))
        .target(tk::extended_reply(2, &[0; 88]));
    assert_eq!(b.last().str("path"), Some("/srv"));
    assert_eq!(b.last().str("status"), Some("SSH_FX_OK"));
}

#[test]
fn handle_requests_are_resolved_to_the_path_of_their_open() {
    let mut b = Bench::default();
    b.open_file(1, b"/var/log/app.log", 0x01, b"h1");
    b.client(tk::fstat(2, b"h1"))
        .target(tk::attrs(2, tk::no_attrs()));
    assert_eq!(b.last().str("packet"), Some("SSH_FXP_FSTAT"));
    assert_eq!(b.last().str("path"), Some("/var/log/app.log"));

    b.client(tk::fsetstat(3, b"h1", tk::mode_attrs(0o600)))
        .target(tk::status(3, OK));
    assert_eq!(b.last().str("path"), Some("/var/log/app.log"));
    assert_eq!(
        b.last().get("attrs"),
        Some(&serde_json::json!({"permissions": "0600"}))
    );

    b.client(tk::extended(4, "fsync@openssh.com", tk::s(b"h1")))
        .target(tk::status(4, OK));
    assert_eq!(b.last().str("path"), Some("/var/log/app.log"));
}

#[test]
fn a_handle_the_tracker_never_saw_is_said_unknown() {
    let mut b = Bench::default();
    b.client(tk::fstat(1, b"ghost")).target(tk::status(1, 4));
    assert_eq!(b.last().get("handle_unknown"), Some(&Value::Bool(true)));
    assert_eq!(b.last().get("path"), None);
}

#[test]
fn a_refusal_of_the_target_is_a_line_with_its_status() {
    let mut b = Bench::default();
    b.client(tk::remove(1, b"/report.dat"))
        .target(tk::status(1, DENIED));
    assert_eq!(b.last().str("status"), Some("SSH_FX_PERMISSION_DENIED"));
    b.client(tk::stat(2, b"/nope")).target(tk::status(2, 2));
    assert_eq!(b.last().str("status"), Some("SSH_FX_NO_SUCH_FILE"));
    b.client(tk::stat(3, b"/odd")).target(tk::status(3, 31));
    assert_eq!(b.last().str("status"), Some("SSH_FX_31"));
}

#[test]
fn path_is_copied_as_sent_without_canonization() {
    let mut b = Bench::default();
    b.client(tk::stat(1, b"../../etc/./passwd"))
        .target(tk::status(1, 2));
    assert_eq!(b.last().str("path"), Some("../../etc/./passwd"));
}

#[test]
fn non_utf8_path_keeps_its_exact_bytes_in_a_second_field() {
    let mut b = Bench::default();
    b.client(tk::stat(1, &[b'/', 0xff, b'x']))
        .target(tk::status(1, 2));
    assert_eq!(b.last().str("path"), Some("/\u{fffd}x"));
    assert_eq!(b.last().str("path_hex"), Some("2fff78"));
}

// ---------------------------------------------------------------------
// READ, WRITE, READDIR: counted, reported by the CLOSE
// ---------------------------------------------------------------------

#[test]
fn upload_is_one_open_line_and_one_close_line_with_the_hash() {
    let mut b = Bench::default();
    b.open_file(1, b"/data.txt", 0x1a, b"h1");
    let content = b"0123456789abcdef".repeat(256);
    for (n, chunk) in content.chunks(1024).enumerate() {
        let id = 10 + n as u32;
        b.client(tk::write(id, b"h1", (n * 1024) as u64, chunk))
            .target(tk::status(id, OK));
    }
    assert_eq!(b.lines().len(), 1, "writes have no line of their own");
    b.client(tk::close(99, b"h1")).target(tk::status(99, OK));

    let close = b.last();
    assert_eq!(close.str("packet"), Some("SSH_FXP_CLOSE"));
    assert_eq!(close.str("path"), Some("/data.txt"));
    assert_eq!(close.str("kind"), Some("file"));
    assert_eq!(close.get("reads"), Some(&Value::from(0u64)));
    assert_eq!(close.get("writes"), Some(&Value::from(4u64)));
    assert_eq!(close.get("bytes_written"), Some(&Value::from(4096u64)));
    assert_eq!(
        close.str("blake3_written"),
        Some(blake3_hex(&content).as_str())
    );
    assert_eq!(close.get("blake3_read"), None);
    assert_eq!(close.str("status"), Some("SSH_FX_OK"));
    assert_eq!(b.tracker.open_handles(), 0);
    assert_eq!(b.tracker.counters().bytes_written, 4096);
}

#[test]
fn download_read_to_eof_carries_the_hash_of_the_file() {
    let mut b = Bench::default();
    b.open_file(1, b"/etc/hosts", 0x01, b"h1");
    let content = b"127.0.0.1 localhost\n".repeat(100);
    let mut id = 10;
    for (n, chunk) in content.chunks(512).enumerate() {
        b.client(tk::read(id, b"h1", (n * 512) as u64, 512))
            .target(tk::data(id, chunk));
        id += 1;
    }
    b.client(tk::read(id, b"h1", content.len() as u64, 512))
        .target(tk::status(id, EOF));
    b.client(tk::close(99, b"h1")).target(tk::status(99, OK));

    let close = b.last();
    assert_eq!(
        close.get("bytes_read"),
        Some(&Value::from(content.len() as u64))
    );
    assert_eq!(
        close.str("blake3_read"),
        Some(blake3_hex(&content).as_str())
    );
    assert_eq!(close.get("blake3_written"), None);
    assert_eq!(b.tracker.counters().bytes_read, content.len() as u64);
}

#[test]
fn download_of_an_empty_file_carries_the_hash_of_nothing() {
    let mut b = Bench::default();
    b.open_file(1, b"/empty", 0x01, b"h");
    b.client(tk::read(2, b"h", 0, 32768))
        .target(tk::status(2, EOF));
    b.client(tk::close(3, b"h")).target(tk::status(3, OK));
    assert_eq!(b.last().str("blake3_read"), Some(blake3_hex(b"").as_str()));
}

#[test]
fn download_without_eof_has_no_hash() {
    // The client stopped at the size it knew: nothing shows the file
    // ended there.
    let mut b = Bench::default();
    b.open_file(1, b"/big", 0x01, b"h");
    b.client(tk::read(2, b"h", 0, 4))
        .target(tk::data(2, b"abcd"));
    b.client(tk::close(3, b"h")).target(tk::status(3, OK));
    assert_eq!(b.last().str("blake3_read_omitted"), Some("no_eof"));
    assert_eq!(b.last().get("blake3_read"), None);
}

#[test]
fn eof_beyond_the_position_reached_gives_no_hash() {
    let mut b = Bench::default();
    b.open_file(1, b"/f", 0x01, b"h");
    b.client(tk::read(2, b"h", 0, 4))
        .target(tk::data(2, b"abcd"));
    // EOF answered for a read further on only.
    b.client(tk::read(3, b"h", 4096, 4))
        .target(tk::status(3, EOF));
    b.client(tk::close(4, b"h")).target(tk::status(4, OK));
    assert_eq!(b.last().str("blake3_read_omitted"), Some("no_eof"));
}

#[test]
fn attack_out_of_order_answers_yield_no_hash() {
    // Reads sent ahead, answered in another order: nothing is buffered
    // to reorder, so no hash, rather than a wrong one.
    let mut b = Bench::default();
    b.open_file(1, b"/f", 0x01, b"h");
    b.client(tk::read(2, b"h", 0, 4));
    b.client(tk::read(3, b"h", 4, 4));
    b.client(tk::read(4, b"h", 8, 4));
    b.target(tk::data(3, b"BBBB"));
    b.target(tk::data(2, b"AAAA"));
    b.target(tk::status(4, EOF));
    b.client(tk::close(5, b"h")).target(tk::status(5, OK));
    assert_eq!(b.last().str("blake3_read_omitted"), Some("non_contiguous"));
    assert_eq!(b.last().get("bytes_read"), Some(&Value::from(8u64)));
}

#[test]
fn resumed_upload_has_no_hash() {
    let mut b = Bench::default();
    b.open_file(1, b"/f", 0x02, b"h");
    b.client(tk::write(2, b"h", 4096, b"tail"))
        .target(tk::status(2, OK));
    b.client(tk::close(3, b"h")).target(tk::status(3, OK));
    assert_eq!(
        b.last().str("blake3_written_omitted"),
        Some("non_contiguous")
    );
}

#[test]
fn upload_in_append_mode_has_no_hash() {
    let mut b = Bench::default();
    b.open_file(1, b"/log", 0x06, b"h");
    b.client(tk::write(2, b"h", 0, b"line\n"))
        .target(tk::status(2, OK));
    b.client(tk::close(3, b"h")).target(tk::status(3, OK));
    assert_eq!(b.last().str("blake3_written_omitted"), Some("append"));
}

#[test]
fn refused_write_is_a_line_and_drops_the_hash() {
    let mut b = Bench::default();
    b.open_file(1, b"/f", 0x1a, b"h");
    b.client(tk::write(2, b"h", 0, b"abcd"))
        .target(tk::status(2, 4));
    let refused = b.last();
    assert_eq!(refused.str("packet"), Some("SSH_FXP_WRITE"));
    assert_eq!(refused.str("path"), Some("/f"));
    assert_eq!(refused.get("offset"), Some(&Value::from(0u64)));
    assert_eq!(refused.get("len"), Some(&Value::from(4u64)));
    assert_eq!(refused.str("status"), Some("SSH_FX_FAILURE"));
    b.client(tk::close(3, b"h")).target(tk::status(3, OK));
    assert_eq!(b.last().str("blake3_written_omitted"), Some("failed_write"));
}

#[test]
fn refused_read_is_a_line_of_its_own() {
    let mut b = Bench::default();
    b.open_file(1, b"/f", 0x01, b"h");
    b.client(tk::read(2, b"h", 0, 4))
        .target(tk::status(2, DENIED));
    assert_eq!(b.last().str("packet"), Some("SSH_FXP_READ"));
    assert_eq!(b.last().str("status"), Some("SSH_FX_PERMISSION_DENIED"));
}

#[test]
fn directory_listing_is_counted_on_the_close_of_its_handle() {
    let mut b = Bench::default();
    b.client(tk::opendir(1, b"/srv"))
        .target(tk::handle(1, b"d1"));
    assert_eq!(b.last().str("packet"), Some("SSH_FXP_OPENDIR"));
    b.client(tk::readdir(2, b"d1"))
        .target(tk::name(2, &[b"a", b"b"]));
    b.client(tk::readdir(3, b"d1")).target(tk::status(3, EOF));
    assert_eq!(b.lines().len(), 1, "readdir has no line of its own");
    b.client(tk::close(4, b"d1")).target(tk::status(4, OK));
    let close = b.last();
    assert_eq!(close.str("kind"), Some("dir"));
    assert_eq!(close.str("path"), Some("/srv"));
    assert_eq!(close.get("readdirs"), Some(&Value::from(2u64)));
    assert_eq!(close.get("bytes_read"), None);
}

#[test]
fn two_handles_on_the_same_path_are_counted_apart() {
    let mut b = Bench::default();
    b.open_file(1, b"/f", 0x01, b"h1");
    b.open_file(2, b"/f", 0x1a, b"h2");
    b.client(tk::write(3, b"h2", 0, b"new"))
        .target(tk::status(3, OK));
    b.client(tk::close(4, b"h1")).target(tk::status(4, OK));
    assert_eq!(b.last().get("writes"), Some(&Value::from(0u64)));
    b.client(tk::close(5, b"h2")).target(tk::status(5, OK));
    assert_eq!(b.last().get("writes"), Some(&Value::from(1u64)));
}

// ---------------------------------------------------------------------
// Nothing is dropped in silence
// ---------------------------------------------------------------------

#[test]
fn unknown_packet_type_is_written_with_its_number_and_length() {
    let mut b = Bench::default();
    b.client(tk::packet(77, &[vec![0; 9]]));
    let line = b.last();
    assert_eq!(line.str("packet"), Some(PACKET_UNKNOWN));
    assert_eq!(line.get("type"), Some(&Value::from(77u64)));
    assert_eq!(line.get("len"), Some(&Value::from(10u64)));
    assert_eq!(line.str("from"), Some("client"));

    b.target(tk::packet(150, &[vec![0; 3]]));
    assert_eq!(b.last().str("from"), Some("target"));
}

#[test]
fn unsolicited_answer_is_written() {
    let mut b = Bench::default();
    b.target(tk::status(42, OK));
    assert_eq!(b.last().get("unsolicited"), Some(&Value::Bool(true)));
    assert_eq!(b.last().str("packet"), Some("SSH_FXP_STATUS"));
    b.target(tk::data(43, b"x"));
    assert_eq!(b.last().str("packet"), Some("SSH_FXP_DATA"));
}

#[test]
fn answer_type_sent_by_the_client_is_written_as_unexpected() {
    let mut b = Bench::default();
    b.client(tk::status(1, OK));
    assert_eq!(b.last().get("unexpected"), Some(&Value::Bool(true)));
    assert_eq!(b.last().str("from"), Some("client"));
}

#[test]
fn reused_identifier_writes_the_displaced_request() {
    let mut b = Bench::default();
    b.client(tk::stat(1, b"/first"));
    b.client(tk::stat(1, b"/second"));
    assert_eq!(b.last().str("path"), Some("/first"));
    assert_eq!(b.last().str("status"), Some(STATUS_ID_REUSED));
    b.target(tk::status(1, OK));
    assert_eq!(b.last().str("path"), Some("/second"));
}

/// Two reads under one identifier: the data that comes back cannot be
/// attributed, so neither file gets a hash, and the displaced read is
/// written. Without this, the content of the first file would be
/// hashed and counted on the second.
#[test]
fn attack_reused_identifier_on_reads_yields_no_hash() {
    let mut b = Bench::default();
    b.open_file(1, b"/secret", 0x01, b"hA");
    b.open_file(2, b"/decoy", 0x01, b"hB");
    b.client(tk::read(5, b"hA", 0, 4));
    b.client(tk::read(5, b"hB", 0, 4));
    let displaced = b.last();
    assert_eq!(displaced.str("packet"), Some("SSH_FXP_READ"));
    assert_eq!(displaced.str("path"), Some("/secret"));
    assert_eq!(displaced.str("status"), Some(STATUS_ID_REUSED));

    b.target(tk::data(5, b"abcd")).target(tk::data(5, b"wxyz"));
    b.client(tk::read(6, b"hB", 4, 4))
        .target(tk::status(6, EOF));
    b.client(tk::close(7, b"hB")).target(tk::status(7, OK));
    let decoy = b.last();
    assert_eq!(decoy.str("path"), Some("/decoy"));
    assert_eq!(decoy.get("blake3_read"), None);
    assert_eq!(decoy.str("blake3_read_omitted"), Some("non_contiguous"));

    b.client(tk::close(8, b"hA")).target(tk::status(8, OK));
    let secret = b.last();
    assert_eq!(secret.str("path"), Some("/secret"));
    assert_eq!(secret.get("blake3_read"), None);
    assert_eq!(secret.str("blake3_read_omitted"), Some("non_contiguous"));
}

/// Two writes under one identifier, the second refused: the refusal
/// cannot be attributed, so neither file claims a hash of content the
/// target may not have written.
#[test]
fn attack_reused_identifier_on_writes_yields_no_hash() {
    let mut b = Bench::default();
    b.open_file(1, b"/kept", 0x1a, b"hA");
    b.open_file(2, b"/refused", 0x1a, b"hB");
    b.client(tk::write(7, b"hA", 0, b"aaaa"));
    b.client(tk::write(7, b"hB", 0, b"bbbb"));
    let displaced = b.last();
    assert_eq!(displaced.str("packet"), Some("SSH_FXP_WRITE"));
    assert_eq!(displaced.str("path"), Some("/kept"));
    assert_eq!(displaced.str("status"), Some(STATUS_ID_REUSED));

    b.target(tk::status(7, OK)).target(tk::status(7, 4));
    b.client(tk::close(8, b"hB")).target(tk::status(8, OK));
    assert_eq!(b.last().get("blake3_written"), None);
    assert_eq!(
        b.last().str("blake3_written_omitted"),
        Some("non_contiguous")
    );
    b.client(tk::close(9, b"hA")).target(tk::status(9, OK));
    assert_eq!(b.last().get("blake3_written"), None);
}

#[test]
fn end_of_connection_writes_a_synthetic_close_per_open_handle() {
    let mut b = Bench::default();
    b.open_file(1, b"/exfil.tar", 0x01, b"h1");
    b.client(tk::read(2, b"h1", 0, 4))
        .target(tk::data(2, b"abcd"));
    b.open_file(3, b"/drop.bin", 0x1a, b"h2");
    b.client(tk::write(4, b"h2", 0, b"xyz"))
        .target(tk::status(4, OK));
    let before = b.lines().len();

    b.tracker.finish("deadline", &mut b.events);
    let made: Vec<&Line> = b.lines()[before..].to_vec();
    assert_eq!(made.len(), 2);
    // In the order the handles were opened.
    assert_eq!(made[0].str("path"), Some("/exfil.tar"));
    assert_eq!(made[1].str("path"), Some("/drop.bin"));
    for line in &made {
        assert_eq!(line.str("packet"), Some("SSH_FXP_CLOSE"));
        assert_eq!(line.get("synthetic"), Some(&Value::Bool(true)));
        assert_eq!(line.str("cause"), Some("deadline"));
    }
    // The volume survives the interruption; the hash does not pretend
    // to describe a file.
    assert_eq!(made[0].get("bytes_read"), Some(&Value::from(4u64)));
    assert_eq!(made[0].str("blake3_read_omitted"), Some("not_closed"));
    assert_eq!(made[1].get("bytes_written"), Some(&Value::from(3u64)));
    assert_eq!(made[1].str("blake3_written_omitted"), Some("not_closed"));
    assert_eq!(b.tracker.open_handles(), 0);
}

#[test]
fn end_of_connection_writes_requests_left_without_answer() {
    let mut b = Bench::default();
    b.client(tk::init(3));
    b.client(tk::remove(5, b"/a"));
    b.client(tk::stat(2, b"/b"));
    b.tracker.finish("client_closed", &mut b.events);
    let lines = b.lines();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0].str("packet"), Some("SSH_FXP_INIT"));
    // By identifier.
    assert_eq!(lines[1].str("path"), Some("/b"));
    assert_eq!(lines[2].str("path"), Some("/a"));
    for line in lines {
        assert_eq!(line.str("status"), Some(STATUS_NO_RESPONSE));
        assert_eq!(line.get("synthetic"), Some(&Value::Bool(true)));
        assert_eq!(line.str("cause"), Some("client_closed"));
    }
    assert_eq!(b.tracker.pending_requests(), 0);
}

#[test]
fn finish_twice_writes_nothing_more() {
    let mut b = Bench::default();
    b.open_file(1, b"/f", 0x01, b"h");
    b.tracker.finish("terminated", &mut b.events);
    let count = b.events.len();
    b.tracker.finish("terminated", &mut b.events);
    assert_eq!(b.events.len(), count);
}

// ---------------------------------------------------------------------
// Bounds
// ---------------------------------------------------------------------

#[test]
fn attack_oversized_handle_from_the_client_closes_connection() {
    let mut b = Bench::default();
    b.open_file(1, b"/f", 0x01, b"h");
    let huge = vec![b'x'; MAX_HANDLE_BYTES + 1];
    let raw = tk::read(2, &huge, 0, 4);
    let mut events = Vec::new();
    assert!(b.tracker.on_client_bytes(&raw, &mut events).is_err());
    let line = bound_of(&events);
    assert_eq!(line.str("bound"), Some(bound::HANDLE_BYTES));
    assert_eq!(line.str("from"), Some("client"));
    // A handle at the cap is a handle like any other.
    let mut ok = Bench::default();
    let at_cap = vec![b'y'; MAX_HANDLE_BYTES];
    ok.open_file(1, b"/g", 0x01, &at_cap);
    ok.client(tk::close(2, &at_cap)).target(tk::status(2, OK));
    assert_eq!(ok.last().str("packet"), Some("SSH_FXP_CLOSE"));
}

#[test]
fn attack_oversized_handle_from_the_target_closes_connection() {
    let mut b = Bench::default();
    b.client(tk::open(1, b"/f", 0x01, Vec::new()));
    let huge = vec![b'x'; MAX_HANDLE_BYTES + 1];
    let mut events = Vec::new();
    assert!(
        b.tracker
            .on_target_bytes(&tk::handle(1, &huge), &mut events)
            .is_err()
    );
    let line = bound_of(&events);
    assert_eq!(line.str("bound"), Some(bound::HANDLE_BYTES));
    assert_eq!(line.str("from"), Some("target"));
}

fn bound_of(events: &[Event]) -> &Line {
    match events.last() {
        Some(Event::Bound(line)) => line,
        other => panic!("expected a bound, got {other:?}"),
    }
}

#[test]
fn attack_oversized_packet_closes_connection() {
    let mut tracker = ChannelTracker::new();
    let mut events = Vec::new();
    let announced = limits::MAX_PACKET_BYTES as u32 + 1;
    assert_eq!(
        tracker.on_client_bytes(&announced.to_be_bytes(), &mut events),
        Err(BoundReached)
    );
    let line = bound_of(&events);
    assert_eq!(line.str("packet"), Some(PACKET_BOUND));
    assert_eq!(line.str("bound"), Some("packet_bytes"));
    assert_eq!(
        line.get("announced"),
        Some(&Value::from(u64::from(announced)))
    );
    assert_eq!(line.get("limit"), Some(&Value::from(262_144u64)));
    assert_eq!(line.str("from"), Some("client"));
    // Nothing is decoded after that, in either direction.
    assert_eq!(
        tracker.on_client_bytes(&tk::stat(1, b"/a"), &mut events),
        Err(BoundReached)
    );
    assert_eq!(
        tracker.on_target_bytes(&tk::status(1, 0), &mut events),
        Err(BoundReached)
    );
    assert_eq!(events.len(), 1);
}

#[test]
fn attack_oversized_answer_of_the_target_closes_connection() {
    let mut tracker = ChannelTracker::new();
    let mut events = Vec::new();
    assert_eq!(
        tracker.on_target_bytes(&u32::MAX.to_be_bytes(), &mut events),
        Err(BoundReached)
    );
    assert_eq!(bound_of(&events).str("from"), Some("target"));
}

#[test]
fn attack_handle_exhaustion_closes_connection() {
    let mut b = Bench::default();
    for n in 0..limits::MAX_OPEN_HANDLES as u32 {
        b.open_file(n, b"/f", 0x01, format!("h{n}").as_bytes());
    }
    assert_eq!(b.tracker.open_handles(), limits::MAX_OPEN_HANDLES);
    b.client(tk::open(999, b"/one-too-many", 0x01, tk::no_attrs()));
    let outcome = b
        .tracker
        .on_target_bytes(&tk::handle(999, b"extra"), &mut b.events);
    assert_eq!(outcome, Err(BoundReached));
    let line = bound_of(&b.events);
    assert_eq!(line.str("bound"), Some("open_handles"));
    assert_eq!(line.get("announced"), Some(&Value::from(65u64)));
    assert_eq!(line.get("limit"), Some(&Value::from(64u64)));
    assert_eq!(b.tracker.open_handles(), limits::MAX_OPEN_HANDLES);
}

#[test]
fn a_closed_handle_frees_its_place() {
    let mut b = Bench::default();
    for round in 0..3u32 {
        for n in 0..limits::MAX_OPEN_HANDLES as u32 {
            let id = round * 1000 + n;
            b.open_file(id, b"/f", 0x01, format!("h{n}").as_bytes());
        }
        for n in 0..limits::MAX_OPEN_HANDLES as u32 {
            let id = round * 1000 + 500 + n;
            b.client(tk::close(id, format!("h{n}").as_bytes()))
                .target(tk::status(id, OK));
        }
        assert_eq!(b.tracker.open_handles(), 0);
    }
}

#[test]
fn attack_pipelined_request_flood_closes_connection() {
    let mut b = Bench::default();
    for id in 0..limits::MAX_PENDING_REQUESTS as u32 {
        b.client(tk::stat(id, b"/a"));
    }
    assert_eq!(b.tracker.pending_requests(), limits::MAX_PENDING_REQUESTS);
    let outcome = b
        .tracker
        .on_client_bytes(&tk::stat(100_000, b"/a"), &mut b.events);
    assert_eq!(outcome, Err(BoundReached));
    let line = bound_of(&b.events);
    assert_eq!(line.str("bound"), Some("pending_requests"));
    assert_eq!(line.get("announced"), Some(&Value::from(129u64)));
    assert_eq!(line.get("limit"), Some(&Value::from(128u64)));
}

#[test]
fn a_client_sending_dozens_ahead_is_not_cut() {
    // What a real client does: many reads in flight, answered late.
    let mut b = Bench::default();
    b.open_file(1, b"/f", 0x01, b"h");
    for round in 0..10u32 {
        for n in 0..64u32 {
            b.client(tk::read(
                100 + round * 64 + n,
                b"h",
                u64::from(round * 64 + n) * 4,
                4,
            ));
        }
        for n in 0..64u32 {
            b.target(tk::data(100 + round * 64 + n, b"abcd"));
        }
    }
    assert_eq!(b.tracker.pending_requests(), 0);
    assert_eq!(b.tracker.counters().bytes_read, 2560);
}

#[test]
fn attack_overlong_path_closes_connection() {
    let mut tracker = ChannelTracker::new();
    let mut events = Vec::new();
    let path = vec![b'a'; limits::MAX_PATH_BYTES + 1];
    assert_eq!(
        tracker.on_client_bytes(&tk::stat(1, &path), &mut events),
        Err(BoundReached)
    );
    let line = bound_of(&events);
    assert_eq!(line.str("bound"), Some("path_bytes"));
    assert_eq!(line.get("announced"), Some(&Value::from(4097u64)));
    // A path of exactly the bound passes.
    let mut ok = ChannelTracker::new();
    let path = vec![b'a'; limits::MAX_PATH_BYTES];
    assert_eq!(
        ok.on_client_bytes(&tk::stat(1, &path), &mut Vec::new()),
        Ok(())
    );
    // The second path of a rename is bounded too.
    let mut second = ChannelTracker::new();
    let long = vec![b'b'; limits::MAX_PATH_BYTES + 1];
    assert_eq!(
        second.on_client_bytes(&tk::rename(1, b"/a", &long), &mut Vec::new()),
        Err(BoundReached)
    );
}

// ---------------------------------------------------------------------
// Invariants
// ---------------------------------------------------------------------

#[test]
fn no_line_ever_carries_file_content() {
    // Every field name a line may have. File content has no field.
    let mut b = Bench::default();
    b.client(tk::init(3)).target(tk::version(3));
    b.open_file(1, b"/f", 0x1b, b"h");
    b.client(tk::write(2, b"h", 0, b"TOP-SECRET-CONTENT"))
        .target(tk::status(2, OK));
    b.client(tk::read(3, b"h", 0, 64))
        .target(tk::data(3, b"TOP-SECRET-CONTENT"));
    b.client(tk::read(4, b"h", 18, 64))
        .target(tk::status(4, EOF));
    b.client(tk::write(5, b"h", 99, b"TOP-SECRET-CONTENT"))
        .target(tk::status(5, 4));
    b.client(tk::close(6, b"h")).target(tk::status(6, OK));
    b.tracker.finish("client_closed", &mut b.events);

    let allowed = [
        "packet",
        "id",
        "version",
        "server_version",
        "path",
        "path_hex",
        "pflags",
        "attrs",
        "status",
        "kind",
        "reads",
        "writes",
        "readdirs",
        "bytes_read",
        "bytes_written",
        "blake3_read",
        "blake3_written",
        "blake3_read_omitted",
        "blake3_written_omitted",
        "offset",
        "len",
        "synthetic",
        "cause",
    ];
    for line in b.lines() {
        for (key, value) in line.fields() {
            assert!(allowed.contains(key), "unexpected field `{key}`");
            assert!(
                !value.to_string().contains("TOP-SECRET"),
                "file content in field `{key}`"
            );
        }
    }
}

#[test]
fn tracker_has_no_access_to_a_channel() {
    let src = include_str!("tracker.rs");
    for forbidden in [
        "russh::",
        "tokio::",
        "Channel<",
        "TcpStream",
        "std::fs",
        "std::net",
    ] {
        assert!(!src.contains(forbidden), "`{forbidden}` in tracker.rs");
    }
}

// ---------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------

proptest! {
    /// No byte sequence, in either direction, makes the tracker panic
    /// or hold more than its bounds.
    #[test]
    fn arbitrary_bytes_never_panic_nor_exceed_a_bound(
        chunks in proptest::collection::vec(
            (any::<bool>(), proptest::collection::vec(any::<u8>(), 0..256)),
            0..32,
        ),
    ) {
        let mut tracker = ChannelTracker::new();
        let mut events = Vec::new();
        for (from_client, chunk) in &chunks {
            let outcome = if *from_client {
                tracker.on_client_bytes(chunk, &mut events)
            } else {
                tracker.on_target_bytes(chunk, &mut events)
            };
            prop_assert!(tracker.pending_requests() <= limits::MAX_PENDING_REQUESTS + 1);
            prop_assert!(tracker.open_handles() <= limits::MAX_OPEN_HANDLES);
            prop_assert!(tracker.buffered() <= 2 * (limits::MAX_PACKET_BYTES + 4) + 256);
            if outcome.is_err() {
                prop_assert!(matches!(events.last(), Some(Event::Bound(_))));
                break;
            }
        }
        tracker.finish("internal", &mut events);
    }

    /// The hash written for an upload is the BLAKE3 of the bytes sent,
    /// or it is absent. Whatever the offsets.
    #[test]
    fn written_hash_is_the_hash_of_the_file_or_absent(
        blocks in proptest::collection::vec(
            (0u64..48, proptest::collection::vec(any::<u8>(), 1..12)),
            1..16,
        ),
    ) {
        let mut b = Bench::default();
        b.open_file(1, b"/f", 0x1a, b"h");
        let mut expected: Option<Vec<u8>> = Some(Vec::new());
        for (n, (offset, data)) in blocks.iter().enumerate() {
            let id = 10 + n as u32;
            b.client(tk::write(id, b"h", *offset, data)).target(tk::status(id, OK));
            expected = match expected {
                Some(mut file) if file.len() as u64 == *offset => {
                    file.extend_from_slice(data);
                    Some(file)
                }
                _ => None,
            };
        }
        b.client(tk::close(999, b"h")).target(tk::status(999, OK));
        let close = b.last();
        match expected {
            Some(file) => {
                let hex = blake3_hex(&file);
                prop_assert_eq!(close.str("blake3_written"), Some(hex.as_str()));
            }
            None => {
                prop_assert_eq!(close.get("blake3_written"), None);
                prop_assert_eq!(close.str("blake3_written_omitted"), Some("non_contiguous"));
            }
        }
    }

    /// The lines do not depend on how the two streams were cut.
    #[test]
    fn lines_do_not_depend_on_the_cutting(cut in 1usize..40) {
        let client: Vec<u8> = [
            tk::init(3),
            tk::open(1, b"/f", 0x1a, tk::mode_attrs(0o644)),
            tk::write(2, b"h", 0, b"hello"),
            tk::close(3, b"h"),
            tk::rename(4, b"/f", b"/g"),
        ]
        .concat();
        let target: Vec<u8> = [
            tk::version(3),
            tk::handle(1, b"h"),
            tk::status(2, 0),
            tk::status(3, 0),
            tk::status(4, 0),
        ]
        .concat();
        let run = |size: usize| {
            let mut tracker = ChannelTracker::new();
            let mut events = Vec::new();
            for chunk in client.chunks(size) {
                tracker.on_client_bytes(chunk, &mut events).unwrap();
            }
            for chunk in target.chunks(size) {
                tracker.on_target_bytes(chunk, &mut events).unwrap();
            }
            events
        };
        prop_assert_eq!(run(cut), run(usize::MAX));
    }
}
