//! Reading the journal of an SFTP session (`session.sftp.jsonl`).
//!
//! The journal is evidence written by vauban-proxy-ssh: one JSON object
//! per line, the header first. This module turns its lines into rows
//! for the journal page. Pure: bytes in, rows out.
//!
//! Every value of the journal was chosen by a client or a target (a
//! path, an extension name) or written by the proxy. All of it is data:
//! the rows carry plain strings, and the template escapes them. A line
//! that cannot be read is shown as such, never dropped.

use chrono::{DateTime, Utc};
use serde_json::Value;

/// Largest journal the page reads in one go. A journal grows by one
/// line per request, not with the size of the files transferred.
pub const MAX_JOURNAL_BYTES: usize = 16 * 1024 * 1024;

/// Rows shown per page.
pub const PAGE_SIZE: usize = 200;

/// Longest value shown in a cell; a longer one is cut with a mark.
pub const MAX_VALUE_CHARS: usize = 512;

/// Packet name given to a line that is not a JSON object.
pub const PACKET_UNREADABLE: &str = "UNREADABLE LINE";

/// The first line of a journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalHeader {
    pub format: String,
    pub session_id: String,
    pub started: Option<DateTime<Utc>>,
}

/// One line of the journal, ready to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalEntry {
    /// Line number in the file, from 1.
    pub line: usize,
    pub ts: Option<DateTime<Utc>>,
    /// The `sftp` channel of the connection the request went through.
    pub channel: Option<u64>,
    pub packet: String,
    pub status: Option<String>,
    /// Written by the proxy, not a packet of the client.
    pub synthetic: bool,
    /// Everything else the line carries, in a fixed order, as text.
    pub details: Vec<(String, String)>,
}

impl JournalEntry {
    /// Badge of the status cell.
    pub fn status_class(&self) -> &'static str {
        match self.status.as_deref() {
            Some("SSH_FX_OK" | "SSH_FX_EOF") => {
                "bg-green-100 text-green-800 dark:bg-green-900/50 dark:text-green-300"
            }
            Some(_) => "bg-red-100 text-red-800 dark:bg-red-900/50 dark:text-red-300",
            None => "bg-gray-100 text-gray-800 dark:bg-gray-700 dark:text-gray-300",
        }
    }
}

/// Fields shown first, in this order. Any other field follows, by name.
const KNOWN_ORDER: [&str; 27] = [
    "path",
    "oldpath",
    "newpath",
    "linkpath",
    "targetpath",
    "ext",
    "pflags",
    "attrs",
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
    "version",
    "server_version",
    "bound",
    "announced",
    "limit",
    "cause",
    "requests",
];

/// Fields that have their own column.
const COLUMN_FIELDS: [&str; 5] = ["ts", "ch", "packet", "status", "synthetic"];

fn cut(text: String) -> String {
    if text.chars().count() <= MAX_VALUE_CHARS {
        return text;
    }
    let mut out: String = text.chars().take(MAX_VALUE_CHARS).collect();
    out.push('…');
    out
}

/// A JSON value as the text of a cell.
fn value_text(value: &Value) -> String {
    cut(match value {
        Value::String(s) => s.clone(),
        Value::Array(items) => items
            .iter()
            .map(|v| match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            })
            .collect::<Vec<_>>()
            .join(", "),
        Value::Object(map) => map
            .iter()
            .map(|(k, v)| match v {
                Value::String(s) => format!("{k}={s}"),
                other => format!("{k}={other}"),
            })
            .collect::<Vec<_>>()
            .join(" "),
        other => other.to_string(),
    })
}

fn parse_ts(value: Option<&Value>) -> Option<DateTime<Utc>> {
    value
        .and_then(Value::as_str)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
}

/// Read the header line. `None` when the first line is not a header.
pub fn parse_header(line: &str) -> Option<JournalHeader> {
    let value: Value = serde_json::from_str(line).ok()?;
    let object = value.as_object()?;
    Some(JournalHeader {
        format: object.get("format")?.as_str()?.to_string(),
        session_id: object
            .get("session_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        started: parse_ts(object.get("started")),
    })
}

/// Read one line. Never fails: a line that is not a JSON object becomes
/// an entry that says so and shows what was there.
pub fn parse_line(line_number: usize, line: &str) -> JournalEntry {
    let unreadable = || JournalEntry {
        line: line_number,
        ts: None,
        channel: None,
        packet: PACKET_UNREADABLE.to_string(),
        status: None,
        synthetic: false,
        details: vec![("raw".to_string(), cut(line.to_string()))],
    };
    let Ok(Value::Object(object)) = serde_json::from_str::<Value>(line) else {
        return unreadable();
    };
    let packet = match object.get("packet").and_then(Value::as_str) {
        Some(name) => cut(name.to_string()),
        None => return unreadable(),
    };
    let mut details: Vec<(String, String)> = Vec::new();
    for key in KNOWN_ORDER {
        if let Some(value) = object.get(key) {
            details.push((key.to_string(), value_text(value)));
        }
    }
    // Whatever else the line carries: shown, in name order. Nothing in
    // the evidence is hidden because this page does not know it.
    for (key, value) in &object {
        if !KNOWN_ORDER.contains(&key.as_str()) && !COLUMN_FIELDS.contains(&key.as_str()) {
            details.push((cut(key.clone()), value_text(value)));
        }
    }
    JournalEntry {
        line: line_number,
        ts: parse_ts(object.get("ts")),
        channel: object.get("ch").and_then(Value::as_u64),
        packet,
        status: object.get("status").map(value_text),
        synthetic: object
            .get("synthetic")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        details,
    }
}

/// A journal, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Journal {
    pub header: Option<JournalHeader>,
    pub entries: Vec<JournalEntry>,
    /// The file ends with a complete line.
    pub ends_cleanly: bool,
}

/// Read a whole journal. Bytes that are not UTF-8 are replaced, so the
/// line that holds them is still shown.
pub fn parse(bytes: &[u8]) -> Journal {
    let text = String::from_utf8_lossy(bytes);
    let ends_cleanly = text.is_empty() || text.ends_with('\n');
    let mut lines = text.lines().enumerate().peekable();
    let header = lines.peek().and_then(|(_, first)| parse_header(first));
    if header.is_some() {
        lines.next();
    }
    let entries = lines
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(index, line)| parse_line(index + 1, line))
        .collect();
    Journal {
        header,
        entries,
        ends_cleanly,
    }
}

/// What the page says about the journal against its seal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Integrity {
    /// The BLAKE3 of the file is the one vauban-audit sealed.
    Verified,
    /// The file is not the one that was sealed.
    Mismatch,
    /// No seal yet (the session just ended, or its seal was never
    /// written).
    NotSealed,
    /// The journal is larger than the page reads; verify the download.
    TooLarge,
}

impl Integrity {
    pub fn label(self) -> &'static str {
        match self {
            Integrity::Verified => "Integrity verified: the journal matches its seal.",
            Integrity::Mismatch => {
                "Integrity check FAILED: this journal is not the one that was sealed."
            }
            Integrity::NotSealed => "This journal has no integrity seal yet.",
            Integrity::TooLarge => {
                "This journal is too large to verify here. Download it and verify its BLAKE3."
            }
        }
    }

    pub fn class(self) -> &'static str {
        match self {
            Integrity::Verified => {
                "bg-green-50 text-green-800 dark:bg-green-900/30 dark:text-green-200"
            }
            Integrity::Mismatch => "bg-red-50 text-red-800 dark:bg-red-900/30 dark:text-red-200",
            Integrity::NotSealed | Integrity::TooLarge => {
                "bg-amber-50 text-amber-800 dark:bg-amber-900/30 dark:text-amber-200"
            }
        }
    }
}

/// Compare the bytes read with the sealed hash.
pub fn check_integrity(bytes: &[u8], sealed_blake3: Option<&str>, truncated: bool) -> Integrity {
    if truncated {
        return Integrity::TooLarge;
    }
    match sealed_blake3 {
        None => Integrity::NotSealed,
        Some(sealed) => {
            let actual = blake3::hash(bytes).to_hex();
            if actual.as_str() == sealed {
                Integrity::Verified
            } else {
                Integrity::Mismatch
            }
        }
    }
}

/// The slice of entries of a page (from 1) and the number of pages.
pub fn page_of(entries: &[JournalEntry], page: usize) -> (&[JournalEntry], usize, usize) {
    let pages = entries.len().div_ceil(PAGE_SIZE).max(1);
    let page = page.clamp(1, pages);
    let start = (page - 1) * PAGE_SIZE;
    let end = (start + PAGE_SIZE).min(entries.len());
    (&entries[start..end], page, pages)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const HEADER: &str = r#"{"format":"sftp-jsonl-v1","session_id":"5b0f2a3c-1111-4222-8333-444455556666","started":"2026-11-29T10:05:01.000000Z"}"#;

    fn detail<'a>(entry: &'a JournalEntry, key: &str) -> Option<&'a str> {
        entry
            .details
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    #[test]
    fn header_is_read() {
        let header = parse_header(HEADER).unwrap();
        assert_eq!(header.format, "sftp-jsonl-v1");
        assert_eq!(header.session_id, "5b0f2a3c-1111-4222-8333-444455556666");
        assert_eq!(
            header.started.unwrap().to_rfc3339(),
            "2026-11-29T10:05:01+00:00"
        );
        assert!(parse_header(r#"{"ts":"x","packet":"SSH_FXP_STAT"}"#).is_none());
        assert!(parse_header("not json").is_none());
    }

    #[test]
    fn open_line_is_read() {
        let entry = parse_line(
            2,
            r#"{"ts":"2026-11-29T10:05:02.250000Z","ch":0,"packet":"SSH_FXP_OPEN","id":7,"path":"/data.txt","pflags":["SSH_FXF_WRITE","SSH_FXF_CREAT","SSH_FXF_TRUNC"],"attrs":{"permissions":"0644"},"status":"SSH_FX_OK"}"#,
        );
        assert_eq!(entry.line, 2);
        assert_eq!(entry.packet, "SSH_FXP_OPEN");
        assert_eq!(entry.channel, Some(0));
        assert_eq!(entry.status.as_deref(), Some("SSH_FX_OK"));
        assert!(!entry.synthetic);
        assert_eq!(entry.ts.unwrap().timestamp_subsec_micros(), 250_000);
        assert_eq!(detail(&entry, "path"), Some("/data.txt"));
        assert_eq!(
            detail(&entry, "pflags"),
            Some("SSH_FXF_WRITE, SSH_FXF_CREAT, SSH_FXF_TRUNC")
        );
        assert_eq!(detail(&entry, "attrs"), Some("permissions=0644"));
        assert_eq!(
            detail(&entry, "id"),
            Some("7"),
            "an unlisted field is still shown"
        );
        // Column fields are not repeated in the details.
        for column in ["ts", "ch", "packet", "status"] {
            assert_eq!(detail(&entry, column), None);
        }
    }

    #[test]
    fn close_line_is_read() {
        let entry = parse_line(
            3,
            r#"{"ts":"2026-11-29T10:05:03.000000Z","ch":0,"packet":"SSH_FXP_CLOSE","path":"/data.txt","kind":"file","reads":0,"writes":4,"bytes_read":0,"bytes_written":4096,"blake3_written":"ab12","id":9,"status":"SSH_FX_OK"}"#,
        );
        assert_eq!(detail(&entry, "writes"), Some("4"));
        assert_eq!(detail(&entry, "bytes_written"), Some("4096"));
        assert_eq!(detail(&entry, "blake3_written"), Some("ab12"));
        // Path first, then the counters, then the hash.
        let keys: Vec<&str> = entry.details.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            keys,
            [
                "path",
                "kind",
                "reads",
                "writes",
                "bytes_read",
                "bytes_written",
                "blake3_written",
                "id"
            ]
        );
    }

    #[test]
    fn rename_refusal_and_extension_lines_are_read() {
        let rename = parse_line(
            4,
            r#"{"ts":"2026-11-29T10:05:04.000000Z","ch":0,"packet":"SSH_FXP_RENAME","id":1,"oldpath":"/a","newpath":"/b","status":"SSH_FX_OK"}"#,
        );
        assert_eq!(detail(&rename, "oldpath"), Some("/a"));
        assert_eq!(detail(&rename, "newpath"), Some("/b"));

        let refused = parse_line(
            5,
            r#"{"ts":"2026-11-29T10:05:05.000000Z","ch":1,"packet":"SSH_FXP_REMOVE","id":2,"path":"/report.dat","status":"SSH_FX_PERMISSION_DENIED"}"#,
        );
        assert_eq!(refused.status.as_deref(), Some("SSH_FX_PERMISSION_DENIED"));
        assert!(refused.status_class().contains("red"));
        assert_eq!(refused.channel, Some(1));

        let ext = parse_line(
            6,
            r#"{"ts":"2026-11-29T10:05:06.000000Z","ch":0,"packet":"SSH_FXP_EXTENDED","id":3,"ext":"posix-rename@openssh.com","oldpath":"/a","newpath":"/b","status":"SSH_FX_OK"}"#,
        );
        assert_eq!(detail(&ext, "ext"), Some("posix-rename@openssh.com"));
    }

    #[test]
    fn synthetic_and_bound_lines_are_read() {
        let end = parse_line(
            7,
            r#"{"ts":"2026-11-29T10:06:00.000000Z","packet":"VAUBAN_SESSION_END","synthetic":true,"cause":"deadline","requests":12,"bytes_read":0,"bytes_written":4096}"#,
        );
        assert!(end.synthetic);
        assert_eq!(end.channel, None);
        assert_eq!(end.status, None);
        assert_eq!(detail(&end, "cause"), Some("deadline"));
        assert!(end.status_class().contains("gray"));

        let bound = parse_line(
            8,
            r#"{"ts":"2026-11-29T10:06:00.000000Z","ch":0,"packet":"VAUBAN_BOUND","synthetic":true,"bound":"packet_bytes","announced":300000,"limit":262144,"from":"client"}"#,
        );
        assert_eq!(detail(&bound, "bound"), Some("packet_bytes"));
        assert_eq!(detail(&bound, "announced"), Some("300000"));
        assert_eq!(detail(&bound, "from"), Some("client"));
    }

    #[test]
    fn unknown_packet_line_is_shown_like_any_other() {
        let entry = parse_line(
            9,
            r#"{"ts":"2026-11-29T10:06:00.000000Z","ch":0,"packet":"SSH_FXP_UNKNOWN","type":77,"len":10,"from":"client"}"#,
        );
        assert_eq!(entry.packet, "SSH_FXP_UNKNOWN");
        assert_eq!(detail(&entry, "type"), Some("77"));
    }

    #[test]
    fn a_line_that_is_not_a_journal_line_is_shown_not_dropped() {
        for raw in [
            "not json at all",
            "[1,2,3]",
            "{\"no_packet\":1}",
            "{\"packet\":42}",
            "{",
        ] {
            let entry = parse_line(4, raw);
            assert_eq!(entry.packet, PACKET_UNREADABLE, "{raw}");
            assert_eq!(detail(&entry, "raw"), Some(raw));
        }
    }

    #[test]
    fn whole_journal_is_read_in_order() {
        let text = format!(
            "{HEADER}\n{}\n{}\n",
            r#"{"ts":"2026-11-29T10:05:02.000000Z","ch":0,"packet":"SSH_FXP_INIT","version":3,"server_version":3,"status":"SSH_FX_OK"}"#,
            r#"{"ts":"2026-11-29T10:06:00.000000Z","packet":"VAUBAN_SESSION_END","synthetic":true,"cause":"client_closed","requests":1,"bytes_read":0,"bytes_written":0}"#,
        );
        let journal = parse(text.as_bytes());
        assert_eq!(journal.header.as_ref().unwrap().format, "sftp-jsonl-v1");
        assert!(journal.ends_cleanly);
        let packets: Vec<&str> = journal.entries.iter().map(|e| e.packet.as_str()).collect();
        assert_eq!(packets, ["SSH_FXP_INIT", "VAUBAN_SESSION_END"]);
        assert_eq!(journal.entries[0].line, 2);
        assert_eq!(journal.entries[1].line, 3);
    }

    #[test]
    fn journal_cut_in_the_middle_of_a_line_says_so() {
        let text =
            format!("{HEADER}\n{{\"ts\":\"2026-11-29T10:05:02.000000Z\",\"packet\":\"SSH_FX");
        let journal = parse(text.as_bytes());
        assert!(!journal.ends_cleanly);
        assert_eq!(journal.entries.len(), 1);
        assert_eq!(journal.entries[0].packet, PACKET_UNREADABLE);
    }

    #[test]
    fn journal_without_header_and_empty_journal() {
        let journal = parse(br#"{"ts":"2026-11-29T10:05:02.000000Z","ch":0,"packet":"SSH_FXP_STAT","path":"/a","status":"SSH_FX_OK"}
"#);
        assert!(journal.header.is_none());
        assert_eq!(journal.entries.len(), 1);
        let empty = parse(b"");
        assert!(empty.header.is_none());
        assert!(empty.entries.is_empty());
        assert!(empty.ends_cleanly);
    }

    #[test]
    fn invalid_utf8_does_not_lose_the_line() {
        let mut bytes = format!("{HEADER}\n").into_bytes();
        bytes.extend_from_slice(b"{\"ts\":\"2026-11-29T10:05:02.000000Z\",\"packet\":\"SSH_FXP_STAT\",\"path\":\"/\xff\"}\n");
        let journal = parse(&bytes);
        assert_eq!(journal.entries.len(), 1);
        assert_eq!(journal.entries[0].packet, "SSH_FXP_STAT");
    }

    #[test]
    fn long_value_is_cut_with_a_mark() {
        let long = "a".repeat(MAX_VALUE_CHARS + 50);
        let entry = parse_line(
            2,
            &format!(
                r#"{{"ts":"2026-11-29T10:05:02.000000Z","packet":"SSH_FXP_STAT","path":"/{long}"}}"#
            ),
        );
        let path = detail(&entry, "path").unwrap();
        assert_eq!(path.chars().count(), MAX_VALUE_CHARS + 1);
        assert!(path.ends_with('…'));
    }

    #[test]
    fn integrity_is_the_blake3_of_the_file_against_the_seal() {
        let bytes = b"journal bytes";
        let seal = blake3::hash(bytes).to_hex().to_string();
        assert_eq!(
            check_integrity(bytes, Some(&seal), false),
            Integrity::Verified
        );
        assert_eq!(
            check_integrity(b"journal bytez", Some(&seal), false),
            Integrity::Mismatch
        );
        assert_eq!(check_integrity(bytes, None, false), Integrity::NotSealed);
        assert_eq!(
            check_integrity(bytes, Some(&seal), true),
            Integrity::TooLarge
        );
        for state in [
            Integrity::Verified,
            Integrity::Mismatch,
            Integrity::NotSealed,
            Integrity::TooLarge,
        ] {
            assert!(!state.label().is_empty());
            assert!(!state.class().is_empty());
        }
        assert!(Integrity::Mismatch.label().contains("FAILED"));
    }

    #[test]
    fn forged_journal_fails_the_integrity_check() {
        let sealed = format!(
            "{HEADER}\n{}\n",
            r#"{"ts":"2026-11-29T10:05:05.000000Z","ch":0,"packet":"SSH_FXP_REMOVE","path":"/evidence","status":"SSH_FX_OK"}"#
        );
        let seal = blake3::hash(sealed.as_bytes()).to_hex().to_string();
        let forged = sealed.replace("/evidence", "/harmless");
        assert_eq!(
            check_integrity(forged.as_bytes(), Some(&seal), false),
            Integrity::Mismatch
        );
        // A line removed.
        let shorter = format!("{HEADER}\n");
        assert_eq!(
            check_integrity(shorter.as_bytes(), Some(&seal), false),
            Integrity::Mismatch
        );
    }

    #[test]
    fn pagination_bounds() {
        let entries: Vec<JournalEntry> = (0..PAGE_SIZE * 2 + 5)
            .map(|n| parse_line(n + 2, r#"{"packet":"SSH_FXP_STAT"}"#))
            .collect();
        let (first, page, pages) = page_of(&entries, 1);
        assert_eq!((first.len(), page, pages), (PAGE_SIZE, 1, 3));
        let (last, page, _) = page_of(&entries, 3);
        assert_eq!((last.len(), page), (5, 3));
        // Out of range is brought back in range.
        assert_eq!(page_of(&entries, 0).1, 1);
        assert_eq!(page_of(&entries, 99).1, 3);
        let (none, page, pages) = page_of(&[], 4);
        assert_eq!((none.len(), page, pages), (0, 1, 1));
    }

    proptest! {
        /// No line makes the parser fail, and every line gives one row.
        #[test]
        fn any_line_gives_exactly_one_row(line in ".{0,300}") {
            let entry = parse_line(1, &line);
            prop_assert!(!entry.packet.is_empty());
        }

        /// Any bytes give a journal; the row count is the count of
        /// non-blank lines after the header.
        #[test]
        fn any_bytes_give_a_journal(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
            let journal = parse(&bytes);
            let text = String::from_utf8_lossy(&bytes);
            let non_blank = text.lines().filter(|l| !l.trim().is_empty()).count();
            let expected = non_blank - usize::from(journal.header.is_some());
            prop_assert_eq!(journal.entries.len(), expected);
        }

        /// A valid line keeps its packet name and its status.
        #[test]
        fn valid_line_keeps_packet_and_status(
            packet in "[A-Z_]{1,24}",
            status in "[A-Z_0-9]{1,24}",
            path in "[ -~]{0,60}",
        ) {
            let line = serde_json::json!({
                "ts": "2026-11-29T10:05:02.000000Z",
                "ch": 0,
                "packet": packet,
                "path": path,
                "status": status,
            })
            .to_string();
            let entry = parse_line(2, &line);
            prop_assert_eq!(entry.packet, packet);
            prop_assert_eq!(entry.status, Some(status));
            prop_assert!(entry.details.iter().any(|(k, v)| k == "path" && *v == path));
        }
    }
}
