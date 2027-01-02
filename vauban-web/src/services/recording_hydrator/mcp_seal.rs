//! The seal web puts on an MCP recording its proxy left without one.
//!
//! A proxy seals its recordings when it stops. Killed, it cannot, and the
//! next one may not read a recording back (`file_broker`). Web may: it
//! hashes what the files hold and says that the recording is incomplete.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};

use chrono::DateTime;
use serde_json::{Value, json};
use vauban_web_evidence::hydrator::{FORMAT_MCP_JSONL, IntegrityBundle};

/// The visit's journal, next to `meta.json`.
pub const JOURNAL: &str = "session.mcp.jsonl";
/// Its replay.
pub const CAST: &str = "session.cast";
/// `reason` of the audit line (frozen).
pub const REASON: &str = "proxy_left_no_seal";
/// `sealed_by` of the audit line (frozen): the proxy's own has none.
pub const SEALED_BY: &str = "web";

/// Longest line read for its time.
const MAX_LINE: u64 = 4 << 20;

#[derive(Debug, PartialEq, Eq)]
pub struct Seal {
    pub blake3: String,
    /// `None`: no replay file.
    pub cast_blake3: Option<String>,
    pub bytes: u64,
    /// Whole lines: one cut in the middle is hashed, not counted.
    pub events: u64,
    pub duration_ms: i64,
}

struct Hashing<R> {
    inner: R,
    hasher: blake3::Hasher,
    bytes: u64,
    lines: u64,
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        let got = buf.get(..n).unwrap_or_default();
        self.hasher.update(got);
        self.bytes += n as u64;
        self.lines += got.iter().filter(|b| **b == b'\n').count() as u64;
        Ok(n)
    }
}

fn hashing<R: Read>(inner: R) -> Hashing<R> {
    Hashing {
        inner,
        hasher: blake3::Hasher::new(),
        bytes: 0,
        lines: 0,
    }
}

/// The `ts` of a journal line, in milliseconds.
fn time_of(line: &[u8]) -> Option<i64> {
    let v: Value = serde_json::from_slice(line).ok()?;
    let ts = DateTime::parse_from_rfc3339(v["ts"].as_str()?).ok()?;
    Some(ts.timestamp_millis())
}

/// Read both files from their start, one line at a time.
pub fn read(journal: File, cast: Option<File>) -> io::Result<Seal> {
    let mut lines = BufReader::new(hashing(journal));
    let (mut first, mut last) = (None, None);
    let mut line = Vec::new();
    loop {
        line.clear();
        if lines.by_ref().take(MAX_LINE).read_until(b'\n', &mut line)? == 0 {
            break;
        }
        if let Some(t) = time_of(&line) {
            first.get_or_insert(t);
            last = Some(t);
        }
    }
    let done = lines.into_inner();
    let cast_blake3 = match cast {
        Some(cast) => {
            let mut cast = hashing(cast);
            io::copy(&mut cast, &mut io::sink())?;
            Some(cast.hasher.finalize().to_hex().to_string())
        }
        None => None,
    };
    let duration_ms = match (first, last) {
        (Some(a), Some(b)) => (b - a).max(0),
        _ => 0,
    };
    Ok(Seal {
        blake3: done.hasher.finalize().to_hex().to_string(),
        cast_blake3,
        bytes: done.bytes,
        events: done.lines,
        duration_ms,
    })
}

impl Seal {
    /// The audit line: the fields of the proxy's own `McpRecordingFinalized`,
    /// and who sealed. The replay was not compared with the journal.
    pub fn details(&self, session_id: &str, path: &str, cast_path: &str) -> Value {
        json!({
            "session_id": session_id,
            "path": path,
            "cast_path": cast_path,
            "blake3": self.blake3,
            "cast_blake3": self.cast_blake3,
            "equivalence_verified": false,
            "total_bytes": self.bytes,
            "total_events": self.events,
            "partial": true,
            "reason": REASON,
            "sealed_by": SEALED_BY,
        })
    }

    /// What the recording page shows: a seal, and that it is incomplete.
    pub fn bundle(&self) -> IntegrityBundle {
        IntegrityBundle {
            blake3_hex: self.blake3.clone(),
            size_bytes: i64::try_from(self.bytes).unwrap_or(i64::MAX),
            duration_ms: self.duration_ms,
            event_count: i32::try_from(self.events).ok(),
            format: FORMAT_MCP_JSONL.to_string(),
            width: 0,
            height: 0,
            segment_count: None,
            codec: None,
            incomplete: true,
            replay_blake3: self.cast_blake3.clone(),
            manifest_blake3: None,
            files: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::io::{Seek, Write};

    fn file(content: &[u8]) -> File {
        let mut f = tempfile::tempfile().unwrap();
        f.write_all(content).unwrap();
        f.rewind().unwrap();
        f
    }

    fn hex(content: &[u8]) -> String {
        blake3::hash(content).to_hex().to_string()
    }

    /// A proxy killed while it wrote: the cut line is in the hash, not in
    /// the count.
    #[test]
    fn a_journal_cut_in_the_middle_of_a_line_is_sealed_as_it_is() {
        let journal = b"{\"ts\":\"2026-12-24T10:00:00.250Z\",\"event\":\"session_open\"}\n\
            {\"event\":\"no time\"}\n\
            {\"ts\":\"2026-12-24T10:00:02.750Z\",\"event\":\"ping\"}\n\
            {\"ts\":\"2026-12-24T10:0";
        let seal = read(file(journal), Some(file(b"cast"))).unwrap();
        assert_eq!(
            seal,
            Seal {
                blake3: hex(journal),
                cast_blake3: Some(hex(b"cast")),
                bytes: journal.len() as u64,
                events: 3,
                duration_ms: 2_500,
            }
        );
        let bundle = seal.bundle();
        assert!(bundle.incomplete);
        assert_eq!(bundle.event_count, Some(3));
        assert_eq!(bundle.format, "mcp-jsonl-v1");

        let empty = read(file(b""), None).unwrap();
        assert_eq!((empty.bytes, empty.events, empty.duration_ms), (0, 0, 0));
        assert_eq!((empty.blake3, empty.cast_blake3), (hex(b""), None));
    }

    /// Attack: a line longer than any the proxy writes is read in pieces.
    #[test]
    fn attack_an_endless_line_is_hashed_whole() {
        let mut journal = vec![b'x'; usize::try_from(MAX_LINE).unwrap() * 2 + 7];
        journal.push(b'\n');
        let seal = read(file(&journal), None).unwrap();
        assert_eq!((seal.blake3, seal.events), (hex(&journal), 1));
    }

    /// Wire: the audit line of a seal web made.
    #[test]
    fn wire_the_audit_line_of_a_web_seal_is_frozen() {
        let seal = Seal {
            blake3: "aa".into(),
            cast_blake3: None,
            bytes: 7,
            events: 2,
            duration_ms: 9,
        };
        assert_eq!(
            seal.details("s", "d/session.mcp.jsonl", "d/session.cast")
                .to_string(),
            r#"{"blake3":"aa","cast_blake3":null,"cast_path":"d/session.cast","equivalence_verified":false,"partial":true,"path":"d/session.mcp.jsonl","reason":"proxy_left_no_seal","sealed_by":"web","session_id":"s","total_bytes":7,"total_events":2}"#
        );
    }

    proptest! {
        #[test]
        fn prop_any_file_is_hashed_whole_and_its_lines_counted(
            content in proptest::collection::vec(prop_oneof![Just(b'\n'), any::<u8>()], 0..4096)
        ) {
            let seal = read(file(&content), Some(file(&content))).unwrap();
            prop_assert_eq!(&seal.blake3, &hex(&content));
            prop_assert_eq!(seal.cast_blake3.as_ref(), Some(&seal.blake3));
            prop_assert_eq!(seal.bytes, content.len() as u64);
            prop_assert_eq!(seal.events, content.iter().filter(|b| **b == b'\n').count() as u64);
        }
    }
}
