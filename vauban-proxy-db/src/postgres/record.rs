//! The lines of a PostgreSQL journal.
//!
//! The tracker reports steps and transaction changes; this module
//! writes each as one line of the journal of the connection. What a
//! line may hold is fixed here:
//!
//! - a statement line: `seq`, `ts`, `kind`, `sql` (masked) or
//!   `sql_omitted` (why), `statement`, `duration_us`, `status`,
//!   `code`, `rows`, and for a copy `direction`, `bytes`, `blake3`;
//! - a transaction line: `seq`, `ts`, `kind: "tx"`, `event`,
//!   `after_seq`.
//!
//! An absent field means "not known"; zero means zero. No value, no
//! row, no message of the engine and no data of a copy can reach a
//! line: the events this module is given do not hold any.

use std::time::SystemTime;

use serde_json::{Map, Value, json};

use super::tracker::{CopyDirection, Event, Kind, Sink, TxEvent};
use crate::journal::{Recorder, rfc3339_micros};

/// Longest masked statement written in a line. A longer one is
/// omitted: a line is never cut.
pub const MAX_SQL_CHARS: usize = 8 * 1024;

/// The line of a step.
pub fn statement_line(event: &Event, at: SystemTime) -> Value {
    let mut line = Map::new();
    line.insert("seq".into(), json!(event.seq));
    line.insert("ts".into(), json!(rfc3339_micros(at)));
    let kind = match (event.kind, event.copy.is_some()) {
        (Kind::Query | Kind::Execute, true) => "copy",
        (kind, _) => kind.as_str(),
    };
    line.insert("kind".into(), json!(kind));
    match &event.sql {
        Some(Ok(sql)) if sql.chars().count() <= MAX_SQL_CHARS => {
            line.insert("sql".into(), json!(sql));
        }
        Some(Ok(_)) => {
            line.insert("sql_omitted".into(), json!("too_long"));
        }
        Some(Err(why)) => {
            line.insert("sql_omitted".into(), json!(why.as_str()));
        }
        None => {}
    }
    if let Some(statement) = &event.statement {
        line.insert("statement".into(), json!(statement));
    }
    line.insert(
        "duration_us".into(),
        json!(u64::try_from(event.duration.as_micros()).unwrap_or(u64::MAX)),
    );
    line.insert("status".into(), json!(event.status.as_str()));
    if let Some(code) = event.code {
        line.insert("code".into(), json!(String::from_utf8_lossy(&code)));
    }
    if let Some(rows) = event.rows {
        line.insert("rows".into(), json!(rows));
    }
    if let Some(copy) = event.copy {
        line.insert(
            "direction".into(),
            json!(match copy.direction {
                CopyDirection::In => "in",
                CopyDirection::Out => "out",
            }),
        );
        line.insert("bytes".into(), json!(copy.bytes));
        line.insert(
            "blake3".into(),
            json!(blake3::Hash::from_bytes(copy.blake3).to_hex().to_string()),
        );
    }
    Value::Object(line)
}

/// The line of a transaction change.
pub fn transaction_line(tx: &TxEvent, at: SystemTime) -> Value {
    let mut line = Map::new();
    line.insert("seq".into(), json!(tx.seq));
    line.insert("ts".into(), json!(rfc3339_micros(at)));
    line.insert("kind".into(), json!("tx"));
    line.insert("event".into(), json!(tx.change.as_str()));
    if let Some(after) = tx.after_seq {
        line.insert("after_seq".into(), json!(after));
    }
    Value::Object(line)
}

/// Writes what the tracker reports in the journal of the connection,
/// and shows it to an observer.
pub struct JournalSink {
    pub recorder: Recorder,
    pub observer: std::sync::Arc<dyn Sink>,
}

impl Sink for JournalSink {
    fn record(&self, event: Event) {
        self.recorder
            .append(&statement_line(&event, SystemTime::now()));
        self.observer.record(event);
    }

    fn transaction(&self, tx: TxEvent) {
        self.recorder
            .append(&transaction_line(&tx, SystemTime::now()));
        self.observer.transaction(tx);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::postgres::mask::Omitted;
    use crate::postgres::tracker::{CopyStats, Status, TxChange};
    use std::time::{Duration, UNIX_EPOCH};

    fn event() -> Event {
        Event {
            seq: 7,
            kind: Kind::Query,
            status: Status::Ok,
            code: None,
            rows: None,
            duration: Duration::from_micros(1500),
            copy: None,
            sql: Some(Ok("SELECT ?".into())),
            statement: None,
        }
    }

    fn at() -> SystemTime {
        UNIX_EPOCH + Duration::new(1_797_674_701, 0)
    }

    #[test]
    fn a_statement_line_holds_what_is_known_and_nothing_else() {
        let line = statement_line(&event(), at());
        assert_eq!(
            line,
            json!({
                "seq": 7,
                "ts": "2026-12-19T10:05:01.000000Z",
                "kind": "query",
                "sql": "SELECT ?",
                "duration_us": 1500,
                "status": "ok",
            })
        );
        // Zero is zero; absent is not known.
        let mut zero = event();
        zero.rows = Some(0);
        assert_eq!(statement_line(&zero, at())["rows"], 0);
        assert!(statement_line(&event(), at()).get("rows").is_none());
        assert!(statement_line(&event(), at()).get("code").is_none());
    }

    #[test]
    fn errors_names_and_omissions_are_written_as_such() {
        let mut failed = event();
        failed.status = Status::Error;
        failed.code = Some(*b"22012");
        failed.statement = Some("stmt1".into());
        failed.kind = Kind::Execute;
        failed.sql = None;
        let line = statement_line(&failed, at());
        assert_eq!(line["status"], "error");
        assert_eq!(line["code"], "22012");
        assert_eq!(line["statement"], "stmt1");
        assert_eq!(line["kind"], "execute");
        assert!(line.get("sql").is_none() && line.get("sql_omitted").is_none());

        for (why, text) in [
            (Omitted::TooLong, "too_long"),
            (Omitted::Unterminated, "unterminated"),
            (Omitted::Ambiguous, "ambiguous"),
            (Omitted::Encoding, "encoding"),
        ] {
            let mut omitted = event();
            omitted.sql = Some(Err(why));
            let line = statement_line(&omitted, at());
            assert_eq!(line["sql_omitted"], text);
            assert!(line.get("sql").is_none());
        }
        // A masked text too long for a line is omitted, not cut.
        let mut long = event();
        long.sql = Some(Ok("x".repeat(MAX_SQL_CHARS + 1)));
        let line = statement_line(&long, at());
        assert_eq!(line["sql_omitted"], "too_long");
        assert!(line.get("sql").is_none());
    }

    #[test]
    fn a_copy_line_has_direction_volume_and_hash() {
        let mut copy = event();
        copy.sql = Some(Ok("COPY t FROM STDIN".into()));
        copy.rows = Some(3);
        copy.copy = Some(CopyStats {
            direction: CopyDirection::In,
            bytes: 21,
            blake3: *blake3::hash(b"1\tone\n2\ttwo\n3\tthree\n").as_bytes(),
        });
        let line = statement_line(&copy, at());
        assert_eq!(line["kind"], "copy");
        assert_eq!(line["direction"], "in");
        assert_eq!(line["bytes"], 21);
        assert_eq!(
            line["blake3"],
            blake3::hash(b"1\tone\n2\ttwo\n3\tthree\n")
                .to_hex()
                .to_string()
        );
        assert_eq!(line["rows"], 3);
    }

    #[test]
    fn a_transaction_line_says_what_happened_and_after_what() {
        let line = transaction_line(
            &TxEvent {
                seq: 9,
                change: TxChange::Commit,
                after_seq: Some(8),
            },
            at(),
        );
        assert_eq!(
            line,
            json!({
                "seq": 9,
                "ts": "2026-12-19T10:05:01.000000Z",
                "kind": "tx",
                "event": "commit",
                "after_seq": 8,
            })
        );
        let unknown = transaction_line(
            &TxEvent {
                seq: 1,
                change: TxChange::Unknown,
                after_seq: None,
            },
            at(),
        );
        assert_eq!(unknown["event"], "unknown");
        assert!(unknown.get("after_seq").is_none());
    }
}
