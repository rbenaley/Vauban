//! Reading the journal of a SQL connection
//! (`session.mysql.jsonl`, `session.postgres.jsonl`).
//!
//! The journal is evidence written by vauban-proxy-db: one JSON object
//! per line, the header first. This module turns its lines into rows
//! for the journal page, and filters them. Pure: bytes in, rows out.
//!
//! The text of a statement was masked by the proxy before it was
//! written; this page shows what the journal holds and never tries to
//! complete it. Every value is data: the rows carry plain strings,
//! and the template escapes them. A line that cannot be read is shown
//! as such, never dropped.

use chrono::{DateTime, Utc};
use serde_json::Value;

pub use super::sftp_journal::{Integrity, MAX_JOURNAL_BYTES, PAGE_SIZE, check_integrity};

/// Longest value shown in a cell; a longer one is cut with a mark.
pub const MAX_VALUE_CHARS: usize = 2048;

/// Kind given to a line that is not a JSON object of the journal.
pub const KIND_UNREADABLE: &str = "unreadable line";

/// The first line of a journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlHeader {
    pub format: String,
    pub engine: Option<String>,
    pub route: Option<String>,
    pub role: Option<String>,
    pub database: Option<String>,
    pub started: Option<DateTime<Utc>>,
}

/// One line of the journal, ready to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlEntry {
    /// Line number in the file, from 1.
    pub line: usize,
    pub seq: Option<u64>,
    pub ts: Option<DateTime<Utc>>,
    /// `query`, `prepare`, `execute`, `copy`, `tx`, `end`, ...
    pub kind: String,
    /// The statement, masked by the proxy.
    pub sql: Option<String>,
    /// Why the statement is not in the journal.
    pub sql_omitted: Option<String>,
    pub status: Option<String>,
    /// Written by the proxy itself, not the report of a statement.
    pub synthetic: bool,
    /// Everything else the line carries, in a fixed order, as text.
    pub details: Vec<(String, String)>,
}

impl SqlEntry {
    /// Badge of the status cell.
    pub fn status_class(&self) -> &'static str {
        match self.status.as_deref() {
            Some("ok") => "bg-green-100 text-green-800 dark:bg-green-900/50 dark:text-green-300",
            Some("error") => "bg-red-100 text-red-800 dark:bg-red-900/50 dark:text-red-300",
            _ => "bg-gray-100 text-gray-800 dark:bg-gray-700 dark:text-gray-300",
        }
    }

    pub fn is_error(&self) -> bool {
        self.status.as_deref() == Some("error")
    }

    pub fn is_transaction(&self) -> bool {
        self.kind == "tx"
    }
}

/// Fields shown in the details cell, in this order.
const KNOWN_ORDER: [&str; 13] = [
    "statement",
    "event",
    "after_seq",
    "duration_us",
    "code",
    "rows",
    "direction",
    "bytes",
    "blake3",
    "cause",
    "bound",
    "bytes_to_engine",
    "bytes_to_client",
];

/// Fields that have a column of their own.
const COLUMN_FIELDS: [&str; 8] = [
    "seq",
    "ts",
    "kind",
    "sql",
    "sql_omitted",
    "status",
    "synthetic",
    "ch",
];

fn cut(text: String) -> String {
    if text.chars().count() <= MAX_VALUE_CHARS {
        return text;
    }
    let mut out: String = text.chars().take(MAX_VALUE_CHARS).collect();
    out.push('…');
    out
}

fn value_text(value: &Value) -> String {
    cut(match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    })
}

fn text_of(object: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    object
        .get(key)
        .and_then(Value::as_str)
        .map(|s| cut(s.to_string()))
}

fn parse_ts(value: Option<&Value>) -> Option<DateTime<Utc>> {
    value
        .and_then(Value::as_str)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
}

/// Read the header line. `None` when the first line is not a header.
pub fn parse_header(line: &str) -> Option<SqlHeader> {
    let value: Value = serde_json::from_str(line).ok()?;
    let object = value.as_object()?;
    Some(SqlHeader {
        format: object.get("format")?.as_str()?.to_string(),
        engine: text_of(object, "engine"),
        route: text_of(object, "route"),
        role: text_of(object, "role"),
        database: text_of(object, "database"),
        started: parse_ts(object.get("started")),
    })
}

/// Read one line. Never fails: a line that is not a line of the
/// journal becomes an entry that says so and shows what was there.
pub fn parse_line(line_number: usize, line: &str) -> SqlEntry {
    let unreadable = || SqlEntry {
        line: line_number,
        seq: None,
        ts: None,
        kind: KIND_UNREADABLE.to_string(),
        sql: None,
        sql_omitted: None,
        status: None,
        synthetic: false,
        details: vec![("raw".to_string(), cut(line.to_string()))],
    };
    let Ok(Value::Object(object)) = serde_json::from_str::<Value>(line) else {
        return unreadable();
    };
    let synthetic = object
        .get("synthetic")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let kind = match text_of(&object, "kind") {
        Some(kind) => kind,
        // A line of the proxy about a bound has no kind of its own.
        None if synthetic => "proxy".to_string(),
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
    SqlEntry {
        line: line_number,
        seq: object.get("seq").and_then(Value::as_u64),
        ts: parse_ts(object.get("ts")),
        kind,
        sql: text_of(&object, "sql"),
        sql_omitted: text_of(&object, "sql_omitted"),
        status: text_of(&object, "status"),
        synthetic,
        details,
    }
}

/// A journal, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlJournal {
    pub header: Option<SqlHeader>,
    pub entries: Vec<SqlEntry>,
    /// The file ends with a complete line.
    pub ends_cleanly: bool,
}

/// Read a whole journal. Bytes that are not UTF-8 are replaced, so the
/// line that holds them is still shown.
pub fn parse(bytes: &[u8]) -> SqlJournal {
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
    SqlJournal {
        header,
        entries,
        ends_cleanly,
    }
}

/// Which lines the page shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Only {
    #[default]
    All,
    /// Statements that the engine answered with an error.
    Errors,
    /// Transaction lines.
    Transactions,
    /// Copies.
    Copies,
}

impl Only {
    /// Exact match only; anything else is "all".
    pub fn parse(value: &str) -> Self {
        match value {
            "errors" => Only::Errors,
            "tx" => Only::Transactions,
            "copy" => Only::Copies,
            _ => Only::All,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Only::All => "",
            Only::Errors => "errors",
            Only::Transactions => "tx",
            Only::Copies => "copy",
        }
    }
}

/// Longest search text taken from the query string.
pub const MAX_SEARCH_CHARS: usize = 128;

/// The filter of the page.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Filter {
    pub only: Only,
    /// Text looked for in the masked statement and in the name of a
    /// prepared statement, without case.
    pub search: String,
}

impl Filter {
    pub fn new(only: Option<&str>, search: Option<&str>) -> Self {
        Self {
            only: only.map(Only::parse).unwrap_or_default(),
            search: search
                .unwrap_or_default()
                .trim()
                .chars()
                .take(MAX_SEARCH_CHARS)
                .collect(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.only == Only::All && self.search.is_empty()
    }

    fn keeps(&self, entry: &SqlEntry) -> bool {
        let kind_ok = match self.only {
            Only::All => true,
            Only::Errors => entry.is_error(),
            Only::Transactions => entry.is_transaction(),
            Only::Copies => entry.kind == "copy",
        };
        if !kind_ok {
            return false;
        }
        if self.search.is_empty() {
            return true;
        }
        let needle = self.search.to_lowercase();
        entry
            .sql
            .as_deref()
            .is_some_and(|sql| sql.to_lowercase().contains(&needle))
            || entry
                .details
                .iter()
                .any(|(key, value)| key == "statement" && value.to_lowercase().contains(&needle))
    }

    /// The entries the filter keeps, in the order of the journal.
    pub fn apply(&self, entries: Vec<SqlEntry>) -> Vec<SqlEntry> {
        if self.is_empty() {
            return entries;
        }
        entries.into_iter().filter(|e| self.keeps(e)).collect()
    }
}

/// The slice of entries of a page (from 1) and the number of pages.
pub fn page_of(entries: &[SqlEntry], page: usize) -> (&[SqlEntry], usize, usize) {
    let pages = entries.len().div_ceil(PAGE_SIZE).max(1);
    let page = page.clamp(1, pages);
    let start = (page - 1) * PAGE_SIZE;
    let end = (start + PAGE_SIZE).min(entries.len());
    (&entries[start..end], page, pages)
}

#[cfg(test)]
mod tests {
    use super::*;

    const JOURNAL: &str = concat!(
        r#"{"format":"postgres-jsonl-v1","engine":"postgres","route":"direct_tls","session_id":"s","transport_id":"t","mandate_id":"m","user_id":"u","asset_id":"a","role":"app_ro","database":"appdb","started":"2026-12-19T10:05:01.000000Z"}"#,
        "\n",
        r#"{"seq":1,"ts":"2026-12-19T10:05:02.000000Z","kind":"query","sql":"BEGIN;","duration_us":120,"status":"ok"}"#,
        "\n",
        r#"{"seq":2,"ts":"2026-12-19T10:05:02.100000Z","kind":"tx","event":"begin","after_seq":1}"#,
        "\n",
        r#"{"seq":3,"ts":"2026-12-19T10:05:03.000000Z","kind":"query","sql":"UPDATE people SET salary = ? WHERE email = '?';","duration_us":900,"status":"ok","rows":1}"#,
        "\n",
        r#"{"seq":4,"ts":"2026-12-19T10:05:04.000000Z","kind":"query","sql":"SELECT ?/?;","duration_us":50,"status":"error","code":"22012"}"#,
        "\n",
        r#"{"seq":5,"ts":"2026-12-19T10:05:05.000000Z","kind":"copy","sql":"COPY people FROM STDIN;","duration_us":70,"status":"ok","rows":2,"direction":"in","bytes":40,"blake3":"ab12"}"#,
        "\n",
        r#"{"seq":6,"ts":"2026-12-19T10:05:06.000000Z","kind":"execute","statement":"Stmt_People","duration_us":10,"status":"ok"}"#,
        "\n",
        r#"{"seq":7,"ts":"2026-12-19T10:05:07.000000Z","kind":"query","sql_omitted":"ambiguous","duration_us":10,"status":"ok"}"#,
        "\n",
        r#"{"bound":"journal_size","synthetic":true,"ts":"2026-12-19T10:05:08.000000Z"}"#,
        "\n",
        r#"{"synthetic":true,"kind":"end","ts":"2026-12-19T10:05:09.000000Z","cause":"client_closed","bytes_to_engine":120,"bytes_to_client":4096}"#,
        "\n",
    );

    #[test]
    fn a_journal_is_read_line_by_line() {
        let journal = parse(JOURNAL.as_bytes());
        let header = journal.header.expect("header");
        assert_eq!(header.format, "postgres-jsonl-v1");
        assert_eq!(header.route.as_deref(), Some("direct_tls"));
        assert_eq!(header.role.as_deref(), Some("app_ro"));
        assert_eq!(header.database.as_deref(), Some("appdb"));
        assert!(header.started.is_some());
        assert!(journal.ends_cleanly);
        assert_eq!(journal.entries.len(), 9);

        let update = &journal.entries[2];
        assert_eq!((update.line, update.seq), (4, Some(3)));
        assert_eq!(update.kind, "query");
        assert_eq!(
            update.sql.as_deref(),
            Some("UPDATE people SET salary = ? WHERE email = '?';")
        );
        assert_eq!(update.status.as_deref(), Some("ok"));
        assert!(
            update
                .details
                .contains(&("rows".to_string(), "1".to_string()))
        );

        let failed = &journal.entries[3];
        assert!(failed.is_error());
        assert!(
            failed
                .details
                .contains(&("code".to_string(), "22012".to_string()))
        );

        let tx = &journal.entries[1];
        assert!(tx.is_transaction());
        assert_eq!(
            tx.details,
            vec![
                ("event".to_string(), "begin".to_string()),
                ("after_seq".to_string(), "1".to_string())
            ]
        );
        let omitted = &journal.entries[6];
        assert_eq!(omitted.sql, None);
        assert_eq!(omitted.sql_omitted.as_deref(), Some("ambiguous"));

        // Lines of the proxy.
        let bound = &journal.entries[7];
        assert!(bound.synthetic);
        assert_eq!(bound.kind, "proxy");
        let end = journal.entries.last().unwrap();
        assert!(end.synthetic);
        assert_eq!(end.kind, "end");
        assert!(
            end.details
                .contains(&("cause".to_string(), "client_closed".to_string()))
        );
    }

    /// A line that is not a line of the journal is shown, never
    /// dropped; a journal cut in a line says so.
    #[test]
    fn attack_unreadable_lines_are_shown_and_a_cut_journal_is_told() {
        let text = format!(
            "{}not json at all\n[1,2,3]\n{{\"no_kind\":true}}\n{{\"seq\":9,\"kind\":\"query\",\"sql\":\"SEL",
            JOURNAL.lines().next().unwrap().to_owned() + "\n"
        );
        let journal = parse(text.as_bytes());
        assert!(!journal.ends_cleanly);
        assert_eq!(journal.entries.len(), 4);
        for entry in &journal.entries {
            assert_eq!(entry.kind, KIND_UNREADABLE);
            assert_eq!(entry.details[0].0, "raw");
        }
        // No header: every line is an entry.
        let journal = parse(b"garbage\n");
        assert!(journal.header.is_none());
        assert_eq!(journal.entries.len(), 1);
        // Bytes that are not UTF-8 do not hide the line.
        let journal = parse(b"\xff\xfe\n");
        assert_eq!(journal.entries.len(), 1);
    }

    #[test]
    fn attack_long_and_unknown_values_are_bounded_and_shown() {
        let long = "x".repeat(MAX_VALUE_CHARS * 2);
        let line = format!(
            r#"{{"seq":1,"kind":"query","sql":"{long}","status":"ok","zz_new_field":"<script>alert(1)</script>"}}"#
        );
        let entry = parse_line(2, &line);
        let sql = entry.sql.unwrap();
        assert_eq!(sql.chars().count(), MAX_VALUE_CHARS + 1);
        assert!(sql.ends_with('…'));
        // An unknown field is shown as text, with the others.
        assert!(entry.details.contains(&(
            "zz_new_field".to_string(),
            "<script>alert(1)</script>".to_string()
        )));
    }

    #[test]
    fn the_filter_keeps_what_it_names() {
        let entries = parse(JOURNAL.as_bytes()).entries;
        let kept = |only: Option<&str>, search: Option<&str>| -> Vec<u64> {
            Filter::new(only, search)
                .apply(entries.clone())
                .iter()
                .filter_map(|e| e.seq)
                .collect()
        };
        assert_eq!(kept(None, None).len(), 7);
        assert_eq!(kept(Some("errors"), None), vec![4]);
        assert_eq!(kept(Some("tx"), None), vec![2]);
        assert_eq!(kept(Some("copy"), None), vec![5]);
        // Search: the masked statement and the statement name, without
        // case; the two conditions hold together.
        assert_eq!(kept(None, Some("people")), vec![3, 5, 6]);
        assert_eq!(kept(None, Some("  UPDATE ")), vec![3]);
        assert_eq!(kept(Some("copy"), Some("people")), vec![5]);
        assert_eq!(kept(Some("errors"), Some("people")), Vec::<u64>::new());
        // An unknown value of `only` is no filter.
        assert_eq!(kept(Some("drop table"), None).len(), 7);
        assert!(Filter::new(Some("x"), Some("   ")).is_empty());
        // The search text is bounded.
        let filter = Filter::new(None, Some(&"a".repeat(MAX_SEARCH_CHARS * 3)));
        assert_eq!(filter.search.chars().count(), MAX_SEARCH_CHARS);
        for only in [Only::All, Only::Errors, Only::Transactions, Only::Copies] {
            assert_eq!(Only::parse(only.as_str()), only);
        }
    }

    #[test]
    fn pages_are_cut_and_clamped() {
        let entries: Vec<SqlEntry> = (0..(PAGE_SIZE * 2 + 5))
            .map(|i| parse_line(i + 2, r#"{"seq":1,"kind":"query","status":"ok"}"#))
            .collect();
        let (slice, page, pages) = page_of(&entries, 1);
        assert_eq!((slice.len(), page, pages), (PAGE_SIZE, 1, 3));
        let (slice, page, _) = page_of(&entries, 3);
        assert_eq!((slice.len(), page), (5, 3));
        let (_, page, _) = page_of(&entries, 99);
        assert_eq!(page, 3);
        let (_, page, _) = page_of(&entries, 0);
        assert_eq!(page, 1);
        let (slice, page, pages) = page_of(&[], 4);
        assert_eq!((slice.len(), page, pages), (0, 1, 1));
    }

    #[test]
    fn the_seal_is_checked_as_for_any_journal() {
        let sealed = blake3::hash(JOURNAL.as_bytes()).to_hex().to_string();
        assert_eq!(
            check_integrity(JOURNAL.as_bytes(), Some(&sealed), false),
            Integrity::Verified
        );
        let mut altered = JOURNAL.as_bytes().to_vec();
        altered[200] ^= 1;
        assert_eq!(
            check_integrity(&altered, Some(&sealed), false),
            Integrity::Mismatch
        );
        assert_eq!(
            check_integrity(JOURNAL.as_bytes(), None, false),
            Integrity::NotSealed
        );
        assert_eq!(
            check_integrity(JOURNAL.as_bytes(), Some(&sealed), true),
            Integrity::TooLarge
        );
    }
}
