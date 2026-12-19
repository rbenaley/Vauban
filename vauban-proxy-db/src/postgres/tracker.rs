//! What a PostgreSQL connection did, statement by statement.
//!
//! The relay carries messages without understanding SQL. This module
//! watches their tags go by, in both directions, and pairs each
//! request with its outcome: a simple query with the results up to
//! `ReadyForQuery`; each step of the extended protocol with its
//! completion; an error with the steps it cancels up to the `Sync`
//! that ends them; a `COPY` with its direction, its volume and the
//! BLAKE3 of what it carried.
//!
//! What it produces is metadata: a kind, a status, an error code, a
//! row count, a duration, the name of a prepared statement, and the
//! text of a statement **after masking** ([`super::mask`]): its
//! shape, without a constant or a comment. A text that cannot be
//! masked with certainty is omitted, with the reason. The values
//! bound to a prepared statement, the rows of a result and the data
//! of a copy are never read.
//!
//! It also follows the transaction: a successful statement is not a
//! commit. The status the engine reports with each `ReadyForQuery`
//! says when a transaction began and how it ended; one that is still
//! open when the connection ends has an unknown outcome.
//!
//! It never decides what the relay does: when the two
//! directions stop agreeing with the protocol it marks what it holds
//! as unknown, waits for the dialogue to reach a quiet point, and
//! starts again. It holds a bounded number of pending steps.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use super::mask::{self, Omitted};

/// Portals whose statement is remembered, at most.
pub const MAX_PORTALS: usize = 256;

/// Longest name of a statement or of a portal that is kept.
pub const MAX_NAME_CHARS: usize = 64;

/// Steps waiting for their outcome, at most. A client that pipelines
/// more than this without reading is not followed until it stops.
pub const MAX_PENDING: usize = 4096;

/// What kind of step an event is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A simple query: one message, any number of statements.
    Query,
    Prepare,
    Bind,
    Describe,
    Execute,
    Close,
    /// The legacy function call message.
    FunctionCall,
}

impl Kind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Kind::Query => "query",
            Kind::Prepare => "prepare",
            Kind::Bind => "bind",
            Kind::Describe => "describe",
            Kind::Execute => "execute",
            Kind::Close => "close",
            Kind::FunctionCall => "other",
        }
    }
}

/// How a step ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Status {
    Ok,
    /// The engine answered with an error.
    Error,
    /// Never run: an earlier step of the same batch failed.
    Skipped,
    /// The outcome could not be paired with the step.
    Unknown,
}

impl Status {
    pub const fn as_str(self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::Error => "error",
            Status::Skipped => "skipped",
            Status::Unknown => "unknown",
        }
    }
}

/// Which way a `COPY` carried data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CopyDirection {
    /// From the client to the engine (`COPY ... FROM STDIN`).
    In,
    /// From the engine to the client (`COPY ... TO STDOUT`).
    Out,
}

/// What a `COPY` carried. Never its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyStats {
    pub direction: CopyDirection,
    pub bytes: u64,
    pub blake3: [u8; 32],
}

/// One step and its outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// Order of the step in the connection, from 1.
    pub seq: u64,
    pub kind: Kind,
    pub status: Status,
    /// SQLSTATE of the error, when there was one.
    pub code: Option<[u8; 5]>,
    /// Rows of the last result, when the engine gave a count.
    pub rows: Option<u64>,
    pub duration: Duration,
    pub copy: Option<CopyStats>,
    /// The statement, masked; or why it is not written. Absent for a
    /// step that carries no statement text.
    pub sql: Option<Result<String, Omitted>>,
    /// Name of the prepared statement the step is about, when it has
    /// one.
    pub statement: Option<String>,
}

/// How a transaction moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TxChange {
    Begin,
    Commit,
    Rollback,
    /// It ended, or the connection did, and how cannot be told.
    Unknown,
}

impl TxChange {
    pub const fn as_str(self) -> &'static str {
        match self {
            TxChange::Begin => "begin",
            TxChange::Commit => "commit",
            TxChange::Rollback => "rollback",
            TxChange::Unknown => "unknown",
        }
    }
}

/// A transaction began or ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxEvent {
    pub seq: u64,
    pub change: TxChange,
    /// The step after which it happened, when one is known.
    pub after_seq: Option<u64>,
}

/// Who receives the events.
pub trait Sink: Send + Sync + 'static {
    fn record(&self, event: Event);

    /// A transaction began or ended. Ignored by default.
    fn transaction(&self, _tx: TxEvent) {}
}

/// A sink that keeps nothing.
pub struct NoSink;

impl Sink for NoSink {
    fn record(&self, _event: Event) {}
}

struct Unit {
    seq: u64,
    kind: Kind,
    started: Instant,
    code: Option<[u8; 5]>,
    rows: Option<u64>,
    copy: Option<CopyStats>,
    sql: Option<Result<String, Omitted>>,
    statement: Option<String>,
}

/// The first NUL-terminated string of a body, and what follows it.
fn cstring(body: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = body.iter().position(|b| *b == 0)?;
    Some((&body[..end], &body[end + 1..]))
}

/// A name worth keeping: text, not empty (the unnamed statement has
/// no name), and short.
fn name(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    (!text.is_empty()
        && text.chars().count() <= MAX_NAME_CHARS
        && !text.chars().any(char::is_control))
    .then(|| text.to_string())
}

/// What the last command said about its transaction.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LastCommand {
    Commit,
    Rollback,
    Other,
}

enum Slot {
    Unit(Unit),
    /// The `Sync` that ends a batch of the extended protocol.
    Sync,
}

struct ActiveCopy {
    direction: CopyDirection,
    bytes: u64,
    hasher: blake3::Hasher,
}

/// The pairing of requests and outcomes of one connection.
pub struct Tracker {
    pending: VecDeque<Slot>,
    /// `ReadyForQuery` still owed by the engine.
    awaiting_ready: u64,
    /// An extended batch failed: its remaining steps are skipped.
    failing: bool,
    /// The dialogue is not followed until it is quiet again.
    lost: bool,
    copy: Option<ActiveCopy>,
    seq: u64,
    /// Last transaction status the engine reported.
    transaction: u8,
    /// The statement each open portal runs, by portal name (the
    /// unnamed portal is the empty name).
    portals: HashMap<String, Option<String>>,
    /// Sequence of the last step that got an outcome.
    last_completed: Option<u64>,
    /// What the last completed command was, for the transaction.
    last_command: LastCommand,
}

impl Default for Tracker {
    fn default() -> Self {
        Self::new()
    }
}

impl Tracker {
    pub fn new() -> Self {
        Self {
            pending: VecDeque::new(),
            awaiting_ready: 0,
            failing: false,
            lost: false,
            copy: None,
            seq: 0,
            transaction: b'I',
            portals: HashMap::new(),
            last_completed: None,
            last_command: LastCommand::Other,
        }
    }

    /// Steps waiting for their outcome.
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// True while the dialogue is not followed.
    pub fn is_lost(&self) -> bool {
        self.lost
    }

    /// Last transaction status: `I` idle, `T` in a transaction, `E`
    /// in a failed transaction.
    pub fn transaction(&self) -> u8 {
        self.transaction
    }

    fn emit(sink: &dyn Sink, unit: Unit, status: Status, now: Instant) {
        sink.record(Event {
            seq: unit.seq,
            kind: unit.kind,
            status,
            code: unit.code,
            rows: unit.rows,
            duration: now.saturating_duration_since(unit.started),
            copy: unit.copy,
            sql: unit.sql,
            statement: unit.statement,
        });
    }

    /// Stop following: what is held ends as unknown.
    fn lose(&mut self, sink: &dyn Sink, now: Instant) {
        self.lost = true;
        self.failing = false;
        self.copy = None;
        for slot in self.pending.drain(..) {
            if let Slot::Unit(unit) = slot {
                Self::emit(sink, unit, Status::Unknown, now);
            }
        }
    }

    fn push(
        &mut self,
        kind: Kind,
        sql: Option<Result<String, Omitted>>,
        statement: Option<String>,
        sink: &dyn Sink,
        now: Instant,
    ) {
        self.seq += 1;
        if self.lost {
            return;
        }
        if self.pending.len() >= MAX_PENDING {
            self.lose(sink, now);
            return;
        }
        self.pending.push_back(Slot::Unit(Unit {
            seq: self.seq,
            kind,
            started: now,
            code: None,
            rows: None,
            copy: None,
            sql,
            statement,
        }));
    }

    /// Mask the text of a statement as the client sent it. A body the
    /// relay did not read (too large to hold) is omitted as such.
    fn masked(text: Option<&[u8]>) -> Option<Result<String, Omitted>> {
        Some(match text {
            Some(text) => mask::mask_bytes(text),
            None => Err(Omitted::TooLong),
        })
    }

    /// A message the client sent: its tag, and its body when the relay
    /// read it. Only the statement text and the names are looked at;
    /// the values bound to a statement are not.
    pub fn client(&mut self, tag: u8, body: Option<&[u8]>, sink: &dyn Sink, now: Instant) {
        match tag {
            b'Q' => {
                let text = body.and_then(|b| cstring(b).map(|(text, _)| text));
                let sql = Self::masked(body.is_some().then_some(text).flatten());
                self.push(Kind::Query, sql, None, sink, now);
                self.awaiting_ready += 1;
            }
            b'P' => {
                // Statement name, then the text.
                let parsed = body.and_then(cstring);
                let statement = parsed.and_then(|(n, _)| name(n));
                let text = parsed.and_then(|(_, rest)| cstring(rest).map(|(text, _)| text));
                let sql = Self::masked(body.is_some().then_some(text).flatten());
                self.push(Kind::Prepare, sql, statement, sink, now);
            }
            b'B' => {
                // Portal name, then statement name; the values follow
                // and are not read.
                let parsed = body.and_then(cstring);
                let statement = parsed
                    .and_then(|(_, rest)| cstring(rest))
                    .and_then(|(n, _)| name(n));
                if let Some((portal, _)) = parsed
                    && let Ok(portal) = std::str::from_utf8(portal)
                    && portal.chars().count() <= MAX_NAME_CHARS
                {
                    if self.portals.len() >= MAX_PORTALS && !self.portals.contains_key(portal) {
                        // Forgetting is safe: an execution then names
                        // no statement.
                        self.portals.clear();
                    }
                    self.portals.insert(portal.to_string(), statement.clone());
                }
                self.push(Kind::Bind, None, statement, sink, now);
            }
            b'D' => {
                // `S` and a statement name, or `P` and a portal name.
                let statement = match body {
                    Some([b'S', rest @ ..]) => cstring(rest).and_then(|(n, _)| name(n)),
                    Some([b'P', rest @ ..]) => self.statement_of_portal(rest),
                    _ => None,
                };
                self.push(Kind::Describe, None, statement, sink, now);
            }
            b'E' => {
                let statement = body.and_then(|b| self.statement_of_portal(b));
                self.push(Kind::Execute, None, statement, sink, now);
            }
            b'C' => {
                let statement = match body {
                    Some([b'S', rest @ ..]) => cstring(rest).and_then(|(n, _)| name(n)),
                    Some([b'P', rest @ ..]) => {
                        let statement = self.statement_of_portal(rest);
                        if let Some((portal, _)) = cstring(rest)
                            && let Ok(portal) = std::str::from_utf8(portal)
                        {
                            self.portals.remove(portal);
                        }
                        statement
                    }
                    _ => None,
                };
                self.push(Kind::Close, None, statement, sink, now);
            }
            b'F' => {
                self.push(Kind::FunctionCall, None, None, sink, now);
                self.awaiting_ready += 1;
            }
            b'S' => {
                self.awaiting_ready += 1;
                if !self.lost {
                    if self.pending.len() >= MAX_PENDING {
                        self.lose(sink, now);
                    } else {
                        self.pending.push_back(Slot::Sync);
                    }
                }
            }
            // Flush, Terminate, and the messages of a copy.
            _ => {}
        }
    }

    /// The statement a portal runs, from the body that names the
    /// portal first.
    fn statement_of_portal(&self, body: &[u8]) -> Option<String> {
        let (portal, _) = cstring(body)?;
        self.portals
            .get(std::str::from_utf8(portal).ok()?)
            .cloned()
            .flatten()
    }

    /// Bytes of a `CopyData` body, from the side that sent it.
    pub fn copy_data(&mut self, from_client: bool, chunk: &[u8]) {
        if let Some(copy) = self.copy.as_mut() {
            let counts = match copy.direction {
                CopyDirection::In => from_client,
                CopyDirection::Out => !from_client,
            };
            if counts {
                copy.bytes += chunk.len() as u64;
                copy.hasher.update(chunk);
            }
        }
    }

    fn front_kind(&self) -> Option<Kind> {
        match self.pending.front() {
            Some(Slot::Unit(unit)) => Some(unit.kind),
            _ => None,
        }
    }

    fn front_mut(&mut self) -> Option<&mut Unit> {
        match self.pending.front_mut() {
            Some(Slot::Unit(unit)) => Some(unit),
            _ => None,
        }
    }

    /// Complete the front step, which must be of `kind`.
    fn complete(&mut self, kind: Kind, status: Status, sink: &dyn Sink, now: Instant) {
        if self.front_kind() != Some(kind) {
            self.lose(sink, now);
            return;
        }
        if let Some(Slot::Unit(unit)) = self.pending.pop_front() {
            self.last_completed = Some(unit.seq);
            Self::emit(sink, unit, status, now);
        }
    }

    /// The copy that just ended goes to the step that ran it.
    fn close_copy(&mut self) {
        if let Some(copy) = self.copy.take() {
            let stats = CopyStats {
                direction: copy.direction,
                bytes: copy.bytes,
                blake3: *copy.hasher.finalize().as_bytes(),
            };
            if let Some(unit) = self.front_mut() {
                unit.copy = Some(stats);
            }
        }
    }

    /// A message the engine sent: its tag, and its body when the relay
    /// read it (small `CommandComplete`, `ErrorResponse`,
    /// `ReadyForQuery`).
    pub fn server(&mut self, tag: u8, body: Option<&[u8]>, sink: &dyn Sink, now: Instant) {
        if tag == b'Z' {
            let before = self.transaction;
            if let Some(&[status]) = body {
                self.transaction = status;
            }
            self.ready(sink, now);
            self.transaction_moved(before, sink);
            return;
        }
        if tag == b'C' {
            // What the command was, for the transaction it is in. A
            // commit asked in a failed transaction answers ROLLBACK.
            self.last_command = match body.and_then(|b| b.strip_suffix(&[0])) {
                Some(b"COMMIT") => LastCommand::Commit,
                Some(b"ROLLBACK") => LastCommand::Rollback,
                _ => LastCommand::Other,
            };
        }
        if self.lost {
            return;
        }
        match tag {
            b'1' => self.complete(Kind::Prepare, Status::Ok, sink, now),
            b'2' => self.complete(Kind::Bind, Status::Ok, sink, now),
            b'3' => self.complete(Kind::Close, Status::Ok, sink, now),
            // RowDescription and NoData end a Describe; inside a
            // simple query or an execution they are part of a result.
            b'T' | b'n' => {
                if self.front_kind() == Some(Kind::Describe) {
                    self.complete(Kind::Describe, Status::Ok, sink, now);
                }
            }
            b'C' | b'I' | b's' => {
                self.close_copy();
                let rows = body.and_then(super::wire::command_rows);
                match self.front_kind() {
                    Some(Kind::Query) => {
                        if let Some(unit) = self.front_mut() {
                            unit.rows = rows.or(unit.rows);
                        }
                    }
                    Some(Kind::Execute) => {
                        if let Some(unit) = self.front_mut() {
                            unit.rows = rows;
                        }
                        self.complete(Kind::Execute, Status::Ok, sink, now);
                    }
                    _ => self.lose(sink, now),
                }
            }
            b'V' => self.complete(Kind::FunctionCall, Status::Ok, sink, now),
            b'G' | b'H' => {
                if matches!(self.front_kind(), Some(Kind::Query | Kind::Execute)) {
                    self.copy = Some(ActiveCopy {
                        direction: if tag == b'G' {
                            CopyDirection::In
                        } else {
                            CopyDirection::Out
                        },
                        bytes: 0,
                        hasher: blake3::Hasher::new(),
                    });
                } else {
                    self.lose(sink, now);
                }
            }
            b'E' => {
                let code = body.and_then(super::wire::sqlstate);
                // A copy that fails is still what the step carried.
                self.close_copy();
                match self.front_kind() {
                    // Stays until its ReadyForQuery.
                    Some(Kind::Query | Kind::FunctionCall) => {
                        if let Some(unit) = self.front_mut() {
                            unit.code = code;
                        }
                    }
                    Some(kind) => {
                        if let Some(unit) = self.front_mut() {
                            unit.code = code;
                        }
                        self.complete(kind, Status::Error, sink, now);
                        self.failing = true;
                    }
                    // An error nothing asked for: the engine is
                    // closing, or a Sync alone failed.
                    None => {}
                }
            }
            // Rows, notices, notifications, parameter changes, the
            // description of parameters, the data of a copy.
            _ => {}
        }
    }

    /// The status of the transaction after a `ReadyForQuery`, compared
    /// with the one before: a transaction began, or ended. How it
    /// ended is what the last command said, never a guess.
    fn transaction_moved(&mut self, before: u8, sink: &dyn Sink) {
        let open = |status: u8| matches!(status, b'T' | b'E');
        let change = match (open(before), open(self.transaction)) {
            (false, true) => Some(TxChange::Begin),
            (true, false) => Some(match self.last_command {
                LastCommand::Commit => TxChange::Commit,
                LastCommand::Rollback => TxChange::Rollback,
                LastCommand::Other => TxChange::Unknown,
            }),
            _ => None,
        };
        self.last_command = LastCommand::Other;
        if let Some(change) = change {
            self.seq += 1;
            sink.transaction(TxEvent {
                seq: self.seq,
                change,
                after_seq: self.last_completed,
            });
        }
    }

    /// `ReadyForQuery`: the batch in front is over.
    fn ready(&mut self, sink: &dyn Sink, now: Instant) {
        self.awaiting_ready = self.awaiting_ready.saturating_sub(1);
        if self.lost {
            // Quiet again: nothing is owed, follow from here.
            if self.awaiting_ready == 0 {
                self.lost = false;
            }
            return;
        }
        self.copy = None;
        match self.front_kind() {
            Some(Kind::Query | Kind::FunctionCall) => {
                if let Some(Slot::Unit(unit)) = self.pending.pop_front() {
                    let status = if unit.code.is_some() {
                        Status::Error
                    } else {
                        Status::Ok
                    };
                    self.last_completed = Some(unit.seq);
                    Self::emit(sink, unit, status, now);
                }
            }
            _ => {
                // Up to the Sync that asked for this answer. What is
                // left before it was skipped after an error; without
                // an error it has no outcome that can be told.
                let left = if self.failing {
                    Status::Skipped
                } else {
                    Status::Unknown
                };
                // The Sync itself is popped by the pattern that fails.
                while let Some(Slot::Unit(unit)) = self.pending.pop_front() {
                    Self::emit(sink, unit, left, now);
                }
                self.failing = false;
            }
        }
    }

    /// The connection ended: what is still pending has no outcome,
    /// and neither has a transaction that was open.
    pub fn finish(&mut self, sink: &dyn Sink, now: Instant) {
        self.lose(sink, now);
        if matches!(self.transaction, b'T' | b'E') {
            self.transaction = b'I';
            self.seq += 1;
            sink.transaction(TxEvent {
                seq: self.seq,
                change: TxChange::Unknown,
                after_seq: self.last_completed,
            });
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::sync::Mutex;

    /// A sink that keeps everything.
    #[derive(Default)]
    pub(crate) struct Collect(pub(crate) Mutex<Vec<Event>>, pub(crate) Mutex<Vec<TxEvent>>);

    impl Sink for Collect {
        fn record(&self, event: Event) {
            self.0.lock().unwrap().push(event);
        }

        fn transaction(&self, tx: TxEvent) {
            self.1.lock().unwrap().push(tx);
        }
    }

    impl Collect {
        pub(crate) fn take(&self) -> Vec<Event> {
            std::mem::take(&mut self.0.lock().unwrap())
        }

        pub(crate) fn take_tx(&self) -> Vec<TxEvent> {
            std::mem::take(&mut self.1.lock().unwrap())
        }

        fn summary(&self) -> Vec<(u64, Kind, Status)> {
            self.take()
                .into_iter()
                .map(|e| (e.seq, e.kind, e.status))
                .collect()
        }
    }

    fn complete(tag: &str) -> Vec<u8> {
        let mut body = tag.as_bytes().to_vec();
        body.push(0);
        body
    }

    fn error(code: &str) -> Vec<u8> {
        super::super::wire::error_response("ERROR", code, "x")[5..].to_vec()
    }

    struct Bench {
        tracker: Tracker,
        sink: Collect,
        now: Instant,
    }

    impl Bench {
        fn new() -> Self {
            Self {
                tracker: Tracker::new(),
                sink: Collect::default(),
                now: Instant::now(),
            }
        }

        fn client(&mut self, tags: &[u8]) {
            for tag in tags {
                self.tracker.client(*tag, None, &self.sink, self.now);
            }
        }

        fn send(&mut self, tag: u8, body: &[u8]) {
            self.tracker.client(tag, Some(body), &self.sink, self.now);
        }

        fn server(&mut self, tag: u8, body: Option<&[u8]>) {
            self.tracker.server(tag, body, &self.sink, self.now);
        }

        fn tags(&mut self, tags: &[u8]) {
            for tag in tags {
                self.server(*tag, None);
            }
        }

        fn ready(&mut self, status: u8) {
            self.server(b'Z', Some(&[status]));
        }
    }

    #[test]
    fn a_simple_query_ends_at_ready_with_its_last_row_count() {
        let mut b = Bench::new();
        b.client(b"Q");
        b.tags(b"TDDD");
        b.server(b'C', Some(&complete("SELECT 3")));
        // A second statement of the same message.
        b.server(b'C', Some(&complete("INSERT 0 1")));
        assert!(b.sink.take().is_empty(), "not over before ReadyForQuery");
        b.ready(b'T');
        let events = b.sink.take();
        assert_eq!(events.len(), 1);
        assert_eq!(
            (
                events[0].seq,
                events[0].kind,
                events[0].status,
                events[0].rows
            ),
            (1, Kind::Query, Status::Ok, Some(1))
        );
        assert_eq!(b.tracker.transaction(), b'T');
        assert_eq!(b.tracker.pending(), 0);
    }

    #[test]
    fn a_failed_simple_query_carries_its_code() {
        let mut b = Bench::new();
        b.client(b"Q");
        b.server(b'E', Some(&error("42P01")));
        b.ready(b'I');
        let events = b.sink.take();
        assert_eq!(
            (events[0].status, events[0].code),
            (Status::Error, Some(*b"42P01"))
        );
    }

    #[test]
    fn extended_steps_complete_one_by_one() {
        let mut b = Bench::new();
        b.client(b"PBDES");
        b.tags(b"12T");
        b.tags(b"DD");
        b.server(b'C', Some(&complete("SELECT 2")));
        b.ready(b'I');
        assert_eq!(
            b.sink.summary(),
            vec![
                (1, Kind::Prepare, Status::Ok),
                (2, Kind::Bind, Status::Ok),
                (3, Kind::Describe, Status::Ok),
                (4, Kind::Execute, Status::Ok),
            ]
        );
        assert_eq!(b.tracker.pending(), 0);
    }

    /// An error in a batch: the failing step carries the code, the
    /// steps after it up to the Sync never ran, and the next batch is
    /// followed normally.
    #[test]
    fn an_error_skips_the_rest_of_its_batch_and_only_it() {
        let mut b = Bench::new();
        b.client(b"PBES");
        b.client(b"PBES");
        b.tags(b"1");
        b.server(b'E', Some(&error("22012")));
        b.ready(b'I');
        let events = b.sink.take();
        assert_eq!(
            events
                .iter()
                .map(|e| (e.kind, e.status))
                .collect::<Vec<_>>(),
            vec![
                (Kind::Prepare, Status::Ok),
                (Kind::Bind, Status::Error),
                (Kind::Execute, Status::Skipped),
            ]
        );
        assert_eq!(events[1].code, Some(*b"22012"));
        // The second batch.
        b.tags(b"12");
        b.server(b'C', Some(&complete("SELECT 1")));
        b.ready(b'I');
        assert_eq!(
            b.sink.summary(),
            vec![
                (4, Kind::Prepare, Status::Ok),
                (5, Kind::Bind, Status::Ok),
                (6, Kind::Execute, Status::Ok),
            ]
        );
    }

    #[test]
    fn a_suspended_portal_and_an_empty_query_complete_an_execution() {
        let mut b = Bench::new();
        b.client(b"EES");
        b.server(b's', None);
        b.server(b'I', None);
        b.ready(b'I');
        assert_eq!(
            b.sink.summary(),
            vec![
                (1, Kind::Execute, Status::Ok),
                (2, Kind::Execute, Status::Ok)
            ]
        );
    }

    /// COPY: direction, bytes and BLAKE3 of the data, each way, and
    /// never the data of the other direction.
    #[test]
    fn copy_reports_its_direction_volume_and_hash() {
        let mut b = Bench::new();
        b.client(b"Q");
        b.server(b'G', None);
        b.tracker.copy_data(true, b"1\tone\n");
        b.tracker.copy_data(true, b"2\ttwo\n");
        // Not the direction of this copy.
        b.tracker.copy_data(false, b"ignored");
        b.client(b"c");
        b.server(b'C', Some(&complete("COPY 2")));
        b.ready(b'I');
        let events = b.sink.take();
        let copy = events[0].copy.expect("copy stats");
        assert_eq!((copy.direction, copy.bytes), (CopyDirection::In, 12));
        assert_eq!(copy.blake3, *blake3::hash(b"1\tone\n2\ttwo\n").as_bytes());
        assert_eq!(events[0].rows, Some(2));

        b.client(b"Q");
        b.server(b'H', None);
        b.tracker.copy_data(false, b"abc");
        b.server(b'c', None);
        b.server(b'C', Some(&complete("COPY 1")));
        b.ready(b'I');
        let events = b.sink.take();
        let copy = events[0].copy.expect("copy stats");
        assert_eq!((copy.direction, copy.bytes), (CopyDirection::Out, 3));

        // A copy that fails keeps what it carried, with the error.
        b.client(b"Q");
        b.server(b'G', None);
        b.tracker.copy_data(true, b"bad");
        b.client(b"f");
        b.server(b'E', Some(&error("57014")));
        b.ready(b'I');
        let events = b.sink.take();
        assert_eq!(events[0].status, Status::Error);
        assert_eq!(events[0].copy.map(|c| c.bytes), Some(3));
        // Data outside a copy is not counted anywhere.
        b.tracker.copy_data(true, b"stray");
    }

    /// An outcome that matches no step: what is held is unknown, and
    /// the dialogue is followed again once nothing is owed.
    #[test]
    fn attack_outcomes_that_match_nothing_end_as_unknown_then_recover() {
        let mut b = Bench::new();
        b.client(b"PS");
        // BindComplete for a Parse.
        b.tags(b"2");
        assert!(b.tracker.is_lost());
        assert_eq!(b.sink.summary(), vec![(1, Kind::Prepare, Status::Unknown)]);
        // Still owed: one ReadyForQuery.
        b.tags(b"1C3");
        assert!(b.sink.take().is_empty());
        b.ready(b'I');
        assert!(!b.tracker.is_lost());
        // Followed again.
        b.client(b"Q");
        b.server(b'C', Some(&complete("SELECT 1")));
        b.ready(b'I');
        assert_eq!(b.sink.summary(), vec![(2, Kind::Query, Status::Ok)]);
    }

    #[test]
    fn attack_pipeline_beyond_the_bound_is_not_held() {
        let mut b = Bench::new();
        for _ in 0..(MAX_PENDING + 10) {
            b.client(b"P");
        }
        assert!(b.tracker.is_lost());
        assert_eq!(b.tracker.pending(), 0);
        assert_eq!(b.sink.take().len(), MAX_PENDING);
        b.client(b"S");
        b.ready(b'I');
        assert!(!b.tracker.is_lost());
    }

    #[test]
    fn the_end_of_the_connection_leaves_nothing_pending() {
        let mut b = Bench::new();
        b.client(b"QPBE");
        b.tracker.finish(&b.sink, b.now);
        let events = b.sink.take();
        assert_eq!(events.len(), 4);
        assert!(events.iter().all(|e| e.status == Status::Unknown));
        assert_eq!(b.tracker.pending(), 0);
    }

    /// The text of a statement is written masked; the values bound to
    /// a prepared statement are never looked at; an execution names
    /// the statement its portal runs.
    #[test]
    fn statements_are_reported_masked_with_their_names() {
        let mut b = Bench::new();
        b.send(b'Q', b"SELECT * FROM t WHERE email = 'ada@contoso.com'\0");
        b.server(b'C', Some(&complete("SELECT 1")));
        b.ready(b'I');
        let events = b.sink.take();
        assert_eq!(
            events[0].sql,
            Some(Ok("SELECT * FROM t WHERE email = '?'".to_string()))
        );

        // Parse `stmt1`, bind it to the unnamed portal with a value,
        // execute the portal.
        b.send(b'P', b"stmt1\0SELECT label FROM t WHERE id = $1\0\0\0");
        let mut bind = b"\0stmt1\0\0\0\0\x01\0\0\0\x07hunter2\0\0".to_vec();
        bind.extend_from_slice(b"S3CR3T");
        b.send(b'B', &bind);
        b.send(b'E', b"\0\0\0\0\0");
        b.client(b"S");
        b.tags(b"12");
        b.server(b'C', Some(&complete("SELECT 1")));
        b.ready(b'I');
        let events = b.sink.take();
        assert_eq!(events.len(), 3);
        assert_eq!(
            events[0].sql,
            Some(Ok("SELECT label FROM t WHERE id = $1".to_string()))
        );
        assert_eq!(events[0].statement.as_deref(), Some("stmt1"));
        assert_eq!(events[1].statement.as_deref(), Some("stmt1"));
        assert_eq!(events[1].sql, None, "a bind carries no statement text");
        assert_eq!(events[2].statement.as_deref(), Some("stmt1"));
        let all = format!("{events:?}");
        assert!(!all.contains("hunter2") && !all.contains("S3CR3T"), "{all}");

        // The unnamed statement has no name; a body the relay did not
        // read, and one that cannot be masked, are omitted with why.
        b.send(b'P', b"\0SELECT 1\0\0\0");
        b.client(b"Q");
        b.send(b'Q', b"SELECT 'never ends\0");
        b.tracker.finish(&b.sink, b.now);
        let events = b.sink.take();
        assert_eq!(events[0].statement, None);
        assert_eq!(events[1].sql, Some(Err(Omitted::TooLong)));
        assert_eq!(events[2].sql, Some(Err(Omitted::Unterminated)));
    }

    /// A name that is not a short text is not kept.
    #[test]
    fn attack_statement_names_are_bounded_text() {
        let mut b = Bench::new();
        let mut long = vec![b'n'; MAX_NAME_CHARS + 1];
        long.extend_from_slice(b"\0SELECT 1\0\0\0");
        b.send(b'P', &long);
        b.send(b'P', b"bad\x01name\0SELECT 1\0\0\0");
        b.send(b'P', b"\xff\xfe\0SELECT 1\0\0\0");
        // No terminator at all.
        b.send(b'P', b"stmt");
        b.send(b'E', b"");
        b.send(b'D', b"X");
        b.send(b'C', b"");
        b.tracker.finish(&b.sink, b.now);
        let events = b.sink.take();
        assert_eq!(events.len(), 7);
        assert!(events.iter().all(|e| e.statement.is_none()));
        // Portals are bounded.
        for i in 0..(MAX_PORTALS * 3) {
            let mut bind = format!("p{i}").into_bytes();
            bind.extend_from_slice(b"\0s\0");
            b.send(b'B', &bind);
            assert!(b.tracker.portals.len() <= MAX_PORTALS);
        }
    }

    /// A successful statement is not a commit: the transaction lines
    /// say when it began and how it ended.
    #[test]
    fn transactions_are_followed_by_what_the_engine_reports() {
        let mut b = Bench::new();
        let run = |b: &mut Bench, tag: &str, status: u8| {
            b.client(b"Q");
            b.server(b'C', Some(&complete(tag)));
            b.ready(status);
        };
        run(&mut b, "BEGIN", b'T');
        run(&mut b, "UPDATE 3", b'T');
        assert_eq!(
            b.sink.take_tx(),
            vec![TxEvent {
                seq: 2,
                change: TxChange::Begin,
                after_seq: Some(1)
            }]
        );
        run(&mut b, "COMMIT", b'I');
        let tx = b.sink.take_tx();
        assert_eq!(tx[0].change, TxChange::Commit);
        assert_eq!(tx[0].after_seq, Some(4));

        run(&mut b, "BEGIN", b'T');
        run(&mut b, "ROLLBACK", b'I');
        assert_eq!(
            b.sink
                .take_tx()
                .iter()
                .map(|t| t.change)
                .collect::<Vec<_>>(),
            vec![TxChange::Begin, TxChange::Rollback]
        );

        // A failed transaction: COMMIT answers ROLLBACK.
        run(&mut b, "BEGIN", b'T');
        b.client(b"Q");
        b.server(b'E', Some(&error("22012")));
        b.ready(b'E');
        run(&mut b, "ROLLBACK", b'I');
        assert_eq!(
            b.sink
                .take_tx()
                .iter()
                .map(|t| t.change)
                .collect::<Vec<_>>(),
            vec![TxChange::Begin, TxChange::Rollback]
        );

        // Ended by something that is neither: not guessed.
        run(&mut b, "BEGIN", b'T');
        run(&mut b, "PREPARE TRANSACTION", b'I');
        assert_eq!(b.sink.take_tx()[1].change, TxChange::Unknown);

        // Open when the connection ends: unknown, once.
        run(&mut b, "BEGIN", b'T');
        run(&mut b, "UPDATE 1", b'T');
        b.tracker.finish(&b.sink, b.now);
        b.tracker.finish(&b.sink, b.now);
        assert_eq!(
            b.sink
                .take_tx()
                .iter()
                .map(|t| t.change)
                .collect::<Vec<_>>(),
            vec![TxChange::Begin, TxChange::Unknown]
        );
        // Outside a transaction nothing is said.
        run(&mut b, "SELECT 1", b'I');
        assert!(b.sink.take_tx().is_empty());
    }

    /// A well-formed dialogue: batches of the extended protocol and
    /// simple queries, some failing. Every step gets exactly one
    /// event, in order, and nothing is left.
    #[derive(Debug, Clone)]
    enum Batch {
        Simple {
            fails: bool,
        },
        Extended {
            steps: Vec<u8>,
            fail_at: Option<usize>,
        },
    }

    fn batch() -> impl Strategy<Value = Batch> {
        prop_oneof![
            any::<bool>().prop_map(|fails| Batch::Simple { fails }),
            (
                proptest::collection::vec(
                    prop_oneof![Just(b'P'), Just(b'B'), Just(b'E'), Just(b'C')],
                    1..6
                ),
                proptest::option::of(0usize..6)
            )
                .prop_map(|(steps, fail_at)| Batch::Extended { steps, fail_at }),
        ]
    }

    proptest! {
        #[test]
        fn prop_every_step_of_a_well_formed_dialogue_gets_one_event(
            batches in proptest::collection::vec(batch(), 1..12),
            pipelined in any::<bool>(),
        ) {
            let mut b = Bench::new();
            let mut expected = 0u64;
            let send = |b: &mut Bench, batch: &Batch| match batch {
                Batch::Simple { .. } => b.client(b"Q"),
                Batch::Extended { steps, .. } => {
                    b.client(steps);
                    b.client(b"S");
                }
            };
            let answer = |b: &mut Bench, batch: &Batch| {
                match batch {
                    Batch::Simple { fails } => {
                        if *fails {
                            b.server(b'E', Some(&error("42601")));
                        } else {
                            b.server(b'C', Some(&complete("SELECT 1")));
                        }
                    }
                    Batch::Extended { steps, fail_at } => {
                        for (i, step) in steps.iter().enumerate() {
                            if *fail_at == Some(i) {
                                b.server(b'E', Some(&error("22012")));
                                break;
                            }
                            match step {
                                b'P' => b.tags(b"1"),
                                b'B' => b.tags(b"2"),
                                b'C' => b.tags(b"3"),
                                _ => b.server(b'C', Some(&complete("SELECT 1"))),
                            }
                        }
                    }
                }
                b.ready(b'I');
            };
            for batch in &batches {
                expected += match batch {
                    Batch::Simple { .. } => 1,
                    Batch::Extended { steps, .. } => steps.len() as u64,
                };
            }
            if pipelined {
                for batch in &batches { send(&mut b, batch); }
                for batch in &batches { answer(&mut b, batch); }
            } else {
                for batch in &batches {
                    send(&mut b, batch);
                    answer(&mut b, batch);
                }
            }
            let events = b.sink.take();
            prop_assert_eq!(events.len() as u64, expected);
            let seqs: Vec<u64> = events.iter().map(|e| e.seq).collect();
            prop_assert_eq!(seqs, (1..=expected).collect::<Vec<_>>());
            prop_assert!(events.iter().all(|e| e.status != Status::Unknown));
            prop_assert_eq!(b.tracker.pending(), 0);
            prop_assert!(!b.tracker.is_lost());
        }

        /// Any sequence of tags, from either side: no panic, a bounded
        /// queue, and never more events than steps.
        #[test]
        fn prop_arbitrary_tags_never_panic_nor_grow_without_bound(
            moves in proptest::collection::vec((any::<bool>(), any::<u8>(), any::<bool>()), 0..400),
        ) {
            let mut b = Bench::new();
            let mut steps = 0u64;
            for (from_client, tag, with_body) in moves {
                if from_client {
                    if matches!(tag, b'Q' | b'P' | b'B' | b'D' | b'E' | b'C' | b'F') {
                        steps += 1;
                    }
                    if with_body {
                        b.send(tag, &[tag, 0, tag, 0, 0xff]);
                    } else {
                        b.client(&[tag]);
                    }
                    b.tracker.copy_data(true, &[tag]);
                } else {
                    let body = [tag, 0];
                    b.server(tag, with_body.then_some(&body[..]));
                    b.tracker.copy_data(false, &[tag]);
                }
                prop_assert!(b.tracker.pending() <= MAX_PENDING);
            }
            b.tracker.finish(&b.sink, b.now);
            prop_assert!(b.sink.take().len() as u64 <= steps);
            prop_assert_eq!(b.tracker.pending(), 0);
        }
    }
}
