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
//! What it produces is metadata only: a kind, a status, an error
//! code, a row count, a duration. No text of a statement, no value,
//! no row. It never decides what the relay does: when the two
//! directions stop agreeing with the protocol it marks what it holds
//! as unknown, waits for the dialogue to reach a quiet point, and
//! starts again. It holds a bounded number of pending steps.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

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
}

/// Who receives the events.
pub trait Sink: Send + Sync + 'static {
    fn record(&self, event: Event);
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

    fn push(&mut self, kind: Kind, sink: &dyn Sink, now: Instant) {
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
        }));
    }

    /// A message the client sent, by its tag.
    pub fn client(&mut self, tag: u8, sink: &dyn Sink, now: Instant) {
        match tag {
            b'Q' => {
                self.push(Kind::Query, sink, now);
                self.awaiting_ready += 1;
            }
            b'P' => self.push(Kind::Prepare, sink, now),
            b'B' => self.push(Kind::Bind, sink, now),
            b'D' => self.push(Kind::Describe, sink, now),
            b'E' => self.push(Kind::Execute, sink, now),
            b'C' => self.push(Kind::Close, sink, now),
            b'F' => {
                self.push(Kind::FunctionCall, sink, now);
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
            if let Some(&[status]) = body {
                self.transaction = status;
            }
            self.ready(sink, now);
            return;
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

    /// The connection ended: what is still pending has no outcome.
    pub fn finish(&mut self, sink: &dyn Sink, now: Instant) {
        self.lose(sink, now);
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
    pub(crate) struct Collect(pub(crate) Mutex<Vec<Event>>);

    impl Sink for Collect {
        fn record(&self, event: Event) {
            self.0.lock().unwrap().push(event);
        }
    }

    impl Collect {
        pub(crate) fn take(&self) -> Vec<Event> {
            std::mem::take(&mut self.0.lock().unwrap())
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
                self.tracker.client(*tag, &self.sink, self.now);
            }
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
                    b.client(&[tag]);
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
