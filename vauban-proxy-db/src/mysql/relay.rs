//! The command phase of a MySQL or MariaDB connection.
//!
//! One command of the client, then the whole answer of the engine,
//! then the next command. The proxy frames every packet, lets through
//! only the commands it serves, and follows the answer by its shape
//! to know where it ends, what it says, and what state it leaves the
//! transaction in. A body is carried without being held.
//!
//! Commands served: queries, prepared statements (prepare, execute,
//! long data, fetch, reset, close), the change of default database,
//! ping, the old field list, statistics, the option switch, the
//! session reset, and the end. Everything else is answered "unknown
//! command" by the proxy and does not reach the engine: a change of
//! user, replication, the administration commands, the bulk execution
//! of MariaDB. A request of the engine for a local file ends the
//! connection: the capability is never asked for.
//!
//! `KILL` with a literal identifier is the stop button of a client:
//! it is rewritten for the engine when the identifier is one of this
//! proxy held by the same user, and answered by the proxy otherwise
//! ([`super::kill`]).

use std::sync::Arc;
use std::time::Instant;

use shared::messages::DbSessionEnd;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, BufWriter};

use super::handshake::status;
use super::kill::{self, ConnectionIds};
use super::mask;
use super::wire::{self, Header, MAX_PARSED_BYTES, Reader, WireError};
use crate::postgres::mask::Omitted;
use crate::postgres::tracker::{Event, Kind, Sink, Status, TxChange, TxEvent};
use crate::route::BoxedStream;

/// Command bytes.
pub mod com {
    pub const QUIT: u8 = 0x01;
    pub const INIT_DB: u8 = 0x02;
    pub const QUERY: u8 = 0x03;
    pub const FIELD_LIST: u8 = 0x04;
    pub const STATISTICS: u8 = 0x09;
    pub const PING: u8 = 0x0E;
    pub const STMT_PREPARE: u8 = 0x16;
    pub const STMT_EXECUTE: u8 = 0x17;
    pub const STMT_SEND_LONG_DATA: u8 = 0x18;
    pub const STMT_CLOSE: u8 = 0x19;
    pub const STMT_RESET: u8 = 0x1A;
    pub const SET_OPTION: u8 = 0x1B;
    pub const STMT_FETCH: u8 = 0x1C;
    pub const RESET_CONNECTION: u8 = 0x1F;
}

const BUFFER: usize = 64 * 1024;

/// How the answer to a command is shaped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// No answer at all.
    Nothing,
    /// One packet.
    One,
    /// Result sets, or an OK, or an error; maybe several in a row.
    Results,
    /// The answer to a prepare.
    Prepared,
    /// Packets up to an end marker.
    UntilEof,
}

/// The shape of the answer to a command; `None` for a command the
/// proxy does not serve.
fn shape_of(command: u8) -> Option<Shape> {
    Some(match command {
        com::QUERY | com::STMT_EXECUTE => Shape::Results,
        com::STMT_PREPARE => Shape::Prepared,
        com::STMT_FETCH | com::FIELD_LIST => Shape::UntilEof,
        com::STMT_SEND_LONG_DATA | com::STMT_CLOSE | com::QUIT => Shape::Nothing,
        com::INIT_DB
        | com::PING
        | com::STATISTICS
        | com::STMT_RESET
        | com::SET_OPTION
        | com::RESET_CONNECTION => Shape::One,
        _ => return None,
    })
}

/// How the dialogue ended, and what it carried each way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Relayed {
    pub end: DbSessionEnd,
    pub bytes_to_engine: u64,
    pub bytes_to_client: u64,
}

/// Why the dialogue stopped.
#[derive(Debug)]
enum Stop {
    Client,
    Engine,
    /// The engine sent what the proxy cannot follow, or asked for a
    /// local file.
    Violation,
}

/// Whose stream an error is about.
fn client_side(e: WireError) -> Stop {
    match e {
        WireError::Closed | WireError::Io(_) => Stop::Client,
        WireError::TooLarge | WireError::Malformed => Stop::Violation,
    }
}

fn engine_side(e: WireError) -> Stop {
    match e {
        WireError::Closed | WireError::Io(_) => Stop::Engine,
        WireError::TooLarge | WireError::Malformed => Stop::Violation,
    }
}

/// What one packet of an answer was.
struct Packet {
    first: u8,
    len: usize,
    /// The payload, when it was small enough to be read.
    payload: Option<Vec<u8>>,
}

impl Packet {
    fn is_err(&self) -> bool {
        self.first == 0xFF
    }

    /// The end marker of a result in the classic protocol.
    fn is_eof(&self) -> bool {
        self.first == 0xFE && self.len < 9
    }

    /// Status flags of an EOF packet.
    fn eof_status(&self) -> u16 {
        match self.payload.as_deref() {
            Some([0xFE, _, _, lo, hi, ..]) => u16::from_le_bytes([*lo, *hi]),
            _ => 0,
        }
    }
}

/// What an answer said, once it is over.
#[derive(Debug, Default, Clone, Copy)]
struct Outcome {
    error: Option<Option<[u8; 5]>>,
    rows: Option<u64>,
    /// Status flags of the last OK or EOF, when one was read.
    status: Option<u16>,
    /// Statement identifier of a prepare.
    statement: Option<u32>,
}

struct Relay<CR, CW, ER, EW> {
    client_read: BufReader<CR>,
    client_write: BufWriter<CW>,
    engine_read: BufReader<ER>,
    engine_write: BufWriter<EW>,
    to_engine: u64,
    to_client: u64,
    sink: Arc<dyn Sink>,
    seq: u64,
    in_transaction: bool,
    last_completed: Option<u64>,
    ids: Arc<ConnectionIds>,
    user_uuid: String,
    asset_uuid: String,
}

impl<CR, CW, ER, EW> Relay<CR, CW, ER, EW>
where
    CR: AsyncRead + Unpin,
    CW: AsyncWrite + Unpin,
    ER: AsyncRead + Unpin,
    EW: AsyncWrite + Unpin,
{
    /// Carry `len` bytes of a payload, and the packets that continue
    /// it, from the client to the engine.
    async fn carry_to_engine(&mut self, mut header: Header, mut left: usize) -> Result<(), Stop> {
        loop {
            let mut buf = [0u8; 8192];
            while left > 0 {
                let take = left.min(buf.len());
                self.client_read
                    .read_exact(&mut buf[..take])
                    .await
                    .map_err(|_| Stop::Client)?;
                self.engine_write
                    .write_all(&buf[..take])
                    .await
                    .map_err(|_| Stop::Engine)?;
                left -= take;
                self.to_engine += take as u64;
            }
            if !header.continues() {
                return Ok(());
            }
            header = wire::read_header(&mut self.client_read)
                .await
                .map_err(client_side)?
                .ok_or(Stop::Client)?;
            self.engine_write
                .write_all(&header.encode())
                .await
                .map_err(|_| Stop::Engine)?;
            self.to_engine += 4;
            left = header.len;
        }
    }

    /// Read and drop the rest of a command the proxy does not forward.
    async fn discard_from_client(
        &mut self,
        mut header: Header,
        mut left: usize,
    ) -> Result<(), Stop> {
        loop {
            let mut buf = [0u8; 8192];
            while left > 0 {
                let take = left.min(buf.len());
                self.client_read
                    .read_exact(&mut buf[..take])
                    .await
                    .map_err(|_| Stop::Client)?;
                left -= take;
            }
            if !header.continues() {
                return Ok(());
            }
            header = wire::read_header(&mut self.client_read)
                .await
                .map_err(client_side)?
                .ok_or(Stop::Client)?;
            left = header.len;
        }
    }

    /// One packet of the engine, relayed to the client. Small packets
    /// that may be an OK, an EOF or an error are read; the others are
    /// carried.
    async fn relay_packet(&mut self) -> Result<Packet, Stop> {
        let mut header = wire::read_header(&mut self.engine_read)
            .await
            .map_err(engine_side)?
            .ok_or(Stop::Engine)?;
        self.client_write
            .write_all(&header.encode())
            .await
            .map_err(|_| Stop::Client)?;
        self.to_client += 4;
        if header.len == 0 {
            return Ok(Packet {
                first: 0,
                len: 0,
                payload: Some(Vec::new()),
            });
        }
        let first = self.engine_read.read_u8().await.map_err(|_| Stop::Engine)?;
        let len = header.len;
        let small = len <= MAX_PARSED_BYTES && matches!(first, 0x00 | 0xFE | 0xFF);
        if small {
            let mut payload = vec![first; len];
            self.engine_read
                .read_exact(&mut payload[1..])
                .await
                .map_err(|_| Stop::Engine)?;
            self.client_write
                .write_all(&payload)
                .await
                .map_err(|_| Stop::Client)?;
            self.to_client += len as u64;
            return Ok(Packet {
                first,
                len,
                payload: Some(payload),
            });
        }
        self.client_write
            .write_all(&[first])
            .await
            .map_err(|_| Stop::Client)?;
        self.to_client += 1;
        let mut left = len - 1;
        loop {
            let mut buf = [0u8; 8192];
            while left > 0 {
                let take = left.min(buf.len());
                self.engine_read
                    .read_exact(&mut buf[..take])
                    .await
                    .map_err(|_| Stop::Engine)?;
                self.client_write
                    .write_all(&buf[..take])
                    .await
                    .map_err(|_| Stop::Client)?;
                left -= take;
                self.to_client += take as u64;
            }
            if !header.continues() {
                break;
            }
            header = wire::read_header(&mut self.engine_read)
                .await
                .map_err(engine_side)?
                .ok_or(Stop::Engine)?;
            self.client_write
                .write_all(&header.encode())
                .await
                .map_err(|_| Stop::Client)?;
            self.to_client += 4;
            left = header.len;
        }
        Ok(Packet {
            first,
            len,
            payload: None,
        })
    }

    /// Packets up to an end marker or an error. Returns how many came
    /// before it, and the marker.
    async fn until_eof(&mut self, outcome: &mut Outcome) -> Result<u64, Stop> {
        let mut count = 0u64;
        loop {
            let packet = self.relay_packet().await?;
            if packet.is_err() {
                outcome.error = Some(
                    packet
                        .payload
                        .as_deref()
                        .and_then(wire::err_codes)
                        .and_then(|c| c.1),
                );
                outcome.status = None;
                return Ok(count);
            }
            if packet.is_eof() {
                outcome.status = Some(packet.eof_status());
                return Ok(count);
            }
            count += 1;
        }
    }

    /// The answer to a query or an execution: result sets, OKs, or an
    /// error, as many as the status flags announce.
    async fn results(&mut self) -> Result<Outcome, Stop> {
        let mut outcome = Outcome::default();
        loop {
            let packet = self.relay_packet().await?;
            match packet.first {
                0xFF => {
                    outcome.error = Some(
                        packet
                            .payload
                            .as_deref()
                            .and_then(wire::err_codes)
                            .and_then(|c| c.1),
                    );
                    return Ok(outcome);
                }
                0x00 => {
                    let payload = packet.payload.as_deref().ok_or(Stop::Violation)?;
                    let mut r = Reader::new(&payload[1..]);
                    outcome.rows = Some(r.lenenc().map_err(|_| Stop::Violation)?);
                    r.lenenc().map_err(|_| Stop::Violation)?;
                    outcome.status = Some(r.u16().map_err(|_| Stop::Violation)?);
                }
                // A request for a local file: never asked for, never
                // served.
                0xFB => return Err(Stop::Violation),
                _ => {
                    // A column count: the definitions, then the rows.
                    self.until_eof(&mut outcome).await?;
                    if outcome.error.is_some() {
                        return Ok(outcome);
                    }
                    if outcome.status.unwrap_or(0) & status::CURSOR_EXISTS == 0 {
                        outcome.rows = Some(self.until_eof(&mut outcome).await?);
                        if outcome.error.is_some() {
                            return Ok(outcome);
                        }
                    }
                }
            }
            if outcome.status.unwrap_or(0) & status::MORE_RESULTS_EXISTS == 0 {
                return Ok(outcome);
            }
        }
    }

    /// The answer to a prepare: its header, then the definitions of
    /// its parameters and of its columns.
    async fn prepared(&mut self) -> Result<Outcome, Stop> {
        let mut outcome = Outcome::default();
        let packet = self.relay_packet().await?;
        if packet.is_err() {
            outcome.error = Some(
                packet
                    .payload
                    .as_deref()
                    .and_then(wire::err_codes)
                    .and_then(|c| c.1),
            );
            return Ok(outcome);
        }
        let payload = packet.payload.as_deref().ok_or(Stop::Violation)?;
        let mut r = Reader::new(payload);
        if r.u8().map_err(|_| Stop::Violation)? != 0x00 {
            return Err(Stop::Violation);
        }
        outcome.statement = Some(r.u32().map_err(|_| Stop::Violation)?);
        let columns = r.u16().map_err(|_| Stop::Violation)?;
        let parameters = r.u16().map_err(|_| Stop::Violation)?;
        for present in [parameters, columns] {
            if present > 0 {
                let mut definitions = Outcome::default();
                self.until_eof(&mut definitions).await?;
                if definitions.error.is_some() {
                    return Err(Stop::Violation);
                }
            }
        }
        Ok(outcome)
    }

    fn record(
        &mut self,
        kind: Kind,
        sql: Option<Result<String, Omitted>>,
        statement: Option<String>,
        outcome: &Outcome,
        started: Instant,
    ) {
        self.seq += 1;
        self.last_completed = Some(self.seq);
        // What ended a transaction, read from the statement itself:
        // this protocol does not say it otherwise.
        let closes = sql.as_ref().and_then(|s| s.as_ref().ok()).map(|s| {
            let mut words = s.split_ascii_whitespace();
            match (words.next(), words.next()) {
                (Some(w), _) if w.trim_end_matches(';').eq_ignore_ascii_case("commit") => {
                    TxChange::Commit
                }
                (Some(w), next)
                    if w.trim_end_matches(';').eq_ignore_ascii_case("rollback")
                        && !next.is_some_and(|n| n.eq_ignore_ascii_case("to")) =>
                {
                    TxChange::Rollback
                }
                _ => TxChange::Unknown,
            }
        });
        self.sink.record(Event {
            seq: self.seq,
            kind,
            status: if outcome.error.is_some() {
                Status::Error
            } else {
                Status::Ok
            },
            code: outcome.error.flatten(),
            rows: outcome.rows,
            duration: started.elapsed(),
            copy: None,
            sql,
            statement,
        });
        if let Some(flags) = outcome.status {
            let now = flags & status::IN_TRANS != 0;
            let change = match (self.in_transaction, now) {
                (false, true) => Some(TxChange::Begin),
                (true, false) => Some(closes.unwrap_or(TxChange::Unknown)),
                _ => None,
            };
            self.in_transaction = now;
            if let Some(change) = change {
                self.seq += 1;
                self.sink.transaction(TxEvent {
                    seq: self.seq,
                    change,
                    after_seq: self.last_completed,
                });
            }
        }
    }

    /// One command and its answer. `Ok(false)` when the client ended
    /// the connection.
    async fn command(&mut self, header: Header) -> Result<bool, Stop> {
        if header.seq != 0 || header.len == 0 {
            return Err(Stop::Client);
        }
        let started = Instant::now();
        // The first packet of a command is read whole when it is
        // small: its text is what the journal masks. A larger one is
        // carried, and its text omitted.
        let small = header.len <= MAX_PARSED_BYTES;
        let mut payload = if small {
            wire::read_payload(&mut self.client_read, header.len)
                .await
                .map_err(client_side)?
        } else {
            vec![self.client_read.read_u8().await.map_err(|_| Stop::Client)?]
        };
        let command = payload[0];
        let consumed = payload.len();

        let Some(shape) = shape_of(command) else {
            self.discard_from_client(header, header.len - consumed)
                .await?;
            let refusal = wire::err_packet(
                1047,
                "08S01",
                "Vauban: this command is not served through the tunnel",
            );
            wire::write_packet(&mut self.client_write, 1, &refusal)
                .await
                .map_err(|_| Stop::Client)?;
            self.to_client += refusal.len() as u64 + 4;
            return Ok(true);
        };

        // The text of a statement, for the journal and for `KILL`.
        let text = (small && matches!(command, com::QUERY | com::STMT_PREPARE))
            .then(|| payload[1..].to_vec());
        let mut sql = match command {
            com::QUERY | com::STMT_PREPARE => Some(match &text {
                Some(text) => mask::mask_bytes(text),
                None => Err(Omitted::TooLong),
            }),
            // A change of database is a command of its own, not a
            // statement: it is written as the statement it stands
            // for, so that a reader of the journal sees where the
            // statements that follow ran.
            com::INIT_DB => Some(if small {
                use_statement(&payload[1..])
            } else {
                Err(Omitted::TooLong)
            }),
            _ => None,
        };

        // The stop button: `KILL` with a literal identifier.
        if command == com::QUERY
            && let Some(kill) = text
                .as_deref()
                .and_then(|t| std::str::from_utf8(t).ok())
                .and_then(kill::parse_kill)
        {
            let engine_id = u32::try_from(kill.id)
                .ok()
                .and_then(|id| self.ids.engine_id(id, &self.user_uuid, &self.asset_uuid));
            match engine_id {
                Some(engine_id) => {
                    let verb = if kill.query_only {
                        "KILL QUERY"
                    } else {
                        "KILL"
                    };
                    payload = vec![com::QUERY];
                    payload.extend_from_slice(format!("{verb} {engine_id}").as_bytes());
                    sql = Some(Ok(format!("{verb} ?")));
                }
                None => {
                    // Not a connection of this user: answered here,
                    // as an engine answers an identifier it does not
                    // know. Nothing reaches the engine.
                    let refusal = wire::err_packet(1094, "HY000", "Unknown thread id");
                    wire::write_packet(&mut self.client_write, 1, &refusal)
                        .await
                        .map_err(|_| Stop::Client)?;
                    self.to_client += refusal.len() as u64 + 4;
                    let outcome = Outcome {
                        error: Some(Some(*b"HY000")),
                        ..Outcome::default()
                    };
                    self.record(Kind::Query, sql, None, &outcome, started);
                    return Ok(true);
                }
            }
        }

        // Forward: the header (rewritten when the payload was), what
        // was read, and the rest.
        let rewritten = payload.len() != consumed;
        let forwarded = if rewritten {
            Header {
                len: payload.len(),
                seq: 0,
            }
        } else {
            header
        };
        self.engine_write
            .write_all(&forwarded.encode())
            .await
            .map_err(|_| Stop::Engine)?;
        self.engine_write
            .write_all(&payload)
            .await
            .map_err(|_| Stop::Engine)?;
        self.to_engine += 4 + payload.len() as u64;
        if !rewritten {
            self.carry_to_engine(header, header.len - consumed).await?;
        }
        self.engine_write.flush().await.map_err(|_| Stop::Engine)?;
        if command == com::QUIT {
            return Ok(false);
        }

        // The statement an execution or a close is about.
        let statement_id = matches!(
            command,
            com::STMT_EXECUTE | com::STMT_CLOSE | com::STMT_RESET | com::STMT_FETCH
        )
        .then(|| payload.get(1..5))
        .flatten()
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(|b| u32::from_le_bytes(b).to_string());

        let outcome = match shape {
            Shape::Nothing => Outcome::default(),
            Shape::One => {
                let packet = self.relay_packet().await?;
                let mut outcome = Outcome::default();
                if packet.is_err() {
                    outcome.error = Some(
                        packet
                            .payload
                            .as_deref()
                            .and_then(wire::err_codes)
                            .and_then(|c| c.1),
                    );
                } else if packet.first == 0x00
                    && let Some(payload) = packet.payload.as_deref()
                {
                    let mut r = Reader::new(&payload[1..]);
                    if r.lenenc().is_ok() && r.lenenc().is_ok() {
                        outcome.status = r.u16().ok();
                    }
                }
                outcome
            }
            Shape::Results => self.results().await?,
            Shape::Prepared => self.prepared().await?,
            Shape::UntilEof => {
                let mut outcome = Outcome::default();
                let rows = self.until_eof(&mut outcome).await?;
                if command == com::STMT_FETCH {
                    outcome.rows = Some(rows);
                }
                outcome
            }
        };
        self.client_write.flush().await.map_err(|_| Stop::Client)?;

        match command {
            com::QUERY => self.record(Kind::Query, sql, None, &outcome, started),
            com::INIT_DB => {
                self.record(Kind::Query, sql, None, &outcome, started);
                self.end_transaction_if_over(&outcome);
            }
            com::STMT_PREPARE => {
                let statement = outcome.statement.map(|id| id.to_string());
                self.record(Kind::Prepare, sql, statement, &outcome, started);
            }
            com::STMT_EXECUTE => self.record(Kind::Execute, None, statement_id, &outcome, started),
            com::STMT_CLOSE => self.record(Kind::Close, None, statement_id, &outcome, started),
            // A reset ends the transaction that was open: the status
            // of its answer says so.
            com::RESET_CONNECTION | com::STMT_RESET | com::STMT_FETCH => {
                self.end_transaction_if_over(&outcome);
            }
            _ => {}
        }
        Ok(true)
    }

    /// After a command that is not a statement: the status of its
    /// answer says whether the transaction that was open still is.
    fn end_transaction_if_over(&mut self, outcome: &Outcome) {
        if let Some(flags) = outcome.status {
            let now = flags & status::IN_TRANS != 0;
            if self.in_transaction && !now {
                self.seq += 1;
                self.sink.transaction(TxEvent {
                    seq: self.seq,
                    change: TxChange::Unknown,
                    after_seq: self.last_completed,
                });
            }
            self.in_transaction = now;
        }
    }
}

/// The statement a change of database stands for. The name is an
/// identifier, which the journal keeps; it is quoted so that nothing
/// in it reads as anything else.
fn use_statement(name: &[u8]) -> Result<String, Omitted> {
    let name = std::str::from_utf8(name).map_err(|_| Omitted::Encoding)?;
    if name.contains('\0') {
        return Err(Omitted::Encoding);
    }
    Ok(format!("USE `{}`", name.replace('`', "``")))
}

/// Who a connection belongs to, for the stop button.
pub struct Owner {
    pub ids: Arc<ConnectionIds>,
    pub user_uuid: String,
    pub asset_uuid: String,
}

/// Run the command phase until one side ends it.
pub async fn relay(
    client: BoxedStream,
    engine: BoxedStream,
    sink: Arc<dyn Sink>,
    owner: Owner,
    in_transaction: bool,
) -> Relayed {
    let (client_read, client_write) = tokio::io::split(client);
    let (engine_read, engine_write) = tokio::io::split(engine);
    let mut relay = Relay {
        client_read: BufReader::with_capacity(BUFFER, client_read),
        client_write: BufWriter::with_capacity(BUFFER, client_write),
        engine_read: BufReader::with_capacity(BUFFER, engine_read),
        engine_write: BufWriter::with_capacity(BUFFER, engine_write),
        to_engine: 0,
        to_client: 0,
        sink,
        seq: 0,
        in_transaction,
        last_completed: None,
        ids: owner.ids,
        user_uuid: owner.user_uuid,
        asset_uuid: owner.asset_uuid,
    };
    let end = loop {
        // Idle: the next command of the client, or a word of the
        // engine nobody asked for (it is closing the connection).
        let next = tokio::select! {
            header = wire::read_header(&mut relay.client_read) => match header {
                Ok(Some(header)) => Ok(header),
                Ok(None) | Err(_) => Err(DbSessionEnd::ClientClosed),
            },
            unasked = relay.engine_read.read_u8() => {
                let _ = unasked;
                Err(DbSessionEnd::EngineClosed)
            }
        };
        let header = match next {
            Ok(header) => header,
            Err(end) => break end,
        };
        match relay.command(header).await {
            Ok(true) => {}
            Ok(false) => break DbSessionEnd::ClientClosed,
            Err(Stop::Client) => break DbSessionEnd::ClientClosed,
            Err(Stop::Engine) => break DbSessionEnd::EngineClosed,
            Err(Stop::Violation) => break DbSessionEnd::Internal,
        }
    };
    let _ = relay.client_write.flush().await;
    let _ = relay.client_write.shutdown().await;
    let _ = relay.engine_write.flush().await;
    if relay.in_transaction {
        relay.seq += 1;
        relay.sink.transaction(TxEvent {
            seq: relay.seq,
            change: TxChange::Unknown,
            after_seq: relay.last_completed,
        });
    }
    Relayed {
        end,
        bytes_to_engine: relay.to_engine,
        bytes_to_client: relay.to_client,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::postgres::tracker::tests::Collect;
    use tokio::io::DuplexStream;

    struct Bench {
        client: DuplexStream,
        engine: DuplexStream,
        sink: Arc<Collect>,
        ids: Arc<ConnectionIds>,
        relay: tokio::task::JoinHandle<Relayed>,
    }

    fn bench() -> Bench {
        let (client, client_side) = tokio::io::duplex(1 << 20);
        let (engine, engine_side) = tokio::io::duplex(1 << 20);
        let sink = Arc::new(Collect::default());
        let ids = ConnectionIds::new();
        let relay = tokio::spawn(relay(
            Box::new(client_side),
            Box::new(engine_side),
            sink.clone(),
            Owner {
                ids: Arc::clone(&ids),
                user_uuid: "u-alice".into(),
                asset_uuid: "a-sql".into(),
            },
            false,
        ));
        Bench {
            client,
            engine,
            sink,
            ids,
            relay,
        }
    }

    async fn send(stream: &mut DuplexStream, seq: u8, payload: &[u8]) {
        wire::write_packet(stream, seq, payload).await.unwrap();
    }

    async fn recv(stream: &mut DuplexStream) -> (u8, Vec<u8>) {
        wire::read_packet(stream).await.unwrap()
    }

    fn query(sql: &str) -> Vec<u8> {
        let mut payload = vec![com::QUERY];
        payload.extend_from_slice(sql.as_bytes());
        payload
    }

    fn ok(status: u16) -> Vec<u8> {
        wire::ok_packet(status)
    }

    fn eof(status: u16) -> Vec<u8> {
        let mut out = vec![0xFE, 0, 0];
        out.extend_from_slice(&status.to_le_bytes());
        out
    }

    /// A query and its result set go through, and the statement is
    /// reported once, masked, with its rows.
    #[tokio::test]
    async fn a_result_set_is_followed_to_its_end() {
        let mut b = bench();
        send(&mut b.client, 0, &query("SELECT name FROM t WHERE id = 7")).await;
        assert_eq!(
            recv(&mut b.engine).await.1,
            query("SELECT name FROM t WHERE id = 7")
        );
        // One column, its definition, the marker, two rows, the end.
        send(&mut b.engine, 1, &[1]).await;
        send(&mut b.engine, 2, b"\x03def").await;
        send(&mut b.engine, 3, &eof(status::AUTOCOMMIT)).await;
        send(&mut b.engine, 4, b"\x03ada").await;
        send(&mut b.engine, 5, b"\x05grace").await;
        send(&mut b.engine, 6, &eof(status::AUTOCOMMIT)).await;
        for seq in 1..=6 {
            assert_eq!(recv(&mut b.client).await.0, seq);
        }
        send(&mut b.client, 0, &[com::QUIT]).await;
        let relayed = b.relay.await.unwrap();
        assert_eq!(relayed.end, DbSessionEnd::ClientClosed);
        assert!(relayed.bytes_to_engine > 0 && relayed.bytes_to_client > 0);
        let events = b.sink.take();
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].sql,
            Some(Ok("SELECT name FROM t WHERE id = ?".to_string()))
        );
        assert_eq!(events[0].rows, Some(2));
        assert_eq!(events[0].status, Status::Ok);
    }

    /// The status flags say when a transaction began and ended; how
    /// it ended is read from the statement that ended it, and is
    /// unknown when that statement is neither.
    #[tokio::test]
    async fn transactions_follow_the_status_flags() {
        let mut b = bench();
        let in_tx = status::IN_TRANS;
        for (sql, after) in [
            ("BEGIN", in_tx),
            ("UPDATE t SET a = 1", in_tx),
            ("COMMIT", 0),
            ("START TRANSACTION", in_tx),
            ("ROLLBACK TO sp", in_tx),
            ("rollback;", 0),
            ("BEGIN", in_tx),
            ("CREATE TABLE x (a int)", 0),
            ("BEGIN", in_tx),
        ] {
            send(&mut b.client, 0, &query(sql)).await;
            recv(&mut b.engine).await;
            send(&mut b.engine, 1, &ok(after)).await;
            recv(&mut b.client).await;
        }
        // The client vanishes with a transaction open.
        drop(b.client);
        b.relay.await.unwrap();
        let changes: Vec<TxChange> = b.sink.take_tx().iter().map(|t| t.change).collect();
        assert_eq!(
            changes,
            vec![
                TxChange::Begin,
                TxChange::Commit,
                TxChange::Begin,
                TxChange::Rollback,
                TxChange::Begin,
                // Ended by a statement that commits implicitly.
                TxChange::Unknown,
                TxChange::Begin,
                // Cut: not guessed.
                TxChange::Unknown,
            ]
        );
    }

    /// A request of the engine for a local file is never served: the
    /// connection ends.
    #[tokio::test]
    async fn attack_engine_asking_for_a_local_file_ends_the_connection() {
        let mut b = bench();
        send(
            &mut b.client,
            0,
            &query("LOAD DATA LOCAL INFILE 'x' INTO TABLE t"),
        )
        .await;
        recv(&mut b.engine).await;
        send(&mut b.engine, 1, b"\xfb/etc/passwd").await;
        assert_eq!(b.relay.await.unwrap().end, DbSessionEnd::Internal);
    }

    /// A command that is not served is answered by the proxy; nothing
    /// of it reaches the engine, whatever its length.
    #[tokio::test]
    async fn attack_unserved_command_reaches_no_engine() {
        let mut b = bench();
        for command in [0x11u8, 0x12, 0x0C, 0x08, 0x00, 0x1E, 0xFA, 0xFF] {
            let mut payload = vec![command];
            payload.extend_from_slice(&[b'x'; 300]);
            send(&mut b.client, 0, &payload).await;
            let (seq, answer) = recv(&mut b.client).await;
            assert_eq!(seq, 1);
            assert_eq!(
                wire::err_codes(&answer).map(|c| c.0),
                Some(1047),
                "{command:#x}"
            );
        }
        // The engine saw nothing; the next query is the first thing
        // it reads.
        send(&mut b.client, 0, &query("SELECT 1")).await;
        assert_eq!(recv(&mut b.engine).await.1, query("SELECT 1"));
        assert!(b.sink.take().is_empty());
    }

    /// `KILL` with a literal identifier: rewritten for an identifier
    /// of this user, answered by the proxy for any other.
    #[tokio::test]
    async fn kill_is_rewritten_for_its_owner_and_answered_for_others() {
        let mut b = bench();
        let mine = b.ids.register("u-alice", "a-sql", 4242).unwrap();
        let theirs = b.ids.register("u-bob", "a-sql", 77).unwrap();

        send(
            &mut b.client,
            0,
            &query(&format!("kill query {};", mine.id)),
        )
        .await;
        assert_eq!(recv(&mut b.engine).await.1, query("KILL QUERY 4242"));
        send(&mut b.engine, 1, &ok(0)).await;
        assert_eq!(recv(&mut b.client).await.1[0], 0x00);

        for foreign in [
            theirs.id.to_string(),
            "4242".into(),
            "77".into(),
            "1".into(),
        ] {
            send(&mut b.client, 0, &query(&format!("KILL {foreign}"))).await;
            let (_, answer) = recv(&mut b.client).await;
            assert_eq!(
                wire::err_codes(&answer).map(|c| c.0),
                Some(1094),
                "{foreign}"
            );
        }
        // Nothing of those reached the engine.
        send(&mut b.client, 0, &query("SELECT 1")).await;
        assert_eq!(recv(&mut b.engine).await.1, query("SELECT 1"));

        let events = b.sink.take();
        assert_eq!(events.len(), 5);
        assert_eq!(events[0].sql, Some(Ok("KILL QUERY ?".to_string())));
        assert!(events[1..].iter().all(|e| e.status == Status::Error));
        // No identifier in what is reported.
        assert!(!format!("{events:?}").contains("4242"));
    }

    /// A prepare names its statement; its execution and its close
    /// name it too. A close has no answer.
    #[tokio::test]
    async fn prepared_statements_are_named_at_each_step() {
        let mut b = bench();
        let mut prepare = vec![com::STMT_PREPARE];
        prepare.extend_from_slice(b"SELECT a FROM t WHERE id = ?");
        send(&mut b.client, 0, &prepare).await;
        recv(&mut b.engine).await;
        // Statement 9, one column, one parameter.
        send(&mut b.engine, 1, &[0, 9, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0]).await;
        send(&mut b.engine, 2, b"\x03def").await;
        send(&mut b.engine, 3, &eof(0)).await;
        send(&mut b.engine, 4, b"\x03def").await;
        send(&mut b.engine, 5, &eof(0)).await;
        for _ in 0..5 {
            recv(&mut b.client).await;
        }
        let mut execute = vec![com::STMT_EXECUTE, 9, 0, 0, 0, 0, 1, 0, 0, 0];
        execute.extend_from_slice(b"\x00\x01\x08\x00S3CR3T!!");
        send(&mut b.client, 0, &execute).await;
        recv(&mut b.engine).await;
        send(&mut b.engine, 1, &ok(0)).await;
        recv(&mut b.client).await;
        send(&mut b.client, 0, &[com::STMT_CLOSE, 9, 0, 0, 0]).await;
        recv(&mut b.engine).await;
        // No answer to a close: the next command follows at once.
        send(&mut b.client, 0, &[com::PING]).await;
        recv(&mut b.engine).await;
        send(&mut b.engine, 1, &ok(0)).await;
        recv(&mut b.client).await;

        let events = b.sink.take();
        let kinds: Vec<Kind> = events.iter().map(|e| e.kind).collect();
        assert_eq!(kinds, vec![Kind::Prepare, Kind::Execute, Kind::Close]);
        assert!(events.iter().all(|e| e.statement.as_deref() == Some("9")));
        assert_eq!(
            events[0].sql,
            Some(Ok("SELECT a FROM t WHERE id = ?".to_string()))
        );
        assert!(!format!("{events:?}").contains("S3CR3T"));
    }

    #[tokio::test]
    async fn the_side_that_closes_names_the_end() {
        let b = bench();
        drop(b.engine);
        assert_eq!(b.relay.await.unwrap().end, DbSessionEnd::EngineClosed);
        let b = bench();
        drop(b.client);
        assert_eq!(b.relay.await.unwrap().end, DbSessionEnd::ClientClosed);
        // A command out of sequence is not a command.
        let mut b = bench();
        send(&mut b.client, 3, &query("SELECT 1")).await;
        assert_eq!(b.relay.await.unwrap().end, DbSessionEnd::ClientClosed);
    }

    /// A change of database by its own command is in the journal,
    /// as the statement it stands for.
    #[tokio::test]
    async fn a_change_of_database_is_recorded() {
        let mut b = bench();
        for (name, answer) in [
            (&b"information_schema"[..], ok(0)),
            (
                &b"odd`name"[..],
                wire::err_packet(1049, "42000", "Unknown database"),
            ),
        ] {
            let mut payload = vec![com::INIT_DB];
            payload.extend_from_slice(name);
            send(&mut b.client, 0, &payload).await;
            assert_eq!(recv(&mut b.engine).await.1, payload);
            send(&mut b.engine, 1, &answer).await;
            recv(&mut b.client).await;
        }
        let events = b.sink.take();
        assert_eq!(events.len(), 2);
        assert_eq!(
            events[0].sql,
            Some(Ok("USE `information_schema`".to_string()))
        );
        assert_eq!(events[0].status, Status::Ok);
        assert_eq!(events[1].sql, Some(Ok("USE `odd``name`".to_string())));
        assert_eq!(events[1].status, Status::Error);
        assert_eq!(events[1].code, Some(*b"42000"));
        assert_eq!(use_statement(b"\xff"), Err(Omitted::Encoding));
    }

    #[test]
    fn the_served_commands_are_a_closed_list() {
        let served: Vec<u8> = (0u8..=255).filter(|c| shape_of(*c).is_some()).collect();
        assert_eq!(
            served,
            vec![
                0x01, 0x02, 0x03, 0x04, 0x09, 0x0E, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1F
            ]
        );
    }
}
