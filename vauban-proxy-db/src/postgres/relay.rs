//! The dialogue, once both sides are ready.
//!
//! Messages go through one by one, each way. The proxy reads every
//! header, bounds every length, and lets through only the messages
//! that belong to this phase of the protocol; it never relays a
//! stream it does not frame. A body is carried without being held:
//! a statement or a row may be as large as the protocol allows.
//!
//! From the client: queries, the extended protocol, the data of a
//! copy, the legacy function call, and the end. A password message,
//! or a tag that is none of these, ends the connection.
//!
//! From the engine: results, errors, notices, notifications,
//! parameter changes, the data of a copy. A new authentication
//! request, a new cancel pair or a replication stream ends the
//! connection: the engine's cancel pair never reaches the client,
//! and replication is not served.
//!
//! The tracker watches both directions and reports each statement
//! with its outcome. It never changes what the relay does.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use shared::messages::DbSessionEnd;
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, BufWriter};

use super::tracker::{Sink, Tracker};
use super::wire::{self, Header, WireError};
use crate::route::BoxedStream;

/// Tags a client may send once the session is ready.
pub const CLIENT_TAGS: &[u8] = b"QPBDECHSXdcfF";

/// Tags the engine may send once the session is ready.
pub const ENGINE_TAGS: &[u8] = b"123ACDEGHINSTVZcdnst";

/// Engine messages the tracker reads the body of, when small.
const READ_FOR_TRACKER: &[u8] = b"CEZ";

/// Client messages the tracker reads the body of, when small: the
/// text of a statement and the names. The tracker looks at nothing
/// else in them.
const READ_FROM_CLIENT: &[u8] = b"QPBDEC";

const BUFFER: usize = 64 * 1024;

/// How the dialogue ended, and what it carried each way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Relayed {
    pub end: DbSessionEnd,
    pub bytes_to_engine: u64,
    pub bytes_to_client: u64,
}

/// Why one direction stopped.
enum Stop {
    /// The reading side closed, or failed.
    Closed,
    /// The writing side failed.
    PeerGone,
    /// A message that does not belong here.
    Violation,
}

impl From<WireError> for Stop {
    fn from(e: WireError) -> Self {
        match e {
            WireError::Length | WireError::Malformed => Stop::Violation,
            WireError::Closed | WireError::Io(_) => Stop::Closed,
        }
    }
}

struct Shared {
    tracker: Mutex<Tracker>,
    sink: Arc<dyn Sink>,
}

impl Shared {
    fn tracker(&self) -> std::sync::MutexGuard<'_, Tracker> {
        self.tracker.lock().unwrap_or_else(|e| e.into_inner())
    }
}

async fn write_or_gone<W: AsyncWrite + Unpin>(writer: &mut W, bytes: &[u8]) -> Result<(), Stop> {
    writer.write_all(bytes).await.map_err(|_| Stop::PeerGone)
}

/// Carry the body of `header` to the writer; the header was written.
async fn carry<R, W>(
    reader: &mut R,
    writer: &mut W,
    header: Header,
    each: impl FnMut(&[u8]),
) -> Result<(), Stop>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    wire::carry_body(reader, writer, header.body, each)
        .await
        .map_err(|e| match e {
            // The reader ended, or the writer failed: told apart by
            // the caller's next read. A failed write is the common
            // case of an i/o error here.
            WireError::Io(_) => Stop::PeerGone,
            other => Stop::from(other),
        })
}

async fn client_to_engine<R, W>(
    mut reader: BufReader<R>,
    mut writer: W,
    shared: &Shared,
    carried: &AtomicU64,
) -> Stop
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let stop: Result<(), Stop> = async {
        loop {
            let header = wire::read_header(&mut reader).await?.ok_or(Stop::Closed)?;
            if !CLIENT_TAGS.contains(&header.tag) {
                return Err(Stop::Violation);
            }
            let read_it = READ_FROM_CLIENT.contains(&header.tag)
                && usize::try_from(header.body).is_ok_and(|n| n <= wire::MAX_PARSED_BYTES);
            if read_it {
                let body = wire::read_body(&mut reader, header.body).await?;
                shared.tracker().client(
                    header.tag,
                    Some(&body),
                    shared.sink.as_ref(),
                    Instant::now(),
                );
                write_or_gone(&mut writer, &header.encode()).await?;
                write_or_gone(&mut writer, &body).await?;
            } else {
                shared
                    .tracker()
                    .client(header.tag, None, shared.sink.as_ref(), Instant::now());
                write_or_gone(&mut writer, &header.encode()).await?;
                let copy = header.tag == b'd';
                carry(&mut reader, &mut writer, header, |chunk| {
                    if copy {
                        shared.tracker().copy_data(true, chunk);
                    }
                })
                .await?;
            }
            carried.fetch_add(header.wire_len(), Ordering::Relaxed);
            if header.tag == b'X' {
                return Err(Stop::Closed);
            }
            // Nothing more is waiting: what was written must leave.
            if reader.buffer().is_empty() {
                writer.flush().await.map_err(|_| Stop::PeerGone)?;
            }
        }
    }
    .await;
    let _ = writer.flush().await;
    match stop {
        Ok(()) => Stop::Closed,
        Err(stop) => stop,
    }
}

async fn engine_to_client<R, W>(
    mut reader: BufReader<R>,
    mut writer: W,
    shared: &Shared,
    carried: &AtomicU64,
) -> Stop
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let stop: Result<(), Stop> = async {
        loop {
            let header = wire::read_header(&mut reader).await?.ok_or(Stop::Closed)?;
            if !ENGINE_TAGS.contains(&header.tag) {
                return Err(Stop::Violation);
            }
            write_or_gone(&mut writer, &header.encode()).await?;
            let read_it = READ_FOR_TRACKER.contains(&header.tag)
                && usize::try_from(header.body).is_ok_and(|n| n <= wire::MAX_PARSED_BYTES);
            if read_it {
                let body = wire::read_body(&mut reader, header.body).await?;
                shared.tracker().server(
                    header.tag,
                    Some(&body),
                    shared.sink.as_ref(),
                    Instant::now(),
                );
                write_or_gone(&mut writer, &body).await?;
            } else {
                shared
                    .tracker()
                    .server(header.tag, None, shared.sink.as_ref(), Instant::now());
                let copy = header.tag == b'd';
                carry(&mut reader, &mut writer, header, |chunk| {
                    if copy {
                        shared.tracker().copy_data(false, chunk);
                    }
                })
                .await?;
            }
            carried.fetch_add(header.wire_len(), Ordering::Relaxed);
            if reader.buffer().is_empty() {
                writer.flush().await.map_err(|_| Stop::PeerGone)?;
            }
        }
    }
    .await;
    let _ = writer.flush().await;
    match stop {
        Ok(()) => Stop::Closed,
        Err(stop) => stop,
    }
}

/// Run the dialogue until one side ends it.
pub async fn relay(client: BoxedStream, engine: BoxedStream, sink: Arc<dyn Sink>) -> Relayed {
    let (client_read, client_write) = tokio::io::split(client);
    let (engine_read, engine_write) = tokio::io::split(engine);
    let shared = Shared {
        tracker: Mutex::new(Tracker::new()),
        sink,
    };
    let (to_engine, to_client) = (AtomicU64::new(0), AtomicU64::new(0));
    let mut client_write = BufWriter::with_capacity(BUFFER, client_write);

    let end = {
        let up = client_to_engine(
            BufReader::with_capacity(BUFFER, client_read),
            BufWriter::with_capacity(BUFFER, engine_write),
            &shared,
            &to_engine,
        );
        let down = engine_to_client(
            BufReader::with_capacity(BUFFER, engine_read),
            &mut client_write,
            &shared,
            &to_client,
        );
        tokio::select! {
            stop = up => match stop {
                Stop::Closed => DbSessionEnd::ClientClosed,
                Stop::PeerGone => DbSessionEnd::EngineClosed,
                Stop::Violation => DbSessionEnd::EngineRefused,
            },
            stop = down => match stop {
                Stop::Closed => DbSessionEnd::EngineClosed,
                Stop::PeerGone => DbSessionEnd::ClientClosed,
                Stop::Violation => DbSessionEnd::Internal,
            },
        }
    };
    if end.is_failure() {
        // The client is told, in the proxy's own words, then closed.
        let _ = client_write
            .write_all(&wire::error_response(
                "FATAL",
                "08P01",
                "Vauban: a message that this tunnel does not serve ended the connection",
            ))
            .await;
    }
    let _ = client_write.flush().await;
    let _ = client_write.shutdown().await;
    shared
        .tracker()
        .finish(shared.sink.as_ref(), Instant::now());
    Relayed {
        end,
        bytes_to_engine: to_engine.load(Ordering::Relaxed),
        bytes_to_client: to_client.load(Ordering::Relaxed),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::postgres::tracker::tests::Collect;
    use crate::postgres::tracker::{Kind, Status};
    use tokio::io::{AsyncReadExt, DuplexStream};

    fn message(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        wire::put_message(&mut out, tag, body);
        out
    }

    struct Bench {
        client: DuplexStream,
        engine: DuplexStream,
        sink: Arc<Collect>,
        relay: tokio::task::JoinHandle<Relayed>,
    }

    fn bench() -> Bench {
        let (client, client_side) = tokio::io::duplex(1 << 20);
        let (engine, engine_side) = tokio::io::duplex(1 << 20);
        let sink = Arc::new(Collect::default());
        let relay = tokio::spawn(relay(
            Box::new(client_side),
            Box::new(engine_side),
            sink.clone(),
        ));
        Bench {
            client,
            engine,
            sink,
            relay,
        }
    }

    async fn read_n(stream: &mut DuplexStream, n: usize) -> Vec<u8> {
        let mut buf = vec![0u8; n];
        stream.read_exact(&mut buf).await.unwrap();
        buf
    }

    #[tokio::test]
    async fn a_query_and_its_result_go_through_and_are_reported() {
        let mut b = bench();
        let query = message(b'Q', b"select 1\0");
        b.client.write_all(&query).await.unwrap();
        assert_eq!(read_n(&mut b.engine, query.len()).await, query);

        let mut answer = message(b'T', b"\0\0");
        answer.extend(message(b'D', b"\0\x01\0\0\0\x011"));
        answer.extend(message(b'C', b"SELECT 1\0"));
        answer.extend(wire::ready_for_query(b'I'));
        b.engine.write_all(&answer).await.unwrap();
        assert_eq!(read_n(&mut b.client, answer.len()).await, answer);

        let end = message(b'X', b"");
        b.client.write_all(&end).await.unwrap();
        assert_eq!(read_n(&mut b.engine, end.len()).await, end);
        let relayed = b.relay.await.unwrap();
        assert_eq!(relayed.end, DbSessionEnd::ClientClosed);
        assert_eq!(relayed.bytes_to_engine, (query.len() + end.len()) as u64);
        assert_eq!(relayed.bytes_to_client, answer.len() as u64);

        let events = b.sink.take();
        assert_eq!(events.len(), 1);
        assert_eq!(
            (events[0].kind, events[0].status, events[0].rows),
            (Kind::Query, Status::Ok, Some(1))
        );
    }

    /// A message far larger than any buffer goes through whole.
    #[tokio::test]
    async fn a_large_message_is_carried_without_being_held() {
        let mut b = bench();
        let mut body = vec![b'x'; 3 * BUFFER + 17];
        body.push(0);
        let query = message(b'Q', &body);
        let expected = query.clone();
        let writer = tokio::spawn(async move {
            b.client.write_all(&query).await.unwrap();
            b.client
        });
        let got = read_n(&mut b.engine, expected.len()).await;
        assert_eq!(got, expected);
        drop(writer.await.unwrap());
        assert_eq!(b.relay.await.unwrap().end, DbSessionEnd::ClientClosed);
    }

    /// A client that sends what is not of this phase: a password
    /// message, a tag that is none. Nothing of it reaches the engine;
    /// the client is told in the proxy's words.
    #[tokio::test]
    async fn attack_client_message_outside_the_phase_ends_the_connection() {
        for tag in [b'p', b'R', b'Z', 0u8, 0xff] {
            let mut b = bench();
            b.client.write_all(&message(tag, b"abc\0")).await.unwrap();
            let relayed = b.relay.await.unwrap();
            assert_eq!(relayed.end, DbSessionEnd::EngineRefused, "{tag}");
            assert_eq!(relayed.bytes_to_engine, 0);
            let mut to_engine = Vec::new();
            b.engine.read_to_end(&mut to_engine).await.unwrap();
            assert!(to_engine.is_empty(), "{tag}");
            let mut told = Vec::new();
            b.client.read_to_end(&mut told).await.unwrap();
            let text = String::from_utf8_lossy(&told);
            assert!(text.contains("FATAL") && text.contains("Vauban:"), "{tag}");
        }
    }

    /// The engine sends what must not reach a client once the session
    /// is ready: a cancel pair, an authentication request, a
    /// replication stream. The connection ends and the message is not
    /// relayed.
    #[tokio::test]
    async fn attack_engine_message_outside_the_phase_is_not_relayed() {
        for tag in *b"KRWv?" {
            let mut b = bench();
            b.engine
                .write_all(&message(tag, &[0, 0, 0x10, 0x92, 0, 0, 0, 0x63]))
                .await
                .unwrap();
            let relayed = b.relay.await.unwrap();
            assert_eq!(relayed.end, DbSessionEnd::Internal, "{}", tag as char);
            assert_eq!(relayed.bytes_to_client, 0);
            let mut told = Vec::new();
            b.client.read_to_end(&mut told).await.unwrap();
            // Only the proxy's own error: no byte of the engine's.
            assert_eq!(told[0], b'E');
            assert!(
                !told.windows(4).any(|w| w == [0, 0, 0x10, 0x92]),
                "{}",
                tag as char
            );
        }
    }

    /// A header that declares an impossible length, from either side.
    #[tokio::test]
    async fn attack_impossible_length_ends_the_connection() {
        let mut b = bench();
        b.client.write_all(&[b'Q', 0, 0, 0, 2]).await.unwrap();
        assert_eq!(b.relay.await.unwrap().end, DbSessionEnd::EngineRefused);

        let mut b = bench();
        b.engine
            .write_all(&[b'D', 0x7f, 0xff, 0xff, 0xff])
            .await
            .unwrap();
        assert_eq!(b.relay.await.unwrap().end, DbSessionEnd::Internal);
    }

    #[tokio::test]
    async fn the_side_that_closes_names_the_end() {
        let b = bench();
        drop(b.engine);
        assert_eq!(b.relay.await.unwrap().end, DbSessionEnd::EngineClosed);
        drop(b.client);

        let b = bench();
        drop(b.client);
        assert_eq!(b.relay.await.unwrap().end, DbSessionEnd::ClientClosed);
        // Pending statements end as unknown, none is left.
        assert!(b.sink.take().is_empty());
    }

    #[test]
    fn the_tag_lists_exclude_what_must_not_cross() {
        for tag in b"pR" {
            assert!(!CLIENT_TAGS.contains(tag));
        }
        for tag in b"KRWv" {
            assert!(!ENGINE_TAGS.contains(tag));
        }
        assert!(READ_FOR_TRACKER.iter().all(|t| ENGINE_TAGS.contains(t)));
    }
}
