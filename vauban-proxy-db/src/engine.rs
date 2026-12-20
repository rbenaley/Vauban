//! What speaks SQL on an open route.
//!
//! The listener authorizes a channel and the routes open its upstream
//! connection. What happens between the two streams is the business
//! of an engine adapter: it ends the protocol of the client, runs the
//! one of the engine, signs in with the role of the asset, and never
//! relays a stream it does not read.
//!
//! This module is the seam: the trait an adapter implements, and the
//! table of the adapters this process has, by protocol. A protocol
//! without an adapter is refused. The table starts empty.
//!
//! Not every channel a client opens is a SQL connection. A PostgreSQL
//! client stops a statement by a request on a second connection,
//! which serves nothing. The adapter is therefore asked first what
//! the channel is ([`Engine::first_word`]), before vauban-access is
//! asked anything: an ordinary connection goes on to its
//! authorization, its route and its journal; a technical request is
//! attached to the connection it is about, with an authorization of
//! its own and no session of its own.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use shared::messages::DbSessionEnd;

use crate::journal::Recorder;
use crate::route::{BoxedStream, Upstream};

/// How a SQL connection ended, and what it carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionOutcome {
    pub end: DbSessionEnd,
    /// Bytes of the SQL protocol sent to the engine.
    pub bytes_to_engine: u64,
    /// Bytes of the SQL protocol sent to the client.
    pub bytes_to_client: u64,
}

impl SessionOutcome {
    /// An end without counts: the connection never served, or was
    /// stopped from outside its adapter.
    pub const fn ended(end: DbSessionEnd) -> Self {
        Self {
            end,
            bytes_to_engine: 0,
            bytes_to_client: 0,
        }
    }
}

/// Whose tunnel a channel was opened on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Who<'a> {
    pub user_uuid: &'a str,
    pub asset_uuid: &'a str,
}

/// A request that is about a live connection and is not one: the
/// cancel request of a client.
pub struct Technical {
    /// The connection the request is about.
    pub session_id: String,
    /// What it asks, for the journal of that connection.
    pub kind: &'static str,
    /// What the adapter needs to carry it out. Opaque to the listener.
    pub ticket: Box<dyn std::any::Any + Send>,
}

/// What a channel turned out to be.
pub enum FirstWord {
    /// An ordinary SQL connection. `replay` is what the adapter read
    /// from the client to find out: it is given back to
    /// [`Engine::serve`] in front of the stream.
    Session { replay: Vec<u8> },
    /// A request about a live connection.
    Technical(Technical),
    /// Nothing that is served. The adapter has answered the client if
    /// its protocol has an answer; the channel is closed.
    Refused,
}

/// A stream with the bytes already read from it put back in front.
struct Replayed {
    replay: Vec<u8>,
    at: usize,
    inner: BoxedStream,
}

impl AsyncRead for Replayed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.at < self.replay.len() {
            let take = (self.replay.len() - self.at).min(buf.remaining());
            let (start, end) = (self.at, self.at + take);
            buf.put_slice(&self.replay[start..end]);
            self.at = end;
            if self.at == self.replay.len() {
                self.replay = Vec::new();
                self.at = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Replayed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// `client` with `replay` in front of what it has still to give.
pub fn replayed(replay: Vec<u8>, client: BoxedStream) -> BoxedStream {
    if replay.is_empty() {
        return client;
    }
    Box::new(Replayed {
        replay,
        at: 0,
        inner: client,
    })
}

/// One engine adapter.
#[async_trait::async_trait]
pub trait Engine: Send + Sync + 'static {
    /// Say what a channel is, before anything is authorized for it.
    ///
    /// An adapter whose engine speaks first has nothing to read: the
    /// default says "an ordinary connection" without touching the
    /// stream. An adapter whose client speaks first reads its first
    /// packet, and no more.
    async fn first_word(&self, _client: &mut BoxedStream, _who: Who<'_>) -> FirstWord {
        FirstWord::Session { replay: Vec::new() }
    }

    /// Carry out a technical request on an upstream connection of its
    /// own. `true` when the engine was sent the request.
    async fn technical(&self, _upstream: Upstream, _request: Technical) -> bool {
        false
    }

    /// Tell the client, in the words of its protocol, that the
    /// connection is not served, before the channel is closed.
    async fn refuse(&self, _client: &mut BoxedStream, _end: DbSessionEnd) {}

    /// Test an open route: sign in to the engine as the role of the
    /// asset, as [`Engine::serve`] would, then close. No statement is
    /// run and nothing is relayed. The error is the stable code of
    /// what refused.
    async fn probe(&self, _upstream: Upstream) -> Result<(), &'static str> {
        Err("probe_unsupported")
    }

    /// Serve one SQL connection until it ends: `client` is the
    /// channel of the tunnel, `upstream` the open route to the engine,
    /// `recorder` the journal of the connection, already started. The
    /// adapter writes what the connection does in it, and nothing a
    /// journal must not hold.
    ///
    /// The adapter is dropped when the connection is stopped from
    /// outside (its deadline, a termination, the end of its
    /// transport): both streams close with it.
    async fn serve(
        &self,
        client: BoxedStream,
        upstream: Upstream,
        recorder: Recorder,
    ) -> SessionOutcome;
}

/// The adapters of this process, by protocol.
#[derive(Clone, Default)]
pub struct Engines {
    by_protocol: HashMap<&'static str, Arc<dyn Engine>>,
}

impl Engines {
    /// No adapter: every channel is refused.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add the adapter of an engine. The key is the protocol of the
    /// asset, from the one list of engines.
    pub fn with(mut self, engine: shared::db_mandate::Engine, adapter: Arc<dyn Engine>) -> Self {
        self.by_protocol.insert(engine.protocol(), adapter);
        self
    }

    /// The adapter of a protocol. Exact match only.
    pub fn get(&self, protocol: &str) -> Option<Arc<dyn Engine>> {
        self.by_protocol.get(protocol).cloned()
    }

    pub fn is_empty(&self) -> bool {
        self.by_protocol.is_empty()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    struct Never;

    #[async_trait::async_trait]
    impl Engine for Never {
        async fn serve(
            &self,
            _client: BoxedStream,
            _upstream: Upstream,
            _recorder: Recorder,
        ) -> SessionOutcome {
            SessionOutcome::ended(DbSessionEnd::EngineRefused)
        }
    }

    #[test]
    fn the_table_starts_empty_and_matches_protocols_exactly() {
        let engines = Engines::new();
        assert!(engines.is_empty());
        assert!(engines.get("postgres").is_none());

        let engines = engines.with(shared::db_mandate::Engine::Postgres, Arc::new(Never));
        assert!(!engines.is_empty());
        assert!(engines.get("postgres").is_some());
        for other in ["mysql", "Postgres", "postgresql", "postgres ", ""] {
            assert!(engines.get(other).is_none(), "{other:?}");
        }
    }

    /// What was read to find out what a channel is comes back first,
    /// whole, then the stream goes on; writes go straight through.
    #[tokio::test]
    async fn replayed_bytes_come_first_then_the_stream() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (near, mut far) = tokio::io::duplex(1024);
        far.write_all(b" world").await.unwrap();
        let mut stream = replayed(b"hello".to_vec(), Box::new(near));
        // Small reads cross the boundary without losing a byte.
        let mut got = Vec::new();
        let mut one = [0u8; 2];
        while got.len() < 11 {
            let n = stream.read(&mut one).await.unwrap();
            got.extend_from_slice(&one[..n]);
        }
        assert_eq!(got, b"hello world");
        stream.write_all(b"back").await.unwrap();
        let mut back = [0u8; 4];
        far.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"back");
        // Nothing to replay: the stream itself.
        let (near, mut far) = tokio::io::duplex(64);
        far.write_all(b"x").await.unwrap();
        let mut stream = replayed(Vec::new(), Box::new(near));
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).await.unwrap();
        assert_eq!(&byte, b"x");
    }

    /// An adapter that says nothing about the first word serves
    /// ordinary connections and no technical request.
    #[tokio::test]
    async fn the_default_first_word_is_an_ordinary_connection() {
        let (near, _far) = tokio::io::duplex(64);
        let mut client: BoxedStream = Box::new(near);
        let who = Who {
            user_uuid: "u",
            asset_uuid: "a",
        };
        assert!(matches!(
            Never.first_word(&mut client, who).await,
            FirstWord::Session { replay } if replay.is_empty()
        ));
    }

    #[test]
    fn an_end_without_counts_carries_none() {
        let outcome = SessionOutcome::ended(DbSessionEnd::Deadline);
        assert_eq!(
            (
                outcome.end,
                outcome.bytes_to_engine,
                outcome.bytes_to_client
            ),
            (DbSessionEnd::Deadline, 0, 0)
        );
    }
}
