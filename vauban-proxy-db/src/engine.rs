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

use std::collections::HashMap;
use std::sync::Arc;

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

/// One engine adapter.
#[async_trait::async_trait]
pub trait Engine: Send + Sync + 'static {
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
