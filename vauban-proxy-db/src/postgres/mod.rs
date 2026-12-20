//! The PostgreSQL adapter.
//!
//! One SQL connection of a tunnel, from the first packet of the
//! client to its end. The adapter ends the protocol of the client and
//! runs a connection of its own to the engine; it never hands one
//! side's bytes to the other without framing them.
//!
//! 1. [`startup`]: read what the client sends first. The role must be
//!    the role of the asset, the database the asset's when it names
//!    one; the client is not asked for a password, the tunnel is its
//!    authentication. A cancel request is served here.
//! 2. [`upstream`]: verified TLS towards the engine when the route
//!    requires it, then the authentication the engine asks for, with
//!    the credential of the asset.
//! 3. The client is told it is authenticated, with the parameters the
//!    engine reported and a cancel pair of this proxy ([`cancel`]),
//!    never the engine's.
//! 4. [`relay`]: the dialogue, message by message, watched by the
//!    [`tracker`], whose reports are written in the journal of the
//!    connection ([`record`]) with every statement masked ([`mask`]).
//!
//! `postgres-protocol` builds the messages the proxy sends to the
//! engine and runs SCRAM-SHA-256. Framing, bounds and state are in
//! [`wire`], [`relay`] and [`tracker`]: a length is bounded before a
//! byte of its body is read.

pub mod cancel;
pub mod mask;
pub mod record;
pub mod relay;
pub mod startup;
pub mod tracker;
pub mod upstream;
pub mod wire;

use std::sync::Arc;
use std::time::Duration;

use shared::messages::DbSessionEnd;
use tokio::io::AsyncWriteExt;
use tracing::{info, warn};

use crate::engine::{Engine, FirstWord, SessionOutcome, Technical, Who};
use crate::journal::Recorder;
use crate::route::{BoxedStream, Upstream};

/// How long a client has to send its startup message.
pub const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the engine has to accept the connection.
pub const ENGINE_TIMEOUT: Duration = Duration::from_secs(30);

/// The adapter. One instance serves every PostgreSQL connection of
/// the process: it holds the cancel pairs. Each connection writes in
/// its own journal; `observer` sees the same reports (tests).
pub struct PostgresEngine {
    cancel: Arc<cancel::CancelKeys>,
    observer: Arc<dyn tracker::Sink>,
}

impl Default for PostgresEngine {
    fn default() -> Self {
        Self::new(Arc::new(tracker::NoSink))
    }
}

impl PostgresEngine {
    pub fn new(observer: Arc<dyn tracker::Sink>) -> Self {
        Self {
            cancel: cancel::CancelKeys::new(),
            observer,
        }
    }

    /// Live cancel pairs: one per established connection.
    pub fn live_connections(&self) -> usize {
        self.cancel.len()
    }

    async fn refuse(client: &mut BoxedStream, response: &[u8]) {
        let _ = client.write_all(response).await;
        let _ = client.flush().await;
        let _ = client.shutdown().await;
    }
}

#[async_trait::async_trait]
impl Engine for PostgresEngine {
    /// The client of a PostgreSQL connection speaks first: a startup
    /// message, or a cancel request. A cancel request is honoured for
    /// a live connection of the same user on the same asset; anything
    /// else reaches nothing, and the client is told nothing either
    /// way, as a PostgreSQL server tells nothing.
    async fn first_word(&self, client: &mut BoxedStream, who: Who<'_>) -> FirstWord {
        match startup::read_first_raw(client).await {
            Ok(Ok((startup::First::Startup(_), raw))) => FirstWord::Session { replay: raw },
            Ok(Ok((
                startup::First::Cancel {
                    process_id,
                    secret_key,
                },
                _,
            ))) => {
                let target =
                    self.cancel
                        .target(process_id, secret_key, who.user_uuid, who.asset_uuid);
                match target {
                    Some((session_id, pair)) => FirstWord::Technical(Technical {
                        session_id,
                        kind: "cancel",
                        ticket: Box::new(pair),
                    }),
                    None => {
                        warn!("postgres: cancel request for no connection of this user; dropped");
                        let _ = client.shutdown().await;
                        FirstWord::Refused
                    }
                }
            }
            Ok(Err(refusal)) => {
                info!(code = refusal.code(), "postgres: client refused");
                Self::refuse(client, &refusal.response()).await;
                FirstWord::Refused
            }
            // Closed before it said anything.
            Err(_) => FirstWord::Refused,
        }
    }

    /// Send the engine the cancel request of a client, with the
    /// engine's own pair, on a connection of its own.
    async fn technical(&self, upstream: Upstream, request: Technical) -> bool {
        let Ok(pair) = request.ticket.downcast::<(i32, i32)>() else {
            return false;
        };
        matches!(
            tokio::time::timeout(ENGINE_TIMEOUT, upstream::cancel(upstream, pair.0, pair.1)).await,
            Ok(Ok(()))
        )
    }

    /// The client reads why in the words of the proxy: the code of
    /// the end, nothing of the engine.
    async fn refuse(&self, client: &mut BoxedStream, end: DbSessionEnd) {
        let message = format!("Vauban: this connection is not served ({})", end.as_str());
        Self::refuse(client, &wire::error_response("FATAL", "08006", &message)).await;
    }

    async fn probe(&self, upstream: Upstream) -> Result<(), &'static str> {
        let database = upstream.resolution().sql_database.clone();
        let established = tokio::time::timeout(
            ENGINE_TIMEOUT,
            upstream::establish(upstream, database.as_deref(), &[]),
        )
        .await
        .map_err(|_| "pg_engine_timeout")?
        .map_err(|e| e.code())?;
        // Signed in: say goodbye as a client does, and close.
        let mut stream = established.stream;
        let _ = stream.write_all(&[b'X', 0, 0, 0, 4]).await;
        let _ = stream.shutdown().await;
        Ok(())
    }

    async fn serve(
        &self,
        mut client: BoxedStream,
        upstream: Upstream,
        recorder: Recorder,
    ) -> SessionOutcome {
        let resolution = upstream.resolution().clone();
        let session_id = resolution.session_id.as_str();

        // 1. What the client sends first.
        let first =
            match tokio::time::timeout(STARTUP_TIMEOUT, startup::read_first(&mut client)).await {
                Ok(Ok(Ok(first))) => first,
                Ok(Ok(Err(refusal))) => {
                    info!(
                        session_id,
                        code = refusal.code(),
                        "postgres: client refused"
                    );
                    Self::refuse(&mut client, &refusal.response()).await;
                    return SessionOutcome::ended(DbSessionEnd::EngineRefused);
                }
                // Closed before a startup, or silent.
                Ok(Err(_)) | Err(_) => return SessionOutcome::ended(DbSessionEnd::ClientClosed),
            };
        let startup = match first {
            startup::First::Startup(startup) => startup,
            // A cancel request is told apart before a connection is
            // authorized (`first_word`): one that arrives here has no
            // connection to be about.
            startup::First::Cancel { .. } => {
                let _ = client.shutdown().await;
                return SessionOutcome::ended(DbSessionEnd::EngineRefused);
            }
        };
        let accepted = match startup::accept(
            &startup,
            &resolution.sql_role,
            resolution.sql_database.as_deref(),
        ) {
            Ok(accepted) => accepted,
            Err(refusal) => {
                info!(
                    session_id,
                    code = refusal.code(),
                    "postgres: startup refused"
                );
                Self::refuse(&mut client, &refusal.response()).await;
                return SessionOutcome::ended(DbSessionEnd::EngineRefused);
            }
        };

        // 2. The engine.
        let established = match tokio::time::timeout(
            ENGINE_TIMEOUT,
            upstream::establish(upstream, accepted.database.as_deref(), &accepted.parameters),
        )
        .await
        {
            Ok(Ok(established)) => established,
            Ok(Err(e)) => {
                warn!(
                    session_id,
                    code = e.code(),
                    "postgres: engine connection failed"
                );
                // The proxy's own words and its code: nothing the
                // engine wrote.
                let message = format!(
                    "Vauban: the connection to the database could not be established ({})",
                    e.code()
                );
                Self::refuse(
                    &mut client,
                    &wire::error_response("FATAL", "08006", &message),
                )
                .await;
                return SessionOutcome::ended(if e.is_route() {
                    DbSessionEnd::RouteRefused
                } else {
                    DbSessionEnd::EngineRefused
                });
            }
            Err(_) => {
                warn!(session_id, "postgres: engine connection timed out");
                Self::refuse(
                    &mut client,
                    &wire::error_response(
                        "FATAL",
                        "08006",
                        "Vauban: the database did not answer in time",
                    ),
                )
                .await;
                return SessionOutcome::ended(DbSessionEnd::EngineRefused);
            }
        };

        // 3. The client is authenticated by its tunnel. It gets the
        // parameters of the session and a cancel pair of this proxy.
        let registration = self.cancel.register(
            &resolution.user_uuid,
            &resolution.asset_uuid,
            &resolution.session_id,
            established.process_id,
            established.secret_key,
        );
        let mut hello = Vec::new();
        if startup.minor > 0 || !startup.protocol_options.is_empty() {
            let options: Vec<&str> = startup
                .protocol_options
                .iter()
                .map(String::as_str)
                .collect();
            hello.extend(wire::negotiate_protocol_version(0, &options));
        }
        hello.extend(wire::authentication_ok());
        for (name, value) in &established.parameters {
            hello.extend(wire::parameter_status(name, value));
        }
        if let Some(registration) = registration.as_ref() {
            hello.extend(wire::backend_key_data(
                registration.process_id,
                registration.secret_key,
            ));
        }
        hello.extend(wire::ready_for_query(established.status));
        if client.write_all(&hello).await.is_err() || client.flush().await.is_err() {
            return SessionOutcome::ended(DbSessionEnd::ClientClosed);
        }
        info!(session_id, "postgres: session ready");

        // 4. The dialogue.
        let sink = Arc::new(record::JournalSink {
            recorder,
            observer: Arc::clone(&self.observer),
        });
        let relayed = relay::relay(client, established.stream, sink).await;
        drop(registration);
        SessionOutcome {
            end: relayed.end,
            bytes_to_engine: relayed.bytes_to_engine,
            bytes_to_client: relayed.bytes_to_client,
        }
    }
}
