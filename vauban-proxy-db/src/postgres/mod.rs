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

use crate::engine::{Engine, SessionOutcome};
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
            startup::First::Cancel {
                process_id,
                secret_key,
            } => {
                // Honoured for a live connection of the same user on
                // the same asset; anything else reaches nothing, and
                // the client is told nothing either way.
                match self.cancel.engine_pair(
                    process_id,
                    secret_key,
                    &resolution.user_uuid,
                    &resolution.asset_uuid,
                ) {
                    Some((engine_pid, engine_key)) => {
                        let sent = tokio::time::timeout(
                            ENGINE_TIMEOUT,
                            upstream::cancel(upstream, engine_pid, engine_key),
                        )
                        .await;
                        info!(
                            session_id,
                            sent = matches!(sent, Ok(Ok(()))),
                            "postgres: cancel request forwarded"
                        );
                    }
                    None => warn!(
                        session_id,
                        "postgres: cancel request for no connection of this user; dropped"
                    ),
                }
                let _ = client.shutdown().await;
                return SessionOutcome::ended(DbSessionEnd::ClientClosed);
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
