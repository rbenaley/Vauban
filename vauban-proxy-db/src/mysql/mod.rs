//! The MySQL and MariaDB adapter.
//!
//! One SQL connection of a tunnel, from the greeting to its end. The
//! adapter is a server to the client and a client of the engine; it
//! never hands one side's bytes to the other without framing them.
//! MariaDB is served by the same adapter: its assets are MySQL
//! assets, and the proxy offers neither side the MariaDB extensions.
//!
//! 1. [`handshake`]: the greeting of the engine, verified TLS when
//!    the route requires it, then the client, authenticated by its
//!    tunnel (the role of the asset, an empty password), then the
//!    sign-in to the engine with the credential of the asset.
//! 2. The client gets a connection identifier of this proxy
//!    ([`kill`]), never the engine's.
//! 3. [`relay`]: the commands, one by one, each with its whole answer,
//!    written in the journal of the connection with every statement
//!    masked ([`mask`]).
//!
//! Framing, bounds and state are in [`wire`], [`handshake`] and
//! [`relay`]; the answers to the authentication of an engine are in
//! [`auth`]. A length is bounded before its payload is read.
//!
//! The lines of the journal have the shape of the PostgreSQL ones:
//! the events and their writer are shared with that adapter.

pub mod auth;
pub mod handshake;
pub mod kill;
pub mod mask;
pub mod relay;
pub mod wire;

use std::sync::Arc;
use std::time::Duration;

use shared::messages::DbSessionEnd;
use tokio::io::AsyncWriteExt;
use tracing::{info, warn};

use crate::engine::{Engine, SessionOutcome};
use crate::journal::Recorder;
use crate::postgres::record::JournalSink;
use crate::postgres::tracker::{NoSink, Sink};
use crate::route::{BoxedStream, Upstream};

/// How long a client has to answer the greeting.
pub const CLIENT_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the engine has for each step of its handshake.
pub const ENGINE_TIMEOUT: Duration = Duration::from_secs(30);

/// The adapter. One instance serves every MySQL and MariaDB
/// connection of the process: it holds the connection identifiers.
pub struct MysqlEngine {
    ids: Arc<kill::ConnectionIds>,
    observer: Arc<dyn Sink>,
}

impl Default for MysqlEngine {
    fn default() -> Self {
        Self::new(Arc::new(NoSink))
    }
}

impl MysqlEngine {
    pub fn new(observer: Arc<dyn Sink>) -> Self {
        Self {
            ids: kill::ConnectionIds::new(),
            observer,
        }
    }

    /// Live connection identifiers: one per established connection.
    pub fn live_connections(&self) -> usize {
        self.ids.len()
    }

    /// Tell the client why, in the proxy's own words, and close.
    async fn refuse(client: &mut BoxedStream, seq: u8, packet: &[u8]) {
        let _ = wire::write_packet(client, seq, packet).await;
        let _ = client.shutdown().await;
    }
}

#[async_trait::async_trait]
impl Engine for MysqlEngine {
    /// A connection that is not served: in this protocol the server
    /// speaks first, and an error may stand in place of its greeting.
    async fn refuse(&self, client: &mut BoxedStream, end: DbSessionEnd) {
        let message = format!("Vauban: this connection is not served ({})", end.as_str());
        Self::refuse(client, 0, &wire::err_packet(1105, "08S01", &message)).await;
    }

    async fn probe(&self, upstream: Upstream) -> Result<(), &'static str> {
        let database = upstream.resolution().sql_database.clone();
        let signed_in = async {
            let greeted = handshake::greet_engine(upstream).await?;
            let capabilities = handshake::offered(&greeted.greeting);
            let charset = greeted.greeting.charset;
            greeted
                .sign_in(capabilities, charset, database.as_deref())
                .await
        };
        let established = tokio::time::timeout(ENGINE_TIMEOUT, signed_in)
            .await
            .map_err(|_| "my_engine_timeout")?
            .map_err(|e| e.code())?;
        // Signed in: say goodbye as a client does, and close.
        let mut stream = established.stream;
        let _ = wire::write_packet(&mut stream, 0, &[relay::com::QUIT]).await;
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
        let failed = |e: handshake::HandshakeError| {
            // The numbers of the engine's refusal, never its text.
            let (engine_code, sqlstate) = match e {
                handshake::HandshakeError::Refused(Some((code, state))) => (
                    Some(code),
                    state.map(|s| String::from_utf8_lossy(&s).to_string()),
                ),
                _ => (None, None),
            };
            warn!(
                session_id,
                code = e.code(),
                engine_code,
                sqlstate,
                "mysql: engine connection failed"
            );
            (
                wire::err_packet(
                    1105,
                    "08S01",
                    &format!(
                        "Vauban: the connection to the database could not be established ({})",
                        e.code()
                    ),
                ),
                if e.is_route() {
                    DbSessionEnd::RouteRefused
                } else {
                    DbSessionEnd::EngineRefused
                },
            )
        };
        let timed_out = || {
            (
                wire::err_packet(1105, "08S01", "Vauban: the database did not answer in time"),
                DbSessionEnd::EngineRefused,
            )
        };

        // 1. The engine: its greeting.
        let greeted =
            match tokio::time::timeout(ENGINE_TIMEOUT, handshake::greet_engine(upstream)).await {
                Ok(Ok(greeted)) => greeted,
                Ok(Err(e)) => {
                    let (packet, end) = failed(e);
                    Self::refuse(&mut client, 0, &packet).await;
                    return SessionOutcome::ended(end);
                }
                Err(_) => {
                    let (packet, end) = timed_out();
                    Self::refuse(&mut client, 0, &packet).await;
                    return SessionOutcome::ended(end);
                }
            };

        // 2. The client: an identifier of the proxy, never the
        // engine's. Without one the connection is not served.
        let Some(registration) = self.ids.register(
            &resolution.user_uuid,
            &resolution.asset_uuid,
            greeted.greeting.connection_id,
        ) else {
            let packet = wire::err_packet(1105, "08S01", "Vauban: this connection is not served");
            Self::refuse(&mut client, 0, &packet).await;
            return SessionOutcome::ended(DbSessionEnd::Internal);
        };
        let mut nonce = [0u8; 20];
        if getrandom::fill(&mut nonce).is_err() {
            return SessionOutcome::ended(DbSessionEnd::Internal);
        }
        // A nonce holds no NUL: it is read as a terminated string.
        nonce.iter_mut().for_each(|b| *b = (*b % 94) + 33);
        let offered = handshake::offered(&greeted.greeting);
        let greeting = handshake::client_greeting(&greeted.greeting, registration.id, &nonce);
        if wire::write_packet(&mut client, 0, &greeting).await.is_err() {
            return SessionOutcome::ended(DbSessionEnd::ClientClosed);
        }
        let answer =
            match tokio::time::timeout(CLIENT_TIMEOUT, wire::read_packet(&mut client)).await {
                Ok(Ok((1, payload))) => payload,
                // Closed, silent, or out of sequence.
                _ => return SessionOutcome::ended(DbSessionEnd::ClientClosed),
            };
        let accepted = handshake::parse_client_response(&answer, offered).and_then(|response| {
            handshake::accept(
                &response,
                &resolution.sql_role,
                resolution.sql_database.as_deref(),
            )
            .map(|database| (response, database))
        });
        let (response, database) = match accepted {
            Ok(accepted) => accepted,
            Err(refusal) => {
                info!(session_id, code = refusal.code(), "mysql: client refused");
                Self::refuse(&mut client, 2, &refusal.packet()).await;
                return SessionOutcome::ended(DbSessionEnd::EngineRefused);
            }
        };

        // 3. TLS when the route requires it, then the sign-in.
        let established = match tokio::time::timeout(
            ENGINE_TIMEOUT,
            greeted.sign_in(response.capabilities, response.charset, database.as_deref()),
        )
        .await
        {
            Ok(Ok(established)) => established,
            Ok(Err(e)) => {
                let (packet, end) = failed(e);
                Self::refuse(&mut client, 2, &packet).await;
                return SessionOutcome::ended(end);
            }
            Err(_) => {
                let (packet, end) = timed_out();
                Self::refuse(&mut client, 2, &packet).await;
                return SessionOutcome::ended(end);
            }
        };
        if wire::write_packet(&mut client, 2, &wire::ok_packet(established.status))
            .await
            .is_err()
        {
            return SessionOutcome::ended(DbSessionEnd::ClientClosed);
        }
        info!(session_id, "mysql: session ready");

        // 4. The commands.
        let sink = Arc::new(JournalSink {
            recorder,
            observer: Arc::clone(&self.observer),
        });
        let relayed = relay::relay(
            client,
            established.stream,
            sink,
            relay::Owner {
                ids: Arc::clone(&self.ids),
                user_uuid: resolution.user_uuid.clone(),
                asset_uuid: resolution.asset_uuid.clone(),
            },
            established.status & handshake::status::IN_TRANS != 0,
        )
        .await;
        drop(registration);
        SessionOutcome {
            end: relayed.end,
            bytes_to_engine: relayed.bytes_to_engine,
            bytes_to_client: relayed.bytes_to_client,
        }
    }
}
