//! The three routes to an engine.
//!
//! vauban-access authorized one SQL connection and returned how its
//! engine is reached. This module turns that answer into one stream
//! towards the engine, or into a refusal with a code. There are three
//! routes and no other; none falls back to another, and there is no
//! route in clear over the network:
//!
//! - `direct_tls`: a socket to the engine, then TLS verified by the
//!   engine adapter before it sends anything that matters;
//! - `ssh_tls`: a socket to the SSH gateway of the asset, one channel
//!   to the engine, then the same verified TLS inside the channel;
//! - `ssh_loopback`: a socket to the gateway, one channel to the
//!   loopback of that host, and no SQL TLS: the gateway is the trust
//!   boundary. The only socket asked of the supervisor is the
//!   gateway's.
//!
//! Order, the same for the three:
//!
//! 1. the answer must agree with its route. Nothing is completed from
//!    a default: a direct route without a TLS name, or a route
//!    without TLS whose destination is not a loopback, is refused
//!    before anything is asked of anyone;
//! 2. the session token is verified here, for this user, this asset,
//!    this protocol, this session, this gateway and this revision of
//!    the route;
//! 3. the credential of the gateway, when there is one, is decrypted;
//! 4. the supervisor is asked for the socket, under the same token;
//! 5. the gateway hop, when there is one: host key, credential,
//!    channel.
//!
//! The password of the SQL role is not decrypted here. The engine
//! adapter asks for it when it is about to sign in, after the TLS of
//! the engine was verified: a failed verification precedes the
//! decryption of the secret it protects.

use std::sync::Arc;

use secrecy::SecretString;
use shared::asset_secret::SecretUse;
use shared::messages::{DbChannelResolution, DbGatewayAccess, DbRouteMode, DbSessionEnd};
use shared::session_token::TokenRoute;
use shared::ssh_client::HostKeyRefusal;
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::{info, warn};

use crate::broker::{Broker, BrokerError};
use crate::gateway::{self, GatewayCredential, GatewayError, Hop};
use crate::tls::{self, Expectation, TlsError};
use crate::vault::{VaultClient, VaultError};

/// A stream towards an engine, whatever carries it.
pub trait SqlStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> SqlStream for T {}

/// The stream of one upstream connection.
pub type BoxedStream = Box<dyn SqlStream>;

/// Why no stream was opened. A closed set of codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RouteError {
    #[error("the authorization does not agree with its route")]
    Inconsistent,
    #[error("the session token was refused")]
    Token,
    #[error("the credential of the gateway is not usable")]
    GatewayCredential,
    #[error("credential: {0}")]
    Vault(#[from] VaultError),
    #[error("socket: {0}")]
    Broker(#[from] BrokerError),
    #[error("gateway: {0}")]
    Gateway(#[from] GatewayError),
}

impl RouteError {
    /// Stable code, for the journal and the logs.
    pub const fn code(self) -> &'static str {
        match self {
            RouteError::Inconsistent => "route_inconsistent",
            RouteError::Token => "route_token_refused",
            RouteError::GatewayCredential => "route_gateway_credential",
            RouteError::Vault(e) => e.code(),
            RouteError::Broker(e) => e.code(),
            RouteError::Gateway(e) => e.code(),
        }
    }

    /// How a connection ends when its route is refused. Another host key
    /// than the pinned one is told apart: the asset is marked.
    pub const fn end(self) -> DbSessionEnd {
        match self {
            RouteError::Gateway(GatewayError::HostKey(HostKeyRefusal::Mismatch)) => {
                DbSessionEnd::GatewayIdentityRefused
            }
            _ => DbSessionEnd::RouteRefused,
        }
    }
}

/// Who verifies the session token of an authorization.
pub trait TokenGate: Send + Sync + 'static {
    fn verify(&self, resolution: &DbChannelResolution, route: TokenRoute) -> bool;
}

/// Who opens the socket this process cannot open.
#[async_trait::async_trait]
pub trait Dialer: Send + Sync + 'static {
    async fn connect(
        &self,
        session_id: &str,
        host: &str,
        port: u16,
        session_token: Vec<u8>,
    ) -> Result<BoxedStream, BrokerError>;
}

/// Who turns a vault envelope into its clear value.
#[async_trait::async_trait]
pub trait Secrets: Send + Sync + 'static {
    /// The secret of this asset for this use, and no other.
    async fn decrypt(
        &self,
        used_for: SecretUse,
        asset_uuid: &str,
        ciphertext: &str,
    ) -> Result<SecretString, VaultError>;
}

/// Production: the process-wide verifying key and replay cache.
pub struct ProxyGate;

impl TokenGate for ProxyGate {
    fn verify(&self, resolution: &DbChannelResolution, route: TokenRoute) -> bool {
        shared::session_token::proxy_gate::verify_routed_proxy(
            &resolution.session_token,
            &resolution.user_uuid,
            &resolution.asset_uuid,
            &resolution.protocol,
            &resolution.session_id,
            route,
        )
    }
}

#[async_trait::async_trait]
impl Dialer for Broker {
    async fn connect(
        &self,
        session_id: &str,
        host: &str,
        port: u16,
        session_token: Vec<u8>,
    ) -> Result<BoxedStream, BrokerError> {
        let socket = Broker::connect(self, session_id, host, port, session_token).await?;
        Ok(Box::new(socket))
    }
}

#[async_trait::async_trait]
impl Secrets for VaultClient {
    async fn decrypt(
        &self,
        used_for: SecretUse,
        asset_uuid: &str,
        ciphertext: &str,
    ) -> Result<SecretString, VaultError> {
        VaultClient::decrypt(self, used_for, asset_uuid, ciphertext).await
    }
}

/// A vault that is not there: every credential is unavailable.
pub struct NoVault;

#[async_trait::async_trait]
impl Secrets for NoVault {
    async fn decrypt(&self, _: SecretUse, _: &str, _: &str) -> Result<SecretString, VaultError> {
        Err(VaultError::Unavailable)
    }
}

/// What the routes are opened with.
pub struct Routes {
    gate: Arc<dyn TokenGate>,
    dialer: Arc<dyn Dialer>,
    secrets: Arc<dyn Secrets>,
    /// Operator CA bundle, PEM: for the assets without a CA of their
    /// own, next to the public roots.
    operator_bundle_pem: Option<String>,
}

/// One open upstream connection, before the engine speaks on it.
pub struct Upstream {
    stream: BoxedStream,
    resolution: DbChannelResolution,
    secrets: Arc<dyn Secrets>,
    operator_bundle_pem: Option<String>,
}

impl std::fmt::Debug for Upstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Upstream")
            .field("session_id", &self.resolution.session_id)
            .field("route_mode", &self.resolution.route_mode)
            .finish_non_exhaustive()
    }
}

impl Routes {
    pub fn new(
        gate: Arc<dyn TokenGate>,
        dialer: Arc<dyn Dialer>,
        secrets: Arc<dyn Secrets>,
        operator_bundle_pem: Option<String>,
    ) -> Self {
        Self {
            gate,
            dialer,
            secrets,
            operator_bundle_pem,
        }
    }

    /// Open the upstream connection of one authorized channel.
    pub async fn open(&self, resolution: DbChannelResolution) -> Result<Upstream, RouteError> {
        let outcome = self.open_stream(&resolution).await;
        match outcome {
            Ok(stream) => {
                info!(
                    session_id = %resolution.session_id,
                    route = resolution.route_mode.as_str(),
                    "upstream connection opened"
                );
                Ok(Upstream {
                    stream,
                    resolution,
                    secrets: Arc::clone(&self.secrets),
                    operator_bundle_pem: self.operator_bundle_pem.clone(),
                })
            }
            Err(e) => {
                warn!(
                    session_id = %resolution.session_id,
                    route = resolution.route_mode.as_str(),
                    code = e.code(),
                    "upstream connection refused"
                );
                Err(e)
            }
        }
    }

    async fn open_stream(
        &self,
        resolution: &DbChannelResolution,
    ) -> Result<BoxedStream, RouteError> {
        // 1. The answer agrees with its route, or nothing happens.
        if !resolution.is_consistent() {
            return Err(RouteError::Inconsistent);
        }
        let gateway = match (resolution.route_mode, resolution.gateway.as_ref()) {
            (DbRouteMode::DirectTls, None) => None,
            (DbRouteMode::SshTls | DbRouteMode::SshLoopback, Some(gateway)) => Some(gateway),
            _ => return Err(RouteError::Inconsistent),
        };

        // 2. The token, bound to this gateway and this revision.
        let route = TokenRoute {
            gateway_asset_uuid: gateway.map(|g| g.asset_uuid.clone()).unwrap_or_default(),
            route_revision: resolution.route_revision,
        };
        if !self.gate.verify(resolution, route) {
            return Err(RouteError::Token);
        }

        // 3. The credential of the gateway, before a socket is asked
        // for: a gateway that cannot be signed in to costs no
        // connection.
        let credential = match gateway {
            Some(gateway) => Some(self.gateway_credential(gateway).await?),
            None => None,
        };

        // 4. The one socket of this connection: the engine on a direct
        // route, the gateway otherwise.
        let socket = self
            .dialer
            .connect(
                &resolution.session_id,
                &resolution.broker_host,
                resolution.broker_port,
                resolution.session_token.clone(),
            )
            .await?;

        // 5. The hop.
        match (gateway, credential) {
            (Some(gateway), Some(credential)) => {
                let stream = gateway::open(
                    socket,
                    Hop {
                        session_id: &resolution.session_id,
                        username: &gateway.username,
                        credential: &credential,
                        expected_host_key: &gateway.expected_host_key,
                        sql_host: &resolution.sql_host,
                        sql_port: resolution.sql_port,
                    },
                )
                .await?;
                Ok(Box::new(stream))
            }
            _ => Ok(socket),
        }
    }

    async fn gateway_credential(
        &self,
        gateway: &DbGatewayAccess,
    ) -> Result<GatewayCredential, RouteError> {
        // The gateway is an SSH asset of its own: its secrets name it.
        let asset = gateway.asset_uuid.as_str();
        match gateway.auth_type.as_str() {
            "password" => {
                let ciphertext = gateway
                    .password_ciphertext
                    .as_deref()
                    .ok_or(RouteError::GatewayCredential)?;
                Ok(GatewayCredential::Password(
                    self.secrets
                        .decrypt(SecretUse::SshPassword, asset, ciphertext)
                        .await?,
                ))
            }
            "ssh_key" => {
                let ciphertext = gateway
                    .private_key_ciphertext
                    .as_deref()
                    .ok_or(RouteError::GatewayCredential)?;
                let key_pem = self
                    .secrets
                    .decrypt(SecretUse::SshPrivateKey, asset, ciphertext)
                    .await?;
                let passphrase = match gateway.passphrase_ciphertext.as_deref() {
                    Some(ciphertext) => Some(
                        self.secrets
                            .decrypt(SecretUse::SshPassphrase, asset, ciphertext)
                            .await?,
                    ),
                    None => None,
                };
                Ok(GatewayCredential::PrivateKey {
                    key_pem,
                    passphrase,
                })
            }
            // An unknown kind is no kind: it is not read as another.
            _ => Err(RouteError::GatewayCredential),
        }
    }
}

impl Upstream {
    /// What vauban-access authorized.
    pub fn resolution(&self) -> &DbChannelResolution {
        &self.resolution
    }

    /// True when the engine must be spoken to under verified TLS.
    pub fn requires_tls(&self) -> bool {
        self.resolution.route_mode.uses_sql_tls()
    }

    /// The stream, for the bytes an engine exchanges before its TLS
    /// (the request to switch, and the answer).
    pub fn stream_mut(&mut self) -> &mut BoxedStream {
        &mut self.stream
    }

    /// The stream as it is, for a route without SQL TLS. `None` when
    /// the route requires TLS: the stream of such a route leaves this
    /// type only through [`Upstream::into_tls`].
    pub fn into_plain(self) -> Result<(BoxedStream, Session), Box<Self>> {
        if self.requires_tls() {
            return Err(Box::new(self));
        }
        let session = Session {
            resolution: self.resolution,
            secrets: self.secrets,
        };
        Ok((self.stream, session))
    }

    /// Switch the stream to TLS and verify the engine: its chain, its
    /// name, and its pin when the asset has one. Called by the engine
    /// adapter at the point of its protocol where TLS starts.
    ///
    /// On an error the stream is gone. There is no second attempt and
    /// no continuation in clear.
    pub async fn into_tls(self) -> Result<(BoxedStream, Session), TlsError> {
        let Some(server_name) = self.resolution.tls_server_name.as_deref() else {
            // A route without SQL TLS has no name to verify against.
            return Err(TlsError::InvalidServerName);
        };
        if !self.requires_tls() {
            return Err(TlsError::InvalidServerName);
        }
        let expectation = Expectation {
            server_name,
            asset_ca_pem: self.resolution.tls_ca_pem.as_deref(),
            operator_bundle_pem: self.operator_bundle_pem.as_deref(),
            cert_pin: self.resolution.tls_cert_pin.as_deref(),
        };
        let stream = tls::upgrade(self.stream, &expectation).await?;
        let session = Session {
            resolution: self.resolution,
            secrets: self.secrets,
        };
        Ok((Box::new(stream), session))
    }
}

/// What an engine adapter signs in with, once its stream is the one
/// it will speak on: under verified TLS, or on a route without it.
pub struct Session {
    resolution: DbChannelResolution,
    secrets: Arc<dyn Secrets>,
}

impl Session {
    pub fn resolution(&self) -> &DbChannelResolution {
        &self.resolution
    }

    /// The password of the SQL role, decrypted now, for this
    /// connection. `None` when the asset has none.
    pub async fn password(&self) -> Result<Option<SecretString>, VaultError> {
        match self.resolution.sql_password_ciphertext.as_deref() {
            Some(ciphertext) => Ok(Some(
                self.secrets
                    .decrypt(
                        SecretUse::SqlPassword,
                        &self.resolution.asset_uuid,
                        ciphertext,
                    )
                    .await?,
            )),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::gateway::tests::{ed25519, gateway as test_gateway, pin};
    use secrecy::ExposeSecret;
    use shared::ssh_client::HostKeyRefusal;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Accepts or refuses, and notes the route it was asked about.
    struct Gate {
        accept: AtomicBool,
        asked: Mutex<Vec<TokenRoute>>,
    }

    impl TokenGate for Gate {
        fn verify(&self, _resolution: &DbChannelResolution, route: TokenRoute) -> bool {
            self.asked.lock().unwrap().push(route);
            self.accept.load(Ordering::SeqCst)
        }
    }

    /// One request for a socket: session, host, port, token.
    type Asked = (String, String, u16, Vec<u8>);

    /// Hands over prepared streams, and notes what was asked.
    #[derive(Default)]
    struct Dial {
        streams: Mutex<Vec<BoxedStream>>,
        asked: Mutex<Vec<Asked>>,
    }

    #[async_trait::async_trait]
    impl Dialer for Dial {
        async fn connect(
            &self,
            session_id: &str,
            host: &str,
            port: u16,
            session_token: Vec<u8>,
        ) -> Result<BoxedStream, BrokerError> {
            self.asked.lock().unwrap().push((
                session_id.to_string(),
                host.to_string(),
                port,
                session_token,
            ));
            self.streams
                .lock()
                .unwrap()
                .pop()
                .ok_or(BrokerError::Refused)
        }
    }

    /// `v1:<clear>` decrypts to `<clear>`; notes what it decrypted.
    #[derive(Default)]
    struct Vault {
        asked: Mutex<Vec<String>>,
        /// For whom each secret was asked, and for what.
        named: Mutex<Vec<(SecretUse, String)>>,
    }

    #[async_trait::async_trait]
    impl Secrets for Vault {
        async fn decrypt(
            &self,
            used_for: SecretUse,
            asset_uuid: &str,
            ciphertext: &str,
        ) -> Result<SecretString, VaultError> {
            self.named
                .lock()
                .unwrap()
                .push((used_for, asset_uuid.to_string()));
            self.asked.lock().unwrap().push(ciphertext.to_string());
            match ciphertext.strip_prefix("v1:") {
                Some(clear) if clear != "refused" => Ok(SecretString::from(clear.to_string())),
                Some(_) => Err(VaultError::Refused),
                None => Err(VaultError::NotAnEnvelope),
            }
        }
    }

    struct Bench {
        routes: Routes,
        gate: Arc<Gate>,
        dial: Arc<Dial>,
        vault: Arc<Vault>,
    }

    fn bench() -> Bench {
        let gate = Arc::new(Gate {
            accept: AtomicBool::new(true),
            asked: Mutex::new(Vec::new()),
        });
        let dial = Arc::new(Dial::default());
        let vault = Arc::new(Vault::default());
        Bench {
            routes: Routes::new(gate.clone(), dial.clone(), vault.clone(), None),
            gate,
            dial,
            vault,
        }
    }

    fn direct() -> DbChannelResolution {
        DbChannelResolution {
            mandate_uuid: "m-1".into(),
            transport_id: "t-1".into(),
            session_id: "s-1".into(),
            user_uuid: "u-1".into(),
            asset_uuid: "a-sql".into(),
            protocol: "postgres".into(),
            route_mode: DbRouteMode::DirectTls,
            route_revision: 4,
            broker_host: "db01.contoso.com".into(),
            broker_port: 5432,
            sql_host: "db01.contoso.com".into(),
            sql_port: 5432,
            tls_server_name: Some("db01.contoso.com".into()),
            tls_ca_pem: None,
            tls_cert_pin: None,
            sql_role: "app_ro".into(),
            sql_database: None,
            sql_password_ciphertext: Some("v1:role-password".into()),
            gateway: None,
            session_token: vec![9, 9, 9],
            session_deadline: None,
        }
    }

    fn gateway_access(expected_host_key: String) -> DbGatewayAccess {
        DbGatewayAccess {
            asset_uuid: "a-gw".into(),
            username: "tunnel".into(),
            auth_type: "password".into(),
            password_ciphertext: Some("v1:gw-password".into()),
            private_key_ciphertext: None,
            passphrase_ciphertext: None,
            expected_host_key,
        }
    }

    fn ssh_tls(expected_host_key: String) -> DbChannelResolution {
        DbChannelResolution {
            route_mode: DbRouteMode::SshTls,
            broker_host: "gw.contoso.com".into(),
            broker_port: 22,
            sql_host: "db01.internal.contoso.com".into(),
            gateway: Some(gateway_access(expected_host_key)),
            ..direct()
        }
    }

    fn ssh_loopback(expected_host_key: String) -> DbChannelResolution {
        DbChannelResolution {
            route_mode: DbRouteMode::SshLoopback,
            broker_host: "gw.contoso.com".into(),
            broker_port: 22,
            sql_host: "127.0.0.1".into(),
            tls_server_name: None,
            gateway: Some(gateway_access(expected_host_key)),
            ..direct()
        }
    }

    fn nothing_was_asked(bench: &Bench) {
        assert!(bench.dial.asked.lock().unwrap().is_empty(), "no socket");
        assert!(bench.vault.asked.lock().unwrap().is_empty(), "no secret");
    }

    /// Direct: one socket, to the engine, under the token of the
    /// authorization; the role password is not decrypted by opening.
    #[tokio::test]
    async fn direct_route_asks_one_socket_to_the_engine() {
        let bench = bench();
        let (near, mut far) = tokio::io::duplex(1024);
        bench.dial.streams.lock().unwrap().push(Box::new(near));

        let mut upstream = bench.routes.open(direct()).await.expect("upstream");
        assert!(upstream.requires_tls());
        assert_eq!(
            *bench.dial.asked.lock().unwrap(),
            vec![(
                "s-1".to_string(),
                "db01.contoso.com".to_string(),
                5432,
                vec![9, 9, 9]
            )]
        );
        assert_eq!(
            *bench.gate.asked.lock().unwrap(),
            vec![TokenRoute {
                gateway_asset_uuid: String::new(),
                route_revision: 4
            }]
        );
        assert!(
            bench.vault.asked.lock().unwrap().is_empty(),
            "the role password waits for the TLS of the engine"
        );
        // The bytes before TLS go through.
        upstream
            .stream_mut()
            .write_all(b"SSLRequest")
            .await
            .unwrap();
        let mut got = [0u8; 10];
        far.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"SSLRequest");
        // A route under TLS does not give its stream in clear.
        assert!(upstream.into_plain().is_err());
    }

    /// A direct route has TLS or does not exist.
    #[tokio::test]
    async fn direct_without_tls_is_rejected() {
        for name in [None, Some(String::new())] {
            let bench = bench();
            let resolution = DbChannelResolution {
                tls_server_name: name,
                ..direct()
            };
            assert_eq!(
                bench.routes.open(resolution).await.err(),
                Some(RouteError::Inconsistent)
            );
            nothing_was_asked(&bench);
            assert!(bench.gate.asked.lock().unwrap().is_empty());
        }
    }

    /// Without SQL TLS the destination is a loopback of the gateway,
    /// or the route does not exist.
    #[tokio::test]
    async fn non_loopback_without_sql_tls_is_rejected() {
        for host in ["db01.internal.contoso.com", "192.0.2.10", "localhost", ""] {
            let bench = bench();
            let resolution = DbChannelResolution {
                sql_host: host.into(),
                ..ssh_loopback("ssh-ed25519 AAAA".into())
            };
            assert_eq!(
                bench.routes.open(resolution).await.err(),
                Some(RouteError::Inconsistent),
                "{host}"
            );
            nothing_was_asked(&bench);
        }
        // And a route without TLS never has TLS material to ignore.
        let bench = bench();
        let resolution = DbChannelResolution {
            tls_cert_pin: Some("00".repeat(32)),
            ..ssh_loopback("ssh-ed25519 AAAA".into())
        };
        assert_eq!(
            bench.routes.open(resolution).await.err(),
            Some(RouteError::Inconsistent)
        );
    }

    /// Fields that contradict the route: a gateway on a direct route,
    /// none on a routed one, a direct route whose socket is not the
    /// engine.
    #[tokio::test]
    async fn attack_answer_that_contradicts_its_route_is_refused() {
        let cases = vec![
            DbChannelResolution {
                gateway: Some(gateway_access("ssh-ed25519 AAAA".into())),
                ..direct()
            },
            DbChannelResolution {
                gateway: None,
                ..ssh_tls("ssh-ed25519 AAAA".into())
            },
            DbChannelResolution {
                broker_host: "elsewhere.contoso.com".into(),
                ..direct()
            },
            DbChannelResolution {
                broker_port: 5433,
                ..direct()
            },
        ];
        for resolution in cases {
            let bench = bench();
            assert_eq!(
                bench.routes.open(resolution).await.err(),
                Some(RouteError::Inconsistent)
            );
            nothing_was_asked(&bench);
        }
    }

    /// A refused token: no secret is decrypted and no socket asked.
    #[tokio::test]
    async fn attack_refused_token_opens_nothing() {
        let bench = bench();
        bench.gate.accept.store(false, Ordering::SeqCst);
        assert_eq!(
            bench
                .routes
                .open(ssh_tls("ssh-ed25519 AAAA".into()))
                .await
                .err(),
            Some(RouteError::Token)
        );
        nothing_was_asked(&bench);
        // The gate was asked about this gateway and this revision.
        assert_eq!(
            *bench.gate.asked.lock().unwrap(),
            vec![TokenRoute {
                gateway_asset_uuid: "a-gw".into(),
                route_revision: 4
            }]
        );
    }

    /// Through the gateway, without SQL TLS: the only socket asked of
    /// the supervisor is the gateway's, and the channel goes to the
    /// loopback of that host.
    #[tokio::test]
    async fn loopback_route_asks_only_the_socket_of_the_gateway() {
        let host_key = ed25519(21);
        let expected = pin(&host_key);
        let (socket, seen) = test_gateway(host_key, |_| {});
        let bench = bench();
        bench.dial.streams.lock().unwrap().push(Box::new(socket));

        let upstream = bench
            .routes
            .open(ssh_loopback(expected))
            .await
            .expect("upstream");
        assert!(!upstream.requires_tls());
        assert_eq!(
            *bench.dial.asked.lock().unwrap(),
            vec![(
                "s-1".to_string(),
                "gw.contoso.com".to_string(),
                22,
                vec![9, 9, 9]
            )],
            "one socket, to the gateway"
        );
        assert_eq!(
            *seen.destinations.lock().unwrap(),
            vec![("127.0.0.1".to_string(), 5432)]
        );
        assert_eq!(
            *bench.vault.asked.lock().unwrap(),
            vec!["v1:gw-password".to_string()],
            "the gateway credential, and not the role password yet"
        );

        let (mut stream, session) = upstream.into_plain().expect("no SQL TLS on this route");
        let mut greeting = [0u8; 15];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(&greeting, b"hello from sql\n");
        // The role password, when the adapter signs in.
        let password = session.password().await.unwrap().expect("password");
        assert_eq!(password.expose_secret(), "role-password");
        assert_eq!(session.resolution().sql_role, "app_ro");
    }

    /// Through the gateway, then TLS: the channel goes to the engine
    /// by its internal name, and the stream is not given in clear.
    #[tokio::test]
    async fn ssh_tls_route_reaches_the_engine_through_the_gateway() {
        let host_key = ed25519(22);
        let expected = pin(&host_key);
        let (socket, seen) = test_gateway(host_key, |_| {});
        let bench = bench();
        bench.dial.streams.lock().unwrap().push(Box::new(socket));

        let upstream = bench
            .routes
            .open(ssh_tls(expected))
            .await
            .expect("upstream");
        assert!(upstream.requires_tls());
        assert_eq!(
            *seen.destinations.lock().unwrap(),
            vec![("db01.internal.contoso.com".to_string(), 5432)]
        );
        assert_eq!(bench.dial.asked.lock().unwrap()[0].1, "gw.contoso.com");
        let upstream = match upstream.into_plain() {
            Ok(_) => panic!("a TLS route gave its stream in clear"),
            Err(upstream) => upstream,
        };
        // The far end (the echo of the test gateway) speaks no TLS:
        // the switch fails, and there is no stream left to fall back
        // on.
        assert_eq!(
            upstream.into_tls().await.map(|_| ()).err(),
            Some(TlsError::Handshake)
        );
        assert!(
            !bench
                .vault
                .asked
                .lock()
                .unwrap()
                .contains(&"v1:role-password".to_string()),
            "the role password is not decrypted when the TLS of the engine failed"
        );
    }

    /// The gateway presents another key than the pinned one: no
    /// stream, on either routed mode.
    #[tokio::test]
    async fn ssh_host_key_mismatch_is_rejected() {
        let another = GatewayError::HostKey(HostKeyRefusal::Mismatch);
        assert_eq!(
            RouteError::Gateway(another).end(),
            DbSessionEnd::GatewayIdentityRefused
        );
        let none = GatewayError::HostKey(HostKeyRefusal::NoPin);
        for other in [RouteError::Gateway(none), RouteError::Token] {
            assert_eq!(other.end(), DbSessionEnd::RouteRefused);
        }
        for routed in [ssh_tls, ssh_loopback] {
            let (socket, seen) = test_gateway(ed25519(23), |_| {});
            let bench = bench();
            bench.dial.streams.lock().unwrap().push(Box::new(socket));
            let outcome = bench.routes.open(routed(pin(&ed25519(24)))).await;
            assert_eq!(
                outcome.err(),
                Some(RouteError::Gateway(GatewayError::HostKey(
                    HostKeyRefusal::Mismatch
                )))
            );
            assert_eq!(seen.auth_attempts.load(Ordering::SeqCst), 0);
            assert!(seen.destinations.lock().unwrap().is_empty());
        }
    }

    /// The credential of the gateway: its kind decides what is
    /// decrypted; a missing piece or an unknown kind opens nothing.
    #[tokio::test]
    async fn gateway_credential_follows_its_kind() {
        let expected = "ssh-ed25519 AAAA".to_string();
        let cases: Vec<(DbGatewayAccess, RouteError, Vec<&str>)> = vec![
            (
                DbGatewayAccess {
                    password_ciphertext: None,
                    ..gateway_access(expected.clone())
                },
                RouteError::GatewayCredential,
                vec![],
            ),
            (
                DbGatewayAccess {
                    auth_type: "ssh_key".into(),
                    ..gateway_access(expected.clone())
                },
                RouteError::GatewayCredential,
                vec![],
            ),
            (
                DbGatewayAccess {
                    auth_type: "none".into(),
                    ..gateway_access(expected.clone())
                },
                RouteError::GatewayCredential,
                vec![],
            ),
            (
                DbGatewayAccess {
                    password_ciphertext: Some("clear-password".into()),
                    ..gateway_access(expected.clone())
                },
                RouteError::Vault(VaultError::NotAnEnvelope),
                vec!["clear-password"],
            ),
            (
                DbGatewayAccess {
                    password_ciphertext: Some("v1:refused".into()),
                    ..gateway_access(expected.clone())
                },
                RouteError::Vault(VaultError::Refused),
                vec!["v1:refused"],
            ),
        ];
        for (gateway, expected_error, decrypted) in cases {
            let bench = bench();
            let resolution = DbChannelResolution {
                gateway: Some(gateway),
                ..ssh_loopback(expected.clone())
            };
            assert_eq!(
                bench.routes.open(resolution).await.err(),
                Some(expected_error)
            );
            assert!(
                bench.dial.asked.lock().unwrap().is_empty(),
                "no socket for a gateway that cannot be signed in to"
            );
            assert_eq!(*bench.vault.asked.lock().unwrap(), decrypted);
        }

        // A key with its passphrase: both are decrypted, in the
        // credentials domain, and nothing else.
        let bench = bench();
        let resolution = DbChannelResolution {
            gateway: Some(DbGatewayAccess {
                auth_type: "ssh_key".into(),
                password_ciphertext: Some("v1:unused".into()),
                private_key_ciphertext: Some("v1:not-a-key".into()),
                passphrase_ciphertext: Some("v1:passphrase".into()),
                ..gateway_access(expected.clone())
            }),
            ..ssh_loopback(expected)
        };
        let (socket, far) = tokio::io::duplex(1024);
        drop(far);
        bench.dial.streams.lock().unwrap().push(Box::new(socket));
        let _ = bench.routes.open(resolution).await;
        assert_eq!(
            *bench.vault.asked.lock().unwrap(),
            vec!["v1:not-a-key".to_string(), "v1:passphrase".to_string()]
        );
        // For the gateway, which is an asset of its own, each for its use.
        assert_eq!(
            *bench.vault.named.lock().unwrap(),
            vec![
                (SecretUse::SshPrivateKey, "a-gw".to_string()),
                (SecretUse::SshPassphrase, "a-gw".to_string()),
            ]
        );
        let session = Session {
            resolution: direct(),
            secrets: bench.vault.clone(),
        };
        assert!(session.password().await.unwrap().is_some());
        assert_eq!(
            bench.vault.named.lock().unwrap().last(),
            Some(&(SecretUse::SqlPassword, "a-sql".to_string()))
        );
    }

    /// Direct route to an engine under a private CA: the name of the
    /// asset is verified, the stream then carries data, and the role
    /// password is decrypted only after that.
    #[tokio::test]
    async fn direct_route_under_tls_then_the_role_password() {
        use crate::tls::tests::{Ca, pin_of, serve_tls};
        let ca = Ca::new("Contoso SQL CA");
        let leaf = ca.leaf(&["db01.contoso.com"]);
        let leaf_pin = pin_of(&leaf.0);
        let bench = bench();
        let (near, far) = tokio::io::duplex(64 * 1024);
        let server = serve_tls(leaf, far);
        bench.dial.streams.lock().unwrap().push(Box::new(near));

        let resolution = DbChannelResolution {
            tls_ca_pem: Some(ca.pem.clone()),
            tls_cert_pin: Some(leaf_pin),
            ..direct()
        };
        let upstream = bench.routes.open(resolution).await.expect("upstream");
        let (mut stream, session) = upstream.into_tls().await.expect("verified TLS");
        assert!(bench.vault.asked.lock().unwrap().is_empty());
        let mut text = String::new();
        stream.read_to_string(&mut text).await.unwrap();
        assert_eq!(text, "ready");
        let password = session.password().await.unwrap().expect("password");
        assert_eq!(password.expose_secret(), "role-password");
        let _ = server.await;
    }

    /// The engine proves another name, or another certificate than
    /// the pinned one: no stream, and the role password stays sealed.
    #[tokio::test]
    async fn tls_refusals_through_a_route_leave_the_password_sealed() {
        use crate::tls::tests::{Ca, pin_of, serve_tls};
        let ca = Ca::new("Contoso SQL CA");
        let other_pin = pin_of(&ca.leaf(&["db01.contoso.com"]).0);
        let cases: Vec<(&str, Option<String>, TlsError)> = vec![
            ("db02.contoso.com", None, TlsError::NameMismatch),
            ("db01.contoso.com", Some(other_pin), TlsError::PinMismatch),
        ];
        for (served_name, pinned, expected) in cases {
            let leaf = ca.leaf(&[served_name]);
            let bench = bench();
            let (near, far) = tokio::io::duplex(64 * 1024);
            let server = serve_tls(leaf, far);
            bench.dial.streams.lock().unwrap().push(Box::new(near));
            let resolution = DbChannelResolution {
                tls_ca_pem: Some(ca.pem.clone()),
                tls_cert_pin: pinned,
                ..direct()
            };
            let upstream = bench.routes.open(resolution).await.expect("upstream");
            assert_eq!(upstream.into_tls().await.map(|_| ()).err(), Some(expected));
            assert!(bench.vault.asked.lock().unwrap().is_empty());
            let _ = server.await;
        }
    }

    /// The operator bundle of the process reaches the verifier: an
    /// asset without a CA of its own is vouched for by it.
    #[tokio::test]
    async fn the_operator_bundle_reaches_the_verifier() {
        use crate::tls::tests::{Ca, serve_tls};
        let ca = Ca::new("Operator CA");
        for (bundle, expected) in [
            (Some(ca.pem.clone()), None),
            (None, Some(TlsError::UnknownIssuer)),
        ] {
            let leaf = ca.leaf(&["db01.contoso.com"]);
            let mut bench = bench();
            bench.routes = Routes::new(
                bench.gate.clone(),
                bench.dial.clone(),
                bench.vault.clone(),
                bundle,
            );
            let (near, far) = tokio::io::duplex(64 * 1024);
            let server = serve_tls(leaf, far);
            bench.dial.streams.lock().unwrap().push(Box::new(near));
            let upstream = bench.routes.open(direct()).await.expect("upstream");
            assert_eq!(upstream.into_tls().await.map(|_| ()).err(), expected);
            let _ = server.await;
        }
    }

    /// The supervisor refuses the socket: its code, and no hop.
    #[tokio::test]
    async fn a_refused_socket_is_a_refused_route() {
        let bench = bench();
        assert_eq!(
            bench.routes.open(direct()).await.err(),
            Some(RouteError::Broker(BrokerError::Refused))
        );
        assert_eq!(
            RouteError::Broker(BrokerError::Refused).code(),
            "broker_refused"
        );
    }

    /// The order of the steps is the one the module states, and no
    /// route has a way around TLS.
    #[test]
    fn the_steps_are_in_order_and_no_route_skips_tls() {
        let src = include_str!("route.rs");
        let shipped = src.split("#[cfg(test)]").next().unwrap();
        let body = shipped
            .split("async fn open_stream(")
            .nth(1)
            .and_then(|rest| rest.split("async fn gateway_credential(").next())
            .expect("open_stream body");
        let consistent = body.find("is_consistent()").unwrap();
        let token = body.find("self.gate.verify(").unwrap();
        let credential = body.find("self.gateway_credential(").unwrap();
        let socket = body.find(".connect(").unwrap();
        let hop = body.find("gateway::open(").unwrap();
        assert!(consistent < token && token < credential && credential < socket && socket < hop);
        // The role password is decrypted in one place, after the
        // stream left `Upstream`.
        assert_eq!(shipped.matches("sql_password_ciphertext").count(), 1);
        let password = shipped.find("sql_password_ciphertext").unwrap();
        assert!(password > shipped.find("pub struct Session").unwrap());
        // One way to TLS, and the plain way is closed to TLS routes.
        assert_eq!(shipped.matches("tls::upgrade(").count(), 1);
        let plain = shipped
            .split("pub fn into_plain(")
            .nth(1)
            .and_then(|rest| rest.split("pub async fn into_tls(").next())
            .unwrap();
        assert!(plain.contains("if self.requires_tls() {\n            return Err("));
    }
}
