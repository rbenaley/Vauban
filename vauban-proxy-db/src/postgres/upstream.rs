//! The connection to the engine, up to "ready".
//!
//! The proxy is the client of the engine. On the route vauban-access
//! authorized it does, in this order:
//!
//! 1. on a route under TLS: ask the engine to switch (`SSLRequest`),
//!    read its one-byte answer, and upgrade the stream with the
//!    verifier of the asset. An engine that answers "no", or anything
//!    else, ends the connection: there is no continuation in clear.
//!    Exactly one byte is read before the handshake, so nothing sent
//!    in clear by someone on the path can be taken for an answer of
//!    the verified server;
//! 2. send the startup message: the role of the asset, the database,
//!    the session parameters accepted from the client;
//! 3. authenticate with what the engine asks, using the password of
//!    the role, decrypted now. SCRAM-SHA-256 verifies the server too;
//!    MD5 and a password in clear are answered because the stream is
//!    either under verified TLS or inside the SSH hop;
//! 4. read the parameters of the session and the cancel pair of the
//!    engine, up to `ReadyForQuery`.
//!
//! An error of the engine in these steps is never shown to the
//! client: only its SQLSTATE is kept.

use bytes::BytesMut;
use postgres_protocol::authentication::sasl::{ChannelBinding, SCRAM_SHA_256, ScramSha256};
use postgres_protocol::message::frontend;
use secrecy::ExposeSecret;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::wire::{self, WireError};
use crate::route::{BoxedStream, Session, Upstream};
use crate::tls::TlsError;
use crate::vault::VaultError;

/// Parameters of the session the engine may report, at most.
const MAX_PARAMETER_STATUS: usize = 64;

/// Why the engine connection was not established. A closed set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UpstreamError {
    #[error("the engine refused TLS")]
    TlsRefused,
    #[error("tls: {0}")]
    Tls(#[from] TlsError),
    #[error("credential: {0}")]
    Vault(#[from] VaultError),
    #[error("the engine asks for a password and the asset has none")]
    NoPassword,
    #[error("the engine asks for an authentication this proxy does not do")]
    AuthenticationMethod,
    #[error("the engine failed the SCRAM exchange")]
    Scram,
    #[error("the engine refused the connection")]
    Refused(Option<[u8; 5]>),
    #[error("the engine did not speak the protocol")]
    Protocol,
    #[error("the engine closed the connection")]
    Closed,
}

impl UpstreamError {
    /// Stable code, for the journal and the logs.
    pub const fn code(self) -> &'static str {
        match self {
            UpstreamError::TlsRefused => "pg_engine_tls_refused",
            UpstreamError::Tls(e) => e.code(),
            UpstreamError::Vault(e) => e.code(),
            UpstreamError::NoPassword => "pg_engine_no_password",
            UpstreamError::AuthenticationMethod => "pg_engine_auth_method",
            UpstreamError::Scram => "pg_engine_scram",
            UpstreamError::Refused(_) => "pg_engine_refused",
            UpstreamError::Protocol => "pg_engine_protocol",
            UpstreamError::Closed => "pg_engine_closed",
        }
    }

    /// How the connection ends: the failure is the route's (who the
    /// engine is), or the engine's answer.
    pub const fn end(self) -> shared::messages::DbSessionEnd {
        use shared::messages::DbSessionEnd;
        match self {
            UpstreamError::Tls(e) => e.end(),
            UpstreamError::TlsRefused => DbSessionEnd::RouteRefused,
            _ => DbSessionEnd::EngineRefused,
        }
    }
}

impl From<WireError> for UpstreamError {
    fn from(e: WireError) -> Self {
        match e {
            WireError::Closed | WireError::Io(_) => UpstreamError::Closed,
            WireError::Length | WireError::Malformed => UpstreamError::Protocol,
        }
    }
}

impl From<std::io::Error> for UpstreamError {
    fn from(_: std::io::Error) -> Self {
        UpstreamError::Closed
    }
}

/// An engine connection that is ready for queries.
pub struct Established {
    pub stream: BoxedStream,
    /// `ParameterStatus` of the session, in the order the engine sent.
    pub parameters: Vec<(String, String)>,
    /// The cancel pair of the engine. Never given to a client.
    pub process_id: i32,
    pub secret_key: i32,
    /// Transaction status of the first `ReadyForQuery`.
    pub status: u8,
}

/// Step 1: the stream the proxy will speak on. Under TLS when the
/// route requires it, never otherwise decided here.
pub async fn secure(mut upstream: Upstream) -> Result<(BoxedStream, Session), UpstreamError> {
    if !upstream.requires_tls() {
        return upstream.into_plain().map_err(|_| UpstreamError::Protocol);
    }
    let mut request = BytesMut::new();
    frontend::ssl_request(&mut request);
    let stream = upstream.stream_mut();
    stream.write_all(&request).await?;
    stream.flush().await?;
    // One byte, and not one more: what follows belongs to the TLS
    // handshake.
    let mut answer = [0u8; 1];
    stream.read_exact(&mut answer).await?;
    if answer != *b"S" {
        return Err(UpstreamError::TlsRefused);
    }
    Ok(upstream.into_tls().await?)
}

/// Where the password of the role comes from, when the engine asks.
#[async_trait::async_trait]
pub trait PasswordSource: Send + Sync {
    async fn password(&self) -> Result<Option<secrecy::SecretString>, VaultError>;
}

#[async_trait::async_trait]
impl PasswordSource for Session {
    async fn password(&self) -> Result<Option<secrecy::SecretString>, VaultError> {
        Session::password(self).await
    }
}

/// Steps 1 to 4.
pub async fn establish(
    upstream: Upstream,
    database: Option<&str>,
    parameters: &[(String, String)],
) -> Result<Established, UpstreamError> {
    let (stream, session) = secure(upstream).await?;
    let role = session.resolution().sql_role.clone();
    handshake(stream, &role, database, parameters, &session).await
}

/// Steps 2 to 4, on the stream the proxy speaks on.
pub async fn handshake(
    mut stream: BoxedStream,
    role: &str,
    database: Option<&str>,
    parameters: &[(String, String)],
    session: &dyn PasswordSource,
) -> Result<Established, UpstreamError> {
    let mut pairs: Vec<(&str, &str)> = vec![("user", role)];
    if let Some(database) = database {
        pairs.push(("database", database));
    }
    pairs.extend(parameters.iter().map(|(n, v)| (n.as_str(), v.as_str())));
    let mut out = BytesMut::new();
    frontend::startup_message(pairs, &mut out).map_err(|_| UpstreamError::Protocol)?;
    stream.write_all(&out).await?;
    stream.flush().await?;

    let mut scram: Option<ScramSha256> = None;
    // True from the moment a SCRAM exchange starts until the proof of
    // the server was verified.
    let mut scram_unproven = false;
    let mut reported = Vec::new();
    let mut pair = (0i32, 0i32);
    loop {
        let header = wire::read_header(&mut stream)
            .await?
            .ok_or(UpstreamError::Closed)?;
        let body = wire::read_body(&mut stream, header.body).await?;
        match header.tag {
            b'R' => {
                let code = body
                    .get(..4)
                    .and_then(|b| <[u8; 4]>::try_from(b).ok())
                    .map(u32::from_be_bytes)
                    .ok_or(UpstreamError::Protocol)?;
                let rest = &body[4..];
                let mut out = BytesMut::new();
                match code {
                    // "Authenticated" before the server proved it
                    // knows the password is not an authentication.
                    0 if scram_unproven => return Err(UpstreamError::Scram),
                    0 => continue,
                    // A password in clear, or its MD5 with the salt.
                    3 | 5 => {
                        let password =
                            session.password().await?.ok_or(UpstreamError::NoPassword)?;
                        if code == 3 {
                            frontend::password_message(
                                password.expose_secret().as_bytes(),
                                &mut out,
                            )
                            .map_err(|_| UpstreamError::Protocol)?;
                        } else {
                            let salt: [u8; 4] =
                                rest.try_into().map_err(|_| UpstreamError::Protocol)?;
                            let hashed = postgres_protocol::authentication::md5_hash(
                                role.as_bytes(),
                                password.expose_secret().as_bytes(),
                                salt,
                            );
                            frontend::password_message(hashed.as_bytes(), &mut out)
                                .map_err(|_| UpstreamError::Protocol)?;
                        }
                    }
                    10 => {
                        let offered = wire::cstrings(rest.strip_suffix(&[0]).unwrap_or(rest))
                            .map_err(|_| UpstreamError::Protocol)?;
                        if !offered.contains(&SCRAM_SHA_256) {
                            return Err(UpstreamError::AuthenticationMethod);
                        }
                        let password =
                            session.password().await?.ok_or(UpstreamError::NoPassword)?;
                        let exchange = ScramSha256::new(
                            password.expose_secret().as_bytes(),
                            ChannelBinding::unsupported(),
                        );
                        frontend::sasl_initial_response(
                            SCRAM_SHA_256,
                            exchange.message(),
                            &mut out,
                        )
                        .map_err(|_| UpstreamError::Protocol)?;
                        scram = Some(exchange);
                        scram_unproven = true;
                    }
                    11 => {
                        let exchange = scram.as_mut().ok_or(UpstreamError::Protocol)?;
                        exchange.update(rest).map_err(|_| UpstreamError::Scram)?;
                        frontend::sasl_response(exchange.message(), &mut out)
                            .map_err(|_| UpstreamError::Protocol)?;
                    }
                    12 => {
                        // The proof of the server: it knows the
                        // password too.
                        let exchange = scram.as_mut().ok_or(UpstreamError::Protocol)?;
                        exchange.finish(rest).map_err(|_| UpstreamError::Scram)?;
                        scram_unproven = false;
                        continue;
                    }
                    // Kerberos, GSSAPI, SSPI, and what comes later.
                    _ => return Err(UpstreamError::AuthenticationMethod),
                }
                stream.write_all(&out).await?;
                stream.flush().await?;
            }
            b'E' => return Err(UpstreamError::Refused(wire::sqlstate(&body))),
            b'S' => {
                let strings = wire::cstrings(&body).map_err(|_| UpstreamError::Protocol)?;
                if let [name, value] = strings[..]
                    && reported.len() < MAX_PARAMETER_STATUS
                {
                    reported.push((name.to_string(), value.to_string()));
                }
            }
            b'K' => {
                let body: [u8; 8] = body
                    .as_slice()
                    .try_into()
                    .map_err(|_| UpstreamError::Protocol)?;
                pair = (
                    i32::from_be_bytes([body[0], body[1], body[2], body[3]]),
                    i32::from_be_bytes([body[4], body[5], body[6], body[7]]),
                );
            }
            b'N' => {}
            b'Z' => {
                if scram_unproven {
                    return Err(UpstreamError::Scram);
                }
                let status = *body.first().ok_or(UpstreamError::Protocol)?;
                return Ok(Established {
                    stream,
                    parameters: reported,
                    process_id: pair.0,
                    secret_key: pair.1,
                    status,
                });
            }
            _ => return Err(UpstreamError::Protocol),
        }
    }
}

/// Ask the engine to cancel the statement of the session whose cancel
/// pair is given, on a connection of its own. The engine answers
/// nothing, by design of the protocol.
pub async fn cancel(
    upstream: Upstream,
    process_id: i32,
    secret_key: i32,
) -> Result<(), UpstreamError> {
    let (mut stream, _session) = secure(upstream).await?;
    let mut out = BytesMut::new();
    frontend::cancel_request(process_id, secret_key, &mut out);
    stream.write_all(&out).await?;
    stream.flush().await?;
    // The engine closes once it has read the request.
    let mut sink = [0u8; 16];
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), stream.read(&mut sink)).await;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use secrecy::SecretString;
    use tokio::io::DuplexStream;

    struct Fixed(Option<&'static str>);

    #[async_trait::async_trait]
    impl PasswordSource for Fixed {
        async fn password(&self) -> Result<Option<SecretString>, VaultError> {
            Ok(self.0.map(|p| SecretString::from(p.to_string())))
        }
    }

    fn message(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        wire::put_message(&mut out, tag, body);
        out
    }

    fn auth(code: u32, rest: &[u8]) -> Vec<u8> {
        let mut body = code.to_be_bytes().to_vec();
        body.extend_from_slice(rest);
        message(b'R', &body)
    }

    /// Read the startup message the proxy sends, then let `script`
    /// play the engine. Returns what the handshake concluded.
    async fn against<F, Fut>(password: Option<&'static str>, script: F) -> Result<(), UpstreamError>
    where
        F: FnOnce(DuplexStream) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send,
    {
        let (near, mut far) = tokio::io::duplex(64 * 1024);
        let engine = tokio::spawn(async move {
            let (_, body) = wire::read_first_packet(&mut far).await.unwrap();
            assert!(body.starts_with(b"user\0app_ro\0database\0appdb\0"));
            script(far).await;
        });
        let outcome = handshake(
            Box::new(near),
            "app_ro",
            Some("appdb"),
            &[("application_name".to_string(), "psql".to_string())],
            &Fixed(password),
        )
        .await
        .map(|_| ());
        let _ = engine.await;
        outcome
    }

    #[tokio::test]
    async fn an_engine_that_trusts_the_connection_is_ready_at_once() {
        let outcome = against(None, |mut far| async move {
            let mut bytes = auth(0, b"");
            bytes.extend(wire::parameter_status("server_version", "18.7"));
            bytes.extend(wire::backend_key_data(4242, 99));
            bytes.extend(wire::ready_for_query(b'I'));
            far.write_all(&bytes).await.unwrap();
        })
        .await;
        assert_eq!(outcome, Ok(()));
    }

    /// An engine that says "authenticated" in the middle of a SCRAM
    /// exchange has not proved it knows the password: it may be
    /// anyone who accepts everything.
    #[tokio::test]
    async fn attack_engine_that_skips_its_scram_proof_is_refused() {
        let outcome = against(Some("role-password"), |mut far| async move {
            far.write_all(&auth(10, b"SCRAM-SHA-256\0\0"))
                .await
                .unwrap();
            // The client's first message.
            let header = wire::read_header(&mut far).await.unwrap().unwrap();
            assert_eq!(header.tag, b'p');
            let _ = wire::read_body(&mut far, header.body).await.unwrap();
            let mut bytes = auth(0, b"");
            bytes.extend(wire::ready_for_query(b'I'));
            far.write_all(&bytes).await.unwrap();
        })
        .await;
        assert_eq!(outcome, Err(UpstreamError::Scram));

        // A server proof that is not the right one.
        let outcome = against(Some("role-password"), |mut far| async move {
            far.write_all(&auth(10, b"SCRAM-SHA-256\0\0"))
                .await
                .unwrap();
            let header = wire::read_header(&mut far).await.unwrap().unwrap();
            let _ = wire::read_body(&mut far, header.body).await.unwrap();
            far.write_all(&auth(12, b"v=bm90IGEgcHJvb2Y="))
                .await
                .unwrap();
        })
        .await;
        assert_eq!(outcome, Err(UpstreamError::Scram));
    }

    #[tokio::test]
    async fn authentication_the_proxy_does_not_do_is_refused_by_name() {
        // Kerberos, GSSAPI, SSPI; SASL without SCRAM-SHA-256.
        for request in [
            auth(2, b""),
            auth(7, b""),
            auth(9, b""),
            auth(10, b"SCRAM-SHA-256-PLUS\0\0"),
            auth(10, b"OAUTHBEARER\0\0"),
        ] {
            let outcome = against(Some("role-password"), |mut far| async move {
                far.write_all(&request).await.unwrap();
            })
            .await;
            assert_eq!(outcome, Err(UpstreamError::AuthenticationMethod));
        }
        // A password asked of an asset that has none.
        for code in [3, 5, 10] {
            let rest: &[u8] = match code {
                5 => b"salt",
                10 => b"SCRAM-SHA-256\0\0",
                _ => b"",
            };
            let request = auth(code, rest);
            let outcome = against(None, |mut far| async move {
                far.write_all(&request).await.unwrap();
            })
            .await;
            assert_eq!(outcome, Err(UpstreamError::NoPassword), "{code}");
        }
    }

    #[tokio::test]
    async fn an_error_of_the_engine_keeps_its_code_only() {
        let outcome = against(Some("role-password"), |mut far| async move {
            far.write_all(&wire::error_response(
                "FATAL",
                "28P01",
                "password authentication failed for user \"app_ro\"",
            ))
            .await
            .unwrap();
        })
        .await;
        assert_eq!(outcome, Err(UpstreamError::Refused(Some(*b"28P01"))));
        assert_eq!(
            UpstreamError::Refused(Some(*b"28P01")).code(),
            "pg_engine_refused"
        );
    }

    #[tokio::test]
    async fn attack_engine_that_is_not_one_is_a_protocol_error_or_a_close() {
        // Closes at once.
        let outcome = against(None, |far| async move { drop(far) }).await;
        assert_eq!(outcome, Err(UpstreamError::Closed));
        // A length that cannot be.
        let outcome = against(None, |mut far| async move {
            far.write_all(&[b'R', 0xff, 0xff, 0xff, 0xff])
                .await
                .unwrap();
        })
        .await;
        assert_eq!(outcome, Err(UpstreamError::Protocol));
        // A message that does not belong to a startup.
        let outcome = against(None, |mut far| async move {
            far.write_all(&message(b'D', b"\0\0")).await.unwrap();
        })
        .await;
        assert_eq!(outcome, Err(UpstreamError::Protocol));
        // A truncated authentication request.
        let outcome = against(None, |mut far| async move {
            far.write_all(&message(b'R', b"\0\0")).await.unwrap();
        })
        .await;
        assert_eq!(outcome, Err(UpstreamError::Protocol));
    }

    /// The order of the module: TLS before the startup message, and
    /// exactly one byte read before the handshake.
    #[test]
    fn tls_comes_before_anything_that_matters() {
        let src = include_str!("upstream.rs");
        let shipped = src.split("#[cfg(test)]").next().unwrap();
        let establish = shipped
            .split("pub async fn establish(")
            .nth(1)
            .and_then(|rest| rest.split("pub async fn handshake(").next())
            .unwrap();
        assert!(
            establish.find("secure(upstream)").unwrap() < establish.find("handshake(").unwrap()
        );
        let secure = shipped
            .split("pub async fn secure(")
            .nth(1)
            .and_then(|rest| rest.split("/// Where the password").next())
            .unwrap();
        assert!(secure.contains("let mut answer = [0u8; 1];"));
        assert!(secure.contains("return Err(UpstreamError::TlsRefused);"));
        assert_eq!(shipped.matches("into_plain()").count(), 1);
        let plain = secure.find("into_plain()").unwrap();
        assert!(secure[..plain].contains("if !upstream.requires_tls()"));
    }
}
