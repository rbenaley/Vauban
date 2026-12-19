//! The SSH hop of a routed SQL connection.
//!
//! Two of the three routes reach the engine through an SSH server,
//! the gateway of the asset: `ssh_tls` and `ssh_loopback`. For one
//! SQL connection the proxy opens one SSH connection to the gateway,
//! on a socket the supervisor connected, and asks it for one channel
//! towards the destination the route states. The channel is the
//! stream the engine adapter then speaks on.
//!
//! Order, and what each step protects:
//!
//! 1. the host key of the gateway is judged against the pinned one,
//!    by the one definition every SSH client of the bastion shares.
//!    A gateway without a pin, with another key or with a host
//!    certificate ends the connection here;
//! 2. only then is the credential of the gateway presented;
//! 3. then one `direct-tcpip` channel is opened, towards the
//!    destination vauban-access returned. Nothing a client sent
//!    reaches this module.
//!
//! No shell, no command, no other channel: the SSH connection carries
//! that one stream and ends with it.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use russh::ChannelStream;
use russh::client::{self, AuthResult, Handle};
use russh::keys::decode_secret_key;
use secrecy::{ExposeSecret, SecretString};
use shared::ssh_client::{HostKeyRefusal, judge_host_key};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tracing::{debug, warn};

/// How long the handshake and the authentication may take.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// How long the gateway is given to open the channel.
pub const CHANNEL_TIMEOUT: Duration = Duration::from_secs(15);

/// Why the hop was not established. A closed set: no variant carries
/// the text of a library error, a credential or a part of one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GatewayError {
    #[error("the host key of the gateway was refused")]
    HostKey(HostKeyRefusal),
    #[error("the SSH handshake with the gateway failed")]
    Handshake,
    #[error("the stored key of the gateway cannot be used")]
    InvalidKey,
    #[error("the gateway rejected the credential")]
    AuthenticationRejected,
    #[error("the gateway refused to open the channel")]
    ChannelRefused,
    #[error("the gateway did not answer in time")]
    Timeout,
}

impl GatewayError {
    /// Stable code, for the journal and the logs.
    pub const fn code(self) -> &'static str {
        match self {
            GatewayError::HostKey(refusal) => refusal.code(),
            GatewayError::Handshake => "gateway_handshake",
            GatewayError::InvalidKey => "gateway_invalid_key",
            GatewayError::AuthenticationRejected => "gateway_authentication_rejected",
            GatewayError::ChannelRefused => "gateway_channel_refused",
            GatewayError::Timeout => "gateway_timeout",
        }
    }
}

/// What the proxy signs in to the gateway with, in clear, for the
/// time of one connection. Erased when dropped.
pub enum GatewayCredential {
    Password(SecretString),
    PrivateKey {
        key_pem: SecretString,
        passphrase: Option<SecretString>,
    },
}

impl std::fmt::Debug for GatewayCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            GatewayCredential::Password(_) => "GatewayCredential::Password([REDACTED])",
            GatewayCredential::PrivateKey { .. } => "GatewayCredential::PrivateKey([REDACTED])",
        })
    }
}

/// One hop to open.
pub struct Hop<'a> {
    /// SQL session, for the logs.
    pub session_id: &'a str,
    /// SSH username on the gateway.
    pub username: &'a str,
    pub credential: &'a GatewayCredential,
    /// Pinned host key of the gateway, OpenSSH format.
    pub expected_host_key: &'a str,
    /// Destination of the channel, as the gateway sees it.
    pub sql_host: &'a str,
    pub sql_port: u16,
}

/// The handler russh consumes. It judges the host key and notes its
/// refusal where the caller can read it: russh turns every refusal
/// into one error.
pub struct GatewayHandler {
    expected_host_key: String,
    refusal: Arc<AtomicU8>,
}

impl client::Handler for GatewayHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        match judge_host_key(server_public_key, Some(&self.expected_host_key)) {
            Ok(()) => Ok(true),
            Err(refusal) => {
                self.refusal.store(refusal as u8, Ordering::SeqCst);
                Ok(false)
            }
        }
    }
}

/// The stream of one SQL connection through its gateway. It owns the
/// SSH connection: dropped, the connection to the gateway ends.
pub struct GatewayStream {
    stream: ChannelStream<client::Msg>,
    // Held for its drop: the SSH connection lives as long as the
    // stream.
    _handle: Handle<GatewayHandler>,
}

impl AsyncRead for GatewayStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for GatewayStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Open the hop over `socket`, a connection to the gateway the
/// supervisor established.
pub async fn open<S>(socket: S, hop: Hop<'_>) -> Result<GatewayStream, GatewayError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let refusal = Arc::new(AtomicU8::new(0));
    let handler = GatewayHandler {
        expected_host_key: hop.expected_host_key.to_string(),
        refusal: Arc::clone(&refusal),
    };

    // 1 and 2: the host key, then the credential.
    let authenticated = tokio::time::timeout(CONNECT_TIMEOUT, async {
        let mut handle = client::connect_stream(shared::ssh_client::config(), socket, handler)
            .await
            .map_err(
                |_| match HostKeyRefusal::from_u8(refusal.load(Ordering::SeqCst)) {
                    Some(refused) => GatewayError::HostKey(refused),
                    None => GatewayError::Handshake,
                },
            )?;
        let result = match hop.credential {
            GatewayCredential::Password(password) => handle
                .authenticate_password(hop.username, password.expose_secret())
                .await
                .map_err(|_| GatewayError::Handshake)?,
            GatewayCredential::PrivateKey {
                key_pem,
                passphrase,
            } => {
                let key = decode_secret_key(
                    key_pem.expose_secret(),
                    passphrase.as_ref().map(|p| p.expose_secret()),
                )
                .map_err(|_| GatewayError::InvalidKey)?;
                let key = russh::keys::PrivateKeyWithHashAlg::new(Arc::new(key), None);
                handle
                    .authenticate_publickey(hop.username, key)
                    .await
                    .map_err(|_| GatewayError::Handshake)?
            }
        };
        match result {
            AuthResult::Success => Ok(handle),
            AuthResult::Failure { .. } => Err(GatewayError::AuthenticationRejected),
        }
    })
    .await;
    let handle = match authenticated {
        Ok(Ok(handle)) => handle,
        Ok(Err(e)) => {
            warn!(
                session_id = hop.session_id,
                code = e.code(),
                "gateway hop refused"
            );
            return Err(e);
        }
        Err(_) => return Err(GatewayError::Timeout),
    };

    // 3: one channel, towards the destination of the route. The
    // originator is a formality of the protocol: the gateway learns
    // nothing of the client from it.
    let channel = match tokio::time::timeout(
        CHANNEL_TIMEOUT,
        handle.channel_open_direct_tcpip(hop.sql_host, u32::from(hop.sql_port), "127.0.0.1", 0),
    )
    .await
    {
        Ok(Ok(channel)) => channel,
        Ok(Err(_)) => {
            warn!(
                session_id = hop.session_id,
                "the gateway refused the channel to the SQL destination"
            );
            return Err(GatewayError::ChannelRefused);
        }
        Err(_) => return Err(GatewayError::Timeout),
    };
    debug!(session_id = hop.session_id, "gateway hop established");
    Ok(GatewayStream {
        stream: channel.into_stream(),
        _handle: handle,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) mod tests {
    use super::*;
    use russh::keys::PrivateKey;
    use russh::server::{self, Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey};
    use russh::{Channel, ChannelOpenFailure, MethodKind, MethodSet};
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    pub(crate) fn ed25519(seed: u8) -> PrivateKey {
        let mut bytes = [seed; 32];
        bytes[0] = seed.wrapping_add(1);
        PrivateKey::from(russh::keys::ssh_key::private::Ed25519Keypair::from_seed(
            &bytes,
        ))
    }

    /// What the test gateway saw.
    #[derive(Default)]
    pub(crate) struct Seen {
        pub(crate) auth_attempts: AtomicUsize,
        pub(crate) destinations: Mutex<Vec<(String, u32)>>,
        pub(crate) sessions: AtomicUsize,
        pub(crate) ended: AtomicUsize,
    }

    #[derive(Clone)]
    pub(crate) struct TestGateway {
        seen: Arc<Seen>,
        pub(crate) password: &'static str,
        pub(crate) authorized_key: Option<String>,
        pub(crate) allow_channel: bool,
    }

    impl server::Handler for TestGateway {
        type Error = russh::Error;

        async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
            self.seen.auth_attempts.fetch_add(1, Ordering::SeqCst);
            if user == "tunnel" && password == self.password {
                Ok(Auth::Accept)
            } else {
                Ok(Auth::reject())
            }
        }

        async fn auth_publickey(
            &mut self,
            user: &str,
            key: VerifiedPublicKey<'_>,
        ) -> Result<Auth, Self::Error> {
            self.seen.auth_attempts.fetch_add(1, Ordering::SeqCst);
            let offered = key.public_key.to_openssh().unwrap();
            if user == "tunnel" && self.authorized_key.as_deref() == Some(offered.as_str()) {
                Ok(Auth::Accept)
            } else {
                Ok(Auth::reject())
            }
        }

        async fn channel_open_session(
            &mut self,
            _channel: Channel<Msg>,
            reply: ChannelOpenHandle,
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            self.seen.sessions.fetch_add(1, Ordering::SeqCst);
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            Ok(())
        }

        async fn channel_open_direct_tcpip(
            &mut self,
            channel: Channel<Msg>,
            host_to_connect: &str,
            port_to_connect: u32,
            _originator_address: &str,
            _originator_port: u32,
            reply: ChannelOpenHandle,
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            self.seen
                .destinations
                .lock()
                .unwrap()
                .push((host_to_connect.to_string(), port_to_connect));
            if !self.allow_channel {
                reply.reject(ChannelOpenFailure::ConnectFailed).await;
                return Ok(());
            }
            reply.accept().await;
            // Stands for the SQL server behind the gateway: it greets,
            // then echoes.
            let seen = Arc::clone(&self.seen);
            tokio::spawn(async move {
                let mut stream = channel.into_stream();
                let _ = stream.write_all(b"hello from sql\n").await;
                let mut buf = [0u8; 256];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                seen.ended.fetch_add(1, Ordering::SeqCst);
            });
            Ok(())
        }
    }

    /// Start a gateway with `host_key` on one end of a pipe; return
    /// the other end and what the gateway sees.
    pub(crate) fn gateway(
        host_key: PrivateKey,
        tune: impl FnOnce(&mut TestGateway),
    ) -> (tokio::io::DuplexStream, Arc<Seen>) {
        let seen = Arc::new(Seen::default());
        let mut handler = TestGateway {
            seen: Arc::clone(&seen),
            password: "gw-password",
            authorized_key: None,
            allow_channel: true,
        };
        tune(&mut handler);
        let config = Arc::new(server::Config {
            methods: MethodSet::from(&[MethodKind::Password, MethodKind::PublicKey][..]),
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            keys: vec![host_key],
            ..Default::default()
        });
        let (near, far) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            if let Ok(running) = server::run_stream(config, far, handler).await {
                let _ = running.await;
            }
        });
        (near, seen)
    }

    pub(crate) fn pin(key: &PrivateKey) -> String {
        key.public_key().to_openssh().unwrap()
    }

    fn password(value: &str) -> GatewayCredential {
        GatewayCredential::Password(SecretString::from(value.to_string()))
    }

    fn hop<'a>(credential: &'a GatewayCredential, expected_host_key: &'a str) -> Hop<'a> {
        Hop {
            session_id: "s-1",
            username: "tunnel",
            credential,
            expected_host_key,
            sql_host: "127.0.0.1",
            sql_port: 5432,
        }
    }

    /// The hop carries the stream of the destination the route
    /// states, and nothing else is asked of the gateway.
    #[tokio::test]
    async fn the_hop_reaches_the_destination_of_the_route() {
        let host_key = ed25519(1);
        let expected = pin(&host_key);
        let (socket, seen) = gateway(host_key, |_| {});
        let credential = password("gw-password");
        let mut stream = open(socket, hop(&credential, &expected))
            .await
            .expect("hop");

        let mut greeting = [0u8; 15];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(&greeting, b"hello from sql\n");
        stream.write_all(b"select 1").await.unwrap();
        let mut echo = [0u8; 8];
        stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"select 1");

        assert_eq!(
            *seen.destinations.lock().unwrap(),
            vec![("127.0.0.1".to_string(), 5432)]
        );
        assert_eq!(seen.sessions.load(Ordering::SeqCst), 0, "no shell asked");
        assert_eq!(seen.auth_attempts.load(Ordering::SeqCst), 1);

        // The stream owns the SSH connection: dropped, it ends.
        drop(stream);
        for _ in 0..100 {
            if seen.ended.load(Ordering::SeqCst) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(seen.ended.load(Ordering::SeqCst), 1);
    }

    /// Another key than the pinned one: refused, and the credential
    /// was never presented.
    #[tokio::test]
    async fn ssh_host_key_mismatch_is_rejected() {
        let pinned = ed25519(1);
        let presented = ed25519(2);
        let expected = pin(&pinned);
        let (socket, seen) = gateway(presented, |_| {});
        let credential = password("gw-password");
        let outcome = open(socket, hop(&credential, &expected)).await.map(|_| ());
        assert_eq!(
            outcome,
            Err(GatewayError::HostKey(HostKeyRefusal::Mismatch))
        );
        assert_eq!(
            seen.auth_attempts.load(Ordering::SeqCst),
            0,
            "the credential is not presented to a gateway that is not the pinned one"
        );
        assert!(seen.destinations.lock().unwrap().is_empty());
    }

    /// The gateway changed its key: the stored pin no longer matches
    /// until an administrator pins the new one.
    #[tokio::test]
    async fn host_key_rotation_needs_a_new_pin() {
        let old = ed25519(3);
        let old_pin = pin(&old);
        let new = ed25519(4);
        let new_pin = pin(&new);
        let credential = password("gw-password");

        let (socket, seen) = gateway(ed25519(4), |_| {});
        assert_eq!(
            open(socket, hop(&credential, &old_pin)).await.map(|_| ()),
            Err(GatewayError::HostKey(HostKeyRefusal::Mismatch))
        );
        assert_eq!(seen.auth_attempts.load(Ordering::SeqCst), 0);

        let (socket, _seen) = gateway(new, |_| {});
        assert!(open(socket, hop(&credential, &new_pin)).await.is_ok());
    }

    /// A gateway without a pin is never connected to.
    #[tokio::test]
    async fn attack_gateway_without_a_pin_is_refused() {
        let credential = password("gw-password");
        for blank in ["", "   "] {
            let (socket, seen) = gateway(ed25519(5), |_| {});
            assert_eq!(
                open(socket, hop(&credential, blank)).await.map(|_| ()),
                Err(GatewayError::HostKey(HostKeyRefusal::NoPin))
            );
            assert_eq!(seen.auth_attempts.load(Ordering::SeqCst), 0);
        }
    }

    #[tokio::test]
    async fn a_wrong_credential_is_rejected_without_a_channel() {
        let host_key = ed25519(6);
        let expected = pin(&host_key);
        let (socket, seen) = gateway(host_key, |_| {});
        let credential = password("not-the-password");
        assert_eq!(
            open(socket, hop(&credential, &expected)).await.map(|_| ()),
            Err(GatewayError::AuthenticationRejected)
        );
        assert!(seen.destinations.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_key_credential_signs_in_and_a_bad_one_is_told_apart() {
        let host_key = ed25519(7);
        let expected = pin(&host_key);
        let user_key = ed25519(8);
        let authorized = pin(&user_key);
        let pem = user_key
            .to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .unwrap()
            .to_string();

        let (socket, seen) = gateway(host_key.clone(), |g| {
            g.authorized_key = Some(authorized.clone());
        });
        let credential = GatewayCredential::PrivateKey {
            key_pem: SecretString::from(pem),
            passphrase: None,
        };
        let mut stream = open(socket, hop(&credential, &expected))
            .await
            .expect("hop");
        let mut greeting = [0u8; 15];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(seen.destinations.lock().unwrap().len(), 1);

        // Not a key at all: told apart from a rejection, and nothing
        // of it is in the error.
        let (socket, seen) = gateway(host_key, |_| {});
        let credential = GatewayCredential::PrivateKey {
            key_pem: SecretString::from("not a private key".to_string()),
            passphrase: None,
        };
        let outcome = open(socket, hop(&credential, &expected)).await.map(|_| ());
        assert_eq!(outcome, Err(GatewayError::InvalidKey));
        assert_eq!(seen.auth_attempts.load(Ordering::SeqCst), 0);
        assert!(!format!("{credential:?}").contains("not a private key"));
    }

    #[tokio::test]
    async fn a_gateway_that_refuses_the_channel_gives_no_stream() {
        let host_key = ed25519(9);
        let expected = pin(&host_key);
        let (socket, seen) = gateway(host_key, |g| g.allow_channel = false);
        let credential = password("gw-password");
        assert_eq!(
            open(socket, hop(&credential, &expected)).await.map(|_| ()),
            Err(GatewayError::ChannelRefused)
        );
        assert_eq!(seen.destinations.lock().unwrap().len(), 1);
    }

    /// A peer that is not an SSH server.
    #[tokio::test]
    async fn a_peer_that_speaks_no_ssh_is_a_failed_handshake() {
        let (socket, mut far) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            let _ = far.write_all(b"220 mail.contoso.com ESMTP\r\n").await;
            let mut sink = [0u8; 64];
            let _ = far.read(&mut sink).await;
        });
        let credential = password("gw-password");
        let expected = pin(&ed25519(10));
        assert_eq!(
            open(socket, hop(&credential, &expected)).await.map(|_| ()),
            Err(GatewayError::Handshake)
        );
    }

    /// The module judges the key with the shared definition, opens
    /// one kind of channel, and takes the credential after the key.
    #[test]
    fn the_hop_is_a_key_check_a_credential_and_one_channel() {
        let src = include_str!("gateway.rs");
        let shipped = src.split("#[cfg(test)]").next().unwrap();
        assert_eq!(shipped.matches("judge_host_key(").count(), 1);
        assert!(shipped.contains("shared::ssh_client::config()"));
        for forbidden in [
            "channel_open_session",
            "request_pty",
            "request_shell",
            ".exec(",
            "request_subsystem",
            "tcpip_forward",
            "client::connect(",
            "to_openssh",
        ] {
            assert!(!shipped.contains(forbidden), "`{forbidden}`");
        }
        assert_eq!(shipped.matches("channel_open_direct_tcpip(").count(), 1);
        let connect = shipped.find("client::connect_stream(").unwrap();
        let auth = shipped.find(".authenticate_password(").unwrap();
        let channel = shipped.find(".channel_open_direct_tcpip(").unwrap();
        assert!(connect < auth && auth < channel);
        for error in [
            GatewayError::HostKey(HostKeyRefusal::Mismatch),
            GatewayError::Handshake,
            GatewayError::InvalidKey,
            GatewayError::AuthenticationRejected,
            GatewayError::ChannelRefused,
            GatewayError::Timeout,
        ] {
            assert!(!error.code().is_empty());
        }
    }
}
