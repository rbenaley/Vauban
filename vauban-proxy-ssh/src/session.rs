//! SSH session management using russh.

use crate::error::{SessionError, SessionResult};
use russh::client::{self, Handle};
use russh::keys::decode_secret_key;
use russh::{Channel, ChannelMsg, Disconnect, Preferred};
use secrecy::{ExposeSecret, SecretString};
use std::borrow::Cow;
use std::os::unix::io::{FromRawFd, IntoRawFd, OwnedFd};
use std::sync::Arc;
use tokio::net::TcpStream;
use tracing::{debug, error, info, warn};

/// Supported key exchange algorithms, ordered from most secure to legacy.
///
/// This list is shared by `SshSession::connect` and `fetch_host_key` to
/// guarantee identical algorithm negotiation for both session establishment
/// and host-key-only probes.  Legacy algorithms (DH group exchange, DH G1)
/// are included for compatibility with older SSH servers.
const PREFERRED_KEX: &[russh::kex::Name] = &[
    russh::kex::CURVE25519,
    russh::kex::CURVE25519_PRE_RFC_8731,
    russh::kex::ECDH_SHA2_NISTP256,
    russh::kex::ECDH_SHA2_NISTP384,
    russh::kex::ECDH_SHA2_NISTP521,
    russh::kex::DH_G16_SHA512,
    russh::kex::DH_G14_SHA256,
    russh::kex::DH_GEX_SHA256, // diffie-hellman-group-exchange-sha256
    russh::kex::DH_GEX_SHA1,   // diffie-hellman-group-exchange-sha1
    russh::kex::DH_G14_SHA1,
    russh::kex::DH_G1_SHA1,
];

/// Supported cipher algorithms, ordered from most secure to legacy.
///
/// See [`PREFERRED_KEX`] -- same rationale.  CBC ciphers are included for
/// compatibility with servers that do not advertise CTR/GCM modes.
const PREFERRED_CIPHER: &[russh::cipher::Name] = &[
    russh::cipher::CHACHA20_POLY1305,
    russh::cipher::AES_256_GCM,
    russh::cipher::AES_128_GCM,
    russh::cipher::AES_256_CTR,
    russh::cipher::AES_192_CTR,
    russh::cipher::AES_128_CTR,
    russh::cipher::AES_256_CBC,
    russh::cipher::AES_192_CBC,
    russh::cipher::AES_128_CBC,
];

/// Identification string sent to every target (RFC 4253, section 4.2).
///
/// The library's default is `SSH-2.0-russh_<version>`: every target, and
/// anyone who can read its logs or the network in between, would learn
/// which library the bastion runs and its exact release. This one names
/// neither the library nor a version, of it or of Vauban.
pub const SSH_CLIENT_ID: &str = "SSH-2.0-Vauban";

/// Build an `Arc<client::Config>` with the project-wide algorithm preferences.
///
/// Called by `SshSession::connect` and `fetch_host_key` so that every SSH
/// handshake (session or host-key probe) uses the exact same configuration.
fn make_ssh_config() -> Arc<client::Config> {
    Arc::new(client::Config {
        client_id: russh::SshId::Standard(Cow::Borrowed(SSH_CLIENT_ID)),
        preferred: Preferred {
            kex: Cow::Borrowed(PREFERRED_KEX),
            cipher: Cow::Borrowed(PREFERRED_CIPHER),
            ..Preferred::default()
        },
        ..client::Config::default()
    })
}

/// SSH credential types supported by the proxy.
///
/// Wraps credentials in `SecretString` to ensure:
/// - Memory is zeroized when the credential is dropped
/// - `.expose_secret()` is required for access (compile-time enforcement)
/// - `Debug` output never contains the actual credential values
#[derive(Clone)]
pub enum SshCredential {
    /// Password-based authentication.
    Password(SecretString),
    /// Private key authentication with optional passphrase.
    PrivateKey {
        /// PEM-encoded private key.
        key_pem: SecretString,
        /// Optional passphrase for encrypted keys.
        passphrase: Option<SecretString>,
    },
}

impl std::fmt::Debug for SshCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SshCredential::Password(_) => f.debug_tuple("Password").field(&"[REDACTED]").finish(),
            SshCredential::PrivateKey { .. } => f
                .debug_struct("PrivateKey")
                .field("key_pem", &"[REDACTED]")
                .field("passphrase", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Configuration for creating a new SSH session.
#[derive(Debug)]
pub struct SessionConfig {
    /// Unique session identifier (UUID).
    pub session_id: String,
    /// Vauban user ID who initiated the session.
    /// Consumed by AccessGuard before `connect`; not re-read inside russh.
    #[allow(dead_code)]
    pub user_id: String,
    /// Asset ID from database.
    /// Consumed by AccessGuard before `connect`; not re-read inside russh.
    #[allow(dead_code)]
    pub asset_id: String,
    /// Target hostname or IP.
    pub host: String,
    /// Target SSH port.
    pub port: u16,
    /// SSH username on target.
    pub username: String,
    /// Terminal width in columns.
    pub terminal_cols: u16,
    /// Terminal height in rows.
    pub terminal_rows: u16,
    /// SSH credential for authentication.
    pub credential: SshCredential,
    /// Pre-established TCP connection from supervisor (for sandboxed operation).
    /// When running in Capsicum sandbox, the proxy cannot open network connections.
    /// The supervisor establishes the TCP connection and passes the FD via SCM_RIGHTS.
    pub preconnected_fd: Option<OwnedFd>,
    /// Expected SSH host key in OpenSSH format (e.g. "ssh-ed25519 AAAA...").
    /// The server key MUST match during handshake or the connection is refused.
    /// `None` or a blank value is refused as well: a target without a pinned
    /// key is never connected to.
    pub expected_host_key: Option<String>,
}

/// What `connect_authenticated` does when no brokered descriptor is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectFallback {
    /// Open the TCP connection locally. Development hosts only: under the
    /// sandbox the proxy cannot connect. The terminal path uses this.
    Allowed,
    /// Fail. A path that must only ever use a socket brokered by the
    /// supervisor passes this, so it has no way to connect by itself.
    // Constructed by the SFTP second hop; the terminal never refuses.
    #[allow(dead_code)]
    Refused,
}

/// Parameters of an authenticated connection to a target.
pub struct AuthenticatedConnect<'a> {
    /// Session identifier, for logs and for the host-key verdict.
    pub session_id: &'a str,
    /// Target hostname or IP.
    pub host: &'a str,
    /// Target SSH port.
    pub port: u16,
    /// SSH username on the target.
    pub username: &'a str,
    /// Credential presented to the target.
    pub credential: &'a SshCredential,
    /// Pinned host key in OpenSSH format. A missing pin is refused.
    pub expected_host_key: Option<String>,
    /// Connected socket brokered by the supervisor.
    pub preconnected_fd: Option<OwnedFd>,
    /// Behaviour when `preconnected_fd` is `None`.
    pub direct_fallback: DirectFallback,
}

/// Connect to a target, verify its pinned host key and authenticate.
///
/// Opens no channel: the caller decides what the connection carries (a
/// PTY and a shell for the terminal, a subsystem for a file transfer).
pub async fn connect_authenticated(
    params: AuthenticatedConnect<'_>,
) -> SessionResult<Handle<SshHandler>> {
    info!(
        session_id = %params.session_id,
        host = %params.host,
        port = params.port,
        username = %params.username,
        "Connecting to SSH server"
    );

    let ssh_config = make_ssh_config();

    // Create handler for SSH events (with host key verification)
    let handler = SshHandler::new(params.session_id.to_string(), params.expected_host_key);
    let verdict = handler.verdict.clone();

    // Connect to the SSH server - use pre-established FD if provided (sandboxed mode)
    // or open a new connection (non-sandboxed mode, e.g., development on macOS)
    let mut session = if let Some(fd) = params.preconnected_fd {
        // Sandboxed mode: use pre-established connection from supervisor
        debug!(session_id = %params.session_id, "Using pre-established connection from supervisor");

        // Convert OwnedFd to tokio TcpStream
        // SAFETY: The FD comes from the supervisor via SCM_RIGHTS and is a valid TCP socket
        let std_stream = unsafe { std::net::TcpStream::from_raw_fd(fd.into_raw_fd()) };
        std_stream.set_nonblocking(true).map_err(|e| {
            SessionError::ConnectionFailed(format!("Failed to set non-blocking: {}", e))
        })?;
        let stream = TcpStream::from_std(std_stream).map_err(|e| {
            SessionError::ConnectionFailed(format!("Failed to create tokio stream: {}", e))
        })?;

        client::connect_stream(ssh_config, stream, handler)
            .await
            .map_err(|e| verdict.connect_error(e))?
    } else if params.direct_fallback == DirectFallback::Allowed {
        // Non-sandboxed mode: open connection directly (development/macOS)
        let addr = format!("{}:{}", params.host, params.port);
        client::connect(ssh_config, addr, handler)
            .await
            .map_err(|e| verdict.connect_error(e))?
    } else {
        return Err(SessionError::ConnectionFailed(
            "no brokered connection was provided".to_string(),
        ));
    };

    debug!(session_id = %params.session_id, "TCP connection established");

    // Authenticate
    use russh::client::AuthResult;

    let auth_result = match params.credential {
        SshCredential::Password(password) => {
            debug!(session_id = %params.session_id, "Authenticating with password");
            session
                .authenticate_password(params.username, password.expose_secret())
                .await
                .map_err(|e| SessionError::AuthenticationFailed(e.to_string()))?
        }
        SshCredential::PrivateKey {
            key_pem,
            passphrase,
        } => {
            debug!(session_id = %params.session_id, "Authenticating with private key");
            let key = decode_secret_key(
                key_pem.expose_secret(),
                passphrase.as_ref().map(|p| p.expose_secret()),
            )
            .map_err(|e| SessionError::InvalidKey(e.to_string()))?;
            // russh 0.57+ requires PrivateKeyWithHashAlg for public key auth
            let key_with_alg = russh::keys::PrivateKeyWithHashAlg::new(
                Arc::new(key),
                None, // Use default hash algorithm
            );
            session
                .authenticate_publickey(params.username, key_with_alg)
                .await
                .map_err(|e| SessionError::AuthenticationFailed(e.to_string()))?
        }
    };

    match auth_result {
        AuthResult::Success => {}
        AuthResult::Failure {
            remaining_methods,
            partial_success: _,
        } => {
            return Err(SessionError::AuthenticationFailed(format!(
                "Authentication rejected. Remaining methods: {:?}",
                remaining_methods
            )));
        }
    }

    debug!(session_id = %params.session_id, "Authentication successful");
    Ok(session)
}

/// Active SSH session with bidirectional channel.
pub struct SshSession {
    /// Unique session identifier.
    pub session_id: String,
    /// SSH username on the target (for recording metadata).
    username: String,
    /// Target host (used as asset_name in recordings).
    asset_name: String,
    /// Terminal dimensions at session start.
    terminal_cols: u16,
    terminal_rows: u16,
    /// SSH client handle.
    handle: Handle<SshHandler>,
    /// Channel for sending data to SSH.
    channel: Channel<client::Msg>,
}

impl SshSession {
    /// Connect to an SSH server and open a PTY session.
    pub async fn connect(config: SessionConfig) -> SessionResult<Self> {
        // The terminal keeps the direct-connect fallback for development
        // hosts that run without the supervisor broker.
        let session = connect_authenticated(AuthenticatedConnect {
            session_id: &config.session_id,
            host: &config.host,
            port: config.port,
            username: &config.username,
            credential: &config.credential,
            expected_host_key: config.expected_host_key.clone(),
            preconnected_fd: config.preconnected_fd,
            direct_fallback: DirectFallback::Allowed,
        })
        .await?;

        // Open a session channel
        let channel = session
            .channel_open_session()
            .await
            .map_err(|e| SessionError::ChannelOpenFailed(e.to_string()))?;

        debug!(
            session_id = %config.session_id,
            channel_id = ?channel.id(),
            "Channel opened"
        );

        // Request PTY
        channel
            .request_pty(
                false,
                "xterm-256color",
                config.terminal_cols as u32,
                config.terminal_rows as u32,
                0, // pixel width
                0, // pixel height
                &[],
            )
            .await
            .map_err(|e| SessionError::PtyRequestFailed(e.to_string()))?;

        debug!(
            session_id = %config.session_id,
            cols = config.terminal_cols,
            rows = config.terminal_rows,
            "PTY allocated"
        );

        // Request shell
        channel
            .request_shell(false)
            .await
            .map_err(|e| SessionError::ShellStartFailed(e.to_string()))?;

        debug!(session_id = %config.session_id, "Shell started, session ready");

        Ok(Self {
            session_id: config.session_id,
            username: config.username,
            asset_name: config.host,
            terminal_cols: config.terminal_cols,
            terminal_rows: config.terminal_rows,
            handle: session,
            channel,
        })
    }

    /// Send data to the SSH channel (terminal input from user).
    pub async fn write(&self, data: &[u8]) -> SessionResult<()> {
        self.channel
            .data(data)
            .await
            .map_err(|e| SessionError::IoError(std::io::Error::other(e.to_string())))?;
        Ok(())
    }

    /// Resize the PTY.
    pub async fn resize(&self, cols: u16, rows: u16) -> SessionResult<()> {
        debug!(
            session_id = %self.session_id,
            cols = cols,
            rows = rows,
            "Resizing PTY"
        );
        self.channel
            .window_change(cols as u32, rows as u32, 0, 0)
            .await
            .map_err(|e| SessionError::IoError(std::io::Error::other(e.to_string())))?;
        Ok(())
    }

    /// Wait for the next message from the SSH channel.
    /// Returns None if the channel is closed.
    pub async fn read(&mut self) -> Option<Vec<u8>> {
        loop {
            match self.channel.wait().await {
                Some(ChannelMsg::Data { data }) => {
                    return Some(data.to_vec());
                }
                Some(ChannelMsg::ExtendedData { data, ext }) => {
                    // Extended data (stderr) - treat as regular output
                    debug!(session_id = %self.session_id, ext = ext, "Received extended data");
                    return Some(data.to_vec());
                }
                Some(ChannelMsg::Eof) => {
                    debug!(session_id = %self.session_id, "Channel EOF received");
                    return None;
                }
                Some(ChannelMsg::Close) => {
                    debug!(session_id = %self.session_id, "Channel closed");
                    return None;
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => {
                    info!(
                        session_id = %self.session_id,
                        exit_status = exit_status,
                        "Process exited"
                    );
                    // Continue reading until EOF/Close
                }
                Some(ChannelMsg::ExitSignal { signal_name, .. }) => {
                    info!(
                        session_id = %self.session_id,
                        signal = ?signal_name,
                        "Process killed by signal"
                    );
                }
                Some(msg) => {
                    debug!(session_id = %self.session_id, ?msg, "Other channel message");
                }
                None => {
                    debug!(session_id = %self.session_id, "Channel stream ended");
                    return None;
                }
            }
        }
    }

    /// Close the session gracefully.
    pub async fn close(self) -> SessionResult<()> {
        info!(session_id = %self.session_id, "Closing SSH session");

        // Send EOF to channel
        if let Err(e) = self.channel.eof().await {
            warn!(session_id = %self.session_id, error = %e, "Failed to send EOF");
        }

        // Disconnect the session
        if let Err(e) = self
            .handle
            .disconnect(Disconnect::ByApplication, "Session closed by user", "en")
            .await
        {
            warn!(session_id = %self.session_id, error = %e, "Failed to disconnect");
        }

        Ok(())
    }

    /// Terminal dimensions at session start (cols, rows).
    pub fn terminal_size(&self) -> (u16, u16) {
        (self.terminal_cols, self.terminal_rows)
    }

    /// Target host (used as asset_name in recordings).
    pub fn asset_name(&self) -> &str {
        &self.asset_name
    }

    /// SSH username on the target.
    pub fn username(&self) -> &str {
        &self.username
    }
}

/// Handler for fetching host keys using shared state (Arc<Mutex<>>).
/// This is necessary because russh consumes the handler during `connect`.
struct HostKeyFetchHandler {
    captured: Arc<tokio::sync::Mutex<(Option<String>, Option<String>)>>,
}

impl client::Handler for HostKeyFetchHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // Only a plain host key can be captured for pinning. A host
        // certificate is never negotiated (see `plain_host_key`).
        let Some(server_public_key) = plain_host_key(server_public_key) else {
            warn!("Host key fetch refused: server presented a host certificate");
            return Ok(false);
        };
        let key_str = server_public_key
            .to_openssh()
            .unwrap_or_else(|_| format!("{:?}", server_public_key.algorithm()));
        let fingerprint = server_public_key
            .fingerprint(russh::keys::HashAlg::Sha256)
            .to_string();

        debug!(
            key_type = ?server_public_key.algorithm(),
            fingerprint = %fingerprint,
            "Host key fetched from server"
        );

        let mut guard = self.captured.lock().await;
        *guard = (Some(key_str), Some(fingerprint));
        Ok(true)
    }
}

/// Fetch the SSH host key from a remote server by performing a minimal
/// SSH handshake (key exchange only, no authentication).
///
/// Returns `(host_key_openssh, sha256_fingerprint)` on success.
pub async fn fetch_host_key(
    host: &str,
    port: u16,
    preconnected_fd: Option<OwnedFd>,
) -> SessionResult<(String, String)> {
    info!(host = %host, port = port, "Fetching SSH host key");

    let captured = Arc::new(tokio::sync::Mutex::new((None, None)));

    // Reuse the project-wide SSH config builder (same algorithms as SshSession::connect)

    // Helper: direct TCP connect (used as primary path or fallback).
    let direct_connect =
        |cap: Arc<tokio::sync::Mutex<(Option<String>, Option<String>)>>, h: &str, p: u16| {
            let host_owned = h.to_string();
            async move {
                let handler = HostKeyFetchHandler { captured: cap };
                let addr = format!("{}:{}", host_owned, p);
                client::connect(make_ssh_config(), addr, handler).await
            }
        };

    // Attempt connection -- try pre-connected FD first, then fall back to direct.
    // The pre-connected FD is provided by the supervisor for sandboxed (Capsicum)
    // operation. If it fails (e.g. FD is stale due to race condition), we fall
    // back to direct TCP connect which works in non-sandboxed environments.
    let mut used_preconnected = false;
    let result = if let Some(fd) = preconnected_fd {
        used_preconnected = true;
        debug!(host = %host, port = port, "Using pre-connected FD for host key fetch");

        let handler = HostKeyFetchHandler {
            captured: Arc::clone(&captured),
        };

        // Try to use the pre-connected FD
        let preconn_result = async {
            let std_stream = unsafe { std::net::TcpStream::from_raw_fd(fd.into_raw_fd()) };
            std_stream
                .set_nonblocking(true)
                .map_err(|e| format!("set_nonblocking: {}", e))?;
            let stream = TcpStream::from_std(std_stream).map_err(|e| format!("from_std: {}", e))?;
            client::connect_stream(make_ssh_config(), stream, handler)
                .await
                .map_err(|e| format!("connect_stream: {}", e))
        }
        .await;

        match preconn_result {
            Ok(session) => Ok(session),
            Err(e) => {
                warn!(
                    host = %host,
                    port = port,
                    error = %e,
                    "Pre-connected FD handshake failed, falling back to direct connect"
                );
                direct_connect(Arc::clone(&captured), host, port).await
            }
        }
    } else {
        debug!(host = %host, port = port, "Using direct connect for host key fetch");
        direct_connect(Arc::clone(&captured), host, port).await
    };

    // Disconnect gracefully (ignore errors - we have the key)
    match &result {
        Ok(session) => {
            let _ = session
                .disconnect(Disconnect::ByApplication, "Host key fetch complete", "en")
                .await;
        }
        Err(e) => {
            // Log the actual SSH error for diagnostics. Even if connect failed
            // *after* key exchange (e.g. no compatible auth), check_server_key
            // should have been called and `captured` will contain the key.
            warn!(
                host = %host,
                port = port,
                used_preconnected = used_preconnected,
                error = %e,
                "SSH handshake error during host key fetch (key may still have been captured)"
            );
        }
    }

    let guard = captured.lock().await;
    match &*guard {
        (Some(key), Some(fp)) => {
            info!(fingerprint = %fp, "SSH host key fetched successfully");
            Ok((key.clone(), fp.clone()))
        }
        _ => Err(SessionError::ConnectionFailed(format!(
            "Failed to retrieve host key during SSH handshake (pre-connected FD: {})",
            if used_preconnected { "yes" } else { "no" },
        ))),
    }
}

/// Open a one-shot russh client `Handle` for an administrative SSH
/// operation (push public key / test key auth). Host-key pinning is
/// MANDATORY here (`expected_host_key` must be present and non-empty):
/// both operations authenticate against a server we then trust, so a
/// missing pin would let a MITM harvest the one-shot password or
/// rubber-stamp a bogus key test. Tries the supervisor-brokered FD
/// first, falling back to a direct connect in non-sandboxed dev.
async fn connect_oneshot_handle(
    label: &str,
    host: &str,
    port: u16,
    expected_host_key: Option<String>,
    preconnected_fd: Option<OwnedFd>,
) -> SessionResult<Handle<SshHandler>> {
    let pinned = expected_host_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if pinned.is_none() {
        // Pinning is mandatory for a one-shot operation: fetch and pin
        // the host key first.
        return Err(SessionError::NoPinnedHostKey);
    }

    let ssh_config = make_ssh_config();
    let handler = SshHandler::new(label.to_string(), expected_host_key);
    let verdict = handler.verdict.clone();

    if let Some(fd) = preconnected_fd {
        // SAFETY: the FD comes from the supervisor via SCM_RIGHTS and is a valid TCP socket.
        let std_stream = unsafe { std::net::TcpStream::from_raw_fd(fd.into_raw_fd()) };
        std_stream.set_nonblocking(true).map_err(|e| {
            SessionError::ConnectionFailed(format!("Failed to set non-blocking: {}", e))
        })?;
        let stream = TcpStream::from_std(std_stream).map_err(|e| {
            SessionError::ConnectionFailed(format!("Failed to create tokio stream: {}", e))
        })?;
        client::connect_stream(ssh_config, stream, handler)
            .await
            .map_err(|e| verdict.connect_error(e))
    } else {
        let addr = format!("{}:{}", host, port);
        client::connect(ssh_config, addr, handler)
            .await
            .map_err(|e| verdict.connect_error(e))
    }
}

/// Bytes of the target's error output kept when a key push fails.
const PUSH_STDERR_LIMIT: usize = 4096;

/// Push an OpenSSH public key onto the target's
/// `~/.ssh/authorized_keys` over a one-shot password-authenticated
/// session, then disconnect. Idempotent server-side (the key is only
/// appended if absent). Host-key pinning is mandatory.
pub async fn push_public_key(
    host: &str,
    port: u16,
    username: &str,
    public_key: &str,
    password: &SecretString,
    expected_host_key: Option<String>,
    preconnected_fd: Option<OwnedFd>,
) -> SessionResult<()> {
    use russh::client::AuthResult;

    // Defence: the key is interpolated into a shell command, single-
    // quoted. A real OpenSSH public key never contains a single quote or
    // a newline; reject anything that does so command injection is
    // structurally impossible.
    let key_line = public_key.trim();
    if key_line.is_empty() || key_line.contains('\'') || key_line.contains('\n') {
        return Err(SessionError::InvalidKey(
            "public key contains illegal characters".to_string(),
        ));
    }

    let mut session = connect_oneshot_handle(
        "push-pubkey",
        host,
        port,
        expected_host_key,
        preconnected_fd,
    )
    .await?;

    let auth = session
        .authenticate_password(username, password.expose_secret())
        .await
        .map_err(|e| SessionError::AuthenticationFailed(e.to_string()))?;
    if let AuthResult::Failure {
        remaining_methods, ..
    } = auth
    {
        let _ = session
            .disconnect(Disconnect::ByApplication, "push aborted", "en")
            .await;
        return Err(SessionError::AuthenticationFailed(format!(
            "password authentication rejected (remaining methods: {:?})",
            remaining_methods
        )));
    }

    // Idempotent append. `set -e` aborts on any pre-condition failure so
    // we never echo into a half-created ~/.ssh. The `if ! grep` guard
    // makes a repeat push a no-op.
    let command = format!(
        "set -e; mkdir -p ~/.ssh; chmod 700 ~/.ssh; touch ~/.ssh/authorized_keys; \
         chmod 600 ~/.ssh/authorized_keys; \
         if ! grep -qxF '{key}' ~/.ssh/authorized_keys; then \
         echo '{key}' >> ~/.ssh/authorized_keys; fi",
        key = key_line
    );

    let mut channel = session
        .channel_open_session()
        .await
        .map_err(|e| SessionError::ChannelOpenFailed(e.to_string()))?;
    channel
        .exec(true, command.as_bytes())
        .await
        .map_err(|e| SessionError::ChannelOpenFailed(e.to_string()))?;

    let mut exit_status: Option<u32> = None;
    let mut stderr = Vec::new();
    loop {
        match channel.wait().await {
            Some(ChannelMsg::ExitStatus { exit_status: code }) => exit_status = Some(code),
            // What the target writes ends up in this service's log.
            // Keep the first few kilobytes; a target cannot grow the
            // buffer, or the log line, without bound.
            Some(ChannelMsg::ExtendedData { data, .. }) => {
                let room = PUSH_STDERR_LIMIT.saturating_sub(stderr.len());
                stderr.extend_from_slice(&data[..data.len().min(room)]);
            }
            Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => break,
            Some(_) => {}
        }
    }

    let _ = session
        .disconnect(Disconnect::ByApplication, "push complete", "en")
        .await;

    match exit_status {
        Some(0) | None => Ok(()),
        Some(code) => {
            let detail = String::from_utf8_lossy(&stderr);
            Err(SessionError::RemoteCommandFailed(format!(
                "remote authorized_keys update failed (exit {code}): {}",
                detail.trim()
            )))
        }
    }
}

/// Dry-run key-based authentication against the target: connect,
/// `authenticate_publickey`, disconnect. Used by the "Test key-based
/// authentication" button. Host-key pinning is mandatory.
pub async fn test_key_auth(
    host: &str,
    port: u16,
    username: &str,
    key_pem: &SecretString,
    passphrase: Option<&SecretString>,
    expected_host_key: Option<String>,
    preconnected_fd: Option<OwnedFd>,
) -> SessionResult<()> {
    use russh::client::AuthResult;

    let mut session = connect_oneshot_handle(
        "test-keyauth",
        host,
        port,
        expected_host_key,
        preconnected_fd,
    )
    .await?;

    let key = decode_secret_key(
        key_pem.expose_secret(),
        passphrase.map(|p| p.expose_secret()),
    )
    .map_err(|e| SessionError::InvalidKey(e.to_string()))?;
    let key_with_alg = russh::keys::PrivateKeyWithHashAlg::new(Arc::new(key), None);

    let auth = session
        .authenticate_publickey(username, key_with_alg)
        .await
        .map_err(|e| SessionError::AuthenticationFailed(e.to_string()))?;

    let _ = session
        .disconnect(Disconnect::ByApplication, "key test complete", "en")
        .await;

    match auth {
        AuthResult::Success => Ok(()),
        AuthResult::Failure {
            remaining_methods, ..
        } => Err(SessionError::AuthenticationFailed(format!(
            "key-based authentication rejected (remaining methods: {:?})",
            remaining_methods
        ))),
    }
}

/// Why `check_server_key` refused the server. russh turns a refusal into
/// one error whatever the reason; the handler notes the reason here so
/// the caller can report it as a code instead of reading error text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum HostKeyRefusal {
    Mismatch = 1,
    NoPin = 2,
    Certificate = 3,
}

/// Shared between the handler (moved into russh) and the caller.
#[derive(Debug, Clone, Default)]
struct HostKeyVerdict(Arc<std::sync::atomic::AtomicU8>);

impl HostKeyVerdict {
    fn refuse(&self, reason: HostKeyRefusal) {
        self.0
            .store(reason as u8, std::sync::atomic::Ordering::SeqCst);
    }

    /// The error for a failed connect: the refusal the handler noted, or
    /// a plain connection failure carrying the transport error text.
    fn connect_error(&self, transport: impl std::fmt::Display) -> SessionError {
        const MISMATCH: u8 = HostKeyRefusal::Mismatch as u8;
        const NO_PIN: u8 = HostKeyRefusal::NoPin as u8;
        const CERTIFICATE: u8 = HostKeyRefusal::Certificate as u8;
        // Zero, the initial value, means the handler refused nothing.
        match self.0.load(std::sync::atomic::Ordering::SeqCst) {
            MISMATCH => SessionError::HostKeyMismatch,
            NO_PIN => SessionError::NoPinnedHostKey,
            CERTIFICATE => SessionError::HostCertificateRefused,
            _ => SessionError::ConnectionFailed(transport.to_string()),
        }
    }
}

/// Handler for SSH client events.
pub struct SshHandler {
    session_id: String,
    /// Expected host key for verification (OpenSSH format).
    expected_host_key: Option<String>,
    verdict: HostKeyVerdict,
}

impl SshHandler {
    fn new(session_id: String, expected_host_key: Option<String>) -> Self {
        Self {
            session_id,
            expected_host_key,
            verdict: HostKeyVerdict::default(),
        }
    }
}

impl client::Handler for SshHandler {
    type Error = russh::Error;

    /// Verify the SSH server's host key against the expected key.
    ///
    /// A missing or blank pin is refused. `fetch_host_key` is the only
    /// path that captures a key without one.
    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // The pin is a plain host key: a host certificate cannot match
        // it and is refused before any comparison.
        let Some(server_public_key) = plain_host_key(server_public_key) else {
            warn!(
                session_id = %self.session_id,
                "SSH session refused: server presented a host certificate"
            );
            self.verdict.refuse(HostKeyRefusal::Certificate);
            return Ok(false);
        };
        let received_key = server_public_key
            .to_openssh()
            .unwrap_or_else(|_| format!("{:?}", server_public_key.algorithm()));

        if !host_key_pin_present(self.expected_host_key.as_deref()) {
            warn!(
                session_id = %self.session_id,
                key_type = ?server_public_key.algorithm(),
                "SSH session refused: no pinned host key"
            );
            self.verdict.refuse(HostKeyRefusal::NoPin);
            return Ok(false);
        }

        let expected = self.expected_host_key.as_deref().unwrap_or("");
        let received_trimmed = received_key.trim();
        let expected_trimmed = expected.trim();
        if received_trimmed == expected_trimmed {
            info!(
                session_id = %self.session_id,
                key_type = ?server_public_key.algorithm(),
                "SSH host key verified successfully"
            );
            return Ok(true);
        }
        let received_fp = server_public_key.fingerprint(russh::keys::HashAlg::Sha256);
        error!(
            session_id = %self.session_id,
            received_fingerprint = %received_fp,
            "SSH host key MISMATCH - possible MITM attack. \
             Connection refused. Update the stored host key if \
             the server key was intentionally changed."
        );
        self.verdict.refuse(HostKeyRefusal::Mismatch);
        Ok(false)
    }
}

/// The plain host key the server proved possession of, or `None` when
/// it presented an OpenSSH host certificate instead.
///
/// Vauban pins plain host keys only and has no host CA to verify a
/// certificate against, so a certificate is refused by both
/// `check_server_key` implementations. `make_ssh_config` leaves
/// `Preferred::host_key_certificates` empty, so the client never
/// advertises a certificate algorithm and a compliant server never
/// sends one; this refusal is the backstop if that ever changes.
fn plain_host_key(
    presented: &russh::keys::PublicKeyOrCertificate,
) -> Option<&russh::keys::PublicKey> {
    match presented {
        russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } => Some(key),
        russh::keys::PublicKeyOrCertificate::Certificate(_) => None,
    }
}

fn host_key_pin_present(expected: Option<&str>) -> bool {
    expected.is_some_and(|value| !value.trim().is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    // ==================== SshCredential Tests ====================

    #[test]
    fn test_ssh_credential_password() {
        let cred = SshCredential::Password(SecretString::from("secret123".to_string()));
        match &cred {
            SshCredential::Password(p) => assert_eq!(p.expose_secret(), "secret123"),
            _ => panic!("Expected password credential"),
        }
    }

    #[test]
    fn test_ssh_credential_private_key() {
        let cred = SshCredential::PrivateKey {
            key_pem: SecretString::from(
                "-----BEGIN PRIVATE KEY-----\ntest\n-----END PRIVATE KEY-----".to_string(),
            ),
            passphrase: Some(SecretString::from("secret".to_string())),
        };
        match &cred {
            SshCredential::PrivateKey {
                key_pem,
                passphrase,
            } => {
                assert!(key_pem.expose_secret().contains("PRIVATE KEY"));
                assert_eq!(
                    passphrase.as_ref().map(|p| p.expose_secret()),
                    Some("secret")
                );
            }
            _ => panic!("Expected private key credential"),
        }
    }

    #[test]
    fn test_ssh_credential_private_key_no_passphrase() {
        let cred = SshCredential::PrivateKey {
            key_pem: SecretString::from("key-data".to_string()),
            passphrase: None,
        };
        match &cred {
            SshCredential::PrivateKey { passphrase, .. } => {
                assert!(passphrase.is_none());
            }
            _ => panic!("Expected private key credential"),
        }
    }

    #[test]
    fn test_ssh_credential_clone() {
        let cred = SshCredential::Password(SecretString::from("test".to_string()));
        let cloned = cred.clone();
        match (&cred, &cloned) {
            (SshCredential::Password(a), SshCredential::Password(b)) => {
                assert_eq!(a.expose_secret(), b.expose_secret());
            }
            _ => panic!("Clone should produce same variant"),
        }
    }

    #[test]
    fn test_ssh_credential_debug() {
        let cred = SshCredential::Password(SecretString::from("secret".to_string()));
        let debug = format!("{:?}", cred);
        assert!(debug.contains("Password"));
        // Debug must NOT contain actual secret
        assert!(
            !debug.contains("secret"),
            "credential debug must be redacted"
        );
        assert!(
            debug.contains("REDACTED"),
            "credential debug must show [REDACTED]"
        );
    }

    // ==================== SessionConfig Tests ====================

    #[test]
    fn test_session_config() {
        let config = SessionConfig {
            session_id: "sess-123".to_string(),
            user_id: "user-456".to_string(),
            asset_id: "asset-789".to_string(),
            host: "192.168.1.100".to_string(),
            port: 22,
            username: "admin".to_string(),
            terminal_cols: 80,
            terminal_rows: 24,
            credential: SshCredential::Password(SecretString::from("pass".to_string())),
            preconnected_fd: None,
            expected_host_key: None,
        };
        assert_eq!(config.session_id, "sess-123");
        assert_eq!(config.port, 22);
        assert_eq!(config.terminal_cols, 80);
    }

    #[test]
    fn test_session_config_debug() {
        let config = SessionConfig {
            session_id: "debug-sess".to_string(),
            user_id: "user".to_string(),
            asset_id: "asset".to_string(),
            host: "localhost".to_string(),
            port: 22,
            username: "test".to_string(),
            terminal_cols: 80,
            terminal_rows: 24,
            credential: SshCredential::Password(SecretString::from("pass".to_string())),
            preconnected_fd: None,
            expected_host_key: None,
        };
        let debug = format!("{:?}", config);
        assert!(debug.contains("SessionConfig"));
        assert!(debug.contains("debug-sess"));
    }

    #[test]
    fn test_session_config_different_ports() {
        for port in [22, 2222, 22222, 65535] {
            let config = SessionConfig {
                session_id: "sess".to_string(),
                user_id: "user".to_string(),
                asset_id: "asset".to_string(),
                host: "host".to_string(),
                port,
                username: "user".to_string(),
                terminal_cols: 80,
                terminal_rows: 24,
                credential: SshCredential::Password(SecretString::from("pass".to_string())),
                preconnected_fd: None,
                expected_host_key: None,
            };
            assert_eq!(config.port, port);
        }
    }

    #[test]
    fn test_session_config_terminal_dimensions() {
        let config = SessionConfig {
            session_id: "sess".to_string(),
            user_id: "user".to_string(),
            asset_id: "asset".to_string(),
            host: "host".to_string(),
            port: 22,
            username: "user".to_string(),
            terminal_cols: 200,
            terminal_rows: 50,
            credential: SshCredential::Password(SecretString::from("pass".to_string())),
            preconnected_fd: None,
            expected_host_key: None,
        };
        assert_eq!(config.terminal_cols, 200);
        assert_eq!(config.terminal_rows, 50);
    }

    #[test]
    fn test_session_config_with_expected_host_key() {
        let config = SessionConfig {
            session_id: "sess".to_string(),
            user_id: "user".to_string(),
            asset_id: "asset".to_string(),
            host: "host".to_string(),
            port: 22,
            username: "user".to_string(),
            terminal_cols: 80,
            terminal_rows: 24,
            credential: SshCredential::Password(SecretString::from("pass".to_string())),
            preconnected_fd: None,
            expected_host_key: Some("ssh-ed25519 AAAA...".to_string()),
        };
        assert_eq!(
            config.expected_host_key,
            Some("ssh-ed25519 AAAA...".to_string())
        );
    }

    // ==================== SshHandler Tests ====================

    #[test]
    fn test_ssh_handler_new() {
        let handler = SshHandler::new("test-session".to_string(), None);
        assert_eq!(handler.session_id, "test-session");
        assert!(handler.expected_host_key.is_none());
    }

    #[test]
    fn test_ssh_handler_with_expected_key() {
        let handler = SshHandler::new(
            "test-session".to_string(),
            Some("ssh-ed25519 AAAA...".to_string()),
        );
        assert_eq!(handler.session_id, "test-session");
        assert_eq!(
            handler.expected_host_key,
            Some("ssh-ed25519 AAAA...".to_string())
        );
    }

    // ==================== Regression: Host Key Verification ====================

    /// Structural test: verify that check_server_key contains host key
    /// verification logic (not just Ok(true)).
    #[test]
    fn test_check_server_key_has_verification_logic() {
        let source = include_str!("session.rs");

        // Must contain the comparison logic
        assert!(
            source.contains("expected_host_key"),
            "session.rs must reference expected_host_key for verification"
        );

        // Must NOT contain the old unconditional Ok(true) accepting all keys.
        // (We split the needle so this test itself does not produce a false match.)
        let old_todo = format!("// {}: Verify against known_hosts database", "TODO");
        assert!(
            // Count occurrences: the only match should be this test itself if any
            source.matches(&old_todo).count() == 0,
            "session.rs must not contain the old TODO placeholder for host key verification"
        );

        // Must contain MITM warning
        assert!(
            source.contains("MITM"),
            "session.rs must warn about MITM attacks on key mismatch"
        );
        assert!(
            source.contains("SSH session refused: no pinned host key"),
            "a session without a host key must be refused"
        );
    }

    #[test]
    fn attack_ssh_session_without_host_key_is_rejected() {
        assert!(!host_key_pin_present(None));
        assert!(!host_key_pin_present(Some("")));
        assert!(!host_key_pin_present(Some("   ")));
        assert!(host_key_pin_present(Some("ssh-ed25519 AAAA")));
    }

    use proptest::prelude::*;

    proptest::proptest! {
        #[test]
        fn proptest_whitespace_host_keys_are_refused(pad in "[ \\t]{0,6}") {
            let value = format!("{pad}{pad}");
            prop_assert!(!host_key_pin_present(Some(&value)));
        }
    }
}

// ==================== Behavioural tests for host-key verification ====================
//
// These tests spin up an in-process `russh::server` so we can exercise
// the actual KEX path of [`SshSession::connect`] and [`fetch_host_key`]
// against a controlled host key. They are the run-time counterpart of
// the source-grep pin tests above (`test_check_server_key_*`), which
// only catch wholesale wording regressions and would have happily let
// the issue #34 silent green-fragment / no-pin TOFU regressions ship.
//
// What they cover (issue #34):
//   - Test 1: pinning the actual server key lets KEX succeed (we then
//             surface as `AuthenticationFailed` -- the fake server has
//             no valid auth -- which proves the proxy ACCEPTED the
//             host key. This is the only way to distinguish "KEX OK,
//             auth refused" from "KEX rejected by `check_server_key`").
//   - Test 2: pinning a DIFFERENT key makes `check_server_key` return
//             `Ok(false)` and KEX is aborted, surfaced as
//             `ConnectionFailed`. No auth packet is ever sent.
//   - Test 3: with `expected_host_key = None` the proxy still accepts
//             the connection (`Ok(true)` warning path); the strict
//             "pin mandatory" gate is a vauban-web concern (Lot 3 in
//             the plan, see `tests/web/ssh_host_key_e2e_test.rs`).
//             This test pins down the proxy contract -- no silent
//             refusal at this layer.
//   - Test 4: `fetch_host_key` returns the live server key in OpenSSH
//             form plus its SHA-256 fingerprint.
//   - Test 5: `fetch_host_key` against a TCP target nobody listens on
//             returns `Err(_)`, which is what the verify endpoint maps
//             to the amber "Could not verify" fragment.
#[cfg(test)]
mod host_key_behavioural_tests {
    use super::*;
    use russh::keys::ssh_key::Algorithm;
    use russh::keys::{HashAlg, PrivateKey, PublicKeyBase64};
    use russh::server::{Auth, Config as ServerConfig, Handler as ServerHandler, Server};
    use std::sync::Arc;
    use tokio::net::TcpListener;

    /// Empty server-side handler. Refuses every auth method so the
    /// client side surfaces `SessionError::AuthenticationFailed` AFTER
    /// a successful KEX (this is how we tell "KEX accepted" apart from
    /// "KEX rejected by `check_server_key`"). The default `Handler`
    /// methods already refuse everything; we just nail the `Error`
    /// type.
    struct RefusingHandler;

    impl ServerHandler for RefusingHandler {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            _user: &str,
            _password: &str,
        ) -> Result<Auth, Self::Error> {
            Ok(Auth::reject())
        }
    }

    struct FakeServer;
    impl Server for FakeServer {
        type Handler = RefusingHandler;
        fn new_client(&mut self, _peer_addr: Option<std::net::SocketAddr>) -> Self::Handler {
            RefusingHandler
        }
    }

    /// Build a fresh ed25519 private key. Centralised so every test
    /// uses the same RNG plumbing. We use the `rand_core` re-exported by
    /// russh (`ssh_key::rand_core`) so the RNG major always matches the
    /// `PrivateKey::random` call site, even across russh upgrades.
    fn fresh_ed25519_key() -> PrivateKey {
        PrivateKey::random(
            &mut russh::keys::ssh_key::rand_core::UnwrapErr(getrandom::SysRng),
            Algorithm::Ed25519,
        )
        .expect("Ed25519 key generation must succeed")
    }

    /// Render a `PrivateKey`'s public part in the canonical OpenSSH
    /// one-line format the rest of vauban stores in the DB
    /// (`ssh_host_key`). Matches what `russh::keys::PublicKey::to_openssh`
    /// emits server-side.
    fn openssh_public(key: &PrivateKey) -> String {
        let pk = key.public_key();
        let blob = pk.public_key_base64();
        let algo = match pk.algorithm() {
            Algorithm::Ed25519 => "ssh-ed25519",
            other => {
                panic!("test fixture only generates Ed25519 keys, got {:?}", other)
            }
        };
        format!("{} {}", algo, blob)
    }

    /// Spawn a fake russh server on `127.0.0.1:0`. Returns the bound
    /// address and a `oneshot::Sender` whose drop will tear the server
    /// down. The accept loop runs in a tokio task and tolerates
    /// `run_stream` errors so a client that aborts mid-KEX (test 2)
    /// does not crash the listener.
    async fn spawn_fake_ssh_server(
        host_key: PrivateKey,
    ) -> (std::net::SocketAddr, tokio::sync::oneshot::Sender<()>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind 127.0.0.1:0 must succeed");
        let addr = listener
            .local_addr()
            .expect("freshly bound listener has a local_addr");
        let config = Arc::new(ServerConfig {
            keys: vec![host_key],
            // Tight timeouts to keep tests fast even when a client
            // aborts mid-KEX (test 2). Default is 10 minutes.
            inactivity_timeout: Some(std::time::Duration::from_secs(5)),
            ..Default::default()
        });
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        tracing::debug!("fake ssh server shutting down");
                        break;
                    }
                    accept = listener.accept() => {
                        let (stream, _) = match accept {
                            Ok(v) => v,
                            Err(e) => {
                                tracing::debug!(error = %e, "fake ssh server accept error");
                                break;
                            }
                        };
                        let cfg = Arc::clone(&config);
                        tokio::spawn(async move {
                            // run_stream returns an error if the client
                            // aborts (test 2: mismatch -> KEX aborted).
                            // Swallow it; the test asserts on the client
                            // side.
                            let _ = russh::server::run_stream(
                                cfg,
                                stream,
                                RefusingHandler,
                            ).await;
                        });
                    }
                }
            }
        });

        // Make the unused `Server` impl reachable so we keep the type
        // consistent with the russh API surface (some russh helpers
        // require a `Server` even when we drive `run_stream` directly;
        // keeping the impl prevents drift if the test later switches
        // to `run_on_socket`).
        let _ = FakeServer;

        (addr, shutdown_tx)
    }

    fn ssh_session_config(
        addr: std::net::SocketAddr,
        expected_host_key: Option<String>,
    ) -> SessionConfig {
        SessionConfig {
            session_id: "host-key-behavioural-test".to_string(),
            user_id: "test-user".to_string(),
            asset_id: "test-asset".to_string(),
            host: addr.ip().to_string(),
            port: addr.port(),
            username: "tester".to_string(),
            terminal_cols: 80,
            terminal_rows: 24,
            credential: SshCredential::Password(SecretString::from("does-not-matter".to_string())),
            preconnected_fd: None,
            expected_host_key,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connect_with_matching_host_key_passes_kex_and_fails_at_auth() {
        let host_key = fresh_ed25519_key();
        let openssh = openssh_public(&host_key);
        let (addr, _shutdown) = spawn_fake_ssh_server(host_key).await;

        let config = ssh_session_config(addr, Some(openssh));
        let result = SshSession::connect(config).await;

        match result {
            Ok(_) => panic!(
                "fake server refuses every auth, SshSession::connect must \
                 NOT succeed; that it did means the test fixture is broken"
            ),
            Err(SessionError::AuthenticationFailed(_)) => {
                // Expected: KEX accepted by check_server_key, then the
                // fake server refused the password auth. This proves
                // the matching host key was accepted.
            }
            Err(other) => panic!(
                "expected AuthenticationFailed (KEX accepted, auth refused), \
                 got {:?}",
                other
            ),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connect_with_mismatched_host_key_refuses_kex() {
        let server_key = fresh_ed25519_key();
        let other_key = fresh_ed25519_key();
        let pinned_other = openssh_public(&other_key);
        // Sanity: the two keys must differ. random() is overwhelmingly
        // unlikely to collide but a stuck RNG would silently weaken
        // the test, so make the property explicit.
        assert_ne!(
            openssh_public(&server_key),
            pinned_other,
            "test fixture must generate two distinct Ed25519 keys"
        );

        let (addr, _shutdown) = spawn_fake_ssh_server(server_key).await;

        let config = ssh_session_config(addr, Some(pinned_other));
        let result = SshSession::connect(config).await;

        match result {
            Ok(_) => panic!(
                "host key mismatch must refuse KEX, but SshSession::connect \
                 returned Ok -- this is the regression issue #34 was about"
            ),
            Err(error @ SessionError::HostKeyMismatch) => {
                // Expected: check_server_key returned Ok(false), russh
                // aborted the handshake before any auth packet, and the
                // refusal is reported as its own variant, not as text.
                assert_eq!(
                    error.open_failure(),
                    shared::messages::SshOpenFailure::HostKeyMismatch
                );
            }
            Err(SessionError::AuthenticationFailed(_)) => {
                panic!(
                    "expected HostKeyMismatch (KEX aborted by \
                     check_server_key), got AuthenticationFailed -- \
                     this means the mismatched key was accepted"
                )
            }
            Err(other) => panic!("expected HostKeyMismatch (KEX aborted), got {:?}", other),
        }
    }

    /// Build an OpenSSH host certificate for `subject`, signed by a
    /// throwaway CA.
    fn host_certificate_for(subject: &PrivateKey) -> russh::keys::Certificate {
        use russh::keys::ssh_key::certificate::{Builder, CertType};

        let ca = fresh_ed25519_key();
        let mut builder = Builder::new_with_random_nonce(
            &mut russh::keys::ssh_key::rand_core::UnwrapErr(getrandom::SysRng),
            subject.public_key().key_data().clone(),
            0,
            u64::MAX - 1,
        )
        .expect("certificate builder");
        builder.cert_type(CertType::Host).expect("cert type");
        builder.key_id("attack-host-cert").expect("key id");
        builder.all_principals_valid().expect("principals");
        builder.sign(&ca).expect("sign certificate")
    }

    /// A server that presents a host CERTIFICATE is refused, even when
    /// the key inside the certificate is the pinned one: Vauban has no
    /// host CA, so nothing vouches for the certificate. The plain key
    /// is accepted with the same pin (control).
    #[tokio::test]
    async fn attack_host_certificate_is_rejected() {
        use russh::client::Handler as _;
        use russh::keys::PublicKeyOrCertificate;

        let host_key = fresh_ed25519_key();
        let pin = openssh_public(&host_key);
        let cert = PublicKeyOrCertificate::Certificate(host_certificate_for(&host_key));
        let plain = PublicKeyOrCertificate::from(host_key.public_key().clone());

        let mut session_handler = SshHandler::new("attack-cert".to_string(), Some(pin));
        assert!(
            !session_handler
                .check_server_key(&cert)
                .await
                .expect("check_server_key"),
            "a host certificate must be refused for a session"
        );
        assert!(
            session_handler
                .check_server_key(&plain)
                .await
                .expect("check_server_key"),
            "control: the pinned plain key is accepted"
        );

        let captured = Arc::new(tokio::sync::Mutex::new((None, None)));
        let mut fetch_handler = HostKeyFetchHandler {
            captured: Arc::clone(&captured),
        };
        assert!(
            !fetch_handler
                .check_server_key(&cert)
                .await
                .expect("check_server_key"),
            "a host certificate must not be captured as a pin"
        );
        assert_eq!(
            *captured.lock().await,
            (None, None),
            "nothing may be captured from a host certificate"
        );
    }

    /// What a target reads first names neither the SSH library nor a
    /// version. The default was `SSH-2.0-russh_<version>`.
    #[test]
    fn attack_client_identification_discloses_no_library_or_version() {
        let config = make_ssh_config();
        let russh::SshId::Standard(id) = &config.client_id else {
            panic!("the identification must be a standard one (CR LF appended)");
        };
        assert_eq!(id.as_ref(), SSH_CLIENT_ID);
        assert_identification_is_neutral(SSH_CLIENT_ID);
        // What is being replaced does disclose both.
        let russh::SshId::Standard(default_id) = client::Config::default().client_id else {
            panic!("default id");
        };
        assert!(default_id.contains("russh"));
    }

    /// RFC 4253 section 4.2: `SSH-2.0-softwareversion`, printable ASCII
    /// without space or `-` in the software version, 255 bytes at most
    /// with CR LF. And nothing that names the library or a release.
    fn assert_identification_is_neutral(id: &str) {
        let software = id.strip_prefix("SSH-2.0-").expect("SSH-2.0- prefix");
        assert!(!software.is_empty() && id.len() <= 253);
        assert!(
            software.bytes().all(|b| b.is_ascii_graphic() && b != b'-'),
            "{software}"
        );
        assert!(!id.to_ascii_lowercase().contains("russh"), "{id}");
        assert!(!software.bytes().any(|b| b.is_ascii_digit()), "{id}");
    }

    /// The client never asks a server for a host certificate, so the
    /// refusal above is a backstop, not the first line.
    #[test]
    fn ssh_config_advertises_no_host_certificate_algorithm() {
        assert!(make_ssh_config().preferred.host_key_certificates.is_empty());
    }

    /// Since 0.9.48 the proxy itself refuses a session when no host key
    /// is pinned: it no longer relies on vauban-web's pre-flight alone. An
    /// absent pin, and a blank one, abort the key exchange before any
    /// authentication packet. `fetch_host_key` (the first-pin path) uses
    /// its own handler and is not concerned.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attack_session_without_pinned_host_key_is_rejected() {
        for expected_host_key in [None, Some(String::new()), Some("   ".to_string())] {
            let host_key = fresh_ed25519_key();
            let (addr, _shutdown) = spawn_fake_ssh_server(host_key).await;

            let config = ssh_session_config(addr, expected_host_key.clone());
            let result = SshSession::connect(config).await;

            match result {
                Err(error @ SessionError::NoPinnedHostKey) => {
                    // KEX aborted by `check_server_key`: nothing was sent
                    // to authenticate.
                    assert_eq!(
                        error.open_failure(),
                        shared::messages::SshOpenFailure::NoPinnedHostKey
                    );
                }
                Err(SessionError::AuthenticationFailed(_)) => panic!(
                    "{expected_host_key:?}: the key exchange was accepted \
                     without a pinned host key"
                ),
                Err(other) => panic!(
                    "{expected_host_key:?}: expected NoPinnedHostKey (KEX \
                     aborted), got {other:?}"
                ),
                Ok(_) => panic!("{expected_host_key:?}: a session without a pin must not open"),
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fetch_host_key_returns_actual_server_key() {
        let host_key = fresh_ed25519_key();
        let expected_openssh = openssh_public(&host_key);
        let expected_fp = host_key
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string();
        let (addr, _shutdown) = spawn_fake_ssh_server(host_key).await;

        let result = fetch_host_key(&addr.ip().to_string(), addr.port(), None).await;

        match result {
            Ok((key, fp)) => {
                assert_eq!(
                    key.trim(),
                    expected_openssh.trim(),
                    "fetch_host_key must return the server's actual \
                     OpenSSH-format public key"
                );
                assert_eq!(
                    fp, expected_fp,
                    "fetch_host_key must return the server's SHA-256 \
                     fingerprint"
                );
            }
            Err(e) => panic!(
                "fetch_host_key against a live fake server must \
                 succeed, got {:?}",
                e
            ),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fetch_host_key_returns_err_when_server_unreachable() {
        // Bind a TCP listener just to grab a free port, then drop it
        // so nobody listens on that port for the duration of the test.
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = probe.local_addr().unwrap();
        drop(probe);

        let result = fetch_host_key(&dead_addr.ip().to_string(), dead_addr.port(), None).await;

        assert!(
            result.is_err(),
            "fetch_host_key against an unreachable target must Err -- \
             this is what the verify endpoint maps to the amber \"Could \
             not verify\" fragment (issue #34)"
        );
    }
}

// =====================================================================
// `connect_authenticated`: the connection and the channel are separate
// =====================================================================
//
// The terminal opens a PTY and a shell on the connection; a file
// transfer opens a subsystem instead. These tests pin that the shared
// first half opens no channel at all, and that a caller which refuses
// the direct-connect fallback cannot reach a target without a brokered
// descriptor.
#[cfg(test)]
mod connect_authenticated_tests {
    use super::*;
    use russh::keys::ssh_key::Algorithm;
    use russh::keys::{PrivateKey, PublicKeyBase64};
    use russh::server::{Auth, Config as ServerConfig, Handler as ServerHandler, Msg, Session};
    use russh::{Channel, ChannelId};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    /// Counts what the client asks for after it authenticated.
    #[derive(Default)]
    struct Seen {
        channel_opens: AtomicUsize,
        pty_requests: AtomicUsize,
        shell_requests: AtomicUsize,
    }

    struct AcceptingHandler {
        seen: Arc<Seen>,
    }

    impl ServerHandler for AcceptingHandler {
        type Error = russh::Error;

        async fn auth_password(&mut self, _user: &str, _pw: &str) -> Result<Auth, Self::Error> {
            Ok(Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            _channel: Channel<Msg>,
            reply: russh::server::ChannelOpenHandle,
            _session: &mut Session,
        ) -> Result<(), Self::Error> {
            self.seen.channel_opens.fetch_add(1, Ordering::SeqCst);
            reply.accept().await;
            Ok(())
        }

        async fn pty_request(
            &mut self,
            channel: ChannelId,
            _term: &str,
            _col_width: u32,
            _row_height: u32,
            _pix_width: u32,
            _pix_height: u32,
            _modes: &[(russh::Pty, u32)],
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            self.seen.pty_requests.fetch_add(1, Ordering::SeqCst);
            let _ = session.channel_success(channel);
            Ok(())
        }

        async fn shell_request(
            &mut self,
            channel: ChannelId,
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            self.seen.shell_requests.fetch_add(1, Ordering::SeqCst);
            let _ = session.channel_success(channel);
            Ok(())
        }
    }

    fn fresh_key() -> PrivateKey {
        PrivateKey::random(
            &mut russh::keys::ssh_key::rand_core::UnwrapErr(getrandom::SysRng),
            Algorithm::Ed25519,
        )
        .expect("Ed25519 key generation must succeed")
    }

    async fn spawn_accepting_server(host_key: PrivateKey) -> (std::net::SocketAddr, Arc<Seen>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let config = Arc::new(ServerConfig {
            keys: vec![host_key],
            inactivity_timeout: Some(std::time::Duration::from_secs(5)),
            ..Default::default()
        });
        let seen = Arc::new(Seen::default());
        let seen_task = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let cfg = Arc::clone(&config);
                let handler = AcceptingHandler {
                    seen: Arc::clone(&seen_task),
                };
                tokio::spawn(async move {
                    let _ = russh::server::run_stream(cfg, stream, handler).await;
                });
            }
        });
        (addr, seen)
    }

    fn pinned(key: &PrivateKey) -> String {
        format!("ssh-ed25519 {}", key.public_key().public_key_base64())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connect_authenticated_opens_no_channel() {
        let key = fresh_key();
        let pin = pinned(&key);
        let (addr, seen) = spawn_accepting_server(key).await;
        let credential = SshCredential::Password(SecretString::from("pw".to_string()));
        let host = addr.ip().to_string();

        let handle = connect_authenticated(AuthenticatedConnect {
            session_id: "auth-only",
            host: &host,
            port: addr.port(),
            username: "tester",
            credential: &credential,
            expected_host_key: Some(pin),
            preconnected_fd: None,
            direct_fallback: DirectFallback::Allowed,
        })
        .await
        .expect("authentication must succeed against the accepting server");

        // Leave the server time to receive anything the client had queued.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert_eq!(seen.channel_opens.load(Ordering::SeqCst), 0, "no channel");
        assert_eq!(seen.pty_requests.load(Ordering::SeqCst), 0, "no pty-req");
        assert_eq!(seen.shell_requests.load(Ordering::SeqCst), 0, "no shell");
        drop(handle);
    }

    /// The terminal path is unchanged: one channel, one PTY, one shell.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn terminal_connect_still_opens_pty_and_shell() {
        let key = fresh_key();
        let pin = pinned(&key);
        let (addr, seen) = spawn_accepting_server(key).await;

        let session = SshSession::connect(SessionConfig {
            session_id: "terminal".to_string(),
            user_id: "u".to_string(),
            asset_id: "a".to_string(),
            host: addr.ip().to_string(),
            port: addr.port(),
            username: "tester".to_string(),
            terminal_cols: 80,
            terminal_rows: 24,
            credential: SshCredential::Password(SecretString::from("pw".to_string())),
            preconnected_fd: None,
            expected_host_key: Some(pin),
        })
        .await
        .expect("terminal connect must succeed");

        // The PTY and shell requests are sent without waiting for a
        // reply, so the server may still be reading them.
        for _ in 0..100 {
            if seen.shell_requests.load(Ordering::SeqCst) == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(seen.channel_opens.load(Ordering::SeqCst), 1);
        assert_eq!(seen.pty_requests.load(Ordering::SeqCst), 1);
        assert_eq!(seen.shell_requests.load(Ordering::SeqCst), 1);
        drop(session);
    }

    /// A caller that refuses the fallback has no way to connect by
    /// itself: without a brokered descriptor it gets an error, and no
    /// socket is opened (the port below has no listener to notice one).
    #[tokio::test]
    async fn attack_connect_without_brokered_descriptor_is_rejected() {
        let credential = SshCredential::Password(SecretString::from("pw".to_string()));
        let result = connect_authenticated(AuthenticatedConnect {
            session_id: "no-fd",
            host: "192.0.2.1",
            port: 22,
            username: "tester",
            credential: &credential,
            expected_host_key: Some("ssh-ed25519 AAAA".to_string()),
            preconnected_fd: None,
            direct_fallback: DirectFallback::Refused,
        })
        .await;
        match result {
            Err(SessionError::ConnectionFailed(msg)) => {
                assert_eq!(msg, "no brokered connection was provided");
            }
            Err(other) => panic!("expected ConnectionFailed, got {other:?}"),
            Ok(_) => panic!("a refused fallback must not connect"),
        }
    }

    /// Source pin: the fallback is a closed choice, and the only local
    /// `client::connect` sits behind `DirectFallback::Allowed`.
    #[test]
    fn direct_connect_is_reachable_only_through_the_allowed_fallback() {
        let src = include_str!("session.rs");
        let body = src
            .split("pub async fn connect_authenticated(")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("connect_authenticated body");
        let guard = body
            .find("params.direct_fallback == DirectFallback::Allowed")
            .expect("fallback guard");
        let direct = body
            .find("client::connect(ssh_config, addr, handler)")
            .expect("direct connect");
        assert!(guard < direct, "the direct connect must follow its guard");
        assert_eq!(body.matches("client::connect(").count(), 1);
    }
}
