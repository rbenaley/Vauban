//! The two handshakes of a MySQL or MariaDB connection.
//!
//! In this protocol the server speaks first. The proxy is a client of
//! the engine and a server to the client of the tunnel, and the two
//! handshakes are interleaved:
//!
//! 1. the greeting of the engine is read: its version, its nonce, what
//!    it can do;
//!    An engine that does not offer TLS on a route that requires it
//!    ends the connection here;
//! 2. the client is greeted, with the version of the engine and the
//!    capabilities both the engine and this proxy serve, and a
//!    connection identifier of the proxy;
//! 3. the client answers. It is authenticated by its tunnel: its user
//!    must be the role of the asset and its password must be empty.
//!    It may not ask for TLS, which is not offered;
//! 4. on a route under TLS the engine is asked to switch, with the
//!    capabilities the connection will have, and the stream is
//!    upgraded with the verifier of the asset. Nothing of the account
//!    was sent before;
//! 5. the proxy signs in to the engine with the password of the role,
//!    decrypted now, by the method the engine asks for;
//! 6. the client is told it is in.
//!
//! The capabilities are the contract of everything that follows: a
//! result reads differently under different sets. The proxy offers a
//! fixed, small set, never more than the engine has, and uses towards
//! the engine exactly what the client accepted. Compression, local
//! files, connection attributes, session tracking, query attributes
//! and the MariaDB extensions are not offered.

use secrecy::ExposeSecret;

use super::auth;
use super::wire::{self, Reader, WireError};
use crate::route::{BoxedStream, Upstream};
use crate::tls::TlsError;
use crate::vault::VaultError;

/// Capability flags of the protocol.
pub mod caps {
    pub const LONG_PASSWORD: u32 = 1;
    pub const FOUND_ROWS: u32 = 1 << 1;
    pub const LONG_FLAG: u32 = 1 << 2;
    pub const CONNECT_WITH_DB: u32 = 1 << 3;
    pub const NO_SCHEMA: u32 = 1 << 4;
    pub const COMPRESS: u32 = 1 << 5;
    pub const LOCAL_FILES: u32 = 1 << 7;
    pub const IGNORE_SPACE: u32 = 1 << 8;
    pub const PROTOCOL_41: u32 = 1 << 9;
    pub const INTERACTIVE: u32 = 1 << 10;
    pub const SSL: u32 = 1 << 11;
    pub const TRANSACTIONS: u32 = 1 << 13;
    pub const SECURE_CONNECTION: u32 = 1 << 15;
    pub const MULTI_STATEMENTS: u32 = 1 << 16;
    pub const MULTI_RESULTS: u32 = 1 << 17;
    pub const PS_MULTI_RESULTS: u32 = 1 << 18;
    pub const PLUGIN_AUTH: u32 = 1 << 19;
    pub const CONNECT_ATTRS: u32 = 1 << 20;
    pub const PLUGIN_AUTH_LENENC_CLIENT_DATA: u32 = 1 << 21;
    pub const SESSION_TRACK: u32 = 1 << 23;
    pub const DEPRECATE_EOF: u32 = 1 << 24;

    /// What every connection through the proxy has: the 4.1 protocol
    /// and plugin authentication. An engine or a client without them
    /// is not served.
    pub const REQUIRED: u32 = PROTOCOL_41 | SECURE_CONNECTION | PLUGIN_AUTH;

    /// What a client may have, when the engine has it too.
    /// `LONG_PASSWORD` is always set: without it a MariaDB client
    /// would read extension flags the proxy does not offer.
    pub const OFFERED: u32 = REQUIRED
        | LONG_PASSWORD
        | FOUND_ROWS
        | LONG_FLAG
        | CONNECT_WITH_DB
        | NO_SCHEMA
        | IGNORE_SPACE
        | INTERACTIVE
        | TRANSACTIONS
        | MULTI_STATEMENTS
        | MULTI_RESULTS
        | PS_MULTI_RESULTS
        | PLUGIN_AUTH_LENENC_CLIENT_DATA;
}

/// Status flags of an OK or EOF packet.
pub mod status {
    pub const IN_TRANS: u16 = 0x0001;
    pub const AUTOCOMMIT: u16 = 0x0002;
    pub const MORE_RESULTS_EXISTS: u16 = 0x0008;
    pub const CURSOR_EXISTS: u16 = 0x0040;
}

/// Largest packet either side announces: one full packet.
const MAX_PACKET: u32 = 0x00FF_FFFF;

/// Why a handshake did not complete. A closed set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HandshakeError {
    #[error("the engine does not offer TLS")]
    TlsRefused,
    #[error("tls: {0}")]
    Tls(#[from] TlsError),
    #[error("credential: {0}")]
    Vault(#[from] VaultError),
    #[error("the engine asks for a password and the asset has none")]
    NoPassword,
    #[error("the engine asks for an authentication this proxy does not do")]
    AuthenticationMethod,
    #[error("the engine refused the connection")]
    Refused(Option<(u16, Option<[u8; 5]>)>),
    #[error("the engine lacks a capability every connection needs")]
    EngineCapabilities,
    #[error("the engine did not speak the protocol")]
    Protocol,
    #[error("the engine closed the connection")]
    Closed,
}

impl HandshakeError {
    /// Stable code, for the journal and the logs.
    pub const fn code(self) -> &'static str {
        match self {
            HandshakeError::TlsRefused => "my_engine_tls_refused",
            HandshakeError::Tls(e) => e.code(),
            HandshakeError::Vault(e) => e.code(),
            HandshakeError::NoPassword => "my_engine_no_password",
            HandshakeError::AuthenticationMethod => "my_engine_auth_method",
            HandshakeError::Refused(_) => "my_engine_refused",
            HandshakeError::EngineCapabilities => "my_engine_capabilities",
            HandshakeError::Protocol => "my_engine_protocol",
            HandshakeError::Closed => "my_engine_closed",
        }
    }

    /// How the connection ends: the failure is the route's (who the
    /// engine is), or the engine's answer.
    pub const fn end(self) -> shared::messages::DbSessionEnd {
        use shared::messages::DbSessionEnd;
        match self {
            HandshakeError::Tls(e) => e.end(),
            HandshakeError::TlsRefused => DbSessionEnd::RouteRefused,
            _ => DbSessionEnd::EngineRefused,
        }
    }
}

impl From<WireError> for HandshakeError {
    fn from(e: WireError) -> Self {
        match e {
            WireError::Closed | WireError::Io(_) => HandshakeError::Closed,
            WireError::TooLarge | WireError::Malformed => HandshakeError::Protocol,
        }
    }
}

/// The greeting of an engine (`HandshakeV10`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Greeting {
    pub server_version: String,
    pub connection_id: u32,
    /// The nonce of the authentication, without its terminator.
    pub nonce: Vec<u8>,
    pub capabilities: u32,
    pub charset: u8,
    pub status: u16,
    pub plugin: String,
}

/// Read the greeting of an engine. An error packet in its place is a
/// refusal (too many connections, a blocked host).
pub fn parse_greeting(payload: &[u8]) -> Result<Greeting, HandshakeError> {
    if let Some(codes) = wire::err_codes(payload) {
        return Err(HandshakeError::Refused(Some(codes)));
    }
    let mut r = Reader::new(payload);
    if r.u8()? != 10 {
        return Err(HandshakeError::Protocol);
    }
    let server_version = String::from_utf8_lossy(r.cstring()?).to_string();
    let connection_id = r.u32()?;
    let mut nonce = r.bytes(8)?.to_vec();
    r.u8()?;
    let lower = u32::from(r.u16()?);
    let charset = r.u8()?;
    let status = r.u16()?;
    let capabilities = lower | u32::from(r.u16()?) << 16;
    let auth_len = usize::from(r.u8()?);
    r.bytes(10)?;
    if capabilities & caps::SECURE_CONNECTION != 0 {
        let part2 = r.bytes(auth_len.saturating_sub(8).max(13))?;
        nonce.extend_from_slice(part2);
        // The second part ends with a terminator.
        while nonce.last() == Some(&0) {
            nonce.pop();
        }
    }
    let plugin = if capabilities & caps::PLUGIN_AUTH != 0 {
        // Some servers omit the terminator of the last field.
        match r.cstring() {
            Ok(name) => String::from_utf8_lossy(name).to_string(),
            Err(_) => String::from_utf8_lossy(r.remaining()).to_string(),
        }
    } else {
        String::new()
    };
    if server_version.len() > 128 || plugin.len() > 64 || nonce.len() > 64 {
        return Err(HandshakeError::Protocol);
    }
    Ok(Greeting {
        server_version,
        connection_id,
        nonce,
        capabilities,
        charset,
        status,
        plugin,
    })
}

/// The greeting the proxy sends a client: the version, the character
/// set and the status of the engine; the capabilities both serve; an
/// identifier and a nonce of the proxy. TLS is never offered.
pub fn client_greeting(engine: &Greeting, connection_id: u32, nonce: &[u8; 20]) -> Vec<u8> {
    let offered = offered(engine);
    let mut out = vec![10];
    out.extend_from_slice(engine.server_version.as_bytes());
    out.push(0);
    out.extend_from_slice(&connection_id.to_le_bytes());
    out.extend_from_slice(&nonce[..8]);
    out.push(0);
    out.extend_from_slice(&(offered as u16).to_le_bytes());
    out.push(engine.charset);
    out.extend_from_slice(&engine.status.to_le_bytes());
    out.extend_from_slice(&((offered >> 16) as u16).to_le_bytes());
    out.push(21);
    out.extend_from_slice(&[0u8; 10]);
    out.extend_from_slice(&nonce[8..]);
    out.push(0);
    out.extend_from_slice(auth::NATIVE.as_bytes());
    out.push(0);
    out
}

/// What a client of this engine is offered.
pub fn offered(engine: &Greeting) -> u32 {
    (engine.capabilities & caps::OFFERED) | caps::LONG_PASSWORD
}

/// What a client answered (`HandshakeResponse41`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientResponse {
    pub capabilities: u32,
    pub charset: u8,
    pub user: String,
    /// True when the client sent no authentication data: an empty
    /// password.
    pub empty_password: bool,
    pub database: Option<String>,
}

/// Why a client is refused before anything is asked of the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("not a MySQL 4.1 client")]
    Protocol,
    #[error("the client asked for TLS")]
    TlsAsked,
    #[error("another user than the role of the asset")]
    Role,
    #[error("a password was sent")]
    Password,
    #[error("another database than the database of the asset")]
    Database,
}

impl Refusal {
    /// Stable code, for the logs.
    pub const fn code(self) -> &'static str {
        match self {
            Refusal::Protocol => "my_protocol",
            Refusal::TlsAsked => "my_tls_asked",
            Refusal::Role => "my_role_refused",
            Refusal::Password => "my_password_sent",
            Refusal::Database => "my_database_refused",
        }
    }

    /// The error sent to the client: the proxy's own words.
    pub fn packet(self) -> Vec<u8> {
        match self {
            Refusal::Protocol => wire::err_packet(
                1043,
                "08S01",
                "Vauban: this tunnel serves the MySQL protocol 4.1 with plugin authentication",
            ),
            Refusal::TlsAsked => wire::err_packet(
                1043,
                "08S01",
                "Vauban: disable SSL in the client; the SSH tunnel already protects this connection",
            ),
            Refusal::Role => wire::err_packet(
                1045,
                "28000",
                "Vauban: this tunnel connects with the role of the asset only; use the user shown with the mandate",
            ),
            Refusal::Password => wire::err_packet(
                1045,
                "28000",
                "Vauban: leave the SQL password empty; the tunnel is the authentication",
            ),
            Refusal::Database => wire::err_packet(
                1044,
                "42000",
                "Vauban: this tunnel connects to the database of the asset only",
            ),
        }
    }
}

/// Read the answer of a client to the greeting.
pub fn parse_client_response(payload: &[u8], offered: u32) -> Result<ClientResponse, Refusal> {
    let mut r = Reader::new(payload);
    let asked = r.u32().map_err(|_| Refusal::Protocol)?;
    if asked & caps::PROTOCOL_41 == 0 {
        return Err(Refusal::Protocol);
    }
    // An `SSLRequest` is this packet cut after its fixed part.
    if asked & caps::SSL != 0 {
        return Err(Refusal::TlsAsked);
    }
    if asked & caps::REQUIRED != caps::REQUIRED {
        return Err(Refusal::Protocol);
    }
    r.u32().map_err(|_| Refusal::Protocol)?;
    let charset = r.u8().map_err(|_| Refusal::Protocol)?;
    r.bytes(23).map_err(|_| Refusal::Protocol)?;
    let user = r.cstring().map_err(|_| Refusal::Protocol)?;
    let auth = if asked & caps::PLUGIN_AUTH_LENENC_CLIENT_DATA != 0 {
        r.lenenc_bytes().map_err(|_| Refusal::Protocol)?
    } else {
        let len = usize::from(r.u8().map_err(|_| Refusal::Protocol)?);
        r.bytes(len).map_err(|_| Refusal::Protocol)?
    };
    let database = if asked & caps::CONNECT_WITH_DB != 0 {
        let name = r.cstring().map_err(|_| Refusal::Protocol)?;
        (!name.is_empty()).then(|| String::from_utf8_lossy(name).to_string())
    } else {
        None
    };
    // What follows (the plugin the client prefers, attributes it was
    // not offered) is not read: nothing of it is used.
    Ok(ClientResponse {
        // Only what was offered is in force, whatever was asked.
        capabilities: asked & offered,
        charset,
        user: String::from_utf8_lossy(user).to_string(),
        empty_password: auth.is_empty(),
        database,
    })
}

/// Decide what an answer gets. `role` is the role of the asset;
/// `asset_database` the database the asset names, if any. Returns the
/// database to open.
pub fn accept(
    response: &ClientResponse,
    role: &str,
    asset_database: Option<&str>,
) -> Result<Option<String>, Refusal> {
    if response.user != role {
        return Err(Refusal::Role);
    }
    if !response.empty_password {
        return Err(Refusal::Password);
    }
    match (asset_database, response.database.as_deref()) {
        (Some(asset), None) => Ok(Some(asset.to_string())),
        (Some(asset), Some(asked)) if asked == asset => Ok(Some(asset.to_string())),
        (Some(_), Some(_)) => Err(Refusal::Database),
        (None, asked) => Ok(asked.map(str::to_string)),
    }
}

/// An engine connection whose greeting was read. Nothing was sent
/// yet: the stream is as the route opened it.
pub struct Greeted {
    upstream: Upstream,
    pub greeting: Greeting,
}

/// Step 1: the greeting of the engine.
pub async fn greet_engine(mut upstream: Upstream) -> Result<Greeted, HandshakeError> {
    let (seq, payload) = wire::read_packet(upstream.stream_mut()).await?;
    if seq != 0 {
        return Err(HandshakeError::Protocol);
    }
    let greeting = parse_greeting(&payload)?;
    if greeting.capabilities & caps::REQUIRED != caps::REQUIRED {
        return Err(HandshakeError::EngineCapabilities);
    }
    // A route under TLS and an engine that does not offer it: known
    // now, before the client is greeted.
    if upstream.requires_tls() && greeting.capabilities & caps::SSL == 0 {
        return Err(HandshakeError::TlsRefused);
    }
    Ok(Greeted { upstream, greeting })
}

/// An engine connection that is ready for commands.
pub struct Established {
    pub stream: BoxedStream,
    /// Status flags of the OK that ended the handshake.
    pub status: u16,
}

impl Greeted {
    /// Steps 4 and 5: TLS when the route requires it, then the sign-in
    /// to the engine, with the capabilities the client accepted and
    /// the database it gets.
    pub async fn sign_in(
        self,
        client_capabilities: u32,
        charset: u8,
        database: Option<&str>,
    ) -> Result<Established, HandshakeError> {
        let Greeted {
            mut upstream,
            greeting,
        } = self;
        let tls = upstream.requires_tls();

        let mut capabilities = (client_capabilities & greeting.capabilities & caps::OFFERED)
            | caps::REQUIRED
            | caps::LONG_PASSWORD
            | caps::PLUGIN_AUTH_LENENC_CLIENT_DATA;
        if greeting.capabilities & caps::PLUGIN_AUTH_LENENC_CLIENT_DATA == 0 {
            capabilities &= !caps::PLUGIN_AUTH_LENENC_CLIENT_DATA;
        }
        if tls {
            capabilities |= caps::SSL;
        }
        if database.is_some() {
            capabilities |= caps::CONNECT_WITH_DB;
        } else {
            capabilities &= !caps::CONNECT_WITH_DB;
        }

        // Step 2: TLS, when the route requires it. The request is the
        // fixed part of the answer that follows, with the very same
        // capabilities, and nothing of the account. An engine reads
        // what follows by the capabilities of this request.
        let (mut stream, session, mut seq) = if tls {
            if greeting.capabilities & caps::SSL == 0 {
                return Err(HandshakeError::TlsRefused);
            }
            let mut request = Vec::with_capacity(32);
            request.extend_from_slice(&capabilities.to_le_bytes());
            request.extend_from_slice(&MAX_PACKET.to_le_bytes());
            request.push(charset);
            request.extend_from_slice(&[0u8; 23]);
            wire::write_packet(upstream.stream_mut(), 1, &request).await?;
            let (stream, session) = upstream.into_tls().await?;
            (stream, session, 2u8)
        } else {
            let (stream, session) = upstream
                .into_plain()
                .map_err(|_| HandshakeError::Protocol)?;
            (stream, session, 1u8)
        };
        let role = session.resolution().sql_role.clone();
        // The password, decrypted once, when an answer needs it.
        let mut password: Option<secrecy::SecretString> = None;
        let mut loaded = false;

        // The answer to the plugin the engine named in its greeting.
        let mut plugin = greeting.plugin.clone();
        let mut nonce = greeting.nonce.clone();
        let first = match plugin.as_str() {
            auth::NATIVE | auth::CACHING_SHA2 => {
                if !loaded {
                    password = session.password().await?;
                    loaded = true;
                }
                scramble(&plugin, password.as_ref(), &nonce)
            }
            // Another method: an empty answer, and the engine says
            // which one it wants.
            _ => Vec::new(),
        };
        let mut response = Vec::new();
        response.extend_from_slice(&capabilities.to_le_bytes());
        response.extend_from_slice(&MAX_PACKET.to_le_bytes());
        response.push(charset);
        response.extend_from_slice(&[0u8; 23]);
        response.extend_from_slice(role.as_bytes());
        response.push(0);
        if capabilities & caps::PLUGIN_AUTH_LENENC_CLIENT_DATA != 0 {
            wire::put_lenenc(&mut response, first.len() as u64);
        } else {
            response.push(u8::try_from(first.len()).map_err(|_| HandshakeError::Protocol)?);
        }
        response.extend_from_slice(&first);
        if let Some(database) = database {
            response.extend_from_slice(database.as_bytes());
            response.push(0);
        }
        response.extend_from_slice(plugin.as_bytes());
        response.push(0);
        wire::write_packet(&mut stream, seq, &response).await?;

        loop {
            let (got, payload) = wire::read_packet(&mut stream).await?;
            seq = got.wrapping_add(1);
            match payload.first().copied() {
                Some(0x00) => {
                    let mut r = Reader::new(&payload[1..]);
                    r.lenenc()?;
                    r.lenenc()?;
                    return Ok(Established {
                        stream,
                        status: r.u16()?,
                    });
                }
                Some(0xFF) => return Err(HandshakeError::Refused(wire::err_codes(&payload))),
                // The engine wants another method, with another nonce.
                Some(0xFE) => {
                    let mut r = Reader::new(&payload[1..]);
                    plugin = String::from_utf8_lossy(r.cstring()?).to_string();
                    nonce = r.remaining().to_vec();
                    while nonce.last() == Some(&0) {
                        nonce.pop();
                    }
                    if !matches!(plugin.as_str(), auth::NATIVE | auth::CACHING_SHA2) {
                        return Err(HandshakeError::AuthenticationMethod);
                    }
                    if !loaded {
                        password = session.password().await?;
                        loaded = true;
                    }
                    let answer = scramble(&plugin, password.as_ref(), &nonce);
                    wire::write_packet(&mut stream, seq, &answer).await?;
                }
                // More of the exchange of `caching_sha2_password`.
                Some(0x01) if plugin == auth::CACHING_SHA2 => match payload.get(1).copied() {
                    // The engine knew the account: its OK follows.
                    Some(0x03) => {}
                    // It asks for the password itself.
                    Some(0x04) => {
                        let Some(password) = password.as_ref() else {
                            return Err(HandshakeError::NoPassword);
                        };
                        if tls {
                            // Under verified TLS: the password, with
                            // its terminator.
                            let mut clear = password.expose_secret().as_bytes().to_vec();
                            clear.push(0);
                            let sent = wire::write_packet(&mut stream, seq, &clear).await;
                            clear.iter_mut().for_each(|b| *b = 0);
                            sent?;
                        } else {
                            // Not under TLS: never in clear. The key
                            // of the engine is asked for, and the
                            // password goes encrypted with it.
                            wire::write_packet(&mut stream, seq, &[0x02]).await?;
                            let (got, key) = wire::read_packet(&mut stream).await?;
                            seq = got.wrapping_add(1);
                            let [0x01, pem @ ..] = key.as_slice() else {
                                return Err(HandshakeError::Protocol);
                            };
                            let sealed = auth::rsa_encrypted_password(
                                password.expose_secret().as_bytes(),
                                &nonce,
                                pem,
                            )
                            .ok_or(HandshakeError::AuthenticationMethod)?;
                            wire::write_packet(&mut stream, seq, &sealed).await?;
                        }
                    }
                    _ => return Err(HandshakeError::Protocol),
                },
                _ => return Err(HandshakeError::Protocol),
            }
        }
    }
}

/// The answer of a plugin to a nonce. Without a password the answer
/// is empty, as for an account that has none.
fn scramble(plugin: &str, password: Option<&secrecy::SecretString>, nonce: &[u8]) -> Vec<u8> {
    let Some(password) = password else {
        return Vec::new();
    };
    match plugin {
        auth::NATIVE => auth::native_scramble(password.expose_secret().as_bytes(), nonce),
        _ => auth::sha2_scramble(password.expose_secret().as_bytes(), nonce),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) mod tests {
    use super::*;

    /// A greeting as MySQL 8.4 sends it.
    pub(crate) fn engine_greeting(capabilities: u32, plugin: &str) -> Vec<u8> {
        let mut out = vec![10];
        out.extend_from_slice(b"8.4.13\0");
        out.extend_from_slice(&4242u32.to_le_bytes());
        out.extend_from_slice(b"abcdefgh");
        out.push(0);
        out.extend_from_slice(&(capabilities as u16).to_le_bytes());
        out.push(255);
        out.extend_from_slice(&status::AUTOCOMMIT.to_le_bytes());
        out.extend_from_slice(&((capabilities >> 16) as u16).to_le_bytes());
        out.push(21);
        out.extend_from_slice(&[0u8; 10]);
        out.extend_from_slice(b"ijklmnopqrst\0");
        out.extend_from_slice(plugin.as_bytes());
        out.push(0);
        out
    }

    const ENGINE_CAPS: u32 = !(1 << 22);

    #[test]
    fn a_greeting_is_read_with_its_nonce_whole() {
        let greeting =
            parse_greeting(&engine_greeting(ENGINE_CAPS, "caching_sha2_password")).unwrap();
        assert_eq!(greeting.server_version, "8.4.13");
        assert_eq!(greeting.connection_id, 4242);
        assert_eq!(greeting.nonce, b"abcdefghijklmnopqrst");
        assert_eq!(greeting.capabilities, ENGINE_CAPS);
        assert_eq!(greeting.charset, 255);
        assert_eq!(greeting.status, status::AUTOCOMMIT);
        assert_eq!(greeting.plugin, "caching_sha2_password");
    }

    #[test]
    fn attack_what_is_not_a_greeting_is_refused() {
        // An error in its place.
        let err = wire::err_packet(1040, "08004", "Too many connections");
        assert_eq!(
            parse_greeting(&err),
            Err(HandshakeError::Refused(Some((1040, Some(*b"08004")))))
        );
        // Protocol 9, truncated at every length, and nothing.
        let mut old = engine_greeting(ENGINE_CAPS, "x");
        old[0] = 9;
        assert_eq!(parse_greeting(&old), Err(HandshakeError::Protocol));
        let whole = engine_greeting(ENGINE_CAPS, "caching_sha2_password");
        for cut in 0..(whole.len() - 22) {
            assert!(parse_greeting(&whole[..cut]).is_err(), "{cut}");
        }
        // A version longer than any server writes.
        let mut long = vec![10];
        long.extend(std::iter::repeat_n(b'9', 300));
        long.extend_from_slice(&whole[7..]);
        assert_eq!(parse_greeting(&long), Err(HandshakeError::Protocol));
    }

    /// What the client is offered: never TLS, compression, local
    /// files, attributes, session tracking or the new end of results,
    /// whatever the engine has; never more than the engine has.
    #[test]
    fn the_client_is_offered_a_fixed_set_and_never_more_than_the_engine() {
        let engine =
            parse_greeting(&engine_greeting(ENGINE_CAPS, "caching_sha2_password")).unwrap();
        let offered_all = offered(&engine);
        for never in [
            caps::SSL,
            caps::COMPRESS,
            caps::LOCAL_FILES,
            caps::CONNECT_ATTRS,
            caps::SESSION_TRACK,
            caps::DEPRECATE_EOF,
        ] {
            assert_eq!(offered_all & never, 0, "{never:#x}");
        }
        assert_eq!(offered_all & caps::REQUIRED, caps::REQUIRED);
        assert_ne!(offered_all & caps::LONG_PASSWORD, 0);

        let small = caps::REQUIRED | caps::TRANSACTIONS;
        let engine = parse_greeting(&engine_greeting(small, "mysql_native_password")).unwrap();
        assert_eq!(offered(&engine), small | caps::LONG_PASSWORD);

        // The greeting sent to the client is itself a greeting, with
        // the identifier and the nonce of the proxy.
        let sent = client_greeting(&engine, 0x8000_0007, b"0123456789abcdefghij");
        let read = parse_greeting(&sent).unwrap();
        assert_eq!(read.server_version, "8.4.13");
        assert_eq!(read.connection_id, 0x8000_0007);
        assert_eq!(read.nonce, b"0123456789abcdefghij");
        assert_eq!(read.capabilities, small | caps::LONG_PASSWORD);
        assert_eq!(read.plugin, "mysql_native_password");
    }

    fn response(capabilities: u32, user: &str, auth: &[u8], database: Option<&str>) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&capabilities.to_le_bytes());
        out.extend_from_slice(&MAX_PACKET.to_le_bytes());
        out.push(45);
        out.extend_from_slice(&[0u8; 23]);
        out.extend_from_slice(user.as_bytes());
        out.push(0);
        out.push(auth.len() as u8);
        out.extend_from_slice(auth);
        if let Some(database) = database {
            out.extend_from_slice(database.as_bytes());
            out.push(0);
        }
        out.extend_from_slice(b"caching_sha2_password\0");
        out
    }

    #[test]
    fn a_client_answer_is_read_and_only_what_was_offered_is_in_force() {
        let offered = caps::OFFERED;
        let asked =
            caps::REQUIRED | caps::CONNECT_WITH_DB | caps::LOCAL_FILES | caps::DEPRECATE_EOF;
        let got =
            parse_client_response(&response(asked, "app", b"", Some("appdb")), offered).unwrap();
        assert_eq!(got.user, "app");
        assert!(got.empty_password);
        assert_eq!(got.database.as_deref(), Some("appdb"));
        assert_eq!(got.charset, 45);
        assert_eq!(got.capabilities & caps::LOCAL_FILES, 0);
        assert_eq!(got.capabilities & caps::DEPRECATE_EOF, 0);
        assert_ne!(got.capabilities & caps::CONNECT_WITH_DB, 0);
        // Length-encoded authentication data.
        let mut lenenc = response(
            asked | caps::PLUGIN_AUTH_LENENC_CLIENT_DATA,
            "app",
            b"",
            None,
        );
        lenenc.truncate(lenenc.len());
        assert!(parse_client_response(&lenenc, offered).is_ok());
    }

    #[test]
    fn attack_client_answers_that_are_refused() {
        let offered = caps::OFFERED;
        // TLS asked: the short packet of an SSLRequest.
        let mut ssl = Vec::new();
        ssl.extend_from_slice(&(caps::REQUIRED | caps::SSL).to_le_bytes());
        ssl.extend_from_slice(&[0u8; 28]);
        assert_eq!(parse_client_response(&ssl, offered), Err(Refusal::TlsAsked));
        // Before 4.1, without plugin authentication, truncated.
        assert_eq!(
            parse_client_response(
                &response(caps::SECURE_CONNECTION, "app", b"", None),
                offered
            ),
            Err(Refusal::Protocol)
        );
        assert_eq!(
            parse_client_response(&response(caps::PROTOCOL_41, "app", b"", None), offered),
            Err(Refusal::Protocol)
        );
        let whole = response(caps::REQUIRED, "app", b"", None);
        for cut in 0..34 {
            assert_eq!(
                parse_client_response(&whole[..cut], offered),
                Err(Refusal::Protocol),
                "{cut}"
            );
        }
    }

    #[test]
    fn the_role_of_the_asset_an_empty_password_and_its_database() {
        let answer = |user: &str, auth: &[u8], db: Option<&str>| {
            let caps = caps::REQUIRED
                | if db.is_some() {
                    caps::CONNECT_WITH_DB
                } else {
                    0
                };
            parse_client_response(&response(caps, user, auth, db), caps::OFFERED).unwrap()
        };
        assert_eq!(accept(&answer("app", b"", None), "app", None), Ok(None));
        assert_eq!(
            accept(&answer("app", b"", None), "app", Some("appdb")),
            Ok(Some("appdb".to_string()))
        );
        assert_eq!(
            accept(&answer("app", b"", Some("reports")), "app", None),
            Ok(Some("reports".to_string()))
        );
        for other in ["root", "APP", "app ", ""] {
            assert_eq!(
                accept(&answer(other, b"", None), "app", None),
                Err(Refusal::Role),
                "{other:?}"
            );
        }
        // A password, whatever it is: the tunnel is the authentication.
        assert_eq!(
            accept(&answer("app", b"01234567890123456789", None), "app", None),
            Err(Refusal::Password)
        );
        assert_eq!(
            accept(&answer("app", b"", Some("mysql")), "app", Some("appdb")),
            Err(Refusal::Database)
        );
        for refusal in [
            Refusal::Protocol,
            Refusal::TlsAsked,
            Refusal::Role,
            Refusal::Password,
            Refusal::Database,
        ] {
            let packet = refusal.packet();
            assert_eq!(packet[0], 0xFF);
            assert!(String::from_utf8_lossy(&packet).contains("Vauban:"));
            assert!(refusal.code().starts_with("my_"));
        }
    }
}
