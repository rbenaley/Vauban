//! Signed session token.
//!
//! Layout:
//!
//! - This file holds the token ([`SessionToken`]), its two keys
//!   ([`TokenIssuerKey`], [`TokenVerifyingKey`]), the verifier roles
//!   ([`Verifier`]) and the constants every consumer shares.
//! - [`replay_cache`] holds the bounded `(session_id, nonce)` cache,
//!   used identically by `vauban-supervisor` and by every proxy.
//! - [`proxy_gate`] holds the verification a proxy runs before it
//!   opens anything (`init_from_env` and `verify_proxy`).
//!
//! What the token is for. Every irreversible effect of a session
//! opening (the TCP connection made by the supervisor, the upstream
//! handshake made by a proxy) is bound to a fresh authorization
//! signed by `vauban-access`, which has just evaluated the request.
//! [`crate::access_guard`] re-checks the live policy; this module
//! proves that the decision was taken, for this exact request.
//!
//! Who holds what (see
//! `docs/technical/Vauban_AccessGuard_Architecture_EN(1.1).md`):
//!
//! - The supervisor draws one hybrid key pair at start (Ed25519 and
//!   ML-DSA-65, [`crate::hybrid_sig`]) and keeps it in memory.
//! - `vauban-access` receives the issuer key in
//!   [`SESSION_TOKEN_ISSUER_KEY_ENV`]. It is the only child that can
//!   sign a token.
//! - Each protocol proxy receives the verifying key in
//!   [`SESSION_TOKEN_VERIFYING_KEY_ENV`]. A verifying key signs
//!   nothing: a compromised proxy cannot make a token.
//! - `vauban-web` receives neither. It carries token bytes.
//! - Each child reads its variable once and removes it.
//!
//! What a verified token proves, in its own scope:
//!
//! 1. `vauban-access` approved this exact tuple no earlier than the
//!    token's lifetime ago.
//! 2. No field was changed: both signatures cover every field, under
//!    a label of their own.
//! 3. A replayed token is seen by the verifier's [`replay_cache`],
//!    which keeps each `(session_id, nonce)` until the token expires.
//!
//! What it does not cover:
//!
//! - **Revocation inside the lifetime.** The token attests the
//!   decision at issue time. [`crate::access_guard::AccessGuard`]
//!   remains required for live revocation.
//! - **A wrong policy in `vauban-access`.** The token signs the
//!   decision as it stands.
//! - **A compromised supervisor.** It holds the issuer key to hand it
//!   to `vauban-access` at each restart, and it opens the sockets
//!   itself: it is the trust base.

use base64::Engine as _;

use crate::hybrid_sig::{
    HybridSignature, HybridSigningKey, HybridVerifyingKey, SIGNATURE_BYTES, SIGNING_SEED_BYTES,
    VERIFYING_KEY_BYTES,
};

/// Default token lifetime for SINGLE-SHOT session-opens (SSH, RDP,
/// mailer-broker, every non-IACS target). 30 s comfortably covers the
/// typical session-open latency budget (web round-trip + access policy
/// evaluation + supervisor queue latency + proxy handshake) while
/// keeping the replay window tight.
///
/// SSH / RDP open exactly ONE upstream TCP connection per session
/// (`vauban-proxy-ssh::handle_ssh_session` / `proxy-rdp::run`), so a
/// single `TcpConnectRequest` reaches the supervisor per session and
/// the 30 s window is the right tradeoff between latency budget and
/// blast radius.
pub const TOKEN_TTL_SECONDS: u64 = 30;

/// IACS-tunnel token lifetime (12 hours).
///
/// Unlike SSH/RDP, an IACS tunnel session multiplexes MULTIPLE
/// `direct-tcpip` channels over a single SSH login: every time the
/// EWS operator's local `ssh -L` accepts a new TCP connection on the
/// forwarded port, OpenSSH opens a fresh `direct-tcpip` channel and
/// `vauban-proxy-iacs` issues a new `TcpConnectRequest` to the
/// supervisor. The session-token presented in each of those requests
/// is the SAME one (no per-channel re-mint round-trip with
/// `vauban-access`), so its TTL must outlive the whole operator
/// session, not just the first channel-open.
///
/// 12 hours covers a full operator shift (8 h + handover + lunch +
/// debug spillover) without forcing the operator to re-authenticate
/// mid-session, while keeping the blast radius of a leaked token
/// bounded: the `proxy_sessions` row is independently expired by
/// `vauban-web`'s revocation watchdog and any rule revocation
/// closes the SSH login via `IacsTunnelTerminate`. The token
/// remains crypto-bound to `(user, asset, host, port,
/// target_service=ProxyIacs, session_id)` so a leak grants no pivot
/// to other assets, and the supervisor's anti-loopback /
/// anti-self-listener guards still apply on every TCP connect.
///
/// CHANGING THIS VALUE: the token is multi-use ONLY for
/// `Service::ProxyIacs` (replay cache is bypassed in the supervisor
/// for that target_service); making it longer than the proxy_session
/// expiration is unsafe (the watchdog model assumes the token cannot
/// outlive its session). Pinned at 12 h to match the auth_session
/// upper bound configured in `vauban-web`.
pub const TOKEN_TTL_SECONDS_IACS_TUNNEL: u64 = 12 * 3600;

/// Default MCP session token lifetime (1 hour) when
/// `MCP_SESSION_TTL_SECONDS` / `[mcp].session_ttl_seconds` is unset.
///
/// MCP sessions are long-lived HTTP conversations (many `tools/call`
/// round-trips over Streamable HTTP). The live appliance cap is
/// `[mcp].session_ttl_seconds`; this constant is the compiled default.
/// The supervisor replay cache is bypassed for `Service::ProxyMcp`
/// (same class as IACS): the visit may re-broker a TCP when the
/// upstream keep-alive dies. Compensating controls: crypto binding +
/// MCP anti-SSRF + session terminate watchdog.
pub const TOKEN_TTL_SECONDS_MCP: u64 = 3600;

/// Choose the right TTL for `target_service`. Centralised here so the
/// mint path, the documentation, and the supervisor-side replay
/// policy stay in lock-step (any new `Service` variant added to
/// `crate::messages::Service` falls back to `TOKEN_TTL_SECONDS`
/// automatically; that is the safe default for single-shot semantics).
pub const fn token_ttl_for(target_service: crate::messages::Service) -> u64 {
    match target_service {
        crate::messages::Service::ProxyIacs => TOKEN_TTL_SECONDS_IACS_TUNNEL,
        crate::messages::Service::ProxyMcp => TOKEN_TTL_SECONDS_MCP,
        _ => TOKEN_TTL_SECONDS,
    }
}

/// Tolerance for clock skew between the minter (vauban-access) and the
/// verifier (supervisor / proxy). All four processes share a host kernel
/// clock in the privsep model, so 2 s is generous; tightening it
/// further would risk spurious denials on heavily loaded hosts.
pub const CLOCK_SKEW_TOLERANCE_SECONDS: u64 = 2;

/// Label both signatures cover before the token bytes. A signature
/// made under another label, for another use of the key pair, is not
/// valid for a token. The version is part of the label and of the
/// signed bytes.
const SIGNATURE_DOMAIN: &[u8] = b"vauban:v2:session_token";

/// Wire-format version. Version 1 carried a keyed MAC that every
/// verifier could also produce; no code path verifies it any more.
pub const TOKEN_VERSION: u8 = 2;

/// Length of the per-token nonce.
pub const NONCE_LENGTH: usize = 16;

/// Longest identifier (session, user, asset, gateway asset), in bytes.
pub const MAX_ID_BYTES: usize = 128;
/// Longest protocol name, in bytes.
pub const MAX_PROTOCOL_BYTES: usize = 32;
/// Longest host, in bytes.
pub const MAX_HOST_BYTES: usize = 255;

/// Fixed-length part of the signed bytes: version, port, target
/// service, route revision, the two times and the nonce.
const FIXED_BODY_BYTES: usize = 1 + 2 + 1 + 4 + 8 + 8 + NONCE_LENGTH;
/// Number of length-prefixed strings in the signed bytes.
const STRING_FIELDS: usize = 6;

/// Shortest and longest token on the wire. A token outside this
/// range is refused before anything is decoded.
pub const MIN_TOKEN_BYTES: usize = FIXED_BODY_BYTES + STRING_FIELDS + SIGNATURE_BYTES;
pub const MAX_TOKEN_BYTES: usize =
    MIN_TOKEN_BYTES + 4 * MAX_ID_BYTES + MAX_PROTOCOL_BYTES + MAX_HOST_BYTES;

/// Variable that carries the issuer key (two seeds, base64) to
/// `vauban-access`, and to no other child.
pub const SESSION_TOKEN_ISSUER_KEY_ENV: &str = "VAUBAN_SESSION_TOKEN_ISSUER_KEY";

/// Variable that carries the verifying key (base64) to each proxy.
pub const SESSION_TOKEN_VERIFYING_KEY_ENV: &str = "VAUBAN_SESSION_TOKEN_VERIFYING_KEY";

/// Canonical protocol strings re-exported from
/// [`crate::access_guard`] so the call sites do not need both imports.
/// Re-export rather than redefining to guarantee a single source of
/// truth.
#[cfg(feature = "access-guard")]
pub use crate::access_guard::{
    PROTOCOL_IACS_TUNNEL, PROTOCOL_MCP, PROTOCOL_RDP, PROTOCOL_SFTP, PROTOCOL_SSH,
};

#[cfg(not(feature = "access-guard"))]
pub const PROTOCOL_SSH: &str = "ssh";
#[cfg(not(feature = "access-guard"))]
pub const PROTOCOL_RDP: &str = "rdp";
#[cfg(not(feature = "access-guard"))]
pub const PROTOCOL_IACS_TUNNEL: &str = "iacs_tunnel";
#[cfg(not(feature = "access-guard"))]
pub const PROTOCOL_MCP: &str = "mcp";
#[cfg(not(feature = "access-guard"))]
pub const PROTOCOL_SFTP: &str = "sftp";

// ============================================================================
// Keys
// ============================================================================

/// The key that signs tokens. Held by the supervisor, which draws it,
/// and by `vauban-access`, which signs. Wiped on drop.
pub struct TokenIssuerKey {
    inner: HybridSigningKey,
}

/// The key that verifies tokens. Not a secret: it signs nothing.
#[derive(Clone, PartialEq, Eq)]
pub struct TokenVerifyingKey {
    inner: HybridVerifyingKey,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TokenKeyError {
    #[error(
        "missing env var {0}: vauban-supervisor did not hand over the session-token key \
         (refusing to start)"
    )]
    MissingEnvVar(&'static str),
    #[error("invalid env var {0}: {1}")]
    InvalidEnvVar(&'static str, String),
    #[error("the operating system gave no random bytes")]
    Random,
}

/// Read `name` and remove it from the environment.
///
/// # Safety
///
/// Must be called from the main thread before any other thread is
/// spawned: `std::env::remove_var` is not thread-safe.
fn take_env(name: &'static str) -> Result<Vec<u8>, TokenKeyError> {
    let raw = std::env::var(name).map_err(|_| TokenKeyError::MissingEnvVar(name))?;
    // SAFETY: caller invariant, single-threaded at this point.
    unsafe {
        std::env::remove_var(name);
    }
    base64::engine::general_purpose::STANDARD
        .decode(raw.as_bytes())
        .map_err(|e| TokenKeyError::InvalidEnvVar(name, e.to_string()))
}

impl TokenIssuerKey {
    /// Draw a fresh key. Called by the supervisor once, at start.
    pub fn generate() -> Result<Self, TokenKeyError> {
        HybridSigningKey::generate()
            .map(|inner| Self { inner })
            .map_err(|_| TokenKeyError::Random)
    }

    /// Read [`SESSION_TOKEN_ISSUER_KEY_ENV`] and remove it. Same
    /// calling rule as [`TokenVerifyingKey::from_env`].
    pub fn from_env() -> Result<Self, TokenKeyError> {
        let decoded = zeroize::Zeroizing::new(take_env(SESSION_TOKEN_ISSUER_KEY_ENV)?);
        let seed: &[u8; SIGNING_SEED_BYTES] = decoded.as_slice().try_into().map_err(|_| {
            TokenKeyError::InvalidEnvVar(
                SESSION_TOKEN_ISSUER_KEY_ENV,
                format!(
                    "decoded key has {} bytes, expected {SIGNING_SEED_BYTES}",
                    decoded.len()
                ),
            )
        })?;
        Ok(Self {
            inner: HybridSigningKey::from_seed(seed),
        })
    }

    /// The two seeds in base64, for the environment of the one child
    /// that signs.
    ///
    /// SECURITY: never log, store or send this string. The supervisor
    /// puts it in the environment of `vauban-access` and nowhere else.
    pub fn to_base64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.inner.to_seed().as_slice())
    }

    /// The key every verifier receives.
    pub fn verifying_key(&self) -> TokenVerifyingKey {
        TokenVerifyingKey {
            inner: self.inner.verifying_key(),
        }
    }
}

impl std::fmt::Debug for TokenIssuerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TokenIssuerKey([REDACTED])")
    }
}

impl TokenVerifyingKey {
    /// Read [`SESSION_TOKEN_VERIFYING_KEY_ENV`] and remove it.
    ///
    /// Fails if the variable is missing, is not base64, or does not
    /// decode to a key: the caller refuses to start.
    ///
    /// Must be called from the main thread before any other thread is
    /// spawned, because it removes a variable from the environment.
    pub fn from_env() -> Result<Self, TokenKeyError> {
        let decoded = take_env(SESSION_TOKEN_VERIFYING_KEY_ENV)?;
        Self::from_bytes(&decoded)
            .map_err(|e| TokenKeyError::InvalidEnvVar(SESSION_TOKEN_VERIFYING_KEY_ENV, e))
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        HybridVerifyingKey::from_bytes(bytes)
            .map(|inner| Self { inner })
            .map_err(|_| {
                format!(
                    "decoded key has {} bytes or is not a key, expected {VERIFYING_KEY_BYTES}",
                    bytes.len()
                )
            })
    }

    /// The key in base64, for the environment of a verifier.
    pub fn to_base64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.inner.to_bytes())
    }
}

impl std::fmt::Debug for TokenVerifyingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TokenVerifyingKey(..)")
    }
}

// ============================================================================
// SessionToken
// ============================================================================

/// The signed session token.
///
/// Signed by `vauban-access`, carried as bytes by `vauban-web`,
/// verified by `vauban-supervisor` before it connects and by the
/// protocol proxy before
/// [`crate::access_guard::AccessGuard::authorize`].
///
/// `asset_uuid` is the asset the access decision is about. `host` and
/// `port` are the TCP endpoint the supervisor connects to. They are
/// the asset's own address unless `gateway_asset_uuid` is set: the
/// endpoint is then that SSH gateway, and the asset is reached through
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionToken {
    /// Wire-format version. Always [`TOKEN_VERSION`] for a token this
    /// code signs.
    pub version: u8,
    /// Session this token authorizes. Key of the replay cache.
    pub session_id: String,
    /// User the session is opened for.
    pub user_uuid: String,
    /// Asset the access decision is about.
    pub asset_uuid: String,
    /// SSH gateway asset that owns `host` and `port`, or empty when
    /// they are the asset's own.
    pub gateway_asset_uuid: String,
    /// Protocol (`"ssh"`, `"rdp"`, ...).
    pub protocol: String,
    /// Host the supervisor connects to.
    pub host: String,
    /// Port the supervisor connects to.
    pub port: u16,
    /// Service that receives the descriptor, as
    /// [`crate::messages::Service::as_token_discriminant`].
    pub target_service: u8,
    /// Revision of the asset's route when the token was signed, or 0
    /// for an asset that has none.
    pub route_revision: u32,
    /// Issue time, Unix seconds, clock of `vauban-access`.
    pub issued_at: u64,
    /// Expiry time, Unix seconds.
    pub expires_at: u64,
    /// Random nonce. Two tokens for the same request at the same
    /// second are not the same bytes.
    pub nonce: [u8; NONCE_LENGTH],
    /// The hybrid signature, [`SIGNATURE_BYTES`] long.
    pub signature: Vec<u8>,
}

/// How the asset is reached, when it is not by its own address.
/// [`TokenRoute::default`] is the direct case of an asset without a
/// route revision: SSH, RDP, SFTP, IACS and MCP.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TokenRoute {
    /// SSH gateway asset that owns the endpoint, or empty.
    pub gateway_asset_uuid: String,
    /// Revision of the asset's route, or 0.
    pub route_revision: u32,
}

/// Verifier role. Each verifier checks the fields it acts on.
///
/// - The supervisor acts on `(host, port, target_service,
///   session_id)`: it resolves, connects and passes the descriptor.
/// - A proxy acts on `(user_uuid, asset_uuid, protocol, session_id)`:
///   it runs the upstream handshake. [`Verifier::Proxy`] also requires
///   a token without a route: a token signed for an asset reached
///   through a gateway is not valid at a proxy that knows no route.
/// - A proxy that reaches its asset through a route states it with
///   [`Verifier::RoutedProxy`]; the gateway and the revision are then
///   checked too.
///
/// Every role checks the version, the signature and the two times.
#[derive(Debug, Clone)]
pub enum Verifier {
    Supervisor {
        host: String,
        port: u16,
        target_service: u8,
        session_id: String,
    },
    Proxy {
        user_uuid: String,
        asset_uuid: String,
        protocol: String,
        session_id: String,
    },
    RoutedProxy {
        user_uuid: String,
        asset_uuid: String,
        protocol: String,
        session_id: String,
        route: TokenRoute,
    },
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TokenError {
    #[error("malformed token bytes")]
    Malformed,
    #[error("unknown token version {0}")]
    UnknownVersion(u8),
    #[error("signature mismatch")]
    BadSignature,
    #[error("token expired")]
    Expired,
    #[error("token issued in the future beyond clock skew tolerance")]
    NotYetValid,
    #[error("expected_field mismatch: {0}")]
    FieldMismatch(&'static str),
    #[error("empty token bytes")]
    Empty,
    #[error("field too long for a token: {0}")]
    FieldTooLong(&'static str),
    #[error("token could not be signed")]
    Signing,
}

/// Owned parameter bundle for [`SessionToken::mint`] and the IPC
/// surface around it (`AccessRequest::IssueSessionToken`,
/// `vauban-access::handle_issue_session_token`,
/// `vauban-web::AccessIpcClient::issue_session_token`).
#[derive(Debug, Clone)]
pub struct SessionTokenParams {
    pub session_id: String,
    pub user_uuid: String,
    pub asset_uuid: String,
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub target_service: crate::messages::Service,
}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------
//
// One encoding, written here and nowhere else, is both what is signed
// and what travels:
//
//   version u8
//   session_id, user_uuid, asset_uuid, gateway_asset_uuid, protocol,
//   host: each one length byte, then that many bytes of UTF-8
//   port u16, target_service u8, route_revision u32,
//   issued_at u64, expires_at u64   (big-endian)
//   nonce [16]
//   signature [SIGNATURE_BYTES]     (not signed)
//
// Every length is bounded before it is used, and a token must be
// consumed to its last byte. Decoding then encoding gives the same
// bytes, so verifying the encoding of a decoded token is verifying
// the bytes that were received.

fn put_str(
    out: &mut Vec<u8>,
    value: &str,
    max: usize,
    name: &'static str,
) -> Result<(), TokenError> {
    if value.len() > max {
        return Err(TokenError::FieldTooLong(name));
    }
    let len = u8::try_from(value.len()).map_err(|_| TokenError::FieldTooLong(name))?;
    out.push(len);
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

/// Bounded reader over the signed part of a token.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], TokenError> {
        if self.rest.len() < n {
            return Err(TokenError::Malformed);
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], TokenError> {
        self.take(N)?.try_into().map_err(|_| TokenError::Malformed)
    }

    fn string(&mut self, max: usize) -> Result<String, TokenError> {
        let [len] = self.array::<1>()?;
        let len = usize::from(len);
        if len > max {
            return Err(TokenError::Malformed);
        }
        std::str::from_utf8(self.take(len)?)
            .map(str::to_owned)
            .map_err(|_| TokenError::Malformed)
    }
}

impl SessionToken {
    /// Sign a token for a request reached by the asset's own address.
    /// `now` is the issuer's wall clock, in Unix seconds.
    pub fn mint(
        key: &TokenIssuerKey,
        now: u64,
        params: SessionTokenParams,
    ) -> Result<Self, TokenError> {
        Self::mint_routed(key, now, params, None, TokenRoute::default())
    }

    /// Like [`Self::mint`], but `ttl_override` (when `Some`) replaces
    /// [`token_ttl_for`]. Used for MCP so the token cannot outlive
    /// the access rule's `max_session_duration`. Do not add a lifetime
    /// field to `AccessRequest::IssueSessionToken` (bincode wire).
    pub fn mint_with_ttl(
        key: &TokenIssuerKey,
        now: u64,
        params: SessionTokenParams,
        ttl_override: Option<u64>,
    ) -> Result<Self, TokenError> {
        Self::mint_routed(key, now, params, ttl_override, TokenRoute::default())
    }

    /// Sign a token, stating how the asset is reached.
    pub fn mint_routed(
        key: &TokenIssuerKey,
        now: u64,
        params: SessionTokenParams,
        ttl_override: Option<u64>,
        route: TokenRoute,
    ) -> Result<Self, TokenError> {
        let SessionTokenParams {
            session_id,
            user_uuid,
            asset_uuid,
            protocol,
            host,
            port,
            target_service,
        } = params;
        // SSH, RDP and SFTP keep the 30 s single-use window; IACS and
        // MCP present the same token several times. See
        // [`token_ttl_for`].
        let ttl = ttl_override.unwrap_or_else(|| token_ttl_for(target_service));
        let mut nonce = [0u8; NONCE_LENGTH];
        getrandom::fill(&mut nonce).map_err(|_| TokenError::Signing)?;
        let mut token = Self {
            version: TOKEN_VERSION,
            session_id,
            user_uuid,
            asset_uuid,
            gateway_asset_uuid: route.gateway_asset_uuid,
            protocol,
            host,
            port,
            target_service: target_service.as_token_discriminant(),
            route_revision: route.route_revision,
            issued_at: now,
            expires_at: now.saturating_add(ttl),
            nonce,
            signature: Vec::new(),
        };
        let body = token.signed_bytes()?;
        token.signature = key
            .inner
            .sign(SIGNATURE_DOMAIN, &body)
            .map_err(|_| TokenError::Signing)?
            .to_bytes();
        Ok(token)
    }

    /// The bytes both signatures cover: every field but the signature.
    fn signed_bytes(&self) -> Result<Vec<u8>, TokenError> {
        let mut out = Vec::with_capacity(MAX_TOKEN_BYTES - SIGNATURE_BYTES);
        out.push(self.version);
        put_str(&mut out, &self.session_id, MAX_ID_BYTES, "session_id")?;
        put_str(&mut out, &self.user_uuid, MAX_ID_BYTES, "user_uuid")?;
        put_str(&mut out, &self.asset_uuid, MAX_ID_BYTES, "asset_uuid")?;
        put_str(
            &mut out,
            &self.gateway_asset_uuid,
            MAX_ID_BYTES,
            "gateway_asset_uuid",
        )?;
        put_str(&mut out, &self.protocol, MAX_PROTOCOL_BYTES, "protocol")?;
        put_str(&mut out, &self.host, MAX_HOST_BYTES, "host")?;
        out.extend_from_slice(&self.port.to_be_bytes());
        out.push(self.target_service);
        out.extend_from_slice(&self.route_revision.to_be_bytes());
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out.extend_from_slice(&self.nonce);
        Ok(out)
    }

    /// Encode the token for IPC transport.
    pub fn to_bytes(&self) -> Result<Vec<u8>, TokenError> {
        if self.signature.len() != SIGNATURE_BYTES {
            return Err(TokenError::Malformed);
        }
        let mut out = self.signed_bytes()?;
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    /// Decode a token. Does NOT verify it: call
    /// [`SessionToken::verify`] afterwards.
    ///
    /// The version is read first: a version 1 token, whatever its
    /// MAC, is refused here. Then the total length is bounded, the
    /// signature is cut off the end by its fixed length, and each
    /// field is read behind its own bound. Nothing is allocated from
    /// a length found in the input beyond those bounds.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TokenError> {
        let version = *bytes.first().ok_or(TokenError::Empty)?;
        if version != TOKEN_VERSION {
            return Err(TokenError::UnknownVersion(version));
        }
        if bytes.len() < MIN_TOKEN_BYTES || bytes.len() > MAX_TOKEN_BYTES {
            return Err(TokenError::Malformed);
        }
        let (body, signature) = bytes.split_at(bytes.len() - SIGNATURE_BYTES);
        let mut r = Reader { rest: body };
        let [version] = r.array::<1>()?;
        let session_id = r.string(MAX_ID_BYTES)?;
        let user_uuid = r.string(MAX_ID_BYTES)?;
        let asset_uuid = r.string(MAX_ID_BYTES)?;
        let gateway_asset_uuid = r.string(MAX_ID_BYTES)?;
        let protocol = r.string(MAX_PROTOCOL_BYTES)?;
        let host = r.string(MAX_HOST_BYTES)?;
        let port = u16::from_be_bytes(r.array()?);
        let [target_service] = r.array::<1>()?;
        let route_revision = u32::from_be_bytes(r.array()?);
        let issued_at = u64::from_be_bytes(r.array()?);
        let expires_at = u64::from_be_bytes(r.array()?);
        let nonce = r.array::<NONCE_LENGTH>()?;
        if !r.rest.is_empty() {
            return Err(TokenError::Malformed);
        }
        Ok(Self {
            version,
            session_id,
            user_uuid,
            asset_uuid,
            gateway_asset_uuid,
            protocol,
            host,
            port,
            target_service,
            route_revision,
            issued_at,
            expires_at,
            nonce,
            signature: signature.to_vec(),
        })
    }

    /// Decode, then verify in the chosen role.
    ///
    /// Strict order: `Empty`, `UnknownVersion`, `Malformed`,
    /// `BadSignature`, `Expired`, `NotYetValid`, then
    /// `FieldMismatch`. The order is part of
    /// the contract: a caller that leaked the variant would only tell
    /// "your token is broken" from "your token is for another
    /// request", and both become the same generic denial at the call
    /// site.
    pub fn verify_bytes(
        bytes: &[u8],
        key: &TokenVerifyingKey,
        now: u64,
        verifier: &Verifier,
    ) -> Result<Self, TokenError> {
        let token = Self::from_bytes(bytes)?;
        token.verify(key, now, verifier)?;
        Ok(token)
    }

    /// Verify a decoded token against the key, the current time (Unix
    /// seconds) and the fields the verifier acts on.
    pub fn verify(
        &self,
        key: &TokenVerifyingKey,
        now: u64,
        verifier: &Verifier,
    ) -> Result<(), TokenError> {
        if self.version != TOKEN_VERSION {
            return Err(TokenError::UnknownVersion(self.version));
        }
        let body = self.signed_bytes().map_err(|_| TokenError::Malformed)?;
        let signature =
            HybridSignature::from_bytes(&self.signature).map_err(|_| TokenError::BadSignature)?;
        key.inner
            .verify(SIGNATURE_DOMAIN, &body, &signature)
            .map_err(|_| TokenError::BadSignature)?;
        if now > self.expires_at {
            return Err(TokenError::Expired);
        }
        if self.issued_at > now.saturating_add(CLOCK_SKEW_TOLERANCE_SECONDS) {
            return Err(TokenError::NotYetValid);
        }
        match verifier {
            Verifier::Supervisor {
                host,
                port,
                target_service,
                session_id,
            } => {
                if self.session_id != *session_id {
                    return Err(TokenError::FieldMismatch("session_id"));
                }
                if self.host != *host {
                    return Err(TokenError::FieldMismatch("host"));
                }
                if self.port != *port {
                    return Err(TokenError::FieldMismatch("port"));
                }
                if self.target_service != *target_service {
                    return Err(TokenError::FieldMismatch("target_service"));
                }
            }
            Verifier::Proxy {
                user_uuid,
                asset_uuid,
                protocol,
                session_id,
            } => {
                self.check_proxy(user_uuid, asset_uuid, protocol, session_id)?;
                self.check_route(&TokenRoute::default())?;
            }
            Verifier::RoutedProxy {
                user_uuid,
                asset_uuid,
                protocol,
                session_id,
                route,
            } => {
                self.check_proxy(user_uuid, asset_uuid, protocol, session_id)?;
                self.check_route(route)?;
            }
        }
        Ok(())
    }

    fn check_proxy(
        &self,
        user_uuid: &str,
        asset_uuid: &str,
        protocol: &str,
        session_id: &str,
    ) -> Result<(), TokenError> {
        if self.session_id != session_id {
            return Err(TokenError::FieldMismatch("session_id"));
        }
        if self.user_uuid != user_uuid {
            return Err(TokenError::FieldMismatch("user_uuid"));
        }
        if self.asset_uuid != asset_uuid {
            return Err(TokenError::FieldMismatch("asset_uuid"));
        }
        if self.protocol != protocol {
            return Err(TokenError::FieldMismatch("protocol"));
        }
        Ok(())
    }

    fn check_route(&self, route: &TokenRoute) -> Result<(), TokenError> {
        if self.gateway_asset_uuid != route.gateway_asset_uuid {
            return Err(TokenError::FieldMismatch("gateway_asset_uuid"));
        }
        if self.route_revision != route.route_revision {
            return Err(TokenError::FieldMismatch("route_revision"));
        }
        Ok(())
    }
}

// ============================================================================
// Submodules
// ============================================================================

pub mod proxy_gate;
pub mod replay_cache;

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hybrid_sig::ED25519_SIGNATURE_BYTES;
    use crate::messages::Service;

    const NOW: u64 = 1_700_000_000;

    fn fresh_key() -> TokenIssuerKey {
        TokenIssuerKey::generate().expect("random")
    }

    fn params(target_service: Service) -> SessionTokenParams {
        SessionTokenParams {
            session_id: "11111111-1111-1111-1111-111111111111".to_string(),
            user_uuid: "22222222-2222-2222-2222-222222222222".to_string(),
            asset_uuid: "33333333-3333-3333-3333-333333333333".to_string(),
            protocol: PROTOCOL_SSH.to_string(),
            host: "host.example.test".to_string(),
            port: 22,
            target_service,
        }
    }

    fn sample_token(key: &TokenIssuerKey, now: u64) -> SessionToken {
        SessionToken::mint(key, now, params(Service::ProxySsh)).expect("mint")
    }

    fn supervisor_view(token: &SessionToken) -> Verifier {
        Verifier::Supervisor {
            host: token.host.clone(),
            port: token.port,
            target_service: token.target_service,
            session_id: token.session_id.clone(),
        }
    }

    fn proxy_view(token: &SessionToken) -> Verifier {
        Verifier::Proxy {
            user_uuid: token.user_uuid.clone(),
            asset_uuid: token.asset_uuid.clone(),
            protocol: token.protocol.clone(),
            session_id: token.session_id.clone(),
        }
    }

    fn routed_view(token: &SessionToken, route: TokenRoute) -> Verifier {
        Verifier::RoutedProxy {
            user_uuid: token.user_uuid.clone(),
            asset_uuid: token.asset_uuid.clone(),
            protocol: token.protocol.clone(),
            session_id: token.session_id.clone(),
            route,
        }
    }

    // ── happy paths ───────────────────────────────────────────────

    #[test]
    fn test_mint_then_verify_supervisor_role() {
        let key = fresh_key();
        let token = sample_token(&key, NOW);
        token
            .verify(&key.verifying_key(), NOW, &supervisor_view(&token))
            .expect("fresh token verifies in the supervisor role");
    }

    #[test]
    fn test_mint_then_verify_proxy_role() {
        let key = fresh_key();
        let token = sample_token(&key, NOW);
        token
            .verify(&key.verifying_key(), NOW, &proxy_view(&token))
            .expect("fresh token verifies in the proxy role");
    }

    #[test]
    fn test_roundtrip_bytes() {
        let key = fresh_key();
        let token = sample_token(&key, NOW);
        let bytes = token.to_bytes().expect("encode");
        let decoded = SessionToken::from_bytes(&bytes).expect("decode");
        assert_eq!(token, decoded);
        // Decoding then encoding gives the bytes that were received.
        assert_eq!(decoded.to_bytes().expect("encode"), bytes);
    }

    #[test]
    fn test_verify_bytes_round_trip() {
        let key = fresh_key();
        let token = sample_token(&key, NOW);
        let bytes = token.to_bytes().expect("encode");
        let back =
            SessionToken::verify_bytes(&bytes, &key.verifying_key(), NOW, &supervisor_view(&token))
                .expect("verify");
        assert_eq!(back, token);
    }

    #[test]
    fn token_size_is_within_the_documented_bounds() {
        let key = fresh_key();
        let bytes = sample_token(&key, NOW).to_bytes().expect("encode");
        assert!(bytes.len() >= MIN_TOKEN_BYTES && bytes.len() <= MAX_TOKEN_BYTES);
        assert_eq!(MIN_TOKEN_BYTES, 46 + SIGNATURE_BYTES);
        assert_eq!(MAX_TOKEN_BYTES, MIN_TOKEN_BYTES + 4 * 128 + 32 + 255);
        // Far below the IPC message limit, whatever the fields.
        const { assert!(MAX_TOKEN_BYTES < 8 * 1024) };
    }

    // ── tampering: each field changed after signing ───────────────

    macro_rules! tamper_test {
        ($name:ident, |$tok:ident| $mutate:block) => {
            #[test]
            fn $name() {
                let key = fresh_key();
                let mut $tok = sample_token(&key, NOW);
                $mutate
                // The verifier expects what the tampered token says,
                // so only the signature can refuse it.
                let result = $tok.verify(&key.verifying_key(), NOW, &supervisor_view(&$tok));
                assert_eq!(result, Err(TokenError::BadSignature));
                let result = $tok.verify(&key.verifying_key(), NOW, &proxy_view(&$tok));
                assert_eq!(result, Err(TokenError::BadSignature));
            }
        };
    }

    tamper_test!(test_tampered_session_id, |t| {
        t.session_id = "ffffffff-ffff-ffff-ffff-ffffffffffff".to_string();
    });
    tamper_test!(test_tampered_user_uuid, |t| {
        t.user_uuid = "ffffffff-ffff-ffff-ffff-ffffffffffff".to_string();
    });
    tamper_test!(test_tampered_asset_uuid, |t| {
        t.asset_uuid = "ffffffff-ffff-ffff-ffff-ffffffffffff".to_string();
    });
    tamper_test!(test_tampered_gateway_asset_uuid, |t| {
        t.gateway_asset_uuid = "44444444-4444-4444-4444-444444444444".to_string();
    });
    tamper_test!(test_tampered_protocol, |t| {
        t.protocol = PROTOCOL_RDP.to_string();
    });
    tamper_test!(test_tampered_host, |t| {
        t.host = "evil.example.test".to_string();
    });
    tamper_test!(test_tampered_port, |t| {
        t.port = 23;
    });
    tamper_test!(test_tampered_target_service, |t| {
        t.target_service = t.target_service.wrapping_add(1);
    });
    tamper_test!(test_tampered_route_revision, |t| {
        t.route_revision = 7;
    });
    tamper_test!(test_tampered_issued_at, |t| {
        t.issued_at = t.issued_at.wrapping_add(1);
    });
    tamper_test!(test_tampered_expires_at, |t| {
        t.expires_at = t.expires_at.wrapping_add(3600);
    });
    tamper_test!(test_tampered_nonce, |t| {
        t.nonce[0] = t.nonce[0].wrapping_add(1);
    });
    tamper_test!(test_tampered_classical_signature, |t| {
        t.signature[0] ^= 1;
    });
    tamper_test!(test_tampered_post_quantum_signature, |t| {
        t.signature[ED25519_SIGNATURE_BYTES + 5] ^= 1;
    });

    /// Bytes moved from one string to its neighbour keep the
    /// concatenation; the length prefixes do not let it pass.
    #[test]
    fn attack_bytes_moved_between_adjacent_fields_are_rejected() {
        let key = fresh_key();
        let mut token = sample_token(&key, NOW);
        let moved = token.user_uuid.pop().expect("non-empty");
        token.asset_uuid.insert(0, moved);
        assert_eq!(
            token.verify(&key.verifying_key(), NOW, &proxy_view(&token)),
            Err(TokenError::BadSignature)
        );
    }

    // ── forgery ───────────────────────────────────────────────────

    /// A proxy holds the verifying key. Whatever it signs with a key
    /// of its own is refused: this is the purpose of version 2.
    #[test]
    fn attack_proxy_forged_token_is_rejected() {
        let real = fresh_key();
        let forger = fresh_key();
        let forged = sample_token(&forger, NOW);
        let bytes = forged.to_bytes().expect("encode");
        assert_eq!(
            SessionToken::verify_bytes(
                &bytes,
                &real.verifying_key(),
                NOW,
                &supervisor_view(&forged)
            ),
            Err(TokenError::BadSignature)
        );
    }

    fn half_swapped(
        good: &SessionToken,
        other: &SessionToken,
        keep_classical: bool,
    ) -> SessionToken {
        let mut out = good.clone();
        let (good_c, good_pq) = good.signature.split_at(ED25519_SIGNATURE_BYTES);
        let (other_c, other_pq) = other.signature.split_at(ED25519_SIGNATURE_BYTES);
        out.signature = if keep_classical {
            [good_c, other_pq].concat()
        } else {
            [other_c, good_pq].concat()
        };
        out
    }

    /// Same fields signed by two keys: one valid half of each kind.
    fn twin_tokens() -> (TokenIssuerKey, SessionToken, SessionToken) {
        let real = fresh_key();
        let other = fresh_key();
        let good = sample_token(&real, NOW);
        let mut twin = good.clone();
        let body = twin.signed_bytes().expect("body");
        twin.signature = other
            .inner
            .sign(SIGNATURE_DOMAIN, &body)
            .expect("sign")
            .to_bytes();
        (real, good, twin)
    }

    #[test]
    fn attack_token_with_only_the_classical_signature_is_rejected() {
        let (real, good, twin) = twin_tokens();
        let token = half_swapped(&good, &twin, true);
        assert_eq!(
            token.verify(&real.verifying_key(), NOW, &supervisor_view(&token)),
            Err(TokenError::BadSignature)
        );
    }

    #[test]
    fn attack_token_with_only_the_post_quantum_signature_is_rejected() {
        let (real, good, twin) = twin_tokens();
        let token = half_swapped(&good, &twin, false);
        assert_eq!(
            token.verify(&real.verifying_key(), NOW, &supervisor_view(&token)),
            Err(TokenError::BadSignature)
        );
    }

    /// The right key, the right bytes, another label: refused.
    #[test]
    fn attack_signature_of_another_domain_is_rejected() {
        let key = fresh_key();
        let mut token = sample_token(&key, NOW);
        let body = token.signed_bytes().expect("body");
        for domain in [
            b"vauban:v1:session_token".as_slice(),
            b"vauban:v2:session_token\0".as_slice(),
            b"vauban:v2:other".as_slice(),
        ] {
            token.signature = key.inner.sign(domain, &body).expect("sign").to_bytes();
            assert_eq!(
                token.verify(&key.verifying_key(), NOW, &supervisor_view(&token)),
                Err(TokenError::BadSignature),
                "label {:?}",
                String::from_utf8_lossy(domain)
            );
        }
    }

    /// A version 1 token was bincode of a struct whose first byte is
    /// the version. It is refused on that byte, before any other
    /// field is read and whatever its MAC.
    #[test]
    fn attack_version_1_token_is_rejected() {
        let key = fresh_key();
        let mut v1 = vec![1u8];
        v1.push(36);
        v1.extend_from_slice(b"11111111-1111-1111-1111-111111111111");
        v1.extend_from_slice(&[0u8; 200]);
        assert_eq!(
            SessionToken::from_bytes(&v1),
            Err(TokenError::UnknownVersion(1))
        );
        // The bytes of a valid token with the version byte put back
        // to 1 are refused the same way.
        let mut bytes = sample_token(&key, NOW).to_bytes().expect("encode");
        bytes[0] = 1;
        assert_eq!(
            SessionToken::from_bytes(&bytes),
            Err(TokenError::UnknownVersion(1))
        );
    }

    /// No code path of this module computes or compares a MAC.
    #[test]
    fn no_mac_code_path_remains() {
        let src = include_str!("mod.rs");
        let prod = src
            .split("\n#[cfg(test)]\nmod tests")
            .next()
            .expect("production half");
        for needle in ["blake3", "new_keyed", "ct_eq", "compute_mac", "TokenKey::"] {
            assert!(!prod.contains(needle), "{needle} must be gone");
        }
        let gate = include_str!("proxy_gate.rs");
        assert!(!gate.contains("TokenIssuerKey"));
        assert!(!gate.contains("SESSION_TOKEN_ISSUER_KEY_ENV"));
    }

    // ── version, expiry, skew ─────────────────────────────────────

    #[test]
    fn test_unknown_version_fails_closed() {
        let key = fresh_key();
        let mut token = sample_token(&key, NOW);
        token.version = 99;
        // Signed again with the bogus version: the version check must
        // fire first.
        let body = token.signed_bytes().expect("body");
        token.signature = key
            .inner
            .sign(SIGNATURE_DOMAIN, &body)
            .expect("sign")
            .to_bytes();
        let result = token.verify(&key.verifying_key(), NOW, &supervisor_view(&token));
        assert_eq!(result, Err(TokenError::UnknownVersion(99)));
        let bytes = token.to_bytes().expect("encode");
        assert_eq!(
            SessionToken::from_bytes(&bytes),
            Err(TokenError::UnknownVersion(99))
        );
    }

    #[test]
    fn test_expired_token_rejected() {
        let key = fresh_key();
        let token = sample_token(&key, NOW);
        let later = NOW + TOKEN_TTL_SECONDS + 1;
        let result = token.verify(&key.verifying_key(), later, &supervisor_view(&token));
        assert_eq!(result, Err(TokenError::Expired));
    }

    #[test]
    fn test_token_at_exact_expiry_still_valid() {
        let key = fresh_key();
        let token = sample_token(&key, NOW);
        token
            .verify(
                &key.verifying_key(),
                NOW + TOKEN_TTL_SECONDS,
                &supervisor_view(&token),
            )
            .expect("valid at now == expires_at");
    }

    #[test]
    fn test_future_token_beyond_skew_rejected() {
        let key = fresh_key();
        let token = sample_token(&key, NOW);
        let earlier = NOW - CLOCK_SKEW_TOLERANCE_SECONDS - 1;
        let result = token.verify(&key.verifying_key(), earlier, &supervisor_view(&token));
        assert_eq!(result, Err(TokenError::NotYetValid));
    }

    #[test]
    fn test_future_token_within_skew_accepted() {
        let key = fresh_key();
        let token = sample_token(&key, NOW);
        token
            .verify(
                &key.verifying_key(),
                NOW - CLOCK_SKEW_TOLERANCE_SECONDS,
                &supervisor_view(&token),
            )
            .expect("within the skew tolerance");
    }

    /// An expired token with a bad signature says "signature", not
    /// "expired": the order of the refusals is part of the contract.
    #[test]
    fn test_signature_is_checked_before_the_times() {
        let key = fresh_key();
        let mut token = sample_token(&key, NOW);
        token.signature[0] ^= 1;
        let later = NOW + TOKEN_TTL_SECONDS + 1;
        assert_eq!(
            token.verify(&key.verifying_key(), later, &supervisor_view(&token)),
            Err(TokenError::BadSignature)
        );
    }

    // ── verifier roles ────────────────────────────────────────────

    fn expect_mismatch(token: &SessionToken, key: &TokenIssuerKey, v: Verifier, field: &str) {
        match token.verify(&key.verifying_key(), NOW, &v) {
            Err(TokenError::FieldMismatch(name)) => assert_eq!(name, field),
            other => panic!("expected FieldMismatch({field}), got {other:?}"),
        }
    }

    #[test]
    fn test_supervisor_verifier_rejects_each_wrong_field() {
        let key = fresh_key();
        let token = sample_token(&key, NOW);
        let base = || {
            (
                token.host.clone(),
                token.port,
                token.target_service,
                token.session_id.clone(),
            )
        };
        let (host, port, target_service, session_id) = base();
        expect_mismatch(
            &token,
            &key,
            Verifier::Supervisor {
                host: "other.example.test".into(),
                port,
                target_service,
                session_id: session_id.clone(),
            },
            "host",
        );
        expect_mismatch(
            &token,
            &key,
            Verifier::Supervisor {
                host: host.clone(),
                port: 2222,
                target_service,
                session_id: session_id.clone(),
            },
            "port",
        );
        expect_mismatch(
            &token,
            &key,
            Verifier::Supervisor {
                host: host.clone(),
                port,
                target_service: target_service.wrapping_add(1),
                session_id,
            },
            "target_service",
        );
        expect_mismatch(
            &token,
            &key,
            Verifier::Supervisor {
                host,
                port,
                target_service,
                session_id: "other".into(),
            },
            "session_id",
        );
    }

    #[test]
    fn test_proxy_verifier_rejects_each_wrong_field() {
        let key = fresh_key();
        let token = sample_token(&key, NOW);
        let v = |user: &str, asset: &str, protocol: &str, session: &str| Verifier::Proxy {
            user_uuid: user.into(),
            asset_uuid: asset.into(),
            protocol: protocol.into(),
            session_id: session.into(),
        };
        let (u, a, p, s) = (
            token.user_uuid.as_str(),
            token.asset_uuid.as_str(),
            token.protocol.as_str(),
            token.session_id.as_str(),
        );
        expect_mismatch(&token, &key, v("other", a, p, s), "user_uuid");
        expect_mismatch(&token, &key, v(u, "other", p, s), "asset_uuid");
        expect_mismatch(&token, &key, v(u, a, PROTOCOL_RDP, s), "protocol");
        expect_mismatch(&token, &key, v(u, a, p, "other"), "session_id");
    }

    // ── route ─────────────────────────────────────────────────────

    fn routed_token(key: &TokenIssuerKey, route: TokenRoute) -> SessionToken {
        let mut p = params(Service::ProxySsh);
        p.protocol = "postgres".to_string();
        p.host = "gateway.example.test".to_string();
        SessionToken::mint_routed(key, NOW, p, None, route).expect("mint")
    }

    fn via_gateway() -> TokenRoute {
        TokenRoute {
            gateway_asset_uuid: "44444444-4444-4444-4444-444444444444".to_string(),
            route_revision: 3,
        }
    }

    #[test]
    fn routed_token_verifies_for_its_route() {
        let key = fresh_key();
        let token = routed_token(&key, via_gateway());
        assert_eq!(token.gateway_asset_uuid, via_gateway().gateway_asset_uuid);
        assert_eq!(token.route_revision, 3);
        token
            .verify(
                &key.verifying_key(),
                NOW,
                &routed_view(&token, via_gateway()),
            )
            .expect("same route");
        // The supervisor acts on the endpoint, whatever the route.
        token
            .verify(&key.verifying_key(), NOW, &supervisor_view(&token))
            .expect("supervisor role");
        // Through the bytes too.
        let bytes = token.to_bytes().expect("encode");
        assert_eq!(SessionToken::from_bytes(&bytes).expect("decode"), token);
    }

    /// A rotated anchor bumps the revision: a token signed for the
    /// earlier one no longer opens anything.
    #[test]
    fn attack_token_of_an_earlier_route_revision_is_rejected() {
        let key = fresh_key();
        let token = routed_token(&key, via_gateway());
        let mut newer = via_gateway();
        newer.route_revision = 4;
        expect_mismatch(&token, &key, routed_view(&token, newer), "route_revision");
    }

    #[test]
    fn attack_token_for_another_gateway_is_rejected() {
        let key = fresh_key();
        let token = routed_token(&key, via_gateway());
        let mut other = via_gateway();
        other.gateway_asset_uuid = "55555555-5555-5555-5555-555555555555".to_string();
        expect_mismatch(
            &token,
            &key,
            routed_view(&token, other),
            "gateway_asset_uuid",
        );
        // A token signed for a direct route is not valid through a
        // gateway.
        let direct = routed_token(
            &key,
            TokenRoute {
                gateway_asset_uuid: String::new(),
                route_revision: 3,
            },
        );
        expect_mismatch(
            &direct,
            &key,
            routed_view(&direct, via_gateway()),
            "gateway_asset_uuid",
        );
    }

    /// A proxy that knows no route refuses a token that carries one.
    #[test]
    fn attack_routed_token_at_a_proxy_without_route_is_rejected() {
        let key = fresh_key();
        let token = routed_token(&key, via_gateway());
        expect_mismatch(&token, &key, proxy_view(&token), "gateway_asset_uuid");
        let revision_only = routed_token(
            &key,
            TokenRoute {
                gateway_asset_uuid: String::new(),
                route_revision: 1,
            },
        );
        expect_mismatch(
            &revision_only,
            &key,
            proxy_view(&revision_only),
            "route_revision",
        );
    }

    #[test]
    fn plain_mint_carries_no_route() {
        let key = fresh_key();
        let token = sample_token(&key, NOW);
        assert_eq!(token.gateway_asset_uuid, "");
        assert_eq!(token.route_revision, 0);
        token
            .verify(
                &key.verifying_key(),
                NOW,
                &routed_view(&token, TokenRoute::default()),
            )
            .expect("the default route is the direct one");
    }

    // ── bounds ────────────────────────────────────────────────────

    #[test]
    fn test_two_mints_produce_distinct_nonces() {
        let key = fresh_key();
        let a = sample_token(&key, NOW);
        let b = sample_token(&key, NOW);
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.signature, b.signature);
    }

    #[test]
    fn test_empty_bytes_rejected() {
        assert_eq!(SessionToken::from_bytes(&[]), Err(TokenError::Empty));
    }

    #[test]
    fn test_truncated_and_extended_bytes_rejected() {
        let key = fresh_key();
        let bytes = sample_token(&key, NOW).to_bytes().expect("encode");
        for cut in [1, 2, MIN_TOKEN_BYTES - 1, bytes.len() - 1] {
            assert_eq!(
                SessionToken::from_bytes(&bytes[..cut]),
                Err(TokenError::Malformed),
                "cut at {cut}"
            );
        }
        let mut long = bytes.clone();
        long.push(0);
        // One more byte shifts the signature: the body no longer
        // parses to its end, or the signature no longer matches.
        let key_v = key.verifying_key();
        let token = sample_token(&key, NOW);
        assert!(SessionToken::verify_bytes(&long, &key_v, NOW, &supervisor_view(&token)).is_err());
        let huge = vec![TOKEN_VERSION; MAX_TOKEN_BYTES + 1];
        assert_eq!(SessionToken::from_bytes(&huge), Err(TokenError::Malformed));
    }

    /// A length byte that announces more than its bound, or more than
    /// what is left, is refused without reading further.
    #[test]
    fn attack_announced_length_beyond_the_bound_is_rejected() {
        let key = fresh_key();
        let mut bytes = sample_token(&key, NOW).to_bytes().expect("encode");
        bytes[1] = 255; // session_id length, bound 128
        assert_eq!(SessionToken::from_bytes(&bytes), Err(TokenError::Malformed));
        bytes[1] = 120; // within the bound, beyond the body
        assert_eq!(SessionToken::from_bytes(&bytes), Err(TokenError::Malformed));
    }

    #[test]
    fn attack_invalid_utf8_in_a_field_is_rejected() {
        let key = fresh_key();
        let mut bytes = sample_token(&key, NOW).to_bytes().expect("encode");
        bytes[2] = 0xff; // first byte of session_id
        assert_eq!(SessionToken::from_bytes(&bytes), Err(TokenError::Malformed));
    }

    #[test]
    fn mint_refuses_a_field_longer_than_its_bound() {
        let key = fresh_key();
        let mut p = params(Service::ProxySsh);
        p.host = "h".repeat(MAX_HOST_BYTES + 1);
        assert_eq!(
            SessionToken::mint(&key, NOW, p).err(),
            Some(TokenError::FieldTooLong("host"))
        );
        let mut p = params(Service::ProxySsh);
        p.session_id = "s".repeat(MAX_ID_BYTES + 1);
        assert_eq!(
            SessionToken::mint(&key, NOW, p).err(),
            Some(TokenError::FieldTooLong("session_id"))
        );
        let mut p = params(Service::ProxySsh);
        p.protocol = "p".repeat(MAX_PROTOCOL_BYTES + 1);
        assert_eq!(
            SessionToken::mint(&key, NOW, p).err(),
            Some(TokenError::FieldTooLong("protocol"))
        );
        // At the bound, it signs and round-trips.
        let mut p = params(Service::ProxySsh);
        p.host = "h".repeat(MAX_HOST_BYTES);
        p.session_id = "s".repeat(MAX_ID_BYTES);
        let token = SessionToken::mint(&key, NOW, p).expect("mint");
        let bytes = token.to_bytes().expect("encode");
        assert_eq!(SessionToken::from_bytes(&bytes).expect("decode"), token);
    }

    #[test]
    fn token_without_a_full_signature_is_not_encoded() {
        let key = fresh_key();
        let mut token = sample_token(&key, NOW);
        token.signature.truncate(10);
        assert_eq!(token.to_bytes(), Err(TokenError::Malformed));
        assert_eq!(
            token.verify(&key.verifying_key(), NOW, &supervisor_view(&token)),
            Err(TokenError::BadSignature)
        );
    }

    // ── keys ──────────────────────────────────────────────────────

    #[test]
    fn test_issuer_key_generate_produces_distinct_keys() {
        let a = fresh_key();
        let b = fresh_key();
        assert_ne!(a.to_base64(), b.to_base64());
        assert_ne!(a.verifying_key(), b.verifying_key());
    }

    #[test]
    fn test_key_debug_redacts() {
        let key = fresh_key();
        let text = format!("{key:?}");
        assert_eq!(text, "TokenIssuerKey([REDACTED])");
        assert!(!text.contains(&key.to_base64()));
        assert_eq!(
            format!("{:?}", key.verifying_key()),
            "TokenVerifyingKey(..)"
        );
    }

    #[test]
    fn encoded_keys_have_the_documented_sizes() {
        let key = fresh_key();
        assert_eq!(key.to_base64().len(), 88);
        assert_eq!(key.verifying_key().to_base64().len(), 2648);
    }

    /// The two variables have distinct names, and neither is the name
    /// of the symmetric key they replace.
    #[test]
    fn the_two_key_variables_are_distinct_and_new() {
        assert_ne!(
            SESSION_TOKEN_ISSUER_KEY_ENV,
            SESSION_TOKEN_VERIFYING_KEY_ENV
        );
        for name in [
            SESSION_TOKEN_ISSUER_KEY_ENV,
            SESSION_TOKEN_VERIFYING_KEY_ENV,
        ] {
            assert_ne!(name, "VAUBAN_SESSION_TOKEN_KEY");
            assert!(!name.contains("VAUBAN_SESSION_TOKEN_KEY"));
        }
    }

    /// An issuer key put where a verifying key is expected is not a
    /// key, and the reverse: a mix-up is a start-up error.
    #[test]
    fn attack_issuer_key_is_not_accepted_as_a_verifying_key() {
        let key = fresh_key();
        let seed = base64::engine::general_purpose::STANDARD
            .decode(key.to_base64())
            .expect("base64");
        assert!(TokenVerifyingKey::from_bytes(&seed).is_err());
        let public = base64::engine::general_purpose::STANDARD
            .decode(key.verifying_key().to_base64())
            .expect("base64");
        let as_seed: Result<&[u8; SIGNING_SEED_BYTES], _> = public.as_slice().try_into();
        assert!(as_seed.is_err());
    }

    #[test]
    fn verifying_key_round_trips_through_base64() {
        let key = fresh_key();
        let public = base64::engine::general_purpose::STANDARD
            .decode(key.verifying_key().to_base64())
            .expect("base64");
        let back = TokenVerifyingKey::from_bytes(&public).expect("key");
        assert_eq!(back, key.verifying_key());
        let token = sample_token(&key, NOW);
        token
            .verify(&back, NOW, &supervisor_view(&token))
            .expect("the decoded key verifies");
    }

    // ── lifetimes per target service ──────────────────────────────

    fn token_with_target_service(key: &TokenIssuerKey, target_service: Service) -> SessionToken {
        SessionToken::mint(key, NOW, params(target_service)).expect("mint")
    }

    #[test]
    fn iacs_token_ttl_is_long_lived() {
        let key = fresh_key();
        let token = token_with_target_service(&key, Service::ProxyIacs);
        assert_eq!(
            token.expires_at - token.issued_at,
            TOKEN_TTL_SECONDS_IACS_TUNNEL
        );
        assert_eq!(TOKEN_TTL_SECONDS_IACS_TUNNEL, 12 * 3600);
    }

    #[test]
    fn non_iacs_tokens_keep_short_single_shot_ttl() {
        let key = fresh_key();
        for service in [Service::ProxySsh, Service::ProxyRdp, Service::Mailer] {
            let token = token_with_target_service(&key, service);
            assert_eq!(token.expires_at - token.issued_at, TOKEN_TTL_SECONDS);
        }
    }

    #[test]
    fn iacs_token_still_valid_after_default_ttl_window() {
        let key = fresh_key();
        let token = token_with_target_service(&key, Service::ProxyIacs);
        token
            .verify(
                &key.verifying_key(),
                NOW + TOKEN_TTL_SECONDS + 600,
                &supervisor_view(&token),
            )
            .expect("an IACS token outlives the single-use window");
    }

    #[test]
    fn iacs_token_eventually_expires() {
        let key = fresh_key();
        let token = token_with_target_service(&key, Service::ProxyIacs);
        assert_eq!(
            token.verify(
                &key.verifying_key(),
                NOW + TOKEN_TTL_SECONDS_IACS_TUNNEL + 1,
                &supervisor_view(&token),
            ),
            Err(TokenError::Expired)
        );
    }

    #[test]
    fn mint_with_ttl_shortens_mcp_token() {
        let key = fresh_key();
        let token = SessionToken::mint_with_ttl(&key, NOW, params(Service::ProxyMcp), Some(120))
            .expect("mint");
        assert_eq!(token.expires_at - token.issued_at, 120);
        let default = token_with_target_service(&key, Service::ProxyMcp);
        assert_eq!(
            default.expires_at - default.issued_at,
            TOKEN_TTL_SECONDS_MCP
        );
    }

    #[test]
    fn token_ttl_for_helper_is_exhaustive_match() {
        assert_eq!(
            token_ttl_for(Service::ProxyIacs),
            TOKEN_TTL_SECONDS_IACS_TUNNEL
        );
        assert_eq!(token_ttl_for(Service::ProxyMcp), TOKEN_TTL_SECONDS_MCP);
        assert_eq!(token_ttl_for(Service::ProxySsh), TOKEN_TTL_SECONDS);
        assert_eq!(token_ttl_for(Service::ProxyRdp), TOKEN_TTL_SECONDS);
        assert_eq!(token_ttl_for(Service::Web), TOKEN_TTL_SECONDS);
    }
}
