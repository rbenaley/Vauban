//! IPC message types for inter-process communication between Vauban services.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use zeroize::Zeroize;

/// Integrity and playback metadata for one sealed RDP fMP4 segment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpRecordingSegment {
    pub index: u32,
    pub width: u16,
    pub height: u16,
    pub duration_ticks: u64,
    pub init_size: u64,
    pub file_size: u64,
    pub blake3_hex: String,
    pub codec_string: String,
}

/// A string wrapper for sensitive data transported via IPC.
///
/// `SensitiveString` provides three security properties:
/// - **Zeroize on drop**: the backing memory is overwritten with zeros when the
///   value goes out of scope, preventing credential remnants in freed memory.
/// - **Redacted Debug**: `format!("{:?}", val)` prints `[REDACTED]` instead of
///   the secret value, so credentials never leak through logging.
/// - **Transparent serde**: `#[serde(transparent)]` ensures bincode
///   serialization is byte-identical to a plain `String`, avoiding any IPC
///   protocol change.
///
/// `Message::SshSessionOpen` no longer carries a clear credential (it
/// carries vault ciphertexts); this type is used where a clear secret
/// still crosses a pipe, such as `Message::MailerSmtpProvision`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SensitiveString(String);

impl SensitiveString {
    /// Create a new `SensitiveString` from a plain `String`.
    pub fn new(s: String) -> Self {
        Self(s)
    }

    /// Consume `self` and return the inner `String`.
    ///
    /// The caller takes ownership and responsibility for the secret material.
    /// Note: because `self` is consumed (not dropped), the destructor does
    /// **not** run -- the returned `String` must be consumed or zeroized by
    /// the caller.
    pub fn into_inner(self) -> String {
        // Use ManuallyDrop to prevent the Drop impl from zeroizing the
        // string we are about to hand out.
        let md = std::mem::ManuallyDrop::new(self);
        // SAFETY: we own the value and `ManuallyDrop` is repr(transparent).
        unsafe { std::ptr::read(&md.0) }
    }

    /// Borrow the inner string as `&str`.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SensitiveString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[REDACTED]")
    }
}

impl Drop for SensitiveString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl PartialEq for SensitiveString {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl From<String> for SensitiveString {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<&str> for SensitiveString {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

/// A byte-vector wrapper for sensitive binary payloads transported via IPC.
///
/// Same security properties as [`SensitiveString`] (zeroize on drop, redacted
/// `Debug`, transparent serde), for raw byte payloads. Used for the brokered
/// Kerberos KDC exchange (`Message::KerberosKdcRequest` /
/// `Message::KerberosKdcResponse`): the AS-REQ carries the encrypted
/// pre-authentication timestamp derived from the user's password, and the KDC
/// reply carries the (encrypted) TGT, so neither must ever leak through logs.
#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(transparent)]
pub struct SensitiveBytes(Vec<u8>);

impl SensitiveBytes {
    /// Create a new `SensitiveBytes` from a plain `Vec<u8>`.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Consume `self` and return the inner `Vec<u8>`.
    ///
    /// The caller takes ownership and responsibility for the secret material.
    /// Because `self` is consumed (not dropped), the destructor does **not**
    /// run -- the returned `Vec<u8>` must be consumed or zeroized by the caller.
    pub fn into_inner(self) -> Vec<u8> {
        let md = std::mem::ManuallyDrop::new(self);
        // SAFETY: we own the value and `ManuallyDrop` is repr(transparent).
        unsafe { std::ptr::read(&md.0) }
    }

    /// Borrow the inner bytes as `&[u8]`.
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Length of the payload in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the payload is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for SensitiveBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[REDACTED {} bytes]", self.0.len())
    }
}

impl Drop for SensitiveBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl PartialEq for SensitiveBytes {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl From<Vec<u8>> for SensitiveBytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

/// Bastion-wide policy on NTLM for RDP sessions (`[rdp] ntlm_policy`).
///
/// `Deny` refuses every RDP session whose mode is not a Kerberos mode,
/// including for assets that already exist. It is enforced twice: by
/// vauban-web before a session is created, and by the RDP proxy at
/// session open, so a compromised web tier cannot reopen NTLM.
///
/// The default is `Allow`: an installation that does not set the key
/// behaves as before. A value outside the set is a configuration error
/// (the service refuses to start), never a silent `Allow`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NtlmPolicy {
    #[default]
    Allow,
    Deny,
}

impl NtlmPolicy {
    /// Environment variable through which the supervisor hands the policy
    /// to `vauban-proxy-rdp`.
    pub const ENV: &'static str = "VAUBAN_RDP_NTLM_POLICY";

    /// Every policy.
    pub const ALL: [NtlmPolicy; 2] = [NtlmPolicy::Allow, NtlmPolicy::Deny];

    /// Canonical string, as written in the configuration.
    pub const fn as_str(&self) -> &'static str {
        match self {
            NtlmPolicy::Allow => "allow",
            NtlmPolicy::Deny => "deny",
        }
    }

    /// Exact parse of the canonical string. No trimming, no case folding.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == s)
    }

    /// Whether a session in `mode` may be opened under this policy.
    ///
    /// Written on `uses_kerberos()`, not on `mode == Ntlm`: under `Deny`
    /// a future mode is refused unless it is a Kerberos mode.
    pub const fn permits(&self, mode: RdpAuthMode) -> bool {
        match self {
            NtlmPolicy::Allow => true,
            NtlmPolicy::Deny => mode.uses_kerberos(),
        }
    }

    /// Read the policy from a process environment value. The supervisor
    /// always sets the variable, so an ABSENT value is an error, exactly
    /// like a value that is not canonical: neither is read as `Allow`.
    /// (The `Allow` default applies to an absent configuration KEY, in
    /// the supervisor and in vauban-web.)
    pub fn from_env_value(value: Option<&str>) -> Result<Self, String> {
        match value {
            None => Err(format!("{} is not set", Self::ENV)),
            Some(raw) => Self::parse(raw)
                .ok_or_else(|| format!("{} must be \"allow\" or \"deny\"", Self::ENV)),
        }
    }
}

/// Chroma resolution of the H.264 video sent to the browser
/// (`[rdp] video_encoding`).
///
/// - `Avc420` (default): one 4:2:0 stream.
/// - `Avc444`: the same 4:2:0 stream plus an auxiliary 4:2:0 stream that
///   carries the chroma samples the first one dropped. A browser that can
///   recombine both shows full-resolution chroma; any other browser keeps
///   receiving the first stream only. Recordings hold the first stream.
///
/// A value outside the set is a configuration error (the service refuses
/// to start).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RdpVideoEncoding {
    #[default]
    Avc420,
    Avc444,
}

impl RdpVideoEncoding {
    /// Environment variable through which the supervisor hands the value
    /// to `vauban-proxy-rdp`.
    pub const ENV: &'static str = "VAUBAN_RDP_VIDEO_ENCODING";

    /// Every value.
    pub const ALL: [RdpVideoEncoding; 2] = [RdpVideoEncoding::Avc420, RdpVideoEncoding::Avc444];

    /// Canonical string, as written in the configuration.
    pub const fn as_str(&self) -> &'static str {
        match self {
            RdpVideoEncoding::Avc420 => "avc420",
            RdpVideoEncoding::Avc444 => "avc444",
        }
    }

    /// Exact parse of the canonical string. No trimming, no case folding.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == s)
    }

    /// Read the value from a process environment value. The supervisor
    /// always sets the variable, so an absent value is an error, exactly
    /// like a value that is not canonical.
    pub fn from_env_value(value: Option<&str>) -> Result<Self, String> {
        match value {
            None => Err(format!("{} is not set", Self::ENV)),
            Some(raw) => Self::parse(raw)
                .ok_or_else(|| format!("{} must be \"avc420\" or \"avc444\"", Self::ENV)),
        }
    }
}

/// Whether the RDP target may degrade the pictures it sends to the
/// bastion (`[rdp] target_compression`).
///
/// - `Lossy` (default, the historical behavior): the bastion announces
///   the RemoteFX codec and lets the target subsample color and reduce
///   color fidelity.
/// - `Lossless`: neither is offered; the target sends exact pixels.
///
/// This only concerns the link between the target and the bastion. The
/// video sent to the browser is encoded by the bastion either way.
///
/// A value outside the set is a configuration error (the service refuses
/// to start).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RdpTargetCompression {
    #[default]
    Lossy,
    Lossless,
}

impl RdpTargetCompression {
    /// Environment variable through which the supervisor hands the value
    /// to `vauban-proxy-rdp`.
    pub const ENV: &'static str = "VAUBAN_RDP_TARGET_COMPRESSION";

    /// Every value.
    pub const ALL: [RdpTargetCompression; 2] =
        [RdpTargetCompression::Lossy, RdpTargetCompression::Lossless];

    /// Canonical string, as written in the configuration.
    pub const fn as_str(&self) -> &'static str {
        match self {
            RdpTargetCompression::Lossy => "lossy",
            RdpTargetCompression::Lossless => "lossless",
        }
    }

    /// Exact parse of the canonical string. No trimming, no case folding.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == s)
    }

    /// Read the value from a process environment value. The supervisor
    /// always sets the variable, so an absent value is an error, exactly
    /// like a value that is not canonical.
    pub fn from_env_value(value: Option<&str>) -> Result<Self, String> {
        match value {
            None => Err(format!("{} is not set", Self::ENV)),
            Some(raw) => Self::parse(raw)
                .ok_or_else(|| format!("{} must be \"lossy\" or \"lossless\"", Self::ENV)),
        }
    }
}

/// Bastion-wide policy on the outbound identity of Remote Credential
/// Guard sessions (`[rdp] remote_guard_outbound_identity`).
///
/// In a Remote Credential Guard session the target holds a forwarded TGT
/// without its key, and asks the RDP proxy for every Kerberos operation
/// that needs a key. This policy decides what the proxy answers:
///
/// - `Deny` (default): the proxy accepts the version negotiation the
///   logon needs and refuses every other operation. The session opens;
///   the target obtains no service ticket and cannot use one it holds.
/// - `Allow`: the proxy performs the operations. The target can act on
///   the network as the user for as long as the session is open.
///
/// Redirected NTLM is refused under both values.
///
/// The default is `Deny`: an installation that does not set the key has
/// the bastion sign nothing for a target. A value outside the set is a
/// configuration error (the service refuses to start), never a silent
/// `Allow`. `"services"` (a list of reachable services) is planned and is
/// outside the set until it is implemented.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RemoteGuardOutboundIdentity {
    #[default]
    Deny,
    Allow,
}

impl RemoteGuardOutboundIdentity {
    /// Environment variable through which the supervisor hands the policy
    /// to `vauban-proxy-rdp`.
    pub const ENV: &'static str = "VAUBAN_RDP_REMOTE_GUARD_OUTBOUND_IDENTITY";

    /// Every policy.
    pub const ALL: [RemoteGuardOutboundIdentity; 2] = [
        RemoteGuardOutboundIdentity::Deny,
        RemoteGuardOutboundIdentity::Allow,
    ];

    /// What a refused value is told, in configuration and environment
    /// errors alike.
    pub const EXPECTED: &'static str =
        "must be \"deny\" or \"allow\" (\"services\" is planned and not implemented)";

    /// Canonical string, as written in the configuration.
    pub const fn as_str(&self) -> &'static str {
        match self {
            RemoteGuardOutboundIdentity::Deny => "deny",
            RemoteGuardOutboundIdentity::Allow => "allow",
        }
    }

    /// Exact parse of the canonical string. No trimming, no case folding.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == s)
    }

    /// Whether the proxy performs the redirected Kerberos operations of a
    /// session. Exhaustive on purpose: a new value must state its side.
    pub const fn grants_outbound_identity(&self) -> bool {
        match self {
            RemoteGuardOutboundIdentity::Deny => false,
            RemoteGuardOutboundIdentity::Allow => true,
        }
    }

    /// Read the policy from a process environment value. The supervisor
    /// always sets the variable, so an ABSENT value is an error, exactly
    /// like a value that is not canonical: neither is read as `Allow`,
    /// and neither is read as the `Deny` default either, so a proxy that
    /// was not handed its policy does not start.
    pub fn from_env_value(value: Option<&str>) -> Result<Self, String> {
        match value {
            None => Err(format!("{} is not set", Self::ENV)),
            Some(raw) => {
                Self::parse(raw).ok_or_else(|| format!("{} {}", Self::ENV, Self::EXPECTED))
            }
        }
    }
}

impl<'de> Deserialize<'de> for RemoteGuardOutboundIdentity {
    /// Exact, through [`Self::parse`], so the configuration error names
    /// the two values and says that `"services"` is not available yet.
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).ok_or_else(|| {
            serde::de::Error::custom(format!("remote_guard_outbound_identity {}", Self::EXPECTED))
        })
    }
}

/// Why the RDP proxy could not open a session or fetch a certificate,
/// outside the NLA leg, as a closed set.
///
/// The proxy answers a failed `RdpSessionOpen` or `RdpFetchServerCert`
/// with `error: Some(code)`, where `code` is [`RdpOpenFailure::as_str`].
/// The field is a string for wire compatibility, but only these codes are
/// written to it. The text of the underlying error (a TLS alert, an I/O
/// error, something the target sent) stays in the `vauban-proxy-rdp` log.
///
/// The receiver reads the field with [`RdpOpenFailure::parse`]. A value
/// that is not a code is not trusted as text: it is treated as
/// [`RdpOpenFailure::Internal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RdpOpenFailure {
    /// The proxy's own access check refused the session.
    AccessDenied,
    /// The proxy is draining and takes no new session.
    Draining,
    /// The asset has no pinned server certificate.
    NoPinnedCertificate,
    /// The proxy could not obtain the credentials of the target.
    CredentialsUnavailable,
    /// The target presented a certificate other than the pinned one.
    ServerCertificateMismatch,
    /// The TLS handshake with the target failed for another reason.
    TlsFailed,
    /// The connection to the target failed or was lost.
    ConnectionFailed,
    /// The RDP exchange failed after the transport was up.
    SessionFailed,
    /// Anything else, including a value that is not one of these codes.
    Internal,
}

impl RdpOpenFailure {
    pub const ALL: [RdpOpenFailure; 9] = [
        RdpOpenFailure::AccessDenied,
        RdpOpenFailure::Draining,
        RdpOpenFailure::NoPinnedCertificate,
        RdpOpenFailure::CredentialsUnavailable,
        RdpOpenFailure::ServerCertificateMismatch,
        RdpOpenFailure::TlsFailed,
        RdpOpenFailure::ConnectionFailed,
        RdpOpenFailure::SessionFailed,
        RdpOpenFailure::Internal,
    ];

    /// The code written to the `error` field.
    pub const fn as_str(self) -> &'static str {
        match self {
            RdpOpenFailure::AccessDenied => "access_denied",
            RdpOpenFailure::Draining => "draining",
            RdpOpenFailure::NoPinnedCertificate => "no_pinned_certificate",
            RdpOpenFailure::CredentialsUnavailable => "credentials_unavailable",
            RdpOpenFailure::ServerCertificateMismatch => "server_certificate_mismatch",
            RdpOpenFailure::TlsFailed => "tls_failed",
            RdpOpenFailure::ConnectionFailed => "connection_failed",
            RdpOpenFailure::SessionFailed => "session_failed",
            RdpOpenFailure::Internal => "internal",
        }
    }

    /// Read an `error` field. Exact match only; `None` for anything else.
    pub fn parse(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.as_str() == code)
    }

    /// Read an `error` field that came from the proxy: an absent value or
    /// one that is not a code is [`RdpOpenFailure::Internal`].
    pub fn from_wire(code: Option<&str>) -> Self {
        code.and_then(Self::parse)
            .unwrap_or(RdpOpenFailure::Internal)
    }
}

/// Why the SSH proxy could not open a session or carry out a one-shot
/// operation (host key fetch, public key push, key authentication
/// test), as a closed set.
///
/// The proxy answers a failed `SshSessionOpen`, `SshFetchHostKey`,
/// `SshPushPublicKey` or `SshTestKeyAuth` with `error: Some(code)`,
/// where `code` is [`SshOpenFailure::as_str`]. The field is a string for
/// wire compatibility, but only these codes are written to it. The text
/// of the underlying error (a russh error, something the target sent)
/// stays in the `vauban-proxy-ssh` log.
///
/// The receiver reads the field with [`SshOpenFailure::parse`]. A value
/// that is not a code is not trusted as text: it is treated as
/// [`SshOpenFailure::Internal`]. In particular a text that mentions a
/// host key does not mark the asset as mismatching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SshOpenFailure {
    /// The proxy's own access check refused the session.
    AccessDenied,
    /// The proxy is draining and takes no new session.
    Draining,
    /// The asset has no pinned host key.
    NoPinnedHostKey,
    /// The proxy could not obtain the credentials of the target.
    CredentialsUnavailable,
    /// The target presented a host key other than the pinned one.
    HostKeyMismatch,
    /// The target presented a host certificate, which is never accepted.
    HostCertificateRefused,
    /// The target refused the credentials.
    AuthenticationFailed,
    /// The connection to the target failed or was lost.
    ConnectionFailed,
    /// The SSH exchange failed after authentication (channel, PTY, shell).
    SessionFailed,
    /// A command run on the target for the bastion exited with an error
    /// (installing a public key). Its output stays in the proxy log.
    RemoteCommandFailed,
    /// Anything else, including a value that is not one of these codes.
    Internal,
}

impl SshOpenFailure {
    pub const ALL: [SshOpenFailure; 11] = [
        SshOpenFailure::AccessDenied,
        SshOpenFailure::Draining,
        SshOpenFailure::NoPinnedHostKey,
        SshOpenFailure::CredentialsUnavailable,
        SshOpenFailure::HostKeyMismatch,
        SshOpenFailure::HostCertificateRefused,
        SshOpenFailure::AuthenticationFailed,
        SshOpenFailure::ConnectionFailed,
        SshOpenFailure::SessionFailed,
        SshOpenFailure::RemoteCommandFailed,
        SshOpenFailure::Internal,
    ];

    /// The code written to the `error` field.
    pub const fn as_str(self) -> &'static str {
        match self {
            SshOpenFailure::AccessDenied => "access_denied",
            SshOpenFailure::Draining => "draining",
            SshOpenFailure::NoPinnedHostKey => "no_pinned_host_key",
            SshOpenFailure::CredentialsUnavailable => "credentials_unavailable",
            SshOpenFailure::HostKeyMismatch => "host_key_mismatch",
            SshOpenFailure::HostCertificateRefused => "host_certificate_refused",
            SshOpenFailure::AuthenticationFailed => "authentication_failed",
            SshOpenFailure::ConnectionFailed => "connection_failed",
            SshOpenFailure::SessionFailed => "session_failed",
            SshOpenFailure::RemoteCommandFailed => "remote_command_failed",
            SshOpenFailure::Internal => "internal",
        }
    }

    /// Read an `error` field. Exact match only; `None` for anything else.
    pub fn parse(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.as_str() == code)
    }

    /// Read an `error` field that came from the proxy: an absent value or
    /// one that is not a code is [`SshOpenFailure::Internal`].
    pub fn from_wire(code: Option<&str>) -> Self {
        code.and_then(Self::parse)
            .unwrap_or(SshOpenFailure::Internal)
    }
}

/// Where an SFTP mandate was issued from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SftpIssuedFrom {
    /// From an open SSH terminal page.
    Terminal,
    /// From the row of the asset in the asset list.
    AssetList,
}

impl SftpIssuedFrom {
    pub const ALL: [SftpIssuedFrom; 2] = [SftpIssuedFrom::Terminal, SftpIssuedFrom::AssetList];

    /// The value stored in `sftp_mandates.issued_from`.
    pub const fn as_str(self) -> &'static str {
        match self {
            SftpIssuedFrom::Terminal => "terminal",
            SftpIssuedFrom::AssetList => "asset_list",
        }
    }

    /// Exact match only.
    pub fn parse(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == code)
    }
}

/// Why vauban-access did not issue an SFTP mandate, as a closed set.
///
/// Returned to vauban-web, which shows a constant sentence per code. The
/// proxy never sees this: a refused *resolution* has no reason at all
/// ([`AccessResponse::SftpMandateRefused`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SftpMandateDenial {
    /// No active access rule grants `sftp` to this user for this asset.
    NotAllowed,
    /// The rule requires an approval and none is valid for `sftp`.
    ApprovalRequired,
    /// The asset is not an SSH asset.
    AssetNotSsh,
    /// The asset has no pinned SSH host key.
    NoPinnedHostKey,
    /// The request was malformed (identifier, address, hash).
    BadRequest,
    /// Database or internal failure. Fail closed.
    Internal,
}

impl SftpMandateDenial {
    pub const ALL: [SftpMandateDenial; 6] = [
        SftpMandateDenial::NotAllowed,
        SftpMandateDenial::ApprovalRequired,
        SftpMandateDenial::AssetNotSsh,
        SftpMandateDenial::NoPinnedHostKey,
        SftpMandateDenial::BadRequest,
        SftpMandateDenial::Internal,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            SftpMandateDenial::NotAllowed => "not_allowed",
            SftpMandateDenial::ApprovalRequired => "approval_required",
            SftpMandateDenial::AssetNotSsh => "asset_not_ssh",
            SftpMandateDenial::NoPinnedHostKey => "no_pinned_host_key",
            SftpMandateDenial::BadRequest => "bad_request",
            SftpMandateDenial::Internal => "internal",
        }
    }

    /// Exact match only.
    pub fn parse(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == code)
    }
}

/// Why an SFTP connection ended, as a closed set.
///
/// Written by the proxy in [`Message::SftpSessionClosed`] and on the
/// synthetic closing lines of the journal. Persisted by vauban-web as
/// the termination reason. The text of an error never chooses the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SftpCloseCause {
    /// The client closed the connection.
    ClientClosed,
    /// The target closed the connection.
    TargetClosed,
    /// The connection deadline (rule, approval, session duration) passed.
    Deadline,
    /// The periodic access re-check was refused.
    AccessRevoked,
    /// The mandate was revoked.
    MandateRevoked,
    /// An operator, or a revocation seen by vauban-web, closed the session.
    Terminated,
    /// The journal could not be written: the transfer is stopped.
    JournalLost,
    /// A bound of the listener or of the decoder was reached.
    BoundExceeded,
    /// The second hop could not be opened or failed.
    TargetFailed,
    /// The proxy is shutting down.
    ProxyShutdown,
    /// Anything else. Fail closed.
    Internal,
    /// The target did not present the pinned host key: refused before any
    /// secret left. Appended at END.
    HostKeyMismatch,
}

impl SftpCloseCause {
    pub const ALL: [SftpCloseCause; 12] = [
        SftpCloseCause::ClientClosed,
        SftpCloseCause::TargetClosed,
        SftpCloseCause::Deadline,
        SftpCloseCause::AccessRevoked,
        SftpCloseCause::MandateRevoked,
        SftpCloseCause::Terminated,
        SftpCloseCause::JournalLost,
        SftpCloseCause::BoundExceeded,
        SftpCloseCause::TargetFailed,
        SftpCloseCause::ProxyShutdown,
        SftpCloseCause::Internal,
        SftpCloseCause::HostKeyMismatch,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            SftpCloseCause::ClientClosed => "client_closed",
            SftpCloseCause::TargetClosed => "target_closed",
            SftpCloseCause::Deadline => "deadline",
            SftpCloseCause::AccessRevoked => "access_revoked",
            SftpCloseCause::MandateRevoked => "mandate_revoked",
            SftpCloseCause::Terminated => "terminated",
            SftpCloseCause::JournalLost => "journal_lost",
            SftpCloseCause::BoundExceeded => "bound_exceeded",
            SftpCloseCause::TargetFailed => "target_failed",
            SftpCloseCause::ProxyShutdown => "proxy_shutdown",
            SftpCloseCause::Internal => "internal",
            SftpCloseCause::HostKeyMismatch => "host_key_mismatch",
        }
    }

    /// Exact match only.
    pub fn parse(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == code)
    }

    /// A value that came over a pipe: anything that is not a code is
    /// [`SftpCloseCause::Internal`].
    pub fn from_wire(code: Option<&str>) -> Self {
        code.and_then(Self::parse)
            .unwrap_or(SftpCloseCause::Internal)
    }
}

/// What vauban-access returns to the proxy for an accepted SFTP secret.
///
/// Carries no clear credential: the asset secrets are vault ciphertexts,
/// decrypted by the proxy through vauban-vault as for a terminal.
#[derive(Clone, Serialize, Deserialize)]
pub struct SftpMandateResolution {
    /// Public identifier of the mandate.
    pub mandate_uuid: String,
    /// Session identifier of this connection (the `proxy_sessions` row
    /// inserted by vauban-access).
    pub session_id: String,
    /// Owner of the mandate.
    pub user_uuid: String,
    /// Target asset.
    pub asset_uuid: String,
    /// Target host, read from the asset row.
    pub asset_host: String,
    /// Target port, read from the asset row.
    pub asset_port: u16,
    /// SSH username on the target.
    pub username: String,
    /// `"password"` or `"ssh_key"`.
    pub auth_type: String,
    pub password_ciphertext: Option<String>,
    pub private_key_ciphertext: Option<String>,
    pub passphrase_ciphertext: Option<String>,
    /// Pinned host key of the asset, OpenSSH format.
    pub expected_host_key: Option<String>,
    /// One-shot `SessionToken` for the supervisor broker.
    pub session_token: Vec<u8>,
    /// Unix seconds after which the connection must be closed, if any.
    pub connection_deadline: Option<i64>,
}

impl std::fmt::Debug for SftpMandateResolution {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SftpMandateResolution")
            .field("mandate_uuid", &self.mandate_uuid)
            .field("session_id", &self.session_id)
            .field("user_uuid", &self.user_uuid)
            .field("asset_uuid", &self.asset_uuid)
            .field("asset_host", &self.asset_host)
            .field("asset_port", &self.asset_port)
            .field("username", &self.username)
            .field("auth_type", &self.auth_type)
            .field("ciphertexts", &"[REDACTED]")
            .field("session_token", &"[REDACTED]")
            .field("connection_deadline", &self.connection_deadline)
            .finish()
    }
}

/// One address the SFTP listener answers to. No secret, no hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SftpMandateAddress {
    pub mandate_uuid: String,
    /// Canonical textual form of the address.
    pub ip: String,
    /// Unix seconds: end of the opening window.
    pub window_ends_at: i64,
}

// ---------------------------------------------------------------------------
// SQL listener (mandates, transports, channels)
// ---------------------------------------------------------------------------

/// How a SQL asset is reached. A closed set: the same three values for
/// the web interface, the API, the stored rows and the pipes. Nothing
/// falls back from one to another, and there is no plain TCP route.
///
/// Wire: encoded by position. Append, never insert, never reorder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DbRouteMode {
    /// TCP from the bastion to the engine, then verified TLS.
    DirectTls,
    /// Through an SSH gateway asset, then verified TLS to the engine
    /// inside the channel.
    SshTls,
    /// Through an SSH gateway asset to `127.0.0.1` or `::1` of that
    /// host, without SQL TLS. The gateway is the trust boundary.
    SshLoopback,
}

impl DbRouteMode {
    pub const ALL: [DbRouteMode; 3] = [
        DbRouteMode::DirectTls,
        DbRouteMode::SshTls,
        DbRouteMode::SshLoopback,
    ];

    /// The value stored in `assets.db_route_mode`.
    pub const fn as_str(self) -> &'static str {
        match self {
            DbRouteMode::DirectTls => "direct_tls",
            DbRouteMode::SshTls => "ssh_tls",
            DbRouteMode::SshLoopback => "ssh_loopback",
        }
    }

    /// Exact match only. An unknown mode is no mode: the route is
    /// invalid, it is not read as another one.
    pub fn parse(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == code)
    }

    /// True when the route goes through an SSH gateway asset.
    pub const fn uses_gateway(self) -> bool {
        !matches!(self, DbRouteMode::DirectTls)
    }

    /// True when the connection to the engine is under verified TLS.
    pub const fn uses_sql_tls(self) -> bool {
        !matches!(self, DbRouteMode::SshLoopback)
    }
}

/// Why vauban-access refused to issue a SQL mandate. A closed set: the
/// web interface maps each value to a message; nothing else leaves
/// vauban-access.
///
/// Wire: encoded by position. Append, never insert, never reorder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DbMandateDenial {
    /// No active access rule grants this engine to this user for this
    /// asset.
    NotAllowed,
    /// The rule requires an approval and none is valid for this engine.
    ApprovalRequired,
    /// The asset is not a SQL asset of a served engine.
    AssetNotSql,
    /// The route of the asset cannot be used: unknown mode, missing or
    /// deleted gateway, gateway without a pinned host key, missing TLS
    /// name.
    RouteInvalid,
    /// The request itself is malformed (identifier, address, prefix).
    BadRequest,
    /// vauban-access could not decide. Nothing was issued.
    Internal,
}

impl DbMandateDenial {
    pub const ALL: [DbMandateDenial; 6] = [
        DbMandateDenial::NotAllowed,
        DbMandateDenial::ApprovalRequired,
        DbMandateDenial::AssetNotSql,
        DbMandateDenial::RouteInvalid,
        DbMandateDenial::BadRequest,
        DbMandateDenial::Internal,
    ];

    /// Stable code, for the logs and the audit trail.
    pub const fn as_str(self) -> &'static str {
        match self {
            DbMandateDenial::NotAllowed => "not_allowed",
            DbMandateDenial::ApprovalRequired => "approval_required",
            DbMandateDenial::AssetNotSql => "asset_not_sql",
            DbMandateDenial::RouteInvalid => "route_invalid",
            DbMandateDenial::BadRequest => "bad_request",
            DbMandateDenial::Internal => "internal",
        }
    }
}

/// What vauban-access returns to the proxy for an accepted SQL mandate
/// secret: one SSH transport is authenticated. It names no destination
/// and carries no credential; each channel is authorized on its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbTransportResolution {
    /// Public identifier of the mandate.
    pub mandate_uuid: String,
    /// Identifier of this transport (the `db_transports` row inserted
    /// by vauban-access).
    pub transport_id: String,
    /// Owner of the mandate.
    pub user_uuid: String,
    /// SQL asset the mandate names.
    pub asset_uuid: String,
    /// `mysql` or `postgres`.
    pub protocol: String,
    /// Unix seconds after which the transport must be closed, if any.
    /// Fixed when the transport opens: a channel opened later never
    /// moves it.
    pub transport_deadline: Option<i64>,
}

/// One file of a recording and its BLAKE3 digest (hex).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedFile {
    /// Relative to the folder of the recording.
    pub name: String,
    pub blake3: String,
}

/// Who pushes a key or tests one, and on which asset, with the token
/// vauban-access signed for it (the one the supervisor connected with).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshOperationCaller {
    pub user_uuid: String,
    pub asset_uuid: String,
    pub session_token: Vec<u8>,
}

impl std::fmt::Debug for SshOperationCaller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshOperationCaller")
            .field("user_uuid", &self.user_uuid)
            .field("asset_uuid", &self.asset_uuid)
            .field("session_token", &"[REDACTED]")
            .finish()
    }
}

/// The SSH gateway of a routed SQL asset, as the proxy needs it to
/// open the hop. Carries no clear credential: vault ciphertexts only.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbGatewayAccess {
    /// The SSH asset used as a gateway.
    pub asset_uuid: String,
    /// SSH username on the gateway.
    pub username: String,
    /// `"password"` or `"ssh_key"`.
    pub auth_type: String,
    pub password_ciphertext: Option<String>,
    pub private_key_ciphertext: Option<String>,
    pub passphrase_ciphertext: Option<String>,
    /// Pinned host key of the gateway, OpenSSH format. Never learned
    /// from what the gateway presents.
    pub expected_host_key: String,
}

impl std::fmt::Debug for DbGatewayAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbGatewayAccess")
            .field("asset_uuid", &self.asset_uuid)
            .field("username", &self.username)
            .field("auth_type", &self.auth_type)
            .field("ciphertexts", &"[REDACTED]")
            .finish()
    }
}

/// What vauban-access returns to the proxy for one authorized SQL
/// channel: everything needed to open one connection to the engine,
/// and nothing the client chose.
///
/// `broker_host` and `broker_port` are where the supervisor connects:
/// the engine itself on a direct route, the SSH gateway otherwise.
/// `sql_host` and `sql_port` are the destination as the last hop sees
/// it. On a direct route the two pairs are equal.
///
/// Carries no clear credential: vault ciphertexts only.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbChannelResolution {
    pub mandate_uuid: String,
    pub transport_id: String,
    /// Session identifier of this SQL connection (the `proxy_sessions`
    /// row inserted by vauban-access).
    pub session_id: String,
    pub user_uuid: String,
    pub asset_uuid: String,
    /// `mysql` or `postgres`.
    pub protocol: String,
    pub route_mode: DbRouteMode,
    /// Revision of the asset's route this authorization was read at.
    pub route_revision: u32,
    /// TCP endpoint the supervisor connects to.
    pub broker_host: String,
    pub broker_port: u16,
    /// Destination of the SQL connection, from the last hop.
    pub sql_host: String,
    pub sql_port: u16,
    /// Name the engine's certificate must carry. Absent on
    /// [`DbRouteMode::SshLoopback`], which has no SQL TLS.
    pub tls_server_name: Option<String>,
    /// CA of the asset, PEM. When present it is the only trust root.
    pub tls_ca_pem: Option<String>,
    /// SHA-256 of the leaf certificate, an extra condition, never a
    /// substitute for the chain or the name.
    pub tls_cert_pin: Option<String>,
    /// SQL role of the asset. The role a client names is compared with
    /// it; another one is refused.
    pub sql_role: String,
    /// Initial database, when the asset names one.
    pub sql_database: Option<String>,
    /// Password of the SQL role, vault ciphertext.
    pub sql_password_ciphertext: Option<String>,
    /// The SSH gateway. Present exactly when the route uses one.
    pub gateway: Option<DbGatewayAccess>,
    /// One-shot `SessionToken` for the supervisor broker.
    pub session_token: Vec<u8>,
    /// Unix seconds after which the connection must be closed, if any.
    pub session_deadline: Option<i64>,
}

impl DbChannelResolution {
    /// True when the fields that depend on the route are present and
    /// absent as that route requires. A resolution that fails this is
    /// refused by the proxy: nothing is completed from a default.
    pub fn is_consistent(&self) -> bool {
        let gateway_ok = self.gateway.is_some() == self.route_mode.uses_gateway();
        let tls_ok = if self.route_mode.uses_sql_tls() {
            self.tls_server_name
                .as_deref()
                .is_some_and(|n| !n.is_empty())
        } else {
            self.tls_server_name.is_none()
                && self.tls_ca_pem.is_none()
                && self.tls_cert_pin.is_none()
        };
        let endpoints_ok = match self.route_mode {
            DbRouteMode::DirectTls => {
                self.broker_host == self.sql_host && self.broker_port == self.sql_port
            }
            DbRouteMode::SshTls => true,
            DbRouteMode::SshLoopback => self.sql_host == "127.0.0.1" || self.sql_host == "::1",
        };
        gateway_ok && tls_ok && endpoints_ok
    }
}

impl std::fmt::Debug for DbChannelResolution {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbChannelResolution")
            .field("mandate_uuid", &self.mandate_uuid)
            .field("transport_id", &self.transport_id)
            .field("session_id", &self.session_id)
            .field("user_uuid", &self.user_uuid)
            .field("asset_uuid", &self.asset_uuid)
            .field("protocol", &self.protocol)
            .field("route_mode", &self.route_mode)
            .field("route_revision", &self.route_revision)
            .field("broker_host", &self.broker_host)
            .field("broker_port", &self.broker_port)
            .field("sql_host", &self.sql_host)
            .field("sql_port", &self.sql_port)
            .field("tls_server_name", &self.tls_server_name)
            .field("sql_role", &self.sql_role)
            .field("gateway", &self.gateway)
            .field("ciphertexts", &"[REDACTED]")
            .field("session_token", &"[REDACTED]")
            .field("session_deadline", &self.session_deadline)
            .finish()
    }
}

/// Why a transport of the SQL listener ended, as a closed set.
///
/// A transport is one SSH connection of a SQL client. The proxy names
/// the cause when it reports the closure to vauban-access, which
/// writes it on the row, and to vauban-web. The text of an error never
/// chooses the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DbCloseCause {
    /// The client closed its SSH connection.
    ClientClosed,
    /// The transport carried no SQL connection for longer than
    /// `[ssh.database].transport_idle_minutes`.
    Idle,
    /// The deadline fixed when the transport opened has passed.
    Deadline,
    /// Its mandate was revoked.
    MandateRevoked,
    /// A bound of the listener was reached, or the client asked for
    /// something the listener does not serve.
    BoundExceeded,
    /// The proxy is shutting down.
    ProxyShutdown,
    /// The proxy that held it is gone: closed on its behalf.
    ProxyGone,
    /// Anything else. Fail closed.
    Internal,
}

impl DbCloseCause {
    pub const ALL: [DbCloseCause; 8] = [
        DbCloseCause::ClientClosed,
        DbCloseCause::Idle,
        DbCloseCause::Deadline,
        DbCloseCause::MandateRevoked,
        DbCloseCause::BoundExceeded,
        DbCloseCause::ProxyShutdown,
        DbCloseCause::ProxyGone,
        DbCloseCause::Internal,
    ];

    /// Stable code, as stored in `db_transports.close_cause`.
    pub const fn as_str(self) -> &'static str {
        match self {
            DbCloseCause::ClientClosed => "client_closed",
            DbCloseCause::Idle => "idle",
            DbCloseCause::Deadline => "deadline",
            DbCloseCause::MandateRevoked => "mandate_revoked",
            DbCloseCause::BoundExceeded => "bound_exceeded",
            DbCloseCause::ProxyShutdown => "proxy_shutdown",
            DbCloseCause::ProxyGone => "proxy_gone",
            DbCloseCause::Internal => "internal",
        }
    }
}

/// Why a SQL connection ended, as a closed set.
///
/// A SQL connection is one channel of a transport, with its own
/// upstream connection. The proxy names how it ended when it reports
/// it to vauban-web, which writes the row. The text of an error never
/// chooses the code.
///
/// Wire: encoded by position. Append, never insert, never reorder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DbSessionEnd {
    /// The client closed its connection.
    ClientClosed,
    /// The engine closed the connection.
    EngineClosed,
    /// The route to the engine was not established: token, credential
    /// of the gateway, socket, host key, TLS.
    RouteRefused,
    /// The engine or its adapter refused the connection: no adapter
    /// for the protocol, sign-in refused, a request the adapter does
    /// not serve.
    EngineRefused,
    /// The deadline of the connection has passed.
    Deadline,
    /// vauban-web asked for it: a supervisor, the policy, the sweep.
    Terminated,
    /// The transport that carried it ended.
    TransportClosed,
    /// The journal of the connection could not be written.
    JournalLost,
    /// Anything else. Fail closed.
    Internal,
    /// The gateway did not present its pinned host key: refused before any
    /// secret left. Appended at END.
    GatewayIdentityRefused,
    /// The certificate of the engine is not the one its asset expects
    /// (chain, name or pin): refused before the sign-in. Appended at END.
    EngineIdentityRefused,
}

impl DbSessionEnd {
    pub const ALL: [DbSessionEnd; 11] = [
        DbSessionEnd::ClientClosed,
        DbSessionEnd::EngineClosed,
        DbSessionEnd::RouteRefused,
        DbSessionEnd::EngineRefused,
        DbSessionEnd::Deadline,
        DbSessionEnd::Terminated,
        DbSessionEnd::TransportClosed,
        DbSessionEnd::JournalLost,
        DbSessionEnd::Internal,
        DbSessionEnd::GatewayIdentityRefused,
        DbSessionEnd::EngineIdentityRefused,
    ];

    /// Stable code, for the row and the logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            DbSessionEnd::ClientClosed => "client_closed",
            DbSessionEnd::EngineClosed => "engine_closed",
            DbSessionEnd::RouteRefused => "route_refused",
            DbSessionEnd::EngineRefused => "engine_refused",
            DbSessionEnd::Deadline => "deadline",
            DbSessionEnd::Terminated => "terminated",
            DbSessionEnd::TransportClosed => "transport_closed",
            DbSessionEnd::JournalLost => "journal_lost",
            DbSessionEnd::Internal => "internal",
            DbSessionEnd::GatewayIdentityRefused => "gateway_identity_refused",
            DbSessionEnd::EngineIdentityRefused => "engine_identity_refused",
        }
    }

    /// True when the connection never served, or stopped serving,
    /// because something failed: the row is `failed`, not
    /// `disconnected`.
    pub const fn is_failure(self) -> bool {
        matches!(
            self,
            DbSessionEnd::RouteRefused
                | DbSessionEnd::EngineRefused
                | DbSessionEnd::JournalLost
                | DbSessionEnd::Internal
                | DbSessionEnd::GatewayIdentityRefused
                | DbSessionEnd::EngineIdentityRefused
        )
    }
}

/// One address the SQL listener answers to. No secret, no hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbMandateAddress {
    pub mandate_uuid: String,
    /// Canonical textual form of the address.
    pub ip: String,
    /// Unix seconds: end of the opening window.
    pub window_ends_at: i64,
}

/// Why the NLA leg of an RDP session failed, as a closed set.
///
/// The proxy classifies a failure into one of these and sends it in
/// [`Message::RdpSessionOpenFailed`]. Nothing else about the failure
/// crosses the IPC boundary: no password, no ticket, no byte of the
/// exchange, and no text written by the KDC or the target. The free-text
/// detail stays in the `vauban-proxy-rdp` log, keyed by session id.
///
/// Wire: bincode encodes the variant by index, so reasons are APPENDED.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RdpAuthFailure {
    /// No KDC of the realm answered (connect, timeout, I/O).
    KdcUnreachable,
    /// The KDC or the target refused the request for clock skew.
    ClockSkew,
    /// The KDC refused the pre-authentication: wrong password.
    PreAuthFailed,
    /// The KDC does not know the account.
    ClientPrincipalUnknown,
    /// The KDC does not know `TERMSRV/<fqdn>`.
    ServicePrincipalUnknown,
    /// The target refused a Restricted Admin logon.
    RestrictedAdminRefused,
    /// The target did not complete a Kerberos-only negotiation.
    KerberosPackageRefused,
    /// The realm is not in the supervisor `[auth.kerberos]` table.
    RealmNotConfigured,
    /// The NTLM policy forbids an NTLM session.
    NtlmForbidden,
    /// Anything the proxy could not classify.
    Other,
    /// The account is exempt from Kerberos pre-authentication.
    PreAuthNotRequired,
    /// The asset domain is missing or is not the DNS name of a realm.
    RealmInvalid,
    /// The account is disabled, locked out or outside its logon hours.
    AccountDisabledOrLocked,
    /// The password of the account has expired.
    PasswordExpired,
    /// The KDC offers no encryption type the proxy supports (AES).
    EncryptionTypeUnsupported,
    /// Kerberos brokering is disabled in the supervisor, or the proxy has
    /// no broker channel.
    KerberosBrokerUnavailable,
    /// The target refused the credentials (NLA logon failure).
    CredentialsRejected,
    /// The security negotiation did not end in NLA: the target refused
    /// it, selected TLS-only security, or (Restricted Admin) did not
    /// announce support for the mode. No credential was sent.
    NegotiationRefused,
    /// The KDC issued the tickets, then the bastion refused a token of
    /// the target: its Kerberos answer or its SPNEGO mechListMIC.
    TargetTokenRejected,
    /// The target refused a Remote Credential Guard logon.
    RemoteGuardRefused,
}

impl RdpAuthFailure {
    /// Every reason, in wire order.
    pub const ALL: [RdpAuthFailure; 20] = [
        RdpAuthFailure::KdcUnreachable,
        RdpAuthFailure::ClockSkew,
        RdpAuthFailure::PreAuthFailed,
        RdpAuthFailure::ClientPrincipalUnknown,
        RdpAuthFailure::ServicePrincipalUnknown,
        RdpAuthFailure::RestrictedAdminRefused,
        RdpAuthFailure::KerberosPackageRefused,
        RdpAuthFailure::RealmNotConfigured,
        RdpAuthFailure::NtlmForbidden,
        RdpAuthFailure::Other,
        RdpAuthFailure::PreAuthNotRequired,
        RdpAuthFailure::RealmInvalid,
        RdpAuthFailure::AccountDisabledOrLocked,
        RdpAuthFailure::PasswordExpired,
        RdpAuthFailure::EncryptionTypeUnsupported,
        RdpAuthFailure::KerberosBrokerUnavailable,
        RdpAuthFailure::CredentialsRejected,
        RdpAuthFailure::NegotiationRefused,
        RdpAuthFailure::TargetTokenRejected,
        RdpAuthFailure::RemoteGuardRefused,
    ];

    /// Stable machine name, for audit details and logs. `[a-z_]` only, so
    /// it can be placed in a JSON string without escaping.
    pub const fn as_str(&self) -> &'static str {
        match self {
            RdpAuthFailure::KdcUnreachable => "kdc_unreachable",
            RdpAuthFailure::ClockSkew => "clock_skew",
            RdpAuthFailure::PreAuthFailed => "pre_auth_failed",
            RdpAuthFailure::ClientPrincipalUnknown => "client_principal_unknown",
            RdpAuthFailure::ServicePrincipalUnknown => "service_principal_unknown",
            RdpAuthFailure::RestrictedAdminRefused => "restricted_admin_refused",
            RdpAuthFailure::KerberosPackageRefused => "kerberos_package_refused",
            RdpAuthFailure::RealmNotConfigured => "realm_not_configured",
            RdpAuthFailure::NtlmForbidden => "ntlm_forbidden",
            RdpAuthFailure::Other => "other",
            RdpAuthFailure::PreAuthNotRequired => "pre_auth_not_required",
            RdpAuthFailure::RealmInvalid => "realm_invalid",
            RdpAuthFailure::AccountDisabledOrLocked => "account_disabled_or_locked",
            RdpAuthFailure::PasswordExpired => "password_expired",
            RdpAuthFailure::EncryptionTypeUnsupported => "encryption_type_unsupported",
            RdpAuthFailure::KerberosBrokerUnavailable => "kerberos_broker_unavailable",
            RdpAuthFailure::CredentialsRejected => "credentials_rejected",
            RdpAuthFailure::NegotiationRefused => "negotiation_refused",
            RdpAuthFailure::TargetTokenRejected => "target_token_rejected",
            RdpAuthFailure::RemoteGuardRefused => "remote_guard_refused",
        }
    }
}

/// NLA authentication mode for an RDP asset (CredSSP leg).
///
/// Stored in `assets.connection_config.rdp_auth_mode` as its canonical wire
/// string (`ntlm` | `kerberos_restricted_admin` | `kerberos` |
/// `kerberos_remote_guard`), threaded through
/// `Message::RdpSessionOpen` down to the RDP proxy's CredSSP sequence.
///
/// - `Ntlm` (default): CredSSP + NTLMv2, credentials delegated in
///   TSCredentials (current behavior, unchanged).
/// - `KerberosRestrictedAdmin`: CredSSP + Kerberos with the
///   `RESTRICTED_ADMIN_MODE_REQUIRED` nego flag and credential-less
///   TSCredentials (the password never leaves the proxy; it is only used
///   in-memory for the AS-REQ pre-authentication). Reserved to accounts
///   that are local administrators of the target.
/// - `Kerberos`: CredSSP + Kerberos with regular TSCredentials. No NTLM
///   on the wire (no relay, no offline-crackable challenge/response), for
///   any domain account. The password IS delegated to the target, exactly
///   as in `Ntlm`: this mode removes NTLM, not the delegation.
///
/// - `KerberosRemoteGuard`: CredSSP + Kerberos with the
///   `REDIRECTED_AUTHENTICATION_MODE_REQUIRED` nego flag and Remote
///   Credential Guard TSCredentials. The target receives a service ticket
///   and a TGT whose key stays in the proxy; the password never leaves
///   the proxy. For any domain account. What the target may then do on
///   the network as the user is [`RemoteGuardOutboundIdentity`].
///
/// No Kerberos mode ever falls back to NTLM.
///
/// Wire: bincode encodes the variant by index, so new modes are APPENDED.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum RdpAuthMode {
    #[default]
    Ntlm,
    KerberosRestrictedAdmin,
    Kerberos,
    KerberosRemoteGuard,
}

impl RdpAuthMode {
    /// Every mode, in wire order.
    pub const ALL: [RdpAuthMode; 4] = [
        RdpAuthMode::Ntlm,
        RdpAuthMode::KerberosRestrictedAdmin,
        RdpAuthMode::Kerberos,
        RdpAuthMode::KerberosRemoteGuard,
    ];

    /// Canonical wire/storage form (JSON `connection_config.rdp_auth_mode`).
    pub fn as_str(&self) -> &'static str {
        match self {
            RdpAuthMode::Ntlm => "ntlm",
            RdpAuthMode::KerberosRestrictedAdmin => "kerberos_restricted_admin",
            RdpAuthMode::Kerberos => "kerberos",
            RdpAuthMode::KerberosRemoteGuard => "kerberos_remote_guard",
        }
    }

    /// Parse the canonical wire form. Unknown strings yield `None` so
    /// callers decide their own failure posture (web handlers fail-closed).
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ntlm" => Some(RdpAuthMode::Ntlm),
            "kerberos_restricted_admin" => Some(RdpAuthMode::KerberosRestrictedAdmin),
            "kerberos" => Some(RdpAuthMode::Kerberos),
            "kerberos_remote_guard" => Some(RdpAuthMode::KerberosRemoteGuard),
            _ => None,
        }
    }

    /// Whether this mode authenticates through Kerberos, and therefore
    /// needs a KDC, a fully-qualified target name and a DNS-form domain
    /// (see [`crate::kerberos::normalize_realm`]). Exhaustive on purpose:
    /// a new mode must state which side it is on.
    pub const fn uses_kerberos(&self) -> bool {
        match self {
            RdpAuthMode::Ntlm => false,
            RdpAuthMode::KerberosRestrictedAdmin
            | RdpAuthMode::Kerberos
            | RdpAuthMode::KerberosRemoteGuard => true,
        }
    }

    /// Whether the target receives the account password in TSCredentials.
    /// `false` for Restricted Admin (credential-less CredSSP) and for
    /// Remote Credential Guard (a ticket and a keyless TGT instead).
    pub const fn delegates_password(&self) -> bool {
        match self {
            RdpAuthMode::Ntlm | RdpAuthMode::Kerberos => true,
            RdpAuthMode::KerberosRestrictedAdmin | RdpAuthMode::KerberosRemoteGuard => false,
        }
    }

    /// Whether this mode is Remote Credential Guard: the only mode whose
    /// session keeps a channel on which the target asks the proxy for
    /// Kerberos operations.
    pub const fn is_remote_guard(&self) -> bool {
        match self {
            RdpAuthMode::KerberosRemoteGuard => true,
            RdpAuthMode::Ntlm | RdpAuthMode::KerberosRestrictedAdmin | RdpAuthMode::Kerberos => {
                false
            }
        }
    }
}

/// SMTP transport encryption mode (Issue #10 / sealed mailer provision).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SmtpEncryption {
    /// Connect on the plain port (e.g. 587), then upgrade with STARTTLS.
    Starttls,
    /// Connect with TLS from byte 0 (e.g. port 465).
    Tls,
    /// No transport encryption (development only).
    Plaintext,
}

/// Service identifier for routing messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Service {
    Supervisor,
    Web,
    Auth,
    Access,
    Vault,
    Audit,
    ProxySsh,
    ProxyRdp,
    /// IACS tunnel proxy. Hosts the russh sshd that EWS hosts connect
    /// to with `ssh -L`, and brokers the upstream TCP connection to
    /// the industrial asset (`asset.hostname:asset.port`) via the
    /// supervisor's SCM_RIGHTS broker. See
    /// `docs/technical/Vauban_IACS_Proxy_Architecture_EN(1.1).md`.
    ProxyIacs,
    /// Sealed SMTP outbox drainer (Issue #10 Lot B). Receives brokered
    /// TCP sockets for the configured relay via SCM_RIGHTS; zero peer
    /// TOPOLOGY edges (supervisor control channel + fd socketpair only).
    Mailer,
    /// MCP L7 proxy (Streamable HTTP). Discriminant 10 — append only.
    ProxyMcp,
    /// SQL proxy. Hosts the russh sshd that SQL clients open their
    /// tunnel on, speaks MySQL and PostgreSQL to them, and reaches the
    /// database over a socket the supervisor brokers. Discriminant 11
    /// — append only.
    ProxyDb,
}

impl Service {
    /// Stable on-the-wire discriminant used by `shared::session_token` to
    /// bind a [`SessionToken`](crate::session_token::SessionToken) to its
    /// target service. Values MUST stay frozen across releases; appending
    /// a new service is fine, renumbering an existing one is a wire
    /// break.
    pub const fn as_token_discriminant(self) -> u8 {
        match self {
            Service::Supervisor => 0,
            Service::Web => 1,
            Service::Auth => 2,
            Service::Access => 3,
            Service::Vault => 4,
            Service::Audit => 5,
            Service::ProxySsh => 6,
            Service::ProxyRdp => 7,
            Service::ProxyIacs => 8,
            Service::Mailer => 9,
            Service::ProxyMcp => 10,
            Service::ProxyDb => 11,
        }
    }
}

/// Control messages between supervisor and services.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ControlMessage {
    /// Request to drain: stop accepting new requests.
    Drain,

    /// Response: service is now idle.
    DrainComplete { pending_requests: u32 },

    /// Heartbeat request from supervisor.
    Ping { seq: u64 },

    /// Heartbeat response from service.
    Pong { seq: u64, stats: ServiceStats },

    /// Immediate shutdown requested.
    Shutdown,
}

/// Service health statistics reported in Pong messages.
///
/// `#[serde(default)]` fills a missing JSON field with zero. Bincode has no
/// missing-field signal: a Pong minted by an older leaf simply ends before
/// `audit_events_dropped`, and [`deserialize_u64_missing_as_zero`] turns that
/// end-of-input into zero during a mixed restart. A complete payload still
/// encodes the field (the frozen layout does not change).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceStats {
    pub uptime_secs: u64,
    pub requests_processed: u64,
    pub requests_failed: u64,
    pub active_connections: u32,
    pub pending_requests: u32,
    /// IACS: count of recording ack timeouts (5s ceiling).
    pub recording_ack_timeouts: u64,
    /// IACS: ack oneshot dropped (receiver closed without timeout).
    pub recording_ack_dropped: u64,
    /// SSH/RDP: try_send full drops (silent loss made visible).
    pub recording_try_send_full: u64,
    /// IACS: max ack wait observed in the current 60s window (ms).
    pub recording_ack_wait_ms_max: u64,
    /// MCP: visits refused because the audit pipe did not accept the WORM
    /// event. Stays zero when every success was accepted. Not a count of
    /// events discarded after they were promised.
    #[serde(default, deserialize_with = "deserialize_u64_missing_as_zero")]
    pub audit_events_dropped: u64,
}

/// Decode a trailing `u64`, or zero when the payload ends before the field.
///
/// Bincode reports a short struct as `UnexpectedEnd` while reading the next
/// field. That is the wire shape of a Pong from a leaf that predates
/// `audit_events_dropped`. Any other decode error still fails the message.
fn deserialize_u64_missing_as_zero<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct Visit;
    impl serde::de::Visitor<'_> for Visit {
        type Value = u64;

        fn expecting(&self, formatter: &mut core::fmt::Formatter) -> core::fmt::Result {
            formatter.write_str("u64")
        }

        fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<u64, E> {
            Ok(value)
        }

        fn visit_u32<E: serde::de::Error>(self, value: u32) -> Result<u64, E> {
            Ok(u64::from(value))
        }

        fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<u64, E> {
            u64::try_from(value).map_err(E::custom)
        }
    }

    match deserializer.deserialize_u64(Visit) {
        Ok(value) => Ok(value),
        Err(err) if err.to_string().contains("UnexpectedEnd") => Ok(0),
        Err(err) => Err(err),
    }
}

/// Authentication result from vauban-auth.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AuthResult {
    Success {
        user_id: String,
        session_id: String,
        roles: Vec<String>,
    },
    Failure {
        reason: String,
    },
    MfaRequired {
        challenge_id: String,
    },
}

/// RBAC authorization result from vauban-access.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RbacResult {
    pub allowed: bool,
    pub reason: Option<String>,
}

/// Outcome of an LDAP simple-bind performed by vauban-auth.
///
/// The web layer collapses every non-`Success` variant to a single generic
/// "invalid credentials" response to avoid account/directory enumeration
/// (SEC-04/05); the distinct variants exist only for internal logging.
///
/// Layout is frozen (ADR 007): bind-and-search uses
/// [`LdapBindAndSearchOutcome`], not new variants here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LdapBindOutcome {
    /// Bind succeeded (LDAP resultCode 0).
    Success,
    /// Credentials rejected by the directory (resultCode 49) or any other
    /// bind-level rejection.
    InvalidCredentials,
    /// The directory could not be reached (broker / connect / timeout failure).
    Unreachable,
    /// TLS handshake or certificate validation failed.
    TlsError,
}

/// Outcome of [`Message::AuthLdapBindAndSearch`] after the bind step.
///
/// Bind-level failures reuse the 1.0 bind vocabulary and do **not**
/// increment the aggregation fail-closed counter (search never ran).
/// After bind success, `Complete` is case A; `IncompleteNotFound` is
/// case B; `IncompleteUnreachable` is case C. Phase 1 gives B and C
/// the same hold effect in web.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LdapBindAndSearchOutcome {
    /// Bind rejected (`invalidCredentials` or other bind-level refusal).
    BindInvalidCredentials,
    /// Directory unreachable before or during bind (broker / connect / timeout).
    BindUnreachable,
    /// TLS handshake or certificate validation failed at bind.
    BindTlsError,
    /// Bind succeeded and group keys were fully collected (case A).
    Complete,
    /// Bind succeeded; entry not found or unreadable (`noSuchObject` /
    /// empty / `insufficientAccessRights`) -- case B.
    IncompleteNotFound,
    /// Bind succeeded; search timed out, truncated, ranged, overflowed,
    /// or was referral-only -- case C.
    IncompleteUnreachable,
}

/// Access check result from vauban-access (instance-level authorization).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessCheckResult {
    pub allowed: bool,
    pub require_mfa: bool,
    pub require_approval: bool,
    pub max_session_duration: Option<i32>,
}

/// Single entry in a batch access check result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessCheckResultEntry {
    pub asset_group_id: i32,
    pub result: AccessCheckResult,
}

/// Entry describing which asset groups a user can access and with which protocols.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessibleGroupEntry {
    pub asset_group_id: i32,
    pub protocols: Vec<String>,
}

/// Data for creating or updating an access rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccessRuleData {
    pub name: String,
    pub description: Option<String>,
    pub user_group_id: i32,
    pub asset_group_id: i32,
    pub allowed_protocols: Vec<String>,
    pub valid_from: Option<String>,
    pub valid_until: Option<String>,
    pub require_mfa: bool,
    pub require_approval: bool,
    pub max_session_duration: Option<i32>,
    pub is_active: bool,
    pub priority: i32,
    /// MCP tool allow-list for this rule (contract §7).
    /// `None` = no extra restriction; `Some([])` = deny-all; else ∩ at session open.
    #[serde(default)]
    pub mcp_allowed_tools: Option<Vec<String>>,
    /// MCP tools forced to HITL by this rule.
    /// Policy SoT — not the asset catalogue. `None` = none from this rule.
    #[serde(default)]
    pub mcp_hitl_tools: Option<Vec<String>>,
    /// MCP tools that require Mission Seal (Story+Contract) by this rule.
    /// Policy SoT — not the asset catalogue. `None` = none from this rule.
    #[serde(default)]
    pub mcp_require_plan_tools: Option<Vec<String>>,
    /// IAM after first Mission Seal CheckStep deny. Last field (append-only).
    /// Default `suspend_group` — same as today's RemoveGroupMember.
    #[serde(default = "crate::mcp_drift_iam::default_mcp_drift_iam")]
    pub mcp_drift_iam: String,
}

/// An MCP access rule whose deletion is in the audit log, in the version the
/// log describes (`AccessRuleInfo::updated_at`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnnouncedRule {
    pub uuid: String,
    pub updated_at: String,
}

/// Full info about an access rule (returned from queries).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessRuleInfo {
    pub uuid: String,
    pub name: String,
    pub description: Option<String>,
    pub user_group_id: i32,
    pub user_group_uuid: String,
    pub user_group_name: String,
    pub asset_group_id: i32,
    pub asset_group_uuid: String,
    pub asset_group_name: String,
    pub allowed_protocols: Vec<String>,
    pub valid_from: Option<String>,
    pub valid_until: Option<String>,
    pub require_mfa: bool,
    pub require_approval: bool,
    pub max_session_duration: Option<i32>,
    pub is_active: bool,
    pub priority: i32,
    pub created_at: String,
    pub updated_at: String,
    /// See [`AccessRuleData::mcp_allowed_tools`].
    #[serde(default)]
    pub mcp_allowed_tools: Option<Vec<String>>,
    /// See [`AccessRuleData::mcp_hitl_tools`].
    #[serde(default)]
    pub mcp_hitl_tools: Option<Vec<String>>,
    /// See [`AccessRuleData::mcp_require_plan_tools`].
    #[serde(default)]
    pub mcp_require_plan_tools: Option<Vec<String>>,
    /// See [`AccessRuleData::mcp_drift_iam`].
    #[serde(default = "crate::mcp_drift_iam::default_mcp_drift_iam")]
    pub mcp_drift_iam: String,
}

/// Data for creating or updating a secret access rule (organisational
/// vault-secrets counterpart of [`AccessRuleData`]). Deliberately leaner:
/// no protocols, no MFA, no JIT approval, no session duration -- the
/// consumer is an M2M API key retrieving secret values, not a session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretAccessRuleData {
    pub name: String,
    pub description: Option<String>,
    pub user_group_id: i32,
    pub secret_group_id: i32,
    /// Provenance dimension: the rule only grants when the M2M caller's
    /// source IP matches an identity-verified asset that is a member of
    /// this asset group (the virtual "All assets" group means "any known
    /// asset", never "any IP").
    pub asset_group_id: i32,
    pub valid_from: Option<String>,
    pub valid_until: Option<String>,
    pub is_active: bool,
    pub priority: i32,
}

/// Full info about a secret access rule (returned from queries).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretAccessRuleInfo {
    pub uuid: String,
    pub name: String,
    pub description: Option<String>,
    pub user_group_id: i32,
    pub user_group_uuid: String,
    pub user_group_name: String,
    pub secret_group_id: i32,
    pub secret_group_uuid: String,
    pub secret_group_name: String,
    pub asset_group_id: i32,
    pub asset_group_uuid: String,
    pub asset_group_name: String,
    /// `kind` of the provenance asset group (`static` / `all`); lets the
    /// admin UI compute the eclipse lint without extra round-trips.
    pub asset_group_kind: String,
    pub valid_from: Option<String>,
    pub valid_until: Option<String>,
    pub is_active: bool,
    pub priority: i32,
    pub created_at: String,
    pub updated_at: String,
}

/// Info about a vauban group (user group).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaubanGroupInfo {
    pub id: i32,
    pub uuid: String,
    pub name: String,
    pub description: Option<String>,
    pub source: String,
    pub external_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub last_synced: Option<String>,
    pub member_count: i64,
}

/// Reserved UUID of the singleton "All assets" virtual asset group.
///
/// Mnemonic: the suffix `…0a11` reads as "all". The row is seeded by the
/// `20260424000000_virtual_asset_group_all` migration with `kind = "all"`,
/// guarded by Postgres triggers (no membership rows, no mutation, no
/// deletion), and resolved at access-decision time to every non-deleted
/// asset (subject to the rule's `allowed_protocols` filter).
///
/// `vauban-access` and `vauban-web` both load the row's internal `id` once
/// at boot via `OnceLock` and fail loud if it is missing.
pub const ALL_ASSETS_GROUP_UUID: &str = "00000000-0000-0000-0000-000000000a11";

/// Marker value used by [`AssetGroupInfo::kind`] for ordinary user-managed
/// groups. The DB CHECK constraint pins the same vocabulary.
pub const ASSET_GROUP_KIND_STATIC: &str = "static";

/// Marker value used by [`AssetGroupInfo::kind`] for the virtual "All
/// assets" singleton.
pub const ASSET_GROUP_KIND_ALL: &str = "all";

/// Reserved UUID of the singleton "All secrets" virtual secret group.
///
/// Mnemonic: the suffix `…5ec4e7a11` reads as "secret all". The row is
/// seeded by the `20260711000000_vault_secrets` migration with
/// `kind = "all"`, guarded by Postgres triggers (no membership rows, no
/// mutation, no deletion), and resolved at access-decision time to every
/// active organisational secret.
pub const ALL_SECRETS_GROUP_UUID: &str = "00000000-0000-0000-0000-0005ec4e7a11";

/// Marker value used by [`SecretGroupInfo::kind`] for ordinary user-managed
/// secret groups. The DB CHECK constraint pins the same vocabulary.
pub const SECRET_GROUP_KIND_STATIC: &str = "static";

/// Marker value used by [`SecretGroupInfo::kind`] for the virtual "All
/// secrets" singleton.
pub const SECRET_GROUP_KIND_ALL: &str = "all";

/// Info about a secret group (organisational vault secrets).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretGroupInfo {
    pub id: i32,
    pub uuid: String,
    pub name: String,
    pub slug: String,
    pub description: Option<String>,
    /// Discriminator: [`SECRET_GROUP_KIND_STATIC`] for ordinary groups,
    /// [`SECRET_GROUP_KIND_ALL`] for the virtual "All secrets" singleton.
    #[serde(default = "default_secret_group_kind")]
    pub kind: String,
    pub created_at: String,
    pub updated_at: String,
    /// Number of secrets attached via `secret_secret_groups` (0 for the
    /// virtual group -- its semantics is "everything", not a list).
    pub member_count: i64,
}

fn default_secret_group_kind() -> String {
    SECRET_GROUP_KIND_STATIC.to_string()
}

/// Info about an asset group.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetGroupInfo {
    pub id: i32,
    pub uuid: String,
    pub name: String,
    pub slug: String,
    pub description: Option<String>,
    pub color: String,
    pub icon: String,
    pub created_at: String,
    pub updated_at: String,
    /// Discriminator: [`ASSET_GROUP_KIND_STATIC`] for ordinary groups,
    /// [`ASSET_GROUP_KIND_ALL`] for the virtual "All assets" singleton.
    /// Defaulted via `serde(default)` so older serialized payloads still
    /// deserialize as static groups (forward-compatible IPC shape).
    #[serde(default = "default_asset_group_kind")]
    pub kind: String,
}

fn default_asset_group_kind() -> String {
    ASSET_GROUP_KIND_STATIC.to_string()
}

/// Minimal group info for form dropdowns.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupOption {
    pub id: i32,
    pub uuid: String,
    pub name: String,
    /// Discriminator for ordinary user-managed groups
    /// ([`ASSET_GROUP_KIND_STATIC`]) vs. system-managed virtual groups
    /// (e.g. [`ASSET_GROUP_KIND_ALL`]). Defaulted via `serde(default)` so
    /// older payloads still deserialize as static groups.
    ///
    /// Only the access-rule editor's asset-group dropdown ever surfaces
    /// virtual groups (and renders a "Virtual" badge accordingly); every
    /// other dropdown caller leaves [`AccessRequest::ListAssetGroupOptions::include_virtual`]
    /// at its default `false` so virtual groups stay hidden.
    #[serde(default = "default_asset_group_kind")]
    pub kind: String,
}

/// Default page size for IPC list requests when `limit` is 0.
pub const DEFAULT_IPC_PAGE_LIMIT: u32 = 256;

/// Hard maximum rows per IPC list page (handlers clamp to this).
pub const MAX_IPC_PAGE_LIMIT: u32 = 1024;

/// Pagination parameters for IPC list requests (`limit` 0 means [`DEFAULT_IPC_PAGE_LIMIT`]).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct IpcPageParams {
    pub limit: u32,
    pub offset: u32,
}

/// One page of list results from vauban-access.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcPage<T> {
    pub items: Vec<T>,
    pub has_more: bool,
}

/// Decision kind for the JIT approval workflow. Pinned in `shared`
/// so every layer (vauban-access policy engine, vauban-web handlers,
/// templates) speaks the same vocabulary -- no string-typed dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApprovalDecisionKind {
    Approve,
    Reject,
    /// Revoke an APPROVED grant (terminal): blocks new sessions
    /// instantly and lets the web layer cascade-terminate live ones.
    Revoke,
    /// Recompute an APPROVED grant's window: `expires_at =
    /// approved_at + duration`, in either direction (extend or
    /// shorten). Live sessions are clamped by the web layer, never
    /// extended.
    UpdateDuration,
}

impl ApprovalDecisionKind {
    /// Canonical SQL/text rendering used by the audit log's
    /// `decision` column and by structural pin tests.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Reject => "reject",
            Self::Revoke => "revoke",
            Self::UpdateDuration => "update_duration",
        }
    }
}

/// Structured reason returned when an approval is denied. Pinned in
/// `shared` (rather than a free-form `String`) so vauban-web can
/// surface a localised flash message and tests can pin every
/// adversarial path to a stable variant. The set is intentionally
/// closed: every new deny path forces an explicit Rust enum
/// addition + a Tier-2 IPC test update.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApprovalDenyReason {
    /// The actor is the requester (separation-of-duties violation).
    /// Independently re-asserted by a CHECK constraint on
    /// `proxy_sessions` (`approved_by_id <> user_id` and the
    /// symmetric reject constraint) so even a malicious vauban-web
    /// or a raw psql session cannot bypass it.
    SelfApproval,
    /// The session is no longer in `status='pending'` (already
    /// approved, already rejected, expired, ...).
    SessionNotPending,
    /// The grant is not in `status='approved'` (pending, already
    /// revoked, expired, ...) -- returned by the post-approval verbs
    /// (revoke / update_duration), which only operate on live grants.
    SessionNotApproved,
    /// No `proxy_sessions` row matches the supplied UUID.
    SessionNotFound,
    /// The underlying `access_rules` row no longer requires
    /// approval (was edited or deleted between request and
    /// decision); the request is moot.
    RuleNoLongerRequiresApproval,
    /// The requester account has been disabled, soft-deleted, or
    /// otherwise made ineligible.
    RequesterDisabled,
    /// The duration is over what the access rule allows now.
    DurationOverMaximum,
}

impl ApprovalDenyReason {
    /// Human-readable label for flash messages and audit-log
    /// rendering. Not used as a primary key by callers (they
    /// `match` on the variant) but pinned for UI consistency.
    pub fn as_message(&self) -> &'static str {
        match self {
            Self::SelfApproval => {
                "You cannot decide on your own access request (separation of duties)"
            }
            Self::SessionNotPending => "This request has already been processed",
            Self::SessionNotApproved => "This grant is not active (already revoked or expired)",
            Self::SessionNotFound => "Request not found",
            Self::RuleNoLongerRequiresApproval => {
                "The underlying access rule no longer requires approval"
            }
            Self::RequesterDisabled => "The requester account is no longer active",
            Self::DurationOverMaximum => {
                "This duration is longer than the access rule allows: choose a shorter one"
            }
        }
    }
}

/// IACS / EWS onboarding decision kind. Pinned in `shared` so every
/// layer (vauban-access transactional decision, vauban-web handler,
/// templates) speaks the same vocabulary -- no string-typed dispatch.
///
/// Wire compatibility: append-only. Adding a variant requires a
/// downstream `match` update in `vauban-access` and a Casbin policy
/// review.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EwsDecisionKind {
    Approve,
    Reject,
}

impl EwsDecisionKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Reject => "reject",
        }
    }
}

/// Structured reason returned when an IACS / EWS write operation
/// (submit, edit, cancel, approve, reject, disable, enable, offboard)
/// is denied by the in-transaction re-check on the `vauban-access`
/// side. Pinned in `shared` so vauban-web can surface a localised
/// flash message and tests can pin every adversarial path to a stable
/// variant.
///
/// Wire compatibility: append-only. Every new deny path forces an
/// explicit Rust enum addition + a Tier-2 IPC test update.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EwsDenyReason {
    /// The supplied UUID does not match any `ews_onboarding_requests`
    /// row.
    RequestNotFound,
    /// The supplied UUID does not match any `ews` row.
    EwsNotFound,
    /// The request is no longer in `status='pending'` (already
    /// approved, rejected, or cancelled). Edit / cancel / decide all
    /// share this denial.
    RequestNotPending,
    /// The EWS row is already offboarded (irreversible). Disable /
    /// enable / offboard reject; only the audit trail can still be
    /// read.
    EwsAlreadyOffboarded,
    /// The fingerprint is currently locked by another active or
    /// disabled EWS row, OR by another pending request the actor
    /// did not own. Surface verbatim in the form so the requester
    /// rotates their key.
    KeyAlreadyUsed,
    /// The requester already owns `industrial.max_ews_per_user`
    /// active or pending EWS rows. The cap is enforced inside the
    /// `SubmitEwsOnboarding` transaction.
    MaxEwsPerUserReached,
    /// Caller cannot mutate this resource (e.g. user trying to edit
    /// or cancel another user's pending request, or auto-offboard an
    /// EWS that is not theirs). Anti-enumeration: the handler should
    /// collapse this into a 404.
    NotOwner,
    /// The user account referenced by the request / EWS has been
    /// disabled or soft-deleted between the time the row was created
    /// and the decision; the operation is moot.
    TargetUserDisabled,
}

impl EwsDenyReason {
    /// Human-readable label for flash messages. Not used as a primary
    /// key by callers (they `match` on the variant) but pinned for UI
    /// consistency.
    pub fn as_message(&self) -> &'static str {
        match self {
            Self::RequestNotFound => "Onboarding request not found",
            Self::EwsNotFound => "EWS not found",
            Self::RequestNotPending => "This request has already been processed",
            Self::EwsAlreadyOffboarded => {
                "This EWS has already been offboarded; offboarding is irreversible"
            }
            Self::KeyAlreadyUsed => {
                "This SSH public key is already registered against another active EWS"
            }
            Self::MaxEwsPerUserReached => {
                "You have reached the maximum number of EWS allowed per user"
            }
            Self::NotOwner => "You cannot perform this action on another user's resource",
            Self::TargetUserDisabled => "The target user account is no longer active",
        }
    }
}

/// Caller intent for `AccessRequest::VerifySessionAccess`. Advisory
/// for the policy decision (each variant returns the same instance-
/// level decision); used by vauban-access for structured audit logs
/// and by vauban-web's `services::session_access::verify` to layer
/// the right Casbin OR-override on top of the response.
///
/// Wire compatibility: append-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionAccessIntent {
    /// User opens a viewer page (`GET /sessions/terminal/{uuid}` or
    /// `GET /sessions/rdp/{uuid}`). Casbin OR-override:
    /// `sessions:supervise`.
    OpenViewer,
    /// WebSocket upgrade (`/ws/terminal/{uuid}`, `/ws/rdp/{uuid}`,
    /// `/ws/session/{uuid}`). Casbin OR-override: `sessions:supervise`.
    ConsumeWs,
    /// JSON metadata read (`GET /api/v1/sessions/{uuid}` or session
    /// detail page). Casbin OR-override: `sessions:supervise`.
    ReadMetadata,
    /// Termination request (`POST /sessions/{uuid}/terminate`, web or
    /// API). Casbin OR-override: `sessions:write`.
    Terminate,
    /// Passive live view of someone else's SSH or RDP session
    /// (`/sessions/{uuid}/live`, `/ws/sessions/{uuid}/live`). The
    /// only intent whose decision does not start from ownership:
    /// vauban-access checks the protocol, that the session is
    /// active and connected, and that the access rule of its OWNER
    /// still holds. No Casbin OR-override: vauban-web requires
    /// `admin:view` and `sessions:observe` on top. Appended at END.
    Observe,
}

/// Reason a `VerifySessionAccess` request was denied. The vauban-web
/// service collapses these into either `404` (NotFound, NotOwner,
/// AccessRuleRevoked - anti-enumeration) or `410` (Gone) so the
/// client cannot fingerprint the bastion.
///
/// Wire compatibility: append-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionDenialReason {
    /// No `proxy_sessions` row matches the supplied UUID.
    NotFound,
    /// Session exists but is in a non-connectable status
    /// (`terminated`, `expired`, or `disconnected`).
    Gone,
    /// Session exists but `proxy_sessions.user_id` does not match the
    /// requesting user. The Casbin OR-override may still grant access
    /// upstream (vauban-web layer).
    NotOwner,
    /// Session exists and is owned by the caller, but the access rule
    /// that originally authorised the (user, asset, protocol) tuple
    /// is no longer applicable (deactivated, expired, not yet valid,
    /// or protocol mismatch). Fail-fast guarantees a revoked rule
    /// stops a session at the next page-load or WS handshake.
    AccessRuleRevoked,
}

/// Authoritative instance-level decision returned by vauban-access for
/// `AccessRequest::VerifySessionAccess`.
///
/// Wire compatibility: append-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionAccessDecision {
    Allowed,
    Denied(SessionDenialReason),
}

/// Access control request sent to vauban-access.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AccessRequest {
    CheckAccess {
        user_id: i32,
        asset_group_id: i32,
        protocol: String,
    },
    ListAccessibleGroups {
        user_id: i32,
        page: IpcPageParams,
    },

    CreateAccessRule {
        data: AccessRuleData,
        /// Issue #22 — caller's UUID (from the JWT `sub` claim) used
        /// to populate `created_by_id` / `updated_by_id` on the new
        /// row. `None` falls back to the muted em-dash on the
        /// Metadata UI; vauban-access NEVER refuses a write because
        /// of a missing or unresolvable actor.
        #[serde(default)]
        actor_uuid: Option<String>,
    },
    GetAccessRule {
        uuid: String,
    },
    ListAccessRules {
        page: IpcPageParams,
    },
    UpdateAccessRule {
        uuid: String,
        data: AccessRuleData,
        /// Issue #22 — see `CreateAccessRule.actor_uuid`. Re-stamps
        /// `updated_by_id` on every successful update.
        #[serde(default)]
        actor_uuid: Option<String>,
        /// The `updated_at` of the version this edit was made from: another
        /// version is not written over
        /// (`shared::mcp_policy::RULE_CHANGED_SINCE`). `None`: not checked.
        #[serde(default)]
        held: Option<String>,
    },
    DeleteAccessRule {
        uuid: String,
        /// The MCP rule as the audit log has it. An MCP rule is deleted
        /// only when it is still this version
        /// (`shared::mcp_policy::RULE_CHANGED_SINCE`).
        #[serde(default)]
        announced: Option<AnnouncedRule>,
    },

    CreateVaubanGroup {
        name: String,
        description: Option<String>,
    },
    GetVaubanGroup {
        uuid: String,
    },
    GetVaubanGroupById {
        id: i32,
    },
    ListVaubanGroups {
        page: IpcPageParams,
    },
    UpdateVaubanGroup {
        uuid: String,
        name: String,
        description: Option<String>,
    },
    DeleteVaubanGroup {
        uuid: String,
        /// The MCP rules the audit log says go with the group: another one,
        /// or another version, keeps the group
        /// (`shared::mcp_policy::RULE_CHANGED_SINCE`).
        #[serde(default)]
        announced: Vec<AnnouncedRule>,
    },

    AddGroupMember {
        group_id: i32,
        user_id: i32,
    },
    RemoveGroupMember {
        group_id: i32,
        user_id: i32,
    },
    ListGroupMembers {
        group_id: i32,
        page: IpcPageParams,
    },
    ListUserGroups {
        user_id: i32,
        page: IpcPageParams,
    },

    CreateAssetGroup {
        name: String,
        slug: String,
        description: Option<String>,
        color: String,
        icon: String,
        /// Issue #22 — see `CreateAccessRule.actor_uuid`.
        #[serde(default)]
        actor_uuid: Option<String>,
    },
    GetAssetGroup {
        uuid: String,
    },
    ListAssetGroups {
        page: IpcPageParams,
        /// When `true`, virtual asset groups (e.g. "All assets") are
        /// included in the result alongside ordinary static groups; only
        /// the access-rule editor opts in. Every other call site (asset-
        /// group index, dropdowns scoped to user-managed groups, etc.)
        /// must leave this `false`.
        ///
        /// `serde(default)` keeps older serialized payloads compatible.
        #[serde(default)]
        include_virtual: bool,
    },
    UpdateAssetGroup {
        uuid: String,
        name: String,
        slug: String,
        description: Option<String>,
        color: String,
        icon: String,
        /// Issue #22 — re-stamps `updated_by_id` on every
        /// successful update. See `CreateAccessRule.actor_uuid`.
        #[serde(default)]
        actor_uuid: Option<String>,
    },
    DeleteAssetGroup {
        uuid: String,
        /// The MCP rules the audit log says go with the group: another one,
        /// or another version, keeps the group
        /// (`shared::mcp_policy::RULE_CHANGED_SINCE`).
        #[serde(default)]
        announced: Vec<AnnouncedRule>,
    },

    ListUserGroupOptions {
        page: IpcPageParams,
    },
    ListAssetGroupOptions {
        page: IpcPageParams,
        /// When `true`, virtual asset groups (e.g. "All assets") are
        /// included in the dropdown payload alongside ordinary static
        /// groups. Only the access-rule create/edit editor opts in.
        ///
        /// `serde(default)` keeps older callers binary-compatible.
        #[serde(default)]
        include_virtual: bool,
    },

    CheckAccessMulti {
        user_id: i32,
        asset_group_ids: Vec<i32>,
        protocol: String,
    },

    /// SECURITY: UUID-addressed authorization check for callers that have no
    /// database access (e.g. `vauban-proxy-ssh` running under Capsicum, which
    /// receives `Message::SshSessionOpen { user_id: <uuid>, asset_id: <uuid> }`
    /// directly from `vauban-web` and must re-verify the request before
    /// opening the upstream SSH connection -- defense-in-depth so a
    /// compromised vauban-web cannot single-handedly authorise an SSH
    /// session). vauban-access resolves the UUIDs to internal `i32` ids and
    /// then runs the same `CheckAccess` policy as the i32-addressed verb.
    /// Fail-closed: any DB lookup error or unknown UUID yields
    /// `AccessChecked { allowed: false }`.
    ///
    /// MUST stay near the END of this enum to preserve the bincode
    /// discriminant indices of the existing variants (wire compatibility
    /// with already deployed peers). New variants must be appended after
    /// this one rather than inserted in the middle.
    CheckAccessByUuid {
        user_uuid: String,
        asset_uuid: String,
        protocol: String,
    },

    /// SECURITY: Mint a cryptographic session token attesting that
    /// vauban-access has just authorised the (user, asset, protocol,
    /// host, port, target_service, session_id) tuple. The supervisor
    /// will verify the token before performing the TCP connect, and
    /// the proxy will verify it before invoking
    /// `shared::access_guard::AccessGuard::authorize`.
    ///
    /// Issued by vauban-web on the SSH/RDP session-open path as the
    /// sole web→access policy trip (policy eval 3→2). The handler in
    /// vauban-access runs `CheckAccessByUuid`, returns MFA/JIT/duration
    /// constraints on `SessionTokenIssued`, and mints a
    /// `shared::session_token::SessionToken` (BLAKE3 keyed MAC). The
    /// caller MUST treat any non-`SessionTokenIssued` response as a
    /// fail-closed denial.
    ///
    /// Wire compatibility: appended after `CheckAccessByUuid`. New
    /// variants MUST keep being appended at the end.
    IssueSessionToken {
        user_uuid: String,
        asset_uuid: String,
        protocol: String,
        host: String,
        port: u16,
        target_service: Service,
        session_id: String,
    },

    /// SECURITY: Pre-flight eligibility check for an admin about to
    /// approve or reject a JIT access request. Pure read; no DB write.
    ///
    /// Centralises the policy decision so handlers in `vauban-web` only
    /// surface the structured `ApprovalDenyReason` and never duplicate
    /// the rule logic. The same checks are re-run inside the
    /// `RecordApprovalDecision` transaction (TOCTOU defense) so a
    /// successful eligibility response is purely advisory and never
    /// authoritative.
    ///
    /// Wire compatibility: appended after `IssueSessionToken`. New
    /// variants MUST keep being appended at the end.
    CheckApprovalEligibility {
        actor_user_uuid: String,
        session_uuid: String,
    },

    /// SECURITY: Atomically persist an approval/rejection decision for
    /// a pending session AND insert the matching append-only row in
    /// `approval_audit_log`. Both operations run in a single Diesel
    /// transaction; any sub-step failure rolls back the whole thing
    /// and leaves the session in `pending` (no half-state, no orphan
    /// audit row, fail-closed).
    ///
    /// `decision_ip` MUST already be the trusted-proxy-resolved IP
    /// (callers should pass the value produced by
    /// `vauban_web::middleware::resolve_client_ip`); `vauban-access`
    /// has no way to re-derive it.
    ///
    /// Wire compatibility: appended after `CheckApprovalEligibility`.
    RecordApprovalDecision {
        actor_user_uuid: String,
        session_uuid: String,
        decision: ApprovalDecisionKind,
        /// Approve-only; ignored when `decision == Reject`. When
        /// `Some`, replaces the value originally copied from the
        /// access rule. `None` keeps the existing value untouched.
        duration_override_seconds: Option<i32>,
        decision_reason: Option<String>,
        decision_ip: Option<String>,
        decision_user_agent: Option<String>,
        request_id: Option<String>,
    },

    /// SECURITY: Instance-level authorization for callers that already
    /// hold a `proxy_sessions.uuid` and want to consume it (HTML viewer
    /// page, WebSocket upgrade, JSON metadata read, terminate). vauban-
    /// access combines (a) session existence + connectable status, (b)
    /// ownership of the session by the caller, and (c) re-evaluation of
    /// the matching access rule (`is_active`, `valid_from`,
    /// `valid_until`, protocol coverage) against the asset of the
    /// session. All callers that touch an existing proxy_session MUST
    /// route through this RPC -- direct DB lookups in vauban-web are
    /// forbidden by the `check_session_access_centralized.sh` lint.
    ///
    /// `intent` is purely advisory for vauban-access (used in audit
    /// logs); the actual decision is identical for all four variants
    /// because Casbin permissions like `sessions:supervise` /
    /// `sessions:write` are combined with the response on the
    /// vauban-web side via `services::session_access::verify`.
    ///
    /// Wire compatibility: appended after `RecordApprovalDecision`. New
    /// variants MUST keep being appended at the end.
    VerifySessionAccess {
        session_uuid: String,
        requesting_user_uuid: String,
        intent: SessionAccessIntent,
    },

    /// SECURITY: Mint a session-token-shaped credential for a strictly
    /// READ-ONLY diagnostic operation that does NOT open an actual SSH
    /// session (today: SSH host-key verify and admin host-key fetch).
    ///
    /// The wire format and crypto match `IssueSessionToken` (same MAC
    /// key, same anti-replay nonce, same `target_service`/`session_id`
    /// bindings) so the supervisor's TCP broker and the proxy's
    /// session-token gate accept it without modification. What changes
    /// is the AUTHORISATION step on the vauban-access side:
    ///
    /// - `IssueSessionToken` re-runs `CheckAccessByUuid` (user must
    ///   match an active access rule for the asset/protocol).
    /// - `IssueDiagnosticToken` skips the access-rule re-check.
    ///   `ssh-fetch` / `rdp-fetch` / `mcp` require the asset host and
    ///   port and a Casbin `assets:manage` decision recomputed from
    ///   the user row. `ssh-probe` / `rdp-probe` require the asset
    ///   port only; the host stays the address the caller supplied.
    ///   Any other protocol is refused. The
    ///   `caller_has_assets_manage` field is retained for wire
    ///   compatibility and is not the decision.
    ///   Pre-issue #34 the host-key verify/fetch path used the
    ///   session-token verb, which silently denied admins that did
    ///   not happen to have an explicit access rule for the asset.
    ///   See `docs/technical/Vauban_AccessGuard_Architecture_EN(1.1).md`
    ///   §3 for the contract.
    ///
    /// Wire compatibility: appended after `VerifySessionAccess`. New
    /// variants MUST keep being appended at the end.
    IssueDiagnosticToken {
        user_uuid: String,
        asset_uuid: String,
        protocol: String,
        host: String,
        port: u16,
        target_service: Service,
        session_id: String,
        caller_has_assets_manage: bool,
    },

    // ===================================================================
    // IACS / EWS onboarding -- atomic decisions executed in vauban-access.
    //
    // Every variant runs in a `SERIALIZABLE` Diesel transaction with
    // automatic 40001 retry, mirrors the JIT `RecordApprovalDecision`
    // pattern, and inserts the matching `ews_audit_log` row in the same
    // transaction so the audit trail can never drift from the business
    // state. The PostgreSQL `block_ews_audit_log_mutation` trigger pins
    // the append-only contract at the lowest layer.
    //
    // Anti-enumeration: every "not yours" denial collapses to
    // `EwsDenyReason::NotOwner` (handler turns it into 404).
    //
    // Wire compatibility: appended after `IssueDiagnosticToken`. New
    // variants MUST keep being appended at the end.
    // ===================================================================
    /// Submit a new EWS onboarding request. Validates uniqueness of the
    /// fingerprint inside the transaction (TOCTOU defense), enforces
    /// `max_ews_per_user` if non-zero, snapshots the actor for the
    /// `submitted` audit row.
    SubmitEwsOnboarding {
        actor_user_uuid: String,
        name: String,
        public_key: String,
        public_key_fingerprint: String,
        key_algo: String,
        justification: String,
        /// Mirror of `config.industrial.max_ews_per_user`. `0` means no
        /// cap. Passed explicitly so `vauban-access` does not need to
        /// own the TOML config; a compromised vauban-web is contained
        /// by the rest of the audit chain.
        max_ews_per_user: u32,
        actor_ip: Option<String>,
    },

    /// Edit a pending request the actor owns. The CHECK constraint
    /// `ews_request_decision_consistency` and an in-transaction
    /// `status = 'pending' AND user_id = actor` re-check defend
    /// against TOCTOU concurrent decision.
    EditEwsRequest {
        actor_user_uuid: String,
        request_uuid: String,
        name: String,
        public_key: String,
        public_key_fingerprint: String,
        key_algo: String,
        justification: String,
        actor_ip: Option<String>,
    },

    /// Cancel a pending request the actor owns. Soft transition to
    /// `status='cancelled'` (the row stays for audit; a fresh
    /// re-submission is a NEW row).
    CancelEwsRequest {
        actor_user_uuid: String,
        request_uuid: String,
        actor_ip: Option<String>,
    },

    /// Persist an admin's approval / rejection decision on a pending
    /// request AND insert the matching `ews_audit_log` row. On
    /// approve, also creates the `ews` row in the same transaction;
    /// on reject, requires `decision_reason` (validated server-side).
    RecordEwsDecision {
        actor_user_uuid: String,
        request_uuid: String,
        decision: EwsDecisionKind,
        /// Mandatory when `decision == Reject`; ignored otherwise.
        decision_reason: Option<String>,
        actor_ip: Option<String>,
    },

    /// Suspend an active EWS (reversible). Disabling does NOT release
    /// the public-key fingerprint -- only offboarding does (see
    /// `OffboardEws`). The `ews_audit_log` row carries `event='disabled'`.
    DisableEws {
        actor_user_uuid: String,
        ews_uuid: String,
        actor_ip: Option<String>,
    },

    /// Re-enable a disabled EWS. The `ews_audit_log` row carries
    /// `event='enabled'`.
    EnableEws {
        actor_user_uuid: String,
        ews_uuid: String,
        actor_ip: Option<String>,
    },

    /// Offboard an EWS (irreversible soft-delete). Releases the
    /// fingerprint so the user can re-submit the same key on a fresh
    /// onboarding request. The hook `terminate_ssh_tunnels_for_ews`
    /// is invoked from the same transaction (no-op stub for this
    /// preliminary iteration; long-running SSH tunnels from the EWS
    /// to Vauban will arrive with the IACS asset feature).
    ///
    /// `on_behalf_of_self == true` means the user is auto-offboarding
    /// their own EWS via `/iacs/{uuid}/offboard-self` (gated on
    /// `iacs_request`); `false` means an admin offboard via
    /// `/iacs/{uuid}/offboard` (gated on `iacs_manage`). Both write
    /// the same audit row but the `decision_reason` defaults differ.
    OffboardEws {
        actor_user_uuid: String,
        ews_uuid: String,
        on_behalf_of_self: bool,
        decision_reason: Option<String>,
        actor_ip: Option<String>,
    },

    // ===================================================================
    // Organisational vault secrets -- group-to-group access control,
    // 100% parallel to the asset machinery (secret_groups /
    // secret_secret_groups / secret_access_rules). vauban-access is the
    // single evaluation oracle; vauban-web NEVER evaluates
    // secret_access_rules in SQL.
    //
    // Wire compatibility: appended after `OffboardEws`. New variants
    // MUST keep being appended at the end.
    // ===================================================================
    /// Create a static secret group. `kind` is always forced to
    /// `static` server-side; the virtual "All secrets" singleton is
    /// seeded by migration only.
    CreateSecretGroup {
        name: String,
        slug: String,
        description: Option<String>,
        /// Issue #22 — see `CreateAccessRule.actor_uuid`.
        #[serde(default)]
        actor_uuid: Option<String>,
    },
    GetSecretGroup {
        uuid: String,
    },
    ListSecretGroups {
        page: IpcPageParams,
        /// When `true`, the virtual "All secrets" group is included in
        /// the result alongside ordinary static groups; only the
        /// secret-access-rule editor opts in.
        #[serde(default)]
        include_virtual: bool,
    },
    UpdateSecretGroup {
        uuid: String,
        name: String,
        slug: String,
        description: Option<String>,
        #[serde(default)]
        actor_uuid: Option<String>,
    },
    DeleteSecretGroup {
        uuid: String,
    },
    ListSecretGroupOptions {
        page: IpcPageParams,
        /// See `ListSecretGroups.include_virtual`.
        #[serde(default)]
        include_virtual: bool,
    },

    CreateSecretAccessRule {
        data: SecretAccessRuleData,
        #[serde(default)]
        actor_uuid: Option<String>,
    },
    GetSecretAccessRule {
        uuid: String,
    },
    ListSecretAccessRules {
        page: IpcPageParams,
    },
    UpdateSecretAccessRule {
        uuid: String,
        data: SecretAccessRuleData,
        #[serde(default)]
        actor_uuid: Option<String>,
        /// The version (`updated_at`) the caller read.
        held: String,
    },
    DeleteSecretAccessRule {
        uuid: String,
    },

    /// Bulk list-filter primitive: which secret groups can `user_id`
    /// access right now, calling from `source_asset_id`? Same two-phase
    /// pattern as `ListAccessibleGroups`: vauban-access returns the
    /// accessible `secret_groups.id` values (with the virtual singleton
    /// resolved server-side to a dedicated marker entry), and vauban-web
    /// joins them to concrete secret ids locally.
    ///
    /// `source_asset_id` is the identity-verified asset the M2M caller
    /// was matched to (provenance). Only rules whose `asset_group_id`
    /// contains that asset (or the virtual "All assets" group) count.
    ListAccessibleSecretGroups {
        user_id: i32,
        source_asset_id: i32,
        page: IpcPageParams,
    },

    /// Unit check before revealing one secret's value: does an active
    /// secret_access_rule (valid window, active flag, virtual group
    /// included) cover `(user_uuid, secret_uuid)` for a call originating
    /// from `source_asset_id`? Fail-closed: any DB lookup error or
    /// unknown UUID yields `allowed: false`. There is deliberately NO
    /// Casbin/read_all bypass here: even a superuser must be covered by
    /// a rule.
    CheckSecretAccessByUuid {
        user_uuid: String,
        secret_uuid: String,
        source_asset_id: i32,
    },

    /// Lot M2 / Phase 2.4: recompute MCP `effective_tools` ∩ without
    /// minting a SessionToken (mid-session recheck). Same algorithm as
    /// [`AccessRequest::IssueSessionToken`] for protocol `mcp`.
    /// Appended at END for wire compatibility.
    ComputeMcpEffectiveTools {
        user_uuid: String,
        asset_uuid: String,
    },

    /// Mission Seal PDP (target). Proxy-mcp is PEP.
    /// Seal a validated Contract after human Approve.
    /// Appended at END for wire compatibility.
    SealMcpMandate {
        session_id: String,
        mandate_id: String,
        asset_id: String,
        contract_json: String,
        now_unix: f64,
    },
    /// Per-tools/call CheckStep (literal + DAG + replay/inflight).
    CheckStepAuthorized {
        session_id: String,
        tool: String,
        arguments_json: String,
        now_unix: f64,
        /// The mission the call was checked against in the proxy: any other
        /// one answers `mission_changed`.
        mandate_id: String,
        /// Unique name of this run, chosen by the proxy: what an Allow puts
        /// in flight, and what a settle names.
        run_id: String,
    },
    /// Memorize JSON-RPC body after successful upstream (idempotent replay).
    CommitMcpMandateStep {
        session_id: String,
        result_json: String,
    },
    /// Upstream failed after Allow — restore the step.
    RollbackMcpMandateStep {
        session_id: String,
    },
    /// Session end / TTL clear / replace completed mandate.
    ClearMcpMandate {
        session_id: String,
    },

    /// Erase MCP tool names that are no longer approved on a live MCP
    /// asset of the rule's asset group. Sent by vauban-web after an asset
    /// delete, a group membership change or a catalogue change.
    /// `None` = every rule. Appended at END for wire compatibility.
    PruneMcpRuleTools {
        asset_group_ids: Option<Vec<i32>>,
    },

    // ---- appended for the SFTP listener (mandates) ----
    /// Issue an SFTP mandate. Caller = web only.
    ///
    /// vauban-access re-reads the user and the asset, evaluates the access
    /// rule for the protocol `sftp` by itself, and requires a valid `sftp`
    /// approval when the rule asks for one. It receives the SHA3-256 of
    /// the secret, never the secret. Appended at END.
    IssueSftpMandate {
        user_uuid: String,
        asset_uuid: String,
        secret_hash: [u8; 32],
        /// First characters of the secret, for the mandate list.
        secret_prefix: String,
        /// Address of the HTTPS peer at the step-up.
        client_ip: String,
        issued_from: SftpIssuedFrom,
        parent_session_id: Option<String>,
    },
    /// Resolve the secret a client just presented. Caller = proxy_ssh only.
    ///
    /// On success vauban-access inserts the `proxy_sessions` row and mints
    /// a one-shot `SessionToken`. Appended at END.
    ResolveSftpMandate {
        secret_hash: [u8; 32],
        /// TCP peer of the SFTP connection, canonical form.
        peer_ip: String,
    },
    /// Revoke a mandate. Caller = web only. Appended at END.
    RevokeSftpMandate {
        mandate_uuid: String,
        revoked_by_uuid: String,
        reason: String,
    },
    /// Addresses of the mandates whose opening window is running.
    /// Caller = proxy_ssh only, at boot. Appended at END.
    ListSftpMandateAddresses,

    // ---- appended for the SQL listener (mandates, transports, channels) ----
    /// Issue a SQL mandate. Caller = web only.
    ///
    /// vauban-access re-reads the user, the asset and its route,
    /// evaluates the access rule for the engine of the asset by itself,
    /// and requires a valid approval of that engine when the rule asks
    /// for one. It receives the SHA3-256 of the secret, never the
    /// secret. Appended at END.
    IssueDbMandate {
        user_uuid: String,
        asset_uuid: String,
        secret_hash: [u8; 32],
        /// First characters of the secret, for the mandate list.
        secret_prefix: String,
        /// Address of the HTTPS peer at the step-up.
        client_ip: String,
    },
    /// Resolve the secret a client just presented as its SSH password.
    /// Caller = the SQL proxy only.
    ///
    /// On success vauban-access inserts the transport row. It opens
    /// nothing and returns no destination. Appended at END.
    ResolveDbTransport {
        secret_hash: [u8; 32],
        /// TCP peer of the SSH connection, canonical form.
        peer_ip: String,
    },
    /// Authorize one channel on an authenticated transport. Caller =
    /// the SQL proxy only.
    ///
    /// Rights, route and quotas are checked again for each channel,
    /// also after the opening window of the mandate has closed. On
    /// success vauban-access inserts the `proxy_sessions` row and
    /// mints a one-shot `SessionToken`. The request names no
    /// destination: what the client asked for is never used to route.
    /// Appended at END.
    AuthorizeDbChannel {
        transport_id: String,
    },
    /// Revoke a mandate. Caller = web only. Appended at END.
    RevokeDbMandate {
        mandate_uuid: String,
        revoked_by_uuid: String,
        reason: String,
    },
    /// Addresses of the mandates whose opening window is running.
    /// Caller = the SQL proxy only, at boot. Appended at END.
    ListDbMandateAddresses,
    /// A transport ended: record its closure. Caller = the SQL proxy
    /// only. vauban-access is the only writer of `db_transports`; the
    /// proxy, which sees the connection end, cannot write the row.
    /// Idempotent: closing a closed transport changes nothing.
    /// Appended at END.
    CloseDbTransport {
        transport_id: String,
        cause: DbCloseCause,
    },
    /// The SQL proxy has just started and holds no transport: every
    /// transport still open in the table was held by an instance that
    /// is gone. Close them all, with the cause `ProxyGone`. Caller =
    /// the SQL proxy only, once, before it says it is ready. There is
    /// one SQL proxy: what it does not hold, nobody holds. Appended at
    /// END.
    CloseOrphanDbTransports,
    /// Authorize the socket of a cancel request for a SQL connection
    /// that is live. Caller = the SQL proxy only.
    ///
    /// A client cancels a statement on a connection of its own, which
    /// needs a second socket to the engine. That socket is not a SQL
    /// connection: no row is inserted and no place of the quota is
    /// taken. The transport the request came through must be open and
    /// its rights still granted, as for a channel; `session_id` must
    /// be a live SQL connection of the same user on the same asset.
    /// The token signed is for that session. Answered like
    /// `AuthorizeDbChannel`. Appended at END.
    AuthorizeDbCancel {
        transport_id: String,
        session_id: String,
    },

    /// Authorize one test of the route of a SQL asset, asked by an
    /// administrator from the page of the asset. Caller = web only.
    ///
    /// The test opens the route as a SQL connection would (gateway,
    /// verified TLS, sign-in of the role) and closes: no statement is
    /// run, no session row is inserted, no journal is written. It
    /// needs no mandate, no transport and no access rule; it needs
    /// `assets:manage`, recomputed here from the row of the user, as
    /// for a diagnostic token.
    ///
    /// Answered like `AuthorizeDbChannel`, with the identifiers of a
    /// mandate and of a transport empty. vauban-web relays the answer
    /// to the SQL proxy, the only service the broker serves a SQL
    /// destination to: the proxy cannot ask for a test by itself.
    /// Appended at END.
    IssueDbProbe {
        user_uuid: String,
        asset_uuid: String,
    },
    /// Mission Seal: settle the step in flight named by `call_digest`.
    /// `outcome` is `committed` (with `result_json`), `not_sent` or
    /// `unknown` (the call left Vauban, result unknown: the mission is
    /// interrupted). Caller = proxy_mcp only. Appended at END.
    SettleMcpMandateStep {
        session_id: String,
        call_digest: String,
        outcome: String,
        result_json: String,
        /// The mission the step belongs to: a settle never touches another.
        mandate_id: String,
        /// The run `CheckStepAuthorized` was allowed under.
        run_id: String,
    },
}

/// Access control response from vauban-access.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AccessResponse {
    AccessChecked(AccessCheckResult),
    AccessibleGroupsPage(IpcPage<AccessibleGroupEntry>),

    AccessRule(Result<AccessRuleInfo, String>),
    AccessRulePage(IpcPage<AccessRuleInfo>),

    VaubanGroup(Result<VaubanGroupInfo, String>),
    VaubanGroupPage(IpcPage<VaubanGroupInfo>),

    MemberListPage(IpcPage<i32>),
    UserGroupPage(IpcPage<VaubanGroupInfo>),

    AssetGroup(Result<AssetGroupInfo, String>),
    AssetGroupPage(IpcPage<AssetGroupInfo>),

    UserGroupOptionsPage(IpcPage<GroupOption>),
    AssetGroupOptionsPage(IpcPage<GroupOption>),

    Ok,
    Deleted(Result<(), String>),
    Error(String),

    AccessCheckedMulti(Vec<AccessCheckResultEntry>),

    /// Successful response to `AccessRequest::IssueSessionToken`. The
    /// payload is the bincode-serialized `shared::session_token::SessionToken`
    /// (kept as `Vec<u8>` so the wire-format module sits cleanly behind
    /// its own feature flag and `messages.rs` does not need to depend on
    /// the crypto stack).
    ///
    /// Constraint fields mirror [`AccessCheckResult`] so the web session-open
    /// path can mint once (policy eval + token) and branch on MFA / JIT /
    /// max duration without a preceding `CheckAccessMulti` trip (policy
    /// eval 3→2). Diagnostic mints (`IssueDiagnosticToken`) set all three
    /// to false / `None`.
    ///
    /// Wire note: appending these fields after `token` is a coordinated
    /// appliance deploy (web + access rebuilt together); mixed versions
    /// will fail to decode `SessionTokenIssued`.
    ///
    /// `effective_tools` is set for protocol `mcp` (Lot M2): the ∩ of
    /// applicable `mcp_allowed_tools` and the asset approved catalogue.
    /// `None` for non-MCP protocols / diagnostic mints. Empty vec is
    /// never returned on success — Access denies the mint instead.
    SessionTokenIssued {
        token: Vec<u8>,
        require_mfa: bool,
        require_approval: bool,
        max_session_duration: Option<i32>,
        effective_tools: Option<Vec<String>>,
    },

    /// Fail-closed reply to `AccessRequest::IssueSessionToken`. Returned
    /// either when the policy denies the request or when token minting
    /// fails for any reason (DB error, malformed UUID, key not loaded,
    /// ...). The caller MUST surface the same generic "Access denied"
    /// reply regardless of the underlying cause -- distinguishing
    /// "policy denied" from "minter is broken" would let a probe
    /// fingerprint the bastion.
    SessionTokenDenied,

    /// Reply to `AccessRequest::CheckApprovalEligibility`. When
    /// `allowed == true`, `reason` is `None`; otherwise `reason`
    /// names the structured deny cause (separation of duties,
    /// session not pending, ...). Advisory only -- the authoritative
    /// re-check happens inside `RecordApprovalDecision`'s transaction.
    ///
    /// Wire compatibility: appended after `SessionTokenDenied`.
    ApprovalEligibility {
        allowed: bool,
        reason: Option<ApprovalDenyReason>,
    },

    /// Successful reply to `AccessRequest::RecordApprovalDecision`.
    /// `audit_log_id` is the primary key of the freshly inserted
    /// `approval_audit_log` row, useful for cross-referencing with
    /// the HTTP request_id at the call site.
    ApprovalRecorded {
        audit_log_id: i64,
    },

    /// Fail-closed reply to `AccessRequest::RecordApprovalDecision`.
    /// Returned when the in-transaction re-check denies (e.g. the
    /// session was approved by a peer in the meantime, or the
    /// requester removed the rule, or the actor is the requester).
    /// The session remains in its previous state.
    ApprovalDenied {
        reason: ApprovalDenyReason,
    },

    /// Reply to `AccessRequest::VerifySessionAccess`. The decision is
    /// authoritative for the instance-level slice (existence, status,
    /// ownership, access-rule). vauban-web layers the Casbin
    /// `sessions:supervise` / `sessions:write` OR-overrides on top.
    ///
    /// Wire compatibility: appended after `ApprovalDenied`.
    SessionAccessChecked {
        decision: SessionAccessDecision,
    },

    // ===================================================================
    // IACS / EWS onboarding replies. Wire compatibility: appended at
    // the end. Each variant pairs with one or more `AccessRequest`
    // siblings (above). On any in-transaction re-check failure, the
    // reply is `EwsDecisionDenied { reason }`; success replies carry
    // the freshly-inserted `audit_log_id` so vauban-web can cross-
    // reference with the HTTP request_id.
    // ===================================================================
    /// Successful reply to `SubmitEwsOnboarding`.
    EwsRequestSubmitted {
        request_uuid: String,
        audit_log_id: i64,
    },
    /// Successful reply to `EditEwsRequest`.
    EwsRequestEdited {
        audit_log_id: i64,
    },
    /// Successful reply to `CancelEwsRequest`.
    EwsRequestCancelled {
        audit_log_id: i64,
    },
    /// Successful reply to `RecordEwsDecision`. `ews_uuid` is `Some`
    /// on Approve (the freshly-created `ews` row) and `None` on
    /// Reject.
    EwsDecisionRecorded {
        audit_log_id: i64,
        ews_uuid: Option<String>,
    },
    /// Successful reply to `DisableEws`, `EnableEws`, and `OffboardEws`.
    EwsStateChanged {
        audit_log_id: i64,
    },
    /// Fail-closed reply for every IACS write operation. The session/
    /// EWS row remains in its previous state.
    EwsDecisionDenied {
        reason: EwsDenyReason,
    },

    // ===================================================================
    // Organisational vault secrets replies. Wire compatibility:
    // appended at the end.
    // ===================================================================
    SecretGroup(Result<SecretGroupInfo, String>),
    SecretGroupPage(IpcPage<SecretGroupInfo>),
    SecretGroupOptionsPage(IpcPage<GroupOption>),

    SecretAccessRule(Result<SecretAccessRuleInfo, String>),
    SecretAccessRulePage(IpcPage<SecretAccessRuleInfo>),

    /// Reply to `ListAccessibleSecretGroups`. Entries carry the
    /// accessible secret-group ids; when a rule targets the virtual
    /// "All secrets" group, its entry is [`AccessibleSecretGroupEntry`]
    /// with `is_virtual_all == true` (vauban-web then resolves it to
    /// every active secret).
    AccessibleSecretGroupsPage(IpcPage<AccessibleSecretGroupEntry>),

    /// Reply to `CheckSecretAccessByUuid`. Fail-closed boolean.
    SecretAccessChecked {
        allowed: bool,
    },

    /// Reply to `AccessRequest::ComputeMcpEffectiveTools`.
    McpEffectiveTools {
        tools: Vec<String>,
    },

    /// Reply to `SealMcpMandate`.
    McpMandateSealed {
        sealed_digest: String,
        expires_at: f64,
    },
    McpMandateSealDenied {
        reason: String,
    },
    /// Reply to `CheckStepAuthorized`.
    McpCheckStepAllowed {
        step_id: String,
        call_digest: String,
    },
    McpCheckStepReplay {
        step_id: String,
        cached_json: String,
    },
    McpCheckStepDenied {
        reason: String,
    },
    /// Reply to Commit / Rollback / Clear (and unknown session).
    McpMandateAck,

    /// Reply to `PruneMcpRuleTools`.
    McpRuleToolsPruned {
        rules_changed: u32,
    },

    // ---- appended for the SFTP listener (mandates) ----
    /// Reply to `IssueSftpMandate`: the mandate exists.
    SftpMandateIssued {
        mandate_uuid: String,
        /// Unix seconds: end of the opening window.
        window_ends_at: i64,
    },
    /// Reply to `IssueSftpMandate`: refused, with a closed code.
    SftpMandateDenied {
        reason: SftpMandateDenial,
    },
    /// Reply to `ResolveSftpMandate`: accepted.
    SftpMandateResolved(Box<SftpMandateResolution>),
    /// Reply to `ResolveSftpMandate`: refused. No field on purpose: the
    /// proxy cannot tell an unknown secret from an expired mandate.
    SftpMandateRefused,
    /// Reply to `RevokeSftpMandate`. `revoked` is false when the mandate
    /// was unknown or already revoked.
    SftpMandateRevoked {
        revoked: bool,
    },
    /// Reply to `ListSftpMandateAddresses`. Carries no hash.
    SftpMandateAddresses {
        entries: Vec<SftpMandateAddress>,
    },

    // ---- appended for the SQL listener (mandates, transports, channels) ----
    /// Reply to `IssueDbMandate`: the mandate exists.
    DbMandateIssued {
        mandate_uuid: String,
        /// Unix seconds: end of the opening window.
        window_ends_at: i64,
    },
    /// Reply to `IssueDbMandate`: refused, with a closed code.
    DbMandateDenied {
        reason: DbMandateDenial,
    },
    /// Reply to `ResolveDbTransport`: accepted.
    DbTransportResolved(Box<DbTransportResolution>),
    /// Reply to `ResolveDbTransport`: refused. No field on purpose: the
    /// proxy cannot tell an unknown secret from an expired mandate.
    DbTransportRefused,
    /// Reply to `AuthorizeDbChannel`: accepted.
    DbChannelAuthorized(Box<DbChannelResolution>),
    /// Reply to `AuthorizeDbChannel`: refused. No field on purpose.
    DbChannelRefused,
    /// Reply to `RevokeDbMandate`. `revoked` is false when the mandate
    /// was unknown or already revoked.
    DbMandateRevoked {
        revoked: bool,
    },
    /// Reply to `ListDbMandateAddresses`. Carries no hash.
    DbMandateAddresses {
        entries: Vec<DbMandateAddress>,
    },
    /// Reply to `CloseDbTransport`. `closed` is false when the
    /// transport was unknown or already closed. Appended at END.
    DbTransportClosed {
        closed: bool,
    },
    /// Reply to `CloseOrphanDbTransports`: how many were closed.
    /// Appended at END.
    DbOrphanTransportsClosed {
        closed: u32,
    },
}

/// Entry describing one secret group a user can access.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct AccessibleSecretGroupEntry {
    pub secret_group_id: i32,
    /// `true` when this entry is the virtual "All secrets" singleton:
    /// the caller must resolve it to every active secret instead of
    /// joining `secret_secret_groups`.
    pub is_virtual_all: bool,
}

/// Seed user data for admin commands.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeedUser {
    pub username: String,
    pub email: String,
    pub password_hash: String,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub is_superuser: bool,
    pub is_staff: bool,
}

/// Seed asset data for admin commands.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeedAsset {
    pub name: String,
    pub hostname: String,
    pub port: i32,
    pub asset_type: String,
    pub group_id: Option<i32>,
    pub description: Option<String>,
}

/// Seed session data for admin commands.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeedSession {
    pub user_id: i32,
    pub asset_id: i32,
    pub session_type: String,
}

/// Unencrypted secret entry returned by ListUnencryptedSecrets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnencryptedSecretEntry {
    pub entry_type: String,
    pub id: i32,
    pub value: String,
}

/// Admin command sent to services via IPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AdminCommand {
    CreateUser {
        username: String,
        email: String,
        password_hash: String,
        is_superuser: bool,
        is_staff: bool,
    },
    ResetPassword {
        username: String,
        password_hash: String,
    },
    ResetMfa {
        username: String,
    },
    ListUnencryptedSecrets,
    UpdateUserMfaSecret {
        user_id: i32,
        encrypted_secret: String,
    },
    /// Reserved: vauban-web refuses it. It replaced a whole
    /// `connection_config` computed from a copy read earlier, which
    /// removed a pin or a mismatch flag stored since. Kept so that the
    /// positions of the variants after it do not move.
    UpdateAssetConnectionConfig {
        asset_id: i32,
        encrypted_config: String,
    },
    SeedUsers {
        users: Vec<SeedUser>,
    },
    SeedAssets {
        assets: Vec<SeedAsset>,
    },
    SeedSessions {
        sessions: Vec<SeedSession>,
    },
}

/// Admin command response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AdminResponse {
    Ok,
    Created { uuid: String },
    UnencryptedSecrets(Vec<UnencryptedSecretEntry>),
    Error(String),
}

/// Audit event types for vauban-audit.
///
/// Wire format: bincode serializes a fieldless enum by its variant INDEX, so
/// NEW variants MUST be appended at the END (never inserted/reordered) to keep
/// already-persisted WORM records and in-flight messages decodable.
/// [`AuditEventType::category`] is an exhaustive match (no `_` arm) so a new
/// variant fails to compile until it is classified; [`AuditEventType::COUNT`]
/// + the `audit_event_type_count_is_pinned` drift test pin the cardinality.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditEventType {
    // ---- auth (indices 0-1 frozen: emitted by proxy-ssh / web) ----
    AuthSuccess,
    AuthFailure,
    SessionStart,
    SessionEnd,
    CommandExecuted,
    AccessDenied,
    PolicyChange,
    // ---- appended for VAU-003 (broad web instrumentation) ----
    Logout,
    // MFA
    MfaEnrolled,
    MfaReset,
    MfaChallengePassed,
    MfaChallengeFailed,
    // sessions (web-side authorization decisions)
    SessionRequested,
    SessionTerminated,
    // user management
    UserCreated,
    UserUpdated,
    UserDeleted,
    UserActivated,
    UserDeactivated,
    RoleChanged,
    PasswordChanged,
    // access rules
    AccessRuleCreated,
    AccessRuleUpdated,
    AccessRuleDeleted,
    // user groups
    GroupCreated,
    GroupUpdated,
    GroupDeleted,
    GroupMemberAdded,
    GroupMemberRemoved,
    // asset groups
    AssetGroupCreated,
    AssetGroupUpdated,
    AssetGroupDeleted,
    AssetGroupMemberAdded,
    AssetGroupMemberRemoved,
    // assets
    AssetCreated,
    AssetUpdated,
    AssetDeleted,
    // JIT approvals
    ApprovalRequested,
    ApprovalGranted,
    ApprovalDenied,
    ApprovalCancelled,
    // ---- appended for VAU-008 (MFA setup hardening) ----
    // A TOTP secret was (re)generated during MFA setup (POST /mfa/setup/init,
    // CSRF + password step-up gated). Distinct from `MfaEnrolled`, which marks
    // the user confirming a valid code. Appended at the end to keep existing
    // wire discriminants stable.
    MfaSecretGenerated,
    // ---- appended for JIT grant revocation (post-approval verbs) ----
    // An APPROVED grant was revoked by an admin (terminal state; live
    // sessions are cascade-terminated). Appended at the end to keep
    // existing wire discriminants stable.
    ApprovalRevoked,
    // An APPROVED grant's window was recomputed (extend or shorten).
    ApprovalDurationUpdated,
    // ---- appended for organisational Vault Secrets (M2M API + admin) ----
    // Appended at the end to keep existing wire discriminants stable.
    /// An organisational secret row was created (web admin zone).
    VaultSecretCreated,
    /// Secret metadata and/or value updated (value change bumps `version`).
    VaultSecretUpdated,
    /// Secret hard-deleted (row removed; this WORM record is the trace).
    VaultSecretDeleted,
    /// Secret VALUE revealed through `GET /api/v1/vault/secrets/{uuid}/value`.
    /// Security-critical: emitted via `emit_audit_critical` (durable ack
    /// before the plaintext leaves the process).
    VaultSecretRead,
    /// Secret group lifecycle (admin zone, static groups only).
    SecretGroupCreated,
    SecretGroupUpdated,
    SecretGroupDeleted,
    /// Membership changes on `secret_secret_groups`.
    SecretGroupMemberAdded,
    SecretGroupMemberRemoved,
    /// Secret access rule lifecycle (group-to-group grants).
    SecretAccessRuleCreated,
    SecretAccessRuleUpdated,
    SecretAccessRuleDeleted,
    /// M2M vault API call denied because the caller's source IP could
    /// not be matched to a known, identity-verifiable asset (provenance
    /// gate). Non-blocking warn-level emission: the deny already
    /// happened, the audit is best-effort.
    VaultProvenanceDenied,
    /// A provenance candidate asset answered the active host-identity
    /// challenge with a fingerprint that does NOT match the pinned one
    /// (possible MITM / IP squatting). Security-critical: emitted via
    /// `emit_audit_critical` and NEVER cached.
    VaultHostIdentityMismatch,
    // ---- appended for MCP v1 (audit / WORM proofs) ----
    // Appended at the end to keep existing wire discriminants stable.
    /// MCP session envelope materialized in the L7 gateway.
    McpSessionOpened,
    /// `tools/call` forwarded upstream (whitelist + envelope ok).
    McpToolCallAllowed,
    /// `tools/call` denied by whitelist / constraints (`tool_not_allowed`).
    McpToolCallDenied,
    /// `tools/call` rate-limited (`rate_limited` / envelope throttle).
    McpToolCallThrottled,
    /// T1 never-widen: an update tried to add a tool absent from the
    /// current session whitelist (addition ignored).
    McpPrivilegeEscalationAttempt,
    /// JSONL session recording finalized; details carry blake3 hex + path.
    McpRecordingFinalized,
    /// Envelope `on_exceed=alert` threshold crossed (dedup 60 s / session).
    /// Spec event name: `mcp_envelope_threshold`.
    McpEnvelopeThreshold,
    /// Session entered `suspended` (envelope / ops / policy / clientinfo).
    McpSessionSuspended,
    /// Session resumed from `suspended` (recours).
    McpSessionResumed,
    /// HITL pending created for a `tools/call` (`-32030`).
    McpHitlPending,
    /// HITL approve|deny decided.
    McpHitlDecided,
    /// HITL pending expired (TTL).
    McpHitlExpired,
    /// Mid-session `clientInfo` drift (pin violation).
    McpClientinfoDrift,
    // ---- appended for TRUSTED R0 (addressable access decisions) ----
    /// MCP (or shared terminate core) recorded an access decision that
    /// cut/restricted a live visit. Details carry `decision_id`, reason,
    /// actor. Emitted via `emit_audit_critical` (forced seal).
    McpAccessDecision,
    // ---- appended for TRUSTED R1 (contestation / recours) ----
    /// Contestation opened against an access decision.
    McpContestationOpened,
    /// Contestation resolved (upheld or overturned).
    McpContestationResolved,
    // ---- appended for TRUSTED R2 (attribute lifecycle / key compromise) ----
    /// API key (`vbn_`) revoked; live MCP sessions for that key cut.
    ApiKeyRevoked,
    /// API key (`vbn_`) rotated; previous secret dead; live MCP sessions cut.
    ApiKeyRotated,
    // ---- appended for LDAPS group aggregation Phase 1 ----
    /// Case A: `user_groups` replaced from mapped directory keys.
    LdapAggregationReplaced,
    /// Case A produced an empty mapped set (may follow a nonempty one).
    LdapAggregationEmptied,
    /// Fail-closed threshold crossed: LDAP group memberships purged.
    LdapAggregationPurgedFailsafe,
    // ---- appended for MCP two-phase tools/call recording ----
    /// An allowed tools/call reached the upstream phase and failed
    /// (`outcome` = `upstream_error` | `timeout` in the JSONL result line).
    McpToolCallUpstreamFailed,
    // ---- appended for MCP tool quarantine (CIS MCP 4.1.1) ----
    /// A live upstream tool / instructions definition differs from the
    /// approved fingerprint: quarantined by the proxy, set back to pending
    /// by web.
    McpToolDefinitionDrift,
    // ---- appended for RDP Kerberos (classified NLA failures) ----
    /// The NLA leg of an RDP session failed. Details carry the asset, the
    /// `RdpAuthFailure` reason and the `RdpAuthMode`.
    RdpAuthFailed,
    // ---- appended for the SFTP listener (mandates) ----
    /// An SFTP mandate was issued after a TOTP step-up. Details carry the
    /// asset, the mandate id, where it was issued from and the client
    /// address. Never the secret nor its hash.
    SftpMandateIssued,
    /// An SFTP mandate was revoked. Details carry the mandate id, the
    /// author and the reason.
    SftpMandateRevoked,
    // ---- appended for the SQL listener (mandates) ----
    /// A SQL mandate was issued after a TOTP step-up. Details carry the
    /// asset, the engine, the mandate id and the end of its opening
    /// window. Never the secret nor its hash.
    DbMandateIssued,
    /// A SQL mandate was revoked. Details carry the mandate id and the
    /// reason.
    DbMandateRevoked,
    // ---- appended for live session monitoring ----
    /// An operator started watching a live SSH or RDP session. Sealed
    /// BEFORE the first picture reaches the operator. Details carry the
    /// observation id, the owner, the asset, the protocol and the
    /// reason the operator gave. Never any screen content.
    SessionObservationStarted,
    /// The operator stopped watching, or the session ended. Details
    /// carry the observation id, the duration and the cause code.
    SessionObservationStopped,
    /// A live view was refused before it started (quota, no owner
    /// attached, owner not informed, audit unavailable, ...). Details
    /// carry the cause code.
    SessionObservationDenied,
    /// A running live view was cut by the bastion: permission or
    /// access rule withdrawn, login expired, revalidation unavailable.
    /// Details carry the observation id, the duration and the cause.
    SessionObservationRevoked,
    // ---- appended for asset provisioning over the API ----
    /// API key (`vbn_`) issued from the account pages. Details carry the
    /// key UUID, its scopes and its expiry. Never the key nor its hash.
    ApiKeyIssued,
    /// The API was asked to pin the identity of an asset (SSH host key,
    /// RDP certificate). Details carry the asset, the key and the
    /// outcome, whether it was stored or refused.
    AssetAnchorPinned,
    /// The API was asked to test the connection of an asset. Details
    /// carry the asset, the key and the outcome code.
    AssetConnectionTested,
    // ---- appended for contestation claims ----
    /// A contestation's claim changed hands without a decision: released
    /// after 24 h (`change: "expired"`) or taken over by an administrator
    /// (`change: "taken_over"`). Details carry the contestation, the
    /// reviewer before and after.
    McpContestationClaimChanged,
    // ---- appended for what left no trace ----
    /// Login sessions of an account were ended by somebody else than their
    /// user, or with the privileges they were opened with. Details carry the
    /// account, the reason and how many.
    AuthSessionRevoked,
    /// An account was locked after too many failures.
    AccountLocked,
    /// An administrator unlocked an account.
    AccountUnlocked,
    /// API keys were erased for good, long after they ended.
    ApiKeyPurged,
    /// A recording was erased: its session and why.
    RecordingDeleted,
    /// An administrator decided about an engineering workstation: its
    /// request approved or rejected, or itself disabled, enabled, retired.
    WorkstationDecided,
    /// An administrator let the directory give back what another had taken:
    /// a deleted account, or a group of a user.
    DirectoryHoldReleased,
    /// vauban-audit described a recording and keeps its digests. Written by
    /// the audit service itself: nobody else may say it.
    RecordingSealed,
    /// A recording was not what had been sealed when somebody read it.
    RecordingAltered,
    /// The SFTP or the SQL listener turned connections away: an address no
    /// access was issued to, too many at once, or a secret that opens nothing.
    /// One line for an address and a reason, then at most one a minute.
    MandateRefused,
}

impl AuditEventType {
    /// Number of variants. Pinned by `audit_event_type_count_is_pinned`.
    pub const COUNT: usize = 104;

    /// Every variant, for table-driven tests and drift checks.
    pub const ALL: [AuditEventType; Self::COUNT] = [
        AuditEventType::AuthSuccess,
        AuditEventType::AuthFailure,
        AuditEventType::SessionStart,
        AuditEventType::SessionEnd,
        AuditEventType::CommandExecuted,
        AuditEventType::AccessDenied,
        AuditEventType::PolicyChange,
        AuditEventType::Logout,
        AuditEventType::MfaEnrolled,
        AuditEventType::MfaReset,
        AuditEventType::MfaChallengePassed,
        AuditEventType::MfaChallengeFailed,
        AuditEventType::SessionRequested,
        AuditEventType::SessionTerminated,
        AuditEventType::UserCreated,
        AuditEventType::UserUpdated,
        AuditEventType::UserDeleted,
        AuditEventType::UserActivated,
        AuditEventType::UserDeactivated,
        AuditEventType::RoleChanged,
        AuditEventType::PasswordChanged,
        AuditEventType::AccessRuleCreated,
        AuditEventType::AccessRuleUpdated,
        AuditEventType::AccessRuleDeleted,
        AuditEventType::GroupCreated,
        AuditEventType::GroupUpdated,
        AuditEventType::GroupDeleted,
        AuditEventType::GroupMemberAdded,
        AuditEventType::GroupMemberRemoved,
        AuditEventType::AssetGroupCreated,
        AuditEventType::AssetGroupUpdated,
        AuditEventType::AssetGroupDeleted,
        AuditEventType::AssetGroupMemberAdded,
        AuditEventType::AssetGroupMemberRemoved,
        AuditEventType::AssetCreated,
        AuditEventType::AssetUpdated,
        AuditEventType::AssetDeleted,
        AuditEventType::ApprovalRequested,
        AuditEventType::ApprovalGranted,
        AuditEventType::ApprovalDenied,
        AuditEventType::ApprovalCancelled,
        AuditEventType::MfaSecretGenerated,
        AuditEventType::ApprovalRevoked,
        AuditEventType::ApprovalDurationUpdated,
        AuditEventType::VaultSecretCreated,
        AuditEventType::VaultSecretUpdated,
        AuditEventType::VaultSecretDeleted,
        AuditEventType::VaultSecretRead,
        AuditEventType::SecretGroupCreated,
        AuditEventType::SecretGroupUpdated,
        AuditEventType::SecretGroupDeleted,
        AuditEventType::SecretGroupMemberAdded,
        AuditEventType::SecretGroupMemberRemoved,
        AuditEventType::SecretAccessRuleCreated,
        AuditEventType::SecretAccessRuleUpdated,
        AuditEventType::SecretAccessRuleDeleted,
        AuditEventType::VaultProvenanceDenied,
        AuditEventType::VaultHostIdentityMismatch,
        AuditEventType::McpSessionOpened,
        AuditEventType::McpToolCallAllowed,
        AuditEventType::McpToolCallDenied,
        AuditEventType::McpToolCallThrottled,
        AuditEventType::McpPrivilegeEscalationAttempt,
        AuditEventType::McpRecordingFinalized,
        AuditEventType::McpEnvelopeThreshold,
        AuditEventType::McpSessionSuspended,
        AuditEventType::McpSessionResumed,
        AuditEventType::McpHitlPending,
        AuditEventType::McpHitlDecided,
        AuditEventType::McpHitlExpired,
        AuditEventType::McpClientinfoDrift,
        AuditEventType::McpAccessDecision,
        AuditEventType::McpContestationOpened,
        AuditEventType::McpContestationResolved,
        AuditEventType::ApiKeyRevoked,
        AuditEventType::ApiKeyRotated,
        AuditEventType::LdapAggregationReplaced,
        AuditEventType::LdapAggregationEmptied,
        AuditEventType::LdapAggregationPurgedFailsafe,
        AuditEventType::McpToolCallUpstreamFailed,
        AuditEventType::McpToolDefinitionDrift,
        AuditEventType::RdpAuthFailed,
        AuditEventType::SftpMandateIssued,
        AuditEventType::SftpMandateRevoked,
        AuditEventType::DbMandateIssued,
        AuditEventType::DbMandateRevoked,
        AuditEventType::SessionObservationStarted,
        AuditEventType::SessionObservationStopped,
        AuditEventType::SessionObservationDenied,
        AuditEventType::SessionObservationRevoked,
        AuditEventType::ApiKeyIssued,
        AuditEventType::AssetAnchorPinned,
        AuditEventType::AssetConnectionTested,
        AuditEventType::McpContestationClaimChanged,
        AuditEventType::AuthSessionRevoked,
        AuditEventType::AccountLocked,
        AuditEventType::AccountUnlocked,
        AuditEventType::ApiKeyPurged,
        AuditEventType::RecordingDeleted,
        AuditEventType::WorkstationDecided,
        AuditEventType::DirectoryHoldReleased,
        AuditEventType::RecordingSealed,
        AuditEventType::RecordingAltered,
        AuditEventType::MandateRefused,
    ];

    /// Coarse category, for log pivoting and the drift test. EXHAUSTIVE match
    /// (no `_` arm): a new variant must be classified or the build fails.
    #[must_use]
    pub fn category(&self) -> &'static str {
        match self {
            AuditEventType::AuthSuccess
            | AuditEventType::AuthFailure
            | AuditEventType::Logout
            | AuditEventType::LdapAggregationReplaced
            | AuditEventType::LdapAggregationEmptied
            | AuditEventType::LdapAggregationPurgedFailsafe
            | AuditEventType::AuthSessionRevoked => "auth",
            AuditEventType::MfaEnrolled
            | AuditEventType::MfaReset
            | AuditEventType::MfaChallengePassed
            | AuditEventType::MfaChallengeFailed
            | AuditEventType::MfaSecretGenerated => "mfa",
            AuditEventType::SessionStart
            | AuditEventType::SessionEnd
            | AuditEventType::SessionRequested
            | AuditEventType::SessionTerminated
            | AuditEventType::CommandExecuted
            | AuditEventType::RdpAuthFailed
            | AuditEventType::SftpMandateIssued
            | AuditEventType::SftpMandateRevoked
            | AuditEventType::DbMandateIssued
            | AuditEventType::DbMandateRevoked
            | AuditEventType::SessionObservationStarted
            | AuditEventType::SessionObservationStopped
            | AuditEventType::SessionObservationDenied
            | AuditEventType::SessionObservationRevoked
            | AuditEventType::RecordingDeleted
            | AuditEventType::RecordingSealed
            | AuditEventType::RecordingAltered
            | AuditEventType::MandateRefused => "session",
            AuditEventType::UserCreated
            | AuditEventType::UserUpdated
            | AuditEventType::UserDeleted
            | AuditEventType::UserActivated
            | AuditEventType::UserDeactivated
            | AuditEventType::RoleChanged
            | AuditEventType::PasswordChanged
            | AuditEventType::AccountLocked
            | AuditEventType::AccountUnlocked
            | AuditEventType::ApiKeyPurged
            | AuditEventType::DirectoryHoldReleased => "user",
            AuditEventType::AccessRuleCreated
            | AuditEventType::AccessRuleUpdated
            | AuditEventType::AccessRuleDeleted
            | AuditEventType::GroupCreated
            | AuditEventType::GroupUpdated
            | AuditEventType::GroupDeleted
            | AuditEventType::GroupMemberAdded
            | AuditEventType::GroupMemberRemoved
            | AuditEventType::AssetGroupCreated
            | AuditEventType::AssetGroupUpdated
            | AuditEventType::AssetGroupDeleted
            | AuditEventType::AssetGroupMemberAdded
            | AuditEventType::AssetGroupMemberRemoved
            | AuditEventType::PolicyChange
            | AuditEventType::WorkstationDecided => "policy",
            AuditEventType::AssetCreated
            | AuditEventType::AssetUpdated
            | AuditEventType::AssetDeleted
            | AuditEventType::AssetAnchorPinned
            | AuditEventType::AssetConnectionTested => "asset",
            AuditEventType::ApprovalRequested
            | AuditEventType::ApprovalGranted
            | AuditEventType::ApprovalDenied
            | AuditEventType::ApprovalCancelled
            | AuditEventType::ApprovalRevoked
            | AuditEventType::ApprovalDurationUpdated => "approval",
            AuditEventType::VaultSecretCreated
            | AuditEventType::VaultSecretUpdated
            | AuditEventType::VaultSecretDeleted
            | AuditEventType::VaultSecretRead
            | AuditEventType::SecretGroupCreated
            | AuditEventType::SecretGroupUpdated
            | AuditEventType::SecretGroupDeleted
            | AuditEventType::SecretGroupMemberAdded
            | AuditEventType::SecretGroupMemberRemoved
            | AuditEventType::SecretAccessRuleCreated
            | AuditEventType::SecretAccessRuleUpdated
            | AuditEventType::SecretAccessRuleDeleted
            | AuditEventType::VaultProvenanceDenied
            | AuditEventType::VaultHostIdentityMismatch => "vault",
            AuditEventType::AccessDenied => "denied",
            AuditEventType::McpSessionOpened
            | AuditEventType::McpToolCallAllowed
            | AuditEventType::McpToolCallDenied
            | AuditEventType::McpToolCallThrottled
            | AuditEventType::McpPrivilegeEscalationAttempt
            | AuditEventType::McpRecordingFinalized
            | AuditEventType::McpEnvelopeThreshold
            | AuditEventType::McpSessionSuspended
            | AuditEventType::McpSessionResumed
            | AuditEventType::McpHitlPending
            | AuditEventType::McpHitlDecided
            | AuditEventType::McpHitlExpired
            | AuditEventType::McpClientinfoDrift
            | AuditEventType::McpAccessDecision
            | AuditEventType::McpContestationOpened
            | AuditEventType::McpContestationResolved
            | AuditEventType::McpContestationClaimChanged
            | AuditEventType::McpToolCallUpstreamFailed
            | AuditEventType::McpToolDefinitionDrift => "mcp",
            AuditEventType::ApiKeyRevoked
            | AuditEventType::ApiKeyRotated
            | AuditEventType::ApiKeyIssued => "user",
        }
    }
}

/// Input events for RDP sessions, sent from browser to proxy.
///
/// Scancodes follow the PS/2 Set 1 encoding (same as IronRDP FastPath).
/// Extended keys (arrows, numpad enter, etc.) use 0xE0xx codes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RdpInputEvent {
    /// Key pressed (scancode = PS/2 Set 1 make code).
    KeyPressed { scancode: u16 },
    /// Key released.
    KeyReleased { scancode: u16 },
    /// Mouse moved to absolute position.
    MouseMove { x: u16, y: u16 },
    /// Mouse button pressed (0=left, 1=middle, 2=right).
    MouseButtonPressed { button: u8 },
    /// Mouse button released.
    MouseButtonReleased { button: u8 },
    /// Mouse wheel scroll (vertical=true for Y axis, amount is direction).
    WheelScroll { vertical: bool, amount: i16 },

    // ── High-level variants from web frontend ─────────────────────
    // The proxy converts these into the low-level variants above.
    /// Mouse button with position (from web frontend).
    MouseButton {
        button: u8,
        pressed: bool,
        x: u16,
        y: u16,
    },
    /// Mouse wheel with raw delta (from web frontend).
    MouseWheel { delta_x: i16, delta_y: i16 },
    /// Keyboard event with JavaScript key code (from web frontend).
    /// The proxy maps `code` to a PS/2 scancode.
    Keyboard {
        code: String,
        key: String,
        pressed: bool,
        shift: bool,
        ctrl: bool,
        alt: bool,
        meta: bool,
        /// Browser lock-key states (`KeyboardEvent.getModifierState`).
        /// The proxy emits an RDP Synchronize Event when they drift from
        /// the last state it synchronized. `serde(default)` keeps older
        /// senders (no lock fields) decodable.
        #[serde(default)]
        caps_lock: bool,
        #[serde(default)]
        num_lock: bool,
        #[serde(default)]
        scroll_lock: bool,
    },
    /// Release every held key and mouse button (stuck-modifier fix).
    ///
    /// Sent when the browser canvas loses focus (blur, tab switch) or when
    /// a WebSocket (re)connects to an existing proxy session: the keyup
    /// events for held modifiers never reach the canvas in those cases, so
    /// the RDP server would otherwise believe Shift/Ctrl/Alt/Meta are held
    /// forever.
    ReleaseAll,
}

/// Direction of a captured IACS relay chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IacsRecordingDirection {
    /// Bytes flowing from the EWS toward the industrial asset.
    EwsToAsset,
    /// Bytes flowing from the asset toward the EWS.
    AssetToEws,
}

/// SSH recording event type for asciicast v2 format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SshRecordingEvent {
    /// Server output ("o" in asciicast).
    Output,
    /// User input, redacted by proxy before sending ("i" in asciicast).
    Input,
    /// Terminal resize ("r" in asciicast).
    Resize,
}

/// Frozen phase codes for [`IacsTunnelSnapshotEntry::phase`].
///
/// Mapping mirrors the proxy's live-state sources:
/// - `0` = pending EWS handshake ([`PendingSessions`])
/// - `1` = authenticated SSH login, no open channel yet
/// - `2` = at least one `direct-tcpip` channel in the tunnel registry
pub const IACS_SNAPSHOT_PHASE_WAITING_CLIENT: u8 = 0;
pub const IACS_SNAPSHOT_PHASE_EWS_CONNECTED: u8 = 1;
pub const IACS_SNAPSHOT_PHASE_TUNNEL_ACTIVE: u8 = 2;

/// One live IACS tunnel as reported by `vauban-proxy-iacs` on boot
/// resync.
///
/// SECURITY: this struct MUST NOT grow fields that carry
/// `session_token` bytes or `ews_pubkey_fp`. Those stay proxy-local;
/// the snapshot is only enough for vauban-web to rehydrate
/// `proxy_sessions` status / peer / counters. Pinned by the proxy
/// snapshot-builder source pin (no token copy).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IacsTunnelSnapshotEntry {
    pub session_id: String,
    /// Frozen phase: 0=waiting_client, 1=ews_connected, 2=tunnel_active
    pub phase: u8,
    pub peer_ip: Option<String>,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub user_uuid: String,
    pub asset_uuid: String,
    pub ews_uuid: String,
}

/// All IPC messages exchanged between services.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Message {
    // ========== Control messages ==========
    Control(ControlMessage),

    // ========== Authentication (Web -> Auth) ==========
    AuthRequest {
        request_id: u64,
        username: String,
        /// Credential type varies: password hash, token, etc.
        credential: Vec<u8>,
        source_ip: IpAddr,
    },
    AuthResponse {
        request_id: u64,
        result: AuthResult,
    },

    /// MFA verification (Web -> Auth)
    MfaVerify {
        request_id: u64,
        challenge_id: String,
        code: String,
    },
    MfaVerifyResponse {
        request_id: u64,
        success: bool,
        session_id: Option<String>,
    },

    // ========== Password hashing (Web -> Auth) ==========
    /// Verify a password against a stored Argon2id hash.
    AuthVerifyPassword {
        request_id: u64,
        password_hash: String,
        password: SensitiveString,
    },
    AuthVerifyPasswordResponse {
        request_id: u64,
        valid: bool,
    },

    /// Hash a plaintext password with Argon2id.
    AuthHashPassword {
        request_id: u64,
        password: SensitiveString,
    },
    AuthHashPasswordResponse {
        request_id: u64,
        hash: Option<String>,
        error: Option<String>,
    },

    // ========== RBAC (Web/Auth/Proxy -> Rbac) ==========
    RbacCheck {
        request_id: u64,
        subject: String,
        object: String,
        action: String,
    },
    RbacResponse {
        request_id: u64,
        result: RbacResult,
    },

    // ========== Vault Crypto (Any service -> Vault) ==========
    //
    // SECURITY: Earlier revisions defined `VaultGetSecret` / `VaultGetCredential`
    // (and their `*Response` counterparts) as legacy fail-open placeholders that
    // returned `data: None` / `credential: None` silently. They were removed in
    // the post-MFA security pass because:
    //   1. No production code path consumed them.
    //   2. A future caller that interpreted `Ok(None)` as "no credential needed"
    //      would silently bypass authentication for the affected asset.
    // All credential / secret access must go through the encrypted-transit verbs
    // below (`VaultEncrypt` / `VaultDecrypt` / `VaultMfa*`).
    /// Encrypt plaintext with a named key domain.
    VaultEncrypt {
        request_id: u64,
        /// Key domain: "credentials", "mfa", etc.
        domain: String,
        /// Plaintext to encrypt.
        /// Wrapped in `SensitiveString` for zeroize-on-drop during IPC transport.
        plaintext: SensitiveString,
    },
    VaultEncryptResponse {
        request_id: u64,
        /// Versioned ciphertext (e.g. "v1:BASE64..."), None on error.
        ciphertext: Option<String>,
        error: Option<String>,
    },

    /// Decrypt ciphertext with a named key domain.
    VaultDecrypt {
        request_id: u64,
        /// Key domain: "credentials", "mfa", etc.
        domain: String,
        /// Versioned ciphertext as stored in the database.
        ciphertext: String,
    },
    VaultDecryptResponse {
        request_id: u64,
        /// Decrypted plaintext, None on error.
        /// Wrapped in `SensitiveString` for zeroize-on-drop during IPC transport.
        plaintext: Option<SensitiveString>,
        error: Option<String>,
    },

    // ========== Vault MFA (Web -> Vault) ==========
    /// Generate a new TOTP secret, encrypt it, and return both forms.
    /// The vault generates the secret, encrypts it for DB storage, and returns
    /// the plaintext as a `SensitiveString` (zeroize-on-drop) so the web layer
    /// can generate the QR code locally. QR generation is NOT done in the vault.
    VaultMfaGenerate {
        request_id: u64,
        /// Username (unused by vault, passed through for consistency).
        username: String,
        /// Issuer (unused by vault, passed through for consistency).
        issuer: String,
    },
    VaultMfaGenerateResponse {
        request_id: u64,
        /// Encrypted TOTP secret (store in DB as mfa_secret).
        encrypted_secret: Option<String>,
        /// Plaintext TOTP secret in base32 for QR code generation by the web layer.
        /// Wrapped in `SensitiveString` for zeroize-on-drop during IPC transport.
        plaintext_secret: Option<SensitiveString>,
        error: Option<String>,
    },

    /// Verify a TOTP code against an encrypted secret.
    VaultMfaVerify {
        request_id: u64,
        /// Encrypted TOTP secret as stored in DB.
        encrypted_secret: String,
        /// 6-digit TOTP code entered by the user.
        code: String,
    },
    VaultMfaVerifyResponse {
        request_id: u64,
        /// true if the code is the one of the current time step.
        valid: bool,
        /// true if it is the one of the time step before: refused all the
        /// same, and the user is told to wait for the next one.
        expired: bool,
        error: Option<String>,
    },

    /// Decrypt an encrypted TOTP secret and return the plaintext.
    /// Used by vauban-web to re-generate QR codes from existing encrypted secrets.
    VaultMfaGetSecret {
        request_id: u64,
        /// Encrypted TOTP secret as stored in DB.
        encrypted_secret: String,
    },
    VaultMfaGetSecretResponse {
        request_id: u64,
        /// Decrypted TOTP secret in base32, wrapped in `SensitiveString` for zeroize-on-drop.
        plaintext_secret: Option<SensitiveString>,
        error: Option<String>,
    },

    // ========== Audit (Web/Proxy -> Audit) ==========
    AuditEvent {
        timestamp: u64,
        event_type: AuditEventType,
        user_id: Option<String>,
        session_id: Option<String>,
        source_ip: Option<IpAddr>,
        details: String,
    },
    /// Acknowledgement from audit service: the event was durably persisted to
    /// the WORM log (hash-chained) before this ack was sent.
    AuditAck {
        timestamp: u64,
    },
    /// Negative acknowledgement: the audit service could NOT persist the event
    /// (broker failure, write error, ...). The producer MUST treat a security-
    /// sensitive event as failed when it receives this (fail-closed). Correlated
    /// by `timestamp` like `AuditAck`.
    AuditNack {
        timestamp: u64,
        error: String,
    },

    /// Session recording chunk (Proxy -> Audit).
    SessionRecordingChunk {
        session_id: String,
        sequence: u64,
        data: Vec<u8>,
    },

    // ========== SSH Session (Web <-> ProxySsh) ==========
    /// Request to open an SSH session.
    SshSessionOpen {
        request_id: u64,
        /// UUID generated by vauban-web.
        session_id: String,
        /// Authenticated Vauban user ID.
        user_id: String,
        /// Asset UUID from database.
        asset_id: String,
        /// Target hostname or IP address.
        asset_host: String,
        /// SSH port (default 22).
        asset_port: u16,
        /// SSH username on target server.
        username: String,
        /// Terminal width in columns.
        terminal_cols: u16,
        /// Terminal height in rows.
        terminal_rows: u16,
        /// Authentication type: "password" or "ssh_key".
        auth_type: String,
        /// SECURITY (#4 - zero clear-text credentials on the web->proxy
        /// IPC): the three credential fields below are NO LONGER the
        /// secrets themselves. They are the **vault ciphertexts**
        /// (`"v1:BASE64..."`) exactly as stored in
        /// `assets.connection_config`. vauban-web ships them verbatim
        /// (it never decrypts), and vauban-proxy-ssh materialises the
        /// plaintext via its decrypt-only `VaultDecryptClient` moments
        /// before building the russh credential, inside its own
        /// sandboxed address space. A ciphertext is not a secret (it is
        /// useless without the vault master key), so these are plain
        /// `String` and may appear in Debug / logs.
        ///
        /// Vault ciphertext of the password (if auth_type == "password").
        password_ciphertext: Option<String>,
        /// Vault ciphertext of the PEM private key (if auth_type == "ssh_key").
        private_key_ciphertext: Option<String>,
        /// Vault ciphertext of the private-key passphrase (optional).
        passphrase_ciphertext: Option<String>,
        /// Expected SSH host key in OpenSSH format (e.g. "ssh-ed25519 AAAA...").
        /// The proxy MUST verify the server key matches before continuing.
        /// `None` or a blank value is refused: the proxy never connects to a
        /// target without a pinned key.
        expected_host_key: Option<String>,
        /// SECURITY: Bincode-serialized `shared::session_token::SessionToken`
        /// minted by vauban-access. The proxy MUST verify this token
        /// (user_uuid, asset_uuid, protocol = "ssh", session_id) before
        /// invoking `AccessGuard::authorize`. Empty vector or any
        /// verification failure MUST collapse to a fail-closed denial.
        /// See `docs/technical/Vauban_AccessGuard_Architecture_EN(1.1).md` §3.
        session_token: Vec<u8>,
    },

    /// Response confirming session opened or error.
    SshSessionOpened {
        request_id: u64,
        session_id: String,
        success: bool,
        /// Error message if success is false.
        error: Option<String>,
    },

    /// Bidirectional terminal data (Web <-> ProxySsh).
    SshData {
        session_id: String,
        data: Vec<u8>,
    },

    /// Request to close an SSH session.
    SshSessionClose {
        session_id: String,
    },

    /// Terminal resize event.
    SshResize {
        session_id: String,
        cols: u16,
        rows: u16,
    },

    // ========== SSH Host Key (Web <-> ProxySsh) ==========
    /// Request to fetch the SSH host key from a target server.
    /// The proxy performs a minimal SSH handshake (key exchange only, no auth)
    /// and returns the server's public key.
    SshFetchHostKey {
        request_id: u64,
        /// Target hostname or IP address.
        asset_host: String,
        /// SSH port.
        asset_port: u16,
    },

    /// Response with the fetched SSH host key.
    SshHostKeyResult {
        request_id: u64,
        success: bool,
        /// Host key in OpenSSH format (e.g. "ssh-ed25519 AAAA...").
        host_key: Option<String>,
        /// SHA-256 fingerprint for display (e.g. "SHA256:abc123...").
        key_fingerprint: Option<String>,
        /// Error message if success is false.
        error: Option<String>,
    },

    // ========== RDP Session (Web <-> ProxyRdp) ==========
    /// Request to open an RDP session.
    RdpSessionOpen {
        request_id: u64,
        /// UUID generated by vauban-web.
        session_id: String,
        /// Authenticated Vauban user ID.
        user_id: String,
        /// Asset UUID from database.
        asset_id: String,
        /// Target hostname or IP address.
        asset_host: String,
        /// RDP port (default 3389).
        asset_port: u16,
        /// RDP username on target server.
        username: String,
        /// Password for RDP authentication.
        /// Wrapped in `SensitiveString` for zeroize-on-drop and redacted Debug.
        password: Option<SensitiveString>,
        /// Windows domain (optional).
        domain: Option<String>,
        /// Requested desktop width in pixels.
        desktop_width: u16,
        /// Requested desktop height in pixels.
        desktop_height: u16,
        /// VAU-001: pinned SHA-256 fingerprint of the target server's TLS
        /// `SubjectPublicKeyInfo` (format `SHA256:<base64>`), sourced from
        /// `assets.connection_config.rdp_server_cert_fingerprint`. The proxy
        /// MUST refuse the TLS handshake (fail-closed) unless the live
        /// server SPKI matches. `None` / empty MUST collapse to a
        /// fail-closed denial (no session without a pinned certificate),
        /// mirroring the SSH `expected_host_key` contract.
        expected_cert_fingerprint: Option<String>,
        /// SECURITY: Bincode-serialized `shared::session_token::SessionToken`
        /// minted by vauban-access. The proxy MUST verify this token
        /// (user_uuid, asset_uuid, protocol = "rdp", session_id) before
        /// invoking `AccessGuard::authorize`. Empty vector or any
        /// verification failure MUST collapse to a fail-closed denial.
        /// See `docs/technical/Vauban_AccessGuard_Architecture_EN(1.1).md` §3.
        session_token: Vec<u8>,
        /// NLA authentication mode for the CredSSP leg (fail-closed: in
        /// `KerberosRestrictedAdmin` mode the proxy NEVER falls back to
        /// NTLM).
        rdp_auth_mode: RdpAuthMode,
    },

    /// Response confirming RDP session opened or error.
    RdpSessionOpened {
        request_id: u64,
        session_id: String,
        success: bool,
        /// Actual desktop width negotiated with server.
        desktop_width: u16,
        /// Actual desktop height negotiated with server.
        desktop_height: u16,
        /// Error message if success is false.
        error: Option<String>,
    },

    // ========== RDP Server Certificate (Web <-> ProxyRdp) ==========
    /// VAU-001: request to fetch the TLS server certificate SPKI from a
    /// target RDP server (TOFU pinning workflow). The proxy performs the
    /// minimal RDP/X.224 negotiation + TLS upgrade with an accept-any
    /// verifier (no certificate is pinned yet), extracts the server SPKI,
    /// and closes the connection WITHOUT CredSSP/NLA. Mirrors
    /// `SshFetchHostKey`.
    RdpFetchServerCert {
        request_id: u64,
        asset_host: String,
        asset_port: u16,
    },

    /// Response carrying the fetched RDP server SPKI + fingerprint.
    /// Mirrors `SshHostKeyResult`.
    RdpServerCertResult {
        request_id: u64,
        success: bool,
        /// Base64-encoded `SubjectPublicKeyInfo` DER (forensic / display).
        server_spki: Option<String>,
        /// `SHA256:<base64>` fingerprint of the SPKI (comparison value).
        cert_fingerprint: Option<String>,
        /// Error message if success is false.
        error: Option<String>,
    },

    // ========== IACS Tunnel (Web -> ProxyIacs) ==========
    //
    // The IACS tunnel lifecycle is staged:
    //
    // 1. vauban-web validates the asset / EWS / quotas / access-rule
    //    and mints a `SessionToken` via vauban-access bound to
    //    (host=asset.hostname, port=asset.port, target_service=ProxyIacs,
    //    session_id, user, asset, "iacs_tunnel").
    // 2. vauban-web emits `IacsTunnelOpen` to vauban-proxy-iacs with
    //    the per-asset target plus the EWS public-key fingerprint
    //    pinned in the EWS row (so the proxy can authenticate the
    //    `ssh -L` handshake without DB access).
    // 3. vauban-proxy-iacs verifies the token in `Verifier::Proxy`
    //    role, stores the entry in `PendingSessions`, replies
    //    `IacsTunnelOpened { success: true }`. The wait for the EWS
    //    handshake is asynchronous from the IPC roundtrip's view.
    // 4. When the EWS opens its `direct-tcpip`, vauban-proxy-iacs
    //    re-checks via `AccessGuard` (defense-in-depth) then sends
    //    `TcpConnectRequest { target_service: ProxyIacs, host, port,
    //    session_token }` to the supervisor. The supervisor
    //    DNS-resolves and connects, then hands the FD back via
    //    SCM_RIGHTS.
    // 5. On EWS close (or watchdog termination via
    //    `IacsTunnelTerminate`), vauban-proxy-iacs emits
    //    `IacsTunnelClosed` with the byte counters.
    /// Open a new IACS tunnel pending entry.
    IacsTunnelOpen {
        request_id: u64,
        /// `proxy_sessions.uuid` -- the EWS will use this string as
        /// the SSH `user` field at handshake time.
        session_id: String,
        /// Owning user UUID (`users.uuid`).
        user_uuid: String,
        /// Industrial asset UUID (`assets.uuid`).
        asset_uuid: String,
        /// EWS UUID (`ews.uuid`) pinned by vauban-web before the
        /// IPC send; vauban-proxy-iacs trusts this value.
        ews_uuid: String,
        /// SHA-256 hex (lowercase, 64 chars) of the EWS public-key
        /// wire encoding. Sole authentication criterion in
        /// `auth_publickey` on the proxy side.
        ews_pubkey_fp: String,
        /// Asset hostname (FQDN or IP). Resolved by the supervisor
        /// at `TcpConnectRequest` time. NEVER resolved on the proxy
        /// (post-Capsicum, no DNS).
        asset_host: String,
        /// Asset port.
        asset_port: u16,
        /// Industrial protocol label (`modbus`, `opcua`, `tcp`,
        /// ...). Stored in `proxy_sessions.industrial_protocol`;
        /// not used by the proxy for routing.
        industrial_protocol: String,
        /// TTL in seconds for the pending entry, mirrors
        /// `industrial.iacs_tunnel.waiting_client_ttl_seconds`.
        ttl_seconds: u32,
        /// Bincode-serialised `shared::session_token::SessionToken`
        /// minted by vauban-access in `Verifier::Proxy` role for
        /// vauban-proxy-iacs. The proxy verifies it locally before
        /// inserting into `PendingSessions`, then re-presents it on
        /// the supervisor `TcpConnectRequest` (the supervisor
        /// re-verifies it in `Verifier::Supervisor` role).
        session_token: Vec<u8>,
    },

    /// Acknowledgement from vauban-proxy-iacs that the pending
    /// entry was inserted (or rejected).
    IacsTunnelOpened {
        request_id: u64,
        session_id: String,
        success: bool,
        /// Optional human-readable error (logged but never sent to
        /// the EWS).
        error: Option<String>,
    },

    /// Lifecycle close event emitted by vauban-proxy-iacs (EWS
    /// disconnected, watchdog terminated, internal error).
    IacsTunnelClosed {
        request_id: u64,
        session_id: String,
        /// Free-form structured reason (`ews_disconnect`,
        /// `terminated`, `expired`, `error: <msg>`).
        reason: String,
        bytes_in: u64,
        bytes_out: u64,
        /// EWS source IP, if known (set after the SSH handshake).
        peer_ip: Option<String>,
    },

    /// Force-terminate a live IACS tunnel. Sent by vauban-web's
    /// revocation watchdog when the owning EWS or user becomes
    /// disabled / offboarded mid-session. Idempotent: a second
    /// terminate for an already-closed session is a no-op.
    IacsTunnelTerminate {
        request_id: u64,
        session_id: String,
        /// Free-form reason logged on both sides
        /// (`ews_disabled`, `user_disabled`, `access_revoked`,
        /// `admin_terminate`).
        reason: String,
    },

    // ========== MCP Session (Web -> ProxyMcp) ==========
    McpSessionOpen {
        request_id: u64,
        ipc_version: u32, // always 1
        session_id: String,
        asset_id: String,
        user_id: String,
        /// UUID of the `api_keys` row, or empty string when the open came
        /// from Connect UI (human). Never a user UUID (M7).
        api_key_id: String,
        expires_at: String, // RFC3339
        vbw_hash: [u8; 32],
        allowed_tools: Option<Vec<String>>,
        tool_constraints_json: String, // JSON object map; empty "{}"
        envelope_max_calls: u32,
        envelope_window_seconds: u32,
        envelope_on_exceed: String, // "throttle" | "alert" | "suspend"
        upstream_host: String,
        upstream_port: u16,
        /// `SHA256:<base64>` SPKI pin, required (ADR 010). `None` is refused.
        upstream_tls_spki_pin: Option<String>,
        forward_identity_headers: bool,
        credential_blob: Vec<u8>,
        justification: String,
        max_body_bytes: u64,
        session_token: Vec<u8>,
        /// `direct` (opaque HTTP relay) or `tunnel` (inner TLS).
        transport: String,
        /// Production visits refuse a `tools/call` that is not inside a
        /// sealed mandate.
        require_seal: bool,
        /// Visit-start unix seconds; proxy YYYY/MM recording dir (not `now()`).
        recording_open_unix: u64,
        /// Vauban username of `user_id`. Sent upstream with the user and
        /// visit UUIDs when `forward_identity_headers` is set.
        user_name: String,
    },
    McpSessionOpened {
        request_id: u64,
        session_id: String,
        success: bool,
        error: Option<String>,
    },
    McpSessionUpdate {
        request_id: u64,
        session_id: String,
        allowed_tools: Option<Vec<String>>,
        tool_constraints_json: String,
        envelope_max_calls: u32,
        envelope_window_seconds: u32,
        envelope_on_exceed: String,
        expires_at: Option<String>,
    },
    McpSessionTerminate {
        request_id: u64,
        session_id: String,
        reason: String,
    },
    /// Phase C: suspend a live MCP session (`tools/call` → `-32031`).
    McpSessionSuspend {
        request_id: u64,
        session_id: String,
        /// `envelope` | `ops` | `policy` | `clientinfo`
        reason: String,
        /// Optional actor (ops user); empty for automated envelope.
        actor_user_id: String,
    },
    /// Phase C: resume from `suspended` (resets envelope counter).
    McpSessionResume {
        request_id: u64,
        session_id: String,
        actor_user_id: String,
    },
    /// Phase C: HITL approve|deny for a pending `tools/call`.
    McpHitlDecision {
        request_id: u64,
        session_id: String,
        pending_id: String,
        /// `approve` | `deny`
        decision: String,
        actor_user_id: String,
    },
    /// Proxy → Web: HITL pending created (UI / WS file).
    McpHitlPendingNotify {
        session_id: String,
        pending_id: String,
        tool: String,
        args_blake3: String,
        expires_at: String,
        requester_user_id: String,
        /// UUID of the `api_keys` row that opened the session (empty if Connect UI).
        requester_api_key_id: String,
        /// Mission Seal Contract JSON (empty = classic one-shot HITL).
        plan_contract_json: String,
        /// Mission Seal Story JSON for human display (empty = none).
        plan_story_json: String,
        mandate_id: String,
        sealed_digest: String,
        /// The call's arguments as the approver reads them
        /// (`mcp_args_view`). Empty for a plan: its steps carry them.
        arguments_view: String,
    },
    /// Proxy → Web: session entered/left `suspended` (envelope auto-suspend, etc.).
    McpSessionStateNotify {
        session_id: String,
        /// `suspended` | `active`
        status: String,
        reason: String,
    },

    /// Periodic stats / lifecycle update from vauban-proxy-iacs
    /// to vauban-web, fanned out on `WsChannel::SessionLive(uuid)`.
    /// The 5 s tick frequency means this is a high-volume message
    /// type; vauban-web routes it through `BroadcastService::send_periodic`
    /// so the broadcast log is coalesced (`websocket-logging.mdc`).
    IacsTunnelStatusUpdate {
        session_id: String,
        /// `tunnel_active`, `tunnel_stats`, `tunnel_closed`.
        status: String,
        bytes_in: u64,
        bytes_out: u64,
        peer_ip: Option<String>,
    },

    /// Bitmap region update from RDP session (ProxyRdp -> Web).
    /// Contains a PNG-encoded image of the updated screen region.
    RdpDisplayUpdate {
        session_id: String,
        /// X coordinate of the updated region.
        x: u16,
        /// Y coordinate of the updated region.
        y: u16,
        /// Width of the updated region.
        width: u16,
        /// Height of the updated region.
        height: u16,
        /// PNG-encoded bitmap data for the region.
        png_data: Vec<u8>,
    },

    /// Input event from browser to RDP session (Web -> ProxyRdp).
    RdpInput {
        session_id: String,
        input: RdpInputEvent,
    },

    /// Desktop resize request (Web -> ProxyRdp).
    RdpResize {
        session_id: String,
        width: u16,
        height: u16,
    },

    /// Desktop size changed notification (ProxyRdp -> Web).
    /// Sent after a successful resize (DeactivateAll/Reactivation).
    RdpDesktopResize {
        session_id: String,
        width: u16,
        height: u16,
    },

    /// H.264 encoded video frame (ProxyRdp -> Web).
    /// Can also be forwarded to vauban-audit for session recording.
    RdpVideoFrame {
        session_id: String,
        /// Monotonic timestamp in microseconds from session start.
        timestamp_us: u64,
        /// true = I-frame (keyframe), false = P-frame (delta).
        is_keyframe: bool,
        /// Frame dimensions (can change after resize).
        width: u16,
        height: u16,
        /// H.264 NAL unit(s) for this frame.
        data: Vec<u8>,
    },

    /// Enable or disable H.264 video mode for a session (Web -> ProxyRdp).
    ///
    /// The encoder bitrate is configured at the proxy level via the supervisor
    /// (VAUBAN_RDP_VIDEO_BITRATE_BPS), not through this message.
    RdpSetVideoMode {
        session_id: String,
        enabled: bool,
    },

    /// Request to close an RDP session.
    RdpSessionClose {
        session_id: String,
    },

    // ========== RDP Recording (ProxyRdp -> Audit) ==========
    /// Signal vauban-audit to start recording a new RDP session.
    RdpRecordingStart {
        session_id: String,
        width: u16,
        height: u16,
    },

    /// Signal vauban-audit that proxy-owned fMP4 segments are sealed.
    RdpRecordingEnd {
        session_id: String,
        segments: Vec<RdpRecordingSegment>,
        meta_json_relative_path: String,
        total_frames: u64,
        total_bytes: u64,
    },

    // ========== SSH Recording (ProxySsh -> Audit) ==========
    /// Signal vauban-audit to start recording a new SSH session (asciicast v2).
    SshRecordingStart {
        session_id: String,
        width: u16,
        height: u16,
        asset_name: String,
        username: String,
    },

    /// A single SSH recording event (output, redacted input, or resize).
    SshRecordingData {
        session_id: String,
        timestamp_us: u64,
        event_type: SshRecordingEvent,
        data: Vec<u8>,
    },

    /// Signal vauban-audit that the proxy-owned asciicast file is sealed.
    ///
    /// The proxy owns and writes `session.cast`; audit only persists the
    /// supplied integrity metadata into `meta.json`.
    SshRecordingEnd {
        session_id: String,
        blake3_hex: String,
        total_bytes: u64,
        total_events: u64,
        duration_secs: f64,
        width: u16,
        height: u16,
        meta_json_relative_path: String,
    },

    // ========== IACS Recording (ProxyIacs <-> Audit) ==========
    /// Signal vauban-audit that an EWS SSH login has authenticated
    /// (the `ews_connected` transition). Fire-and-forget, no ACK.
    ///
    /// vauban-audit creates the session recording state immediately
    /// (base dir anchored on `connected_at_us`, the SAME anchor as
    /// every subsequent `IacsRecordingChannelStart`) and writes
    /// `{YYYY}/{MM}/{uuid}/session.json` -- who (user / EWS key
    /// fingerprint), from where (peer IP), and when -- so even a
    /// session that never opens a `direct-tcpip` channel leaves an
    /// audit artefact on disk.
    IacsRecordingSessionStart {
        session_id: String,
        user_uuid: String,
        asset_uuid: String,
        /// SHA-256 hex fingerprint of the EWS public key that
        /// authenticated the login.
        ews_fingerprint: String,
        /// EWS source IP as observed by the proxy (empty when the
        /// peer address is unavailable).
        peer_ip: String,
        /// Wall-clock instant of the successful SSH auth (us since
        /// UNIX epoch).
        authenticated_at_us: u64,
        /// Directory-layout anchor; equals `authenticated_at_us`
        /// for sessions born after the `ews_connected` rollout.
        connected_at_us: u64,
    },

    /// Signal vauban-audit to start recording a new `direct-tcpip` channel.
    ///
    /// `client_ip` / `client_port` carry the SSH `direct-tcpip`
    /// originator (the EWS application's perceived local socket).
    /// `server_ip` / `server_port` carry the resolved upstream
    /// endpoint of the brokered TCP fd (or `target_host` /
    /// `target_port` when the resolution is not available). These
    /// four values feed the synthetic IPv4/IPv6 + TCP layer that
    /// `vauban-audit` reconstructs around every captured chunk so
    /// the resulting `.pcap` files dissect natively in
    /// tcpdump / Wireshark / Zeek.
    ///
    /// `connected_at_us` is the wall-clock anchor of the tunnel's
    /// `tunnel_active` transition (= `proxy_sessions.connected_at`).
    /// Audit derives `YYYY/MM/UUID/` from this value rather than
    /// `now()` so the directory layout cannot drift across a
    /// month boundary.
    IacsRecordingChannelStart {
        session_id: String,
        channel_id: u32,
        target_host: String,
        target_port: u16,
        opened_at_us: u64,
        client_ip: String,
        client_port: u16,
        server_ip: String,
        server_port: u16,
        connected_at_us: u64,
    },

    /// A batch of relay bytes for one IACS channel (ProxyIacs -> Audit).
    IacsRecordingData {
        session_id: String,
        channel_id: u32,
        batch_seq: u64,
        direction: IacsRecordingDirection,
        timestamp_us: u64,
        data: Vec<u8>,
    },

    /// Acknowledgement that a batch has been durably persisted (Audit -> ProxyIacs).
    IacsRecordingDataAck {
        session_id: String,
        channel_id: u32,
        batch_seq: u64,
    },

    /// Signal vauban-audit to finalize one channel PCAP (gzip via supervisor).
    IacsRecordingChannelEnd {
        session_id: String,
        channel_id: u32,
        closed_at_us: u64,
    },

    /// Signal vauban-audit to finalize the session bundle
    /// (`meta.json`, written even with zero recorded channels) and
    /// rewrite `session.json` with the close cause.
    IacsRecordingSessionEnd {
        session_id: String,
        /// Close cause: `ews_disconnect` (EWS closed the SSH
        /// session), `admin_terminate` (operator terminate /
        /// revocation cascade), or `expired` (watchdog TTL reap).
        reason: String,
    },

    // ========== Recording File Requests (Service -> Supervisor) ==========
    /// Request the supervisor to open/create a recording file and send its FD
    /// via SCM_RIGHTS. Used by the session proxies and audit (write) and by
    /// web (open, read-only).
    ///
    /// A write lease must name `YYYY/MM/<session_id>/<file>` with a file of
    /// the caller's own format, and creates it exclusively: it fails with
    /// `recording_file_exists` when the file is already there. Only audit
    /// may rewrite a file, and only `session.json`.
    RecordingFileRequest {
        request_id: u64,
        session_id: String,
        /// Path relative to the recording storage root (e.g. "2026/02/session.mp4").
        relative_path: String,
        /// When true, opens an existing file read-only (web playback).
        /// When false, creates a new file for writing.
        read_only: bool,
    },

    /// Response to a RecordingFileRequest. On success, the file descriptor
    /// has already been sent via SCM_RIGHTS on the fd_passing socket.
    RecordingFileResponse {
        request_id: u64,
        session_id: String,
        success: bool,
        error: Option<String>,
    },

    // ========== Audit WORM log file (Audit -> Supervisor) ==========
    /// Request the supervisor to open the WORM audit-log segment APPEND-ONLY
    /// and send its FD via SCM_RIGHTS. Unlike `RecordingFileRequest`, the path
    /// is NOT a caller-controlled relative path: the supervisor builds it from
    /// a FIXED `audit/` subtree plus a strictly-validated `segment_name`
    /// (no `..`, no absolute path), and opens with `O_APPEND|O_CREAT` (never
    /// `O_TRUNC`). This is the only durable sink for the tamper-evident audit
    /// chain and is structurally immune to the recording path-traversal class.
    AuditLogFileRequest {
        request_id: u64,
        /// Segment file name relative to the audit subtree, e.g.
        /// "2026/06/audit-0001.jsonl". Validated by the supervisor.
        segment_name: String,
    },
    /// Response to an AuditLogFileRequest. On success the append-only FD has
    /// already been sent via SCM_RIGHTS on the fd_passing socket.
    AuditLogFileResponse {
        request_id: u64,
        success: bool,
        error: Option<String>,
    },

    /// DEPRECATED (wire-compat stub): gzip moved to vauban-audit on
    /// SCM_RIGHTS FDs. Kept mid-enum so bincode discriminants stay
    /// stable; supervisor always replies `success: false`.
    RecordingFileGzipRequest {
        request_id: u64,
        session_id: String,
        src_relative: String,
        dst_relative: String,
    },

    /// DEPRECATED (wire-compat stub): see [`Message::RecordingFileGzipRequest`].
    RecordingFileGzipResponse {
        request_id: u64,
        session_id: String,
        success: bool,
        dst_size: u64,
        blake3_hex: Option<String>,
        error: Option<String>,
    },

    /// Request the supervisor to delete a recording directory or legacy flat
    /// file under the recording storage root. Used by vauban-web retention
    /// reaper only (web service).
    RecordingDeleteRequest {
        request_id: u64,
        session_id: String,
        /// Path relative to the recording storage root (e.g. "2026/05/uuid/"
        /// or "2026/02/uuid.mp4").
        relative_path: String,
    },

    /// Response to a RecordingDeleteRequest.
    RecordingDeleteResponse {
        request_id: u64,
        session_id: String,
        success: bool,
        /// Best-effort bytes reclaimed on disk.
        bytes_freed: u64,
        error: Option<String>,
    },

    // ========== ACME Certificate Management (Web <-> Supervisor) ==========
    /// Request the supervisor to perform ACME certificate renewal.
    /// The supervisor handles the ACME protocol (instant-acme) and coordinates
    /// TLS-ALPN-01 challenges via AcmeChallengeInstall/Remove messages.
    ///
    /// This message is a trigger, not a description of the work. The
    /// supervisor writes the files as root, so it takes the paths, the
    /// email, the EAB credentials, the directory and the domains from its
    /// own `[server.tls.acme]` configuration. It accepts the request only
    /// from `vauban-web`, and refuses it when `directory_url` or `domains`
    /// disagree with that configuration. The other fields are not read;
    /// they stay because the wire layout of a variant cannot change.
    AcmeRenewRequest {
        request_id: u64,
        /// ACME directory URL (e.g. Let's Encrypt, ZeroSSL).
        directory_url: String,
        /// Domain names to obtain certificates for.
        domains: Vec<String>,
        /// Contact email for the ACME account.
        email: String,
        /// Path to the persisted ACME account key.
        account_key_path: String,
        /// Path to write the certificate PEM.
        cert_path: String,
        /// Path to write the private key PEM.
        key_path: String,
        /// ZeroSSL EAB key ID (if applicable).
        eab_kid: Option<String>,
        /// ZeroSSL EAB HMAC key (if applicable).
        eab_hmac_key: Option<SensitiveString>,
    },

    /// Response from supervisor after ACME renewal attempt.
    AcmeRenewResponse {
        request_id: u64,
        success: bool,
        /// Error message if renewal failed.
        error: Option<String>,
        /// PEM-encoded certificate chain (for in-memory activation).
        cert_pem: Option<String>,
        /// PEM-encoded private key (for in-memory activation).
        key_pem: Option<SensitiveString>,
    },

    /// Supervisor instructs web to install a TLS-ALPN-01 challenge certificate.
    /// The web resolver must serve this cert when ALPN is "acme-tls/1" and SNI matches.
    AcmeChallengeInstall {
        request_id: u64,
        /// Domain being validated.
        domain: String,
        /// DER-encoded challenge certificate (self-signed, with acmeIdentifier extension).
        challenge_cert_der: Vec<u8>,
        /// DER-encoded private key for the challenge certificate.
        challenge_key_der: Vec<u8>,
    },

    /// Supervisor instructs web to remove a TLS-ALPN-01 challenge certificate.
    AcmeChallengeRemove {
        request_id: u64,
        /// Domain whose challenge cert should be removed.
        domain: String,
    },

    /// Supervisor instructs web to activate a new production certificate in memory.
    /// This allows zero-downtime certificate rotation without restarting the server.
    AcmeCertActivate {
        request_id: u64,
        /// PEM-encoded certificate chain.
        cert_pem: String,
        /// PEM-encoded private key.
        key_pem: SensitiveString,
    },

    // ========== TLS Certificate Provisioning (Supervisor -> Web) ==========
    /// Supervisor provides TLS certificate data to vauban-web at startup.
    /// The supervisor reads (or generates) the cert/key files as root,
    /// then sends the PEM data so vauban-web never needs filesystem access
    /// to the certs directory.
    TlsCertProvision {
        /// PEM-encoded certificate chain.
        cert_pem: String,
        /// PEM-encoded private key.
        key_pem: SensitiveString,
    },

    // ========== TCP Connection Brokering (Web -> Supervisor -> Proxy) ==========
    /// Request supervisor to establish a TCP connection on behalf of the sandboxed proxy.
    ///
    /// The supervisor performs DNS resolution and TCP connect, then passes the
    /// connected socket FD to the proxy via SCM_RIGHTS over a Unix socket pair.
    /// This allows sandboxed processes (Capsicum) to receive pre-established connections
    /// without requiring network access.
    TcpConnectRequest {
        request_id: u64,
        /// Session ID to correlate the FD with subsequent SshSessionOpen.
        session_id: String,
        /// Target hostname (DNS resolution performed by supervisor).
        host: String,
        /// Target port.
        port: u16,
        /// Target service that will receive the FD (e.g., Service::ProxySsh, Service::ProxyRdp).
        target_service: Service,
        /// SECURITY: Bincode-serialized `shared::session_token::SessionToken`.
        /// The supervisor MUST verify this token (host, port, target_service,
        /// session_id) before performing DNS resolution and `connect()`. An
        /// empty vector or any verification failure MUST collapse to a
        /// fail-closed denial in `handle_tcp_connect_request`. See
        /// `docs/technical/Vauban_AccessGuard_Architecture_EN(1.1).md` §3.
        session_token: Vec<u8>,
    },

    /// Response from supervisor after establishing (or failing) TCP connection.
    ///
    /// If success is true, the FD has been sent to the target service via SCM_RIGHTS.
    /// The target service should have already received the FD before this message arrives.
    TcpConnectResponse {
        request_id: u64,
        session_id: String,
        success: bool,
        /// Error message if connection failed (DNS resolution, connection refused, etc.).
        error: Option<String>,
    },

    // ========== Access Control (Web <-> Access) ==========
    AccessRequest {
        request_id: u64,
        request: AccessRequest,
    },
    AccessResponse {
        request_id: u64,
        response: AccessResponse,
    },

    // ========== Admin Commands (Supervisor -> Services) ==========
    AdminCommand {
        request_id: u64,
        command: AdminCommand,
    },
    AdminResponse {
        request_id: u64,
        response: AdminResponse,
    },

    // ========== LDAP Authentication (Web <-> Auth, Supervisor -> Auth) ==========
    //
    // WIRE COMPATIBILITY: these variants are APPENDED at the end of the enum.
    // Bincode encodes enum variants by ordinal index, so new variants MUST be
    // added here (never inserted in the middle) to preserve the discriminants
    // of already-deployed peers.
    /// Web asks auth to perform an LDAP simple bind for `username`.
    ///
    /// The password is carried in a [`SensitiveString`] (zeroized on drop,
    /// redacted in `Debug`). Auth builds the bind DN from its configured
    /// `dn_template`, requests a brokered TCP socket from the supervisor,
    /// terminates TLS itself, and performs the bind. The plaintext password
    /// never enters the supervisor (root TCB).
    AuthLdapBind {
        request_id: u64,
        username: String,
        password: SensitiveString,
    },
    /// Auth's response to [`Message::AuthLdapBind`].
    AuthLdapBindResponse {
        request_id: u64,
        outcome: LdapBindOutcome,
        /// What the directory never changes of this user (`guid:` and the
        /// `objectGUID`, `uuid:` and the `entryUUID`), when it says it.
        directory_id: Option<String>,
    },

    /// Supervisor provisions the LDAP configuration + trust anchor to auth at
    /// startup, BEFORE auth enters its sandbox (mirrors
    /// [`Message::TlsCertProvision`]). The CA PEM is trust material, not a
    /// secret; no bind password is shipped in v1 (direct bind via
    /// `dn_template`).
    AuthLdapProvision {
        /// `ldaps://host:port` of the directory.
        url: String,
        /// DN/UPN template; `{username}` is substituted at bind time.
        dn_template: String,
        /// PEM-encoded CA bundle used to validate the directory's TLS cert.
        ca_pem: String,
        /// Per-attempt timeout budget in seconds.
        timeout_secs: u64,
    },

    // ========== SSH key onboarding (Web <-> ProxySsh) ==========
    //
    // These two verbs power the asset SSH key-based auth flow's
    // "Push public key" (generated source) and "Test key-based
    // authentication" (existing source) buttons. Like SshSessionOpen
    // they carry vault CIPHERTEXTS only (#4): the proxy decrypts the
    // one-shot password / private key via its decrypt-only
    // VaultDecryptClient. Appended at the END of the enum to preserve
    // the bincode discriminant indices of every variant above (wire
    // compat with already-deployed peers).
    /// Append `public_key` to the target's `~/.ssh/authorized_keys` over
    /// a one-shot password-authenticated SSH session, then disconnect.
    /// Idempotent server-side (`grep -qxF || echo >>`). Host key pinning
    /// is mandatory: `expected_host_key` MUST match or the proxy refuses
    /// (anti-MITM, since we authenticate with a password).
    SshPushPublicKey {
        request_id: u64,
        /// Target hostname or IP address.
        asset_host: String,
        /// SSH port (default 22).
        asset_port: u16,
        /// SSH username on target server.
        username: String,
        /// OpenSSH public key line to install (clear text, not a secret).
        public_key: String,
        /// Vault ciphertext of the one-shot password (typed in the modal).
        password_ciphertext: String,
        /// Pinned host key in OpenSSH format. MUST be present and match.
        expected_host_key: Option<String>,
        /// Whose operation it is, and on which asset: the proxy opens the
        /// secret of this asset and no other.
        caller: SshOperationCaller,
    },

    /// Response to [`Message::SshPushPublicKey`].
    SshPushPublicKeyResult {
        request_id: u64,
        success: bool,
        /// An [`SshOpenFailure`] code if success is false. The output of
        /// the target stays in the proxy log.
        error: Option<String>,
    },

    /// Open a one-shot SSH session authenticating with the private key
    /// (key-based auth dry-run), then disconnect. Used by the "Test
    /// key-based authentication" button for the `existing` source. Host
    /// key pinning is mandatory.
    SshTestKeyAuth {
        request_id: u64,
        /// Target hostname or IP address.
        asset_host: String,
        /// SSH port (default 22).
        asset_port: u16,
        /// SSH username on target server.
        username: String,
        /// Vault ciphertext of the PEM private key.
        private_key_ciphertext: String,
        /// Vault ciphertext of the private-key passphrase (optional).
        passphrase_ciphertext: Option<String>,
        /// Pinned host key in OpenSSH format. MUST be present and match.
        expected_host_key: Option<String>,
        /// Whose operation it is, and on which asset: the proxy opens the
        /// secret of this asset and no other.
        caller: SshOperationCaller,
    },

    /// Response to [`Message::SshTestKeyAuth`].
    SshTestKeyAuthResult {
        request_id: u64,
        success: bool,
        /// Error message if success is false.
        error: Option<String>,
    },

    // ========== Kerberos KDC FD broker (ProxyRdp <-> Supervisor) ==========
    //
    // The sandboxed RDP proxy cannot `connect()` to the KDC (TCP 88).
    // During the CredSSP/NLA Kerberos leg, each sspi `NetworkRequest`
    // (AS-REQ, TGS-REQ) asks the supervisor to open a socket to its
    // configured `[auth.kerberos]` KDC and hand the connected FD via
    // SCM_RIGHTS. The proxy then performs framed Kerberos TCP I/O on
    // that FD -- the root TCB never sees AS-REQ / TGS-REQ / tickets.
    //
    // Security (mirrors LDAPS Auth whitelist): token-less; SSRF-safe by
    // construction (request carries no destination; supervisor ignores
    // any host in the sspi sentinel URL); fail-closed; caller =
    // proxy_rdp only. `data` on the request is unused (kept for bincode
    // field layout) and MUST be empty from current proxies; response
    // `data` is empty on success (payload lives on the FD).
    //
    // Appended historically; discriminants remain frozen (do not reorder).
    /// Lease a connected KDC TCP FD from the supervisor (SCM_RIGHTS).
    KerberosKdcRequest {
        request_id: u64,
        /// RDP session id the KDC exchange belongs to (correlation only).
        session_id: String,
        /// Unused on the FD-lease path (always empty from current proxies).
        /// Retained for bincode wire compatibility.
        data: SensitiveBytes,
    },

    /// Response to [`Message::KerberosKdcRequest`]: on success the KDC
    /// socket FD was already sent via SCM_RIGHTS (before this message).
    KerberosKdcResponse {
        request_id: u64,
        session_id: String,
        success: bool,
        /// Unused on success (empty). Retained for bincode wire compatibility.
        data: SensitiveBytes,
        /// Error message when `success` is false (KDC unreachable,
        /// Kerberos disabled in supervisor config, timeout, ...).
        error: Option<String>,
    },

    // ========== IACS tunnel boot snapshot (Web <-> ProxyIacs) ==========
    //
    // Appended at the END of the enum to preserve bincode discriminant
    // indices of every variant above (wire compat). Conceptually these
    // belong with the other `IacsTunnel*` lifecycle messages; they are
    // not inserted mid-enum next to `IacsTunnelStatusUpdate`.
    //
    // SECURITY: `IacsTunnelSnapshotEntry` MUST NEVER carry
    // `session_token` or `ews_pubkey_fp` bytes. The proxy is the
    // authority for which tunnels are alive after a web-only restart.
    /// Boot / resync: web asks proxy for all live IACS tunnel state.
    IacsTunnelSnapshotRequest {
        request_id: u64,
    },

    /// Response: proxy is source of truth for which tunnels are alive.
    IacsTunnelSnapshotResponse {
        request_id: u64,
        entries: Vec<IacsTunnelSnapshotEntry>,
    },

    // ========== IACS PCAP raw unlink (Audit -> Supervisor) ==========
    //
    // Appended at the END of the enum to preserve bincode discriminant
    // indices. After audit gzips the raw `.pcap` on SCM_RIGHTS FDs and
    // `fdatasync`s the `.pcap.gz`, it asks the supervisor (root) to
    // unlink the raw file — Capsicum forbids `unlink` in audit.
    /// Request the supervisor to unlink a raw IACS `.pcap` after gzip.
    RecordingFileUnlinkRequest {
        request_id: u64,
        session_id: String,
        /// Relative path ending in `.pcap` (raw file to remove after gzip).
        relative_path: String,
    },

    /// Response to a [`Message::RecordingFileUnlinkRequest`].
    RecordingFileUnlinkResponse {
        request_id: u64,
        session_id: String,
        success: bool,
        error: Option<String>,
    },

    /// Periodic health push ProxyIacs -> Web (recording backlog / plafond).
    IacsProxyHealth {
        ack_timeouts: u64,
        ack_dropped: u64,
        ack_wait_ms_max: u64,
    },

    // ========== SSH/RDP recording loss latch (Proxy -> Web) ==========
    //
    // Appended at the END to preserve bincode discriminants. Fired once
    // per session on the first audit `try_send` full drop; web sets
    // `proxy_sessions.recording_lossy = TRUE` (monotone).
    /// Proxy observed at least one dropped recording frame for this session.
    RecordingLossObserved {
        session_id: String,
    },

    /// Supervisor provisions SMTP relay configuration + credentials to
    /// vauban-mailer at startup, BEFORE the mailer seals its sandbox
    /// (mirrors [`Message::AuthLdapProvision`] / [`Message::TlsCertProvision`]).
    /// Appended at the END of the enum to preserve bincode discriminants.
    MailerSmtpProvision {
        smtp_host: String,
        smtp_port: u16,
        smtp_encryption: SmtpEncryption,
        smtp_username: String,
        smtp_password: SensitiveString,
        helo_name: String,
        from_address: String,
        from_name: String,
        reply_to: String,
        poll_interval_secs: u64,
        batch_size: i64,
        max_attempts: i32,
        smtp_timeout_secs: u64,
        broker_timeout_secs: u64,
        smtp_accept_invalid_certs: bool,
    },

    // ========== MCP Discover (Web -> ProxyMcp) ==========
    //
    // Admin TOFU catalogue refresh (Phase 2.1). Ephemeral: diagnostic
    // SessionToken + TcpConnect FD, no durable GatewayState session.
    // Appended at END for bincode wire compat (before LDAPS Phase 1).
    /// Ask proxy-mcp to run `initialize` + `tools/list` on a brokered FD.
    McpDiscover {
        request_id: u64,
        /// Must match the TcpConnect `session_id` (e.g. `mcp-discover-{uuid}`).
        session_id: String,
        asset_id: String,
        user_id: String,
        upstream_host: String,
        upstream_port: u16,
        /// Vault ciphertext of upstream bearer (empty = no Authorization).
        credential_blob: Vec<u8>,
        /// Diagnostic SessionToken (MAC) — verified before claiming FD.
        session_token: Vec<u8>,
        /// `SHA256:<base64>` SPKI pin, required (ADR 010). `None` is refused.
        upstream_tls_spki_pin: Option<String>,
    },

    /// Response to [`Message::McpDiscover`].
    McpDiscovered {
        request_id: u64,
        session_id: String,
        success: bool,
        /// Upstream `tools/list` JSON-RPC response (`result.tools`), plus the
        /// upstream `initialize` instructions under the reserved top-level
        /// key `mcp_tool_fingerprint::INSTRUCTIONS_KEY` when present.
        tools_json: Option<String>,
        error: Option<String>,
    },

    // ========== LDAPS aggregation Phase 1 (append-only) ==========
    //
    // WIRE COMPATIBILITY: appended AFTER MCP Discover. Do NOT insert
    // these next to AuthLdapProvision -- that would shift SSH /
    // Kerberos / IACS / recording / mailer / MCP discriminants.
    /// Web asks auth to bind then collect directory group keys.
    AuthLdapBindAndSearch {
        request_id: u64,
        username: String,
        password: SensitiveString,
    },
    /// Auth's response to [`Message::AuthLdapBindAndSearch`].
    ///
    /// `group_keys` is populated only when `outcome` is
    /// [`LdapBindAndSearchOutcome::Complete`].
    AuthLdapBindAndSearchResponse {
        request_id: u64,
        outcome: LdapBindAndSearchOutcome,
        group_keys: Vec<String>,
        /// As in [`Message::AuthLdapBindResponse`].
        directory_id: Option<String>,
    },
    /// Supervisor ships the raw mapping file to web **pre-seal**.
    ///
    /// A compiled AST on the wire is rejected: both sides call
    /// `shared::ldap_mapping::parse`. `file_bytes` is empty when
    /// aggregation is off.
    WebLdapMappingProvision {
        aggregation_enabled: bool,
        file_bytes: Vec<u8>,
    },
    /// Supervisor ships the compiled resolve plan to auth **pre-seal**.
    ///
    /// Empty when aggregation is off. Auth never sees User Group names.
    AuthLdapAggregationProvision {
        resolve_plan: crate::ldap_mapping::ResolvePlan,
    },

    /// Proxy → Web: Mission Seal CheckStep deny (args / order / tool
    /// drift). Web performs IAM suspension (group remove) + R0
    /// `decision_id` so the subject can contest. Appended at END.
    McpMandateDriftNotify {
        session_id: String,
        tool: String,
        /// CheckStep deny reason (`binding`, `precedence`, …).
        reason: String,
        mandate_id: String,
        sealed_digest: String,
        requester_user_id: String,
    },

    // WIRE COMPATIBILITY: these variants are APPENDED at the end of the enum.
    // Bincode encodes enum variants by ordinal index, so new variants MUST be
    // added here (never inserted in the middle) to preserve the discriminants
    // of already-deployed peers. Hop-2 bytes travel on the dedicated data
    // pipe; they are not correlated through `request_id()`.
    /// Web -> proxy-mcp: one hop-2 HTTP request, before its body chunks.
    McpRelayRequest {
        relay_id: u64,
        client_ip: String,
        authorization: SensitiveString,
        content_type: String,
        accept: String,
        mcp_session_id: Option<String>,
        mcp_protocol_version: Option<String>,
        body_len: u32,
    },
    /// Either direction: one body chunk. `last` closes the body.
    McpRelayBody {
        relay_id: u64,
        seq: u32,
        last: bool,
        data: Vec<u8>,
    },
    /// Proxy-mcp -> web: hop-2 status line, before response body chunks.
    McpRelayResponse {
        relay_id: u64,
        status: u16,
        content_type: String,
        mcp_session_id: Option<String>,
        body_len: u32,
    },
    /// Either direction: drop an in-flight relay (timeout, oversize, peer gone).
    McpRelayAbort {
        relay_id: u64,
        reason: String,
    },
    /// Web -> proxy-mcp: a tunnel client is attached on the data pipe.
    McpTunnelOpen {
        tunnel_id: u64,
        client_ip: String,
    },
    /// Either direction: opaque inner-TLS record bytes.
    McpTunnelData {
        tunnel_id: u64,
        data: Vec<u8>,
    },
    /// Either direction: the tunnel is finished.
    McpTunnelClose {
        tunnel_id: u64,
        reason: String,
    },
    /// Supervisor -> proxy-mcp, before the sandbox: internal TLS identity.
    McpTunnelIdentityProvision {
        cert_der: Vec<u8>,
        key_pem: SensitiveString,
    },
    /// Supervisor -> web: SPKI pin the hop-1 response publishes (`SHA256:<b64>`).
    McpTunnelIdentityFingerprint {
        spki_sha256: String,
    },

    /// Proxy → Web: hop-2 RAM is empty after a supervised boot. Web
    /// terminates leftover MCP `active`/`suspended`/`connecting` rows
    /// (`mcp_proxy_restart`). Do not resurrect `vbw_`. Appended at END.
    McpProxyReady,

    /// Proxy → Web: a live upstream definition no longer matches the
    /// approved catalogue fingerprint (CIS MCP 4.1.1). The proxy already
    /// quarantined it for this visit; web sets the catalogue entry back to
    /// `pending` and notifies approvers and the session owner. `tool` is
    /// `shared::mcp_tool_fingerprint::INSTRUCTIONS_KEY` for upstream
    /// `initialize.instructions`. `live_definition_json` is the upstream
    /// tool object (or `{"instructions": …}`), capped by the proxy.
    /// Appended at END.
    McpToolDefinitionDrift {
        session_id: String,
        asset_id: String,
        tool: String,
        approved_fp: String,
        live_fp: String,
        live_definition_json: String,
    },

    /// Lease a connected KDC TCP FD for one Kerberos realm (SCM_RIGHTS).
    ///
    /// Successor of [`Message::KerberosKdcRequest`], which carried no
    /// realm and so could only reach a single KDC. `realm` is a KEY into
    /// the supervisor-owned `[auth.kerberos]` realm table, never a
    /// destination: the supervisor validates it
    /// (`shared::kerberos::normalize_realm`), looks the realm up, and
    /// connects only to the KDC hosts configured for it. An unknown realm
    /// is refused without opening any socket. Answered by
    /// [`Message::KerberosKdcResponse`]. Caller = proxy_rdp only.
    /// Appended at END.
    KerberosKdcLeaseRequest {
        request_id: u64,
        /// RDP session id the KDC exchange belongs to (correlation only).
        session_id: String,
        /// Canonical upper-case realm of the asset's domain.
        realm: String,
    },

    /// The NLA leg of an RDP session failed, with a classified reason.
    ///
    /// Sent by proxy_rdp INSTEAD of [`Message::RdpSessionOpened`] when the
    /// failure is an authentication failure. It carries a closed-set
    /// reason and the mode, and deliberately no free text: see
    /// [`RdpAuthFailure`]. Appended at END.
    RdpSessionOpenFailed {
        request_id: u64,
        session_id: String,
        reason: RdpAuthFailure,
        /// The mode the proxy attempted (echo of the open request).
        rdp_auth_mode: RdpAuthMode,
    },

    /// Audit -> Supervisor: write lease on a recording file that the
    /// audit service writes on behalf of a session proxy.
    ///
    /// `source` is the service whose pipe carried the message that made
    /// audit ask (the pipe is the identity; nothing a proxy sends sets
    /// it). The supervisor grants the lease only when that service is the
    /// one serving `session_id`, so a proxy cannot have audit write the
    /// metadata of a session it does not serve. Answered by
    /// [`Message::RecordingFileResponse`]. Caller = audit only.
    /// Appended at END.
    AuditRecordingFileRequest {
        request_id: u64,
        session_id: String,
        /// `YYYY/MM/<session_id>/<file>`.
        relative_path: String,
        source: Service,
    },

    /// Web -> Supervisor: present the session token of a session before
    /// any connection is brokered for it, so the supervisor knows which
    /// service serves it.
    ///
    /// An IACS session records from the moment the operator
    /// authenticates, before its first channel asks for a connection.
    /// The token is verified exactly as for a `TcpConnectRequest`
    /// (same host, port, target service and session), the session is
    /// recorded for `target_service`, and no socket is opened. Answered
    /// by [`Message::TcpConnectResponse`]. Caller = web only, target =
    /// `ProxyIacs` only. Appended at END.
    SessionClaimRequest {
        request_id: u64,
        session_id: String,
        host: String,
        port: u16,
        target_service: Service,
        session_token: Vec<u8>,
    },

    /// Ask for the auxiliary chroma stream of a session (Web -> ProxyRdp).
    ///
    /// Sent before `RdpSetVideoMode` when the browser can recombine the
    /// two streams. The proxy honors it only when `[rdp] video_encoding`
    /// is `"avc444"`. Appended at END.
    RdpSetVideoAux {
        session_id: String,
        enabled: bool,
    },

    /// Auxiliary H.264 frame of an AVC444 session (ProxyRdp -> Web).
    ///
    /// Carries the chroma samples dropped by the `RdpVideoFrame` that has
    /// the same `timestamp_us`. Never recorded. Appended at END.
    RdpVideoAuxFrame {
        session_id: String,
        /// Timestamp of the main frame this one completes.
        timestamp_us: u64,
        /// true = keyframe of the auxiliary stream.
        is_keyframe: bool,
        /// H.264 NAL unit(s) for this frame.
        data: Vec<u8>,
    },

    // ========== SFTP listener (appended at END) ==========
    /// An address the SFTP listener may answer to (Web -> ProxySsh).
    ///
    /// Sent when a mandate is issued. The proxy drops the entry by itself
    /// at `window_ends_at`. Carries no secret and no hash. Appended at END.
    SftpMandateAnnounce {
        mandate_uuid: String,
        ip: String,
        window_ends_at: i64,
    },
    /// A mandate is revoked (Web -> ProxySsh): forget its address and
    /// close every connection it opened. Appended at END.
    SftpMandateRevoke {
        mandate_uuid: String,
    },
    /// Close one SFTP connection (Web -> ProxySsh). Appended at END.
    SftpSessionClose {
        session_id: String,
    },
    /// An SFTP connection is bridged (ProxySsh -> Web). Appended at END.
    SftpSessionOpened {
        session_id: String,
        mandate_uuid: String,
        peer_ip: String,
    },
    /// An SFTP connection ended (ProxySsh -> Web). Appended at END.
    SftpSessionClosed {
        session_id: String,
        cause: SftpCloseCause,
        bytes_read: u64,
        bytes_written: u64,
        requests: u64,
        /// Relative directory of the journal, `YYYY/MM/<session>/`.
        recording_dir: String,
    },
    /// The proxy-owned SFTP journal is sealed (ProxySsh -> Audit).
    ///
    /// Audit persists the integrity metadata into `meta.json`, as for
    /// `SshRecordingEnd`. Appended at END.
    SftpRecordingEnd {
        session_id: String,
        blake3_hex: String,
        total_bytes: u64,
        total_events: u64,
        duration_ms: u64,
        /// True when the journal stopped on a write failure.
        partial: bool,
        meta_json_relative_path: String,
    },

    // ========== SQL listener (appended at END) ==========
    /// An address the SQL listener may answer to (Web -> the SQL
    /// proxy).
    ///
    /// Sent when a mandate is issued. The proxy drops the entry by
    /// itself at `window_ends_at`. Carries no secret and no hash.
    /// Appended at END.
    DbMandateAnnounce {
        mandate_uuid: String,
        ip: String,
        window_ends_at: i64,
    },
    /// A mandate is revoked (Web -> the SQL proxy): forget its
    /// address, and close every transport it opened and their SQL
    /// connections. Appended at END.
    DbMandateRevoke {
        mandate_uuid: String,
    },
    /// Close one SQL connection (Web -> the SQL proxy), because a
    /// supervisor terminated it, its duration ran out or the policy
    /// no longer grants it. The tunnel that carries it stays open.
    /// Appended at END.
    DbSessionClose {
        session_id: String,
    },
    /// The SQL proxy says whether it can take connections (the SQL
    /// proxy -> Web). `true` once its listener is up and the addresses
    /// of the live mandates were read from vauban-access; `false` when
    /// it stops taking them. vauban-web issues no SQL mandate while it
    /// has not read `true`. Appended at END.
    DbProxyReady {
        ready: bool,
    },
    /// A transport was opened with a mandate (the SQL proxy -> Web):
    /// the lists of mandates reload. Carries no secret. Appended at
    /// END.
    DbTransportOpened {
        transport_id: String,
        mandate_uuid: String,
    },
    /// A transport ended (the SQL proxy -> Web): the lists reload. The
    /// row is closed by vauban-access, on `CloseDbTransport`.
    /// Appended at END.
    DbTransportClosed {
        transport_id: String,
        mandate_uuid: String,
        cause: DbCloseCause,
    },
    /// A SQL connection is established (the SQL proxy -> Web): its
    /// route is open and its adapter serves it. vauban-web marks the
    /// row active. Carries no secret. Appended at END.
    DbSessionOpened {
        session_id: String,
        transport_id: String,
        mandate_uuid: String,
    },
    /// A SQL connection ended, or was never established (the SQL
    /// proxy -> Web). vauban-web closes the row. The byte counts are
    /// those of the SQL protocol, each way. Appended at END.
    DbSessionClosed {
        session_id: String,
        mandate_uuid: String,
        end: DbSessionEnd,
        bytes_to_engine: u64,
        bytes_to_client: u64,
    },
    /// The journal of a SQL connection is sealed (the SQL proxy ->
    /// Audit). Audit persists the integrity metadata into `meta.json`,
    /// as for `SftpRecordingEnd`. `protocol` is the engine of the
    /// connection, `mysql` or `postgres`: it names the format of the
    /// seal. Appended at END.
    DbRecordingEnd {
        session_id: String,
        protocol: String,
        blake3_hex: String,
        total_bytes: u64,
        total_events: u64,
        duration_ms: u64,
        /// True when the journal stopped on a write failure.
        partial: bool,
        meta_json_relative_path: String,
    },
    /// The journal of a SQL connection was opened (the SQL proxy ->
    /// Web): where it is, relative to the recordings (`YYYY/MM/<id>`).
    /// Sent before the connection serves anything, so the row names
    /// its journal whatever ends the connection and whoever closes
    /// the row. Appended at END.
    DbSessionRecorded {
        session_id: String,
        recording_dir: String,
    },
    /// Test the route of a SQL asset (Web -> the SQL proxy): open it
    /// as a SQL connection would, sign in, close. `resolution` is the
    /// answer of vauban-access to `IssueDbProbe`, relayed as it came.
    /// Appended at END.
    DbProbe {
        request_id: u64,
        resolution: Box<DbChannelResolution>,
    },
    /// Outcome of a [`Message::DbProbe`] (the SQL proxy -> Web).
    /// `code` is absent when the role signed in, and otherwise the
    /// stable code of what refused (`tls_name_mismatch`,
    /// `my_engine_refused`, ...): never the text of an engine.
    /// Appended at END.
    DbProbeResult {
        request_id: u64,
        code: Option<String>,
    },
    // ========== Live session monitoring (appended at END) ==========
    /// Ask for a complete picture of an RDP session (Web -> ProxyRdp).
    ///
    /// Sent when an operator starts watching a session that is already
    /// running. In video mode the proxy forces a key frame, even on a
    /// still desktop. In PNG mode it answers with the whole framebuffer
    /// cut into [`Message::RdpSnapshotTile`]. The proxy spaces the
    /// requests of one session: a burst is served by one picture.
    /// Appended at END.
    RdpRequestDisplaySync {
        session_id: String,
        /// Echoed in every tile, so that a picture asked earlier is
        /// told apart from this one.
        sync_id: u64,
    },

    /// One tile of a complete picture (ProxyRdp -> Web).
    ///
    /// Sent only in PNG mode, in answer to
    /// [`Message::RdpRequestDisplaySync`]. The tiles of one picture are
    /// sent in a row, with no display update between them. Never
    /// forwarded to the owner of the session, never recorded.
    /// Appended at END.
    RdpSnapshotTile {
        session_id: String,
        /// The request this tile answers.
        sync_id: u64,
        x: u16,
        y: u16,
        width: u16,
        height: u16,
        /// PNG of the tile, at most [`RDP_SNAPSHOT_TILE_MAX_BYTES`].
        png_data: Vec<u8>,
        /// true on the last tile of the picture.
        last: bool,
    },

    // ========== MCP and bound vault verbs (appended at END) ==========
    /// One part of a `tool_constraints_json` too large for one message
    /// (Web -> ProxyMcp), sent before the `McpSessionOpen` that names it
    /// under `__vauban_constraints_parts`. The proxy joins the parts,
    /// checks their digest, and refuses an open whose parts are missing.
    /// Appended at END.
    McpSessionCards {
        session_id: String,
        part: u32,
        parts: u32,
        chunk: String,
    },
    /// Web wrote the catalogue change of a `McpToolDefinitionDrift`
    /// (Web -> ProxyMcp): the proxy stops resending that report.
    /// Appended at END.
    McpToolDefinitionDriftAck {
        asset_id: String,
        tool: String,
        live_fp: String,
        /// The approval the report was about: visits of one server may hold
        /// several.
        approved_fp: String,
    },
    /// The proxy could not compare a server's tools after its retries
    /// (ProxyMcp -> Web): every tool of the asset is refused until a
    /// comparison succeeds. Web audits it and mails the approvers.
    /// Appended at END.
    McpServerUnverifiable {
        session_id: String,
        asset_id: String,
        detail: String,
    },
    /// The asset's identity signing key for one visit (Web -> Proxy-MCP),
    /// sent before its `McpSessionOpen` when the asset forwards identity:
    /// the composite seed as vault ciphertext only, labelled for the asset
    /// ([`crate::mcp_secret`]), never in clear. The proxy decrypts it and signs `X-Vauban-Identity`
    /// on every upstream request. Appended at END.
    McpSessionSigningKey {
        session_id: String,
        key_blob: Vec<u8>,
        /// The public key the asset page shows (base64url). The proxy
        /// refuses the open when it is not the one of the seed.
        public_key: String,
    },
    /// Retired (index 152): sealed an MCP secret for its asset in a key
    /// domain of its own. Nobody sends it and every service ignores it; the
    /// variant stays so that the ones after it keep their index (ADR 004).
    RetiredVaultEncryptBound,
    /// Retired (index 153): opened what index 152 sealed. Same rule.
    RetiredVaultDecryptBound,
    /// The digests of a recording its proxy just sealed (ProxyMcp -> Web).
    /// Web keeps them away from the recording's folder and compares the
    /// files with them whenever they are read. Appended at END.
    McpRecordingSealed {
        session_id: String,
        /// BLAKE3 (hex) of `session.mcp.jsonl`.
        journal_blake3: String,
        /// BLAKE3 (hex) of `session.cast`.
        replay_blake3: String,
    },
    /// What became of a tool call waiting for a human (Proxy-MCP -> Web):
    /// the answer to an `McpHitlDecision` (its `request_id`), or a request
    /// closed without one (`request_id` 0: it expired, its visit ended).
    /// Web tells the supervisor, the requester and the audit what is said
    /// here, never the button pressed. Appended at END.
    McpHitlOutcome {
        request_id: u64,
        session_id: String,
        pending_id: String,
        /// `approved` | `denied` | `not_applied` | `closed`
        /// (`shared::mcp_hitl_outcome`).
        outcome: String,
        /// Why, when it is not what was asked; empty otherwise.
        reason: String,
        /// The call still waits for a decision.
        still_pending: bool,
    },
    /// Who a discovery is made for (Web -> Proxy-MCP), sent before its
    /// `McpDiscover` when the asset forwards identity: the administrator's
    /// name, the asset's signing key as vault ciphertext and the public key
    /// its page shows. The proxy signs
    /// the discovery's requests as it signs a visit's. Appended at END.
    McpDiscoverIdentity {
        /// The `session_id` of the discovery.
        session_id: String,
        user_name: String,
        key_blob: Vec<u8>,
        public_key: String,
    },
    /// The digests of a recording vauban-audit just described in its
    /// `meta.json` (Audit -> Web), that file included. Web keeps them away
    /// from the recording's folder and compares the files with them whenever
    /// they are read. `protocol` is the session type of the proxy that closed
    /// the files. A long list comes in several messages. Appended at END.
    RecordingSealed {
        session_id: String,
        protocol: String,
        files: Vec<SealedFile>,
    },
}

/// Largest PNG payload of one [`Message::RdpSnapshotTile`].
///
/// Half of [`crate::ipc::MAX_MESSAGE_SIZE`]: the envelope and the other
/// fields fit many times over in what is left.
pub const RDP_SNAPSHOT_TILE_MAX_BYTES: usize = 128 * 1024;

/// Largest payload of one [`Message::McpRelayBody`] or [`Message::McpTunnelData`].
///
/// Stays under [`crate::ipc::MAX_MESSAGE_SIZE`] once the bincode envelope
/// (variant tag, ids, length prefix) is added.
pub const MCP_PIPE_CHUNK_BYTES: usize = 192 * 1024;

impl Message {
    /// Get the request ID if this message has one.
    pub fn request_id(&self) -> Option<u64> {
        match self {
            Message::AuthRequest { request_id, .. }
            | Message::AuthResponse { request_id, .. }
            | Message::MfaVerify { request_id, .. }
            | Message::MfaVerifyResponse { request_id, .. }
            | Message::AuthVerifyPassword { request_id, .. }
            | Message::AuthVerifyPasswordResponse { request_id, .. }
            | Message::AuthHashPassword { request_id, .. }
            | Message::AuthHashPasswordResponse { request_id, .. }
            | Message::RbacCheck { request_id, .. }
            | Message::RbacResponse { request_id, .. }
            | Message::VaultEncrypt { request_id, .. }
            | Message::VaultEncryptResponse { request_id, .. }
            | Message::VaultDecrypt { request_id, .. }
            | Message::VaultDecryptResponse { request_id, .. }
            | Message::VaultMfaGenerate { request_id, .. }
            | Message::VaultMfaGenerateResponse { request_id, .. }
            | Message::VaultMfaVerify { request_id, .. }
            | Message::VaultMfaVerifyResponse { request_id, .. }
            | Message::VaultMfaGetSecret { request_id, .. }
            | Message::VaultMfaGetSecretResponse { request_id, .. }
            | Message::DbProbe { request_id, .. }
            | Message::DbProbeResult { request_id, .. }
            | Message::SshSessionOpen { request_id, .. }
            | Message::SshSessionOpened { request_id, .. }
            | Message::SshFetchHostKey { request_id, .. }
            | Message::SshHostKeyResult { request_id, .. }
            | Message::RdpSessionOpen { request_id, .. }
            | Message::RdpSessionOpened { request_id, .. }
            | Message::RdpFetchServerCert { request_id, .. }
            | Message::RdpServerCertResult { request_id, .. }
            | Message::IacsTunnelOpen { request_id, .. }
            | Message::IacsTunnelOpened { request_id, .. }
            | Message::IacsTunnelClosed { request_id, .. }
            | Message::IacsTunnelTerminate { request_id, .. }
            | Message::McpSessionOpen { request_id, .. }
            | Message::McpSessionOpened { request_id, .. }
            | Message::McpSessionUpdate { request_id, .. }
            | Message::McpSessionTerminate { request_id, .. }
            | Message::McpSessionSuspend { request_id, .. }
            | Message::McpSessionResume { request_id, .. }
            | Message::McpHitlDecision { request_id, .. }
            | Message::McpHitlOutcome { request_id, .. }
            | Message::IacsTunnelSnapshotRequest { request_id, .. }
            | Message::IacsTunnelSnapshotResponse { request_id, .. }
            | Message::RecordingFileUnlinkRequest { request_id, .. }
            | Message::RecordingFileUnlinkResponse { request_id, .. }
            | Message::AcmeRenewRequest { request_id, .. }
            | Message::AcmeRenewResponse { request_id, .. }
            | Message::AcmeChallengeInstall { request_id, .. }
            | Message::AcmeChallengeRemove { request_id, .. }
            | Message::AcmeCertActivate { request_id, .. }
            | Message::AuditLogFileRequest { request_id, .. }
            | Message::AuditLogFileResponse { request_id, .. }
            | Message::TcpConnectRequest { request_id, .. }
            | Message::SessionClaimRequest { request_id, .. }
            | Message::TcpConnectResponse { request_id, .. }
            | Message::AccessRequest { request_id, .. }
            | Message::AccessResponse { request_id, .. }
            | Message::AdminCommand { request_id, .. }
            | Message::AdminResponse { request_id, .. }
            | Message::AuthLdapBind { request_id, .. }
            | Message::AuthLdapBindResponse { request_id, .. }
            | Message::AuthLdapBindAndSearch { request_id, .. }
            | Message::AuthLdapBindAndSearchResponse { request_id, .. }
            | Message::SshPushPublicKey { request_id, .. }
            | Message::SshPushPublicKeyResult { request_id, .. }
            | Message::SshTestKeyAuth { request_id, .. }
            | Message::SshTestKeyAuthResult { request_id, .. }
            | Message::KerberosKdcRequest { request_id, .. }
            | Message::KerberosKdcResponse { request_id, .. }
            | Message::KerberosKdcLeaseRequest { request_id, .. }
            | Message::RdpSessionOpenFailed { request_id, .. }
            | Message::McpDiscover { request_id, .. }
            | Message::McpDiscovered { request_id, .. } => Some(*request_id),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    // Helper functions for bincode 3.0 serialization
    fn serialize<T: serde::Serialize>(value: &T) -> Vec<u8> {
        bincode::serde::encode_to_vec(value, bincode::config::standard()).unwrap()
    }

    fn deserialize<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> T {
        let (value, _): (T, _) =
            bincode::serde::decode_from_slice(bytes, bincode::config::standard()).unwrap();
        value
    }

    // ==================== Service Tests ====================

    #[test]
    fn test_service_enum_variants() {
        let services = [
            Service::Supervisor,
            Service::Web,
            Service::Auth,
            Service::Access,
            Service::Vault,
            Service::Audit,
            Service::ProxySsh,
            Service::ProxyRdp,
            Service::ProxyIacs,
            Service::Mailer,
            Service::ProxyMcp,
            Service::ProxyDb,
        ];
        assert_eq!(services.len(), 12);
    }

    /// Drift pin: the wire discriminants are an immutable contract
    /// between vauban-access (token mint), the proxies (token verify
    /// at the bord), and the supervisor (token verify before broker
    /// SCM_RIGHTS). Renumbering an existing variant is a wire break;
    /// adding a new one MUST come with a new branch in this test so
    /// the reviewer is forced to confirm the value.
    #[test]
    fn service_token_discriminants_are_frozen() {
        assert_eq!(Service::Supervisor.as_token_discriminant(), 0);
        assert_eq!(Service::Web.as_token_discriminant(), 1);
        assert_eq!(Service::Auth.as_token_discriminant(), 2);
        assert_eq!(Service::Access.as_token_discriminant(), 3);
        assert_eq!(Service::Vault.as_token_discriminant(), 4);
        assert_eq!(Service::Audit.as_token_discriminant(), 5);
        assert_eq!(Service::ProxySsh.as_token_discriminant(), 6);
        assert_eq!(Service::ProxyRdp.as_token_discriminant(), 7);
        assert_eq!(Service::ProxyIacs.as_token_discriminant(), 8);
        assert_eq!(Service::Mailer.as_token_discriminant(), 9);
        assert_eq!(Service::ProxyMcp.as_token_discriminant(), 10);
        assert_eq!(Service::ProxyDb.as_token_discriminant(), 11);
    }

    /// Pinned variant count -- adding a new Service MUST update this
    /// test alongside `service_token_discriminants_are_frozen` and
    /// the supervisor TOPOLOGY drift tests.
    #[test]
    fn service_enum_count_pinned() {
        let all = [
            Service::Supervisor,
            Service::Web,
            Service::Auth,
            Service::Access,
            Service::Vault,
            Service::Audit,
            Service::ProxySsh,
            Service::ProxyRdp,
            Service::ProxyIacs,
            Service::Mailer,
            Service::ProxyMcp,
            Service::ProxyDb,
        ];
        assert_eq!(
            all.len(),
            12,
            "Service enum has changed -- update topology, mailer whitelist, broker gate, and proxy_*::env_suffix"
        );
    }

    #[test]
    fn test_service_equality() {
        assert_eq!(Service::Web, Service::Web);
        assert_ne!(Service::Web, Service::Auth);
    }

    #[test]
    fn test_service_hash() {
        use std::collections::HashSet;
        let mut set = HashSet::new();
        set.insert(Service::Web);
        set.insert(Service::Auth);
        set.insert(Service::Web); // Duplicate
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn test_service_serialization() {
        let service = Service::Auth;
        let serialized = serialize(&service);
        let deserialized: Service = deserialize(&serialized);
        assert_eq!(service, deserialized);
    }

    // ==================== ControlMessage Tests ====================

    #[test]
    fn test_control_message_drain() {
        let msg = ControlMessage::Drain;
        let serialized = serialize(&msg);
        let deserialized: ControlMessage = deserialize(&serialized);
        assert!(matches!(deserialized, ControlMessage::Drain));
    }

    #[test]
    fn test_control_message_drain_complete() {
        let msg = ControlMessage::DrainComplete {
            pending_requests: 5,
        };
        let serialized = serialize(&msg);
        let deserialized: ControlMessage = deserialize(&serialized);
        if let ControlMessage::DrainComplete { pending_requests } = deserialized {
            assert_eq!(pending_requests, 5);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_control_message_ping_pong() {
        let ping = ControlMessage::Ping { seq: 42 };
        let stats = ServiceStats {
            uptime_secs: 100,
            requests_processed: 1000,
            requests_failed: 5,
            active_connections: 10,
            pending_requests: 2,
            recording_ack_timeouts: 0,
            recording_ack_dropped: 0,
            recording_try_send_full: 0,
            recording_ack_wait_ms_max: 0,
            audit_events_dropped: 0,
        };
        let pong = ControlMessage::Pong { seq: 42, stats };

        let ping_serialized = serialize(&ping);
        let pong_serialized = serialize(&pong);

        let ping_deser: ControlMessage = deserialize(&ping_serialized);
        let pong_deser: ControlMessage = deserialize(&pong_serialized);

        if let ControlMessage::Ping { seq } = ping_deser {
            assert_eq!(seq, 42);
        } else {
            panic!("Wrong variant");
        }

        if let ControlMessage::Pong { seq, stats } = pong_deser {
            assert_eq!(seq, 42);
            assert_eq!(stats.uptime_secs, 100);
            assert_eq!(stats.requests_processed, 1000);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_control_message_shutdown() {
        let msg = ControlMessage::Shutdown;
        let serialized = serialize(&msg);
        let deserialized: ControlMessage = deserialize(&serialized);
        assert!(matches!(deserialized, ControlMessage::Shutdown));
    }

    // ==================== ServiceStats Tests ====================

    #[test]
    fn test_service_stats_default() {
        let stats = ServiceStats::default();
        assert_eq!(stats.uptime_secs, 0);
        assert_eq!(stats.requests_processed, 0);
        assert_eq!(stats.requests_failed, 0);
        assert_eq!(stats.active_connections, 0);
        assert_eq!(stats.pending_requests, 0);
        assert_eq!(stats.recording_ack_timeouts, 0);
        assert_eq!(stats.recording_ack_dropped, 0);
        assert_eq!(stats.recording_try_send_full, 0);
        assert_eq!(stats.recording_ack_wait_ms_max, 0);
        assert_eq!(stats.audit_events_dropped, 0);
    }

    /// A Pong minted before `audit_events_dropped` existed still decodes.
    #[test]
    fn test_old_service_stats_without_audit_events_dropped_is_zero() {
        let src = include_str!("messages.rs");
        assert!(
            src.contains("#[serde(default)]\npub struct ServiceStats"),
            "ServiceStats must default missing fields so an old Pong decodes"
        );
        let raw = r#"{
            "uptime_secs": 3,
            "requests_processed": 1,
            "requests_failed": 0,
            "active_connections": 0,
            "pending_requests": 0,
            "recording_ack_timeouts": 0,
            "recording_ack_dropped": 0,
            "recording_try_send_full": 0,
            "recording_ack_wait_ms_max": 0
        }"#;
        let stats: ServiceStats = serde_json::from_str(raw).unwrap();
        assert_eq!(stats.uptime_secs, 3);
        assert_eq!(stats.requests_processed, 1);
        assert_eq!(stats.audit_events_dropped, 0);

        let mut wire = serialize(&ServiceStats {
            uptime_secs: 3,
            requests_processed: 1,
            requests_failed: 0,
            active_connections: 0,
            pending_requests: 0,
            recording_ack_timeouts: 0,
            recording_ack_dropped: 0,
            recording_try_send_full: 0,
            recording_ack_wait_ms_max: 0,
            audit_events_dropped: 9,
        });
        wire.pop();
        let old: ServiceStats = deserialize(&wire);
        assert_eq!(old.uptime_secs, 3);
        assert_eq!(old.requests_processed, 1);
        assert_eq!(old.audit_events_dropped, 0);
    }

    #[test]
    fn test_service_stats_serialization() {
        let stats = ServiceStats {
            uptime_secs: 3600,
            requests_processed: 10000,
            requests_failed: 50,
            active_connections: 25,
            pending_requests: 3,
            recording_ack_timeouts: 0,
            recording_ack_dropped: 0,
            recording_try_send_full: 0,
            recording_ack_wait_ms_max: 0,
            audit_events_dropped: 0,
        };
        let serialized = serialize(&stats);
        let deserialized: ServiceStats = deserialize(&serialized);
        assert_eq!(stats.uptime_secs, deserialized.uptime_secs);
        assert_eq!(stats.requests_processed, deserialized.requests_processed);
    }

    // ==================== AuthResult Tests ====================

    #[test]
    fn test_auth_result_success() {
        let result = AuthResult::Success {
            user_id: "user123".to_string(),
            session_id: "sess456".to_string(),
            roles: vec!["admin".to_string(), "user".to_string()],
        };
        let serialized = serialize(&result);
        let deserialized: AuthResult = deserialize(&serialized);
        if let AuthResult::Success { user_id, roles, .. } = deserialized {
            assert_eq!(user_id, "user123");
            assert_eq!(roles.len(), 2);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_auth_result_failure() {
        let result = AuthResult::Failure {
            reason: "Invalid password".to_string(),
        };
        let serialized = serialize(&result);
        let deserialized: AuthResult = deserialize(&serialized);
        if let AuthResult::Failure { reason } = deserialized {
            assert_eq!(reason, "Invalid password");
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_auth_result_mfa_required() {
        let result = AuthResult::MfaRequired {
            challenge_id: "chal789".to_string(),
        };
        let serialized = serialize(&result);
        let deserialized: AuthResult = deserialize(&serialized);
        if let AuthResult::MfaRequired { challenge_id } = deserialized {
            assert_eq!(challenge_id, "chal789");
        } else {
            panic!("Wrong variant");
        }
    }

    // ==================== RbacResult Tests ====================

    #[test]
    fn test_rbac_result_allowed() {
        let result = RbacResult {
            allowed: true,
            reason: None,
        };
        let serialized = serialize(&result);
        let deserialized: RbacResult = deserialize(&serialized);
        assert!(deserialized.allowed);
        assert!(deserialized.reason.is_none());
    }

    #[test]
    fn test_rbac_result_denied_with_reason() {
        let result = RbacResult {
            allowed: false,
            reason: Some("Insufficient permissions".to_string()),
        };
        let serialized = serialize(&result);
        let deserialized: RbacResult = deserialize(&serialized);
        assert!(!deserialized.allowed);
        assert_eq!(deserialized.reason.unwrap(), "Insufficient permissions");
    }

    // ==================== AuditEventType Tests ====================

    #[test]
    fn test_audit_event_types() {
        // The first 7 indices are FROZEN (proxy-ssh / web already emit them on
        // the wire); new VAU-003 variants are appended after.
        let events = [
            AuditEventType::AuthSuccess,
            AuditEventType::AuthFailure,
            AuditEventType::SessionStart,
            AuditEventType::SessionEnd,
            AuditEventType::CommandExecuted,
            AuditEventType::AccessDenied,
            AuditEventType::PolicyChange,
        ];

        for event in events {
            let serialized = serialize(&event);
            let _: AuditEventType = deserialize(&serialized);
        }
    }

    #[test]
    fn audit_event_type_count_is_pinned() {
        // Drift guard: ALL must list every variant and match COUNT. Bump COUNT
        // and ALL together when appending a variant (never reorder existing
        // ones -- bincode encodes the index).
        assert_eq!(AuditEventType::ALL.len(), AuditEventType::COUNT);
        assert_eq!(AuditEventType::COUNT, 104);
    }

    #[test]
    fn audit_event_type_first_seven_indices_are_frozen() {
        // bincode encodes a fieldless enum by index; pin the wire bytes of the
        // pre-VAU-003 variants so an inadvertent reorder is caught.
        for (idx, ev) in AuditEventType::ALL.iter().take(7).enumerate() {
            let bytes = serialize(ev);
            assert_eq!(
                bytes[0] as usize, idx,
                "variant {ev:?} must keep wire index {idx}"
            );
        }
    }

    #[test]
    fn audit_event_type_every_variant_has_a_category_and_roundtrips() {
        for ev in AuditEventType::ALL {
            // category() is exhaustive; just ensure it is non-empty.
            assert!(!ev.category().is_empty());
            let serialized = serialize(&ev);
            let back: AuditEventType = deserialize(&serialized);
            assert_eq!(back, ev);
        }
    }

    #[test]
    fn test_message_audit_nack() {
        let msg = Message::AuditNack {
            timestamp: 1234,
            error: "broker unavailable".to_string(),
        };
        assert!(msg.request_id().is_none());
        let serialized = serialize(&msg);
        let back: Message = deserialize(&serialized);
        assert!(matches!(
            back,
            Message::AuditNack {
                timestamp: 1234,
                ..
            }
        ));
    }

    #[test]
    fn test_message_audit_log_file_request_carries_request_id() {
        let msg = Message::AuditLogFileRequest {
            request_id: 77,
            segment_name: "2026/06/audit-0001.jsonl".to_string(),
        };
        assert_eq!(msg.request_id(), Some(77));
        let resp = Message::AuditLogFileResponse {
            request_id: 77,
            success: true,
            error: None,
        };
        assert_eq!(resp.request_id(), Some(77));
    }

    // ==================== Message Tests ====================

    #[test]
    fn test_message_control() {
        let msg = Message::Control(ControlMessage::Ping { seq: 1 });
        assert!(msg.request_id().is_none());
    }

    #[test]
    fn test_message_auth_request() {
        let msg = Message::AuthRequest {
            request_id: 100,
            username: "testuser".to_string(),
            credential: vec![1, 2, 3, 4],
            source_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        };
        assert_eq!(msg.request_id(), Some(100));

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::AuthRequest {
            username,
            source_ip,
            ..
        } = deserialized
        {
            assert_eq!(username, "testuser");
            assert_eq!(source_ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_rbac_check() {
        let msg = Message::RbacCheck {
            request_id: 200,
            subject: "user:alice".to_string(),
            object: "asset:server1".to_string(),
            action: "ssh".to_string(),
        };
        assert_eq!(msg.request_id(), Some(200));
    }

    /// SECURITY (regression): the legacy fail-open Vault verbs
    /// (`VaultGetSecret`, `VaultGetCredential`, and their `*Response`
    /// counterparts) MUST NOT come back. Reconstruct the forbidden tokens at
    /// runtime so this test never matches against itself.
    #[test]
    fn test_messages_do_not_define_legacy_vault_variants() {
        let source = include_str!("messages.rs");
        let prefix = "Vault";
        for suffix in [
            "GetSecret",
            "SecretResponse",
            "GetCredential",
            "CredentialResponse",
        ] {
            let forbidden = format!("{}{}", prefix, suffix);
            let needle = format!("{} {{", forbidden);
            assert!(
                !source.contains(&needle),
                "shared/messages.rs must not redefine the legacy Vault variant `{}` \
                 (it returned data/credential: None silently and was removed for \
                 security; use VaultEncrypt/VaultDecrypt/VaultMfa* instead)",
                forbidden
            );
            let pat_id = format!("Message::{} {{ request_id, .. }}", forbidden);
            assert!(
                !source.contains(&pat_id),
                "shared/messages.rs must not include the legacy Vault variant `{}` \
                 in the request_id() match (it should not exist at all)",
                forbidden
            );
        }
    }

    #[test]
    fn test_message_audit_event() {
        let msg = Message::AuditEvent {
            timestamp: 1706140800,
            event_type: AuditEventType::SessionStart,
            user_id: Some("alice".to_string()),
            session_id: Some("sess123".to_string()),
            source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            details: "SSH session started".to_string(),
        };
        // AuditEvent has no request_id
        assert!(msg.request_id().is_none());
    }

    #[test]
    fn test_message_session_recording_chunk() {
        let msg = Message::SessionRecordingChunk {
            session_id: "sess123".to_string(),
            sequence: 42,
            data: vec![0; 1024],
        };
        // SessionRecordingChunk has no request_id
        assert!(msg.request_id().is_none());

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::SessionRecordingChunk {
            session_id,
            sequence,
            data,
        } = deserialized
        {
            assert_eq!(session_id, "sess123");
            assert_eq!(sequence, 42);
            assert_eq!(data.len(), 1024);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_mfa_verify() {
        let msg = Message::MfaVerify {
            request_id: 400,
            challenge_id: "chal123".to_string(),
            code: "123456".to_string(),
        };
        assert_eq!(msg.request_id(), Some(400));
    }

    #[test]
    fn test_message_mfa_verify_response_success() {
        let msg = Message::MfaVerifyResponse {
            request_id: 400,
            success: true,
            session_id: Some("sess456".to_string()),
        };
        assert_eq!(msg.request_id(), Some(400));
    }

    #[test]
    fn test_message_mfa_verify_response_failure() {
        let msg = Message::MfaVerifyResponse {
            request_id: 401,
            success: false,
            session_id: None,
        };
        assert_eq!(msg.request_id(), Some(401));
    }

    // ==================== Serialization Size Tests ====================

    #[test]
    fn test_message_serialization_size_ping() {
        let msg = Message::Control(ControlMessage::Ping { seq: u64::MAX });
        let serialized = serialize(&msg);
        // Ping should be small
        assert!(serialized.len() < 32);
    }

    #[test]
    fn test_message_serialization_roundtrip_all_variants() {
        let messages: Vec<Message> = vec![
            Message::Control(ControlMessage::Drain),
            Message::Control(ControlMessage::Shutdown),
            Message::AuthRequest {
                request_id: 1,
                username: "test".to_string(),
                credential: vec![],
                source_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            },
            Message::AuthResponse {
                request_id: 1,
                result: AuthResult::Failure {
                    reason: "test".to_string(),
                },
            },
            Message::RbacCheck {
                request_id: 2,
                subject: "s".to_string(),
                object: "o".to_string(),
                action: "a".to_string(),
            },
            Message::RbacResponse {
                request_id: 2,
                result: RbacResult {
                    allowed: true,
                    reason: None,
                },
            },
            Message::AuditAck { timestamp: 12345 },
        ];

        for msg in messages {
            let serialized = serialize(&msg);
            let deserialized: Message = deserialize(&serialized);
            // Just verify it doesn't panic
            let _ = deserialized.request_id();
        }
    }

    // ==================== SSH Session Message Tests ====================

    #[test]
    fn test_message_ssh_session_open() {
        let msg = Message::SshSessionOpen {
            request_id: 500,
            session_id: "sess-uuid-123".to_string(),
            user_id: "user-uuid-456".to_string(),
            asset_id: "asset-uuid-789".to_string(),
            asset_host: "192.168.1.100".to_string(),
            asset_port: 22,
            username: "admin".to_string(),
            terminal_cols: 80,
            terminal_rows: 24,
            auth_type: "password".to_string(),
            password_ciphertext: Some("v1:CIPHERTEXT".to_string()),
            private_key_ciphertext: None,
            passphrase_ciphertext: None,
            expected_host_key: Some("ssh-ed25519 AAAA...".to_string()),
            session_token: Vec::new(),
        };
        assert_eq!(msg.request_id(), Some(500));

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::SshSessionOpen {
            request_id,
            session_id,
            user_id,
            asset_host,
            asset_port,
            username,
            terminal_cols,
            terminal_rows,
            auth_type,
            password_ciphertext,
            ..
        } = deserialized
        {
            assert_eq!(request_id, 500);
            assert_eq!(session_id, "sess-uuid-123");
            assert_eq!(user_id, "user-uuid-456");
            assert_eq!(asset_host, "192.168.1.100");
            assert_eq!(asset_port, 22);
            assert_eq!(username, "admin");
            assert_eq!(terminal_cols, 80);
            assert_eq!(terminal_rows, 24);
            assert_eq!(auth_type, "password");
            assert_eq!(password_ciphertext.as_deref(), Some("v1:CIPHERTEXT"));
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_ssh_session_opened_success() {
        let msg = Message::SshSessionOpened {
            request_id: 500,
            session_id: "sess-uuid-123".to_string(),
            success: true,
            error: None,
        };
        assert_eq!(msg.request_id(), Some(500));

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::SshSessionOpened { success, error, .. } = deserialized {
            assert!(success);
            assert!(error.is_none());
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_ssh_session_opened_failure() {
        let msg = Message::SshSessionOpened {
            request_id: 501,
            session_id: "sess-uuid-123".to_string(),
            success: false,
            error: Some("Connection refused".to_string()),
        };
        assert_eq!(msg.request_id(), Some(501));

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::SshSessionOpened { success, error, .. } = deserialized {
            assert!(!success);
            assert_eq!(error, Some("Connection refused".to_string()));
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_ssh_data() {
        let msg = Message::SshData {
            session_id: "sess-uuid-123".to_string(),
            data: vec![0x1b, 0x5b, 0x48], // ESC[H - cursor home
        };
        // SshData has no request_id
        assert!(msg.request_id().is_none());

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::SshData { session_id, data } = deserialized {
            assert_eq!(session_id, "sess-uuid-123");
            assert_eq!(data, vec![0x1b, 0x5b, 0x48]);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_ssh_session_close() {
        let msg = Message::SshSessionClose {
            session_id: "sess-uuid-123".to_string(),
        };
        // SshSessionClose has no request_id
        assert!(msg.request_id().is_none());

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::SshSessionClose { session_id } = deserialized {
            assert_eq!(session_id, "sess-uuid-123");
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_ssh_resize() {
        let msg = Message::SshResize {
            session_id: "sess-uuid-123".to_string(),
            cols: 120,
            rows: 40,
        };
        // SshResize has no request_id
        assert!(msg.request_id().is_none());

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::SshResize {
            session_id,
            cols,
            rows,
        } = deserialized
        {
            assert_eq!(session_id, "sess-uuid-123");
            assert_eq!(cols, 120);
            assert_eq!(rows, 40);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_ssh_messages_serialization_roundtrip() {
        let messages: Vec<Message> = vec![
            Message::SshSessionOpen {
                request_id: 1,
                session_id: "s1".to_string(),
                user_id: "u1".to_string(),
                asset_id: "a1".to_string(),
                asset_host: "host".to_string(),
                asset_port: 22,
                username: "user".to_string(),
                terminal_cols: 80,
                terminal_rows: 24,
                auth_type: "password".to_string(),
                password_ciphertext: Some("v1:pass".to_string()),
                private_key_ciphertext: None,
                passphrase_ciphertext: None,
                expected_host_key: None,
                session_token: Vec::new(),
            },
            Message::SshSessionOpened {
                request_id: 1,
                session_id: "s1".to_string(),
                success: true,
                error: None,
            },
            Message::SshData {
                session_id: "s1".to_string(),
                data: b"hello".to_vec(),
            },
            Message::SshResize {
                session_id: "s1".to_string(),
                cols: 100,
                rows: 30,
            },
            Message::SshSessionClose {
                session_id: "s1".to_string(),
            },
        ];

        for msg in messages {
            let serialized = serialize(&msg);
            let deserialized: Message = deserialize(&serialized);
            // Just verify it doesn't panic
            let _ = deserialized.request_id();
        }
    }

    // ==================== TCP Connection Brokering Tests ====================

    #[test]
    fn test_message_tcp_connect_request() {
        let msg = Message::TcpConnectRequest {
            request_id: 600,
            session_id: "sess-tcp-123".to_string(),
            host: "example.com".to_string(),
            port: 22,
            target_service: Service::ProxySsh,
            session_token: Vec::new(),
        };
        assert_eq!(msg.request_id(), Some(600));

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::TcpConnectRequest {
            request_id,
            session_id,
            host,
            port,
            target_service,
            ..
        } = deserialized
        {
            assert_eq!(request_id, 600);
            assert_eq!(session_id, "sess-tcp-123");
            assert_eq!(host, "example.com");
            assert_eq!(port, 22);
            assert_eq!(target_service, Service::ProxySsh);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_tcp_connect_response_success() {
        let msg = Message::TcpConnectResponse {
            request_id: 600,
            session_id: "sess-tcp-123".to_string(),
            success: true,
            error: None,
        };
        assert_eq!(msg.request_id(), Some(600));

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::TcpConnectResponse {
            request_id,
            success,
            error,
            ..
        } = deserialized
        {
            assert_eq!(request_id, 600);
            assert!(success);
            assert!(error.is_none());
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_tcp_connect_response_failure() {
        let msg = Message::TcpConnectResponse {
            request_id: 601,
            session_id: "sess-tcp-456".to_string(),
            success: false,
            error: Some("DNS resolution failed: unknown host".to_string()),
        };
        assert_eq!(msg.request_id(), Some(601));

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::TcpConnectResponse { success, error, .. } = deserialized {
            assert!(!success);
            assert_eq!(
                error,
                Some("DNS resolution failed: unknown host".to_string())
            );
        } else {
            panic!("Wrong variant");
        }
    }

    // ==================== LDAP Authentication Tests ====================

    #[test]
    fn test_message_auth_ldap_bind_roundtrip() {
        let msg = Message::AuthLdapBind {
            request_id: 700,
            username: "alice".to_string(),
            password: SensitiveString::new("s3cr3t".to_string()),
        };
        assert_eq!(msg.request_id(), Some(700));

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::AuthLdapBind {
            request_id,
            username,
            password,
        } = deserialized
        {
            assert_eq!(request_id, 700);
            assert_eq!(username, "alice");
            assert_eq!(password.as_str(), "s3cr3t");
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_auth_ldap_bind_password_redacted_in_debug() {
        let msg = Message::AuthLdapBind {
            request_id: 701,
            username: "bob".to_string(),
            password: SensitiveString::new("do-not-leak".to_string()),
        };
        let debug = format!("{:?}", msg);
        assert!(
            !debug.contains("do-not-leak"),
            "LDAP bind password must be redacted in Debug output, got: {debug}"
        );
    }

    #[test]
    fn test_message_auth_ldap_bind_response_roundtrip() {
        for outcome in [
            LdapBindOutcome::Success,
            LdapBindOutcome::InvalidCredentials,
            LdapBindOutcome::Unreachable,
            LdapBindOutcome::TlsError,
        ] {
            let msg = Message::AuthLdapBindResponse {
                request_id: 702,
                outcome,
                directory_id: Some("guid:00".to_string()),
            };
            assert_eq!(msg.request_id(), Some(702));

            let serialized = serialize(&msg);
            let deserialized: Message = deserialize(&serialized);
            if let Message::AuthLdapBindResponse {
                request_id,
                outcome: got,
                directory_id,
            } = deserialized
            {
                assert_eq!(directory_id.as_deref(), Some("guid:00"));
                assert_eq!(request_id, 702);
                assert_eq!(got, outcome);
            } else {
                panic!("Wrong variant");
            }
        }
    }

    #[test]
    fn test_message_mailer_smtp_provision_roundtrip() {
        let msg = Message::MailerSmtpProvision {
            smtp_host: "smtp.example.com".to_string(),
            smtp_port: 587,
            smtp_encryption: SmtpEncryption::Starttls,
            smtp_username: "relay".to_string(),
            smtp_password: SensitiveString::new("secret".to_string()),
            helo_name: "vauban".to_string(),
            from_address: "vauban@example.com".to_string(),
            from_name: "Vauban".to_string(),
            reply_to: String::new(),
            poll_interval_secs: 10,
            batch_size: 16,
            max_attempts: 5,
            smtp_timeout_secs: 30,
            broker_timeout_secs: 30,
            smtp_accept_invalid_certs: true,
        };
        assert_eq!(msg.request_id(), None);
        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        match deserialized {
            Message::MailerSmtpProvision {
                smtp_accept_invalid_certs,
                ..
            } => assert!(smtp_accept_invalid_certs),
            other => panic!("Wrong variant: {other:?}"),
        }
    }

    #[test]
    fn test_message_mailer_smtp_provision_roundtrip_verify_on() {
        let msg = Message::MailerSmtpProvision {
            smtp_host: "smtp.example.com".to_string(),
            smtp_port: 587,
            smtp_encryption: SmtpEncryption::Starttls,
            smtp_username: String::new(),
            smtp_password: SensitiveString::new(String::new()),
            helo_name: String::new(),
            from_address: "vauban@example.com".to_string(),
            from_name: String::new(),
            reply_to: String::new(),
            poll_interval_secs: 10,
            batch_size: 16,
            max_attempts: 5,
            smtp_timeout_secs: 30,
            broker_timeout_secs: 30,
            smtp_accept_invalid_certs: false,
        };
        let deserialized: Message = deserialize(&serialize(&msg));
        match deserialized {
            Message::MailerSmtpProvision {
                smtp_accept_invalid_certs,
                ..
            } => assert!(!smtp_accept_invalid_certs),
            other => panic!("Wrong variant: {other:?}"),
        }
    }

    #[test]
    fn test_auth_ldap_provision_roundtrip() {
        let msg = Message::AuthLdapProvision {
            url: "ldaps://dc1.example.com:636".to_string(),
            dn_template: "{username}@example.com".to_string(),
            ca_pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".to_string(),
            timeout_secs: 5,
        };
        // Provisioning carries no request_id (like TlsCertProvision).
        assert_eq!(msg.request_id(), None);

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::AuthLdapProvision {
            url,
            dn_template,
            ca_pem,
            timeout_secs,
        } = deserialized
        {
            assert_eq!(url, "ldaps://dc1.example.com:636");
            assert_eq!(dn_template, "{username}@example.com");
            assert!(ca_pem.contains("BEGIN CERTIFICATE"));
            assert_eq!(timeout_secs, 5);
        } else {
            panic!("Wrong variant");
        }
    }

    /// WIRE COMPATIBILITY pin: `AuthLdapProvision` layout stays frozen
    /// (four fields). Phase-1 aggregation variants are appended *after*
    /// `MailerSmtpProvision`, never next to the v1 LDAP trio.
    #[test]
    fn test_ldap_message_variants_are_appended_last() {
        let provision = Message::AuthLdapProvision {
            url: "ldaps://x:636".to_string(),
            dn_template: "{username}".to_string(),
            ca_pem: String::new(),
            timeout_secs: 1,
        };
        let bytes = serialize(&provision);
        let decoded: Message = deserialize(&bytes);
        assert!(matches!(decoded, Message::AuthLdapProvision { .. }));

        let agg = Message::AuthLdapAggregationProvision {
            resolve_plan: crate::ldap_mapping::ResolvePlan::default(),
        };
        assert_eq!(agg.request_id(), None);
        let decoded: Message = deserialize(&serialize(&agg));
        assert!(matches!(
            decoded,
            Message::AuthLdapAggregationProvision { .. }
        ));

        let map = Message::WebLdapMappingProvision {
            aggregation_enabled: false,
            file_bytes: Vec::new(),
        };
        assert_eq!(map.request_id(), None);
        let decoded: Message = deserialize(&serialize(&map));
        assert!(matches!(decoded, Message::WebLdapMappingProvision { .. }));
    }

    #[test]
    fn test_mcp_mandate_drift_notify_roundtrip() {
        let msg = Message::McpMandateDriftNotify {
            session_id: "s".into(),
            tool: "write_file".into(),
            reason: "binding".into(),
            mandate_id: "m1".into(),
            sealed_digest: "abc".into(),
            requester_user_id: "u".into(),
        };
        assert_eq!(msg.request_id(), None);
        let decoded: Message = deserialize(&serialize(&msg));
        assert!(matches!(decoded, Message::McpMandateDriftNotify { .. }));
    }

    #[test]
    fn test_mcp_tool_definition_drift_roundtrip() {
        let msg = Message::McpToolDefinitionDrift {
            session_id: "s".into(),
            asset_id: "a".into(),
            tool: "update_task".into(),
            approved_fp: "f1".into(),
            live_fp: "f2".into(),
            live_definition_json: r#"{"name":"update_task"}"#.into(),
        };
        assert_eq!(msg.request_id(), None);
        let decoded: Message = deserialize(&serialize(&msg));
        assert!(matches!(
            decoded,
            Message::McpToolDefinitionDrift { ref tool, .. } if tool == "update_task"
        ));
    }

    #[test]
    fn test_mcp_proxy_ready_roundtrip() {
        let msg = Message::McpProxyReady;
        assert_eq!(msg.request_id(), None);
        let decoded: Message = deserialize(&serialize(&msg));
        assert!(matches!(decoded, Message::McpProxyReady));
    }

    #[test]
    fn test_mcp_mandate_pdp_access_ipc_roundtrip() {
        let reqs = [
            AccessRequest::SealMcpMandate {
                session_id: "s".into(),
                mandate_id: "m".into(),
                asset_id: "a".into(),
                contract_json: "{}".into(),
                now_unix: 1.0,
            },
            AccessRequest::CheckStepAuthorized {
                session_id: "s".into(),
                tool: "echo".into(),
                arguments_json: "{}".into(),
                now_unix: 2.0,
                mandate_id: "m".into(),
                run_id: "r".into(),
            },
            AccessRequest::CommitMcpMandateStep {
                session_id: "s".into(),
                result_json: "{}".into(),
            },
            AccessRequest::RollbackMcpMandateStep {
                session_id: "s".into(),
            },
            AccessRequest::ClearMcpMandate {
                session_id: "s".into(),
            },
        ];
        for r in reqs {
            let msg = Message::AccessRequest {
                request_id: 42,
                request: r.clone(),
            };
            let decoded: Message = deserialize(&serialize(&msg));
            match decoded {
                Message::AccessRequest {
                    request_id,
                    request,
                } => {
                    assert_eq!(request_id, 42);
                    assert_eq!(serialize(&request), serialize(&r));
                }
                other => panic!("expected AccessRequest, got {other:?}"),
            }
        }
        let resps = [
            AccessResponse::McpMandateSealed {
                sealed_digest: "d".into(),
                expires_at: 9.0,
            },
            AccessResponse::McpMandateSealDenied {
                reason: "bad".into(),
            },
            AccessResponse::McpCheckStepAllowed {
                step_id: "1".into(),
                call_digest: "c".into(),
            },
            AccessResponse::McpCheckStepReplay {
                step_id: "1".into(),
                cached_json: "{}".into(),
            },
            AccessResponse::McpCheckStepDenied {
                reason: "args_mismatch_or_precedence".into(),
            },
            AccessResponse::McpMandateAck,
        ];
        for r in resps {
            let msg = Message::AccessResponse {
                request_id: 43,
                response: r.clone(),
            };
            let decoded: Message = deserialize(&serialize(&msg));
            match decoded {
                Message::AccessResponse {
                    request_id,
                    response,
                } => {
                    assert_eq!(request_id, 43);
                    assert_eq!(serialize(&response), serialize(&r));
                }
                other => panic!("expected AccessResponse, got {other:?}"),
            }
        }
    }

    #[test]
    fn test_mcp_mandate_access_ipc_variant_indices_appended() {
        let compute = AccessRequest::ComputeMcpEffectiveTools {
            user_uuid: "u".into(),
            asset_uuid: "a".into(),
        };
        let seal = AccessRequest::SealMcpMandate {
            session_id: "s".into(),
            mandate_id: "m".into(),
            asset_id: "a".into(),
            contract_json: "{}".into(),
            now_unix: 1.0,
        };
        let check = AccessRequest::CheckStepAuthorized {
            session_id: "s".into(),
            tool: "echo".into(),
            arguments_json: "{}".into(),
            now_unix: 1.0,
            mandate_id: "m".into(),
            run_id: "r".into(),
        };
        let commit = AccessRequest::CommitMcpMandateStep {
            session_id: "s".into(),
            result_json: "{}".into(),
        };
        let rollback = AccessRequest::RollbackMcpMandateStep {
            session_id: "s".into(),
        };
        let clear = AccessRequest::ClearMcpMandate {
            session_id: "s".into(),
        };
        let i_compute = bincode_variant_index(&serialize(&compute));
        assert_eq!(bincode_variant_index(&serialize(&seal)), i_compute + 1);
        assert_eq!(bincode_variant_index(&serialize(&check)), i_compute + 2);
        assert_eq!(bincode_variant_index(&serialize(&commit)), i_compute + 3);
        assert_eq!(bincode_variant_index(&serialize(&rollback)), i_compute + 4);
        assert_eq!(bincode_variant_index(&serialize(&clear)), i_compute + 5);

        let tools = AccessResponse::McpEffectiveTools { tools: vec![] };
        let sealed = AccessResponse::McpMandateSealed {
            sealed_digest: "d".into(),
            expires_at: 1.0,
        };
        let i_tools = bincode_variant_index(&serialize(&tools));
        assert_eq!(bincode_variant_index(&serialize(&sealed)), i_tools + 1);
        assert_eq!(
            bincode_variant_index(&serialize(&AccessResponse::McpMandateAck)),
            i_tools + 6
        );
    }

    #[test]
    fn test_mcp_session_open_and_hitl_roundtrip() {
        let open = Message::McpSessionOpen {
            request_id: 9,
            ipc_version: 1,
            session_id: "sid".into(),
            asset_id: "aid".into(),
            user_id: "uid".into(),
            api_key_id: String::new(),
            expires_at: "2026-01-01T00:00:00Z".into(),
            vbw_hash: [0u8; 32],
            allowed_tools: Some(vec!["echo".into()]),
            tool_constraints_json: "{}".into(),
            envelope_max_calls: 100,
            envelope_window_seconds: 60,
            envelope_on_exceed: "suspend".into(),
            upstream_host: "127.0.0.1".into(),
            upstream_port: 19001,
            upstream_tls_spki_pin: None,
            forward_identity_headers: false,
            credential_blob: Vec::new(),
            justification: "unit test mcp open hop".into(),
            max_body_bytes: 1_048_576,
            session_token: vec![1, 2, 3],
            recording_open_unix: 1_700_000_000,
            transport: "direct".into(),
            require_seal: true,
            user_name: "alice".into(),
        };
        assert_eq!(open.request_id(), Some(9));
        let decoded: Message = deserialize(&serialize(&open));
        assert!(matches!(
            decoded,
            Message::McpSessionOpen { request_id: 9, .. }
        ));

        let hitl = Message::McpHitlDecision {
            request_id: 10,
            session_id: "sid".into(),
            pending_id: "p1".into(),
            decision: "approve".into(),
            actor_user_id: "u".into(),
        };
        let decoded: Message = deserialize(&serialize(&hitl));
        assert!(matches!(
            decoded,
            Message::McpHitlDecision {
                decision,
                ..
            } if decision == "approve"
        ));

        let pending = Message::McpHitlPendingNotify {
            session_id: "sid".into(),
            pending_id: "p1".into(),
            tool: "echo".into(),
            args_blake3: "aa".into(),
            expires_at: "2026-01-01T00:00:00Z".into(),
            requester_user_id: "u".into(),
            requester_api_key_id: String::new(),
            plan_contract_json: "{}".into(),
            plan_story_json: "{}".into(),
            mandate_id: "m1".into(),
            sealed_digest: "dd".into(),
            arguments_view: "{}".into(),
        };
        let decoded: Message = deserialize(&serialize(&pending));
        assert!(matches!(decoded, Message::McpHitlPendingNotify { .. }));
    }

    #[test]
    fn test_mcp_relay_roundtrip_and_debug_never_prints_authorization() {
        let secret = "vbw_super-secret-ticket";
        let req = Message::McpRelayRequest {
            relay_id: 4,
            client_ip: "203.0.113.9".into(),
            authorization: SensitiveString::new(secret.into()),
            content_type: "application/json".into(),
            accept: "application/json".into(),
            mcp_session_id: Some("sid".into()),
            mcp_protocol_version: Some("2025-03-26".into()),
            body_len: 3,
        };
        let debug = format!("{req:?}");
        assert!(
            !debug.contains(secret) && debug.contains("[REDACTED]"),
            "relay authorization must stay redacted: {debug}"
        );
        let decoded: Message = deserialize(&serialize(&req));
        match decoded {
            Message::McpRelayRequest {
                relay_id,
                authorization,
                body_len,
                ..
            } => {
                assert_eq!(relay_id, 4);
                assert_eq!(authorization.as_str(), secret);
                assert_eq!(body_len, 3);
            }
            other => panic!("wrong variant {other:?}"),
        }
        assert!(req.request_id().is_none());

        let ident = Message::McpTunnelIdentityProvision {
            cert_der: vec![1, 2, 3],
            key_pem: SensitiveString::new("PRIVATE-KEY-BYTES".into()),
        };
        let debug = format!("{ident:?}");
        assert!(
            !debug.contains("PRIVATE-KEY-BYTES"),
            "identity key must stay redacted: {debug}"
        );
        let decoded: Message = deserialize(&serialize(&ident));
        match decoded {
            Message::McpTunnelIdentityProvision { cert_der, key_pem } => {
                assert_eq!(cert_der, vec![1, 2, 3]);
                assert_eq!(key_pem.as_str(), "PRIVATE-KEY-BYTES");
            }
            other => panic!("wrong variant {other:?}"),
        }
    }

    #[test]
    fn test_mcp_relay_variant_indices_appended() {
        let drift = Message::McpMandateDriftNotify {
            session_id: "s".into(),
            tool: "echo".into(),
            reason: "binding".into(),
            mandate_id: "m".into(),
            sealed_digest: "d".into(),
            requester_user_id: "u".into(),
        };
        let relay = Message::McpRelayRequest {
            relay_id: 1,
            client_ip: "127.0.0.1".into(),
            authorization: SensitiveString::new("vbw_x".into()),
            content_type: String::new(),
            accept: String::new(),
            mcp_session_id: None,
            mcp_protocol_version: None,
            body_len: 0,
        };
        let body = Message::McpRelayBody {
            relay_id: 1,
            seq: 0,
            last: true,
            data: vec![],
        };
        let response = Message::McpRelayResponse {
            relay_id: 1,
            status: 200,
            content_type: "application/json".into(),
            mcp_session_id: None,
            body_len: 0,
        };
        let abort = Message::McpRelayAbort {
            relay_id: 1,
            reason: "timeout".into(),
        };
        let open = Message::McpTunnelOpen {
            tunnel_id: 2,
            client_ip: "127.0.0.1".into(),
        };
        let data = Message::McpTunnelData {
            tunnel_id: 2,
            data: vec![9],
        };
        let close = Message::McpTunnelClose {
            tunnel_id: 2,
            reason: "eof".into(),
        };
        let provision = Message::McpTunnelIdentityProvision {
            cert_der: vec![],
            key_pem: SensitiveString::new(String::new()),
        };
        let pin = Message::McpTunnelIdentityFingerprint {
            spki_sha256: "SHA256:aa".into(),
        };
        let base = bincode_variant_index(&serialize(&drift));
        let ordered = [
            relay, body, response, abort, open, data, close, provision, pin,
        ];
        for (i, msg) in ordered.iter().enumerate() {
            assert_eq!(
                bincode_variant_index(&serialize(msg)),
                base + 1 + i as u8,
                "variant {i} must stay appended after McpMandateDriftNotify"
            );
        }
    }

    #[test]
    fn test_auth_ldap_bind_and_search_roundtrip() {
        let msg = Message::AuthLdapBindAndSearch {
            request_id: 7,
            username: "alice".to_string(),
            password: SensitiveString::new("s3cret".to_string()),
        };
        assert_eq!(msg.request_id(), Some(7));
        let decoded: Message = deserialize(&serialize(&msg));
        match decoded {
            Message::AuthLdapBindAndSearch {
                request_id,
                username,
                password,
            } => {
                assert_eq!(request_id, 7);
                assert_eq!(username, "alice");
                assert_eq!(password.as_str(), "s3cret");
            }
            other => panic!("Wrong variant: {other:?}"),
        }

        let resp = Message::AuthLdapBindAndSearchResponse {
            request_id: 7,
            outcome: LdapBindAndSearchOutcome::Complete,
            group_keys: vec!["CN=Ops,DC=x".to_string()],
            directory_id: None,
        };
        let decoded: Message = deserialize(&serialize(&resp));
        match decoded {
            Message::AuthLdapBindAndSearchResponse {
                request_id,
                outcome,
                group_keys,
                directory_id: None,
            } => {
                assert_eq!(request_id, 7);
                assert_eq!(outcome, LdapBindAndSearchOutcome::Complete);
                assert_eq!(group_keys, vec!["CN=Ops,DC=x".to_string()]);
            }
            other => panic!("Wrong variant: {other:?}"),
        }
    }

    #[test]
    fn test_kerberos_kdc_request_roundtrip() {
        let msg = Message::KerberosKdcRequest {
            request_id: 4242,
            session_id: "rdp-krb-1".to_string(),
            data: SensitiveBytes::new(vec![0x00, 0x00, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef]),
        };
        assert_eq!(msg.request_id(), Some(4242));

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::KerberosKdcRequest {
            request_id,
            session_id,
            data,
        } = deserialized
        {
            assert_eq!(request_id, 4242);
            assert_eq!(session_id, "rdp-krb-1");
            assert_eq!(
                data.as_slice(),
                &[0x00, 0x00, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef]
            );
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_kerberos_kdc_response_roundtrip() {
        // FD-lease success path: response `data` is empty (payload on FD).
        let msg = Message::KerberosKdcResponse {
            request_id: 4242,
            session_id: "rdp-krb-1".to_string(),
            success: true,
            data: SensitiveBytes::default(),
            error: None,
        };
        assert_eq!(msg.request_id(), Some(4242));

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::KerberosKdcResponse {
            request_id,
            success,
            data,
            error,
            ..
        } = deserialized
        {
            assert_eq!(request_id, 4242);
            assert!(success);
            assert!(data.as_slice().is_empty());
            assert!(error.is_none());
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_kerberos_kdc_request_fd_lease_data_is_empty() {
        let msg = Message::KerberosKdcRequest {
            request_id: 1,
            session_id: "s".to_string(),
            data: SensitiveBytes::default(),
        };
        let bytes = serialize(&msg);
        let decoded: Message = deserialize(&bytes);
        if let Message::KerberosKdcRequest { data, .. } = decoded {
            assert!(
                data.as_slice().is_empty(),
                "current proxies MUST send empty KerberosKdcRequest.data (FD lease)"
            );
        } else {
            panic!("Wrong variant");
        }
    }

    /// The Kerberos KDC payload MUST never leak through `Debug` (the AS-REQ
    /// carries the encrypted pre-auth timestamp, the reply carries the TGT).
    #[test]
    fn test_kerberos_kdc_payload_is_redacted_in_debug() {
        let secret = vec![0x53, 0x45, 0x43, 0x52, 0x45, 0x54]; // "SECRET"
        let req = Message::KerberosKdcRequest {
            request_id: 1,
            session_id: "s".to_string(),
            data: SensitiveBytes::new(secret.clone()),
        };
        let dbg = format!("{:?}", req);
        assert!(!dbg.contains("SECRET"));
        assert!(!dbg.contains("83, 69, 67")); // decimal byte rendering
        assert!(dbg.contains("REDACTED"));

        let resp = Message::KerberosKdcResponse {
            request_id: 1,
            session_id: "s".to_string(),
            success: true,
            data: SensitiveBytes::new(secret),
            error: None,
        };
        let dbg = format!("{:?}", resp);
        assert!(!dbg.contains("SECRET"));
        assert!(dbg.contains("REDACTED"));
    }

    /// WIRE COMPATIBILITY pin: the Kerberos KDC variants are appended at the
    /// very end of `Message` (after the SSH key-onboarding verbs). Bincode
    /// encodes variants by ordinal index, so they MUST stay last.
    #[test]
    fn test_kerberos_message_variants_are_appended_last() {
        let req = Message::KerberosKdcRequest {
            request_id: 7,
            session_id: "s".to_string(),
            data: SensitiveBytes::new(vec![1, 2, 3]),
        };
        let bytes = serialize(&req);
        let decoded: Message = deserialize(&bytes);
        assert!(matches!(decoded, Message::KerberosKdcRequest { .. }));
    }

    #[test]
    fn test_rdp_auth_mode_string_forms_round_trip() {
        for mode in RdpAuthMode::ALL {
            assert_eq!(RdpAuthMode::parse(mode.as_str()), Some(mode));
        }
        assert_eq!(RdpAuthMode::Kerberos.as_str(), "kerberos");
        assert_eq!(
            RdpAuthMode::KerberosRemoteGuard.as_str(),
            "kerberos_remote_guard"
        );
        assert_eq!(RdpAuthMode::default(), RdpAuthMode::Ntlm);
    }

    #[test]
    fn test_rdp_auth_mode_unknown_strings_are_rejected() {
        for raw in [
            "",
            "Kerberos",
            "KERBEROS",
            " kerberos",
            "kerberos ",
            "kerberos_delegation",
            "kerberos_remote_guard ",
            "remote_guard",
            "kerberos-remote-guard",
            "ntlmv1",
            "negotiate",
        ] {
            assert_eq!(RdpAuthMode::parse(raw), None, "{raw:?}");
        }
    }

    /// The security-relevant classification of every mode, in one table.
    #[test]
    fn test_rdp_auth_mode_classification() {
        let table = [
            (RdpAuthMode::Ntlm, false, true, false),
            (RdpAuthMode::KerberosRestrictedAdmin, true, false, false),
            (RdpAuthMode::Kerberos, true, true, false),
            (RdpAuthMode::KerberosRemoteGuard, true, false, true),
        ];
        assert_eq!(table.len(), RdpAuthMode::ALL.len());
        for (mode, kerberos, delegates, remote_guard) in table {
            assert_eq!(mode.uses_kerberos(), kerberos, "{mode:?}");
            assert_eq!(mode.delegates_password(), delegates, "{mode:?}");
            assert_eq!(mode.is_remote_guard(), remote_guard, "{mode:?}");
        }
        // Remote Credential Guard is a Kerberos mode that keeps the
        // password in the proxy: both properties at once.
        assert!(
            RdpAuthMode::ALL
                .into_iter()
                .filter(|m| m.is_remote_guard())
                .all(|m| m.uses_kerberos() && !m.delegates_password())
        );
    }

    proptest::proptest! {
        /// `parse` accepts the canonical string of a mode and nothing
        /// else: no trimming, no case folding, no prefix match. A mode
        /// string that is not canonical never selects a Kerberos mode.
        #[test]
        fn proptest_rdp_auth_mode_parse_is_exact(s in "\\PC{0,40}") {
            let expected = RdpAuthMode::ALL.into_iter().find(|m| m.as_str() == s);
            proptest::prop_assert_eq!(RdpAuthMode::parse(&s), expected);
        }

        /// Near-misses of the canonical strings are rejected.
        #[test]
        fn proptest_rdp_auth_mode_near_misses_are_rejected(
            idx in 0usize..RdpAuthMode::ALL.len(),
            suffix in "[ _A-Za-z0-9]{1,8}",
            upper in proptest::bool::ANY,
        ) {
            let canonical = RdpAuthMode::ALL[idx].as_str();
            let padded = format!("{canonical}{suffix}");
            // `kerberos` + `_restricted_admin` or `_remote_guard` is itself
            // canonical.
            if RdpAuthMode::ALL.iter().all(|m| m.as_str() != padded) {
                proptest::prop_assert_eq!(RdpAuthMode::parse(&padded), None);
            }
            if upper {
                proptest::prop_assert_eq!(
                    RdpAuthMode::parse(&canonical.to_uppercase()),
                    None
                );
            }
        }
    }

    /// Wire pin: existing modes keep their bincode index; each new mode
    /// is appended. A peer from the previous release still decodes the
    /// modes it knows.
    #[test]
    fn test_rdp_auth_mode_wire_indexes_are_frozen() {
        assert_eq!(serialize(&RdpAuthMode::Ntlm), vec![0]);
        assert_eq!(serialize(&RdpAuthMode::KerberosRestrictedAdmin), vec![1]);
        assert_eq!(serialize(&RdpAuthMode::Kerberos), vec![2]);
        assert_eq!(serialize(&RdpAuthMode::KerberosRemoteGuard), vec![3]);
        assert_eq!(
            RdpAuthMode::ALL.last(),
            Some(&RdpAuthMode::KerberosRemoteGuard),
            "appended, never inserted"
        );
        for (index, mode) in RdpAuthMode::ALL.into_iter().enumerate() {
            assert_eq!(serialize(&mode), vec![index as u8], "{mode:?} moved");
        }
        for mode in RdpAuthMode::ALL {
            let decoded: RdpAuthMode = deserialize(&serialize(&mode));
            assert_eq!(decoded, mode);
        }
    }

    #[test]
    fn test_ntlm_policy_string_forms() {
        assert_eq!(NtlmPolicy::default(), NtlmPolicy::Allow);
        for policy in NtlmPolicy::ALL {
            assert_eq!(NtlmPolicy::parse(policy.as_str()), Some(policy));
        }
        for bad in [
            "", "Allow", "DENY", " deny", "deny ", "denied", "true", "off", "0",
        ] {
            assert_eq!(NtlmPolicy::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn test_ntlm_policy_permits_table() {
        for mode in RdpAuthMode::ALL {
            assert!(NtlmPolicy::Allow.permits(mode), "{mode:?}");
            assert_eq!(
                NtlmPolicy::Deny.permits(mode),
                mode.uses_kerberos(),
                "{mode:?}"
            );
        }
        assert!(!NtlmPolicy::Deny.permits(RdpAuthMode::Ntlm));
        assert!(NtlmPolicy::Deny.permits(RdpAuthMode::Kerberos));
        assert!(NtlmPolicy::Deny.permits(RdpAuthMode::KerberosRestrictedAdmin));
        assert!(NtlmPolicy::Deny.permits(RdpAuthMode::KerberosRemoteGuard));
    }

    #[test]
    fn test_remote_guard_outbound_identity_string_forms() {
        assert_eq!(
            RemoteGuardOutboundIdentity::default(),
            RemoteGuardOutboundIdentity::Deny,
            "an installation that sets nothing grants nothing"
        );
        for policy in RemoteGuardOutboundIdentity::ALL {
            assert_eq!(
                RemoteGuardOutboundIdentity::parse(policy.as_str()),
                Some(policy)
            );
        }
        assert_eq!(RemoteGuardOutboundIdentity::Deny.as_str(), "deny");
        assert_eq!(RemoteGuardOutboundIdentity::Allow.as_str(), "allow");
        assert!(!RemoteGuardOutboundIdentity::Deny.grants_outbound_identity());
        assert!(RemoteGuardOutboundIdentity::Allow.grants_outbound_identity());
        // Exactly one value grants.
        assert_eq!(
            RemoteGuardOutboundIdentity::ALL
                .into_iter()
                .filter(RemoteGuardOutboundIdentity::grants_outbound_identity)
                .count(),
            1
        );
        // The two policies do not share an environment variable.
        assert_ne!(RemoteGuardOutboundIdentity::ENV, NtlmPolicy::ENV);
    }

    /// A mistyped policy is an error: it is read neither as `allow` nor
    /// as the `deny` default.
    #[test]
    fn attack_mistyped_remote_guard_outbound_identity_read_as_allow_is_rejected() {
        assert!(
            RemoteGuardOutboundIdentity::from_env_value(None).is_err(),
            "an absent variable is an error, not a default"
        );
        assert_eq!(
            RemoteGuardOutboundIdentity::from_env_value(Some("allow")),
            Ok(RemoteGuardOutboundIdentity::Allow)
        );
        assert_eq!(
            RemoteGuardOutboundIdentity::from_env_value(Some("deny")),
            Ok(RemoteGuardOutboundIdentity::Deny)
        );
        for bad in [
            "", "Allow", "ALLOW", "allow ", " allow", "allow\n", "allowed", "yes", "true", "1",
            "Deny", "denny", "on",
        ] {
            assert!(
                RemoteGuardOutboundIdentity::from_env_value(Some(bad)).is_err(),
                "{bad:?}"
            );
            assert_eq!(RemoteGuardOutboundIdentity::parse(bad), None, "{bad:?}");
        }
        // Same closed set through serde (the TOML path).
        #[derive(serde::Deserialize)]
        struct Probe {
            #[allow(dead_code)]
            p: RemoteGuardOutboundIdentity,
        }
        assert!(serde_json::from_str::<Probe>(r#"{"p":"deny"}"#).is_ok());
        assert!(serde_json::from_str::<Probe>(r#"{"p":"allow"}"#).is_ok());
        for bad in [
            r#"{"p":"Allow"}"#,
            r#"{"p":"allowed"}"#,
            r#"{"p":""}"#,
            r#"{"p":true}"#,
            r#"{"p":1}"#,
            r#"{"p":["allow"]}"#,
        ] {
            assert!(serde_json::from_str::<Probe>(bad).is_err(), "{bad}");
        }
    }

    /// `"services"` is a planned value. Until it is implemented it is a
    /// configuration error that says so, never a value that grants.
    #[test]
    fn attack_services_value_is_rejected_until_implemented() {
        assert_eq!(RemoteGuardOutboundIdentity::parse("services"), None);
        let env = RemoteGuardOutboundIdentity::from_env_value(Some("services"))
            .expect_err("services is refused");
        assert!(env.contains("planned and not implemented"), "{env}");
        #[derive(Debug, serde::Deserialize)]
        struct Probe {
            #[allow(dead_code)]
            p: RemoteGuardOutboundIdentity,
        }
        let toml = serde_json::from_str::<Probe>(r#"{"p":"services"}"#)
            .expect_err("services is refused")
            .to_string();
        assert!(toml.contains("remote_guard_outbound_identity"), "{toml}");
        assert!(toml.contains("planned and not implemented"), "{toml}");
    }

    /// The policy serializes to its canonical string, so a value written
    /// by one service is read back by another.
    #[test]
    fn test_remote_guard_outbound_identity_serde_round_trip() {
        for policy in RemoteGuardOutboundIdentity::ALL {
            let json = serde_json::to_string(&policy).unwrap();
            assert_eq!(json, format!("\"{}\"", policy.as_str()));
            let back: RemoteGuardOutboundIdentity = serde_json::from_str(&json).unwrap();
            assert_eq!(back, policy);
        }
    }

    /// A mistyped policy is an error, never a silent `allow`.
    #[test]
    fn attack_mistyped_ntlm_policy_read_as_allow_is_rejected() {
        assert!(
            NtlmPolicy::from_env_value(None).is_err(),
            "an absent variable is not `allow`"
        );
        assert_eq!(
            NtlmPolicy::from_env_value(Some("allow")),
            Ok(NtlmPolicy::Allow)
        );
        assert_eq!(
            NtlmPolicy::from_env_value(Some("deny")),
            Ok(NtlmPolicy::Deny)
        );
        for bad in ["", "Deny", "DENY", "denny", "deny\n", "no", "false"] {
            assert!(NtlmPolicy::from_env_value(Some(bad)).is_err(), "{bad:?}");
        }
        // Same closed set through serde (the TOML path).
        #[derive(serde::Deserialize)]
        struct Probe {
            #[allow(dead_code)]
            p: NtlmPolicy,
        }
        assert!(serde_json::from_str::<Probe>(r#"{"p":"deny"}"#).is_ok());
        for bad in [
            r#"{"p":"Deny"}"#,
            r#"{"p":"denny"}"#,
            r#"{"p":""}"#,
            r#"{"p":true}"#,
        ] {
            assert!(serde_json::from_str::<Probe>(bad).is_err(), "{bad}");
        }
    }

    proptest::proptest! {
        /// `parse`, the env reader and serde accept the two canonical
        /// strings and nothing else.
        #[test]
        fn proptest_remote_guard_outbound_identity_parse_is_exact(s in "\\PC{0,12}") {
            let expected = RemoteGuardOutboundIdentity::ALL
                .into_iter()
                .find(|p| p.as_str() == s);
            proptest::prop_assert_eq!(RemoteGuardOutboundIdentity::parse(&s), expected);
            proptest::prop_assert_eq!(
                RemoteGuardOutboundIdentity::from_env_value(Some(&s)).ok(),
                expected
            );
            let json = serde_json::to_string(&s).unwrap();
            proptest::prop_assert_eq!(
                serde_json::from_str::<RemoteGuardOutboundIdentity>(&json).ok(),
                expected
            );
        }

        /// A value that is not exactly `allow` never grants an outbound
        /// identity, whatever it looks like.
        #[test]
        fn proptest_only_the_exact_allow_string_grants(s in "(?i)[ a-z_]{0,10}") {
            let granted = RemoteGuardOutboundIdentity::parse(&s)
                .is_some_and(|p| p.grants_outbound_identity());
            proptest::prop_assert_eq!(granted, s == "allow");
        }

        /// `parse` and the env reader accept the two canonical strings
        /// and nothing else.
        #[test]
        fn proptest_ntlm_policy_parse_is_exact(s in "\\PC{0,12}") {
            let expected = NtlmPolicy::ALL.into_iter().find(|p| p.as_str() == s);
            proptest::prop_assert_eq!(NtlmPolicy::parse(&s), expected);
            proptest::prop_assert_eq!(NtlmPolicy::from_env_value(Some(&s)).ok(), expected);
        }
    }

    #[test]
    fn test_rdp_auth_failure_wire_indexes_are_frozen() {
        for (index, reason) in RdpAuthFailure::ALL.into_iter().enumerate() {
            assert_eq!(serialize(&reason), vec![index as u8], "{reason:?} moved");
            let decoded: RdpAuthFailure = deserialize(&serialize(&reason));
            assert_eq!(decoded, reason);
        }
        // The first ten are the plan's original set, in its order.
        assert_eq!(serialize(&RdpAuthFailure::KdcUnreachable), vec![0]);
        assert_eq!(serialize(&RdpAuthFailure::Other), vec![9]);
        assert_eq!(serialize(&RdpAuthFailure::CredentialsRejected), vec![16]);
        assert_eq!(serialize(&RdpAuthFailure::NegotiationRefused), vec![17]);
        assert_eq!(serialize(&RdpAuthFailure::TargetTokenRejected), vec![18]);
        assert_eq!(serialize(&RdpAuthFailure::RemoteGuardRefused), vec![19]);
        // Appended, never inserted: the last reason is the newest.
        assert_eq!(
            RdpAuthFailure::ALL.last(),
            Some(&RdpAuthFailure::RemoteGuardRefused)
        );
    }

    #[test]
    fn test_rdp_auth_failure_names_are_unique_and_json_safe() {
        let mut seen = std::collections::HashSet::new();
        for reason in RdpAuthFailure::ALL {
            let name = reason.as_str();
            assert!(seen.insert(name), "duplicate name {name}");
            assert!(
                !name.is_empty() && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{name} must be [a-z_]+"
            );
        }
    }

    #[test]
    fn test_rdp_session_open_failed_roundtrip() {
        let msg = Message::RdpSessionOpenFailed {
            request_id: 41,
            session_id: "sess".to_string(),
            reason: RdpAuthFailure::ClockSkew,
            rdp_auth_mode: RdpAuthMode::Kerberos,
        };
        assert_eq!(msg.request_id(), Some(41));
        match deserialize::<Message>(&serialize(&msg)) {
            Message::RdpSessionOpenFailed {
                request_id,
                session_id,
                reason,
                rdp_auth_mode,
            } => {
                assert_eq!(request_id, 41);
                assert_eq!(session_id, "sess");
                assert_eq!(reason, RdpAuthFailure::ClockSkew);
                assert_eq!(rdp_auth_mode, RdpAuthMode::Kerberos);
            }
            _ => panic!("Wrong variant"),
        }
    }

    /// The failure message has no free-text field: a reason and a mode,
    /// nothing a KDC or a target could have written.
    #[test]
    fn test_rdp_session_open_failed_carries_no_free_text() {
        let source = include_str!("messages.rs");
        let start = source
            .find("    RdpSessionOpenFailed {\n        request_id: u64,")
            .expect("variant");
        let body = &source[start..start + source[start..].find("\n    },").expect("end")];
        let fields: Vec<&str> = body
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with("///") && l.contains(": "))
            .collect();
        assert_eq!(
            fields,
            [
                "request_id: u64,",
                "session_id: String,",
                "reason: RdpAuthFailure,",
                "rdp_auth_mode: RdpAuthMode,"
            ]
        );
    }

    /// Appended at END: the realm lease keeps its index, so every earlier
    /// variant does too.
    #[test]
    fn test_rdp_open_failure_codes_round_trip_and_are_distinct() {
        let mut seen = std::collections::HashSet::new();
        for failure in RdpOpenFailure::ALL {
            // Exhaustive: a new variant must be listed in ALL.
            match failure {
                RdpOpenFailure::AccessDenied
                | RdpOpenFailure::Draining
                | RdpOpenFailure::NoPinnedCertificate
                | RdpOpenFailure::CredentialsUnavailable
                | RdpOpenFailure::ServerCertificateMismatch
                | RdpOpenFailure::TlsFailed
                | RdpOpenFailure::ConnectionFailed
                | RdpOpenFailure::SessionFailed
                | RdpOpenFailure::Internal => {}
            }
            let code = failure.as_str();
            assert!(seen.insert(code), "{code} used twice");
            assert!(code.chars().all(|c| c.is_ascii_lowercase() || c == '_'));
            assert_eq!(RdpOpenFailure::parse(code), Some(failure));
            assert_eq!(RdpOpenFailure::from_wire(Some(code)), failure);
        }
        assert_eq!(seen.len(), RdpOpenFailure::ALL.len());
    }

    #[test]
    fn attack_rdp_open_failure_free_text_is_not_a_code() {
        for text in [
            "",
            "Access denied",
            "ACCESS_DENIED",
            "access_denied ",
            " access_denied",
            "server_certificate_mismatch - possible MITM",
            "RDP server certificate mismatch - possible MITM",
            "tls_failed\n",
            "internal<script>",
        ] {
            assert_eq!(RdpOpenFailure::parse(text), None, "{text:?}");
            assert_eq!(
                RdpOpenFailure::from_wire(Some(text)),
                RdpOpenFailure::Internal,
                "{text:?}"
            );
        }
        assert_eq!(RdpOpenFailure::from_wire(None), RdpOpenFailure::Internal);
    }

    #[test]
    fn test_rdp_session_open_failed_is_appended_after_the_kdc_lease() {
        let lease = serialize(&Message::KerberosKdcLeaseRequest {
            request_id: 1,
            session_id: String::new(),
            realm: String::new(),
        });
        let failed = serialize(&Message::RdpSessionOpenFailed {
            request_id: 1,
            session_id: String::new(),
            reason: RdpAuthFailure::KdcUnreachable,
            rdp_auth_mode: RdpAuthMode::Ntlm,
        });
        let tag = |bytes: &[u8]| -> u32 {
            match bytes[0] {
                b if b < 251 => u32::from(b),
                251 => u32::from(u16::from_le_bytes([bytes[1], bytes[2]])),
                other => panic!("unexpected varint marker {other}"),
            }
        };
        assert_eq!(tag(&failed), tag(&lease) + 1);
    }

    #[test]
    fn test_rdp_auth_failed_audit_event_keeps_its_index() {
        // Appended last when it was added; later variants follow it and
        // never move it.
        assert_eq!(AuditEventType::ALL[81], AuditEventType::RdpAuthFailed);
        assert_eq!(serialize(&AuditEventType::RdpAuthFailed), vec![81]);
        assert_eq!(AuditEventType::RdpAuthFailed.category(), "session");
    }

    #[test]
    fn test_sftp_audit_events_keep_their_indices() {
        // Appended last when they were added; later variants follow
        // them and never move them.
        assert_eq!(serialize(&AuditEventType::SftpMandateIssued), vec![82]);
        assert_eq!(serialize(&AuditEventType::SftpMandateRevoked), vec![83]);
        assert_eq!(AuditEventType::ALL[83], AuditEventType::SftpMandateRevoked);
        assert_eq!(AuditEventType::SftpMandateIssued.category(), "session");
        assert_eq!(AuditEventType::SftpMandateRevoked.category(), "session");
    }

    #[test]
    fn test_db_audit_events_keep_their_indices() {
        // Appended last when they were added; later variants follow
        // them and never move them.
        assert_eq!(serialize(&AuditEventType::DbMandateIssued), vec![84]);
        assert_eq!(serialize(&AuditEventType::DbMandateRevoked), vec![85]);
        assert_eq!(AuditEventType::ALL[85], AuditEventType::DbMandateRevoked);
        // The MCP contestation event came after the releases that added
        // these, the live monitoring events and those of the asset API, so
        // it follows them all.
        assert_eq!(
            serialize(&AuditEventType::McpContestationClaimChanged),
            vec![93]
        );
        // What left no trace before came last.
        assert_eq!(serialize(&AuditEventType::AuthSessionRevoked), vec![94]);
        assert_eq!(serialize(&AuditEventType::WorkstationDecided), vec![99]);
        assert_eq!(serialize(&AuditEventType::DirectoryHoldReleased), vec![100]);
        assert_eq!(serialize(&AuditEventType::RecordingSealed), vec![101]);
        assert_eq!(serialize(&AuditEventType::RecordingAltered), vec![102]);
        assert_eq!(serialize(&AuditEventType::MandateRefused), vec![103]);
        assert_eq!(AuditEventType::DbMandateIssued.category(), "session");
        assert_eq!(AuditEventType::DbMandateRevoked.category(), "session");
    }

    // ------------------------------------------------------------------
    // SFTP listener: wire order and closed sets
    // ------------------------------------------------------------------

    fn sftp_wire_tag(bytes: &[u8]) -> u32 {
        match bytes[0] {
            b if b < 251 => u32::from(b),
            251 => u32::from(u16::from_le_bytes([bytes[1], bytes[2]])),
            other => panic!("unexpected varint marker {other}"),
        }
    }

    fn sample_resolution() -> SftpMandateResolution {
        SftpMandateResolution {
            mandate_uuid: "m".into(),
            session_id: "s".into(),
            user_uuid: "u".into(),
            asset_uuid: "a".into(),
            asset_host: "srv01.contoso.com".into(),
            asset_port: 22,
            username: "jdoe".into(),
            auth_type: "password".into(),
            password_ciphertext: Some("v1:ciphertext".into()),
            private_key_ciphertext: None,
            passphrase_ciphertext: None,
            expected_host_key: Some("ssh-ed25519 AAAA".into()),
            session_token: vec![1, 2, 3],
            connection_deadline: Some(1_800_000_000),
        }
    }

    #[test]
    fn test_sftp_messages_are_appended_after_rdp_video_aux_frame() {
        let aux = serialize(&Message::RdpVideoAuxFrame {
            session_id: String::new(),
            timestamp_us: 0,
            is_keyframe: false,
            data: Vec::new(),
        });
        let base = sftp_wire_tag(&aux);
        let appended = [
            serialize(&Message::SftpMandateAnnounce {
                mandate_uuid: String::new(),
                ip: String::new(),
                window_ends_at: 0,
            }),
            serialize(&Message::SftpMandateRevoke {
                mandate_uuid: String::new(),
            }),
            serialize(&Message::SftpSessionClose {
                session_id: String::new(),
            }),
            serialize(&Message::SftpSessionOpened {
                session_id: String::new(),
                mandate_uuid: String::new(),
                peer_ip: String::new(),
            }),
            serialize(&Message::SftpSessionClosed {
                session_id: String::new(),
                cause: SftpCloseCause::ClientClosed,
                bytes_read: 0,
                bytes_written: 0,
                requests: 0,
                recording_dir: String::new(),
            }),
            serialize(&Message::SftpRecordingEnd {
                session_id: String::new(),
                blake3_hex: String::new(),
                total_bytes: 0,
                total_events: 0,
                duration_ms: 0,
                partial: false,
                meta_json_relative_path: String::new(),
            }),
        ];
        for (offset, bytes) in appended.iter().enumerate() {
            assert_eq!(
                sftp_wire_tag(bytes),
                base + 1 + u32::try_from(offset).expect("small"),
                "SFTP message #{offset} is not at its appended index"
            );
        }
    }

    #[test]
    fn test_sftp_access_ipc_variant_indices_appended() {
        let prune = AccessRequest::PruneMcpRuleTools {
            asset_group_ids: None,
        };
        let base = bincode_variant_index(&serialize(&prune));
        let requests = [
            AccessRequest::IssueSftpMandate {
                user_uuid: "u".into(),
                asset_uuid: "a".into(),
                secret_hash: [0; 32],
                secret_prefix: "vbs_0000".into(),
                client_ip: "192.0.2.10".into(),
                issued_from: SftpIssuedFrom::Terminal,
                parent_session_id: None,
            },
            AccessRequest::ResolveSftpMandate {
                secret_hash: [0; 32],
                peer_ip: "192.0.2.10".into(),
            },
            AccessRequest::RevokeSftpMandate {
                mandate_uuid: "m".into(),
                revoked_by_uuid: "u".into(),
                reason: "user".into(),
            },
            AccessRequest::ListSftpMandateAddresses,
        ];
        for (offset, request) in requests.iter().enumerate() {
            assert_eq!(
                bincode_variant_index(&serialize(request)),
                base + 1 + u8::try_from(offset).expect("small")
            );
        }
        // The Mission Seal settle verb follows the SQL verbs of 0.9.65,
        // the last of them being the probe.
        let probe = AccessRequest::IssueDbProbe {
            user_uuid: "u".into(),
            asset_uuid: "a".into(),
        };
        let settle = AccessRequest::SettleMcpMandateStep {
            session_id: "s".into(),
            call_digest: "d".into(),
            outcome: "not_sent".into(),
            result_json: String::new(),
            mandate_id: "m".into(),
            run_id: "r".into(),
        };
        assert_eq!(
            bincode_variant_index(&serialize(&settle)),
            bincode_variant_index(&serialize(&probe)) + 1
        );

        let pruned = AccessResponse::McpRuleToolsPruned { rules_changed: 0 };
        let base = bincode_variant_index(&serialize(&pruned));
        let responses = [
            AccessResponse::SftpMandateIssued {
                mandate_uuid: "m".into(),
                window_ends_at: 0,
            },
            AccessResponse::SftpMandateDenied {
                reason: SftpMandateDenial::NotAllowed,
            },
            AccessResponse::SftpMandateResolved(Box::new(sample_resolution())),
            AccessResponse::SftpMandateRefused,
            AccessResponse::SftpMandateRevoked { revoked: true },
            AccessResponse::SftpMandateAddresses { entries: vec![] },
        ];
        for (offset, response) in responses.iter().enumerate() {
            assert_eq!(
                bincode_variant_index(&serialize(response)),
                base + 1 + u8::try_from(offset).expect("small")
            );
        }
    }

    #[test]
    fn test_sftp_closed_sets_round_trip_and_reject_unknown() {
        for v in SftpIssuedFrom::ALL {
            assert_eq!(SftpIssuedFrom::parse(v.as_str()), Some(v));
        }
        for v in SftpMandateDenial::ALL {
            assert_eq!(SftpMandateDenial::parse(v.as_str()), Some(v));
        }
        for v in SftpCloseCause::ALL {
            assert_eq!(SftpCloseCause::parse(v.as_str()), Some(v));
            assert_eq!(SftpCloseCause::from_wire(Some(v.as_str())), v);
        }
        for unknown in ["", "Terminal", "TERMINAL", " terminal", "other"] {
            assert_eq!(SftpIssuedFrom::parse(unknown), None);
            assert_eq!(SftpMandateDenial::parse(unknown), None);
            assert_eq!(SftpCloseCause::parse(unknown), None);
        }
        assert_eq!(SftpCloseCause::from_wire(None), SftpCloseCause::Internal);
        assert_eq!(
            SftpCloseCause::from_wire(Some("made up")),
            SftpCloseCause::Internal
        );
    }

    /// The refusal the proxy receives has no field: it cannot tell an
    /// unknown secret from an expired, revoked or misplaced mandate.
    #[test]
    fn attack_sftp_refusal_carries_no_reason() {
        let bytes = serialize(&AccessResponse::SftpMandateRefused);
        let tag_only = bincode_variant_index(&bytes);
        let again = serialize(&AccessResponse::SftpMandateRefused);
        assert_eq!(bytes, again);
        // A unit variant is its tag and nothing else.
        assert!(bytes.len() <= 3, "refusal has a payload: {bytes:?}");
        let _ = tag_only;
    }

    /// The address list handed to the proxy at boot carries no hash and
    /// no secret: only what is needed to answer or reset a connection.
    #[test]
    fn attack_sftp_address_list_carries_no_hash() {
        let src = include_str!("messages.rs");
        let def = src
            .split("pub struct SftpMandateAddress {")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("SftpMandateAddress definition");
        for forbidden in ["hash", "secret", "token", "ciphertext"] {
            assert!(
                !def.to_lowercase().contains(forbidden),
                "SftpMandateAddress must not carry `{forbidden}`"
            );
        }
        let fields: Vec<&str> = def
            .lines()
            .filter_map(|l| l.trim().strip_prefix("pub "))
            .collect();
        assert_eq!(
            fields,
            vec![
                "mandate_uuid: String,",
                "ip: String,",
                "window_ends_at: i64,"
            ]
        );
    }

    /// `Debug` of a resolution prints neither the ciphertexts nor the token.
    #[test]
    fn test_sftp_resolution_debug_is_redacted() {
        let printed = format!("{:?}", sample_resolution());
        assert!(!printed.contains("v1:ciphertext"));
        assert!(!printed.contains("[1, 2, 3]"));
        assert!(printed.contains("[REDACTED]"));
        assert!(printed.contains("srv01.contoso.com"));
    }

    #[test]
    fn test_sftp_resolution_round_trips() {
        let resp = AccessResponse::SftpMandateResolved(Box::new(sample_resolution()));
        let decoded: AccessResponse = deserialize(&serialize(&resp));
        match decoded {
            AccessResponse::SftpMandateResolved(r) => {
                assert_eq!(r.asset_port, 22);
                assert_eq!(r.session_token, vec![1, 2, 3]);
                assert_eq!(r.connection_deadline, Some(1_800_000_000));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn test_kerberos_kdc_lease_request_roundtrip() {
        let req = Message::KerberosKdcLeaseRequest {
            request_id: 9,
            session_id: "s".to_string(),
            realm: "CORP.EXAMPLE.COM".to_string(),
        };
        let decoded: Message = deserialize(&serialize(&req));
        match decoded {
            Message::KerberosKdcLeaseRequest {
                request_id,
                session_id,
                realm,
            } => {
                assert_eq!(request_id, 9);
                assert_eq!(session_id, "s");
                assert_eq!(realm, "CORP.EXAMPLE.COM");
            }
            other => panic!("unexpected variant: {other:?}"),
        }
        assert_eq!(req.request_id(), Some(9));
    }

    /// The realm-carrying lease is appended AFTER every pre-existing
    /// variant: the legacy lease keeps its wire discriminant, so a
    /// not-yet-upgraded peer still decodes it.
    #[test]
    fn test_kerberos_kdc_lease_request_does_not_shift_the_legacy_lease() {
        let legacy = serialize(&Message::KerberosKdcRequest {
            request_id: 1,
            session_id: String::new(),
            data: SensitiveBytes::default(),
        });
        let lease = serialize(&Message::KerberosKdcLeaseRequest {
            request_id: 1,
            session_id: String::new(),
            realm: String::new(),
        });
        let drift = serialize(&Message::McpToolDefinitionDrift {
            session_id: String::new(),
            asset_id: String::new(),
            tool: String::new(),
            approved_fp: String::new(),
            live_fp: String::new(),
            live_definition_json: String::new(),
        });
        // bincode `standard()` writes the variant index as a varint: one
        // byte below 251, else the marker 251 followed by a u16 (LE).
        let tag = |bytes: &[u8]| -> u32 {
            match bytes[0] {
                b if b < 251 => u32::from(b),
                251 => u32::from(u16::from_le_bytes([bytes[1], bytes[2]])),
                other => panic!("unexpected varint marker {other}"),
            }
        };
        assert!(
            tag(&legacy) < tag(&drift),
            "legacy lease precedes the MCP tail"
        );
        assert_eq!(
            tag(&lease),
            tag(&drift) + 1,
            "the realm lease must be the variant right after the previous last one"
        );
    }

    #[test]
    fn test_tcp_connect_messages_serialization_roundtrip() {
        let messages: Vec<Message> = vec![
            Message::TcpConnectRequest {
                request_id: 1,
                session_id: "s1".to_string(),
                host: "192.168.1.100".to_string(),
                port: 22,
                target_service: Service::ProxySsh,
                session_token: Vec::new(),
            },
            Message::TcpConnectRequest {
                request_id: 2,
                session_id: "s2".to_string(),
                host: "rdp-server.internal".to_string(),
                port: 3389,
                target_service: Service::ProxyRdp,
                session_token: Vec::new(),
            },
            Message::TcpConnectResponse {
                request_id: 1,
                session_id: "s1".to_string(),
                success: true,
                error: None,
            },
            Message::TcpConnectResponse {
                request_id: 2,
                session_id: "s2".to_string(),
                success: false,
                error: Some("Connection refused".to_string()),
            },
        ];

        for msg in messages {
            let serialized = serialize(&msg);
            let deserialized: Message = deserialize(&serialized);
            // Verify request_id extraction works
            assert!(deserialized.request_id().is_some());
        }
    }

    // ==================== SSH Host Key Message Tests ====================

    #[test]
    fn test_message_ssh_fetch_host_key() {
        let msg = Message::SshFetchHostKey {
            request_id: 700,
            asset_host: "10.0.0.1".to_string(),
            asset_port: 22,
        };
        assert_eq!(msg.request_id(), Some(700));

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::SshFetchHostKey {
            request_id,
            asset_host,
            asset_port,
        } = deserialized
        {
            assert_eq!(request_id, 700);
            assert_eq!(asset_host, "10.0.0.1");
            assert_eq!(asset_port, 22);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_ssh_host_key_result_success() {
        let msg = Message::SshHostKeyResult {
            request_id: 700,
            success: true,
            host_key: Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA".to_string()),
            key_fingerprint: Some("SHA256:abcdef123456".to_string()),
            error: None,
        };
        assert_eq!(msg.request_id(), Some(700));

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::SshHostKeyResult {
            success,
            host_key,
            key_fingerprint,
            error,
            ..
        } = deserialized
        {
            assert!(success);
            assert!(host_key.unwrap().contains("ssh-ed25519"));
            assert!(key_fingerprint.unwrap().contains("SHA256"));
            assert!(error.is_none());
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_ssh_host_key_result_failure() {
        let msg = Message::SshHostKeyResult {
            request_id: 701,
            success: false,
            host_key: None,
            key_fingerprint: None,
            error: Some("Connection refused".to_string()),
        };
        assert_eq!(msg.request_id(), Some(701));

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::SshHostKeyResult { success, error, .. } = deserialized {
            assert!(!success);
            assert_eq!(error, Some("Connection refused".to_string()));
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_ssh_session_open_with_host_key() {
        let msg = Message::SshSessionOpen {
            request_id: 800,
            session_id: "s1".to_string(),
            user_id: "u1".to_string(),
            asset_id: "a1".to_string(),
            asset_host: "host".to_string(),
            asset_port: 22,
            username: "user".to_string(),
            terminal_cols: 80,
            terminal_rows: 24,
            auth_type: "password".to_string(),
            password_ciphertext: Some("v1:pass".to_string()),
            private_key_ciphertext: None,
            passphrase_ciphertext: None,
            expected_host_key: Some("ssh-ed25519 AAAA...test".to_string()),
            session_token: Vec::new(),
        };

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::SshSessionOpen {
            expected_host_key, ..
        } = deserialized
        {
            assert_eq!(
                expected_host_key,
                Some("ssh-ed25519 AAAA...test".to_string())
            );
        } else {
            panic!("Wrong variant");
        }
    }

    // ==================== Vault Crypto Message Tests ====================

    #[test]
    fn test_message_vault_encrypt() {
        let msg = Message::VaultEncrypt {
            request_id: 900,
            domain: "credentials".to_string(),
            plaintext: SensitiveString::new("my-secret-password".to_string()),
        };
        assert_eq!(msg.request_id(), Some(900));

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::VaultEncrypt {
            request_id,
            domain,
            plaintext,
        } = deserialized
        {
            assert_eq!(request_id, 900);
            assert_eq!(domain, "credentials");
            assert_eq!(plaintext.as_str(), "my-secret-password");
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_vault_encrypt_response_success() {
        let msg = Message::VaultEncryptResponse {
            request_id: 900,
            ciphertext: Some("v1:SGVsbG8gV29ybGQ=".to_string()),
            error: None,
        };
        assert_eq!(msg.request_id(), Some(900));
    }

    #[test]
    fn test_message_vault_encrypt_response_error() {
        let msg = Message::VaultEncryptResponse {
            request_id: 901,
            ciphertext: None,
            error: Some("Unknown domain".to_string()),
        };
        assert_eq!(msg.request_id(), Some(901));
    }

    #[test]
    fn test_message_vault_decrypt() {
        let msg = Message::VaultDecrypt {
            request_id: 910,
            domain: "mfa".to_string(),
            ciphertext: "v1:SGVsbG8gV29ybGQ=".to_string(),
        };
        assert_eq!(msg.request_id(), Some(910));
    }

    #[test]
    fn test_message_vault_decrypt_response_success() {
        let msg = Message::VaultDecryptResponse {
            request_id: 910,
            plaintext: Some(SensitiveString::new("decrypted-value".to_string())),
            error: None,
        };
        assert_eq!(msg.request_id(), Some(910));

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::VaultDecryptResponse {
            plaintext, error, ..
        } = deserialized
        {
            assert_eq!(
                plaintext.as_ref().map(|s| s.as_str()),
                Some("decrypted-value")
            );
            assert!(error.is_none());
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_vault_decrypt_response_debug_redacted() {
        let msg = Message::VaultDecryptResponse {
            request_id: 911,
            plaintext: Some(SensitiveString::new("super-secret".to_string())),
            error: None,
        };
        let debug = format!("{:?}", msg);
        assert!(
            !debug.contains("super-secret"),
            "VaultDecryptResponse Debug must NOT contain plaintext"
        );
        assert!(debug.contains("REDACTED"));
    }

    #[test]
    fn test_message_vault_mfa_generate() {
        let msg = Message::VaultMfaGenerate {
            request_id: 920,
            username: "alice".to_string(),
            issuer: "VAUBAN".to_string(),
        };
        assert_eq!(msg.request_id(), Some(920));

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::VaultMfaGenerate {
            username, issuer, ..
        } = deserialized
        {
            assert_eq!(username, "alice");
            assert_eq!(issuer, "VAUBAN");
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_vault_mfa_generate_response() {
        let msg = Message::VaultMfaGenerateResponse {
            request_id: 920,
            encrypted_secret: Some("v1:encrypted".to_string()),
            plaintext_secret: Some(SensitiveString::new("JBSWY3DPEHPK3PXP".to_string())),
            error: None,
        };
        assert_eq!(msg.request_id(), Some(920));
    }

    #[test]
    fn test_message_vault_mfa_verify() {
        let msg = Message::VaultMfaVerify {
            request_id: 930,
            encrypted_secret: "v1:encrypted-totp".to_string(),
            code: "123456".to_string(),
        };
        assert_eq!(msg.request_id(), Some(930));
    }

    #[test]
    fn test_message_vault_mfa_verify_response() {
        let msg = Message::VaultMfaVerifyResponse {
            request_id: 930,
            valid: true,
            expired: false,
            error: None,
        };
        assert_eq!(msg.request_id(), Some(930));

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::VaultMfaVerifyResponse { valid, error, .. } = deserialized {
            assert!(valid);
            assert!(error.is_none());
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_vault_mfa_get_secret() {
        let msg = Message::VaultMfaGetSecret {
            request_id: 940,
            encrypted_secret: "v1:encrypted-totp".to_string(),
        };
        assert_eq!(msg.request_id(), Some(940));
    }

    #[test]
    fn test_message_vault_mfa_get_secret_response() {
        let msg = Message::VaultMfaGetSecretResponse {
            request_id: 940,
            plaintext_secret: Some(SensitiveString::new("JBSWY3DPEHPK3PXP".to_string())),
            error: None,
        };
        assert_eq!(msg.request_id(), Some(940));
    }

    #[test]
    fn test_vault_crypto_messages_serialization_roundtrip() {
        let messages: Vec<Message> = vec![
            Message::VaultEncrypt {
                request_id: 1,
                domain: "credentials".to_string(),
                plaintext: SensitiveString::new("secret".to_string()),
            },
            Message::VaultEncryptResponse {
                request_id: 1,
                ciphertext: Some("v1:abc".to_string()),
                error: None,
            },
            Message::VaultDecrypt {
                request_id: 2,
                domain: "mfa".to_string(),
                ciphertext: "v1:abc".to_string(),
            },
            Message::VaultDecryptResponse {
                request_id: 2,
                plaintext: Some(SensitiveString::new("secret".to_string())),
                error: None,
            },
            Message::VaultMfaGenerate {
                request_id: 3,
                username: "user".to_string(),
                issuer: "VAUBAN".to_string(),
            },
            Message::VaultMfaGenerateResponse {
                request_id: 3,
                encrypted_secret: Some("v1:enc".to_string()),
                plaintext_secret: Some(SensitiveString::new("JBSWY3DPEHPK3PXP".to_string())),
                error: None,
            },
            Message::VaultMfaVerify {
                request_id: 4,
                encrypted_secret: "v1:enc".to_string(),
                code: "123456".to_string(),
            },
            Message::VaultMfaVerifyResponse {
                request_id: 4,
                valid: true,
                expired: false,
                error: None,
            },
            Message::VaultMfaGetSecret {
                request_id: 5,
                encrypted_secret: "v1:enc".to_string(),
            },
            Message::VaultMfaGetSecretResponse {
                request_id: 5,
                plaintext_secret: Some(SensitiveString::new("JBSWY3DPEHPK3PXP".to_string())),
                error: None,
            },
        ];

        for msg in messages {
            let serialized = serialize(&msg);
            let deserialized: Message = deserialize(&serialized);
            assert!(deserialized.request_id().is_some());
        }
    }

    #[test]
    fn test_message_vault_encrypt_debug_redacts_plaintext() {
        let msg = Message::VaultEncrypt {
            request_id: 950,
            domain: "credentials".to_string(),
            plaintext: SensitiveString::new("top-secret-password".to_string()),
        };
        let debug = format!("{:?}", msg);
        assert!(
            !debug.contains("top-secret-password"),
            "VaultEncrypt Debug must NOT contain plaintext"
        );
        assert!(debug.contains("REDACTED"));
    }

    #[test]
    fn test_message_ssh_session_open_without_host_key() {
        let msg = Message::SshSessionOpen {
            request_id: 801,
            session_id: "s1".to_string(),
            user_id: "u1".to_string(),
            asset_id: "a1".to_string(),
            asset_host: "host".to_string(),
            asset_port: 22,
            username: "user".to_string(),
            terminal_cols: 80,
            terminal_rows: 24,
            auth_type: "password".to_string(),
            password_ciphertext: Some("v1:pass".to_string()),
            private_key_ciphertext: None,
            passphrase_ciphertext: None,
            expected_host_key: None,
            session_token: Vec::new(),
        };

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::SshSessionOpen {
            expected_host_key, ..
        } = deserialized
        {
            assert!(expected_host_key.is_none());
        } else {
            panic!("Wrong variant");
        }
    }

    // ==================== RDP Messages Tests ====================

    #[test]
    fn test_message_rdp_session_open() {
        let msg = Message::RdpSessionOpen {
            request_id: 700,
            session_id: "rdp-sess-123".to_string(),
            user_id: "user-uuid-456".to_string(),
            asset_id: "asset-uuid-789".to_string(),
            asset_host: "10.0.0.50".to_string(),
            asset_port: 3389,
            username: "administrator".to_string(),
            password: Some(SensitiveString::new("rdp-secret".to_string())),
            domain: Some("WORKGROUP".to_string()),
            desktop_width: 1920,
            desktop_height: 1080,
            expected_cert_fingerprint: Some("SHA256:dGVzdA==".to_string()),
            session_token: Vec::new(),
            rdp_auth_mode: RdpAuthMode::Ntlm,
        };
        assert_eq!(msg.request_id(), Some(700));

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::RdpSessionOpen {
            request_id,
            session_id,
            user_id,
            asset_host,
            asset_port,
            username,
            password,
            domain,
            desktop_width,
            desktop_height,
            ..
        } = deserialized
        {
            assert_eq!(request_id, 700);
            assert_eq!(session_id, "rdp-sess-123");
            assert_eq!(user_id, "user-uuid-456");
            assert_eq!(asset_host, "10.0.0.50");
            assert_eq!(asset_port, 3389);
            assert_eq!(username, "administrator");
            assert_eq!(password.as_ref().map(|s| s.as_str()), Some("rdp-secret"));
            assert_eq!(domain.as_deref(), Some("WORKGROUP"));
            assert_eq!(desktop_width, 1920);
            assert_eq!(desktop_height, 1080);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_rdp_session_open_no_domain() {
        let msg = Message::RdpSessionOpen {
            request_id: 701,
            session_id: "rdp-no-dom".to_string(),
            user_id: "u1".to_string(),
            asset_id: "a1".to_string(),
            asset_host: "host".to_string(),
            asset_port: 3389,
            username: "user".to_string(),
            password: None,
            domain: None,
            desktop_width: 1280,
            desktop_height: 720,
            expected_cert_fingerprint: None,
            session_token: Vec::new(),
            rdp_auth_mode: RdpAuthMode::Ntlm,
        };

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::RdpSessionOpen {
            password, domain, ..
        } = deserialized
        {
            assert!(password.is_none());
            assert!(domain.is_none());
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_rdp_session_opened_success() {
        let msg = Message::RdpSessionOpened {
            request_id: 700,
            session_id: "rdp-sess-123".to_string(),
            success: true,
            desktop_width: 1920,
            desktop_height: 1080,
            error: None,
        };
        assert_eq!(msg.request_id(), Some(700));

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::RdpSessionOpened {
            success,
            desktop_width,
            desktop_height,
            error,
            ..
        } = deserialized
        {
            assert!(success);
            assert_eq!(desktop_width, 1920);
            assert_eq!(desktop_height, 1080);
            assert!(error.is_none());
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_rdp_session_opened_failure() {
        let msg = Message::RdpSessionOpened {
            request_id: 700,
            session_id: "rdp-sess-123".to_string(),
            success: false,
            desktop_width: 0,
            desktop_height: 0,
            error: Some("Authentication failed".to_string()),
        };

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::RdpSessionOpened { success, error, .. } = deserialized {
            assert!(!success);
            assert_eq!(error.as_deref(), Some("Authentication failed"));
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_rdp_display_update() {
        let png_data = vec![0x89, 0x50, 0x4E, 0x47]; // PNG magic bytes
        let msg = Message::RdpDisplayUpdate {
            session_id: "rdp-sess-123".to_string(),
            x: 100,
            y: 200,
            width: 640,
            height: 480,
            png_data: png_data.clone(),
        };

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::RdpDisplayUpdate {
            session_id,
            x,
            y,
            width,
            height,
            png_data: data,
        } = deserialized
        {
            assert_eq!(session_id, "rdp-sess-123");
            assert_eq!(x, 100);
            assert_eq!(y, 200);
            assert_eq!(width, 640);
            assert_eq!(height, 480);
            assert_eq!(data, png_data);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_rdp_video_frame() {
        let h264_data = vec![0x00, 0x00, 0x00, 0x01, 0x67, 0x42]; // NAL start code + SPS
        let msg = Message::RdpVideoFrame {
            session_id: "rdp-vid-123".to_string(),
            timestamp_us: 16666,
            is_keyframe: true,
            width: 1920,
            height: 1080,
            data: h264_data.clone(),
        };

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::RdpVideoFrame {
            session_id,
            timestamp_us,
            is_keyframe,
            width,
            height,
            data,
        } = deserialized
        {
            assert_eq!(session_id, "rdp-vid-123");
            assert_eq!(timestamp_us, 16666);
            assert!(is_keyframe);
            assert_eq!(width, 1920);
            assert_eq!(height, 1080);
            assert_eq!(data, h264_data);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_rdp_video_frame_delta() {
        let msg = Message::RdpVideoFrame {
            session_id: "s1".to_string(),
            timestamp_us: 33333,
            is_keyframe: false,
            width: 1280,
            height: 720,
            data: vec![0x00, 0x00, 0x01, 0x41],
        };

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::RdpVideoFrame {
            is_keyframe,
            timestamp_us,
            ..
        } = deserialized
        {
            assert!(!is_keyframe);
            assert_eq!(timestamp_us, 33333);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_rdp_input_mouse_move() {
        let msg = Message::RdpInput {
            session_id: "rdp-sess".to_string(),
            input: RdpInputEvent::MouseMove { x: 500, y: 300 },
        };

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::RdpInput { session_id, input } = deserialized {
            assert_eq!(session_id, "rdp-sess");
            if let RdpInputEvent::MouseMove { x, y } = input {
                assert_eq!(x, 500);
                assert_eq!(y, 300);
            } else {
                panic!("Wrong input variant");
            }
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_rdp_input_key_pressed() {
        let msg = Message::RdpInput {
            session_id: "rdp-sess".to_string(),
            input: RdpInputEvent::KeyPressed { scancode: 0x1E },
        };

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::RdpInput { input, .. } = deserialized {
            if let RdpInputEvent::KeyPressed { scancode } = input {
                assert_eq!(scancode, 0x1E); // 'A' key
            } else {
                panic!("Wrong input variant");
            }
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_rdp_input_keyboard_high_level() {
        let msg = Message::RdpInput {
            session_id: "rdp-sess".to_string(),
            input: RdpInputEvent::Keyboard {
                code: "KeyA".to_string(),
                key: "a".to_string(),
                pressed: true,
                shift: false,
                ctrl: false,
                alt: false,
                meta: false,
                caps_lock: true,
                num_lock: false,
                scroll_lock: false,
            },
        };

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::RdpInput { input, .. } = deserialized {
            if let RdpInputEvent::Keyboard {
                code,
                key,
                pressed,
                shift,
                ctrl,
                alt,
                meta,
                caps_lock,
                num_lock,
                scroll_lock,
            } = input
            {
                assert_eq!(code, "KeyA");
                assert_eq!(key, "a");
                assert!(pressed);
                assert!(!shift);
                assert!(!ctrl);
                assert!(!alt);
                assert!(!meta);
                assert!(caps_lock);
                assert!(!num_lock);
                assert!(!scroll_lock);
            } else {
                panic!("Wrong input variant");
            }
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_rdp_input_release_all_round_trip() {
        // Stuck-modifier fix: ReleaseAll must survive the IPC round-trip.
        let msg = Message::RdpInput {
            session_id: "rdp-sess".to_string(),
            input: RdpInputEvent::ReleaseAll,
        };

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::RdpInput { session_id, input } = deserialized {
            assert_eq!(session_id, "rdp-sess");
            assert!(matches!(input, RdpInputEvent::ReleaseAll));
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_rdp_input_mouse_button_high_level() {
        let msg = Message::RdpInput {
            session_id: "rdp-sess".to_string(),
            input: RdpInputEvent::MouseButton {
                button: 0,
                pressed: true,
                x: 100,
                y: 200,
            },
        };

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::RdpInput { input, .. } = deserialized {
            if let RdpInputEvent::MouseButton {
                button,
                pressed,
                x,
                y,
            } = input
            {
                assert_eq!(button, 0);
                assert!(pressed);
                assert_eq!(x, 100);
                assert_eq!(y, 200);
            } else {
                panic!("Wrong input variant");
            }
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_rdp_input_mouse_wheel_high_level() {
        let msg = Message::RdpInput {
            session_id: "rdp-sess".to_string(),
            input: RdpInputEvent::MouseWheel {
                delta_x: 0,
                delta_y: -120,
            },
        };

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::RdpInput { input, .. } = deserialized {
            if let RdpInputEvent::MouseWheel { delta_x, delta_y } = input {
                assert_eq!(delta_x, 0);
                assert_eq!(delta_y, -120);
            } else {
                panic!("Wrong input variant");
            }
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_rdp_resize() {
        let msg = Message::RdpResize {
            session_id: "rdp-sess".to_string(),
            width: 1920,
            height: 1080,
        };

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::RdpResize {
            session_id,
            width,
            height,
        } = deserialized
        {
            assert_eq!(session_id, "rdp-sess");
            assert_eq!(width, 1920);
            assert_eq!(height, 1080);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_rdp_set_video_mode() {
        let msg = Message::RdpSetVideoMode {
            session_id: "rdp-sess-456".to_string(),
            enabled: true,
        };

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::RdpSetVideoMode {
            session_id,
            enabled,
        } = deserialized
        {
            assert_eq!(session_id, "rdp-sess-456");
            assert!(enabled);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_rdp_set_video_mode_disabled() {
        let msg = Message::RdpSetVideoMode {
            session_id: "rdp-sess-789".to_string(),
            enabled: false,
        };

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::RdpSetVideoMode { enabled, .. } = deserialized {
            assert!(!enabled);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_rdp_session_close() {
        let msg = Message::RdpSessionClose {
            session_id: "rdp-sess-123".to_string(),
        };

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::RdpSessionClose { session_id } = deserialized {
            assert_eq!(session_id, "rdp-sess-123");
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_rdp_messages_serialization_roundtrip() {
        let messages: Vec<Message> = vec![
            Message::RdpSessionOpen {
                request_id: 1,
                session_id: "s1".to_string(),
                user_id: "u1".to_string(),
                asset_id: "a1".to_string(),
                asset_host: "host".to_string(),
                asset_port: 3389,
                username: "user".to_string(),
                password: Some(SensitiveString::new("pass".to_string())),
                domain: Some("DOMAIN".to_string()),
                desktop_width: 1280,
                desktop_height: 720,
                expected_cert_fingerprint: None,
                session_token: Vec::new(),
                rdp_auth_mode: RdpAuthMode::Ntlm,
            },
            Message::RdpSessionOpened {
                request_id: 1,
                session_id: "s1".to_string(),
                success: true,
                desktop_width: 1280,
                desktop_height: 720,
                error: None,
            },
            Message::RdpDisplayUpdate {
                session_id: "s1".to_string(),
                x: 0,
                y: 0,
                width: 100,
                height: 100,
                png_data: vec![1, 2, 3],
            },
            Message::RdpInput {
                session_id: "s1".to_string(),
                input: RdpInputEvent::MouseMove { x: 10, y: 20 },
            },
            Message::RdpResize {
                session_id: "s1".to_string(),
                width: 1920,
                height: 1080,
            },
            Message::RdpVideoFrame {
                session_id: "s1".to_string(),
                timestamp_us: 16666,
                is_keyframe: true,
                width: 1920,
                height: 1080,
                data: vec![0, 0, 0, 1],
            },
            Message::RdpSessionClose {
                session_id: "s1".to_string(),
            },
        ];

        for msg in messages {
            let serialized = serialize(&msg);
            let deserialized: Message = deserialize(&serialized);
            let _ = deserialized.request_id();
        }
    }

    #[test]
    fn test_rdp_input_event_all_variants_serialize() {
        let events = vec![
            RdpInputEvent::KeyPressed { scancode: 0x1E },
            RdpInputEvent::KeyReleased { scancode: 0x1E },
            RdpInputEvent::MouseMove { x: 100, y: 200 },
            RdpInputEvent::MouseButtonPressed { button: 0 },
            RdpInputEvent::MouseButtonReleased { button: 2 },
            RdpInputEvent::WheelScroll {
                vertical: true,
                amount: 120,
            },
            RdpInputEvent::MouseButton {
                button: 1,
                pressed: true,
                x: 50,
                y: 60,
            },
            RdpInputEvent::MouseWheel {
                delta_x: 10,
                delta_y: -20,
            },
            RdpInputEvent::Keyboard {
                code: "Enter".to_string(),
                key: "Enter".to_string(),
                pressed: true,
                shift: false,
                ctrl: true,
                alt: false,
                meta: false,
                caps_lock: false,
                num_lock: true,
                scroll_lock: false,
            },
            RdpInputEvent::ReleaseAll,
        ];

        for event in events {
            let serialized = serialize(&event);
            let deserialized: RdpInputEvent = deserialize(&serialized);
            let _ = format!("{:?}", deserialized);
        }
    }

    #[test]
    fn test_message_rdp_session_open_password_redacted_in_debug() {
        let msg = Message::RdpSessionOpen {
            request_id: 900,
            session_id: "debug-rdp".to_string(),
            user_id: "u1".to_string(),
            asset_id: "a1".to_string(),
            asset_host: "host".to_string(),
            asset_port: 3389,
            username: "admin".to_string(),
            password: Some(SensitiveString::new("super-secret-rdp-pwd".to_string())),
            domain: None,
            desktop_width: 1280,
            desktop_height: 720,
            expected_cert_fingerprint: None,
            session_token: Vec::new(),
            rdp_auth_mode: RdpAuthMode::Ntlm,
        };
        let debug = format!("{:?}", msg);
        assert!(
            !debug.contains("super-secret-rdp-pwd"),
            "RDP Message Debug must NOT contain password"
        );
        assert!(
            debug.contains("REDACTED"),
            "RDP password must show [REDACTED]"
        );
    }

    // ==================== RDP Recording Message Tests ====================

    #[test]
    fn test_message_rdp_recording_start() {
        let msg = Message::RdpRecordingStart {
            session_id: "rdp-rec-123".to_string(),
            width: 1920,
            height: 1080,
        };
        assert!(msg.request_id().is_none());

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::RdpRecordingStart {
            session_id,
            width,
            height,
        } = deserialized
        {
            assert_eq!(session_id, "rdp-rec-123");
            assert_eq!(width, 1920);
            assert_eq!(height, 1080);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_rdp_recording_end() {
        let segment = RdpRecordingSegment {
            index: 1,
            width: 1920,
            height: 1080,
            duration_ticks: 90_000,
            init_size: 800,
            file_size: 42_000,
            blake3_hex: "ab".repeat(32),
            codec_string: "avc1.42c01e".to_string(),
        };
        let msg = Message::RdpRecordingEnd {
            session_id: "rdp-rec-123".to_string(),
            segments: vec![segment.clone()],
            meta_json_relative_path: "2026/07/rdp-rec-123/meta.json".to_string(),
            total_frames: 60,
            total_bytes: 42_000,
        };
        assert!(msg.request_id().is_none());

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::RdpRecordingEnd {
            session_id,
            segments,
            meta_json_relative_path,
            total_frames,
            total_bytes,
        } = deserialized
        {
            assert_eq!(session_id, "rdp-rec-123");
            assert_eq!(segments, vec![segment]);
            assert_eq!(meta_json_relative_path, "2026/07/rdp-rec-123/meta.json");
            assert_eq!(total_frames, 60);
            assert_eq!(total_bytes, 42_000);
        } else {
            panic!("Wrong variant");
        }
    }

    // ==================== SSH Recording Message Tests ====================

    #[test]
    fn test_ssh_recording_event_serialization() {
        for event in [
            SshRecordingEvent::Output,
            SshRecordingEvent::Input,
            SshRecordingEvent::Resize,
        ] {
            let serialized = serialize(&event);
            let deserialized: SshRecordingEvent = deserialize(&serialized);
            assert_eq!(deserialized, event);
        }
    }

    #[test]
    fn test_message_ssh_recording_start_roundtrip() {
        let msg = Message::SshRecordingStart {
            session_id: "ssh-rec-456".to_string(),
            width: 120,
            height: 40,
            asset_name: "prod-server".to_string(),
            username: "admin".to_string(),
        };
        assert!(msg.request_id().is_none());

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::SshRecordingStart {
            session_id,
            width,
            height,
            asset_name,
            username,
        } = deserialized
        {
            assert_eq!(session_id, "ssh-rec-456");
            assert_eq!(width, 120);
            assert_eq!(height, 40);
            assert_eq!(asset_name, "prod-server");
            assert_eq!(username, "admin");
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_ssh_recording_data_output_roundtrip() {
        let msg = Message::SshRecordingData {
            session_id: "ssh-rec-456".to_string(),
            timestamp_us: 1_234_567,
            event_type: SshRecordingEvent::Output,
            data: b"hello world\r\n".to_vec(),
        };
        assert!(msg.request_id().is_none());

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::SshRecordingData {
            session_id,
            timestamp_us,
            event_type,
            data,
        } = deserialized
        {
            assert_eq!(session_id, "ssh-rec-456");
            assert_eq!(timestamp_us, 1_234_567);
            assert_eq!(event_type, SshRecordingEvent::Output);
            assert_eq!(data, b"hello world\r\n");
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_ssh_recording_data_input_roundtrip() {
        let msg = Message::SshRecordingData {
            session_id: "ssh-rec-456".to_string(),
            timestamp_us: 2_000_000,
            event_type: SshRecordingEvent::Input,
            data: b"[REDACTED]\r\n".to_vec(),
        };
        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::SshRecordingData {
            event_type, data, ..
        } = deserialized
        {
            assert_eq!(event_type, SshRecordingEvent::Input);
            assert_eq!(data, b"[REDACTED]\r\n");
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_ssh_recording_data_resize_roundtrip() {
        let msg = Message::SshRecordingData {
            session_id: "ssh-rec-456".to_string(),
            timestamp_us: 5_100_000,
            event_type: SshRecordingEvent::Resize,
            data: b"160x50".to_vec(),
        };
        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::SshRecordingData {
            event_type, data, ..
        } = deserialized
        {
            assert_eq!(event_type, SshRecordingEvent::Resize);
            assert_eq!(data, b"160x50");
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_ssh_recording_end_roundtrip() {
        let msg = Message::SshRecordingEnd {
            session_id: "ssh-rec-456".to_string(),
            blake3_hex: "ab".repeat(32),
            total_bytes: 4096,
            total_events: 42,
            duration_secs: 12.5,
            width: 120,
            height: 40,
            meta_json_relative_path: "2026/07/ssh-rec-456/meta.json".to_string(),
        };
        assert!(msg.request_id().is_none());

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::SshRecordingEnd {
            session_id,
            blake3_hex,
            total_bytes,
            total_events,
            duration_secs,
            width,
            height,
            meta_json_relative_path,
        } = deserialized
        {
            assert_eq!(session_id, "ssh-rec-456");
            assert_eq!(blake3_hex, "ab".repeat(32));
            assert_eq!(total_bytes, 4096);
            assert_eq!(total_events, 42);
            assert_eq!(duration_secs, 12.5);
            assert_eq!(width, 120);
            assert_eq!(height, 40);
            assert_eq!(meta_json_relative_path, "2026/07/ssh-rec-456/meta.json");
        } else {
            panic!("Wrong variant");
        }
    }

    // ==================== IACS Recording Tests ====================

    #[test]
    fn test_iacs_recording_direction_roundtrip() {
        for dir in [
            IacsRecordingDirection::EwsToAsset,
            IacsRecordingDirection::AssetToEws,
        ] {
            let serialized = serialize(&dir);
            let deserialized: IacsRecordingDirection = deserialize(&serialized);
            assert_eq!(dir, deserialized);
        }
    }

    #[test]
    fn test_message_iacs_recording_channel_start_roundtrip() {
        let msg = Message::IacsRecordingChannelStart {
            session_id: "iacs-1".to_string(),
            channel_id: 1,
            target_host: "plc.local".to_string(),
            target_port: 502,
            opened_at_us: 1000,
            client_ip: "127.0.0.1".to_string(),
            client_port: 51_234,
            server_ip: "10.20.30.40".to_string(),
            server_port: 502,
            connected_at_us: 999_000,
        };
        let deserialized: Message = deserialize(&serialize(&msg));
        if let Message::IacsRecordingChannelStart {
            session_id,
            channel_id,
            target_host,
            target_port,
            opened_at_us,
            client_ip,
            client_port,
            server_ip,
            server_port,
            connected_at_us,
        } = deserialized
        {
            assert_eq!(session_id, "iacs-1");
            assert_eq!(channel_id, 1);
            assert_eq!(target_host, "plc.local");
            assert_eq!(target_port, 502);
            assert_eq!(opened_at_us, 1000);
            assert_eq!(client_ip, "127.0.0.1");
            assert_eq!(client_port, 51_234);
            assert_eq!(server_ip, "10.20.30.40");
            assert_eq!(server_port, 502);
            assert_eq!(connected_at_us, 999_000);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_iacs_recording_channel_start_ipv6_roundtrip() {
        let msg = Message::IacsRecordingChannelStart {
            session_id: "iacs-2".to_string(),
            channel_id: 7,
            target_host: "plc6.example.invalid".to_string(),
            target_port: 4840,
            opened_at_us: 0,
            client_ip: "fe80::1".to_string(),
            client_port: 49_152,
            server_ip: "2001:db8::42".to_string(),
            server_port: 4840,
            connected_at_us: 1_700_000_000_000_000,
        };
        let deserialized: Message = deserialize(&serialize(&msg));
        if let Message::IacsRecordingChannelStart {
            client_ip,
            server_ip,
            connected_at_us,
            ..
        } = deserialized
        {
            assert_eq!(client_ip, "fe80::1");
            assert_eq!(server_ip, "2001:db8::42");
            assert_eq!(connected_at_us, 1_700_000_000_000_000);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_iacs_recording_data_roundtrip() {
        let msg = Message::IacsRecordingData {
            session_id: "iacs-1".to_string(),
            channel_id: 2,
            batch_seq: 7,
            direction: IacsRecordingDirection::EwsToAsset,
            timestamp_us: 42_000,
            data: vec![0x00, 0x01, 0x02],
        };
        let deserialized: Message = deserialize(&serialize(&msg));
        if let Message::IacsRecordingData {
            batch_seq,
            direction,
            data,
            ..
        } = deserialized
        {
            assert_eq!(batch_seq, 7);
            assert_eq!(direction, IacsRecordingDirection::EwsToAsset);
            assert_eq!(data, vec![0x00, 0x01, 0x02]);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_iacs_recording_data_ack_roundtrip() {
        let msg = Message::IacsRecordingDataAck {
            session_id: "iacs-1".to_string(),
            channel_id: 2,
            batch_seq: 7,
        };
        let deserialized: Message = deserialize(&serialize(&msg));
        if let Message::IacsRecordingDataAck {
            session_id,
            channel_id,
            batch_seq,
        } = deserialized
        {
            assert_eq!(session_id, "iacs-1");
            assert_eq!(channel_id, 2);
            assert_eq!(batch_seq, 7);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_iacs_recording_channel_end_roundtrip() {
        let msg = Message::IacsRecordingChannelEnd {
            session_id: "iacs-1".to_string(),
            channel_id: 2,
            closed_at_us: 99_000,
        };
        let deserialized: Message = deserialize(&serialize(&msg));
        if let Message::IacsRecordingChannelEnd { closed_at_us, .. } = deserialized {
            assert_eq!(closed_at_us, 99_000);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_iacs_recording_session_end_roundtrip() {
        let msg = Message::IacsRecordingSessionEnd {
            session_id: "iacs-1".to_string(),
            reason: "ews_disconnect".to_string(),
        };
        let deserialized: Message = deserialize(&serialize(&msg));
        if let Message::IacsRecordingSessionEnd { session_id, reason } = deserialized {
            assert_eq!(session_id, "iacs-1");
            assert_eq!(reason, "ews_disconnect");
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_iacs_tunnel_snapshot_request_roundtrip() {
        let msg = Message::IacsTunnelSnapshotRequest { request_id: 42 };
        let deserialized: Message = deserialize(&serialize(&msg));
        match deserialized {
            Message::IacsTunnelSnapshotRequest { request_id } => {
                assert_eq!(request_id, 42);
                assert_eq!(
                    Message::IacsTunnelSnapshotRequest { request_id: 42 }.request_id(),
                    Some(42)
                );
            }
            other => panic!("Wrong variant: {other:?}"),
        }
    }

    #[test]
    fn test_message_iacs_tunnel_snapshot_response_roundtrip() {
        let entry = IacsTunnelSnapshotEntry {
            session_id: "0d9f5bd8-0000-0000-0000-000000000001".to_string(),
            phase: IACS_SNAPSHOT_PHASE_TUNNEL_ACTIVE,
            peer_ip: Some("203.0.113.9".to_string()),
            bytes_in: 100,
            bytes_out: 200,
            user_uuid: "0d9f5bd8-0000-0000-0000-000000000002".to_string(),
            asset_uuid: "0d9f5bd8-0000-0000-0000-000000000003".to_string(),
            ews_uuid: "0d9f5bd8-0000-0000-0000-000000000004".to_string(),
        };
        let msg = Message::IacsTunnelSnapshotResponse {
            request_id: 7,
            entries: vec![entry.clone()],
        };
        let deserialized: Message = deserialize(&serialize(&msg));
        match deserialized {
            Message::IacsTunnelSnapshotResponse {
                request_id,
                entries,
            } => {
                assert_eq!(request_id, 7);
                assert_eq!(entries, vec![entry]);
                assert_eq!(
                    Message::IacsTunnelSnapshotResponse {
                        request_id: 7,
                        entries: vec![],
                    }
                    .request_id(),
                    Some(7)
                );
            }
            other => panic!("Wrong variant: {other:?}"),
        }
    }

    #[test]
    fn test_iacs_tunnel_snapshot_entry_has_no_token_or_pubkey_fields() {
        // Structural pin: the snapshot entry type must stay free of
        // secrets. Field names are the contract; renaming/adding a
        // token/fp field fails this test.
        let src = include_str!("messages.rs");
        let start = src
            .find("pub struct IacsTunnelSnapshotEntry")
            .expect("IacsTunnelSnapshotEntry present");
        let body = &src[start..];
        let end = body.find("\n}").expect("struct body end");
        let struct_body = &body[..end];
        assert!(
            !struct_body.contains("session_token"),
            "IacsTunnelSnapshotEntry MUST NOT carry session_token"
        );
        assert!(
            !struct_body.contains("ews_pubkey_fp"),
            "IacsTunnelSnapshotEntry MUST NOT carry ews_pubkey_fp"
        );
        assert!(
            struct_body.contains("session_id")
                && struct_body.contains("phase")
                && struct_body.contains("user_uuid"),
            "IacsTunnelSnapshotEntry must keep the rehydrate fields"
        );
        assert_eq!(IACS_SNAPSHOT_PHASE_WAITING_CLIENT, 0);
        assert_eq!(IACS_SNAPSHOT_PHASE_EWS_CONNECTED, 1);
        assert_eq!(IACS_SNAPSHOT_PHASE_TUNNEL_ACTIVE, 2);
    }

    #[test]
    fn test_message_iacs_recording_session_start_roundtrip() {
        let msg = Message::IacsRecordingSessionStart {
            session_id: "iacs-1".to_string(),
            user_uuid: "0d9f5bd8-0000-0000-0000-000000000001".to_string(),
            asset_uuid: "0d9f5bd8-0000-0000-0000-000000000002".to_string(),
            ews_fingerprint: "ab".repeat(32),
            peer_ip: "203.0.113.7".to_string(),
            authenticated_at_us: 1_700_000_000_000_000,
            connected_at_us: 1_700_000_000_000_000,
        };
        let deserialized: Message = deserialize(&serialize(&msg));
        if let Message::IacsRecordingSessionStart {
            session_id,
            user_uuid,
            asset_uuid,
            ews_fingerprint,
            peer_ip,
            authenticated_at_us,
            connected_at_us,
        } = deserialized
        {
            assert_eq!(session_id, "iacs-1");
            assert_eq!(user_uuid, "0d9f5bd8-0000-0000-0000-000000000001");
            assert_eq!(asset_uuid, "0d9f5bd8-0000-0000-0000-000000000002");
            assert_eq!(ews_fingerprint, "ab".repeat(32));
            assert_eq!(peer_ip, "203.0.113.7");
            assert_eq!(authenticated_at_us, 1_700_000_000_000_000);
            assert_eq!(connected_at_us, 1_700_000_000_000_000);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_recording_file_gzip_request_roundtrip() {
        let msg = Message::RecordingFileGzipRequest {
            request_id: 9,
            session_id: "iacs-1".to_string(),
            src_relative: "2026/05/iacs-1/channels/001.pcap".to_string(),
            dst_relative: "2026/05/iacs-1/channels/001.pcap.gz".to_string(),
        };
        let deserialized: Message = deserialize(&serialize(&msg));
        if let Message::RecordingFileGzipRequest {
            request_id,
            src_relative,
            dst_relative,
            ..
        } = deserialized
        {
            assert_eq!(request_id, 9);
            assert_eq!(src_relative, "2026/05/iacs-1/channels/001.pcap");
            assert_eq!(dst_relative, "2026/05/iacs-1/channels/001.pcap.gz");
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_recording_file_gzip_response_roundtrip() {
        let msg = Message::RecordingFileGzipResponse {
            request_id: 9,
            session_id: "iacs-1".to_string(),
            success: true,
            dst_size: 1234,
            blake3_hex: Some("ab".repeat(32)),
            error: None,
        };
        let deserialized: Message = deserialize(&serialize(&msg));
        if let Message::RecordingFileGzipResponse {
            success,
            dst_size,
            blake3_hex,
            ..
        } = deserialized
        {
            assert!(success);
            assert_eq!(dst_size, 1234);
            assert_eq!(blake3_hex.as_deref(), Some("ab".repeat(32).as_str()));
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_recording_file_unlink_request_roundtrip() {
        let msg = Message::RecordingFileUnlinkRequest {
            request_id: 11,
            session_id: "iacs-1".to_string(),
            relative_path: "2026/05/iacs-1/channels/001.pcap".to_string(),
        };
        let deserialized: Message = deserialize(&serialize(&msg));
        match deserialized {
            Message::RecordingFileUnlinkRequest {
                request_id,
                session_id,
                relative_path,
            } => {
                assert_eq!(request_id, 11);
                assert_eq!(session_id, "iacs-1");
                assert_eq!(relative_path, "2026/05/iacs-1/channels/001.pcap");
                assert_eq!(
                    Message::RecordingFileUnlinkRequest {
                        request_id: 11,
                        session_id: "iacs-1".to_string(),
                        relative_path: "x".to_string(),
                    }
                    .request_id(),
                    Some(11)
                );
            }
            other => panic!("Wrong variant: {other:?}"),
        }
    }

    #[test]
    fn test_message_recording_file_unlink_response_roundtrip() {
        let msg = Message::RecordingFileUnlinkResponse {
            request_id: 11,
            session_id: "iacs-1".to_string(),
            success: true,
            error: None,
        };
        let deserialized: Message = deserialize(&serialize(&msg));
        match deserialized {
            Message::RecordingFileUnlinkResponse {
                request_id,
                session_id,
                success,
                error,
            } => {
                assert_eq!(request_id, 11);
                assert_eq!(session_id, "iacs-1");
                assert!(success);
                assert!(error.is_none());
                assert_eq!(
                    Message::RecordingFileUnlinkResponse {
                        request_id: 11,
                        session_id: "iacs-1".to_string(),
                        success: false,
                        error: Some("x".into()),
                    }
                    .request_id(),
                    Some(11)
                );
            }
            other => panic!("Wrong variant: {other:?}"),
        }
    }

    // ==================== Recording File Request Tests ====================

    #[test]
    fn test_message_recording_file_request() {
        let msg = Message::RecordingFileRequest {
            request_id: 42,
            session_id: "rec-123".to_string(),
            relative_path: "2026/02/rec-123.mp4".to_string(),
            read_only: false,
        };
        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::RecordingFileRequest {
            request_id,
            session_id,
            relative_path,
            read_only,
        } = deserialized
        {
            assert_eq!(request_id, 42);
            assert_eq!(session_id, "rec-123");
            assert_eq!(relative_path, "2026/02/rec-123.mp4");
            assert!(!read_only);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_recording_file_response() {
        let msg = Message::RecordingFileResponse {
            request_id: 42,
            session_id: "rec-123".to_string(),
            success: true,
            error: None,
        };
        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::RecordingFileResponse {
            request_id,
            session_id,
            success,
            error,
        } = deserialized
        {
            assert_eq!(request_id, 42);
            assert_eq!(session_id, "rec-123");
            assert!(success);
            assert!(error.is_none());
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_recording_delete_request_roundtrip() {
        let msg = Message::RecordingDeleteRequest {
            request_id: 7,
            session_id: "550e8400-e29b-41d4-a716-446655440000".to_string(),
            relative_path: "2026/05/550e8400-e29b-41d4-a716-446655440000/".to_string(),
        };
        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::RecordingDeleteRequest {
            request_id,
            session_id,
            relative_path,
        } = deserialized
        {
            assert_eq!(request_id, 7);
            assert!(session_id.contains("550e8400"));
            assert!(relative_path.ends_with('/'));
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_recording_delete_response_roundtrip() {
        let msg = Message::RecordingDeleteResponse {
            request_id: 7,
            session_id: "550e8400-e29b-41d4-a716-446655440000".to_string(),
            success: true,
            bytes_freed: 12345,
            error: None,
        };
        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::RecordingDeleteResponse {
            request_id,
            success,
            bytes_freed,
            error,
            ..
        } = deserialized
        {
            assert_eq!(request_id, 7);
            assert!(success);
            assert_eq!(bytes_freed, 12345);
            assert!(error.is_none());
        } else {
            panic!("Wrong variant");
        }
    }

    // ==================== ACME Message Tests ====================

    #[test]
    fn test_message_acme_renew_request() {
        let msg = Message::AcmeRenewRequest {
            request_id: 2000,
            directory_url: "https://acme-v02.api.letsencrypt.org/directory".to_string(),
            domains: vec!["example.com".to_string(), "www.example.com".to_string()],
            email: "admin@example.com".to_string(),
            account_key_path: "/etc/vauban/acme/account.pem".to_string(),
            cert_path: "/etc/vauban/certs/server.crt".to_string(),
            key_path: "/etc/vauban/certs/server.key".to_string(),
            eab_kid: None,
            eab_hmac_key: None,
        };
        assert_eq!(msg.request_id(), Some(2000));

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::AcmeRenewRequest {
            request_id,
            domains,
            email,
            ..
        } = deserialized
        {
            assert_eq!(request_id, 2000);
            assert_eq!(domains.len(), 2);
            assert_eq!(email, "admin@example.com");
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_acme_renew_response_success() {
        let msg = Message::AcmeRenewResponse {
            request_id: 2000,
            success: true,
            error: None,
            cert_pem: Some(
                "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----".to_string(),
            ),
            key_pem: Some(SensitiveString::new(
                "-----BEGIN PRIVATE KEY-----\nMIIE...\n-----END PRIVATE KEY-----".to_string(),
            )),
        };
        assert_eq!(msg.request_id(), Some(2000));

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::AcmeRenewResponse {
            success,
            cert_pem,
            key_pem,
            ..
        } = deserialized
        {
            assert!(success);
            assert!(cert_pem.is_some());
            assert!(key_pem.is_some());
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_acme_renew_response_failure() {
        let msg = Message::AcmeRenewResponse {
            request_id: 2001,
            success: false,
            error: Some("Challenge failed: DNS unreachable".to_string()),
            cert_pem: None,
            key_pem: None,
        };
        assert_eq!(msg.request_id(), Some(2001));
    }

    #[test]
    fn test_message_acme_renew_response_debug_redacts_key() {
        let msg = Message::AcmeRenewResponse {
            request_id: 2002,
            success: true,
            error: None,
            cert_pem: Some("cert-data".to_string()),
            key_pem: Some(SensitiveString::new("super-secret-key".to_string())),
        };
        let debug = format!("{:?}", msg);
        assert!(
            !debug.contains("super-secret-key"),
            "AcmeRenewResponse Debug must NOT contain private key"
        );
        assert!(debug.contains("REDACTED"));
    }

    #[test]
    fn test_message_acme_challenge_install() {
        let msg = Message::AcmeChallengeInstall {
            request_id: 2010,
            domain: "example.com".to_string(),
            challenge_cert_der: vec![0x30, 0x82, 0x01],
            challenge_key_der: vec![0x30, 0x82, 0x02],
        };
        assert_eq!(msg.request_id(), Some(2010));

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::AcmeChallengeInstall {
            domain,
            challenge_cert_der,
            ..
        } = deserialized
        {
            assert_eq!(domain, "example.com");
            assert_eq!(challenge_cert_der, vec![0x30, 0x82, 0x01]);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_acme_challenge_remove() {
        let msg = Message::AcmeChallengeRemove {
            request_id: 2011,
            domain: "example.com".to_string(),
        };
        assert_eq!(msg.request_id(), Some(2011));

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::AcmeChallengeRemove { domain, .. } = deserialized {
            assert_eq!(domain, "example.com");
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_acme_cert_activate() {
        let msg = Message::AcmeCertActivate {
            request_id: 2020,
            cert_pem: "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----".to_string(),
            key_pem: SensitiveString::new(
                "-----BEGIN PRIVATE KEY-----\ntest\n-----END PRIVATE KEY-----".to_string(),
            ),
        };
        assert_eq!(msg.request_id(), Some(2020));

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::AcmeCertActivate {
            cert_pem, key_pem, ..
        } = deserialized
        {
            assert!(cert_pem.contains("CERTIFICATE"));
            assert!(key_pem.as_str().contains("PRIVATE KEY"));
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_acme_cert_activate_debug_redacts_key() {
        let msg = Message::AcmeCertActivate {
            request_id: 2021,
            cert_pem: "cert".to_string(),
            key_pem: SensitiveString::new("private-key-material".to_string()),
        };
        let debug = format!("{:?}", msg);
        assert!(
            !debug.contains("private-key-material"),
            "AcmeCertActivate Debug must NOT contain private key"
        );
        assert!(debug.contains("REDACTED"));
    }

    #[test]
    fn test_message_tls_cert_provision_roundtrip() {
        let msg = Message::TlsCertProvision {
            cert_pem: "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----".to_string(),
            key_pem: SensitiveString::new(
                "-----BEGIN PRIVATE KEY-----\nMIIE...\n-----END PRIVATE KEY-----".to_string(),
            ),
        };
        assert_eq!(msg.request_id(), None);

        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::TlsCertProvision { cert_pem, key_pem } = deserialized {
            assert!(cert_pem.contains("CERTIFICATE"));
            assert!(key_pem.as_str().contains("PRIVATE KEY"));
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_tls_cert_provision_debug_redacts_key() {
        let msg = Message::TlsCertProvision {
            cert_pem: "cert-data".to_string(),
            key_pem: SensitiveString::new("secret-key-material".to_string()),
        };
        let debug = format!("{:?}", msg);
        assert!(
            !debug.contains("secret-key-material"),
            "TlsCertProvision Debug must NOT contain private key"
        );
        assert!(debug.contains("REDACTED"));
    }

    #[test]
    fn test_message_acme_renew_request_with_eab() {
        let msg = Message::AcmeRenewRequest {
            request_id: 2030,
            directory_url: "https://acme.zerossl.com/v2/DV90".to_string(),
            domains: vec!["zerossl.example.com".to_string()],
            email: "admin@example.com".to_string(),
            account_key_path: "/etc/vauban/acme/account.pem".to_string(),
            cert_path: "/etc/vauban/certs/server.crt".to_string(),
            key_path: "/etc/vauban/certs/server.key".to_string(),
            eab_kid: Some("kid_12345".to_string()),
            eab_hmac_key: Some(SensitiveString::new("hmac_secret_key".to_string())),
        };
        assert_eq!(msg.request_id(), Some(2030));

        let debug = format!("{:?}", msg);
        assert!(
            !debug.contains("hmac_secret_key"),
            "ACME EAB HMAC key must be redacted in debug"
        );
    }

    #[test]
    fn test_acme_messages_serialization_roundtrip() {
        let messages: Vec<Message> = vec![
            Message::AcmeRenewRequest {
                request_id: 1,
                directory_url: "https://acme.test".to_string(),
                domains: vec!["test.com".to_string()],
                email: "test@test.com".to_string(),
                account_key_path: "/tmp/account.pem".to_string(),
                cert_path: "/tmp/cert.pem".to_string(),
                key_path: "/tmp/key.pem".to_string(),
                eab_kid: None,
                eab_hmac_key: None,
            },
            Message::AcmeRenewResponse {
                request_id: 1,
                success: true,
                error: None,
                cert_pem: Some("cert".to_string()),
                key_pem: Some(SensitiveString::new("key".to_string())),
            },
            Message::AcmeChallengeInstall {
                request_id: 2,
                domain: "test.com".to_string(),
                challenge_cert_der: vec![1, 2, 3],
                challenge_key_der: vec![4, 5, 6],
            },
            Message::AcmeChallengeRemove {
                request_id: 3,
                domain: "test.com".to_string(),
            },
            Message::AcmeCertActivate {
                request_id: 4,
                cert_pem: "cert".to_string(),
                key_pem: SensitiveString::new("key".to_string()),
            },
        ];

        for msg in messages {
            let serialized = serialize(&msg);
            let deserialized: Message = deserialize(&serialized);
            assert!(deserialized.request_id().is_some());
        }
    }

    // ==================== SensitiveString Tests ====================

    #[test]
    fn test_sensitive_string_debug_redacts() {
        let secret = SensitiveString::new("my-password".to_string());
        let debug = format!("{:?}", secret);
        assert_eq!(
            debug, "[REDACTED]",
            "SensitiveString Debug must show [REDACTED]"
        );
        assert!(
            !debug.contains("my-password"),
            "SensitiveString Debug must NOT contain the actual secret"
        );
    }

    #[test]
    fn test_sensitive_string_into_inner() {
        let secret = SensitiveString::new("secret-value".to_string());
        let inner = secret.into_inner();
        assert_eq!(inner, "secret-value");
    }

    #[test]
    fn test_sensitive_string_as_str() {
        let secret = SensitiveString::new("hello".to_string());
        assert_eq!(secret.as_str(), "hello");
    }

    #[test]
    fn test_sensitive_string_clone() {
        let original = SensitiveString::new("cloneable".to_string());
        let cloned = original.clone();
        assert_eq!(original.as_str(), cloned.as_str());
    }

    #[test]
    fn test_sensitive_string_partial_eq() {
        let a = SensitiveString::new("same".to_string());
        let b = SensitiveString::new("same".to_string());
        let c = SensitiveString::new("different".to_string());
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn test_sensitive_string_from_string() {
        let s: SensitiveString = "from-str".into();
        assert_eq!(s.as_str(), "from-str");

        let s2: SensitiveString = String::from("from-string").into();
        assert_eq!(s2.as_str(), "from-string");
    }

    #[test]
    fn test_sensitive_string_serde_roundtrip() {
        let original = SensitiveString::new("serde-test".to_string());
        let serialized = serialize(&original);
        let deserialized: SensitiveString = deserialize(&serialized);
        assert_eq!(deserialized.as_str(), "serde-test");
    }

    #[test]
    fn test_sensitive_string_in_message_debug_redacted() {
        // NOTE: SshSessionOpen no longer carries SensitiveString secrets
        // (it ships vault ciphertexts now, see #4). RdpSessionOpen is the
        // canonical Message that still embeds a SensitiveString password,
        // so it is the right vehicle to pin the redaction contract.
        let msg = Message::RdpSessionOpen {
            request_id: 999,
            session_id: "debug-test".to_string(),
            user_id: "u1".to_string(),
            asset_id: "a1".to_string(),
            asset_host: "host".to_string(),
            asset_port: 3389,
            username: "user".to_string(),
            password: Some(SensitiveString::new("super-secret-pwd".to_string())),
            domain: None,
            desktop_width: 1280,
            desktop_height: 720,
            expected_cert_fingerprint: None,
            session_token: Vec::new(),
            rdp_auth_mode: RdpAuthMode::Ntlm,
        };
        let debug = format!("{:?}", msg);
        assert!(
            !debug.contains("super-secret-pwd"),
            "Message Debug must NOT contain password"
        );
        assert!(
            debug.contains("REDACTED"),
            "Message Debug must show [REDACTED]"
        );
    }

    #[test]
    fn test_sensitive_string_message_serde_roundtrip() {
        let msg = Message::RdpSessionOpen {
            request_id: 1000,
            session_id: "rt-test".to_string(),
            user_id: "u1".to_string(),
            asset_id: "a1".to_string(),
            asset_host: "host".to_string(),
            asset_port: 3389,
            username: "user".to_string(),
            password: Some(SensitiveString::new("roundtrip-pwd".to_string())),
            domain: None,
            desktop_width: 1280,
            desktop_height: 720,
            expected_cert_fingerprint: None,
            session_token: Vec::new(),
            rdp_auth_mode: RdpAuthMode::Ntlm,
        };
        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::RdpSessionOpen { password, .. } = deserialized {
            assert_eq!(
                password.as_ref().map(|s| s.as_str()),
                Some("roundtrip-pwd"),
                "SensitiveString must survive IPC serialization roundtrip"
            );
        } else {
            panic!("Wrong variant");
        }
    }

    // ==================== Access Control Message Tests ====================

    #[test]
    fn test_access_check_result_serialization() {
        let result = AccessCheckResult {
            allowed: true,
            require_mfa: false,
            require_approval: true,
            max_session_duration: Some(3600),
        };
        let serialized = serialize(&result);
        let deserialized: AccessCheckResult = deserialize(&serialized);
        assert!(deserialized.allowed);
        assert!(!deserialized.require_mfa);
        assert!(deserialized.require_approval);
        assert_eq!(deserialized.max_session_duration, Some(3600));
    }

    #[test]
    fn test_access_request_check_access() {
        let req = AccessRequest::CheckAccess {
            user_id: 1,
            asset_group_id: 2,
            protocol: "ssh".to_string(),
        };
        let serialized = serialize(&req);
        let deserialized: AccessRequest = deserialize(&serialized);
        if let AccessRequest::CheckAccess {
            user_id,
            asset_group_id,
            protocol,
        } = deserialized
        {
            assert_eq!(user_id, 1);
            assert_eq!(asset_group_id, 2);
            assert_eq!(protocol, "ssh");
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_access_request_list_accessible_groups() {
        let page = IpcPageParams {
            limit: 10,
            offset: 0,
        };
        let req = AccessRequest::ListAccessibleGroups { user_id: 42, page };
        let serialized = serialize(&req);
        let deserialized: AccessRequest = deserialize(&serialized);
        if let AccessRequest::ListAccessibleGroups { user_id, page: p } = deserialized {
            assert_eq!(user_id, 42);
            assert_eq!(p.limit, 10);
            assert_eq!(p.offset, 0);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_access_request_create_rule() {
        let data = AccessRuleData {
            name: "Test Rule".to_string(),
            description: Some("desc".to_string()),
            user_group_id: 1,
            asset_group_id: 2,
            allowed_protocols: vec!["ssh".to_string(), "rdp".to_string()],
            valid_from: None,
            valid_until: None,
            require_mfa: true,
            require_approval: false,
            max_session_duration: Some(7200),
            is_active: true,
            priority: 10,
            mcp_allowed_tools: None,
            mcp_hitl_tools: None,
            mcp_require_plan_tools: None,
            mcp_drift_iam: "suspend_group".to_string(),
        };
        let req = AccessRequest::CreateAccessRule {
            data,
            actor_uuid: None,
        };
        let serialized = serialize(&req);
        let deserialized: AccessRequest = deserialize(&serialized);
        if let AccessRequest::CreateAccessRule { data, .. } = deserialized {
            assert_eq!(data.name, "Test Rule");
            assert_eq!(data.allowed_protocols.len(), 2);
            assert!(data.require_mfa);
            assert_eq!(data.mcp_drift_iam, "suspend_group");
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_access_request_all_variants_serialize() {
        let p = IpcPageParams {
            limit: 10,
            offset: 0,
        };
        let requests: Vec<AccessRequest> = vec![
            AccessRequest::CheckAccess {
                user_id: 1,
                asset_group_id: 1,
                protocol: "ssh".to_string(),
            },
            AccessRequest::CheckAccessMulti {
                user_id: 1,
                asset_group_ids: vec![1, 2],
                protocol: "ssh".to_string(),
            },
            AccessRequest::ListAccessibleGroups {
                user_id: 1,
                page: p,
            },
            AccessRequest::CreateAccessRule {
                data: AccessRuleData {
                    name: "r".to_string(),
                    description: None,
                    user_group_id: 1,
                    asset_group_id: 1,
                    allowed_protocols: vec![],
                    valid_from: None,
                    valid_until: None,
                    require_mfa: false,
                    require_approval: false,
                    max_session_duration: None,
                    is_active: true,
                    priority: 0,
                    mcp_allowed_tools: None,
                    mcp_hitl_tools: None,
                    mcp_require_plan_tools: None,
                    mcp_drift_iam: "suspend_group".to_string(),
                },
                actor_uuid: None,
            },
            AccessRequest::GetAccessRule {
                uuid: "u".to_string(),
            },
            AccessRequest::ListAccessRules { page: p },
            AccessRequest::UpdateAccessRule {
                uuid: "u".to_string(),
                data: AccessRuleData {
                    name: "r".to_string(),
                    description: None,
                    user_group_id: 1,
                    asset_group_id: 1,
                    allowed_protocols: vec![],
                    valid_from: None,
                    valid_until: None,
                    require_mfa: false,
                    require_approval: false,
                    max_session_duration: None,
                    is_active: true,
                    priority: 0,
                    mcp_allowed_tools: None,
                    mcp_hitl_tools: None,
                    mcp_require_plan_tools: None,
                    mcp_drift_iam: "suspend_group".to_string(),
                },
                actor_uuid: None,
                held: None,
            },
            AccessRequest::DeleteAccessRule {
                uuid: "u".to_string(),
                announced: None,
            },
            AccessRequest::CreateVaubanGroup {
                name: "g".to_string(),
                description: None,
            },
            AccessRequest::GetVaubanGroup {
                uuid: "u".to_string(),
            },
            AccessRequest::GetVaubanGroupById { id: 1 },
            AccessRequest::ListVaubanGroups { page: p },
            AccessRequest::UpdateVaubanGroup {
                uuid: "u".to_string(),
                name: "g".to_string(),
                description: None,
            },
            AccessRequest::DeleteVaubanGroup {
                uuid: "u".to_string(),
                announced: Vec::new(),
            },
            AccessRequest::AddGroupMember {
                group_id: 1,
                user_id: 1,
            },
            AccessRequest::RemoveGroupMember {
                group_id: 1,
                user_id: 1,
            },
            AccessRequest::ListGroupMembers {
                group_id: 1,
                page: p,
            },
            AccessRequest::ListUserGroups {
                user_id: 1,
                page: p,
            },
            AccessRequest::CreateAssetGroup {
                name: "ag".to_string(),
                slug: "ag".to_string(),
                description: None,
                color: "#000".to_string(),
                icon: "server".to_string(),
                actor_uuid: None,
            },
            AccessRequest::GetAssetGroup {
                uuid: "u".to_string(),
            },
            AccessRequest::ListAssetGroups {
                page: p,
                include_virtual: false,
            },
            AccessRequest::UpdateAssetGroup {
                uuid: "u".to_string(),
                name: "ag".to_string(),
                slug: "ag".to_string(),
                description: None,
                color: "#000".to_string(),
                icon: "server".to_string(),
                actor_uuid: None,
            },
            AccessRequest::DeleteAssetGroup {
                uuid: "u".to_string(),
                announced: Vec::new(),
            },
            AccessRequest::ListUserGroupOptions { page: p },
            AccessRequest::ListAssetGroupOptions {
                page: p,
                include_virtual: false,
            },
        ];
        assert_eq!(requests.len(), 25);
        for req in requests {
            let serialized = serialize(&req);
            let _: AccessRequest = deserialize(&serialized);
        }
    }

    #[test]
    fn test_access_response_all_variants_serialize() {
        let responses: Vec<AccessResponse> = vec![
            AccessResponse::AccessChecked(AccessCheckResult {
                allowed: true,
                require_mfa: false,
                require_approval: false,
                max_session_duration: None,
            }),
            AccessResponse::AccessCheckedMulti(vec![AccessCheckResultEntry {
                asset_group_id: 1,
                result: AccessCheckResult {
                    allowed: true,
                    require_mfa: false,
                    require_approval: false,
                    max_session_duration: None,
                },
            }]),
            AccessResponse::AccessibleGroupsPage(IpcPage {
                items: vec![AccessibleGroupEntry {
                    asset_group_id: 1,
                    protocols: vec!["ssh".to_string()],
                }],
                has_more: false,
            }),
            AccessResponse::AccessRule(Ok(AccessRuleInfo {
                uuid: "u".to_string(),
                name: "r".to_string(),
                description: None,
                user_group_id: 1,
                user_group_uuid: "ug-uuid".to_string(),
                user_group_name: "ug".to_string(),
                asset_group_id: 1,
                asset_group_uuid: "ag-uuid".to_string(),
                asset_group_name: "ag".to_string(),
                allowed_protocols: vec![],
                valid_from: None,
                valid_until: None,
                require_mfa: false,
                require_approval: false,
                max_session_duration: None,
                is_active: true,
                priority: 0,
                created_at: "now".to_string(),
                updated_at: "now".to_string(),
                mcp_allowed_tools: None,
                mcp_hitl_tools: None,
                mcp_require_plan_tools: None,
                mcp_drift_iam: "suspend_group".to_string(),
            })),
            AccessResponse::AccessRulePage(IpcPage {
                items: vec![],
                has_more: false,
            }),
            AccessResponse::VaubanGroup(Ok(VaubanGroupInfo {
                id: 1,
                uuid: "u".to_string(),
                name: "g".to_string(),
                description: None,
                source: "local".to_string(),
                external_id: None,
                created_at: "now".to_string(),
                updated_at: "now".to_string(),
                last_synced: None,
                member_count: 5,
            })),
            AccessResponse::VaubanGroupPage(IpcPage {
                items: vec![],
                has_more: false,
            }),
            AccessResponse::MemberListPage(IpcPage {
                items: vec![1, 2, 3],
                has_more: false,
            }),
            AccessResponse::UserGroupPage(IpcPage {
                items: vec![],
                has_more: false,
            }),
            AccessResponse::AssetGroup(Ok(AssetGroupInfo {
                id: 1,
                uuid: "u".to_string(),
                name: "ag".to_string(),
                slug: "ag".to_string(),
                description: None,
                color: "#000".to_string(),
                icon: "server".to_string(),
                created_at: "now".to_string(),
                updated_at: "now".to_string(),
                kind: ASSET_GROUP_KIND_STATIC.to_string(),
            })),
            AccessResponse::AssetGroupPage(IpcPage {
                items: vec![],
                has_more: false,
            }),
            AccessResponse::UserGroupOptionsPage(IpcPage {
                items: vec![],
                has_more: false,
            }),
            AccessResponse::AssetGroupOptionsPage(IpcPage {
                items: vec![],
                has_more: false,
            }),
            AccessResponse::Ok,
            AccessResponse::Deleted(Ok(())),
            AccessResponse::Error("err".to_string()),
        ];
        assert_eq!(responses.len(), 16);
        for resp in responses {
            let serialized = serialize(&resp);
            let _: AccessResponse = deserialize(&serialized);
        }
    }

    /// Extract the bincode variant discriminant (first byte for indices < 251).
    fn bincode_variant_index(bytes: &[u8]) -> u8 {
        bytes[0]
    }

    /// Bincode encodes enum variants by ordinal index.
    /// Inserting a variant in the middle shifts all subsequent indices,
    /// breaking wire compatibility between different builds.
    /// New variants MUST be appended at the END of the enum.
    #[test]
    fn test_access_request_bincode_variant_indices_stable() {
        let p = IpcPageParams {
            limit: 10,
            offset: 0,
        };
        let dummy_data = AccessRuleData {
            name: "r".into(),
            description: None,
            user_group_id: 1,
            asset_group_id: 1,
            allowed_protocols: vec![],
            valid_from: None,
            valid_until: None,
            require_mfa: false,
            require_approval: false,
            max_session_duration: None,
            is_active: true,
            priority: 0,
            mcp_allowed_tools: None,
            mcp_hitl_tools: None,
            mcp_require_plan_tools: None,
            mcp_drift_iam: "suspend_group".to_string(),
        };
        let expected: Vec<(&str, u8, AccessRequest)> = vec![
            (
                "CheckAccess",
                0,
                AccessRequest::CheckAccess {
                    user_id: 1,
                    asset_group_id: 1,
                    protocol: "ssh".into(),
                },
            ),
            (
                "ListAccessibleGroups",
                1,
                AccessRequest::ListAccessibleGroups {
                    user_id: 1,
                    page: p,
                },
            ),
            (
                "CreateAccessRule",
                2,
                AccessRequest::CreateAccessRule {
                    data: dummy_data.clone(),
                    actor_uuid: None,
                },
            ),
            (
                "GetAccessRule",
                3,
                AccessRequest::GetAccessRule { uuid: "u".into() },
            ),
            (
                "ListAccessRules",
                4,
                AccessRequest::ListAccessRules { page: p },
            ),
            (
                "UpdateAccessRule",
                5,
                AccessRequest::UpdateAccessRule {
                    uuid: "u".into(),
                    data: dummy_data,
                    actor_uuid: None,
                    held: None,
                },
            ),
            (
                "DeleteAccessRule",
                6,
                AccessRequest::DeleteAccessRule {
                    uuid: "u".into(),
                    announced: None,
                },
            ),
            (
                "CreateVaubanGroup",
                7,
                AccessRequest::CreateVaubanGroup {
                    name: "g".into(),
                    description: None,
                },
            ),
            (
                "GetVaubanGroup",
                8,
                AccessRequest::GetVaubanGroup { uuid: "u".into() },
            ),
            (
                "GetVaubanGroupById",
                9,
                AccessRequest::GetVaubanGroupById { id: 1 },
            ),
            (
                "ListVaubanGroups",
                10,
                AccessRequest::ListVaubanGroups { page: p },
            ),
            (
                "UpdateVaubanGroup",
                11,
                AccessRequest::UpdateVaubanGroup {
                    uuid: "u".into(),
                    name: "g".into(),
                    description: None,
                },
            ),
            (
                "DeleteVaubanGroup",
                12,
                AccessRequest::DeleteVaubanGroup {
                    uuid: "u".into(),
                    announced: Vec::new(),
                },
            ),
            (
                "AddGroupMember",
                13,
                AccessRequest::AddGroupMember {
                    group_id: 1,
                    user_id: 1,
                },
            ),
            (
                "RemoveGroupMember",
                14,
                AccessRequest::RemoveGroupMember {
                    group_id: 1,
                    user_id: 1,
                },
            ),
            (
                "ListGroupMembers",
                15,
                AccessRequest::ListGroupMembers {
                    group_id: 1,
                    page: p,
                },
            ),
            (
                "ListUserGroups",
                16,
                AccessRequest::ListUserGroups {
                    user_id: 1,
                    page: p,
                },
            ),
            (
                "CreateAssetGroup",
                17,
                AccessRequest::CreateAssetGroup {
                    name: "ag".into(),
                    slug: "ag".into(),
                    description: None,
                    color: "#000".into(),
                    icon: "server".into(),
                    actor_uuid: None,
                },
            ),
            (
                "GetAssetGroup",
                18,
                AccessRequest::GetAssetGroup { uuid: "u".into() },
            ),
            (
                "ListAssetGroups",
                19,
                AccessRequest::ListAssetGroups {
                    page: p,
                    include_virtual: false,
                },
            ),
            (
                "UpdateAssetGroup",
                20,
                AccessRequest::UpdateAssetGroup {
                    uuid: "u".into(),
                    name: "ag".into(),
                    slug: "ag".into(),
                    description: None,
                    color: "#000".into(),
                    icon: "server".into(),
                    actor_uuid: None,
                },
            ),
            (
                "DeleteAssetGroup",
                21,
                AccessRequest::DeleteAssetGroup {
                    uuid: "u".into(),
                    announced: Vec::new(),
                },
            ),
            (
                "ListUserGroupOptions",
                22,
                AccessRequest::ListUserGroupOptions { page: p },
            ),
            (
                "ListAssetGroupOptions",
                23,
                AccessRequest::ListAssetGroupOptions {
                    page: p,
                    include_virtual: false,
                },
            ),
            (
                "CheckAccessMulti",
                24,
                AccessRequest::CheckAccessMulti {
                    user_id: 1,
                    asset_group_ids: vec![1],
                    protocol: "ssh".into(),
                },
            ),
            (
                "CheckAccessByUuid",
                25,
                AccessRequest::CheckAccessByUuid {
                    user_uuid: "u".into(),
                    asset_uuid: "a".into(),
                    protocol: "ssh".into(),
                },
            ),
        ];
        for (name, idx, variant) in &expected {
            let bytes = serialize(variant);
            let actual = bincode_variant_index(&bytes);
            assert_eq!(
                actual, *idx,
                "AccessRequest::{name} has bincode index {actual} but expected {idx}. \
                 New variants MUST be appended at the END of the enum to preserve wire compatibility."
            );
        }
    }

    #[test]
    fn test_access_response_bincode_variant_indices_stable() {
        let empty_page_i32: IpcPage<i32> = IpcPage {
            items: vec![],
            has_more: false,
        };
        let empty_page_vg: IpcPage<VaubanGroupInfo> = IpcPage {
            items: vec![],
            has_more: false,
        };
        let empty_page_ag: IpcPage<AssetGroupInfo> = IpcPage {
            items: vec![],
            has_more: false,
        };
        let empty_page_ri: IpcPage<AccessRuleInfo> = IpcPage {
            items: vec![],
            has_more: false,
        };
        let empty_page_go: IpcPage<GroupOption> = IpcPage {
            items: vec![],
            has_more: false,
        };
        let empty_page_ae: IpcPage<AccessibleGroupEntry> = IpcPage {
            items: vec![],
            has_more: false,
        };

        let expected: Vec<(&str, u8, AccessResponse)> = vec![
            (
                "AccessChecked",
                0,
                AccessResponse::AccessChecked(AccessCheckResult {
                    allowed: false,
                    require_mfa: false,
                    require_approval: false,
                    max_session_duration: None,
                }),
            ),
            (
                "AccessibleGroupsPage",
                1,
                AccessResponse::AccessibleGroupsPage(empty_page_ae),
            ),
            ("AccessRule", 2, AccessResponse::AccessRule(Err("e".into()))),
            (
                "AccessRulePage",
                3,
                AccessResponse::AccessRulePage(empty_page_ri),
            ),
            (
                "VaubanGroup",
                4,
                AccessResponse::VaubanGroup(Err("e".into())),
            ),
            (
                "VaubanGroupPage",
                5,
                AccessResponse::VaubanGroupPage(empty_page_vg),
            ),
            (
                "MemberListPage",
                6,
                AccessResponse::MemberListPage(empty_page_i32),
            ),
            (
                "UserGroupPage",
                7,
                AccessResponse::UserGroupPage(IpcPage {
                    items: vec![],
                    has_more: false,
                }),
            ),
            ("AssetGroup", 8, AccessResponse::AssetGroup(Err("e".into()))),
            (
                "AssetGroupPage",
                9,
                AccessResponse::AssetGroupPage(empty_page_ag),
            ),
            (
                "UserGroupOptionsPage",
                10,
                AccessResponse::UserGroupOptionsPage(empty_page_go.clone()),
            ),
            (
                "AssetGroupOptionsPage",
                11,
                AccessResponse::AssetGroupOptionsPage(empty_page_go),
            ),
            ("Ok", 12, AccessResponse::Ok),
            ("Deleted", 13, AccessResponse::Deleted(Ok(()))),
            ("Error", 14, AccessResponse::Error("e".into())),
            (
                "AccessCheckedMulti",
                15,
                AccessResponse::AccessCheckedMulti(vec![]),
            ),
        ];
        for (name, idx, variant) in &expected {
            let bytes = serialize(variant);
            let actual = bincode_variant_index(&bytes);
            assert_eq!(
                actual, *idx,
                "AccessResponse::{name} has bincode index {actual} but expected {idx}. \
                 New variants MUST be appended at the END of the enum to preserve wire compatibility."
            );
        }
    }

    #[test]
    fn test_message_access_request_roundtrip() {
        let msg = Message::AccessRequest {
            request_id: 3000,
            request: AccessRequest::CheckAccess {
                user_id: 5,
                asset_group_id: 10,
                protocol: "rdp".to_string(),
            },
        };
        assert_eq!(msg.request_id(), Some(3000));
        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::AccessRequest {
            request_id,
            request,
        } = deserialized
        {
            assert_eq!(request_id, 3000);
            if let AccessRequest::CheckAccess { user_id, .. } = request {
                assert_eq!(user_id, 5);
            } else {
                panic!("Wrong inner variant");
            }
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_access_response_roundtrip() {
        let msg = Message::AccessResponse {
            request_id: 3001,
            response: AccessResponse::AccessChecked(AccessCheckResult {
                allowed: true,
                require_mfa: true,
                require_approval: false,
                max_session_duration: Some(1800),
            }),
        };
        assert_eq!(msg.request_id(), Some(3001));
        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::AccessResponse {
            response: AccessResponse::AccessChecked(result),
            ..
        } = deserialized
        {
            assert!(result.allowed);
            assert!(result.require_mfa);
            assert_eq!(result.max_session_duration, Some(1800));
        } else {
            panic!("Wrong variant");
        }
    }

    /// Policy eval 3→2: SessionTokenIssued carries MFA/JIT/duration
    /// constraint bits alongside the token payload.
    #[test]
    fn test_session_token_issued_wire_roundtrip_with_constraints() {
        let msg = Message::AccessResponse {
            request_id: 3002,
            response: AccessResponse::SessionTokenIssued {
                token: vec![0xde, 0xad, 0xbe, 0xef],
                require_mfa: true,
                require_approval: true,
                max_session_duration: Some(3600),
                effective_tools: Some(vec!["read_file".to_string()]),
            },
        };
        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        match deserialized {
            Message::AccessResponse {
                request_id: 3002,
                response:
                    AccessResponse::SessionTokenIssued {
                        token,
                        require_mfa,
                        require_approval,
                        max_session_duration,
                        effective_tools,
                    },
            } => {
                assert_eq!(token, vec![0xde, 0xad, 0xbe, 0xef]);
                assert!(require_mfa);
                assert!(require_approval);
                assert_eq!(max_session_duration, Some(3600));
                assert_eq!(
                    effective_tools.as_deref(),
                    Some(["read_file".to_string()].as_slice())
                );
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    // ==================== Admin Command Message Tests ====================

    #[test]
    fn test_admin_command_create_user() {
        let cmd = AdminCommand::CreateUser {
            username: "admin".to_string(),
            email: "admin@test.com".to_string(),
            password_hash: "argon2:hash".to_string(),
            is_superuser: true,
            is_staff: true,
        };
        let serialized = serialize(&cmd);
        let deserialized: AdminCommand = deserialize(&serialized);
        if let AdminCommand::CreateUser {
            username,
            is_superuser,
            ..
        } = deserialized
        {
            assert_eq!(username, "admin");
            assert!(is_superuser);
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_admin_command_all_variants_serialize() {
        let commands: Vec<AdminCommand> = vec![
            AdminCommand::CreateUser {
                username: "u".to_string(),
                email: "e@e".to_string(),
                password_hash: "h".to_string(),
                is_superuser: false,
                is_staff: false,
            },
            AdminCommand::ResetPassword {
                username: "u".to_string(),
                password_hash: "h".to_string(),
            },
            AdminCommand::ResetMfa {
                username: "u".to_string(),
            },
            AdminCommand::ListUnencryptedSecrets,
            AdminCommand::UpdateUserMfaSecret {
                user_id: 1,
                encrypted_secret: "s".to_string(),
            },
            AdminCommand::UpdateAssetConnectionConfig {
                asset_id: 1,
                encrypted_config: "c".to_string(),
            },
            AdminCommand::SeedUsers { users: vec![] },
            AdminCommand::SeedAssets { assets: vec![] },
            AdminCommand::SeedSessions { sessions: vec![] },
        ];
        assert_eq!(commands.len(), 9);
        for cmd in commands {
            let serialized = serialize(&cmd);
            let _: AdminCommand = deserialize(&serialized);
        }
    }

    #[test]
    fn test_admin_response_all_variants_serialize() {
        let responses: Vec<AdminResponse> = vec![
            AdminResponse::Ok,
            AdminResponse::Created {
                uuid: "uuid-123".to_string(),
            },
            AdminResponse::UnencryptedSecrets(vec![UnencryptedSecretEntry {
                entry_type: "mfa".to_string(),
                id: 1,
                value: "secret".to_string(),
            }]),
            AdminResponse::Error("something failed".to_string()),
        ];
        assert_eq!(responses.len(), 4);
        for resp in responses {
            let serialized = serialize(&resp);
            let _: AdminResponse = deserialize(&serialized);
        }
    }

    #[test]
    fn test_message_admin_command_roundtrip() {
        let msg = Message::AdminCommand {
            request_id: 4000,
            command: AdminCommand::ResetPassword {
                username: "alice".to_string(),
                password_hash: "argon2:newhash".to_string(),
            },
        };
        assert_eq!(msg.request_id(), Some(4000));
        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::AdminCommand {
            request_id,
            command,
        } = deserialized
        {
            assert_eq!(request_id, 4000);
            if let AdminCommand::ResetPassword { username, .. } = command {
                assert_eq!(username, "alice");
            } else {
                panic!("Wrong inner variant");
            }
        } else {
            panic!("Wrong variant");
        }
    }

    #[test]
    fn test_message_admin_response_roundtrip() {
        let msg = Message::AdminResponse {
            request_id: 4001,
            response: AdminResponse::Created {
                uuid: "new-uuid".to_string(),
            },
        };
        assert_eq!(msg.request_id(), Some(4001));
        let serialized = serialize(&msg);
        let deserialized: Message = deserialize(&serialized);
        if let Message::AdminResponse {
            response: AdminResponse::Created { uuid },
            ..
        } = deserialized
        {
            assert_eq!(uuid, "new-uuid");
        } else {
            panic!("Wrong variant");
        }
    }
}
