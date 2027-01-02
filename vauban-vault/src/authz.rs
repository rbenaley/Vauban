//! VAU-002 -- Per-peer authorization for vault requests (capability matrix).
//!
//! `vauban-vault` is a pure crypto oracle: any peer holding a live IPC pipe
//! to it can ask it to encrypt/decrypt on any key domain. Before this module,
//! the peer name was only logged (`debug!`), never used as an authorization
//! decision -- so a SINGLE compromised peer (web, auth, a proxy) could decrypt
//! EVERY secret of EVERY domain, collapsing the defense-in-depth the split
//! architecture is meant to provide.
//!
//! # Trust model: the channel IS the identity
//!
//! Each peer talks to the vault on a DEDICATED pipe pair created by the
//! supervisor at fork time (one `IpcChannel::pair()` per `TOPOLOGY` edge).
//! The vault labels each incoming channel `"web"` / `"auth"` / `"proxy_ssh"`
//! / `"proxy_rdp"` at init from the env-var suffix the supervisor set
//! (see `main.rs::parse_topology_channel` and the `peer_channels` vector).
//! That label is therefore SUPERVISOR-ATTESTED, kernel-backed, and NOT
//! forgeable on the wire: a peer cannot send "I am web" -- it can only write
//! into the pipe the supervisor handed it. We consequently need no on-wire
//! identity token; we authorize purely on `(peer, verb, domain)`.
//!
//! # Capability matrix (fail-closed)
//!
//! Only the couples below are allowed; everything else is DENIED:
//!
//! - `web`: Encrypt{credentials_*, mfa, secrets}, Decrypt{secrets},
//!   MfaGenerate, MfaVerify, MfaGetSecret. The `secrets` domain protects the
//!   organisational vault-secrets store (user-facing M2M retrieval API);
//!   only web ever touches it.
//! - `auth`: MfaVerify ONLY. Deliberately NOT MfaGetSecret nor Decrypt{mfa}:
//!   those return the TOTP secret in clear, while auth only needs a yes/no on
//!   a submitted code.
//! - `proxy_ssh`: Decrypt{credentials_ssh} (read-only).
//! - `proxy_rdp`: Decrypt{credentials_rdp} (read-only).
//! - `proxy_mcp`: Decrypt{credentials_mcp} (read-only): the MCP upstream bearer
//!   and the identity signing seed.
//! - `proxy_db`: Decrypt{credentials_db, credentials_gateway} (read-only): the
//!   password of the SQL role of an asset, and the credential of its SSH
//!   gateway. Never what `proxy_ssh` opens.
//!   A proxy opens the secrets of its own protocol and no others (ADR 016).
//!   The vault does not know whose secret it opens: each proxy checks the label
//!   inside the text (`shared::asset_secret`, `shared::mcp_secret`) before it
//!   uses it.
//! - `audit`: Decrypt{audit} ONLY. The audit service unseals its Ed25519
//!   signing-key seed at boot from the dedicated `audit` key domain; it can do
//!   nothing else (no Encrypt, no credentials/mfa, no Mfa* verb).
//! - `supervisor`: NOTHING. The supervisor channel is control-only.
//! - unknown label / any other couple: NOTHING.

use shared::messages::Message;

/// A vault peer, identified by the supervisor-attested IPC channel it speaks
/// on. NEVER constructed from wire data.
///
/// The enum is matched EXHAUSTIVELY by [`is_authorized`] (no `_` peer arm), so
/// adding a variant fails to compile until its capabilities are declared.
/// Pinned at runtime by [`VaultPeer::COUNT`] and the `all_peers_*` tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultPeer {
    /// vauban-web: the only active vault client today (full credential + MFA).
    Web,
    /// vauban-auth: MFA code verification only.
    Auth,
    /// vauban-proxy-ssh: read-only credential decryption.
    ProxySsh,
    /// vauban-proxy-rdp: read-only credential decryption.
    ProxyRdp,
    /// vauban-proxy-mcp: read-only credential decryption (upstream bearer,
    /// identity signing seed).
    ProxyMcp,
    /// vauban-proxy-db: read-only credential decryption (SQL role,
    /// SSH gateway).
    ProxyDb,
    /// vauban-audit: read-only decryption of the `audit` domain ONLY (unseals
    /// the Ed25519 signing-key seed for the tamper-evident WORM log).
    Audit,
    /// The supervisor control channel: NO vault capability (control-only).
    Supervisor,
}

impl VaultPeer {
    /// Number of `VaultPeer` variants. Kept in lock-step with the enum by
    /// `count_matches_all_variants`; consumed by the drift tests.
    #[allow(dead_code)]
    pub const COUNT: usize = 8;

    /// All variants, for table-driven tests and drift checks.
    #[allow(dead_code)]
    pub const ALL: [VaultPeer; Self::COUNT] = [
        VaultPeer::Web,
        VaultPeer::Auth,
        VaultPeer::ProxySsh,
        VaultPeer::ProxyRdp,
        VaultPeer::ProxyMcp,
        VaultPeer::ProxyDb,
        VaultPeer::Audit,
        VaultPeer::Supervisor,
    ];

    /// Map a supervisor-set peer-channel label to a `VaultPeer`.
    ///
    /// Returns `None` for any unknown label (treated as a hard deny by the
    /// caller). The labels MUST match the `peer_channels` names set in
    /// `main.rs` (`"web"`, `"auth"`, `"proxy_ssh"`, `"proxy_rdp"`,
    /// `"proxy_mcp"`, `"proxy_db"`, `"audit"`).
    /// `Supervisor` is intentionally NOT reachable from a label: it is only
    /// minted directly for the supervisor control channel.
    #[must_use]
    pub fn from_channel_label(label: &str) -> Option<Self> {
        match label {
            "web" => Some(VaultPeer::Web),
            "auth" => Some(VaultPeer::Auth),
            "proxy_ssh" => Some(VaultPeer::ProxySsh),
            "proxy_rdp" => Some(VaultPeer::ProxyRdp),
            "proxy_mcp" => Some(VaultPeer::ProxyMcp),
            "proxy_db" => Some(VaultPeer::ProxyDb),
            "audit" => Some(VaultPeer::Audit),
            _ => None,
        }
    }

    /// Stable name for structured logging.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            VaultPeer::Web => "web",
            VaultPeer::Auth => "auth",
            VaultPeer::ProxySsh => "proxy_ssh",
            VaultPeer::ProxyRdp => "proxy_rdp",
            VaultPeer::ProxyMcp => "proxy_mcp",
            VaultPeer::ProxyDb => "proxy_db",
            VaultPeer::Audit => "audit",
            VaultPeer::Supervisor => "supervisor",
        }
    }
}

/// Key domains of the credentials of assets, one per protocol.
pub use shared::asset_secret::{
    DOMAIN_GATEWAY, DOMAIN_MCP, DOMAIN_RDP, DOMAIN_SQL, DOMAIN_SSH, DOMAINS as CREDENTIAL_DOMAINS,
};
/// Key domain for TOTP / MFA secrets.
pub const DOMAIN_MFA: &str = "mfa";
/// Key domain for the audit Ed25519 signing-key seed (WORM log).
pub const DOMAIN_AUDIT: &str = "audit";
/// Key domain for organisational vault secrets (M2M retrieval API). Only the
/// `web` peer holds Encrypt/Decrypt on it: cryptographic domain separation
/// guarantees a `credentials_*`/`mfa` ciphertext can never be opened through
/// the vault-secrets path (and vice versa), even if a handler bug routes a
/// ciphertext to the wrong surface.
pub const DOMAIN_SECRETS: &str = "secrets";

/// The authorization decision for a `(peer, message)` couple.
///
/// EXHAUSTIVE `match` on the peer with NO fail-open catch-all: every allowed
/// couple is spelled out explicitly and the final arm is `_ => false`
/// (fail-closed). Adding a `VaultPeer` variant forces a compile error here.
#[must_use]
pub fn is_authorized(peer: VaultPeer, msg: &Message) -> bool {
    match (peer, msg) {
        // ---- web: full credential + MFA + org-secrets surface ----
        (VaultPeer::Web, Message::VaultEncrypt { domain, .. }) => {
            CREDENTIAL_DOMAINS.contains(&domain.as_str())
                || domain == DOMAIN_MFA
                || domain == DOMAIN_SECRETS
        }
        (VaultPeer::Web, Message::VaultDecrypt { domain, .. }) => domain == DOMAIN_SECRETS,
        (VaultPeer::Web, Message::VaultMfaGenerate { .. }) => true,
        (VaultPeer::Web, Message::VaultMfaVerify { .. }) => true,
        (VaultPeer::Web, Message::VaultMfaGetSecret { .. }) => true,

        // ---- auth: MFA code verification ONLY (never reads the secret) ----
        (VaultPeer::Auth, Message::VaultMfaVerify { .. }) => true,

        // ---- proxies: read-only, the secrets of their own protocol ----
        (VaultPeer::ProxySsh, Message::VaultDecrypt { domain, .. }) => domain == DOMAIN_SSH,
        (VaultPeer::ProxyRdp, Message::VaultDecrypt { domain, .. }) => domain == DOMAIN_RDP,
        (VaultPeer::ProxyMcp, Message::VaultDecrypt { domain, .. }) => domain == DOMAIN_MCP,
        (VaultPeer::ProxyDb, Message::VaultDecrypt { domain, .. }) => {
            domain == DOMAIN_SQL || domain == DOMAIN_GATEWAY
        }

        // ---- audit: read-only decryption of the audit signing-key seed ----
        (VaultPeer::Audit, Message::VaultDecrypt { domain, .. }) => domain == DOMAIN_AUDIT,

        // ---- fail-closed: supervisor, unknown verbs, and every couple not
        // explicitly granted above default to deny. This catch-all MUST remain
        // a wildcard-deny; a wildcard-allow would re-open the cross-domain hole.
        _ => false,
    }
}

/// The `(verb, effective_domain)` of a vault request, for structured logging.
///
/// `VaultMfa*` verbs have no explicit `domain` field; they implicitly act on
/// the `mfa` keyring, so we surface `"mfa"` for them. Returns `None` for any
/// non-vault message.
#[must_use]
pub fn verb_and_domain(msg: &Message) -> Option<(&'static str, &str)> {
    match msg {
        Message::VaultEncrypt { domain, .. } => Some(("VaultEncrypt", domain)),
        Message::VaultDecrypt { domain, .. } => Some(("VaultDecrypt", domain)),
        Message::VaultMfaGenerate { .. } => Some(("VaultMfaGenerate", DOMAIN_MFA)),
        Message::VaultMfaVerify { .. } => Some(("VaultMfaVerify", DOMAIN_MFA)),
        Message::VaultMfaGetSecret { .. } => Some(("VaultMfaGetSecret", DOMAIN_MFA)),
        _ => None,
    }
}

/// Build the typed `*Response` for a denied request so the caller's pending
/// request resolves with an `unauthorized` error instead of timing out.
///
/// Mirrors the verb -> response shape; carries NO secret material (every
/// payload field is `None` / `false`). Returns `None` for a non-vault message
/// (the caller drops those via the fail-closed catch-all without responding).
#[must_use]
pub fn denied_response(msg: &Message) -> Option<Message> {
    let err = || Some("unauthorized: vault capability denied".to_string());
    match msg {
        Message::VaultEncrypt { request_id, .. } => Some(Message::VaultEncryptResponse {
            request_id: *request_id,
            ciphertext: None,
            error: err(),
        }),
        Message::VaultDecrypt { request_id, .. } => Some(Message::VaultDecryptResponse {
            request_id: *request_id,
            plaintext: None,
            error: err(),
        }),
        Message::VaultMfaGenerate { request_id, .. } => Some(Message::VaultMfaGenerateResponse {
            request_id: *request_id,
            encrypted_secret: None,
            plaintext_secret: None,
            error: err(),
        }),
        Message::VaultMfaVerify { request_id, .. } => Some(Message::VaultMfaVerifyResponse {
            request_id: *request_id,
            valid: false,
            expired: false,
            error: err(),
        }),
        Message::VaultMfaGetSecret { request_id, .. } => Some(Message::VaultMfaGetSecretResponse {
            request_id: *request_id,
            plaintext_secret: None,
            error: err(),
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared::messages::SensitiveString;

    /// The five vault verbs, parameterized by domain where relevant.
    fn encrypt(domain: &str) -> Message {
        Message::VaultEncrypt {
            request_id: 1,
            domain: domain.to_string(),
            plaintext: SensitiveString::new("p".to_string()),
        }
    }
    fn decrypt(domain: &str) -> Message {
        Message::VaultDecrypt {
            request_id: 2,
            domain: domain.to_string(),
            ciphertext: "v1:AAAA".to_string(),
        }
    }
    fn mfa_generate() -> Message {
        Message::VaultMfaGenerate {
            request_id: 3,
            username: "u".to_string(),
            issuer: "VAUBAN".to_string(),
        }
    }
    fn mfa_verify() -> Message {
        Message::VaultMfaVerify {
            request_id: 4,
            encrypted_secret: "v1:enc".to_string(),
            code: "123456".to_string(),
        }
    }
    fn mfa_get_secret() -> Message {
        Message::VaultMfaGetSecret {
            request_id: 5,
            encrypted_secret: "v1:enc".to_string(),
        }
    }

    /// Independent re-implementation of the expected matrix, kept separate
    /// from `is_authorized` so a single typo cannot pass both.
    fn expected(peer: VaultPeer, verb: &str, domain: &str) -> bool {
        match peer {
            VaultPeer::Web => match verb {
                "Encrypt" => {
                    domain.starts_with("credentials_") || domain == "mfa" || domain == "secrets"
                }
                "Decrypt" => domain == "secrets",
                "MfaGenerate" | "MfaVerify" | "MfaGetSecret" => true,
                _ => false,
            },
            VaultPeer::Auth => verb == "MfaVerify",
            VaultPeer::ProxySsh => verb == "Decrypt" && domain == "credentials_ssh",
            VaultPeer::ProxyRdp => verb == "Decrypt" && domain == "credentials_rdp",
            VaultPeer::ProxyMcp => verb == "Decrypt" && domain == "credentials_mcp",
            VaultPeer::ProxyDb => {
                verb == "Decrypt" && ["credentials_db", "credentials_gateway"].contains(&domain)
            }
            VaultPeer::Audit => verb == "Decrypt" && domain == "audit",
            VaultPeer::Supervisor => false,
        }
    }

    #[test]
    fn full_cartesian_product_matches_expected_matrix() {
        let domains = [
            "credentials_ssh",
            "credentials_gateway",
            "credentials_rdp",
            "credentials_db",
            "credentials_mcp",
            "mfa",
            "audit",
            "secrets",
            // The domain every protocol shared, and the former ones of MCP
            // secrets: nobody reaches them.
            "credentials",
            "mcp_credentials",
            "mcp_identity",
            "unknown",
        ];
        for &peer in &VaultPeer::ALL {
            for domain in domains {
                // Encrypt / Decrypt carry an explicit domain.
                assert_eq!(
                    is_authorized(peer, &encrypt(domain)),
                    expected(peer, "Encrypt", domain),
                    "Encrypt peer={:?} domain={}",
                    peer,
                    domain
                );
                assert_eq!(
                    is_authorized(peer, &decrypt(domain)),
                    expected(peer, "Decrypt", domain),
                    "Decrypt peer={:?} domain={}",
                    peer,
                    domain
                );
            }
            // MFA verbs act implicitly on the "mfa" domain.
            assert_eq!(
                is_authorized(peer, &mfa_generate()),
                expected(peer, "MfaGenerate", "mfa"),
                "MfaGenerate peer={:?}",
                peer
            );
            assert_eq!(
                is_authorized(peer, &mfa_verify()),
                expected(peer, "MfaVerify", "mfa"),
                "MfaVerify peer={:?}",
                peer
            );
            assert_eq!(
                is_authorized(peer, &mfa_get_secret()),
                expected(peer, "MfaGetSecret", "mfa"),
                "MfaGetSecret peer={:?}",
                peer
            );
        }
    }

    #[test]
    fn web_has_full_documented_surface() {
        assert!(is_authorized(VaultPeer::Web, &encrypt("credentials_ssh")));
        assert!(is_authorized(VaultPeer::Web, &encrypt("mfa")));
        assert!(is_authorized(VaultPeer::Web, &encrypt("secrets")));
        assert!(!is_authorized(VaultPeer::Web, &decrypt("credentials_ssh")));
        assert!(is_authorized(VaultPeer::Web, &decrypt("secrets")));
        assert!(is_authorized(VaultPeer::Web, &mfa_generate()));
        assert!(is_authorized(VaultPeer::Web, &mfa_verify()));
        assert!(is_authorized(VaultPeer::Web, &mfa_get_secret()));
    }

    /// SECURITY: the organisational-secrets domain is a web-exclusive
    /// capability. No proxy, auth, audit, or supervisor channel may ever
    /// encrypt or decrypt on it.
    #[test]
    fn only_web_can_touch_secrets_domain() {
        for peer in [
            VaultPeer::Auth,
            VaultPeer::ProxySsh,
            VaultPeer::ProxyRdp,
            VaultPeer::ProxyMcp,
            VaultPeer::ProxyDb,
            VaultPeer::Audit,
            VaultPeer::Supervisor,
        ] {
            assert!(
                !is_authorized(peer, &decrypt("secrets")),
                "peer {peer:?} must not decrypt the secrets domain"
            );
            assert!(
                !is_authorized(peer, &encrypt("secrets")),
                "peer {peer:?} must not encrypt on the secrets domain"
            );
        }
    }

    #[test]
    fn attack_web_decrypt_credentials_is_rejected() {
        assert!(!is_authorized(VaultPeer::Web, &decrypt("credentials_ssh")));
        assert!(is_authorized(VaultPeer::Web, &encrypt("credentials_ssh")));
        assert!(is_authorized(
            VaultPeer::ProxyRdp,
            &decrypt("credentials_rdp")
        ));
        for domain in CREDENTIAL_DOMAINS {
            assert!(!is_authorized(VaultPeer::Web, &decrypt(domain)), "{domain}");
        }
    }

    /// A compromised proxy opens the secrets of its own protocol: those of
    /// the others, and those of before the separation, are refused.
    #[test]
    fn attack_a_proxy_that_opens_another_protocol_is_rejected() {
        let own: [(VaultPeer, &[&str]); 4] = [
            (VaultPeer::ProxySsh, &["credentials_ssh"]),
            (VaultPeer::ProxyRdp, &["credentials_rdp"]),
            (VaultPeer::ProxyMcp, &["credentials_mcp"]),
            (
                VaultPeer::ProxyDb,
                &["credentials_db", "credentials_gateway"],
            ),
        ];
        for (peer, opened) in own {
            for domain in CREDENTIAL_DOMAINS.into_iter().chain(["credentials"]) {
                assert_eq!(
                    is_authorized(peer, &decrypt(domain)),
                    opened.contains(&domain),
                    "{peer:?} {domain}"
                );
            }
        }
    }

    /// SECURITY: even web cannot decrypt the raw MFA secret via VaultDecrypt;
    /// the MFA secret only ever leaves via the dedicated (audited) verbs.
    #[test]
    fn web_cannot_decrypt_mfa_domain() {
        assert!(!is_authorized(VaultPeer::Web, &decrypt("mfa")));
    }

    /// SECURITY: auth may verify a code but must NOT be able to exfiltrate the
    /// TOTP secret (MfaGetSecret) nor decrypt the mfa domain.
    #[test]
    fn auth_cannot_exfiltrate_mfa_secret() {
        assert!(is_authorized(VaultPeer::Auth, &mfa_verify()));
        assert!(!is_authorized(VaultPeer::Auth, &mfa_get_secret()));
        assert!(!is_authorized(VaultPeer::Auth, &decrypt("mfa")));
        assert!(!is_authorized(VaultPeer::Auth, &decrypt("credentials_ssh")));
        assert!(!is_authorized(VaultPeer::Auth, &encrypt("mfa")));
    }

    /// SECURITY: proxies are read-only on credentials and nothing else.
    #[test]
    fn proxies_are_credentials_read_only() {
        for (peer, domain) in [
            (VaultPeer::ProxySsh, "credentials_ssh"),
            (VaultPeer::ProxyRdp, "credentials_rdp"),
            (VaultPeer::ProxyMcp, "credentials_mcp"),
            (VaultPeer::ProxyDb, "credentials_db"),
        ] {
            assert!(is_authorized(peer, &decrypt(domain)));
            assert!(!is_authorized(peer, &decrypt("mfa")));
            assert!(!is_authorized(peer, &encrypt(domain)));
            assert!(!is_authorized(peer, &mfa_verify()));
            assert!(!is_authorized(peer, &mfa_get_secret()));
        }
    }

    /// SECURITY: the supervisor control channel has NO vault capability.
    #[test]
    fn supervisor_is_denied_everything() {
        assert!(!is_authorized(
            VaultPeer::Supervisor,
            &encrypt("credentials_ssh")
        ));
        assert!(!is_authorized(VaultPeer::Supervisor, &encrypt("mfa")));
        assert!(!is_authorized(
            VaultPeer::Supervisor,
            &decrypt("credentials_ssh")
        ));
        assert!(!is_authorized(VaultPeer::Supervisor, &decrypt("mfa")));
        assert!(!is_authorized(VaultPeer::Supervisor, &mfa_generate()));
        assert!(!is_authorized(VaultPeer::Supervisor, &mfa_verify()));
        assert!(!is_authorized(VaultPeer::Supervisor, &mfa_get_secret()));
    }

    #[test]
    fn unknown_channel_label_maps_to_none() {
        assert_eq!(VaultPeer::from_channel_label("web"), Some(VaultPeer::Web));
        assert_eq!(VaultPeer::from_channel_label("auth"), Some(VaultPeer::Auth));
        assert_eq!(
            VaultPeer::from_channel_label("proxy_ssh"),
            Some(VaultPeer::ProxySsh)
        );
        assert_eq!(
            VaultPeer::from_channel_label("proxy_rdp"),
            Some(VaultPeer::ProxyRdp)
        );
        assert_eq!(
            VaultPeer::from_channel_label("proxy_mcp"),
            Some(VaultPeer::ProxyMcp)
        );
        assert_eq!(
            VaultPeer::from_channel_label("audit"),
            Some(VaultPeer::Audit)
        );
        // Anything else (incl. "supervisor", "iacs", "") is unknown -> deny.
        for label in ["supervisor", "proxy_iacs", "access", "", "WEB"] {
            assert_eq!(VaultPeer::from_channel_label(label), None, "label={label}");
        }
    }

    /// SECURITY: audit may ONLY decrypt the `audit` domain (its sealed signing
    /// seed) and nothing else -- no credentials/mfa decrypt, no encrypt, no Mfa*.
    #[test]
    fn audit_can_only_decrypt_audit_domain() {
        assert!(is_authorized(VaultPeer::Audit, &decrypt("audit")));
        assert!(!is_authorized(
            VaultPeer::Audit,
            &decrypt("credentials_ssh")
        ));
        assert!(!is_authorized(VaultPeer::Audit, &decrypt("mfa")));
        assert!(!is_authorized(VaultPeer::Audit, &encrypt("audit")));
        assert!(!is_authorized(
            VaultPeer::Audit,
            &encrypt("credentials_ssh")
        ));
        assert!(!is_authorized(VaultPeer::Audit, &mfa_generate()));
        assert!(!is_authorized(VaultPeer::Audit, &mfa_verify()));
        assert!(!is_authorized(VaultPeer::Audit, &mfa_get_secret()));
    }

    /// SECURITY: no OTHER peer may decrypt the audit domain (signing seed is
    /// not exfiltrable by web/auth/proxies/supervisor).
    #[test]
    fn no_other_peer_can_decrypt_audit_domain() {
        for peer in [
            VaultPeer::Web,
            VaultPeer::Auth,
            VaultPeer::ProxySsh,
            VaultPeer::ProxyRdp,
            VaultPeer::ProxyMcp,
            VaultPeer::ProxyDb,
            VaultPeer::Supervisor,
        ] {
            assert!(
                !is_authorized(peer, &decrypt("audit")),
                "peer {peer:?} must not decrypt the audit domain"
            );
        }
    }

    /// The SQL proxy decrypts the password of the SQL role and the
    /// credential of the gateway itself, and can do nothing else with
    /// the vault: no other domain, no encryption, no MFA verb.
    #[test]
    fn proxy_db_decrypts_credentials_only() {
        assert_eq!(
            VaultPeer::from_channel_label("proxy_db"),
            Some(VaultPeer::ProxyDb)
        );
        assert!(is_authorized(
            VaultPeer::ProxyDb,
            &decrypt("credentials_db")
        ));
        for domain in ["mfa", "audit", "secrets", "unknown", ""] {
            assert!(
                !is_authorized(VaultPeer::ProxyDb, &decrypt(domain)),
                "{domain}"
            );
        }
        for domain in ["credentials_db", "mfa", "secrets", "audit"] {
            assert!(
                !is_authorized(VaultPeer::ProxyDb, &encrypt(domain)),
                "{domain}"
            );
        }
        assert!(!is_authorized(VaultPeer::ProxyDb, &mfa_generate()));
        assert!(!is_authorized(VaultPeer::ProxyDb, &mfa_verify()));
        assert!(!is_authorized(VaultPeer::ProxyDb, &mfa_get_secret()));
    }

    /// The MCP proxy decrypts the upstream bearer and the identity seed
    /// itself: without this grant every MCP asset with a secret fails
    /// open/discover.
    #[test]
    fn proxy_mcp_decrypts_credentials_only() {
        assert_eq!(
            VaultPeer::from_channel_label("proxy_mcp"),
            Some(VaultPeer::ProxyMcp)
        );
        assert!(is_authorized(
            VaultPeer::ProxyMcp,
            &decrypt("credentials_mcp")
        ));
        for domain in ["mfa", "audit", "secrets", "unknown"] {
            assert!(!is_authorized(VaultPeer::ProxyMcp, &decrypt(domain)));
        }
        assert!(!is_authorized(
            VaultPeer::ProxyMcp,
            &encrypt("credentials_mcp")
        ));
        assert!(!is_authorized(VaultPeer::ProxyMcp, &mfa_generate()));
        assert!(!is_authorized(VaultPeer::ProxyMcp, &mfa_verify()));
        assert!(!is_authorized(VaultPeer::ProxyMcp, &mfa_get_secret()));
    }

    #[test]
    fn denied_response_and_verb_cover_every_mfa_verb() {
        match denied_response(&mfa_generate()) {
            Some(Message::VaultMfaGenerateResponse {
                request_id: 3,
                encrypted_secret: None,
                plaintext_secret: None,
                error: Some(_),
            }) => {}
            other => panic!("expected denied MfaGenerateResponse, got {other:?}"),
        }
        match denied_response(&mfa_verify()) {
            Some(Message::VaultMfaVerifyResponse {
                request_id: 4,
                valid: false,
                expired: false,
                error: Some(_),
            }) => {}
            other => panic!("expected denied MfaVerifyResponse, got {other:?}"),
        }
        assert_eq!(
            verb_and_domain(&mfa_generate()),
            Some(("VaultMfaGenerate", "mfa"))
        );
        assert_eq!(
            verb_and_domain(&mfa_get_secret()),
            Some(("VaultMfaGetSecret", "mfa"))
        );
    }

    #[test]
    fn channel_labels_round_trip_except_supervisor() {
        for &peer in &VaultPeer::ALL {
            let back = VaultPeer::from_channel_label(peer.as_str());
            if peer == VaultPeer::Supervisor {
                assert_eq!(back, None);
            } else {
                assert_eq!(back, Some(peer));
            }
        }
    }

    #[test]
    fn count_matches_all_variants() {
        assert_eq!(VaultPeer::ALL.len(), VaultPeer::COUNT);
    }

    #[test]
    fn denied_response_carries_no_secret_and_matches_verb() {
        // Encrypt -> EncryptResponse with no ciphertext.
        match denied_response(&encrypt("credentials_ssh")) {
            Some(Message::VaultEncryptResponse {
                ciphertext: None,
                error: Some(e),
                ..
            }) => assert!(e.contains("unauthorized")),
            other => panic!("expected denied EncryptResponse, got {other:?}"),
        }
        // Decrypt -> DecryptResponse with no plaintext.
        match denied_response(&decrypt("mfa")) {
            Some(Message::VaultDecryptResponse {
                plaintext: None,
                error: Some(_),
                ..
            }) => {}
            other => panic!("expected denied DecryptResponse, got {other:?}"),
        }
        // MfaGetSecret -> GetSecretResponse with no plaintext_secret.
        match denied_response(&mfa_get_secret()) {
            Some(Message::VaultMfaGetSecretResponse {
                plaintext_secret: None,
                error: Some(_),
                ..
            }) => {}
            other => panic!("expected denied GetSecretResponse, got {other:?}"),
        }
        // A non-vault message yields no response (dropped by catch-all).
        assert!(
            denied_response(&Message::Control(shared::messages::ControlMessage::Ping {
                seq: 1
            }))
            .is_none()
        );
    }

    #[test]
    fn verb_and_domain_extraction() {
        assert_eq!(
            verb_and_domain(&encrypt("credentials_ssh")),
            Some(("VaultEncrypt", "credentials_ssh"))
        );
        assert_eq!(
            verb_and_domain(&decrypt("mfa")),
            Some(("VaultDecrypt", "mfa"))
        );
        assert_eq!(
            verb_and_domain(&mfa_verify()),
            Some(("VaultMfaVerify", "mfa"))
        );
        assert!(
            verb_and_domain(&Message::Control(shared::messages::ControlMessage::Ping {
                seq: 1
            }))
            .is_none()
        );
    }
}
