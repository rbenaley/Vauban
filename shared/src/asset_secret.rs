//! Whose secret a credential of an asset is, and what it is for (ADR 016).
//!
//! Two walls stand between the secret of an asset and another use of it.
//!
//! **The domain.** Each protocol has a key domain of its own in the vault, and
//! the vault opens it for the proxy of that protocol alone. `vauban-web`
//! encrypts into all of them and opens none. An SSH secret is encrypted twice:
//! for `vauban-proxy-ssh`, and for `vauban-proxy-db`, which signs in to the
//! SSH gateway of a SQL asset. The SQL proxy thus never opens what the SSH
//! proxy opens, and a compromised SQL proxy is refused the rest.
//!
//! **The label.** The vault does not know whose secret it opens: a compromised
//! `vauban-web`, or whoever writes in the database, can move a ciphertext from
//! one asset to another. So the text that is encrypted names its asset and its
//! use, and the proxy compares both with the session its token names before it
//! uses the secret.
//!
//! **What neither stops.** The label names the asset, not where it is. Whoever
//! changes the address of an asset *and* the identity pinned for it has the
//! secret sent there: the pin is what protects a secret that moves, and the pin
//! is in the database too.
//!
//! Format, version 1 (frozen):
//!
//! ```text
//! vauban-asset-secret:v1:<use>:<asset uuid>:<secret>
//! ```
//!
//! The secrets of an MCP asset keep the label they had before
//! ([`crate::mcp_secret`]), in their own domain.

use crate::mcp_secret::{LabelError, is_canonical_uuid, read, write};
use zeroize::Zeroizing;

/// SSH credentials, for `vauban-proxy-ssh`.
pub const DOMAIN_SSH: &str = "credentials_ssh";
/// The same SSH credentials, for the SQL proxy, which reaches a SQL server
/// through an SSH gateway.
pub const DOMAIN_GATEWAY: &str = "credentials_gateway";
/// RDP passwords, for `vauban-proxy-rdp`.
pub const DOMAIN_RDP: &str = "credentials_rdp";
/// Passwords of SQL roles, for `vauban-proxy-db`.
pub const DOMAIN_SQL: &str = "credentials_db";
/// Upstream bearers and identity seeds, for `vauban-proxy-mcp`.
pub const DOMAIN_MCP: &str = "credentials_mcp";

/// Every domain of asset credentials.
pub const DOMAINS: [&str; 5] = [
    DOMAIN_SSH,
    DOMAIN_GATEWAY,
    DOMAIN_RDP,
    DOMAIN_SQL,
    DOMAIN_MCP,
];

/// The one domain every protocol shared before ADR 016. The running vault does
/// not know it any more: only the offline migration reads it.
pub const FORMER_DOMAIN: &str = "credentials";

/// First bytes of every labelled secret, whatever the version.
pub const LABEL_MAGIC: &str = "vauban-asset-secret:";
/// The version this code writes, and the only one it reads.
pub const LABEL_VERSION: &str = "v1";

/// The key of `connection_config` that says its secrets follow ADR 016, and
/// its value. An asset that holds a secret without it was not migrated.
pub const FORMAT_KEY: &str = "credential_format";
pub const FORMAT: i64 = 2;

/// Every field of `connection_config` that may hold a secret of its asset.
pub const SECRET_FIELDS: [&str; 7] = [
    "password",
    "private_key",
    "passphrase",
    "identity_signing_key",
    "gateway_password",
    "gateway_private_key",
    "gateway_passphrase",
];

/// Whether the document holds a secret, readable or not.
#[cfg(feature = "asset-config")]
#[must_use]
pub fn has_a_secret(config: &serde_json::Value) -> bool {
    SECRET_FIELDS.iter().any(|field| {
        config
            .get(*field)
            .is_some_and(|v| !v.is_null() && v.as_str() != Some(""))
    })
}

/// Say of a document that its secrets follow ADR 016. One without a secret
/// says nothing. One rule for the web and for the migration: an asset that one
/// marks and the other does not would be migrated at every start.
#[cfg(feature = "asset-config")]
pub fn mark(config: &mut serde_json::Value) {
    let holds = has_a_secret(config);
    if let Some(obj) = config.as_object_mut() {
        if holds {
            obj.insert(FORMAT_KEY.to_string(), FORMAT.into());
        } else {
            obj.remove(FORMAT_KEY);
        }
    }
}

/// The fields of `connection_config` that hold an SSH credential, and the copy
/// of each for the SQL proxy ([`DOMAIN_GATEWAY`]).
pub const SSH_FIELDS: [(&str, &str, SecretUse); 3] = [
    ("password", "gateway_password", SecretUse::SshPassword),
    (
        "private_key",
        "gateway_private_key",
        SecretUse::SshPrivateKey,
    ),
    ("passphrase", "gateway_passphrase", SecretUse::SshPassphrase),
];

/// What a credential is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretUse {
    /// The password an administrator types to push a public key: used once and
    /// never stored. A stored password is no such password, so whoever asks
    /// the SSH proxy for a push cannot have it send a stored one.
    SshPushPassword,
    SshPassword,
    SshPrivateKey,
    SshPassphrase,
    RdpPassword,
    SqlPassword,
}

impl SecretUse {
    pub const ALL: [SecretUse; 6] = [
        SecretUse::SshPushPassword,
        SecretUse::SshPassword,
        SecretUse::SshPrivateKey,
        SecretUse::SshPassphrase,
        SecretUse::RdpPassword,
        SecretUse::SqlPassword,
    ];

    /// The name the label gives the use.
    pub const fn as_str(self) -> &'static str {
        match self {
            SecretUse::SshPushPassword => "ssh_push_password",
            SecretUse::SshPassword => "ssh_password",
            SecretUse::SshPrivateKey => "ssh_private_key",
            SecretUse::SshPassphrase => "ssh_passphrase",
            SecretUse::RdpPassword => "rdp_password",
            SecretUse::SqlPassword => "sql_password",
        }
    }
}

/// `secret` with its label, ready to be encrypted. `None` when the UUID is not
/// canonical or the secret is empty: neither would ever be accepted.
pub fn label(used_for: SecretUse, asset_uuid: &str, secret: &str) -> Option<Zeroizing<String>> {
    (is_canonical_uuid(asset_uuid) && !secret.is_empty()).then(|| {
        write(
            LABEL_MAGIC,
            LABEL_VERSION,
            used_for.as_str(),
            asset_uuid,
            secret,
        )
    })
}

/// The secret in `opened`, when its label names this asset and this use.
pub fn unlabel<'a>(
    opened: &'a str,
    used_for: SecretUse,
    asset_uuid: &str,
) -> Result<&'a str, LabelError> {
    let (named_use, named_asset, secret) = read(opened, LABEL_MAGIC, LABEL_VERSION)?;
    if !SecretUse::ALL.iter().any(|u| u.as_str() == named_use) {
        return Err(LabelError::Unreadable);
    }
    if named_asset != asset_uuid {
        return Err(LabelError::OtherAsset);
    }
    if named_use != used_for.as_str() {
        return Err(LabelError::WrongKind);
    }
    Ok(secret)
}

/// Why a proxy does not use a secret the vault opened. Says what to do and
/// nothing of the secret.
#[must_use]
pub fn refusal(error: LabelError) -> &'static str {
    match error {
        LabelError::Unlabelled | LabelError::Unreadable => {
            "the stored secret names no asset: enter it again"
        }
        LabelError::OtherAsset => "the stored secret is the one of another asset: refused",
        LabelError::WrongKind => "the stored secret is for another use: refused",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const A: &str = "00000000-0000-4000-8000-00000000000a";
    const B: &str = "00000000-0000-4000-8000-00000000000b";

    /// Wire: rows of every deployment hold these texts.
    #[test]
    fn wire_the_label_is_frozen() {
        let text = label(SecretUse::SshPassword, A, "p:w:d").unwrap();
        assert_eq!(
            text.as_str(),
            "vauban-asset-secret:v1:ssh_password:00000000-0000-4000-8000-00000000000a:p:w:d"
        );
        let names = SecretUse::ALL.map(SecretUse::as_str);
        assert_eq!(
            names,
            [
                "ssh_push_password",
                "ssh_password",
                "ssh_private_key",
                "ssh_passphrase",
                "rdp_password",
                "sql_password"
            ]
        );
        assert_eq!(
            DOMAINS,
            [
                "credentials_ssh",
                "credentials_gateway",
                "credentials_rdp",
                "credentials_db",
                "credentials_mcp"
            ]
        );
    }

    #[test]
    fn attack_a_secret_of_another_asset_or_use_is_rejected() {
        let text = label(SecretUse::SshPassword, A, "secret").unwrap();
        assert_eq!(unlabel(&text, SecretUse::SshPassword, A), Ok("secret"));
        assert_eq!(
            unlabel(&text, SecretUse::SshPassword, B),
            Err(LabelError::OtherAsset)
        );
        for other in SecretUse::ALL {
            if other == SecretUse::SshPassword {
                continue;
            }
            assert_eq!(unlabel(&text, other, A), Err(LabelError::WrongKind));
        }
        assert_eq!(
            unlabel("hunter2", SecretUse::SshPassword, A),
            Err(LabelError::Unlabelled)
        );
        for broken in [
            format!("{LABEL_MAGIC}v2:ssh_password:{A}:x"),
            format!("{LABEL_MAGIC}v1:root:{A}:x"),
            format!("{LABEL_MAGIC}v1:ssh_password:{}:x", A.to_uppercase()),
            format!("{LABEL_MAGIC}v1:ssh_password:{A}:"),
            format!("{LABEL_MAGIC}v1:ssh_password"),
        ] {
            assert_eq!(
                unlabel(&broken, SecretUse::SshPassword, A),
                Err(LabelError::Unreadable),
                "{broken}"
            );
        }
    }

    /// The label of an MCP secret is not the one of another protocol, nor the
    /// other way round.
    #[test]
    fn attack_an_mcp_secret_is_no_ssh_secret() {
        use crate::mcp_secret::{McpSecretKind, label as mcp_label, unlabel as mcp_unlabel};
        let mcp = mcp_label(McpSecretKind::Bearer, A, "token").unwrap();
        assert_eq!(
            unlabel(&mcp, SecretUse::SshPassword, A),
            Err(LabelError::Unlabelled)
        );
        let ssh = label(SecretUse::SshPassword, A, "token").unwrap();
        assert_eq!(
            mcp_unlabel(&ssh, McpSecretKind::Bearer, A),
            Err(LabelError::Unlabelled)
        );
    }

    #[test]
    fn nothing_is_labelled_for_nobody() {
        assert!(label(SecretUse::SqlPassword, "not-a-uuid", "x").is_none());
        assert!(label(SecretUse::SqlPassword, A, "").is_none());
    }

    proptest! {
        /// Whatever the secret, a label included, it is read back whole for
        /// its asset and its use, and for no other.
        #[test]
        fn prop_a_secret_is_read_for_its_asset_and_use_only(
            secret in "\\PC{1,80}",
            used in 0usize..6,
            read_as in 0usize..6,
            same_asset in any::<bool>(),
        ) {
            let text = label(SecretUse::ALL[used], A, &secret).unwrap();
            let asset = if same_asset { A } else { B };
            let read = unlabel(&text, SecretUse::ALL[read_as], asset);
            if same_asset && used == read_as {
                prop_assert_eq!(read, Ok(secret.as_str()));
            } else {
                prop_assert!(read.is_err());
            }
        }
    }
}
