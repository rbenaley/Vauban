//! The label a secret of an MCP asset carries inside its ciphertext.
//!
//! MCP secrets live in a vault domain of their own
//! ([`crate::asset_secret::DOMAIN_MCP`]), but the vault does not know whose
//! secret it opens. So vauban-web encrypts, with the secret, the asset it belongs to and what
//! it is for, and vauban-proxy-mcp compares both with the session its
//! token names once the vault opened the text, before anything is sent or
//! signed.
//!
//! The label is inside the encrypted text on purpose: a compromised web
//! can write any ciphertext in the database but cannot open an SSH
//! password to put an MCP asset's label on it.
//!
//! Format, version 1 (frozen):
//!
//! ```text
//! vauban-mcp-secret:v1:<bearer|identity_key>:<asset uuid>:<secret>
//! ```
//!
//! No field before the secret can hold a `:`, and the secret is everything
//! after the fifth one, so a labelled text reads in one way only.

use zeroize::Zeroizing;

/// First bytes of every labelled secret, whatever the version.
pub const LABEL_MAGIC: &str = "vauban-mcp-secret:";

/// The version this code writes, and the only one it reads.
pub const LABEL_VERSION: &str = "v1";

/// What a secret of an MCP asset is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpSecretKind {
    /// Sent to the MCP server as `Authorization: Bearer`.
    Bearer,
    /// The composite seed (ML-DSA-65 and Ed25519) that signs the identity of
    /// a visit.
    IdentityKey,
}

impl McpSecretKind {
    /// The name the label, and the audit, give the kind.
    pub fn as_str(self) -> &'static str {
        match self {
            McpSecretKind::Bearer => "bearer",
            McpSecretKind::IdentityKey => "identity_key",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        [McpSecretKind::Bearer, McpSecretKind::IdentityKey]
            .into_iter()
            .find(|k| k.as_str() == name)
    }
}

/// Why an opened text is not the secret expected. Never holds the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LabelError {
    /// No label: an SSH, RDP or SQL secret, or an MCP one saved before
    /// labels existed.
    Unlabelled,
    /// It starts like a label but cannot be read (unknown version or kind,
    /// a UUID that is not canonical, no secret).
    Unreadable,
    /// The secret of another asset.
    OtherAsset,
    /// The other secret of this asset.
    WrongKind,
}

/// Whether `uuid` is written in its canonical form (lowercase, hyphenated,
/// 36 characters), as web and the proxy name assets: one asset, one label.
pub fn is_canonical_uuid(uuid: &str) -> bool {
    uuid.len() == 36
        && uuid.bytes().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => matches!(c, b'0'..=b'9' | b'a'..=b'f'),
        })
}

/// `secret` with its label, ready to be encrypted. `None` when the UUID is
/// not canonical or the secret is empty: neither would ever be accepted.
pub fn label(kind: McpSecretKind, asset_uuid: &str, secret: &str) -> Option<Zeroizing<String>> {
    if !is_canonical_uuid(asset_uuid) || secret.is_empty() {
        return None;
    }
    Some(write(
        LABEL_MAGIC,
        LABEL_VERSION,
        kind.as_str(),
        asset_uuid,
        secret,
    ))
}

/// `<magic><version>:<kind>:<asset uuid>:<secret>`.
pub(crate) fn write(
    magic: &str,
    version: &str,
    kind: &str,
    asset_uuid: &str,
    secret: &str,
) -> Zeroizing<String> {
    // Sized up front: growing would leave a copy of the secret behind.
    let size = magic.len() + version.len() + kind.len() + asset_uuid.len() + 3;
    let mut text = Zeroizing::new(String::with_capacity(size + secret.len()));
    for part in [magic, version, ":", kind, ":", asset_uuid, ":", secret] {
        text.push_str(part);
    }
    text
}

/// The kind, the asset and the secret [`write`] wrote.
pub(crate) fn read<'a>(
    opened: &'a str,
    magic: &str,
    version: &str,
) -> Result<(&'a str, &'a str, &'a str), LabelError> {
    let rest = opened.strip_prefix(magic).ok_or(LabelError::Unlabelled)?;
    let mut parts = rest.splitn(4, ':');
    let (Some(named_version), Some(kind), Some(asset), Some(secret)) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(LabelError::Unreadable);
    };
    if named_version != version || !is_canonical_uuid(asset) || secret.is_empty() {
        return Err(LabelError::Unreadable);
    }
    Ok((kind, asset, secret))
}

/// The secret in `opened`, when its label names this asset and this kind.
pub fn unlabel<'a>(
    opened: &'a str,
    kind: McpSecretKind,
    asset_uuid: &str,
) -> Result<&'a str, LabelError> {
    let (named_kind, named_asset, secret) = read(opened, LABEL_MAGIC, LABEL_VERSION)?;
    let named_kind = McpSecretKind::parse(named_kind).ok_or(LabelError::Unreadable)?;
    if named_asset != asset_uuid {
        return Err(LabelError::OtherAsset);
    }
    if named_kind != kind {
        return Err(LabelError::WrongKind);
    }
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::McpSecretKind::{Bearer, IdentityKey};
    use super::*;

    const A: &str = "0f6c2a8e-1b2d-4c3e-9f4a-5b6c7d8e9f01";
    const B: &str = "7a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";

    /// Wire: every stored MCP secret holds these bytes; a change makes
    /// them all unreadable.
    #[test]
    fn the_label_is_frozen() {
        assert_eq!(
            label(Bearer, A, "sk-1").unwrap().as_str(),
            "vauban-mcp-secret:v1:bearer:0f6c2a8e-1b2d-4c3e-9f4a-5b6c7d8e9f01:sk-1"
        );
        assert_eq!(
            label(IdentityKey, A, "c2VlZA==").unwrap().as_str(),
            "vauban-mcp-secret:v1:identity_key:0f6c2a8e-1b2d-4c3e-9f4a-5b6c7d8e9f01:c2VlZA=="
        );
    }

    #[test]
    fn a_labelled_secret_opens_for_its_asset_and_kind_only() {
        let text = label(Bearer, A, "a:b::c ").unwrap();
        assert_eq!(unlabel(&text, Bearer, A), Ok("a:b::c "));
        assert_eq!(unlabel(&text, Bearer, B), Err(LabelError::OtherAsset));
        assert_eq!(unlabel(&text, IdentityKey, A), Err(LabelError::WrongKind));
        // Both wrong: the asset is what matters first.
        assert_eq!(unlabel(&text, IdentityKey, B), Err(LabelError::OtherAsset));
        // An asset id the session wrote otherwise is another asset.
        let upper = A.to_ascii_uppercase();
        assert_eq!(unlabel(&text, Bearer, &upper), Err(LabelError::OtherAsset));
    }

    #[test]
    fn attack_a_text_without_a_label_is_never_a_secret() {
        let inside = format!("x{}", label(Bearer, A, "s").unwrap().as_str());
        for text in ["", "root-password", "vauban-mcp-secret", A, &inside] {
            assert_eq!(
                unlabel(text, Bearer, A),
                Err(LabelError::Unlabelled),
                "{text}"
            );
        }
    }

    #[test]
    fn a_label_that_cannot_be_read_is_refused() {
        let upper = A.to_ascii_uppercase();
        let short = &A[..35];
        for rest in [
            String::new(),
            "v1".into(),
            format!("v1:bearer:{A}"),
            format!("v1:bearer:{A}:"),
            format!("v2:bearer:{A}:s"),
            format!("V1:bearer:{A}:s"),
            format!(":bearer:{A}:s"),
            format!("v1:Bearer:{A}:s"),
            format!("v1::{A}:s"),
            format!("v1:bearer:{upper}:s"),
            format!("v1:bearer:{short}:s"),
            "v1:bearer::s".into(),
        ] {
            assert_eq!(
                unlabel(&format!("{LABEL_MAGIC}{rest}"), Bearer, A),
                Err(LabelError::Unreadable),
                "{rest}"
            );
        }
    }

    #[test]
    fn what_could_never_be_accepted_is_not_labelled() {
        assert!(label(Bearer, A, "").is_none());
        for uuid in [
            "",
            "asset-1",
            &A.to_ascii_uppercase(),
            &A.replace('-', ""),
            &A.replace('-', "_"),
            &format!("{A}0"),
            "0f6c2a8g-1b2d-4c3e-9f4a-5b6c7d8e9f01",
        ] {
            assert!(!is_canonical_uuid(uuid), "{uuid}");
            assert!(label(Bearer, uuid, "s").is_none(), "{uuid}");
        }
    }
}
