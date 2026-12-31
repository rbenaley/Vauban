//! Property tests for the label of MCP secrets (`shared::mcp_secret`).

#![allow(clippy::unwrap_used)]

use proptest::prelude::*;
use shared::mcp_secret::{LabelError, McpSecretKind, label, unlabel};

fn kind() -> impl Strategy<Value = McpSecretKind> {
    prop::sample::select(vec![McpSecretKind::Bearer, McpSecretKind::IdentityKey])
}

fn asset() -> impl Strategy<Value = String> {
    "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
}

proptest! {
    /// Any secret (colons, line breaks, a label of its own) comes back
    /// whole for its asset and kind, and for no other.
    #[test]
    fn prop_a_secret_comes_back_whole_for_its_owner_only(
        secret in "(?s).{1,200}",
        a in asset(),
        b in asset(),
        k in kind(),
        nested in any::<bool>(),
    ) {
        prop_assume!(a != b);
        let secret = if nested { label(k, &b, &secret).unwrap().to_string() } else { secret };
        let text = label(k, &a, &secret).unwrap();
        for asked in [McpSecretKind::Bearer, McpSecretKind::IdentityKey] {
            let want = if asked == k { Ok(secret.as_str()) } else { Err(LabelError::WrongKind) };
            prop_assert_eq!(unlabel(&text, asked, &a), want);
            prop_assert_eq!(unlabel(&text, asked, &b), Err(LabelError::OtherAsset));
        }
    }

    /// Whatever text the vault opens, reading it never panics, and one is
    /// accepted only when it is exactly the label of the secret returned.
    #[test]
    fn prop_an_accepted_text_is_exactly_a_label(
        tail in "(?s).{0,120}",
        fields in "(v1|v2|):(bearer|identity_key|x):[0-9a-f-]{0,37}:.{0,9}",
        magic in any::<bool>(),
        shaped in any::<bool>(),
        a in asset(),
        k in kind(),
    ) {
        let body = if shaped { fields } else { tail };
        let text = if magic { format!("{}{body}", shared::mcp_secret::LABEL_MAGIC) } else { body };
        for asset in [a.as_str(), "", &text] {
            if let Ok(secret) = unlabel(&text, k, asset) {
                let labelled = label(k, asset, secret).unwrap();
                prop_assert_eq!(labelled.as_str(), text.as_str());
            }
        }
    }
}
