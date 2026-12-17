//! The Ed25519 key an MCP asset signs its visits' identity with.
//!
//! When an asset forwards identity, the proxy adds a signed JWT
//! (`X-Vauban-Identity`) to every upstream request. Each asset has its own
//! pair, made when forwarding is first turned on: the seed is stored as
//! vault ciphertext (`identity_signing_key`, a credential field, sealed by
//! `encrypt_connection_config` like a password) and the public key in
//! clear (`identity_public_key`) for the asset page. The seed is sealed
//! for the asset in the `mcp_identity` vault domain: web only ever ships
//! the ciphertext, and the proxy opens it for that asset only.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use zeroize::Zeroize as _;

use crate::error::{AppError, AppResult};

/// `connection_config` field holding the seed (vault ciphertext once saved).
pub const SIGNING_KEY_FIELD: &str = "identity_signing_key";

/// `connection_config` field holding the public key (base64url, 32 bytes).
pub const PUBLIC_KEY_FIELD: &str = "identity_public_key";

/// What an open refuses when an asset forwards identity without a sealed key.
pub const NO_SEALED_KEY: &str = "This MCP asset forwards identity but has no sealed signing key: save the asset again to create it.";

/// A fresh pair: (seed, standard base64; public key, base64url without padding).
fn new_pair() -> (String, String) {
    let mut seed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let pair = (
        STANDARD.encode(seed),
        URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
    );
    seed.zeroize();
    pair
}

/// Give an asset that forwards identity its pair, once. The seed is put
/// in clear here and sealed by `encrypt_connection_config` before the row
/// is written. An existing key is kept, also while forwarding is off, so
/// turning it back on keeps the public key the upstream already trusts.
/// Returns whether a pair was made.
pub fn ensure_identity_key(config: &mut serde_json::Value) -> bool {
    let forwards = crate::services::mcp_session::mcp_forward_identity(config);
    let Some(obj) = config.as_object_mut().filter(|_| forwards) else {
        return false;
    };
    let has_key = obj
        .get(SIGNING_KEY_FIELD)
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.trim().is_empty());
    if has_key {
        return false;
    }
    let (seed, public) = new_pair();
    obj.insert(SIGNING_KEY_FIELD.into(), seed.into());
    obj.insert(PUBLIC_KEY_FIELD.into(), public.into());
    true
}

/// The public key an upstream verifies with, when the asset has one.
pub fn identity_public_key(config: &serde_json::Value) -> Option<String> {
    config
        .get(PUBLIC_KEY_FIELD)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// What `McpSessionSigningKey` carries for a visit: nothing when the asset
/// does not forward identity, else the sealed seed. A key missing or in
/// clear refuses the open (web never ships plaintext on IPC).
pub fn identity_key_blob(config: &serde_json::Value) -> AppResult<Vec<u8>> {
    if !crate::services::mcp_session::mcp_forward_identity(config) {
        return Ok(Vec::new());
    }
    config
        .get(SIGNING_KEY_FIELD)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| shared::vault_envelope::is_vault_envelope(s))
        .map(|s| s.as_bytes().to_vec())
        .ok_or_else(|| AppError::Validation(NO_SEALED_KEY.into()))
}

/// An asset saved before signing keys existed (or holding its key in
/// clear) forwards identity without a sealed key. Its next visit makes and
/// seals the key, when the vault is there, written only if nobody changed
/// the row meanwhile, then audited. Returns the config the visit uses;
/// [`identity_key_blob`] still refuses when nothing could be sealed (no
/// vault).
pub async fn seal_missing_identity_key(
    state: &crate::AppState,
    asset_id: i32,
    asset_uuid: &uuid::Uuid,
    config: &serde_json::Value,
) -> AppResult<serde_json::Value> {
    use crate::schema::assets;
    use diesel::prelude::*;
    use diesel_async::RunQueryDsl;

    let Some(vault) = state
        .vault_client
        .as_ref()
        .filter(|_| identity_key_blob(config).is_err())
    else {
        return Ok(config.clone());
    };
    let mut sealed = config.clone();
    ensure_identity_key(&mut sealed);
    crate::handlers::web::encrypt_connection_config(
        vault,
        &mut sealed,
        crate::models::asset::AssetType::Mcp,
        asset_uuid,
    )
    .await?;
    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB pool: {e}")))?;
    let written = diesel::update(
        assets::table
            .filter(assets::id.eq(asset_id))
            .filter(assets::connection_config.eq(config)),
    )
    .set((
        assets::connection_config.eq(&sealed),
        assets::updated_at.eq(chrono::Utc::now()),
    ))
    .execute(&mut conn)
    .await
    .map_err(|e| AppError::Internal(anyhow::anyhow!("seal identity key: {e}")))?;
    if written == 1 {
        crate::services::emit_audit(
            state,
            crate::ipc::AuditEvent::new(
                shared::messages::AuditEventType::AssetUpdated,
                serde_json::json!({
                    "action": "mcp_identity_key_sealed",
                    "asset_id": asset_id,
                    PUBLIC_KEY_FIELD: identity_public_key(&sealed),
                })
                .to_string(),
            ),
        );
        return Ok(sealed);
    }
    // Changed meanwhile (another visit sealed it, or an admin saved the
    // asset): the row as it is now decides.
    assets::table
        .filter(assets::id.eq(asset_id))
        .select(assets::connection_config)
        .first(&mut conn)
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("reload asset config: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_forwarding_asset_gets_one_pair_and_keeps_it() {
        let mut cfg = json!({"forward_identity_headers": true});
        assert!(ensure_identity_key(&mut cfg));
        let seed = cfg[SIGNING_KEY_FIELD].as_str().unwrap().to_string();
        let public = identity_public_key(&cfg).unwrap();
        assert_eq!(STANDARD.decode(&seed).unwrap().len(), 32);
        let raw: [u8; 32] = STANDARD.decode(&seed).unwrap().try_into().unwrap();
        let derived = ed25519_dalek::SigningKey::from_bytes(&raw).verifying_key();
        assert_eq!(URL_SAFE_NO_PAD.encode(derived.to_bytes()), public);
        // Saved again (sealed or not), turned off and on: the same pair.
        assert!(!ensure_identity_key(&mut cfg));
        cfg["forward_identity_headers"] = json!(false);
        assert!(!ensure_identity_key(&mut cfg));
        cfg["forward_identity_headers"] = json!(true);
        assert!(!ensure_identity_key(&mut cfg));
        assert_eq!(identity_public_key(&cfg).unwrap(), public);
    }

    #[test]
    fn each_asset_gets_its_own_pair() {
        let mut a = json!({"forward_identity_headers": true});
        let mut b = json!({"forward_identity_headers": true});
        ensure_identity_key(&mut a);
        ensure_identity_key(&mut b);
        assert_ne!(identity_public_key(&a), identity_public_key(&b));
    }

    #[test]
    fn an_asset_that_does_not_forward_gets_no_pair_and_ships_nothing() {
        for mut cfg in [
            json!({}),
            json!({"forward_identity_headers": false}),
            json!(null),
        ] {
            assert!(!ensure_identity_key(&mut cfg));
            assert!(identity_public_key(&cfg).is_none());
            assert!(identity_key_blob(&cfg).unwrap().is_empty());
        }
    }

    #[test]
    fn attack_a_key_in_clear_or_missing_is_never_shipped() {
        let envelope = "v1:QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=";
        let ok = json!({"forward_identity_headers": true, SIGNING_KEY_FIELD: envelope});
        assert_eq!(identity_key_blob(&ok).unwrap(), envelope.as_bytes());
        for cfg in [
            json!({"forward_identity_headers": true}),
            json!({"forward_identity_headers": true, SIGNING_KEY_FIELD: ""}),
            json!({"forward_identity_headers": true, SIGNING_KEY_FIELD: "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk="}),
        ] {
            let err = identity_key_blob(&cfg).unwrap_err().to_string();
            assert!(err.contains(NO_SEALED_KEY), "{err}");
        }
    }
}
