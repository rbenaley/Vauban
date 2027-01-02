//! The key an MCP asset signs its visits' identity with: ML-DSA-65 and
//! Ed25519 together (`shared::composite_sig`, RFC 10073, ADR 015).
//!
//! When an asset forwards identity, the proxy adds a signed JWT
//! (`X-Vauban-Identity`) to every upstream request. Each asset has its own
//! pair, made when forwarding is first turned on: the seed is stored as
//! vault ciphertext (`identity_signing_key`, a credential field, sealed by
//! `encrypt_connection_config` like a password) and the public key in
//! clear (`identity_public_key`) for the asset page. The seed is encrypted
//! with a label naming the asset (`shared::mcp_secret`): web only ever
//! ships the ciphertext, and the proxy signs with it for that asset only.
//!
//! A pair made before ADR 015 was Ed25519 alone. It is known by its public
//! key, is no longer used for anything, and none of it is taken over: the
//! asset gets a new pair at its next save or visit, and the server has to
//! be given the new public key.
//!
//! A seed found in clear in the database is not taken over either: Vauban
//! never writes one, so whoever wrote it may hold a copy. It is replaced
//! like a former pair, never sealed.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use sha2::Digest as _;
use shared::composite_sig::{CompositePublicKey, CompositeSigningKey};
use zeroize::Zeroizing;

use crate::error::{AppError, AppResult};
use crate::services::mcp_lost_answer::{Fate, Seen, answer_lost, fate};
use crate::services::mcp_rule_audit::OUTCOME_UNKNOWN;

/// `connection_config` field holding the seed (vault ciphertext once saved).
pub const SIGNING_KEY_FIELD: &str = "identity_signing_key";

/// `connection_config` field holding the public key (base64url, 1984 bytes).
pub const PUBLIC_KEY_FIELD: &str = "identity_public_key";

/// Field of an audit line holding the fingerprint of the public key: the
/// key itself is 2.6 kB, and it is on the asset page.
pub const FINGERPRINT_FIELD: &str = "identity_public_key_sha256";

/// What an open refuses when an asset forwards identity without a sealed key.
pub const NO_SEALED_KEY: &str = "This MCP asset forwards identity but has no sealed signing key: save the asset again to create it.";

/// A fresh pair: (seed, standard base64; public key, base64url without
/// padding). `None` when the system gave no random bytes.
fn new_pair() -> Option<(Zeroizing<String>, String)> {
    let key = CompositeSigningKey::generate()
        .inspect_err(|e| tracing::error!(error = %e, "MCP identity key not made"))
        .ok()?;
    Some((
        Zeroizing::new(STANDARD.encode(key.to_seed().as_slice())),
        URL_SAFE_NO_PAD.encode(key.public_key().to_bytes()),
    ))
}

/// The bytes of a public key an upstream can verify with today; `None` for
/// one that is missing, damaged, or of a former Ed25519-only pair.
fn composite_public_key(config: &serde_json::Value) -> Option<Vec<u8>> {
    let text = config.get(PUBLIC_KEY_FIELD)?.as_str()?.trim();
    let raw = URL_SAFE_NO_PAD.decode(text).ok()?;
    CompositePublicKey::from_bytes(&raw).ok().map(|_| raw)
}

/// Whether `config` holds a pair a visit can be signed with: a seed sealed
/// by the vault and a composite public key.
fn has_usable_pair(config: &serde_json::Value) -> bool {
    let seed = config.get(SIGNING_KEY_FIELD).and_then(|v| v.as_str());
    seed.is_some_and(|s| shared::vault_envelope::is_vault_envelope(s.trim()))
        && composite_public_key(config).is_some()
}

/// Remove a seed stored in clear, with its public key: sealed as it is, it
/// would become the asset's own key, known to whoever wrote it. A seed just
/// made (`config` differs from `stored`) stays. For the saves that do not
/// call [`ensure_identity_key`].
pub fn forget_a_stored_clear_seed(config: &mut serde_json::Value, stored: &serde_json::Value) {
    let seed = |c: &serde_json::Value| {
        let text = c.get(SIGNING_KEY_FIELD)?.as_str()?.trim().to_string();
        (!text.is_empty()).then(|| Zeroizing::new(text))
    };
    let kept = seed(config).filter(|s| seed(stored).as_ref() == Some(s));
    if kept.is_some_and(|s| !shared::vault_envelope::is_vault_envelope(&s)) {
        remove_pair(config);
    }
}

fn remove_pair(config: &mut serde_json::Value) {
    if let Some(obj) = config.as_object_mut() {
        obj.remove(SIGNING_KEY_FIELD);
        obj.remove(PUBLIC_KEY_FIELD);
    }
}

/// Give an asset that forwards identity its pair, once. The seed is put
/// in clear here and sealed by `encrypt_connection_config` before the row
/// is written. A usable pair is kept, also while forwarding is off, so
/// turning it back on keeps the public key the upstream already trusts. Any
/// other (a former Ed25519-only pair, a seed in clear) is replaced whole,
/// or removed while forwarding is off. Returns whether a pair was made.
pub fn ensure_identity_key(config: &mut serde_json::Value) -> bool {
    let forwards = crate::services::mcp_session::mcp_forward_identity(config);
    if has_usable_pair(config) {
        return false;
    }
    remove_pair(config);
    let Some(obj) = config.as_object_mut().filter(|_| forwards) else {
        return false;
    };
    let Some((seed, public)) = new_pair() else {
        return false;
    };
    obj.insert(SIGNING_KEY_FIELD.into(), seed.as_str().into());
    obj.insert(PUBLIC_KEY_FIELD.into(), public.into());
    true
}

/// The public key an upstream verifies with, when the asset has one. A
/// former Ed25519-only key is not one: no visit is signed with it.
pub fn identity_public_key(config: &serde_json::Value) -> Option<String> {
    composite_public_key(config).map(|raw| URL_SAFE_NO_PAD.encode(raw))
}

/// The fingerprint of [`identity_public_key`], as the asset page shows it
/// and the audit log keeps it: `SHA256:` and the standard base64 of the
/// digest of its bytes, the form of the other pins.
pub fn identity_key_fingerprint(config: &serde_json::Value) -> Option<String> {
    let raw = composite_public_key(config)?;
    let digest = sha2::Sha256::digest(raw);
    Some(format!("SHA256:{}", STANDARD.encode(digest)))
}

/// Whether `config` holds a pair that [`ensure_identity_key`] replaces: the
/// server that trusts it has to be given another public key.
fn holds_a_former_pair(config: &serde_json::Value) -> bool {
    let stored = |field| {
        let value = config.get(field).and_then(|v| v.as_str());
        value.is_some_and(|s| !s.trim().is_empty())
    };
    stored(SIGNING_KEY_FIELD) && stored(PUBLIC_KEY_FIELD) && !has_usable_pair(config)
}

/// What `McpSessionSigningKey` carries for a visit: nothing when the asset
/// does not forward identity, else the sealed seed. A key missing, in clear
/// or of a former Ed25519-only pair refuses the open (web never ships
/// plaintext on IPC, and the proxy signs with no other key).
pub fn identity_key_blob(config: &serde_json::Value) -> AppResult<Vec<u8>> {
    if !crate::services::mcp_session::mcp_forward_identity(config) {
        return Ok(Vec::new());
    }
    config
        .get(SIGNING_KEY_FIELD)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| shared::vault_envelope::is_vault_envelope(s))
        .filter(|_| composite_public_key(config).is_some())
        .map(|s| s.as_bytes().to_vec())
        .ok_or_else(|| AppError::Validation(NO_SEALED_KEY.into()))
}

/// An asset saved before signing keys existed (or holding its key in
/// clear, or a former Ed25519-only pair) forwards identity without a usable
/// sealed key. Its next visit makes and
/// seals the key, when the vault is there: audited first through the
/// confirmed path (no key appears unlogged), then written only if nobody
/// changed the row meanwhile; a write that does not land is corrected
/// ([`SEAL_NOT_APPLIED_ACTION`]). Returns the config the visit uses;
/// [`identity_key_blob`] still refuses when nothing could be sealed (no
/// vault, or the audit refused the line). On a task of its own: the open is
/// dropped when its caller leaves, and an announced key must be written or
/// corrected all the same.
pub async fn seal_missing_identity_key(
    state: &crate::AppState,
    asset_id: i32,
    asset_uuid: &uuid::Uuid,
    config: &serde_json::Value,
) -> AppResult<serde_json::Value> {
    let Some(vault) = state
        .vault_client
        .clone()
        .filter(|_| identity_key_blob(config).is_err())
    else {
        return Ok(config.clone());
    };
    let (state, asset_uuid, config) = (state.clone(), *asset_uuid, config.clone());
    tokio::spawn(async move { seal_key(&state, &vault, asset_id, &asset_uuid, &config).await })
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("seal identity key: {e}")))?
}

async fn seal_key(
    state: &crate::AppState,
    vault: &crate::ipc::VaultCryptoClient,
    asset_id: i32,
    asset_uuid: &uuid::Uuid,
    config: &serde_json::Value,
) -> AppResult<serde_json::Value> {
    use crate::schema::assets;
    use diesel::prelude::*;
    use diesel_async::RunQueryDsl;

    let mut sealed = config.clone();
    ensure_identity_key(&mut sealed);
    crate::services::asset_credentials::encrypt_connection_config(
        vault,
        &mut sealed,
        crate::models::asset::AssetType::Mcp,
        asset_uuid,
    )
    .await?;
    // A seed made now is in the domain of today. Another secret of the asset
    // that is not keeps the document unmarked.
    if config
        .get("password")
        .is_none_or(|p| p.as_str().is_none_or(str::is_empty))
    {
        shared::asset_secret::mark(&mut sealed);
    }
    let details = seal_audit_details(asset_id, config, &sealed);
    let announced = crate::services::audit::announce(state, seal_event(&details), || {
        seal_event(&seal_not_applied_details(&details, NOT_APPLIED_AUDIT))
    })
    .await;
    if let Err(e) = announced {
        tracing::error!(asset_id, error = %e, "MCP identity key not sealed: the audit did not confirm it");
        return Ok(config.clone());
    }
    let mut lost = false;
    let write = async {
        let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
        diesel::update(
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
        .map_err(|e| {
            lost = answer_lost(&e);
            e.to_string()
        })
    };
    let written = match write.await {
        Ok(n) => n,
        Err(e) => {
            let kept = || async {
                let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
                let now: serde_json::Value = assets::table
                    .filter(assets::id.eq(asset_id))
                    .select(assets::connection_config)
                    .first(&mut conn)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(key_seen(now, config, &sealed))
            };
            let why = match fate("identity key", lost, kept).await {
                Fate::Made(now) => return Ok(now),
                Fate::NotMade => "database_error",
                Fate::Unknown => OUTCOME_UNKNOWN,
            };
            correct_seal(state, &details, why).await;
            return Err(AppError::Internal(anyhow::anyhow!(
                "seal identity key: {e}"
            )));
        }
    };
    if written == 1 {
        return Ok(sealed);
    }
    // Changed meanwhile (another visit sealed it, or an admin saved the
    // asset): the row as it is now decides, and the line announcing the
    // pair that was not kept is corrected.
    correct_seal(state, &details, "asset_changed").await;
    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB pool: {e}")))?;
    assets::table
        .filter(assets::id.eq(asset_id))
        .select(assets::connection_config)
        .first(&mut conn)
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("reload asset config: {e}")))
}

/// `reason` of the correction of a line the audit did not confirm in time.
const NOT_APPLIED_AUDIT: &str = "audit_not_confirmed";

/// `action` of the audited sealing of a legacy asset's identity key.
pub const SEAL_ACTION: &str = "mcp_identity_key_sealed";
/// `action` of the line correcting a sealing that was not written.
pub const SEAL_NOT_APPLIED_ACTION: &str = "mcp_identity_key_sealed_not_applied";

/// The audited details of sealing `sealed`'s identity key on asset
/// `asset_id`, whose config was `before`: the fingerprint of its public
/// key, never the seed, and whether a former pair is replaced.
pub fn seal_audit_details(
    asset_id: i32,
    before: &serde_json::Value,
    sealed: &serde_json::Value,
) -> serde_json::Value {
    serde_json::json!({
        "action": SEAL_ACTION,
        "asset_id": asset_id,
        FINGERPRINT_FIELD: identity_key_fingerprint(sealed),
        "former_key_replaced": holds_a_former_pair(before),
    })
}

/// The line correcting an announced sealing that was not written.
pub fn seal_not_applied_details(details: &serde_json::Value, reason: &str) -> serde_json::Value {
    let mut details = details.clone();
    details["action"] = SEAL_NOT_APPLIED_ACTION.into();
    details["reason"] = reason.into();
    details
}

/// The `AssetUpdated` line carrying `details`.
fn seal_event(details: &serde_json::Value) -> crate::ipc::AuditEvent {
    crate::ipc::AuditEvent::new(
        shared::messages::AuditEventType::AssetUpdated,
        details.to_string(),
    )
}

/// What the config `now` says of a write that put the sealed key of `after`
/// over `before`. The envelope is made once: found, it is that write's, even
/// when the rest was edited since.
pub fn key_seen(
    now: serde_json::Value,
    before: &serde_json::Value,
    after: &serde_json::Value,
) -> Seen<serde_json::Value> {
    let key = |config: &serde_json::Value| config.get(SIGNING_KEY_FIELD).cloned();
    if key(&now).is_some() && key(&now) == key(after) {
        Seen::Made(now)
    } else if now == *before {
        Seen::Before
    } else {
        Seen::Other
    }
}

/// Correct an announced sealing whose write did not land, through the
/// confirmed path.
async fn correct_seal(state: &crate::AppState, details: &serde_json::Value, reason: &str) {
    let line = seal_event(&if reason == OUTCOME_UNKNOWN {
        crate::services::mcp_drift::outcome_unknown(details)
    } else {
        seal_not_applied_details(details, reason)
    });
    crate::services::audit::correct(state, line).await;
}

/// `action` of the audited change of an asset's identity forwarding.
pub const FORWARDING_ACTION: &str = "mcp_forward_identity";

/// The audited details of an administrator's save that turns identity
/// forwarding on or off or makes the asset's signing pair; `None` when the
/// save changes neither (every non-MCP asset, and an MCP save that leaves
/// forwarding as it was). `before` is the stored config (`None` for a new
/// asset), `after` the one about to be written, `minted` whether
/// [`ensure_identity_key`] made a pair. Carries the fingerprint of the
/// public key of the pair just made, never the seed, and whether a former
/// pair is replaced. A key that was already in the row is not named: the
/// audit log would then vouch for one somebody else may have put there.
pub fn forwarding_audit_details(
    asset: &str,
    before: Option<&serde_json::Value>,
    after: &serde_json::Value,
    minted: bool,
) -> Option<serde_json::Value> {
    use crate::services::mcp_session::mcp_forward_identity;
    let was = before.is_some_and(mcp_forward_identity);
    let now = mcp_forward_identity(after);
    if was == now && !minted {
        return None;
    }
    Some(serde_json::json!({
        "asset": asset,
        "action": FORWARDING_ACTION,
        "forward_identity": now,
        "was": was,
        "key_minted": minted,
        "former_key_replaced": minted && before.is_some_and(holds_a_former_pair),
        FINGERPRINT_FIELD: minted.then(|| identity_key_fingerprint(after)),
    }))
}

/// Send the critical line of a forwarding change before it is written;
/// `Err` when the audit service did not confirm it (nothing is written).
pub async fn audit_forwarding_first(
    state: &crate::AppState,
    user: &str,
    details: &serde_json::Value,
) -> Result<(), String> {
    crate::services::audit::announce(state, seal_event(details).user(user.to_string()), || {
        seal_event(&forwarding_not_applied_details(details, NOT_APPLIED_AUDIT))
            .user(user.to_string())
    })
    .await
}

/// The details of the correcting line of an audited forwarding change.
pub fn forwarding_not_applied_details(
    details: &serde_json::Value,
    reason: &str,
) -> serde_json::Value {
    let mut details = details.clone();
    details["action"] = format!("{FORWARDING_ACTION}_not_applied").into();
    details["reason"] = reason.into();
    details
}

/// Correct an audited forwarding change whose write did not land (the row
/// changed meanwhile, or the write failed): the same details, `action`
/// `mcp_forward_identity_not_applied` and the `reason`, through the
/// confirmed path.
pub async fn correct_forwarding(
    state: &crate::AppState,
    user: &str,
    details: &serde_json::Value,
    reason: &str,
) {
    let said = if reason == OUTCOME_UNKNOWN {
        crate::services::mcp_drift::outcome_unknown(details)
    } else {
        forwarding_not_applied_details(details, reason)
    };
    let line = seal_event(&said).user(user.to_string());
    crate::services::audit::correct(state, line).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key write read again: the key of the write is there, whatever else
    /// changed; or the row is as before; or it is another one's.
    #[test]
    fn a_key_read_again_is_known_by_its_envelope() {
        let row = |key: Option<&str>, more: u8| {
            let mut c = serde_json::json!({"more": more});
            if let Some(key) = key {
                c[SIGNING_KEY_FIELD] = key.into();
            }
            c
        };
        let (before, after) = (row(None, 0), row(Some("mine"), 0));
        let seen = |now| key_seen(now, &before, &after);
        assert!(matches!(seen(after.clone()), Seen::Made(_)));
        assert!(matches!(seen(row(Some("mine"), 1)), Seen::Made(_)));
        assert!(matches!(seen(before.clone()), Seen::Before));
        assert!(matches!(seen(row(None, 1)), Seen::Other));
        assert!(matches!(seen(row(Some("another"), 0)), Seen::Other));
        // Without a key in the write, none is said made.
        assert!(matches!(
            key_seen(row(None, 1), &before, &before),
            Seen::Other
        ));
    }
    use serde_json::json;

    #[test]
    fn a_forwarding_asset_gets_one_pair_and_keeps_it() {
        let mut cfg = json!({"forward_identity_headers": true});
        assert!(ensure_identity_key(&mut cfg));
        let seed = cfg[SIGNING_KEY_FIELD].as_str().unwrap().to_string();
        let public = identity_public_key(&cfg).unwrap();
        let raw: [u8; 64] = STANDARD.decode(&seed).unwrap().try_into().unwrap();
        let derived = CompositeSigningKey::from_seed(&raw).public_key();
        assert_eq!(URL_SAFE_NO_PAD.encode(derived.to_bytes()), public);
        // Sealed, saved again, turned off and on: the same pair.
        cfg[SIGNING_KEY_FIELD] = json!(ENVELOPE);
        assert!(!ensure_identity_key(&mut cfg));
        cfg["forward_identity_headers"] = json!(false);
        assert!(!ensure_identity_key(&mut cfg));
        cfg["forward_identity_headers"] = json!(true);
        assert!(!ensure_identity_key(&mut cfg));
        assert_eq!(identity_public_key(&cfg).unwrap(), public);
    }

    /// A pair of the builds before ADR 015: base64url of 32 bytes.
    const FORMER_PUBLIC: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
    const ENVELOPE: &str = "v1:QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=";

    fn former_pair() -> serde_json::Value {
        json!({
            "forward_identity_headers": true,
            SIGNING_KEY_FIELD: ENVELOPE,
            PUBLIC_KEY_FIELD: FORMER_PUBLIC,
        })
    }

    /// SECURITY (ADR 015): no visit is opened with a former Ed25519-only
    /// pair, the page does not offer its public key, and the next save
    /// replaces the two halves of the pair, never one.
    #[test]
    fn attack_a_former_ed25519_pair_is_rejected_then_replaced_whole() {
        let mut cfg = former_pair();
        assert!(identity_key_blob(&cfg).is_err());
        assert!(identity_public_key(&cfg).is_none());
        assert!(identity_key_fingerprint(&cfg).is_none());
        let before = cfg.clone();
        assert!(ensure_identity_key(&mut cfg));
        assert_ne!(cfg[SIGNING_KEY_FIELD], before[SIGNING_KEY_FIELD]);
        assert!(identity_public_key(&cfg).is_some());
        let seal = seal_audit_details(1, &before, &cfg);
        assert_eq!(seal["former_key_replaced"], true);
        let save = forwarding_audit_details("a", Some(&before), &cfg, true).unwrap();
        assert_eq!(save["former_key_replaced"], true);
        // Forwarding off: removed, so that `migrate-asset-secrets` passes once
        // the asset is saved.
        let mut off = former_pair();
        off["forward_identity_headers"] = json!(false);
        assert!(!ensure_identity_key(&mut off));
        assert!(off.get(SIGNING_KEY_FIELD).is_none() && off.get(PUBLIC_KEY_FIELD).is_none());
    }

    /// SECURITY: somebody who can write in the database puts a pair of
    /// their own there, the seed in clear. Sealing it would make it the
    /// asset's key: it is replaced, forwarding on or off, by the page, by a
    /// visit or by the API.
    #[test]
    fn attack_a_seed_written_in_clear_is_rejected_never_sealed() {
        let planted = CompositeSigningKey::from_seed(&[3; 64]);
        let seed = STANDARD.encode(planted.to_seed().as_slice());
        let public = URL_SAFE_NO_PAD.encode(planted.public_key().to_bytes());
        for forwards in [true, false] {
            let stored = json!({
                "forward_identity_headers": forwards,
                SIGNING_KEY_FIELD: seed,
                PUBLIC_KEY_FIELD: public,
            });
            let mut cfg = stored.clone();
            assert_eq!(ensure_identity_key(&mut cfg), forwards);
            assert_ne!(cfg.get(SIGNING_KEY_FIELD), stored.get(SIGNING_KEY_FIELD));
            assert_ne!(cfg.get(PUBLIC_KEY_FIELD), stored.get(PUBLIC_KEY_FIELD));
            if forwards {
                let line = seal_audit_details(1, &stored, &cfg);
                assert_eq!(line["former_key_replaced"], true);
                // The one just made is not taken for the planted one.
                let made = cfg.clone();
                forget_a_stored_clear_seed(&mut cfg, &stored);
                assert_eq!(cfg, made);
            }
            let mut by_api = stored.clone();
            forget_a_stored_clear_seed(&mut by_api, &stored);
            assert_eq!(by_api, json!({"forward_identity_headers": forwards}));
        }
        // A sealed one stays.
        let sealed = json!({SIGNING_KEY_FIELD: ENVELOPE, PUBLIC_KEY_FIELD: public});
        let mut cfg = sealed.clone();
        forget_a_stored_clear_seed(&mut cfg, &sealed);
        assert_eq!(cfg, sealed);
    }

    /// SECURITY: only the public key is replaced in the database, by a valid
    /// one. Turning forwarding off and on again must not put its fingerprint
    /// in the audit log, where an administrator looks for the genuine one.
    #[test]
    fn attack_a_planted_public_key_is_never_vouched_for_by_the_audit() {
        let planted = CompositeSigningKey::from_seed(&[3; 64]).public_key();
        let planted = json!({
            "forward_identity_headers": true,
            SIGNING_KEY_FIELD: ENVELOPE,
            PUBLIC_KEY_FIELD: URL_SAFE_NO_PAD.encode(planted.to_bytes()),
        });
        let mut off = planted.clone();
        off["forward_identity_headers"] = json!(false);
        let mut on = planted.clone();
        assert!(!ensure_identity_key(&mut on));
        for (before, after) in [(&planted, &off), (&off, &on)] {
            let line = forwarding_audit_details("a", Some(before), after, false).unwrap();
            assert!(line[FINGERPRINT_FIELD].is_null(), "{line}");
        }
    }

    /// A public key cut, damaged or of another size is no key.
    #[test]
    fn a_public_key_that_cannot_verify_is_replaced() {
        let mut good = json!({"forward_identity_headers": true});
        ensure_identity_key(&mut good);
        let key = identity_public_key(&good).unwrap();
        good[SIGNING_KEY_FIELD] = json!(ENVELOPE);
        assert!(!ensure_identity_key(&mut good));
        for bad in ["", "not base64url!", FORMER_PUBLIC, &key[..key.len() - 4]] {
            let mut cfg = good.clone();
            cfg[PUBLIC_KEY_FIELD] = json!(bad);
            assert!(identity_public_key(&cfg).is_none(), "{bad}");
            assert!(ensure_identity_key(&mut cfg), "{bad}");
        }
    }

    /// The fingerprint an administrator compares with the audit log.
    #[test]
    fn the_fingerprint_is_the_sha256_of_the_key_bytes() {
        let mut cfg = json!({"forward_identity_headers": true});
        ensure_identity_key(&mut cfg);
        let raw = URL_SAFE_NO_PAD.decode(identity_public_key(&cfg).unwrap());
        let digest = STANDARD.encode(sha2::Sha256::digest(raw.unwrap()));
        assert_eq!(
            identity_key_fingerprint(&cfg),
            Some(format!("SHA256:{digest}"))
        );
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
        let mut ok = json!({"forward_identity_headers": true});
        ensure_identity_key(&mut ok);
        // The pair as it is before the vault seals it.
        assert!(identity_key_blob(&ok).is_err());
        ok[SIGNING_KEY_FIELD] = json!(ENVELOPE);
        assert_eq!(identity_key_blob(&ok).unwrap(), ENVELOPE.as_bytes());
        for cfg in [
            json!({"forward_identity_headers": true, SIGNING_KEY_FIELD: ENVELOPE}),
            json!({"forward_identity_headers": true}),
            json!({"forward_identity_headers": true, SIGNING_KEY_FIELD: ""}),
            json!({"forward_identity_headers": true, SIGNING_KEY_FIELD: "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk="}),
        ] {
            let err = identity_key_blob(&cfg).unwrap_err().to_string();
            assert!(err.contains(NO_SEALED_KEY), "{err}");
        }
    }

    /// Wire: the sealing of a legacy key and its correction carry the
    /// fingerprint of the public key, never the seed; literals frozen.
    #[test]
    fn seal_lines_keep_their_wire_shape() {
        let before = json!({"forward_identity_headers": true});
        let mut sealed = before.clone();
        assert!(ensure_identity_key(&mut sealed));
        let seed = sealed[SIGNING_KEY_FIELD].as_str().unwrap().to_string();
        let d = seal_audit_details(7, &before, &sealed);
        assert_eq!(
            d,
            json!({"action": "mcp_identity_key_sealed", "asset_id": 7,
                   "identity_public_key_sha256": identity_key_fingerprint(&sealed),
                   "former_key_replaced": false})
        );
        assert!(!d.to_string().contains(&seed));
        assert_eq!(
            seal_not_applied_details(&d, "asset_changed"),
            json!({"action": "mcp_identity_key_sealed_not_applied", "asset_id": 7,
                   "identity_public_key_sha256": identity_key_fingerprint(&sealed),
                   "former_key_replaced": false,
                   "reason": "asset_changed"})
        );
    }

    #[test]
    fn a_forwarding_change_is_detailed_with_the_fingerprint_only() {
        let off = json!({"forward_identity_headers": false});
        let mut on = json!({"forward_identity_headers": true});
        assert!(ensure_identity_key(&mut on));
        let seed = on[SIGNING_KEY_FIELD].as_str().unwrap().to_string();
        let d = forwarding_audit_details("a", Some(&off), &on, true).unwrap();
        assert_eq!(d["action"], FORWARDING_ACTION);
        assert_eq!(
            (d["was"].clone(), d["forward_identity"].clone()),
            (json!(false), json!(true))
        );
        assert_eq!(d["key_minted"], true);
        assert!(
            d[FINGERPRINT_FIELD]
                .as_str()
                .unwrap()
                .starts_with("SHA256:")
        );
        assert_eq!(d[FINGERPRINT_FIELD], json!(identity_key_fingerprint(&on)));
        assert_eq!(d["former_key_replaced"], false);
        assert!(d.get(PUBLIC_KEY_FIELD).is_none(), "2.6 kB kept out");
        assert!(
            !d.to_string().contains(&seed),
            "the seed never reaches the audit"
        );
        // Turned off: audited, the key kept.
        let mut off_again = on.clone();
        off_again["forward_identity_headers"] = json!(false);
        let d = forwarding_audit_details("a", Some(&on), &off_again, false).unwrap();
        assert_eq!(
            (d["was"].clone(), d["forward_identity"].clone()),
            (json!(true), json!(false))
        );
        // Nothing changed, or not an MCP forwarding save: no line.
        assert!(forwarding_audit_details("a", Some(&on), &on, false).is_none());
        assert!(forwarding_audit_details("a", None, &json!({}), false).is_none());
        assert!(forwarding_audit_details("a", Some(&off), &off, false).is_none());
    }

    /// Wire: an auditor reads these details; their shape is frozen.
    #[test]
    fn forwarding_details_shape_is_frozen() {
        let on = json!({"forward_identity_headers": true});
        let d = forwarding_audit_details("a-1", None, &on, false).unwrap();
        assert_eq!(
            d.to_string(),
            r#"{"action":"mcp_forward_identity","asset":"a-1","former_key_replaced":false,"forward_identity":true,"identity_public_key_sha256":null,"key_minted":false,"was":false}"#
        );
        assert_eq!(
            forwarding_not_applied_details(&d, "asset_changed").to_string(),
            r#"{"action":"mcp_forward_identity_not_applied","asset":"a-1","former_key_replaced":false,"forward_identity":true,"identity_public_key_sha256":null,"key_minted":false,"reason":"asset_changed","was":false}"#
        );
    }

    mod prop {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            /// A line exists exactly when forwarding flips or a pair is
            /// made, and it never carries the seed.
            #[test]
            fn a_line_exactly_when_forwarding_changes(was in any::<bool>(), now in any::<bool>(), new_asset in any::<bool>()) {
                let before = json!({"forward_identity_headers": was});
                let mut after = json!({"forward_identity_headers": now});
                let minted = ensure_identity_key(&mut after);
                let before = (!new_asset).then_some(&before);
                let was = before.is_some() && was;
                let d = forwarding_audit_details("a", before, &after, minted);
                prop_assert_eq!(d.is_some(), was != now || minted);
                if let (Some(d), Some(seed)) = (d, after.get(SIGNING_KEY_FIELD).and_then(|v| v.as_str())) {
                    prop_assert!(!d.to_string().contains(seed));
                }
            }
        }
    }
}
