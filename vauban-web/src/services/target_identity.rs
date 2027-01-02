//! A target that does not show the identity accepted for it.
//!
//! The address of an asset can change without its secret: what protects the
//! secret is the identity pinned for the target (SSH host key, certificate),
//! which the proxies check before they send anything. A target that shows
//! another one is refused, and its asset is marked here, whatever the
//! protocol, until a user accepts the new identity or the right one is seen.

use crate::AppState;
use crate::models::asset::{
    ConfigPatch, TrustAnchorFlag, patch_connection_config, raise_trust_anchor_flag_for_pin,
};
use chrono::{DateTime, Utc};
use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use uuid::Uuid;

/// Mark an asset whose target showed another identity than the pinned one.
///
/// `seen_config` is the document the check ran against: the mark is written
/// only if its pin is still the stored one. Until it is written, the next
/// connection only meets the same refusal.
pub async fn mark(
    state: &AppState,
    asset_uuid: Uuid,
    flag: TrustAnchorFlag,
    seen_config: &serde_json::Value,
) {
    let pin = flag.pin_in(seen_config).map(str::to_owned);
    let owned = state.clone();
    crate::services::mcp_persist::done_or_carried_on("mark of an identity refused", move || {
        let (state, pin) = (owned.clone(), pin.clone());
        async move {
            let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
            let raised =
                raise_trust_anchor_flag_for_pin(&mut conn, asset_uuid, flag, pin.as_deref())
                    .await
                    .map_err(|e| e.to_string())?;
            tracing::warn!(
                asset_uuid = %asset_uuid,
                flag = flag.key(),
                recorded = raised > 0,
                "Marking asset: its target did not show the accepted identity (not recorded when the pin changed since the check)"
            );
            Ok(())
        }
    })
    .await;
}

/// The target showed the accepted identity: the mark of an earlier refusal
/// goes. No statement when the asset read carried none.
pub async fn seen_again(
    state: &AppState,
    asset_uuid: Uuid,
    flag: TrustAnchorFlag,
    seen_config: &serde_json::Value,
) {
    if !flag.is_raised(seen_config) {
        return;
    }
    let patch = ConfigPatch::new()
        .remove(flag.key())
        .expecting(flag.pin_key(), flag.pin_in(seen_config));
    let done = match state.db_pool.get().await {
        Ok(mut conn) => patch_connection_config(&mut conn, asset_uuid, &patch)
            .await
            .map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    };
    if let Err(e) = done {
        tracing::warn!(asset_uuid = %asset_uuid, error = %e, "mark of an identity refused not removed");
    }
}

/// Mark the asset of the session a proxy reports as refused for the
/// identity of its target. The proxy names a session; the asset, or the
/// gateway of its route, is read from the database. The pin it was checked
/// against is the one of when the session began: an asset saved since may have
/// another one, and is left as it is. The next connection will tell.
pub async fn mark_target_of(state: &AppState, session_id: &str, flag: TrustAnchorFlag) {
    use crate::schema::{assets, proxy_sessions as ps};
    let Ok(session) = Uuid::parse_str(session_id) else {
        return;
    };
    let read = async {
        let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
        let (asset_id, gateway, sql, began): (i32, Option<i32>, bool, DateTime<Utc>) = ps::table
            .inner_join(assets::table.on(assets::id.eq(ps::asset_id)))
            .filter(ps::uuid.eq(session))
            .select((
                assets::id,
                assets::ssh_gateway_asset_id,
                assets::db_route_mode.is_not_null(),
                ps::created_at,
            ))
            .first(&mut conn)
            .await
            .map_err(|e| e.to_string())?;
        // The host key of a SQL route is the one of its gateway.
        let target = match (sql, flag) {
            (true, TrustAnchorFlag::SshHostKeyMismatch) => {
                gateway.ok_or("the route has no gateway any more")?
            }
            _ => asset_id,
        };
        assets::table
            .filter(assets::id.eq(target))
            .filter(assets::updated_at.le(began))
            .select((assets::uuid, assets::connection_config))
            .first::<(Uuid, serde_json::Value)>(&mut conn)
            .await
            .map_err(|e| e.to_string())
    };
    match read.await {
        Ok((asset, config)) => mark(state, asset, flag, &config).await,
        Err(e) => {
            tracing::warn!(session_id, error = %e, "asset of a refused target not marked (saved since, or not read)");
        }
    }
}

/// What the test of a SQL route asked at `began` showed (`code`: `None` when it
/// signed in). Says nothing of an asset saved since.
pub async fn after_route_test(
    state: &AppState,
    asset_uuid: &str,
    began: DateTime<Utc>,
    code: Option<&str>,
) {
    use crate::schema::assets;
    let Ok(uuid) = Uuid::parse_str(asset_uuid) else {
        return;
    };
    let flag = TrustAnchorFlag::SqlServerCertMismatch;
    let host_key = GATEWAY_KEY_CODE;
    let refused = code.is_some_and(|c| c == host_key || SQL_CERTIFICATE_CODES.contains(&c));
    if code.is_some() && !refused {
        return;
    }
    let read = async {
        let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
        let own: (serde_json::Value, Option<i32>) = assets::table
            .filter(assets::uuid.eq(uuid))
            .filter(assets::updated_at.le(began))
            .select((assets::connection_config, assets::ssh_gateway_asset_id))
            .first(&mut conn)
            .await
            .map_err(|e| e.to_string())?;
        if code != Some(host_key) {
            return Ok((uuid, own.0, flag));
        }
        assets::table
            .filter(assets::id.nullable().eq(own.1))
            .filter(assets::updated_at.le(began))
            .select((assets::uuid, assets::connection_config))
            .first::<(Uuid, serde_json::Value)>(&mut conn)
            .await
            .map(|(uuid, config)| (uuid, config, TrustAnchorFlag::SshHostKeyMismatch))
            .map_err(|e| e.to_string())
    };
    let read: Result<_, String> = read.await;
    match read {
        Ok((asset, config, flag)) if refused => mark(state, asset, flag, &config).await,
        Ok((asset, config, flag)) => seen_again(state, asset, flag, &config).await,
        Err(e) => tracing::warn!(asset_uuid, error = %e, "route test: asset not read for its mark"),
    }
}

/// The code of `vauban-proxy-db` for a gateway that showed another host key.
const GATEWAY_KEY_CODE: &str = "ssh_host_key_mismatch";

/// The codes of `vauban-proxy-db` that say another server answered.
const SQL_CERTIFICATE_CODES: [&str; 4] = [
    "tls_unknown_issuer",
    "tls_name_mismatch",
    "tls_pin_mismatch",
    "tls_certificate_refused",
];
