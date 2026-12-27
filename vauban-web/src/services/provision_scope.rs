//! What a provisioning key may reach, asset by asset.
//!
//! A provisioning key reads, changes and tests the assets it created
//! (`assets.created_by_api_key_uuid`). Any other asset does not exist
//! for it: the answer is the 404 of an unknown UUID.
//!
//! It stops writing as soon as an asset joins a group. The automation
//! has done its part, and what the asset is from then on is decided by
//! the people who manage groups and access rules. Membership is read,
//! never remembered: an asset taken out of all its groups can be
//! written again by its key.
//!
//! # Concurrency
//!
//! A write of a provisioning key locks the row of the asset with `FOR
//! UPDATE` ([`lock_for_write`]) and reads the membership after that.
//! Adding an asset to a group inserts a row whose foreign key takes
//! `FOR KEY SHARE` on the same asset, and the two locks conflict: either
//! the membership is there when the key writes, and the write is
//! refused, or the key wrote before the asset joined.
//!
//! Only provisioning keys take this lock. An administrator who moves a
//! gateway updates the gateway and then the SQL assets behind it, while
//! one who moves a SQL asset updates it and then references the
//! gateway. With `FOR UPDATE` on both sides, the two could wait for each
//! other. A provisioning key never changes a gateway that has
//! dependents ([`refuse_gateway_with_dependents`]), so it never takes
//! the two in that order.

use diesel::prelude::*;
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::middleware::api_key::ApiCaller;
use crate::models::asset::Asset;
use crate::schema::{asset_asset_groups, assets};

/// Answer to a write on an asset that is in a group.
pub const FROZEN_MESSAGE: &str = "This asset belongs to a group: a provision key can no longer change it. Use the web pages or an admin key.";

/// Answer to a change of a gateway other assets go through.
pub const GATEWAY_IN_USE_MESSAGE: &str = "SQL assets use this asset as their gateway: a provision key cannot change its address or its host key. Use the web pages or an admin key.";

/// Answer to a move of an MCP server that is told who its users are.
pub const FORWARDS_IDENTITY_MESSAGE: &str = "This MCP server receives the identity of its users: a provision key cannot send it elsewhere. Use the web pages or an admin key.";

/// Answer to a group sent by a provisioning key.
pub const GROUPS_REFUSED_MESSAGE: &str =
    "A provision key cannot place an asset in a group: remove group_id and group_ids";

fn not_found() -> AppError {
    AppError::NotFound("Asset not found".to_string())
}

/// The asset, if it exists, is not deleted and is within reach of the
/// caller. The three refusals are one: a 404 says nothing about assets
/// that are not the caller's.
pub async fn load_asset(
    conn: &mut AsyncPgConnection,
    asset_uuid: Uuid,
    caller: ApiCaller,
) -> AppResult<Asset> {
    let mut query = assets::table
        .filter(assets::uuid.eq(asset_uuid))
        .filter(assets::is_deleted.eq(false))
        .select(Asset::as_select())
        .into_boxed();
    if let Some(key) = caller.provision_key() {
        query = query.filter(assets::created_by_api_key_uuid.eq(key));
    }
    query.first(conn).await.optional()?.ok_or_else(not_found)
}

/// Whether the asset is in a group now.
async fn is_in_a_group(conn: &mut AsyncPgConnection, asset_id: i32) -> QueryResult<bool> {
    diesel::select(diesel::dsl::exists(
        asset_asset_groups::table.filter(asset_asset_groups::asset_id.eq(asset_id)),
    ))
    .get_result(conn)
    .await
}

/// Refuse a write of a provisioning key on an asset that is in a group.
/// Says nothing about a moment later: [`lock_for_write`] does.
pub async fn refuse_if_frozen(
    conn: &mut AsyncPgConnection,
    asset_id: i32,
    caller: ApiCaller,
) -> AppResult<()> {
    if caller.provision_key().is_some() && is_in_a_group(conn, asset_id).await? {
        return Err(AppError::Conflict(FROZEN_MESSAGE.to_string()));
    }
    Ok(())
}

/// First statement of the transaction in which a provisioning key
/// writes: lock the asset, then check again that it is still there and
/// in no group. Nothing for another caller.
pub async fn lock_for_write(
    conn: &mut AsyncPgConnection,
    asset_id: i32,
    caller: ApiCaller,
) -> AppResult<()> {
    let Some(key) = caller.provision_key() else {
        return Ok(());
    };
    assets::table
        .filter(assets::id.eq(asset_id))
        .filter(assets::is_deleted.eq(false))
        .filter(assets::created_by_api_key_uuid.eq(key))
        .select(assets::id)
        .for_update()
        .first::<i32>(conn)
        .await
        .optional()?
        .ok_or_else(not_found)?;
    refuse_if_frozen(conn, asset_id, caller).await
}

/// Refuse a provisioning key that would move a gateway, or change what
/// it is recognized by, while SQL assets go through it: their passwords
/// would follow. An administrator may; the routes are then re-versioned.
pub async fn refuse_gateway_with_dependents(
    conn: &mut AsyncPgConnection,
    asset_id: i32,
    caller: ApiCaller,
) -> AppResult<()> {
    if caller.provision_key().is_some()
        && !crate::services::db_route::dependents_of_gateway(conn, asset_id)
            .await?
            .is_empty()
    {
        return Err(AppError::Conflict(GATEWAY_IN_USE_MESSAGE.to_string()));
    }
    Ok(())
}

/// Refuse a gateway that is not within reach of the caller, before
/// anything is said about it. A blank or unreadable value is left to
/// the route service, which has a message for it.
pub async fn check_gateway(
    conn: &mut AsyncPgConnection,
    gateway_uuid: Option<&str>,
    caller: ApiCaller,
) -> AppResult<()> {
    if caller.provision_key().is_none() {
        return Ok(());
    }
    if let Some(uuid) = gateway_uuid.and_then(|u| Uuid::parse_str(u.trim()).ok()) {
        load_asset(conn, uuid, caller).await?;
    }
    Ok(())
}

/// Store a pin for the caller. A provisioning key does it under the lock
/// of the asset; the statement is the same for everyone.
pub async fn store_pin(
    conn: &mut AsyncPgConnection,
    asset: &Asset,
    patch: &crate::models::asset::ConfigPatch,
    key_changes: bool,
    caller: ApiCaller,
) -> AppResult<usize> {
    use diesel_async::AsyncConnection;
    let (asset_uuid, asset_id) = (asset.uuid, asset.id);
    conn.transaction::<usize, AppError, _>(|conn| {
        Box::pin(async move {
            lock_for_write(conn, asset_id, caller).await?;
            refuse_gateway_with_dependents(conn, asset_id, caller).await?;
            Ok(crate::services::db_route::pin_host_key(
                conn,
                asset_uuid,
                asset_id,
                patch,
                key_changes,
            )
            .await?)
        })
    })
    .await
}
