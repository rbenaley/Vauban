//! Admin "Manage Assets" JSON API handlers — issue #27 asset zone split.
//!
//! Routes mounted under `/api/v1/assets/manage/*` and gated by
//! [`PermissionContext::assets_manage`]. The user-zone `list_assets`
//! (under `/api/v1/assets`) lives in [`crate::handlers::api::assets`]
//! and is gated by `assets_read` instead.
//!
//! # Defence-in-depth
//!
//! Every public handler in this module asserts `perms.assets_manage` at
//! the top of its body, regardless of routing-level middleware. The
//! double-check guarantees:
//!
//! - if a future route registration leaks one of these handlers outside
//!   the `/api/v1/assets/manage` sub-tree, the gate still holds;
//! - the per-route 403 happens **before** any DB lookup, so a
//!   `role:user` cannot enumerate asset existence by probing the
//!   admin endpoints.
//!
//! # No session can ever be opened from this module
//!
//! Source-level CI tests in
//! `tests/web/manage_assets_no_session_test.rs` enforce that this file
//! never references session-opening tokens (`connect-rdp`,
//! `connect_ssh`, `submit_access_request`, `wss://`, etc.).
use ::uuid::Uuid;
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use diesel::prelude::*;
use diesel_async::{AsyncConnection, RunQueryDsl};
use serde::Deserialize;

use crate::AppState;
use crate::auth::PermissionContext;
use crate::error::{AppError, AppResult};
use crate::middleware::api_json::ApiJson;
use crate::middleware::api_key::ApiCaller;
use crate::middleware::auth::AuthUser;
use crate::models::asset::{
    Asset, AssetDetail, AssetGroup, AssetType, CreateAssetRequest, NewAsset, NewAssetAssetGroup,
    UpdateAssetRequest,
};
use crate::schema::asset_asset_groups::dsl as aag;
use crate::schema::assets::dsl::*;
use crate::services::mcp_lost_answer::{ASSET_CHANGE_UNKNOWN, Fate, answer_lost_in};
use crate::services::mcp_rule_audit::RuleChange;
use crate::services::text_limits::{DESCRIPTION_MAX, NAME_MAX, grown_too_long};
use crate::services::{asset_credentials, connection_test, provision_scope};

/// Get asset by UUID handler (admin zone).
///
/// Gated by `assets_manage`. The user-zone listing
/// (`GET /api/v1/assets`) does not include a per-asset detail
/// endpoint by design — there is no detail page in the user zone
/// either.
pub async fn get_asset(
    State(state): State<AppState>,
    _user: AuthUser,
    perms: PermissionContext,
    caller: ApiCaller,
    Path(asset_uuid_str): Path<String>,
) -> AppResult<Json<AssetDetail>> {
    if !perms.assets_manage {
        return Err(AppError::forbidden("assets:manage"));
    }

    let asset_uuid = Uuid::parse_str(&asset_uuid_str)
        .map_err(|_| AppError::Validation("Invalid UUID format".to_string()))?;

    let mut conn = crate::db::get_connection(&state.db_pool).await?;
    let asset = provision_scope::load_asset(&mut conn, asset_uuid, caller).await?;

    // Industrial kill-switch (layer 4 of 4): anti-enumeration on
    // IACS asset detail. Returns 404 (not 403) so the caller cannot
    // distinguish "this UUID does not exist" from "this UUID is IACS
    // and industrial is off". Mirrors the web `asset_detail` handler.
    if !state.config.industrial.enabled && asset.asset_type.is_iacs() {
        return Err(AppError::NotFound("Asset not found".to_string()));
    }

    Ok(Json(detail_of(&mut conn, asset).await))
}

/// Create asset handler (admin zone).
pub async fn create_asset(
    State(state): State<AppState>,
    user: AuthUser,
    perms: PermissionContext,
    caller: ApiCaller,
    ApiJson(mut request): ApiJson<CreateAssetRequest>,
) -> AppResult<Json<AssetDetail>> {
    if !perms.assets_manage {
        return Err(AppError::forbidden("assets:manage"));
    }
    // Checked, compared and stored as one and the same text.
    request.hostname = request.hostname.trim().to_string();

    validator::Validate::validate(&request)
        .map_err(|e| AppError::Validation(crate::error::validation_message(&e)))?;

    if caller.provision_key().is_some()
        && (request.group_id.is_some() || !request.group_ids.is_empty())
    {
        return Err(AppError::Validation(
            provision_scope::GROUPS_REFUSED_MESSAGE.to_string(),
        ));
    }

    // Hostname charset gate (DNS / IPv4 / IPv6, no whitespace).
    if !shared::validation::is_valid_hostname(request.hostname.trim()) {
        return Err(AppError::Validation(
            "Hostname must be 1-255 characters: letters, digits, dots, colons, \
             hyphens and underscores"
                .to_string(),
        ));
    }

    // Industrial kill-switch (layer 4 of 4): refuse to create an IACS
    // asset while the master switch is off. The DB list filters
    // (layer 2) would hide the row, so allowing creation would make
    // it invisible to the very admin who just created it -- confusing
    // failure mode. Mirrors `web::manage_assets::create_asset_web`.
    if !state.config.industrial.enabled && request.asset_type.is_iacs() {
        return Err(AppError::Validation(
            "Industrial assets cannot be created while industrial.enabled = false".to_string(),
        ));
    }

    // RDP NLA settings: same service as the web form. An unknown mode is
    // a 400, as is a Kerberos mode without an FQDN target or a DNS-form
    // domain, or either field on an asset that is not RDP.
    //
    // The credentials come first, in clear for now: `seal` encrypts them
    // once everything else was accepted.
    let mut new_connection_config = if request.asset_type == AssetType::Mcp {
        asset_credentials::build_connection_config(
            AssetType::Mcp,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )
    } else {
        serde_json::json!({})
    };
    if let Some(credentials) = &request.credentials {
        new_connection_config = credentials
            .apply(
                request.asset_type,
                &request.hostname,
                &new_connection_config,
            )
            .map_err(AppError::Validation)?;
    }
    asset_credentials::apply_mcp_settings(
        &mut new_connection_config,
        request.asset_type,
        request.mcp_transport.as_deref(),
        request.mcp_tls_spki.as_deref(),
    )
    .map_err(AppError::Validation)?;
    if request.asset_type == AssetType::Rdp {
        let settings = crate::services::rdp_auth_mode::resolve(
            request.rdp_auth_mode.as_deref(),
            request.rdp_domain.as_deref(),
            None,
            request.hostname.trim(),
        )
        .map_err(|e| AppError::Validation(e.to_string()))?;
        crate::services::rdp_auth_mode::apply(&mut new_connection_config, &settings);
    } else {
        crate::services::rdp_auth_mode::refuse_on_non_rdp(
            request.rdp_auth_mode.as_deref(),
            request.rdp_domain.as_deref(),
        )
        .map_err(|e| AppError::Validation(e.to_string()))?;
    }

    // SQL listener switch: a SQL asset is not created while nothing
    // can reach it. Route fields on any other asset are refused.
    if request.asset_type.is_sql() {
        if !state.config.ssh.database.enabled {
            return Err(AppError::Validation(
                crate::services::db_route::DbRouteRefusal::ListenerOff.to_string(),
            ));
        }
    } else {
        crate::services::db_route::refuse_on_non_sql(&request.db)
            .map_err(|e| AppError::Validation(e.to_string()))?;
    }

    let mut conn = crate::db::get_connection(&state.db_pool).await?;

    // Route of a SQL asset: the gateway is looked up and checked, then
    // the route is validated by the service the web form uses. The
    // hostname is taken exactly as it will be stored.
    let db_route = if request.asset_type.is_sql() {
        provision_scope::check_gateway(
            &mut conn,
            request.db.db_gateway_asset_uuid.as_deref(),
            caller,
        )
        .await?;
        let gateway_id = match request
            .db
            .db_gateway_asset_uuid
            .as_deref()
            .filter(|u| !u.trim().is_empty())
        {
            Some(named) => Some(
                crate::services::db_route::load_gateway(&mut conn, named)
                    .await
                    .map_err(|e| AppError::Validation(e.to_string()))?,
            ),
            None => None,
        };
        let resolved = crate::services::db_route::resolve(
            &request.db,
            &request.hostname,
            gateway_id,
            state.config.ssh.database.allow_loopback_targets,
        )
        .map_err(|e| AppError::Validation(e.to_string()))?;
        crate::services::db_route::apply_config(&mut new_connection_config, &resolved);
        Some(resolved)
    } else {
        None
    };

    // `default_port()` is `None` for the IACS catch-all (`iacs_tcp`),
    // which carries no IANA-assigned port. The API must require an
    // explicit `port` in that case rather than silently picking 0.
    let default_port = match request.port {
        Some(p) => p,
        None => match request.asset_type.default_port() {
            Some(p) => p,
            None => {
                return Err(AppError::Validation(
                    "`port` is required for IACS catch-all asset types (no protocol-default port)"
                        .to_string(),
                ));
            }
        },
    };

    let sanitized_name = stored_name(&request.name).map_err(|e| AppError::Validation(e.into()))?;
    let sanitized_description = request.description.map(|d| strip(&d));
    if let Some(said) = grown_too_long(
        "Description",
        sanitized_description.as_deref(),
        None,
        DESCRIPTION_MAX,
    ) {
        return Err(AppError::Validation(said));
    }

    let mut group_ids: Vec<i32> = request.group_ids.clone();
    if let Some(single) = request.group_id
        && group_ids.is_empty()
    {
        group_ids.push(single);
    }
    if !state.config.assets.allow_multiple_groups_per_asset && group_ids.len() > 1 {
        return Err(AppError::Validation(
            "Only one asset group is allowed when allow_multiple_groups_per_asset is false"
                .to_string(),
        ));
    }

    // Issue #22 — stamp the audit pair so the Metadata UI on
    // `/assets/manage/{uuid}` can surface "Created by" / "Updated by"
    // for every freshly-created asset. A `None` here only happens
    // when the JWT `sub` claim no longer maps to a live user row;
    // we let the write proceed (the audit columns are
    // `Nullable<Int4>`) and fall back to the muted em-dash on
    // render rather than refuse the operation.
    let actor_id = crate::services::audit_authors::resolve_actor_id(&mut conn, &user.uuid).await;

    // Outside any transaction: the vault answers over a pipe.
    let new_uuid = Uuid::new_v4();
    let made_name = sanitized_name.clone();
    asset_credentials::seal(
        state.vault_client.as_deref(),
        &mut new_connection_config,
        &serde_json::Value::Null,
        (request.asset_type, &new_uuid),
    )
    .await?;

    let account = request
        .credentials
        .as_ref()
        .and_then(|c| c.username.as_deref())
        .map_or("root", str::trim);
    let new_asset = NewAsset {
        uuid: new_uuid,
        name: sanitized_name,
        hostname: request.hostname,
        port: default_port,
        asset_type: request.asset_type,
        status: "unknown".to_string(),
        description: sanitized_description,
        connection_config: new_connection_config,
        created_by_id: actor_id,
        updated_by_id: actor_id,
        // A SQL asset signs in with its role; the others keep the
        // historical default until their credentials are set.
        connection_username: db_route
            .as_ref()
            .map_or_else(|| account.to_string(), |r| r.sql_role.clone()),
    };
    use crate::schema::assets as assets_table;
    let route_columns = (
        assets_table::db_route_mode.eq(db_route.as_ref().map(|r| r.route.mode().as_str())),
        assets_table::ssh_gateway_asset_id
            .eq(db_route.as_ref().and_then(|r| r.route.gateway_asset_id())),
        assets_table::db_tls_server_name.eq(db_route
            .as_ref()
            .and_then(|r| r.route.tls_server_name().map(str::to_string))),
        // A new route starts at revision 1.
        assets_table::db_route_revision.eq(db_route.as_ref().map(|_| 1)),
        // Where the asset comes from, for every key: read from the
        // authentication, and written here only.
        assets_table::created_by_api_key_uuid.eq(caller.key_uuid),
    );

    // An asset joins its groups like on the group page: the rules of those
    // an MCP server joins are cleaned, then each join is in the audit log before it is made,
    // with no connection held meanwhile.
    // So is the asset itself.
    let mut joins = Vec::new();
    let server =
        RuleChange::server_created(new_uuid, &made_name, &user.uuid).over_the_api(caller.key_uuid);
    {
        use crate::schema::asset_groups;
        let groups: Vec<(i32, Uuid)> = asset_groups::table
            .filter(asset_groups::id.eq_any(&group_ids))
            .filter(asset_groups::is_deleted.eq(false))
            .select((asset_groups::id, asset_groups::uuid))
            .load(&mut conn)
            .await
            .map_err(AppError::Database)?;
        // A deleted group is as unknown as one that never was.
        if group_ids
            .iter()
            .any(|wanted| !groups.iter().any(|(found, _)| found == wanted))
        {
            return Err(AppError::Validation(UNKNOWN_GROUP.to_string()));
        }
        drop(conn);
        server
            .announce(&state)
            .await
            .map_err(|sentence| AppError::Unavailable {
                sentence,
                cause: "audit did not confirm an asset".into(),
            })?;
        let announced = announce_joins(
            &state,
            &mut joins,
            &groups,
            (new_asset.uuid, new_asset.asset_type),
            (&user.uuid, caller),
        )
        .await;
        let ready =
            match announced {
                Ok(()) => state.db_pool.get().await.map_err(|_| {
                    AppError::Internal(anyhow::anyhow!("DB connection not given back"))
                }),
                Err(e) => Err(e),
            };
        conn = match ready {
            Ok(conn) => conn,
            Err(e) => {
                not_joined(&state, &joins).await;
                server.not_written(&state).await;
                return Err(e);
            }
        };
    }

    // The asset and its groups are written together: a group that does
    // not exist leaves no asset behind.
    //
    // A UniqueViolation here means an active asset with the same `name`
    // already exists (idx_assets_name_active). Tombstones do NOT count
    // (the partial unique index only covers active rows), so a 409 here
    // is always a true active-vs-active name collision.
    let inserted = conn
        .transaction::<Asset, AppError, _>(|conn| {
            Box::pin(async move {
                let asset: Asset = diesel::insert_into(assets)
                    .values((&new_asset, route_columns))
                    .returning(Asset::as_returning())
                    .get_result(conn)
                    .await
                    .map_err(|e| match e {
                        diesel::result::Error::DatabaseError(
                            diesel::result::DatabaseErrorKind::UniqueViolation,
                            _,
                        ) => {
                            AppError::Conflict("An asset with this name already exists".to_string())
                        }
                        other => AppError::Database(other),
                    })?;
                for gid in group_ids {
                    diesel::insert_into(aag::asset_asset_groups)
                        .values(NewAssetAssetGroup {
                            asset_id: asset.id,
                            asset_group_id: gid,
                        })
                        .execute(conn)
                        .await?;
                }
                Ok(asset)
            })
        })
        .await;

    let asset = match inserted {
        Ok(asset) => asset,
        Err(e) => {
            drop(conn);
            let unknown = || AppError::Unavailable {
                sentence: ASSET_CHANGE_UNKNOWN,
                cause: format!("asset perhaps created: {e}"),
            };
            match server.fate(&state, &e).await {
                Fate::Made(()) => {
                    conn = state.db_pool.get().await.map_err(|_| unknown())?;
                    assets
                        .filter(uuid.eq(new_uuid))
                        .select(Asset::as_select())
                        .first(&mut conn)
                        .await
                        .map_err(|_| unknown())?
                }
                // Its groups come with it, or not at all.
                Fate::NotMade => {
                    not_joined(&state, &joins).await;
                    if answer_lost_in(&e) {
                        return Err(AppError::Unavailable {
                            sentence: "Database unavailable",
                            cause: format!("asset not created: {e}"),
                        });
                    }
                    return Err(e);
                }
                Fate::Unknown => {
                    for change in &joins {
                        change.failed(&state, &e).await;
                    }
                    return Err(unknown());
                }
            }
        }
    };

    Ok(Json(detail_of(&mut conn, asset).await))
}

/// Text without any markup, as it is stored.
fn strip(text: &str) -> String {
    ammonia::Builder::new()
        .tags(std::collections::HashSet::new())
        .clean(text)
        .to_string()
}

/// The name of an asset as it is stored: cleaned first, then checked, so that
/// a name of spaces or of markup alone is not one. Its column counts an
/// escaped character for more than one: told before anything is announced to
/// the audit log.
fn stored_name(typed: &str) -> Result<String, &'static str> {
    let cleaned = strip(typed.trim());
    if cleaned.trim().is_empty() {
        return Err("The name of an asset cannot be empty.");
    }
    if cleaned.chars().count() > NAME_MAX {
        return Err(NAME_TOO_LONG);
    }
    Ok(cleaned)
}

/// The refusal of a group that is not there, or not any more.
const UNKNOWN_GROUP: &str = "One of the asset groups does not exist.";

/// The refusal of a name that does not.
const NAME_TOO_LONG: &str =
    "The name is too long: 100 characters at most, where `&`, `<` and `>` count for four or five.";

/// Announce that the asset joins each of `groups`; `joins`
/// keeps the lines confirmed.
async fn announce_joins(
    state: &AppState,
    joins: &mut Vec<RuleChange>,
    groups: &[(i32, Uuid)],
    (asset, kind): (Uuid, AssetType),
    (actor, caller): (&str, ApiCaller),
) -> AppResult<()> {
    for (group_id, group) in groups {
        if kind == AssetType::Mcp {
            crate::services::mcp_rule_prune::prune_before_join(state, *group_id)
                .await
                .map_err(|cause| AppError::Unavailable {
                    sentence: crate::handlers::web::JOIN_PRUNE_FAILED_MESSAGE,
                    cause,
                })?;
        }
        let change = RuleChange::server_group(true, &group.to_string(), &asset.to_string(), actor)
            .over_the_api(caller.key_uuid);
        change
            .announce(state)
            .await
            .map_err(|sentence| AppError::Unavailable {
                sentence,
                cause: "audit did not confirm an asset joining a group".into(),
            })?;
        joins.push(change);
    }
    Ok(())
}

async fn not_joined(state: &AppState, joins: &[RuleChange]) {
    for change in joins {
        change.not_written(state).await;
    }
}

/// Update asset handler (admin zone).
///
/// Supports HTMX requests by returning:
/// - HX-Redirect header on success (HTMX will redirect automatically)
/// - HTML error fragment on failure (for display in error container)
pub async fn update_asset(
    State(state): State<AppState>,
    user: AuthUser,
    perms: PermissionContext,
    caller: ApiCaller,
    headers: HeaderMap,
    Path(asset_uuid_str): Path<String>,
    ApiJson(mut request): ApiJson<UpdateAssetRequest>,
) -> Response {
    use crate::error::{htmx_error_response, is_htmx_request};

    if !perms.assets_manage {
        return AppError::forbidden("assets:manage").into_response();
    }

    let is_htmx = is_htmx_request(&headers);
    request.hostname = request.hostname.map(|h| h.trim().to_string());

    // An outage is not the caller's mistake: a script reads 503 and tries
    // again.
    macro_rules! unavailable {
        ($said:expr) => {
            if is_htmx {
                return htmx_error_response(StatusCode::SERVICE_UNAVAILABLE, $said).into_response();
            } else {
                return AppError::Unavailable {
                    sentence: $said,
                    cause: format!("asset not changed: {}", $said),
                }
                .into_response();
            }
        };
    }

    macro_rules! handle_error {
        ($status:expr, $msg:expr) => {
            if $msg == crate::error::NOT_READ {
                unavailable!(crate::error::NOT_READ);
            } else if is_htmx {
                return htmx_error_response($status, $msg).into_response();
            } else if $status == StatusCode::NOT_FOUND {
                return AppError::NotFound($msg.to_string()).into_response();
            } else {
                return AppError::Validation($msg.to_string()).into_response();
            }
        };
    }

    let asset_uuid = match Uuid::parse_str(&asset_uuid_str) {
        Ok(parsed_uuid) => parsed_uuid,
        Err(_) => {
            handle_error!(StatusCode::BAD_REQUEST, "Invalid UUID format");
        }
    };

    if let Err(e) = validator::Validate::validate(&request) {
        let msg = crate::error::validation_message(&e);
        if is_htmx {
            return htmx_error_response(StatusCode::BAD_REQUEST, &msg).into_response();
        } else {
            return AppError::Validation(msg).into_response();
        }
    }

    // Closed vocabulary: reject unknown statuses instead of persisting
    // them verbatim (mirrors the web zone; the column is fenced by the
    // `assets_status_chk` DB constraint).
    if let Some(ref requested_status) = request.status
        && crate::models::asset::AssetStatus::parse_strict(requested_status).is_none()
    {
        handle_error!(
            StatusCode::BAD_REQUEST,
            "Unknown status: must be one of online, offline, maintenance, unknown"
        );
    }

    // Hostname charset gate (DNS / IPv4 / IPv6, no whitespace).
    if let Some(ref requested_hostname) = request.hostname
        && !shared::validation::is_valid_hostname(requested_hostname.trim())
    {
        handle_error!(
            StatusCode::BAD_REQUEST,
            "Hostname must be 1-255 characters: letters, digits, dots, colons, hyphens and underscores"
        );
    }

    let mut conn = match state.db_pool.get().await {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "asset not updated: no database connection");
            unavailable!("Database unavailable");
        }
    };

    use crate::schema::assets::dsl::{
        assets, connection_config as config_col, description as description_col,
        hostname as hostname_col, is_deleted, name as name_col, port as port_col,
        status as status_col, updated_at, updated_by_id as updated_by_col, uuid,
    };
    use chrono::Utc;

    let existing: Asset = match provision_scope::load_asset(&mut conn, asset_uuid, caller).await {
        Ok(a) => a,
        Err(AppError::NotFound(_)) => {
            handle_error!(StatusCode::NOT_FOUND, "Asset not found");
        }
        Err(e) => return e.into_response(),
    };
    if caller.provision_key().is_some() {
        if request.group_id.is_some() || request.group_ids.is_some() {
            return AppError::Validation(provision_scope::GROUPS_REFUSED_MESSAGE.to_string())
                .into_response();
        }
        // Checked again under the lock of the asset, when it is written.
        if let Err(e) = provision_scope::refuse_if_frozen(&mut conn, existing.id, caller).await {
            return e.into_response();
        }
        if let Err(e) = provision_scope::check_gateway(
            &mut conn,
            request.db.db_gateway_asset_uuid.as_deref(),
            caller,
        )
        .await
        {
            return e.into_response();
        }
    }

    // Industrial kill-switch (layer 4 of 4): anti-enumeration on
    // IACS asset update. Returns 404 (not 403) so the caller cannot
    // distinguish "this UUID does not exist" from "this UUID is IACS
    // and industrial is off". Mirrors `get_asset` and the web
    // `update_asset_web`.
    if !state.config.industrial.enabled && existing.asset_type.is_iacs() {
        handle_error!(StatusCode::NOT_FOUND, "Asset not found");
    }

    let new_hostname = request
        .hostname
        .clone()
        .unwrap_or_else(|| existing.hostname.clone());
    let new_port = request.port.unwrap_or(existing.port);

    // A gateway in use, before what its credentials would become: sent again
    // with them, the request would be refused for this. Checked again as it is
    // written.
    if existing.asset_type == AssetType::Ssh
        && (new_hostname != existing.hostname || new_port != existing.port)
        && let Err(e) =
            provision_scope::refuse_gateway_with_dependents(&mut conn, existing.id, caller).await
    {
        return e.into_response();
    }

    // RDP NLA settings, validated on the EFFECTIVE (mode, hostname,
    // domain) after this update: the stored mode still binds when the
    // request only changes the hostname. Same service as the web form.
    let mut new_connection_config = existing.connection_config.clone();
    let mut new_role = existing.connection_username.clone();
    if let Some(credentials) = &request.credentials {
        match credentials.apply(
            existing.asset_type,
            &new_hostname,
            &existing.connection_config,
        ) {
            Ok(config) => new_connection_config = config,
            Err(msg) => {
                handle_error!(StatusCode::BAD_REQUEST, &msg);
            }
        }
        if let Some(account) = &credentials.username {
            new_role = account.trim().to_string();
        }
    }
    if let Err(msg) = asset_credentials::apply_mcp_settings(
        &mut new_connection_config,
        existing.asset_type,
        request.mcp_transport.as_deref(),
        request.mcp_tls_spki.as_deref(),
    ) {
        handle_error!(StatusCode::BAD_REQUEST, &msg);
    }
    if existing.asset_type == AssetType::Rdp {
        match crate::services::rdp_auth_mode::resolve(
            request.rdp_auth_mode.as_deref(),
            request.rdp_domain.as_deref(),
            Some(&existing.connection_config),
            new_hostname.trim(),
        ) {
            Ok(settings) => {
                crate::services::rdp_auth_mode::apply(&mut new_connection_config, &settings);
            }
            Err(e) => {
                let msg = e.to_string();
                handle_error!(StatusCode::BAD_REQUEST, &msg);
            }
        }
    } else if let Err(e) = crate::services::rdp_auth_mode::refuse_on_non_rdp(
        request.rdp_auth_mode.as_deref(),
        request.rdp_domain.as_deref(),
    ) {
        let msg = e.to_string();
        handle_error!(StatusCode::BAD_REQUEST, &msg);
    }

    // Route of a SQL asset, on the EFFECTIVE values after this update:
    // what the request does not mention is taken from the stored route.
    // The revision moves when anything a connection is routed by or
    // trusts has changed, the hostname and the port included.
    let mut new_route_columns: Option<(String, Option<i32>, Option<String>, i32)> = None;
    match crate::services::db_route::stored(&existing) {
        None => {
            if let Err(e) = crate::services::db_route::refuse_on_non_sql(&request.db) {
                let msg = e.to_string();
                handle_error!(StatusCode::BAD_REQUEST, &msg);
            }
        }
        Some(Err(e)) => {
            // The stored columns are not a route. Nothing is guessed
            // from them: the administrator must submit a whole route.
            tracing::warn!(asset = %existing.uuid, error = %e, "stored SQL route is invalid");
            let fields = &request.db;
            let gateway = match fields
                .db_gateway_asset_uuid
                .as_deref()
                .filter(|u| !u.trim().is_empty())
            {
                Some(named) => {
                    match crate::services::db_route::load_gateway(&mut conn, named).await {
                        Ok(gateway_id) => Some(gateway_id),
                        Err(e) => {
                            let msg = e.to_string();
                            handle_error!(StatusCode::BAD_REQUEST, &msg);
                        }
                    }
                }
                None => None,
            };
            match crate::services::db_route::resolve(
                fields,
                &new_hostname,
                gateway,
                state.config.ssh.database.allow_loopback_targets,
            ) {
                Ok(resolved) => {
                    crate::services::db_route::apply_config(&mut new_connection_config, &resolved);
                    let revision = existing.db_route_revision.unwrap_or(0).max(0) + 1;
                    new_role.clone_from(&resolved.sql_role);
                    new_route_columns = Some((
                        resolved.route.mode().as_str().to_string(),
                        resolved.route.gateway_asset_id(),
                        resolved.route.tls_server_name().map(str::to_string),
                        revision,
                    ));
                }
                Err(e) => {
                    let msg = e.to_string();
                    handle_error!(StatusCode::BAD_REQUEST, &msg);
                }
            }
        }
        Some(Ok(stored)) => {
            let fields = crate::services::db_route::effective_fields(&stored, &request.db);
            let gateway =
                match crate::services::db_route::effective_gateway(&mut conn, &stored, &fields)
                    .await
                {
                    Ok(g) => g,
                    Err(e) => {
                        let msg = e.to_string();
                        handle_error!(StatusCode::BAD_REQUEST, &msg);
                    }
                };
            match crate::services::db_route::resolve(
                &fields,
                &new_hostname,
                gateway,
                state.config.ssh.database.allow_loopback_targets,
            ) {
                Ok(resolved) => {
                    crate::services::db_route::apply_config(&mut new_connection_config, &resolved);
                    let revision = crate::services::db_route::next_revision(
                        Some((
                            &stored,
                            &existing.hostname,
                            existing.port,
                            existing.db_route_revision.unwrap_or(0),
                        )),
                        &resolved,
                        &new_hostname,
                        new_port,
                    );
                    new_role.clone_from(&resolved.sql_role);
                    new_route_columns = Some((
                        resolved.route.mode().as_str().to_string(),
                        resolved.route.gateway_asset_id(),
                        resolved.route.tls_server_name().map(str::to_string),
                        revision,
                    ));
                }
                Err(e) => {
                    let msg = e.to_string();
                    handle_error!(StatusCode::BAD_REQUEST, &msg);
                }
            }
        }
    }

    let before = asset_credentials::Destination::of(&existing);
    let after = asset_credentials::Destination::new(
        existing.asset_type,
        &new_hostname,
        new_port,
        match &new_route_columns {
            Some((mode, gateway, tls_name, _)) => (Some(mode.clone()), *gateway, tls_name.clone()),
            None => (None, None, None),
        },
        &new_connection_config,
    );
    asset_credentials::forget_refused_sql_server(&before, &after, &mut new_connection_config);
    // A provisioning key cannot send stored credentials elsewhere: they
    // were given for another destination, perhaps by someone else. It
    // replaces or clears every one of them in the same request. The
    // pinned identity of the former address goes with it, so that the
    // key can pin the new one.
    if caller.provision_key().is_some() {
        if before != after
            && asset_credentials::keeps_a_stored_secret(
                &existing.connection_config,
                &new_connection_config,
            )
        {
            return AppError::Validation(asset_credentials::RESUBMIT_MESSAGE.to_string())
                .into_response();
        }
        // The new server would get identities the former one still accepts:
        // both are signed for this asset, with one key.
        if before != after
            && existing.asset_type == AssetType::Mcp
            && crate::services::mcp_session::mcp_forward_identity(&new_connection_config)
        {
            return AppError::Conflict(provision_scope::FORWARDS_IDENTITY_MESSAGE.to_string())
                .into_response();
        }
        if !before.same_address(&after) {
            asset_credentials::forget_pins(&mut new_connection_config);
        }
    }
    // A user moves an asset with its secret: the identity pinned for the
    // target protects it. Of a SQL server, that identity is a setting: who
    // changes it says that the secret goes with it.
    let route_changes = match asset_credentials::confirmed_route_changes(
        &existing,
        &after,
        &new_connection_config,
        request.confirm_route_change,
    ) {
        Ok(changes) => changes,
        Err(said) if is_htmx => {
            return htmx_error_response(StatusCode::CONFLICT, said).into_response();
        }
        Err(said) => return AppError::Conflict(said.to_string()).into_response(),
    };
    // Outside any transaction: the vault answers over a pipe.
    if let Err(e) = asset_credentials::seal(
        state.vault_client.as_deref(),
        &mut new_connection_config,
        &existing.connection_config,
        (existing.asset_type, &existing.uuid),
    )
    .await
    {
        return e.into_response();
    }

    // An SSH asset used as a gateway: when its address or its port
    // changes, every SQL asset that goes through it is routed
    // differently, and their revision moves with this update.
    let gateway_moved = existing.asset_type == AssetType::Ssh
        && (new_hostname != existing.hostname || new_port != existing.port);

    let mcp_upstream_moved = crate::services::mcp_session::mcp_upstream_moved(
        &existing,
        existing.asset_type,
        &new_hostname,
        new_port,
        &new_connection_config,
    );

    let sanitized_name = match request.name.as_deref().map(stored_name) {
        None => existing.name.clone(),
        Some(Ok(cleaned)) => cleaned,
        Some(Err(said)) => {
            handle_error!(StatusCode::BAD_REQUEST, said);
        }
    };
    let sanitized_description = request.description.map(|d| strip(&d));
    if let Some(said) = grown_too_long(
        "Description",
        sanitized_description.as_deref(),
        existing.description.as_deref(),
        DESCRIPTION_MAX,
    ) {
        handle_error!(StatusCode::BAD_REQUEST, &said);
    }
    let stamp = Utc::now();
    let change = if mcp_upstream_moved {
        RuleChange::server_moved(
            &crate::services::mcp_session::mcp_upstream_change_details(
                &existing,
                &new_hostname,
                new_port,
                &new_connection_config,
            ),
            &user.uuid,
        )
    } else {
        RuleChange::server_edited(asset_uuid, (existing.updated_at, stamp), &user.uuid)
            .route_change_confirmed(&route_changes)
    };
    let change = change.over_the_api(caller.key_uuid);

    let sanitized_description = sanitized_description.or(existing.description);

    // Issue #22 — re-stamp the audit actor on every successful
    // mutation so the "Updated by" cell on `/assets/manage/{uuid}`
    // reflects the last operator that touched the row, not the
    // creator. Best-effort: a `None` (UUID no longer maps to a
    // live user row) collapses to the muted em-dash on render.
    let actor_id = crate::services::audit_authors::resolve_actor_id(&mut conn, &user.uuid).await;

    // Every edit of an asset is in the audit log first, with no connection
    // held meanwhile: where sessions go, and the secret Vauban signs in with.
    {
        drop(conn);
        if let Err(said) = change.announce(&state).await {
            unavailable!(said);
        }
        conn = match state.db_pool.get().await {
            Ok(conn) => conn,
            Err(_) => {
                change.not_written(&state).await;
                unavailable!("Database unavailable");
            }
        };
    }

    // Written only over the row this request read and validated
    // against (`updated_at` is stamped by every edit and every pin). A
    // request that gives no hostname, port or status takes them from
    // that row: over a row changed since, it would put the old values
    // back.
    let update = diesel::update(
        assets
            .filter(uuid.eq(asset_uuid))
            .filter(is_deleted.eq(false))
            .filter(updated_at.eq(existing.updated_at)),
    )
    .set((
        name_col.eq(sanitized_name),
        hostname_col.eq(new_hostname),
        port_col.eq(new_port),
        status_col.eq(request.status.unwrap_or(existing.status)),
        description_col.eq(sanitized_description),
        // What the request changed, applied to the document as it
        // is now.
        config_col.eq(crate::models::asset::ConfigPatch::between(
            &existing.connection_config,
            &new_connection_config,
        )
        .expression()),
        updated_at.eq(stamp),
        updated_by_col.eq(actor_id),
        crate::schema::assets::connection_username.eq(new_role),
        // Unchanged for an asset that is not a SQL asset: its route
        // columns are and stay NULL.
        crate::schema::assets::db_route_mode.eq(new_route_columns.as_ref().map(|c| c.0.clone())),
        crate::schema::assets::ssh_gateway_asset_id
            .eq(new_route_columns.as_ref().and_then(|c| c.1)),
        crate::schema::assets::db_tls_server_name
            .eq(new_route_columns.as_ref().and_then(|c| c.2.clone())),
        crate::schema::assets::db_route_revision.eq(new_route_columns.as_ref().map(|c| c.3)),
    ))
    .returning(Asset::as_returning());
    let asset_id = existing.id;
    let mut written = conn
        .transaction::<Asset, AppError, _>(|conn| {
            Box::pin(async move {
                provision_scope::lock_for_write(conn, asset_id, caller).await?;
                if gateway_moved {
                    provision_scope::refuse_gateway_with_dependents(conn, asset_id, caller).await?;
                }
                Ok(update.get_result(conn).await?)
            })
        })
        .await;
    if let Err(e) = &written {
        // The audit takes its time: no connection waits for it.
        drop(conn);
        let made = change.fate(&state, e).await;
        // Nor for the visits that are looked at again.
        let again = match made {
            Fate::Unknown => None,
            Fate::Made(()) | Fate::NotMade => state.db_pool.get().await.ok(),
        };
        let ready = match (made, again) {
            (Fate::NotMade, Some(own)) => Some(own),
            (Fate::NotMade, None) => {
                unavailable!("Database unavailable");
            }
            (Fate::Made(()), Some(mut own)) => {
                let row = assets
                    .filter(uuid.eq(asset_uuid))
                    .select(Asset::as_select())
                    .first(&mut own)
                    .await;
                row.ok().map(|row| {
                    written = Ok(row);
                    own
                })
            }
            _ => None,
        };
        conn = match ready {
            Some(own) => own,
            // Written, or perhaps: a visit whose server is another one ends.
            None => {
                crate::services::mcp_recheck::notify_policy_changed(&state, actor_id).await;
                unavailable!(ASSET_CHANGE_UNKNOWN);
            }
        };
    }
    let asset: Asset = match written {
        Ok(a) => a,
        // No row: the asset was edited, pinned or deleted since it was
        // read above. Nothing is written; the line of an MCP server was
        // corrected.
        Err(AppError::Database(diesel::result::Error::NotFound)) => {
            let message = crate::models::asset::ASSET_CHANGED_MESSAGE;
            if is_htmx {
                return htmx_error_response(StatusCode::CONFLICT, message).into_response();
            } else {
                return AppError::Conflict(message.to_string()).into_response();
            }
        }
        Err(AppError::Database(diesel::result::Error::DatabaseError(
            diesel::result::DatabaseErrorKind::UniqueViolation,
            _,
        ))) => {
            // Renaming an asset onto an already-used active name
            // (idx_assets_name_active) is a 409, not a 500, so
            // automation can branch on it deterministically.
            if is_htmx {
                return htmx_error_response(
                    StatusCode::CONFLICT,
                    "An asset with this name already exists",
                )
                .into_response();
            } else {
                return AppError::Conflict("An asset with this name already exists".to_string())
                    .into_response();
            }
        }
        // A refusal of the scope of the key: frozen meanwhile, or gone.
        Err(e @ (AppError::Conflict(_) | AppError::NotFound(_))) => return e.into_response(),
        Err(e) => {
            tracing::error!("Database error updating asset: {}", e);
            // Refused for good, the same request is refused again.
            if answer_lost_in(&e) {
                unavailable!("Database unavailable");
            }
            // The database's own refusal is not the caller's mistake.
            if !is_htmx {
                return e.into_response();
            }
            return htmx_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Database operation failed",
            )
            .into_response();
        }
    };

    if gateway_moved {
        // The gateway itself is updated; if this second statement
        // fails, the SQL assets behind it would keep a revision that
        // no longer describes how they are reached. Say so: a silent
        // success here would leave mandates valid for a moved gateway.
        if let Err(e) =
            crate::services::db_route::bump_dependents_of_gateway(&mut conn, asset.id).await
        {
            tracing::error!(asset = %asset_uuid, error = %e, "route revision of dependent SQL assets not moved");
            unavailable!(
                "The asset was updated, but the SQL assets that use it as a gateway were not \
                 re-versioned. Save it again."
            );
        }
    }

    let detail = detail_of(&mut conn, asset.clone()).await;
    // Given back before the visits are cut: each cut takes its own.
    drop(conn);
    if mcp_upstream_moved {
        crate::services::session_termination::end_visits_on_reconfigured_asset(
            &state, asset.id, actor_id,
        )
        .await;
    }

    if is_htmx {
        let mut response_headers = HeaderMap::new();
        // SAFETY: asset_uuid is a valid UUID which produces valid ASCII when formatted
        #[allow(clippy::expect_used)]
        let redirect_value = format!("/assets/manage/{}", asset_uuid)
            .parse()
            .expect("UUID format produces valid header value");
        response_headers.insert("HX-Redirect", redirect_value);
        (response_headers, Json(detail)).into_response()
    } else {
        Json(detail).into_response()
    }
}

// =============================================================================
// Asset Groups API (admin zone)
// =============================================================================

/// Query parameters for list asset groups.
#[derive(Debug, Deserialize)]
pub struct ListAssetGroupsParams {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// Asset group response for API.
#[derive(Debug, serde::Serialize)]
pub struct AssetGroupResponse {
    pub uuid: Uuid,
    pub name: String,
    pub slug: String,
    pub description: Option<String>,
    pub color: String,
    pub icon: String,
    pub asset_count: i64,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// List asset groups handler (admin zone).
pub async fn list_asset_groups(
    State(state): State<AppState>,
    _user: AuthUser,
    perms: PermissionContext,
    Query(params): Query<ListAssetGroupsParams>,
) -> AppResult<Json<Vec<AssetGroupResponse>>> {
    if !perms.assets_manage {
        return Err(AppError::forbidden("assets:manage"));
    }

    use crate::schema::asset_asset_groups::dsl as aag;
    use crate::schema::asset_groups::dsl as ag;
    use crate::schema::assets::dsl as a;

    let mut conn = crate::db::get_connection(&state.db_pool).await?;

    let (rows, from) = crate::services::list_filters::api_page(params.limit, 100, params.offset);
    let groups: Vec<AssetGroup> = ag::asset_groups
        .filter(ag::is_deleted.eq(false))
        .order(ag::name.asc())
        .limit(rows)
        .offset(from)
        .load(&mut conn)
        .await?;

    let mut response: Vec<AssetGroupResponse> = Vec::with_capacity(groups.len());
    for group in groups {
        let asset_count: i64 = aag::asset_asset_groups
            .inner_join(a::assets.on(aag::asset_id.eq(a::id)))
            .filter(aag::asset_group_id.eq(group.id))
            .filter(a::is_deleted.eq(false))
            .count()
            .get_result(&mut conn)
            .await?;

        response.push(AssetGroupResponse {
            uuid: group.uuid,
            name: group.name,
            slug: group.slug,
            description: group.description,
            color: group.color,
            icon: group.icon,
            asset_count,
            created_at: group.created_at,
            updated_at: group.updated_at,
        });
    }

    Ok(Json(response))
}

/// Asset summary for group assets list.
#[derive(Debug, serde::Serialize)]
pub struct GroupAssetResponse {
    pub uuid: Uuid,
    pub name: String,
    pub hostname: String,
    pub port: i32,
    pub asset_type: String,
    pub status: String,
    pub description: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Query parameters for list group assets.
#[derive(Debug, Deserialize)]
pub struct ListGroupAssetsParams {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// List assets in a specific asset group (admin zone).
pub async fn list_group_assets(
    State(state): State<AppState>,
    _user: AuthUser,
    perms: PermissionContext,
    Path(group_uuid_str): Path<String>,
    Query(params): Query<ListGroupAssetsParams>,
) -> AppResult<Json<Vec<GroupAssetResponse>>> {
    if !perms.assets_manage {
        return Err(AppError::forbidden("assets:manage"));
    }

    use crate::schema::asset_asset_groups::dsl as aag;
    use crate::schema::asset_groups::dsl as ag;
    use crate::schema::assets::dsl as a;

    let group_uuid = Uuid::parse_str(&group_uuid_str)
        .map_err(|_| AppError::Validation("Invalid UUID format".to_string()))?;

    let mut conn = crate::db::get_connection(&state.db_pool).await?;

    let group: AssetGroup = ag::asset_groups
        .filter(ag::uuid.eq(group_uuid))
        .filter(ag::is_deleted.eq(false))
        .first(&mut conn)
        .await
        .map_err(|e| match e {
            diesel::result::Error::NotFound => {
                AppError::NotFound("Asset group not found".to_string())
            }
            _ => AppError::Database(e),
        })?;

    let (rows, from) = crate::services::list_filters::api_page(params.limit, 100, params.offset);
    let group_assets: Vec<Asset> = a::assets
        .inner_join(aag::asset_asset_groups.on(a::id.eq(aag::asset_id)))
        .filter(aag::asset_group_id.eq(group.id))
        .filter(a::is_deleted.eq(false))
        .order(a::name.asc())
        .select(Asset::as_select())
        .limit(rows)
        .offset(from)
        .load(&mut conn)
        .await?;

    let response: Vec<GroupAssetResponse> = group_assets
        .into_iter()
        .map(|asset| GroupAssetResponse {
            uuid: asset.uuid,
            name: asset.name,
            hostname: asset.hostname,
            port: asset.port,
            asset_type: asset.asset_type.to_string(),
            status: asset.status,
            description: asset.description,
            created_at: asset.created_at,
            updated_at: asset.updated_at,
        })
        .collect();

    Ok(Json(response))
}

/// A provisioning key did not say which identity it expects.
const EXPECTED_FINGERPRINT_REQUIRED: &str = "expected_new_fingerprint is required: the fingerprint of the target, obtained from the target itself and not over this connection";

/// The target is not who the caller expected.
const UNEXPECTED_FINGERPRINT: &str = "The target does not present the expected fingerprint. Nothing was stored: check the address, and the fingerprint on the target itself.";

/// A provisioning key asked for another identity than the pinned one.
const PIN_REPLACEMENT_REFUSED: &str = "Another identity is pinned on this asset: a provision key cannot replace it. Use the web pages or an admin key.";

/// One fingerprint, with or without the padding of its base64.
fn same_fingerprint(a: &str, b: &str) -> bool {
    a.trim_end_matches('=') == b.trim_end_matches('=')
}

/// What a pin that is already there means for a provisioning key. It is
/// done if it is the one expected, and refused if it is another: the
/// target is asked nothing in either case. `None`: nothing is pinned,
/// or the caller is not held to this rule.
fn existing_pin(
    asset: &Asset,
    flag: crate::models::asset::TrustAnchorFlag,
    expected: Option<&str>,
    caller: ApiCaller,
) -> AppResult<Option<serde_json::Value>> {
    if caller.provision_key().is_none() || flag.pin_in(&asset.connection_config).is_none() {
        return Ok(None);
    }
    let config = &asset.connection_config;
    let mismatch = config
        .get(flag.key())
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let fingerprint = config
        .get(flag.fingerprint_key())
        .and_then(serde_json::Value::as_str);
    match (fingerprint, expected) {
        (Some(pinned), Some(expected)) if !mismatch && same_fingerprint(pinned, expected) => {
            Ok(Some(serde_json::json!({
                "success": true,
                "already_pinned": true,
                "fingerprint": pinned,
            })))
        }
        _ => Err(AppError::Conflict(PIN_REPLACEMENT_REFUSED.to_string())),
    }
}

/// Write what became of a request to pin an identity. Called once the
/// asset was loaded: one that is unknown, or not within reach, is not
/// named in the log.
fn audit_pin(
    state: &AppState,
    user: &AuthUser,
    caller: ApiCaller,
    asset_uuid_str: &str,
    anchor: &'static str,
    expected: Option<&str>,
    pinned: &AppResult<(&'static str, serde_json::Value)>,
) {
    let Ok(asset_uuid) = Uuid::parse_str(asset_uuid_str) else {
        return;
    };
    let (outcome, fingerprint) = match pinned {
        // Announced before it was written.
        Ok(("pinned", _)) => return,
        Ok((outcome, answer)) => (
            *outcome,
            answer.get("fingerprint").or(answer.get("new_fingerprint")),
        ),
        // Nothing was asked of the audit log twice: it said no.
        Err(AppError::Unavailable { .. }) => return,
        Err(AppError::Ipc(_)) => ("unreachable", None),
        Err(AppError::Validation(_) | AppError::Conflict(_)) => ("refused", None),
        Err(_) => ("failed", None),
    };
    connection_test::audit(
        state,
        shared::messages::AuditEventType::AssetAnchorPinned,
        &user.uuid,
        caller,
        asset_uuid,
        serde_json::json!({
            "anchor": anchor,
            "outcome": outcome,
            "fingerprint": fingerprint,
            // Free text of the request: kept only if it is one.
            "expected_fingerprint": expected
                .filter(|f| crate::services::pin_shape::is_fingerprint(f)),
        }),
    );
}

/// Test the connection of an asset (admin zone).
///
/// POST /api/v1/assets/manage/{uuid}/test-connection
///
/// Runs the test its type has ([`connection_test`]) against the stored
/// destination. 200 when a test ran, whatever it found: `success`,
/// `check`, `code` and `message` say it. 429 with `Retry-After` when the
/// key or the asset is over its limit, or when every slot is taken; 503
/// when the service that runs the test is not there. An asset in a group
/// can still be tested.
pub async fn test_connection(
    State(state): State<AppState>,
    user: AuthUser,
    perms: PermissionContext,
    caller: ApiCaller,
    Path(asset_uuid_str): Path<String>,
) -> AppResult<Response> {
    if !perms.assets_manage {
        return Err(AppError::forbidden("assets:manage"));
    }
    let asset_uuid = Uuid::parse_str(&asset_uuid_str)
        .map_err(|_| AppError::Validation("Invalid UUID format".to_string()))?;
    if let Some(seconds) = connection_test::key_must_wait(&state, caller).await? {
        return Ok(connection_test::wait_response(seconds));
    }
    let mut conn = crate::db::get_connection(&state.db_pool).await?;
    let asset = provision_scope::load_asset(&mut conn, asset_uuid, caller).await?;
    // Kill-switch, as for the detail of an asset.
    if !state.config.industrial.enabled && asset.asset_type.is_iacs() {
        return Err(AppError::NotFound("Asset not found".to_string()));
    }
    if let Some(seconds) = connection_test::asset_must_wait(&state, asset_uuid).await? {
        return Ok(connection_test::wait_response(seconds));
    }

    // Not kept while the target is awaited.
    drop(conn);
    let outcome = connection_test::run(&state, &asset, &user.uuid, perms.assets_manage).await;
    connection_test::audit(
        &state,
        shared::messages::AuditEventType::AssetConnectionTested,
        &user.uuid,
        caller,
        asset_uuid,
        match &outcome {
            Some(o) => serde_json::json!({ "check": o.check, "outcome": o.code }),
            None => serde_json::json!({ "outcome": "service_unavailable" }),
        },
    );
    Ok(match outcome {
        Some(o) if o.code == connection_test::CODE_BUSY => {
            connection_test::wait_response(connection_test::BUSY_RETRY_SECONDS)
        }
        Some(o) => Json(o).into_response(),
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "The service that runs this test is not available",
                "status": 503,
            })),
        )
            .into_response(),
    })
}

/// Fetch SSH host key API endpoint (admin zone).
///
/// POST /api/v1/assets/manage/{uuid}/ssh-host-key
///
/// Fetches the SSH host key from the remote server and returns it as
/// JSON. If a key was already stored and the new key differs, the
/// response includes a `key_changed` flag set to `true` and both
/// fingerprints. In that case the stored key is NOT updated unless the
/// request is repeated with `confirm=true` and the two fingerprints of
/// that answer (`expected_old_fingerprint`, `expected_new_fingerprint`).
/// `confirm=true` alone is refused (400): it would accept whatever the
/// target presents at that moment. Requires `assets_manage`.
pub async fn fetch_ssh_host_key_api(
    State(state): State<AppState>,
    user: AuthUser,
    perms: PermissionContext,
    caller: ApiCaller,
    Path(asset_uuid_str): Path<String>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> AppResult<Response> {
    if !perms.assets_manage {
        return Err(AppError::forbidden("assets:manage"));
    }
    // A provisioning key counts its fetches with its tests; the other
    // keys never had a limit here.
    if caller.provision_key().is_some()
        && let Some(seconds) = connection_test::key_must_wait(&state, caller).await?
    {
        return Ok(connection_test::wait_response(seconds));
    }
    let expected = params.get("expected_new_fingerprint").cloned();
    let mut reached = false;
    let pinned = pin_ssh_host_key(
        &state,
        &user,
        &perms,
        caller,
        &asset_uuid_str,
        &params,
        &mut reached,
    )
    .await;
    if reached {
        audit_pin(
            &state,
            &user,
            caller,
            &asset_uuid_str,
            "ssh_host_key",
            expected.as_deref(),
            &pinned,
        );
    }
    pinned.map(|(_, answer)| Json(answer).into_response())
}

/// Announce who the asset is from now on, before the pin is written. Hold no
/// connection.
async fn announce_pin(
    state: &AppState,
    user: &AuthUser,
    caller: ApiCaller,
    (asset, anchor): (Uuid, &'static str),
    (fingerprint, expected): (&str, Option<&str>),
) -> AppResult<crate::services::announced::Announced> {
    let details = connection_test::details(
        caller,
        asset,
        serde_json::json!({
            "anchor": anchor,
            "outcome": "pinned",
            "fingerprint": fingerprint,
            "expected_fingerprint": expected
                .filter(|f| crate::services::pin_shape::is_fingerprint(f)),
        }),
    );
    let kind = shared::messages::AuditEventType::AssetAnchorPinned;
    crate::services::announced::Announced::one(state, kind, details, &user.uuid)
        .await
        .map_err(crate::services::announced::unavailable)
}

/// The work of [`fetch_ssh_host_key_api`]: what happened, for the audit log, and the
/// answer.
async fn pin_ssh_host_key(
    state: &AppState,
    user: &AuthUser,
    perms: &PermissionContext,
    caller: ApiCaller,
    asset_uuid_str: &str,
    params: &std::collections::HashMap<String, String>,
    reached: &mut bool,
) -> AppResult<(&'static str, serde_json::Value)> {
    let confirm = params.get("confirm").map(|v| v == "true").unwrap_or(false);
    // A confirmation names the change it accepts: the two fingerprints
    // the `key_changed` answer reported. Refused before the target is
    // asked anything.
    let expected_old = params.get("expected_old_fingerprint").map(String::as_str);
    let expected_new = params.get("expected_new_fingerprint").map(String::as_str);
    if confirm && (expected_old.is_none() || expected_new.is_none()) {
        return Err(AppError::Validation(
            crate::models::asset::PIN_CONFIRM_PARAMS_MESSAGE.to_string(),
        ));
    }

    let asset_uuid = Uuid::parse_str(asset_uuid_str)
        .map_err(|_| AppError::Validation("Invalid UUID format".to_string()))?;

    let proxy_client = state
        .ssh_proxy
        .as_ref()
        .ok_or_else(|| AppError::Internal(anyhow::anyhow!("SSH proxy not available")))?;

    let mut conn = crate::db::get_connection(&state.db_pool).await?;

    let asset: Asset = provision_scope::load_asset(&mut conn, asset_uuid, caller).await?;
    *reached = true;

    if asset.asset_type != AssetType::Ssh {
        return Err(AppError::Validation(
            "Host key fetch is only available for SSH assets".to_string(),
        ));
    }
    // Before the target is asked anything; checked again, under the lock
    // of the asset, when the pin is stored. A pin that is already the
    // expected one is said to be before the gateway is refused: a script
    // can be run twice.
    provision_scope::refuse_if_frozen(&mut conn, asset.id, caller).await?;
    if caller.provision_key().is_some() && expected_new.is_none() {
        return Err(AppError::Validation(
            EXPECTED_FINGERPRINT_REQUIRED.to_string(),
        ));
    }
    if let Some(answer) = existing_pin(
        &asset,
        crate::models::asset::TrustAnchorFlag::SshHostKeyMismatch,
        expected_new,
        caller,
    )? {
        return Ok(("already_pinned", answer));
    }
    provision_scope::refuse_gateway_with_dependents(&mut conn, asset.id, caller).await?;
    // Not kept while the target is awaited: one that never answers would
    // hold it.
    drop(conn);

    let stored_host_key = asset
        .connection_config
        .get("ssh_host_key")
        .and_then(|v| v.as_str())
        .map(String::from);
    let stored_fingerprint = asset
        .connection_config
        .get("ssh_host_key_fingerprint")
        .and_then(|v| v.as_str())
        .map(String::from);

    // In sandboxed mode (Capsicum), the supervisor brokers the TCP
    // connection and passes the FD to the SSH proxy via SCM_RIGHTS.
    let supervisor_ref = state.supervisor.as_deref();
    let asset_uuid_str_for_token = asset_uuid.to_string();
    let identity = crate::ipc::HostKeyFetchIdentity {
        access_client: state.access_client.as_ref(),
        user_uuid: &user.uuid,
        asset_uuid: &asset_uuid_str_for_token,
        // Issue #34: this endpoint is gated on `assets:manage` (line
        // ~489), so the caller is structurally an admin. Forward the
        // flag so the IPC layer picks the diagnostic-token verb and
        // bypasses the access-rule re-check (admins typically have
        // no explicit rule per asset).
        caller_has_assets_manage: perms.assets_manage,
        probe: false,
    };
    let (host_key, fingerprint) = proxy_client
        .fetch_host_key(
            &asset.hostname,
            asset.port as u16,
            supervisor_ref,
            Some(identity),
        )
        .await?;

    // The first pin is the one nothing vouches for: it is what the
    // caller expected, or it is not stored.
    if stored_host_key.is_none()
        && expected_new.is_some_and(|expected| !same_fingerprint(expected, &fingerprint))
    {
        tracing::warn!(
            asset_uuid = %asset_uuid,
            "The target does not present the expected identity: nothing is pinned"
        );
        return Err(AppError::Conflict(UNEXPECTED_FINGERPRINT.to_string()));
    }

    let old_fp = stored_fingerprint.as_deref().unwrap_or("unknown");
    if let Some(ref old_key) = stored_host_key
        && old_key != &host_key
        // A confirmation counts only for the change it names.
        && !crate::models::asset::confirms_pin_change(
            confirm,
            expected_old,
            expected_new,
            old_fp,
            &fingerprint,
        )
    {
        tracing::warn!(
            asset_uuid = %asset_uuid,
            old_fingerprint = %old_fp,
            new_fingerprint = %fingerprint,
            "SSH host key CHANGED on remote server - possible MITM attack"
        );
        return Ok((
            "changed",
            serde_json::json!({
                "success": false,
                "key_changed": true,
                "old_fingerprint": old_fp,
                "new_fingerprint": fingerprint,
                "message": "The remote server's SSH host key has changed. \
                    This could indicate a man-in-the-middle attack. \
                    To accept the new key, repeat the request with confirm=true, \
                    expected_old_fingerprint and expected_new_fingerprint set to \
                    the two fingerprints of this answer."
            }),
        ));
    }

    // Issue #22 — fetching/refreshing the SSH host key mutates
    // `connection_config`, so we re-stamp the audit actor too.
    let mut conn = crate::db::get_connection(&state.db_pool).await?;
    let actor_id = crate::services::audit_authors::resolve_actor_id(&mut conn, &user.uuid).await;

    // Three keys, set in place, and only if the pin is still the one
    // this decision was made on: the asset was read before the round
    // trip to the target.
    let patch = crate::models::asset::ConfigPatch::new()
        .set("ssh_host_key", host_key.clone())
        .set("ssh_host_key_fingerprint", fingerprint.clone())
        .remove("ssh_host_key_mismatch")
        .expecting("ssh_host_key", stored_host_key.as_deref())
        .at_address(&asset.hostname, asset.port)
        .stamped_by(actor_id);
    // When the key changes, the SQL assets that use this asset as
    // their gateway are re-versioned in the same transaction.
    let key_changes = stored_host_key.as_deref() != Some(host_key.as_str());
    drop(conn);
    let announced = announce_pin(
        state,
        user,
        caller,
        (asset_uuid, "ssh_host_key"),
        (&fingerprint, expected_new),
    )
    .await?;
    let stored = match state.db_pool.get().await {
        Ok(mut conn) => {
            provision_scope::store_pin(&mut conn, &asset, &patch, key_changes, caller).await
        }
        Err(e) => {
            announced.not_done();
            return Err(AppError::Internal(anyhow::anyhow!("DB error: {}", e)));
        }
    };
    match &stored {
        Ok(1) => announced.done(),
        Ok(_) => announced.not_done(),
        Err(e) => announced.failed(e),
    }
    if stored? != 1 {
        return Err(AppError::Conflict(
            crate::models::asset::PIN_CHANGED_MESSAGE.to_string(),
        ));
    }

    Ok((
        "pinned",
        serde_json::json!({
            "success": true,
            "host_key": host_key,
            "fingerprint": fingerprint,
        }),
    ))
}

/// The detail of an asset, with the UUID of its SQL gateway when it
/// has one: the conversion alone knows the internal id only.
async fn detail_of(conn: &mut diesel_async::AsyncPgConnection, asset: Asset) -> AssetDetail {
    let gateway = crate::services::db_route::gateway_view(conn, asset.ssh_gateway_asset_id).await;
    let mut detail = AssetDetail::from(asset);
    detail.db_gateway_asset_uuid = gateway.map(|g| g.uuid);
    detail
}

/// Get the SSH host key verification status for an asset (admin zone).
///
/// GET /api/v1/assets/manage/{uuid}/ssh-host-key
///
/// Returns a JSON object with one of three statuses:
/// - `"verified"`: a host key is stored and no mismatch has been detected.
/// - `"mismatch"`: a host key is stored but a connection attempt detected
///   that the server's key has changed.
/// - `"no_key"`: no host key has been stored yet.
pub async fn get_ssh_host_key_status(
    State(state): State<AppState>,
    _user: AuthUser,
    perms: PermissionContext,
    caller: ApiCaller,
    Path(asset_uuid_str): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    if !perms.assets_manage {
        return Err(AppError::forbidden("assets:manage"));
    }

    let asset_uuid = Uuid::parse_str(&asset_uuid_str)
        .map_err(|_| AppError::Validation("Invalid UUID format".to_string()))?;

    let mut conn = crate::db::get_connection(&state.db_pool).await?;

    let asset: Asset = provision_scope::load_asset(&mut conn, asset_uuid, caller).await?;

    if asset.asset_type != AssetType::Ssh {
        return Err(AppError::Validation(
            "Host key status is only available for SSH assets".to_string(),
        ));
    }

    let host_key = asset
        .connection_config
        .get("ssh_host_key")
        .and_then(|v| v.as_str());
    let fingerprint = asset
        .connection_config
        .get("ssh_host_key_fingerprint")
        .and_then(|v| v.as_str());
    let is_mismatch = asset
        .connection_config
        .get("ssh_host_key_mismatch")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let response = match (host_key, fingerprint) {
        (Some(key), Some(fp)) => {
            let key_status = if is_mismatch { "mismatch" } else { "verified" };
            serde_json::json!({
                "status": key_status,
                "fingerprint": fp,
                "host_key": key,
            })
        }
        _ => serde_json::json!({
            "status": "no_key",
        }),
    };

    Ok(Json(response))
}

/// VAU-001: fetch RDP server certificate API endpoint (admin zone).
///
/// POST /api/v1/assets/manage/{uuid}/rdp-server-cert
///
/// Fetches the RDP server's TLS certificate SPKI from the remote server and
/// returns it as JSON. If a certificate was already pinned and the new SPKI
/// differs, the response includes a `key_changed` flag set to `true` and
/// both fingerprints; the stored value is NOT updated unless the request is
/// repeated with `confirm=true`, `expected_old_fingerprint` and
/// `expected_new_fingerprint`. Requires `assets_manage`. Mirrors
/// `fetch_ssh_host_key_api`.
pub async fn fetch_rdp_server_cert_api(
    State(state): State<AppState>,
    user: AuthUser,
    perms: PermissionContext,
    caller: ApiCaller,
    Path(asset_uuid_str): Path<String>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> AppResult<Response> {
    if !perms.assets_manage {
        return Err(AppError::forbidden("assets:manage"));
    }
    // A provisioning key counts its fetches with its tests; the other
    // keys never had a limit here.
    if caller.provision_key().is_some()
        && let Some(seconds) = connection_test::key_must_wait(&state, caller).await?
    {
        return Ok(connection_test::wait_response(seconds));
    }
    let expected = params.get("expected_new_fingerprint").cloned();
    let mut reached = false;
    let pinned = pin_rdp_server_cert(
        &state,
        &user,
        &perms,
        caller,
        &asset_uuid_str,
        &params,
        &mut reached,
    )
    .await;
    if reached {
        audit_pin(
            &state,
            &user,
            caller,
            &asset_uuid_str,
            "rdp_server_cert",
            expected.as_deref(),
            &pinned,
        );
    }
    pinned.map(|(_, answer)| Json(answer).into_response())
}

/// The work of [`fetch_rdp_server_cert_api`]: what happened, for the audit log, and the
/// answer.
async fn pin_rdp_server_cert(
    state: &AppState,
    user: &AuthUser,
    perms: &PermissionContext,
    caller: ApiCaller,
    asset_uuid_str: &str,
    params: &std::collections::HashMap<String, String>,
    reached: &mut bool,
) -> AppResult<(&'static str, serde_json::Value)> {
    let confirm = params.get("confirm").map(|v| v == "true").unwrap_or(false);
    // A confirmation names the change it accepts: the two fingerprints
    // the `key_changed` answer reported. Refused before the target is
    // asked anything.
    let expected_old = params.get("expected_old_fingerprint").map(String::as_str);
    let expected_new = params.get("expected_new_fingerprint").map(String::as_str);
    if confirm && (expected_old.is_none() || expected_new.is_none()) {
        return Err(AppError::Validation(
            crate::models::asset::PIN_CONFIRM_PARAMS_MESSAGE.to_string(),
        ));
    }

    let asset_uuid = Uuid::parse_str(asset_uuid_str)
        .map_err(|_| AppError::Validation("Invalid UUID format".to_string()))?;

    let proxy_client = state
        .rdp_proxy
        .as_ref()
        .ok_or_else(|| AppError::Internal(anyhow::anyhow!("RDP proxy not available")))?;

    let mut conn = crate::db::get_connection(&state.db_pool).await?;

    let asset: Asset = provision_scope::load_asset(&mut conn, asset_uuid, caller).await?;
    *reached = true;

    if asset.asset_type != AssetType::Rdp {
        return Err(AppError::Validation(
            "Certificate fetch is only available for RDP assets".to_string(),
        ));
    }
    // Before the target is asked anything; checked again, under the lock
    // of the asset, when the pin is stored. A pin that is already the
    // expected one is said to be before the gateway is refused: a script
    // can be run twice.
    provision_scope::refuse_if_frozen(&mut conn, asset.id, caller).await?;
    if caller.provision_key().is_some() && expected_new.is_none() {
        return Err(AppError::Validation(
            EXPECTED_FINGERPRINT_REQUIRED.to_string(),
        ));
    }
    if let Some(answer) = existing_pin(
        &asset,
        crate::models::asset::TrustAnchorFlag::RdpServerCertMismatch,
        expected_new,
        caller,
    )? {
        return Ok(("already_pinned", answer));
    }
    provision_scope::refuse_gateway_with_dependents(&mut conn, asset.id, caller).await?;
    // Not kept while the target is awaited: one that never answers would
    // hold it.
    drop(conn);

    let stored_spki = asset
        .connection_config
        .get("rdp_server_cert_spki")
        .and_then(|v| v.as_str())
        .map(String::from);
    let stored_fingerprint = asset
        .connection_config
        .get("rdp_server_cert_fingerprint")
        .and_then(|v| v.as_str())
        .map(String::from);

    let supervisor_ref = state.supervisor.as_deref();
    let asset_uuid_str_for_token = asset_uuid.to_string();
    let identity = crate::ipc::CertFetchIdentity {
        access_client: state.access_client.as_ref(),
        user_uuid: &user.uuid,
        asset_uuid: &asset_uuid_str_for_token,
        caller_has_assets_manage: perms.assets_manage,
        probe: false,
    };
    let (server_spki, fingerprint) = proxy_client
        .fetch_server_cert(
            &asset.hostname,
            asset.port as u16,
            supervisor_ref,
            Some(identity),
        )
        .await?;

    // The first pin is the one nothing vouches for: it is what the
    // caller expected, or it is not stored.
    if stored_spki.is_none()
        && expected_new.is_some_and(|expected| !same_fingerprint(expected, &fingerprint))
    {
        tracing::warn!(
            asset_uuid = %asset_uuid,
            "The target does not present the expected identity: nothing is pinned"
        );
        return Err(AppError::Conflict(UNEXPECTED_FINGERPRINT.to_string()));
    }

    let old_fp = stored_fingerprint.as_deref().unwrap_or("unknown");
    if let Some(ref old_spki) = stored_spki
        && old_spki != &server_spki
        // A confirmation counts only for the change it names.
        && !crate::models::asset::confirms_pin_change(
            confirm,
            expected_old,
            expected_new,
            old_fp,
            &fingerprint,
        )
    {
        tracing::warn!(
            asset_uuid = %asset_uuid,
            old_fingerprint = %old_fp,
            new_fingerprint = %fingerprint,
            "RDP server certificate CHANGED on remote server - possible MITM attack"
        );
        return Ok((
            "changed",
            serde_json::json!({
                "success": false,
                "key_changed": true,
                "old_fingerprint": old_fp,
                "new_fingerprint": fingerprint,
                "message": "The remote server's RDP TLS certificate has changed. \
                    This could indicate a man-in-the-middle attack. \
                    To accept the new certificate, repeat the request with \
                    confirm=true, expected_old_fingerprint and \
                    expected_new_fingerprint set to the two fingerprints of this \
                    answer."
            }),
        ));
    }

    let mut conn = crate::db::get_connection(&state.db_pool).await?;
    let actor_id = crate::services::audit_authors::resolve_actor_id(&mut conn, &user.uuid).await;

    // As for the SSH host key: three keys, in place, conditional on the
    // pin that was read.
    let patch = crate::models::asset::ConfigPatch::new()
        .set("rdp_server_cert_fingerprint", fingerprint.clone())
        .set("rdp_server_cert_spki", server_spki.clone())
        .remove("rdp_server_cert_mismatch")
        .expecting("rdp_server_cert_spki", stored_spki.as_deref())
        .at_address(&asset.hostname, asset.port)
        .stamped_by(actor_id);
    drop(conn);
    let announced = announce_pin(
        state,
        user,
        caller,
        (asset_uuid, "rdp_server_cert"),
        (&fingerprint, expected_new),
    )
    .await?;
    let stored = match state.db_pool.get().await {
        Ok(mut conn) => provision_scope::store_pin(&mut conn, &asset, &patch, false, caller).await,
        Err(e) => {
            announced.not_done();
            return Err(AppError::Internal(anyhow::anyhow!("DB error: {}", e)));
        }
    };
    match &stored {
        Ok(1) => announced.done(),
        Ok(_) => announced.not_done(),
        Err(e) => announced.failed(e),
    }
    if stored? != 1 {
        return Err(AppError::Conflict(
            crate::models::asset::PIN_CHANGED_MESSAGE.to_string(),
        ));
    }

    Ok((
        "pinned",
        serde_json::json!({
            "success": true,
            "server_spki": server_spki,
            "fingerprint": fingerprint,
        }),
    ))
}

/// VAU-001: get the RDP server-certificate verification status for an asset
/// (admin zone).
///
/// GET /api/v1/assets/manage/{uuid}/rdp-server-cert
///
/// Returns a JSON object with one of three statuses:
/// - `"verified"`: a certificate is pinned and no mismatch has been detected.
/// - `"mismatch"`: a certificate is pinned but a connection attempt detected
///   that the server's certificate has changed.
/// - `"no_key"`: no certificate has been pinned yet.
///
/// Mirrors `get_ssh_host_key_status`.
pub async fn get_rdp_server_cert_status(
    State(state): State<AppState>,
    _user: AuthUser,
    perms: PermissionContext,
    caller: ApiCaller,
    Path(asset_uuid_str): Path<String>,
) -> AppResult<Json<serde_json::Value>> {
    if !perms.assets_manage {
        return Err(AppError::forbidden("assets:manage"));
    }

    let asset_uuid = Uuid::parse_str(&asset_uuid_str)
        .map_err(|_| AppError::Validation("Invalid UUID format".to_string()))?;

    let mut conn = crate::db::get_connection(&state.db_pool).await?;

    let asset: Asset = provision_scope::load_asset(&mut conn, asset_uuid, caller).await?;

    if asset.asset_type != AssetType::Rdp {
        return Err(AppError::Validation(
            "Certificate status is only available for RDP assets".to_string(),
        ));
    }

    let spki = asset
        .connection_config
        .get("rdp_server_cert_spki")
        .and_then(|v| v.as_str());
    let fingerprint = asset
        .connection_config
        .get("rdp_server_cert_fingerprint")
        .and_then(|v| v.as_str());
    let is_mismatch = asset
        .connection_config
        .get("rdp_server_cert_mismatch")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let response = match (spki, fingerprint) {
        (Some(s), Some(fp)) => {
            let cert_status = if is_mismatch { "mismatch" } else { "verified" };
            serde_json::json!({
                "status": cert_status,
                "fingerprint": fp,
                "server_spki": s,
            })
        }
        _ => serde_json::json!({
            "status": "no_key",
        }),
    };

    Ok(Json(response))
}

#[cfg(test)]
mod tests {
    //! Source-level invariants on this admin-only API module.

    /// The admin "Manage Assets" API must NEVER expose a code path
    /// that can open a session. Forbidden tokens are built from
    /// `format!` so the test cannot match its own assertion strings.
    #[test]
    fn module_source_has_no_session_opening_path() {
        let source = include_str!("manage_assets.rs");
        let body = source
            .split("#[cfg(test)]")
            .next()
            .expect("module always has a non-test prefix");
        let stripped: String = body
            .lines()
            .map(|l| {
                let t = l.trim_start();
                if t.starts_with("//") { "" } else { l }
            })
            .collect::<Vec<_>>()
            .join("\n");

        let forbidden = [
            format!("connect{}rdp", "-"),
            format!("connect{}ssh", "_"),
            format!("submit{}access{}request", "_", "_"),
            format!("ws{}://", "s"),
            format!("Web{}Socket", ""),
        ];

        for pat in &forbidden {
            assert!(
                !stripped.contains(pat.as_str()),
                "api/manage_assets.rs (admin zone) must never reference '{}'",
                pat
            );
        }
    }

    /// Every public handler exported by this module MUST gate on
    /// `perms.assets_manage` in its first ~30 lines (defence-in-depth).
    #[test]
    fn every_public_handler_gates_on_assets_manage() {
        let source = include_str!("manage_assets.rs");
        let body = source
            .split("#[cfg(test)]")
            .next()
            .expect("module always has a non-test prefix");

        let gate_pattern = format!("perms.assets_{}", "manage");

        let mut cursor = 0usize;
        let needle = "pub async fn ";
        while let Some(pos) = body[cursor..].find(needle) {
            let absolute = cursor + pos;
            let slice_end = body[absolute..]
                .lines()
                .take(30)
                .map(|l| l.len() + 1)
                .sum::<usize>();
            let slice = &body[absolute..(absolute + slice_end).min(body.len())];

            let after_needle = &body[absolute + needle.len()..];
            let name: String = after_needle
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();

            assert!(
                slice.contains(gate_pattern.as_str()),
                "admin API handler `{name}` must gate on `{gate_pattern}` in its \
                 first ~30 lines (defence-in-depth even if the routing layer \
                 fails); not found in `api/manage_assets.rs`",
            );

            cursor = absolute + needle.len();
        }
    }
}
