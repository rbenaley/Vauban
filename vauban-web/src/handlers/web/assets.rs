//! User-zone "Assets" handlers — issue #27 asset zone split.
//!
//! These handlers serve the user-facing `/assets` catalogue. Every row
//! is filtered by the caller's access rules and exposes ONLY two
//! actions: `Connect` (SSH/RDP, via `handlers::web::ssh::connect_ssh`
//! and `handlers::web::rdp::connect_rdp`) or `Request access` (via
//! `handlers::web::sessions::submit_access_request`).
//!
//! There is no detail page, no create / edit / delete affordance and no
//! View link in the user zone. All CRUD lives in
//! [`crate::handlers::web::manage_assets`] under the gated
//! `/assets/manage/*` sub-tree (`assets:manage` Casbin permission).
//!
//! Source-level invariants are enforced by
//! `vauban-web/tests/web/asset_user_zone_no_crud_test.rs`, which scans
//! both this module and `templates/assets/asset_list.html` for any
//! `assets/new`, `assets/manage`, `/edit`, `/delete`, `assets_manage`,
//! `New asset`, `Edit`, `Delete`, `View` action labels and any
//! `diesel::insert_into(assets::table)` / `diesel::update(assets::table)`
//! / `diesel::delete(assets::table)` mutation. Mutation in this file is
//! a regression by definition.
use super::*;
use crate::models::asset::AssetType;

const ASSETS_PER_PAGE: i64 = 30;

/// User-facing asset catalogue (filtered by access rules).
///
/// Renders the `templates/assets/asset_list.html` template with
/// per-row Connect / Request affordances. The gated admin list
/// (`/assets/manage`) lives in
/// [`crate::handlers::web::manage_assets::manage_asset_list`].
pub async fn asset_list(
    State(state): State<AppState>,
    incoming_flash: IncomingFlash,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    browser_tz: BrowserTz,
    Query(params): Query<HashMap<String, String>>,
) -> Result<impl IntoResponse, AppError> {
    let user = Some(user_context_from_auth(&auth_user));
    let base = BaseTemplate::new("Assets".to_string(), user.clone(), browser_tz.0)
        .with_current_path("/assets")
        .with_messages(flash_messages_for_template(&incoming_flash));
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();

    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {}", e)))?;

    use crate::services::list_filters::{opt_filter, paginate, parse_page};

    let search_filter = opt_filter(&params, "search");
    let type_filter = opt_filter(&params, "type");
    let status_filter = opt_filter(&params, "status");
    let page = parse_page(&params);

    // Resolve user internal ID for ALL users (incl. superuser/staff) so that
    // the listing, the per-row "Request Access" badge, and the connect
    // handler all consult the same access policy. The historical
    // privileged-user bypass produced a UI that pretended access rules
    // didn't apply to admins, while the connect handler (since febd388)
    // and `submit_access_request` enforced them anyway.
    let user_internal_id: i32 = crate::schema::users::table
        .filter(
            crate::schema::users::uuid
                .eq(::uuid::Uuid::parse_str(&auth_user.uuid).unwrap_or_default()),
        )
        .select(crate::schema::users::id)
        .first(&mut conn)
        .await
        .map_err(crate::error::missing_row(AppError::Authorization(
            "User not found".to_string(),
        )))?;

    // Resolve accessible asset IDs once for everyone, including superusers.
    // The bootstrap superuser MUST own at least one access_rule for itself
    // (the Vauban admin runbook covers this); otherwise its asset list will
    // legitimately be empty, mirroring what the proxy would enforce.
    // With `assets:connect_sftp` (off while the listener is off), a rule
    // for `sftp` lists the SSH assets of its group too.
    drop(conn);
    let accessible_ids: Vec<i32> = crate::services::access::list_accessible_asset_ids_with(
        &state.access_client,
        &state.db_pool,
        user_internal_id,
        perms.assets_connect_sftp,
    )
    .await?;
    let mut conn = crate::db::get_connection(&state.db_pool).await?;

    let mut count_query = schema_assets::table
        .filter(schema_assets::is_deleted.eq(false))
        .into_boxed();

    count_query = count_query.filter(schema_assets::id.eq_any(accessible_ids.clone()));
    // Industrial kill-switch (layer 2 of 4): when `industrial.enabled
    // = false`, every `iacs_*` row is filtered out at the DB level so
    // the user-zone /assets list does not leak the existence of the
    // industrial surface. The Connect button + sidebar entry are
    // already hidden by the PermissionContext collapse (layer 1); the
    // form options + handler POST guards are layers 3-4. See the
    // `industrial gate hide iacs surface` plan.
    if !state.config.industrial.enabled {
        count_query =
            count_query.filter(schema_assets::asset_type.ne_all(AssetType::iacs_variants()));
    }
    // SQL listener switch: while `[ssh.database].enabled = false`, the
    // SQL assets are filtered out at the DB level. They have no
    // Connect button and nothing else to offer then; listing them
    // would show rows nobody can act on.
    if !state.config.ssh.database.enabled {
        count_query = count_query
            .filter(schema_assets::asset_type.ne_all([AssetType::Mysql, AssetType::Postgres]));
    }
    // The same for `[mcp].enabled = false`: nobody can open them.
    if !state.config.mcp.enabled {
        count_query = count_query.filter(schema_assets::asset_type.ne(AssetType::Mcp));
    }
    if let Some(ref search) = search_filter
        && !search.is_empty()
    {
        let pattern = crate::db::like_contains(search);
        count_query = count_query.filter(
            schema_assets::name
                .ilike(pattern.clone())
                .or(schema_assets::hostname.ilike(pattern)),
        );
    }
    if let Some(ref asset_type) = type_filter
        && !asset_type.is_empty()
    {
        match AssetType::parse_filter(asset_type) {
            crate::models::asset::AssetTypeFilter::One(parsed) => {
                count_query = count_query.filter(schema_assets::asset_type.eq(parsed));
            }
            crate::models::asset::AssetTypeFilter::IacsAll => {
                count_query = count_query
                    .filter(schema_assets::asset_type.eq_any(AssetType::iacs_variants()));
            }
            crate::models::asset::AssetTypeFilter::Unknown => {
                count_query = count_query.filter(schema_assets::id.eq(-1));
            }
        }
    }
    if let Some(ref status_val) = status_filter
        && !status_val.is_empty()
    {
        count_query = count_query.filter(schema_assets::status.eq(status_val));
    }

    let total_items: i64 = count_query.count().get_result(&mut conn).await.unwrap_or(0);
    let window = paginate(
        usize::try_from(total_items).unwrap_or(0),
        page,
        usize::try_from(ASSETS_PER_PAGE).unwrap_or(30),
    );

    let mut query = schema_assets::table
        .filter(schema_assets::is_deleted.eq(false))
        .into_boxed();

    query = query.filter(schema_assets::id.eq_any(accessible_ids.clone()));
    // Industrial kill-switch (layer 2 of 4): same DB-level filter as
    // applied to `count_query` above. Both queries MUST stay in
    // lock-step or pagination would surface "0 rows" on a count of
    // N IACS rows that the user cannot actually see.
    if !state.config.industrial.enabled {
        query = query.filter(schema_assets::asset_type.ne_all(AssetType::iacs_variants()));
    }
    // SQL listener switch: same filter as on `count_query` above.
    if !state.config.ssh.database.enabled {
        query =
            query.filter(schema_assets::asset_type.ne_all([AssetType::Mysql, AssetType::Postgres]));
    }
    if !state.config.mcp.enabled {
        query = query.filter(schema_assets::asset_type.ne(AssetType::Mcp));
    }
    if let Some(ref search) = search_filter
        && !search.is_empty()
    {
        let pattern = crate::db::like_contains(search);
        query = query.filter(
            schema_assets::name
                .ilike(pattern.clone())
                .or(schema_assets::hostname.ilike(pattern)),
        );
    }
    if let Some(ref asset_type) = type_filter
        && !asset_type.is_empty()
    {
        match AssetType::parse_filter(asset_type) {
            crate::models::asset::AssetTypeFilter::One(parsed) => {
                query = query.filter(schema_assets::asset_type.eq(parsed));
            }
            crate::models::asset::AssetTypeFilter::IacsAll => {
                query = query.filter(schema_assets::asset_type.eq_any(AssetType::iacs_variants()));
            }
            crate::models::asset::AssetTypeFilter::Unknown => {
                query = query.filter(schema_assets::id.eq(-1));
            }
        }
    }
    if let Some(ref status_val) = status_filter
        && !status_val.is_empty()
    {
        query = query.filter(schema_assets::status.eq(status_val));
    }

    #[allow(clippy::type_complexity)]
    let db_assets: Vec<(
        i32,
        ::uuid::Uuid,
        String,
        String,
        i32,
        AssetType,
        String,
        serde_json::Value,
        Option<String>,
        Option<i32>,
    )> = query
        .select((
            schema_assets::id,
            schema_assets::uuid,
            schema_assets::name,
            schema_assets::hostname,
            schema_assets::port,
            schema_assets::asset_type,
            schema_assets::status,
            schema_assets::connection_config,
            schema_assets::db_route_mode,
            schema_assets::ssh_gateway_asset_id,
        ))
        .order(schema_assets::name.asc())
        .limit(window.limit_i64())
        .offset(window.offset_i64())
        .load(&mut conn)
        .await?;

    let displayed_asset_ids: Vec<i32> = db_assets.iter().map(|(id, ..)| *id).collect();

    // Compute the approval / approved sets for ALL users (incl. superusers).
    // Skipping this step for admins is what made the row render the blue
    // "Connect" button on assets that actually require approval — see the
    // top-of-handler comment in the legacy revision.
    //
    // NOTE: the virtual "All assets" group has no rows in `asset_asset_groups`
    // (enforced by a DB trigger). An INNER JOIN through that table silently
    // misses any access rule whose `asset_group_id` is the virtual id, causing
    // `requires_request` to be false even though approval is required. We
    // handle this with a separate query that detects such rules and, when
    // found, marks every asset on the current page as requiring approval.
    let (approval_set, approved_set, mfa_set) = {
        use crate::schema::{access_rules, asset_asset_groups, user_groups};

        let mut approval_ids: Vec<i32> = access_rules::table
            .inner_join(
                asset_asset_groups::table
                    .on(asset_asset_groups::asset_group_id.eq(access_rules::asset_group_id)),
            )
            .inner_join(
                user_groups::table.on(user_groups::group_id.eq(access_rules::user_group_id)),
            )
            .filter(user_groups::user_id.eq(user_internal_id))
            .filter(access_rules::is_active.eq(true))
            .filter(access_rules::require_approval.eq(true))
            .filter(asset_asset_groups::asset_id.eq_any(&displayed_asset_ids))
            .select(asset_asset_groups::asset_id)
            .distinct()
            .load(&mut conn)
            .await
            .unwrap_or_default();

        let virtual_id = crate::services::virtual_group::virtual_asset_group_id();
        let virtual_approval_count: i64 = access_rules::table
            .inner_join(
                user_groups::table.on(user_groups::group_id.eq(access_rules::user_group_id)),
            )
            .filter(user_groups::user_id.eq(user_internal_id))
            .filter(access_rules::is_active.eq(true))
            .filter(access_rules::require_approval.eq(true))
            .filter(access_rules::asset_group_id.eq(virtual_id))
            .select(diesel::dsl::count_star())
            .first(&mut conn)
            .await
            .unwrap_or(0);
        if virtual_approval_count > 0 {
            approval_ids.extend_from_slice(&displayed_asset_ids);
            approval_ids.sort_unstable();
            approval_ids.dedup();
        }

        // The Connect button follows the approval of the session the
        // button opens. An approval for file transfer (`sftp`) is not
        // one: it has its own flag, further down.
        let approved_ids: Vec<i32> = proxy_sessions::table
            .filter(proxy_sessions::user_id.eq(user_internal_id))
            .filter(proxy_sessions::session_type.ne(crate::models::session::SessionType::Sftp))
            .filter(proxy_sessions::status.eq("approved"))
            .filter(
                proxy_sessions::expires_at
                    .is_null()
                    .or(proxy_sessions::expires_at.gt(diesel::dsl::now)),
            )
            .filter(proxy_sessions::asset_id.eq_any(&displayed_asset_ids))
            .select(proxy_sessions::asset_id)
            .distinct()
            .load(&mut conn)
            .await
            .unwrap_or_default();

        // Issue #34: per-row MFA flag so the inlined Request-Access
        // modal on /assets knows whether to render the TOTP field
        // without a detour through a detail page. Same predicate as
        // the legacy `asset_user_view`: we union the per-group rules
        // with the virtual all-assets group, then collapse to a
        // HashSet for O(1) lookup. Single query for the group-level
        // rules; one extra `count` for the virtual group (cardinality
        // 0 or 1 access_rule entry against ~100s of rows on the page).
        let mut mfa_ids: Vec<i32> = access_rules::table
            .inner_join(
                asset_asset_groups::table
                    .on(asset_asset_groups::asset_group_id.eq(access_rules::asset_group_id)),
            )
            .inner_join(
                user_groups::table.on(user_groups::group_id.eq(access_rules::user_group_id)),
            )
            .filter(user_groups::user_id.eq(user_internal_id))
            .filter(access_rules::is_active.eq(true))
            .filter(access_rules::require_mfa.eq(true))
            .filter(asset_asset_groups::asset_id.eq_any(&displayed_asset_ids))
            .select(asset_asset_groups::asset_id)
            .distinct()
            .load(&mut conn)
            .await
            .unwrap_or_default();

        let virtual_mfa_count: i64 = access_rules::table
            .inner_join(
                user_groups::table.on(user_groups::group_id.eq(access_rules::user_group_id)),
            )
            .filter(user_groups::user_id.eq(user_internal_id))
            .filter(access_rules::is_active.eq(true))
            .filter(access_rules::require_mfa.eq(true))
            .filter(access_rules::asset_group_id.eq(virtual_id))
            .select(diesel::dsl::count_star())
            .first(&mut conn)
            .await
            .unwrap_or(0);
        if virtual_mfa_count > 0 {
            mfa_ids.extend_from_slice(&displayed_asset_ids);
            mfa_ids.sort_unstable();
            mfa_ids.dedup();
        }

        let a_set: std::collections::HashSet<i32> = approval_ids.into_iter().collect();
        let p_set: std::collections::HashSet<i32> = approved_ids.into_iter().collect();
        let m_set: std::collections::HashSet<i32> = mfa_ids.into_iter().collect();
        (a_set, p_set, m_set)
    };

    // SFTP button per SSH asset. Skipped without `assets:connect_sftp`
    // (off when `[ssh.sftp].enabled = false`): every row stays Hidden.
    let (sftp_buttons, terminal_granted) = if perms.assets_connect_sftp {
        let ids: Vec<i32> = db_assets.iter().map(|row| row.0).collect();
        (
            crate::services::sftp_mandate::asset_buttons(&mut conn, user_internal_id, &ids).await,
            // Which of these assets a rule grants the terminal on: an
            // SSH asset listed through `sftp` alone has no Connect.
            Some(
                crate::services::sftp_mandate::assets_granted(
                    &mut conn,
                    user_internal_id,
                    &ids,
                    "ssh",
                )
                .await,
            ),
        )
    } else {
        (std::collections::HashMap::new(), None)
    };

    // SQL access per SQL asset, for the engines the caller holds the
    // permission of (both off while `[ssh.database]` is off). Whether
    // the SQL proxy is ready decides between a button and a line that
    // says the service is unavailable.
    let sql_buttons = {
        use shared::db_mandate::Engine;
        let engines: Vec<Engine> = [
            (Engine::Mysql, perms.assets_connect_mysql),
            (Engine::Postgres, perms.assets_connect_postgres),
        ]
        .into_iter()
        .filter_map(|(engine, allowed)| allowed.then_some(engine))
        .collect();
        let sql_assets: Vec<(i32, Engine)> = db_assets
            .iter()
            .filter_map(|row| row.5.sql_engine().map(|engine| (row.0, engine)))
            .collect();
        if engines.is_empty() || sql_assets.is_empty() {
            std::collections::HashMap::new()
        } else {
            crate::services::db_mandate::asset_buttons(
                &mut conn,
                user_internal_id,
                &sql_assets,
                &engines,
                crate::services::db_mandate::service_available(&state),
            )
            .await
        }
    };

    let gateway_ids: Vec<i32> = db_assets.iter().filter_map(|row| row.9).collect();
    let gateway_hostnames =
        crate::services::asset_list_identity::load_gateway_hostnames(&mut conn, &gateway_ids)
            .await?;

    let asset_items: Vec<AssetListItem> = db_assets
        .into_iter()
        .map(
            |(
                id,
                uuid,
                name,
                hostname,
                port,
                asset_type,
                status,
                config,
                db_route_mode,
                gateway_id,
            )| {
                // The `asset_type` column is decoded into the strict
                // `AssetType` enum at the Diesel layer (see
                // `models::asset::AssetType::FromSql`), so we already
                // hold the typed value here. The DB CHECK constraint
                // (`assets_asset_type_chk`) ensures no unknown
                // variant can ever reach this path.
                let identity = crate::services::asset_list_identity::identity_for(
                    asset_type,
                    &hostname,
                    port,
                    &config,
                    db_route_mode.as_deref(),
                    crate::services::asset_list_identity::gateway_hostname_for(
                        db_route_mode.as_deref(),
                        gateway_id,
                        &gateway_hostnames,
                    ),
                );
                AssetListItem {
                    // SSH assets only, and only with the permission (which
                    // is off when the listener is off).
                    sftp: if asset_type == crate::models::asset::AssetType::Ssh {
                        sftp_buttons.get(&id).copied().unwrap_or_default()
                    } else {
                        Default::default()
                    },
                    terminal_hidden: asset_type == crate::models::asset::AssetType::Ssh
                        && terminal_granted
                            .as_ref()
                            .is_some_and(|granted| !granted.contains(&id)),
                    is_sql: identity.is_sql,
                    sql: sql_buttons.get(&id).copied().unwrap_or_default(),
                    sql_engine_label: identity.sql_engine_label,
                    requires_request: approval_set.contains(&id) && !approved_set.contains(&id),
                    require_mfa: mfa_set.contains(&id),
                    id,
                    uuid,
                    name,
                    hostname,
                    port,
                    asset_type: asset_type.to_string(),
                    status,
                    group_name: None,
                    is_iacs: identity.is_iacs,
                    iacs_protocol_label: identity.iacs_protocol_label.clone(),
                    identity,
                    list_name_is_link: false,
                }
            },
        )
        .collect();

    let pagination = (total_items > 0).then(|| window.to_pagination());

    // Pre-resolve `user_has_active_ews` once for the entire page so
    // the template branch on the IACS Connect button stays a pure
    // boolean read (no Askama-side DB call). "Active" = neither
    // disabled (`disabled_at IS NULL`) nor offboarded (`offboarded_at
    // IS NULL`); the partial unique index `ews_active_fingerprint_uniq`
    // already enforces the exclusivity at the DB layer.
    let user_has_active_ews: bool = {
        use crate::schema::ews;
        let count: i64 = ews::table
            .filter(ews::user_id.eq(user_internal_id))
            .filter(ews::disabled_at.is_null())
            .filter(ews::offboarded_at.is_null())
            .select(diesel::dsl::count_star())
            .first(&mut conn)
            .await
            .unwrap_or(0);
        count > 0
    };

    let template = AssetListTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        assets: asset_items,
        pagination,
        search: search_filter,
        type_filter,
        status_filter,
        asset_types: AssetType::filter_options_with_sql(
            state.config.industrial.enabled,
            state.config.ssh.database.enabled,
        ),
        statuses: crate::models::asset::AssetStatus::filter_options(),
        require_justification: state.config.security.require_justification,
        iacs_request_allowed: perms.iacs_request,
        iacs_connect_allowed: perms.assets_connect_iacs,
        user_has_active_ews,
    };

    let html = template
        .render()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Template render error: {}", e)))?;
    Ok(Html(html))
}

/// User-facing asset connect page -- REMOVED.
///
/// Was `GET /assets/{uuid}` and rendered a per-asset detail page.
/// The page was an information-disclosure surface: every caller with
/// `assets:read` (i.e. EVERY user) loaded `description`,
/// `ssh_host_key_fingerprint`, `created_at`, `updated_at`, the asset
/// `uuid` in plain HTML, and the `group_name` -- including users who
/// had NOT yet been granted access (i.e. for whom the modal "Request
/// Access" was about to be opened).  All these fields except hostname
/// and port are gone from the user zone now: hostname/port stays in
/// `/assets` (catalogue browsing is permitted by the `assets:read`
/// contract), the rest moves to `/assets/manage/{uuid}` behind the
/// `assets:manage` Casbin gate.
///
/// The two modaux (Request Access / Justification) are inlined on the
/// `/assets` list so the user never has to load a detail page just to
/// open a modal.  See `gone_asset_user_view` below.
///
/// # Why 410 (and not 308 to /assets)
///
/// 410 Gone is a deliberate dead-end:
///
/// - It is NOT cached aggressively by browsers / proxies.
/// - It is auditable: a single grep on access logs reveals every
///   client still hitting the legacy URL (bookmarks, vendor
///   integrations, scripts) so we can reach out instead of silently
///   redirecting and hiding the migration.
/// - It is anti-enumeration: a 410 is returned to ANY UUID (existing
///   or not, accessible or not) so the route is not an oracle for
///   asset existence.  The body NEVER echoes the UUID, the asset
///   name, or any DB-derived field.
/// - It does NOT bounce back to `/assets`: a redirect would carry the
///   referer fragment (`#request-access`, `#justify`) which used to
///   auto-open a modal client-side, but the new modaux are now driven
///   by per-row buttons -- the hash navigation has no consumer left.
///
/// The handler intentionally takes no DB connection, no permission
/// extractor, and no UUID parse: it is a pure constant-time response
/// that cannot leak a 200 vs 410 timing difference between known and
/// unknown UUIDs (the upstream Casbin middleware still applies, so an
/// unauthenticated caller is bounced to /login first).
// allow-ungated: constant 410 tombstone, no data access, no oracle
pub async fn gone_asset_user_view(
    axum::extract::Path(_asset_uuid_str): axum::extract::Path<String>,
) -> Response {
    use axum::http::StatusCode;
    // Constant body: no UUID, no asset name, no DB field.  Audit-grep
    // friendly.  Browsers render this as plain text under the
    // axum default error response; HTMX swallows it as an error.
    (
        StatusCode::GONE,
        [(axum::http::header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        "Asset detail page has moved to /assets (modaux inlined). Admin asset details live at /assets/manage/{uuid}.\n",
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_assets_per_page_is_30() {
        assert_eq!(super::ASSETS_PER_PAGE, 30);
    }

    #[test]
    fn test_asset_list_handler_uses_pagination() {
        let source = include_str!("assets.rs");
        let fn_start = source
            .find("fn asset_list")
            .expect("asset_list handler must exist");
        let fn_end = source[fn_start..]
            .find("\npub async fn ")
            .map(|p| fn_start + p)
            .unwrap_or(source.len());
        let body = &source[fn_start..fn_end];

        assert!(
            body.contains("ASSETS_PER_PAGE"),
            "asset_list must use ASSETS_PER_PAGE constant"
        );
        assert!(
            body.contains(".count()"),
            "asset_list must execute a COUNT query"
        );
        assert!(
            body.contains(".offset("),
            "asset_list must use .offset() for pagination"
        );
        assert!(
            body.contains("to_pagination()"),
            "asset_list must build its Pagination via the shared PageWindow seam"
        );
        assert!(
            !body.contains(".limit(50)"),
            "asset_list must not hardcode .limit(50)"
        );
    }

    #[test]
    fn test_asset_list_handler_parses_page_param() {
        let source = include_str!("assets.rs");
        let fn_start = source
            .find("fn asset_list")
            .expect("asset_list handler must exist");
        let fn_end = source[fn_start..]
            .find("\npub async fn ")
            .map(|p| fn_start + p)
            .unwrap_or(source.len());
        let body = &source[fn_start..fn_end];

        // Page parsing goes through the shared seam: `parse_page` reads
        // the 'page' query parameter and floors it at 1.
        assert!(
            body.contains("parse_page(&params)"),
            "asset_list must parse the page via list_filters::parse_page"
        );
    }

    #[test]
    fn test_asset_list_handler_clamps_page_to_total() {
        let source = include_str!("assets.rs");
        let fn_start = source
            .find("fn asset_list")
            .expect("asset_list handler must exist");
        let fn_end = source[fn_start..]
            .find("\npub async fn ")
            .map(|p| fn_start + p)
            .unwrap_or(source.len());
        let body = &source[fn_start..fn_end];

        // The clamp to total_pages now lives in `list_filters::paginate`
        // (pinned by list_filters_proptest); the handler must delegate.
        assert!(
            body.contains("paginate("),
            "asset_list must clamp the page via list_filters::paginate"
        );
    }

    #[test]
    fn test_asset_list_queries_approval_rules() {
        let source = include_str!("assets.rs");
        let fn_start = source
            .find("fn asset_list")
            .expect("asset_list handler must exist");
        let fn_end = source[fn_start..]
            .find("\npub async fn ")
            .map(|p| fn_start + p)
            .unwrap_or(source.len());
        let body = &source[fn_start..fn_end];

        assert!(
            body.contains("require_approval"),
            "asset_list must query access_rules.require_approval"
        );
        assert!(
            body.contains("asset_asset_groups"),
            "asset_list must join asset_asset_groups for approval check"
        );
    }

    #[test]
    fn test_asset_list_queries_approved_sessions() {
        let source = include_str!("assets.rs");
        let fn_start = source
            .find("fn asset_list")
            .expect("asset_list handler must exist");
        let fn_end = source[fn_start..]
            .find("\npub async fn ")
            .map(|p| fn_start + p)
            .unwrap_or(source.len());
        let body = &source[fn_start..fn_end];

        assert!(
            body.contains("status.eq(\"approved\")"),
            "asset_list must query approved sessions"
        );
        assert!(
            body.contains("expires_at"),
            "asset_list must check expires_at for approved sessions"
        );
    }

    #[test]
    fn test_asset_list_uses_hashset_for_lookup() {
        let source = include_str!("assets.rs");
        let fn_start = source
            .find("fn asset_list")
            .expect("asset_list handler must exist");
        let fn_end = source[fn_start..]
            .find("\npub async fn ")
            .map(|p| fn_start + p)
            .unwrap_or(source.len());
        let body = &source[fn_start..fn_end];

        assert!(
            body.contains("HashSet"),
            "asset_list must use HashSet for O(1) lookup"
        );
        assert!(
            body.contains("approval_set.contains"),
            "asset_list must use approval_set.contains for lookup"
        );
    }
}
