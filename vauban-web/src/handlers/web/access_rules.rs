/// Web CRUD handlers for access rules.
use super::rule_form::{
    Draft, draft_of, refused_by_access, rule_state, rule_texts, state_wanted, validity_from_form,
};
use super::*;

use crate::services::mcp_rule_audit::RuleChange;
use crate::templates::assets::access_list::AccessRuleListItem;
use crate::templates::assets::{
    AccessRuleCreateForm, AccessRuleCreateTemplate, AccessRuleDetailData, AccessRuleDetailTemplate,
    AccessRuleEdit, AccessRuleEditTemplate, GroupOption,
};
use shared::messages::{ASSET_GROUP_KIND_ALL, AccessRuleData, GroupOption as IpcGroupOption};

fn protocols_include_mcp(protocols: &[String]) -> bool {
    protocols.iter().any(|p| p == "mcp")
}

fn mcp_access_edit_path(uuid: &str) -> String {
    format!("/sessions/mcp/access/{uuid}/edit")
}

/// Map IPC `GroupOption`s into template `GroupOption`s for the access-rule
/// editor. Virtual asset groups (`kind == "all"`) are flagged with
/// `is_virtual = true`, so the template can render the "Virtual" badge and
/// the dynamic asset count, and ordered FIRST in the dropdown so they
/// stand out from regular static groups.
///
/// `dynamic_asset_count` is the live count of non-deleted assets, only
/// attached to entries flagged `is_virtual`. Pass `None` for user-group
/// dropdowns (which never contain virtual entries today).
fn map_group_options(
    opts: Vec<IpcGroupOption>,
    dynamic_asset_count: Option<i64>,
) -> Vec<GroupOption> {
    let mut mapped: Vec<GroupOption> = opts
        .into_iter()
        .map(|g| {
            let is_virtual = g.kind == ASSET_GROUP_KIND_ALL;
            GroupOption {
                id: g.id,
                name: g.name,
                is_virtual,
                virtual_asset_count: if is_virtual {
                    dynamic_asset_count
                } else {
                    None
                },
            }
        })
        .collect();
    mapped.sort_by(|a, b| match (a.is_virtual, b.is_virtual) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        _ => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
    });
    mapped
}

/// Best-effort fetch of the dynamic asset count for the virtual "All
/// assets" group: `SELECT count(*) FROM assets WHERE is_deleted = false`.
///
/// Returns `None` on DB error: the badge is informational only, the
/// access rule still applies correctly thanks to the boot-time-resolved
/// virtual id, so a transient failure must not crash the editor.
async fn live_virtual_asset_count(state: &AppState) -> Option<i64> {
    use crate::schema::assets::dsl as a;
    use diesel::prelude::*;
    use diesel_async::RunQueryDsl;
    let mut conn = state.db_pool.get().await.ok()?;
    a::assets
        .filter(a::is_deleted.eq(false))
        .count()
        .get_result::<i64>(&mut conn)
        .await
        .ok()
}

// ============================================================================
// Form structs
// ============================================================================

#[derive(Debug, serde::Deserialize, serde::Serialize)]
pub struct CreateAccessRuleWebForm {
    #[serde(skip_serializing)]
    pub csrf_token: String,
    pub name: String,
    pub description: Option<String>,
    pub user_group_id: i32,
    pub asset_group_id: i32,
    pub allowed_ssh: Option<String>,
    pub allowed_rdp: Option<String>,
    /// SFTP for native clients. Not implied by `allowed_ssh`.
    pub allowed_sftp: Option<String>,
    /// MySQL / MariaDB by mandate. A protocol of its own.
    pub allowed_mysql: Option<String>,
    /// PostgreSQL by mandate. A protocol of its own: ticking MySQL
    /// never adds it.
    pub allowed_postgres: Option<String>,
    /// Master "IACS (all industrial protocols)" checkbox -- expanded
    /// at save time to every `iacs_*` asset_type so the admin does
    /// not have to tick five protocols separately. See
    /// [`build_protocols`].
    pub allowed_iacs: Option<String>,
    pub valid_from: Option<String>,
    pub valid_until: Option<String>,
    pub require_mfa: Option<String>,
    pub require_approval: Option<String>,
    /// Empty means unlimited: a browser sends the cleared field as `""`.
    #[serde(
        default,
        deserialize_with = "crate::models::asset::deserialize_optional_i32"
    )]
    pub duration_value: Option<i32>,
    pub duration_unit: Option<String>,
    pub is_active: Option<String>,
    pub priority: Option<String>,
}

#[derive(Debug, serde::Deserialize, serde::Serialize)]
pub struct UpdateAccessRuleWebForm {
    #[serde(skip_serializing)]
    pub csrf_token: String,
    /// The version of the rule the page showed.
    #[serde(skip_serializing)]
    pub version: Option<String>,
    pub name: String,
    pub description: Option<String>,
    pub user_group_id: i32,
    pub asset_group_id: i32,
    pub allowed_ssh: Option<String>,
    pub allowed_rdp: Option<String>,
    /// SFTP for native clients. Not implied by `allowed_ssh`.
    pub allowed_sftp: Option<String>,
    /// MySQL / MariaDB by mandate. A protocol of its own.
    pub allowed_mysql: Option<String>,
    /// PostgreSQL by mandate. A protocol of its own: ticking MySQL
    /// never adds it.
    pub allowed_postgres: Option<String>,
    /// Master IACS checkbox; see [`CreateAccessRuleWebForm::allowed_iacs`].
    pub allowed_iacs: Option<String>,
    pub valid_from: Option<String>,
    pub valid_until: Option<String>,
    pub require_mfa: Option<String>,
    pub require_approval: Option<String>,
    /// Empty means unlimited: a browser sends the cleared field as `""`.
    #[serde(
        default,
        deserialize_with = "crate::models::asset::deserialize_optional_i32"
    )]
    pub duration_value: Option<i32>,
    pub duration_unit: Option<String>,
    pub is_active: Option<String>,
    pub priority: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
pub struct DeleteAccessRuleWebForm {
    pub csrf_token: String,
}

// ============================================================================
// Helpers
// ============================================================================

/// All IACS asset_type values listed at once. Source of truth lives
/// on `AssetType::ALL` filtered through `is_iacs()` so a future variant
/// added in `models/asset.rs` automatically lands in any rule the
/// admin marked with the "IACS (all industrial protocols)" master
/// checkbox -- no second place to remember to update.
fn iacs_protocols() -> Vec<String> {
    crate::models::asset::AssetType::ALL
        .iter()
        .filter(|t| t.is_iacs())
        .map(|t| t.as_str().to_string())
        .collect()
}

/// Build the `allowed_protocols` Vec from the access-rule form
/// checkboxes. The `iacs` master checkbox is a UX shortcut that
/// expands to every `iacs_*` value at save time -- it never lands
/// on the persisted row as a single token. Admins who want a
/// partial subset (e.g. Modbus only) must still go through the
/// IPC layer; the web form is intentionally all-or-nothing on
/// IACS to keep the operator surface focused.
fn build_protocols(
    ssh: &Option<String>,
    rdp: &Option<String>,
    sftp: &Option<String>,
    iacs: &Option<String>,
) -> Vec<String> {
    let mut protocols = Vec::new();
    if ssh.is_some() {
        protocols.push("ssh".to_string());
    }
    if rdp.is_some() {
        protocols.push("rdp".to_string());
    }
    // A protocol of its own: ticking SSH never adds it.
    if sftp.is_some() {
        protocols.push(shared::access_guard::PROTOCOL_SFTP.to_string());
    }
    if iacs.is_some() {
        protocols.extend(iacs_protocols());
    }
    protocols
}

/// Add the SQL protocols ticked on the form. Each engine is a
/// protocol of its own: one never implies the other.
fn push_sql_protocols(
    protocols: &mut Vec<String>,
    mysql: &Option<String>,
    postgres: &Option<String>,
) {
    for (ticked, protocol) in [
        (mysql, shared::db_mandate::PROTOCOL_MYSQL),
        (postgres, shared::db_mandate::PROTOCOL_POSTGRES),
    ] {
        if ticked.is_some() && !protocols.iter().any(|p| p == protocol) {
            protocols.push(protocol.to_string());
        }
    }
}

/// The SQL protocols a rule already carries, kept across an edit made
/// while the SQL listener is off: the checkboxes are hidden then, and
/// an edit must not strip what it does not show.
fn keep_hidden_sql_protocols(protocols: &mut Vec<String>, stored: &[String]) {
    for protocol in [
        shared::db_mandate::PROTOCOL_MYSQL,
        shared::db_mandate::PROTOCOL_POSTGRES,
    ] {
        if stored.iter().any(|p| p == protocol) && !protocols.iter().any(|p| p == protocol) {
            protocols.push(protocol.to_string());
        }
    }
}

/// Whether any `iacs_*` protocol appears in the rule's persisted
/// `allowed_protocols` Vec. Used to pre-fill the IACS master
/// checkbox on edit. Note the asymmetry: a rule with even ONE
/// `iacs_*` protocol pre-checks the master; a subsequent save then
/// expands it to every `iacs_*`. That one-way upgrade is the
/// trade-off for the simplified UX -- partial IACS rules created
/// via IPC stay accessible read-only and a banner could later
/// surface this if it becomes a pain point.
fn any_iacs_protocol(allowed_protocols: &[String]) -> bool {
    allowed_protocols.iter().any(|p| p.starts_with("iacs_"))
}

/// Parse the wall-clock value of an `<input type="datetime-local">`
/// back into UTC.
///
/// HTML5 `datetime-local` carries NO timezone by spec, so the browser
/// submits a bare wall clock. We interpret that wall clock in the
/// operator's browser timezone (`tz`, from the `vbn_tz` cookie) and
/// convert it to UTC for storage -- the exact inverse of
/// [`format_rfc3339_to_local`], so the edit form round-trips in the
/// viewer's local time. When the cookie is absent `tz` is `UTC`
/// (see `BrowserTz`), which preserves the historical UTC behavior for
/// callers that do not advertise a timezone.
pub(crate) fn parse_datetime(
    s: &Option<String>,
    tz: chrono_tz::Tz,
) -> Option<chrono::DateTime<chrono::Utc>> {
    use chrono::TimeZone;
    use chrono::offset::LocalResult;
    s.as_deref().filter(|v| !v.is_empty()).and_then(|v| {
        let naive = chrono::NaiveDateTime::parse_from_str(v, "%Y-%m-%dT%H:%M").ok()?;
        match tz.from_local_datetime(&naive) {
            LocalResult::Single(dt) => Some(dt.with_timezone(&chrono::Utc)),
            // DST fall-back overlap: the same wall clock maps to two
            // instants. Pick the earliest -- deterministic and the
            // conventional choice for "the first time the clock shows
            // this value".
            LocalResult::Ambiguous(earliest, _) => Some(earliest.with_timezone(&chrono::Utc)),
            // DST spring-forward gap: the wall clock never existed in
            // this zone. Treat as unset rather than guessing.
            LocalResult::None => None,
        }
    })
}

/// Convert RFC3339 string from IPC to display format "YYYY-MM-DD HH:MM <Z>"
/// in the operator's browser timezone.
pub(crate) fn format_rfc3339_to_display(s: &Option<String>, tz: chrono_tz::Tz) -> Option<String> {
    s.as_deref()
        .filter(|v| !v.is_empty())
        .and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok())
        .map(|dt| crate::utils::format_local(dt.with_timezone(&chrono::Utc), tz))
}

/// Convert required RFC3339 string to display format in `tz`.
pub(crate) fn format_rfc3339_str_to_display(s: &str, tz: chrono_tz::Tz) -> String {
    chrono::DateTime::parse_from_rfc3339(s)
        .map(|dt| crate::utils::format_local(dt.with_timezone(&chrono::Utc), tz))
        .unwrap_or_else(|_| s.to_string())
}

/// Convert an RFC3339 string from IPC into the wall-clock value of an
/// `<input type="datetime-local">`, expressed in the operator's
/// browser timezone (`tz`).
///
/// The inverse of [`parse_datetime`]: the value pre-filled here is the
/// same wall clock the browser will submit, so editing an access rule
/// round-trips in the viewer's local time instead of UTC.
pub(crate) fn format_rfc3339_to_local(s: &Option<String>, tz: chrono_tz::Tz) -> String {
    s.as_deref()
        .filter(|v| !v.is_empty())
        .and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok())
        .map(|dt| {
            let local = dt.with_timezone(&tz);
            // HTML5 <input type="datetime-local"> values are tz-less by
            // spec, so no %Z is emitted here. The wall clock is converted
            // to the browser tz above and parse_datetime() converts it
            // back to UTC on submit -- a symmetric local-time round-trip.
            // allow-naked-datetime: datetime-local input value is tz-less by HTML5 spec.
            local.format("%Y-%m-%dT%H:%M").to_string()
        })
        .unwrap_or_default()
}

/// Convert DateTime<Utc> to RFC3339 string for IPC.
pub(crate) fn to_rfc3339_opt(dt: &Option<chrono::DateTime<chrono::Utc>>) -> Option<String> {
    dt.map(|d| d.to_rfc3339())
}

// ============================================================================
// LIST
// ============================================================================

pub async fn access_rules_list(
    State(state): State<AppState>,
    incoming_flash: IncomingFlash,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    browser_tz: BrowserTz,
    Query(params): Query<HashMap<String, String>>,
) -> Result<impl IntoResponse, AppError> {
    if !perms.access_rules_read {
        return Err(AppError::forbidden("access_rules:read"));
    }

    let user = Some(user_context_from_auth(&auth_user));
    let base = BaseTemplate::new("Access Rules".to_string(), user.clone(), browser_tz.0)
        .with_current_path("/assets/access")
        .with_messages(flash_messages_for_template(&incoming_flash));
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();

    use crate::services::list_filters::{
        matches_search, opt_filter, paginate, parse_page, protocol_matches, slice_page,
    };

    // Live filters (issue #28 pattern): search over name / user group /
    // asset group, protocol select (ssh / rdp / iacs family), status
    // select (the state shown). Filtering happens in memory on the
    // IPC-returned catalogue, exactly like /accounts/groups.
    let search_filter = opt_filter(&params, "search");
    let protocol_filter = opt_filter(&params, "protocol");
    let status_filter = opt_filter(&params, "status");

    let client = &state.access_client;
    let rules: Vec<AccessRuleListItem> = {
        let list = client.list_access_rules().await?;
        list.into_iter()
            .map(|info| {
                let state = rule_state(
                    info.is_active,
                    info.valid_from.as_deref(),
                    info.valid_until.as_deref(),
                );
                (info, state)
            })
            .filter(|(info, state)| {
                matches_search(
                    &[
                        info.name.as_str(),
                        info.user_group_name.as_str(),
                        info.asset_group_name.as_str(),
                    ],
                    search_filter.as_deref(),
                ) && protocol_matches(&info.allowed_protocols, protocol_filter.as_deref())
                    && state_wanted(status_filter.as_deref(), *state)
            })
            .map(|(info, state)| AccessRuleListItem {
                uuid: info.uuid,
                name: info.name,
                user_group_name: info.user_group_name,
                asset_group_name: info.asset_group_name,
                allowed_protocols: info.allowed_protocols,
                state,
                require_mfa: info.require_mfa,
                require_approval: info.require_approval,
            })
            .collect()
    };

    const RULES_PER_PAGE: usize = 30;

    let page = parse_page(&params);

    let total_items = rules.len();
    let window = paginate(total_items, page, RULES_PER_PAGE);
    let paged_rules = slice_page(rules, &window);
    let pagination = (total_items > 0).then(|| window.to_pagination());

    let template = AccessListTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        rules: paged_rules,
        pagination,
        search: search_filter,
        protocol_filter,
        status_filter,
    };

    let html = template
        .render()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Template render error: {}", e)))?;
    Ok(Html(html))
}

// ============================================================================
// DETAIL
// ============================================================================

pub async fn access_rule_detail(
    State(state): State<AppState>,
    incoming_flash: IncomingFlash,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    browser_tz: BrowserTz,
    axum::extract::Path(uuid_str): axum::extract::Path<String>,
) -> Response {
    let flash = incoming_flash.flash();

    if !perms.access_rules_read {
        return flash_redirect(
            flash.error("You do not have permission to view access rules"),
            "/assets/access",
        );
    }

    if ::uuid::Uuid::parse_str(&uuid_str).is_err() {
        return flash_redirect(flash.error("Invalid identifier"), "/assets/access");
    }

    let client = &state.access_client;
    let info = match client.get_access_rule(&uuid_str).await {
        Ok(info) => info,
        Err(AppError::Ipc(ref msg)) if msg.to_lowercase().contains("not found") => {
            return flash_redirect(flash.error("Access rule not found"), "/assets/access");
        }
        Err(e) => {
            tracing::error!("IPC error fetching access rule: {}", e);
            return flash_redirect(flash.error("Failed to load access rule"), "/assets/access");
        }
    };
    if protocols_include_mcp(&info.allowed_protocols) {
        return Redirect::to(&format!("/sessions/mcp/access/{uuid_str}")).into_response();
    }

    // Audit pair (issue #22). The IPC `AccessRuleData` does not
    // carry `created_by_id` / `updated_by_id` (those are pure
    // presentation, not a policy decision), so fetch them via a
    // small UUID-keyed lookup. Best-effort: a transient DB error
    // here only loses the audit attribution, the rest of the
    // page still renders.
    let (created_by, updated_by) = {
        use crate::schema::access_rules::dsl as ar_dsl;
        use diesel::prelude::*;
        use diesel_async::RunQueryDsl;
        let parsed_uuid = ::uuid::Uuid::parse_str(&info.uuid).ok();
        let pair: Option<(Option<i32>, Option<i32>)> =
            match (parsed_uuid, state.db_pool.get().await) {
                (Some(u), Ok(mut conn)) => ar_dsl::access_rules
                    .filter(ar_dsl::uuid.eq(u))
                    .select((ar_dsl::created_by_id, ar_dsl::updated_by_id))
                    .first(&mut conn)
                    .await
                    .ok(),
                _ => None,
            };
        match (pair, state.db_pool.get().await) {
            (Some((c, u)), Ok(mut conn)) => {
                crate::services::audit_authors::resolve_audit_pair(&mut conn, c, u).await
            }
            _ => (None, None),
        }
    };

    let rule_state = rule_state(
        info.is_active,
        info.valid_from.as_deref(),
        info.valid_until.as_deref(),
    );
    let detail = AccessRuleDetailData {
        uuid: info.uuid,
        name: info.name,
        description: info.description,
        user_group_name: info.user_group_name,
        asset_group_name: info.asset_group_name,
        allowed_protocols: info.allowed_protocols,
        valid_from: format_rfc3339_to_display(&info.valid_from, browser_tz.0),
        valid_until: format_rfc3339_to_display(&info.valid_until, browser_tz.0),
        require_mfa: info.require_mfa,
        require_approval: info.require_approval,
        max_session_duration: info.max_session_duration,
        state: rule_state,
        priority: info.priority,
        created_at: format_rfc3339_str_to_display(&info.created_at, browser_tz.0),
        updated_at: format_rfc3339_str_to_display(&info.updated_at, browser_tz.0),
        created_by,
        updated_by,
    };

    let user = Some(user_context_from_auth(&auth_user));
    let base = BaseTemplate::new(
        format!("{} - Access Rule", detail.name),
        user.clone(),
        browser_tz.0,
    )
    .with_current_path("/assets/access")
    .with_messages(flash_messages_for_template(&incoming_flash));
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();

    let template = AccessRuleDetailTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        rule: detail,
    };

    match template.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => {
            tracing::error!("Template render error: {}", e);
            flash_redirect(flash.error("Failed to render page"), "/assets/access")
        }
    }
}

// ============================================================================
// CREATE FORM (GET)
// ============================================================================

pub async fn access_rule_create_form(
    State(state): State<AppState>,
    incoming_flash: IncomingFlash,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    browser_tz: BrowserTz,
    Query(typed): Query<HashMap<String, String>>,
) -> Response {
    let flash = incoming_flash.flash();

    if !perms.access_rules_write {
        return flash_redirect(
            flash.error("You do not have permission to create access rules"),
            "/assets/access",
        );
    }

    let client = &state.access_client;
    let virtual_count = live_virtual_asset_count(&state).await;
    let (user_groups, asset_groups) = match client.get_group_options_with_virtual().await {
        Ok((ug, ag)) => (
            map_group_options(ug, None),
            map_group_options(ag, virtual_count),
        ),
        Err(e) => {
            tracing::error!("IPC error loading group options: {}", e);
            return flash_redirect(flash.error("Failed to load groups"), "/assets/access");
        }
    };

    let user = Some(user_context_from_auth(&auth_user));
    let base = BaseTemplate::new("New Access Rule".to_string(), user.clone(), browser_tz.0)
        .with_current_path("/assets/access")
        .with_messages(flash_messages_for_template(&incoming_flash));
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();

    let template = AccessRuleCreateTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        form: create_form_fields(Draft::read(typed)),
        user_groups,
        asset_groups,
        industrial_enabled: state.config.industrial.enabled,
        sftp_enabled: state.config.ssh.sftp.enabled,
        sql_enabled: state.config.ssh.database.enabled,
    };

    match template.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => {
            tracing::error!("Template render error: {}", e);
            flash_redirect(flash.error("Failed to render form"), "/assets/access")
        }
    }
}

/// The create form as it is shown: what was typed, when a refused form
/// comes back. No protocol is ticked in advance: each one is a choice.
fn create_form_fields(draft: Option<Draft>) -> AccessRuleCreateForm {
    let Some(typed) = draft else {
        return AccessRuleCreateForm {
            is_active: true,
            ..Default::default()
        };
    };
    AccessRuleCreateForm {
        name: typed.text("name"),
        description: typed.text("description"),
        user_group_id: typed.text("user_group_id"),
        asset_group_id: typed.text("asset_group_id"),
        allowed_ssh: typed.ticked("allowed_ssh"),
        allowed_rdp: typed.ticked("allowed_rdp"),
        allowed_sftp: typed.ticked("allowed_sftp"),
        allowed_mysql: typed.ticked("allowed_mysql"),
        allowed_postgres: typed.ticked("allowed_postgres"),
        allowed_iacs: typed.ticked("allowed_iacs"),
        valid_from: typed.text("valid_from"),
        valid_until: typed.text("valid_until"),
        require_mfa: typed.ticked("require_mfa"),
        require_approval: typed.ticked("require_approval"),
        duration_value: typed.number("duration_value"),
        duration_unit: typed.text("duration_unit"),
        is_active: typed.ticked("is_active"),
        priority: typed.text("priority"),
    }
}

/// Put what was typed over the stored rule, when a refused edit comes back.
fn keep_typed(rule: &mut AccessRuleEdit, typed: &Draft) {
    rule.name = typed.text("name");
    rule.description = typed.text("description");
    rule.user_group_id = typed.number("user_group_id").unwrap_or(rule.user_group_id);
    rule.asset_group_id = typed
        .number("asset_group_id")
        .unwrap_or(rule.asset_group_id);
    rule.allowed_ssh = typed.ticked("allowed_ssh");
    rule.allowed_rdp = typed.ticked("allowed_rdp");
    rule.allowed_sftp = typed.ticked("allowed_sftp");
    rule.allowed_mysql = typed.ticked("allowed_mysql");
    rule.allowed_postgres = typed.ticked("allowed_postgres");
    rule.allowed_iacs = typed.ticked("allowed_iacs");
    rule.valid_from = typed.text("valid_from");
    rule.valid_until = typed.text("valid_until");
    rule.require_mfa = typed.ticked("require_mfa");
    rule.require_approval = typed.ticked("require_approval");
    rule.duration_value = typed.number("duration_value");
    rule.duration_unit = typed.text("duration_unit");
    rule.is_active = typed.ticked("is_active");
    rule.priority = typed.text("priority");
}

// ============================================================================
// CREATE (POST)
// ============================================================================

pub async fn create_access_rule_web(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    browser_tz: BrowserTz,
    Form(form): Form<CreateAccessRuleWebForm>,
) -> Response {
    let flash = incoming_flash.flash();

    let csrf_cookie = jar.get(crate::middleware::csrf::CSRF_COOKIE_NAME);
    if !crate::middleware::csrf::validate_double_submit(
        state.config.secret_key.expose_secret().as_bytes(),
        csrf_cookie.map(|c| c.value()),
        &form.csrf_token,
    ) {
        return flash_redirect(flash.error("Invalid CSRF token"), "/assets/access/new");
    }

    if !perms.access_rules_write {
        return flash_redirect(
            flash.error("You do not have permission to create access rules"),
            "/assets/access",
        );
    }

    let new_url = draft_of("/assets/access/new", &form);
    let (sanitized_name, sanitized_desc) =
        match rule_texts(&form.name, form.description.clone(), None) {
            Ok(texts) => texts,
            Err(said) => return flash_redirect(flash.error(said), &new_url),
        };

    // Industrial kill-switch (layer 4 of 4): refuse to create an
    // access rule that would grant IACS protocols while the master
    // switch is off. The form checkbox is already hidden (layer 5);
    // a hand-crafted POST is the only way to land here. We refuse
    // explicitly rather than silently drop, so the operator knows
    // the IACS toggle was ignored. Mirrors
    // `manage_assets::create_asset_web` and
    // `manage_assets::update_asset_web`.
    let allowed_iacs_form = if state.config.industrial.enabled {
        form.allowed_iacs.clone()
    } else {
        if form
            .allowed_iacs
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on")
        {
            return flash_redirect(
                flash.error(
                    "IACS protocols cannot be added to an access rule while \
                     industrial.enabled = false",
                ),
                &new_url,
            );
        }
        None
    };
    // The SFTP checkbox is hidden while the listener is off; a forged
    // field is refused rather than silently dropped.
    if form.allowed_sftp.is_some() && !state.config.ssh.sftp.enabled {
        return flash_redirect(
            flash.error("SFTP cannot be added to an access rule while ssh.sftp.enabled = false"),
            &new_url,
        );
    }
    // Same rule for the SQL protocols: hidden while their listener is
    // off, and a forged field is refused.
    if (form.allowed_mysql.is_some() || form.allowed_postgres.is_some())
        && !state.config.ssh.database.enabled
    {
        return flash_redirect(
            flash.error(
                "MySQL and PostgreSQL cannot be added to an access rule while \
                 ssh.database.enabled = false",
            ),
            &new_url,
        );
    }
    let mut protocols = build_protocols(
        &form.allowed_ssh,
        &form.allowed_rdp,
        &form.allowed_sftp,
        &allowed_iacs_form,
    );
    push_sql_protocols(&mut protocols, &form.allowed_mysql, &form.allowed_postgres);
    if protocols.is_empty() {
        return flash_redirect(
            flash.error("At least one protocol must be selected"),
            &new_url,
        );
    }

    let (valid_from, valid_until) =
        match validity_from_form(&form.valid_from, &form.valid_until, browser_tz.0) {
            Ok(window) => window,
            Err(said) => return flash_redirect(flash.error(said), &new_url),
        };
    let max_dur: Option<i32> = match crate::utils::resolve_duration_seconds(
        form.duration_value,
        form.duration_unit.as_deref(),
    ) {
        Ok(d) => d,
        Err(msg) => {
            return flash_redirect(flash.error(msg), &new_url);
        }
    };
    let priority: i32 = form
        .priority
        .as_deref()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let client = &state.access_client;
    let data = AccessRuleData {
        name: sanitized_name.clone(),
        description: sanitized_desc.clone(),
        user_group_id: form.user_group_id,
        asset_group_id: form.asset_group_id,
        allowed_protocols: protocols.clone(),
        valid_from,
        valid_until,
        require_mfa: form.require_mfa.is_some(),
        require_approval: form.require_approval.is_some(),
        max_session_duration: max_dur,
        is_active: form.is_active.is_some(),
        priority,
        mcp_allowed_tools: None,
        mcp_hitl_tools: None,
        mcp_require_plan_tools: None,
        mcp_drift_iam: "suspend_group".to_string(),
    };
    // Issue #22 — forward the operator UUID so vauban-access
    // stamps `created_by_id` / `updated_by_id` on the new row.
    match client
        .create_access_rule(data, Some(auth_user.uuid.clone()))
        .await
    {
        Ok(info) => {
            crate::services::emit_audit(
                &state,
                crate::ipc::AuditEvent::new(
                    shared::messages::AuditEventType::AccessRuleCreated,
                    format!(r#"{{"rule":"{}","name":"{}"}}"#, info.uuid, sanitized_name),
                )
                .user(auth_user.uuid.clone()),
            );
            // A new rule can narrow the MCP Allow intersection of live visits.
            crate::services::mcp_recheck::notify_policy_changed(
                &state,
                crate::services::session_termination::decided_by(&state, &auth_user.uuid).await,
            )
            .await;
            flash_redirect(
                flash.success(format!("Access rule '{}' created", sanitized_name)),
                &format!("/assets/access/{}", info.uuid),
            )
        }
        Err(AppError::Ipc(ref msg))
            if msg.to_lowercase().contains("unique")
                || msg.to_lowercase().contains("duplicate")
                || msg.to_lowercase().contains("already exists") =>
        {
            flash_redirect(
                flash.error("A rule for this user group / asset group combination already exists"),
                &new_url,
            )
        }
        Err(e) => {
            tracing::error!("Failed to create access rule: {}", e);
            flash_redirect(
                flash.error(refused_by_access(&e).unwrap_or("Failed to create access rule")),
                &new_url,
            )
        }
    }
}

// ============================================================================
// EDIT FORM (GET)
// ============================================================================

pub async fn access_rule_edit(
    State(state): State<AppState>,
    incoming_flash: IncomingFlash,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    browser_tz: BrowserTz,
    axum::extract::Path(uuid_str): axum::extract::Path<String>,
    Query(typed): Query<HashMap<String, String>>,
) -> Response {
    let flash = incoming_flash.flash();

    if !perms.access_rules_write {
        return flash_redirect(
            flash.error("You do not have permission to edit access rules"),
            "/assets/access",
        );
    }

    if ::uuid::Uuid::parse_str(&uuid_str).is_err() {
        return flash_redirect(flash.error("Invalid identifier"), "/assets/access");
    }

    let client = &state.access_client;
    let virtual_count = live_virtual_asset_count(&state).await;
    let (rule_edit, rule_name, user_groups, asset_groups) = {
        let (rule_fut, groups_fut) = (
            client.get_access_rule(&uuid_str),
            client.get_group_options_with_virtual(),
        );
        let (rule_res, groups_res) = tokio::join!(rule_fut, groups_fut);

        let info = match rule_res {
            Ok(r) => r,
            Err(AppError::Ipc(ref msg)) if msg.to_lowercase().contains("not found") => {
                return flash_redirect(flash.error("Access rule not found"), "/assets/access");
            }
            Err(e) => {
                tracing::error!("IPC error fetching access rule: {}", e);
                return flash_redirect(flash.error("Failed to load access rule"), "/assets/access");
            }
        };
        if protocols_include_mcp(&info.allowed_protocols) {
            return Redirect::to(&mcp_access_edit_path(&uuid_str)).into_response();
        }

        let (ug, ag) = match groups_res {
            Ok((a, b)) => (
                map_group_options(a, None),
                map_group_options(b, virtual_count),
            ),
            Err(e) => {
                tracing::error!("IPC error loading group options: {}", e);
                return flash_redirect(flash.error("Failed to load groups"), "/assets/access");
            }
        };

        let (dur_val, dur_unit) = crate::utils::duration_to_value_unit(info.max_session_duration);
        let mut rule_edit = AccessRuleEdit {
            uuid: info.uuid.clone(),
            name: info.name.clone(),
            description: info.description.clone().unwrap_or_default(),
            user_group_id: info.user_group_id,
            asset_group_id: info.asset_group_id,
            allowed_ssh: info.allowed_protocols.iter().any(|p| p == "ssh"),
            allowed_rdp: info.allowed_protocols.iter().any(|p| p == "rdp"),
            allowed_sftp: info
                .allowed_protocols
                .iter()
                .any(|p| p == shared::access_guard::PROTOCOL_SFTP),
            allowed_mysql: info
                .allowed_protocols
                .iter()
                .any(|p| p == shared::db_mandate::PROTOCOL_MYSQL),
            allowed_postgres: info
                .allowed_protocols
                .iter()
                .any(|p| p == shared::db_mandate::PROTOCOL_POSTGRES),
            allowed_iacs: any_iacs_protocol(&info.allowed_protocols),
            valid_from: format_rfc3339_to_local(&info.valid_from, browser_tz.0),
            valid_until: format_rfc3339_to_local(&info.valid_until, browser_tz.0),
            require_mfa: info.require_mfa,
            require_approval: info.require_approval,
            duration_value: dur_val,
            duration_unit: dur_unit.to_string(),
            is_active: info.is_active,
            priority: info.priority.to_string(),
            version: info.updated_at,
        };
        if let Some(typed) = Draft::read(typed) {
            keep_typed(&mut rule_edit, &typed);
        }
        (rule_edit, info.name, ug, ag)
    };

    let user = Some(user_context_from_auth(&auth_user));
    let base = BaseTemplate::new(
        format!("Edit {} - Access Rule", rule_name),
        user.clone(),
        browser_tz.0,
    )
    .with_current_path("/assets/access")
    .with_messages(flash_messages_for_template(&incoming_flash));
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();

    let template = AccessRuleEditTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        rule: rule_edit,
        user_groups,
        asset_groups,
        industrial_enabled: state.config.industrial.enabled,
        sftp_enabled: state.config.ssh.sftp.enabled,
        sql_enabled: state.config.ssh.database.enabled,
    };

    match template.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => {
            tracing::error!("Template render error: {}", e);
            flash_redirect(flash.error("Failed to render form"), "/assets/access")
        }
    }
}

// ============================================================================
// UPDATE (POST)
// ============================================================================

#[allow(clippy::too_many_arguments)]
pub async fn update_access_rule_web(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    browser_tz: BrowserTz,
    axum::extract::Path(uuid_str): axum::extract::Path<String>,
    Form(form): Form<UpdateAccessRuleWebForm>,
) -> Response {
    let flash = incoming_flash.flash();

    let csrf_cookie = jar.get(crate::middleware::csrf::CSRF_COOKIE_NAME);
    if !crate::middleware::csrf::validate_double_submit(
        state.config.secret_key.expose_secret().as_bytes(),
        csrf_cookie.map(|c| c.value()),
        &form.csrf_token,
    ) {
        return flash_redirect(
            flash.error("Invalid CSRF token"),
            &format!("/assets/access/{}/edit", uuid_str),
        );
    }

    if !perms.access_rules_write {
        return flash_redirect(
            flash.error("You do not have permission to edit access rules"),
            "/assets/access",
        );
    }

    if ::uuid::Uuid::parse_str(&uuid_str).is_err() {
        return flash_redirect(flash.error("Invalid identifier"), "/assets/access");
    }

    // This form knows neither MCP nor its tools: saved from here (a page
    // opened before the rule had MCP), the rule would lose both.
    // A rule that cannot be read may be one of those: nothing is saved.
    let existing = match state.access_client.get_access_rule(&uuid_str).await {
        Ok(existing) if protocols_include_mcp(&existing.allowed_protocols) => {
            return flash_redirect(
                flash.error("This rule grants MCP: nothing was saved, edit it here"),
                &mcp_access_edit_path(&uuid_str),
            );
        }
        Ok(existing) => existing,
        Err(AppError::Ipc(ref msg)) if msg.to_lowercase().contains("not found") => {
            return flash_redirect(flash.error("Access rule not found"), "/assets/access");
        }
        Err(e) => {
            tracing::error!("Access rule not saved, it could not be read: {}", e);
            return flash_redirect(
                flash.error("The rule could not be read: nothing was saved, try again"),
                &format!("/assets/access/{}/edit", uuid_str),
            );
        }
    };
    // Saved over another version than the one it shows, the page would put
    // back what somebody changed since.
    if form
        .version
        .as_ref()
        .is_some_and(|v| *v != existing.updated_at)
    {
        return flash_redirect(
            flash.error(RULE_CHANGED_MESSAGE),
            &format!("/assets/access/{}/edit", uuid_str),
        );
    }

    let edit_url = draft_of(&format!("/assets/access/{}/edit", uuid_str), &form);
    let held = (existing.name.as_str(), existing.description.as_deref());
    let (sanitized_name, sanitized_desc) =
        match rule_texts(&form.name, form.description.clone(), Some(held)) {
            Ok(texts) => texts,
            Err(said) => return flash_redirect(flash.error(said), &edit_url),
        };

    // Industrial kill-switch (layer 4 of 4): on edit we have to
    // distinguish three cases:
    //
    //   1. industrial.enabled = true: behave as before; the checkbox
    //      is the source of truth for whether the rule grants IACS.
    //   2. industrial.enabled = false AND form.allowed_iacs is set
    //      (a hand-crafted POST -- the template hides the checkbox):
    //      refuse explicitly so the operator cannot ADD IACS protocols
    //      while the master switch is off.
    //   3. industrial.enabled = false AND form.allowed_iacs is unset
    //      (the canonical case once the template is gated): we MUST
    //      preserve the rule's existing iacs_* protocols
    //      (frozen-but-preserved). Otherwise a no-op edit (e.g. a
    //      title fix) would silently strip IACS from a rule that was
    //      created back when industrial was enabled.
    //
    // Pinned by `access_rule_edit_preserves_existing_iacs_protocols_under_kill_switch`.
    let allowed_iacs_form = if state.config.industrial.enabled {
        form.allowed_iacs.clone()
    } else {
        if form
            .allowed_iacs
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on")
        {
            return flash_redirect(
                flash.error(
                    "IACS protocols cannot be added to an access rule while \
                     industrial.enabled = false",
                ),
                &edit_url,
            );
        }
        None
    };
    if form.allowed_sftp.is_some() && !state.config.ssh.sftp.enabled {
        return flash_redirect(
            flash.error("SFTP cannot be added to an access rule while ssh.sftp.enabled = false"),
            &edit_url,
        );
    }
    if (form.allowed_mysql.is_some() || form.allowed_postgres.is_some())
        && !state.config.ssh.database.enabled
    {
        return flash_redirect(
            flash.error(
                "MySQL and PostgreSQL cannot be added to an access rule while \
                 ssh.database.enabled = false",
            ),
            &edit_url,
        );
    }
    let mut protocols = build_protocols(
        &form.allowed_ssh,
        &form.allowed_rdp,
        &form.allowed_sftp,
        &allowed_iacs_form,
    );
    push_sql_protocols(&mut protocols, &form.allowed_mysql, &form.allowed_postgres);
    if !state.config.ssh.database.enabled {
        keep_hidden_sql_protocols(&mut protocols, &existing.allowed_protocols);
    }

    // Same rule for SFTP as for IACS below: with the listener off the
    // checkbox is hidden, so an edit must not strip `sftp` from a rule
    // that already carries it.
    if !state.config.ssh.sftp.enabled
        && existing
            .allowed_protocols
            .iter()
            .any(|p| p == shared::access_guard::PROTOCOL_SFTP)
        && !protocols
            .iter()
            .any(|p| p == shared::access_guard::PROTOCOL_SFTP)
    {
        protocols.push(shared::access_guard::PROTOCOL_SFTP.to_string());
    }

    // Frozen-but-preserved: when industrial is off, fetch the rule's
    // current `iacs_*` protocols and merge them back in so a no-op
    // edit does not strip them.
    if !state.config.industrial.enabled {
        for p in existing.allowed_protocols.iter() {
            if p.starts_with("iacs_") && !protocols.contains(p) {
                protocols.push(p.clone());
            }
        }
    }

    if protocols.is_empty() {
        return flash_redirect(
            flash.error("At least one protocol must be selected"),
            &edit_url,
        );
    }

    let (valid_from, valid_until) =
        match validity_from_form(&form.valid_from, &form.valid_until, browser_tz.0) {
            Ok(window) => window,
            Err(said) => return flash_redirect(flash.error(said), &edit_url),
        };
    let max_dur: Option<i32> = match crate::utils::resolve_duration_seconds(
        form.duration_value,
        form.duration_unit.as_deref(),
    ) {
        Ok(d) => d,
        Err(msg) => {
            return flash_redirect(flash.error(msg), &edit_url);
        }
    };
    let priority: i32 = form
        .priority
        .as_deref()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let client = &state.access_client;
    let data = AccessRuleData {
        name: sanitized_name.clone(),
        description: sanitized_desc.clone(),
        user_group_id: form.user_group_id,
        asset_group_id: form.asset_group_id,
        allowed_protocols: protocols.clone(),
        valid_from,
        valid_until,
        require_mfa: form.require_mfa.is_some(),
        require_approval: form.require_approval.is_some(),
        max_session_duration: max_dur,
        is_active: form.is_active.is_some(),
        priority,
        mcp_allowed_tools: None,
        mcp_hitl_tools: None,
        mcp_require_plan_tools: None,
        mcp_drift_iam: "suspend_group".to_string(),
    };
    // Issue #22 — forward the operator UUID so vauban-access
    // re-stamps `updated_by_id` on the row.
    match client
        .update_access_rule(
            &uuid_str,
            data,
            Some(auth_user.uuid.clone()),
            Some(existing.updated_at.clone()),
        )
        .await
    {
        Ok(_) => {
            crate::services::emit_audit(
                &state,
                crate::ipc::AuditEvent::new(
                    shared::messages::AuditEventType::AccessRuleUpdated,
                    format!(r#"{{"rule":"{}","name":"{}"}}"#, uuid_str, sanitized_name),
                )
                .user(auth_user.uuid.clone()),
            );
            crate::services::mcp_recheck::notify_policy_changed(
                &state,
                crate::services::session_termination::decided_by(&state, &auth_user.uuid).await,
            )
            .await;
            flash_redirect(
                flash.success(format!("Access rule '{}' updated", sanitized_name)),
                &format!("/assets/access/{}", uuid_str),
            )
        }
        // Changed since it was read above: the page shows it as it is now.
        Err(AppError::Conflict(_)) => flash_redirect(
            flash.error(RULE_CHANGED_MESSAGE),
            &format!("/assets/access/{}/edit", uuid_str),
        ),
        Err(AppError::Ipc(ref msg)) if msg.to_lowercase().contains("not found") => {
            flash_redirect(flash.error("Access rule not found"), "/assets/access")
        }
        Err(AppError::Ipc(ref msg))
            if msg.to_lowercase().contains("unique")
                || msg.to_lowercase().contains("duplicate")
                || msg.to_lowercase().contains("already exists") =>
        {
            flash_redirect(
                flash.error("A rule for this user group / asset group combination already exists"),
                &edit_url,
            )
        }
        Err(e) => {
            tracing::error!("Failed to update access rule: {}", e);
            let said = refused_by_access(&e).unwrap_or("Failed to update access rule");
            flash_redirect(flash.error(said), &edit_url)
        }
    }
}

// ============================================================================
// DELETE (POST)
// ============================================================================

// Speaks both dialects (BUG-12): plain forms get 303 + Location, HTMX
// requests get 200 + HX-Redirect. The delete form on the detail page is
// HTMX-driven (styled deleteConfirm modal) since the CSP hardening.
#[allow(clippy::too_many_arguments)]
pub async fn delete_access_rule_web(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    headers: axum::http::HeaderMap,
    axum::extract::Path(uuid_str): axum::extract::Path<String>,
    Form(form): Form<DeleteAccessRuleWebForm>,
) -> Response {
    let flash = incoming_flash.flash();

    let csrf_cookie = jar.get(crate::middleware::csrf::CSRF_COOKIE_NAME);
    if !crate::middleware::csrf::validate_double_submit(
        state.config.secret_key.expose_secret().as_bytes(),
        csrf_cookie.map(|c| c.value()),
        &form.csrf_token,
    ) {
        return htmx_or_flash_redirect(
            &headers,
            flash.error("Invalid CSRF token"),
            &format!("/assets/access/{}", uuid_str),
        );
    }

    if !perms.access_rules_write {
        return htmx_or_flash_redirect(
            &headers,
            flash.error("You do not have permission to delete access rules"),
            "/assets/access",
        );
    }

    if ::uuid::Uuid::parse_str(&uuid_str).is_err() {
        return htmx_or_flash_redirect(
            &headers,
            flash.error("Invalid identifier"),
            "/assets/access",
        );
    }

    let detail_url = format!("/assets/access/{}", uuid_str);

    // The deletion of a rule that grants MCP is in the audit log before it
    // is made. A rule that cannot be read may be one: nothing is deleted.
    let mut announced = None;
    match state.access_client.get_access_rule(&uuid_str).await {
        Ok(existing) if protocols_include_mcp(&existing.allowed_protocols) => {
            let change = RuleChange::deletion(&existing, &auth_user.uuid);
            if let Err(said) = change.announce(&state).await {
                return htmx_or_flash_redirect(&headers, flash.error(said), &detail_url);
            }
            announced = Some(change);
        }
        Ok(_) => {}
        Err(AppError::Ipc(ref msg)) if msg.to_lowercase().contains("not found") => {
            return htmx_or_flash_redirect(
                &headers,
                flash.error("Access rule not found"),
                "/assets/access",
            );
        }
        Err(e) => {
            tracing::error!("Access rule not deleted, it could not be read: {}", e);
            return htmx_or_flash_redirect(
                &headers,
                flash.error("The rule could not be read: nothing was deleted, try again"),
                &detail_url,
            );
        }
    }

    let client = &state.access_client;
    let deleted = client
        .delete_access_rule(
            &uuid_str,
            announced.as_ref().and_then(RuleChange::announced_rule),
        )
        .await;
    let maybe_made = match (&announced, &deleted) {
        (Some(change), Err(e)) => change.failed_rule(&state, e, &auth_user.uuid).await,
        _ => false,
    };
    match deleted {
        Ok(()) => {
            if let Some(change) = &announced {
                change.end_covered(&state, &auth_user.uuid).await;
            } else {
                crate::services::emit_audit(
                    &state,
                    crate::ipc::AuditEvent::new(
                        shared::messages::AuditEventType::AccessRuleDeleted,
                        format!(r#"{{"rule":"{}"}}"#, uuid_str),
                    )
                    .user(auth_user.uuid.clone()),
                );
                crate::services::mcp_recheck::notify_policy_changed(
                    &state,
                    crate::services::session_termination::decided_by(&state, &auth_user.uuid).await,
                )
                .await;
            }
            htmx_or_flash_redirect(
                &headers,
                flash.success("Access rule deleted"),
                "/assets/access",
            )
        }
        Err(AppError::Ipc(ref msg)) if msg.to_lowercase().contains("not found") => {
            htmx_or_flash_redirect(
                &headers,
                flash.error("Access rule not found"),
                "/assets/access",
            )
        }
        Err(AppError::Conflict(said)) => {
            htmx_or_flash_redirect(&headers, flash.error(said), &detail_url)
        }
        Err(e) => {
            tracing::error!("Failed to delete access rule: {}", e);
            htmx_or_flash_redirect(
                &headers,
                flash.error(if maybe_made {
                    super::RULE_CHANGE_UNKNOWN
                } else {
                    "Failed to delete access rule"
                }),
                &detail_url,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    /// A cleared "Max Session Duration" field arrives as an empty string
    /// and must mean "unlimited", on creation and on edit.
    #[test]
    fn access_rule_forms_accept_an_empty_duration() {
        let body = "csrf_token=t&name=r&user_group_id=1&asset_group_id=2\
                    &duration_value=&duration_unit=minutes";
        let create: super::CreateAccessRuleWebForm =
            serde_urlencoded::from_str(body).expect("create form");
        assert_eq!(create.duration_value, None);
        let update: super::UpdateAccessRuleWebForm =
            serde_urlencoded::from_str(body).expect("update form");
        assert_eq!(update.duration_value, None);

        let body = "csrf_token=t&name=r&user_group_id=1&asset_group_id=2\
                    &duration_value=10&duration_unit=minutes";
        let update: super::UpdateAccessRuleWebForm =
            serde_urlencoded::from_str(body).expect("update form");
        assert_eq!(update.duration_value, Some(10));

        let body = "csrf_token=t&name=r&user_group_id=1&asset_group_id=2&duration_value=abc";
        assert!(serde_urlencoded::from_str::<super::UpdateAccessRuleWebForm>(body).is_err());
    }

    use super::*;

    /// `iacs_protocols()` is the source of truth for the master IACS
    /// checkbox expansion. It MUST cover every `iacs_*` variant
    /// declared on `AssetType` -- otherwise a virtual "All assets"
    /// rule would still silently exclude the missing protocol.
    #[test]
    fn iacs_protocols_covers_every_iacs_variant() {
        let from_helper: std::collections::BTreeSet<String> =
            iacs_protocols().into_iter().collect();
        let from_enum: std::collections::BTreeSet<String> = crate::models::asset::AssetType::ALL
            .iter()
            .filter(|t| t.is_iacs())
            .map(|t| t.as_str().to_string())
            .collect();
        assert_eq!(
            from_helper, from_enum,
            "iacs_protocols() must enumerate every AssetType::is_iacs variant"
        );
        assert_eq!(
            from_helper.len(),
            9,
            "closed vocabulary has nine IACS protocols (ADR 006)"
        );
        for p in &from_helper {
            assert!(
                shared::access_guard::is_iacs_applicative_protocol(p),
                "iacs_protocols() token {p} must pass the shared prefix helper"
            );
        }
    }

    #[test]
    fn build_protocols_with_iacs_master_expands_to_every_iacs_variant() {
        let protos = build_protocols(
            &Some("true".to_string()),
            &None,
            &None,
            &Some("true".to_string()),
        );
        assert!(protos.contains(&"ssh".to_string()));
        assert!(!protos.contains(&"rdp".to_string()));
        assert!(protos.contains(&"iacs_modbus".to_string()));
        assert!(protos.contains(&"iacs_opcua".to_string()));
        assert!(protos.contains(&"iacs_profinet".to_string()));
        assert!(protos.contains(&"iacs_iec104".to_string()));
        assert!(protos.contains(&"iacs_enip".to_string()));
        assert!(protos.contains(&"iacs_bacnet_sc".to_string()));
        assert!(protos.contains(&"iacs_dnp3".to_string()));
        assert!(protos.contains(&"iacs_iec61850".to_string()));
        assert!(protos.contains(&"iacs_tcp".to_string()));
    }

    #[test]
    fn build_protocols_adds_sftp_only_when_ticked() {
        let yes = Some("true".to_string());
        // SSH alone is the terminal alone.
        assert_eq!(build_protocols(&yes, &None, &None, &None), ["ssh"]);
        assert_eq!(build_protocols(&None, &None, &yes, &None), ["sftp"]);
        assert_eq!(
            build_protocols(&yes, &yes, &yes, &None),
            ["ssh", "rdp", "sftp"]
        );
        assert!(build_protocols(&None, &None, &None, &None).is_empty());
    }

    #[test]
    fn build_protocols_without_iacs_master_yields_no_iacs_protocols() {
        let protos = build_protocols(
            &Some("true".to_string()),
            &Some("true".to_string()),
            &None,
            &None,
        );
        assert_eq!(protos, vec!["ssh".to_string(), "rdp".to_string()]);
        assert!(!protos.iter().any(|p| p.starts_with("iacs_")));
    }

    /// Pre-fill semantics on edit: the master IACS checkbox must
    /// surface AS SOON AS at least one `iacs_*` protocol is on the
    /// rule. The intentional asymmetry (any -> checked, save ->
    /// expand to all) is documented on
    /// [`AccessRuleCreateForm::allowed_iacs`].
    #[test]
    fn any_iacs_protocol_detects_partial_iacs_rule() {
        assert!(any_iacs_protocol(&["iacs_modbus".to_string()]));
        assert!(any_iacs_protocol(&[
            "ssh".to_string(),
            "iacs_opcua".to_string()
        ]));
        assert!(!any_iacs_protocol(&["ssh".to_string(), "rdp".to_string()]));
        assert!(!any_iacs_protocol(&[]));
    }
}
