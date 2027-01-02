/// Vauban group management page handlers.
use super::rule_form::named_texts;
use super::*;
use crate::services::announced::Announced;
use crate::services::directory_holds;
use crate::services::mcp_lost_answer::Fate;
use crate::services::mcp_rule_audit::{
    GROUP_DELETION_UNKNOWN, GroupDeletion, GroupJoin, RuleChange, announce_group_join,
};
use crate::services::text_limits::NAME_MAX;
use shared::messages::{AuditEventType, VaubanGroupInfo as IpcVaubanGroupInfo};

/// Format RFC3339 date string to display format in the caller's timezone.
fn format_rfc3339_date(s: &str, tz: chrono_tz::Tz) -> String {
    chrono::DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|d| crate::utils::format_local(d.with_timezone(&chrono::Utc), tz))
        .unwrap_or_else(|| s.to_string())
}

/// Format RFC3339 date string to display format with time in the caller's timezone.
fn format_rfc3339_datetime(s: &str, tz: chrono_tz::Tz) -> String {
    chrono::DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|d| crate::utils::format_local(d.with_timezone(&chrono::Utc), tz))
        .unwrap_or_else(|| s.to_string())
}

pub async fn group_list(
    State(state): State<AppState>,
    incoming_flash: IncomingFlash,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    browser_tz: BrowserTz,
    Query(params): Query<HashMap<String, String>>,
) -> Result<impl IntoResponse, AppError> {
    if !perms.groups_read {
        return Err(AppError::forbidden("groups:read"));
    }

    let user = Some(user_context_from_auth(&auth_user));
    let base = BaseTemplate::new("Groups".to_string(), user.clone(), browser_tz.0)
        .with_current_path("/accounts/groups")
        .with_messages(flash_messages_for_template(&incoming_flash));
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();

    use crate::services::list_filters::{
        matches_search, opt_filter, paginate, parse_page, slice_page,
    };

    // Filter out empty strings - form sends empty string when search is cleared
    let search_filter = opt_filter(&params, "search");

    let client = &state.access_client;
    let group_items: Vec<crate::templates::accounts::group_list::GroupListItem> = {
        let groups = client
            .list_vauban_groups()
            .await
            .map_err(|e| AppError::Internal(anyhow::anyhow!("IPC error: {}", e)))?;
        let mut items: Vec<_> = groups
            .into_iter()
            .map(
                |g: IpcVaubanGroupInfo| crate::templates::accounts::group_list::GroupListItem {
                    uuid: g.uuid,
                    name: g.name,
                    description: g.description,
                    source: g.source,
                    member_count: g.member_count,
                    created_at: format_rfc3339_date(&g.created_at, browser_tz.0),
                },
            )
            .collect();
        items.retain(|item| {
            matches_search(
                &[
                    item.name.as_str(),
                    item.description.as_deref().unwrap_or(""),
                ],
                search_filter.as_deref(),
            )
        });
        items
    };

    const GROUPS_PER_PAGE: usize = 30;

    let page = parse_page(&params);

    let total_items = group_items.len();
    let window = paginate(total_items, page, GROUPS_PER_PAGE);
    let paged_items = slice_page(group_items, &window);

    let pagination = (total_items > 0).then(|| window.to_pagination());

    let template = GroupListTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        groups: paged_items,
        search: search_filter,
        pagination,
    };

    let html = template
        .render()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Template render error: {}", e)))?;
    Ok(Html(html))
}

// NOTE: GroupQueryResult and CountResult removed - migrated to Diesel DSL

/// Group detail page.
pub async fn group_detail(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    browser_tz: BrowserTz,
    axum::extract::Path(uuid_str): axum::extract::Path<String>,
) -> Response {
    let flash = incoming_flash.flash();

    if !perms.groups_read {
        return AppError::forbidden("groups:read").into_response();
    }

    let user = Some(user_context_from_auth(&auth_user));

    // Convert incoming flash messages to template FlashMessages
    let flash_messages: Vec<crate::templates::base::FlashMessage> = incoming_flash
        .messages()
        .iter()
        .map(|m| crate::templates::base::FlashMessage {
            level: m.level.clone(),
            message: m.message.clone(),
        })
        .collect();

    // Get CSRF token from cookie
    let csrf_token = jar
        .get(crate::middleware::csrf::CSRF_COOKIE_NAME)
        .map(|c| c.value().to_string())
        .unwrap_or_default();

    if ::uuid::Uuid::parse_str(&uuid_str).is_err() {
        return flash_redirect(flash.error("Invalid group identifier"), "/accounts/groups");
    }

    let client = &state.access_client;
    let group = {
        let group_info = match client.get_vauban_group(&uuid_str).await {
            Ok(g) => g,
            Err(e) => {
                return flash_redirect(
                    flash.error(crate::error::gone_or_unread(&e, "Group not found")),
                    "/accounts/groups",
                );
            }
        };
        let member_ids = client
            .list_group_members(group_info.id)
            .await
            .unwrap_or_default();

        let members: Vec<crate::templates::accounts::group_detail::GroupMember> =
            if member_ids.is_empty() {
                vec![]
            } else {
                let mut conn = match state.db_pool.get().await {
                    Ok(conn) => conn,
                    Err(_) => {
                        return flash_redirect(
                            flash.error("Database connection error. Please try again."),
                            "/accounts/groups",
                        );
                    }
                };
                use crate::schema::users::dsl as u;
                #[allow(clippy::type_complexity)]
                let members_data: Vec<(
                    ::uuid::Uuid,
                    String,
                    String,
                    Option<String>,
                    Option<String>,
                    bool,
                )> = match u::users
                    .filter(u::id.eq_any(&member_ids))
                    .filter(u::is_deleted.eq(false))
                    .order(u::username.asc())
                    .select((
                        u::uuid,
                        u::username,
                        u::email,
                        u::first_name,
                        u::last_name,
                        u::is_active,
                    ))
                    .load(&mut conn)
                    .await
                {
                    Ok(data) => data,
                    Err(_) => {
                        return flash_redirect(
                            flash.error("Database error. Please try again."),
                            "/accounts/groups",
                        );
                    }
                };
                members_data
                    .into_iter()
                    .map(
                        |(m_uuid, m_username, m_email, m_first_name, m_last_name, m_is_active)| {
                            let full_name = match (m_first_name, m_last_name) {
                                (Some(f), Some(l)) => Some(format!("{} {}", f, l)),
                                (Some(f), None) => Some(f),
                                (None, Some(l)) => Some(l),
                                (None, None) => None,
                            };
                            crate::templates::accounts::group_detail::GroupMember {
                                uuid: m_uuid.to_string(),
                                username: m_username,
                                email: m_email,
                                full_name,
                                is_active: m_is_active,
                            }
                        },
                    )
                    .collect()
            };

        crate::templates::accounts::group_detail::GroupDetail {
            uuid: group_info.uuid,
            name: group_info.name.clone(),
            description: group_info.description,
            source: group_info.source,
            external_id: group_info.external_id,
            created_at: format_rfc3339_datetime(&group_info.created_at, browser_tz.0),
            updated_at: format_rfc3339_datetime(&group_info.updated_at, browser_tz.0),
            last_synced: group_info
                .last_synced
                .as_ref()
                .map(|s| format_rfc3339_datetime(s, browser_tz.0)),
            members,
        }
    };

    let base = BaseTemplate::new(
        format!("{} - Group", group.name),
        user.clone(),
        browser_tz.0,
    )
    .with_current_path("/accounts/groups")
    .with_messages(flash_messages);
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();

    let template = GroupDetailTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        group,
        csrf_token,
    };

    // Flash cookie cleanup is handled centrally by `flash_middleware`
    // (see `vauban-web/src/middleware/flash.rs`).
    match template.render() {
        Ok(html) => Html(html).into_response(),
        Err(_) => flash_redirect(flash.error("Failed to render page"), "/accounts/groups"),
    }
}

// NOTE: GroupExtraResult and GroupMemberResult removed - migrated to Diesel DSL

// =============================================================================
// Vauban Group Management (Edit, Members)
// =============================================================================

/// Form data for updating a group.
#[derive(Debug, serde::Deserialize)]
pub struct UpdateGroupWebForm {
    pub csrf_token: String,
    pub name: String,
    pub description: Option<String>,
}

/// Form data for adding a member to a group.
#[derive(Debug, serde::Deserialize)]
pub struct AddGroupMemberForm {
    pub csrf_token: String,
    pub user_uuid: String,
}

/// Form data for creating a new group.
#[derive(Debug, serde::Deserialize)]
pub struct CreateGroupWebForm {
    pub csrf_token: String,
    pub name: String,
    pub description: Option<String>,
}

/// Vauban group create form page (GET /accounts/groups/new).
pub async fn vauban_group_create_form(
    State(state): State<AppState>,
    incoming_flash: IncomingFlash,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    jar: CookieJar,
    browser_tz: BrowserTz,
) -> Result<impl IntoResponse, AppError> {
    use crate::templates::accounts::GroupCreateTemplate;

    if !perms.groups_write {
        return Err(AppError::forbidden("groups:write"));
    }

    // Get CSRF token from cookie
    let csrf_token = jar
        .get(crate::middleware::csrf::CSRF_COOKIE_NAME)
        .map(|c| c.value().to_string())
        .unwrap_or_default();

    let user = Some(user_context_from_auth(&auth_user));
    let base = BaseTemplate::new("Create Group".to_string(), user, browser_tz.0)
        .with_current_path("/accounts/groups")
        .with_messages(flash_messages_for_template(&incoming_flash));

    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();

    let template = GroupCreateTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        csrf_token,
    };

    let html = template
        .render()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Template render error: {}", e)))?;
    Ok(Html(html))
}

/// Create vauban group handler (POST /accounts/groups).
pub async fn create_vauban_group_web(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    Form(form): Form<CreateGroupWebForm>,
) -> Response {
    let flash = incoming_flash.flash();

    // CSRF validation
    let csrf_cookie = jar.get(crate::middleware::csrf::CSRF_COOKIE_NAME);
    let secret = state.config.secret_key.expose_secret().as_bytes();
    if !crate::middleware::csrf::validate_double_submit(
        secret,
        csrf_cookie.map(|c| c.value()),
        &form.csrf_token,
    ) {
        return flash_redirect(
            flash.error("Invalid CSRF token. Please refresh the page and try again."),
            "/accounts/groups/new",
        );
    }

    if !perms.groups_write {
        return flash_redirect(
            flash.error("Insufficient privileges: groups:write required"),
            "/accounts/groups",
        );
    }

    // Validate name
    if form.name.trim().is_empty() {
        return flash_redirect(
            flash.error("Group name is required"),
            "/accounts/groups/new",
        );
    }

    // Sanitize text fields to prevent stored XSS
    let (sanitized_name, sanitized_description) = match named_texts(
        ("Group name", NAME_MAX),
        &form.name,
        form.description.clone(),
        None,
    ) {
        Ok(texts) => texts,
        Err(said) => return flash_redirect(flash.error(said), "/accounts/groups/new"),
    };

    // It has no identifier yet: the line that follows its creation names it.
    let details = serde_json::json!({"group": null, "name": sanitized_name, "requested": true});
    let kind = AuditEventType::GroupCreated;
    let announced = match Announced::one(&state, kind, details, &auth_user.uuid).await {
        Ok(announced) => announced,
        Err(said) => return flash_redirect(flash.error(said), "/accounts/groups/new"),
    };
    let client = &state.access_client;
    match client
        .create_vauban_group(&sanitized_name, sanitized_description.clone())
        .await
    {
        Ok(info) => {
            crate::services::emit_audit(
                &state,
                crate::ipc::AuditEvent::new(
                    kind,
                    serde_json::json!({"group": info.uuid, "name": sanitized_name}).to_string(),
                )
                .user(auth_user.uuid.clone()),
            );
            announced.done();
            flash_redirect(
                flash.success(format!("Group '{}' created successfully", sanitized_name)),
                &format!("/accounts/groups/{}", info.uuid),
            )
        }
        Err(e) => {
            announced.failed(&e);
            let err_msg = e.to_string();
            let is_already_exists = err_msg.to_lowercase().contains("already exists")
                || err_msg.to_lowercase().contains("duplicate");
            flash_redirect(
                flash.error(if is_already_exists {
                    "A group with this name already exists"
                } else {
                    "Failed to create group. Please try again."
                }),
                "/accounts/groups/new",
            )
        }
    }
}

/// Vauban group edit form page (GET /accounts/groups/{uuid}/edit).
pub async fn vauban_group_edit_form(
    State(state): State<AppState>,
    incoming_flash: IncomingFlash,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    jar: CookieJar,
    browser_tz: BrowserTz,
    axum::extract::Path(uuid_str): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    use crate::templates::accounts::{GroupEditData, GroupEditTemplate};

    if !perms.groups_write {
        return Err(AppError::forbidden("groups:write"));
    }

    // Get CSRF token from cookie
    let csrf_token = jar
        .get(crate::middleware::csrf::CSRF_COOKIE_NAME)
        .map(|c| c.value().to_string())
        .unwrap_or_default();

    let client = &state.access_client;
    let info = client
        .get_vauban_group(&uuid_str)
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("IPC error: {}", e)))?;
    let group = GroupEditData {
        uuid: info.uuid,
        name: info.name,
        description: info.description,
        source: info.source,
    };

    let user = Some(user_context_from_auth(&auth_user));
    let base = BaseTemplate::new(format!("Edit {} - Group", group.name), user, browser_tz.0)
        .with_current_path("/accounts/groups")
        .with_messages(flash_messages_for_template(&incoming_flash));

    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();

    let template = GroupEditTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        group,
        csrf_token,
    };

    let html = template
        .render()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Template render error: {}", e)))?;
    Ok(Html(html))
}

/// Update vauban group handler (POST /accounts/groups/{uuid}).
pub async fn update_vauban_group_web(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    axum::extract::Path(uuid_str): axum::extract::Path<String>,
    Form(form): Form<UpdateGroupWebForm>,
) -> Response {
    let flash = incoming_flash.flash();

    // CSRF validation
    let csrf_cookie = jar.get(crate::middleware::csrf::CSRF_COOKIE_NAME);
    let secret = state.config.secret_key.expose_secret().as_bytes();
    if !crate::middleware::csrf::validate_double_submit(
        secret,
        csrf_cookie.map(|c| c.value()),
        &form.csrf_token,
    ) {
        return flash_redirect(
            flash.error("Invalid CSRF token. Please refresh the page and try again."),
            &format!("/accounts/groups/{}/edit", uuid_str),
        );
    }

    if !perms.groups_write {
        return flash_redirect(
            flash.error("Insufficient privileges: groups:write required"),
            "/accounts/groups",
        );
    }

    // Validate name
    if form.name.trim().is_empty() {
        return flash_redirect(
            flash.error("Group name is required"),
            &format!("/accounts/groups/{}/edit", uuid_str),
        );
    }

    // Sanitize text fields to prevent stored XSS
    let (sanitized_name, sanitized_description) = match named_texts(
        ("Group name", NAME_MAX),
        &form.name,
        form.description.clone(),
        None,
    ) {
        Ok(texts) => texts,
        Err(said) => {
            return flash_redirect(
                flash.error(said),
                &format!("/accounts/groups/{}/edit", uuid_str),
            );
        }
    };

    let details = serde_json::json!({"group": canonical(&uuid_str), "name": sanitized_name});
    let kind = AuditEventType::GroupUpdated;
    let announced = match Announced::one(&state, kind, details, &auth_user.uuid).await {
        Ok(announced) => announced,
        Err(said) => {
            return flash_redirect(
                flash.error(said),
                &format!("/accounts/groups/{}/edit", uuid_str),
            );
        }
    };
    let client = &state.access_client;
    match client
        .update_vauban_group(&uuid_str, &sanitized_name, sanitized_description)
        .await
    {
        Ok(_) => {
            announced.done();
            flash_redirect(
                flash.success("Group updated successfully"),
                &format!("/accounts/groups/{}", uuid_str),
            )
        }
        Err(e) => {
            announced.failed(&e);
            flash_redirect(
                flash.error("Failed to update group. Please try again."),
                &format!("/accounts/groups/{}/edit", uuid_str),
            )
        }
    }
}

/// Add member form page (GET /accounts/groups/{uuid}/members/add).
pub async fn group_add_member_form(
    State(state): State<AppState>,
    incoming_flash: IncomingFlash,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    browser_tz: BrowserTz,
    axum::extract::Path(uuid_str): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    use crate::templates::accounts::{AvailableUser, GroupAddMemberTemplate, GroupInfo};

    if !perms.groups_manage_members {
        return Err(AppError::forbidden("groups:manage_members"));
    }

    let client = &state.access_client;
    let (group, available_users) = {
        let group_info = client
            .get_vauban_group(&uuid_str)
            .await
            .map_err(|e| AppError::Internal(anyhow::anyhow!("IPC error: {}", e)))?;
        let existing_member_ids = client
            .list_group_members(group_info.id)
            .await
            .unwrap_or_default();

        let mut conn = state
            .db_pool
            .get()
            .await
            .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {}", e)))?;
        use crate::schema::users::dsl as u;
        let available_users_data: Vec<(::uuid::Uuid, String, String)> = u::users
            .filter(u::is_deleted.eq(false))
            .filter(u::is_active.eq(true))
            .filter(u::id.ne_all(&existing_member_ids))
            .order(u::username.asc())
            .select((u::uuid, u::username, u::email))
            .limit(50)
            .load(&mut conn)
            .await
            .map_err(AppError::Database)?;

        let available_users: Vec<AvailableUser> = available_users_data
            .into_iter()
            .map(|(uuid, username, email)| AvailableUser {
                uuid: uuid.to_string(),
                username,
                email,
            })
            .collect();

        let group = GroupInfo {
            uuid: group_info.uuid,
            name: group_info.name,
        };
        (group, available_users)
    };

    let user = Some(user_context_from_auth(&auth_user));
    let base = BaseTemplate::new(format!("Add Member - {}", group.name), user, browser_tz.0)
        .with_current_path("/accounts/groups")
        .with_messages(flash_messages_for_template(&incoming_flash));

    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();

    let template = GroupAddMemberTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        group,
        available_users,
        is_search: false,
    };

    let html = template
        .render()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Template render error: {}", e)))?;
    Ok(Html(html))
}

/// Search users for adding to group (HTMX endpoint).
///
/// The HTMX response is rendered through the same Askama partial as the
/// initial page (`accounts/_group_add_member_list.html`), which:
///   - auto-escapes username/email (defense-in-depth XSS),
///   - opts each form into Alpine's `csrf` component so the
///     double-submit token is populated on submit (otherwise the empty
///     `csrf_token` would be rejected by `add_group_member_web`).
pub async fn group_member_search(
    State(state): State<AppState>,
    _auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    axum::extract::Path(uuid_str): axum::extract::Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<impl IntoResponse, AppError> {
    use crate::templates::accounts::{AvailableUser, GroupAddMemberListPartial, GroupInfo};

    if !perms.groups_manage_members {
        return Err(AppError::forbidden("groups:manage_members"));
    }

    let search_term = params.get("user-search").cloned().unwrap_or_default();

    let client = &state.access_client;
    let group_info = client
        .get_vauban_group(&uuid_str)
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("IPC error: {}", e)))?;
    let existing_member_ids: Vec<i32> = client
        .list_group_members(group_info.id)
        .await
        .unwrap_or_default();

    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {}", e)))?;
    use crate::schema::users::dsl as u;
    let available_users_data: Vec<(::uuid::Uuid, String, String)> = if search_term.is_empty() {
        u::users
            .filter(u::is_deleted.eq(false))
            .filter(u::is_active.eq(true))
            .filter(u::id.ne_all(&existing_member_ids))
            .order(u::username.asc())
            .select((u::uuid, u::username, u::email))
            .limit(50)
            .load(&mut conn)
            .await
            .map_err(AppError::Database)?
    } else {
        let pattern = crate::db::like_contains(&search_term);
        u::users
            .filter(u::is_deleted.eq(false))
            .filter(u::is_active.eq(true))
            .filter(u::id.ne_all(&existing_member_ids))
            .filter(u::username.ilike(&pattern).or(u::email.ilike(&pattern)))
            .order(u::username.asc())
            .select((u::uuid, u::username, u::email))
            .limit(50)
            .load(&mut conn)
            .await
            .map_err(AppError::Database)?
    };

    let partial = GroupAddMemberListPartial {
        group: GroupInfo {
            uuid: group_info.uuid,
            name: group_info.name,
        },
        available_users: available_users_data
            .into_iter()
            .map(|(uuid, username, email)| AvailableUser {
                uuid: uuid.to_string(),
                username,
                email,
            })
            .collect(),
        is_search: true,
    };

    let html = partial
        .render()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Template render error: {}", e)))?;
    Ok(Html(html))
}

/// Add member to group handler (POST /accounts/groups/{uuid}/members).
pub async fn add_group_member_web(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    axum::extract::Path(uuid_str): axum::extract::Path<String>,
    Form(form): Form<AddGroupMemberForm>,
) -> Response {
    let flash = incoming_flash.flash();

    // CSRF validation
    let csrf_cookie = jar.get(crate::middleware::csrf::CSRF_COOKIE_NAME);
    let secret = state.config.secret_key.expose_secret().as_bytes();
    if !crate::middleware::csrf::validate_double_submit(
        secret,
        csrf_cookie.map(|c| c.value()),
        &form.csrf_token,
    ) {
        return flash_redirect(
            flash.error("Invalid CSRF token. Please refresh the page and try again."),
            &format!("/accounts/groups/{}/members/add", uuid_str),
        );
    }

    if !perms.groups_manage_members {
        return flash_redirect(
            flash.error("Insufficient privileges: groups:manage_members required"),
            "/accounts/groups",
        );
    }

    if ::uuid::Uuid::parse_str(&uuid_str).is_err() {
        return flash_redirect(flash.error("Invalid group identifier"), "/accounts/groups");
    }

    let user_uuid = match ::uuid::Uuid::parse_str(&form.user_uuid) {
        Ok(uuid) => uuid,
        Err(_) => {
            return flash_redirect(
                flash.error("Invalid user identifier"),
                &format!("/accounts/groups/{}/members/add", uuid_str),
            );
        }
    };

    let client = &state.access_client;
    let group_info = match client.get_vauban_group(&uuid_str).await {
        Ok(g) => g,
        Err(e) => {
            return flash_redirect(
                flash.error(crate::error::gone_or_unread(&e, "Group not found")),
                "/accounts/groups",
            );
        }
    };

    let mut conn = match state.db_pool.get().await {
        Ok(conn) => conn,
        Err(_) => {
            return flash_redirect(
                flash.error("Database connection error. Please try again."),
                &format!("/accounts/groups/{}/members/add", uuid_str),
            );
        }
    };
    use crate::schema::users::dsl as u;
    let user_id: diesel::QueryResult<Option<i32>> = u::users
        .filter(u::uuid.eq(user_uuid))
        .filter(u::is_deleted.eq(false))
        .select(u::id)
        .first(&mut conn)
        .await
        .optional();
    // What follows takes connections of its own.
    drop(conn);

    let user_id = match user_id {
        Ok(Some(id)) => id,
        other => {
            let said = if other.is_ok() {
                "User not found"
            } else {
                crate::error::NOT_READ
            };
            return flash_redirect(
                flash.error(said),
                &format!("/accounts/groups/{}/members/add", uuid_str),
            );
        }
    };

    // The group gives what its rules allow: in the audit log first.
    let joining = GroupJoin {
        group_uuid: &group_info.uuid,
        group_id: group_info.id,
        member_uuid: &user_uuid.to_string(),
        member_id: user_id,
        cause: None,
        actor: &auth_user.uuid,
    };
    let announced = match announce_group_join(&state, &joining).await {
        Ok(announced) => announced,
        Err(said) => {
            return flash_redirect(
                flash.error(said),
                &format!("/accounts/groups/{}/members/add", uuid_str),
            );
        }
    };
    let added = client.add_group_member(group_info.id, user_id).await;
    let mut maybe_made = false;
    if let Err(e) = &added {
        // It may have been made: its rules may take away from open visits.
        maybe_made = announced.failed(&state, e).await;
        if maybe_made {
            let by = crate::services::session_termination::decided_by(&state, &auth_user.uuid);
            crate::services::mcp_recheck::notify_policy_changed(&state, by.await).await;
        }
    }
    match added {
        Ok(_) => {
            // Given by an administrator: the directory may give it too.
            let owned = state.clone();
            let group_id = group_info.id;
            crate::services::mcp_persist::done_or_carried_on(
                "group allowed to the directory again",
                move || {
                    let state = owned.clone();
                    async move {
                        let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
                        directory_holds::release_group(&mut conn, user_id, group_id)
                            .await
                            .map(|_| ())
                            .map_err(|e| e.to_string())
                    }
                },
            )
            .await;
            // A new group brings its rules: the MCP Allow intersection of
            // the member's open visits can only shrink, never widen.
            crate::services::mcp_recheck::notify_policy_changed(
                &state,
                crate::services::session_termination::decided_by(&state, &auth_user.uuid).await,
            )
            .await;
            flash_redirect(
                flash.success("Member added successfully"),
                &format!("/accounts/groups/{}", uuid_str),
            )
        }
        Err(e) => {
            let err_msg = e.to_string();
            let is_already_member = err_msg.to_lowercase().contains("already")
                || err_msg.to_lowercase().contains("duplicate");
            flash_redirect(
                flash.error(if is_already_member {
                    "User is already a member of this group"
                } else if maybe_made {
                    MEMBER_CHANGE_UNKNOWN
                } else {
                    "Failed to add member. Please try again."
                }),
                &format!("/accounts/groups/{}/members/add", uuid_str),
            )
        }
    }
}

/// Shown when nobody can tell whether a member who brings MCP rules joined.
const MEMBER_CHANGE_UNKNOWN: &str =
    "The answer was lost: the member may have been added. Look at the group before you try again.";

/// The same, of a member who may have left.
const MEMBER_REMOVAL_UNKNOWN: &str = "The answer was lost: the member may have been removed. Look at the group before you try again.";

/// Remove member from group parameters.
#[derive(Debug, serde::Deserialize)]
pub struct RemoveMemberParams {
    pub group_uuid: String,
    pub user_uuid: String,
}

/// Remove member from group handler (POST /accounts/groups/{uuid}/members/{user_uuid}/remove).
// Axum extractors compose the argument list; the new `perms` extractor
// pushes us one over the default clippy threshold.
#[allow(clippy::too_many_arguments)]
pub async fn remove_group_member_web(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    headers: axum::http::HeaderMap,
    axum::extract::Path((group_uuid_str, user_uuid_str)): axum::extract::Path<(String, String)>,
    Form(form): Form<DeleteAssetForm>,
) -> Response {
    let flash = incoming_flash.flash();

    // BUG-12 / issue #19: HTMX-driven flow uses HX-Redirect — see
    // `htmx_or_flash_redirect` for the rationale.

    // CSRF validation
    let csrf_cookie = jar.get(crate::middleware::csrf::CSRF_COOKIE_NAME);
    let secret = state.config.secret_key.expose_secret().as_bytes();
    if !crate::middleware::csrf::validate_double_submit(
        secret,
        csrf_cookie.map(|c| c.value()),
        &form.csrf_token,
    ) {
        return htmx_or_flash_redirect(
            &headers,
            flash.error("Invalid CSRF token. Please refresh the page and try again."),
            &format!("/accounts/groups/{}", group_uuid_str),
        );
    }

    if !perms.groups_manage_members {
        return htmx_or_flash_redirect(
            &headers,
            flash.error("Insufficient privileges: groups:manage_members required"),
            "/accounts/groups",
        );
    }

    let user_uuid = match ::uuid::Uuid::parse_str(&user_uuid_str) {
        Ok(uuid) => uuid,
        Err(_) => {
            return htmx_or_flash_redirect(
                &headers,
                flash.error("Invalid user identifier"),
                &format!("/accounts/groups/{}", group_uuid_str),
            );
        }
    };

    let client = &state.access_client;
    let group_info = match client.get_vauban_group(&group_uuid_str).await {
        Ok(g) => g,
        Err(e) => {
            return htmx_or_flash_redirect(
                &headers,
                flash.error(crate::error::gone_or_unread(&e, "Group not found")),
                "/accounts/groups",
            );
        }
    };

    let mut conn = match state.db_pool.get().await {
        Ok(conn) => conn,
        Err(_) => {
            return htmx_or_flash_redirect(
                &headers,
                flash.error("Database connection error. Please try again."),
                &format!("/accounts/groups/{}", group_uuid_str),
            );
        }
    };
    use crate::schema::users::dsl as u;
    let user_id: diesel::QueryResult<Option<i32>> = u::users
        .filter(u::uuid.eq(user_uuid))
        .select(u::id)
        .first(&mut conn)
        .await
        .optional();
    // What follows takes connections of its own.
    drop(conn);

    let user_id = match user_id {
        Ok(Some(id)) => id,
        other => {
            let said = if other.is_ok() {
                "User not found"
            } else {
                crate::error::NOT_READ
            };
            return htmx_or_flash_redirect(
                &headers,
                flash.error(said),
                &format!("/accounts/groups/{}", group_uuid_str),
            );
        }
    };

    crate::services::access_decision::stamp_live_mcp_source_group(
        &state,
        user_id,
        group_info.id,
        crate::services::session_termination::decided_by(&state, &auth_user.uuid).await,
    )
    .await;
    // A right taken away is announced too: what the log does not know of is
    // not done. The sessions of the member can still be cut meanwhile.
    let leaving = GroupJoin {
        group_uuid: &group_uuid_str,
        group_id: group_info.id,
        member_uuid: &user_uuid_str,
        member_id: user_id,
        cause: None,
        actor: &auth_user.uuid,
    };
    let leaving = RuleChange::group_leave(&leaving);
    // Before the removal: a directory login between the two would give the
    // group back.
    let held = async {
        let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
        directory_holds::hold_group(&mut conn, user_id, group_info.id, &auth_user.username)
            .await
            .map_err(|e| e.to_string())
    };
    if let Err(e) = held.await {
        tracing::error!(error = %e, "group removal not kept from the directory: not made");
        return htmx_or_flash_redirect(
            &headers,
            flash.error("Failed to remove member. Please try again."),
            &format!("/accounts/groups/{group_uuid_str}"),
        );
    }
    if let Err(said) = leaving.announce(&state).await {
        return htmx_or_flash_redirect(
            &headers,
            flash.error(said),
            &format!("/accounts/groups/{}", group_uuid_str),
        );
    }
    // Underway from its write to the end of its pass: the background check
    // never ends in between, as nobody's, the visits this removal closes.
    let removal = async {
        let removed = client.remove_group_member(group_info.id, user_id).await;
        // The pass right after the removal is the removal's own: the visits it
        // cuts keep the group for an overturn. Run after an error too: the
        // removal may have been made, and only its answer lost.
        let pass = || async {
            let by =
                crate::services::session_termination::decided_by(&state, &auth_user.uuid).await;
            crate::services::access_decision::during_group_removal(
                crate::services::access_decision::GroupRemoval {
                    user_id,
                    group_ids: vec![group_info.id],
                    reasons: crate::services::access_decision::REMOVAL_CUT_REASONS,
                },
                crate::services::mcp_recheck::notify_policy_changed(&state, by),
            )
            .await;
        };
        match removed {
            Ok(_) => {
                pass().await;
                htmx_or_flash_redirect(
                    &headers,
                    flash.success("Member removed successfully"),
                    &format!("/accounts/groups/{}", group_uuid_str),
                )
            }
            Err(e) => {
                pass().await;
                let fate = leaving.fate(&state, &e).await;
                if matches!(fate, Fate::Made(()) | Fate::Unknown) {
                    // It may have been made after the first look.
                    pass().await;
                }
                let said = match fate {
                    Fate::Made(()) => flash.success("Member removed successfully"),
                    Fate::Unknown => flash.error(MEMBER_REMOVAL_UNKNOWN),
                    Fate::NotMade => flash.error("Failed to remove member. Please try again."),
                };
                htmx_or_flash_redirect(
                    &headers,
                    said,
                    &format!("/accounts/groups/{group_uuid_str}"),
                )
            }
        }
    };
    crate::services::mcp_change::change(removal).await
}

/// Delete vauban group handler (POST /accounts/groups/{uuid}/delete).
///
/// A group can only be deleted if it has no members.
// Axum extractors compose the argument list; the new `perms` extractor
// pushes us one over the default clippy threshold.
#[allow(clippy::too_many_arguments)]
pub async fn delete_vauban_group_web(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    headers: axum::http::HeaderMap,
    axum::extract::Path(uuid_str): axum::extract::Path<String>,
    Form(form): Form<DeleteAssetForm>,
) -> Response {
    let flash = incoming_flash.flash();

    // BUG-12 / issue #19: HTMX-driven flow uses HX-Redirect — see
    // `htmx_or_flash_redirect` for the rationale.

    // CSRF validation
    let csrf_cookie = jar.get(crate::middleware::csrf::CSRF_COOKIE_NAME);
    let secret = state.config.secret_key.expose_secret().as_bytes();
    if !crate::middleware::csrf::validate_double_submit(
        secret,
        csrf_cookie.map(|c| c.value()),
        &form.csrf_token,
    ) {
        return htmx_or_flash_redirect(
            &headers,
            flash.error("Invalid CSRF token. Please refresh the page and try again."),
            &format!("/accounts/groups/{}", uuid_str),
        );
    }

    if !perms.groups_write {
        return htmx_or_flash_redirect(
            &headers,
            flash.error("Insufficient privileges: groups:write required"),
            "/accounts/groups",
        );
    }

    if ::uuid::Uuid::parse_str(&uuid_str).is_err() {
        return htmx_or_flash_redirect(
            &headers,
            flash.error("Group not found"),
            "/accounts/groups",
        );
    }

    // Its rules go with it: in the audit log first.
    let group = RuleChange::user_group_gone(&canonical(&uuid_str), &auth_user.uuid);
    let going = match GroupDeletion::announce(&state, group, &uuid_str, &auth_user.uuid).await {
        Ok(going) => going,
        Err(said) => {
            return htmx_or_flash_redirect(
                &headers,
                flash.error(said),
                &format!("/accounts/groups/{}", uuid_str),
            );
        }
    };
    let client = &state.access_client;
    let deleted = client.delete_vauban_group(&uuid_str, going.rules()).await;
    if let Err(e) = &deleted {
        // Deleted only once empty: these rules cover no session.
        let said = match going.fate(&state, e).await {
            Fate::Made(()) => Some((true, "Group deleted successfully")),
            Fate::Unknown => Some((false, GROUP_DELETION_UNKNOWN)),
            Fate::NotMade => None,
        };
        if let Some((made, said)) = said {
            let said = if made {
                flash.success(said)
            } else {
                flash.error(said)
            };
            return htmx_or_flash_redirect(&headers, said, "/accounts/groups");
        }
    }
    match deleted {
        Ok(_) => htmx_or_flash_redirect(
            &headers,
            flash.success("Group deleted successfully"),
            "/accounts/groups",
        ),
        Err(AppError::Conflict(said)) => htmx_or_flash_redirect(
            &headers,
            flash.error(said),
            &format!("/accounts/groups/{}", uuid_str),
        ),
        Err(e) => {
            let err_msg = e.to_string();
            let has_members = err_msg.to_lowercase().contains("member")
                || err_msg.to_lowercase().contains("has ");
            let msg = if has_members {
                "Cannot delete group: it still has members. Remove all members first."
            } else {
                "Failed to delete group. Please try again."
            };
            htmx_or_flash_redirect(
                &headers,
                flash.error(msg),
                &format!("/accounts/groups/{}", uuid_str),
            )
        }
    }
}
