use super::*;
use crate::models::user::AuthSource;
use crate::services::announced::Announced;
/// User management page handlers.
use crate::services::text_limits::{LONG_NAME_MAX, NAME_MAX, PERSON_MAX, too_long};
use shared::messages::AuditEventType;

/// Validate a candidate password against the configured minimum length.
///
/// Centralises both the length check and the user-facing error wording so
/// the create-user, edit-user and self-rotation paths stay in lock-step
/// with whatever `security.password_min_length` a deployment configures
/// (the config file remains the single source of truth -- this helper
/// only avoids re-typing the same `if … { format!(…) }` in every
/// handler). The length policy itself is validated at boot in
/// `config.rs` (must be `>= 8`).
pub(crate) fn validate_password_length(pwd: &str, min_len: usize) -> Result<(), String> {
    if pwd.len() < min_len {
        Err(format!("Password must be at least {} characters", min_len))
    } else {
        Ok(())
    }
}

/// Closed vocabulary of the `?sort=` param on `/accounts/users`
/// (Django-style `-` prefix for descending). Anything else degrades
/// to the default `username ASC` ordering (fail-open, same contract
/// as the status filters). Pinned by
/// `tests/web/htmx_live_filter_test.rs` and the E2E ordering suite.
const USER_SORTS: &[&str] = &["last_login", "-last_login"];

/// The end of a lock still in force, as the pages show it.
fn lock_shown(
    until: Option<chrono::DateTime<chrono::Utc>>,
    browser_tz: BrowserTz,
) -> Option<String> {
    until
        .filter(|until| *until > chrono::Utc::now())
        .map(|until| crate::utils::format_local(until, browser_tz.0))
}

pub async fn user_list(
    State(state): State<AppState>,
    incoming_flash: IncomingFlash,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    browser_tz: BrowserTz,
    Query(params): Query<HashMap<String, String>>,
) -> Result<impl IntoResponse, AppError> {
    use crate::schema::users;
    use crate::templates::accounts::user_list::UserListItem;

    if !perms.users_read {
        return Err(AppError::forbidden("users:read"));
    }

    let user = Some(user_context_from_auth(&auth_user));
    let base = BaseTemplate::new("Users".to_string(), user.clone(), browser_tz.0)
        .with_current_path("/accounts/users")
        .with_messages(flash_messages_for_template(&incoming_flash));
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();

    // Load users from database
    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {}", e)))?;

    use crate::services::list_filters::{opt_filter, paginate, parse_page};

    // Filter out empty strings - form sends empty string when "All" is selected
    let search_filter = opt_filter(&params, "search");
    let status_filter = opt_filter(&params, "status");
    let sort = opt_filter(&params, "sort").filter(|s| USER_SORTS.contains(&s.as_str()));

    let mut query = users::table
        .filter(users::is_deleted.eq(false))
        .into_boxed();

    if let Some(ref search) = search_filter
        && !search.is_empty()
    {
        let pattern = crate::db::like_contains(search);
        query = query.filter(
            users::username
                .ilike(pattern.clone())
                .or(users::email.ilike(pattern.clone()))
                .or(users::first_name.ilike(pattern.clone()))
                .or(users::last_name.ilike(pattern)),
        );
    }

    if let Some(ref status) = status_filter {
        match status.as_str() {
            "active" => query = query.filter(users::is_active.eq(true)),
            "inactive" => query = query.filter(users::is_active.eq(false)),
            "locked" => query = query.filter(users::locked_until.gt(chrono::Utc::now())),
            _ => {}
        }
    }

    const USERS_PER_PAGE: i64 = 30;

    let page = parse_page(&params);

    let mut count_query = users::table
        .filter(users::is_deleted.eq(false))
        .into_boxed();

    if let Some(ref search) = search_filter
        && !search.is_empty()
    {
        let pattern = crate::db::like_contains(search);
        count_query = count_query.filter(
            users::username
                .ilike(pattern.clone())
                .or(users::email.ilike(pattern.clone()))
                .or(users::first_name.ilike(pattern.clone()))
                .or(users::last_name.ilike(pattern)),
        );
    }

    if let Some(ref status) = status_filter {
        match status.as_str() {
            "active" => count_query = count_query.filter(users::is_active.eq(true)),
            "inactive" => count_query = count_query.filter(users::is_active.eq(false)),
            "locked" => {
                count_query = count_query.filter(users::locked_until.gt(chrono::Utc::now()));
            }
            _ => {}
        }
    }

    let total_items: i64 = count_query.count().get_result(&mut conn).await.unwrap_or(0);
    let window = paginate(
        usize::try_from(total_items).unwrap_or(0),
        page,
        usize::try_from(USERS_PER_PAGE).unwrap_or(30),
    );

    // NULL last_login = never logged in = the most dormant account, so
    // ascending puts the NULLs FIRST (Postgres defaults to NULLS LAST
    // on ASC, the exact opposite of "spot the dormant accounts").
    // `username` as secondary key keeps the ordering total, hence the
    // pagination stable. Unknown `?sort=` values were sanitized away
    // above and fall back to the historical `username ASC`.
    query = match sort.as_deref() {
        Some("last_login") => {
            query.order((users::last_login.asc().nulls_first(), users::username.asc()))
        }
        Some("-last_login") => {
            query.order((users::last_login.desc().nulls_last(), users::username.asc()))
        }
        _ => query.order(users::username.asc()),
    };

    #[allow(clippy::type_complexity)]
    let db_users: Vec<(
        uuid::Uuid,
        String,
        String,
        Option<String>,
        Option<String>,
        AuthSource,
        bool,
        bool,
        bool,
        bool,
        Option<chrono::DateTime<chrono::Utc>>,
        Option<chrono::DateTime<chrono::Utc>>,
    )> = query
        .select((
            users::uuid,
            users::username,
            users::email,
            users::first_name,
            users::last_name,
            users::auth_source,
            users::mfa_enabled,
            users::is_active,
            users::is_staff,
            users::is_superuser,
            users::last_login,
            users::locked_until,
        ))
        .limit(window.limit_i64())
        .offset(window.offset_i64())
        .load(&mut conn)
        .await?;

    let user_items: Vec<UserListItem> = db_users
        .into_iter()
        .map(
            |(
                user_uuid,
                username,
                email,
                first_name,
                last_name,
                auth_source,
                mfa_enabled,
                is_active,
                is_staff,
                is_superuser,
                last_login,
                locked_until,
            )| {
                let full_name = match (first_name, last_name) {
                    (Some(f), Some(l)) => Some(format!("{} {}", f, l)),
                    (Some(f), None) => Some(f),
                    (None, Some(l)) => Some(l),
                    (None, None) => None,
                };
                UserListItem {
                    uuid: user_uuid.to_string(),
                    username,
                    email,
                    full_name,
                    auth_source: auth_source.to_string(),
                    mfa_enabled,
                    is_active,
                    is_staff,
                    is_superuser,
                    last_login: last_login.map(|dt| crate::utils::format_local(dt, browser_tz.0)),
                    locked_until: lock_shown(locked_until, browser_tz),
                }
            },
        )
        .collect();

    let pagination = (total_items > 0).then(|| window.to_pagination());

    let template = UserListTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        users: user_items,
        pagination,
        search: search_filter,
        status_filter,
        sort,
    };

    let html = template
        .render()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Template render error: {}", e)))?;
    Ok(Html(html))
}

/// User detail page.
pub async fn user_detail(
    State(state): State<AppState>,
    incoming_flash: IncomingFlash,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    browser_tz: BrowserTz,
    axum::extract::Path(user_uuid): axum::extract::Path<String>,
) -> Response {
    use crate::schema::users;
    use crate::templates::accounts::user_detail::UserDetail;

    let flash = incoming_flash.flash();

    if !perms.users_read {
        return AppError::forbidden("users:read").into_response();
    }

    let user = Some(user_context_from_auth(&auth_user));

    // UX-22: forward incoming flash messages to the BaseTemplate so the
    // PRG redirect target (this page) actually renders the success/error
    // banner emitted by `update_user_web`. Without this, the cookie is
    // present but the message is invisible to the administrator.
    let flash_messages: Vec<crate::templates::base::FlashMessage> = incoming_flash
        .messages()
        .iter()
        .map(|m| crate::templates::base::FlashMessage {
            level: m.level.clone(),
            message: m.message.clone(),
        })
        .collect();

    let base = BaseTemplate::new("User Details".to_string(), user, browser_tz.0)
        .with_current_path("/accounts/users")
        .with_messages(flash_messages);

    // Load user from database
    let mut conn = match state.db_pool.get().await {
        Ok(conn) => conn,
        Err(_) => {
            return flash_redirect(
                flash.error("Database connection error. Please try again."),
                "/accounts/users",
            );
        }
    };

    let parsed_uuid = match uuid::Uuid::parse_str(&user_uuid) {
        Ok(uuid) => uuid,
        Err(_) => {
            return flash_redirect(flash.error("Invalid user identifier"), "/accounts/users");
        }
    };

    #[allow(clippy::type_complexity)]
    let db_user: Option<(
        uuid::Uuid,
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        AuthSource,
        bool,
        bool,
        bool,
        bool,
        Option<chrono::DateTime<chrono::Utc>>,
        chrono::DateTime<chrono::Utc>,
        Option<chrono::DateTime<chrono::Utc>>,
    )> = match users::table
        .filter(users::uuid.eq(parsed_uuid))
        .filter(users::is_deleted.eq(false))
        .select((
            users::uuid,
            users::username,
            users::email,
            users::first_name,
            users::last_name,
            users::phone,
            users::auth_source,
            users::mfa_enabled,
            users::is_active,
            users::is_staff,
            users::is_superuser,
            users::last_login,
            users::created_at,
            users::locked_until,
        ))
        .first(&mut conn)
        .await
        .optional()
    {
        Ok(user) => user,
        Err(_) => {
            return flash_redirect(
                flash.error("Database error. Please try again."),
                "/accounts/users",
            );
        }
    };

    let db_user = match db_user {
        Some(u) => u,
        None => {
            return flash_redirect(flash.error("User not found"), "/accounts/users");
        }
    };

    let (
        uuid,
        username,
        email,
        first_name,
        last_name,
        phone,
        auth_source,
        mfa_enabled,
        is_active,
        is_staff,
        is_superuser,
        last_login,
        created_at,
        locked_until,
    ) = db_user;

    let full_name = match (&first_name, &last_name) {
        (Some(f), Some(l)) => Some(format!("{} {}", f, l)),
        (Some(f), None) => Some(f.clone()),
        (None, Some(l)) => Some(l.clone()),
        (None, None) => None,
    };

    let user_detail = UserDetail {
        uuid: uuid.to_string(),
        username,
        email,
        first_name,
        last_name,
        phone,
        full_name,
        is_active,
        is_staff,
        is_superuser,
        mfa_enabled,
        auth_source: auth_source.to_string(),
        last_login: last_login.map(|dt| crate::utils::format_local(dt, browser_tz.0)),
        created_at: crate::utils::format_local(created_at, browser_tz.0),
        locked_until: lock_shown(locked_until, browser_tz),
    };

    // Sourced from the request-scoped PermissionContext (Casbin via middleware)
    // instead of an ad-hoc `check_rbac` round-trip per request. Promotions /
    // edits of an existing superuser require `users:manage_admins`.
    let can_edit = perms.users_write && (!is_superuser || perms.users_manage_admins);

    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();
    let template = UserDetailTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        user_detail,
        can_edit,
    };

    match template.render() {
        Ok(html) => Html(html).into_response(),
        Err(_) => flash_redirect(flash.error("Failed to render page"), "/accounts/users"),
    }
}

// =============================================================================
// User Management (Create, Edit, Delete)
// =============================================================================

/// Form data for creating a user.
#[derive(Debug, serde::Deserialize)]
pub struct CreateUserWebForm {
    pub csrf_token: String,
    pub username: String,
    pub email: String,
    pub password: String,
    /// Typed again on the page. A request that does not carry it was not typed.
    pub password_confirm: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub is_active: Option<String>,
    pub is_staff: Option<String>,
    pub is_superuser: Option<String>,
}

/// Form data for updating a user.
#[derive(Debug, serde::Deserialize)]
pub struct UpdateUserWebForm {
    pub csrf_token: String,
    pub username: String,
    pub email: String,
    pub password: Option<String>,
    /// Step-up MFA proof: the *operator's own* current TOTP code, required
    /// when (and only when) `password` is provided as a non-empty rotation
    /// request. The operator MUST have an enrolled TOTP factor; there is
    /// no password fallback. The code is verified against `auth_user.uuid`'s
    /// `mfa_secret`, NOT against the target's, and is single-use within its
    /// 30-second window (RFC 6238 §5.2 replay protection persisted via
    /// `users.last_totp_used_window`). See [`crate::auth::step_up`].
    pub totp_code: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub is_active: Option<String>,
    pub is_staff: Option<String>,
    pub is_superuser: Option<String>,
}

/// User create form page (GET /accounts/users/new).
pub async fn user_create_form(
    State(state): State<AppState>,
    incoming_flash: IncomingFlash,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    browser_tz: BrowserTz,
) -> Result<impl IntoResponse, AppError> {
    use crate::templates::accounts::UserCreateTemplate;

    if !perms.users_write {
        return Err(AppError::Authorization(
            "You do not have permission to create users".to_string(),
        ));
    }

    let user = Some(user_context_from_auth(&auth_user));
    let base = BaseTemplate::new("New User".to_string(), user, browser_tz.0)
        .with_current_path("/accounts/users")
        .with_messages(flash_messages_for_template(&incoming_flash));

    let password_min_length = state.config.security.password_min_length;
    let can_manage_superusers = perms.users_manage_admins;

    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();
    let template = UserCreateTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        password_min_length,
        can_manage_superusers,
    };

    let html = template
        .render()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Template render error: {}", e)))?;
    Ok(Html(html))
}

/// Create user handler (POST /accounts/users).
pub async fn create_user_web(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    Form(mut form): Form<CreateUserWebForm>,
) -> Response {
    use crate::schema::users;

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
            "/accounts/users/new",
        );
    }

    if !perms.users_write {
        return flash_redirect(
            flash.error("You do not have permission to create users"),
            "/accounts/users",
        );
    }

    let wants_superuser = form.is_superuser.as_deref() == Some("on");
    if wants_superuser && !perms.users_manage_admins {
        return flash_redirect(
            flash.error("Only a superuser can create superuser accounts"),
            "/accounts/users/new",
        );
    }

    // Canonicalise the identity to its case-insensitive form before any
    // length check, duplicate lookup or INSERT, so logins match the
    // casing-agnostic stored value and the DB `lower(username)` unique
    // index is never tripped by an avoidable 500.
    form.username = shared::username::normalize_username(&form.username);

    // Validate username: same charset rule as the API zone
    // (`RE_USERNAME`) plus the historical 3-50 web length bound.
    if let Err(msg) = super::validate_username_format(&form.username) {
        return flash_redirect(flash.error(msg), "/accounts/users/new");
    }

    // Validate email format (same rule as the API zone's
    // `#[validate(email)]`), on the trimmed value that gets persisted.
    form.email = form.email.trim().to_string();
    if let Err(msg) = super::validate_email_format(&form.email) {
        return flash_redirect(flash.error(msg), "/accounts/users/new");
    }

    // Validate password length
    if let Err(msg) =
        validate_password_length(&form.password, state.config.security.password_min_length)
    {
        return flash_redirect(flash.error(msg), "/accounts/users/new");
    }
    if form
        .password_confirm
        .as_ref()
        .is_some_and(|again| *again != form.password)
    {
        return flash_redirect(
            flash.error("The two passwords are not the same."),
            "/accounts/users/new",
        );
    }

    let mut conn = match state.db_pool.get().await {
        Ok(conn) => conn,
        Err(_) => {
            return flash_redirect(
                flash.error("Database connection error. Please try again."),
                "/accounts/users/new",
            );
        }
    };

    // Check for duplicate username among active users. The e-mail is
    // deliberately NOT part of the duplicate check: several accounts may
    // belong to the same person (nominal + admin/break-glass) and share
    // one address (migration 20260704000000_users_email_drop_unique).
    // Login resolves by username only, so shared e-mails are never
    // ambiguous.
    let active_duplicate: Option<i32> = users::table
        .filter(users::username.eq(&form.username))
        .filter(users::is_deleted.eq(false))
        .select(users::id)
        .first(&mut conn)
        .await
        .optional()
        .unwrap_or(None);

    if active_duplicate.is_some() {
        return flash_redirect(
            flash.error("Username already exists"),
            "/accounts/users/new",
        );
    }

    let password_hash = match crate::services::auth::hash_password_via_auth(
        state.auth_ipc_client.as_ref(),
        &form.password,
    )
    .await
    {
        Ok(hash) => hash,
        Err(_) => {
            return flash_redirect(
                flash.error("Failed to process password. Please try again."),
                "/accounts/users/new",
            );
        }
    };

    let user_uuid = uuid::Uuid::new_v4();
    let is_active = form.is_active.as_deref() == Some("on");
    let is_staff = form.is_staff.as_deref() == Some("on");

    // Sanitize text fields to prevent stored XSS
    let sanitized_first_name = sanitize_opt(form.first_name.filter(|s| !s.is_empty()));
    let sanitized_last_name = sanitize_opt(form.last_name.filter(|s| !s.is_empty()));
    if let Some(said) = person_too_long(
        &form.email,
        sanitized_first_name.as_deref(),
        sanitized_last_name.as_deref(),
    ) {
        return flash_redirect(flash.error(said), "/accounts/users/new");
    }

    // The audit takes its time: no connection waits for it.
    drop(conn);
    let announced = match Announced::one(
        &state,
        AuditEventType::UserCreated,
        serde_json::json!({"target": user_uuid, "username": form.username, "is_staff": is_staff, "is_superuser": wants_superuser}),
        &auth_user.uuid,
    )
    .await
    {
        Ok(said) => said,
        Err(said) => return flash_redirect(flash.error(said), "/accounts/users/new"),
    };
    let mut conn = match state.db_pool.get().await {
        Ok(conn) => conn,
        Err(_) => {
            announced.not_done();
            return flash_redirect(
                flash.error("Database connection error. Please try again."),
                "/accounts/users/new",
            );
        }
    };
    let result = diesel::insert_into(users::table)
        .values((
            users::uuid.eq(user_uuid),
            users::username.eq(&form.username),
            users::email.eq(&form.email),
            users::password_hash.eq(&password_hash),
            users::first_name.eq(&sanitized_first_name),
            users::last_name.eq(&sanitized_last_name),
            users::is_active.eq(is_active),
            users::is_staff.eq(is_staff),
            users::is_superuser.eq(wants_superuser),
            users::auth_source.eq(AuthSource::Local),
            users::preferences.eq(serde_json::json!({})),
        ))
        .execute(&mut conn)
        .await;

    announced.settle_rows(&result);
    match result {
        Ok(_) => flash_redirect(
            flash.success(format!("User '{}' created successfully", form.username)),
            &format!("/accounts/users/{}", user_uuid),
        ),
        Err(e) => {
            tracing::error!(
                username = %form.username,
                error = %e,
                "Failed to insert user into database"
            );
            flash_redirect(
                flash.error("Failed to create user. Please try again."),
                "/accounts/users/new",
            )
        }
    }
}

/// User edit form page (GET /accounts/users/{uuid}/edit).
pub async fn user_edit_form(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    browser_tz: BrowserTz,
    axum::extract::Path(user_uuid): axum::extract::Path<String>,
) -> Response {
    use crate::schema::users;
    use crate::templates::accounts::{UserEditData, UserEditTemplate};

    let flash = incoming_flash.flash();

    if !perms.users_write {
        return flash_redirect(
            flash.error("You do not have permission to edit users"),
            "/accounts/users",
        );
    }

    let parsed_uuid = match uuid::Uuid::parse_str(&user_uuid) {
        Ok(uuid) => uuid,
        Err(_) => {
            return flash_redirect(flash.error("Invalid user identifier"), "/accounts/users");
        }
    };

    let mut conn = match state.db_pool.get().await {
        Ok(conn) => conn,
        Err(_) => {
            return flash_redirect(
                flash.error("Database connection error. Please try again."),
                "/accounts/users",
            );
        }
    };

    #[allow(clippy::type_complexity)]
    let db_user: Option<(
        uuid::Uuid,
        String,
        String,
        Option<String>,
        Option<String>,
        bool,
        bool,
        bool,
    )> = match users::table
        .filter(users::uuid.eq(parsed_uuid))
        .filter(users::is_deleted.eq(false))
        .select((
            users::uuid,
            users::username,
            users::email,
            users::first_name,
            users::last_name,
            users::is_active,
            users::is_staff,
            users::is_superuser,
        ))
        .first(&mut conn)
        .await
        .optional()
    {
        Ok(user) => user,
        Err(_) => {
            return flash_redirect(
                flash.error("Database error. Please try again."),
                "/accounts/users",
            );
        }
    };

    let db_user = match db_user {
        Some(u) => u,
        None => {
            return flash_redirect(flash.error("User not found"), "/accounts/users");
        }
    };

    let (uuid, username, email, first_name, last_name, is_active, is_staff, is_superuser) = db_user;

    // Editing or viewing the edit form for an existing superuser requires
    // `users:manage_admins`; staff with mere `users:write` cannot escalate
    // through this entry point.
    if is_superuser && !perms.users_manage_admins {
        return flash_redirect(
            flash.error("Only a superuser can edit superuser accounts"),
            &format!("/accounts/users/{}", user_uuid),
        );
    }

    let user_data = UserEditData {
        uuid: uuid.to_string(),
        username,
        email,
        first_name,
        last_name,
        is_active,
        is_staff,
        is_superuser,
    };

    let password_min_length = state.config.security.password_min_length;
    let can_manage_superusers = perms.users_manage_admins;
    // Sourced from the request-scoped PermissionContext (Casbin via middleware).
    let can_delete = perms.users_write && (!is_superuser || perms.users_manage_admins);

    // Whether the OPERATOR (not the target) has a usable TOTP factor enrolled.
    // Drives the enrollment banner in the template; a `false` value disables
    // the password input and the delete button. The handlers enforce the same
    // gate server-side via `crate::auth::step_up`.
    let auth_user_has_mfa: bool = match uuid::Uuid::parse_str(&auth_user.uuid) {
        Ok(op_uuid) => users::table
            .filter(users::uuid.eq(op_uuid))
            .filter(users::is_deleted.eq(false))
            .select((users::mfa_enabled, users::mfa_secret))
            .first::<(bool, Option<String>)>(&mut conn)
            .await
            .map(|(enabled, secret)| enabled && secret.is_some_and(|s| !s.is_empty()))
            .unwrap_or(false),
        Err(_) => false,
    };

    let user = Some(user_context_from_auth(&auth_user));

    // UX-22: forward incoming flash messages so password validation errors
    // (e.g. "Password must be at least N characters") and CSRF / DB errors
    // raised by `update_user_web` are actually displayed when the user is
    // bounced back to the edit form.
    let flash_messages: Vec<crate::templates::base::FlashMessage> = incoming_flash
        .messages()
        .iter()
        .map(|m| crate::templates::base::FlashMessage {
            level: m.level.clone(),
            message: m.message.clone(),
        })
        .collect();

    let base = BaseTemplate::new("Edit User".to_string(), user, browser_tz.0)
        .with_current_path("/accounts/users")
        .with_messages(flash_messages);

    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();
    let template = UserEditTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        user_data,
        password_min_length,
        can_manage_superusers,
        can_delete,
        auth_user_has_mfa,
    };

    match template.render() {
        Ok(html) => Html(html).into_response(),
        Err(_) => flash_redirect(flash.error("Failed to render page"), "/accounts/users"),
    }
}

/// Update user handler (POST /accounts/users/{uuid}).
///
/// Role-invariant fence (see [`crate::services::role_invariants`]):
///
/// * **Self-demotion** is refused up-front by [`check_self_change`]: an
///   operator cannot remove their own `is_superuser`/`is_staff` flag or
///   deactivate their own row through this handler. Casbin already
///   refuses some of these (staff cannot edit a superuser at all), but
///   nothing in Casbin stops a superuser from deleting their own
///   privileges and locking the platform out.
/// * **Last-active-superuser** is enforced inside a SERIALIZABLE
///   transaction that wraps the in-tx snapshot read,
///   [`check_last_active_superuser`] and the actual `UPDATE`. Two
///   operators racing to demote the last two superusers cannot both
///   succeed: at most one commits, the second sees the post-commit
///   snapshot and is rejected (or retried, then rejected). Without
///   SERIALIZABLE this would be a TOCTOU window between the count and
///   the update.
#[allow(clippy::too_many_arguments)]
pub async fn update_user_web(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    session_id: crate::middleware::auth::AuthSessionId,
    axum::extract::Path(user_uuid): axum::extract::Path<String>,
    Form(mut form): Form<UpdateUserWebForm>,
) -> Response {
    use crate::schema::users;
    use crate::services::role_invariants::{
        ChangeIntent, CheckError, RoleSnapshot, check_last_active_superuser, check_self_change,
        run_serializable,
    };
    use chrono::Utc;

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
            &format!("/accounts/users/{}/edit", user_uuid),
        );
    }

    if !perms.users_write {
        return flash_redirect(
            flash.error("You do not have permission to edit users"),
            "/accounts/users",
        );
    }

    let parsed_uuid = match uuid::Uuid::parse_str(&user_uuid) {
        Ok(uuid) => uuid,
        Err(_) => {
            return flash_redirect(flash.error("Invalid user identifier"), "/accounts/users");
        }
    };

    // Operator UUID is parsed once for the self-change pure check below.
    // The middleware guarantees `auth_user.uuid` is always a valid UUID
    // string (it loads it from the same DB column we will compare to);
    // a parse failure here would mean the auth state is corrupted and
    // we treat that as a hard refusal rather than silently letting the
    // self-check pass.
    let operator_uuid = match uuid::Uuid::parse_str(&auth_user.uuid) {
        Ok(u) => u,
        Err(_) => {
            return flash_redirect(
                flash.error("Invalid session"),
                &format!("/accounts/users/{}/edit", user_uuid),
            );
        }
    };

    let mut conn = match state.db_pool.get().await {
        Ok(conn) => conn,
        Err(_) => {
            return flash_redirect(
                flash.error("Database connection error. Please try again."),
                &format!("/accounts/users/{}/edit", user_uuid),
            );
        }
    };

    // Get current user data to check permissions and detect is_active changes
    let current_user: Option<(i32, bool, bool, bool)> = users::table
        .filter(users::uuid.eq(parsed_uuid))
        .filter(users::is_deleted.eq(false))
        .select((
            users::id,
            users::is_superuser,
            users::is_staff,
            users::is_active,
        ))
        .first(&mut conn)
        .await
        .optional()
        .unwrap_or(None);

    let (user_id, target_is_superuser, target_is_staff, old_is_active) = match current_user {
        Some(u) => u,
        None => {
            return flash_redirect(flash.error("User not found"), "/accounts/users");
        }
    };

    if target_is_superuser && !perms.users_manage_admins {
        return flash_redirect(
            flash.error("Only a superuser can edit superuser accounts"),
            &format!("/accounts/users/{}", user_uuid),
        );
    }

    let wants_superuser = form.is_superuser.as_deref() == Some("on");
    if wants_superuser && !perms.users_manage_admins {
        return flash_redirect(
            flash.error("Only a superuser can grant superuser privileges"),
            &format!("/accounts/users/{}/edit", user_uuid),
        );
    }

    let is_active = form.is_active.as_deref() == Some("on");
    let is_staff = form.is_staff.as_deref() == Some("on");

    // Self-change check (role-invariants). Pure, no DB. Fences out
    // self-demote / self-deactivate before any expensive validation or
    // side effect runs. Self-delete is unreachable from this edit
    // handler (see `delete_user_web` for that case) so we pass
    // `intent_delete = false` here.
    let before = RoleSnapshot {
        is_superuser: target_is_superuser,
        is_staff: target_is_staff,
        is_active: old_is_active,
        is_deleted: false,
    };
    let after = RoleSnapshot {
        is_superuser: wants_superuser,
        is_staff,
        is_active,
        is_deleted: false,
    };
    if let Err(violation) = check_self_change(operator_uuid, parsed_uuid, &before, &after, false) {
        tracing::info!(
            operator = %auth_user.uuid,
            target = %user_uuid,
            violation = ?violation,
            "update_user_web: refused self-demotion"
        );
        return flash_redirect(
            flash.error(violation.flash_message()),
            &format!("/accounts/users/{}/edit", user_uuid),
        );
    }

    // Canonicalise the identity to its case-insensitive form before the
    // length check, duplicate lookup and UPDATE (same contract as the
    // create handler).
    form.username = shared::username::normalize_username(&form.username);

    // Validate username: same charset rule as the API zone
    // (`RE_USERNAME`) plus the historical 3-50 web length bound.
    if let Err(msg) = super::validate_username_format(&form.username) {
        return flash_redirect(
            flash.error(msg),
            &format!("/accounts/users/{}/edit", user_uuid),
        );
    }

    // Validate email format (same rule as the API zone's
    // `#[validate(email)]`), on the trimmed value that gets persisted.
    form.email = form.email.trim().to_string();
    if let Err(msg) = super::validate_email_format(&form.email) {
        return flash_redirect(
            flash.error(msg),
            &format!("/accounts/users/{}/edit", user_uuid),
        );
    }

    // Check for duplicate username (excluding current user, active only).
    // The e-mail is deliberately NOT part of the duplicate check: several
    // accounts may share one address (see create_user_web / migration
    // 20260704000000_users_email_drop_unique).
    let active_duplicate: Option<i32> = users::table
        .filter(users::username.eq(&form.username))
        .filter(users::id.ne(user_id))
        .filter(users::is_deleted.eq(false))
        .select(users::id)
        .first(&mut conn)
        .await
        .optional()
        .unwrap_or(None);

    if active_duplicate.is_some() {
        return flash_redirect(
            flash.error("Username already exists"),
            &format!("/accounts/users/{}/edit", user_uuid),
        );
    }

    // The vault, vauban-auth and the audit take their time: no connection
    // waits for them. `run_serializable` takes its own too.
    drop(conn);

    // Validate and hash new password if provided
    let password_hash = if let Some(ref password) = form.password {
        if !password.is_empty() {
            if let Err(msg) =
                validate_password_length(password, state.config.security.password_min_length)
            {
                return flash_redirect(
                    flash.error(msg),
                    &format!("/accounts/users/{}/edit", user_uuid),
                );
            }

            // Step-up MFA: the OPERATOR (auth_user) MUST prove possession
            // of their second factor before any password is rotated --
            // their own or someone else's. This protects against hijacked
            // browser sessions silently flipping credentials and, unlike a
            // password re-prompt, works uniformly for federated accounts
            // and is forward-compatible with Passkeys/itsme/eID. The code
            // is single-use within its 30-second window so an intercepted
            // code cannot be replayed on another sensitive op. See
            // [`crate::auth::step_up`] for the full contract.
            let totp_code = form.totp_code.as_deref().unwrap_or("");
            let edit_url = format!("/accounts/users/{}/edit", user_uuid);
            if let Err(err) =
                crate::auth::enforce_totp_step_up(&state, &auth_user.uuid, totp_code).await
            {
                tracing::info!(
                    operator = %auth_user.uuid,
                    target = %user_uuid,
                    error = ?err,
                    "update_user_web: step-up MFA rejected, refusing password rotation"
                );
                return flash_redirect(flash.error(err.flash_message()), &edit_url);
            }

            let h = crate::services::auth::hash_password_via_auth(
                state.auth_ipc_client.as_ref(),
                password,
            )
            .await;
            match h {
                Ok(hash) => Some(hash),
                Err(_) => {
                    return flash_redirect(
                        flash.error("Failed to process password. Please try again."),
                        &format!("/accounts/users/{}/edit", user_uuid),
                    );
                }
            }
        } else {
            None
        }
    } else {
        None
    };

    let now = Utc::now();

    // Sanitize text fields to prevent stored XSS
    let sanitized_first_name = sanitize_opt_ref(form.first_name.as_ref().filter(|s| !s.is_empty()));
    let sanitized_last_name = sanitize_opt_ref(form.last_name.as_ref().filter(|s| !s.is_empty()));
    if let Some(said) = person_too_long(
        &form.email,
        sanitized_first_name.as_deref(),
        sanitized_last_name.as_deref(),
    ) {
        return flash_redirect(
            flash.error(said),
            &format!("/accounts/users/{}/edit", user_uuid),
        );
    }

    // In the audit log first, in as many lines as it changes things.
    let role_changed = target_is_superuser != wants_superuser || target_is_staff != is_staff;
    let mut lines = vec![(
        AuditEventType::UserUpdated,
        serde_json::json!({"target": parsed_uuid}),
    )];
    if role_changed {
        let role = serde_json::json!({
            "target": parsed_uuid, "is_staff": is_staff, "is_superuser": wants_superuser,
        });
        lines.push((AuditEventType::RoleChanged, role));
    }
    if old_is_active != is_active {
        let kind = if is_active {
            AuditEventType::UserActivated
        } else {
            AuditEventType::UserDeactivated
        };
        lines.push((kind, serde_json::json!({"target": parsed_uuid})));
    }
    if password_hash.is_some() {
        let by = serde_json::json!({"target": parsed_uuid, "by": "admin"});
        lines.push((AuditEventType::PasswordChanged, by));
    }
    let announced = match Announced::all(&state, lines, &auth_user.uuid).await {
        Ok(said) => said,
        Err(said) => {
            return flash_redirect(
                flash.error(said),
                &format!("/accounts/users/{}/edit", user_uuid),
            );
        }
    };

    // Run the UPDATE inside a SERIALIZABLE transaction so the in-tx
    // count(other active superusers) and the UPDATE form one atomic
    // unit. Two concurrent demotions of two different last superusers
    // cannot both succeed: SERIALIZABLE detects the rw-dependency cycle
    // and the loser is either retried (and re-checked against the new
    // post-commit state) or returned with `LastActiveSuperuserDemote`.
    let closer = if old_is_active && !is_active {
        crate::services::session_termination::decided_by(&state, &auth_user.uuid).await
    } else {
        None
    };
    let noted =
        crate::services::access_decision::stamp_account_closer(&state, user_id, closer).await;

    let pool_ref = &state.db_pool;
    let form_ref = &form;
    let pwd_ref = &password_hash;
    let sf_ref = &sanitized_first_name;
    let sl_ref = &sanitized_last_name;
    let tx_outcome = run_serializable::<bool, _>(pool_ref, move |c| {
        let username = form_ref.username.clone();
        let email = form_ref.email.clone();
        let first_name = sf_ref.clone();
        let last_name = sl_ref.clone();
        let password_hash_owned = pwd_ref.clone();
        Box::pin(async move {
            // Re-read the target inside the SERIALIZABLE snapshot so the
            // count we are about to take and the row we are about to
            // update agree on what "before" was. A concurrent committed
            // demote between the pre-tx read and now is invisible until
            // the next snapshot, but that is exactly what SERIALIZABLE
            // will detect at commit time.
            let row: Option<(i32, bool, bool, bool, bool)> = users::table
                .filter(users::uuid.eq(parsed_uuid))
                .filter(users::is_deleted.eq(false))
                .select((
                    users::id,
                    users::is_superuser,
                    users::is_staff,
                    users::is_active,
                    users::is_deleted,
                ))
                .first(c)
                .await
                .optional()
                .map_err(CheckError::Db)?;
            let (in_tx_id, b_super, b_staff, b_active, b_deleted) = match row {
                Some(t) => t,
                None => {
                    // Target disappeared between the pre-tx read and
                    // the SERIALIZABLE snapshot: bail out cleanly. The
                    // UPDATE would have been a no-op anyway.
                    return Ok(false);
                }
            };
            // What was announced, and the permission to edit a superuser, were
            // judged on the first reading: nothing is written over another.
            if (b_super, b_staff, b_active) != (target_is_superuser, target_is_staff, old_is_active)
            {
                return Ok(false);
            }
            let in_tx_before = RoleSnapshot {
                is_superuser: b_super,
                is_staff: b_staff,
                is_active: b_active,
                is_deleted: b_deleted,
            };

            // Determine intent purely from in-tx state vs form. The
            // outside-tx `before` cannot be trusted here: it might be
            // stale by one committed write.
            let intent = if in_tx_before.is_superuser && in_tx_before.is_active {
                if !wants_superuser {
                    Some(ChangeIntent::Demote)
                } else if !is_active {
                    Some(ChangeIntent::Deactivate)
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(intent) = intent {
                check_last_active_superuser(c, in_tx_id, &in_tx_before, intent).await?;
            }

            if let Some(ref hash) = password_hash_owned {
                diesel::update(users::table.filter(users::id.eq(in_tx_id)))
                    .set((
                        users::username.eq(&username),
                        users::email.eq(&email),
                        users::password_hash.eq(hash),
                        users::first_name.eq(&first_name),
                        users::last_name.eq(&last_name),
                        users::is_active.eq(is_active),
                        users::is_staff.eq(is_staff),
                        users::is_superuser.eq(wants_superuser),
                        users::updated_at.eq(now),
                    ))
                    .execute(c)
                    .await
                    .map_err(CheckError::Db)?;
            } else {
                diesel::update(users::table.filter(users::id.eq(in_tx_id)))
                    .set((
                        users::username.eq(&username),
                        users::email.eq(&email),
                        users::first_name.eq(&first_name),
                        users::last_name.eq(&last_name),
                        users::is_active.eq(is_active),
                        users::is_staff.eq(is_staff),
                        users::is_superuser.eq(wants_superuser),
                        users::updated_at.eq(now),
                    ))
                    .execute(c)
                    .await
                    .map_err(CheckError::Db)?;
            }
            Ok(true)
        })
    })
    .await;
    if !matches!(tx_outcome, Ok(true)) {
        let refused = tx_outcome.as_ref().err();
        let error = refused.and_then(crate::services::access_decision::database_error);
        crate::services::access_decision::forget_account_closer(&state, &noted, closer, error)
            .await;
    }

    match &tx_outcome {
        Ok(true) => announced.done(),
        Ok(false) | Err(CheckError::Violation(_)) => announced.not_done(),
        Err(CheckError::Db(e)) => announced.db_failed(e),
    }
    match tx_outcome {
        Ok(true) => {
            // Trigger side effects on is_active change (SEC-07).
            // These are best-effort, fire-and-forget side channels
            // (revoke active sessions, broadcast deactivation) and
            // therefore intentionally outside the SERIALIZABLE tx --
            // running them inside would extend the lock window for no
            // correctness benefit (the tx already committed when we
            // get here).
            let mut finished = true;
            if old_is_active && !is_active {
                finished =
                    deactivate_user(&state, user_id, &user_uuid, "account_deactivated", closer)
                        .await;
            }
            // Privilege-revocation contract: a role change or a
            // password rotation must kill the target's login sessions
            // so no session outlives the privileges (or credential) it
            // was minted with. Skipped when the account was just
            // deactivated: `deactivate_user` already revoked everything.
            // When the operator edits their own account (same-role
            // password change; self role changes are fenced out above
            // by `check_self_change`), the operator's own session
            // survives so the admin is not logged out mid-flow.
            let deactivated_now = old_is_active && !is_active;
            if !deactivated_now && (role_changed || password_hash.is_some()) {
                let keep = (parsed_uuid == operator_uuid).then_some(session_id.0);
                let reason = if role_changed {
                    "role_changed"
                } else {
                    "password_changed"
                };
                finished = crate::services::session_revocation::revoke_auth_sessions(
                    &state, user_id, &user_uuid, keep, reason,
                )
                .await;
            }
            // UX-22: emit a transactional confirmation that explicitly mentions
            // the password when it was rotated, so administrators get an
            // unambiguous signal that the credential change took effect.
            let success_msg = if password_hash.is_some() {
                "User and password updated successfully"
            } else {
                "User updated successfully"
            };
            flash_redirect(
                done_or_still(flash, success_msg, finished),
                &format!("/accounts/users/{}", user_uuid),
            )
        }
        Ok(false) => flash_redirect(
            flash.error("The account was changed or deleted meanwhile: nothing was saved"),
            "/accounts/users",
        ),
        Err(CheckError::Violation(violation)) => {
            tracing::info!(
                operator = %auth_user.uuid,
                target = %user_uuid,
                violation = ?violation,
                "update_user_web: refused last-active-superuser mutation"
            );
            flash_redirect(
                flash.error(violation.flash_message()),
                &format!("/accounts/users/{}/edit", user_uuid),
            )
        }
        Err(CheckError::Db(_)) => flash_redirect(
            flash.error("Failed to update user. Please try again."),
            &format!("/accounts/users/{}/edit", user_uuid),
        ),
    }
}

/// Unlock an account locked by too many failed logins
/// (POST /accounts/users/{uuid}/unlock). Its failures are forgotten.
///
/// Whoever may edit the account may unlock it: an administrator's own needs
/// `users:manage_admins`, like any other change of it.
pub async fn unlock_user_web(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    axum::extract::Path(user_uuid): axum::extract::Path<String>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    use crate::schema::users;
    let flash = incoming_flash.flash();
    if !perms.users_write {
        return AppError::forbidden("users:write").into_response();
    }
    if !crate::middleware::csrf::validate_double_submit(
        state.config.secret_key.expose_secret().as_bytes(),
        jar.get(crate::middleware::csrf::CSRF_COOKIE_NAME)
            .map(|c| c.value()),
        &form.csrf_token,
    ) {
        return flash_redirect(
            flash.error("Invalid CSRF token. Please refresh the page and try again."),
            "/accounts/users",
        );
    }
    let Ok(target) = uuid::Uuid::parse_str(&user_uuid) else {
        return flash_redirect(flash.error("Invalid user identifier"), "/accounts/users");
    };
    let page = format!("/accounts/users/{target}");
    let failed = "Database error: the account was not unlocked. Please try again.";

    let locked = users::table
        .filter(users::uuid.eq(target))
        .filter(users::is_deleted.eq(false));
    let superuser: Result<Option<bool>, String> = async {
        let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
        locked
            .select(users::is_superuser)
            .first(&mut conn)
            .await
            .optional()
            .map_err(|e| e.to_string())
    }
    .await;
    match superuser {
        Err(_) => return flash_redirect(flash.error(failed), &page),
        Ok(None) => return flash_redirect(flash.error("User not found"), "/accounts/users"),
        Ok(Some(true)) if !perms.users_manage_admins => {
            return AppError::forbidden("users:manage_admins").into_response();
        }
        Ok(Some(_)) => {}
    }

    let kind = AuditEventType::AccountUnlocked;
    let details = serde_json::json!({"target": target});
    let announced = match Announced::one(&state, kind, details, &auth_user.uuid).await {
        Ok(said) => said,
        Err(said) => return flash_redirect(flash.error(said), &page),
    };
    let Ok(mut conn) = state.db_pool.get().await else {
        announced.not_done();
        return flash_redirect(flash.error(failed), &page);
    };
    let may_touch: &[bool] = if perms.users_manage_admins {
        &[false, true]
    } else {
        &[false]
    };
    // Judged again in the write: an account promoted meanwhile is not
    // unlocked by who may not touch it.
    let unlocked = diesel::update(
        locked
            .filter(users::is_superuser.eq_any(may_touch))
            .filter(users::locked_until.is_not_null()),
    )
    .set((
        users::failed_login_attempts.eq(0),
        users::locked_until.eq(None::<chrono::DateTime<chrono::Utc>>),
    ))
    .execute(&mut conn)
    .await;
    drop(conn);
    announced.settle_rows(&unlocked);
    match unlocked {
        Ok(0) => flash_redirect(flash.error("This account is not locked"), &page),
        Ok(_) => flash_redirect(flash.success("Account unlocked"), &page),
        Err(_) => flash_redirect(flash.error(failed), &page),
    }
}

/// Form payload for deleting a user.
///
/// Like password rotation, deletion is a sensitive operation gated by a
/// fresh step-up TOTP proof from the operator (issue #11). The same
/// single-use replay protection applies (`users.last_totp_used_window`).
#[derive(Debug, serde::Deserialize)]
pub struct DeleteUserForm {
    pub csrf_token: String,
    /// Step-up MFA proof, required. The operator MUST have an enrolled
    /// TOTP factor; there is no fallback.
    pub totp_code: Option<String>,
}

/// Delete user handler (POST /accounts/users/{uuid}/delete).
/// Web only - not available via API.
///
/// Role-invariant fence (see [`crate::services::role_invariants`]):
///
/// * **Self-delete** is always refused, even for a superuser. There is
///   no legitimate use case for it (the operator can be deleted by a
///   peer superuser) and allowing it would be a one-click way to lose
///   the operator's own session, audit context, and -- if the operator
///   was the last active superuser -- the entire admin floor.
/// * **Last-active-superuser** deletion is refused. The previous
///   `count() then update()` pair was a TOCTOU window; both are now
///   inside a SERIALIZABLE transaction so two concurrent deletes of
///   the last two superusers cannot both succeed.
pub async fn delete_user_web(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    axum::extract::Path(user_uuid): axum::extract::Path<String>,
    Form(form): Form<DeleteUserForm>,
) -> Response {
    use crate::schema::users;
    use crate::services::role_invariants::{
        ChangeIntent, CheckError, RoleSnapshot, check_last_active_superuser, check_self_change,
        run_serializable,
    };
    use chrono::Utc;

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
            &format!("/accounts/users/{}", user_uuid),
        );
    }

    if !perms.users_write {
        return flash_redirect(
            flash.error("You do not have permission to delete users"),
            "/accounts/users",
        );
    }

    let parsed_uuid = match uuid::Uuid::parse_str(&user_uuid) {
        Ok(uuid) => uuid,
        Err(_) => {
            return flash_redirect(flash.error("Invalid user identifier"), "/accounts/users");
        }
    };

    // Operator UUID for the self-change pure check below. Same
    // hardening as in `update_user_web`: a corrupted auth state means
    // hard refusal.
    let operator_uuid = match uuid::Uuid::parse_str(&auth_user.uuid) {
        Ok(u) => u,
        Err(_) => {
            return flash_redirect(
                flash.error("Invalid session"),
                &format!("/accounts/users/{}", user_uuid),
            );
        }
    };

    let mut conn = match state.db_pool.get().await {
        Ok(conn) => conn,
        Err(_) => {
            return flash_redirect(
                flash.error("Database connection error. Please try again."),
                &format!("/accounts/users/{}", user_uuid),
            );
        }
    };

    // Get target user data
    let target_user: Option<(i32, bool, bool, bool)> = users::table
        .filter(users::uuid.eq(parsed_uuid))
        .filter(users::is_deleted.eq(false))
        .select((
            users::id,
            users::is_superuser,
            users::is_staff,
            users::is_active,
        ))
        .first(&mut conn)
        .await
        .optional()
        .unwrap_or(None);

    let (user_id, target_is_superuser, target_is_staff, target_is_active) = match target_user {
        Some(u) => u,
        None => {
            return flash_redirect(
                flash.error("User not found or already deleted"),
                "/accounts/users",
            );
        }
    };

    if target_is_superuser && !perms.users_manage_admins {
        return flash_redirect(
            flash.error("Only a superuser can delete another superuser"),
            &format!("/accounts/users/{}", user_uuid),
        );
    }

    // Self-delete is always refused, regardless of permissions. The
    // operator can never delete their own account through this
    // handler. Casbin already has the role to do it, but the role
    // invariants forbid it irrespective of role.
    let snap = RoleSnapshot {
        is_superuser: target_is_superuser,
        is_staff: target_is_staff,
        is_active: target_is_active,
        is_deleted: false,
    };
    if let Err(violation) = check_self_change(operator_uuid, parsed_uuid, &snap, &snap, true) {
        tracing::info!(
            operator = %auth_user.uuid,
            target = %user_uuid,
            violation = ?violation,
            "delete_user_web: refused self-delete"
        );
        return flash_redirect(
            flash.error(violation.flash_message()),
            &format!("/accounts/users/{}", user_uuid),
        );
    }

    // Step-up MFA: deletion is irreversible (modulo the soft-delete fence
    // below) and therefore gated on a fresh TOTP proof from the OPERATOR,
    // not the target. Same contract as password rotation in
    // `update_user_web`. The proof is single-use across concurrent
    // requests within its 30-second window.
    // No connection waits for the vault, nor for the audit below.
    drop(conn);
    let totp_code = form.totp_code.as_deref().unwrap_or("");
    let detail_url = format!("/accounts/users/{}", user_uuid);
    if let Err(err) = crate::auth::enforce_totp_step_up(&state, &auth_user.uuid, totp_code).await {
        tracing::info!(
            operator = %auth_user.uuid,
            target = %user_uuid,
            error = ?err,
            "delete_user_web: step-up MFA rejected, refusing deletion"
        );
        return flash_redirect(flash.error(err.flash_message()), &detail_url);
    }

    // Soft-delete inside a SERIALIZABLE transaction. The previous
    // implementation did `count(active superusers) then UPDATE` outside
    // any transaction, which was a TOCTOU window: two operators each
    // counting "2 active superusers" then each soft-deleting one of
    // them ended up with zero superusers. The SERIALIZABLE wrap
    // collapses that race.
    let announced = match Announced::one(
        &state,
        AuditEventType::UserDeleted,
        serde_json::json!({"target": parsed_uuid}),
        &auth_user.uuid,
    )
    .await
    {
        Ok(said) => said,
        Err(said) => {
            return flash_redirect(flash.error(said), &format!("/accounts/users/{}", user_uuid));
        }
    };
    let closer = crate::services::session_termination::decided_by(&state, &auth_user.uuid).await;
    let noted =
        crate::services::access_decision::stamp_account_closer(&state, user_id, closer).await;

    let deleted_by = &auth_user.username.clone();
    let pool_ref = &state.db_pool;
    let tx_outcome = run_serializable::<bool, _>(pool_ref, move |c| {
        let deleted_by = deleted_by.clone();
        Box::pin(async move {
            // Re-read inside the snapshot so the count and the update
            // agree on what "before" was.
            let row: Option<(i32, String, String, bool, bool, bool)> = users::table
                .filter(users::uuid.eq(parsed_uuid))
                .filter(users::is_deleted.eq(false))
                .select((
                    users::id,
                    users::username,
                    users::email,
                    users::is_superuser,
                    users::is_staff,
                    users::is_active,
                ))
                .first(c)
                .await
                .optional()
                .map_err(CheckError::Db)?;
            let (in_tx_id, current_username, current_email, b_super, b_staff, b_active) = match row
            {
                Some(t) => t,
                None => return Ok(false),
            };
            // The permission to delete a superuser was judged on the first
            // reading: nothing is deleted over another.
            if (b_super, b_staff, b_active)
                != (target_is_superuser, target_is_staff, target_is_active)
            {
                return Ok(false);
            }
            let in_tx_before = RoleSnapshot {
                is_superuser: b_super,
                is_staff: b_staff,
                is_active: b_active,
                is_deleted: false,
            };

            // Last-active-superuser fence. Only relevant when the
            // target is currently a usable superuser (non-superusers
            // and inactive ones don't count toward the minimum).
            check_last_active_superuser(c, in_tx_id, &in_tx_before, ChangeIntent::Delete).await?;

            // The directory does not create it again by itself.
            crate::services::directory_holds::hold_account(c, in_tx_id, &deleted_by)
                .await
                .map_err(CheckError::Db)?;

            // Purge the group memberships of the account being
            // soft-deleted. The `ON DELETE CASCADE` on user_groups only
            // fires on a physical DELETE (never executed for users), so
            // without this purge the rows survive and the group list
            // counts "ghost members" that the detail page filters out
            // (July 2026 incident: undeletable groups showing
            // "2 members" with an empty member list). Same SERIALIZABLE
            // transaction as the fence and the UPDATE: no intermediate
            // state is observable.
            {
                use crate::schema::user_groups;
                diesel::delete(user_groups::table.filter(user_groups::user_id.eq(in_tx_id)))
                    .execute(c)
                    .await
                    .map_err(CheckError::Db)?;
            }

            // Soft-delete: mark as deleted and retire username/email
            // while preserving audit history. The username retire frees
            // the lower(username) UNIQUE index for reuse; the email is
            // suffixed for symmetry only (emails are no longer unique
            // since 20260704000000_users_email_drop_unique) so tombstones
            // remain unambiguous in audit views.
            let now = Utc::now();
            let suffix = format!("_deleted_{}", now.timestamp_millis());
            diesel::update(users::table.filter(users::id.eq(in_tx_id)))
                .set((
                    users::is_deleted.eq(true),
                    users::is_active.eq(false),
                    users::deleted_at.eq(now),
                    users::updated_at.eq(now),
                    users::username.eq(crate::services::accounts::retired(
                        &current_username,
                        &suffix,
                        150,
                    )),
                    users::email.eq(crate::services::accounts::retired(
                        &current_email,
                        &suffix,
                        255,
                    )),
                ))
                .execute(c)
                .await
                .map_err(CheckError::Db)?;
            Ok(true)
        })
    })
    .await;
    if !matches!(tx_outcome, Ok(true)) {
        let refused = tx_outcome.as_ref().err();
        let error = refused.and_then(crate::services::access_decision::database_error);
        crate::services::access_decision::forget_account_closer(&state, &noted, closer, error)
            .await;
    }

    match &tx_outcome {
        Ok(true) => announced.done(),
        Ok(false) | Err(CheckError::Violation(_)) => announced.not_done(),
        Err(CheckError::Db(e)) => announced.db_failed(e),
    }
    match tx_outcome {
        Ok(true) => {
            let finished =
                deactivate_user(&state, user_id, &user_uuid, "account_deleted", closer).await;
            flash_redirect(
                done_or_still(flash, "User deleted successfully", finished),
                "/accounts/users",
            )
        }
        Ok(false) => flash_redirect(
            flash.error("The account was changed or deleted meanwhile: nothing was done"),
            "/accounts/users",
        ),
        Err(CheckError::Violation(violation)) => {
            tracing::info!(
                operator = %auth_user.uuid,
                target = %user_uuid,
                violation = ?violation,
                "delete_user_web: refused last-active-superuser delete"
            );
            flash_redirect(
                flash.error(violation.flash_message()),
                &format!("/accounts/users/{}", user_uuid),
            )
        }
        Err(CheckError::Db(_)) => flash_redirect(
            flash.error("Failed to delete user. Please try again."),
            &format!("/accounts/users/{}", user_uuid),
        ),
    }
}

/// Form data for the "Change Password" modal opened from `/accounts/profile`.
///
/// Unlike [`UpdateUserWebForm`], this is the *self-service* path: the user is
/// rotating *their own* password without going through the Edit User screen
/// (which is admin-oriented, gated on `users:write`, and asks for a lot of
/// other fields). The flow stays on `/accounts/profile` thanks to a Post/
/// Redirect/Get round-trip back to the same page with a flash banner; no
/// separate `/accounts/password/change` page is rendered, the operator never
/// loses their place.
///
/// Security model (mirrors issue #11 step-up applied to update_user_web):
/// - The current password is **not** required. The proof of identity is the
///   operator's own fresh TOTP code, which is single-use within its 30-second
///   window (RFC 6238 §5.2 replay protection persisted via
///   `users.last_totp_used_window`). This matches the same trade-off chosen
///   for cross-user password rotation in `update_user_web`: a per-action
///   second factor is strictly stronger than re-prompting a possibly-already-
///   compromised password, and is forward-compatible with Passkeys/WebAuthn.
/// - Operators without an enrolled TOTP factor are refused outright with an
///   actionable link to `/accounts/mfa`. There is no password fallback.
/// - Federated accounts (LDAP/SAML/OIDC) refuse the rotation: their password
///   lives in the upstream IdP, not in our `users.password_hash` column.
#[derive(Debug, serde::Deserialize)]
pub struct ChangeOwnPasswordForm {
    pub csrf_token: String,
    pub new_password: String,
    pub confirm_password: String,
    /// Step-up MFA proof: the operator's own current TOTP code, mandatory.
    /// Verified against `auth_user.uuid`'s `mfa_secret`. Single-use within
    /// its 30-second window. See [`crate::auth::step_up`].
    pub totp_code: String,
}

/// Self-service password rotation handler (POST /accounts/profile/password).
///
/// Web-only: there is no API equivalent because callers that already hold an
/// API key have a strictly weaker authentication context than a freshly-
/// proven TOTP step-up; routing them through the same modal would be a
/// downgrade. API password changes go through the admin path.
///
/// On success the response is always a 303 redirect back to
/// `/accounts/profile` with a green flash, so refreshing the page after the
/// rotation does not re-submit the form (defence against accidental
/// double-rotation).
// allow-ungated: self-service; rotates the caller own password behind a step-up TOTP
pub async fn change_own_password_web(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    session_id: crate::middleware::auth::AuthSessionId,
    Form(form): Form<ChangeOwnPasswordForm>,
) -> Response {
    use crate::schema::users;
    use chrono::Utc;

    let flash = incoming_flash.flash();
    let profile_url = "/accounts/profile";

    // CSRF (double-submit). Same shape as every other state-mutating handler
    // in this module so the CSRF middleware contract stays uniform.
    let csrf_cookie = jar.get(crate::middleware::csrf::CSRF_COOKIE_NAME);
    let secret = state.config.secret_key.expose_secret().as_bytes();
    if !crate::middleware::csrf::validate_double_submit(
        secret,
        csrf_cookie.map(|c| c.value()),
        &form.csrf_token,
    ) {
        return flash_redirect(
            flash.error("Invalid CSRF token. Please refresh the page and try again."),
            profile_url,
        );
    }

    // Confirmation match runs FIRST: it is a pure user-input mistake, no
    // need to bother the database or the vault for it.
    if form.new_password != form.confirm_password {
        return flash_redirect(
            flash.error("New password and confirmation do not match"),
            profile_url,
        );
    }

    // Length policy is loaded from config so deployments that tighten
    // `security.password_min_length` get a single source of truth across the
    // create-user, edit-user and self-rotation paths. The wording lives in
    // `validate_password_length` so the three sites stay aligned.
    if let Err(msg) = validate_password_length(
        &form.new_password,
        state.config.security.password_min_length,
    ) {
        return flash_redirect(flash.error(msg), profile_url);
    }

    let mut conn = match state.db_pool.get().await {
        Ok(conn) => conn,
        Err(_) => {
            return flash_redirect(
                flash.error("Database connection error. Please try again."),
                profile_url,
            );
        }
    };

    // Refuse federated accounts: their password is owned by the upstream IdP
    // and rotating only the local hash would silently desynchronise the two
    // and lock the user out the next time they log in via SSO. We look up
    // the user by UUID from the JWT, not by the form, so a tampered request
    // body cannot point us at someone else's row.
    let parsed_uuid = match uuid::Uuid::parse_str(&auth_user.uuid) {
        Ok(u) => u,
        Err(_) => {
            return flash_redirect(
                flash.error("Could not verify your identity. Please log out and log back in."),
                profile_url,
            );
        }
    };
    let me: Option<(i32, AuthSource)> = users::table
        .filter(users::uuid.eq(parsed_uuid))
        .filter(users::is_deleted.eq(false))
        .select((users::id, users::auth_source))
        .first(&mut conn)
        .await
        .optional()
        .unwrap_or(None);
    let (user_id, auth_source) = match me {
        Some(t) => t,
        None => {
            return flash_redirect(
                flash.error("Could not verify your identity. Please log out and log back in."),
                profile_url,
            );
        }
    };
    if !matches!(auth_source, AuthSource::Local) {
        return flash_redirect(
            flash.error(
                "Your password is managed by your identity provider and cannot be changed here.",
            ),
            profile_url,
        );
    }

    // No connection waits for the vault, vauban-auth or the audit.
    drop(conn);
    // Step-up MFA -- exact same contract as update_user_web (issue #11).
    // The proof is single-use; rejecting here returns to /accounts/profile
    // with a precise flash so the user knows what to fix (no enrolment vs
    // wrong code vs replayed code vs vault unavailable).
    if let Err(err) =
        crate::auth::enforce_totp_step_up(&state, &auth_user.uuid, &form.totp_code).await
    {
        tracing::info!(
            operator = %auth_user.uuid,
            error = ?err,
            "change_own_password_web: step-up MFA rejected, refusing self password rotation"
        );
        return flash_redirect(flash.error(err.flash_message()), profile_url);
    }

    // Hash in vauban-auth. A missing client is an internal error and
    // surfaces as the same flash as any other hash failure.
    let new_hash = crate::services::auth::hash_password_via_auth(
        state.auth_ipc_client.as_ref(),
        &form.new_password,
    )
    .await;
    let new_hash = match new_hash {
        Ok(h) => h,
        Err(_) => {
            return flash_redirect(
                flash.error("Failed to process password. Please try again."),
                profile_url,
            );
        }
    };

    let announced = match Announced::one(
        &state,
        AuditEventType::PasswordChanged,
        serde_json::json!({"by": "self"}),
        &auth_user.uuid,
    )
    .await
    {
        Ok(said) => said,
        Err(said) => return flash_redirect(flash.error(said), profile_url),
    };
    let mut conn = match state.db_pool.get().await {
        Ok(conn) => conn,
        Err(_) => {
            announced.not_done();
            return flash_redirect(
                flash.error("Database connection error. Please try again."),
                profile_url,
            );
        }
    };
    let now = Utc::now();
    let written = diesel::update(users::table.filter(users::id.eq(user_id)))
        .set((
            users::password_hash.eq(&new_hash),
            users::updated_at.eq(now),
        ))
        .execute(&mut conn)
        .await;
    // What follows takes connections of its own.
    drop(conn);
    announced.settle_rows(&written);
    match written {
        Ok(_) => {
            tracing::info!(
                operator = %auth_user.uuid,
                "change_own_password_web: password rotated via self-service modal"
            );
            // Privilege-revocation contract: every other login session of
            // this user dies with the old password (an attacker holding a
            // stolen session must not survive the credential rotation).
            // The session that performed the rotation is kept so the user
            // is not logged out by their own action.
            let finished = crate::services::session_revocation::revoke_auth_sessions(
                &state,
                user_id,
                &auth_user.uuid,
                Some(session_id.0),
                "password_changed",
            )
            .await;
            // Best-effort: zeroize the plaintext we still hold on the stack
            // before returning. The Form<T> deserializer already moved the
            // String out of the wire bytes, so this is the only copy we
            // can reach.
            let mut np = form.new_password;
            np.zeroize();
            let mut cp = form.confirm_password;
            cp.zeroize();
            flash_redirect(
                done_or_still(flash, "Password updated successfully", finished),
                profile_url,
            )
        }
        Err(_) => flash_redirect(
            flash.error("Failed to update password. Please try again."),
            profile_url,
        ),
    }
}

/// User profile page.
// allow-ungated: self-service; renders the caller own profile only
pub async fn profile(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    session_id: crate::middleware::auth::AuthSessionId,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    browser_tz: BrowserTz,
) -> Result<impl IntoResponse, AppError> {
    use crate::models::auth_session::AuthSession;
    use crate::models::user::User;
    use crate::schema::users;

    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {}", e)))?;

    // Parse the UUID from the auth user
    let user_uuid = uuid::Uuid::parse_str(&auth_user.uuid)
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Invalid UUID: {}", e)))?;

    // Fetch the full user data from the database
    let db_user: User = users::table
        .filter(users::uuid.eq(user_uuid))
        .filter(users::is_deleted.eq(false))
        .first(&mut conn)
        .await
        .map_err(|e| match e {
            diesel::result::Error::NotFound => AppError::NotFound("User not found".to_string()),
            _ => AppError::Database(e),
        })?;

    // Build full name
    let full_name = match (&db_user.first_name, &db_user.last_name) {
        (Some(first), Some(last)) => Some(format!("{} {}", first, last)),
        (Some(first), None) => Some(first.clone()),
        (None, Some(last)) => Some(last.clone()),
        (None, None) => None,
    };

    // Build profile detail
    let profile = ProfileDetail {
        uuid: db_user.uuid.to_string(),
        username: db_user.username.clone(),
        email: db_user.email.clone(),
        first_name: db_user.first_name.clone(),
        last_name: db_user.last_name.clone(),
        phone: db_user.phone.clone(),
        full_name,
        is_active: db_user.is_active,
        is_staff: db_user.is_staff,
        is_superuser: db_user.is_superuser,
        mfa_enabled: db_user.mfa_enabled,
        mfa_enforced: db_user.mfa_enforced,
        auth_source: db_user.auth_source.to_string(),
        last_login: db_user
            .last_login
            .map(|dt| crate::utils::format_local_with_seconds(dt, browser_tz.0)),
        created_at: crate::utils::format_local_with_seconds(db_user.created_at, browser_tz.0),
        updated_at: crate::utils::format_local_with_seconds(db_user.updated_at, browser_tz.0),
    };

    // Fetch active sessions for the user
    let db_sessions: Vec<AuthSession> = auth_sessions::table
        .filter(auth_sessions::user_id.eq(db_user.id))
        .filter(auth_sessions::expires_at.gt(chrono::Utc::now()))
        .order(auth_sessions::created_at.desc())
        .load(&mut conn)
        .await
        .unwrap_or_default();

    // The current session is identified by the JWT `jti` (the
    // `auth_sessions.uuid`), never by hashing the access cookie: the
    // cookie is rotated mid-session, and the pre-fix cookie-hash
    // comparison silently marked NO row as current, offering a Revoke
    // button on the caller's own active session.
    let sessions: Vec<ProfileSession> = db_sessions
        .into_iter()
        .map(|s| {
            let device_info = s.device_info.clone();
            let is_current =
                crate::services::login_sessions::is_current_session(s.uuid, session_id.0);
            ProfileSession {
                uuid: s.uuid.to_string(),
                ip_address: s.ip_address.ip().to_string(),
                device_info,
                last_activity: s.last_activity,
                created_at: s.created_at,
                is_current,
            }
        })
        .collect();

    let user = Some(user_context_from_auth(&auth_user));

    // Forward incoming flash messages so the change-password modal's
    // PRG round-trip back to /accounts/profile actually renders the
    // success/error banner. Without this, the signed cookie is set on
    // the redirect response but the message never reaches the template
    // and the user sees no feedback at all.
    let flash_messages: Vec<crate::templates::base::FlashMessage> = incoming_flash
        .messages()
        .iter()
        .map(|m| crate::templates::base::FlashMessage {
            level: m.level.clone(),
            message: m.message.clone(),
        })
        .collect();

    let base = BaseTemplate::new("My Profile".to_string(), user.clone(), browser_tz.0)
        .with_current_path("/accounts/profile")
        .with_messages(flash_messages);
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();

    let template = ProfileTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        profile,
        sessions,
        perms,
        password_min_length: state.config.security.password_min_length,
    };

    let html = template
        .render()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Template render error: {}", e)))?;
    Ok(Html(html))
}

/// MFA setup page (for authenticated users viewing their MFA status).
///
/// VAU-008 (ephemeral): entry point for the ROTATION flow (the user is already
/// enrolled). Strictly READ-ONLY -- no secret production and no DB write. The
/// candidate secret is created exclusively by `POST /mfa/setup/init` (CSRF
/// gated, current-TOTP step-up for rotation) and lives ONLY in the per-session
/// in-memory store. Renders the same three states as `mfa_setup_page`.
// allow-ungated: self-service; caller own MFA enrolment
pub async fn mfa_setup(
    State(state): State<AppState>,
    incoming_flash: IncomingFlash,
    auth_user: WebAuthUser,
    session_id: crate::middleware::auth::AuthSessionId,
    browser_tz: BrowserTz,
) -> Result<impl IntoResponse, AppError> {
    use ::uuid::Uuid as UuidType;

    let user = Some(user_context_from_auth(&auth_user));
    let base = BaseTemplate::new("MFA Setup".to_string(), user.clone(), browser_tz.0)
        .with_current_path("/accounts/mfa")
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
    let user_uuid = UuidType::parse_str(&auth_user.uuid)
        .map_err(|_| AppError::Validation("Invalid user UUID".to_string()))?;

    let (user_username, mfa_already_enabled): (String, bool) = crate::schema::users::table
        .filter(crate::schema::users::uuid.eq(user_uuid))
        .filter(crate::schema::users::is_deleted.eq(false))
        .select((
            crate::schema::users::username,
            crate::schema::users::mfa_enabled,
        ))
        .first(&mut conn)
        .await
        .map_err(AppError::Database)?;

    // The candidate is keyed by the login session (= auth_sessions.uuid, which
    // is the JWT `jti`). On a web flow this is always present.
    let session_jti = session_id.0.to_string();
    let candidate = state.pending_mfa.get(&auth_user.uuid, &session_jti);

    let (show_qr, needs_totp_stepup, secret, mut qr_code_base64) = match candidate {
        Some(ref s) => {
            let (plaintext_secret, qr) =
                crate::handlers::auth::mfa_qr_from_secret(&state, s, &user_username).await?;
            (true, false, plaintext_secret, qr)
        }
        None => (false, mfa_already_enabled, String::new(), String::new()),
    };

    let template = MfaSetupTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        show_qr,
        needs_totp_stepup,
        secret,
        qr_code_base64: qr_code_base64.clone(),
    };

    let html = template
        .render()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Template render error: {}", e)))?;
    // Zeroize QR code data after template rendering (contains TOTP secret in image)
    qr_code_base64.zeroize();
    Ok(Html(html))
}

/// User sessions list page (web sessions, not proxy sessions).
// allow-ungated: self-service; lists the caller own login sessions only
pub async fn user_sessions(
    State(state): State<AppState>,
    incoming_flash: IncomingFlash,
    auth_user: WebAuthUser,
    session_id: crate::middleware::auth::AuthSessionId,
    browser_tz: BrowserTz,
) -> Result<impl IntoResponse, AppError> {
    use crate::models::AuthSession;

    let user = Some(user_context_from_auth(&auth_user));
    let base = BaseTemplate::new("My Login Sessions".to_string(), user.clone(), browser_tz.0)
        .with_current_path("/accounts/login-sessions")
        .with_messages(flash_messages_for_template(&incoming_flash));
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();

    // Load user sessions from database
    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {}", e)))?;

    // Debug: log auth_user UUID
    tracing::debug!(auth_uuid = %auth_user.uuid, "Loading sessions for user");

    let parsed_uuid = auth_user.uuid.parse::<uuid::Uuid>().ok();
    let user_id: i32 = if let Some(uuid_val) = parsed_uuid {
        use crate::schema::users;
        users::table
            .filter(users::uuid.eq(uuid_val))
            .select(users::id)
            .first::<i32>(&mut conn)
            .await
            .unwrap_or(0)
    } else {
        0
    };

    // Debug: log found user_id
    tracing::debug!(user_id = user_id, auth_uuid = %auth_user.uuid, "Found user_id for auth UUID");

    let db_sessions: Vec<AuthSession> = auth_sessions::table
        .filter(auth_sessions::user_id.eq(user_id))
        .filter(auth_sessions::expires_at.gt(chrono::Utc::now()))
        .order(auth_sessions::created_at.desc())
        .load(&mut conn)
        .await
        .unwrap_or_default();

    // Debug: log number of sessions found
    tracing::debug!(
        session_count = db_sessions.len(),
        user_id = user_id,
        "Sessions loaded from DB"
    );

    // Current session = JWT `jti` (see `profile()`): immune to the
    // mid-session access-cookie rotation that breaks hash comparison.
    let sessions: Vec<AuthSessionItem> = db_sessions
        .into_iter()
        .map(|s| {
            let device_info = s.device_info.clone();
            let is_current =
                crate::services::login_sessions::is_current_session(s.uuid, session_id.0);
            AuthSessionItem {
                uuid: s.uuid,
                ip_address: s.ip_address.ip().to_string(),
                device_info,
                last_activity: s.last_activity,
                created_at: s.created_at,
                is_current,
                is_expired: s.is_expired(),
            }
        })
        .collect();

    let template = AccountSessionListTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        sessions,
    };

    let html = template
        .render()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Template render error: {}", e)))?;
    Ok(Html(html))
}

/// API keys list page.
// allow-ungated: self-service; lists the caller own API keys only
pub async fn api_keys(
    State(state): State<AppState>,
    incoming_flash: IncomingFlash,
    auth_user: WebAuthUser,
    browser_tz: BrowserTz,
) -> Result<impl IntoResponse, AppError> {
    use crate::models::ApiKey;

    let user = Some(user_context_from_auth(&auth_user));
    let base = BaseTemplate::new("API Keys".to_string(), user.clone(), browser_tz.0)
        .with_current_path("/accounts/apikeys")
        .with_messages(flash_messages_for_template(&incoming_flash));
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();

    // Load user API keys from database
    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {}", e)))?;
    let parsed_uuid = auth_user.uuid.parse::<uuid::Uuid>().ok();
    let user_id: i32 = if let Some(uuid_val) = parsed_uuid {
        use crate::schema::users;
        users::table
            .filter(users::uuid.eq(uuid_val))
            .select(users::id)
            .first::<i32>(&mut conn)
            .await
            .unwrap_or(0)
    } else {
        0
    };

    let db_keys: Vec<ApiKey> = api_keys::table
        .filter(api_keys::user_id.eq(user_id))
        .order(api_keys::created_at.desc())
        .load(&mut conn)
        .await
        .unwrap_or_default();

    let api_keys_list: Vec<ApiKeyItem> = db_keys
        .into_iter()
        .map(|k| {
            let scopes = k.scopes_vec();
            ApiKeyItem {
                uuid: k.uuid,
                name: k.name,
                key_prefix: k.key_prefix,
                scopes,
                last_used_at: k.last_used_at,
                expires_at: k.expires_at,
                is_active: k.is_active,
                created_at: k.created_at,
                revoked_at: k.revoked_at,
            }
        })
        .collect();

    let template = ApikeyListTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        api_keys: api_keys_list,
    };

    let html = template
        .render()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Template render error: {}", e)))?;
    Ok(Html(html))
}

/// Revoke an auth session.
// allow-ungated: self-service; ownership of the auth session is checked in the body
#[allow(clippy::too_many_arguments)] // axum extractors, not a data clump
pub async fn revoke_session(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    session_id: crate::middleware::auth::AuthSessionId,
    jar: CookieJar,
    headers: axum::http::HeaderMap,
    incoming_flash: IncomingFlash,
    axum::extract::Path(session_uuid_str): axum::extract::Path<String>,
    Form(form): Form<CsrfOnlyForm>,
) -> AppResult<Response> {
    use crate::services::login_sessions::{SelfRevocation, self_revocation_guard};

    let secret = state.config.secret_key.expose_secret().as_bytes();
    let csrf_cookie = jar.get(crate::middleware::csrf::CSRF_COOKIE_NAME);
    if !crate::middleware::csrf::validate_double_submit(
        secret,
        csrf_cookie.map(|c| c.value()),
        &form.csrf_token,
    ) {
        return Ok((axum::http::StatusCode::BAD_REQUEST, "Invalid CSRF token").into_response());
    }

    // Plain HTML forms (profile page) need a PRG redirect back to the
    // page they came from; the HTMX flow (login-sessions page) swaps
    // the row out in place. Non-local Referer values fall back to the
    // canonical sessions page.
    let is_htmx = headers.get("HX-Request").is_some();
    let redirect_target = if headers
        .get(axum::http::header::REFERER)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|r| r.contains("/accounts/profile"))
    {
        "/accounts/profile"
    } else {
        "/accounts/login-sessions"
    };

    // Parse UUID manually for graceful error handling
    let session_uuid = match uuid::Uuid::parse_str(&session_uuid_str) {
        Ok(uuid) => uuid,
        Err(_) => {
            return Ok(Redirect::to("/accounts/login-sessions").into_response());
        }
    };

    // Fail-closed self-revocation guard: the session authenticating
    // THIS request can only be ended via logout. Without this check a
    // forged POST (or a UI regression in the current-session
    // detection) self-revokes the caller and strands the browser.
    if self_revocation_guard(session_uuid, session_id.0) == SelfRevocation::RefusedCurrentSession {
        const REFUSAL: &str = "Cannot revoke the current session (use logout instead)";
        if is_htmx {
            return Ok((axum::http::StatusCode::FORBIDDEN, REFUSAL).into_response());
        }
        return Ok(flash_redirect(
            incoming_flash.flash().error(REFUSAL),
            redirect_target,
        ));
    }

    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {}", e)))?;

    // Get user ID
    let parsed_uuid = auth_user.uuid.parse::<uuid::Uuid>().ok();
    let user_id: i32 = if let Some(uuid_val) = parsed_uuid {
        use crate::schema::users;
        users::table
            .filter(users::uuid.eq(uuid_val))
            .select(users::id)
            .first::<i32>(&mut conn)
            .await
            .unwrap_or(0)
    } else {
        0
    };

    // Delete the session (only if it belongs to the user)
    let deleted = diesel::delete(
        auth_sessions::table
            .filter(auth_sessions::uuid.eq(session_uuid))
            .filter(auth_sessions::user_id.eq(user_id)),
    )
    .execute(&mut conn)
    .await
    .map_err(|e| AppError::Internal(anyhow::anyhow!("Failed to revoke session: {}", e)))?;

    // Send WebSocket notification if session was deleted
    if deleted > 0 {
        // A right taken away at once, whatever the audit says: its line is
        // sent again until it is written.
        crate::services::audit::correct_apart(
            &state,
            crate::ipc::AuditEvent::new(
                AuditEventType::AuthSessionRevoked,
                serde_json::json!({
                    "target": auth_user.uuid, "auth_session": session_uuid, "sessions": 1, "reason": "revoked",
                })
                .to_string(),
            )
            .user(auth_user.uuid.clone()),
        );
        // Live views opened from that login session are cut now. Only
        // when a row was deleted: the identifier comes from the request
        // and may name somebody else's login.
        state.live_observation.end_auth_session(
            session_uuid,
            crate::services::live_observation::EndCause::AuthExpired,
        );

        // Broadcast notification to all connected clients for this user
        // The WebSocket handler will forward this to update the UI
        broadcast_sessions_update(&state, &auth_user.uuid, user_id).await;
    }

    if is_htmx {
        // Empty response: HTMX removes the row via hx-target/hx-swap.
        return Ok(Html("").into_response());
    }

    // Plain form flow (profile page): PRG so the browser never lands
    // on a blank page.
    Ok(flash_redirect(
        incoming_flash.flash().success("Session revoked"),
        redirect_target,
    ))
}

/// Broadcast updated sessions list to WebSocket clients.
/// Called when a session is created or revoked.
/// Uses UserConnectionRegistry to send personalized HTML to each client,
/// ensuring each client sees the correct "Current session" indicator.
/// Also sends via the standard broadcast channel for backwards compatibility.
// allow-ungated: not a routed handler; WS fan-out helper called after gated mutations
pub async fn broadcast_sessions_update(state: &AppState, user_uuid: &str, user_id: i32) {
    use crate::models::AuthSession;
    use crate::services::broadcast::{WsChannel, WsMessage};

    // Load current sessions from database
    let db_sessions: Vec<AuthSession> = match state.db_pool.get().await {
        Ok(mut conn) => auth_sessions::table
            .filter(auth_sessions::user_id.eq(user_id))
            .filter(auth_sessions::expires_at.gt(chrono::Utc::now()))
            .order(auth_sessions::created_at.desc())
            .load(&mut conn)
            .await
            .unwrap_or_default(),
        Err(_) => return,
    };

    // Send personalized HTML to each connected client via UserConnectionRegistry
    state
        .user_connections
        .send_personalized(user_uuid, |client_token_hash| {
            let sessions_html = build_sessions_html(&db_sessions, client_token_hash);
            let message = WsMessage::new("sessions-list", sessions_html);
            message.to_htmx_html()
        })
        .await;

    // Also send via standard broadcast channel (for backwards compatibility and tests)
    // This uses an empty token_hash, so no session will be marked as "current"
    let generic_html = build_sessions_html(&db_sessions, "");
    let channel = WsChannel::UserAuthSessions(user_uuid.to_string());
    let message = WsMessage::new("sessions-list", generic_html);
    state.broadcast.send(&channel, message).await.ok();
}

/// Build HTML for the sessions list, personalized for the client's token_hash.
///
/// Pure (no DB, no state): exposed `pub` so the integration proptests
/// can pin its invariants (the current row never carries a revoke
/// form; every other row carries exactly one).
pub fn build_sessions_html(
    sessions: &[crate::models::AuthSession],
    client_token_hash: &str,
) -> String {
    if sessions.is_empty() {
        return r#"<li class="px-6 py-8 text-center text-gray-500 dark:text-gray-400">No active sessions</li>"#.to_string();
    }

    let mut html = String::new();
    for s in sessions {
        let device_info = s.device_info.clone();
        let is_current = !client_token_hash.is_empty() && client_token_hash == s.token_hash;
        let ip = s.ip_address.ip().to_string();
        let uuid = s.uuid;

        let icon_class = if is_current {
            "bg-green-100 dark:bg-green-900"
        } else {
            "bg-gray-100 dark:bg-gray-700"
        };
        let icon_color = if is_current {
            "text-green-600 dark:text-green-400"
        } else {
            "text-gray-600 dark:text-gray-400"
        };

        let current_badge = if is_current {
            r#"<span class="ml-2 inline-flex items-center px-2 py-0.5 rounded text-xs font-medium bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200">Current session</span>"#
        } else {
            ""
        };

        let action_html = if is_current {
            r#"<span class="text-xs text-gray-400 dark:text-gray-500">This device</span>"#
                .to_string()
        } else {
            format!(
                r#"<form hx-post="/accounts/login-sessions/{}/revoke" hx-confirm="Are you sure you want to revoke this session?" hx-target="closest li" hx-swap="outerHTML">
                    <button type="submit" class="inline-flex items-center px-3 py-1.5 border border-transparent text-xs font-medium rounded text-red-700 bg-red-100 hover:bg-red-200 dark:text-red-200 dark:bg-red-900 dark:hover:bg-red-800 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-red-500">Revoke</button>
                </form>"#,
                uuid
            )
        };

        html.push_str(&format!(
            r#"<li id="session-row-{}" class="px-6 py-4">
                <div class="flex items-center justify-between">
                    <div class="flex items-center min-w-0 gap-x-4">
                        <div class="flex-shrink-0">
                            <span class="inline-flex items-center justify-center h-10 w-10 rounded-full {}">
                                <svg class="h-5 w-5 {}" fill="currentColor" viewBox="0 0 20 20">
                                    <path fill-rule="evenodd" d="M3 5a2 2 0 012-2h10a2 2 0 012 2v8a2 2 0 01-2 2h-2.22l.123.489.804.804A1 1 0 0113 18H7a1 1 0 01-.707-1.707l.804-.804L7.22 15H5a2 2 0 01-2-2V5zm5.771 7H5V5h10v7H8.771z" clip-rule="evenodd" />
                                </svg>
                            </span>
                        </div>
                        <div class="min-w-0 flex-1">
                            <p class="text-sm font-medium text-gray-900 dark:text-white truncate">{}{}</p>
                            <p class="text-sm text-gray-500 dark:text-gray-400">IP: {}</p>
                        </div>
                    </div>
                    <div class="flex-shrink-0">{}</div>
                </div>
            </li>"#,
            uuid, icon_class, icon_color, device_info, current_badge, ip, action_html
        ));
    }

    html
}

/// Revoke an API key.
// allow-ungated: self-service; ownership of the API key is checked in the body
pub async fn revoke_api_key(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    jar: CookieJar,
    axum::extract::Path(key_uuid_str): axum::extract::Path<String>,
    Form(form): Form<CsrfOnlyForm>,
) -> AppResult<Response> {
    use crate::services::broadcast::WsChannel;

    let secret = state.config.secret_key.expose_secret().as_bytes();
    let csrf_cookie = jar.get(crate::middleware::csrf::CSRF_COOKIE_NAME);
    if !crate::middleware::csrf::validate_double_submit(
        secret,
        csrf_cookie.map(|c| c.value()),
        &form.csrf_token,
    ) {
        return Ok((axum::http::StatusCode::BAD_REQUEST, "Invalid CSRF token").into_response());
    }

    // Parse UUID manually for graceful error handling
    let key_uuid = match uuid::Uuid::parse_str(&key_uuid_str) {
        Ok(uuid) => uuid,
        Err(_) => {
            return Ok(Redirect::to("/accounts/apikeys").into_response());
        }
    };

    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {}", e)))?;

    // Get user ID
    let parsed_uuid = auth_user.uuid.parse::<uuid::Uuid>().ok();
    let user_id: i32 = if let Some(uuid_val) = parsed_uuid {
        use crate::schema::users;
        users::table
            .filter(users::uuid.eq(uuid_val))
            .select(users::id)
            .first::<i32>(&mut conn)
            .await
            .unwrap_or(0)
    } else {
        0
    };

    // The audit takes its time: no connection waits for it.
    drop(conn);
    let announced = Announced::one(
        &state,
        AuditEventType::ApiKeyRevoked,
        serde_json::json!({"api_key_id": key_uuid, "owner_user_id": user_id, "action": "revoked"}),
        &auth_user.uuid,
    )
    .await
    .map_err(crate::services::announced::unavailable)?;
    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {}", e)))?;
    // Mark the key as inactive (soft delete)
    let updated = diesel::update(
        api_keys::table
            .filter(api_keys::uuid.eq(key_uuid))
            .filter(api_keys::user_id.eq(user_id))
            .filter(api_keys::is_active.eq(true)),
    )
    .set(crate::services::api_key_lifecycle::revoked_now())
    .execute(&mut conn)
    .await;
    // Ending the key's visits takes connections of its own.
    drop(conn);
    let updated = match updated {
        Ok(0) => {
            announced.not_done();
            0
        }
        Ok(updated) => {
            announced.done();
            updated
        }
        Err(e) => {
            let actor = &auth_user.uuid;
            let key = (key_uuid, user_id);
            let read =
                crate::services::api_key_lifecycle::revocation_failed(&state, key, actor, e).await;
            match &read {
                // In doubt, it has written so already.
                Ok(_) | Err(AppError::Unavailable { .. }) => announced.done(),
                Err(_) => announced.not_done(),
            }
            read?
        }
    };

    // Out-of-band on both paths: the WebSocket copy may replace the row
    // before this response lands, so the form swaps nothing itself.
    let revoked_html = format!(
        r#"<tr id="api-key-{}" hx-swap-oob="outerHTML" class="opacity-50"><td colspan="6" class="px-6 py-4 text-center text-sm text-gray-500 dark:text-gray-400">{}</td></tr>"#,
        key_uuid,
        if updated > 0 {
            "API key revoked"
        } else {
            "No key was revoked: it does not exist, or it was revoked already"
        }
    );

    if updated > 0 {
        let channel = WsChannel::UserApiKeys(auth_user.uuid.clone());
        state
            .broadcast
            .send_raw(&channel.as_str(), revoked_html.clone())
            .await
            .ok();
        crate::services::api_key_lifecycle::after_api_key_invalidated(
            &state,
            key_uuid,
            user_id,
            Some(&auth_user.uuid),
            crate::services::api_key_lifecycle::ApiKeyLifecycleAction::Revoked,
        )
        .await;
    }

    Ok(Html(revoked_html).into_response())
}

/// Create API key form (returns modal HTML).
// allow-ungated: self-service; creates an API key for the caller only
pub async fn create_api_key_form(
    State(_state): State<AppState>,
    _auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
) -> Result<impl IntoResponse, AppError> {
    api_key_form(&perms, None)
}

/// Why what names a person is refused, as it is stored.
fn person_too_long(email: &str, first: Option<&str>, last: Option<&str>) -> Option<String> {
    too_long("Email", email, LONG_NAME_MAX)
        .or_else(|| too_long("First name", first.unwrap_or_default(), PERSON_MAX))
        .or_else(|| too_long("Last name", last.unwrap_or_default(), PERSON_MAX))
}

/// The creation form, with the scopes the caller may issue and, after a
/// refusal, why the last one was not accepted. A refusal the user can
/// correct comes back as the form itself: HTMX swaps nothing on a 4xx,
/// and the dialog would seem to do nothing.
fn api_key_form(
    perms: &crate::auth::PermissionContext,
    error: Option<String>,
) -> Result<Html<String>, AppError> {
    use crate::templates::accounts::ApikeyCreateFormTemplate;

    let template = ApikeyCreateFormTemplate {
        can_issue_admin: perms.api_keys_issue_admin,
        can_issue_provision: perms.api_keys_issue_provision,
        error,
    };
    let html = template
        .render()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Template render error: {}", e)))?;
    Ok(Html(html))
}

/// Create a new API key.
///
/// The form body is parsed manually (same pattern as
/// `AddAssetToGroupForm`): `axum::extract::Form` relies on
/// `serde_urlencoded`, which rejects repeated keys
/// (`scopes=read&scopes=secrets`) and the
/// `expires_in_days=never` sent by the "Never" option with a 422
/// before the handler even runs.
// allow-ungated: self-service; creates an API key for the caller only
pub async fn create_api_key(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    jar: CookieJar,
    body: axum::body::Bytes,
) -> Result<impl IntoResponse, AppError> {
    let form = CreateApiKeyForm::from_bytes(&body);
    use crate::models::{ApiKey, NewApiKey};
    use crate::templates::accounts::ApikeyCreatedTemplate;

    let secret = state.config.secret_key.expose_secret().as_bytes();
    let csrf_cookie = jar.get(crate::middleware::csrf::CSRF_COOKIE_NAME);
    if !crate::middleware::csrf::validate_double_submit(
        secret,
        csrf_cookie.map(|c| c.value()),
        &form.csrf_token,
    ) {
        return Err(AppError::Validation("Invalid CSRF token".to_string()));
    }

    // What the key may do is decided before it exists. Scopes go through
    // `ApiKeyScope::parse`, so no other text lands in the JSONB column,
    // and `admin` and `provision` need the permission the form is drawn
    // from.
    use crate::services::api_key_lifecycle::{
        IssueRefusal, expiry_to_issue, issued_details, scopes_to_issue,
    };
    let scopes = match scopes_to_issue(form.scopes.as_deref(), &perms) {
        Ok(scopes) => scopes,
        Err(IssueRefusal::MissingPermission(permission)) => {
            tracing::warn!(user = %auth_user.uuid, permission, "API key not issued: missing permission");
            return Err(AppError::forbidden(permission));
        }
        Err(refusal) => return api_key_form(&perms, Some(refusal.to_string())),
    };

    let expires_at = match expiry_to_issue(form.expires_in_days, form.never, chrono::Utc::now()) {
        Ok(expires_at) => expires_at,
        Err(refusal) => return api_key_form(&perms, Some(refusal.to_string())),
    };
    let key_name = form.name.trim();
    let refused = if key_name.is_empty() {
        Some("Key name is required".to_string())
    } else {
        too_long("Key name", key_name, NAME_MAX)
    };
    if refused.is_some() {
        return api_key_form(&perms, refused);
    }

    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {}", e)))?;

    // Get user ID
    let parsed_uuid = auth_user
        .uuid
        .parse::<uuid::Uuid>()
        .ok()
        .ok_or_else(|| AppError::Internal(anyhow::anyhow!("Invalid user UUID")))?;
    use crate::schema::users;
    let user_id: i32 = users::table
        .filter(users::uuid.eq(parsed_uuid))
        .select(users::id)
        .first::<i32>(&mut conn)
        .await
        .map_err(|_| AppError::Internal(anyhow::anyhow!("User not found")))?;

    // Generate the API key
    let (_prefix, full_key, hash) = ApiKey::generate_key();

    let scopes_json = serde_json::to_value(&scopes)
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Failed to serialize scopes: {}", e)))?;

    // Get prefix from full key
    let key_prefix = full_key.chars().take(8).collect::<String>();

    // Insert the key
    let new_key = NewApiKey {
        uuid: uuid::Uuid::new_v4(),
        user_id,
        name: key_name.to_string(),
        key_prefix,
        key_hash: hash,
        scopes: scopes_json,
        expires_at,
    };

    // The audit takes its time: no connection waits for it.
    drop(conn);
    let details = issued_details(new_key.uuid, &scopes, expires_at);
    let kind = AuditEventType::ApiKeyIssued;
    let announced = match Announced::one(&state, kind, details, &auth_user.uuid).await {
        Ok(said) => said,
        Err(said) => return api_key_form(&perms, Some(said.to_string())),
    };
    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {}", e)))?;
    let made = diesel::insert_into(api_keys::table)
        .values(&new_key)
        .execute(&mut conn)
        .await;
    announced.settle_rows(&made);
    made.map_err(|e| AppError::Internal(anyhow::anyhow!("Failed to create API key: {}", e)))?;

    // Return success message with the key (only shown once)
    let template = ApikeyCreatedTemplate {
        name: key_name.to_string(),
        key: full_key,
    };
    let html = template
        .render()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Template render error: {}", e)))?;

    Ok(Html(html))
}

/// Admin: list all users' auth sessions.
pub async fn admin_user_sessions(
    State(state): State<AppState>,
    incoming_flash: IncomingFlash,
    auth_user: WebAuthUser,
    session_id: crate::middleware::auth::AuthSessionId,
    perms: crate::auth::PermissionContext,
    browser_tz: BrowserTz,
) -> Result<impl IntoResponse, AppError> {
    if !perms.auth_sessions_read {
        return Err(AppError::Authorization(
            "Only administrators can view user sessions".to_string(),
        ));
    }

    use crate::models::AuthSession;
    use crate::templates::accounts::session_list::AdminAuthSessionItem;

    let user = Some(user_context_from_auth(&auth_user));
    let base = BaseTemplate::new("All Login Sessions".to_string(), user.clone(), browser_tz.0)
        .with_current_path("/accounts/all-login-sessions")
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

    use crate::schema::users;

    let db_sessions: Vec<(AuthSession, String, uuid::Uuid)> = auth_sessions::table
        .inner_join(users::table.on(users::id.eq(auth_sessions::user_id)))
        .filter(auth_sessions::expires_at.gt(chrono::Utc::now()))
        .order(auth_sessions::created_at.desc())
        .select((AuthSession::as_select(), users::username, users::uuid))
        .load(&mut conn)
        .await
        .unwrap_or_default();

    let sessions: Vec<AdminAuthSessionItem> = db_sessions
        .into_iter()
        .map(|(s, username, user_uuid)| {
            let device_info = s.device_info.clone();
            let is_current =
                crate::services::login_sessions::is_current_session(s.uuid, session_id.0);
            AdminAuthSessionItem {
                uuid: s.uuid,
                username,
                user_uuid: user_uuid.to_string(),
                ip_address: s.ip_address.ip().to_string(),
                device_info,
                last_activity: s.last_activity,
                created_at: s.created_at,
                is_expired: s.is_expired(),
                is_current,
            }
        })
        .collect();

    use crate::templates::accounts::AdminSessionListTemplate;

    let template = AdminSessionListTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        sessions,
    };

    let html = template
        .render()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Template render error: {}", e)))?;
    Ok(Html(html))
}

/// What the administrator reads of a change that is made: `said`, and what
/// it still owes when it is not `finished`.
fn done_or_still(
    flash: crate::middleware::flash::Flash,
    said: &str,
    finished: bool,
) -> crate::middleware::flash::Flash {
    if finished {
        flash.success(said)
    } else {
        flash.warning(format!(
            "{said}. {}",
            crate::services::session_revocation::STILL_REVOKING
        ))
    }
}

/// Deactivate a user account (SEC-07).
///
/// Revokes all auth sessions, terminates active proxy sessions (SSH/RDP),
/// revokes API keys, force-logs out all browser sessions via WebSocket,
/// and broadcasts updates to session pages.
///
/// Returns whether all of it is done: `false` while the database refuses a
/// step, which then goes on in the background. The account itself is closed.
// allow-ungated: not a routed handler; internal helper invoked after the users:write gate of update_user_web
/// `decided_by` is the administrator who deactivated or deleted the
/// account, `None` when no human did (automatic sanction).
pub async fn deactivate_user(
    state: &AppState,
    user_id: i32,
    user_uuid: &str,
    reason: &'static str,
    decided_by: Option<i32>,
) -> bool {
    use crate::services::mcp_persist::done_or_carried_on;

    // Again after the account is closed: a visit opened meanwhile, or one
    // the periodic check has just ended.
    crate::services::access_decision::stamp_account_closer(state, user_id, decided_by).await;
    // The MCP visits first, database or not: those it does not end now are
    // asked for again until it does, as this administrator's decision.
    let mcp_ended = crate::services::rule_revoke::end_visits_of_closed_account(
        state, user_id, reason, decided_by,
    )
    .await;
    // No connection is held across a step below: each takes its own, so two
    // accounts closed at once never wait for each other's. A step the
    // database refuses is tried again, then carried on in the background,
    // and the steps after it are made all the same.

    // 1. Delete all auth sessions + force-logout all browser tabs via
    //    WebSocket (shared revocation seam, also used on role change and
    //    password rotation).
    let logged_out = crate::services::session_revocation::revoke_auth_sessions(
        state, user_id, user_uuid, None, reason,
    )
    .await;

    // 2. Terminate all open proxy sessions (SSH/RDP/IACS, suspended
    //    included, and an MCP visit opened since) via the shared terminate
    //    core (same seam as the API terminate endpoint and the JIT grant
    //    revocation cascade): DB update + recording fields, hydration
    //    enqueue and proxy-side force-close -- including the IACS terminate
    //    IPC that this sweep previously lacked.
    let owned = state.clone();
    let cut = done_or_carried_on("end of the sessions of a closed account", move || {
        let state = owned.clone();
        async move { end_open_sessions(&state, user_id, reason, decided_by).await }
    })
    .await;

    // 3. Revoke the API keys, for good: an account opened again gets new
    //    ones.
    let owned = state.clone();
    let keys = done_or_carried_on("revocation of the keys of a closed account", move || {
        let state = owned.clone();
        async move {
            let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
            diesel::update(
                api_keys::table
                    .filter(api_keys::user_id.eq(user_id))
                    .filter(api_keys::is_active.eq(true)),
            )
            .set(crate::services::api_key_lifecycle::revoked_now())
            .execute(&mut conn)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
        }
    })
    .await;

    // 4. Broadcast session updates (once for the whole batch)
    crate::services::session_termination::broadcast_session_list_updates(state).await;
    broadcast_sessions_update(state, user_uuid, user_id).await;
    broadcast_admin_sessions_update(state).await;

    tracing::info!(
        user_id = user_id,
        user_uuid = user_uuid,
        reason,
        mcp_ended,
        logged_out,
        cut,
        keys,
        "User account deactivated: revoked all sessions and API keys"
    );
    logged_out && cut && keys
}

/// End every session of the account still open. An error when one is left:
/// asked again, it ends those only.
async fn end_open_sessions(
    state: &AppState,
    user_id: i32,
    reason: &'static str,
    decided_by: Option<i32>,
) -> Result<(), String> {
    use crate::models::session::{ProxySession, SessionStatus};
    let open: Vec<ProxySession> = {
        let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
        proxy_sessions::table
            .filter(proxy_sessions::user_id.eq(user_id))
            .filter(proxy_sessions::status.eq_any(SessionStatus::OPEN_AS_STR))
            .load(&mut conn)
            .await
            .map_err(|e| e.to_string())?
    };
    let mut left = 0;
    crate::services::mcp_recheck::cut_then_decide(state, async {
        for session in &open {
            if let Err(e) = crate::services::session_termination::terminate_live_session(
                state, session, reason, decided_by,
            )
            .await
            {
                left += 1;
                tracing::warn!(
                    session_uuid = %session.uuid,
                    user_id = user_id,
                    error = %e,
                    "deactivate_user: failed to terminate live proxy session"
                );
            }
        }
    })
    .await;
    match left {
        0 => Ok(()),
        left => Err(format!("{left} sessions not ended")),
    }
}

/// Admin: revoke any user's auth session and force-logout their browser.
pub async fn admin_revoke_session(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    session_id: crate::middleware::auth::AuthSessionId,
    perms: crate::auth::PermissionContext,
    jar: CookieJar,
    axum::extract::Path(session_uuid_str): axum::extract::Path<String>,
    Form(form): Form<CsrfOnlyForm>,
) -> AppResult<Response> {
    use crate::services::login_sessions::{SelfRevocation, self_revocation_guard};

    if !perms.auth_sessions_write {
        return Err(AppError::Authorization(
            "Only administrators can revoke user sessions".to_string(),
        ));
    }

    let secret = state.config.secret_key.expose_secret().as_bytes();
    let csrf_cookie = jar.get(crate::middleware::csrf::CSRF_COOKIE_NAME);
    if !crate::middleware::csrf::validate_double_submit(
        secret,
        csrf_cookie.map(|c| c.value()),
        &form.csrf_token,
    ) {
        return Ok((axum::http::StatusCode::BAD_REQUEST, "Invalid CSRF token").into_response());
    }

    let session_uuid = match uuid::Uuid::parse_str(&session_uuid_str) {
        Ok(uuid) => uuid,
        Err(_) => {
            return Ok(Redirect::to("/accounts/all-login-sessions").into_response());
        }
    };

    // Fail-closed self-revocation guard (defence in depth with the
    // template's is_current gating): an admin ending their own current
    // session must go through logout, and the WS force-logout below
    // must never target the caller.
    if self_revocation_guard(session_uuid, session_id.0) == SelfRevocation::RefusedCurrentSession {
        return Ok((
            axum::http::StatusCode::FORBIDDEN,
            "Cannot revoke the current session (use logout instead)",
        )
            .into_response());
    }

    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {}", e)))?;

    // Fetch the session BEFORE deleting to get user_id, user_uuid, and token_hash
    use crate::models::AuthSession;
    use crate::schema::users;

    let session_info: Option<(AuthSession, uuid::Uuid)> = auth_sessions::table
        .inner_join(users::table.on(users::id.eq(auth_sessions::user_id)))
        .filter(auth_sessions::uuid.eq(session_uuid))
        .select((AuthSession::as_select(), users::uuid))
        .first(&mut conn)
        .await
        .ok();

    let Some((target_session, target_user_uuid)) = session_info else {
        return Ok((axum::http::StatusCode::NOT_FOUND, "Session not found").into_response());
    };

    let target_user_id = target_session.user_id;
    let target_token_hash = target_session.token_hash.clone();

    // Delete the session
    diesel::delete(auth_sessions::table.filter(auth_sessions::uuid.eq(session_uuid)))
        .execute(&mut conn)
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Failed to revoke session: {}", e)))?;

    // A right taken away at once, whatever the audit says: its line is
    // sent again until it is written.
    crate::services::audit::correct_apart(
        &state,
        crate::ipc::AuditEvent::new(
            AuditEventType::AuthSessionRevoked,
            serde_json::json!({
                "target": target_user_uuid, "auth_session": session_uuid, "sessions": 1, "reason": "revoked",
            })
            .to_string(),
        )
        .user(auth_user.uuid.clone()),
    );

    // Live views opened from that login session are cut now.
    state.live_observation.end_auth_session(
        session_uuid,
        crate::services::live_observation::EndCause::AuthExpired,
    );

    let target_user_uuid_str = target_user_uuid.to_string();

    // Update the target user's "My sessions" page
    broadcast_sessions_update(&state, &target_user_uuid_str, target_user_id).await;

    // Update all admins' "Users sessions" page
    broadcast_admin_sessions_update(&state).await;

    // Force-logout the target browser via WebSocket (OOB swap into
    // #force-logout -> Alpine x-init window.location.replace).
    let force_logout_html = crate::services::session_activity::force_logout_oob("session_revoked");
    state
        .user_connections
        .send_to_matching(
            &target_user_uuid_str,
            &target_token_hash,
            &force_logout_html,
        )
        .await;

    Ok(Html("").into_response())
}

/// Broadcast updated admin sessions list to all admin WebSocket clients.
///
/// Uses `send_personalized` (same pattern as My Sessions) so each admin sees
/// their own session marked as "Current session".
pub(crate) async fn broadcast_admin_sessions_update(state: &AppState) {
    use crate::models::AuthSession;

    let (db_sessions, admin_uuids) = match state.db_pool.get().await {
        Ok(mut conn) => {
            use crate::schema::users;

            let db_sessions: Vec<(AuthSession, String, uuid::Uuid)> = auth_sessions::table
                .inner_join(users::table.on(users::id.eq(auth_sessions::user_id)))
                .filter(auth_sessions::expires_at.gt(chrono::Utc::now()))
                .order(auth_sessions::created_at.desc())
                .select((AuthSession::as_select(), users::username, users::uuid))
                .load(&mut conn)
                .await
                .unwrap_or_default();

            let admin_uuids: Vec<String> = users::table
                .filter(users::is_staff.eq(true).or(users::is_superuser.eq(true)))
                .filter(users::is_active.eq(true))
                .filter(users::is_deleted.eq(false))
                .select(users::uuid)
                .load::<uuid::Uuid>(&mut conn)
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|u| u.to_string())
                .collect();

            (db_sessions, admin_uuids)
        }
        Err(_) => return,
    };

    for admin_uuid in &admin_uuids {
        state
            .user_connections
            .send_personalized(admin_uuid, |viewer_token_hash| {
                let sessions_html =
                    build_admin_sessions_html(&db_sessions, viewer_token_hash);
                format!(
                    r#"<ul id="admin-sessions-list" hx-swap-oob="innerHTML" role="list" class="divide-y divide-gray-200 dark:divide-gray-700">{}</ul>"#,
                    sessions_html
                )
            })
            .await;
    }
}

/// Build HTML for the admin sessions list, personalized for the viewer.
///
/// When `viewer_token_hash` matches a session's token_hash, that session is
/// marked as "Current session" with a green badge (same UX as My Sessions).
fn build_admin_sessions_html(
    sessions: &[(crate::models::AuthSession, String, uuid::Uuid)],
    viewer_token_hash: &str,
) -> String {
    if sessions.is_empty() {
        return r#"<li class="px-6 py-8 text-center text-gray-500 dark:text-gray-400">No active sessions</li>"#.to_string();
    }

    let mut html = String::new();
    for (s, username, _user_uuid) in sessions {
        let is_current = !viewer_token_hash.is_empty() && s.token_hash == viewer_token_hash;
        let device_info = s.device_info.clone();
        let ip = s.ip_address.ip().to_string();
        let uuid = s.uuid;

        let age = {
            let duration = chrono::Utc::now().signed_duration_since(s.created_at);
            if duration.num_days() > 0 {
                format!("{} days ago", duration.num_days())
            } else if duration.num_hours() > 0 {
                format!("{} hours ago", duration.num_hours())
            } else if duration.num_minutes() > 0 {
                format!("{} minutes ago", duration.num_minutes())
            } else {
                "Just now".to_string()
            }
        };

        let last_active = {
            let duration = chrono::Utc::now().signed_duration_since(s.last_activity);
            if duration.num_days() > 0 {
                format!("{} days ago", duration.num_days())
            } else if duration.num_hours() > 0 {
                format!("{} hours ago", duration.num_hours())
            } else if duration.num_minutes() > 0 {
                format!("{} minutes ago", duration.num_minutes())
            } else {
                "Just now".to_string()
            }
        };

        let (icon_bg, icon_color) = if is_current {
            (
                "bg-green-100 dark:bg-green-900",
                "text-green-600 dark:text-green-400",
            )
        } else {
            (
                "bg-gray-100 dark:bg-gray-700",
                "text-gray-600 dark:text-gray-400",
            )
        };

        let current_badge = if is_current {
            r#"<span class="ml-2 inline-flex items-center px-2 py-0.5 rounded text-xs font-medium bg-green-100 text-green-800 dark:bg-green-900 dark:text-green-200">Current session</span>"#
        } else {
            ""
        };

        let action_html = if is_current {
            r#"<span class="text-xs text-gray-400 dark:text-gray-500">This session</span>"#
                .to_string()
        } else {
            format!(
                r#"<form hx-post="/accounts/all-login-sessions/{uuid}/revoke" hx-confirm="Are you sure you want to revoke this session for {username}? They will be logged out immediately." hx-target="closest li" hx-swap="outerHTML" x-data="csrf">
                            <input type="hidden" name="csrf_token" x-model="token" />
                            <button type="submit" class="inline-flex items-center px-3 py-1.5 border border-transparent text-xs font-medium rounded text-red-700 bg-red-100 hover:bg-red-200 dark:text-red-200 dark:bg-red-900 dark:hover:bg-red-800 focus:outline-none focus:ring-2 focus:ring-offset-2 focus:ring-red-500">Revoke</button>
                        </form>"#,
                uuid = uuid,
                username = username,
            )
        };

        html.push_str(&format!(
            r#"<li id="admin-session-row-{uuid}" class="px-6 py-4">
                <div class="flex items-center justify-between">
                    <div class="flex items-center min-w-0 gap-x-4">
                        <div class="flex-shrink-0">
                            <span class="inline-flex items-center justify-center h-10 w-10 rounded-full {icon_bg}">
                                <svg class="h-5 w-5 {icon_color}" fill="currentColor" viewBox="0 0 20 20">
                                    <path fill-rule="evenodd" d="M18 10a8 8 0 11-16 0 8 8 0 0116 0zm-6-3a2 2 0 11-4 0 2 2 0 014 0zm-2 4a5 5 0 00-4.546 2.916A5.986 5.986 0 0010 16a5.986 5.986 0 004.546-2.084A5 5 0 0010 11z" clip-rule="evenodd" />
                                </svg>
                            </span>
                        </div>
                        <div class="min-w-0 flex-1">
                            <p class="text-sm font-medium text-gray-900 dark:text-white truncate">
                                {username}{current_badge}
                                <span class="ml-2 text-xs text-gray-500 dark:text-gray-400 font-normal">{device_info}</span>
                            </p>
                            <p class="text-sm text-gray-500 dark:text-gray-400">IP: {ip}</p>
                            <p class="text-xs text-gray-400 dark:text-gray-500">Started {age} &middot; Last active {last_active}</p>
                        </div>
                    </div>
                    <div class="flex-shrink-0">
                        {action_html}
                    </div>
                </div>
            </li>"#,
            uuid = uuid,
            username = username,
            device_info = device_info,
            ip = ip,
            age = age,
            last_active = last_active,
            icon_bg = icon_bg,
            icon_color = icon_color,
            current_badge = current_badge,
            action_html = action_html,
        ));
    }

    html
}

/// Form data for creating an API key.
///
/// Populated by manual parsing (`from_bytes`) rather than
/// `axum::extract::Form`: the scopes checkboxes post repeated keys
/// (`scopes=read&scopes=secrets`) which `serde_urlencoded` cannot
/// collect into a `Vec`, and the "Never" expiry option posts `never`,
/// which fails integer parsing. Both would make the extractor reject the
/// request with a 422 before the handler ran.
#[derive(Debug, serde::Deserialize)]
pub struct CreateApiKeyForm {
    pub name: String,
    pub scopes: Option<Vec<String>>,
    pub expires_in_days: Option<i64>,
    /// "Never" was chosen: an absent or unreadable choice is not that.
    #[serde(default)]
    pub never: bool,
    pub csrf_token: String,
}

impl CreateApiKeyForm {
    /// Parse raw `application/x-www-form-urlencoded` bytes, supporting
    /// repeated `scopes` keys and an empty `expires_in_days`.
    pub(crate) fn from_bytes(bytes: &[u8]) -> Self {
        let mut name = String::new();
        let mut scopes: Vec<String> = Vec::new();
        let mut expires_in_days: Option<i64> = None;
        let mut never = false;
        let mut csrf_token = String::new();

        for (key, value) in url::form_urlencoded::parse(bytes) {
            match key.as_ref() {
                "name" => name = value.to_string(),
                "scopes" => scopes.push(value.to_string()),
                "expires_in_days" => {
                    never = value == "never";
                    expires_in_days = value.parse::<i64>().ok();
                }
                "csrf_token" => csrf_token = value.to_string(),
                _ => {}
            }
        }

        Self {
            name,
            scopes: if scopes.is_empty() {
                None
            } else {
                Some(scopes)
            },
            expires_in_days,
            never,
            csrf_token,
        }
    }
}
