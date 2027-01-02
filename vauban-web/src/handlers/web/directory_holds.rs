//! What administrators took from directory users, and the way to let the
//! directory give it again (`/accounts/users/directory`).

use super::*;
use crate::services::announced::Announced;
use crate::services::directory_holds;
use crate::templates::accounts::directory_holds::{DirectoryHoldsTemplate, HeldRow};
use shared::messages::AuditEventType;

const PAGE: &str = "/accounts/users/directory";

/// The accounts and the groups the directory does not give back.
pub async fn directory_holds_page(
    State(state): State<AppState>,
    incoming_flash: IncomingFlash,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    browser_tz: BrowserTz,
) -> Result<Html<String>, AppError> {
    if !perms.users_read {
        return Err(AppError::forbidden("users:read"));
    }
    let user = Some(user_context_from_auth(&auth_user));
    let base = BaseTemplate::new(
        "Withheld from the directory".to_string(),
        user,
        browser_tz.0,
    )
    .with_current_path("/accounts/users")
    .with_messages(flash_messages_for_template(&incoming_flash));
    let (title, user, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();

    let (accounts, groups) = {
        let mut conn = crate::db::get_connection(&state.db_pool).await?;
        directory_holds::held(&mut conn).await?
    };
    let when = |at| crate::utils::format_local(at, browser_tz.0);
    let accounts = accounts
        .into_iter()
        .map(|held| HeldRow {
            action: format!("{PAGE}/accounts/{}/allow", held.uuid),
            detail: (held.login_name != held.username).then_some(held.login_name),
            name: held.username,
            held_by: held.held_by,
            held_at: when(held.held_at),
        })
        .collect();
    let groups = groups
        .into_iter()
        .map(|held| HeldRow {
            action: format!("{PAGE}/groups/{}/{}/allow", held.user_uuid, held.group_uuid),
            name: held.username,
            detail: Some(held.group_name),
            held_by: held.held_by,
            held_at: when(held.held_at),
        })
        .collect();

    DirectoryHoldsTemplate {
        title,
        user,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        accounts,
        groups,
        can_allow_accounts: perms.users_write,
        can_allow_groups: perms.groups_manage_members,
    }
    .render()
    .map(Html)
    .map_err(|e| AppError::Internal(anyhow::anyhow!("Template render error: {e}")))
}

fn csrf_is_valid(state: &AppState, jar: &CookieJar, form: &CsrfOnlyForm) -> bool {
    crate::middleware::csrf::validate_double_submit(
        state.config.secret_key.expose_secret().as_bytes(),
        jar.get(crate::middleware::csrf::CSRF_COOKIE_NAME)
            .map(|c| c.value()),
        &form.csrf_token,
    )
}

const INVALID_CSRF: &str = "Invalid CSRF token. Please refresh the page and try again.";
const GONE: &str = "This was allowed again meanwhile: nothing was done";

/// Let the directory create a deleted account again
/// (POST /accounts/users/directory/accounts/{hold}/allow).
pub async fn allow_directory_account(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    axum::extract::Path(hold): axum::extract::Path<String>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let flash = incoming_flash.flash();
    if !perms.users_write {
        return AppError::forbidden("users:write").into_response();
    }
    if !csrf_is_valid(&state, &jar, &form) {
        return flash_redirect(flash.error(INVALID_CSRF), PAGE);
    }
    let Ok(hold) = uuid::Uuid::parse_str(&hold) else {
        return flash_redirect(flash.error("Invalid identifier"), PAGE);
    };
    let what = serde_json::json!({"held_account": hold});
    let said = allow(&state, &auth_user, what, async |conn| {
        directory_holds::release_account(conn, hold).await
    });
    match said.await {
        Ok(1..) => flash_redirect(
            flash.success("The account is created again at the next login of this user"),
            PAGE,
        ),
        Ok(0) => flash_redirect(flash.error(GONE), PAGE),
        Err(said) => flash_redirect(flash.error(said), PAGE),
    }
}

/// Let the directory give a group to a user again
/// (POST /accounts/users/directory/groups/{user}/{group}/allow).
pub async fn allow_directory_group(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    axum::extract::Path((user, group)): axum::extract::Path<(String, String)>,
    Form(form): Form<CsrfOnlyForm>,
) -> Response {
    let flash = incoming_flash.flash();
    if !perms.groups_manage_members {
        return AppError::forbidden("groups:manage_members").into_response();
    }
    if !csrf_is_valid(&state, &jar, &form) {
        return flash_redirect(flash.error(INVALID_CSRF), PAGE);
    }
    let (Ok(user), Ok(group)) = (uuid::Uuid::parse_str(&user), uuid::Uuid::parse_str(&group))
    else {
        return flash_redirect(flash.error("Invalid identifier"), PAGE);
    };
    let what = serde_json::json!({"target": user, "group": group});
    let said = allow(&state, &auth_user, what, async |conn| {
        directory_holds::release_named_group(conn, user, group).await
    });
    match said.await {
        Ok(1..) => flash_redirect(
            flash.success("The directory gives this group again at the next login of this user"),
            PAGE,
        ),
        Ok(0) => flash_redirect(flash.error(GONE), PAGE),
        Err(said) => flash_redirect(flash.error(said), PAGE),
    }
}

/// Announce that the directory may give `what` again, then let it: how many
/// were withheld, or what the administrator reads of a refusal.
async fn allow(
    state: &AppState,
    auth_user: &WebAuthUser,
    what: serde_json::Value,
    release: impl AsyncFnOnce(&mut diesel_async::AsyncPgConnection) -> QueryResult<usize>,
) -> Result<usize, &'static str> {
    const FAILED: &str = "Database error: nothing was changed. Please try again.";
    let kind = AuditEventType::DirectoryHoldReleased;
    let announced = Announced::one(state, kind, what, &auth_user.uuid).await?;
    let Ok(mut conn) = state.db_pool.get().await else {
        announced.not_done();
        return Err(FAILED);
    };
    let released = release(&mut conn).await;
    drop(conn);
    announced.settle_rows(&released);
    released.map_err(|_| FAILED)
}
