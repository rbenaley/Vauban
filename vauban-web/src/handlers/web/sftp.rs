//! SFTP access: issuing mandates, listing them, revoking them.
//!
//! A mandate is the one-time secret a user gives to an SFTP client to
//! reach one SSH asset through the listener of vauban-proxy-ssh. The
//! decision belongs to vauban-access; these handlers authenticate the
//! request (CSRF, permission, fresh TOTP code) and show the result.
//!
//! Order of an issuance, the same on both routes: CSRF token,
//! `assets:connect_sftp`, session ownership (terminal route), TOTP
//! step-up, then [`crate::services::sftp_mandate::issue`].

use super::*;
use crate::services::sftp_mandate::{self, IssueError, IssueRequest, Revoker, Scope};
use crate::templates::accounts::sftp_mandates::{SftpMandateListTemplate, SftpMandateRowsTemplate};
use crate::templates::sessions::sftp_mandate::{
    SftpMandateErrorTemplate, SftpMandateResultTemplate,
};
use axum::http::StatusCode;
use shared::messages::{SftpIssuedFrom, SftpMandateDenial};

/// Form of the two issuance routes.
#[derive(Debug, serde::Deserialize)]
pub struct SftpMandateForm {
    pub csrf_token: String,
    /// Code from the authenticator app. Always required.
    #[serde(default)]
    pub totp_code: String,
}

pub(super) fn csrf_ok(state: &AppState, jar: &CookieJar, token: &str) -> bool {
    use secrecy::ExposeSecret;
    let cookie = jar.get(crate::middleware::csrf::CSRF_COOKIE_NAME);
    crate::middleware::csrf::validate_double_submit(
        state.config.secret_key.expose_secret().as_bytes(),
        cookie.map(|c| c.value()),
        token,
    )
}

/// A fragment that must never be stored by a browser or a proxy: it
/// may hold the secret.
pub(super) fn no_store(html: String) -> Response {
    (
        [
            (axum::http::header::CACHE_CONTROL, "no-store"),
            (axum::http::header::PRAGMA, "no-cache"),
        ],
        Html(html),
    )
        .into_response()
}

fn refusal(message: &'static str, request_access: bool, asset_uuid: &str) -> Response {
    let template = SftpMandateErrorTemplate {
        message,
        request_access,
        asset_uuid: asset_uuid.to_string(),
    };
    match template.render() {
        Ok(html) => no_store(html),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "Internal error").into_response(),
    }
}

/// The steps both issuance routes share, once the asset is known.
#[allow(clippy::too_many_arguments)] // one request, its extractors
async fn issue_for_asset(
    state: &AppState,
    auth_user: &AuthUser,
    headers: &axum::http::HeaderMap,
    client_addr: &crate::middleware::ClientAddr,
    tz: chrono_tz::Tz,
    asset_uuid: &str,
    totp_code: &str,
    issued_from: SftpIssuedFrom,
    parent_session_id: Option<&str>,
) -> Response {
    // A fresh proof of the second factor, consumed here: the same code
    // cannot create a second mandate.
    let mut conn = match state.db_pool.get().await {
        Ok(conn) => conn,
        Err(_) => return refusal(IssueError::Unavailable.message(), false, asset_uuid),
    };
    if let Err(e) =
        crate::auth::enforce_totp_step_up(state, &mut conn, &auth_user.uuid, totp_code).await
    {
        return refusal(e.flash_message(), false, asset_uuid);
    }
    drop(conn);

    let trusted = state.config.security.parsed_trusted_proxies();
    let client_ip =
        crate::middleware::extract_client_ip(headers, client_addr.addr(), &trusted).ip();

    match sftp_mandate::issue(
        state,
        IssueRequest {
            user_uuid: &auth_user.uuid,
            asset_uuid,
            client_ip,
            issued_from,
            parent_session_id,
        },
    )
    .await
    {
        Ok(issued) => {
            let template = SftpMandateResultTemplate {
                host: issued.host,
                port: issued.port,
                username: issued.username,
                secret: issued.secret,
                host_key_fingerprint: issued.host_key_fingerprint,
                window_ends_at: issued.window_ends_at,
                max_connections: issued.max_connections,
                tz,
            };
            match template.render() {
                Ok(html) => no_store(html),
                Err(_) => {
                    // The mandate exists and its secret was not shown:
                    // it must not stay usable.
                    sftp_mandate::revoke(
                        state,
                        &issued.mandate_uuid,
                        &auth_user.uuid,
                        Revoker::Policy,
                    )
                    .await;
                    refusal(IssueError::Unavailable.message(), false, asset_uuid)
                }
            }
        }
        Err(error) => refusal(
            error.message(),
            error == IssueError::Denied(SftpMandateDenial::ApprovalRequired),
            asset_uuid,
        ),
    }
}

/// `POST /assets/{uuid}/sftp-mandate`: SFTP access from the asset list.
#[allow(clippy::too_many_arguments)]
pub async fn issue_sftp_mandate_for_asset(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    jar: CookieJar,
    auth_user: AuthUser,
    perms: crate::auth::PermissionContext,
    client_addr: crate::middleware::ClientAddr,
    browser_tz: BrowserTz,
    axum::extract::Path(asset_uuid): axum::extract::Path<String>,
    Form(form): Form<SftpMandateForm>,
) -> Response {
    if !csrf_ok(&state, &jar, &form.csrf_token) {
        return (StatusCode::BAD_REQUEST, "Invalid CSRF token").into_response();
    }
    // Listener off, or no permission: the route does not exist.
    if !perms.assets_connect_sftp {
        return AppError::NotFound("Not found".to_string()).into_response();
    }
    if ::uuid::Uuid::parse_str(&asset_uuid).is_err() {
        return AppError::NotFound("Not found".to_string()).into_response();
    }
    issue_for_asset(
        &state,
        &auth_user,
        &headers,
        &client_addr,
        browser_tz.0,
        &asset_uuid,
        &form.totp_code,
        SftpIssuedFrom::AssetList,
        None,
    )
    .await
}

/// `POST /sessions/terminal/{session_id}/sftp-mandate`: SFTP access
/// from an open SSH terminal, for the asset of that terminal.
///
/// The session must be the caller's own. A supervisor who can watch a
/// terminal cannot draw a mandate from it: the mandate would be theirs,
/// not the session owner's, and it has its own route for that.
#[allow(clippy::too_many_arguments)]
pub async fn issue_sftp_mandate_from_terminal(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    jar: CookieJar,
    auth_user: AuthUser,
    perms: crate::auth::PermissionContext,
    client_addr: crate::middleware::ClientAddr,
    browser_tz: BrowserTz,
    axum::extract::Path(session_id): axum::extract::Path<String>,
    Form(form): Form<SftpMandateForm>,
) -> Response {
    use crate::schema::{assets, proxy_sessions, users};
    use crate::services::session_access::{self, SessionAccessOutcome};
    use shared::messages::SessionAccessIntent;

    if !csrf_ok(&state, &jar, &form.csrf_token) {
        return (StatusCode::BAD_REQUEST, "Invalid CSRF token").into_response();
    }
    if !perms.assets_connect_sftp {
        return AppError::NotFound("Not found".to_string()).into_response();
    }
    let not_found = || AppError::NotFound("Not found".to_string()).into_response();
    let Ok(session_uuid) = ::uuid::Uuid::parse_str(&session_id) else {
        return not_found();
    };

    // The single seam for session instances: status, ownership, rule.
    if !matches!(
        session_access::verify(
            &state,
            &session_id,
            &auth_user,
            &perms,
            SessionAccessIntent::OpenViewer,
        )
        .await,
        SessionAccessOutcome::Allowed
    ) {
        return not_found();
    }

    // Ownership again, without the supervision override: the terminal
    // must be the caller's, and it must be an SSH terminal.
    let Ok(caller_uuid) = ::uuid::Uuid::parse_str(&auth_user.uuid) else {
        return not_found();
    };
    let mut conn = match state.db_pool.get().await {
        Ok(conn) => conn,
        Err(_) => return refusal(IssueError::Unavailable.message(), false, ""),
    };
    let asset_uuid: Option<::uuid::Uuid> = proxy_sessions::table
        .inner_join(users::table.on(users::id.eq(proxy_sessions::user_id)))
        .inner_join(assets::table.on(assets::id.eq(proxy_sessions::asset_id)))
        .filter(proxy_sessions::uuid.eq(session_uuid))
        .filter(users::uuid.eq(caller_uuid))
        .filter(proxy_sessions::session_type.eq(crate::models::session::SessionType::Ssh))
        .filter(proxy_sessions::status.eq_any(["connecting", "active"]))
        .select(assets::uuid)
        .first::<::uuid::Uuid>(&mut conn)
        .await
        .ok();
    drop(conn);
    let Some(asset_uuid) = asset_uuid else {
        return not_found();
    };

    issue_for_asset(
        &state,
        &auth_user,
        &headers,
        &client_addr,
        browser_tz.0,
        &asset_uuid.to_string(),
        &form.totp_code,
        SftpIssuedFrom::Terminal,
        Some(&session_id),
    )
    .await
}

/// `GET /accounts/sftp-mandates`: the caller's SFTP access, and every
/// mandate for a holder of `sessions:supervise`.
pub async fn sftp_mandates_page(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    browser_tz: BrowserTz,
) -> Result<Response, AppError> {
    if !perms.assets_connect_sftp && !perms.sessions_supervise {
        return Err(AppError::NotFound("Not found".to_string()));
    }
    if !state.config.ssh.sftp.enabled {
        return Err(AppError::NotFound("Not found".to_string()));
    }
    let user = Some(user_context_from_auth(&auth_user));
    let base = BaseTemplate::new("SFTP access".to_string(), user.clone(), browser_tz.0)
        .with_current_path("/accounts/sftp-mandates");
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();
    let template = SftpMandateListTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        window_minutes: state.config.ssh.sftp.max_mandate_minutes,
        max_connections: state.config.ssh.sftp.max_connections_per_mandate,
        show_all: perms.sessions_supervise,
    };
    let html = template
        .render()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Template render error: {}", e)))?;
    Ok(Html(html).into_response())
}

/// Query of the rows route.
#[derive(Debug, serde::Deserialize)]
pub struct SftpMandateRowsQuery {
    /// `all` for the supervision table.
    #[serde(default)]
    pub scope: Option<String>,
}

/// `GET /accounts/sftp-mandates/rows`: the rows of one table.
///
/// `scope=all` is the supervision table and needs `sessions:supervise`;
/// without the permission it answers 404, not an empty table, so the
/// existence of the view is not disclosed either. Any other value is
/// the caller's own mandates.
pub async fn sftp_mandate_rows(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    browser_tz: BrowserTz,
    axum::extract::Query(query): axum::extract::Query<SftpMandateRowsQuery>,
) -> Result<Response, AppError> {
    let all = query.scope.as_deref() == Some("all");
    if all && !perms.sessions_supervise {
        return Err(AppError::NotFound("Not found".to_string()));
    }
    if !all && !perms.assets_connect_sftp && !perms.sessions_supervise {
        return Err(AppError::NotFound("Not found".to_string()));
    }
    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {}", e)))?;
    let scope = if all {
        Scope::All
    } else {
        use crate::schema::users;
        let caller = ::uuid::Uuid::parse_str(&auth_user.uuid)
            .map_err(|_| AppError::NotFound("Not found".to_string()))?;
        let user_id: i32 = users::table
            .filter(users::uuid.eq(caller))
            .select(users::id)
            .first::<i32>(&mut conn)
            .await
            .map_err(|_| AppError::NotFound("Not found".to_string()))?;
        Scope::Owner(user_id)
    };
    // Only what can still be used or revoked. History stays in the
    // database; listing it would bury the rows that matter.
    let mandates = sftp_mandate::list_usable(&mut conn, scope).await;
    let html = SftpMandateRowsTemplate {
        mandates,
        show_owner: all,
        tz: browser_tz.0,
    }
    .render()
    .map_err(|e| AppError::Internal(anyhow::anyhow!("Template render error: {}", e)))?;
    Ok(no_store(html))
}

/// Form of the revoke route.
#[derive(Debug, serde::Deserialize)]
pub struct SftpMandateRevokeForm {
    pub csrf_token: String,
}

/// `POST /accounts/sftp-mandates/{uuid}/revoke`: by the owner, or by a
/// holder of `sessions:supervise`.
///
/// A mandate of someone else, for a caller without the permission,
/// answers exactly like a mandate that does not exist.
pub async fn revoke_sftp_mandate(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    jar: CookieJar,
    axum::extract::Path(mandate_uuid): axum::extract::Path<String>,
    Form(form): Form<SftpMandateRevokeForm>,
) -> Result<Response, AppError> {
    if !csrf_ok(&state, &jar, &form.csrf_token) {
        return Ok((StatusCode::BAD_REQUEST, "Invalid CSRF token").into_response());
    }
    let not_found = || AppError::NotFound("Not found".to_string());
    let uuid = ::uuid::Uuid::parse_str(&mandate_uuid).map_err(|_| not_found())?;
    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {}", e)))?;
    let owner = sftp_mandate::owner_of(&mut conn, uuid)
        .await
        .ok_or_else(not_found)?;
    drop(conn);
    let by = if owner.to_string() == auth_user.uuid {
        Revoker::Owner
    } else if perms.sessions_supervise {
        Revoker::Supervisor
    } else {
        return Err(not_found());
    };
    // Idempotent: revoking twice changes nothing the second time. A
    // revocation vauban-access did not record is not a success: the
    // secret may still open a connection, and the user must know.
    sftp_mandate::try_revoke(&state, &uuid.to_string(), &auth_user.uuid, by)
        .await
        .map_err(|_| {
            AppError::Internal(anyhow::anyhow!("sftp mandate revocation was not recorded"))
        })?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Query of the journal page.
#[derive(Debug, Default, serde::Deserialize)]
pub struct SftpJournalQuery {
    #[serde(default)]
    pub page: Option<usize>,
}

/// Read the journal of an SFTP session through the supervisor.
///
/// Returns the bytes and whether the file was larger than the cap (the
/// bytes then stop at the cap and cannot be checked against the seal).
async fn fetch_sftp_journal(
    state: &AppState,
    session_uuid: ::uuid::Uuid,
    base_dir: &str,
) -> Result<(Vec<u8>, bool), AppError> {
    use crate::services::sftp_journal::MAX_JOURNAL_BYTES;
    use tokio::io::AsyncReadExt;

    let supervisor = state
        .supervisor
        .as_ref()
        .ok_or_else(|| AppError::Internal(anyhow::anyhow!("Requires supervisor")))?;
    let relative = format!("{}{}", base_dir, shared::sftp_mandate::JOURNAL_FILE_NAME);
    let result = supervisor
        .request_recording_file(&session_uuid.to_string(), &relative)
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Supervisor failed: {}", e)))?;
    if !result.success {
        return Err(AppError::NotFound("Not found".to_string()));
    }
    let std_file = result
        .file
        .ok_or_else(|| AppError::Internal(anyhow::anyhow!("No FD for the journal")))?;
    let file = tokio::fs::File::from_std(std_file);
    let mut bytes = Vec::new();
    // One byte past the cap tells a journal at the cap from a larger one.
    file.take(MAX_JOURNAL_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Read journal: {}", e)))?;
    let truncated = bytes.len() > MAX_JOURNAL_BYTES;
    bytes.truncate(MAX_JOURNAL_BYTES);
    Ok((bytes, truncated))
}

/// Journal of an SFTP session: every request, in order, as a table.
///
/// Reserved to `admin_view`; anything else answers 404, like the other
/// recording pages keyed by UUID. Nothing of the journal is trusted:
/// the template escapes every value.
pub async fn sftp_journal(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    browser_tz: BrowserTz,
    axum::extract::Path(session_uuid): axum::extract::Path<::uuid::Uuid>,
    axum::extract::Query(query): axum::extract::Query<SftpJournalQuery>,
) -> Result<Response, AppError> {
    use crate::models::session::SessionType;
    use crate::schema::proxy_sessions::dsl as ps;
    use crate::services::sftp_journal;
    use crate::templates::sessions::sftp_journal::{SftpJournalTemplate, SftpJournalView};

    if !perms.admin_view {
        return Err(AppError::NotFound("Not found".to_string()));
    }

    let not_found = || AppError::NotFound("Not found".to_string());
    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {}", e)))?;
    type Row = (
        SessionType,
        Option<String>,
        Option<String>,
        String,
        String,
        String,
    );
    let (s_type, s_path, s_blake3, username, asset_name, asset_hostname): Row = ps::proxy_sessions
        .inner_join(schema_assets::table)
        .inner_join(crate::schema::users::table.on(crate::schema::users::id.eq(ps::user_id)))
        .filter(ps::uuid.eq(session_uuid))
        .filter(ps::is_recorded.eq(true))
        .select((
            ps::session_type,
            ps::recording_path,
            ps::recording_blake3,
            crate::schema::users::username,
            schema_assets::name,
            schema_assets::hostname,
        ))
        .first(&mut conn)
        .await
        .map_err(|_| not_found())?;
    drop(conn);
    if s_type != SessionType::Sftp {
        return Err(not_found());
    }
    let recording_path = s_path.ok_or_else(not_found)?;
    let base_dir = recording_path
        .strip_prefix(&state.config.recording.storage_path)
        .unwrap_or(&recording_path)
        .trim_start_matches('/')
        .to_string();

    let (bytes, truncated) = fetch_sftp_journal(&state, session_uuid, &base_dir).await?;
    let integrity = sftp_journal::check_integrity(&bytes, s_blake3.as_deref(), truncated);
    let journal = sftp_journal::parse(&bytes);
    let view = SftpJournalView::new(
        session_uuid,
        username,
        asset_name.clone(),
        asset_hostname,
        integrity,
        journal,
        query.page.unwrap_or(1),
    );

    let user = Some(user_context_from_auth(&auth_user));
    let base = BaseTemplate::new(
        format!("SFTP Journal - {}", asset_name),
        user.clone(),
        browser_tz.0,
    )
    .with_current_path("/sessions/recordings");
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();
    let html = SftpJournalTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        view,
    }
    .render()
    .map_err(|e| AppError::Internal(anyhow::anyhow!("Template render: {}", e)))?;
    Ok(Html(html).into_response())
}
