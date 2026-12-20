//! SQL access: issuing mandates, listing them, revoking them.
//!
//! A mandate is the one-time secret a user gives to the SSH tunnel of
//! a SQL client to reach one SQL asset through the listener of
//! vauban-proxy-db. The decision belongs to vauban-access; these
//! handlers authenticate the request (CSRF, permission of the engine,
//! fresh TOTP code) and show the result.
//!
//! Order of an issuance: CSRF token, the asset and its engine, the
//! permission of that engine, the availability of the service, TOTP
//! step-up, then [`crate::services::db_mandate::issue`]. The service
//! is checked before the code is consumed: a code is not spent on a
//! request that cannot succeed.

use super::sftp::{csrf_ok, no_store};
use super::*;
use crate::services::db_mandate::{self, IssueError, IssueRequest, Revoker, Scope};
use crate::templates::accounts::db_mandates::{DbMandateListTemplate, DbMandateRowsTemplate};
use crate::templates::sessions::db_mandate::{DbMandateErrorTemplate, DbMandateResultTemplate};
use axum::http::StatusCode;
use shared::db_mandate::Engine;
use shared::messages::DbMandateDenial;

/// Form of the issuance route.
#[derive(Debug, serde::Deserialize)]
pub struct DbMandateForm {
    pub csrf_token: String,
    /// Code from the authenticator app. Always required.
    #[serde(default)]
    pub totp_code: String,
}

fn refusal(error_message: &'static str, request: Option<Engine>, asset_uuid: &str) -> Response {
    let template = DbMandateErrorTemplate {
        message: error_message,
        request_protocol: request.map(Engine::protocol),
        asset_uuid: asset_uuid.to_string(),
    };
    match template.render() {
        Ok(html) => no_store(html),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "Internal error").into_response(),
    }
}

/// Form of the route test (CSRF only).
#[derive(Debug, serde::Deserialize)]
pub struct DbRouteTestForm {
    pub csrf_token: String,
}

/// What a code of the route test means, in a sentence an
/// administrator can act on. The code itself is shown beside it.
fn route_test_sentence(code: &str) -> &'static str {
    match code {
        "tls_name_mismatch" => {
            "The certificate of the database does not carry the TLS server name of this asset."
        }
        "tls_unknown_issuer" => {
            "The certificate of the database is not signed by an authority this asset trusts. \
             Check the private CA of the asset."
        }
        "tls_pin_mismatch" => {
            "The certificate of the database is not the one pinned on this asset."
        }
        "tls_not_valid_now" => "The certificate of the database is expired or not valid yet.",
        "probe_busy" => "Other tests are running. Try again in a moment.",
        "probe_timeout" | "tls_timeout" | "gateway_timeout" | "broker_timeout"
        | "pg_engine_timeout" | "my_engine_timeout" => {
            "Nothing answered in time. Check the address, the port and the network path."
        }
        "pg_engine_tls_refused" | "my_engine_tls_refused" => {
            "The database does not offer TLS, which this route requires."
        }
        "pg_engine_refused" | "my_engine_refused" => {
            "The database refused the sign-in of the role. \
             Check the user name, the password and the database of the asset."
        }
        "pg_engine_no_password" | "my_engine_no_password" => {
            "The database asks for a password and this asset has none."
        }
        "pg_engine_auth_method" | "my_engine_auth_method" | "pg_engine_scram" => {
            "The database asks for a sign-in method Vauban does not serve for this role."
        }
        "gateway_invalid_key" => {
            "The SSH gateway did not present the host key pinned on its asset."
        }
        "gateway_authentication_rejected" | "route_gateway_credential" => {
            "The SSH gateway refused the credential of its asset."
        }
        "gateway_channel_refused" => {
            "The SSH gateway refused to open a connection to the database."
        }
        c if c.starts_with("tls_") => "The TLS of the database could not be established.",
        c if c.starts_with("gateway_") => "The SSH gateway could not be reached.",
        c if c.starts_with("broker_") => {
            "The database, or its gateway, could not be reached at its address and port."
        }
        c if c.starts_with("vault_") => "The credential of the asset could not be decrypted.",
        c if c.starts_with("route_") => "The route of this asset could not be used.",
        _ => "The database could not be reached or did not complete the sign-in.",
    }
}

/// A code as the proxy writes them: lower-case letters, digits and
/// underscores. Anything else is not shown.
fn shown_code(code: &str) -> &str {
    let plain = !code.is_empty()
        && code.len() <= 48
        && code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if plain { code } else { "unknown" }
}

fn route_test_failed(code: &str) -> Response {
    let code = shown_code(code);
    let html = include_str!("../../../templates/assets/_db_route_test_failed_fragment.html")
        .replace("__SENTENCE__", route_test_sentence(code))
        .replace("__CODE__", code);
    no_store(html)
}

/// `POST /assets/manage/{uuid}/test-db-route`: test the route of a
/// SQL asset from its page.
///
/// The SQL proxy opens the route as a SQL connection would (gateway,
/// verified TLS, sign-in of the role of the asset) and closes. No
/// statement is run, no session is created and no journal is written.
/// vauban-access decides again that the caller manages assets and
/// signs the token for the stored destination; this handler relays
/// its answer to the proxy and shows a code.
pub async fn test_db_route(
    State(state): State<AppState>,
    jar: CookieJar,
    auth_user: AuthUser,
    perms: crate::auth::PermissionContext,
    axum::extract::Path(asset_uuid): axum::extract::Path<String>,
    Form(form): Form<DbRouteTestForm>,
) -> Response {
    use crate::schema::assets;

    if !perms.assets_manage {
        return AppError::NotFound("Not found".to_string()).into_response();
    }
    if !csrf_ok(&state, &jar, &form.csrf_token) {
        return (StatusCode::BAD_REQUEST, "Invalid CSRF token").into_response();
    }
    let not_found = || AppError::NotFound("Not found".to_string()).into_response();
    let Ok(uuid) = ::uuid::Uuid::parse_str(&asset_uuid) else {
        return not_found();
    };
    let Some(proxy) = state.proxy_db.as_ref().filter(|p| p.is_ready()) else {
        return route_test_failed("probe_proxy_unavailable");
    };
    let mut conn = match state.db_pool.get().await {
        Ok(conn) => conn,
        Err(_) => return route_test_failed("probe_unavailable"),
    };
    let row = assets::table
        .filter(assets::uuid.eq(uuid))
        .filter(assets::is_deleted.eq(false))
        .select((assets::asset_type, assets::connection_username))
        .first::<(crate::models::asset::AssetType, String)>(&mut conn)
        .await
        .ok();
    drop(conn);
    let Some((asset_type, role)) = row.filter(|(t, _)| t.is_sql()) else {
        return not_found();
    };

    let resolution = match state
        .access_client
        .issue_db_probe(&auth_user.uuid, &asset_uuid)
        .await
    {
        Ok(Some(resolution)) => resolution,
        Ok(None) => return route_test_failed("route_refused"),
        Err(e) => {
            tracing::warn!(asset_uuid = %asset_uuid, error = %e, "SQL route test: no authorization");
            return route_test_failed("probe_unavailable");
        }
    };
    match proxy.probe(resolution).await {
        Ok(None) => {
            tracing::info!(
                asset_uuid = %asset_uuid,
                user_uuid = %auth_user.uuid,
                engine = asset_type.as_str(),
                "SQL route test succeeded"
            );
            let html = include_str!("../../../templates/assets/_db_route_test_ok_fragment.html")
                .replace(
                    "__ROLE__",
                    &crate::services::mail_templates::html_escape(&role),
                );
            no_store(html)
        }
        Ok(Some(code)) => {
            tracing::info!(
                asset_uuid = %asset_uuid,
                user_uuid = %auth_user.uuid,
                code = shown_code(&code),
                "SQL route test failed"
            );
            route_test_failed(&code)
        }
        Err(e) => {
            tracing::warn!(asset_uuid = %asset_uuid, error = %e, "SQL route test: no outcome");
            route_test_failed("probe_timeout")
        }
    }
}

/// Whether the caller holds the permission of this engine. Both flags
/// are off while `[ssh.database]` is off.
fn may_connect(perms: &crate::auth::PermissionContext, engine: Engine) -> bool {
    match engine {
        Engine::Mysql => perms.assets_connect_mysql,
        Engine::Postgres => perms.assets_connect_postgres,
    }
}

pub(crate) const fn engine_label(engine: Engine) -> &'static str {
    match engine {
        Engine::Mysql => "MySQL / MariaDB",
        Engine::Postgres => "PostgreSQL",
    }
}

/// `POST /assets/{uuid}/db-mandate`: SQL access from the asset list.
///
/// Answers 404 while the listener is off, without the permission of
/// the engine of the asset, and for an asset that is not a SQL asset:
/// the three look the same from outside.
#[allow(clippy::too_many_arguments)] // one request, its extractors
pub async fn issue_db_mandate_for_asset(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    jar: CookieJar,
    auth_user: AuthUser,
    perms: crate::auth::PermissionContext,
    client_addr: crate::middleware::ClientAddr,
    browser_tz: BrowserTz,
    axum::extract::Path(asset_uuid): axum::extract::Path<String>,
    Form(form): Form<DbMandateForm>,
) -> Response {
    use crate::schema::assets;

    if !csrf_ok(&state, &jar, &form.csrf_token) {
        return (StatusCode::BAD_REQUEST, "Invalid CSRF token").into_response();
    }
    let not_found = || AppError::NotFound("Not found".to_string()).into_response();
    if !perms.assets_connect_mysql && !perms.assets_connect_postgres {
        return not_found();
    }
    let Ok(uuid) = ::uuid::Uuid::parse_str(&asset_uuid) else {
        return not_found();
    };
    let mut conn = match state.db_pool.get().await {
        Ok(conn) => conn,
        Err(_) => return refusal(IssueError::Unavailable.message(), None, &asset_uuid),
    };
    let engine = assets::table
        .filter(assets::uuid.eq(uuid))
        .filter(assets::is_deleted.eq(false))
        .select(assets::asset_type)
        .first::<crate::models::asset::AssetType>(&mut conn)
        .await
        .ok()
        .and_then(|asset_type| asset_type.sql_engine());
    let Some(engine) = engine else {
        return not_found();
    };
    // The permission of this engine, not of the other one.
    if !may_connect(&perms, engine) {
        return not_found();
    }
    if !db_mandate::service_available(&state) {
        return refusal(IssueError::ServiceUnavailable.message(), None, &asset_uuid);
    }

    // A fresh proof of the second factor, consumed here: the same code
    // cannot create a second mandate.
    if let Err(e) =
        crate::auth::enforce_totp_step_up(&state, &mut conn, &auth_user.uuid, &form.totp_code).await
    {
        return refusal(e.flash_message(), None, &asset_uuid);
    }
    drop(conn);

    let trusted = state.config.security.parsed_trusted_proxies();
    let client_ip =
        crate::middleware::extract_client_ip(&headers, client_addr.addr(), &trusted).ip();

    match db_mandate::issue(
        &state,
        IssueRequest {
            user_uuid: &auth_user.uuid,
            asset_uuid: &asset_uuid,
            client_ip,
        },
    )
    .await
    {
        Ok(issued) => {
            let template = DbMandateResultTemplate {
                host: issued.host,
                port: issued.port,
                username: issued.username,
                secret: issued.secret,
                host_key_fingerprint: issued.host_key_fingerprint,
                window_ends_at: issued.window_ends_at,
                engine_label: engine_label(issued.engine),
                sql_port: issued.engine.default_port(),
                sql_role: issued.sql_role,
                database: issued.database,
                max_transports: issued.max_transports,
                idle_minutes: issued.idle_minutes,
                tz: browser_tz.0,
            };
            match template.render() {
                Ok(html) => no_store(html),
                Err(_) => {
                    // The mandate exists and its secret was not shown:
                    // it must not stay usable.
                    db_mandate::revoke(
                        &state,
                        &issued.mandate_uuid,
                        &auth_user.uuid,
                        Revoker::Policy,
                    )
                    .await;
                    refusal(IssueError::Unavailable.message(), None, &asset_uuid)
                }
            }
        }
        Err(error) => refusal(
            error.message(),
            (error == IssueError::Denied(DbMandateDenial::ApprovalRequired)).then_some(engine),
            &asset_uuid,
        ),
    }
}

/// `GET /accounts/db-mandates`: the caller's SQL access, and every
/// mandate for a holder of `sessions:supervise`.
pub async fn db_mandates_page(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    browser_tz: BrowserTz,
) -> Result<Response, AppError> {
    let database = &state.config.ssh.database;
    if !database.enabled {
        return Err(AppError::NotFound("Not found".to_string()));
    }
    if !perms.assets_connect_mysql && !perms.assets_connect_postgres && !perms.sessions_supervise {
        return Err(AppError::NotFound("Not found".to_string()));
    }
    let user = Some(user_context_from_auth(&auth_user));
    let base = BaseTemplate::new("SQL access".to_string(), user.clone(), browser_tz.0)
        .with_current_path("/accounts/db-mandates");
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();
    let template = DbMandateListTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        window_minutes: database.max_mandate_minutes,
        max_transports: database.max_transports_per_mandate,
        idle_minutes: database.transport_idle_minutes,
        show_all: perms.sessions_supervise,
    };
    let html = template
        .render()
        .map_err(|e| AppError::Internal(anyhow::anyhow!("Template render error: {}", e)))?;
    Ok(Html(html).into_response())
}

/// Query of the rows route.
#[derive(Debug, serde::Deserialize)]
pub struct DbMandateRowsQuery {
    /// `all` for the supervision table.
    #[serde(default)]
    pub scope: Option<String>,
}

/// `GET /accounts/db-mandates/rows`: the rows of one table.
///
/// `scope=all` is the supervision table and needs `sessions:supervise`;
/// without the permission it answers 404, not an empty table, so the
/// existence of the view is not disclosed either. Any other value is
/// the caller's own mandates.
pub async fn db_mandate_rows(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    browser_tz: BrowserTz,
    axum::extract::Query(query): axum::extract::Query<DbMandateRowsQuery>,
) -> Result<Response, AppError> {
    let not_found = || AppError::NotFound("Not found".to_string());
    if !state.config.ssh.database.enabled {
        return Err(not_found());
    }
    let all = query.scope.as_deref() == Some("all");
    if all && !perms.sessions_supervise {
        return Err(not_found());
    }
    if !all
        && !perms.assets_connect_mysql
        && !perms.assets_connect_postgres
        && !perms.sessions_supervise
    {
        return Err(not_found());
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
        let caller = ::uuid::Uuid::parse_str(&auth_user.uuid).map_err(|_| not_found())?;
        let user_id: i32 = users::table
            .filter(users::uuid.eq(caller))
            .select(users::id)
            .first::<i32>(&mut conn)
            .await
            .map_err(|_| not_found())?;
        Scope::Owner(user_id)
    };
    // Only what is still alive. History stays in the database; listing
    // it would bury the rows that matter.
    let mandates = db_mandate::list_usable(&mut conn, scope).await;
    let html = DbMandateRowsTemplate {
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
pub struct DbMandateRevokeForm {
    pub csrf_token: String,
}

/// `POST /accounts/db-mandates/{uuid}/revoke`: by the owner, or by a
/// holder of `sessions:supervise`.
///
/// A mandate of someone else, for a caller without the permission,
/// answers exactly like a mandate that does not exist. The route
/// answers whatever the listener switch says: a mandate issued before
/// the listener was turned off must still be revocable.
pub async fn revoke_db_mandate(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    jar: CookieJar,
    axum::extract::Path(mandate_uuid): axum::extract::Path<String>,
    Form(form): Form<DbMandateRevokeForm>,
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
    let owner = db_mandate::owner_of(&mut conn, uuid)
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
    // secret may still open a tunnel, and the user must know.
    db_mandate::try_revoke(&state, &uuid.to_string(), &auth_user.uuid, by)
        .await
        .map_err(|_| {
            AppError::Internal(anyhow::anyhow!("sql mandate revocation was not recorded"))
        })?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// Query of the SQL journal page.
#[derive(Debug, Default, serde::Deserialize)]
pub struct DbJournalQuery {
    #[serde(default)]
    pub page: Option<usize>,
    /// `errors`, `tx`, `copy`; anything else shows every line.
    #[serde(default)]
    pub only: Option<String>,
    /// Text looked for in the masked statements.
    #[serde(default)]
    pub q: Option<String>,
}

/// Read the journal of a SQL connection through the supervisor.
///
/// Returns the bytes and whether the file was larger than the cap (the
/// bytes then stop at the cap and cannot be checked against the seal).
async fn fetch_db_journal(
    state: &AppState,
    session_uuid: ::uuid::Uuid,
    base_dir: &str,
    engine: Engine,
) -> Result<(Vec<u8>, bool), AppError> {
    use crate::services::db_journal::MAX_JOURNAL_BYTES;
    use tokio::io::AsyncReadExt;

    let supervisor = state
        .supervisor
        .as_ref()
        .ok_or_else(|| AppError::Internal(anyhow::anyhow!("Requires supervisor")))?;
    let relative = format!("{}{}", base_dir, engine.journal_file_name());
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

/// `GET /sessions/recordings/{uuid}/sql-journal`: the journal of a SQL
/// connection, statement by statement, as a table.
///
/// Reserved to `admin_view`, whatever the right to connect: anything
/// else answers 404, like the other recording pages keyed by UUID. The
/// row must be a recorded SQL connection; the file read is the journal
/// of its own engine. Nothing of the journal is trusted: the template
/// escapes every value.
pub async fn db_journal(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    browser_tz: BrowserTz,
    axum::extract::Path(session_uuid): axum::extract::Path<::uuid::Uuid>,
    axum::extract::Query(query): axum::extract::Query<DbJournalQuery>,
) -> Result<Response, AppError> {
    use crate::models::session::SessionType;
    use crate::schema::proxy_sessions::dsl as ps;
    use crate::services::db_journal;
    use crate::templates::sessions::db_journal::{DbJournalTemplate, DbJournalView};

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
    let engine = s_type.sql_engine().ok_or_else(not_found)?;
    let recording_path = s_path.ok_or_else(not_found)?;
    let base_dir = recording_path
        .strip_prefix(&state.config.recording.storage_path)
        .unwrap_or(&recording_path)
        .trim_start_matches('/')
        .to_string();

    let (bytes, truncated) = fetch_db_journal(&state, session_uuid, &base_dir, engine).await?;
    let integrity = db_journal::check_integrity(&bytes, s_blake3.as_deref(), truncated);
    let journal = db_journal::parse(&bytes);
    let label = match engine {
        Engine::Mysql => "MySQL",
        Engine::Postgres => "PostgreSQL",
    };
    let view = DbJournalView::new(
        session_uuid,
        label,
        username,
        asset_name.clone(),
        asset_hostname,
        integrity,
        journal,
        db_journal::Filter::new(query.only.as_deref(), query.q.as_deref()),
        query.page.unwrap_or(1),
    );

    let user = Some(user_context_from_auth(&auth_user));
    let base = BaseTemplate::new(
        format!("{label} Journal - {asset_name}"),
        user.clone(),
        browser_tz.0,
    )
    .with_current_path("/sessions/recordings");
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();
    let html = DbJournalTemplate {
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

#[cfg(test)]
mod route_test_tests {
    use super::*;

    /// Every family of codes has a sentence, and a code that is not a
    /// code is never shown as it came.
    #[test]
    fn codes_have_a_sentence_and_are_shown_plain() {
        for code in [
            "tls_name_mismatch",
            "tls_handshake",
            "gateway_handshake",
            "broker_refused",
            "vault_refused",
            "route_refused",
            "my_engine_refused",
            "pg_engine_refused",
            "probe_timeout",
            "something_new",
        ] {
            assert!(!route_test_sentence(code).is_empty());
            assert_eq!(shown_code(code), code);
        }
        assert_ne!(
            route_test_sentence("tls_name_mismatch"),
            route_test_sentence("my_engine_refused")
        );
        for hostile in ["", "<script>", "a b", "A", &"x".repeat(49)] {
            assert_eq!(shown_code(hostile), "unknown", "{hostile}");
        }
    }
}
