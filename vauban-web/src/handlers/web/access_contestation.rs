//! TRUSTED R1 — access contestation queue (open / claim / uphold / overturn).

use super::*;
use crate::models::access_contestation::{STATUS_OPEN, STATUS_UNDER_REVIEW};
use crate::services::access_contestation as contest_svc;
use crate::templates::sessions::contestation_detail::{
    ContestationDetailTemplate, ContestationView,
};
use crate::templates::sessions::contestation_list::{
    ContestationListItem, ContestationListTemplate,
};
use uuid::Uuid;

#[derive(Debug, serde::Deserialize)]
pub struct ContestationOpenForm {
    pub csrf_token: String,
    pub open_reason: String,
}

#[derive(Debug, serde::Deserialize)]
pub struct ContestationClaimForm {
    pub csrf_token: String,
}

#[derive(Debug, serde::Deserialize)]
pub struct ContestationUpholdForm {
    pub csrf_token: String,
    #[serde(default)]
    pub resolution_note: String,
}

#[derive(Debug, serde::Deserialize)]
pub struct ContestationOverturnForm {
    pub csrf_token: String,
    #[serde(default)]
    pub resolution_note: String,
}

#[derive(Debug, Default, serde::Deserialize)]
pub struct ContestationListQuery {
    /// Anything that is no page number is the first page.
    pub page: Option<String>,
}

/// What the page says of a row it needs and does not have: `gone` when there
/// is none, and not when the database did not answer.
fn unread(error: &crate::error::AppError, gone: &'static str) -> &'static str {
    match error {
        crate::error::AppError::Database(_) | crate::error::AppError::Internal(_) => {
            "The database did not answer: nothing was done. Try again."
        }
        _ => gone,
    }
}

/// What a caller reads when they contest a session that is not theirs, or
/// that does not exist.
const NOT_YOURS_TO_CONTEST: &str = "Session not found among those you can contest";

/// GET `/sessions/mcp/contestations`
pub async fn contestation_list(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    browser_tz: BrowserTz,
    axum::extract::Query(query): axum::extract::Query<ContestationListQuery>,
) -> Response {
    let flash = incoming_flash.flash();
    if !perms.sessions_supervise {
        let dest = if perms.access_rules_read {
            "/sessions/mcp/access"
        } else {
            "/sessions"
        };
        return flash_redirect(
            flash.error("You need sessions:supervise to review access contestations"),
            dest,
        );
    }

    let page = query.page.and_then(|p| p.parse().ok()).unwrap_or(1);
    let (rows, window) = match contest_svc::queue_page(&state, page).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(error = %e, "contestation list failed");
            return flash_redirect(flash.error("Failed to load contestations"), "/sessions");
        }
    };

    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let subject = contest_svc::username_for_id(&state, row.subject_user_id).await;
        let opened_by = contest_svc::username_for_id(&state, row.opened_by_id).await;
        let is_own_open = {
            if let Ok(uid) = contest_svc::resolve_user_db_id(&state, &auth_user.uuid).await {
                row.opened_by_id == uid
            } else {
                false
            }
        };
        items.push(ContestationListItem {
            uuid: row.uuid.to_string(),
            decision_id: row.decision_id.clone(),
            session_uuid: row.session_uuid.to_string(),
            status: row.status.clone(),
            status_label: row.status_label().to_string(),
            subject_username: subject,
            opened_by_username: opened_by,
            opened_at: crate::utils::format_local(row.opened_at, browser_tz.0),
            open_reason_preview: truncate_reason(&row.open_reason, 120),
            is_own_open,
            is_open_queue: row.is_open_queue(),
        });
    }

    let user = Some(user_context_from_auth(&auth_user));
    let base = BaseTemplate::new("Access contestations".into(), user.clone(), browser_tz.0)
        .with_current_path("/sessions/mcp/contestations")
        .with_messages(flash_messages_for_template(&incoming_flash));
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();

    let template = ContestationListTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        items,
        pagination: window.to_pagination(),
        mcp_nav: "contestations".into(),
        mcp_can_supervise: true,
    };
    match template.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "contestation list template failed");
            flash_redirect(flash.error("Failed to render contestations"), "/sessions")
        }
    }
}

/// GET `/sessions/mcp/contestations/{uuid}` (review queue, MCP nest).
pub async fn contestation_detail(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    browser_tz: BrowserTz,
    axum::extract::Path(uuid_str): axum::extract::Path<String>,
) -> Response {
    if !perms.sessions_supervise && !perms.access_rules_read {
        return flash_redirect(
            incoming_flash
                .flash()
                .error("You need sessions:supervise or access_rules:read"),
            "/sessions",
        );
    }
    contestation_detail_inner(
        state,
        auth_user,
        perms,
        incoming_flash,
        browser_tz,
        uuid_str,
        false,
    )
    .await
}

/// GET `/sessions/contestations/{uuid}` (User Zone: subject / opener, read-only).
pub async fn contestation_detail_user_zone(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    browser_tz: BrowserTz,
    axum::extract::Path(uuid_str): axum::extract::Path<String>,
) -> Response {
    contestation_detail_inner(
        state,
        auth_user,
        perms,
        incoming_flash,
        browser_tz,
        uuid_str,
        true,
    )
    .await
}

async fn contestation_detail_inner(
    state: AppState,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    browser_tz: BrowserTz,
    uuid_str: String,
    user_zone: bool,
) -> Response {
    let flash = incoming_flash.flash();
    let fail = if user_zone {
        "/sessions/my-requests"
    } else {
        "/sessions/mcp/contestations"
    };
    // User Zone: one dest + one copy for unknown / forbidden (anti-enum).
    let user_zone_miss = "Contestation not found";
    let Ok(cuuid) = Uuid::parse_str(&uuid_str) else {
        let msg = if user_zone {
            user_zone_miss
        } else {
            "Invalid contestation id"
        };
        return flash_redirect(flash.error(msg), fail);
    };

    let row = match contest_svc::get_by_uuid(&state, cuuid).await {
        Ok(r) => r,
        Err(AppError::NotFound(_)) => {
            return flash_redirect(flash.error("Contestation not found"), fail);
        }
        Err(e) => {
            tracing::error!(error = %e, "contestation detail load failed");
            return flash_redirect(flash.error("Failed to load contestation"), fail);
        }
    };

    let viewer_id = match contest_svc::resolve_user_db_id(&state, &auth_user.uuid).await {
        Ok(id) => id,
        Err(e) => {
            return flash_redirect(flash.error(unread(&e, "User not found")), fail);
        }
    };

    let is_subject = row.subject_user_id == viewer_id;
    let is_opener = row.opened_by_id == viewer_id;
    if !perms.sessions_supervise && !is_subject && !is_opener {
        let msg = if user_zone {
            user_zone_miss
        } else {
            "You are not allowed to view this contestation"
        };
        return flash_redirect(flash.error(msg), fail);
    }

    // Review actions stay on the MCP nest. User Zone is status-only,
    // even if the viewer also holds sessions:supervise.
    // The author of the contested decision never reviews it.
    let decided_it = contest_svc::decision_authors_of(&state, row.session_uuid)
        .await
        .contains(&viewer_id);
    let can_review = !user_zone
        && perms.sessions_supervise
        && !is_opener
        && !is_subject
        && !decided_it
        && row.is_open_queue();
    let can_claim = can_review && row.status == STATUS_OPEN;
    // Only the reviewer who claimed it (or anyone, while unclaimed).
    let can_resolve = can_review
        && (row.status == STATUS_OPEN
            || (row.status == STATUS_UNDER_REVIEW && row.claimed_by_id == Some(viewer_id)));

    // An overturn is always possible; it gives groups back only when the
    // cut came from their removal.
    let can_overturn = can_resolve;
    let to_restore = if can_resolve {
        match contest_svc::load_session_by_uuid(&state, row.session_uuid).await {
            Ok(session) => contest_svc::resolve_restore_groups_for_session(&state, &session).await,
            Err(e) => Err(e),
        }
        .inspect_err(|e| tracing::error!(contestation = %row.uuid, error = %e, "groups of a contested cut not read"))
        .ok()
    } else {
        Some(Default::default())
    };
    let restore_groups_unread = to_restore.is_none();
    let to_restore = to_restore.unwrap_or_default();
    let restore_group_name = (!to_restore.groups.is_empty()).then(|| {
        let names: Vec<String> = to_restore.groups.into_iter().map(|g| g.name).collect();
        names.join(", ")
    });
    let (restored_group, not_restored) = contest_svc::restored_names(&state, &row).await;

    let view = ContestationView {
        uuid: row.uuid.to_string(),
        decision_id: row.decision_id.clone(),
        session_uuid: row.session_uuid.to_string(),
        status: row.status.clone(),
        status_label: row.status_label().to_string(),
        subject_username: contest_svc::username_for_id(&state, row.subject_user_id).await,
        opened_by_username: contest_svc::username_for_id(&state, row.opened_by_id).await,
        opened_at: crate::utils::format_local(row.opened_at, browser_tz.0),
        open_reason: row.open_reason.clone(),
        claimed_by_username: match row.claimed_by_id {
            Some(id) => Some(contest_svc::username_for_id(&state, id).await),
            None => None,
        },
        claimed_at: row
            .claimed_at
            .map(|t| crate::utils::format_local(t, browser_tz.0)),
        resolved_by_username: match row.resolved_by_id {
            Some(id) => Some(contest_svc::username_for_id(&state, id).await),
            None => None,
        },
        resolved_at: row
            .resolved_at
            .map(|t| crate::utils::format_local(t, browser_tz.0)),
        resolution_note: row.resolution_note.clone(),
        restored_group,
        not_restored,
        restore_applied_at: row
            .restore_applied_at
            .map(|t| crate::utils::format_local(t, browser_tz.0)),
        can_claim,
        can_resolve,
        can_take_over: can_review
            && perms.users_manage_admins
            && row.status == STATUS_UNDER_REVIEW
            && row.claimed_by_id.is_some_and(|c| c != viewer_id),
        is_opener,
        can_overturn,
        restore_group_name,
        restore_groups_gone: to_restore.gone,
        restore_groups_unread,
    };

    let user = Some(user_context_from_auth(&auth_user));
    let current_path = if user_zone {
        "/sessions/my-requests"
    } else {
        "/sessions/mcp/contestations"
    };
    let base = BaseTemplate::new("Contestation".into(), user.clone(), browser_tz.0)
        .with_current_path(current_path)
        .with_messages(flash_messages_for_template(&incoming_flash));
    let (title, user_ctx, vauban, messages, language_code, sidebar_content, header_user) =
        apply_sidebar_rbac(&state, &auth_user, base)
            .await
            .into_fields();

    let template = ContestationDetailTemplate {
        title,
        user: user_ctx,
        vauban,
        messages,
        language_code,
        sidebar_content,
        header_user,
        c: view,
        mcp_nav: "contestations".into(),
        mcp_can_supervise: !user_zone && perms.sessions_supervise,
    };
    match template.render() {
        Ok(html) => Html(html).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "contestation detail template failed");
            flash_redirect(flash.error("Failed to render contestation"), fail)
        }
    }
}

/// POST `/sessions/{session_uuid}/contest`
pub async fn contestation_open_web(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    axum::extract::Path(session_uuid_str): axum::extract::Path<String>,
    Form(form): Form<ContestationOpenForm>,
) -> Response {
    let flash = incoming_flash.flash();
    let Ok(session_uuid) = Uuid::parse_str(&session_uuid_str) else {
        return flash_redirect(flash.error("Invalid session id"), "/sessions");
    };
    // The form lives on My Requests; the session page may be closed to a
    // suspended subject.
    let back = "/sessions/my-requests".to_string();

    if !csrf_ok(&state, &jar, &form.csrf_token) {
        return flash_redirect(flash.error("Invalid CSRF token"), &back);
    }

    let opener_id = match contest_svc::resolve_user_db_id(&state, &auth_user.uuid).await {
        Ok(id) => id,
        Err(e) => return flash_redirect(flash.error(unread(&e, "User not found")), &back),
    };
    // One answer for the session of somebody else and for none: this page
    // does not tell which identifiers exist.
    let session = match contest_svc::load_session_by_uuid(&state, session_uuid).await {
        Ok(s) if s.user_id == opener_id || perms.sessions_supervise => s,
        Ok(_) => return flash_redirect(flash.error(NOT_YOURS_TO_CONTEST), &back),
        Err(e) => {
            return flash_redirect(flash.error(unread(&e, NOT_YOURS_TO_CONTEST)), &back);
        }
    };

    match contest_svc::open_contestation(&state, &session, opener_id, &form.open_reason).await {
        Ok(created) => {
            notify_contestation(&state, "mcp_contestation_opened", &created).await;
            crate::handlers::web::broadcast_contestation_badge(&state).await;
            if let Err(e) = crate::services::mcp_mail::queue_contestation_opened(
                &state,
                &created,
                &auth_user.username,
            )
            .await
            {
                tracing::error!(
                    contestation = %created.uuid,
                    error = %e,
                    "Contestation reviewers NOT mailed: failed to queue mcp.contestation_opened emails"
                );
            }
            flash_redirect(
                flash.success(format!("Contestation opened for {}", created.decision_id)),
                &format!("/sessions/contestations/{}", created.uuid),
            )
        }
        Err(e) => flash_redirect(flash.error(failed_step_sentence(&e)), &back),
    }
}

/// POST `/sessions/mcp/contestations/{uuid}/claim`
pub async fn contestation_claim_web(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    axum::extract::Path(uuid_str): axum::extract::Path<String>,
    Form(form): Form<ContestationClaimForm>,
) -> Response {
    let flash = incoming_flash.flash();
    let detail = format!("/sessions/mcp/contestations/{uuid_str}");
    if !perms.sessions_supervise {
        return flash_redirect(
            flash.error("You need sessions:supervise to claim contestations"),
            &detail,
        );
    }
    if !csrf_ok(&state, &jar, &form.csrf_token) {
        return flash_redirect(flash.error("Invalid CSRF token"), &detail);
    }
    let Ok(cuuid) = Uuid::parse_str(&uuid_str) else {
        return flash_redirect(
            flash.error("Invalid contestation id"),
            "/sessions/mcp/contestations",
        );
    };
    let actor = match contest_svc::resolve_user_db_id(&state, &auth_user.uuid).await {
        Ok(id) => id,
        Err(e) => return flash_redirect(flash.error(unread(&e, "User not found")), &detail),
    };
    match contest_svc::claim_contestation(&state, cuuid, actor).await {
        Ok(row) => {
            notify_contestation(&state, "mcp_contestation_claimed", &row).await;
            crate::handlers::web::broadcast_contestation_badge(&state).await;
            flash_redirect(flash.success("Contestation claimed for review"), &detail)
        }
        Err(e) => flash_redirect(flash.error(failed_step_sentence(&e)), &detail),
    }
}

/// POST `/sessions/mcp/contestations/{uuid}/take-over`: an administrator
/// takes over another reviewer's claim (audited once written).
pub async fn contestation_take_over_web(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    axum::extract::Path(uuid_str): axum::extract::Path<String>,
    Form(form): Form<ContestationClaimForm>,
) -> Response {
    let flash = incoming_flash.flash();
    let detail = format!("/sessions/mcp/contestations/{uuid_str}");
    // A supervisor who is also an administrator (may manage admins).
    if !(perms.sessions_supervise && perms.users_manage_admins) {
        return flash_redirect(
            flash.error("Only an administrator can take over a contestation"),
            &detail,
        );
    }
    if !csrf_ok(&state, &jar, &form.csrf_token) {
        return flash_redirect(flash.error("Invalid CSRF token"), &detail);
    }
    let Ok(cuuid) = Uuid::parse_str(&uuid_str) else {
        return flash_redirect(
            flash.error("Invalid contestation id"),
            "/sessions/mcp/contestations",
        );
    };
    let actor = match contest_svc::resolve_user_db_id(&state, &auth_user.uuid).await {
        Ok(id) => id,
        Err(e) => return flash_redirect(flash.error(unread(&e, "User not found")), &detail),
    };
    match contest_svc::take_over_contestation(&state, cuuid, actor).await {
        Ok(row) => {
            notify_contestation(&state, "mcp_contestation_claimed", &row).await;
            flash_redirect(flash.success("You now review this contestation"), &detail)
        }
        Err(e) => flash_redirect(flash.error(failed_step_sentence(&e)), &detail),
    }
}

/// Cleanup pass: claims left 24 h without a decision go back to the
/// queue, each release audited and signalled to the people concerned.
/// Returns how many were released.
// allow-ungated: called by the cleanup task, never routed
pub async fn release_expired_contestation_claims(
    state: &AppState,
    now: chrono::DateTime<chrono::Utc>,
) -> AppResult<usize> {
    let rows = contest_svc::release_expired_claims(state, now).await?;
    for row in &rows {
        notify_contestation(state, "mcp_contestation_released", row).await;
    }
    if !rows.is_empty() {
        broadcast_contestation_badge(state).await;
    }
    Ok(rows.len())
}

/// POST `/sessions/mcp/contestations/{uuid}/uphold`
pub async fn contestation_uphold_web(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    axum::extract::Path(uuid_str): axum::extract::Path<String>,
    Form(form): Form<ContestationUpholdForm>,
) -> Response {
    let flash = incoming_flash.flash();
    let detail = format!("/sessions/mcp/contestations/{uuid_str}");
    if !perms.sessions_supervise {
        return flash_redirect(
            flash.error("You need sessions:supervise to resolve contestations"),
            &detail,
        );
    }
    if !csrf_ok(&state, &jar, &form.csrf_token) {
        return flash_redirect(flash.error("Invalid CSRF token"), &detail);
    }
    let Ok(cuuid) = Uuid::parse_str(&uuid_str) else {
        return flash_redirect(
            flash.error("Invalid contestation id"),
            "/sessions/mcp/contestations",
        );
    };
    let actor = match contest_svc::resolve_user_db_id(&state, &auth_user.uuid).await {
        Ok(id) => id,
        Err(e) => return flash_redirect(flash.error(unread(&e, "User not found")), &detail),
    };
    match contest_svc::uphold_contestation(&state, cuuid, actor, &form.resolution_note).await {
        Ok(row) => {
            notify_contestation(&state, "mcp_contestation_resolved", &row).await;
            crate::handlers::web::broadcast_contestation_badge(&state).await;
            if let Err(e) = crate::services::mcp_mail::queue_contestation_resolved(
                &state,
                &row,
                &auth_user.username,
                "upheld",
            )
            .await
            {
                tracing::warn!(
                    contestation = %row.uuid,
                    error = %e,
                    "Failed to queue mcp.contestation_resolved email"
                );
            }
            flash_redirect(
                flash.success("Decision upheld — contestation closed"),
                &detail,
            )
        }
        Err(e) => flash_redirect(flash.error(failed_step_sentence(&e)), &detail),
    }
}

/// POST `/sessions/mcp/contestations/{uuid}/overturn`
pub async fn contestation_overturn_web(
    State(state): State<AppState>,
    auth_user: WebAuthUser,
    perms: crate::auth::PermissionContext,
    incoming_flash: IncomingFlash,
    jar: CookieJar,
    axum::extract::Path(uuid_str): axum::extract::Path<String>,
    Form(form): Form<ContestationOverturnForm>,
) -> Response {
    let flash = incoming_flash.flash();
    let detail = format!("/sessions/mcp/contestations/{uuid_str}");
    if !perms.sessions_supervise {
        return flash_redirect(
            flash.error("You need sessions:supervise to resolve contestations"),
            &detail,
        );
    }
    if !csrf_ok(&state, &jar, &form.csrf_token) {
        return flash_redirect(flash.error("Invalid CSRF token"), &detail);
    }
    let Ok(cuuid) = Uuid::parse_str(&uuid_str) else {
        return flash_redirect(
            flash.error("Invalid contestation id"),
            "/sessions/mcp/contestations",
        );
    };
    let actor = match contest_svc::resolve_user_db_id(&state, &auth_user.uuid).await {
        Ok(id) => id,
        Err(e) => return flash_redirect(flash.error(unread(&e, "User not found")), &detail),
    };
    match contest_svc::overturn_contestation(&state, cuuid, actor, &form.resolution_note).await {
        Ok(outcome) => {
            let row = &outcome.row;
            notify_contestation(&state, "mcp_contestation_resolved", row).await;
            crate::handlers::web::broadcast_contestation_badge(&state).await;
            if let Err(e) = crate::services::mcp_mail::queue_contestation_resolved(
                &state,
                row,
                &auth_user.username,
                "overturned",
            )
            .await
            {
                tracing::warn!(
                    contestation = %row.uuid,
                    error = %e,
                    "Failed to queue mcp.contestation_resolved email"
                );
            }
            flash_redirect(overturn_flash(flash, &outcome), &detail)
        }
        Err(e) => flash_redirect(flash.error(failed_step_sentence(&e)), &detail),
    }
}

/// Overturned, every group given back.
pub const OVERTURN_RESTORED: &str =
    "Decision overturned — group membership restored; subject must Connect again";
/// Overturned, nothing to give back: the cut did not come from a group
/// removal.
pub const OVERTURN_NOTHING_TO_RESTORE: &str = "Decision overturned — no group to restore: this cut did not come from a group removal. The subject must Connect again";

/// Overturned, but a group was not given back.
#[must_use]
pub fn overturn_not_restored_sentence(groups: &[String]) -> String {
    format!(
        "Decision overturned, but the subject was not added back to: {}. Add them to the group manually",
        groups.join(", ")
    )
}

/// Said after an overturn when `gone` of the groups the cut took away were
/// deleted since; `restored` when others were given back.
#[must_use]
pub fn overturn_group_gone_sentence(gone: usize, restored: bool) -> String {
    let which = match (gone, restored) {
        (1, false) => "The group this cut took away no longer exists".to_string(),
        (1, true) => "One of the groups this cut took away no longer exists".to_string(),
        (n, _) => format!("{n} of the groups this cut took away no longer exist"),
    };
    let rest = if restored {
        "; the others were given back"
    } else {
        ""
    };
    format!(
        "Decision overturned. {which} and cannot be given back{rest}. The subject must Connect again"
    )
}

fn overturn_flash(
    flash: crate::middleware::flash::Flash,
    outcome: &contest_svc::OverturnOutcome,
) -> crate::middleware::flash::Flash {
    if !outcome.not_restored.is_empty() {
        flash.error(overturn_not_restored_sentence(&outcome.not_restored))
    } else if outcome.gone > 0 {
        flash.warning(overturn_group_gone_sentence(
            outcome.gone,
            !outcome.restored.is_empty(),
        ))
    } else if outcome.restored.is_empty() {
        flash.success(OVERTURN_NOTHING_TO_RESTORE)
    } else {
        flash.success(OVERTURN_RESTORED)
    }
}

/// Shown when a contestation step failed for a reason the person can do
/// nothing about; the cause is logged.
pub const STEP_FAILED: &str =
    "Nothing was changed: the contestation could not be saved. Try again in a moment.";

/// Shown when the database went away before it said whether a contestation
/// step was saved.
pub const STEP_UNKNOWN: &str = "The database went away before it answered: this step may have been saved. Look at the contestation again before you retry.";

/// What the person reads of a refused step: Vauban's own sentence, never
/// the words of the database or of another process.
fn failed_step_sentence(e: &AppError) -> String {
    match e {
        AppError::Validation(_)
        | AppError::Authorization(_)
        | AppError::NotFound(_)
        | AppError::Conflict(_) => e.to_string(),
        _ => {
            tracing::error!(error = %e, "contestation step failed");
            let lost = crate::services::mcp_lost_answer::answer_lost_in(e);
            if lost { STEP_UNKNOWN } else { STEP_FAILED }.to_string()
        }
    }
}

fn csrf_ok(state: &AppState, jar: &CookieJar, token: &str) -> bool {
    let csrf_cookie = jar.get(crate::middleware::csrf::CSRF_COOKIE_NAME);
    crate::middleware::csrf::validate_double_submit(
        state.config.secret_key.expose_secret().as_bytes(),
        csrf_cookie.map(|c| c.value()),
        token,
    )
}

/// A contestation changed: supervisors learn it on their channel, and
/// the person who opened it and the person it is about each get a
/// personal signal. Nobody else does.
pub(crate) async fn notify_contestation(
    state: &AppState,
    event_type: &str,
    row: &crate::models::access_contestation::AccessContestation,
) {
    let signal = crate::services::broadcast::WsMessage::signal(
        "jit-notification",
        &serde_json::json!({
            "type": event_type,
            "contestation_id": row.uuid.to_string(),
            "decision_id": row.decision_id,
            "status": row.status,
        }),
    );
    let html = signal.to_htmx_html();
    let _ = state
        .broadcast
        .send(
            &crate::services::broadcast::WsChannel::AdminMcpSupervision,
            signal,
        )
        .await;
    for uuid in contest_svc::user_uuids_of(state, &[row.opened_by_id, row.subject_user_id]).await {
        state
            .user_connections
            .send_personalized(&uuid, |_| html.clone())
            .await;
    }
}

fn truncate_reason(s: &str, max: usize) -> String {
    let t = s.trim();
    if t.chars().count() <= max {
        t.to_string()
    } else {
        let truncated: String = t.chars().take(max.saturating_sub(1)).collect();
        format!("{truncated}…")
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_row_that_is_gone_and_a_database_that_is_away_are_told_apart() {
        use super::unread;
        use crate::error::AppError;
        assert_eq!(unread(&AppError::NotFound("x".into()), "gone"), "gone");
        let away = AppError::Database(diesel::result::Error::BrokenTransactionManager);
        assert!(unread(&away, "gone").contains("Try again"));
    }

    /// The sentence an overturn leaves depends on what was given back: a
    /// group not added back is an error naming it (literal strings).
    #[test]
    fn an_overturn_says_what_it_gave_back() {
        assert_eq!(
            super::overturn_group_gone_sentence(1, false),
            "Decision overturned. The group this cut took away no longer exists and cannot be given back. The subject must Connect again"
        );
        assert_eq!(
            super::overturn_group_gone_sentence(2, true),
            "Decision overturned. 2 of the groups this cut took away no longer exist and cannot be given back; the others were given back. The subject must Connect again"
        );
        assert_eq!(
            super::overturn_not_restored_sentence(&["ops".into(), "dev".into()]),
            "Decision overturned, but the subject was not added back to: ops, dev. Add them to the group manually"
        );
        assert_eq!(
            super::OVERTURN_RESTORED,
            "Decision overturned — group membership restored; subject must Connect again"
        );
        assert_eq!(
            super::OVERTURN_NOTHING_TO_RESTORE,
            "Decision overturned — no group to restore: this cut did not come from a group removal. The subject must Connect again"
        );
    }

    #[test]
    fn contestation_mutations_broadcast_sidebar_badge() {
        let src = include_str!("access_contestation.rs");
        for needle in [
            "contestation_open_web",
            "contestation_claim_web",
            "contestation_uphold_web",
            "contestation_overturn_web",
        ] {
            let start = src
                .find(needle)
                .unwrap_or_else(|| panic!("{needle} must exist"));
            let rest = &src[start..];
            let end = rest.find("\npub async fn ").unwrap_or(rest.len());
            assert!(
                rest[..end].contains("broadcast_contestation_badge"),
                "{needle} must push the sidebar contestation badge"
            );
        }
    }

    #[test]
    fn claim_emits_contestation_claimed_event() {
        let src = include_str!("access_contestation.rs");
        let start = src
            .find("contestation_claim_web")
            .expect("contestation_claim_web must exist");
        let rest = &src[start..];
        let end = rest.find("\npub async fn ").unwrap_or(rest.len());
        assert!(
            rest[..end].contains("mcp_contestation_claimed"),
            "claim must notify so the contestation list can live-refresh"
        );
    }

    #[test]
    fn open_web_redirects_to_user_zone_detail() {
        let src = include_str!("access_contestation.rs");
        let start = src
            .find("contestation_open_web")
            .expect("contestation_open_web must exist");
        let rest = &src[start..];
        let end = rest.find("\npub async fn ").unwrap_or(rest.len());
        let body = &rest[..end];
        assert!(
            body.contains("/sessions/contestations/{}"),
            "open must land on the User Zone status page"
        );
        assert!(
            !body.contains("/sessions/mcp/contestations/{}"),
            "open must not bounce the subject into the MCP nest"
        );
    }

    #[test]
    fn user_zone_detail_is_read_only() {
        let src = include_str!("access_contestation.rs");
        let start = src
            .find("async fn contestation_detail_inner")
            .expect("contestation_detail_inner must exist");
        let rest = &src[start..];
        let end = rest.find("\npub async fn ").unwrap_or(rest.len());
        let body = &rest[..end];
        assert!(
            body.contains("user_zone") && body.contains("mcp_can_supervise"),
            "detail must derive mcp_can_supervise from zone + permission"
        );
        assert!(
            !body.contains("mcp_can_supervise: true"),
            "detail must not hardcode MCP nav as supervise"
        );
        assert!(
            body.contains("!user_zone && perms.sessions_supervise"),
            "claim/resolve stay on the nest; User Zone is status-only"
        );
        assert!(
            body.contains("user_zone_miss") && body.contains("Contestation not found"),
            "User Zone must use one miss copy for unknown and forbidden"
        );
    }
}
