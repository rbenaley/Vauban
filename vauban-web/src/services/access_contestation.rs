//! TRUSTED R1 — open / claim / uphold / overturn access contestations.
//!
//! SoD: neither the opener, nor the person the decision was about, nor
//! the person recorded as having made the decision (the visit's
//! `decision_by_id`), nor the person who approved the visit
//! (`approved_by_id`) can claim or resolve it; only the reviewer who claimed it resolves it. A
//! claim left without a decision for [`CLAIM_TIMEOUT_HOURS`] goes back to
//! the queue, and an administrator may take a claim over; every change of
//! claim (a first claim too) is audited (`McpContestationClaimChanged`).
//! Opening, claiming, deciding, taking over and releasing are each
//! confirmed by the audit before they are written: refused, nothing
//! changes. A step whose write does not land after its line is corrected
//! (`applied: false`, or a `*_not_applied` change).
//! Every status change is one conditional UPDATE, so two reviewers
//! racing on one contestation cannot both win.
//! Overturn: `AddGroupMember` only, and only for a cut that came from a
//! group removal (the groups it kept on the visit) — never resurrect old
//! `vbw_`. Every group given back is audited first.

use crate::AppState;
use crate::error::{AppError, AppResult};
use crate::ipc::AuditEvent;
use crate::models::access_contestation::{
    AccessContestation, NewAccessContestation, STATUS_OPEN, STATUS_OVERTURNED, STATUS_UNDER_REVIEW,
    STATUS_UPHELD,
};
use crate::models::session::ProxySession;
use crate::schema::{access_contestations, proxy_sessions, users, vauban_groups};
use crate::services::audit::emit_audit_critical;
use chrono::Utc;
use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use shared::messages::AuditEventType;
use uuid::Uuid;

const OPEN_REASON_MIN: usize = 10;
const OPEN_REASON_MAX: usize = 1000;

/// A decision is contested once: uphold and overturn are final.
fn already_contested(status: &str) -> AppError {
    AppError::Validation(match status {
        STATUS_OPEN | STATUS_UNDER_REVIEW => {
            "An open contestation already exists for this decision".into()
        }
        _ => "This decision was already reviewed; contact an administrator".into(),
    })
}

/// A claim left this long without a decision goes back to the queue.
pub const CLAIM_TIMEOUT_HOURS: i64 = 24;

/// Separation of duties: the opener, the subject and the authors of the
/// contested decision (`authors`: [`decision_authors`]) never review.
pub fn sod_refusal(
    row: &AccessContestation,
    actor_user_id: i32,
    verb: &str,
    authors: &[i32],
) -> Option<AppError> {
    if authors.contains(&actor_user_id) {
        return Some(AppError::Authorization(format!(
            "You cannot {verb} a contestation of a decision you made or of a visit you approved (separation of duties)"
        )));
    }
    if row.opened_by_id == actor_user_id {
        return Some(AppError::Authorization(format!(
            "You cannot {verb} a contestation you opened (separation of duties)"
        )));
    }
    if row.subject_user_id == actor_user_id {
        return Some(AppError::Authorization(format!(
            "You cannot {verb} a contestation about your own access (separation of duties)"
        )));
    }
    None
}

/// Refusal to contest a visit its own user ended.
pub const ENDED_BY_ITS_USER: &str =
    "This visit was ended by its own user: there is no decision to contest";

/// Open a contestation against a session's R0 `decision_id`.
pub async fn open_contestation(
    state: &AppState,
    session: &ProxySession,
    opener_user_id: i32,
    open_reason: &str,
) -> AppResult<AccessContestation> {
    let decision_id = session.decision_id.as_ref().ok_or_else(|| {
        AppError::Validation("This session has no access decision to contest".into())
    })?;
    if session.session_type.as_str() != "mcp" {
        return Err(AppError::Validation(
            "Contestation is currently available for MCP sessions only".into(),
        ));
    }
    if crate::services::access_decision::ended_by_its_user(
        session.termination_reason.as_deref(),
        session.decision_by_id,
        session.user_id,
    ) {
        return Err(AppError::Validation(ENDED_BY_ITS_USER.into()));
    }
    let reason = open_reason.trim();
    let len = reason.len();
    if !(OPEN_REASON_MIN..=OPEN_REASON_MAX).contains(&len) {
        return Err(AppError::Validation(format!(
            "Contestation reason must be {OPEN_REASON_MIN}..{OPEN_REASON_MAX} characters"
        )));
    }
    if session.termination_reason.as_deref() == Some("user_deleted") {
        return Err(AppError::Validation(
            "Account revocation cannot be overturned via contestation — contact an administrator"
                .into(),
        ));
    }

    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {e}")))?;

    let existing: Option<String> = access_contestations::table
        .filter(access_contestations::decision_id.eq(decision_id))
        .select(access_contestations::status)
        .first(&mut conn)
        .await
        .optional()
        .map_err(AppError::Database)?;
    if let Some(status) = existing {
        return Err(already_contested(&status));
    }

    let row = NewAccessContestation {
        uuid: Uuid::new_v4(),
        decision_id: decision_id.clone(),
        session_uuid: session.uuid,
        subject_user_id: session.user_id,
        status: STATUS_OPEN.to_string(),
        opened_by_id: opener_user_id,
        open_reason: reason.to_string(),
    };

    // Audited before the write: if the audit refuses, nothing is opened.
    let event = |applied: bool| {
        AuditEvent::new(
            AuditEventType::McpContestationOpened,
            opened_audit_details(&row, applied).to_string(),
        )
        .session(row.session_uuid.to_string())
    };
    emit_audit_critical(state, event(true))
        .await
        .map_err(audit_refused)?;

    let created = diesel::insert_into(access_contestations::table)
        .values(&row)
        .get_result::<AccessContestation>(&mut conn)
        .await
        .map_err(|e| match e {
            diesel::result::Error::DatabaseError(
                diesel::result::DatabaseErrorKind::UniqueViolation,
                _,
            ) => already_contested(STATUS_OPEN),
            e => AppError::Database(e),
        });
    if created.is_err() {
        // Announced but not written: the audit says so.
        confirm_correction(state, event(false)).await;
    }
    created
}

/// What a contestation step tells the person when the audit service did
/// not confirm its line: nothing was changed.
pub const CONTESTATION_AUDIT_REFUSED: &str =
    "Nothing was changed: the audit log did not confirm this action. Try again.";

/// The error of a step whose audit line was not confirmed (nothing is
/// written).
fn audit_refused(e: String) -> AppError {
    tracing::error!(error = %e, "contestation step not applied: the audit did not confirm it");
    AppError::Validation(CONTESTATION_AUDIT_REFUSED.into())
}

/// The audited details of an opening (`applied: false` on the line
/// correcting one that was not written).
#[must_use]
pub fn opened_audit_details(row: &NewAccessContestation, applied: bool) -> serde_json::Value {
    serde_json::json!({
        "contestation_id": row.uuid.to_string(),
        "decision_id": row.decision_id,
        "session_id": row.session_uuid.to_string(),
        "status": row.status,
        "applied": applied,
    })
}

/// Claim an open contestation for review (SoD).
pub async fn claim_contestation(
    state: &AppState,
    contestation_uuid: Uuid,
    actor_user_id: i32,
) -> AppResult<AccessContestation> {
    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {e}")))?;

    let row: AccessContestation = access_contestations::table
        .filter(access_contestations::uuid.eq(contestation_uuid))
        .first(&mut conn)
        .await
        .map_err(|e| match e {
            diesel::result::Error::NotFound => AppError::NotFound("Contestation not found".into()),
            other => AppError::Database(other),
        })?;

    let authors = decision_authors(&mut conn, row.session_uuid).await?;
    if let Some(refusal) = sod_refusal(&row, actor_user_id, "review", &authors) {
        return Err(refusal);
    }
    let not_open = || AppError::Validation("Only open contestations can be claimed".into());
    if row.status != STATUS_OPEN {
        return Err(not_open());
    }

    // Audited before the write, like every change of claim: if the audit
    // refuses, the contestation stays open.
    audit_claim_change(state, &row, "claimed", None, Some(actor_user_id)).await?;

    // Claimed only if still open when the write lands: of two reviewers
    // racing, one gets it and the other is told it is gone (and the
    // announced claim is corrected).
    let now = Utc::now();
    let updated: Result<Option<AccessContestation>, _> = diesel::update(
        access_contestations::table
            .filter(access_contestations::id.eq(row.id))
            .filter(access_contestations::status.eq(STATUS_OPEN)),
    )
    .set((
        access_contestations::status.eq(STATUS_UNDER_REVIEW),
        access_contestations::claimed_by_id.eq(actor_user_id),
        access_contestations::claimed_at.eq(now),
    ))
    .get_result(&mut conn)
    .await
    .optional();
    match updated {
        Ok(Some(claimed)) => Ok(claimed),
        other => {
            let _ = audit_claim_change(
                state,
                &row,
                "claimed_not_applied",
                Some(actor_user_id),
                None,
            )
            .await;
            other.map_err(AppError::Database)?;
            Err(not_open())
        }
    }
}

/// Uphold the original access decision (confirm the cut).
pub async fn uphold_contestation(
    state: &AppState,
    contestation_uuid: Uuid,
    actor_user_id: i32,
    note: &str,
) -> AppResult<AccessContestation> {
    resolve(
        state,
        contestation_uuid,
        actor_user_id,
        STATUS_UPHELD,
        note,
        &[],
    )
    .await
}

/// What an overturn did: the row as decided, and the groups given back
/// and not given back (by name).
#[derive(Debug)]
pub struct OverturnOutcome {
    pub row: AccessContestation,
    pub restored: Vec<String>,
    pub not_restored: Vec<String>,
}

/// Overturn: record that the decision was wrong and, when the contested
/// cut came from a group removal (the groups that cut kept on the visit,
/// [`resolve_restore_groups_for_session`]), give those groups back. A cut
/// for any other reason gives no group back: the overturn is recorded,
/// nothing more. `restore_group_id` on the row is the first group (UI
/// principal); `restore_applied_at` is set once every group is back.
pub async fn overturn_contestation(
    state: &AppState,
    contestation_uuid: Uuid,
    actor_user_id: i32,
    note: &str,
) -> AppResult<OverturnOutcome> {
    let row = get_by_uuid(state, contestation_uuid).await?;
    let session = load_session_by_uuid(state, row.session_uuid).await?;
    let groups = resolve_restore_groups_for_session(state, &session).await?;
    let ids: Vec<i32> = groups.iter().map(|g| g.id).collect();
    let updated = resolve(
        state,
        contestation_uuid,
        actor_user_id,
        STATUS_OVERTURNED,
        note,
        &ids,
    )
    .await?;
    if groups.is_empty() {
        return Ok(OverturnOutcome {
            row: updated,
            restored: Vec::new(),
            not_restored: Vec::new(),
        });
    }
    restore_groups(state, updated, &groups, actor_user_id).await
}

/// Give the subject back every group of an overturn, one at a time, each
/// audited before it is written (`GroupMemberAdded`, like a membership
/// change on the groups page); a group the audit refuses is not given
/// back, and one whose write fails gets a correcting line
/// (`contestation_restore_not_applied`); both are named on the page.
/// Re-eligibility only: the old session ticket is never resurrected.
async fn restore_groups(
    state: &AppState,
    updated: AccessContestation,
    groups: &[RestoreGroup],
    actor_user_id: i32,
) -> AppResult<OverturnOutcome> {
    let subject_uuid = user_uuids_of(state, &[updated.subject_user_id])
        .await
        .pop()
        .unwrap_or_default();
    let actor_uuid = user_uuids_of(state, &[actor_user_id])
        .await
        .pop()
        .unwrap_or_default();
    let mut restored = Vec::new();
    let mut not_restored = Vec::new();
    for group in groups {
        let event = |applied: bool| {
            AuditEvent::new(
                AuditEventType::GroupMemberAdded,
                restore_audit_details(&updated, group, &subject_uuid, applied).to_string(),
            )
            .user(actor_uuid.clone())
            .session(updated.session_uuid.to_string())
        };
        if let Err(e) = emit_audit_critical(state, event(true)).await {
            tracing::error!(contestation = %updated.uuid, group_id = group.id, error = %e, "overturn: group not restored, the audit refused it");
            not_restored.push(group.name.clone());
            continue;
        }
        match state
            .access_client
            .add_group_member(group.id, updated.subject_user_id)
            .await
        {
            Ok(_) => restored.push(group.name.clone()),
            Err(e) => {
                tracing::error!(contestation = %updated.uuid, group_id = group.id, error = %e, "overturn: group restore failed after its audit");
                confirm_correction(state, event(false)).await;
                not_restored.push(group.name.clone());
            }
        }
    }
    if !restored.is_empty() {
        crate::services::mcp_recheck::notify_policy_changed(state, Some(actor_user_id)).await;
    }
    if !not_restored.is_empty() {
        // Overturned, restore not applied: `restore_applied_at` stays
        // empty and the page says so.
        return Ok(OverturnOutcome {
            row: updated,
            restored,
            not_restored,
        });
    }
    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {e}")))?;
    let final_row: AccessContestation =
        diesel::update(access_contestations::table.filter(access_contestations::id.eq(updated.id)))
            .set(access_contestations::restore_applied_at.eq(Utc::now()))
            .get_result(&mut conn)
            .await
            .map_err(AppError::Database)?;
    Ok(OverturnOutcome {
        row: final_row,
        restored,
        not_restored,
    })
}

/// `action` of the audited restore of one group by an overturn.
pub const RESTORE_ACTION: &str = "contestation_restore";

/// The audited details of one group an overturn gives back (`applied:
/// false` and `action` suffixed `_not_applied` when it was not written).
#[must_use]
pub fn restore_audit_details(
    row: &AccessContestation,
    group: &RestoreGroup,
    subject_uuid: &str,
    applied: bool,
) -> serde_json::Value {
    let action = if applied {
        RESTORE_ACTION.to_string()
    } else {
        format!("{RESTORE_ACTION}_not_applied")
    };
    serde_json::json!({
        "action": action,
        "group": group.uuid.to_string(),
        "group_id": group.id,
        "member": subject_uuid,
        "contestation_id": row.uuid.to_string(),
        "decision_id": row.decision_id,
        "applied": applied,
    })
}

async fn resolve(
    state: &AppState,
    contestation_uuid: Uuid,
    actor_user_id: i32,
    new_status: &str,
    note: &str,
    restore_group_ids: &[i32],
) -> AppResult<AccessContestation> {
    let restore_group_id = restore_group_ids.first().copied();
    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {e}")))?;

    let row: AccessContestation = access_contestations::table
        .filter(access_contestations::uuid.eq(contestation_uuid))
        .first(&mut conn)
        .await
        .map_err(|e| match e {
            diesel::result::Error::NotFound => AppError::NotFound("Contestation not found".into()),
            other => AppError::Database(other),
        })?;

    let authors = decision_authors(&mut conn, row.session_uuid).await?;
    if let Some(refusal) = sod_refusal(&row, actor_user_id, "resolve", &authors) {
        return Err(refusal);
    }
    let already = || AppError::Validation("This contestation is already resolved".into());
    if !row.is_open_queue() {
        return Err(already());
    }
    if row.claimed_by_id.is_some_and(|c| c != actor_user_id) {
        return Err(AppError::Authorization(
            "Only the reviewer who claimed this contestation can resolve it".into(),
        ));
    }
    if new_status == STATUS_OVERTURNED && !restore_group_ids.is_empty() {
        let subject_ok: (bool, bool) = users::table
            .filter(users::id.eq(row.subject_user_id))
            .select((users::is_active, users::is_deleted))
            .first(&mut conn)
            .await
            .map_err(AppError::Database)?;
        if subject_ok.1 || !subject_ok.0 {
            return Err(AppError::Validation(
                "Subject account is inactive or deleted — cannot restore group membership".into(),
            ));
        }
    }

    let now = Utc::now();
    let note_trim = {
        let t = note.trim();
        if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        }
    };

    // Auto-claim if still open.
    let claimed_by = row.claimed_by_id.or(Some(actor_user_id));
    let claimed_at = row.claimed_at.or(Some(now));

    // Audited before the write: if the audit refuses, the contestation
    // stays in the queue and no decision lands unlogged.
    let resolved_event = |applied: bool| {
        AuditEvent::new(
            AuditEventType::McpContestationResolved,
            resolved_audit_details(&row, new_status, restore_group_ids, actor_user_id, applied)
                .to_string(),
        )
        .session(row.session_uuid.to_string())
    };
    emit_audit_critical(state, resolved_event(true))
        .await
        .map_err(audit_refused)?;

    // Resolved only if, when the write lands, it is still in the queue
    // and unclaimed or claimed by this reviewer: a concurrent claim or
    // resolve by someone else wins, and this one changes nothing (its
    // announced decision is corrected).
    let updated: Result<Option<AccessContestation>, _> = diesel::update(
        access_contestations::table
            .filter(access_contestations::id.eq(row.id))
            .filter(access_contestations::status.eq_any([STATUS_OPEN, STATUS_UNDER_REVIEW]))
            .filter(
                access_contestations::claimed_by_id
                    .is_null()
                    .or(access_contestations::claimed_by_id.eq(actor_user_id)),
            ),
    )
    .set((
        access_contestations::status.eq(new_status),
        access_contestations::claimed_by_id.eq(claimed_by),
        access_contestations::claimed_at.eq(claimed_at),
        access_contestations::resolved_by_id.eq(actor_user_id),
        access_contestations::resolved_at.eq(now),
        access_contestations::resolution_note.eq(note_trim),
        access_contestations::restore_group_id.eq(restore_group_id),
    ))
    .get_result(&mut conn)
    .await
    .optional();
    match updated {
        Ok(Some(updated)) => Ok(updated),
        other => {
            confirm_correction(state, resolved_event(false)).await;
            other.map_err(AppError::Database)?;
            Err(already())
        }
    }
}

/// The audited details of a decision on a contestation (`applied: false`
/// on the line correcting one that was not written).
#[must_use]
pub fn resolved_audit_details(
    row: &AccessContestation,
    new_status: &str,
    restore_group_ids: &[i32],
    actor_user_id: i32,
    applied: bool,
) -> serde_json::Value {
    serde_json::json!({
        "contestation_id": row.uuid.to_string(),
        "decision_id": row.decision_id,
        "session_id": row.session_uuid.to_string(),
        "status": new_status,
        "restore_group_id": restore_group_ids.first(),
        "restore_group_ids": restore_group_ids,
        "resolved_by_id": actor_user_id,
        "applied": applied,
    })
}

/// UUIDs of `ids`, each once (a personal signal is a courtesy: empty on
/// a lookup failure).
pub async fn user_uuids_of(state: &AppState, ids: &[i32]) -> Vec<String> {
    let Ok(mut conn) = state.db_pool.get().await else {
        return Vec::new();
    };
    let mut out: Vec<String> = users::table
        .filter(users::id.eq_any(ids))
        .select(users::uuid)
        .load::<Uuid>(&mut conn)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|u| u.to_string())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Who may have made the contested decision, for the page: the users
/// [`decision_authors`] excludes (empty when unknown).
pub async fn decision_authors_of(state: &AppState, session_uuid: Uuid) -> Vec<i32> {
    let Ok(mut conn) = state.db_pool.get().await else {
        return Vec::new();
    };
    decision_authors(&mut conn, session_uuid)
        .await
        .unwrap_or_default()
}

/// Who may have made the contested decision: the user recorded as having
/// ended the visit (`decision_by_id`: terminated it, revoked its grant,
/// changed its rule or group, disapproved its tool, deleted its asset),
/// the user whose group removal took its source away
/// (`decision_removal_by_id`, even when another change cut it first), AND
/// the visit's approver (`approved_by_id`). The recorded author can be
/// wrong (a pass run for one change also cuts a visit that expired; a
/// decision minted before the column existed has none), so all are
/// excluded: a misattribution can only exclude one person too many, never
/// let the real author review. Separation of duties never falls back to
/// nobody while any is known.
pub fn authors_of(
    decision_by_id: Option<i32>,
    removal_by_id: Option<i32>,
    approved_by_id: Option<i32>,
) -> Vec<i32> {
    let mut out: Vec<i32> = decision_by_id
        .into_iter()
        .chain(removal_by_id)
        .chain(approved_by_id)
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

async fn decision_authors(
    conn: &mut diesel_async::AsyncPgConnection,
    session_uuid: Uuid,
) -> AppResult<Vec<i32>> {
    proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(session_uuid))
        .select((
            proxy_sessions::decision_by_id,
            proxy_sessions::decision_removal_by_id,
            proxy_sessions::approved_by_id,
        ))
        .first::<(Option<i32>, Option<i32>, Option<i32>)>(conn)
        .await
        .optional()
        .map(|row| {
            row.map(|(author, removal, approver)| authors_of(author, removal, approver))
                .unwrap_or_default()
        })
        .map_err(AppError::Database)
}

/// The audited details of a change of claim.
#[must_use]
pub fn claim_change_details(
    row: &AccessContestation,
    change: &str,
    from: Option<i32>,
    to: Option<i32>,
) -> serde_json::Value {
    serde_json::json!({
        "contestation_id": row.uuid.to_string(),
        "decision_id": row.decision_id,
        "change": change,
        "from_reviewer_id": from,
        "to_reviewer_id": to,
    })
}

/// Audit a change of claim through the confirmed path, before it is
/// written; `Err` (nothing to write) when the audit refuses it. A
/// correcting line (`*_not_applied`) goes the same way; its refusal is
/// logged by the caller's choice to ignore it: the row as it is now is
/// the truth.
async fn audit_claim_change(
    state: &AppState,
    row: &AccessContestation,
    change: &str,
    from: Option<i32>,
    to: Option<i32>,
) -> AppResult<()> {
    emit_audit_critical(
        state,
        AuditEvent::new(
            AuditEventType::McpContestationClaimChanged,
            claim_change_details(row, change, from, to).to_string(),
        )
        .session(row.session_uuid.to_string()),
    )
    .await
    .map_err(|e| {
        tracing::error!(contestation = %row.uuid, change, error = %e, "claim change not confirmed by the audit");
        AppError::Validation(CONTESTATION_AUDIT_REFUSED.into())
    })
}

/// Send a correcting line (an announced step that did not land) through
/// the confirmed audit path; a refusal is logged, the row as it is now
/// stays the truth.
async fn confirm_correction(state: &AppState, event: AuditEvent) {
    if let Err(e) = emit_audit_critical(state, event).await {
        tracing::error!(error = %e, "contestation correction not confirmed by the audit");
    }
}

/// Put back in the queue every claim older than [`CLAIM_TIMEOUT_HOURS`]
/// at `now`, each audited. A claim resolved or taken over meanwhile is
/// left alone (the write names the claim it releases). Returns the rows
/// released.
pub async fn release_expired_claims(
    state: &AppState,
    now: chrono::DateTime<Utc>,
) -> AppResult<Vec<AccessContestation>> {
    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {e}")))?;
    let cutoff = now - chrono::Duration::hours(CLAIM_TIMEOUT_HOURS);
    let stale: Vec<AccessContestation> = access_contestations::table
        .filter(access_contestations::status.eq(STATUS_UNDER_REVIEW))
        .filter(access_contestations::claimed_at.lt(cutoff))
        .load(&mut conn)
        .await
        .map_err(AppError::Database)?;
    let mut released = Vec::new();
    for row in stale {
        // Audited before the write, like every change of claim: if the
        // audit refuses, the claim stays and the next pass tries again.
        if audit_claim_change(state, &row, "expired", row.claimed_by_id, None)
            .await
            .is_err()
        {
            continue;
        }
        let back: Result<Option<AccessContestation>, _> = diesel::update(
            access_contestations::table
                .filter(access_contestations::id.eq(row.id))
                .filter(access_contestations::status.eq(STATUS_UNDER_REVIEW))
                .filter(access_contestations::claimed_by_id.eq(row.claimed_by_id))
                .filter(access_contestations::claimed_at.eq(row.claimed_at)),
        )
        .set((
            access_contestations::status.eq(STATUS_OPEN),
            access_contestations::claimed_by_id.eq(None::<i32>),
            access_contestations::claimed_at.eq(None::<chrono::DateTime<Utc>>),
        ))
        .get_result(&mut conn)
        .await
        .optional();
        match back {
            Ok(Some(back)) => released.push(back),
            other => {
                // Decided or taken over while the audit answered (or the
                // write failed): the log must not keep a release that did
                // not happen.
                let _ =
                    audit_claim_change(state, &row, "expired_not_applied", None, row.claimed_by_id)
                        .await;
                other.map_err(AppError::Database)?;
            }
        }
    }
    Ok(released)
}

/// An administrator takes over a claimed contestation (the reviewer is
/// away). Audited before the write: if the audit refuses, nothing changes.
/// The separation of duties applies to the administrator too.
pub async fn take_over_contestation(
    state: &AppState,
    contestation_uuid: Uuid,
    admin_user_id: i32,
) -> AppResult<AccessContestation> {
    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {e}")))?;
    let row: AccessContestation = access_contestations::table
        .filter(access_contestations::uuid.eq(contestation_uuid))
        .first(&mut conn)
        .await
        .map_err(|e| match e {
            diesel::result::Error::NotFound => AppError::NotFound("Contestation not found".into()),
            other => AppError::Database(other),
        })?;
    let authors = decision_authors(&mut conn, row.session_uuid).await?;
    if let Some(refusal) = sod_refusal(&row, admin_user_id, "take over", &authors) {
        return Err(refusal);
    }
    let not_claimed = || {
        AppError::Validation(
            "Only a contestation another reviewer claimed can be taken over".into(),
        )
    };
    let Some(previous) = row
        .claimed_by_id
        .filter(|&c| c != admin_user_id && row.status == STATUS_UNDER_REVIEW)
    else {
        return Err(not_claimed());
    };
    audit_claim_change(
        state,
        &row,
        "taken_over",
        Some(previous),
        Some(admin_user_id),
    )
    .await?;
    let taken: Result<Option<AccessContestation>, _> = diesel::update(
        access_contestations::table
            .filter(access_contestations::id.eq(row.id))
            .filter(access_contestations::status.eq(STATUS_UNDER_REVIEW))
            .filter(access_contestations::claimed_by_id.eq(previous)),
    )
    .set((
        access_contestations::claimed_by_id.eq(admin_user_id),
        access_contestations::claimed_at.eq(Utc::now()),
    ))
    .get_result(&mut conn)
    .await
    .optional();
    match taken {
        Ok(Some(taken)) => Ok(taken),
        other => {
            // The claim changed while the line above waited for the audit
            // (or the write failed): the log must not keep a change of
            // claim that did not happen.
            let _ = audit_claim_change(
                state,
                &row,
                "take_over_not_applied",
                Some(admin_user_id),
                Some(previous),
            )
            .await;
            other.map_err(AppError::Database)?;
            Err(not_claimed())
        }
    }
}

/// Load session by uuid for contest open.
pub async fn load_session_by_uuid(state: &AppState, session_uuid: Uuid) -> AppResult<ProxySession> {
    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {e}")))?;
    proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(session_uuid))
        .first(&mut conn)
        .await
        .map_err(|e| match e {
            diesel::result::Error::NotFound => AppError::NotFound("Session not found".into()),
            other => AppError::Database(other),
        })
}

pub async fn get_by_uuid(
    state: &AppState,
    contestation_uuid: Uuid,
) -> AppResult<AccessContestation> {
    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {e}")))?;
    access_contestations::table
        .filter(access_contestations::uuid.eq(contestation_uuid))
        .first(&mut conn)
        .await
        .map_err(|e| match e {
            diesel::result::Error::NotFound => AppError::NotFound("Contestation not found".into()),
            other => AppError::Database(other),
        })
}

/// Open + under_review first, then recent resolved (cap 100).
pub async fn list_recent(state: &AppState) -> AppResult<Vec<AccessContestation>> {
    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {e}")))?;
    access_contestations::table
        .order(access_contestations::opened_at.desc())
        .limit(100)
        .load(&mut conn)
        .await
        .map_err(AppError::Database)
}

/// Count open-queue items not opened by `exclude_opener_id` (SoD-aware badge).
pub async fn count_reviewable(state: &AppState, exclude_opener_id: Option<i32>) -> AppResult<i64> {
    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {e}")))?;
    let mut q = access_contestations::table
        .filter(access_contestations::status.eq_any([STATUS_OPEN, STATUS_UNDER_REVIEW]))
        .into_boxed();
    if let Some(oid) = exclude_opener_id {
        q = q.filter(access_contestations::opened_by_id.ne(oid));
    }
    q.count()
        .get_result(&mut conn)
        .await
        .map_err(AppError::Database)
}

pub async fn find_open_for_decision(
    state: &AppState,
    decision_id: &str,
) -> AppResult<Option<AccessContestation>> {
    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {e}")))?;
    access_contestations::table
        .filter(access_contestations::decision_id.eq(decision_id))
        .filter(access_contestations::status.eq_any([STATUS_OPEN, STATUS_UNDER_REVIEW]))
        .first(&mut conn)
        .await
        .optional()
        .map_err(AppError::Database)
}

/// A group an overturn gives back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreGroup {
    pub id: i32,
    pub uuid: Uuid,
    pub name: String,
}

/// The groups an overturn of this visit's cut gives back: those the cut
/// kept on the visit (`decision_source_group_ids`, else the single
/// `decision_source_group_id`), which only a cut of a group removal does
/// ([`crate::services::access_decision::source_groups_for_cut`]). Never a
/// guess: a cut that kept no group (a tool disapproval, a termination, a
/// rule change...) gives none back, and a group deleted since is skipped.
pub async fn resolve_restore_groups_for_session(
    state: &AppState,
    session: &ProxySession,
) -> AppResult<Vec<RestoreGroup>> {
    let ids = crate::services::access_decision::stamped_group_ids(
        session.decision_source_group_ids.as_ref(),
        session.decision_source_group_id,
    );
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {e}")))?;
    let found: Vec<(i32, Uuid, String)> = vauban_groups::table
        .filter(vauban_groups::id.eq_any(&ids))
        .select((vauban_groups::id, vauban_groups::uuid, vauban_groups::name))
        .load(&mut conn)
        .await
        .map_err(AppError::Database)?;
    // In the stamped order (the first is the UI principal).
    Ok(ids
        .iter()
        .filter_map(|id| found.iter().find(|g| g.0 == *id))
        .map(|(id, uuid, name)| RestoreGroup {
            id: *id,
            uuid: *uuid,
            name: name.clone(),
        })
        .collect())
}

pub async fn resolve_user_db_id(state: &AppState, user_uuid: &str) -> AppResult<i32> {
    let uid =
        Uuid::parse_str(user_uuid).map_err(|_| AppError::Validation("Invalid user uuid".into()))?;
    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {e}")))?;
    users::table
        .filter(users::uuid.eq(uid))
        .select(users::id)
        .first(&mut conn)
        .await
        .map_err(|e| match e {
            diesel::result::Error::NotFound => AppError::NotFound("User not found".into()),
            other => AppError::Database(other),
        })
}

pub async fn username_for_id(state: &AppState, user_id: i32) -> String {
    let Ok(mut conn) = state.db_pool.get().await else {
        return format!("user#{user_id}");
    };
    users::table
        .filter(users::id.eq(user_id))
        .select(users::username)
        .first::<String>(&mut conn)
        .await
        .unwrap_or_else(|_| format!("user#{user_id}"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn sod_constants_and_status_vocab() {
        use super::*;
        assert_eq!(STATUS_OPEN, "open");
        assert_eq!(STATUS_UNDER_REVIEW, "under_review");
        assert_eq!(STATUS_UPHELD, "upheld");
        assert_eq!(STATUS_OVERTURNED, "overturned");
        assert_eq!(OPEN_REASON_MIN, 10);
        assert_eq!(OPEN_REASON_MAX, 1000);
    }

    fn row(opened_by_id: i32, subject_user_id: i32) -> super::AccessContestation {
        super::AccessContestation {
            id: 1,
            uuid: uuid::Uuid::nil(),
            decision_id: "D-x".into(),
            session_uuid: uuid::Uuid::nil(),
            subject_user_id,
            status: super::STATUS_OPEN.into(),
            opened_by_id,
            opened_at: chrono::Utc::now(),
            open_reason: "r".into(),
            claimed_by_id: None,
            claimed_at: None,
            resolved_by_id: None,
            resolved_at: None,
            resolution_note: None,
            restore_group_id: None,
            restore_applied_at: None,
        }
    }

    /// The approver is excluded even when another user is recorded as the
    /// author: a wrong author can only over-exclude.
    #[test]
    fn the_approver_is_excluded_even_when_another_user_is_the_author() {
        use super::{authors_of, sod_refusal};
        let (author, approver, reviewer) = (10, 20, 30);
        let authors = authors_of(Some(author), None, Some(approver));
        let r = row(1, 2);
        assert!(sod_refusal(&r, author, "review", &authors).is_some());
        assert!(sod_refusal(&r, approver, "review", &authors).is_some());
        assert!(sod_refusal(&r, reviewer, "review", &authors).is_none());
        assert_eq!(authors_of(None, None, Some(approver)), vec![approver]);
        assert_eq!(authors_of(Some(author), None, None), vec![author]);
        assert_eq!(authors_of(Some(author), None, Some(author)), vec![author]);
        assert!(authors_of(None, None, None).is_empty());
        // The removal author and the cut's author are both excluded.
        let remover = 40;
        let both = authors_of(Some(author), Some(remover), Some(approver));
        assert!(sod_refusal(&r, remover, "review", &both).is_some());
        assert!(sod_refusal(&r, author, "review", &both).is_some());
        assert_eq!(authors_of(Some(author), Some(author), None), vec![author]);
    }

    /// Wire: every line of a contestation step (and its correction), as
    /// an auditor reads it; literals frozen.
    #[test]
    fn contestation_audit_lines_keep_their_wire_shape() {
        use super::*;
        let r = row(1, 2);
        let new_row = NewAccessContestation {
            uuid: uuid::Uuid::nil(),
            decision_id: "D-x".into(),
            session_uuid: uuid::Uuid::nil(),
            subject_user_id: 2,
            status: STATUS_OPEN.into(),
            opened_by_id: 1,
            open_reason: "r".into(),
        };
        let nil = uuid::Uuid::nil().to_string();
        assert_eq!(
            opened_audit_details(&new_row, false),
            serde_json::json!({"contestation_id": nil, "decision_id": "D-x",
                "session_id": nil, "status": "open", "applied": false})
        );
        assert_eq!(
            resolved_audit_details(&r, STATUS_OVERTURNED, &[7, 8], 30, true),
            serde_json::json!({"contestation_id": nil, "decision_id": "D-x",
                "session_id": nil, "status": "overturned", "restore_group_id": 7,
                "restore_group_ids": [7, 8], "resolved_by_id": 30, "applied": true})
        );
        assert_eq!(
            resolved_audit_details(&r, STATUS_UPHELD, &[], 30, false)["restore_group_id"],
            serde_json::Value::Null
        );
        assert_eq!(
            claim_change_details(&r, "claimed_not_applied", Some(3), None),
            serde_json::json!({"contestation_id": nil, "decision_id": "D-x",
                "change": "claimed_not_applied", "from_reviewer_id": 3,
                "to_reviewer_id": null})
        );
        let group = RestoreGroup {
            id: 7,
            uuid: uuid::Uuid::nil(),
            name: "g".into(),
        };
        assert_eq!(
            restore_audit_details(&r, &group, "m", false),
            serde_json::json!({"action": "contestation_restore_not_applied",
                "group": nil, "group_id": 7, "member": "m",
                "contestation_id": nil, "decision_id": "D-x", "applied": false})
        );
        assert_eq!(
            restore_audit_details(&r, &group, "m", true)["action"],
            "contestation_restore"
        );
        assert_eq!(
            CONTESTATION_AUDIT_REFUSED,
            "Nothing was changed: the audit log did not confirm this action. Try again."
        );
    }
}
