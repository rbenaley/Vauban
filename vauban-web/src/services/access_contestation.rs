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
use crate::services::audit::{announce, correct};
use crate::services::list_filters::{PageWindow, paginate};
use crate::services::mcp_lost_answer::{Fate, Seen, answer_lost_in, fate};
use crate::services::mcp_rule_audit::joined;
use chrono::Utc;
use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use shared::messages::AuditEventType;
use uuid::Uuid;

const OPEN_REASON_MIN: usize = 10;
const OPEN_REASON_MAX: usize = 1000;
/// Longest note of a decision, in characters.
pub const RESOLUTION_NOTE_MAX: usize = 1000;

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

/// A connection for one read or one write: none is held while a step waits
/// for the audit.
async fn db(state: &AppState) -> AppResult<crate::db::DbConnection> {
    state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {e}")))
}

/// The contestation `uuid` and the authors of the decision it contests.
async fn row_and_authors(
    state: &AppState,
    uuid: Uuid,
) -> AppResult<(AccessContestation, Vec<i32>)> {
    let mut conn = db(state).await?;
    let row: AccessContestation = access_contestations::table
        .filter(access_contestations::uuid.eq(uuid))
        .first(&mut conn)
        .await
        .map_err(|e| match e {
            diesel::result::Error::NotFound => AppError::NotFound("Contestation not found".into()),
            other => AppError::Database(other),
        })?;
    let authors = decision_authors(&mut conn, row.session_uuid).await?;
    Ok((row, authors))
}

/// Refusal to review a decision whose author is not known by now: it may be
/// the reviewer.
pub const AUTHOR_UNKNOWN: &str =
    "Who made this decision cannot be read: nobody may review it for now. Try again later";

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
    let len = reason.chars().count();
    if !(OPEN_REASON_MIN..=OPEN_REASON_MAX).contains(&len) {
        return Err(AppError::Validation(format!(
            "Contestation reason must be {OPEN_REASON_MIN}..{OPEN_REASON_MAX} characters"
        )));
    }
    // The background check's reason, and an administrator's or a drift's.
    if matches!(
        session.termination_reason.as_deref(),
        Some("user_deleted" | "account_deleted")
    ) {
        return Err(AppError::Validation(
            "Account revocation cannot be overturned via contestation — contact an administrator"
                .into(),
        ));
    }

    let existing: Option<String> = access_contestations::table
        .filter(access_contestations::decision_id.eq(decision_id))
        .select(access_contestations::status)
        .first(&mut db(state).await?)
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
    announce(state, event(true), || event(false))
        .await
        .map_err(audit_refused)?;

    let created = async {
        diesel::insert_into(access_contestations::table)
            .values(&row)
            .get_result::<AccessContestation>(&mut db(state).await?)
            .await
            .map_err(|e| match e {
                diesel::result::Error::DatabaseError(
                    diesel::result::DatabaseErrorKind::UniqueViolation,
                    _,
                ) => already_contested(STATUS_OPEN),
                e => AppError::Database(e),
            })
    }
    .await;
    let Err(e) = created else {
        return created;
    };
    // Announced but not written: the audit says so.
    match row_after(state, &e, row.uuid, None, |_| true).await {
        Fate::Made(made) => return Ok(made),
        Fate::NotMade => correct(state, event(false)).await,
        Fate::Unknown => correct(state, in_doubt(event(true))).await,
    }
    Err(e)
}

/// What became of a step on the row `uuid` that ended with `error`: made when
/// the row is as the step `left` it, not made when it is as `before` it.
async fn row_after(
    state: &AppState,
    error: &AppError,
    uuid: Uuid,
    before: Option<&AccessContestation>,
    left: impl Fn(&AccessContestation) -> bool,
) -> Fate<AccessContestation> {
    let read = || async {
        let found = access_contestations::table
            .filter(access_contestations::uuid.eq(uuid))
            .first::<AccessContestation>(&mut db(state).await.map_err(|e| e.to_string())?)
            .await
            .optional()
            .map_err(|e| e.to_string())?;
        let step = |row: &AccessContestation| {
            (
                row.status.clone(),
                row.claimed_by_id,
                row.claimed_at,
                row.resolved_by_id,
            )
        };
        Ok(match found {
            Some(row) if left(&row) => Seen::Made(row),
            now if now.as_ref().map(step) == before.map(step) => Seen::Before,
            _ => Seen::Other,
        })
    };
    fate("contestation step", answer_lost_in(error), read).await
}

/// The line of a step that nobody can tell was made.
fn in_doubt(line: AuditEvent) -> AuditEvent {
    let details = serde_json::from_str(&line.details).unwrap_or_default();
    AuditEvent {
        details: crate::services::mcp_drift::outcome_unknown(&details).to_string(),
        ..line
    }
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
    let (row, authors) = row_and_authors(state, contestation_uuid).await?;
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
    let updated: AppResult<Option<AccessContestation>> = async {
        diesel::update(
            access_contestations::table
                .filter(access_contestations::id.eq(row.id))
                .filter(access_contestations::status.eq(STATUS_OPEN)),
        )
        .set((
            access_contestations::status.eq(STATUS_UNDER_REVIEW),
            access_contestations::claimed_by_id.eq(actor_user_id),
            access_contestations::claimed_at.eq(now),
        ))
        .get_result(&mut db(state).await?)
        .await
        .optional()
        .map_err(AppError::Database)
    }
    .await;
    match updated {
        Ok(Some(claimed)) => Ok(claimed),
        other => {
            let (from, to) = (None, Some(actor_user_id));
            if let Some(made) = undo_claim_change(state, &row, "claimed", from, to, &other).await {
                return Ok(made);
            }
            other?;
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
    /// Groups the cut took away that were deleted since: nothing can give
    /// them back.
    pub gone: usize,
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
    let RestoreGroups { groups, gone } =
        resolve_restore_groups_for_session(state, &session).await?;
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
            gone,
        });
    }
    restore_groups(state, updated, &groups, gone, actor_user_id).await
}

/// Give the subject back every group of an overturn, one at a time, each
/// audited before it is written (`GroupMemberAdded`, like a membership
/// change on the groups page); a group the audit refuses is not given
/// back, and one whose write fails gets a correcting line
/// (`contestation_restore_not_applied`); both are named on the page. A lost
/// answer is not a failure: the membership is read again, and one that
/// cannot be read is said so (`contestation_restore_unknown`).
/// Re-eligibility only: the old session ticket is never resurrected.
async fn restore_groups(
    state: &AppState,
    updated: AccessContestation,
    groups: &[RestoreGroup],
    gone: usize,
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
    if subject_uuid.is_empty() || actor_uuid.is_empty() {
        // No line could say who gets what from whom.
        tracing::error!(contestation = %updated.uuid, "overturn: no group restored, its people cannot be read");
        return Ok(OverturnOutcome {
            row: updated,
            restored: Vec::new(),
            not_restored: groups.iter().map(|g| g.name.clone()).collect(),
            gone,
        });
    }
    let mut restored = Vec::new();
    let mut not_restored = Vec::new();
    // A right was given back, or may have been.
    let mut changed = false;
    for group in groups {
        let event = |applied: Option<bool>| {
            AuditEvent::new(
                AuditEventType::GroupMemberAdded,
                restore_audit_details(&updated, group, &subject_uuid, applied).to_string(),
            )
            .user(actor_uuid.clone())
            .session(updated.session_uuid.to_string())
        };
        if let Err(e) = announce(state, event(Some(true)), || event(Some(false))).await {
            tracing::error!(contestation = %updated.uuid, group_id = group.id, error = %e, "overturn: group not restored, the audit refused it");
            not_restored.push(group.name.clone());
            continue;
        }
        let subject = updated.subject_user_id;
        let added = state.access_client.add_group_member(group.id, subject);
        let made = match added.await {
            Ok(()) => Some(true),
            Err(e) => {
                let made = joined(state, group.id, subject).await;
                tracing::error!(contestation = %updated.uuid, group_id = group.id, error = %e, ?made, "overturn: group restore failed after its audit");
                made
            }
        };
        changed |= made != Some(false);
        if made == Some(true) {
            restored.push(group.name.clone());
        } else {
            correct(state, event(made)).await;
            not_restored.push(group.name.clone());
        }
    }
    if changed {
        crate::services::mcp_recheck::notify_policy_changed(state, Some(actor_user_id)).await;
    }
    if !not_restored.is_empty() {
        // Overturned, restore not applied: `restore_applied_at` stays
        // empty and the page says so.
        return Ok(OverturnOutcome {
            row: updated,
            restored,
            not_restored,
            gone,
        });
    }
    let row = note_restored(state, updated).await;
    Ok(OverturnOutcome {
        row,
        restored,
        not_restored,
        gone,
    })
}

/// How long the answer of an overturn waits for its last write.
const NOTED_WITHIN: std::time::Duration = std::time::Duration::from_secs(2);

/// Write that every group of an overturn is back. The groups are given
/// back and audited by now: a database that is away does not make the
/// overturn look refused, and the write is tried again on its own.
async fn note_restored(state: &AppState, mut row: AccessContestation) -> AccessContestation {
    let (state, id, at) = (state.clone(), row.id, Utc::now());
    row.restore_applied_at = Some(at);
    let noted = tokio::spawn(async move {
        super::mcp_persist::until_done(
            "restore of an overturn noted",
            &super::mcp_persist::RETRY_WAITS,
            || async {
                let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
                diesel::update(access_contestations::table.filter(access_contestations::id.eq(id)))
                    .set(access_contestations::restore_applied_at.eq(at))
                    .execute(&mut conn)
                    .await
                    .map_err(|e| e.to_string())
            },
        )
        .await
    });
    let _ = tokio::time::timeout(NOTED_WITHIN, noted).await;
    row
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
    applied: Option<bool>,
) -> serde_json::Value {
    let action = match applied {
        Some(true) => RESTORE_ACTION.to_string(),
        Some(false) => format!("{RESTORE_ACTION}_not_applied"),
        None => format!("{RESTORE_ACTION}_unknown"),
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
    if note.trim().chars().count() > RESOLUTION_NOTE_MAX {
        return Err(AppError::Validation(format!(
            "The note of a decision must be at most {RESOLUTION_NOTE_MAX} characters"
        )));
    }
    let (row, authors) = row_and_authors(state, contestation_uuid).await?;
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
            .first(&mut db(state).await?)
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
    announce(state, resolved_event(true), || resolved_event(false))
        .await
        .map_err(audit_refused)?;

    // Resolved only if, when the write lands, it is still in the queue
    // and unclaimed or claimed by this reviewer: a concurrent claim or
    // resolve by someone else wins, and this one changes nothing (its
    // announced decision is corrected).
    let updated: AppResult<Option<AccessContestation>> = async {
        diesel::update(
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
        .get_result(&mut db(state).await?)
        .await
        .optional()
        .map_err(AppError::Database)
    }
    .await;
    match updated {
        Ok(Some(updated)) => Ok(updated),
        other => {
            let line = match &other {
                Ok(_) => resolved_event(false),
                Err(e) => {
                    let left = |now: &AccessContestation| {
                        now.status == new_status && now.resolved_by_id == Some(actor_user_id)
                    };
                    match row_after(state, e, row.uuid, Some(&row), left).await {
                        Fate::Made(made) => return Ok(made),
                        Fate::NotMade => resolved_event(false),
                        Fate::Unknown => in_doubt(resolved_event(true)),
                    }
                }
            };
            correct(state, line).await;
            other?;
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
/// the visit's approver (`approved_by_id`), AND every administrator whose
/// change was underway when another pass cut it
/// ([`mcp_change::noted_on`](super::mcp_change::noted_on)), AND whoever revoked
/// the access grant it was opened under or changed its duration, as the
/// approval log has it, AND every administrator the cut could only name by
/// their UUID. The recorded author can be
/// wrong (a pass run for one change also cuts a visit that expired; a
/// decision minted before the column existed has none), so all are
/// excluded: a misattribution can only exclude one person too many, never
/// let the real author review. Separation of duties never falls back to
/// nobody while any is known.
pub fn authors_of(
    decision_by_id: Option<i32>,
    removal_by_id: Option<i32>,
    approved_by_id: Option<i32>,
    also_by: &[i32],
) -> Vec<i32> {
    let mut out: Vec<i32> = decision_by_id
        .into_iter()
        .chain(removal_by_id)
        .chain(approved_by_id)
        .chain(also_by.iter().copied())
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

async fn decision_authors(
    conn: &mut diesel_async::AsyncPgConnection,
    session_uuid: Uuid,
) -> AppResult<Vec<i32>> {
    type Row = (Option<i32>, Option<i32>, Option<i32>, serde_json::Value);
    let row: Option<Row> = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(session_uuid))
        .select((
            proxy_sessions::decision_by_id,
            proxy_sessions::decision_removal_by_id,
            proxy_sessions::approved_by_id,
            proxy_sessions::metadata,
        ))
        .first(conn)
        .await
        .optional()
        .map_err(AppError::Database)?;
    let Some((author, removal, approver, metadata)) = row else {
        return Ok(Vec::new());
    };
    let mut also = super::mcp_change::noted_on(&metadata);
    if let Some(grant) = super::mcp_session::NotedGrant::at_open(&metadata) {
        // Written with the change itself: there whatever answer was lost, and
        // whoever cut the visit for it.
        use crate::schema::approval_audit_log as log;
        let deciders: Vec<Option<i32>> = log::table
            .filter(log::session_uuid.eq(grant.uuid))
            .filter(log::decision.eq_any(["revoke", "update_duration"]))
            .select(log::actor_user_id)
            .load(conn)
            .await
            .map_err(AppError::Database)?;
        also.extend(deciders.into_iter().flatten());
    }
    also.extend(unread_authors_of(conn, &metadata).await?);
    Ok(authors_of(author, removal, approver, &also))
}

/// The authors a cut could only name by their UUID (the database gave no id
/// then). Refused while one of them is still not known: separation of duties
/// does not fall back to anybody.
async fn unread_authors_of(
    conn: &mut diesel_async::AsyncPgConnection,
    metadata: &serde_json::Value,
) -> AppResult<Vec<i32>> {
    let unknown = || AppError::Validation(AUTHOR_UNKNOWN.into());
    let mut noted = super::session_termination::unread_on(metadata).map_err(|()| unknown())?;
    noted.sort();
    noted.dedup();
    if noted.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<i32> = users::table
        .filter(users::uuid.eq_any(&noted))
        .select(users::id)
        .load(conn)
        .await
        .map_err(AppError::Database)?;
    if ids.len() < noted.len() {
        return Err(unknown());
    }
    Ok(ids)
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

fn claim_event(
    row: &AccessContestation,
    change: &str,
    from: Option<i32>,
    to: Option<i32>,
) -> AuditEvent {
    AuditEvent::new(
        AuditEventType::McpContestationClaimChanged,
        claim_change_details(row, change, from, to).to_string(),
    )
    .session(row.session_uuid.to_string())
}

/// The `change` of the line correcting `change`.
fn undone(change: &str) -> &'static str {
    match change {
        "claimed" => "claimed_not_applied",
        "expired" => "expired_not_applied",
        _ => "take_over_not_applied",
    }
}

/// Audit a change of claim through the confirmed path, before it is
/// written; `Err` (nothing to write) when the audit refuses it or does not
/// answer in time (then a correcting line follows).
async fn audit_claim_change(
    state: &AppState,
    row: &AccessContestation,
    change: &str,
    from: Option<i32>,
    to: Option<i32>,
) -> AppResult<()> {
    let undo = || claim_event(row, undone(change), to, from);
    announce(state, claim_event(row, change, from, to), undo)
        .await
        .map_err(|e| {
            tracing::error!(contestation = %row.uuid, change, error = %e, "claim change not confirmed by the audit");
            AppError::Validation(CONTESTATION_AUDIT_REFUSED.into())
        })
}

/// Correct an audited change of claim that did not land. One `ended` without
/// its answer may have: the row comes back when it did.
async fn undo_claim_change(
    state: &AppState,
    row: &AccessContestation,
    change: &str,
    from: Option<i32>,
    to: Option<i32>,
    ended: &AppResult<Option<AccessContestation>>,
) -> Option<AccessContestation> {
    let status = if to.is_some() {
        STATUS_UNDER_REVIEW
    } else {
        STATUS_OPEN
    };
    let left = |now: &AccessContestation| {
        now.status == status && now.claimed_by_id == to && now.claimed_at != row.claimed_at
    };
    let line = match ended {
        Ok(_) => claim_event(row, undone(change), to, from),
        Err(e) => match row_after(state, e, row.uuid, Some(row), left).await {
            Fate::Made(made) => return Some(made),
            Fate::NotMade => claim_event(row, undone(change), to, from),
            Fate::Unknown => in_doubt(claim_event(row, change, from, to)),
        },
    };
    correct(state, line).await;
    None
}

/// Put back in the queue every claim older than [`CLAIM_TIMEOUT_HOURS`]
/// at `now`, each audited. A claim resolved or taken over meanwhile is
/// left alone (the write names the claim it releases), and one the audit or
/// the database refuses waits for the next pass without holding back the
/// others. Returns the rows released.
pub async fn release_expired_claims(
    state: &AppState,
    now: chrono::DateTime<Utc>,
) -> AppResult<Vec<AccessContestation>> {
    let cutoff = now - chrono::Duration::hours(CLAIM_TIMEOUT_HOURS);
    let stale: Vec<AccessContestation> = access_contestations::table
        .filter(access_contestations::status.eq(STATUS_UNDER_REVIEW))
        .filter(access_contestations::claimed_at.lt(cutoff))
        .load(&mut db(state).await?)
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
        let back: AppResult<Option<AccessContestation>> = async {
            diesel::update(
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
            .get_result(&mut db(state).await?)
            .await
            .optional()
            .map_err(AppError::Database)
        }
        .await;
        match back {
            Ok(Some(back)) => released.push(back),
            other => {
                // Decided or taken over while the audit answered (or the
                // write failed): the log must not keep a release that did
                // not happen.
                let from = row.claimed_by_id;
                if let Some(made) =
                    undo_claim_change(state, &row, "expired", from, None, &other).await
                {
                    released.push(made);
                    continue;
                }
                // One the database refuses does not hold back the others:
                // the next pass tries it again.
                if let Err(e) = other {
                    tracing::error!(contestation = %row.uuid, error = %e, "expired claim not released");
                }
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
    let (row, authors) = row_and_authors(state, contestation_uuid).await?;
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
    let taken: AppResult<Option<AccessContestation>> = async {
        diesel::update(
            access_contestations::table
                .filter(access_contestations::id.eq(row.id))
                .filter(access_contestations::status.eq(STATUS_UNDER_REVIEW))
                .filter(access_contestations::claimed_by_id.eq(previous)),
        )
        .set((
            access_contestations::claimed_by_id.eq(admin_user_id),
            access_contestations::claimed_at.eq(Utc::now()),
        ))
        .get_result(&mut db(state).await?)
        .await
        .optional()
        .map_err(AppError::Database)
    }
    .await;
    match taken {
        Ok(Some(taken)) => Ok(taken),
        other => {
            // The claim changed while the line above waited for the audit
            // (or the write failed): the log must not keep a change of
            // claim that did not happen.
            let (from, to) = (Some(previous), Some(admin_user_id));
            if let Some(made) = undo_claim_change(state, &row, "taken_over", from, to, &other).await
            {
                return Ok(made);
            }
            other?;
            Err(not_claimed())
        }
    }
}

/// Load session by uuid for contest open.
pub async fn load_session_by_uuid(state: &AppState, session_uuid: Uuid) -> AppResult<ProxySession> {
    let mut conn = db(state).await?;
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
    let mut conn = db(state).await?;
    access_contestations::table
        .filter(access_contestations::uuid.eq(contestation_uuid))
        .first(&mut conn)
        .await
        .map_err(|e| match e {
            diesel::result::Error::NotFound => AppError::NotFound("Contestation not found".into()),
            other => AppError::Database(other),
        })
}

/// Contestations on one page of the reviewers' queue.
pub const QUEUE_PER_PAGE: usize = 50;

/// One page of the queue: those that wait for a decision first, the oldest
/// first, so that newer ones never push one out of sight; then the decided
/// ones, the latest first.
pub async fn queue_page(
    state: &AppState,
    page: i32,
) -> AppResult<(Vec<AccessContestation>, PageWindow)> {
    use diesel::dsl::case_when;
    let waits = || access_contestations::status.eq_any([STATUS_OPEN, STATUS_UNDER_REVIEW]);
    let mut conn = db(state).await?;
    let total: i64 = access_contestations::table
        .count()
        .get_result(&mut conn)
        .await
        .map_err(AppError::Database)?;
    let window = paginate(usize::try_from(total).unwrap_or(0), page, QUEUE_PER_PAGE);
    let rows = access_contestations::table
        .order((
            waits().desc(),
            case_when(waits(), access_contestations::opened_at.nullable()).asc(),
            access_contestations::opened_at.desc(),
            access_contestations::id.desc(),
        ))
        .limit(window.limit_i64())
        .offset(window.offset_i64())
        .load(&mut conn)
        .await
        .map_err(AppError::Database)?;
    Ok((rows, window))
}

/// Count open-queue items not opened by `exclude_opener_id` (SoD-aware badge).
pub async fn count_reviewable(state: &AppState, exclude_opener_id: Option<i32>) -> AppResult<i64> {
    let mut conn = db(state).await?;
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

/// A group an overturn gives back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreGroup {
    pub id: i32,
    pub uuid: Uuid,
    pub name: String,
}

/// The name of a group an overturn gave back, or that it no longer exists.
pub async fn group_label(state: &AppState, group_id: i32) -> String {
    let found = async {
        vauban_groups::table
            .filter(vauban_groups::id.eq(group_id))
            .select(vauban_groups::name)
            .first::<String>(&mut db(state).await?)
            .await
            .optional()
            .map_err(AppError::Database)
    }
    .await;
    match found {
        Ok(Some(name)) => name,
        Ok(None) => GROUP_GONE.to_string(),
        Err(e) => {
            tracing::error!(group_id, error = %e, "group of an overturn not read");
            format!("Group {group_id} (name not available now)")
        }
    }
}

/// Shown for a group an overturn gave back that was deleted since.
pub const GROUP_GONE: &str = "A group that no longer exists";

/// What an overturn gives back, and how many of the groups the cut took
/// away no longer exist.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestoreGroups {
    pub groups: Vec<RestoreGroup>,
    pub gone: usize,
}

/// What the page of an overturned contestation names: the groups the
/// subject has again, and, until every one was given back, those the subject
/// is not in now (or for which that cannot be read). One that no longer
/// exists is said so.
pub async fn restored_names(
    state: &AppState,
    row: &AccessContestation,
) -> (Option<String>, Option<String>) {
    let Some(first) = row.restore_group_id else {
        return (None, None);
    };
    let kept = async {
        let session = load_session_by_uuid(state, row.session_uuid).await?;
        resolve_restore_groups_for_session(state, &session).await
    };
    let kept = kept
        .await
        .inspect_err(|e| tracing::error!(contestation = %row.uuid, error = %e, "groups of an overturn not read"))
        .unwrap_or_default();
    let (mut back, mut missing) = (Vec::new(), Vec::new());
    if !kept.groups.iter().any(|group| group.id == first) {
        let label = group_label(state, first).await;
        let given = row.restore_applied_at.is_some() || label == GROUP_GONE;
        if given { &mut back } else { &mut missing }.push(label);
    }
    for group in kept.groups {
        let given = row.restore_applied_at.is_some()
            || super::mcp_rule_audit::is_member(state, group.id, row.subject_user_id).await
                == Some(true);
        if given { &mut back } else { &mut missing }.push(group.name);
    }
    let names = |list: Vec<String>| (!list.is_empty()).then(|| list.join(", "));
    (names(back), names(missing))
}

/// The groups an overturn of this visit's cut gives back: those the cut
/// kept on the visit (`decision_source_group_ids`, else the single
/// `decision_source_group_id`), which only a cut of a group removal does
/// ([`crate::services::access_decision::source_groups_for_cut`]). Never a
/// guess: a cut that kept no group (a tool disapproval, a termination, a
/// rule change...) gives none back, and a group deleted since is counted.
pub async fn resolve_restore_groups_for_session(
    state: &AppState,
    session: &ProxySession,
) -> AppResult<RestoreGroups> {
    let ids = crate::services::access_decision::stamped_group_ids(
        session.decision_source_group_ids.as_ref(),
        session.decision_source_group_id,
    );
    if ids.is_empty() {
        return Ok(RestoreGroups::default());
    }
    let mut conn = db(state).await?;
    let found: Vec<(i32, Uuid, String)> = vauban_groups::table
        .filter(vauban_groups::id.eq_any(&ids))
        .select((vauban_groups::id, vauban_groups::uuid, vauban_groups::name))
        .load(&mut conn)
        .await
        .map_err(AppError::Database)?;
    // In the stamped order (the first is the UI principal).
    let groups: Vec<RestoreGroup> = ids
        .iter()
        .filter_map(|id| found.iter().find(|g| g.0 == *id))
        .map(|(id, uuid, name)| RestoreGroup {
            id: *id,
            uuid: *uuid,
            name: name.clone(),
        })
        .collect();
    Ok(RestoreGroups {
        gone: ids.len() - groups.len(),
        groups,
    })
}

pub async fn resolve_user_db_id(state: &AppState, user_uuid: &str) -> AppResult<i32> {
    let uid =
        Uuid::parse_str(user_uuid).map_err(|_| AppError::Validation("Invalid user uuid".into()))?;
    let mut conn = db(state).await?;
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
        let authors = authors_of(Some(author), None, Some(approver), &[]);
        let r = row(1, 2);
        assert!(sod_refusal(&r, author, "review", &authors).is_some());
        assert!(sod_refusal(&r, approver, "review", &authors).is_some());
        assert!(sod_refusal(&r, reviewer, "review", &authors).is_none());
        assert_eq!(authors_of(None, None, Some(approver), &[]), vec![approver]);
        assert_eq!(authors_of(Some(author), None, None, &[]), vec![author]);
        assert_eq!(
            authors_of(Some(author), None, Some(author), &[]),
            vec![author]
        );
        assert!(authors_of(None, None, None, &[]).is_empty());
        // The removal author and the cut's author are both excluded.
        let remover = 40;
        let both = authors_of(Some(author), Some(remover), Some(approver), &[]);
        assert!(sod_refusal(&r, remover, "review", &both).is_some());
        assert!(sod_refusal(&r, author, "review", &both).is_some());
        assert_eq!(
            authors_of(Some(author), Some(author), None, &[]),
            vec![author]
        );
        // Those whose change was underway: all of them, each once.
        let all = authors_of(None, Some(remover), None, &[author, remover]);
        assert!(all.len() == 2 && all.contains(&author) && all.contains(&remover));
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
            restore_audit_details(&r, &group, "m", Some(false)),
            serde_json::json!({"action": "contestation_restore_not_applied",
                "group": nil, "group_id": 7, "member": "m",
                "contestation_id": nil, "decision_id": "D-x", "applied": false})
        );
        assert_eq!(
            restore_audit_details(&r, &group, "m", Some(true))["action"],
            "contestation_restore"
        );
        let unknown = restore_audit_details(&r, &group, "m", None);
        assert_eq!(unknown["action"], "contestation_restore_unknown");
        assert_eq!(unknown["applied"], serde_json::Value::Null);
        assert_eq!(
            CONTESTATION_AUDIT_REFUSED,
            "Nothing was changed: the audit log did not confirm this action. Try again."
        );
    }
}
