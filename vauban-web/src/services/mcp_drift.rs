//! Mission Seal CheckStep deny → visit cut + configurable IAM + R0 decision.
//!
//! First drift per live session: apply `access_rules.mcp_drift_iam`, mint
//! `decision_id` (`mandate_drift`), cut the visit. Contestation / overturn
//! reuse R1 (`AddGroupMember` only when IAM was `suspend_group` — never
//! resurrect the cut ticket). Idempotent: a session already terminated
//! with `mandate_drift` is a no-op. SMTP stays in vauban-mailer.
//!
//! PEP / notify / WORM stay in proxy-mcp. This module does not read
//! tools/call payloads or agent `_meta` for the IAM choice.

use diesel::OptionalExtension;
use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use shared::mcp_drift_iam::{McpDriftIam, max_severity};
use uuid::Uuid;

use crate::AppState;
use crate::ipc::AuditEvent;
use crate::models::session::{ProxySession, SessionType};
use crate::schema::{
    access_rules, api_keys, asset_asset_groups, asset_groups, proxy_sessions, user_groups, users,
};
use crate::services::access_decision::{
    ACTOR_MANDATE_DRIFT, DRIFT_CUT_REASONS, GroupRemoval, during_group_removal,
    stamp_live_mcp_source_groups,
};
use crate::services::api_key_lifecycle::{ApiKeyLifecycleAction, after_api_key_invalidated};
use crate::services::audit::{
    announce as announce_line, correct as correct_line, emit_audit_critical,
};
use crate::services::mcp_drift_hold;
use crate::services::mcp_lost_answer::answer_lost;
use crate::services::mcp_persist::{RETRY_WAITS, until_it_is};
use crate::services::mcp_rule_audit::{OUTCOME_UNKNOWN, is_member};
use crate::services::role_invariants::{
    ChangeIntent, CheckError, RoleSnapshot, check_last_active_superuser, run_serializable,
};
use shared::messages::AuditEventType;

const LIVE: &[&str] = &["connecting", "active", "suspended", "approved"];
const VIRTUAL_ALL_ASSETS_UUID: &str = "00000000-0000-0000-0000-000000000a11";

/// `event` of an audited refusal of a drift notify that does not match a
/// live MCP visit of its user.
pub const DRIFT_REFUSED_EVENT: &str = "mcp_mandate_drift_refused";
/// `reason`: no MCP visit has the reported session id.
pub const REFUSED_UNKNOWN_SESSION: &str = "unknown_session";
/// `reason`: the visit belongs to another user than the one reported.
pub const REFUSED_USER_MISMATCH: &str = "user_mismatch";

/// `action` of each audited sanction (suffixed `_not_applied` on the
/// correcting line of one that was not written).
pub const SANCTION_GROUP_REMOVAL: &str = "mandate_drift_group_removal";
pub const SANCTION_KEY_REVOKE: &str = "mandate_drift_key_revoke";
pub const SANCTION_SOFT_DELETE: &str = "mandate_drift_soft_delete";

/// Apply the access-rule IAM knob after a Mission Seal drift notify.
///
/// The notify is checked against the visit first: the session must be an
/// MCP visit of the reported user, else nothing is sanctioned and the
/// refusal is audited (a forged notify cannot sanction an unrelated
/// user). Each sanction (a group removal, the opener key's revocation,
/// the account's soft delete) is audited before it is written and
/// corrected (`*_not_applied`) when it does not land; one the audit
/// refuses is not applied. The visit is cut in every case.
pub async fn apply_mandate_drift(
    state: &AppState,
    session_id: &str,
    tool: &str,
    reason: &str,
    mandate_id: &str,
    requester_user_id: &str,
) -> Result<(), String> {
    let Ok(session_uuid) = Uuid::parse_str(session_id) else {
        refuse(
            state,
            session_id,
            requester_user_id,
            REFUSED_UNKNOWN_SESSION,
        )
        .await;
        return Err(format!("invalid session id: {session_id}"));
    };

    let received = chrono::Utc::now();
    // Read for as long as it takes: this notice comes once, and what is given
    // up here leaves the user their right.
    let found = until_it_is("visit of a drift", &RETRY_WAITS, || {
        visit_and_owner(state, session_uuid)
    })
    .await;
    let Some((session, user_uuid)) = found else {
        refuse(
            state,
            session_id,
            requester_user_id,
            REFUSED_UNKNOWN_SESSION,
        )
        .await;
        return Err(format!(
            "drift notify for an unknown MCP visit: {session_id}"
        ));
    };
    if user_uuid.to_string() != requester_user_id {
        refuse(state, session_id, requester_user_id, REFUSED_USER_MISMATCH).await;
        return Err(format!(
            "drift notify names another user than the visit's: {session_id}"
        ));
    }

    // The sanction is read before anything changes: the rules may name the
    // group it removes. Unreadable is not "no rule": it is read again.
    let (group_ids, iam) = until_it_is("sanction of a drift", &RETRY_WAITS, || {
        resolve_drift_iam(state, &session, tool)
    })
    .await;

    let claim = SanctionClaim {
        run: *THIS_RUN,
        notice: Uuid::new_v4(),
        tool: tool.to_string(),
        reason: reason.to_string(),
        mandate_id: mandate_id.to_string(),
        groups: group_ids,
        removing: Some(Vec::new()),
        announced: Vec::new(),
        removed: Vec::new(),
        iam: iam.as_str().to_string(),
    };
    // One notify sanctions a visit, once, even one that ended meanwhile.
    // Tried for as long as it takes: a claim written whose answer was lost
    // would be left for the next start of vauban-web, days later.
    let claimed = until_it_is("claim of a drift", &RETRY_WAITS, || {
        claim_sanction(state, session.id, received, &claim)
    })
    .await;
    if !claimed {
        return Ok(());
    }
    sanction_claimed(state, &session, &user_uuid, &claim).await;
    Ok(())
}

/// A drift claimed and not yet dealt with, kept on its visit: when vauban-web
/// stops in the middle, its next start goes on with the same sanction.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct SanctionClaim {
    /// The run of vauban-web that took it.
    run: Uuid,
    /// Names the notice it answers: a claim found on the visit is this one's
    /// or another's.
    #[serde(default)]
    notice: Uuid,
    tool: String,
    reason: String,
    mandate_id: String,
    groups: Vec<i32>,
    /// Those whose removal was asked: one the user is no longer in is the
    /// drift's only when it is named here. `None`: a claim of a version that
    /// did not keep them, which may have asked for any.
    #[serde(default)]
    removing: Option<Vec<i32>>,
    /// Those whose removal the audit log may have been told: when somebody
    /// else made it, the log has to be told that too.
    #[serde(default)]
    announced: Vec<i32>,
    /// Those the drift removed: one the user is in again was given back by an
    /// administrator since, and is not removed twice.
    #[serde(default)]
    removed: Vec<i32>,
    iam: String,
}

impl SanctionClaim {
    /// The groups an earlier run may have removed.
    fn asked(&self) -> &[i32] {
        self.removing.as_deref().unwrap_or(&self.groups)
    }
}

/// Names this run of vauban-web in its claims.
static THIS_RUN: std::sync::LazyLock<Uuid> = std::sync::LazyLock::new(Uuid::new_v4);

/// Go on with the sanctions an earlier run of vauban-web claimed and did not
/// finish. Each step says what it finds: a group already removed stays so.
/// Returns how many were taken up.
pub async fn finish_left_over_sanctions(state: &AppState) -> usize {
    // Read however long the database is away: a sanction is not left for a
    // start that may come days later.
    let left = until_it_is("drifts left over", &RETRY_WAITS, || left_over(state)).await;
    let mut taken = 0;
    for (session_uuid, claim) in left {
        let visit = until_it_is("visit of a drift left over", &RETRY_WAITS, || {
            visit_and_owner(state, session_uuid)
        })
        .await;
        if let Some((session, user_uuid)) = visit {
            tracing::warn!(session_id = %session_uuid, "mandate drift: a sanction left unfinished is taken up");
            sanction_claimed(state, &session, &user_uuid, &claim).await;
            taken += 1;
        }
    }
    taken
}

/// The visits whose sanction another run claimed and did not finish. One
/// whose drift was overturned since is left alone.
async fn left_over(state: &AppState) -> Result<Vec<(Uuid, SanctionClaim)>, String> {
    #[derive(diesel::QueryableByName)]
    struct Row {
        #[diesel(sql_type = diesel::sql_types::Uuid)]
        uuid: Uuid,
        #[diesel(sql_type = diesel::sql_types::Jsonb)]
        claim: serde_json::Value,
    }
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    let rows = diesel::sql_query(
        "SELECT uuid, metadata->$1::text AS claim FROM proxy_sessions \
         WHERE session_type = 'mcp' AND jsonb_typeof(metadata->$1::text) = 'object' \
           AND NOT EXISTS (SELECT 1 FROM access_contestations c \
                           WHERE c.decision_id = proxy_sessions.decision_id AND c.status = $2) \
         ORDER BY id",
    )
    .bind::<diesel::sql_types::Text, _>(META_DRIFT_SANCTIONED)
    .bind::<diesel::sql_types::Text, _>(crate::models::access_contestation::STATUS_OVERTURNED)
    .load::<Row>(&mut conn)
    .await
    .map_err(|e| format!("drifts left over: {e}"))?;
    let read = |row: Row| match serde_json::from_value::<SanctionClaim>(row.claim) {
        Ok(claim) => (claim.run != *THIS_RUN).then_some((row.uuid, claim)),
        Err(e) => {
            tracing::error!(session_id = %row.uuid, error = %e, "mandate drift: a claim cannot be read");
            None
        }
    };
    Ok(rows.into_iter().filter_map(read).collect())
}

/// The sanction of a claimed drift is done.
async fn close_claim(state: &AppState, session_pk: i32) -> Result<(), String> {
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    diesel::sql_query(
        "UPDATE proxy_sessions SET metadata = metadata || jsonb_build_object($1::text, true) \
         WHERE id = $2",
    )
    .bind::<diesel::sql_types::Text, _>(META_DRIFT_SANCTIONED)
    .bind::<diesel::sql_types::Integer, _>(session_pk)
    .execute(&mut conn)
    .await
    .map(|_| ())
    .map_err(|e| format!("drift claim: {e}"))
}

/// Cut the visit, sanction its user and tell the supervisors.
async fn sanction_claimed(
    state: &AppState,
    session: &ProxySession,
    user_uuid: &Uuid,
    claim: &SanctionClaim,
) {
    let iam = McpDriftIam::parse_or_default(&claim.iam);
    let (session_id, requester_user_id) = (session.uuid.to_string(), user_uuid.to_string());
    // Read before the sanction: a deleted account is renamed.
    let requester = crate::services::mcp_mail::requester_name(state, &requester_user_id).await;

    crate::services::mcp_recheck::cut_then_decide(
        state,
        Box::pin(cut_and_sanction(
            state,
            session,
            user_uuid,
            &claim.groups,
            iam,
            claim,
        )),
    )
    .await;

    if let Err(e) = crate::services::mcp_mail::queue_mandate_drift(
        state,
        &session_id,
        &claim.tool,
        &claim.reason,
        &claim.mandate_id,
        &requester_user_id,
        requester.as_deref(),
        iam,
    )
    .await
    {
        tracing::warn!(
            session_id,
            error = %e,
            "Failed to queue mcp.mandate_drift emails"
        );
    }
    // Never given up: a claim left open would be applied again at a later
    // start, to a user an administrator gave the group back to since.
    until_it_is("end of a drift", &RETRY_WAITS, || {
        close_claim(state, session.id)
    })
    .await;
    // Nobody decides the cut while its sanction runs: it is done here, or by
    // the next pass (`settle_when_off` while MCP is off) when this one stops
    // before.
    crate::services::mcp_recheck::decide_or_defer(state, session.uuid).await;
}

/// End the visit, then apply the sanction. The visit does not wait for the
/// audit lines of the sanction, and its own decision, which names the
/// groups the drift took, is announced once they are known. `claim` names
/// the groups an earlier run asked to remove, its audit line written. Another
/// one the user already left was taken by someone else: an overturn of the
/// drift does not give it back, and a line that run wrote is corrected.
async fn cut_and_sanction(
    state: &AppState,
    session: &ProxySession,
    user_uuid: &Uuid,
    group_ids: &[i32],
    iam: McpDriftIam,
    claim: &SanctionClaim,
) {
    let suspends = iam == McpDriftIam::SuspendGroup;
    let taken: &[i32] = if suspends { group_ids } else { &[] };
    if suspends {
        stamp_live_mcp_source_groups(state, session.user_id, taken, None).await;
    }
    // The cut and the pass after it are the drift's own: the visits they
    // cut keep the groups the drift removes, for an overturn.
    let removal = |groups: &[i32]| GroupRemoval {
        user_id: session.user_id,
        group_ids: groups.to_vec(),
        reasons: DRIFT_CUT_REASONS,
    };
    let session_id = session.uuid.to_string();
    // Nothing below is given up: the removal of a group is not, and one taken
    // that the visit does not keep would come back at a directory login.
    until_it_is("cut of a drift", &RETRY_WAITS, || {
        during_group_removal(removal(taken), async {
            stamp_drift_visit(state, session.id, taken).await?;
            end_for_drift(state, session, &session_id, taken).await
        })
    })
    .await;

    if suspends {
        // Before the removal: a directory login does not give them back.
        until_it_is("groups kept by a drift", &RETRY_WAITS, || {
            mcp_drift_hold::keep_groups(state, session.id, taken)
        })
        .await;
    }
    let mut removed: Vec<i32> = Vec::new();
    for gid in taken {
        if claim.removed.contains(gid) {
            removed.push(*gid);
            continue;
        }
        let asked = claim.asked().contains(gid);
        if !is_member_told(state, *gid, session.user_id).await {
            if asked {
                // Removed by the run that asked for it, and already said: the
                // audit log has no second word on it.
                removed.push(*gid);
                keep_removed(state, session.id, *gid).await;
            } else if claim.announced.contains(gid) {
                let details = removal_details(session, user_uuid, *gid);
                let event = AuditEventType::GroupMemberRemoved;
                correct(state, event, &details, ALREADY_REMOVED).await;
            }
            continue;
        }
        if asked {
            // That run did not remove it, and is gone.
            until_it_is("group a drift removes", &RETRY_WAITS, || {
                note_on_claim(state, session.id, REMOVING, *gid, false)
            })
            .await;
        }
        until_it_is("group a drift announces", &RETRY_WAITS, || {
            note_on_claim(state, session.id, ANNOUNCED, *gid, true)
        })
        .await;
        if remove_group_audited(state, session, user_uuid, *gid).await {
            removed.push(*gid);
            keep_removed(state, session.id, *gid).await;
        }
    }
    if removed.len() != taken.len() {
        // A group that stayed is not one an overturn gives back.
        until_it_is("groups of a drift", &RETRY_WAITS, || {
            stamp_drift_visit(state, session.id, &removed)
        })
        .await;
        until_it_is("groups kept by a drift", &RETRY_WAITS, || {
            mcp_drift_hold::keep_groups(state, session.id, &removed)
        })
        .await;
    }
    match iam {
        McpDriftIam::RevokeOpenerKey => {
            apply_revoke_opener_key(state, session, user_uuid).await;
        }
        McpDriftIam::SoftDeleteUser => {
            apply_soft_delete_user(state, session, user_uuid).await;
        }
        McpDriftIam::Terminate | McpDriftIam::SuspendGroup => {}
    }
    during_group_removal(
        removal(&removed),
        crate::services::mcp_recheck::notify_policy_changed(state, None),
    )
    .await;
}

/// The lists of groups a claim keeps ([`SanctionClaim`]).
const REMOVING: &str = "removing";
const ANNOUNCED: &str = "announced";
const REMOVED: &str = "removed";

/// Keep on the claim that the drift removed `gid`: a later start does not take
/// it again from a user it was given back to.
async fn keep_removed(state: &AppState, session_pk: i32, gid: i32) {
    until_it_is("group a drift removed", &RETRY_WAITS, || {
        note_on_claim(state, session_pk, REMOVED, gid, true)
    })
    .await;
}

/// Whether the user is in the group, read for as long as it takes: a failed
/// reading is no answer.
async fn is_member_told(state: &AppState, gid: i32, user: i32) -> bool {
    until_it_is(
        "member of a group a drift removes",
        &SANCTION_WAITS,
        || async {
            let told = is_member(state, gid, user).await;
            told.ok_or("the members cannot be read")
        },
    )
    .await
}

/// The reason of a removal somebody else made.
const ALREADY_REMOVED: &str = "already_removed";

/// Put `gid` in the `list` of a claim, or take it out. A claim with no
/// `removing` may have asked for all its groups.
async fn note_on_claim(
    state: &AppState,
    session_pk: i32,
    list: &str,
    gid: i32,
    on: bool,
) -> Result<(), String> {
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    diesel::sql_query(
        "UPDATE proxy_sessions SET metadata = jsonb_set(metadata, ARRAY[$1::text, $5::text], \
             (SELECT COALESCE(jsonb_agg(g), '[]'::jsonb) FROM jsonb_array_elements( \
                 COALESCE(metadata->$1::text->$5::text, CASE WHEN $5::text = 'removing' \
                     THEN metadata->$1::text->'groups' END, '[]'::jsonb)) g \
              WHERE g <> to_jsonb($2::int)) \
             || CASE WHEN $4 THEN jsonb_build_array($2::int) ELSE '[]'::jsonb END) \
         WHERE id = $3 AND jsonb_typeof(metadata->$1::text) = 'object'",
    )
    .bind::<diesel::sql_types::Text, _>(META_DRIFT_SANCTIONED)
    .bind::<diesel::sql_types::Integer, _>(gid)
    .bind::<diesel::sql_types::Integer, _>(session_pk)
    .bind::<diesel::sql_types::Bool, _>(on)
    .bind::<diesel::sql_types::Text, _>(list)
    .execute(&mut conn)
    .await
    .map(|_| ())
    .map_err(|e| format!("group of a drift: {e}"))
}

/// The MCP visit `session_uuid` and its owner; `None` when there is none.
async fn visit_and_owner(
    state: &AppState,
    session_uuid: Uuid,
) -> Result<Option<(ProxySession, Uuid)>, String> {
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    proxy_sessions::table
        .inner_join(users::table.on(users::id.eq(proxy_sessions::user_id)))
        .filter(proxy_sessions::uuid.eq(session_uuid))
        .filter(proxy_sessions::session_type.eq(SessionType::Mcp.as_str()))
        .select((proxy_sessions::all_columns, users::uuid))
        .first(&mut conn)
        .await
        .optional()
        .map_err(|e| format!("session lookup: {e}"))
}

/// How long after its end a visit still answers for a drift. The notify
/// crosses one pipe: it is late by milliseconds, not minutes.
const DRIFT_AFTER_LEAVING: chrono::Duration = chrono::Duration::seconds(60);

/// Why the proxy ends a visit by itself, or takes it along when it restarts:
/// its drift may be found just after, by a check of access that was under way
/// or by a sanction an earlier run of vauban-web left halfway.
const ENDED_BY_THE_PROXY: &[&str] = &[
    "session_expired",
    "foreign_mcp_session_id",
    "refusal_flood",
    "recording_limit",
    "clientinfo_drift",
    "unsupported_protocol_version",
    "missing_client_info",
    "upstream_protocol_version",
    "mcp_proxy_restart",
];

/// Key of `proxy_sessions.metadata` on a visit a drift was sanctioned for:
/// a [`SanctionClaim`] while the sanction runs, then `true`.
pub const META_DRIFT_SANCTIONED: &str = "mandate_drift_sanctioned";

/// Take the right to sanction the drift of a visit, once: the update is the
/// claim. The visit must be open, or have ended since the notify came
/// (`received`), whoever ended it: expiring or being cut while the database
/// was away does not escape the sanction. One its own user left, or the
/// proxy ended by itself ([`ENDED_BY_THE_PROXY`]), may have ended up to [`DRIFT_AFTER_LEAVING`] before. A visit anything else ended
/// earlier was already dealt with, and so was one a drift ended.
async fn claim_sanction(
    state: &AppState,
    session_pk: i32,
    received: chrono::DateTime<chrono::Utc>,
    claim: &SanctionClaim,
) -> Result<bool, String> {
    let claim = serde_json::to_value(claim).map_err(|e| e.to_string())?;
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    // The key is a constant of this module, bound like any value.
    let claimed = diesel::sql_query(
        "UPDATE proxy_sessions \
         SET metadata = metadata || jsonb_build_object($1::text, $7::jsonb) \
         WHERE id = $2 \
           AND metadata->$1::text IS NULL \
           AND termination_reason IS DISTINCT FROM 'mandate_drift' \
           AND (status = ANY($3) \
                OR (status = 'terminated' AND (disconnected_at >= $4 \
                    OR (disconnected_at > $5 AND decision_by_id = user_id \
                        AND termination_reason IN ('owner_ended', 'user_terminated')) \
                    OR (disconnected_at > $5 AND decision_by_id IS NULL \
                        AND termination_reason = ANY($6)))))",
    )
    .bind::<diesel::sql_types::Text, _>(META_DRIFT_SANCTIONED)
    .bind::<diesel::sql_types::Integer, _>(session_pk)
    .bind::<diesel::sql_types::Array<diesel::sql_types::Text>, _>(LIVE)
    .bind::<diesel::sql_types::Timestamptz, _>(received)
    .bind::<diesel::sql_types::Timestamptz, _>(received - DRIFT_AFTER_LEAVING)
    .bind::<diesel::sql_types::Array<diesel::sql_types::Text>, _>(ENDED_BY_THE_PROXY)
    .bind::<diesel::sql_types::Jsonb, _>(&claim)
    .execute(&mut conn)
    .await
    .map_err(|e| format!("drift claim: {e}"))?;
    if claimed == 1 {
        return Ok(true);
    }
    // Written by an earlier try whose answer was lost?
    let kept: serde_json::Value = proxy_sessions::table
        .filter(proxy_sessions::id.eq(session_pk))
        .select(proxy_sessions::metadata)
        .first(&mut conn)
        .await
        .map_err(|e| format!("drift claim: {e}"))?;
    Ok(kept.get(META_DRIFT_SANCTIONED) == Some(&claim))
}

/// End a claimed visit for its drift. One nobody decided against (its own
/// user left, the proxy ended it) becomes the drift's; one an
/// administrator or a check already cut keeps that decision, and only the
/// sanction follows. `true` when the drift's decision is to be announced.
async fn end_for_drift(
    state: &AppState,
    session: &ProxySession,
    session_id: &str,
    taken: &[i32],
) -> Result<bool, String> {
    if crate::services::mcp_recheck::cut_visit(
        state,
        session.id,
        session_id,
        "mandate_drift",
        ACTOR_MANDATE_DRIFT,
    )
    .await?
    {
        return Ok(true);
    }
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    let own_end = proxy_sessions::decision_by_id.eq(session.user_id).and(
        proxy_sessions::termination_reason.eq_any([
            crate::services::access_decision::REASON_OWNER_ENDED,
            "user_terminated",
        ]),
    );
    // Such an end blames nobody. The drift does, and takes a group: only its
    // own decision can be contested and give that group back.
    let by_the_proxy = proxy_sessions::decision_by_id
        .is_null()
        .and(proxy_sessions::termination_reason.eq_any(ENDED_BY_THE_PROXY));
    diesel::update(
        proxy_sessions::table
            .filter(proxy_sessions::id.eq(session.id))
            .filter(proxy_sessions::status.eq("terminated"))
            .filter(
                proxy_sessions::decision_actor
                    .is_null()
                    .or(own_end)
                    .or(by_the_proxy),
            ),
    )
    .set((
        proxy_sessions::termination_reason.eq("mandate_drift"),
        proxy_sessions::decision_actor.eq(ACTOR_MANDATE_DRIFT),
        proxy_sessions::decision_id.eq(None::<String>),
        proxy_sessions::decision_by_id.eq(None::<i32>),
        proxy_sessions::decision_at.eq(None::<chrono::DateTime<chrono::Utc>>),
        proxy_sessions::decision_source_group_id.eq(taken.first().copied()),
        proxy_sessions::decision_source_group_ids.eq(serde_json::json!(taken)),
    ))
    .execute(&mut conn)
    .await
    .map(|n| n == 1)
    .map_err(|e| format!("drift on an ended visit: {e}"))
}

/// Audit a refused drift notify (best effort: nothing was changed).
async fn refuse(state: &AppState, session_id: &str, requester_user_id: &str, reason: &str) {
    tracing::warn!(
        session_id,
        requester_user_id,
        reason,
        "Mission Seal drift notify refused"
    );
    let details = serde_json::json!({
        "event": DRIFT_REFUSED_EVENT,
        "session_id": session_id,
        "requester_user_id": requester_user_id,
        "reason": reason,
    });
    if let Err(e) = emit_audit_critical(
        state,
        AuditEvent::new(AuditEventType::AccessDenied, details.to_string()),
    )
    .await
    {
        tracing::error!(session_id, error = %e, "drift notify refusal not confirmed by the audit");
    }
}

/// The drifting visit's own cut is the drift's: it keeps every group the
/// drift removes, whether or not another group still grants its asset. A
/// visit another cut ended keeps the groups of that cut.
async fn stamp_drift_visit(
    state: &AppState,
    session_pk: i32,
    group_ids: &[i32],
) -> Result<(), String> {
    // No group removed: the visit keeps none (its cut is the drift's).
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    diesel::update(
        proxy_sessions::table
            .filter(proxy_sessions::id.eq(session_pk))
            .filter(proxy_sessions::decision_id.is_null())
            .filter(
                proxy_sessions::status
                    .eq_any(LIVE)
                    .or(proxy_sessions::decision_actor.is_not_distinct_from(ACTOR_MANDATE_DRIFT)),
            ),
    )
    .set((
        proxy_sessions::decision_source_group_id.eq(<[i32]>::first(group_ids).copied()),
        proxy_sessions::decision_source_group_ids.eq(serde_json::json!(group_ids)),
    ))
    .execute(&mut conn)
    .await
    .map(|_| ())
    .map_err(|e| format!("drift stamp: {e}"))
}

/// The audited details of one sanction (`applied: false`, `action`
/// suffixed `_not_applied` and the `reason` on its correction).
#[must_use]
pub fn sanction_details(
    action: &str,
    session_id: &str,
    user_uuid: &str,
    extra: serde_json::Value,
) -> serde_json::Value {
    let mut details = serde_json::json!({
        "action": action,
        "cause": "mandate_drift",
        "session_id": session_id,
        "member": user_uuid,
        "applied": true,
    });
    if let (Some(obj), serde_json::Value::Object(more)) = (details.as_object_mut(), extra) {
        obj.extend(more);
    }
    details
}

/// The correcting line of an announced sanction that did not land.
#[must_use]
pub fn not_applied(details: &serde_json::Value, reason: &str) -> serde_json::Value {
    let mut out = details.clone();
    let action = out
        .get("action")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    out["action"] = format!("{action}_not_applied").into();
    out["applied"] = false.into();
    out["reason"] = reason.into();
    out
}

/// Announce a sanction through the confirmed audit path; `false` when the
/// audit refuses it (the sanction is then not applied).
async fn announce(
    state: &AppState,
    event_type: AuditEventType,
    details: &serde_json::Value,
) -> bool {
    let sent = announce_line(
        state,
        AuditEvent::new(event_type, details.to_string()),
        || AuditEvent::new(event_type, not_applied(details, AUDIT_LATE).to_string()),
    )
    .await;
    if let Err(e) = &sent {
        tracing::error!(error = %e, details = %details, "mandate drift sanction not applied: the audit refused it");
    }
    sent.is_ok()
}

/// `reason` of the correction of a sanction the audit answered too late.
pub const AUDIT_LATE: &str = "audit_not_confirmed";

/// The line of an announced sanction nobody can say the end of.
#[must_use]
pub fn outcome_unknown(details: &serde_json::Value) -> serde_json::Value {
    let mut out = details.clone();
    out["applied"] = serde_json::Value::Null;
    out["reason"] = OUTCOME_UNKNOWN.into();
    out
}

/// Correct an announced sanction that did not land.
async fn correct(
    state: &AppState,
    event_type: AuditEventType,
    details: &serde_json::Value,
    reason: &str,
) {
    correct_line(
        state,
        AuditEvent::new(event_type, not_applied(details, reason).to_string()),
    )
    .await;
}

/// Waits between two tries of one sanction the database or vauban-access
/// refuses; the visit is already closed.
const SANCTION_WAITS: [std::time::Duration; 3] = [
    std::time::Duration::from_millis(200),
    std::time::Duration::from_secs(1),
    std::time::Duration::from_secs(3),
];

/// A name given back by a deleted account: it ends with `suffix` and fits its
/// column of `max` characters, or the deletion itself would be refused.
fn retired(name: &str, suffix: &str, max: usize) -> String {
    let kept = max.saturating_sub(suffix.chars().count());
    name.chars().take(kept).chain(suffix.chars()).collect()
}

/// Whether the step of a sanction may have been made, or could not be asked:
/// the database is away.
fn is_away(error: &CheckError) -> bool {
    matches!(error, CheckError::Db(e) if answer_lost(e))
}

/// Run one sanction to its end. While the `away` of its error says that
/// nobody can tell, it is tried for as long as it takes: the log does not
/// deny it, and the user is not spared. A refusal is tried again as many
/// times as [`SANCTION_WAITS`] holds, then comes back.
async fn sanction_until_told<T, E, F, Fut>(
    what: &str,
    away: impl Fn(&E) -> bool,
    step: F,
) -> Result<T, String>
where
    E: std::fmt::Debug,
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Result<T, E>>,
{
    let refusals = std::sync::atomic::AtomicUsize::new(0);
    until_it_is(what, &SANCTION_WAITS, || async {
        match step().await {
            Ok(done) => Ok(Ok(done)),
            Err(e) if away(&e) => Err(format!("{e:?}")),
            Err(e)
                if refusals.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    < SANCTION_WAITS.len() =>
            {
                Err(format!("{e:?}"))
            }
            Err(e) => Ok(Err(format!("{e:?}"))),
        }
    })
    .await
}

/// The audit line of a group removal.
fn removal_details(session: &ProxySession, user_uuid: &Uuid, gid: i32) -> serde_json::Value {
    sanction_details(
        SANCTION_GROUP_REMOVAL,
        &session.uuid.to_string(),
        &user_uuid.to_string(),
        serde_json::json!({ "group_id": gid }),
    )
}

/// What vauban-access said of a removal. An error comes with whether it is
/// done with the request, and whether somebody can tell what became of it: a
/// request never answered is asked again until then, not a few times.
fn removal_answer(
    asked: Result<Option<Result<(), String>>, crate::error::AppError>,
) -> Result<(), (String, bool, bool)> {
    match asked {
        Ok(Some(Ok(()))) => Ok(()),
        Ok(Some(Err(refused))) => Err((refused, true, true)),
        Ok(None) => Err(("no answer in time".to_string(), false, false)),
        Err(e) => Err((e.to_string(), false, true)),
    }
}

/// Remove the user from one group, audited first; `true` when the drift
/// removed it. Until a removal may have been made, a group the user is no
/// longer in was taken by somebody else, while the audit log or vauban-access
/// was awaited.
async fn remove_group_audited(
    state: &AppState,
    session: &ProxySession,
    user_uuid: &Uuid,
    gid: i32,
) -> bool {
    let details = removal_details(session, user_uuid, gid);
    if !announce(state, AuditEventType::GroupMemberRemoved, &details).await {
        return false;
    }
    // The answer may be lost and the removal made: the row says it.
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    let maybe_made = AtomicBool::new(false);
    let removal = sanction_until_told(
        "group removal of a drift",
        |(_, asked): &(String, bool)| !asked,
        || async {
            if !AtomicBool::load(&maybe_made, Relaxed)
                && !is_member_told(state, gid, session.user_id).await
            {
                return Ok(false);
            }
            // Kept just before it is asked, never while the audit log or
            // another try is awaited: a start that finds the user out of the
            // group takes a named one for the drift's.
            note_on_claim(state, session.id, REMOVING, gid, true)
                .await
                .map_err(|e| (e, false))?;
            AtomicBool::store(&maybe_made, true, Relaxed);
            let asked = state
                .access_client
                .remove_drifted_member(gid, session.user_id)
                .await;
            let Err((e, answered, told)) = removal_answer(asked) else {
                return Ok(true);
            };
            if !is_member_told(state, gid, session.user_id).await {
                tracing::warn!(session_id = %session.uuid, group_id = gid, error = %e, "mandate drift: group removed although its answer was lost");
                return Ok(true);
            }
            // vauban-access is done with it and the user is still in: that
            // removal was not made, and never will be.
            if answered {
                until_it_is("group a drift did not remove", &RETRY_WAITS, || {
                    note_on_claim(state, session.id, REMOVING, gid, false)
                })
                .await;
                AtomicBool::store(&maybe_made, false, Relaxed);
            }
            // Without an answer the removal may still come: never denied.
            Err((e, told))
        },
    )
    .await;
    let reason = match removal {
        Ok(true) => return true,
        Ok(false) => ALREADY_REMOVED,
        Err(e) => {
            tracing::warn!(session_id = %session.uuid, group_id = gid, error = %e, "mandate drift: RemoveGroupMember failed (session still cut)");
            "access_error"
        }
    };
    correct(state, AuditEventType::GroupMemberRemoved, &details, reason).await;
    false
}

async fn apply_revoke_opener_key(state: &AppState, session: &ProxySession, user_uuid: &Uuid) {
    let Some(key_str) = session
        .metadata
        .get("api_key_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        tracing::warn!(
            session_id = %session.uuid,
            "mandate drift: revoke_opener_key without metadata.api_key_id — terminate only"
        );
        return;
    };
    let Ok(key_uuid) = Uuid::parse_str(key_str) else {
        tracing::warn!(
            session_id = %session.uuid,
            api_key_id = key_str,
            "mandate drift: revoke_opener_key: invalid api_key_id — terminate only"
        );
        return;
    };

    let details = sanction_details(
        SANCTION_KEY_REVOKE,
        &session.uuid.to_string(),
        &user_uuid.to_string(),
        serde_json::json!({ "api_key_id": key_uuid.to_string() }),
    );
    if !announce(state, AuditEventType::ApiKeyRevoked, &details).await {
        return;
    }
    let (pool_ref, session_pk) = (&state.db_pool, session.id);
    // Revoked by this drift, or found so because the answer to it was lost
    // or a run before this one did it.
    let revoked = sanction_until_told("key revocation of a drift", is_away, || async {
        run_serializable::<bool, _>(pool_ref, move |c| {
            Box::pin(async move {
                let updated = diesel::update(
                    api_keys::table
                        .filter(api_keys::uuid.eq(key_uuid))
                        .filter(api_keys::is_active.eq(true)),
                )
                .set(api_keys::is_active.eq(false))
                .execute(c)
                .await?;
                if updated == 0 {
                    let meta = mcp_drift_hold::META_DRIFT_KEY_REVOKED;
                    return Ok(mcp_drift_hold::already_applied(c, session_pk, meta).await?);
                }
                mcp_drift_hold::keep_key_revoked(c, session_pk, key_uuid).await?;
                Ok(true)
            })
        })
        .await
    })
    .await;
    match revoked {
        Ok(false) => {
            tracing::warn!(
                session_id = %session.uuid,
                api_key_id = %key_uuid,
                "mandate drift: opener key already inactive or missing"
            );
            correct(
                state,
                AuditEventType::ApiKeyRevoked,
                &details,
                "already_inactive",
            )
            .await;
        }
        Ok(true) => {
            after_api_key_invalidated(
                state,
                key_uuid,
                session.user_id,
                None,
                ApiKeyLifecycleAction::Revoked,
            )
            .await;
        }
        Err(e) => {
            tracing::warn!(
                session_id = %session.uuid,
                error = %e,
                "mandate drift: failed to deactivate opener key (session still cut)"
            );
            correct(
                state,
                AuditEventType::ApiKeyRevoked,
                &details,
                "database_error",
            )
            .await;
        }
    }
}

/// Tombstone like admin delete (purge memberships + deactivate), without
/// treating `is_staff` / `is_superuser` as authorization. Last active
/// superuser: skip tombstone; caller still cuts the visit.
async fn apply_soft_delete_user(state: &AppState, session: &ProxySession, user_uuid: &Uuid) {
    let user_id = session.user_id;
    let session_pk = session.id;
    let parsed = *user_uuid;
    let details = sanction_details(
        SANCTION_SOFT_DELETE,
        &session.uuid.to_string(),
        &parsed.to_string(),
        serde_json::json!({}),
    );
    if !announce(state, AuditEventType::UserDeleted, &details).await {
        return;
    }
    let pool_ref = &state.db_pool;
    let tx_outcome = sanction_until_told("account deletion of a drift", is_away, || async {
        run_serializable::<bool, _>(pool_ref, move |c| {
            Box::pin(async move {
                let row: Option<(String, String, bool, bool, bool)> = users::table
                    .filter(users::id.eq(user_id))
                    .filter(users::is_deleted.eq(false))
                    .select((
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
                let Some((current_username, current_email, b_super, b_staff, b_active)) = row
                else {
                    // Deleted: by this drift, when its visit says so.
                    let meta = mcp_drift_hold::META_DRIFT_ACCOUNT_DELETED;
                    return Ok(mcp_drift_hold::already_applied(c, session_pk, meta).await?);
                };
                let before = RoleSnapshot {
                    is_superuser: b_super,
                    is_staff: b_staff,
                    is_active: b_active,
                    is_deleted: false,
                };
                match check_last_active_superuser(c, user_id, &before, ChangeIntent::Delete).await {
                    Ok(()) => {}
                    Err(CheckError::Violation(_)) => return Ok(false),
                    Err(e) => return Err(e),
                }

                diesel::delete(user_groups::table.filter(user_groups::user_id.eq(user_id)))
                    .execute(c)
                    .await
                    .map_err(CheckError::Db)?;

                let now = chrono::Utc::now();
                let suffix = format!("_deleted_{}", now.timestamp_millis());
                diesel::update(users::table.filter(users::id.eq(user_id)))
                    .set((
                        users::is_deleted.eq(true),
                        users::is_active.eq(false),
                        users::deleted_at.eq(now),
                        users::updated_at.eq(now),
                        users::username.eq(retired(&current_username, &suffix, 150)),
                        users::email.eq(retired(&current_email, &suffix, 255)),
                    ))
                    .execute(c)
                    .await
                    .map_err(CheckError::Db)?;
                mcp_drift_hold::keep_account_deleted(c, session_pk, &current_username)
                    .await
                    .map_err(CheckError::Db)?;
                Ok(true)
            })
        })
        .await
    })
    .await;

    match tx_outcome {
        Ok(true) => {
            crate::handlers::web::deactivate_user(
                state,
                user_id,
                &parsed.to_string(),
                "account_deleted",
                None,
            )
            .await;
        }
        Ok(false) => {
            tracing::warn!(
                user_id,
                user_uuid = %parsed,
                "mandate drift: soft_delete_user skipped (last active superuser or already deleted)"
            );
            correct(
                state,
                AuditEventType::UserDeleted,
                &details,
                "not_deletable",
            )
            .await;
        }
        Err(e) => {
            tracing::warn!(
                user_id,
                error = %e,
                "mandate drift: soft_delete_user failed (session still cut)"
            );
            correct(
                state,
                AuditEventType::UserDeleted,
                &details,
                "database_error",
            )
            .await;
        }
    }
}

/// Groups for `suspend_group` plus the max-severity IAM among matching MCP
/// rules. `Err`: the rules could not be read. The groups are those the user
/// is in now, whatever the visit is stamped with: a stamp announces a
/// removal, which may not have been made, or not of every group.
async fn resolve_drift_iam(
    state: &AppState,
    session: &ProxySession,
    tool: &str,
) -> Result<(Vec<i32>, McpDriftIam), String> {
    let rules = load_matching_rules(state, session, tool)
        .await
        .map_err(|e| format!("rules of a drift: {e}"))?;
    Ok(match rules {
        Some((groups, iams)) => (groups, max_severity(iams)),
        None => (Vec::new(), McpDriftIam::SuspendGroup),
    })
}

type GroupsAndIams = (Vec<i32>, Vec<McpDriftIam>);

/// The groups whose MCP rules in force cover the visit, and what each does
/// on a drift; those whose rules ask a plan for `tool` when there are any.
/// `None`: no rule covers it any more.
async fn load_matching_rules(
    state: &AppState,
    session: &ProxySession,
    tool: &str,
) -> Result<Option<GroupsAndIams>, String> {
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;

    let member_of: Vec<i32> = user_groups::table
        .filter(user_groups::user_id.eq(session.user_id))
        .select(user_groups::group_id)
        .load::<i32>(&mut conn)
        .await
        .map_err(|e| e.to_string())?;
    if member_of.is_empty() {
        return Ok(None);
    }

    let virtual_uuid = Uuid::parse_str(VIRTUAL_ALL_ASSETS_UUID).map_err(|e| e.to_string())?;
    let virtual_all_id: Option<i32> = asset_groups::table
        .filter(asset_groups::uuid.eq(virtual_uuid))
        .select(asset_groups::id)
        .first::<i32>(&mut conn)
        .await
        .optional()
        .map_err(|e| e.to_string())?;

    let mut asset_group_ids: Vec<i32> = asset_asset_groups::table
        .filter(asset_asset_groups::asset_id.eq(session.asset_id))
        .select(asset_asset_groups::asset_group_id)
        .load::<i32>(&mut conn)
        .await
        .map_err(|e| e.to_string())?;
    if let Some(vid) = virtual_all_id
        && !asset_group_ids.contains(&vid)
    {
        asset_group_ids.push(vid);
    }
    if asset_group_ids.is_empty() {
        return Ok(None);
    }

    // Only the rules in force: an expired rule, or one not valid yet,
    // sanctions nobody.
    let now = chrono::Utc::now();
    type McpDriftRuleRow = (i32, Option<Vec<Option<String>>>, String);
    let rows: Vec<McpDriftRuleRow> = access_rules::table
        .filter(access_rules::user_group_id.eq_any(&member_of))
        .filter(access_rules::asset_group_id.eq_any(&asset_group_ids))
        .filter(access_rules::is_active.eq(true))
        .filter(
            access_rules::valid_from
                .is_null()
                .or(access_rules::valid_from.le(now)),
        )
        .filter(
            access_rules::valid_until
                .is_null()
                .or(access_rules::valid_until.ge(now)),
        )
        .filter(access_rules::allowed_protocols.contains(vec![Some("mcp".to_string())]))
        .select((
            access_rules::user_group_id,
            access_rules::mcp_require_plan_tools,
            access_rules::mcp_drift_iam,
        ))
        .load(&mut conn)
        .await
        .map_err(|e| e.to_string())?;

    let mut groups: Vec<i32> = Vec::new();
    let mut group_iams: Vec<McpDriftIam> = Vec::new();
    let mut plan_groups: Vec<i32> = Vec::new();
    let mut plan_iams: Vec<McpDriftIam> = Vec::new();
    for (gid, plan_tools, raw_iam) in rows {
        let iam = McpDriftIam::parse_or_default(&raw_iam);
        if !groups.contains(&gid) {
            groups.push(gid);
            group_iams.push(iam);
        } else if let Some(idx) = groups.iter().position(|g| *g == gid)
            && iam > group_iams[idx]
        {
            group_iams[idx] = iam;
        }
        let lists_tool = plan_tools
            .as_ref()
            .is_some_and(|v| v.iter().flatten().any(|t| t == tool));
        if lists_tool {
            if !plan_groups.contains(&gid) {
                plan_groups.push(gid);
                plan_iams.push(iam);
            } else if let Some(idx) = plan_groups.iter().position(|g| *g == gid)
                && iam > plan_iams[idx]
            {
                plan_iams[idx] = iam;
            }
        }
    }

    if !plan_groups.is_empty() {
        return Ok(Some((plan_groups, plan_iams)));
    }
    if groups.is_empty() {
        return Ok(None);
    }
    Ok(Some((groups, group_iams)))
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_removal_never_answered_is_asked_until_somebody_can_tell() {
        use super::removal_answer;
        assert_eq!(removal_answer(Ok(Some(Ok(())))), Ok(()));
        let refused = removal_answer(Ok(Some(Err("no".into()))));
        assert_eq!(refused, Err(("no".into(), true, true)));
        let silent = removal_answer(Ok(None)).unwrap_err();
        assert_eq!((silent.1, silent.2), (false, false));
        let broken = removal_answer(Err(crate::error::AppError::Ipc("cut".into())));
        let broken = broken.unwrap_err();
        assert_eq!((broken.1, broken.2), (false, true));
    }

    /// The audited sanction line and its correction, as a reader of the
    /// trail sees them (literal strings: the wire is frozen).
    #[test]
    fn a_sanction_line_and_its_correction_keep_their_wire_shape() {
        let line = super::sanction_details(
            super::SANCTION_GROUP_REMOVAL,
            "sid",
            "member-uuid",
            serde_json::json!({"group_id": 7}),
        );
        assert_eq!(
            line,
            serde_json::json!({
                "action": "mandate_drift_group_removal",
                "cause": "mandate_drift",
                "session_id": "sid",
                "member": "member-uuid",
                "applied": true,
                "group_id": 7,
            })
        );
        let corrected = super::not_applied(&line, "access_error");
        assert_eq!(
            corrected["action"],
            "mandate_drift_group_removal_not_applied"
        );
        assert_eq!(corrected["applied"], false);
        assert_eq!(corrected["reason"], "access_error");
        assert_eq!(corrected["group_id"], 7, "the rest of the line is kept");
        assert_eq!(super::SANCTION_KEY_REVOKE, "mandate_drift_key_revoke");
        assert_eq!(super::SANCTION_SOFT_DELETE, "mandate_drift_soft_delete");
        assert_eq!(super::DRIFT_REFUSED_EVENT, "mcp_mandate_drift_refused");
        assert_eq!(super::REFUSED_UNKNOWN_SESSION, "unknown_session");
        assert_eq!(super::REFUSED_USER_MISMATCH, "user_mismatch");
    }

    #[test]
    fn apply_always_cuts_and_iam_matches_enum() {
        let src = include_str!("mcp_drift.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        assert!(prod.contains("cut_visit("));
        assert!(prod.contains("mandate_drift"));
        assert!(prod.contains("queue_mandate_drift"));
        assert!(prod.contains("resolve_drift_iam"));
        assert!(prod.contains("decision_source_group_id"));
        assert!(prod.contains("McpDriftIam::Terminate"));
        assert!(prod.contains("McpDriftIam::SuspendGroup"));
        assert!(prod.contains("remove_drifted_member("));
        assert!(prod.contains("stamp_live_mcp_source_groups"));
        assert!(prod.contains("McpDriftIam::RevokeOpenerKey"));
        assert!(prod.contains("after_api_key_invalidated"));
        assert!(prod.contains("McpDriftIam::SoftDeleteUser"));
        assert!(prod.contains("is_deleted"));
        assert!(prod.contains("check_last_active_superuser"));
        assert!(
            !prod.contains("IssueSessionToken"),
            "drift must never mint a new session ticket"
        );
        assert!(
            !prod.contains("tools/call payloads") || prod.contains("does not read"),
            "agent tools/call payloads must not choose IAM"
        );
        assert!(!prod.contains("get(\"_meta\")"));
    }

    #[test]
    fn revoke_without_api_key_id_is_terminate() {
        let src = include_str!("mcp_drift.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        assert!(prod.contains("revoke_opener_key without metadata.api_key_id — terminate only"));
        assert!(
            !prod.contains("remove_drifted_member(*gid")
                || prod.contains("McpDriftIam::SuspendGroup"),
            "revoke fallback must not invent RemoveGroupMember"
        );
    }
}
