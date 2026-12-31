//! TRUSTED R0 — addressable access decisions for MCP session cuts.
//!
//! When a live MCP visit is terminated or restricted, mint a stable
//! `decision_id` (dossier number), persist it on `proxy_sessions`, and
//! emit a critical WORM `McpAccessDecision` event (`mcp_recheck`). Contestation (R1)
//! hangs off this id. A group removal stamps `decision_source_group_id(s)`
//! on the visits it takes the source of; only a cut of that removal keeps it.
//!
//! Machine codes stay in DB/WORM; UI uses [`reason_label`] / [`actor_label`].

use crate::AppState;
use crate::schema::proxy_sessions;
use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use uuid::Uuid;

/// Actor string for the MCP safety-net recheck loop.
pub const ACTOR_MCP_RECHECK: &str = "system:mcp_recheck";

/// Actor when `proxy-mcp` boots with empty hop-2 RAM.
pub const ACTOR_MCP_PROXY_RESTART: &str = "system:mcp_proxy_restart";

/// Actor for Mission Seal CheckStep drift (IAM suspension).
pub const ACTOR_MANDATE_DRIFT: &str = "system:mandate_drift";

/// Actor string for the shared terminate core (admin API, deactivate,
/// policy_recheck, JIT cascade, …).
pub const ACTOR_TERMINATE_LIVE: &str = "system:terminate_live_session";

/// Mint a stable, human-readable decision id (`D-<uuid>`).
#[must_use]
pub fn mint_decision_id() -> String {
    format!("D-{}", Uuid::new_v4())
}

/// Operator-facing label for a stored `termination_reason` code.
#[must_use]
pub fn reason_label(reason: &str) -> &'static str {
    match shared::access_rule_revoke::reason_code(reason) {
        Some(shared::access_rule_revoke::TOOL_DISAPPROVED) => {
            return "Session closed because an administrator disapproved one of its tools. Open a new session to continue.";
        }
        Some(_) => {
            return "Session closed because an access rule was changed. Open a new session to continue.";
        }
        None => {}
    }
    match reason {
        "user_terminated" => "Ended by an administrator or API call",
        REASON_OWNER_ENDED => "Ended by its own user",
        "account_deactivated" => "User account was deactivated",
        "user_deleted" | "account_deleted" => "User account was soft-deleted (revocation)",
        "user_inactive" => "User account is inactive",
        "session_expired" | "expired" => "Session reached its end time",
        "refusal_flood" => "Too many of its calls were refused (more than 100 in a minute)",
        "recording_limit" => "Its recording reached the size limit",
        "foreign_mcp_session_id" => {
            "A request named another session (Mcp-Session-Id): ended for safety"
        }
        "open_abandoned" => "Its client left before it received the session",
        "open_timeout" => "It took too long to open: closed before anyone used it",
        "open_not_confirmed" => {
            "Vauban could not confirm its opening: closed before anyone used it"
        }
        "clientinfo_drift" => "The client named itself differently mid-session: ended for safety",
        "missing_client_info" => "The client did not say who it is (clientInfo)",
        "unsupported_protocol_version" | "upstream_protocol_version" => {
            "The MCP server speaks no protocol version Vauban supports"
        }
        "api_key_expired" => "The API key that opened it reached its end date",
        "api_key_inactive" => "API key revoked or rotated (compromise response)",
        "asset_gone" => "Target asset is no longer available",
        "asset_deleted" => "Target asset was deleted by an administrator",
        "asset_reconfigured" => {
            "Target asset's address or certificate pin changed (open a new session)"
        }
        // By a group removal (IAM suspension), a rule or a grant.
        "access_revoked" => "Access was withdrawn: a group, a rule or an approval was taken away",
        "duration_reduced" => "The time allowed for it was made shorter than the time it had used",
        "user_disabled" => "User account was disabled",
        "mandate_drift" => "Mission Seal drift — visit cut (IAM per access rule)",
        "access_check_failed" => "Access could not be verified (session ended for safety)",
        "access_unreachable" => "Access service was unreachable (session ended for safety)",
        "no_tools_granted" => "No tools remain authorized for this session",
        "approval_now_required" => "Approval is now required mid-session",
        "mfa_now_required" => "MFA is now required mid-session",
        "mcp_proxy_restart" => "MCP proxy restarted (visit ticket is dead; open a new session)",
        "policy_update_failed" => "Policy update did not reach the MCP proxy",
        _ => "Session access ended",
    }
}

/// `termination_reason` of an MCP visit its own user ended, from the client
/// (which ends its visit when it stops) or the sessions page.
pub const REASON_OWNER_ENDED: &str = "owner_ended";

/// The visit's own user ended it: nobody decided anything against them, so
/// there is nothing to contest. `user_terminated` with that author is the
/// same end, as recorded before [`REASON_OWNER_ENDED`] existed.
#[must_use]
pub fn ended_by_its_user(reason: Option<&str>, decided_by: Option<i32>, owner: i32) -> bool {
    matches!(reason, Some(REASON_OWNER_ENDED | "user_terminated")) && decided_by == Some(owner)
}

/// Operator-facing label for a stored `decision_actor` code.
#[must_use]
pub fn actor_label(actor: &str) -> String {
    match actor {
        ACTOR_MCP_RECHECK => "Automatic access check".to_string(),
        ACTOR_MCP_PROXY_RESTART => "MCP proxy restart".to_string(),
        ACTOR_MANDATE_DRIFT => "Mission Seal drift (automatic)".to_string(),
        ACTOR_TERMINATE_LIVE => "Administrator or system action".to_string(),
        other if other.starts_with("user:") => "Named user action".to_string(),
        other if other.starts_with("system:") => "System".to_string(),
        other => other.to_string(),
    }
}

/// Stamp live MCP sessions for `user_id` with the group about to cause
/// (or that caused) an access cut. Call **before** the removal, and run
/// the policy pass that follows inside [`during_group_removal`], so the
/// cut that pass makes keeps the group for an overturn.
///
/// Only the visits that lose their source with the removal are stamped,
/// each with the removed groups whose own active MCP rules granted its
/// asset:
/// the group (what an overturn may give back) and `decided_by` (the
/// administrator removing the member, kept in `decision_removal_by_id`
/// for the contestation's separation of duties). A visit another group
/// of the user still grants, or that no removed group granted (its rule
/// ended some other way), is not that removal's cut and gets neither.
pub async fn stamp_live_mcp_source_group(
    state: &AppState,
    user_id: i32,
    group_id: i32,
    decided_by: Option<i32>,
) {
    stamp_live_mcp_source_groups(state, user_id, &[group_id], decided_by).await;
}

/// Live MCP visit states a group removal can cut.
const LIVE: [&str; 4] = ["connecting", "active", "suspended", "approved"];

/// The assets an active, currently valid MCP rule of one of `groups`
/// grants; `None` means every asset (a rule on the virtual "All assets"
/// group).
async fn mcp_rule_assets(
    conn: &mut diesel_async::AsyncPgConnection,
    groups: &[i32],
) -> QueryResult<Option<Vec<i32>>> {
    use crate::schema::{access_rules, asset_asset_groups};
    if groups.is_empty() {
        return Ok(Some(Vec::new()));
    }
    let now = chrono::Utc::now();
    let asset_groups: Vec<i32> = access_rules::table
        .filter(access_rules::user_group_id.eq_any(groups))
        .filter(access_rules::is_active.eq(true))
        .filter(access_rules::allowed_protocols.contains(vec![Some("mcp".to_string())]))
        .filter(
            access_rules::valid_from
                .is_null()
                .or(access_rules::valid_from.le(now)),
        )
        .filter(
            access_rules::valid_until
                .is_null()
                .or(access_rules::valid_until.gt(now)),
        )
        .select(access_rules::asset_group_id)
        .distinct()
        .load(conn)
        .await?;
    if asset_groups.contains(&crate::services::virtual_group::virtual_asset_group_id()) {
        return Ok(None);
    }
    asset_asset_groups::table
        .filter(asset_asset_groups::asset_group_id.eq_any(&asset_groups))
        .select(asset_asset_groups::asset_id)
        .distinct()
        .load(conn)
        .await
        .map(Some)
}

/// The assets the user still reaches over an active, currently valid MCP
/// rule of a group other than `removed`; `None` means every asset (a
/// kept rule on the virtual "All assets" group).
async fn assets_kept_after_removal(
    conn: &mut diesel_async::AsyncPgConnection,
    user_id: i32,
    removed: &[i32],
) -> QueryResult<Option<Vec<i32>>> {
    use crate::schema::user_groups;
    let kept_groups: Vec<i32> = user_groups::table
        .filter(user_groups::user_id.eq(user_id))
        .filter(user_groups::group_id.ne_all(removed))
        .select(user_groups::group_id)
        .load(conn)
        .await?;
    mcp_rule_assets(conn, &kept_groups).await
}

/// What a removal takes from each live visit: the removed groups whose own
/// active MCP rules grant the visit's asset, for the visits no kept group
/// grants. A visit no removed group granted is not the removal's cut (its
/// grant ended some other way) and is left out.
#[must_use]
pub fn groups_losing_each_visit(
    visits: &[(i32, i32)],
    kept: &[i32],
    granted: &[(i32, Option<Vec<i32>>)],
) -> Vec<(i32, Vec<i32>)> {
    visits
        .iter()
        .filter(|(_, asset)| !kept.contains(asset))
        .filter_map(|&(visit, asset)| {
            let groups: Vec<i32> = granted
                .iter()
                .filter(|(_, assets)| assets.as_ref().is_none_or(|a| a.contains(&asset)))
                .map(|(g, _)| *g)
                .collect();
            (!groups.is_empty()).then_some((visit, groups))
        })
        .collect()
}

/// How far back [`stamp_account_closer`] looks for a visit the periodic
/// check ended first: more than one of its passes.
const CLOSER_LOOKBACK_SECS: i64 = 120;

/// Note `closer`, the administrator who disables or deletes the account, on
/// its MCP visits, live or just ended: they are an author of whatever cut
/// follows and never judge its contestation, even when the periodic check
/// cuts the visit before the action itself does (that cut names nobody).
///
/// Called before the account is closed and again after it, for a visit
/// opened in between. An author another change left on the visit stays, and
/// the closer is noted beside them ([`mcp_change::CLOSED_BY`](super::mcp_change::CLOSED_BY)).
///
/// Gives the visits it noted, for [`forget_account_closer`].
pub async fn stamp_account_closer(
    state: &AppState,
    user_id: i32,
    closer: Option<i32>,
) -> Vec<uuid::Uuid> {
    let Some(closer) = closer else {
        return Vec::new();
    };
    let Ok(mut conn) = state.db_pool.get().await else {
        tracing::warn!(
            user_id,
            "account closer not noted on its MCP visits (no DB conn)"
        );
        return Vec::new();
    };
    let since = chrono::Utc::now() - chrono::Duration::seconds(CLOSER_LOOKBACK_SECS);
    let noted = diesel::update(
        proxy_sessions::table
            .filter(proxy_sessions::user_id.eq(user_id))
            .filter(proxy_sessions::session_type.eq("mcp"))
            .filter(proxy_sessions::decision_removal_by_id.is_null())
            .filter(
                proxy_sessions::status
                    .eq_any(LIVE)
                    .or(proxy_sessions::disconnected_at.ge(since)),
            ),
    )
    .set(proxy_sessions::decision_removal_by_id.eq(closer))
    .returning(proxy_sessions::uuid)
    .get_results(&mut conn)
    .await;
    let beside = diesel::sql_query(
        "UPDATE proxy_sessions SET metadata = metadata || jsonb_build_object($1::text, \
         COALESCE(metadata->$1, '[]'::jsonb) || to_jsonb($2::int)) \
         WHERE user_id = $3 AND session_type = 'mcp' AND decision_removal_by_id <> $2 \
         AND (status = ANY($4) OR disconnected_at >= $5) \
         AND NOT COALESCE(metadata->$1, '[]'::jsonb) @> to_jsonb($2::int) RETURNING uuid",
    )
    .bind::<diesel::sql_types::Text, _>(super::mcp_change::CLOSED_BY)
    .bind::<diesel::sql_types::Integer, _>(closer)
    .bind::<diesel::sql_types::Integer, _>(user_id)
    .bind::<diesel::sql_types::Array<diesel::sql_types::Text>, _>(LIVE.to_vec())
    .bind::<diesel::sql_types::Timestamptz, _>(since)
    .load::<Noted>(&mut conn)
    .await
    .map(|all| all.into_iter().map(|noted| noted.uuid));
    let mut all = Vec::new();
    for noted in [noted, beside.map(Iterator::collect)] {
        match noted {
            Ok(noted) => all.extend(noted),
            Err(e) => {
                tracing::warn!(user_id, error = %e, "account closer not noted on its MCP visits");
            }
        }
    }
    all
}

/// A visit an author was just noted on.
#[derive(diesel::QueryableByName)]
struct Noted {
    #[diesel(sql_type = diesel::sql_types::Uuid)]
    uuid: uuid::Uuid,
}

/// The database error of a change of an account that was refused; `None` when
/// a rule refused it.
#[must_use]
pub fn database_error(
    refused: &super::role_invariants::CheckError,
) -> Option<&diesel::result::Error> {
    match refused {
        super::role_invariants::CheckError::Db(e) => Some(e),
        super::role_invariants::CheckError::Violation(_) => None,
    }
}

/// The account was not closed: `closer` decided nothing about the visits
/// [`stamp_account_closer`] `noted`, and may judge them. Kept when `error`
/// leaves a doubt, and when the account is closed all the same: their other
/// request, sent at the same time, closed it.
pub async fn forget_account_closer(
    state: &AppState,
    noted: &[uuid::Uuid],
    closer: Option<i32>,
    error: Option<&diesel::result::Error>,
) {
    let in_doubt = error.is_some_and(crate::services::mcp_lost_answer::answer_lost);
    if noted.is_empty() || in_doubt {
        return;
    }
    let forgotten = async {
        use crate::schema::users;
        let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
        let open = users::table
            .filter(users::is_active.eq(true))
            .filter(users::is_deleted.eq(false))
            .select(users::id);
        diesel::update(
            proxy_sessions::table
                .filter(proxy_sessions::uuid.eq_any(noted))
                .filter(proxy_sessions::user_id.eq_any(open))
                .filter(proxy_sessions::decision_removal_by_id.is_not_distinct_from(closer)),
        )
        .set(proxy_sessions::decision_removal_by_id.eq(None::<i32>))
        .execute(&mut conn)
        .await
        .map_err(|e| e.to_string())?;
        diesel::sql_query(
            "UPDATE proxy_sessions v SET metadata = metadata || jsonb_build_object($1::text, \
             (SELECT COALESCE(jsonb_agg(by), '[]'::jsonb) \
              FROM jsonb_array_elements(metadata->$1) by WHERE by <> to_jsonb($2::int))) \
             FROM users u WHERE u.id = v.user_id AND u.is_active AND NOT u.is_deleted \
             AND v.uuid = ANY($3) AND v.metadata->$1 @> to_jsonb($2::int)",
        )
        .bind::<diesel::sql_types::Text, _>(super::mcp_change::CLOSED_BY)
        .bind::<diesel::sql_types::Nullable<diesel::sql_types::Integer>, _>(closer)
        .bind::<diesel::sql_types::Array<diesel::sql_types::Uuid>, _>(noted)
        .execute(&mut conn)
        .await
        .map_err(|e| e.to_string())
    };
    if let Err(e) = forgotten.await {
        tracing::warn!(error = %e, "an account that was not closed keeps its closer on its MCP visits");
    }
}

/// Stamp every group a removal (an administrator's, or the mission drift
/// `suspend_group`) will take away, on the live visits that lose their
/// source with it. See [`stamp_live_mcp_source_group`].
pub async fn stamp_live_mcp_source_groups(
    state: &AppState,
    user_id: i32,
    group_ids: &[i32],
    decided_by: Option<i32>,
) {
    if group_ids.is_empty() {
        return;
    }
    let Ok(mut conn) = state.db_pool.get().await else {
        tracing::warn!(user_id, "removal stamp skipped (no DB conn)");
        return;
    };
    // Live and not yet decided: a visit already cut keeps the decision
    // (and the cause) it has.
    let live = || {
        proxy_sessions::table
            .filter(proxy_sessions::user_id.eq(user_id))
            .filter(proxy_sessions::session_type.eq("mcp"))
            .filter(proxy_sessions::status.eq_any(LIVE))
            .filter(proxy_sessions::decision_id.is_null())
    };
    let read = async {
        let Some(kept) = assets_kept_after_removal(&mut conn, user_id, group_ids).await? else {
            return Ok(None);
        };
        let mut granted = Vec::with_capacity(group_ids.len());
        for &g in group_ids {
            granted.push((g, mcp_rule_assets(&mut conn, &[g]).await?));
        }
        let visits: Vec<(i32, i32)> = live()
            .select((proxy_sessions::id, proxy_sessions::asset_id))
            .load(&mut conn)
            .await?;
        QueryResult::Ok(Some(groups_losing_each_visit(&visits, &kept, &granted)))
    };
    let losing = match read.await {
        // A kept rule grants every asset: no visit loses its source.
        Ok(None) => return,
        Ok(Some(losing)) => losing,
        Err(e) => {
            // What stays or what goes cannot be read: every live visit gets
            // the author (an author too many only keeps one more person
            // from reviewing) and none gets a group (a group too many would
            // give back access an overturn has no ground to give).
            tracing::warn!(user_id, error = %e, "removal stamp: grants unreadable");
            if let Some(author) = decided_by
                && let Err(e) = diesel::update(live())
                    .set(removal_author(author))
                    .execute(&mut conn)
                    .await
            {
                tracing::warn!(user_id, error = %e, "removal stamp: author not written");
            }
            return;
        }
    };
    let mut stamped = 0;
    for (visit, groups) in &losing {
        let row = || live().filter(proxy_sessions::id.eq(visit));
        let source = (
            proxy_sessions::decision_source_group_id.eq(groups[0]),
            proxy_sessions::decision_source_group_ids.eq(serde_json::json!(groups)),
        );
        // An automatic removal (the mission drift) names no author and
        // never erases the one an administrator's removal left.
        let written = match decided_by {
            Some(author) => {
                diesel::update(row())
                    .set((source, removal_author(author)))
                    .execute(&mut conn)
                    .await
            }
            None => diesel::update(row()).set(source).execute(&mut conn).await,
        };
        match written {
            Ok(n) => stamped += n,
            Err(e) => {
                tracing::warn!(user_id, visit, error = %e, "removal stamp not written");
            }
        }
    }
    tracing::info!(user_id, stamped, groups = ?group_ids, "removal stamped on the live MCP visits it takes the source of");
}

/// `author` as the one whose removal takes a visit's source. Another
/// administrator there already, whose own removal may not have reached its
/// end, stays an author of the cut ([`noted_on`](super::mcp_change::noted_on)).
fn removal_author(
    author: i32,
) -> impl AsChangeset<
    Target = proxy_sessions::table,
    Changeset: diesel::query_builder::QueryFragment<diesel::pg::Pg> + Send,
> {
    use diesel::sql_types::{Integer, Jsonb, Text};
    let kept = diesel::dsl::sql::<Jsonb>("CASE WHEN decision_removal_by_id <> ")
        .bind::<Integer, _>(author)
        .sql(" THEN metadata || jsonb_build_object(")
        .bind::<Text, _>(super::mcp_change::ALSO_BY)
        .sql(", COALESCE(metadata->")
        .bind::<Text, _>(super::mcp_change::ALSO_BY)
        .sql(", '[]'::jsonb) || to_jsonb(decision_removal_by_id)) ELSE metadata END");
    (
        proxy_sessions::decision_removal_by_id.eq(author),
        proxy_sessions::metadata.eq(kept),
    )
}

/// The group removal a policy pass runs for: whose membership, of which
/// groups, and the reasons its cuts carry.
#[derive(Debug, Clone)]
pub struct GroupRemoval {
    pub user_id: i32,
    pub group_ids: Vec<i32>,
    pub reasons: &'static [&'static str],
}

/// The reasons a visit is cut for when a group removal takes its source
/// away: the access check now denies it, or no tool is left.
pub const REMOVAL_CUT_REASONS: &[&str] = &["access_revoked", "no_tools_granted"];

/// Also the reason of the visit the mission drift cuts itself.
pub const DRIFT_CUT_REASONS: &[&str] = &["access_revoked", "no_tools_granted", "mandate_drift"];

tokio::task_local! {
    static REMOVAL: GroupRemoval;
}

/// Run `f` (the cut and the policy pass right after a group removal) as
/// the removal's own: a cut it makes on a visit stamped with those groups,
/// for one of `removal.reasons`, keeps the groups for an overturn. Any
/// other cut clears them ([`source_groups_for_cut`]).
pub async fn during_group_removal<F: std::future::Future>(
    removal: GroupRemoval,
    f: F,
) -> F::Output {
    REMOVAL.scope(removal, f).await
}

/// Whether a group removal is under way here.
pub(crate) fn removes_a_group() -> bool {
    REMOVAL.try_with(|_| ()).is_ok()
}

/// `f` in the group removal under way here, for a task of its own.
pub(crate) fn within_same_removal<F: std::future::Future>(
    f: F,
) -> impl std::future::Future<Output = F::Output> {
    let removal = REMOVAL.try_with(Clone::clone).ok();
    async move {
        match removal {
            Some(removal) => REMOVAL.scope(removal, f).await,
            None => f.await,
        }
    }
}

/// The groups a cut keeps on the visit (`decision_source_group_id`,
/// `decision_source_group_ids`), from those stamped on it: only the
/// stamped groups of the removal this cut runs for, when the cut is of
/// that removal's user and for one of its reasons. Every other cut (a
/// tool disapproval, a termination, a rule change, a cut that raced the
/// removal) keeps none: an overturn of it gives no group back.
#[must_use]
pub fn source_groups_for_cut(
    user_id: i32,
    reason: &str,
    stamped: Option<&serde_json::Value>,
    stamped_first: Option<i32>,
) -> (Option<i32>, Option<serde_json::Value>) {
    let removal = REMOVAL.try_with(Clone::clone).ok();
    kept_source_groups(removal.as_ref(), user_id, reason, stamped, stamped_first)
}

/// [`source_groups_for_cut`] for an explicit removal (`None`: no removal).
#[must_use]
pub fn kept_source_groups(
    removal: Option<&GroupRemoval>,
    user_id: i32,
    reason: &str,
    stamped: Option<&serde_json::Value>,
    stamped_first: Option<i32>,
) -> (Option<i32>, Option<serde_json::Value>) {
    let Some(removal) = removal.filter(|r| r.user_id == user_id && r.reasons.contains(&reason))
    else {
        return (None, None);
    };
    let mut ids = stamped_group_ids(stamped, stamped_first);
    ids.retain(|g| removal.group_ids.contains(g));
    match <[i32]>::first(&ids) {
        Some(&first) => (Some(first), Some(serde_json::json!(ids))),
        None => (None, None),
    }
}

/// The group ids of a stamp: the JSON array, else the single column.
#[must_use]
pub fn stamped_group_ids(stamped: Option<&serde_json::Value>, first: Option<i32>) -> Vec<i32> {
    let mut ids: Vec<i32> = stamped
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_i64().and_then(|n| i32::try_from(n).ok()))
                .collect()
        })
        .unwrap_or_default();
    if ids.is_empty()
        && let Some(gid) = first
    {
        ids.push(gid);
    }
    ids.dedup();
    ids
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every reason Vauban writes itself reads as a sentence, never as its
    /// code: the person reads it on the visit and in their contestation.
    #[test]
    fn every_reason_reads_as_its_own_sentence() {
        let unknown = reason_label("never_written");
        let mut seen = std::collections::HashSet::new();
        for code in [
            "user_terminated",
            REASON_OWNER_ENDED,
            "account_deactivated",
            "user_deleted",
            "user_inactive",
            "session_expired",
            "refusal_flood",
            "recording_limit",
            "clientinfo_drift",
            "missing_client_info",
            "unsupported_protocol_version",
            "api_key_expired",
            "api_key_inactive",
            "asset_gone",
            "asset_deleted",
            "asset_reconfigured",
            "access_revoked",
            "duration_reduced",
            "user_disabled",
            "mandate_drift",
            "access_check_failed",
            "access_unreachable",
            "no_tools_granted",
            "approval_now_required",
            "mfa_now_required",
            "mcp_proxy_restart",
            "policy_update_failed",
        ] {
            let said = reason_label(code);
            assert_ne!(said, unknown, "{code}");
            assert!(!said.contains('_'), "{code}: {said}");
            assert!(seen.insert(said), "{code} reads as another reason: {said}");
        }
    }

    /// An account deleted reads the same whoever cut its visits.
    #[test]
    fn a_deleted_account_reads_the_same_from_every_path() {
        assert_eq!(
            reason_label("account_deleted"),
            reason_label("user_deleted")
        );
    }

    /// User in G1 (grants asset 10) and G2 (its rule on asset 20 expired,
    /// the visit on 20 not yet cut). Removing G1 takes only the visit on
    /// 10: G1 never granted 20.
    #[test]
    fn a_removal_takes_only_the_visits_its_groups_granted() {
        let visits = [(1, 10), (2, 20)];
        let granted = [(7, Some(vec![10]))];
        assert_eq!(
            groups_losing_each_visit(&visits, &[], &granted),
            vec![(1, vec![7])]
        );
        // A kept group still grants 10: nothing lost.
        assert!(groups_losing_each_visit(&visits, &[10], &granted).is_empty());
        // "All assets": every visit no kept group grants.
        assert_eq!(
            groups_losing_each_visit(&visits, &[20], &[(7, None)]),
            vec![(1, vec![7])]
        );
        // Each visit names only the removed groups that granted it.
        assert_eq!(
            groups_losing_each_visit(
                &visits,
                &[],
                &[(7, Some(vec![10])), (8, Some(vec![10, 20]))]
            ),
            vec![(1, vec![7, 8]), (2, vec![8])]
        );
    }

    proptest::proptest! {
        /// A stamped visit is granted by no kept group and by every group
        /// it names; every group naming it granted it; a visit some removed
        /// group granted and no kept group grants is stamped.
        #[test]
        fn prop_a_removal_stamps_exactly_what_its_groups_granted(
            assets in proptest::collection::vec(0..8i32, 0..12),
            kept in proptest::collection::vec(0..8i32, 0..4),
            granted in proptest::collection::vec(
                (0..6i32, proptest::option::weighted(0.85, proptest::collection::vec(0..8i32, 0..5))),
                0..4,
            ),
        ) {
            // One visit id per visit, on any asset.
            let visits: Vec<(i32, i32)> = (0..).zip(assets).collect();
            let out = groups_losing_each_visit(&visits, &kept, &granted);
            let grants = |g: &(i32, Option<Vec<i32>>), asset: i32| {
                g.1.as_ref().is_none_or(|a| a.contains(&asset))
            };
            for (visit, groups) in &out {
                let asset = visits.iter().find(|(v, _)| v == visit).unwrap().1;
                proptest::prop_assert!(!kept.contains(&asset));
                proptest::prop_assert!(!groups.is_empty());
                for g in groups {
                    proptest::prop_assert!(granted.iter().any(|e| e.0 == *g && grants(e, asset)));
                }
            }
            for &(visit, asset) in &visits {
                let should = !kept.contains(&asset) && granted.iter().any(|e| grants(e, asset));
                proptest::prop_assert_eq!(out.iter().any(|(v, _)| *v == visit), should);
            }
        }
    }

    fn removal(user_id: i32, group_ids: Vec<i32>) -> GroupRemoval {
        GroupRemoval {
            user_id,
            group_ids,
            reasons: REMOVAL_CUT_REASONS,
        }
    }

    proptest::proptest! {
        /// Whatever the stamp, the removal and the cut: the groups kept
        /// are stamped groups of that removal, and only for its own user
        /// and its own reasons. No removal keeps nothing.
        #[test]
        fn kept_groups_are_never_more_than_the_removal_took(
            stamped in proptest::collection::vec(1i32..8, 0..5),
            removed in proptest::collection::vec(1i32..8, 0..4),
            same_user in proptest::bool::ANY,
            reason in proptest::sample::select(vec![
                "access_revoked", "no_tools_granted", "mandate_drift", "tool_disapproved",
            ]),
        ) {
            let json = serde_json::json!(stamped);
            let r = removal(1, removed.clone());
            let user = if same_user { 1 } else { 2 };
            let (first, ids) = kept_source_groups(Some(&r), user, reason, Some(&json), None);
            let kept: Vec<i32> = ids
                .map(|v| serde_json::from_value(v).unwrap())
                .unwrap_or_default();
            proptest::prop_assert_eq!(first, <[i32]>::first(&kept).copied());
            for g in &kept {
                proptest::prop_assert!(stamped.contains(g) && removed.contains(g));
            }
            if !same_user || !REMOVAL_CUT_REASONS.contains(&reason) {
                proptest::prop_assert!(kept.is_empty());
            }
            proptest::prop_assert_eq!(
                kept_source_groups(None, user, reason, Some(&json), None),
                (None, None)
            );
        }
    }

    /// Only a cut of the removal's own user, for one of its reasons, keeps
    /// the stamped groups, and only those of that removal.
    #[test]
    fn a_cut_keeps_only_the_groups_of_the_removal_it_runs_for() {
        let stamp = serde_json::json!([7, 9]);
        let r = removal(5, vec![7, 9]);
        assert_eq!(
            kept_source_groups(Some(&r), 5, "access_revoked", Some(&stamp), Some(7)),
            (Some(7), Some(serde_json::json!([7, 9])))
        );
        assert_eq!(
            kept_source_groups(Some(&r), 5, "no_tools_granted", Some(&stamp), Some(7)),
            (Some(7), Some(serde_json::json!([7, 9])))
        );
        // Another reason: a tool disapproval, a termination, a rule change.
        for reason in [
            shared::access_rule_revoke::TOOL_DISAPPROVED,
            "user_terminated",
            shared::access_rule_revoke::REASON,
            "mandate_drift",
            "session_expired",
        ] {
            assert_eq!(
                kept_source_groups(Some(&r), 5, reason, Some(&stamp), Some(7)),
                (None, None),
                "{reason}"
            );
        }
        // Another user, no removal, no stamp.
        assert_eq!(
            kept_source_groups(Some(&r), 6, "access_revoked", Some(&stamp), Some(7)),
            (None, None)
        );
        assert_eq!(
            kept_source_groups(None, 5, "access_revoked", Some(&stamp), Some(7)),
            (None, None)
        );
        assert_eq!(
            kept_source_groups(Some(&r), 5, "access_revoked", None, None),
            (None, None)
        );
        // A group stamped by another removal is not this one's.
        let other = removal(5, vec![9]);
        assert_eq!(
            kept_source_groups(Some(&other), 5, "access_revoked", Some(&stamp), Some(7)),
            (Some(9), Some(serde_json::json!([9])))
        );
        // The drift's own cut keeps its groups.
        let drift = GroupRemoval {
            user_id: 5,
            group_ids: vec![7],
            reasons: DRIFT_CUT_REASONS,
        };
        assert_eq!(
            kept_source_groups(Some(&drift), 5, "mandate_drift", None, Some(7)),
            (Some(7), Some(serde_json::json!([7])))
        );
        // Outside any removal scope, the task-local reads as none.
        assert_eq!(
            source_groups_for_cut(5, "access_revoked", Some(&stamp), Some(7)),
            (None, None)
        );
    }

    #[tokio::test]
    async fn inside_a_removal_scope_its_cuts_keep_the_groups() {
        let stamp = serde_json::json!([3]);
        let got = during_group_removal(removal(1, vec![3]), async {
            source_groups_for_cut(1, "access_revoked", Some(&stamp), Some(3))
        })
        .await;
        assert_eq!(got, (Some(3), Some(serde_json::json!([3]))));
    }

    #[test]
    fn stamped_group_ids_read_the_array_else_the_single_column() {
        assert_eq!(
            stamped_group_ids(Some(&serde_json::json!([4, 4, 2])), Some(9)),
            vec![4, 2]
        );
        assert_eq!(stamped_group_ids(None, Some(9)), vec![9]);
        assert_eq!(
            stamped_group_ids(Some(&serde_json::json!([])), Some(9)),
            vec![9]
        );
        assert_eq!(
            stamped_group_ids(Some(&serde_json::json!(["x", 1_i64 << 40])), None),
            Vec::<i32>::new()
        );
        assert!(stamped_group_ids(None, None).is_empty());
    }

    /// The automatic cuts of the access and MCP rechecks each read as a
    /// sentence on the contestation page; an unknown code reads as a
    /// neutral sentence, never as the code. Actors other than the known
    /// systems are named by kind, and a free-form actor is shown as is.
    #[test]
    fn every_recheck_reason_and_actor_kind_has_an_operator_label() {
        assert_eq!(
            reason_label("approval_now_required"),
            "Approval is now required mid-session"
        );
        assert_eq!(
            reason_label("mfa_now_required"),
            "MFA is now required mid-session"
        );
        assert!(reason_label("mcp_proxy_restart").contains("MCP proxy restarted"));
        assert_eq!(
            reason_label("policy_update_failed"),
            "Policy update did not reach the MCP proxy"
        );
        assert_eq!(reason_label("some_new_code"), "Session access ended");
        assert_eq!(actor_label(ACTOR_MCP_PROXY_RESTART), "MCP proxy restart");
        assert_eq!(actor_label("user:42"), "Named user action");
        assert_eq!(actor_label("system:cleanup"), "System");
        assert_eq!(actor_label("operator console"), "operator console");
    }

    /// Wire: how the page of a visit words each end the MCP proxy or a
    /// client causes; literals frozen.
    #[test]
    fn wire_the_ends_of_an_mcp_visit_read_as_sentences() {
        for (code, sentence) in [
            ("expired", "Session reached its end time"),
            ("session_expired", "Session reached its end time"),
            (
                "refusal_flood",
                "Too many of its calls were refused (more than 100 in a minute)",
            ),
            ("recording_limit", "Its recording reached the size limit"),
            (
                "foreign_mcp_session_id",
                "A request named another session (Mcp-Session-Id): ended for safety",
            ),
            (
                "open_abandoned",
                "Its client left before it received the session",
            ),
            (
                "unsupported_protocol_version",
                "The MCP server speaks no protocol version Vauban supports",
            ),
            (
                "clientinfo_drift",
                "The client named itself differently mid-session: ended for safety",
            ),
            (
                "missing_client_info",
                "The client did not say who it is (clientInfo)",
            ),
        ] {
            assert_eq!(reason_label(code), sentence, "{code}");
        }
    }

    /// Every reason the MCP proxy or an MCP service of web ends a visit
    /// with has a sentence of its own.
    #[test]
    fn every_mcp_end_reason_in_the_sources_has_its_own_sentence() {
        let proxy = concat!(env!("CARGO_MANIFEST_DIR"), "/../vauban-proxy-mcp/src/");
        let services = concat!(env!("CARGO_MANIFEST_DIR"), "/src/services/");
        let mut seen = std::collections::BTreeSet::new();
        for (dir, file, consts) in [
            (
                proxy,
                "main.rs",
                &["SESSION_EXPIRED", "FOREIGN_MCP_SESSION_ID", "PROXY_RESTART"][..],
            ),
            (proxy, "mcp_recording.rs", &["RECORDING_LIMIT"][..]),
            (proxy, "refusal_flood.rs", &["REFUSAL_FLOOD"][..]),
            (
                services,
                "mcp_session.rs",
                &[
                    "REASON_OPEN_ABANDONED",
                    "REASON_OPEN_TIMEOUT",
                    "REASON_OPEN_NOT_CONFIRMED",
                ][..],
            ),
            (
                services,
                "mcp_recheck.rs",
                &["REASON_API_KEY_INACTIVE", "REASON_API_KEY_EXPIRED"][..],
            ),
            (
                services,
                "session_termination.rs",
                &["REASON_ASSET_DELETED", "REASON_ASSET_RECONFIGURED"][..],
            ),
        ] {
            let src = std::fs::read_to_string(format!("{dir}{file}")).unwrap();
            for name in consts {
                let at = src.find(&format!("const {name}: &str")).expect(name);
                seen.insert(src[at..].split('"').nth(1).unwrap().to_string());
            }
        }
        // Those the proxy gives in place, as literals.
        let main = std::fs::read_to_string(format!("{proxy}main.rs")).unwrap();
        let prod = main.split("\nmod gwt_tests {").next().unwrap();
        for call in prod.split("terminate_session(").skip(1) {
            let args = call.split(')').next().unwrap();
            if let Some(code) = args.split('"').nth(1) {
                seen.insert(code.to_string());
            }
        }
        assert!(seen.contains("upstream_protocol_version") && seen.len() >= 13);
        for code in seen {
            assert_ne!(reason_label(&code), "Session access ended", "{code}");
        }
    }

    proptest::proptest! {
        /// Property: whatever is stored as a reason, the page never shows
        /// it: a code or a sentence that names a rule stays in the audit.
        #[test]
        fn prop_a_stored_reason_is_never_shown_as_it_is(reason in "[a-z_<>\"]{1,40}") {
            proptest::prop_assert_ne!(reason_label(&reason), reason.as_str());
            let named = shared::access_rule_revoke::sentence(&format!("rule-{reason}"));
            proptest::prop_assert!(!reason_label(&named).contains("rule-"));
        }
    }

    #[test]
    fn asset_cut_reasons_have_plain_labels() {
        assert!(reason_label("asset_deleted").contains("deleted by an administrator"));
        assert!(reason_label("asset_reconfigured").contains("certificate pin changed"));
    }

    #[test]
    fn mint_decision_id_has_d_prefix_and_uuid() {
        let id = mint_decision_id();
        assert!(id.starts_with("D-"), "expected D- prefix, got {id}");
        let rest = &id[2..];
        assert!(
            Uuid::parse_str(rest).is_ok(),
            "expected UUID after D-, got {rest}"
        );
    }

    #[test]
    fn reason_and_actor_labels_are_operator_facing() {
        assert_eq!(
            reason_label("access_revoked"),
            "Access was withdrawn: a group, a rule or an approval was taken away"
        );
        assert_eq!(
            reason_label("mandate_drift"),
            "Mission Seal drift — visit cut (IAM per access rule)"
        );
        assert_eq!(
            actor_label(ACTOR_MANDATE_DRIFT),
            "Mission Seal drift (automatic)"
        );
        assert!(!reason_label("no_tools_granted").contains('_'));
        assert_eq!(actor_label(ACTOR_MCP_RECHECK), "Automatic access check");
        assert_eq!(
            actor_label(ACTOR_TERMINATE_LIVE),
            "Administrator or system action"
        );
        assert!(!actor_label(ACTOR_TERMINATE_LIVE).contains("terminate_live"));
        assert!(reason_label("api_key_inactive").contains("revoked or rotated"));
        assert!(reason_label("user_deleted").contains("soft-deleted"));
        assert!(reason_label(shared::access_rule_revoke::REASON).contains("access rule"));
        assert!(
            reason_label(&shared::access_rule_revoke::sentence("Night shift"))
                .contains("Open a new session")
        );
        let tool = shared::access_rule_revoke::tool_disapproved_sentence("purge", "ops");
        assert!(reason_label(&tool).contains("disapproved one of its tools"));
        assert!(
            reason_label(shared::access_rule_revoke::TOOL_DISAPPROVED)
                .contains("disapproved one of its tools")
        );
    }
}
