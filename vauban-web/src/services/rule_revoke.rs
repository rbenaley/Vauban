//! Revoke every open MCP visit covered by an access rule that was just
//! created, edited or deleted, and every open session, of any protocol,
//! opened under an access grant just revoked or shortened.
//!
//! Covered means: the session is MCP, the user is in the rule's user group,
//! and the asset is in the rule's asset group (every asset of those users
//! when the rule targets All assets). Active and suspended MCP visits are
//! ended through [`terminate_live_session`]. SSH, RDP and industrial
//! tunnels in the same groups stay open until the recheck looks at them, and
//! so does an MCP visit outside the cohort. The agent receives [`shared::access_rule_revoke::sentence`].

use diesel::prelude::*;
use diesel_async::RunQueryDsl;

use crate::AppState;
use crate::error::AppResult;
use crate::models::session::{ProxySession, SessionStatus, SessionType};
use crate::services::mcp_change;
use crate::services::mcp_session::{NotedGrant, RuleAsks};
use crate::services::session_termination::{
    broadcast_session_list_updates, terminate_live_session,
};

/// One user-group / asset-group pair the changed rule covers.
/// On an edit that moves the rule, pass the pair from before and the pair
/// from after.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleCohort {
    pub user_group_id: i32,
    pub asset_group_id: i32,
}

/// A live ticket reduced to the fields the match needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenTicket {
    pub id: i32,
    pub user_id: i32,
    pub asset_id: i32,
    pub mcp: bool,
}

/// Scope passed to the pure match. `all_assets` is the virtual group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleScope {
    pub user_group_id: i32,
    pub asset_group_id: i32,
    pub all_assets: bool,
}

/// Ids of MCP tickets whose user is in the scope's user group and whose
/// asset is in the scope's asset group. Several scopes are a union. Each
/// id is returned once, in ascending order. A non-MCP ticket is never
/// returned.
#[must_use]
pub fn covered_ticket_ids(
    tickets: &[OpenTicket],
    user_memberships: &[(i32, i32)],
    asset_memberships: &[(i32, i32)],
    scopes: &[RuleScope],
) -> Vec<i32> {
    let mut ids: Vec<i32> = tickets
        .iter()
        .filter(|ticket| {
            ticket.mcp
                && scopes.iter().any(|scope| {
                    user_memberships.iter().any(|(user_id, group_id)| {
                        *user_id == ticket.user_id && *group_id == scope.user_group_id
                    }) && (scope.all_assets
                        || asset_memberships.iter().any(|(asset_id, group_id)| {
                            *asset_id == ticket.asset_id && *group_id == scope.asset_group_id
                        }))
                })
        })
        .map(|ticket| ticket.id)
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// How far the clocks of the web and of the database may differ: a visit
/// opened this soon after a change is ended with it, never missed.
const CLOCKS_APART: chrono::Duration = chrono::Duration::seconds(5);

/// End every open MCP visit covered by `cohorts` and tell proxy-mcp why.
/// Returns how many visits were ended before it answers. The rule is
/// changed already: a database that cannot say which visits are covered is
/// asked again in the background until it does, and they end then: those
/// opened since the change were judged under the new rule, and stay.
/// `decided_by` is the user who changed the rule (see
/// [`terminate_live_session`]).
pub async fn revoke_sessions_for_rule_change(
    state: &AppState,
    rule_name: &str,
    cohorts: &[RuleCohort],
    decided_by: Option<i32>,
) -> usize {
    let reason = shared::access_rule_revoke::wire_reason(rule_name);
    let (state_of, cohorts) = (state.clone(), cohorts.to_vec());
    let list = move || {
        let (state, cohorts) = (state_of.clone(), cohorts.clone());
        async move { covered_visits(&state, &cohorts).await }
    };
    cut_listed(state, reason, decided_by, list).await.0
}

/// End every open session opened under an access grant that is revoked; one
/// that is not ends nothing. A grant is for one protocol, and so are they. `false`: the database did not list or end
/// them all; it is asked again in the background until it does.
pub async fn revoke_visits_of_grant(
    state: &AppState,
    grant: uuid::Uuid,
    decided_by: Option<i32>,
) -> bool {
    let state_of = state.clone();
    let list = move || {
        let state = state_of.clone();
        async move { visits_of_grant(&state, grant, true).await }
    };
    cut_listed(state, "access_revoked".to_string(), decided_by, list)
        .await
        .1
}

/// End every open MCP visit of an account that was closed, as the decision of
/// `decided_by`. What the database does not list or end is asked again in the
/// background until it does, as theirs: the background check would end it as
/// nobody's.
pub async fn end_visits_of_closed_account(
    state: &AppState,
    user_id: i32,
    reason: &str,
    decided_by: Option<i32>,
) -> usize {
    let state_of = state.clone();
    let list = move || {
        let state = state_of.clone();
        async move { open_visits_of_user(&state, user_id).await }
    };
    cut_listed(state, reason.to_string(), decided_by, list)
        .await
        .0
}

async fn open_visits_of_user(state: &AppState, user_id: i32) -> AppResult<Vec<ProxySession>> {
    use crate::error::AppError;
    use crate::models::session::SessionStatus;
    use crate::schema::proxy_sessions;
    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {e}")))?;
    proxy_sessions::table
        .filter(proxy_sessions::user_id.eq(user_id))
        .filter(proxy_sessions::session_type.eq("mcp"))
        .filter(proxy_sessions::status.eq_any(SessionStatus::OPEN_AS_STR))
        .load(&mut conn)
        .await
        .map_err(AppError::Database)
}

/// End the visits `list` names: how many ended, and whether that is all of
/// them. When the database cannot tell, it is asked again in the background
/// until it does.
async fn cut_listed<F, Fut>(
    state: &AppState,
    reason: String,
    decided_by: Option<i32>,
    list: F,
) -> (usize, bool)
where
    F: Fn() -> Fut + Send + 'static,
    Fut: Future<Output = AppResult<Vec<ProxySession>>> + Send,
{
    let changed = chrono::Utc::now() + CLOCKS_APART;
    match list().await {
        Ok(covered) => {
            let (ended, all) = end_all(state, &covered, &reason, decided_by).await;
            (ended.len(), all)
        }
        Err(e) => {
            tracing::warn!(reason, error = %e, "MCP visits an administrator's change closes not read; asked again");
            let state = state.clone();
            std::mem::drop(tokio::spawn(mcp_change::change(async move {
                let mut covered = crate::services::mcp_persist::until_it_is(
                    "MCP visits an administrator's change closes",
                    &mcp_change::AUTHOR_WAITS,
                    list,
                )
                .await;
                covered.retain(|visit| visit.created_at <= changed);
                end_visits(&state, &covered, &reason, decided_by).await;
            })));
            (0, false)
        }
    }
}

/// End every open visit of the MCP server `asset`, deleted or moved, as the
/// decision of `decided_by`.
pub async fn end_visits_on_asset(
    state: &AppState,
    asset: i32,
    reason: &str,
    decided_by: Option<i32>,
) {
    let state_of = state.clone();
    let list = move || {
        let state = state_of.clone();
        async move {
            use crate::schema::proxy_sessions;
            let mut conn = connection(&state).await?;
            proxy_sessions::table
                .filter(proxy_sessions::asset_id.eq(asset))
                .filter(proxy_sessions::status.eq_any(SessionStatus::OPEN_AS_STR))
                .load::<ProxySession>(&mut conn)
                .await
                .map_err(crate::error::AppError::Database)
        }
    };
    cut_listed(state, reason.to_string(), decided_by, list).await;
}

/// The open sessions `grant` carried; none when it must be `revoked` and
/// is not. A grant that is gone went with its user or its asset, and their
/// sessions too.
async fn visits_of_grant(
    state: &AppState,
    grant: uuid::Uuid,
    revoked: bool,
) -> AppResult<Vec<ProxySession>> {
    use crate::schema::proxy_sessions;
    use diesel::OptionalExtension;
    let mut conn = connection(state).await?;
    type Pair = (i32, i32, SessionType, Option<chrono::DateTime<chrono::Utc>>);
    let pair: Option<Pair> = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(grant))
        .filter(
            proxy_sessions::status
                .eq("revoked")
                .or(diesel::dsl::sql::<diesel::sql_types::Bool>("NOT ")
                    .bind::<diesel::sql_types::Bool, _>(revoked)),
        )
        .select((
            proxy_sessions::user_id,
            proxy_sessions::asset_id,
            proxy_sessions::session_type,
            proxy_sessions::revoked_at,
        ))
        .first(&mut conn)
        .await
        .optional()
        .map_err(crate::error::AppError::Database)?;
    let Some((user, asset, protocol, revoked_at)) = pair else {
        return Ok(Vec::new());
    };
    let mut open = proxy_sessions::table
        .filter(proxy_sessions::user_id.eq(user))
        .filter(proxy_sessions::asset_id.eq(asset))
        .filter(proxy_sessions::session_type.eq(protocol))
        .filter(proxy_sessions::status.eq_any(SessionStatus::OPEN_AS_STR))
        .load::<ProxySession>(&mut conn)
        .await
        .map_err(crate::error::AppError::Database)?;
    // Opened under another grant, or since: this one never carried it.
    open.retain(|visit| match NotedGrant::at_open(&visit.metadata) {
        Some(noted) => noted.uuid == grant,
        None => revoked_at.is_none_or(|at| visit.created_at <= at + CLOCKS_APART),
    });
    Ok(open)
}

/// Wait until the row of the MCP grant `grant` says that it lasts `secs`, or
/// that it is revoked (`None`): the answer of the change was lost, and it may
/// still be under way. A few seconds at most.
pub async fn until_grant_says(state: &AppState, grant: uuid::Uuid, secs: Option<i32>) {
    use crate::schema::proxy_sessions;
    use crate::services::mcp_lost_answer::{Seen, look};
    let read = || async {
        let mut conn = connection(state).await.map_err(|e| e.to_string())?;
        let row: Option<(String, Option<i32>)> = proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(grant))
            .select((proxy_sessions::status, proxy_sessions::max_session_duration))
            .first(&mut conn)
            .await
            .optional()
            .map_err(|e| e.to_string())?;
        Ok(match row {
            Some((status, now)) => {
                let made = secs.map_or(status == "revoked", |secs| now == Some(secs));
                Seen::made_or_before(made.then_some(()))
            }
            None => Seen::Other,
        })
    };
    look("change of an access grant", read).await;
}

/// Bring the open sessions opened under `grant` to its new end, when it
/// gives less than when they opened and theirs is later; an end already past
/// cuts them, as the decision of `decided_by`. `false`: the database did not do it; it is asked again in
/// the background until it does.
pub async fn shorten_visits_of_grant(
    state: &AppState,
    grant: uuid::Uuid,
    decided_by: Option<i32>,
) -> bool {
    let e = match shorten_or_cut(state, grant, decided_by).await {
        Ok(all) => return all,
        Err(e) => e,
    };
    tracing::warn!(%grant, error = %e, "MCP visits of a shortened grant not shortened; asked again");
    let state = state.clone();
    std::mem::drop(tokio::spawn(mcp_change::change(async move {
        crate::services::mcp_persist::until_it_is(
            "MCP visits of a shortened grant",
            &mcp_change::AUTHOR_WAITS,
            || shorten_or_cut(&state, grant, decided_by),
        )
        .await;
    })));
    false
}

/// `false`: a visit to cut is left to the background.
async fn shorten_or_cut(
    state: &AppState,
    grant: uuid::Uuid,
    decided_by: Option<i32>,
) -> AppResult<bool> {
    use crate::schema::proxy_sessions;
    type Now = (Option<chrono::DateTime<chrono::Utc>>, Option<i32>);
    let now: Option<Now> = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(grant))
        .select((
            proxy_sessions::expires_at,
            proxy_sessions::max_session_duration,
        ))
        .first(&mut connection(state).await?)
        .await
        .optional()
        .map_err(crate::error::AppError::Database)?;
    let (end, secs) = now.unwrap_or_default();
    let Some(end) = end.filter(|end| *end <= chrono::Utc::now()) else {
        return shorten_now(state, grant).await.map(|()| true);
    };
    // Told an end already past, the proxy would end them itself, as over in
    // time and with nobody's name.
    let state_of = state.clone();
    let list = move || {
        let state = state_of.clone();
        async move {
            let mut open = visits_of_grant(&state, grant, false).await?;
            open.retain(|visit| {
                visit.expires_at.is_none_or(|own| own > end)
                    && match NotedGrant::at_open(&visit.metadata) {
                        Some(noted) => noted.shortened_to(secs),
                        None => RuleAsks::maybe_granted(&visit.metadata),
                    }
            });
            Ok(open)
        }
    };
    let cut = cut_listed(state, "duration_reduced".to_string(), decided_by, list).await;
    Ok(cut.1)
}

/// A visit whose end was brought forward.
#[derive(diesel::QueryableByName)]
struct Shortened {
    #[diesel(sql_type = diesel::sql_types::Uuid)]
    uuid: uuid::Uuid,
    #[diesel(sql_type = diesel::sql_types::Timestamptz)]
    expires_at: chrono::DateTime<chrono::Utc>,
}

/// The row, then the proxy, which keeps its own copy of the end. A row that
/// has it already is told again: the proxy may have missed it.
async fn shorten_now(state: &AppState, grant: uuid::Uuid) -> AppResult<()> {
    let mut conn = connection(state).await?;
    let shortened: Vec<Shortened> = diesel::sql_query(
        "UPDATE proxy_sessions v SET expires_at = g.expires_at, updated_at = NOW() \
         FROM proxy_sessions g \
         WHERE g.uuid = $1 AND g.expires_at IS NOT NULL \
         AND v.user_id = g.user_id AND v.asset_id = g.asset_id \
         AND v.session_type = g.session_type AND v.status = ANY($2) \
         AND COALESCE(v.metadata->'mcp_grant'->>'uuid', g.uuid::text) = g.uuid::text \
         AND (v.metadata->'mcp_grant' IS NOT NULL \
              OR COALESCE(v.metadata->'mcp_rule_asks'->>'approval', 'true') = 'true') \
         AND ((v.metadata->'mcp_grant'->>'secs') IS NULL \
              OR g.max_session_duration < (v.metadata->'mcp_grant'->>'secs')::int) \
         AND (v.expires_at IS NULL OR v.expires_at >= g.expires_at) \
         RETURNING v.uuid, v.expires_at",
    )
    .bind::<diesel::sql_types::Uuid, _>(grant)
    .bind::<diesel::sql_types::Array<diesel::sql_types::Text>, _>(
        SessionStatus::OPEN_AS_STR.to_vec(),
    )
    .load(&mut conn)
    .await
    .map_err(crate::error::AppError::Database)?;
    drop(conn);
    // The MCP proxy only: it ignores a visit that is not its own, and the
    // recheck ends the others at the end their row says.
    for visit in shortened {
        crate::services::mcp_recheck::push_end(state, visit.uuid, visit.expires_at);
    }
    Ok(())
}

async fn connection(
    state: &AppState,
) -> AppResult<diesel_async::pooled_connection::deadpool::Object<diesel_async::AsyncPgConnection>> {
    state
        .db_pool
        .get()
        .await
        .map_err(|e| crate::error::AppError::Internal(anyhow::anyhow!("DB error: {e}")))
}

/// The open MCP visits `cohorts` cover now.
async fn covered_visits(state: &AppState, cohorts: &[RuleCohort]) -> AppResult<Vec<ProxySession>> {
    if cohorts.is_empty() {
        return Ok(Vec::new());
    }
    let scopes = scopes_of(cohorts);
    let user_group_ids: Vec<i32> = scopes.iter().map(|s| s.user_group_id).collect();
    let asset_group_ids: Vec<i32> = scopes
        .iter()
        .filter(|s| !s.all_assets)
        .map(|s| s.asset_group_id)
        .collect();

    use crate::schema::{asset_asset_groups, proxy_sessions, user_groups};

    let mut conn = connection(state).await?;
    let user_memberships: Vec<(i32, i32)> = user_groups::table
        .filter(user_groups::group_id.eq_any(&user_group_ids))
        .select((user_groups::user_id, user_groups::group_id))
        .load(&mut conn)
        .await
        .map_err(crate::error::AppError::Database)?;
    if user_memberships.is_empty() {
        return Ok(Vec::new());
    }
    let user_ids: Vec<i32> = user_memberships.iter().map(|(id, _)| *id).collect();

    let asset_memberships: Vec<(i32, i32)> = if asset_group_ids.is_empty() {
        Vec::new()
    } else {
        asset_asset_groups::table
            .filter(asset_asset_groups::asset_group_id.eq_any(&asset_group_ids))
            .select((
                asset_asset_groups::asset_id,
                asset_asset_groups::asset_group_id,
            ))
            .load(&mut conn)
            .await
            .map_err(crate::error::AppError::Database)?
    };

    let open: Vec<ProxySession> = proxy_sessions::table
        .filter(proxy_sessions::user_id.eq_any(&user_ids))
        .filter(proxy_sessions::status.eq_any(SessionStatus::OPEN_AS_STR))
        .load(&mut conn)
        .await
        .map_err(crate::error::AppError::Database)?;
    drop(conn);

    let tickets: Vec<OpenTicket> = open
        .iter()
        .map(|session| OpenTicket {
            id: session.id,
            user_id: session.user_id,
            asset_id: session.asset_id,
            mcp: session.session_type == crate::models::session::SessionType::Mcp,
        })
        .collect();
    let wanted = covered_ticket_ids(&tickets, &user_memberships, &asset_memberships, &scopes);
    Ok(open
        .into_iter()
        .filter(|session| wanted.contains(&session.id))
        .collect())
}

/// Open MCP visits on `asset` that are granted `tool` right now: the
/// visits an administrator's Disapprove takes a grant from. Read before
/// the catalogue is written, while the tool still counts. A visit whose
/// grant cannot be read is kept in the list (fail closed): ending it is
/// safe, leaving it running with a refused tool is not.
pub async fn visits_granted_tool(
    state: &AppState,
    asset: &crate::models::asset::Asset,
    tool: &str,
) -> AppResult<Vec<ProxySession>> {
    use crate::schema::{proxy_sessions, users};
    let mut conn = state
        .db_pool
        .get()
        .await
        .map_err(|e| crate::error::AppError::Internal(anyhow::anyhow!("DB error: {e}")))?;
    let open: Vec<(ProxySession, uuid::Uuid)> = proxy_sessions::table
        .inner_join(users::table.on(users::id.eq(proxy_sessions::user_id)))
        .filter(proxy_sessions::asset_id.eq(asset.id))
        .filter(proxy_sessions::session_type.eq(crate::models::session::SessionType::Mcp.as_str()))
        .filter(proxy_sessions::status.eq_any(SessionStatus::OPEN_AS_STR))
        .select((proxy_sessions::all_columns, users::uuid))
        .load(&mut conn)
        .await
        .map_err(crate::error::AppError::Database)?;
    drop(conn);
    let mut granted = Vec::new();
    for (session, user_uuid) in open {
        let has_it = state
            .access_client
            .compute_mcp_effective_tools(&user_uuid.to_string(), &asset.uuid.to_string())
            .await
            .map_or(true, |tools| tools.iter().any(|t| t == tool));
        if has_it {
            granted.push(session);
        }
    }
    Ok(granted)
}

/// End `visits` because `tool` was disapproved on `asset_name`, and tell
/// proxy-mcp why. Returns the visits that were ended. `decided_by` is the
/// administrator who disapproved the tool.
pub async fn revoke_sessions_for_tool_disapproval(
    state: &AppState,
    visits: &[ProxySession],
    tool: &str,
    asset_name: &str,
    decided_by: Option<i32>,
) -> Vec<ProxySession> {
    let reason = shared::access_rule_revoke::tool_disapproved_wire_reason(tool, asset_name);
    end_visits(state, visits, &reason, decided_by).await
}

/// End `visits` for one reason, close them all before any is decided, and
/// refresh the lists once. Returns those that were ended; those the
/// database refused are tried again in the background. The list never
/// grows: a visit opened since the change was judged under the new state.
async fn end_visits(
    state: &AppState,
    visits: &[ProxySession],
    reason: &str,
    decided_by: Option<i32>,
) -> Vec<ProxySession> {
    end_all(state, visits, reason, decided_by).await.0
}

/// [`end_visits`], and whether none is left to the background, which also
/// notes the author on those ended meanwhile, and goes on
/// for as long as it takes: nothing else looks for these visits again.
async fn end_all(
    state: &AppState,
    visits: &[ProxySession],
    reason: &str,
    decided_by: Option<i32>,
) -> (Vec<ProxySession>, bool) {
    let (ended, left) = end_each(state, visits, reason, decided_by).await;
    let noted = note_author(state, decided_by).await;
    let all = left.is_empty();
    if !all || noted.is_err() {
        let (state, reason) = (state.clone(), reason.to_string());
        std::mem::drop(tokio::spawn(mcp_change::change(async move {
            let left = std::sync::Mutex::new(left);
            crate::services::mcp_persist::until_it_is(
                "end of the visits an administrator's change closes",
                &mcp_change::AUTHOR_WAITS,
                || async {
                    let now = left.lock().unwrap_or_else(|e| e.into_inner()).clone();
                    let (_, still) = end_each(&state, &now, &reason, decided_by).await;
                    let n = still.len();
                    *left.lock().unwrap_or_else(|e| e.into_inner()) = still;
                    // Somebody else's pass may have ended one since.
                    note_author(&state, decided_by).await?;
                    if n == 0 {
                        Ok(())
                    } else {
                        Err(format!("{n} visit(s) still open"))
                    }
                },
            )
            .await;
        })));
    }
    (ended, all)
}

/// [`mcp_change::also_by`], when the change has an author.
async fn note_author(state: &AppState, decided_by: Option<i32>) -> Result<(), String> {
    match decided_by {
        Some(author) => mcp_change::also_by(state, author).await.map(|_| ()),
        None => Ok(()),
    }
}

/// `(ended, refused by the database)`.
async fn end_each(
    state: &AppState,
    visits: &[ProxySession],
    reason: &str,
    decided_by: Option<i32>,
) -> (Vec<ProxySession>, Vec<ProxySession>) {
    let (mut ended, mut left) = (Vec::new(), Vec::new());
    crate::services::mcp_recheck::cut_then_decide(state, async {
        for session in visits {
            match terminate_live_session(state, session, reason, decided_by).await {
                Ok(_) => ended.push(session.clone()),
                // Gone with its account or its asset: nothing left to end.
                Err(crate::error::AppError::NotFound(_)) => {}
                Err(e) => {
                    tracing::warn!(session_uuid = %session.uuid, reason, error = %e, "failed to end an open MCP visit");
                    left.push(session.clone());
                }
            }
        }
    })
    .await;
    if !ended.is_empty() {
        broadcast_session_list_updates(state).await;
    }
    (ended, left)
}

fn scopes_of(cohorts: &[RuleCohort]) -> Vec<RuleScope> {
    let virtual_id = crate::services::virtual_group::virtual_asset_group_id();
    let virtual_ready = virtual_id != crate::services::virtual_group::UNINITIALIZED_VIRTUAL_ID;
    let mut scopes: Vec<RuleScope> = cohorts
        .iter()
        .map(|cohort| RuleScope {
            user_group_id: cohort.user_group_id,
            asset_group_id: cohort.asset_group_id,
            all_assets: virtual_ready && cohort.asset_group_id == virtual_id,
        })
        .collect();
    scopes.sort_by_key(|s| (s.user_group_id, s.asset_group_id, s.all_assets));
    scopes.dedup();
    scopes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ticket(id: i32, user_id: i32, asset_id: i32, mcp: bool) -> OpenTicket {
        OpenTicket {
            id,
            user_id,
            asset_id,
            mcp,
        }
    }

    fn scope(user_group_id: i32, asset_group_id: i32) -> RuleScope {
        RuleScope {
            user_group_id,
            asset_group_id,
            all_assets: false,
        }
    }

    #[test]
    fn a_ticket_in_the_groups_is_revoked_and_the_others_stay() {
        let tickets = vec![
            ticket(1, 10, 100, true),
            ticket(2, 10, 200, true),
            ticket(3, 11, 100, true),
            ticket(4, 10, 100, true),
        ];
        let users = [(10, 7)];
        let assets = [(100, 8)];
        let ids = covered_ticket_ids(&tickets, &users, &assets, &[scope(7, 8)]);
        assert_eq!(ids, vec![1, 4]);
    }

    #[test]
    fn all_assets_covers_every_asset_of_the_user_group() {
        let tickets = vec![
            ticket(1, 10, 100, true),
            ticket(2, 10, 200, true),
            ticket(3, 11, 100, true),
        ];
        let users = [(10, 7)];
        let scope = RuleScope {
            user_group_id: 7,
            asset_group_id: 1,
            all_assets: true,
        };
        assert_eq!(
            covered_ticket_ids(&tickets, &users, &[], &[scope]),
            vec![1, 2]
        );
    }

    #[test]
    fn moving_a_rule_covers_the_old_group_and_the_new_one() {
        let tickets = vec![ticket(1, 10, 100, true), ticket(2, 12, 300, true)];
        let users = [(10, 7), (12, 9)];
        let assets = [(100, 8), (300, 4)];
        let ids = covered_ticket_ids(&tickets, &users, &assets, &[scope(7, 8), scope(9, 4)]);
        assert_eq!(ids, vec![1, 2]);
    }

    #[test]
    fn an_ssh_ticket_in_the_same_groups_is_not_revoked() {
        let tickets = vec![ticket(1, 10, 100, true), ticket(2, 10, 100, false)];
        let users = [(10, 7)];
        let assets = [(100, 8)];
        assert_eq!(
            covered_ticket_ids(&tickets, &users, &assets, &[scope(7, 8)]),
            vec![1]
        );
    }

    #[test]
    fn the_sentence_contains_the_rule_name() {
        let text = shared::access_rule_revoke::sentence("Night shift");
        assert!(text.contains("Night shift"));
        assert!(text.contains("Open a new session"));
        assert_eq!(
            shared::access_rule_revoke::client_message(&shared::access_rule_revoke::wire_reason(
                "Night shift"
            )),
            Some(text.as_str())
        );
    }
}
