//! Shared core for forcefully terminating a LIVE proxy session
//! (SSH / RDP / IACS tunnel).
//!
//! Single seam ("terminate core"): the admin/API terminate endpoint
//! ([`crate::handlers::api::sessions::terminate_session`]), the account
//! deactivation sweep ([`crate::handlers::web::users::deactivate_user`])
//! and the JIT grant revocation cascade all route through
//! [`terminate_live_session`] so the four side-effects can never drift
//! apart between callers:
//!
//! 1. `proxy_sessions` UPDATE to `status = 'terminated'` +
//!    `disconnected_at` (and `is_recorded` / `recording_path` in the
//!    SAME statement -- the WebSocket cleanup handler filters on
//!    status IN ('active','connecting') and would skip a row already
//!    marked terminated).
//! 2. Recording hydration enqueue (idempotent, no-op when not
//!    recorded).
//! 3. Proxy-side force-close so the live data pump breaks immediately:
//!    SSH/RDP via `close_session` + `unsubscribe_session`, IACS via
//!    the `IacsTunnelTerminate` IPC + a per-session WS hint.
//! 4. NO list broadcasts here: callers batch them once via
//!    [`broadcast_session_list_updates`] (a deactivation or a
//!    revocation cascade may terminate several sessions).
//!
//! Structurally pinned by
//! `tests/web/jit_revocation_pins_test.rs::all_terminate_callers_use_the_shared_core`
//! (and `no_caller_reimplements_the_terminated_update`).

use crate::{
    AppState,
    error::{AppError, AppResult},
    models::session::{ProxySession, SessionType},
};
use diesel::prelude::*;
use diesel_async::RunQueryDsl;

/// `termination_reason` when an administrator deletes the asset.
pub const REASON_ASSET_DELETED: &str = "asset_deleted";

/// `termination_reason` when an MCP asset's upstream address, transport or
/// TLS pin changes: open visits still hold the old pin and must reopen.
pub const REASON_ASSET_RECONFIGURED: &str = "asset_reconfigured";

/// The ids already read, by UUID: neither ever changes, and a user is never
/// erased. Read when an action begins (`middleware::run_to_end`), an author is
/// known even if the database goes away before the cut.
static KNOWN: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<String, i32>>> =
    std::sync::LazyLock::new(std::sync::Mutex::default);

/// More would be more people than act on Vauban: started over.
const KNOWN_MAX: usize = 4096;

fn remember(known: &mut std::collections::HashMap<String, i32>, uuid: &str, id: i32) {
    if known.len() >= KNOWN_MAX {
        known.clear();
    }
    known.insert(uuid.to_string(), id);
}

/// The id behind an actor UUID, when an action of theirs has begun.
#[must_use]
pub fn known_id(actor_uuid: &str) -> Option<i32> {
    let known = KNOWN.lock().unwrap_or_else(|e| e.into_inner());
    known.get(actor_uuid).copied()
}

/// Key of an MCP visit's metadata: the UUID of each administrator whose
/// action was underway when the visit was cut, and whose id the database did
/// not give. The contestation reads them then ([`unread_on`]).
pub const CUT_BY_UNREAD: &str = "cut_by_unread";

/// How long an author whose id was not read is still noted on the cuts once
/// their action is over: longer than the background check takes to see what
/// it changed. One too many only keeps somebody who acted during the outage
/// from judging those cuts.
const UNREAD_FOR: std::time::Duration = std::time::Duration::from_secs(120);

struct Note {
    until: std::time::Instant,
    /// Actions of theirs that run, with the tries they left to the background
    /// ([`Acting`]). None is forgotten before the last one ends.
    held: usize,
}

type Unread = std::collections::HashMap<uuid::Uuid, Note>;

/// The authors whose id could not be read.
static UNREAD: std::sync::LazyLock<std::sync::Mutex<Unread>> =
    std::sync::LazyLock::new(std::sync::Mutex::default);

fn unread() -> std::sync::MutexGuard<'static, Unread> {
    let mut unread = UNREAD.lock().unwrap_or_else(|e| e.into_inner());
    let now = std::time::Instant::now();
    unread.retain(|_, note| note.held > 0 || note.until > now);
    unread
}

/// Somebody's action, from its first step to the last try it left to the
/// background. When the database did not say who they are, every cut made
/// meanwhile is noted with their UUID, also once it answers again: the action
/// itself goes on without knowing them. When it did, the action knows them to
/// its end, whatever [`KNOWN`] forgets.
pub struct Acting {
    who: uuid::Uuid,
    id: Option<i32>,
}

impl Drop for Acting {
    fn drop(&mut self) {
        if self.id.is_none()
            && let Some(note) = unread().get_mut(&self.who)
        {
            note.held = note.held.saturating_sub(1);
            note.until = std::time::Instant::now() + UNREAD_FOR;
        }
    }
}

tokio::task_local! {
    static ACTING: Option<std::sync::Arc<Acting>>;
}

/// The action that `actor_uuid` begins.
pub async fn acting(state: &AppState, actor_uuid: &str) -> Option<std::sync::Arc<Acting>> {
    let id = decided_by(state, actor_uuid).await;
    let who = uuid::Uuid::parse_str(actor_uuid).ok()?;
    if id.is_none() {
        // Not there: no user has this UUID.
        unread().get_mut(&who)?.held += 1;
    }
    Some(std::sync::Arc::new(Acting { who, id }))
}

/// Run `action` as `who`'s: what it hands to the background through
/// [`mcp_change::change`](super::mcp_change::change) is theirs too.
pub async fn while_acting<F: Future>(who: Option<std::sync::Arc<Acting>>, action: F) -> F::Output {
    ACTING.scope(who, action).await
}

/// Forget every note, for a test that shares its process with others. Never
/// called here: a note is only ever forgotten with time.
#[doc(hidden)]
pub fn forget_unread_authors_for_tests() {
    unread().clear();
}

/// Whose action this is.
pub(crate) fn acting_now() -> Option<std::sync::Arc<Acting>> {
    ACTING.try_with(Clone::clone).ok().flatten()
}

/// Whether this is the action of somebody whose id could not be read.
pub(crate) fn an_unread_author_acts() -> bool {
    acting_now().is_some_and(|acting| acting.id.is_none())
}

/// What a cut made now adds to the metadata of its visit: nothing, or who may
/// have made it ([`CUT_BY_UNREAD`]). Written in the statement of the cut
/// itself: no cut is ever on record without it.
#[must_use]
pub(crate) fn unread_authors() -> serde_json::Value {
    let mut all: Vec<String> = unread().keys().map(ToString::to_string).collect();
    all.sort();
    if all.is_empty() {
        serde_json::json!({})
    } else {
        serde_json::json!({ CUT_BY_UNREAD: all })
    }
}

/// `metadata` of a visit with [`unread_authors`] added.
pub(crate) fn metadata_with_unread() -> impl diesel::expression::AppearsOnTable<
    crate::schema::proxy_sessions::table,
    SqlType = diesel::sql_types::Jsonb,
> + diesel::expression::NonAggregate
+ diesel::query_builder::QueryFragment<diesel::pg::Pg>
+ diesel::query_builder::QueryId
+ Send {
    diesel::dsl::sql::<diesel::sql_types::Jsonb>("metadata || ")
        .bind::<diesel::sql_types::Jsonb, _>(unread_authors())
}

/// The UUIDs [`CUT_BY_UNREAD`] holds. `Err`: something there names nobody, so
/// who made the decision is not known.
pub(crate) fn unread_on(metadata: &serde_json::Value) -> Result<Vec<uuid::Uuid>, ()> {
    let Some(noted) = metadata.get(CUT_BY_UNREAD) else {
        return Ok(Vec::new());
    };
    let noted = noted.as_array().ok_or(())?;
    let read = |v: &serde_json::Value| uuid::Uuid::parse_str(v.as_str()?).ok();
    noted.iter().map(|v| read(v).ok_or(())).collect()
}

/// The user id behind an actor UUID, for [`terminate_live_session`]'s
/// `decided_by`; `None` when it cannot be read. The cuts made meanwhile are
/// then noted with the UUID ([`CUT_BY_UNREAD`]).
pub async fn decided_by(state: &AppState, actor_uuid: &str) -> Option<i32> {
    use crate::schema::users;
    if let Some(id) = known_id(actor_uuid) {
        return Some(id);
    }
    let Ok(uuid) = uuid::Uuid::parse_str(actor_uuid) else {
        tracing::warn!("author of a cut is not a user");
        return None;
    };
    if let Some(id) = acting_now().filter(|a| a.who == uuid).and_then(|a| a.id) {
        return Some(id);
    }
    let read = async {
        let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
        users::table
            .filter(users::uuid.eq(uuid))
            .select(users::id)
            .first::<i32>(&mut conn)
            .await
            .optional()
            .map_err(|e| e.to_string())
    };
    match read.await {
        Ok(Some(id)) => {
            let mut known = KNOWN.lock().unwrap_or_else(|e| e.into_inner());
            remember(&mut known, actor_uuid, id);
            Some(id)
        }
        Ok(None) => {
            tracing::warn!(actor = %actor_uuid, "author of a cut is no user");
            None
        }
        Err(e) => {
            // The cut still happens (a PAM never keeps a visit open for want
            // of a name), with the UUID beside it.
            tracing::warn!(actor = %actor_uuid, error = %e, "author of a cut could not be read; its UUID is kept");
            let until = std::time::Instant::now() + UNREAD_FOR;
            unread()
                .entry(uuid)
                .and_modify(|note| note.until = until)
                .or_insert(Note { until, held: 0 });
            None
        }
    }
}

/// `reason` of a session its user or an administrator ended by name: who did
/// it is in the line of the action.
pub const REASON_USER_TERMINATED: &str = "user_terminated";

/// The audit line of a session that was cut with something else: an account,
/// a right, an asset, the end of its time. `automatic`: no person decided it.
pub fn audit_cut(state: &AppState, session: uuid::Uuid, reason: &str, automatic: bool) {
    let details = serde_json::json!({ "reason": reason, "automatic": automatic });
    let kind = shared::messages::AuditEventType::SessionTerminated;
    let line = crate::ipc::AuditEvent::new(kind, details.to_string());
    crate::services::audit::correct_apart(state, line.session(session.to_string()));
}

/// Terminate one live proxy session. Returns the updated row.
///
/// `reason` flows into the IACS terminate IPC and the per-session WS
/// hint (e.g. `"user_terminated"`, `"account_deactivated"`,
/// `"access_revoked"`); the SSH/RDP close path has no reason channel
/// (the socket simply breaks and the WS loop emits its own close).
///
/// `decided_by` is the user who made this decision (terminated the
/// visit, revoked the grant, changed the rule, disapproved the tool,
/// deleted the asset...), `None` when no human made it (automatic
/// checks). It is kept with the decision so that this user can never
/// claim or decide a contestation of it (separation of duties).
pub async fn terminate_live_session(
    state: &AppState,
    session: &ProxySession,
    reason: &str,
    decided_by: Option<i32>,
) -> AppResult<ProxySession> {
    Ok(end_live_session(state, session, reason, decided_by)
        .await?
        .row)
}

/// What asking for the end of a session did.
pub struct Ended {
    pub row: ProxySession,
    /// This request ended it. `false`: it had ended before, and keeps how
    /// and when it did; its proxy was only told again.
    pub now: bool,
}

/// [`terminate_live_session`], which also says whether the session ended by
/// this request: a second request writes no second line in the audit log.
pub async fn end_live_session(
    state: &AppState,
    session: &ProxySession,
    reason: &str,
    decided_by: Option<i32>,
) -> AppResult<Ended> {
    if session.session_type != SessionType::Mcp {
        return terminate_here(state, session, reason, decided_by).await;
    }
    // An MCP visit whose row ended must be closed in the proxy too, even
    // when nobody waits for the answer any more.
    let (state, session, reason) = (state.clone(), session.clone(), reason.to_string());
    crate::services::mcp_recheck::whole_cut(async move {
        terminate_here(&state, &session, &reason, decided_by).await
    })
    .await
    .map_err(|e| AppError::Internal(anyhow::anyhow!(e)))?
}

async fn terminate_here(
    state: &AppState,
    session: &ProxySession,
    reason: &str,
    decided_by: Option<i32>,
) -> AppResult<Ended> {
    use crate::models::session::SessionStatus;
    use crate::schema::proxy_sessions;

    let mut conn = crate::db::get_connection(&state.db_pool).await?;

    let now = chrono::Utc::now();
    let is_recording = match session.session_type {
        SessionType::Ssh => state.config.recording.ssh_recording_enabled(),
        SessionType::Rdp => state.config.recording.rdp_recording_enabled(),
        SessionType::IacsTunnel => state.config.recording.iacs_recording_enabled(),
        // Always: no setting turns an MCP recording off.
        SessionType::Mcp => true,
        // The SFTP journal is written by the SSH proxy and sealed over
        // the SSH recording channel.
        SessionType::Sftp => state.config.recording.ssh_recording_enabled(),
        // The SQL journal is written by the SQL proxy; the listener
        // does not start without it.
        SessionType::Mysql | SessionType::Postgres => {
            state.config.recording.database_recording_enabled()
        }
    };

    // A session already ended keeps how and when it ended, and a request for
    // approval is no session.
    let still_open = || proxy_sessions::status.eq_any(SessionStatus::OPEN_AS_STR);
    // The flip and, for an MCP visit, what its decision will say are one
    // transaction: a second cut of the same visit waits on the row until
    // the first one's is written, so the cut that ended the visit is the
    // decision on record (its reason, author and groups).
    let (updated_session, now_ended, mcp_cut) = {
        use diesel_async::AsyncConnection;
        let reason = reason.to_string();
        conn.transaction::<_, diesel::result::Error, _>(|c| {
            Box::pin(async move {
                let written = if is_recording {
                    let path_anchor = session.connected_at.unwrap_or(now);
                    let computed = crate::services::recording_hydrator::recording_dir_for_session(
                        &state.config.recording.storage_path,
                        &session.uuid.to_string(),
                        path_anchor,
                    );
                    // A SQL connection names its journal when the proxy starts it
                    // (`DbSessionRecorded`): that location is the one that holds
                    // the file, and it is kept.
                    let rec_path = match (&session.recording_path, session.session_type.is_sql()) {
                        (Some(named), true) => named.clone(),
                        _ => computed,
                    };
                    diesel::update(
                        proxy_sessions::table
                            .filter(proxy_sessions::id.eq(session.id))
                            .filter(still_open()),
                    )
                    .set((
                        proxy_sessions::status.eq("terminated"),
                        proxy_sessions::disconnected_at.eq(now),
                        proxy_sessions::is_recorded.eq(true),
                        proxy_sessions::recording_path.eq(&rec_path),
                    ))
                    .get_result::<ProxySession>(c)
                    .await
                } else {
                    diesel::update(
                        proxy_sessions::table
                            .filter(proxy_sessions::id.eq(session.id))
                            .filter(still_open()),
                    )
                    .set((
                        proxy_sessions::status.eq("terminated"),
                        proxy_sessions::disconnected_at.eq(now),
                    ))
                    .get_result::<ProxySession>(c)
                    .await
                };
                let updated = match written {
                    // Already ended (or gone, which the read says): only
                    // the proxy is told again.
                    Err(diesel::result::Error::NotFound) => {
                        let row = proxy_sessions::table
                            .filter(proxy_sessions::id.eq(session.id))
                            .first::<ProxySession>(c)
                            .await?;
                        return Ok((row, false, false));
                    }
                    other => other?,
                };
                let cut = updated.session_type == SessionType::Mcp
                    && record_mcp_cut(c, &updated, &reason, decided_by).await?;
                if updated.session_type != SessionType::Mcp {
                    let own = crate::services::access_decision::ended_by_its_user(
                        Some(&reason),
                        decided_by,
                        updated.user_id,
                    );
                    let why = match own {
                        true => crate::services::access_decision::REASON_OWNER_ENDED,
                        false => &reason,
                    };
                    // What its user reads, and the page of the session.
                    diesel::update(proxy_sessions::table.find(updated.id))
                        .set(proxy_sessions::termination_reason.eq(why))
                        .execute(c)
                        .await?;
                }
                Ok((updated, true, cut))
            })
        })
        .await
    }
    .map_err(|e| match e {
        diesel::result::Error::NotFound => AppError::NotFound("Session not found".to_string()),
        _ => AppError::Database(e),
    })?;
    // Given back before the proxy is told and the cut decided: deciding takes
    // a connection of its own.
    drop(conn);

    // PRIMARY hydration path (issue #29 v1.4): schedule integrity
    // bundle population after the configurable grace period so
    // vauban-audit has time to flush meta.json. Idempotent + no-op
    // when the session was not recorded.
    if updated_session.session_type == SessionType::Mcp {
        crate::services::mcp_control::show_recording_of_ended_visit(state, updated_session.id);
    } else if now_ended {
        std::mem::drop(crate::services::recording_hydrator::enqueue_hydration(
            state,
            updated_session.id,
            std::time::Duration::from_secs(state.config.recording.hydration_enqueue_delay_secs),
        ));
    }

    // A cut nobody asked for on the session itself leaves its own line, sent
    // again until it is written: the session ended whatever the audit said.
    // An MCP visit has its decision (`record_mcp_cut`).
    if now_ended
        && updated_session.session_type != SessionType::Mcp
        && reason != REASON_USER_TERMINATED
    {
        audit_cut(state, updated_session.uuid, reason, decided_by.is_none());
    }

    // Operators watching this session are cut now, not at their next
    // re-validation. No-op when nobody watches or the feature is off.
    state.live_observation.end_session(
        updated_session.uuid,
        crate::services::live_observation::EndCause::SessionEnded,
    );

    // Force-close the proxy connection and data channel so the active
    // WebSocket loop breaks (data_rx.recv() => None).
    let session_uuid_str = updated_session.uuid.to_string();
    match updated_session.session_type {
        SessionType::Ssh => {
            if let Some(ref proxy) = state.ssh_proxy {
                not_told(&session_uuid_str, proxy.close_session(&session_uuid_str));
                proxy.unsubscribe_session(&session_uuid_str).await;
            }
        }
        SessionType::Rdp => {
            if let Some(ref proxy) = state.rdp_proxy {
                not_told(&session_uuid_str, proxy.close_session(&session_uuid_str));
                proxy.unsubscribe_session(&session_uuid_str).await;
            }
        }
        // An SFTP connection lives in vauban-proxy-ssh, next to the
        // terminals. The close is pushed; the proxy seals the journal
        // and answers `SftpSessionClosed`, which is a no-op on a row
        // already terminated here.
        SessionType::Sftp => {
            if let Some(ref proxy) = state.ssh_proxy {
                not_told(
                    &session_uuid_str,
                    proxy.close_sftp_session(&session_uuid_str),
                );
            }
        }
        // A SQL connection lives in vauban-proxy-db, inside a tunnel.
        // The close ends that connection and leaves the tunnel.
        SessionType::Mysql | SessionType::Postgres => {
            if let Some(ref proxy) = state.proxy_db {
                not_told(&session_uuid_str, proxy.close_session(&session_uuid_str));
            }
        }
        // IACS tunnels live exclusively in `vauban-proxy-iacs`.
        // `state.proxy_iacs.terminate_tunnel(...)` dispatches an
        // `IacsTunnelTerminate` IPC; proxy-iacs drains the relay,
        // closes the SSH login, and emits `IacsTunnelClosed` which
        // the IPC pump (`ipc::proxy_iacs::handle_message`) already
        // persists as `status = 'terminated'` and pushes to the
        // active-list WS subscribers. Belt-and-braces: even if the
        // IPC client is missing / the send fails, the row is already
        // `terminated`, so the revocation watchdog (2 s poll) cuts
        // the tunnel on its next tick when a client is wired.
        SessionType::IacsTunnel => {
            if let Some(ref proxy) = state.proxy_iacs {
                match proxy.terminate_tunnel(&session_uuid_str, reason) {
                    Ok(()) => {
                        tracing::info!(
                            session_uuid = %session_uuid_str,
                            reason = %reason,
                            "iacs_tunnel: terminate IPC dispatched to proxy-iacs"
                        );
                    }
                    Err(e) => {
                        tracing::warn!(
                            session_uuid = %session_uuid_str,
                            error = %e,
                            "iacs_tunnel: terminate IPC dispatch failed"
                        );
                    }
                }
            } else {
                tracing::error!(
                    session_uuid = %session_uuid_str,
                    "iacs_tunnel: proxy-iacs IPC client absent; cannot terminate live tunnel"
                );
            }
            // Per-session WS hint so the status page flips its pill
            // without waiting for the IPC round-trip / IacsTunnelClosed.
            let channel =
                crate::services::broadcast::WsChannel::SessionLive(session_uuid_str.clone());
            let payload = serde_json::json!({
                "type": "tunnel_closed",
                "reason": reason,
            });
            let channel_name = channel.as_str();
            let _ = state
                .broadcast
                .send_raw(&channel_name, payload.to_string())
                .await;
        }
        SessionType::Mcp => {
            if let Some(ref proxy) = state.proxy_mcp
                && let Err(e) = proxy.terminate_session(&session_uuid_str, reason)
            {
                tracing::warn!(
                    session_uuid = %session_uuid_str,
                    error = %e,
                    "mcp: terminate IPC dispatch failed"
                );
            }
            // The visit is closed: its decision comes now, or once the batch
            // it is in has closed the others.
            if mcp_cut {
                crate::services::mcp_recheck::decide_or_defer(state, updated_session.uuid).await;
            }
        }
    }

    Ok(Ended {
        row: updated_session,
        now: now_ended,
    })
}

/// Say that a proxy was not told to close a connection. The row already says it
/// is over: [`resend_lost_terminates`] tells it again.
pub(crate) fn not_told(id: &str, told: AppResult<()>) {
    if let Err(e) = told {
        tracing::error!(id, error = %e, "the proxy was not told to cut; told again within 30 s");
    }
}

/// Write what an MCP visit's cut decides (reason, author, groups), inside
/// the cut's transaction. The decision itself is announced to the audit and
/// numbered afterwards ([`crate::services::mcp_recheck::decide_undecided_cuts`]):
/// until the audit confirms it, the visit is cut and undecided. The first
/// decision of a visit wins: a later cut (a stale list, a second click)
/// never overwrites it. `true` when this cut is the one to decide.
async fn record_mcp_cut(
    conn: &mut crate::db::DbConnection,
    updated: &ProxySession,
    reason: &str,
    decided_by: Option<i32>,
) -> QueryResult<bool> {
    use crate::schema::proxy_sessions;
    // The sentence, when this cut is an access-rule change; otherwise
    // the machine code. The IPC still carries the wire form so proxy-mcp
    // can split the code from the sentence.
    let shown = shared::access_rule_revoke::client_message(reason).unwrap_or(reason);
    // The removed groups stay on the visit only when this cut is that
    // removal's own; any other cut gives no group back.
    let (source_group_id, source_group_ids) =
        crate::services::access_decision::source_groups_for_cut(
            updated.user_id,
            reason,
            updated.decision_source_group_ids.as_ref(),
            updated.decision_source_group_id,
        );
    diesel::update(
        proxy_sessions::table
            .filter(proxy_sessions::uuid.eq(updated.uuid))
            .filter(proxy_sessions::decision_id.is_null()),
    )
    .set((
        proxy_sessions::termination_reason.eq(shown),
        proxy_sessions::decision_actor.eq(crate::services::access_decision::ACTOR_TERMINATE_LIVE),
        // Who cut it; the administrator whose group removal took
        // its source away stays in `decision_removal_by_id`.
        proxy_sessions::decision_by_id.eq(decided_by),
        proxy_sessions::metadata.eq(metadata_with_unread()),
        proxy_sessions::decision_source_group_id.eq(source_group_id),
        proxy_sessions::decision_source_group_ids.eq(&source_group_ids),
    ))
    .execute(conn)
    .await
    .map(|n| n == 1)
}

/// Terminate every open session (live or suspended, any protocol) on one
/// asset through [`terminate_live_session`], then refresh the session
/// lists once. Used when the asset itself is deleted or reconfigured:
/// the proxies only stop relaying when they are told, so a DB flip alone
/// leaves the visit running. Returns how many sessions were ended.
pub async fn terminate_open_sessions_on_asset(
    state: &AppState,
    asset_id: i32,
    reason: &str,
    decided_by: Option<i32>,
) -> AppResult<usize> {
    use crate::models::session::SessionStatus;
    use crate::schema::proxy_sessions;

    let mut conn = crate::db::get_connection(&state.db_pool).await?;
    let open: Vec<ProxySession> = proxy_sessions::table
        .filter(proxy_sessions::asset_id.eq(asset_id))
        .filter(proxy_sessions::status.eq_any(SessionStatus::OPEN_AS_STR))
        .load(&mut conn)
        .await
        .map_err(AppError::Database)?;
    drop(conn);

    let ended = crate::services::mcp_recheck::cut_then_decide(state, async {
        let mut ended = 0usize;
        for session in &open {
            match terminate_live_session(state, session, reason, decided_by).await {
                Ok(_) => ended += 1,
                Err(e) => tracing::warn!(
                    session_uuid = %session.uuid,
                    asset_id,
                    reason,
                    error = %e,
                    "failed to terminate an open session on the asset"
                ),
            }
        }
        ended
    })
    .await;
    if ended > 0 {
        broadcast_session_list_updates(state).await;
    }
    Ok(ended)
}

/// An MCP asset's upstream moved (address, transport or TLS pin): open
/// visits still hold the old pin, so end them; agents reopen normally.
pub async fn end_visits_on_reconfigured_asset(
    state: &AppState,
    asset_id: i32,
    decided_by: Option<i32>,
) {
    let reason = REASON_ASSET_RECONFIGURED;
    super::rule_revoke::end_visits_on_asset(state, asset_id, reason, decided_by).await;
}

/// How long the cut of a connection is told again. A proxy that reads nothing
/// for that long was restarted meanwhile, with everything it held.
const TOLD_AGAIN_FOR_SECS: i64 = 180;

/// Safety net for cuts that mark the DB row `terminated` before telling
/// the proxy: if that IPC was lost, no recheck would look at the row
/// again. Every session ended in the last minutes, whoever ended it, is
/// told again to its proxy, and so is every mandate revoked: a user who
/// keeps the pipe busy does not keep a connection that was cut. MCP
/// visits, and sessions ended because their asset was deleted or
/// reconfigured, cut by the MCP access recheck, or closed by an
/// access-rule change or a tool disapproval, are told again within the
/// longest window a ticket could still be alive. The proxies
/// treat a repeat as a no-op. Returns how many resends were dispatched.
pub async fn resend_lost_terminates(state: &AppState) -> usize {
    use crate::schema::{assets, proxy_sessions};
    use crate::services::access_decision::ACTOR_MCP_RECHECK;

    let Ok(mut conn) = state.db_pool.get().await else {
        return 0;
    };
    let lately = chrono::Utc::now() - chrono::Duration::seconds(TOLD_AGAIN_FOR_SECS);
    let since = lately.min(
        chrono::Utc::now() - chrono::Duration::seconds(state.config.mcp.session_ttl_clamped()),
    );
    let rows: Vec<(uuid::Uuid, SessionType, Option<String>)> = match proxy_sessions::table
        .inner_join(assets::table.on(assets::id.eq(proxy_sessions::asset_id)))
        .filter(proxy_sessions::status.eq("terminated"))
        .filter(proxy_sessions::disconnected_at.ge(since))
        .filter(
            assets::is_deleted
                .eq(true)
                .or(proxy_sessions::session_type.eq(SessionType::Mcp))
                .or(proxy_sessions::disconnected_at.ge(lately).assume_not_null())
                .or(proxy_sessions::termination_reason.eq(REASON_ASSET_RECONFIGURED))
                .or(proxy_sessions::decision_actor.eq(ACTOR_MCP_RECHECK))
                .or(proxy_sessions::termination_reason
                    .like(format!("{}%", shared::access_rule_revoke::SENTENCE_PREFIX)))
                .or(proxy_sessions::termination_reason.like(format!(
                    "{}%",
                    shared::access_rule_revoke::TOOL_SENTENCE_PREFIX
                ))),
        )
        .select((
            proxy_sessions::uuid,
            proxy_sessions::session_type,
            proxy_sessions::termination_reason,
        ))
        .load(&mut conn)
        .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "resend terminate: list failed");
            return 0;
        }
    };

    let mut resent = 0usize;
    for (uuid, session_type, stored_reason) in rows {
        let sid = uuid.to_string();
        let reason = stored_reason.as_deref().unwrap_or(REASON_ASSET_DELETED);
        let sent = match session_type {
            SessionType::Mcp => state
                .proxy_mcp
                .as_ref()
                .is_some_and(|p| p.terminate_session(&sid, reason).is_ok()),
            SessionType::Ssh => state
                .ssh_proxy
                .as_ref()
                .is_some_and(|p| p.close_session(&sid).is_ok()),
            SessionType::Rdp => state
                .rdp_proxy
                .as_ref()
                .is_some_and(|p| p.close_session(&sid).is_ok()),
            SessionType::Sftp => state
                .ssh_proxy
                .as_ref()
                .is_some_and(|p| p.close_sftp_session(&sid).is_ok()),
            SessionType::Mysql | SessionType::Postgres => state
                .proxy_db
                .as_ref()
                .is_some_and(|p| p.close_session(&sid).is_ok()),
            SessionType::IacsTunnel => state
                .proxy_iacs
                .as_ref()
                .is_some_and(|p| p.terminate_tunnel(&sid, reason).is_ok()),
        };
        if sent {
            resent += 1;
        }
    }
    resent + resend_lost_revocations(state, &mut conn, lately).await
}

/// Tell the proxies again the mandates revoked since `lately`. A mandate a
/// newer one replaced is not one: its connections live on.
async fn resend_lost_revocations(
    state: &AppState,
    conn: &mut crate::db::DbConnection,
    lately: chrono::DateTime<chrono::Utc>,
) -> usize {
    use crate::schema::{db_mandates as sql, sftp_mandates as sftp};
    let replaced = shared::mandate::REVOKE_REASON_SUPERSEDED;
    let of_sftp = sftp::table
        .filter(sftp::revoked_at.ge(lately))
        .filter(sftp::revoke_reason.is_distinct_from(replaced))
        .select(sftp::uuid)
        .load::<uuid::Uuid>(conn)
        .await;
    let of_sql = sql::table
        .filter(sql::revoked_at.ge(lately))
        .filter(sql::revoke_reason.is_distinct_from(replaced))
        .select(sql::uuid)
        .load::<uuid::Uuid>(conn)
        .await;
    let (of_sftp, of_sql) = match (of_sftp, of_sql) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) => {
            tracing::warn!(error = %e, "resend revocation: list failed");
            return 0;
        }
    };
    let told_ssh = state.ssh_proxy.as_ref().map_or(0, |proxy| {
        let told = |m: &&uuid::Uuid| proxy.revoke_sftp_mandate(&m.to_string()).is_ok();
        of_sftp.iter().filter(told).count()
    });
    let told_sql = state.proxy_db.as_ref().map_or(0, |proxy| {
        let told = |m: &&uuid::Uuid| proxy.revoke_mandate(&m.to_string()).is_ok();
        of_sql.iter().filter(told).count()
    });
    told_ssh + told_sql
}

/// Push the /sessions and /sessions/active page refreshes once after a
/// termination batch. Kept separate from [`terminate_live_session`] so
/// multi-session callers (deactivation, revocation cascade) broadcast a
/// single update instead of one per terminated row.
pub async fn broadcast_session_list_updates(state: &AppState) {
    crate::tasks::dashboard::push_session_list_update(
        &state.broadcast,
        &state.db_pool,
        state.config.industrial.enabled,
    )
    .await;
    crate::tasks::dashboard::push_active_sessions_update(
        &state.broadcast,
        &state.db_pool,
        state.config.industrial.enabled,
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What is kept of who acts never grows without end.
    #[test]
    fn limit_the_authors_kept_are_bounded() {
        let mut known = std::collections::HashMap::new();
        for id in 0..KNOWN_MAX as i32 {
            remember(&mut known, &id.to_string(), id);
        }
        assert_eq!(known.len(), KNOWN_MAX);
        remember(&mut known, "one more", -1);
        assert_eq!(known.len(), 1);
        assert_eq!(known.get("one more"), Some(&-1));
    }
}
