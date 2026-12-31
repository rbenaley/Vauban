//! MCP Phase C session control: suspend / resume / HITL decisions
//! (docs/specs/vauban-mcp/09-borne-session.md).

use crate::AppState;
use crate::error::{AppError, AppResult};
use crate::ipc::ProxyMcpClient;
use crate::models::session::{ProxySession, SessionStatus, SessionType};
use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use tracing::info;
use uuid::Uuid;
use vauban_db::schema::proxy_sessions::dsl::{
    proxy_sessions, status as status_col, uuid as uuid_col,
};

/// Suspend a live MCP session (DB + proxy IPC). Requires `sessions:supervise`
/// at the handler layer.
pub async fn suspend_mcp_session(
    state: &AppState,
    session: &ProxySession,
    reason: &str,
    actor_user_id: &str,
) -> AppResult<ProxySession> {
    ensure_mcp(session)?;
    let sid = session.uuid.to_string();
    let st = session.status_enum();
    if st == SessionStatus::Suspended {
        return Ok(session.clone());
    }
    if !st.is_live() {
        return Err(AppError::Validation(
            "session is not live and cannot be suspended".into(),
        ));
    }

    let Some(ref proxy) = state.proxy_mcp else {
        return Err(AppError::Ipc("vauban-proxy-mcp unavailable".into()));
    };
    proxy.suspend_session(&sid, reason, actor_user_id)?;

    let updated = set_status_if_open(state, session.uuid, SessionStatus::Suspended)
        .await?
        .ok_or_else(|| AppError::Validation("session ended while suspending".into()))?;
    notify_mcp_session_state(state, "suspended").await;
    Ok(updated)
}

/// Resume a suspended MCP session. Handler enforces owner **or**
/// `sessions:supervise`.
pub async fn resume_mcp_session(
    state: &AppState,
    session: &ProxySession,
    actor_user_id: &str,
) -> AppResult<ProxySession> {
    ensure_mcp(session)?;
    let sid = session.uuid.to_string();
    if session.status_enum() == SessionStatus::Terminated
        || session.status_enum() == SessionStatus::Expired
        || session.status_enum() == SessionStatus::Failed
    {
        return Err(AppError::Validation(
            "session is ended and cannot be resumed".into(),
        ));
    }
    // Prefer Suspended in DB, but tolerate Active briefly before state-notify lands.

    let Some(ref proxy) = state.proxy_mcp else {
        return Err(AppError::Ipc("vauban-proxy-mcp unavailable".into()));
    };
    proxy.resume_session(&sid, actor_user_id)?;

    let updated = set_status_if_open(state, session.uuid, SessionStatus::Active)
        .await?
        .ok_or_else(|| AppError::Validation("session ended while resuming".into()))?;
    notify_mcp_session_state(state, "active").await;
    Ok(updated)
}

/// `event` of the supervisor's HITL decision, audited by web before it is
/// sent to the proxy (which applies it and records `mcp_hitl_decided`).
pub const HITL_DECISION_REQUESTED_EVENT: &str = "mcp_hitl_decision_requested";
/// `event` of the line correcting a decision audited that did not do what
/// it says: never sent, or not applied by the proxy (its `reason`).
pub const HITL_DECISION_NOT_APPLIED_EVENT: &str = "mcp_hitl_decision_requested_not_applied";

/// The audited details of a supervisor's HITL decision (`reason` on the
/// correcting line of one that was not sent or not applied).
#[must_use]
pub fn hitl_decision_audit_details(
    session_id: &str,
    pending_id: &str,
    tool: &str,
    decision: &str,
    actor_user_id: &str,
    not_applied: Option<&str>,
) -> serde_json::Value {
    let mut details = serde_json::json!({
        "event": HITL_DECISION_REQUESTED_EVENT,
        "session_id": session_id,
        "pending_id": pending_id,
        "tool": tool,
        "decision": decision,
        "actor_user_id": actor_user_id,
    });
    if let Some(reason) = not_applied {
        details["event"] = HITL_DECISION_NOT_APPLIED_EVENT.into();
        details["reason"] = reason.into();
    }
    details
}

/// Send a supervisor's HITL decision line through the confirmed audit
/// path; `Err` when the audit did not confirm it. A decision whose answer
/// did not come in time may be written all the same: its correction follows
/// (`audit_not_confirmed`), since it is not sent to the proxy.
pub async fn audit_hitl_decision(
    state: &AppState,
    details: &serde_json::Value,
) -> Result<(), String> {
    crate::services::audit::announce(state, hitl_decision_line(details), || {
        let mut correction = details.clone();
        correction["event"] = HITL_DECISION_NOT_APPLIED_EVENT.into();
        correction["reason"] = "audit_not_confirmed".into();
        hitl_decision_line(&correction)
    })
    .await
}

/// Send the line correcting a decision that did not do what it says; one
/// the audit refuses is sent again (`services::audit::correct`).
pub async fn correct_hitl_decision(state: &AppState, details: &serde_json::Value) {
    crate::services::audit::correct(state, hitl_decision_line(details)).await;
}

fn hitl_decision_line(details: &serde_json::Value) -> crate::ipc::AuditEvent {
    let text = |key: &str| details[key].as_str().unwrap_or_default().to_string();
    crate::ipc::AuditEvent::new(
        shared::messages::AuditEventType::McpHitlDecided,
        details.to_string(),
    )
    .user(text("actor_user_id"))
    .session(text("session_id"))
}

/// Forward HITL approve|deny to the proxy; its answer comes back on the
/// receiver.
pub fn hitl_decide(
    proxy: &ProxyMcpClient,
    sent: crate::ipc::SentDecision,
) -> AppResult<tokio::sync::oneshot::Receiver<crate::ipc::HitlOutcome>> {
    proxy.hitl_decision(sent)
}

fn ensure_mcp(session: &ProxySession) -> AppResult<()> {
    if session.session_type != SessionType::Mcp {
        return Err(AppError::Validation(
            "suspend/resume/HITL only apply to MCP sessions".into(),
        ));
    }
    Ok(())
}

/// Moves a session that is still live or suspended, in one statement, so
/// a notify or control racing a termination cannot bring an ended session
/// back. `None` when nothing moved. The proxy has already done it: a write
/// the database refuses is tried again, briefly, so that it never lands
/// after a newer one.
async fn set_status_if_open(
    state: &AppState,
    session_uuid: Uuid,
    status: SessionStatus,
) -> AppResult<Option<ProxySession>> {
    const WAITS: [std::time::Duration; 2] = [
        std::time::Duration::from_millis(200),
        std::time::Duration::from_secs(1),
    ];
    crate::services::mcp_persist::until_done("state of an MCP visit", &WAITS, || async {
        let mut conn = state
            .db_pool
            .get()
            .await
            .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {e}")))?;
        diesel::update(
            proxy_sessions
                .filter(uuid_col.eq(session_uuid))
                // The MCP proxy speaks for MCP visits only.
                .filter(crate::schema::proxy_sessions::session_type.eq(SessionType::Mcp))
                .filter(status_col.eq_any(SessionStatus::OPEN_AS_STR)),
        )
        .set(status_col.eq(status.as_str()))
        .get_result::<ProxySession>(&mut conn)
        .await
        .optional()
        .map_err(AppError::Database)
    })
    .await
}

/// [`apply_proxy_state_notify`], in the order the proxy spoke: a pause
/// written late never covers the resume that followed it. An end waits for
/// nothing: it holds over either.
pub async fn apply_in_turn(
    state: &AppState,
    turn: super::mcp_notice_order::Turn,
    session_id: &str,
    status: &str,
    reason: &str,
) -> AppResult<()> {
    let notice = apply_proxy_state_notify(state, session_id, status, reason);
    if status == "terminated" {
        return notice.await;
    }
    turn.write(notice).await.unwrap_or(Ok(()))
}

/// Apply proxy→web `McpSessionStateNotify` (envelope auto-suspend / resume).
pub async fn apply_proxy_state_notify(
    state: &AppState,
    session_id: &str,
    status: &str,
    reason: &str,
) -> AppResult<()> {
    let session_uuid = Uuid::parse_str(session_id)
        .map_err(|_| AppError::Validation(format!("invalid session_id: {session_id}")))?;
    if status == "terminated" {
        return apply_proxy_termination(state, session_uuid, reason).await;
    }
    let target = match status {
        "suspended" => SessionStatus::Suspended,
        "active" => SessionStatus::Active,
        other => {
            return Err(AppError::Validation(format!(
                "unknown MCP state notify status: {other}"
            )));
        }
    };
    let Some(updated) = set_status_if_open(state, session_uuid, target).await? else {
        info!(
            session_id = %session_id,
            status = status,
            reason = reason,
            "MCP proxy state notify ignored: session already ended"
        );
        return Ok(());
    };
    info!(
        session_id = %session_id,
        status = status,
        reason = reason,
        session_type = ?updated.session_type,
        "MCP proxy state notify applied to DB"
    );
    crate::services::session_termination::broadcast_session_list_updates(state).await;
    notify_mcp_session_state(state, status).await;
    Ok(())
}

/// The proxy ended a visit by itself (an expired visit, a client identity
/// drift, a foreign `Mcp-Session-Id`): record the end and its reason. A
/// visit web already ended stays as it is. The visit is over in the proxy
/// whatever happens here, so the write is tried again while the database is
/// away.
async fn apply_proxy_termination(
    state: &AppState,
    session_uuid: Uuid,
    reason: &str,
) -> AppResult<()> {
    use crate::schema::proxy_sessions::dsl::{disconnected_at, termination_reason};
    let reason: String = reason.chars().take(200).collect();
    let ended_at = chrono::Utc::now();
    let ended: Option<i32> = crate::services::mcp_persist::until_done(
        "end of an MCP visit",
        &crate::services::mcp_persist::RETRY_WAITS,
        || async {
            let mut conn = state
                .db_pool
                .get()
                .await
                .map_err(|e| AppError::Internal(anyhow::anyhow!("DB error: {e}")))?;
            diesel::update(
                proxy_sessions
                    .filter(uuid_col.eq(session_uuid))
                    // The MCP proxy speaks for MCP visits only.
                    .filter(crate::schema::proxy_sessions::session_type.eq(SessionType::Mcp))
                    .filter(status_col.eq_any(SessionStatus::OPEN_AS_STR)),
            )
            .set((
                status_col.eq(SessionStatus::Terminated.as_str()),
                disconnected_at.eq(Some(ended_at)),
                termination_reason.eq(Some(reason.as_str())),
            ))
            .returning(crate::schema::proxy_sessions::id)
            .get_result(&mut conn)
            .await
            .optional()
            .map_err(AppError::Database)
        },
    )
    .await?;
    if let Some(id) = ended {
        show_recording_of_ended_visit(state, id);
        info!(session_id = %session_uuid, reason = %reason, "MCP visit ended by the proxy");
        crate::services::session_termination::broadcast_session_list_updates(state).await;
    }
    Ok(())
}

/// Put the recording of a visit that just ended on its row, for every way a
/// visit ends: a first look once the proxy has had time to seal it, and a
/// second one once no seal can come any more, which takes a late seal or
/// seals what a dead proxy left. A look at a visit already done is a no-op.
pub(crate) fn show_recording_of_ended_visit(state: &AppState, session_pk: i32) {
    use crate::services::recording_hydrator::{enqueue_hydration, mcp_place};
    // Its own task and connection: some callers still hold theirs.
    let state = state.clone();
    std::mem::drop(tokio::spawn(async move {
        let recording = &state.config.recording;
        let base = &recording.storage_path;
        if let Err(e) =
            mcp_place::place_recordings_of_ended_visits(&state.db_pool, base, Some(session_pk))
                .await
        {
            tracing::warn!(session_pk, error = %e, "place of an MCP recording not written; the next start of web or daily pass writes it");
        }
        for wait in [
            recording.hydration_enqueue_delay_secs,
            recording.hydration_missing_meta_grace_secs + 5,
        ] {
            std::mem::drop(enqueue_hydration(
                &state,
                session_pk,
                std::time::Duration::from_secs(wait),
            ));
        }
    }));
}

/// Tell supervisors a visit was suspended or resumed. No id, user or
/// reason travels: their pages reload the rows under their own rights.
async fn notify_mcp_session_state(state: &AppState, status: &str) {
    let event_type = if status == "suspended" {
        "mcp_session_suspended"
    } else {
        "mcp_session_resumed"
    };
    let _ = state
        .broadcast
        .send(
            &crate::services::broadcast::WsChannel::AdminMcpSupervision,
            crate::services::broadcast::WsMessage::signal(
                "jit-notification",
                &serde_json::json!({"type": event_type}),
            ),
        )
        .await;
}

#[cfg(test)]
mod tests {
    /// Wire: a supervisor's HITL decision line and its correction, as an
    /// auditor reads them; literals frozen.
    #[test]
    fn hitl_decision_lines_keep_their_wire_shape() {
        use super::hitl_decision_audit_details as d;
        assert_eq!(
            d("s", "p", "t", "approve", "u", None),
            serde_json::json!({"event": "mcp_hitl_decision_requested", "session_id": "s",
                "pending_id": "p", "tool": "t", "decision": "approve", "actor_user_id": "u"})
        );
        assert_eq!(
            d("s", "p", "t", "deny", "u", Some("proxy_unreachable")),
            serde_json::json!({"event": "mcp_hitl_decision_requested_not_applied",
                "session_id": "s", "pending_id": "p", "tool": "t", "decision": "deny",
                "actor_user_id": "u", "reason": "proxy_unreachable"})
        );
    }

    /// Every signal sent to the MCP supervisors' channel has a page that
    /// listens for it: none is sent for nothing.
    #[test]
    fn every_mcp_supervision_signal_has_a_listener() {
        let pages = [
            include_str!("../../templates/sessions/active_list.html"),
            include_str!("../../templates/sessions/mcp_hitl_list.html"),
            include_str!("../../templates/sessions/contestation_list.html"),
        ]
        .concat();
        for signal in [
            "mcp_session_suspended",
            "mcp_session_resumed",
            "mcp_hitl_pending",
            "mcp_hitl_decided",
            "mcp_contestation_",
        ] {
            assert!(
                pages.contains(&format!("indexOf('{signal}')")),
                "no page listens for {signal}"
            );
        }
    }

    #[test]
    fn ensure_mcp_rejects_non_mcp_sessions() {
        let src = include_str!("mcp_control.rs");
        let prod = src.split("#[cfg(test)]").next().unwrap_or(src);
        assert!(
            prod.contains("session.session_type != SessionType::Mcp"),
            "suspend/resume/HITL must refuse non-MCP sessions"
        );
        assert!(
            prod.contains("proxy.suspend_session") && prod.contains("proxy.resume_session"),
            "suspend/resume must talk to vauban-proxy-mcp"
        );
        assert!(
            prod.contains("hitl_decision") && prod.contains("fn hitl_decide"),
            "HITL decide must forward to the proxy"
        );
    }

    #[test]
    fn proxy_state_notify_only_maps_suspended_and_active() {
        let src = include_str!("mcp_control.rs");
        let start = src
            .find("fn apply_proxy_state_notify")
            .expect("apply_proxy_state_notify");
        let body = &src[start..];
        assert!(body.contains("\"suspended\"") && body.contains("\"active\""));
        assert!(body.contains("unknown MCP state notify status"));
        assert!(body.contains("broadcast_session_list_updates"));
    }

    /// Every writer of the end of an MCP visit has its recording shown, and
    /// the general cleanup, which gives no reason, never ends one.
    #[test]
    fn every_end_of_an_mcp_visit_shows_its_recording() {
        for (file, src) in [
            ("mcp_control", include_str!("mcp_control.rs")),
            ("mcp_recheck", include_str!("mcp_recheck.rs")),
            ("mcp_session", include_str!("mcp_session.rs")),
            (
                "session_termination",
                include_str!("session_termination.rs"),
            ),
        ] {
            let prod = src.split("#[cfg(test)]").next().unwrap();
            assert!(prod.contains("show_recording_of_ended_visit("), "{file}");
        }
        let cleanup = include_str!("../tasks/cleanup.rs");
        let body = cleanup
            .split("async fn terminate_expired_proxy_sessions")
            .nth(1);
        let body = body.unwrap().split("async fn ").next().unwrap();
        assert!(body.contains("session_type.ne(SessionType::Mcp)"));
        // The other services that end sessions do it through one of these.
        let listed = [
            "mcp_control",
            "mcp_recheck",
            "mcp_session",
            "session_termination",
        ];
        let services = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/services");
        for entry in std::fs::read_dir(services).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_stem().unwrap().to_string_lossy().into_owned();
            if !path.is_file() || !name.starts_with("mcp_") || listed.contains(&name.as_str()) {
                continue;
            }
            let src = std::fs::read_to_string(&path).unwrap();
            let prod = src.split("#[cfg(test)]").next().unwrap();
            assert!(!prod.contains("status.eq(\"terminated\"),"), "{name}");
        }
    }
}
