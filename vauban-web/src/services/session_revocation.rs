//! VAUBAN Web - Login-session revocation service.
//!
//! Central seam for revoking `auth_sessions` rows when a privilege- or
//! credential-affecting mutation lands on a user:
//!
//! - role change (`is_superuser` / `is_staff`) via the admin edit form,
//! - password change (admin-forced or self-service rotation),
//! - account deactivation (SEC-07, which layers proxy-session termination
//!   and API-key disabling on top of this seam).
//!
//! This is the *event-driven* half of the privilege-revocation contract.
//! The *invariant* half lives in
//! [`crate::middleware::auth`]::`verify_session_with_timeouts`, which
//! denies any session whose JWT role claims diverge from the `users` row
//! (fail-closed, zero extra queries). The two layers are independent:
//! even if a future write path forgets to call this service, the
//! per-request invariant caps the exposure window at a single request
//! for role changes. Password changes are NOT covered by the invariant
//! (the hash is not a claim), so every `password_hash` write site MUST
//! call into this module -- pinned by
//! `tests/security/privilege_revocation_test.rs`.

use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use uuid::Uuid;

use crate::AppState;
use crate::schema::auth_sessions;
use crate::services::mcp_persist::done_or_carried_on;

/// Delete the login sessions of `user_id` and force-logout the matching
/// browser tabs over WebSocket (best-effort side channel).
///
/// When `keep` carries the `auth_sessions.uuid` of the caller's own
/// session, that row survives (self-service password rotation must not
/// log out the browser that performed it) and the WebSocket force-logout
/// is narrowed to connections positively attributed to a *deleted*
/// session via its `token_hash`. Connections whose registry hash went
/// stale (cookie rotation) are cleaned up by the next authenticated
/// request instead: the row is gone, so the auth middleware denies it.
///
/// When `keep` is `None`, every session dies and every connection of the
/// user receives the force-logout redirect -- the exact SEC-07
/// deactivation behavior.
///
/// Returns whether everything is revoked. What the database refuses is
/// tried again, then goes on in the background: `false` is told to whoever
/// acted ([`STILL_REVOKING`]). The DB delete is the authoritative act;
/// WebSocket delivery failures are logged and ignored.
pub async fn revoke_auth_sessions(
    state: &AppState,
    user_id: i32,
    user_uuid: &str,
    keep: Option<Uuid>,
    reason: &'static str,
) -> bool {
    // Live views opened from the revoked login sessions are cut now,
    // not at their next re-validation.
    if let Ok(operator) = Uuid::parse_str(user_uuid) {
        use crate::services::live_observation::EndCause;
        match keep {
            None => state
                .live_observation
                .end_operator(operator, EndCause::AuthExpired),
            Some(kept) => {
                state
                    .live_observation
                    .end_operator_except(operator, kept, EndCause::AuthExpired)
            }
        }
    }

    let (owned, user) = (state.clone(), user_uuid.to_string());
    let sessions = done_or_carried_on("revocation of login sessions", move || {
        let (state, user) = (owned.clone(), user.clone());
        async move { delete_sessions(&state, user_id, &user, keep, reason).await }
    })
    .await;

    // Every login session of the account dies: what was minted for it
    // goes too. Its SFTP mandates are revoked, which also closes the
    // connections opened with them, and its SQL mandates, with the tunnels
    // they opened.
    let mandates = match keep {
        Some(_) => true,
        None => {
            let (owned, user) = (state.clone(), user_uuid.to_string());
            done_or_carried_on("revocation of mandates", move || {
                let (state, user) = (owned.clone(), user.clone());
                async move { revoke_mandates(&state, user_id, &user, reason).await }
            })
            .await
        }
    };
    sessions && mandates
}

/// Added to what the administrator reads when a revocation is not finished.
pub const STILL_REVOKING: &str = "The database does not answer: some sessions, mandates or keys of \
     this account are not closed yet. Vauban keeps trying; look again in a few minutes.";

async fn delete_sessions(
    state: &AppState,
    user_id: i32,
    user_uuid: &str,
    keep: Option<Uuid>,
    reason: &str,
) -> Result<(), String> {
    let doomed: Vec<String> = {
        let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
        // No session has the nil identifier.
        let kept = keep.unwrap_or(Uuid::nil());
        diesel::delete(
            auth_sessions::table
                .filter(auth_sessions::user_id.eq(user_id))
                .filter(auth_sessions::uuid.ne(kept)),
        )
        .returning(auth_sessions::token_hash)
        .get_results(&mut conn)
        .await
        .map_err(|e| e.to_string())?
    };

    let logged_out = crate::services::session_activity::force_logout_oob(reason);
    match keep {
        None => {
            state
                .user_connections
                .send_personalized(user_uuid, |_token_hash| logged_out.clone())
                .await;
        }
        Some(_) => {
            for hash in &doomed {
                state
                    .user_connections
                    .send_to_matching(user_uuid, hash, &logged_out)
                    .await;
            }
        }
    }

    tracing::info!(
        user_id,
        user_uuid = %user_uuid,
        reason = %reason,
        deleted = doomed.len(),
        kept_current = keep.is_some(),
        "Revoked login sessions"
    );
    if !doomed.is_empty() {
        let details = serde_json::json!({
            "target": user_uuid, "sessions": doomed.len(), "reason": reason,
        });
        let kind = shared::messages::AuditEventType::AuthSessionRevoked;
        let line = crate::ipc::AuditEvent::new(kind, details.to_string());
        crate::services::audit::correct_apart(state, line);
    }
    Ok(())
}

async fn revoke_mandates(
    state: &AppState,
    user_id: i32,
    user_uuid: &str,
    reason: &str,
) -> Result<(), String> {
    use crate::services::{db_mandate, sftp_mandate};
    // Both whatever becomes of the first.
    let sftp = sftp_mandate::revoke_for(state, Some(user_id), None, user_uuid).await;
    let sql = db_mandate::revoke_for(state, Some(user_id), None, user_uuid).await;
    let (sftp, sql) = (sftp?, sql?);
    if sftp + sql > 0 {
        tracing::info!(
            user_uuid = %user_uuid,
            reason = %reason,
            sftp,
            sql,
            "Mandates revoked with the login sessions"
        );
    }
    Ok(())
}
