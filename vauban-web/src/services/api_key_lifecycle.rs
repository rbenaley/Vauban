//! TRUSTED R2.2 — post-compromise API key (`vbn_`) lifecycle.
//!
//! On revoke or rotate: emit critical WORM + immediately terminate live
//! MCP sessions that were opened with that key (do not wait for recheck).

use crate::AppState;
use crate::error::AppError;
use crate::ipc::AuditEvent;
use crate::models::api_key::ApiKeyScope;
use crate::models::session::ProxySession;
use crate::schema::{proxy_sessions, users};
use crate::services::mcp_lost_answer::{Fate, Seen, answer_lost, fate};
use crate::services::mcp_recheck;
use crate::services::mcp_rule_audit::OUTCOME_UNKNOWN;
use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use shared::messages::AuditEventType;
use uuid::Uuid;

/// Soft-revoke or rotate aftermath: kill live MCP visits for this key + WORM.
/// `actor_user_uuid` is who did it, and announced it; `None` for the sanction
/// of a drift, which nobody decided and which announced the revocation in its
/// own line.
pub async fn after_api_key_invalidated(
    state: &AppState,
    key_uuid: Uuid,
    owner_user_id: i32,
    actor_user_uuid: Option<&str>,
    action: ApiKeyLifecycleAction,
) {
    let decided_by = match actor_user_uuid {
        Some(actor) => crate::services::session_termination::decided_by(state, actor).await,
        None => None,
    };
    let terminated = terminate_mcp_sessions_for_api_key(state, &key_uuid, decided_by).await;
    let details = serde_json::json!({
        "api_key_id": key_uuid.to_string(),
        "owner_user_id": owner_user_id,
        "action": action.as_str(),
        "mcp_sessions_terminated": terminated,
    })
    .to_string();
    let event_type = match action {
        ApiKeyLifecycleAction::Revoked => AuditEventType::ApiKeyRevoked,
        ApiKeyLifecycleAction::Rotated => AuditEventType::ApiKeyRotated,
    };
    // The revocation is in the log already, announced before it was made: this
    // line says what it ended.
    if let Some(actor) = actor_user_uuid.filter(|_| terminated > 0) {
        // Sent again while the audit refuses it: the key is already gone.
        let line = AuditEvent::new(event_type, details).user(actor.to_string());
        crate::services::audit::correct(state, line).await;
    }
    if terminated > 0 {
        mcp_recheck::notify_policy_changed(state, decided_by).await;
    }
}

/// Whether the key `key_uuid` of `owner` is revoked, asked after a revocation
/// whose answer was lost. Somebody else's key was not revoked by it.
async fn revocation_seen(state: &AppState, key_uuid: Uuid, owner: i32) -> Result<Seen<()>, String> {
    use crate::schema::api_keys;
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    let active: Option<bool> = api_keys::table
        .filter(api_keys::uuid.eq(key_uuid))
        .filter(api_keys::user_id.eq(owner))
        .select(api_keys::is_active)
        .first(&mut conn)
        .await
        .optional()
        .map_err(|e| e.to_string())?;
    Ok(Seen::made_or_before((active == Some(false)).then_some(())))
}

/// Shown when nobody can tell whether a key was revoked.
pub const REVOCATION_UNKNOWN: &str =
    "The answer was lost: the key may have been revoked. Look at your keys before you try again.";

/// The number of keys a revocation that ended with `error` took: one when the
/// key is revoked all the same. When nobody can tell, the log says so and the
/// visits are looked at again.
pub async fn revocation_failed(
    state: &AppState,
    (key_uuid, owner): (Uuid, i32),
    actor: &str,
    error: diesel::result::Error,
) -> Result<usize, AppError> {
    let seen = || revocation_seen(state, key_uuid, owner);
    match fate("API key revocation", answer_lost(&error), seen).await {
        Fate::Made(()) => Ok(1),
        Fate::NotMade => Err(AppError::Internal(anyhow::anyhow!(
            "Failed to revoke API key: {error}"
        ))),
        Fate::Unknown => {
            let line = serde_json::json!({
                "api_key_id": key_uuid, "action": ApiKeyLifecycleAction::Revoked.as_str(),
                "applied": null, "reason": OUTCOME_UNKNOWN,
            });
            let line = AuditEvent::new(AuditEventType::ApiKeyRevoked, line.to_string());
            crate::services::audit::correct_apart(state, line.user(actor.to_string()));
            let by = crate::services::session_termination::decided_by(state, actor).await;
            mcp_recheck::notify_policy_changed(state, by).await;
            Err(AppError::Unavailable {
                sentence: REVOCATION_UNKNOWN,
                cause: format!("revocation of an API key: {error}"),
            })
        }
    }
}

/// Why a request to issue a key is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IssueRefusal {
    /// The caller does not hold the Casbin permission named here.
    #[error("Insufficient privileges: {0} required")]
    MissingPermission(&'static str),
    #[error("The Provision scope cannot be combined with another scope")]
    ProvisionIsExclusive,
    #[error("Choose at least one scope: a key without any could do nothing")]
    NoScope,
    #[error("Choose how long the key works")]
    NoExpiry,
}

/// The lifetimes the form offers, in days.
pub const LIFETIMES_DAYS: [i64; 5] = [1, 7, 30, 90, 365];

/// The end of a new key: one of [`LIFETIMES_DAYS`], none when `never` was
/// chosen. Anything else is refused: a choice nobody can read is not "never".
pub fn expiry_to_issue(
    days: Option<i64>,
    never: bool,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Option<chrono::DateTime<chrono::Utc>>, IssueRefusal> {
    match days {
        None if never => Ok(None),
        Some(days) if LIFETIMES_DAYS.contains(&days) => {
            Ok(Some(now + chrono::Duration::days(days)))
        }
        _ => Err(IssueRefusal::NoExpiry),
    }
}

/// What a revocation writes. Nothing makes the key active again.
#[must_use]
pub fn revoked_now() -> RevokedNow {
    RevokedNow {
        is_active: false,
        revoked_at: chrono::Utc::now(),
    }
}

/// See [`revoked_now`].
#[derive(Debug, Clone, AsChangeset)]
#[diesel(table_name = crate::schema::api_keys)]
pub struct RevokedNow {
    is_active: bool,
    revoked_at: chrono::DateTime<chrono::Utc>,
}

/// The scopes a new key gets from those posted, or a refusal.
///
/// Unknown values are dropped, as they always were. `admin` and
/// `provision` each need their own permission: the form shows them only
/// to those who hold it, and a posted form proves nothing about what
/// was shown.
pub fn scopes_to_issue(
    posted: Option<&[String]>,
    perms: &crate::auth::PermissionContext,
) -> Result<Vec<ApiKeyScope>, IssueRefusal> {
    let mut scopes: Vec<ApiKeyScope> = Vec::new();
    for scope in posted
        .unwrap_or_default()
        .iter()
        .filter_map(|s| ApiKeyScope::parse(s))
    {
        if !scopes.contains(&scope) {
            scopes.push(scope);
        }
    }
    if scopes.contains(&ApiKeyScope::Admin) && !perms.api_keys_issue_admin {
        return Err(IssueRefusal::MissingPermission("api_keys:issue_admin"));
    }
    if scopes.contains(&ApiKeyScope::Provision) {
        if !perms.api_keys_issue_provision {
            return Err(IssueRefusal::MissingPermission("api_keys:issue_provision"));
        }
        if scopes.len() > 1 {
            return Err(IssueRefusal::ProvisionIsExclusive);
        }
    }
    if scopes.is_empty() {
        return Err(IssueRefusal::NoScope);
    }
    Ok(scopes)
}

/// The line of a key about to be issued: which one, what it may do and until
/// when. Never the key nor its hash.
#[must_use]
pub fn issued_details(
    key_uuid: Uuid,
    scopes: &[ApiKeyScope],
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
) -> serde_json::Value {
    serde_json::json!({
        "api_key_id": key_uuid.to_string(),
        "scopes": scopes,
        "expires_at": expires_at.map(|at| at.to_rfc3339()),
    })
}

#[derive(Debug, Clone, Copy)]
pub enum ApiKeyLifecycleAction {
    Revoked,
    Rotated,
}

impl ApiKeyLifecycleAction {
    fn as_str(self) -> &'static str {
        match self {
            Self::Revoked => "revoked",
            Self::Rotated => "rotated",
        }
    }
}

type OpenVisit = (ProxySession, Uuid);

/// Every open MCP visit with its owner. No connection is kept.
async fn open_visits(state: &AppState) -> Result<Vec<OpenVisit>, String> {
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    proxy_sessions::table
        .inner_join(users::table.on(users::id.eq(proxy_sessions::user_id)))
        .filter(proxy_sessions::session_type.eq("mcp"))
        .filter(proxy_sessions::status.eq_any(["connecting", "active", "suspended", "approved"]))
        .select((ProxySession::as_select(), users::uuid))
        .load(&mut conn)
        .await
        .map_err(|e| e.to_string())
}

/// Terminate live MCP sessions whose `metadata.api_key_id` matches. A list
/// the database does not give is left to the MCP recheck, which reads the
/// key of every visit.
async fn terminate_mcp_sessions_for_api_key(
    state: &AppState,
    key_uuid: &Uuid,
    decided_by: Option<i32>,
) -> usize {
    let key_str = key_uuid.to_string();
    let candidates = match open_visits(state).await {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!(error = %e, "R2.2: list MCP sessions for API key failed");
            return 0;
        }
    };
    mcp_recheck::cut_then_decide(state, async {
        let mut n = 0usize;
        for (session, user_uuid) in candidates {
            let opened_with = session.metadata.get("api_key_id").and_then(|v| v.as_str());
            if opened_with != Some(key_str.as_str()) {
                continue;
            }
            match crate::services::session_termination::terminate_live_session(
                state,
                &session,
                mcp_recheck::REASON_API_KEY_INACTIVE,
                decided_by,
            )
            .await
            {
                Ok(_) => {
                    n += 1;
                    tracing::info!(
                        session_id = %session.uuid,
                        api_key_id = %key_str,
                        user = %user_uuid,
                        "R2.2: terminated MCP session after API key invalidation"
                    );
                }
                Err(e) => tracing::warn!(
                    session_id = %session.uuid,
                    error = %e,
                    "R2.2: terminate after API key invalidation failed"
                ),
            }
        }
        n
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::PermissionContext;
    use proptest::prelude::*;

    fn perms(admin: bool, provision: bool) -> PermissionContext {
        PermissionContext {
            api_keys_issue_admin: admin,
            api_keys_issue_provision: provision,
            ..PermissionContext::default()
        }
    }

    fn posted(scopes: &[&str]) -> Vec<String> {
        scopes.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn self_service_scopes_need_no_permission() {
        let none = perms(false, false);
        // Every box unticked: nothing is granted in their place.
        for nothing in [None, Some(vec![]), Some(posted(&["bogus"]))] {
            assert_eq!(
                scopes_to_issue(nothing.as_deref(), &none),
                Err(IssueRefusal::NoScope)
            );
        }
        assert_eq!(
            scopes_to_issue(Some(&posted(&["read", "secrets", "read", "bogus"])), &none),
            Ok(vec![ApiKeyScope::Read, ApiKeyScope::Secrets])
        );
    }

    #[test]
    fn a_lifetime_nobody_offered_is_rejected() {
        let now = chrono::Utc::now();
        for days in LIFETIMES_DAYS {
            assert_eq!(
                expiry_to_issue(Some(days), false, now),
                Ok(Some(now + chrono::Duration::days(days)))
            );
        }
        assert_eq!(expiry_to_issue(None, true, now), Ok(None));
        for days in [None, Some(0), Some(-1), Some(2), Some(i64::MAX)] {
            assert_eq!(
                expiry_to_issue(days, false, now),
                Err(IssueRefusal::NoExpiry),
                "{days:?}"
            );
        }
    }

    #[test]
    fn attack_forged_scope_without_its_permission_is_rejected() {
        for (scope, permission) in [
            ("admin", "api_keys:issue_admin"),
            ("provision", "api_keys:issue_provision"),
        ] {
            // Holding the other permission does not help.
            let other = perms(scope != "admin", scope != "provision");
            for held in [perms(false, false), other] {
                assert_eq!(
                    scopes_to_issue(Some(&posted(&[scope])), &held),
                    Err(IssueRefusal::MissingPermission(permission))
                );
            }
        }
    }

    #[test]
    fn provision_with_another_scope_is_rejected() {
        for other in ["read", "write", "admin", "secrets"] {
            assert_eq!(
                scopes_to_issue(Some(&posted(&["provision", other])), &perms(true, true)),
                Err(IssueRefusal::ProvisionIsExclusive)
            );
        }
    }

    proptest! {
        /// Whatever is posted, a key that comes out holds only what the
        /// caller may issue, and `provision` alone.
        #[test]
        fn issued_scopes_never_exceed_the_permissions(
            posted in prop::collection::vec(
                prop::sample::select(vec!["read", "write", "admin", "secrets", "provision", "x"]),
                0..6,
            ),
            admin in any::<bool>(),
            provision in any::<bool>(),
        ) {
            let posted: Vec<String> = posted.into_iter().map(str::to_string).collect();
            if let Ok(scopes) = scopes_to_issue(Some(&posted), &perms(admin, provision)) {
                prop_assert!(admin || !scopes.contains(&ApiKeyScope::Admin));
                prop_assert!(provision || !scopes.contains(&ApiKeyScope::Provision));
                prop_assert!(!scopes.contains(&ApiKeyScope::Provision) || scopes.len() == 1);
                prop_assert!(!scopes.is_empty());
            }
        }
    }
}
