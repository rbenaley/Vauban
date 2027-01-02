//! What a mandate rests on, read from the database: the access rule of
//! one protocol, the approval of that same protocol when the rule asks
//! for one, and the account of the owner.
//!
//! Shared by the mandate families. The protocol is a parameter and is
//! the point of the filter on approvals: an approval granted for a
//! terminal says nothing about file transfer, and one granted for
//! MySQL says nothing about PostgreSQL.

use chrono::{DateTime, Utc};
use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use shared::messages::AccessResponse;
use uuid::Uuid;

use crate::db::DbConnection;
use crate::handlers::handle_check_access_by_uuid;
use crate::schema::{proxy_sessions, users};

/// What the rule grants, with the approval when one is required.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Grant {
    pub max_session_duration: Option<i32>,
    pub approval_expires_at: Option<DateTime<Utc>>,
    /// What a session opened under it notes ([`shared::opening_notes`]).
    pub notes: serde_json::Value,
}

/// Why nothing is granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotGranted {
    NoRule,
    /// The rule asks for an approval and none is valid for this protocol.
    NeedsApproval,
    /// The database did not say: nothing is granted, and nothing is said to
    /// be withdrawn.
    Unread,
}

/// A valid approval of one protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Approval {
    pub uuid: Uuid,
    pub expires_at: Option<DateTime<Utc>>,
    pub max_session_duration: Option<i32>,
}

/// The live approval of `user_id` on `asset_id` **for `protocol`**.
pub(crate) async fn find_approval(
    conn: &mut DbConnection,
    user_id: i32,
    asset_id: i32,
    protocol: &str,
    now: DateTime<Utc>,
) -> QueryResult<Option<Approval>> {
    let found = proxy_sessions::table
        .filter(proxy_sessions::user_id.eq(user_id))
        .filter(proxy_sessions::asset_id.eq(asset_id))
        .filter(proxy_sessions::session_type.eq(protocol))
        .filter(proxy_sessions::status.eq("approved"))
        .filter(
            proxy_sessions::expires_at
                .is_null()
                .or(proxy_sessions::expires_at.gt(now)),
        )
        .order(proxy_sessions::approved_at.desc())
        .select((
            proxy_sessions::uuid,
            proxy_sessions::expires_at,
            proxy_sessions::max_session_duration,
        ))
        .first::<(Uuid, Option<DateTime<Utc>>, Option<i32>)>(conn)
        .await
        .optional()?;
    Ok(
        found.map(|(uuid, expires_at, max_session_duration)| Approval {
            uuid,
            expires_at,
            max_session_duration,
        }),
    )
}

/// The grant of the rule for `protocol`, with its approval when it asks for
/// one.
pub(crate) async fn evaluate(
    conn: &mut DbConnection,
    user_id: i32,
    user_uuid: &str,
    asset_id: i32,
    asset_uuid: &str,
    protocol: &str,
    now: DateTime<Utc>,
) -> Result<Grant, NotGranted> {
    use shared::opening_notes::opening_notes;
    let rule = match handle_check_access_by_uuid(conn, user_uuid, asset_uuid, protocol).await {
        AccessResponse::AccessChecked(rule) if rule.allowed => rule,
        AccessResponse::AccessChecked(_) => return Err(NotGranted::NoRule),
        _ => return Err(NotGranted::Unread),
    };
    let asks = (rule.require_mfa, rule.require_approval);
    if !rule.require_approval {
        return Ok(Grant {
            max_session_duration: rule.max_session_duration,
            approval_expires_at: None,
            notes: opening_notes(asks, None, None),
        });
    }
    let approval = find_approval(conn, user_id, asset_id, protocol, now)
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, protocol, "approval not read");
            NotGranted::Unread
        })?
        .ok_or(NotGranted::NeedsApproval)?;
    let secs = approval.max_session_duration;
    Ok(Grant {
        // The approver's duration wins over the rule's, as for a
        // terminal opened under an approval.
        max_session_duration: secs.or(rule.max_session_duration),
        approval_expires_at: approval.expires_at,
        notes: opening_notes(
            asks,
            secs.map(|_| rule.max_session_duration),
            Some((&approval.uuid.to_string(), secs)),
        ),
    })
}

/// The id of an account that exists, is active and is not deleted.
pub(crate) async fn active_user_id(conn: &mut DbConnection, user_uuid: Uuid) -> Option<i32> {
    users::table
        .filter(users::uuid.eq(user_uuid))
        .filter(users::is_active.eq(true))
        .filter(users::is_deleted.eq(false))
        .select(users::id)
        .first::<i32>(conn)
        .await
        .ok()
}
