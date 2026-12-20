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
use shared::messages::{AccessCheckResult, AccessResponse};
use uuid::Uuid;

use crate::db::DbConnection;
use crate::handlers::handle_check_access_by_uuid;
use crate::schema::{proxy_sessions, users};

/// What the rule grants, with the approval when one is required.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Grant {
    pub max_session_duration: Option<i32>,
    pub approval_expires_at: Option<DateTime<Utc>>,
}

/// A valid approval of one protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Approval {
    pub expires_at: Option<DateTime<Utc>>,
    pub max_session_duration: Option<i32>,
}

/// The live approval of `user_id` on `asset_id` **for `protocol`**. A
/// database error is no approval (fail-closed).
pub(crate) async fn find_approval(
    conn: &mut DbConnection,
    user_id: i32,
    asset_id: i32,
    protocol: &str,
    now: DateTime<Utc>,
) -> Option<Approval> {
    proxy_sessions::table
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
            proxy_sessions::expires_at,
            proxy_sessions::max_session_duration,
        ))
        .first::<(Option<DateTime<Utc>>, Option<i32>)>(conn)
        .await
        .ok()
        .map(|(expires_at, max_session_duration)| Approval {
            expires_at,
            max_session_duration,
        })
}

/// The grant of the rule for `protocol`. `Err(true)`: the rule asks
/// for an approval and none is valid for this protocol. `Err(false)`:
/// no rule grants it.
pub(crate) async fn evaluate(
    conn: &mut DbConnection,
    user_id: i32,
    user_uuid: &str,
    asset_id: i32,
    asset_uuid: &str,
    protocol: &str,
    now: DateTime<Utc>,
) -> Result<Grant, bool> {
    let check = handle_check_access_by_uuid(conn, user_uuid, asset_uuid, protocol).await;
    let AccessResponse::AccessChecked(AccessCheckResult {
        allowed: true,
        require_approval,
        max_session_duration,
        ..
    }) = check
    else {
        return Err(false);
    };
    if !require_approval {
        return Ok(Grant {
            max_session_duration,
            approval_expires_at: None,
        });
    }
    match find_approval(conn, user_id, asset_id, protocol, now).await {
        Some(approval) => Ok(Grant {
            // The approver's duration wins over the rule's, as for a
            // terminal opened under an approval.
            max_session_duration: approval.max_session_duration.or(max_session_duration),
            approval_expires_at: approval.expires_at,
        }),
        None => Err(true),
    }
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
