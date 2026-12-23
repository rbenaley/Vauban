//! Description of an observed session, for the page and the journal.
//!
//! Read **after** the session-access seam allowed the `Observe` intent:
//! this module answers "what is it", never "may I".

use chrono::{DateTime, Utc};
use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use uuid::Uuid;

use super::Protocol;
use super::journal::Target;
use crate::AppState;
use crate::services::session_activity::Unavailable;

/// Load the description of `session`.
///
/// `Ok(None)`: no such session, or not of an observable protocol.
/// `Err(Unavailable)`: the database could not answer.
pub async fn load(state: &AppState, session: Uuid) -> Result<Option<Target>, Unavailable> {
    use crate::schema::{assets, proxy_sessions, users};

    let mut conn = state.db_pool.get().await.map_err(|_| Unavailable)?;
    #[allow(clippy::type_complexity)] // one row, destructured right below
    let row: Option<(Uuid, String, String, String, String, Option<DateTime<Utc>>)> =
        proxy_sessions::table
            .inner_join(assets::table)
            .inner_join(users::table.on(users::id.eq(proxy_sessions::user_id)))
            .filter(proxy_sessions::uuid.eq(session))
            .select((
                users::uuid,
                users::username,
                assets::name,
                assets::hostname,
                proxy_sessions::session_type,
                proxy_sessions::connected_at,
            ))
            .first(&mut conn)
            .await
            .optional()
            .map_err(|_| Unavailable)?;

    Ok(row.and_then(
        |(owner, owner_username, asset_name, asset_hostname, session_type, connected_at)| {
            Some(Target {
                session,
                owner,
                owner_username,
                asset_name,
                asset_hostname,
                protocol: Protocol::from_session_type(&session_type)?,
                connected_at,
            })
        },
    ))
}
