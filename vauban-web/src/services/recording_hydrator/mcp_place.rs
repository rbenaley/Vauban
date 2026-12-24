//! Where the recording of an ended MCP visit is, written on its row.
//!
//! The proxy names the directory after the visit; web writes it on the row
//! when the visit ends. An end that did not (a visit the proxy ended by
//! itself, a caller that hung up) would leave a sealed recording no page
//! and no reconciliation pass ever looks at.

use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use uuid::Uuid;

use crate::db::DbPool;
use crate::models::session::{SessionStatus, SessionType};
use crate::schema::proxy_sessions::dsl;
use vauban_web_evidence::hydrator::recording_dir_for_session;

type Unplaced = (
    i32,
    Uuid,
    Option<chrono::DateTime<chrono::Utc>>,
    chrono::DateTime<chrono::Utc>,
);

/// Write the place of the recording on every ended MCP visit that lacks it,
/// or on `only` that one. Returns how many rows were completed.
pub async fn place_recordings_of_ended_visits(
    pool: &DbPool,
    storage_base: &str,
    only: Option<i32>,
) -> Result<usize, String> {
    let mut conn = pool.get().await.map_err(|e| format!("pool: {e}"))?;
    let mut ended = dsl::proxy_sessions
        .filter(dsl::session_type.eq(SessionType::Mcp))
        .filter(dsl::status.ne_all(SessionStatus::OPEN_AS_STR))
        .filter(dsl::is_recorded.eq(true))
        .filter(dsl::disconnected_at.is_not_null())
        .filter(dsl::recording_path.is_null())
        .select((dsl::id, dsl::uuid, dsl::connected_at, dsl::created_at))
        .into_boxed();
    if let Some(id) = only {
        ended = ended.filter(dsl::id.eq(id));
    }
    let rows: Vec<Unplaced> = ended.load(&mut conn).await.map_err(|e| e.to_string())?;
    let mut placed = 0;
    for (id, uuid, connected_at, created_at) in rows {
        let place = recording_dir_for_session(
            storage_base,
            &uuid.to_string(),
            connected_at.unwrap_or(created_at),
        );
        placed += diesel::update(
            dsl::proxy_sessions
                .filter(dsl::id.eq(id))
                .filter(dsl::recording_path.is_null()),
        )
        .set(dsl::recording_path.eq(place))
        .execute(&mut conn)
        .await
        .map_err(|e| e.to_string())?;
    }
    Ok(placed)
}
