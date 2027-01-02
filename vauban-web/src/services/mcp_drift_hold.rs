//! What a drift of an MCP visit took away stays away: a directory login
//! gives back neither the groups a drift removed nor the account it
//! deleted. The sanction is kept on the visit it was applied for.
//!
//! A group comes back when an administrator adds the user to it, or when
//! the contestation of the drift is overturned. A deleted account comes
//! back when an administrator creates it.

use std::collections::BTreeSet;

use diesel::prelude::*;
use diesel::sql_types::{Integer, Text};
use diesel_async::{AsyncPgConnection, RunQueryDsl};

use crate::AppState;

/// Key of `proxy_sessions.metadata`: the groups a drift took.
pub const META_DRIFT_GROUPS: &str = "mandate_drift_groups";
/// Key of `proxy_sessions.metadata`: the login name of the account the drift
/// deleted (the deletion renames the account).
pub const META_DRIFT_ACCOUNT_DELETED: &str = "mandate_drift_account_deleted";

/// Key of `proxy_sessions.metadata`: the API key the drift revoked.
pub const META_DRIFT_KEY_REVOKED: &str = "mandate_drift_key_revoked";

/// Keep on the visit that its drift revokes this key. In the transaction of
/// the revocation, like [`keep_account_deleted`].
pub async fn keep_key_revoked(
    conn: &mut AsyncPgConnection,
    session_pk: i32,
    key: uuid::Uuid,
) -> QueryResult<usize> {
    diesel::sql_query(
        "UPDATE proxy_sessions \
         SET metadata = metadata || jsonb_build_object($1::text, $2::text) WHERE id = $3",
    )
    .bind::<Text, _>(META_DRIFT_KEY_REVOKED)
    .bind::<Text, _>(key.to_string())
    .bind::<Integer, _>(session_pk)
    .execute(conn)
    .await
}

/// Whether the drift of this visit wrote `meta` ([`META_DRIFT_KEY_REVOKED`],
/// [`META_DRIFT_ACCOUNT_DELETED`]): its sanction is applied, even when the
/// answer to it was lost.
pub async fn already_applied(
    conn: &mut AsyncPgConnection,
    session_pk: i32,
    meta: &str,
) -> QueryResult<bool> {
    #[derive(QueryableByName)]
    struct Found {
        #[diesel(sql_type = diesel::sql_types::Bool)]
        found: bool,
    }
    let row: Found = diesel::sql_query(
        "SELECT EXISTS (SELECT 1 FROM proxy_sessions \
                        WHERE id = $1 AND metadata->>$2::text IS NOT NULL) AS found",
    )
    .bind::<Integer, _>(session_pk)
    .bind::<Text, _>(meta)
    .get_result(conn)
    .await?;
    Ok(row.found)
}

/// Keep on the visit the groups its drift takes (`[]`: none, they stayed).
pub async fn keep_groups(
    state: &AppState,
    session_pk: i32,
    group_ids: &[i32],
) -> Result<(), String> {
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    diesel::sql_query(
        "UPDATE proxy_sessions \
         SET metadata = metadata || jsonb_build_object($1::text, to_jsonb($2::int[])) \
         WHERE id = $3",
    )
    .bind::<Text, _>(META_DRIFT_GROUPS)
    .bind::<diesel::sql_types::Array<Integer>, _>(group_ids)
    .bind::<Integer, _>(session_pk)
    .execute(&mut conn)
    .await
    .map(|_| ())
    .map_err(|e| format!("groups taken by a drift: {e}"))
}

/// Keep on the visit that its drift deletes the account. In the transaction
/// of the deletion: one is never written without the other.
pub async fn keep_account_deleted(
    conn: &mut AsyncPgConnection,
    session_pk: i32,
    username: &str,
) -> QueryResult<usize> {
    diesel::sql_query(
        "UPDATE proxy_sessions \
         SET metadata = metadata || jsonb_build_object($1::text, $2::text) WHERE id = $3",
    )
    .bind::<Text, _>(META_DRIFT_ACCOUNT_DELETED)
    .bind::<Text, _>(shared::username::normalize_username(username))
    .bind::<Integer, _>(session_pk)
    .execute(conn)
    .await
}

#[derive(QueryableByName)]
struct GroupId {
    #[diesel(sql_type = Integer)]
    id: i32,
}

/// The groups drifts took from this user, less those of an overturned one.
/// Read after the user's current groups: a drift writes here before it
/// removes, so a group already gone is always seen as taken.
pub async fn groups_taken(state: &AppState, user_id: i32) -> Result<BTreeSet<i32>, String> {
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    // Another decision overturned says nothing of the drift's.
    let rows: Vec<GroupId> = diesel::sql_query(
        "SELECT DISTINCT taken.id::int AS id \
         FROM proxy_sessions s, jsonb_array_elements_text(s.metadata->$1::text) AS taken(id) \
         WHERE s.user_id = $2 AND s.session_type = 'mcp' \
           AND NOT (s.termination_reason IS NOT DISTINCT FROM 'mandate_drift' AND EXISTS ( \
               SELECT 1 FROM access_contestations c \
               WHERE c.session_uuid = s.uuid AND c.status = 'overturned'))",
    )
    .bind::<Text, _>(META_DRIFT_GROUPS)
    .bind::<Integer, _>(user_id)
    .load(&mut conn)
    .await
    .map_err(|e| format!("groups taken by drifts: {e}"))?;
    Ok(rows.into_iter().map(|r| r.id).collect())
}

/// Whether a drift deleted the account `login_name` (any case), under the
/// name it had here, the one the directory knows it by, or the identifier the
/// directory never changes.
pub async fn account_deleted(
    conn: &mut AsyncPgConnection,
    login_name: &str,
    directory_id: Option<&str>,
) -> QueryResult<bool> {
    #[derive(QueryableByName)]
    struct Found {
        #[diesel(sql_type = diesel::sql_types::Bool)]
        found: bool,
    }
    let row: Found = diesel::sql_query(
        "SELECT EXISTS ( \
             SELECT 1 FROM users u JOIN proxy_sessions s ON s.user_id = u.id \
             WHERE u.is_deleted AND s.session_type = 'mcp' \
               AND s.metadata->>$2::text IS NOT NULL \
               AND (lower($1) IN (lower(s.metadata->>$2::text), lower(u.external_id)) \
                    OR u.directory_id = $3)) AS found",
    )
    .bind::<Text, _>(shared::username::normalize_username(login_name))
    .bind::<Text, _>(META_DRIFT_ACCOUNT_DELETED)
    .bind::<diesel::sql_types::Nullable<Text>, _>(directory_id)
    .get_result(conn)
    .await?;
    Ok(row.found)
}
