//! What an administrator takes from a directory user stays taken: a login
//! gives back neither a group they were removed from nor an account that
//! was deleted, until an administrator allows it again.
//!
//! What the drift of an MCP visit takes is kept apart, on the visit
//! ([`crate::services::mcp_drift_hold`]).

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use diesel::prelude::*;
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use uuid::Uuid;

use crate::AppState;
use crate::models::user::AuthSource;
use crate::schema::{
    directory_account_holds, directory_group_holds, user_groups, users, vauban_groups,
};

/// Keep that `by` takes the user out of the group, when the user comes from
/// the directory. Written before the removal: a login between the two gives
/// nothing back. A group the user is in is never withheld, so a removal that
/// fails after this takes nothing.
pub async fn hold_group(
    conn: &mut AsyncPgConnection,
    user_id: i32,
    group_id: i32,
    by: &str,
) -> QueryResult<()> {
    use directory_group_holds as h;
    let from_directory: bool = diesel::select(diesel::dsl::exists(
        users::table
            .filter(users::id.eq(user_id))
            .filter(users::auth_source.eq(AuthSource::Ldap)),
    ))
    .get_result(conn)
    .await?;
    if !from_directory {
        return Ok(());
    }
    diesel::insert_into(h::table)
        .values((
            h::user_id.eq(user_id),
            h::group_id.eq(group_id),
            h::held_by.eq(by),
        ))
        .on_conflict((h::user_id, h::group_id))
        .do_update()
        .set((h::held_by.eq(by), h::held_at.eq(Utc::now())))
        .execute(conn)
        .await
        .map(|_| ())
}

/// The directory may give this group to this user again. Whether it could
/// not before.
pub async fn release_group(
    conn: &mut AsyncPgConnection,
    user_id: i32,
    group_id: i32,
) -> QueryResult<usize> {
    use directory_group_holds as h;
    diesel::delete(
        h::table
            .filter(h::user_id.eq(user_id))
            .filter(h::group_id.eq(group_id)),
    )
    .execute(conn)
    .await
}

/// As [`release_group`], of a user and a group named by what a page shows.
pub async fn release_named_group(
    conn: &mut AsyncPgConnection,
    user: Uuid,
    group: Uuid,
) -> QueryResult<usize> {
    use directory_group_holds as h;
    diesel::delete(
        h::table
            .filter(h::user_id.eq_any(users::table.filter(users::uuid.eq(user)).select(users::id)))
            .filter(
                h::group_id.eq_any(
                    vauban_groups::table
                        .filter(vauban_groups::uuid.eq(group))
                        .select(vauban_groups::id),
                ),
            ),
    )
    .execute(conn)
    .await
}

/// The groups administrators took from this user. Read after the user's
/// current groups: see [`hold_group`].
pub async fn groups_held(state: &AppState, user_id: i32) -> Result<BTreeSet<i32>, String> {
    use directory_group_holds as h;
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    let held: Vec<i32> = h::table
        .filter(h::user_id.eq(user_id))
        .select(h::group_id)
        .load(&mut conn)
        .await
        .map_err(|e| format!("groups an administrator took: {e}"))?;
    Ok(held.into_iter().collect())
}

/// Keep that `by` deletes this account, when it comes from the directory. In
/// the transaction of the deletion: one is never written without the other.
pub async fn hold_account(conn: &mut AsyncPgConnection, user_id: i32, by: &str) -> QueryResult<()> {
    use directory_account_holds as h;
    let account: Option<(String, Option<String>, Option<String>)> = users::table
        .filter(users::id.eq(user_id))
        .filter(users::auth_source.eq(AuthSource::Ldap))
        .select((users::username, users::external_id, users::directory_id))
        .first(conn)
        .await
        .optional()?;
    let Some((username, login, directory_id)) = account else {
        return Ok(());
    };
    let login = login.unwrap_or_else(|| username.clone());
    diesel::insert_into(h::table)
        .values((
            h::uuid.eq(Uuid::new_v4()),
            h::username.eq(username.to_lowercase()),
            h::login_name.eq(login.to_lowercase()),
            h::directory_id.eq(directory_id),
            h::held_by.eq(by),
        ))
        .execute(conn)
        .await
        .map(|_| ())
}

/// Whether an administrator deleted the account of this person, known by the
/// name they log in with or by what the directory never changes.
pub async fn account_held(
    conn: &mut AsyncPgConnection,
    login_name: &str,
    directory_id: Option<&str>,
) -> QueryResult<bool> {
    use directory_account_holds as h;
    let name = shared::username::normalize_username(login_name);
    let by_name = h::username.eq(name.clone()).or(h::login_name.eq(name));
    match directory_id {
        Some(id) => {
            // `directory_id = id` is NULL for the accounts without one.
            let known = by_name.or(h::directory_id
                .is_not_null()
                .and(h::directory_id.assume_not_null().eq(id.to_string())));
            diesel::select(diesel::dsl::exists(h::table.filter(known)))
                .get_result(conn)
                .await
        }
        None => {
            diesel::select(diesel::dsl::exists(h::table.filter(by_name)))
                .get_result(conn)
                .await
        }
    }
}

/// The directory may create this account again. Whether it could not before.
pub async fn release_account(conn: &mut AsyncPgConnection, hold: Uuid) -> QueryResult<usize> {
    use directory_account_holds as h;
    diesel::delete(h::table.filter(h::uuid.eq(hold)))
        .execute(conn)
        .await
}

/// A deleted account the directory does not create again.
#[derive(Debug, Clone, Queryable)]
pub struct HeldAccount {
    pub uuid: Uuid,
    pub username: String,
    pub login_name: String,
    pub held_by: String,
    pub held_at: DateTime<Utc>,
}

/// A group the directory does not give back.
#[derive(Debug, Clone, Queryable)]
pub struct HeldGroup {
    pub user_uuid: Uuid,
    pub username: String,
    pub group_uuid: Uuid,
    pub group_name: String,
    pub held_by: String,
    pub held_at: DateTime<Utc>,
}

/// Rows of each list shown at once, the last taken first.
pub const SHOWN: i64 = 500;

/// Everything withheld from the directory, the last first.
pub async fn held(conn: &mut AsyncPgConnection) -> QueryResult<(Vec<HeldAccount>, Vec<HeldGroup>)> {
    use directory_account_holds as a;
    use directory_group_holds as g;
    let accounts = a::table
        .select((a::uuid, a::username, a::login_name, a::held_by, a::held_at))
        .order(a::held_at.desc())
        .limit(SHOWN)
        .load(conn)
        .await?;
    let groups = g::table
        .inner_join(users::table)
        .inner_join(vauban_groups::table)
        .filter(users::is_deleted.eq(false))
        // One the user is in is not withheld: its removal was not made.
        .filter(diesel::dsl::not(diesel::dsl::exists(
            user_groups::table
                .filter(user_groups::user_id.eq(g::user_id))
                .filter(user_groups::group_id.eq(g::group_id)),
        )))
        .select((
            users::uuid,
            users::username,
            vauban_groups::uuid,
            vauban_groups::name,
            g::held_by,
            g::held_at,
        ))
        .order(g::held_at.desc())
        .limit(SHOWN)
        .load(conn)
        .await?;
    Ok((accounts, groups))
}
