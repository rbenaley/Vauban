//! What a login does to an account: the lock of repeated failures, and the
//! names a deleted account gives back.

use chrono::{DateTime, Duration, Utc};
use diesel::prelude::*;
use diesel_async::{AsyncConnection, RunQueryDsl};
use shared::messages::AuditEventType;

use crate::AppState;
use crate::error::{AppError, AppResult};
use crate::ipc::AuditEvent;
use crate::models::user::User;
use crate::schema::{auth_sessions, users};

/// A name given back by a deleted account: it ends with `suffix` and fits its
/// column of `max` characters, or the deletion itself would be refused.
#[must_use]
pub fn retired(name: &str, suffix: &str, max: usize) -> String {
    let kept = max.saturating_sub(suffix.chars().count());
    name.chars().take(kept).chain(suffix.chars()).collect()
}

/// What was wrong in a refused login.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Factor {
    Password,
    Totp,
}

/// Determine progressive lockout duration based on failed attempts.
#[must_use]
pub fn lockout_duration_for_attempts(failed_attempts: i32, threshold: u32) -> Option<Duration> {
    let over = i64::from(failed_attempts) - i64::from(threshold);
    let stages = [
        Duration::minutes(5),
        Duration::minutes(15),
        Duration::hours(1),
        Duration::hours(24),
    ];
    let stage = usize::try_from(over).ok()?;
    stages.get(stage.min(stages.len() - 1)).copied()
}

/// Count one refused login. At the threshold the account locks, for longer
/// at each further failure, and a refused code then ends every login session
/// of the user, so that the intermediate cookie dies. Two refusals at the
/// same time count for two. Returns the end of the lock, if there is one.
///
/// It takes its own connection: hold none.
pub async fn record_failed_login(
    state: &AppState,
    user: &User,
    factor: Factor,
) -> AppResult<Option<DateTime<Utc>>> {
    let threshold = state.config.security.max_failed_login_attempts;
    let id = user.id;
    let (until, was_locked) = {
        let mut conn = crate::db::get_connection(&state.db_pool).await?;
        conn.transaction::<_, diesel::result::Error, _>(|c| {
            Box::pin(async move {
                let row = users::table.filter(users::id.eq(id));
                let (failures, before): (i32, Option<DateTime<Utc>>) = diesel::update(row)
                    .set(users::failed_login_attempts.eq(diesel::dsl::sql::<
                        diesel::sql_types::Integer,
                    >(
                        "least(failed_login_attempts, 1000000) + 1",
                    )))
                    .returning((users::failed_login_attempts, users::locked_until))
                    .get_result(c)
                    .await?;
                let now = Utc::now();
                let until = lockout_duration_for_attempts(failures, threshold).map(|d| now + d);
                diesel::update(row)
                    .set(users::locked_until.eq(until))
                    .execute(c)
                    .await?;
                if until.is_some() && factor == Factor::Totp {
                    diesel::delete(auth_sessions::table.filter(auth_sessions::user_id.eq(id)))
                        .execute(c)
                        .await?;
                }
                Ok((until, before.is_some_and(|before| before > now)))
            })
        })
        .await
        .map_err(AppError::Database)?
    };
    if let Some(until) = until.filter(|_| !was_locked) {
        // Done by nobody: the line is sent again until it is written.
        let details = serde_json::json!({
            "target": user.uuid, "until": until.to_rfc3339(),
            "last_failure": match factor {
                Factor::Password => "password",
                Factor::Totp => "totp",
            },
        });
        let line = AuditEvent::new(AuditEventType::AccountLocked, details.to_string());
        crate::services::audit::correct_apart(state, line);
    }
    Ok(until)
}

/// What the owner of a locked account reads once they have proved they know
/// its password.
#[must_use]
pub fn locked_sentence(until: DateTime<Utc>, now: DateTime<Utc>) -> String {
    let left = (until - now).num_seconds().max(1);
    let minutes = left.div_euclid(60) + i64::from(left % 60 > 0);
    let wait = match minutes {
        1 => "1 minute".to_string(),
        m if m < 120 => format!("{m} minutes"),
        m => format!("{} hours", m.div_euclid(60) + i64::from(m % 60 > 0)),
    };
    format!(
        "This account is locked after too many failed attempts. \
         Try again in {wait}, or ask an administrator to unlock it."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retired_names_fit_their_column() {
        for name in ["jdoe".to_string(), "é".repeat(150), String::new()] {
            let given_back = retired(&name, "_deleted_1", 150);
            assert!(given_back.ends_with("_deleted_1"));
            assert!(given_back.chars().count() <= 150, "{given_back}");
        }
        assert_eq!(retired("jdoe", "_deleted_1", 150), "jdoe_deleted_1");
    }

    #[test]
    fn the_wait_is_rounded_up_and_never_zero() {
        let now = Utc::now();
        for (seconds, said) in [
            (-5, "in 1 minute,"),
            (59, "in 1 minute,"),
            (61, "in 2 minutes,"),
            (300, "in 5 minutes,"),
            (3600, "in 60 minutes,"),
            (86_400, "in 24 hours,"),
            (86_000, "in 24 hours,"),
        ] {
            let sentence = locked_sentence(now + Duration::seconds(seconds), now);
            assert!(sentence.contains(said), "{seconds}: {sentence}");
        }
    }

    proptest::proptest! {
        /// Never a lock under the threshold, always one from it, and never a
        /// shorter one for more failures.
        #[test]
        fn a_lock_only_grows(attempts in 0i32..2_000_000, threshold in 1u32..100) {
            let lock = lockout_duration_for_attempts(attempts, threshold);
            proptest::prop_assert_eq!(lock.is_some(), i64::from(attempts) >= i64::from(threshold));
            let next = lockout_duration_for_attempts(attempts + 1, threshold);
            proptest::prop_assert!(next >= lock);
        }
    }
}
