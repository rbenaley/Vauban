//! A write PostgreSQL may have made although its answer never came: the
//! connection broke in between. An audited action is not said "not applied"
//! on that error alone: the row is read again first.

use crate::error::AppError;
use chrono::{DateTime, Utc};
use diesel::result::{DatabaseErrorKind, Error};
use std::future::Future;
use std::time::Duration;

/// What became of a write that ended with an error.
#[derive(Debug, PartialEq, Eq)]
pub enum Fate<T> {
    /// Made all the same; what the row says.
    Made(T),
    NotMade,
    /// The row cannot be read either, or somebody else changed it since.
    Unknown,
}

/// Shown when nobody can tell whether an MCP server was made or changed.
pub const ASSET_CHANGE_UNKNOWN: &str =
    "The answer was lost: this change may have been saved. Look at the asset before you try again.";

/// What the row says, read after a write whose answer was lost.
#[derive(Debug, PartialEq, Eq)]
pub enum Seen<T> {
    /// What the write leaves.
    Made(T),
    /// As it was before the write, which may still be under way.
    Before,
    /// Neither: changed by somebody else, over the write or instead of it.
    Other,
}

impl<T> Seen<T> {
    /// `made` when the write is there, else [`Self::Before`]: for a row or a
    /// value nobody else can take away meanwhile.
    pub fn made_or_before(made: Option<T>) -> Self {
        made.map_or(Self::Before, Self::Made)
    }
}

/// Whether the write behind `error` may have been made: PostgreSQL did not
/// refuse it, its answer is missing.
#[must_use]
pub fn answer_lost(error: &Error) -> bool {
    match error {
        Error::DatabaseError(kind, _) => matches!(
            kind,
            DatabaseErrorKind::UnableToSendCommand | DatabaseErrorKind::ClosedConnection
        ),
        Error::RollbackErrorOnCommit { commit_error, .. } => answer_lost(commit_error),
        Error::BrokenTransactionManager => true,
        _ => false,
    }
}

/// [`answer_lost`], of the error of a handler. One that is not the
/// database's own came before the write.
#[must_use]
pub fn answer_lost_in(error: &AppError) -> bool {
    matches!(error, AppError::Database(e) if answer_lost(e))
}

/// Waits between two readings: long enough for a database that restarts its
/// connections and for a write still under way there, short enough for the
/// person who waits.
pub const LOOK_WAITS: [Duration; 3] = [
    Duration::from_millis(200),
    Duration::from_secs(1),
    Duration::from_secs(3),
];

/// The fate of a write that failed, its answer `lost` or not. A write that is
/// not there yet is looked for until the last wait: PostgreSQL goes on with a
/// statement whose client is gone, and a commit may land after the first look.
pub async fn fate<T, F, Fut>(what: &str, lost: bool, read: F) -> Fate<T>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<Seen<T>, String>>,
{
    if !lost {
        return Fate::NotMade;
    }
    look(what, read).await
}

/// [`fate`], of a write whose answer is known to be missing.
pub async fn look<T, F, Fut>(what: &str, read: F) -> Fate<T>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<Seen<T>, String>>,
{
    let mut waits = LOOK_WAITS.iter();
    loop {
        let seen = read().await;
        match seen {
            Ok(Seen::Made(row)) => {
                tracing::warn!(what, "MCP write made although its answer was lost");
                return Fate::Made(row);
            }
            Ok(Seen::Other) => return Fate::Unknown,
            Ok(Seen::Before) | Err(_) => {}
        }
        let Some(wait) = waits.next() else {
            return match seen {
                Ok(_) => Fate::NotMade,
                Err(e) => {
                    tracing::error!(what, error = %e, "whether an MCP write was made cannot be read");
                    Fate::Unknown
                }
            };
        };
        tokio::time::sleep(crate::waits::wait(*wait)).await;
    }
}

/// Whether the row of the asset `edited`, stamped `before`, carries the stamp
/// `now` of an edit.
pub async fn edit_seen(
    state: &crate::AppState,
    edited: uuid::Uuid,
    (before, now): (DateTime<Utc>, DateTime<Utc>),
) -> Result<Seen<()>, String> {
    use crate::schema::assets::dsl::{assets, updated_at, uuid};
    use diesel::{ExpressionMethods, QueryDsl};
    use diesel_async::RunQueryDsl;
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    let row = assets.filter(uuid.eq(edited)).select(updated_at);
    let stamp: DateTime<Utc> = row.first(&mut conn).await.map_err(|e| e.to_string())?;
    // PostgreSQL keeps microseconds.
    let stamp = stamp.timestamp_micros();
    Ok(if stamp == now.timestamp_micros() {
        Seen::Made(())
    } else if stamp == before.timestamp_micros() {
        Seen::Before
    } else {
        Seen::Other
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn db(kind: DatabaseErrorKind) -> Error {
        Error::DatabaseError(kind, Box::new(String::new()))
    }

    #[test]
    fn only_a_missing_answer_leaves_a_doubt() {
        use DatabaseErrorKind as K;
        for lost in [K::UnableToSendCommand, K::ClosedConnection] {
            let commit = Error::RollbackErrorOnCommit {
                rollback_error: Box::new(Error::NotFound),
                commit_error: Box::new(db(lost)),
            };
            assert!(answer_lost(&commit));
        }
        assert!(answer_lost(&Error::BrokenTransactionManager));
        for refused in [K::UniqueViolation, K::ForeignKeyViolation, K::Unknown] {
            assert!(!answer_lost(&db(refused)));
        }
        assert!(!answer_lost(&Error::NotFound));
        assert!(answer_lost_in(&AppError::Database(db(K::ClosedConnection))));
        assert!(!answer_lost_in(&AppError::Conflict("taken".into())));
    }

    /// Reads `said` one after the other, the last one again and again.
    async fn told(said: Vec<Result<Seen<u8>, String>>) -> (Fate<u8>, usize) {
        let reads = std::cell::Cell::new(0);
        let said = std::cell::RefCell::new(said);
        let read = || {
            reads.set(reads.get() + 1);
            let mut said = said.borrow_mut();
            let next = if said.len() > 1 {
                said.remove(0)
            } else {
                match &said[0] {
                    Ok(Seen::Made(n)) => Ok(Seen::Made(*n)),
                    Ok(Seen::Before) => Ok(Seen::Before),
                    Ok(Seen::Other) => Ok(Seen::Other),
                    Err(e) => Err(e.clone()),
                }
            };
            std::future::ready(next)
        };
        let fate = fate("t", true, read).await;
        (fate, reads.get())
    }

    #[tokio::test(start_paused = true)]
    async fn a_doubt_is_settled_by_the_row_or_stays_a_doubt() {
        let all = LOOK_WAITS.len() + 1;
        let away = || Err("away".to_string());
        let never = || -> std::future::Ready<Result<Seen<u8>, String>> { unreachable!() };
        assert_eq!(fate("t", false, never).await, Fate::NotMade, "a refusal");
        assert_eq!(told(vec![Ok(Seen::Made(1))]).await, (Fate::Made(1), 1));
        assert_eq!(told(vec![Ok(Seen::Other)]).await, (Fate::Unknown, 1));
        assert_eq!(told(vec![Ok(Seen::Before)]).await, (Fate::NotMade, all));
        assert_eq!(told(vec![away()]).await, (Fate::Unknown, all));
        // The last reading decides, not one before it.
        let gone = vec![Ok(Seen::Before), away()];
        assert_eq!(told(gone).await, (Fate::Unknown, all));
        let back = vec![away(), Ok(Seen::Before)];
        assert_eq!(told(back).await, (Fate::NotMade, all));
    }

    #[tokio::test(start_paused = true)]
    async fn attack_a_write_that_lands_after_the_first_look_is_seen() {
        for late in 1..=LOOK_WAITS.len() {
            let mut said: Vec<_> = (0..late).map(|_| Ok(Seen::Before)).collect();
            said.push(Ok(Seen::Made(7)));
            assert_eq!(told(said).await, (Fate::Made(7), late + 1));
        }
    }
}
