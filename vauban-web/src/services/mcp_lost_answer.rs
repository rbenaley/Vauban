//! A write PostgreSQL may have made although its answer never came: the
//! connection broke in between. An audited action is not said "not applied"
//! on that error alone: the row is read again first.

use crate::error::AppError;
use diesel::result::{DatabaseErrorKind, Error};
use std::future::Future;
use std::time::Duration;

/// What became of a write that ended with an error.
#[derive(Debug, PartialEq, Eq)]
pub enum Fate<T> {
    /// Made all the same; what the row says.
    Made(T),
    NotMade,
    /// The row cannot be read either.
    Unknown,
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
/// connections, short enough for the person who waits.
pub const LOOK_WAITS: [Duration; 3] = [
    Duration::from_millis(200),
    Duration::from_secs(1),
    Duration::from_secs(3),
];

/// The fate of a write that failed, its answer `lost` or not. `read` looks
/// for what the write leaves, `None` when it is not there.
pub async fn fate<T, F, Fut>(what: &str, lost: bool, read: F) -> Fate<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<Option<T>, String>>,
{
    if !lost {
        return Fate::NotMade;
    }
    match super::mcp_persist::until_done(what, &LOOK_WAITS, read).await {
        Ok(Some(row)) => {
            tracing::warn!(what, "MCP write made although its answer was lost");
            Fate::Made(row)
        }
        Ok(None) => Fate::NotMade,
        Err(_) => Fate::Unknown,
    }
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

    #[tokio::test(start_paused = true)]
    async fn a_doubt_is_settled_by_the_row_or_stays_a_doubt() {
        let reads = std::cell::Cell::new(0);
        let look = |row: Result<Option<u8>, String>| {
            reads.set(reads.get() + 1);
            std::future::ready(row)
        };
        assert_eq!(fate("t", false, || look(Ok(Some(1)))).await, Fate::NotMade);
        assert_eq!(reads.get(), 0, "a refusal needs no reading");
        assert_eq!(fate("t", true, || look(Ok(Some(1)))).await, Fate::Made(1));
        assert_eq!(fate("t", true, || look(Ok(None))).await, Fate::NotMade);
        assert_eq!(
            fate("t", true, || look(Err("away".into()))).await,
            Fate::Unknown
        );
        assert_eq!(reads.get(), 2 + 1 + LOOK_WAITS.len());
    }
}
