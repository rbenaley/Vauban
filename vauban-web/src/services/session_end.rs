//! What is kept of a terminal or a desktop as it goes on and as it ends, and
//! what its user is told of the end.

use diesel::prelude::*;
use diesel_async::RunQueryDsl;
use uuid::Uuid;

use crate::AppState;
use crate::schema::proxy_sessions as ps;
use crate::services::access_decision::{REASON_OWNER_ENDED, reason_label};
use crate::services::session_termination::REASON_USER_TERMINATED;

/// Bytes that went through the socket of a user, seen from the bastion, and
/// are not in the row of the session yet.
#[derive(Debug, Default)]
pub struct Traffic {
    received: u64,
    sent: u64,
}

impl Traffic {
    /// The user sent that much.
    pub fn received(&mut self, bytes: usize) {
        self.received = self.received.saturating_add(bytes as u64);
    }

    /// That much was sent to the user.
    pub fn sent(&mut self, bytes: usize) {
        self.sent = self.sent.saturating_add(bytes as u64);
    }

    /// Add what went through since the last time to the row, whatever its
    /// status: a session an operator ended carried as much as another. What the
    /// database does not take is added the next time.
    pub async fn keep(&mut self, state: &AppState, session_id: &str) {
        if self.received == 0 && self.sent == 0 {
            return;
        }
        let Ok(session) = Uuid::parse_str(session_id) else {
            return;
        };
        let whole = |bytes: u64| i64::try_from(bytes).unwrap_or(i64::MAX);
        let Ok(mut conn) = state.db_pool.get().await else {
            return;
        };
        let added = diesel::update(ps::table.filter(ps::uuid.eq(session)))
            .set((
                ps::bytes_received.eq(ps::bytes_received + whole(self.received)),
                ps::bytes_sent.eq(ps::bytes_sent + whole(self.sent)),
            ))
            .execute(&mut conn)
            .await;
        match added {
            Ok(_) => *self = Self::default(),
            Err(e) => {
                tracing::warn!(session_id, error = %e, "bytes of a session not counted yet");
            }
        }
    }
}

/// Why a session an other than its user ended is over, in a sentence for that
/// user. `None`: they ended it, or nobody knows.
#[must_use]
pub fn sentence(reason: Option<&str>) -> Option<&'static str> {
    match reason? {
        REASON_OWNER_ENDED => None,
        REASON_USER_TERMINATED => Some("An operator ended this session."),
        reason => Some(reason_label(reason)),
    }
}

/// The message the page of a session shows once it is over, and why the session
/// ended. `None` when there is nothing to say.
pub async fn farewell(state: &AppState, session_id: &str) -> Option<String> {
    let session = Uuid::parse_str(session_id).ok()?;
    let mut conn = state.db_pool.get().await.ok()?;
    let reason: Option<String> = ps::table
        .filter(ps::uuid.eq(session))
        .select(ps::termination_reason)
        .first(&mut conn)
        .await
        .ok()?;
    let said = sentence(reason.as_deref())?;
    Some(serde_json::json!({ "ended": said }).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_user_reads_that_another_ended_the_session_and_nothing_of_their_own_end() {
        assert_eq!(sentence(None), None);
        assert_eq!(sentence(Some(REASON_OWNER_ENDED)), None);
        let by_operator = sentence(Some(REASON_USER_TERMINATED)).unwrap();
        assert!(by_operator.contains("operator"));
        assert!(sentence(Some("expired")).unwrap().contains("end time"));
        // No code is shown as it is stored.
        for code in ["access_revoked", "asset_deleted", "something_else"] {
            assert!(!sentence(Some(code)).unwrap().contains('_'), "{code}");
        }
    }

    #[test]
    fn traffic_does_not_wrap() {
        let mut traffic = Traffic::default();
        traffic.received(usize::MAX);
        traffic.received(usize::MAX);
        traffic.sent(3);
        assert_eq!((traffic.received, traffic.sent), (u64::MAX, 3));
    }
}
