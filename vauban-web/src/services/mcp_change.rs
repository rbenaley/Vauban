//! A change an administrator makes to MCP while the background check runs.
//! Both may find the same visit to end: the change ends it as that
//! administrator's decision, the check as nobody's, and its author could then
//! judge a contestation of it. While a change is underway the check leaves
//! it the visits whose rights changed, and looks again right after.
//!
//! Two changes may be underway at once, and the pass of one end a visit the
//! other took the right of: the other is then noted as an author too
//! ([`also_by`]).

use crate::AppState;
use chrono::{DateTime, Utc};
use diesel::{BoolExpressionMethods, ExpressionMethods, QueryDsl};
use diesel_async::RunQueryDsl;
use std::future::Future;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::watch;

/// How long the check waits for the changes underway before it ends their
/// visits itself.
pub const PATIENCE: Duration = Duration::from_secs(10);

/// Waits between two tries of a cut the database refused to an
/// administrator's change: under [`PATIENCE`], so that the check never takes
/// it over.
pub const AUTHOR_WAITS: [Duration; 3] = [
    Duration::from_millis(200),
    Duration::from_secs(1),
    Duration::from_secs(5),
];

static UNDERWAY: LazyLock<watch::Sender<usize>> = LazyLock::new(|| watch::Sender::new(0));
static LOOKS_AGAIN: AtomicBool = AtomicBool::new(false);

tokio::task_local! {
    /// Set in a change, and in the look that follows a wait: neither leaves
    /// a visit to a change. When it began.
    static DECIDES: DateTime<Utc>;
}

struct Underway;

impl Drop for Underway {
    fn drop(&mut self) {
        UNDERWAY.send_modify(|n| *n = n.saturating_sub(1));
    }
}

/// Run `change`, known to be underway until it ends. Inside another, or
/// given to a task of its own there, it is a part of it: it began with it.
pub fn change<F: Future>(change: F) -> impl Future<Output = F::Output> {
    let began = DECIDES
        .try_with(|began| *began)
        .unwrap_or_else(|_| Utc::now());
    UNDERWAY.send_modify(|n| *n += 1);
    let underway = Underway;
    async move {
        let _underway = underway;
        DECIDES.scope(began, change).await
    }
}

/// The reasons of a cut that a change of rights causes.
const RIGHTS_LOST: [&str; 7] = [
    "access_revoked",
    "no_tools_granted",
    "asset_gone",
    "duration_reduced",
    "mfa_now_required",
    "approval_now_required",
    super::session_termination::REASON_ASSET_RECONFIGURED,
];

/// Note `author`, whose change is underway, on the visits somebody else's
/// pass, or nobody's, ended for lost rights since it began: it may be what
/// took them, and its author then never judges a contestation of the cut. An
/// author too many only keeps one more person from judging.
pub(crate) async fn also_by(state: &AppState, author: i32) -> Result<usize, String> {
    use crate::schema::proxy_sessions::dsl as p;
    let Ok(began) = DECIDES.try_with(|began| *began) else {
        return Ok(0);
    };
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    let cut_meanwhile = p::proxy_sessions
        .filter(p::session_type.eq("mcp"))
        .filter(p::disconnected_at.ge(began))
        .filter(p::termination_reason.eq_any(RIGHTS_LOST))
        .filter(p::decision_by_id.is_null().or(p::decision_by_id.ne(author)))
        .filter(p::decision_removal_by_id.is_null());
    diesel::update(cut_meanwhile)
        .set(p::decision_removal_by_id.eq(author))
        .execute(&mut conn)
        .await
        .map_err(|e| e.to_string())
}

/// Whether a visit ends for this reason whatever an administrator changes:
/// its time, its key, or its account, whose closer is noted apart.
fn ends_by_itself(reason: &str) -> bool {
    matches!(
        reason,
        "session_expired"
            | "expired"
            | "user_deleted"
            | "user_inactive"
            | "user_disabled"
            | super::mcp_recheck::REASON_API_KEY_INACTIVE
            | super::mcp_recheck::REASON_API_KEY_EXPIRED
    )
}

/// Whether the background check leaves the end of a visit, for `reason`, to a
/// change underway. The visits are then looked at again, for every reason,
/// once it is over, or after [`PATIENCE`].
pub fn left_to_a_change(state: &AppState, reason: &str) -> bool {
    if ends_by_itself(reason) || DECIDES.try_with(|_| ()).is_ok() || *UNDERWAY.borrow() == 0 {
        return false;
    }
    if !AtomicBool::swap(&LOOKS_AGAIN, true, Ordering::SeqCst) {
        let state = state.clone();
        std::mem::drop(tokio::spawn(DECIDES.scope(Utc::now(), async move {
            let again = LookAgain;
            let mut underway = UNDERWAY.subscribe();
            let over = underway.wait_for(|n| *n == 0);
            let in_time = tokio::time::timeout(PATIENCE, over).await.is_ok();
            tracing::debug!(in_time, "mcp: visits left to a change looked at again");
            drop(again);
            super::mcp_recheck::notify_policy_changed(&state, None).await;
        })));
    }
    true
}

/// The next visit left to a change asks for a look of its own.
struct LookAgain;

impl Drop for LookAgain {
    fn drop(&mut self) {
        AtomicBool::store(&LOOKS_AGAIN, false, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What nobody's change causes is never left to one.
    #[test]
    fn only_a_change_of_rights_is_left_to_a_change() {
        for reason in [
            "session_expired",
            "expired",
            "user_deleted",
            "api_key_inactive",
        ] {
            assert!(ends_by_itself(reason), "{reason}");
        }
        for reason in [
            "asset_reconfigured",
            "asset_gone",
            "access_revoked",
            "no_tools_granted",
            "access_check_failed",
        ] {
            assert!(!ends_by_itself(reason), "{reason}");
        }
    }

    /// Limit: a cut refused to a change is tried again before the check may
    /// take it over.
    #[test]
    fn limit_a_change_tries_again_before_the_check_loses_patience() {
        assert!(AUTHOR_WAITS.iter().all(|wait| *wait < PATIENCE));
    }
}
