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
    let who = super::session_termination::acting_now();
    async move {
        let _underway = underway;
        let change = DECIDES.scope(began, change);
        super::session_termination::while_acting(who, change).await
    }
}

/// The reasons of a cut that a change of rights causes.
const RIGHTS_LOST: [&str; 8] = [
    "access_revoked",
    "no_tools_granted",
    "asset_gone",
    "duration_reduced",
    "mfa_now_required",
    "approval_now_required",
    super::session_termination::REASON_ASSET_RECONFIGURED,
    super::session_termination::REASON_ASSET_DELETED,
];

/// Key of the visit's metadata: every administrator [`also_by`] noted.
pub const ALSO_BY: &str = "cut_also_by";

/// Key of the visit's metadata: who closes the account of its user, when
/// another author holds the visit's own column
/// ([`stamp_account_closer`](super::access_decision::stamp_account_closer)).
/// Apart from [`ALSO_BY`]: a closing that is refused takes back its own note,
/// never the one of another change of the same person.
pub const CLOSED_BY: &str = "account_closed_by";

/// The administrators noted on a visit with this metadata, under
/// [`ALSO_BY`] or [`CLOSED_BY`].
#[must_use]
pub fn noted_on(metadata: &serde_json::Value) -> Vec<i32> {
    [ALSO_BY, CLOSED_BY]
        .iter()
        .filter_map(|key| metadata.get(key)?.as_array())
        .flatten()
        .filter_map(|id| i32::try_from(id.as_i64()?).ok())
        .collect()
}

/// Note `author`, whose change is underway, on the visits somebody else's
/// pass, or nobody's, ended for lost rights since it began: it may be what
/// took them, and its author then never judges a contestation of the cut. An
/// author too many only keeps one more person from judging, and takes the
/// place of nobody.
pub(crate) async fn also_by(state: &AppState, author: i32) -> Result<usize, String> {
    use diesel::sql_types::{Array, Integer, Text, Timestamptz};
    let Ok(began) = DECIDES.try_with(|began| *began) else {
        return Ok(0);
    };
    let mut conn = state.db_pool.get().await.map_err(|e| e.to_string())?;
    diesel::sql_query(
        "UPDATE proxy_sessions SET metadata = metadata || jsonb_build_object($1::text, \
         COALESCE(metadata->$1, '[]'::jsonb) || to_jsonb($2::int)) \
         WHERE session_type = 'mcp' AND disconnected_at >= $3 \
         AND (termination_reason = ANY($4) OR termination_reason LIKE ANY($5)) \
         AND decision_by_id IS DISTINCT FROM $2 \
         AND NOT COALESCE(metadata->$1, '[]'::jsonb) @> to_jsonb($2::int)",
    )
    .bind::<Text, _>(ALSO_BY)
    .bind::<Integer, _>(author)
    .bind::<Timestamptz, _>(began)
    .bind::<Array<Text>, _>(RIGHTS_LOST.to_vec())
    .bind::<Array<Text>, _>(vec![
        format!("{}%", shared::access_rule_revoke::SENTENCE_PREFIX),
        format!("{}%", shared::access_rule_revoke::TOOL_SENTENCE_PREFIX),
    ])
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
            let in_time = tokio::time::timeout(crate::waits::wait(PATIENCE), over)
                .await
                .is_ok();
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

    /// Whatever the metadata holds, only ids are read, all of them.
    #[test]
    fn every_author_noted_on_a_visit_is_read() {
        use serde_json::json;
        assert_eq!(noted_on(&json!({ALSO_BY: [4, 9, 2]})), [4, 9, 2]);
        assert_eq!(noted_on(&json!({ALSO_BY: [4], CLOSED_BY: [7]})), [4, 7]);
        for odd in [
            json!(null),
            json!({}),
            json!({ALSO_BY: "4"}),
            json!({ALSO_BY: [null, "4", 4.5, i64::MAX]}),
        ] {
            assert!(noted_on(&odd).is_empty(), "{odd}");
        }
    }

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
