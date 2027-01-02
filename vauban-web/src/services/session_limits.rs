//! VAU-012 - Session-creation rate limits and concurrency quotas.
//!
//! Every session-creation handler (`connect_ssh`, `connect_rdp`,
//! `connect_iacs`, `connect_mcp`, `open_mcp_session`) MUST call
//! [`enforce_session_creation`] AFTER authorization
//! (Casbin + access-rule + JIT + preflight) and BEFORE allocating any backend
//! resource (the `proxy_sessions` INSERT, session token, TCP brokering, IPC).
//! This guarantees a denied request never leaves a half-created row or leaks
//! resources, and that anti-enumeration is preserved (the controls run after
//! the access decision, so a user without access cannot tell "quota full"
//! apart from "no access").
//!
//! Four controls run in this fixed order (see INV-12-1):
//!   1. global session-creation rate limit (service-wide defense),
//!   2. per-user session-creation rate limit,
//!   3. per-user concurrent live-session quota,
//!   4. per-asset concurrent live-session quota.
//!
//! Each threshold is disabled when set to `0` (INV-12-3).

use std::net::IpAddr;

use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use diesel::prelude::*;
use diesel_async::{AsyncPgConnection, RunQueryDsl};

use crate::AppState;
use crate::error::{AppError, AppResult};
use crate::models::session::SessionStatus;

/// Session statuses that count as "live" (holding resources). Kept in lock-step
/// with [`SessionStatus::is_live`]; the drift test `live_statuses_match_is_live`
/// pins the alignment.
pub const LIVE_STATUSES: [&str; 5] = SessionStatus::LIVE_AS_STR;

/// A session-creation control denied the request.
///
/// `message` is safe to surface to the end user (no internal detail). Handlers
/// map this to a 429 (non-HTMX) or an error toast (HTMX).
#[derive(Debug, Clone)]
pub struct LimitDenied {
    pub message: String,
}

impl LimitDenied {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Build the response for a denied session-creation request (INV-12-2).
///
/// HTMX requests (the asset list `Connect` buttons post via `hx-post`, so a
/// 4xx body would be invisible) receive a 200 with an error-toast `HX-Trigger`;
/// every other client receives a real `429 Too Many Requests` with the message.
pub fn connect_limit_response(headers: &HeaderMap, message: &str) -> Response {
    let is_htmx = headers.get("HX-Request").is_some();
    if is_htmx {
        let escaped = message.replace('\\', r"\\").replace('"', r#"\""#);
        let trigger = format!(
            r#"{{"showToast": {{"message": "{}", "type": "error"}}}}"#,
            escaped
        );
        return (
            StatusCode::OK,
            [
                ("HX-Trigger", trigger),
                ("Content-Type", "text/html".to_string()),
            ],
            "",
        )
            .into_response();
    }
    (StatusCode::TOO_MANY_REQUESTS, message.to_string()).into_response()
}

/// Count the caller's currently-live sessions across all assets.
pub async fn count_live_for_user(conn: &mut AsyncPgConnection, user_id: i32) -> AppResult<i64> {
    use crate::schema::proxy_sessions as ps;
    ps::table
        .filter(ps::user_id.eq(user_id))
        .filter(ps::status.eq_any(LIVE_STATUSES))
        .count()
        .get_result(conn)
        .await
        .map_err(AppError::Database)
}

/// Count currently-live sessions targeting a given asset, across all users.
pub async fn count_live_for_asset(conn: &mut AsyncPgConnection, asset_id: i32) -> AppResult<i64> {
    use crate::schema::proxy_sessions as ps;
    ps::table
        .filter(ps::asset_id.eq(asset_id))
        .filter(ps::status.eq_any(LIVE_STATUSES))
        .count()
        .get_result(conn)
        .await
        .map_err(AppError::Database)
}

/// Classes of the advisory locks [`insert_admitted`] takes, one per user and
/// one per asset ("VU", "VA").
const LOCK_USER: i32 = 0x5655;
const LOCK_ASSET: i32 = 0x5641;

/// Insert the row of a session, if the quotas still allow it. Counted and
/// inserted in one transaction, under a lock of the user then of the asset:
/// of two openings at the same time, one counts the other. The quotas of
/// [`enforce_session_creation`] are read earlier, to refuse early.
pub async fn insert_admitted(
    state: &AppState,
    conn: &mut AsyncPgConnection,
    new: &crate::models::session::NewProxySession,
    granted_by: Option<i32>,
) -> QueryResult<Result<(), LimitDenied>> {
    use crate::models::session::SessionType;
    use crate::schema::proxy_sessions as ps;
    use diesel_async::AsyncConnection;
    let quotas = &state.config.security;
    let tunnels = &state.config.industrial.iacs_tunnel;
    let (per_user, per_asset) = (
        quotas.max_concurrent_sessions_per_user,
        quotas.max_concurrent_sessions_per_asset,
    );
    let (tunnels_per_user, tunnels_per_ews) = match new.session_type {
        SessionType::IacsTunnel => (
            i64::from(tunnels.max_concurrent_per_user),
            i64::from(tunnels.max_concurrent_per_ews),
        ),
        _ => (0, 0),
    };
    let (new, user, asset, ews) = (new.clone(), new.user_id, new.asset_id, new.ews_uuid);
    conn.transaction(|c| {
        Box::pin(async move {
            for (class, id) in [(LOCK_USER, user), (LOCK_ASSET, asset)] {
                diesel::sql_query("SELECT pg_advisory_xact_lock($1, $2)")
                    .bind::<diesel::sql_types::Integer, _>(class)
                    .bind::<diesel::sql_types::Integer, _>(id)
                    .execute(c)
                    .await?;
            }
            let live = || {
                ps::table
                    .filter(ps::status.eq_any(LIVE_STATUSES))
                    .into_boxed()
            };
            let open_tunnels = || {
                ps::table
                    .filter(ps::session_type.eq(SessionType::IacsTunnel.as_str()))
                    .filter(ps::status.eq_any(SessionStatus::IACS_OPEN_AS_STR))
                    .into_boxed()
            };
            let asked = [
                (per_user, live().filter(ps::user_id.eq(user)), USER_FULL),
                (per_asset, live().filter(ps::asset_id.eq(asset)), ASSET_FULL),
                (
                    tunnels_per_user,
                    open_tunnels().filter(ps::user_id.eq(user)),
                    USER_TUNNELS_FULL,
                ),
                (
                    tunnels_per_ews,
                    open_tunnels().filter(ps::ews_uuid.eq(ews)),
                    EWS_TUNNELS_FULL,
                ),
            ];
            for (quota, counted, message) in asked {
                if quota <= 0 {
                    continue;
                }
                let open: i64 = counted.count().get_result(c).await?;
                if open >= quota {
                    tracing::warn!(
                        user_id = user,
                        asset_id = asset,
                        open,
                        quota,
                        message,
                        "VAU-012: concurrent session quota reached"
                    );
                    return Ok(Err(LimitDenied::new(message)));
                }
            }
            diesel::insert_into(ps::table)
                .values((&new, ps::approved_by_id.eq(granted_by)))
                .execute(c)
                .await?;
            Ok(Ok(()))
        })
    })
    .await
}

const USER_FULL: &str = "You have reached the maximum number of concurrent sessions. \
     Disconnect an existing session to open a new one.";
const ASSET_FULL: &str = "This asset has reached its maximum number of concurrent \
     sessions. Please try again later.";
const USER_TUNNELS_FULL: &str = "Maximum concurrent IACS tunnels per user reached. \
     Disconnect an existing tunnel to open a new one.";
const EWS_TUNNELS_FULL: &str = "Maximum concurrent IACS tunnels per EWS reached. \
     Disconnect an existing tunnel to open a new one.";

/// Run the four VAU-012 controls in order. Returns `Ok(())` when the request
/// may proceed, `Err(LimitDenied)` when any control trips.
///
/// A threshold of `0` disables the corresponding control.
pub async fn enforce_session_creation(
    state: &AppState,
    conn: &mut AsyncPgConnection,
    user_id: i32,
    asset_id: i32,
    ip: IpAddr,
) -> AppResult<Result<(), LimitDenied>> {
    let sec = &state.config.security;

    // 1. Global session-creation rate limit (service-wide defense).
    if sec.session_create_rate_global_per_minute > 0 {
        let res = state
            .rate_limiter
            .check("session:global", sec.session_create_rate_global_per_minute)
            .await?;
        if !res.allowed {
            tracing::warn!(
                limit = sec.session_create_rate_global_per_minute,
                "VAU-012: global session-creation rate limit exceeded"
            );
            return Ok(Err(LimitDenied::new(
                "The bastion is handling too many new sessions right now. \
                 Please retry in a moment.",
            )));
        }
    }

    // 2. Per-user session-creation rate limit.
    if sec.session_create_rate_per_minute > 0 {
        let key = format!("session:user:{}", user_id);
        let res = state
            .rate_limiter
            .check(&key, sec.session_create_rate_per_minute)
            .await?;
        if !res.allowed {
            tracing::warn!(
                user_id,
                %ip,
                limit = sec.session_create_rate_per_minute,
                "VAU-012: per-user session-creation rate limit exceeded"
            );
            return Ok(Err(LimitDenied::new(
                "You are opening sessions too quickly. Please wait a moment \
                 before trying again.",
            )));
        }
    }

    // 3. Per-user concurrent live-session quota.
    if sec.max_concurrent_sessions_per_user > 0 {
        let live = count_live_for_user(conn, user_id).await?;
        if live >= sec.max_concurrent_sessions_per_user {
            tracing::warn!(
                user_id,
                live,
                cap = sec.max_concurrent_sessions_per_user,
                "VAU-012: per-user concurrent session quota exceeded"
            );
            return Ok(Err(LimitDenied::new(USER_FULL)));
        }
    }

    // 4. Per-asset concurrent live-session quota.
    if sec.max_concurrent_sessions_per_asset > 0 {
        let live = count_live_for_asset(conn, asset_id).await?;
        if live >= sec.max_concurrent_sessions_per_asset {
            tracing::warn!(
                asset_id,
                live,
                cap = sec.max_concurrent_sessions_per_asset,
                "VAU-012: per-asset concurrent session quota exceeded"
            );
            return Ok(Err(LimitDenied::new(ASSET_FULL)));
        }
    }

    Ok(Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::session::SessionStatus;

    #[test]
    fn live_statuses_match_is_live() {
        // LIVE_STATUSES must be exactly the set of SessionStatus variants for
        // which is_live() is true.
        for status in SessionStatus::ALL {
            let s = status.as_str();
            let in_const = LIVE_STATUSES.contains(&s);
            assert_eq!(
                status.is_live(),
                in_const,
                "LIVE_STATUSES disagrees with SessionStatus::is_live for '{}'",
                s
            );
        }
    }

    #[test]
    fn live_statuses_has_five_entries() {
        assert_eq!(LIVE_STATUSES.len(), 5);
    }

    #[test]
    fn connect_limit_response_non_htmx_is_429() {
        // INV-12-2: a non-HTMX client gets a real 429 Too Many Requests.
        let headers = HeaderMap::new();
        let resp = connect_limit_response(&headers, "slow down");
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(
            resp.headers().get("HX-Trigger").is_none(),
            "non-HTMX denial must not carry an HX-Trigger"
        );
    }

    #[test]
    fn connect_limit_response_htmx_is_toast_200() {
        // INV-12-2: an HTMX client gets a 200 with an error-toast HX-Trigger
        // (a 4xx body would be invisible to hx-post).
        let mut headers = HeaderMap::new();
        headers.insert("HX-Request", "true".parse().unwrap());
        let resp = connect_limit_response(&headers, "slow down");
        assert_eq!(resp.status(), StatusCode::OK);
        let trigger = resp
            .headers()
            .get("HX-Trigger")
            .expect("HTMX denial must carry an HX-Trigger toast");
        let trigger = trigger.to_str().unwrap();
        assert!(trigger.contains("showToast"));
        assert!(trigger.contains("\"type\": \"error\""));
    }

    #[test]
    fn connect_limit_response_escapes_quotes() {
        // The message is embedded in JSON; quotes/backslashes must be escaped
        // so the HX-Trigger stays valid JSON.
        let mut headers = HeaderMap::new();
        headers.insert("HX-Request", "true".parse().unwrap());
        let resp = connect_limit_response(&headers, r#"a "quoted" \ message"#);
        let trigger = resp
            .headers()
            .get("HX-Trigger")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(trigger.contains(r#"\""#), "double quotes must be escaped");
        assert!(serde_json::from_str::<serde_json::Value>(&trigger).is_ok());
    }
}
