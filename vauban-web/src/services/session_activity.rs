//! Activity throttle for refreshing `auth_sessions.last_activity` from a
//! long-lived WebSocket.
//!
//! During an SSH/RDP session every keystroke / mouse event arrives over
//! the WebSocket, which would hammer the database if each one triggered a
//! `last_activity` update. [`ActivityThrottle`] collapses a burst of input
//! into at most one update per `min_interval`: the first event after the
//! window fires, the rest are suppressed until the window elapses again.
//!
//! It is deliberately a pure, clock-injected state machine (no async, no
//! DB) so it can be unit-tested deterministically with a fake `Instant`.

use std::time::{Duration, Instant};

use uuid::Uuid;

use crate::AppState;
use crate::config::Config;
use crate::models::session::SessionStatus;

/// Minimum interval between two `last_activity` refreshes driven by
/// SSH/RDP WebSocket input (the [`ActivityThrottle`] window used by the
/// terminal and RDP loops).
///
/// Contract: this MUST stay well below [`effective_idle_timeout_secs`]
/// for every shipped configuration (pinned by an invariant test), so a
/// genuinely active user -- whose `last_activity` may lag by up to this
/// interval -- can never be classified as idle by
/// [`is_login_session_live`].
pub const ACTIVITY_REFRESH_MIN_INTERVAL_SECS: u64 = 60;

/// Refresh `auth_sessions.last_activity` for `session_uuid` to "now".
///
/// Public, DB-touching counterpart used by the SSH/RDP WebSocket handlers
/// to keep a login session alive while the user is active over a
/// long-lived socket (the front-end `/htmx/empty` heartbeat handles the
/// complementary cookie renewal). Callers MUST gate this behind an
/// [`ActivityThrottle`] so a burst of input does not hammer the database.
pub async fn touch_login_session(state: &AppState, session_uuid: Uuid) {
    crate::middleware::auth::update_last_activity(state, session_uuid).await;
}

/// Effective inactivity window (seconds) after which an idle login
/// session must be torn down, WebSockets included.
///
/// An idle browser issues no HTTP requests, so its `access_token`
/// cookie is never rotated by `maybe_rotate_access_cookie`: past
/// `access_token_lifetime_minutes` the JWT is dead and ANY navigation
/// bounces to `/login`. The WS liveness probe must mirror that horizon,
/// otherwise an idle SSH/RDP tab outlives the web session whenever the
/// operator configures `session_idle_timeout_secs` above the token
/// lifetime (observed: idle 1800 s vs token 15 min left inactive SSH
/// tabs connected for 15 extra minutes).
///
/// The clamp applies to the *inactivity* cutoff only -- never to the
/// max-duration cutoff: an ACTIVE session older than the token lifetime
/// stays alive because activity keeps `last_activity` fresh (throttled
/// WS input touches) and keeps the cookie rotating (front-end
/// `/htmx/empty` heartbeat).
pub fn effective_idle_timeout_secs(config: &Config) -> u64 {
    config
        .security
        .session_idle_timeout_secs
        .min(config.jwt.access_token_lifetime_minutes * 60)
}

/// Returns `true` while the login session identified by `session_uuid` is
/// still valid, mirroring the timeout checks of
/// [`crate::middleware::auth::verify_session_with_timeouts`] but keyed on
/// the session uuid alone (the WebSocket handlers already hold a trusted
/// [`crate::middleware::auth::AuthSessionId`] from the handshake).
///
/// Returns `false` when the row was reaped, is idle past
/// [`effective_idle_timeout_secs`] (the configured
/// `session_idle_timeout_secs` clamped by the access-token lifetime, so
/// the WS horizon matches the HTTP one for idle users), or is older
/// than `session_max_duration_secs`. This is the server-side seam that
/// lets the SSH/RDP loops terminate a live socket once its login
/// session expires (HTTP requests already get this for free via
/// `auth_middleware`).
///
/// Fail-open when no database connection can be obtained: returns `true`
/// so an outage does not mass-disconnect every live session. The next
/// re-validation tick re-checks. A query that fails on a connection that
/// was obtained returns `false`, as in [`is_proxy_session_live`]. The
/// handshake path remains fail-closed.
pub async fn is_login_session_live(state: &AppState, session_uuid: Uuid) -> bool {
    let Ok(mut conn) = state.db_pool.get().await else {
        tracing::warn!(
            session_uuid = %session_uuid,
            "Database unavailable for WS session re-validation; keeping socket open (fail-open)"
        );
        return true;
    };
    match query_login_roles(&mut conn, state, session_uuid).await {
        Ok(roles) => roles.is_some(),
        Err(e) => {
            tracing::warn!(
                session_uuid = %session_uuid,
                error = %e,
                "WS session re-validation query failed; closing socket (fail-closed)"
            );
            false
        }
    }
}

/// The database could not answer. Returned by the checks that must
/// fail closed, so that "no" and "could not ask" stay distinct.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unavailable;

/// Role flags of the account behind a login session, as the database
/// holds them now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoginRoles {
    pub is_superuser: bool,
    pub is_staff: bool,
}

/// Three-state variant of [`is_login_session_live`], for callers that
/// must fail closed.
///
/// - `Ok(Some(roles))`: the login session is live (same horizon as
///   [`is_login_session_live`]) and its account is usable (active, not
///   deleted); `roles` are
///   the account's current flags, not those of the token.
/// - `Ok(None)`: the session is gone, idle, too old, or its account was
///   deactivated or deleted.
/// - `Err(Unavailable)`: the database could not answer, whether it was
///   out of reach or the query failed. The caller decides; live
///   observation ends the view (`revalidation_unavailable`).
pub async fn login_session_roles(
    state: &AppState,
    session_uuid: Uuid,
) -> Result<Option<LoginRoles>, Unavailable> {
    let mut conn = state.db_pool.get().await.map_err(|_| Unavailable)?;
    query_login_roles(&mut conn, state, session_uuid)
        .await
        .map_err(|_| Unavailable)
}

/// The question behind [`is_login_session_live`] and
/// [`login_session_roles`], which differ only in what they make of a
/// database that does not answer.
async fn query_login_roles(
    conn: &mut diesel_async::AsyncPgConnection,
    state: &AppState,
    session_uuid: Uuid,
) -> Result<Option<LoginRoles>, diesel::result::Error> {
    use crate::schema::{auth_sessions, users};
    use diesel::prelude::*;
    use diesel_async::RunQueryDsl;

    let now = chrono::Utc::now();
    let idle_cutoff =
        now - chrono::Duration::seconds(effective_idle_timeout_secs(&state.config) as i64);
    let max_duration_cutoff =
        now - chrono::Duration::seconds(state.config.security.session_max_duration_secs as i64);

    let row: Option<(bool, bool)> = auth_sessions::table
        .inner_join(users::table.on(users::id.eq(auth_sessions::user_id)))
        .filter(auth_sessions::uuid.eq(session_uuid))
        .filter(auth_sessions::created_at.gt(max_duration_cutoff))
        .filter(auth_sessions::last_activity.gt(idle_cutoff))
        .filter(users::is_active.eq(true))
        .filter(users::is_deleted.eq(false))
        .select((users::is_superuser, users::is_staff))
        .first(conn)
        .await
        .optional()?;

    Ok(row.map(|(is_superuser, is_staff)| LoginRoles {
        is_superuser,
        is_staff,
    }))
}

/// Returns `true` while the PROXY session identified by `session_id` is
/// still live in the database: `status` in `{connecting, active}` and
/// `expires_at` NULL or in the future.
///
/// This is the WebSocket-side backstop of the JIT grant revocation
/// (layer 3): the revoke/deactivate cascades force-close the proxy
/// side, but a race (session row read before the cascade's UPDATE) or
/// a dead proxy IPC could leave a zombie socket streaming data. The
/// SSH/RDP revalidation arms poll this probe every
/// `REVALIDATE_INTERVAL_SECS`; the invariant is therefore: NO socket
/// survives its `proxy_sessions` row leaving the live set (terminated
/// / revoked-cascade / expired horizon) by more than one tick. This
/// also closes the pre-existing gap where
/// `terminate_expired_proxy_sessions` (DB-only sweep) never actually
/// cut the live socket.
///
/// Fail-open on a transient DB error, mirroring
/// [`is_login_session_live`]: a momentary database blip must not
/// mass-disconnect every live session. The next tick re-checks.
pub async fn is_proxy_session_live(state: &AppState, session_id: &str) -> bool {
    use crate::schema::proxy_sessions;
    use diesel::prelude::*;
    use diesel_async::RunQueryDsl;

    let Ok(session_uuid) = Uuid::parse_str(session_id) else {
        // Malformed id cannot map to a live row; fail-closed (the
        // handshake would never have accepted it anyway).
        return false;
    };

    let Ok(mut conn) = state.db_pool.get().await else {
        tracing::warn!(
            session_id = %session_id,
            "Database unavailable for WS proxy-session re-validation; keeping socket open (fail-open)"
        );
        return true;
    };

    let now = chrono::Utc::now();
    let count: i64 = proxy_sessions::table
        .filter(proxy_sessions::uuid.eq(session_uuid))
        .filter(proxy_sessions::status.eq_any(SessionStatus::SSH_RDP_INFLIGHT_AS_STR))
        .filter(
            proxy_sessions::expires_at
                .is_null()
                .or(proxy_sessions::expires_at.gt(now)),
        )
        .count()
        .get_result(&mut conn)
        .await
        .unwrap_or(0);

    count > 0
}

/// Canonical force-logout out-of-band (OOB) fragment pushed over the
/// always-present `/ws/notifications` channel.
///
/// Single source of truth for the server-driven logout redirect: the
/// fragment targets the `#force-logout` slot in `base.html` and, once
/// htmx applies the OOB swap, an Alpine `x-init` runs
/// `window.location.replace('/login?reason=<reason>')` -- a real
/// navigation (full reload, no history entry), which is the correct
/// primitive for a logout. WebSocket frames carry no headers, so the
/// htmx-native `HX-Redirect`/`HX-Location`/`HX-Trigger` (HTTP-only) are
/// unavailable here.
///
/// Used by the admin revoke / deactivate handlers and by the
/// notifications re-validation arm (session expiry). `reason` feeds the
/// login-page banner taxonomy: `session_revoked`, `account_deactivated`,
/// `account_deleted`, `session_expired`.
pub fn force_logout_oob(reason: &str) -> String {
    format!(
        r#"<div id="force-logout" hx-swap-oob="innerHTML"><div x-data x-init="window.location.replace('/login?reason={reason}')"></div></div>"#
    )
}

/// Collapses high-frequency activity into at most one "fire" per
/// `min_interval`.
#[derive(Debug)]
pub struct ActivityThrottle {
    last_fired: Option<Instant>,
    min_interval: Duration,
}

impl ActivityThrottle {
    /// Create a throttle that fires at most once per `min_interval`.
    pub fn new(min_interval: Duration) -> Self {
        Self {
            last_fired: None,
            min_interval,
        }
    }

    /// Returns `true` if a refresh should happen at `now`, recording the
    /// firing instant. The first call always fires; subsequent calls
    /// within `min_interval` of the last firing are suppressed.
    pub fn should_fire(&mut self, now: Instant) -> bool {
        let due = match self.last_fired {
            None => true,
            Some(prev) => now.duration_since(prev) >= self.min_interval,
        };
        if due {
            self.last_fired = Some(now);
        }
        due
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fires_on_first_call() {
        let mut t = ActivityThrottle::new(Duration::from_secs(60));
        assert!(t.should_fire(Instant::now()));
    }

    #[test]
    fn suppresses_within_interval() {
        let mut t = ActivityThrottle::new(Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(t.should_fire(t0));
        // Same instant and a point within the window are both suppressed.
        assert!(!t.should_fire(t0));
        assert!(!t.should_fire(t0 + Duration::from_secs(59)));
    }

    #[test]
    fn refires_after_interval() {
        let mut t = ActivityThrottle::new(Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(t.should_fire(t0));
        assert!(!t.should_fire(t0 + Duration::from_secs(30)));
        // Exactly at the boundary it fires again...
        assert!(t.should_fire(t0 + Duration::from_secs(60)));
        // ...and the window now restarts from that firing.
        assert!(!t.should_fire(t0 + Duration::from_secs(90)));
        assert!(t.should_fire(t0 + Duration::from_secs(120)));
    }

    #[test]
    fn zero_interval_always_fires() {
        let mut t = ActivityThrottle::new(Duration::from_secs(0));
        let t0 = Instant::now();
        assert!(t.should_fire(t0));
        assert!(t.should_fire(t0));
    }
}
