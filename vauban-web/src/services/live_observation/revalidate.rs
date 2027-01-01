//! Periodic re-check of an operator's right to keep watching.
//!
//! Every open observation re-asks three questions, at most every
//! [`REVALIDATE_INTERVAL`] and at once when the owner's socket goes
//! away: is the operator's login session still live, does the account
//! still hold `admin:view` and `sessions:observe`, and may this session
//! still be observed (it is active, of an observable protocol, and its
//! access rule still holds).
//!
//! Unlike the owner's sockets, which keep a session open through a
//! database blip, this check fails closed: a question that cannot be
//! answered ends the view with `revalidation_unavailable`. Losing a
//! view costs the operator a click; keeping one that should have been
//! cut is a disclosure. A question left without an answer for
//! [`REVALIDATE_TIMEOUT`] counts as one that cannot be answered.

use std::time::Duration;

use shared::messages::SessionAccessIntent;
use uuid::Uuid;

use super::EndCause;
use crate::AppState;
use crate::auth::PermissionContext;
use crate::middleware::auth::AuthUser;
use crate::services::session_access::{self, SessionAccessDetail};
use crate::services::session_activity::{self, LoginRoles, Unavailable};

/// Longest time an observation runs between two re-checks. Same period
/// as the owner sockets' `REVALIDATE_INTERVAL_SECS`.
pub const REVALIDATE_INTERVAL: Duration = Duration::from_secs(30);

/// Longest wait for the three answers. A database or a decision service
/// that hangs without an error must not keep a view open.
pub const REVALIDATE_TIMEOUT: Duration = Duration::from_secs(10);

/// What the three questions answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answers {
    /// `Ok(Some)`: live login session and active account, with the
    /// account's current role flags.
    pub login: Result<Option<LoginRoles>, Unavailable>,
    /// `admin:view`, asked with the current role flags.
    pub admin_view: Result<bool, Unavailable>,
    /// `sessions:observe`, asked with the current role flags.
    pub sessions_observe: Result<bool, Unavailable>,
    /// The `Observe` decision of the session-access seam.
    pub session: SessionAccessDetail,
}

/// Why the observation must end, or `None` when it may go on.
///
/// Order matters: the most specific true statement wins, and "could not
/// ask" never hides a refusal that was actually obtained.
pub fn verdict(answers: &Answers) -> Option<EndCause> {
    match answers.login {
        Ok(None) => return Some(EndCause::AuthExpired),
        Err(Unavailable) => return Some(EndCause::RevalidationUnavailable),
        Ok(Some(_)) => {}
    }
    if answers.admin_view == Ok(false) || answers.sessions_observe == Ok(false) {
        return Some(EndCause::PermissionRevoked);
    }
    if answers.admin_view.is_err() || answers.sessions_observe.is_err() {
        return Some(EndCause::RevalidationUnavailable);
    }
    match answers.session {
        SessionAccessDetail::Allowed => None,
        SessionAccessDetail::DeniedGone => Some(EndCause::SessionEnded),
        SessionAccessDetail::DeniedNotFound | SessionAccessDetail::DeniedForbidden => {
            Some(EndCause::AccessRevoked)
        }
        SessionAccessDetail::Unavailable => Some(EndCause::RevalidationUnavailable),
    }
}

/// Ask the three questions for one observation, in bounded time.
/// `None`: it may go on.
pub async fn revalidate(
    state: &AppState,
    session: Uuid,
    operator: &AuthUser,
    auth_session: Uuid,
) -> Option<EndCause> {
    tokio::time::timeout(
        crate::waits::wait(REVALIDATE_TIMEOUT),
        ask(state, session, operator, auth_session),
    )
    .await
    .unwrap_or(Some(EndCause::RevalidationUnavailable))
}

async fn ask(
    state: &AppState,
    session: Uuid,
    operator: &AuthUser,
    auth_session: Uuid,
) -> Option<EndCause> {
    let login = session_activity::login_session_roles(state, auth_session).await;
    let Ok(Some(roles)) = login else {
        return verdict(&Answers {
            login,
            admin_view: Err(Unavailable),
            sessions_observe: Err(Unavailable),
            session: SessionAccessDetail::Unavailable,
        });
    };

    // The rights are asked for the account as it is now: a demotion
    // counts even though the socket was opened with the old token.
    let current = AuthUser {
        is_superuser: roles.is_superuser,
        is_staff: roles.is_staff,
        ..operator.clone()
    };
    let (admin_view, sessions_observe) = tokio::join!(
        crate::auth::permissions::check_rbac_strict(state, &current, "admin", "view"),
        crate::auth::permissions::check_rbac_strict(state, &current, "sessions", "observe"),
    );
    let admin_view = admin_view.map_err(|_| Unavailable);
    let sessions_observe = sessions_observe.map_err(|_| Unavailable);

    let session = if admin_view == Ok(true) && sessions_observe == Ok(true) {
        let perms = PermissionContext {
            admin_view: true,
            sessions_observe: true,
            ..PermissionContext::default()
        };
        session_access::recheck(
            state,
            &session.to_string(),
            &current,
            &perms,
            SessionAccessIntent::Observe,
        )
        .await
    } else {
        // Not asked: the verdict is already settled by the rights.
        SessionAccessDetail::Unavailable
    };

    verdict(&Answers {
        login,
        admin_view,
        sessions_observe,
        session,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use proptest::prelude::*;

    const ROLES: LoginRoles = LoginRoles {
        is_superuser: false,
        is_staff: true,
    };

    fn all_good() -> Answers {
        Answers {
            login: Ok(Some(ROLES)),
            admin_view: Ok(true),
            sessions_observe: Ok(true),
            session: SessionAccessDetail::Allowed,
        }
    }

    #[test]
    fn gwt_observation_goes_on_while_everything_holds() {
        assert_eq!(verdict(&all_good()), None);
    }

    #[test]
    fn gwt_expired_login_ends_with_auth_expired() {
        let answers = Answers {
            login: Ok(None),
            ..all_good()
        };
        assert_eq!(verdict(&answers), Some(EndCause::AuthExpired));
    }

    #[test]
    fn gwt_unreachable_database_fails_closed() {
        let answers = Answers {
            login: Err(Unavailable),
            ..all_good()
        };
        assert_eq!(verdict(&answers), Some(EndCause::RevalidationUnavailable));
    }

    #[test]
    fn gwt_withdrawn_right_ends_with_permission_revoked() {
        for answers in [
            Answers {
                admin_view: Ok(false),
                ..all_good()
            },
            Answers {
                sessions_observe: Ok(false),
                ..all_good()
            },
        ] {
            assert_eq!(verdict(&answers), Some(EndCause::PermissionRevoked));
        }
    }

    #[test]
    fn obtained_refusal_wins_over_an_unanswered_question() {
        // One right was refused, the other could not be asked: the
        // refusal is a fact and is reported as such.
        let answers = Answers {
            admin_view: Err(Unavailable),
            sessions_observe: Ok(false),
            ..all_good()
        };
        assert_eq!(verdict(&answers), Some(EndCause::PermissionRevoked));
    }

    #[test]
    fn gwt_unreachable_decision_service_fails_closed() {
        for answers in [
            Answers {
                admin_view: Err(Unavailable),
                ..all_good()
            },
            Answers {
                sessions_observe: Err(Unavailable),
                ..all_good()
            },
            Answers {
                session: SessionAccessDetail::Unavailable,
                ..all_good()
            },
        ] {
            assert_eq!(verdict(&answers), Some(EndCause::RevalidationUnavailable));
        }
    }

    #[test]
    fn gwt_session_state_maps_to_its_cause() {
        let cases = [
            (SessionAccessDetail::DeniedGone, EndCause::SessionEnded),
            (SessionAccessDetail::DeniedNotFound, EndCause::AccessRevoked),
            (
                SessionAccessDetail::DeniedForbidden,
                EndCause::AccessRevoked,
            ),
        ];
        for (session, cause) in cases {
            let answers = Answers {
                session,
                ..all_good()
            };
            assert_eq!(verdict(&answers), Some(cause));
        }
    }

    fn any_tri() -> impl Strategy<Value = Result<bool, Unavailable>> {
        prop_oneof![Just(Ok(true)), Just(Ok(false)), Just(Err(Unavailable))]
    }

    fn any_login() -> impl Strategy<Value = Result<Option<LoginRoles>, Unavailable>> {
        prop_oneof![
            Just(Ok(Some(ROLES))),
            Just(Ok(None)),
            Just(Err(Unavailable))
        ]
    }

    fn any_session() -> impl Strategy<Value = SessionAccessDetail> {
        prop_oneof![
            Just(SessionAccessDetail::Allowed),
            Just(SessionAccessDetail::DeniedNotFound),
            Just(SessionAccessDetail::DeniedForbidden),
            Just(SessionAccessDetail::DeniedGone),
            Just(SessionAccessDetail::Unavailable),
        ]
    }

    proptest! {
        /// Fail-closed: the view goes on only when every question was
        /// answered, and answered yes.
        #[test]
        fn observation_survives_only_a_unanimous_yes(
            login in any_login(),
            admin_view in any_tri(),
            sessions_observe in any_tri(),
            session in any_session(),
        ) {
            let answers = Answers { login, admin_view, sessions_observe, session };
            let unanimous = matches!(login, Ok(Some(_)))
                && admin_view == Ok(true)
                && sessions_observe == Ok(true)
                && session == SessionAccessDetail::Allowed;
            prop_assert_eq!(verdict(&answers).is_none(), unanimous);
        }
    }
}
