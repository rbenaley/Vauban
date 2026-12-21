//! Stable codes that say why an observation was refused or ended.
//!
//! The same code reaches the operator's page, the server log and the
//! WORM journal, so the three can be matched. A code is never renamed:
//! dashboards and runbooks quote them.

/// WebSocket close code: the login session is gone, go back to `/login`.
pub const WS_CLOSE_AUTH_EXPIRED: u16 = 4401;
/// WebSocket close code: the right to watch is gone, do not reconnect.
pub const WS_CLOSE_ACCESS_REVOKED: u16 = 4403;
/// WebSocket close code: the observation ended for a functional reason.
pub const WS_CLOSE_OBSERVATION_ENDED: u16 = 4410;

/// Why an observation was refused or ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EndCause {
    /// The operator pressed **Stop Viewing**.
    OperatorStopped,
    /// The operator's socket closed without a stop request.
    OperatorDisconnected,
    /// The observed session ended.
    SessionEnded,
    /// The owner's socket stayed away longer than the grace period.
    OwnerDetached,
    /// The owner had no socket attached when the observation started.
    OwnerAbsent,
    /// The owner's page never acknowledged the notice.
    OwnerClientUnsupported,
    /// No channel to the WORM journal: nothing is shown untraced.
    AuditUnavailable,
    /// The WORM journal refused or did not acknowledge the start.
    AuditRefused,
    /// This observer read too slowly and was dropped alone.
    SlowObserver,
    /// The first picture did not arrive in time.
    SyncTimeout,
    /// The server-side screen state is lost.
    ScreenUnavailable,
    /// The observation reached its maximum duration.
    MaxDuration,
    /// The operator's login session expired.
    AuthExpired,
    /// The operator lost `admin:view` or `sessions:observe`.
    PermissionRevoked,
    /// The session may no longer be observed.
    AccessRevoked,
    /// The periodic check could not be made: closed rather than assumed.
    RevalidationUnavailable,
    /// The session already has its maximum number of observers.
    QuotaSession,
    /// The operator already runs their maximum number of observations.
    QuotaOperator,
    /// The instance already runs its maximum number of observations.
    QuotaTotal,
    /// The memory budget of the feature is exhausted.
    MemoryLimit,
    /// The ticket is unknown, expired, already used or not this operator's.
    TicketInvalid,
    /// Live observation is disabled on this instance.
    Disabled,
}

impl EndCause {
    /// Every cause, in declaration order.
    pub const ALL: [EndCause; 22] = [
        EndCause::OperatorStopped,
        EndCause::OperatorDisconnected,
        EndCause::SessionEnded,
        EndCause::OwnerDetached,
        EndCause::OwnerAbsent,
        EndCause::OwnerClientUnsupported,
        EndCause::AuditUnavailable,
        EndCause::AuditRefused,
        EndCause::SlowObserver,
        EndCause::SyncTimeout,
        EndCause::ScreenUnavailable,
        EndCause::MaxDuration,
        EndCause::AuthExpired,
        EndCause::PermissionRevoked,
        EndCause::AccessRevoked,
        EndCause::RevalidationUnavailable,
        EndCause::QuotaSession,
        EndCause::QuotaOperator,
        EndCause::QuotaTotal,
        EndCause::MemoryLimit,
        EndCause::TicketInvalid,
        EndCause::Disabled,
    ];

    /// The stable code.
    pub const fn as_str(self) -> &'static str {
        match self {
            EndCause::OperatorStopped => "operator_stopped",
            EndCause::OperatorDisconnected => "operator_disconnected",
            EndCause::SessionEnded => "session_ended",
            EndCause::OwnerDetached => "owner_detached",
            EndCause::OwnerAbsent => "owner_absent",
            EndCause::OwnerClientUnsupported => "owner_client_unsupported",
            EndCause::AuditUnavailable => "audit_unavailable",
            EndCause::AuditRefused => "audit_refused",
            EndCause::SlowObserver => "slow_observer",
            EndCause::SyncTimeout => "sync_timeout",
            EndCause::ScreenUnavailable => "screen_unavailable",
            EndCause::MaxDuration => "max_duration",
            EndCause::AuthExpired => "auth_expired",
            EndCause::PermissionRevoked => "permission_revoked",
            EndCause::AccessRevoked => "access_revoked",
            EndCause::RevalidationUnavailable => "revalidation_unavailable",
            EndCause::QuotaSession => "quota_session",
            EndCause::QuotaOperator => "quota_operator",
            EndCause::QuotaTotal => "quota_total",
            EndCause::MemoryLimit => "memory_limit",
            EndCause::TicketInvalid => "ticket_invalid",
            EndCause::Disabled => "disabled",
        }
    }

    /// The sentence shown to the operator: in the flash message of a
    /// refused start, and in the `ended` frame the viewer displays.
    pub const fn message(self) -> &'static str {
        match self {
            EndCause::OperatorStopped => "You stopped the live view.",
            EndCause::OperatorDisconnected => "The connection to the live view was lost.",
            EndCause::SessionEnded => "The session has ended.",
            EndCause::OwnerDetached => "The session owner did not come back in time.",
            EndCause::OwnerAbsent => {
                "The session owner is not connected right now. Try again in a moment."
            }
            EndCause::OwnerClientUnsupported => {
                "The session owner's page could not display the observation notice. They must reload it first."
            }
            EndCause::AuditUnavailable => {
                "The audit journal is unavailable: the live view cannot be recorded, so it does not start."
            }
            EndCause::AuditRefused => {
                "The audit journal refused the event: the live view does not start."
            }
            EndCause::SlowObserver => "Your connection is too slow to follow this session live.",
            EndCause::SyncTimeout => "The current screen could not be obtained in time.",
            EndCause::ScreenUnavailable => "The current screen of this session is not available.",
            EndCause::MaxDuration => "The maximum duration of a live view was reached.",
            EndCause::AuthExpired => "Your login session has expired.",
            EndCause::PermissionRevoked => "You no longer hold the right to watch sessions.",
            EndCause::AccessRevoked => "This session can no longer be watched.",
            EndCause::RevalidationUnavailable => {
                "Your right to watch could not be re-checked: the live view was closed."
            }
            EndCause::QuotaSession => "Too many operators are already watching this session.",
            EndCause::QuotaOperator => "You are already watching the maximum number of sessions.",
            EndCause::QuotaTotal => "Too many live views are open on this server.",
            EndCause::MemoryLimit => "The server has no memory left for another live view.",
            EndCause::TicketInvalid => "This live view request has expired. Start it again.",
            EndCause::Disabled => "Live session monitoring is disabled.",
        }
    }

    /// Whether the right to watch was withdrawn, as opposed to the
    /// observation simply ending. Decides between the `Revoked` and the
    /// `Stopped` audit event.
    pub const fn is_revocation(self) -> bool {
        matches!(
            self,
            EndCause::AuthExpired
                | EndCause::PermissionRevoked
                | EndCause::AccessRevoked
                | EndCause::RevalidationUnavailable
        )
    }

    /// The WebSocket close code sent to the operator's page.
    ///
    /// The page never reconnects by itself; the code only selects the
    /// message it shows and whether it goes back to `/login`.
    pub const fn close_code(self) -> u16 {
        match self {
            EndCause::AuthExpired => WS_CLOSE_AUTH_EXPIRED,
            EndCause::PermissionRevoked
            | EndCause::AccessRevoked
            | EndCause::RevalidationUnavailable => WS_CLOSE_ACCESS_REVOKED,
            EndCause::OperatorStopped => 1000,
            _ => WS_CLOSE_OBSERVATION_ENDED,
        }
    }
}

impl std::fmt::Display for EndCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn every_cause_has_its_own_sentence_for_the_operator() {
        let mut seen = std::collections::HashSet::new();
        for cause in EndCause::ALL {
            let message = cause.message();
            assert!(message.len() > 10, "{cause:?}");
            assert!(message.ends_with('.'), "{cause:?}");
            // Shown as text and carried in JSON: plain ASCII, no markup.
            assert!(
                message.is_ascii() && !message.contains(['<', '>', '"', '\\']),
                "{cause:?}"
            );
            assert!(seen.insert(message), "{cause:?} shares its sentence");
        }
    }

    #[test]
    fn cause_codes_are_unique_and_snake_case() {
        let codes: HashSet<&str> = EndCause::ALL.iter().map(|c| c.as_str()).collect();
        assert_eq!(codes.len(), EndCause::ALL.len());
        for code in codes {
            assert!(
                code.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "{code}"
            );
        }
    }

    /// The codes are quoted by the documentation, the page and the
    /// journal. Renaming one is a breaking change: this test must be
    /// edited on purpose.
    #[test]
    fn cause_codes_are_pinned() {
        let codes: Vec<&str> = EndCause::ALL.iter().map(|c| c.as_str()).collect();
        assert_eq!(
            codes,
            [
                "operator_stopped",
                "operator_disconnected",
                "session_ended",
                "owner_detached",
                "owner_absent",
                "owner_client_unsupported",
                "audit_unavailable",
                "audit_refused",
                "slow_observer",
                "sync_timeout",
                "screen_unavailable",
                "max_duration",
                "auth_expired",
                "permission_revoked",
                "access_revoked",
                "revalidation_unavailable",
                "quota_session",
                "quota_operator",
                "quota_total",
                "memory_limit",
                "ticket_invalid",
                "disabled",
            ]
        );
    }

    #[test]
    fn only_withdrawn_rights_are_revocations() {
        let revocations: Vec<EndCause> = EndCause::ALL
            .into_iter()
            .filter(|c| c.is_revocation())
            .collect();
        assert_eq!(
            revocations,
            [
                EndCause::AuthExpired,
                EndCause::PermissionRevoked,
                EndCause::AccessRevoked,
                EndCause::RevalidationUnavailable,
            ]
        );
    }

    #[test]
    fn close_codes_match_the_interactive_sockets() {
        assert_eq!(EndCause::AuthExpired.close_code(), 4401);
        for cause in [
            EndCause::PermissionRevoked,
            EndCause::AccessRevoked,
            EndCause::RevalidationUnavailable,
        ] {
            assert_eq!(cause.close_code(), 4403);
        }
        assert_eq!(EndCause::OperatorStopped.close_code(), 1000);
        for cause in EndCause::ALL {
            if !cause.is_revocation() && cause != EndCause::OperatorStopped {
                assert_eq!(cause.close_code(), 4410, "{cause}");
            }
        }
    }
}
