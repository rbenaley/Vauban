//! What the mandate families decide the same way in vauban-access.
//!
//! A mandate (SFTP, SQL) is a row written by this service and by no
//! other. Each family keeps its own table, its own transactions and
//! its own checks of the target. What does not depend on the family is
//! here: the two clocks, the rate of resolutions, and who a revocation
//! is attributed to.
//!
//! Everything in this module is pure or holds only memory: no query,
//! no clock read, no environment.

use std::collections::HashMap;

use chrono::{DateTime, Duration, Utc};
use shared::mandate::{REVOKE_REASON_POLICY, is_requestable_revoke_reason};

/// Resolutions accepted per mandate and per minute. A proxy that asks
/// in a loop is slowed down; a client reconnecting by hand never gets
/// near.
pub const MAX_RESOLUTIONS_PER_MINUTE: u32 = 20;

/// Mandates a resolution counter remembers at once.
pub const RESOLUTION_COUNTER_CAPACITY: usize = 4096;

/// Parse a configured number of minutes. Anything that is not an
/// integer between 1 and `ceiling` gives `default`: the supervisor has
/// already refused such a value, this is the second line.
pub fn minutes_from(raw: Option<&str>, default: i64, ceiling: i64) -> i64 {
    raw.and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|m| (1..=ceiling).contains(m))
        .unwrap_or(default)
}

/// End of the opening window of a mandate.
///
/// `min(issued + max_minutes, approval expiry)`, with `max_minutes`
/// held between 1 and `ceiling`. `None` when the result is not
/// strictly after the issuance: there is no window to open.
pub fn opening_window_end(
    issued_at: DateTime<Utc>,
    max_minutes: i64,
    ceiling: i64,
    approval_expires_at: Option<DateTime<Utc>>,
) -> Option<DateTime<Utc>> {
    let minutes = max_minutes.clamp(1, ceiling.max(1));
    let by_config = issued_at.checked_add_signed(Duration::minutes(minutes))?;
    let end = match approval_expires_at {
        Some(expiry) => by_config.min(expiry),
        None => by_config,
    };
    (end > issued_at).then_some(end)
}

/// Deadline of what a mandate opened at `opened_at`: a connection, or
/// a transport.
///
/// `min(opened + max session duration, approval expiry)`; absent when
/// neither term exists, as for a terminal under a rule without
/// duration. Opening something more on it later never moves it.
pub fn connection_deadline(
    opened_at: DateTime<Utc>,
    max_session_duration: Option<i32>,
    approval_expires_at: Option<DateTime<Utc>>,
) -> Option<DateTime<Utc>> {
    // No time at all is over at once: it never reads as "no limit".
    let by_duration = max_session_duration
        .and_then(|d| opened_at.checked_add_signed(Duration::seconds(i64::from(d.max(0)))));
    match (by_duration, approval_expires_at) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Who a revocation is attributed to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeActor {
    /// An active account revoked: the owner, or a supervisor.
    Person(i32),
    /// The appliance acted on a withdrawal (account disabled, asset
    /// deleted, access revoked). The account it would be attributed
    /// to may be the one just disabled, so none is recorded.
    Appliance,
}

impl RevokeActor {
    /// The value of the `revoked_by_id` column.
    pub const fn user_id(self) -> Option<i32> {
        match self {
            RevokeActor::Person(id) => Some(id),
            RevokeActor::Appliance => None,
        }
    }
}

/// Decide whether a revocation asked with `reason` by an actor whose
/// active account is `active_actor` (absent when the account does not
/// exist, is disabled or deleted) may proceed, and who it is
/// attributed to.
///
/// - The reason must be one a caller may give. `superseded` is written
///   by this service only, when a new mandate replaces the previous
///   one.
/// - A person who revokes must be an active account.
/// - A revocation by policy needs none.
pub fn revoke_actor(reason: &str, active_actor: Option<i32>) -> Option<RevokeActor> {
    if !is_requestable_revoke_reason(reason) {
        return None;
    }
    match active_actor {
        Some(id) => Some(RevokeActor::Person(id)),
        None if reason == REVOKE_REASON_POLICY => Some(RevokeActor::Appliance),
        None => None,
    }
}

/// Per-mandate count of resolutions in the current minute.
#[derive(Debug, Default)]
pub struct ResolutionCounter {
    /// mandate id -> (minute, count)
    entries: HashMap<i32, (i64, u32)>,
}

impl ResolutionCounter {
    /// Count one resolution of `mandate_id` at `now_unix`. `false` when
    /// the mandate has used its allowance for this minute, or when the
    /// table is full of mandates active in this very minute.
    pub fn admit(&mut self, mandate_id: i32, now_unix: i64) -> bool {
        let minute = now_unix.div_euclid(60);
        if let Some((seen_minute, count)) = self.entries.get_mut(&mandate_id) {
            if *seen_minute != minute {
                *seen_minute = minute;
                *count = 1;
                return true;
            }
            if *count >= MAX_RESOLUTIONS_PER_MINUTE {
                return false;
            }
            *count += 1;
            return true;
        }
        if self.entries.len() >= RESOLUTION_COUNTER_CAPACITY {
            self.entries.retain(|_, (m, _)| *m == minute);
            if self.entries.len() >= RESOLUTION_COUNTER_CAPACITY {
                return false;
            }
        }
        self.entries.insert(mandate_id, (minute, 1));
        true
    }

    /// Number of mandates remembered.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when nothing is remembered.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use shared::mandate::{
        REVOKE_REASON_OWNER, REVOKE_REASON_SUPERSEDED, REVOKE_REASON_SUPERVISOR,
    };

    fn at(secs: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(1_800_000_000 + secs, 0)
            .single()
            .expect("timestamp")
    }

    #[test]
    fn minutes_fall_back_to_the_default_outside_the_range() {
        assert_eq!(minutes_from(Some("30"), 15, 1440), 30);
        assert_eq!(minutes_from(Some(" 1 "), 15, 1440), 1);
        assert_eq!(minutes_from(Some("1440"), 15, 1440), 1440);
        for bad in [
            None,
            Some(""),
            Some("0"),
            Some("-5"),
            Some("1441"),
            Some("15m"),
            Some("1.5"),
        ] {
            assert_eq!(minutes_from(bad, 15, 1440), 15, "{bad:?}");
        }
        // The ceiling is the caller's: 30 is refused under a ceiling of 16.
        assert_eq!(minutes_from(Some("30"), 4, 16), 4);
    }

    #[test]
    fn window_is_the_earlier_of_the_configuration_and_the_approval() {
        assert_eq!(opening_window_end(at(0), 15, 1440, None), Some(at(900)));
        assert_eq!(
            opening_window_end(at(0), 15, 1440, Some(at(300))),
            Some(at(300))
        );
        assert_eq!(
            opening_window_end(at(0), 15, 1440, Some(at(3600))),
            Some(at(900))
        );
    }

    #[test]
    fn window_is_absent_when_the_approval_is_already_over() {
        assert_eq!(opening_window_end(at(0), 15, 1440, Some(at(0))), None);
        assert_eq!(opening_window_end(at(0), 15, 1440, Some(at(-60))), None);
    }

    #[test]
    fn window_minutes_are_held_between_one_and_the_ceiling() {
        assert_eq!(opening_window_end(at(0), 0, 1440, None), Some(at(60)));
        assert_eq!(opening_window_end(at(0), -3, 1440, None), Some(at(60)));
        assert_eq!(
            opening_window_end(at(0), 100_000, 1440, None),
            Some(at(1440 * 60))
        );
        // A ceiling below one still leaves a one-minute window.
        assert_eq!(opening_window_end(at(0), 5, 0, None), Some(at(60)));
    }

    #[test]
    fn window_end_never_overflows() {
        let far = DateTime::<Utc>::MAX_UTC;
        assert_eq!(opening_window_end(far, 15, 1440, None), None);
    }

    #[test]
    fn deadline_is_the_earlier_of_the_duration_and_the_approval() {
        assert_eq!(connection_deadline(at(0), None, None), None);
        assert_eq!(connection_deadline(at(0), Some(600), None), Some(at(600)));
        assert_eq!(
            connection_deadline(at(0), None, Some(at(900))),
            Some(at(900))
        );
        assert_eq!(
            connection_deadline(at(0), Some(600), Some(at(900))),
            Some(at(600))
        );
        assert_eq!(
            connection_deadline(at(0), Some(3600), Some(at(900))),
            Some(at(900))
        );
    }

    #[test]
    fn attack_a_duration_of_zero_is_never_no_limit() {
        for none in [0, -5, i32::MIN] {
            assert_eq!(connection_deadline(at(3), Some(none), None), Some(at(3)));
            assert_eq!(
                connection_deadline(at(3), Some(none), Some(at(9))),
                Some(at(3))
            );
        }
    }

    /// Opening later on the same transport does not move its deadline:
    /// the deadline is a function of the first opening alone.
    #[test]
    fn deadline_does_not_depend_on_a_later_opening() {
        let first = connection_deadline(at(0), Some(3600), Some(at(7200)));
        let later = connection_deadline(at(1800), Some(3600), Some(at(7200)));
        assert_eq!(first, Some(at(3600)));
        assert_ne!(first, later, "a caller must keep the first value");
    }

    #[test]
    fn a_person_who_revokes_must_be_an_active_account() {
        for reason in [REVOKE_REASON_OWNER, REVOKE_REASON_SUPERVISOR] {
            assert_eq!(revoke_actor(reason, Some(7)), Some(RevokeActor::Person(7)));
            assert_eq!(revoke_actor(reason, None), None, "{reason}");
        }
    }

    #[test]
    fn a_revocation_by_policy_needs_no_account() {
        assert_eq!(
            revoke_actor(REVOKE_REASON_POLICY, None),
            Some(RevokeActor::Appliance)
        );
        assert_eq!(
            revoke_actor(REVOKE_REASON_POLICY, Some(7)),
            Some(RevokeActor::Person(7))
        );
        assert_eq!(RevokeActor::Appliance.user_id(), None);
        assert_eq!(RevokeActor::Person(7).user_id(), Some(7));
    }

    #[test]
    fn attack_superseded_cannot_be_requested() {
        assert_eq!(revoke_actor(REVOKE_REASON_SUPERSEDED, Some(7)), None);
        assert_eq!(revoke_actor(REVOKE_REASON_SUPERSEDED, None), None);
        for other in ["", "Owner", "admin", "policy "] {
            assert_eq!(revoke_actor(other, Some(7)), None, "{other:?}");
        }
    }

    #[test]
    fn counter_admits_the_allowance_and_then_refuses() {
        let mut counter = ResolutionCounter::default();
        for _ in 0..MAX_RESOLUTIONS_PER_MINUTE {
            assert!(counter.admit(1, 120));
        }
        assert!(!counter.admit(1, 121));
        assert!(counter.admit(2, 121), "another mandate has its own count");
        assert!(counter.admit(1, 180), "a new minute starts again");
        assert_eq!(counter.len(), 2);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(256))]

        /// A window, when there is one, starts after the issuance and
        /// ends no later than the ceiling and no later than the
        /// approval.
        #[test]
        fn window_end_respects_every_bound(
            minutes in -10i64..5000,
            ceiling in 1i64..2000,
            approval in proptest::option::of(-3600i64..200_000),
        ) {
            let issued = at(0);
            let approval_at = approval.map(at);
            match opening_window_end(issued, minutes, ceiling, approval_at) {
                Some(end) => {
                    proptest::prop_assert!(end > issued);
                    proptest::prop_assert!(end <= at(ceiling * 60));
                    proptest::prop_assert!(end <= at(minutes.clamp(1, ceiling) * 60));
                    if let Some(expiry) = approval_at {
                        proptest::prop_assert!(end <= expiry);
                    }
                }
                None => {
                    // Only an approval already over leaves no window.
                    proptest::prop_assert!(approval.is_some_and(|a| a <= 0));
                }
            }
        }

        /// A deadline is the earliest of the terms that exist, and
        /// exists as soon as one of them does.
        #[test]
        fn deadline_is_the_earliest_existing_term(
            duration in proptest::option::of(-10i32..100_000),
            approval in proptest::option::of(0i64..200_000),
        ) {
            let by_duration = duration.filter(|d| *d > 0).map(|d| at(i64::from(d)));
            let by_approval = approval.map(at);
            let expected = match (by_duration, by_approval) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            proptest::prop_assert_eq!(
                connection_deadline(at(0), duration, by_approval),
                expected
            );
        }

        /// A counter never admits more than the allowance in a
        /// minute, whatever the order of the requests.
        #[test]
        fn counter_never_exceeds_the_allowance_per_minute(
            requests in proptest::collection::vec((0i32..4, 0i64..180), 0..400),
        ) {
            let mut counter = ResolutionCounter::default();
            let mut sorted = requests.clone();
            sorted.sort_by_key(|(_, t)| *t);
            let mut admitted: HashMap<(i32, i64), u32> = HashMap::new();
            for (mandate, now) in sorted {
                if counter.admit(mandate, now) {
                    *admitted.entry((mandate, now.div_euclid(60))).or_default() += 1;
                }
            }
            for count in admitted.values() {
                proptest::prop_assert!(*count <= MAX_RESOLUTIONS_PER_MINUTE);
            }
        }
    }

    #[test]
    fn counter_is_bounded_and_evicts_older_minutes() {
        let mut counter = ResolutionCounter::default();
        assert!(counter.is_empty());
        for id in 0..RESOLUTION_COUNTER_CAPACITY {
            assert!(counter.admit(i32::try_from(id).expect("id"), 60));
        }
        assert_eq!(counter.len(), RESOLUTION_COUNTER_CAPACITY);
        // Full of mandates of this very minute: a new one is refused.
        assert!(!counter.admit(-1, 61));
        // A minute later the old entries are dropped to make room.
        assert!(counter.admit(-1, 120));
        assert_eq!(counter.len(), 1);
    }
}
