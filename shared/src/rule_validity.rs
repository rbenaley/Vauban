//! When an access rule holds, and which dates and durations it may have.
//!
//! One place for vauban-access, which refuses, and for vauban-web, which
//! shows the refusal and the state of a rule. Generic over the type of an
//! instant: this crate has no calendar of its own.

/// A rule that ends before it begins grants nothing, whatever its page says.
pub const WINDOW_REVERSED: &str = "\"Valid until\" must be later than \"Valid from\"";

/// A new rule that is over already.
pub const WINDOW_OVER: &str = "\"Valid until\" is already past";

/// A session of no time is no session; "no limit" is said by leaving the
/// setting out.
pub const DURATION_REFUSED: &str =
    "The maximum session duration must be at least 1 second; leave it out for no limit";

const REFUSALS: [&str; 3] = [WINDOW_REVERSED, WINDOW_OVER, DURATION_REFUSED];

/// Why the window of a rule is refused. `now`: for a new rule, which may not
/// be over; an edit may say that a rule ended.
#[must_use]
pub fn window_refusal<T: PartialOrd>(
    from: Option<&T>,
    until: Option<&T>,
    now: Option<&T>,
) -> Option<&'static str> {
    let until = until?;
    if from.is_some_and(|from| until <= from) {
        return Some(WINDOW_REVERSED);
    }
    now.is_some_and(|now| until <= now).then_some(WINDOW_OVER)
}

/// Why the longest session of a rule, in seconds, is refused.
#[must_use]
pub fn duration_refusal(seconds: Option<i32>) -> Option<&'static str> {
    opens_nothing(seconds).then_some(DURATION_REFUSED)
}

/// A longest session of zero or less, as an older version let one be stored:
/// it leaves no time for any session.
#[must_use]
pub fn opens_nothing(seconds: Option<i32>) -> bool {
    seconds.is_some_and(|seconds| seconds <= 0)
}

/// The refusal `message` is, when it is one of this module: what the user may
/// read as it is.
#[must_use]
pub fn refusal_in(message: &str) -> Option<&'static str> {
    REFUSALS.into_iter().find(|refusal| message == *refusal)
}

/// What a rule does now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleState {
    /// Switched off.
    Inactive,
    /// Switched on, and not begun yet.
    Scheduled,
    /// Grants what it says.
    Active,
    /// Switched on, and over.
    Expired,
}

impl RuleState {
    /// The bounds are those of the evaluation: a rule holds at both.
    #[must_use]
    pub fn of<T: PartialOrd>(
        switched_on: bool,
        from: Option<&T>,
        until: Option<&T>,
        now: &T,
    ) -> Self {
        if !switched_on {
            Self::Inactive
        } else if until.is_some_and(|until| until < now) {
            Self::Expired
        } else if from.is_some_and(|from| from > now) {
            Self::Scheduled
        } else {
            Self::Active
        }
    }

    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Inactive => "Inactive",
            Self::Scheduled => "Scheduled",
            Self::Active => "Active",
            Self::Expired => "Expired",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn a_window_ends_after_it_begins() {
        for (from, until, now, refused) in [
            (None, None, Some(5), None),
            (Some(1), None, Some(5), None),
            (None, Some(6), Some(5), None),
            (Some(1), Some(6), Some(5), None),
            (Some(6), Some(6), None, Some(WINDOW_REVERSED)),
            (Some(7), Some(6), Some(5), Some(WINDOW_REVERSED)),
            (None, Some(5), Some(5), Some(WINDOW_OVER)),
            (Some(1), Some(2), Some(5), Some(WINDOW_OVER)),
            // An edit may end a rule.
            (Some(1), Some(2), None, None),
        ] {
            assert_eq!(
                window_refusal(from.as_ref(), until.as_ref(), now.as_ref()),
                refused,
                "{from:?} {until:?} {now:?}"
            );
        }
    }

    #[test]
    fn limit_a_session_lasts_at_least_a_second() {
        for (seconds, refused) in [
            (None, false),
            (Some(1), false),
            (Some(i32::MAX), false),
            (Some(0), true),
            (Some(-1), true),
            (Some(i32::MIN), true),
        ] {
            assert_eq!(opens_nothing(seconds), refused, "{seconds:?}");
            assert_eq!(duration_refusal(seconds).is_some(), refused);
        }
    }

    #[test]
    fn only_its_own_sentences_are_refusals() {
        for refusal in REFUSALS {
            assert_eq!(refusal_in(refusal), Some(refusal));
            assert_eq!(refusal_in(&format!("{refusal} ")), None);
        }
        assert_eq!(refusal_in("duplicate key value"), None);
    }

    proptest! {
        /// A window that is accepted for a new rule holds at some instant
        /// from now on, and the state says when.
        #[test]
        fn prop_an_accepted_window_holds_some_time(
            from in prop::option::of(-50i64..50),
            until in prop::option::of(-50i64..50),
            at in -60i64..60,
        ) {
            let now = 0i64;
            let accepted = window_refusal(from.as_ref(), until.as_ref(), Some(&now)).is_none();
            let holds = |t: i64| RuleState::of(true, from.as_ref(), until.as_ref(), &t)
                == RuleState::Active;
            if accepted {
                prop_assert!((now..=51).any(holds));
            } else {
                // At most the one instant where it begins and ends.
                let held = (now + 1..=60).filter(|t| holds(*t)).count();
                prop_assert!(held <= 1, "{:?} {:?}", from, until);
            }
            // Never active outside its bounds, never at all when it is off.
            if holds(at) {
                prop_assert!(from.is_none_or(|f| f <= at) && until.is_none_or(|u| at <= u));
            }
            prop_assert_eq!(
                RuleState::of(false, from.as_ref(), until.as_ref(), &at),
                RuleState::Inactive
            );
        }
    }
}
