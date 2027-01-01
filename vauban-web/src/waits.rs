//! The waits of production, which the integration tests may shorten.
//!
//! Many tests break something (the database, vauban-access, the audit) and
//! go through the whole time Vauban leaves it to come back. [`wait`] stands
//! between each of these durations and the clock: it gives them back as they
//! are, unless a test asked for less. The constants keep their values, and a
//! release build does not hold the division at all.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

/// What [`wait`] divides by: 1, but in the integration tests.
static DIVISOR: AtomicU32 = AtomicU32::new(1);

/// How long to wait where production waits for `full`.
#[must_use]
pub fn wait(full: Duration) -> Duration {
    if cfg!(debug_assertions) {
        shortened(full, DIVISOR.load(Ordering::Relaxed))
    } else {
        full
    }
}

/// `full` divided by `by`. All by the same number: a wait shorter than a
/// limit stays shorter than it.
fn shortened(full: Duration, by: u32) -> Duration {
    full / by.max(1)
}

/// Divide every [`wait`] of this process by `by`. For the integration tests:
/// never called here, and without effect on a release build.
#[doc(hidden)]
pub fn shorten_for_tests(by: u32) {
    DIVISOR.store(by, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// The unit tests never shorten anything: they see what production does.
    #[test]
    fn a_wait_is_the_one_of_production_by_default() {
        for full in [Duration::ZERO, Duration::from_millis(200), Duration::MAX] {
            assert_eq!(wait(full), full);
        }
    }

    #[test]
    fn limit_a_divisor_of_zero_shortens_nothing() {
        let full = Duration::from_secs(30);
        assert_eq!(shortened(full, 0), full);
        assert_eq!(shortened(full, 10), Duration::from_secs(3));
    }

    proptest! {
        /// Never longer, and two waits never change places.
        #[test]
        fn prop_waits_shrink_and_keep_their_order(
            a in 0u64..1_000_000,
            b in 0u64..1_000_000,
            by in 0u32..1_000,
        ) {
            let (a, b) = (Duration::from_millis(a), Duration::from_millis(b));
            prop_assert_eq!(shortened(a, 1), a);
            prop_assert!(shortened(a, by) <= a);
            if a <= b {
                prop_assert!(shortened(a, by) <= shortened(b, by));
            }
        }
    }
}
