//! The pace at which many MCP recordings are looked at in a row.
//!
//! Each look is a few requests to the supervisor, one after the other, so
//! one of them is nearly always waiting for it. The supervisor checks that
//! web is alive every 5 s on the same channel and counts a miss when it
//! reads such a request instead of the answer; three misses in a row
//! restart web and every proxy, and cut every open session. A few seconds
//! of work, then a rest longer than the time between two checks, leave at
//! least one check in three alone.

use std::time::{Duration, Instant};

/// Work at most this long in a row, plus the visit in hand.
pub(super) const BURST: Duration = Duration::from_secs(3);
/// Then leave the supervisor alone this long.
pub(super) const REST: Duration = Duration::from_secs(7);

#[derive(Debug, Default)]
pub(super) struct McpPace {
    since: Option<Instant>,
}

impl McpPace {
    /// How long to rest before looking at the next MCP recording at `now`.
    pub(super) fn rest_before_next(&mut self, now: Instant) -> Option<Duration> {
        let since = *self.since.get_or_insert(now);
        if now.duration_since(since) < BURST {
            return None;
        }
        self.since = Some(now + REST);
        Some(REST)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_few_recordings_are_looked_at_without_a_rest() {
        let (mut pace, t0) = (McpPace::default(), Instant::now());
        for ms in [0, 300, 600, 2_999] {
            assert_eq!(pace.rest_before_next(t0 + Duration::from_millis(ms)), None);
        }
        assert_eq!(pace.rest_before_next(t0 + BURST), Some(REST));
        assert_eq!(pace.rest_before_next(t0 + BURST + REST), None);
    }

    proptest::proptest! {
        /// Property: however long each look takes (up to 1.5 s), and
        /// whenever the checks fall, no three checks 5 s apart all meet a
        /// request.
        #[test]
        fn prop_three_checks_in_a_row_never_all_meet_a_request(
            looks in proptest::collection::vec(1_u64..1_500, 1..200),
            phase in 0_u64..5_000,
        ) {
            let (mut pace, t0) = (McpPace::default(), Instant::now());
            let (mut at, mut busy) = (0_u64, Vec::new());
            for look in looks {
                if let Some(rest) = pace.rest_before_next(t0 + Duration::from_millis(at)) {
                    at += rest.as_millis() as u64;
                }
                busy.push((at, at + look));
                at += look;
            }
            let met = |t: u64| busy.iter().any(|(from, to)| (*from..*to).contains(&t));
            let mut check = phase;
            while check < at {
                let all = met(check) && met(check + 5_000) && met(check + 10_000);
                proptest::prop_assert!(!all, "checks from {check} ms all met a request");
                check += 5_000;
            }
        }
    }
}
