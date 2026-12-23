//! Cooldown between two display synchronisations of one RDP session.
//!
//! Each observer who joins needs a complete picture: a key frame in
//! video mode, a full set of tiles in PNG mode. Both cost CPU on the
//! proxy and bytes in the recording. Ten operators joining within a
//! second must cost one synchronisation, not ten.
//!
//! [`SyncPacer`] is a pure state machine with an injected clock: the
//! owner's socket loop asks it what to do and sleeps when told to.

use std::time::{Duration, Instant};

/// What the caller must do with a pending synchronisation request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pace {
    /// Send the request to the proxy now.
    SendNow,
    /// Too soon: ask again at this instant. Requests arriving meanwhile
    /// are served by the same synchronisation.
    WaitUntil(Instant),
}

/// Spaces the synchronisation requests of one session.
#[derive(Debug)]
pub struct SyncPacer {
    cooldown: Duration,
    last_sent: Option<Instant>,
}

impl SyncPacer {
    /// A pacer that lets one request through per `cooldown`.
    pub fn new(cooldown: Duration) -> Self {
        Self {
            cooldown,
            last_sent: None,
        }
    }

    /// Decide what to do with a pending request at `now`. Answering
    /// [`Pace::SendNow`] records the send.
    pub fn poll(&mut self, now: Instant) -> Pace {
        match self.last_sent {
            Some(last) if now.saturating_duration_since(last) < self.cooldown => {
                Pace::WaitUntil(last + self.cooldown)
            }
            _ => {
                self.last_sent = Some(now);
                Pace::SendNow
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn first_request_is_sent_at_once() {
        let mut pacer = SyncPacer::new(Duration::from_millis(1500));
        assert_eq!(pacer.poll(Instant::now()), Pace::SendNow);
    }

    #[test]
    fn request_inside_the_cooldown_waits_for_its_end() {
        let t0 = Instant::now();
        let mut pacer = SyncPacer::new(Duration::from_millis(1500));
        assert_eq!(pacer.poll(t0), Pace::SendNow);
        let deadline = t0 + Duration::from_millis(1500);
        assert_eq!(
            pacer.poll(t0 + Duration::from_millis(1)),
            Pace::WaitUntil(deadline)
        );
        assert_eq!(
            pacer.poll(t0 + Duration::from_millis(1499)),
            Pace::WaitUntil(deadline)
        );
        assert_eq!(pacer.poll(deadline), Pace::SendNow);
    }

    #[test]
    fn waiting_does_not_push_the_deadline_back() {
        let t0 = Instant::now();
        let mut pacer = SyncPacer::new(Duration::from_secs(2));
        assert_eq!(pacer.poll(t0), Pace::SendNow);
        for ms in [100, 500, 1900] {
            assert_eq!(
                pacer.poll(t0 + Duration::from_millis(ms)),
                Pace::WaitUntil(t0 + Duration::from_secs(2))
            );
        }
    }

    proptest! {
        /// Whatever the arrival times, two sends are never closer than the
        /// cooldown: a burst of joins cannot become a burst of key frames.
        #[test]
        fn prop_sends_are_never_closer_than_the_cooldown(
            cooldown_ms in 1u64..5_000,
            gaps in proptest::collection::vec(0u64..3_000, 1..200),
        ) {
            let cooldown = Duration::from_millis(cooldown_ms);
            let mut pacer = SyncPacer::new(cooldown);
            let mut now = Instant::now();
            let mut last_send: Option<Instant> = None;
            for gap in gaps {
                now += Duration::from_millis(gap);
                match pacer.poll(now) {
                    Pace::SendNow => {
                        if let Some(last) = last_send {
                            prop_assert!(now.duration_since(last) >= cooldown);
                        }
                        last_send = Some(now);
                    }
                    Pace::WaitUntil(at) => {
                        prop_assert!(at > now);
                        prop_assert!(at.duration_since(now) <= cooldown);
                    }
                }
            }
        }
    }
}
