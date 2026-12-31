//! When to compare an MCP server's tool cards with the approved copies.
//!
//! Agents read Vauban's approved cards; the server is only asked for its
//! own list when a signal arrives: a change the server shows (a different
//! server card on `initialize`, changed instructions,
//! `notifications/tools/list_changed`, or a conforming call the server
//! refuses as unknown or invalid), the first `initialize` of each visit,
//! and every [`COMPARE_PERIOD`] while a visit of the server is open. A
//! server that changes without saying so is still caught: a PAM does not
//! rely on the server's good will.
//!
//! The cap is per server (asset), not per visit: at most one comparison
//! per [`COMPARE_INTERVAL`]. Signals that arrive inside the interval are
//! grouped into one comparison at its end, never dropped. A signal costs a
//! few field writes under a lock. A server sending more than
//! [`NOISY_SIGNALS_PER_MINUTE`] signals in a minute is reported once per
//! [`NOISY_REPORT_INTERVAL`]; only the notifications the server sends
//! count, not what Vauban observes itself ([`Signal::is_from_server`]).
//!
//! A comparison that finds no visit to read the server through (the last
//! one ended before it was due), or that failed once and then
//! [`MAX_RETRIES`] retries, is owed: the next visit to reach that server starts it
//! ([`ServerWatch::take_owed`]), so no signal is lost.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// At most one comparison per server in this interval.
pub const COMPARE_INTERVAL: Duration = Duration::from_secs(60);
/// More signals than this in one minute make a server "noisy".
pub const NOISY_SIGNALS_PER_MINUTE: u32 = 10;
/// A noisy server is reported at most once in this interval.
pub const NOISY_REPORT_INTERVAL: Duration = Duration::from_secs(3600);
/// While a visit of a server is open, its cards are compared this often.
pub const COMPARE_PERIOD: Duration = Duration::from_secs(300);
/// A comparison that could not run is tried again this many times.
pub const MAX_RETRIES: u32 = 5;

/// Why a comparison was asked for (audit wording).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    ServerCardChanged,
    InstructionsChanged,
    ListChanged,
    ConformingCallRefused,
    Retry,
    /// The server forgot a visit's session and Vauban opened another: it
    /// restarted, and may serve other cards.
    SessionRenewed,
    /// The first `initialize` of a visit.
    VisitOpened,
    /// Every [`COMPARE_PERIOD`] while a visit is open.
    Periodic,
}

impl Signal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ServerCardChanged => "server_card_changed",
            Self::InstructionsChanged => "instructions_changed",
            Self::ListChanged => "tools_list_changed",
            Self::ConformingCallRefused => "conforming_call_refused",
            Self::Retry => "retry",
            Self::SessionRenewed => "server_session_renewed",
            Self::VisitOpened => "visit_opened",
            Self::Periodic => "periodic",
        }
    }

    /// The server sent this itself (counts toward "noisy"): only the change
    /// notifications it sends. The rest is what Vauban observes, however
    /// often it looks: a card or instructions other than the approved ones
    /// are read again at the `initialize` of each visit, a renewed session
    /// is a server that restarted, and an agent can provoke a refused
    /// conforming call (arguments a loose schema accepts and the server
    /// rejects). They share the cap on comparisons and accuse nobody.
    pub fn is_from_server(self) -> bool {
        matches!(self, Self::ListChanged)
    }
}

/// What the caller must do with a signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Start a comparison now.
    CompareNow,
    /// Start one comparison at this instant (call [`ServerWatch::fire`]).
    CompareAt(Instant),
    /// A comparison is already planned after this signal: nothing to do.
    Grouped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict {
    pub action: Action,
    /// Report this server as noisy now (once per hour at most).
    pub noisy: bool,
}

#[derive(Debug, Default)]
struct Server {
    last_compare: Option<Instant>,
    scheduled: bool,
    window_start: Option<Instant>,
    window_signals: u32,
    last_noisy: Option<Instant>,
    failures: u32,
    owed: bool,
    /// A periodic comparison task runs for this server.
    periodic: bool,
}

impl Server {
    /// Compare now, at the end of the interval, or not at all (grouped).
    fn plan(&mut self, now: Instant, interval: Duration) -> Action {
        if self.scheduled {
            return Action::Grouped;
        }
        match self.last_compare {
            Some(t) if now.saturating_duration_since(t) < interval => {
                self.scheduled = true;
                Action::CompareAt(t + interval)
            }
            _ => {
                self.last_compare = Some(now);
                Action::CompareNow
            }
        }
    }
}

#[derive(Debug)]
pub struct ServerWatch {
    servers: Mutex<HashMap<String, Server>>,
    interval: Duration,
    /// Periodic turns taken by every server's task (tests read it).
    #[cfg(test)]
    pub(crate) periodic_turns: std::sync::atomic::AtomicU64,
}

impl Default for ServerWatch {
    fn default() -> Self {
        Self::with_interval(COMPARE_INTERVAL)
    }
}

impl ServerWatch {
    /// At most one comparison per server in `interval` (tests shorten it).
    pub fn with_interval(interval: Duration) -> Self {
        Self {
            servers: Mutex::default(),
            interval,
            #[cfg(test)]
            periodic_turns: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// A turn of a server's periodic task (counted for tests only).
    pub fn note_periodic_turn(&self) {
        #[cfg(test)]
        self.periodic_turns
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    fn with<R>(&self, asset: &str, f: impl FnOnce(&mut Server) -> R) -> R {
        let mut g = self.servers.lock().unwrap_or_else(PoisonError::into_inner);
        f(g.entry(asset.to_string()).or_default())
    }

    /// A signal for `asset` at `now`.
    pub fn signal(&self, asset: &str, signal: Signal, now: Instant) -> Verdict {
        let interval = self.interval;
        self.with(asset, |s| {
            if !signal.is_from_server() {
                return Verdict {
                    action: s.plan(now, interval),
                    noisy: false,
                };
            }
            let fresh_window = s
                .window_start
                .is_none_or(|w| now.saturating_duration_since(w) >= Duration::from_secs(60));
            if fresh_window {
                s.window_start = Some(now);
                s.window_signals = 0;
            }
            s.window_signals = s.window_signals.saturating_add(1);
            let noisy = s.window_signals > NOISY_SIGNALS_PER_MINUTE
                && s.last_noisy
                    .is_none_or(|t| now.saturating_duration_since(t) >= NOISY_REPORT_INTERVAL);
            if noisy {
                s.last_noisy = Some(now);
            }
            Verdict {
                action: s.plan(now, interval),
                noisy,
            }
        })
    }

    /// The planned comparison starts at `now`.
    pub fn fire(&self, asset: &str, now: Instant) {
        self.with(asset, |s| {
            s.scheduled = false;
            s.last_compare = Some(now);
        });
    }

    /// The comparison ran to its end: the retry count starts again.
    pub fn succeeded(&self, asset: &str) {
        self.with(asset, |s| s.failures = 0);
    }

    /// The comparison could not run. `true`: try again (as a signal);
    /// `false`: [`MAX_RETRIES`] reached, the next real signal starts over.
    pub fn failed(&self, asset: &str) -> bool {
        self.with(asset, |s| {
            s.failures += 1;
            if s.failures > MAX_RETRIES {
                s.failures = 0;
                false
            } else {
                true
            }
        })
    }

    /// The comparison could not reach the server: the next visit to reach
    /// it starts one.
    pub fn owe(&self, asset: &str) {
        self.with(asset, |s| s.owed = true);
    }

    /// The comparison found no visit to read through: it read nothing and
    /// cost the server nothing, so it does not count toward the cap. The
    /// next visit to reach the server compares at once.
    pub fn owe_unread(&self, asset: &str) {
        self.with(asset, |s| {
            s.owed = true;
            s.last_compare = None;
        });
    }

    /// `true` once if a comparison is owed for `asset` (see [`Self::owe`]).
    pub fn take_owed(&self, asset: &str) -> bool {
        let mut g = self.servers.lock().unwrap_or_else(PoisonError::into_inner);
        g.get_mut(asset)
            .is_some_and(|s| std::mem::replace(&mut s.owed, false))
    }

    /// `true` if no periodic task ran for `asset`: the caller starts one.
    pub fn start_periodic(&self, asset: &str) -> bool {
        self.with(asset, |s| !std::mem::replace(&mut s.periodic, true))
    }

    /// The periodic task of `asset` ends.
    pub fn stop_periodic(&self, asset: &str) {
        self.with(asset, |s| s.periodic = false);
    }

    /// A periodic task runs for `asset`.
    #[cfg(test)]
    pub fn periodic(&self, asset: &str) -> bool {
        let g = self.servers.lock().unwrap_or_else(PoisonError::into_inner);
        g.get(asset).is_some_and(|s| s.periodic)
    }

    /// A comparison is owed for `asset` (not taken).
    #[cfg(test)]
    pub fn is_owed(&self, asset: &str) -> bool {
        let g = self.servers.lock().unwrap_or_else(PoisonError::into_inner);
        g.get(asset).is_some_and(|s| s.owed)
    }

    /// Forget a server with no visit left, unless a comparison is planned
    /// or owed, or its periodic task still runs.
    pub fn forget(&self, asset: &str) {
        let mut g = self.servers.lock().unwrap_or_else(PoisonError::into_inner);
        if g.get(asset)
            .is_some_and(|s| !s.scheduled && !s.owed && !s.periodic)
        {
            g.remove(asset);
        }
    }

    #[cfg(test)]
    pub fn tracked(&self) -> usize {
        self.servers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Signal = Signal::ListChanged;

    fn at(t0: Instant, secs: u64) -> Instant {
        t0 + Duration::from_secs(secs)
    }

    #[test]
    fn first_signal_compares_now_then_the_minute_groups_the_rest() {
        let w = ServerWatch::default();
        let t0 = Instant::now();
        assert_eq!(w.signal("a", S, t0).action, Action::CompareNow);
        assert_eq!(
            w.signal("a", S, at(t0, 5)).action,
            Action::CompareAt(at(t0, 60))
        );
        assert_eq!(w.signal("a", S, at(t0, 30)).action, Action::Grouped);
        w.fire("a", at(t0, 60));
        assert_eq!(
            w.signal("a", S, at(t0, 61)).action,
            Action::CompareAt(at(t0, 120)),
            "a signal during or after the grouped comparison is not lost"
        );
        w.fire("a", at(t0, 120));
        assert_eq!(w.signal("a", S, at(t0, 200)).action, Action::CompareNow);
    }

    #[test]
    fn the_cap_is_per_server() {
        let w = ServerWatch::default();
        let t0 = Instant::now();
        assert_eq!(w.signal("a", S, t0).action, Action::CompareNow);
        assert_eq!(w.signal("b", S, t0).action, Action::CompareNow);
    }

    #[test]
    fn a_noisy_server_is_reported_once_an_hour() {
        let w = ServerWatch::default();
        let t0 = Instant::now();
        let noisy: Vec<bool> = (0..30).map(|i| w.signal("a", S, at(t0, i)).noisy).collect();
        assert_eq!(noisy.iter().filter(|n| **n).count(), 1);
        assert!(noisy[10], "the 11th signal in a minute is the noisy one");
        assert!(!w.signal("a", S, at(t0, 70)).noisy);
        for i in 0..11 {
            let _ = w.signal("a", S, at(t0, 120 + i));
        }
        let later: Vec<bool> = (0..11)
            .map(|i| w.signal("a", S, at(t0, 3700 + i)).noisy)
            .collect();
        assert_eq!(
            later.iter().filter(|n| **n).count(),
            1,
            "again after an hour"
        );
    }

    #[test]
    fn failures_are_retried_a_bounded_number_of_times() {
        let w = ServerWatch::default();
        for _ in 0..MAX_RETRIES {
            assert!(w.failed("a"));
        }
        assert!(!w.failed("a"));
        assert!(w.failed("a"), "the count starts again");
        w.succeeded("a");
        for _ in 0..MAX_RETRIES {
            assert!(w.failed("a"));
        }
    }

    #[test]
    fn forget_keeps_a_planned_comparison() {
        let w = ServerWatch::default();
        let t0 = Instant::now();
        let _ = w.signal("a", S, t0);
        w.forget("a");
        assert_eq!(w.tracked(), 0);
        let _ = w.signal("a", S, t0);
        let _ = w.signal("a", S, at(t0, 1));
        w.forget("a");
        assert_eq!(w.tracked(), 1);
    }

    #[test]
    fn an_owed_comparison_survives_the_last_visit_and_is_taken_once() {
        let w = ServerWatch::default();
        assert!(!w.take_owed("a"), "nothing owed yet");
        w.owe("a");
        w.forget("a");
        assert_eq!(w.tracked(), 1, "an owed comparison is kept");
        assert!(w.take_owed("a"));
        assert!(!w.take_owed("a"), "taken once");
        w.forget("a");
        assert_eq!(w.tracked(), 0);
    }

    #[test]
    fn a_comparison_that_reached_no_visit_does_not_hold_the_next_one_back() {
        // A planned comparison fired with no visit open: it read nothing,
        // so the visit that takes it over compares at once, not a minute on.
        let w = ServerWatch::default();
        let t0 = Instant::now();
        assert_eq!(w.signal("a", S, t0).action, Action::CompareNow);
        assert_eq!(
            w.signal("a", S, at(t0, 10)).action,
            Action::CompareAt(at(t0, 60))
        );
        w.fire("a", at(t0, 60));
        w.owe_unread("a");
        assert!(w.take_owed("a"));
        assert_eq!(
            w.signal("a", Signal::Retry, at(t0, 61)).action,
            Action::CompareNow
        );
        // A comparison that failed against the server keeps the cap.
        w.owe("a");
        assert!(w.take_owed("a"));
        assert_eq!(
            w.signal("a", Signal::Retry, at(t0, 62)).action,
            Action::CompareAt(at(t0, 121))
        );
    }

    #[test]
    fn signal_names_are_stable() {
        let all = [
            (Signal::ServerCardChanged, "server_card_changed"),
            (Signal::InstructionsChanged, "instructions_changed"),
            (Signal::ListChanged, "tools_list_changed"),
            (Signal::ConformingCallRefused, "conforming_call_refused"),
            (Signal::Retry, "retry"),
            (Signal::SessionRenewed, "server_session_renewed"),
            (Signal::VisitOpened, "visit_opened"),
            (Signal::Periodic, "periodic"),
        ];
        for (s, name) in all {
            assert_eq!(s.as_str(), name);
        }
    }

    #[test]
    fn only_the_servers_own_signals_count_toward_noisy() {
        let w = ServerWatch::default();
        let t0 = Instant::now();
        for i in 0..100 {
            for s in [
                Signal::VisitOpened,
                Signal::Periodic,
                Signal::Retry,
                Signal::SessionRenewed,
                Signal::ServerCardChanged,
                Signal::InstructionsChanged,
                Signal::ConformingCallRefused,
            ] {
                assert!(!s.is_from_server());
                assert!(!w.signal("a", s, at(t0, i % 50)).noisy);
            }
        }
        let noisy = (0..=NOISY_SIGNALS_PER_MINUTE)
            .filter(|_| w.signal("a", S, t0).noisy)
            .count();
        assert_eq!(noisy, 1, "a server's own burst is still reported");
    }

    #[test]
    fn vauban_signals_share_the_cap() {
        let w = ServerWatch::default();
        let t0 = Instant::now();
        assert_eq!(
            w.signal("a", Signal::VisitOpened, t0).action,
            Action::CompareNow
        );
        assert_eq!(
            w.signal("a", Signal::Periodic, at(t0, 1)).action,
            Action::CompareAt(at(t0, 60))
        );
        assert_eq!(
            w.signal("a", Signal::VisitOpened, at(t0, 2)).action,
            Action::Grouped
        );
    }

    #[test]
    fn the_interval_can_be_shortened() {
        let w = ServerWatch::with_interval(Duration::from_millis(10));
        let t0 = Instant::now();
        assert_eq!(w.signal("a", S, t0).action, Action::CompareNow);
        assert_eq!(
            w.signal("a", S, t0 + Duration::from_millis(5)).action,
            Action::CompareAt(t0 + Duration::from_millis(10))
        );
    }

    #[test]
    fn one_periodic_task_per_server_kept_until_it_stops() {
        let w = ServerWatch::default();
        assert!(!w.periodic("a"));
        assert!(w.start_periodic("a"));
        assert!(!w.start_periodic("a"), "already running");
        assert!(w.start_periodic("b"), "per server");
        w.forget("a");
        assert!(w.periodic("a"), "a running task keeps its server");
        w.stop_periodic("a");
        w.forget("a");
        assert!(!w.periodic("a"));
        assert!(w.start_periodic("a"), "starts again after a stop");
    }
}
