//! What the watchdog does of a service that is stopped or answers no more.
//!
//! A service past its hourly limit of restarts stays off alone: restarting
//! it would take its whole group with it, again and again. And a stopped
//! service has no process: a signal sent for it would reach somebody else.

use crate::{ChildState, RestartDecision, should_force_restart, should_respawn};
use nix::sys::signal::{Signal, kill};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::Pid;
use std::time::{Duration, Instant};
use tracing::{error, warn};

/// How long a killed process may take to leave before the watchdog goes on.
const REAPED_WITHIN: Duration = Duration::from_secs(2);

/// The service is not running: it left before its first heartbeat, or too
/// many times in the hour. It is neither pinged nor restarted.
pub(crate) fn is_stopped(state: &ChildState) -> bool {
    state.pid <= 0
}

/// Send `signal` to the process of a service. `false`, and nothing sent, when
/// there is none: to the system, pid 0 is the supervisor's own group and -1
/// every process it may signal.
pub(crate) fn signal(pid: i32, signal: Signal) -> bool {
    pid > 0 && kill(Pid::from_raw(pid), signal).is_ok()
}

/// Wait for one killed process, and for no other: the exit of another
/// service read here would be lost to the one that restarts it.
pub(crate) fn reap(service_key: &str, pid: i32) {
    if !left_within(pid, REAPED_WITHIN) {
        warn!(pid, "{service_key} was killed and has not left yet");
    }
}

/// Wait for a process that was told to leave, no longer than it takes.
/// `false`: it is still there after `within`.
pub(crate) fn left_within(pid: i32, within: Duration) -> bool {
    if pid <= 0 {
        return true;
    }
    let until = Instant::now() + within;
    while let Ok(WaitStatus::StillAlive) = waitpid(Pid::from_raw(pid), Some(WaitPidFlag::WNOHANG)) {
        if Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
}

/// `true` when the watchdog leaves this service as it is. One that answers
/// no more is restarted, with its group, within the hourly limit; past it, it
/// is stopped, and the others go on.
pub(crate) fn left_alone(
    service_key: &str,
    state: &mut ChildState,
    max_missed: u32,
    max_respawns_per_hour: u32,
) -> bool {
    if is_stopped(state) {
        return true;
    }
    if should_force_restart(state, max_missed) == RestartDecision::NotNeeded
        || should_respawn(state, max_respawns_per_hour)
    {
        return false;
    }
    error!(
        pid = state.pid,
        "{service_key} answers no more and was restarted too many times this \
         hour; it stays off, the other services go on"
    );
    signal(state.pid, Signal::SIGTERM);
    std::thread::sleep(Duration::from_millis(100));
    // Its exit is read by `reap_children`, which finds no service under it.
    signal(state.pid, Signal::SIGKILL);
    state.pid = 0;
    true
}
