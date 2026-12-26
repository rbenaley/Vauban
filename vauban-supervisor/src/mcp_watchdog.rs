//! What the watchdog does of an MCP proxy that is stopped or answers no
//! more.
//!
//! The MCP proxy shares a restart group with web and the other proxies, so
//! restarting it cuts every session of the bastion. MCP is one feature: when
//! it cannot run, it stays off alone.

use crate::{ChildState, RestartDecision, should_force_restart, should_respawn};
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use std::time::Duration;
use tracing::error;

const SERVICE: &str = "proxy_mcp";

/// The service is an MCP proxy that is not running: it left before its first
/// heartbeat, or too many times in the hour. It is neither pinged nor
/// restarted.
pub(crate) fn is_stopped(service_key: &str, state: &ChildState) -> bool {
    service_key == SERVICE && state.pid <= 0
}

/// The service has the whole heartbeat wait to answer, even when it writes
/// other messages first: the MCP proxy asks for a connection or a recording
/// at any time, and a busy one is not a dead one.
pub(crate) fn may_ask_before_it_answers(service_key: &str) -> bool {
    service_key == SERVICE
}

/// `true` when the watchdog leaves this service as it is. An MCP proxy that
/// answers no more is restarted with its group within the hourly limit;
/// past it, it is stopped, and the others go on.
pub(crate) fn left_alone(
    service_key: &str,
    state: &mut ChildState,
    max_missed: u32,
    max_respawns_per_hour: u32,
) -> bool {
    if service_key != SERVICE {
        return false;
    }
    if state.pid <= 0 {
        return true;
    }
    if should_force_restart(state, max_missed) == RestartDecision::NotNeeded
        || should_respawn(state, max_respawns_per_hour)
    {
        return false;
    }
    error!(
        pid = state.pid,
        "proxy_mcp answers no more and was restarted too many times this hour; \
         MCP stays off, the other services go on"
    );
    let pid = Pid::from_raw(state.pid);
    let _ = kill(pid, Signal::SIGTERM);
    std::thread::sleep(Duration::from_millis(100));
    // Its exit is read by `reap_children`, which finds no service under it.
    let _ = kill(pid, Signal::SIGKILL);
    state.pid = 0;
    true
}
