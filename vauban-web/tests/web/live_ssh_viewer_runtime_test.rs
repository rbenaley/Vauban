//! Runs the operator's SSH viewer, as shipped, on the shipped xterm.js.
//!
//! The scenarios are in `tests/js/live_ssh_viewer.js` and need Node.js, a
//! development tool that is not part of Vauban. Without it the test says
//! so and checks nothing; the shape of the code stays pinned by
//! `live_observation_source_invariants_test`.

use std::path::PathBuf;
use std::process::Command;

/// Every scenario the script must have run: one that disappears is not a
/// success.
const SCENARIOS: [&str; 9] = [
    "battle_high_output_is_drawn_without_a_timer_turn_per_frame",
    "prop_order_of_output_and_resizes_is_kept",
    "gwt_hidden_tab_draws_a_burst_in_few_turns",
    "gwt_late_picture_is_not_called_live",
    "gwt_catching_up_does_not_hide_that_the_view_is_paused",
    "limit_backlog_ends_the_view_and_blanks_it",
    "attack_ended_view_shows_nothing_that_was_still_waiting",
    "gwt_view_follows_the_output_unless_the_operator_scrolls",
    "gwt_new_initial_state_drops_the_waiting_output",
];

#[test]
fn battle_viewer_follows_a_session_that_prints_fast() {
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/js/live_ssh_viewer.js");
    let output = match Command::new("node").arg(&script).output() {
        Ok(output) => output,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("SKIPPED: node is not installed, the viewer was not run");
            return;
        }
        Err(error) => panic!("node could not be started: {error}"),
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}\n{stderr}");
    for scenario in SCENARIOS {
        assert!(
            stdout.lines().any(|line| line == format!("ok {scenario}")),
            "{scenario} did not run:\n{stdout}\n{stderr}"
        );
    }
}
