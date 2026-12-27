//! The approval queue redraws itself: a click on a row that just moved
//! decides nothing.
//!
//! The scenarios are in `tests/js/settled_rows.js` and need Node.js, a
//! development tool that is not part of Vauban. Without it the test says
//! so and checks nothing; the wiring of the page stays pinned below.

use std::path::PathBuf;
use std::process::Command;

/// Every scenario the script must have run.
const SCENARIOS: [&str; 6] = [
    "attack_a_click_on_a_row_that_just_moved_approves_nothing",
    "attack_a_later_redraw_does_not_shorten_the_wait",
    "attack_a_flood_of_new_rows_stops_no_decision",
    "attack_a_click_during_the_redraw_approves_nothing",
    "attack_a_click_on_a_page_that_just_opened_approves_nothing",
    "other_forms_and_redraws_are_left_alone",
];

#[test]
fn attack_a_click_on_a_row_that_just_moved_approves_nothing() {
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/js/settled_rows.js");
    let output = match Command::new("node").arg(&script).output() {
        Ok(output) => output,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("SKIPPED: node is not installed, the page script was not run");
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

/// The list that redraws itself is the one the script watches, and the
/// script is served.
#[test]
fn the_approval_queue_is_watched_by_the_script() {
    let page = include_str!("../../templates/sessions/mcp_hitl_list.html");
    assert!(page.contains(r#"<div id="mcp-hitl-list-container" data-settles"#));
    assert_eq!(
        page.matches(r##"hx-target="#mcp-hitl-list-container""##)
            .count(),
        2
    );
    assert!(page.contains(r#"<script src="/static/js/settled-rows.js"></script>"#));
    assert!(vauban_web::static_assets::lookup("js/settled-rows.js").is_some());
}
