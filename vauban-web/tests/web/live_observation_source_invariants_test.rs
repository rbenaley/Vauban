//! Source invariants of the live observation that no runtime test can
//! see from the server: what the pages do in the browser.
//!
//! - the operator's viewer sends one thing, a stop, takes its ticket
//!   from the page and offers it as a subprotocol, never in a URL, and
//!   never reconnects;
//! - its terminal has no keyboard and its desktop no input listener;
//! - both owner pages acknowledge the notice and show it inside the
//!   element that goes fullscreen, in a region screen readers announce;
//! - the socket task of the observer holds no proxy client.

use std::path::PathBuf;

fn read(relative: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The text of `source` from `start` up to `end`.
fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let from = source
        .find(start)
        .unwrap_or_else(|| panic!("missing `{start}`"));
    let len = source[from..]
        .find(end)
        .unwrap_or_else(|| panic!("missing `{end}` after `{start}`"));
    &source[from..from + len]
}

/// The three functions of the operator's viewer.
fn viewer_js() -> String {
    let js = read("static/js/vauban-components.js");
    between(
        &js,
        "function vaubanLiveViewer(",
        "function vaubanRdpViewer(",
    )
    .to_owned()
}

/// Lines of code, without the comments.
fn code_lines(source: &str) -> Vec<&str> {
    source
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("//") && !line.starts_with('*') && !line.starts_with("/*"))
        .collect()
}

#[test]
fn viewer_sends_nothing_but_a_stop() {
    let viewer = viewer_js();
    let sends: Vec<&str> = code_lines(&viewer)
        .into_iter()
        .filter(|line| line.contains(".send("))
        .collect();
    assert_eq!(
        sends,
        ["this.ws.send(JSON.stringify({ type: 'stop' }));"],
        "the operator's viewer may send a stop and nothing else"
    );
}

#[test]
fn viewer_offers_the_ticket_as_a_subprotocol_and_never_in_a_url() {
    let viewer = viewer_js();
    let sockets: Vec<&str> = code_lines(&viewer)
        .into_iter()
        .filter(|line| line.contains("new WebSocket("))
        .collect();
    assert_eq!(
        sockets,
        [
            "var ws = new WebSocket(url, [VAUBAN_LIVE.SUBPROTOCOL, VAUBAN_LIVE.TICKET_PREFIX + ticket]);"
        ]
    );
    // The URL is built from the session alone.
    let url_lines: Vec<&str> = code_lines(&viewer)
        .into_iter()
        .filter(|line| line.contains("var url =") && line.contains("/ws/"))
        .collect();
    assert_eq!(url_lines.len(), 1, "one place builds the socket URL");
    assert!(!url_lines[0].contains("ticket"), "{}", url_lines[0]);
    assert!(!url_lines[0].contains('?'), "{}", url_lines[0]);
    for forbidden in [
        "location.search",
        "location.hash",
        "localStorage",
        "sessionStorage",
        "document.cookie",
    ] {
        assert!(
            !viewer.contains(forbidden),
            "the viewer touches {forbidden}"
        );
    }
}

#[test]
fn viewer_never_reconnects() {
    let viewer = viewer_js();
    let code = code_lines(&viewer).join("\n");
    assert_eq!(code.matches("new WebSocket(").count(), 1);
    assert!(
        !code.contains("reconnect"),
        "the viewer has reconnection code"
    );
    // The owner pages do reconnect: the probe sees it there.
    assert!(read("static/js/vauban-components.js").contains("reconnectAttempts"));
}

#[test]
fn viewer_terminal_has_no_keyboard() {
    let js = read("static/js/vauban-components.js");
    let screen = between(
        &js,
        "function vaubanLiveSshScreen(",
        "function vaubanLiveRdpScreen(",
    );
    let code = code_lines(screen).join("\n");
    assert!(code.contains("disableStdin: true"));
    for forbidden in [
        "onData(",
        "onKey(",
        "onBinary(",
        ".send(",
        "attachCustomKeyEventHandler",
    ] {
        assert!(
            !code.contains(forbidden),
            "the passive terminal uses {forbidden}"
        );
    }
}

/// Waiting for one write before giving the next caps the view at one frame
/// per timer turn: at high output it shows the past under a live badge.
#[test]
fn viewer_terminal_is_kept_supplied_and_says_when_it_is_late() {
    let js = read("static/js/vauban-components.js");
    let screen = between(
        &js,
        "function vaubanLiveSshScreen(",
        "function vaubanLiveRdpScreen(",
    );
    let code = code_lines(screen).join("\n");
    assert!(
        !code.contains("term.write("),
        "output goes through vaubanTerminalWriter only"
    );
    assert!(code.contains("vaubanTerminalWriter("));
    // Seen in a real browser only: a terminal held by the component is
    // wrapped in Alpine's proxies and draws many times slower.
    assert!(
        !code.contains("this.term"),
        "the terminal stays out of the reactive state"
    );
    let writer = between(
        &js,
        "function vaubanTerminalWriter(",
        "function vaubanLiveSshScreen(",
    );
    assert_in_order(
        writer,
        &[
            "waiting + bytes.length > VAUBAN_LIVE_BACKLOG_BYTES",
            "onOverflow();",
            "queue.push({ bytes: bytes",
        ],
    );
    let viewer = viewer_js();
    assert!(viewer.contains("this.behind ? 'Behind the session' : 'LIVE'"));
}

#[test]
fn viewer_desktop_listens_to_no_input() {
    let js = read("static/js/vauban-components.js");
    let screen = between(
        &js,
        "function vaubanLiveRdpScreen(",
        "function vaubanRdpViewer(",
    );
    let code = code_lines(screen).join("\n");
    for forbidden in [
        "addEventListener('key",
        "addEventListener('mouse",
        "addEventListener('wheel",
        "addEventListener('pointer",
        "addEventListener('touch",
        "addEventListener('paste",
        "sendInput",
        ".send(",
        "set_video",
        "capabilities",
    ] {
        assert!(
            !code.contains(forbidden),
            "the passive desktop uses {forbidden}"
        );
    }
    // The owner's viewer does all of that: the probe sees it there.
    let owner = &js[js.find("function vaubanRdpViewer(").unwrap()..];
    assert!(owner.contains(".send("));
}

#[test]
fn owner_pages_acknowledge_the_notice_once_shown() {
    let js = read("static/js/vauban-components.js");
    let notice = between(
        &js,
        "function vaubanObservationNotice(",
        "function vaubanLiveViewer(",
    );
    assert!(notice.contains("type: 'observation_ack', generation: generation"));
    // The acknowledgement follows the rendering of the banner.
    let shown = notice
        .find("$nextTick")
        .expect("the ack waits for the render");
    let acked = notice.find("observation_ack").expect("ack");
    assert!(shown < acked);

    // Both owner components take the mixin and route the notice to it.
    let ssh = &js[js.find("Alpine.data('sshTerminal'").unwrap()..];
    let rdp = between(
        &js,
        "function vaubanRdpViewer(",
        "Alpine.data('sshTerminal'",
    );
    for (name, component) in [("sshTerminal", ssh), ("vaubanRdpViewer", rdp)] {
        assert!(
            component.contains("vaubanObservationNotice()"),
            "{name}: mixin missing"
        );
        assert!(
            component.contains("handleObservationNotice("),
            "{name}: notice not handled"
        );
    }
}

#[test]
fn owner_banner_stays_inside_the_fullscreen_element_and_is_announced() {
    let banner = read("templates/sessions/_observation_banner.html");
    assert!(banner.contains(r#"role="status""#));
    assert!(banner.contains(r#"aria-live="polite""#));
    // It must not take the pointer from the terminal or the desktop.
    assert!(banner.contains("pointer-events-none"));
    // It names nobody and gives no reason.
    for forbidden in ["username", "reason", "operator_"] {
        assert!(
            !banner.contains(forbidden),
            "the banner mentions {forbidden}"
        );
    }

    let terminal = read("templates/sessions/terminal.html");
    let container = &terminal[terminal.find(r#"id="terminal-container""#).unwrap()..];
    let include = container
        .find("_observation_banner.html")
        .expect("terminal.html includes the banner");
    let closing = container.find("</div>").unwrap();
    assert!(
        include < closing,
        "the banner is outside #terminal-container"
    );

    let rdp = read("templates/sessions/rdp.html");
    let wrap = &rdp[rdp.find("rdp-canvas-wrap").unwrap()..];
    assert!(
        wrap.find("_observation_banner.html").is_some(),
        "rdp.html includes the banner inside .rdp-canvas-wrap"
    );
}

#[test]
fn viewer_page_carries_the_ticket_in_the_document_only() {
    let page = read("templates/sessions/session_live.html");
    assert!(page.contains("data-ticket="));
    // No link, form action or script URL carries it.
    for line in page.lines() {
        let line = line.trim();
        if line.contains("href=") || line.contains("action=") || line.contains("src=") {
            assert!(!line.contains("ticket"), "a URL carries the ticket: {line}");
        }
    }
    // The reason is asked by POST, with the CSRF token.
    let asked = &page[page.find("<!-- Reason form -->").expect("reason form")..];
    let form = between(asked, "<form", "</form>");
    assert!(form.contains(r#"method="post""#) || form.contains(r#"method="POST""#));
    assert!(form.contains("csrf_token"));
    assert!(form.contains(r#"name="reason""#));

    // The handler that renders it forbids caching.
    let handler = read("src/handlers/web/live.rs");
    assert!(handler.contains("no-store"));
}

/// Fullscreen is of the screen alone, says the state of the view, and is
/// left when the view ends: the reason is written outside of it.
#[test]
fn viewer_fullscreen_shows_the_state_and_is_left_at_the_end() {
    let page = read("templates/sessions/session_live.html");
    let screen = &page[page.find(r#"x-ref="screen""#).expect("fullscreen element")..];
    let overlay = between(screen, "live-fullscreen-state", "</div>");
    assert!(overlay.contains("stateLabel()"));
    assert!(overlay.contains("pointer-events-none"));

    let viewer = viewer_js();
    let finish = between(&viewer, "finish: function (message)", "this.teardown();");
    assert!(finish.contains("this._leaveFullscreen();"));
    assert!(finish.contains("this._stopClock();"));
    // What the page listens to is taken back with the component.
    let destroy = between(&viewer, "destroy: function ()", "this.teardown();");
    assert!(destroy.contains("removeEventListener('fullscreenchange'"));
    assert!(destroy.contains("removeEventListener('resize'"));
}

/// Disconnecting is a request of its own, confirmed, with the CSRF token.
/// It does not travel on the socket of the view.
#[test]
fn viewer_disconnect_is_a_confirmed_request_of_its_own() {
    let page = read("templates/sessions/session_live.html");
    let gate = page.find("{% if live.can_terminate %}").expect("gated");
    let form = between(&page[gate..], "<form", "</form>");
    assert!(form.contains(r#"/terminate""#));
    assert!(form.contains("csrf_token"));
    assert!(form.contains("hx-confirm="));
    assert!(form.contains("$store.deleteConfirm.openWith("));
    assert!(!viewer_js().contains("/terminate"));
    // The flag is the Casbin right.
    assert!(read("src/handlers/web/live.rs").contains("perms.sessions_write,"));
}

/// The player and the live view share their header and information block.
#[test]
fn live_view_and_recording_player_share_their_partials() {
    for page in [
        "templates/sessions/session_live.html",
        "templates/sessions/recording_play.html",
    ] {
        let page = read(page);
        assert!(page.contains(r#"{% include "sessions/_session_header.html" %}"#));
        assert!(page.contains(r#"{% include "sessions/_session_info.html" %}"#));
    }
    let live = read("templates/sessions/session_live.html");
    for forbidden in ["is_recorded", ".cast", ".mp4", "manifest.mpd"] {
        assert!(!live.contains(forbidden), "the live view uses {forbidden}");
    }
}

#[test]
fn observer_socket_task_holds_no_proxy_client() {
    let source = read("src/handlers/websocket.rs");
    let task = between(
        &source,
        "async fn handle_live_observation_socket(",
        "#[cfg(test)]",
    );
    for forbidden in [
        "ssh_proxy",
        "rdp_proxy",
        "subscribe_session",
        "send_data(",
        "send_input(",
        ".resize(",
        "set_video_mode",
        "request_display_sync",
        "close_session(",
        "touch_login_session",
    ] {
        assert!(
            !task.contains(forbidden),
            "the observer task uses {forbidden}"
        );
    }
    // The owner loops do: the probe sees it there.
    assert!(source.contains("proxy_client.send_data("));
}

/// The positions of `steps` in `source`, which must follow each other.
fn assert_in_order(source: &str, steps: &[&str]) {
    let mut from = 0;
    for step in steps {
        let at = source[from..]
            .find(step)
            .unwrap_or_else(|| panic!("`{step}` is missing or comes too early"));
        from += at + step.len();
    }
}

/// A view being opened while a login is withdrawn is seen by one side
/// or the other: the place in the hub comes before the last question,
/// and the row is deleted before the hub is told.
#[test]
fn rights_are_asked_again_between_the_notice_and_the_first_picture() {
    let source = read("src/handlers/websocket.rs");
    let socket = &source[source
        .find("async fn handle_live_observation_socket(")
        .expect("the observer socket task")..];
    assert_in_order(
        socket,
        &[
            ".join(",
            ".wait_owner_ack(",
            "revalidate(&state, session, &user, auth_session)",
            "write_started(",
            ".go_live()",
        ],
    );
}

#[test]
fn logout_deletes_the_login_before_it_cuts_the_views() {
    let source = read("src/handlers/auth.rs");
    let logout = between(&source, "pub async fn logout(", "pub async fn logout_web(");
    assert_in_order(logout, &["diesel::delete(", ".end_auth_session("]);
    assert_eq!(logout.matches(".end_auth_session(").count(), 1);
}

/// What the remote host prints reaches the emulator metered, whatever
/// the path.
#[test]
fn session_output_reaches_the_emulator_metered_only() {
    let source = read("src/services/live_observation/ssh_screen.rs");
    let production = &source[..source.find("#[cfg(test)]").expect("the unit tests")];
    let feeds = production.matches("term.feed(").count();
    let metered = between(production, "fn feed_metered(", "\nfn is_control(");
    assert_eq!(feeds, metered.matches("term.feed(").count());
    assert_eq!(feeds, 2);
}

/// Both pages that revoke one login tell the hub, after the delete. The
/// self-service one only when a row was deleted: the identifier comes
/// from the request.
#[test]
fn revoking_a_login_deletes_it_before_it_cuts_the_views() {
    let source = read("src/handlers/web/users.rs");
    let own = between(
        &source,
        "pub async fn revoke_session(",
        "pub async fn broadcast_sessions_update(",
    );
    assert_in_order(
        own,
        &["diesel::delete(", "if deleted > 0 {", ".end_auth_session("],
    );
    let admin = &source[source
        .find("pub async fn admin_revoke_session(")
        .expect("the admin handler")..];
    assert_in_order(admin, &["diesel::delete(", ".end_auth_session("]);
}
