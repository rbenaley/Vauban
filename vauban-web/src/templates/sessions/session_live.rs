//! Live view of a session: reason form, then passive viewer.

use crate::templates::base::{FlashMessage, UserContext, VaubanConfig};
use askama::Template;

/// What the live-view page shows.
#[derive(Debug, Clone)]
pub struct LiveView {
    pub session_uuid: String,
    pub owner_username: String,
    pub asset_name: String,
    pub asset_hostname: String,
    /// `ssh` or `rdp`.
    pub session_type: String,
    /// When the session was established, in the operator's timezone.
    pub connected_at: String,
    /// Age of the session when the page was rendered. The browser counts
    /// on from there, so that its clock does not matter.
    pub elapsed_seconds: i64,
    /// Offers **Disconnect Session**. Display only: the endpoint decides
    /// for itself.
    pub can_terminate: bool,
    /// Single-use ticket of an observation about to start. `None`: the
    /// page asks for the reason. Never put in a URL.
    pub ticket: Option<String>,
    pub reason_min_chars: usize,
    pub reason_max_chars: usize,
}

impl LiveView {
    /// Terminal session (xterm.js viewer).
    pub fn is_ssh(&self) -> bool {
        self.session_type == "ssh"
    }

    /// Graphical session (canvas viewer).
    pub fn is_rdp(&self) -> bool {
        self.session_type == "rdp"
    }

    /// The viewer is shown; otherwise the reason form.
    pub fn is_ready(&self) -> bool {
        self.ticket.is_some()
    }

    /// Protocol label for the header.
    pub fn protocol_label(&self) -> &'static str {
        if self.is_ssh() { "SSH" } else { "RDP" }
    }

    /// Colors of the protocol badge.
    pub fn protocol_badge_class(&self) -> &'static str {
        if self.is_ssh() {
            "bg-green-100 text-green-800 dark:bg-green-900/50 dark:text-green-300"
        } else {
            "bg-blue-100 text-blue-800 dark:bg-blue-900/50 dark:text-blue-300"
        }
    }

    /// `elapsed_seconds` as `HH:MM:SS`, like the recording player. The
    /// page keeps it running (`vaubanElapsed` in `vauban-components.js`).
    pub fn elapsed_label(&self) -> String {
        let seconds = self.elapsed_seconds.max(0);
        format!(
            "{:02}:{:02}:{:02}",
            seconds / 3600,
            (seconds % 3600) / 60,
            seconds % 60
        )
    }
}

#[derive(Template)]
#[template(path = "sessions/session_live.html")]
pub struct SessionLiveTemplate {
    pub title: String,
    pub user: Option<UserContext>,
    pub vauban: VaubanConfig,
    pub messages: Vec<FlashMessage>,
    pub language_code: String,
    pub sidebar_content:
        Option<crate::templates::partials::sidebar_content::SidebarContentTemplate>,
    pub header_user: Option<UserContext>,
    pub live: LiveView,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(session_type: &str, ticket: Option<&str>) -> LiveView {
        LiveView {
            session_uuid: "5f0c9d0e-6b1e-4f43-9d8b-0c5a4d7f2a11".to_owned(),
            owner_username: "bob".to_owned(),
            asset_name: "db-01".to_owned(),
            asset_hostname: "db-01.example.org".to_owned(),
            session_type: session_type.to_owned(),
            connected_at: "2026-12-21 10:00:00 UTC".to_owned(),
            elapsed_seconds: 3_725,
            can_terminate: true,
            ticket: ticket.map(str::to_owned),
            reason_min_chars: 5,
            reason_max_chars: 500,
        }
    }

    #[test]
    fn protocol_selects_the_viewer() {
        assert!(view("ssh", None).is_ssh());
        assert!(!view("ssh", None).is_rdp());
        assert!(view("rdp", None).is_rdp());
        assert_eq!(view("ssh", None).protocol_label(), "SSH");
        assert_eq!(view("rdp", None).protocol_label(), "RDP");
    }

    #[test]
    fn viewer_is_shown_only_with_a_ticket() {
        assert!(!view("ssh", None).is_ready());
        assert!(view("ssh", Some("ab")).is_ready());
    }

    fn render(live: LiveView) -> String {
        SessionLiveTemplate {
            title: "Live View".to_owned(),
            user: None,
            vauban: VaubanConfig {
                brand_name: "VAUBAN".to_owned(),
                brand_logo: None,
                theme: "dark".to_owned(),
                ..Default::default()
            },
            messages: Vec::new(),
            language_code: "en".to_owned(),
            sidebar_content: None,
            header_user: None,
            live,
        }
        .render()
        .unwrap()
    }

    #[test]
    fn elapsed_label_counts_hours_minutes_seconds() {
        for (seconds, label) in [
            (-5, "00:00:00"),
            (0, "00:00:00"),
            (59, "00:00:59"),
            (3_725, "01:02:05"),
            (360_000, "100:00:00"),
        ] {
            let mut live = view("ssh", None);
            live.elapsed_seconds = seconds;
            assert_eq!(live.elapsed_label(), label, "{seconds}");
        }
    }

    #[test]
    fn breadcrumb_goes_sessions_active_sessions_live_view() {
        for ticket in [None, Some("ab")] {
            let html = render(view("ssh", ticket));
            let nav = html
                .split("aria-label=\"Breadcrumb\"")
                .nth(1)
                .and_then(|rest| rest.split("</nav>").next())
                .unwrap();
            let sessions = nav.find("href=\"/sessions\"").unwrap();
            let active = nav.find("href=\"/sessions/active\"").unwrap();
            let live = nav.find(">Live View<").unwrap();
            assert!(sessions < active && active < live);
        }
    }

    #[test]
    fn viewer_offers_fullscreen_duration_and_stop() {
        for protocol in ["ssh", "rdp"] {
            let html = render(view(protocol, Some("ab")));
            assert!(html.contains("data-testid=\"live-fullscreen-btn\""));
            assert!(html.contains("Stop Viewing"));
            assert!(html.contains("data-elapsed=\"3725\""));
            assert!(html.contains("x-text=\"duration\">01:02:05<"));
            assert!(html.contains("2026-12-21 10:00:00 UTC"));
        }
    }

    #[test]
    fn duration_is_outside_the_announced_region() {
        // A live region that changes every second is read out every second.
        let html = render(view("ssh", Some("ab")));
        let region = html
            .split("role=\"status\" aria-live=\"polite\">")
            .nth(1)
            .and_then(|rest| rest.split("</div>").next())
            .unwrap();
        assert!(region.contains("live-state"));
        assert!(!region.contains("duration"));
    }

    #[test]
    fn disconnect_is_offered_only_with_the_right_and_a_view() {
        let button = "data-testid=\"live-disconnect-btn\"";
        assert!(render(view("ssh", Some("ab"))).contains(button));
        assert!(!render(view("ssh", None)).contains(button));

        let mut without = view("ssh", Some("ab"));
        without.can_terminate = false;
        let html = render(without);
        assert!(!html.contains(button));
        assert!(!html.contains("/terminate"));
    }

    proptest::proptest! {
        /// Whatever the age, the label reads back as that age.
        #[test]
        fn elapsed_label_reads_back(seconds in 0_i64..10_000_000) {
            let mut live = view("rdp", None);
            live.elapsed_seconds = seconds;
            let label = live.elapsed_label();
            let parts: Vec<i64> = label.split(':').map(|p| p.parse().unwrap()).collect();
            proptest::prop_assert_eq!(parts.len(), 3);
            proptest::prop_assert!(parts[1] < 60 && parts[2] < 60);
            proptest::prop_assert_eq!(parts[0] * 3600 + parts[1] * 60 + parts[2], seconds);
        }
    }
}
