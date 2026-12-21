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
}
