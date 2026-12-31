use crate::templates::accounts::user_list::Pagination;
use crate::templates::base::{FlashMessage, UserContext, VaubanConfig};
/// VAUBAN Web - Active sessions list template.
use askama::Template;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

// Make the `local` / `local_seconds` Askama filters resolvable from
// the templates that embed this module's structs (the partial reads
// `{{ session.connected_at|local(tz) }}`).
#[allow(unused_imports)]
use crate::utils::filters;

/// Active session item for list display.
///
/// `connected_at` is carried as a raw `DateTime<Utc>` (NOT a
/// pre-formatted string): the timestamp is rendered server-side in
/// the viewer's browser timezone at the LAST possible moment (page
/// render or per-connection WebSocket render) via the `local`
/// filter. `Serialize`/`Deserialize` let the realtime pusher
/// broadcast the raw data on the `ActiveSessionsList` channel so
/// each WS connection can re-render it in its own timezone.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveSessionItem {
    pub id: i32,
    pub uuid: String,
    pub username: String,
    pub asset_name: String,
    pub asset_hostname: String,
    pub session_type: String,
    pub client_ip: String,
    pub connected_at: DateTime<Utc>,
    pub duration: String,
}

impl ActiveSessionItem {
    /// Get session type badge class.
    ///
    /// IACS tunnels are styled in amber so an operator can pick them
    /// out at a glance from SSH (green) and RDP (blue): the IACS
    /// surface is BETA and the colour cue reinforces the runbook
    /// guidance to monitor them carefully.
    pub fn session_type_class(&self) -> &str {
        match self.session_type.as_str() {
            "ssh" => "bg-green-100 text-green-800 dark:bg-green-900/50 dark:text-green-300",
            "rdp" => "bg-blue-100 text-blue-800 dark:bg-blue-900/50 dark:text-blue-300",
            "iacs_tunnel" => "bg-amber-100 text-amber-800 dark:bg-amber-900/50 dark:text-amber-300",
            "mcp" => "bg-orange-100 text-orange-800 dark:bg-orange-900/50 dark:text-orange-300",
            "sftp" => "bg-teal-100 text-teal-800 dark:bg-teal-900/50 dark:text-teal-300",
            "mysql" | "postgres" => "bg-sky-100 text-sky-800 dark:bg-sky-900/50 dark:text-sky-300",
            _ => "bg-gray-100 text-gray-800 dark:bg-gray-900/50 dark:text-gray-300",
        }
    }

    /// Short, human-readable session type label for the row badge.
    /// Avoids the verbose `IACS_TUNNEL` that would result from
    /// uppercasing `session_type` directly in the template (the
    /// asset-zone surface already disambiguates between protocols
    /// inside the tunnel via the `endpoint` column).
    /// Whether this kind of session has a live view: a terminal or a
    /// desktop. Says nothing about the viewer's rights, which the
    /// template reads from `can_observe`, nor about this session's
    /// access rule, which is decided when the view is asked for.
    pub fn is_live_viewable(&self) -> bool {
        matches!(self.session_type.as_str(), "ssh" | "rdp")
    }

    pub fn session_type_label(&self) -> &'static str {
        match self.session_type.as_str() {
            "ssh" => "SSH",
            "rdp" => "RDP",
            "iacs_tunnel" => "IACS",
            "mcp" => "MCP",
            "sftp" => "SFTP",
            "mysql" => "MYSQL",
            "postgres" => "PGSQL",
            _ => "OTHER",
        }
    }
}

#[derive(Template)]
#[template(path = "sessions/active_list.html")]
pub struct ActiveListTemplate {
    pub title: String,
    pub user: Option<UserContext>,
    pub vauban: VaubanConfig,
    pub messages: Vec<FlashMessage>,
    pub language_code: String,
    pub sidebar_content:
        Option<crate::templates::partials::sidebar_content::SidebarContentTemplate>,
    pub header_user: Option<crate::templates::base::UserContext>,
    pub sessions: Vec<ActiveSessionItem>,
    pub pagination: Option<Pagination>,
    /// Industrial kill-switch (`industrial.enabled`). When `false`,
    /// the IACS stat tile is hidden (layer 5); the active-list query
    /// (layer 2) already excludes IACS tunnels so the count is 0.
    pub industrial_enabled: bool,
    /// SFTP listener switch (`[ssh.sftp].enabled`): shows the SFTP tile.
    pub sftp_enabled: bool,
    /// SQL listener switch (`[ssh.database].enabled`): shows the SQL
    /// tile, which counts the connections of both engines.
    pub sql_enabled: bool,
    /// MCP switch (`[mcp].enabled`): shows the MCP tile.
    pub mcp_enabled: bool,
    /// Show the View Session button: live observation is enabled and
    /// the viewer holds `admin:view` and `sessions:observe`.
    pub can_observe: bool,
    /// Viewer's browser timezone (IANA), used to render `connected_at`
    /// in local time in the embedded `active_list_content.html`
    /// partial. Resolved from the `vbn_tz` cookie via the `BrowserTz`
    /// extractor.
    pub tz: chrono_tz::Tz,
}

impl ActiveListTemplate {
    pub fn ssh_count(&self) -> usize {
        self.sessions
            .iter()
            .filter(|s| s.session_type == "ssh")
            .count()
    }

    pub fn rdp_count(&self) -> usize {
        self.sessions
            .iter()
            .filter(|s| s.session_type == "rdp")
            .count()
    }

    pub fn iacs_count(&self) -> usize {
        self.sessions
            .iter()
            .filter(|s| s.session_type == "iacs_tunnel")
            .count()
    }

    pub fn sftp_count(&self) -> usize {
        self.sessions
            .iter()
            .filter(|s| s.session_type == "sftp")
            .count()
    }

    /// SQL connections, both engines together.
    pub fn sql_count(&self) -> usize {
        self.sessions
            .iter()
            .filter(|s| s.session_type == "mysql" || s.session_type == "postgres")
            .count()
    }

    pub fn mcp_count(&self) -> usize {
        self.sessions
            .iter()
            .filter(|s| s.session_type == "mcp")
            .count()
    }
}

/// WebSocket widget for active sessions list content.
#[derive(Template)]
#[template(path = "sessions/active_list_content.html")]
pub struct ActiveListContentWidget {
    pub sessions: Vec<ActiveSessionItem>,
    /// Show the View Session button. Decided per connection, from the
    /// rights of the viewer this fragment is rendered for.
    pub can_observe: bool,
    /// Viewer's browser timezone, set per-connection by the WebSocket
    /// handler so the live-pushed `connected_at` renders in local time.
    pub tz: chrono_tz::Tz,
}

/// Serializable payload broadcast on the `ActiveSessionsList`
/// channel. The realtime pusher computes the active-session rows
/// ONCE per tick and broadcasts this raw data; each subscribed
/// WebSocket connection deserializes it and re-renders the stats +
/// content widgets in its own browser timezone (per-connection
/// rendering). This keeps a single DB query per tick while still
/// honouring each viewer's `vbn_tz`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveListPayload {
    pub sessions: Vec<ActiveSessionItem>,
    /// Industrial kill-switch snapshot at broadcast time (drives the
    /// IACS stat tile visibility in `ActiveListStatsWidget`).
    pub industrial_enabled: bool,
}

/// WebSocket widget for active sessions stats.
#[derive(Template)]
#[template(path = "sessions/active_list_stats.html")]
pub struct ActiveListStatsWidget {
    pub sessions: Vec<ActiveSessionItem>,
    /// Industrial kill-switch (`industrial.enabled`). Hides the IACS
    /// stat tile (layer 5) when `false`.
    pub industrial_enabled: bool,
    /// SFTP listener switch (`[ssh.sftp].enabled`): shows the SFTP tile.
    pub sftp_enabled: bool,
    /// SQL listener switch (`[ssh.database].enabled`): shows the SQL
    /// tile, which counts the connections of both engines.
    pub sql_enabled: bool,
    /// MCP switch (`[mcp].enabled`): shows the MCP tile.
    pub mcp_enabled: bool,
}

impl ActiveListStatsWidget {
    pub fn ssh_count(&self) -> usize {
        self.sessions
            .iter()
            .filter(|s| s.session_type == "ssh")
            .count()
    }

    pub fn rdp_count(&self) -> usize {
        self.sessions
            .iter()
            .filter(|s| s.session_type == "rdp")
            .count()
    }

    pub fn iacs_count(&self) -> usize {
        self.sessions
            .iter()
            .filter(|s| s.session_type == "iacs_tunnel")
            .count()
    }

    pub fn sftp_count(&self) -> usize {
        self.sessions
            .iter()
            .filter(|s| s.session_type == "sftp")
            .count()
    }

    /// SQL connections, both engines together.
    pub fn sql_count(&self) -> usize {
        self.sessions
            .iter()
            .filter(|s| s.session_type == "mysql" || s.session_type == "postgres")
            .count()
    }

    pub fn mcp_count(&self) -> usize {
        self.sessions
            .iter()
            .filter(|s| s.session_type == "mcp")
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_active_session_item(session_type: &str) -> ActiveSessionItem {
        ActiveSessionItem {
            id: 1,
            uuid: "session-uuid".to_string(),
            username: "testuser".to_string(),
            asset_name: "Test Server".to_string(),
            asset_hostname: "test.example.com".to_string(),
            session_type: session_type.to_string(),
            client_ip: "192.168.1.100".to_string(),
            connected_at: DateTime::parse_from_rfc3339("2026-01-03T10:00:00Z")
                .unwrap()
                .with_timezone(&Utc),
            duration: "1h 30m".to_string(),
        }
    }

    // Tests for session_type_class()
    #[test]
    fn test_session_type_class_ssh() {
        let item = create_test_active_session_item("ssh");
        assert!(item.session_type_class().contains("green"));
    }

    #[test]
    fn test_session_type_class_rdp() {
        let item = create_test_active_session_item("rdp");
        assert!(item.session_type_class().contains("blue"));
    }

    #[test]
    fn test_session_type_class_unknown() {
        let item = create_test_active_session_item("telnet");
        assert!(item.session_type_class().contains("gray"));
    }

    #[test]
    fn test_session_type_class_mcp_is_orange() {
        let item = create_test_active_session_item("mcp");
        assert!(
            item.session_type_class().contains("orange"),
            "MCP sessions use orange so they are not the IACS amber badge"
        );
        assert_eq!(item.session_type_label(), "MCP");
    }

    // Tests for ActiveSessionItem struct
    #[test]
    fn test_active_session_item_creation() {
        let item = create_test_active_session_item("ssh");
        assert_eq!(item.username, "testuser");
        assert_eq!(item.asset_name, "Test Server");
    }

    #[test]
    fn test_active_session_item_clone() {
        let item = create_test_active_session_item("rdp");
        let cloned = item.clone();
        assert_eq!(item.uuid, cloned.uuid);
        assert_eq!(item.duration, cloned.duration);
    }

    #[test]
    fn test_active_list_template_renders() {
        use crate::templates::base::{UserContext, VaubanConfig};

        let template = ActiveListTemplate {
            title: "Active Sessions".to_string(),
            user: Some(UserContext {
                uuid: "test".to_string(),
                username: "testuser".to_string(),
                display_name: "Test User".to_string(),
                is_superuser: false,
                is_staff: false,
            }),
            vauban: VaubanConfig {
                brand_name: "VAUBAN".to_string(),
                brand_logo: None,
                theme: "dark".to_string(),
                ..Default::default()
            },
            messages: Vec::new(),
            language_code: "en".to_string(),
            sidebar_content: None,
            header_user: None,
            sessions: vec![create_test_active_session_item("ssh")],
            pagination: None,
            industrial_enabled: true,
            sftp_enabled: true,
            sql_enabled: false,
            mcp_enabled: true,
            can_observe: false,
            tz: chrono_tz::Tz::UTC,
        };

        let result = template.render();
        assert!(result.is_ok(), "ActiveListTemplate should render");
        // C1: an MCP visit suspended or resumed reloads the list.
        let html = unwrap_ok!(result);
        let trigger = html
            .split("id=\"mcp-session-state-ws-trigger\"")
            .nth(1)
            .and_then(|t| t.split("</div>").next())
            .expect("the suspend/resume trigger");
        assert!(trigger.contains("mcp_session_suspended"), "{trigger}");
        assert!(trigger.contains("mcp_session_resumed"), "{trigger}");
        assert!(
            trigger.contains("hx-target=\"#ws-sessions-list\""),
            "{trigger}"
        );
    }

    // Tests for ActiveListContentWidget (WebSocket partial)
    fn render_content(session_type: &str, can_observe: bool) -> String {
        ActiveListContentWidget {
            sessions: vec![create_test_active_session_item(session_type)],
            can_observe,
            tz: chrono_tz::Tz::UTC,
        }
        .render()
        .unwrap_or_default()
    }

    #[test]
    fn only_terminals_and_desktops_have_a_live_view() {
        for viewable in ["ssh", "rdp"] {
            assert!(create_test_active_session_item(viewable).is_live_viewable());
        }
        for other in ["iacs_tunnel", "mcp", "sftp", "mysql", "postgres", "", "SSH"] {
            assert!(!create_test_active_session_item(other).is_live_viewable());
        }
    }

    #[test]
    fn gwt_view_session_button_is_shown_to_an_observer_on_ssh_and_rdp() {
        for viewable in ["ssh", "rdp"] {
            let html = render_content(viewable, true);
            assert!(html.contains("View Session"), "{viewable}");
            assert!(html.contains("/live\""), "{viewable}");
        }
    }

    #[test]
    fn gwt_view_session_button_is_hidden_without_the_right() {
        for session_type in ["ssh", "rdp"] {
            let html = render_content(session_type, false);
            assert!(!html.contains("View Session"), "{session_type}");
            assert!(!html.contains("/live\""), "{session_type}");
        }
    }

    #[test]
    fn gwt_view_session_button_is_hidden_on_other_protocols() {
        for other in ["iacs_tunnel", "mcp", "sftp", "mysql", "postgres"] {
            let html = render_content(other, true);
            assert!(!html.contains("View Session"), "{other}");
        }
    }

    #[test]
    fn view_session_button_sits_left_of_disconnect() {
        let html = render_content("ssh", true);
        let view = html.find("View Session").unwrap_or(usize::MAX);
        let disconnect = html.find("Disconnect").unwrap_or(0);
        assert!(view < disconnect);
    }

    #[test]
    fn test_active_list_content_widget_renders() {
        let widget = ActiveListContentWidget {
            sessions: vec![create_test_active_session_item("ssh")],
            can_observe: false,
            tz: chrono_tz::Tz::UTC,
        };
        let result = widget.render();
        assert!(result.is_ok(), "ActiveListContentWidget should render");

        let html = unwrap_ok!(result);
        assert!(html.contains("testuser"));
        assert!(html.contains("Test Server"));
    }

    #[test]
    fn test_active_list_content_widget_empty() {
        let widget = ActiveListContentWidget {
            sessions: Vec::new(),
            can_observe: false,
            tz: chrono_tz::Tz::UTC,
        };
        let result = widget.render();
        assert!(
            result.is_ok(),
            "ActiveListContentWidget should render empty"
        );

        let html = unwrap_ok!(result);
        assert!(html.contains("No active sessions"));
    }

    #[test]
    fn test_active_list_content_widget_multiple_sessions() {
        let widget = ActiveListContentWidget {
            sessions: vec![
                create_test_active_session_item("ssh"),
                create_test_active_session_item("rdp"),
            ],
            can_observe: false,
            tz: chrono_tz::Tz::UTC,
        };
        let result = widget.render();
        assert!(result.is_ok());

        let html = unwrap_ok!(result);
        assert!(html.contains("SSH"));
        assert!(html.contains("RDP"));
    }

    /// One SQL tile for both engines, shown with the SQL listener
    /// and placed after SFTP and before MCP and IACS.
    #[test]
    fn sql_tile_counts_both_engines_and_follows_the_listener_switch() {
        let widget = |sql_enabled| ActiveListStatsWidget {
            sessions: vec![
                create_test_active_session_item("postgres"),
                create_test_active_session_item("postgres"),
                create_test_active_session_item("mysql"),
                create_test_active_session_item("sftp"),
                create_test_active_session_item("ssh"),
            ],
            industrial_enabled: true,
            sftp_enabled: true,
            sql_enabled,
            mcp_enabled: true,
        };
        assert_eq!(widget(true).sql_count(), 3);
        assert_eq!(widget(true).sftp_count(), 1);
        let html = unwrap_ok!(widget(true).render());
        assert!(html.contains(r#"data-testid="active-sql-count">3<"#));
        let at = |needle: &str| html.find(needle).unwrap_or_else(|| panic!("{needle}"));
        assert!(at("active-sftp-count") < at("active-sql-count"));
        assert!(at("active-sql-count") < at("active-mcp-count"));
        assert!(at("active-mcp-count") < at(">IACS<"));

        let html = unwrap_ok!(widget(false).render());
        assert!(!html.contains("active-sql-count"));
        assert!(html.contains("active-sftp-count"));
    }

    #[test]
    fn sql_sessions_have_their_badge() {
        for (session_type, label) in [("mysql", "MYSQL"), ("postgres", "PGSQL")] {
            let item = create_test_active_session_item(session_type);
            assert_eq!(item.session_type_label(), label);
            assert!(item.session_type_class().contains("sky"));
        }
    }

    // Tests for ActiveListStatsWidget (WebSocket partial)
    #[test]
    fn test_active_list_stats_widget_renders() {
        let widget = ActiveListStatsWidget {
            sessions: vec![create_test_active_session_item("ssh")],
            industrial_enabled: true,
            sftp_enabled: true,
            sql_enabled: false,
            mcp_enabled: true,
        };
        let result = widget.render();
        assert!(result.is_ok(), "ActiveListStatsWidget should render");

        let html = unwrap_ok!(result);
        // Short label: "Active Sessions" was cut in the tile.
        assert!(html.contains(">Connected<"));
        assert!(!html.contains("Active Sessions"));
        assert!(html.contains("1")); // 1 session
    }

    /// An SFTP or an MCP session is counted in a tile of its own, like
    /// the other protocols: it was listed below and counted nowhere.
    #[test]
    fn stats_widget_counts_sftp_and_mcp_sessions() {
        let widget = ActiveListStatsWidget {
            sessions: vec![
                create_test_active_session_item("sftp"),
                create_test_active_session_item("sftp"),
                create_test_active_session_item("mcp"),
                create_test_active_session_item("ssh"),
            ],
            industrial_enabled: true,
            sftp_enabled: true,
            sql_enabled: false,
            mcp_enabled: true,
        };
        assert_eq!(widget.sftp_count(), 2);
        assert_eq!(widget.mcp_count(), 1);
        assert_eq!(widget.ssh_count(), 1);
        let html = unwrap_ok!(widget.render());
        assert!(html.contains(">SFTP<"));
        assert!(html.contains(">MCP<"));
        assert!(html.contains("data-testid=\"active-sftp-count\">2<"));
        assert!(html.contains("data-testid=\"active-mcp-count\">1<"));
    }

    /// Tiles in the order of the page: the protocols that are always
    /// there, then SFTP, MCP, and IACS last. IACS is the one a
    /// configuration switch removes, so its absence moves nothing.
    #[test]
    fn stats_tiles_put_mcp_before_iacs() {
        let widget = ActiveListStatsWidget {
            sessions: Vec::new(),
            industrial_enabled: true,
            sftp_enabled: true,
            sql_enabled: false,
            mcp_enabled: true,
        };
        let html = unwrap_ok!(widget.render());
        let at = |label: &str| html.find(label).unwrap_or(usize::MAX);
        let order = [">Connected<", ">SSH<", ">RDP<", ">SFTP<", ">MCP<", ">IACS<"];
        for pair in order.windows(2) {
            assert!(at(pair[0]) < at(pair[1]), "{} before {}", pair[0], pair[1]);
        }
    }

    /// Admin zone of the sidebar: MCP sits between Assets and Users,
    /// and IACS is the last entry, after Vault Secrets.
    #[test]
    fn sidebar_puts_mcp_after_assets_and_iacs_last() {
        let sidebar = include_str!("../../../templates/partials/sidebar_content.html");
        let at = |href: &str| {
            sidebar
                .find(&format!("href=\"{href}\""))
                .unwrap_or(usize::MAX)
        };
        assert!(at("/assets/manage") < at("/sessions/mcp"));
        assert!(at("/sessions/mcp") < at("/accounts/users"));
        assert!(at("/accounts/users") < at("/accounts/groups"));
        for earlier in ["/sessions/active", "/assets/access", "/vault/secrets"] {
            assert!(at(earlier) < at("/iacs/admin"), "{earlier} before IACS");
        }
        // Still inside the admin zone, before the account menu.
        assert!(at("/iacs/admin") < at("/accounts/profile"));
    }

    /// A feature that is off has no tile.
    #[test]
    fn stats_widget_hides_the_tile_of_a_feature_that_is_off() {
        let widget = ActiveListStatsWidget {
            sessions: Vec::new(),
            industrial_enabled: false,
            sftp_enabled: false,
            sql_enabled: false,
            mcp_enabled: false,
        };
        let html = unwrap_ok!(widget.render());
        assert!(!html.contains(">SFTP<"));
        assert!(!html.contains(">MCP<"));
        assert!(!html.contains(">IACS<"));
    }

    #[test]
    fn test_active_list_stats_widget_empty() {
        let widget = ActiveListStatsWidget {
            sessions: Vec::new(),
            industrial_enabled: true,
            sftp_enabled: true,
            sql_enabled: false,
            mcp_enabled: true,
        };
        let result = widget.render();
        assert!(result.is_ok(), "ActiveListStatsWidget should render with 0");

        let html = unwrap_ok!(result);
        assert!(html.contains("0"));
    }

    #[test]
    fn test_active_list_stats_widget_count() {
        let widget = ActiveListStatsWidget {
            sessions: vec![
                create_test_active_session_item("ssh"),
                create_test_active_session_item("rdp"),
            ],
            industrial_enabled: true,
            sftp_enabled: true,
            sql_enabled: false,
            mcp_enabled: true,
        };
        let result = widget.render();
        assert!(result.is_ok());

        let html = unwrap_ok!(result);
        assert!(html.contains("2")); // 2 sessions
    }
}
