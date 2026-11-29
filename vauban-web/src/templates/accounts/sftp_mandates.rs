//! Templates of the SFTP access page (`/accounts/sftp-mandates`).
//!
//! The page holds two tables: the caller's own mandates and, for a
//! holder of `sessions:supervise`, every mandate. Each table loads its
//! rows from `GET /accounts/sftp-mandates/rows` and loads them again
//! when the notification socket says a mandate changed, so the rows are
//! always rendered with the viewer's own time zone and permissions.
use askama::Template;

use crate::services::sftp_mandate::MandateRow;
use crate::templates::base::{FlashMessage, UserContext, VaubanConfig};
use crate::utils::filters;

#[derive(Template)]
#[template(path = "accounts/sftp_mandate_list.html")]
pub struct SftpMandateListTemplate {
    pub title: String,
    pub user: Option<UserContext>,
    pub vauban: VaubanConfig,
    pub messages: Vec<FlashMessage>,
    pub language_code: String,
    pub sidebar_content:
        Option<crate::templates::partials::sidebar_content::SidebarContentTemplate>,
    pub header_user: Option<crate::templates::base::UserContext>,
    /// Length of the opening window of a mandate, in minutes.
    pub window_minutes: u32,
    /// Connections one mandate may hold open at once.
    pub max_connections: u32,
    /// Whether the supervision table is shown (`sessions:supervise`).
    pub show_all: bool,
}

/// Rows of one of the two tables.
#[derive(Template)]
#[template(path = "accounts/_sftp_mandate_rows.html")]
pub struct SftpMandateRowsTemplate {
    pub mandates: Vec<MandateRow>,
    /// Supervision table: one more column, the owner.
    pub show_owner: bool,
    /// Time zone of the viewer.
    pub tz: chrono_tz::Tz,
}

/// What the notification socket carries when a mandate changed: an
/// element that reloads one table. It names no mandate and carries no
/// data; the rows come from the server, to each viewer, under that
/// viewer's permissions.
pub fn refresh_signal(all: bool) -> &'static str {
    if all {
        r##"<div id="sftp-mandates-all-refresh" hx-swap-oob="outerHTML" class="hidden" hx-get="/accounts/sftp-mandates/rows?scope=all" hx-trigger="load" hx-target="#sftp-mandates-all-body" hx-swap="innerHTML"></div>"##
    } else {
        r##"<div id="sftp-mandates-refresh" hx-swap-oob="outerHTML" class="hidden" hx-get="/accounts/sftp-mandates/rows" hx-trigger="load" hx-target="#sftp-mandates-body" hx-swap="innerHTML"></div>"##
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use uuid::Uuid;

    fn row() -> MandateRow {
        let now = Utc::now();
        MandateRow {
            uuid: Uuid::new_v4(),
            owner_uuid: Uuid::new_v4(),
            owner_username: "alice".into(),
            asset_name: "srv-01".into(),
            secret_prefix: "vbs_0a1b".into(),
            client_ip: "192.0.2.10".into(),
            issued_at: now,
            window_ends_at: now + chrono::Duration::minutes(15),
            issued_from: "asset_list".into(),
            parent_session_id: None,
            revoked_at: None,
            revoke_reason: None,
            last_used_at: None,
            open_connections: 0,
        }
    }

    fn render(mandates: Vec<MandateRow>, show_owner: bool) -> String {
        SftpMandateRowsTemplate {
            mandates,
            show_owner,
            tz: chrono_tz::UTC,
        }
        .render()
        .expect("rows render")
    }

    fn page(show_all: bool) -> String {
        let (title, user, vauban, messages, language_code, sidebar_content, header_user) =
            crate::templates::base::BaseTemplate::new(
                "SFTP Access".to_string(),
                None,
                chrono_tz::Tz::UTC,
            )
            .into_fields();
        SftpMandateListTemplate {
            title,
            user,
            vauban,
            messages,
            language_code,
            sidebar_content,
            header_user,
            window_minutes: 15,
            max_connections: 2,
            show_all,
        }
        .render()
        .expect("page render")
    }

    /// The page tells the user how SFTP access works, with the limits
    /// of this instance, and where to get one.
    #[test]
    fn page_explains_how_sftp_access_works() {
        let html = page(false);
        assert!(html.contains("How SFTP Access Works"));
        assert!(html.contains("for 15 minutes"));
        assert!(html.contains("holds 2 connections"));
        assert!(html.contains("The password is shown once"));
        assert!(html.contains("data-testid=\"sftp-get-access\""));
        assert!(html.contains("href=\"/assets\""));
        // The table loads its rows itself and reloads on a signal.
        assert!(html.contains("id=\"sftp-mandates-body\""));
        assert!(html.contains("id=\"sftp-mandates-refresh\""));
        assert!(!html.contains("sftp-mandates-all-body"));
    }

    #[test]
    fn supervision_table_is_for_supervisors_only() {
        let html = page(true);
        assert!(html.contains("All SFTP access (supervision)"));
        assert!(html.contains("id=\"sftp-mandates-all-body\""));
        assert!(html.contains("My SFTP access"));
    }

    #[test]
    fn a_mandate_that_can_do_nothing_more_says_so_instead_of_revoke() {
        let mut ended = row();
        ended.window_ends_at = Utc::now() - chrono::Duration::minutes(1);
        let html = render(vec![ended], false);
        assert!(html.contains("Window closed"));
        assert!(html.contains(">Ended<"));
        assert!(!html.contains("/revoke"));
    }

    #[test]
    fn open_mandate_row_shows_prefix_state_and_revoke() {
        let r = row();
        let html = render(vec![r.clone()], false);
        assert!(html.contains("srv-01"));
        assert!(html.contains("vbs_0a1b"));
        assert!(html.contains("Open"));
        assert!(html.contains(&format!("/accounts/sftp-mandates/{}/revoke", r.uuid)));
        assert!(html.contains("csrf_token"));
        assert!(
            !html.contains("alice"),
            "the owner column is for supervision"
        );
    }

    #[test]
    fn supervision_row_names_the_owner() {
        let html = render(vec![row()], true);
        assert!(html.contains("alice"));
    }

    #[test]
    fn revoked_mandate_has_no_revoke_button() {
        let mut r = row();
        r.revoked_at = Some(Utc::now());
        r.revoke_reason = Some("owner".into());
        let html = render(vec![r], false);
        assert!(html.contains("Revoked"));
        assert!(html.contains("by its owner"));
        assert!(!html.contains("/revoke"));
    }

    #[test]
    fn open_connections_are_counted_on_the_row() {
        let mut r = row();
        r.open_connections = 2;
        assert!(render(vec![r], false).contains("2 open connections"));
    }

    #[test]
    fn empty_list_says_so() {
        assert!(render(Vec::new(), false).contains("No open SFTP access"));
    }

    #[test]
    fn attack_asset_name_with_markup_is_rendered_as_text() {
        let mut r = row();
        r.asset_name = "<script>alert(1)</script>".into();
        r.owner_username = "<img src=x onerror=alert(1)>".into();
        let html = render(vec![r], true);
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(!html.contains("<img src=x"));
        assert!(html.contains("&lt;script&gt;") || html.contains("&#60;script&#62;"));
    }

    #[test]
    fn refresh_signal_carries_no_mandate_data() {
        for all in [false, true] {
            let signal = refresh_signal(all);
            assert!(signal.contains("hx-swap-oob=\"outerHTML\""));
            assert!(signal.contains("hx-trigger=\"load\""));
            for forbidden in ["vbs_", "secret", "hash", "192.0.2", "uuid"] {
                assert!(!signal.contains(forbidden), "`{forbidden}` in the signal");
            }
        }
        assert!(refresh_signal(true).contains("scope=all"));
        assert!(!refresh_signal(false).contains("scope=all"));
    }
}
