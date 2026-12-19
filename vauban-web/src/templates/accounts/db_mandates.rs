//! Templates of the SQL access page (`/accounts/db-mandates`).
//!
//! The page holds two tables: the caller's own mandates and, for a
//! holder of `sessions:supervise`, every mandate. Each table loads its
//! rows from `GET /accounts/db-mandates/rows` and loads them again
//! when the notification socket says a mandate changed, so the rows
//! are always rendered with the viewer's own time zone and
//! permissions.
use askama::Template;

use crate::services::db_mandate::MandateRow;
use crate::templates::base::{FlashMessage, UserContext, VaubanConfig};
use crate::utils::filters;

#[derive(Template)]
#[template(path = "accounts/db_mandate_list.html")]
pub struct DbMandateListTemplate {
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
    /// SSH tunnels one mandate may hold open at once.
    pub max_transports: u32,
    /// Minutes a tunnel may stay without a SQL connection.
    pub idle_minutes: u32,
    /// Whether the supervision table is shown (`sessions:supervise`).
    pub show_all: bool,
}

/// Rows of one of the two tables.
#[derive(Template)]
#[template(path = "accounts/_db_mandate_rows.html")]
pub struct DbMandateRowsTemplate {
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
        r##"<div id="db-mandates-all-refresh" hx-swap-oob="outerHTML" class="hidden" hx-get="/accounts/db-mandates/rows?scope=all" hx-trigger="load" hx-target="#db-mandates-all-body" hx-swap="innerHTML"></div>"##
    } else {
        r##"<div id="db-mandates-refresh" hx-swap-oob="outerHTML" class="hidden" hx-get="/accounts/db-mandates/rows" hx-trigger="load" hx-target="#db-mandates-body" hx-swap="innerHTML"></div>"##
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
            asset_name: "pg-01".into(),
            protocol: "postgres".into(),
            secret_prefix: "vbd_0a1b".into(),
            client_ip: "192.0.2.10".into(),
            issued_at: now,
            window_ends_at: now + chrono::Duration::minutes(15),
            revoked_at: None,
            revoke_reason: None,
            last_used_at: None,
            open_transports: 0,
            open_connections: 0,
        }
    }

    fn render(mandates: Vec<MandateRow>, show_owner: bool) -> String {
        DbMandateRowsTemplate {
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
                "SQL Access".to_string(),
                None,
                chrono_tz::Tz::UTC,
            )
            .into_fields();
        DbMandateListTemplate {
            title,
            user,
            vauban,
            messages,
            language_code,
            sidebar_content,
            header_user,
            window_minutes: 15,
            max_transports: 4,
            idle_minutes: 30,
            show_all,
        }
        .render()
        .expect("page render")
    }

    /// The page tells the user how SQL access works, with the limits
    /// of this instance, and where to get one.
    #[test]
    fn page_explains_how_sql_access_works() {
        let html = page(false);
        assert!(html.contains("How SQL Access Works"));
        assert!(html.contains("for 15 minutes"));
        assert!(html.contains("holds 4 tunnels"));
        assert!(html.contains("closed after 30 minutes"));
        assert!(html.contains("It is not a database password"));
        assert!(html.contains("data-testid=\"db-get-access\""));
        assert!(html.contains("href=\"/assets\""));
        // The table loads its rows itself and reloads on a signal.
        assert!(html.contains("id=\"db-mandates-body\""));
        assert!(html.contains("id=\"db-mandates-refresh\""));
        assert!(!html.contains("db-mandates-all-body"));
        // And it is not the SFTP page.
        assert!(!html.to_lowercase().contains("sftp"));
    }

    #[test]
    fn supervision_table_is_for_supervisors_only() {
        let html = page(true);
        assert!(html.contains("All SQL access (supervision)"));
        assert!(html.contains("id=\"db-mandates-all-body\""));
        assert!(html.contains("My SQL access"));
    }

    #[test]
    fn open_mandate_row_shows_engine_prefix_state_and_revoke() {
        let r = row();
        let html = render(vec![r.clone()], false);
        assert!(html.contains("pg-01"));
        assert!(html.contains("PostgreSQL"));
        assert!(html.contains("vbd_0a1b"));
        assert!(html.contains("Open"));
        assert!(html.contains(&format!("/accounts/db-mandates/{}/revoke", r.uuid)));
        assert!(html.contains("csrf_token"));
        assert!(html.contains("The password stops working at once."));
        assert!(
            !html.contains("alice"),
            "the owner column is for supervision"
        );
    }

    #[test]
    fn supervision_row_names_the_owner() {
        assert!(render(vec![row()], true).contains("alice"));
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

    /// Tunnels and their SQL connections are shown together on the
    /// row of the mandate that opened them, and the confirmation of a
    /// revocation says what it closes.
    #[test]
    fn tunnels_and_connections_are_grouped_and_the_cascade_is_confirmed() {
        let mut r = row();
        r.open_transports = 2;
        r.open_connections = 5;
        let html = render(vec![r], false);
        assert!(html.contains("2 open tunnels"));
        assert!(html.contains("5 SQL connections"));
        assert!(html.contains("Its 2 open tunnels and 5 SQL connections are closed at once."));
    }

    /// A replaced mandate whose tunnels are alive stays on the page,
    /// says what happened to it, and can still be revoked.
    #[test]
    fn replaced_mandate_with_a_tunnel_is_listed_and_revocable() {
        let mut r = row();
        r.revoked_at = Some(Utc::now());
        r.revoke_reason = Some("superseded".into());
        r.open_transports = 1;
        r.open_connections = 1;
        let html = render(vec![r.clone()], false);
        assert!(html.contains("Replaced"));
        assert!(html.contains("by a newer one"));
        assert!(html.contains("1 open tunnel "));
        assert!(html.contains(&format!("/accounts/db-mandates/{}/revoke", r.uuid)));
        assert!(html.contains("Its 1 open tunnel and 1 SQL connection are closed at once."));
    }

    #[test]
    fn revoked_mandate_has_no_revoke_button() {
        let mut r = row();
        r.revoked_at = Some(Utc::now());
        r.revoke_reason = Some("supervisor".into());
        let html = render(vec![r], false);
        assert!(html.contains("Revoked"));
        assert!(html.contains("by a supervisor"));
        assert!(!html.contains("/revoke"));
    }

    #[test]
    fn empty_list_says_so() {
        assert!(render(Vec::new(), false).contains("No open SQL access"));
    }

    #[test]
    fn attack_asset_name_with_markup_is_rendered_as_text() {
        let mut r = row();
        r.asset_name = "<script>alert(1)</script>".into();
        r.owner_username = "<img src=x onerror=alert(1)>".into();
        let html = render(vec![r], true);
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(!html.contains("<img src=x"));
    }

    #[test]
    fn refresh_signal_carries_no_mandate_data() {
        for all in [false, true] {
            let signal = refresh_signal(all);
            assert!(signal.contains("hx-swap-oob=\"outerHTML\""));
            assert!(signal.contains("hx-trigger=\"load\""));
            for forbidden in ["vbd_", "secret", "hash", "192.0.2", "uuid"] {
                assert!(!signal.contains(forbidden), "`{forbidden}` in the signal");
            }
        }
        assert!(refresh_signal(true).contains("scope=all"));
        assert!(!refresh_signal(false).contains("scope=all"));
        // The SQL signal reloads the SQL tables, not the SFTP ones.
        assert!(!refresh_signal(false).contains("sftp"));
    }
}
