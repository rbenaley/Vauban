//! Fragments of the SQL access modal.
use askama::Template;
use chrono::{DateTime, Utc};

use crate::utils::filters;

/// The result of an issuance: how to set up the SSH tunnel and the
/// SQL client, and the secret, once.
#[derive(Template)]
#[template(path = "sessions/_db_mandate_result.html")]
pub struct DbMandateResultTemplate {
    /// Host and port of the SSH tunnel.
    pub host: String,
    pub port: u16,
    pub username: &'static str,
    /// The secret, shown once. Text content of one element only.
    pub secret: String,
    pub host_key_fingerprint: Option<String>,
    /// End of the opening window.
    pub window_ends_at: DateTime<Utc>,
    pub engine_label: &'static str,
    /// Port the SQL client gives, at the local end of the tunnel: the
    /// usual one of the engine.
    pub sql_port: u16,
    pub sql_role: Option<String>,
    pub database: Option<String>,
    pub max_transports: u32,
    pub idle_minutes: u32,
    /// Time zone of the viewer.
    pub tz: chrono_tz::Tz,
}

/// Why no mandate was created.
#[derive(Template)]
#[template(path = "sessions/_db_mandate_error.html")]
pub struct DbMandateErrorTemplate {
    /// One of the constant sentences of the service.
    pub message: &'static str,
    /// Offer the access request, for this protocol (`mysql` or
    /// `postgres`). A constant of the engine, never a request value.
    pub request_protocol: Option<&'static str>,
    pub asset_uuid: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "vbd_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn result() -> DbMandateResultTemplate {
        DbMandateResultTemplate {
            host: "bastion.contoso.com".into(),
            port: 2223,
            username: "vauban",
            secret: SECRET.into(),
            host_key_fingerprint: Some("SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8".into()),
            window_ends_at: DateTime::from_timestamp(1_795_946_701, 0).unwrap(),
            engine_label: "PostgreSQL",
            sql_port: 5432,
            sql_role: Some("app_reader".into()),
            database: Some("appdb".into()),
            max_transports: 4,
            idle_minutes: 30,
            tz: chrono_tz::Europe::Brussels,
        }
    }

    /// Everything a client profile asks for is on the window: nobody
    /// has to ask an operator for a value.
    #[test]
    fn result_shows_both_halves_of_a_client_profile() {
        let html = result().render().unwrap();
        // The tunnel.
        assert!(html.contains("bastion.contoso.com"));
        assert!(html.contains(">2223<"));
        assert!(html.contains(">vauban<"));
        assert!(html.contains("SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8"));
        assert!(html.contains("shown once"));
        // The database, through it.
        assert!(html.contains("PostgreSQL"));
        assert!(html.contains(">127.0.0.1<"));
        assert!(html.contains(">5432<"));
        assert!(html.contains("app_reader"));
        assert!(html.contains("appdb"));
        assert!(html.contains("Leave it empty"));
        assert!(html.contains("Disabled in the client"));
        assert!(html.contains("ssh -N -L 5432:127.0.0.1:5432 -p 2223 vauban@bastion.contoso.com"));
    }

    /// The window, the life of a tunnel and the end of a connection
    /// are three different limits, and each is said.
    #[test]
    fn result_tells_the_three_limits_apart() {
        let html = result().render().unwrap();
        assert!(html.contains("Open the tunnel before"));
        assert!(html.contains("4 tunnels at once"));
        assert!(html.contains("30 minutes without a SQL connection"));
        assert!(html.contains("within the session duration of your access rule"));
        assert!(html.contains("share its SQL role"));
        // What sharing means, said to the user who gets the access.
        assert!(html.contains("see your running statements and stop them"));
        assert!(html.contains("recorded under the name of the user who sent it"));
    }

    #[test]
    fn result_without_a_role_or_a_database_says_so() {
        let mut t = result();
        t.sql_role = None;
        t.database = None;
        t.host_key_fingerprint = None;
        let html = t.render().unwrap();
        assert!(html.contains("Vauban signs in with the role of the asset"));
        assert!(!html.contains(">Database<"));
        assert!(!html.contains("Server key"));
    }

    #[test]
    fn attack_secret_is_not_shown_twice() {
        // The secret is the text of one element. It is in no attribute,
        // no script, no second place: a copy elsewhere would outlive
        // the element the modal empties on close.
        let html = result().render().unwrap();
        assert_eq!(html.matches(SECRET).count(), 1);
        let at = html.find(SECRET).unwrap();
        assert!(
            html[..at].trim_end().ends_with('>'),
            "the secret must be element text, not an attribute value"
        );
        assert!(!html.contains("<script"));
        assert!(html.contains("$refs.secret.textContent"));
        assert!(!html.contains(&format!("writeText('{SECRET}')")));
        // Nor in the command line, which names no password.
        let command = html.split("ssh -N -L").nth(1).unwrap();
        assert!(!command[..200].contains("vbd_"));
    }

    #[test]
    fn attack_role_and_database_with_markup_are_rendered_as_text() {
        let mut t = result();
        t.sql_role = Some("<script>alert(1)</script>".into());
        t.database = Some("\"><img src=x onerror=alert(1)>".into());
        let html = t.render().unwrap();
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(!html.contains("<img src=x"));
    }

    #[test]
    fn refusal_offers_a_request_only_for_a_named_engine() {
        let plain = DbMandateErrorTemplate {
            message: "No access rule grants you SQL access to this asset.",
            request_protocol: None,
            asset_uuid: "0b0b0b0b-0000-4000-8000-000000000001".into(),
        }
        .render()
        .unwrap();
        assert!(plain.contains("No access rule grants you SQL access"));
        assert!(!plain.contains("Request SQL access"));

        let with_request = DbMandateErrorTemplate {
            message: "SQL access to this asset requires an approval. Submit a request first.",
            request_protocol: Some("postgres"),
            asset_uuid: "0b0b0b0b-0000-4000-8000-000000000001".into(),
        }
        .render()
        .unwrap();
        assert!(with_request.contains("Request SQL access"));
        assert!(
            with_request.contains(r#"data-request-uuid="0b0b0b0b-0000-4000-8000-000000000001""#)
        );
        assert!(with_request.contains(r#"data-protocol="postgres""#));
    }
}
