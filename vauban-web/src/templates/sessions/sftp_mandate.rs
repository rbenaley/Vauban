//! Fragments of the SFTP access modal.
use askama::Template;
use chrono::{DateTime, Utc};

use crate::utils::filters;

/// The result of an issuance: where to connect, and the secret, once.
#[derive(Template)]
#[template(path = "sessions/_sftp_mandate_result.html")]
pub struct SftpMandateResultTemplate {
    pub host: String,
    pub port: u16,
    pub username: &'static str,
    /// The secret, shown once. Text content of one element only.
    pub secret: String,
    pub host_key_fingerprint: Option<String>,
    /// End of the opening window.
    pub window_ends_at: DateTime<Utc>,
    pub max_connections: u32,
    /// Time zone of the viewer.
    pub tz: chrono_tz::Tz,
}

/// Why no mandate was created.
#[derive(Template)]
#[template(path = "sessions/_sftp_mandate_error.html")]
pub struct SftpMandateErrorTemplate {
    /// One of the constant sentences of the handler.
    pub message: &'static str,
    /// Offer the access request, for the protocol `sftp`.
    pub request_access: bool,
    pub asset_uuid: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "vbs_00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn result() -> SftpMandateResultTemplate {
        SftpMandateResultTemplate {
            host: "bastion.contoso.com".into(),
            port: 2222,
            username: "vauban",
            secret: SECRET.into(),
            host_key_fingerprint: Some("SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8".into()),
            window_ends_at: DateTime::from_timestamp(1_795_946_701, 0).unwrap(),
            max_connections: 2,
            tz: chrono_tz::Europe::Brussels,
        }
    }

    #[test]
    fn result_shows_where_to_connect() {
        let html = result().render().unwrap();
        assert!(html.contains("bastion.contoso.com"));
        assert!(html.contains("2222"));
        assert!(html.contains("sftp -P 2222 vauban@bastion.contoso.com"));
        assert!(html.contains("SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8"));
        assert!(html.contains("shown once"));
        assert!(html.contains("2 connections"));
    }

    #[test]
    fn attack_secret_is_not_shown_twice() {
        // The secret is the text of one element. It is in no attribute,
        // no script, no second place: a copy elsewhere would outlive
        // the element the modal empties on close.
        let html = result().render().unwrap();
        assert_eq!(html.matches(SECRET).count(), 1);
        let at = html.find(SECRET).unwrap();
        let before = &html[..at];
        assert!(
            before.trim_end().ends_with('>'),
            "the secret must be element text, not an attribute value"
        );
        assert!(!html.contains("<script"));
        assert!(html.contains("$refs.secret.textContent"));
        assert!(!html.contains(&format!("writeText('{SECRET}')")));
    }

    #[test]
    fn window_end_is_shown_in_the_viewer_time_zone() {
        let html = result().render().unwrap();
        // 2026-11-29 10:05:01 UTC is 11:05:01 in Brussels.
        assert!(html.contains("11:05:01"), "{html}");
        assert!(!html.contains("10:05:01"));
    }

    #[test]
    fn result_without_fingerprint_omits_the_key_lines() {
        let mut t = result();
        t.host_key_fingerprint = None;
        let html = t.render().unwrap();
        assert!(!html.contains("Server key"));
        assert!(!html.contains("must match"));
    }

    #[test]
    fn one_connection_is_singular() {
        let mut t = result();
        t.max_connections = 1;
        let html = t.render().unwrap();
        assert!(html.contains("1 connection at once"));
    }

    #[test]
    fn error_offers_the_request_only_when_an_approval_is_missing() {
        let asset = "11111111-1111-4111-8111-111111111111";
        let with = SftpMandateErrorTemplate {
            message: "SFTP access to this asset requires an approval. Submit a request first.",
            request_access: true,
            asset_uuid: asset.into(),
        }
        .render()
        .unwrap();
        assert!(with.contains("Request SFTP access"));
        assert!(with.contains(asset));
        assert!(with.contains("'sftp'"), "the request names its protocol");

        let without = SftpMandateErrorTemplate {
            message: "No access rule grants you SFTP access to this asset.",
            request_access: false,
            asset_uuid: asset.into(),
        }
        .render()
        .unwrap();
        assert!(!without.contains("Request SFTP access"));
        assert!(!without.contains(asset));
    }
}
