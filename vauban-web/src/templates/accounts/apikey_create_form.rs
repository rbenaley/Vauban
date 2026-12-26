/// VAUBAN Web - API key creation form template.
use askama::Template;

#[derive(Template)]
#[template(path = "accounts/apikey_create_form.html")]
pub struct ApikeyCreateFormTemplate {
    /// Offer the `admin` scope (`api_keys:issue_admin`).
    pub can_issue_admin: bool,
    /// Offer the `provision` scope (`api_keys:issue_provision`).
    pub can_issue_provision: bool,
    /// Why the last submission was not accepted.
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(can_issue_admin: bool, can_issue_provision: bool, error: Option<&str>) -> String {
        let template = ApikeyCreateFormTemplate {
            can_issue_admin,
            can_issue_provision,
            error: error.map(str::to_string),
        };
        unwrap_ok!(template.render())
    }

    #[test]
    fn restricted_scopes_are_offered_to_those_who_may_issue_them() {
        for (admin, provision) in [(false, false), (true, false), (false, true), (true, true)] {
            let html = form(admin, provision, None);
            assert_eq!(html.contains(r#"value="admin""#), admin);
            assert_eq!(html.contains(r#"value="provision""#), provision);
            // Only `read` is ticked for the user.
            assert_eq!(html.matches(" checked").count(), 1);
        }
    }

    #[test]
    fn the_provision_scope_comes_with_its_two_warnings() {
        let html = form(false, true, None);
        assert!(html.contains("All assets"));
        assert!(html.contains("joins a group"));
        assert!(!form(false, false, None).contains("joins a group"));
    }

    #[test]
    fn attack_the_error_is_shown_as_text() {
        let html = form(false, false, Some("<b>no</b>"));
        assert!(!html.contains("<b>no</b>"));
        assert!(html.contains("role=\"alert\""));
        assert!(!form(false, false, None).contains("role=\"alert\""));
    }
}
