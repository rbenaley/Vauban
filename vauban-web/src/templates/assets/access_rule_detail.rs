/// VAUBAN Web - Access rule detail template.
use askama::Template;

use crate::models::AssetType;
use crate::services::audit_authors::AuthorRef;
use crate::templates::base::{FlashMessage, UserContext, VaubanConfig};

/// Access rule detail data for display.
///
/// `created_by` / `updated_by` were added by issue #22 to surface
/// the audit pair on the Metadata section. They are
/// `Option<AuthorRef>`; `None` means a NULL FK on the row or a
/// hard-deleted user, both rendered as a muted em-dash. The
/// `(inactive)` suffix kicks in when the user row is still there
/// but `is_active = false`.
#[derive(Debug, Clone)]
pub struct AccessRuleDetailData {
    pub uuid: String,
    pub name: String,
    pub description: Option<String>,
    pub user_group_name: String,
    pub asset_group_name: String,
    pub allowed_protocols: Vec<String>,
    pub valid_from: Option<String>,
    pub valid_until: Option<String>,
    pub require_mfa: bool,
    pub require_approval: bool,
    pub max_session_duration: Option<i32>,
    pub is_active: bool,
    pub priority: i32,
    pub created_at: String,
    pub updated_at: String,
    pub created_by: Option<AuthorRef>,
    pub updated_by: Option<AuthorRef>,
}

impl AccessRuleDetailData {
    pub fn status_class(&self) -> &str {
        if self.is_active {
            "bg-green-100 text-green-800 dark:bg-green-900/50 dark:text-green-300"
        } else {
            "bg-red-100 text-red-800 dark:bg-red-900/50 dark:text-red-300"
        }
    }

    pub fn protocols_display(&self) -> String {
        self.allowed_protocols
            .iter()
            .map(|p| AssetType::format_access_rule_protocol(p))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// True when the rule grants a SQL protocol: its users then share
    /// the SQL role of each asset it covers.
    pub fn grants_sql(&self) -> bool {
        self.allowed_protocols
            .iter()
            .any(|p| shared::db_mandate::Engine::from_protocol(p).is_some())
    }

    /// Human-readable duration (e.g. "2h", "30min", "Unlimited").
    pub fn duration_display(&self) -> String {
        crate::utils::duration_display(self.max_session_duration)
    }
}

#[derive(Template)]
#[template(path = "assets/access_rule_detail.html")]
pub struct AccessRuleDetailTemplate {
    pub title: String,
    pub user: Option<UserContext>,
    pub vauban: VaubanConfig,
    pub messages: Vec<FlashMessage>,
    pub language_code: String,
    pub sidebar_content:
        Option<crate::templates::partials::sidebar_content::SidebarContentTemplate>,
    pub header_user: Option<crate::templates::base::UserContext>,
    pub rule: AccessRuleDetailData,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_rule() -> AccessRuleDetailData {
        AccessRuleDetailData {
            uuid: "test-uuid".to_string(),
            name: "Test Rule".to_string(),
            description: Some("A description".to_string()),
            user_group_name: "Dev Team".to_string(),
            asset_group_name: "Production".to_string(),
            allowed_protocols: vec!["ssh".to_string(), "rdp".to_string()],
            valid_from: None,
            valid_until: None,
            require_mfa: false,
            require_approval: false,
            max_session_duration: None,
            is_active: true,
            priority: 0,
            created_at: "2026-01-01 00:00:00".to_string(),
            updated_at: "2026-01-02 00:00:00".to_string(),
            created_by: None,
            updated_by: None,
        }
    }

    /// A rule that grants a SQL protocol says, on its page, that its
    /// users share the SQL role; a rule that grants none says nothing.
    #[test]
    fn a_rule_that_grants_sql_says_its_users_share_the_role() {
        let render = |protocols: &[&str]| {
            let mut rule = create_test_rule();
            rule.allowed_protocols = protocols.iter().map(|p| p.to_string()).collect();
            let (title, user, vauban, messages, language_code, sidebar_content, header_user) =
                crate::templates::base::BaseTemplate::new(
                    "Rule".to_string(),
                    None,
                    chrono_tz::Tz::UTC,
                )
                .into_fields();
            let grants = rule.grants_sql();
            let html = AccessRuleDetailTemplate {
                title,
                user,
                vauban,
                messages,
                language_code,
                sidebar_content,
                header_user,
                rule,
            }
            .render()
            .unwrap();
            (grants, html)
        };
        for sql in [&["postgres"][..], &["ssh", "mysql"][..]] {
            let (grants, html) = render(sql);
            assert!(grants);
            assert!(html.contains("data-testid=\"sql-shared-role-notice\""));
            assert!(html.contains("The members of Dev Team share the SQL role"));
        }
        for other in [
            &["ssh", "rdp"][..],
            &["sftp"][..],
            &[][..],
            &["postgresql"][..],
        ] {
            let (grants, html) = render(other);
            assert!(!grants, "{other:?}");
            assert!(!html.contains("sql-shared-role-notice"), "{other:?}");
        }
    }

    #[test]
    fn test_status_class_active() {
        let rule = create_test_rule();
        assert!(rule.status_class().contains("green"));
    }

    #[test]
    fn test_status_class_inactive() {
        let mut rule = create_test_rule();
        rule.is_active = false;
        assert!(rule.status_class().contains("red"));
    }

    #[test]
    fn test_protocols_display() {
        let rule = create_test_rule();
        assert_eq!(rule.protocols_display(), "SSH, RDP");
    }

    #[test]
    fn test_protocols_display_iacs_family() {
        let rule = AccessRuleDetailData {
            allowed_protocols: vec![
                "ssh".to_string(),
                "rdp".to_string(),
                "iacs_modbus".to_string(),
                "iacs_opcua".to_string(),
                "iacs_profinet".to_string(),
                "iacs_iec104".to_string(),
                "iacs_enip".to_string(),
                "iacs_bacnet_sc".to_string(),
                "iacs_dnp3".to_string(),
                "iacs_iec61850".to_string(),
                "iacs_tcp".to_string(),
            ],
            ..create_test_rule()
        };
        assert_eq!(
            rule.protocols_display(),
            "SSH, RDP, Modbus, OPC UA, PROFINET, IEC-104, EtherNet/IP, BACnet/SC, DNP3, IEC 61850, IACS (TCP)"
        );
    }

    #[test]
    fn test_duration_display_unlimited() {
        let rule = create_test_rule();
        assert_eq!(rule.duration_display(), "Unlimited");
    }

    #[test]
    fn test_duration_display_hours() {
        let mut rule = create_test_rule();
        rule.max_session_duration = Some(7200);
        assert_eq!(rule.duration_display(), "2h");
    }

    #[test]
    fn test_duration_display_minutes() {
        let mut rule = create_test_rule();
        rule.max_session_duration = Some(1800);
        assert_eq!(rule.duration_display(), "30min");
    }

    #[test]
    fn test_access_rule_detail_template_renders() {
        let template = AccessRuleDetailTemplate {
            title: "Rule Detail".to_string(),
            user: Some(UserContext {
                uuid: "test".to_string(),
                username: "admin".to_string(),
                display_name: "Admin".to_string(),
                is_superuser: true,
                is_staff: true,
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
            rule: create_test_rule(),
        };
        let result = template.render();
        assert!(result.is_ok(), "AccessRuleDetailTemplate should render");
    }
}
