//! TRUSTED R1 — contestation detail template.

use askama::Template;

use crate::templates::base::{FlashMessage, UserContext, VaubanConfig};

#[derive(Debug, Clone)]
pub struct ContestationView {
    pub uuid: String,
    pub decision_id: String,
    pub session_uuid: String,
    pub status: String,
    pub status_label: String,
    pub subject_username: String,
    pub opened_by_username: String,
    pub opened_at: String,
    pub open_reason: String,
    pub claimed_by_username: Option<String>,
    pub claimed_at: Option<String>,
    pub resolved_by_username: Option<String>,
    pub resolved_at: Option<String>,
    pub resolution_note: Option<String>,
    /// The groups an overturn gave back, by name; a sentence when the group
    /// no longer exists.
    pub restored_group: Option<String>,
    /// Those it did not, while the subject is still not in them.
    pub not_restored: Option<String>,
    pub restore_applied_at: Option<String>,
    pub can_claim: bool,
    pub can_resolve: bool,
    /// An administrator may take over another reviewer's claim.
    pub can_take_over: bool,
    pub is_opener: bool,
    /// IAM suspension 1:1 — group that will be restored on overturn.
    pub can_overturn: bool,
    pub restore_group_name: Option<String>,
    /// Groups the cut took away that were deleted since.
    pub restore_groups_gone: usize,
    /// The groups of the cut could not be read: the page says so instead of
    /// saying there is none.
    pub restore_groups_unread: bool,
}

#[derive(Template)]
#[template(path = "sessions/contestation_detail.html")]
pub struct ContestationDetailTemplate {
    pub title: String,
    pub user: Option<UserContext>,
    pub vauban: VaubanConfig,
    pub messages: Vec<FlashMessage>,
    pub language_code: String,
    pub sidebar_content:
        Option<crate::templates::partials::sidebar_content::SidebarContentTemplate>,
    pub header_user: Option<UserContext>,
    pub c: ContestationView,
    pub mcp_nav: String,
    pub mcp_can_supervise: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(can_take_over: bool) -> String {
        ContestationDetailTemplate {
            title: "Contestation".into(),
            user: None,
            vauban: VaubanConfig::default(),
            messages: Vec::new(),
            language_code: "en".into(),
            sidebar_content: None,
            header_user: None,
            c: ContestationView {
                uuid: "00000000-0000-0000-0000-0000000000c5".into(),
                decision_id: "D-1234".into(),
                session_uuid: "00000000-0000-0000-0000-000000000005".into(),
                status: "under_review".into(),
                status_label: "Under review".into(),
                subject_username: "alice".into(),
                opened_by_username: "alice".into(),
                opened_at: "now".into(),
                open_reason: "needed".into(),
                claimed_by_username: Some("bob".into()),
                claimed_at: Some("now".into()),
                resolved_by_username: None,
                resolved_at: None,
                resolution_note: None,
                restored_group: None,
                not_restored: None,
                restore_applied_at: None,
                can_claim: false,
                can_resolve: false,
                can_take_over,
                is_opener: false,
                can_overturn: false,
                restore_group_name: None,
                restore_groups_gone: 0,
                restore_groups_unread: false,
            },
            mcp_nav: "contestations".into(),
            mcp_can_supervise: true,
        }
        .render()
        .unwrap()
    }

    /// The take-over form shows only when the viewer may take over.
    #[test]
    fn the_take_over_form_shows_only_for_an_administrator() {
        let shown = page(true);
        assert!(shown.contains(
            "action=\"/sessions/mcp/contestations/00000000-0000-0000-0000-0000000000c5/take-over\""
        ));
        assert!(shown.contains("this is audited"));
        assert!(!page(false).contains("take-over"));
    }
}
