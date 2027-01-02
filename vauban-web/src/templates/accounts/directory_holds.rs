//! VAUBAN Web - What administrators took from directory users.

use askama::Template;

use crate::templates::base::{FlashMessage, UserContext, VaubanConfig};

/// One account, or one group of one account, the directory does not give.
#[derive(Debug, Clone)]
pub struct HeldRow {
    /// Where "Allow again" posts.
    pub action: String,
    pub name: String,
    /// The group, or the other name the account logged in with.
    pub detail: Option<String>,
    pub held_by: String,
    pub held_at: String,
}

#[derive(Template)]
#[template(path = "accounts/directory_holds.html")]
pub struct DirectoryHoldsTemplate {
    pub title: String,
    pub user: Option<UserContext>,
    pub vauban: VaubanConfig,
    pub messages: Vec<FlashMessage>,
    pub language_code: String,
    pub sidebar_content:
        Option<crate::templates::partials::sidebar_content::SidebarContentTemplate>,
    pub header_user: Option<UserContext>,
    pub accounts: Vec<HeldRow>,
    pub groups: Vec<HeldRow>,
    pub can_allow_accounts: bool,
    pub can_allow_groups: bool,
}
