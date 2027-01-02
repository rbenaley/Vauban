/// VAUBAN Web - The page of a refusal.
use askama::Template;

use crate::templates::base::VaubanConfig;

#[derive(Template)]
#[template(path = "error_page.html")]
pub struct ErrorPage {
    pub title: &'static str,
    pub status: u16,
    pub sentence: String,
    pub vauban: VaubanConfig,
}

impl ErrorPage {
    #[must_use]
    pub fn new(title: &'static str, status: u16, sentence: String) -> Self {
        Self {
            title,
            status,
            sentence,
            vauban: VaubanConfig::default(),
        }
    }
}
