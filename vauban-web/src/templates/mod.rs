pub mod accounts;
pub mod assets;
pub mod audit;
/// VAUBAN Web - Askama templates module.
///
/// This module contains all template structs and shared types for Askama templates.
pub mod base;
pub mod dashboard;
pub mod error_page;
pub mod iacs;
pub mod mcp;
pub mod partials;
pub mod secrets;
pub mod sessions;

// Re-export commonly used templates
pub use base::BaseTemplate;

/// The colours of the badge that shows what a rule does now.
#[must_use]
pub fn rule_state_class(state: &shared::rule_validity::RuleState) -> &'static str {
    use shared::rule_validity::RuleState::{Active, Expired, Inactive, Scheduled};
    match state {
        Active => "bg-green-100 text-green-800 dark:bg-green-900/50 dark:text-green-300",
        Scheduled => "bg-blue-100 text-blue-800 dark:bg-blue-900/50 dark:text-blue-300",
        Expired => "bg-amber-100 text-amber-800 dark:bg-amber-900/50 dark:text-amber-300",
        Inactive => "bg-gray-100 text-gray-800 dark:bg-gray-700 dark:text-gray-300",
    }
}
