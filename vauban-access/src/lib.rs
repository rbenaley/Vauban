// Relax strict clippy lints in test code where unwrap/expect/panic are idiomatic
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::print_stdout,
        clippy::print_stderr
    )
)]

//! Vauban Access Control Service - Library crate
//!
//! Exposes access control logic for in-process use by integration tests.
//! The binary crate (`main.rs`) is the production entry point.

pub mod admin_count;
pub mod db;
pub mod db_mandate;
pub mod handlers;
pub mod iacs;
pub mod mandate;
mod mandate_grant;
pub mod mcp_pdp;
pub mod mcp_rule_tools;
pub mod peer_authz;
pub mod secrets;
pub mod sftp_mandate;
pub mod virtual_group;
pub mod virtual_secret_group;
pub use vauban_db::schema;

#[cfg(test)]
mod approval_audit_tests;
#[cfg(test)]
mod iacs_audit_tests;
