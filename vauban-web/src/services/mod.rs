//! VAUBAN Web - Services module.
//!
//! SECURITY: a `vault` submodule used to live here exposing a `VaultService`
//! whose `list_credentials` silently returned an empty `Vec`. It was dead
//! code (no caller ever instantiated `VaultService`), and the underlying
//! `ipc::clients::VaultClient` it wrapped has also been removed. Any future
//! credential-listing logic must go through encrypted-transit verbs in
//! [`crate::ipc::vault::VaultCryptoClient`].
pub mod access;
pub mod access_contestation;
pub mod access_decision;
pub mod access_request;
pub mod accounts;
pub mod announced;
pub mod anomalies;
pub mod api_key_lifecycle;
pub mod api_response_invariants;
pub mod asset_credentials;
pub mod asset_list_identity;
pub mod asset_membership;
pub mod audit;
pub mod audit_authors;
pub mod auth;
pub mod broadcast;
pub mod broker_latency;
pub mod connect_mfa;
pub mod connection_test;
pub mod connections;
pub mod dashboard;
pub mod db_mandate;
pub mod db_route;
pub mod directory_holds;
pub mod iacs;
pub use vauban_web_evidence::analyzer as iacs_packet_analyzer;
/// Reading the journal of a SQL connection.
pub mod db_journal;
pub mod iacs_tunnel;
pub mod ldap_aggregation;
pub mod list_filters;
pub mod live_observation;
pub mod login_sessions;
pub mod mail_templates;
pub mod mailer;
pub mod mcp_attribute_diff;
pub mod mcp_change;
pub mod mcp_control;
pub mod mcp_discover;
pub mod mcp_drift;
pub mod mcp_drift_hold;
pub mod mcp_drift_mail;
pub mod mcp_evidence;
pub mod mcp_hitl_outcome;
pub mod mcp_identity_key;
pub mod mcp_lost_answer;
pub mod mcp_mail;
pub mod mcp_notice_order;
pub mod mcp_persist;
pub mod mcp_recheck;
pub mod mcp_rule_audit;
pub mod mcp_rule_prune;
pub mod mcp_session;
pub mod mcp_storable;
pub mod mcp_tool_drift;
pub mod pending_mfa;
pub mod pin_shape;
pub mod policy_recheck;
pub mod provision_scope;
pub mod rate_limit;
pub mod rbac;
pub mod rdp_auth_failure;
pub mod rdp_auth_mode;
pub mod rdp_open_failure;
pub mod recording_evidence;
pub mod recording_hydrator;
pub mod recording_loss;
pub mod recording_reaper;
pub mod role_invariants;
pub mod rule_revoke;
pub mod secret_access;
pub mod session_access;
pub mod session_activity;
pub mod session_end;
pub mod session_history;
pub mod session_lifecycle;
pub mod session_limits;
pub mod session_revocation;
pub mod session_termination;
pub mod sftp_journal;
pub mod sftp_mandate;
pub mod ssh_open_failure;
pub mod status_vocab;
pub mod system_health;
pub mod target_identity;
pub mod text_limits;
pub mod user_status;
pub mod vault_provenance;
pub mod virtual_group;

pub use access::*;
pub use asset_membership::*;
pub use audit::{emit_audit, emit_audit_critical};
pub use auth::*;
pub use broadcast::*;
pub use connections::*;
pub use rate_limit::*;
pub use rbac::*;
