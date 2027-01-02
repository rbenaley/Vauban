//! Shared library for Vauban privilege-separated architecture.
//!
//! This crate provides:
//! - IPC message types for inter-process communication
//! - Unix pipe utilities with SCM_RIGHTS support
//! - Multi-OS process sandbox abstraction (Capsicum / Landlock+seccomp / pledge)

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

pub mod config_dir;
pub mod ip_bucket;
pub mod ipc;
/// Recursive JSON redaction for MCP audit / session recordings.
#[cfg(feature = "json-redact")]
pub mod json_redact;
#[cfg(feature = "json-schema")]
pub mod json_schema;
pub mod kerberos;
pub mod ldap_dn;
pub mod ldap_filter;
pub mod ldap_mapping;
pub mod log_line;
#[cfg(feature = "json-redact")]
pub mod mcp_args_view;
pub mod messages;
#[cfg(feature = "opening-notes")]
pub mod opening_notes;
pub mod pipe_store;
pub mod pipe_writer;
pub mod privdrop;
pub mod recording_fd;
pub mod recording_open;
pub mod recording_paths;
#[cfg(feature = "json-redact")]
mod redact_pairs;
pub mod rule_validity;
pub mod sandbox;
pub mod smtp;
pub mod totp;
pub mod username;
pub mod validation;
/// Vault ciphertext envelope shape detection (parse-only, no crypto).
/// Shared by web / supervisor / vault so the `v{N}:…` predicate cannot drift.
pub mod vault_envelope;

// Defense-in-depth RBAC re-check helper. Pulled in by every protocol
// proxy (vauban-proxy-ssh, vauban-proxy-rdp, ...) that opens upstream
// sessions on behalf of a user. Behind a feature flag because it brings
// in a tokio dependency that vault/audit/auth must not pay for.
#[cfg(feature = "correlated-ipc")]
pub mod correlated_ipc;

/// Byte-bounded queue of the two ends of an MCP tunnel.
#[cfg(feature = "correlated-ipc")]
pub mod byte_queue;

#[cfg(feature = "access-guard")]
pub mod access_guard;

#[cfg(feature = "mcp-mandate")]
pub mod mcp_constraint_parts;
pub mod mcp_hitl_outcome;
#[cfg(feature = "mcp-mandate")]
pub mod mcp_mandate;
#[cfg(feature = "mcp-mandate")]
pub mod mcp_tool_fingerprint;

/// SPKI SHA-256 pin. The certificate under verification is not the trust anchor.
#[cfg(feature = "tls-pin")]
pub mod tls_pin;

/// MCP access-rule callable set (mint + web preview — one copy).
pub mod mcp_policy;

/// Whose secret a credential of an asset is, and what it is for.
pub mod asset_secret;
/// The label an MCP secret carries inside its ciphertext: web writes it,
/// proxy-mcp checks it, the supervisor migration adds it to old rows.
pub mod mcp_secret;
/// Names and digests of the files of a recording.
pub mod recording_seal;

/// Mission Seal first-drift IAM knob (`access_rules.mcp_drift_iam`).
pub mod mcp_drift_iam;

/// Sentence shown when an MCP visit is revoked because its access rule changed.
pub mod access_rule_revoke;

// Composite signature ML-DSA-65 + Ed25519 of RFC 10073, for what
// software outside the bastion verifies (the identity an MCP asset
// forwards). vauban-web draws the pair, vauban-proxy-mcp signs.
#[cfg(feature = "composite-sig")]
pub mod composite_sig;

// Hybrid signature (Ed25519 + ML-DSA-65) with domain separation and
// fixed-length encodings. Pulled in by `session-token`.
#[cfg(feature = "hybrid-sig")]
pub mod hybrid_sig;

// Signed session token (hybrid signature binding every session-open
// to a fresh access decision). Pulled in by vauban-access (signs),
// vauban-supervisor and the protocol proxies (verify). vauban-web
// uses the parameter types only: it receives no key and carries the
// token as opaque bytes.
#[cfg(feature = "session-token")]
pub mod session_token;

// Tiny periodic-task helper (Handle-based, runtime-context-free).
// Used by every crate that needs `tokio::time::interval`-driven
// background work without re-implementing the spawn/log/skip-first
// boilerplate. Behind a feature so tokio-free consumers (vault,
// audit, auth) keep their dep tree minimal.
#[cfg(feature = "tasks")]
pub mod tasks;

// IACS sshd Ed25519 host key persistence (load_or_generate_host_key,
// prepare_host_key_fd, read_host_key_from_fd). Pulled in by vauban-
// supervisor (pre-loads the key BEFORE fork and hands the FD to the
// proxy) and by vauban-proxy-iacs (drains the FD BEFORE Capsicum so
// the proxy never opens a path post-`cap_enter`).
#[cfg(feature = "iacs-host-key")]
pub mod iacs_host_key;

// Ed25519 host key persistence shared by the sshd listeners (IACS
// tunnel, SFTP). `iacs_host_key` re-exports it under its historical
// path. Same feature: the supervisor and both proxies need russh for it.
#[cfg(feature = "iacs-host-key")]
pub mod sshd_host_key;

// Mandate primitives common to the mandate families: secret shape
// behind a prefix, hash, canonical address, end reasons, listener
// checks. Pure functions, no I/O.
#[cfg(feature = "mandate")]
pub mod mandate;

// What a mandate listener holds before the SSH handshake starts: the
// addresses it answers to and its connection counters. One
// implementation for the SFTP and the SQL listeners.
#[cfg(feature = "mandate")]
pub mod mandate_listener;

// SFTP mandate: its prefix, its bounds, its configuration section.
// Pulled in by vauban-web (issues), vauban-access (stores and
// resolves) and vauban-proxy-ssh (hashes what a client presents).
#[cfg(feature = "sftp-mandate")]
pub mod sftp_mandate;

// SQL mandate (`vbd_` secret, bounds and validation of
// `[ssh.database]`). Pulled in by the services of the SQL listener.
#[cfg(feature = "db-mandate")]
pub mod db_mandate;

// Ed25519 SSH key-pair generation for the asset key-based auth flow
// (generate_ed25519_keypair). Pulled in by vauban-web only (the sole
// generator of asset key-pairs). Behind the `ssh-keygen` feature so
// tokio-free crates that never generate keys keep their dep tree minimal.
#[cfg(feature = "ssh-keygen")]
pub mod ssh_keygen;

// Algorithms, identification and host-key decision common to every SSH
// client of the bastion (terminal, file transfer, SQL gateway hop).
#[cfg(feature = "ssh-client")]
pub mod ssh_client;

// Peek-based industrial wire protocol family classification for the
// IACS tunnel gate. Pulled in by vauban-proxy-iacs only.
#[cfg(feature = "iacs-protocol")]
pub mod iacs_protocol;

// Global client IP allowlist (CIDR ACL). One matcher shared by every
// client-facing entry point so the decision can never drift between
// vauban-web (HTTP/WS middleware) and vauban-proxy-iacs (sshd accept
// loop); vauban-supervisor validates and transports the ranges.
#[cfg(feature = "client-acl")]
pub mod client_acl;

pub use messages::{ControlMessage, Message, ServiceStats};
