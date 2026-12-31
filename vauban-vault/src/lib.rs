//! Vauban Vault Library
//!
//! Exposes the cryptographic primitives and keyring management used by the
//! vauban-vault service. This library is also consumed by `vauban-migrate`
//! for batch secret migration.
//!
//! Re-exported modules:
//! - `crypto`: AES-256-GCM encrypt/decrypt primitives
//! - `keyring`: HKDF-SHA3-256 key derivation and versioned keyring
//! - `legacy_mcp_seal`: reads the former format of MCP secrets, for the
//!   offline migration only; the service never uses it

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

pub mod crypto;
pub mod keyring;
pub mod legacy_mcp_seal;
