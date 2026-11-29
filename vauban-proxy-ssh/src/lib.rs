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

//! Library facade for `vauban-proxy-ssh`.
//!
//! The crate ships as the `vauban-proxy-ssh` binary (`src/main.rs`),
//! which owns the sandbox setup, the descriptor plumbing and the
//! supervisor/web IPC loop. Those pieces cannot run outside the
//! supervisor handshake, so they stay in the binary.
//!
//! This `lib.rs` re-exposes the sandbox-independent building blocks so
//! that integration tests can drive the production code (a real SSH
//! handshake, the recording writer) instead of a mirror of it. It is
//! the same arrangement as `vauban-proxy-iacs/src/lib.rs`.
//!
//! `main.rs` keeps its own `mod` declarations and is compiled
//! independently of this library; the two share the same source files
//! but are distinct crates. Keeping `main.rs` as it is preserves every
//! `src/main.rs` source-grep invariant asserted by the `tests/` suite.
//!
//! Nothing here is a stable API: the modules are public for the tests
//! of this crate only.

pub mod error;
pub mod input_redactor;
pub mod ipc;
pub mod session;
pub mod session_manager;
pub mod sftp;
pub mod ssh_cast_writer;
pub mod vault;
