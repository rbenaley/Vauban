//! IACS sshd Ed25519 host key persistence.
//!
//! The implementation lives in [`crate::sshd_host_key`], shared with the
//! SFTP sshd of `vauban-proxy-ssh`. This module keeps the historical
//! path: `shared::iacs_host_key::{load_or_generate_host_key,
//! prepare_host_key_fd, rewind_host_key_fd, read_host_key_from_fd}`.
//!
//! See `docs/technical/Vauban_IACS_Proxy_Architecture_EN(1.1).md` for
//! the FD passing scheme.

pub use crate::sshd_host_key::{
    host_key_fingerprint, load_or_generate_host_key, prepare_host_key_fd, read_host_key_from_fd,
    rewind_host_key_fd,
};
