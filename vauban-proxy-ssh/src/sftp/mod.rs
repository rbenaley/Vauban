//! SFTP listener for native clients.
//!
//! An SFTP client connects to the sshd served here with the user name
//! `vauban` and a one-time secret, the mandate. The mandate names the
//! user and the asset; the client chooses neither. The connection is
//! relayed to the `sftp` subsystem of the asset and every request is
//! written to the session journal.
//!
//! Modules:
//!
//! - [`wire`]: cuts the stream into packets and parses them (the only
//!   file that names the `russh-sftp` crate);
//! - [`content_hash`]: BLAKE3 of a file as it goes by, or nothing;
//! - [`tracker`]: from packets to journal lines;
//! - [`journal`]: the journal file and the recorder the relay calls.

pub mod address_book;
pub mod broker;
pub mod content_hash;
pub mod gate;
pub mod journal;
pub mod registry;
pub mod server;
pub mod tracker;
pub mod wire;

#[cfg(test)]
pub mod testkit;
