//! The SQL proxy.
//!
//! A developer keeps the SQL client they already use. That client
//! opens an SSH tunnel to the listener served here, with the user name
//! `vauban` and a one-time secret, the mandate. The mandate names the
//! user and the SQL asset; the client chooses neither.
//!
//! Four things exist, one inside the other, and each is decided on
//! its own:
//!
//! - a **mandate**, issued by vauban-web after a TOTP code and held by
//!   vauban-access: it opens transports during its opening window;
//! - a **transport**: one SSH connection of the client, authenticated
//!   with the secret of a mandate. It carries no SQL by itself;
//! - a **channel** on a transport, asked for by the client for each
//!   SQL connection it wants;
//! - the **SQL connection** behind an authorized channel.
//!
//! This crate serves the first two today: it admits a connection only
//! from an address a live mandate was issued to, authenticates it with
//! the secret, holds the transport within its quota, its deadline and
//! its idle time, and reports its end. A channel is refused: what
//! serves it (the routes to the database and the engines) is not
//! written yet.
//!
//! Modules:
//!
//! - [`registry`]: the live transports, by identifier and by mandate;
//! - [`listener`]: the sshd;
//! - [`access`]: the requests to vauban-access;
//! - [`ipc`]: the pipes read without a request to match;
//! - [`boot`]: what the process reads from its environment before it
//!   confines itself;
//! - [`tls`]: who a SQL engine must prove to be before it is sent
//!   anything;
//! - [`vault`]: the clear value of a credential, for the connection
//!   that needs it;
//! - [`broker`]: the sockets this process cannot open, asked of the
//!   supervisor;
//! - [`gateway`]: the SSH hop of a routed connection;
//! - [`route`]: the three routes to an engine, as one stream.

pub mod access;
pub mod boot;
pub mod broker;
pub mod gateway;
pub mod ipc;
pub mod listener;
pub mod registry;
pub mod route;
pub mod tls;
pub mod vault;
