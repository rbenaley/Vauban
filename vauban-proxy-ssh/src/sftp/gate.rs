//! Connection counters of the SFTP listener.
//!
//! The counters themselves are shared with the SQL listener
//! ([`shared::mandate_listener::Gate`]). This module builds them with
//! the two bounds of SFTP, both checked before the SSH handshake
//! starts:
//!
//! - connections for the process ([`limits::MAX_CONNECTIONS`]);
//! - connections of one address that have not authenticated yet
//!   ([`limits::MAX_UNAUTHENTICATED_PER_ADDRESS`]).

use std::sync::Arc;

use shared::sftp_mandate::limits;

pub use shared::mandate_listener::{Admission, Gate};

/// The gate of the SFTP listener.
pub fn new() -> Arc<Gate> {
    Gate::new(
        limits::MAX_CONNECTIONS,
        limits::MAX_UNAUTHENTICATED_PER_ADDRESS,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn bounds_are_the_shared_constants() {
        assert_eq!(limits::MAX_CONNECTIONS, 256);
        assert_eq!(limits::MAX_UNAUTHENTICATED_PER_ADDRESS, 4);
    }

    /// The gate of SFTP is built with the SFTP bounds: the fifth
    /// unauthenticated connection of an address is refused.
    #[test]
    fn the_sftp_gate_applies_the_sftp_bounds() {
        let gate = new();
        let addr = IpAddr::from([192, 0, 2, 10]);
        let held: Vec<Admission> = (0..limits::MAX_UNAUTHENTICATED_PER_ADDRESS)
            .map(|_| gate.admit(addr).expect("under the bound"))
            .collect();
        assert!(gate.admit(addr).is_none());
        assert_eq!(
            gate.unauthenticated(addr),
            limits::MAX_UNAUTHENTICATED_PER_ADDRESS
        );
        drop(held);
        assert_eq!(gate.total(), 0);
    }
}
