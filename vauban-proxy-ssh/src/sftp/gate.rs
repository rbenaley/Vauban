//! Connection counters of the SFTP listener.
//!
//! Two bounds, both checked before the SSH handshake starts:
//!
//! - connections for the process ([`limits::MAX_CONNECTIONS`]);
//! - connections of one address that have not authenticated yet
//!   ([`limits::MAX_UNAUTHENTICATED_PER_ADDRESS`]).
//!
//! An [`Admission`] is the place a connection holds. It gives the place
//! back when it is dropped, whatever the path that ends the connection.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use shared::sftp_mandate::limits;

#[derive(Debug, Default)]
struct Counts {
    total: usize,
    unauthenticated: HashMap<IpAddr, usize>,
}

/// The counters. Shared by the accept loop and every connection.
#[derive(Debug, Default)]
pub struct Gate {
    counts: Mutex<Counts>,
}

impl Gate {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Counts> {
        self.counts.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Take a place for a new connection from `ip`, or `None` when a
    /// bound is reached.
    pub fn admit(self: &Arc<Self>, ip: IpAddr) -> Option<Admission> {
        let mut counts = self.lock();
        if counts.total >= limits::MAX_CONNECTIONS {
            return None;
        }
        let pending = counts.unauthenticated.entry(ip).or_insert(0);
        if *pending >= limits::MAX_UNAUTHENTICATED_PER_ADDRESS {
            if *pending == 0 {
                counts.unauthenticated.remove(&ip);
            }
            return None;
        }
        *pending += 1;
        counts.total += 1;
        Some(Admission {
            gate: Arc::clone(self),
            ip,
            unauthenticated: true,
        })
    }

    /// Connections holding a place.
    pub fn total(&self) -> usize {
        self.lock().total
    }

    /// Connections of `ip` that have not authenticated.
    pub fn unauthenticated(&self, ip: IpAddr) -> usize {
        self.lock().unauthenticated.get(&ip).copied().unwrap_or(0)
    }

    fn release_unauthenticated(&self, ip: IpAddr) {
        let mut counts = self.lock();
        if let Some(pending) = counts.unauthenticated.get_mut(&ip) {
            *pending = pending.saturating_sub(1);
            if *pending == 0 {
                counts.unauthenticated.remove(&ip);
            }
        }
    }
}

/// The place one connection holds.
#[derive(Debug)]
pub struct Admission {
    gate: Arc<Gate>,
    ip: IpAddr,
    unauthenticated: bool,
}

impl Admission {
    /// The connection authenticated: it no longer counts against the
    /// unauthenticated bound of its address. It keeps its place in the
    /// process total.
    pub fn mark_authenticated(&mut self) {
        if self.unauthenticated {
            self.unauthenticated = false;
            self.gate.release_unauthenticated(self.ip);
        }
    }
}

impl Drop for Admission {
    fn drop(&mut self) {
        if self.unauthenticated {
            self.gate.release_unauthenticated(self.ip);
        }
        let mut counts = self.gate.lock();
        counts.total = counts.total.saturating_sub(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, n])
    }

    #[test]
    fn bounds_are_the_shared_constants() {
        assert_eq!(limits::MAX_CONNECTIONS, 256);
        assert_eq!(limits::MAX_UNAUTHENTICATED_PER_ADDRESS, 4);
    }

    #[test]
    fn an_address_holds_at_most_four_unauthenticated_connections() {
        let gate = Gate::new();
        let held: Vec<Admission> = (0..4).map(|_| gate.admit(ip(10)).unwrap()).collect();
        assert!(gate.admit(ip(10)).is_none());
        // Another address is not affected.
        assert!(gate.admit(ip(11)).is_some());
        drop(held);
        assert_eq!(gate.unauthenticated(ip(10)), 0);
        assert!(gate.admit(ip(10)).is_some());
    }

    #[test]
    fn an_authenticated_connection_frees_its_unauthenticated_slot() {
        let gate = Gate::new();
        let mut held: Vec<Admission> = (0..4).map(|_| gate.admit(ip(10)).unwrap()).collect();
        assert!(gate.admit(ip(10)).is_none());
        held[0].mark_authenticated();
        held[0].mark_authenticated();
        assert_eq!(gate.unauthenticated(ip(10)), 3);
        let extra = gate.admit(ip(10));
        assert!(extra.is_some());
        assert_eq!(gate.total(), 5, "it keeps its place in the total");
    }

    #[test]
    fn the_process_holds_at_most_the_total_bound() {
        let gate = Gate::new();
        let mut held = Vec::new();
        for n in 0..limits::MAX_CONNECTIONS {
            // Spread over addresses so the per-address bound is not hit.
            let addr = IpAddr::from([198, 51, (n / 200) as u8, (n % 200) as u8]);
            let mut admission = gate.admit(addr).expect("under the bound");
            admission.mark_authenticated();
            held.push(admission);
        }
        assert_eq!(gate.total(), limits::MAX_CONNECTIONS);
        assert!(gate.admit(ip(1)).is_none(), "connection 257 is refused");
        assert_eq!(gate.unauthenticated(ip(1)), 0, "a refusal holds nothing");
        held.pop();
        assert!(gate.admit(ip(1)).is_some());
    }

    #[test]
    fn dropping_every_admission_leaves_no_count() {
        let gate = Gate::new();
        let mut held = Vec::new();
        for n in 0..40u8 {
            if let Some(mut admission) = gate.admit(ip(n % 5)) {
                if n % 3 == 0 {
                    admission.mark_authenticated();
                }
                held.push(admission);
            }
        }
        drop(held);
        assert_eq!(gate.total(), 0);
        for n in 0..5 {
            assert_eq!(gate.unauthenticated(ip(n)), 0);
        }
        assert!(
            gate.lock().unauthenticated.is_empty(),
            "no entry left behind"
        );
    }

    #[test]
    fn battle_concurrent_admissions_never_exceed_a_bound_nor_leak() {
        let gate = Gate::new();
        let peak_total = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for t in 0..16u8 {
                let gate = &gate;
                let peak_total = &peak_total;
                scope.spawn(move || {
                    for round in 0..500u32 {
                        let addr = ip(t % 4);
                        if let Some(mut admission) = gate.admit(addr) {
                            assert!(
                                gate.unauthenticated(addr)
                                    <= limits::MAX_UNAUTHENTICATED_PER_ADDRESS
                            );
                            peak_total.fetch_max(gate.total(), std::sync::atomic::Ordering::SeqCst);
                            if round % 2 == 0 {
                                admission.mark_authenticated();
                            }
                        }
                    }
                });
            }
        });
        assert!(peak_total.load(std::sync::atomic::Ordering::SeqCst) <= limits::MAX_CONNECTIONS);
        assert_eq!(gate.total(), 0, "no count leaked");
        assert!(gate.lock().unauthenticated.is_empty());
    }
}
