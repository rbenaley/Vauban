//! What a mandate listener holds before the SSH handshake starts.
//!
//! Two listeners take a one-time secret as an SSH password: the SFTP
//! one and the SQL one. Both answer only to an address a live mandate
//! was issued to, and both bound the connections that have not proved
//! anything yet. This module is that part, once:
//!
//! - [`AddressBook`]: the addresses the listener answers to. A mandate
//!   is issued from the web interface, after a TOTP code, to a browser
//!   at a known address. Until the opening window of the mandate ends,
//!   that address may reach the sshd. Every other address gets a TCP
//!   reset before a single SSH byte: no banner, no key exchange, no
//!   password prompt to try secrets against. The book holds addresses
//!   and nothing a secret could be checked against. It is loaded from
//!   vauban-access when the proxy starts and kept current by
//!   vauban-web. Empty, it closes everything.
//! - [`Gate`]: two counters, both checked before the handshake:
//!   connections for the process, and connections of one address that
//!   have not authenticated yet. An [`Admission`] is the place a
//!   connection holds. It gives the place back when it is dropped,
//!   whatever the path that ends the connection.
//! - [`reset_on_close`]: how a refused connection is ended.
//! - [`Refusals`]: what is written of the refused ones. The client is told
//!   nothing; the operator reads who tried, from where, and how many times.

use std::collections::HashMap;
use std::net::IpAddr;
use std::os::fd::RawFd;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::mandate::{canonical_ip, parse_canonical_ip};

/// Mandates the book remembers at once. Beyond it a new announcement is
/// refused (the user reads "connection reset" and issues again later);
/// the book never evicts a live entry to make room.
pub const MAX_ENTRIES: usize = 16_384;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    ip: IpAddr,
    /// Unix seconds: end of the opening window.
    window_ends_at: i64,
}

/// Addresses allowed to connect, by mandate.
#[derive(Debug, Default)]
pub struct AddressBook {
    by_mandate: HashMap<String, Entry>,
}

impl AddressBook {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record the address of a mandate. `false` when it was not kept:
    /// address unreadable, window already over, or book full.
    pub fn announce(
        &mut self,
        mandate_uuid: &str,
        ip: &str,
        window_ends_at: i64,
        now: i64,
    ) -> bool {
        let Some(ip) = parse_canonical_ip(ip) else {
            return false;
        };
        if window_ends_at <= now {
            return false;
        }
        if !self.by_mandate.contains_key(mandate_uuid) && self.by_mandate.len() >= MAX_ENTRIES {
            self.purge(now);
            if self.by_mandate.len() >= MAX_ENTRIES {
                return false;
            }
        }
        self.by_mandate
            .insert(mandate_uuid.to_string(), Entry { ip, window_ends_at });
        true
    }

    /// Replace the content with what vauban-access listed: one
    /// `(mandate, address, end of the opening window)` per mandate.
    pub fn load<'a>(
        &mut self,
        entries: impl IntoIterator<Item = (&'a str, &'a str, i64)>,
        now: i64,
    ) {
        self.by_mandate.clear();
        for (mandate_uuid, ip, window_ends_at) in entries {
            self.announce(mandate_uuid, ip, window_ends_at, now);
        }
    }

    /// Forget a mandate. `true` when it was known.
    pub fn revoke(&mut self, mandate_uuid: &str) -> bool {
        self.by_mandate.remove(mandate_uuid).is_some()
    }

    /// True when `ip` is the address of a mandate whose opening window
    /// is still running at `now`.
    pub fn permits(&self, ip: IpAddr, now: i64) -> bool {
        let ip = canonical_ip(ip);
        self.by_mandate
            .values()
            .any(|entry| entry.ip == ip && entry.window_ends_at > now)
    }

    /// Drop the mandates whose window is over.
    pub fn purge(&mut self, now: i64) {
        self.by_mandate
            .retain(|_, entry| entry.window_ends_at > now);
    }

    pub fn len(&self) -> usize {
        self.by_mandate.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_mandate.is_empty()
    }
}

#[derive(Debug, Default)]
struct Counts {
    total: usize,
    unauthenticated: HashMap<IpAddr, usize>,
}

/// The counters. Shared by the accept loop and every connection.
#[derive(Debug)]
pub struct Gate {
    counts: Mutex<Counts>,
    /// Connections for the process.
    max_total: usize,
    /// Connections of one address that have not authenticated yet.
    max_unauthenticated_per_address: usize,
}

impl Gate {
    /// A gate with the bounds of its listener.
    pub fn new(max_total: usize, max_unauthenticated_per_address: usize) -> Arc<Self> {
        Arc::new(Self {
            counts: Mutex::new(Counts::default()),
            max_total,
            max_unauthenticated_per_address,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Counts> {
        self.counts.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Take a place for a new connection from `ip`, or `None` when a
    /// bound is reached.
    pub fn admit(self: &Arc<Self>, ip: IpAddr) -> Option<Admission> {
        let mut counts = self.lock();
        if counts.total >= self.max_total {
            return None;
        }
        let pending = counts.unauthenticated.entry(ip).or_insert(0);
        if *pending >= self.max_unauthenticated_per_address {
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

/// Why a listener turned a connection away.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// No live mandate was issued to this address.
    UnknownAddress,
    /// A bound on connections is reached.
    TooMany,
    /// What it presented opens nothing, or nothing any more.
    Secret,
}

impl Refusal {
    /// In the audit log (frozen).
    pub const fn as_str(self) -> &'static str {
        match self {
            Refusal::UnknownAddress => "unknown_address",
            Refusal::TooMany => "too_many_connections",
            Refusal::Secret => "secret_refused",
        }
    }
}

/// How often one address is written for one reason, at most.
pub const REFUSAL_EVERY: Duration = Duration::from_secs(60);

/// Addresses followed at once, for each reason. The attempts of the others are counted
/// together: a scan from everywhere fills neither the memory nor the log.
pub const REFUSALS_FOLLOWED: usize = 128;

/// A line to write: `count` connections of `ip` were turned away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused {
    /// `None`: of addresses that are not followed.
    pub ip: Option<IpAddr>,
    pub why: Refusal,
    pub count: u64,
}

#[derive(Debug)]
struct Said {
    at: Instant,
    /// Turned away since, and not written yet.
    more: u64,
}

/// What was written of the refused connections, and what is still to be.
#[derive(Debug, Default)]
pub struct Refusals {
    said: Mutex<Followed>,
}

#[derive(Debug, Default)]
struct Followed {
    addresses: HashMap<(IpAddr, Refusal), Said>,
    others: HashMap<Refusal, u64>,
}

impl Refusals {
    fn lock(&self) -> std::sync::MutexGuard<'_, Followed> {
        self.said.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// One more connection of `ip` was turned away. The first is a line at
    /// once; the next ones wait for [`Refusals::due`].
    pub fn note(&self, ip: IpAddr, why: Refusal, now: Instant) -> Option<Refused> {
        let mut followed = self.lock();
        if let Some(said) = followed.addresses.get_mut(&(ip, why)) {
            said.more = said.more.saturating_add(1);
            return None;
        }
        // A place for each reason: a scan does not take those of the secrets
        // that are tried.
        let of_this = followed.addresses.keys().filter(|(_, w)| *w == why);
        if of_this.count() >= REFUSALS_FOLLOWED {
            let others = followed.others.entry(why).or_default();
            *others = others.saturating_add(1);
            return None;
        }
        followed
            .addresses
            .insert((ip, why), Said { at: now, more: 0 });
        Some(Refused {
            ip: Some(ip),
            why,
            count: 1,
        })
    }

    /// The lines that waited long enough. An address that came no more is
    /// forgotten. To be asked every now and then.
    pub fn due(&self, now: Instant) -> Vec<Refused> {
        let mut followed = self.lock();
        let mut due = Vec::new();
        followed.addresses.retain(|(ip, why), said| {
            if now.duration_since(said.at) < REFUSAL_EVERY {
                return true;
            }
            if said.more == 0 {
                return false;
            }
            due.push(Refused {
                ip: Some(*ip),
                why: *why,
                count: std::mem::take(&mut said.more),
            });
            said.at = now;
            true
        });
        due.extend(followed.others.drain().map(|(why, count)| Refused {
            ip: None,
            why,
            count,
        }));
        due
    }
}

/// Make the next `close` of this socket send a TCP reset.
///
/// `SO_LINGER` with a zero timeout: the kernel drops the connection
/// instead of closing it in order. A scanner at an unknown address
/// reads "connection reset", the same as a filtered port that answers.
/// Best effort: when the option cannot be set the socket closes in
/// order, which is refused all the same.
pub fn reset_on_close(fd: RawFd) -> std::io::Result<()> {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: `fd` is an open socket owned by the caller for the
    // duration of the call; `linger` is a valid, initialized struct of
    // the size passed.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            std::ptr::from_ref(&linger).cast(),
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(test)]
mod refusal_tests {
    use super::*;
    use proptest::prelude::*;

    fn ip(n: u16) -> IpAddr {
        std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n).into()
    }

    #[test]
    fn the_first_is_said_at_once_and_the_next_once_a_minute() {
        let refusals = Refusals::default();
        let start = Instant::now();
        let first = refusals.note(ip(1), Refusal::Secret, start);
        let said = |count| Refused {
            ip: Some(ip(1)),
            why: Refusal::Secret,
            count,
        };
        assert_eq!(first, Some(said(1)));
        for _ in 0..5 {
            assert_eq!(refusals.note(ip(1), Refusal::Secret, start), None);
        }
        // Another reason is another line.
        assert!(refusals.note(ip(1), Refusal::TooMany, start).is_some());
        assert!(refusals.due(start + Duration::from_secs(59)).is_empty());
        let later = start + REFUSAL_EVERY;
        assert_eq!(refusals.due(later), [said(5)]);
        assert!(refusals.due(later + REFUSAL_EVERY).is_empty());
        // Forgotten: the next one is a first one.
        assert!(refusals.note(ip(1), Refusal::Secret, later).is_some());
    }

    /// SECURITY: a scan from more addresses than are followed writes a bounded
    /// number of lines, and none of its attempts is lost.
    #[test]
    fn attack_a_scan_from_everywhere_is_bounded() {
        let refusals = Refusals::default();
        let start = Instant::now();
        let at_once = (0..5_000)
            .filter_map(|n| refusals.note(ip(n), Refusal::UnknownAddress, start))
            .count();
        assert_eq!(at_once, REFUSALS_FOLLOWED);
        let due = refusals.due(start);
        assert_eq!(due.len(), 1);
        assert_eq!((due[0].ip, due[0].count), (None, 5_000 - at_once as u64));
        // And it hides no address that tries secrets.
        let tried = refusals.note(ip(9_999), Refusal::Secret, start);
        assert_eq!(tried.and_then(|r| r.ip), Some(ip(9_999)));
    }

    proptest! {
        /// Every refusal ends in exactly one line.
        #[test]
        fn prop_each_refusal_is_counted_once(
            events in proptest::collection::vec((0u16..200, 0u8..3, 0u64..40), 0..400),
        ) {
            let reasons = [Refusal::UnknownAddress, Refusal::TooMany, Refusal::Secret];
            let refusals = Refusals::default();
            let mut now = Instant::now();
            let (mut said, all) = (0u64, events.len() as u64);
            for (n, why, wait) in events {
                now += Duration::from_secs(wait);
                let first = refusals.note(ip(n), reasons[why as usize], now);
                said += first.map_or(0, |r| r.count);
                said += refusals.due(now).iter().map(|r| r.count).sum::<u64>();
            }
            said += refusals.due(now + REFUSAL_EVERY).iter().map(|r| r.count).sum::<u64>();
            prop_assert_eq!(said, all);
            prop_assert!(refusals.due(now + REFUSAL_EVERY * 2).is_empty());
        }
    }

    #[test]
    fn battle_refusals_from_many_threads_are_all_counted() {
        let refusals = Arc::new(Refusals::default());
        let start = Instant::now();
        let barrier = Arc::new(std::sync::Barrier::new(8));
        let threads: Vec<_> = (0..8u16)
            .map(|t| {
                let (refusals, barrier) = (Arc::clone(&refusals), Arc::clone(&barrier));
                std::thread::spawn(move || {
                    barrier.wait();
                    (0..1_000u16)
                        .filter_map(|n| refusals.note(ip((n * t) % 300), Refusal::Secret, start))
                        .count() as u64
                })
            })
            .collect();
        let at_once: u64 = threads.into_iter().map(|t| t.join().unwrap()).sum();
        let later: u64 = refusals
            .due(start + REFUSAL_EVERY)
            .iter()
            .map(|r| r.count)
            .sum();
        assert_eq!(at_once + later, 8_000);
    }
}

#[cfg(test)]
mod book_tests {
    use super::*;
    use proptest::prelude::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn empty_book_closes_everything() {
        let book = AddressBook::new();
        assert!(book.is_empty());
        for addr in ["192.0.2.10", "127.0.0.1", "::1", "0.0.0.0"] {
            assert!(!book.permits(ip(addr), 0), "{addr}");
        }
    }

    #[test]
    fn announced_address_is_permitted_until_the_window_ends() {
        let mut book = AddressBook::new();
        assert!(book.announce("m1", "192.0.2.10", 1_000, 100));
        assert!(book.permits(ip("192.0.2.10"), 100));
        assert!(book.permits(ip("192.0.2.10"), 999));
        assert!(!book.permits(ip("192.0.2.10"), 1_000));
        assert!(!book.permits(ip("192.0.2.10"), 5_000));
    }

    #[test]
    fn attack_unknown_address_is_not_permitted() {
        let mut book = AddressBook::new();
        book.announce("m1", "192.0.2.10", 1_000, 0);
        for addr in [
            "192.0.2.11",
            "192.0.2.1",
            "198.51.100.10",
            "2001:db8::10",
            "127.0.0.1",
        ] {
            assert!(!book.permits(ip(addr), 10), "{addr}");
        }
    }

    #[test]
    fn mapped_and_plain_forms_are_the_same_address() {
        let mut book = AddressBook::new();
        book.announce("m1", "::ffff:192.0.2.10", 1_000, 0);
        assert!(book.permits(ip("192.0.2.10"), 10));
        assert!(book.permits(ip("::ffff:192.0.2.10"), 10));
        let mut book = AddressBook::new();
        book.announce("m1", "192.0.2.10", 1_000, 0);
        assert!(book.permits(ip("::ffff:192.0.2.10"), 10));
    }

    #[test]
    fn two_mandates_share_an_address() {
        // Two users behind the same NAT, or one user and two assets.
        let mut book = AddressBook::new();
        book.announce("m1", "192.0.2.10", 1_000, 0);
        book.announce("m2", "192.0.2.10", 2_000, 0);
        assert!(book.revoke("m1"));
        assert!(book.permits(ip("192.0.2.10"), 10), "m2 still stands");
        assert!(book.revoke("m2"));
        assert!(!book.permits(ip("192.0.2.10"), 10));
        assert!(!book.revoke("m2"));
    }

    #[test]
    fn announcement_that_cannot_be_kept_is_refused() {
        let mut book = AddressBook::new();
        assert!(!book.announce("m1", "bastion.contoso.com", 1_000, 0));
        assert!(!book.announce("m1", "192.0.2.10:22", 1_000, 0));
        assert!(!book.announce("m1", "", 1_000, 0));
        assert!(
            !book.announce("m1", "192.0.2.10", 100, 100),
            "window already over"
        );
        assert!(book.is_empty());
    }

    #[test]
    fn a_new_announcement_of_a_mandate_replaces_the_previous_one() {
        let mut book = AddressBook::new();
        book.announce("m1", "192.0.2.10", 1_000, 0);
        book.announce("m1", "192.0.2.20", 1_000, 0);
        assert_eq!(book.len(), 1);
        assert!(!book.permits(ip("192.0.2.10"), 10));
        assert!(book.permits(ip("192.0.2.20"), 10));
    }

    #[test]
    fn purge_drops_only_what_is_over() {
        let mut book = AddressBook::new();
        book.announce("old", "192.0.2.10", 100, 0);
        book.announce("live", "192.0.2.20", 1_000, 0);
        book.purge(500);
        assert_eq!(book.len(), 1);
        assert!(book.permits(ip("192.0.2.20"), 500));
    }

    #[test]
    fn load_replaces_the_content() {
        let mut book = AddressBook::new();
        book.announce("stale", "192.0.2.99", 1_000, 0);
        book.load(
            [
                ("a", "192.0.2.10", 1_000),
                ("b", "not-an-address", 1_000),
                ("c", "192.0.2.30", 5),
            ],
            10,
        );
        assert_eq!(book.len(), 1);
        assert!(book.permits(ip("192.0.2.10"), 10));
        assert!(!book.permits(ip("192.0.2.99"), 10));
    }

    #[test]
    fn full_book_refuses_a_new_mandate_and_keeps_the_live_ones() {
        let mut book = AddressBook::new();
        for n in 0..MAX_ENTRIES {
            assert!(book.announce(&format!("m{n}"), "192.0.2.10", 1_000, 0));
        }
        assert!(!book.announce("one-more", "192.0.2.77", 1_000, 0));
        assert!(!book.permits(ip("192.0.2.77"), 10));
        // Re-announcing a known mandate is not a new entry.
        assert!(book.announce("m0", "192.0.2.11", 1_000, 0));
        // Once the old windows are over, there is room again.
        assert!(book.announce("later", "192.0.2.77", 5_000, 2_000));
        assert_eq!(book.len(), 1);
    }

    #[test]
    fn book_holds_addresses_and_nothing_about_a_secret() {
        let src = include_str!("mandate_listener.rs");
        let def = src
            .split("struct Entry {")
            .nth(1)
            .and_then(|rest| rest.split("\n}\n").next())
            .expect("Entry definition");
        for forbidden in ["hash", "secret", "token", "prefix"] {
            assert!(!def.contains(forbidden), "`{forbidden}` in the entry");
        }
    }

    proptest! {
        /// Only an announced address inside its window is permitted.
        #[test]
        fn permits_exactly_the_live_announcements(
            announced in proptest::collection::vec((0u8..6, 1i64..100), 0..12),
            probe in 0u8..8,
            now in 0i64..120,
        ) {
            let mut book = AddressBook::new();
            for (n, (host, end)) in announced.iter().enumerate() {
                book.announce(&format!("m{n}"), &format!("192.0.2.{host}"), *end, 0);
            }
            let expected = announced.iter().any(|(host, end)| *host == probe && *end > now);
            let probe_ip = IpAddr::from([192, 0, 2, probe]);
            prop_assert_eq!(book.permits(probe_ip, now), expected);
        }
    }
}

#[cfg(test)]
mod gate_tests {
    use super::*;

    /// The bounds both listeners use.
    const MAX_CONNECTIONS: usize = 256;
    const MAX_UNAUTHENTICATED_PER_ADDRESS: usize = 4;

    fn gate() -> Arc<Gate> {
        Gate::new(MAX_CONNECTIONS, MAX_UNAUTHENTICATED_PER_ADDRESS)
    }

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, n])
    }

    /// A gate applies the bounds it was built with, not a constant.
    #[test]
    fn a_gate_applies_its_own_bounds() {
        let small = Gate::new(2, 1);
        let first = small.admit(ip(10)).unwrap();
        assert!(
            small.admit(ip(10)).is_none(),
            "one unauthenticated per address"
        );
        let second = small.admit(ip(11)).unwrap();
        assert!(small.admit(ip(12)).is_none(), "two in all");
        drop((first, second));
        assert_eq!(small.total(), 0);
    }

    #[test]
    fn an_address_holds_at_most_four_unauthenticated_connections() {
        let gate = gate();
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
        let gate = gate();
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
        let gate = gate();
        let mut held = Vec::new();
        for n in 0..MAX_CONNECTIONS {
            // Spread over addresses so the per-address bound is not hit.
            let addr = IpAddr::from([198, 51, (n / 200) as u8, (n % 200) as u8]);
            let mut admission = gate.admit(addr).expect("under the bound");
            admission.mark_authenticated();
            held.push(admission);
        }
        assert_eq!(gate.total(), MAX_CONNECTIONS);
        assert!(gate.admit(ip(1)).is_none(), "connection 257 is refused");
        assert_eq!(gate.unauthenticated(ip(1)), 0, "a refusal holds nothing");
        held.pop();
        assert!(gate.admit(ip(1)).is_some());
    }

    #[test]
    fn dropping_every_admission_leaves_no_count() {
        let gate = gate();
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
        let gate = gate();
        let peak_total = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for t in 0..16u8 {
                let gate = &gate;
                let peak_total = &peak_total;
                scope.spawn(move || {
                    for round in 0..500u32 {
                        let addr = ip(t % 4);
                        if let Some(mut admission) = gate.admit(addr) {
                            assert!(gate.unauthenticated(addr) <= MAX_UNAUTHENTICATED_PER_ADDRESS);
                            peak_total.fetch_max(gate.total(), std::sync::atomic::Ordering::SeqCst);
                            if round % 2 == 0 {
                                admission.mark_authenticated();
                            }
                        }
                    }
                });
            }
        });
        assert!(peak_total.load(std::sync::atomic::Ordering::SeqCst) <= MAX_CONNECTIONS);
        assert_eq!(gate.total(), 0, "no count leaked");
        assert!(gate.lock().unauthenticated.is_empty());
    }
}
