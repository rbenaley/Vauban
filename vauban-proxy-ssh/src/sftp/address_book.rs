//! The addresses the SFTP listener answers to.
//!
//! A mandate is issued from the web interface, after a TOTP code, to a
//! browser at a known address. Until the opening window of the mandate
//! ends, that address may reach the sshd. Every other address gets a
//! TCP reset before a single SSH byte: no banner, no key exchange, no
//! password prompt to try secrets against.
//!
//! The book holds addresses and nothing a secret could be checked
//! against. It is loaded from vauban-access when the proxy starts and
//! kept current by vauban-web. Empty, it closes everything.

use std::collections::HashMap;
use std::net::IpAddr;

use shared::messages::SftpMandateAddress;
use shared::sftp_mandate::{canonical_ip, parse_canonical_ip};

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

    /// Replace the content with what vauban-access listed.
    pub fn load(&mut self, entries: &[SftpMandateAddress], now: i64) {
        self.by_mandate.clear();
        for entry in entries {
            self.announce(&entry.mandate_uuid, &entry.ip, entry.window_ends_at, now);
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

#[cfg(test)]
mod tests {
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
            &[
                SftpMandateAddress {
                    mandate_uuid: "a".into(),
                    ip: "192.0.2.10".into(),
                    window_ends_at: 1_000,
                },
                SftpMandateAddress {
                    mandate_uuid: "b".into(),
                    ip: "not-an-address".into(),
                    window_ends_at: 1_000,
                },
                SftpMandateAddress {
                    mandate_uuid: "c".into(),
                    ip: "192.0.2.30".into(),
                    window_ends_at: 5,
                },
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
        let src = include_str!("address_book.rs");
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
