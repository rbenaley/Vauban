//! The addresses the SFTP listener answers to.
//!
//! The book itself is shared with the SQL listener
//! ([`shared::mandate_listener::AddressBook`]): an address a live
//! mandate was issued to may reach the sshd until the opening window
//! of that mandate ends, and every other address gets a TCP reset
//! before a single SSH byte. This module feeds it what vauban-access
//! lists for SFTP.

use shared::messages::SftpMandateAddress;

pub use shared::mandate_listener::{AddressBook, MAX_ENTRIES};

/// Replace the content of `book` with what vauban-access listed.
pub fn load(book: &mut AddressBook, entries: &[SftpMandateAddress], now: i64) {
    book.load(
        entries
            .iter()
            .map(|e| (e.mandate_uuid.as_str(), e.ip.as_str(), e.window_ends_at)),
        now,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    /// What vauban-access lists becomes the book: a live address is
    /// permitted, an unreadable one and a window already over are not,
    /// and what was there before is gone.
    #[test]
    fn load_replaces_the_content_with_the_listed_mandates() {
        let mut book = AddressBook::new();
        book.announce("stale", "192.0.2.99", 1_000, 0);
        load(
            &mut book,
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
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        assert_eq!(book.len(), 1);
        assert!(book.permits(ip("192.0.2.10"), 10));
        assert!(!book.permits(ip("192.0.2.99"), 10));
        assert!(!book.permits(ip("192.0.2.30"), 10));
    }
}
