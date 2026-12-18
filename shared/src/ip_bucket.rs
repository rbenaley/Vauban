//! The unit a per-address cap counts.
//!
//! One IPv6 host commonly owns a whole /64, so a cap counted per exact
//! IPv6 address is a cap per attacker's choice. IPv4 and IPv4-mapped
//! IPv6 count per address; native IPv6 counts per /64. Anything that does
//! not parse counts as itself.

use std::net::IpAddr;

/// Key a per-address cap counts under.
#[must_use]
pub fn ip_bucket(client_ip: &str) -> String {
    match client_ip.trim().parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.to_string(),
        Ok(IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => {
                let s = v6.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
        },
        Err(_) => client_ip.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_hosts_of_one_slash_64_share_a_bucket() {
        assert_eq!(
            ip_bucket("2001:db8:1:2::1"),
            ip_bucket("2001:db8:1:2:ffff::9")
        );
        assert_eq!(ip_bucket("2001:db8:1:2::1"), "2001:db8:1:2::/64");
        assert_ne!(ip_bucket("2001:db8:1:2::1"), ip_bucket("2001:db8:1:3::1"));
    }

    #[test]
    fn ipv4_and_mapped_ipv4_count_per_address() {
        assert_eq!(ip_bucket("203.0.113.4"), "203.0.113.4");
        assert_eq!(ip_bucket("::ffff:203.0.113.4"), "203.0.113.4");
        assert_ne!(ip_bucket("203.0.113.4"), ip_bucket("203.0.113.5"));
        assert_eq!(ip_bucket("not-an-ip"), "not-an-ip");
        assert_eq!(ip_bucket(" 203.0.113.4 "), "203.0.113.4");
    }
}
