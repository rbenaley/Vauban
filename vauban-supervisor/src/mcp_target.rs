//! Addresses the broker never opens for the MCP proxy (anti-SSRF).
//!
//! An administrator chooses the host of an MCP asset, so a stolen
//! administrator account chooses where the bastion connects. Three
//! families of targets are refused whatever the asset row says:
//!
//! - the bastion itself: loopback, unspecified, and every address one of
//!   its own interfaces holds;
//! - the services a cloud answers to the machine that asks, which hand out
//!   that machine's keys: the link-local range and the few addresses the
//!   providers put elsewhere;
//! - what is no single server: multicast and broadcast.
//!
//! An IPv4 address written inside an IPv6 one (mapped, compatible, 6to4,
//! NAT64) is judged as the IPv4 address it reaches. The rule runs on each
//! resolved address, right before the connect.

use crate::mcp_connect::McpConnects;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};

/// Guards of the TCP broker for `Service::ProxyMcp`.
///
/// `allow_loopback_targets` is for development and tests: it admits the
/// loopback and the machine's own addresses, never web's HTTPS port there
/// (hop 2 is served on it, so it would be the bastion itself).
#[derive(Debug, Clone)]
pub(crate) struct McpConnectGuards {
    pub(crate) web_https_port: u16,
    pub(crate) allow_loopback_targets: bool,
    /// The connections being opened beside the loop.
    pub(crate) connects: McpConnects,
}

impl McpConnectGuards {
    pub(crate) fn from_config(cfg: &crate::config::McpConfig, https_port: u16) -> Self {
        Self {
            web_https_port: https_port,
            allow_loopback_targets: cfg.allow_loopback_targets,
            connects: McpConnects::default(),
        }
    }
}

/// `true` when the broker must not open this address for MCP.
pub(crate) fn mcp_target_refused(ip: IpAddr, port: u16, guards: &McpConnectGuards) -> bool {
    target_refused(ip, port, guards, is_own_address)
}

fn target_refused(
    ip: IpAddr,
    port: u16,
    guards: &McpConnectGuards,
    own: impl Fn(IpAddr) -> bool,
) -> bool {
    let reached = std::iter::once(ip.to_canonical()).chain(embedded_v4(ip).map(IpAddr::V4));
    for ip in reached {
        if ip.is_unspecified() || ip.is_multicast() || is_broadcast(ip) {
            return true;
        }
        if is_link_local(ip) || is_cloud_service(ip) {
            return true;
        }
        if (ip.is_loopback() || own(ip))
            && (!guards.allow_loopback_targets || port == guards.web_https_port)
        {
            return true;
        }
    }
    false
}

/// IPv4 link-local (RFC 3927) and `fe80::/10`.
pub(crate) fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

fn is_broadcast(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
}

/// Metadata and agent services of the cloud providers that are not on a
/// link-local address.
fn is_cloud_service(ip: IpAddr) -> bool {
    const V4: [Ipv4Addr; 3] = [
        Ipv4Addr::new(100, 100, 100, 200), // Alibaba Cloud
        Ipv4Addr::new(168, 63, 129, 16),   // Azure WireServer
        Ipv4Addr::new(192, 0, 0, 192),     // Oracle Cloud, former address
    ];
    const V6: [Ipv6Addr; 4] = [
        Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254), // AWS
        Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x23),  // AWS EKS Pod Identity
        Ipv6Addr::new(0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254),  // Google Cloud
        Ipv6Addr::new(0xfd00, 0xc1, 0, 0, 0, 0, 0xa9fe, 0xa9fe), // Oracle Cloud
    ];
    match ip {
        IpAddr::V4(v4) => V4.contains(&v4),
        IpAddr::V6(v6) => V6.contains(&v6),
    }
}

/// The IPv4 address an IPv6 one carries: compatible (`::a.b.c.d`), 6to4
/// (`2002::/16`), NAT64 (`64:ff9b::/96` and the local `64:ff9b:1::/48`,
/// read with its `/96` layout). The mapped form is the canonical one.
fn embedded_v4(ip: IpAddr) -> Option<Ipv4Addr> {
    let IpAddr::V6(v6) = ip else {
        return None;
    };
    let s = v6.segments();
    let pair = |high: u16, low: u16| {
        let [a, b] = high.to_be_bytes();
        let [c, d] = low.to_be_bytes();
        Ipv4Addr::new(a, b, c, d)
    };
    let compatible = s[..6] == [0; 6] && !v6.is_loopback() && !v6.is_unspecified();
    let nat64 = s[0] == 0x64 && s[1] == 0xff9b && (s[2] == 1 || s[2..6] == [0; 4]);
    if compatible || nat64 {
        Some(pair(s[6], s[7]))
    } else if s[0] == 0x2002 {
        Some(pair(s[1], s[2]))
    } else {
        None
    }
}

/// Whether one of this machine's interfaces holds `ip`: the system then
/// takes the target itself as the source address. Connecting a datagram
/// socket only asks for the route; nothing is sent.
fn is_own_address(ip: IpAddr) -> bool {
    let any: IpAddr = match ip {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    // Without a socket to ask with, it may be ours.
    UdpSocket::bind(SocketAddr::new(any, 0)).map_or(true, |socket| {
        // No route: the connect that follows fails on its own.
        let source = socket.connect(SocketAddr::new(ip, 9));
        let source = source.and_then(|()| socket.local_addr());
        source.is_ok_and(|addr| addr.ip().to_canonical() == ip)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn production() -> McpConnectGuards {
        McpConnectGuards {
            web_https_port: 443,
            allow_loopback_targets: false,
            connects: McpConnects::default(),
        }
    }

    fn development() -> McpConnectGuards {
        McpConnectGuards {
            web_https_port: 8443,
            allow_loopback_targets: true,
            connects: McpConnects::default(),
        }
    }

    fn refused(ip: IpAddr, guards: &McpConnectGuards) -> bool {
        target_refused(ip, 19002, guards, |_| false)
    }

    /// Every way this module knows to write an IPv4 address in IPv6.
    fn disguises(v4: Ipv4Addr) -> Vec<IpAddr> {
        let [a, b, c, d] = v4.octets();
        let high = u16::from_be_bytes([a, b]);
        let low = u16::from_be_bytes([c, d]);
        [
            v4.to_ipv6_mapped(),
            Ipv6Addr::new(0, 0, 0, 0, 0, 0, high, low),
            Ipv6Addr::new(0x2002, high, low, 0, 0, 0, 0, 1),
            Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, high, low),
            Ipv6Addr::new(0x64, 0xff9b, 1, 0, 0, 0, high, low),
        ]
        .map(IpAddr::V6)
        .to_vec()
    }

    #[test]
    fn attack_the_metadata_service_of_a_cloud_is_refused_even_in_development() {
        let v4 = [
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(169, 254, 170, 23),
            Ipv4Addr::new(100, 100, 100, 200),
            Ipv4Addr::new(168, 63, 129, 16),
            Ipv4Addr::new(192, 0, 0, 192),
        ];
        let v6 = [
            "fd00:ec2::254",
            "fd00:ec2::23",
            "fd20:ce::254",
            "fd00:c1::a9fe:a9fe",
            "fe80::1",
        ];
        let targets = v4
            .iter()
            .flat_map(|v4| disguises(*v4).into_iter().chain([IpAddr::V4(*v4)]))
            .chain(v6.iter().map(|ip| ip.parse().unwrap()));
        for ip in targets {
            assert!(refused(ip, &production()), "{ip}");
            assert!(refused(ip, &development()), "{ip} in development");
        }
    }

    #[test]
    fn attack_the_loopback_written_as_ipv6_is_refused() {
        for ip in disguises(Ipv4Addr::LOCALHOST) {
            assert!(refused(ip, &production()), "{ip}");
            assert!(
                target_refused(ip, development().web_https_port, &development(), |_| false),
                "{ip}: web's own port, development included"
            );
        }
        assert!(refused("::1".parse().unwrap(), &production()));
    }

    #[test]
    fn attack_another_address_of_the_bastion_is_refused() {
        let own = IpAddr::from(Ipv4Addr::new(192, 0, 2, 7));
        let held = |ip: IpAddr| ip == own;
        assert!(target_refused(own, 5432, &production(), held));
        assert!(target_refused(own, 8443, &development(), held));
        assert!(!target_refused(own, 19002, &development(), held));
        for ip in disguises(Ipv4Addr::new(192, 0, 2, 7)) {
            assert!(target_refused(ip, 5432, &production(), held), "{ip}");
        }
    }

    #[test]
    fn the_machine_knows_its_own_addresses() {
        assert!(is_own_address(Ipv4Addr::LOCALHOST.into()));
        // TEST-NET-1 is held by no machine.
        assert!(!is_own_address(Ipv4Addr::new(192, 0, 2, 1).into()));
        // The same in IPv6; the documentation prefix is held by no machine.
        assert!(is_own_address(Ipv6Addr::LOCALHOST.into()));
        assert!(!is_own_address("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn many_and_none_are_no_server() {
        let all_hosts = IpAddr::from(Ipv4Addr::new(224, 0, 0, 1));
        let named = ["0.0.0.0", "::", "ff02::1", "255.255.255.255"].map(|ip| ip.parse().unwrap());
        for ip in named.into_iter().chain([all_hosts]) {
            assert!(refused(ip, &production()), "{ip}");
            assert!(refused(ip, &development()), "{ip} in development");
        }
    }

    #[test]
    fn a_plant_server_is_reached() {
        for ip in [
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.10",
            "192.0.2.1",
            "2001:db8::20",
            "fd12:3456:789a::20",
            "64:ff9b::a01:203",
        ] {
            assert!(!refused(ip.parse().unwrap(), &production()), "{ip}");
        }
        let lo = Ipv4Addr::LOCALHOST.into();
        assert!(!refused(lo, &development()));
        assert!(refused(lo, &production()));
    }

    proptest::proptest! {
        /// Whatever the address, no way of writing it changes the answer.
        #[test]
        fn prop_a_disguise_never_opens_a_refused_address(raw in proptest::prelude::any::<u32>()) {
            let v4 = Ipv4Addr::from(raw);
            let plain = refused(v4.into(), &production());
            for ip in disguises(v4) {
                // `::` and `::1` are addresses of their own.
                let own = ip.is_loopback() || ip.is_unspecified();
                proptest::prop_assert!(own || refused(ip, &production()) == plain, "{}", ip);
            }
        }
    }
}
