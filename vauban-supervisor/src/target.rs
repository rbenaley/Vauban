//! Addresses the broker never opens for a proxy (anti-SSRF).
//!
//! An administrator chooses the host of an asset, so a stolen administrator
//! account chooses where the bastion connects. Three families of targets are
//! refused whatever the asset row says:
//!
//! - the bastion itself: loopback, unspecified, and every address one of
//!   its own interfaces holds;
//! - the services a cloud answers to the machine that asks, which hand out
//!   that machine's keys: the link-local range and the few addresses the
//!   providers put elsewhere;
//! - what is no single server: multicast and broadcast.
//!
//! The configuration can open the first family, and the link-local range for
//! a plant that uses it, never a metadata service nor a port the bastion
//! itself listens on. The SMTP relay, the directory and the KDCs are not
//! judged here: their hosts come from the supervisor's own configuration.
//!
//! An IPv4 address written inside an IPv6 one (mapped, compatible,
//! translated, ISATAP, Teredo, 6to4, NAT64) is judged as the IPv4 address it reaches. The rule runs on each
//! resolved address, right before the connect.

use crate::connects::Connects;
use shared::messages::Service;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};

/// What an operator opened for one protocol.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Opened {
    /// The loopback and the machine's own addresses.
    pub(crate) own: bool,
    /// The IPv4 link-local range and `fe80::/10`, but for the metadata
    /// services.
    pub(crate) link_local: bool,
}

/// Guards of the TCP broker for the targets an asset names, and the
/// connections being opened.
#[derive(Debug, Clone, Default)]
pub(crate) struct ConnectGuards {
    /// Ports the bastion listens on: HTTPS, which also serves the second hop
    /// of MCP, and the SSH listeners of SFTP, SQL and IACS. On an address of
    /// the bastion they are never opened: it would talk to itself.
    pub(crate) own_ports: Vec<u16>,
    /// SSH and RDP.
    pub(crate) terminals: Opened,
    pub(crate) sql: Opened,
    pub(crate) iacs: Opened,
    pub(crate) mcp: Opened,
    /// The connections being opened beside the loop.
    pub(crate) connects: Connects,
}

/// The port of `host:port`.
fn port_of(bind: &str) -> Option<u16> {
    bind.rsplit_once(':')
        .and_then(|(_, port)| port.parse().ok())
}

impl ConnectGuards {
    pub(crate) fn from_config(config: &crate::config::SupervisorConfig) -> Self {
        let link_local = config.targets.allow_link_local_targets;
        let (ssh, iacs) = (&config.ssh, &config.industrial);
        let listeners = [
            (ssh.sftp.enabled, &ssh.sftp.bind_addr),
            (ssh.database.enabled, &ssh.database.bind_addr),
            (iacs.enabled, &iacs.iacs_tunnel.bind_addr),
        ];
        let ssh_ports = listeners
            .into_iter()
            .filter(|(enabled, _)| *enabled)
            .filter_map(|(_, bind)| port_of(bind));
        Self {
            own_ports: std::iter::once(config.server.port)
                .chain(ssh_ports)
                .collect(),
            terminals: Opened {
                own: config.targets.allow_loopback_targets,
                link_local,
            },
            sql: Opened {
                own: ssh.database.allow_loopback_targets,
                link_local,
            },
            iacs: Opened {
                own: iacs.iacs_tunnel.allow_loopback_targets,
                link_local,
            },
            mcp: Opened {
                own: config.mcp.allow_loopback_targets,
                link_local: false,
            },
            connects: Connects::default(),
        }
    }

    /// `true` when the broker must not open `addr` for `service`.
    pub(crate) fn refuse(&self, service: Service, addr: SocketAddr) -> bool {
        let opened = match service {
            Service::ProxySsh | Service::ProxyRdp => self.terminals,
            Service::ProxyDb => self.sql,
            Service::ProxyIacs => self.iacs,
            // Any other has no target of an asset: nothing is opened for it.
            _ => self.mcp,
        };
        target_refused(addr, opened, &self.own_ports, is_own_address)
    }
}

fn target_refused(
    addr: SocketAddr,
    opened: Opened,
    own_ports: &[u16],
    own: impl Fn(IpAddr) -> bool,
) -> bool {
    let ip = addr.ip();
    let reached =
        std::iter::once(ip.to_canonical()).chain(embedded_v4(ip).into_iter().map(IpAddr::V4));
    // One of several readings, most of them of no address anybody wrote: that
    // it is multicast says nothing, and no TCP connection is made to one.
    let guessed = is_local_nat64(ip);
    for ip in reached {
        if !guessed && (ip.is_unspecified() || ip.is_multicast() || is_broadcast(ip)) {
            return true;
        }
        if is_cloud_service(ip) || (is_link_local(ip) && !opened.link_local) {
            return true;
        }
        if (ip.is_loopback() || own(ip)) && (!opened.own || own_ports.contains(&addr.port())) {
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

/// Metadata and agent services of the cloud providers, on a link-local
/// address or not.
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
        // Instance metadata, time and names, then the credentials of a
        // container.
        IpAddr::V4(v4) => V4.contains(&v4) || matches!(v4.octets(), [169, 254, 169 | 170, _]),
        IpAddr::V6(v6) => {
            V6.contains(&v6) || (is_link_local(ip) && v6.segments()[6..] == [0xa9fe, 0xa9fe])
        }
    }
}

/// In the local NAT64 prefix (RFC 8215), and not plainly written with a `/96`
/// (nothing between the prefix and the last four bytes): there the address it
/// reaches is known.
fn is_local_nat64(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.segments()[..3] == [0x64, 0xff9b, 1]
        && v6.segments()[3..6] != [0; 3])
}

/// The IPv4 addresses an IPv6 one may carry: compatible (`::a.b.c.d`),
/// translated (`::ffff:0:a.b.c.d`), ISATAP (`…:0:5efe:a.b.c.d`), Teredo
/// (`2001::/32`, the client's address with its bits inverted), 6to4
/// (`2002::/16`), NAT64 (`64:ff9b::/96` and the local `64:ff9b:1::/48`). The
/// mapped form is the canonical one.
///
/// Nothing in an address of the local NAT64 says how long the prefix of its
/// translator is: it is read in each of the four ways RFC 6052 (2.2) allows
/// in a `/48`. A reading of zeros is left out unless there is no other.
fn embedded_v4(ip: IpAddr) -> Vec<Ipv4Addr> {
    let IpAddr::V6(v6) = ip else {
        return Vec::new();
    };
    let s = v6.segments();
    let o = v6.octets();
    let last = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
    if s[..3] == [0x64, 0xff9b, 1] {
        let read = [
            last,
            Ipv4Addr::new(o[6], o[7], o[9], o[10]),
            Ipv4Addr::new(o[7], o[9], o[10], o[11]),
            Ipv4Addr::new(o[9], o[10], o[11], o[12]),
        ];
        let some: Vec<_> = read.into_iter().filter(|v4| !v4.is_unspecified()).collect();
        return if some.is_empty() { vec![last] } else { some };
    }
    let compatible = s[..6] == [0; 6] && !v6.is_loopback() && !v6.is_unspecified();
    let translated = s[..6] == [0, 0, 0, 0, 0xffff, 0];
    let isatap = matches!(s[4], 0 | 0x0200) && s[5] == 0x5efe;
    let nat64 = s[..6] == [0x64, 0xff9b, 0, 0, 0, 0];
    if s[..2] == [0x2001, 0] {
        vec![Ipv4Addr::new(!o[12], !o[13], !o[14], !o[15])]
    } else if s[0] == 0x2002 {
        vec![Ipv4Addr::new(o[2], o[3], o[4], o[5])]
    } else if compatible || translated || isatap || nat64 {
        vec![last]
    } else {
        Vec::new()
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

    /// What is opened, and the ports of the bastion.
    type Guards = (Opened, u16);

    fn production() -> Guards {
        (Opened::default(), 443)
    }

    fn development() -> Guards {
        let own = true;
        (
            Opened {
                own,
                ..Opened::default()
            },
            8443,
        )
    }

    fn refused(ip: IpAddr, guards: &Guards) -> bool {
        refused_at(ip, 19002, guards, |_| false)
    }

    fn refused_at(ip: IpAddr, port: u16, guards: &Guards, own: impl Fn(IpAddr) -> bool) -> bool {
        target_refused(SocketAddr::new(ip, port), guards.0, &[guards.1], own)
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
            Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, high, low),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0x5efe, high, low),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0x200, 0x5efe, high, low),
            Ipv6Addr::new(0x2001, 0, 0xc000, 0x201, 0, 0, !high, !low),
        ]
        .map(IpAddr::V6)
        .to_vec()
    }

    /// `v4` behind a local NAT64 whose prefix is a `/48`, a `/56` or a `/64`
    /// of `64:ff9b:1::/48`, in some subnet of it.
    fn behind_a_local_nat64(v4: Ipv4Addr) -> Vec<IpAddr> {
        let [a, b, c, d] = v4.octets();
        let at = |rest: [u8; 7]| {
            let mut o = [0u8; 16];
            o[..6].copy_from_slice(&[0, 0x64, 0xff, 0x9b, 0, 1]);
            (o[6], o[7]) = (rest[0], rest[1]);
            o[9..14].copy_from_slice(&rest[2..]);
            IpAddr::V6(Ipv6Addr::from(o))
        };
        vec![
            at([a, b, c, d, 0, 0, 0]),
            at([0, a, b, c, d, 0, 0]),
            at([7, a, b, c, d, 0, 0]),
            at([0, 0, a, b, c, d, 0]),
            at([1, 9, a, b, c, d, 0]),
        ]
    }

    /// Whatever the prefix of the local NAT64: the metadata service, the
    /// loopback, an address of the bastion. A plant server behind it is
    /// reached.
    #[test]
    fn attack_a_refused_address_behind_any_local_nat64_is_refused() {
        let own = Ipv4Addr::new(192, 0, 2, 7);
        for v4 in [Ipv4Addr::new(169, 254, 169, 254), Ipv4Addr::LOCALHOST, own] {
            for ip in behind_a_local_nat64(v4) {
                let said = refused_at(ip, 80, &production(), |ip| ip == IpAddr::from(own));
                assert!(said, "{v4} as {ip}");
            }
        }
        // Their last or third byte reads as a multicast address elsewhere.
        for plant in [[198, 51, 100, 9], [198, 51, 230, 5], [198, 51, 100, 230]] {
            for ip in behind_a_local_nat64(plant.into()) {
                assert!(!refused(ip, &production()), "{plant:?} as {ip}");
            }
        }
        assert!(refused("64:ff9b:1::".parse().unwrap(), &production()));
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
                refused_at(ip, development().1, &development(), |_| false),
                "{ip}: web's own port, development included"
            );
        }
        assert!(refused("::1".parse().unwrap(), &production()));
    }

    #[test]
    fn attack_another_address_of_the_bastion_is_refused() {
        let own = IpAddr::from(Ipv4Addr::new(192, 0, 2, 7));
        let held = |ip: IpAddr| ip == own;
        assert!(refused_at(own, 5432, &production(), held));
        assert!(refused_at(own, 8443, &development(), held));
        assert!(!refused_at(own, 19002, &development(), held));
        for ip in disguises(Ipv4Addr::new(192, 0, 2, 7)) {
            assert!(refused_at(ip, 5432, &production(), held), "{ip}");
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

    /// A plant on link-local addresses is reached once its operator says so;
    /// the services that hand out the keys of the machine never are.
    #[test]
    fn attack_an_open_link_local_range_keeps_the_metadata_services_shut() {
        let link_local = true;
        let plant: Guards = (
            Opened {
                link_local,
                ..Opened::default()
            },
            443,
        );
        let plc: IpAddr = Ipv4Addr::new(169, 254, 12, 9).into();
        assert!(!refused(plc, &plant));
        assert!(refused(plc, &production()));
        assert!(!refused("fe80::12".parse().unwrap(), &plant));
        for metadata in [
            [169, 254, 169, 254],
            [169, 254, 169, 253],
            [169, 254, 170, 2],
        ] {
            let v4 = Ipv4Addr::from(metadata);
            for ip in disguises(v4).into_iter().chain([v4.into()]) {
                assert!(refused(ip, &plant), "{ip}");
            }
        }
        assert!(refused("fe80::a9fe:a9fe".parse().unwrap(), &plant));
        assert!(refused(Ipv4Addr::LOCALHOST.into(), &plant));
    }

    /// Each protocol reads its own setting, and the ports the bastion listens
    /// on are refused to all of them.
    #[test]
    fn each_protocol_is_judged_by_its_own_setting() {
        let own = Opened {
            own: true,
            ..Opened::default()
        };
        let guards = ConnectGuards {
            own_ports: vec![443, 2222],
            iacs: own,
            ..ConnectGuards::default()
        };
        let at = |port| SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        for service in [
            Service::ProxySsh,
            Service::ProxyRdp,
            Service::ProxyDb,
            Service::ProxyMcp,
            Service::Vault,
        ] {
            assert!(guards.refuse(service, at(22)), "{service:?}");
        }
        assert!(!guards.refuse(Service::ProxyIacs, at(502)));
        assert!(guards.refuse(Service::ProxyIacs, at(443)));
        assert!(guards.refuse(Service::ProxyIacs, at(2222)));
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
            // A group is no server, behind a translator either: only the
            // addresses that hold something are refused there.
            let group = v4.is_multicast() || v4.is_broadcast() || v4.is_unspecified();
            for ip in behind_a_local_nat64(v4) {
                let kept = !plain || group || refused(ip, &production());
                proptest::prop_assert!(kept, "{}", ip);
            }
        }
    }
}
