//! Which addresses a server-side fetch must never reach.
//!
//! Shared by everything that connects somewhere a user chose — the proxy's
//! upstreams, an OIDC issuer's discovery and key URLs — so the cloud metadata
//! service or a database on the local network is refused the same way by all.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub fn is_forbidden(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => forbidden_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => forbidden_v4(v4),
            None => forbidden_v6(v6),
        },
    }
}

fn forbidden_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 0
        || ip.is_multicast()
        || a == 10
        || a == 127
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        // Link-local, which includes the metadata service at 169.254.169.254.
        || (a == 169 && b == 254)
        // Carrier-grade NAT.
        || (a == 100 && (64..=127).contains(&b))
}

fn forbidden_v6(ip: Ipv6Addr) -> bool {
    let first = ip.segments()[0];
    ip.is_multicast()
        // IPv4-compatible ::/96 (including :: and ::1), NAT64 and 6to4.
        || matches!(ip.segments(), [0, 0, 0, 0, 0, 0, ..] | [0x64, 0xff9b, 0, 0, 0, 0, ..])
        || first == 0x2002
        // AWS metadata over IPv6; also inside fc00::/7, named for clarity.
        || ip == Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254)
        || (first & 0xffc0) == 0xfe80
        || (first & 0xfe00) == 0xfc00
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn private_and_metadata_addresses_are_refused() {
        for addr in [
            "169.254.169.254",
            "fd00:ec2::254",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "127.0.0.1",
            "::1",
            "169.254.1.1",
            "fe80::1",
            "fc00::1",
            "fdff::1",
            "100.64.0.1",
            "100.127.255.255",
            "0.0.0.0",
            "0.255.255.255",
            "224.0.0.1",
            "239.255.255.255",
            "ff02::1",
            "::127.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "2002:7f00:1::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
        ] {
            assert!(is_forbidden(ip(addr)), "{addr} should be refused");
        }
    }

    #[test]
    fn public_addresses_are_allowed() {
        for addr in [
            "1.1.1.1",
            "172.15.0.1",
            "172.32.0.1",
            "100.63.0.1",
            "100.128.0.1",
            "2606:4700::1111",
            "::ffff:8.8.8.8",
        ] {
            assert!(!is_forbidden(ip(addr)), "{addr} should be allowed");
        }
    }
}
