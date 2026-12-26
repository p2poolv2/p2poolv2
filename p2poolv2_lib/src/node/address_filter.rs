// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use libp2p::Multiaddr;
use libp2p::multiaddr::Protocol;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Returns true if an IPv4 address is globally routable.
/// Rejects loopback, private (RFC 1918), link-local, unspecified,
/// broadcast, documentation, shared address space, multicast,
/// reserved, benchmarking, the IETF protocol assignments block
/// (192.0.0.0/24) and the 6to4 relay anycast block (192.88.99.0/24).
fn is_ipv4_global(ip: &Ipv4Addr) -> bool {
    let octets = ip.octets();
    let first = octets[0];
    let second = octets[1];
    // Unspecified (0.0.0.0/8)
    if first == 0 {
        return false;
    }
    // Loopback (127.0.0.0/8)
    if ip.is_loopback() {
        return false;
    }
    // Private: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
    if ip.is_private() {
        return false;
    }
    // Link-local (169.254.0.0/16)
    if ip.is_link_local() {
        return false;
    }
    // Broadcast (255.255.255.255)
    if ip.is_broadcast() {
        return false;
    }
    // IETF special-purpose block 192.0.0.0/24 (RFC 6890)
    // Over-rejects 192.0.0.9 and 192.0.0.10 on purpose: no peer lives there.
    if first == 192 && second == 0 && octets[2] == 0 {
        return false;
    }
    // 6to4 relay anycast 192.88.99.0/24 (RFC 7526, deprecated)
    if first == 192 && second == 88 && octets[2] == 99 {
        return false;
    }
    // Documentation: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
    if (first == 192 && second == 0 && octets[2] == 2)
        || (first == 198 && second == 51 && octets[2] == 100)
        || (first == 203 && second == 0 && octets[2] == 113)
    {
        return false;
    }
    // Shared address space (100.64.0.0/10)
    if first == 100 && (second & 0xC0) == 64 {
        return false;
    }
    // Multicast (224.0.0.0/4)
    if (224..=239).contains(&first) {
        return false;
    }
    // Reserved for future use (240.0.0.0/4, excluding broadcast)
    if first >= 240 {
        return false;
    }
    // Benchmarking (198.18.0.0/15)
    if first == 198 && (second == 18 || second == 19) {
        return false;
    }
    true
}

/// For tunnel prefixes embedding an IPv4 address (6to4 `2002::/16`,
/// Teredo `2001::/32`, NAT64 well-known `64:ff9b::/96`), returns whether
/// the embedded IPv4 is globally routable. `None` for other prefixes.
fn tunnel_ipv6_global(segments: &[u16; 8]) -> Option<bool> {
    // 6to4 (2002::/16): embedded IPv4 is segments 1-2
    if segments[0] == 0x2002 {
        let ipv4 = Ipv4Addr::new(
            (segments[1] >> 8) as u8,
            (segments[1] & 0xFF) as u8,
            (segments[2] >> 8) as u8,
            (segments[2] & 0xFF) as u8,
        );
        return Some(is_ipv4_global(&ipv4));
    }
    // Teredo (2001::/32): client IPv4 is segments 6-7, XOR-obfuscated
    if segments[0] == 0x2001 && segments[1] == 0 {
        let client_high_word = segments[6] ^ 0xFFFF;
        let client_low_word = segments[7] ^ 0xFFFF;
        let ipv4 = Ipv4Addr::new(
            (client_high_word >> 8) as u8,
            (client_high_word & 0xFF) as u8,
            (client_low_word >> 8) as u8,
            (client_low_word & 0xFF) as u8,
        );
        return Some(is_ipv4_global(&ipv4));
    }
    // NAT64 well-known prefix (64:ff9b::/96): embedded IPv4 is segments 6-7
    if segments[0] == 0x0064
        && segments[1] == 0xFF9B
        && segments[2..6].iter().all(|&segment| segment == 0)
    {
        let ipv4 = Ipv4Addr::new(
            (segments[6] >> 8) as u8,
            (segments[6] & 0xFF) as u8,
            (segments[7] >> 8) as u8,
            (segments[7] & 0xFF) as u8,
        );
        return Some(is_ipv4_global(&ipv4));
    }
    None
}

/// Returns true if an IPv6 address is globally routable.
/// Rejects loopback, unspecified, multicast, link-local, deprecated
/// site-local, unique local, documentation (2001:db8::/32 and
/// 3fff::/20), benchmarking, ORCHID and ORCHIDv2, local-use NAT64,
/// discard-only, and IPv4-mapped/compatible ranges. Tunnel prefixes
/// (6to4, Teredo, NAT64) are global only if the embedded IPv4 address
/// is global.
fn is_ipv6_global(ip: &Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    let segments = ip.segments();
    // Link-local (fe80::/10)
    if (segments[0] & 0xFFC0) == 0xFE80 {
        return false;
    }
    // Deprecated site-local (fec0::/10)
    if (segments[0] & 0xFFC0) == 0xFEC0 {
        return false;
    }
    // Unique local (fc00::/7)
    if (segments[0] & 0xFE00) == 0xFC00 {
        return false;
    }
    // Documentation (3fff::/20)
    if segments[0] == 0x3FFF && (segments[1] >> 12) == 0 {
        return false;
    }
    // Benchmarking (2001:2::/48)
    if segments[0] == 0x2001 && segments[1] == 0x0002 && segments[2] == 0 {
        return false;
    }
    // ORCHID (2001:10::/28) and ORCHIDv2 (2001:20::/28)
    // Over-rejects 2001:20::/28 on purpose: no peer lives there.
    if segments[0] == 0x2001
        && ((segments[1] & 0xFFF0) == 0x0010 || (segments[1] & 0xFFF0) == 0x0020)
    {
        return false;
    }
    // Local-use NAT64 (64:ff9b:1::/48)
    if segments[0] == 0x0064 && segments[1] == 0xFF9B && segments[2] == 0x0001 {
        return false;
    }
    // Documentation (2001:db8::/32)
    if segments[0] == 0x2001 && segments[1] == 0x0DB8 {
        return false;
    }
    // Discard-only (100::/64, RFC 6666)
    if segments[0] == 0x0100 && segments[1] == 0 && segments[2] == 0 && segments[3] == 0 {
        return false;
    }
    // Tunnel prefixes: global only if the embedded IPv4 is global
    if let Some(global) = tunnel_ipv6_global(&segments) {
        return global;
    }
    // IPv4-mapped (::ffff:0:0/96) and IPv4-compatible (deprecated, ::/96)
    if segments[0] == 0
        && segments[1] == 0
        && segments[2] == 0
        && segments[3] == 0
        && segments[4] == 0
    {
        return false;
    }
    true
}

/// Returns true if the multiaddr contains a globally routable IP address.
/// Rejects loopback, private, link-local, and unspecified addresses.
pub fn is_routable_multiaddr(address: &Multiaddr) -> bool {
    for protocol in address.iter() {
        match protocol {
            Protocol::Ip4(ip) => return is_ipv4_global(&ip),
            Protocol::Ip6(ip) => return is_ipv6_global(&ip),
            _ => {}
        }
    }
    false
}

/// Extracts the TCP port from a multiaddr string (e.g. "/ip4/0.0.0.0/tcp/6884").
/// Returns None if the string is not a valid multiaddr, has no TCP component,
/// the port is 0 (ephemeral), or the address is loopback, which other hosts
/// cannot reach.
pub fn extract_listen_port(listen_address: &str) -> Option<u16> {
    let multiaddr: Multiaddr = listen_address.parse().ok()?;
    if is_loopback_multiaddr(&multiaddr) {
        return None;
    }
    extract_tcp_port(&multiaddr)
}

/// Returns true if the multiaddr contains a loopback IP address.
pub fn is_loopback_multiaddr(address: &Multiaddr) -> bool {
    address.iter().any(|protocol| match protocol {
        Protocol::Ip4(ip) => ip.is_loopback(),
        Protocol::Ip6(ip) => ip.is_loopback(),
        _ => false,
    })
}

/// Extracts a non-zero TCP port from a parsed multiaddr.
/// Returns None if no TCP component is present or the port is 0.
pub fn extract_tcp_port(address: &Multiaddr) -> Option<u16> {
    for protocol in address.iter() {
        if let Protocol::Tcp(port) = protocol {
            if port > 0 {
                return Some(port);
            }
            return None;
        }
    }
    None
}

/// Builds an external multiaddr by taking the IP from `observed_addr` and
/// replacing the port with `listen_port`. Returns None if the observed address
/// has no IP component or the IP is not globally routable.
pub fn build_external_address(observed_addr: &Multiaddr, listen_port: u16) -> Option<Multiaddr> {
    for protocol in observed_addr.iter() {
        match protocol {
            Protocol::Ip4(ip) => {
                if is_ipv4_global(&ip) {
                    let mut addr = Multiaddr::empty();
                    addr.push(Protocol::Ip4(ip));
                    addr.push(Protocol::Tcp(listen_port));
                    return Some(addr);
                }
                return None;
            }
            Protocol::Ip6(ip) => {
                if is_ipv6_global(&ip) {
                    let mut addr = Multiaddr::empty();
                    addr.push(Protocol::Ip6(ip));
                    addr.push(Protocol::Tcp(listen_port));
                    return Some(addr);
                }
                return None;
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn test_rejects_loopback() {
        let addr: Multiaddr = "/ip4/127.0.0.1/tcp/6884".parse().unwrap();
        assert!(!is_routable_multiaddr(&addr));
    }

    #[test]
    fn test_rejects_private_10() {
        let addr: Multiaddr = "/ip4/10.0.0.1/tcp/6884".parse().unwrap();
        assert!(!is_routable_multiaddr(&addr));
    }

    #[test]
    fn test_rejects_private_172() {
        let addr: Multiaddr = "/ip4/172.16.0.1/tcp/6884".parse().unwrap();
        assert!(!is_routable_multiaddr(&addr));
    }

    #[test]
    fn test_rejects_private_192() {
        let addr: Multiaddr = "/ip4/192.168.1.1/tcp/6884".parse().unwrap();
        assert!(!is_routable_multiaddr(&addr));
    }

    #[test]
    fn test_rejects_unspecified() {
        let addr: Multiaddr = "/ip4/0.0.0.0/tcp/6884".parse().unwrap();
        assert!(!is_routable_multiaddr(&addr));
    }

    #[test]
    fn test_rejects_ipv6_loopback() {
        let addr: Multiaddr = "/ip6/::1/tcp/6884".parse().unwrap();
        assert!(!is_routable_multiaddr(&addr));
    }

    #[test]
    fn test_rejects_ipv6_link_local() {
        let addr: Multiaddr = "/ip6/fe80::1/tcp/6884".parse().unwrap();
        assert!(!is_routable_multiaddr(&addr));
    }

    #[test]
    fn test_rejects_ipv6_unique_local() {
        let addr: Multiaddr = "/ip6/fd00::1/tcp/6884".parse().unwrap();
        assert!(!is_routable_multiaddr(&addr));
    }

    #[test]
    fn test_rejects_ipv6_documentation() {
        let addr: Multiaddr = "/ip6/2001:db8::1/tcp/6884".parse().unwrap();
        assert!(!is_routable_multiaddr(&addr));
    }

    #[test]
    fn test_rejects_ipv6_discard_only() {
        let addr: Multiaddr = "/ip6/100::1/tcp/6884".parse().unwrap();
        assert!(!is_routable_multiaddr(&addr));
    }

    #[test]
    fn test_rejects_ipv4_mapped_ipv6() {
        let addr: Multiaddr = "/ip6/::ffff:192.0.2.1/tcp/6884".parse().unwrap();
        assert!(!is_routable_multiaddr(&addr));
    }

    #[test]
    fn test_accepts_public_ipv4() {
        let addr: Multiaddr = "/ip4/8.8.8.8/tcp/6884".parse().unwrap();
        assert!(is_routable_multiaddr(&addr));
    }

    #[test]
    fn test_accepts_public_ipv6() {
        let addr: Multiaddr = "/ip6/2001:4860:4860::8888/tcp/6884".parse().unwrap();
        assert!(is_routable_multiaddr(&addr));
    }

    #[test]
    fn test_rejects_no_ip() {
        let addr: Multiaddr = "/tcp/6884".parse().unwrap();
        assert!(!is_routable_multiaddr(&addr));
    }

    #[test]
    fn test_rejects_shared_address_space() {
        let addr: Multiaddr = "/ip4/100.64.0.1/tcp/6884".parse().unwrap();
        assert!(!is_routable_multiaddr(&addr));
    }

    #[test]
    fn test_rejects_documentation_range() {
        let addr: Multiaddr = "/ip4/192.0.2.1/tcp/6884".parse().unwrap();
        assert!(!is_routable_multiaddr(&addr));
    }

    #[test]
    fn test_rejects_multicast() {
        let addr: Multiaddr = "/ip4/224.0.0.1/tcp/6884".parse().unwrap();
        assert!(!is_routable_multiaddr(&addr));
    }

    #[test]
    fn test_rejects_reserved() {
        let addr: Multiaddr = "/ip4/240.0.0.1/tcp/6884".parse().unwrap();
        assert!(!is_routable_multiaddr(&addr));
    }

    #[test]
    fn test_rejects_benchmarking() {
        let addr: Multiaddr = "/ip4/198.18.0.1/tcp/6884".parse().unwrap();
        assert!(!is_routable_multiaddr(&addr));
    }

    #[test]
    fn test_extract_listen_port_from_valid_multiaddr() {
        assert_eq!(extract_listen_port("/ip4/0.0.0.0/tcp/6884"), Some(6884));
    }

    #[test]
    fn test_extract_listen_port_from_ipv6() {
        assert_eq!(extract_listen_port("/ip6/::0/tcp/9999"), Some(9999));
    }

    #[test]
    fn test_extract_listen_port_returns_none_for_loopback() {
        assert_eq!(extract_listen_port("/ip4/127.0.0.1/tcp/6884"), None);
        assert_eq!(extract_listen_port("/ip6/::1/tcp/6884"), None);
    }

    #[test]
    fn test_extract_listen_port_returns_none_for_no_tcp() {
        assert_eq!(extract_listen_port("/ip4/0.0.0.0/udp/6884"), None);
    }

    #[test]
    fn test_extract_listen_port_returns_none_for_invalid() {
        assert_eq!(extract_listen_port("not-a-multiaddr"), None);
    }

    #[test]
    fn test_extract_listen_port_returns_none_for_ephemeral() {
        assert_eq!(extract_listen_port("/ip4/0.0.0.0/tcp/0"), None);
    }

    #[test]
    fn test_extract_tcp_port_from_resolved_address() {
        let addr: Multiaddr = "/ip4/127.0.0.1/tcp/45678".parse().unwrap();
        assert_eq!(extract_tcp_port(&addr), Some(45678));
    }

    #[test]
    fn test_extract_tcp_port_returns_none_for_zero() {
        let addr: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
        assert_eq!(extract_tcp_port(&addr), None);
    }

    #[test]
    fn test_build_external_address_replaces_port() {
        let observed: Multiaddr = "/ip4/8.8.8.8/tcp/54321".parse().unwrap();
        let result = build_external_address(&observed, 6884);
        let expected: Multiaddr = "/ip4/8.8.8.8/tcp/6884".parse().unwrap();
        assert_eq!(result, Some(expected));
    }

    #[test]
    fn test_build_external_address_with_ipv6() {
        let observed: Multiaddr = "/ip6/2001:4860:4860::8888/tcp/54321".parse().unwrap();
        let result = build_external_address(&observed, 6884);
        let expected: Multiaddr = "/ip6/2001:4860:4860::8888/tcp/6884".parse().unwrap();
        assert_eq!(result, Some(expected));
    }

    #[test]
    fn test_build_external_address_rejects_private() {
        let observed: Multiaddr = "/ip4/192.168.1.1/tcp/54321".parse().unwrap();
        assert_eq!(build_external_address(&observed, 6884), None);
    }

    #[test]
    fn test_build_external_address_rejects_loopback() {
        let observed: Multiaddr = "/ip4/127.0.0.1/tcp/54321".parse().unwrap();
        assert_eq!(build_external_address(&observed, 6884), None);
    }

    #[test]
    fn test_rejects_6to4_relay_anycast() {
        let addr: Multiaddr = "/ip4/192.88.99.1/tcp/6884".parse().unwrap();
        assert!(!is_routable_multiaddr(&addr));
    }

    #[test]
    fn test_nat64_prefix_requires_zero_middle_segments() {
        // 64:ff9b::1:7f00:1 is outside 64:ff9b::/96. Without the zero check on
        // the middle segments it would be read as NAT64 for 127.0.0.1 and
        // rejected.
        let address: Ipv6Addr = "64:ff9b::1:7f00:1".parse().unwrap();
        assert!(is_ipv6_global(&address));
    }

    proptest! {
        #[test]
        fn prop_rejects_ipv4_this_network_range(host_bits in any::<u32>()) {
            let address = Ipv4Addr::from_bits(host_bits & (u32::MAX >> 8));
            prop_assert!(!is_ipv4_global(&address));
        }

        #[test]
        fn prop_rejects_ipv4_private_10_range(host_bits in any::<u32>()) {
            let address = Ipv4Addr::from_bits((10u32 << 24) | (host_bits & (u32::MAX >> 8)));
            prop_assert!(!is_ipv4_global(&address));
        }

        #[test]
        fn prop_rejects_ipv4_shared_address_space_range(host_bits in any::<u32>()) {
            let address = Ipv4Addr::from_bits(
                (100u32 << 24) | (64u32 << 16) | (host_bits & (u32::MAX >> 10)),
            );
            prop_assert!(!is_ipv4_global(&address));
        }

        #[test]
        fn prop_rejects_ipv4_loopback_range(host_bits in any::<u32>()) {
            let address = Ipv4Addr::from_bits((127u32 << 24) | (host_bits & (u32::MAX >> 8)));
            prop_assert!(!is_ipv4_global(&address));
        }

        #[test]
        fn prop_rejects_ipv4_link_local_range(host_bits in any::<u32>()) {
            let address = Ipv4Addr::from_bits(
                (169u32 << 24) | (254u32 << 16) | (host_bits & (u32::MAX >> 16)),
            );
            prop_assert!(!is_ipv4_global(&address));
        }

        #[test]
        fn prop_rejects_ipv4_private_172_range(host_bits in any::<u32>()) {
            let address = Ipv4Addr::from_bits(
                (172u32 << 24) | (16u32 << 16) | (host_bits & (u32::MAX >> 12)),
            );
            prop_assert!(!is_ipv4_global(&address));
        }

        #[test]
        fn prop_rejects_ipv4_ietf_protocol_range(host_bits in any::<u32>()) {
            let address = Ipv4Addr::from_bits((192u32 << 24) | (host_bits & (u32::MAX >> 24)));
            prop_assert!(!is_ipv4_global(&address));
        }

        #[test]
        fn prop_rejects_ipv4_documentation_192_range(host_bits in any::<u32>()) {
            let address = Ipv4Addr::from_bits(
                (192u32 << 24) | (2u32 << 8) | (host_bits & (u32::MAX >> 24)),
            );
            prop_assert!(!is_ipv4_global(&address));
        }

        #[test]
        fn prop_rejects_ipv4_6to4_relay_anycast_range(host_bits in any::<u32>()) {
            let address = Ipv4Addr::from_bits(
                (192u32 << 24) | (88u32 << 16) | (99u32 << 8) | (host_bits & (u32::MAX >> 24)),
            );
            prop_assert!(!is_ipv4_global(&address));
        }

        #[test]
        fn prop_rejects_ipv4_private_192_range(host_bits in any::<u32>()) {
            let address = Ipv4Addr::from_bits(
                (192u32 << 24) | (168u32 << 16) | (host_bits & (u32::MAX >> 16)),
            );
            prop_assert!(!is_ipv4_global(&address));
        }

        #[test]
        fn prop_rejects_ipv4_benchmarking_range(host_bits in any::<u32>()) {
            let address = Ipv4Addr::from_bits(
                (198u32 << 24) | (18u32 << 16) | (host_bits & (u32::MAX >> 15)),
            );
            prop_assert!(!is_ipv4_global(&address));
        }

        #[test]
        fn prop_rejects_ipv4_documentation_198_range(host_bits in any::<u32>()) {
            let address = Ipv4Addr::from_bits(
                (198u32 << 24) | (51u32 << 16) | (100u32 << 8) | (host_bits & (u32::MAX >> 24)),
            );
            prop_assert!(!is_ipv4_global(&address));
        }

        #[test]
        fn prop_rejects_ipv4_documentation_203_range(host_bits in any::<u32>()) {
            let address = Ipv4Addr::from_bits(
                (203u32 << 24) | (113u32 << 8) | (host_bits & (u32::MAX >> 24)),
            );
            prop_assert!(!is_ipv4_global(&address));
        }

        #[test]
        fn prop_rejects_ipv4_multicast_range(host_bits in any::<u32>()) {
            let address = Ipv4Addr::from_bits((224u32 << 24) | (host_bits & (u32::MAX >> 4)));
            prop_assert!(!is_ipv4_global(&address));
        }

        #[test]
        fn prop_rejects_ipv4_reserved_range(host_bits in any::<u32>()) {
            let address = Ipv4Addr::from_bits((240u32 << 24) | (host_bits & (u32::MAX >> 4)));
            prop_assert!(!is_ipv4_global(&address));
        }

        #[test]
        fn prop_rejects_ipv6_link_local_range(host_bits in any::<u128>()) {
            let address = Ipv6Addr::from_bits((0xFE80u128 << 112) | (host_bits & (u128::MAX >> 10)));
            prop_assert!(!is_ipv6_global(&address));
        }

        #[test]
        fn prop_rejects_ipv6_site_local_range(host_bits in any::<u128>()) {
            let address = Ipv6Addr::from_bits((0xFEC0u128 << 112) | (host_bits & (u128::MAX >> 10)));
            prop_assert!(!is_ipv6_global(&address));
        }

        #[test]
        fn prop_rejects_ipv6_unique_local_range(host_bits in any::<u128>()) {
            let address = Ipv6Addr::from_bits((0xFC00u128 << 112) | (host_bits & (u128::MAX >> 7)));
            prop_assert!(!is_ipv6_global(&address));
        }

        #[test]
        fn prop_rejects_ipv6_documentation_2001_range(host_bits in any::<u128>()) {
            let address = Ipv6Addr::from_bits(
                (0x2001_0DB8u128 << 96) | (host_bits & (u128::MAX >> 32)),
            );
            prop_assert!(!is_ipv6_global(&address));
        }

        #[test]
        fn prop_rejects_ipv6_documentation_3fff_range(host_bits in any::<u128>()) {
            let address = Ipv6Addr::from_bits((0x3FFF0u128 << 108) | (host_bits & (u128::MAX >> 20)));
            prop_assert!(!is_ipv6_global(&address));
        }

        #[test]
        fn prop_rejects_ipv6_benchmarking_range(host_bits in any::<u128>()) {
            let address = Ipv6Addr::from_bits(
                (0x2001_0002_0000u128 << 80) | (host_bits & (u128::MAX >> 48)),
            );
            prop_assert!(!is_ipv6_global(&address));
        }

        #[test]
        fn prop_rejects_ipv6_orchid_range(host_bits in any::<u128>()) {
            let address = Ipv6Addr::from_bits((0x2001001u128 << 100) | (host_bits & (u128::MAX >> 28)));
            prop_assert!(!is_ipv6_global(&address));
        }

        #[test]
        fn prop_rejects_ipv6_orchid_v2_range(host_bits in any::<u128>()) {
            let address = Ipv6Addr::from_bits((0x2001002u128 << 100) | (host_bits & (u128::MAX >> 28)));
            prop_assert!(!is_ipv6_global(&address));
        }

        #[test]
        fn prop_rejects_ipv6_local_use_nat64_range(host_bits in any::<u128>()) {
            let address = Ipv6Addr::from_bits(
                (0x0064_FF9B_0001u128 << 80) | (host_bits & (u128::MAX >> 48)),
            );
            prop_assert!(!is_ipv6_global(&address));
        }

        #[test]
        fn prop_rejects_ipv6_discard_only_range(host_bits in any::<u128>()) {
            let address = Ipv6Addr::from_bits(
                (0x0100_0000_0000_0000u128 << 64) | (host_bits & (u128::MAX >> 64)),
            );
            prop_assert!(!is_ipv6_global(&address));
        }

        #[test]
        fn prop_rejects_ipv6_ipv4_mapped_range(host_bits in any::<u128>()) {
            let address = Ipv6Addr::from_bits((0xFFFFu128 << 32) | (host_bits & (u128::MAX >> 96)));
            prop_assert!(!is_ipv6_global(&address));
        }

        #[test]
        fn prop_rejects_ipv6_ipv4_compatible_range(host_bits in any::<u128>()) {
            let address = Ipv6Addr::from_bits(host_bits & (u128::MAX >> 96));
            prop_assert!(!is_ipv6_global(&address));
        }

        #[test]
        fn prop_rejects_ipv6_multicast_range(host_bits in any::<u128>()) {
            let address = Ipv6Addr::from_bits((0xFF00u128 << 112) | (host_bits & (u128::MAX >> 8)));
            prop_assert!(!is_ipv6_global(&address));
        }

        #[test]
        fn prop_6to4_matches_embedded_ipv4(embedded_ipv4 in any::<Ipv4Addr>()) {
            let embedded_bits = u32::from(embedded_ipv4);
            let address = Ipv6Addr::new(
                0x2002,
                (embedded_bits >> 16) as u16,
                embedded_bits as u16,
                0x1234, 0x1234, 0x1234, 0x1234, 0x1234,
            );
            prop_assert_eq!(is_ipv6_global(&address), is_ipv4_global(&embedded_ipv4));
        }

        #[test]
        fn prop_teredo_matches_embedded_ipv4(embedded_ipv4 in any::<Ipv4Addr>()) {
            let obfuscated_bits = u32::from(embedded_ipv4) ^ 0xFFFF_FFFF;
            let address = Ipv6Addr::new(
                0x2001, 0, 0x1234, 0x1234, 0x1234, 0x1234,
                (obfuscated_bits >> 16) as u16,
                obfuscated_bits as u16,
            );
            prop_assert_eq!(is_ipv6_global(&address), is_ipv4_global(&embedded_ipv4));
        }

        #[test]
        fn prop_nat64_matches_embedded_ipv4(embedded_ipv4 in any::<Ipv4Addr>()) {
            let embedded_bits = u32::from(embedded_ipv4);
            let address = Ipv6Addr::new(
                0x0064, 0xFF9B, 0, 0, 0, 0,
                (embedded_bits >> 16) as u16,
                embedded_bits as u16,
            );
            prop_assert_eq!(is_ipv6_global(&address), is_ipv4_global(&embedded_ipv4));
        }
    }
}
