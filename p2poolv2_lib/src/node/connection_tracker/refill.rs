// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::ConnectionTracker;
use crate::config::NetworkConfig;
use crate::node::{address_filter, dial_filter};
use libp2p::kad::{self, store::MemoryStore};
use libp2p::multiaddr::Protocol;
use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};
use libp2p::{Multiaddr, PeerId};
use std::collections::HashSet;

/// Configured peers are additional to this target.
const DISCOVERED_OUTBOUND_TARGET: usize = 8;

pub(crate) struct OutboundRefill {
    limit: u32,
    last_tried: Option<PeerId>,
}

impl OutboundRefill {
    /// Manual-only configurations and zero connection limits disable refill.
    pub(crate) fn new(config: &NetworkConfig) -> Option<Self> {
        (config.dns_seed
            && config.max_pending_outgoing > 0
            && config.max_established_per_peer > 0
            && config.max_established_outgoing > 0)
            .then_some(Self {
                limit: config.max_established_outgoing,
                last_tried: None,
            })
    }

    /// Plan at most one dial, leaving room for every disconnected manual
    /// address and waiting for all earlier outbound attempts to finish.
    pub(crate) fn next_dial(
        &mut self,
        tracker: &ConnectionTracker,
        routing: &mut kad::Behaviour<MemoryStore>,
        established: u32,
        pending: u32,
    ) -> Option<DialOpts> {
        if pending != 0 || established >= self.limit {
            return None;
        }
        let mut manual = HashSet::with_capacity(tracker.dial_peer_ids.len());
        let mut reserved = 0;
        for (address, learned) in &tracker.dial_peer_ids {
            let configured = learned.or_else(|| match address.iter().last() {
                Some(Protocol::P2p(peer)) => Some(peer),
                _ => None,
            });
            if let Some(peer) = configured {
                manual.insert(peer);
            }
            if learned
                .as_ref()
                .is_none_or(|peer| !tracker.connected_peers.contains_key(peer))
            {
                reserved += 1;
                if reserved >= self.limit - established {
                    return None;
                }
            }
        }
        let discovered = tracker
            .connected_peers
            .iter()
            .filter(|(peer, info)| !info.outbound_connections.is_empty() && !manual.contains(*peer))
            .take(DISCOVERED_OUTBOUND_TARGET)
            .count();
        if discovered >= DISCOVERED_OUTBOUND_TARGET {
            return None;
        }

        let (peer, address) = self.next_candidate(tracker, routing, &manual)?;
        self.last_tried = Some(peer);
        Some(
            DialOpts::peer_id(peer)
                .condition(PeerCondition::DisconnectedAndNotDialing)
                .addresses(vec![address])
                .build(),
        )
    }

    /// Rotate through the known peers so a failed dial cannot monopolize
    /// the next tick. Keep only the best candidate during the walk.
    fn next_candidate(
        &self,
        tracker: &ConnectionTracker,
        routing: &mut kad::Behaviour<MemoryStore>,
        manual: &HashSet<PeerId>,
    ) -> Option<(PeerId, Multiaddr)> {
        let unavailable: HashSet<_> = tracker
            .dial_peer_ids
            .keys()
            .chain(tracker.connected_peers.values().map(|peer| &peer.address))
            .cloned()
            .map(dial_filter::without_p2p_suffix)
            .collect();

        let mut selected = None;
        for bucket in routing.kbuckets() {
            for entry in bucket.iter() {
                let peer = *entry.node.key.preimage();
                let rank = (
                    self.last_tried.is_some_and(|previous| peer <= previous),
                    peer,
                );
                if !tracker.connected_peers.contains_key(&peer)
                    && !manual.contains(&peer)
                    && selected.as_ref().is_none_or(|(best, _)| rank < *best)
                    && let Some(address) = entry
                        .node
                        .value
                        .iter()
                        .find(|address| usable_address(peer, address, tracker, &unavailable))
                {
                    selected = Some((rank, address.clone()));
                }
            }
        }
        selected.map(|((_, peer), address)| (peer, address))
    }
}

/// Kademlia stores peer-qualified addresses. Admit only direct, routable
/// TCP endpoints for that peer, with no DNS or relay components.
fn usable_address(
    peer: PeerId,
    address: &Multiaddr,
    tracker: &ConnectionTracker,
    unavailable: &HashSet<Multiaddr>,
) -> bool {
    let mut parts = address.iter();
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(Protocol::Ip4(_) | Protocol::Ip6(_)), Some(Protocol::Tcp(1..)), Some(Protocol::P2p(id)), None) if id == peer
    ) && address_filter::is_routable_multiaddr(address)
        && dial_filter::is_not_blocked(address, &tracker.blocked_ips)
        && !unavailable.contains(&dial_filter::without_p2p_suffix(address.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::connection_tracker::BlockedIps;
    use libp2p::core::transport::PortUse;
    use libp2p::core::{ConnectedPoint, Endpoint};
    use libp2p::swarm::ConnectionId;
    use std::array;

    #[test]
    fn test_refill_cannot_dial_a_configured_peer_id_at_an_alternate_address() {
        let mut refill = OutboundRefill::new(&NetworkConfig::default()).unwrap();
        let peer = PeerId::random();
        let configured = format!("/ip4/1.2.3.4/tcp/46884/p2p/{peer}")
            .parse()
            .unwrap();
        let tracker = ConnectionTracker::new(BlockedIps::default()).with_dial_peers([&configured]);
        let local = PeerId::random();
        let mut routing = kad::Behaviour::new(local, MemoryStore::new(local));
        routing.add_address(&peer, "/ip4/5.6.7.8/tcp/46884".parse().unwrap());

        assert!(refill.next_dial(&tracker, &mut routing, 0, 0).is_none());
    }

    #[test]
    fn test_refill_stays_disabled_when_pending_outgoing_is_zero() {
        let config = NetworkConfig {
            max_pending_outgoing: 0,
            ..NetworkConfig::default()
        };
        assert!(OutboundRefill::new(&config).is_none());
    }

    #[test]
    fn test_refill_stays_disabled_when_per_peer_limit_is_zero() {
        let config = NetworkConfig {
            max_established_per_peer: 0,
            ..NetworkConfig::default()
        };
        assert!(OutboundRefill::new(&config).is_none());
    }

    #[test]
    fn test_refill_skips_connected_peer_and_its_known_address_under_another_id() {
        let mut refill = OutboundRefill::new(&NetworkConfig::default()).unwrap();
        let mut tracker = ConnectionTracker::new(BlockedIps::default());
        let peer = PeerId::random();
        let active: Multiaddr = "/ip4/1.2.3.4/tcp/46884".parse().unwrap();
        tracker.handle_established(
            peer,
            &ConnectedPoint::Listener {
                local_addr: "/memory/1".parse().unwrap(),
                send_back_addr: active.clone(),
            },
        );
        let local = PeerId::random();
        let mut routing = kad::Behaviour::new(local, MemoryStore::new(local));
        routing.add_address(&peer, "/ip4/5.6.7.8/tcp/46884".parse().unwrap());
        routing.add_address(&PeerId::random(), active);

        assert!(refill.next_dial(&tracker, &mut routing, 0, 0).is_none());
    }

    #[test]
    fn test_refill_waits_for_pending_dials_and_reserves_missing_manual_slots() {
        let config = NetworkConfig {
            max_established_outgoing: 2,
            ..NetworkConfig::default()
        };
        let mut refill = OutboundRefill::new(&config).unwrap();
        let manual = "/ip4/1.2.3.4/tcp/46884".parse().unwrap();
        let tracker = ConnectionTracker::new(BlockedIps::default()).with_dial_peers([&manual]);
        let local = PeerId::random();
        let peer = PeerId::random();
        let mut routing = kad::Behaviour::new(local, MemoryStore::new(local));
        routing.add_address(&peer, "/ip4/5.6.7.8/tcp/46884".parse().unwrap());

        assert!(refill.next_dial(&tracker, &mut routing, 0, 1).is_none());
        assert!(refill.next_dial(&tracker, &mut routing, 2, 0).is_none());
        assert!(refill.next_dial(&tracker, &mut routing, 1, 0).is_none());
        assert!(refill.next_dial(&tracker, &mut routing, 0, 0).is_some());
    }

    #[test]
    fn test_refill_skips_unusable_and_configured_addresses_and_rotates_candidates() {
        let mut refill = OutboundRefill::new(&NetworkConfig::default()).unwrap();
        let manual: Multiaddr = "/ip4/1.2.3.4/tcp/46884".parse().unwrap();
        let mut tracker = ConnectionTracker::new(BlockedIps::default()).with_dial_peers([&manual]);
        tracker.block_ip("4.3.2.1".parse().unwrap());
        let local = PeerId::random();
        let mut routing = kad::Behaviour::new(local, MemoryStore::new(local));
        routing.add_address(&PeerId::random(), manual);
        routing.add_address(&PeerId::random(), "/ip4/4.3.2.1/tcp/46884".parse().unwrap());
        routing.add_address(
            &PeerId::random(),
            "/ip4/127.0.0.1/tcp/46884".parse().unwrap(),
        );
        routing.add_address(
            &PeerId::random(),
            "/dns/example.invalid/tcp/46884".parse().unwrap(),
        );
        routing.add_address(&PeerId::random(), "/ip4/5.6.7.8/tcp/0".parse().unwrap());
        routing.add_address(&local, "/ip4/5.6.7.8/tcp/46884".parse().unwrap());
        assert!(refill.next_dial(&tracker, &mut routing, 0, 0).is_none());

        let first = PeerId::random();
        let second = PeerId::random();
        routing.add_address(&first, "/ip4/5.6.7.8/tcp/46884".parse().unwrap());
        routing.add_address(&second, "/ip4/5.6.7.9/tcp/46884".parse().unwrap());
        let attempt = refill.next_dial(&tracker, &mut routing, 0, 0).unwrap();
        let retry = refill.next_dial(&tracker, &mut routing, 0, 0).unwrap();
        assert_eq!(attempt.get_peer_id(), Some(first.min(second)));
        assert_eq!(retry.get_peer_id(), Some(first.max(second)));
    }

    #[test]
    fn test_refill_replaces_eighth_discovered_peer_in_addition_to_manual_peer() {
        let mut refill = OutboundRefill::new(&NetworkConfig::default()).unwrap();
        let manual: Multiaddr = "/ip4/1.2.3.4/tcp/46884".parse().unwrap();
        let mut tracker = ConnectionTracker::new(BlockedIps::default()).with_dial_peers([&manual]);
        let configured_peer = PeerId::random();
        tracker.handle_established(
            configured_peer,
            &ConnectedPoint::Dialer {
                address: manual,
                role_override: Endpoint::Dialer,
                port_use: PortUse::New,
            },
        );
        tracker.record_outbound_connection(&configured_peer, ConnectionId::new_unchecked(1));
        let local = PeerId::random();
        let replacement = PeerId::random();
        let mut routing = kad::Behaviour::new(local, MemoryStore::new(local));
        routing.add_address(&replacement, "/ip4/5.6.7.8/tcp/46884".parse().unwrap());

        let discovered: [PeerId; 8] = array::from_fn(|index| {
            let peer = PeerId::random();
            tracker.handle_established(
                peer,
                &ConnectedPoint::Dialer {
                    address: format!("/ip4/192.0.2.{index}/tcp/46884").parse().unwrap(),
                    role_override: Endpoint::Dialer,
                    port_use: PortUse::New,
                },
            );
            tracker.record_outbound_connection(&peer, ConnectionId::new_unchecked(index + 2));
            peer
        });
        assert!(refill.next_dial(&tracker, &mut routing, 9, 0).is_none());
        tracker.handle_closed(&discovered[7], ConnectionId::new_unchecked(9), 0);
        assert_eq!(tracker.outbound_peer_count(), 8);
        let dial = refill.next_dial(&tracker, &mut routing, 8, 0).unwrap();
        assert_eq!(dial.get_peer_id(), Some(replacement));
    }
}
