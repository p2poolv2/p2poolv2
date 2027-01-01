// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Local observations about transport addresses. An address can serve
//! multiple peers, so a reconnect says nothing about peer identity.

use libp2p::swarm::ConnectionId;
use std::collections::{BTreeSet, HashMap, hash_map::Entry};
use std::fmt;
use std::io::ErrorKind;
use std::net::IpAddr;
use std::time::Instant;
use tracing::debug;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DisconnectReason {
    Active,
    KeepAliveTimeout,
    Io(ErrorKind),
}

impl fmt::Display for DisconnectReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Active => formatter.write_str("active close"),
            Self::KeepAliveTimeout => formatter.write_str("keep-alive timeout"),
            Self::Io(kind) => write!(formatter, "I/O error: {kind:?}"),
        }
    }
}

struct AddressHistory {
    open_connections: usize,
    first_connected: Instant,
    last_connected: Instant,
    last_disconnected: Option<(Instant, DisconnectReason)>,
    last_invalid_block_disconnect: Option<Instant>,
}

/// Live entries are bounded by the swarm's established connection limits.
/// Retain only the most recently disconnected addresses beyond that.
#[derive(Default)]
pub(super) struct PeerAddressBook<const MAX_DISCONNECTED: usize = 1024> {
    connections: HashMap<ConnectionId, IpAddr>,
    addresses: HashMap<IpAddr, AddressHistory>,
    disconnected: BTreeSet<(Instant, IpAddr)>,
}

impl<const MAX_DISCONNECTED: usize> PeerAddressBook<MAX_DISCONNECTED> {
    /// Record an accepted transport connection. Skip unresolved addresses
    /// and loopback, which can represent many peers behind a local proxy.
    pub(super) fn connected(&mut self, connection: ConnectionId, ip: Option<IpAddr>, now: Instant) {
        let Some(ip) = ip else { return };
        let address = ip.to_canonical();
        if address.is_loopback() {
            return;
        }
        let Entry::Vacant(slot) = self.connections.entry(connection) else {
            return;
        };
        slot.insert(address);

        let history = self.addresses.entry(address).or_insert(AddressHistory {
            open_connections: 0,
            first_connected: now,
            last_connected: now,
            last_disconnected: None,
            last_invalid_block_disconnect: None,
        });
        if history.open_connections == 0
            && let Some((closed, reason)) = history.last_disconnected
        {
            self.disconnected.remove(&(closed, address));
            let invalid_block_disconnect_secs_ago = history
                .last_invalid_block_disconnect
                .map(|time| now.duration_since(time).as_secs());
            debug!(
                first_seen_secs_ago = now.duration_since(history.first_connected).as_secs(),
                last_connected_secs_ago = now.duration_since(history.last_connected).as_secs(),
                disconnected_secs_ago = now.duration_since(closed).as_secs(),
                last_disconnect = %reason,
                ?invalid_block_disconnect_secs_ago,
                "Reconnected to a previously seen address"
            );
        }
        history.open_connections += 1;
        history.last_connected = now;
    }

    /// Remember the decision separately from the last transport close.
    /// A delayed response for a closed link must never implicate its replacement.
    pub(super) fn record_invalid_block_disconnect(
        &mut self,
        connection: ConnectionId,
        now: Instant,
    ) {
        if let Some(address) = self.connections.get(&connection)
            && let Some(history) = self.addresses.get_mut(address)
        {
            history.last_invalid_block_disconnect = Some(now);
        }
    }

    /// Only the final accepted connection going away takes an address offline.
    pub(super) fn closed(
        &mut self,
        connection: ConnectionId,
        reason: DisconnectReason,
        now: Instant,
    ) {
        let Some(address) = self.connections.remove(&connection) else {
            return;
        };
        let Some(history) = self.addresses.get_mut(&address) else {
            return;
        };
        history.open_connections -= 1;
        if history.open_connections == 0 {
            history.last_disconnected = Some((now, reason));
            self.disconnected.insert((now, address));
            if self.disconnected.len() > MAX_DISCONNECTED
                && let Some((_, expired)) = self.disconnected.pop_first()
            {
                self.addresses.remove(&expired);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn shared_address_stays_online_until_the_last_distinct_link_closes() {
        let mut book = PeerAddressBook::<1>::default();
        let address = "192.0.2.1".parse().unwrap();
        let mapped = "::ffff:192.0.2.1".parse().unwrap();
        let first = ConnectionId::new_unchecked(1);
        let second = ConnectionId::new_unchecked(2);
        let start = Instant::now();
        let later = start + Duration::from_secs(1);
        book.connected(first, Some(address), start);
        book.connected(second, Some(mapped), later);
        book.connected(second, Some(mapped), later);
        book.closed(first, DisconnectReason::Active, later);
        book.closed(first, DisconnectReason::Active, later);

        assert_eq!(book.addresses.len(), 1);
        assert_eq!(book.addresses[&address].open_connections, 1);
        assert!(book.addresses[&address].last_disconnected.is_none());
        assert!(book.disconnected.is_empty());

        let reason = DisconnectReason::Io(ErrorKind::ConnectionReset);
        book.closed(second, reason, later);
        assert!(book.connections.is_empty());
        assert_eq!(
            book.addresses[&address].last_disconnected,
            Some((later, reason))
        );

        let reconnect = later + Duration::from_secs(2);
        book.connected(ConnectionId::new_unchecked(3), Some(address), reconnect);
        assert!(book.disconnected.is_empty());
        assert_eq!(book.addresses[&address].first_connected, start);
        assert_eq!(book.addresses[&address].last_connected, reconnect);
        assert_eq!(
            book.addresses[&address].last_disconnected,
            Some((later, reason))
        );
    }

    #[test]
    fn invalid_block_decision_survives_a_sibling_close_and_spares_other_addresses() {
        let mut book = PeerAddressBook::<2>::default();
        let address = "192.0.2.1".parse().unwrap();
        let other = "2001:db8::1".parse().unwrap();
        let sender = ConnectionId::new_unchecked(1);
        let sibling = ConnectionId::new_unchecked(2);
        let independent = ConnectionId::new_unchecked(3);
        let start = Instant::now();
        book.connected(sender, Some(address), start);
        book.connected(sibling, Some(address), start);
        book.connected(independent, Some(other), start);

        book.record_invalid_block_disconnect(sender, start);
        book.closed(sender, DisconnectReason::Active, start);
        assert_eq!(book.addresses[&address].open_connections, 1);
        assert!(book.addresses[&address].last_disconnected.is_none());
        assert!(
            book.addresses[&other]
                .last_invalid_block_disconnect
                .is_none()
        );

        let later = start + Duration::from_secs(2);
        book.closed(sibling, DisconnectReason::KeepAliveTimeout, later);
        let history = &book.addresses[&address];
        assert_eq!(history.last_invalid_block_disconnect, Some(start));
        assert_eq!(
            history.last_disconnected,
            Some((later, DisconnectReason::KeepAliveTimeout))
        );
    }

    #[test]
    fn late_decision_cannot_mark_a_replacement_connection() {
        let mut book = PeerAddressBook::<1>::default();
        let address = "192.0.2.1".parse().unwrap();
        let old = ConnectionId::new_unchecked(1);
        let replacement = ConnectionId::new_unchecked(2);
        let start = Instant::now();
        book.connected(old, Some(address), start);
        book.closed(old, DisconnectReason::Active, start);
        book.connected(replacement, Some(address), start);

        book.record_invalid_block_disconnect(old, start + Duration::from_secs(1));
        assert!(
            book.addresses[&address]
                .last_invalid_block_disconnect
                .is_none()
        );
        assert_eq!(book.connections.get(&replacement), Some(&address));
    }

    #[test]
    fn eviction_drops_only_the_oldest_offline_address() {
        let mut book = PeerAddressBook::<1>::default();
        let active = "2001:db8::1".parse().unwrap();
        let older = "2001:db8::2".parse().unwrap();
        let newer = "192.0.2.3".parse().unwrap();
        let first = ConnectionId::new_unchecked(1);
        let second = ConnectionId::new_unchecked(2);
        let third = ConnectionId::new_unchecked(3);
        let start = Instant::now();
        book.connected(first, Some(active), start);
        book.connected(second, Some(older), start);
        book.connected(third, Some(newer), start);
        book.closed(second, DisconnectReason::Active, start);
        book.closed(
            third,
            DisconnectReason::KeepAliveTimeout,
            start + Duration::from_secs(1),
        );

        assert_eq!(book.addresses.len(), 2);
        assert!(book.addresses.contains_key(&active));
        assert!(book.addresses.contains_key(&newer));
        assert!(!book.addresses.contains_key(&older));
        assert_eq!(book.disconnected.len(), 1);
    }

    #[test]
    fn unresolved_and_local_proxy_addresses_leave_no_history() {
        let mut book = PeerAddressBook::<1>::default();
        let start = Instant::now();
        book.connected(ConnectionId::new_unchecked(1), None, start);
        book.connected(
            ConnectionId::new_unchecked(2),
            Some("::1".parse().unwrap()),
            start,
        );
        book.connected(
            ConnectionId::new_unchecked(3),
            Some("::ffff:127.0.0.1".parse().unwrap()),
            start,
        );
        assert!(book.addresses.is_empty());
        assert!(book.connections.is_empty());
    }
}
