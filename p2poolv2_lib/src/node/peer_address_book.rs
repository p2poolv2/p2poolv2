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
        });
        if history.open_connections == 0
            && let Some((closed, reason)) = history.last_disconnected
        {
            self.disconnected.remove(&(closed, address));
            debug!(
                first_seen_secs_ago = now.duration_since(history.first_connected).as_secs(),
                last_connected_secs_ago = now.duration_since(history.last_connected).as_secs(),
                disconnected_secs_ago = now.duration_since(closed).as_secs(),
                last_disconnect = %reason,
                "Reconnected to a previously seen address"
            );
        }
        history.open_connections += 1;
        history.last_connected = now;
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
