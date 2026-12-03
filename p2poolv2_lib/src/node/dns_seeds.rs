// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Built-in DNS seeds used to find the first peers when a node has none.
//! The node queries them once: at startup without dial_peers, or after
//! dial_peers had time to connect and none did.
//!
//! Like Bitcoin's chainparams, each network compiles in a list of seed
//! hostnames and the P2P port their nodes listen on. A seed's A/AAAA records
//! list the IPs of long-running nodes. Seeds only supply addresses to dial;
//! the noise handshake with the network protocol prologue still decides
//! whether a peer is on our network.

use super::{SwarmSend, address_filter};
use crate::config::Chain;
use futures::stream::{FuturesUnordered, StreamExt};
use hickory_resolver::TokioResolver;
use libp2p::Multiaddr;
use libp2p::multiaddr::Protocol;
use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tracing::{debug, info, warn};

/// Timeout for a single seed hostname lookup.
const DNS_SEED_LOOKUP_TIMEOUT_SECS: u64 = 10;

/// Time configured dial_peers get to connect before falling back to DNS
/// seeds.
const DNS_SEED_FALLBACK_DELAY_SECS: u64 = 10;

/// Maximum number of addresses taken from one seed, so a single seed
/// operator cannot fill every outbound connection slot.
const MAX_ADDRESSES_PER_SEED: usize = 16;

/// P2P port testnet4 nodes listen on.
const TESTNET4_P2P_PORT: u16 = 46884;

/// Seed hostnames for testnet4.
const TESTNET4_SEED_HOSTNAMES: &[&str] = &["seed.testnet4.p2poolv2.org"];

/// P2P port testnet5 nodes listen on. Differs from testnet4 so both can
/// run on one host.
const TESTNET5_P2P_PORT: u16 = 56886;

/// Seed hostnames for testnet5.
const TESTNET5_SEED_HOSTNAMES: &[&str] = &[
    "seed.testnet5.p2poolv2.org",
    "seed.p2pool.testnet5.roose.io",
];

/// The DNS seeds for one network and the port their nodes listen on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DnsSeeds {
    pub(crate) hostnames: &'static [&'static str],
    pub(crate) port: u16,
}

/// Returns the built-in DNS seeds for a chain, or None when the chain has
/// no seeds.
///
/// For use cases where people run multiple p2poolv2 networks for a
/// single bitcoin network, they should use dial_peers and set
/// dns_seed to false in their configs.
pub(crate) fn dns_seeds_for_network(chain: Chain) -> Option<DnsSeeds> {
    match chain {
        Chain::Testnet4 => Some(DnsSeeds {
            hostnames: TESTNET4_SEED_HOSTNAMES,
            port: TESTNET4_P2P_PORT,
        }),
        Chain::Testnet5 => Some(DnsSeeds {
            hostnames: TESTNET5_SEED_HOSTNAMES,
            port: TESTNET5_P2P_PORT,
        }),
        _ => None,
    }
}

/// How long to wait before querying DNS seeds. Without dial_peers the seeds
/// are the only way to find the network, so they are queried at once.
/// Otherwise dial_peers get DNS_SEED_FALLBACK_DELAY_SECS to connect and the
/// seeds are only a fallback, as in Bitcoin Core.
pub(crate) fn dns_seed_delay(dial_peers_configured: bool) -> Duration {
    if dial_peers_configured {
        Duration::from_secs(DNS_SEED_FALLBACK_DELAY_SECS)
    } else {
        Duration::ZERO
    }
}

/// Spawns a short-lived task that resolves every seed in parallel and asks
/// the node actor to dial each unique address as soon as its seed finishes.
/// DNS lookups never run on the actor loop; if the actor has stopped, the
/// task exits early and cancels remaining lookups.
///
/// Seeds are resolved with the same hickory resolver, configured from
/// /etc/resolv.conf, that the libp2p DNS transport uses for `/dns`
/// dial_peers, so both agree on how names resolve. Hickory lookups are
/// async, so a timed-out or cancelled lookup leaves no blocking thread
/// behind. When the system DNS configuration cannot be loaded, the node
/// warns and skips the seeds, as `/dns` dials also fail then.
pub(crate) fn spawn_dns_seed_dials<C: Send + 'static>(
    seeds: DnsSeeds,
    swarm_tx: mpsc::Sender<SwarmSend<C>>,
) {
    tokio::spawn(async move {
        match TokioResolver::builder_tokio().and_then(|builder| builder.build()) {
            Ok(resolver) => {
                dial_dns_seeds_with(seeds, swarm_tx, |hostname, port| {
                    lookup_seed_addresses(&resolver, hostname, port)
                })
                .await;
            }
            Err(error) => {
                warn!("Skipping DNS seeds, cannot load system DNS configuration: {error}");
            }
        }
    });
}

/// Looks up the A and AAAA records of a seed hostname and pairs each IP
/// with the seed network's P2P `port`.
async fn lookup_seed_addresses(
    resolver: &TokioResolver,
    hostname: &str,
    port: u16,
) -> io::Result<impl Iterator<Item = SocketAddr>> {
    let lookup = resolver
        .lookup_ip(hostname)
        .await
        .map_err(io::Error::other)?;
    Ok(lookup
        .into_iter()
        .map(move |ip_address| SocketAddr::new(ip_address, port)))
}

/// Resolves every seed hostname in parallel using `lookup` and sends each
/// unique routable address to `swarm_tx` as its seed resolves, so a slow or
/// unresponsive seed does not delay dialing peers from faster seeds. Stops
/// without awaiting the remaining lookups once `swarm_tx` is closed.
///
/// Seeds are resolved here rather than dialed as `/dns` addresses through
/// the libp2p DNS transport: a `/dns` dial stops at the first IP that
/// connects, while a seed must yield every A record so the node can connect
/// to many peers.
async fn dial_dns_seeds_with<C, Lookup, LookupFuture, Resolved>(
    seeds: DnsSeeds,
    swarm_tx: mpsc::Sender<SwarmSend<C>>,
    lookup: Lookup,
) where
    Lookup: Fn(&'static str, u16) -> LookupFuture,
    LookupFuture: Future<Output = io::Result<Resolved>>,
    Resolved: Iterator<Item = SocketAddr>,
{
    let mut pending_lookups: FuturesUnordered<_> = seeds
        .hostnames
        .iter()
        .copied()
        .map(|hostname| resolve_dns_seed(hostname, lookup(hostname, seeds.port)))
        .collect();

    let mut queued_addresses =
        HashSet::with_capacity(seeds.hostnames.len() * MAX_ADDRESSES_PER_SEED);
    let mut channel_open = true;
    while channel_open && let Some(addresses) = pending_lookups.next().await {
        let mut new_addresses = addresses
            .into_iter()
            .filter(|address| queued_addresses.insert(address.clone()));
        while channel_open && let Some(address) = new_addresses.next() {
            channel_open = swarm_tx.send(SwarmSend::Dial(address)).await.is_ok();
        }
    }
    if channel_open {
        info!("Queued {} DNS seed dial requests", queued_addresses.len());
    } else {
        debug!("Node actor stopped before DNS seed dials were queued");
    }
}

/// Awaits the `lookup` for one seed hostname, giving up after
/// DNS_SEED_LOOKUP_TIMEOUT_SECS (dropping the lookup cancels it), and
/// returns at most MAX_ADDRESSES_PER_SEED routable addresses. Duplicates
/// are left to the caller, which deduplicates addresses across seeds.
async fn resolve_dns_seed(
    hostname: &str,
    lookup: impl Future<Output = io::Result<impl Iterator<Item = SocketAddr>>>,
) -> Vec<Multiaddr> {
    let timed_lookup = timeout(Duration::from_secs(DNS_SEED_LOOKUP_TIMEOUT_SECS), lookup);
    match timed_lookup.await {
        Ok(Ok(resolved)) => {
            let dial_addresses = seed_dial_addresses(resolved, MAX_ADDRESSES_PER_SEED);
            info!(
                "DNS seed {hostname} returned {} dialable addresses",
                dial_addresses.len()
            );
            dial_addresses
        }
        Ok(Err(error)) => {
            warn!("DNS seed {hostname} lookup failed: {error}");
            Vec::new()
        }
        Err(_) => {
            warn!("DNS seed {hostname} lookup timed out after {DNS_SEED_LOOKUP_TIMEOUT_SECS}s");
            Vec::new()
        }
    }
}

/// Converts resolved socket addresses to TCP multiaddrs, dropping
/// non-routable IPs and keeping at most `limit`.
fn seed_dial_addresses(resolved: impl Iterator<Item = SocketAddr>, limit: usize) -> Vec<Multiaddr> {
    resolved
        .map(socket_addr_to_multiaddr)
        .filter(address_filter::is_routable_multiaddr)
        .take(limit)
        .collect()
}

/// Maps a socket address to `/ip4/<ip>/tcp/<port>` or `/ip6/<ip>/tcp/<port>`.
fn socket_addr_to_multiaddr(address: SocketAddr) -> Multiaddr {
    Multiaddr::from(address.ip()).with(Protocol::Tcp(address.port()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::pending;
    use tokio::time::{Instant, sleep};

    #[test]
    fn socket_addr_to_multiaddr_ipv4() {
        let address: SocketAddr = "23.227.187.89:46884".parse().unwrap();
        let expected: Multiaddr = "/ip4/23.227.187.89/tcp/46884".parse().unwrap();
        assert_eq!(socket_addr_to_multiaddr(address), expected);
    }

    #[test]
    fn socket_addr_to_multiaddr_ipv6() {
        let address: SocketAddr = "[2606:4700::1111]:46884".parse().unwrap();
        let expected: Multiaddr = "/ip6/2606:4700::1111/tcp/46884".parse().unwrap();
        assert_eq!(socket_addr_to_multiaddr(address), expected);
    }

    #[test]
    fn seed_dial_addresses_drops_private_and_loopback() {
        let resolved: Vec<SocketAddr> = vec![
            "127.0.0.1:46884".parse().unwrap(),
            "192.168.1.10:46884".parse().unwrap(),
            "23.227.187.89:46884".parse().unwrap(),
        ];
        let expected: Multiaddr = "/ip4/23.227.187.89/tcp/46884".parse().unwrap();
        assert_eq!(
            seed_dial_addresses(resolved.into_iter(), MAX_ADDRESSES_PER_SEED),
            vec![expected]
        );
    }

    /// Non-routable addresses do not use up the limit.
    #[test]
    fn seed_dial_addresses_caps_routable_addresses_at_limit() {
        let resolved: Vec<SocketAddr> = vec![
            "127.0.0.1:46884".parse().unwrap(),
            "23.227.187.89:46884".parse().unwrap(),
            "23.227.187.90:46884".parse().unwrap(),
            "23.227.187.91:46884".parse().unwrap(),
        ];
        let first: Multiaddr = "/ip4/23.227.187.89/tcp/46884".parse().unwrap();
        let second: Multiaddr = "/ip4/23.227.187.90/tcp/46884".parse().unwrap();
        assert_eq!(
            seed_dial_addresses(resolved.into_iter(), 2),
            vec![first, second]
        );
    }

    #[test]
    fn dns_seed_delay_is_zero_without_dial_peers() {
        assert_eq!(dns_seed_delay(false), Duration::ZERO);
    }

    #[test]
    fn dns_seed_delay_waits_for_dial_peers() {
        assert_eq!(
            dns_seed_delay(true),
            Duration::from_secs(DNS_SEED_FALLBACK_DELAY_SECS)
        );
    }

    #[test]
    fn dns_seeds_for_network_testnet4_has_seeds() {
        let seeds = dns_seeds_for_network(Chain::Testnet4).unwrap();
        assert!(!seeds.hostnames.is_empty());
        assert_eq!(seeds.port, TESTNET4_P2P_PORT);
    }

    #[test]
    fn dns_seeds_for_network_signet_is_none() {
        assert_eq!(dns_seeds_for_network(Chain::Signet), None);
    }

    /// Testnet5 has its own share chain, so it uses its own seeds rather
    /// than testnet4's.
    #[test]
    fn dns_seeds_for_network_testnet5_has_its_own_seeds() {
        let seeds = dns_seeds_for_network(Chain::Testnet5).unwrap();
        assert_eq!(
            seeds.hostnames,
            &[
                "seed.testnet5.p2poolv2.org",
                "seed.p2pool.testnet5.roose.io"
            ]
        );
        assert_eq!(seeds.port, TESTNET5_P2P_PORT);
        assert_ne!(seeds, dns_seeds_for_network(Chain::Testnet4).unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn dial_dns_seeds_dials_fast_seed_before_stalled_seed_times_out() {
        let seeds = DnsSeeds {
            hostnames: &["stalled.seed", "healthy.seed"],
            port: TESTNET5_P2P_PORT,
        };
        let (sender, mut receiver) = mpsc::channel::<SwarmSend<()>>(16);
        let started = Instant::now();

        let dial_task = tokio::spawn(dial_dns_seeds_with(
            seeds,
            sender,
            |hostname, port| async move {
                match hostname {
                    "stalled.seed" => {
                        pending::<()>().await;
                        Ok(Vec::new().into_iter())
                    }
                    "healthy.seed" => {
                        sleep(Duration::from_millis(50)).await;
                        Ok(vec![SocketAddr::from(([23, 227, 187, 89], port))].into_iter())
                    }
                    other => panic!("unexpected seed hostname: {other}"),
                }
            },
        ));

        let expected: Multiaddr = "/ip4/23.227.187.89/tcp/56886".parse().unwrap();
        match receiver.recv().await {
            Some(SwarmSend::Dial(address)) => assert_eq!(address, expected),
            other => panic!("expected dial message, got {other:?}"),
        }
        assert_eq!(started.elapsed(), Duration::from_millis(50));

        dial_task.await.unwrap();
        assert_eq!(
            started.elapsed(),
            Duration::from_secs(DNS_SEED_LOOKUP_TIMEOUT_SECS)
        );
        assert!(receiver.recv().await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn dial_dns_seeds_runs_lookups_in_parallel() {
        let seeds = DnsSeeds {
            hostnames: &["first.seed", "second.seed"],
            port: TESTNET5_P2P_PORT,
        };
        let (sender, mut receiver) = mpsc::channel::<SwarmSend<()>>(16);
        let lookup_delay = Duration::from_secs(DNS_SEED_LOOKUP_TIMEOUT_SECS - 1);
        let started = Instant::now();

        dial_dns_seeds_with(seeds, sender, move |hostname, port| async move {
            sleep(lookup_delay).await;
            match hostname {
                "first.seed" => Ok(vec![SocketAddr::from(([23, 227, 187, 89], port))].into_iter()),
                "second.seed" => Ok(vec![SocketAddr::from(([23, 227, 187, 90], port))].into_iter()),
                other => panic!("unexpected seed hostname: {other}"),
            }
        })
        .await;

        assert_eq!(started.elapsed(), lookup_delay);
        let first_address = match receiver.recv().await {
            Some(SwarmSend::Dial(address)) => address,
            other => panic!("expected first dial message, got {other:?}"),
        };
        let second_address = match receiver.recv().await {
            Some(SwarmSend::Dial(address)) => address,
            other => panic!("expected second dial message, got {other:?}"),
        };
        assert!(receiver.recv().await.is_none());

        let first_expected: Multiaddr = "/ip4/23.227.187.89/tcp/56886".parse().unwrap();
        let second_expected: Multiaddr = "/ip4/23.227.187.90/tcp/56886".parse().unwrap();
        assert_eq!(
            HashSet::from([first_address, second_address]),
            HashSet::from([first_expected, second_expected])
        );
    }

    #[tokio::test(start_paused = true)]
    async fn dial_dns_seeds_skips_failed_seed_and_deduplicates() {
        let seeds = DnsSeeds {
            hostnames: &["failing.seed", "first.seed", "second.seed"],
            port: TESTNET5_P2P_PORT,
        };
        let (sender, mut receiver) = mpsc::channel::<SwarmSend<()>>(16);

        dial_dns_seeds_with(seeds, sender, |hostname, port| async move {
            match hostname {
                "failing.seed" => Err(io::Error::other("lookup failed")),
                "first.seed" => Ok(vec![
                    SocketAddr::from(([23, 227, 187, 89], port)),
                    SocketAddr::from(([23, 227, 187, 90], port)),
                ]
                .into_iter()),
                "second.seed" => Ok(vec![
                    SocketAddr::from(([23, 227, 187, 90], port)),
                    SocketAddr::from(([23, 227, 187, 91], port)),
                ]
                .into_iter()),
                other => panic!("unexpected seed hostname: {other}"),
            }
        })
        .await;

        let first_address = match receiver.recv().await {
            Some(SwarmSend::Dial(address)) => address,
            other => panic!("expected first dial message, got {other:?}"),
        };
        let second_address = match receiver.recv().await {
            Some(SwarmSend::Dial(address)) => address,
            other => panic!("expected second dial message, got {other:?}"),
        };
        let third_address = match receiver.recv().await {
            Some(SwarmSend::Dial(address)) => address,
            other => panic!("expected third dial message, got {other:?}"),
        };
        assert!(receiver.recv().await.is_none());

        let first_expected: Multiaddr = "/ip4/23.227.187.89/tcp/56886".parse().unwrap();
        let second_expected: Multiaddr = "/ip4/23.227.187.90/tcp/56886".parse().unwrap();
        let third_expected: Multiaddr = "/ip4/23.227.187.91/tcp/56886".parse().unwrap();
        assert_eq!(
            HashSet::from([first_address, second_address, third_address]),
            HashSet::from([first_expected, second_expected, third_expected])
        );
    }

    #[tokio::test(start_paused = true)]
    async fn spawn_dns_seed_dials_empty_hostnames_dials_nothing() {
        let seeds = DnsSeeds {
            hostnames: &[],
            port: TESTNET5_P2P_PORT,
        };
        let (sender, mut receiver) = mpsc::channel::<SwarmSend<()>>(16);

        spawn_dns_seed_dials(seeds, sender);

        assert!(receiver.recv().await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn dial_dns_seeds_stops_early_when_swarm_channel_closed() {
        let seeds = DnsSeeds {
            hostnames: &["stalled.seed", "healthy.seed"],
            port: TESTNET5_P2P_PORT,
        };
        let (sender, receiver) = mpsc::channel::<SwarmSend<()>>(1);
        drop(receiver);
        let started = Instant::now();

        dial_dns_seeds_with(seeds, sender, |hostname, port| async move {
            match hostname {
                "stalled.seed" => {
                    pending::<()>().await;
                    Ok(Vec::new().into_iter())
                }
                "healthy.seed" => {
                    sleep(Duration::from_millis(50)).await;
                    Ok(vec![SocketAddr::from(([23, 227, 187, 89], port))].into_iter())
                }
                other => panic!("unexpected seed hostname: {other}"),
            }
        })
        .await;

        assert_eq!(started.elapsed(), Duration::from_millis(50));
    }
}
