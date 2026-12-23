// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

pub mod request_response;
use crate::config::Config;
use bitcoin::BlockHash;
use libp2p::connection_limits;
use libp2p::ping;
use libp2p::request_response::ProtocolSupport;
use libp2p::{
    Multiaddr, PeerId, identify,
    identity::{Keypair, PublicKey},
    kad::{self, store::MemoryStore},
    swarm::NetworkBehaviour,
};
use request_response::{
    ConsensusCodec, P2PoolRequestResponseProtocol, SUPPORTED_PROTOCOL_VERSIONS,
    kad_protocol_string, network_prologue,
};
use request_response::{RequestResponseBehaviour, RequestResponseEvent};
use std::convert::Infallible;
use std::error::Error;
use std::time::Duration;

/// Interval between ping probes sent to each connected peer
const PING_INTERVAL_SECS: u64 = 30;

fn build_identify_config(
    protocol_version: String,
    local_public_key: PublicKey,
    disable_advertise: bool,
) -> identify::Config {
    identify::Config::new(protocol_version, local_public_key)
        .with_agent_version(format!("p2poolv2/{}", env!("CARGO_PKG_VERSION")))
        .with_push_listen_addr_updates(true)
        .with_hide_listen_addrs(disable_advertise)
}

// Combine the behaviors we want to use
#[derive(NetworkBehaviour)]
#[behaviour(to_swarm = "P2PoolBehaviourEvent")]
pub struct P2PoolBehaviour {
    pub kademlia: kad::Behaviour<MemoryStore>,
    pub identify: identify::Behaviour,
    pub ping: ping::Behaviour,
    pub request_response: RequestResponseBehaviour,
    pub limits: connection_limits::Behaviour,
}

// Define the events that can be emitted by our behavior
#[derive(Debug)]
#[allow(dead_code)]
// Variant sizes are set by the libp2p event types we wrap; boxing them would
// force an allocation on every swarm event.
#[allow(clippy::large_enum_variant)]
pub enum P2PoolBehaviourEvent {
    Kademlia(kad::Event),
    Identify(identify::Event),
    Ping(ping::Event),
    RequestResponse(RequestResponseEvent),
}

#[allow(dead_code)]
impl P2PoolBehaviour {
    /// Build the swarm behaviour for the share chain identified by
    /// `genesis_hash`. The hash is carried in every protocol name so peers on
    /// another share chain cannot negotiate with this node.
    pub fn new(
        local_key: &Keypair,
        config: &Config,
        genesis_hash: BlockHash,
    ) -> Result<Self, Box<dyn Error>> {
        // Initialise Kademlia
        let store = MemoryStore::new(local_key.public().to_peer_id());
        let mut kad_config = kad::Config::new(libp2p::StreamProtocol::try_from_owned(
            kad_protocol_string(config.stratum.chain, genesis_hash),
        )?);
        kad_config.set_query_timeout(tokio::time::Duration::from_secs(60));

        let mut kademlia_behaviour =
            kad::Behaviour::with_config(local_key.public().to_peer_id(), store, kad_config);
        kademlia_behaviour.set_mode(Some(kad::Mode::Server));

        let identify_config = build_identify_config(
            network_prologue(config.stratum.chain, genesis_hash),
            local_key.public(),
            config.network.disable_advertise,
        );
        let identify_behaviour = identify::Behaviour::new(identify_config);

        let limits_config = connection_limits::ConnectionLimits::default()
            .with_max_pending_incoming(Some(config.network.max_pending_incoming))
            .with_max_pending_outgoing(Some(config.network.max_pending_outgoing))
            .with_max_established_incoming(Some(config.network.max_established_incoming))
            .with_max_established_outgoing(Some(config.network.max_established_outgoing))
            .with_max_established_per_peer(Some(config.network.max_established_per_peer));
        let limits = connection_limits::Behaviour::new(limits_config);

        let ping_config =
            ping::Config::new().with_interval(Duration::from_secs(PING_INTERVAL_SECS));
        let ping_behaviour = ping::Behaviour::new(ping_config);

        let behaviour = P2PoolBehaviour {
            kademlia: kademlia_behaviour,
            identify: identify_behaviour,
            ping: ping_behaviour,
            request_response: RequestResponseBehaviour::with_codec(
                ConsensusCodec,
                SUPPORTED_PROTOCOL_VERSIONS.into_iter().map(|version| {
                    (
                        P2PoolRequestResponseProtocol::new(
                            config.stratum.chain,
                            genesis_hash,
                            version,
                        ),
                        ProtocolSupport::Full,
                    )
                }),
                libp2p::request_response::Config::default(),
            ),
            limits,
        };

        Ok(behaviour)
    }

    /// Add a peer's address to Kademlia's routing table and get the closest peers so the peer availablility propagates across the network
    pub fn add_address(&mut self, peer_id: PeerId, addr: Multiaddr) {
        // Add the peer's address to Kademlia's routing table
        self.kademlia.add_address(&peer_id, addr);
    }

    pub fn remove_peer(&mut self, peer_id: &PeerId) {
        // Remove the peer from Kademlia's routing table
        self.kademlia.remove_peer(peer_id);
    }
}

impl From<kad::Event> for P2PoolBehaviourEvent {
    fn from(event: kad::Event) -> Self {
        P2PoolBehaviourEvent::Kademlia(event)
    }
}

impl From<identify::Event> for P2PoolBehaviourEvent {
    fn from(event: identify::Event) -> Self {
        P2PoolBehaviourEvent::Identify(event)
    }
}

impl From<ping::Event> for P2PoolBehaviourEvent {
    fn from(event: ping::Event) -> Self {
        P2PoolBehaviourEvent::Ping(event)
    }
}

impl From<RequestResponseEvent> for P2PoolBehaviourEvent {
    fn from(event: RequestResponseEvent) -> Self {
        P2PoolBehaviourEvent::RequestResponse(event)
    }
}

// Provide From for the uninhabited type the connection_limits behaviour emits.
impl From<Infallible> for P2PoolBehaviourEvent {
    fn from(event: Infallible) -> Self {
        // Infallible can never be constructed, so this is unreachable.
        match event {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identify_config_hides_listen_addresses_when_advertising_is_disabled() {
        let local_key = Keypair::generate_ed25519();
        let config = build_identify_config("test".to_string(), local_key.public(), true);

        assert!(config.hide_listen_addrs());
    }

    #[test]
    fn identify_config_keeps_listen_addresses_when_advertising_is_enabled() {
        let local_key = Keypair::generate_ed25519();
        let config = build_identify_config("test".to_string(), local_key.public(), false);

        assert!(!config.hide_listen_addrs());
    }
}
