// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

pub mod actor;
mod address_filter;
pub mod behaviour;
pub mod connection_tracker;
mod dial_filter;
mod dns_seeds;
pub mod emission_worker;
pub mod messages;
pub mod organise_worker;
pub mod p2p_health;
pub mod p2p_message_handlers;
pub mod peer_reconnector;
pub mod request_response_handler;
pub mod request_sender;
pub mod response_worker;
mod tor;
pub mod validation_worker;

pub use crate::config::Config;
pub use tor::validate_tor_config;

use crate::accounting::payout::simple_pplns::SimplePplnsShare;
use crate::monitoring_events::{MonitoringEvent, MonitoringEventSender, PeerResponse, PeerStatus};
use crate::node::messages::Message;
use crate::node::p2p_health::P2pHealth;
use crate::node::p2p_message_handlers::receivers::block_receiver::BlockReceiverHandle;
use crate::node::p2p_message_handlers::senders::build_handshake_message;
use crate::node::request_response_handler::RequestResponseHandler;
use crate::node::request_response_handler::block_fetcher::BlockFetcherHandle;
use crate::node::request_sender::RequestSender;
use crate::node::response_worker::ResponseWorkerSender;
use crate::node::validation_worker::ValidationSender;
#[cfg(test)]
#[mockall_double::double]
use crate::shares::chain::chain_store_handle::ChainStoreHandle;
#[cfg(not(test))]
use crate::shares::chain::chain_store_handle::ChainStoreHandle;
use crate::shares::share_block::ShareBlock;
use crate::shares::validation::ShareValidator;
use behaviour::request_response::network_prologue;
use behaviour::{DialOutsideTransportBoundary, P2PoolBehaviour, P2PoolBehaviourEvent};
use libp2p::PeerId;
use libp2p::SwarmBuilder;
use libp2p::core::transport::{Boxed, Transport};
use libp2p::dns::tokio::Transport as DnsTransport;
use libp2p::identify;
use libp2p::ping::Failure;
use libp2p::request_response::ResponseChannel;
use libp2p::tcp::Config as TcpConfig;
use libp2p::tcp::tokio::{TcpStream, Transport as TcpTransport};
use libp2p::{
    Multiaddr, Swarm,
    kad::{Event as KademliaEvent, QueryResult},
    swarm::{ConnectionError, DialError, SwarmEvent, dial_opts::DialOpts},
};
use std::collections::HashSet;
use std::error::Error;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

pub struct SwarmResponseChannel<T> {
    channel: ResponseChannel<T>,
}

#[allow(dead_code)]
pub trait SwarmResponseChannelTrait<T> {
    fn new(channel: ResponseChannel<T>) -> Self;
    fn channel(&self) -> &ResponseChannel<T>;
}

impl<T> SwarmResponseChannelTrait<T> for SwarmResponseChannel<T> {
    fn new(channel: ResponseChannel<T>) -> Self {
        Self { channel }
    }
    fn channel(&self) -> &ResponseChannel<T> {
        &self.channel
    }
}

/// Capture send type for swarm p2p messages that can be sent to the swarm
#[allow(dead_code)]
#[derive(Debug)]
pub enum SwarmSend<C> {
    Request(PeerId, Message),
    Response(C, Message),
    /// Broadcast a full ShareBlock to connected peers, filtering by
    /// peer_block_knowledge. The actor records each recipient so that
    /// subsequent broadcasts of the same block are suppressed.
    BroadcastBlock(ShareBlock),
    Disconnect(PeerId),
    /// Dial an address once, without reconnect tracking. Used for
    /// addresses returned by DNS seeds.
    Dial(Multiaddr),
}

use connection_tracker::{BlockedIps, ConnectionAction, ConnectionTracker, PING_FAILURE_THRESHOLD};
use dial_filter::DialFilter;

/// Close a connection after this long with no streams in use and no protocol
/// asking to keep it alive.
///
/// A backstop only. Identify exchanges every 5 minutes, which counts as
/// activity, so a healthy but quiet connection is never reaped -- the timeout
/// must stay above that interval. For the same reason it does not catch a
/// connection that negotiated but cannot carry p2pool messages (identify
/// keeps working there); closing on repeated ping failures handles that. This
/// only reaps connections where everything, identify included, has gone quiet.
const IDLE_CONNECTION_TIMEOUT_SECS: u64 = 600;

/// The transport below the noise and yamux upgrade. A dial passes through
/// three layers, in this order:
///
/// 1. A `/dns`, `/dns4`, `/dns6` or `/dnsaddr` address is refused unless it
///    is a configured dial_peer, so hostnames learned from peers (Kademlia)
///    are never resolved or dialed. IP addresses pass through.
/// 2. DNS resolves the hostname to IP addresses, using the system's
///    resolv.conf. IP addresses pass through unchanged.
/// 3. Each resolved IP is refused if it is on the blocklist, otherwise TCP
///    connects to it. The blocklist check sits after DNS because only there
///    is the IP behind a hostname known.
fn base_transport(
    tcp_config: TcpConfig,
    dial_peers: &[String],
    blocked_ips: BlockedIps,
) -> Boxed<TcpStream> {
    let tcp_for_dns_transport = blocked_ip_filtered_tcp(tcp_config.clone(), blocked_ips.clone());
    let fallback_tcp = blocked_ip_filtered_tcp(tcp_config, blocked_ips);
    let dns_or_tcp =
        dns_or_tcp_transport(DnsTransport::system(tcp_for_dns_transport), fallback_tcp);
    let configured_dns = dial_filter::configured_dns_addresses(dial_peers);
    DialFilter::new(dns_or_tcp, move |address: &Multiaddr| {
        dial_filter::is_configured_or_not_dns(address, &configured_dns)
    })
    .boxed()
}

/// The transport below the noise and yamux upgrade: the Tor transport when
/// Tor settings are present, otherwise the TCP and DNS transport. The two are
/// never combined, so Tor-only mode has no direct dial path to fall back to.
fn select_base_transport(
    tor_settings: Option<&tor::TorSettings>,
    tcp_config: TcpConfig,
    dial_peers: &[String],
    blocked_ips: BlockedIps,
) -> Boxed<TcpStream> {
    match tor_settings {
        Some(settings) => {
            info!(
                "Tor-only networking: dialing onion peers through SOCKS5 proxy {}",
                settings.proxy
            );
            tor::TorTransport::new(settings.proxy, tcp_config).boxed()
        }
        None => base_transport(tcp_config, dial_peers, blocked_ips),
    }
}

/// In Tor-only mode the onion address, when configured, is the only external
/// address. Returns true so that address confirmation from listen addresses
/// and identify observations stays off: those would advertise IP addresses.
fn advertise_tor_address(swarm: &mut Swarm<P2PoolBehaviour>, settings: &tor::TorSettings) -> bool {
    match &settings.onion_address {
        Some(onion_address) => {
            info!("Advertising onion address {onion_address}");
            swarm.add_external_address(onion_address.clone());
        }
        None => info!("Tor-only networking without an onion address: no address is advertised"),
    }
    true
}

/// TCP that refuses to dial IPs on the blocklist.
fn blocked_ip_filtered_tcp(
    tcp_config: TcpConfig,
    blocked_ips: BlockedIps,
) -> DialFilter<TcpTransport, impl Fn(&Multiaddr) -> bool + Send + Sync + Unpin + 'static> {
    DialFilter::new(TcpTransport::new(tcp_config), move |address: &Multiaddr| {
        dial_filter::is_not_blocked(address, &blocked_ips)
    })
}

/// Boxes the DNS transport, or, when the system resolver config could not
/// be loaded (no /etc/resolv.conf or no nameservers in it, as in some minimal
/// containers), warns and boxes `fallback` instead. The node then still runs
/// with `/ip4` and `/ip6` peers; `/dns` dials fail with MultiaddrNotSupported.
/// `fallback` is passed in because DnsTransport::system consumes the inner
/// transport even when it fails.
fn dns_or_tcp_transport<T>(
    dns_transport: Result<DnsTransport<T>, io::Error>,
    fallback: T,
) -> Boxed<TcpStream>
where
    T: Transport<Output = TcpStream> + Send + Unpin + 'static,
    T::Error: Send + Sync + 'static,
    T::Dial: Send + 'static,
    T::ListenerUpgrade: Send + 'static,
{
    match dns_transport {
        Ok(dns_transport) => dns_transport.boxed(),
        Err(error) => {
            warn!(
                "Failed to load system resolver config, /dns dial addresses will not resolve: {error}"
            );
            fallback.boxed()
        }
    }
}

/// Node is the main struct that represents the node
struct Node {
    swarm: Swarm<P2PoolBehaviour>,
    swarm_tx: mpsc::Sender<SwarmSend<ResponseChannel<Message>>>,
    swarm_rx: mpsc::Receiver<SwarmSend<ResponseChannel<Message>>>,
    chain_store_handle: ChainStoreHandle,
    request_response_handler: RequestResponseHandler<ResponseChannel<Message>>,
    monitoring_event_sender: MonitoringEventSender,
    peer_reconnector: peer_reconnector::PeerReconnector,
    connection_tracker: ConnectionTracker,
    /// Whether an external address has been confirmed and advertised
    external_address_confirmed: bool,
    /// Cached TCP port of a listener other hosts may reach. None for a
    /// loopback listener.
    listen_port: Option<u16>,
    /// Whether kademlia bootstrap has been triggered at least once
    has_bootstrapped_kad: bool,
    /// DNS seeds to fall back on, or None when disabled in config or the
    /// network has none.
    dns_seeds: Option<dns_seeds::DnsSeeds>,
    /// Whether the node runs Tor-only (`onlynet = ["onion"]`). Every inbound
    /// onion peer then arrives from loopback, so IP blocking is refused.
    tor_enabled: bool,
}

impl Node {
    #[allow(clippy::too_many_arguments)] // wiring constructor: each parameter is a distinct collaborator, a params struct would only move the list
    pub fn new(
        config: Config,
        chain_store_handle: ChainStoreHandle,
        block_fetcher_handle: BlockFetcherHandle,
        validation_tx: ValidationSender,
        block_receiver_handle: BlockReceiverHandle,
        monitoring_event_sender: MonitoringEventSender,
        share_validator: Arc<dyn ShareValidator + Send + Sync>,
        response_worker_tx: ResponseWorkerSender,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let id_keys = libp2p::identity::Keypair::generate_ed25519();

        let genesis_hash =
            ShareBlock::build_genesis_for_network(config.stratum.chain)?.block_hash();
        let network_protocol = network_prologue(config.stratum.chain, genesis_hash);

        let behavior = match P2PoolBehaviour::new(&id_keys, &config, genesis_hash) {
            Ok(behavior) => behavior,
            Err(err) => {
                error!("Failed to create P2PoolBehaviour: {}", err);
                std::process::exit(1);
            }
        };

        let dial_timeout_secs = config.network.dial_timeout_secs;

        let tcp_config = TcpConfig::default().nodelay(true);
        let noise_config = match libp2p::noise::Config::new(&id_keys) {
            Ok(cfg) => cfg.with_prologue(network_protocol.as_bytes().to_vec()),
            Err(err) => {
                error!("Failed to create Noise config: {}", err);
                return Err(Box::new(err));
            }
        };

        let blocked_ips: HashSet<IpAddr> = config
            .network
            .blocked_ips
            .iter()
            .filter_map(|ip_str| {
                ip_str
                    .parse::<IpAddr>()
                    .map_err(|error| {
                        warn!("Invalid blocked IP '{}' in config: {}", ip_str, error);
                    })
                    .ok()
            })
            .collect();

        if !blocked_ips.is_empty() {
            info!("Loaded {} blocked IPs from config", blocked_ips.len());
        }
        let blocked_ips = BlockedIps::new(blocked_ips);

        validate_tor_config(&config)
            .map_err(|message| -> Box<dyn Error + Send + Sync> { message.into() })?;
        let tor_settings = tor::tor_settings(&config.network)
            .map_err(|message| -> Box<dyn Error + Send + Sync> { message.into() })?;

        let transport = select_base_transport(
            tor_settings.as_ref(),
            tcp_config,
            &config.network.dial_peers,
            blocked_ips.clone(),
        )
        .upgrade(libp2p::core::upgrade::Version::V1)
        .authenticate(noise_config)
        .multiplex(libp2p::yamux::Config::default())
        .boxed();

        let mut swarm = SwarmBuilder::with_existing_identity(id_keys)
            .with_tokio()
            .with_other_transport(|_| transport)?
            .with_behaviour(|_| behavior)?
            .with_swarm_config(|cfg| {
                cfg.with_idle_connection_timeout(Duration::from_secs(IDLE_CONNECTION_TIMEOUT_SECS))
            })
            // The only connection setup timeout, covering dials and inbound upgrades
            .with_connection_timeout(Duration::from_secs(dial_timeout_secs))
            .build();

        info!("Local peer id: {}", swarm.local_peer_id());
        info!("P2P protocol string: {network_protocol}");

        let listen_port = address_filter::extract_listen_port(&config.network.listen_address);

        let external_address_confirmed = if let Some(settings) = &tor_settings {
            advertise_tor_address(&mut swarm, settings)
        } else if let Some(ref external_addr_str) = config.network.external_address {
            match external_addr_str.parse::<Multiaddr>() {
                Ok(external_addr) => {
                    info!("Using configured external address: {}", external_addr);
                    swarm.add_external_address(external_addr);
                    true
                }
                Err(error) => {
                    warn!(
                        "Invalid external_address '{}' in config: {}",
                        external_addr_str, error
                    );
                    false
                }
            }
        } else {
            false
        };

        if !config.network.listen_address.is_empty() {
            match config.network.listen_address.parse() {
                Ok(addr) => match swarm.listen_on(addr) {
                    Ok(_) => {
                        info!("Node listening on {}", config.network.listen_address);
                    }
                    Err(e) => {
                        error!(
                            "Failed to listen on {}: {}",
                            config.network.listen_address, e
                        );
                        return Err(format!(
                            "Failed to listen on {}: {}",
                            config.network.listen_address, e
                        )
                        .into());
                    }
                },
                Err(e) => {
                    error!(
                        "Invalid listen address {}: {}",
                        config.network.listen_address, e
                    );
                    return Err(format!(
                        "Invalid listen address {}: {}",
                        config.network.listen_address, e
                    )
                    .into());
                }
            }
        }

        let (swarm_tx, swarm_rx) = mpsc::channel(100);

        let dns_seeds = if config.network.dns_seed {
            dns_seeds::dns_seeds_for_network(config.stratum.chain)
        } else {
            None
        };

        let request_response_handler = RequestResponseHandler::new(
            config.network.clone(),
            chain_store_handle.clone(),
            swarm_tx.clone(),
            block_fetcher_handle,
            validation_tx,
            block_receiver_handle,
            share_validator,
            response_worker_tx,
        );

        let peer_reconnector = peer_reconnector::PeerReconnector::new(&config.network.dial_peers);

        let mut node = Self {
            swarm,
            swarm_tx,
            swarm_rx,
            chain_store_handle,
            request_response_handler,
            monitoring_event_sender,
            peer_reconnector,
            connection_tracker: ConnectionTracker::new(blocked_ips),
            external_address_confirmed,
            listen_port,
            has_bootstrapped_kad: false,
            dns_seeds,
            tor_enabled: tor_settings.is_some(),
        };
        node.attempt_reconnections();
        Ok(node)
    }

    /// Queries the DNS seeds and dials the returned addresses, unless a peer
    /// is already connected. The actor calls this once, after
    /// dns_seeds::dns_seed_delay.
    fn query_dns_seeds_if_isolated(&self) {
        let connected_peer_count = self.connection_tracker.connected_peer_count();
        match self.dns_seeds {
            Some(seeds) if connected_peer_count == 0 => {
                info!("No peers connected, querying DNS seeds");
                dns_seeds::spawn_dns_seed_dials(seeds, self.swarm_tx.clone());
            }
            Some(_) => {
                info!("Skipping DNS seeds, {connected_peer_count} peers already connected");
            }
            None => {}
        }
    }

    /// Adds an IP to the runtime blocklist. Refused in Tor-only mode: every
    /// inbound onion peer arrives from loopback, so blocking that address
    /// would disconnect all of them, and blocking any other address does
    /// nothing because no peer connects from it.
    pub(crate) fn block_ip(&mut self, ip: IpAddr) -> Result<(), String> {
        if self.tor_enabled {
            return Err(
                "IP blocking is not available with network.onlynet = [\"onion\"]: every inbound onion peer arrives through the loopback forwarder"
                    .to_string(),
            );
        }
        self.connection_tracker.block_ip(ip);
        Ok(())
    }

    /// Returns a Vec of peer IDs that are currently connected to this node
    #[allow(dead_code)]
    pub fn connected_peers(&self) -> Vec<libp2p::PeerId> {
        self.swarm.connected_peers().cloned().collect()
    }

    #[allow(dead_code)]
    pub fn shutdown(&mut self) -> Result<(), Box<dyn Error>> {
        for peer_id in self.swarm.connected_peers().cloned().collect::<Vec<_>>() {
            self.swarm.disconnect_peer_id(peer_id).unwrap_or_default();
        }
        Ok(())
    }

    /// Snapshot of P2P health counters for `/metrics`.
    pub(crate) fn p2p_health(&self) -> P2pHealth {
        P2pHealth {
            connected_peers: self.connection_tracker.connected_peer_count(),
            connections_total: self.connection_tracker.connections_total(),
            ping_failures_total: self.connection_tracker.ping_failures_total(),
            connections_closed_unresponsive_total: self
                .connection_tracker
                .connections_closed_unresponsive_total(),
            outbound_failures_total: self.request_response_handler.outbound_failures_total(),
            inbound_failures_total: self.request_response_handler.inbound_failures_total(),
            responses_dropped_total: self.request_response_handler.responses_dropped_total(),
            response_queue_depth: self.request_response_handler.response_queue_depth(),
        }
    }

    /// Dial any configured dial_peers that are not connected and have no dial
    /// in flight. Called once from Node::new and then on the reconnect timer.
    /// Each started dial's ConnectionId is handed to the reconnector so the
    /// outcome can be matched back to it.
    fn attempt_reconnections(&mut self) {
        let connected_dial_addresses = self.connection_tracker.connected_dial_addresses();
        let addresses = self
            .peer_reconnector
            .addresses_to_reconnect(&connected_dial_addresses);
        for address in addresses {
            let dial_opts = DialOpts::unknown_peer_id().address(address.clone()).build();
            let connection_id = dial_opts.connection_id();
            match self.swarm.dial(dial_opts) {
                Ok(_) => {
                    info!("Dialing {address}");
                    self.peer_reconnector
                        .record_dial_started(&address, connection_id);
                }
                Err(error) => {
                    error!("Failed to redial {address}: {error}");
                    self.peer_reconnector.record_dial_failure(&address);
                }
            }
        }
    }

    /// Send a message to a specific peer
    pub fn send_to_peer(
        &mut self,
        peer_id: &libp2p::PeerId,
        message: Message,
    ) -> Result<(), Box<dyn Error>> {
        debug!("Sending message to peer: {peer_id}, message: {message:?}");
        self.swarm
            .behaviour_mut()
            .request_response
            .send_request(peer_id, message);
        Ok(())
    }

    /// Handle the command to get pplns shares from store
    pub fn handle_get_pplns_shares(
        &self,
        query: crate::command::GetPplnsShareQuery,
    ) -> Vec<SimplePplnsShare> {
        self.chain_store_handle.get_pplns_shares_filtered(
            Some(query.limit),
            query.start_time,
            query.end_time,
        )
    }

    /// Handle swarm events, these are events that are generated by the libp2p library
    pub fn handle_swarm_event(
        &mut self,
        event: SwarmEvent<P2PoolBehaviourEvent>,
    ) -> Result<(), Box<dyn Error>> {
        match event {
            SwarmEvent::NewListenAddr { address, .. } => {
                info!("Listening on {address:?}");
                if self.listen_port.is_none()
                    && !address_filter::is_loopback_multiaddr(&address)
                    && let Some(port) = address_filter::extract_tcp_port(&address)
                {
                    info!("Resolved actual listen port: {port}");
                    self.listen_port = Some(port);
                }
                if !self.external_address_confirmed
                    && address_filter::is_routable_multiaddr(&address)
                {
                    self.swarm.add_external_address(address.clone());
                    self.external_address_confirmed = true;
                    info!("Added routable listen address as external: {address}");
                }
                Ok(())
            }
            SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint,
                num_established,
                ..
            } => {
                self.peer_reconnector
                    .record_connection_established(connection_id);

                match self
                    .connection_tracker
                    .handle_established(peer_id, &endpoint)
                {
                    ConnectionAction::Block => {
                        let _ = self.swarm.disconnect_peer_id(peer_id);
                        return Ok(());
                    }
                    // A further connection to an already connected peer needs
                    // none of the per-peer setup: re-running add_peer would
                    // replace the peer's request service and drop its queue.
                    ConnectionAction::Accept(ref peer_info) if num_established.get() > 1 => {
                        info!(
                            "{:?} connection {} to already connected peer {} ({} open)",
                            peer_info.direction, connection_id, peer_id, num_established
                        );
                        return Ok(());
                    }
                    ConnectionAction::Accept(ref peer_info) => {
                        match build_handshake_message(&self.chain_store_handle) {
                            Ok(handshake_message) => {
                                self.swarm.send_request(&peer_id, handshake_message);
                                debug!(
                                    "{:?} connection {} established, handshake sent to peer: {}",
                                    peer_info.direction, connection_id, peer_id
                                );
                            }
                            Err(error) => {
                                error!(
                                    "Failed to build handshake for peer {} on connection {}: {}",
                                    peer_id, connection_id, error
                                );
                            }
                        }
                    }
                }

                self.request_response_handler.add_peer(peer_id);
                let _ = self
                    .monitoring_event_sender
                    .send(MonitoringEvent::Peer(PeerResponse {
                        peer_id: peer_id.to_string(),
                        status: PeerStatus::Connected,
                    }));
                Ok(())
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                connection_id,
                num_established,
                cause,
                ..
            } => {
                self.connection_tracker.clear_ping_failures(connection_id);
                self.connection_tracker
                    .handle_closed(&peer_id, num_established);
                let close_cause = connection_close_cause(cause.as_ref());
                if num_established > 0 {
                    info!(
                        "Closed connection {connection_id} to peer {peer_id} ({close_cause}), {num_established} still open"
                    );
                    return Ok(());
                }
                info!(
                    "Disconnected from peer: {peer_id} on connection {connection_id} ({close_cause})"
                );
                self.swarm.behaviour_mut().remove_peer(&peer_id);
                self.request_response_handler.remove_peer(&peer_id);
                let _ = self
                    .monitoring_event_sender
                    .send(MonitoringEvent::Peer(PeerResponse {
                        peer_id: peer_id.to_string(),
                        status: PeerStatus::Disconnected,
                    }));
                Ok(())
            }
            SwarmEvent::OutgoingConnectionError {
                peer_id,
                error,
                connection_id,
            } => {
                let outside_transport_boundary = matches!(
                    &error,
                    DialError::Denied { cause }
                        if cause
                            .downcast_ref::<DialOutsideTransportBoundary>()
                            .is_some()
                );
                if outside_transport_boundary {
                    debug!(
                        "Skipped peer outside configured transport boundary: {peer_id:?}, connection_id: {connection_id}"
                    );
                } else {
                    debug!(
                        "Failed to connect to peer: {peer_id:?}, error: {error}, connection_id: {connection_id}"
                    );
                }
                self.peer_reconnector
                    .record_connection_failure(connection_id);
                Ok(())
            }
            SwarmEvent::Behaviour(event) => match event {
                P2PoolBehaviourEvent::Identify(identify_event) => {
                    self.handle_identify_event(identify_event);
                    Ok(())
                }
                P2PoolBehaviourEvent::Kademlia(kad_event) => {
                    self.handle_kademlia_event(kad_event);
                    Ok(())
                }
                P2PoolBehaviourEvent::Ping(ping_event) => {
                    self.handle_ping_event(ping_event);
                    Ok(())
                }
                P2PoolBehaviourEvent::RequestResponse(request_response_event) => self
                    .request_response_handler
                    .handle_event(request_response_event, &mut self.swarm),
            },
            _ => Ok(()),
        }
    }

    /// Handle identify events, these are events that are generated by the identify protocol
    fn handle_identify_event(&mut self, event: identify::Event) {
        match event {
            identify::Event::Received {
                peer_id,
                info,
                connection_id,
            } => {
                info!(
                    "Identified Peer {} on connection {} with protocol version {}",
                    peer_id, connection_id, info.protocol_version
                );
                // Add the peer's routable advertised addresses to Kademlia
                for addr in info.listen_addrs {
                    if address_filter::is_routable_multiaddr(&addr) {
                        self.swarm
                            .behaviour_mut()
                            .kademlia
                            .add_address(&peer_id, addr.clone());
                    } else {
                        debug!(
                            "Skipping non-routable address {} from peer {}",
                            addr, peer_id
                        );
                    }
                }
                self.try_confirm_external_address(&info.observed_addr);
                if !self.has_bootstrapped_kad {
                    self.attempt_kademlia_bootstrap();
                }
            }
            _ => {
                debug!("Other identify event: {:?}", event);
            }
        }
    }

    /// Triggers a kademlia bootstrap query to discover peers in the DHT.
    /// Called once on first identify event and periodically thereafter.
    fn attempt_kademlia_bootstrap(&mut self) {
        match self.swarm.behaviour_mut().kademlia.bootstrap() {
            Ok(_) => {
                debug!("Started Kademlia bootstrap");
                self.has_bootstrapped_kad = true;
            }
            Err(error) => {
                warn!("Failed to bootstrap Kademlia: {error}");
            }
        }
    }

    /// Attempts to derive and confirm an external address from an identify
    /// observation. Uses the observed IP combined with our listen port.
    fn try_confirm_external_address(&mut self, observed_addr: &Multiaddr) {
        if self.external_address_confirmed {
            return;
        }
        let listen_port = match self.listen_port {
            Some(port) => port,
            None => {
                debug!("No listen port configured, skipping external address detection");
                return;
            }
        };
        if let Some(external_addr) =
            address_filter::build_external_address(observed_addr, listen_port)
        {
            info!("Detected external address from peer observation: {external_addr}");
            self.swarm.add_external_address(external_addr);
            self.external_address_confirmed = true;
        } else {
            debug!("Peer observed us as {observed_addr}, not usable as external address");
        }
    }

    /// Handle ping events from the libp2p ping protocol.
    /// Ping failures are logged; libp2p handles connection closure automatically.
    /// Successful round trip times are recorded for the connected peer.
    fn handle_ping_event(&mut self, event: libp2p::ping::Event) {
        match event.result {
            Ok(rtt) => {
                debug!("Ping to {} succeeded, rtt: {:?}", event.peer, rtt);
                self.connection_tracker
                    .record_round_trip_time(&event.peer, rtt);
                self.connection_tracker
                    .clear_ping_failures(event.connection);
            }
            // The handler reports this once and then stops pinging; it says the
            // peer lacks the protocol, not that the connection is dead, so it is
            // not counted towards closing the connection.
            Err(Failure::Unsupported) => {
                warn!(
                    "Peer {} on connection {} does not support ping",
                    event.peer, event.connection
                );
            }
            Err(error) => {
                let failures = self
                    .connection_tracker
                    .record_ping_failure(event.connection);
                warn!(
                    "Ping to {} on connection {} failed ({failures} consecutive): {error}",
                    event.peer, event.connection
                );
                // A connection can negotiate yet fail to exchange messages
                // Close it so the reconnector dials a fresh one; only this connection,
                // not a healthy sibling to the peer.
                if failures >= PING_FAILURE_THRESHOLD {
                    warn!(
                        "Closing unresponsive connection {} to {} after {failures} ping failures",
                        event.connection, event.peer
                    );
                    self.connection_tracker
                        .clear_ping_failures(event.connection);
                    self.connection_tracker.record_unresponsive_close();
                    self.swarm.close_connection(event.connection);
                }
            }
        }
    }

    /// Handle kademlia events, these are events that are generated by the kademlia protocol
    fn handle_kademlia_event(&mut self, event: KademliaEvent) {
        match event {
            KademliaEvent::RoutingUpdated {
                peer,
                is_new_peer,
                addresses,
                bucket_range,
                old_peer,
            } => {
                debug!(
                    "Routing updated for peer: {peer}, is_new_peer: {is_new_peer}, addresses: {addresses:?}, bucket_range: {bucket_range:?}, old_peer: {old_peer:?}"
                );
            }
            KademliaEvent::OutboundQueryProgressed { result, .. } => match result {
                QueryResult::GetClosestPeers(Ok(ok)) => {
                    debug!("Got closest peers: {:?}", ok.peers);
                }
                QueryResult::GetClosestPeers(Err(err)) => {
                    error!("Failed to get closest peers: {err}");
                }
                _ => debug!("Other query result: {:?}", result),
            },
            _ => debug!("Other Kademlia event: {:?}", event),
        }
    }
}

/// Describe why an established connection closed, for logging.
///
/// libp2p reports `None` for a successful active close, otherwise the I/O
/// error or keep-alive timeout that ended the connection. It does not report
/// which side initiated an active close. Only the I/O error kind is reported,
/// so peer addresses that some transports put in error messages never reach
/// the log.
fn connection_close_cause(cause: Option<&ConnectionError>) -> String {
    match cause {
        None => "active close".to_string(),
        Some(ConnectionError::KeepAliveTimeout) => "keep-alive timeout".to_string(),
        Some(ConnectionError::IO(io_error)) => format!("I/O error: {:?}", io_error.kind()),
    }
}

/// This test verifies that dialing an unreachable peer does not hang indefinitely,
/// and that the libp2p Swarm emits a connection error within a reasonable timeout.
///
/// How it works:
/// - We configure the node to dial a local address on an unused TCP port (`127.0.0.1:65535`).
///   This port is almost certainly closed, so the TCP connection will either be refused immediately,
///   or will time out during the transport handshake phase.
/// - The Swarm is polled for events. We expect to receive a `SwarmEvent::OutgoingConnectionError`
///   within a few seconds.
/// - The test asserts that the error string contains either "timeout", "connection refused",
///   or "failed to negotiate transport protocol" (to cover all error variants libp2p might emit
///   for failed or timed-out dials).
/// - If no such event is received within the timeout window (e.g., 5 or 10 seconds), the test fails.
///
/// Why this is important:
/// - It ensures that the node’s dial logic and libp2p’s handshake timeout are working as intended,
///   and that attempts to connect to unreachable peers do not block or hang the node.
/// - This is critical for network robustness, as hanging dials can lead to resource exhaustion
///   or degraded peer connectivity in real-world deployments.
///
/// Note:
/// - The test does not require the error to be specifically a "timeout"; it accepts any connection
///   failure, since the exact error string may vary by OS and libp2p version.
/// - The test must not set connection limits (like `max_pending_outgoing`) to zero, or the dial
///   will be denied before it is attempted.
#[cfg(test)]
mod tests {
    use super::ChainStoreHandle;
    use super::DialOutsideTransportBoundary;
    use super::P2PoolBehaviourEvent;
    use super::connection_close_cause;
    use super::dns_or_tcp_transport;
    use super::validate_tor_config;
    use crate::config::{
        ApiConfig, Chain, Config, ElectrumConfig, ForksConfig, LoggingConfig, NetworkConfig,
        StoreConfig, StratumConfig,
    };
    use crate::monitoring_events::create_monitoring_event_channel;
    use crate::node::Node;
    use crate::node::p2p_message_handlers::receivers::block_receiver::create_block_receiver_channel;
    use crate::node::request_response_handler::block_fetcher::create_block_fetcher_channel;
    use crate::node::response_worker::create_response_worker_channel;
    use crate::node::validation_worker::create_validation_channel;
    use crate::shares::validation::MockDefaultShareValidator;
    use crate::test_utils::{free_dual_stack_port, unused_local_address};
    use bitcoindrpc::BitcoinRpcConfig;
    use futures::{StreamExt, future::ready};
    use libp2p::core::transport::timeout::TransportTimeoutError;
    use libp2p::core::transport::{DialOpts as TransportDialOpts, ListenerId, PortUse, Transport};
    use libp2p::core::{ConnectedPoint, Endpoint};
    use libp2p::identify;
    use libp2p::ping::Failure;
    use libp2p::swarm::{ConnectionDenied, ConnectionError, ConnectionId, DialError, SwarmEvent};
    use libp2p::tcp::Config as TcpConfig;
    use libp2p::tcp::tokio::Transport as TcpTransport;
    use libp2p::{Multiaddr, PeerId, TransportError};
    use std::io;
    use std::net::IpAddr;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use tokio::time::advance;

    #[tokio::test]
    async fn test_node_dial_timeout_does_not_hang() {
        // Use a local address that will refuse connections immediately
        let unreachable_peer = "/ip4/127.0.0.1/tcp/65535".to_string(); // Fast fail

        let mut network_config = NetworkConfig {
            listen_address: "/ip4/127.0.0.1/tcp/0".to_string(),
            dial_peers: vec![],
            max_pending_incoming: 10,
            max_pending_outgoing: 10,
            max_established_incoming: 10,
            max_established_outgoing: 10,
            max_established_per_peer: 10,
            max_workbase_per_second: 10,
            max_userworkbase_per_second: 10,
            max_miningshare_per_second: 10,
            max_inventory_per_second: 10,
            max_transaction_per_second: 10,
            max_requests_per_second: 1,
            dial_timeout_secs: 2,
            blocked_ips: vec![],
            external_address: None,
            dns_seed: false,
            proxy: None,
            onlynet: vec![],
        };
        network_config.dial_peers = vec![unreachable_peer];
        network_config.dial_timeout_secs = 2;

        let mut config = Config {
            network: network_config.clone(),
            bitcoinrpc: BitcoinRpcConfig {
                url: "http://localhost:8332".to_string(),
                username: "testuser".to_string(),
                password: "testpass".to_string(),
            },
            store: StoreConfig {
                path: "test_chain.db".to_string(),
                pplns_ttl_days: 3,
            },

            stratum: StratumConfig::new_for_test_default(),
            logging: LoggingConfig {
                console: Some(true),
                level: "info".to_string(),
                file: Some("./p2pool.log".to_string()),
                stats_dir: "./logs/stats".to_string(),
            },
            api: ApiConfig {
                hostname: "127.0.0.1".to_string(),
                port: 3000,
                auth_user: None,
                auth_token: None,
                auth_password: None,
                cors_allowed: false,
            },
            electrum: ElectrumConfig::default(),
            forks: ForksConfig::default(),
        };
        config.network = network_config;

        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_clone()
            .returning(ChainStoreHandle::default);

        let (block_fetcher_tx, _block_fetcher_rx) = create_block_fetcher_channel();
        let (validation_tx, _validation_rx) = create_validation_channel();
        let (block_receiver_handle, _block_receiver_rx) = create_block_receiver_channel();
        let monitoring_tx = create_monitoring_event_channel();
        let (response_worker_tx, _response_worker_rx) = create_response_worker_channel();
        let mut node = Node::new(
            config.clone(),
            chain_store_handle,
            block_fetcher_tx,
            validation_tx,
            block_receiver_handle,
            monitoring_tx,
            Arc::new(MockDefaultShareValidator::default()),
            response_worker_tx,
        )
        .expect("Node initialization failed");

        //  Initiate the dial manually!
        let unreachable_peer_multiaddr: libp2p::Multiaddr =
            config.network.dial_peers[0].parse().unwrap();
        node.swarm
            .dial(unreachable_peer_multiaddr.clone())
            .expect("Dial failed to start");

        let start = Instant::now();
        let timeout = tokio::time::sleep(Duration::from_secs(5));
        tokio::pin!(timeout);

        loop {
            tokio::select! {
                event = node.swarm.next() => {
                    match event {
                        Some(SwarmEvent::OutgoingConnectionError { error, .. }) => {
                            let elapsed = start.elapsed();
                            let err_str = error.to_string();
                            let err_str_lower = err_str.to_lowercase();
                            assert!(
                                err_str_lower.contains("timeout")
                                    || err_str_lower.contains("connection refused")
                                    || err_str_lower
                                        .contains("failed to negotiate transport protocol"),
                                "Expected timeout or connection refused error, got: {err_str}"
                            );
                            assert!(
                                elapsed.as_secs_f32() <= 10.0,
                                "Dialing took too long: {elapsed:?}, expected ~10s"
                            );
                            break;
                        }
                        Some(_) => continue,
                        None => panic!("Swarm event stream ended unexpectedly"),
                    }
                }
                _ = &mut timeout => {
                    panic!("Test timed out after 5 seconds, dial timeout not triggered");
                }
            }
        }
    }

    fn build_test_config(listen_address: &str, external_address: Option<String>) -> Config {
        Config {
            network: NetworkConfig {
                listen_address: listen_address.to_string(),
                dial_peers: vec![],
                max_pending_incoming: 10,
                max_pending_outgoing: 10,
                max_established_incoming: 10,
                max_established_outgoing: 10,
                max_established_per_peer: 10,
                max_workbase_per_second: 10,
                max_userworkbase_per_second: 10,
                max_miningshare_per_second: 10,
                max_inventory_per_second: 10,
                max_transaction_per_second: 10,
                max_requests_per_second: 1,
                dial_timeout_secs: 2,
                blocked_ips: vec![],
                external_address,
                dns_seed: false,
                proxy: None,
                onlynet: vec![],
            },
            bitcoinrpc: BitcoinRpcConfig {
                url: "http://localhost:8332".to_string(),
                username: "testuser".to_string(),
                password: "testpass".to_string(),
            },
            store: StoreConfig {
                path: "test_chain.db".to_string(),
                pplns_ttl_days: 3,
            },
            stratum: StratumConfig::new_for_test_default(),
            logging: LoggingConfig {
                console: Some(true),
                level: "info".to_string(),
                file: Some("./p2pool.log".to_string()),
                stats_dir: "./logs/stats".to_string(),
            },
            api: ApiConfig {
                hostname: "127.0.0.1".to_string(),
                port: 3000,
                auth_user: None,
                auth_token: None,
                auth_password: None,
                cors_allowed: false,
            },
            electrum: ElectrumConfig::default(),
            forks: ForksConfig::default(),
        }
    }

    fn build_test_node(config: Config) -> Node {
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_clone()
            .returning(ChainStoreHandle::default);
        let (block_fetcher_tx, _block_fetcher_rx) = create_block_fetcher_channel();
        let (validation_tx, _validation_rx) = create_validation_channel();
        let (block_receiver_handle, _block_receiver_rx) = create_block_receiver_channel();
        let monitoring_tx = create_monitoring_event_channel();
        let (response_worker_tx, _response_worker_rx) = create_response_worker_channel();
        Node::new(
            config,
            chain_store_handle,
            block_fetcher_tx,
            validation_tx,
            block_receiver_handle,
            monitoring_tx,
            Arc::new(MockDefaultShareValidator::default()),
            response_worker_tx,
        )
        .expect("Node initialization failed")
    }

    #[tokio::test]
    async fn test_config_external_address_is_added_to_swarm() {
        let config = build_test_config(
            "/ip4/127.0.0.1/tcp/0",
            Some("/ip4/203.0.113.5/tcp/6884".to_string()),
        );
        let node = build_test_node(config);

        let external_addrs: Vec<_> = node.swarm.external_addresses().cloned().collect();
        let expected: libp2p::Multiaddr = "/ip4/203.0.113.5/tcp/6884".parse().unwrap();
        assert!(
            external_addrs.contains(&expected),
            "Expected external address {expected} not found in {external_addrs:?}"
        );
        assert!(node.external_address_confirmed);
    }

    #[tokio::test]
    async fn test_dns_seeds_enabled_on_network_with_seeds() {
        let mut config = build_test_config("", None);
        config.stratum.chain = Chain::Testnet4;
        config.network.dns_seed = true;
        let node = build_test_node(config);

        assert!(node.dns_seeds.is_some());
    }

    #[tokio::test]
    async fn test_dns_seeds_disabled_by_config() {
        let mut config = build_test_config("", None);
        config.stratum.chain = Chain::Testnet4;
        config.network.dns_seed = false;
        let node = build_test_node(config);

        assert!(node.dns_seeds.is_none());
    }

    /// A node that does not listen still dials its configured peers.
    #[tokio::test]
    async fn test_dial_peers_are_dialed_without_listen_address() {
        let mut config = build_test_config("", None);
        config.network.dial_peers = vec!["/ip4/127.0.0.1/tcp/65535".to_string()];
        let node = build_test_node(config);

        assert_eq!(
            node.swarm
                .network_info()
                .connection_counters()
                .num_pending_outgoing(),
            1
        );
    }

    /// Without a usable system resolver config the node falls back to plain
    /// TCP: `/ip4` dials are accepted and `/dns` dials are refused, instead of
    /// the node failing to start.
    #[tokio::test]
    async fn test_dns_or_tcp_transport_falls_back_to_tcp_without_resolver_config() {
        let mut transport = dns_or_tcp_transport::<TcpTransport>(
            Err(io::Error::other("no nameservers found in config")),
            TcpTransport::new(TcpConfig::default()),
        );
        let dial_opts = TransportDialOpts {
            role: Endpoint::Dialer,
            port_use: PortUse::New,
        };

        let ip_address: Multiaddr = "/ip4/127.0.0.1/tcp/65535".parse().unwrap();
        assert!(transport.dial(ip_address, dial_opts).is_ok());

        let dns_address: Multiaddr = "/dns4/localhost/tcp/65535".parse().unwrap();
        assert!(matches!(
            transport.dial(dns_address, dial_opts),
            Err(TransportError::MultiaddrNotSupported(_))
        ));
    }

    #[tokio::test]
    async fn test_onion_only_discovery_clearnet_candidate_opens_no_connection() {
        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target_listener.local_addr().unwrap().port();
        let mut config = build_test_config("", None);
        config.network.proxy = Some(proxy_listener.local_addr().unwrap().to_string());
        config.network.onlynet = vec!["onion".to_string()];
        config.bitcoinrpc.url = "http://127.0.0.1:8332".to_string();
        let mut node = build_test_node(config);
        let remote_peer = PeerId::random();
        let clearnet_address: Multiaddr =
            format!("/ip4/127.0.0.1/tcp/{target_port}").parse().unwrap();
        node.swarm
            .behaviour_mut()
            .kademlia
            .add_address(&remote_peer, clearnet_address);

        assert!(matches!(
            node.swarm.dial(remote_peer),
            Err(DialError::NoAddresses)
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(200), proxy_listener.accept())
                .await
                .is_err(),
            "A clearnet discovery candidate reached the SOCKS proxy"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(200), target_listener.accept())
                .await
                .is_err(),
            "A clearnet discovery candidate opened a direct TCP connection"
        );
    }

    /// A dial_peer hostname that resolves to a blocked IP is refused by the
    /// transport before any TCP connection is opened. The listener stands in
    /// for the peer: it must never see a connection.
    #[tokio::test]
    async fn test_dns_dial_to_blocked_ip_is_refused_before_connecting() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut config = build_test_config("", None);
        config.network.dial_peers = vec![format!("/dns4/localhost/tcp/{port}")];
        config.network.blocked_ips = vec!["127.0.0.1".to_string()];
        let mut node = build_test_node(config);

        let dial_error = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(SwarmEvent::OutgoingConnectionError { error, .. }) =
                    node.swarm.next().await
                {
                    return error;
                }
            }
        })
        .await
        .expect("Dial should fail");

        assert!(
            tokio::time::timeout(Duration::from_millis(200), listener.accept())
                .await
                .is_err(),
            "No TCP connection should reach a blocked IP, dial error: {dial_error}"
        );
    }

    /// A peer that accepts TCP but never answers the protocol handshake
    /// makes the dial fail at dial_timeout_secs, set on the swarm with
    /// with_connection_timeout in place of the libp2p builder default of
    /// 10 seconds. A 2s setting keeps the test short and still fails if
    /// the default is back in force.
    #[tokio::test]
    async fn test_dial_times_out_at_dial_timeout_secs_not_builder_default() {
        //* Silent peer: accepts the TCP connection, then holds it without
        //* ever answering multistream-select, so only a timeout ends the dial
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let silent_peer = tokio::spawn(async move {
            let (_held_stream, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let mut config = build_test_config("", None);
        config.network.dial_peers = vec![format!("/ip4/127.0.0.1/tcp/{port}")];
        config.network.dial_timeout_secs = 2;
        let start = Instant::now();
        let mut node = build_test_node(config);

        //* Wait at most 5s for the dial error. A swarm still on the 10s
        //* builder default would not fail the dial in time, so the test fails
        let dial_error = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(SwarmEvent::OutgoingConnectionError { error, .. }) =
                    node.swarm.next().await
                {
                    return error;
                }
            }
        })
        .await
        .expect("Dial should time out at dial_timeout_secs, before the 10s builder default");
        let elapsed = start.elapsed();
        silent_peer.abort();

        assert!(
            elapsed >= Duration::from_secs(2),
            "Dial failed after {elapsed:?}, before dial_timeout_secs of 2s: {dial_error}"
        );

        //* The dial must end in the transport timeout, not in some other
        //* handshake failure that happens to land inside the window
        let DialError::Transport(transport_errors) = &dial_error else {
            panic!("Expected a transport dial error, got: {dial_error}");
        };
        assert_eq!(transport_errors.len(), 1, "Dial error: {dial_error}");
        let (_, TransportError::Other(io_error)) = &transport_errors[0] else {
            panic!("Expected a transport upgrade error, got: {dial_error}");
        };
        //* The builder's OrTransport makes the boxed error a
        //* TransportTimeoutError<Either<..>>, so compare against the Timeout
        //* variant's own text instead of downcasting to that type
        let expected_timeout = TransportTimeoutError::<io::Error>::Timeout.to_string();
        assert_eq!(
            io_error.get_ref().map(|error| error.to_string()),
            Some(expected_timeout),
            "Expected a transport timeout, got: {dial_error}"
        );
    }

    /// A failed dial_peer dial reported by the swarm reaches the reconnector,
    /// which ends the pending dial and backs off from 5s to 10s.
    #[tokio::test(start_paused = true)]
    async fn test_outgoing_connection_error_backs_off_dial_peer() {
        let mut config = build_test_config("", None);
        config.network.dial_peers = vec!["/ip4/127.0.0.1/tcp/65535".to_string()];
        let mut node = build_test_node(config);
        let address: Multiaddr = "/ip4/127.0.0.1/tcp/65535".parse().unwrap();
        let connection_id = node
            .peer_reconnector
            .pending_dial(&address)
            .expect("Node::new should have dialed the dial_peer");

        let event = SwarmEvent::OutgoingConnectionError {
            connection_id,
            peer_id: None,
            error: DialError::Transport(vec![(
                address.clone(),
                TransportError::Other(io::Error::other("connection refused")),
            )]),
        };
        node.handle_swarm_event(event).unwrap();

        advance(Duration::from_secs(9)).await;
        assert!(
            node.peer_reconnector.addresses_to_reconnect(&[]).is_empty(),
            "Should still be in 10s backoff"
        );
        advance(Duration::from_secs(2)).await;
        assert_eq!(
            node.peer_reconnector.addresses_to_reconnect(&[]),
            vec![address]
        );
    }

    #[tokio::test]
    async fn test_outgoing_transport_boundary_error_is_handled() {
        let config = build_test_config("", None);
        let mut node = build_test_node(config);
        let event = SwarmEvent::OutgoingConnectionError {
            connection_id: ConnectionId::new_unchecked(7),
            peer_id: None,
            error: DialError::Denied {
                cause: ConnectionDenied::new(DialOutsideTransportBoundary),
            },
        };

        node.handle_swarm_event(event).unwrap();
    }

    #[tokio::test]
    async fn test_no_config_external_address_leaves_unconfirmed() {
        let config = build_test_config("/ip4/127.0.0.1/tcp/0", None);
        let node = build_test_node(config);

        let external_addrs: Vec<_> = node.swarm.external_addresses().cloned().collect();
        assert!(
            external_addrs.is_empty(),
            "Expected no external addresses, got {external_addrs:?}"
        );
        assert!(!node.external_address_confirmed);
    }

    #[tokio::test]
    async fn test_try_confirm_from_routable_observation() {
        let config = build_test_config("/ip4/127.0.0.1/tcp/0", None);
        let mut node = build_test_node(config);
        node.listen_port = Some(7001);

        assert!(!node.external_address_confirmed);

        let observed: libp2p::Multiaddr = "/ip4/93.184.216.34/tcp/54321".parse().unwrap();
        node.try_confirm_external_address(&observed);

        assert!(node.external_address_confirmed);
        let external_addrs: Vec<_> = node.swarm.external_addresses().cloned().collect();
        let expected: libp2p::Multiaddr = "/ip4/93.184.216.34/tcp/7001".parse().unwrap();
        assert!(
            external_addrs.contains(&expected),
            "Expected external address {expected} not found in {external_addrs:?}"
        );
    }

    #[tokio::test]
    async fn test_try_confirm_ignores_private_observation() {
        let config = build_test_config("/ip4/127.0.0.1/tcp/0", None);
        let mut node = build_test_node(config);
        node.listen_port = Some(7002);

        let observed: libp2p::Multiaddr = "/ip4/192.168.1.1/tcp/54321".parse().unwrap();
        node.try_confirm_external_address(&observed);

        assert!(!node.external_address_confirmed);
        let external_addrs: Vec<_> = node.swarm.external_addresses().cloned().collect();
        assert!(
            external_addrs.is_empty(),
            "Expected no external addresses, got {external_addrs:?}"
        );
    }

    #[tokio::test]
    async fn test_try_confirm_noop_when_already_confirmed() {
        let config = build_test_config(
            "/ip4/127.0.0.1/tcp/0",
            Some("/ip4/203.0.113.5/tcp/7003".to_string()),
        );
        let mut node = build_test_node(config);
        node.listen_port = Some(7003);
        assert!(node.external_address_confirmed);

        let observed: libp2p::Multiaddr = "/ip4/198.51.100.99/tcp/54321".parse().unwrap();
        node.try_confirm_external_address(&observed);

        let external_addrs: Vec<_> = node.swarm.external_addresses().cloned().collect();
        let should_not_exist: libp2p::Multiaddr = "/ip4/198.51.100.99/tcp/7003".parse().unwrap();
        assert!(
            !external_addrs.contains(&should_not_exist),
            "Second observation should not override confirmed address"
        );
    }

    #[tokio::test]
    async fn test_try_confirm_noop_when_no_listen_port() {
        let config = build_test_config("/ip4/127.0.0.1/tcp/0", None);
        let mut node = build_test_node(config);
        assert!(node.listen_port.is_none());

        let observed: libp2p::Multiaddr = "/ip4/198.51.100.7/tcp/54321".parse().unwrap();
        node.try_confirm_external_address(&observed);

        assert!(!node.external_address_confirmed);
    }

    #[tokio::test]
    async fn identify_peer_receives_only_configured_onion_address() {
        let onion: Multiaddr =
            "/onion3/2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wyd:56886"
                .parse()
                .unwrap();
        let listen_address = unused_local_address().await;
        let listen_address = format!("/ip4/127.0.0.1/tcp/{}", listen_address.port());
        let mut config = build_test_config(&listen_address, Some(onion.to_string()));
        config.bitcoinrpc.url = "http://127.0.0.1:8332".to_string();
        config.network.proxy = Some("127.0.0.1:9050".to_string());
        config.network.onlynet = vec!["onion".to_string()];
        let mut service = build_test_node(config);
        let mut peer = build_test_node(build_test_config("", None));
        let addresses = tokio::time::timeout(Duration::from_secs(10), async {
            let listener = service
                .swarm
                .by_ref()
                .filter_map(|event| {
                    ready(match event {
                        SwarmEvent::NewListenAddr { address, .. } => Some(address),
                        _ => None,
                    })
                })
                .next()
                .await
                .expect("service should report its loopback listener");
            peer.swarm.dial(listener).unwrap();
            loop {
                tokio::select! {
                    _ = service.swarm.select_next_some() => {}
                    event = peer.swarm.select_next_some() => {
                        if let SwarmEvent::Behaviour(P2PoolBehaviourEvent::Identify(
                            identify::Event::Received { info, .. },
                        )) = event {
                            return info.listen_addrs;
                        }
                    }
                }
            }
        })
        .await
        .expect("peer should receive Identify over the loopback listener");
        assert_eq!(addresses, vec![onion]);
    }

    #[tokio::test]
    async fn test_tor_onion_address_is_the_only_external_address() {
        let listen_address = unused_local_address().await;
        let listen_address = format!("/ip4/127.0.0.1/tcp/{}", listen_address.port());
        let mut config = build_test_config(&listen_address, None);
        config.bitcoinrpc.url = "http://127.0.0.1:8332".to_string();
        config.network.proxy = Some("127.0.0.1:9050".to_string());
        config.network.onlynet = vec!["onion".to_string()];
        config.network.external_address = Some(
            "/onion3/2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wyd:56886".to_string(),
        );
        let node = build_test_node(config);

        let external_addrs: Vec<_> = node.swarm.external_addresses().cloned().collect();
        let expected: Multiaddr =
            "/onion3/2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wyd:56886"
                .parse()
                .unwrap();
        assert_eq!(external_addrs, vec![expected]);
        assert!(node.external_address_confirmed);
    }

    #[tokio::test]
    async fn test_tor_routable_listen_addr_is_not_advertised() {
        let listen_address = unused_local_address().await;
        let listen_address = format!("/ip4/127.0.0.1/tcp/{}", listen_address.port());
        let mut config = build_test_config(&listen_address, None);
        config.bitcoinrpc.url = "http://127.0.0.1:8332".to_string();
        config.network.proxy = Some("127.0.0.1:9050".to_string());
        config.network.onlynet = vec!["onion".to_string()];
        let mut node = build_test_node(config);

        let event = SwarmEvent::NewListenAddr {
            listener_id: ListenerId::next(),
            address: "/ip4/93.184.216.34/tcp/56886".parse().unwrap(),
        };
        node.handle_swarm_event(event).unwrap();

        assert_eq!(node.swarm.external_addresses().count(), 0);
    }

    #[tokio::test]
    async fn test_tor_observed_address_is_not_advertised() {
        let listen_address = unused_local_address().await;
        let listen_address = format!("/ip4/127.0.0.1/tcp/{}", listen_address.port());
        let mut config = build_test_config(&listen_address, None);
        config.bitcoinrpc.url = "http://127.0.0.1:8332".to_string();
        config.network.proxy = Some("127.0.0.1:9050".to_string());
        config.network.onlynet = vec!["onion".to_string()];
        let mut node = build_test_node(config);
        node.listen_port = Some(56886);

        let observed: Multiaddr = "/ip4/93.184.216.34/tcp/54321".parse().unwrap();
        node.try_confirm_external_address(&observed);

        assert_eq!(node.swarm.external_addresses().count(), 0);
    }

    #[tokio::test]
    async fn test_tor_config_with_dns_seed_fails_node_start() {
        let mut config = build_test_config("/ip4/127.0.0.1/tcp/56886", None);
        config.bitcoinrpc.url = "http://127.0.0.1:8332".to_string();
        config.network.dns_seed = true;
        config.network.proxy = Some("127.0.0.1:9050".to_string());
        config.network.onlynet = vec!["onion".to_string()];
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_clone()
            .returning(ChainStoreHandle::default);
        let (block_fetcher_tx, _block_fetcher_rx) = create_block_fetcher_channel();
        let (validation_tx, _validation_rx) = create_validation_channel();
        let (block_receiver_handle, _block_receiver_rx) = create_block_receiver_channel();
        let monitoring_tx = create_monitoring_event_channel();
        let (response_worker_tx, _response_worker_rx) = create_response_worker_channel();

        let result = Node::new(
            config,
            chain_store_handle,
            block_fetcher_tx,
            validation_tx,
            block_receiver_handle,
            monitoring_tx,
            Arc::new(MockDefaultShareValidator::default()),
            response_worker_tx,
        );

        let error = result
            .err()
            .expect("Tor config with dns_seed must be refused");
        assert!(error.to_string().contains("dns_seed"));
    }

    #[test]
    fn test_validate_tor_config_ignores_bitcoin_endpoints_without_tor() {
        let mut config = build_test_config("/ip4/127.0.0.1/tcp/0", None);
        config.bitcoinrpc.url = "http://203.0.113.5:8332".to_string();
        assert!(validate_tor_config(&config).is_ok());
    }

    #[test]
    fn test_validate_tor_config_rejects_clearnet_bitcoin_rpc() {
        let mut config = build_test_config("/ip4/127.0.0.1/tcp/56886", None);
        config.bitcoinrpc.url = "http://203.0.113.5:8332".to_string();
        config.network.proxy = Some("127.0.0.1:9050".to_string());
        config.network.onlynet = vec!["onion".to_string()];
        let error = validate_tor_config(&config).unwrap_err();
        assert!(error.contains("bitcoinrpc.url"));
    }

    #[test]
    fn test_validate_tor_config_rejects_clearnet_zmq() {
        let mut config = build_test_config("/ip4/127.0.0.1/tcp/56886", None);
        config.bitcoinrpc.url = "http://127.0.0.1:8332".to_string();
        config.stratum.zmqpubhashblock = "tcp://203.0.113.5:28332".to_string();
        config.network.proxy = Some("127.0.0.1:9050".to_string());
        config.network.onlynet = vec!["onion".to_string()];
        let error = validate_tor_config(&config).unwrap_err();
        assert!(error.contains("zmqpubhashblock"));
    }

    #[tokio::test]
    async fn test_tor_node_refuses_ip_blocking() {
        let listen_address = unused_local_address().await;
        let listen_address = format!("/ip4/127.0.0.1/tcp/{}", listen_address.port());
        let mut config = build_test_config(&listen_address, None);
        config.bitcoinrpc.url = "http://127.0.0.1:8332".to_string();
        config.network.proxy = Some("127.0.0.1:9050".to_string());
        config.network.onlynet = vec!["onion".to_string()];
        let mut node = build_test_node(config);

        let error = node.block_ip("127.0.0.1".parse().unwrap()).unwrap_err();

        assert!(error.contains("IP blocking is not available"));
        assert!(node.connection_tracker.get_blocked_ips().is_empty());
    }

    #[tokio::test]
    async fn test_clearnet_node_blocks_ip() {
        let config = build_test_config("/ip4/127.0.0.1/tcp/0", None);
        let mut node = build_test_node(config);
        let ip: IpAddr = "203.0.113.5".parse().unwrap();

        node.block_ip(ip).unwrap();

        assert_eq!(node.connection_tracker.get_blocked_ips(), vec![ip]);
    }

    #[tokio::test]
    async fn test_new_listen_addr_resolves_ephemeral_port() {
        let config = build_test_config("/ip4/127.0.0.1/tcp/0", None);
        let mut node = build_test_node(config);
        assert!(node.listen_port.is_none());

        let resolved_addr: libp2p::Multiaddr = "/ip4/192.168.1.10/tcp/45678".parse().unwrap();
        let event = SwarmEvent::NewListenAddr {
            listener_id: ListenerId::next(),
            address: resolved_addr,
        };
        node.handle_swarm_event(event).unwrap();

        assert_eq!(node.listen_port, Some(45678));
    }

    #[tokio::test]
    async fn test_loopback_listener_is_not_advertised() {
        let config = build_test_config("/ip4/127.0.0.1/tcp/0", None);
        let mut node = build_test_node(config);
        let event = SwarmEvent::NewListenAddr {
            listener_id: ListenerId::next(),
            address: "/ip4/127.0.0.1/tcp/45678".parse().unwrap(),
        };
        node.handle_swarm_event(event).unwrap();

        let observed: Multiaddr = "/ip4/93.184.216.34/tcp/54321".parse().unwrap();
        node.try_confirm_external_address(&observed);

        assert_eq!(node.swarm.external_addresses().count(), 0);
    }

    #[tokio::test]
    async fn test_configured_loopback_listen_address_is_not_advertised() {
        let listen_address = format!("/ip4/127.0.0.1/tcp/{}", free_dual_stack_port());
        let mut node = build_test_node(build_test_config(&listen_address, None));
        let event = SwarmEvent::NewListenAddr {
            listener_id: ListenerId::next(),
            address: listen_address.parse().unwrap(),
        };
        node.handle_swarm_event(event).unwrap();

        let observed: Multiaddr = "/ip4/93.184.216.34/tcp/54321".parse().unwrap();
        node.try_confirm_external_address(&observed);

        assert_eq!(node.swarm.external_addresses().count(), 0);
    }

    fn ping_failure(peer: PeerId, connection: ConnectionId) -> libp2p::ping::Event {
        libp2p::ping::Event {
            peer,
            connection,
            result: Err(Failure::Timeout),
        }
    }

    #[tokio::test]
    async fn test_ping_threshold_closes_connection_and_clears_count() {
        let mut node = build_test_node(build_test_config("/ip4/127.0.0.1/tcp/0", None));
        let peer = PeerId::random();
        let connection = ConnectionId::new_unchecked(7);

        node.handle_ping_event(ping_failure(peer, connection));
        node.handle_ping_event(ping_failure(peer, connection));
        assert_eq!(node.connection_tracker.ping_failures(connection), 2);

        // The third reported failure reaches the threshold: the connection is
        // closed and its count reset.
        node.handle_ping_event(ping_failure(peer, connection));
        assert_eq!(node.connection_tracker.ping_failures(connection), 0);

        let health = node.p2p_health();
        assert_eq!(health.ping_failures_total, 3);
        assert_eq!(health.connections_closed_unresponsive_total, 1);
    }

    #[tokio::test]
    async fn test_ping_success_resets_failure_count() {
        let mut node = build_test_node(build_test_config("/ip4/127.0.0.1/tcp/0", None));
        let peer = PeerId::random();
        let connection = ConnectionId::new_unchecked(7);

        node.handle_ping_event(ping_failure(peer, connection));
        node.handle_ping_event(ping_failure(peer, connection));
        assert_eq!(node.connection_tracker.ping_failures(connection), 2);

        node.handle_ping_event(libp2p::ping::Event {
            peer,
            connection,
            result: Ok(Duration::from_millis(20)),
        });
        assert_eq!(node.connection_tracker.ping_failures(connection), 0);
    }

    #[tokio::test]
    async fn test_failed_ping_leaves_round_trip_times_unchanged() {
        let mut node = build_test_node(build_test_config("/ip4/127.0.0.1/tcp/0", None));
        let peer = PeerId::random();
        let connection = ConnectionId::new_unchecked(7);
        let endpoint = ConnectedPoint::Dialer {
            address: "/ip4/1.2.3.4/tcp/46884".parse().unwrap(),
            role_override: Endpoint::Dialer,
            port_use: PortUse::New,
        };
        node.connection_tracker.handle_established(peer, &endpoint);
        node.connection_tracker
            .record_round_trip_time(&peer, Duration::from_millis(32));
        let peer_infos = node.connection_tracker.get_peer_infos();

        node.handle_ping_event(ping_failure(peer, connection));

        let peer_infos_after_failure = node.connection_tracker.get_peer_infos();
        assert_eq!(peer_infos_after_failure.len(), 1);
        assert_eq!(
            peer_infos_after_failure[0].latest_round_trip_time_milliseconds,
            peer_infos[0].latest_round_trip_time_milliseconds
        );
        assert_eq!(
            peer_infos_after_failure[0].smoothed_round_trip_time_milliseconds,
            peer_infos[0].smoothed_round_trip_time_milliseconds
        );
    }

    #[tokio::test]
    async fn test_ping_unsupported_is_not_counted() {
        let mut node = build_test_node(build_test_config("/ip4/127.0.0.1/tcp/0", None));
        let peer = PeerId::random();
        let connection = ConnectionId::new_unchecked(7);

        node.handle_ping_event(libp2p::ping::Event {
            peer,
            connection,
            result: Err(Failure::Unsupported),
        });
        assert_eq!(node.connection_tracker.ping_failures(connection), 0);

        node.handle_ping_event(ping_failure(peer, connection));
        assert_eq!(node.connection_tracker.ping_failures(connection), 1);
    }

    fn connection_closed(
        peer_id: PeerId,
        connection: u64,
        remaining: u32,
    ) -> SwarmEvent<P2PoolBehaviourEvent> {
        SwarmEvent::ConnectionClosed {
            peer_id,
            connection_id: ConnectionId::new_unchecked(connection as usize),
            endpoint: libp2p::core::ConnectedPoint::Dialer {
                address: "/ip4/1.2.3.4/tcp/46884".parse().unwrap(),
                role_override: libp2p::core::Endpoint::Dialer,
                port_use: libp2p::core::transport::PortUse::New,
            },
            num_established: remaining,
            cause: None,
        }
    }

    /// Closing one of two connections to a peer must keep its request service:
    /// removing it would drop the peer's queued requests while it is still
    /// connected. Only the last close tears the peer down.
    #[tokio::test]
    async fn test_peer_torn_down_only_when_last_connection_closes() {
        let mut node = build_test_node(build_test_config("/ip4/127.0.0.1/tcp/0", None));
        let peer = PeerId::random();
        node.request_response_handler.add_peer(peer);

        node.handle_swarm_event(connection_closed(peer, 1, 1))
            .unwrap();
        assert!(node.request_response_handler.has_peer(&peer));

        node.handle_swarm_event(connection_closed(peer, 2, 0))
            .unwrap();
        assert!(!node.request_response_handler.has_peer(&peer));
    }

    #[test]
    fn test_connection_close_cause_reports_active_close() {
        assert_eq!(connection_close_cause(None), "active close");
    }

    #[test]
    fn test_connection_close_cause_reports_keep_alive_timeout() {
        assert_eq!(
            connection_close_cause(Some(&ConnectionError::KeepAliveTimeout)),
            "keep-alive timeout"
        );
    }

    /// The I/O error message can carry a peer address, so only its kind
    /// may appear in the log.
    #[test]
    fn test_connection_close_cause_reports_io_error_kind_only() {
        let error = ConnectionError::IO(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "reset by /onion3/exampleonionaddress:56886",
        ));
        let cause = connection_close_cause(Some(&error));

        assert_eq!(cause, "I/O error: ConnectionReset");
        assert!(!cause.contains("onion"));
    }

    #[tokio::test]
    async fn test_tor_node_refuses_clearnet_dial() {
        let listen_address = unused_local_address().await;
        let listen_address = format!("/ip4/127.0.0.1/tcp/{}", listen_address.port());
        let mut config = build_test_config(&listen_address, None);
        config.bitcoinrpc.url = "http://127.0.0.1:8332".to_string();
        config.network.proxy = Some("127.0.0.1:9050".to_string());
        config.network.onlynet = vec!["onion".to_string()];
        let mut node = build_test_node(config);
        let clearnet_peer: Multiaddr = "/ip4/203.0.113.5/tcp/56886".parse().unwrap();

        let error = node.swarm.dial(clearnet_peer).unwrap_err();

        assert!(matches!(
            error,
            DialError::Denied { cause }
                if cause
                    .downcast_ref::<DialOutsideTransportBoundary>()
                    .is_some()
        ));
    }
}
