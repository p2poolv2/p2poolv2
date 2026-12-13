// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use bitcoin::address::NetworkChecked;
use bitcoin::{Address, Network};
use bitcoindrpc::BitcoinRpcConfig;
use config::{
    Config as LayeredConfig, ConfigError as LayeredConfigError, Environment, File, Source,
    ValueKind,
};
use p2poolv2_wallet::Address as ShareAddress;
use serde::Deserialize;
use std::marker::PhantomData;
use std::str::FromStr;

mod chain;
pub use chain::{Chain, UnknownChainError};

/// Default version mask for BIP 323 version rolling.
pub const DEFAULT_VERSION_MASK: i32 = 0x1fffe000;

/// Error type for configuration parsing and validation.
#[derive(Debug, Clone)]
pub struct ConfigError {
    pub message: String,
}

impl std::error::Error for ConfigError {}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.message)
    }
}

/// Parse and validate a bitcoin address string for a given network.
pub fn parse_address(address: &str, network: Network) -> Result<Address, ConfigError> {
    let parsed_address = Address::from_str(address).map_err(|error| ConfigError {
        message: format!("Invalid address: {error}"),
    })?;

    parsed_address
        .require_network(network)
        .map_err(|_| ConfigError {
            message: format!("Address does not match network: {network}"),
        })
}

/// Parse and validate a share chain address string for a given network.
///
/// Kept separate from [`parse_address`] because the two live on different
/// chains: this one owns share coinbase outputs, that one receives bitcoin.
pub fn parse_share_address(address: &str, network: Network) -> Result<ShareAddress, ConfigError> {
    ShareAddress::from_str(address)
        .map_err(|error| ConfigError {
            message: format!("Invalid share chain address: {error}"),
        })?
        .require_network(network)
        .map_err(|error| ConfigError {
            message: format!("Invalid share chain address: {error}"),
        })
}

/// Max length for pool signature P2Poolv2 + 8 more bytes for users to add
pub const MAX_POOL_SIGNATURE_LENGTH: usize = 16;

/// Maximum donation or fee cut, in basis points (100%).
///
/// This crate does not depend on p2poolv2_lib, so the bound is repeated here.
const MAX_CUT_BASIS_POINTS: u16 = 10_000;

/// Share chain consensus cap on donation and fee, in basis points (2%). It
/// bounds each cut and their sum. P2Poolv2 peers reject a share above it, so a
/// P2Poolv2 node refuses to start with a config that would produce one.
///
/// This crate does not depend on p2poolv2_lib, so the bound is repeated here.
const MAX_SHARE_CHAIN_DONATION_AND_FEE_BASIS_POINTS: u16 = 200;

/// Pool operating mode.
///
/// P2Poolv2 mode runs the full share chain with ASERT difficulty and
/// P2P networking.  Hydrapool mode runs a standalone PPLNS pool where
/// the share chain ASERT difficulty is not enforced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum PoolMode {
    /// Full P2Poolv2 share chain mode (default)
    #[serde(alias = "P2Poolv2", alias = "p2poolv2")]
    #[default]
    P2poolv2,
    /// Standalone PPLNS pool mode
    #[serde(alias = "Hydrapool", alias = "hydrapool")]
    Hydrapool,
}

/// Marker type for raw (unparsed) StratumConfig state
#[derive(Debug, Clone, Default)]
pub struct Raw;

/// Marker type for parsed (validated) StratumConfig state
#[derive(Debug, Clone)]
pub struct Parsed;

#[derive(Debug, Clone, Deserialize)]
#[serde(bound(deserialize = "State: Default"))]
pub struct StratumConfig<State = Raw> {
    /// The hostname for the Stratum server
    pub hostname: String,
    /// The port for the Stratum server
    pub port: u16,
    /// The start difficulty for all miners that connect to the server
    pub start_difficulty: u64,
    /// The minimum difficulty for the pool
    pub minimum_difficulty: u64,
    /// The maximum difficulty for the pool, if set to None, it is not enforced
    pub maximum_difficulty: Option<u64>,
    /// The address for solo mining payouts
    pub solo_address: Option<String>,
    /// The ZMQ publisher address for block hashes
    pub zmqpubhashblock: String,
    /// The bitcoin address to use for first jobs when there are no shares (string in Raw state)
    pub bootstrap_address: String,
    /// The donation address for developers (string in Raw state)
    pub donation_address: Option<String>,
    /// The donation basis points
    pub donation: Option<u16>,
    /// The fee address (string in Raw state)
    pub fee_address: Option<String>,
    /// The fee basis points
    pub fee: Option<u16>,
    /// Share chain address owning every share this pool mines (string in Raw
    /// state). When set, miners need not send `p2p=` in the stratum password,
    /// and one that disagrees with this address is rejected at authorize.
    /// P2Poolv2 mode only; Hydrapool builds no share commitment.
    pub miner_address: Option<String>,
    /// The chain to mine on, read from the `network` key: "main", "test",
    /// "testnet4", "testnet5", "signet" or "regtest". Use `network()` for the
    /// rust-bitcoin network.
    #[serde(rename = "network", deserialize_with = "deserialize_chain")]
    pub chain: Chain,
    /// The version mask to use for version-rolling
    #[serde(deserialize_with = "deserialize_version_mask")]
    pub version_mask: i32,
    /// Test config to ignore difficulty
    pub ignore_difficulty: Option<bool>,
    /// Optional pool signature to include in coinbase
    pub pool_signature: Option<String>,
    /// Maximum concurrent stratum connections. Default: 90% of OS fd limit.
    pub max_connections: Option<u32>,
    /// Optional port for the TLS listener. The plain `port` keeps working
    /// unchanged; miners connect to this one with `stratum+ssl://`.
    pub tls_port: Option<u16>,
    /// PEM certificate chain for the TLS listener, for example a Let's Encrypt
    /// `fullchain.pem`. Required together with `tls_port` and `tls_key_path`.
    pub tls_cert_path: Option<String>,
    /// PEM private key for the TLS listener, for example a Let's Encrypt
    /// `privkey.pem`. Required together with `tls_port` and `tls_cert_path`.
    pub tls_key_path: Option<String>,
    /// Wait for the share chain to be current before accepting stratum
    /// connections. Set to false when bootstrapping a new network.
    #[serde(default = "default_wait_for_chain_sync")]
    pub wait_for_chain_sync: bool,
    /// Pool operating mode. Defaults to P2Poolv2 when not specified.
    #[serde(default)]
    pub mode: PoolMode,

    // Parsed addresses - only available when State = Parsed
    #[serde(skip)]
    pub bootstrap_address_parsed: Option<Address<NetworkChecked>>,
    #[serde(skip)]
    pub donation_address_parsed: Option<Address<NetworkChecked>>,
    #[serde(skip)]
    pub fee_address_parsed: Option<Address<NetworkChecked>>,
    #[serde(skip)]
    pub miner_address_parsed: Option<ShareAddress>,

    #[serde(skip)]
    #[serde(default)]
    _state: PhantomData<State>,
}

/// Check the optional TLS listener settings.
///
/// The three settings are all or nothing: a half configured listener would
/// either serve plain stratum to miners that asked for TLS or fail at bind
/// time with a message that does not name the missing key. The TLS port must
/// also differ from the plain port, which keeps serving plain stratum.
fn validate_tls_settings<State>(config: &StratumConfig<State>) -> Result<(), ConfigError> {
    let tls_port_set = config.tls_port.is_some();
    let tls_cert_path_set = config.tls_cert_path.is_some();
    let tls_key_path_set = config.tls_key_path.is_some();
    if !tls_port_set && !tls_cert_path_set && !tls_key_path_set {
        return Ok(());
    }
    let mut missing_keys: Vec<&str> = Vec::with_capacity(3);
    if !tls_port_set {
        missing_keys.push("tls_port");
    }
    if !tls_cert_path_set {
        missing_keys.push("tls_cert_path");
    }
    if !tls_key_path_set {
        missing_keys.push("tls_key_path");
    }
    if !missing_keys.is_empty() {
        let missing = missing_keys.join(", ");
        return Err(ConfigError {
            message: format!("TLS listener is missing {missing}"),
        });
    }
    if config.tls_port == Some(config.port) {
        let plain_port = config.port;
        return Err(ConfigError {
            message: format!("tls_port {plain_port} must differ from the plain port"),
        });
    }
    Ok(())
}

impl StratumConfig<Raw> {
    /// Reject a donation or fee, or their sum, above the share chain cap.
    fn validate_share_chain_donation_and_fee(&self) -> Result<(), ConfigError> {
        let donation = self.donation.unwrap_or(0);
        let fee = self.fee.unwrap_or(0);
        if donation > MAX_SHARE_CHAIN_DONATION_AND_FEE_BASIS_POINTS
            || fee > MAX_SHARE_CHAIN_DONATION_AND_FEE_BASIS_POINTS
            || u32::from(donation) + u32::from(fee)
                > u32::from(MAX_SHARE_CHAIN_DONATION_AND_FEE_BASIS_POINTS)
        {
            return Err(ConfigError {
                message: format!(
                    "donation {donation} and fee {fee} must each be at most \
                     {MAX_SHARE_CHAIN_DONATION_AND_FEE_BASIS_POINTS} basis points, and so must \
                     their sum, in p2poolv2 mode"
                ),
            });
        }
        Ok(())
    }

    /// Parse and validate addresses, converting from Raw to Parsed state.
    ///
    /// Donation and fee are bounded at 10000 basis points in every mode, and
    /// in P2Poolv2 mode each and their sum at the share chain cap of 200.
    pub fn parse(self) -> Result<StratumConfig<Parsed>, ConfigError> {
        if self.pool_signature.clone().unwrap_or("".to_string()).len() > MAX_POOL_SIGNATURE_LENGTH {
            return Err(ConfigError {
                message: format!("Pool signature length is limited to {MAX_POOL_SIGNATURE_LENGTH}"),
            });
        }

        validate_tls_settings(&self)?;

        if let Some(donation) = self
            .donation
            .filter(|donation| *donation > MAX_CUT_BASIS_POINTS)
        {
            return Err(ConfigError {
                message: format!(
                    "donation {donation} must be in the range 0..={MAX_CUT_BASIS_POINTS} basis points"
                ),
            });
        }

        if let Some(fee) = self.fee.filter(|fee| *fee > MAX_CUT_BASIS_POINTS) {
            return Err(ConfigError {
                message: format!(
                    "fee {fee} must be in the range 0..={MAX_CUT_BASIS_POINTS} basis points"
                ),
            });
        }

        if self.mode == PoolMode::P2poolv2 {
            self.validate_share_chain_donation_and_fee()?;
        }

        if self.donation_address.is_some() != self.donation.is_some() {
            return Err(ConfigError {
                message: "donation_address and donation must both be set or both be unset"
                    .to_string(),
            });
        }

        if self.fee_address.is_some() != self.fee.is_some() {
            return Err(ConfigError {
                message: "fee_address and fee must both be set or both be unset".to_string(),
            });
        }

        // Hydrapool never builds a share commitment, so a share chain address
        // could not be used there. Fail at startup rather than let an operator
        // believe their shares are being assigned to it.
        if self.miner_address.is_some() && self.mode == PoolMode::Hydrapool {
            return Err(ConfigError {
                message:
                    "miner_address cannot be set when mode is hydrapool, which has no share chain"
                        .to_string(),
            });
        }

        let network = self.network();

        // The network should be one we support an hrp for.
        if self.mode == PoolMode::P2poolv2 {
            p2poolv2_wallet::expected_hrp(network).map_err(|error| ConfigError {
                message: format!(
                    "Network {} cannot be used for a share chain: {error}",
                    self.chain
                ),
            })?;
        }

        let bootstrap_address_parsed = parse_address(&self.bootstrap_address, network)?;

        let miner_address_parsed = self
            .miner_address
            .as_ref()
            .map(|address| parse_share_address(address, network))
            .transpose()?;

        let donation_address_parsed = self
            .donation_address
            .as_ref()
            .map(|addr| parse_address(addr, network))
            .transpose()?;

        let fee_address_parsed = self
            .fee_address
            .as_ref()
            .map(|addr| parse_address(addr, network))
            .transpose()?;

        Ok(StratumConfig {
            hostname: self.hostname,
            port: self.port,
            start_difficulty: self.start_difficulty,
            minimum_difficulty: self.minimum_difficulty,
            maximum_difficulty: self.maximum_difficulty,
            solo_address: self.solo_address,
            zmqpubhashblock: self.zmqpubhashblock,
            bootstrap_address: self.bootstrap_address,
            donation_address: self.donation_address,
            donation: self.donation,
            fee_address: self.fee_address,
            fee: self.fee,
            miner_address: self.miner_address,
            chain: self.chain,
            version_mask: self.version_mask,
            ignore_difficulty: self.ignore_difficulty,
            pool_signature: self.pool_signature,
            max_connections: self.max_connections,
            tls_port: self.tls_port,
            tls_cert_path: self.tls_cert_path,
            tls_key_path: self.tls_key_path,
            wait_for_chain_sync: self.wait_for_chain_sync,
            mode: self.mode,
            bootstrap_address_parsed: Some(bootstrap_address_parsed),
            donation_address_parsed,
            fee_address_parsed,
            miner_address_parsed,
            _state: PhantomData,
        })
    }
}

impl<State> StratumConfig<State> {
    /// The rust-bitcoin network for this config's chain, used for address
    /// validation and anything else that does not tell testnet4 and testnet5
    /// apart.
    pub fn network(&self) -> Network {
        self.chain.bitcoin_network()
    }
}

impl StratumConfig<Parsed> {
    /// Get the parsed and validated bootstrap address
    pub fn bootstrap_address(&self) -> &Address<NetworkChecked> {
        self.bootstrap_address_parsed
            .as_ref()
            .expect("bootstrap_address_parsed should always be Some in Parsed state")
    }

    /// Get the parsed and validated donation address, if any
    pub fn donation_address(&self) -> Option<&Address<NetworkChecked>> {
        self.donation_address_parsed.as_ref()
    }

    /// Get the parsed and validated fee address, if any
    pub fn fee_address(&self) -> Option<&Address<NetworkChecked>> {
        self.fee_address_parsed.as_ref()
    }

    /// Get the pool wide share chain address, if the operator configured one.
    ///
    /// When present every share this pool mines is owned by this address, and a
    /// miner supplying a different one in `p2p=` is rejected at authorize.
    pub fn miner_address(&self) -> Option<ShareAddress> {
        self.miner_address_parsed
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl StratumConfig<Raw> {
    /// Helper for tests to create a basic StratumConfig
    /// Uses regtest network by default with a valid regtest address
    pub fn new_for_test_default() -> Self {
        StratumConfig {
            hostname: "127.0.0.1".to_string(),
            port: 3333,
            start_difficulty: 1,
            minimum_difficulty: 1,
            maximum_difficulty: Some(1000),
            solo_address: None,
            zmqpubhashblock: "tcp://127.0.0.1:28332".to_string(),
            bootstrap_address: "tb1qyazxde6558qj6z3d9np5e6msmrspwpf6k0qggk".to_string(),
            donation_address: None,
            donation: None,
            fee_address: None,
            fee: None,
            miner_address: None,
            chain: Chain::Signet,
            version_mask: DEFAULT_VERSION_MASK,
            ignore_difficulty: None,
            pool_signature: None,
            max_connections: None,
            tls_port: None,
            tls_cert_path: None,
            tls_key_path: None,
            wait_for_chain_sync: true,
            mode: PoolMode::default(),
            bootstrap_address_parsed: None,
            donation_address_parsed: None,
            fee_address_parsed: None,
            miner_address_parsed: None,
            _state: PhantomData,
        }
    }
}

/// Helper function to deserialize the chain from the config file's `network` key.
/// Possible values are: main, test, testnet4, testnet5, signet, regtest
fn deserialize_chain<'de, D>(deserializer: D) -> Result<Chain, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let chain_name: String = serde::Deserialize::deserialize(deserializer)?;
    Chain::from_str(&chain_name).map_err(serde::de::Error::custom)
}

fn deserialize_version_mask<'de, D>(deserializer: D) -> Result<i32, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let hex_string: String = serde::Deserialize::deserialize(deserializer)?;
    i32::from_str_radix(&hex_string, 16).map_err(serde::de::Error::custom)
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    pub listen_address: String,
    /// Peers to dial at startup and reconnect to with backoff. Optional;
    /// when absent the node finds peers through DNS seeds alone.
    #[serde(default)]
    pub dial_peers: Vec<String>,
    pub max_pending_incoming: u32,
    pub max_pending_outgoing: u32,
    pub max_established_incoming: u32,
    pub max_established_outgoing: u32,
    pub max_established_per_peer: u32,
    pub max_workbase_per_second: u32,
    pub max_userworkbase_per_second: u32,
    pub max_miningshare_per_second: u32,
    pub max_inventory_per_second: u32,
    pub max_transaction_per_second: u32,
    pub max_requests_per_second: u64,
    pub dial_timeout_secs: u64,
    /// IP addresses to block from connecting. Connections from these IPs
    /// are immediately disconnected.
    #[serde(default)]
    pub blocked_ips: Vec<String>,
    /// Optional external address override for nodes behind NAT.
    /// If set, this address is advertised to peers via the identify protocol.
    /// Format: Multiaddr string, e.g. "/ip4/203.0.113.1/tcp/6884"
    /// With `onlynet = ["onion"]` it must be the node's onion address, e.g.
    /// "/onion3/<56 base32 characters>:56886", like Bitcoin Core's
    /// `-externalip` for an onion service.
    #[serde(default)]
    pub external_address: Option<String>,
    // Fall back to the built-in DNS seeds for this network when no peer is
    // connected. Seeds are queried at startup without dial_peers, or 10s
    // after startup when dial_peers are set but none connected. Set false
    // to rely only on dial_peers.
    #[serde(default = "default_dns_seed")]
    pub dns_seed: bool,
    /// SOCKS5 proxy for outbound peer connections, like Bitcoin Core's
    /// `-proxy`: the tor daemon's SOCKS port as an IP literal and port, for
    /// example "127.0.0.1:9050". A hostname is rejected, because resolving
    /// it would itself be a DNS lookup outside Tor. Used only together with
    /// `onlynet = ["onion"]`.
    /// A proxy outside loopback exposes the clear
    /// SOCKS hop and destination onion names to the intervening network.
    #[serde(default)]
    pub proxy: Option<String>,
    /// Networks to make peer connections on, like Bitcoin Core's `-onlynet`.
    /// Empty (the default) keeps plain TCP networking. `["onion"]` makes the
    /// node Tor-only: every peer connection goes through `proxy` to an onion
    /// address and nothing is dialed directly. No other value is supported
    /// yet.
    /// This transport applies that rule to outbound peer dials; inbound onion
    /// peers arrive through the separately configured loopback listener.
    #[serde(default)]
    pub onlynet: Vec<String>,
}

impl NetworkConfig {
    /// Whether `onlynet` asks for Tor-only networking.
    pub fn is_onion_only(&self) -> bool {
        self.onlynet == [ONLYNET_ONION]
    }
}

/// The `onlynet` value for Tor-only networking, as Bitcoin Core spells it.
pub const ONLYNET_ONION: &str = "onion";

fn default_dns_seed() -> bool {
    true
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            listen_address: "".to_string(),
            dial_peers: vec![],
            max_pending_incoming: 10,
            max_pending_outgoing: 10,
            max_established_incoming: 50,
            max_established_outgoing: 50,
            // Two, not one: when two nodes dial each other at the same moment
            // each can keep its own outbound connection and refuse the other's
            // inbound one, so with a limit of one both connections close and
            // they retry. A second slot lets both survive. More only duplicates
            // traffic, as libp2p multiplexes every protocol over one connection.
            max_established_per_peer: 2,
            max_workbase_per_second: 10,
            max_userworkbase_per_second: 10,
            max_miningshare_per_second: 100,
            max_inventory_per_second: 100,
            max_transaction_per_second: 100,
            max_requests_per_second: 100,
            dial_timeout_secs: 10,
            blocked_ips: vec![],
            external_address: None,
            dns_seed: true,
            proxy: None,
            onlynet: vec![],
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct StoreConfig {
    pub path: String,
    /// Time-to-live for PPLNS shares (in days)
    #[serde(default = "default_pplns_ttl_days")]
    pub pplns_ttl_days: u64,
}

fn default_wait_for_chain_sync() -> bool {
    true
}

fn default_pplns_ttl_days() -> u64 {
    7
}

#[derive(Debug, Deserialize, Default, Clone)]
pub struct LoggingConfig {
    /// Log to file if specified
    pub file: Option<String>,
    /// Log level (defaults to "info")
    #[serde(default = "default_log_level")]
    pub level: String,
    /// Directory for stats
    #[serde(default = "default_stats_dir")]
    pub stats_dir: String,
    /// Log to stdout if `true`
    #[serde(default = "default_log_console")]
    pub console: Option<bool>,
}

fn default_log_console() -> Option<bool> {
    Some(true)
}

fn default_log_level() -> String {
    "info".to_string()
}

fn default_stats_dir() -> String {
    "./logs/stats".to_string()
}

#[derive(Deserialize, Clone)]
pub struct ApiConfig {
    /// The address the API server listens on: an IP literal or a
    /// hostname. A hostname is resolved at startup and the server
    /// listens on every address it resolves to. Prefer an IP literal
    /// in production so the bound addresses do not depend on DNS.
    pub hostname: String,
    /// The port for the API server
    pub port: u16,
    /// Optional authentication username
    pub auth_user: Option<String>,
    /// Optional authentication token (salt$hmac format, used by the server)
    pub auth_token: Option<String>,
    /// Optional raw password for CLI client authentication (not used by server)
    pub auth_password: Option<String>,
    /// Enable permissive CORS for the API server
    #[serde(default)]
    pub cors_allowed: bool,
}

/// Custom Debug to redact password
impl std::fmt::Debug for ApiConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ApiConfig")
            .field("hostname", &self.hostname)
            .field("port", &self.port)
            .field("auth_user", &self.auth_user)
            .field("auth_token", &"[redacted]")
            .field("auth_password", &"[redacted]")
            .field("cors_allowed", &self.cors_allowed)
            .finish()
    }
}

/// Configuration for the Electrum wallet server.
///
/// The server speaks Electrum JSON-RPC over plain TCP and is meant for the
/// operator's own wallet only, so it binds localhost by default and has no
/// TLS or client authentication. It is off unless the `[electrum]` section
/// enables it.
#[derive(Debug, Deserialize, Clone)]
pub struct ElectrumConfig {
    /// Start the Electrum server with the node
    #[serde(default)]
    pub enabled: bool,
    /// The hostname the Electrum server binds to
    #[serde(default = "default_electrum_hostname")]
    pub hostname: String,
    /// The port the Electrum server binds to
    #[serde(default = "default_electrum_port")]
    pub port: u16,
    /// Maximum number of concurrent wallet connections
    #[serde(default = "default_electrum_max_connections")]
    pub max_connections: u32,
}

fn default_electrum_hostname() -> String {
    "127.0.0.1".to_string()
}

/// Conventional Electrum TCP port.
fn default_electrum_port() -> u16 {
    50001
}

/// Local wallets only, so a small cap is plenty.
fn default_electrum_max_connections() -> u32 {
    64
}

impl Default for ElectrumConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            hostname: default_electrum_hostname(),
            port: default_electrum_port(),
            max_connections: default_electrum_max_connections(),
        }
    }
}

/// Configuration for the no-PoW load-test simulation.
///
/// Only acted upon when a binary is built with the `sim` cargo feature; the
/// field is always present in `Config` so non-sim builds parse the same config
/// files without error.
/// See docs/simulation/load-test-plan.md.
#[derive(Debug, Deserialize, Clone)]
pub struct SimConfig {
    /// Master switch for this node's sim emitter / statistical block-find.
    #[serde(default)]
    pub enabled: bool,
    /// This node's payout identity (bitcoin address); should be distinct per node.
    pub miner_address: String,
    /// This node's share chain identity. Cannot be derived from `miner_address`
    /// -- different chain, different key -- so it is supplied separately.
    /// Falls back to `[stratum] miner_address` when omitted.
    #[serde(default)]
    pub share_address: Option<String>,
    /// Modeled hashrate Hᵢ in hashes/sec; sets the emission rate.
    pub hashrate: f64,
    /// Expected number of shares per bitcoin block (global; same on all nodes).
    pub block_to_share_ratio: u64,
    /// Per-node RNG seed for reproducible emission/block-find. Should differ per
    /// node so timelines decorrelate; omit for a nondeterministic seed. A cheap
    /// RNG is fine — this is a simulation, not entropy that guards funds.
    #[serde(default)]
    pub seed: Option<u64>,
    /// Artificial delay (milliseconds) applied to this node's outbound share
    /// announcements, modeling network latency. Over loopback, propagation is
    /// otherwise near-instant and the chain stays linear; a non-zero delay
    /// widens the window for concurrent emission, so uncles appear and uncle
    /// rate tracks this value. Default 0 (no delay).
    #[serde(default)]
    pub propagation_delay_ms: Option<u64>,
    /// Unix time (seconds) to use as the ASERT difficulty anchor instead of the
    /// genesis timestamp. The fixed regtest genesis is dated in the past, so the
    /// share chain is permanently "behind schedule" and ASERT stays floored at
    /// the easy clamp (the chain races, never reaching a steady rate). Setting
    /// this to ~launch time lets ASERT regulate around the 10s target. MUST be
    /// identical across all nodes (the harness writes one shared value) or their
    /// ASERT targets diverge and shares are rejected.
    #[serde(default)]
    pub asert_anchor_time: Option<u64>,
    /// Total network hashrate (hashes/sec) = sum over all nodes. Used to anchor
    /// the genesis difficulty at the steady-state value (`hashrate · 10s / 2^32`)
    /// so the chain starts regulated instead of climbing from the easy clamp for
    /// ~15-20 min. MUST be identical across nodes (it sets the genesis target,
    /// hence the genesis hash). Omit to keep the fixed genesis target.
    #[serde(default)]
    pub network_hashrate: Option<u64>,
    /// Sim-only override of the ASERT ideal block time (seconds). Smaller =
    /// more blocks per minute (time-compressed runs for faster data). MUST be
    /// identical across nodes (ASERT consensus). Omit for the default 10s.
    #[serde(default)]
    pub ideal_block_time_secs: Option<u32>,
}

/// Config for p2poolv2 nodes
///
/// The network config switches to defaults if not provided. This is
/// the case for standalone PPLNS pools like Hydrapool.
#[derive(Debug, Deserialize, Clone)]
#[allow(dead_code)]
pub struct Config {
    #[serde(default)]
    pub network: NetworkConfig,
    pub store: StoreConfig,
    pub stratum: StratumConfig,
    pub bitcoinrpc: BitcoinRpcConfig,
    pub logging: LoggingConfig,
    pub api: ApiConfig,
    #[serde(default)]
    pub electrum: ElectrumConfig,
    #[serde(default)]
    pub forks: ForksConfig,
}

/// Optional overrides of the share chain fork activation heights.
///
/// The defaults for each network live in code, in `p2poolv2_lib::forks`. A
/// value set here replaces that default for this node only. Every node on a
/// network must use the same heights, or nodes disagree on share validity and
/// the network splits, so the node logs a warning for each override. Leave
/// the `[forks]` section out to use the defaults.
#[derive(Debug, Deserialize, Clone, Default, PartialEq, Eq)]
pub struct ForksConfig {
    /// Share chain height from which the coinbase carries at most a fixed
    /// number of miner outputs, paid by the raffled tail split.
    #[serde(default)]
    pub capped_coinbase_height: Option<u32>,
}

#[allow(dead_code)]
impl Config {
    /// Load the config from `path`, apply `P2POOL_` environment overrides,
    /// and validate values that deserialization alone cannot check.
    pub fn load(path: &str) -> Result<Self, config::ConfigError> {
        validate_configuration_roots(path, &["sim"])?;
        let config: Config = config::Config::builder()
            .add_source(config::File::with_name(path))
            // Nesting uses `__` so that a single `_` stays part of a field name.
            // With a single-underscore separator, P2POOL_STORE_PPLNS_TTL_DAYS
            // addresses store.pplns.ttl.days, which does not exist, and the
            // override is silently discarded. See the env_override tests.
            .add_source(
                config::Environment::with_prefix("P2POOL")
                    .prefix_separator("_")
                    .separator("__"),
            )
            .build()?
            .try_deserialize()?;
        config.validate_api_port()?;
        config.validate_max_requests_per_second()?;
        config.validate_stratum_difficulties()?;
        Ok(config)
    }

    /// Reject `api.port = 0`. Port 0 asks the OS for a random port on
    /// every start, which clients reading this config (the CLI,
    /// metrics scrapers) cannot find.
    fn validate_api_port(&self) -> Result<(), config::ConfigError> {
        if self.api.port == 0 {
            return Err(config::ConfigError::Message(
                "api.port must be non-zero".to_string(),
            ));
        }
        Ok(())
    }

    /// Validate the stratum difficulty settings: all are non-zero,
    /// minimum is not above maximum, and start lies within minimum and
    /// maximum (maximum only when set). `load` calls this; any other
    /// loader of a `Config` should call it too.
    pub fn validate_stratum_difficulties(&self) -> Result<(), config::ConfigError> {
        if self.stratum.start_difficulty == 0 {
            return Err(config::ConfigError::Message(
                "stratum.start_difficulty must be non-zero".to_string(),
            ));
        }
        if self.stratum.minimum_difficulty == 0 {
            return Err(config::ConfigError::Message(
                "stratum.minimum_difficulty must be non-zero".to_string(),
            ));
        }
        if self.stratum.maximum_difficulty == Some(0) {
            return Err(config::ConfigError::Message(
                "stratum.maximum_difficulty must be non-zero".to_string(),
            ));
        }
        if let Some(maximum) = self.stratum.maximum_difficulty
            && self.stratum.minimum_difficulty > maximum
        {
            return Err(config::ConfigError::Message(
                "stratum.minimum_difficulty must not be above stratum.maximum_difficulty"
                    .to_string(),
            ));
        }
        if self.stratum.start_difficulty < self.stratum.minimum_difficulty {
            return Err(config::ConfigError::Message(
                "stratum.start_difficulty must not be below stratum.minimum_difficulty".to_string(),
            ));
        }
        if let Some(maximum) = self.stratum.maximum_difficulty
            && self.stratum.start_difficulty > maximum
        {
            return Err(config::ConfigError::Message(
                "stratum.start_difficulty must not be above stratum.maximum_difficulty".to_string(),
            ));
        }
        Ok(())
    }

    fn validate_max_requests_per_second(&self) -> Result<(), config::ConfigError> {
        if self.network.max_requests_per_second == 0 {
            return Err(config::ConfigError::Message(
                "network.max_requests_per_second must be non-zero".to_string(),
            ));
        }
        Ok(())
    }

    pub fn with_listen_address(mut self, listen_address: String) -> Self {
        self.network.listen_address = listen_address;
        self
    }

    pub fn with_dial_peers(mut self, dial_peers: Vec<String>) -> Self {
        self.network.dial_peers = dial_peers;
        self
    }

    pub fn with_max_pending_incoming(mut self, max_pending_incoming: u32) -> Self {
        self.network.max_pending_incoming = max_pending_incoming;
        self
    }

    pub fn with_max_pending_outgoing(mut self, max_pending_outgoing: u32) -> Self {
        self.network.max_pending_outgoing = max_pending_outgoing;
        self
    }

    pub fn with_max_established_incoming(mut self, max_established_incoming: u32) -> Self {
        self.network.max_established_incoming = max_established_incoming;
        self
    }

    pub fn with_max_established_outgoing(mut self, max_established_outgoing: u32) -> Self {
        self.network.max_established_outgoing = max_established_outgoing;
        self
    }

    pub fn with_max_established_per_peer(mut self, max_established_per_peer: u32) -> Self {
        self.network.max_established_per_peer = max_established_per_peer;
        self
    }

    pub fn with_store_path(mut self, store_path: String) -> Self {
        self.store.path = store_path;
        self
    }

    pub fn with_pplns_ttl_days(mut self, days: u64) -> Self {
        self.store.pplns_ttl_days = days;
        self
    }

    pub fn with_stratum_hostname(mut self, stratum_hostname: String) -> Self {
        self.stratum.hostname = stratum_hostname;
        self
    }

    pub fn with_stratum_port(mut self, stratum_port: u16) -> Self {
        self.stratum.port = stratum_port;
        self
    }

    pub fn with_stratum_solo_address(mut self, solo_address: String) -> Self {
        self.stratum.solo_address = Some(solo_address);
        self
    }

    pub fn with_stratum_zmqpubhashblock(mut self, zmqpubhashblock: String) -> Self {
        self.stratum.zmqpubhashblock = zmqpubhashblock;
        self
    }

    pub fn with_stratum_bootstrap_address(mut self, bootstrap_address: String) -> Self {
        self.stratum.bootstrap_address = bootstrap_address;
        self
    }

    pub fn with_start_difficulty(mut self, start_difficulty: u64) -> Self {
        self.stratum.start_difficulty = start_difficulty;
        self
    }

    pub fn with_minimum_difficulty(mut self, minimum_difficulty: u64) -> Self {
        self.stratum.minimum_difficulty = minimum_difficulty;
        self
    }

    pub fn with_maximum_difficulty(mut self, maximum_difficulty: Option<u64>) -> Self {
        self.stratum.maximum_difficulty = maximum_difficulty;
        self
    }

    pub fn with_ignore_difficulty(mut self, ignore_difficulty: Option<bool>) -> Self {
        self.stratum.ignore_difficulty = ignore_difficulty;
        self
    }

    pub fn with_pool_signature(mut self, pool_signature: Option<String>) -> Self {
        self.stratum.pool_signature = pool_signature;
        self
    }

    pub fn with_bitcoinrpc_url(mut self, bitcoin_url: String) -> Self {
        self.bitcoinrpc.url = bitcoin_url;
        self
    }

    pub fn with_bitcoinrpc_username(mut self, bitcoin_username: String) -> Self {
        self.bitcoinrpc.username = bitcoin_username;
        self
    }

    pub fn with_bitcoinrpc_password(mut self, bitcoin_password: String) -> Self {
        self.bitcoinrpc.password = bitcoin_password;
        self
    }

    pub fn with_chain(mut self, chain: Chain) -> Self {
        self.stratum.chain = chain;
        self
    }

    pub fn with_stats_dir(mut self, stats_dir: String) -> Self {
        self.logging.stats_dir = stats_dir;
        self
    }

    pub fn with_api_hostname(mut self, hostname: String) -> Self {
        self.api.hostname = hostname;
        self
    }

    pub fn with_api_port(mut self, port: u16) -> Self {
        self.api.port = port;
        self
    }

    pub fn with_api_auth_user(mut self, auth_user: Option<String>) -> Self {
        self.api.auth_user = auth_user;
        self
    }

    pub fn with_api_auth_token(mut self, auth_token: Option<String>) -> Self {
        self.api.auth_token = auth_token;
        self
    }

    pub fn with_electrum_enabled(mut self, enabled: bool) -> Self {
        self.electrum.enabled = enabled;
        self
    }

    pub fn with_electrum_hostname(mut self, hostname: String) -> Self {
        self.electrum.hostname = hostname;
        self
    }

    pub fn with_electrum_port(mut self, port: u16) -> Self {
        self.electrum.port = port;
        self
    }

    pub fn with_max_requests_per_second(mut self, max_requests_per_second: u64) -> Self {
        self.network.max_requests_per_second = max_requests_per_second;
        self
    }
}

/// Validate the root keys in the regular node configuration sources.
///
/// `additional_sections` lets another binary accept its own top-level
/// sections while reusing the node configuration. Unknown file sections and
/// nested environment sections are rejected before deserialization so a
/// misspelled privacy section cannot silently select the clearnet defaults.
pub fn validate_configuration_roots(
    path: &str,
    additional_sections: &[&str],
) -> Result<(), LayeredConfigError> {
    //* Load the file independently so unknown sections cannot be masked.
    let file_configuration = LayeredConfig::builder()
        .add_source(File::with_name(path))
        .build()?;
    validate_top_level_keys(
        &file_configuration,
        additional_sections,
        false,
        "configuration file",
    )?;

    //* Load the environment independently so misspelled nested sections fail.
    let environment_configuration = LayeredConfig::builder()
        .add_source(
            Environment::with_prefix("P2POOL")
                .prefix_separator("_")
                .separator("__"),
        )
        .build()?;
    validate_top_level_keys(
        &environment_configuration,
        additional_sections,
        true,
        "P2POOL environment",
    )
}

/// Reject unknown root keys while allowing the node sections, caller-owned
/// sections, and legacy scalar environment keys.
fn validate_top_level_keys(
    configuration: &LayeredConfig,
    additional_sections: &[&str],
    allow_scalar_unknown_keys: bool,
    source_name: &str,
) -> Result<(), LayeredConfigError> {
    let mut unknown_keys = configuration
        .collect()?
        .into_iter()
        .filter_map(|(key, value)| {
            let known_section =
                is_node_config_section(&key) || additional_sections.contains(&key.as_str());
            let privacy_sensitive_scalar = key.starts_with("network_");
            let allowed_scalar = allow_scalar_unknown_keys
                && !privacy_sensitive_scalar
                && !matches!(value.kind, ValueKind::Table(_));
            (!known_section && !allowed_scalar).then_some(key)
        })
        .collect::<Vec<_>>();
    unknown_keys.sort();
    if unknown_keys.is_empty() {
        Ok(())
    } else {
        Err(LayeredConfigError::Message(format!(
            "unknown top-level key in {source_name}: {}",
            unknown_keys.join(", ")
        )))
    }
}

fn is_node_config_section(key: &str) -> bool {
    matches!(
        key,
        "network" | "store" | "stratum" | "bitcoinrpc" | "logging" | "api" | "electrum" | "forks"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, fs, io::Write, process};
    use temp_env::with_var;
    use tempfile::Builder;
    use tokio_test::assert_err;

    #[test]
    fn test_config_builder() {
        let config = Config::load("../config.sample.toml").unwrap();
        let config = config
            .with_listen_address("127.0.0.1:8080".to_string())
            .with_dial_peers(vec![
                "peer1.example.com".to_string(),
                "peer2.example.com".to_string(),
            ])
            .with_max_pending_incoming(10)
            .with_max_pending_outgoing(10)
            .with_max_established_incoming(50)
            .with_max_established_outgoing(50)
            .with_max_established_per_peer(1)
            .with_store_path("/tmp/store".to_string())
            .with_stratum_hostname("stratum.example.com".to_string())
            .with_stratum_port(3333)
            .with_stratum_solo_address("bcrt1qe2qaq0e8qlp425pxytrakala7725dynwhknufr".to_string())
            .with_stratum_zmqpubhashblock("tcp://127.0.0.1:28332".to_string())
            .with_stratum_bootstrap_address("bcrt1qxyz123example456bitcoin789address".to_string())
            .with_start_difficulty(1)
            .with_minimum_difficulty(1)
            .with_maximum_difficulty(Some(100))
            .with_ignore_difficulty(Some(true))
            .with_bitcoinrpc_url("http://localhost:8332".to_string())
            .with_bitcoinrpc_username("testuser".to_string())
            .with_bitcoinrpc_password("testpass".to_string())
            .with_chain(Chain::Signet)
            .with_stats_dir("./logs/stats".to_string())
            .with_api_hostname("127.0.0.1".to_string())
            .with_api_port(3000)
            .with_api_auth_user(Some("admin".to_string()))
            .with_api_auth_token(Some("secret_token".to_string()));

        assert_eq!(config.network.listen_address, "127.0.0.1:8080");
        assert_eq!(
            config.network.dial_peers,
            vec!["peer1.example.com", "peer2.example.com"]
        );
        assert_eq!(config.store.path, "/tmp/store");

        assert_eq!(config.stratum.hostname, "stratum.example.com");
        assert_eq!(config.stratum.port, 3333);
        assert_eq!(config.stratum.start_difficulty, 1);
        assert_eq!(config.stratum.minimum_difficulty, 1);
        assert_eq!(config.stratum.maximum_difficulty, Some(100));
        assert!(config.stratum.ignore_difficulty.unwrap());
        assert_eq!(
            config.stratum.solo_address,
            Some("bcrt1qe2qaq0e8qlp425pxytrakala7725dynwhknufr".to_string())
        );
        assert_eq!(
            config.stratum.zmqpubhashblock,
            "tcp://127.0.0.1:28332".to_string()
        );
        assert_eq!(
            config.stratum.bootstrap_address.to_string(),
            "bcrt1qxyz123example456bitcoin789address".to_string()
        );

        assert_eq!(config.bitcoinrpc.url, "http://localhost:8332");
        assert_eq!(config.bitcoinrpc.username, "testuser");
        assert_eq!(config.bitcoinrpc.password, "testpass");

        assert_eq!(config.network.max_pending_incoming, 10);
        assert_eq!(config.network.max_pending_outgoing, 10);
        assert_eq!(config.network.max_established_incoming, 50);
        assert_eq!(config.network.max_established_outgoing, 50);
        assert_eq!(config.network.max_established_per_peer, 1);
        assert_eq!(config.logging.stats_dir, "./logs/stats");

        // Test API config
        assert_eq!(config.api.hostname, "127.0.0.1");
        assert_eq!(config.api.port, 3000);
        assert_eq!(config.api.auth_user, Some("admin".to_string()));
        assert_eq!(config.api.auth_token, Some("secret_token".to_string()));

        // Test values from config.sample.toml
        assert_eq!(config.store.pplns_ttl_days, 7);
    }

    #[test]
    fn test_config_store_background_settings() {
        let config = Config::load("../config.sample.toml")
            .unwrap()
            .with_pplns_ttl_days(9);

        assert_eq!(config.store.pplns_ttl_days, 9);
    }

    /// Characterisation tests for environment-variable overrides.
    ///
    /// `Config::load` layers `config::Environment` with prefix `P2POOL` and
    /// separator `_` over the TOML file. The separator is also what appears
    /// inside many field names, so which keys are reachable is not obvious.
    /// These tests pin the behaviour, because getting it wrong starts the node
    /// with the wrong settings rather than failing.
    #[test]
    fn env_override_applies_to_a_nested_string_field() {
        with_var("P2POOL_LOGGING__LEVEL", Some("trace"), || {
            let config = Config::load("../config.sample.toml").unwrap();
            assert_eq!(config.logging.level, "trace");
        });
    }

    /// Integers arrive from the environment as strings and have to be coerced.
    #[test]
    fn env_override_applies_to_a_nested_integer_field() {
        with_var("P2POOL_API__PORT", Some("59999"), || {
            let config = Config::load("../config.sample.toml").unwrap();
            assert_eq!(config.api.port, 59999);
        });
    }

    /// Booleans are coerced from strings the same way integers are.
    #[test]
    fn env_override_applies_to_a_nested_bool_field() {
        with_var("P2POOL_LOGGING__CONSOLE", Some("false"), || {
            let config = Config::load("../config.sample.toml").unwrap();
            assert_eq!(config.logging.console, Some(false));
        });
    }

    /// An Option<String> field is populated, not left None.
    #[test]
    fn env_override_applies_to_a_nested_option_field() {
        with_var("P2POOL_LOGGING__FILE", Some("/tmp/env.log"), || {
            let config = Config::load("../config.sample.toml").unwrap();
            assert_eq!(config.logging.file, Some("/tmp/env.log".to_string()));
        });
    }

    /// rust-bitcoin has no testnet5, so the `network` key must reach the
    /// `Chain` type and still give testnet4 address rules.
    #[test]
    fn network_key_testnet5_selects_testnet5_chain() {
        with_var("P2POOL_STRATUM__NETWORK", Some("testnet5"), || {
            let config = Config::load("../config.sample.toml").unwrap();
            assert_eq!(config.stratum.chain, Chain::Testnet5);
            assert_eq!(config.stratum.network(), Network::Testnet4);
        });
    }

    #[test]
    fn network_key_with_unknown_chain_fails_to_load() {
        with_var("P2POOL_STRATUM__NETWORK", Some("testnet6"), || {
            assert!(Config::load("../config.sample.toml").is_err());
        });
    }

    /// A field whose own name contains an underscore is reachable, because the
    /// nesting separator is `__` and single underscores stay part of the key.
    ///
    /// With a single-underscore separator this override was silently discarded:
    /// `P2POOL_STORE_PPLNS_TTL_DAYS` addressed `store.pplns.ttl.days`, which
    /// does not exist, so the file value survived and nothing reported it.
    #[test]
    fn env_override_reaches_a_field_whose_name_contains_an_underscore() {
        with_var("P2POOL_STORE__PPLNS_TTL_DAYS", Some("99"), || {
            let config = Config::load("../config.sample.toml").unwrap();
            assert_eq!(config.store.pplns_ttl_days, 99);
        });
    }

    /// The listen address is the other field docker-compose sets that a
    /// single-underscore separator could not reach.
    #[test]
    fn env_override_reaches_the_network_listen_address() {
        with_var(
            "P2POOL_NETWORK__LISTEN_ADDRESS",
            Some("/ip4/10.0.0.1/tcp/6884"),
            || {
                let config = Config::load("../config.sample.toml").unwrap();
                assert_eq!(config.network.listen_address, "/ip4/10.0.0.1/tcp/6884");
            },
        );
    }

    /// dial_peers is optional, so it can be commented out of the config and
    /// the node relies on DNS seeds alone.
    #[test]
    fn dial_peers_defaults_to_empty_when_absent() {
        let config = Config::load("../config.sample.toml").unwrap();
        assert!(config.network.dial_peers.is_empty());
    }

    /// DNS seeds are on unless the operator turns them off.
    #[test]
    fn dns_seed_defaults_to_true_when_absent() {
        let config = Config::load("../config.sample.toml").unwrap();
        assert!(config.network.dns_seed);
    }

    /// The sample config leaves `proxy` and `onlynet` commented out, so the
    /// node keeps plain TCP networking.
    #[test]
    fn tor_defaults_to_disabled_when_proxy_and_onlynet_absent() {
        let config = Config::load("../config.sample.toml").unwrap();
        assert_eq!(config.network.proxy, None);
        assert!(config.network.onlynet.is_empty());
        assert!(!config.network.is_onion_only());
    }

    #[test]
    fn regular_node_accepts_a_shared_config_with_a_sim_section() {
        let contents = format!(
            "{}\n[sim]\nenabled = false\nminer_address = \"unused\"\n\
             hashrate = 1.0\nblock_to_share_ratio = 1\n",
            include_str!("../../config.sample.toml")
        );
        let config_path =
            env::temp_dir().join(format!("p2poolv2-shared-sim-config-{}.toml", process::id()));
        fs::write(&config_path, contents).unwrap();

        let result = Config::load(config_path.to_str().unwrap());
        fs::remove_file(config_path).unwrap();

        result.unwrap();
    }

    #[test]
    fn misspelled_network_section_is_rejected() {
        let contents =
            include_str!("../../config.sample.toml").replacen("[network]", "[netwrok]", 1);
        let config_path =
            env::temp_dir().join(format!("p2poolv2-netwrok-config-{}.toml", process::id()));
        fs::write(&config_path, contents).unwrap();

        let result = Config::load(config_path.to_str().unwrap());
        fs::remove_file(config_path).unwrap();
        let error = result.unwrap_err();

        assert!(error.to_string().contains("netwrok"));
    }

    #[test]
    fn misspelled_network_proxy_is_rejected() {
        let contents = include_str!("../../config.sample.toml").replacen(
            "# proxy = \"127.0.0.1:9050\"",
            "proxxy = \"127.0.0.1:9050\"",
            1,
        );
        let config_path =
            env::temp_dir().join(format!("p2poolv2-proxxy-config-{}.toml", process::id()));
        fs::write(&config_path, contents).unwrap();

        let result = Config::load(config_path.to_str().unwrap());
        fs::remove_file(config_path).unwrap();
        let error = result.unwrap_err();

        assert!(error.to_string().contains("proxxy"));
    }

    #[test]
    fn misspelled_network_onlynet_is_rejected() {
        let contents = include_str!("../../config.sample.toml").replacen(
            "# onlynet = [\"onion\"]",
            "only_net = [\"onion\"]",
            1,
        );
        let config_path =
            env::temp_dir().join(format!("p2poolv2-only-net-config-{}.toml", process::id()));
        fs::write(&config_path, contents).unwrap();

        let result = Config::load(config_path.to_str().unwrap());
        fs::remove_file(config_path).unwrap();
        let error = result.unwrap_err();

        assert!(error.to_string().contains("only_net"));
    }

    #[test]
    fn proxy_and_onlynet_values_are_parsed() {
        let network: NetworkConfig = config::Config::builder()
            .add_source(config::File::from_str(
                "listen_address = \"/ip4/127.0.0.1/tcp/56886\"\n\
                 max_pending_incoming = 10\nmax_pending_outgoing = 10\n\
                 max_established_incoming = 50\nmax_established_outgoing = 50\n\
                 max_established_per_peer = 2\nmax_workbase_per_second = 10\n\
                 max_userworkbase_per_second = 10\nmax_miningshare_per_second = 100\n\
                 max_inventory_per_second = 100\nmax_transaction_per_second = 100\n\
                 max_requests_per_second = 100\ndial_timeout_secs = 30\n\
                 proxy = \"127.0.0.1:9050\"\nonlynet = [\"onion\"]\n",
                config::FileFormat::Toml,
            ))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        assert_eq!(network.proxy, Some("127.0.0.1:9050".to_string()));
        assert_eq!(network.onlynet, vec!["onion".to_string()]);
        assert!(network.is_onion_only());
    }

    #[test]
    fn onlynet_with_another_network_is_not_onion_only() {
        let network = NetworkConfig {
            onlynet: vec!["onion".to_string(), "ipv4".to_string()],
            ..NetworkConfig::default()
        };
        assert!(!network.is_onion_only());
    }

    /// The sample config leaves `[electrum]` commented out, so the server is
    /// off and every field takes its default.
    #[test]
    fn electrum_defaults_to_disabled_when_section_absent() {
        let config = Config::load("../config.sample.toml").unwrap();
        assert!(!config.electrum.enabled);
        assert_eq!(config.electrum.hostname, "127.0.0.1");
        assert_eq!(config.electrum.port, 50001);
        assert_eq!(config.electrum.max_connections, 64);
    }

    #[test]
    fn electrum_section_values_are_parsed() {
        let electrum: ElectrumConfig = config::Config::builder()
            .add_source(config::File::from_str(
                "enabled = true\nhostname = \"127.0.0.2\"\nport = 50101\nmax_connections = 8\n",
                config::FileFormat::Toml,
            ))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        assert!(electrum.enabled);
        assert_eq!(electrum.hostname, "127.0.0.2");
        assert_eq!(electrum.port, 50101);
        assert_eq!(electrum.max_connections, 8);
    }

    /// The sample config leaves `[forks]` commented out, so the node uses the
    /// fork heights compiled in for its network.
    #[test]
    fn forks_default_to_no_overrides_when_section_absent() {
        let config = Config::load("../config.sample.toml").unwrap();
        assert_eq!(config.forks, ForksConfig::default());
        assert_eq!(config.forks.capped_coinbase_height, None);
    }

    #[test]
    fn forks_section_values_are_parsed() {
        let forks: ForksConfig = config::Config::builder()
            .add_source(config::File::from_str(
                "capped_coinbase_height = 1234\n",
                config::FileFormat::Toml,
            ))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        assert_eq!(forks.capped_coinbase_height, Some(1234));
    }

    #[test]
    fn env_override_sets_capped_coinbase_height() {
        with_var("P2POOL_FORKS__CAPPED_COINBASE_HEIGHT", Some("4321"), || {
            let config = Config::load("../config.sample.toml").unwrap();
            assert_eq!(config.forks.capped_coinbase_height, Some(4321));
        });
    }

    #[test]
    fn env_override_sets_electrum_port() {
        with_var("P2POOL_ELECTRUM__PORT", Some("50999"), || {
            let config = Config::load("../config.sample.toml").unwrap();
            assert_eq!(config.electrum.port, 50999);
        });
    }

    #[test]
    fn test_config_builder_sets_electrum_fields() {
        let config = Config::load("../config.sample.toml")
            .unwrap()
            .with_electrum_enabled(true)
            .with_electrum_hostname("127.0.0.3".to_string())
            .with_electrum_port(50202);
        assert!(config.electrum.enabled);
        assert_eq!(config.electrum.hostname, "127.0.0.3");
        assert_eq!(config.electrum.port, 50202);
    }

    #[test]
    fn env_override_disables_dns_seed() {
        with_var("P2POOL_NETWORK__DNS_SEED", Some("false"), || {
            let config = Config::load("../config.sample.toml").unwrap();
            assert!(!config.network.dns_seed);
        });
    }

    /// A single-underscore key no longer resolves, so an operator carrying the
    /// old spelling forward gets the file value rather than a silent surprise
    /// in a different field.
    #[test]
    fn env_override_ignores_the_old_single_underscore_spelling() {
        with_var("P2POOL_API_PORT", Some("59999"), || {
            let config = Config::load("../config.sample.toml").unwrap();
            assert_ne!(config.api.port, 59999);
        });
    }

    #[test]
    fn load_rejects_zero_api_port() {
        with_var("P2POOL_API__PORT", Some("0"), || {
            let error = Config::load("../config.sample.toml").unwrap_err();
            assert_eq!(error.to_string(), "api.port must be non-zero");
        });
    }

    #[test]
    fn load_rejects_zero_max_requests_per_second() {
        with_var("P2POOL_NETWORK__MAX_REQUESTS_PER_SECOND", Some("0"), || {
            let error = Config::load("../config.sample.toml").unwrap_err();
            assert_eq!(
                error.to_string(),
                "network.max_requests_per_second must be non-zero"
            );
        });
    }

    #[test]
    fn validate_accepts_sample_stratum_difficulties() {
        let config: Config = config::Config::builder()
            .add_source(config::File::with_name("../config.sample.toml"))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();

        assert!(config.validate_stratum_difficulties().is_ok());
    }

    #[test]
    fn validate_rejects_zero_start_difficulty() {
        let mut config: Config = config::Config::builder()
            .add_source(config::File::with_name("../config.sample.toml"))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        config.stratum.start_difficulty = 0;

        let error = config.validate_stratum_difficulties().unwrap_err();

        assert_eq!(
            error.to_string(),
            "stratum.start_difficulty must be non-zero"
        );
    }

    #[test]
    fn load_rejects_zero_start_difficulty_in_file() {
        let sample = include_str!("../../config.sample.toml")
            .replace("start_difficulty = 10000", "start_difficulty = 0");
        let mut file = Builder::new().suffix(".toml").tempfile().unwrap();
        file.write_all(sample.as_bytes()).unwrap();

        let error = Config::load(file.path().to_str().unwrap()).unwrap_err();

        assert_eq!(
            error.to_string(),
            "stratum.start_difficulty must be non-zero"
        );
    }

    #[test]
    fn validate_rejects_zero_minimum_difficulty() {
        let mut config: Config = config::Config::builder()
            .add_source(config::File::with_name("../config.sample.toml"))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        config.stratum.minimum_difficulty = 0;

        let error = config.validate_stratum_difficulties().unwrap_err();

        assert_eq!(
            error.to_string(),
            "stratum.minimum_difficulty must be non-zero"
        );
    }

    #[test]
    fn validate_rejects_zero_maximum_difficulty() {
        let mut config: Config = config::Config::builder()
            .add_source(config::File::with_name("../config.sample.toml"))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        config.stratum.maximum_difficulty = Some(0);

        let error = config.validate_stratum_difficulties().unwrap_err();

        assert_eq!(
            error.to_string(),
            "stratum.maximum_difficulty must be non-zero"
        );
    }

    #[test]
    fn validate_accepts_equal_minimum_and_maximum_difficulty() {
        let mut config: Config = config::Config::builder()
            .add_source(config::File::with_name("../config.sample.toml"))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        config.stratum.start_difficulty = 100;
        config.stratum.minimum_difficulty = 100;
        config.stratum.maximum_difficulty = Some(100);

        assert!(config.validate_stratum_difficulties().is_ok());
    }

    #[test]
    fn validate_rejects_start_difficulty_above_maximum() {
        let mut config: Config = config::Config::builder()
            .add_source(config::File::with_name("../config.sample.toml"))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        config.stratum.start_difficulty = 10000;
        config.stratum.minimum_difficulty = 100;
        config.stratum.maximum_difficulty = Some(5000);

        let error = config.validate_stratum_difficulties().unwrap_err();

        assert_eq!(
            error.to_string(),
            "stratum.start_difficulty must not be above stratum.maximum_difficulty"
        );
    }

    #[test]
    fn validate_rejects_start_difficulty_below_minimum() {
        let mut config: Config = config::Config::builder()
            .add_source(config::File::with_name("../config.sample.toml"))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        config.stratum.start_difficulty = 50;
        config.stratum.minimum_difficulty = 100;

        let error = config.validate_stratum_difficulties().unwrap_err();

        assert_eq!(
            error.to_string(),
            "stratum.start_difficulty must not be below stratum.minimum_difficulty"
        );
    }

    #[test]
    fn validate_accepts_start_difficulty_equal_to_minimum_and_maximum_bounds() {
        let mut config: Config = config::Config::builder()
            .add_source(config::File::with_name("../config.sample.toml"))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        config.stratum.minimum_difficulty = 100;
        config.stratum.maximum_difficulty = Some(5000);

        config.stratum.start_difficulty = 100;
        assert!(config.validate_stratum_difficulties().is_ok());

        config.stratum.start_difficulty = 5000;
        assert!(config.validate_stratum_difficulties().is_ok());
    }

    #[test]
    fn validate_accepts_start_difficulty_above_minimum_without_maximum() {
        let mut config: Config = config::Config::builder()
            .add_source(config::File::with_name("../config.sample.toml"))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        config.stratum.start_difficulty = 1_000_000_000;
        config.stratum.minimum_difficulty = 100;
        config.stratum.maximum_difficulty = None;

        assert!(config.validate_stratum_difficulties().is_ok());
    }

    #[test]
    fn validate_rejects_minimum_difficulty_above_maximum() {
        let mut config: Config = config::Config::builder()
            .add_source(config::File::with_name("../config.sample.toml"))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        config.stratum.minimum_difficulty = 100;
        config.stratum.maximum_difficulty = Some(50);

        let error = config.validate_stratum_difficulties().unwrap_err();

        assert_eq!(
            error.to_string(),
            "stratum.minimum_difficulty must not be above stratum.maximum_difficulty"
        );
    }

    #[test]
    fn env_override_rejects_a_misspelled_network_section() {
        with_var("P2POOL_NETWROK__ONLYNET", Some("onion"), || {
            let error = Config::load("../config.sample.toml").unwrap_err();
            assert!(error.to_string().contains("netwrok"));
        });
    }

    #[test]
    fn env_override_rejects_a_misspelled_network_field() {
        with_var("P2POOL_NETWORK__ONLY_NET", Some("onion"), || {
            let error = Config::load("../config.sample.toml").unwrap_err();
            assert!(error.to_string().contains("only_net"));
        });
    }

    #[test]
    fn env_override_rejects_single_underscore_network_field() {
        with_var("P2POOL_NETWORK_ONLYNET", Some("onion"), || {
            let error = Config::load("../config.sample.toml").unwrap_err();
            assert!(error.to_string().contains("network_onlynet"));
        });
    }

    #[test]
    fn process_config_environment_key_remains_accepted() {
        with_var("P2POOL_CONFIG", Some("/etc/p2poolv2/config.toml"), || {
            Config::load("../config.sample.toml").unwrap();
        });
    }

    #[test]
    fn process_static_dir_environment_key_remains_accepted() {
        with_var("P2POOL_STATIC_DIR", Some("/var/www/dashboard"), || {
            Config::load("../config.sample.toml").unwrap();
        });
    }

    #[test]
    fn nested_process_config_environment_key_is_rejected() {
        with_var("P2POOL_CONFIG__TYPO", Some("unexpected"), || {
            let error = Config::load("../config.sample.toml").unwrap_err();
            assert!(error.to_string().contains("config"));
        });
    }

    #[test]
    fn nested_process_static_dir_environment_key_is_rejected() {
        with_var("P2POOL_STATIC_DIR__TYPO", Some("unexpected"), || {
            let error = Config::load("../config.sample.toml").unwrap_err();
            assert!(error.to_string().contains("static_dir"));
        });
    }

    #[test]
    fn docker_sample_config_still_loads() {
        Config::load("../config-docker.sample.toml").unwrap();
    }

    #[test]
    fn load_test_config_still_loads() {
        Config::load("../load-tests/jmeter-testing/config-load-test.toml").unwrap();
    }

    /// The exact keys docker/docker-compose.p2poolv2.yml sets, asserted
    /// together so the container and the config schema cannot drift apart.
    ///
    /// Compose deliberately does not set `stratum.network()` or
    /// `bitcoinrpc.url`. Those are the operator's, from the mounted
    /// config.toml: an override here would silently contradict that file and
    /// fail late, either on the wrong chain or against the wrong bitcoind.
    /// `env_override_reaches_the_network_listen_address` covers the one key
    /// that used to be unreachable and now applies.
    #[test]
    fn env_overrides_used_by_docker_compose_all_apply() {
        temp_env::with_vars(
            [
                ("P2POOL_STORE__PATH", Some("/p2poolv2/data/signet")),
                ("P2POOL_STRATUM__PORT", Some("3333")),
                ("P2POOL_API__PORT", Some("46884")),
                (
                    "P2POOL_NETWORK__LISTEN_ADDRESS",
                    Some("/ip4/0.0.0.0/tcp/6884"),
                ),
            ],
            || {
                let config = Config::load("../config.sample.toml").unwrap();
                assert_eq!(config.store.path, "/p2poolv2/data/signet");
                assert_eq!(config.stratum.port, 3333);
                assert_eq!(config.api.port, 46884);
                assert_eq!(config.network.listen_address, "/ip4/0.0.0.0/tcp/6884");
            },
        );
    }

    /// The bitcoind endpoint must stay a passthrough in compose, never a
    /// forced value.
    #[test]
    fn docker_compose_passes_the_bitcoind_endpoint_through_without_a_default() {
        let entries: Vec<&str> = include_str!("../../docker/docker-compose.p2poolv2.yml")
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("- P2POOL_"))
            .collect();
        let endpoint = entries
            .iter()
            .find(|line| line.contains("BITCOINRPC__URL"))
            .expect("compose should pass the bitcoind endpoint through");
        assert_eq!(
            *endpoint, "- P2POOL_BITCOINRPC__URL",
            "must be a bare passthrough, with no value or default"
        );
    }

    /// NETWORK drives both the chain and the store directory, and is required
    /// rather than defaulted.
    #[test]
    fn docker_compose_requires_network_and_uses_it_for_chain_and_store() {
        let entries: Vec<&str> = include_str!("../../docker/docker-compose.p2poolv2.yml")
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with("- P2POOL_"))
            .collect();
        let chain = entries
            .iter()
            .find(|line| line.contains("STRATUM__NETWORK"))
            .expect("compose should set the chain from NETWORK");
        assert!(
            chain.contains("${NETWORK:?"),
            "NETWORK must be required, not defaulted: {chain}"
        );
        let store = entries
            .iter()
            .find(|line| line.contains("STORE__PATH"))
            .expect("compose should set the store path");
        assert!(
            store.contains("${NETWORK}"),
            "store path must follow the same NETWORK as the chain: {store}"
        );
    }

    #[test]
    fn test_config_from_env_vars() {
        with_var(
            "P2POOL_BITCOINRPC__URL",
            Some("http://bitcoin-from-env:8332"),
            || {
                // Load config from file first
                let config = Config::load("../config.sample.toml").unwrap();

                // Check that the environment variable overrides the config file value
                assert_eq!(config.bitcoinrpc.url, "http://bitcoin-from-env:8332");
            },
        );
    }

    #[test]
    fn test_default_network_config() {
        let config = NetworkConfig::default();
        assert!(config.listen_address.is_empty());
    }

    /// A share address belongs to a network exactly when its prefix is the one
    /// that network expects, so a network with no prefix can never accept one.
    /// Caught at startup: otherwise the node runs and rejects every authorize,
    /// forever, for a reason no miner can fix.
    ///
    /// `miner_address` is unset here, which is an ordinary p2poolv2 setup --
    /// miners supply their own with `p2p=`. So the network cannot be validated
    /// through a configured address; it has to be checked on its own.
    #[test]
    fn parse_rejects_a_network_with_no_share_address_prefix() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.chain = Chain::Testnet3;
        config.mode = PoolMode::P2poolv2;
        assert!(config.miner_address.is_none());

        let error = config.parse().expect_err("testnet v3 has no share prefix");
        assert!(
            error.message.contains("cannot be used for a share chain"),
            "unexpected message: {}",
            error.message
        );
    }

    /// Hydrapool builds no share commitment, so it needs no share address and
    /// must not be held to a rule that does not apply to it.
    #[test]
    fn parse_allows_an_unusable_network_in_hydrapool_mode() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.chain = Chain::Testnet3;
        config.mode = PoolMode::Hydrapool;
        config.miner_address = None;

        assert!(config.parse().is_ok());
    }

    #[test]
    fn test_pool_signature_option() {
        // Test with None
        let config = StratumConfig::<Raw>::new_for_test_default();
        assert_eq!(config.pool_signature, None);

        // Test parsing preserves pool_signature
        let parsed = config.parse().unwrap();
        assert_eq!(parsed.pool_signature, None);

        // Test with Some value
        let mut config_with_sig = StratumConfig::<Raw>::new_for_test_default();
        config_with_sig.pool_signature = Some("MyPool/1.0".to_string());
        assert_eq!(
            config_with_sig.pool_signature,
            Some("MyPool/1.0".to_string())
        );

        // Test parsing preserves Some value
        let parsed_with_sig = config_with_sig.parse().unwrap();
        assert_eq!(
            parsed_with_sig.pool_signature,
            Some("MyPool/1.0".to_string())
        );

        // Test sig length limit
        let mut config_with_sig = StratumConfig::<Raw>::new_for_test_default();
        config_with_sig.pool_signature = Some("MyPool/1.0 and some more bytes....".to_string());
        assert_err!(config_with_sig.parse());
    }

    #[test]
    fn test_parse_fails_donation_address_without_amount() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.donation_address = Some("tb1qyazxde6558qj6z3d9np5e6msmrspwpf6k0qggk".to_string());
        config.donation = None;
        let result = config.parse();
        assert_err!(&result);
        assert!(
            result
                .unwrap_err()
                .message
                .contains("donation_address and donation")
        );
    }

    #[test]
    fn test_parse_fails_donation_amount_without_address() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.donation_address = None;
        config.donation = Some(50);
        let result = config.parse();
        assert_err!(&result);
        assert!(
            result
                .unwrap_err()
                .message
                .contains("donation_address and donation")
        );
    }

    #[test]
    fn test_parse_fails_fee_address_without_amount() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.fee_address = Some("tb1qyazxde6558qj6z3d9np5e6msmrspwpf6k0qggk".to_string());
        config.fee = None;
        let result = config.parse();
        assert_err!(&result);
        assert!(result.unwrap_err().message.contains("fee_address and fee"));
    }

    #[test]
    fn test_parse_fails_fee_amount_without_address() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.fee_address = None;
        config.fee = Some(200);
        let result = config.parse();
        assert_err!(&result);
        assert!(result.unwrap_err().message.contains("fee_address and fee"));
    }

    #[test]
    fn test_parse_succeeds_with_both_donation_fields() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.donation_address = Some("tb1qyazxde6558qj6z3d9np5e6msmrspwpf6k0qggk".to_string());
        config.donation = Some(50);
        let parsed = config.parse().unwrap();
        assert!(parsed.donation_address_parsed.is_some());
        assert_eq!(parsed.donation, Some(50));
    }

    #[test]
    fn test_parse_succeeds_with_both_fee_fields() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.fee_address = Some("tb1qyazxde6558qj6z3d9np5e6msmrspwpf6k0qggk".to_string());
        config.fee = Some(200);
        let parsed = config.parse().unwrap();
        assert!(parsed.fee_address_parsed.is_some());
        assert_eq!(parsed.fee, Some(200));
    }

    #[test]
    fn test_parse_fails_donation_above_maximum() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.donation_address = Some("tb1qyazxde6558qj6z3d9np5e6msmrspwpf6k0qggk".to_string());
        config.donation = Some(10_001);

        let error = config.parse().unwrap_err();

        assert!(
            error.message.contains("donation") && error.message.contains("0..=10000"),
            "unexpected message: {}",
            error.message
        );
    }

    #[test]
    fn test_parse_fails_fee_above_maximum() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.fee_address = Some("tb1qyazxde6558qj6z3d9np5e6msmrspwpf6k0qggk".to_string());
        config.fee = Some(10_001);

        let error = config.parse().unwrap_err();

        assert!(
            error.message.contains("fee") && error.message.contains("0..=10000"),
            "unexpected message: {}",
            error.message
        );
    }

    #[test]
    fn test_parse_succeeds_with_maximum_donation_and_fee_in_hydrapool_mode() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.mode = PoolMode::Hydrapool;
        config.donation_address = Some("tb1qyazxde6558qj6z3d9np5e6msmrspwpf6k0qggk".to_string());
        config.donation = Some(10_000);
        config.fee_address = Some("tb1qyazxde6558qj6z3d9np5e6msmrspwpf6k0qggk".to_string());
        config.fee = Some(10_000);

        let parsed = config.parse().unwrap();

        assert_eq!(parsed.donation, Some(10_000));
        assert_eq!(parsed.fee, Some(10_000));
    }

    #[test]
    fn test_parse_fails_donation_above_share_chain_cap_in_p2poolv2_mode() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.mode = PoolMode::P2poolv2;
        config.donation_address = Some("tb1qyazxde6558qj6z3d9np5e6msmrspwpf6k0qggk".to_string());
        config.donation = Some(201);

        let error = config.parse().unwrap_err();

        assert!(
            error.message.contains("donation 201") && error.message.contains("200 basis points"),
            "unexpected message: {}",
            error.message
        );
    }

    #[test]
    fn test_parse_fails_fee_above_share_chain_cap_in_p2poolv2_mode() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.mode = PoolMode::P2poolv2;
        config.fee_address = Some("tb1qyazxde6558qj6z3d9np5e6msmrspwpf6k0qggk".to_string());
        config.fee = Some(201);

        let error = config.parse().unwrap_err();

        assert!(
            error.message.contains("fee 201") && error.message.contains("200 basis points"),
            "unexpected message: {}",
            error.message
        );
    }

    #[test]
    fn test_parse_fails_donation_plus_fee_above_share_chain_cap_in_p2poolv2_mode() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.mode = PoolMode::P2poolv2;
        config.donation_address = Some("tb1qyazxde6558qj6z3d9np5e6msmrspwpf6k0qggk".to_string());
        config.donation = Some(101);
        config.fee_address = Some("tb1qyazxde6558qj6z3d9np5e6msmrspwpf6k0qggk".to_string());
        config.fee = Some(100);

        let error = config.parse().unwrap_err();

        assert!(
            error.message.contains("donation 101 and fee 100"),
            "unexpected message: {}",
            error.message
        );
    }

    #[test]
    fn test_parse_succeeds_with_donation_plus_fee_at_share_chain_cap_in_p2poolv2_mode() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.mode = PoolMode::P2poolv2;
        config.donation_address = Some("tb1qyazxde6558qj6z3d9np5e6msmrspwpf6k0qggk".to_string());
        config.donation = Some(100);
        config.fee_address = Some("tb1qyazxde6558qj6z3d9np5e6msmrspwpf6k0qggk".to_string());
        config.fee = Some(100);

        let parsed = config.parse().unwrap();

        assert_eq!(parsed.donation, Some(100));
        assert_eq!(parsed.fee, Some(100));
    }

    #[test]
    fn test_parse_succeeds_with_single_cut_at_share_chain_cap_in_p2poolv2_mode() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.mode = PoolMode::P2poolv2;
        config.fee_address = Some("tb1qyazxde6558qj6z3d9np5e6msmrspwpf6k0qggk".to_string());
        config.fee = Some(200);

        let parsed = config.parse().unwrap();

        assert_eq!(parsed.fee, Some(200));
    }

    #[test]
    fn test_parse_succeeds_with_neither_donation_nor_fee() {
        let config = StratumConfig::<Raw>::new_for_test_default();
        assert!(config.donation_address.is_none());
        assert!(config.donation.is_none());
        assert!(config.fee_address.is_none());
        assert!(config.fee.is_none());
        let parsed = config.parse().unwrap();
        assert!(parsed.donation_address_parsed.is_none());
        assert!(parsed.fee_address_parsed.is_none());
    }

    #[test]
    fn test_pool_mode_defaults_to_p2poolv2_when_absent() {
        let config = Config::load("../config.sample.toml").unwrap();
        assert_eq!(config.stratum.mode, PoolMode::P2poolv2);
    }

    #[test]
    fn test_pool_mode_defaults_to_p2poolv2_in_test_helper() {
        let config = StratumConfig::<Raw>::new_for_test_default();
        assert_eq!(config.mode, PoolMode::P2poolv2);
    }

    #[test]
    fn test_pool_mode_survives_parse() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.mode = PoolMode::Hydrapool;
        let parsed = config.parse().unwrap();
        assert_eq!(parsed.mode, PoolMode::Hydrapool);
    }

    #[test]
    fn tls_listener_with_all_three_keys_parses() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.tls_port = Some(3334);
        config.tls_cert_path = Some("/etc/ssl/cert.pem".to_string());
        config.tls_key_path = Some("/etc/ssl/key.pem".to_string());

        let parsed = config.parse().unwrap();

        assert_eq!(parsed.tls_port, Some(3334));
        assert_eq!(parsed.tls_cert_path.as_deref(), Some("/etc/ssl/cert.pem"));
        assert_eq!(parsed.tls_key_path.as_deref(), Some("/etc/ssl/key.pem"));
    }

    #[test]
    fn tls_listener_with_only_the_certificate_path_is_rejected() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.tls_cert_path = Some("/etc/ssl/cert.pem".to_string());

        let error = config.parse().unwrap_err();

        assert!(
            error.message.contains("tls_port") && error.message.contains("tls_key_path"),
            "unexpected message: {}",
            error.message
        );
    }

    #[test]
    fn tls_port_equal_to_the_plain_port_is_rejected() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.port = 3333;
        config.tls_port = Some(3333);
        config.tls_cert_path = Some("/etc/ssl/cert.pem".to_string());
        config.tls_key_path = Some("/etc/ssl/key.pem".to_string());

        let error = config.parse().unwrap_err();

        assert!(
            error.message.contains("tls_port"),
            "unexpected message: {}",
            error.message
        );
    }

    #[test]
    fn tls_listener_absent_parses_as_before() {
        let config = StratumConfig::<Raw>::new_for_test_default();
        assert!(config.tls_port.is_none());
        assert!(config.tls_cert_path.is_none());
        assert!(config.tls_key_path.is_none());

        let parsed = config.parse().unwrap();

        assert!(parsed.tls_port.is_none());
        assert!(parsed.tls_cert_path.is_none());
        assert!(parsed.tls_key_path.is_none());
    }
}

#[cfg(test)]
mod miner_address_tests {
    use super::*;

    /// BIP086 output key of the genesis NUMS pubkey, encoded for each network.
    /// The test helper config uses Signet.
    const SIGNET_ADDRESS: &str =
        "sp2pool1pvmde7zkgeg9qqcpsy7e6g3w6dm3d7mqwqnudcmuedk6wt8gwgkls4zffd6";
    const TESTNET4_ADDRESS: &str =
        "tp2pool1pvmde7zkgeg9qqcpsy7e6g3w6dm3d7mqwqnudcmuedk6wt8gwgkls3qc3th";

    /// A p2poolv2 pool with no configured address is a normal setup, not an
    /// edge case: each miner supplies its own with `p2p=`. The mode is set
    /// explicitly rather than left to `PoolMode::default()`, so this keeps
    /// covering p2poolv2 even if that default ever changes.
    #[test]
    fn absent_miner_address_parses_to_none() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.mode = PoolMode::P2poolv2;

        let parsed = config.parse().unwrap();
        assert!(parsed.miner_address().is_none());
        assert_eq!(parsed.mode, PoolMode::P2poolv2);
    }

    #[test]
    fn valid_miner_address_is_parsed_and_exposed() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.miner_address = Some(SIGNET_ADDRESS.to_string());

        let parsed = config.parse().unwrap();

        assert_eq!(
            parsed.miner_address().map(|address| address.to_string()),
            Some(SIGNET_ADDRESS.to_string())
        );
        assert_eq!(parsed.miner_address().unwrap().network(), Network::Signet);
    }

    /// A share address for another network must be rejected at config parse,
    /// so the node fails at startup rather than assigning every share on the
    /// pool to an address the operator cannot use.
    #[test]
    fn miner_address_for_another_network_is_rejected() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.miner_address = Some(TESTNET4_ADDRESS.to_string());

        let error = config.parse().unwrap_err();

        assert!(
            error.message.contains("share chain address"),
            "unexpected message: {}",
            error.message
        );
    }

    /// Testnet5 shares testnet4's address formats, so a testnet bitcoin
    /// address and a `tp2pool` share address both parse on it.
    #[test]
    fn testnet5_accepts_testnet_bootstrap_and_testnet4_share_address() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.chain = Chain::Testnet5;
        config.mode = PoolMode::P2poolv2;
        config.miner_address = Some(TESTNET4_ADDRESS.to_string());

        let parsed = config.parse().unwrap();

        assert_eq!(parsed.chain, Chain::Testnet5);
        assert!(
            parsed
                .bootstrap_address()
                .as_unchecked()
                .is_valid_for_network(Network::Testnet4)
        );
        assert_eq!(
            parsed.miner_address().map(|address| address.to_string()),
            Some(TESTNET4_ADDRESS.to_string())
        );
    }

    #[test]
    fn malformed_miner_address_is_rejected() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.miner_address = Some("not-a-share-address".to_string());

        let error = config.parse().unwrap_err();

        assert!(
            error.message.contains("share chain address"),
            "unexpected message: {}",
            error.message
        );
    }

    /// A bitcoin address here is the mistake the whole address type exists to
    /// prevent, so it must fail loudly at startup.
    #[test]
    fn bitcoin_address_as_miner_address_is_rejected() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.miner_address = Some("tb1qyazxde6558qj6z3d9np5e6msmrspwpf6k0qggk".to_string());

        assert!(config.parse().is_err());
    }

    /// Hydrapool builds no share commitment, so the field could never be used.
    #[test]
    fn miner_address_with_hydrapool_mode_is_rejected() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.miner_address = Some(SIGNET_ADDRESS.to_string());
        config.mode = PoolMode::Hydrapool;

        let error = config.parse().unwrap_err();

        assert!(
            error.message.contains("hydrapool"),
            "unexpected message: {}",
            error.message
        );
    }

    #[test]
    fn hydrapool_without_a_miner_address_still_parses() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.mode = PoolMode::Hydrapool;

        assert!(config.parse().is_ok());
    }

    #[test]
    fn miner_address_with_p2poolv2_mode_is_accepted() {
        let mut config = StratumConfig::<Raw>::new_for_test_default();
        config.miner_address = Some(SIGNET_ADDRESS.to_string());
        config.mode = PoolMode::P2poolv2;

        assert!(config.parse().is_ok());
    }
}
