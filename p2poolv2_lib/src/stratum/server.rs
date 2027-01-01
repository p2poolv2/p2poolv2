// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::accounting::payout::simple_pplns::share_worker::PplnsShareSender;
use crate::accounting::stats::metrics;
use crate::address::Address as P2PoolAddress;
pub use crate::config::PoolMode;
use crate::shares::chain::chain_store_handle::ChainStoreHandle;
#[cfg(not(test))]
use crate::stratum::client_connections::ClientConnectionsHandle;
#[cfg(test)]
#[mockall_double::double]
use crate::stratum::client_connections::ClientConnectionsHandle;
use crate::stratum::difficulty_adjuster::{DifficultyAdjuster, DifficultyAdjusterTrait};
use crate::stratum::emission::EmissionSender;
use crate::stratum::error::Error;
use crate::stratum::error::StratumErrorCode;
use crate::stratum::message_handlers::handle_message;
use crate::stratum::messages::{Request, Response};
use crate::stratum::session::Session;
use crate::stratum::session_timeout::{self, check_session_timeouts};
use crate::stratum::tls::{
    CERTIFICATE_RELOAD_INTERVAL, StratumTlsConfig, TLS_HANDSHAKE_TIMEOUT, build_tls_acceptor,
    complete_handshake, spawn_certificate_reloader,
};
use crate::stratum::work::error::WorkError;
use crate::stratum::work::prepared_notify::{PreparedNotifyParams, build_notify_from_prepared};
use crate::stratum::work::tracker::JobTracker;
use crate::utils::tcp_listener::TcpListenerSet;
use crate::utils::time_provider::{SystemTimeProvider, TimeProvider};
use bitcoindrpc::{BitcoinRpcConfig, BitcoindRpcClient};
use std::error;
use std::future::pending;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, split};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_stream::StreamExt;
use tokio_util::codec::{FramedRead, LinesCodec, LinesCodecError};
use tracing::{Level, debug, error, info, warn};

// A struct to represent a Stratum server configuration
// This struct contains the port and address of the Stratum server
pub struct StratumServer {
    pub hostname: String,
    pub port: u16,
    pub start_difficulty: u64,
    pub minimum_difficulty: u64,
    pub maximum_difficulty: Option<u64>,
    pub ignore_difficulty: bool,
    pub validate_addresses: bool,
    pub network: bitcoin::Network,
    pub version_mask: i32,
    pub max_connections: Option<u32>,
    pub wait_for_chain_sync: bool,
    pub mode: PoolMode,
    /// Pool wide share chain address from `[stratum] miner_address`, if set.
    pub miner_address: Option<P2PoolAddress>,
    /// Optional TLS listener settings from `[stratum] tls_port` and friends.
    pub tls: Option<StratumTlsConfig>,
    shutdown_rx: oneshot::Receiver<()>,
    connections_handle: ClientConnectionsHandle,
    emissions_tx: EmissionSender,
    pplns_shares_tx: PplnsShareSender,
    chain_store_handle: ChainStoreHandle,
}

/// Builder for StratumServer to avoid dependency on StratumConfig
#[derive(Default)]
pub struct StratumServerBuilder {
    hostname: Option<String>,
    port: Option<u16>,
    start_difficulty: Option<u64>,
    minimum_difficulty: Option<u64>,
    maximum_difficulty: Option<Option<u64>>,
    ignore_difficulty: Option<bool>,
    validate_addresses: Option<bool>,
    network: Option<bitcoin::Network>,
    version_mask: Option<i32>,
    max_connections: Option<Option<u32>>,
    wait_for_chain_sync: Option<bool>,
    shutdown_rx: Option<oneshot::Receiver<()>>,
    connections_handle: Option<ClientConnectionsHandle>,
    emissions_tx: Option<EmissionSender>,
    pplns_shares_tx: Option<PplnsShareSender>,
    zmqpubhashblock: Option<String>,
    chain_store_handle: Option<ChainStoreHandle>,
    mode: Option<PoolMode>,
    miner_address: Option<P2PoolAddress>,
    tls: Option<StratumTlsConfig>,
}

impl StratumServerBuilder {
    pub fn hostname(mut self, hostname: String) -> Self {
        self.hostname = Some(hostname);
        self
    }

    pub fn port(mut self, port: u16) -> Self {
        self.port = Some(port);
        self
    }

    pub fn start_difficulty(mut self, start_difficulty: u64) -> Self {
        self.start_difficulty = Some(start_difficulty);
        self
    }

    pub fn minimum_difficulty(mut self, minimum_difficulty: u64) -> Self {
        self.minimum_difficulty = Some(minimum_difficulty);
        self
    }

    pub fn maximum_difficulty(mut self, maximum_difficulty: Option<u64>) -> Self {
        self.maximum_difficulty = Some(maximum_difficulty);
        self
    }

    pub fn ignore_difficulty(mut self, ignore_difficulty: Option<bool>) -> Self {
        self.ignore_difficulty = ignore_difficulty;
        self
    }

    pub fn validate_addresses(mut self, validate_addresses: Option<bool>) -> Self {
        self.validate_addresses = validate_addresses;
        self
    }

    pub fn network(mut self, network: bitcoin::Network) -> Self {
        self.network = Some(network);
        self
    }

    pub fn version_mask(mut self, version_mask: i32) -> Self {
        self.version_mask = Some(version_mask);
        self
    }

    pub fn max_connections(mut self, max_connections: Option<u32>) -> Self {
        self.max_connections = Some(max_connections);
        self
    }

    pub fn wait_for_chain_sync(mut self, wait_for_chain_sync: bool) -> Self {
        self.wait_for_chain_sync = Some(wait_for_chain_sync);
        self
    }

    pub fn shutdown_rx(mut self, shutdown_rx: oneshot::Receiver<()>) -> Self {
        self.shutdown_rx = Some(shutdown_rx);
        self
    }

    pub fn connections_handle(mut self, connections_handle: ClientConnectionsHandle) -> Self {
        self.connections_handle = Some(connections_handle);
        self
    }

    pub fn emissions_tx(mut self, emissions_tx: EmissionSender) -> Self {
        self.emissions_tx = Some(emissions_tx);
        self
    }

    pub fn pplns_shares_tx(mut self, pplns_shares_tx: PplnsShareSender) -> Self {
        self.pplns_shares_tx = Some(pplns_shares_tx);
        self
    }

    pub fn zmqpubhashblock(mut self, zmqpubhashblock: String) -> Self {
        self.zmqpubhashblock = Some(zmqpubhashblock);
        self
    }

    pub fn chain_store_handle(mut self, handle: ChainStoreHandle) -> Self {
        self.chain_store_handle = Some(handle);
        self
    }

    pub fn mode(mut self, mode: PoolMode) -> Self {
        self.mode = Some(mode);
        self
    }

    pub fn miner_address(mut self, miner_address: Option<P2PoolAddress>) -> Self {
        self.miner_address = miner_address;
        self
    }

    /// Configure the optional TLS listener.
    pub fn tls(mut self, tls: Option<StratumTlsConfig>) -> Self {
        self.tls = tls;
        self
    }

    pub async fn build(self) -> Result<StratumServer, Box<dyn std::error::Error + Send + Sync>> {
        Ok(StratumServer {
            hostname: self.hostname.ok_or("hostname is required")?,
            port: self.port.ok_or("port is required")?,
            start_difficulty: self
                .start_difficulty
                .ok_or("start_difficulty is required")?,
            minimum_difficulty: self
                .minimum_difficulty
                .ok_or("minimum_difficulty is required")?,
            maximum_difficulty: self
                .maximum_difficulty
                .ok_or("maximum_difficulty is required")?,
            ignore_difficulty: self.ignore_difficulty.unwrap_or(false),
            validate_addresses: self.validate_addresses.unwrap_or(true),
            network: self.network.ok_or("network is required")?,
            version_mask: self.version_mask.ok_or("version_mask is required")?,
            shutdown_rx: self.shutdown_rx.ok_or("shutdown_rx is required")?,
            connections_handle: self
                .connections_handle
                .ok_or("connections_handle is required")?,
            emissions_tx: self.emissions_tx.ok_or("shares_tx is required")?,
            pplns_shares_tx: self.pplns_shares_tx.ok_or("pplns_shares_tx is required")?,
            max_connections: self.max_connections.unwrap_or(None),
            wait_for_chain_sync: self.wait_for_chain_sync.unwrap_or(true),
            mode: self.mode.unwrap_or_default(),
            miner_address: self.miner_address,
            tls: self.tls,
            chain_store_handle: self
                .chain_store_handle
                .ok_or("chain store handle is required")?,
        })
    }
}

/// Wait for the share chain to become current before accepting miners.
///
/// Returns true when the chain is current, false if shutdown was
/// received while waiting.
async fn wait_for_chain_sync(
    chain_store_handle: &ChainStoreHandle,
    shutdown_rx: &mut oneshot::Receiver<()>,
    enabled: bool,
) -> bool {
    const CHAIN_CURRENT_TIMEOUT: u64 = 1; // seconds
    if !enabled {
        info!("Do not wait for chain sync, accepting stratum connections immediately");
        return true;
    }
    if chain_store_handle.is_current() {
        return true;
    }
    info!("Share chain is not current, waiting before accepting stratum connections...");
    loop {
        tokio::select! {
            _ = &mut *shutdown_rx => {
                info!("Shutdown signal received while waiting for chain sync");
                return false;
            }
            _ = tokio::time::sleep(std::time::Duration::from_secs(CHAIN_CURRENT_TIMEOUT)) => {
                if chain_store_handle.is_current() {
                    info!("Share chain is current, accepting stratum connections");
                    return true;
                }
                debug!("Share chain still syncing, continuing to wait...");
            }
        }
    }
}

impl StratumServer {
    /// Start the Stratum server, accepting connections and spawning handlers.
    pub async fn start(
        &mut self,
        ready_tx: Option<oneshot::Sender<()>>,
        tracker_handle: Arc<JobTracker>,
        bitcoinrpc_config: BitcoinRpcConfig,
        metrics: metrics::MetricsHandle,
        template_rx: watch::Receiver<Option<Arc<PreparedNotifyParams>>>,
    ) -> Result<(), Box<dyn std::error::Error + Send>> {
        info!("Starting Stratum server at {}:{}", self.hostname, self.port);

        let bitcoindrpc_client = BitcoindRpcClient::new(
            &bitcoinrpc_config.url,
            &bitcoinrpc_config.username,
            &bitcoinrpc_config.password,
        )
        .map_err(|e| -> Box<dyn std::error::Error + Send> {
            Box::new(std::io::Error::other(format!(
                "Failed to create BitcoindRpcClient: {e}"
            )))
        })?;

        if !wait_for_chain_sync(
            &self.chain_store_handle,
            &mut self.shutdown_rx,
            self.wait_for_chain_sync,
        )
        .await
        {
            return Ok(());
        }

        let bind_address = format!("{}:{}", self.hostname, self.port);
        let mut listener = match bind_plain_listener(&self.hostname, self.port).await {
            Ok(listener) => listener,
            Err(e) => {
                error!("Failed to bind to {}: {}", bind_address, e);
                return Err(Box::new(e));
            }
        };

        let mut tls_listener = match &self.tls {
            Some(tls_settings) => Some(start_tls_listener(tls_settings, &self.hostname).await?),
            None => None,
        };

        let max_connections = self.max_connections.unwrap_or_else(default_max_connections);
        info!("Stratum server max connections: {}", max_connections);
        let connection_semaphore = Arc::new(Semaphore::new(max_connections as usize));

        let base_context = StratumContext {
            tracker_handle: tracker_handle.clone(),
            bitcoindrpc_client: bitcoindrpc_client.clone(),
            start_difficulty: self.start_difficulty,
            minimum_difficulty: self.minimum_difficulty,
            maximum_difficulty: self.maximum_difficulty,
            ignore_difficulty: self.ignore_difficulty,
            validate_addresses: self.validate_addresses,
            emissions_tx: self.emissions_tx.clone(),
            pplns_shares_tx: self.pplns_shares_tx.clone(),
            network: self.network,
            metrics: metrics.clone(),
            chain_store_handle: self.chain_store_handle.clone(),
            mode: self.mode,
            miner_address: self.miner_address,
        };

        let (tls_ready_tx, mut tls_ready_rx) = mpsc::channel(TLS_READY_CHANNEL_CAPACITY);

        if let Some(ready_tx) = ready_tx {
            info!(
                "Stratum server is ready to accept connections on {}",
                bind_address
            );
            ready_tx.send(()).ok();
        }
        loop {
            tokio::select! {
                _ = &mut self.shutdown_rx => {
                    info!("Shutdown signal received");
                    break;
                }
                connection = listener.accept() => {
                    match connection {
                        Ok((stream, addr)) => {
                            match connection_semaphore.clone().try_acquire_owned() {
                                Ok(permit) => {
                                    accept_connection(
                                        stream,
                                        addr,
                                        &self.connections_handle,
                                        base_context.clone(),
                                        self.version_mask,
                                        template_rx.clone(),
                                        permit,
                                    ).await;
                                }
                                Err(_) => {
                                    debug!("Max connections ({}) reached, rejecting {}", max_connections, addr);
                                    drop(stream);
                                }
                            }
                        }
                        Err(e) => {
                            error!("Connection failed: {}", e);
                        }
                    }
                }
                tls_connection = accept_tls_connection(&mut tls_listener) => {
                    match tls_connection {
                        Ok((stream, client_address, tls_acceptor)) => {
                            match connection_semaphore.clone().try_acquire_owned() {
                                Ok(permit) => {
                                    spawn_tls_handshake(
                                        stream,
                                        client_address,
                                        tls_acceptor,
                                        permit,
                                        tls_ready_tx.clone(),
                                    );
                                }
                                Err(_) => {
                                    debug!("Max connections reached, rejecting {}", client_address);
                                    drop(stream);
                                }
                            }
                        }
                        Err(error) => {
                            error!("TLS accept failed: {}", error);
                        }
                    }
                }
                Some(ready) = tls_ready_rx.recv() => {
                    let TlsReadyConnection { stream, client_address, permit } = ready;
                    let (reader, writer) = split(stream);
                    spawn_connection_handler(
                        reader,
                        writer,
                        client_address,
                        &self.connections_handle,
                        base_context.clone(),
                        self.version_mask,
                        template_rx.clone(),
                        permit,
                    ).await;
                }
            }
        }
        Ok(())
    }
}

/// Bind plain Stratum on every address resolved from the configured hostname.
async fn bind_plain_listener(hostname: &str, port: u16) -> io::Result<TcpListenerSet> {
    TcpListenerSet::bind(hostname, port, "Stratum server").await
}

/// Returns a default max connections value based on the OS soft file descriptor limit.
///
/// Computes 90% of the soft NOFILE limit. Falls back to 1024 if the limit
/// cannot be queried.
fn default_max_connections() -> u32 {
    match rlimit::getrlimit(rlimit::Resource::NOFILE) {
        Ok((soft_limit, _hard_limit)) => {
            let limit = (soft_limit as f64 * 0.9) as u32;
            info!(
                "Default max_connections: {} (90% of OS fd limit {})",
                limit, soft_limit
            );
            limit
        }
        Err(_) => {
            let fallback = 1024;
            info!(
                "Could not query OS fd limit, default max_connections: {}",
                fallback
            );
            fallback
        }
    }
}

/// Capacity of the channel that carries handshaken TLS connections back to
/// the accept loop.
const TLS_READY_CHANNEL_CAPACITY: usize = 64;

/// A TLS connection that finished its handshake and is ready for stratum.
struct TlsReadyConnection {
    stream: TlsStream<TcpStream>,
    client_address: SocketAddr,
    permit: OwnedSemaphorePermit,
}

/// Start the reloader and bind the TLS listener.
///
/// The certificate was already loaded by [`StratumTlsConfig::load`] when the
/// node started, so a bad certificate never gets this far. Fails closed: a
/// listener that cannot be built or bound stops the server instead of
/// falling back to plain stratum.
async fn start_tls_listener(
    tls_settings: &StratumTlsConfig,
    hostname: &str,
) -> Result<(TcpListenerSet, TlsAcceptor), Box<dyn error::Error + Send>> {
    let current_key = spawn_certificate_reloader(
        tls_settings.cert_path.clone(),
        tls_settings.key_path.clone(),
        tls_settings.initial_digests.clone(),
        tls_settings.initial_key.clone(),
        CERTIFICATE_RELOAD_INTERVAL,
    );
    let tls_acceptor =
        build_tls_acceptor(current_key).map_err(|error| -> Box<dyn error::Error + Send> {
            Box::new(io::Error::other(format!(
                "Failed to build the TLS acceptor: {error}"
            )))
        })?;
    let tls_bind_address = format!("{}:{}", hostname, tls_settings.port);
    let listener = match bind_tls_listener(hostname, tls_settings.port).await {
        Ok(listener) => listener,
        Err(error) => {
            error!("Failed to bind the TLS listener: {error}");
            return Err(Box::new(error));
        }
    };
    info!("Stratum TLS listener bound to {}", tls_bind_address);
    Ok((listener, tls_acceptor))
}

/// Bind TLS Stratum on every address resolved from the configured hostname.
async fn bind_tls_listener(hostname: &str, port: u16) -> io::Result<TcpListenerSet> {
    TcpListenerSet::bind(hostname, port, "Stratum TLS listener").await
}

/// Run the TLS handshake for one connection in its own task.
///
/// The handshake never runs in the accept loop: a client that connects and
/// sends nothing would otherwise stall every other miner. On success the
/// stream goes back to the accept loop, which registers it and spawns the
/// handler; on failure or timeout the connection and its permit are dropped.
/// TCP_NODELAY is set first, as on the plain path.
fn spawn_tls_handshake(
    stream: TcpStream,
    client_address: SocketAddr,
    tls_acceptor: TlsAcceptor,
    permit: OwnedSemaphorePermit,
    ready_tx: mpsc::Sender<TlsReadyConnection>,
) {
    if let Err(error) = stream.set_nodelay(true) {
        error!(
            "Failed to set TCP_NODELAY for {}: {}",
            client_address, error
        );
    }
    tokio::spawn(async move {
        match complete_handshake(tls_acceptor, stream, TLS_HANDSHAKE_TIMEOUT, client_address).await
        {
            Some(tls_stream) => {
                let ready = TlsReadyConnection {
                    stream: tls_stream,
                    client_address,
                    permit,
                };
                if ready_tx.send(ready).await.is_err() {
                    debug!(
                        "TLS connection from {} dropped, server is gone",
                        client_address
                    );
                }
            }
            None => {
                debug!("Dropping TLS connection from {}", client_address);
            }
        }
    });
}

/// Wait for the next TLS connection, or forever when no TLS listener is bound.
async fn accept_tls_connection(
    listener: &mut Option<(TcpListenerSet, TlsAcceptor)>,
) -> io::Result<(TcpStream, SocketAddr, TlsAcceptor)> {
    match listener {
        Some((tcp_listener, tls_acceptor)) => {
            let (stream, client_address) = tcp_listener.accept().await?;
            Ok((stream, client_address, tls_acceptor.clone()))
        }
        None => pending().await,
    }
}

/// Accepts a new plain stratum connection, spawning a handler task.
///
/// Sets TCP_NODELAY, then hands the split halves to
/// [`spawn_connection_handler`], which both the plain and the TLS paths use.
async fn accept_connection(
    stream: TcpStream,
    addr: SocketAddr,
    connections_handle: &ClientConnectionsHandle,
    ctx: StratumContext,
    version_mask: i32,
    template_rx: watch::Receiver<Option<Arc<PreparedNotifyParams>>>,
    connection_permit: OwnedSemaphorePermit,
) {
    if let Err(e) = stream.set_nodelay(true) {
        error!("Failed to set TCP_NODELAY for {}: {}", addr, e);
    }
    let (reader, writer) = stream.into_split();
    spawn_connection_handler(
        reader,
        writer,
        addr,
        connections_handle,
        ctx,
        version_mask,
        template_rx,
        connection_permit,
    )
    .await;
}

/// Register a connection and spawn the task that handles it.
///
/// Shared by the plain and TLS paths: both hand over a reader and a writer.
/// Once `handle_connection` returns, the writer is shut down so a TLS client
/// receives close_notify. The semaphore permit is moved into the spawned task
/// so it is released when the connection closes.
#[allow(clippy::too_many_arguments)]
async fn spawn_connection_handler<R, W>(
    reader: R,
    writer: W,
    client_address: SocketAddr,
    connections_handle: &ClientConnectionsHandle,
    ctx: StratumContext,
    version_mask: i32,
    template_rx: watch::Receiver<Option<Arc<PreparedNotifyParams>>>,
    connection_permit: OwnedSemaphorePermit,
) where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    debug!("New connection from: {}", client_address);

    let (message_rx, shutdown_rx) = connections_handle.add(client_address).await;
    let buf_reader = BufReader::new(reader);

    tokio::spawn(async move {
        let _permit = connection_permit;
        let mut writer = writer;
        if handle_connection(
            buf_reader,
            &mut writer,
            client_address,
            message_rx,
            shutdown_rx,
            version_mask,
            ctx,
            &SystemTimeProvider {},
            template_rx,
        )
        .await
        .is_err()
        {
            debug!("Error handling connection {client_address}, closing.");
        }
        close_writer(&mut writer, client_address).await;
    });
}

/// How long a closing connection has to send its last bytes, including the
/// TLS close_notify, before it is dropped anyway.
const CONNECTION_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Shut down the write half of a finished connection.
///
/// On TLS this sends close_notify, so the client sees a clean end of the
/// session rather than a truncation. On plain TCP it sends the FIN that
/// dropping the write half would send anyway. Bounded by
/// `CONNECTION_CLOSE_TIMEOUT`, so a client that stops reading cannot hold the
/// connection and its permit open.
async fn close_writer<W>(writer: &mut W, client_address: SocketAddr)
where
    W: AsyncWrite + Unpin,
{
    match timeout(CONNECTION_CLOSE_TIMEOUT, writer.shutdown()).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            debug!("Failed to close connection to {client_address}: {error}");
        }
        Err(_) => {
            debug!("Timed out closing connection to {client_address}");
        }
    }
}

/// A context for the Stratum server easing the number of parameters passed around.
#[derive(Clone)]
pub(crate) struct StratumContext {
    pub tracker_handle: Arc<JobTracker>,
    /// Only read to submit a found bitcoin block, a path the `sim` feature
    /// compiles out. See handle_submit in stratum/message_handlers/submit.rs.
    #[cfg_attr(feature = "sim", allow(dead_code))]
    pub bitcoindrpc_client: BitcoindRpcClient,
    pub start_difficulty: u64,
    pub minimum_difficulty: u64,
    pub maximum_difficulty: Option<u64>,
    pub ignore_difficulty: bool,
    pub validate_addresses: bool,
    pub emissions_tx: EmissionSender,
    /// Hydrapool PPLNS shares go here, never through `emissions_tx`.
    pub pplns_shares_tx: PplnsShareSender,
    pub network: bitcoin::network::Network,
    pub metrics: metrics::MetricsHandle,
    pub chain_store_handle: ChainStoreHandle,
    pub mode: PoolMode,
    /// Pool wide share chain address from `[stratum] miner_address`, when the
    /// operator configured one. Every share then carries it as its miner
    /// address, and a miner sending a different `p2p=` is rejected at authorize.
    pub miner_address: Option<P2PoolAddress>,
}

/// Handles a single connection to the Stratum server.  Serves the
/// session until the connection ends, then counts that connection down.
///
/// The worker is marked inactive when its last open connection closes,
/// including when a connection ends with a read or message error, which
/// is then returned. A connection that never authorized does not change
/// the count. The cleanup call still runs.
#[allow(clippy::too_many_arguments)] // wiring constructor: each parameter is a distinct collaborator, a params struct would only move the list
async fn handle_connection<R, W, T: TimeProvider>(
    reader: R,
    writer: W,
    addr: SocketAddr,
    message_rx: mpsc::Receiver<Arc<String>>,
    shutdown_rx: oneshot::Receiver<()>,
    version_mask: i32,
    ctx: StratumContext,
    time_provider: &T,
    template_rx: watch::Receiver<Option<Arc<PreparedNotifyParams>>>,
) -> Result<(), Box<dyn std::error::Error + Send>>
where
    R: AsyncBufReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let session = &mut Session::<DifficultyAdjuster>::new(
        ctx.start_difficulty,
        ctx.minimum_difficulty,
        ctx.maximum_difficulty,
        version_mask,
    );
    let result = serve_session(
        reader,
        writer,
        addr,
        message_rx,
        shutdown_rx,
        &ctx,
        time_provider,
        template_rx,
        session,
    )
    .await;
    let counted_btcaddress = session
        .btcaddress
        .clone()
        .filter(|_| session.worker_counted);
    let _ = ctx
        .metrics
        .decrement_worker_count(
            counted_btcaddress,
            session.workername.clone().unwrap_or_default(),
        )
        .await;
    result
}

/// Build the notify of a prepared template for one session, which remembers
/// the difficulty the job is sent with.
fn build_session_notify<D: DifficultyAdjusterTrait>(
    prepared: &PreparedNotifyParams,
    session: &mut Session<D>,
    ctx: &StratumContext,
) -> Result<String, WorkError> {
    session.record_job_difficulty(ctx.tracker_handle.get_latest_job_id());
    // In Hydrapool mode pass None as commitment address as we don't
    // need it.
    let is_hydrapool = ctx.mode == PoolMode::Hydrapool;
    let (commitment_address, share_address) = if is_hydrapool {
        (None, None)
    } else {
        (
            session.parsed_address.as_ref(),
            session.miner_address.as_ref(),
        )
    };
    build_notify_from_prepared(
        prepared,
        commitment_address,
        share_address,
        &ctx.tracker_handle,
    )
}

/// Serves one session until its connection ends. Reads lines from the
/// connection, processes them, and sends responses back to the client.
///
/// Handling new notify on new templates. Watches for new prepared
/// templates via the watch channel and builds per-miner notify
/// messages.
///
/// Returns Ok when the connection ends cleanly (shutdown, client close,
/// timeout, failed write) and the error when reading a line or
/// processing a message fails.
#[allow(clippy::too_many_arguments)] // each parameter is a distinct collaborator, a params struct would only move the list
async fn serve_session<R, W, T: TimeProvider>(
    reader: R,
    mut writer: W,
    addr: SocketAddr,
    mut message_rx: mpsc::Receiver<Arc<String>>,
    mut shutdown_rx: oneshot::Receiver<()>,
    ctx: &StratumContext,
    time_provider: &T,
    mut template_rx: watch::Receiver<Option<Arc<PreparedNotifyParams>>>,
    session: &mut Session<DifficultyAdjuster>,
) -> Result<(), Box<dyn std::error::Error + Send>>
where
    R: AsyncBufReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    // Create a LinesCodec with a maximum line length of 8KB
    // This prevents potential DoS attacks with extremely long lines
    const MAX_LINE_LENGTH: usize = 8 * 1024; // 8KB

    let mut framed = FramedRead::new(reader, LinesCodec::new_with_max_length(MAX_LINE_LENGTH));

    let mut monitor = tokio::time::interval(tokio::time::Duration::from_secs(
        session_timeout::MONITOR_INTERVAL,
    ));
    monitor.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    monitor.tick().await;

    // Process each line as it arrives
    loop {
        // After authorization, send the first notify from the current template
        if session.needs_first_notify {
            session.needs_first_notify = false;
            // Clone inside a block to ensure the watch Ref guard is dropped before await
            let prepared_template = { template_rx.borrow_and_update().clone() };
            if let Some(prepared) = prepared_template {
                match build_session_notify(&prepared, session, ctx) {
                    Ok(notify_json) => {
                        debug!("Tx {addr} first notify after authorize {notify_json:?}");
                        if let Err(e) = write_line(&mut writer, &notify_json).await {
                            error!("Failed to write first notify to {addr}: {e}");
                            return Ok(());
                        }
                    }
                    Err(e) => {
                        error!("Failed to build first notify for {addr}: {e}");
                    }
                }
            }
        }

        tokio::select! {
            // Check for shutdown signal
            _ = &mut shutdown_rx => {
                info!("Shutdown signal received, closing connection from {}", addr);
                return Ok(());
            }
            // receive a message on the channel used by server to send_to_all
            Some(message) = message_rx.recv() => {
                if session.username.is_none() {
                    // Ignore messages until the user has authorized
                } else {
                    debug!("Tx {addr} {message:?}");
                    if let Err(e) = write_line(&mut writer, &message).await {
                        error!("Failed to write to {}: {}", addr, e);
                        return Ok(());
                    }
                }
            }
            // Watch for new prepared templates from the notifier
            Ok(()) = template_rx.changed() => {
                // Clone inside a block to ensure the watch Ref guard is dropped before await
                let prepared_template = { template_rx.borrow_and_update().clone() };
                if session.username.is_none() {
                    // Not yet authorized, skip building notify
                } else if let Some(prepared) = prepared_template {
                    match build_session_notify(&prepared, session, ctx) {
                        Ok(notify_json) => {
                            debug!("Tx {addr} notify for new template {notify_json:?}");
                            if let Err(e) = write_line(&mut writer, &notify_json).await {
                                error!("Failed to write notify to {addr}: {e}");
                                return Ok(());
                            }
                        }
                        Err(e) => {
                            error!("Failed to build notify for {addr}: {e}");
                        }
                    }
                }
            }
            // Read a line from the stream
            line = framed.next() => {
                debug!("Rx {} {:?}", addr, line);
                match line {
                    Some(Ok(line)) => {
                        if line.is_empty() {
                            // Ignore empty lines
                        } else if let Err(e) = process_incoming_message(
                            &line,
                            &mut writer,
                            session,
                            addr,
                            ctx.clone(),
                        )
                        .await
                        {
                            error!("Error processing message from {}: {}", addr, e);
                            return Err(e);
                        }
                    }
                    Some(Err(e)) => {
                        match read_error_level(&e) {
                            Level::DEBUG => debug!("Error reading line from {}: {}", addr, e),
                            Level::WARN => warn!("Error reading line from {}: {}", addr, e),
                            _ => error!("Error reading line from {}: {}", addr, e),
                        }
                        return Err(Box::new(e));
                    }
                    None => {
                        debug!("Connection closed by client: {}", addr);
                        return Ok(()); // End of stream
                    }
                }
            }
            _ = monitor.tick() => {
                match check_session_timeouts::<T>(session, time_provider, addr) {
                    Ok(()) => {}
                    Err(Error::TimeoutError) => {
                        debug!("{addr} inactive, disconnecting...");
                        return Ok(());
                    }
                    Err(err) => {
                        error!("Timeout monitor failed for {addr}: {err}");
                        return Ok(());
                    }
                }
            }
        }
    }
}

/// Log level for an error reading a line from a miner.
///
/// A miner that drops its connection is normal, so the disconnect kinds
/// are debug. A line over the length limit or a line that is not UTF-8 is
/// bad input from the miner, so it is a warning. Any other read error is
/// an error.
fn read_error_level(error: &LinesCodecError) -> Level {
    match error {
        LinesCodecError::MaxLineLengthExceeded => Level::WARN,
        LinesCodecError::Io(io_error) => match io_error.kind() {
            io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof => Level::DEBUG,
            io::ErrorKind::InvalidData => Level::WARN,
            _ => Level::ERROR,
        },
    }
}

/// Write one newline terminated stratum message and flush it.
///
/// The flush is what puts a TLS message on the wire: tokio-rustls returns from
/// `write_all` with encrypted records still buffered in the session when the
/// socket would block, and nothing sends them until the next write. On plain
/// TCP the flush is a no-op.
async fn write_line<W>(writer: &mut W, message: &str) -> io::Result<()>
where
    W: AsyncWriteExt + Unpin,
{
    writer.write_all(format!("{message}\n").as_bytes()).await?;
    writer.flush().await
}

async fn process_incoming_message<W, D>(
    line: &str,
    writer: &mut W,
    session: &mut Session<D>,
    addr: SocketAddr,
    ctx: StratumContext,
) -> Result<(), Box<dyn std::error::Error + Send>>
where
    W: AsyncWriteExt + Unpin,
    D: DifficultyAdjusterTrait + Send + Sync,
{
    match serde_json::from_str::<Request>(line) {
        Ok(message) => {
            let responses = handle_message(message, session, ctx).await;

            if let Ok(responses) = responses {
                // Send the response back to the client
                for response in responses {
                    let response_json = match serde_json::to_string(&response) {
                        Ok(json) => json,
                        Err(e) => {
                            error!("Failed to serialize response for {}: {}", addr, e);
                            return Err(Box::new(e));
                        }
                    };

                    debug!("Tx {addr} {response_json:?}");
                    if let Err(e) = write_line(writer, &response_json).await {
                        return Err(Box::new(e));
                    }
                }
                debug!("Successfully sent response to {}", addr);
                Ok(())
            } else {
                error!(
                    "Error handling message from {}: {:?}. Closing connection.",
                    addr, responses
                );
                Err(Box::new(responses.unwrap_err()))
            }
        }
        Err(_) => {
            let error_response = Response::new_error(None, StratumErrorCode::ParseError);
            if let Ok(json) = serde_json::to_string(&error_response) {
                let _ = write_line(writer, &json).await;
            }
            Err(Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Parse error",
            )))
        }
    }
}

#[cfg(test)]
mod stratum_server_tests {
    use super::*;
    use crate::stratum::messages::SimpleRequest;
    use crate::stratum::server;
    use crate::stratum::work::tracker::start_tracker_actor;
    use crate::test_utils::make_test_share_address;
    use crate::test_utils::{
        TestShareBlockBuilder, free_dual_stack_port, setup_test_chain_store_handle,
    };
    use crate::utils::time_provider::TestTimeProvider;
    use bitcoindrpc::test_utils::setup_mock_bitcoin_rpc;
    use p2poolv2_config::DEFAULT_VERSION_MASK;
    use rcgen::generate_simple_self_signed;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::Arc;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufWriter, duplex};
    use tokio::sync::mpsc;
    use tokio_rustls::TlsConnector;
    use tokio_rustls::rustls::crypto::aws_lc_rs;
    use tokio_rustls::rustls::pki_types::ServerName;
    use tokio_rustls::rustls::{ClientConfig, RootCertStore};

    #[tokio::test]
    async fn test_create_and_start_server() {
        let (_shutdown_tx, shutdown_rx) = oneshot::channel();
        let connections_handle = ClientConnectionsHandle::default();
        let (_mock_rpc_server, bitcoinrpc_config) = setup_mock_bitcoin_rpc().await;

        let (shares_tx, _shares_rx) = mpsc::channel(10);
        let (pplns_shares_tx, _pplns_shares_rx) = mpsc::channel(10);
        let stats_dir = tempfile::tempdir().unwrap();
        let metrics_handle = metrics::start_metrics(stats_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();
        let tracker_handle = start_tracker_actor();
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let genesis = TestShareBlockBuilder::new().time(now).build();
        chain_store_handle
            .init_or_setup_genesis(genesis)
            .await
            .unwrap();

        let mut server = StratumServerBuilder::default()
            .hostname("127.0.0.1".to_string())
            .port(12345)
            .start_difficulty(1)
            .minimum_difficulty(1)
            .maximum_difficulty(Some(2))
            .network(bitcoin::network::Network::Regtest)
            .version_mask(DEFAULT_VERSION_MASK)
            .shutdown_rx(shutdown_rx)
            .connections_handle(connections_handle)
            .emissions_tx(shares_tx)
            .pplns_shares_tx(pplns_shares_tx)
            .chain_store_handle(chain_store_handle)
            .build()
            .await
            .unwrap();

        // Verify the server was created with the correct parameters
        assert_eq!(server.port, 12345);
        assert_eq!(server.hostname, "127.0.0.1");

        let (ready_tx, ready_rx) = oneshot::channel();
        let (_template_tx, template_rx) = watch::channel(None);

        // Start the server in a separate task so we can shut it down
        let server_handle = tokio::spawn(async move {
            // We'll ignore errors here since we'll forcibly shut down the server
            let _ = server
                .start(
                    Some(ready_tx),
                    tracker_handle.clone(),
                    bitcoinrpc_config,
                    metrics_handle,
                    template_rx,
                )
                .await;
        });

        ready_rx.await.expect("Server should signal readiness");

        // We can't easily assert much more without connecting to the server,
        // but we can at least verify the server task is still running
        assert!(!server_handle.is_finished());

        // Shut down the server task
        server_handle.abort();

        // Wait for the task to complete
        let _ = server_handle.await;
    }

    #[tokio::test]
    async fn test_plain_listener_accepts_dual_stack_hostname() {
        let port = free_dual_stack_port();
        let mut listeners = bind_plain_listener("localhost", port).await.unwrap();

        let ipv6_client = TcpStream::connect(SocketAddr::from((Ipv6Addr::LOCALHOST, port)))
            .await
            .unwrap();
        let (ipv6_server, ipv6_client_address) = listeners.accept().await.unwrap();
        assert_eq!(
            ipv6_server.local_addr().unwrap().ip(),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );
        assert_eq!(ipv6_client_address, ipv6_client.local_addr().unwrap());

        let ipv4_client = TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
            .await
            .unwrap();
        let (ipv4_server, ipv4_client_address) = listeners.accept().await.unwrap();
        assert_eq!(
            ipv4_server.local_addr().unwrap().ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert_eq!(ipv4_client_address, ipv4_client.local_addr().unwrap());
    }

    #[tokio::test]
    async fn test_tls_listener_accepts_dual_stack_hostname() {
        let port = free_dual_stack_port();
        let mut listeners = bind_tls_listener("localhost", port).await.unwrap();

        let ipv6_client = TcpStream::connect(SocketAddr::from((Ipv6Addr::LOCALHOST, port)))
            .await
            .unwrap();
        let (ipv6_server, ipv6_client_address) = listeners.accept().await.unwrap();
        assert_eq!(
            ipv6_server.local_addr().unwrap().ip(),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );
        assert_eq!(ipv6_client_address, ipv6_client.local_addr().unwrap());

        let ipv4_client = TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
            .await
            .unwrap();
        let (ipv4_server, ipv4_client_address) = listeners.accept().await.unwrap();
        assert_eq!(
            ipv4_server.local_addr().unwrap().ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert_eq!(ipv4_client_address, ipv4_client.local_addr().unwrap());
    }

    #[tokio::test]
    async fn test_handle_connection_with_new_subscription_check_response_is_valid() {
        // Mock data
        let request = SimpleRequest::new_subscribe(1, "agent".to_string(), "1.0".to_string(), None);
        let input_string = serde_json::to_string(&request).unwrap() + "\n";
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8080);
        let (_mock_rpc_server, bitcoinrpc_config) = setup_mock_bitcoin_rpc().await;

        // Setup reader and writer
        let reader = input_string.as_bytes();

        let mut writer = Vec::new();
        let (_, message_rx) = mpsc::channel(10);
        let (_shutdown_tx, shutdown_rx) = oneshot::channel();
        let tracker_handle = start_tracker_actor();
        let (emissions_tx, _emissions_rx) = mpsc::channel(10);
        let (pplns_shares_tx, _pplns_shares_rx) = mpsc::channel(10);
        let stats_dir = tempfile::tempdir().unwrap();
        let metrics_handle = metrics::start_metrics(stats_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();

        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;

        let ctx = StratumContext {
            tracker_handle: tracker_handle.clone(),
            bitcoindrpc_client: BitcoindRpcClient::new(
                &bitcoinrpc_config.url,
                &bitcoinrpc_config.username,
                &bitcoinrpc_config.password,
            )
            .unwrap(),
            metrics: metrics_handle,
            start_difficulty: 10000,
            minimum_difficulty: 1,
            maximum_difficulty: Some(2),
            ignore_difficulty: false,
            validate_addresses: true,
            emissions_tx,
            pplns_shares_tx,
            network: bitcoin::network::Network::Regtest,
            chain_store_handle,
            mode: PoolMode::P2poolv2,
            miner_address: Some(make_test_share_address(1, bitcoin::Network::Testnet4)),
        };

        // Run the handler
        let (_template_tx, template_rx) = watch::channel(None);
        let result = handle_connection(
            reader,
            &mut writer,
            addr,
            message_rx,
            shutdown_rx,
            DEFAULT_VERSION_MASK,
            ctx,
            &SystemTimeProvider {},
            template_rx,
        )
        .await;

        // Verify results
        assert!(
            result.is_ok(),
            "handle_connection should not return an error"
        );

        // Check that response was written
        let response = String::from_utf8_lossy(&writer);
        let responses: Vec<&str> = response.split('\n').filter(|s| !s.is_empty()).collect();
        let response_json: serde_json::Value =
            serde_json::from_str(responses[0]).expect("Response should be valid JSON");
        assert!(
            response_json.is_object(),
            "Response should be a JSON object"
        );

        // Check that the response has a 'result' field which is an array
        let result = response_json
            .get("result")
            .expect("Response should have a 'result' field");
        assert!(result.is_array(), "'result' should be an array");

        // For subscribe, result should be an array of length 3
        let result_array = result.as_array().unwrap();
        assert_eq!(result_array.len(), 3, "'result' array should have length 3");

        // The first element should be an array (subscriptions)
        assert!(result_array[0][0].is_array(),);

        assert_eq!(result_array[0][0][0], "mining.notify");
        assert_eq!(result_array[0][0][1].as_str().unwrap().len(), 9); // 8 bytes + 1 for the suffix

        // The second element should be an array (extranonce)
        assert!(result_array[0][1].is_array(),);
        assert_eq!(result_array[0][1][0], "mining.set_difficulty");
        assert_eq!(result_array[0][1][1].as_str().unwrap().len(), 9);

        // The third element can be a string or number (extranonce2_size), just check it exists
        assert!(result_array[1].is_string(),);
        assert_eq!(result_array[1].as_str().unwrap().len(), 8);

        // enonce2 size
        assert_eq!(result_array[2], 8);

        let set_difficulty_response = responses[1];
        let set_difficulty_json: serde_json::Value = serde_json::from_str(set_difficulty_response)
            .expect("Set difficulty response should be valid JSON");
        assert!(
            set_difficulty_json.is_object(),
            "Set difficulty response should be a JSON object"
        );
        assert_eq!(
            set_difficulty_json.get("method").unwrap(),
            "mining.set_difficulty",
            "Set difficulty response should have method 'mining.set_difficulty'"
        );
        assert_eq!(
            set_difficulty_json.get("params").unwrap(),
            &serde_json::json!([10000]),
            "Set difficulty response should have params [10000]"
        );

        assert!(response.ends_with("\n"),);
    }

    #[tokio::test]
    async fn test_handle_connection_flushes_response_while_connection_is_open() {
        let (_mock_rpc_server, bitcoinrpc_config) = setup_mock_bitcoin_rpc().await;
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8080);
        let (_, message_rx) = mpsc::channel(10);
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let tracker_handle = start_tracker_actor();
        let (emissions_tx, _emissions_rx) = mpsc::channel(10);
        let (pplns_shares_tx, _pplns_shares_rx) = mpsc::channel(10);
        let stats_dir = tempfile::tempdir().unwrap();
        let metrics_handle = metrics::start_metrics(stats_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;

        let ctx = StratumContext {
            tracker_handle: tracker_handle.clone(),
            bitcoindrpc_client: BitcoindRpcClient::new(
                &bitcoinrpc_config.url,
                &bitcoinrpc_config.username,
                &bitcoinrpc_config.password,
            )
            .unwrap(),
            metrics: metrics_handle,
            start_difficulty: 10000,
            minimum_difficulty: 1,
            maximum_difficulty: Some(2),
            ignore_difficulty: false,
            validate_addresses: true,
            emissions_tx,
            pplns_shares_tx,
            network: bitcoin::network::Network::Regtest,
            chain_store_handle,
            mode: PoolMode::P2poolv2,
            miner_address: Some(make_test_share_address(1, bitcoin::Network::Testnet4)),
        };

        //* The server writes through a BufWriter, which like a TLS session
        //* accepts bytes it has not yet put on the wire.
        let (client_stream, server_stream) = duplex(64 * 1024);
        let (server_reader, server_writer) = split(server_stream);
        let (client_reader, mut client_writer) = split(client_stream);
        let (_template_tx, template_rx) = watch::channel(None);
        let handler = tokio::spawn(async move {
            handle_connection(
                BufReader::new(server_reader),
                BufWriter::new(server_writer),
                addr,
                message_rx,
                shutdown_rx,
                DEFAULT_VERSION_MASK,
                ctx,
                &SystemTimeProvider {},
                template_rx,
            )
            .await
        });

        let request = SimpleRequest::new_subscribe(1, "agent".to_string(), "1.0".to_string(), None);
        let request_line = serde_json::to_string(&request).unwrap() + "\n";
        client_writer
            .write_all(request_line.as_bytes())
            .await
            .unwrap();

        //* The connection stays open, so the response only arrives if the
        //* server flushed it after writing.
        let mut client_lines = BufReader::new(client_reader).lines();
        let response_line = timeout(Duration::from_secs(2), client_lines.next_line())
            .await
            .expect("subscribe response should reach the client while the connection is open")
            .unwrap()
            .expect("connection should still be open");
        let response_json: serde_json::Value = serde_json::from_str(&response_line).unwrap();
        assert_eq!(response_json["id"], 1);
        assert!(response_json["result"].is_array());

        shutdown_tx.send(()).unwrap();
        assert!(handler.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn test_handle_connection_invalid_json() {
        // Invalid JSON input
        let input = b"not valid json\n";
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8080);

        // Setup reader and writer
        let reader = &input[..];
        let mut writer = Vec::new();
        let (_, message_rx) = mpsc::channel(10);
        let (_shutdown_tx, shutdown_rx) = oneshot::channel();
        let tracker_handle = start_tracker_actor();
        let (_mock_rpc_server, bitcoinrpc_config) = setup_mock_bitcoin_rpc().await;
        let (emissions_tx, _emissions_rx) = mpsc::channel(10);
        let (pplns_shares_tx, _pplns_shares_rx) = mpsc::channel(10);
        let stats_dir = tempfile::tempdir().unwrap();
        let metrics_handle = metrics::start_metrics(stats_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();

        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;

        let ctx = StratumContext {
            tracker_handle: tracker_handle.clone(),
            bitcoindrpc_client: BitcoindRpcClient::new(
                &bitcoinrpc_config.url,
                &bitcoinrpc_config.username,
                &bitcoinrpc_config.password,
            )
            .unwrap(),
            metrics: metrics_handle,
            start_difficulty: 10000,
            minimum_difficulty: 1,
            maximum_difficulty: Some(2),
            ignore_difficulty: false,
            validate_addresses: true,
            emissions_tx,
            pplns_shares_tx,
            network: bitcoin::network::Network::Regtest,
            chain_store_handle,
            mode: PoolMode::P2poolv2,
            miner_address: Some(make_test_share_address(1, bitcoin::Network::Testnet4)),
        };

        // Run the handler
        let (_template_tx, template_rx) = watch::channel(None);
        let result = handle_connection(
            reader,
            &mut writer,
            addr,
            message_rx,
            shutdown_rx,
            DEFAULT_VERSION_MASK,
            ctx,
            &SystemTimeProvider {},
            template_rx,
        )
        .await;

        // Verify results - invalid JSON should return a parse error and close
        assert!(
            result.is_err(),
            "handle_connection should return error for invalid JSON"
        );

        // Check that a parse error response was written
        let response = String::from_utf8_lossy(&writer);
        assert!(
            !response.is_empty(),
            "Parse error response should be written"
        );
        let parsed: serde_json::Value =
            serde_json::from_str(response.trim()).expect("Response should be valid JSON");
        assert_eq!(parsed["result"], serde_json::Value::Null);
        assert!(parsed["error"].is_array(), "Error should be an array");
        assert_eq!(parsed["error"][0], -32700, "Error code should be -32700");
        assert_eq!(parsed["error"][1], "Parse error");
    }

    #[tokio::test]
    async fn test_handle_connection_line_too_long() {
        // Create a line that exceeds the max length (8KB)
        let mut long_input = String::with_capacity(10 * 1024);
        long_input.push_str("{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[\"");
        while long_input.len() < 9 * 1024 {
            long_input.push_str("aaaaaaaaaa");
        }
        long_input.push_str("\"]}\n");

        let input = long_input.as_bytes();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8080);

        // Setup reader and writer
        let mut writer = Vec::new();
        let (_, message_rx) = mpsc::channel(10);
        let (_shutdown_tx, shutdown_rx) = oneshot::channel();
        let tracker_handle = start_tracker_actor();
        let (_mock_rpc_server, bitcoinrpc_config) = setup_mock_bitcoin_rpc().await;
        let (emissions_tx, _emissions_rx) = mpsc::channel(10);
        let (pplns_shares_tx, _pplns_shares_rx) = mpsc::channel(10);
        let stats_dir = tempfile::tempdir().unwrap();
        let metrics_handle = metrics::start_metrics(stats_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();

        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;

        let ctx = StratumContext {
            tracker_handle: tracker_handle.clone(),
            bitcoindrpc_client: BitcoindRpcClient::new(
                &bitcoinrpc_config.url,
                &bitcoinrpc_config.username,
                &bitcoinrpc_config.password,
            )
            .unwrap(),
            start_difficulty: 10000,
            minimum_difficulty: 1,
            maximum_difficulty: Some(2),
            ignore_difficulty: false,
            validate_addresses: true,
            emissions_tx,
            pplns_shares_tx,
            metrics: metrics_handle,
            network: bitcoin::network::Network::Regtest,
            chain_store_handle,
            mode: PoolMode::P2poolv2,
            miner_address: Some(make_test_share_address(1, bitcoin::Network::Testnet4)),
        };

        // Run the handler
        let (_template_tx, template_rx) = watch::channel(None);
        let result = handle_connection(
            input,
            &mut writer,
            addr,
            message_rx,
            shutdown_rx,
            DEFAULT_VERSION_MASK,
            ctx,
            &SystemTimeProvider {},
            template_rx,
        )
        .await;

        // Returns an error, so we can close the connection gracefully.
        assert!(
            result.is_err(),
            "handle_connection should handle line-too-long gracefully"
        );

        // No response should be written for a line that's too long
        assert!(
            writer.is_empty(),
            "No response should be written for too-long lines"
        );
    }

    #[tokio::test]
    async fn test_handle_connection_reset_after_authorize_marks_worker_inactive() {
        let btcaddress = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string();
        let subscribe_message =
            SimpleRequest::new_subscribe(1, "agent".to_string(), "1.0".to_string(), None);
        let subscribe_str = serde_json::to_string(&subscribe_message).unwrap();
        let authorize_message =
            SimpleRequest::new_authorize(2, btcaddress.clone(), Some("test_password".to_string()));
        let authorize_str = serde_json::to_string(&authorize_message).unwrap();

        // The miner subscribes and authorizes, then resets the connection.
        let mut mock_reader = tokio_test::io::Builder::new()
            .read(format!("{subscribe_str}\n").as_bytes())
            .read(format!("{authorize_str}\n").as_bytes())
            .read_error(io::Error::from(io::ErrorKind::ConnectionReset))
            .build();
        let buf_reader = tokio::io::BufReader::new(&mut mock_reader);

        let mut writer = Vec::new();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8090);
        let (_message_tx, message_rx) = mpsc::channel(10);
        let (_shutdown_tx, shutdown_rx) = oneshot::channel();
        let tracker_handle = start_tracker_actor();
        let (_mock_rpc_server, bitcoinrpc_config) = setup_mock_bitcoin_rpc().await;
        let (emissions_tx, _emissions_rx) = mpsc::channel(10);
        let (pplns_shares_tx, _pplns_shares_rx) = mpsc::channel(10);
        let stats_dir = tempfile::tempdir().unwrap();
        let metrics_handle = metrics::start_metrics(stats_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();

        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;

        let ctx = StratumContext {
            tracker_handle: tracker_handle.clone(),
            bitcoindrpc_client: BitcoindRpcClient::new(
                &bitcoinrpc_config.url,
                &bitcoinrpc_config.username,
                &bitcoinrpc_config.password,
            )
            .unwrap(),
            start_difficulty: 10000,
            minimum_difficulty: 1,
            maximum_difficulty: Some(2),
            ignore_difficulty: false,
            validate_addresses: true,
            emissions_tx,
            pplns_shares_tx,
            network: bitcoin::network::Network::Testnet4,
            metrics: metrics_handle.clone(),
            chain_store_handle,
            mode: PoolMode::P2poolv2,
            miner_address: Some(make_test_share_address(1, bitcoin::Network::Testnet4)),
        };

        let (_template_tx, template_rx) = watch::channel(None);
        let result = handle_connection(
            buf_reader,
            &mut writer,
            addr,
            message_rx,
            shutdown_rx,
            DEFAULT_VERSION_MASK,
            ctx,
            &SystemTimeProvider {},
            template_rx,
        )
        .await;

        assert!(
            result.is_err(),
            "a reset should end the connection with an error"
        );

        let pool_metrics = metrics_handle.get_metrics().await;
        let worker = &pool_metrics.users[&btcaddress].workers[""];
        assert!(
            !worker.active,
            "a reset after authorize should mark the worker inactive"
        );
    }

    #[tokio::test]
    async fn test_handle_connection_stays_active_while_another_connection_is_open() {
        let btcaddress = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string();
        let subscribe_message =
            SimpleRequest::new_subscribe(1, "agent".to_string(), "1.0".to_string(), None);
        let subscribe_str = serde_json::to_string(&subscribe_message).unwrap();
        let authorize_message =
            SimpleRequest::new_authorize(2, btcaddress.clone(), Some("test_password".to_string()));
        let authorize_str = serde_json::to_string(&authorize_message).unwrap();

        let stats_dir = tempfile::tempdir().unwrap();
        let metrics_handle = metrics::start_metrics(stats_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let tracker_handle = start_tracker_actor();
        let (_mock_rpc_server, bitcoinrpc_config) = setup_mock_bitcoin_rpc().await;
        let (emissions_tx, _emissions_rx) = mpsc::channel(10);
        let (pplns_shares_tx, _pplns_shares_rx) = mpsc::channel(10);

        let (client_read, server_write) = duplex(4096);
        let (mut client_write, server_read) = duplex(4096);
        let reader = tokio::io::BufReader::new(server_read);
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8091);
        let (_message_tx, message_rx) = mpsc::channel(10);
        let (_shutdown_tx, shutdown_rx) = oneshot::channel();
        let (_template_tx, template_rx) = watch::channel(None);
        let ctx = StratumContext {
            tracker_handle: tracker_handle.clone(),
            bitcoindrpc_client: BitcoindRpcClient::new(
                &bitcoinrpc_config.url,
                &bitcoinrpc_config.username,
                &bitcoinrpc_config.password,
            )
            .unwrap(),
            start_difficulty: 10000,
            minimum_difficulty: 1,
            maximum_difficulty: Some(2),
            ignore_difficulty: false,
            validate_addresses: true,
            emissions_tx,
            pplns_shares_tx,
            network: bitcoin::network::Network::Testnet4,
            metrics: metrics_handle.clone(),
            chain_store_handle: chain_store_handle.clone(),
            mode: PoolMode::P2poolv2,
            miner_address: Some(make_test_share_address(1, bitcoin::Network::Testnet4)),
        };
        let open_connection = tokio::spawn(async move {
            handle_connection(
                reader,
                server_write,
                addr,
                message_rx,
                shutdown_rx,
                DEFAULT_VERSION_MASK,
                ctx,
                &SystemTimeProvider {},
                template_rx,
            )
            .await
        });

        client_write
            .write_all(format!("{subscribe_str}\n{authorize_str}\n").as_bytes())
            .await
            .unwrap();
        let mut response_lines = tokio::io::BufReader::new(client_read);
        let mut line = String::new();
        // Subscribe sends two lines: its response, then a difficulty.
        response_lines.read_line(&mut line).await.unwrap();
        response_lines.read_line(&mut line).await.unwrap();
        // The third line is the authorize response. The worker is counted
        // before it is sent.
        line.clear();
        response_lines.read_line(&mut line).await.unwrap();
        let authorize_response: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(authorize_response["id"], 2);

        let pool_metrics = metrics_handle.get_metrics().await;
        assert!(
            pool_metrics.users[&btcaddress].workers[""].active,
            "the open connection should mark the worker active"
        );

        let mut closing_reader = tokio_test::io::Builder::new()
            .read(format!("{subscribe_str}\n").as_bytes())
            .read(format!("{authorize_str}\n").as_bytes())
            .read_error(io::Error::from(io::ErrorKind::ConnectionReset))
            .build();
        let closing_buf = tokio::io::BufReader::new(&mut closing_reader);
        let mut closing_writer = Vec::new();
        let closing_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8092);
        let (_closing_message_tx, closing_message_rx) = mpsc::channel(10);
        let (_closing_shutdown_tx, closing_shutdown_rx) = oneshot::channel();
        let (closing_emissions_tx, _closing_emissions_rx) = mpsc::channel(10);
        let (closing_pplns_tx, _closing_pplns_rx) = mpsc::channel(10);
        let (_closing_template_tx, closing_template_rx) = watch::channel(None);
        let closing_ctx = StratumContext {
            tracker_handle: tracker_handle.clone(),
            bitcoindrpc_client: BitcoindRpcClient::new(
                &bitcoinrpc_config.url,
                &bitcoinrpc_config.username,
                &bitcoinrpc_config.password,
            )
            .unwrap(),
            start_difficulty: 10000,
            minimum_difficulty: 1,
            maximum_difficulty: Some(2),
            ignore_difficulty: false,
            validate_addresses: true,
            emissions_tx: closing_emissions_tx,
            pplns_shares_tx: closing_pplns_tx,
            network: bitcoin::network::Network::Testnet4,
            metrics: metrics_handle.clone(),
            chain_store_handle,
            mode: PoolMode::P2poolv2,
            miner_address: Some(make_test_share_address(1, bitcoin::Network::Testnet4)),
        };
        let closing_result = handle_connection(
            closing_buf,
            &mut closing_writer,
            closing_addr,
            closing_message_rx,
            closing_shutdown_rx,
            DEFAULT_VERSION_MASK,
            closing_ctx,
            &SystemTimeProvider {},
            closing_template_rx,
        )
        .await;
        assert!(closing_result.is_err());

        let pool_metrics = metrics_handle.get_metrics().await;
        assert!(
            pool_metrics.users[&btcaddress].workers[""].active,
            "one open connection should keep the worker active"
        );

        drop(client_write);
        let open_result = open_connection.await.unwrap();
        assert!(open_result.is_ok());
        let pool_metrics = metrics_handle.get_metrics().await;
        assert!(
            !pool_metrics.users[&btcaddress].workers[""].active,
            "the last connection closing should mark the worker inactive"
        );
    }

    #[tokio::test]
    async fn test_failed_authorize_does_not_lower_the_open_connection_count() {
        let btcaddress = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string();
        let stats_dir = tempfile::tempdir().unwrap();
        let metrics_handle = metrics::start_metrics(stats_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();
        metrics_handle
            .increment_worker_count(btcaddress.clone(), String::new())
            .await
            .unwrap();

        let subscribe_message =
            SimpleRequest::new_subscribe(1, "agent".to_string(), "1.0".to_string(), None);
        let subscribe_str = serde_json::to_string(&subscribe_message).unwrap();
        let authorize_message =
            SimpleRequest::new_authorize(2, btcaddress.clone(), Some("test_password".to_string()));
        let authorize_str = serde_json::to_string(&authorize_message).unwrap();
        let mut mock_reader = tokio_test::io::Builder::new()
            .read(format!("{subscribe_str}\n").as_bytes())
            .read(format!("{authorize_str}\n").as_bytes())
            .build();
        let buf_reader = tokio::io::BufReader::new(&mut mock_reader);
        let mut writer = Vec::new();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8093);
        let (_message_tx, message_rx) = mpsc::channel(10);
        let (_shutdown_tx, shutdown_rx) = oneshot::channel();
        let tracker_handle = start_tracker_actor();
        let (_mock_rpc_server, bitcoinrpc_config) = setup_mock_bitcoin_rpc().await;
        let (emissions_tx, _emissions_rx) = mpsc::channel(10);
        let (pplns_shares_tx, _pplns_shares_rx) = mpsc::channel(10);
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(false).await;
        let (_template_tx, template_rx) = watch::channel(None);
        let ctx = StratumContext {
            tracker_handle,
            bitcoindrpc_client: BitcoindRpcClient::new(
                &bitcoinrpc_config.url,
                &bitcoinrpc_config.username,
                &bitcoinrpc_config.password,
            )
            .unwrap(),
            start_difficulty: 10000,
            minimum_difficulty: 1,
            maximum_difficulty: Some(2),
            ignore_difficulty: false,
            validate_addresses: true,
            emissions_tx,
            pplns_shares_tx,
            network: bitcoin::network::Network::Testnet4,
            metrics: metrics_handle.clone(),
            chain_store_handle,
            mode: PoolMode::P2poolv2,
            miner_address: Some(make_test_share_address(1, bitcoin::Network::Testnet4)),
        };
        let result = handle_connection(
            buf_reader,
            &mut writer,
            addr,
            message_rx,
            shutdown_rx,
            DEFAULT_VERSION_MASK,
            ctx,
            &SystemTimeProvider {},
            template_rx,
        )
        .await;
        assert!(result.is_err());

        let pool_metrics = metrics_handle.get_metrics().await;
        assert!(
            pool_metrics.users[&btcaddress].workers[""].active,
            "a failed authorize should not clear the open worker"
        );
    }

    #[test]
    fn test_read_error_level_connection_reset_is_debug() {
        let error = LinesCodecError::Io(io::Error::from(io::ErrorKind::ConnectionReset));
        assert_eq!(read_error_level(&error), Level::DEBUG);
    }

    #[test]
    fn test_read_error_level_connection_aborted_is_debug() {
        let error = LinesCodecError::Io(io::Error::from(io::ErrorKind::ConnectionAborted));
        assert_eq!(read_error_level(&error), Level::DEBUG);
    }

    #[test]
    fn test_read_error_level_broken_pipe_is_debug() {
        let error = LinesCodecError::Io(io::Error::from(io::ErrorKind::BrokenPipe));
        assert_eq!(read_error_level(&error), Level::DEBUG);
    }

    #[test]
    fn test_read_error_level_unexpected_eof_is_debug() {
        let error = LinesCodecError::Io(io::Error::from(io::ErrorKind::UnexpectedEof));
        assert_eq!(read_error_level(&error), Level::DEBUG);
    }

    #[test]
    fn test_read_error_level_line_too_long_is_warn() {
        let error = LinesCodecError::MaxLineLengthExceeded;
        assert_eq!(read_error_level(&error), Level::WARN);
    }

    #[test]
    fn test_read_error_level_invalid_utf8_is_warn() {
        let error = LinesCodecError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "Unable to decode input as UTF8",
        ));
        assert_eq!(read_error_level(&error), Level::WARN);
    }

    #[test]
    fn test_read_error_level_other_io_error_is_error() {
        let error = LinesCodecError::Io(io::Error::from(io::ErrorKind::PermissionDenied));
        assert_eq!(read_error_level(&error), Level::ERROR);
    }

    #[tokio::test]
    async fn test_handle_connection_double_subscribe_closes_connection() {
        // Prepare two subscribe requests in a row
        let request1 =
            SimpleRequest::new_subscribe(1, "agent".to_string(), "1.0".to_string(), None);
        let request2 =
            SimpleRequest::new_subscribe(2, "agent".to_string(), "1.0".to_string(), None);
        let input_string = format!(
            "{}\n{}\n",
            serde_json::to_string(&request1).unwrap(),
            serde_json::to_string(&request2).unwrap()
        );
        let addr = std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            8081,
        );

        // Setup reader and writer
        let reader = input_string.as_bytes();
        let mut writer = Vec::new();
        let (_, message_rx) = mpsc::channel(10);
        let (_shutdown_tx, shutdown_rx) = oneshot::channel();
        let tracker_handle = start_tracker_actor();
        let (_mock_rpc_server, bitcoinrpc_config) = setup_mock_bitcoin_rpc().await;
        let (emissions_tx, _emissions_rx) = mpsc::channel(10);
        let (pplns_shares_tx, _pplns_shares_rx) = mpsc::channel(10);
        let stats_dir = tempfile::tempdir().unwrap();
        let metrics_handle = metrics::start_metrics(stats_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();

        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;

        let ctx = StratumContext {
            tracker_handle: tracker_handle.clone(),
            bitcoindrpc_client: BitcoindRpcClient::new(
                &bitcoinrpc_config.url,
                &bitcoinrpc_config.username,
                &bitcoinrpc_config.password,
            )
            .unwrap(),
            start_difficulty: 10000,
            minimum_difficulty: 1,
            maximum_difficulty: Some(2),
            ignore_difficulty: false,
            validate_addresses: true,
            emissions_tx,
            pplns_shares_tx,
            network: bitcoin::network::Network::Regtest,
            metrics: metrics_handle,
            chain_store_handle,
            mode: PoolMode::P2poolv2,
            miner_address: Some(make_test_share_address(1, bitcoin::Network::Testnet4)),
        };

        // Run the handler
        let (_template_tx, template_rx) = watch::channel(None);
        let result = server::handle_connection(
            reader,
            &mut writer,
            addr,
            message_rx,
            shutdown_rx,
            DEFAULT_VERSION_MASK,
            ctx,
            &SystemTimeProvider {},
            template_rx,
        )
        .await;

        // Should return error, so we can close the connection gracefully.
        assert!(
            result.is_err(),
            "handle_connection should close connection on double subscribe"
        );

        // Only one response should be written (for the first subscribe)
        let response = String::from_utf8_lossy(&writer);
        let responses: Vec<&str> = response.split('\n').filter(|s| !s.is_empty()).collect();
        assert_eq!(responses.len(), 2);

        // The response should be a valid subscribe response
        let response_json: serde_json::Value =
            serde_json::from_str(responses[0]).expect("Response should be valid JSON");
        assert!(
            response_json.is_object(),
            "Response should be a JSON object"
        );
        assert!(
            response_json.get("result").is_some(),
            "Subscribe response should have 'result'"
        );
    }

    #[tokio::test]
    async fn test_handle_connection_should_include_responses_after_authorization() {
        // Create message channel and shutdown channel
        let (message_tx, message_rx) = mpsc::channel(10);
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let (_mock_rpc_server, bitcoinrpc_config) = setup_mock_bitcoin_rpc().await;

        // Create a channel to get the writer result for verification
        let (writer_tx, writer_rx) = oneshot::channel::<Vec<u8>>();

        // Create input with subscribe and authorize messages
        let subscribe_message =
            SimpleRequest::new_subscribe(1, "agent".to_string(), "1.0".to_string(), None);
        let subscribe_str = serde_json::to_string(&subscribe_message).unwrap();

        let authorize_message = SimpleRequest::new_authorize(
            2,
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string(),
            Some("test_password".to_string()),
        );
        let authorize_str = serde_json::to_string(&authorize_message).unwrap();

        // Create mock IO objects
        let mut mock_reader = tokio_test::io::Builder::new()
            .read(format!("{subscribe_str}\n").as_bytes())
            .read(format!("{authorize_str}\n").as_bytes())
            .wait(std::time::Duration::from_millis(10_000)) // Wait for 10 seconds before continuing
            .build();

        let mut writer = Vec::new();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8082);
        let tracker_handle = start_tracker_actor();
        let (emissions_tx, _emissions_rx) = mpsc::channel(10);
        let (pplns_shares_tx, _pplns_shares_rx) = mpsc::channel(10);
        let stats_dir = tempfile::tempdir().unwrap();
        let metrics_handle = metrics::start_metrics(stats_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();

        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;

        let ctx = StratumContext {
            tracker_handle: tracker_handle.clone(),
            bitcoindrpc_client: BitcoindRpcClient::new(
                &bitcoinrpc_config.url,
                &bitcoinrpc_config.username,
                &bitcoinrpc_config.password,
            )
            .unwrap(),
            start_difficulty: 10000,
            minimum_difficulty: 1,
            maximum_difficulty: Some(2),
            ignore_difficulty: false,
            validate_addresses: true,
            emissions_tx,
            pplns_shares_tx,
            network: bitcoin::network::Network::Testnet4,
            metrics: metrics_handle,
            chain_store_handle,
            mode: PoolMode::P2poolv2,
            miner_address: Some(make_test_share_address(1, bitcoin::Network::Testnet4)),
        };

        // Spawn the handler in a separate task
        let (_template_tx, template_rx) = watch::channel(None);
        let handle = tokio::spawn(async move {
            // Wrap the mock reader with a BufReader to implement AsyncBufReadExt
            let buf_reader = tokio::io::BufReader::new(&mut mock_reader);
            let result = handle_connection(
                buf_reader,
                &mut writer,
                addr,
                message_rx,
                shutdown_rx,
                DEFAULT_VERSION_MASK,
                ctx,
                &SystemTimeProvider {},
                template_rx,
            )
            .await;

            assert!(
                result.is_ok(),
                "handle_connection should gracefully handle shutdown"
            );

            // Send the writer content for verification
            let _ = writer_tx.send(writer);
        });

        // Wait for processing to start
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

        message_tx
            .send(Arc::new("test message".to_string()))
            .await
            .expect("Failed to send message");

        // Wait to allow message processing
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

        // Send shutdown signal to end the test
        shutdown_tx
            .send(())
            .expect("Failed to send shutdown signal");

        // Wait for the task to complete
        let _ = handle.await;

        // Get the writer content and verify
        let writer_content = writer_rx.await.expect("Failed to get writer content");
        let response_str = String::from_utf8_lossy(&writer_content);

        // Verify responses were sent for subscribe and authorize
        let responses: Vec<&str> = response_str.split('\n').filter(|s| !s.is_empty()).collect();
        assert_eq!(
            responses.len(),
            5,
            "Should have responses for subscribe, authorize and the test message."
        );

        // Parse and verify each response
        let subscribe_response: serde_json::Value =
            serde_json::from_str(responses[0]).expect("Subscribe response should be valid JSON");
        assert!(
            subscribe_response.get("result").is_some(),
            "Subscribe response should have 'result' field"
        );
    }

    #[tokio::test]
    async fn test_handle_connection_should_not_include_responses_before_authorization() {
        // Create message channel and shutdown channel
        let (message_tx, message_rx) = mpsc::channel(10);
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let (_mock_rpc_server, bitcoinrpc_config) = setup_mock_bitcoin_rpc().await;

        // Create a channel to get the writer result for verification
        let (writer_tx, writer_rx) = oneshot::channel::<Vec<u8>>();

        // Create input with subscribe and authorize messages
        let subscribe_message =
            SimpleRequest::new_subscribe(1, "agent".to_string(), "1.0".to_string(), None);
        let subscribe_str = serde_json::to_string(&subscribe_message).unwrap();

        // Create mock IO objects
        let mut mock_reader = tokio_test::io::Builder::new()
            .read(format!("{subscribe_str}\n").as_bytes())
            .wait(std::time::Duration::from_millis(10_000)) // Wait for 10 seconds before continuing
            .build();

        let mut writer = Vec::new();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8082);
        let tracker_handle = start_tracker_actor();
        let (emissions_tx, _emissions_rx) = mpsc::channel(10);
        let (pplns_shares_tx, _pplns_shares_rx) = mpsc::channel(10);
        let stats_dir = tempfile::tempdir().unwrap();
        let metrics_handle = metrics::start_metrics(stats_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();

        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;

        let ctx = StratumContext {
            tracker_handle: tracker_handle.clone(),
            bitcoindrpc_client: BitcoindRpcClient::new(
                &bitcoinrpc_config.url,
                &bitcoinrpc_config.username,
                &bitcoinrpc_config.password,
            )
            .unwrap(),
            start_difficulty: 10000,
            minimum_difficulty: 1,
            maximum_difficulty: Some(2),
            ignore_difficulty: false,
            validate_addresses: true,
            emissions_tx,
            pplns_shares_tx,
            network: bitcoin::network::Network::Regtest,
            metrics: metrics_handle,
            chain_store_handle,
            mode: PoolMode::P2poolv2,
            miner_address: Some(make_test_share_address(1, bitcoin::Network::Testnet4)),
        };

        // Spawn the handler in a separate task
        let (_template_tx, template_rx) = watch::channel(None);
        let handle = tokio::spawn(async move {
            // Wrap the mock reader with a BufReader to implement AsyncBufReadExt
            let buf_reader = tokio::io::BufReader::new(&mut mock_reader);
            let result = handle_connection(
                buf_reader,
                &mut writer,
                addr,
                message_rx,
                shutdown_rx,
                DEFAULT_VERSION_MASK,
                ctx,
                &SystemTimeProvider {},
                template_rx,
            )
            .await;

            assert!(
                result.is_ok(),
                "handle_connection should gracefully handle shutdown"
            );

            // Send the writer content for verification
            let _ = writer_tx.send(writer);
        });

        // Wait for processing to start
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

        message_tx
            .send(Arc::new("test message".to_string()))
            .await
            .expect("Failed to send message");

        // Wait to allow message processing
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

        // Send shutdown signal to end the test
        shutdown_tx
            .send(())
            .expect("Failed to send shutdown signal");

        // Wait for the task to complete
        let _ = handle.await;

        // Get the writer content and verify
        let writer_content = writer_rx.await.expect("Failed to get writer content");
        let response_str = String::from_utf8_lossy(&writer_content);

        // Verify responses were sent for subscribe and authorize
        let responses: Vec<&str> = response_str.split('\n').filter(|s| !s.is_empty()).collect();
        assert_eq!(responses.len(), 2, "Should have responses for subscribe");

        // Parse and verify each response
        let subscribe_response: serde_json::Value =
            serde_json::from_str(responses[0]).expect("Subscribe response should be valid JSON");
        assert!(
            subscribe_response.get("result").is_some(),
            "Subscribe response should have 'result' field"
        );
    }

    /// Test that connection times out when no subscribe/authorize is received.
    #[test]
    fn test_handle_connection_first_share_timeout_should_timeout() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        runtime.block_on(async {
            tokio::time::pause();

            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8083);
            let mut writer = Vec::new();
            let (_, message_rx) = mpsc::channel(10);
            let (_shutdown_tx, shutdown_rx) = oneshot::channel();
            let tracker_handle = start_tracker_actor();
            let (_mock_rpc_server, bitcoinrpc_config) = setup_mock_bitcoin_rpc().await;
            let (emissions_tx, _emissions_rx) = mpsc::channel(10);
            let (pplns_shares_tx, _pplns_shares_rx) = mpsc::channel(10);
            let stats_dir = tempfile::tempdir().unwrap();
            let metrics_handle =
                metrics::start_metrics(stats_dir.path().to_str().unwrap().to_string())
                    .await
                    .unwrap();

            let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(false).await;

            let ctx = StratumContext {
                tracker_handle: tracker_handle.clone(),
                bitcoindrpc_client: BitcoindRpcClient::new(
                    &bitcoinrpc_config.url,
                    &bitcoinrpc_config.username,
                    &bitcoinrpc_config.password,
                )
                .unwrap(),
                metrics: metrics_handle,
                start_difficulty: 10000,
                minimum_difficulty: 1,
                maximum_difficulty: Some(2),
                ignore_difficulty: false,
                validate_addresses: true,
                emissions_tx,
                pplns_shares_tx,
                network: bitcoin::network::Network::Regtest,
                chain_store_handle,
                mode: PoolMode::P2poolv2,
                miner_address: Some(make_test_share_address(1, bitcoin::Network::Testnet4)),
            };

            // wait for subscribe/authorize messages
            let mut mock_reader = tokio_test::io::Builder::new()
                .wait(tokio::time::Duration::from_secs(100_000))
                .build();

            let time_provider = TestTimeProvider::new(std::time::SystemTime::now());
            let mut time_provider_cloned = time_provider.clone();

            let (_template_tx, template_rx) = watch::channel(None);
            let handle = tokio::spawn(async move {
                let buf_reader = tokio::io::BufReader::new(&mut mock_reader);
                handle_connection(
                    buf_reader,
                    &mut writer,
                    addr,
                    message_rx,
                    shutdown_rx,
                    DEFAULT_VERSION_MASK,
                    ctx,
                    &time_provider,
                    template_rx,
                )
                .await
            });

            // set time queried for timeout
            time_provider_cloned.set_since_epoch(time_provider_cloned.seconds_since_epoch() + 901);
            // push forward tokio time for triggering tick
            tokio::time::advance(tokio::time::Duration::from_secs(901)).await;

            let result = handle.await.unwrap();
            assert!(result.is_ok());
        });
    }

    /// Test that connection times out after inactivity (authorized but no shares).
    #[test_log::test]
    fn test_handle_connection_inactivity_timeout() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        runtime.block_on(async {
            tokio::time::pause();

            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8084);
            let mut writer = Vec::new();
            let (_, message_rx) = mpsc::channel(10);
            let (_shutdown_tx, shutdown_rx) = oneshot::channel();
            let tracker_handle = start_tracker_actor();
            let (_mock_rpc_server, bitcoinrpc_config) = setup_mock_bitcoin_rpc().await;
            let (emissions_tx, _emissions_rx) = mpsc::channel(10);
            let (pplns_shares_tx, _pplns_shares_rx) = mpsc::channel(10);
            let stats_dir = tempfile::tempdir().unwrap();
            let metrics_handle =
                metrics::start_metrics(stats_dir.path().to_str().unwrap().to_string())
                    .await
                    .unwrap();

            let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(false).await;

            let ctx = StratumContext {
                tracker_handle: tracker_handle.clone(),
                bitcoindrpc_client: BitcoindRpcClient::new(
                    &bitcoinrpc_config.url,
                    &bitcoinrpc_config.username,
                    &bitcoinrpc_config.password,
                )
                .unwrap(),
                metrics: metrics_handle,
                start_difficulty: 10000,
                minimum_difficulty: 1,
                maximum_difficulty: Some(2),
                ignore_difficulty: false,
                validate_addresses: true,
                emissions_tx,
                pplns_shares_tx,
                network: bitcoin::network::Network::Signet,
                chain_store_handle,
                mode: PoolMode::P2poolv2,
                miner_address: Some(make_test_share_address(1, bitcoin::Network::Testnet4)),
            };

            let subscribe_message =
                SimpleRequest::new_subscribe(1, "agent".to_string(), "1.0".to_string(), None);
            let subscribe_str = serde_json::to_string(&subscribe_message).unwrap();

            let authorize_message = SimpleRequest::new_authorize(
                2,
                "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string(),
                Some("test_password".to_string()),
            );
            let _authorize_str = serde_json::to_string(&authorize_message).unwrap();

            // Wait for a long while for new messages
            let mut mock_reader = tokio_test::io::Builder::new()
                .read(format!("{subscribe_str}\n").as_bytes())
                //.read(format!("{authorize_str}\n").as_bytes())
                .wait(tokio::time::Duration::from_secs(100_000))
                .build();

            let time_provider = TestTimeProvider::new(std::time::SystemTime::now());
            let mut time_provider_cloned = time_provider.clone();

            let (_template_tx, template_rx) = watch::channel(None);
            let handle = tokio::spawn(async move {
                let buf_reader = tokio::io::BufReader::new(&mut mock_reader);
                handle_connection(
                    buf_reader,
                    &mut writer,
                    addr,
                    message_rx,
                    shutdown_rx,
                    DEFAULT_VERSION_MASK,
                    ctx,
                    &time_provider,
                    template_rx,
                )
                .await
            });

            // set time queried for timeout
            time_provider_cloned.set_since_epoch(time_provider_cloned.seconds_since_epoch() + 901);
            // push forward tokio time for triggering tick
            tokio::time::advance(tokio::time::Duration::from_secs(901)).await;

            let result = handle.await.unwrap();
            assert!(result.is_ok());
        });
    }

    /// Helper to create a PreparedNotifyParams for testing.
    fn create_test_prepared_notify() -> Arc<PreparedNotifyParams> {
        use crate::accounting::OutputPair;
        use crate::stratum::work::block_template::BlockTemplate;
        use crate::stratum::work::prepared_notify::PreparedNotifyParamsBuilder;
        use bitcoin::{CompactTarget, CompressedPublicKey, Network};

        let data =
            include_str!("../../../p2poolv2_tests/test_data/gbt/regtest/ckpool/one-txn/gbt.json");
        let template: BlockTemplate =
            serde_json::from_str(data).expect("Failed to parse BlockTemplate");
        let template = Arc::new(template);

        let miner_pubkey: CompressedPublicKey =
            "020202020202020202020202020202020202020202020202020202020202020202"
                .parse()
                .unwrap();
        let address = bitcoin::Address::p2wpkh(&miner_pubkey, Network::Signet);
        let output_distribution = vec![OutputPair {
            address,
            amount: bitcoin::Amount::from_sat(template.coinbasevalue),
        }];

        let prepared =
            PreparedNotifyParamsBuilder::new(template, output_distribution, b"test_pool", false)
                .bits(CompactTarget::from_consensus(0x1d00ffff))
                .build()
                .expect("PreparedNotifyParamsBuilder::build should succeed");

        Arc::new(prepared)
    }

    #[tokio::test]
    async fn test_session_jobs_keep_the_difficulty_they_were_sent_with() {
        let (_mock_rpc_server, bitcoinrpc_config) = setup_mock_bitcoin_rpc().await;
        let (emissions_tx, _emissions_rx) = mpsc::channel(10);
        let (pplns_shares_tx, _pplns_shares_rx) = mpsc::channel(10);
        let stats_dir = tempfile::tempdir().unwrap();
        let metrics_handle = metrics::start_metrics(stats_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let ctx = StratumContext {
            tracker_handle: start_tracker_actor(),
            bitcoindrpc_client: BitcoindRpcClient::new(
                &bitcoinrpc_config.url,
                &bitcoinrpc_config.username,
                &bitcoinrpc_config.password,
            )
            .unwrap(),
            metrics: metrics_handle,
            start_difficulty: 25,
            minimum_difficulty: 1,
            maximum_difficulty: None,
            ignore_difficulty: false,
            validate_addresses: true,
            emissions_tx,
            pplns_shares_tx,
            network: bitcoin::network::Network::Signet,
            chain_store_handle,
            mode: PoolMode::Hydrapool,
            miner_address: None,
        };
        let prepared = create_test_prepared_notify();
        let mut session = Session::<DifficultyAdjuster>::new(25, 1, None, DEFAULT_VERSION_MASK);
        let mut other_session =
            Session::<DifficultyAdjuster>::new(1, 1, None, DEFAULT_VERSION_MASK);

        build_session_notify(&prepared, &mut session, &ctx).unwrap();
        let job_at_25 = ctx.tracker_handle.get_latest_job_id();
        session.difficulty_adjuster.set_current_difficulty(50);
        build_session_notify(&prepared, &mut session, &ctx).unwrap();
        let job_at_50 = ctx.tracker_handle.get_latest_job_id();
        build_session_notify(&prepared, &mut other_session, &ctx).unwrap();
        let other_session_job = ctx.tracker_handle.get_latest_job_id();
        session.difficulty_adjuster.set_current_difficulty(100);

        assert_eq!(session.share_difficulty(job_at_25), 25);
        assert_eq!(session.share_difficulty(job_at_50), 50);
        //* The other session's job was sent at 1, which must not apply here.
        assert_eq!(session.share_difficulty(other_session_job), 50);
    }

    /// Test that the first notify is sent after authorization when a template
    /// is already available in the watch channel (needs_first_notify branch).
    #[tokio::test]
    async fn test_handle_connection_sends_first_notify_after_authorize() {
        let (_message_tx, message_rx) = mpsc::channel(10);
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let (_mock_rpc_server, bitcoinrpc_config) = setup_mock_bitcoin_rpc().await;
        let (writer_tx, writer_rx) = oneshot::channel::<Vec<u8>>();

        let subscribe_message =
            SimpleRequest::new_subscribe(1, "agent".to_string(), "1.0".to_string(), None);
        let subscribe_str = serde_json::to_string(&subscribe_message).unwrap();

        let authorize_message = SimpleRequest::new_authorize(
            2,
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string(),
            Some("test_password".to_string()),
        );
        let authorize_str = serde_json::to_string(&authorize_message).unwrap();

        let mut mock_reader = tokio_test::io::Builder::new()
            .read(format!("{subscribe_str}\n").as_bytes())
            .read(format!("{authorize_str}\n").as_bytes())
            .wait(std::time::Duration::from_millis(10_000))
            .build();

        let mut writer = Vec::new();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8090);
        let tracker_handle = start_tracker_actor();
        let (emissions_tx, _emissions_rx) = mpsc::channel(10);
        let (pplns_shares_tx, _pplns_shares_rx) = mpsc::channel(10);
        let stats_dir = tempfile::tempdir().unwrap();
        let metrics_handle = metrics::start_metrics(stats_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();

        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;

        let ctx = StratumContext {
            tracker_handle: tracker_handle.clone(),
            bitcoindrpc_client: BitcoindRpcClient::new(
                &bitcoinrpc_config.url,
                &bitcoinrpc_config.username,
                &bitcoinrpc_config.password,
            )
            .unwrap(),
            metrics: metrics_handle,
            start_difficulty: 10000,
            minimum_difficulty: 1,
            maximum_difficulty: Some(2),
            ignore_difficulty: false,
            validate_addresses: true,
            emissions_tx,
            pplns_shares_tx,
            network: bitcoin::network::Network::Testnet4,
            chain_store_handle,
            mode: PoolMode::P2poolv2,
            miner_address: Some(make_test_share_address(1, bitcoin::Network::Testnet4)),
        };

        // Pre-load a template before starting handle_connection
        let prepared = create_test_prepared_notify();
        let (_template_tx, template_rx) = watch::channel(Some(prepared));

        let handle = tokio::spawn(async move {
            let buf_reader = tokio::io::BufReader::new(&mut mock_reader);
            let result = handle_connection(
                buf_reader,
                &mut writer,
                addr,
                message_rx,
                shutdown_rx,
                DEFAULT_VERSION_MASK,
                ctx,
                &SystemTimeProvider {},
                template_rx,
            )
            .await;

            assert!(
                result.is_ok(),
                "handle_connection should gracefully handle shutdown"
            );
            let _ = writer_tx.send(writer);
        });

        // Wait for subscribe + authorize + first notify to be processed
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        shutdown_tx
            .send(())
            .expect("Failed to send shutdown signal");

        let _ = handle.await;

        let writer_content = writer_rx.await.expect("Failed to get writer content");
        let response_str = String::from_utf8_lossy(&writer_content);
        let responses: Vec<&str> = response_str.split('\n').filter(|s| !s.is_empty()).collect();

        // Expect: subscribe response, set_difficulty, authorize response,
        // version mask, and the first notify from the template
        assert!(
            responses.len() >= 5,
            "Should have at least 5 responses (subscribe, set_difficulty, authorize, version mask, first notify), got {}",
            responses.len()
        );

        // The last response should be a mining.notify message
        let last_response: serde_json::Value = serde_json::from_str(responses[responses.len() - 1])
            .expect("Last response should be valid JSON");
        assert_eq!(
            last_response.get("method").and_then(|m| m.as_str()),
            Some("mining.notify"),
            "Last response should be a mining.notify message"
        );

        // Verify notify params structure
        let params = last_response["params"]
            .as_array()
            .expect("notify params should be an array");
        assert_eq!(params.len(), 9, "mining.notify should have 9 params");

        // Job ID should not be the placeholder
        let job_id = params[0].as_str().unwrap();
        assert_ne!(
            job_id, "0000000000000000",
            "Job ID should be filled in, not placeholder"
        );
    }

    /// Test that a notify is sent when a new template arrives on
    /// template_rx after the session is authorized (template_rx.changed branch).
    #[tokio::test]
    async fn test_handle_connection_sends_notify_on_template_change() {
        let (_message_tx, message_rx) = mpsc::channel(10);
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let (_mock_rpc_server, bitcoinrpc_config) = setup_mock_bitcoin_rpc().await;
        let (writer_tx, writer_rx) = oneshot::channel::<Vec<u8>>();

        let subscribe_message =
            SimpleRequest::new_subscribe(1, "agent".to_string(), "1.0".to_string(), None);
        let subscribe_str = serde_json::to_string(&subscribe_message).unwrap();

        let authorize_message = SimpleRequest::new_authorize(
            2,
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string(),
            Some("test_password".to_string()),
        );
        let authorize_str = serde_json::to_string(&authorize_message).unwrap();

        let mut mock_reader = tokio_test::io::Builder::new()
            .read(format!("{subscribe_str}\n").as_bytes())
            .read(format!("{authorize_str}\n").as_bytes())
            .wait(std::time::Duration::from_millis(10_000))
            .build();

        let mut writer = Vec::new();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8091);
        let tracker_handle = start_tracker_actor();
        let (emissions_tx, _emissions_rx) = mpsc::channel(10);
        let (pplns_shares_tx, _pplns_shares_rx) = mpsc::channel(10);
        let stats_dir = tempfile::tempdir().unwrap();
        let metrics_handle = metrics::start_metrics(stats_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();

        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;

        let ctx = StratumContext {
            tracker_handle: tracker_handle.clone(),
            bitcoindrpc_client: BitcoindRpcClient::new(
                &bitcoinrpc_config.url,
                &bitcoinrpc_config.username,
                &bitcoinrpc_config.password,
            )
            .unwrap(),
            metrics: metrics_handle,
            start_difficulty: 10000,
            minimum_difficulty: 1,
            maximum_difficulty: Some(2),
            ignore_difficulty: false,
            validate_addresses: true,
            emissions_tx,
            pplns_shares_tx,
            network: bitcoin::network::Network::Testnet4,
            chain_store_handle,
            mode: PoolMode::P2poolv2,
            miner_address: Some(make_test_share_address(1, bitcoin::Network::Testnet4)),
        };

        // Start with no template - will send one after authorization
        let (template_tx, template_rx) = watch::channel(None);

        let handle = tokio::spawn(async move {
            let buf_reader = tokio::io::BufReader::new(&mut mock_reader);
            let result = handle_connection(
                buf_reader,
                &mut writer,
                addr,
                message_rx,
                shutdown_rx,
                DEFAULT_VERSION_MASK,
                ctx,
                &SystemTimeProvider {},
                template_rx,
            )
            .await;

            assert!(
                result.is_ok(),
                "handle_connection should gracefully handle shutdown"
            );
            let _ = writer_tx.send(writer);
        });

        // Wait for subscribe + authorize to be processed
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        // Now send a template update through the watch channel
        let prepared = create_test_prepared_notify();
        template_tx
            .send(Some(prepared))
            .expect("Failed to send template");

        // Wait for the notify to be processed
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        shutdown_tx
            .send(())
            .expect("Failed to send shutdown signal");

        let _ = handle.await;

        let writer_content = writer_rx.await.expect("Failed to get writer content");
        let response_str = String::from_utf8_lossy(&writer_content);
        let responses: Vec<&str> = response_str.split('\n').filter(|s| !s.is_empty()).collect();

        // Expect: subscribe response, set_difficulty, authorize response,
        // version mask, and the notify from the template change
        assert!(
            responses.len() >= 5,
            "Should have at least 5 responses (subscribe, set_difficulty, authorize, version mask, template notify), got {}",
            responses.len()
        );

        // Find the mining.notify response
        let notify_responses: Vec<&str> = responses
            .iter()
            .filter(|r| {
                serde_json::from_str::<serde_json::Value>(r)
                    .ok()
                    .and_then(|v| v.get("method").and_then(|m| m.as_str()).map(String::from))
                    == Some("mining.notify".to_string())
            })
            .copied()
            .collect();

        assert!(
            !notify_responses.is_empty(),
            "Should have at least one mining.notify response from template change"
        );

        // Verify the notify message structure
        let notify_json: serde_json::Value =
            serde_json::from_str(notify_responses[0]).expect("Notify should be valid JSON");
        let params = notify_json["params"]
            .as_array()
            .expect("notify params should be an array");
        assert_eq!(params.len(), 9, "mining.notify should have 9 params");

        let job_id = params[0].as_str().unwrap();
        assert_ne!(
            job_id, "0000000000000000",
            "Job ID should be filled in, not placeholder"
        );
    }

    /// Test that template_rx.changed() is ignored when the session
    /// is not yet authorized (no username set).
    #[tokio::test]
    async fn test_handle_connection_ignores_template_change_before_authorize() {
        let (_message_tx, message_rx) = mpsc::channel(10);
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let (_mock_rpc_server, bitcoinrpc_config) = setup_mock_bitcoin_rpc().await;
        let (writer_tx, writer_rx) = oneshot::channel::<Vec<u8>>();

        // Only subscribe, do not authorize
        let subscribe_message =
            SimpleRequest::new_subscribe(1, "agent".to_string(), "1.0".to_string(), None);
        let subscribe_str = serde_json::to_string(&subscribe_message).unwrap();

        let mut mock_reader = tokio_test::io::Builder::new()
            .read(format!("{subscribe_str}\n").as_bytes())
            .wait(std::time::Duration::from_millis(10_000))
            .build();

        let mut writer = Vec::new();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8092);
        let tracker_handle = start_tracker_actor();
        let (emissions_tx, _emissions_rx) = mpsc::channel(10);
        let (pplns_shares_tx, _pplns_shares_rx) = mpsc::channel(10);
        let stats_dir = tempfile::tempdir().unwrap();
        let metrics_handle = metrics::start_metrics(stats_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();

        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;

        let ctx = StratumContext {
            tracker_handle: tracker_handle.clone(),
            bitcoindrpc_client: BitcoindRpcClient::new(
                &bitcoinrpc_config.url,
                &bitcoinrpc_config.username,
                &bitcoinrpc_config.password,
            )
            .unwrap(),
            metrics: metrics_handle,
            start_difficulty: 10000,
            minimum_difficulty: 1,
            maximum_difficulty: Some(2),
            ignore_difficulty: false,
            validate_addresses: true,
            emissions_tx,
            pplns_shares_tx,
            network: bitcoin::network::Network::Regtest,
            chain_store_handle,
            mode: PoolMode::P2poolv2,
            miner_address: Some(make_test_share_address(1, bitcoin::Network::Testnet4)),
        };

        let (template_tx, template_rx) = watch::channel(None);

        let handle = tokio::spawn(async move {
            let buf_reader = tokio::io::BufReader::new(&mut mock_reader);
            let result = handle_connection(
                buf_reader,
                &mut writer,
                addr,
                message_rx,
                shutdown_rx,
                DEFAULT_VERSION_MASK,
                ctx,
                &SystemTimeProvider {},
                template_rx,
            )
            .await;

            assert!(
                result.is_ok(),
                "handle_connection should gracefully handle shutdown"
            );
            let _ = writer_tx.send(writer);
        });

        // Wait for subscribe to be processed
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        // Send a template update while not authorized
        let prepared = create_test_prepared_notify();
        template_tx
            .send(Some(prepared))
            .expect("Failed to send template");

        // Wait for potential processing
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;

        shutdown_tx
            .send(())
            .expect("Failed to send shutdown signal");

        let _ = handle.await;

        let writer_content = writer_rx.await.expect("Failed to get writer content");
        let response_str = String::from_utf8_lossy(&writer_content);
        let responses: Vec<&str> = response_str.split('\n').filter(|s| !s.is_empty()).collect();

        // Should only have subscribe response and set_difficulty, no mining.notify
        let notify_count = responses
            .iter()
            .filter(|r| {
                serde_json::from_str::<serde_json::Value>(r)
                    .ok()
                    .and_then(|v| v.get("method").and_then(|m| m.as_str()).map(String::from))
                    == Some("mining.notify".to_string())
            })
            .count();

        assert_eq!(
            notify_count, 0,
            "Should not send mining.notify before authorization"
        );
    }

    #[tokio::test]
    async fn test_max_connections_rejects_when_at_capacity() {
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let (_mock_rpc_server, bitcoinrpc_config) = setup_mock_bitcoin_rpc().await;

        let (shares_tx, _shares_rx) = mpsc::channel(10);
        let (pplns_shares_tx, _pplns_shares_rx) = mpsc::channel(10);
        let stats_dir = tempfile::tempdir().unwrap();
        let metrics_handle = metrics::start_metrics(stats_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();
        let tracker_handle = start_tracker_actor();
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let genesis = TestShareBlockBuilder::new().time(now).build();
        chain_store_handle
            .init_or_setup_genesis(genesis)
            .await
            .unwrap();

        // Keep shutdown_tx alive so the connection task does not exit immediately
        let (keep_alive_tx, _keep_alive_rx) = mpsc::channel::<oneshot::Sender<()>>(10);
        let mut connections_handle = ClientConnectionsHandle::default();
        connections_handle
            .expect_add()
            .times(1)
            .returning(move |_addr| {
                let (_message_tx, message_rx) = mpsc::channel(10);
                let (shutdown_tx, shutdown_rx) = oneshot::channel();
                // Park the shutdown_tx so it stays alive, keeping the connection open
                let _ = keep_alive_tx.try_send(shutdown_tx);
                (message_rx, shutdown_rx)
            });

        let mut server = StratumServerBuilder::default()
            .hostname("127.0.0.1".to_string())
            .port(12399)
            .start_difficulty(1)
            .minimum_difficulty(1)
            .maximum_difficulty(Some(2))
            .network(bitcoin::network::Network::Regtest)
            .version_mask(DEFAULT_VERSION_MASK)
            .max_connections(Some(1))
            .shutdown_rx(shutdown_rx)
            .connections_handle(connections_handle)
            .emissions_tx(shares_tx)
            .pplns_shares_tx(pplns_shares_tx)
            .chain_store_handle(chain_store_handle)
            .build()
            .await
            .unwrap();

        assert_eq!(server.max_connections, Some(1));

        let (ready_tx, ready_rx) = oneshot::channel();
        let (_template_tx, template_rx) = watch::channel(None);

        let server_handle = tokio::spawn(async move {
            let _ = server
                .start(
                    Some(ready_tx),
                    tracker_handle.clone(),
                    bitcoinrpc_config,
                    metrics_handle,
                    template_rx,
                )
                .await;
        });

        ready_rx.await.expect("Server should signal readiness");

        // First connection should succeed (consumes the single permit)
        let first_connection = tokio::net::TcpStream::connect("127.0.0.1:12399").await;
        assert!(first_connection.is_ok(), "First connection should succeed");

        // Give the server time to accept and register the connection
        tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;

        // Second connection: the TCP handshake may succeed at the OS level,
        // but the server should drop it immediately. We detect this by trying
        // to read -- a dropped connection returns EOF or an error.
        let second_result = tokio::net::TcpStream::connect("127.0.0.1:12399").await;

        if let Ok(mut second_stream) = second_result {
            let mut buffer = [0u8; 1];
            let read_result = tokio::time::timeout(
                tokio::time::Duration::from_millis(500),
                tokio::io::AsyncReadExt::read(&mut second_stream, &mut buffer),
            )
            .await;

            match read_result {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {
                    // EOF, read error or timeout: the connection was not serviced
                }
                Ok(Ok(_)) => {
                    panic!("Second connection should not receive data when at max capacity");
                }
            }
        }
        // If connect itself failed, that also means rejection -- acceptable

        drop(first_connection);
        shutdown_tx.send(()).expect("Failed to send shutdown");
        let _ = server_handle.await;
    }

    #[tokio::test]
    async fn test_tls_connection_closed_by_server_sends_close_notify() {
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let (_mock_rpc_server, bitcoinrpc_config) = setup_mock_bitcoin_rpc().await;

        let (shares_tx, _shares_rx) = mpsc::channel(10);
        let (pplns_shares_tx, _pplns_shares_rx) = mpsc::channel(10);
        let stats_dir = tempfile::tempdir().unwrap();
        let metrics_handle = metrics::start_metrics(stats_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();
        let tracker_handle = start_tracker_actor();
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let genesis = TestShareBlockBuilder::new().time(now).build();
        chain_store_handle
            .init_or_setup_genesis(genesis)
            .await
            .unwrap();

        //* Park the per-connection shutdown sender so only the server's own
        //* decision to close ends the connection.
        let (keep_alive_tx, _keep_alive_rx) = mpsc::channel::<oneshot::Sender<()>>(10);
        let mut connections_handle = ClientConnectionsHandle::default();
        connections_handle
            .expect_add()
            .times(1)
            .returning(move |_client_address| {
                let (_message_tx, message_rx) = mpsc::channel(10);
                let (connection_shutdown_tx, connection_shutdown_rx) = oneshot::channel();
                let _ = keep_alive_tx.try_send(connection_shutdown_tx);
                (message_rx, connection_shutdown_rx)
            });

        let certificate_directory = tempfile::tempdir().unwrap();
        let certified = generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_path = certificate_directory.path().join("cert.pem");
        let key_path = certificate_directory.path().join("key.pem");
        std::fs::write(&cert_path, certified.cert.pem()).unwrap();
        std::fs::write(&key_path, certified.signing_key.serialize_pem()).unwrap();
        let tls_config = StratumTlsConfig::load(12402, cert_path, key_path).unwrap();

        let mut server = StratumServerBuilder::default()
            .hostname("127.0.0.1".to_string())
            .port(12401)
            .start_difficulty(1)
            .minimum_difficulty(1)
            .maximum_difficulty(Some(2))
            .network(bitcoin::network::Network::Regtest)
            .version_mask(DEFAULT_VERSION_MASK)
            .shutdown_rx(shutdown_rx)
            .connections_handle(connections_handle)
            .emissions_tx(shares_tx)
            .pplns_shares_tx(pplns_shares_tx)
            .chain_store_handle(chain_store_handle)
            .tls(Some(tls_config))
            .build()
            .await
            .unwrap();

        let (ready_tx, ready_rx) = oneshot::channel();
        let (_template_tx, template_rx) = watch::channel(None);
        let server_handle = tokio::spawn(async move {
            let _ = server
                .start(
                    Some(ready_tx),
                    tracker_handle.clone(),
                    bitcoinrpc_config,
                    metrics_handle,
                    template_rx,
                )
                .await;
        });
        ready_rx.await.expect("Server should signal readiness");

        let mut root_store = RootCertStore::empty();
        root_store.add(certified.cert.der().clone()).unwrap();
        let provider = Arc::new(aws_lc_rs::default_provider());
        let client_config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client_config));
        let tcp_stream = TcpStream::connect("127.0.0.1:12402").await.unwrap();
        let mut client_stream = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp_stream)
            .await
            .unwrap();

        //* A line that is not JSON makes the server answer with a parse error
        //* and close the connection.
        client_stream.write_all(b"not json\n").await.unwrap();

        //* A clean close reads to the end. Without close_notify the client's
        //* read fails with UnexpectedEof.
        let mut received = Vec::new();
        let read_result = timeout(
            Duration::from_secs(5),
            client_stream.read_to_end(&mut received),
        )
        .await
        .expect("server should close the connection");
        assert!(
            read_result.is_ok(),
            "server should end the TLS session with close_notify: {read_result:?}"
        );
        assert!(String::from_utf8_lossy(&received).contains("Parse error"));

        shutdown_tx.send(()).expect("Failed to send shutdown");
        let _ = server_handle.await;
    }
}
