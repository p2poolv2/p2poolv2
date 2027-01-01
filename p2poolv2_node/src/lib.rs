// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! P2Poolv2 node library.
//!
//! Provides [`build_node`] which constructs the full node pipeline (store,
//! stratum, P2P, API, Electrum) and returns [`NodeHandles`] for injecting extra
//! producers (e.g. a sim emitter) plus a [`NodeRunner`] that drives the
//! event loop.

pub mod background_tasks;
pub mod preflight;
pub mod signal;

use p2poolv2_api::start_api_server;
use p2poolv2_electrum::start_electrum_server;
use p2poolv2_lib::accounting::payout::build_payout_for_mode;
use p2poolv2_lib::accounting::payout::simple_pplns::share_worker::PplnsShareWorker;
use p2poolv2_lib::accounting::stats::metrics;
use p2poolv2_lib::config::Config;
use p2poolv2_lib::forks::build_fork_schedule;
use p2poolv2_lib::monitoring_events::create_monitoring_event_channel;
use p2poolv2_lib::node::actor::NodeHandle;
use p2poolv2_lib::node::validate_tor_config;
use p2poolv2_lib::pool_difficulty::PoolDifficulty;
use p2poolv2_lib::shares::chain::chain_store_handle::ChainStoreHandle;
use p2poolv2_lib::shares::share_block::ShareBlock;
use p2poolv2_lib::store::Store;
use p2poolv2_lib::store::writer::{StoreHandle, StoreWriter, write_channel};
use p2poolv2_lib::stratum::client_connections::start_connections_handler;
use p2poolv2_lib::stratum::emission::Emission;
use p2poolv2_lib::stratum::server::StratumServerBuilder;
use p2poolv2_lib::stratum::tls::StratumTlsConfig;
use p2poolv2_lib::stratum::work::gbt::start_gbt;
use p2poolv2_lib::stratum::work::notify::start_notify;
use p2poolv2_lib::stratum::work::prepared_notify::PreparedNotifyParams;
use p2poolv2_lib::stratum::work::tracker::start_tracker_actor;
use p2poolv2_lib::stratum::zmq_listener::{ZmqListener, ZmqListenerTrait};
use signal::{ShutdownReason, setup_signal_handler};
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, trace, warn};

/// Interval in seconds to poll for new block templates since the last zmq event signal
const GBT_POLL_INTERVAL: u64 = 10;

/// Maximum number of pending shares from all clients connected to stratum server
const STRATUM_SHARES_BUFFER_SIZE: usize = 1000;

/// Maximum number of pending hydrapool PPLNS shares waiting to be stored
const PPLNS_SHARES_BUFFER_SIZE: usize = 1000;

/// 100% donation in bips, skip address validation
const FULL_DONATION_BIPS: u16 = 10_000;

/// Notify channel capacity for pending notifications from new clients.
const NOTIFY_CHANNEL_CAPACITY: usize = 1000;

/// How long shutdown waits for the Electrum server to close its listener
/// and connections before moving on.
const ELECTRUM_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

/// Handles exposed by [`build_node`] for wiring external producers (e.g. sim emitter).
pub struct NodeHandles {
    /// Sender for injecting share emissions into the node pipeline.
    pub emissions_tx: mpsc::Sender<Emission>,
    /// Watch receiver for template updates (subscribe to get new PreparedNotifyParams).
    pub template_rx: watch::Receiver<Option<Arc<PreparedNotifyParams>>>,
    /// Send a shutdown reason to trigger graceful node shutdown.
    pub shutdown_tx: watch::Sender<ShutdownReason>,
}

/// Opaque runner returned by [`build_node`]. Call [`NodeRunner::run`] to start
/// the event loop and block until shutdown.
///
/// `electrum_task` is `None` when the Electrum server is disabled. Shutdown
/// cancels `electrum_shutdown` and waits up to `ELECTRUM_SHUTDOWN_TIMEOUT`
/// for the task.
pub struct NodeRunner {
    exit_sender: watch::Sender<ShutdownReason>,
    sig_handle: JoinHandle<()>,
    stopping_rx: tokio::sync::oneshot::Receiver<()>,
    node_handle: NodeHandle,
    stratum_shutdown_tx: tokio::sync::oneshot::Sender<()>,
    api_shutdown_tx: tokio::sync::oneshot::Sender<()>,
    electrum_shutdown: CancellationToken,
    electrum_task: Option<JoinHandle<()>>,
    metrics_handle: metrics::MetricsHandle,
    stats_dir: String,
}

impl NodeRunner {
    /// Run the node event loop until shutdown. Returns an appropriate exit code.
    pub async fn run(self) -> ExitCode {
        let mut exit_receiver = self.exit_sender.subscribe();

        let exit_sender = self.exit_sender;
        let node_handle = self.node_handle;
        let stratum_shutdown_tx = self.stratum_shutdown_tx;
        let api_shutdown_tx = self.api_shutdown_tx;
        let electrum_shutdown = self.electrum_shutdown;
        let electrum_task = self.electrum_task;
        let metrics_handle = self.metrics_handle;
        let stats_dir = self.stats_dir;

        let stop_all = async move |reason: ShutdownReason| -> ShutdownReason {
            info!("Node shutting down...");

            let metrics = metrics_handle.get_metrics().await;
            if let Err(e) = p2poolv2_lib::accounting::stats::pool_local_stats::save_pool_local_stats(
                &metrics, &stats_dir,
            ) {
                error!("Failed to save metrics on shutdown: {e}");
            } else {
                info!("Metrics saved on shutdown");
            }

            if let Err(e) = node_handle.shutdown().await {
                error!("Failed to shutdown node: {e}");
            }

            let _ = stratum_shutdown_tx.send(());
            let _ = api_shutdown_tx.send(());
            electrum_shutdown.cancel();
            if let Some(electrum_task) = electrum_task {
                stop_electrum_server(electrum_task).await;
            }
            let _ = exit_sender.send(reason);
            reason
        };

        // Check if shutdown was already requested before we started waiting
        let early_reason = *exit_receiver.borrow();
        if early_reason != ShutdownReason::None {
            stop_all(early_reason).await;
            trace!("Waiting signal handlers");
            self.sig_handle.await.unwrap();
            return if early_reason == ShutdownReason::Signal {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
        }

        let shutdown_reason = tokio::select! {
            _ = self.stopping_rx => {
                stop_all(ShutdownReason::Error).await
            },
            _ = exit_receiver.changed() => {
                let reason = *exit_receiver.borrow();
                stop_all(reason).await
            },
        };

        trace!("Waiting signal handlers");
        self.sig_handle.await.unwrap();

        if shutdown_reason == ShutdownReason::Signal {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        }
    }
}

/// Wait for the cancelled Electrum server task to finish, logging a join
/// failure or a timeout. A stuck task is left behind rather than blocking
/// node shutdown.
async fn stop_electrum_server(electrum_task: JoinHandle<()>) {
    match tokio::time::timeout(ELECTRUM_SHUTDOWN_TIMEOUT, electrum_task).await {
        Ok(Ok(())) => {}
        Ok(Err(join_error)) => error!("Electrum server task failed: {join_error}"),
        Err(_) => warn!(
            "Electrum server did not stop within {ELECTRUM_SHUTDOWN_TIMEOUT:?}, continuing shutdown"
        ),
    }
}

/// Build the full node pipeline and return handles + a runner.
///
/// The Electrum server starts after the API server when
/// `config.electrum.enabled`; it runs under its own supervisor, so its
/// failures never shut the node down.
///
/// The caller can wire extra producers (e.g. a sim emitter) into
/// `NodeHandles::emissions_tx` and `NodeHandles::template_rx` before
/// calling `NodeRunner::run()`.
///
/// An invalid Tor configuration or `[stratum]` section is reported and
/// returns an error before the store is opened or the Bitcoin node is
/// contacted.
pub async fn build_node(config: Config) -> Result<(NodeHandles, NodeRunner), ExitCode> {
    // Before anything connects out: the preflight RPC sync check and the ZMQ
    // listener below run before the p2p node is built.
    if let Err(message) = validate_tor_config(&config) {
        error!("Invalid Tor configuration: {message}");
        return Err(ExitCode::FAILURE);
    }
    let stratum_config = config.stratum.clone().parse().map_err(|error| {
        error!("Invalid stratum config: {error}");
        ExitCode::FAILURE
    })?;

    let exit_sender = watch::Sender::new(ShutdownReason::None);
    let sig_handle = setup_signal_handler(exit_sender.clone());

    let genesis = ShareBlock::build_genesis_for_network(config.stratum.chain).unwrap();
    let store = match Store::new(config.store.path.clone(), false) {
        Ok(store) => Arc::new(store),
        Err(error) => {
            error!("Failed to open store at {}: {error}", config.store.path);
            return Err(ExitCode::FAILURE);
        }
    };
    match fs::canonicalize(&config.store.path) {
        Ok(store_directory) => info!("Using store directory {}", store_directory.display()),
        Err(error) => warn!(
            "Using store directory {}, could not resolve its full path: {error}",
            config.store.path
        ),
    }

    let (write_tx, write_rx) = write_channel();
    let store_writer = StoreWriter::new(store.clone(), write_rx);
    let exit_sender_store = exit_sender.clone();
    let exit_receiver_store = exit_sender.subscribe();
    tokio::task::spawn_blocking(move || {
        store_writer.run();
        if *exit_receiver_store.borrow() == ShutdownReason::None {
            error!("Store writer stopped unexpectedly");
            let _ = exit_sender_store.send(ShutdownReason::Error);
        }
    });

    let store_handle = StoreHandle::new(store.clone(), write_tx);
    let chain_store_handle = ChainStoreHandle::new(store_handle, config.stratum.network());

    if let Err(e) = chain_store_handle
        .init_for_mode(genesis.clone(), config.stratum.mode)
        .await
    {
        error!("Failed to initialise chain at {}: {e}", config.store.path);
        return Err(ExitCode::FAILURE);
    }

    let Ok(tip) = chain_store_handle.get_chain_tip() else {
        error!("No chain tip found. Exiting.");
        return Err(ExitCode::FAILURE);
    };
    let Ok(Some(height)) = chain_store_handle.get_tip_height() else {
        error!("No chain tip found. Exiting.");
        return Err(ExitCode::FAILURE);
    };
    info!("Latest tip {} at height {}", tip, height);

    let rpc_client = match config.bitcoinrpc.client(config.network.is_onion_only()) {
        Ok(client) => client,
        Err(error) => {
            error!("Failed to initialize Bitcoin RPC: {error}");
            return Err(ExitCode::FAILURE);
        }
    };
    if let Err(error) = preflight::wait_for_bitcoin_node_ready(
        &rpc_client,
        Duration::from_secs(300),
        exit_sender.subscribe(),
    )
    .await
    {
        match error {
            preflight::PreflightError::ShutdownRequested => {
                info!("Shutdown requested while waiting for Bitcoin node to sync, exiting.");
                return Err(ExitCode::SUCCESS);
            }
            _ => {
                error!("Failed to verify Bitcoin node is ready: {error}");
                return Err(ExitCode::FAILURE);
            }
        }
    }

    background_tasks::start_background_tasks(
        config.stratum.mode,
        store.clone(),
        chain_store_handle.clone(),
        Duration::from_secs(config.store.pplns_ttl_days * background_tasks::SECONDS_PER_DAY),
        exit_sender.clone(),
        exit_sender.subscribe(),
    );

    let network = stratum_config.network();
    build_fork_schedule(stratum_config.chain, &config.forks);

    let (stratum_shutdown_tx, stratum_shutdown_rx) = tokio::sync::oneshot::channel();
    let (notify_tx, notify_rx) = mpsc::channel(NOTIFY_CHANNEL_CAPACITY);
    let tracker_handle = start_tracker_actor();

    let notify_tx_for_gbt = notify_tx.clone();
    let template_rpc_client = rpc_client.clone();
    let zmq_trigger_rx = match ZmqListener.start(&stratum_config.zmqpubhashblock) {
        Ok(rx) => rx,
        Err(e) => {
            error!("Failed to set up ZMQ publisher: {e}");
            return Err(ExitCode::FAILURE);
        }
    };

    let exit_sender_gbt = exit_sender.clone();
    let exit_receiver_gbt = exit_sender.subscribe();
    tokio::spawn(async move {
        if let Err(e) = start_gbt(
            template_rpc_client,
            notify_tx_for_gbt,
            GBT_POLL_INTERVAL,
            network,
            zmq_trigger_rx,
        )
        .await
            && *exit_receiver_gbt.borrow() == ShutdownReason::None
        {
            error!("Block template fetcher failed. Shutting down. \n {e}");
            let _ = exit_sender_gbt.send(ShutdownReason::Error);
        }
    });

    let connections_handle = start_connections_handler().await;

    let (template_tx, template_rx) = watch::channel(None);

    let chain_store_handle_for_notify = chain_store_handle.clone();
    let pool_difficulty_for_notify =
        PoolDifficulty::build(&chain_store_handle).expect("Failed to build pool difficulty");

    let cloned_stratum_config = stratum_config.clone();
    let (payout, shared_pplns_window) = build_payout_for_mode(stratum_config.mode, network);
    let exit_sender_notify = exit_sender.clone();
    let exit_receiver_notify = exit_sender.subscribe();
    tokio::spawn(async move {
        info!("Starting Stratum notifier...");
        start_notify(
            notify_rx,
            template_tx,
            chain_store_handle_for_notify,
            &cloned_stratum_config,
            payout,
            pool_difficulty_for_notify,
        )
        .await;
        if *exit_receiver_notify.borrow() == ShutdownReason::None {
            error!("Notifier stopped unexpectedly");
            let _ = exit_sender_notify.send(ShutdownReason::Error);
        }
    });

    let (emissions_tx, emissions_rx) = mpsc::channel::<Emission>(STRATUM_SHARES_BUFFER_SIZE);

    // Hydrapool PPLNS shares are stored by their own worker, so a stratum
    // connection only enqueues a share and returns to the miner. The worker
    // stops once the stratum server drops its senders on shutdown.
    let (pplns_shares_tx, pplns_shares_rx) = mpsc::channel(PPLNS_SHARES_BUFFER_SIZE);
    let pplns_share_worker = PplnsShareWorker::new(pplns_shares_rx, chain_store_handle.clone());
    let exit_sender_pplns = exit_sender.clone();
    let exit_receiver_pplns = exit_sender.subscribe();
    tokio::spawn(async move {
        pplns_share_worker.run().await;
        if *exit_receiver_pplns.borrow() == ShutdownReason::None {
            error!("PPLNS share worker stopped unexpectedly");
            let _ = exit_sender_pplns.send(ShutdownReason::Error);
        }
    });
    let emissions_tx_for_handles = emissions_tx.clone();
    let template_rx_for_handles = template_rx.clone();

    let metrics_handle = match metrics::start_metrics(config.logging.stats_dir.clone()).await {
        Ok(handle) => handle,
        Err(e) => {
            error!("Failed to start metrics: {e}");
            return Err(ExitCode::FAILURE);
        }
    };
    let metrics_cloned = metrics_handle.clone();
    let chain_store_handle_for_stratum = chain_store_handle.clone();
    let tracker_handle_cloned = tracker_handle.clone();
    let notify_tx_for_node = notify_tx.clone();
    let exit_sender_stratum = exit_sender.clone();
    let exit_receiver_stratum = exit_sender.subscribe();
    let configured_miner_address = stratum_config.miner_address();
    let stratum_tls_config = match (
        stratum_config.tls_port,
        stratum_config.tls_cert_path.as_deref(),
        stratum_config.tls_key_path.as_deref(),
    ) {
        (Some(port), Some(cert_path), Some(key_path)) => {
            match StratumTlsConfig::load(port, PathBuf::from(cert_path), PathBuf::from(key_path)) {
                Ok(tls_config) => Some(tls_config),
                Err(error) => {
                    error!("Failed to load the stratum TLS certificate: {error}");
                    return Err(ExitCode::FAILURE);
                }
            }
        }
        (None, None, None) => None,
        _ => {
            error!("TLS listener needs tls_port, tls_cert_path and tls_key_path");
            return Err(ExitCode::FAILURE);
        }
    };

    tokio::spawn(async move {
        let mut stratum_server = StratumServerBuilder::default()
            .shutdown_rx(stratum_shutdown_rx)
            .connections_handle(connections_handle.clone())
            .emissions_tx(emissions_tx)
            .pplns_shares_tx(pplns_shares_tx)
            .hostname(stratum_config.hostname)
            .port(stratum_config.port)
            .start_difficulty(stratum_config.start_difficulty)
            .minimum_difficulty(stratum_config.minimum_difficulty)
            .maximum_difficulty(stratum_config.maximum_difficulty)
            .ignore_difficulty(stratum_config.ignore_difficulty)
            .validate_addresses(Some(
                stratum_config.donation.unwrap_or_default() != FULL_DONATION_BIPS,
            ))
            .network(network)
            .version_mask(stratum_config.version_mask)
            .max_connections(stratum_config.max_connections)
            .wait_for_chain_sync(stratum_config.wait_for_chain_sync)
            .chain_store_handle(chain_store_handle_for_stratum)
            .mode(stratum_config.mode)
            .miner_address(configured_miner_address)
            .tls(stratum_tls_config)
            .build()
            .await
            .unwrap();
        info!("Starting Stratum server...");
        let result = stratum_server
            .start(
                None,
                tracker_handle_cloned,
                rpc_client,
                metrics_cloned,
                template_rx.clone(),
            )
            .await;
        if let Err(error) = result
            && *exit_receiver_stratum.borrow() == ShutdownReason::None
        {
            error!("Failed to start Stratum server: {}", error);
            let _ = exit_sender_stratum.send(ShutdownReason::Error);
        }
        info!("Stratum server stopped");
    });

    let monitoring_event_sender = create_monitoring_event_channel();

    let (node_handle, stopping_rx) = match NodeHandle::new(
        config.clone(),
        chain_store_handle.clone(),
        emissions_rx,
        metrics_handle.clone(),
        monitoring_event_sender.clone(),
        notify_tx_for_node,
        shared_pplns_window,
    )
    .await
    {
        Ok(result) => result,
        Err(e) => {
            error!("Failed to start node: {e}");
            return Err(ExitCode::FAILURE);
        }
    };

    info!("Node started");

    let api_shutdown_tx = match start_api_server(
        config.api.clone(),
        chain_store_handle.clone(),
        metrics_handle.clone(),
        tracker_handle,
        node_handle.clone(),
        monitoring_event_sender.clone(),
        stratum_config.chain,
        stratum_config.pool_signature,
    )
    .await
    {
        Ok((shutdown_tx, port)) => {
            info!("API server started on port {port}");
            shutdown_tx
        }
        Err(e) => {
            error!("Error starting API server: {e}");
            return Err(ExitCode::FAILURE);
        }
    };

    let electrum_shutdown = CancellationToken::new();
    let electrum_task = if config.electrum.enabled {
        info!(
            "Starting Electrum server on host {} port {}",
            config.electrum.hostname, config.electrum.port
        );
        Some(start_electrum_server(
            config.electrum.clone(),
            chain_store_handle.clone(),
            monitoring_event_sender,
            electrum_shutdown.clone(),
        ))
    } else {
        info!("Electrum server disabled");
        None
    };

    let handles = NodeHandles {
        emissions_tx: emissions_tx_for_handles,
        template_rx: template_rx_for_handles,
        shutdown_tx: exit_sender.clone(),
    };

    let runner = NodeRunner {
        exit_sender,
        sig_handle,
        stopping_rx,
        node_handle,
        stratum_shutdown_tx,
        api_shutdown_tx,
        electrum_shutdown,
        electrum_task,
        metrics_handle,
        stats_dir: config.logging.stats_dir.clone(),
    };

    Ok((handles, runner))
}

#[cfg(test)]
mod tests {
    use super::*;
    use config::Config as LayeredConfig;
    use config::{File, FileFormat};
    use std::net::TcpListener;
    use tempfile::tempdir;

    #[tokio::test]
    async fn build_node_rejects_invalid_stratum_config_before_opening_store() {
        let store_directory = tempdir().unwrap();
        let store_path = store_directory.path().join("store");
        let config = LayeredConfig::builder()
            .add_source(File::from_str(
                include_str!("../../config.sample.toml"),
                FileFormat::Toml,
            ))
            .build()
            .unwrap()
            .try_deserialize::<Config>()
            .unwrap()
            .with_store_path(store_path.to_str().unwrap().to_string())
            .with_stratum_bootstrap_address("not-an-address".to_string());

        let result = build_node(config).await;

        assert!(result.is_err());
        assert!(!store_path.exists());
    }

    #[tokio::test]
    async fn build_node_refuses_remote_bitcoin_rpc_in_onion_only_mode() {
        let store_dir = tempdir().unwrap();
        let mut config = Config::load("../config.sample.toml").unwrap();
        let store_path = store_dir.path().join("store.db");
        config.store.path = store_path.to_str().unwrap().to_string();
        config.bitcoinrpc.url = "http://203.0.113.5:8332".to_string();
        config.network.dns_seed = false;
        config.network.proxy = Some("127.0.0.1:9050".to_string());
        config.network.onlynet = vec!["onion".to_string()];
        let validation_error = validate_tor_config(&config).unwrap_err();
        assert!(validation_error.contains("bitcoinrpc.url"));

        let result = build_node(config).await;

        assert_eq!(result.err(), Some(ExitCode::FAILURE));
        assert!(!store_path.exists());
    }

    #[tokio::test]
    async fn build_node_fails_when_bitcoin_rpc_is_unreachable() {
        let store_dir = tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let rpc_address = listener.local_addr().unwrap();
        drop(listener);
        let mut config = Config::load("../config.sample.toml").unwrap();
        config.store.path = store_dir.path().to_str().unwrap().to_string();
        config.bitcoinrpc.url = format!("http://{rpc_address}");

        let result = build_node(config).await;

        assert_eq!(result.err(), Some(ExitCode::FAILURE));
    }
}
