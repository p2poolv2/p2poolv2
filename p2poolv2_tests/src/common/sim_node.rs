// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! A full node for multi-node integration tests that mines its own shares.
//!
//! Runs the real node (swarm, validation, organise, store) with the real
//! stratum notifier, and mines by building a sim emission from each prepared
//! notify, the same way the sim emitter does. Needs the `sim` feature, which
//! stubs out proof of work: a test cannot mine a share at the pool's minimum
//! difficulty.

use p2poolv2_lib::accounting::payout::build_payout_for_mode;
use p2poolv2_lib::accounting::payout::sharechain_pplns::PplnsWindow;
use p2poolv2_lib::accounting::stats::metrics::{self, MetricsHandle};
use p2poolv2_lib::address::Address as ShareAddress;
use p2poolv2_lib::config::Config;
use p2poolv2_lib::monitoring_events::create_monitoring_event_channel;
use p2poolv2_lib::node::actor::NodeHandle;
use p2poolv2_lib::pool_difficulty::PoolDifficulty;
use p2poolv2_lib::shares::chain::chain_store_handle::ChainStoreHandle;
use p2poolv2_lib::shares::share_block::ShareBlock;
use p2poolv2_lib::sim::share::{SimShareParams, build_sim_emission};
use p2poolv2_lib::store::Store;
use p2poolv2_lib::store::writer::{StoreHandle, StoreWriter, write_channel};
use p2poolv2_lib::stratum::emission::{Emission, EmissionSender};
use p2poolv2_lib::stratum::work::block_template::BlockTemplate;
use p2poolv2_lib::stratum::work::notify::{NotifyCmd, NotifySender, start_notify};
use p2poolv2_lib::stratum::work::prepared_notify::PreparedNotifyParams;
use p2poolv2_lib::stratum::work::tracker::{JobTracker, start_tracker_actor};
use p2poolv2_lib::test_utils::{PUBKEY_2G, PUBKEY_3G, PUBKEY_G, make_test_share_address};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;
use tokio::sync::{mpsc, watch};

/// How long a mined share may take to reach the node's confirmed tip.
const SHARE_CONFIRM_TIMEOUT: Duration = Duration::from_secs(5);

/// Pause after each share, so the next one has a later timestamp: the
/// median-time-past rule rejects a share no newer than its ancestors.
const SHARE_SPACING: Duration = Duration::from_millis(1100);

/// Interval between checks in `wait_until`.
const POLL_INTERVAL: Duration = Duration::from_millis(200);

/// A running node with its own store, notifier and miner.
pub struct SimNode {
    pub chain_store_handle: ChainStoreHandle,
    node_handle: Option<NodeHandle>,
    emissions_tx: EmissionSender,
    notify_tx: NotifySender,
    template_rx: watch::Receiver<Option<Arc<PreparedNotifyParams>>>,
    pplns_window: Arc<RwLock<PplnsWindow>>,
    metrics: MetricsHandle,
    tracker: Arc<JobTracker>,
    miner_address: bitcoin::Address,
    share_address: ShareAddress,
    shares_mined: u32,
    _store_dir: TempDir,
    _stats_dir: TempDir,
}

impl SimNode {
    /// Start a node on a fresh store holding only the genesis block.
    ///
    /// `miner_index` (1 to 3) picks the well known test key the node's
    /// shares pay, so each node mines distinct shares.
    pub async fn start(config: Config, miner_index: usize) -> Self {
        let network = config.stratum.network();
        let store_dir = tempfile::tempdir().unwrap();
        let store =
            Arc::new(Store::new(store_dir.path().to_str().unwrap().to_string(), false).unwrap());
        let (write_tx, write_rx) = write_channel();
        let store_writer = StoreWriter::new(store.clone(), write_rx);
        tokio::task::spawn_blocking(move || store_writer.run());
        let chain_store_handle =
            ChainStoreHandle::new(StoreHandle::new(store, write_tx), config.stratum.chain);
        let genesis = ShareBlock::build_genesis_for_network(config.stratum.chain).unwrap();
        chain_store_handle
            .init_or_setup_genesis(genesis)
            .await
            .unwrap();

        let (payout, pplns_window) = build_payout_for_mode(config.stratum.mode, network);
        let pool_difficulty = PoolDifficulty::build(&chain_store_handle).unwrap();
        let (notify_tx, notify_rx) = mpsc::channel::<NotifyCmd>(16);
        let (template_tx, template_rx) = watch::channel(None);
        let stratum_config = config.stratum.clone().parse().unwrap();
        let notify_chain_store_handle = chain_store_handle.clone();
        tokio::spawn(async move {
            start_notify(
                notify_rx,
                template_tx,
                notify_chain_store_handle,
                &stratum_config,
                payout,
                pool_difficulty,
            )
            .await;
        });

        let stats_dir = tempfile::tempdir().unwrap();
        let metrics = metrics::start_metrics(stats_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();
        let (emissions_tx, node_handle) = start_node_handle(
            config,
            &chain_store_handle,
            &metrics,
            &notify_tx,
            &pplns_window,
        )
        .await;

        notify_tx
            .send(NotifyCmd::SendToAll {
                template: Arc::new(load_signet_template()),
            })
            .await
            .unwrap();

        let pubkey_hex = match miner_index {
            1 => PUBKEY_G,
            2 => PUBKEY_2G,
            3 => PUBKEY_3G,
            _ => panic!("miner_index must be 1 to 3"),
        };
        let pubkey: bitcoin::CompressedPublicKey = pubkey_hex.parse().unwrap();

        Self {
            chain_store_handle,
            node_handle: Some(node_handle),
            emissions_tx,
            notify_tx,
            template_rx,
            pplns_window,
            metrics,
            tracker: start_tracker_actor(),
            miner_address: bitcoin::Address::p2wpkh(&pubkey, network),
            share_address: make_test_share_address(miner_index, network),
            shares_mined: 0,
            _store_dir: store_dir,
            _stats_dir: stats_dir,
        }
    }

    /// Stop the node and start it again on the same store with `config`,
    /// for example to join peers after mining alone.
    pub async fn restart(&mut self, config: Config) {
        self.shutdown().await;
        let (emissions_tx, node_handle) = start_node_handle(
            config,
            &self.chain_store_handle,
            &self.metrics,
            &self.notify_tx,
            &self.pplns_window,
        )
        .await;
        self.emissions_tx = emissions_tx;
        self.node_handle = Some(node_handle);
    }

    /// Stop the node. The store stays open, so it can be restarted.
    pub async fn shutdown(&mut self) {
        if let Some(node_handle) = self.node_handle.take() {
            node_handle.shutdown().await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    /// Build a job on the current mining base, as the notifier hands one to
    /// miners. A job kept while the node mines on is a stuck miner's job.
    pub async fn prepare_job(&mut self) -> Arc<PreparedNotifyParams> {
        self.template_rx.borrow_and_update();
        self.notify_tx.send(NotifyCmd::NewNotify).await.unwrap();
        self.template_rx.changed().await.unwrap();
        self.template_rx
            .borrow_and_update()
            .clone()
            .expect("notifier published work")
    }

    /// Build a share on `job` and hand it to the node, as stratum does for a
    /// found share. Does not wait for the node to process it.
    pub async fn emit_share(&mut self, job: &PreparedNotifyParams) {
        self.shares_mined += 1;
        let enonce2_hex = format!("{:016x}", self.shares_mined);
        let ntime = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let built = build_sim_emission(SimShareParams {
            prepared: job,
            miner_address: &self.miner_address,
            share_address: &self.share_address,
            tracker: &self.tracker,
            enonce1_hex: "00000001",
            enonce2_hex: &enonce2_hex,
            nonce: self.shares_mined,
            ntime,
        })
        .unwrap();
        self.emissions_tx.send(built.emission).await.unwrap();
    }

    /// Mine one share on this node's mining base and wait until the
    /// confirmed chain grows. Returns the confirmed tip.
    ///
    /// Waits for any growth rather than exactly one block: when other nodes
    /// mine at the same time, their shares can confirm alongside this one, and
    /// this share may end up an uncle instead.
    pub async fn mine_share(&mut self) -> bitcoin::BlockHash {
        let height_before = self.confirmed_height();
        let job = self.prepare_job().await;
        self.emit_share(&job).await;

        let confirmed = wait_until(SHARE_CONFIRM_TIMEOUT, || {
            self.confirmed_height() > height_before
        })
        .await;
        assert!(
            confirmed,
            "the confirmed chain did not grow above height {height_before}"
        );
        tokio::time::sleep(SHARE_SPACING).await;
        self.confirmed_tip()
    }

    /// Mine `count` shares one after another, returning the last one's hash.
    pub async fn mine_shares(&mut self, count: u32) -> bitcoin::BlockHash {
        let mut tip = self.confirmed_tip();
        for _ in 0..count {
            tip = self.mine_share().await;
        }
        tip
    }

    /// Found shares this node dropped because no block can reference them as
    /// uncles (`stale_shares_dropped_total`).
    pub async fn stale_shares_dropped(&self) -> u64 {
        self.metrics.get_metrics().await.stale_shares_dropped_total
    }

    /// Wait until the node is connected to at least `count` peers. Returns
    /// whether it was within `timeout`.
    ///
    /// A node broadcasts a share only to the peers connected when it is
    /// mined, and a peer that misses a share holds its descendants until a
    /// sync retry fetches it. Waiting for the connections before mining keeps
    /// a test from depending on that retry.
    pub async fn wait_for_peers(&self, count: usize, timeout: Duration) -> bool {
        let node_handle = self.node_handle.as_ref().expect("node is running");
        let deadline = tokio::time::Instant::now() + timeout;
        let mut connected = node_handle.get_peers().await.unwrap().len() >= count;
        while !connected && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(POLL_INTERVAL).await;
            connected = node_handle.get_peers().await.unwrap().len() >= count;
        }
        connected
    }

    /// Hash of the confirmed tip.
    pub fn confirmed_tip(&self) -> bitcoin::BlockHash {
        self.chain_store_handle.get_chain_tip().unwrap()
    }

    /// Height of the confirmed tip.
    pub fn confirmed_height(&self) -> u32 {
        self.chain_store_handle
            .get_tip_height()
            .unwrap()
            .unwrap_or(0)
    }
}

/// Start a `NodeHandle` on an existing store, returning the sender its
/// emission worker reads.
async fn start_node_handle(
    config: Config,
    chain_store_handle: &ChainStoreHandle,
    metrics: &MetricsHandle,
    notify_tx: &NotifySender,
    pplns_window: &Arc<RwLock<PplnsWindow>>,
) -> (EmissionSender, NodeHandle) {
    let (emissions_tx, emissions_rx) = mpsc::channel::<Emission>(16);
    let (node_handle, _stopping_rx) = NodeHandle::new(
        config,
        chain_store_handle.clone(),
        emissions_rx,
        metrics.clone(),
        create_monitoring_event_channel(),
        notify_tx.clone(),
        pplns_window.clone(),
    )
    .await
    .unwrap();
    (emissions_tx, node_handle)
}

/// The signet block template every node mines on.
fn load_signet_template() -> BlockTemplate {
    let json = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("test_data/gbt/signet/gbt-no-transactions.json"),
    )
    .unwrap();
    serde_json::from_str(&json).unwrap()
}

/// Poll `condition` until it holds or `timeout` passes. Returns whether it
/// held.
pub async fn wait_until(timeout: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut holds = condition();
    while !holds && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(POLL_INTERVAL).await;
        holds = condition();
    }
    holds
}
