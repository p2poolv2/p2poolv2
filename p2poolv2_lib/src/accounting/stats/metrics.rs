// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::accounting::stats::pool_local_stats::load_pool_local_stats;
use crate::accounting::stats::user::User;
use crate::accounting::{payout::simple_pplns::SimplePplnsShare, stats::pool_local_stats};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::SystemTime;
use tokio::sync::{mpsc, oneshot};
use tracing::error;

const METRICS_MESSAGE_BUFFER_SIZE: usize = 1000;
pub const INITIAL_USER_MAP_CAPACITY: usize = 1000;
const METRICS_SAVE_INTERVAL: u64 = 5;
/// Represents the metrics for the P2Poolv2 pool, we derive the stats every five minutes from this
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PoolMetrics {
    /// Start time in unix timestamp
    pub start_time: u64,
    /// Last update timestamp, time since epoch in seconds
    pub lastupdate: Option<u64>,
    /// Total number of shares accepted
    pub accepted_total: u64,
    /// Total difficulty of shares accepted
    pub accepted_difficulty_total: u64,
    /// Total rejected shares
    pub rejected_total: u64,
    /// Highest difficulty share on this start
    pub best_share: u64,
    /// Highest difficulty share across restarts
    pub best_share_ever: u64,
    /// User metrics
    pub users: HashMap<String, User>,
    /// Current pool difficulty
    pub pool_difficulty: u64,
    /// Confirmed sharechain pool difficulty since the last bitcoin block was
    /// found; reset to zero on each block find. Numerator of the block effort
    /// metric (`work_since_last_block / network_difficulty`). Runtime-only (not
    /// persisted), mainnet-relative units matching network_difficulty. Pool
    /// hashrate is derived separately from confirmed-chain total work.
    #[serde(default)]
    pub work_since_last_block: f64,
    /// Found shares the emission worker dropped because no future block can
    /// reference them as uncles: their parent is more than `MAX_UNCLES_DEPTH`
    /// below the mining base. A steady rise means a miner is working on an
    /// old job. Runtime-only (not persisted).
    #[serde(default)]
    pub stale_shares_dropped_total: u64,
}

impl Default for PoolMetrics {
    fn default() -> Self {
        Self {
            lastupdate: None,
            accepted_total: 0,
            accepted_difficulty_total: 0,
            rejected_total: 0,
            start_time: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            best_share: 0,
            best_share_ever: 0,
            users: HashMap::with_capacity(INITIAL_USER_MAP_CAPACITY),
            pool_difficulty: 0,
            work_since_last_block: 0.0,
            stale_shares_dropped_total: 0,
        }
    }
}

impl PoolMetrics {
    /// Load existing metrics from file or build new default
    pub fn load_existing(log_dir: &str) -> Result<Self, std::io::Error> {
        let pool_stats = load_pool_local_stats(log_dir)?;
        Ok(PoolMetrics {
            accepted_total: pool_stats.accepted_total,
            accepted_difficulty_total: pool_stats.accepted_difficulty_total,
            rejected_total: pool_stats.rejected_total,
            best_share_ever: pool_stats.best_share_ever,
            users: pool_stats.users,
            ..Default::default()
        })
    }
}

/// Messages that can be sent to the MetricsActor
#[derive(Debug)]
pub enum MetricsMessage {
    RecordShareAccepted {
        btcaddress: String,
        workername: String,
        difficulty: u64,
        truediff: u64,
        response: oneshot::Sender<()>,
    },
    RecordShareRejected {
        response: oneshot::Sender<()>,
    },
    RecordStaleShareDropped {
        response: oneshot::Sender<()>,
    },
    ResetBlockEffort {
        response: oneshot::Sender<()>,
    },
    RecordConfirmedShare {
        difficulty: f64,
        response: oneshot::Sender<()>,
    },
    IncrementWorkerCount {
        btcaddress: String,
        workername: String,
        response: oneshot::Sender<()>,
    },
    DecrementWorkerCount {
        btcaddress: Option<String>,
        workername: String,
        response: oneshot::Sender<()>,
    },
    Commit {
        response: oneshot::Sender<String>,
    },
    GetMetrics {
        response: oneshot::Sender<PoolMetrics>,
    },
    SetLastUpdate {
        lastupdate: u64,
        response: oneshot::Sender<()>,
    },
}

/// The actor that manages pool metrics state
pub struct MetricsActor {
    metrics: PoolMetrics,
    /// Open connections for each user and worker. Not saved. An entry is
    /// removed when its last connection closes.
    worker_connections: HashMap<(String, String), usize>,
    receiver: mpsc::Receiver<MetricsMessage>,
}

impl MetricsActor {
    /// Create a new metrics actor with default metrics
    pub fn new(receiver: mpsc::Receiver<MetricsMessage>) -> Self {
        Self {
            metrics: PoolMetrics::default(),
            worker_connections: HashMap::with_capacity(INITIAL_USER_MAP_CAPACITY),
            receiver,
        }
    }

    /// Create a metrics actor with metrics loaded from the given log directory
    pub fn with_existing_metrics(
        log_dir: &str,
        receiver: mpsc::Receiver<MetricsMessage>,
    ) -> Result<Self, std::io::Error> {
        let metrics = PoolMetrics::load_existing(log_dir)?;
        Ok(Self {
            metrics,
            worker_connections: HashMap::with_capacity(INITIAL_USER_MAP_CAPACITY),
            receiver,
        })
    }

    /// Start the actor's message handling loop
    pub async fn run(mut self) {
        while let Some(msg) = self.receiver.recv().await {
            self.handle_message(msg).await;
        }
    }

    async fn handle_message(&mut self, msg: MetricsMessage) {
        match msg {
            MetricsMessage::RecordShareAccepted {
                btcaddress,
                workername,
                difficulty,
                truediff,
                response,
            } => {
                self.record_share_accepted(btcaddress, workername, difficulty, truediff);
                let _ = response.send(());
            }
            MetricsMessage::RecordShareRejected { response } => {
                self.record_share_rejected();
                let _ = response.send(());
            }
            MetricsMessage::RecordStaleShareDropped { response } => {
                self.metrics.stale_shares_dropped_total += 1;
                let _ = response.send(());
            }
            MetricsMessage::ResetBlockEffort { response } => {
                self.reset_block_effort();
                let _ = response.send(());
            }
            MetricsMessage::RecordConfirmedShare {
                difficulty,
                response,
            } => {
                self.record_confirmed_share(difficulty);
                let _ = response.send(());
            }
            MetricsMessage::IncrementWorkerCount {
                btcaddress,
                workername,
                response,
            } => {
                self.worker_authorized(btcaddress, workername);
                let _ = response.send(());
            }
            MetricsMessage::DecrementWorkerCount {
                btcaddress,
                workername,
                response,
            } => {
                self.mark_worker_inactive(btcaddress, workername);
                let _ = response.send(());
            }
            MetricsMessage::Commit { response } => {
                let result = self.commit();
                let _ = response.send(result);
            }
            MetricsMessage::GetMetrics { response } => {
                let _ = response.send(self.metrics.clone());
            }
            MetricsMessage::SetLastUpdate {
                lastupdate,
                response,
            } => {
                self.set_last_update(lastupdate);
                let _ = response.send(());
            }
        }
    }

    /// Update metrics from accepted share
    fn record_share_accepted(
        &mut self,
        btcaddress: String,
        workername: String,
        difficulty: u64,
        truediff: u64,
    ) {
        let current_unix_timestamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.metrics.accepted_total += 1;
        self.metrics.accepted_difficulty_total += difficulty;
        self.metrics.lastupdate = Some(current_unix_timestamp);
        self.metrics.best_share = self.metrics.best_share.max(truediff);
        self.metrics.best_share_ever = self.metrics.best_share_ever.max(truediff);
        if let Some(user) = self.metrics.users.get_mut(&btcaddress) {
            user.record_share(&workername, difficulty, truediff, current_unix_timestamp);
        }
    }

    /// Update metrics from rejected share
    fn record_share_rejected(&mut self) {
        self.metrics.rejected_total += 1;
    }

    /// Reset the block effort accumulator after the pool finds a bitcoin
    /// block, so work counts toward the next block.
    ///
    /// The found block itself is recorded in the store, not here.
    fn reset_block_effort(&mut self) {
        self.metrics.work_since_last_block = 0.0;
    }

    /// Record the pool difficulty of a confirmed sharechain share for the
    /// per-block effort accumulator. Hashrate is derived separately from
    /// confirmed-chain total work.
    fn record_confirmed_share(&mut self, difficulty: f64) {
        self.metrics.work_since_last_block += difficulty;
    }

    /// Increment worker counts - called after worker has authorised successfully.
    /// Uses entry().or_default() to preserve existing worker stats on reconnect.
    ///
    /// Counts this connection as open. The worker stays active until the last
    /// open connection closes. The session best share resets only when the
    /// first open connection authorizes, so a second connection does not
    /// wipe the best share of a worker that never disconnected.
    fn worker_authorized(&mut self, btcaddress: String, workername: String) {
        let connections = self
            .worker_connections
            .entry((btcaddress.clone(), workername.clone()))
            .or_insert(0);
        *connections += 1;
        let first_connection = *connections == 1;
        let worker = self
            .metrics
            .users
            .entry(btcaddress)
            .or_default()
            .workers
            .entry(workername)
            .or_default();
        worker.active = true;
        if first_connection {
            worker.best_share = 0;
        }
    }

    /// Decrement pool wide worker counts, if worker found as authorised. Unauthorised workers are not counted.
    /// Marks the worker inactive when its last open connection closes.
    fn mark_worker_inactive(&mut self, btcaddress: Option<String>, workername: String) {
        let Some(btcaddress) = btcaddress else {
            return;
        };
        let key = (btcaddress, workername);
        if let Some(connections) = self.worker_connections.get_mut(&key)
            && *connections > 1
        {
            *connections -= 1;
            return;
        }
        self.worker_connections.remove(&key);
        if let Some(user) = self.metrics.users.get_mut(&key.0)
            && let Some(worker) = user.workers.get_mut(&key.1)
        {
            worker.active = false;
        }
    }

    /// Commit metrics
    /// Export current metrics as json, returning the serialized json
    /// Reset the metrics to start again
    fn commit(&mut self) -> String {
        serde_json::to_string(&self.metrics).unwrap()
    }

    /// Set last update time. Largely used for testing.
    fn set_last_update(&mut self, lastupdate: u64) {
        self.metrics.lastupdate = Some(lastupdate);
        for user in self.metrics.users.values_mut() {
            user.last_share_at = lastupdate;
            for worker in user.workers.values_mut() {
                worker.last_share_at = lastupdate;
            }
        }
    }
}

/// A handle to interact with the MetricsActor
#[derive(Clone)]
pub struct MetricsHandle {
    sender: mpsc::Sender<MetricsMessage>,
}

impl MetricsHandle {
    /// Record an accepted share with the given difficulty
    pub async fn record_share_accepted(
        &self,
        share: SimplePplnsShare,
        truediff: u64,
    ) -> Result<(), tokio::sync::oneshot::error::RecvError> {
        let (response_tx, response_rx) = oneshot::channel();
        self.sender
            .send(MetricsMessage::RecordShareAccepted {
                btcaddress: share.btcaddress.unwrap_or_default(),
                workername: share.workername.unwrap_or_default(),
                difficulty: share.difficulty,
                truediff,
                response: response_tx,
            })
            .await
            .expect("Error recording share");
        response_rx.await
    }

    /// Record a rejected share
    /// We don't difficulty or user info for rejected shares as the could be rejected for any reason
    pub async fn record_share_rejected(
        &self,
    ) -> Result<(), tokio::sync::oneshot::error::RecvError> {
        let (response_tx, response_rx) = oneshot::channel();
        self.sender
            .send(MetricsMessage::RecordShareRejected {
                response: response_tx,
            })
            .await
            .expect("Error recording share");
        response_rx.await
    }

    /// Record a found share the emission worker dropped as beyond uncle
    /// depth of the mining base.
    pub async fn record_stale_share_dropped(
        &self,
    ) -> Result<(), tokio::sync::oneshot::error::RecvError> {
        let (response_tx, response_rx) = oneshot::channel();
        self.sender
            .send(MetricsMessage::RecordStaleShareDropped {
                response: response_tx,
            })
            .await
            .expect("Error recording stale share drop");
        response_rx.await
    }

    /// Reset the block effort accumulator after the pool finds a bitcoin
    /// block.
    pub async fn reset_block_effort(&self) -> Result<(), tokio::sync::oneshot::error::RecvError> {
        let (response_tx, response_rx) = oneshot::channel();
        self.sender
            .send(MetricsMessage::ResetBlockEffort {
                response: response_tx,
            })
            .await
            .expect("Error resetting block effort");
        response_rx.await
    }

    /// Record the pool difficulty of a confirmed sharechain share for the
    /// block effort metric.
    pub async fn record_confirmed_share(
        &self,
        difficulty: f64,
    ) -> Result<(), tokio::sync::oneshot::error::RecvError> {
        let (response_tx, response_rx) = oneshot::channel();
        self.sender
            .send(MetricsMessage::RecordConfirmedShare {
                difficulty,
                response: response_tx,
            })
            .await
            .expect("Error recording confirmed share");
        response_rx.await
    }

    /// Increment worker count
    pub async fn increment_worker_count(
        &self,
        btcaddress: String,
        workername: String,
    ) -> Result<(), tokio::sync::oneshot::error::RecvError> {
        let (response_tx, response_rx) = oneshot::channel();
        self.sender
            .send(MetricsMessage::IncrementWorkerCount {
                response: response_tx,
                btcaddress,
                workername,
            })
            .await
            .expect("Error incrementing worker count");
        response_rx.await
    }

    /// Decrement worker count
    pub async fn decrement_worker_count(
        &self,
        btcaddress: Option<String>,
        workername: String,
    ) -> Result<(), tokio::sync::oneshot::error::RecvError> {
        let (response_tx, response_rx) = oneshot::channel();
        self.sender
            .send(MetricsMessage::DecrementWorkerCount {
                btcaddress,
                workername,
                response: response_tx,
            })
            .await
            .expect("Error decrementing worker count");
        response_rx.await
    }

    /// Commit metrics and get JSON result
    pub async fn commit(&self) -> Result<String, tokio::sync::oneshot::error::RecvError> {
        let (response_tx, response_rx) = oneshot::channel();
        self.sender
            .send(MetricsMessage::Commit {
                response: response_tx,
            })
            .await
            .expect("Error committing metrics");
        response_rx.await
    }

    /// Get current metrics
    pub async fn get_metrics(&self) -> PoolMetrics {
        let (response_tx, response_rx) = oneshot::channel();
        self.sender
            .send(MetricsMessage::GetMetrics {
                response: response_tx,
            })
            .await
            .expect("Error getting metrics");
        response_rx.await.expect("Error getting metrics")
    }

    /// Set last update time. Largely used for testing.
    pub async fn set_last_update(
        &self,
        lastupdate: u64,
    ) -> Result<(), tokio::sync::oneshot::error::RecvError> {
        let (response_tx, response_rx) = oneshot::channel();
        self.sender
            .send(MetricsMessage::SetLastUpdate {
                lastupdate,
                response: response_tx,
            })
            .await
            .expect("Error setting last update");
        response_rx.await
    }
}

/// Spawn a metrics actor with default metrics and return its handle.
///
/// Test-only helper for wiring components that require a `MetricsHandle`
/// without touching disk or the stats saver.
#[cfg(test)]
pub(crate) fn spawn_test_metrics_handle() -> MetricsHandle {
    let (sender, receiver) = mpsc::channel(METRICS_MESSAGE_BUFFER_SIZE);
    tokio::spawn(async move {
        MetricsActor::new(receiver).run().await;
    });
    MetricsHandle { sender }
}

/// Construct a new metrics actor with existing metrics and return its handle
pub async fn start_metrics(log_dir: String) -> Result<MetricsHandle, std::io::Error> {
    let (sender, receiver) = mpsc::channel(METRICS_MESSAGE_BUFFER_SIZE);
    let actor = MetricsActor::with_existing_metrics(&log_dir, receiver)?;
    tokio::spawn(async move {
        actor.run().await;
    });
    let handle = MetricsHandle { sender };
    match pool_local_stats::start_stats_saver(
        handle.clone(),
        METRICS_SAVE_INTERVAL,
        log_dir.to_string(),
    )
    .await
    {
        Ok(_) => {}
        Err(e) => {
            error!("Failed to start stats saver: {e}");
            return Err(std::io::Error::other("Failed to start stats saver"));
        }
    }
    Ok(handle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounting::stats::pool_local_stats::save_pool_local_stats;

    #[test]
    fn test_pool_metrics_default() {
        let metrics = PoolMetrics::default();
        assert!(metrics.lastupdate.is_none());
        assert!(metrics.best_share == 0);
    }

    #[tokio::test]
    async fn test_record_share_accepted() {
        let log_dir = tempfile::tempdir().unwrap();
        let handle = start_metrics(log_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();
        let _ = handle
            .record_share_accepted(
                SimplePplnsShare {
                    user_id: 1,
                    difficulty: 100,
                    btcaddress: Some("user1".to_string()),
                    workername: Some("worker1".to_string()),
                    n_time: 1000,
                    job_id: "test_job".to_string(),
                    extranonce2: "test_extra".to_string(),
                    nonce: "test_nonce".to_string(),
                },
                110,
            )
            .await;

        let metrics = handle.get_metrics().await;
        assert!(metrics.lastupdate.is_some());
        assert_eq!(metrics.best_share, 110);

        // Test that highest difficulty is updated correctly
        let _ = handle
            .record_share_accepted(
                SimplePplnsShare {
                    user_id: 1,
                    difficulty: 50,
                    btcaddress: Some("user1".to_string()),
                    workername: Some("worker1".to_string()),
                    n_time: 1000,
                    job_id: "test_job".to_string(),
                    extranonce2: "test_extra".to_string(),
                    nonce: "test_nonce".to_string(),
                },
                55,
            )
            .await;
        let metrics = handle.get_metrics().await;
        assert_eq!(metrics.best_share, 110);

        let _ = handle
            .record_share_accepted(
                SimplePplnsShare {
                    user_id: 1,
                    difficulty: 200,
                    btcaddress: Some("user1".to_string()),
                    workername: Some("worker1".to_string()),
                    n_time: 1000,
                    job_id: "test_job".to_string(),
                    extranonce2: "test_extra".to_string(),
                    nonce: "test_nonce".to_string(),
                },
                220,
            )
            .await;
        let metrics = handle.get_metrics().await;
        assert_eq!(metrics.best_share, 220);
    }

    #[tokio::test]
    async fn test_record_share_rejected() {
        let log_dir = tempfile::tempdir().unwrap();
        let handle = start_metrics(log_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();
        let _ = handle.record_share_rejected().await;

        let _ = handle.record_share_rejected().await;
    }

    #[tokio::test]
    async fn test_confirmed_share_and_block_effort_reset() {
        let log_dir = tempfile::tempdir().unwrap();
        let handle = start_metrics(log_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();

        // Confirmed sharechain work accumulates into the effort numerator.
        let _ = handle.record_confirmed_share(500.0).await;
        let _ = handle.record_confirmed_share(250.0).await;

        let metrics = handle.get_metrics().await;
        assert_eq!(metrics.work_since_last_block, 750.0);

        let _ = handle.reset_block_effort().await;

        let metrics = handle.get_metrics().await;
        // Finding a block resets effort toward the next block.
        assert_eq!(metrics.work_since_last_block, 0.0);
    }

    #[tokio::test]
    async fn test_metrics_commit() {
        let log_dir = tempfile::tempdir().unwrap();
        let handle = start_metrics(log_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();

        let _ = handle
            .increment_worker_count("user1".to_string(), "worker1".to_string())
            .await;

        let _ = handle
            .record_share_accepted(
                SimplePplnsShare {
                    user_id: 1,
                    difficulty: 1000,
                    btcaddress: Some("user1".to_string()),
                    workername: Some("worker1".to_string()),
                    n_time: 1000,
                    job_id: "test_job".to_string(),
                    extranonce2: "test_extra".to_string(),
                    nonce: "test_nonce".to_string(),
                },
                1100,
            )
            .await;
        let _ = handle
            .record_share_accepted(
                SimplePplnsShare {
                    user_id: 1,
                    difficulty: 2000,
                    btcaddress: Some("user1".to_string()),
                    workername: Some("worker1".to_string()),
                    n_time: 1000,
                    job_id: "test_job".to_string(),
                    extranonce2: "test_extra".to_string(),
                    nonce: "test_nonce".to_string(),
                },
                2200,
            )
            .await;
        let _ = handle.record_share_rejected().await;

        let current_unix_timestamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = handle.set_last_update(current_unix_timestamp - 60).await;

        let json_str = handle.commit().await;
        let json: serde_json::Value = serde_json::from_str(&json_str.unwrap()).unwrap();

        // Check that lastupdate exists and is a recent timestamp
        assert!(json["lastupdate"].as_u64().is_some());

        let metrics = handle.get_metrics().await;
        // After commit, the metrics should be reset
        assert_eq!(metrics.best_share, 2200);
    }

    #[tokio::test]
    async fn test_get_metrics_consistency() {
        let log_dir = tempfile::tempdir().unwrap();
        let handle = start_metrics(log_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();

        // Create user1/worker1 before recording shares (as would happen in real flow)
        let _ = handle
            .increment_worker_count("user1".to_string(), "worker1".to_string())
            .await;
        let _ = handle
            .record_share_accepted(
                SimplePplnsShare {
                    user_id: 1,
                    difficulty: 123,
                    btcaddress: Some("user1".to_string()),
                    workername: Some("worker1".to_string()),
                    n_time: 1000,
                    job_id: "test_job".to_string(),
                    extranonce2: "test_extra".to_string(),
                    nonce: "test_nonce".to_string(),
                },
                134,
            )
            .await;
        let _ = handle.record_share_rejected().await;
        // Create an inactive worker (no shares submitted)
        let _ = handle
            .increment_worker_count("user4".to_string(), "workerD".to_string())
            .await;

        let metrics = handle.get_metrics().await;
        // Inactive worker exists in memory
        assert!(metrics.users.contains_key("user4"));
        assert!(
            metrics
                .users
                .get("user4")
                .unwrap()
                .workers
                .contains_key("workerD")
        );
        assert_eq!(metrics.accepted_total, 1);
        assert_eq!(metrics.accepted_difficulty_total, 123);
        assert_eq!(metrics.rejected_total, 1);

        // save and reload metrics to verify persistence
        let _ = save_pool_local_stats(&metrics, log_dir.path().to_str().unwrap());
        let reloaded = PoolMetrics::load_existing(log_dir.path().to_str().unwrap()).unwrap();
        assert_eq!(
            reloaded.accepted_difficulty_total,
            metrics.accepted_difficulty_total
        );
        assert_eq!(reloaded.accepted_total, metrics.accepted_total);
        assert_eq!(reloaded.rejected_total, metrics.rejected_total);
        assert_eq!(reloaded.best_share_ever, 134);
        // Users that never submitted a share are filtered out when saving to JSON
        assert!(!reloaded.users.contains_key("user4"));
        // Active user1 with worker1 should be present
        assert!(reloaded.users.contains_key("user1"));
        assert!(
            reloaded
                .users
                .get("user1")
                .unwrap()
                .workers
                .contains_key("worker1")
        );
    }

    #[tokio::test]
    async fn test_record_share_updates_user_stats() {
        let log_dir = tempfile::tempdir().unwrap();
        let handle = start_metrics(log_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();

        let btcaddress = "userY".to_string();
        let workername = "workerY".to_string();

        let _ = handle
            .increment_worker_count(btcaddress.clone(), workername.clone())
            .await;

        let _ = handle
            .record_share_accepted(
                SimplePplnsShare {
                    user_id: 1,
                    difficulty: 77,
                    btcaddress: Some(btcaddress.clone()),
                    workername: Some(workername.clone()),
                    n_time: 3000,
                    job_id: "test_job".to_string(),
                    extranonce2: "test_extra".to_string(),
                    nonce: "test_nonce".to_string(),
                },
                84,
            )
            .await;

        let metrics = handle.get_metrics().await;
        let user = metrics.users.get(&btcaddress).unwrap();
        let worker = user.workers.get(&workername).unwrap();
        // Check that worker exists and is active
        assert!(worker.active);
        // Check that user stats are updated
        assert_eq!(user.shares_valid_total, 77);
        assert_eq!(user.best_share, 84);
        assert!(user.last_share_at > 0);
    }

    #[tokio::test]
    async fn test_record_share_multiple_users_and_workers() {
        let log_dir = tempfile::tempdir().unwrap();
        let handle = start_metrics(log_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();

        let _ = handle
            .increment_worker_count("userA".to_string(), "workerA1".to_string())
            .await;
        let _ = handle
            .increment_worker_count("userA".to_string(), "workerA2".to_string())
            .await;
        let _ = handle
            .increment_worker_count("userB".to_string(), "workerB1".to_string())
            .await;

        let _ = handle
            .record_share_accepted(
                SimplePplnsShare {
                    user_id: 1,
                    difficulty: 10,
                    btcaddress: Some("userA".to_string()),
                    workername: Some("workerA1".to_string()),
                    n_time: 4000,
                    job_id: "test_job".to_string(),
                    extranonce2: "test_extra".to_string(),
                    nonce: "test_nonce".to_string(),
                },
                11,
            )
            .await;
        let _ = handle
            .record_share_accepted(
                SimplePplnsShare {
                    user_id: 1,
                    difficulty: 20,
                    btcaddress: Some("userA".to_string()),
                    workername: Some("workerA2".to_string()),
                    n_time: 5000,
                    job_id: "test_job".to_string(),
                    extranonce2: "test_extra".to_string(),
                    nonce: "test_nonce".to_string(),
                },
                22,
            )
            .await;
        let _ = handle
            .record_share_accepted(
                SimplePplnsShare {
                    user_id: 1,
                    difficulty: 30,
                    btcaddress: Some("userB".to_string()),
                    workername: Some("workerB1".to_string()),
                    n_time: 6000,
                    job_id: "test_job".to_string(),
                    extranonce2: "test_extra".to_string(),
                    nonce: "test_nonce".to_string(),
                },
                33,
            )
            .await;

        let metrics = handle.get_metrics().await;

        let user_a = metrics.users.get("userA").unwrap();
        assert_eq!(user_a.shares_valid_total, 30);
        assert_eq!(user_a.best_share, 22);
        assert!(user_a.workers.contains_key("workerA1"));
        assert!(user_a.workers.contains_key("workerA2"));

        let user_b = metrics.users.get("userB").unwrap();
        assert_eq!(user_b.shares_valid_total, 30);
        assert_eq!(user_b.best_share, 33);
        assert!(user_b.workers.contains_key("workerB1"));
    }

    #[tokio::test]
    async fn test_worker_reauthorize_preserves_stats() {
        let log_dir = tempfile::tempdir().unwrap();
        let handle = start_metrics(log_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();

        let _ = handle
            .increment_worker_count("miner1".to_string(), "rig1".to_string())
            .await;

        let _ = handle
            .record_share_accepted(
                SimplePplnsShare {
                    user_id: 1,
                    difficulty: 1000,
                    btcaddress: Some("miner1".to_string()),
                    workername: Some("rig1".to_string()),
                    n_time: 1000,
                    job_id: "job1".to_string(),
                    extranonce2: "extra1".to_string(),
                    nonce: "nonce1".to_string(),
                },
                5500,
            )
            .await;

        let _ = handle
            .record_share_accepted(
                SimplePplnsShare {
                    user_id: 1,
                    difficulty: 1000,
                    btcaddress: Some("miner1".to_string()),
                    workername: Some("rig1".to_string()),
                    n_time: 1001,
                    job_id: "job2".to_string(),
                    extranonce2: "extra2".to_string(),
                    nonce: "nonce2".to_string(),
                },
                3200,
            )
            .await;

        let metrics = handle.get_metrics().await;
        let worker = metrics
            .users
            .get("miner1")
            .unwrap()
            .workers
            .get("rig1")
            .unwrap();
        assert_eq!(worker.shares_valid_total, 2000);
        assert_eq!(worker.best_share, 5500);
        assert_eq!(worker.best_share_ever, 5500);

        // Worker disconnects
        let _ = handle
            .decrement_worker_count(Some("miner1".to_string()), "rig1".to_string())
            .await;

        // Worker reconnects - re-authorizes with same name
        let _ = handle
            .increment_worker_count("miner1".to_string(), "rig1".to_string())
            .await;

        // Stats should be preserved, best_share reset for new session
        let metrics = handle.get_metrics().await;
        let user = metrics.users.get("miner1").unwrap();
        let worker = user.workers.get("rig1").unwrap();
        assert_eq!(worker.shares_valid_total, 2000);
        assert_eq!(worker.best_share, 0);
        assert_eq!(worker.best_share_ever, 5500);
        assert!(worker.active);

        // New shares accumulate on top of existing stats
        let _ = handle
            .record_share_accepted(
                SimplePplnsShare {
                    user_id: 1,
                    difficulty: 1000,
                    btcaddress: Some("miner1".to_string()),
                    workername: Some("rig1".to_string()),
                    n_time: 2000,
                    job_id: "job3".to_string(),
                    extranonce2: "extra3".to_string(),
                    nonce: "nonce3".to_string(),
                },
                4100,
            )
            .await;

        let metrics = handle.get_metrics().await;
        let user = metrics.users.get("miner1").unwrap();
        let worker = user.workers.get("rig1").unwrap();
        assert_eq!(worker.shares_valid_total, 3000);
        assert_eq!(user.shares_valid_total, 3000);
        assert_eq!(worker.best_share, 4100);
        assert_eq!(worker.best_share_ever, 5500);
    }

    #[tokio::test]
    async fn test_one_cleanup_leaves_a_second_connection_active() {
        let log_dir = tempfile::tempdir().unwrap();
        let handle = start_metrics(log_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();

        handle
            .increment_worker_count("miner1".to_string(), "rig1".to_string())
            .await
            .unwrap();
        handle
            .increment_worker_count("miner1".to_string(), "rig1".to_string())
            .await
            .unwrap();
        handle
            .decrement_worker_count(Some("miner1".to_string()), "rig1".to_string())
            .await
            .unwrap();

        let metrics = handle.get_metrics().await;
        let worker = metrics
            .users
            .get("miner1")
            .unwrap()
            .workers
            .get("rig1")
            .unwrap();
        assert!(worker.active);
    }

    #[tokio::test]
    async fn test_second_connection_keeps_worker_best_share() {
        let log_dir = tempfile::tempdir().unwrap();
        let handle = start_metrics(log_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();

        //* First connection authorizes and finds a share.
        handle
            .increment_worker_count("miner1".to_string(), "rig1".to_string())
            .await
            .unwrap();
        handle
            .record_share_accepted(
                SimplePplnsShare {
                    user_id: 1,
                    difficulty: 1000,
                    btcaddress: Some("miner1".to_string()),
                    workername: Some("rig1".to_string()),
                    n_time: 1000,
                    job_id: "job1".to_string(),
                    extranonce2: "extra1".to_string(),
                    nonce: "nonce1".to_string(),
                },
                5000,
            )
            .await
            .unwrap();

        //* A second connection authorizes while the first stays open.
        handle
            .increment_worker_count("miner1".to_string(), "rig1".to_string())
            .await
            .unwrap();

        //* The session best survives because the worker never disconnected.
        let metrics = handle.get_metrics().await;
        let worker = metrics
            .users
            .get("miner1")
            .unwrap()
            .workers
            .get("rig1")
            .unwrap();
        assert_eq!(worker.best_share, 5000);
        assert!(worker.active);
    }

    #[tokio::test]
    async fn test_both_connections_closed_after_a_share_marks_worker_inactive() {
        let log_dir = tempfile::tempdir().unwrap();
        let handle = start_metrics(log_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();

        handle
            .increment_worker_count("miner1".to_string(), "rig1".to_string())
            .await
            .unwrap();
        handle
            .increment_worker_count("miner1".to_string(), "rig1".to_string())
            .await
            .unwrap();
        handle
            .decrement_worker_count(Some("miner1".to_string()), "rig1".to_string())
            .await
            .unwrap();

        handle
            .record_share_accepted(
                SimplePplnsShare {
                    user_id: 1,
                    difficulty: 1000,
                    btcaddress: Some("miner1".to_string()),
                    workername: Some("rig1".to_string()),
                    n_time: 2000,
                    job_id: "job".to_string(),
                    extranonce2: "extra".to_string(),
                    nonce: "nonce".to_string(),
                },
                4100,
            )
            .await
            .unwrap();

        handle
            .decrement_worker_count(Some("miner1".to_string()), "rig1".to_string())
            .await
            .unwrap();

        let metrics = handle.get_metrics().await;
        let worker = metrics
            .users
            .get("miner1")
            .unwrap()
            .workers
            .get("rig1")
            .unwrap();
        assert!(!worker.active);
    }
}
