// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Emission worker processes stratum share submissions in a dedicated task.
//!
//! This offloads CPU-intensive merkle tree calculations from the main swarm
//! event loop, improving P2P responsiveness. Storage is delegated to the
//! ChainStoreHandle for serialized database writes.

use crate::accounting::stats::metrics::MetricsHandle;
use crate::node::validation_worker::{ValidationEvent, ValidationSender};
#[cfg(test)]
#[mockall_double::double]
use crate::shares::chain::chain_store_handle::ChainStoreHandle;
#[cfg(not(test))]
use crate::shares::chain::chain_store_handle::ChainStoreHandle;
use crate::shares::handle_stratum_share::handle_stratum_share;
use crate::store::dag_store::MAX_UNCLES_DEPTH;
use crate::stratum::emission::{Emission, EmissionReceiver};
use tracing::{debug, error, info, warn};

/// Worker that processes emissions from the stratum server.
///
/// Runs in a separate tokio task to avoid blocking the main swarm event loop
/// during CPU-intensive share processing operations. After storing, blocks are
/// sent to the validation worker which handles organise events and peer
/// broadcast after validation succeeds.
pub struct EmissionWorker {
    emissions_rx: EmissionReceiver,
    chain_store_handle: ChainStoreHandle,
    validation_tx: ValidationSender,
    /// Counts found shares dropped as beyond uncle depth.
    metrics: MetricsHandle,
}

impl EmissionWorker {
    /// Creates a new emission worker.
    pub fn new(
        emissions_rx: EmissionReceiver,
        chain_store_handle: ChainStoreHandle,
        validation_tx: ValidationSender,
        metrics: MetricsHandle,
    ) -> Self {
        Self {
            emissions_rx,
            chain_store_handle,
            validation_tx,
            metrics,
        }
    }

    /// Runs the emission worker until the emissions channel is closed.
    pub async fn run(mut self) {
        info!("Emission worker started");
        while let Some(emission) = self.emissions_rx.recv().await {
            debug!("Processing emission");
            if self.should_store_found_share(&emission).await {
                self.store_and_validate(emission).await;
            }
        }
        info!("Emission worker stopped - channel closed");
    }

    /// Whether a found share is stored on the share chain.
    ///
    /// A share whose parent is more than `MAX_UNCLES_DEPTH` below the mining
    /// base can never be referenced as an uncle, so it would only be stored,
    /// validated and relayed to become an orphan; a stuck miner replaying an
    /// old job floods one height with them. Such a share is dropped here,
    /// before it touches the share chain. Stratum has already handled it as a
    /// found share: any bitcoin block it carries is submitted, and the miner
    /// is credited for the work.
    ///
    /// A share that is a bitcoin block is always stored, even when stale, so
    /// every bitcoin block the pool finds stays on record in the share chain.
    /// Checked first, as it needs no store read, with the same `validate_pow`
    /// check stratum uses (`validate_bitcoin_difficulty`), not the `sim`
    /// build's stubbed share chain proof of work gate.
    ///
    /// A dropped share is counted in `stale_shares_dropped_total`.
    async fn should_store_found_share(&self, emission: &Emission) -> bool {
        let is_bitcoin_block = emission
            .header
            .validate_pow(emission.header.target())
            .is_ok();
        let store = is_bitcoin_block || self.can_still_be_uncle(emission);
        if !store && self.metrics.record_stale_share_dropped().await.is_err() {
            warn!("Metrics actor gone, stale share drop not counted");
        }
        store
    }

    /// Whether a found share's parent is still within uncle depth of the
    /// mining base. A failed read keeps the share, as before this check
    /// existed.
    fn can_still_be_uncle(&self, emission: &Emission) -> bool {
        let parent = emission.share_commitment.prev_share_blockhash;
        match self
            .chain_store_handle
            .is_beyond_uncle_depth_of_mining_base(&parent)
        {
            Ok(false) => true,
            Ok(true) => {
                info!(
                    "Dropping found share on {parent}: more than {MAX_UNCLES_DEPTH} below the mining base, it can never be an uncle"
                );
                false
            }
            Err(error) => {
                warn!(
                    "Could not check uncle depth of found share on {parent}, keeping it: {error}"
                );
                true
            }
        }
    }

    /// Store a found share and send it to the validation worker.
    async fn store_and_validate(&self, emission: Emission) {
        // Pass a reference to chain store handle to avoid clones on each loop
        match handle_stratum_share(emission, &self.chain_store_handle).await {
            Ok(share_block) => {
                // Send the block directly to the validation worker,
                // avoiding a redundant store read. The validation worker
                // will emit OrganiseEvent::Block and broadcast to peers
                // after the block passes validation.
                if let Err(e) = self
                    .validation_tx
                    .send(ValidationEvent::ValidateShareBlock(share_block))
                    .await
                {
                    error!("Failed to send block to validation worker: {e}");
                }
            }
            Err(e) => {
                error!("Error processing emission: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounting::stats::metrics::spawn_test_metrics_handle;
    use crate::node::validation_worker::create_validation_channel;
    use crate::shares::coinbase_proof::CoinbaseProof;
    use crate::store::writer::StoreError;
    use crate::stratum::emission::Emission;
    use crate::stratum::work::block_template::BlockTemplate;
    use crate::test_utils::{create_test_commitment, test_coinbase_transaction};
    use bitcoin::block::Header;
    use bitcoin::hashes::Hash;
    use bitcoin::{BlockHash, CompactTarget};
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::sync::mpsc;

    fn create_test_blocktemplate() -> BlockTemplate {
        BlockTemplate {
            version: 0x20000000,
            rules: vec![],
            vbavailable: HashMap::with_capacity(0),
            vbrequired: 0,
            previousblockhash: "0000000000000000000000000000000000000000000000000000000000000000"
                .to_string(),
            transactions: vec![],
            coinbaseaux: HashMap::with_capacity(0),
            coinbasevalue: 5000000000,
            longpollid: String::new(),
            target: "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
            mintime: 0,
            mutable: vec![],
            noncerange: "00000000ffffffff".to_string(),
            sigoplimit: 80000,
            sizelimit: 4000000,
            weightlimit: 4000000,
            curtime: 1700000000,
            bits: "207fffff".to_string(),
            height: 1,
            default_witness_commitment: None,
        }
    }

    fn create_test_emission_with_commitment() -> Emission {
        let bitcoin_header = Header {
            version: bitcoin::block::Version::TWO,
            prev_blockhash: BlockHash::all_zeros(),
            merkle_root: bitcoin::TxMerkleNode::all_zeros(),
            time: 1700000000,
            bits: CompactTarget::from_consensus(0x1b4188f5),
            nonce: 12345,
        };

        let commitment = create_test_commitment();

        Emission {
            header: bitcoin_header,
            blocktemplate: Arc::new(create_test_blocktemplate()),
            share_commitment: commitment,
            template_merkle_branches: vec![],
            bitcoin_coinbase: test_coinbase_transaction(1),
            coinbase_proof: CoinbaseProof::default(),
        }
    }

    #[tokio::test]
    async fn test_run_with_p2p_share_sends_validation_event() {
        let (emissions_tx, emissions_rx) = mpsc::channel::<Emission>(10);
        let (validation_tx, mut validation_rx) = create_validation_channel();

        let mut mock_chain_store = ChainStoreHandle::default();
        //* The share's parent is within uncle depth of the mining base.
        mock_chain_store
            .expect_is_beyond_uncle_depth_of_mining_base()
            .returning(|_| Ok(false));
        mock_chain_store
            .expect_add_share_block_and_organise_header()
            .returning(|_| Ok(None));

        let worker = EmissionWorker::new(
            emissions_rx,
            mock_chain_store,
            validation_tx,
            spawn_test_metrics_handle(),
        );
        let worker_handle = tokio::spawn(worker.run());

        emissions_tx
            .send(create_test_emission_with_commitment())
            .await
            .unwrap();
        drop(emissions_tx);

        let validation_event =
            tokio::time::timeout(Duration::from_secs(2), validation_rx.recv()).await;
        assert!(
            matches!(
                validation_event,
                Ok(Some(ValidationEvent::ValidateShareBlock(_)))
            ),
            "Expected ValidationEvent::ValidateShareBlock"
        );

        worker_handle.await.unwrap();
    }

    #[tokio::test]
    async fn test_run_continues_after_handle_error() {
        let (emissions_tx, emissions_rx) = mpsc::channel::<Emission>(10);
        let (validation_tx, mut validation_rx) = create_validation_channel();

        let mut mock_chain_store = ChainStoreHandle::default();
        //* The share's parent is within uncle depth of the mining base.
        mock_chain_store
            .expect_is_beyond_uncle_depth_of_mining_base()
            .returning(|_| Ok(false));
        // First call fails, second call succeeds
        let mut store_calls = 0;
        mock_chain_store
            .expect_add_share_block_and_organise_header()
            .times(2)
            .returning(move |_| {
                store_calls += 1;
                if store_calls == 1 {
                    Err(StoreError::ChannelClosed)
                } else {
                    Ok(None)
                }
            });

        let worker = EmissionWorker::new(
            emissions_rx,
            mock_chain_store,
            validation_tx,
            spawn_test_metrics_handle(),
        );
        let worker_handle = tokio::spawn(worker.run());

        // First emission: error path (store fails)
        emissions_tx
            .send(create_test_emission_with_commitment())
            .await
            .unwrap();
        // Second emission: success path (store succeeds)
        emissions_tx
            .send(create_test_emission_with_commitment())
            .await
            .unwrap();
        drop(emissions_tx);

        worker_handle.await.unwrap();

        // Only the second emission should produce a validation event
        assert!(
            matches!(
                validation_rx.try_recv(),
                Ok(ValidationEvent::ValidateShareBlock(_))
            ),
            "Expected ValidationEvent::ValidateShareBlock from second emission"
        );

        assert!(
            validation_rx.try_recv().is_err(),
            "No more validation events expected"
        );
    }

    /// A found share whose parent is more than MAX_UNCLES_DEPTH below the
    /// mining base can never be an uncle: it is not stored, validated or
    /// relayed.
    #[tokio::test]
    async fn test_share_beyond_uncle_depth_is_not_stored() {
        let (emissions_tx, emissions_rx) = mpsc::channel::<Emission>(10);
        let (validation_tx, mut validation_rx) = create_validation_channel();

        let mut mock_chain_store = ChainStoreHandle::default();
        mock_chain_store
            .expect_is_beyond_uncle_depth_of_mining_base()
            .returning(|_| Ok(true));
        mock_chain_store
            .expect_add_share_block_and_organise_header()
            .never();

        let metrics = spawn_test_metrics_handle();
        let worker = EmissionWorker::new(
            emissions_rx,
            mock_chain_store,
            validation_tx,
            metrics.clone(),
        );
        let worker_handle = tokio::spawn(worker.run());

        emissions_tx
            .send(create_test_emission_with_commitment())
            .await
            .unwrap();
        drop(emissions_tx);
        worker_handle.await.unwrap();

        assert!(
            validation_rx.try_recv().is_err(),
            "A share beyond uncle depth must not reach validation"
        );
        assert_eq!(metrics.get_metrics().await.stale_shares_dropped_total, 1);
    }

    /// A stale share that is also a bitcoin block is stored anyway, so every
    /// bitcoin block the pool finds stays on record in the share chain.
    #[tokio::test]
    async fn test_stale_share_meeting_bitcoin_target_is_stored() {
        let (emissions_tx, emissions_rx) = mpsc::channel::<Emission>(10);
        let (validation_tx, mut validation_rx) = create_validation_channel();

        let mut mock_chain_store = ChainStoreHandle::default();
        mock_chain_store
            .expect_is_beyond_uncle_depth_of_mining_base()
            .returning(|_| Ok(true));
        mock_chain_store
            .expect_add_share_block_and_organise_header()
            .times(1)
            .returning(|_| Ok(None));

        //* Grind the header nonce until it meets the easiest bitcoin target.
        let mut emission = create_test_emission_with_commitment();
        emission.header.bits = CompactTarget::from_consensus(0x207fffff);
        emission.header.nonce = (0u32..)
            .find(|nonce| {
                let mut header = emission.header;
                header.nonce = *nonce;
                header.target().is_met_by(header.block_hash())
            })
            .unwrap();

        let metrics = spawn_test_metrics_handle();
        let worker = EmissionWorker::new(
            emissions_rx,
            mock_chain_store,
            validation_tx,
            metrics.clone(),
        );
        let worker_handle = tokio::spawn(worker.run());

        emissions_tx.send(emission).await.unwrap();
        drop(emissions_tx);
        worker_handle.await.unwrap();

        assert!(matches!(
            validation_rx.try_recv(),
            Ok(ValidationEvent::ValidateShareBlock(_))
        ));
        assert_eq!(metrics.get_metrics().await.stale_shares_dropped_total, 0);
    }

    /// When the uncle depth cannot be read, the share is kept and processed as
    /// before the check existed.
    #[tokio::test]
    async fn test_uncle_depth_read_failure_keeps_share() {
        let (emissions_tx, emissions_rx) = mpsc::channel::<Emission>(10);
        let (validation_tx, mut validation_rx) = create_validation_channel();

        let mut mock_chain_store = ChainStoreHandle::default();
        mock_chain_store
            .expect_is_beyond_uncle_depth_of_mining_base()
            .returning(|_| Err(StoreError::NotFound("mining base".to_string())));
        mock_chain_store
            .expect_add_share_block_and_organise_header()
            .times(1)
            .returning(|_| Ok(None));

        let worker = EmissionWorker::new(
            emissions_rx,
            mock_chain_store,
            validation_tx,
            spawn_test_metrics_handle(),
        );
        let worker_handle = tokio::spawn(worker.run());

        emissions_tx
            .send(create_test_emission_with_commitment())
            .await
            .unwrap();
        drop(emissions_tx);
        worker_handle.await.unwrap();

        assert!(matches!(
            validation_rx.try_recv(),
            Ok(ValidationEvent::ValidateShareBlock(_))
        ));
    }

    #[tokio::test]
    async fn test_run_stops_when_channel_closes() {
        let (emissions_tx, emissions_rx) = mpsc::channel::<Emission>(10);
        let (validation_tx, _validation_rx) = create_validation_channel();

        let mock_chain_store = ChainStoreHandle::default();

        let worker = EmissionWorker::new(
            emissions_rx,
            mock_chain_store,
            validation_tx,
            spawn_test_metrics_handle(),
        );
        let worker_handle = tokio::spawn(worker.run());

        drop(emissions_tx);

        let result = tokio::time::timeout(Duration::from_secs(2), worker_handle).await;
        assert!(
            result.is_ok(),
            "Worker should stop promptly when channel closes"
        );
    }
}
