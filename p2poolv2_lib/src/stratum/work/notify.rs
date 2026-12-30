// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::block_template::BlockTemplate;
use super::error::WorkError;
use crate::accounting::OutputPair;
use crate::accounting::payout::payout_distribution::PayoutDistribution;
use crate::config::{PoolMode, StratumConfig};
use crate::pool_difficulty;
#[cfg(test)]
#[mockall_double::double]
use crate::shares::chain::chain_store_handle::ChainStoreHandle;
#[cfg(not(test))]
use crate::shares::chain::chain_store_handle::ChainStoreHandle;
use crate::stratum::work::prepared_notify::{PreparedNotifyParams, PreparedNotifyParamsBuilder};
use std::sync::Arc;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tracing::{debug, error};

/// Session-level context for building notify messages.
///
/// Groups parameters that remain constant across the notifier loop.
pub(crate) struct NotifyContext {
    pub chain_store_handle: ChainStoreHandle,
    pub config: StratumConfig<crate::config::Parsed>,
    pub pool_signature: Vec<u8>,
    pub pool_difficulty: pool_difficulty::PoolDifficulty,
    pub payout: Box<dyn PayoutDistribution + Send>,
}

/// Build the output distribution for the coinbase transaction using
/// payout accounting in NotifyContext.
///
/// The template's bitcoin difficulty is passed to the payout, where only
/// Hydrapool uses it; the share chain window is `PPLNS_WINDOW_SHARES` deep.
///
/// Returns `Err` if the payout distribution cannot be resolved.
fn build_output_distribution(
    template: &BlockTemplate,
    anchor: bitcoin::BlockHash,
    context: &mut NotifyContext,
) -> Result<Vec<OutputPair>, WorkError> {
    let total_amount = bitcoin::Amount::from_sat(template.coinbasevalue);

    let compact_target = bitcoin::pow::CompactTarget::from_unprefixed_hex(&template.bits).unwrap();
    let bitcoin_difficulty =
        bitcoin::Target::from_compact(compact_target).difficulty(context.config.network());

    context
        .payout
        .get_output_distribution(
            &context.chain_store_handle,
            anchor,
            bitcoin_difficulty,
            total_amount,
            &context.config,
        )
        .map_err(|error| WorkError {
            message: format!("Payout distribution failed: {error}"),
        })
}

/// Build a PreparedNotifyParams from a template using the notify context.
///
/// Queries chain state (tip, uncles, difficulty) and prepares the
/// pre-serialized notify template for per-miner customization.
fn build_prepared_notify(
    template: &Arc<BlockTemplate>,
    clean_jobs: bool,
    context: &mut NotifyContext,
) -> Result<PreparedNotifyParams, WorkError> {
    let (tip, uncles) = context
        .chain_store_handle
        .get_mining_base_and_uncles()
        .map_err(|error| WorkError {
            message: format!("Failed to get mining base: {error}"),
        })?;
    let (tip_height, parent_time) = context
        .chain_store_handle
        .get_share_height_and_time(&tip)
        .map_err(|error| WorkError {
            message: format!("Failed to get tip height: {error}"),
        })?;
    let target = context
        .pool_difficulty
        .calculate_target_clamped(parent_time, tip_height);

    //* Anchor the payout on the same `tip` we commit as prev_share_blockhash
    //* below, so a confirmed-chain advance between reads cannot make the
    //* coinbase pay a window inconsistent with its declared prev.
    let output_distribution = build_output_distribution(template, tip, context)?;

    PreparedNotifyParamsBuilder::new(
        Arc::clone(template),
        output_distribution,
        &context.pool_signature,
        clean_jobs,
    )
    .prev_share_blockhash(tip)
    .uncles(uncles)
    .bits(target)
    .donation_address(context.config.donation_address().cloned())
    .donation(context.config.donation)
    .fee_address(context.config.fee_address().cloned())
    .fee(context.config.fee)
    .include_share_commitment(context.config.mode == PoolMode::P2poolv2)
    .build()
}

/// NotifyCmd is used to send a new block template to the notifier.
pub enum NotifyCmd {
    /// Send a new block template to all connected miners.
    SendToAll {
        /// The block template to notify clients about.
        template: Arc<BlockTemplate>,
    },
    /// Rebuild and resend work using the latest template.
    ///
    /// Sent by the organise worker when the mining base moves (see
    /// `OrganiseWorker::notify_if_mining_base_moved`): miners need work on
    /// the new base, with its payout distribution, so they do not build
    /// uncles on the previous one.
    NewNotify,
}

/// Sender half of the notify command channel.
pub type NotifySender = mpsc::Sender<NotifyCmd>;
pub type NotifyReceiver = mpsc::Receiver<NotifyCmd>;

/// Build a PreparedNotifyParams and publish it via the watch channel.
///
/// Returns Ok(()) on success, or Err if all receivers have been dropped.
/// Keep the original receipt time when a new share changes only the payout.
fn publish_prepared_notify(
    template: &Arc<BlockTemplate>,
    received_at: Instant,
    clean_jobs: bool,
    context: &mut NotifyContext,
    template_tx: &watch::Sender<Option<Arc<PreparedNotifyParams>>>,
) -> Result<(), WorkError> {
    let mut prepared = build_prepared_notify(template, clean_jobs, context)?;
    prepared.received_at = Some(received_at);
    template_tx
        .send(Some(Arc::new(prepared)))
        .map_err(|_| WorkError {
            message: "All template receivers dropped".to_string(),
        })
}

/// Start the notifier task that broadcasts prepared templates via a watch channel.
///
/// Listens for new block templates on notifier_rx, builds a
/// PreparedNotifyParams once per template, and publishes it via the
/// watch channel. Each connection handler receives the prepared
/// template and builds per-miner notifies independently.
///
/// Returns as soon as a template cannot be prepared, which the node turns into
/// `ShutdownReason::Error`. Continuing is not an option: the watch channel
/// keeps handing every connected and newly connecting miner the last template
/// that did build, so the pool would go on hashing a previousblockhash bitcoin
/// has moved past, with nothing to age the job out and only a repeated error
/// log to show for it. The block template fetcher shuts the node down on the
/// same class of failure.
/// Only a new template from Bitcoin Core refreshes the Bitcoin work timer.
pub async fn start_notify(
    mut notifier_rx: mpsc::Receiver<NotifyCmd>,
    template_tx: watch::Sender<Option<Arc<PreparedNotifyParams>>>,
    chain_store_handle: ChainStoreHandle,
    config: &StratumConfig<crate::config::Parsed>,
    payout: Box<dyn PayoutDistribution + Send>,
    pool_difficulty: pool_difficulty::PoolDifficulty,
) {
    let pool_signature = match config.pool_signature {
        Some(ref sig) => sig.as_bytes().to_vec(),
        None => Vec::new(),
    };

    let mut notify_context = NotifyContext {
        chain_store_handle,
        config: config.clone(),
        pool_signature,
        pool_difficulty,
        payout,
    };

    let mut latest_template: Option<(Arc<BlockTemplate>, Instant)> = None;

    while let Some(cmd) = notifier_rx.recv().await {
        match cmd {
            NotifyCmd::SendToAll { template } => {
                let received_at = Instant::now();
                let clean_jobs = latest_template
                    .as_ref()
                    .is_none_or(|(last, _)| last.previousblockhash != template.previousblockhash);
                latest_template = Some((Arc::clone(&template), received_at));

                if let Err(error) = publish_prepared_notify(
                    &template,
                    received_at,
                    clean_jobs,
                    &mut notify_context,
                    &template_tx,
                ) {
                    error!("Failed to publish notify, shutting down: {error}");
                    return;
                }
            }
            NotifyCmd::NewNotify => {
                if let Some((ref template, received_at)) = latest_template {
                    debug!("NewNotify: sending notify with latest template");
                    if let Err(error) = publish_prepared_notify(
                        template,
                        received_at,
                        true,
                        &mut notify_context,
                        &template_tx,
                    ) {
                        error!("Failed to publish new notify, shutting down: {error}");
                        return;
                    }
                } else {
                    debug!("NewNotify received but no template available yet");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounting::payout::payout_distribution::MockPayoutDistribution;
    use crate::stratum::messages::Notify;
    use crate::stratum::work::block_template::{BlockTemplate, TemplateTransaction};
    use crate::stratum::work::coinbase::extract_outputs_from_coinbase2;
    use crate::stratum::work::prepared_notify::{
        PreparedNotifyParamsBuilder, build_notify_from_prepared,
    };
    use crate::stratum::work::tracker::{JobId, start_tracker_actor};
    use crate::test_utils::genesis_for_tests;
    use crate::test_utils::make_test_share_address;
    use bitcoin::CompressedPublicKey;
    use bitcoin::{Address, Amount, Network, ScriptBuf, TxOut};
    use std::collections::HashMap;
    use std::str::FromStr;
    use tokio::sync::mpsc;
    use tokio::time::{Duration, advance};

    /// Create a mock payout that returns a fixed output distribution.
    fn mock_payout_with_distribution(distribution: Vec<OutputPair>) -> MockPayoutDistribution {
        let mut mock_payout = MockPayoutDistribution::default();
        mock_payout
            .expect_get_output_distribution()
            .return_once(move |_, _, _, _, _| Ok(distribution));
        mock_payout
    }

    #[tokio::test]
    async fn test_build_notify_from_gbt_and_compare_to_expected() {
        let data = include_str!(
            "../../../../p2poolv2_tests/test_data/gbt/regtest/ckpool/one-txn/gbt.json"
        );
        let template: BlockTemplate =
            serde_json::from_str(data).expect("Failed to parse BlockTemplate");

        let test_distribution = vec![OutputPair {
            address: "bcrt1qe2qaq0e8qlp425pxytrakala7725dynwhknufr"
                .parse::<bitcoin::Address<_>>()
                .unwrap()
                .assume_checked(),
            amount: Amount::from_sat(template.coinbasevalue),
        }];

        let prepared =
            PreparedNotifyParamsBuilder::new(Arc::new(template), test_distribution, &[], false)
                .bits(bitcoin::CompactTarget::from_consensus(0x1d00ffff))
                .build()
                .expect("Failed to build prepared notify");

        let address = "bcrt1qe2qaq0e8qlp425pxytrakala7725dynwhknufr"
            .parse::<bitcoin::Address<_>>()
            .unwrap()
            .assume_checked();
        let tracker_handle = start_tracker_actor();
        let notify_json = build_notify_from_prepared(
            &prepared,
            Some(&address),
            Some(&make_test_share_address(1, bitcoin::Network::Signet)),
            &tracker_handle,
        )
        .expect("Failed to build notify");

        let notify: Notify = serde_json::from_str(&notify_json).expect("Invalid notify JSON");

        // Compare all fields except job_id (random) and coinbase which has current time component
        assert_eq!(notify.params.version, "20000000");
        assert_eq!(notify.params.nbits, "207fffff");
        assert_eq!(notify.params.ntime, "68300262"); // we use curtime from gbt
        assert!(!notify.params.clean_jobs);
        assert_eq!(
            notify.params.prevhash,
            "aadbdeb0c770ef1cc9115a42aa0a34e91732c422c0cd7ddbe71b3d9145f85fa6"
        );

        assert_eq!(
            notify.params.merkle_branches,
            vec!["fecdf8cf1147587b0b3a262b16a955849053c6dfe0239718559f6a3d3ed20523".to_string()]
        );
    }

    /// A template that cannot be prepared ends the notifier rather than leaving
    /// the previous one in the watch channel.
    ///
    /// The watch channel hands its last value to every connected miner and to
    /// every miner that connects afterwards, so keeping a job whose
    /// previousblockhash bitcoin has moved past would silently put the whole
    /// pool on dead work. Returning here is what the node turns into a
    /// shutdown.
    #[tokio::test]
    async fn test_start_notify_stops_when_a_template_cannot_be_prepared() {
        let (template_tx, mut template_rx) =
            watch::channel::<Option<Arc<PreparedNotifyParams>>>(None);
        let (notify_tx, notify_rx) = mpsc::channel::<NotifyCmd>(10);

        let mut chain_store_handle = ChainStoreHandle::default();
        let genesis = genesis_for_tests();
        let genesis_hash = genesis.block_hash();
        let genesis_header = genesis.header.clone();
        chain_store_handle
            .expect_get_mining_base_and_uncles()
            .returning(move || Ok((genesis_hash, vec![])));
        chain_store_handle
            .expect_get_share_height_and_time()
            .returning(|_| Ok((0, genesis_for_tests().header.time)));

        let pool_difficulty =
            pool_difficulty::PoolDifficulty::new(genesis_header.bits, genesis_header.time, 0);
        let stratum_config = StratumConfig::new_for_test_default().parse().unwrap();

        // The payout anchor cannot be resolved, which is persistent: the mining
        // base does not move while confirmation is stalled.
        let mut mock_payout = MockPayoutDistribution::default();
        mock_payout
            .expect_get_output_distribution()
            .returning(|_, _, _, _, _| Err("no payout distribution for anchor".into()));

        let task_handle = tokio::spawn(async move {
            start_notify(
                notify_rx,
                template_tx,
                chain_store_handle,
                &stratum_config,
                Box::new(mock_payout),
                pool_difficulty,
            )
            .await;
        });

        let data = include_str!(
            "../../../../p2poolv2_tests/test_data/gbt/regtest/ckpool/one-txn/gbt.json"
        );
        let gbt_json: serde_json::Value = serde_json::from_str(data).expect("Invalid JSON");
        let template: BlockTemplate =
            serde_json::from_value(gbt_json).expect("Failed to parse BlockTemplate");
        notify_tx
            .send(NotifyCmd::SendToAll {
                template: Arc::new(template),
            })
            .await
            .expect("Failed to send template");

        tokio::time::timeout(std::time::Duration::from_secs(5), task_handle)
            .await
            .expect("notifier must stop when a template cannot be prepared")
            .expect("notifier task panicked");

        assert!(
            template_rx.borrow_and_update().is_none(),
            "no job may be published from a template that failed to prepare"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn test_start_notify() {
        // Create watch channel for prepared templates
        let (template_tx, mut template_rx) =
            watch::channel::<Option<Arc<PreparedNotifyParams>>>(None);

        // Create a channel for block template notifications
        let (notify_tx, notify_rx) = mpsc::channel::<NotifyCmd>(10);

        let mut chain_store_handle = ChainStoreHandle::default();

        let genesis = genesis_for_tests();
        let genesis_hash = genesis.block_hash();
        let genesis_header = genesis.header.clone();
        chain_store_handle
            .expect_get_mining_base_and_uncles()
            .returning(move || Ok((genesis_hash, vec![])));

        let pool_difficulty =
            pool_difficulty::PoolDifficulty::new(genesis_header.bits, genesis_header.time, 0);

        chain_store_handle
            .expect_get_share_height_and_time()
            .returning(|_| Ok((0, genesis_for_tests().header.time)));

        let stratum_config = StratumConfig::new_for_test_default().parse().unwrap();

        let test_distribution = vec![OutputPair {
            address: "bcrt1qe2qaq0e8qlp425pxytrakala7725dynwhknufr"
                .parse::<bitcoin::Address<_>>()
                .unwrap()
                .assume_checked(),
            amount: Amount::from_sat(5000000000),
        }];
        let mut mock_payout = MockPayoutDistribution::default();
        mock_payout
            .expect_get_output_distribution()
            .returning(move |_, _, _, _, _| Ok(test_distribution.clone()));

        let task_handle = tokio::spawn(async move {
            start_notify(
                notify_rx,
                template_tx,
                chain_store_handle,
                &stratum_config,
                Box::new(mock_payout),
                pool_difficulty,
            )
            .await;
        });

        // Load a sample block template
        let data = include_str!(
            "../../../../p2poolv2_tests/test_data/gbt/regtest/ckpool/one-txn/gbt.json"
        );
        let gbt_json: serde_json::Value = serde_json::from_str(data).expect("Invalid JSON");
        let template: BlockTemplate =
            serde_json::from_value(gbt_json.clone()).expect("Failed to parse BlockTemplate");

        // Send the template through the channel
        notify_tx
            .send(NotifyCmd::SendToAll {
                template: Arc::new(template),
            })
            .await
            .expect("Failed to send template");

        // Wait for the watch channel to receive the prepared template
        template_rx.changed().await.expect("Watch channel closed");
        let prepared = template_rx.borrow_and_update().clone();
        assert!(
            prepared.is_some(),
            "Watch channel should contain PreparedNotifyParams"
        );

        //* A share refresh preserves the age of the last Bitcoin job.
        advance(Duration::from_secs(93)).await;
        notify_tx.send(NotifyCmd::NewNotify).await.unwrap();
        template_rx.changed().await.unwrap();
        let reused = template_rx.borrow_and_update().clone().unwrap();
        assert_eq!(reused.bitcoin_template_age(), Some(Duration::from_secs(93)));

        //* A successful poll resets the clock even with the same Bitcoin parent.
        notify_tx
            .send(NotifyCmd::SendToAll {
                template: Arc::new(serde_json::from_value(gbt_json).unwrap()),
            })
            .await
            .unwrap();
        template_rx.changed().await.unwrap();
        let refreshed = template_rx.borrow_and_update().clone().unwrap();
        assert_eq!(refreshed.bitcoin_template_age(), Some(Duration::ZERO));

        // Verify we can build a per-miner notify from the prepared template
        let miner_pubkey: CompressedPublicKey =
            "020202020202020202020202020202020202020202020202020202020202020202"
                .parse()
                .unwrap();
        let miner_address = Address::p2wpkh(&miner_pubkey, Network::Signet);
        let tracker_handle = start_tracker_actor();
        let result = build_notify_from_prepared(
            prepared.as_ref().unwrap(),
            Some(&miner_address),
            Some(&make_test_share_address(1, bitcoin::Network::Signet)),
            &tracker_handle,
        );
        assert!(result.is_ok(), "build_notify_from_prepared should succeed");

        // Cleanup
        drop(notify_tx);
        task_handle.await.expect("Task failed");
    }

    #[tokio::test]
    async fn test_build_prepared_notify() {
        // Load a sample block template
        let data = include_str!(
            "../../../../p2poolv2_tests/test_data/gbt/regtest/ckpool/one-txn/gbt.json"
        );
        let gbt_json: serde_json::Value = serde_json::from_str(data).expect("Invalid JSON");
        let template: BlockTemplate =
            serde_json::from_value(gbt_json.clone()).expect("Failed to parse BlockTemplate");

        let mut chain_store_handle = ChainStoreHandle::default();

        let genesis = genesis_for_tests();
        let genesis_hash = genesis.block_hash();
        chain_store_handle
            .expect_get_mining_base_and_uncles()
            .returning(move || Ok((genesis_hash, vec![])));

        chain_store_handle
            .expect_get_share_height_and_time()
            .returning(|_| Ok((0, genesis_for_tests().header.time)));

        // Setup config and tracker
        let stratum_config = StratumConfig::new_for_test_default().parse().unwrap();
        let tracker_handle = start_tracker_actor();
        let miner_pubkey: CompressedPublicKey =
            "020202020202020202020202020202020202020202020202020202020202020202"
                .parse()
                .unwrap();
        let btcaddress = Address::p2wpkh(&miner_pubkey, Network::Signet);

        let pool_difficulty =
            pool_difficulty::PoolDifficulty::new(genesis.header.bits, genesis.header.time, 0);

        let test_distribution = vec![OutputPair {
            address: "bcrt1qe2qaq0e8qlp425pxytrakala7725dynwhknufr"
                .parse::<bitcoin::Address<_>>()
                .unwrap()
                .assume_checked(),
            amount: Amount::from_sat(template.coinbasevalue),
        }];
        let mock_payout = mock_payout_with_distribution(test_distribution);

        let mut context = NotifyContext {
            chain_store_handle,
            config: stratum_config,
            pool_signature: b"test_pool".to_vec(),
            pool_difficulty,
            payout: Box::new(mock_payout),
        };

        // Build prepared notify
        let prepared = build_prepared_notify(&Arc::new(template.clone()), false, &mut context);
        assert!(prepared.is_ok());
        let prepared = prepared.unwrap();

        // Build per-miner notify from prepared
        let notify_str = build_notify_from_prepared(
            &prepared,
            Some(&btcaddress),
            Some(&make_test_share_address(1, bitcoin::Network::Signet)),
            &tracker_handle,
        )
        .expect("build_notify_from_prepared should succeed");

        // Verify notify string is valid JSON
        let notify: Notify = serde_json::from_str(&notify_str).expect("Invalid notify JSON");
        assert_eq!(notify.params.version, "20000000");
        assert_eq!(notify.params.nbits, "207fffff");
        assert!(!notify.params.clean_jobs);

        // Verify the job was inserted in the tracker
        let job_id = JobId(u64::from_str_radix(&notify.params.job_id, 16).unwrap());
        let job_details = tracker_handle.get_job(job_id);
        assert!(job_details.is_some());
        let details = job_details.unwrap();

        // Verify share_commitment is properly set in tracker
        assert!(details.share_commitment.is_some());
        let stored_commitment = details.share_commitment.unwrap();
        assert_eq!(stored_commitment.miner_bitcoin_address, btcaddress);
        assert_eq!(stored_commitment.prev_share_blockhash, genesis.block_hash());
    }

    #[tokio::test]
    async fn test_hydrapool_prepared_notify_omits_share_commitment_outputs() {
        let data = include_str!(
            "../../../../p2poolv2_tests/test_data/gbt/regtest/ckpool/one-txn/gbt.json"
        );
        let template: BlockTemplate =
            serde_json::from_str(data).expect("Failed to parse BlockTemplate");
        let witness_script = ScriptBuf::from(
            hex::decode(template.default_witness_commitment.as_ref().unwrap()).unwrap(),
        );

        let mut chain_store_handle = ChainStoreHandle::default();
        let genesis = genesis_for_tests();
        let genesis_hash = genesis.block_hash();
        chain_store_handle
            .expect_get_mining_base_and_uncles()
            .returning(move || Ok((genesis_hash, vec![])));
        chain_store_handle
            .expect_get_share_height_and_time()
            .returning(|_| Ok((0, genesis_for_tests().header.time)));

        let mut stratum_config = StratumConfig::new_for_test_default();
        stratum_config.mode = PoolMode::Hydrapool;
        let stratum_config = stratum_config.parse().unwrap();
        let pool_difficulty =
            pool_difficulty::PoolDifficulty::new(genesis.header.bits, genesis.header.time, 0);
        let payout_output = OutputPair {
            address: "bcrt1qe2qaq0e8qlp425pxytrakala7725dynwhknufr"
                .parse::<bitcoin::Address<_>>()
                .unwrap()
                .assume_checked(),
            amount: Amount::from_sat(template.coinbasevalue),
        };
        let distribution = vec![payout_output.clone()];
        let mut mock_payout = MockPayoutDistribution::default();
        mock_payout
            .expect_get_output_distribution()
            .return_once(move |_, _, _, _, _| Ok(distribution));
        let pool_signature = b"test_pool";
        let mut context = NotifyContext {
            chain_store_handle,
            config: stratum_config,
            pool_signature: pool_signature.to_vec(),
            pool_difficulty,
            payout: Box::new(mock_payout),
        };

        let prepared = build_prepared_notify(&Arc::new(template), false, &mut context)
            .expect("prepared notify should build");
        let tracker_handle = start_tracker_actor();
        let notify_json = build_notify_from_prepared(&prepared, None, None, &tracker_handle)
            .expect("Hydrapool notify should build");
        let notify: Notify = serde_json::from_str(&notify_json).expect("Invalid notify JSON");
        let outputs =
            extract_outputs_from_coinbase2(&notify.params.coinbase2, pool_signature.len()).unwrap();

        assert_eq!(outputs.len(), 2);
        assert_eq!(
            outputs[0],
            TxOut {
                value: payout_output.amount,
                script_pubkey: payout_output.address.script_pubkey(),
            }
        );
        assert_eq!(
            outputs[1],
            TxOut {
                value: Amount::ZERO,
                script_pubkey: witness_script,
            }
        );
    }

    /// Build notify via prepared path, parse coinbase2, and verify extracted outputs match.
    #[tokio::test]
    async fn test_build_notify_and_extract_outputs_integration() {
        let template = BlockTemplate {
            default_witness_commitment: Some(
                "6a24aa21a9ed0100000000000000000000000000000000000000000000000000000000000000"
                    .to_string(),
            ),
            height: 100,
            version: 0x20000000,
            previousblockhash: "0000000000000000000000000000000000000000000000000000000000000000"
                .to_string(),
            bits: "1d00ffff".to_string(),
            curtime: 1234567890,
            transactions: vec![TemplateTransaction {
                data: "".to_string(),
                txid: "0000000000000000000000000000000000000000000000000000000000000001"
                    .to_string(),
                hash: "".to_string(),
                depends: vec![],
                fee: 0,
                sigops: 0,
                weight: 0,
            }],
            coinbasevalue: 100000,
            coinbaseaux: HashMap::new(),
            rules: vec![],
            vbavailable: HashMap::new(),
            vbrequired: 0,
            longpollid: "".to_string(),
            target: "".to_string(),
            mintime: 0,
            mutable: vec![],
            noncerange: "".to_string(),
            sigoplimit: 0,
            sizelimit: 0,
            weightlimit: 4000000,
        };

        let original_output_pairs = vec![
            OutputPair {
                address: bitcoin::Address::from_str("bcrt1qe2qaq0e8qlp425pxytrakala7725dynwhknufr")
                    .unwrap()
                    .assume_checked(),
                amount: Amount::from_sat(50000),
            },
            OutputPair {
                address: bitcoin::Address::from_str("bcrt1qlk935ze2fsu86zjp395uvtegztrkaezawxx0wf")
                    .unwrap()
                    .assume_checked(),
                amount: Amount::from_sat(12345),
            },
        ];

        let pool_signature = b"test_sig";
        let witness_commitment = template.default_witness_commitment.clone();

        let prepared = PreparedNotifyParamsBuilder::new(
            Arc::new(template),
            original_output_pairs.clone(),
            pool_signature,
            true,
        )
        .bits(bitcoin::CompactTarget::from_consensus(0x1d00ffff))
        .build()
        .expect("Failed to build prepared notify");

        let address = original_output_pairs[0].address.clone();
        let tracker_handle = start_tracker_actor();
        let notify_json = build_notify_from_prepared(
            &prepared,
            Some(&address),
            Some(&make_test_share_address(1, bitcoin::Network::Signet)),
            &tracker_handle,
        )
        .expect("Failed to build notify");

        let notify: Notify = serde_json::from_str(&notify_json).expect("Invalid notify JSON");
        let coinbase2_hex = &notify.params.coinbase2;

        // Extract outputs from coinbase2 and verify they match the original
        let extracted_txouts =
            extract_outputs_from_coinbase2(coinbase2_hex, pool_signature.len()).unwrap();

        let expected_txout_1 = TxOut {
            value: original_output_pairs[0].amount,
            script_pubkey: original_output_pairs[0].address.script_pubkey(),
        };
        let expected_txout_2 = TxOut {
            value: original_output_pairs[1].amount,
            script_pubkey: original_output_pairs[1].address.script_pubkey(),
        };

        let witness_script = ScriptBuf::from(hex::decode(witness_commitment.unwrap()).unwrap());
        let expected_txout_3 = TxOut {
            value: Amount::ZERO,
            script_pubkey: witness_script,
        };

        // 2 payments + witness commitment + padding + share commitment
        assert_eq!(extracted_txouts.len(), 5);
        assert_eq!(extracted_txouts[0], expected_txout_1);
        assert_eq!(extracted_txouts[1], expected_txout_2);
        assert_eq!(extracted_txouts[2], expected_txout_3);
        assert_eq!(extracted_txouts[3].value, Amount::ZERO);
        assert_eq!(extracted_txouts[4].value, Amount::ZERO);
    }
}
