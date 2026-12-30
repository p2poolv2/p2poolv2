// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::stratum::work::block_template::BlockTemplate;
use crate::stratum::work::error::WorkError;
use crate::stratum::work::notify::{NotifyCmd, NotifySender};
use bitcoin::hashes::{Hash, sha256d};
use bitcoindrpc::{BitcoinRpcConfig, BitcoindRpcClient, BitcoindRpcError};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::timeout;
use tracing::{debug, error, instrument};

/// Allow slow block assembly to span several polls, but bound the whole
/// lookup, including retries, if bitcoind never finishes responding.
const TEMPLATE_RPC_TIMEOUT: Duration = Duration::from_secs(60);

#[cfg(test)]
const GBT_NO_TRANSACTIONS_FIXTURE: &str =
    include_str!("../../../../p2poolv2_tests/test_data/gbt/signet/gbt-no-transactions.json");

/// Compute merkle branches for the transactions in the block template
/// Uses private compute_merkle_branches after parsing the txids from the template
#[allow(dead_code)]
pub fn build_merkle_branches_for_template(template: &BlockTemplate) -> Vec<sha256d::Hash> {
    let txids = template
        .transactions
        .iter()
        .map(|tx| tx.txid.parse().unwrap())
        .collect();
    compute_merkle_branches(txids)
}

/// Compute the bitcoin merkle root by walking the merkle branches from the
/// coinbase txid upward. Each branch is the right sibling at that tree level.
///
/// This is different from rust-bitcoin's calculate_root, which treats the
/// vector as leaves of tree
///
/// Returns the coinbase txid directly when branches is empty (coinbase-only block).
pub fn compute_merkle_root_from_branches(
    coinbase_txid: bitcoin::Txid,
    branches: &[bitcoin::TxMerkleNode],
) -> bitcoin::TxMerkleNode {
    let mut current = bitcoin::TxMerkleNode::from_raw_hash(coinbase_txid.into());
    for branch in branches {
        let mut combined = Vec::with_capacity(64);
        combined.extend_from_slice(current.as_raw_hash().as_byte_array());
        combined.extend_from_slice(branch.as_raw_hash().as_byte_array());
        current = bitcoin::TxMerkleNode::from_raw_hash(sha256d::Hash::hash(&combined));
    }
    current
}

/// Compute merkle branch from coinbase transaction and BlockTemplate's transactions
#[allow(dead_code)]
fn compute_merkle_branches(input_txids: Vec<sha256d::Hash>) -> Vec<sha256d::Hash> {
    let mut txids = input_txids.clone();
    let mut merkle_branches = Vec::new();
    while !txids.is_empty() {
        merkle_branches.push(txids[0]);
        let mut new_txids = Vec::new();
        for i in (1..txids.len()).step_by(2) {
            let left = txids[i];
            let right = if i + 1 < txids.len() {
                txids[i + 1]
            } else {
                left
            };
            let hash = sha256d::Hash::hash(&[left, right].concat());
            new_txids.push(hash);
        }
        txids = new_txids;
    }
    merkle_branches
}

/// Get a new blocktemplate from the bitcoind server
/// Parse the received JSON into a BlockTemplate struct and return it.
///
/// Keeps bitcoind's error as is, so the caller can tell rejected request
/// parameters apart from a passing failure. A template that does not parse is
/// returned as `BitcoindRpcError::ParseError`. If the RPC times out, the
/// fetcher can retry on the next poll or ZMQ notification.
#[instrument(level = "debug", skip(bitcoind))]
async fn get_block_template(
    bitcoind: &BitcoindRpcClient,
    network: bitcoin::Network,
) -> Result<BlockTemplate, BitcoindRpcError> {
    let blocktemplate_json = timeout(TEMPLATE_RPC_TIMEOUT, bitcoind.getblocktemplate(network))
        .await
        .map_err(|_| {
            BitcoindRpcError::Other(format!(
                "Timed out waiting for getblocktemplate after {TEMPLATE_RPC_TIMEOUT:?}"
            ))
        })??;
    serde_json::from_str::<BlockTemplate>(blocktemplate_json.as_str()).map_err(|error| {
        BitcoindRpcError::ParseError {
            message: format!("Failed to parse block template: {error}"),
        }
    })
}

/// Fetch a block template from bitcoind and send it to the notifier.
///
/// Returns `Ok(true)` when a template was fetched and `Ok(false)` when the
/// fetch failed. A failed fetch is logged and left to the next poll or ZMQ
/// notification, because bitcoind being unreachable or busy passes on its own.
///
/// Returns an error when P2Poolv2 does not implement a rule bitcoind
/// requires: either bitcoind rejects the request parameters
/// (`RPC_INVALID_PARAMETER`, how Bitcoin Core refuses a client that does not
/// declare a rule an active deployment needs), or the template marks such a
/// rule required (`!` prefix). That does not pass on its own:
/// every later request hits the same rule, and the notifier would keep handing
/// miners the last template that passed, on a previousblockhash bitcoin has
/// moved past.
async fn fetch_and_send_template(
    bitcoind: &BitcoindRpcClient,
    network: bitcoin::Network,
    result_tx: &NotifySender,
) -> Result<bool, WorkError> {
    let template = match get_block_template(bitcoind, network).await {
        Ok(template) => template,
        Err(error) if error.is_invalid_parameter() => {
            return Err(WorkError {
                message: format!("bitcoind rejected getblocktemplate request: {error}"),
            });
        }
        Err(error) => {
            error!("Error getting block template: {error}");
            return Ok(false);
        }
    };
    template.check_required_rules()?;
    if result_tx
        .send(NotifyCmd::SendToAll {
            template: Arc::new(template),
        })
        .await
        .is_err()
    {
        error!("Failed to send block template to channel");
    }
    Ok(true)
}

/// Fetch block templates from bitcoind and send them to the notifier.
///
/// Listen to zmqpubhashblock from bitcoind.
/// Otherwise, poll for new block templates every poll_interval seconds.
/// Wait at most one poll interval for the startup difficulty log so
/// a stalled lookup cannot prevent the first template request.
///
/// Runs until the ZMQ channel closes, then returns Ok. Returns an error when
/// the bitcoind client cannot be built, or when bitcoind requires a rule
/// P2Poolv2 does not implement; the node shuts down on either error.
pub async fn start_gbt(
    bitcoin_config: BitcoinRpcConfig,
    result_tx: NotifySender,
    poll_interval: u64,
    network: bitcoin::Network,
    mut zmq_trigger_rx: tokio::sync::mpsc::Receiver<()>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Create the RPC client once and reuse it for all requests
    let bitcoind = match BitcoindRpcClient::new(
        &bitcoin_config.url,
        &bitcoin_config.username,
        &bitcoin_config.password,
    ) {
        Ok(client) => client,
        Err(e) => {
            error!("Failed to connect to bitcoind: {}", e);
            return Err(Box::new(WorkError {
                message: format!("Failed to connect to bitcoind: {e}"),
            }));
        }
    };

    let poll_interval = Duration::from_secs(poll_interval);

    // Print network difficulty at startup
    if let Ok(Ok(difficulty)) = timeout(poll_interval, bitcoind.get_difficulty()).await {
        debug!("Bitcoin network difficulty: {}", difficulty);
    }

    // first tick will happen instantly
    let mut interval = tokio::time::interval(poll_interval);
    // avoid spamming if it is taking longer than [poll_internal]
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            _ = interval.tick() => {
                fetch_and_send_template(&bitcoind, network, &result_tx).await?;
            }
            result = zmq_trigger_rx.recv() => {
                match result {
                    Some(_) => {
                        debug!("Received ZMQ block notification");
                        if fetch_and_send_template(&bitcoind, network, &result_tx).await? {
                            interval.reset();
                        }
                    }
                    None => {
                        debug!("ZMQ channel closed, stopping GBT task");
                        return Ok(());
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod gbt_load_tests {
    use super::*;
    use bitcoin::hex::FromHex;
    use bitcoindrpc::test_utils::{mock_method, setup_mock_bitcoin_rpc};

    #[tokio::test]
    async fn test_get_block_template() {
        let template = GBT_NO_TRANSACTIONS_FIXTURE;

        let (mock_server, bitcoinrpc_config) = setup_mock_bitcoin_rpc().await;
        let params = serde_json::json!([{
            "capabilities": ["coinbasetxn", "coinbase/append", "workid"],
            "rules": ["segwit", "signet", "consensuscleanup"],
        }]);
        mock_method(
            &mock_server,
            "getblocktemplate",
            params,
            template.to_string(),
        )
        .await;

        let bitcoind = BitcoindRpcClient::new(
            &bitcoinrpc_config.url,
            &bitcoinrpc_config.username,
            &bitcoinrpc_config.password,
        )
        .unwrap();
        let result = get_block_template(&bitcoind, bitcoin::Network::Signet).await;

        assert!(result.is_ok());
        let template = result.unwrap();
        assert_eq!(template.version, 536870912);
        assert_eq!(template.rules.len(), 4);
        assert_eq!(template.rules[1], "!segwit");
        assert_eq!(
            template.previousblockhash,
            "000000006648c58af2ea07d976804c4cbd40377e566af5694f14ecac2b0065c1"
        );
        assert_eq!(
            template.default_witness_commitment,
            Some(
                "6a24aa21a9ede2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf9"
                    .to_string()
            )
        )
    }

    // The test data comes from tests/test_data/gbt/regtest/ckpool/one-txn dir
    #[test_log::test]
    fn test_compute_merkle_branches_single_txid() {
        // Only one txid, branch should be just that txid
        let txid: sha256d::Hash =
            "2305d23e3d6a9f55189723e0dfc653908455a9162b263a0b7b584711cff8cdfe"
                .parse()
                .unwrap();
        let branches = compute_merkle_branches(vec![txid]);
        assert_eq!(branches, vec![txid]);
    }

    // The test data comes from tests/test_data/gbt/regtest/ckpool/two-txns dir
    #[test]
    fn test_compute_merkle_branches_two_txids() {
        let txid1: sha256d::Hash =
            "9a1644beab4dfaccc9bb3cbd5008b0581dd314102fcd79b69a2c724a8010d706"
                .parse()
                .unwrap();
        let txid2: sha256d::Hash =
            "3bca24fa1c1bc8cfcf77dfd974bb5c80ea865caa828c2e43f86cea862d5d6e40"
                .parse()
                .unwrap();

        let expected_hash = sha256d::Hash::hash(&[txid2, txid2].concat());
        let branches = compute_merkle_branches(vec![txid1, txid2]);
        assert_eq!(branches.len(), 2);
        assert_eq!(branches[0], txid1);
        assert_eq!(branches[1], expected_hash);

        // The expected merkle branches from ckpool's notify messages
        let v1 = Vec::from_hex("06d710804a722c9ab679cd2f1014d31d58b00850bd3cbbc9ccfa4dabbe44169a")
            .unwrap();
        let v2 = Vec::from_hex("dfa3f22130ce2941d79b5f6c35d15f15688910e49b4d7e460f07cb44c925ca49")
            .unwrap();
        let expected: Vec<sha256d::Hash> = vec![
            sha256d::Hash::from_slice(&v1).unwrap(),
            sha256d::Hash::from_slice(&v2).unwrap(),
        ];
        assert_eq!(branches, expected);
    }

    // The test data comes from tests/test_data/gbt/regtest/ckpool/three-txns dir
    #[test]
    fn test_compute_merkle_branches_three_txids() {
        let txid1: sha256d::Hash =
            "4193df037a4d8ffb9815f2fdae19abab69821f06625004a1e84d8df73cc0c044"
                .parse()
                .unwrap();
        let txid2: sha256d::Hash =
            "082af095391dbb4d8918765f41524e010ee3838adf3b3b13f280a6c83cad7776"
                .parse()
                .unwrap();
        let txid3: sha256d::Hash =
            "58dd52c691e92e6e9da0be3146dfdc87c2c7c1ab6e64476f26427c6d771de6a5"
                .parse()
                .unwrap();

        let h23 = sha256d::Hash::hash(&[txid2, txid3].concat());
        let branches = compute_merkle_branches(vec![txid1, txid2, txid3]);

        assert_eq!(branches[0], txid1);
        assert_eq!(branches[1], h23);
        assert_eq!(branches.len(), 2);

        // The expected merkle branches from ckpool's notify messages
        let v1 = Vec::from_hex("44c0c03cf78d4de8a1045062061f8269abab19aefdf21598fb8f4d7a03df9341")
            .unwrap();
        let v2 = Vec::from_hex("0dce56f68943df6531358e75bcad1e49e2456413cfd03244beaabc8cc9b69ee3")
            .unwrap();
        let expected: Vec<sha256d::Hash> = vec![
            sha256d::Hash::from_slice(&v1).unwrap(),
            sha256d::Hash::from_slice(&v2).unwrap(),
        ];
        assert_eq!(branches, expected);
    }

    // The test data comes from tests/test_data/gbt/regtest/ckpool/three-txns dir
    #[test]
    fn test_compute_merkle_branches_four_txids() {
        let txid1: sha256d::Hash =
            "19d9fe2c24a7b88b4d0455c9f42ce16eec881a9fc2cf1194a554129f8e297c27"
                .parse()
                .unwrap();
        let txid2: sha256d::Hash =
            "c3e8a4a3405cafc0ac48a1c602cf6962c74f180dccbd7a423a9216497dcb474e"
                .parse()
                .unwrap();
        let txid3: sha256d::Hash =
            "1b991d93da9c481637d7285ec378d4b1fd6b1ccb06fed594951f3705b3869ddb"
                .parse()
                .unwrap();
        let txid4: sha256d::Hash =
            "13a0ba57fdd05ce8b89950f792d8849ee636831a77d9f1eb1fda38e68991a2f0"
                .parse()
                .unwrap();

        let h23 = sha256d::Hash::hash(&[txid2, txid3].concat());
        let h44 = sha256d::Hash::hash(&[txid4, txid4].concat());
        let h4444 = sha256d::Hash::hash(&[h44, h44].concat());

        let branches = compute_merkle_branches(vec![txid1, txid2, txid3, txid4]);
        assert_eq!(branches[0], txid1);
        assert_eq!(branches[1], h23);
        assert_eq!(branches[2], h4444);
        assert_eq!(branches.len(), 3);

        // The expected merkle branches from ckpool's notify messages
        let v1 = Vec::from_hex("277c298e9f1254a59411cfc29f1a88ec6ee12cf4c955044d8bb8a7242cfed919")
            .unwrap();
        let v2 = Vec::from_hex("20838512651774fd1482b92f7d55e14103e773b92721873a29bb06846f297683")
            .unwrap();
        let v3 = Vec::from_hex("50c833466187becdc8e2f069352e7be34da07d653793093861c913eef295285c")
            .unwrap();
        let expected: Vec<sha256d::Hash> = vec![
            sha256d::Hash::from_slice(&v1).unwrap(),
            sha256d::Hash::from_slice(&v2).unwrap(),
            sha256d::Hash::from_slice(&v3).unwrap(),
        ];
        assert_eq!(branches, expected);
    }

    #[test]
    fn test_merkle_branches_round_trip_with_four_txns() {
        let data = include_str!(
            "../../../../p2poolv2_tests/test_data/gbt/regtest/ckpool/four-txns/gbt.json"
        );
        let template: BlockTemplate = serde_json::from_str(data).expect("Invalid JSON");

        let coinbase_txid: bitcoin::Txid =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .parse()
                .unwrap();

        let branches = build_merkle_branches_for_template(&template);
        assert_eq!(branches.len(), 3);

        let branch_nodes: Vec<bitcoin::TxMerkleNode> = branches
            .iter()
            .map(|hash| bitcoin::TxMerkleNode::from_raw_hash(*hash))
            .collect();

        let root_from_branches = compute_merkle_root_from_branches(coinbase_txid, &branch_nodes);

        // Compute expected root by building the full tree with all txids
        let mut all_txids: Vec<bitcoin::Txid> = vec![coinbase_txid];
        all_txids.extend(
            template
                .transactions
                .iter()
                .map(|tx| tx.txid.parse::<bitcoin::Txid>().unwrap()),
        );
        let expected_root: bitcoin::TxMerkleNode =
            bitcoin::merkle_tree::calculate_root(all_txids.into_iter())
                .unwrap()
                .into();

        assert_eq!(root_from_branches, expected_root);
    }
}

#[cfg(test)]
mod gbt_server_tests {
    use super::*;
    use bitcoindrpc::test_utils::{mock_method, setup_mock_bitcoin_rpc};
    use tokio::sync::mpsc;
    use tokio::time::{advance, pause, resume};
    use wiremock::matchers::{body_partial_json, method, path};
    use wiremock::{Mock, ResponseTemplate};

    #[tokio::test]
    async fn test_start_gbt_recovers_from_stalled_difficulty_and_template_requests() {
        let (mock_server, bitcoinrpc_config) = setup_mock_bitcoin_rpc().await;
        let stalled = ResponseTemplate::new(200).set_delay(Duration::from_secs(300));
        let difficulty_request = serde_json::json!({"method": "getdifficulty"});
        let template_request = serde_json::json!({"method": "getblocktemplate"});
        let difficulty = Mock::given(body_partial_json(difficulty_request))
            .respond_with(stalled.clone())
            .expect(1)
            .mount_as_scoped(&mock_server)
            .await;
        let first_template = Mock::given(body_partial_json(&template_request))
            .respond_with(stalled)
            .up_to_n_times(1)
            .expect(1)
            .mount_as_scoped(&mock_server)
            .await;
        let template: serde_json::Value =
            serde_json::from_str(GBT_NO_TRANSACTIONS_FIXTURE).unwrap();
        Mock::given(body_partial_json(template_request))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": template, "error": null, "id": 2
            })))
            .expect(1)
            .mount(&mock_server)
            .await;
        let (zmq_trigger_tx, zmq_trigger_rx) = mpsc::channel(1);
        let (template_tx, mut template_rx) = mpsc::channel(1);
        let poll_seconds = 10;
        let worker = tokio::spawn(start_gbt(
            bitcoinrpc_config,
            template_tx,
            poll_seconds,
            bitcoin::Network::Signet,
            zmq_trigger_rx,
        ));

        let wait = Duration::from_secs(2);
        timeout(wait, difficulty.wait_until_satisfied())
            .await
            .unwrap();
        pause();
        advance(Duration::from_secs(poll_seconds + 1)).await;
        resume();
        timeout(wait, first_template.wait_until_satisfied())
            .await
            .expect("a stalled difficulty request must not prevent the first poll");

        pause();
        advance(TEMPLATE_RPC_TIMEOUT + Duration::from_secs(1)).await;
        resume();
        let command = timeout(wait, template_rx.recv())
            .await
            .expect("a stalled template request must not prevent the next poll")
            .unwrap();
        let NotifyCmd::SendToAll { template } = command else {
            panic!("Expected SendToAll");
        };
        assert_eq!(template.height, 108);
        drop(zmq_trigger_tx);
        worker.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn test_start_gbt_trigger_from_timeout() {
        // Mock bitcoind RPC
        let template = GBT_NO_TRANSACTIONS_FIXTURE;

        let (mock_server, bitcoinrpc_config) = setup_mock_bitcoin_rpc().await;
        let params = serde_json::json!([{
            "capabilities": ["coinbasetxn", "coinbase/append", "workid"],
            "rules": ["segwit", "signet", "consensuscleanup"],
        }]);
        mock_method(
            &mock_server,
            "getblocktemplate",
            params,
            template.to_string(),
        )
        .await;
        mock_method(
            &mock_server,
            "getdifficulty",
            serde_json::json!([]),
            "1".into(),
        )
        .await;

        let (_zmq_trigger_tx, zmq_trigger_rx) = mpsc::channel(1);

        // Setup channel for receiving templates
        let (template_tx, mut template_rx) = mpsc::channel(10);

        // Start GBT server
        tokio::spawn(start_gbt(
            bitcoinrpc_config,
            template_tx,
            1,
            bitcoin::Network::Signet,
            zmq_trigger_rx,
        ));

        // We should receive a template after a second, but we wait for 2 seconds to ensure it is received
        let timeout =
            tokio::time::timeout(std::time::Duration::from_secs(2), template_rx.recv()).await;

        assert!(timeout.is_ok());
        let cmd = timeout.unwrap().unwrap();
        let NotifyCmd::SendToAll { template } = cmd else {
            panic!("Expected SendToAll");
        };
        assert_eq!(template.height, 108);
    }

    #[tokio::test]
    async fn test_start_gbt_trigger_from_zmq_event() {
        // Mock bitcoind RPC
        let template = GBT_NO_TRANSACTIONS_FIXTURE;

        let (mock_server, bitcoinrpc_config) = setup_mock_bitcoin_rpc().await;
        let params = serde_json::json!([{
            "capabilities": ["coinbasetxn", "coinbase/append", "workid"],
            "rules": ["segwit", "signet", "consensuscleanup"],
        }]);
        mock_method(
            &mock_server,
            "getblocktemplate",
            params,
            template.to_string(),
        )
        .await;
        mock_method(
            &mock_server,
            "getdifficulty",
            serde_json::json!([]),
            "1".into(),
        )
        .await;

        let (zmq_trigger_tx, zmq_trigger_rx) = mpsc::channel(1);

        // Setup channel for receiving templates
        let (template_tx, mut template_rx) = mpsc::channel(10);

        // Start GBT server
        tokio::spawn(start_gbt(
            bitcoinrpc_config,
            template_tx,
            60,
            bitcoin::Network::Signet,
            zmq_trigger_rx,
        ));

        // send message from ZMQ server
        zmq_trigger_tx.send(()).await.unwrap();

        // We should receive a template
        let timeout =
            tokio::time::timeout(std::time::Duration::from_secs(1), template_rx.recv()).await;

        assert!(timeout.is_ok());
        let cmd = timeout.unwrap().unwrap();
        let NotifyCmd::SendToAll { template } = cmd else {
            panic!("Expected SendToAll");
        };
        assert_eq!(template.height, 108);
    }

    /// A template that requires a rule P2Poolv2 does not implement stops the
    /// fetcher with an error, which the node turns into a shutdown, instead of
    /// leaving miners on the last template that passed the check.
    #[tokio::test]
    async fn test_start_gbt_returns_error_on_unsupported_required_rule() {
        //* bitcoind serves the signet fixture with a required rule we do not know
        let mut template: serde_json::Value =
            serde_json::from_str(GBT_NO_TRANSACTIONS_FIXTURE).unwrap();
        template["rules"] =
            serde_json::json!(["csv", "!segwit", "!signet", "taproot", "!futurerule"]);

        let (mock_server, bitcoinrpc_config) = setup_mock_bitcoin_rpc().await;
        let params = serde_json::json!([{
            "capabilities": ["coinbasetxn", "coinbase/append", "workid"],
            "rules": ["segwit", "signet", "consensuscleanup"],
        }]);
        mock_method(
            &mock_server,
            "getblocktemplate",
            params,
            template.to_string(),
        )
        .await;
        mock_method(
            &mock_server,
            "getdifficulty",
            serde_json::json!([]),
            "1".into(),
        )
        .await;

        let (_zmq_trigger_tx, zmq_trigger_rx) = mpsc::channel(1);
        let (template_tx, mut template_rx) = mpsc::channel(10);

        //* The first poll tick fires at once, so start_gbt returns on the first template
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            start_gbt(
                bitcoinrpc_config,
                template_tx,
                1,
                bitcoin::Network::Signet,
                zmq_trigger_rx,
            ),
        )
        .await
        .expect("start_gbt should return instead of running on");

        let error = result.unwrap_err();
        assert_eq!(
            error.to_string(),
            "Block template requires unsupported rules: futurerule"
        );

        //* The rejected template never reached the notifier
        assert!(template_rx.try_recv().is_err());
    }

    /// Bitcoin Core refuses getblocktemplate, rather than serving a template,
    /// when an active deployment requires a rule we did not declare. That
    /// refusal stops the fetcher with an error, like an unsupported rule in a
    /// served template, instead of being treated as a passing failure.
    #[tokio::test]
    async fn test_start_gbt_returns_error_when_bitcoind_refuses_unsupported_rule() {
        //* bitcoind answers getblocktemplate the way Core's JSON-RPC 1.0 handler does
        let (mock_server, bitcoinrpc_config) = setup_mock_bitcoin_rpc().await;
        Mock::given(method("POST"))
            .and(path("/"))
            .and(body_partial_json(
                serde_json::json!({"method": "getblocktemplate"}),
            ))
            .respond_with(ResponseTemplate::new(500).set_body_json(serde_json::json!({
                "result": null,
                "error": {
                    "code": -8,
                    "message": "Support for 'futurerule' rule requires explicit client support"
                },
                "id": 0
            })))
            .mount(&mock_server)
            .await;
        mock_method(
            &mock_server,
            "getdifficulty",
            serde_json::json!([]),
            "1".into(),
        )
        .await;

        let (_zmq_trigger_tx, zmq_trigger_rx) = mpsc::channel(1);
        let (template_tx, mut template_rx) = mpsc::channel(10);

        //* The first poll tick fires at once, so start_gbt returns on the first refusal
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            start_gbt(
                bitcoinrpc_config,
                template_tx,
                1,
                bitcoin::Network::Signet,
                zmq_trigger_rx,
            ),
        )
        .await
        .expect("start_gbt should return instead of running on");

        let error = result.unwrap_err();
        assert_eq!(
            error.to_string(),
            "bitcoind rejected getblocktemplate request: RPC error -8: Support for 'futurerule' rule requires explicit client support"
        );

        //* No template reached the notifier
        assert!(template_rx.try_recv().is_err());
    }
}
