// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Imports for setup_test_chain_store_handle (available with test-utils feature)
#[cfg(any(test, feature = "test-utils"))]
use crate::shares::chain::chain_store_handle::ChainStoreHandle;
#[cfg(any(test, feature = "test-utils"))]
use crate::store::Store;
#[cfg(any(test, feature = "test-utils"))]
use crate::store::writer::{StoreHandle, StoreWriter, write_channel};
#[cfg(any(test, feature = "test-utils"))]
use std::net::{Ipv6Addr, SocketAddr, TcpListener};
#[cfg(any(test, feature = "test-utils"))]
use std::sync::Arc;
#[cfg(any(test, feature = "test-utils"))]
use tempfile::{TempDir, tempdir};

// Imports for TestShareBlockBuilder and related helpers (available with test-utils feature)
#[cfg(any(test, feature = "test-utils"))]
use crate::pool_difficulty::PoolDifficulty;
#[cfg(any(test, feature = "test-utils"))]
use crate::shares::coinbase_proof::CoinbaseProof;
#[cfg(any(test, feature = "test-utils"))]
use crate::shares::share_block::{
    ShareBlock, ShareHeader, ShareTransaction, empty_bitcoin_coinbase,
};
#[cfg(any(test, feature = "test-utils"))]
use crate::shares::transactions::coinbase::build_sharechain_coinbase_transaction;
#[cfg(any(test, feature = "test-utils"))]
use bitcoin::hashes::Hash;
#[cfg(any(test, feature = "test-utils"))]
use bitcoin::{
    Address, Block, BlockHash, CompactTarget, CompressedPublicKey, Transaction, block::Header,
};
#[cfg(any(test, feature = "test-utils"))]
use std::str::FromStr;

// Imports for the fake SOCKS5 proxy (available with test-utils feature)
#[cfg(any(test, feature = "test-utils"))]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(any(test, feature = "test-utils"))]
use tokio::net::{TcpListener as TokioTcpListener, TcpStream};
#[cfg(any(test, feature = "test-utils"))]
use tokio::task::JoinHandle;

// Imports only needed for internal tests
#[cfg(any(test, feature = "test-utils"))]
use crate::accounting::OutputPair;
#[cfg(any(test, feature = "test-utils"))]
use crate::address::Address as P2PoolAddress;
#[cfg(test)]
use crate::pool_difficulty::MockPoolDifficulty;
#[cfg(test)]
use crate::shares::chain::chain_store_handle::MockChainStoreHandle;
use crate::shares::share_commitment::ShareCommitment;
use crate::shares::transactions::coinbase::compute_witness_root;
#[cfg(test)]
use crate::shares::witness_commitment::WitnessCommitment;
#[cfg(test)]
use crate::store::block_tx_metadata::{BlockMetadata, ChainMembership, Status};
#[cfg(test)]
use crate::stratum;
#[cfg(test)]
use crate::stratum::messages::Notify;
#[cfg(test)]
use crate::stratum::messages::Response;
#[cfg(test)]
use crate::stratum::messages::SimpleRequest;
#[cfg(test)]
use crate::stratum::session::{EXTRANONCE1_SIZE, EXTRANONCE2_SIZE};
#[cfg(test)]
use crate::stratum::work::block_template::BlockTemplate;
#[cfg(any(test, feature = "test-utils"))]
use crate::stratum::work::coinbase::build_bitcoin_coinbase_transaction;
#[cfg(test)]
use crate::stratum::work::difficulty::validate::validate_bitcoin_difficulty;
#[cfg(test)]
use crate::stratum::work::gbt::build_merkle_branches_for_template;
#[cfg(test)]
use crate::stratum::work::prepared_notify::{
    PreparedNotifyParamsBuilder, build_notify_from_prepared,
};
#[cfg(test)]
use crate::stratum::work::tracker::JobTracker;
#[cfg(any(test, feature = "test-utils"))]
use bitcoin::TxMerkleNode;
#[cfg(any(test, feature = "test-utils"))]
use bitcoin::script::PushBytesBuf;
use bitcoin::secp256k1::Secp256k1;
#[cfg(test)]
use bitcoin::{Amount, Target};
#[cfg(test)]
use p2poolv2_config::DEFAULT_VERSION_MASK;
#[cfg(test)]
use rand::{RngExt, rng};

/// Well-known secp256k1 compressed public keys (multiples of the generator G).
/// Use these when constructing test share blocks that need distinct, valid miner keys.
#[cfg(any(test, feature = "test-utils"))]
pub const PUBKEY_G: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
#[cfg(any(test, feature = "test-utils"))]
pub const PUBKEY_2G: &str = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
#[cfg(any(test, feature = "test-utils"))]
pub const PUBKEY_3G: &str = "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
#[cfg(any(test, feature = "test-utils"))]
pub const PUBKEY_4G: &str = "02e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13";
#[cfg(any(test, feature = "test-utils"))]
pub const PUBKEY_5G: &str = "022f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4";

#[cfg(any(test, feature = "test-utils"))]
pub fn make_test_address(index: usize) -> Address {
    let pubkey_hex = match index {
        1 => PUBKEY_G,
        2 => PUBKEY_2G,
        3 => PUBKEY_3G,
        4 => PUBKEY_4G,
        _ => panic!("index must be 1-4"),
    };
    let pubkey: bitcoin::CompressedPublicKey = pubkey_hex.parse().unwrap();
    Address::p2wpkh(&pubkey, bitcoin::Network::Regtest)
}

/// Share chain address for a well known test pubkey, via the BIP086 tweak.
///
/// The value differs from `make_test_address` for the same index because the
/// taproot output key is not just the pubkey hash, so tests cannot accidentally
/// pass one where the other belongs.
#[cfg(any(test, feature = "test-utils"))]
pub fn make_test_share_address(index: usize, network: bitcoin::Network) -> P2PoolAddress {
    let pubkey_hex = match index {
        1 => PUBKEY_G,
        2 => PUBKEY_2G,
        3 => PUBKEY_3G,
        4 => PUBKEY_4G,
        5 => PUBKEY_5G,
        _ => panic!("index must be 1-5"),
    };
    let pubkey: bitcoin::CompressedPublicKey = pubkey_hex.parse().unwrap();
    let secp = Secp256k1::verification_only();
    P2PoolAddress::from_internal_key(pubkey.0.x_only_public_key().0, None, network, &secp).unwrap()
}

/// The witness program of a well known test share chain address.
///
/// Takes no network, and that is the point: the program is what a
/// `ShareHeader` stores, and it is identical on every network. Anything that
/// needs the bech32m spelling wants [`make_test_share_address`] instead.
#[cfg(any(test, feature = "test-utils"))]
pub fn make_test_share_program(index: usize) -> bitcoin::WitnessProgram {
    make_test_share_address(index, bitcoin::Network::Signet).witness_program()
}

/// A share coinbase for a well known test miner.
///
/// The weak block hash is derived from `index` so that two miners get two
/// distinct coinbases, and so that this helper keeps the property the real
/// coinbase has: its txid is a function of the share, not of the miner alone.
#[cfg(any(test, feature = "test-utils"))]
pub fn test_coinbase_transaction(index: usize) -> bitcoin::Transaction {
    build_sharechain_coinbase_transaction(
        &make_test_share_program(index),
        BlockHash::from_byte_array([index as u8; 32]),
        &[],
    )
}

/// Return a port that is free on both IPv4 and IPv6 for every address.
///
/// Binds a wildcard `[::]:0` socket, which is dual-stack on Linux, so the
/// kernel only picks a port no socket of either family holds, then
/// releases it. Use it instead of port 0 when a test binds a hostname that
/// resolves to several addresses: with port 0 the port picked for the
/// first address may already be taken on the others.
#[cfg(any(test, feature = "test-utils"))]
pub fn free_dual_stack_port() -> u16 {
    let listener = TcpListener::bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))).unwrap();
    listener.local_addr().unwrap().port()
}

/// Setup returns both chain handle and tempdir (tempdir must stay alive)
///
/// Optionally starts the writer background task. Some tests that use
/// single threaded tokio runtime for timeout testing don't want to
/// start the bg task
#[cfg(any(test, feature = "test-utils"))]
pub async fn setup_test_chain_store_handle(start_writer: bool) -> (ChainStoreHandle, TempDir) {
    let temp_dir = tempdir().unwrap();
    let store = Arc::new(Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap());
    let (write_tx, write_rx) = write_channel();

    // Spawn store writer
    let store_writer = StoreWriter::new(store.clone(), write_rx);
    if start_writer {
        tokio::task::spawn_blocking(move || store_writer.run());
    }

    let store_handle = StoreHandle::new(store, write_tx);
    let chain_handle = ChainStoreHandle::new(store_handle, bitcoin::Network::Signet);
    (chain_handle, temp_dir)
}

#[cfg(any(test, feature = "test-utils"))]
pub fn genesis_for_tests() -> ShareBlock {
    TestShareBlockBuilder::new().build()
}

/// Store a block, organise its header, mark it BlockValid and run
/// confirmation, as a node does once a block passes validation.
#[cfg(any(test, feature = "test-utils"))]
pub async fn confirm_test_block(chain_store_handle: &ChainStoreHandle, block: &ShareBlock) {
    chain_store_handle
        .add_share_block(block.clone())
        .await
        .unwrap();
    chain_store_handle
        .organise_header(block.header.clone())
        .await
        .unwrap();
    chain_store_handle
        .mark_block_valid(block.block_hash())
        .await
        .unwrap();
    chain_store_handle.organise_block().await.unwrap();
}

/// A transaction with one input spending `spent` and one output paying
/// `value` sats to an empty script.
///
/// Tests add it after a block's coinbase to give the block a transaction no
/// other block has. Each `(spent, value)` pair gives a different txid.
///
/// The store looks up `spent` when it stores the block, so `spent` must be
/// an output stored earlier: another block's coinbase output
/// (`coinbase_outpoint`) or funding output (`funding_outpoint`).
#[cfg(any(test, feature = "test-utils"))]
pub fn test_funding_transaction(spent: bitcoin::OutPoint, value: u64) -> bitcoin::Transaction {
    bitcoin::Transaction {
        version: bitcoin::transaction::Version::ONE,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn {
            previous_output: spent,
            script_sig: bitcoin::ScriptBuf::new(),
            sequence: bitcoin::Sequence::MAX,
            witness: bitcoin::Witness::new(),
        }],
        output: vec![bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(value),
            script_pubkey: bitcoin::ScriptBuf::new(),
        }],
    }
}

/// Output 0 of `block`'s coinbase: its payout to the miner.
#[cfg(any(test, feature = "test-utils"))]
pub fn coinbase_outpoint(block: &ShareBlock) -> bitcoin::OutPoint {
    bitcoin::OutPoint::new(block.transactions[0].compute_txid(), 0)
}

/// Output 0 of the funding transaction that `build_confirmed_test_chain`
/// puts after `block`'s coinbase. Its script is empty, so spending it touches
/// no miner's script history.
#[cfg(any(test, feature = "test-utils"))]
pub fn funding_outpoint(block: &ShareBlock) -> bitcoin::OutPoint {
    bitcoin::OutPoint::new(block.transactions[1].compute_txid(), 0)
}

/// The output the funding transaction of the chain block at `height` spends:
/// the genesis coinbase for block 1, else the previous block's funding
/// output. `blocks` holds the chain built so far, genesis at 0.
#[cfg(any(test, feature = "test-utils"))]
pub fn chain_funding_source(blocks: &[ShareBlock], height: usize) -> bitcoin::OutPoint {
    if height == 1 {
        coinbase_outpoint(&blocks[0])
    } else {
        funding_outpoint(&blocks[height - 1])
    }
}

/// Set up `genesis_for_tests` and confirm a linear chain of `length` blocks
/// above it.
///
/// The block at height `h` carries a `test_funding_transaction` of `h` sats
/// spending `chain_funding_source`, so every block holds a transaction no
/// other block has and only block 1 spends a miner's output, and a one-node coinbase
/// merkle branch of byte `h`, so every block's stored branch is distinct
/// and non-empty. Returns the blocks indexed by height, genesis at 0.
///
/// Block `h` is stamped `1_700_000_000 + h` (November 2023), far older than
/// `MAX_TIP_AGE_SECS`, so `ChainStoreHandle::is_current()` is false on this
/// chain: the node counts as still syncing. Tests that need a current tip
/// must stamp blocks near the system clock instead.
#[cfg(any(test, feature = "test-utils"))]
pub async fn build_confirmed_test_chain(
    chain_store_handle: &ChainStoreHandle,
    length: usize,
) -> Vec<ShareBlock> {
    let genesis = genesis_for_tests();
    chain_store_handle
        .init_or_setup_genesis(genesis.clone())
        .await
        .unwrap();
    let mut blocks = Vec::with_capacity(length + 1);
    blocks.push(genesis);
    for height in 1..=length {
        let mut block = TestShareBlockBuilder::new()
            .prev_share_blockhash(blocks[height - 1].block_hash().to_string())
            .time(1_700_000_000 + height as u32)
            .add_transaction(test_funding_transaction(
                chain_funding_source(&blocks, height),
                height as u64,
            ))
            .build();
        block.template_merkle_branches = vec![TxMerkleNode::from_byte_array([height as u8; 32])];
        confirm_test_block(chain_store_handle, &block).await;
        blocks.push(block);
    }
    blocks
}

/// Build a share header with a specific miner pubkey and work level.
#[cfg(any(test, feature = "test-utils"))]
pub fn build_test_header(
    prev_hash: &str,
    miner_pubkey: &str,
    work: u32,
) -> crate::shares::share_block::ShareHeader {
    TestShareBlockBuilder::new()
        .prev_share_blockhash(prev_hash.to_string())
        .miner_pubkey(miner_pubkey)
        .work(work)
        .build()
        .header
}

/// Build a share header that references uncles.
#[cfg(any(test, feature = "test-utils"))]
pub fn build_test_header_with_uncles(
    prev_hash: &str,
    miner_pubkey: &str,
    work: u32,
    uncles: Vec<BlockHash>,
) -> crate::shares::share_block::ShareHeader {
    TestShareBlockBuilder::new()
        .prev_share_blockhash(prev_hash.to_string())
        .miner_pubkey(miner_pubkey)
        .work(work)
        .uncles(uncles)
        .build()
        .header
}

/// Parse a bitcoin address string into a checked Address for tests.
#[cfg(any(test, feature = "test-utils"))]
pub fn parse_address_from_string(address_str: &str) -> bitcoin::Address {
    address_str
        .parse::<bitcoin::Address<_>>()
        .unwrap()
        .assume_checked()
}

#[cfg(any(test, feature = "test-utils"))]
pub const TEST_ANCHOR_TIME: u32 = 1_700_000_000;

/// On-schedule tip time for height 1: anchor_time + ideal_block_time * (height_delta + 1) = anchor_time + 20
#[cfg(any(test, feature = "test-utils"))]
pub const TEST_TIP_TIME: u32 = TEST_ANCHOR_TIME + 20;

/// Realistic coinbase timestamp for tests: Jan 1 2020 00:00:00 UTC in nanoseconds
#[cfg(any(test, feature = "test-utils"))]
pub const TEST_COINBASE_NSECS: u64 = 1_577_836_800_000_000_000;

/// Build a PoolDifficulty anchored on-schedule so that
/// calculate_target(TEST_TIP_TIME, 1) returns the anchor target (0x1b4188f5).
#[cfg(any(test, feature = "test-utils"))]
pub fn on_schedule_pool_difficulty() -> PoolDifficulty {
    PoolDifficulty::new(
        CompactTarget::from_consensus(0x1b4188f5),
        TEST_ANCHOR_TIME,
        0,
    )
}

/// Set up mock expectations on a MockChainStoreHandle and MockPoolDifficulty
/// for validate_with_pool_difficulty.
///
/// Configures get_share_header and get_block_metadata on the chain
/// store to return a genesis parent at height 0, and calculate_target
/// on the pool difficulty (called with parent_height=0) to return the
/// given target_bits.
#[cfg(test)]
pub fn setup_pool_difficulty_mocks(
    chain_store_handle: &mut MockChainStoreHandle,
    pool_difficulty: &mut MockPoolDifficulty,
    parent_hash: BlockHash,
    target_bits: u32,
) {
    chain_store_handle
        .expect_get_share_header()
        .with(mockall::predicate::eq(parent_hash))
        .returning(move |_| Ok(genesis_for_tests().header));

    chain_store_handle
        .expect_get_block_metadata()
        .with(mockall::predicate::eq(parent_hash))
        .returning(|_| {
            Ok(BlockMetadata {
                expected_height: Some(0),
                chain_work: bitcoin::Work::from_hex("0x00").unwrap(),
                status: Status::BlockValid,
                chain: ChainMembership::Confirmed,
            })
        });

    pool_difficulty
        .expect_calculate_target_clamped()
        .returning(move |_, _| CompactTarget::from_consensus(target_bits));
}

#[cfg(test)]
use crate::shares::share_block::MAX_POOL_TARGET;

/// Set up mock expectations on a MockChainStoreHandle for
/// validate_header_chain in handle_share_headers.
///
/// Configures get_genesis_header, get_share_header, and get_block_metadata
/// to return genesis-like data at height 0 with zero chain work. This allows
/// single-header batches with bits = MAX_POOL_TARGET to pass ASERT validation.
#[cfg(test)]
pub fn setup_header_chain_validation_mocks(chain_store_handle: &mut MockChainStoreHandle) {
    let mut genesis_header = genesis_for_tests().header;
    genesis_header.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

    let genesis_for_genesis = genesis_header.clone();
    chain_store_handle
        .expect_get_genesis_header()
        .returning(move || Ok(genesis_for_genesis.clone()));

    let genesis_for_parent = genesis_header.clone();
    chain_store_handle
        .expect_get_share_header()
        .returning(move |_| Ok(genesis_for_parent.clone()));

    chain_store_handle
        .expect_get_block_metadata()
        .returning(|_| {
            Ok(BlockMetadata {
                expected_height: Some(0),
                chain_work: bitcoin::Work::from_hex("0x00").unwrap(),
                status: Status::BlockValid,
                chain: ChainMembership::Confirmed,
            })
        });

    chain_store_handle
        .expect_get_block_metadata_batch()
        .returning(|hashes| {
            Ok(hashes
                .iter()
                .map(|hash| {
                    (
                        *hash,
                        BlockMetadata {
                            expected_height: Some(0),
                            chain_work: bitcoin::Work::from_hex("0x00").unwrap(),
                            status: Status::BlockValid,
                            chain: ChainMembership::Confirmed,
                        },
                    )
                })
                .collect())
        });
}

#[cfg(test)]
pub fn create_test_commitment() -> ShareCommitment {
    let pubkey = "020202020202020202020202020202020202020202020202020202020202020202"
        .parse::<CompressedPublicKey>()
        .unwrap();
    let btcaddress = Address::p2wpkh(&pubkey, bitcoin::Network::Signet);
    ShareCommitment {
        prev_share_blockhash: BlockHash::from_str(
            "0000000086704a35f17580d06f76d4c02d2b1f68774800675fb45f0411205bb4",
        )
        .unwrap(),
        uncles: vec![],
        miner_bitcoin_address: btcaddress,
        miner_address: make_test_share_program(1),
        share_witness_root: compute_witness_root(&[]),
        // Use signet-easy target so test bitcoin headers can meet pool difficulty.
        // In production, calculate_target_clamped ensures pool target is never
        // harder than bitcoin difficulty.
        bits: CompactTarget::from_consensus(0x1e0377ae),
        time: 1700000000,
        donation_address: None,
        donation: None,
        fee_address: None,
        fee: None,
    }
}

#[cfg(test)]
/// Generate a random hex string of specified length (defaults to 64 characters)
pub fn random_hex_string(length: usize, leading_zeroes: usize) -> String {
    let mut rng = rng();
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes[..length / 2]);
    // Set the specified number of leading bytes to zero
    bytes.iter_mut().take(leading_zeroes).for_each(|b| *b = 0);
    bytes[..length / 2]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Pool target of the job inserted by `build_pool_job_submit`: the regtest
/// maximum, so a share meets it within a few nonces.
#[cfg(test)]
pub const EASY_POOL_BITS: u32 = 0x207fffff;

/// Insert a job built by the pool's own notify path into `tracker` and return
/// a submit message for it whose share hash meets the job's pool target.
///
/// Captured stratum fixtures cannot produce a `CoinbaseProof`, because only a
/// coinbase built by this pool ends with a block-aligned commitment tail, so
/// tests of the share chain emission path use this instead. The job is built
/// from the regtest one-txn GBT fixture, pays `create_test_commitment`'s miner
/// bitcoin address, and has pool target `EASY_POOL_BITS`. Extranonce2 and
/// ntime are fixed; the nonce is ground until the share meets the pool target.
/// `enonce1_hex` must be the submitting session's extranonce1.
#[cfg(test)]
pub fn build_pool_job_submit(tracker: &JobTracker, enonce1_hex: &str) -> SimpleRequest<'static> {
    let template: BlockTemplate = serde_json::from_str(include_str!(
        "../../p2poolv2_tests/test_data/gbt/regtest/ckpool/one-txn/gbt.json"
    ))
    .unwrap();
    let template = Arc::new(template);
    let miner_bitcoin_address = create_test_commitment().miner_bitcoin_address;
    let output_distribution = vec![OutputPair {
        address: miner_bitcoin_address.clone(),
        amount: Amount::from_sat(template.coinbasevalue),
    }];
    let pool_bits = CompactTarget::from_consensus(EASY_POOL_BITS);
    let ntime_hex = format!("{:08x}", template.curtime);
    let prepared =
        PreparedNotifyParamsBuilder::new(template, output_distribution, b"test_pool", false)
            .bits(pool_bits)
            .build()
            .unwrap();
    build_notify_from_prepared(
        &prepared,
        Some(&miner_bitcoin_address),
        Some(&make_test_share_address(1, bitcoin::Network::Signet)),
        tracker,
    )
    .unwrap();

    let job_id = tracker.get_latest_job_id();
    let job = tracker.get_job(job_id).unwrap();
    let job_id_hex = format!("{:016x}", job_id.0);
    let pool_target = Target::from_compact(pool_bits);

    (0u32..)
        .map(|nonce| {
            SimpleRequest::new_submit(
                4,
                "worker".to_string(),
                job_id_hex.clone(),
                "0000000000000001".to_string(),
                ntime_hex.clone(),
                format!("{nonce:08x}"),
            )
        })
        .find(|submit| {
            validate_bitcoin_difficulty(&job, submit, enonce1_hex, DEFAULT_VERSION_MASK)
                .is_ok_and(|result| pool_target.is_met_by(result.header.block_hash()))
        })
        .unwrap()
}

#[cfg(test)]
pub fn load_valid_stratum_work_components(
    path: &str,
) -> (
    BlockTemplate,
    Notify,
    SimpleRequest<'static>,
    Response<'static>,
) {
    let notify_file = std::fs::File::open(format!("{path}/notify.json")).unwrap();
    let notify: Notify = serde_json::from_reader(notify_file).unwrap();

    let template_file = std::fs::File::open(format!("{path}/template.json")).unwrap();
    let template: BlockTemplate = serde_json::from_reader(template_file).unwrap();

    let submit_file = std::fs::File::open(format!("{path}/submit.json")).unwrap();
    let submit_json: serde_json::Value = serde_json::from_reader(submit_file).unwrap();

    let submit = SimpleRequest {
        method: "mining.submit".to_string().into(),
        params: std::borrow::Cow::Owned(
            submit_json["params"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| Some(v.as_str().unwrap().to_string()))
                .collect(),
        ),
        id: Some(stratum::messages::Id::Number(
            submit_json["id"].as_u64().unwrap(),
        )),
    };

    let authorize_file = std::fs::File::open(format!("{path}/authorize_response.json")).unwrap();
    let authorize_json: serde_json::Value = serde_json::from_reader(authorize_file).unwrap();
    let authorize_response = Response {
        id: Some(stratum::messages::Id::Number(
            authorize_json["id"].as_u64().unwrap(),
        )),
        result: authorize_json.get("result").cloned(),
        error: None,
    };

    (template, notify, submit, authorize_response)
}

#[cfg(test)]
pub fn build_block_from_work_components(path: &str, nsecs: u64) -> ShareBlock {
    let (template, _notify, submit, _authorize) = load_valid_stratum_work_components(path);

    let share_coinbase = test_coinbase_transaction(1);

    let miner_bitcoin_address = make_test_address(1);

    // Build template (non-coinbase) bitcoin transactions
    let template_transactions: Vec<Transaction> = template
        .transactions
        .iter()
        .map(bitcoin::Transaction::from)
        .collect();

    // Build the share commitment and compute its hash
    let share_commitment = ShareCommitment {
        prev_share_blockhash: BlockHash::all_zeros(),
        uncles: vec![],
        miner_bitcoin_address: miner_bitcoin_address.clone(),
        miner_address: make_test_share_program(1),
        share_witness_root: compute_witness_root(&[]),
        bits: CompactTarget::from_consensus(0x1b4188f5),
        time: 1700000000u32,
        donation_address: None,
        donation: None,
        fee_address: None,
        fee: None,
    };
    let commitment_hash = share_commitment.hash();

    // Build bitcoin coinbase with the commitment hash embedded in scriptSig
    let bitcoin_coinbase = build_bitcoin_coinbase_transaction(
        bitcoin::transaction::Version::TWO,
        &[OutputPair {
            address: miner_bitcoin_address.clone(),
            amount: bitcoin::Amount::from_sat(template.coinbasevalue),
        }],
        template.height as i64,
        PushBytesBuf::from(&[0u8]),
        template
            .default_witness_commitment
            .as_deref()
            .and_then(|hex_str| WitnessCommitment::from_hex(hex_str).ok())
            .as_ref(),
        b"P2Poolv2",
        Some(commitment_hash),
        nsecs,
        Some(&[0u8; EXTRANONCE1_SIZE + EXTRANONCE2_SIZE]),
    )
    .expect("Failed to build bitcoin coinbase for test");
    let coinbase_proof = CoinbaseProof::from_coinbase(&bitcoin_coinbase, compute_witness_root(&[]))
        .expect("Failed to build coinbase proof for test");

    let mut bitcoin_transactions = Vec::with_capacity(template_transactions.len() + 1);
    bitcoin_transactions.push(bitcoin_coinbase.clone());
    bitcoin_transactions.extend(template_transactions);

    let merkle_root = bitcoin::merkle_tree::calculate_root(
        bitcoin_transactions.iter().map(|tx| tx.compute_txid()),
    )
    .unwrap()
    .into();

    let bitcoin_header = Header {
        version: bitcoin::block::Version::from_consensus(template.version),
        prev_blockhash: BlockHash::from_str(&template.previousblockhash).unwrap(),
        merkle_root,
        time: u32::from_str_radix(submit.params[3].as_ref().unwrap(), 16).unwrap(),
        bits: CompactTarget::from_unprefixed_hex(&template.bits).unwrap(),
        nonce: u32::from_str_radix(submit.params[4].as_ref().unwrap(), 16).unwrap(),
    };

    let share_header = ShareHeader {
        prev_share_blockhash: BlockHash::all_zeros(),
        uncles: vec![],
        miner_bitcoin_address,
        miner_address: make_test_share_program(1),
        bitcoin_header,
        time: 1700000000u32,
        bits: CompactTarget::from_consensus(0x1b4188f5),
        donation_address: None,
        donation: None,
        fee_address: None,
        fee: None,
        bitcoin_height: template.height as u64,
        coinbase_proof,
    };

    let template_merkle_branches = build_merkle_branches_for_template(&template)
        .into_iter()
        .map(TxMerkleNode::from_raw_hash)
        .collect();

    ShareBlock {
        header: share_header,
        transactions: vec![ShareTransaction(share_coinbase)],
        template_merkle_branches,
        bitcoin_coinbase,
    }
}

#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug, Clone, Default)]
pub struct TestShareBlockBuilder {
    bitcoin_block: Option<Block>,
    prev_share_blockhash: Option<String>,
    uncles: Vec<BlockHash>,
    miner_pubkey: Option<String>,
    transactions: Vec<Transaction>,
    work: Option<u32>,
    nonce: Option<u32>,
    bits: Option<CompactTarget>,
    time: Option<u32>,
}

#[cfg(any(test, feature = "test-utils"))]
impl TestShareBlockBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn bitcoin_header(mut self, bitcoin_block: Block) -> Self {
        self.bitcoin_block = Some(bitcoin_block);
        self
    }

    pub fn prev_share_blockhash(mut self, prev_share_blockhash: String) -> Self {
        self.prev_share_blockhash = Some(prev_share_blockhash);
        self
    }

    pub fn uncles(mut self, uncles: Vec<BlockHash>) -> Self {
        self.uncles = uncles;
        self
    }

    pub fn miner_pubkey(mut self, pubkey_hex: &str) -> Self {
        self.miner_pubkey = Some(pubkey_hex.to_string());
        self
    }

    pub fn nonce(mut self, nonce: u32) -> Self {
        self.nonce = Some(nonce);
        self
    }

    pub fn add_transaction(mut self, transaction: Transaction) -> Self {
        self.transactions.push(transaction);
        self
    }

    pub fn work(mut self, work: u32) -> Self {
        self.work = Some(work);
        self
    }

    pub fn bits(mut self, bits: CompactTarget) -> Self {
        self.bits = Some(bits);
        self
    }

    pub fn time(mut self, time: u32) -> Self {
        self.time = Some(time);
        self
    }

    pub fn with_easy_target(self) -> Self {
        let easy_target = bitcoin::CompactTarget::from_consensus(0x2100ffff);
        self.bits(easy_target)
    }

    pub fn build(self) -> ShareBlock {
        let default_pubkey_hex =
            "020202020202020202020202020202020202020202020202020202020202020202";
        let pubkey_hex = self.miner_pubkey.as_deref().unwrap_or(default_pubkey_hex);
        let pubkey = CompressedPublicKey::from_str(pubkey_hex).unwrap();
        let btcaddress = Address::p2wpkh(&pubkey, bitcoin::Network::Signet);
        let secp = Secp256k1::verification_only();
        let share_address = P2PoolAddress::from_internal_key(
            pubkey.0.x_only_public_key().0,
            None,
            bitcoin::Network::Signet,
            &secp,
        )
        .unwrap()
        .witness_program();

        // The share coinbase is built inside test_share_block, not here: it
        // carries the weak block hash, so it cannot exist until the bitcoin
        // header does. Hand over the non-coinbase transactions only.
        let other_share_transactions: Vec<ShareTransaction> = self
            .transactions
            .into_iter()
            .map(ShareTransaction)
            .collect();
        test_share_block(
            self.bitcoin_block,
            self.prev_share_blockhash
                .unwrap_or(BlockHash::all_zeros().to_string())
                .as_str(),
            self.uncles,
            &btcaddress,
            &share_address,
            other_share_transactions,
            self.work,
            self.nonce,
            self.bits,
            self.time,
        )
    }
}

/// Load share headers test data from the JSON fixture file.
#[cfg(test)]
pub fn load_share_headers_test_data() -> serde_json::Value {
    let json_string =
        std::fs::read_to_string("../p2poolv2_tests/test_data/validation/share_headers.json")
            .expect("Failed to read share_headers.json");
    serde_json::from_str(&json_string).unwrap()
}

/// Wrap headers in a `ShareHeaderBatch` where every header has an empty
/// coinbase merkle branch: the branch of a block template holding only the
/// coinbase, as every `TestShareBlockBuilder` block is.
#[cfg(test)]
pub fn share_header_batch_with_empty_branches(
    headers: Vec<ShareHeader>,
) -> crate::node::messages::ShareHeaderBatch {
    crate::node::messages::ShareHeaderBatch::from_headers_with_branches(
        headers
            .into_iter()
            .map(|header| (header, Vec::new()))
            .collect(),
    )
}

/// Build a ShareBlock from a header with empty transactions.
#[cfg(test)]
pub fn empty_share_block_from_header(header: ShareHeader) -> ShareBlock {
    ShareBlock {
        header,
        transactions: Vec::new(),
        template_merkle_branches: vec![],
        bitcoin_coinbase: empty_bitcoin_coinbase(),
    }
}

/// Build a ShareBlock with valid PoW from the fixture "valid_header".
#[cfg(test)]
pub fn valid_share_block_from_fixture() -> ShareBlock {
    let test_data = load_share_headers_test_data();
    let header: ShareHeader = serde_json::from_value(test_data["valid_header"].clone()).unwrap();
    ShareBlock {
        header,
        transactions: Vec::new(),
        template_merkle_branches: vec![],
        bitcoin_coinbase: empty_bitcoin_coinbase(),
    }
}

#[cfg(test)]
pub fn multiplied_compact_target_as_work(bits: u32, multiplier: u32) -> bitcoin::Work {
    bitcoin::Target::from_compact(CompactTarget::from_consensus(bits * multiplier)).to_work()
}

#[cfg(any(test, feature = "test-utils"))]
#[allow(clippy::too_many_arguments)] // wiring constructor: each parameter is a distinct collaborator, a params struct would only move the list
fn test_share_block(
    bitcoin_block: Option<Block>,
    prev_share_blockhash: &str,
    uncles: Vec<BlockHash>,
    btcaddress: &Address,
    share_address: &bitcoin::WitnessProgram,
    other_share_transactions: Vec<ShareTransaction>,
    work: Option<u32>,
    nonce: Option<u32>,
    bits: Option<CompactTarget>,
    time: Option<u32>,
) -> ShareBlock {
    let share_bits = bits.unwrap_or(CompactTarget::from_consensus(
        0x01e0377ae * work.unwrap_or(1),
    ));
    let share_time = time.unwrap_or(1700000000u32);
    let prev_blockhash = BlockHash::from_str(prev_share_blockhash).unwrap();

    let (bitcoin_header, coinbase_proof, bitcoin_coinbase) = match bitcoin_block {
        // A caller-supplied bitcoin block has no share commitment in its
        // coinbase, so there is nothing for a proof to show.
        Some(block) => {
            let bitcoin_coinbase = block
                .txdata
                .first()
                .cloned()
                .unwrap_or_else(empty_bitcoin_coinbase);
            (block.header, CoinbaseProof::default(), bitcoin_coinbase)
        }
        None => {
            // Build a commitment matching the share header fields. Both the
            // owner and the share witness root are taken from what this block
            // actually carries: they are digested now, so a builder that
            // hardcoded either would produce blocks that fail
            // validate_bitcoin_coinbase for a reason unrelated to the test.
            let commitment = ShareCommitment {
                prev_share_blockhash: prev_blockhash,
                uncles: uncles.clone(),
                miner_bitcoin_address: btcaddress.clone(),
                miner_address: *share_address,
                share_witness_root: compute_witness_root(&other_share_transactions),
                bits: share_bits,
                time: share_time,
                donation_address: None,
                donation: None,
                fee_address: None,
                fee: None,
            };

            let bitcoin_coinbase = build_bitcoin_coinbase_transaction(
                bitcoin::transaction::Version::TWO,
                &[OutputPair {
                    address: btcaddress.clone(),
                    amount: bitcoin::Amount::from_sat(5_000_000_000),
                }],
                1,
                PushBytesBuf::from(&[0u8]),
                None,
                b"P2Poolv2",
                Some(commitment.hash()),
                TEST_COINBASE_NSECS,
                None,
            )
            .expect("Failed to build bitcoin coinbase for test");
            let coinbase_proof = CoinbaseProof::from_coinbase(
                &bitcoin_coinbase,
                compute_witness_root(&other_share_transactions),
            )
            .expect("Failed to build coinbase proof for test");

            let template_merkle_root = bitcoin::merkle_tree::calculate_root(
                [bitcoin_coinbase.clone()]
                    .iter()
                    .map(|tx| tx.compute_txid()),
            )
            .unwrap()
            .into();

            (
                Header {
                    version: bitcoin::block::Version::TWO,
                    prev_blockhash: BlockHash::all_zeros(),
                    merkle_root: template_merkle_root,
                    time: 0x01e0377ae,
                    bits: share_bits,
                    nonce: nonce.unwrap_or(0xe9695791),
                },
                coinbase_proof,
                bitcoin_coinbase,
            )
        }
    };

    // The coinbase can only be built now, once the bitcoin header exists,
    // and the share merkle root only after that.
    let share_coinbase = build_sharechain_coinbase_transaction(
        share_address,
        bitcoin_header.block_hash(),
        &other_share_transactions,
    );
    let mut transactions = Vec::with_capacity(1 + other_share_transactions.len());
    transactions.push(ShareTransaction(share_coinbase));
    transactions.extend(other_share_transactions);

    let header = ShareHeader {
        prev_share_blockhash: prev_blockhash,
        uncles,
        miner_bitcoin_address: btcaddress.clone(),
        miner_address: *share_address,
        bitcoin_header,
        time: share_time,
        bits: share_bits,
        donation_address: None,
        donation: None,
        fee_address: None,
        fee: None,
        bitcoin_height: 1,
        coinbase_proof,
    };

    ShareBlock {
        header,
        transactions,
        template_merkle_branches: vec![],
        bitcoin_coinbase,
    }
}

/// Builder for creating test ShareHeader instances
#[cfg(test)]
#[derive(Default)]
pub struct TestShareHeaderBuilder {
    prev_share_blockhash: Option<BlockHash>,
    uncles: Vec<BlockHash>,
    btcaddress: Option<Address>,
    transactions: Vec<Transaction>,
}

#[cfg(test)]
impl TestShareHeaderBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn prev_share_blockhash(mut self, prev_share_blockhash: BlockHash) -> Self {
        self.prev_share_blockhash = Some(prev_share_blockhash);
        self
    }

    pub fn uncles(mut self, uncles: Vec<BlockHash>) -> Self {
        self.uncles = uncles;
        self
    }

    pub fn add_uncle(mut self, uncle: BlockHash) -> Self {
        self.uncles.push(uncle);
        self
    }

    pub fn btcaddress(mut self, btcaddress: Address) -> Self {
        self.btcaddress = Some(btcaddress);
        self
    }

    pub fn transactions(mut self, transactions: Vec<Transaction>) -> Self {
        self.transactions = transactions;
        self
    }

    pub fn build(self) -> ShareHeader {
        let default_address = make_test_address(1);
        let share_address = make_test_share_program(1);

        let default_merkle_root = {
            let tx = test_coinbase_transaction(1);
            bitcoin::merkle_tree::calculate_root(std::iter::once(tx.compute_txid()))
                .unwrap()
                .into()
        };

        ShareHeader {
            prev_share_blockhash: self.prev_share_blockhash.unwrap_or(BlockHash::all_zeros()),
            uncles: self.uncles,
            miner_bitcoin_address: self.btcaddress.unwrap_or(default_address),
            miner_address: share_address,
            bitcoin_header: Header {
                version: bitcoin::block::Version::TWO,
                prev_blockhash: BlockHash::all_zeros(),
                merkle_root: default_merkle_root,
                time: 1700000000u32,
                bits: CompactTarget::from_consensus(0x1b4188f5),
                nonce: 0,
            },
            time: 1700000000u32,
            bits: CompactTarget::from_consensus(0x1b4188f5),
            donation_address: None,
            donation: None,
            fee_address: None,
            fee: None,
            bitcoin_height: 1,
            coinbase_proof: CoinbaseProof::default(),
        }
    }
}

/// SOCKS5 method "no authentication required" (RFC 1928).
#[cfg(any(test, feature = "test-utils"))]
pub const FAKE_SOCKS_METHOD_NO_AUTH: u8 = 0x00;
/// SOCKS5 method "username/password" (RFC 1929).
#[cfg(any(test, feature = "test-utils"))]
pub const FAKE_SOCKS_METHOD_USERNAME_PASSWORD: u8 = 0x02;
/// SOCKS5 reply code "succeeded".
#[cfg(any(test, feature = "test-utils"))]
pub const FAKE_SOCKS_REPLY_SUCCEEDED: u8 = 0x00;

/// What a fake SOCKS5 proxy saw from one client.
#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedSocksConnect {
    /// Methods the client offered in its greeting.
    pub offered_methods: Vec<u8>,
    /// Username sent during username/password authentication, if any.
    pub username: Option<String>,
    /// Password sent during username/password authentication, if any.
    pub password: Option<String>,
    /// Address type of the CONNECT request (0x03 is a hostname).
    pub address_type: u8,
    /// Hostname in the CONNECT request.
    pub hostname: String,
    /// Port in the CONNECT request.
    pub port: u16,
}

/// Starts a fake SOCKS5 proxy on loopback that serves `client_count`
/// clients one after another. For each it selects `selected_method`, reads
/// the username/password if that method is selected, reads a CONNECT request
/// with a hostname, answers with `reply_code` and then sends `payload` as if
/// from the destination. The handle yields what every client sent.
#[cfg(any(test, feature = "test-utils"))]
pub async fn spawn_fake_socks5_proxy(
    selected_method: u8,
    reply_code: u8,
    payload: &'static [u8],
    client_count: usize,
) -> (SocketAddr, JoinHandle<Vec<ObservedSocksConnect>>) {
    let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut observed = Vec::with_capacity(client_count);
        while observed.len() < client_count {
            let (mut stream, _) = listener.accept().await.unwrap();
            observed.push(
                serve_fake_socks5_client(&mut stream, selected_method, reply_code, payload).await,
            );
        }
        observed
    });
    (address, handle)
}

/// Runs the server side of one SOCKS5 exchange for [`spawn_fake_socks5_proxy`].
#[cfg(any(test, feature = "test-utils"))]
async fn serve_fake_socks5_client(
    stream: &mut TcpStream,
    selected_method: u8,
    reply_code: u8,
    payload: &'static [u8],
) -> ObservedSocksConnect {
    let mut greeting_header = [0u8; 2];
    stream.read_exact(&mut greeting_header).await.unwrap();
    let mut offered_methods = vec![0u8; usize::from(greeting_header[1])];
    stream.read_exact(&mut offered_methods).await.unwrap();
    stream.write_all(&[0x05, selected_method]).await.unwrap();
    let (username, password) = if selected_method == FAKE_SOCKS_METHOD_USERNAME_PASSWORD {
        let (username, password) = read_fake_socks5_credentials(stream).await;
        (Some(username), Some(password))
    } else {
        (None, None)
    };
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await.unwrap();
    let mut length = [0u8; 1];
    stream.read_exact(&mut length).await.unwrap();
    let mut hostname = vec![0u8; usize::from(length[0])];
    stream.read_exact(&mut hostname).await.unwrap();
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await.unwrap();
    stream
        .write_all(&[0x05, reply_code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    stream.write_all(payload).await.unwrap();
    ObservedSocksConnect {
        offered_methods,
        username,
        password,
        address_type: header[3],
        hostname: String::from_utf8(hostname).unwrap(),
        port: u16::from_be_bytes(port),
    }
}

/// Reads an RFC 1929 username/password request, accepts it, and returns both
/// fields.
#[cfg(any(test, feature = "test-utils"))]
async fn read_fake_socks5_credentials(stream: &mut TcpStream) -> (String, String) {
    let mut version_and_length = [0u8; 2];
    stream.read_exact(&mut version_and_length).await.unwrap();
    let mut username = vec![0u8; usize::from(version_and_length[1])];
    stream.read_exact(&mut username).await.unwrap();
    let mut password_length = [0u8; 1];
    stream.read_exact(&mut password_length).await.unwrap();
    let mut password = vec![0u8; usize::from(password_length[0])];
    stream.read_exact(&mut password).await.unwrap();
    stream.write_all(&[0x01, 0x00]).await.unwrap();
    (
        String::from_utf8(username).unwrap(),
        String::from_utf8(password).unwrap(),
    )
}

/// A loopback address with nothing listening, for "the proxy is down".
#[cfg(any(test, feature = "test-utils"))]
pub async fn unused_local_address() -> SocketAddr {
    let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap()
}
