// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Benchmarks for PplnsWindow update and accumulate_weighted_difficulty.
//!
//! Fills the PPLNS window to its payout depth (maturity skip plus window,
//! 127,008 confirmed entries) with 10% uncle ratio, then benchmarks both
//! operations, and a payout walk from an anchor deep off the confirmed chain.

use bitcoin::BlockHash;
use bitcoin::CompressedPublicKey;
use bitcoin::hashes::Hash;
use criterion::{Criterion, criterion_group, criterion_main};
use p2poolv2_lib::accounting::payout::sharechain_pplns::pplns_window::{PAYOUT_DEPTH, PplnsWindow};
use p2poolv2_lib::shares::chain::chain_store_handle::ChainStoreHandle;
use p2poolv2_lib::test_utils::{
    PUBKEY_2G, PUBKEY_3G, PUBKEY_4G, PUBKEY_5G, PUBKEY_G, TestShareBlockBuilder,
    setup_test_chain_store_handle,
};
use std::hint::black_box;

/// Total confirmed shares to fill the window: the full payout walk from the
/// tip covers the maturity skip and the window.
const TOTAL_CONFIRMED_SHARES: usize = PAYOUT_DEPTH;

/// Every Nth confirmed share references one uncle, yielding ~10% uncles.
const UNCLE_INTERVAL: usize = 10;

/// Blocks between the off-confirmed anchor and its confirmed ancestor, about
/// the depth of the branch that stalled hive on 2026-11-26.
const OFF_CONFIRMED_DEPTH: usize = 1_500;

/// Base difficulty for benchmark shares.
const BASE_DIFFICULTY: u128 = 1024;

/// Miner pubkey strings used to derive distinct addresses.
const MINER_PUBKEYS: [&str; 5] = [PUBKEY_G, PUBKEY_2G, PUBKEY_3G, PUBKEY_4G, PUBKEY_5G];

/// Derive a Signet p2wpkh address string from a hex-encoded compressed pubkey.
fn address_from_pubkey(pubkey_hex: &str) -> String {
    let pubkey: CompressedPublicKey = pubkey_hex.parse().expect("valid test pubkey");
    bitcoin::Address::p2wpkh(&pubkey, bitcoin::Network::Signet).to_string()
}

/// Create a deterministic BlockHash from an index by filling a 32-byte array.
fn blockhash_from_index(index: usize) -> BlockHash {
    let mut bytes = [0u8; 32];
    let index_bytes = index.to_le_bytes();
    let copy_length = index_bytes.len().min(bytes.len());
    bytes[..copy_length].copy_from_slice(&index_bytes[..copy_length]);
    BlockHash::from_byte_array(bytes)
}

/// Build miner address strings from the well-known test pubkeys.
fn build_miner_addresses() -> Vec<String> {
    MINER_PUBKEYS
        .iter()
        .map(|pubkey_hex| address_from_pubkey(pubkey_hex))
        .collect()
}

/// Build a PplnsWindow pre-filled with confirmed shares and uncles.
///
/// Creates `share_count` confirmed entries with every `UNCLE_INTERVAL`th
/// entry referencing one uncle, giving roughly 10% uncle ratio. The tip (the
/// front entry) is `tip_hash`.
#[allow(clippy::type_complexity)] // tuples mirror populate_for_benchmark's signature
fn build_benchmark_window(share_count: usize, tip_hash: BlockHash) -> PplnsWindow {
    let miner_addresses = build_miner_addresses();
    let miner_count = miner_addresses.len();

    let mut confirmed_shares: Vec<(BlockHash, String, u128, Vec<(String, u128)>)> =
        Vec::with_capacity(share_count);

    let mut uncle_counter: usize = 0;

    for share_index in 0..share_count {
        let miner_address = miner_addresses[share_index % miner_count].clone();
        let difficulty = BASE_DIFFICULTY + share_index as u128;
        let blockhash = if share_index == 0 {
            tip_hash
        } else {
            blockhash_from_index(share_index)
        };

        let uncle_data = if share_index % UNCLE_INTERVAL == 0 {
            let uncle_miner = miner_addresses[(uncle_counter + 2) % miner_count].clone();
            let uncle_difficulty = BASE_DIFFICULTY * 8 / 10;
            uncle_counter += 1;
            vec![(uncle_miner, uncle_difficulty)]
        } else {
            Vec::new()
        };

        confirmed_shares.push((blockhash, miner_address, difficulty, uncle_data));
    }

    eprintln!("  populated {} confirmed entries", confirmed_shares.len());

    let mut window = PplnsWindow::new(bitcoin::Network::Signet);
    window.populate_for_benchmark(confirmed_shares);
    window
}

/// Benchmark the full-window payout walk via the canonical anchored path.
///
/// Anchoring on the tip (the front entry) walks the entire window, matching
/// the work the producer and validator do per share. The anchor is in the
/// window, so the chain store handle is never dereferenced.
fn bench_get_distribution_from_start_hash(criterion: &mut Criterion) {
    let runtime = tokio::runtime::Runtime::new().expect("failed to build tokio runtime");
    let (chain_store_handle, _temp_dir) = runtime.block_on(setup_test_chain_store_handle(false));
    let tip = blockhash_from_index(0);
    let mut window = build_benchmark_window(TOTAL_CONFIRMED_SHARES, tip);

    criterion.bench_function("get_distribution_from_start_hash_full_window", |bencher| {
        bencher.iter(|| {
            black_box(
                window
                    .get_distribution_from_start_hash(tip, &chain_store_handle)
                    .expect("tip should be in window"),
            );
        });
    });
}

/// Store a genesis block and a chain of `depth` blocks on top of it.
///
/// Returns the genesis hash and the hash of the last block.
async fn store_off_confirmed_chain(
    chain_store_handle: &ChainStoreHandle,
    depth: usize,
) -> (BlockHash, BlockHash) {
    let genesis = TestShareBlockBuilder::new().build();
    let genesis_hash = genesis.block_hash();
    chain_store_handle
        .add_share_block(genesis)
        .await
        .expect("genesis should store");
    let mut parent_hash = genesis_hash;
    for nonce in 1..=depth as u32 {
        let block = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent_hash.to_string())
            .nonce(nonce)
            .build();
        parent_hash = block.block_hash();
        chain_store_handle
            .add_share_block_and_organise_header(block)
            .await
            .expect("block should store");
    }
    (genesis_hash, parent_hash)
}

/// Benchmark the payout walk from an anchor `OFF_CONFIRMED_DEPTH` blocks off
/// the confirmed chain: the cost of validating, or building a job on, a block
/// of a long side branch.
///
/// The window is full and its tip is the stored genesis block, so the walk
/// reads every branch header from the store and checks each parent against
/// the window before it reaches the confirmed tip.
fn bench_get_distribution_from_off_confirmed_anchor(criterion: &mut Criterion) {
    let runtime = tokio::runtime::Runtime::new().expect("failed to build tokio runtime");
    let (chain_store_handle, _temp_dir) = runtime.block_on(setup_test_chain_store_handle(true));
    let (genesis_hash, anchor) = runtime.block_on(store_off_confirmed_chain(
        &chain_store_handle,
        OFF_CONFIRMED_DEPTH,
    ));
    let mut window = build_benchmark_window(TOTAL_CONFIRMED_SHARES, genesis_hash);

    let mut group = criterion.benchmark_group("off_confirmed_anchor");
    group.sample_size(10);
    group.bench_function("get_distribution_from_start_hash_1500_deep", |bencher| {
        bencher.iter(|| {
            black_box(
                window
                    .get_distribution_from_start_hash(anchor, &chain_store_handle)
                    .expect("anchor should resolve to the confirmed tip"),
            );
        });
    });
    group.finish();
}

/// Benchmark the stale-key sweep that runs after eviction on every update.
fn bench_prune_unreferenced_keys(criterion: &mut Criterion) {
    let mut window = build_benchmark_window(TOTAL_CONFIRMED_SHARES, blockhash_from_index(0));

    criterion.bench_function("prune_unreferenced_keys_full_window", |bencher| {
        bencher.iter(|| {
            window.prune_unreferenced_keys_for_benchmark();
        });
    });
}

criterion_group!(
    benches,
    bench_get_distribution_from_start_hash,
    bench_get_distribution_from_off_confirmed_anchor,
    bench_prune_unreferenced_keys
);
criterion_main!(benches);
