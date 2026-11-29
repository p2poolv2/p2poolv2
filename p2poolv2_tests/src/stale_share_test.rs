// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration test for found shares that can never be uncles.
//!
//! A node mining its own shares (`common::sim_node`) stands in for a pool with
//! a stuck miner: a job is kept while the node mines on, and a share found on
//! it later is handed to the node as stratum would. Runs only with the `sim`
//! feature, which stubs out proof of work.

use crate::common;
use crate::common::sim_node::{SimNode, wait_until};
use std::time::Duration;

/// How long a found share may take to be stored.
const STORE_TIMEOUT: Duration = Duration::from_secs(10);

/// A share found on a job whose base is more than `MAX_UNCLES_DEPTH` (3)
/// below the mining base is dropped before it reaches the share chain and
/// counted; one whose base is exactly 3 below is still stored, as an uncle
/// candidate.
///
/// Jobs are kept on bases at heights 2 and 3, then the node mines on to 6.
#[test_log::test(tokio::test)]
async fn test_share_beyond_uncle_depth_is_dropped_and_counted() {
    let config = common::default_test_config()
        .with_listen_address("/ip4/127.0.0.1/tcp/6960".to_string())
        .with_max_requests_per_second(100)
        .with_api_port(3060);
    let mut node = SimNode::start(config, 1).await;

    //* A stuck miner's job on base 2, and a slow miner's job on base 3.
    node.mine_shares(2).await;
    let stale_job = node.prepare_job().await;
    node.mine_shares(1).await;
    let late_job = node.prepare_job().await;
    let tip = node.mine_shares(3).await;
    assert_eq!(node.confirmed_height(), 6);

    //* The stale share would sit at height 3, the late one at height 4.
    node.emit_share(&stale_job).await;
    node.emit_share(&late_job).await;

    //* Found shares are handled in order: once the late share is stored, the
    //* stale one has been handled too.
    assert!(
        wait_until(STORE_TIMEOUT, || node
            .chain_store_handle
            .get_blockhashes_for_height(4)
            .len()
            == 2)
        .await,
        "a share 3 below the mining base must be stored"
    );
    assert_eq!(
        node.chain_store_handle.get_blockhashes_for_height(3).len(),
        1,
        "a share 4 below the mining base must not be stored"
    );
    assert_eq!(node.stale_shares_dropped().await, 1);
    assert_eq!(node.confirmed_tip(), tip, "neither share changes the tip");

    node.shutdown().await;
}
