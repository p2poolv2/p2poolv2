// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Multi-node sync scenarios with nodes that mine their own shares.
//!
//! Each node is a full node (`common::sim_node`), so these run only with the
//! `sim` feature, which stubs out proof of work. Every share has the same
//! difficulty, so the chain with more shares has more work.

use crate::common;
use crate::common::sim_node::{SimNode, wait_until};
use std::time::Duration;

/// How long nodes may take to agree on a tip.
const SYNC_TIMEOUT: Duration = Duration::from_secs(20);

/// Three connected nodes mining at the same time end on the same confirmed
/// chain, block for block, once one branch has more work.
///
/// Shares mined on the same parent at about the same moment become siblings,
/// so the run exercises forks at the tip and uncle references, and every node
/// must accept every other node's blocks and coinbase payouts. The nodes mine
/// in lockstep, so a round can end in a tie that each node holds on its own
/// sibling; real miners break such ties at random. Here node A breaks it by
/// mining two more shares, and the others must reorg onto its branch.
#[test_log::test(tokio::test)]
async fn test_nodes_mining_concurrently_converge() {
    let node_a_config = common::default_test_config()
        .with_listen_address("/ip4/127.0.0.1/tcp/6974".to_string())
        .with_max_requests_per_second(100)
        .with_api_port(3074);
    let node_b_config = common::default_test_config()
        .with_listen_address("/ip4/127.0.0.1/tcp/6975".to_string())
        .with_max_requests_per_second(100)
        .with_api_port(3075)
        .with_dial_peers(vec!["/ip4/127.0.0.1/tcp/6974".to_string()]);
    let node_c_config = common::default_test_config()
        .with_listen_address("/ip4/127.0.0.1/tcp/6976".to_string())
        .with_max_requests_per_second(100)
        .with_api_port(3076)
        .with_dial_peers(vec!["/ip4/127.0.0.1/tcp/6974".to_string()]);
    let mut node_a = SimNode::start(node_a_config, 1).await;
    let mut node_b = SimNode::start(node_b_config, 2).await;
    let mut node_c = SimNode::start(node_c_config, 3).await;
    assert!(
        node_a.wait_for_peers(2, SYNC_TIMEOUT).await,
        "B and C did not both connect to A"
    );

    tokio::join!(
        node_a.mine_shares(6),
        node_b.mine_shares(6),
        node_c.mine_shares(6)
    );
    //* Break any tie left by the lockstep rounds.
    node_a.mine_shares(2).await;

    assert!(
        wait_until(SYNC_TIMEOUT, || {
            let tip = node_a.confirmed_tip();
            node_b.confirmed_tip() == tip && node_c.confirmed_tip() == tip
        })
        .await,
        "nodes did not converge on one tip: A {} at {}, B {} at {}, C {} at {}",
        node_a.confirmed_tip(),
        node_a.confirmed_height(),
        node_b.confirmed_tip(),
        node_b.confirmed_height(),
        node_c.confirmed_tip(),
        node_c.confirmed_height()
    );
    let height = node_a.confirmed_height();
    let chain_a = node_a
        .chain_store_handle
        .get_confirmed_headers_in_range(0, height)
        .unwrap();
    let chain_b = node_b
        .chain_store_handle
        .get_confirmed_headers_in_range(0, height)
        .unwrap();
    let chain_c = node_c
        .chain_store_handle
        .get_confirmed_headers_in_range(0, height)
        .unwrap();
    let hashes_a: Vec<_> = chain_a.iter().map(|entry| entry.blockhash).collect();
    let hashes_b: Vec<_> = chain_b.iter().map(|entry| entry.blockhash).collect();
    let hashes_c: Vec<_> = chain_c.iter().map(|entry| entry.blockhash).collect();
    assert_eq!(hashes_a, hashes_b, "A and B confirmed different chains");
    assert_eq!(hashes_a, hashes_c, "A and C confirmed different chains");
    //* The concurrent rounds forked at the tip, and the winning chain picked
    //* up the losing siblings as uncles.
    let uncles_referenced: usize = chain_a.iter().map(|entry| entry.header.uncles.len()).sum();
    assert!(
        uncles_referenced > 0,
        "concurrent mining produced no uncles"
    );

    node_a.shutdown().await;
    node_b.shutdown().await;
    node_c.shutdown().await;
}

/// Two nodes that each extended their own chain while apart settle on the
/// heavier one when they connect, and the node that lost then mines on the
/// winner.
///
/// A mines 3 shares alone and B mines 5 alone. When A dials B, both reorg onto
/// B's chain; A's next share must build on B's tip and be accepted by B.
#[test_log::test(tokio::test)]
async fn test_partition_heal_with_both_sides_extended_converges() {
    let node_a_alone_config = common::default_test_config()
        .with_listen_address("/ip4/127.0.0.1/tcp/6977".to_string())
        .with_max_requests_per_second(100)
        .with_api_port(3077);
    let node_b_config = common::default_test_config()
        .with_listen_address("/ip4/127.0.0.1/tcp/6978".to_string())
        .with_max_requests_per_second(100)
        .with_api_port(3078);
    let mut node_a = SimNode::start(node_a_alone_config, 1).await;
    let mut node_b = SimNode::start(node_b_config, 2).await;

    //* Each side extends its own chain while partitioned.
    node_a.mine_shares(3).await;
    let b_tip = node_b.mine_shares(5).await;

    //* The partition heals.
    //* Only A dials. An ephemeral port avoids reusing the previous run's
    //* TCP connection to B while it is still in TIME_WAIT.
    let node_a_joined_config = common::default_test_config()
        .with_listen_address("/ip4/127.0.0.1/tcp/0".to_string())
        .with_max_requests_per_second(100)
        .with_api_port(3079)
        .with_dial_peers(vec!["/ip4/127.0.0.1/tcp/6978".to_string()]);
    node_a.restart(node_a_joined_config).await;
    assert!(
        wait_until(SYNC_TIMEOUT, || node_a.confirmed_tip() == b_tip).await,
        "A did not reorg onto B's heavier chain"
    );
    assert_eq!(
        node_b.confirmed_tip(),
        b_tip,
        "B must keep its heavier chain"
    );

    //* A now mines on the winning chain, and B accepts it.
    let a_share = node_a.mine_share().await;
    let a_share_parent = node_a
        .chain_store_handle
        .get_share_header(&a_share)
        .unwrap()
        .prev_share_blockhash;
    assert_eq!(a_share_parent, b_tip, "A must build on B's tip");
    assert!(
        wait_until(SYNC_TIMEOUT, || node_b.confirmed_tip() == a_share).await,
        "B did not accept A's share on the shared chain"
    );

    node_a.shutdown().await;
    node_b.shutdown().await;
}

/// A node that joins while the network keeps mining catches up to the moving
/// tip, then mines a share its peer accepts.
#[test_log::test(tokio::test)]
async fn test_late_joiner_catches_moving_tip_and_mines() {
    let node_b_config = common::default_test_config()
        .with_listen_address("/ip4/127.0.0.1/tcp/6980".to_string())
        .with_max_requests_per_second(100)
        .with_api_port(3080);
    let node_c_config = common::default_test_config()
        .with_listen_address("/ip4/127.0.0.1/tcp/6981".to_string())
        .with_max_requests_per_second(100)
        .with_api_port(3081)
        .with_dial_peers(vec!["/ip4/127.0.0.1/tcp/6980".to_string()]);
    let mut node_b = SimNode::start(node_b_config, 1).await;
    node_b.mine_shares(8).await;

    //* C joins, and B keeps mining while C syncs.
    let mut node_c = SimNode::start(node_c_config, 2).await;
    assert!(
        node_b.wait_for_peers(1, SYNC_TIMEOUT).await,
        "C did not connect to B"
    );
    let b_tip = node_b.mine_shares(3).await;
    assert!(
        wait_until(SYNC_TIMEOUT, || node_c.confirmed_tip() == b_tip).await,
        "C did not catch up to B's moving tip"
    );

    //* Once caught up, C's share is accepted by B.
    let c_share = node_c.mine_share().await;
    assert!(
        wait_until(SYNC_TIMEOUT, || node_b.confirmed_tip() == c_share).await,
        "B did not accept the late joiner's share"
    );

    node_b.shutdown().await;
    node_c.shutdown().await;
}

/// A node restarted on its own store resumes syncing from what it already
/// holds and reaches its peer's tip.
///
/// C syncs B's first 5 shares and stops. B mines 4 more. C restarts on the
/// same store and must catch up to height 9.
#[test_log::test(tokio::test)]
async fn test_restarted_node_resumes_sync_from_its_store() {
    let node_b_config = common::default_test_config()
        .with_listen_address("/ip4/127.0.0.1/tcp/6982".to_string())
        .with_max_requests_per_second(100)
        .with_api_port(3082);
    let node_c_config = common::default_test_config()
        .with_listen_address("/ip4/127.0.0.1/tcp/6983".to_string())
        .with_max_requests_per_second(100)
        .with_api_port(3083)
        .with_dial_peers(vec!["/ip4/127.0.0.1/tcp/6982".to_string()]);
    let mut node_b = SimNode::start(node_b_config, 1).await;
    let first_tip = node_b.mine_shares(5).await;

    let mut node_c = SimNode::start(node_c_config, 2).await;
    assert!(
        wait_until(SYNC_TIMEOUT, || node_c.confirmed_tip() == first_tip).await,
        "C did not sync B's first shares"
    );

    //* C stops; B mines on without it.
    node_c.shutdown().await;
    let second_tip = node_b.mine_shares(4).await;

    //* C restarts on the same store and resumes.
    let node_c_restarted_config = common::default_test_config()
        .with_listen_address("/ip4/127.0.0.1/tcp/6984".to_string())
        .with_max_requests_per_second(100)
        .with_api_port(3084)
        .with_dial_peers(vec!["/ip4/127.0.0.1/tcp/6982".to_string()]);
    node_c.restart(node_c_restarted_config).await;
    assert!(
        wait_until(SYNC_TIMEOUT, || node_c.confirmed_tip() == second_tip).await,
        "C did not resume syncing after its restart"
    );
    assert_eq!(node_c.confirmed_height(), 9);

    node_b.shutdown().await;
    node_c.shutdown().await;
}
