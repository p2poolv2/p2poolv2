// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration tests for a competing branch spreading across nodes.
//!
//! Each node is a full node mining its own shares (`common::sim_node`), so
//! these run only with the `sim` feature, which stubs out proof of work. A
//! node that mines alone and then dials a peer stands in for a partition that
//! heals. Every share has the same difficulty, so the branch with more shares
//! has more work.

use crate::common;
use crate::common::sim_node::{SimNode, wait_until};
use std::time::Duration;

/// How long a branch may take to spread to a peer.
const SYNC_TIMEOUT: Duration = Duration::from_secs(20);

/// A branch mined by a node on its own, heavier than the chain its peers are
/// on, reaches every node once that node joins, including nodes it does not
/// connect to directly.
///
/// B mines X1..X3 and C follows it. A mines Y1..Y5 alone, then dials B. B
/// syncs Y and reorgs onto it, and relays it to C.
#[test_log::test(tokio::test)]
async fn test_heavier_branch_from_rejoining_node_reaches_all_peers() {
    let node_b_config = common::default_test_config()
        .with_listen_address("/ip4/127.0.0.1/tcp/6940".to_string())
        .with_max_requests_per_second(100)
        .with_api_port(3040);
    let node_c_config = common::default_test_config()
        .with_listen_address("/ip4/127.0.0.1/tcp/6941".to_string())
        .with_max_requests_per_second(100)
        .with_api_port(3041)
        .with_dial_peers(vec!["/ip4/127.0.0.1/tcp/6940".to_string()]);
    let mut node_b = SimNode::start(node_b_config, 1).await;
    let mut node_c = SimNode::start(node_c_config, 2).await;
    assert!(
        node_b.wait_for_peers(1, SYNC_TIMEOUT).await,
        "C did not connect to B"
    );

    //* B mines X; C follows it by relay.
    let x_tip = node_b.mine_shares(3).await;
    assert!(
        wait_until(SYNC_TIMEOUT, || node_c.confirmed_tip() == x_tip).await,
        "C did not follow B's chain"
    );

    //* A mines a heavier branch Y on its own, then joins through B.
    let node_a_alone_config = common::default_test_config()
        .with_listen_address("/ip4/127.0.0.1/tcp/6942".to_string())
        .with_max_requests_per_second(100)
        .with_api_port(3042);
    let mut node_a = SimNode::start(node_a_alone_config, 3).await;
    let y_tip = node_a.mine_shares(5).await;
    let node_a_joined_config = common::default_test_config()
        .with_listen_address("/ip4/127.0.0.1/tcp/6943".to_string())
        .with_max_requests_per_second(100)
        .with_api_port(3043)
        .with_dial_peers(vec!["/ip4/127.0.0.1/tcp/6940".to_string()]);
    node_a.restart(node_a_joined_config).await;

    //* B reorgs onto Y, and C, which never connects to A, gets it from B.
    assert!(
        wait_until(SYNC_TIMEOUT, || node_b.confirmed_tip() == y_tip).await,
        "B did not reorg onto A's heavier branch"
    );
    assert!(
        wait_until(SYNC_TIMEOUT, || node_c.confirmed_tip() == y_tip).await,
        "C did not receive the branch B reorged onto"
    );

    node_a.shutdown().await;
    node_b.shutdown().await;
    node_c.shutdown().await;
}
