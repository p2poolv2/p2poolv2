// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use p2poolv2_lib::test_utils::{build_confirmed_test_chain, setup_test_chain_store_handle};
use serde_json::Value;
use std::process::Command;

#[tokio::test]
async fn offline_info_reports_the_confirmed_chain() {
    let (chain_store_handle, directory) = setup_test_chain_store_handle(true).await;
    let blocks = build_confirmed_test_chain(&chain_store_handle, 1).await;
    drop(chain_store_handle);

    let output = Command::new(env!("CARGO_BIN_EXE_p2poolv2_cli"))
        .env_remove("P2POOL_CONFIG")
        .arg("--db-path")
        .arg(directory.path())
        .arg("info")
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let info: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(info["chain_tip_height"], 1);
    let tip = blocks[1].block_hash().to_string();
    assert_eq!(info["chain_tip_blockhash"], tip);
    let genesis = blocks[0].block_hash().to_string();
    assert_eq!(info["genesis_blockhash"], genesis);
}
