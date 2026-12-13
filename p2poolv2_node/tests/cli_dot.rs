// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use p2poolv2_lib::test_utils::{build_confirmed_test_chain, setup_test_chain_store_handle};
use std::process::Command;

#[tokio::test]
async fn shares_dot_accepts_db_path_on_either_side_of_the_command() {
    let (chain_store_handle, directory) = setup_test_chain_store_handle(true).await;
    build_confirmed_test_chain(&chain_store_handle, 1).await;
    drop(chain_store_handle);

    let before = Command::new(env!("CARGO_BIN_EXE_p2poolv2_cli"))
        .env_remove("P2POOL_CONFIG")
        .arg("--db-path")
        .arg(directory.path())
        .args(["shares", "--dot"])
        .output()
        .unwrap();
    assert!(before.status.success(), "{before:?}");
    assert!(before.stdout.starts_with(b"digraph confirmed_shares {"));

    let after = Command::new(env!("CARGO_BIN_EXE_p2poolv2_cli"))
        .env_remove("P2POOL_CONFIG")
        .args(["shares", "--dot", "--db-path"])
        .arg(directory.path())
        .output()
        .unwrap();
    assert!(after.status.success(), "{after:?}");
    assert_eq!(after.stdout, before.stdout);
}

#[test]
fn shares_dot_requires_database_path() {
    let output = Command::new(env!("CARGO_BIN_EXE_p2poolv2_cli"))
        .env_remove("P2POOL_CONFIG")
        .args(["shares", "--dot"])
        .output()
        .unwrap();

    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("--dot requires --db-path"), "{error}");
}

#[test]
fn candidates_dot_requires_database_path() {
    let output = Command::new(env!("CARGO_BIN_EXE_p2poolv2_cli"))
        .env_remove("P2POOL_CONFIG")
        .args(["candidates", "--dot"])
        .output()
        .unwrap();

    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("--dot requires --db-path"), "{error}");
}

#[test]
fn dag_dot_requires_database_path() {
    let output = Command::new(env!("CARGO_BIN_EXE_p2poolv2_cli"))
        .env_remove("P2POOL_CONFIG")
        .args(["dag", "--dot"])
        .output()
        .unwrap();

    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("--dot requires --db-path"), "{error}");
}
