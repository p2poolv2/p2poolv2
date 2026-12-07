// SPDX-FileCopyrightText: 2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Integration tests for reading a wallet's chain identity from the real
//! Electrum server, running on a confirmed test share chain.

use bitcoin::hashes::Hash;
use bitcoin::hex::FromHex;
use bitcoin::{BlockHash, Network};
use p2poolv2_electrum::test_utils::{TestClient, build_current_test_chain, start_test_server};
use p2poolv2_lib::test_utils::setup_test_chain_store_handle;
use p2poolv2_wallet::ChainIdentity;
use p2poolv2_wallet::electrum::{ElectrumError, fetch_chain_identity};
use tokio::task::spawn_blocking;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn chain_identity_is_read_from_the_server_and_its_network_checked() {
    //* Serve a test share chain, genesis plus one confirmed share, from the real Electrum server.
    let (chain_store_handle, _store_dir) = setup_test_chain_store_handle(true).await;
    build_current_test_chain(&chain_store_handle, 1).await;
    let shutdown = CancellationToken::new();
    let (address, _server) = start_test_server(chain_store_handle, shutdown.clone()).await;
    let url = format!("tcp://{address}");

    //* Read the header the server serves at height 0, as raw bytes.
    let response = TestClient::connect(address)
        .await
        .call(r#"{"jsonrpc":"2.0","id":1,"method":"blockchain.block.header","params":[0]}"#)
        .await;
    let genesis_header = Vec::<u8>::from_hex(response["result"].as_str().unwrap()).unwrap();

    //* Reading the identity for signet, the server's network, returns signet and the hash a client computes for height 0.
    let signet_url = url.clone();
    let identity = spawn_blocking(move || fetch_chain_identity(&signet_url, Network::Signet))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        identity,
        ChainIdentity {
            network: Network::Signet,
            sharechain_genesis_hash: BlockHash::hash(&genesis_header),
        }
    );

    //* Reading it for testnet4 is refused with the server's actual network, then the server stops.
    let mismatch = spawn_blocking(move || fetch_chain_identity(&url, Network::Testnet4))
        .await
        .unwrap();
    assert!(matches!(
        mismatch,
        Err(ElectrumError::NetworkMismatch {
            expected: Network::Testnet4,
            actual: Network::Signet,
            ..
        })
    ));
    shutdown.cancel();
}
