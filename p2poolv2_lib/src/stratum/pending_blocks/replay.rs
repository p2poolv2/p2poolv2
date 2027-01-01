// SPDX-FileCopyrightText: 2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Retry outstanding local Bitcoin submissions when Stratum starts.

use super::{BlockSubmission, directory, retry_seconds, submit_block, update};
use crate::store::Store;
use bitcoin::consensus::deserialize;
use bitcoin::{Block, Weight};
use bitcoindrpc::BitcoindRpcClient;
use futures::future::ready;
use futures::{StreamExt, stream};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::task::{JoinSet, spawn_blocking};
use tokio::time::sleep;
use tracing::{error, info};

/// Core adds the zero witness reserved value when receiving a stripped
/// Stratum coinbase. Check that form but replay the original bytes.
fn valid_witness(block: &mut Block) -> bool {
    if block.check_witness_commitment() {
        return true;
    }
    let Some(coinbase) = block.txdata.first_mut().filter(|tx| tx.is_coinbase()) else {
        return false;
    };
    if !coinbase.input[0].witness.is_empty() {
        return false;
    }
    coinbase.input[0].witness.push([0; 32]);
    let valid = block.check_witness_commitment();
    block.txdata[0].input[0].witness.clear();
    valid
}

/// Bound the read and verify the filename, transaction tree and witness
/// before sending anything from disk to the configured Bitcoin node.
fn load(path: &Path) -> io::Result<Block> {
    let limit = Weight::MAX_BLOCK.to_wu();
    let metadata = path.symlink_metadata()?;
    if !metadata.is_file() || metadata.len() > limit {
        return Err(io::Error::other("invalid Bitcoin block recovery file"));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != metadata.len() {
        return Err(io::Error::other("Bitcoin block file changed during read"));
    }
    let mut block: Block = deserialize(&bytes).map_err(io::Error::other)?;
    if path.with_file_name(format!("{}.block", block.block_hash())) != path
        || block.weight() > Weight::MAX_BLOCK
        || !block.check_merkle_root()
        || !valid_witness(&mut block)
    {
        return Err(io::Error::other("Bitcoin block failed integrity checks"));
    }
    Ok(block)
}

/// Capture the previous run's pending files before accepting miners.
/// Never treat a temporary or rejected file as a pending submission.
fn pending(directory: &Path) -> io::Result<Vec<PathBuf>> {
    let metadata = match directory.symlink_metadata() {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        result => result?,
    };
    if !metadata.is_dir() {
        return Err(io::Error::other("invalid Bitcoin recovery directory"));
    }
    let mut paths = Vec::new();
    for entry in fs::read_dir(directory)? {
        match entry {
            Ok(entry) => {
                let path = entry.path();
                if path
                    .extension()
                    .is_some_and(|extension| extension == "block")
                {
                    paths.push(path);
                }
            }
            Err(error) => error!("Cannot list Bitcoin recovery entry: {error}"),
        }
    }
    Ok(paths)
}

/// Return the path only if Core needs another attempt. Drop the block
/// before waiting so a large backlog does not keep every body in memory.
async fn replay(path: PathBuf, client: &BitcoindRpcClient) -> Option<PathBuf> {
    let source = path.clone();
    let loaded = spawn_blocking(move || load(&source)).await;
    match loaded.map_err(io::Error::other).and_then(|result| result) {
        Ok(block) => {
            info!("Recovering Bitcoin block {}", block.block_hash());
            let outcome = submit_block(&block, client).await;
            if outcome == BlockSubmission::Retry {
                return Some(path);
            }
            update(path, outcome).await;
        }
        Err(error) => error!("Cannot recover {}: {error}", path.display()),
    }
    None
}

/// Give every file a turn before retrying any of them. An earlier
/// submission may depend on a parent later in the directory.
async fn replay_round(paths: Vec<PathBuf>, client: &BitcoindRpcClient) -> Vec<PathBuf> {
    stream::iter(paths)
        .map(|path| replay(path, client))
        .buffer_unordered(2)
        .filter_map(ready)
        .collect()
        .await
}

/// Start recovery independently of share sync. Bound concurrent block
/// reads and submissions and cancel outstanding work with the server.
pub(in crate::stratum) async fn resume(store: &Store, client: BitcoindRpcClient) -> JoinSet<()> {
    let mut workers = JoinSet::new();
    let location = directory(store);
    let listing = spawn_blocking(move || pending(&location?)).await;
    match listing.map_err(io::Error::other).and_then(|result| result) {
        Ok(mut paths) if !paths.is_empty() => {
            workers.spawn(async move {
                for delay in retry_seconds() {
                    paths = replay_round(paths, &client).await;
                    if paths.is_empty() {
                        return;
                    }
                    sleep(Duration::from_secs(delay)).await;
                }
            });
        }
        Ok(_) => {}
        Err(error) => error!("Cannot scan for pending Bitcoin blocks: {error}"),
    }
    workers
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shares::witness_commitment::WitnessCommitment;
    use crate::stratum::pending_blocks::save;
    use crate::test_utils::{genesis_for_tests, setup_test_chain_store_handle};
    use bitcoin::blockdata::constants::genesis_block;
    use bitcoin::{Amount, Network};
    use serde_json::{Value, json};
    use tempfile::tempdir;
    use tokio::time::timeout;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn startup_tries_every_file_before_retrying_missing_parents() {
        let (chain, _temp_dir) = setup_test_chain_store_handle(true).await;
        chain
            .init_or_setup_genesis(genesis_for_tests())
            .await
            .unwrap();
        let store = chain.store_handle().store();
        let location = directory(store).unwrap();
        let mut block = genesis_block(Network::Regtest);
        save(&location, &block).unwrap();
        block.header.nonce += 1;
        save(&location, &block).unwrap();
        block.header.nonce += 1;
        save(&location, &block).unwrap();

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "result": "prev-blk-not-found", "error": null, "id": 1
            })))
            .up_to_n_times(2)
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "result": null, "error": null, "id": 1
            })))
            .expect(3)
            .mount(&server)
            .await;

        let client = BitcoindRpcClient::new(&server.uri(), "test", "test").unwrap();
        let recovery = resume(store, client).await;
        timeout(Duration::from_secs(10), recovery.join_all())
            .await
            .unwrap();
        assert!(pending(&location).unwrap().is_empty());

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 5);
        let first = requests[0].body_json::<Value>().unwrap();
        let second = requests[1].body_json::<Value>().unwrap();
        let third = requests[2].body_json::<Value>().unwrap();
        assert_ne!(first["params"], second["params"]);
        assert_ne!(first["params"], third["params"]);
        assert_ne!(second["params"], third["params"]);
    }

    #[test]
    fn only_complete_pending_files_are_recovered() {
        let directory = tempdir().unwrap();
        let block = genesis_block(Network::Regtest);
        let path = save(directory.path(), &block).unwrap();
        fs::copy(&path, path.with_extension("rejected")).unwrap();
        fs::copy(&path, path.with_extension("part")).unwrap();

        assert_eq!(pending(directory.path()).unwrap(), vec![path.clone()]);
        assert_eq!(load(&path).unwrap(), block);
    }

    #[test]
    fn verifying_a_stripped_coinbase_preserves_the_request_bytes() {
        let directory = tempdir().unwrap();
        let mut block = genesis_block(Network::Regtest);
        let commitment = WitnessCommitment::from_hex(
            "6a24aa21a9ede2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf9",
        )
        .unwrap();
        block.txdata[0].output[0].script_pubkey = commitment.to_script_buf();
        block.header.merkle_root = block.compute_merkle_root().unwrap();
        assert!(!block.check_witness_commitment());
        let path = save(directory.path(), &block).unwrap();
        assert_eq!(load(&path).unwrap(), block);
    }

    #[test]
    fn changed_transaction_fails_integrity_checks() {
        let directory = tempdir().unwrap();
        let mut block = genesis_block(Network::Regtest);
        block.txdata[0].output[0].value = Amount::ZERO;
        let path = save(directory.path(), &block).unwrap();
        assert!(load(&path).is_err());
        assert!(path.exists());
    }

    #[test]
    fn wrong_block_filename_is_refused() {
        let directory = tempdir().unwrap();
        let path = save(directory.path(), &genesis_block(Network::Regtest)).unwrap();
        let other = directory.path().join("other.block");
        fs::rename(path, &other).unwrap();
        assert!(load(&other).is_err());
    }
}
