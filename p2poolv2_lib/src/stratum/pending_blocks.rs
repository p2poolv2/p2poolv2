// SPDX-FileCopyrightText: 2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Recovery copies for locally found Bitcoin blocks, independent of share accounting.

mod replay;

use super::message_handlers::submit::{BlockSubmission, submit_block};
use super::server::StratumContext;
use crate::store::Store;
use bitcoin::Block;
use bitcoin::consensus::serialize;
use bitcoindrpc::BitcoindRpcClient;
pub(super) use replay::resume;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::task::spawn_blocking;
use tokio::time::sleep;
use tracing::error;

/// Scope files to the share genesis. Address formats alone do not
/// distinguish testnet4 and testnet5.
fn directory(store: &Store) -> io::Result<PathBuf> {
    let genesis = store
        .get_genesis_blockhash()
        .ok_or_else(|| io::Error::other("no share genesis for Bitcoin block recovery"))?;
    Ok(store.directory().join(format!("pending-bitcoin-{genesis}")))
}

/// Publish only complete blocks. The file contains the exact consensus
/// serialization accepted by Bitcoin Core, with no credentials or RPC envelope.
fn save(directory: &Path, block: &Block) -> io::Result<PathBuf> {
    if !directory.is_dir() {
        fs::create_dir_all(directory)?;
        #[cfg(unix)]
        if let Some(parent) = directory.parent() {
            File::open(parent)?.sync_all()?;
        }
    }
    let path = directory.join(format!("{}.block", block.block_hash()));
    let temporary = path.with_extension("part");
    let mut file = File::create_new(&temporary)?;
    file.write_all(&serialize(block))?;
    file.sync_all()?;
    drop(file);
    fs::rename(temporary, &path)?;
    #[cfg(unix)]
    File::open(directory)?.sync_all()?;
    Ok(path)
}

/// Clear an acknowledged block and set aside a definite rejection for
/// inspection. Leave unresolved submissions available for recovery.
fn finish(path: &Path, outcome: BlockSubmission) -> io::Result<()> {
    match outcome {
        BlockSubmission::Accepted => fs::remove_file(path),
        BlockSubmission::Rejected => fs::rename(path, path.with_extension("rejected")),
        BlockSubmission::Retry | BlockSubmission::Unresolved => Ok(()),
    }
}

/// A burst of fast retries may not outlast a Bitcoin node restart.
/// Keep the slower attempts off the miner's request path.
const RETRY_SECONDS: &[u64] = &[1, 2, 4, 8, 15, 30, 60];

async fn retry(
    block: &Block,
    client: &BitcoindRpcClient,
    mut outcome: BlockSubmission,
    delays: &[u64],
) -> BlockSubmission {
    for &delay in delays {
        if outcome != BlockSubmission::Retry {
            return outcome;
        }
        sleep(Duration::from_secs(delay)).await;
        outcome = submit_block(block, client).await;
    }
    outcome
}

/// Resolve the saved file after Core has replied or retries have ended.
async fn update(path: PathBuf, outcome: BlockSubmission) {
    if matches!(
        outcome,
        BlockSubmission::Retry | BlockSubmission::Unresolved
    ) {
        error!(
            "No Bitcoin submission verdict, retaining {}",
            path.display()
        );
        return;
    }
    let result = spawn_blocking(move || finish(&path, outcome)).await;
    if let Err(error) = result.map_err(io::Error::other).and_then(|result| result) {
        error!("Cannot update Bitcoin block recovery file: {error}");
    }
}

/// Start saving on the blocking pool without waiting on disk before
/// submitting the block or acknowledging the miner.
pub(super) async fn submit(block: Block, context: &StratumContext) {
    let block = Arc::new(block);
    let candidate = Arc::clone(&block);
    let store = Arc::clone(context.chain_store_handle.store_handle().store());
    let saving = spawn_blocking(move || save(&directory(&store)?, &candidate));
    let outcome = submit_block(&block, &context.bitcoindrpc_client).await;

    let client = context.bitcoindrpc_client.clone();
    tokio::spawn(async move {
        let saved = async {
            match saving.await {
                Ok(Ok(path)) => Some(path),
                Ok(Err(error)) => {
                    error!("Cannot save Bitcoin block {}: {error}", block.block_hash());
                    None
                }
                Err(error) => {
                    error!("Bitcoin block save task failed: {error}");
                    None
                }
            }
        };
        let (path, verdict) = tokio::join!(saved, retry(&block, &client, outcome, RETRY_SECONDS));
        if let Some(path) = path {
            update(path, verdict).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::Network;
    use bitcoin::blockdata::constants::genesis_block;
    use serde_json::json;
    use tempfile::tempdir;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn temporary_rejection_when_core_lacks_the_parent() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "result": "prev-blk-not-found", "error": null, "id": 1
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = BitcoindRpcClient::new(&server.uri(), "test", "test").unwrap();
        let block = genesis_block(Network::Regtest);
        assert_eq!(submit_block(&block, &client).await, BlockSubmission::Retry);
    }

    #[tokio::test]
    async fn temporary_rejection_when_cores_clock_is_behind() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "result": "time-too-new", "error": null, "id": 1
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = BitcoindRpcClient::new(&server.uri(), "test", "test").unwrap();
        let block = genesis_block(Network::Regtest);
        assert_eq!(submit_block(&block, &client).await, BlockSubmission::Retry);
    }

    #[tokio::test]
    async fn permanent_rejection_never_gets_a_background_retry() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "result": "high-hash", "error": null, "id": 1
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = BitcoindRpcClient::new(&server.uri(), "test", "test").unwrap();
        let block = genesis_block(Network::Regtest);
        assert_eq!(
            submit_block(&block, &client).await,
            BlockSubmission::Rejected
        );
    }

    #[tokio::test]
    async fn retry_stops_when_core_recognises_the_block() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "result": "duplicate", "error": null, "id": 1
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = BitcoindRpcClient::new(&server.uri(), "test", "test").unwrap();
        let block = genesis_block(Network::Regtest);
        let outcome = retry(&block, &client, BlockSubmission::Retry, &[0, 0]).await;
        assert_eq!(outcome, BlockSubmission::Accepted);
    }

    #[tokio::test]
    async fn persistent_inconclusive_reply_exhausts_the_schedule() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "result": "inconclusive", "error": null, "id": 1
            })))
            .expect(2)
            .mount(&server)
            .await;

        let client = BitcoindRpcClient::new(&server.uri(), "test", "test").unwrap();
        let block = genesis_block(Network::Regtest);
        let outcome = retry(&block, &client, BlockSubmission::Retry, &[0, 0]).await;
        assert_eq!(outcome, BlockSubmission::Retry);
    }

    #[test]
    fn failed_submission_keeps_exact_bytes_until_acknowledged() {
        let directory = tempdir().unwrap();
        let block = genesis_block(Network::Regtest);
        let path = save(directory.path(), &block).unwrap();

        finish(&path, BlockSubmission::Retry).unwrap();
        assert_eq!(fs::read(&path).unwrap(), serialize(&block));
        finish(&path, BlockSubmission::Accepted).unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn missing_verdict_keeps_the_file_for_a_later_restart() {
        let directory = tempdir().unwrap();
        let block = genesis_block(Network::Regtest);
        let path = save(directory.path(), &block).unwrap();

        finish(&path, BlockSubmission::Unresolved).unwrap();
        assert_eq!(fs::read(&path).unwrap(), serialize(&block));
    }

    #[test]
    fn rejection_is_retained_outside_the_retry_set() {
        let directory = tempdir().unwrap();
        let block = genesis_block(Network::Regtest);
        let path = save(directory.path(), &block).unwrap();

        finish(&path, BlockSubmission::Rejected).unwrap();
        assert!(!path.exists());
        assert_eq!(
            fs::read(path.with_extension("rejected")).unwrap(),
            serialize(&block)
        );
    }
}
