// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::node::messages::{GetShareHeaders, ShareHeaderBatch};
use crate::node::organise_worker::{OrganiseEvent, OrganiseSender};
use crate::node::p2p_message_handlers::MAX_HEADERS_IN_RESPONSE;
use crate::node::p2p_message_handlers::senders::send_getheaders;
use crate::node::request_response_handler::block_fetcher::{BlockFetcherEvent, BlockFetcherHandle};
use crate::node::{SwarmSend, messages::Message};
#[cfg(test)]
#[mockall_double::double]
use crate::pool_difficulty::PoolDifficulty;
#[cfg(not(test))]
use crate::pool_difficulty::PoolDifficulty;
#[cfg(test)]
#[mockall_double::double]
use crate::shares::chain::chain_store_handle::ChainStoreHandle;
#[cfg(not(test))]
use crate::shares::chain::chain_store_handle::ChainStoreHandle;
use crate::shares::share_block::{
    MAX_POOL_TARGET, MIN_CUMULATIVE_CHAIN_WORK_MULTIPLIER, ShareHeader,
};
use crate::shares::validation::ShareValidator;
use crate::store::block_tx_metadata::BlockMetadata;
use crate::store::writer::StoreError;
use bitcoin::hashes::Hash;
use bitcoin::{BlockHash, CompactTarget, Target, Work};
use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fmt;
use tokio::sync::mpsc;
use tracing::{debug, error, warn};

/// Depth to go back when retrying getheaders after missing parents/uncles.
const DEEP_LOCATOR_DEPTH: u32 = 100;

/// Errors from share header batch validation. Retryable variants
/// indicate missing data that a deeper getheaders may resolve.
/// Non-retryable variants indicate invalid data from the peer.
/// Retryable variants carry the lowest anchor height so the retry
/// locator can start from that point minus a margin.
#[derive(Debug)]
enum HeaderSyncError {
    MissingExternalParents {
        missing: Vec<BlockHash>,
        lowest_anchor_height: u32,
    },
    MissingUncle {
        uncle_hash: BlockHash,
        lowest_anchor_height: u32,
    },
    MissingParentInBatch {
        header: BlockHash,
        parent: BlockHash,
        lowest_anchor_height: u32,
    },
    AsertMismatch {
        block_hash: BlockHash,
        declared: u32,
        expected: u32,
    },
    InsufficientWork,
    Other(Box<dyn Error + Send + Sync>),
}

impl HeaderSyncError {
    fn is_retryable(&self) -> bool {
        matches!(
            self,
            HeaderSyncError::MissingExternalParents { .. }
                | HeaderSyncError::MissingUncle { .. }
                | HeaderSyncError::MissingParentInBatch { .. }
        )
    }

    /// Returns the retry depth if this error is retryable.
    /// The depth is calculated so the locator starts 100 blocks
    /// before the lowest anchor height from the failed batch.
    fn retry_depth(&self, tip_height: u32) -> Option<u32> {
        let lowest_anchor_height = match self {
            HeaderSyncError::MissingExternalParents {
                lowest_anchor_height,
                ..
            } => *lowest_anchor_height,
            HeaderSyncError::MissingUncle {
                lowest_anchor_height,
                ..
            } => *lowest_anchor_height,
            HeaderSyncError::MissingParentInBatch {
                lowest_anchor_height,
                ..
            } => *lowest_anchor_height,
            _ => return None,
        };
        let target_height = lowest_anchor_height.saturating_sub(DEEP_LOCATOR_DEPTH);
        Some(tip_height.saturating_sub(target_height))
    }
}

impl fmt::Display for HeaderSyncError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HeaderSyncError::MissingExternalParents { missing, .. } => {
                write!(
                    formatter,
                    "External parent(s) not found in store: {missing:?}"
                )
            }
            HeaderSyncError::MissingUncle { uncle_hash, .. } => {
                write!(
                    formatter,
                    "Declared uncle {uncle_hash} not delivered in batch and not in store"
                )
            }
            HeaderSyncError::MissingParentInBatch { header, parent, .. } => {
                write!(
                    formatter,
                    "Header {header} has parent {parent} which is not in batch or store"
                )
            }
            HeaderSyncError::AsertMismatch {
                block_hash,
                declared,
                expected,
            } => {
                write!(
                    formatter,
                    "ASERT mismatch for {block_hash}: declared bits {declared:#010x}, expected {expected:#010x}"
                )
            }
            HeaderSyncError::InsufficientWork => {
                write!(formatter, "Cumulative chain work below minimum")
            }
            HeaderSyncError::Other(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for HeaderSyncError {}

impl From<Box<dyn Error + Send + Sync>> for HeaderSyncError {
    fn from(error: Box<dyn Error + Send + Sync>) -> Self {
        HeaderSyncError::Other(error)
    }
}

impl From<StoreError> for HeaderSyncError {
    fn from(error: StoreError) -> Self {
        HeaderSyncError::Other(error.into())
    }
}

impl From<crate::shares::validation::ValidationError> for HeaderSyncError {
    fn from(error: crate::shares::validation::ValidationError) -> Self {
        HeaderSyncError::Other(error.into())
    }
}

/// Handle ShareHeaders received from a peer.
///
/// The peer_id identifies the peer that sent the headers, allowing
/// follow-up requests to be directed back to the same peer.
///
/// Phase 1 -- Validate:
///   - Each header meets minimum pool difficulty (uncle count + target floor)
///   - Headers form a single chain with uncles correctly interleaved
///   - Each header's bits matches the ASERT-computed target from its parent
///   - Cumulative chain work exceeds minimum threshold
///
/// Phase 2 -- Organise:
///   - Before organising each header, validate its uncles (count, duplicates,
///     positions, reuse by an ancestor). Organising credits uncle work to chain
///     work, so this cannot wait for the body. Earlier headers in the batch are
///     already organised, so the check sees them.
///   - Store validated headers via organise_header (persists metadata for later
///     validate_with_pool_difficulty in validate_share_block)
///   - If any header changed the candidate chain, send one
///     `OrganiseEvent::CandidateChanged` so the organise worker confirms a
///     branch whose blocks are already BlockValid. Sent even when a later
///     header in the batch fails, since the earlier ones stay organised.
///
/// Then either request more headers or trigger block fetch.
#[allow(clippy::too_many_arguments)] // handler entry point: each parameter is a distinct collaborator, a params struct would only move the list
pub async fn handle_share_headers<C: Send + Sync>(
    peer_id: libp2p::PeerId,
    header_batch: ShareHeaderBatch,
    chain_store_handle: ChainStoreHandle,
    swarm_tx: mpsc::Sender<SwarmSend<C>>,
    block_fetcher_handle: BlockFetcherHandle,
    organise_tx: &OrganiseSender,
    share_validator: &(dyn ShareValidator + Send + Sync),
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let share_headers = header_batch.headers();
    debug!("Received {} ShareHeaders", share_headers.len());
    if !share_headers.is_empty() {
        let first = &share_headers[0];
        let last = share_headers.last().unwrap();
        debug!(
            "ShareHeaders batch: first={} (parent={}), last={} (parent={})",
            first.block_hash(),
            first.prev_share_blockhash,
            last.block_hash(),
            last.prev_share_blockhash,
        );
    }

    // No new headers, start fetching any block data for received headers
    if share_headers.is_empty() {
        return trigger_block_fetch(peer_id, &chain_store_handle, &block_fetcher_handle, None)
            .await;
    }

    // Phase 1: Validate the header chain in memory
    if let Err(sync_error) =
        validate_header_chain(&header_batch, &chain_store_handle, share_validator)
    {
        if sync_error.is_retryable() {
            // The depth is subtracted from build_locator's start height, which
            // is the candidate tip, so it must be measured against the same
            // base. Measuring it against the confirmed tip would anchor the
            // retry higher than intended -- a shallower locator, defeating a
            // retry whose purpose is to reach further back.
            let tip_height = chain_store_handle
                .get_candidate_tip_height()
                .ok()
                .flatten()
                .unwrap_or(0);
            let depth = sync_error.retry_depth(tip_height).unwrap_or(0);
            debug!(
                "Retryable header sync error, sending getheaders with depth {depth}: {sync_error}"
            );
            send_getheaders(peer_id, chain_store_handle, swarm_tx, depth).await?;
            return Ok(());
        }
        return Err(sync_error.into());
    }

    // Phase 2: Store each header's coinbase merkle branch, so headers held
    // without their bodies can be served on with the branch their proof needs,
    // then organise the validated headers into the candidate chain.
    chain_store_handle
        .add_header_template_merkle_branches(header_batch.blockhashes_with_branches())
        .await?;
    match organise_headers(peer_id, share_headers, &chain_store_handle, share_validator).await {
        Ok(candidate_changed) => {
            if candidate_changed {
                notify_candidate_changed(organise_tx);
            }
        }
        Err(stopped) => {
            if stopped.candidate_changed {
                notify_candidate_changed(organise_tx);
            }
            return Err(stopped.source);
        }
    }

    let first_blockhash = share_headers[0].block_hash();

    trigger_or_request(
        peer_id,
        share_headers,
        &first_blockhash,
        &chain_store_handle,
        &swarm_tx,
        &block_fetcher_handle,
    )
    .await
}

/// A header batch that stopped part way through organising.
///
/// The headers before the failing one stay organised, so the error carries
/// whether they changed the candidate chain.
struct OrganiseHeadersError {
    candidate_changed: bool,
    source: Box<dyn Error + Send + Sync>,
}

/// Validate each header's uncles, then organise it into the candidate chain.
///
/// Returns whether any header changed the candidate chain. A header with
/// invalid uncles, or a failed `organise_header`, stops the batch; the error
/// still reports whether the headers organised before it changed the
/// candidate chain.
async fn organise_headers(
    peer_id: libp2p::PeerId,
    share_headers: &[ShareHeader],
    chain_store_handle: &ChainStoreHandle,
    share_validator: &(dyn ShareValidator + Send + Sync),
) -> Result<bool, OrganiseHeadersError> {
    let mut candidate_changed = false;
    for header in share_headers {
        if let Err(error) = share_validator.validate_uncles(header, chain_store_handle) {
            error!(
                "Rejecting header {} from peer {peer_id}: {error}",
                header.block_hash()
            );
            return Err(OrganiseHeadersError {
                candidate_changed,
                source: error.into(),
            });
        }
        match chain_store_handle.organise_header(header.clone()).await {
            Ok(Some(_)) => candidate_changed = true,
            Ok(None) => {}
            Err(error) => {
                return Err(OrganiseHeadersError {
                    candidate_changed,
                    source: error.into(),
                });
            }
        }
    }
    Ok(candidate_changed)
}

/// Tell the organise worker the candidate chain changed.
///
/// Uses `try_send`: this runs on the response worker, which must not block on
/// the organise channel. A full channel only happens while blocks are flowing,
/// and promoting those runs `organise_block` anyway, so a dropped event delays
/// confirmation at most until the next block is organised.
fn notify_candidate_changed(organise_tx: &OrganiseSender) {
    if let Err(send_error) = organise_tx.try_send(OrganiseEvent::CandidateChanged) {
        debug!("Candidate change not sent to organise worker: {send_error}");
    }
}

/// Validate the received header batch as a connected DAG.
///
/// The batch contains a mix of main chain and uncle headers. Validation
/// checks that the batch forms a connected DAG (every header's parent is
/// either earlier in the batch or in the store), that every header is bound
/// to its proof of work by its coinbase proof and meets ASERT difficulty,
/// that every declared uncle is earlier in the batch or in the store, and
/// that cumulative work exceeds the minimum threshold.
fn validate_header_chain(
    header_batch: &ShareHeaderBatch,
    chain_store_handle: &ChainStoreHandle,
    share_validator: &(dyn ShareValidator + Send + Sync),
) -> Result<(), HeaderSyncError> {
    let share_headers = header_batch.headers();
    let pool_difficulty = share_validator.pool_difficulty();

    let anchors = find_chain_anchors(share_headers, chain_store_handle)?;
    let anchor_hashes: HashSet<BlockHash> = anchors.iter().map(|(hash, _)| *hash).collect();
    debug!("Found {} anchor(s) for header batch", anchors.len());

    let lowest_anchor_height = anchors
        .iter()
        .filter_map(|(_, metadata)| metadata.expected_height)
        .min()
        .unwrap_or(0);

    let best_anchor_work = anchors
        .iter()
        .map(|(_, metadata)| metadata.chain_work)
        .max()
        .unwrap_or(Work::from_hex("0x00").unwrap());

    let cumulative_chain_work = validate_dag_connectivity_and_difficulty(
        header_batch,
        share_validator,
        pool_difficulty,
        &anchor_hashes,
        chain_store_handle,
        lowest_anchor_height,
    )?;
    validate_cumulative_work(best_anchor_work, cumulative_chain_work)?;

    debug!(
        "Validated {} headers, cumulative chain work: {cumulative_chain_work}",
        share_headers.len(),
    );
    Ok(())
}

/// Get the blockhash's timestamp and height, checking the batch-local
/// cache first and falling back to the store. Store results are cached
/// for subsequent lookups within the same batch.
fn get_share_time_and_height(
    blockhash: &BlockHash,
    cache: &mut HashMap<BlockHash, (u32, u32)>,
    chain_store_handle: &ChainStoreHandle,
) -> Result<(u32, u32), Box<dyn Error + Send + Sync>> {
    if let Some(&cached) = cache.get(blockhash) {
        return Ok(cached);
    }
    let metadata = chain_store_handle.get_block_metadata(blockhash)?;
    let header = chain_store_handle.get_share_header(blockhash)?;
    let height = metadata
        .expected_height
        .ok_or_else(|| StoreError::Database(format!("No height found for {blockhash}")))?;
    let result = (header.time, height);
    cache.insert(*blockhash, result);
    Ok(result)
}

/// Validate that the batch forms a connected DAG with valid difficulty.
///
/// Every header's parent and every uncle it declares must be either
/// already processed in this batch or present in the store. Headers are
/// organised in batch order, and organising a header reads its uncles'
/// headers to add their work, so an uncle delivered after its nephew is
/// missing. Every header must pass minimum difficulty, its coinbase proof
/// against the batch's branch for it, and ASERT target validation.
///
/// Returns the cumulative work across all headers.
fn validate_dag_connectivity_and_difficulty(
    header_batch: &ShareHeaderBatch,
    share_validator: &(dyn ShareValidator + Send + Sync),
    pool_difficulty: &PoolDifficulty,
    anchor_hashes: &HashSet<BlockHash>,
    chain_store_handle: &ChainStoreHandle,
    lowest_anchor_height: u32,
) -> Result<Work, HeaderSyncError> {
    let share_headers = header_batch.headers();
    let mut known_hashes: HashSet<BlockHash> =
        HashSet::with_capacity(share_headers.len() + anchor_hashes.len());
    known_hashes.extend(anchor_hashes);

    let mut cumulative_work = Work::from_hex("0x00").unwrap();
    let mut time_height_cache: HashMap<BlockHash, (u32, u32)> =
        HashMap::with_capacity(share_headers.len() + 1);

    for (position, header) in share_headers.iter().enumerate() {
        share_validator.validate_header_on_arrival(header)?;
        share_validator.validate_coinbase_proof(header, header_batch.branch(position))?;

        let parent_hash = header.prev_share_blockhash;
        if !known_hashes.contains(&parent_hash)
            && chain_store_handle.get_block_metadata(&parent_hash).is_err()
        {
            return Err(HeaderSyncError::MissingParentInBatch {
                header: header.block_hash(),
                parent: parent_hash,
                lowest_anchor_height,
            });
        }

        let (parent_time, parent_height) =
            get_share_time_and_height(&parent_hash, &mut time_height_cache, chain_store_handle)?;

        let expected_bits = pool_difficulty.calculate_target_clamped(parent_time, parent_height);
        if header.bits != expected_bits {
            return Err(HeaderSyncError::AsertMismatch {
                block_hash: header.block_hash(),
                declared: header.bits.to_consensus(),
                expected: expected_bits.to_consensus(),
            });
        }

        let header_height = parent_height + 1;
        check_uncles_known(
            header,
            &known_hashes,
            chain_store_handle,
            lowest_anchor_height,
        )?;

        let header_hash = header.block_hash();
        time_height_cache.insert(header_hash, (header.time, header_height));
        known_hashes.insert(header_hash);
        cumulative_work = cumulative_work + header.get_work();
    }

    Ok(cumulative_work)
}

/// Verify every uncle declared by `header` is a header already processed
/// in this batch or is in the store. Catches phantom uncle references that
/// no peer ever sent, and uncles delivered after their nephew.
fn check_uncles_known(
    header: &ShareHeader,
    known_hashes: &HashSet<BlockHash>,
    chain_store_handle: &ChainStoreHandle,
    lowest_anchor_height: u32,
) -> Result<(), HeaderSyncError> {
    for uncle_hash in &header.uncles {
        if !known_hashes.contains(uncle_hash)
            && chain_store_handle.get_block_metadata(uncle_hash).is_err()
        {
            return Err(HeaderSyncError::MissingUncle {
                uncle_hash: *uncle_hash,
                lowest_anchor_height,
            });
        }
    }
    Ok(())
}

/// Find all chain anchors: external parents from the batch that exist
/// in our store.
///
/// Collects all `prev_share_blockhash` values that are NOT themselves
/// hashes of headers in this batch (i.e., external parents from the
/// store). With height-based batches, multiple blocks may have
/// external parents at the previous batch boundary on different
/// branches.
fn find_chain_anchors(
    share_headers: &[ShareHeader],
    chain_store_handle: &ChainStoreHandle,
) -> Result<Vec<(BlockHash, BlockMetadata)>, HeaderSyncError> {
    let batch_hashes: HashSet<BlockHash> = share_headers
        .iter()
        .map(|header| header.block_hash())
        .collect();

    let external_parents: Vec<BlockHash> = share_headers
        .iter()
        .map(|header| header.prev_share_blockhash)
        .filter(|parent| !batch_hashes.contains(parent))
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();

    let metadata_results = chain_store_handle
        .get_block_metadata_batch(&external_parents)
        .map_err(|error| HeaderSyncError::Other(Box::new(error)))?;

    if metadata_results.len() != external_parents.len() {
        let found: HashSet<BlockHash> = metadata_results.iter().map(|(hash, _)| *hash).collect();
        let missing: Vec<BlockHash> = external_parents
            .into_iter()
            .filter(|hash| !found.contains(hash))
            .collect();
        let lowest_anchor_height = metadata_results
            .iter()
            .filter_map(|(_, metadata)| metadata.expected_height)
            .min()
            .unwrap_or(0);
        return Err(HeaderSyncError::MissingExternalParents {
            missing,
            lowest_anchor_height,
        });
    }

    Ok(metadata_results)
}

/// Verify cumulative chain work exceeds the minimum threshold.
fn validate_cumulative_work(
    anchor_chain_work: Work,
    batch_chain_work: Work,
) -> Result<(), HeaderSyncError> {
    let single_share_work =
        Target::from_compact(CompactTarget::from_consensus(MAX_POOL_TARGET)).to_work();
    let zero_work = Work::from_hex("0x00").unwrap();
    let min_cumulative_work = (0..MIN_CUMULATIVE_CHAIN_WORK_MULTIPLIER)
        .fold(zero_work, |accumulated, _| accumulated + single_share_work);
    let candidate_work = anchor_chain_work + batch_chain_work;

    if candidate_work < min_cumulative_work {
        return Err(HeaderSyncError::InsufficientWork);
    }
    Ok(())
}

/// Either trigger block fetch or request next batch of headers.
async fn trigger_or_request<C: Send + Sync>(
    peer_id: libp2p::PeerId,
    share_headers: &[ShareHeader],
    first_blockhash: &BlockHash,
    chain_store_handle: &ChainStoreHandle,
    swarm_tx: &mpsc::Sender<SwarmSend<C>>,
    block_fetcher_handle: &BlockFetcherHandle,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    if share_headers.len() < MAX_HEADERS_IN_RESPONSE {
        let fork_height = chain_store_handle
            .find_fork_point_height(first_blockhash)
            .unwrap_or_else(|error| {
                warn!(
                    "Failed to find fork point for {}: {}",
                    first_blockhash, error
                );
                None
            });
        trigger_block_fetch(
            peer_id,
            chain_store_handle,
            block_fetcher_handle,
            fork_height,
        )
        .await
    } else {
        request_next_headers(peer_id, share_headers, swarm_tx).await
    }
}

/// Header sync is complete -- query for candidate blocks missing full
/// block data and send them to the block fetcher for download.
///
/// When `scan_start_height` is provided, the scan extends down to
/// that height so fork blocks at or below the confirmed tip are
/// included in the fetch request.
async fn trigger_block_fetch(
    peer_id: libp2p::PeerId,
    chain_store_handle: &ChainStoreHandle,
    block_fetcher_handle: &BlockFetcherHandle,
    fork_height: Option<u32>,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    debug!("Header sync complete, triggering block fetch for missing data");
    let missing_blockhashes = chain_store_handle.get_candidate_blocks_missing_data(fork_height)?;
    if !missing_blockhashes.is_empty() {
        debug!(
            "Requesting {} blocks from block fetcher",
            missing_blockhashes.len()
        );
        let use_peer = chain_store_handle.is_current();
        if let Err(send_error) = block_fetcher_handle
            .send(BlockFetcherEvent::FetchBlocks {
                blockhashes: missing_blockhashes,
                peer_id,
                use_peer,
            })
            .await
        {
            error!(
                "Failed to send FetchBlocks to block fetcher: {}",
                send_error
            );
        }
    } else {
        debug!("No candidate blocks missing data");
    }
    Ok(())
}

/// More headers are available -- send a follow-up GetShareHeaders
/// request to the same peer starting from the last received header.
///
/// The request resumes after that header, so a 1.1.0 server continues
/// exactly where the page ended, even inside a height. The locator is the
/// same header, which is what a 1.0.0 server (that never sees the resume
/// point) starts from.
async fn request_next_headers<C: Send + Sync>(
    peer_id: libp2p::PeerId,
    share_headers: &[ShareHeader],
    swarm_tx: &mpsc::Sender<SwarmSend<C>>,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let stop_block_hash = BlockHash::all_zeros();
    let last_block_hash = share_headers.last().unwrap().block_hash();
    debug!(
        "Requesting more share headers, locator={last_block_hash}, batch_size={}",
        share_headers.len(),
    );
    let getheaders_request = Message::GetShareHeaders(GetShareHeaders::new(
        vec![last_block_hash],
        stop_block_hash,
        Some(last_block_hash),
    ));
    if let Err(send_error) = swarm_tx
        .send(SwarmSend::Request(peer_id, getheaders_request))
        .await
    {
        error!("Failed to send getheaders request: {}", send_error);
        return Err(format!("Failed to send getheaders request: {send_error}").into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::SwarmSend;
    use crate::node::messages::Message;
    use crate::node::organise_worker::create_organise_channel;
    use crate::node::request_response_handler::block_fetcher;
    #[mockall_double::double]
    use crate::shares::chain::chain_store_handle::ChainStoreHandle;
    use crate::shares::validation::{MockDefaultShareValidator, ValidationError};
    use crate::store::block_tx_metadata::{BlockMetadata, ChainMembership, Status};
    use crate::store::dag_store::MAX_BLOCKS_PER_HEIGHT;
    use crate::test_utils::{TestShareBlockBuilder, share_header_batch_with_empty_branches};
    use tokio::sync::{mpsc, oneshot};

    /// Build a single test header with bits set to MAX_POOL_TARGET so it
    /// passes both minimum difficulty and ASERT validation (since ASERT
    /// computes MAX_POOL_TARGET from the genesis anchor).
    fn build_valid_test_header() -> ShareHeader {
        let mut header = TestShareBlockBuilder::new().build().header;
        header.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        header
    }

    /// Set up chain_store_handle mocks for validate_header_chain:
    /// genesis header, parent header lookup, and parent metadata.
    fn setup_chain_validation_mocks(chain_store_handle: &mut ChainStoreHandle) {
        let template_header = build_valid_test_header();
        let genesis_header = template_header.clone();
        chain_store_handle
            .expect_get_genesis_header()
            .returning(move || Ok(genesis_header.clone()));
        let parent_header = template_header.clone();
        chain_store_handle
            .expect_get_share_header()
            .returning(move |_| Ok(parent_header.clone()));
        chain_store_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(0),
                    chain_work: Work::from_hex("0x00").unwrap(),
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
                                chain_work: Work::from_hex("0x00").unwrap(),
                                status: Status::BlockValid,
                                chain: ChainMembership::Confirmed,
                            },
                        )
                    })
                    .collect())
            });
    }

    fn setup_minimum_difficulty_mock(mock_validator: &mut MockDefaultShareValidator) {
        mock_validator
            .expect_validate_header_on_arrival()
            .returning(|_| Ok(()));
        mock_validator
            .expect_validate_coinbase_proof()
            .returning(|_, _| Ok(()));
        let mut pool_difficulty = PoolDifficulty::default();
        pool_difficulty
            .expect_calculate_target_clamped()
            .returning(|_, _| CompactTarget::from_consensus(MAX_POOL_TARGET));
        mock_validator
            .expect_pool_difficulty()
            .return_const(pool_difficulty);
    }

    #[tokio::test]
    async fn test_fewer_than_max_headers_does_not_send_getheaders() {
        let peer_id = libp2p::PeerId::random();
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_organise_header()
            .returning(|_| Ok(None));
        chain_store_handle
            .expect_add_header_template_merkle_branches()
            .returning(|_| Ok(()));
        chain_store_handle
            .expect_find_fork_point_height()
            .returning(|_| Ok(Some(0)));
        chain_store_handle
            .expect_get_candidate_blocks_missing_data()
            .returning(|_| Ok(Vec::new()));
        setup_chain_validation_mocks(&mut chain_store_handle);

        let (swarm_tx, mut swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (block_fetcher_handle, _block_fetcher_rx) =
            block_fetcher::create_block_fetcher_channel();

        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);
        mock_validator
            .expect_validate_uncles()
            .returning(|_, _| Ok(()));

        let share_headers = vec![build_valid_test_header()];

        let result = handle_share_headers(
            peer_id,
            share_header_batch_with_empty_branches(share_headers),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            &create_organise_channel().0,
            &mock_validator,
        )
        .await;
        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());

        assert!(swarm_rx.try_recv().is_err());
    }

    /// A batch whose headers change the candidate chain sends one
    /// CandidateChanged for the whole batch, not one per header, so the
    /// organise worker can confirm a branch that is already BlockValid.
    #[tokio::test]
    async fn test_header_batch_changing_candidate_sends_one_candidate_changed() {
        let peer_id = libp2p::PeerId::random();
        let mut chain_store_handle = ChainStoreHandle::default();
        //* Both headers extend the candidate chain.
        chain_store_handle
            .expect_organise_header()
            .times(2)
            .returning(|_| Ok(Some(1)));
        chain_store_handle
            .expect_add_header_template_merkle_branches()
            .returning(|_| Ok(()));
        chain_store_handle
            .expect_find_fork_point_height()
            .returning(|_| Ok(Some(0)));
        chain_store_handle
            .expect_get_candidate_blocks_missing_data()
            .returning(|_| Ok(Vec::new()));
        setup_chain_validation_mocks(&mut chain_store_handle);

        let (swarm_tx, _swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (block_fetcher_handle, _block_fetcher_rx) =
            block_fetcher::create_block_fetcher_channel();
        let (organise_tx, mut organise_rx) = create_organise_channel();

        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);
        mock_validator
            .expect_validate_uncles()
            .returning(|_, _| Ok(()));

        let first = build_valid_test_header();
        let mut second = TestShareBlockBuilder::new()
            .prev_share_blockhash(first.block_hash().to_string())
            .nonce(0x0000beef)
            .build()
            .header;
        second.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let result = handle_share_headers(
            peer_id,
            share_header_batch_with_empty_branches(vec![first, second]),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            &organise_tx,
            &mock_validator,
        )
        .await;
        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());

        assert!(matches!(
            organise_rx.try_recv(),
            Ok(OrganiseEvent::CandidateChanged)
        ));
        assert!(
            organise_rx.try_recv().is_err(),
            "one event per batch, not per header"
        );
    }

    /// A batch that leaves the candidate chain unchanged sends no event.
    #[tokio::test]
    async fn test_header_batch_without_candidate_change_sends_no_event() {
        let peer_id = libp2p::PeerId::random();
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_organise_header()
            .returning(|_| Ok(None));
        chain_store_handle
            .expect_add_header_template_merkle_branches()
            .returning(|_| Ok(()));
        chain_store_handle
            .expect_find_fork_point_height()
            .returning(|_| Ok(Some(0)));
        chain_store_handle
            .expect_get_candidate_blocks_missing_data()
            .returning(|_| Ok(Vec::new()));
        setup_chain_validation_mocks(&mut chain_store_handle);

        let (swarm_tx, _swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (block_fetcher_handle, _block_fetcher_rx) =
            block_fetcher::create_block_fetcher_channel();
        let (organise_tx, mut organise_rx) = create_organise_channel();

        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);
        mock_validator
            .expect_validate_uncles()
            .returning(|_, _| Ok(()));

        let result = handle_share_headers(
            peer_id,
            share_header_batch_with_empty_branches(vec![build_valid_test_header()]),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            &organise_tx,
            &mock_validator,
        )
        .await;
        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());

        assert!(organise_rx.try_recv().is_err());
    }

    /// A full organise channel does not block the response worker: the
    /// handler finishes and the queued event is left as it was.
    #[tokio::test]
    async fn test_candidate_changed_with_full_organise_channel_does_not_block() {
        let peer_id = libp2p::PeerId::random();
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_organise_header()
            .returning(|_| Ok(Some(1)));
        chain_store_handle
            .expect_add_header_template_merkle_branches()
            .returning(|_| Ok(()));
        chain_store_handle
            .expect_find_fork_point_height()
            .returning(|_| Ok(Some(0)));
        chain_store_handle
            .expect_get_candidate_blocks_missing_data()
            .returning(|_| Ok(Vec::new()));
        setup_chain_validation_mocks(&mut chain_store_handle);

        let (swarm_tx, _swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (block_fetcher_handle, _block_fetcher_rx) =
            block_fetcher::create_block_fetcher_channel();
        //* A one-slot channel, already full.
        let (organise_tx, mut organise_rx) = mpsc::channel::<OrganiseEvent>(1);
        organise_tx
            .try_send(OrganiseEvent::InvalidBlock(BlockHash::all_zeros()))
            .unwrap();

        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);
        mock_validator
            .expect_validate_uncles()
            .returning(|_, _| Ok(()));

        let result = handle_share_headers(
            peer_id,
            share_header_batch_with_empty_branches(vec![build_valid_test_header()]),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            &organise_tx,
            &mock_validator,
        )
        .await;
        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());

        //* Only the event that was already queued is there.
        assert!(matches!(
            organise_rx.try_recv(),
            Ok(OrganiseEvent::InvalidBlock(_))
        ));
        assert!(organise_rx.try_recv().is_err());
    }

    /// When a later header in the batch is rejected, the candidate change made
    /// by the earlier, already organised header is still reported.
    #[tokio::test]
    async fn test_candidate_change_before_rejected_header_is_still_sent() {
        let peer_id = libp2p::PeerId::random();
        let mut chain_store_handle = ChainStoreHandle::default();
        //* Only the first header is organised, and it extends the candidate.
        chain_store_handle
            .expect_organise_header()
            .times(1)
            .returning(|_| Ok(Some(1)));
        chain_store_handle
            .expect_add_header_template_merkle_branches()
            .returning(|_| Ok(()));
        setup_chain_validation_mocks(&mut chain_store_handle);

        let (swarm_tx, _swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (block_fetcher_handle, _block_fetcher_rx) =
            block_fetcher::create_block_fetcher_channel();
        let (organise_tx, mut organise_rx) = create_organise_channel();

        let first = build_valid_test_header();
        let mut second = TestShareBlockBuilder::new()
            .prev_share_blockhash(first.block_hash().to_string())
            .nonce(0x0000beef)
            .build()
            .header;
        second.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        let second_hash = second.block_hash();

        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);
        //* The second header's uncles are invalid.
        mock_validator
            .expect_validate_uncles()
            .returning(move |header, _| {
                if header.block_hash() == second_hash {
                    Err(ValidationError::consensus("Uncle reused by an ancestor"))
                } else {
                    Ok(())
                }
            });

        let result = handle_share_headers(
            peer_id,
            share_header_batch_with_empty_branches(vec![first, second]),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            &organise_tx,
            &mock_validator,
        )
        .await;
        assert!(result.is_err());

        assert!(matches!(
            organise_rx.try_recv(),
            Ok(OrganiseEvent::CandidateChanged)
        ));
    }

    /// A header whose coinbase proof fails rejects the batch before anything
    /// is stored or organised: a bitcoin header replayed under other share
    /// fields never reaches the candidate chain.
    #[tokio::test]
    async fn test_handle_share_headers_rejects_header_with_invalid_coinbase_proof() {
        let peer_id = libp2p::PeerId::random();
        let mut chain_store_handle = ChainStoreHandle::default();
        setup_chain_validation_mocks(&mut chain_store_handle);

        let (swarm_tx, _swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (block_fetcher_handle, _block_fetcher_rx) =
            block_fetcher::create_block_fetcher_channel();

        let mut mock_validator = MockDefaultShareValidator::default();
        mock_validator
            .expect_validate_header_on_arrival()
            .returning(|_| Ok(()));
        mock_validator
            .expect_validate_coinbase_proof()
            .returning(|_, _| {
                Err(ValidationError::consensus(
                    "Invalid coinbase proof: proof gives merkle root a, bitcoin header has b",
                ))
            });
        let pool_difficulty = PoolDifficulty::default();
        mock_validator
            .expect_pool_difficulty()
            .return_const(pool_difficulty);

        let result = handle_share_headers(
            peer_id,
            share_header_batch_with_empty_branches(vec![build_valid_test_header()]),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            &create_organise_channel().0,
            &mock_validator,
        )
        .await;

        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("coinbase proof"));
    }

    /// Each validated header's branch is stored before the headers are
    /// organised, so the node can serve headers it holds without bodies.
    #[tokio::test]
    async fn test_handle_share_headers_stores_branches_of_validated_headers() {
        let peer_id = libp2p::PeerId::random();
        let header = build_valid_test_header();
        let branch = vec![bitcoin::TxMerkleNode::from_byte_array([0x42; 32])];
        let expected_entries = vec![(header.block_hash(), branch.clone())];

        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_add_header_template_merkle_branches()
            .withf(move |entries| *entries == expected_entries)
            .times(1)
            .returning(|_| Ok(()));
        chain_store_handle
            .expect_organise_header()
            .returning(|_| Ok(None));
        chain_store_handle
            .expect_find_fork_point_height()
            .returning(|_| Ok(Some(0)));
        chain_store_handle
            .expect_get_candidate_blocks_missing_data()
            .returning(|_| Ok(Vec::new()));
        setup_chain_validation_mocks(&mut chain_store_handle);

        let (swarm_tx, _swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (block_fetcher_handle, _block_fetcher_rx) =
            block_fetcher::create_block_fetcher_channel();

        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);
        mock_validator
            .expect_validate_uncles()
            .returning(|_, _| Ok(()));

        let result = handle_share_headers(
            peer_id,
            ShareHeaderBatch::from_headers_with_branches(vec![(header, branch)]),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            &create_organise_channel().0,
            &mock_validator,
        )
        .await;

        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());
    }

    /// Organising a header credits its uncles' work to chain work, so a header
    /// whose uncles break a consensus rule must be rejected before it is
    /// organised, not only once its body is validated.
    #[tokio::test]
    async fn test_handle_share_headers_rejects_invalid_uncles_before_organising() {
        let peer_id = libp2p::PeerId::random();
        let header = build_valid_test_header();
        let branch = vec![bitcoin::TxMerkleNode::from_byte_array([0x42; 32])];

        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_add_header_template_merkle_branches()
            .returning(|_| Ok(()));
        chain_store_handle.expect_organise_header().times(0);
        setup_chain_validation_mocks(&mut chain_store_handle);

        let (swarm_tx, _swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (block_fetcher_handle, _block_fetcher_rx) =
            block_fetcher::create_block_fetcher_channel();

        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);
        mock_validator
            .expect_validate_uncles()
            .times(1)
            .returning(|_, _| {
                Err(ValidationError::consensus(
                    "Uncle is already listed by an ancestor of the nephew",
                ))
            });

        let result = handle_share_headers(
            peer_id,
            ShareHeaderBatch::from_headers_with_branches(vec![(header, branch)]),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            &create_organise_channel().0,
            &mock_validator,
        )
        .await;

        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("already listed by an ancestor")
        );
    }

    #[tokio::test]
    async fn test_empty_headers_does_not_send_getheaders() {
        let peer_id = libp2p::PeerId::random();
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_candidate_blocks_missing_data()
            .returning(|_| Ok(Vec::new()));
        let (swarm_tx, mut swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (block_fetcher_handle, _block_fetcher_rx) =
            block_fetcher::create_block_fetcher_channel();

        let mock_validator = MockDefaultShareValidator::default();
        let share_headers: Vec<ShareHeader> = Vec::new();

        let result = handle_share_headers(
            peer_id,
            share_header_batch_with_empty_branches(share_headers),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            &create_organise_channel().0,
            &mock_validator,
        )
        .await;

        assert!(result.is_ok());
        assert!(swarm_rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn test_share_headers_sends_getheaders_to_same_peer() {
        let peer_id = libp2p::PeerId::random();
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_organise_header()
            .returning(|_| Ok(None));
        chain_store_handle
            .expect_add_header_template_merkle_branches()
            .returning(|_| Ok(()));
        setup_chain_validation_mocks(&mut chain_store_handle);

        let (swarm_tx, mut swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (block_fetcher_handle, _block_fetcher_rx) =
            block_fetcher::create_block_fetcher_channel();

        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);
        mock_validator
            .expect_validate_uncles()
            .returning(|_, _| Ok(()));

        let first = build_valid_test_header();
        let mut parent_hash = first.prev_share_blockhash;
        let mut share_headers = Vec::with_capacity(MAX_HEADERS_IN_RESPONSE);
        for nonce in 0..MAX_HEADERS_IN_RESPONSE as u32 {
            let mut header = TestShareBlockBuilder::new()
                .prev_share_blockhash(parent_hash.to_string())
                .nonce(nonce)
                .build()
                .header;
            header.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
            parent_hash = header.block_hash();
            share_headers.push(header);
        }
        let expected_last_hash = share_headers.last().unwrap().block_hash();

        let result = handle_share_headers(
            peer_id,
            share_header_batch_with_empty_branches(share_headers),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            &create_organise_channel().0,
            &mock_validator,
        )
        .await;

        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());

        let swarm_message = swarm_rx
            .try_recv()
            .expect("expected a follow-up getheaders request");
        match swarm_message {
            SwarmSend::Request(
                sent_peer_id,
                Message::GetShareHeaders(GetShareHeaders {
                    locator,
                    stop: stop_hash,
                    resume_after,
                    ..
                }),
            ) => {
                assert_eq!(sent_peer_id, peer_id);
                assert_eq!(locator, vec![expected_last_hash]);
                assert_eq!(stop_hash, BlockHash::all_zeros());
                // A 1.1.0 server continues right after the last header served.
                assert_eq!(resume_after, Some(expected_last_hash));
            }
            other => panic!("expected SwarmSend::Request with GetShareHeaders, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_fewer_than_max_headers_sends_fetch_blocks_event() {
        let peer_id = libp2p::PeerId::random();
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_organise_header()
            .returning(|_| Ok(None));
        chain_store_handle
            .expect_add_header_template_merkle_branches()
            .returning(|_| Ok(()));
        chain_store_handle
            .expect_find_fork_point_height()
            .returning(|_| Ok(Some(0)));

        let missing_hash = bitcoin::BlockHash::all_zeros();
        let expected_hashes = vec![missing_hash];
        let returned_hashes = expected_hashes.clone();
        chain_store_handle
            .expect_get_candidate_blocks_missing_data()
            .returning(move |_| Ok(returned_hashes.clone()));
        chain_store_handle.expect_is_current().returning(|| true);
        setup_chain_validation_mocks(&mut chain_store_handle);

        let (swarm_tx, _swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (block_fetcher_handle, mut block_fetcher_rx) =
            block_fetcher::create_block_fetcher_channel();

        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);
        mock_validator
            .expect_validate_uncles()
            .returning(|_, _| Ok(()));

        let share_headers = vec![build_valid_test_header()];

        let result = handle_share_headers(
            peer_id,
            share_header_batch_with_empty_branches(share_headers),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            &create_organise_channel().0,
            &mock_validator,
        )
        .await;

        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());

        let event = block_fetcher_rx
            .try_recv()
            .expect("expected a FetchBlocks event");
        match event {
            BlockFetcherEvent::FetchBlocks {
                blockhashes,
                peer_id: event_peer_id,
                use_peer,
            } => {
                assert_eq!(blockhashes, expected_hashes);
                assert_eq!(event_peer_id, peer_id);
                assert!(use_peer, "use_peer should be true when chain is current");
            }
            other => panic!("expected FetchBlocks event, got: {other}"),
        }
    }

    #[tokio::test]
    async fn test_asert_mismatch_rejected() {
        let peer_id = libp2p::PeerId::random();
        let mut chain_store_handle = ChainStoreHandle::default();
        setup_chain_validation_mocks(&mut chain_store_handle);

        let (swarm_tx, _swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (block_fetcher_handle, _block_fetcher_rx) =
            block_fetcher::create_block_fetcher_channel();

        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        // Header with wrong bits (genesis bits instead of MAX_POOL_TARGET)
        let header = TestShareBlockBuilder::new().build().header;
        // header.bits is 0x1b4188f5 (genesis), but ASERT expects MAX_POOL_TARGET
        let share_headers = vec![header];

        let result = handle_share_headers(
            peer_id,
            share_header_batch_with_empty_branches(share_headers),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            &create_organise_channel().0,
            &mock_validator,
        )
        .await;

        assert!(result.is_err());
        assert!(
            result.unwrap_err().to_string().contains("ASERT mismatch"),
            "Expected ASERT mismatch error"
        );
    }

    #[test]
    fn test_validate_header_chain_accepts_single_header_linked_to_anchor() {
        let anchor = TestShareBlockBuilder::new().nonce(1).build();
        let mut child = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(2)
            .build()
            .header;
        child.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut chain_store_handle = ChainStoreHandle::default();
        setup_chain_validation_mocks(&mut chain_store_handle);
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        let result = validate_header_chain(
            &share_header_batch_with_empty_branches(vec![child.clone()]),
            &chain_store_handle,
            &mock_validator,
        );
        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());
    }

    #[test]
    fn test_validate_header_chain_accepts_linear_chain() {
        let anchor = TestShareBlockBuilder::new().nonce(1).build();
        let mut share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(2)
            .build()
            .header;
        share_a.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        let mut share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_a.block_hash().to_string())
            .nonce(3)
            .build()
            .header;
        share_b.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut chain_store_handle = ChainStoreHandle::default();
        setup_chain_validation_mocks(&mut chain_store_handle);
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        let headers = vec![share_a, share_b];
        let result = validate_header_chain(
            &share_header_batch_with_empty_branches(headers),
            &chain_store_handle,
            &mock_validator,
        );
        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());
    }

    #[test]
    fn test_validate_header_chain_accepts_uncle_before_nephew() {
        let anchor = TestShareBlockBuilder::new().nonce(1).build();
        let mut share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(2)
            .build()
            .header;
        share_a.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        // uncle is a sibling of share_a (same parent = anchor)
        let mut uncle = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(3)
            .build()
            .header;
        uncle.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        // share_b follows share_a on the confirmed chain
        let mut share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_a.block_hash().to_string())
            .uncles(vec![uncle.block_hash()])
            .nonce(4)
            .build()
            .header;
        share_b.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut chain_store_handle = ChainStoreHandle::default();
        setup_chain_validation_mocks(&mut chain_store_handle);
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        // Order: share_a, uncle, share_b (as get_descendant_blockhashes produces)
        let headers = vec![share_a, uncle, share_b];
        let result = validate_header_chain(
            &share_header_batch_with_empty_branches(headers),
            &chain_store_handle,
            &mock_validator,
        );
        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());
    }

    /// Headers are organised in batch order, and organising a nephew reads its
    /// uncles' headers to add their work, so an uncle delivered after its
    /// nephew is treated as missing.
    #[test]
    fn test_validate_header_chain_rejects_uncle_after_nephew() {
        let anchor = TestShareBlockBuilder::new().nonce(1).build();
        let anchor_hash = anchor.block_hash();
        let mut share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor_hash.to_string())
            .nonce(2)
            .build()
            .header;
        share_a.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        // uncle is a sibling of share_a (same parent = anchor)
        let mut uncle = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor_hash.to_string())
            .nonce(3)
            .build()
            .header;
        uncle.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        let mut share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_a.block_hash().to_string())
            .uncles(vec![uncle.block_hash()])
            .nonce(4)
            .build()
            .header;
        share_b.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        // Only the anchor is in the store.
        let mut chain_store_handle = ChainStoreHandle::default();
        let template_header = build_valid_test_header();
        let genesis_header = template_header.clone();
        chain_store_handle
            .expect_get_genesis_header()
            .returning(move || Ok(genesis_header.clone()));
        chain_store_handle
            .expect_get_share_header()
            .returning(move |_| Ok(template_header.clone()));
        let anchor_metadata = BlockMetadata {
            expected_height: Some(0),
            chain_work: Work::from_hex("0x00").unwrap(),
            status: Status::BlockValid,
            chain: ChainMembership::Confirmed,
        };
        let single_metadata = anchor_metadata.clone();
        chain_store_handle
            .expect_get_block_metadata()
            .returning(move |hash| {
                if *hash == anchor_hash {
                    Ok(single_metadata.clone())
                } else {
                    Err(StoreError::NotFound(format!("{hash} not found")))
                }
            });
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(move |hashes| {
                Ok(hashes
                    .iter()
                    .filter(|hash| **hash == anchor_hash)
                    .map(|hash| (*hash, anchor_metadata.clone()))
                    .collect())
            });
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        // Order: share_a, share_b, uncle -- the uncle arrives after its nephew.
        let headers = vec![share_a, share_b, uncle];
        let result = validate_header_chain(
            &share_header_batch_with_empty_branches(headers),
            &chain_store_handle,
            &mock_validator,
        );
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("not delivered in batch and not in store"),
        );
    }

    #[test]
    fn test_validate_header_chain_rejects_first_header_not_linked_to_anchor() {
        let unrelated = TestShareBlockBuilder::new().nonce(99).build();
        let mut child = TestShareBlockBuilder::new()
            .prev_share_blockhash(unrelated.block_hash().to_string())
            .nonce(2)
            .build()
            .header;
        child.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        // No header in the batch has a parent that the store recognises.
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_block_metadata()
            .returning(|_| Err(StoreError::NotFound("not found".into())));
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(|_| Ok(Vec::new()));
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        let result = validate_header_chain(
            &share_header_batch_with_empty_branches(vec![child.clone()]),
            &chain_store_handle,
            &mock_validator,
        );
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("External parent(s) not found in store"),
        );
    }

    #[test]
    fn test_validate_header_chain_rejects_forest_with_disconnected_subtree() {
        let anchor = TestShareBlockBuilder::new().nonce(1).build();
        let anchor_hash = anchor.block_hash();
        let mut share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(2)
            .build()
            .header;
        share_a.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        // share_c has an unrelated parent, forming a disconnected subtree
        let unrelated = TestShareBlockBuilder::new().nonce(99).build();
        let _unrelated_hash = unrelated.block_hash();
        let mut share_c = TestShareBlockBuilder::new()
            .prev_share_blockhash(unrelated.block_hash().to_string())
            .nonce(3)
            .build()
            .header;
        share_c.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut chain_store_handle = ChainStoreHandle::default();
        // Anchor parent exists in store, unrelated parent does not
        chain_store_handle
            .expect_get_block_metadata()
            .returning(move |hash| {
                if *hash == anchor_hash {
                    Ok(BlockMetadata {
                        expected_height: Some(0),
                        chain_work: Work::from_hex("0x00").unwrap(),
                        status: Status::BlockValid,
                        chain: ChainMembership::Confirmed,
                    })
                } else {
                    Err(StoreError::NotFound(format!("{hash} not found")))
                }
            });
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(move |hashes| {
                Ok(hashes
                    .iter()
                    .filter(|hash| **hash == anchor_hash)
                    .map(|hash| {
                        (
                            *hash,
                            BlockMetadata {
                                expected_height: Some(0),
                                chain_work: Work::from_hex("0x00").unwrap(),
                                status: Status::BlockValid,
                                chain: ChainMembership::Confirmed,
                            },
                        )
                    })
                    .collect())
            });
        let template_header = build_valid_test_header();
        chain_store_handle
            .expect_get_share_header()
            .returning(move |_| Ok(template_header.clone()));
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        let headers = vec![share_a, share_c];
        let result = validate_header_chain(
            &share_header_batch_with_empty_branches(headers),
            &chain_store_handle,
            &mock_validator,
        );
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("External parent(s) not found in store"),
            "Expected external parent not found error for disconnected subtree"
        );
    }

    /// A fork from the anchor is valid DAG behavior -- it's a sibling
    /// branch that will be stored and may become an uncle later.
    #[test]
    fn test_validate_header_chain_accepts_fork_from_anchor() {
        let anchor = TestShareBlockBuilder::new().nonce(1).build();
        let mut share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(2)
            .build()
            .header;
        share_a.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        let mut share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_a.block_hash().to_string())
            .nonce(3)
            .build()
            .header;
        share_b.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        let mut share_c = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_b.block_hash().to_string())
            .nonce(4)
            .build()
            .header;
        share_c.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        // share_d forks from anchor -- valid DAG member
        let mut share_d = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(5)
            .build()
            .header;
        share_d.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut chain_store_handle = ChainStoreHandle::default();
        setup_chain_validation_mocks(&mut chain_store_handle);
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        let headers = vec![share_a, share_b, share_c, share_d];
        let result = validate_header_chain(
            &share_header_batch_with_empty_branches(headers),
            &chain_store_handle,
            &mock_validator,
        );
        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());
    }

    /// A height with more blocks than the old per-height cap is valid: every
    /// block is real proof of work, and a server that serves all of them must
    /// not have its batch rejected or be disconnected for it.
    #[test]
    fn test_validate_header_chain_accepts_more_than_max_blocks_at_one_height() {
        let anchor = TestShareBlockBuilder::new().nonce(1).build();
        let sibling_count = MAX_BLOCKS_PER_HEIGHT as u32 + 1;
        let headers: Vec<ShareHeader> = (0..sibling_count)
            .map(|offset| {
                let mut header = TestShareBlockBuilder::new()
                    .prev_share_blockhash(anchor.block_hash().to_string())
                    .nonce(100 + offset)
                    .build()
                    .header;
                header.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
                header
            })
            .collect();

        let mut chain_store_handle = ChainStoreHandle::default();
        setup_chain_validation_mocks(&mut chain_store_handle);
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        let result = validate_header_chain(
            &share_header_batch_with_empty_branches(headers),
            &chain_store_handle,
            &mock_validator,
        );
        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());
    }

    #[test]
    fn test_validate_header_chain_accepts_uncle_referencing_anchor() {
        let anchor = TestShareBlockBuilder::new().nonce(1).build();
        let mut share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(2)
            .build()
            .header;
        share_a.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        let mut share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_a.block_hash().to_string())
            .nonce(3)
            .build()
            .header;
        share_b.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        // uncle has parent=anchor, which remains in the recent_confirmed
        // window throughout this batch.
        let mut uncle = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(4)
            .build()
            .header;
        uncle.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        let mut share_c = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_b.block_hash().to_string())
            .uncles(vec![uncle.block_hash()])
            .nonce(5)
            .build()
            .header;
        share_c.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut chain_store_handle = ChainStoreHandle::default();
        setup_chain_validation_mocks(&mut chain_store_handle);
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        let headers = vec![share_a, share_b, uncle, share_c];
        let result = validate_header_chain(
            &share_header_batch_with_empty_branches(headers),
            &chain_store_handle,
            &mock_validator,
        );
        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());
    }

    #[test]
    fn test_validate_header_chain_accepts_uncle_subtree_before_nephew() {
        // Confirmed chain is A -> E -> H. B, C, D are HeaderValid uncles
        // (all parent=A) referenced by E. F, G are HeaderValid uncles (all
        // parent=E) referenced by H. Sync order: B, C, D, E, F, G, H.
        let anchor = TestShareBlockBuilder::new().nonce(1).build();

        let mut share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(2)
            .build()
            .header;
        share_b.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        let mut share_c = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(3)
            .build()
            .header;
        share_c.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        let mut share_d = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(4)
            .build()
            .header;
        share_d.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut share_e = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .uncles(vec![
                share_b.block_hash(),
                share_c.block_hash(),
                share_d.block_hash(),
            ])
            .nonce(5)
            .build()
            .header;
        share_e.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut share_f = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_e.block_hash().to_string())
            .nonce(6)
            .build()
            .header;
        share_f.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        let mut share_g = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_e.block_hash().to_string())
            .nonce(7)
            .build()
            .header;
        share_g.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut share_h = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_e.block_hash().to_string())
            .uncles(vec![share_f.block_hash(), share_g.block_hash()])
            .nonce(8)
            .build()
            .header;
        share_h.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut chain_store_handle = ChainStoreHandle::default();
        setup_chain_validation_mocks(&mut chain_store_handle);
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        let headers = vec![
            share_b, share_c, share_d, share_e, share_f, share_g, share_h,
        ];
        let result = validate_header_chain(
            &share_header_batch_with_empty_branches(headers),
            &chain_store_handle,
            &mock_validator,
        );
        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());
    }

    /// Reproduces a sync issue: uncle header declares a confirmed
    /// block as its own uncle. Previously collect_declared_uncles
    /// added the confirmed block to the uncle set, causing it to be
    /// skipped during chain-linkage validation, breaking sync.
    ///
    /// Scenario (from testnet4 debugging):
    ///   Confirmed chain: anchor -> A(h:1) -> B(h:2) -> C(h:3)
    ///   Fork: anchor -> fork_parent(h:1) -> U(h:2)
    ///   U declares A(h:1) as its own uncle (valid: A is at ancestor height).
    ///   C declares U as uncle.
    ///   Batch order: A, fork_parent, B, U, C
    ///
    /// Old behaviour: A is in declared_uncles (via U's .uncles), gets
    /// classified as uncle, B fails because parent A was skipped.
    /// New behaviour: DAG connectivity passes because all parents are
    /// in the batch or store.
    #[test]
    fn test_validate_header_chain_accepts_uncle_declaring_confirmed_block_as_its_uncle() {
        let anchor = TestShareBlockBuilder::new().nonce(1).build();

        // A: confirmed at h:1
        let mut share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(2)
            .build()
            .header;
        share_a.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        // fork_parent: fork block at h:1 (same parent as A)
        let mut fork_parent = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor.block_hash().to_string())
            .nonce(3)
            .build()
            .header;
        fork_parent.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        // B: confirmed at h:2
        let mut share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_a.block_hash().to_string())
            .nonce(4)
            .build()
            .header;
        share_b.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        // U: uncle at h:2 (parent=fork_parent), declares A as its own uncle
        let mut uncle_u = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork_parent.block_hash().to_string())
            .uncles(vec![share_a.block_hash()])
            .nonce(5)
            .build()
            .header;
        uncle_u.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        // C: confirmed at h:3, declares U as uncle
        let mut share_c = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_b.block_hash().to_string())
            .uncles(vec![uncle_u.block_hash()])
            .nonce(6)
            .build()
            .header;
        share_c.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut chain_store_handle = ChainStoreHandle::default();
        setup_chain_validation_mocks(&mut chain_store_handle);
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        // Batch order: A, fork_parent, B, U, C
        let headers = vec![share_a, fork_parent, share_b, uncle_u, share_c];
        let result = validate_header_chain(
            &share_header_batch_with_empty_branches(headers),
            &chain_store_handle,
            &mock_validator,
        );
        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());
    }

    /// Multiple anchors: two headers in the batch have different
    /// external parents, both present in the store. This models a
    /// height-based batch where blocks at the first height have
    /// parents on different branches from the previous batch.
    ///
    /// anchor_a(h:0) -> share_a(h:1)
    /// anchor_b(h:0) -> share_b(h:1)
    ///
    /// Both anchor_a and anchor_b are external parents in the store.
    #[test]
    fn test_validate_header_chain_accepts_multiple_anchors() {
        let anchor_a = TestShareBlockBuilder::new().nonce(1).build();
        let anchor_b = TestShareBlockBuilder::new().nonce(2).build();
        let anchor_a_hash = anchor_a.block_hash();
        let anchor_b_hash = anchor_b.block_hash();

        let mut share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor_a.block_hash().to_string())
            .nonce(10)
            .build()
            .header;
        share_a.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(anchor_b.block_hash().to_string())
            .nonce(20)
            .build()
            .header;
        share_b.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut chain_store_handle = ChainStoreHandle::default();
        let template_header = build_valid_test_header();
        chain_store_handle
            .expect_get_share_header()
            .returning(move |_| Ok(template_header.clone()));
        chain_store_handle
            .expect_get_block_metadata()
            .returning(move |hash| {
                if *hash == anchor_a_hash || *hash == anchor_b_hash {
                    Ok(BlockMetadata {
                        expected_height: Some(0),
                        chain_work: Work::from_hex("0x00").unwrap(),
                        status: Status::BlockValid,
                        chain: ChainMembership::Confirmed,
                    })
                } else {
                    Err(StoreError::NotFound(format!("{hash} not found")))
                }
            });
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(move |hashes| {
                Ok(hashes
                    .iter()
                    .filter(|hash| **hash == anchor_a_hash || **hash == anchor_b_hash)
                    .map(|hash| {
                        (
                            *hash,
                            BlockMetadata {
                                expected_height: Some(0),
                                chain_work: Work::from_hex("0x00").unwrap(),
                                status: Status::BlockValid,
                                chain: ChainMembership::Confirmed,
                            },
                        )
                    })
                    .collect())
            });
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        let headers = vec![share_a, share_b];
        let result = validate_header_chain(
            &share_header_batch_with_empty_branches(headers),
            &chain_store_handle,
            &mock_validator,
        );
        assert!(result.is_ok(), "Expected Ok, got: {}", result.unwrap_err());
    }

    /// Missing external parent returns a retry depth.
    #[test]
    fn test_missing_external_parent_has_retry_depth() {
        let error = HeaderSyncError::MissingExternalParents {
            missing: vec![BlockHash::all_zeros()],
            lowest_anchor_height: 500,
        };
        // tip=600, target=500-100=400, depth=600-400=200
        assert_eq!(error.retry_depth(600), Some(200));
    }

    /// Missing uncle returns a retry depth.
    #[test]
    fn test_missing_uncle_has_retry_depth() {
        let error = HeaderSyncError::MissingUncle {
            uncle_hash: BlockHash::all_zeros(),
            lowest_anchor_height: 300,
        };
        // tip=400, target=300-100=200, depth=400-200=200
        assert_eq!(error.retry_depth(400), Some(200));
    }

    /// Missing parent in batch returns a retry depth.
    #[test]
    fn test_missing_parent_in_batch_has_retry_depth() {
        let error = HeaderSyncError::MissingParentInBatch {
            header: BlockHash::all_zeros(),
            parent: BlockHash::all_zeros(),
            lowest_anchor_height: 50,
        };
        // tip=100, target=50-100=0 (saturating), depth=100-0=100
        assert_eq!(error.retry_depth(100), Some(100));
    }

    /// ASERT mismatch has no retry depth.
    #[test]
    fn test_asert_mismatch_has_no_retry_depth() {
        let error = HeaderSyncError::AsertMismatch {
            block_hash: BlockHash::all_zeros(),
            declared: 0,
            expected: 1,
        };
        assert_eq!(error.retry_depth(600), None);
    }

    /// Insufficient work has no retry depth.
    #[test]
    fn test_insufficient_work_has_no_retry_depth() {
        let error = HeaderSyncError::InsufficientWork;
        assert_eq!(error.retry_depth(600), None);
    }

    /// When handle_share_headers gets a missing external parent error,
    /// it sends a deeper getheaders instead of propagating the error.
    #[tokio::test]
    async fn test_handle_share_headers_retries_on_missing_external_parent() {
        let peer_id = libp2p::PeerId::random();
        let unknown_parent = TestShareBlockBuilder::new().nonce(99).build();

        let mut share = TestShareBlockBuilder::new()
            .prev_share_blockhash(unknown_parent.block_hash().to_string())
            .nonce(10)
            .build()
            .header;
        share.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut chain_store_handle = ChainStoreHandle::default();
        // External parent not found in store
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(|_| Ok(Vec::new()));
        // candidate tip height for computing retry depth, matching the base
        // build_locator subtracts the depth from
        chain_store_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(100)));
        // build_locator for the retry getheaders
        chain_store_handle
            .expect_build_locator()
            .return_once(|_| Ok(vec![BlockHash::all_zeros()]));
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        let (swarm_tx, mut swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (block_fetcher_handle, _block_fetcher_rx) =
            block_fetcher::create_block_fetcher_channel();

        let result = handle_share_headers(
            peer_id,
            share_header_batch_with_empty_branches(vec![share]),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            &create_organise_channel().0,
            &mock_validator,
        )
        .await;

        // Should succeed (retry sent, not an error)
        assert!(result.is_ok());

        // Should have sent a getheaders request
        let message = swarm_rx.try_recv().expect("expected a getheaders retry");
        match message {
            SwarmSend::Request(sent_peer, Message::GetShareHeaders(_)) => {
                assert_eq!(sent_peer, peer_id);
            }
            other => panic!("expected GetShareHeaders, got: {other:?}"),
        }
    }

    /// When handle_share_headers gets an ASERT mismatch, it propagates
    /// the error instead of retrying.
    #[tokio::test]
    async fn test_handle_share_headers_propagates_asert_mismatch() {
        let peer_id = libp2p::PeerId::random();
        let mut chain_store_handle = ChainStoreHandle::default();
        setup_chain_validation_mocks(&mut chain_store_handle);

        let (swarm_tx, _swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (block_fetcher_handle, _block_fetcher_rx) =
            block_fetcher::create_block_fetcher_channel();

        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        // Header with wrong bits -- will trigger ASERT mismatch
        let header = TestShareBlockBuilder::new().build().header;
        let share_headers = vec![header];

        let result = handle_share_headers(
            peer_id,
            share_header_batch_with_empty_branches(share_headers),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            &create_organise_channel().0,
            &mock_validator,
        )
        .await;

        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("ASERT mismatch"));
    }

    /// Batch has an external parent that is completely unknown to the
    /// receiver. This can happen if the sender's DAG changed between
    /// batches. The batch should be rejected.
    #[test]
    fn test_validate_header_chain_rejects_batch_with_unknown_external_parent() {
        let known_anchor = TestShareBlockBuilder::new().nonce(1).build();
        let unknown_anchor = TestShareBlockBuilder::new().nonce(99).build();
        let known_anchor_hash = known_anchor.block_hash();

        let mut share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(known_anchor.block_hash().to_string())
            .nonce(10)
            .build()
            .header;
        share_a.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(unknown_anchor.block_hash().to_string())
            .nonce(20)
            .build()
            .header;
        share_b.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);

        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(move |hashes| {
                Ok(hashes
                    .iter()
                    .filter(|hash| **hash == known_anchor_hash)
                    .map(|hash| {
                        (
                            *hash,
                            BlockMetadata {
                                expected_height: Some(0),
                                chain_work: Work::from_hex("0x00").unwrap(),
                                status: Status::BlockValid,
                                chain: ChainMembership::Confirmed,
                            },
                        )
                    })
                    .collect())
            });
        let mut mock_validator = MockDefaultShareValidator::default();
        setup_minimum_difficulty_mock(&mut mock_validator);

        let headers = vec![share_a, share_b];
        let result = validate_header_chain(
            &share_header_batch_with_empty_branches(headers),
            &chain_store_handle,
            &mock_validator,
        );
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("External parent(s) not found in store"),
        );
    }
}
