// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::node::p2p_message_handlers::receivers::block_receiver::{
    BlockReceiverEvent, BlockReceiverHandle,
};
use crate::node::request_response_handler::block_fetcher::{BlockFetcherEvent, BlockFetcherHandle};
use crate::node::validation_worker::{ValidationEvent, ValidationSender};
#[cfg(test)]
#[mockall_double::double]
use crate::shares::chain::chain_store_handle::ChainStoreHandle;
#[cfg(not(test))]
use crate::shares::chain::chain_store_handle::ChainStoreHandle;
use crate::shares::share_block::ShareBlock;
use crate::shares::validation::{
    FailureKind, ShareValidator, ValidationError, validate_coinbase_only_at_index_zero,
};
use bitcoin::BlockHash;
use libp2p::PeerId;
use std::error::Error;
use std::fmt;
use tokio::sync::oneshot;
use tracing::{debug, error, warn};

/// Handle a ShareBlock received from a peer.
///
/// Called both when a peer broadcasts a new share directly (inbound request)
/// and when we receive a share in response to a GetData request (response).
///
/// Duplicates already in the store are handled directly: confirmed blocks
/// are skipped, unconfirmed blocks are re-sent to validation. New blocks
/// pass a minimal PoW check (DoS gate) then are forwarded to the
/// BlockReceiver actor which buffers them until their dependency DAG is
/// complete, validates ASERT difficulty, stores them, and sends them to
/// the validation worker.
///
/// `peer_id` is the peer that sent the block. The block fetcher's request
/// for this hash is cleared for a stored block or one that passed the
/// arrival gates, whoever sent it. A block rejected at a gate clears the
/// request only when `peer_id` is the peer it was requested from, so a peer
/// sending a bad copy cannot cancel the fetch of a block it was not asked
/// for.
pub async fn handle_share_block(
    share_block: ShareBlock,
    peer_id: PeerId,
    chain_store_handle: &ChainStoreHandle,
    validation_tx: ValidationSender,
    block_receiver_handle: &BlockReceiverHandle,
    block_fetcher_handle: &BlockFetcherHandle,
    share_validator: &(dyn ShareValidator + Send + Sync),
) -> Result<(), Box<dyn Error + Send + Sync>> {
    debug!("Received ShareBlock: {:?}", share_block);

    let block_hash = share_block.block_hash();

    // Clear the fetcher's request only for a stored block or one that
    // passes the arrival gates. A bad copy must not cancel the fetch of
    // the real block; an open request is retried after its timeout.

    // Block already stored: skip the add but re-trigger validation if
    // the block has not been confirmed yet. This handles the case where
    // the process restarted after storing a block but before validation
    // completed.
    if chain_store_handle.share_block_exists(&block_hash) {
        clear_block_fetch(block_fetcher_handle, block_hash).await;
        if !chain_store_handle.is_block_confirmed(&block_hash) {
            debug!("Share block {block_hash} in store but not confirmed, re-sending to validation");
            if let Err(send_error) = validation_tx
                .send(ValidationEvent::ValidateBlockHash(block_hash))
                .await
            {
                error!("Failed to re-send block to validation worker: {send_error}");
            }
        } else {
            debug!("Share block {block_hash} already confirmed, skipping");
        }
        return Ok(());
    }

    if let Err(gate_error) = validate_arrival_gates(&share_block, &block_hash, share_validator) {
        //* Only the peer the request is in flight to can clear it
        let _ = block_fetcher_handle
            .send(BlockFetcherEvent::BlockNotDelivered {
                blockhash: block_hash,
                peer_id,
            })
            .await;
        return Err(gate_error.into());
    }

    clear_block_fetch(block_fetcher_handle, block_hash).await;

    // Send to BlockReceiver actor for dependency buffering, ASERT
    // validation, storage, and forwarding to the validation worker.
    let (result_tx, result_rx) = oneshot::channel();
    if let Err(send_error) = block_receiver_handle
        .send(BlockReceiverEvent::ShareBlockReceived {
            share_block,
            result_tx,
        })
        .await
    {
        error!("Failed to send block to BlockReceiver: {send_error}");
        return Err(format!("BlockReceiver channel closed: {send_error}").into());
    }

    match result_rx.await {
        Ok(result) => result,
        Err(recv_error) => {
            error!("BlockReceiver dropped result channel: {recv_error}");
            Err(format!("BlockReceiver dropped result: {recv_error}").into())
        }
    }
}

/// Only the arrival checks judge this peer's own copy independently of
/// chain state. Keep their verdict distinct from later worker errors.
#[derive(Debug)]
pub(crate) struct BlockArrivalError(&'static str, ValidationError);

impl BlockArrivalError {
    pub(crate) fn is_consensus_failure(&self) -> bool {
        self.1.kind() == FailureKind::Consensus
    }
}

impl fmt::Display for BlockArrivalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.0, self.1)
    }
}

impl Error for BlockArrivalError {}

/// Run the arrival gates on a share block not yet in the store.
///
/// The gates read only the block itself, so they run before the block is
/// buffered or stored: the minimal PoW check, the coinbase proof, the size
/// bound, the body-to-header binding, and the coinbase position. Returns
/// the first failure as the error to send back to the caller.
fn validate_arrival_gates(
    share_block: &ShareBlock,
    block_hash: &BlockHash,
    share_validator: &(dyn ShareValidator + Send + Sync),
) -> Result<(), BlockArrivalError> {
    // If new block not in store, run minimal PoW check for dos prevention
    if let Err(validation_error) = share_validator.validate_header_on_arrival(&share_block.header) {
        warn!("Rejecting share block {block_hash} with invalid header: {validation_error}");
        return Err(BlockArrivalError("Invalid share header", validation_error));
    }

    // Bind the header to its proof of work before buffering: a bitcoin
    // header replayed under other share fields fails here, so it can never
    // fill the pending buffer. The block carries its own coinbase branch.
    if let Err(validation_error) = share_validator
        .validate_coinbase_proof(&share_block.header, &share_block.template_merkle_branches)
    {
        warn!("Rejecting share block {block_hash} with invalid coinbase proof: {validation_error}");
        return Err(BlockArrivalError(
            "Invalid coinbase proof",
            validation_error,
        ));
    }

    // Bound the block's size before the BlockReceiver buffers it.
    if let Err(validation_error) = share_validator.validate_block_size(share_block) {
        warn!("Rejecting oversized share block {block_hash}: {validation_error}");
        return Err(BlockArrivalError("Oversized share block", validation_error));
    }

    // Tie the transactions to the hash the block is buffered and stored under.
    // The block's identity is its header hash, so without this a peer can
    // attach unrelated transactions -- including to a block we asked for by
    // hash -- and have them buffered and stored. Runs after the size check so
    // the work is bounded, and reads nothing but the block itself. A failure
    // is a bad copy of the block, never stored, so the hash stays fetchable.
    if let Err(validation_error) = share_validator.validate_body_matches_header(share_block) {
        warn!(
            "Rejecting share block {block_hash} whose body does not match its header: {validation_error}"
        );
        return Err(BlockArrivalError(
            "Share block body does not match its header",
            validation_error,
        ));
    }

    // A coinbase-shaped transaction after index 0 makes the block itself
    // invalid, since the header commits to it. Reject it here: storing writes
    // no outputs for such a transaction, so a stored copy could never be
    // rebuilt, validated and marked Invalid.
    if let Err(validation_error) = validate_coinbase_only_at_index_zero(share_block) {
        warn!(
            "Rejecting share block {block_hash} with a coinbase after index 0: {validation_error}"
        );
        return Err(BlockArrivalError(
            "Share block has a coinbase after index 0",
            validation_error,
        ));
    }

    Ok(())
}

/// Tell the block fetcher it no longer needs to fetch `block_hash`.
///
/// Call only once the block is stored or has passed the arrival gates:
/// then the block is the real one, whoever sent it. A copy that fails a gate
/// is reported as `BlockNotDelivered` instead, which only the asked peer can
/// use to clear the request.
async fn clear_block_fetch(block_fetcher_handle: &BlockFetcherHandle, block_hash: BlockHash) {
    let _ = block_fetcher_handle
        .send(BlockFetcherEvent::BlockRequestCompleted(block_hash))
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::p2p_message_handlers::receivers::block_receiver::create_block_receiver_channel;
    use crate::node::request_response_handler::block_fetcher::{
        BlockFetcherReceiver, create_block_fetcher_channel,
    };
    use crate::node::validation_worker;
    use crate::node::validation_worker::ValidationReceiver;
    use crate::shares::share_block::ShareHeader;
    use crate::shares::validation::MockDefaultShareValidator;
    use crate::test_utils::{
        TestShareBlockBuilder, empty_share_block_from_header, load_share_headers_test_data,
        test_coinbase_transaction,
    };
    use mockall::predicate::*;

    #[test]
    fn unavailable_local_data_never_faults_a_block_sender() {
        let store_error = BlockArrivalError("header", ValidationError::store_access("read failed"));
        let unavailable =
            BlockArrivalError("header", ValidationError::unresolvable("history pruned"));
        assert!(!store_error.is_consensus_failure());
        assert!(!unavailable.is_consensus_failure());
    }

    /// Create test validation, block receiver, and block fetcher handles.
    fn test_handles() -> (
        ValidationSender,
        ValidationReceiver,
        BlockReceiverHandle,
        BlockFetcherHandle,
        BlockFetcherReceiver,
    ) {
        let (validation_tx, validation_rx) = validation_worker::create_validation_channel();
        let (block_receiver_handle, _block_receiver_rx) = create_block_receiver_channel();
        let (block_fetcher_handle, block_fetcher_rx) = create_block_fetcher_channel();
        (
            validation_tx,
            validation_rx,
            block_receiver_handle,
            block_fetcher_handle,
            block_fetcher_rx,
        )
    }

    #[tokio::test]
    async fn test_handle_share_block_success() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let test_data = load_share_headers_test_data();
        let header: ShareHeader =
            serde_json::from_value(test_data["valid_header"].clone()).unwrap();
        let share_block = empty_share_block_from_header(header);
        let block_hash = share_block.block_hash();

        // Block not yet in store
        chain_store_handle
            .expect_share_block_exists()
            .with(eq(block_hash))
            .returning(|_| false);

        let mut mock_validator = MockDefaultShareValidator::default();
        mock_validator
            .expect_validate_header_on_arrival()
            .returning(|_| Ok(()));
        mock_validator
            .expect_validate_coinbase_proof()
            .returning(|_, _| Ok(()));
        mock_validator
            .expect_validate_block_size()
            .returning(|_| Ok(()));
        mock_validator
            .expect_validate_body_matches_header()
            .returning(|_| Ok(()));

        let (validation_tx, _validation_rx) = validation_worker::create_validation_channel();
        let (block_receiver_handle, mut block_receiver_rx) = create_block_receiver_channel();
        let (block_fetcher_handle, mut block_fetcher_rx) = create_block_fetcher_channel();

        // Spawn a task to respond Ok on the oneshot
        tokio::spawn(async move {
            if let Some(BlockReceiverEvent::ShareBlockReceived { result_tx, .. }) =
                block_receiver_rx.recv().await
            {
                let _ = result_tx.send(Ok(()));
            }
        });

        let peer_id = PeerId::random();
        let result = handle_share_block(
            share_block,
            peer_id,
            &chain_store_handle,
            validation_tx,
            &block_receiver_handle,
            &block_fetcher_handle,
            &mock_validator,
        )
        .await;
        assert!(result.is_ok());

        let fetcher_event = block_fetcher_rx
            .try_recv()
            .expect("Expected BlockRequestCompleted event for new block");
        match fetcher_event {
            BlockFetcherEvent::BlockRequestCompleted(hash) => assert_eq!(hash, block_hash),
            other => panic!("Expected BlockRequestCompleted, got: {other}"),
        }
    }

    #[tokio::test]
    async fn test_handle_share_block_confirmed_duplicate_skips() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let test_data = load_share_headers_test_data();
        let header: ShareHeader =
            serde_json::from_value(test_data["valid_header"].clone()).unwrap();
        let share_block = empty_share_block_from_header(header);
        let block_hash = share_block.block_hash();

        chain_store_handle
            .expect_share_block_exists()
            .with(eq(block_hash))
            .returning(|_| true);
        chain_store_handle
            .expect_is_block_confirmed()
            .with(eq(block_hash))
            .returning(|_| true);

        let mock_validator = MockDefaultShareValidator::default();

        let (
            validation_tx,
            mut validation_rx,
            block_receiver_handle,
            block_fetcher_handle,
            _block_fetcher_rx,
        ) = test_handles();
        let peer_id = PeerId::random();
        let result = handle_share_block(
            share_block,
            peer_id,
            &chain_store_handle,
            validation_tx,
            &block_receiver_handle,
            &block_fetcher_handle,
            &mock_validator,
        )
        .await;
        assert!(result.is_ok());

        assert!(
            validation_rx.try_recv().is_err(),
            "No validation event expected for confirmed duplicate block"
        );
    }

    #[tokio::test]
    async fn test_handle_share_block_unconfirmed_duplicate_triggers_validation() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let test_data = load_share_headers_test_data();
        let header: ShareHeader =
            serde_json::from_value(test_data["valid_header"].clone()).unwrap();
        let share_block = empty_share_block_from_header(header);
        let block_hash = share_block.block_hash();

        chain_store_handle
            .expect_share_block_exists()
            .with(eq(block_hash))
            .returning(|_| true);
        chain_store_handle
            .expect_is_block_confirmed()
            .with(eq(block_hash))
            .returning(|_| false);

        let mock_validator = MockDefaultShareValidator::default();

        let (
            validation_tx,
            mut validation_rx,
            block_receiver_handle,
            block_fetcher_handle,
            mut block_fetcher_rx,
        ) = test_handles();
        let peer_id = PeerId::random();
        let result = handle_share_block(
            share_block,
            peer_id,
            &chain_store_handle,
            validation_tx,
            &block_receiver_handle,
            &block_fetcher_handle,
            &mock_validator,
        )
        .await;
        assert!(result.is_ok());

        let event = validation_rx
            .try_recv()
            .expect("Expected validation event for unconfirmed stored block");
        match event {
            ValidationEvent::ValidateBlockHash(hash) => assert_eq!(hash, block_hash),
            ValidationEvent::ValidateShareBlock(_) => {
                panic!("Expected ValidateBlockHash, got ValidateShareBlock")
            }
        }

        //* A stored block needs no fetch, so its request is cleared
        let fetcher_event = block_fetcher_rx
            .try_recv()
            .expect("Expected BlockRequestCompleted event for unconfirmed duplicate");
        match fetcher_event {
            BlockFetcherEvent::BlockRequestCompleted(hash) => assert_eq!(hash, block_hash),
            other => panic!("Expected BlockRequestCompleted, got: {other}"),
        }
    }

    #[tokio::test]
    async fn test_handle_share_block_invalid_header_rejected() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let test_data = load_share_headers_test_data();
        let header: ShareHeader =
            serde_json::from_value(test_data["tight_target_header"].clone()).unwrap();
        let share_block = empty_share_block_from_header(header);
        let block_hash = share_block.block_hash();

        // Block not yet in store
        chain_store_handle
            .expect_share_block_exists()
            .with(eq(block_hash))
            .returning(|_| false);

        let mut mock_validator = MockDefaultShareValidator::default();
        mock_validator
            .expect_validate_header_on_arrival()
            .returning(|_| {
                Err(ValidationError::consensus(
                    "Insufficient work: block hash does not meet share target",
                ))
            });

        let (
            validation_tx,
            mut validation_rx,
            block_receiver_handle,
            block_fetcher_handle,
            mut block_fetcher_rx,
        ) = test_handles();
        let peer_id = PeerId::random();
        let result = handle_share_block(
            share_block,
            peer_id,
            &chain_store_handle,
            validation_tx,
            &block_receiver_handle,
            &block_fetcher_handle,
            &mock_validator,
        )
        .await;
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("Invalid share header"),
            "Expected invalid share header error"
        );

        // No validation event should be sent for invalid header
        assert!(
            validation_rx.try_recv().is_err(),
            "No validation event expected for invalid header"
        );

        //* The sender is reported, so only the peer the block was requested
        //* from can clear its fetch
        let fetcher_event = block_fetcher_rx
            .try_recv()
            .expect("Expected BlockNotDelivered for a block failing the arrival header check");
        match fetcher_event {
            BlockFetcherEvent::BlockNotDelivered {
                blockhash,
                peer_id: sender,
            } => {
                assert_eq!(blockhash, block_hash);
                assert_eq!(
                    sender, peer_id,
                    "the event must name the peer that sent the block"
                );
            }
            other => panic!("Expected BlockNotDelivered, got: {other}"),
        }
    }

    /// An oversized block is rejected at the DoS gate, before the BlockReceiver
    /// can buffer it. Until this check the only size bound is the transport's
    /// A block whose transactions do not match its header's merkle root is
    /// rejected before it reaches the BlockReceiver.
    ///
    /// A block's identity is its header hash, so without this check a peer can
    /// attach arbitrary transactions -- including in reply to a block we asked
    /// for by hash -- and have them buffered and stored under a hash that says
    /// nothing about them. The header binds the transactions through its
    /// proof's witness root, and checking it needs nothing but the block itself.
    #[tokio::test]
    async fn test_handle_share_block_body_not_matching_header_rejected_before_buffering() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let test_data = load_share_headers_test_data();
        let header: ShareHeader =
            serde_json::from_value(test_data["valid_header"].clone()).unwrap();
        let share_block = empty_share_block_from_header(header);
        let block_hash = share_block.block_hash();

        chain_store_handle
            .expect_share_block_exists()
            .with(eq(block_hash))
            .returning(|_| false);

        let mut mock_validator = MockDefaultShareValidator::default();
        mock_validator
            .expect_validate_header_on_arrival()
            .returning(|_| Ok(()));
        mock_validator
            .expect_validate_coinbase_proof()
            .returning(|_, _| Ok(()));
        mock_validator
            .expect_validate_block_size()
            .returning(|_| Ok(()));
        mock_validator
            .expect_validate_body_matches_header()
            .returning(|_| {
                Err(ValidationError::consensus(
                    "Share transactions witness root a does not match the header's b",
                ))
            });

        let (validation_tx, _validation_rx) = validation_worker::create_validation_channel();
        let (block_receiver_handle, mut block_receiver_rx) = create_block_receiver_channel();
        let (block_fetcher_handle, mut block_fetcher_rx) = create_block_fetcher_channel();

        let peer_id = PeerId::random();
        let result = handle_share_block(
            share_block,
            peer_id,
            &chain_store_handle,
            validation_tx,
            &block_receiver_handle,
            &block_fetcher_handle,
            &mock_validator,
        )
        .await;

        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("does not match its header"),
            "expected a body mismatch rejection"
        );
        assert!(
            block_receiver_rx.try_recv().is_err(),
            "a block whose transactions are not the ones its hash commits to must not be buffered"
        );
        let fetcher_event = block_fetcher_rx
            .try_recv()
            .expect("Expected BlockNotDelivered for a block whose body does not match its header");
        match fetcher_event {
            BlockFetcherEvent::BlockNotDelivered {
                blockhash,
                peer_id: sender,
            } => {
                assert_eq!(blockhash, block_hash);
                assert_eq!(
                    sender, peer_id,
                    "the event must name the peer that sent the block"
                );
            }
            other => panic!("Expected BlockNotDelivered, got: {other}"),
        }
    }

    /// A block whose coinbase proof fails is rejected before it is buffered.
    /// The proof is what binds the share fields to the bitcoin header's proof
    /// of work; without this gate one bitcoin header replays under unlimited
    /// parents, each taking a pending slot it never releases.
    #[tokio::test]
    async fn test_handle_share_block_invalid_coinbase_proof_rejected_before_buffering() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let test_data = load_share_headers_test_data();
        let header: ShareHeader =
            serde_json::from_value(test_data["valid_header"].clone()).unwrap();
        let share_block = empty_share_block_from_header(header);
        let block_hash = share_block.block_hash();

        chain_store_handle
            .expect_share_block_exists()
            .with(eq(block_hash))
            .returning(|_| false);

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

        let (validation_tx, _validation_rx) = validation_worker::create_validation_channel();
        let (block_receiver_handle, mut block_receiver_rx) = create_block_receiver_channel();
        let (block_fetcher_handle, mut block_fetcher_rx) = create_block_fetcher_channel();

        let peer_id = PeerId::random();
        let result = handle_share_block(
            share_block,
            peer_id,
            &chain_store_handle,
            validation_tx,
            &block_receiver_handle,
            &block_fetcher_handle,
            &mock_validator,
        )
        .await;

        assert!(result.is_err());
        assert!(
            result.unwrap_err().to_string().contains("coinbase proof"),
            "expected a coinbase proof rejection"
        );
        assert!(
            block_receiver_rx.try_recv().is_err(),
            "a block not bound to its proof of work must not be buffered"
        );
        let fetcher_event = block_fetcher_rx
            .try_recv()
            .expect("Expected BlockNotDelivered for a block failing its coinbase proof");
        match fetcher_event {
            BlockFetcherEvent::BlockNotDelivered {
                blockhash,
                peer_id: sender,
            } => {
                assert_eq!(blockhash, block_hash);
                assert_eq!(
                    sender, peer_id,
                    "the event must name the peer that sent the block"
                );
            }
            other => panic!("Expected BlockNotDelivered, got: {other}"),
        }
    }

    /// An oversized block is rejected before it is buffered. Without that check
    /// the only bound on a received block is the transport's
    /// `MAX_P2P_MESSAGE_SIZE`, so a single minimum-difficulty share could
    /// otherwise pin up to a megabyte in the pending set.
    #[tokio::test]
    async fn test_handle_share_block_oversized_rejected_before_buffering() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let test_data = load_share_headers_test_data();
        let header: ShareHeader =
            serde_json::from_value(test_data["valid_header"].clone()).unwrap();
        let share_block = empty_share_block_from_header(header);
        let block_hash = share_block.block_hash();

        chain_store_handle
            .expect_share_block_exists()
            .with(eq(block_hash))
            .returning(|_| false);

        let mut mock_validator = MockDefaultShareValidator::default();
        mock_validator
            .expect_validate_header_on_arrival()
            .returning(|_| Ok(()));
        mock_validator
            .expect_validate_coinbase_proof()
            .returning(|_, _| Ok(()));
        mock_validator.expect_validate_block_size().returning(|_| {
            Err(ValidationError::consensus(
                "Block transactions size 5000000 exceeds limit of 204800",
            ))
        });

        let (validation_tx, mut validation_rx) = validation_worker::create_validation_channel();
        let (block_receiver_handle, mut block_receiver_rx) = create_block_receiver_channel();
        let (block_fetcher_handle, mut block_fetcher_rx) = create_block_fetcher_channel();

        let peer_id = PeerId::random();
        let result = handle_share_block(
            share_block,
            peer_id,
            &chain_store_handle,
            validation_tx,
            &block_receiver_handle,
            &block_fetcher_handle,
            &mock_validator,
        )
        .await;

        assert!(result.is_err());
        assert!(
            result.unwrap_err().to_string().contains("Oversized"),
            "Expected oversized share block error"
        );

        assert!(
            block_receiver_rx.try_recv().is_err(),
            "An oversized block must never reach the BlockReceiver"
        );
        assert!(
            validation_rx.try_recv().is_err(),
            "No validation event expected for an oversized block"
        );

        // The fetch stays open, so a bad copy cannot cancel the real
        // block's download.
        let fetcher_event = block_fetcher_rx
            .try_recv()
            .expect("Expected BlockNotDelivered for an oversized block");
        match fetcher_event {
            BlockFetcherEvent::BlockNotDelivered {
                blockhash,
                peer_id: sender,
            } => {
                assert_eq!(blockhash, block_hash);
                assert_eq!(
                    sender, peer_id,
                    "the event must name the peer that sent the block"
                );
            }
            other => panic!("Expected BlockNotDelivered, got: {other}"),
        }
    }

    #[tokio::test]
    async fn test_handle_share_block_confirmed_duplicate_notifies_block_fetcher() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let test_data = load_share_headers_test_data();
        let header: ShareHeader =
            serde_json::from_value(test_data["valid_header"].clone()).unwrap();
        let share_block = empty_share_block_from_header(header);
        let block_hash = share_block.block_hash();

        chain_store_handle
            .expect_share_block_exists()
            .with(eq(block_hash))
            .returning(|_| true);
        chain_store_handle
            .expect_is_block_confirmed()
            .with(eq(block_hash))
            .returning(|_| true);

        let mock_validator = MockDefaultShareValidator::default();

        let (
            validation_tx,
            _validation_rx,
            block_receiver_handle,
            block_fetcher_handle,
            mut block_fetcher_rx,
        ) = test_handles();
        let peer_id = PeerId::random();
        let result = handle_share_block(
            share_block,
            peer_id,
            &chain_store_handle,
            validation_tx,
            &block_receiver_handle,
            &block_fetcher_handle,
            &mock_validator,
        )
        .await;
        assert!(result.is_ok());

        let fetcher_event = block_fetcher_rx
            .try_recv()
            .expect("Expected BlockRequestCompleted event for confirmed duplicate");
        match fetcher_event {
            BlockFetcherEvent::BlockRequestCompleted(hash) => assert_eq!(hash, block_hash),
            other => panic!("Expected BlockRequestCompleted, got: {other}"),
        }
    }

    /// A block whose header commits to a coinbase-shaped transaction after
    /// index 0 is rejected before it is buffered or stored.
    ///
    /// The store refuses such transactions, so the block is rejected here with
    /// a clear error rather than failing to store in the BlockReceiver. The
    /// other arrival checks are mocked to pass; the coinbase position check is
    /// the real one.
    #[tokio::test]
    async fn test_handle_share_block_coinbase_after_index_zero_rejected_before_buffering() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let share_block = TestShareBlockBuilder::new()
            .prev_share_blockhash(
                "0000000086704a35f17580d06f76d4c02d2b1f68774800675fb45f0411205bb5".to_string(),
            )
            .add_transaction(test_coinbase_transaction(1))
            .build();
        let block_hash = share_block.block_hash();

        chain_store_handle
            .expect_share_block_exists()
            .with(eq(block_hash))
            .returning(|_| false);

        let mut mock_validator = MockDefaultShareValidator::default();
        mock_validator
            .expect_validate_header_on_arrival()
            .returning(|_| Ok(()));
        mock_validator
            .expect_validate_coinbase_proof()
            .returning(|_, _| Ok(()));
        mock_validator
            .expect_validate_block_size()
            .returning(|_| Ok(()));
        mock_validator
            .expect_validate_body_matches_header()
            .returning(|_| Ok(()));

        let (validation_tx, mut validation_rx) = validation_worker::create_validation_channel();
        let (block_receiver_handle, mut block_receiver_rx) = create_block_receiver_channel();
        let (block_fetcher_handle, mut block_fetcher_rx) = create_block_fetcher_channel();

        //* Stand in for the BlockReceiver: accept a buffered block, and report
        //* whether one arrived once the handle is dropped
        let block_receiver = tokio::spawn(async move {
            match block_receiver_rx.recv().await {
                Some(BlockReceiverEvent::ShareBlockReceived { result_tx, .. }) => {
                    let _ = result_tx.send(Ok(()));
                    true
                }
                _ => false,
            }
        });

        let peer_id = PeerId::random();
        let result = handle_share_block(
            share_block,
            peer_id,
            &chain_store_handle,
            validation_tx,
            &block_receiver_handle,
            &block_fetcher_handle,
            &mock_validator,
        )
        .await;
        drop(block_receiver_handle);
        let buffered = block_receiver.await.unwrap();

        assert!(
            !buffered,
            "a block with a coinbase after index 0 must not be buffered"
        );
        assert!(
            validation_rx.try_recv().is_err(),
            "no validation event expected for a block rejected on arrival"
        );
        let error = result
            .expect_err("expected the block to be rejected")
            .to_string();
        assert!(
            error.contains("only index 0"),
            "expected a coinbase position rejection, got: {error}"
        );
        let fetcher_event = block_fetcher_rx
            .try_recv()
            .expect("Expected BlockNotDelivered for a block with a coinbase after index 0");
        match fetcher_event {
            BlockFetcherEvent::BlockNotDelivered {
                blockhash,
                peer_id: sender,
            } => {
                assert_eq!(blockhash, block_hash);
                assert_eq!(
                    sender, peer_id,
                    "the event must name the peer that sent the block"
                );
            }
            other => panic!("Expected BlockNotDelivered, got: {other}"),
        }
    }
}
