// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

pub mod receivers;
pub mod senders;

use crate::node::SwarmSend;
use crate::node::messages::{GetData, Message};
use crate::node::organise_worker::CandidateChangedSignal;
use crate::node::p2p_message_handlers::receivers::block_receiver::BlockReceiverHandle;
use crate::node::request_response_handler::block_fetcher::{BlockFetcherEvent, BlockFetcherHandle};
use crate::node::request_response_handler::tx_fetch::TxFetchHandle;
use crate::node::validation_worker::ValidationSender;
use crate::service::p2p_service::RequestContext;
#[cfg(test)]
#[mockall_double::double]
use crate::shares::chain::chain_store_handle::ChainStoreHandle;
#[cfg(not(test))]
use crate::shares::chain::chain_store_handle::ChainStoreHandle;
use crate::shares::validation::ShareValidator;
use crate::utils::time_provider::TimeProvider;
use receivers::getblocks::handle_getblocks;
use receivers::getdata::{handle_getdata_block, handle_getdata_tx};
use receivers::getheaders::handle_getheaders;
use receivers::handshake::handle_handshake;
use receivers::inventory::handle_inventory;
use receivers::request_missing_blocks::request_headers_for_missing_blocks;
use receivers::share_blocks::handle_share_block;
use receivers::share_headers::handle_share_headers;
use receivers::transaction::{handle_transaction_not_found, handle_transaction_received};
use std::error::Error;
use std::sync::Arc;
use tokio::sync::mpsc;
use tracing::{debug, error};

/// Most headers a `ShareHeaders` response carries (before completing the
/// last height).
///
/// Sized so the worst case fits `MAX_P2P_MESSAGE_SIZE`: every header with
/// worst-case fields, its bitcoin merkle root included, and its own coinbase
/// branch of `MAX_COINBASE_MERKLE_BRANCH_LENGTH` entries -- about 1.1 KB a
/// header. Real batches omit the root and share a branch per block template,
/// at well under 1 KB a header.
/// `test_full_share_headers_response_fits_max_message_size` guards it.
pub(crate) const MAX_HEADERS_IN_RESPONSE: usize = 900;

/// The Tower service that processes inbound P2P requests.
pub async fn handle_request<C: Send + Sync, T: TimeProvider + Send + Sync>(
    ctx: RequestContext<C, T>,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    debug!("Received request {} from peer: {}", ctx.request, ctx.peer);
    match ctx.request {
        Message::GetShareHeaders(request) => {
            handle_getheaders(
                request,
                ctx.chain_store_handle,
                ctx.response_channel,
                ctx.swarm_tx,
            )
            .await
        }
        Message::GetShareBlocks(block_hashes, stop_block_hash) => {
            handle_getblocks(
                block_hashes,
                stop_block_hash,
                ctx.chain_store_handle,
                ctx.response_channel,
                ctx.swarm_tx,
            )
            .await
        }
        Message::Inventory(inventory) => {
            handle_inventory(
                inventory,
                ctx.peer,
                ctx.chain_store_handle,
                ctx.response_channel,
                ctx.swarm_tx,
            )
            .await
        }
        Message::NotFound(_) => {
            debug!("Received not found message");
            Ok(())
        }
        Message::GetData(get_data) => {
            debug!("Received get data: {:?}", get_data);
            match get_data {
                GetData::Block(block_hash) => {
                    handle_getdata_block(
                        block_hash,
                        ctx.chain_store_handle,
                        ctx.response_channel,
                        ctx.swarm_tx,
                    )
                    .await
                }
                GetData::Txid(txid) => {
                    handle_getdata_tx(
                        txid,
                        ctx.chain_store_handle,
                        ctx.response_channel,
                        ctx.swarm_tx,
                    )
                    .await
                }
            }
        }
        Message::Transaction(transaction) => {
            debug!("Received transaction from peer {:?}", ctx.peer);
            if let Err(err) = ctx
                .swarm_tx
                .send(SwarmSend::Response(ctx.response_channel, Message::Ack))
                .await
            {
                error!("Failed to send transaction ack to peer {}: {err}", ctx.peer);
                return Err(format!("Failed to send transaction ack: {err}").into());
            }
            handle_transaction_received(ctx.peer, transaction, &ctx.tx_fetch_handle).await;
            Ok(())
        }
        Message::Handshake(handshake_data) => {
            handle_handshake(
                handshake_data,
                ctx.peer,
                ctx.chain_store_handle,
                ctx.response_channel,
                ctx.swarm_tx,
            )
            .await
        }
        Message::ShareBlock(share_block) => {
            if let Err(err) = ctx
                .swarm_tx
                .send(SwarmSend::Response(ctx.response_channel, Message::Ack))
                .await
            {
                error!("Failed to send ShareBlock ack to peer {}: {err}", ctx.peer);
                return Err(format!("Failed to send ShareBlock ack: {err}").into());
            }
            let parent_hash = share_block.header.prev_share_blockhash;
            handle_share_block(
                share_block,
                &ctx.chain_store_handle,
                ctx.validation_tx,
                &ctx.block_receiver_handle,
                &ctx.block_fetcher_handle,
                ctx.share_validator.as_ref(),
            )
            .await?;
            request_headers_for_missing_blocks(
                &[parent_hash],
                ctx.peer,
                ctx.chain_store_handle,
                ctx.swarm_tx,
            )
            .await
        }
        other => {
            debug!("Unexpected request type {other}");
            Ok(())
        }
    }
}

/// Handle a response message received from a peer.
///
/// Unlike handle_request, this is called directly without the Tower service
/// layers (rate limiting, inactivity tracking). Responses are solicited by
/// us and libp2p only delivers them for matching outstanding requests, so
/// peer-protection middleware is unnecessary.
///
/// The swarm_tx channel is provided so that individual response handlers can
/// send follow-up messages (e.g. GetShareBlocks after receiving ShareHeaders)
/// back to the peer.
#[allow(clippy::too_many_arguments)] // wiring constructor: each parameter is a distinct collaborator, a params struct would only move the list
pub async fn handle_response<C: Send + Sync>(
    peer: libp2p::PeerId,
    response: Message,
    chain_store_handle: ChainStoreHandle,
    swarm_tx: mpsc::Sender<SwarmSend<C>>,
    block_fetcher_handle: BlockFetcherHandle,
    validation_tx: ValidationSender,
    candidate_changed_signal: CandidateChangedSignal,
    block_receiver_handle: BlockReceiverHandle,
    share_validator: Arc<dyn ShareValidator + Send + Sync>,
    tx_fetch_handle: TxFetchHandle,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    debug!("Received response {} from peer: {}", response, peer);
    match response {
        Message::ShareHeaders(share_headers) => handle_share_headers(
            peer,
            share_headers,
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            &candidate_changed_signal,
            share_validator.as_ref(),
        )
        .await
        .map_err(|e| {
            error!("Error handling received share headers: {}", e);
            e
        }),
        Message::ShareBlock(share_block) => handle_share_block(
            share_block,
            &chain_store_handle,
            validation_tx,
            &block_receiver_handle,
            &block_fetcher_handle,
            share_validator.as_ref(),
        )
        .await
        .map_err(|e| {
            error!("Failed to add share from response: {}", e);
            format!("Failed to add share from response: {e}").into()
        }),
        Message::NotFound(get_data) => {
            debug!("Received not found response from peer: {}", peer);
            match get_data {
                GetData::Block(block_hash) => {
                    let _ = block_fetcher_handle
                        .send(BlockFetcherEvent::BlockRequestCompleted(block_hash))
                        .await;
                }
                GetData::Txid(txid) => {
                    handle_transaction_not_found(peer, txid, &tx_fetch_handle).await;
                }
            }
            Ok(())
        }
        Message::Transaction(transaction) => {
            handle_transaction_received(peer, transaction, &tx_fetch_handle).await;
            Ok(())
        }
        Message::Ack => {
            debug!("Received Ack response from peer: {}", peer);
            Ok(())
        }
        other => {
            debug!("Unexpected response type from peer {}: {}", peer, other);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::SwarmSend;
    use crate::node::messages::{GetShareHeaders, InventoryMessage};
    use crate::node::organise_worker::create_candidate_changed_signal;
    use crate::node::p2p_message_handlers::receivers::block_receiver::create_block_receiver_channel;
    use crate::node::request_response_handler::block_fetcher::BlockFetcherHandle;
    use crate::node::request_response_handler::block_fetcher::create_block_fetcher_channel;
    use crate::node::request_response_handler::tx_fetch::TxFetchEvent;
    use crate::node::request_response_handler::tx_fetch::create_tx_fetcher_channel;
    use crate::node::validation_worker::ValidationSender;
    use crate::node::validation_worker::create_validation_channel;
    #[mockall_double::double]
    use crate::pool_difficulty::PoolDifficulty;
    #[mockall_double::double]
    use crate::shares::chain::chain_store_handle::ChainStoreHandle;
    use crate::shares::share_block::Txids;
    use crate::shares::validation::MockDefaultShareValidator;
    use crate::test_utils::setup_header_chain_validation_mocks;
    use crate::test_utils::share_header_batch_with_empty_branches;
    use crate::test_utils::{
        TestShareBlockBuilder, test_coinbase_transaction, valid_share_block_from_fixture,
    };
    use crate::utils::time_provider::TestTimeProvider;
    use bitcoin::hashes::Hash as _;
    use bitcoin::{BlockHash, CompactTarget};
    use mockall::predicate::*;
    use std::sync::Arc;
    use std::time::SystemTime;
    use tokio::sync::mpsc;
    use tokio::sync::oneshot;

    /// Create test block fetcher, validation, block receiver, and
    /// transaction fetch handles for handler tests.
    fn test_handles() -> (
        BlockFetcherHandle,
        ValidationSender,
        BlockReceiverHandle,
        TxFetchHandle,
    ) {
        let (block_fetcher_tx, _) = create_block_fetcher_channel();
        let (validation_tx, _) = create_validation_channel();
        let (block_receiver_handle, _) = create_block_receiver_channel();
        let (tx_fetch_handle, _) = create_tx_fetcher_channel();
        (
            block_fetcher_tx,
            validation_tx,
            block_receiver_handle,
            tx_fetch_handle,
        )
    }

    #[tokio::test]
    async fn test_handle_request_getheaders() {
        let peer_id = libp2p::PeerId::random();
        let (swarm_tx, mut swarm_rx) = mpsc::channel(32);
        let response_channel = 1u32;
        let mut chain_store_handle = ChainStoreHandle::default();
        let time_provider = TestTimeProvider::new(SystemTime::now());
        let (block_fetcher_handle, validation_tx, block_receiver_handle, tx_fetch_handle) =
            test_handles();

        // Mock the response headers
        let block1 = TestShareBlockBuilder::new().build();
        let block2 = TestShareBlockBuilder::new().build();

        let block_hashes = vec![block1.block_hash()];
        let stop_block_hash = block2.block_hash();

        let response_headers = vec![block1.header.clone(), block2.header.clone()];

        chain_store_handle
            .expect_get_headers_after()
            .returning(move |_, _, _, _| Ok(response_headers.clone()));

        chain_store_handle
            .expect_get_template_merkle_branches()
            .returning(|_| Ok(Vec::new()));

        let ctx = RequestContext {
            peer: peer_id,
            request: Message::GetShareHeaders(GetShareHeaders::new(
                block_hashes,
                stop_block_hash,
                None,
            )),
            chain_store_handle,
            response_channel,
            swarm_tx,
            time_provider,
            block_fetcher_handle,
            validation_tx,
            block_receiver_handle: block_receiver_handle.clone(),
            share_validator: Arc::new(MockDefaultShareValidator::default()),
            tx_fetch_handle,
        };

        let result = handle_request(ctx).await;
        assert!(result.is_ok());

        // Verify swarm message
        if let Some(SwarmSend::Response(channel, Message::ShareHeaders(headers))) =
            swarm_rx.recv().await
        {
            assert_eq!(channel, response_channel);
            assert_eq!(
                headers.headers().to_vec(),
                vec![block1.header, block2.header]
            );
        } else {
            panic!("Expected SwarmSend::Response with ShareHeaders message");
        }
    }

    #[tokio::test]
    async fn test_handle_get_share_blocks() {
        let peer_id = libp2p::PeerId::random();
        let (swarm_tx, mut swarm_rx) = mpsc::channel(32);
        let (response_channel, _response_channel_rx) = oneshot::channel::<Message>();
        let mut chain_store_handle = ChainStoreHandle::default();
        let time_provider = TestTimeProvider::new(SystemTime::now());
        let (block_fetcher_handle, validation_tx, block_receiver_handle, tx_fetch_handle) =
            test_handles();

        // Create test blocks that will be returned
        let block1 = TestShareBlockBuilder::new().build();
        let block2 = TestShareBlockBuilder::new().build();

        let block_hashes: Vec<BlockHash> = vec![block1.block_hash(), block2.block_hash()];
        let stop_block_hash = block2.block_hash();

        // Set up mock expectations
        chain_store_handle
            .expect_get_blockhashes_for_locator()
            .returning(move |_, _, _| Ok(vec![block1.block_hash(), block2.block_hash()]));

        let ctx = RequestContext {
            peer: peer_id,
            request: Message::GetShareBlocks(block_hashes.clone(), stop_block_hash),
            chain_store_handle,
            response_channel,
            swarm_tx,
            time_provider,
            block_fetcher_handle,
            validation_tx,
            block_receiver_handle: block_receiver_handle.clone(),
            share_validator: Arc::new(MockDefaultShareValidator::default()),
            tx_fetch_handle,
        };

        let result = handle_request(ctx).await;

        assert!(result.is_ok());

        // Verify swarm message
        if let Some(SwarmSend::Response(
            _,
            Message::Inventory(InventoryMessage::BlockHashes(hashes)),
        )) = swarm_rx.recv().await
        {
            assert_eq!(hashes, block_hashes);
        } else {
            panic!("Expected SwarmSend::Response with Inventory message");
        }
    }

    #[tokio::test]
    async fn test_handle_request_inventory_for_blocks() {
        let peer_id = libp2p::PeerId::random();
        let (swarm_tx, mut swarm_rx) = mpsc::channel(32);
        let (response_channel_tx, _response_channel_rx) = oneshot::channel::<Message>();
        let mut chain_store_handle = ChainStoreHandle::default();
        let time_provider = TestTimeProvider::new(SystemTime::now());
        let (block_fetcher_handle, validation_tx, block_receiver_handle, tx_fetch_handle) =
            test_handles();

        let block_hash1 = "0000000000000000000000000000000000000000000000000000000000000001"
            .parse::<BlockHash>()
            .unwrap();
        let block_hash2 = "0000000000000000000000000000000000000000000000000000000000000002"
            .parse::<BlockHash>()
            .unwrap();

        let block_hashes = vec![block_hash1, block_hash2];
        let missing = vec![block_hash1];

        chain_store_handle.expect_is_current().returning(|| true);
        chain_store_handle
            .expect_get_missing_blockhashes()
            .returning(move |_| missing.clone());
        chain_store_handle
            .expect_build_locator()
            .return_once(|_| Ok(vec![BlockHash::all_zeros()]));

        let inventory = InventoryMessage::BlockHashes(block_hashes);

        let ctx = RequestContext {
            peer: peer_id,
            request: Message::Inventory(inventory),
            chain_store_handle,
            response_channel: response_channel_tx,
            swarm_tx,
            time_provider,
            block_fetcher_handle,
            validation_tx,
            block_receiver_handle: block_receiver_handle.clone(),
            share_validator: Arc::new(MockDefaultShareValidator::default()),
            tx_fetch_handle,
        };

        let result = handle_request(ctx).await;
        assert!(result.is_ok());

        if let Some(SwarmSend::Response(_, Message::Ack)) = swarm_rx.recv().await {
        } else {
            panic!("Expected SwarmSend::Response with Ack message");
        }

        if let Some(SwarmSend::Request(sent_peer, Message::GetShareHeaders(_))) =
            swarm_rx.recv().await
        {
            assert_eq!(sent_peer, peer_id);
        } else {
            panic!("Expected SwarmSend::Request with GetShareHeaders message");
        }

        assert!(
            swarm_rx.try_recv().is_err(),
            "No additional messages expected"
        );
    }

    #[tokio::test]
    async fn test_handle_request_inventory_for_txns() {
        let peer_id = libp2p::PeerId::random();
        let (swarm_tx, mut swarm_rx) = mpsc::channel(32);
        let (response_channel_tx, _response_channel_rx) = oneshot::channel::<Message>();
        let chain_store_handle = ChainStoreHandle::default();
        let time_provider = TestTimeProvider::new(SystemTime::now());
        let (block_fetcher_handle, validation_tx, block_receiver_handle, tx_fetch_handle) =
            test_handles();

        let tx_hashes: Vec<bitcoin::Txid> = vec![
            "0000000000000000000000000000000000000000000000000000000000000001"
                .parse()
                .unwrap(),
            "0000000000000000000000000000000000000000000000000000000000000002"
                .parse()
                .unwrap(),
        ];
        let inventory = InventoryMessage::TransactionHashes(Txids(tx_hashes));

        let ctx = RequestContext {
            peer: peer_id,
            request: Message::Inventory(inventory),
            chain_store_handle,
            response_channel: response_channel_tx,
            swarm_tx,
            time_provider,
            block_fetcher_handle,
            validation_tx,
            block_receiver_handle: block_receiver_handle.clone(),
            share_validator: Arc::new(MockDefaultShareValidator::default()),
            tx_fetch_handle,
        };

        let result = handle_request(ctx).await;
        assert!(result.is_ok());

        if let Some(SwarmSend::Response(_, Message::Ack)) = swarm_rx.recv().await {
        } else {
            panic!("Expected SwarmSend::Response with Ack message");
        }

        assert!(
            swarm_rx.try_recv().is_err(),
            "No additional messages expected for TransactionHashes inventory"
        );
    }

    #[tokio::test]
    async fn test_handle_request_not_found() {
        let peer_id = libp2p::PeerId::random();
        let (swarm_tx, _swarm_rx) = mpsc::channel(32);
        let (response_channel_tx, _response_channel_rx) = oneshot::channel::<Message>();
        let chain_store_handle = ChainStoreHandle::default();
        let time_provider = TestTimeProvider::new(SystemTime::now());
        let (block_fetcher_handle, validation_tx, block_receiver_handle, tx_fetch_handle) =
            test_handles();

        let ctx = RequestContext {
            peer: peer_id,
            request: Message::NotFound(GetData::Block(BlockHash::all_zeros())),
            chain_store_handle,
            response_channel: response_channel_tx,
            swarm_tx,
            time_provider,
            block_fetcher_handle,
            validation_tx,
            block_receiver_handle: block_receiver_handle.clone(),
            share_validator: Arc::new(MockDefaultShareValidator::default()),
            tx_fetch_handle,
        };

        let result = handle_request(ctx).await;

        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_handle_request_get_data_for_block_confirmed() {
        let peer_id = libp2p::PeerId::random();
        let (swarm_tx, mut swarm_rx) = mpsc::channel(32);
        let response_channel = 1u32;
        let mut chain_store_handle = ChainStoreHandle::default();
        let time_provider = TestTimeProvider::new(SystemTime::now());
        let (block_fetcher_handle, validation_tx, block_receiver_handle, tx_fetch_handle) =
            test_handles();

        let block = TestShareBlockBuilder::new().build();
        let block_hash = block.block_hash();
        let expected_block = block.clone();

        chain_store_handle
            .expect_get_share()
            .returning(move |_| Some(block.clone()));
        chain_store_handle
            .expect_is_confirmed_or_confirmed_uncle()
            .returning(|_| true);

        let get_data = GetData::Block(block_hash);

        let ctx = RequestContext {
            peer: peer_id,
            request: Message::GetData(get_data),
            chain_store_handle,
            response_channel,
            swarm_tx,
            time_provider,
            block_fetcher_handle,
            validation_tx,
            block_receiver_handle: block_receiver_handle.clone(),
            share_validator: Arc::new(MockDefaultShareValidator::default()),
            tx_fetch_handle,
        };

        let result = handle_request(ctx).await;
        assert!(result.is_ok());

        if let Some(SwarmSend::Response(channel, Message::ShareBlock(share_block))) =
            swarm_rx.recv().await
        {
            assert_eq!(channel, response_channel);
            assert_eq!(share_block, expected_block);
        } else {
            panic!("Expected SwarmSend::Response with ShareBlock message");
        }
    }

    #[tokio::test]
    async fn test_handle_request_get_data_for_block_not_found() {
        let peer_id = libp2p::PeerId::random();
        let (swarm_tx, mut swarm_rx) = mpsc::channel(32);
        let response_channel = 1u32;
        let mut chain_store_handle = ChainStoreHandle::default();
        let time_provider = TestTimeProvider::new(SystemTime::now());
        let (block_fetcher_handle, validation_tx, block_receiver_handle, tx_fetch_handle) =
            test_handles();

        let block_hash = "0000000000000000000000000000000000000000000000000000000000000001"
            .parse::<BlockHash>()
            .unwrap();

        chain_store_handle.expect_get_share().returning(|_| None);

        let get_data = GetData::Block(block_hash);

        let ctx = RequestContext {
            peer: peer_id,
            request: Message::GetData(get_data),
            chain_store_handle,
            response_channel,
            swarm_tx,
            time_provider,
            block_fetcher_handle,
            validation_tx,
            block_receiver_handle: block_receiver_handle.clone(),
            share_validator: Arc::new(MockDefaultShareValidator::default()),
            tx_fetch_handle,
        };

        let result = handle_request(ctx).await;
        assert!(result.is_ok());

        if let Some(SwarmSend::Response(channel, Message::NotFound(GetData::Block(hash)))) =
            swarm_rx.recv().await
        {
            assert_eq!(channel, response_channel);
            assert_eq!(hash, block_hash);
        } else {
            panic!("Expected SwarmSend::Response with NotFound message");
        }
    }

    #[tokio::test]
    async fn test_handle_request_get_data_for_txn_serves_confirmed_transaction() {
        let peer_id = libp2p::PeerId::random();
        let (swarm_tx, mut swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (response_channel_tx, _response_channel_rx) = oneshot::channel::<Message>();
        let mut chain_store_handle = ChainStoreHandle::default();
        let time_provider = TestTimeProvider::new(SystemTime::now());
        let (block_fetcher_handle, validation_tx, block_receiver_handle, tx_fetch_handle) =
            test_handles();

        let transaction = test_coinbase_transaction(1);
        let txid = transaction.compute_txid();

        chain_store_handle
            .expect_get_tx()
            .returning(move |_| Ok(transaction.clone()));

        let get_data = GetData::Txid(txid);

        let ctx = RequestContext {
            peer: peer_id,
            request: Message::GetData(get_data),
            chain_store_handle,
            response_channel: response_channel_tx,
            swarm_tx,
            time_provider,
            block_fetcher_handle,
            validation_tx,
            block_receiver_handle: block_receiver_handle.clone(),
            share_validator: Arc::new(MockDefaultShareValidator::default()),
            tx_fetch_handle,
        };

        let result = handle_request(ctx).await;

        assert!(result.is_ok());
        if let Some(SwarmSend::Response(_, Message::Transaction(served))) = swarm_rx.recv().await {
            assert_eq!(served.compute_txid(), txid);
        } else {
            panic!("Expected SwarmSend::Response with Transaction message");
        }
    }

    #[tokio::test]
    async fn test_handle_request_transaction_acks_and_resolves_fetch() {
        let peer_id = libp2p::PeerId::random();
        let (swarm_tx, mut swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);
        let (response_channel_tx, _response_channel_rx) = oneshot::channel::<Message>();
        let chain_store_handle = ChainStoreHandle::default();
        let time_provider = TestTimeProvider::new(SystemTime::now());
        let (block_fetcher_handle, validation_tx, block_receiver_handle, _) = test_handles();
        let (tx_fetch_handle, mut tx_fetch_rx) = create_tx_fetcher_channel();

        // Create a test transaction
        let transaction = test_coinbase_transaction(1);
        let txid = transaction.compute_txid();

        let ctx = RequestContext {
            peer: peer_id,
            request: Message::Transaction(transaction),
            chain_store_handle,
            response_channel: response_channel_tx,
            swarm_tx,
            time_provider,
            block_fetcher_handle,
            validation_tx,
            block_receiver_handle: block_receiver_handle.clone(),
            share_validator: Arc::new(MockDefaultShareValidator::default()),
            tx_fetch_handle,
        };

        let result = handle_request(ctx).await;

        assert!(result.is_ok());
        if let Some(SwarmSend::Response(_, Message::Ack)) = swarm_rx.recv().await {
        } else {
            panic!("Expected SwarmSend::Response with Ack message");
        }
        match tx_fetch_rx.try_recv().expect("Expected fetcher event") {
            TxFetchEvent::TransactionReceived {
                peer: received_peer,
                transaction: received,
            } => {
                assert_eq!(received_peer, peer_id);
                assert_eq!(received.compute_txid(), txid);
            }
            other => panic!("Expected TransactionReceived fetch event, got: {other}"),
        }
    }

    #[tokio::test]
    async fn test_handle_request_share_headers() {
        let peer_id = libp2p::PeerId::random();
        let (swarm_tx, _swarm_rx) = mpsc::channel(32);
        let (response_channel_tx, _response_channel_rx) = oneshot::channel::<Message>();
        let mut chain_store_handle = ChainStoreHandle::default();
        let time_provider = TestTimeProvider::new(SystemTime::now());
        let (block_fetcher_handle, validation_tx, block_receiver_handle, tx_fetch_handle) =
            test_handles();

        // Create test share headers
        let block1 = TestShareBlockBuilder::new().build();
        let block2 = TestShareBlockBuilder::new().build();

        let share_headers = vec![block1.header.clone(), block2.header.clone()];

        // Set up mock expectations for processing headers
        chain_store_handle
            .expect_get_headers_for_locator()
            .returning(|_, _, _| Ok(vec![]));
        chain_store_handle
            .expect_get_template_merkle_branches()
            .returning(|_| Ok(Vec::new()));

        let ctx = RequestContext {
            peer: peer_id,
            request: Message::ShareHeaders(share_header_batch_with_empty_branches(share_headers)),
            chain_store_handle,
            response_channel: response_channel_tx,
            swarm_tx,
            time_provider,
            block_fetcher_handle,
            validation_tx,
            block_receiver_handle: block_receiver_handle.clone(),
            share_validator: Arc::new(MockDefaultShareValidator::default()),
            tx_fetch_handle,
        };

        let result = handle_request(ctx).await;

        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_handle_request_share_block_sends_ack_and_processes() {
        let peer_id = libp2p::PeerId::random();
        let (swarm_tx, mut swarm_rx) = mpsc::channel(32);
        let response_channel = 1u32;
        let mut chain_store_handle = ChainStoreHandle::default();
        let time_provider = TestTimeProvider::new(SystemTime::now());
        let (block_fetcher_handle, validation_tx, block_receiver_handle, tx_fetch_handle) =
            test_handles();

        let share_block = valid_share_block_from_fixture();

        // Block already confirmed -- simplest path through handle_share_block
        chain_store_handle
            .expect_share_block_exists()
            .returning(|_| true);
        chain_store_handle
            .expect_is_block_confirmed()
            .returning(|_| true);
        // Chain not current, so request_headers_for_missing_blocks is a no-op
        chain_store_handle.expect_is_current().returning(|| false);

        let ctx = RequestContext {
            peer: peer_id,
            request: Message::ShareBlock(share_block),
            chain_store_handle,
            response_channel,
            swarm_tx,
            time_provider,
            block_fetcher_handle,
            validation_tx,
            block_receiver_handle,
            share_validator: Arc::new(MockDefaultShareValidator::default()),
            tx_fetch_handle,
        };

        let result = handle_request(ctx).await;
        assert!(result.is_ok());

        let ack_message = swarm_rx.recv().await.unwrap();
        match ack_message {
            SwarmSend::Response(channel, Message::Ack) => {
                assert_eq!(channel, 1u32);
            }
            _ => panic!("Expected SwarmSend::Response with Ack"),
        }

        assert!(
            swarm_rx.try_recv().is_err(),
            "No additional messages expected"
        );
    }

    #[tokio::test]
    async fn test_handle_request_share_block_missing_parent_sends_getheaders() {
        let peer_id = libp2p::PeerId::random();
        let (swarm_tx, mut swarm_rx) = mpsc::channel(32);
        let response_channel = 5u32;
        let mut chain_store_handle = ChainStoreHandle::default();
        let time_provider = TestTimeProvider::new(SystemTime::now());
        let (block_fetcher_handle, validation_tx, block_receiver_handle, tx_fetch_handle) =
            test_handles();

        let share_block = valid_share_block_from_fixture();
        let parent_hash = share_block.header.prev_share_blockhash;

        // Block already confirmed -- simplest path through handle_share_block
        chain_store_handle
            .expect_share_block_exists()
            .returning(|_| true);
        chain_store_handle
            .expect_is_block_confirmed()
            .returning(|_| true);

        // Chain is current and parent is missing -- should trigger getheaders
        chain_store_handle.expect_is_current().returning(|| true);
        let missing = vec![parent_hash];
        chain_store_handle
            .expect_get_missing_blockhashes()
            .with(eq(vec![parent_hash]))
            .returning(move |_| missing.clone());
        chain_store_handle
            .expect_build_locator()
            .return_once(|_| Ok(vec![BlockHash::all_zeros()]));

        let ctx = RequestContext {
            peer: peer_id,
            request: Message::ShareBlock(share_block),
            chain_store_handle,
            response_channel,
            swarm_tx,
            time_provider,
            block_fetcher_handle,
            validation_tx,
            block_receiver_handle,
            share_validator: Arc::new(MockDefaultShareValidator::default()),
            tx_fetch_handle,
        };

        let result = handle_request(ctx).await;
        assert!(result.is_ok());

        let ack_message = swarm_rx.recv().await.unwrap();
        match ack_message {
            SwarmSend::Response(channel, Message::Ack) => {
                assert_eq!(channel, 5u32);
            }
            _ => panic!("Expected SwarmSend::Response with Ack"),
        }

        let getheaders_message = swarm_rx.recv().await.unwrap();
        match getheaders_message {
            SwarmSend::Request(
                sent_peer,
                Message::GetShareHeaders(GetShareHeaders {
                    locator,
                    stop: stop_hash,
                    ..
                }),
            ) => {
                assert_eq!(sent_peer, peer_id);
                assert_eq!(locator, vec![BlockHash::all_zeros()]);
                assert_eq!(stop_hash, BlockHash::all_zeros());
            }
            _ => panic!("Expected SwarmSend::Request with GetShareHeaders"),
        }

        assert!(
            swarm_rx.try_recv().is_err(),
            "No additional messages expected"
        );
    }

    #[tokio::test]
    async fn test_handle_response_share_headers() {
        let peer_id = libp2p::PeerId::random();
        let mut chain_store_handle = ChainStoreHandle::default();

        let mut mock_validator = MockDefaultShareValidator::default();
        mock_validator
            .expect_validate_header_on_arrival()
            .returning(|_| Ok(()));
        mock_validator
            .expect_validate_coinbase_proof()
            .returning(|_, _| Ok(()));
        mock_validator
            .expect_validate_uncles()
            .returning(|_, _| Ok(()));
        let mut pool_difficulty = PoolDifficulty::default();
        pool_difficulty
            .expect_calculate_target_clamped()
            .returning(|_, _| {
                CompactTarget::from_consensus(crate::shares::share_block::MAX_POOL_TARGET)
            });
        mock_validator
            .expect_pool_difficulty()
            .return_const(pool_difficulty);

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
        setup_header_chain_validation_mocks(&mut chain_store_handle);

        let (swarm_tx, _swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);

        let mut header1 = TestShareBlockBuilder::new().build().header;
        header1.bits = CompactTarget::from_consensus(crate::shares::share_block::MAX_POOL_TARGET);
        let mut header2 = TestShareBlockBuilder::new()
            .nonce(0xe9695792) // doesn't matter, as we don't compare block hash to target
            .build()
            .header;
        header2.bits = CompactTarget::from_consensus(crate::shares::share_block::MAX_POOL_TARGET);
        header2.prev_share_blockhash = header1.block_hash();
        let share_headers = vec![header1, header2];

        let (block_fetcher_handle, validation_tx, block_receiver_handle, tx_fetch_handle) =
            test_handles();
        let result = handle_response(
            peer_id,
            Message::ShareHeaders(share_header_batch_with_empty_branches(share_headers)),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            validation_tx,
            create_candidate_changed_signal(),
            block_receiver_handle,
            Arc::new(mock_validator),
            tx_fetch_handle,
        )
        .await;

        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_handle_response_not_found_notifies_block_fetcher() {
        let peer_id = libp2p::PeerId::random();
        let chain_store_handle = ChainStoreHandle::default();
        let (swarm_tx, _swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);

        let (block_fetcher_handle, mut block_fetcher_rx) = create_block_fetcher_channel();
        let (validation_tx, _) = create_validation_channel();
        let (block_receiver_handle, _) = create_block_receiver_channel();
        let (tx_fetch_handle, _) = create_tx_fetcher_channel();

        let block_hash = BlockHash::all_zeros();
        let result = handle_response(
            peer_id,
            Message::NotFound(GetData::Block(block_hash)),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            validation_tx,
            create_candidate_changed_signal(),
            block_receiver_handle,
            Arc::new(MockDefaultShareValidator::default()),
            tx_fetch_handle,
        )
        .await;

        assert!(result.is_ok());

        let event = block_fetcher_rx
            .try_recv()
            .expect("Expected BlockRequestCompleted event from NotFound handler");
        match event {
            BlockFetcherEvent::BlockRequestCompleted(hash) => {
                assert_eq!(hash, block_hash);
            }
            other => panic!("Expected BlockRequestCompleted, got: {other}"),
        }
    }

    #[tokio::test]
    async fn test_handle_response_not_found_resolves_tx_flight() {
        let peer_id = libp2p::PeerId::random();
        let chain_store_handle = ChainStoreHandle::default();
        let (swarm_tx, _swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);

        let (block_fetcher_handle, validation_tx, block_receiver_handle, _) = test_handles();
        let (tx_fetch_handle, mut tx_fetch_rx) = create_tx_fetcher_channel();

        let txid = bitcoin::Txid::all_zeros();
        let result = handle_response(
            peer_id,
            Message::NotFound(GetData::Txid(txid)),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            validation_tx,
            block_receiver_handle,
            Arc::new(MockDefaultShareValidator::default()),
            tx_fetch_handle,
        )
        .await;

        assert!(result.is_ok());
        match tx_fetch_rx.try_recv().expect("Expected fetcher event") {
            TxFetchEvent::TransactionNotFound {
                peer: found_peer,
                txid: found,
            } => {
                assert_eq!(found_peer, peer_id);
                assert_eq!(found, txid);
            }
            other => panic!("Expected TransactionNotFound fetch event, got: {other}"),
        }
    }

    #[tokio::test]
    async fn test_handle_response_transaction_forwards_to_fetcher() {
        let peer_id = libp2p::PeerId::random();
        let chain_store_handle = ChainStoreHandle::default();
        let (swarm_tx, _swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);

        let (block_fetcher_handle, validation_tx, block_receiver_handle, _) = test_handles();
        let (tx_fetch_handle, mut tx_fetch_rx) = create_tx_fetcher_channel();

        let transaction = test_coinbase_transaction(1);
        let txid = transaction.compute_txid();
        let result = handle_response(
            peer_id,
            Message::Transaction(transaction),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            validation_tx,
            block_receiver_handle,
            Arc::new(MockDefaultShareValidator::default()),
            tx_fetch_handle,
        )
        .await;

        assert!(result.is_ok());
        match tx_fetch_rx.try_recv().expect("Expected fetcher event") {
            TxFetchEvent::TransactionReceived {
                peer: received_peer,
                transaction: received,
            } => {
                assert_eq!(received_peer, peer_id);
                assert_eq!(received.compute_txid(), txid);
            }
            other => panic!("Expected TransactionReceived fetch event, got: {other}"),
        }
    }

    #[tokio::test]
    async fn test_handle_response_inventory() {
        let peer_id = libp2p::PeerId::random();
        let chain_store_handle = ChainStoreHandle::default();
        let (swarm_tx, _swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);

        let block_hashes = vec![
            "0000000000000000000000000000000000000000000000000000000000000001"
                .parse::<BlockHash>()
                .unwrap(),
        ];
        let inventory = InventoryMessage::BlockHashes(block_hashes);

        let (block_fetcher_handle, validation_tx, block_receiver_handle, tx_fetch_handle) =
            test_handles();
        let result = handle_response(
            peer_id,
            Message::Inventory(inventory),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            validation_tx,
            create_candidate_changed_signal(),
            block_receiver_handle,
            Arc::new(MockDefaultShareValidator::default()),
            tx_fetch_handle,
        )
        .await;

        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_handle_response_unexpected_message() {
        let peer_id = libp2p::PeerId::random();
        let chain_store_handle = ChainStoreHandle::default();
        let (swarm_tx, _swarm_rx) = mpsc::channel::<SwarmSend<oneshot::Sender<Message>>>(32);

        let (block_fetcher_handle, validation_tx, block_receiver_handle, tx_fetch_handle) =
            test_handles();
        let result = handle_response(
            peer_id,
            Message::GetData(GetData::Block(BlockHash::all_zeros())),
            chain_store_handle,
            swarm_tx,
            block_fetcher_handle,
            validation_tx,
            create_candidate_changed_signal(),
            block_receiver_handle,
            Arc::new(MockDefaultShareValidator::default()),
            tx_fetch_handle,
        )
        .await;

        assert!(result.is_ok());
    }
}
