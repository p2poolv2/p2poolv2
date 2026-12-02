// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Store handle providing direct reads and serialized writes.
//!
//! `StoreHandle` combines an `Arc<Store>` for direct read access with a
//! write channel for serialized database writes. This allows fast reads
//! while ensuring all writes are processed sequentially.

use super::{StoreError, WriteCommand, WriteSender};
use crate::accounting::payout::simple_pplns::SimplePplnsShare;
use crate::shares::share_block::{ShareBlock, ShareHeader};
use crate::store::Store;
use crate::store::found_block::{FoundBlock, LatestFoundBlocks};
use crate::store::prune_blocks::PruneStats;
use crate::store::stored_user::StoredUser;
use crate::store::transaction_store::PrevoutCheck;
use bitcoin::{BlockHash, TxMerkleNode, Txid, Work};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::oneshot;

/// Handle for interacting with the store.
///
/// Provides direct read access via `Arc<Store>` and serialized write
/// access through a channel to the `StoreWriter` task.
#[derive(Clone)]
pub struct StoreHandle {
    store: Arc<Store>,
    write_tx: WriteSender,
}

impl StoreHandle {
    /// Create a new store handle.
    pub fn new(store: Arc<Store>, write_tx: WriteSender) -> Self {
        Self { store, write_tx }
    }

    /// Get direct access to the underlying store for read operations.
    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    // ========================================================================
    // DIRECT READS - These delegate directly to Store (may block briefly)
    // ========================================================================

    /// Retrieve all previous outputs spent by a transaction's inputs.
    pub fn get_all_prevouts(
        &self,
        transaction: &bitcoin::Transaction,
    ) -> Result<Vec<(usize, bitcoin::TxOut)>, StoreError> {
        self.store.get_all_prevouts(transaction)
    }

    /// Batch-read all outpoints from the Outputs CF and check the rules that
    /// depend only on the spending block: existence, coinbase root window, and
    /// coinbase maturity. A violation comes back as `PrevoutCheck::Rejected`;
    /// `Err` means the read itself failed.
    pub fn check_prevouts(
        &self,
        outpoints: &[bitcoin::OutPoint],
        spending_height: u32,
        min_coinbase_root_height: u32,
        coinbase_maturity: usize,
    ) -> Result<PrevoutCheck, StoreError> {
        self.store.check_prevouts(
            outpoints,
            spending_height,
            min_coinbase_root_height,
            coinbase_maturity,
        )
    }

    /// Return true when every listed block, and every uncle it references,
    /// either has its block body stored or sits below `prune_height`, where
    /// bodies are never fetched.
    pub fn all_block_and_uncle_data_available(
        &self,
        blockhashes: &[BlockHash],
        prune_height: u32,
    ) -> Result<bool, StoreError> {
        self.store
            .all_block_and_uncle_data_available(blockhashes, prune_height)
    }

    /// Retrieve a single transaction output by txid and output index.
    pub fn get_output(
        &self,
        txid: &bitcoin::Txid,
        vout: u32,
    ) -> Result<bitcoin::TxOut, StoreError> {
        self.store.get_output(txid, vout)
    }

    /// Check whether a share block exists without deserializing it.
    pub fn share_block_exists(&self, blockhash: &BlockHash) -> bool {
        self.store.share_block_exists(blockhash)
    }

    /// Return the first blockhash from the slice that has a header in the store.
    pub fn first_existing_share_header(&self, blockhashes: &[BlockHash]) -> Option<BlockHash> {
        self.store.first_existing_share_header(blockhashes)
    }

    /// Get a share from the store.
    pub fn get_share(&self, blockhash: &BlockHash) -> Option<ShareBlock> {
        self.store.get_share(blockhash)
    }

    /// The txids of a share's sharechain transactions in block order, read
    /// from the `BlockTxids` CF alone. Empty when the share's body is not
    /// stored, as for a share below the prune target.
    pub fn get_block_txids(&self, blockhash: &BlockHash) -> Result<Vec<Txid>, StoreError> {
        Ok(self.store.get_block_transaction_ids(blockhash)?.txids())
    }

    /// Get the share at the current chain tip.
    pub fn get_share_at_tip(&self) -> Option<ShareBlock> {
        self.store.get_share_at_tip()
    }

    /// Get share headers for multiple blockhashes.
    pub fn get_share_headers(
        &self,
        blockhashes: &[BlockHash],
    ) -> Result<Vec<(BlockHash, ShareHeader)>, StoreError> {
        self.store.get_share_headers(blockhashes)
    }

    /// Get a share header from the store.
    pub fn get_share_header(
        &self,
        blockhash: &BlockHash,
    ) -> Result<Option<ShareHeader>, StoreError> {
        self.store.get_share_header(blockhash)
    }

    /// Get multiple shares from the store.
    pub fn get_shares(
        &self,
        blockhashes: &[BlockHash],
    ) -> Result<HashMap<BlockHash, ShareBlock>, StoreError> {
        self.store.get_shares(blockhashes)
    }

    /// Get shares at a specific height.
    pub fn get_shares_at_height(
        &self,
        height: u32,
    ) -> Result<HashMap<BlockHash, ShareBlock>, StoreError> {
        self.store.get_shares_at_height(height)
    }

    /// Get blockhashes for a specific height.
    pub fn get_blockhashes_for_height(&self, height: u32) -> Vec<BlockHash> {
        self.store.get_blockhashes_for_height(height)
    }

    /// Check which blockhashes are missing from the store.
    pub fn get_missing_blockhashes(&self, blockhashes: &[BlockHash]) -> Vec<BlockHash> {
        self.store.get_missing_blockhashes(blockhashes)
    }

    /// Get the genesis blockhash from the chain.
    pub fn get_genesis_blockhash(&self) -> Option<BlockHash> {
        self.store.get_genesis_blockhash()
    }

    /// Get the current chain tip from the confirmed chain.
    pub fn get_chain_tip(&self) -> Result<BlockHash, StoreError> {
        self.store.get_chain_tip()
    }

    /// Get the total work of the chain.
    pub fn get_total_work(&self) -> Result<Work, StoreError> {
        self.store.get_total_work()
    }

    /// Get every bitcoin block found by the pool, ordered by bitcoin height.
    pub fn get_found_blocks(&self) -> Result<Vec<FoundBlock>, StoreError> {
        self.store.get_found_blocks()
    }

    /// Get the `limit` most recent found bitcoin blocks, highest bitcoin
    /// height first, with a count of entries bounded by `scan_limit`.
    pub fn get_latest_found_blocks(
        &self,
        limit: usize,
        scan_limit: usize,
    ) -> Result<LatestFoundBlocks, StoreError> {
        self.store.get_latest_found_blocks(limit, scan_limit)
    }

    /// Get the confirmed blockhash at a specific height.
    pub fn get_confirmed_at_height(&self, height: u32) -> Result<BlockHash, StoreError> {
        self.store.get_confirmed_at_height(height)
    }

    /// Get all PPLNS shares.
    pub fn get_pplns_shares(&self) -> Vec<SimplePplnsShare> {
        self.store.get_pplns_shares()
    }

    /// Get PPLNS shares with filtering.
    pub fn get_pplns_shares_filtered(
        &self,
        limit: Option<usize>,
        start_time: Option<u64>,
        end_time: Option<u64>,
    ) -> Vec<SimplePplnsShare> {
        self.store
            .get_pplns_shares_filtered(limit, start_time, end_time)
    }

    /// Get user by user ID.
    pub fn get_user_by_id(&self, user_id: u64) -> Result<Option<StoredUser>, StoreError> {
        self.store.get_user_by_id(user_id)
    }

    /// Get user by btcaddress.
    pub fn get_user_by_btcaddress(
        &self,
        btcaddress: &str,
    ) -> Result<Option<StoredUser>, StoreError> {
        self.store.get_user_by_btcaddress(btcaddress)
    }

    /// Get bitcoin addresses for multiple user IDs.
    pub fn get_btcaddresses_for_user_ids(
        &self,
        user_ids: &[u64],
    ) -> Result<Vec<(u64, String)>, StoreError> {
        self.store.get_btcaddresses_for_user_ids(user_ids)
    }

    /// Get children blockhashes for a given blockhash.
    pub fn get_children_blockhashes(
        &self,
        blockhash: &BlockHash,
    ) -> Result<Option<Vec<BlockHash>>, StoreError> {
        self.store.get_children_blockhashes(blockhash)
    }

    // ========================================================================
    // SERIALIZED WRITES - These go through the channel to StoreWriter
    //
    // The reason to use serialized writes through a worker is to
    // avoid rocksdb write stalls to block all tokio threads. This
    // pattern comes highly recommended in the tokio/rocksdb
    // users community.
    // ========================================================================

    /// Add a share to the store.
    pub async fn add_share_block(&self, share: ShareBlock) -> Result<(), StoreError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.write_tx
            .send(WriteCommand::AddShareBlock {
                share,
                reply: reply_tx,
            })
            .map_err(|_| StoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| StoreError::ChannelClosed)?
    }

    /// Atomically persist a share block and organise its header into
    /// the candidate chain in a single RocksDB write batch.
    pub async fn add_share_block_and_organise_header(
        &self,
        share: ShareBlock,
    ) -> Result<Option<u32>, StoreError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.write_tx
            .send(WriteCommand::AddShareBlockAndOrganiseHeader {
                share,
                reply: reply_tx,
            })
            .map_err(|_| StoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| StoreError::ChannelClosed)?
    }

    /// Setup genesis block.
    pub async fn setup_genesis(&self, genesis: ShareBlock) -> Result<(), StoreError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.write_tx
            .send(WriteCommand::SetupGenesis {
                genesis,
                reply: reply_tx,
            })
            .map_err(|_| StoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| StoreError::ChannelClosed)?
    }

    /// Initialise chain state from store.
    pub async fn init_chain_state_from_store(
        &self,
        genesis_hash: BlockHash,
    ) -> Result<(), StoreError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.write_tx
            .send(WriteCommand::InitChainStateFromStore {
                genesis_hash,
                reply: reply_tx,
            })
            .map_err(|_| StoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| StoreError::ChannelClosed)?
    }

    /// Add a user to the store. Returns the user ID.
    pub async fn add_user(&self, btcaddress: String) -> Result<u64, StoreError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.write_tx
            .send(WriteCommand::AddUser {
                btcaddress,
                reply: reply_tx,
            })
            .map_err(|_| StoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| StoreError::ChannelClosed)?
    }

    /// Organise a header into the candidate chain.
    /// Returns the new candidate height if changed.
    pub async fn organise_header(&self, header: ShareHeader) -> Result<Option<u32>, StoreError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.write_tx
            .send(WriteCommand::OrganiseHeader {
                header,
                reply: reply_tx,
            })
            .map_err(|_| StoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| StoreError::ChannelClosed)?
    }

    /// Promote candidates to confirmed.
    /// Returns the confirmed chain height after organising, if changed.
    /// Prefers the candidate chain order. Falls back to any child of
    /// the confirmed tip with full block and uncle data when no
    /// candidate blocks can be promoted.
    pub async fn organise_block(&self) -> Result<Option<u32>, StoreError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.write_tx
            .send(WriteCommand::OrganiseBlock { reply: reply_tx })
            .map_err(|_| StoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| StoreError::ChannelClosed)?
    }

    /// Mark a block Invalid so it is never promoted to confirmed.
    pub async fn mark_invalid(&self, blockhash: BlockHash) -> Result<(), StoreError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.write_tx
            .send(WriteCommand::MarkInvalid {
                blockhash,
                reply: reply_tx,
            })
            .map_err(|_| StoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| StoreError::ChannelClosed)?
    }

    /// Store the coinbase merkle branches of a batch of synced headers.
    pub async fn add_header_template_merkle_branches(
        &self,
        entries: Vec<(BlockHash, Vec<TxMerkleNode>)>,
    ) -> Result<(), StoreError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.write_tx
            .send(WriteCommand::AddHeaderTemplateMerkleBranches {
                entries,
                reply: reply_tx,
            })
            .map_err(|_| StoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| StoreError::ChannelClosed)?
    }

    /// Mark a block BlockValid after it passes chain-context validation.
    pub async fn mark_block_valid(&self, blockhash: BlockHash) -> Result<(), StoreError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.write_tx
            .send(WriteCommand::MarkBlockValid {
                blockhash,
                reply: reply_tx,
            })
            .map_err(|_| StoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| StoreError::ChannelClosed)?
    }

    /// Delete the block bodies at heights `[from, to)` in one batch.
    pub async fn prune_block_bodies_chunk(
        &self,
        from: u32,
        to: u32,
    ) -> Result<PruneStats, StoreError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.write_tx
            .send(WriteCommand::PruneBlockBodiesChunk {
                from,
                to,
                reply: reply_tx,
            })
            .map_err(|_| StoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| StoreError::ChannelClosed)?
    }

    /// Add a PPLNS share for accounting.
    pub async fn add_pplns_share(&self, pplns_share: SimplePplnsShare) -> Result<(), StoreError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.write_tx
            .send(WriteCommand::AddPplnsShare {
                pplns_share,
                reply: reply_tx,
            })
            .map_err(|_| StoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| StoreError::ChannelClosed)?
    }

    // ========================================================================
    // SYNC CHAIN STATE UPDATES - Direct in-memory operations (no serialization needed)
    // ========================================================================

    /// Set the genesis block hash (sync, in-memory RwLock update).
    pub fn set_genesis_blockhash(&self, hash: BlockHash) {
        self.store.set_genesis_blockhash(hash);
    }
}

// Mock for StoreHandle using mockall
// This allows tests to create specific scenarios without real storage
#[cfg(test)]
mockall::mock! {
    pub StoreHandle {
        // Constructor
        pub fn new(store: Arc<Store>, write_tx: WriteSender) -> Self;

        // Direct reads
        pub fn share_block_exists(&self, blockhash: &BlockHash) -> bool;
        pub fn get_share(&self, blockhash: &BlockHash) -> Option<ShareBlock>;
        pub fn get_block_txids(&self, blockhash: &BlockHash) -> Result<Vec<Txid>, StoreError>;
        pub fn get_share_at_tip(&self) -> Option<ShareBlock>;
        pub fn get_share_headers(&self, blockhashes: &[BlockHash]) -> Result<Vec<(BlockHash, ShareHeader)>, StoreError>;
        pub fn get_share_header(&self, blockhash: &BlockHash) -> Result<Option<ShareHeader>, StoreError>;
        pub fn get_shares(&self, blockhashes: &[BlockHash]) -> Result<HashMap<BlockHash, ShareBlock>, StoreError>;
        pub fn get_shares_at_height(&self, height: u32) -> Result<HashMap<BlockHash, ShareBlock>, StoreError>;
        pub fn get_blockhashes_for_height(&self, height: u32) -> Vec<BlockHash>;
        pub fn get_missing_blockhashes(&self, blockhashes: &[BlockHash]) -> Vec<BlockHash>;
        pub fn get_genesis_blockhash(&self) -> Option<BlockHash>;
        pub fn get_chain_tip(&self) -> Result<BlockHash, StoreError>;
        pub fn get_total_work(&self) -> Result<Work, StoreError>;
        pub fn get_found_blocks(&self) -> Result<Vec<FoundBlock>, StoreError>;
        pub fn get_latest_found_blocks(&self, limit: usize, scan_limit: usize) -> Result<LatestFoundBlocks, StoreError>;
        pub fn get_confirmed_at_height(&self, height: u32) -> Result<BlockHash, StoreError>;
        pub fn get_pplns_shares(&self) -> Vec<SimplePplnsShare>;
        pub fn get_pplns_shares_filtered(&self, limit: Option<usize>, start_time: Option<u64>, end_time: Option<u64>) -> Vec<SimplePplnsShare>;
        pub fn get_user_by_id(&self, user_id: u64) -> Result<Option<StoredUser>, StoreError>;
        pub fn get_user_by_btcaddress(&self, btcaddress: &str) -> Result<Option<StoredUser>, StoreError>;
        pub fn get_btcaddresses_for_user_ids(&self, user_ids: &[u64]) -> Result<Vec<(u64, String)>, StoreError>;
        pub fn get_children_blockhashes(&self, blockhash: &BlockHash) -> Result<Option<Vec<BlockHash>>, StoreError>;

        // Serialized writes (async)
        pub async fn organise_header(&self, header: ShareHeader) -> Result<Option<u32>, StoreError>;
        pub async fn organise_block(&self) -> Result<Option<u32>, StoreError>;
        pub async fn mark_invalid(&self, blockhash: BlockHash) -> Result<(), StoreError>;
        pub async fn mark_block_valid(&self, blockhash: BlockHash) -> Result<(), StoreError>;
        pub async fn add_header_template_merkle_branches(&self, entries: Vec<(BlockHash, Vec<TxMerkleNode>)>) -> Result<(), StoreError>;
        pub async fn add_share_block(&self, share: ShareBlock) -> Result<(), StoreError>;
        pub async fn add_share_block_and_organise_header(&self, share: ShareBlock) -> Result<Option<u32>, StoreError>;
        pub async fn setup_genesis(&self, genesis: ShareBlock) -> Result<(), StoreError>;
        pub async fn init_chain_state_from_store(&self, genesis_hash: BlockHash) -> Result<(), StoreError>;
        pub async fn add_user(&self, btcaddress: String) -> Result<u64, StoreError>;
        pub async fn add_pplns_share(&self, pplns_share: SimplePplnsShare) -> Result<(), StoreError>;
        pub async fn prune_block_bodies_chunk(&self, from: u32, to: u32) -> Result<PruneStats, StoreError>;

        // Sync chain state updates
        pub fn set_genesis_blockhash(&self, hash: BlockHash);
    }

    impl Clone for StoreHandle {
        fn clone(&self) -> Self;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::writer::write_channel;
    use tempfile::tempdir;

    #[tokio::test]
    async fn test_store_handle_creation() {
        let temp_dir = tempdir().unwrap();
        let store =
            Arc::new(Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap());
        let (write_tx, _write_rx) = write_channel();

        let handle = StoreHandle::new(store.clone(), write_tx);

        // Verify we can access the store
        assert!(handle.get_genesis_blockhash().is_none());
    }

    #[tokio::test]
    async fn test_store_handle_direct_reads() {
        let temp_dir = tempdir().unwrap();
        let store =
            Arc::new(Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap());
        let (write_tx, _write_rx) = write_channel();

        let handle = StoreHandle::new(store, write_tx);

        // Test various read methods
        assert!(handle.get_genesis_blockhash().is_none());
        assert!(handle.get_pplns_shares().is_empty());
    }

    #[tokio::test]
    async fn test_store_handle_clone() {
        let temp_dir = tempdir().unwrap();
        let store =
            Arc::new(Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap());
        let (write_tx, _write_rx) = write_channel();

        let handle1 = StoreHandle::new(store, write_tx);
        let handle2 = handle1.clone();

        // Both handles should read the same data
        assert_eq!(
            handle1.get_genesis_blockhash(),
            handle2.get_genesis_blockhash()
        );
    }
}
