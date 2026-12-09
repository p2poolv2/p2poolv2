// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::block_tx_metadata::BlockMetadata;
use super::{ColumnFamily, Store, writer::StoreError};
use crate::shares::share_block::{
    MerkleBranches, ShareBlock, ShareHeader, ShareTransaction, Txids, is_terminal_blockhash,
    merkle_root_of_txids,
};
use crate::store::block_tx_metadata::ChainMembership;
use crate::store::block_tx_metadata::Status::{BlockValid, HeaderValid, Invalid, Pending};
use crate::store::transaction_store::{BLOCK_TXIDS_SUFFIX, BlockTransactionIds, txids_key};
use bitcoin::BlockHash;
use bitcoin::Transaction;
use bitcoin::TxMerkleNode;
use bitcoin::Txid;
use bitcoin::consensus::{self, Encodable, encode};
use std::collections::{HashMap, HashSet};
use tracing::{debug, error};

impl Store {
    /// Add a share to the store.
    ///
    /// Returns early if the block already exists (duplicate guard).
    /// Returns `StoreError::BelowPruneHeight` for a block below the prune
    /// target, whose body would be deleted again; this also closes the race
    /// between a block passing the receiver's check and a prune committing.
    /// Stores the header in the Header CF, transaction indexes in
    /// BlockTxids CF, the merkle root over the transaction ids in
    /// BlockMerkleRoot CF, template merkle branches in
    /// TemplateMerkleBranches CF, and the bitcoin coinbase in
    /// BitcoinCoinbase CF. All writes are done in a single atomic batch.
    pub fn add_share_block(
        &self,
        share: &ShareBlock,
        batch: &mut rocksdb::WriteBatch,
    ) -> Result<(), StoreError> {
        let blockhash = share.block_hash();

        // Skip if this block already exists in the store
        if self.share_block_exists(&blockhash) {
            debug!("Share block {blockhash} already exists in store, skipping");
            return Ok(());
        }

        debug!(
            "Adding share to store with {} txs: {:?} work: {:?}",
            share.transactions.len(),
            blockhash,
            share.header.get_work()
        );

        let block_height =
            self.compute_block_height_from_parent(&share.header.prev_share_blockhash)?;
        if block_height < self.prune_target()? {
            return Err(StoreError::BelowPruneHeight(blockhash));
        }

        // Store transactions and get their metadata
        let block_transaction_ids = BlockTransactionIds(self.add_sharechain_txs(
            &share.transactions,
            block_height,
            batch,
        )?);

        // Store block -> txids index
        self.add_block_transaction_ids(&blockhash, &block_transaction_ids, batch)?;

        let txids = block_transaction_ids.txids();
        self.add_block_merkle_root(&blockhash, &txids, batch);
        self.add_txids_to_blocks_index(&blockhash, &Txids(txids), batch)?;

        // Store template merkle branches for validation
        let branches = MerkleBranches(share.template_merkle_branches.clone());
        self.add_template_merkle_branches(&blockhash, &branches, batch)?;

        self.add_bitcoin_coinbase(&blockhash, &share.bitcoin_coinbase, batch)?;

        // Update block index for parent
        self.update_block_index(&share.header.prev_share_blockhash, &blockhash, batch)?;

        // Store the header in the dedicated Header CF
        self.add_share_header(&share.header, batch)?;

        Ok(())
    }

    /// Compute the block height from the parent's metadata.
    ///
    /// Genesis (parent all-zeros) has height 0. For all other blocks,
    /// returns an error if parent metadata is missing to avoid
    /// permanently persisting height 0 which would make outputs
    /// unspendable once the chain tip advances.
    fn compute_block_height_from_parent(
        &self,
        parent_blockhash: &BlockHash,
    ) -> Result<u32, StoreError> {
        if is_terminal_blockhash(parent_blockhash) {
            return Ok(0);
        }
        let parent_metadata = self.get_block_metadata(parent_blockhash).map_err(|error| {
            StoreError::NotFound(format!(
                "Parent {parent_blockhash} metadata not found for coinbase_root_height: {error}",
            ))
        })?;
        parent_metadata
            .expected_height
            .map(|height| height + 1)
            .ok_or_else(|| {
                StoreError::NotFound(format!(
                    "Parent {parent_blockhash} has no expected_height for coinbase_root_height",
                ))
            })
    }

    /// Store a share header in the dedicated Header column family.
    ///
    /// This is idempotent -- writing the same header twice is safe.
    /// Called during header sync (via organise_header) and when
    /// storing full blocks (via add_share_block).
    pub fn add_share_header(
        &self,
        header: &ShareHeader,
        batch: &mut rocksdb::WriteBatch,
    ) -> Result<(), StoreError> {
        let blockhash = header.block_hash();
        let header_cf = self.db.cf_handle(&ColumnFamily::Header).unwrap();
        let mut encoded_header = Vec::new();
        header.consensus_encode(&mut encoded_header)?;
        batch.put_cf::<&[u8], Vec<u8>>(&header_cf, blockhash.as_ref(), encoded_header);
        Ok(())
    }

    /// Store the coinbase merkle branches of headers received without their
    /// bodies, so the node can serve those headers on: a header is only
    /// accepted with the branch its coinbase proof is checked against.
    pub(crate) fn add_header_template_merkle_branches(
        &self,
        entries: &[(BlockHash, Vec<TxMerkleNode>)],
        batch: &mut rocksdb::WriteBatch,
    ) -> Result<(), StoreError> {
        for (blockhash, branches) in entries {
            self.add_template_merkle_branches(blockhash, &MerkleBranches(branches.clone()), batch)?;
        }
        Ok(())
    }

    /// Store template merkle branches for a share block.
    ///
    /// Key is the consensus-serialized blockhash, value is the
    /// consensus-encoded MerkleBranches.
    fn add_template_merkle_branches(
        &self,
        blockhash: &BlockHash,
        branches: &MerkleBranches,
        batch: &mut rocksdb::WriteBatch,
    ) -> Result<(), StoreError> {
        let column_family = self
            .db
            .cf_handle(&ColumnFamily::TemplateMerkleBranches)
            .unwrap();
        let key = consensus::serialize(blockhash);
        let mut value = Vec::new();
        branches.consensus_encode(&mut value)?;
        batch.put_cf::<&[u8], Vec<u8>>(&column_family, &key, value);
        Ok(())
    }

    /// Store the merkle root over a share block's transaction ids, keyed by
    /// the consensus-serialized blockhash. Pruning deletes the transaction
    /// ids but keeps the root.
    fn add_block_merkle_root(
        &self,
        blockhash: &BlockHash,
        txids: &[Txid],
        batch: &mut rocksdb::WriteBatch,
    ) {
        if let Some(merkle_root) = merkle_root_of_txids(txids.iter().copied()) {
            let column_family = self.db.cf_handle(&ColumnFamily::BlockMerkleRoot).unwrap();
            let key = consensus::serialize(blockhash);
            batch.put_cf::<&[u8], Vec<u8>>(
                &column_family,
                &key,
                consensus::serialize(&merkle_root),
            );
        }
    }

    /// Retrieve the merkle root over a stored share block's transaction ids.
    /// It is kept after the block's body is pruned.
    ///
    /// Returns `None` when the block's body was never stored, which is the
    /// case for a header held without its body.
    pub fn get_block_merkle_root(
        &self,
        blockhash: &BlockHash,
    ) -> Result<Option<TxMerkleNode>, StoreError> {
        let column_family = self.db.cf_handle(&ColumnFamily::BlockMerkleRoot).unwrap();
        let key = consensus::serialize(blockhash);
        match self.db.get_cf::<&[u8]>(&column_family, &key) {
            Ok(Some(data)) => Ok(Some(encode::deserialize::<TxMerkleNode>(&data)?)),
            Ok(None) => Ok(None),
            Err(error) => Err(StoreError::Database(error.to_string())),
        }
    }

    /// Store the bitcoin coinbase a share block carries, keyed by the
    /// consensus-serialized blockhash.
    fn add_bitcoin_coinbase(
        &self,
        blockhash: &BlockHash,
        bitcoin_coinbase: &Transaction,
        batch: &mut rocksdb::WriteBatch,
    ) -> Result<(), StoreError> {
        let column_family = self.db.cf_handle(&ColumnFamily::BitcoinCoinbase).unwrap();
        let key = consensus::serialize(blockhash);
        batch.put_cf::<&[u8], Vec<u8>>(
            &column_family,
            &key,
            consensus::serialize(bitcoin_coinbase),
        );
        Ok(())
    }

    /// Retrieve the bitcoin coinbase of a stored share block.
    ///
    /// Returns `None` when no coinbase is stored, which is the case for a
    /// header held without its body.
    pub fn get_bitcoin_coinbase(
        &self,
        blockhash: &BlockHash,
    ) -> Result<Option<Transaction>, StoreError> {
        let column_family = self.db.cf_handle(&ColumnFamily::BitcoinCoinbase).unwrap();
        let key = consensus::serialize(blockhash);
        match self.db.get_cf::<&[u8]>(&column_family, &key) {
            Ok(Some(data)) => Ok(Some(encode::deserialize::<Transaction>(&data)?)),
            Ok(None) => Ok(None),
            Err(error) => Err(StoreError::Database(error.to_string())),
        }
    }

    /// Retrieve template merkle branches for a share block.
    ///
    /// Returns an empty vector if no branches are stored (e.g. for
    /// shares stored before this feature was added). Returns a
    /// StoreError if stored data fails to deserialize.
    pub fn get_template_merkle_branches(
        &self,
        blockhash: &BlockHash,
    ) -> Result<Vec<TxMerkleNode>, StoreError> {
        let column_family = self
            .db
            .cf_handle(&ColumnFamily::TemplateMerkleBranches)
            .unwrap();
        let key = consensus::serialize(blockhash);
        match self.db.get_cf::<&[u8]>(&column_family, &key) {
            Ok(Some(data)) => {
                let branches = encode::deserialize::<MerkleBranches>(&data)?;
                Ok(branches.0)
            }
            Ok(None) => Ok(Vec::new()),
            Err(error) => Err(StoreError::Database(error.to_string())),
        }
    }

    /// Check whether a share header exists in the Header column family.
    ///
    /// Uses key_may_exist as a fast negative filter, then confirms
    /// with a full read on a positive result since key_may_exist can
    /// return false positives.
    pub fn share_header_exists(&self, blockhash: &BlockHash) -> bool {
        let header_cf = self.db.cf_handle(&ColumnFamily::Header).unwrap();
        let serialized = consensus::serialize(blockhash);
        if !self.db.key_may_exist_cf(&header_cf, &serialized) {
            return false;
        }
        self.db
            .get_cf::<&[u8]>(&header_cf, &serialized)
            .ok()
            .flatten()
            .is_some()
    }

    /// Check whether a share block (full block data) exists in the store.
    ///
    /// Checks the BlockTxids CF for the txids key, since txids are
    /// written as part of add_share_block and their presence indicates
    /// the full block data has been stored.
    ///
    /// TODO: Replace this with a has_block field in metadata. Will require migration, so pending till we add migration support. See `missing_share_blocks`.
    pub fn share_block_exists(&self, blockhash: &BlockHash) -> bool {
        let block_txids_cf = self.db.cf_handle(&ColumnFamily::BlockTxids).unwrap();
        let key = txids_key(blockhash, BLOCK_TXIDS_SUFFIX);
        self.db
            .get_cf::<&[u8]>(&block_txids_cf, &key)
            .ok()
            .flatten()
            .is_some()
    }

    /// Return blockhashes from the input that do NOT have block data in
    /// the store. Uses a single `multi_get_cf` on the BlockTxids CF.
    ///
    /// TODO: Replace this with a has_block field in metadata. Will require migration, so pending till we add migration support. See `share_block_exists`.
    pub fn missing_share_blocks(&self, blockhashes: &[BlockHash]) -> Vec<BlockHash> {
        let block_txids_cf = self.db.cf_handle(&ColumnFamily::BlockTxids).unwrap();
        let keys: Vec<_> = blockhashes
            .iter()
            .map(|hash| (&block_txids_cf, txids_key(hash, BLOCK_TXIDS_SUFFIX)))
            .collect();
        let results = self.db.multi_get_cf(keys);

        let mut missing = Vec::new();
        for (blockhash, result) in blockhashes.iter().zip(results) {
            if !matches!(result, Ok(Some(_))) {
                missing.push(*blockhash);
            }
        }
        missing
    }

    /// Get a share from the store by reconstructing it from the Header CF
    /// and transaction CFs.
    ///
    /// Returns None if the header, the transaction ids or the bitcoin
    /// coinbase are missing, or if any transaction row is missing or
    /// unreadable (logged).
    pub fn get_share(&self, blockhash: &BlockHash) -> Option<ShareBlock> {
        let header = match self.get_share_header(blockhash) {
            Ok(Some(header)) => header,
            _ => return None,
        };
        if !self.share_block_exists(blockhash) {
            return None;
        }
        let transactions: Vec<ShareTransaction> = match self.get_txs_for_blockhash(blockhash) {
            Ok(transactions) => transactions.into_iter().map(ShareTransaction).collect(),
            Err(error) => {
                error!("Share block {blockhash} has unreadable transactions: {error}");
                return None;
            }
        };
        let template_merkle_branches = self.get_template_merkle_branches(blockhash).ok()?;
        let bitcoin_coinbase = self.get_bitcoin_coinbase(blockhash).ok()??;
        Some(ShareBlock {
            header,
            transactions,
            template_merkle_branches,
            bitcoin_coinbase,
        })
    }

    /// Get current confirmed chain tip and find the ShareBlock for it.
    pub fn get_share_at_tip(&self) -> Option<ShareBlock> {
        let tip = self.get_chain_tip().ok()?;
        self.get_share(&tip)
    }

    /// Get share headers matching the vector of blockhashes from the Header CF.
    ///
    /// Returns (BlockHash, ShareHeader) pairs in the same order as the input,
    /// skipping any hashes not found. Preserving order and returning the
    /// blockhash avoids callers needing to recompute block_hash().
    pub fn get_share_headers(
        &self,
        blockhashes: &[BlockHash],
    ) -> Result<Vec<(BlockHash, ShareHeader)>, StoreError> {
        let header_cf = self.db.cf_handle(&ColumnFamily::Header).unwrap();
        let keys = blockhashes
            .iter()
            .map(|h| (&header_cf, consensus::serialize(h)))
            .collect::<Vec<_>>();
        let results = self.db.multi_get_cf(keys);
        let mut share_headers = Vec::with_capacity(blockhashes.len());
        for (blockhash, result) in blockhashes.iter().zip(results) {
            if let Ok(Some(data)) = result
                && let Ok(header) = encode::deserialize::<ShareHeader>(&data)
            {
                share_headers.push((*blockhash, header));
            }
        }
        Ok(share_headers)
    }

    /// Find the first blockhash from the slice that has a header in the store.
    ///
    /// Uses multi_get_cf for a single bulk query, then returns the first
    /// blockhash (in slice order) that has a result.
    pub fn first_existing_share_header(&self, blockhashes: &[BlockHash]) -> Option<BlockHash> {
        let header_cf = self.db.cf_handle(&ColumnFamily::Header).unwrap();
        let keys = blockhashes
            .iter()
            .map(|hash| (&header_cf, consensus::serialize(hash)))
            .collect::<Vec<_>>();
        let results = self.db.multi_get_cf(keys);
        for (blockhash, result) in blockhashes.iter().zip(results) {
            if let Ok(Some(_)) = result {
                return Some(*blockhash);
            }
        }
        None
    }

    /// Get multiple shares from the store by reconstructing each from
    /// the Header CF and transaction CFs.
    pub fn get_shares(
        &self,
        blockhashes: &[BlockHash],
    ) -> Result<HashMap<BlockHash, ShareBlock>, StoreError> {
        let found_shares = blockhashes
            .iter()
            .filter_map(|blockhash| {
                let share = self.get_share(blockhash)?;
                Some((*blockhash, share))
            })
            .collect();
        Ok(found_shares)
    }

    /// Set the height for the blockhash, storing it in a vector of blockhashes for that height
    /// We are fine with Vector instead of HashSet as we are not going to have a lot of blockhashes at the same height
    /// Uses merge operator for atomic append without read-modify-write
    pub fn set_height_to_blockhash(
        &self,
        blockhash: &BlockHash,
        height: u32,
        batch: &mut rocksdb::WriteBatch,
    ) -> Result<(), StoreError> {
        let column_family = self.db.cf_handle(&ColumnFamily::BlockHeight).unwrap();
        let mut key = b"h:".to_vec();
        let height_bytes = height.to_be_bytes();
        key.extend_from_slice(&height_bytes);

        // Serialize the single BlockHash to merge
        let mut serialized = Vec::new();
        blockhash.consensus_encode(&mut serialized)?;

        // Use merge operator to atomically append
        batch.merge_cf(&column_family, key, serialized);
        Ok(())
    }

    /// Get the blockhashes for a specific height
    pub fn get_blockhashes_for_height(&self, height: u32) -> Vec<BlockHash> {
        let column_family = self.db.cf_handle(&ColumnFamily::BlockHeight).unwrap();
        let mut key = b"h:".to_vec();
        let height_bytes = height.to_be_bytes();
        key.extend_from_slice(&height_bytes);

        match self.db.get_cf::<&[u8]>(&column_family, key.as_ref()) {
            Ok(Some(blockhashes)) => encode::deserialize(&blockhashes).unwrap_or_default(),
            Ok(None) | Err(_) => vec![],
        }
    }

    /// Get all blockhashes for a range of heights in a single iterator pass.
    ///
    /// Uses a RocksDB range iterator on the BlockHeight CF instead of
    /// per-height point reads. Returns (height, blockhashes) pairs sorted
    /// by height. Heights with no entries are omitted.
    pub fn get_blockhashes_for_height_range(
        &self,
        from_height: u32,
        to_height: u32,
    ) -> Vec<(u32, Vec<BlockHash>)> {
        if from_height > to_height {
            return Vec::new();
        }

        let block_height_cf = self.db.cf_handle(&ColumnFamily::BlockHeight).unwrap();

        let mut lower_key = b"h:".to_vec();
        lower_key.extend_from_slice(&from_height.to_be_bytes());

        let mut upper_key = b"h:".to_vec();
        upper_key.extend_from_slice(&to_height.saturating_add(1).to_be_bytes());

        let mut read_opts = rocksdb::ReadOptions::default();
        read_opts.set_iterate_lower_bound(lower_key.clone());
        read_opts.set_iterate_upper_bound(upper_key);

        let iter = self.db.iterator_cf_opt(
            &block_height_cf,
            read_opts,
            rocksdb::IteratorMode::From(&lower_key, rocksdb::Direction::Forward),
        );

        let capacity = (to_height - from_height + 1) as usize;
        let mut results = Vec::with_capacity(capacity);

        for item in iter.flatten() {
            let (key, value) = item;
            let height = u32::from_be_bytes(key[2..6].try_into().unwrap());
            let blockhashes: Vec<BlockHash> = encode::deserialize(&value).unwrap_or_default();
            if !blockhashes.is_empty() {
                results.push((height, blockhashes));
            }
        }

        results
    }

    /// Get the shares for a specific height
    pub fn get_shares_at_height(
        &self,
        height: u32,
    ) -> Result<HashMap<BlockHash, ShareBlock>, StoreError> {
        let blockhashes = self.get_blockhashes_for_height(height);
        self.get_shares(&blockhashes)
    }

    /// Get the expected height for a block from its metadata.
    ///
    /// Returns an error if metadata is missing or has no expected_height.
    pub fn get_block_height_from_metadata(&self, blockhash: &BlockHash) -> Result<u32, StoreError> {
        let metadata = self.get_block_metadata(blockhash)?;
        metadata.expected_height.ok_or_else(|| {
            StoreError::NotFound(format!("Block {blockhash} has no expected_height"))
        })
    }

    /// Get the block metadata for a blockhash
    pub fn get_block_metadata(&self, blockhash: &BlockHash) -> Result<BlockMetadata, StoreError> {
        let block_metadata_cf = self.db.cf_handle(&ColumnFamily::BlockMetadata).unwrap();
        let metadata_key = consensus::serialize(blockhash);

        match self.db.get_cf::<&[u8]>(&block_metadata_cf, &metadata_key) {
            Ok(Some(metadata_serialized)) => match encode::deserialize(&metadata_serialized) {
                Ok(metadata) => Ok(metadata),
                Err(e) => Err(StoreError::Serialization(format!(
                    "Error deserializing block metadata: {e}"
                ))),
            },
            Ok(None) | Err(_) => Err(StoreError::NotFound(format!(
                "No metadata found for blockhash: {blockhash}"
            ))),
        }
    }

    /// Batch-fetch block metadata for the given blockhashes using multi_get_cf.
    ///
    /// Deduplicates the input so each blockhash is looked up at most once.
    ///
    /// A blockhash with no metadata row is omitted from the result rather than
    /// reported: for most callers that is the answer they are asking for -- an
    /// unknown parent during header sync, a block that is not yet valid, an
    /// uncle with no height. Callers for which an unknown block is a fault must
    /// compare the result against what they asked for; see
    /// `all_in_zone_blocks_block_valid`.
    ///
    /// A read that fails, or a row that will not deserialize, is a different
    /// thing entirely and comes back as `Err`. Folding those in with absence
    /// let a disk fault or a corrupt row read as a fact about the chain.
    pub fn get_block_metadata_batch(
        &self,
        blockhashes: &[BlockHash],
    ) -> Result<Vec<(BlockHash, BlockMetadata)>, StoreError> {
        let mut seen = HashSet::with_capacity(blockhashes.len());
        let unique_blockhashes: Vec<BlockHash> = blockhashes
            .iter()
            .copied()
            .filter(|hash| seen.insert(*hash))
            .collect();

        let block_metadata_cf = self.db.cf_handle(&ColumnFamily::BlockMetadata).unwrap();
        let keys: Vec<_> = unique_blockhashes
            .iter()
            .map(|hash| (&block_metadata_cf, consensus::serialize(hash)))
            .collect();
        let results = self.db.multi_get_cf(keys);
        let mut metadata_results = Vec::with_capacity(unique_blockhashes.len());
        for (blockhash, result) in unique_blockhashes.iter().zip(results) {
            let Some(data) = result? else {
                continue;
            };
            let metadata = encode::deserialize::<BlockMetadata>(&data).map_err(|error| {
                StoreError::Serialization(format!(
                    "Failed to deserialize metadata for {blockhash}: {error}"
                ))
            })?;
            metadata_results.push((*blockhash, metadata));
        }
        Ok(metadata_results)
    }

    /// Check which blockhashes from the provided list are missing from the store.
    ///
    /// Uses share_header_exists, so "missing" means we have never seen this header.
    pub fn get_missing_blockhashes(&self, blockhashes: &[BlockHash]) -> Vec<BlockHash> {
        blockhashes
            .iter()
            .filter(|&hash| !self.share_header_exists(hash))
            .cloned()
            .collect()
    }

    /// Update block metadata for a blockhash
    pub fn update_block_metadata(
        &self,
        blockhash: &BlockHash,
        metadata: &BlockMetadata,
        batch: &mut rocksdb::WriteBatch,
    ) -> Result<(), StoreError> {
        let block_metadata_cf = self.db.cf_handle(&ColumnFamily::BlockMetadata).unwrap();
        let metadata_key = consensus::serialize(blockhash);

        let mut serialized = Vec::new();
        metadata.consensus_encode(&mut serialized)?;

        batch.put_cf(&block_metadata_cf, &metadata_key, serialized);
        Ok(())
    }

    /// Mark a block Invalid so it is never promoted to confirmed (see
    /// organise_block's Invalid gate). Called when chain-context validation
    /// fails. A no-op only when the block is on the confirmed chain -- a
    /// finalized block must not be downgraded on a later (possibly transient)
    /// failure. A block on the candidate chain (or off-chain) can now be
    /// invalidated even if it was previously `BlockValid`, because validation
    /// state is tracked independently of chain membership. Errors if the block
    /// has no metadata.
    ///
    /// When the block was on the candidate chain, invalidating it also
    /// reorgs the candidate chain: the block and its candidate descendants
    /// leave the chain and the best surviving branch is rebuilt from the
    /// block's parent (see `reorg_candidate_after_invalidation`).
    ///
    /// `pending_confirmed_top` is the confirmed top this batch has already
    /// queued, or `None` when the batch leaves the confirmed chain alone.
    pub fn mark_invalid(
        &self,
        blockhash: &BlockHash,
        pending_confirmed_top: Option<u32>,
        batch: &mut rocksdb::WriteBatch,
    ) -> Result<(), StoreError> {
        let mut metadata = self.get_block_metadata(blockhash)?;
        // Confired blocks can't be marked invalid
        if metadata.chain == ChainMembership::Confirmed {
            return Ok(());
        }
        let was_candidate = metadata.chain == ChainMembership::Candidate;
        metadata.status = Invalid;
        metadata.chain = ChainMembership::None;
        self.update_block_metadata(blockhash, &metadata, batch)?;
        if was_candidate {
            let confirmed_top = match pending_confirmed_top {
                Some(height) => height,
                None => self.get_top_confirmed_height()?,
            };
            self.reorg_candidate_after_invalidation(blockhash, &metadata, confirmed_top, batch)?;
        }
        Ok(())
    }

    /// Mark a block BlockValid after it passes chain-context validation.
    ///
    /// Upgrades a HeaderValid block to BlockValid. An already-BlockValid
    /// block is an idempotent no-op. A Pending or Invalid block is a
    /// precondition violation -- block validation must run on a
    /// header-validated, not-yet-rejected block -- and returns
    /// `StoreError::InvalidStatusTransition` rather than silently succeeding.
    ///
    /// Chain membership is a separate field, so this never affects
    /// candidate/confirmed position. Errors if the block has no metadata.
    pub fn mark_block_valid(
        &self,
        blockhash: &BlockHash,
        batch: &mut rocksdb::WriteBatch,
    ) -> Result<(), StoreError> {
        let mut metadata = self.get_block_metadata(blockhash)?;
        match metadata.status {
            HeaderValid => {
                metadata.status = BlockValid;
                self.update_block_metadata(blockhash, &metadata, batch)?;
                Ok(())
            }
            // Already validated: idempotent no-op.
            BlockValid => Ok(()),
            // Pending (header never validated) or Invalid (already rejected)
            // both violate the precondition that block validation runs on a
            // header-valid block. Surface it instead of silently succeeding.
            Pending | Invalid => Err(StoreError::InvalidStatusTransition(format!(
                "Cannot mark block {blockhash} BlockValid from status {:?}",
                metadata.status
            ))),
        }
    }

    /// Get a share header from the Header column family.
    pub fn get_share_header(
        &self,
        blockhash: &BlockHash,
    ) -> Result<Option<ShareHeader>, StoreError> {
        let header_cf = self.db.cf_handle(&ColumnFamily::Header).unwrap();
        match self.db.get_cf::<&[u8]>(&header_cf, blockhash.as_ref())? {
            Some(data) => {
                let header: ShareHeader = encode::deserialize(&data)?;
                Ok(Some(header))
            }
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::block_tx_metadata::{BlockMetadata, ChainMembership, Status};
    use crate::test_utils::{TestShareBlockBuilder, coinbase_outpoint, test_funding_transaction};
    use bitcoin::TxMerkleNode;
    use bitcoin::Work;
    use bitcoin::hashes::Hash;
    use tempfile::tempdir;

    /// mark_invalid downgrades a not-yet-validated (HeaderValid) block.
    #[test]
    fn test_mark_invalid_marks_header_valid_block() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();
        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.store_with_valid_metadata(&share);
        assert_eq!(
            store
                .get_block_metadata(&share.block_hash())
                .unwrap()
                .status,
            Status::HeaderValid
        );

        let mut batch = Store::get_write_batch();
        store
            .mark_invalid(&share.block_hash(), None, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        assert_eq!(
            store
                .get_block_metadata(&share.block_hash())
                .unwrap()
                .status,
            Status::Invalid
        );
    }

    /// mark_invalid must not downgrade a block on the confirmed chain on a
    /// later (transient) failure. Chain membership, not status, is the guard.
    #[test]
    fn test_mark_invalid_is_noop_for_confirmed() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();
        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.store_with_valid_metadata(&share);
        let mut metadata = store.get_block_metadata(&share.block_hash()).unwrap();
        metadata.status = Status::BlockValid;
        metadata.chain = ChainMembership::Confirmed;
        let mut batch = Store::get_write_batch();
        store
            .update_block_metadata(&share.block_hash(), &metadata, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        let mut batch = Store::get_write_batch();
        store
            .mark_invalid(&share.block_hash(), None, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        assert_eq!(
            store
                .get_block_metadata(&share.block_hash())
                .unwrap()
                .status,
            Status::BlockValid,
            "mark_invalid must be a no-op for a confirmed block"
        );
    }

    /// mark_invalid takes effect on a non-confirmed block even if it was
    /// previously BlockValid: validation state is tracked independently of
    /// chain membership, so a candidate that later fails re-validation can be
    /// quarantined instead of being silently confirmed.
    #[test]
    fn test_mark_invalid_takes_effect_for_off_chain_block() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();
        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // An off-chain (chain=None), previously-BlockValid block is still
        // quarantined by mark_invalid. (The candidate-chain case is covered by
        // the invalidation-reorg tests.)
        let share = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.store_with_valid_metadata(&share);
        let mut metadata = store.get_block_metadata(&share.block_hash()).unwrap();
        metadata.status = Status::BlockValid;
        metadata.chain = ChainMembership::None;
        let mut batch = Store::get_write_batch();
        store
            .update_block_metadata(&share.block_hash(), &metadata, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        let mut batch = Store::get_write_batch();
        store
            .mark_invalid(&share.block_hash(), None, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        assert_eq!(
            store
                .get_block_metadata(&share.block_hash())
                .unwrap()
                .status,
            Status::Invalid
        );
    }

    /// mark_block_valid upgrades HeaderValid to BlockValid.
    #[test]
    fn test_mark_block_valid_upgrades_header_valid() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();
        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.store_with_valid_metadata(&share);

        let mut batch = Store::get_write_batch();
        store
            .mark_block_valid(&share.block_hash(), &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        assert_eq!(
            store
                .get_block_metadata(&share.block_hash())
                .unwrap()
                .status,
            Status::BlockValid
        );
    }

    /// mark_block_valid is an idempotent no-op for an already-BlockValid
    /// block (the re-validation cascade may re-check a valid descendant).
    #[test]
    fn test_mark_block_valid_is_noop_for_block_valid() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();
        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.store_with_valid_metadata(&share);
        let mut metadata = store.get_block_metadata(&share.block_hash()).unwrap();
        metadata.status = Status::BlockValid;
        let mut batch = Store::get_write_batch();
        store
            .update_block_metadata(&share.block_hash(), &metadata, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        let mut batch = Store::get_write_batch();
        store
            .mark_block_valid(&share.block_hash(), &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        assert_eq!(
            store
                .get_block_metadata(&share.block_hash())
                .unwrap()
                .status,
            Status::BlockValid
        );
    }

    /// mark_block_valid is a precondition violation for a Pending or Invalid
    /// block -- block validation must run on a header-validated,
    /// not-yet-rejected block -- so it returns InvalidState rather than
    /// silently succeeding.
    #[test]
    fn test_mark_block_valid_errors_for_pending_or_invalid() {
        for status in [Status::Pending, Status::Invalid] {
            let temp_dir = tempdir().unwrap();
            let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();
            let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
            let mut batch = Store::get_write_batch();
            store.setup_genesis(&genesis, &mut batch).unwrap();
            store.commit_batch(batch).unwrap();

            let share = TestShareBlockBuilder::new()
                .prev_share_blockhash(genesis.block_hash().to_string())
                .nonce(0xe9695792)
                .build();
            store.store_with_valid_metadata(&share);
            let mut metadata = store.get_block_metadata(&share.block_hash()).unwrap();
            metadata.status = status;
            let mut batch = Store::get_write_batch();
            store
                .update_block_metadata(&share.block_hash(), &metadata, &mut batch)
                .unwrap();
            store.commit_batch(batch).unwrap();

            let mut batch = Store::get_write_batch();
            let result = store.mark_block_valid(&share.block_hash(), &mut batch);
            assert!(
                matches!(result, Err(StoreError::InvalidStatusTransition(_))),
                "mark_block_valid must error for {status:?}, got {result:?}"
            );

            // The status must be left unchanged.
            assert_eq!(
                store
                    .get_block_metadata(&share.block_hash())
                    .unwrap()
                    .status,
                status,
                "mark_block_valid must not change status for {status:?}"
            );
        }
    }

    #[test]
    fn test_setup_genesis() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();
        let genesis_block = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis_block, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();
        assert_eq!(
            store.get_genesis_blockhash().unwrap(),
            genesis_block.block_hash()
        );

        // verify we can get the share header for the genesis block
        let header = store.get_share_header(&genesis_block.block_hash()).unwrap();
        assert_eq!(header, Some(genesis_block.header.clone()));

        // verify there is nothing in the chain index for the genesis block
        let children = store
            .get_children_blockhashes(&genesis_block.block_hash())
            .unwrap();
        assert!(children.is_none());
    }

    #[test]
    fn test_add_share_header_and_exists() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let block = TestShareBlockBuilder::new().build();
        let blockhash = block.block_hash();

        assert!(!store.share_header_exists(&blockhash));

        let mut batch = Store::get_write_batch();
        store.add_share_header(&block.header, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        assert!(store.share_header_exists(&blockhash));

        // Verify round-trip: read back and compare
        let header_cf = store.db.cf_handle(&ColumnFamily::Header).unwrap();
        let raw = store
            .db
            .get_cf::<&[u8]>(&header_cf, blockhash.as_ref())
            .unwrap()
            .unwrap();
        let stored_header: ShareHeader = consensus::encode::deserialize(&raw).unwrap();
        assert_eq!(stored_header, block.header);
    }

    #[test]
    fn test_organise_header_stores_header_in_header_cf() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Create a child share and organise its header (without storing the full block)
        let child = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();

        assert!(!store.share_header_exists(&child.block_hash()));

        let mut batch = Store::get_write_batch();
        store.organise_header(&child.header, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Header should now be in the Header CF
        assert!(store.share_header_exists(&child.block_hash()));
    }

    #[test]
    fn test_setup_genesis_stores_header_in_header_cf() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        assert!(store.share_header_exists(&genesis.block_hash()));
    }

    #[test]
    fn test_chain_with_uncles() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // Create genesis block with a specific nonce to avoid duplicate issues
        let genesis_block = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis_block, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Create first share (child of genesis)
        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis_block.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.store_with_valid_metadata(&share1);

        // Create uncle (also child of genesis)
        let uncle1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis_block.block_hash().to_string())
            .nonce(0xe9695793) // Different nonce to get different hash
            .build();
        store.store_with_valid_metadata(&uncle1);

        // Create share2 referencing uncle1
        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .uncles(vec![uncle1.block_hash()])
            .nonce(0xe9695794)
            .build();
        store.store_with_valid_metadata(&share2);
        // Uncle block index updates are handled by organise_header, not
        // store_with_valid_metadata. Manually register uncle->nephew entries here.
        let mut batch = Store::get_write_batch();
        for uncle_blockhash in &share2.header.uncles {
            store
                .update_block_index(uncle_blockhash, &share2.block_hash(), &mut batch)
                .unwrap();
        }
        store.commit_batch(batch).unwrap();

        // Verify chain structure
        // Genesis should have 2 children (share1 and uncle1)
        let genesis_children = store
            .get_children_blockhashes(&genesis_block.block_hash())
            .unwrap()
            .unwrap();
        assert_eq!(genesis_children.len(), 2);
        assert!(genesis_children.contains(&share1.block_hash()));
        assert!(genesis_children.contains(&uncle1.block_hash()));

        // Share1 should have 1 child (share2)
        let share1_children = store
            .get_children_blockhashes(&share1.block_hash())
            .unwrap()
            .unwrap();
        assert_eq!(share1_children.len(), 1);
        assert!(share1_children.contains(&share2.block_hash()));

        // Uncle1 should also have share2 as child (since share2 references it as uncle)
        let uncle1_children = store
            .get_children_blockhashes(&uncle1.block_hash())
            .unwrap()
            .unwrap();
        assert_eq!(uncle1_children.len(), 1);
        assert!(uncle1_children.contains(&share2.block_hash()));

        // Verify we can retrieve all shares
        assert!(store.get_share(&genesis_block.block_hash()).is_some());
        assert!(store.get_share(&share1.block_hash()).is_some());
        assert!(store.get_share(&uncle1.block_hash()).is_some());
        assert!(store.get_share(&share2.block_hash()).is_some());
    }

    #[test]
    fn test_store_share_block_with_transactions_should_retreive_txs() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();
        let block = TestShareBlockBuilder::new().build();
        let num_txs = block.transactions.len();
        let txs = block.transactions.clone();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&block, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let blockhash = block.block_hash();

        let result = store.get_share(&blockhash);
        assert!(result.is_some());
        let share = result.unwrap();
        assert_eq!(share.transactions.len(), num_txs);
        assert_eq!(share.transactions, txs);
    }

    /// A block whose transaction row is gone must not rebuild without that
    /// transaction: the short body no longer matches its header.
    #[test]
    fn test_get_share_returns_none_when_a_transaction_row_is_missing() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();
        let source = TestShareBlockBuilder::new().nonce(1).build();
        let spend = test_funding_transaction(coinbase_outpoint(&source), 1_000);
        let spend_txid = spend.compute_txid();
        let block = TestShareBlockBuilder::new()
            .nonce(2)
            .add_transaction(spend)
            .build();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&source, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&block, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();
        assert_eq!(
            store.get_share(&block.block_hash()).unwrap().transactions,
            block.transactions
        );

        //* Drop the spend's Tx row, as a prune racing the read would
        let tx_cf = store.db.cf_handle(&ColumnFamily::Tx).unwrap();
        store
            .db
            .delete_cf(&tx_cf, spend_txid.as_ref() as &[u8])
            .unwrap();

        assert!(store.get_share(&block.block_hash()).is_none());
    }

    #[test]
    fn test_get_share_header() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let block = TestShareBlockBuilder::new().build();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&block, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let header = store.get_share_header(&block.block_hash()).unwrap();
        assert_eq!(header, Some(block.header.clone()));
    }

    #[test]
    fn test_get_share_header_nonexistent() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let nonexistent_hash = BlockHash::all_zeros();
        let header = store.get_share_header(&nonexistent_hash).unwrap();
        assert!(header.is_none());
    }

    #[test]
    fn test_block_status_for_nonexistent_block() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let nonexistent_hash = BlockHash::all_zeros();
        let share = store.get_share(&nonexistent_hash);
        assert!(share.is_none());
    }

    #[test]
    fn test_share_block_exists_returns_false_for_missing_block() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let nonexistent_hash = BlockHash::all_zeros();
        assert!(!store.share_block_exists(&nonexistent_hash));
    }

    #[test]
    fn test_share_block_exists_returns_true_for_stored_block() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let block = TestShareBlockBuilder::new().build();
        let blockhash = block.block_hash();

        assert!(!store.share_block_exists(&blockhash));

        let mut batch = Store::get_write_batch();
        store.add_share_block(&block, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        assert!(store.share_block_exists(&blockhash));
    }

    #[test]
    fn test_add_share_block_stores_header_in_header_cf() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let block = TestShareBlockBuilder::new().build();
        let blockhash = block.block_hash();

        let mut batch = Store::get_write_batch();
        store.add_share_block(&block, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Verify the header was written to the Header CF
        let header_cf = store.db.cf_handle(&ColumnFamily::Header).unwrap();
        let raw = store
            .db
            .get_cf::<&[u8]>(&header_cf, blockhash.as_ref())
            .unwrap();
        assert!(raw.is_some(), "Header should exist in Header CF");

        // Deserialize and verify it matches the original header
        let stored_header: ShareHeader = consensus::encode::deserialize(&raw.unwrap()).unwrap();
        assert_eq!(stored_header, block.header);
    }

    #[test]
    fn test_get_block_metadata_batch_returns_stored_metadata() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let block_a = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let block_b = TestShareBlockBuilder::new().nonce(0xe9695792).build();
        let hash_a = block_a.block_hash();
        let hash_b = block_b.block_hash();

        let metadata_a = BlockMetadata {
            expected_height: Some(1),
            chain_work: Work::from_le_bytes([1u8; 32]),
            status: Status::HeaderValid,
            chain: ChainMembership::Candidate,
        };
        let metadata_b = BlockMetadata {
            expected_height: Some(2),
            chain_work: Work::from_le_bytes([2u8; 32]),
            status: Status::BlockValid,
            chain: ChainMembership::Confirmed,
        };

        let mut batch = Store::get_write_batch();
        store
            .update_block_metadata(&hash_a, &metadata_a, &mut batch)
            .unwrap();
        store
            .update_block_metadata(&hash_b, &metadata_b, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        let results = store.get_block_metadata_batch(&[hash_a, hash_b]).unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0], (hash_a, metadata_a));
        assert_eq!(results[1], (hash_b, metadata_b));
    }

    #[test]
    fn test_get_block_metadata_batch_skips_missing_blockhashes() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let block = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let stored_hash = block.block_hash();
        let missing_hash = BlockHash::all_zeros();

        let metadata = BlockMetadata {
            expected_height: Some(5),
            chain_work: Work::from_le_bytes([3u8; 32]),
            status: Status::HeaderValid,
            chain: ChainMembership::None,
        };

        let mut batch = Store::get_write_batch();
        store
            .update_block_metadata(&stored_hash, &metadata, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        let results = store
            .get_block_metadata_batch(&[missing_hash, stored_hash])
            .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0], (stored_hash, metadata));
    }

    #[test]
    fn test_get_block_metadata_batch_returns_empty_for_empty_input() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let results = store.get_block_metadata_batch(&[]).unwrap();
        assert!(results.is_empty());
    }

    #[test]
    fn test_add_share_block_skips_duplicate() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let block = TestShareBlockBuilder::new().build();
        let blockhash = block.block_hash();

        // First add succeeds and stores the block
        let mut batch = Store::get_write_batch();
        store.add_share_block(&block, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();
        assert!(store.get_share(&blockhash).is_some());

        // Second add of the same block returns Ok without error
        let mut batch = Store::get_write_batch();
        let result = store.add_share_block(&block, &mut batch);
        assert!(result.is_ok());

        // The batch should be empty (no writes for duplicate)
        // We verify by checking the block is still retrievable and unchanged
        store.commit_batch(batch).unwrap();
        assert!(store.get_share(&blockhash).is_some());
    }

    /// A share Y can carry a copy of share X's coinbase with another witness:
    /// the txid leaves the witness out, so it is the same txid. The copy is
    /// coinbase-shaped after index 0, so storing Y is refused, and X still
    /// rebuilds to its own block.
    #[test]
    fn test_coinbase_copy_with_other_witness_leaves_original_block_intact() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();
        let original = TestShareBlockBuilder::new().nonce(1).build();
        let mut copy = original.transactions[0].0.clone();
        copy.input[0].witness.push([0x42u8; 4]);
        assert_eq!(copy.compute_txid(), original.transactions[0].compute_txid());
        let copier = TestShareBlockBuilder::new()
            .nonce(2)
            .add_transaction(copy)
            .build();

        //* Store X, then try Y carrying the altered copy of X's coinbase
        let mut batch = Store::get_write_batch();
        store.add_share_block(&original, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();
        let mut batch = Store::get_write_batch();
        let result = store.add_share_block(&copier, &mut batch);
        assert!(
            matches!(
                result,
                Err(StoreError::CoinbaseAfterIndexZero { position: 1, .. })
            ),
            "unexpected: {result:?}"
        );

        //* X still rebuilds with its own coinbase witness
        assert_eq!(
            store
                .get_share(&original.block_hash())
                .unwrap()
                .transactions,
            original.transactions
        );
    }

    /// The same holds for any transaction: Y carrying X's spending
    /// transaction with another witness must not change X's copy of it.
    #[test]
    fn test_transaction_copy_with_other_witness_leaves_original_block_intact() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();
        let source = TestShareBlockBuilder::new().nonce(1).build();
        let spend = test_funding_transaction(coinbase_outpoint(&source), 1_000);
        let mut copy = spend.clone();
        copy.input[0].witness.push([0x42u8; 4]);
        assert_eq!(copy.compute_txid(), spend.compute_txid());
        let original = TestShareBlockBuilder::new()
            .nonce(2)
            .add_transaction(spend)
            .build();
        let copier = TestShareBlockBuilder::new()
            .nonce(3)
            .add_transaction(copy)
            .build();

        //* Store the source of the spend, then X, then Y carrying the altered copy
        let mut batch = Store::get_write_batch();
        store.add_share_block(&source, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&original, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&copier, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        //* X still rebuilds with its own witness, and Y with the altered one
        assert_eq!(
            store
                .get_share(&original.block_hash())
                .unwrap()
                .transactions,
            original.transactions
        );
        assert_eq!(
            store.get_share(&copier.block_hash()).unwrap().transactions,
            copier.transactions
        );
    }

    #[test]
    fn test_template_merkle_branches_round_trip() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let mut block = TestShareBlockBuilder::new().build();
        let branch_a = TxMerkleNode::from_byte_array([0xaa; 32]);
        let branch_b = TxMerkleNode::from_byte_array([0xbb; 32]);
        let branch_c = TxMerkleNode::from_byte_array([0xcc; 32]);
        block.template_merkle_branches = vec![branch_a, branch_b, branch_c];

        let blockhash = block.block_hash();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&block, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share = store.get_share(&blockhash).unwrap();
        assert_eq!(share.template_merkle_branches.len(), 3);
        assert_eq!(share.template_merkle_branches[0], branch_a);
        assert_eq!(share.template_merkle_branches[1], branch_b);
        assert_eq!(share.template_merkle_branches[2], branch_c);
    }

    /// The bitcoin coinbase is not in the header, so it is stored beside the
    /// block and comes back with it.
    #[test]
    fn test_bitcoin_coinbase_round_trip() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let block = TestShareBlockBuilder::new().build();
        let blockhash = block.block_hash();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&block, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share = store.get_share(&blockhash).unwrap();
        assert_eq!(share.bitcoin_coinbase, block.bitcoin_coinbase);
        assert_eq!(share, block);
    }

    #[test]
    fn test_get_bitcoin_coinbase_returns_none_for_missing() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        assert!(
            store
                .get_bitcoin_coinbase(&BlockHash::all_zeros())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn test_get_template_merkle_branches_returns_empty_for_missing() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let missing_hash = BlockHash::all_zeros();
        let branches = store.get_template_merkle_branches(&missing_hash).unwrap();
        assert!(branches.is_empty());
    }

    #[test]
    fn test_first_existing_share_header_returns_none_for_empty_slice() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        assert!(store.first_existing_share_header(&[]).is_none());
    }

    #[test]
    fn test_first_existing_share_header_returns_none_when_no_match() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let hash_a = TestShareBlockBuilder::new()
            .nonce(0xe9695791)
            .build()
            .block_hash();
        let hash_b = TestShareBlockBuilder::new()
            .nonce(0xe9695792)
            .build()
            .block_hash();

        assert!(
            store
                .first_existing_share_header(&[hash_a, hash_b])
                .is_none()
        );
    }

    #[test]
    fn test_first_existing_share_header_returns_first_match() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let block_a = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let block_b = TestShareBlockBuilder::new().nonce(0xe9695792).build();
        let block_c = TestShareBlockBuilder::new().nonce(0xe9695793).build();

        // Store headers for block_b and block_c but not block_a
        let mut batch = Store::get_write_batch();
        store.add_share_header(&block_b.header, &mut batch).unwrap();
        store.add_share_header(&block_c.header, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // block_a is not in store, block_b is -- block_b should be returned
        let result = store.first_existing_share_header(&[
            block_a.block_hash(),
            block_b.block_hash(),
            block_c.block_hash(),
        ]);
        assert_eq!(result, Some(block_b.block_hash()));
    }

    #[test]
    fn test_first_existing_share_header_respects_slice_order() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let block_a = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let block_b = TestShareBlockBuilder::new().nonce(0xe9695792).build();

        // Store both headers
        let mut batch = Store::get_write_batch();
        store.add_share_header(&block_a.header, &mut batch).unwrap();
        store.add_share_header(&block_b.header, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // block_a appears first in the slice, so it should be returned
        let result_a_first =
            store.first_existing_share_header(&[block_a.block_hash(), block_b.block_hash()]);
        assert_eq!(result_a_first, Some(block_a.block_hash()));

        // block_b appears first in the slice, so it should be returned
        let result_b_first =
            store.first_existing_share_header(&[block_b.block_hash(), block_a.block_hash()]);
        assert_eq!(result_b_first, Some(block_b.block_hash()));
    }

    #[test]
    fn test_missing_share_blocks_returns_all_when_none_stored() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let block_a = TestShareBlockBuilder::new().nonce(1).build();
        let block_b = TestShareBlockBuilder::new().nonce(2).build();
        let hashes = vec![block_a.block_hash(), block_b.block_hash()];

        let missing = store.missing_share_blocks(&hashes);
        assert_eq!(missing.len(), 2);
        assert_eq!(missing, hashes);
    }

    #[test]
    fn test_missing_share_blocks_excludes_stored_blocks() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let block_a = TestShareBlockBuilder::new().nonce(1).build();
        let block_b = TestShareBlockBuilder::new().nonce(2).build();

        let mut batch = Store::get_write_batch();
        store.add_share_block(&block_a, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let hashes = vec![block_a.block_hash(), block_b.block_hash()];
        let missing = store.missing_share_blocks(&hashes);
        assert_eq!(missing, vec![block_b.block_hash()]);
    }

    #[test]
    fn test_missing_share_blocks_returns_empty_when_all_stored() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let block_a = TestShareBlockBuilder::new().nonce(1).build();
        let block_b = TestShareBlockBuilder::new().nonce(2).build();

        let mut batch = Store::get_write_batch();
        store.add_share_block(&block_a, &mut batch).unwrap();
        store.add_share_block(&block_b, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let hashes = vec![block_a.block_hash(), block_b.block_hash()];
        let missing = store.missing_share_blocks(&hashes);
        assert!(missing.is_empty());
    }

    #[test]
    fn test_missing_share_blocks_empty_input() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let missing = store.missing_share_blocks(&[]);
        assert!(missing.is_empty());
    }

    #[test]
    fn test_get_blockhashes_for_height_range_returns_all_heights() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let block_a = TestShareBlockBuilder::new().nonce(1).build();
        let block_b = TestShareBlockBuilder::new().nonce(2).build();
        let block_c = TestShareBlockBuilder::new().nonce(3).build();

        let mut batch = Store::get_write_batch();
        store
            .set_height_to_blockhash(&block_a.block_hash(), 10, &mut batch)
            .unwrap();
        store
            .set_height_to_blockhash(&block_b.block_hash(), 11, &mut batch)
            .unwrap();
        store
            .set_height_to_blockhash(&block_c.block_hash(), 12, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        let results = store.get_blockhashes_for_height_range(10, 12);
        assert_eq!(results.len(), 3);
        assert_eq!(results[0], (10, vec![block_a.block_hash()]));
        assert_eq!(results[1], (11, vec![block_b.block_hash()]));
        assert_eq!(results[2], (12, vec![block_c.block_hash()]));
    }

    #[test]
    fn test_get_blockhashes_for_height_range_multiple_blocks_per_height() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let block_a = TestShareBlockBuilder::new().nonce(1).build();
        let block_b = TestShareBlockBuilder::new().nonce(2).build();

        let mut batch = Store::get_write_batch();
        store
            .set_height_to_blockhash(&block_a.block_hash(), 5, &mut batch)
            .unwrap();
        store
            .set_height_to_blockhash(&block_b.block_hash(), 5, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        let results = store.get_blockhashes_for_height_range(5, 5);
        assert_eq!(results.len(), 1);
        let (height, blockhashes) = &results[0];
        assert_eq!(*height, 5);
        assert_eq!(blockhashes.len(), 2);
        assert!(blockhashes.contains(&block_a.block_hash()));
        assert!(blockhashes.contains(&block_b.block_hash()));
    }

    #[test]
    fn test_get_blockhashes_for_height_range_empty_when_reversed() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let results = store.get_blockhashes_for_height_range(10, 5);
        assert!(results.is_empty());
    }

    #[test]
    fn test_get_blockhashes_for_height_range_skips_empty_heights() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let block_a = TestShareBlockBuilder::new().nonce(1).build();
        let block_b = TestShareBlockBuilder::new().nonce(2).build();

        let mut batch = Store::get_write_batch();
        store
            .set_height_to_blockhash(&block_a.block_hash(), 10, &mut batch)
            .unwrap();
        store
            .set_height_to_blockhash(&block_b.block_hash(), 15, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        let results = store.get_blockhashes_for_height_range(10, 15);
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].0, 10);
        assert_eq!(results[1].0, 15);
    }

    #[test]
    fn test_get_blockhashes_for_height_range_no_entries() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let results = store.get_blockhashes_for_height_range(100, 200);
        assert!(results.is_empty());
    }
}
