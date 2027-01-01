// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Chain store handle providing chain-level operations with serialized writes.
//!
//! `ChainStoreHandle` wraps `StoreHandle` and adds chain-level logic like
//! height calculation, chain work tracking, and reorg handling. Read operations
//! are synchronous and direct, while writes are serialized through the store writer.

use crate::accounting::payout::sharechain_pplns::pplns_window::PRUNE_INTERVAL;
use crate::accounting::payout::simple_pplns::SimplePplnsShare;
use crate::config::{Chain, PoolMode};
use crate::shares::share_block::{ShareBlock, ShareHeader};
use crate::store::block_tx_metadata::{BlockMetadata, Status};
use crate::store::dag_store::{BlockValidSearch, MAX_UNCLES_DEPTH, ShareDag, UncleInfo};
use crate::store::found_block::{FoundBlock, LatestFoundBlocks};
use crate::store::prune_blocks::{PruneStats, get_range_to_prune};
use crate::store::script_history::{ScriptHash, ScriptHistoryPage};
use crate::store::transaction_store::{OutputOrigin, PrevoutCheck};
use crate::store::writer::{StoreError, StoreHandle};
use bitcoin::{BlockHash, TxMerkleNode, Work};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{debug, info, warn};

/// A confirmed header with its height, blockhash, and share header.
#[derive(Clone, Debug)]
pub struct ConfirmedHeaderResult {
    pub height: u32,
    pub blockhash: BlockHash,
    pub header: ShareHeader,
}

/// Common ancestor depth we look at when finding common ancestors
/// For now it is the same as PPLNS window
pub(crate) const COMMON_ANCESTOR_DEPTH: usize = 2160; // 6 shares per minute * 60 * 6 hours.

/// Maximum age in seconds for the confirmed chain tip to be considered
/// current. Used to suppress block fetching during initial header sync.
const MAX_TIP_AGE_SECS: u64 = 300;

/// True when a tip stamped `tip_time` is recent enough relative to `now_secs`.
///
/// Split out of `is_current` so the boundary is decidable without reading a
/// clock: `is_current` fetches the tip and the time, this decides.
fn is_tip_current(tip_time: u32, now_secs: u64) -> bool {
    now_secs.saturating_sub(tip_time as u64) <= MAX_TIP_AGE_SECS
}

/// The block to mine the next share on, from `ChainStoreHandle::get_mining_base`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MiningBase {
    /// The mining base.
    pub blockhash: BlockHash,
    /// Stored blocks above the confirmed tip searched without finding a
    /// validated one. Non-zero only when the base fell back to the confirmed
    /// tip while blocks above it are stored but not validated yet: validation
    /// running behind block download. Header-only blocks are not counted.
    pub unvalidated_above: usize,
}

/// Handle for chain-level store operations.
///
/// Wraps `StoreHandle` to provide chain-level logic like height
/// calculation, chain work tracking, and reorg handling
///
/// Read operations are synchronous (may briefly block tokio threads),
/// while writes are serialized through the store writer.
#[derive(Clone)]
pub struct ChainStoreHandle {
    store_handle: StoreHandle,
    chain: Chain,
}

impl ChainStoreHandle {
    /// Create a new chain store handle.
    pub fn new(store_handle: StoreHandle, chain: Chain) -> Self {
        Self {
            store_handle,
            chain,
        }
    }

    /// Initialise the chain from an existing store or set up genesis.
    ///
    /// If genesis is already in store, initialises chain state from existing data.
    /// If the store is empty, adds genesis block to create a new chain.
    ///
    /// Returns `StoreError::GenesisMismatch` when the store holds a share
    /// chain that started from a different genesis. The store must be
    /// deleted before the node can join the new chain: continuing would
    /// leave both chains in one database, and the old chain usually carries
    /// more work, so this node would serve it to peers on the new chain.
    pub async fn init_or_setup_genesis(&self, genesis_block: ShareBlock) -> Result<(), StoreError> {
        let genesis_block_hash = genesis_block.header.block_hash();

        // Read header as it is never pruned out
        if self
            .store_handle
            .get_share_header(&genesis_block_hash)?
            .is_some()
        {
            return self
                .store_handle
                .init_chain_state_from_store(genesis_block_hash)
                .await;
        }

        //* Our genesis is absent, so the store is either empty or built on
        //* another share chain. `setup_genesis` confirms genesis at height
        //* 0, so the confirmed block there is the store's own genesis and
        //* tells the two cases apart.
        match self.get_confirmed_at_height(0) {
            Ok(stored_genesis) => Err(StoreError::GenesisMismatch(format!(
                "store was built on share chain genesis {stored_genesis}, but this node \
                 is built for genesis {genesis_block_hash}. Delete the store directory \
                 to join this chain."
            ))),
            Err(StoreError::NotFound(_)) => self.add_share_block(genesis_block).await,
            Err(error) => Err(error),
        }
    }

    /// Initialise the chain for the node's pool mode.
    ///
    /// P2Poolv2 mode uses `init_or_setup_genesis`, failing with
    /// `StoreError::GenesisMismatch` on a store built on another share
    /// chain. Hydrapool mode keeps no share chain beyond genesis, so a
    /// genesis change between releases must not stop the pool from
    /// upgrading: it uses `init_or_replace_genesis` instead.
    pub async fn init_for_mode(
        &self,
        genesis_block: ShareBlock,
        mode: PoolMode,
    ) -> Result<(), StoreError> {
        match mode {
            PoolMode::Hydrapool => self.init_or_replace_genesis(genesis_block).await,
            PoolMode::P2poolv2 => self.init_or_setup_genesis(genesis_block).await,
        }
    }

    /// Initialise the chain like `init_or_setup_genesis`, but replace the
    /// genesis of a store built on another share chain instead of failing.
    ///
    /// The replacement genesis is confirmed at height 0; the old genesis
    /// stays in the store unreferenced by the confirmed chain.
    async fn init_or_replace_genesis(&self, genesis_block: ShareBlock) -> Result<(), StoreError> {
        match self.init_or_setup_genesis(genesis_block.clone()).await {
            Err(StoreError::GenesisMismatch(reason)) => {
                warn!(
                    "Using share chain genesis {}: {reason}",
                    genesis_block.block_hash()
                );
                self.store_handle.setup_genesis(genesis_block).await
            }
            result => result,
        }
    }

    /// Get direct access to the underlying store handle.
    pub fn store_handle(&self) -> &StoreHandle {
        &self.store_handle
    }

    /// Get the bitcoin chain the node mines on.
    pub fn chain(&self) -> Chain {
        self.chain
    }

    /// Get the rust-bitcoin network whose address formats the chain uses.
    /// Testnet5 returns testnet4, so use `chain` to name the chain.
    pub fn network(&self) -> bitcoin::Network {
        self.chain.bitcoin_network()
    }

    // ========================================================================
    // DIRECT READS - These delegate to StoreHandle (may block briefly)
    // ========================================================================

    /// Retrieve all previous outputs spent by a transaction's inputs.
    pub fn get_all_prevouts(
        &self,
        transaction: &bitcoin::Transaction,
    ) -> Result<Vec<(usize, bitcoin::TxOut)>, StoreError> {
        self.store_handle.get_all_prevouts(transaction)
    }

    /// Batch-read all outpoints from the Outputs CF and check every rule that
    /// depends only on the spending block: the output exists, its coinbase root
    /// is within the payout window, and a coinbase output is mature relative to
    /// `spending_height`. A violation comes back as `PrevoutCheck::Rejected` so
    /// the caller can treat it as a consensus violation; `Err` means the read
    /// itself failed.
    pub fn check_prevouts(
        &self,
        outpoints: &[bitcoin::OutPoint],
        spending_height: u32,
        min_coinbase_root_height: u32,
        coinbase_maturity: usize,
    ) -> Result<PrevoutCheck, StoreError> {
        self.store_handle.check_prevouts(
            outpoints,
            spending_height,
            min_coinbase_root_height,
            coinbase_maturity,
        )
    }

    /// Return true when every listed block, and every uncle it references,
    /// either has its block body stored or sits below `prune_height`, where
    /// bodies are never fetched. Errors when a block has no metadata or no
    /// expected height.
    pub fn all_block_and_uncle_data_available(
        &self,
        blockhashes: &[BlockHash],
        prune_height: u32,
    ) -> Result<bool, StoreError> {
        self.store_handle
            .all_block_and_uncle_data_available(blockhashes, prune_height)
    }

    /// Retrieve a single transaction output by txid and output index.
    pub fn get_output(
        &self,
        txid: &bitcoin::Txid,
        vout: u32,
    ) -> Result<bitcoin::TxOut, StoreError> {
        self.store_handle.get_output(txid, vout)
    }

    /// Get transaction `txid` as block `blockhash` holds it, and each
    /// output's coinbase origin, in output order. See
    /// `Store::get_tx_with_output_origins_in_block`.
    pub fn get_tx_with_output_origins_in_block(
        &self,
        blockhash: &BlockHash,
        txid: &bitcoin::Txid,
    ) -> Result<(bitcoin::Transaction, Vec<OutputOrigin>), StoreError> {
        self.store_handle
            .store()
            .get_tx_with_output_origins_in_block(blockhash, txid)
    }

    /// The confirmed block containing `txid`, with its height, or `None`
    /// when no confirmed block contains it. See
    /// `Store::get_confirmed_block_for_txid`.
    pub fn get_confirmed_block_for_txid(
        &self,
        txid: &bitcoin::Txid,
    ) -> Result<Option<(BlockHash, u32)>, StoreError> {
        self.store_handle.store().get_confirmed_block_for_txid(txid)
    }

    /// One page of the confirmed history of `scripthash`, from
    /// `start_height` but never below the history window, ending at the
    /// first height boundary after `max_rows` entries. See
    /// `Store::get_script_history`.
    pub fn get_script_history(
        &self,
        scripthash: &ScriptHash,
        start_height: u32,
        max_rows: usize,
    ) -> Result<ScriptHistoryPage, StoreError> {
        self.store_handle
            .store()
            .get_script_history(scripthash, start_height, max_rows)
    }

    /// Check whether a share block exists without deserializing it.
    pub fn share_block_exists(&self, blockhash: &BlockHash) -> bool {
        self.store_handle.share_block_exists(blockhash)
    }

    /// Return the first blockhash from the slice that has a header in the store.
    ///
    /// Uses a bulk query for efficiency. Returns None if no header exists
    /// for any of the hashes.
    pub fn first_existing_share_header(&self, blockhashes: &[BlockHash]) -> Option<BlockHash> {
        self.store_handle.first_existing_share_header(blockhashes)
    }

    /// Get a share from the chain.
    pub fn get_share(&self, share_hash: &BlockHash) -> Option<ShareBlock> {
        self.store_handle.get_share(share_hash)
    }

    /// Get shares at a specific height.
    pub fn get_shares_at_height(
        &self,
        height: u32,
    ) -> Result<HashMap<BlockHash, ShareBlock>, StoreError> {
        self.store_handle.get_shares_at_height(height)
    }

    /// Get share headers for multiple blockhashes.
    ///
    /// Returns (BlockHash, ShareHeader) pairs in the same order as input,
    /// skipping any hashes not found.
    pub fn get_share_headers(
        &self,
        share_hashes: &[BlockHash],
    ) -> Result<Vec<(BlockHash, ShareHeader)>, StoreError> {
        self.store_handle.get_share_headers(share_hashes)
    }

    /// Get a single share header by blockhash.
    ///
    /// Delegates to get_share_headers and returns the matching header,
    /// or a NotFound error if no header exists for the given hash.
    pub fn get_share_header(&self, share_hash: &BlockHash) -> Result<ShareHeader, StoreError> {
        let headers = self.get_share_headers(&[*share_hash])?;
        headers
            .into_iter()
            .next()
            .map(|(_, header)| header)
            .ok_or(StoreError::NotFound(share_hash.to_string()))
    }

    /// Get headers for a locator.
    pub fn get_headers_for_locator(
        &self,
        block_hashes: &[BlockHash],
        stop_block_hash: &BlockHash,
        limit: usize,
    ) -> Result<Vec<ShareHeader>, StoreError> {
        self.store_handle
            .store()
            .get_headers_for_locator(block_hashes, stop_block_hash, limit)
    }

    /// Get every servable header after `resume_after`, or after the locator
    /// when `resume_after` is absent or not servable, for a protocol 1.1.0
    /// header request.
    pub fn get_headers_after(
        &self,
        locator: &[BlockHash],
        resume_after: Option<BlockHash>,
        stop_block_hash: &BlockHash,
        limit: usize,
    ) -> Result<Vec<ShareHeader>, StoreError> {
        self.store_handle
            .store()
            .get_headers_after(locator, resume_after, stop_block_hash, limit)
    }

    /// Get blockhashes for a locator.
    pub fn get_blockhashes_for_locator(
        &self,
        locator: &[BlockHash],
        stop_block_hash: &BlockHash,
        max_blockhashes: usize,
    ) -> Result<Vec<BlockHash>, StoreError> {
        self.store_handle.store().get_blockhashes_for_locator(
            locator,
            stop_block_hash,
            max_blockhashes,
        )
    }

    /// Get the height of the chain tip from the confirmed chain.
    pub fn get_tip_height(&self) -> Result<Option<u32>, StoreError> {
        match self.store_handle.store().get_top_confirmed_height() {
            Ok(height) => {
                debug!("Confirmed chain tip height {}", height);
                Ok(Some(height))
            }
            Err(StoreError::NotFound(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Get the height of the candidate chain tip.
    pub fn get_candidate_tip_height(&self) -> Result<Option<u32>, StoreError> {
        match self.store_handle.store().get_top_candidate_height() {
            Ok(height) => {
                debug!("Candidate chain tip height {}", height);
                Ok(Some(height))
            }
            Err(StoreError::NotFound(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Get the chain tip blockhash from the confirmed chain.
    pub fn get_chain_tip(&self) -> Result<BlockHash, StoreError> {
        self.store_handle.get_chain_tip()
    }

    /// Get the ShareHeader at the confirmed tip.
    pub fn get_chain_tip_header(&self) -> Result<ShareHeader, StoreError> {
        let tip_blockhash = self.store_handle.get_chain_tip()?;
        let headers = self.get_share_headers(&[tip_blockhash])?;
        headers
            .into_iter()
            .next()
            .map(|(_, header)| header)
            .ok_or_else(|| StoreError::NotFound("No header found for chain tip".into()))
    }

    /// Get the ShareHeader at the candidate chain tip.
    ///
    /// Returns the header of the highest-work block on the candidate
    /// chain. Falls back to the confirmed tip if no candidate is found.
    pub fn get_candidate_tip_header(&self) -> Result<ShareHeader, StoreError> {
        let top_candidate = self.store_handle.store().get_top_candidate();
        match top_candidate {
            Ok(top) => self.get_share_header(&top.hash),
            Err(StoreError::NotFound(_)) => self.get_chain_tip_header(),
            Err(error) => Err(error),
        }
    }

    /// Check whether the confirmed chain tip is current.
    ///
    /// Returns true when the confirmed chain tip timestamp is within
    /// MAX_TIP_AGE_SECS seconds of the current system time. Returns
    /// false when the tip is stale or when any store lookup fails
    /// (e.g. no chain yet).
    ///
    /// Uses the confirmed tip (not candidate) so that during initial
    /// sync the chain is correctly identified as not-current, which
    /// suppresses per-inv getheaders and lets the bulk header-first
    /// pipeline run in batches.
    pub fn is_current(&self) -> bool {
        let tip_header = match self.get_chain_tip_header() {
            Ok(header) => header,
            Err(_) => return false,
        };
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        is_tip_current(tip_header.time, now_secs)
    }

    /// Get the height and time of a specific share, for ASERT target
    /// calculation.
    ///
    /// Height comes from block metadata, time from the share header, both
    /// keyed on the given `share_hash`. Callers building work pass the same
    /// hash they declare as `prev_share_blockhash`, so the target (`bits`)
    /// they compute is derived from that exact parent rather than a
    /// separately re-read live tip that may have advanced in between.
    ///
    /// Returns (height, time) where time is the share's timestamp (the
    /// parent time for the next share being built).
    pub fn get_share_height_and_time(
        &self,
        share_hash: &BlockHash,
    ) -> Result<(u32, u32), StoreError> {
        let headers = self.get_share_headers(&[*share_hash])?;
        let header = headers
            .into_iter()
            .next()
            .map(|(_, header)| header)
            .ok_or_else(|| StoreError::NotFound(format!("No header found for {share_hash}")))?;

        let metadata = self.get_block_metadata(share_hash)?;
        let height = metadata.expected_height.ok_or_else(|| {
            StoreError::NotFound(format!("No height in metadata for {share_hash}"))
        })?;

        Ok((height, header.time))
    }

    /// Get the genesis blockhash from the chain.
    pub fn get_genesis_blockhash(&self) -> Option<BlockHash> {
        self.store_handle.get_genesis_blockhash()
    }

    /// Get the ShareHeader at genesis.
    pub fn get_genesis_header(&self) -> Result<ShareHeader, StoreError> {
        let genesis_blockhash = self
            .store_handle
            .get_genesis_blockhash()
            .ok_or_else(|| StoreError::NotFound("No genesis blockhash found".into()))?;
        let headers = self.get_share_headers(&[genesis_blockhash])?;
        headers
            .into_iter()
            .next()
            .map(|(_, header)| header)
            .ok_or_else(|| StoreError::NotFound("No header found at genesis".into()))
    }

    /// Get total work from chain state
    pub fn get_total_work(&self) -> Result<Work, StoreError> {
        self.store_handle.get_total_work()
    }

    /// Get every bitcoin block found by the pool, ordered by bitcoin height.
    pub fn get_found_blocks(&self) -> Result<Vec<FoundBlock>, StoreError> {
        self.store_handle.get_found_blocks()
    }

    /// Get the `limit` most recent found bitcoin blocks, highest bitcoin
    /// height first, with a count of entries bounded by `scan_limit`.
    pub fn get_latest_found_blocks(
        &self,
        limit: usize,
        scan_limit: usize,
    ) -> Result<LatestFoundBlocks, StoreError> {
        self.store_handle.get_latest_found_blocks(limit, scan_limit)
    }

    /// Get the confirmed blockhash at the height
    pub fn get_confirmed_at_height(&self, height: u32) -> Result<BlockHash, StoreError> {
        self.store_handle.get_confirmed_at_height(height)
    }

    /// Get the candidate-chain blockhash at the height.
    ///
    /// The candidate counterpart of `get_confirmed_at_height`. Note that
    /// genesis is registered on the confirmed chain only, so height 0 is
    /// `NotFound` here -- callers walking down to genesis must fall back to
    /// the confirmed index.
    pub fn get_candidate_at_height(&self, height: u32) -> Result<BlockHash, StoreError> {
        self.store_handle.store().get_candidate_at_height(height)
    }

    /// Get blockhashes for a specific height.
    pub fn get_blockhashes_for_height(&self, height: u32) -> Vec<BlockHash> {
        self.store_handle.get_blockhashes_for_height(height)
    }

    /// Get children blockhashes for a given block from the block index.
    pub fn get_children_blockhashes(
        &self,
        blockhash: &BlockHash,
    ) -> Result<Option<Vec<BlockHash>>, StoreError> {
        self.store_handle.get_children_blockhashes(blockhash)
    }

    /// Get nephew blockhashes for a given uncle from the uncles index.
    pub fn get_nephews(&self, uncle: &BlockHash) -> Option<Vec<BlockHash>> {
        self.store_handle.store().get_nephews(uncle)
    }

    /// Get confirmed share headers for a height range, returned newest-to-oldest.
    ///
    /// Performs two store calls: one range scan on the confirmed height index,
    /// then a batch fetch of share headers. This avoids per-height round trips.
    /// Returns (height, BlockHash, ShareHeader) triples so callers have the
    /// confirmed height without recomputing it.
    pub fn get_confirmed_headers_in_range(
        &self,
        from_height: u32,
        to_height: u32,
    ) -> Result<Vec<ConfirmedHeaderResult>, StoreError> {
        let chain = self
            .store_handle
            .store()
            .get_confirmed(from_height, to_height)?;
        // Collect blockhashes in reverse (newest-to-oldest) for the query
        let blockhashes: Vec<BlockHash> = chain.iter().rev().map(|(_, hash)| *hash).collect();
        // get_share_headers preserves input order, so result is newest-to-oldest
        let headers = self.get_share_headers(&blockhashes)?;

        // Build height lookup from chain (height -> blockhash)
        let height_by_hash: HashMap<BlockHash, u32> = chain
            .iter()
            .map(|(height, hash)| (*hash, *height))
            .collect();

        // Join headers with their heights
        let result = headers
            .into_iter()
            .map(|(blockhash, header)| {
                let height = height_by_hash[&blockhash];
                ConfirmedHeaderResult {
                    height,
                    blockhash,
                    header,
                }
            })
            .collect();

        Ok(result)
    }

    /// Get a ShareDag for the given height range.
    ///
    /// Fetches confirmed headers in the range, extracts uncle references,
    /// and batch-fetches uncle headers. Returns a ShareDag containing all
    /// three pieces of data for payout computation.
    pub fn get_share_dag(&self, from_height: u32, to_height: u32) -> Result<ShareDag, StoreError> {
        let confirmed_headers = self.get_confirmed_headers_in_range(from_height, to_height)?;
        let (all_uncle_hashes, nephew_to_uncles) =
            ShareDag::collect_uncle_references(&confirmed_headers);

        let uncle_headers: HashMap<BlockHash, ShareHeader> = if all_uncle_hashes.is_empty() {
            HashMap::new()
        } else {
            self.get_share_headers(&all_uncle_hashes)?
                .into_iter()
                .collect()
        };

        Ok(ShareDag {
            confirmed_headers,
            nephew_to_uncles,
            uncle_headers,
        })
    }

    /// Build a locator for the chain from the candidate (header) chain.
    ///
    /// Returns blockhashes at exponentially spaced heights from the
    /// starting height back to genesis. The locator advertises what we
    /// already hold so the peer can serve only the gap, and headers are what
    /// getheaders fetches -- so it walks the candidate chain, which includes
    /// every header we have, rather than the confirmed chain, which lags it by
    /// however far bodies lag headers. Anchoring on the confirmed tip made a
    /// restart re-request every header above it.
    ///
    /// Each height falls back to the confirmed index when the candidate index
    /// has no entry. That is required, not merely defensive: genesis is
    /// registered on the confirmed chain only, and a candidate reorg can drop
    /// entries. Without the fallback the locator could lose its genesis anchor,
    /// match nothing at the peer, and be answered with genesis -- the very
    /// full refetch this avoids.
    ///
    /// Responders accept this: `first_known_for_locator` matches any block that
    /// is not Pending or Invalid, HeaderValid included.
    ///
    /// When depth is 0, starts from the candidate tip (normal behavior). When
    /// depth > 0, starts from candidate_tip - depth, providing a deeper locator
    /// to cover fork block parents that the receiver may not have.
    pub fn build_locator(&self, depth: u32) -> Result<Vec<BlockHash>, StoreError> {
        // Start from the highest block we hold. Normally that is the candidate
        // tip, which covers every header we have. Take the higher of the two so
        // the locator is never weaker than the confirmed chain alone would make
        // it: a genesis-only store has no candidate entry at all, and a
        // transient candidate/confirmed inconsistency must not lose the top.
        let tip_height = match (self.get_candidate_tip_height()?, self.get_tip_height()?) {
            (Some(candidate_height), Some(confirmed_height)) => {
                Some(candidate_height.max(confirmed_height))
            }
            (candidate_height, confirmed_height) => candidate_height.or(confirmed_height),
        };

        let Some(tip_height) = tip_height else {
            return Ok(vec![]);
        };
        if tip_height == 0 {
            let Some(genesis) = self.get_genesis_blockhash() else {
                return Err(StoreError::NotFound(
                    "No genesis found when building locator for empty chain".into(),
                ));
            };
            return Ok(vec![genesis]);
        }

        let start_height = tip_height.saturating_sub(depth);

        let mut indexes = Vec::new();
        let mut step = 1;

        let mut height = start_height;
        while height > 0 {
            if indexes.len() >= 10 {
                step *= 2;
            }
            indexes.push(height);
            height = height.saturating_sub(step);
        }

        indexes.push(0);

        let mut locator = Vec::with_capacity(indexes.len());
        for height in indexes {
            let blockhash = self
                .get_candidate_at_height(height)
                .or_else(|_| self.store_handle.get_confirmed_at_height(height));
            if let Ok(blockhash) = blockhash {
                locator.push(blockhash);
            }
        }

        Ok(locator)
    }

    /// The block to mine the next share on: the highest-work `BlockValid`
    /// descendant of the confirmed tip, ties broken by the lexicographically
    /// smallest hash, or the confirmed tip itself when nothing above it is
    /// validated.
    ///
    /// Mining on the highest-work validated block -- which may sit off the
    /// candidate chain -- keeps honest miners building on validated work even
    /// when an attacker's unvalidatable high-work chain stalls confirmation.
    /// Each share then adds work to the validated branch, so once that branch
    /// out-works the candidate tip, the candidate chain reorgs onto it and
    /// confirmation follows.
    ///
    /// Also reports how many blocks above the confirmed tip were searched
    /// without finding a validated one (`MiningBase::unvalidated_above`), for
    /// callers that warn about it. It does not log itself: it runs for every
    /// found share and organised block, where a warning would repeat on every
    /// call while validation runs behind block download.
    pub fn get_mining_base(&self) -> Result<MiningBase, StoreError> {
        let store = self.store_handle.store();
        let top_confirmed = store.get_top_confirmed()?;
        match store.find_best_block_valid_descendant(&top_confirmed.hash)? {
            BlockValidSearch::Found(blockhash) => Ok(MiningBase {
                blockhash,
                unvalidated_above: 0,
            }),
            // Nothing above the confirmed tip: the ordinary state when
            // confirmation is keeping up with what we have validated.
            BlockValidSearch::NotFound { visited: 0 } => Ok(MiningBase {
                blockhash: top_confirmed.hash,
                unvalidated_above: 0,
            }),
            BlockValidSearch::NotFound { visited } => Ok(MiningBase {
                blockhash: top_confirmed.hash,
                unvalidated_above: visited,
            }),
        }
    }

    /// Whether a share was mined recently: its header time is within the age
    /// `is_current` allows the confirmed tip. False when its header cannot be
    /// read.
    pub fn is_share_recent(&self, share_hash: &BlockHash) -> bool {
        let Ok(header) = self.get_share_header(share_hash) else {
            return false;
        };
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        is_tip_current(header.time, now_secs)
    }

    /// Whether a share built on `parent` can no longer be referenced as an
    /// uncle: `parent` is more than `MAX_UNCLES_DEPTH` below the mining base.
    ///
    /// A future block on the mining base B can reference a share as an uncle
    /// only if the share's parent is at most `MAX_UNCLES_DEPTH` below B
    /// (`validate_uncle_positions`; `find_uncles` selects from the same
    /// depth). Measured against this node's mining base rather than the
    /// candidate tip, so a share on the current base is never beyond, even
    /// when a body-withholding chain leads the candidate chain. A base that
    /// moved below `parent`, after a reorg, never makes it beyond.
    ///
    /// `Ok(false)` when either block has no height recorded.
    pub fn is_beyond_uncle_depth_of_mining_base(
        &self,
        parent: &BlockHash,
    ) -> Result<bool, StoreError> {
        let mining_base = self.get_mining_base()?.blockhash;
        let base_height = self.get_block_metadata(&mining_base)?.expected_height;
        let parent_height = self.get_block_metadata(parent)?.expected_height;
        Ok(match (base_height, parent_height) {
            (Some(base_height), Some(parent_height)) => {
                base_height > parent_height.saturating_add(u32::from(MAX_UNCLES_DEPTH))
            }
            _ => false,
        })
    }

    /// The mining base and the uncles to reference when building on it.
    ///
    /// Uncles come from `find_uncles`, excluding the mining base and its
    /// ancestry down to the confirmed chain, so a block we build on (or one
    /// of its ancestors) is never also listed as an uncle.
    ///
    /// Connectivity to the confirmed chain is not checked, because it holds by
    /// construction: `find_best_block_valid_descendant` seeds its walk from
    /// `children_blockhashes(confirmed_tip)`, only enqueues children of blocks
    /// it has visited, and filters every edge through `is_child_of`, so
    /// anything it returns retraces to the confirmed tip through parent
    /// pointers -- and each fallback returns the confirmed tip itself. A store
    /// inconsistent enough to break that surfaces one step later regardless:
    /// `get_distribution_from_start_hash` follows the same parent pointers to
    /// build the payout and errors on a missing header.
    pub fn get_mining_base_and_uncles(&self) -> Result<(BlockHash, Vec<BlockHash>), StoreError> {
        let MiningBase {
            blockhash: mining_base,
            unvalidated_above,
        } = self.get_mining_base()?;
        if unvalidated_above > 0 {
            warn!(
                "Mining on confirmed tip {mining_base}: none of the {unvalidated_above} blocks above it is BlockValid"
            );
        }
        let uncles = self.store_handle.store().find_uncles(&mining_base)?;
        Ok((mining_base, uncles))
    }

    /// Check which blockhashes are missing from the chain.
    pub fn get_missing_blockhashes(&self, blockhashes: &[BlockHash]) -> Vec<BlockHash> {
        self.store_handle.get_missing_blockhashes(blockhashes)
    }

    /// Find the height where a block's ancestry meets the confirmed chain.
    ///
    /// Walks backwards from `blockhash` following parent links until
    /// reaching a confirmed block. Returns that confirmed block's height.
    /// Returns None if the ancestry does not reach the confirmed chain
    /// (e.g. missing headers).
    pub fn find_fork_point_height(&self, blockhash: &BlockHash) -> Result<Option<u32>, StoreError> {
        let store = self.store_handle.store();
        let branch = store.get_branch_to_chain(blockhash, |hash| store.is_confirmed(hash))?;
        let Some(branch) = branch else {
            return Ok(None);
        };
        let Some(confirmed_ancestor) = branch.front() else {
            return Ok(None);
        };
        let metadata = store.get_block_metadata(confirmed_ancestor)?;
        Ok(metadata.expected_height)
    }

    /// Returns blockhashes on the candidate chain that do not yet have
    /// full block data (status is not BlockValid or Confirmed).
    ///
    /// When `fork_height` is provided, the scan extends down to
    /// that height so fork blocks at or below the confirmed tip are
    /// included.
    pub fn get_candidate_blocks_missing_data(
        &self,
        fork_height: Option<u32>,
    ) -> Result<Vec<BlockHash>, StoreError> {
        self.store_handle
            .store()
            .get_candidate_blocks_missing_data(fork_height)
    }

    /// Returns candidate-chain blocks from `from_height` upward whose body is
    /// stored but which are still only `HeaderValid` (stranded), at most
    /// `limit`, height-ascending. See `Store::get_candidate_blocks_needing_validation`.
    pub fn get_candidate_blocks_needing_validation(
        &self,
        from_height: u32,
        limit: usize,
    ) -> Result<Vec<BlockHash>, StoreError> {
        self.store_handle
            .store()
            .get_candidate_blocks_needing_validation(from_height, limit)
    }

    /// Check if a blockhash has Candidate status in its metadata.
    pub fn is_candidate(&self, blockhash: &BlockHash) -> bool {
        self.store_handle.store().is_candidate(blockhash)
    }

    /// Get metadata for blockhash.
    pub fn get_block_metadata(&self, hash: &BlockHash) -> Result<BlockMetadata, StoreError> {
        self.store_handle.store().get_block_metadata(hash)
    }

    /// Batch fetch metadata for multiple blockhashes in a single multi_get.
    ///
    /// Blockhashes with no metadata row are omitted; a failed read or an
    /// undecodable row is an `Err`. See `Store::get_block_metadata_batch`.
    pub fn get_block_metadata_batch(
        &self,
        blockhashes: &[BlockHash],
    ) -> Result<Vec<(BlockHash, BlockMetadata)>, StoreError> {
        self.store_handle
            .store()
            .get_block_metadata_batch(blockhashes)
    }

    /// Look up full uncle details for a list of uncle blockhashes.
    pub fn get_uncle_infos(&self, uncle_hashes: &[BlockHash]) -> Vec<UncleInfo> {
        self.store_handle.store().get_uncle_infos(uncle_hashes)
    }

    /// Check whether a block's metadata status matches the given status.
    /// Returns false if the block has no metadata in the store.
    pub fn has_status(&self, hash: &BlockHash, status: Status) -> bool {
        self.get_block_metadata(hash)
            .map(|metadata| metadata.status == status)
            .unwrap_or(false)
    }

    /// Check whether a block is on the confirmed chain (position, not status).
    /// Returns false if the block has no metadata in the store.
    pub fn is_block_confirmed(&self, hash: &BlockHash) -> bool {
        self.store_handle.store().is_confirmed(hash)
    }

    /// Get the depth of a blockhash from the confirmed chain tip.
    pub fn get_depth(&self, blockhash: &BlockHash) -> Option<usize> {
        let tip = self.get_chain_tip().ok()?;
        if tip == *blockhash {
            return Some(0);
        }

        let tip_metadata = self.store_handle.store().get_block_metadata(&tip).ok()?;
        let tip_height = tip_metadata.expected_height?;

        let block_metadata = self
            .store_handle
            .store()
            .get_block_metadata(blockhash)
            .ok()?;
        let block_height = block_metadata.expected_height?;

        if tip_height >= block_height {
            Some((tip_height - block_height) as usize)
        } else {
            None
        }
    }

    /// Get PPLNS shares with filtering.
    pub fn get_pplns_shares_filtered(
        &self,
        limit: Option<usize>,
        start_time: Option<u64>,
        end_time: Option<u64>,
    ) -> Vec<SimplePplnsShare> {
        self.store_handle
            .get_pplns_shares_filtered(limit, start_time, end_time)
    }

    /// Get the current target from the tip share block.
    pub fn get_current_target(&self) -> Result<u32, StoreError> {
        let tip = self.get_chain_tip()?;
        let headers = self.get_share_headers(&[tip])?;
        match headers.first() {
            None => Err(StoreError::NotFound("No tips found".into())),
            Some((_, header)) => Ok(header.bits.to_consensus()),
        }
    }

    // ========================================================================
    // ASYNC WRITES - These use StoreHandle's serialized write methods
    // ========================================================================

    /// Add a share to the chain.
    ///
    /// Calculates height and chain work and stores the share. Reorgs are handled by OrganiseWorker
    pub async fn add_share_block(&self, share: ShareBlock) -> Result<(), StoreError> {
        debug!("Adding share to chain: {:?}", share.block_hash());

        let share_work = share.header.get_work();
        debug!("Share work: {}", share_work);

        // Handle genesis case
        if self.store_handle.get_genesis_blockhash().is_none() {
            self.store_handle.setup_genesis(share.clone()).await?;
            return Ok(());
        }

        // Store the share
        self.store_handle.add_share_block(share).await
    }

    /// Atomically persist a share block and organise its header into
    /// the candidate chain in a single RocksDB write batch.
    ///
    /// Used by the block receiver so a crash cannot leave the share
    /// persisted but unorganised on the candidate chain.
    pub async fn add_share_block_and_organise_header(
        &self,
        share: ShareBlock,
    ) -> Result<Option<u32>, StoreError> {
        let blockhash = share.block_hash();
        debug!("Adding share and organising header atomically: {blockhash:?}");
        self.store_handle
            .add_share_block_and_organise_header(share)
            .await
    }

    /// Organise a header into the candidate chain.
    /// Returns the new candidate height if the candidate chain changed.
    pub async fn organise_header(&self, header: ShareHeader) -> Result<Option<u32>, StoreError> {
        let blockhash = header.block_hash();
        let result = self.store_handle.organise_header(header).await?;
        debug!("Organised header {blockhash} into candidate chain");
        Ok(result)
    }

    /// Promote candidates to confirmed.
    /// Returns the confirmed chain height after organising, if changed.
    /// Prefers the candidate chain order.
    pub async fn organise_block(&self) -> Result<Option<u32>, StoreError> {
        let height = self.store_handle.organise_block().await?;
        debug!("Organised block at confirmed height {height:?}");
        Ok(height)
    }

    /// Mark a block Invalid so it is never promoted to confirmed. Used
    /// when chain-context validation fails.
    pub async fn mark_invalid(&self, blockhash: BlockHash) -> Result<(), StoreError> {
        self.store_handle.mark_invalid(blockhash).await
    }

    /// Mark a block BlockValid after it passes chain-context validation.
    pub async fn mark_block_valid(&self, blockhash: BlockHash) -> Result<(), StoreError> {
        self.store_handle.mark_block_valid(blockhash).await
    }

    /// Lowest height from which block bodies may still need pruning, below
    /// `target`. See `Store::find_prune_start`.
    pub fn find_prune_start(&self, target: u32) -> Result<u32, StoreError> {
        self.store_handle.store().find_prune_start(target)
    }

    /// Delete the block bodies at heights `[from, target)`.
    ///
    /// Sends one writer command per `PRUNE_INTERVAL` heights, so other
    /// writes interleave between chunks. The caller must only prune below
    /// the confirmed tip, since the candidate index entries in the range are
    /// deleted too.
    pub async fn prune_block_bodies(
        &self,
        from: u32,
        target: u32,
    ) -> Result<PruneStats, StoreError> {
        let mut stats = PruneStats::default();
        let mut chunk_start = from;
        while chunk_start < target {
            let chunk_end = chunk_start
                .saturating_add(PRUNE_INTERVAL as u32)
                .min(target);
            let chunk_stats = self
                .store_handle
                .prune_block_bodies_chunk(chunk_start, chunk_end)
                .await?;
            stats.add(chunk_stats);
            chunk_start = chunk_end;
        }
        Ok(stats)
    }

    /// Prune block bodies below the prune target when due.
    ///
    /// `get_range_to_prune` decides whether a prunning run is due and
    /// over which heights. Range can be up to `Store::prune_target`,
    /// which follows the confirmed tip. Deletion never reaches
    /// heights the confirmed chain has not got to, which is required
    /// when deleting candidate index entries. Allowing runs only
    /// while the node is current stops a stale or withheld chain from
    /// pruning.
    ///
    /// While the node is current it also moves the script history
    /// compaction filter threshold up to the confirmed tip (see
    /// `Store::update_script_history_gc_threshold`), on every run whether or
    /// not bodies are due.
    ///
    /// `next_prune_start` holds where the previous run stopped. It starts empty
    /// and is derived from the store on the first run, so nothing is persisted.
    /// Space and tombstones are reclaimed by RocksDB's automatic compaction;
    /// a manual compaction would block it and rewrite every body column
    /// family, since their keys are hashes, not heights.
    pub async fn prune_block_bodies_if_due(
        &self,
        next_prune_start: &mut Option<u32>,
    ) -> Result<(), StoreError> {
        let is_current = self.is_current();
        // setting scripthistory gc threshold is independent of when
        // prune is succesful or not, so it can be set before pruning
        // happens
        if is_current {
            self.store_handle
                .store()
                .update_script_history_gc_threshold()?;
        }
        let Some(range) = get_range_to_prune(
            is_current,
            self.store_handle.store().prune_target()?,
            *next_prune_start,
            |prune_target| self.find_prune_start(prune_target),
        )?
        else {
            return Ok(());
        };

        let stats = self.prune_block_bodies(range.start, range.end).await?;
        *next_prune_start = Some(range.end);
        info!(
            "Pruned block bodies at heights {}..{}: {} blocks, {} transactions",
            range.start, range.end, stats.blocks, stats.transactions
        );

        Ok(())
    }

    /// Store the coinbase merkle branches of a batch of synced headers, so
    /// headers held without their bodies can be served on with their proofs.
    pub async fn add_header_template_merkle_branches(
        &self,
        entries: Vec<(BlockHash, Vec<TxMerkleNode>)>,
    ) -> Result<(), StoreError> {
        self.store_handle
            .add_header_template_merkle_branches(entries)
            .await
    }

    /// The coinbase merkle branch stored for a share, empty when none is
    /// stored.
    pub fn get_template_merkle_branches(
        &self,
        blockhash: &BlockHash,
    ) -> Result<Vec<TxMerkleNode>, StoreError> {
        self.store_handle
            .store()
            .get_template_merkle_branches(blockhash)
    }

    /// Add a block to the candidate chain and promote candidates to confirmed.
    ///
    /// Combines organise_header (which places the block on the candidate
    /// chain) with organise_block (which promotes qualifying candidates to
    /// confirmed). The two steps run as separate write batches because
    /// organise_block reads the candidate state that organise_header just
    /// wrote, and a plain WriteBatch is opaque to reads against the DB.
    /// A crash between the two commits leaves a lingering candidate which
    /// the next promote_block call will pick up.
    ///
    /// Returns the new chain height, which can be higher than the
    /// height of the `header`
    pub async fn promote_block(&self, header: ShareHeader) -> Result<Option<u32>, StoreError> {
        let blockhash = header.block_hash();
        let uncle_count = header.uncles.len();
        let difficulty = header.get_difficulty(self.network());
        self.organise_header(header).await?;
        let height = self.organise_block().await?;
        let log_height = height.map(|h| h as i64).unwrap_or(-1);
        info!("Promoted block {blockhash} to confirmed height {log_height}: diff={difficulty}");
        if uncle_count > 0 {
            info!("Confirmed block {blockhash} references {uncle_count} uncle(s)");
        }
        Ok(height)
    }

    /// Add a PPLNS share for accounting.
    pub async fn add_pplns_share(&self, pplns_share: SimplePplnsShare) -> Result<(), StoreError> {
        self.store_handle.add_pplns_share(pplns_share).await
    }

    /// Add a user.
    pub async fn add_user(&self, btcaddress: String) -> Result<u64, StoreError> {
        self.store_handle.add_user(btcaddress).await
    }

    /// Check if a block is on the confirmed chain or is an uncle of a confirmed block.
    ///
    /// Returns true when the block's metadata status is Confirmed, or when
    /// any nephew that references this block as an uncle is itself confirmed.
    pub fn is_confirmed_or_confirmed_uncle(&self, blockhash: &BlockHash) -> bool {
        if self.store_handle.store().is_confirmed(blockhash) {
            return true;
        }
        if let Some(nephews) = self.store_handle.store().get_nephews(blockhash) {
            return nephews
                .iter()
                .any(|nephew| self.store_handle.store().is_confirmed(nephew));
        }
        false
    }

    /// Get bitcoin addresses for user IDs
    pub fn get_btcaddresses_for_user_ids(
        &self,
        user_ids: &[u64],
    ) -> Result<Vec<(u64, String)>, StoreError> {
        self.store_handle.get_btcaddresses_for_user_ids(user_ids)
    }
}

// Mock for ChainStoreHandle using mockall
// This allows tests to create specific scenarios without real storage
// Use with #[mockall_double::double] to swap real type for mock in tests
#[cfg(test)]
mockall::mock! {
    pub ChainStoreHandle {
        pub fn is_candidate(&self, blockhash: &BlockHash) -> bool;
        pub fn get_block_metadata(&self, hash: &BlockHash) -> Result<BlockMetadata, StoreError>;
        pub fn get_block_metadata_batch(&self, blockhashes: &[BlockHash]) -> Result<Vec<(BlockHash, BlockMetadata)>, StoreError>;
        pub fn get_uncle_infos(&self, uncle_hashes: &[BlockHash]) -> Vec<UncleInfo>;
        pub fn has_status(&self, hash: &BlockHash, status: Status) -> bool;
        pub fn is_block_confirmed(&self, hash: &BlockHash) -> bool;
        pub fn get_blockhashes_for_height(&self, height: u32) -> Vec<BlockHash>;
        pub fn chain(&self) -> Chain;
        pub fn network(&self) -> bitcoin::Network;
        pub fn get_all_prevouts(&self, transaction: &bitcoin::Transaction) -> Result<Vec<(usize, bitcoin::TxOut)>, StoreError>;
        pub fn check_prevouts(&self, outpoints: &[bitcoin::OutPoint], spending_height: u32, min_coinbase_root_height: u32, coinbase_maturity: usize) -> Result<PrevoutCheck, StoreError>;
        pub fn all_block_and_uncle_data_available(&self, blockhashes: &[BlockHash], prune_height: u32) -> Result<bool, StoreError>;
        pub fn get_output(&self, txid: &bitcoin::Txid, vout: u32) -> Result<bitcoin::TxOut, StoreError>;
        pub fn get_tx_with_output_origins_in_block(&self, blockhash: &BlockHash, txid: &bitcoin::Txid) -> Result<(bitcoin::Transaction, Vec<OutputOrigin>), StoreError>;
        pub fn get_confirmed_block_for_txid(&self, txid: &bitcoin::Txid) -> Result<Option<(BlockHash, u32)>, StoreError>;
        pub fn get_script_history(&self, scripthash: &ScriptHash, start_height: u32, max_rows: usize) -> Result<ScriptHistoryPage, StoreError>;
        pub fn share_block_exists(&self, blockhash: &BlockHash) -> bool;
        pub fn first_existing_share_header(&self, blockhashes: &[BlockHash]) -> Option<BlockHash>;
        pub fn get_share(&self, share_hash: &BlockHash) -> Option<ShareBlock>;
        pub fn get_shares_at_height(&self, height: u32) -> Result<HashMap<BlockHash, ShareBlock>, StoreError>;
        pub fn get_share_headers(&self, share_hashes: &[BlockHash]) -> Result<Vec<(BlockHash, ShareHeader)>, StoreError>;
        pub fn get_share_header(&self, share_hash: &BlockHash) -> Result<ShareHeader, StoreError>;
        pub fn get_found_blocks(&self) -> Result<Vec<FoundBlock>, StoreError>;
        pub fn get_latest_found_blocks(&self, limit: usize, scan_limit: usize) -> Result<LatestFoundBlocks, StoreError>;
        pub fn get_headers_for_locator(&self, block_hashes: &[BlockHash], stop_block_hash: &BlockHash, limit: usize) -> Result<Vec<ShareHeader>, StoreError>;
        pub fn get_headers_after(&self, locator: &[BlockHash], resume_after: Option<BlockHash>, stop_block_hash: &BlockHash, limit: usize) -> Result<Vec<ShareHeader>, StoreError>;
        pub fn get_blockhashes_for_locator(&self, locator: &[BlockHash], stop_block_hash: &BlockHash, max_blockhashes: usize) -> Result<Vec<BlockHash>, StoreError>;
        pub fn get_tip_height(&self) -> Result<Option<u32>, StoreError>;
        pub fn get_candidate_tip_height(&self) -> Result<Option<u32>, StoreError>;
        pub fn build_locator(&self, depth: u32) -> Result<Vec<BlockHash>, StoreError>;
        pub fn get_chain_tip(&self) -> Result<BlockHash, StoreError>;
        pub fn get_chain_tip_header(&self) -> Result<ShareHeader, StoreError>;
        pub fn get_candidate_tip_header(&self) -> Result<ShareHeader, StoreError>;
        pub fn is_current(&self) -> bool;
        pub fn get_mining_base(&self) -> Result<MiningBase, StoreError>;
        pub fn is_share_recent(&self, share_hash: &BlockHash) -> bool;
        pub fn is_beyond_uncle_depth_of_mining_base(&self, parent: &BlockHash) -> Result<bool, StoreError>;
        pub fn get_mining_base_and_uncles(&self) -> Result<(BlockHash, Vec<BlockHash>), StoreError>;
        pub fn get_share_height_and_time(&self, share_hash: &BlockHash) -> Result<(u32, u32), StoreError>;
        pub fn get_genesis_blockhash(&self) -> Option<BlockHash>;
        pub fn get_genesis_header(&self) -> Result<ShareHeader, StoreError>;
        pub fn get_children_blockhashes(&self, blockhash: &BlockHash) -> Result<Option<Vec<BlockHash>>, StoreError>;
        pub fn get_nephews(&self, uncle: &BlockHash) -> Option<Vec<BlockHash>>;
        pub fn get_confirmed_headers_in_range(&self, from_height: u32, to_height: u32) -> Result<Vec<ConfirmedHeaderResult>, StoreError>;
        pub fn get_share_dag(&self, from_height: u32, to_height: u32) -> Result<ShareDag, StoreError>;
        pub fn get_missing_blockhashes(&self, blockhashes: &[BlockHash]) -> Vec<BlockHash>;
        pub fn get_candidate_blocks_missing_data(&self, fork_height: Option<u32>) -> Result<Vec<BlockHash>, StoreError>;
        pub fn get_candidate_blocks_needing_validation(&self, from_height: u32, limit: usize) -> Result<Vec<BlockHash>, StoreError>;
        pub fn get_candidate_at_height(&self, height: u32) -> Result<BlockHash, StoreError>;
        pub fn find_fork_point_height(&self, blockhash: &BlockHash) -> Result<Option<u32>, StoreError>;
        pub fn get_depth(&self, blockhash: &BlockHash) -> Option<usize>;
        pub fn get_pplns_shares_filtered(&self, limit: Option<usize>, start_time: Option<u64>, end_time: Option<u64>) -> Vec<SimplePplnsShare>;
        pub fn get_confirmed_at_height(&self, height: u32) -> Result<BlockHash, StoreError>;
        pub fn get_current_target(&self) -> Result<u32, StoreError>;
        pub fn is_confirmed(&self, share: &ShareBlock) -> bool;
        pub fn is_confirmed_or_confirmed_uncle(&self, blockhash: &BlockHash) -> bool;
        pub fn get_btcaddresses_for_user_ids(&self, user_ids: &[u64]) -> Result<Vec<(u64, String)>, StoreError>;
        pub async fn init_or_setup_genesis(&self, genesis_block: ShareBlock) -> Result<(), StoreError>;
        pub async fn init_for_mode(&self, genesis_block: ShareBlock, mode: PoolMode) -> Result<(), StoreError>;
        pub async fn organise_header(&self, header: ShareHeader) -> Result<Option<u32>, StoreError>;
        pub async fn organise_block(&self) -> Result<Option<u32>, StoreError>;
        pub async fn mark_invalid(&self, blockhash: BlockHash) -> Result<(), StoreError>;
        pub async fn mark_block_valid(&self, blockhash: BlockHash) -> Result<(), StoreError>;
        pub fn find_prune_start(&self, target: u32) -> Result<u32, StoreError>;
        pub async fn prune_block_bodies(&self, from: u32, target: u32) -> Result<PruneStats, StoreError>;
        pub async fn prune_block_bodies_if_due(&self, next_prune_start: &mut Option<u32>) -> Result<(), StoreError>;
        pub async fn add_header_template_merkle_branches(&self, entries: Vec<(BlockHash, Vec<TxMerkleNode>)>) -> Result<(), StoreError>;
        pub fn get_template_merkle_branches(&self, blockhash: &BlockHash) -> Result<Vec<TxMerkleNode>, StoreError>;
        pub async fn promote_block(&self, header: ShareHeader) -> Result<Option<u32>, StoreError>;
        pub async fn add_share_block(&self, share: ShareBlock) -> Result<(), StoreError>;
        pub async fn add_share_block_and_organise_header(&self, share: ShareBlock) -> Result<Option<u32>, StoreError>;
        pub async fn add_pplns_share(&self, pplns_share: SimplePplnsShare) -> Result<(), StoreError>;
        pub async fn add_user(&self, btcaddress: String) -> Result<u64, StoreError>;
    }

    impl Clone for ChainStoreHandle {
        fn clone(&self) -> Self;
    }
}

#[cfg(test)]
mod tests {
    use crate::config::{Chain, PoolMode};
    use crate::shares::chain::chain_store_handle::ChainStoreHandle;
    use crate::store::Store;
    use crate::store::script_history::{ScriptHistoryEntry, ScriptHistoryPage, script_hash};
    use crate::store::writer::StoreError;
    use crate::test_utils::{
        TestShareBlockBuilder, build_confirmed_test_chain, confirm_test_block, funding_outpoint,
        genesis_for_tests, setup_test_chain_store_handle, test_funding_transaction,
    };
    use bitcoin::BlockHash;
    use bitcoin::hashes::Hash;
    use std::time::{SystemTime, UNIX_EPOCH};

    /// A store already holding another share chain must be rejected, not
    /// quietly given a second genesis. This is the stale-store case an
    /// operator hits by upgrading across a chain reset without deleting the
    /// store directory.
    ///
    /// The restart is simulated by calling init again with a different
    /// genesis: the in-memory genesis blockhash a real restart clears does
    /// not gate this path, so the branch taken is the same one.
    #[tokio::test]
    async fn test_init_or_setup_genesis_rejects_store_built_on_another_chain() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let genesis = genesis_for_tests();
        chain_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        let other_genesis = TestShareBlockBuilder::new().nonce(0xe9695792).build();
        assert_ne!(other_genesis.block_hash(), genesis.block_hash());

        let error = chain_handle
            .init_or_setup_genesis(other_genesis)
            .await
            .expect_err("store on another chain must be rejected");

        assert!(
            matches!(error, StoreError::GenesisMismatch(_)),
            "expected GenesisMismatch, got {error:?}"
        );
        assert!(
            error
                .to_string()
                .contains(&genesis.block_hash().to_string()),
            "error must name the genesis already in the store: {error}"
        );
    }

    /// Hydrapool must start on a store built on another share chain, so an
    /// upgrade across a genesis change does not stop the pool. The code's
    /// genesis replaces the stored one as the confirmed tip at height 0.
    #[tokio::test]
    async fn test_init_for_mode_hydrapool_replaces_genesis_of_another_chain() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let genesis = genesis_for_tests();
        chain_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        let other_genesis = TestShareBlockBuilder::new().nonce(0xe9695792).build();
        assert_ne!(other_genesis.block_hash(), genesis.block_hash());

        chain_handle
            .init_for_mode(other_genesis.clone(), PoolMode::Hydrapool)
            .await
            .unwrap();

        assert_eq!(
            chain_handle.get_confirmed_at_height(0).unwrap(),
            other_genesis.block_hash()
        );
        assert_eq!(
            chain_handle.get_chain_tip().unwrap(),
            other_genesis.block_hash()
        );
        assert_eq!(chain_handle.get_tip_height().unwrap(), Some(0));
    }

    /// In Hydrapool mode, a store already on the code's genesis is
    /// initialised from the store, leaving the confirmed chain as it was.
    #[tokio::test]
    async fn test_init_for_mode_hydrapool_keeps_matching_genesis() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let genesis = genesis_for_tests();
        chain_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        chain_handle
            .init_for_mode(genesis.clone(), PoolMode::Hydrapool)
            .await
            .unwrap();

        assert_eq!(
            chain_handle.get_confirmed_at_height(0).unwrap(),
            genesis.block_hash()
        );
        assert_eq!(chain_handle.get_chain_tip().unwrap(), genesis.block_hash());
    }

    /// P2Poolv2 mode must keep rejecting a store built on another share
    /// chain, since it would serve the old chain to peers on the new one.
    #[tokio::test]
    async fn test_init_for_mode_p2poolv2_rejects_store_built_on_another_chain() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let genesis = genesis_for_tests();
        chain_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        let other_genesis = TestShareBlockBuilder::new().nonce(0xe9695792).build();
        assert_ne!(other_genesis.block_hash(), genesis.block_hash());

        let error = chain_handle
            .init_for_mode(other_genesis, PoolMode::P2poolv2)
            .await
            .expect_err("store on another chain must be rejected");

        assert!(
            matches!(error, StoreError::GenesisMismatch(_)),
            "expected GenesisMismatch, got {error:?}"
        );
        assert_eq!(
            chain_handle.get_confirmed_at_height(0).unwrap(),
            genesis.block_hash()
        );
    }

    #[tokio::test]
    async fn test_chain_store_handle_creation() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        assert_eq!(chain_handle.network(), bitcoin::Network::Signet);
    }

    /// Testnet5 keeps its own name while using testnet4 address formats.
    #[tokio::test]
    async fn test_testnet5_handle_keeps_chain_and_uses_testnet4_network() {
        let (signet_handle, _temp_dir) = setup_test_chain_store_handle(false).await;
        let chain_handle =
            ChainStoreHandle::new(signet_handle.store_handle().clone(), Chain::Testnet5);

        assert_eq!(chain_handle.chain(), Chain::Testnet5);
        assert_eq!(chain_handle.network(), bitcoin::Network::Testnet4);
    }

    #[tokio::test]
    async fn test_get_mining_base_defaults_to_confirmed_tip() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let genesis = genesis_for_tests();
        chain_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        // No BlockValid block yet -> mining base is the confirmed (genesis) tip.
        assert_eq!(
            chain_handle.get_mining_base().unwrap().blockhash,
            genesis.block_hash()
        );
    }

    #[tokio::test]
    async fn test_get_mining_base_prefers_higher_work_block_valid() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let genesis = genesis_for_tests();
        chain_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        // A real block validated on top of genesis out-works the confirmed
        // (genesis) tip, so it becomes the mining base.
        let store = chain_handle.store_handle().store();
        let block = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .work(2)
            .build();
        store.store_with_valid_metadata(&block);
        let mut batch = Store::get_write_batch();
        store
            .mark_block_valid(&block.block_hash(), &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        assert_eq!(
            chain_handle.get_mining_base().unwrap().blockhash,
            block.block_hash()
        );
    }

    /// A validated block that forks off below the confirmed tip is never the
    /// mining base, however much work it carries: the base must descend from
    /// the confirmed tip. Adopting a heavier branch is `reorg_confirmed`'s job,
    /// not the mining base's.
    #[tokio::test]
    async fn test_get_mining_base_ignores_validated_sibling_of_confirmed_tip() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let genesis = genesis_for_tests();
        chain_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        let store = chain_handle.store_handle().store();
        let confirmed = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .work(2)
            .build();
        store.push_to_confirmed_chain(&confirmed).unwrap();

        // A validated sibling of the confirmed tip, with far more work.
        let sibling = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695799)
            .work(8)
            .build();
        store.store_with_valid_metadata(&sibling);
        let mut batch = Store::get_write_batch();
        store
            .mark_block_valid(&sibling.block_hash(), &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        assert_eq!(
            chain_handle.get_mining_base().unwrap().blockhash,
            confirmed.block_hash(),
            "a sibling of the confirmed tip is not a descendant of it"
        );
    }

    /// Two validated descendants of the confirmed tip with equal cumulative
    /// work: the lexicographically smaller hash wins, so every node picks the
    /// same base.
    #[tokio::test]
    async fn test_get_mining_base_tiebreak_smallest_hash_on_equal_work() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let genesis = genesis_for_tests();
        chain_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        let store = chain_handle.store_handle().store();
        // Both build on the confirmed (genesis) tip with the same work, so
        // they tie on cumulative work.
        let child_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .work(3)
            .build();
        let child_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695793)
            .work(3)
            .build();
        store.store_with_valid_metadata(&child_a);
        store.store_with_valid_metadata(&child_b);
        let mut batch = Store::get_write_batch();
        store
            .mark_block_valid(&child_a.block_hash(), &mut batch)
            .unwrap();
        store
            .mark_block_valid(&child_b.block_hash(), &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        let expected = std::cmp::min(child_a.block_hash(), child_b.block_hash());
        let other = std::cmp::max(child_a.block_hash(), child_b.block_hash());
        assert_ne!(expected, other, "fixture must produce two distinct hashes");
        assert_eq!(chain_handle.get_mining_base().unwrap().blockhash, expected);
    }

    /// Blocks sit above the confirmed tip but none is validated yet -- the
    /// state header sync leaves behind. The base is the confirmed tip, and
    /// get_mining_base warns because confirmation is not keeping up.
    #[tokio::test]
    async fn test_get_mining_base_returns_confirmed_tip_when_nothing_above_is_validated() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let genesis = genesis_for_tests();
        chain_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        let store = chain_handle.store_handle().store();
        // Header-only, as header sync stores it: metadata but no BlockValid.
        let header_only = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .work(5)
            .build();
        store.create_valid_metadata_only(&header_only);
        let mut batch = Store::get_write_batch();
        store
            .update_block_index(&genesis.block_hash(), &header_only.block_hash(), &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        assert_eq!(
            chain_handle.get_mining_base().unwrap().blockhash,
            genesis.block_hash()
        );
    }

    #[tokio::test]
    async fn test_get_mining_base_and_uncles_excludes_base() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let genesis = genesis_for_tests();
        chain_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        // With only genesis, the mining base is genesis and it is never
        // listed as an uncle (its own-ancestry is excluded).
        let (base, uncles) = chain_handle.get_mining_base_and_uncles().unwrap();
        assert_eq!(base, genesis.block_hash());
        assert!(!uncles.contains(&genesis.block_hash()));
        assert!(uncles.is_empty());
    }

    #[tokio::test]
    async fn test_get_mining_base_and_uncles_returns_sibling_uncle() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let genesis = genesis_for_tests();
        chain_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        let store = chain_handle.store_handle().store();
        // Confirm a block at height 1.
        let confirmed = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .work(2)
            .build();
        store.push_to_confirmed_chain(&confirmed).unwrap();

        // A sibling of the confirmed block (also a child of genesis) with its
        // body stored is a valid uncle candidate.
        let sibling = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695793)
            .work(1)
            .build();
        store.store_with_valid_metadata(&sibling);

        // With no BlockValid block, the mining base is the confirmed tip. The
        // sibling is returned as an uncle, and the mining base is never listed
        // among the uncles.
        let (base, uncles) = chain_handle.get_mining_base_and_uncles().unwrap();
        assert_eq!(base, confirmed.block_hash());
        assert!(uncles.contains(&sibling.block_hash()));
        assert!(!uncles.contains(&confirmed.block_hash()));
    }

    #[tokio::test]
    async fn test_get_mining_base_and_uncles_excludes_fork_ancestry() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let genesis = genesis_for_tests();
        chain_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        let store = chain_handle.store_handle().store();
        // Confirm a block at height 1.
        let confirmed = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .work(2)
            .build();
        store.push_to_confirmed_chain(&confirmed).unwrap();

        // A BlockValid block above the confirmed tip, off the candidate chain,
        // becomes the mining base.
        let fork = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed.block_hash().to_string())
            .nonce(0xe9695793)
            .work(5)
            .build();
        store.store_with_valid_metadata(&fork);
        let mut batch = Store::get_write_batch();
        store
            .mark_block_valid(&fork.block_hash(), &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        // Another sibling off genesis is a genuine uncle, outside the fork's
        // ancestry.
        let sibling = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695794)
            .work(1)
            .build();
        store.store_with_valid_metadata(&sibling);

        let (base, uncles) = chain_handle.get_mining_base_and_uncles().unwrap();
        // The mining base is the validated block above the confirmed tip; it
        // and its ancestry (down to genesis) are excluded from the uncle set.
        assert_eq!(base, fork.block_hash());
        assert!(!uncles.contains(&fork.block_hash()));
        assert!(!uncles.contains(&genesis.block_hash()));
        // The confirmed tip is never an uncle, but the unrelated sibling is.
        assert!(!uncles.contains(&confirmed.block_hash()));
        assert!(uncles.contains(&sibling.block_hash()));
    }

    #[tokio::test]
    async fn test_chain_store_handle_init_genesis() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let genesis = genesis_for_tests();

        chain_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        // Verify genesis is stored
        let stored_genesis = chain_handle.get_share(&genesis.block_hash());
        assert!(stored_genesis.is_some());
        assert_eq!(stored_genesis.unwrap().block_hash(), genesis.block_hash());
    }

    #[tokio::test]
    async fn test_chain_store_handle_add_share_block() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let genesis = genesis_for_tests();

        chain_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        // Add a share
        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .work(2)
            .build();

        chain_handle.add_share_block(share1.clone()).await.unwrap();

        // Verify share is stored
        let stored_share = chain_handle.get_share(&share1.block_hash());
        assert!(stored_share.is_some());
    }

    #[tokio::test]
    async fn test_build_locator_genesis_only() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let genesis = genesis_for_tests();

        chain_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        let locator = chain_handle.build_locator(0).unwrap();
        assert_eq!(locator.len(), 1, "Locator should contain exactly genesis");
        assert_eq!(
            locator[0],
            genesis.block_hash(),
            "Locator should contain the genesis blockhash"
        );
    }

    #[tokio::test]
    async fn test_build_locator_empty_chain() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let locator = chain_handle.build_locator(0).unwrap();
        assert!(
            locator.is_empty(),
            "Locator for empty chain should be empty"
        );
    }

    #[tokio::test]
    async fn test_build_locator_short_chain() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let genesis = genesis_for_tests();

        chain_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        // Build a chain of 5 shares after genesis
        let mut prev_hash = genesis.block_hash();
        let mut shares = Vec::with_capacity(5);
        for _ in 0..5 {
            let share = TestShareBlockBuilder::new()
                .prev_share_blockhash(prev_hash.to_string())
                .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
                .work(2)
                .build();
            chain_handle.add_share_block(share.clone()).await.unwrap();
            chain_handle
                .organise_header(share.header.clone())
                .await
                .unwrap();
            chain_handle
                .mark_block_valid(share.block_hash())
                .await
                .unwrap();
            chain_handle.organise_block().await.unwrap();
            prev_hash = share.block_hash();
            shares.push(share);
        }

        let locator = chain_handle.build_locator(0).unwrap();
        // With tip at height 5, step=1 for all entries: heights 5,4,3,2,1,0
        assert_eq!(
            locator.len(),
            6,
            "Short chain locator should include all heights"
        );
        // First entry should be the tip (height 5)
        assert_eq!(locator[0], shares[4].block_hash());
        // Last entry should be genesis (height 0)
        assert_eq!(locator[locator.len() - 1], genesis.block_hash());

        // Validate get_confirmed_at_height returns the correct blockhash for each height
        let confirmed_genesis = chain_handle.get_confirmed_at_height(0).unwrap();
        assert_eq!(
            confirmed_genesis,
            genesis.block_hash(),
            "Confirmed at height 0 should be genesis"
        );
        for (index, share) in shares.iter().enumerate() {
            let height = (index + 1) as u32;
            let confirmed = chain_handle.get_confirmed_at_height(height).unwrap();
            assert_eq!(
                confirmed,
                share.block_hash(),
                "Confirmed at height {height} should match share {index}"
            );
        }

        // Querying beyond the tip should return an error
        assert!(
            chain_handle.get_confirmed_at_height(6).is_err(),
            "Querying beyond tip height should return an error"
        );
    }

    #[tokio::test]
    async fn test_build_locator_long_chain_step_doubling() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let genesis = genesis_for_tests();

        chain_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        // Build a chain of 20 shares
        let mut prev_hash = genesis.block_hash();
        let mut shares = Vec::with_capacity(20);
        for _ in 0..20 {
            let share = TestShareBlockBuilder::new()
                .prev_share_blockhash(prev_hash.to_string())
                .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
                .work(2)
                .build();
            chain_handle.add_share_block(share.clone()).await.unwrap();
            chain_handle
                .organise_header(share.header.clone())
                .await
                .unwrap();
            chain_handle
                .mark_block_valid(share.block_hash())
                .await
                .unwrap();
            chain_handle.organise_block().await.unwrap();
            prev_hash = share.block_hash();
            shares.push(share);
        }

        let locator = chain_handle.build_locator(0).unwrap();
        // The locator should have fewer entries than the chain length
        // due to step doubling after 10 entries
        assert!(
            locator.len() < 21,
            "Long chain locator should be shorter than total chain height + 1"
        );
        // First should be tip
        assert_eq!(locator[0], shares[19].block_hash());
        // Last should be genesis
        assert_eq!(locator[locator.len() - 1], genesis.block_hash());
    }

    #[tokio::test]
    async fn test_chain_store_handle_get_depth() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let genesis = genesis_for_tests();

        chain_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        // Add shares
        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .work(1)
            .build();

        chain_handle
            .add_share_block_and_organise_header(share1.clone())
            .await
            .unwrap();

        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .work(1)
            .build();

        chain_handle
            .add_share_block_and_organise_header(share2)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn test_get_confirmed_headers_in_range() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let genesis = genesis_for_tests();

        chain_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        let mut prev_hash = genesis.block_hash();
        let mut shares = vec![genesis.clone()];
        for _ in 0..4 {
            let share = TestShareBlockBuilder::new()
                .prev_share_blockhash(prev_hash.to_string())
                .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
                .work(2)
                .build();
            chain_handle.add_share_block(share.clone()).await.unwrap();
            chain_handle
                .organise_header(share.header.clone())
                .await
                .unwrap();
            chain_handle
                .mark_block_valid(share.block_hash())
                .await
                .unwrap();
            chain_handle.organise_block().await.unwrap();
            prev_hash = share.block_hash();
            shares.push(share);
        }

        // Full range: heights 0..4, returned newest-to-oldest
        let headers = chain_handle.get_confirmed_headers_in_range(0, 4).unwrap();
        assert_eq!(headers.len(), 5);
        assert_eq!(headers[0].blockhash, shares[4].block_hash());
        assert_eq!(headers[4].blockhash, genesis.block_hash());

        // Partial range: heights 2..4, returned newest-to-oldest
        let headers = chain_handle.get_confirmed_headers_in_range(2, 4).unwrap();
        assert_eq!(headers.len(), 3);
        assert_eq!(headers[0].blockhash, shares[4].block_hash());
        assert_eq!(headers[2].blockhash, shares[2].block_hash());

        // Long range: heights 0..10, returned newest-to-oldest
        let headers = chain_handle.get_confirmed_headers_in_range(0, 10).unwrap();
        assert_eq!(headers.len(), 5);
        assert_eq!(headers[0].blockhash, shares[4].block_hash());
        assert_eq!(headers[4].blockhash, shares[0].block_hash());
    }

    #[tokio::test]
    async fn test_get_confirmed_headers_in_range_empty() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;

        // No genesis, no confirmed shares -- range query returns empty
        let headers = chain_handle.get_confirmed_headers_in_range(0, 10).unwrap();
        assert!(headers.is_empty());
    }

    #[tokio::test]
    async fn test_is_current_returns_false_when_no_chain_tip() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        // No genesis initialised, so get_chain_tip_header will fail
        assert!(!chain_handle.is_current());
    }

    #[tokio::test]
    async fn test_is_current_returns_true_when_tip_is_recent() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;

        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;

        let genesis = TestShareBlockBuilder::new().time(now_secs).build();

        chain_handle.init_or_setup_genesis(genesis).await.unwrap();

        assert!(chain_handle.is_current());
    }

    #[tokio::test]
    async fn test_is_current_returns_false_when_tip_is_stale() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;

        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        // Set the tip timestamp 600 seconds in the past, well beyond the 300s threshold
        let stale_time = now_secs.saturating_sub(600);

        let genesis = TestShareBlockBuilder::new().time(stale_time).build();

        chain_handle.init_or_setup_genesis(genesis).await.unwrap();

        assert!(!chain_handle.is_current());
    }

    /// The age rule is decided by `is_tip_current`, which `is_current` calls
    /// after reading the tip and the clock. Driving it directly pins both
    /// sides of the boundary and cannot race the clock -- the previous version
    /// read `SystemTime::now()` once to build the tip and again inside
    /// `is_current`, so a one-second tick between them flipped the result.
    #[test]
    fn test_is_tip_current_at_boundary() {
        let now_secs = 1_000_000u64;
        let max_age = super::MAX_TIP_AGE_SECS;

        assert!(
            super::is_tip_current((now_secs - max_age) as u32, now_secs),
            "a tip exactly MAX_TIP_AGE_SECS old is still current"
        );
        assert!(
            !super::is_tip_current((now_secs - max_age - 1) as u32, now_secs),
            "one second past the boundary is stale"
        );
        assert!(
            super::is_tip_current(now_secs as u32, now_secs),
            "a tip stamped now is current"
        );
    }

    /// When an off-chain block (uncle) exists at the same height as a
    /// chain block, the locator must contain only the chain block. The
    /// locator walks the candidate chain, which has one entry per height,
    /// so siblings sitting at that height are never picked up.
    #[tokio::test]
    async fn test_build_locator_excludes_blocks_not_on_chain() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let genesis = genesis_for_tests();

        chain_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        // Build confirmed chain: genesis -> share_a (h:1) -> share_b (h:2)
        let share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .work(2)
            .build();
        chain_handle.add_share_block(share_a.clone()).await.unwrap();
        chain_handle
            .organise_header(share_a.header.clone())
            .await
            .unwrap();
        chain_handle
            .mark_block_valid(share_a.block_hash())
            .await
            .unwrap();
        chain_handle.organise_block().await.unwrap();

        let share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_a.block_hash().to_string())
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .work(2)
            .build();
        chain_handle.add_share_block(share_b.clone()).await.unwrap();
        chain_handle
            .organise_header(share_b.header.clone())
            .await
            .unwrap();
        chain_handle
            .mark_block_valid(share_b.block_hash())
            .await
            .unwrap();
        chain_handle.organise_block().await.unwrap();

        // Store an uncle at height 1 (same height as share_a) via the
        // underlying Store, which puts it in the BlockHeight CF without
        // confirming it.
        let uncle = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(999)
            .build();
        chain_handle
            .store_handle()
            .store()
            .store_with_valid_metadata(&uncle);

        // Verify the uncle is indeed stored at height 1
        let blocks_at_height_1 = chain_handle.store_handle().get_blockhashes_for_height(1);
        assert!(
            blocks_at_height_1.contains(&uncle.block_hash()),
            "Uncle should be stored at height 1"
        );
        assert!(
            blocks_at_height_1.len() > 1,
            "Height 1 should have both confirmed share and uncle"
        );

        let locator = chain_handle.build_locator(0).unwrap();

        // Locator should contain only confirmed blocks
        assert!(
            !locator.contains(&uncle.block_hash()),
            "Locator must not contain the non-confirmed uncle"
        );
        assert_eq!(
            locator[0],
            share_b.block_hash(),
            "First entry should be tip"
        );
        assert_eq!(
            locator[locator.len() - 1],
            genesis.block_hash(),
            "Last entry should be genesis"
        );
        // Heights 2, 1, 0 -- all confirmed
        assert_eq!(locator.len(), 3);
        assert_eq!(locator[1], share_a.block_hash());
    }

    /// The locator anchors on the candidate tip, not the confirmed tip.
    ///
    /// Confirmed lags candidate whenever bodies lag headers, so anchoring on
    /// the confirmed tip made a restarting node re-request every header above
    /// it.
    #[tokio::test]
    async fn test_build_locator_anchors_on_candidate_tip() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let genesis = genesis_for_tests();
        chain_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        // Confirmed chain reaches height 1.
        let confirmed_share = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .work(2)
            .build();
        chain_handle
            .add_share_block(confirmed_share.clone())
            .await
            .unwrap();
        chain_handle
            .organise_header(confirmed_share.header.clone())
            .await
            .unwrap();
        chain_handle
            .mark_block_valid(confirmed_share.block_hash())
            .await
            .unwrap();
        chain_handle.organise_block().await.unwrap();

        // Height 2 is header-only: on the candidate chain, never confirmed.
        let candidate_share = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_share.block_hash().to_string())
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .work(2)
            .build();
        chain_handle
            .add_share_block(candidate_share.clone())
            .await
            .unwrap();
        chain_handle
            .organise_header(candidate_share.header.clone())
            .await
            .unwrap();

        let locator = chain_handle.build_locator(0).unwrap();
        assert_eq!(
            locator[0],
            candidate_share.block_hash(),
            "locator must anchor on the candidate tip, not the confirmed tip"
        );
    }

    /// The candidate walk keeps its genesis anchor.
    ///
    /// Genesis is registered on the confirmed chain only, so resolving each
    /// height must fall back to the confirmed index. Without that fallback the
    /// locator loses genesis, the peer matches nothing, and it answers with
    /// genesis -- a full header refetch.
    #[tokio::test]
    async fn test_build_locator_keeps_genesis_anchor_above_confirmed() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let genesis = genesis_for_tests();
        chain_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        let confirmed_share = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .work(2)
            .build();
        chain_handle
            .add_share_block(confirmed_share.clone())
            .await
            .unwrap();
        chain_handle
            .organise_header(confirmed_share.header.clone())
            .await
            .unwrap();
        chain_handle
            .mark_block_valid(confirmed_share.block_hash())
            .await
            .unwrap();
        chain_handle.organise_block().await.unwrap();

        let candidate_share = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_share.block_hash().to_string())
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .work(2)
            .build();
        chain_handle
            .add_share_block(candidate_share.clone())
            .await
            .unwrap();
        chain_handle
            .organise_header(candidate_share.header.clone())
            .await
            .unwrap();

        let locator = chain_handle.build_locator(0).unwrap();
        assert_eq!(
            locator[locator.len() - 1],
            genesis.block_hash(),
            "locator must still end at genesis"
        );
        assert!(
            locator.contains(&confirmed_share.block_hash()),
            "locator must still cover the confirmed chain below the candidate tip"
        );
    }

    /// find_fork_point_height walks from a fork block back to the
    /// confirmed chain and returns the confirmed ancestor's height.
    ///
    /// Chain: genesis(h:0) -> A(h:1) -> B(h:2) -> C(h:3)  [confirmed]
    /// Fork:                  A(h:1) -> D(h:2) -> E(h:3)   [header only]
    ///
    /// find_fork_point_height(E) should return height 1 (A is the
    /// confirmed ancestor where the fork meets the confirmed chain).
    #[tokio::test]
    async fn test_find_fork_point_height_returns_confirmed_ancestor_height() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let genesis = genesis_for_tests();

        chain_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        // Build confirmed chain: genesis -> A -> B -> C
        let mut prev_hash = genesis.block_hash();
        let mut confirmed_shares = Vec::with_capacity(3);
        for index in 0..3 {
            let share = TestShareBlockBuilder::new()
                .prev_share_blockhash(prev_hash.to_string())
                .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
                .nonce(index)
                .work(2)
                .build();
            chain_handle.add_share_block(share.clone()).await.unwrap();
            chain_handle
                .organise_header(share.header.clone())
                .await
                .unwrap();
            chain_handle
                .mark_block_valid(share.block_hash())
                .await
                .unwrap();
            chain_handle.organise_block().await.unwrap();
            prev_hash = share.block_hash();
            confirmed_shares.push(share);
        }

        // Build fork: A(h:1) -> D(h:2) -> E(h:3), header only
        let share_a_hash = confirmed_shares[0].block_hash();
        let fork_d = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_a_hash.to_string())
            .nonce(100)
            .work(1)
            .build();
        chain_handle
            .store_handle()
            .store()
            .store_with_valid_metadata(&fork_d);

        let fork_e = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork_d.block_hash().to_string())
            .nonce(101)
            .work(1)
            .build();
        chain_handle
            .store_handle()
            .store()
            .store_with_valid_metadata(&fork_e);

        // Fork point for E should be A's height (1)
        let fork_height = chain_handle
            .find_fork_point_height(&fork_e.block_hash())
            .unwrap();
        assert_eq!(fork_height, Some(1));

        // Fork point for D should also be A's height (1)
        let fork_height_d = chain_handle
            .find_fork_point_height(&fork_d.block_hash())
            .unwrap();
        assert_eq!(fork_height_d, Some(1));

        // Fork point for a confirmed block (C) should be its own height (3)
        let confirmed_height = chain_handle
            .find_fork_point_height(&confirmed_shares[2].block_hash())
            .unwrap();
        assert_eq!(confirmed_height, Some(3));
    }

    /// find_fork_point_height returns None when the blockhash is
    /// not in the store (ancestry cannot be walked).
    #[tokio::test]
    async fn test_find_fork_point_height_returns_none_for_unknown_block() {
        let (chain_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let genesis = genesis_for_tests();

        chain_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        let unknown_hash = BlockHash::all_zeros();
        let result = chain_handle.find_fork_point_height(&unknown_hash).unwrap();
        assert_eq!(result, None);
    }

    /// A node that is not current never prunes, even with bodies far below
    /// the target: its confirmed tip may lag the candidate tip.
    #[tokio::test]
    async fn test_prune_block_bodies_if_due_skips_when_not_current() {
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let blocks = build_confirmed_test_chain(&chain_store_handle, 4).await;
        let mut next_prune_start = None;

        chain_store_handle
            .prune_block_bodies_if_due(&mut next_prune_start)
            .await
            .unwrap();

        assert!(!chain_store_handle.is_current());
        assert_eq!(next_prune_start, None);
        assert!(
            chain_store_handle
                .store_handle()
                .store()
                .share_block_exists(&blocks[1].block_hash())
        );
    }

    /// A current node moves the script history compaction threshold to its
    /// confirmed tip on every run, even when no bodies are due.
    #[tokio::test]
    async fn test_prune_block_bodies_if_due_updates_gc_threshold_when_current() {
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let genesis = TestShareBlockBuilder::new().time(now_secs).build();
        chain_store_handle
            .init_or_setup_genesis(genesis)
            .await
            .unwrap();
        assert!(chain_store_handle.is_current());
        let store = chain_store_handle.store_handle().store();
        store.set_script_history_gc_threshold(7);
        let mut next_prune_start = None;

        chain_store_handle
            .prune_block_bodies_if_due(&mut next_prune_start)
            .await
            .unwrap();

        assert_eq!(store.script_history_gc_threshold(), 0);
    }

    /// A node that is not current never raises the threshold, so a syncing
    /// node never drops script history.
    #[tokio::test]
    async fn test_prune_block_bodies_if_due_keeps_gc_threshold_when_not_current() {
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        build_confirmed_test_chain(&chain_store_handle, 4).await;
        assert!(!chain_store_handle.is_current());
        let store = chain_store_handle.store_handle().store();
        store.set_script_history_gc_threshold(7);
        let mut next_prune_start = None;

        chain_store_handle
            .prune_block_bodies_if_due(&mut next_prune_start)
            .await
            .unwrap();

        assert_eq!(store.script_history_gc_threshold(), 7);
    }

    #[tokio::test]
    async fn test_get_confirmed_block_for_txid_returns_block_and_height() {
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let blocks = build_confirmed_test_chain(&chain_store_handle, 3).await;
        let coinbase_txid = blocks[2].transactions[0].0.compute_txid();

        let confirmed = chain_store_handle
            .get_confirmed_block_for_txid(&coinbase_txid)
            .unwrap();

        assert_eq!(confirmed, Some((blocks[2].block_hash(), 2)));
    }

    /// The block is stored and on the candidate chain, so it has metadata,
    /// but is never confirmed, as an uncle or fork block would be. Its
    /// transactions have no confirmed block.
    #[tokio::test]
    async fn test_get_confirmed_block_for_txid_ignores_unconfirmed_block() {
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let blocks = build_confirmed_test_chain(&chain_store_handle, 2).await;
        let unconfirmed = TestShareBlockBuilder::new()
            .prev_share_blockhash(blocks[2].block_hash().to_string())
            .add_transaction(test_funding_transaction(funding_outpoint(&blocks[2]), 99))
            .build();
        chain_store_handle
            .add_share_block_and_organise_header(unconfirmed.clone())
            .await
            .unwrap();
        assert!(
            chain_store_handle
                .store_handle()
                .store()
                .share_block_exists(&unconfirmed.block_hash())
        );

        let confirmed = chain_store_handle
            .get_confirmed_block_for_txid(&unconfirmed.transactions[0].0.compute_txid())
            .unwrap();

        assert_eq!(confirmed, None);
    }

    /// A block off the confirmed chain can carry a confirmed transaction with
    /// another witness, under the same txid. It can never be confirmed too:
    /// its copy spends the same outputs. A lookup by txid serves the confirmed
    /// block's copy, whether the other copies were stored before or after it.
    #[tokio::test]
    async fn test_get_tx_serves_the_confirmed_blocks_copy() {
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let blocks = build_confirmed_test_chain(&chain_store_handle, 1).await;
        let confirmed_copy = test_funding_transaction(funding_outpoint(&blocks[1]), 2);
        let mut earlier_copy = confirmed_copy.clone();
        earlier_copy.input[0].witness.push([0x42u8; 4]);
        let mut later_copy = confirmed_copy.clone();
        later_copy.input[0].witness.push([0x43u8; 4]);
        let earlier = TestShareBlockBuilder::new()
            .prev_share_blockhash(blocks[1].block_hash().to_string())
            .nonce(1)
            .add_transaction(earlier_copy)
            .build();
        let confirmed = TestShareBlockBuilder::new()
            .prev_share_blockhash(blocks[1].block_hash().to_string())
            .nonce(2)
            .work(2)
            .add_transaction(confirmed_copy.clone())
            .build();
        let later = TestShareBlockBuilder::new()
            .prev_share_blockhash(blocks[1].block_hash().to_string())
            .nonce(3)
            .add_transaction(later_copy)
            .build();
        let txid = confirmed_copy.compute_txid();

        //* Store one other copy's block, confirm the heavier block, then store another copy's block
        chain_store_handle
            .add_share_block_and_organise_header(earlier.clone())
            .await
            .unwrap();
        confirm_test_block(&chain_store_handle, &confirmed).await;
        chain_store_handle
            .add_share_block_and_organise_header(later.clone())
            .await
            .unwrap();
        let store = chain_store_handle.store_handle().store();
        assert_eq!(
            store.get_blockhashes_for_txid(&txid).unwrap(),
            vec![
                earlier.block_hash(),
                confirmed.block_hash(),
                later.block_hash()
            ]
        );
        assert_eq!(
            chain_store_handle
                .get_confirmed_block_for_txid(&txid)
                .unwrap(),
            Some((confirmed.block_hash(), 2))
        );

        let served = store.get_tx(&txid).unwrap();

        assert_eq!(served, confirmed_copy);
    }

    /// With no confirmed block, a lookup by txid skips an Invalid block's
    /// copies for one from a block that is not Invalid, whether the Invalid
    /// blocks were stored before or after it.
    #[tokio::test]
    async fn test_get_tx_skips_an_invalid_blocks_copy() {
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let blocks = build_confirmed_test_chain(&chain_store_handle, 1).await;
        let honest_copy = test_funding_transaction(funding_outpoint(&blocks[1]), 2);
        let mut earlier_altered_copy = honest_copy.clone();
        earlier_altered_copy.input[0].witness.push([0x42u8; 4]);
        let mut later_altered_copy = honest_copy.clone();
        later_altered_copy.input[0].witness.push([0x43u8; 4]);
        let earlier_invalid_block = TestShareBlockBuilder::new()
            .prev_share_blockhash(blocks[1].block_hash().to_string())
            .nonce(1)
            .add_transaction(earlier_altered_copy)
            .build();
        let honest_block = TestShareBlockBuilder::new()
            .prev_share_blockhash(blocks[1].block_hash().to_string())
            .nonce(2)
            .add_transaction(honest_copy.clone())
            .build();
        let later_invalid_block = TestShareBlockBuilder::new()
            .prev_share_blockhash(blocks[1].block_hash().to_string())
            .nonce(3)
            .add_transaction(later_altered_copy)
            .build();

        //* Store an altered copy's block and mark it Invalid, then the honest one
        chain_store_handle
            .add_share_block_and_organise_header(earlier_invalid_block.clone())
            .await
            .unwrap();
        chain_store_handle
            .mark_invalid(earlier_invalid_block.block_hash())
            .await
            .unwrap();
        chain_store_handle
            .add_share_block_and_organise_header(honest_block)
            .await
            .unwrap();

        //* Store another altered copy's block last and mark it Invalid
        chain_store_handle
            .add_share_block_and_organise_header(later_invalid_block.clone())
            .await
            .unwrap();
        chain_store_handle
            .mark_invalid(later_invalid_block.block_hash())
            .await
            .unwrap();

        let served = chain_store_handle
            .store_handle()
            .store()
            .get_tx(&honest_copy.compute_txid())
            .unwrap();

        assert_eq!(served, honest_copy);
    }

    #[tokio::test]
    async fn test_get_confirmed_block_for_txid_unknown_txid_is_none() {
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        build_confirmed_test_chain(&chain_store_handle, 2).await;

        let confirmed = chain_store_handle
            .get_confirmed_block_for_txid(&bitcoin::Txid::from_byte_array([9; 32]))
            .unwrap();

        assert_eq!(confirmed, None);
    }

    /// With no confirmed block holding it, a lookup by txid serves the
    /// transaction from a block that is not Invalid.
    #[tokio::test]
    async fn test_get_tx_serves_a_transaction_an_unconfirmed_block_holds() {
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let blocks = build_confirmed_test_chain(&chain_store_handle, 1).await;
        let spend = test_funding_transaction(funding_outpoint(&blocks[1]), 2);
        let unconfirmed = TestShareBlockBuilder::new()
            .prev_share_blockhash(blocks[1].block_hash().to_string())
            .add_transaction(spend.clone())
            .build();
        chain_store_handle
            .add_share_block_and_organise_header(unconfirmed)
            .await
            .unwrap();

        let served = chain_store_handle
            .store_handle()
            .store()
            .get_tx(&spend.compute_txid())
            .unwrap();

        assert_eq!(served, spend);
    }

    /// A transaction that only an Invalid block holds is not served.
    #[tokio::test]
    async fn test_get_tx_does_not_serve_a_transaction_only_an_invalid_block_holds() {
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let blocks = build_confirmed_test_chain(&chain_store_handle, 1).await;
        let spend = test_funding_transaction(funding_outpoint(&blocks[1]), 2);
        let invalid_block = TestShareBlockBuilder::new()
            .prev_share_blockhash(blocks[1].block_hash().to_string())
            .add_transaction(spend.clone())
            .build();

        //* Store the block, then mark it Invalid
        chain_store_handle
            .add_share_block_and_organise_header(invalid_block.clone())
            .await
            .unwrap();
        chain_store_handle
            .mark_invalid(invalid_block.block_hash())
            .await
            .unwrap();

        let result = chain_store_handle
            .store_handle()
            .store()
            .get_tx(&spend.compute_txid());

        assert!(
            matches!(result, Err(StoreError::NotFound(_))),
            "unexpected: {result:?}"
        );
    }

    #[tokio::test]
    async fn test_get_tx_with_output_origins_in_block_rejects_a_block_without_the_transaction() {
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let blocks = build_confirmed_test_chain(&chain_store_handle, 2).await;
        let coinbase_txid = blocks[1].transactions[0].0.compute_txid();

        let result = chain_store_handle
            .get_tx_with_output_origins_in_block(&blocks[2].block_hash(), &coinbase_txid);

        assert!(
            matches!(result, Err(StoreError::NotFound(_))),
            "unexpected: {result:?}"
        );
    }

    #[tokio::test]
    async fn test_get_script_history_returns_whole_history_from_genesis() {
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let blocks = build_confirmed_test_chain(&chain_store_handle, 2).await;
        let payout = script_hash(&blocks[1].transactions[0].0.output[0].script_pubkey);

        let history = chain_store_handle
            .get_script_history(&payout, 0, 10)
            .unwrap();

        assert_eq!(
            history,
            ScriptHistoryPage {
                entries: vec![
                    ScriptHistoryEntry {
                        height: 0,
                        txid: blocks[0].transactions[0].0.compute_txid(),
                    },
                    ScriptHistoryEntry {
                        height: 1,
                        txid: blocks[1].transactions[0].0.compute_txid(),
                    },
                    ScriptHistoryEntry {
                        height: 1,
                        txid: blocks[1].transactions[1].0.compute_txid(),
                    },
                    ScriptHistoryEntry {
                        height: 2,
                        txid: blocks[2].transactions[0].0.compute_txid(),
                    },
                ],
                has_more: false,
            }
        );
    }

    /// Both the start height and the page size reach the store: a page of one
    /// row starting at height 1 holds that height's two rows (block 1's
    /// coinbase and its funding spend of the genesis payout), since a page
    /// only ends at a height boundary, and reports the row after them.
    #[tokio::test]
    async fn test_get_script_history_passes_start_height_and_max_rows() {
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let blocks = build_confirmed_test_chain(&chain_store_handle, 2).await;
        let payout = script_hash(&blocks[1].transactions[0].0.output[0].script_pubkey);

        let history = chain_store_handle
            .get_script_history(&payout, 1, 1)
            .unwrap();

        assert_eq!(
            history,
            ScriptHistoryPage {
                entries: vec![
                    ScriptHistoryEntry {
                        height: 1,
                        txid: blocks[1].transactions[0].0.compute_txid(),
                    },
                    ScriptHistoryEntry {
                        height: 1,
                        txid: blocks[1].transactions[1].0.compute_txid(),
                    },
                ],
                has_more: true,
            }
        );
    }

    #[tokio::test]
    async fn test_get_script_history_unknown_scripthash_is_empty() {
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        build_confirmed_test_chain(&chain_store_handle, 2).await;

        let history = chain_store_handle
            .get_script_history(&[9; 32], 0, 10)
            .unwrap();

        assert_eq!(
            history,
            ScriptHistoryPage {
                entries: Vec::new(),
                has_more: false,
            }
        );
    }
    /// A parent four below the mining base (the confirmed tip at 5, nothing
    /// validated above it) can no longer be an uncle's parent.
    #[tokio::test]
    async fn test_parent_beyond_uncle_depth_of_mining_base() {
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let blocks = build_confirmed_test_chain(&chain_store_handle, 5).await;

        assert!(
            chain_store_handle
                .is_beyond_uncle_depth_of_mining_base(&blocks[1].block_hash())
                .unwrap()
        );
    }

    /// A parent three below the mining base is still within uncle depth.
    #[tokio::test]
    async fn test_parent_at_uncle_depth_of_mining_base() {
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let blocks = build_confirmed_test_chain(&chain_store_handle, 5).await;

        assert!(
            !chain_store_handle
                .is_beyond_uncle_depth_of_mining_base(&blocks[2].block_hash())
                .unwrap()
        );
    }

    /// The mining base itself is the parent of every fresh share.
    #[tokio::test]
    async fn test_mining_base_is_not_beyond_uncle_depth() {
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let blocks = build_confirmed_test_chain(&chain_store_handle, 5).await;

        assert!(
            !chain_store_handle
                .is_beyond_uncle_depth_of_mining_base(&blocks[5].block_hash())
                .unwrap()
        );
    }

    /// An unknown parent is a read error, not a verdict.
    #[tokio::test]
    async fn test_unknown_parent_uncle_depth_is_an_error() {
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        build_confirmed_test_chain(&chain_store_handle, 5).await;

        assert!(
            chain_store_handle
                .is_beyond_uncle_depth_of_mining_base(&BlockHash::all_zeros())
                .is_err()
        );
    }
    /// A share stamped now is recent.
    #[tokio::test]
    async fn test_share_stamped_now_is_recent() {
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let blocks = build_confirmed_test_chain(&chain_store_handle, 1).await;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        let share = TestShareBlockBuilder::new()
            .prev_share_blockhash(blocks[1].block_hash().to_string())
            .time(now)
            .build();
        confirm_test_block(&chain_store_handle, &share).await;

        assert!(chain_store_handle.is_share_recent(&share.block_hash()));
    }

    /// A share stamped in 2023, as `build_confirmed_test_chain` stamps them,
    /// is not recent.
    #[tokio::test]
    async fn test_old_share_is_not_recent() {
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let blocks = build_confirmed_test_chain(&chain_store_handle, 2).await;

        assert!(!chain_store_handle.is_share_recent(&blocks[2].block_hash()));
    }

    /// A share whose header is not stored is not recent.
    #[tokio::test]
    async fn test_unknown_share_is_not_recent() {
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        build_confirmed_test_chain(&chain_store_handle, 1).await;

        assert!(!chain_store_handle.is_share_recent(&BlockHash::all_zeros()));
    }
    /// A block stored above the confirmed tip but not yet validated leaves the
    /// mining base on the confirmed tip, and is counted as unvalidated, which
    /// job building warns about.
    #[tokio::test]
    async fn test_mining_base_counts_unvalidated_blocks_above_confirmed_tip() {
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;
        let blocks = build_confirmed_test_chain(&chain_store_handle, 2).await;
        //* Stored with its body, still HeaderValid: validation has not run.
        let unvalidated = TestShareBlockBuilder::new()
            .prev_share_blockhash(blocks[2].block_hash().to_string())
            .nonce(0x0000c0de)
            .build();
        chain_store_handle
            .add_share_block_and_organise_header(unvalidated)
            .await
            .unwrap();

        let mining_base = chain_store_handle.get_mining_base().unwrap();
        assert_eq!(mining_base.blockhash, blocks[2].block_hash());
        assert_eq!(mining_base.unvalidated_above, 1);
    }
}
