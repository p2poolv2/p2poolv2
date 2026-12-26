// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use super::block_tx_metadata::{BlockMetadata, Status};
use super::{ColumnFamily, Store, writer::StoreError};
use crate::shares::chain::chain_store_handle::{COMMON_ANCESTOR_DEPTH, ConfirmedHeaderResult};
use crate::shares::share_block::{ShareBlock, ShareHeader, is_terminal_blockhash};
use crate::shares::validation::MAX_UNCLES;
use bitcoin::WitnessProgram;
use bitcoin::consensus::{self, Encodable, encode};
use bitcoin::hashes::Hash;
use bitcoin::{BlockHash, CompactTarget, Work};
use serde::Serialize;
use std::collections::{HashMap, HashSet, VecDeque};
use tracing::{debug, warn};

/// Max depth to look for uncles when building new share blocks
pub const MAX_UNCLES_DEPTH: u8 = 3;

/// Number of blocks above which `find_best_block_valid_descendant` logs that
/// its walk was large. It never stops the walk.
///
/// The walk covers the validated, unconfirmed subtree above the confirmed tip
/// plus one metadata read per non-validated child. That is a handful of blocks
/// in normal operation; a walk past this threshold means confirmation has been
/// lagging for a while (about three hours of shares at 10s each).
const MINING_BASE_SEARCH_WARN_BLOCKS: usize = 1024;

/// Outcome of the mining base search, `find_best_block_valid_descendant`.
pub(crate) enum BlockValidSearch {
    /// A validated descendant of the confirmed tip to mine on.
    Found(BlockHash),
    /// No validated descendant was found. `visited` distinguishes "nothing
    /// above the confirmed tip yet" (zero) from "blocks are there but none of
    /// them is validated", which means confirmation is not keeping up.
    NotFound { visited: usize },
}

/// Maximum number of blocks included per height in getheaders responses.
///
/// In normal operation a height has at most 3-5 blocks. Even during
/// network partitions, each side extends its own chain at different
/// heights. Exceeding this cap indicates either a bug or an attack.
pub const MAX_BLOCKS_PER_HEIGHT: usize = 20;

/// Single confirmed share and its uncles.
#[derive(Clone, Debug, Serialize)]
pub struct ShareInfo {
    pub blockhash: BlockHash,
    pub prev_blockhash: BlockHash,
    pub height: u32,
    pub miner_bitcoin_address: String,
    /// Miner address, as the witness program the header stores.
    ///
    /// Not the bech32m form: rendering that needs a network, and the store is
    /// network agnostic by design. The API and CLI layers hold the configured
    /// network and render it there.
    #[serde(with = "p2poolv2_wallet::witness_program_codec::serde_hex")]
    pub miner_address: WitnessProgram,
    pub timestamp: u32,
    pub bits: CompactTarget,
    pub uncles: Vec<UncleInfo>,
}

/// Uncle share referenced by a confirmed share.
#[derive(Clone, Debug, Serialize)]
pub struct UncleInfo {
    pub blockhash: BlockHash,
    pub prev_blockhash: BlockHash,
    pub miner_bitcoin_address: String,
    /// Miner address, as the witness program the header stores. See
    /// [`ShareInfo::miner_address`].
    #[serde(with = "p2poolv2_wallet::witness_program_codec::serde_hex")]
    pub miner_address: WitnessProgram,
    pub timestamp: u32,
    pub bits: CompactTarget,
    pub height: Option<u32>,
}

/// A window of confirmed share chain data with uncle relationships.
///
/// Contains confirmed headers (newest-to-oldest), the mapping from
/// each nephew to its uncle blockhashes, and the fetched uncle headers
/// keyed by blockhash for random-access lookup.
#[derive(Clone)]
pub struct ShareDag {
    /// Confirmed share headers ordered newest-to-oldest with their heights.
    pub confirmed_headers: Vec<ConfirmedHeaderResult>,
    /// Map from confirmed share blockhash to its referenced uncle blockhashes.
    pub nephew_to_uncles: HashMap<BlockHash, Vec<BlockHash>>,
    /// Uncle headers keyed by blockhash for lookup during weighting.
    pub uncle_headers: HashMap<BlockHash, ShareHeader>,
}

impl ShareDag {
    /// Create an empty ShareDag with no confirmed headers or uncles.
    pub fn empty() -> Self {
        Self {
            confirmed_headers: Vec::new(),
            nephew_to_uncles: HashMap::new(),
            uncle_headers: HashMap::new(),
        }
    }

    /// Remove confirmed headers with timestamps before the given cutoff.
    ///
    /// Retains all headers with time >= earliest_allowed_time regardless
    /// of position, since timestamp monotonicity is not enforced by
    /// validation and out-of-order timestamps are possible.
    pub fn filter_confirmed_by_time(&mut self, earliest_allowed_time: u32) {
        self.confirmed_headers
            .retain(|result| result.header.time >= earliest_allowed_time);
    }

    /// Build uncle references from confirmed headers without hitting the store.
    ///
    /// Extracts all uncle blockhashes and builds the nephew-to-uncles mapping.
    /// Returns (all_uncle_hashes, nephew_to_uncles).
    pub fn collect_uncle_references(
        confirmed_headers: &[ConfirmedHeaderResult],
    ) -> (Vec<BlockHash>, HashMap<BlockHash, Vec<BlockHash>>) {
        let mut seen_uncles: HashSet<BlockHash> = HashSet::new();
        let mut all_uncle_hashes = Vec::with_capacity(confirmed_headers.len());
        let mut nephew_to_uncles: HashMap<BlockHash, Vec<BlockHash>> =
            HashMap::with_capacity(confirmed_headers.len());

        for result in confirmed_headers {
            if !result.header.uncles.is_empty() {
                nephew_to_uncles.insert(result.blockhash, result.header.uncles.clone());
                for uncle_hash in &result.header.uncles {
                    if seen_uncles.insert(*uncle_hash) {
                        all_uncle_hashes.push(*uncle_hash);
                    }
                }
            }
        }

        (all_uncle_hashes, nephew_to_uncles)
    }
}

impl Store {
    /// Update the block index so that we can easily find all the children of a block
    /// We store the next blockhashes for a block in a separate column family
    /// Uses merge operator for atomic append without read-modify-write
    pub(crate) fn update_block_index(
        &self,
        prev_blockhash: &BlockHash,
        next_blockhash: &BlockHash,
        batch: &mut rocksdb::WriteBatch,
    ) -> Result<(), StoreError> {
        debug!(
            "Updating block index {} to {}",
            prev_blockhash, next_blockhash
        );

        let block_index_cf = self.db.cf_handle(&ColumnFamily::BlockIndex).unwrap();
        let mut prev_blockhash_bytes = consensus::serialize(prev_blockhash);
        prev_blockhash_bytes.extend_from_slice(b"_bi");

        // Serialize the single BlockHash to merge
        let mut serialized = Vec::new();
        next_blockhash.consensus_encode(&mut serialized)?;

        // Use merge operator to atomically append
        batch.merge_cf(&block_index_cf, prev_blockhash_bytes, serialized);

        debug!(
            "Block index from parent to child: {} -> {}",
            prev_blockhash, next_blockhash
        );
        Ok(())
    }

    /// Load children BlockHashes for a blockhash from the block index
    /// These are tracked in a separate index in rocksdb as relations from
    /// blockhash -> next blockhashes
    pub fn get_children_blockhashes(
        &self,
        blockhash: &BlockHash,
    ) -> Result<Option<Vec<BlockHash>>, StoreError> {
        let block_index_cf = self.db.cf_handle(&ColumnFamily::BlockIndex).unwrap();
        let mut blockhash_bytes = consensus::serialize(blockhash);
        blockhash_bytes.extend_from_slice(b"_bi");

        match self
            .db
            .get_cf::<&[u8]>(&block_index_cf, blockhash_bytes.as_ref())?
        {
            Some(existing) => {
                let existing_blockhashes = encode::deserialize::<Vec<BlockHash>>(&existing)?;
                Ok(Some(existing_blockhashes))
            }
            None => Ok(None),
        }
    }

    /// Get blockhashes to satisfy the locator query.
    /// Returns a list of blockhashes from the earliest block from the block hashes
    /// We assume the list of blocks in the locator is ordered by height, so we stop when we find the first block in the locator
    /// Find blockhashes up to the stop blockhash, or the limit provided
    pub fn get_blockhashes_for_locator(
        &self,
        locator: &[BlockHash],
        stop_blockhash: &BlockHash,
        limit: usize,
    ) -> Result<Vec<BlockHash>, StoreError> {
        let start_blockhash = self.first_known_for_locator(locator)?;
        // If no blockhash found, return vector with genesis block
        let start_blockhash = match start_blockhash {
            Some(hash) => hash,
            None => match self.get_genesis_blockhash() {
                Some(hash) => return Ok(vec![hash]),
                None => return Ok(vec![]),
            },
        };

        self.get_descendant_blockhashes(&start_blockhash, stop_blockhash, limit)
    }

    /// Find the first locator hash that we know about.
    ///
    /// Uses a single batch metadata lookup and then walks the locator
    /// in order to return the first hash with a valid status
    /// (HeaderValid, Candidate, Confirmed, or BlockValid). Pending
    /// and Invalid blocks are skipped.
    ///
    /// With height-based walking, get_descendant_blockhashes sends all
    /// blocks at each height regardless of status, so matching any
    /// valid block is correct. The locator is ordered newest-first, so
    /// the first match gives the highest known height.
    fn first_known_for_locator(
        &self,
        locator: &[BlockHash],
    ) -> Result<Option<BlockHash>, StoreError> {
        let metadata_results: HashMap<BlockHash, BlockMetadata> = self
            .get_block_metadata_batch(locator)?
            .into_iter()
            .collect();
        for blockhash in locator {
            if let Some(metadata) = metadata_results.get(blockhash)
                && metadata.status != Status::Pending
                && metadata.status != Status::Invalid
            {
                return Ok(Some(*blockhash));
            }
        }
        Ok(None)
    }

    /// Get headers to satisfy a protocol 1.1.0 header request.
    ///
    /// Serves every servable block, paged by `limit` with no per-height cap
    /// (see `get_blockhashes_from_height`). The page starts after
    /// `resume_after` when this node can serve that block, continuing a
    /// previous page from inside a height. Otherwise it starts from the
    /// locator the same way `get_blockhashes_for_locator` does, and when no
    /// locator hash is known it returns just the genesis header.
    pub fn get_headers_after(
        &self,
        locator: &[BlockHash],
        resume_after: Option<BlockHash>,
        stop_blockhash: &BlockHash,
        limit: usize,
    ) -> Result<Vec<ShareHeader>, StoreError> {
        let blockhashes = match self.resolve_page_start(locator, resume_after)? {
            Some((start_height, skip_through)) => {
                self.get_blockhashes_from_height(start_height, skip_through, stop_blockhash, limit)?
            }
            None => self.get_genesis_blockhash().into_iter().collect(),
        };
        let headers = self.get_share_headers(&blockhashes)?;
        Ok(headers.into_iter().map(|(_, header)| header).collect())
    }

    /// Where a protocol 1.1.0 page starts: a height, and the hash at that
    /// height to skip through, if any.
    ///
    /// A `resume_after` this node can serve (known, not `Pending` or
    /// `Invalid`) resumes right after it. Any other `resume_after` -- unknown
    /// here, or no longer servable -- falls back to the locator, which starts
    /// `MAX_UNCLES_DEPTH` heights below the first known locator hash so fork
    /// blocks near the boundary get their parents. Returns `None` when no
    /// locator hash is known either.
    fn resolve_page_start(
        &self,
        locator: &[BlockHash],
        resume_after: Option<BlockHash>,
    ) -> Result<Option<(u32, Option<BlockHash>)>, StoreError> {
        if let Some(resume_hash) = resume_after
            && let Some(height) = self.servable_height(&resume_hash)?
        {
            return Ok(Some((height, Some(resume_hash))));
        }

        match self.first_known_for_locator(locator)? {
            Some(locator_hash) => {
                let locator_height = self.servable_height(&locator_hash)?.ok_or_else(|| {
                    StoreError::Database(format!("No height found for {locator_hash}"))
                })?;
                let start_height = locator_height.saturating_sub(MAX_UNCLES_DEPTH as u32) + 1;
                Ok(Some((start_height, None)))
            }
            None => Ok(None),
        }
    }

    /// Height of `blockhash` if this node would serve it in header sync, or
    /// `None` when it is unknown, `Pending`, `Invalid` or has no height.
    fn servable_height(&self, blockhash: &BlockHash) -> Result<Option<u32>, StoreError> {
        match self.get_block_metadata(blockhash) {
            Ok(metadata)
                if metadata.status != Status::Pending && metadata.status != Status::Invalid =>
            {
                Ok(metadata.expected_height)
            }
            Ok(_) | Err(StoreError::NotFound(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Get headers to satisfy the locator query.
    pub fn get_headers_for_locator(
        &self,
        locator: &[BlockHash],
        stop_blockhash: &BlockHash,
        limit: usize,
    ) -> Result<Vec<ShareHeader>, StoreError> {
        let blockhashes = self.get_blockhashes_for_locator(locator, stop_blockhash, limit)?;
        let headers = self.get_share_headers(&blockhashes)?;
        let ordered: Vec<ShareHeader> = headers.into_iter().map(|(_, header)| header).collect();
        Ok(ordered)
    }

    /// Get descendants headers of a share
    /// We stop looking after we have found limit number of descendants or have hit stop blockhash
    pub fn get_descendants(
        &self,
        share: BlockHash,
        stop_blockhash: &BlockHash,
        limit: usize,
    ) -> Result<Vec<ShareHeader>, StoreError> {
        let mut descendants = Vec::with_capacity(limit);

        let mut next_children = vec![];
        let mut current_blockhash = share;
        while descendants.len() < limit && current_blockhash != *stop_blockhash {
            if let Ok(Some(children)) = self.get_children_blockhashes(&current_blockhash) {
                for child in children {
                    if descendants.len() < limit {
                        descendants.push(child);
                        next_children.push(child);
                    }
                }
            }
            current_blockhash = match next_children.pop() {
                Some(hash) => hash,
                None => break,
            };
        }
        let headers = self.get_share_headers(&descendants)?;
        let ordered: Vec<ShareHeader> = headers.into_iter().map(|(_, header)| header).collect();
        Ok(ordered)
    }

    /// Get the parent of a share as a ShareBlock
    pub fn get_parent(&self, blockhash: &BlockHash) -> Option<ShareBlock> {
        let share = self.get_share(blockhash)?;
        let parent_blockhash = share.header.prev_share_blockhash;
        self.get_share(&parent_blockhash)
    }

    /// Get the uncles of a share as pointed to by the ShareHeader
    /// Returns an error if an uncle hash is not found in the store
    ///
    /// This is not used to find uncles from the chain that should be
    /// included in the ShareHeader. For that look at
    /// ChainStore::find_uncles
    pub fn get_uncles(&self, blockhash: &BlockHash) -> Result<Vec<ShareBlock>, StoreError> {
        let share = self.get_share(blockhash);
        if share.is_none() {
            return Ok(vec![]);
        }
        let share = share.unwrap();
        let uncle_blocks = self.get_shares(&share.header.uncles)?;
        Ok(uncle_blocks.into_values().collect())
    }

    /// Find the shares from the given share up to depth from that share
    ///
    /// Returns a chain of blockhashes starting from start and going
    /// backward up to depth main chain ancestors (newest to oldest).
    /// Includes all uncles referenced by those main chain blocks.
    /// Uncles do not count toward the depth limit.
    pub(crate) fn get_dag_for_depth(
        &self,
        start: &BlockHash,
        depth: usize,
    ) -> Result<Vec<BlockHash>, StoreError> {
        let mut to_visit: VecDeque<(BlockHash, bool)> = VecDeque::with_capacity(depth);
        to_visit.push_back((*start, true)); // (blockhash, is_main_chain)

        let mut results = Vec::with_capacity(depth);
        let mut visited = HashSet::new();
        let mut remaining_depth = depth;

        // Walk backward through parents and uncles
        while let Some((next, is_main_chain)) = to_visit.pop_front() {
            // Skip already visited blocks to avoid duplicates
            if visited.contains(&next) {
                continue;
            }

            // Get the share to find its parent
            let Ok(Some(next_share_header)) = self.get_share_header(&next) else {
                // Can't find share, stop here
                break;
            };

            visited.insert(next);
            results.push(next_share_header.block_hash());

            if is_main_chain {
                remaining_depth -= 1;

                // Only continue main chain if depth not exhausted
                if remaining_depth > 0 {
                    to_visit.push_back((next_share_header.prev_share_blockhash, true));
                }

                // Always include uncles of main chain blocks we've processed
                for uncle in next_share_header.uncles.iter() {
                    to_visit.push_back((*uncle, false));
                }
            }
        }

        Ok(results)
    }

    /// Get common ancestor of two blockhashes
    /// We first find chain from each blockhashes provided and then find the common ancestor
    ///
    /// If one of the blockhashes is an ancestor of the other, it is
    /// returned as the common ancestor
    pub fn get_common_ancestor(
        &self,
        blockhash1: &BlockHash,
        blockhash2: &BlockHash,
    ) -> Result<Option<BlockHash>, StoreError> {
        debug!("Looking for common ancestor between {blockhash1} and {blockhash2}");
        // Get chains up to COMMON_ANCESTOR_DEPTH (ordered from newest to oldest)
        let chain1 = self.get_dag_for_depth(blockhash1, COMMON_ANCESTOR_DEPTH)?;
        let chain2 = self.get_dag_for_depth(blockhash2, COMMON_ANCESTOR_DEPTH)?;

        // Build a set from chain1 for O(1) lookup
        let chain1_set: HashSet<BlockHash> = chain1.into_iter().collect();

        // Find first common blockhash by iterating chain2
        // chain2 is ordered from newest to oldest, so first match is the most recent common ancestor
        for blockhash in chain2 {
            if chain1_set.contains(&blockhash) {
                return Ok(Some(blockhash));
            }
        }

        Ok(None)
    }

    /// Add a blockhash to the uncles index, marking it as used as an uncle
    /// by the given nephew blockhash.
    ///
    /// Uses merge operator to support multiple nephews including the same uncle.
    pub(crate) fn add_to_uncles_index(
        &self,
        uncle: &BlockHash,
        nephew: &BlockHash,
        batch: &mut rocksdb::WriteBatch,
    ) -> Result<(), StoreError> {
        let uncles_cf = self.db.cf_handle(&ColumnFamily::Uncles).unwrap();
        let mut serialized_nephew = Vec::new();
        nephew.consensus_encode(&mut serialized_nephew)?;
        batch.merge_cf(&uncles_cf, AsRef::<[u8]>::as_ref(uncle), serialized_nephew);
        Ok(())
    }

    /// Get the nephews that have included a blockhash as an uncle
    pub fn get_nephews(&self, uncle: &BlockHash) -> Option<Vec<BlockHash>> {
        let uncles_cf = self.db.cf_handle(&ColumnFamily::Uncles).unwrap();
        match self.db.get_cf::<&[u8]>(&uncles_cf, uncle.as_ref()) {
            Ok(Some(bytes)) => encode::deserialize(&bytes).ok(),
            Ok(None) | Err(_) => None,
        }
    }

    /// Finds uncles for a share built on `base_hash`, sorted by
    /// chain_work descending.
    ///
    /// Algorithm: walk the base's ancestry up to `MAX_UNCLES_DEPTH` parent
    /// pointers, collecting the uncles listed by the base and its ancestors.
    /// The children of those ancestors that are not themselves on the base's
    /// ancestry, not on the confirmed chain, not already listed as an uncle on
    /// this ancestry, and have their block body stored are the uncle
    /// candidates. Return the top `MAX_UNCLES` by chain_work.
    ///
    /// The listed-uncle exclusion matches the validation rule that an uncle
    /// appears at most once per chain. It looks only at the base's ancestry,
    /// so an uncle listed by a nephew on a losing branch is still available.
    ///
    /// Anchoring on `base_hash` (the nephew's parent) rather than the
    /// confirmed tip keeps every returned uncle within `MAX_UNCLES_DEPTH` of
    /// the nephew even when the base leads the confirmed chain on a
    /// `BlockValid` fork -- so the produced share passes the uncle-depth
    /// check that validation applies. The body check prevents selecting
    /// header-only blocks (received via header sync without a body), which
    /// would create shares that reference uncle data no node can serve.
    ///
    /// Selected uncles must also be at least header-validated, which skips
    /// `Invalid` and `Pending` blocks.
    pub fn find_uncles(&self, base_hash: &BlockHash) -> Result<Vec<BlockHash>, StoreError> {
        let mut ancestors: Vec<BlockHash> = Vec::with_capacity(MAX_UNCLES_DEPTH as usize);
        let mut ancestry: HashSet<BlockHash> =
            HashSet::with_capacity(MAX_UNCLES_DEPTH as usize + 1);
        let mut uncles_listed_on_ancestry: HashSet<BlockHash> =
            HashSet::with_capacity(MAX_UNCLES_DEPTH as usize * MAX_UNCLES);
        ancestry.insert(*base_hash);
        let mut current = *base_hash;
        let mut steps = 0;
        while steps < MAX_UNCLES_DEPTH as usize && !is_terminal_blockhash(&current) {
            let parent = match self.get_share_header(&current)? {
                Some(header) => {
                    uncles_listed_on_ancestry.extend(header.uncles.iter().copied());
                    header.prev_share_blockhash
                }
                None => return Ok(Vec::new()),
            };
            if !is_terminal_blockhash(&parent) {
                ancestors.push(parent);
                ancestry.insert(parent);
            }
            current = parent;
            steps += 1;
        }

        let children = ancestors.iter().flat_map(|ancestor| {
            self.get_children_blockhashes(ancestor)
                .ok()
                .flatten()
                .into_iter()
                .flatten()
                .map(move |child| (*ancestor, child))
        });

        let uncles_with_work: HashSet<(BlockHash, Work)> = children
            .filter(|(_, blockhash)| {
                !ancestry.contains(blockhash)
                    && !self.is_confirmed(blockhash)
                    && !uncles_listed_on_ancestry.contains(blockhash)
                    && self.share_block_exists(blockhash)
            })
            .filter(|(ancestor, blockhash)| self.is_child_of(blockhash, ancestor))
            .filter_map(|(_, blockhash)| {
                self.get_block_metadata(&blockhash)
                    .ok()
                    .filter(|metadata| {
                        matches!(metadata.status, Status::HeaderValid | Status::BlockValid)
                    })
                    .map(|metadata| (blockhash, metadata.chain_work))
            })
            .collect();

        // Sort by chain_work descending then blockhash ascending and take top MAX_UNCLES
        let mut uncles_with_work: Vec<(BlockHash, Work)> = uncles_with_work.into_iter().collect();
        uncles_with_work.sort_by_key(|(blockhash, work)| (std::cmp::Reverse(*work), *blockhash));

        let uncles = uncles_with_work
            .into_iter()
            .take(MAX_UNCLES)
            .map(|(hash, _)| hash)
            .collect();

        Ok(uncles)
    }

    /// Find the highest-work `BlockValid` descendant of `from`.
    ///
    /// This is the mining base search. It walks forward from the confirmed tip
    /// over the descendant subtree, so it finds blocks we have fully validated
    /// even when they sit off the candidate chain -- which is the normal state
    /// when the candidate chain has reorged onto a peer's header-only fork and
    /// our own mined blocks are the only validated ones above the confirmed
    /// tip. Reading the answer from the DAG on demand, rather than caching a
    /// pointer, means there is no invariant to maintain across invalidation,
    /// reorg and restart.
    ///
    /// Only `BlockValid` blocks are walked into. Validation is parent-gated --
    /// a block is validated only once its parent is `BlockValid` or confirmed
    /// -- so no block below a non-`BlockValid` one is validated, and skipping
    /// its subtree loses no answer. In particular an `Invalid` block hides its
    /// whole subtree, and header-only blocks, which header sync stores a full
    /// response at a time, cost the search one metadata read each.
    ///
    /// The walk is not bounded. What remains is the validated, unconfirmed
    /// subtree, which grows only at real hashrate and only while confirmation
    /// lags. A bound would end the walk at the same shallow block on every job
    /// refresh, pinning every share onto one parent as a sibling that adds no
    /// work. A walk larger than `MINING_BASE_SEARCH_WARN_BLOCKS` is logged.
    ///
    /// Ranking is by cumulative work, ties broken by the lexicographically
    /// smallest hash, so every node picks the same base. A `BlockValid` block
    /// with a `BlockValid` child always loses to that child on work, so the
    /// winner is a tip of the validated subtree without needing a separate
    /// check for it.
    pub(crate) fn find_best_block_valid_descendant(
        &self,
        from: &BlockHash,
    ) -> Result<BlockValidSearch, StoreError> {
        let mut queue: VecDeque<BlockHash> = self.children_blockhashes(from).into();
        let mut visited = 0;
        let mut best: Option<(BlockHash, Work)> = None;

        while let Some(blockhash) = queue.pop_front() {
            visited += 1;

            // A block whose metadata cannot be read is skipped like any
            // non-BlockValid block, which also drops its subtree. That is not
            // propagated: this search is best-effort with a documented
            // fallback to the confirmed tip, and `children_blockhashes` already
            // treats read errors as no children, whereas an error here would
            // travel through `get_mining_base` into the notify build and stop
            // the node. It is logged so the pruning is not silent.
            let metadata = match self.get_block_metadata(&blockhash) {
                Ok(metadata) => Some(metadata),
                Err(StoreError::NotFound(_)) => None,
                Err(error) => {
                    warn!(
                        "Skipping {blockhash} and its subtree in the mining base search: {error}"
                    );
                    None
                }
            };
            if let Some(metadata) =
                metadata.filter(|metadata| metadata.status == Status::BlockValid)
            {
                let outranks_best = match best {
                    Some((best_hash, best_work)) => {
                        metadata.chain_work > best_work
                            || (metadata.chain_work == best_work && blockhash < best_hash)
                    }
                    None => true,
                };
                if outranks_best {
                    best = Some((blockhash, metadata.chain_work));
                }
                queue.extend(self.children_blockhashes(&blockhash));
            }
        }

        if visited > MINING_BASE_SEARCH_WARN_BLOCKS {
            warn!(
                "Mining base search visited {visited} blocks above {from}: confirmation is lagging"
            );
        }

        match best {
            Some((blockhash, _)) => Ok(BlockValidSearch::Found(blockhash)),
            None => Ok(BlockValidSearch::NotFound { visited }),
        }
    }

    /// Children that actually name `blockhash` as their parent.
    ///
    /// `BlockIndex` also holds uncle -> nephew edges under the same key, so
    /// the raw entry cannot be walked as a descendant list (see
    /// `find_uncles`). Read errors yield no children.
    fn children_blockhashes(&self, blockhash: &BlockHash) -> Vec<BlockHash> {
        self.get_children_blockhashes(blockhash)
            .ok()
            .flatten()
            .into_iter()
            .flatten()
            .filter(|child| self.is_child_of(child, blockhash))
            .collect()
    }

    /// Whether `blockhash` names `parent_hash` as its parent.
    ///
    /// Distinguishes a real parent -> child edge from the uncle -> nephew edge
    /// stored under the same `BlockIndex` key. A block whose header cannot be
    /// read is not treated as a child.
    fn is_child_of(&self, blockhash: &BlockHash, parent_hash: &BlockHash) -> bool {
        self.get_share_header(blockhash)
            .ok()
            .flatten()
            .is_some_and(|header| header.prev_share_blockhash == *parent_hash)
    }

    /// Batch fetches uncle headers and metadata using multi_get_cf.
    ///
    /// Silently skips any uncle whose header is not found in the store.
    pub fn get_uncle_infos(&self, uncle_hashes: &[BlockHash]) -> Vec<UncleInfo> {
        if uncle_hashes.is_empty() {
            return Vec::new();
        }

        let headers = self.get_share_headers(uncle_hashes).unwrap_or_default();
        // Uncle info only decorates a monitoring event, so a store failure
        // costs display detail rather than correctness -- the same trade the
        // header read above already makes. Logged so it is not silent.
        let metadata_pairs = self
            .get_block_metadata_batch(uncle_hashes)
            .unwrap_or_else(|error| {
                warn!("Could not read uncle metadata for monitoring: {error}");
                Vec::new()
            });
        let metadata_map: HashMap<BlockHash, _> = metadata_pairs
            .into_iter()
            .filter_map(|(hash, metadata)| Some((hash, metadata.expected_height?)))
            .collect();

        headers
            .into_iter()
            .map(|(blockhash, header)| UncleInfo {
                blockhash,
                prev_blockhash: header.prev_share_blockhash,
                miner_bitcoin_address: header.miner_bitcoin_address.to_string(),
                miner_address: header.miner_address,
                timestamp: header.time,
                bits: header.bits,
                height: metadata_map.get(&blockhash).copied(),
            })
            .collect()
    }

    /// Batch fetches share headers for a chain, returning a map keyed by blockhash.
    ///
    /// Returns an error if any blockhash in the chain has no matching header.
    fn fetch_header_map(
        &self,
        chain: &[(u32, BlockHash)],
    ) -> Result<HashMap<BlockHash, ShareHeader>, StoreError> {
        let blockhashes: Vec<BlockHash> = chain.iter().map(|(_, hash)| *hash).collect();
        let found_headers = self.get_share_headers(&blockhashes)?;

        if found_headers.len() != chain.len() {
            return Err(StoreError::NotFound("Some share headers not found".into()));
        }

        Ok(HashMap::from_iter(found_headers))
    }

    /// Builds ShareInfo entries from a chain and its header map.
    ///
    /// Collects all uncle hashes across headers, batch resolves them,
    /// and returns entries ordered from highest height to lowest.
    fn assemble_share_infos(
        &self,
        chain: &[(u32, BlockHash)],
        header_map: &HashMap<BlockHash, ShareHeader>,
    ) -> Vec<ShareInfo> {
        let all_uncle_hashes: Vec<BlockHash> = header_map
            .values()
            .flat_map(|header| header.uncles.iter())
            .copied()
            .collect();
        let mut uncle_map: HashMap<BlockHash, UncleInfo> = self
            .get_uncle_infos(&all_uncle_hashes)
            .into_iter()
            .map(|info| (info.blockhash, info))
            .collect();

        let mut shares = Vec::with_capacity(chain.len());
        for (height, blockhash) in chain.iter().rev() {
            let header = header_map.get(blockhash).unwrap();
            let uncles: Vec<UncleInfo> = header
                .uncles
                .iter()
                .filter_map(|uncle_hash| uncle_map.remove(uncle_hash))
                .collect();

            shares.push(ShareInfo {
                blockhash: *blockhash,
                prev_blockhash: header.prev_share_blockhash,
                height: *height,
                miner_bitcoin_address: header.miner_bitcoin_address.to_string(),
                miner_address: header.miner_address,
                timestamp: header.time,
                bits: header.bits,
                uncles,
            });
        }

        shares
    }

    /// Batch fetches confirmed share headers and returns ShareInfo entries
    /// ordered from highest height to lowest.
    pub fn query_shares(
        &self,
        from_height: u32,
        to_height: u32,
    ) -> Result<Vec<ShareInfo>, StoreError> {
        let confirmed_chain = self.get_confirmed(from_height, to_height)?;
        let header_map = self.fetch_header_map(&confirmed_chain)?;
        Ok(self.assemble_share_infos(&confirmed_chain, &header_map))
    }

    /// Batch fetches confirmed share headers ordered from lowest height to highest.
    pub fn query_share_headers(
        &self,
        from_height: u32,
        to_height: u32,
    ) -> Result<Vec<ShareHeader>, StoreError> {
        let confirmed_chain = self.get_confirmed(from_height, to_height)?;
        let blockhashes: Vec<BlockHash> = confirmed_chain.iter().map(|(_, hash)| *hash).collect();
        let found_headers = self.get_share_headers(&blockhashes)?;

        if found_headers.len() != confirmed_chain.len() {
            return Err(StoreError::NotFound("Some share headers not found".into()));
        }

        Ok(found_headers
            .into_iter()
            .map(|(_, header)| header)
            .collect())
    }

    /// Batch fetches confirmed share blocks ordered from lowest height to highest.
    pub fn query_share_blocks(
        &self,
        from_height: u32,
        to_height: u32,
    ) -> Result<Vec<ShareBlock>, StoreError> {
        let confirmed_chain = self.get_confirmed(from_height, to_height)?;
        let blockhashes: Vec<BlockHash> = confirmed_chain.iter().map(|(_, hash)| *hash).collect();
        let mut found_shares = self.get_shares(&blockhashes)?;

        let share_blocks: Vec<ShareBlock> = confirmed_chain
            .iter()
            .filter_map(|(_, hash)| found_shares.remove(hash))
            .collect();

        if share_blocks.len() != confirmed_chain.len() {
            return Err(StoreError::NotFound("Some share blocks not found".into()));
        }

        Ok(share_blocks)
    }

    /// Batch fetches candidate share headers and returns ShareInfo entries
    /// ordered from highest height to lowest.
    ///
    /// Pruning deletes candidate index entries below the prune target, so
    /// heights in that range are omitted.
    pub fn query_candidates(
        &self,
        from_height: u32,
        to_height: u32,
    ) -> Result<Vec<ShareInfo>, StoreError> {
        let candidate_chain = self.get_candidates(from_height, to_height)?;
        let header_map = self.fetch_header_map(&candidate_chain)?;
        Ok(self.assemble_share_infos(&candidate_chain, &header_map))
    }

    /// Query ALL share headers in the height index for a range of heights.
    ///
    /// Unlike query_shares/query_candidates which only return confirmed or
    /// candidate chain entries, this returns every block at each height
    /// regardless of status (Confirmed, Candidate, HeaderValid, etc.).
    pub fn query_dag(&self, from_height: u32, to_height: u32) -> Vec<DagEntry> {
        let estimated_capacity = ((to_height - from_height + 1) * 2) as usize;
        let mut entries = Vec::with_capacity(estimated_capacity);

        let mut height = from_height;
        while height <= to_height {
            let blockhashes = self.get_blockhashes_for_height(height);
            for blockhash in &blockhashes {
                let (status, chain) = self
                    .get_block_metadata(blockhash)
                    .map(|metadata| (metadata.status.to_string(), metadata.chain.to_string()))
                    .unwrap_or_else(|_| ("Unknown".to_string(), "Unknown".to_string()));

                let (parent, uncles, miner_bitcoin_address, miner_address) =
                    match self.get_share_header(blockhash) {
                        Ok(Some(header)) => (
                            header.prev_share_blockhash,
                            header.uncles.clone(),
                            header.miner_bitcoin_address.to_string(),
                            Some(header.miner_address),
                        ),
                        _ => (BlockHash::all_zeros(), vec![], "unknown".to_string(), None),
                    };

                let has_block_data = self.share_block_exists(blockhash);

                entries.push(DagEntry {
                    blockhash: *blockhash,
                    height,
                    validation_status: status,
                    chain,
                    parent,
                    uncles,
                    miner_bitcoin_address,
                    miner_address,
                    has_block_data,
                });
            }
            height += 1;
        }

        entries
    }
}

/// Entry representing a single share header at a height in the DAG.
///
/// Includes all blocks at that height regardless of chain status,
/// useful for debugging fork structure and missing block data.
#[derive(Clone, Debug, Serialize)]
pub struct DagEntry {
    pub blockhash: BlockHash,
    pub height: u32,
    /// Validation state only. Chain position is reported separately in `chain`.
    pub validation_status: String,
    pub chain: String,
    pub parent: BlockHash,
    pub uncles: Vec<BlockHash>,
    pub miner_bitcoin_address: String,
    /// Miner address, or `None` when the header could not be read.
    ///
    /// The witness program rather than the bech32m form: the store is network
    /// agnostic, so the API and CLI layers render it.
    #[serde(with = "p2poolv2_wallet::witness_program_codec::serde_hex_option")]
    pub miner_address: Option<WitnessProgram>,
    pub has_block_data: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::TestShareBlockBuilder;
    use crate::test_utils::make_test_share_program;
    use bitcoin::hashes::Hash;
    use p2poolv2_wallet::witness_program_codec::to_hex;
    use tempfile::tempdir;

    #[test]
    fn test_get_children() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // Create initial share (genesis)
        let share1 = TestShareBlockBuilder::new().build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&share1, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Create uncles for share2
        let uncle1_share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(100)
            .build();

        let uncle2_share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(200)
            .build();

        // Create share2 with uncles
        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .uncles(vec![uncle1_share2.block_hash(), uncle2_share2.block_hash()])
            .build();

        // Create share3
        let share3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share2.block_hash().to_string())
            .build();

        // Add all shares to store with valid metadata
        store.store_with_valid_metadata(&uncle1_share2);
        store.store_with_valid_metadata(&uncle2_share2);
        store.store_with_valid_metadata(&share2);
        // Uncle block index updates are handled by organise_header, not
        // store_with_valid_metadata. Manually register uncle->nephew entries here
        // since this test exercises the block index directly.
        let mut batch = Store::get_write_batch();
        for uncle_blockhash in &share2.header.uncles {
            store
                .update_block_index(uncle_blockhash, &share2.block_hash(), &mut batch)
                .unwrap();
        }
        store.commit_batch(batch).unwrap();

        store.store_with_valid_metadata(&share3);

        // Verify children of share1
        let children_share1 = store
            .get_children_blockhashes(&share1.block_hash())
            .unwrap()
            .unwrap();
        assert_eq!(children_share1.len(), 3);
        assert!(children_share1.contains(&share2.block_hash()));
        assert!(children_share1.contains(&uncle1_share2.block_hash()));
        assert!(children_share1.contains(&uncle2_share2.block_hash()));

        // Verify children of share2
        let children_share2 = store
            .get_children_blockhashes(&share2.block_hash())
            .unwrap()
            .unwrap();
        assert_eq!(children_share2.len(), 1);
        assert!(children_share2.contains(&share3.block_hash()));

        // Verify children of share3
        let children_share3 = store
            .get_children_blockhashes(&share3.block_hash())
            .unwrap();
        assert!(children_share3.is_none());

        // Verify children of uncle1_share2
        let children_uncle1_share2 = store
            .get_children_blockhashes(&uncle1_share2.block_hash())
            .unwrap()
            .unwrap();
        assert!(children_uncle1_share2.contains(&share2.block_hash()));

        // Verify children of uncle2_share2
        let children_uncle2_share2 = store
            .get_children_blockhashes(&uncle2_share2.block_hash())
            .unwrap()
            .unwrap();
        assert!(children_uncle2_share2.contains(&share2.block_hash()));
    }

    #[test]
    fn test_get_descendants() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // Create initial share (genesis)
        let share1 = TestShareBlockBuilder::new().build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&share1, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Create uncles for share2
        let uncle1_share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(100)
            .build();

        let uncle2_share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(200)
            .build();

        // Create share2 with uncles
        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .uncles(vec![uncle1_share2.block_hash(), uncle2_share2.block_hash()])
            .build();

        // Create share3
        let share3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share2.block_hash().to_string())
            .build();

        // Add all shares to store with valid metadata
        store.store_with_valid_metadata(&uncle1_share2);
        store.store_with_valid_metadata(&uncle2_share2);
        store.store_with_valid_metadata(&share2);
        store.store_with_valid_metadata(&share3);

        // Verify descendants of share1
        let descendants_share1 = store
            .get_descendants(share1.block_hash(), &share3.block_hash(), 10)
            .unwrap();
        assert_eq!(descendants_share1.len(), 4);
        assert!(descendants_share1.contains(&share2.header));
        assert!(descendants_share1.contains(&share3.header));
        assert!(descendants_share1.contains(&uncle1_share2.header));
        assert!(descendants_share1.contains(&uncle2_share2.header));

        // Verify descendants of share2
        let descendants_share2 = store
            .get_descendants(share2.block_hash(), &share3.block_hash(), 10)
            .unwrap();
        assert_eq!(descendants_share2.len(), 1);
        assert_eq!(descendants_share2[0], share3.header);

        // Verify no descendants for share3
        let descendants_share3 = store
            .get_descendants(share3.block_hash(), &share3.block_hash(), 10)
            .unwrap();
        assert!(descendants_share3.is_empty());

        // Verify descendants with limit
        let descendants_with_limit = store
            .get_descendants(share1.block_hash(), &share3.block_hash(), 1)
            .unwrap();
        assert_eq!(descendants_with_limit.len(), 1);
        assert_eq!(descendants_with_limit[0], uncle1_share2.header);

        // Verify descendants with stop blockhash
        let descendants_with_limit = store
            .get_descendants(share1.block_hash(), &share2.block_hash(), 10)
            .unwrap();
        assert_eq!(descendants_with_limit.len(), 3);
        assert!(descendants_with_limit.contains(&share2.header));
        assert!(descendants_with_limit.contains(&uncle1_share2.header));
        assert!(descendants_with_limit.contains(&uncle2_share2.header));
    }

    #[test_log::test]
    fn test_get_headers_for_block_locator_should_find_matching_blocks() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let num_blockhashes = 5;
        let mut hashes: Vec<BlockHash> = vec![];
        let mut blocks = Vec::with_capacity(num_blockhashes);
        let mut prev_blockhash = BlockHash::all_zeros();

        for nonce in 0..num_blockhashes {
            let block = TestShareBlockBuilder::new()
                .prev_share_blockhash(prev_blockhash.to_string())
                .nonce(nonce as u32)
                .build();
            prev_blockhash = block.block_hash();
            hashes.push(prev_blockhash);
            blocks.push(block);
        }

        // Setup genesis (height 0) and push remaining blocks to confirmed chain
        // so height-to-blockhash mapping is created by organise_header.
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&blocks[0], &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        for block in &blocks[1..] {
            store.push_to_confirmed_chain(block).unwrap();
        }

        let stop_block = store.get_blockhashes_for_height(2)[0];
        let locator = store.get_blockhashes_for_height(0);

        // Call handle_getblocks
        let result = store
            .get_headers_for_locator(locator.as_slice(), &stop_block, 10)
            .unwrap();

        assert_eq!(result.len(), 2);
        assert_eq!(result[0].block_hash(), hashes[1]);
        assert_eq!(result[1].block_hash(), hashes[2]);
    }

    #[test]
    fn test_get_headers_for_block_locator_stop_block_not_found() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let num_blockhashes = 3;
        let mut blocks = Vec::with_capacity(num_blockhashes);
        let mut prev_blockhash = BlockHash::all_zeros();

        for nonce in 0..num_blockhashes {
            let block = TestShareBlockBuilder::new()
                .prev_share_blockhash(prev_blockhash.to_string())
                .nonce(nonce as u32)
                .build();
            prev_blockhash = block.block_hash();
            blocks.push(block);
        }

        // Setup genesis and push remaining to confirmed chain
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&blocks[0], &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        for block in &blocks[1..] {
            store.push_to_confirmed_chain(block).unwrap();
        }

        let locator = vec![blocks[0].block_hash()];

        // Use a stop block hash that doesn't exist in our chain
        let non_existent_stop_block =
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                .parse::<BlockHash>()
                .unwrap();

        // Call get_headers_for_locator with non-existent stop block
        let result = store
            .get_headers_for_locator(&locator, &non_existent_stop_block, 10)
            .unwrap();
        assert_eq!(result.len(), 2);
        // start block not in response
        assert_eq!(result[0], blocks[1].header);
        assert_eq!(result[1], blocks[2].header);
    }

    #[test]
    fn test_get_blockhashes_for_block_locator_should_find_matching_blocks() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let mut block_hashes = Vec::new();
        let mut blocks = Vec::new();

        let num_blockhashes = 5;

        let mut prev_blockhash = BlockHash::all_zeros();

        for nonce in 0..num_blockhashes {
            let block = TestShareBlockBuilder::new()
                .prev_share_blockhash(prev_blockhash.to_string())
                .nonce(nonce)
                .build();
            let blockhash = block.block_hash();
            block_hashes.push(blockhash);
            blocks.push(block);
            prev_blockhash = blockhash;
        }

        // Setup genesis (height 0) and push remaining blocks to confirmed chain
        // so height-to-blockhash mapping is created by organise_header.
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&blocks[0], &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        for block in &blocks[1..] {
            store.push_to_confirmed_chain(block).unwrap();
        }

        let stop_block = store.get_blockhashes_for_height(2)[0];

        let locator = store.get_blockhashes_for_height(0);

        // Call handle_getblocks
        let result = store
            .get_blockhashes_for_locator(locator.as_slice(), &stop_block, 10)
            .unwrap();

        assert_eq!(result.len(), 2);
        assert_eq!(result[0], block_hashes[1]);
        assert_eq!(result[1], block_hashes[2]);
    }

    /// Test that get_descendant_blockhashes gets all descendants from
    /// height index and includes uncle blockhashes before the nephew
    /// that references them.
    ///
    /// Chain:
    ///   genesis(h:0) -> share_a(h:1) -> share_b(h:2, uncles=[uncle1])
    ///                \-> uncle1(h:1)
    ///
    /// uncle1 is a child of genesis (same height as share_a) that lost
    /// the candidate race. share_b at h:2 references uncle1 as an uncle.
    #[test]
    fn test_get_descendant_blockhashes_returns_confirmed_and_uncles() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // uncle1: child of genesis, same height as share_a, not confirmed
        let uncle1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(100)
            .build();
        store.store_with_valid_metadata(&uncle1);

        let share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .work(2)
            .nonce(1)
            .build();
        store.push_to_confirmed_chain(&share_a).unwrap();

        let share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_a.block_hash().to_string())
            .uncles(vec![uncle1.block_hash()])
            .nonce(2)
            .build();
        store.push_to_confirmed_chain(&share_b).unwrap();

        // Descendants from genesis: h:1 (share_a, uncle1 lex sorted), h:2 (share_b)
        let descendants = store
            .get_descendant_blockhashes(&genesis.block_hash(), &BlockHash::all_zeros(), 10)
            .unwrap();
        let mut height_1 = vec![share_a.block_hash(), uncle1.block_hash()];
        height_1.sort();
        let mut expected = height_1.clone();
        expected.push(share_b.block_hash());
        assert_eq!(descendants, expected);

        // Descendants from share_a (h:1): with MAX_UNCLES_DEPTH overlap,
        // starts at max(1-3,0)+1 = h:1. Includes h:1 (share_a, uncle1)
        // and h:2 (share_b).
        let descendants = store
            .get_descendant_blockhashes(&share_a.block_hash(), &BlockHash::all_zeros(), 10)
            .unwrap();
        assert_eq!(descendants, expected);

        // Test with limit: limit=2 completes h:1 (2 blocks) then stops
        let descendants = store
            .get_descendant_blockhashes(&genesis.block_hash(), &BlockHash::all_zeros(), 2)
            .unwrap();
        assert_eq!(descendants, height_1);

        // Test with stop_blockhash: stop hash at h:1, completes h:1
        let descendants = store
            .get_descendant_blockhashes(&genesis.block_hash(), &share_a.block_hash(), 10)
            .unwrap();
        assert_eq!(descendants, height_1);
    }

    /// Uncle-of-uncle test with valid ancestor relationships.
    /// Height-based walk includes all blocks at each height.
    ///
    /// Chain:
    ///   genesis(h:0) -> A(h:1) -> B(h:2) -> C(h:3, uncles=[uncle1])
    ///                \-> uncle2(h:1)
    ///                    A(h:1) -> uncle1(h:2, uncles=[uncle2])
    ///
    /// uncle1 at h:2 is uncle of C at h:3 (ancestor height).
    /// uncle2 at h:1 is uncle of uncle1 at h:2 (ancestor height).
    #[test]
    fn test_get_descendant_blockhashes_chases_uncle_of_uncle() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // A: confirmed at h:1
        let share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .work(2)
            .nonce(1)
            .build();
        store.push_to_confirmed_chain(&share_a).unwrap();

        // uncle2: child of genesis at h:1, no uncles
        let uncle2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(200)
            .build();
        store.store_with_valid_metadata(&uncle2);

        // B: confirmed at h:2
        let share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_a.block_hash().to_string())
            .work(2)
            .nonce(2)
            .build();
        store.push_to_confirmed_chain(&share_b).unwrap();

        // uncle1: child of A at h:2, references uncle2 at h:1 as uncle
        let uncle1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_a.block_hash().to_string())
            .uncles(vec![uncle2.block_hash()])
            .nonce(100)
            .build();
        store.store_with_valid_metadata(&uncle1);

        // C: confirmed at h:3, references uncle1 at h:2 as uncle
        let share_c = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_b.block_hash().to_string())
            .uncles(vec![uncle1.block_hash()])
            .work(2)
            .nonce(3)
            .build();
        store.push_to_confirmed_chain(&share_c).unwrap();

        let descendants = store
            .get_descendant_blockhashes(&genesis.block_hash(), &BlockHash::all_zeros(), 10)
            .unwrap();

        // h:1 has share_a, uncle2; h:2 has share_b, uncle1; h:3 has share_c
        let mut expected: Vec<BlockHash> = Vec::new();
        let mut height_1 = vec![share_a.block_hash(), uncle2.block_hash()];
        height_1.sort();
        expected.extend(height_1);
        let mut height_2 = vec![share_b.block_hash(), uncle1.block_hash()];
        height_2.sort();
        expected.extend(height_2);
        expected.push(share_c.block_hash());
        assert_eq!(descendants, expected);
    }

    /// Long chain test: locator match deep in the chain. Height-based
    /// walk starts at locator_height - MAX_UNCLES_DEPTH + 1 and
    /// includes all blocks at each height up to top confirmed. The
    /// overlap ensures fork block parents near the boundary are
    /// included.
    ///
    /// Chain:
    ///   genesis(h:0) -> h:1 -> ... -> h:5 -> h:6 -> ... -> h:8 -> h:9(uncles=[uncle]) -> h:10
    ///                                      \-> uncle(h:6, parent=h:5)
    ///
    /// Locator at h:8. Walk starts at max(8-3,0)+1 = h:6. Uncle at
    /// h:6 is included in the overlap.
    #[test]
    fn test_get_descendant_blockhashes_long_chain_starts_at_uncle_depth() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Build h:1 through h:8 without uncle references
        let mut chain: Vec<ShareBlock> = Vec::with_capacity(10);
        let mut prev_hash = genesis.block_hash().to_string();
        for nonce in 1..=8u32 {
            let block = TestShareBlockBuilder::new()
                .prev_share_blockhash(prev_hash)
                .work(2)
                .nonce(nonce)
                .build();
            store.push_to_confirmed_chain(&block).unwrap();
            prev_hash = block.block_hash().to_string();
            chain.push(block);
        }

        // Uncle at h:6 (parent is chain[4] at h:5) -- deepest possible
        // uncle reachable from h:8 anchor (parent at h:8 - 3 = h:5)
        let uncle = TestShareBlockBuilder::new()
            .prev_share_blockhash(chain[4].block_hash().to_string())
            .nonce(200)
            .build();
        store.store_with_valid_metadata(&uncle);

        // h:9 references the uncle
        let block_h9 = TestShareBlockBuilder::new()
            .prev_share_blockhash(chain[7].block_hash().to_string())
            .uncles(vec![uncle.block_hash()])
            .work(2)
            .nonce(9)
            .build();
        store.push_to_confirmed_chain(&block_h9).unwrap();
        chain.push(block_h9);

        // h:10
        let block_h10 = TestShareBlockBuilder::new()
            .prev_share_blockhash(chain[8].block_hash().to_string())
            .work(2)
            .nonce(10)
            .build();
        store.push_to_confirmed_chain(&block_h10).unwrap();
        chain.push(block_h10);

        // Locator at h:8 (chain[7]). With MAX_UNCLES_DEPTH=3 overlap,
        // walk starts at max(8-3,0)+1 = h:6. Includes h:6 (chain[5] +
        // uncle), h:7 (chain[6]), h:8 (chain[7]), h:9 (chain[8]),
        // h:10 (chain[9]).
        let locator_block = &chain[7];
        let descendants = store
            .get_descendant_blockhashes(&locator_block.block_hash(), &BlockHash::all_zeros(), 100)
            .unwrap();

        let mut expected: Vec<BlockHash> = Vec::new();
        // h:6: chain[5] + uncle
        let mut height_6 = vec![chain[5].block_hash(), uncle.block_hash()];
        height_6.sort();
        expected.extend(height_6);
        // h:7, h:8, h:9, h:10
        expected.push(chain[6].block_hash());
        expected.push(chain[7].block_hash());
        expected.push(chain[8].block_hash());
        expected.push(chain[9].block_hash());
        assert_eq!(descendants, expected);
    }

    /// A parallel fork chain runs alongside the confirmed chain.
    /// Height-based walking includes all blocks at each height, so
    /// fork blocks appear naturally without chasing uncle references.
    ///
    /// DAG structure:
    ///
    /// Confirmed: genesis -> C1(h:1) -> C2(h:2) -> C3(h:3) -> C4(h:4) -> C5(h:5)
    /// Fork:                 C1(h:1) -> F2(h:2) -> F3(h:3) -> F4(h:4) -> F5(h:5)
    /// Fork2:                                       F3(h:3) -> G4(h:4) -> G5(h:5)
    ///
    /// All blocks at each height are included: confirmed, fork, and
    /// fork2 blocks all appear in the response sorted lexicographically
    /// within each height.
    #[test]
    fn test_get_descendant_blockhashes_includes_fork_chain_ancestry() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Confirmed chain: genesis -> C1 -> C2 -> C3 -> C4 -> C5
        let confirmed_1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .work(2)
            .nonce(10)
            .build();
        store.push_to_confirmed_chain(&confirmed_1).unwrap();

        let confirmed_2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_1.block_hash().to_string())
            .work(2)
            .nonce(20)
            .build();
        store.push_to_confirmed_chain(&confirmed_2).unwrap();

        let confirmed_3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_2.block_hash().to_string())
            .work(2)
            .nonce(30)
            .build();
        store.push_to_confirmed_chain(&confirmed_3).unwrap();

        let confirmed_4 = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_3.block_hash().to_string())
            .work(2)
            .nonce(40)
            .build();
        store.push_to_confirmed_chain(&confirmed_4).unwrap();

        // Fork chain: C1 -> F2 -> F3 -> F4 -> F5
        let fork_2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_1.block_hash().to_string())
            .nonce(200)
            .build();
        store.store_with_valid_metadata(&fork_2);

        let fork_3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork_2.block_hash().to_string())
            .uncles(vec![confirmed_2.block_hash()])
            .nonce(300)
            .build();
        store.store_with_valid_metadata(&fork_3);

        let fork_4 = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork_3.block_hash().to_string())
            .nonce(400)
            .build();
        store.store_with_valid_metadata(&fork_4);

        let fork_5 = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork_4.block_hash().to_string())
            .uncles(vec![confirmed_4.block_hash()])
            .nonce(500)
            .build();
        store.store_with_valid_metadata(&fork_5);

        // Second fork chain from F3: F3 -> G4 -> G5 (unreferenced)
        let fork2_4 = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork_3.block_hash().to_string())
            .nonce(410)
            .build();
        store.store_with_valid_metadata(&fork2_4);

        let fork2_5 = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork2_4.block_hash().to_string())
            .nonce(510)
            .build();
        store.store_with_valid_metadata(&fork2_5);

        // C5 references F2 as uncle, pulling the fork into the DAG
        let confirmed_5 = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_4.block_hash().to_string())
            .uncles(vec![fork_2.block_hash()])
            .work(2)
            .nonce(50)
            .build();
        store.push_to_confirmed_chain(&confirmed_5).unwrap();

        let descendants = store
            .get_descendant_blockhashes(&genesis.block_hash(), &BlockHash::all_zeros(), 100)
            .unwrap();

        // Build expected: all blocks per height, lex sorted within height
        let mut expected: Vec<BlockHash> = Vec::new();
        // h:1
        let mut height_1 = vec![confirmed_1.block_hash()];
        height_1.sort();
        expected.extend(height_1);
        // h:2
        let mut height_2 = vec![confirmed_2.block_hash(), fork_2.block_hash()];
        height_2.sort();
        expected.extend(height_2);
        // h:3
        let mut height_3 = vec![confirmed_3.block_hash(), fork_3.block_hash()];
        height_3.sort();
        expected.extend(height_3);
        // h:4
        let mut height_4 = vec![
            confirmed_4.block_hash(),
            fork_4.block_hash(),
            fork2_4.block_hash(),
        ];
        height_4.sort();
        expected.extend(height_4);
        // h:5
        let mut height_5 = vec![
            confirmed_5.block_hash(),
            fork_5.block_hash(),
            fork2_5.block_hash(),
        ];
        height_5.sort();
        expected.extend(height_5);

        assert_eq!(descendants, expected);
    }

    /// Same DAG as the previous test but F5 also references G4 as
    /// uncle. With height-based walking all blocks appear regardless
    /// of uncle references.
    ///
    /// Confirmed: genesis -> C1(h:1) -> C2(h:2) -> C3(h:3) -> C4(h:4) -> C5(h:5)
    /// Fork:                 C1(h:1) -> F2(h:2) -> F3(h:3) -> F4(h:4) -> F5(h:5)
    /// Fork2:                                       F3(h:3) -> G4(h:4) -> G5(h:5)
    #[test]
    fn test_get_descendant_blockhashes_includes_fork_uncle_of_fork() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Confirmed chain: genesis -> C1 -> C2 -> C3 -> C4 -> C5
        let confirmed_1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .work(2)
            .nonce(10)
            .build();
        store.push_to_confirmed_chain(&confirmed_1).unwrap();

        let confirmed_2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_1.block_hash().to_string())
            .work(2)
            .nonce(20)
            .build();
        store.push_to_confirmed_chain(&confirmed_2).unwrap();

        let confirmed_3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_2.block_hash().to_string())
            .work(2)
            .nonce(30)
            .build();
        store.push_to_confirmed_chain(&confirmed_3).unwrap();

        let confirmed_4 = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_3.block_hash().to_string())
            .work(2)
            .nonce(40)
            .build();
        store.push_to_confirmed_chain(&confirmed_4).unwrap();

        // Fork chain: C1 -> F2 -> F3 -> F4 -> F5
        let fork_2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_1.block_hash().to_string())
            .nonce(200)
            .build();
        store.store_with_valid_metadata(&fork_2);

        let fork_3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork_2.block_hash().to_string())
            .uncles(vec![confirmed_2.block_hash()])
            .nonce(300)
            .build();
        store.store_with_valid_metadata(&fork_3);

        let fork_4 = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork_3.block_hash().to_string())
            .nonce(400)
            .build();
        store.store_with_valid_metadata(&fork_4);

        // Second fork from F3: F3 -> G4 -> G5
        let fork2_4 = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork_3.block_hash().to_string())
            .nonce(410)
            .build();
        store.store_with_valid_metadata(&fork2_4);

        let fork2_5 = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork2_4.block_hash().to_string())
            .nonce(510)
            .build();
        store.store_with_valid_metadata(&fork2_5);

        // F5 references both C4 and G4 as uncles
        let fork_5 = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork_4.block_hash().to_string())
            .uncles(vec![confirmed_4.block_hash(), fork2_4.block_hash()])
            .nonce(500)
            .build();
        store.store_with_valid_metadata(&fork_5);

        // C5 references F2 as uncle
        let confirmed_5 = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_4.block_hash().to_string())
            .uncles(vec![fork_2.block_hash()])
            .work(2)
            .nonce(50)
            .build();
        store.push_to_confirmed_chain(&confirmed_5).unwrap();

        let descendants = store
            .get_descendant_blockhashes(&genesis.block_hash(), &BlockHash::all_zeros(), 100)
            .unwrap();

        // Confirmed chain
        assert!(
            descendants.contains(&confirmed_1.block_hash()),
            "C1 missing"
        );
        assert!(
            descendants.contains(&confirmed_2.block_hash()),
            "C2 missing"
        );
        assert!(
            descendants.contains(&confirmed_3.block_hash()),
            "C3 missing"
        );
        assert!(
            descendants.contains(&confirmed_4.block_hash()),
            "C4 missing"
        );
        assert!(
            descendants.contains(&confirmed_5.block_hash()),
            "C5 missing"
        );

        // All fork blocks included via height-based walk
        assert!(descendants.contains(&fork_2.block_hash()), "F2 missing");
        assert!(descendants.contains(&fork_3.block_hash()), "F3 missing");
        assert!(descendants.contains(&fork_4.block_hash()), "F4 missing");
        assert!(descendants.contains(&fork_5.block_hash()), "F5 missing");
        assert!(descendants.contains(&fork2_4.block_hash()), "G4 missing");
        assert!(
            descendants.contains(&fork2_5.block_hash()),
            "G5 should appear (height-based walk includes all blocks at each height)"
        );
    }

    /// Height-based walking includes all blocks at each height,
    /// covering fork blocks that the old reference-chasing approach
    /// missed.
    ///
    /// Confirmed: genesis -> C1(h:1) -> C2(h:2) -> C3(h:3) -> C4(h:4) -> C5(h:5) -> C6(h:6) -> C7(h:7)
    /// Fork:                 C1(h:1) -> F2(h:2) -> F3(h:3) -> F4(h:4) -> F5(h:5)
    /// Fork2:                                       F3(h:3) -> G4(h:4) -> G5(h:5)
    /// Uncle:                                                              U6(h:6)
    #[test]
    fn test_get_descendant_blockhashes_chases_uncle_parent_chain() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Confirmed chain: genesis -> C1 -> C2 -> C3 -> C4 -> C5 -> C6
        let confirmed_1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .work(2)
            .nonce(10)
            .build();
        store.push_to_confirmed_chain(&confirmed_1).unwrap();

        let confirmed_2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_1.block_hash().to_string())
            .work(2)
            .nonce(20)
            .build();
        store.push_to_confirmed_chain(&confirmed_2).unwrap();

        let confirmed_3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_2.block_hash().to_string())
            .work(2)
            .nonce(30)
            .build();
        store.push_to_confirmed_chain(&confirmed_3).unwrap();

        let confirmed_4 = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_3.block_hash().to_string())
            .work(2)
            .nonce(40)
            .build();
        store.push_to_confirmed_chain(&confirmed_4).unwrap();

        // Fork chain: C1 -> F2 -> F3 -> F4 -> F5
        let fork_2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_1.block_hash().to_string())
            .nonce(200)
            .build();
        store.store_with_valid_metadata(&fork_2);

        let fork_3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork_2.block_hash().to_string())
            .nonce(300)
            .build();
        store.store_with_valid_metadata(&fork_3);

        let fork_4 = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork_3.block_hash().to_string())
            .nonce(400)
            .build();
        store.store_with_valid_metadata(&fork_4);

        let fork_5 = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork_4.block_hash().to_string())
            .nonce(500)
            .build();
        store.store_with_valid_metadata(&fork_5);

        // Second fork from F3: F3 -> G4 -> G5 (unreferenced)
        let fork2_4 = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork_3.block_hash().to_string())
            .nonce(410)
            .build();
        store.store_with_valid_metadata(&fork2_4);

        let fork2_5 = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork2_4.block_hash().to_string())
            .nonce(510)
            .build();
        store.store_with_valid_metadata(&fork2_5);

        // C5 references F2 (fork base) as uncle
        let confirmed_5 = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_4.block_hash().to_string())
            .uncles(vec![fork_2.block_hash()])
            .work(2)
            .nonce(50)
            .build();
        store.push_to_confirmed_chain(&confirmed_5).unwrap();

        let confirmed_6 = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_5.block_hash().to_string())
            .work(2)
            .nonce(60)
            .build();
        store.push_to_confirmed_chain(&confirmed_6).unwrap();

        // U6: uncle at h:6 that references F5 (fork tip) as its uncle
        let uncle_6 = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_5.block_hash().to_string())
            .uncles(vec![fork_5.block_hash()])
            .nonce(600)
            .build();
        store.store_with_valid_metadata(&uncle_6);

        // C7 references U6 as uncle
        let confirmed_7 = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_6.block_hash().to_string())
            .uncles(vec![uncle_6.block_hash()])
            .work(2)
            .nonce(70)
            .build();
        store.push_to_confirmed_chain(&confirmed_7).unwrap();

        let descendants = store
            .get_descendant_blockhashes(&genesis.block_hash(), &BlockHash::all_zeros(), 100)
            .unwrap();

        let mut expected: Vec<BlockHash> = Vec::new();
        // h:1
        expected.push(confirmed_1.block_hash());
        // h:2
        let mut height_2 = vec![confirmed_2.block_hash(), fork_2.block_hash()];
        height_2.sort();
        expected.extend(height_2);
        // h:3
        let mut height_3 = vec![confirmed_3.block_hash(), fork_3.block_hash()];
        height_3.sort();
        expected.extend(height_3);
        // h:4
        let mut height_4 = vec![
            confirmed_4.block_hash(),
            fork_4.block_hash(),
            fork2_4.block_hash(),
        ];
        height_4.sort();
        expected.extend(height_4);
        // h:5
        let mut height_5 = vec![
            confirmed_5.block_hash(),
            fork_5.block_hash(),
            fork2_5.block_hash(),
        ];
        height_5.sort();
        expected.extend(height_5);
        // h:6
        let mut height_6 = vec![confirmed_6.block_hash(), uncle_6.block_hash()];
        height_6.sort();
        expected.extend(height_6);
        // h:7
        expected.push(confirmed_7.block_hash());

        assert_eq!(descendants, expected);
    }

    /// Same DAG as above but F5 also references G4 as uncle. With
    /// height-based walking all blocks appear regardless of uncle
    /// references.
    ///
    /// Confirmed: genesis -> C1 -> C2 -> C3 -> C4 -> C5 -> C6 -> C7
    /// Fork:                 C1 -> F2 -> F3 -> F4 -> F5
    /// Fork2:                            F3 -> G4 -> G5
    /// Uncle:                                          U6
    #[test]
    fn test_get_descendant_blockhashes_chases_uncle_parent_chain_with_fork_uncle() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Confirmed chain: genesis -> C1 -> C2 -> C3 -> C4
        let confirmed_1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .work(2)
            .nonce(10)
            .build();
        store.push_to_confirmed_chain(&confirmed_1).unwrap();

        let confirmed_2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_1.block_hash().to_string())
            .work(2)
            .nonce(20)
            .build();
        store.push_to_confirmed_chain(&confirmed_2).unwrap();

        let confirmed_3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_2.block_hash().to_string())
            .work(2)
            .nonce(30)
            .build();
        store.push_to_confirmed_chain(&confirmed_3).unwrap();

        let confirmed_4 = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_3.block_hash().to_string())
            .work(2)
            .nonce(40)
            .build();
        store.push_to_confirmed_chain(&confirmed_4).unwrap();

        // Fork chain: C1 -> F2 -> F3 -> F4
        let fork_2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_1.block_hash().to_string())
            .nonce(200)
            .build();
        store.store_with_valid_metadata(&fork_2);

        let fork_3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork_2.block_hash().to_string())
            .nonce(300)
            .build();
        store.store_with_valid_metadata(&fork_3);

        let fork_4 = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork_3.block_hash().to_string())
            .nonce(400)
            .build();
        store.store_with_valid_metadata(&fork_4);

        // Second fork from F3: F3 -> G4 -> G5
        let fork2_4 = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork_3.block_hash().to_string())
            .nonce(410)
            .build();
        store.store_with_valid_metadata(&fork2_4);

        let fork2_5 = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork2_4.block_hash().to_string())
            .nonce(510)
            .build();
        store.store_with_valid_metadata(&fork2_5);

        // F5 references G4 as uncle
        let fork_5 = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork_4.block_hash().to_string())
            .uncles(vec![fork2_4.block_hash()])
            .nonce(500)
            .build();
        store.store_with_valid_metadata(&fork_5);

        // C5 references F2 as uncle
        let confirmed_5 = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_4.block_hash().to_string())
            .uncles(vec![fork_2.block_hash()])
            .work(2)
            .nonce(50)
            .build();
        store.push_to_confirmed_chain(&confirmed_5).unwrap();

        let confirmed_6 = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_5.block_hash().to_string())
            .work(2)
            .nonce(60)
            .build();
        store.push_to_confirmed_chain(&confirmed_6).unwrap();

        // U6 references F5 as uncle
        let uncle_6 = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_5.block_hash().to_string())
            .uncles(vec![fork_5.block_hash()])
            .nonce(600)
            .build();
        store.store_with_valid_metadata(&uncle_6);

        // C7 references U6 as uncle
        let confirmed_7 = TestShareBlockBuilder::new()
            .prev_share_blockhash(confirmed_6.block_hash().to_string())
            .uncles(vec![uncle_6.block_hash()])
            .work(2)
            .nonce(70)
            .build();
        store.push_to_confirmed_chain(&confirmed_7).unwrap();

        let descendants = store
            .get_descendant_blockhashes(&genesis.block_hash(), &BlockHash::all_zeros(), 100)
            .unwrap();

        let mut expected: Vec<BlockHash> = Vec::new();
        // h:1
        expected.push(confirmed_1.block_hash());
        // h:2
        let mut height_2 = vec![confirmed_2.block_hash(), fork_2.block_hash()];
        height_2.sort();
        expected.extend(height_2);
        // h:3
        let mut height_3 = vec![confirmed_3.block_hash(), fork_3.block_hash()];
        height_3.sort();
        expected.extend(height_3);
        // h:4
        let mut height_4 = vec![
            confirmed_4.block_hash(),
            fork_4.block_hash(),
            fork2_4.block_hash(),
        ];
        height_4.sort();
        expected.extend(height_4);
        // h:5
        let mut height_5 = vec![
            confirmed_5.block_hash(),
            fork_5.block_hash(),
            fork2_5.block_hash(),
        ];
        height_5.sort();
        expected.extend(height_5);
        // h:6
        let mut height_6 = vec![confirmed_6.block_hash(), uncle_6.block_hash()];
        height_6.sort();
        expected.extend(height_6);
        // h:7
        expected.push(confirmed_7.block_hash());

        assert_eq!(descendants, expected);
    }

    #[test]
    fn test_find_chain_for_depth_linear_chain() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // Create a linear chain of 10 blocks
        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let mut prev_hash = genesis.block_hash();
        let mut blocks = vec![genesis.block_hash()];

        for i in 1..10 {
            let share = TestShareBlockBuilder::new()
                .prev_share_blockhash(prev_hash.to_string())
                .nonce(0xe9695791 + i)
                .build();

            store.store_with_valid_metadata(&share);

            blocks.push(share.block_hash());
            prev_hash = share.block_hash();
        }

        // Test finding chain from tip with depth 5
        let chain = store.get_dag_for_depth(&blocks[9], 5).unwrap();

        // Should return blocks 9, 8, 7, 6, 5 (from newest to oldest)
        assert_eq!(chain.len(), 5);
        assert_eq!(chain[0], blocks[9]);
        assert_eq!(chain[1], blocks[8]);
        assert_eq!(chain[2], blocks[7]);
        assert_eq!(chain[3], blocks[6]);
        assert_eq!(chain[4], blocks[5]);

        // Test finding chain with depth greater than chain length
        let chain = store.get_dag_for_depth(&blocks[5], 10).unwrap();

        // Should return blocks 5, 4, 3, 2, 1, 0 (6 blocks total)
        assert_eq!(chain.len(), 6);
        assert_eq!(chain[0], blocks[5]);
        assert_eq!(chain[5], blocks[0]);

        // Test finding chain from genesis
        let chain = store.get_dag_for_depth(&blocks[0], 5).unwrap();

        // Should return only genesis (height 0, depth 0)
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0], blocks[0]);
    }

    #[test]
    fn test_get_common_ancestor_linear_chain() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // Create a linear chain: genesis -> share1 -> share2 -> share3
        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.store_with_valid_metadata(&share1);

        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(0xe9695793)
            .build();
        store.store_with_valid_metadata(&share2);

        let share3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share2.block_hash().to_string())
            .nonce(0xe9695794)
            .build();
        store.store_with_valid_metadata(&share3);

        // Test common ancestor of share3 and share2
        let ancestor = store
            .get_common_ancestor(&share3.block_hash(), &share2.block_hash())
            .unwrap();
        assert_eq!(ancestor, Some(share2.block_hash()));

        // Test common ancestor of share3 and share1
        let ancestor = store
            .get_common_ancestor(&share3.block_hash(), &share1.block_hash())
            .unwrap();
        assert_eq!(ancestor, Some(share1.block_hash()));

        // Test common ancestor of share3 and genesis
        let ancestor = store
            .get_common_ancestor(&share3.block_hash(), &genesis.block_hash())
            .unwrap();
        assert_eq!(ancestor, Some(genesis.block_hash()));

        // Test common ancestor of share2 and share1
        let ancestor = store
            .get_common_ancestor(&share2.block_hash(), &share1.block_hash())
            .unwrap();
        assert_eq!(ancestor, Some(share1.block_hash()));
    }

    #[test]
    fn test_get_common_ancestor_with_fork() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // Create a chain with a fork:
        //        genesis
        //         /  \
        //    share1  uncle1
        //      |
        //    share2
        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.store_with_valid_metadata(&share1);

        let uncle1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695793)
            .build();
        store.store_with_valid_metadata(&uncle1);

        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(0xe9695794)
            .build();
        store.store_with_valid_metadata(&share2);

        // Test common ancestor of share2 and uncle1 (should be genesis)
        let ancestor = store
            .get_common_ancestor(&share2.block_hash(), &uncle1.block_hash())
            .unwrap();
        assert_eq!(ancestor, Some(genesis.block_hash()));

        // Test common ancestor of share1 and uncle1 (should be genesis)
        let ancestor = store
            .get_common_ancestor(&share1.block_hash(), &uncle1.block_hash())
            .unwrap();
        assert_eq!(ancestor, Some(genesis.block_hash()));

        // Test common ancestor of share2 and share1 (should be share1)
        let ancestor = store
            .get_common_ancestor(&share2.block_hash(), &share1.block_hash())
            .unwrap();
        assert_eq!(ancestor, Some(share1.block_hash()));
    }

    #[test]
    fn test_get_common_ancestor_no_common_within_depth() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // Create two separate chains (only for testing - wouldn't happen in real usage)
        let genesis1 = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&genesis1, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let genesis2 = TestShareBlockBuilder::new().nonce(0xe9695792).build();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&genesis2, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Test common ancestor of two different genesis blocks (should be None)
        let ancestor = store
            .get_common_ancestor(&genesis1.block_hash(), &genesis2.block_hash())
            .unwrap();
        assert_eq!(ancestor, None);
    }

    #[test]
    fn test_get_dag_for_depth_no_duplicates_with_uncle() {
        // This test verifies that get_dag_for_depth does not return duplicate blocks
        // when uncles and main chain blocks share a common parent.
        //
        // DAG structure:
        //       share1
        //      /      \
        //   uncle1    share2
        //              |
        //            share3 (uncles=[uncle1])
        //
        // uncle1 is a sibling of share2 (both have share1 as parent).
        // share3 references uncle1 as its uncle.
        // When traversing from share3, both share2's parent (share1) and
        // uncle1's parent (share1) point to the same block. Without visited
        // tracking, share1 would appear twice in the results.

        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // Create genesis
        let share1 = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&share1, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Create uncle1 - sibling of share2
        let uncle1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(100)
            .build();
        store.store_with_valid_metadata(&uncle1);

        // Create share2 - sibling of uncle1
        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .build();
        store.store_with_valid_metadata(&share2);

        // Create share3 with uncle1 as uncle (uncle1 is sibling of share3's parent)
        let share3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share2.block_hash().to_string())
            .uncles(vec![uncle1.block_hash()])
            .build();
        store.store_with_valid_metadata(&share3);

        // Get DAG from share3 with depth 10 (more than enough to include all blocks)
        let chain = store.get_dag_for_depth(&share3.block_hash(), 10).unwrap();

        // Verify no duplicates by checking that all blockhashes are unique
        let unique_hashes: HashSet<BlockHash> = chain.iter().cloned().collect();
        assert_eq!(
            chain.len(),
            unique_hashes.len(),
            "get_dag_for_depth returned duplicate blocks"
        );

        // Should contain exactly 4 unique blocks: share3, share2, uncle1, share1
        assert_eq!(chain.len(), 4);
        assert!(unique_hashes.contains(&share3.block_hash()));
        assert!(unique_hashes.contains(&share2.block_hash()));
        assert!(unique_hashes.contains(&uncle1.block_hash()));
        assert!(unique_hashes.contains(&share1.block_hash()));
    }

    #[test]
    fn test_get_dag_for_depth_no_duplicates_with_multiple_uncles() {
        // More complex test with multiple uncles
        //
        // DAG structure:
        //              share1
        //           /    |    \
        //      uncle1  uncle2  share2
        //                        |
        //                      share3 (uncles=[uncle1, uncle2])
        //
        // uncle1, uncle2, and share2 are all siblings (share1 as parent).
        // share3 references both uncle1 and uncle2 as uncles.
        // Without visited tracking, share1 would be added to the queue 3 times.

        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let share1 = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&share1, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let uncle1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(100)
            .build();
        store.store_with_valid_metadata(&uncle1);

        let uncle2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(200)
            .build();
        store.store_with_valid_metadata(&uncle2);

        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .build();
        store.store_with_valid_metadata(&share2);

        let share3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share2.block_hash().to_string())
            .uncles(vec![uncle1.block_hash(), uncle2.block_hash()])
            .build();
        store.store_with_valid_metadata(&share3);

        let chain = store.get_dag_for_depth(&share3.block_hash(), 10).unwrap();

        // Verify no duplicates
        let unique_hashes: HashSet<BlockHash> = chain.iter().cloned().collect();
        assert_eq!(
            chain.len(),
            unique_hashes.len(),
            "get_dag_for_depth returned duplicate blocks"
        );

        // Should contain exactly 5 unique blocks
        assert_eq!(chain.len(), 5);
        assert!(unique_hashes.contains(&share3.block_hash()));
        assert!(unique_hashes.contains(&share2.block_hash()));
        assert!(unique_hashes.contains(&uncle1.block_hash()));
        assert!(unique_hashes.contains(&uncle2.block_hash()));
        assert!(unique_hashes.contains(&share1.block_hash()));
    }

    #[test]
    fn test_get_dag_for_depth_no_duplicates_deep_uncle_chain() {
        // Test with uncles at multiple levels of the chain
        //
        // DAG structure:
        //       share1
        //      /      \
        //   uncle1    share2
        //            /      \
        //         uncle2    share3 (uncles=[uncle1])
        //                     |
        //                   share4 (uncles=[uncle2])
        //
        // This creates multiple opportunities for duplicate parent references.

        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let share1 = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&share1, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // uncle1 is sibling of share2
        let uncle1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(100)
            .build();
        store.store_with_valid_metadata(&uncle1);

        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .build();
        store.store_with_valid_metadata(&share2);

        // uncle2 is sibling of share3
        let uncle2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share2.block_hash().to_string())
            .nonce(200)
            .build();
        store.store_with_valid_metadata(&uncle2);

        // share3 has uncle1 as uncle (sibling of its parent share2)
        let share3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share2.block_hash().to_string())
            .uncles(vec![uncle1.block_hash()])
            .build();
        store.store_with_valid_metadata(&share3);

        // share4 has uncle2 as uncle (sibling of its parent share3)
        let share4 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share3.block_hash().to_string())
            .uncles(vec![uncle2.block_hash()])
            .build();
        store.store_with_valid_metadata(&share4);

        let chain = store.get_dag_for_depth(&share4.block_hash(), 10).unwrap();

        // Verify no duplicates
        let unique_hashes: HashSet<BlockHash> = chain.iter().cloned().collect();
        assert_eq!(
            chain.len(),
            unique_hashes.len(),
            "get_dag_for_depth returned duplicate blocks"
        );

        // Should contain exactly 6 unique blocks
        assert_eq!(chain.len(), 6);
        assert!(unique_hashes.contains(&share4.block_hash()));
        assert!(unique_hashes.contains(&share3.block_hash()));
        assert!(unique_hashes.contains(&share2.block_hash()));
        assert!(unique_hashes.contains(&share1.block_hash()));
        assert!(unique_hashes.contains(&uncle1.block_hash()));
        assert!(unique_hashes.contains(&uncle2.block_hash()));
    }

    #[test]
    fn test_get_dag_for_depth_uncles_do_not_count_toward_depth() {
        // This test verifies that uncles do not count toward the main chain depth.
        // With depth=2, we should get 2 main chain blocks plus all their uncles.
        //
        // DAG structure:
        //       share1
        //      /      \
        //   uncle1    share2
        //              |
        //            share3 (uncles=[uncle1])
        //
        // With depth=2 starting from share3:
        // - Main chain blocks: share3, share2 (2 blocks = depth)
        // - Uncles: uncle1 (referenced by share3)
        // Result should be [share3, share2, uncle1] - NOT missing share2 due to uncle

        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let share1 = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&share1, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let uncle1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(100)
            .build();
        store.store_with_valid_metadata(&uncle1);

        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .build();
        store.store_with_valid_metadata(&share2);

        let share3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share2.block_hash().to_string())
            .uncles(vec![uncle1.block_hash()])
            .build();
        store.store_with_valid_metadata(&share3);

        // With depth=2, we should get exactly 2 main chain blocks + uncles
        let chain = store.get_dag_for_depth(&share3.block_hash(), 2).unwrap();

        let chain_hashes: HashSet<BlockHash> = chain.iter().cloned().collect();

        // Must include both main chain blocks (share3 and share2)
        assert!(
            chain_hashes.contains(&share3.block_hash()),
            "share3 should be in result"
        );
        assert!(
            chain_hashes.contains(&share2.block_hash()),
            "share2 should be in result - uncle should not consume depth"
        );

        // Must include the uncle
        assert!(
            chain_hashes.contains(&uncle1.block_hash()),
            "uncle1 should be in result"
        );

        // Should NOT include share1 (beyond depth=2)
        assert!(
            !chain_hashes.contains(&share1.block_hash()),
            "share1 should NOT be in result - beyond depth"
        );

        // Total: 3 blocks (2 main chain + 1 uncle)
        assert_eq!(chain.len(), 3);
    }

    #[test]
    fn test_get_dag_for_depth_multiple_uncles_do_not_affect_main_chain_depth() {
        // Test that even with many uncles, we still get the correct number of main chain blocks.
        //
        // DAG structure:
        //              share1
        //           /    |    \
        //      uncle1  uncle2  share2
        //                        |
        //                      share3 (uncles=[uncle1, uncle2])
        //                        |
        //                      share4
        //
        // With depth=2 starting from share4:
        // - Main chain: share4, share3
        // - Uncles of share3: uncle1, uncle2
        // Result: [share4, share3, uncle1, uncle2]

        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let share1 = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&share1, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let uncle1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(100)
            .build();
        store.store_with_valid_metadata(&uncle1);

        let uncle2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(200)
            .build();
        store.store_with_valid_metadata(&uncle2);

        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .build();
        store.store_with_valid_metadata(&share2);

        let share3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share2.block_hash().to_string())
            .uncles(vec![uncle1.block_hash(), uncle2.block_hash()])
            .build();
        store.store_with_valid_metadata(&share3);

        let share4 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share3.block_hash().to_string())
            .build();
        store.store_with_valid_metadata(&share4);

        // With depth=2, we should get share4, share3 (main chain) + uncle1, uncle2
        let chain = store.get_dag_for_depth(&share4.block_hash(), 2).unwrap();

        let chain_hashes: HashSet<BlockHash> = chain.iter().cloned().collect();

        // Main chain blocks
        assert!(chain_hashes.contains(&share4.block_hash()));
        assert!(chain_hashes.contains(&share3.block_hash()));

        // Uncles of share3
        assert!(chain_hashes.contains(&uncle1.block_hash()));
        assert!(chain_hashes.contains(&uncle2.block_hash()));

        // Should NOT include share2 or share1 (beyond depth)
        assert!(!chain_hashes.contains(&share2.block_hash()));
        assert!(!chain_hashes.contains(&share1.block_hash()));

        // Total: 4 blocks (2 main chain + 2 uncles)
        assert_eq!(chain.len(), 4);
    }

    #[test]
    fn test_get_dag_for_depth_uncles_at_multiple_levels() {
        // Test with uncles at each level of the main chain.
        //
        // DAG structure:
        //       share1
        //      /      \
        //   uncle1    share2
        //            /      \
        //         uncle2    share3 (uncles=[uncle1])
        //                     |
        //                   share4 (uncles=[uncle2])
        //
        // With depth=3 starting from share4:
        // - Main chain: share4, share3, share2 (3 blocks)
        // - Uncles: uncle2 (from share4), uncle1 (from share3)
        // Result: [share4, share3, share2, uncle2, uncle1]

        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let share1 = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&share1, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let uncle1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(100)
            .build();
        store.store_with_valid_metadata(&uncle1);

        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .build();
        store.store_with_valid_metadata(&share2);

        let uncle2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share2.block_hash().to_string())
            .nonce(200)
            .build();
        store.store_with_valid_metadata(&uncle2);

        let share3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share2.block_hash().to_string())
            .uncles(vec![uncle1.block_hash()])
            .build();
        store.store_with_valid_metadata(&share3);

        let share4 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share3.block_hash().to_string())
            .uncles(vec![uncle2.block_hash()])
            .build();
        store.store_with_valid_metadata(&share4);

        // With depth=3, we should get share4, share3, share2 (main chain) + uncle2, uncle1
        let chain = store.get_dag_for_depth(&share4.block_hash(), 3).unwrap();

        let chain_hashes: HashSet<BlockHash> = chain.iter().cloned().collect();

        // Main chain blocks (exactly 3)
        assert!(chain_hashes.contains(&share4.block_hash()));
        assert!(chain_hashes.contains(&share3.block_hash()));
        assert!(chain_hashes.contains(&share2.block_hash()));

        // Uncles from the processed main chain blocks
        assert!(chain_hashes.contains(&uncle1.block_hash())); // uncle of share3
        assert!(chain_hashes.contains(&uncle2.block_hash())); // uncle of share4

        // Should NOT include share1 (beyond depth)
        assert!(!chain_hashes.contains(&share1.block_hash()));

        // Total: 5 blocks (3 main chain + 2 uncles)
        assert_eq!(chain.len(), 5);
    }

    #[test]
    fn test_get_dag_for_depth_exact_depth_boundary() {
        // Test that depth is exact - we get exactly N main chain blocks.
        //
        // Chain: share1 -> share2 -> share3 -> share4 -> share5
        //
        // With depth=3 from share5: should get share5, share4, share3 (exactly 3)

        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let share1 = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&share1, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .build();
        store.store_with_valid_metadata(&share2);

        let share3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share2.block_hash().to_string())
            .build();
        store.store_with_valid_metadata(&share3);

        let share4 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share3.block_hash().to_string())
            .build();
        store.store_with_valid_metadata(&share4);

        let share5 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share4.block_hash().to_string())
            .build();
        store.store_with_valid_metadata(&share5);

        // With depth=3, should get exactly 3 main chain blocks
        let chain = store.get_dag_for_depth(&share5.block_hash(), 3).unwrap();

        assert_eq!(chain.len(), 3);
        assert_eq!(chain[0], share5.block_hash());
        assert_eq!(chain[1], share4.block_hash());
        assert_eq!(chain[2], share3.block_hash());

        // With depth=1, should get exactly 1 main chain block
        let chain = store.get_dag_for_depth(&share5.block_hash(), 1).unwrap();

        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0], share5.block_hash());
    }

    #[test]
    fn test_get_nephews_returns_none_for_unused_uncle() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let share = TestShareBlockBuilder::new().build();
        let mut batch = rocksdb::WriteBatch::default();
        store.add_share_block(&share, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // A share that has not been used as an uncle should return None
        assert!(store.get_nephews(&share.block_hash()).is_none());
    }

    #[test]
    fn test_get_nephews_returns_nephews_for_used_uncle() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let uncle = TestShareBlockBuilder::new().nonce(100).build();
        let nephew1 = TestShareBlockBuilder::new().nonce(200).build();
        let nephew2 = TestShareBlockBuilder::new().nonce(300).build();

        let mut batch = rocksdb::WriteBatch::default();
        store.add_share_block(&uncle, &mut batch).unwrap();
        store.add_share_block(&nephew1, &mut batch).unwrap();
        store.add_share_block(&nephew2, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Add uncle to uncles index with two nephews
        let mut batch = rocksdb::WriteBatch::default();
        store
            .add_to_uncles_index(&uncle.block_hash(), &nephew1.block_hash(), &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        let mut batch = rocksdb::WriteBatch::default();
        store
            .add_to_uncles_index(&uncle.block_hash(), &nephew2.block_hash(), &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        // Get nephews
        let nephews = store.get_nephews(&uncle.block_hash()).unwrap();
        assert_eq!(nephews.len(), 2);
        assert!(nephews.contains(&nephew1.block_hash()));
        assert!(nephews.contains(&nephew2.block_hash()));
    }

    #[test]
    fn test_find_uncles_returns_error_when_no_confirmed_chain() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let share = TestShareBlockBuilder::new().build();
        let mut batch = rocksdb::WriteBatch::default();
        store.add_share_block(&share, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // The share has no ancestors, so there are no uncle candidates.
        let result = store.find_uncles(&share.block_hash()).unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn test_find_uncles_returns_empty_when_no_uncles_available() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // Create a linear chain of confirmed blocks with no forks
        let share0 = TestShareBlockBuilder::new().nonce(0).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&share0, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(1)
            .build();
        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(2)
            .build();

        // Confirm all using push_to_confirmed_chain
        store.push_to_confirmed_chain(&share1).unwrap();
        store.push_to_confirmed_chain(&share2).unwrap();

        // No unconfirmed children exist, so find_uncles should return empty
        let uncles = store.find_uncles(&store.get_chain_tip().unwrap()).unwrap();
        assert!(uncles.is_empty());
    }

    #[test]
    fn test_find_uncles_finds_single_uncle() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // Build chain:
        //   share0 (confirmed)
        //   /    \
        // share1  uncle1 (not confirmed)
        // (confirmed)

        let share0 = TestShareBlockBuilder::new().nonce(0).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&share0, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(1)
            .build();
        let uncle1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(100)
            .build();

        // Store uncle with Valid metadata so find_uncles can read its metadata
        store.store_with_valid_metadata(&uncle1);

        // Confirm share1 using push_to_confirmed_chain
        store.push_to_confirmed_chain(&share1).unwrap();

        // find_uncles should find uncle1
        let uncles = store.find_uncles(&store.get_chain_tip().unwrap()).unwrap();
        assert_eq!(uncles.len(), 1);
        assert!(uncles.contains(&uncle1.block_hash()));
    }

    #[test]
    fn test_find_uncles_excludes_header_only_blocks_without_body() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // Build chain:
        //   share0 (confirmed)
        //   /    \
        // share1  uncle_no_body (header only, no block body)
        // (confirmed)

        let share0 = TestShareBlockBuilder::new().nonce(0).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&share0, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(1)
            .build();
        let uncle_no_body = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(100)
            .build();

        // Store uncle with header and metadata only, no block body.
        // Also write the parent->child block index so find_uncles
        // discovers it via get_children_blockhashes.
        store.create_valid_metadata_only(&uncle_no_body);
        let mut batch = Store::get_write_batch();
        store
            .update_block_index(
                &share0.block_hash(),
                &uncle_no_body.block_hash(),
                &mut batch,
            )
            .unwrap();
        store.commit_batch(batch).unwrap();
        assert!(!store.share_block_exists(&uncle_no_body.block_hash()));

        store.push_to_confirmed_chain(&share1).unwrap();

        // find_uncles should NOT include the header-only uncle
        let uncles = store.find_uncles(&store.get_chain_tip().unwrap()).unwrap();
        assert!(
            uncles.is_empty(),
            "Header-only uncle without block body should not be selected"
        );
    }

    #[test]
    fn test_find_uncles_finds_multiple_uncles_at_different_heights() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // Build chain:
        //   share0 (confirmed, height 0)
        //   /    \
        // share1  uncle0 (not confirmed, height 1)
        // (confirmed, height 1)
        //   |    \
        // share2  uncle1 (not confirmed, height 2)
        // (confirmed, height 2)
        //   |    \
        // share3  uncle2 (not confirmed, height 3)
        // (confirmed, height 3)

        let share0 = TestShareBlockBuilder::new().nonce(0).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&share0, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(1)
            .build();
        let uncle0 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(100)
            .build();
        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(2)
            .build();
        let uncle1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .work(2)
            .nonce(101)
            .build();
        let share3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share2.block_hash().to_string())
            .nonce(3)
            .build();
        let uncle2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share2.block_hash().to_string())
            .work(3)
            .nonce(102)
            .build();

        // Store uncles with Valid metadata before confirming their parent levels.
        // Uncle parents must have metadata for cumulative chain_work to be correct.
        store.store_with_valid_metadata(&uncle0);
        store.push_to_confirmed_chain(&share1).unwrap();

        store.store_with_valid_metadata(&uncle1);
        store.push_to_confirmed_chain(&share2).unwrap();

        store.store_with_valid_metadata(&uncle2);
        store.push_to_confirmed_chain(&share3).unwrap();

        // find_uncles should find uncle0, uncle1, uncle2
        // Sorted by chain_work descending: uncle2 (work=3), uncle1 (work=2), uncle0 (work=1)
        let uncles = store.find_uncles(&store.get_chain_tip().unwrap()).unwrap();
        assert_eq!(uncles.len(), 3);
        // Verify order - highest chain_work first
        assert_eq!(uncles[0], uncle2.block_hash());
        assert_eq!(uncles[1], uncle1.block_hash());
        assert_eq!(uncles[2], uncle0.block_hash());
    }

    #[test]
    fn test_find_uncles_excludes_uncles_beyond_depth_3() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // Build chain with 6 blocks (heights 0-5) and uncles at various depths
        // Uncle at height 1 will be beyond depth 3 when looking from height 5
        //
        // share0 (confirmed, height 0)
        //   |    \
        // share1  uncle_deep (height 1, beyond depth 3 from height 5)
        //   |
        // share2 (confirmed, height 2)
        //   |    \
        // share3  uncle_within (height 3, within depth 3 from height 5)
        //   |
        // share4 (confirmed, height 4)
        //   |
        // share5 (confirmed, height 5)

        let share0 = TestShareBlockBuilder::new().nonce(0).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&share0, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(1)
            .build();
        let uncle_deep = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(100)
            .build();
        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(2)
            .build();
        let share3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share2.block_hash().to_string())
            .nonce(3)
            .build();
        let uncle_within = TestShareBlockBuilder::new()
            .prev_share_blockhash(share2.block_hash().to_string())
            .nonce(101)
            .build();
        let share4 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share3.block_hash().to_string())
            .nonce(4)
            .build();
        let share5 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share4.block_hash().to_string())
            .nonce(5)
            .build();

        // Confirm main chain up to each uncle's parent before storing uncles
        store.push_to_confirmed_chain(&share1).unwrap();
        store.store_with_valid_metadata(&uncle_deep);
        store.push_to_confirmed_chain(&share2).unwrap();
        store.push_to_confirmed_chain(&share3).unwrap();
        store.store_with_valid_metadata(&uncle_within);
        store.push_to_confirmed_chain(&share4).unwrap();
        store.push_to_confirmed_chain(&share5).unwrap();

        // find_uncles from share5 (height 5)
        // Should only find uncle_within (at height 3, within depth 3: heights 2,3,4)
        // Should NOT find uncle_deep (at height 1, beyond the range we look at)
        let uncles = store.find_uncles(&store.get_chain_tip().unwrap()).unwrap();

        assert_eq!(uncles.len(), 1);
        assert!(uncles.contains(&uncle_within.block_hash()));
        assert!(!uncles.contains(&uncle_deep.block_hash()));
    }

    /// A block this node marked `Invalid` is never selected as an uncle: it
    /// would pay PPLNS weight to a block we judged to break the rules. This is
    /// selection only -- `validate_uncles` still accepts a peer's nephew that
    /// references such a block, because uncle acceptance must not depend on
    /// per-node validation progress.
    #[test]
    fn test_find_uncles_excludes_invalid_and_keeps_header_valid() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let base = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(1)
            .build();
        store.push_to_confirmed_chain(&base).unwrap();

        // Three siblings of base, off the confirmed chain: one left at
        // HeaderValid, one marked BlockValid, one marked Invalid.
        let header_valid = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(100)
            .build();
        store.store_with_valid_metadata(&header_valid);

        let block_valid = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(101)
            .build();
        store.store_with_valid_metadata(&block_valid);

        let invalid = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(102)
            .build();
        store.store_with_valid_metadata(&invalid);

        let mut batch = Store::get_write_batch();
        store
            .mark_block_valid(&block_valid.block_hash(), &mut batch)
            .unwrap();
        store
            .mark_invalid(&invalid.block_hash(), None, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        let uncles = store.find_uncles(&base.block_hash()).unwrap();

        assert!(
            !uncles.contains(&invalid.block_hash()),
            "an Invalid block must not be paid uncle weight"
        );
        assert!(
            uncles.contains(&block_valid.block_hash()),
            "a validated sibling is still an uncle"
        );
        assert!(
            uncles.contains(&header_valid.block_hash()),
            "an uncle needs a body, not chain-context validation"
        );
    }

    /// `BlockIndex` stores uncle -> nephew edges under the same key as
    /// parent -> child ones, so a nephew can be read back as a "child" of an
    /// ancestor. A nephew sits at or above the new share's own height, and
    /// `validate_uncle_positions` rejects such an uncle -- meaning the node
    /// would mine a share its own organise worker marks Invalid.
    /// An invalidated block hides its whole subtree: those descendants can
    /// never be confirmed, because the candidate chain cannot reorg through an
    /// Invalid ancestor. The cached pointer this search replaced kept naming
    /// such a descendant, so the pool mined on a dead branch.
    #[test]
    fn test_find_best_block_valid_descendant_skips_invalid_subtree() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // c1 is validated, and x1 above it has more work.
        let c1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(1)
            .build();
        store.store_with_valid_metadata(&c1);
        let x1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(c1.block_hash().to_string())
            .nonce(2)
            .build();
        store.store_with_valid_metadata(&x1);
        let mut batch = Store::get_write_batch();
        store
            .mark_block_valid(&c1.block_hash(), &mut batch)
            .unwrap();
        store
            .mark_block_valid(&x1.block_hash(), &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        assert!(matches!(
            store
                .find_best_block_valid_descendant(&genesis.block_hash())
                .unwrap(),
            BlockValidSearch::Found(hash) if hash == x1.block_hash()
        ));

        // Invalidating c1 takes x1 out of reach even though x1 is untouched.
        let mut batch = Store::get_write_batch();
        store
            .mark_invalid(&c1.block_hash(), None, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        assert_eq!(
            store.get_block_metadata(&x1.block_hash()).unwrap().status,
            Status::BlockValid,
            "x1 itself is still BlockValid; only its ancestor was invalidated"
        );
        assert!(matches!(
            store
                .find_best_block_valid_descendant(&genesis.block_hash())
                .unwrap(),
            BlockValidSearch::NotFound { visited: 1 }
        ));
    }

    /// However many validated blocks sit above the confirmed tip, the search
    /// returns the highest-work one, not the best of the blocks it happened to
    /// reach first.
    ///
    /// A search that stops part-way returns the same shallow block on every
    /// job refresh, so every share lands on one parent as a sibling, adds no
    /// work, and builds a dense height.
    #[test]
    fn test_find_best_block_valid_descendant_finds_tip_beyond_many_validated_siblings() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // A validated chain c1 -> c2 -> c3 above genesis.
        let c1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(1)
            .build();
        store.store_with_valid_metadata(&c1);
        let c2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(c1.block_hash().to_string())
            .nonce(2)
            .build();
        store.store_with_valid_metadata(&c2);
        let c3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(c2.block_hash().to_string())
            .nonce(3)
            .build();
        store.store_with_valid_metadata(&c3);
        let mut batch = Store::get_write_batch();
        store
            .mark_block_valid(&c1.block_hash(), &mut batch)
            .unwrap();
        store
            .mark_block_valid(&c2.block_hash(), &mut batch)
            .unwrap();
        store
            .mark_block_valid(&c3.block_hash(), &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        // 1024 validated siblings of c1: with c1 that is 1025 blocks at the
        // first level, more than a 1024-block search reaches before c2.
        let mut batch = Store::get_write_batch();
        for nonce in 4..1028 {
            let sibling = TestShareBlockBuilder::new()
                .prev_share_blockhash(genesis.block_hash().to_string())
                .nonce(nonce)
                .build();
            store.store_with_valid_metadata(&sibling);
            store
                .mark_block_valid(&sibling.block_hash(), &mut batch)
                .unwrap();
        }
        store.commit_batch(batch).unwrap();

        assert!(matches!(
            store
                .find_best_block_valid_descendant(&genesis.block_hash())
                .unwrap(),
            BlockValidSearch::Found(hash) if hash == c3.block_hash()
        ));
    }

    /// Header-only blocks cannot hide a validated block from the search.
    ///
    /// Validation is parent-gated, so no block below a header-only one is
    /// validated and the search does not walk into it. A batch of synced
    /// headers above the confirmed tip (a full response at a time) must not
    /// stop the search from reaching our own validated chain.
    #[test]
    fn test_find_best_block_valid_descendant_skips_header_only_subtree() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Our validated chain v1 -> v2.
        let v1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(1)
            .build();
        store.store_with_valid_metadata(&v1);
        let v2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(v1.block_hash().to_string())
            .nonce(2)
            .build();
        store.store_with_valid_metadata(&v2);
        let mut batch = Store::get_write_batch();
        store
            .mark_block_valid(&v1.block_hash(), &mut batch)
            .unwrap();
        store
            .mark_block_valid(&v2.block_hash(), &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        // 1024 HeaderValid siblings of v1, never validated.
        for nonce in 3..1027 {
            let header_only = TestShareBlockBuilder::new()
                .prev_share_blockhash(genesis.block_hash().to_string())
                .nonce(nonce)
                .build();
            store.store_with_valid_metadata(&header_only);
        }

        assert!(matches!(
            store
                .find_best_block_valid_descendant(&genesis.block_hash())
                .unwrap(),
            BlockValidSearch::Found(hash) if hash == v2.block_hash()
        ));
    }

    /// A validated block not on the candidate chain is still a mining base: this
    /// is the normal state when the candidate chain has reorged onto a peer's
    /// header-only fork and our own mined blocks are the only validated ones
    /// above the confirmed tip.
    #[test]
    fn test_find_best_block_valid_descendant_finds_off_candidate_chain_block() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // A header-only block with more work, as header sync would leave it.
        let header_only = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(1)
            .work(8)
            .build();
        store.create_valid_metadata_only(&header_only);
        let mut batch = Store::get_write_batch();
        store
            .update_block_index(&genesis.block_hash(), &header_only.block_hash(), &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        // Our own validated block, off the candidate chain and with less work.
        let mined = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(2)
            .work(1)
            .build();
        store.store_with_valid_metadata(&mined);
        let mut batch = Store::get_write_batch();
        store
            .mark_block_valid(&mined.block_hash(), &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        assert!(matches!(
            store
                .find_best_block_valid_descendant(&genesis.block_hash())
                .unwrap(),
            BlockValidSearch::Found(hash) if hash == mined.block_hash()
        ));
    }

    #[test]
    fn test_find_uncles_excludes_nephew_read_as_child() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // Confirmed chain, with a fork at height 2:
        //
        //   genesis(0) - a(1) - b(2) --- base(3)
        //                  |        \
        //                  |         sibling(3)
        //                  |
        //                  \ b_fork(2) - p(3) - nephew(4)
        //                                          uncles b(2)
        //
        // nephew is a valid block: b is two below it and is not on its own
        // ancestry (p, b_fork, a, genesis). But b IS an ancestor of base, so
        // organising nephew's header files it under b in the block index, and
        // a share mined on base would pick it up as an uncle at its own
        // height.
        let genesis = TestShareBlockBuilder::new().nonce(0).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let a = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(1)
            .build();
        store.push_to_confirmed_chain(&a).unwrap();

        let b = TestShareBlockBuilder::new()
            .prev_share_blockhash(a.block_hash().to_string())
            .nonce(2)
            .build();
        store.push_to_confirmed_chain(&b).unwrap();

        let base = TestShareBlockBuilder::new()
            .prev_share_blockhash(b.block_hash().to_string())
            .nonce(3)
            .build();
        store.push_to_confirmed_chain(&base).unwrap();

        // Two genuine uncle candidates for a share mined on base: a sibling of
        // base, and the head of the fork branch at height 2.
        let sibling = TestShareBlockBuilder::new()
            .prev_share_blockhash(b.block_hash().to_string())
            .nonce(100)
            .build();
        store.store_with_valid_metadata(&sibling);

        let b_fork = TestShareBlockBuilder::new()
            .prev_share_blockhash(a.block_hash().to_string())
            .nonce(101)
            .build();
        store.store_with_valid_metadata(&b_fork);

        let p = TestShareBlockBuilder::new()
            .prev_share_blockhash(b_fork.block_hash().to_string())
            .nonce(102)
            .build();
        store.store_with_valid_metadata(&p);

        let nephew = TestShareBlockBuilder::new()
            .prev_share_blockhash(p.block_hash().to_string())
            .uncles(vec![b.block_hash()])
            .nonce(103)
            .build();
        store.store_with_valid_metadata(&nephew);

        // Mirror what organise_header writes for a declared uncle.
        let mut batch = Store::get_write_batch();
        store
            .update_block_index(&b.block_hash(), &nephew.block_hash(), &mut batch)
            .unwrap();
        store
            .add_to_uncles_index(&b.block_hash(), &nephew.block_hash(), &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        // The nephew is reachable as a "child" of b and passes every other
        // filter: off base's ancestry, unconfirmed, never itself used as an
        // uncle, body present.
        let children = store
            .get_children_blockhashes(&b.block_hash())
            .unwrap()
            .unwrap();
        assert!(children.contains(&nephew.block_hash()));

        let uncles = store.find_uncles(&base.block_hash()).unwrap();
        assert!(
            !uncles.contains(&nephew.block_hash()),
            "A nephew must never be selected as an uncle: it is not below the new share"
        );
        assert!(uncles.contains(&sibling.block_hash()));
        assert!(uncles.contains(&b_fork.block_hash()));
        assert_eq!(uncles.len(), 2);
    }

    #[test]
    fn test_find_uncles_excludes_uncles_listed_by_ancestors() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // Build chain:
        //   share0 (confirmed)
        //   /    \
        // share1  uncle1 (not confirmed, listed as uncle by share2)
        // (confirmed)
        //   |    \
        // share2  uncle2 (not confirmed, available)
        // (confirmed, lists uncle1)

        let share0 = TestShareBlockBuilder::new().nonce(0).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&share0, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(1)
            .build();
        let uncle1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(100)
            .build();
        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .uncles(vec![uncle1.block_hash()])
            .nonce(2)
            .build();
        let uncle2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(101)
            .build();

        // Confirm share1 first so uncle1 and uncle2 can find their parents
        store.push_to_confirmed_chain(&share1).unwrap();
        store.store_with_valid_metadata(&uncle1);
        store.store_with_valid_metadata(&uncle2);

        // Confirm share2
        store.push_to_confirmed_chain(&share2).unwrap();

        // find_uncles should only find uncle2: share2, an ancestor of the
        // new share, already lists uncle1.
        let uncles = store.find_uncles(&store.get_chain_tip().unwrap()).unwrap();
        assert_eq!(uncles.len(), 1);
        assert!(uncles.contains(&uncle2.block_hash()));
        assert!(!uncles.contains(&uncle1.block_hash()));
    }

    /// An uncle listed only by a losing sibling nephew, off the base's
    /// ancestry, is still available to the winning chain.
    #[test]
    fn test_find_uncles_includes_uncle_listed_only_off_chain() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // Build chain:
        //   share0 (confirmed)
        //   /    \
        // share1  uncle1 (not confirmed)
        // (confirmed)
        //   |    \
        // share2  losing_nephew (not confirmed, lists uncle1)
        // (confirmed)

        let share0 = TestShareBlockBuilder::new().nonce(0).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&share0, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(1)
            .build();
        let uncle1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(100)
            .build();
        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(2)
            .build();
        let losing_nephew = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .uncles(vec![uncle1.block_hash()])
            .nonce(101)
            .build();

        store.push_to_confirmed_chain(&share1).unwrap();
        store.store_with_valid_metadata(&uncle1);
        store.store_with_valid_metadata(&losing_nephew);
        store.push_to_confirmed_chain(&share2).unwrap();

        // organise_header records every listed uncle in the uncles index,
        // whichever branch the nephew is on.
        let mut batch = rocksdb::WriteBatch::default();
        store
            .add_to_uncles_index(
                &uncle1.block_hash(),
                &losing_nephew.block_hash(),
                &mut batch,
            )
            .unwrap();
        store.commit_batch(batch).unwrap();

        let uncles = store.find_uncles(&store.get_chain_tip().unwrap()).unwrap();
        assert!(uncles.contains(&uncle1.block_hash()));
        assert!(uncles.contains(&losing_nephew.block_hash()));
    }

    #[test]
    fn test_find_uncles_excludes_confirmed_blocks() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // Build chain where all children are confirmed (no uncles)
        //   share0 (confirmed)
        //   /
        // share1 (confirmed)
        //   |
        // share2 (confirmed)

        let share0 = TestShareBlockBuilder::new().nonce(0).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&share0, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(1)
            .build();
        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(2)
            .build();

        // Confirm all using push_to_confirmed_chain
        store.push_to_confirmed_chain(&share1).unwrap();
        store.push_to_confirmed_chain(&share2).unwrap();

        // find_uncles should return empty - share1 is child of share0 but is confirmed
        let uncles = store.find_uncles(&store.get_chain_tip().unwrap()).unwrap();
        assert!(uncles.is_empty());
    }

    #[test]
    fn test_find_uncles_returns_max_3_uncles_by_chain_work() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // Build chain with 4 uncles - should only return top 3 by chain_work
        //   share0 (confirmed, height 0)
        //   / | \ \
        // share1 uncle_a uncle_b uncle_c (height 1)
        // (confirmed)
        //   |    \
        // share2  uncle_d (height 2)
        // (confirmed)

        let share0 = TestShareBlockBuilder::new().nonce(0).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&share0, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(1)
            .build();
        let uncle_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(100)
            .build();
        let uncle_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(101)
            .build();
        let uncle_c = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(102)
            .build();
        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(2)
            .build();
        let uncle_d = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .work(2)
            .nonce(103)
            .build();

        // Store uncle shares with Valid metadata so find_uncles can read their metadata
        store.store_with_valid_metadata(&uncle_a);
        store.store_with_valid_metadata(&uncle_b);
        store.store_with_valid_metadata(&uncle_c);

        // Confirm share1 first, so uncle_d's parent has metadata
        store.push_to_confirmed_chain(&share1).unwrap();

        // Now store uncle_d (its parent share1 now has metadata)
        store.store_with_valid_metadata(&uncle_d);

        // Confirm share2
        store.push_to_confirmed_chain(&share2).unwrap();

        // find_uncles should return exactly 3 uncles, prioritizing higher chain_work
        // uncle_d has work=2, uncle_a/b/c have default work=1
        let uncles = store.find_uncles(&store.get_chain_tip().unwrap()).unwrap();

        // uncle_d leads on chain_work. uncle_a/b/c tie behind it and only two
        // of the three fit, so the blockhash tiebreak decides both which pair
        // is kept and the order it is kept in.
        let mut tied = [
            uncle_a.block_hash(),
            uncle_b.block_hash(),
            uncle_c.block_hash(),
        ];
        tied.sort();
        assert_eq!(uncles, vec![uncle_d.block_hash(), tied[0], tied[1]]);
    }

    /// Uncles of equal chain_work are ordered by blockhash ascending.
    #[test]
    fn test_find_uncles_orders_equal_work_uncles_by_blockhash() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // share0 (confirmed, height 0)
        //   /   |     |       \
        // share1 uncle_a uncle_b uncle_c (height 1, all default work)
        // (confirmed)
        let share0 = TestShareBlockBuilder::new().nonce(0).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&share0, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(1)
            .build();
        let uncle_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(100)
            .build();
        let uncle_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(101)
            .build();
        let uncle_c = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(102)
            .build();

        store.store_with_valid_metadata(&uncle_a);
        store.store_with_valid_metadata(&uncle_b);
        store.store_with_valid_metadata(&uncle_c);
        store.push_to_confirmed_chain(&share1).unwrap();

        let uncles = store.find_uncles(&share1.block_hash()).unwrap();

        // Same parent and same work, so chain_work ties and only the blockhash
        // separates them.
        let mut expected = vec![
            uncle_a.block_hash(),
            uncle_b.block_hash(),
            uncle_c.block_hash(),
        ];
        expected.sort();
        assert_eq!(uncles, expected);
    }

    /// When more equal-work candidates exist than MAX_UNCLES, the blockhash
    /// order decides which are kept, not just how the kept ones are arranged.
    /// Without the tiebreak this selection differs between nodes.
    #[test]
    fn test_find_uncles_keeps_lowest_blockhashes_when_equal_work_exceeds_max() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // share0 (confirmed, height 0)
        //   /   |      |      |      \
        // share1 uncle_a uncle_b uncle_c uncle_d (height 1, all default work)
        // (confirmed)
        let share0 = TestShareBlockBuilder::new().nonce(0).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&share0, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(1)
            .build();
        let uncle_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(100)
            .build();
        let uncle_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(101)
            .build();
        let uncle_c = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(102)
            .build();
        let uncle_d = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(103)
            .build();

        store.store_with_valid_metadata(&uncle_a);
        store.store_with_valid_metadata(&uncle_b);
        store.store_with_valid_metadata(&uncle_c);
        store.store_with_valid_metadata(&uncle_d);
        store.push_to_confirmed_chain(&share1).unwrap();

        let uncles = store.find_uncles(&share1.block_hash()).unwrap();

        let mut candidates = [
            uncle_a.block_hash(),
            uncle_b.block_hash(),
            uncle_c.block_hash(),
            uncle_d.block_hash(),
        ];
        candidates.sort();
        assert_eq!(uncles.as_slice(), &candidates[..MAX_UNCLES]);
    }

    #[test]
    fn test_find_uncles_with_deep_chain_only_looks_at_last_3_heights() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // Build a chain of 7 blocks (heights 0-6)
        // with uncles at heights 1, 2, 3, 4, 5
        // find_uncles from height 6 should only look at heights 3, 4, 5 (last 3)

        let share0 = TestShareBlockBuilder::new().nonce(0).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&share0, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(1)
            .build();
        let uncle1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(101)
            .build();
        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(2)
            .build();
        let uncle2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(102)
            .build();
        let share3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share2.block_hash().to_string())
            .nonce(3)
            .build();
        let uncle3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share2.block_hash().to_string())
            .nonce(103)
            .build();
        let share4 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share3.block_hash().to_string())
            .nonce(4)
            .build();
        let uncle4 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share3.block_hash().to_string())
            .nonce(104)
            .build();
        let share5 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share4.block_hash().to_string())
            .nonce(5)
            .build();
        let uncle5 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share4.block_hash().to_string())
            .work(2)
            .nonce(105)
            .build();
        let share6 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share5.block_hash().to_string())
            .nonce(6)
            .build();

        // Store uncle shares with Valid metadata so find_uncles can discover them.
        // Uncle parents must be confirmed first so metadata chain_work is correct.
        store.store_with_valid_metadata(&uncle1);
        store.push_to_confirmed_chain(&share1).unwrap();

        store.store_with_valid_metadata(&uncle2);
        store.push_to_confirmed_chain(&share2).unwrap();

        store.store_with_valid_metadata(&uncle3);
        store.push_to_confirmed_chain(&share3).unwrap();

        store.store_with_valid_metadata(&uncle4);
        store.push_to_confirmed_chain(&share4).unwrap();

        store.store_with_valid_metadata(&uncle5);
        store.push_to_confirmed_chain(&share5).unwrap();

        store.push_to_confirmed_chain(&share6).unwrap();

        // find_uncles from share6 (height 6) looks at confirmed blocks at heights 3, 4, 5
        // and finds their non-confirmed children.
        // - share3 (height 3) has children: share4, uncle4 -> uncle4 found
        // - share4 (height 4) has children: share5, uncle5 -> uncle5 found
        // - share5 (height 5) has children: share6 only -> no uncles
        // uncle3 is NOT found because it's a child of share2 (height 2), which is outside the range
        let uncles = store.find_uncles(&store.get_chain_tip().unwrap()).unwrap();

        assert_eq!(uncles.len(), 2);
        // Should be sorted by chain_work descending: uncle5 (work=2), uncle4 (work=1)
        assert_eq!(uncles[0], uncle5.block_hash());
        assert_eq!(uncles[1], uncle4.block_hash());

        // Verify uncle1, uncle2, and uncle3 are NOT included (parents outside depth range)
        assert!(!uncles.contains(&uncle1.block_hash()));
        assert!(!uncles.contains(&uncle2.block_hash()));
        assert!(!uncles.contains(&uncle3.block_hash()));
    }

    #[test]
    fn test_find_uncles_anchors_on_leading_base_not_confirmed_tip() {
        // Regression for the mining-base / uncle-altitude mismatch: when the
        // mining base leads the confirmed tip on a BlockValid fork, uncles must
        // be selected relative to the base (the nephew's parent), not the
        // confirmed tip. Otherwise find_uncles returns blocks too deep for the
        // nephew and the node's own share fails the uncle-depth check.
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // Confirmed chain g(0) -> c1(1) -> c2(2) -> c3(3).
        let g = TestShareBlockBuilder::new().nonce(0).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&g, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let c1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(g.block_hash().to_string())
            .nonce(1)
            .build();
        // A sibling of c2 (child of c1) at height 2. Depth 4 from a nephew built
        // on f5, so it must be excluded -- but confirmed-tip anchoring (tip c3)
        // would have selected it.
        let deep_uncle = TestShareBlockBuilder::new()
            .prev_share_blockhash(c1.block_hash().to_string())
            .nonce(102)
            .build();
        let c2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(c1.block_hash().to_string())
            .nonce(2)
            .build();
        let c3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(c2.block_hash().to_string())
            .nonce(3)
            .build();

        store.push_to_confirmed_chain(&c1).unwrap();
        store.store_with_valid_metadata(&deep_uncle);
        store.push_to_confirmed_chain(&c2).unwrap();
        store.push_to_confirmed_chain(&c3).unwrap();

        // BlockValid fork leading the confirmed tip by 2: c3 -> f4(4) -> f5(5).
        let f4 = TestShareBlockBuilder::new()
            .prev_share_blockhash(c3.block_hash().to_string())
            .nonce(4)
            .build();
        // A sibling of f4 (child of c3) at height 4. Depth 2 from a nephew built
        // on f5, so it is a valid uncle.
        let near_uncle = TestShareBlockBuilder::new()
            .prev_share_blockhash(c3.block_hash().to_string())
            .nonce(104)
            .build();
        let f5 = TestShareBlockBuilder::new()
            .prev_share_blockhash(f4.block_hash().to_string())
            .nonce(5)
            .build();
        store.store_with_valid_metadata(&f4);
        store.store_with_valid_metadata(&near_uncle);
        store.store_with_valid_metadata(&f5);

        // Anchored on the leading base f5 (the nephew would be at height 6).
        let uncles = store.find_uncles(&f5.block_hash()).unwrap();

        // The near sibling (depth 2) is a valid uncle.
        assert!(
            uncles.contains(&near_uncle.block_hash()),
            "near sibling within MAX_UNCLES_DEPTH must be a uncle"
        );
        // The deep sibling (depth 4) is outside the base's window and must be
        // excluded; confirmed-tip anchoring would have wrongly included it.
        assert!(
            !uncles.contains(&deep_uncle.block_hash()),
            "sibling deeper than MAX_UNCLES_DEPTH from the base must be excluded"
        );
    }

    /// Higher chain_work uncles at a lower height should be preferred
    /// over lower chain_work uncles at a higher height.
    ///
    ///   share0 (confirmed, height 0)
    ///     /        |           \
    ///   share1     uncle_mid_a  uncle_mid_b
    ///   (confirmed, h:1)  (h:1, work=2)  (h:1, work=2)
    ///     /    |         \
    ///   share2  uncle_high  uncle_low
    ///   (confirmed, h:2)  (h:2, work=3)  (h:2, work=1)
    ///
    /// Result: uncle_high(work=3), uncle_mid_a(work=2), uncle_mid_b(work=2)
    /// uncle_low(work=1) is excluded despite being at higher height
    #[test]
    fn test_find_uncles_prefers_higher_chain_work_over_height() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let share0 = TestShareBlockBuilder::new().nonce(0).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&share0, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .nonce(1)
            .build();
        let uncle_mid_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .work(2)
            .nonce(100)
            .build();
        let uncle_mid_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(share0.block_hash().to_string())
            .work(2)
            .nonce(101)
            .build();
        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(2)
            .build();
        let uncle_high = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .work(3)
            .nonce(200)
            .build();
        let uncle_low = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(201)
            .build();

        // Store uncle shares at height 1 with Valid metadata (parent share0 has metadata from genesis)
        store.store_with_valid_metadata(&uncle_mid_a);
        store.store_with_valid_metadata(&uncle_mid_b);

        // Confirm share1 so uncles at height 2 can compute their metadata
        store.push_to_confirmed_chain(&share1).unwrap();

        // Store uncle shares at height 2 with Valid metadata
        store.store_with_valid_metadata(&uncle_high);
        store.store_with_valid_metadata(&uncle_low);

        // Confirm share2
        store.push_to_confirmed_chain(&share2).unwrap();

        let uncles = store.find_uncles(&store.get_chain_tip().unwrap()).unwrap();

        // uncle_high (work=3) comes first, then uncle_mid_a and uncle_mid_b
        // (both work=2) in blockhash order.
        let mut tied = [uncle_mid_a.block_hash(), uncle_mid_b.block_hash()];
        tied.sort();
        assert_eq!(uncles, vec![uncle_high.block_hash(), tied[0], tied[1]]);

        // uncle_low at height 2 is excluded despite being at higher height than the mids
        assert!(!uncles.contains(&uncle_low.block_hash()));
    }

    /// The chain tip (parent of the next share) must never appear as
    /// an uncle even if it is a non-confirmed child of a confirmed
    /// ancestor within the depth window.
    ///
    /// Scenario: genesis -> share1(h:1) -> share2(h:2, chain tip)
    /// with fork_uncle as a sibling of share2 (also child of share1).
    /// find_uncles should return fork_uncle but never the chain tip.
    #[test]
    fn test_find_uncles_excludes_chain_tip() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(1)
            .build();
        store.push_to_confirmed_chain(&share1).unwrap();

        // fork_uncle: sibling of share2, child of share1
        let fork_uncle = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(99)
            .build();
        store.store_with_valid_metadata(&fork_uncle);

        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(2)
            .build();
        store.push_to_confirmed_chain(&share2).unwrap();

        // Verify chain tip is share2
        assert_eq!(store.get_chain_tip().unwrap(), share2.block_hash());

        let uncles = store.find_uncles(&store.get_chain_tip().unwrap()).unwrap();

        // fork_uncle should be found
        assert_eq!(uncles.len(), 1);
        assert_eq!(uncles[0], fork_uncle.block_hash());

        // chain tip must never appear as an uncle
        assert!(
            !uncles.contains(&share2.block_hash()),
            "chain tip must never appear as an uncle"
        );
    }

    #[test]
    fn test_share_info_serialization() {
        let share_info = ShareInfo {
            blockhash: BlockHash::all_zeros(),
            prev_blockhash: BlockHash::all_zeros(),
            height: 42,
            miner_bitcoin_address: "tb1q4axuxtvt0q6x4r7g8qjqmzfhkkw4tjgvjrxe7q".to_string(),
            miner_address: make_test_share_program(1),
            timestamp: 1_700_000_000,
            bits: CompactTarget::from_consensus(0x1b4188f5),
            uncles: vec![],
        };

        let json = serde_json::to_string(&share_info).unwrap();
        assert!(json.contains("\"height\":42"));
        assert!(
            json.contains(
                "\"miner_bitcoin_address\":\"tb1q4axuxtvt0q6x4r7g8qjqmzfhkkw4tjgvjrxe7q\""
            )
        );
        assert!(json.contains(&format!(
            "\"miner_address\":\"{}\"",
            to_hex(&make_test_share_program(1))
        )));
        assert!(json.contains("\"timestamp\":1700000000"));
    }

    #[test]
    fn test_share_info_with_uncles_serialization() {
        let uncle = UncleInfo {
            blockhash: BlockHash::all_zeros(),
            prev_blockhash: BlockHash::all_zeros(),
            miner_bitcoin_address: "tb1qyazxde6558qj6z3d9np5e6msmrspwpf6k0qggk".to_string(),
            miner_address: make_test_share_program(2),
            timestamp: 1_700_000_010,
            bits: CompactTarget::from_consensus(0x1d00ffff),
            height: Some(41),
        };

        let share_info = ShareInfo {
            blockhash: BlockHash::all_zeros(),
            prev_blockhash: BlockHash::all_zeros(),
            height: 42,
            miner_bitcoin_address: "tb1q4axuxtvt0q6x4r7g8qjqmzfhkkw4tjgvjrxe7q".to_string(),
            miner_address: make_test_share_program(1),
            timestamp: 1_700_000_020,
            bits: CompactTarget::from_consensus(0x1b4188f5),
            uncles: vec![uncle],
        };

        let json = serde_json::to_string(&share_info).unwrap();
        assert!(json.contains(&format!("\"{}\"", to_hex(&make_test_share_program(2)))));
        assert!(json.contains("\"height\":41"));
    }

    #[test]
    fn test_uncle_info_serialization() {
        let uncle = UncleInfo {
            blockhash: BlockHash::all_zeros(),
            prev_blockhash: BlockHash::all_zeros(),
            miner_bitcoin_address: "tb1q4axuxtvt0q6x4r7g8qjqmzfhkkw4tjgvjrxe7q".to_string(),
            miner_address: make_test_share_program(2),
            timestamp: 1_700_000_005,
            bits: CompactTarget::from_consensus(0x1d00ffff),
            height: Some(10),
        };

        let json = serde_json::to_string(&uncle).unwrap();
        assert!(
            json.contains(
                "\"miner_bitcoin_address\":\"tb1q4axuxtvt0q6x4r7g8qjqmzfhkkw4tjgvjrxe7q\""
            )
        );
        assert!(json.contains(&format!(
            "\"miner_address\":\"{}\"",
            to_hex(&make_test_share_program(2))
        )));
        assert!(json.contains("\"timestamp\":1700000005"));
        assert!(json.contains("\"height\":10"));
    }

    #[test]
    fn test_uncle_info_with_no_height_serialization() {
        let uncle = UncleInfo {
            blockhash: BlockHash::all_zeros(),
            prev_blockhash: BlockHash::all_zeros(),
            miner_bitcoin_address: "tb1qyazxde6558qj6z3d9np5e6msmrspwpf6k0qggk".to_string(),
            miner_address: make_test_share_program(2),
            timestamp: 1_700_000_005,
            bits: CompactTarget::from_consensus(0x1d00ffff),
            height: None,
        };

        let json = serde_json::to_string(&uncle).unwrap();
        assert!(json.contains("\"height\":null"));
    }

    #[test]
    fn test_query_share_blocks_returns_blocks_in_order() {
        use crate::store::block_tx_metadata::{BlockMetadata, ChainMembership, Status};

        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let share0 = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let share1 = TestShareBlockBuilder::new().nonce(0xe9695792).build();
        let share2 = TestShareBlockBuilder::new().nonce(0xe9695793).build();

        let shares = [&share0, &share1, &share2];
        for (height, share) in shares.iter().enumerate() {
            let mut batch = Store::get_write_batch();
            store.add_share_block(share, &mut batch).unwrap();
            let mut metadata = BlockMetadata {
                expected_height: Some(height as u32),
                chain_work: share.header.get_work(),
                status: Status::HeaderValid,
                chain: ChainMembership::None,
            };
            store
                .update_block_metadata(&share.block_hash(), &metadata, &mut batch)
                .unwrap();
            store
                .append_to_confirmed(
                    &share.block_hash(),
                    height as u32,
                    &mut metadata,
                    &mut batch,
                )
                .unwrap();
            store.commit_batch(batch).unwrap();
        }

        let result = store.query_share_blocks(0, 2).unwrap();
        assert_eq!(result.len(), 3);
        assert_eq!(result[0].block_hash(), share0.block_hash());
        assert_eq!(result[1].block_hash(), share1.block_hash());
        assert_eq!(result[2].block_hash(), share2.block_hash());
    }

    #[test]
    fn test_query_share_blocks_returns_subset() {
        use crate::store::block_tx_metadata::{BlockMetadata, ChainMembership, Status};

        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let share0 = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let share1 = TestShareBlockBuilder::new().nonce(0xe9695792).build();
        let share2 = TestShareBlockBuilder::new().nonce(0xe9695793).build();

        let shares = [&share0, &share1, &share2];
        for (height, share) in shares.iter().enumerate() {
            let mut batch = Store::get_write_batch();
            store.add_share_block(share, &mut batch).unwrap();
            let mut metadata = BlockMetadata {
                expected_height: Some(height as u32),
                chain_work: share.header.get_work(),
                status: Status::HeaderValid,
                chain: ChainMembership::None,
            };
            store
                .update_block_metadata(&share.block_hash(), &metadata, &mut batch)
                .unwrap();
            store
                .append_to_confirmed(
                    &share.block_hash(),
                    height as u32,
                    &mut metadata,
                    &mut batch,
                )
                .unwrap();
            store.commit_batch(batch).unwrap();
        }

        let result = store.query_share_blocks(1, 2).unwrap();
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].block_hash(), share1.block_hash());
        assert_eq!(result[1].block_hash(), share2.block_hash());
    }

    #[test]
    fn test_query_share_blocks_no_confirmed_shares() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let result = store.query_share_blocks(0, 0).unwrap();
        assert!(result.is_empty());
    }

    /// Locator containing a non-confirmed block (uncle) matches it.
    /// With height-based walking, any valid block in the store is a
    /// valid locator match. The uncle at h:1 matches, so descendants
    /// start from h:2.
    ///
    /// Chain:
    ///   genesis(h:0) -> share_a(h:1) -> share_b(h:2)
    ///                \-> uncle(h:1, HeaderValid)
    ///
    /// Locator: [uncle_hash]
    /// Expected: matches uncle at h:1, returns share_b at h:2.
    #[test]
    fn test_get_blockhashes_for_locator_matches_non_confirmed_block() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // uncle: child of genesis, stored as HeaderValid
        let uncle = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(100)
            .build();
        store.store_with_valid_metadata(&uncle);

        let share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .work(2)
            .nonce(1)
            .build();
        store.push_to_confirmed_chain(&share_a).unwrap();

        let share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_a.block_hash().to_string())
            .work(2)
            .nonce(2)
            .build();
        store.push_to_confirmed_chain(&share_b).unwrap();

        // Locator with only the uncle hash -- uncle is HeaderValid at
        // h:1, so it matches. With MAX_UNCLES_DEPTH overlap, start
        // height is max(1-3,0)+1 = 1. Returns all blocks at h:1
        // (uncle, share_a) and h:2 (share_b).
        let locator = vec![uncle.block_hash()];
        let result = store
            .get_blockhashes_for_locator(&locator, &BlockHash::all_zeros(), 10)
            .unwrap();

        assert_eq!(result.len(), 3);
        assert!(result.contains(&uncle.block_hash()));
        assert!(result.contains(&share_a.block_hash()));
        assert!(result.contains(&share_b.block_hash()));
    }

    /// first_known_for_locator returns the first known hash from the
    /// locator, matching any valid status (HeaderValid, Candidate,
    /// Confirmed, BlockValid). Only unknown and invalid hashes are
    /// skipped.
    ///
    /// Chain:
    ///   genesis(h:0) -> share_a(h:1) -> share_b(h:2)
    ///                \-> uncle(h:1, HeaderValid)
    #[test]
    fn test_first_known_for_locator_matches_any_valid_status() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let uncle = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(100)
            .build();
        store.store_with_valid_metadata(&uncle);

        let share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .work(2)
            .nonce(1)
            .build();
        store.push_to_confirmed_chain(&share_a).unwrap();

        let share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_a.block_hash().to_string())
            .work(2)
            .nonce(2)
            .build();
        store.push_to_confirmed_chain(&share_b).unwrap();

        let unknown_hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            .parse::<BlockHash>()
            .unwrap();

        // Locator: [unknown, uncle, share_b, genesis]
        // Skips unknown (not in store), matches uncle (HeaderValid).
        let locator = vec![
            unknown_hash,
            uncle.block_hash(),
            share_b.block_hash(),
            genesis.block_hash(),
        ];
        let result = store.first_known_for_locator(&locator).unwrap();
        assert_eq!(result, Some(uncle.block_hash()));

        // Locator with only unknown entries returns None
        let locator = vec![unknown_hash];
        let result = store.first_known_for_locator(&locator).unwrap();
        assert_eq!(result, None);

        // Empty locator returns None
        let result = store.first_known_for_locator(&[]).unwrap();
        assert_eq!(result, None);

        // Locator with HeaderValid entry matches it
        let locator = vec![uncle.block_hash(), genesis.block_hash()];
        let result = store.first_known_for_locator(&locator).unwrap();
        assert_eq!(result, Some(uncle.block_hash()));

        // Locator with only confirmed entries returns the first one
        let locator = vec![share_a.block_hash(), genesis.block_hash()];
        let result = store.first_known_for_locator(&locator).unwrap();
        assert_eq!(result, Some(share_a.block_hash()));
    }

    // --- query_dag tests ---

    #[test]
    fn test_query_dag_returns_genesis() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let entries = store.query_dag(0, 0);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].blockhash, genesis.block_hash());
        assert_eq!(entries[0].height, 0);
        assert_eq!(entries[0].validation_status, "HeaderValid");
        assert_eq!(entries[0].chain, "Confirmed");
        assert!(entries[0].has_block_data);
    }

    #[test]
    fn test_query_dag_returns_multiple_blocks_at_same_height() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Two blocks at height 1 with same parent (genesis)
        let share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.push_to_confirmed_chain(&share_a).unwrap();

        let share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695793)
            .build();

        // Store block + organise header so it appears in height index
        let mut batch = Store::get_write_batch();
        store.add_share_block(&share_b, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();
        let mut batch = Store::get_write_batch();
        store.organise_header(&share_b.header, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let entries = store.query_dag(1, 1);
        assert_eq!(entries.len(), 2);

        let hashes: Vec<BlockHash> = entries.iter().map(|e| e.blockhash).collect();
        assert!(hashes.contains(&share_a.block_hash()));
        assert!(hashes.contains(&share_b.block_hash()));
    }

    #[test]
    fn test_query_dag_returns_empty_for_unpopulated_heights() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Query heights above the chain -- should return empty
        let entries = store.query_dag(5, 10);
        assert!(entries.is_empty());
    }

    #[test]
    fn test_query_dag_shows_has_block_data_false_for_header_only() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Organise header only (no block data stored)
        let share = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        let mut batch = Store::get_write_batch();
        store.organise_header(&share.header, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let entries = store.query_dag(1, 1);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].blockhash, share.block_hash());
        assert!(!entries[0].has_block_data);
    }

    /// A dense height is served whole: the confirmed block that sorts above
    /// the 20 smallest hashes is included, where the 1.0.0 walk drops it.
    #[test]
    fn test_get_headers_after_serves_every_block_at_dense_height() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();
        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        //* Mine 26 children of genesis. The one with the largest hash becomes
        //* the confirmed block, so a 20-per-height cap would leave it out.
        let mut siblings: Vec<ShareBlock> = (1..=26)
            .map(|nonce| {
                TestShareBlockBuilder::new()
                    .prev_share_blockhash(genesis.block_hash().to_string())
                    .nonce(nonce)
                    .build()
            })
            .collect();
        siblings.sort_by_key(|block| block.block_hash());
        let chain_block = siblings.pop().unwrap();
        store.push_to_confirmed_chain(&chain_block).unwrap();
        siblings
            .iter()
            .for_each(|sibling| store.store_with_valid_metadata(sibling));
        let child = TestShareBlockBuilder::new()
            .prev_share_blockhash(chain_block.block_hash().to_string())
            .nonce(1000)
            .build();
        store.push_to_confirmed_chain(&child).unwrap();

        //* Serving order: height 1 ascending by hash (chain block last), then
        //* the child at height 2.
        let mut expected: Vec<BlockHash> =
            siblings.iter().map(|block| block.block_hash()).collect();
        expected.push(chain_block.block_hash());
        expected.push(child.block_hash());

        let served: Vec<BlockHash> = store
            .get_headers_after(&[genesis.block_hash()], None, &BlockHash::all_zeros(), 100)
            .unwrap()
            .iter()
            .map(|header| header.block_hash())
            .collect();
        assert_eq!(served, expected);

        //* The 1.0.0 walk truncates height 1 and leaves the chain block out,
        //* which is the sync wall this walk removes.
        let legacy = store
            .get_blockhashes_for_locator(&[genesis.block_hash()], &BlockHash::all_zeros(), 100)
            .unwrap();
        assert!(!legacy.contains(&chain_block.block_hash()));
    }

    /// Pages stop at exactly the limit, even inside a height, and resuming
    /// after the last served block continues with no gaps or duplicates.
    #[test]
    fn test_get_headers_after_pages_mid_height_and_resumes() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();
        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        //* Mine 26 children of genesis. The one with the largest hash becomes
        //* the confirmed block, so a 20-per-height cap would leave it out.
        let mut siblings: Vec<ShareBlock> = (1..=26)
            .map(|nonce| {
                TestShareBlockBuilder::new()
                    .prev_share_blockhash(genesis.block_hash().to_string())
                    .nonce(nonce)
                    .build()
            })
            .collect();
        siblings.sort_by_key(|block| block.block_hash());
        let chain_block = siblings.pop().unwrap();
        store.push_to_confirmed_chain(&chain_block).unwrap();
        siblings
            .iter()
            .for_each(|sibling| store.store_with_valid_metadata(sibling));
        let child = TestShareBlockBuilder::new()
            .prev_share_blockhash(chain_block.block_hash().to_string())
            .nonce(1000)
            .build();
        store.push_to_confirmed_chain(&child).unwrap();

        //* Serving order: height 1 ascending by hash (chain block last), then
        //* the child at height 2.
        let mut expected: Vec<BlockHash> =
            siblings.iter().map(|block| block.block_hash()).collect();
        expected.push(chain_block.block_hash());
        expected.push(child.block_hash());

        let locator = [genesis.block_hash()];
        let first_page: Vec<BlockHash> = store
            .get_headers_after(&locator, None, &BlockHash::all_zeros(), 10)
            .unwrap()
            .iter()
            .map(|header| header.block_hash())
            .collect();
        let second_page: Vec<BlockHash> = store
            .get_headers_after(
                &locator,
                first_page.last().copied(),
                &BlockHash::all_zeros(),
                10,
            )
            .unwrap()
            .iter()
            .map(|header| header.block_hash())
            .collect();
        let third_page: Vec<BlockHash> = store
            .get_headers_after(
                &locator,
                second_page.last().copied(),
                &BlockHash::all_zeros(),
                10,
            )
            .unwrap()
            .iter()
            .map(|header| header.block_hash())
            .collect();

        //* Two full pages inside height 1, then a short page with the rest of
        //* height 1 and the child, which tells the receiver it is done.
        assert_eq!(first_page, expected[..10]);
        assert_eq!(second_page, expected[10..20]);
        assert_eq!(third_page, expected[20..]);
        assert_eq!(third_page.len(), 7);
    }

    /// A resume point this node does not know falls back to the locator.
    #[test]
    fn test_get_headers_after_unknown_resume_point_falls_back_to_locator() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();
        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        //* Mine 26 children of genesis. The one with the largest hash becomes
        //* the confirmed block, so a 20-per-height cap would leave it out.
        let mut siblings: Vec<ShareBlock> = (1..=26)
            .map(|nonce| {
                TestShareBlockBuilder::new()
                    .prev_share_blockhash(genesis.block_hash().to_string())
                    .nonce(nonce)
                    .build()
            })
            .collect();
        siblings.sort_by_key(|block| block.block_hash());
        let chain_block = siblings.pop().unwrap();
        store.push_to_confirmed_chain(&chain_block).unwrap();
        siblings
            .iter()
            .for_each(|sibling| store.store_with_valid_metadata(sibling));
        let child = TestShareBlockBuilder::new()
            .prev_share_blockhash(chain_block.block_hash().to_string())
            .nonce(1000)
            .build();
        store.push_to_confirmed_chain(&child).unwrap();

        //* Serving order: height 1 ascending by hash (chain block last), then
        //* the child at height 2.
        let mut expected: Vec<BlockHash> =
            siblings.iter().map(|block| block.block_hash()).collect();
        expected.push(chain_block.block_hash());
        expected.push(child.block_hash());

        let unknown = BlockHash::from_byte_array([7u8; 32]);
        let served: Vec<BlockHash> = store
            .get_headers_after(
                &[genesis.block_hash()],
                Some(unknown),
                &BlockHash::all_zeros(),
                100,
            )
            .unwrap()
            .iter()
            .map(|header| header.block_hash())
            .collect();

        assert_eq!(served, expected);
    }

    /// A resume point marked invalid since the previous page is no longer
    /// served, so the walk falls back to the locator and skips it.
    #[test]
    fn test_get_headers_after_invalid_resume_point_falls_back_to_locator() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();
        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        //* Mine 26 children of genesis. The one with the largest hash becomes
        //* the confirmed block, so a 20-per-height cap would leave it out.
        let mut siblings: Vec<ShareBlock> = (1..=26)
            .map(|nonce| {
                TestShareBlockBuilder::new()
                    .prev_share_blockhash(genesis.block_hash().to_string())
                    .nonce(nonce)
                    .build()
            })
            .collect();
        siblings.sort_by_key(|block| block.block_hash());
        let chain_block = siblings.pop().unwrap();
        store.push_to_confirmed_chain(&chain_block).unwrap();
        siblings
            .iter()
            .for_each(|sibling| store.store_with_valid_metadata(sibling));
        let child = TestShareBlockBuilder::new()
            .prev_share_blockhash(chain_block.block_hash().to_string())
            .nonce(1000)
            .build();
        store.push_to_confirmed_chain(&child).unwrap();

        //* Serving order: height 1 ascending by hash (chain block last), then
        //* the child at height 2.
        let mut expected: Vec<BlockHash> =
            siblings.iter().map(|block| block.block_hash()).collect();
        expected.push(chain_block.block_hash());
        expected.push(child.block_hash());

        let invalidated = siblings[3].block_hash();
        let mut batch = Store::get_write_batch();
        store.mark_invalid(&invalidated, None, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let served: Vec<BlockHash> = store
            .get_headers_after(
                &[genesis.block_hash()],
                Some(invalidated),
                &BlockHash::all_zeros(),
                100,
            )
            .unwrap()
            .iter()
            .map(|header| header.block_hash())
            .collect();

        let expected_without_invalid: Vec<BlockHash> = expected
            .iter()
            .copied()
            .filter(|hash| *hash != invalidated)
            .collect();
        assert_eq!(served, expected_without_invalid);
    }

    /// The walk stops right after the stop hash, even inside a height.
    #[test]
    fn test_get_headers_after_stops_at_stop_hash() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();
        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        //* Mine 26 children of genesis. The one with the largest hash becomes
        //* the confirmed block, so a 20-per-height cap would leave it out.
        let mut siblings: Vec<ShareBlock> = (1..=26)
            .map(|nonce| {
                TestShareBlockBuilder::new()
                    .prev_share_blockhash(genesis.block_hash().to_string())
                    .nonce(nonce)
                    .build()
            })
            .collect();
        siblings.sort_by_key(|block| block.block_hash());
        let chain_block = siblings.pop().unwrap();
        store.push_to_confirmed_chain(&chain_block).unwrap();
        siblings
            .iter()
            .for_each(|sibling| store.store_with_valid_metadata(sibling));
        let child = TestShareBlockBuilder::new()
            .prev_share_blockhash(chain_block.block_hash().to_string())
            .nonce(1000)
            .build();
        store.push_to_confirmed_chain(&child).unwrap();

        //* Serving order: height 1 ascending by hash (chain block last), then
        //* the child at height 2.
        let mut expected: Vec<BlockHash> =
            siblings.iter().map(|block| block.block_hash()).collect();
        expected.push(chain_block.block_hash());
        expected.push(child.block_hash());

        let served: Vec<BlockHash> = store
            .get_headers_after(&[genesis.block_hash()], None, &expected[4], 100)
            .unwrap()
            .iter()
            .map(|header| header.block_hash())
            .collect();

        assert_eq!(served, expected[..5]);
    }
}
