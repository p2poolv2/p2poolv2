// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

mod bitcoin_block_validation;

use super::share_block::{MAX_POOL_TARGET, ShareHeader};
use crate::accounting::OutputPair;
use crate::accounting::payout::payout_distribution::{
    MAX_DONATION_AND_FEE_BASIS_POINTS, append_proportional_distribution, include_address_and_cut,
};
#[cfg(test)]
#[mockall_double::double]
use crate::accounting::payout::sharechain_pplns::PplnsWindow;
#[cfg(not(test))]
use crate::accounting::payout::sharechain_pplns::PplnsWindow;
use crate::accounting::payout::sharechain_pplns::pplns_window::{
    COINBASE_MATURITY, PAYOUT_DEPTH, WindowError,
};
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
use crate::shares::coinbase_proof::CoinbaseProof;
use crate::shares::share_block::{
    ShareBlock, ShareTransaction, SpendingPrevouts, extract_spending_prevouts,
    first_coinbase_after_index_zero, is_terminal_blockhash,
};
use crate::shares::share_commitment::ShareCommitment;
use crate::shares::transactions::coinbase::{
    build_sharechain_coinbase_for_witness_root, compute_witness_root,
};
use crate::sim_overrides;
use crate::store::block_tx_metadata::{BlockMetadata, Status};
use crate::store::dag_store::MAX_UNCLES_DEPTH;
use crate::store::transaction_store::PrevoutCheck;
use crate::store::writer::StoreError;
use crate::stratum::work::coinbase::{
    build_bitcoin_coinbase_transaction, parse_bitcoin_coinbase_fields,
};
use crate::stratum::work::gbt::compute_merkle_root_from_branches;
use crate::utils::time_provider::{SystemTimeProvider, TimeProvider};
use bitcoin::{
    Address, Amount, BlockHash, CompactTarget, Target, Transaction, TxMerkleNode,
    transaction::Version,
};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, RwLock};

/// Why a validation check failed, so callers can react appropriately.
///
/// The distinction turns on *when* the check runs and what data it needs:
///
/// - `Consensus`: a rule was broken with all required data present. The block
///   is genuinely invalid and is marked `Invalid`.
/// - `StoreAccess`: a read against the store itself failed -- a RocksDB error
///   or an undecodable row -- or a chain-context check could not read data
///   whose absence can only mean corruption. Those checks run only once a
///   block's parent is validated (the organise worker gates on this), so the
///   organise worker treats this as fatal rather than wrongly marking a valid
///   block Invalid. It must never be used for a verdict a peer's block can
///   provoke, or any peer could shut the node down.
/// - `Recoverable`: a check could not be decided because data it needs is
///   unavailable but can still arrive -- an uncle, the parent, or an ancestor
///   header not yet synced. This is neither a rule violation nor corruption:
///   the block is left for a later retry (the block receiver buffers
///   pre-context dependencies), so it is never marked `Invalid` and never
///   fatal.
/// - `Unresolvable`: a check could not be decided and never will be on this
///   node, because what it needs is gone rather than late -- a PPLNS anchor
///   below the span of confirmed entries the window retains. Retrying cannot
///   help: the window's oldest entry only moves forward with the confirmed
///   tip, so the condition strictly worsens. The block is dropped without a
///   verdict. Never `Invalid`: another node retaining more, or sitting at an
///   earlier tip, may well judge the same block valid, and a permanent verdict
///   would bar its branch forever.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    /// A consensus rule was broken with all required data present.
    Consensus,
    /// A chain-context check could not read data that must exist.
    StoreAccess,
    /// A pre-context check is missing a dependency that can still arrive.
    Recoverable,
    /// A check needs data this node no longer retains, so no retry can decide
    /// it. The block is dropped without a verdict.
    Unresolvable,
}

/// Validation error: a descriptive message plus its failure kind.
#[derive(Debug)]
pub struct ValidationError {
    message: String,
    kind: FailureKind,
}

impl ValidationError {
    /// Create a consensus-violation error. The block is genuinely invalid.
    pub fn consensus(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind: FailureKind::Consensus,
        }
    }

    /// Create a store/data-access error: the read failed, or data whose
    /// absence can only mean corruption could not be read. Never use this for
    /// a verdict a peer-supplied block can provoke: the organise worker treats
    /// it as fatal.
    pub fn store_access(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind: FailureKind::StoreAccess,
        }
    }

    /// Create a recoverable error: data the check needs (an uncle, the parent,
    /// an ancestor header, or a resolvable PPLNS anchor) is not available, so
    /// the block cannot be judged now. It is left for a later retry, never
    /// marked Invalid and never fatal.
    pub fn recoverable(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind: FailureKind::Recoverable,
        }
    }

    /// Create an unresolvable error: the check needs data this node no longer
    /// retains, so no retry can decide it. The block is dropped without a
    /// verdict, never marked Invalid and never fatal.
    pub fn unresolvable(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            kind: FailureKind::Unresolvable,
        }
    }

    /// The failure kind, used by the organise worker to decide between marking
    /// the block Invalid and treating the failure as fatal.
    pub fn kind(&self) -> FailureKind {
        self.kind
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.message)
    }
}

impl std::error::Error for ValidationError {}

/// Maximum uncles in a share block header
pub const MAX_UNCLES: usize = 3;
/// Maximum number of seconds a share timestamp may be ahead of the local clock.
pub const MAX_FUTURE_TIME_SECS: u64 = 120;
/// Number of ancestor share headers used to compute median time past.
pub const MTP_WINDOW: usize = 11;
/// Maximum size of a share block's body, limited to 200kB: its share
/// transactions plus the bitcoin coinbase it carries. The header and the
/// coinbase merkle branch are bounded by their decoders.
pub const BLOCK_TXS_SIZE_LIMIT: u32 = 200 * 1024;
/// Maximum number of transactions allowed in a share block
pub const TXS_COUNT_LIMIT: u32 = 100;
/// Maximum total sigop cost allowed in a share block (matches Bitcoin consensus).
pub const MAX_BLOCK_SIGOPS_COST: usize = 80_000;

/// Total value the bitcoin coinbase pays out, in satoshis.
///
/// This is the value payout validation divides among the PPLNS window. The
/// coinbase is fixed by the proof of work.
///
/// A total above `Amount::MAX_MONEY`, or one that overflows, is
/// a malformed coinbase.
fn bitcoin_coinbase_value(coinbase: &Transaction) -> Result<u64, ValidationError> {
    coinbase
        .output
        .iter()
        .try_fold(Amount::ZERO, |total, output| {
            total.checked_add(output.value)
        })
        .filter(|total| *total <= Amount::MAX_MONEY)
        .map(Amount::to_sat)
        .ok_or_else(|| {
            ValidationError::consensus("Bitcoin coinbase output total exceeds the money supply")
        })
}

/// Refuse a share whose `time` is more than `MAX_FUTURE_TIME_SECS` ahead
/// of the local clock.
///
/// The verdict depends on the local clock and changes as time passes, so a
/// failure is `Recoverable`: the share is refused, never marked Invalid, and
/// is accepted when offered again once its time has come.
fn check_not_too_far_in_future(
    share_time: u32,
    time_provider: &dyn TimeProvider,
) -> Result<(), ValidationError> {
    let current_time = time_provider.seconds_since_epoch();
    let share_timestamp = u64::from(share_time);
    if share_timestamp > current_time + MAX_FUTURE_TIME_SECS {
        return Err(ValidationError::recoverable(format!(
            "Share timestamp {share_timestamp} is more than {MAX_FUTURE_TIME_SECS} seconds ahead of local time {current_time}"
        )));
    }
    Ok(())
}

/// Check whether a block is in the PPLNS zone (needing full
/// validation) or the prune zone (PoW-only validation).
///
/// The PPLNS zone spans `PAYOUT_DEPTH`, the maturity depth plus the PPLNS
/// window, so every share a coinbase near the tip can pay is fully validated.
///
/// PPLNS zone: block_height > tip_height - PAYOUT_DEPTH
/// Prune zone: everything else below that height
pub fn is_within_payout_depth(block_height: u32, tip_height: u32) -> bool {
    block_height > tip_height.saturating_sub(PAYOUT_DEPTH as u32)
}

/// Validate that no transaction after the share coinbase is
/// coinbase-shaped.
///
/// The coinbase is the transaction at index 0. Any transaction with a
/// single null-prevout input is coinbase-shaped, so a peer can put one
/// at a later index without copying anything. It is not part of
/// `validate_body_matches_header`: the header commits to it, so the block
/// itself is bad, not a bad copy of it.
///
/// Reads only the block, so `handle_share_block` runs it before the block
/// is buffered or stored; the store would refuse it anyway (see
/// `add_sharechain_txs`). Both validation tiers run it too, so such a block
/// is Invalid at any depth, including below the PPLNS depth, where
/// transactions are not otherwise validated.
pub fn validate_coinbase_only_at_index_zero(share: &ShareBlock) -> Result<(), ValidationError> {
    match first_coinbase_after_index_zero(&share.transactions) {
        Some((position, transaction)) => Err(ValidationError::consensus(format!(
            "Share transaction {} at index {position} is a coinbase; only index 0 may be",
            transaction.compute_txid()
        ))),
        None => Ok(()),
    }
}

/// Look up a block's height and the candidate tip height from the store,
/// then determine whether the block is in the PPLNS zone.
///
/// Returns `Ok(true)` for PPLNS zone (full validation), `Ok(false)` for
/// prune zone (PoW-only). Defaults to PPLNS zone when metadata is not
/// yet available (race with async store writes for locally mined or
/// recently received blocks). Returns `Err` only for real store
/// failures (Database, ChannelClosed, Serialization).
pub fn check_pplns_zone(
    blockhash: &BlockHash,
    chain_store_handle: &ChainStoreHandle,
) -> Result<bool, String> {
    let block_height = match chain_store_handle.get_block_metadata(blockhash) {
        Ok(metadata) => match metadata.expected_height {
            Some(height) => height,
            None => return Ok(true),
        },
        Err(StoreError::NotFound(_)) => return Ok(true),
        Err(error) => {
            return Err(format!(
                "Failed to get block metadata for {blockhash}: {error}"
            ));
        }
    };
    let candidate_tip = chain_store_handle
        .get_candidate_tip_height()
        .map_err(|error| format!("Failed to get candidate tip height: {error}"))?
        .unwrap_or(0);
    Ok(is_within_payout_depth(block_height, candidate_tip))
}

/// Trait for share validation operations.
///
/// Provides methods to validate share headers, share blocks, uncles,
/// pool difficulty, and timestamps. Use `DefaultShareValidator` for
/// the production implementation.
pub trait ShareValidator {
    /// Validate that the bitcoin header in the share header meets the pool difficulty.
    ///
    /// Also validates that the advertised bits in the share header match
    /// the pool difficulty as computed by our node.
    ///
    /// Looks up the parent share in the chain store to obtain the parent timestamp
    /// and height, then uses the stored pool difficulty to calculate the expected
    /// target for this share. Returns an error if the bitcoin block hash does not
    /// meet the calculated target.
    fn validate_with_pool_difficulty(
        &self,
        share_header: &ShareHeader,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<(), ValidationError>;

    /// Validate the share block, returning ValidationError in case of failure.
    ///
    /// Returns Ok immediately if the block's metadata status is already
    /// BlockValid, allowing re-scheduled blocks (e.g. children of a
    /// newly validated parent) to skip redundant validation while still
    /// proceeding through organise_block.
    fn validate_share_block(
        &self,
        share: &ShareBlock,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<(), ValidationError>;

    /// Validate a share block that is below the PPLNS depth (in the
    /// prune zone). Only checks the coinbase proof, that the body matches
    /// the header, that no transaction after the coinbase is coinbase-shaped,
    /// PoW, uncles, block size, and transaction count. Skips
    /// the bitcoin payout, transaction structure, and script validation
    /// since these blocks will not participate in PPLNS accounting.
    fn validate_below_pplns_depth(
        &self,
        share: &ShareBlock,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<(), ValidationError>;

    /// Validate uncles as a pure function of chain shape: count within
    /// MAX_UNCLES, no duplicates, and the structural position rules. Whether an
    /// uncle's block body is stored is checked separately, and only for blocks
    /// inside the PPLNS zone.
    ///
    /// Needs only headers and metadata, never bodies, so it runs before a
    /// peer's header is organised (header sync and block receipt) as well as
    /// during block validation. Organising may make a header a candidate, so
    /// a header that breaks the uncle rules is refused before it can become
    /// one.
    fn validate_uncles(
        &self,
        share_header: &ShareHeader,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<(), ValidationError>;

    /// Validate the share timestamp.
    ///
    /// Enforces two rules:
    /// 1. Share `header.time` must be strictly greater than the median time
    ///    of the previous 11 share-chain ancestors (median time past).
    /// 2. Share `header.time` must not be more than `MAX_FUTURE_TIME_SECS`
    ///    seconds ahead of the local clock. This is also checked on arrival
    ///    by `validate_header_on_arrival`; a failure here is
    ///    `Recoverable` (only reachable if the clock moved backwards), never
    ///    a reason to mark the share Invalid.
    fn validate_timestamp(
        &self,
        share: &ShareBlock,
        chain_store_handle: &ChainStoreHandle,
        time_provider: &dyn TimeProvider,
    ) -> Result<(), ValidationError>;

    /// Validate the block's inputs against the rules fixed by the block
    /// itself: no outpoint spent twice within the block, every outpoint
    /// present in the `Outputs` column family, every coinbase root within
    /// `PAYOUT_DEPTH` of this block, and every coinbase output mature at this
    /// block's height.
    ///
    /// Rules whose answer depends on which branch is confirmed are not checked
    /// here. See the implementation for why.
    fn validate_prevouts(
        &self,
        share: &ShareBlock,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<(), ValidationError>;

    /// Run validations that depend on the chain context.
    ///
    /// Called by the organise worker just before promoting a block, when the
    /// parent is guaranteed `BlockValid` (or confirmed). The parent may lead or
    /// fork off the confirmed tip, so these checks read the share's own ancestry
    /// (e.g. MTP walks `prev_share_blockhash`) rather than assuming a confirmed
    /// ancestor window.
    fn validate_with_chain_context(
        &self,
        share: &ShareBlock,
        chain_store_handle: &ChainStoreHandle,
        pplns_window: Arc<RwLock<PplnsWindow>>,
    ) -> Result<(), ValidationError>;

    /// Validate a share header when it arrives, before it is stored or relayed.
    ///
    /// The gate every arriving header passes: per header at header sync, and
    /// at the block admission gate in `handle_share_block`. Cheap, with no
    /// parent or store lookups; full pool difficulty and chain-context
    /// validation happen later, once the block is stored.
    ///
    /// Checks donation and fee, the miner address, uncle count, that header's
    /// meets the header's own declared bits target, and that the declared
    /// target is no easier than MAX_POOL_TARGET.
    ///
    /// Also refuses a header more than `MAX_FUTURE_TIME_SECS` ahead of the
    /// local clock, with a `Recoverable` error, so a far-future share is
    /// never stored or relayed and its descendants cannot be built on the
    /// easy ASERT target its time would give them.
    fn validate_header_on_arrival(&self, share_header: &ShareHeader)
    -> Result<(), ValidationError>;

    /// Validate that the header's share commitment ends the coinbase of its
    /// bitcoin block, using the header's `CoinbaseProof` and `branch`, the
    /// coinbase merkle branch.
    ///
    /// This is what binds a header to its proof of work: without it one
    /// bitcoin header replays under unlimited share fields. It needs no store,
    /// body or PPLNS read, so it runs at the DoS gates beside
    /// `validate_header_on_arrival` -- header sync and block receipt
    /// -- as well as in block validation.
    fn validate_coinbase_proof(
        &self,
        share_header: &ShareHeader,
        branch: &[TxMerkleNode],
    ) -> Result<(), ValidationError>;

    /// Validate that the block's body is the one its header binds.
    ///
    /// The header binds the share transactions through its proof's
    /// `share_witness_root`, which the proof of work commits to: the
    /// non-coinbase transactions must each appear once and have that witness
    /// root, and the share coinbase must be the one the header implies
    /// (`build_sharechain_coinbase_for_witness_root`). The bitcoin coinbase
    /// must have the txid the header's proof gives and no witness, which the
    /// txid does not cover.
    ///
    /// Part of the ddos prevention gate alongside
    /// `validate_header_on_arrival` and `validate_block_size`: a block's
    /// identity is its header hash, so without this a peer can attach arbitrary
    /// transactions -- up to `BLOCK_TXS_SIZE_LIMIT` of them -- to a block whose
    /// hash says nothing about them, and have the result buffered and stored.
    /// It reads only the block itself, so it runs before the block is buffered
    /// or stored. A failure there means a bad copy of the block, not a bad
    /// block: the copy is dropped and the hash stays fetchable.
    fn validate_body_matches_header(&self, share: &ShareBlock) -> Result<(), ValidationError>;

    /// Validate that the total size of the share's transactions and its
    /// bitcoin coinbase is within `BLOCK_TXS_SIZE_LIMIT`.
    ///
    /// The bitcoin coinbase counts because it is carried and buffered with
    /// the block, and a miner can make it as large as a message allows.
    ///
    /// Part of the ddos prevention gate alongside `validate_header_on_arrival`:
    /// it reads only the block itself, so it can run before the block is
    /// buffered or stored. Without it the only size bound on an
    /// incoming block is the transport's `MAX_P2P_MESSAGE_SIZE`, letting one
    /// minimum-difficulty share pin far more memory than it costs to produce.
    fn validate_block_size(&self, share: &ShareBlock) -> Result<(), ValidationError>;

    /// Return a reference to the pool difficulty anchored at the chain genesis.
    ///
    /// Used by header-sync validation to run ASERT checks without rebuilding a
    /// fresh PoolDifficulty on every batch.
    fn pool_difficulty(&self) -> &PoolDifficulty;
}

/// Production implementation of ShareValidator.
///
/// Stores a `PoolDifficulty` instance initialised at construction time,
/// avoiding repeated builds on each validation call.
pub struct DefaultShareValidator {
    pool_difficulty: PoolDifficulty,
    /// Time provider used to enforce the future-time bound on share timestamps.
    time_provider: Arc<dyn TimeProvider + Send + Sync>,
}

impl DefaultShareValidator {
    /// Create a new DefaultShareValidator with the given pool difficulty. Uses
    /// `SystemTimeProvider` for timestamp validation.
    ///
    /// No node-local value decides payout validity: the pool signature is
    /// read from each block's own coinbase, and the PPLNS window is the fixed
    /// `PPLNS_WINDOW_SHARES` shares below the immature ones (see
    /// `COINBASE_MATURITY`).
    pub fn new(pool_difficulty: PoolDifficulty) -> Self {
        Self::with_time_provider(pool_difficulty, Arc::new(SystemTimeProvider))
    }

    /// Create a new DefaultShareValidator with an explicit time provider.
    pub fn with_time_provider(
        pool_difficulty: PoolDifficulty,
        time_provider: Arc<dyn TimeProvider + Send + Sync>,
    ) -> Self {
        Self {
            pool_difficulty,
            time_provider,
        }
    }

    /// Require the block body of every uncle to be stored.
    ///
    /// Only the in-zone tier needs this. A block below the PPLNS zone is
    /// validated on PoW alone -- its own transactions are never read -- so
    /// demanding its uncles' transactions would hold it to a stricter standard
    /// than the block itself.
    ///
    /// Tiering it is also what keeps this in step with the BlockReceiver's
    /// admission gate, which exempts uncles below `prune_height` because their
    /// bodies are never fetched. The two boundaries are a full window apart and
    /// the gap covers the exemption with room to spare: an uncle sits at most
    /// `MAX_UNCLES_DEPTH` below its nephew, so a nephew whose uncle is below
    /// `prune_height` (`tip - 2 * PAYOUT_DEPTH`) is itself far below
    /// the zone boundary (`tip - PAYOUT_DEPTH`) and never reaches
    /// this check. Ungated, such a block is admitted, stored, and then fails
    /// validation forever on a body nothing will ever fetch.
    fn validate_uncle_bodies_present(
        &self,
        share: &ShareBlock,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<(), ValidationError> {
        for uncle in &share.header.uncles {
            if !chain_store_handle.share_block_exists(uncle) {
                return Err(ValidationError::recoverable(format!(
                    "Uncle {uncle} not found in store"
                )));
            };
        }
        Ok(())
    }

    /// Validate each uncle's position relative to the nephew: strictly below
    /// the nephew's height, no deeper than `MAX_UNCLES_DEPTH`, not on the
    /// nephew's own ancestry, and not already listed as an uncle by one of
    /// the nephew's ancestors.
    ///
    /// The depth bound keeps every valid uncle inside the PPLNS window. The
    /// ancestry check is what makes it safe to accept an uncle that happens to
    /// be on the confirmed chain: a block is only ever double-counted in a
    /// payout window (paid as a chain entry and again as an uncle) when a share
    /// references its own ancestor. Rejecting ancestor uncles removes that
    /// double-count structurally -- as a pure function of chain shape
    ///
    /// The reuse check makes an uncle count at most once per chain, so its
    /// work and payout are never counted twice. It looks only at uncles listed
    /// by ancestors, not at uncles of uncles: two racing nephews may both list
    /// the same uncle, and the losing one may still be an uncle itself. An
    /// honest miner can never violate it, because it depends only on the
    /// parent chain the miner builds on.
    ///
    /// The nephew's height is derived from its parent (`prev_share_blockhash`),
    /// matching how the other chain-context checks resolve height. Parent and
    /// uncle metadata are read in a single batch to avoid per-uncle lookups.
    fn validate_uncle_positions(
        &self,
        share_header: &ShareHeader,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<(), ValidationError> {
        if share_header.uncles.is_empty() {
            return Ok(());
        }

        let parent_hash = share_header.prev_share_blockhash;
        let mut hashes = Vec::with_capacity(1 + share_header.uncles.len());
        hashes.push(parent_hash);
        hashes.extend_from_slice(&share_header.uncles);
        let metadata_by_hash: HashMap<BlockHash, BlockMetadata> = chain_store_handle
            .get_block_metadata_batch(&hashes)
            .map_err(|error| {
                ValidationError::store_access(format!(
                    "Failed to read metadata for uncle position check: {error}"
                ))
            })?
            .into_iter()
            .collect();

        let parent_height = metadata_by_hash
            .get(&parent_hash)
            .ok_or_else(|| {
                ValidationError::recoverable(format!(
                    "Parent share {parent_hash} metadata not found for uncle position check"
                ))
            })?
            .expected_height
            .ok_or_else(|| {
                ValidationError::recoverable(format!(
                    "Parent share {parent_hash} has no expected height for uncle position check"
                ))
            })?;
        let nephew_height = parent_height + 1;

        let (ancestors, uncles_listed_by_ancestors) =
            self.collect_recent_ancestors(parent_hash, chain_store_handle)?;

        for uncle in &share_header.uncles {
            let uncle_height = metadata_by_hash
                .get(uncle)
                .ok_or_else(|| {
                    ValidationError::recoverable(format!(
                        "Uncle {uncle} metadata not found for position check"
                    ))
                })?
                .expected_height
                .ok_or_else(|| {
                    ValidationError::recoverable(format!(
                        "Uncle {uncle} has no expected height for position check"
                    ))
                })?;

            if uncle_height >= nephew_height {
                return Err(ValidationError::consensus(format!(
                    "Uncle {uncle} at height {uncle_height} is not below nephew height {nephew_height}"
                )));
            }
            if nephew_height - uncle_height > MAX_UNCLES_DEPTH as u32 {
                return Err(ValidationError::consensus(format!(
                    "Uncle {uncle} at height {uncle_height} is more than {MAX_UNCLES_DEPTH} below nephew height {nephew_height}"
                )));
            }
            if ancestors.contains(uncle) {
                return Err(ValidationError::consensus(format!(
                    "Uncle {uncle} is an ancestor of the nephew"
                )));
            }
            if uncles_listed_by_ancestors.contains(uncle) {
                return Err(ValidationError::consensus(format!(
                    "Uncle {uncle} is already listed by an ancestor of the nephew"
                )));
            }
        }
        Ok(())
    }

    /// Collect the nephew's ancestor hashes within `MAX_UNCLES_DEPTH` by
    /// following parent pointers from `parent_hash` (the nephew's direct
    /// parent), along with the uncles those ancestors list.
    ///
    /// Returns `(ancestors, uncles_listed_by_ancestors)`. The walk covers
    /// exactly the heights a valid uncle can occupy, so an uncle on the
    /// nephew's own ancestry is always in `ancestors`. Any ancestor that could
    /// have listed a valid uncle sits between the uncle and the nephew, inside
    /// the same walk, so an uncle already listed on this chain is always in
    /// `uncles_listed_by_ancestors`.
    fn collect_recent_ancestors(
        &self,
        parent_hash: BlockHash,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<(HashSet<BlockHash>, HashSet<BlockHash>), ValidationError> {
        let mut ancestors = HashSet::with_capacity(MAX_UNCLES_DEPTH as usize);
        let mut uncles_listed_by_ancestors =
            HashSet::with_capacity(MAX_UNCLES_DEPTH as usize * MAX_UNCLES);
        let mut current = parent_hash;
        let mut steps = 0;
        while steps < MAX_UNCLES_DEPTH as usize && !is_terminal_blockhash(&current) {
            ancestors.insert(current);
            let header = chain_store_handle.get_share_header(&current).map_err(|_| {
                ValidationError::recoverable(format!(
                    "Ancestor {current} header not found for uncle ancestry check"
                ))
            })?;
            uncles_listed_by_ancestors.extend(header.uncles.iter().copied());
            current = header.prev_share_blockhash;
            steps += 1;
        }
        Ok((ancestors, uncles_listed_by_ancestors))
    }

    /// Validate that the total number of transactions does not exceed TXS_COUNT_LIMIT.
    fn validate_transaction_count(&self, share: &ShareBlock) -> Result<(), ValidationError> {
        let count = share.transactions.len() as u32;
        if count > TXS_COUNT_LIMIT {
            return Err(ValidationError::consensus(format!(
                "Transaction count {count} exceeds limit of {TXS_COUNT_LIMIT}"
            )));
        }
        Ok(())
    }

    /// Validate scripts and signatures for all non-coinbase transactions.
    ///
    /// Iterates over each non-coinbase transaction, collects spent outputs
    /// from the chain store, and verifies each input script using
    /// libbitcoinconsensus. Coinbase transactions are skipped since they
    /// have no inputs to validate.
    /// Validate scripts, input/output values, and sigop cost for all
    /// transactions in the share block.
    ///
    /// Collects spent outputs once per non-coinbase transaction and runs
    /// script verification, input-vs-output value checks, and sigop cost
    /// accumulation in a single pass. The coinbase contributes sigop cost
    /// but is exempt from script and value validation.
    fn validate_scripts_values_and_sigops(
        &self,
        share: &ShareBlock,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<(), ValidationError> {
        let mut total_sigop_cost: usize = 0;

        for (index, transaction) in share.transactions.iter().enumerate() {
            if index == 0 {
                let coinbase_sigop_cost = transaction.0.total_sigop_cost(|_outpoint| None);
                total_sigop_cost = total_sigop_cost.saturating_add(coinbase_sigop_cost);
            } else {
                let txid = transaction.compute_txid();
                let spent_outputs =
                    Self::collect_spent_outputs(transaction, chain_store_handle, &txid)?;
                Self::validate_scripts_for_tx(transaction, &spent_outputs, &txid)?;
                Self::validate_input_output_values(transaction, &spent_outputs, &txid)?;
                let tx_sigop_cost =
                    Self::compute_transaction_sigop_cost(transaction, &spent_outputs);
                total_sigop_cost = total_sigop_cost.saturating_add(tx_sigop_cost);
            }
        }

        if total_sigop_cost > MAX_BLOCK_SIGOPS_COST {
            return Err(ValidationError::consensus(format!(
                "Block sigop cost {total_sigop_cost} exceeds maximum {MAX_BLOCK_SIGOPS_COST}"
            )));
        }
        Ok(())
    }

    /// Collect all spent outputs for a transaction from the chain store.
    ///
    /// Uses a batch query to fetch all previous outputs in a single
    /// store call. Taproot verification requires the full set of spent
    /// outputs for signature hashing, so all outputs are collected
    /// upfront. Returns (input_index, TxOut) pairs in input order.
    ///
    /// A prevout absent from the Outputs column family is a fact about the
    /// block's inputs, so it is a consensus failure and the block is marked
    /// Invalid. The BlockReceiver only admits a block once its parent's body
    /// is stored, and that holds inductively for every ancestor above the
    /// prune floor, so every output those blocks created is already in the
    /// Outputs CF by the time this runs: a missing one exists in no block
    /// this node holds. This is the same verdict validate_prevouts reaches
    /// for the same condition through PrevoutCheck::Rejected. Every other
    /// StoreError means the read itself failed, which says nothing about the
    /// block, so it must never invalidate it.
    fn collect_spent_outputs(
        transaction: &ShareTransaction,
        chain_store_handle: &ChainStoreHandle,
        txid: &bitcoin::Txid,
    ) -> Result<Vec<(usize, bitcoin::TxOut)>, ValidationError> {
        chain_store_handle
            .get_all_prevouts(&transaction.0)
            .map_err(|error| match error {
                StoreError::NotFound(_) => ValidationError::consensus(format!(
                    "Failed to look up spent outputs for transaction {txid}: {error}"
                )),
                _ => ValidationError::store_access(format!(
                    "Failed to read spent outputs for transaction {txid}: {error}"
                )),
            })
    }

    /// Verify all input scripts for a single transaction.
    ///
    /// Builds the bitcoinconsensus Utxo slice from the spent outputs and
    /// calls the consensus script verifier for each input. The Utxo
    /// struct holds raw pointers into the TxOut data, so spent_outputs
    /// must remain alive for the duration of verification.
    fn validate_scripts_for_tx(
        transaction: &ShareTransaction,
        spent_outputs: &[(usize, bitcoin::TxOut)],
        txid: &bitcoin::Txid,
    ) -> Result<(), ValidationError> {
        let serialized_tx = bitcoin::consensus::serialize(&transaction.0);

        let utxos: Vec<bitcoinconsensus::Utxo> = spent_outputs
            .iter()
            .map(|(_index, txout)| bitcoinconsensus::Utxo {
                script_pubkey: txout.script_pubkey.as_bytes().as_ptr(),
                script_pubkey_len: txout.script_pubkey.len() as u32,
                value: txout.value.to_sat() as i64,
            })
            .collect();

        for (input_index, spent_output) in spent_outputs {
            bitcoinconsensus::verify(
                spent_output.script_pubkey.as_bytes(),
                spent_output.value.to_sat(),
                &serialized_tx,
                Some(&utxos),
                *input_index,
            )
            .map_err(|error| {
                ValidationError::consensus(format!(
                    "Script verification failed for transaction {txid} input {input_index}: {error:?}"
                ))
            })?;
        }
        Ok(())
    }

    /// Check that total input value is at least total output value for a
    /// single non-coinbase transaction.
    fn validate_input_output_values(
        transaction: &ShareTransaction,
        spent_outputs: &[(usize, bitcoin::TxOut)],
        txid: &bitcoin::Txid,
    ) -> Result<(), ValidationError> {
        let mut total_input = Amount::ZERO;
        for (_index, txout) in spent_outputs {
            total_input = total_input.checked_add(txout.value).ok_or_else(|| {
                ValidationError::consensus(format!("Transaction {txid} total input value overflow"))
            })?;
        }
        if total_input > Amount::MAX_MONEY {
            return Err(ValidationError::consensus(format!(
                "Transaction {txid} total input value {total_input} exceeds maximum"
            )));
        }

        let mut total_output = Amount::ZERO;
        for output in &transaction.output {
            total_output = total_output.checked_add(output.value).ok_or_else(|| {
                ValidationError::consensus(format!(
                    "Transaction {txid} total output value overflow"
                ))
            })?;
        }

        if total_input < total_output {
            return Err(ValidationError::consensus(format!(
                "Transaction {txid} outputs {total_output} exceed inputs {total_input}"
            )));
        }
        Ok(())
    }

    /// Compute the BIP141 sigop cost for a single transaction given its
    /// spent outputs. Uses `Transaction::total_sigop_cost` which applies
    /// the correct weighting (legacy sigops * 4, witness sigops * 1).
    fn compute_transaction_sigop_cost(
        transaction: &ShareTransaction,
        spent_outputs: &[(usize, bitcoin::TxOut)],
    ) -> usize {
        let mut lookup: HashMap<bitcoin::OutPoint, &bitcoin::TxOut> =
            HashMap::with_capacity(spent_outputs.len());
        for (position, (_input_index, txout)) in spent_outputs.iter().enumerate() {
            let outpoint = transaction.input[position].previous_output;
            lookup.insert(outpoint, txout);
        }
        transaction
            .0
            .total_sigop_cost(|outpoint| lookup.get(outpoint).map(|txout| (*txout).clone()))
    }

    /// Validate each transaction in the share block (context-free checks).
    ///
    /// Checks performed on the block:
    /// - No duplicate transactions
    ///
    /// Checks performed per transaction:
    /// - Has at least one output
    /// - Non-coinbase transactions have at least one input
    /// - No duplicate inputs (non-coinbase only)
    /// - Each output value does not exceed MAX_MONEY
    /// - Total output value does not overflow or exceed MAX_MONEY
    ///
    /// Script validation and signature verification are not performed here
    /// as rust-bitcoin does not provide a script execution engine.
    fn validate_transactions(&self, share: &ShareBlock) -> Result<(), ValidationError> {
        let mut seen_txids = HashSet::with_capacity(share.transactions.len());
        for transaction in &share.transactions {
            let txid = transaction.compute_txid();
            if !seen_txids.insert(txid) {
                return Err(ValidationError::consensus(format!(
                    "Duplicate transaction {txid} in block"
                )));
            }
            if transaction.output.is_empty() {
                return Err(ValidationError::consensus(format!(
                    "Transaction {txid} has no outputs",
                )));
            }

            if !transaction.is_coinbase() && transaction.input.is_empty() {
                return Err(ValidationError::consensus(format!(
                    "Non-coinbase transaction {txid} has no inputs",
                )));
            }

            if !transaction.is_coinbase() {
                let capacity = transaction.input.len();
                let mut seen_outpoints = HashSet::with_capacity(capacity);
                for input in &transaction.input {
                    if !seen_outpoints.insert(input.previous_output) {
                        return Err(ValidationError::consensus(format!(
                            "Transaction {txid} has duplicate input {}",
                            input.previous_output
                        )));
                    }
                }
            }

            let mut total_output = Amount::ZERO;
            for output in &transaction.output {
                if output.value > Amount::MAX_MONEY {
                    return Err(ValidationError::consensus(format!(
                        "Transaction {txid} output value {} exceeds maximum",
                        output.value
                    )));
                }
                total_output = total_output.checked_add(output.value).ok_or_else(|| {
                    ValidationError::consensus(format!(
                        "Transaction {txid} total output value overflow",
                    ))
                })?;
            }
            if total_output > Amount::MAX_MONEY {
                return Err(ValidationError::consensus(format!(
                    "Transaction {txid} total output value {total_output} exceeds maximum",
                )));
            }
        }
        Ok(())
    }

    /// Validate the miner address is a P2TR witness program.
    ///
    /// `ShareHeader` stores a bare `WitnessProgram`, and its decode enforces
    /// only the BIP141 2 to 40 byte bounds. Restricting that to taproot is
    /// this pool's rule, and it belongs here rather than in the codec: a node
    /// that predates a future witness version must still be able to decode a
    /// header carrying one and reject it on its merits, which is what makes
    /// widening a soft fork rather than a format break.
    ///
    /// `Address::from_witness_program` applies the same rule to anything an
    /// operator configures or a miner sends as `p2p=`. This is the same rule
    /// at the other end, for a program that arrived over the wire.
    fn validate_miner_address(&self, share_header: &ShareHeader) -> Result<(), ValidationError> {
        if !share_header.miner_address.is_p2tr() {
            return Err(ValidationError::consensus(format!(
                "Miner address is witness version {} with a {} byte program, expected version 1 with 32 bytes",
                share_header.miner_address.version().to_num(),
                share_header.miner_address.program().len()
            )));
        }
        Ok(())
    }

    /// Validate the bitcoin coinbase by reconstructing it from the share header
    /// fields and verifying the merkle root matches the bitcoin header.
    fn validate_bitcoin_coinbase(
        &self,
        share: &ShareBlock,
        chain_store_handle: &ChainStoreHandle,
        pplns_window: Arc<RwLock<PplnsWindow>>,
    ) -> Result<(), ValidationError> {
        self.validate_bitcoin_payout(share, chain_store_handle, pplns_window)?;
        Ok(())
    }

    /// Validate the bitcoin coinbase against the PPLNS window distribution.
    ///
    /// Computes the expected distribution from the PPLNS window -- the
    /// `PPLNS_WINDOW_SHARES` shares below the share's parent that are mature
    /// for this share (see `COINBASE_MATURITY`) -- reconstructs
    /// the expected coinbase transaction, and verifies that the merkle
    /// root computed from the reconstructed coinbase and the template
    /// merkle branches matches the bitcoin header's merkle root.
    ///
    /// When prev_share_blockhash is not on the confirmed chain (e.g.
    /// during a candidate chain reorg), walks backward through the
    /// store to find the confirmed ancestor and includes the
    /// intermediate candidate entries in the distribution.
    fn validate_bitcoin_payout(
        &self,
        share: &ShareBlock,
        chain_store_handle: &ChainStoreHandle,
        pplns_window: Arc<RwLock<PplnsWindow>>,
    ) -> Result<(), ValidationError> {
        let mut window = pplns_window
            .write()
            .expect("PPLNS window lock poisoned on write");

        let address_difficulty_map = window
            .get_distribution_from_start_hash(share.header.prev_share_blockhash, chain_store_handle)
            .map_err(|error| match error {
                // The anchor is below the confirmed entries this node's window
                // retains, and the window's oldest entry only moves forward
                // with the confirmed tip, so no retry can bring it back into
                // range. Drop the share without a verdict.
                WindowError::InsufficientEntries { .. } => ValidationError::unresolvable(format!(
                    "Cannot resolve PPLNS window from prev_share_blockhash: {error}"
                )),
                // A store read failed or the ancestry is not stored yet; either
                // may resolve later.
                WindowError::ReadFailure(_) => ValidationError::recoverable(format!(
                    "Failed to resolve PPLNS window from prev_share_blockhash: {error}"
                )),
            })?;

        // The total paid out is the bitcoin coinbase's own output total. The
        // admission gate has matched the coinbase to the proof of work, so this
        // is what the miner committed to; the rebuild below checks the payouts
        // divide it as the PPLNS window says.
        let coinbase_value = bitcoin_coinbase_value(&share.bitcoin_coinbase)?;

        let expected_outputs =
            Self::build_expected_outputs(&share.header, &address_difficulty_map, coinbase_value)?;
        let expected_commitment_hash = ShareCommitment::from_share_block(share).hash();

        // The aux flags, extranonce, nanosecond timestamp, pool signature and
        // witness commitment are read back from the coinbase itself. The
        // admission gate has already matched its txid to the proof of work,
        // so these are the values the miner hashed; rebuilding with them and
        // comparing the whole coinbase leaves only the payouts, the height
        // and the commitment to disagree. The pool signature in particular is
        // a tag, not consensus: nodes configured with different signatures
        // must still agree on validity.
        let fields = parse_bitcoin_coinbase_fields(&share.bitcoin_coinbase).map_err(|error| {
            ValidationError::consensus(format!("Malformed bitcoin coinbase: {error}"))
        })?;
        let reconstructed_coinbase = build_bitcoin_coinbase_transaction(
            Version::TWO,
            &expected_outputs,
            share.header.bitcoin_height as i64,
            fields.aux_flags,
            fields.witness_commitment.as_ref(),
            &fields.pool_signature,
            Some(expected_commitment_hash),
            fields.nsecs,
            Some(&fields.extranonce),
        )
        .map_err(|error| ValidationError::consensus(format!("Error building coinbase {error}")))?;

        if reconstructed_coinbase != share.bitcoin_coinbase {
            return Err(ValidationError::consensus(
                "Bitcoin coinbase is not the coinbase the PPLNS window and share fields imply",
            ));
        }

        let reconstructed_coinbase_txid = reconstructed_coinbase.compute_txid();
        let recomputed_root = compute_merkle_root_from_branches(
            reconstructed_coinbase_txid,
            &share.template_merkle_branches,
        );

        if recomputed_root != share.header.bitcoin_header.merkle_root {
            Err(ValidationError::consensus(
                "Coinbase and template merkle root don't match merkle root",
            ))
        } else {
            Ok(())
        }
    }

    /// Donation and fee are basis points. Each must be at most
    /// `MAX_DONATION_AND_FEE_BASIS_POINTS`, and so must their sum, so a share
    /// finder cannot pay itself more than 2% of a found block through them.
    fn validate_donation_and_fee(share_header: &ShareHeader) -> Result<(), ValidationError> {
        for (field, cut) in [
            ("donation", share_header.donation),
            ("fee", share_header.fee),
        ] {
            if let Some(value) = cut.filter(|cut| *cut > MAX_DONATION_AND_FEE_BASIS_POINTS) {
                return Err(ValidationError::consensus(format!(
                    "Share header {field} {value} exceeds {MAX_DONATION_AND_FEE_BASIS_POINTS} basis points"
                )));
            }
        }
        let donation = u32::from(share_header.donation.unwrap_or(0));
        let fee = u32::from(share_header.fee.unwrap_or(0));
        if donation + fee > u32::from(MAX_DONATION_AND_FEE_BASIS_POINTS) {
            return Err(ValidationError::consensus(format!(
                "Share header donation {donation} plus fee {fee} exceeds {MAX_DONATION_AND_FEE_BASIS_POINTS} basis points"
            )));
        }
        Ok(())
    }

    /// Build the expected payout outputs from share header donation/fee and PPLNS distribution.
    ///
    /// When the PPLNS window is empty (bootstrap phase), returns an error.
    fn build_expected_outputs(
        share_header: &ShareHeader,
        address_difficulty_map: &HashMap<Address, u128>,
        coinbase_value: u64,
    ) -> Result<Vec<OutputPair>, ValidationError> {
        // Stored shares may predate the header gate, so payout reconstruction
        // must reject an excessive cut rather than reaching the subtraction.
        Self::validate_donation_and_fee(share_header)?;
        if address_difficulty_map.is_empty() {
            return Err(ValidationError::consensus(
                "Can't build output from empty distribution. There should be at least one payout address",
            ));
        }

        let mut distribution = Vec::with_capacity(address_difficulty_map.len() + 2);

        let remaining_after_donation = include_address_and_cut(
            &mut distribution,
            Amount::from_sat(coinbase_value),
            &share_header.donation_address,
            share_header.donation,
        );
        let remaining_after_fees = include_address_and_cut(
            &mut distribution,
            remaining_after_donation,
            &share_header.fee_address,
            share_header.fee,
        );

        append_proportional_distribution(
            address_difficulty_map,
            remaining_after_fees,
            &mut distribution,
        )
        .map_err(|error| {
            ValidationError::consensus(format!("Failed to compute payout distribution: {error}"))
        })?;

        Ok(distribution)
    }
}

impl ShareValidator for DefaultShareValidator {
    fn validate_coinbase_proof(
        &self,
        share_header: &ShareHeader,
        branch: &[TxMerkleNode],
    ) -> Result<(), ValidationError> {
        CoinbaseProof::verify(share_header, branch)
            .map_err(|error| ValidationError::consensus(format!("Invalid coinbase proof: {error}")))
    }

    fn validate_body_matches_header(&self, share: &ShareBlock) -> Result<(), ValidationError> {
        let share_witness_root = share.header.coinbase_proof.share_witness_root;
        let (coinbase, other_share_transactions) = share
            .transactions
            .split_first()
            .ok_or_else(|| ValidationError::consensus("Share block has no transactions"))?;

        // A merkle tree pairs the last node of an odd level with itself, so
        // repeating trailing transactions keeps the root (CVE-2012-2459). Any
        // repeat makes the copy a bad copy here, before the root is compared.
        let mut seen_wtxids = HashSet::with_capacity(other_share_transactions.len());
        if let Some(repeated) = other_share_transactions
            .iter()
            .map(|transaction| transaction.compute_wtxid())
            .find(|wtxid| !seen_wtxids.insert(*wtxid))
        {
            return Err(ValidationError::consensus(format!(
                "Share transaction {repeated} appears more than once"
            )));
        }

        let computed_root = compute_witness_root(other_share_transactions);
        if computed_root != share_witness_root {
            return Err(ValidationError::consensus(format!(
                "Share transactions witness root {computed_root} does not match the header's {share_witness_root}"
            )));
        }

        // Rebuild the coinbase this share must carry and compare, rather than
        // checking its fields one at a time. That proves it is the canonical
        // coinbase, not merely a well shaped one, which is what the share unit
        // accounting needs: its txid has to be a function of the share alone.
        // Every input is bound to the proof of work: `miner_address` and the
        // witness root through the share commitment, and the weak block hash
        // is the proof of work itself.
        let expected = build_sharechain_coinbase_for_witness_root(
            &share.header.miner_address,
            share.header.bitcoin_header.block_hash(),
            share_witness_root,
        );
        if coinbase.0 != expected {
            return Err(ValidationError::consensus(
                "Share coinbase is not the coinbase this share's header implies",
            ));
        }

        // The bitcoin coinbase is not in the block hash. Its txid has to be the
        // one the header's proof gives, which the proof of work commits to
        let proof_txid = share
            .header
            .coinbase_proof
            .coinbase_txid_for(&share.header)
            .map_err(|error| {
                ValidationError::consensus(format!("Invalid coinbase proof: {error}"))
            })?;
        let coinbase_txid = share.bitcoin_coinbase.compute_txid();
        if coinbase_txid != proof_txid {
            return Err(ValidationError::consensus(format!(
                "Bitcoin coinbase txid {coinbase_txid} is not the {proof_txid} its header's proof gives"
            )));
        }
        // A txid leaves out the witness, so the txid alone does not fix it.
        // Validate the coinbase has no witness, else an attacker can send
        // conflicting block txs with a coinbase that will make the block Invalid.
        if share
            .bitcoin_coinbase
            .input
            .iter()
            .any(|input| !input.witness.is_empty())
        {
            return Err(ValidationError::consensus(
                "Bitcoin coinbase carries a witness; it is carried as hashed, without one",
            ));
        }
        Ok(())
    }

    fn validate_block_size(&self, share: &ShareBlock) -> Result<(), ValidationError> {
        let transactions_size: usize = share.transactions.iter().map(|tx| tx.total_size()).sum();
        let total_size = transactions_size + share.bitcoin_coinbase.total_size();
        if total_size > BLOCK_TXS_SIZE_LIMIT as usize {
            return Err(ValidationError::consensus(format!(
                "Block transactions and bitcoin coinbase size {total_size} exceeds limit of {BLOCK_TXS_SIZE_LIMIT}"
            )));
        }
        Ok(())
    }

    fn pool_difficulty(&self) -> &PoolDifficulty {
        &self.pool_difficulty
    }

    fn validate_with_pool_difficulty(
        &self,
        share_header: &ShareHeader,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<(), ValidationError> {
        self.validate_miner_address(share_header)?;

        let parent_hash = share_header.prev_share_blockhash;
        let parent_header = chain_store_handle
            .get_share_header(&parent_hash)
            .map_err(|_| {
                ValidationError::recoverable(format!(
                    "Parent share {parent_hash} not found in store"
                ))
            })?;

        let parent_metadata = chain_store_handle
            .get_block_metadata(&parent_hash)
            .map_err(|_| {
                ValidationError::recoverable(format!(
                    "Parent share {parent_hash} not found in store"
                ))
            })?;

        let parent_height = parent_metadata.expected_height.ok_or_else(|| {
            ValidationError::recoverable(format!("Parent share {parent_hash} not found in store"))
        })?;

        let parent_time = parent_header.time;

        let calculated_target = self
            .pool_difficulty
            .calculate_target_clamped(parent_time, parent_height);
        let target = Target::from_compact(calculated_target);
        let bitcoin_block_hash = share_header.bitcoin_header.block_hash();

        // Ensure the advertised header bits match the calculated pool target.
        if share_header.bits != calculated_target {
            return Err(ValidationError::consensus(format!(
                "Share header bits {:#010x} does not match calculated pool target {:#010x}",
                share_header.bits.to_consensus(),
                calculated_target.to_consensus()
            )));
        }

        if !sim_overrides::pow_meets(target, bitcoin_block_hash) {
            return Err(ValidationError::consensus(format!(
                "Bitcoin block hash {bitcoin_block_hash} does not meet share target {target}"
            )));
        }

        Ok(())
    }

    fn validate_header_on_arrival(
        &self,
        share_header: &ShareHeader,
    ) -> Result<(), ValidationError> {
        // An inherent check keeps ShareValidator and its mockall expectations
        // unchanged while covering both header validation entry points.
        Self::validate_donation_and_fee(share_header)?;
        check_not_too_far_in_future(share_header.time, self.time_provider.as_ref())?;
        self.validate_miner_address(share_header)?;
        if share_header.uncles.len() > MAX_UNCLES {
            return Err(ValidationError::consensus(format!(
                "Too many uncles: {} exceeds maximum of {}",
                share_header.uncles.len(),
                MAX_UNCLES
            )));
        }

        let declared_target = Target::from_compact(share_header.bits);
        let max_pool_target = Target::from_compact(CompactTarget::from_consensus(MAX_POOL_TARGET));
        if declared_target > max_pool_target {
            return Err(ValidationError::consensus(format!(
                "Share target {declared_target} is easier than maximum pool target {max_pool_target}"
            )));
        }

        let bitcoin_block_hash = share_header.bitcoin_header.block_hash();
        if !sim_overrides::pow_meets(declared_target, bitcoin_block_hash) {
            return Err(ValidationError::consensus(format!(
                "Bitcoin block hash {bitcoin_block_hash} does not meet declared target {declared_target}"
            )));
        }

        Ok(())
    }

    /// Validations run in parallel that don't require the chain context.
    fn validate_share_block(
        &self,
        share: &ShareBlock,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<(), ValidationError> {
        // A block re-delivered by a peer after it was already validated
        // reaches here again (process_share_block only short-circuits on
        // BlockValid and Invalid). Return Ok so organise_block gets another
        // chance to promote it without re-running validation.
        // Note: validate_and_emit also checks this before calling us,
        // but that check avoids duplicate organise/inv events, while
        // this one avoids redundant validation work if a caller bypasses
        // validate_and_emit.
        if chain_store_handle.has_status(&share.block_hash(), Status::BlockValid) {
            return Ok(());
        }
        self.validate_coinbase_proof(&share.header, &share.template_merkle_branches)?;
        self.validate_body_matches_header(share)?;
        validate_coinbase_only_at_index_zero(share)?;
        self.validate_with_pool_difficulty(&share.header, chain_store_handle)?;
        self.validate_uncles(&share.header, chain_store_handle)?;
        self.validate_uncle_bodies_present(share, chain_store_handle)?;
        self.validate_block_size(share)?;
        self.validate_transaction_count(share)?;
        self.validate_transactions(share)?;
        self.validate_scripts_values_and_sigops(share, chain_store_handle)?;
        Ok(())
    }

    fn validate_below_pplns_depth(
        &self,
        share: &ShareBlock,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<(), ValidationError> {
        if chain_store_handle.has_status(&share.block_hash(), Status::BlockValid) {
            return Ok(());
        }
        self.validate_coinbase_proof(&share.header, &share.template_merkle_branches)?;
        self.validate_body_matches_header(share)?;
        validate_coinbase_only_at_index_zero(share)?;
        self.validate_with_pool_difficulty(&share.header, chain_store_handle)?;
        self.validate_uncles(&share.header, chain_store_handle)?;
        self.validate_block_size(share)?;
        self.validate_transaction_count(share)?;
        Ok(())
    }

    fn validate_uncles(
        &self,
        share_header: &ShareHeader,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<(), ValidationError> {
        if share_header.uncles.len() > MAX_UNCLES {
            return Err(ValidationError::consensus(format!(
                "Too many uncles: {} exceeds maximum of {}",
                share_header.uncles.len(),
                MAX_UNCLES
            )));
        }
        let unique_uncles: HashSet<&BlockHash> = share_header.uncles.iter().collect();
        if share_header.uncles.len() != unique_uncles.len() {
            return Err(ValidationError::consensus("Share has duplicate uncles"));
        }
        self.validate_uncle_positions(share_header, chain_store_handle)?;
        Ok(())
    }

    /// Median time past is the median timestamp of up to MTP_WINDOW
    /// ancestors ending at the parent. Walk the share's own prev-pointer
    /// chain (not the confirmed index) so the check is stable even when the
    /// parent leads or forks off the confirmed tip; stop at genesis
    /// (all-zeros prev) or after MTP_WINDOW ancestors.
    fn validate_timestamp(
        &self,
        share: &ShareBlock,
        chain_store_handle: &ChainStoreHandle,
        time_provider: &dyn TimeProvider,
    ) -> Result<(), ValidationError> {
        check_not_too_far_in_future(share.header.time, time_provider)?;
        let mut ancestor_times = Vec::with_capacity(MTP_WINDOW);
        let mut current = share.header.prev_share_blockhash;
        while ancestor_times.len() < MTP_WINDOW && !is_terminal_blockhash(&current) {
            let header =
                chain_store_handle
                    .get_share_header(&current)
                    .map_err(|err| match err {
                        StoreError::NotFound(_) => ValidationError::recoverable(format!(
                            "Ancestor header {current} for MTP check is not in the store: {err}"
                        )),
                        _ => ValidationError::store_access(format!(
                            "Failed to fetch ancestor header {current} for MTP check: {err}"
                        )),
                    })?;
            ancestor_times.push(header.time);
            current = header.prev_share_blockhash;
        }
        // The walk is empty only when the loop never ran, which needs a terminal
        // (all-zeros) parent pointer: a share claiming to have no parent. The
        // organise worker drops those before validation, because parent_state()
        // finds no metadata for the terminal hash and reports the parent
        // Unknown. So this is a fatal error.
        if ancestor_times.is_empty() {
            return Err(ValidationError::store_access(format!(
                "No ancestor headers found for MTP check from parent {}",
                share.header.prev_share_blockhash
            )));
        }
        ancestor_times.sort_unstable();
        let median = ancestor_times[ancestor_times.len() / 2];
        if share.header.time <= median {
            return Err(ValidationError::consensus(format!(
                "Share timestamp {} is not greater than median time past {median}",
                share.header.time
            )));
        }
        Ok(())
    }

    /// Validation run before promotion, in sequence, as these need the chain
    /// context.
    ///
    /// The prevout rules that depend on which branch is confirmed are not run
    /// here; `recheck_block_prevouts_with_overlay` runs those inside the
    /// confirmation batch. See `validate_prevouts`.
    fn validate_with_chain_context(
        &self,
        share: &ShareBlock,
        chain_store_handle: &ChainStoreHandle,
        pplns_window: Arc<RwLock<PplnsWindow>>,
    ) -> Result<(), ValidationError> {
        self.validate_timestamp(share, chain_store_handle, self.time_provider.as_ref())?;
        self.validate_bitcoin_coinbase(share, chain_store_handle, pplns_window)?;
        self.validate_prevouts(share, chain_store_handle)
    }

    /// Validate every input of every non-coinbase transaction in the share
    /// block against the rules that depend only on the block itself:
    ///
    /// 1. No outpoint is spent by more than one input in this block.
    /// 2. Every outpoint exists in the `Outputs` column family.
    /// 3. Every outpoint's coinbase root is within `PAYOUT_DEPTH` of this
    ///    block, so an output stays spendable for a full PPLNS window after
    ///    it matures.
    /// 4. A coinbase output is mature relative to this block's own height.
    ///
    /// Each answer is fixed by the block and by data stamped on the outputs
    /// when they were stored, so a failure is a permanent verdict and the
    /// caller marks the block Invalid.
    ///
    /// Two rules are deliberately absent: whether a prevout's source
    /// transaction is on the confirmed chain, and whether the prevout is
    /// already spent. Both are answered against whichever branch this node has
    /// currently confirmed, and a reorg changes both answers -- a fork block
    /// spending an output the winning branch also spent would be rejected here,
    /// and a permanent Invalid then bars that fork from ever being adopted, no
    /// matter how much work it accumulates. `recheck_block_prevouts_with_overlay`
    /// asks both at confirmation time instead, where `ConfirmationOverlay`
    /// makes the answer relative to the branch actually being adopted, and
    /// `extend_confirmed` / `reorg_confirmed` mark the block Invalid there. This
    /// is the same rule `validate_with_chain_context` states: these checks read
    /// the share's own ancestry rather than assuming a confirmed ancestor window.
    fn validate_prevouts(
        &self,
        share: &ShareBlock,
        chain_store_handle: &ChainStoreHandle,
    ) -> Result<(), ValidationError> {
        let SpendingPrevouts { all_outpoints, .. } = extract_spending_prevouts(&share.transactions)
            .map_err(|duplicate| ValidationError::consensus(duplicate.to_string()))?;
        if all_outpoints.is_empty() {
            return Ok(());
        }
        let parent_hash = share.header.prev_share_blockhash;
        let block_height = chain_store_handle
            .get_block_metadata(&parent_hash)
            .map_err(|error| {
                ValidationError::store_access(format!(
                    "Failed to read validated parent {parent_hash} metadata for prevout checks: {error}"
                ))
            })?
            .expected_height
            .ok_or_else(|| {
                ValidationError::store_access(format!(
                    "Validated parent {parent_hash} has no expected height for prevout checks"
                ))
            })?
            + 1;
        let min_coinbase_root_height = block_height.saturating_sub(PAYOUT_DEPTH as u32);
        match chain_store_handle
            .check_prevouts(
                &all_outpoints,
                block_height,
                min_coinbase_root_height,
                COINBASE_MATURITY,
            )
            .map_err(|error| {
                ValidationError::store_access(format!("Prevout check failed: {error}"))
            })? {
            PrevoutCheck::Accepted => Ok(()),
            PrevoutCheck::Rejected(rejection) => {
                Err(ValidationError::consensus(rejection.to_string()))
            }
        }
    }
}

// Mock for DefaultShareValidator using mockall.
// Use with #[mockall_double::double] to swap real type for mock in tests.
#[cfg(test)]
mockall::mock! {
    pub DefaultShareValidator {
    }

    impl ShareValidator for DefaultShareValidator {
        fn validate_with_pool_difficulty(
            &self,
            share_header: &ShareHeader,
            chain_store_handle: &ChainStoreHandle,
        ) -> Result<(), ValidationError>;

        fn validate_share_block(
            &self,
            share: &ShareBlock,
            chain_store_handle: &ChainStoreHandle,
        ) -> Result<(), ValidationError>;

        fn validate_below_pplns_depth(
            &self,
            share: &ShareBlock,
            chain_store_handle: &ChainStoreHandle,
        ) -> Result<(), ValidationError>;

        fn validate_uncles(
            &self,
            share_header: &ShareHeader,
            chain_store_handle: &ChainStoreHandle,
        ) -> Result<(), ValidationError>;

        fn validate_timestamp(
            &self,
            share: &ShareBlock,
            chain_store_handle: &ChainStoreHandle,
            time_provider: &dyn TimeProvider,
        ) -> Result<(), ValidationError>;

        fn validate_prevouts(
            &self,
            share: &ShareBlock,
            chain_store_handle: &ChainStoreHandle,
        ) -> Result<(), ValidationError>;

        fn validate_with_chain_context(
            &self,
            share: &ShareBlock,
            chain_store_handle: &ChainStoreHandle,
            pplns_window: Arc<RwLock<PplnsWindow>>,
        ) -> Result<(), ValidationError>;

        fn validate_header_on_arrival(
            &self,
            share_header: &ShareHeader,
        ) -> Result<(), ValidationError>;

        fn validate_coinbase_proof(
            &self,
            share_header: &ShareHeader,
            branch: &[TxMerkleNode],
        ) -> Result<(), ValidationError>;

        fn validate_body_matches_header(&self, share: &ShareBlock) -> Result<(), ValidationError>;

        fn validate_block_size(&self, share: &ShareBlock) -> Result<(), ValidationError>;

        fn pool_difficulty(&self) -> &PoolDifficulty;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounting::payout::sharechain_pplns::pplns_window::PPLNS_WINDOW_SHARES;
    use crate::shares::share_block::ShareTransaction;
    use crate::shares::share_commitment::ShareCommitment;
    use crate::shares::witness_commitment::WitnessCommitment;
    use crate::store::block_tx_metadata::{BlockMetadata, ChainMembership};
    use crate::store::transaction_store::PrevoutRejection;
    use crate::store::writer::StoreError;
    use crate::stratum::session::{EXTRANONCE1_SIZE, EXTRANONCE2_SIZE};
    use crate::stratum::work::block_template::BlockTemplate;
    use crate::stratum::work::gbt::build_merkle_branches_for_template;
    use crate::test_utils::{
        TEST_COINBASE_NSECS, TestShareBlockBuilder, build_block_from_work_components,
        genesis_for_tests, load_share_headers_test_data, make_test_address,
        setup_pool_difficulty_mocks, test_coinbase_transaction,
    };
    use crate::utils::time_provider::TestTimeProvider;
    use bitcoin::pow::Work;
    use bitcoin::script::PushBytesBuf;
    use bitcoin::transaction::Version;
    use bitcoin::{BlockHash, ScriptBuf, TxOut, WitnessMerkleNode, hashes::Hash};
    use mockall::predicate::*;
    use std::collections::HashMap;
    use std::sync::{Arc, RwLock};
    use std::time::SystemTime;

    fn validator() -> DefaultShareValidator {
        DefaultShareValidator::new(PoolDifficulty::default())
    }

    fn validator_with(pool_difficulty: PoolDifficulty) -> DefaultShareValidator {
        DefaultShareValidator::new(pool_difficulty)
    }

    fn metadata_at_height(height: u32) -> BlockMetadata {
        BlockMetadata {
            expected_height: Some(height),
            chain_work: Work::from_le_bytes([0u8; 32]),
            status: Status::BlockValid,
            chain: ChainMembership::Confirmed,
        }
    }

    #[tokio::test]
    async fn test_validate_timestamp_should_fail_when_not_greater_than_mtp() {
        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();

        let mut time_provider = TestTimeProvider::new(SystemTime::now());
        time_provider.set_time(bitcoin::absolute::Time::from_consensus(share.header.time).unwrap());

        // 11 ancestor headers with times centred on share.header.time so the
        // median equals it. Linked by prev pointers so validate_timestamp's walk
        // traverses them; the oldest has an all-zeros prev (genesis).
        let share_time = share.header.time;
        let mut headers: HashMap<BlockHash, ShareHeader> = HashMap::new();
        let mut prev = BlockHash::all_zeros();
        for offset in 0..MTP_WINDOW as i32 {
            let mut ancestor = TestShareBlockBuilder::new()
                .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
                .prev_share_blockhash(prev.to_string())
                .nonce(0xe9690000 + offset as u32)
                .build();
            ancestor.header.time = (share_time as i32 + offset - MTP_WINDOW as i32 / 2) as u32;
            prev = ancestor.block_hash();
            headers.insert(prev, ancestor.header);
        }
        share.header.prev_share_blockhash = prev;

        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_share_header()
            .returning(move |hash| {
                headers
                    .get(hash)
                    .cloned()
                    .ok_or_else(|| StoreError::NotFound(hash.to_string()))
            });

        let median = share_time;
        let error = validator()
            .validate_timestamp(&share, &chain_store_handle, &time_provider)
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "Share timestamp {} is not greater than median time past {median}",
                share.header.time as u64
            )
        );
    }

    #[tokio::test]
    async fn test_validate_timestamp_should_fail_for_future_timestamp() {
        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        let mut time_provider = TestTimeProvider::new(SystemTime::now());
        let local_time = share.header.time as u64 - (MAX_FUTURE_TIME_SECS + 1);
        time_provider.set_time(bitcoin::absolute::Time::from_consensus(local_time as u32).unwrap());

        let chain_store_handle = ChainStoreHandle::default();
        let error = validator()
            .validate_timestamp(&share, &chain_store_handle, &time_provider)
            .unwrap_err();
        assert!(
            error.to_string().contains("seconds ahead of local time"),
            "unexpected error: {error}"
        );
        //* Clock-dependent, so retried at organise rather than marked Invalid
        assert_eq!(error.kind(), FailureKind::Recoverable);
    }

    /// A far-future header is refused on arrival, before it can be stored or
    /// relayed, and the refusal is not a reason to mark it Invalid.
    #[test]
    fn test_validate_header_on_arrival_rejects_far_future_header() {
        let header = TestShareBlockBuilder::new().build().header;
        let mut time_provider = TestTimeProvider::new(SystemTime::now());
        time_provider.set_since_epoch(u64::from(header.time) - (MAX_FUTURE_TIME_SECS + 1));
        let validator = DefaultShareValidator::with_time_provider(
            PoolDifficulty::default(),
            Arc::new(time_provider),
        );

        let error = validator.validate_header_on_arrival(&header).unwrap_err();

        assert_eq!(error.kind(), FailureKind::Recoverable);
        assert!(
            error.to_string().contains("seconds ahead of local time"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn test_check_not_too_far_in_future_accepts_boundary() {
        let header = TestShareBlockBuilder::new().build().header;
        let mut time_provider = TestTimeProvider::new(SystemTime::now());
        time_provider.set_since_epoch(u64::from(header.time) - MAX_FUTURE_TIME_SECS);

        let result = check_not_too_far_in_future(header.time, &time_provider);

        assert!(result.is_ok(), "got: {result:?}");
    }

    #[tokio::test]
    async fn test_validate_timestamp_should_succeed_for_valid_timestamp() {
        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        let mut time_provider = TestTimeProvider::new(SystemTime::now());
        time_provider.set_time(bitcoin::absolute::Time::from_consensus(share.header.time).unwrap());

        // 11 ancestors all strictly older than share.header.time so the median
        // is below it. Linked by prev pointers for validate_timestamp's walk.
        let share_time = share.header.time;
        let mut headers: HashMap<BlockHash, ShareHeader> = HashMap::new();
        let mut prev = BlockHash::all_zeros();
        for offset in (1..=MTP_WINDOW as u32).rev() {
            let mut ancestor = TestShareBlockBuilder::new()
                .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
                .prev_share_blockhash(prev.to_string())
                .nonce(0xe9690000 + offset)
                .build();
            ancestor.header.time = share_time - offset;
            prev = ancestor.block_hash();
            headers.insert(prev, ancestor.header);
        }
        share.header.prev_share_blockhash = prev;

        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_share_header()
            .returning(move |hash| {
                headers
                    .get(hash)
                    .cloned()
                    .ok_or_else(|| StoreError::NotFound(hash.to_string()))
            });

        assert!(
            validator()
                .validate_timestamp(&share, &chain_store_handle, &time_provider)
                .is_ok()
        );
    }

    #[tokio::test]
    async fn test_validate_timestamp_fails_when_ancestor_header_missing() {
        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        let mut time_provider = TestTimeProvider::new(SystemTime::now());
        time_provider.set_time(bitcoin::absolute::Time::from_consensus(share.header.time).unwrap());

        // Parent header is not in the store, so the MTP walk cannot proceed.
        share.header.prev_share_blockhash = BlockHash::from_byte_array([7u8; 32]);
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_share_header()
            .returning(|hash| Err(StoreError::NotFound(hash.to_string())));

        let error = validator()
            .validate_timestamp(&share, &chain_store_handle, &time_provider)
            .unwrap_err();
        assert!(
            error.to_string().contains("is not in the store"),
            "unexpected error: {error}"
        );
        // A header this node has not synced is not corruption: classifying it
        // StoreAccess would make the organise worker treat it as fatal.
        assert_eq!(error.kind(), FailureKind::Recoverable);
    }

    #[tokio::test]
    async fn test_validate_timestamp_store_read_failure_is_store_access() {
        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        let mut time_provider = TestTimeProvider::new(SystemTime::now());
        time_provider.set_time(bitcoin::absolute::Time::from_consensus(share.header.time).unwrap());

        share.header.prev_share_blockhash = BlockHash::from_byte_array([7u8; 32]);
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_share_header()
            .returning(|_hash| Err(StoreError::Database("rocksdb read failed".to_string())));

        let error = validator()
            .validate_timestamp(&share, &chain_store_handle, &time_provider)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::StoreAccess);
    }

    #[tokio::test]
    async fn test_validate_timestamp_succeeds_with_fewer_than_window_ancestors() {
        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        let mut time_provider = TestTimeProvider::new(SystemTime::now());
        time_provider.set_time(bitcoin::absolute::Time::from_consensus(share.header.time).unwrap());

        // Only 3 ancestors before genesis: the walk stops at the all-zeros prev
        // and the median is taken over the 3 available times.
        let share_time = share.header.time;
        let mut headers: HashMap<BlockHash, ShareHeader> = HashMap::new();
        let mut prev = BlockHash::all_zeros();
        for offset in (1..=3u32).rev() {
            let mut ancestor = TestShareBlockBuilder::new()
                .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
                .prev_share_blockhash(prev.to_string())
                .nonce(0xe9690000 + offset)
                .build();
            ancestor.header.time = share_time - offset;
            prev = ancestor.block_hash();
            headers.insert(prev, ancestor.header);
        }
        share.header.prev_share_blockhash = prev;

        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_share_header()
            .returning(move |hash| {
                headers
                    .get(hash)
                    .cloned()
                    .ok_or_else(|| StoreError::NotFound(hash.to_string()))
            });

        assert!(
            validator()
                .validate_timestamp(&share, &chain_store_handle, &time_provider)
                .is_ok()
        );
    }

    use crate::test_utils::{PUBKEY_2G, PUBKEY_3G, PUBKEY_4G, PUBKEY_5G, PUBKEY_G};

    #[tokio::test]
    async fn test_validate_uncles_valid() {
        let mut chain_store_handle = ChainStoreHandle::default();

        let uncle1 = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_G).build();
        let uncle2 = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_2G).build();
        let uncle3 = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_3G).build();

        // All uncles exist
        chain_store_handle
            .expect_share_block_exists()
            .returning(|_| true);
        // Parent (all-zeros) at height 20 -> nephew at 21; uncles at 20 (depth 1).
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(|hashes| {
                Ok(hashes
                    .iter()
                    .map(|h| (*h, metadata_at_height(20)))
                    .collect())
            });

        let valid_share = TestShareBlockBuilder::new()
            .uncles(vec![
                uncle1.block_hash(),
                uncle2.block_hash(),
                uncle3.block_hash(),
            ])
            .miner_pubkey(PUBKEY_G)
            .build();

        assert!(
            validator()
                .validate_uncles(&valid_share.header, &chain_store_handle)
                .is_ok()
        );
    }

    #[tokio::test]
    async fn test_validate_uncles_too_many() {
        let chain_store_handle = ChainStoreHandle::default();

        let uncle1 = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_G).build();
        let uncle2 = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_2G).build();
        let uncle3 = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_3G).build();
        let uncle4 = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_4G).build();

        let invalid_share = TestShareBlockBuilder::new()
            .uncles(vec![
                uncle1.block_hash(),
                uncle2.block_hash(),
                uncle3.block_hash(),
                uncle4.block_hash(),
            ])
            .miner_pubkey(PUBKEY_G)
            .build();

        let result = validator().validate_uncles(&invalid_share.header, &chain_store_handle);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("Too many uncles"));
    }

    #[tokio::test]
    async fn test_validate_uncles_duplicate() {
        let chain_store_handle = ChainStoreHandle::default();

        let uncle1 = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_G).build();

        let invalid_share = TestShareBlockBuilder::new()
            .uncles(vec![uncle1.block_hash(), uncle1.block_hash()])
            .miner_pubkey(PUBKEY_G)
            .build();

        let result = validator().validate_uncles(&invalid_share.header, &chain_store_handle);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("duplicate uncles"));
    }

    /// An uncle whose block body is missing is not judged by the chain-shape
    /// rules, which must stay a pure function of the chain rather than of what
    /// this node happens to hold.
    #[tokio::test]
    async fn test_validate_uncle_bodies_present_requires_the_body() {
        let mut chain_store_handle = ChainStoreHandle::default();

        chain_store_handle
            .expect_share_block_exists()
            .returning(|_| false);

        let non_existent_hash = "0000000086704a35f17580d06f76d4c02d2b1f68774800675fb45f0411205bb7"
            .parse::<BlockHash>()
            .unwrap();

        let invalid_share = TestShareBlockBuilder::new()
            .uncles(vec![non_existent_hash])
            .miner_pubkey(PUBKEY_G)
            .build();

        let error = validator()
            .validate_uncle_bodies_present(&invalid_share, &chain_store_handle)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Recoverable);
        assert!(error.to_string().contains("not found in store"));
    }

    /// Uncle acceptance does not consult whether an uncle's body is stored.
    ///
    /// That is node-local state, not chain shape, and it is what the below-zone
    /// tier must not be held to: the BlockReceiver admits a block whose uncle
    /// sits below `prune_height` because such bodies are never fetched, so
    /// requiring one here left the block stored and permanently unvalidatable,
    /// waiting on data nothing will ever request.
    #[tokio::test]
    async fn test_validate_uncles_does_not_require_uncle_bodies() {
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle.expect_share_block_exists().never();

        let uncle = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_G).build();
        let uncle_hash = uncle.block_hash();
        // Parent (all-zeros) at height 20 -> nephew at 21; uncle at 20.
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(|hashes| {
                Ok(hashes
                    .iter()
                    .map(|hash| (*hash, metadata_at_height(20)))
                    .collect())
            });

        let share = TestShareBlockBuilder::new()
            .uncles(vec![uncle_hash])
            .miner_pubkey(PUBKEY_2G)
            .build();

        validator()
            .validate_uncles(&share.header, &chain_store_handle)
            .expect("chain-shape acceptance must not depend on stored bodies");
    }

    #[tokio::test]
    async fn test_validate_uncles_rejects_ancestor() {
        let mut chain_store_handle = ChainStoreHandle::default();

        // The uncle is the nephew's grandparent -- on its own ancestry, which
        // would be double-counted in the payout window.
        let uncle = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_G).build();
        let uncle_hash = uncle.block_hash();
        let parent = TestShareBlockBuilder::new()
            .prev_share_blockhash(uncle_hash.to_string())
            .miner_pubkey(PUBKEY_2G)
            .build();
        let parent_hash = parent.block_hash();

        chain_store_handle
            .expect_share_block_exists()
            .returning(|_| true);
        // Parent at height 20 -> nephew at 21; uncle (grandparent) at 19, depth 2.
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(move |hashes| {
                Ok(hashes
                    .iter()
                    .map(|hash| {
                        let height = if *hash == uncle_hash { 19 } else { 20 };
                        (*hash, metadata_at_height(height))
                    })
                    .collect())
            });
        // Ancestry walk: parent -> uncle (grandparent) -> genesis sentinel.
        let parent_header = parent.header.clone();
        let uncle_header = uncle.header.clone();
        chain_store_handle
            .expect_get_share_header()
            .returning(move |hash| {
                if *hash == parent_hash {
                    Ok(parent_header.clone())
                } else {
                    Ok(uncle_header.clone())
                }
            });

        let invalid_share = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent_hash.to_string())
            .uncles(vec![uncle_hash])
            .miner_pubkey(PUBKEY_3G)
            .build();

        let error = validator()
            .validate_uncles(&invalid_share.header, &chain_store_handle)
            .unwrap_err();
        // A rule violation with all data present is a Consensus failure.
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(error.to_string().contains("is an ancestor of the nephew"));
    }

    /// A uncle-position check that cannot read the parent's metadata is a
    /// Recoverable failure (a stage-1 dependency that can still arrive), not a
    /// consensus violation and not fatal -- the block is retried when the data
    /// lands, never marked Invalid.
    #[tokio::test]
    async fn test_validate_uncle_positions_missing_parent_is_recoverable() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let uncle = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_G).build();

        chain_store_handle
            .expect_share_block_exists()
            .returning(|_| true);
        // The batch returns nothing, so the parent's metadata is missing.
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(|_| Ok(Vec::new()));

        let share = TestShareBlockBuilder::new()
            .uncles(vec![uncle.block_hash()])
            .miner_pubkey(PUBKEY_2G)
            .build();

        let error = validator()
            .validate_uncles(&share.header, &chain_store_handle)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Recoverable);
        assert!(error.to_string().contains("metadata not found"));
    }

    #[tokio::test]
    async fn test_validate_uncles_allows_non_ancestor() {
        let mut chain_store_handle = ChainStoreHandle::default();

        let uncle = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_G).build();
        let uncle_hash = uncle.block_hash();

        chain_store_handle
            .expect_share_block_exists()
            .returning(|_| true);
        // Parent (all-zeros) at height 20 -> nephew at 21; uncle at 20 (depth 1).
        // The parent is the genesis sentinel, so the nephew has no stored
        // ancestors and the uncle is trivially not an ancestor.
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(|hashes| {
                Ok(hashes
                    .iter()
                    .map(|h| (*h, metadata_at_height(20)))
                    .collect())
            });

        let share = TestShareBlockBuilder::new()
            .uncles(vec![uncle_hash])
            .miner_pubkey(PUBKEY_2G)
            .build();

        assert!(
            validator()
                .validate_uncles(&share.header, &chain_store_handle)
                .is_ok()
        );
    }

    #[tokio::test]
    async fn test_validate_uncles_rejects_too_deep() {
        let mut chain_store_handle = ChainStoreHandle::default();

        let uncle = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_G).build();
        let uncle_hash = uncle.block_hash();

        chain_store_handle
            .expect_share_block_exists()
            .returning(|_| true);
        // Parent (all-zeros) at height 20 -> nephew at 21; uncle at 17 is 4
        // heights below, deeper than MAX_UNCLES_DEPTH (3).
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(move |hashes| {
                Ok(hashes
                    .iter()
                    .map(|hash| {
                        let height = if *hash == uncle_hash { 17 } else { 20 };
                        (*hash, metadata_at_height(height))
                    })
                    .collect())
            });

        let invalid_share = TestShareBlockBuilder::new()
            .uncles(vec![uncle_hash])
            .miner_pubkey(PUBKEY_G)
            .build();

        let result = validator().validate_uncles(&invalid_share.header, &chain_store_handle);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("more than 3 below nephew height")
        );
    }

    #[tokio::test]
    async fn test_validate_uncles_rejects_not_below_nephew() {
        let mut chain_store_handle = ChainStoreHandle::default();

        let uncle = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_G).build();
        let uncle_hash = uncle.block_hash();

        chain_store_handle
            .expect_share_block_exists()
            .returning(|_| true);
        // Parent (all-zeros) at height 20 -> nephew at 21; uncle also at 21 is
        // not strictly below the nephew (a sibling height, not an ancestor).
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(move |hashes| {
                Ok(hashes
                    .iter()
                    .map(|hash| {
                        let height = if *hash == uncle_hash { 21 } else { 20 };
                        (*hash, metadata_at_height(height))
                    })
                    .collect())
            });

        let invalid_share = TestShareBlockBuilder::new()
            .uncles(vec![uncle_hash])
            .miner_pubkey(PUBKEY_G)
            .build();

        let result = validator().validate_uncles(&invalid_share.header, &chain_store_handle);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("not below nephew height")
        );
    }

    #[tokio::test]
    async fn test_validate_uncles_allows_max_depth_boundary() {
        let mut chain_store_handle = ChainStoreHandle::default();

        let uncle = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_G).build();
        let uncle_hash = uncle.block_hash();

        chain_store_handle
            .expect_share_block_exists()
            .returning(|_| true);
        // Parent (all-zeros) at height 20 -> nephew at 21; uncle at 18 is
        // exactly MAX_UNCLES_DEPTH (3) heights below, the deepest allowed.
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(move |hashes| {
                Ok(hashes
                    .iter()
                    .map(|hash| {
                        let height = if *hash == uncle_hash { 18 } else { 20 };
                        (*hash, metadata_at_height(height))
                    })
                    .collect())
            });

        let valid_share = TestShareBlockBuilder::new()
            .uncles(vec![uncle_hash])
            .miner_pubkey(PUBKEY_G)
            .build();

        assert!(
            validator()
                .validate_uncles(&valid_share.header, &chain_store_handle)
                .is_ok()
        );
    }

    /// An uncle already listed by the nephew's parent is rejected as
    /// it would have its work and payout counted twice on one chain.
    #[tokio::test]
    async fn test_validate_uncles_rejects_uncle_listed_by_parent() {
        let mut chain_store_handle = ChainStoreHandle::default();

        // grandparent (h:19) <- parent (h:20, lists uncle) <- nephew (h:21).
        // The uncle (h:19) is the grandparent's sibling.
        let grandparent = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_G).build();
        let grandparent_hash = grandparent.block_hash();
        let uncle = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_2G).build();
        let uncle_hash = uncle.block_hash();
        let parent = TestShareBlockBuilder::new()
            .prev_share_blockhash(grandparent_hash.to_string())
            .uncles(vec![uncle_hash])
            .miner_pubkey(PUBKEY_3G)
            .build();
        let parent_hash = parent.block_hash();

        chain_store_handle
            .expect_share_block_exists()
            .returning(|_| true);
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(move |hashes| {
                Ok(hashes
                    .iter()
                    .map(|hash| {
                        let height = if *hash == uncle_hash { 19 } else { 20 };
                        (*hash, metadata_at_height(height))
                    })
                    .collect())
            });
        // Ancestry walk: parent -> grandparent -> genesis sentinel.
        let parent_header = parent.header.clone();
        let grandparent_header = grandparent.header.clone();
        chain_store_handle
            .expect_get_share_header()
            .returning(move |hash| {
                if *hash == parent_hash {
                    Ok(parent_header.clone())
                } else {
                    Ok(grandparent_header.clone())
                }
            });

        let invalid_share = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent_hash.to_string())
            .uncles(vec![uncle_hash])
            .miner_pubkey(PUBKEY_4G)
            .build();

        let error = validator()
            .validate_uncles(&invalid_share.header, &chain_store_handle)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error
                .to_string()
                .contains("already listed by an ancestor of the nephew")
        );
    }

    /// The reuse check covers every ancestor that could have listed the uncle,
    /// not only the parent.
    #[tokio::test]
    async fn test_validate_uncles_rejects_uncle_listed_by_grandparent() {
        let mut chain_store_handle = ChainStoreHandle::default();

        // great-grandparent (h:18) <- grandparent (h:19, lists uncle)
        // <- parent (h:20) <- nephew (h:21). The uncle (h:18) is the
        // great-grandparent's sibling, MAX_UNCLES_DEPTH below the nephew.
        let great_grandparent = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_G).build();
        let great_grandparent_hash = great_grandparent.block_hash();
        let uncle = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_2G).build();
        let uncle_hash = uncle.block_hash();
        let grandparent = TestShareBlockBuilder::new()
            .prev_share_blockhash(great_grandparent_hash.to_string())
            .uncles(vec![uncle_hash])
            .miner_pubkey(PUBKEY_3G)
            .build();
        let grandparent_hash = grandparent.block_hash();
        let parent = TestShareBlockBuilder::new()
            .prev_share_blockhash(grandparent_hash.to_string())
            .miner_pubkey(PUBKEY_4G)
            .build();
        let parent_hash = parent.block_hash();

        chain_store_handle
            .expect_share_block_exists()
            .returning(|_| true);
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(move |hashes| {
                Ok(hashes
                    .iter()
                    .map(|hash| {
                        let height = if *hash == uncle_hash { 18 } else { 20 };
                        (*hash, metadata_at_height(height))
                    })
                    .collect())
            });
        // Ancestry walk: parent -> grandparent -> great-grandparent.
        let parent_header = parent.header.clone();
        let grandparent_header = grandparent.header.clone();
        let great_grandparent_header = great_grandparent.header.clone();
        chain_store_handle
            .expect_get_share_header()
            .returning(move |hash| {
                if *hash == parent_hash {
                    Ok(parent_header.clone())
                } else if *hash == grandparent_hash {
                    Ok(grandparent_header.clone())
                } else {
                    Ok(great_grandparent_header.clone())
                }
            });

        let invalid_share = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent_hash.to_string())
            .uncles(vec![uncle_hash])
            .miner_pubkey(PUBKEY_5G)
            .build();

        let error = validator()
            .validate_uncles(&invalid_share.header, &chain_store_handle)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error
                .to_string()
                .contains("already listed by an ancestor of the nephew")
        );
    }

    /// Two nephews racing at the same height may both list the same uncle:
    /// neither is an ancestor of the other, so neither share is rejected.
    #[tokio::test]
    async fn test_validate_uncles_allows_sibling_nephews_listing_same_uncle() {
        let mut chain_store_handle = ChainStoreHandle::default();

        // parent (h:20) has two children, both at h:21, both listing the
        // uncle (h:20, the parent's sibling).
        let parent = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_G).build();
        let parent_hash = parent.block_hash();
        let uncle = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_2G).build();
        let uncle_hash = uncle.block_hash();

        chain_store_handle
            .expect_share_block_exists()
            .returning(|_| true);
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(|hashes| {
                Ok(hashes
                    .iter()
                    .map(|hash| (*hash, metadata_at_height(20)))
                    .collect())
            });
        // Ancestry walk: parent -> genesis sentinel.
        let parent_header = parent.header.clone();
        chain_store_handle
            .expect_get_share_header()
            .returning(move |_| Ok(parent_header.clone()));

        let first_nephew = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent_hash.to_string())
            .uncles(vec![uncle_hash])
            .miner_pubkey(PUBKEY_3G)
            .build();
        let second_nephew = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent_hash.to_string())
            .uncles(vec![uncle_hash])
            .miner_pubkey(PUBKEY_4G)
            .build();

        assert!(
            validator()
                .validate_uncles(&first_nephew.header, &chain_store_handle)
                .is_ok()
        );
        assert!(
            validator()
                .validate_uncles(&second_nephew.header, &chain_store_handle)
                .is_ok()
        );
    }

    /// The losing nephew of a race can itself be an uncle on the winning chain,
    /// even though both nephews listed the same uncle. Only uncles listed by
    /// ancestors count, not uncles listed by uncles.
    #[tokio::test]
    async fn test_validate_uncles_allows_losing_nephew_as_uncle() {
        let mut chain_store_handle = ChainStoreHandle::default();

        // parent (h:20) <- winning_nephew (h:21, lists shared_uncle)
        //               <- losing_nephew (h:21, lists shared_uncle)
        // share (h:22) builds on winning_nephew and lists losing_nephew.
        let parent = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_G).build();
        let parent_hash = parent.block_hash();
        let shared_uncle = TestShareBlockBuilder::new().miner_pubkey(PUBKEY_2G).build();
        let shared_uncle_hash = shared_uncle.block_hash();
        let winning_nephew = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent_hash.to_string())
            .uncles(vec![shared_uncle_hash])
            .miner_pubkey(PUBKEY_3G)
            .build();
        let winning_nephew_hash = winning_nephew.block_hash();
        let losing_nephew = TestShareBlockBuilder::new()
            .prev_share_blockhash(parent_hash.to_string())
            .uncles(vec![shared_uncle_hash])
            .miner_pubkey(PUBKEY_4G)
            .build();
        let losing_nephew_hash = losing_nephew.block_hash();

        chain_store_handle
            .expect_share_block_exists()
            .returning(|_| true);
        // Both nephews at h:21, so the share is at h:22.
        chain_store_handle
            .expect_get_block_metadata_batch()
            .returning(|hashes| {
                Ok(hashes
                    .iter()
                    .map(|hash| (*hash, metadata_at_height(21)))
                    .collect())
            });
        // Ancestry walk: winning_nephew -> parent -> genesis sentinel.
        let winning_nephew_header = winning_nephew.header.clone();
        let parent_header = parent.header.clone();
        chain_store_handle
            .expect_get_share_header()
            .returning(move |hash| {
                if *hash == winning_nephew_hash {
                    Ok(winning_nephew_header.clone())
                } else {
                    Ok(parent_header.clone())
                }
            });

        let share = TestShareBlockBuilder::new()
            .prev_share_blockhash(winning_nephew_hash.to_string())
            .uncles(vec![losing_nephew_hash])
            .miner_pubkey(PUBKEY_5G)
            .build();

        assert!(
            validator()
                .validate_uncles(&share.header, &chain_store_handle)
                .is_ok()
        );
    }

    #[test_log::test(tokio::test)]
    async fn test_validate_share() {
        let mut chain_store_handle = ChainStoreHandle::default();

        let share_block = build_block_from_work_components(
            "../p2poolv2_tests/test_data/validation/stratum/b/",
            TEST_COINBASE_NSECS,
        );

        // Mark as BlockValid so validate_with_pool_difficulty is skipped.
        // The test fixture's bitcoin header doesn't have valid PoW against
        // pool difficulty. Pool difficulty is tested in dedicated tests.
        chain_store_handle
            .expect_has_status()
            .returning(|_, _| true);
        chain_store_handle
            .expect_add_share_block()
            .with(mockall::predicate::eq(share_block.clone()))
            .returning(|_| Ok(()));
        chain_store_handle
            .expect_get_share()
            .with(eq(bitcoin::BlockHash::all_zeros()))
            .returning(|_| Some(genesis_for_tests()));

        let validator = DefaultShareValidator::new(PoolDifficulty::default());
        let result = validator.validate_share_block(&share_block, &chain_store_handle);

        assert!(result.is_ok(), "Expected Ok, got: {:?}", result.err());
    }

    #[test]
    fn test_validate_share_block_returns_ok_for_block_valid_status() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let share_block = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();

        chain_store_handle
            .expect_has_status()
            .returning(|_, _| true);

        let result = validator().validate_share_block(&share_block, &chain_store_handle);
        assert!(
            result.is_ok(),
            "Expected Ok for BlockValid status, got: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_validate_below_pplns_depth_returns_ok_for_block_valid_status() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let share_block = TestShareBlockBuilder::new().build();

        chain_store_handle
            .expect_has_status()
            .returning(|_, _| true);

        let result = validator().validate_below_pplns_depth(&share_block, &chain_store_handle);
        assert!(
            result.is_ok(),
            "Expected Ok for BlockValid status, got: {:?}",
            result.err()
        );
    }

    #[test_log::test(tokio::test)]
    async fn test_validate_below_pplns_depth_passes_with_fixture_block() {
        let mut chain_store_handle = ChainStoreHandle::default();

        let share_block = build_block_from_work_components(
            "../p2poolv2_tests/test_data/validation/stratum/b/",
            TEST_COINBASE_NSECS,
        );

        // Mark as BlockValid so validate_with_pool_difficulty is skipped.
        // The test fixture's bitcoin header doesn't have valid PoW against
        // pool difficulty. Pool difficulty is tested in dedicated tests.
        chain_store_handle
            .expect_has_status()
            .returning(|_, _| true);

        let result = validator().validate_below_pplns_depth(&share_block, &chain_store_handle);
        assert!(result.is_ok(), "Expected Ok, got: {:?}", result.err());
    }

    /// Below the PPLNS depth the body is still checked against the
    /// `share_witness_root` its proof commits to: a block whose header proof
    /// verifies but whose body carries other transactions is rejected.
    #[test]
    fn test_validate_below_pplns_depth_rejects_body_not_matching_proof_root() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let mut share_block = TestShareBlockBuilder::new()
            .prev_share_blockhash(
                "0000000086704a35f17580d06f76d4c02d2b1f68774800675fb45f0411205bb5".to_string(),
            )
            .build();
        share_block
            .transactions
            .push(ShareTransaction(test_coinbase_transaction(1)));

        chain_store_handle
            .expect_has_status()
            .returning(|_, _| false);

        let error = validator()
            .validate_below_pplns_depth(&share_block, &chain_store_handle)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error.to_string().contains("witness root"),
            "unexpected error: {error}"
        );
    }

    /// Below the PPLNS depth transactions are not validated, so a coinbase
    /// copy after index 0 that the header commits to used to pass. It is
    /// rejected as a bad block, not dropped as a bad copy: the header binds it.
    #[test]
    fn test_validate_below_pplns_depth_rejects_coinbase_after_index_zero() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let share_block = TestShareBlockBuilder::new()
            .prev_share_blockhash(
                "0000000086704a35f17580d06f76d4c02d2b1f68774800675fb45f0411205bb5".to_string(),
            )
            .add_transaction(test_coinbase_transaction(1))
            .build();
        assert!(
            validator()
                .validate_body_matches_header(&share_block)
                .is_ok()
        );

        chain_store_handle
            .expect_has_status()
            .returning(|_, _| false);

        let error = validator()
            .validate_below_pplns_depth(&share_block, &chain_store_handle)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error.to_string().contains("only index 0"),
            "unexpected error: {error}"
        );
    }

    /// The coinbase proof binds every share field to the bitcoin header's proof
    /// of work, so a bitcoin header replayed under another parent is rejected
    /// at the gate.
    ///
    /// `validate_header_on_arrival` reads only the uncle count, the
    /// declared bits and `bitcoin_header.block_hash()`, so it cannot tell the
    /// two apart. `validate_coinbase_proof` rebuilds the commitment from the
    /// share fields and checks it ends the coinbase the bitcoin header commits
    /// to -- needing neither the body nor the PPLNS window.
    #[test]
    fn test_coinbase_proof_rejects_replayed_bitcoin_header_under_other_share_fields() {
        let original = TestShareBlockBuilder::new()
            .prev_share_blockhash(
                "0000000086704a35f17580d06f76d4c02d2b1f68774800675fb45f0411205bb5".to_string(),
            )
            .build();

        let mut replayed = original.header.clone();
        replayed.prev_share_blockhash = BlockHash::from_byte_array([0x7a; 32]);

        assert_ne!(
            original.header.block_hash(),
            replayed.block_hash(),
            "the replay is a distinct block to every dedupe in the pipeline"
        );
        assert_eq!(
            original.header.bitcoin_header.block_hash(),
            replayed.bitcoin_header.block_hash(),
            "carrying the same proof of work"
        );

        let validator = validator();
        assert!(
            validator
                .validate_coinbase_proof(&original.header, &original.template_merkle_branches)
                .is_ok()
        );
        let error = validator
            .validate_coinbase_proof(&replayed, &original.template_merkle_branches)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(error.to_string().contains("Invalid coinbase proof"));
    }

    /// The `share_witness_root` a header's proof carries must be the root of
    /// the block's own non-coinbase transactions.
    #[test]
    fn test_validate_body_matches_header_rejects_root_not_matching_transactions() {
        let mut share_block = TestShareBlockBuilder::new()
            .prev_share_blockhash(
                "0000000086704a35f17580d06f76d4c02d2b1f68774800675fb45f0411205bb5".to_string(),
            )
            .build();
        let validator = validator();
        assert!(validator.validate_body_matches_header(&share_block).is_ok());

        share_block.header.coinbase_proof.share_witness_root =
            WitnessMerkleNode::from_byte_array([0x11; 32]);
        let error = validator
            .validate_body_matches_header(&share_block)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(error.to_string().contains("witness root"));
    }

    #[test]
    fn test_validate_share_header_valid() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let mut pool_difficulty = PoolDifficulty::default();
        let test_data = load_share_headers_test_data();
        let header: ShareHeader =
            serde_json::from_value(test_data["valid_header"].clone()).unwrap();

        setup_pool_difficulty_mocks(
            &mut chain_store_handle,
            &mut pool_difficulty,
            BlockHash::all_zeros(),
            0x207FFFFF,
        );

        let result = validator_with(pool_difficulty)
            .validate_with_pool_difficulty(&header, &chain_store_handle);
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_share_header_fails_for_bits_mismatch() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let mut pool_difficulty = PoolDifficulty::default();
        let test_data = load_share_headers_test_data();
        let header: ShareHeader =
            serde_json::from_value(test_data["tight_target_header"].clone()).unwrap();

        setup_pool_difficulty_mocks(
            &mut chain_store_handle,
            &mut pool_difficulty,
            BlockHash::all_zeros(),
            0x02020000,
        );

        let error = validator_with(pool_difficulty)
            .validate_with_pool_difficulty(&header, &chain_store_handle)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("does not match calculated pool target")
        );
    }

    // Asserts PoW rejection, which the `sim` feature deliberately disables.
    #[cfg(not(feature = "sim"))]
    #[test]
    fn test_validate_share_header_fails_for_insufficient_work() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let mut pool_difficulty = PoolDifficulty::default();
        let test_data = load_share_headers_test_data();
        let mut header: ShareHeader =
            serde_json::from_value(test_data["tight_target_header"].clone()).unwrap();

        // Use a tight target that matches the header bits so the bits check
        // passes, but the block hash will not meet this tight target.
        let tight_target_bits = 0x01010000u32;
        header.bits = bitcoin::CompactTarget::from_consensus(tight_target_bits);

        setup_pool_difficulty_mocks(
            &mut chain_store_handle,
            &mut pool_difficulty,
            BlockHash::all_zeros(),
            tight_target_bits,
        );

        let error = validator_with(pool_difficulty)
            .validate_with_pool_difficulty(&header, &chain_store_handle)
            .unwrap_err();
        assert!(error.to_string().contains("does not meet share target"));
    }

    #[test]
    fn test_validate_header_on_arrival_rejects_too_many_uncles_in_fixture() {
        let test_data = load_share_headers_test_data();
        let header: ShareHeader =
            serde_json::from_value(test_data["too_many_uncles_header"].clone()).unwrap();

        let error = validator().validate_header_on_arrival(&header).unwrap_err();
        assert!(error.to_string().contains("Too many uncles"));
    }

    #[test]
    fn test_validate_share_header_succeeds_with_max_uncles() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let mut pool_difficulty = PoolDifficulty::default();
        let test_data = load_share_headers_test_data();
        let header: ShareHeader =
            serde_json::from_value(test_data["max_uncles_header"].clone()).unwrap();

        setup_pool_difficulty_mocks(
            &mut chain_store_handle,
            &mut pool_difficulty,
            BlockHash::all_zeros(),
            0x207FFFFF,
        );

        let result = validator_with(pool_difficulty)
            .validate_with_pool_difficulty(&header, &chain_store_handle);
        assert!(result.is_ok(), "Expected Ok but got: {:?}", result.err());
    }

    /// Build a transaction with a large script to produce a specific serialized size.
    fn build_large_transaction(target_size: usize) -> bitcoin::Transaction {
        let script = ScriptBuf::from_bytes(vec![0u8; target_size]);
        bitcoin::Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: Vec::new(),
            output: vec![TxOut {
                value: bitcoin::Amount::ZERO,
                script_pubkey: script,
            }],
        }
    }

    #[test]
    fn test_validate_block_size_succeeds_for_small_block() {
        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();

        let result = validator().validate_block_size(&share);
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_block_size_fails_when_exceeding_limit() {
        let large_tx = build_large_transaction(BLOCK_TXS_SIZE_LIMIT as usize);
        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .add_transaction(large_tx)
            .build();

        let result = validator().validate_block_size(&share);
        let error = result.unwrap_err();
        assert!(error.to_string().contains("exceeds limit of"));
    }

    /// The bitcoin coinbase travels and is buffered with the block, so it
    /// counts toward the size limit. A miner can make it as large as a
    /// message allows; uncounted, a block of small share transactions could
    /// still pin close to `MAX_P2P_MESSAGE_SIZE` in every buffered slot.
    #[test]
    fn test_validate_block_size_fails_when_bitcoin_coinbase_exceeds_limit() {
        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share.bitcoin_coinbase.output[0].script_pubkey =
            ScriptBuf::from_bytes(vec![0u8; BLOCK_TXS_SIZE_LIMIT as usize]);

        let error = validator().validate_block_size(&share).unwrap_err();
        assert!(
            error.to_string().contains("exceeds limit of"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn test_validate_block_size_succeeds_at_exactly_limit() {
        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        let base_size: usize = share
            .transactions
            .iter()
            .map(|tx| tx.total_size())
            .sum::<usize>()
            + share.bitcoin_coinbase.total_size();
        let remaining = BLOCK_TXS_SIZE_LIMIT as usize - base_size;

        // Use a two-pass approach: build a candidate transaction, measure its
        // total size, then adjust the script size to hit the exact target.
        let candidate_tx = build_large_transaction(remaining);
        let overshoot = candidate_tx.total_size() - remaining;
        let fill_size = remaining - overshoot;

        let fill_tx = build_large_transaction(fill_size);
        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .add_transaction(fill_tx)
            .build();

        let total_size: usize = share
            .transactions
            .iter()
            .map(|tx| tx.total_size())
            .sum::<usize>()
            + share.bitcoin_coinbase.total_size();
        assert_eq!(total_size, BLOCK_TXS_SIZE_LIMIT as usize);

        let result = validator().validate_block_size(&share);
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_body_matches_header_succeeds_for_valid_share() {
        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();

        let result = validator().validate_body_matches_header(&share);
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_body_matches_header_succeeds_with_share_transactions() {
        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .add_transaction(build_large_transaction(100))
            .build();

        let result = validator().validate_body_matches_header(&share);
        assert!(result.is_ok(), "unexpected error: {:?}", result.err());
    }

    #[test]
    fn test_validate_body_matches_header_fails_when_transaction_removed() {
        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .add_transaction(build_large_transaction(100))
            .build();

        // Remove the last transaction so the witness root diverges from the header's
        share.transactions.pop();

        let error = validator()
            .validate_body_matches_header(&share)
            .unwrap_err();
        assert!(error.to_string().contains("witness root"));
    }

    /// A transaction's witness is bound by the header: a copy of the block
    /// with an altered witness, the same txids, does not match.
    #[test]
    fn test_validate_body_matches_header_fails_when_witness_altered() {
        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .add_transaction(test_coinbase_transaction(1))
            .build();
        let txid_before = share.transactions[1].compute_txid();

        share.transactions[1].0.input[0].witness.push([0x42u8; 4]);

        assert_eq!(share.transactions[1].compute_txid(), txid_before);
        let error = validator()
            .validate_body_matches_header(&share)
            .unwrap_err();
        assert!(error.to_string().contains("witness root"));
    }

    /// The bitcoin coinbase is not in the block hash, so a copy of the block
    /// could carry another one -- here a different scriptSig. Its txid is
    /// then not the one the header's proof gives, and the copy is rejected.
    #[test]
    fn test_validate_body_matches_header_fails_when_bitcoin_coinbase_differs() {
        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        let script_sig = share.bitcoin_coinbase.input[0].script_sig.to_bytes();
        let mut altered = script_sig.clone();
        let last = altered.len() - 1;
        altered[last] ^= 0x01;
        share.bitcoin_coinbase.input[0].script_sig = ScriptBuf::from_bytes(altered);

        let error = validator()
            .validate_body_matches_header(&share)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error.to_string().contains("Bitcoin coinbase txid"),
            "unexpected error: {error}"
        );
    }

    /// A txid leaves out the witness, so the txid check alone would accept a
    /// copy of the block whose bitcoin coinbase gained a witness. Payout
    /// validation compares the whole coinbase and would then mark the real
    /// block's hash Invalid; the copy has to be rejected before it is stored.
    #[test]
    fn test_validate_body_matches_header_fails_when_bitcoin_coinbase_has_witness() {
        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        let txid_before = share.bitcoin_coinbase.compute_txid();

        share.bitcoin_coinbase.input[0].witness.push([0u8; 32]);

        assert_eq!(share.bitcoin_coinbase.compute_txid(), txid_before);
        let error = validator()
            .validate_body_matches_header(&share)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error.to_string().contains("witness"),
            "unexpected error: {error}"
        );
    }

    /// A merkle tree pairs the last node of an odd level with itself, so
    /// repeating the last transaction leaves the witness root unchanged
    /// (CVE-2012-2459). Such a copy must be rejected at the gate: stored, it
    /// would fail transaction validation and mark the real block Invalid.
    #[test]
    fn test_validate_body_matches_header_fails_when_last_transaction_repeated() {
        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .add_transaction(test_coinbase_transaction(1))
            .add_transaction(test_coinbase_transaction(2))
            .build();
        let root_before = compute_witness_root(&share.transactions[1..]);

        let last = share.transactions.last().unwrap().clone();
        share.transactions.push(last);

        assert_eq!(compute_witness_root(&share.transactions[1..]), root_before);
        let error = validator()
            .validate_body_matches_header(&share)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error.to_string().contains("more than once"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn test_validate_body_matches_header_fails_without_transactions() {
        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share.transactions.clear();

        let error = validator()
            .validate_body_matches_header(&share)
            .unwrap_err();
        assert!(error.to_string().contains("no transactions"));
    }

    #[test]
    fn test_validate_transaction_count_succeeds_for_small_block() {
        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();

        let result = validator().validate_transaction_count(&share);
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_transaction_count_succeeds_at_exactly_limit() {
        let mut builder = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202");

        // Builder already includes 1 coinbase tx, so add TXS_COUNT_LIMIT - 1 more
        for _ in 0..(TXS_COUNT_LIMIT - 1) {
            builder = builder.add_transaction(build_large_transaction(10));
        }
        let share = builder.build();

        assert_eq!(share.transactions.len() as u32, TXS_COUNT_LIMIT);
        let result = validator().validate_transaction_count(&share);
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_transaction_count_fails_when_exceeding_limit() {
        let mut builder = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202");

        // Builder already includes 1 coinbase tx, so add TXS_COUNT_LIMIT more to exceed
        for _ in 0..TXS_COUNT_LIMIT {
            builder = builder.add_transaction(build_large_transaction(10));
        }
        let share = builder.build();

        assert!(share.transactions.len() as u32 > TXS_COUNT_LIMIT);
        let error = validator().validate_transaction_count(&share).unwrap_err();
        assert!(error.to_string().contains("exceeds limit of"));
    }

    #[test]
    fn test_validate_transactions_succeeds_for_valid_block() {
        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();

        let result = validator().validate_transactions(&share);
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_transactions_fails_for_empty_outputs() {
        let empty_output_tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn::default()],
            output: Vec::new(),
        };

        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share.transactions.push(ShareTransaction(empty_output_tx));

        let error = validator().validate_transactions(&share).unwrap_err();
        assert!(error.to_string().contains("has no outputs"));
    }

    #[test]
    fn test_validate_transactions_fails_for_empty_inputs_non_coinbase() {
        let no_input_tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: Vec::new(),
            output: vec![TxOut {
                value: bitcoin::Amount::from_sat(1000),
                script_pubkey: ScriptBuf::new(),
            }],
        };

        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share.transactions.push(ShareTransaction(no_input_tx));

        let error = validator().validate_transactions(&share).unwrap_err();
        assert!(error.to_string().contains("has no inputs"));
    }

    #[test]
    fn test_validate_transactions_fails_for_duplicate_inputs() {
        let outpoint = bitcoin::OutPoint {
            txid: bitcoin::Txid::all_zeros(),
            vout: 0,
        };
        let duplicate_input_tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![
                bitcoin::TxIn {
                    previous_output: outpoint,
                    ..Default::default()
                },
                bitcoin::TxIn {
                    previous_output: outpoint,
                    ..Default::default()
                },
            ],
            output: vec![TxOut {
                value: bitcoin::Amount::from_sat(1000),
                script_pubkey: ScriptBuf::new(),
            }],
        };

        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share
            .transactions
            .push(ShareTransaction(duplicate_input_tx));

        let error = validator().validate_transactions(&share).unwrap_err();
        assert!(error.to_string().contains("has duplicate input"));
    }

    #[test]
    fn test_validate_transactions_fails_for_output_exceeding_max_money() {
        let over_max_tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn::default()],
            output: vec![TxOut {
                value: bitcoin::Amount::MAX_MONEY + bitcoin::Amount::from_sat(1),
                script_pubkey: ScriptBuf::new(),
            }],
        };

        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share.transactions.push(ShareTransaction(over_max_tx));

        let error = validator().validate_transactions(&share).unwrap_err();
        assert!(error.to_string().contains("output value"));
        assert!(error.to_string().contains("exceeds maximum"));
    }

    #[test]
    fn test_validate_transactions_fails_for_total_output_overflow() {
        let near_max = bitcoin::Amount::MAX_MONEY;
        let overflow_tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn::default()],
            output: vec![
                TxOut {
                    value: near_max,
                    script_pubkey: ScriptBuf::new(),
                },
                TxOut {
                    value: bitcoin::Amount::from_sat(1),
                    script_pubkey: ScriptBuf::new(),
                },
            ],
        };

        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share.transactions.push(ShareTransaction(overflow_tx));

        let error = validator().validate_transactions(&share).unwrap_err();
        assert!(
            error.to_string().contains("exceeds maximum") || error.to_string().contains("overflow")
        );
    }

    #[test]
    fn test_validate_transactions_fails_for_duplicate_transactions() {
        let duplicate_tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn::default()],
            output: vec![TxOut {
                value: bitcoin::Amount::from_sat(1000),
                script_pubkey: ScriptBuf::new(),
            }],
        };

        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share
            .transactions
            .push(ShareTransaction(duplicate_tx.clone()));
        share.transactions.push(ShareTransaction(duplicate_tx));

        let error = validator().validate_transactions(&share).unwrap_err();
        assert!(error.to_string().contains("Duplicate transaction"));
    }

    #[test]
    fn test_validate_scripts_succeeds_for_coinbase_only() {
        let chain_store_handle = ChainStoreHandle::default();

        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();

        let result = validator().validate_scripts_values_and_sigops(&share, &chain_store_handle);
        assert!(
            result.is_ok(),
            "Coinbase-only block should pass script validation"
        );
    }

    /// Build a spending transaction that uses OP_TRUE as redeem script via P2SH.
    ///
    /// The scriptPubKey is P2SH `hash160 OP_TRUE equal`, and the scriptSig pushes
    /// the OP_TRUE redeem script. This creates a valid spend without needing
    /// real signatures.
    fn build_p2sh_op_true_spent_output_and_spending_tx() -> (bitcoin::TxOut, bitcoin::Transaction) {
        // Redeem script: OP_TRUE (0x51)
        let redeem_script = bitcoin::Script::builder()
            .push_opcode(bitcoin::opcodes::all::OP_PUSHNUM_1)
            .into_script();

        // P2SH scriptPubKey: OP_HASH160 <hash(redeem_script)> OP_EQUAL
        let script_pubkey = redeem_script.to_p2sh();

        let spent_output = bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(50_000),
            script_pubkey,
        };

        // scriptSig pushes the redeem script.
        // Build the push manually: <length> <redeem_script_bytes>
        let mut script_sig_bytes = Vec::with_capacity(1 + redeem_script.len());
        script_sig_bytes.push(redeem_script.len() as u8);
        script_sig_bytes.extend_from_slice(redeem_script.as_bytes());
        let script_sig = ScriptBuf::from(script_sig_bytes);

        let spending_tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: bitcoin::Txid::all_zeros(),
                    vout: 0,
                },
                script_sig,
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(49_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };

        (spent_output, spending_tx)
    }

    #[test]
    fn test_validate_scripts_succeeds_for_valid_p2sh_script() {
        let mut chain_store_handle = ChainStoreHandle::default();

        let (spent_output, spending_tx) = build_p2sh_op_true_spent_output_and_spending_tx();

        let spent_output_clone = spent_output.clone();
        chain_store_handle
            .expect_get_all_prevouts()
            .returning(move |_tx| Ok(vec![(0, spent_output_clone.clone())]));

        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .add_transaction(spending_tx)
            .build();

        let result = validator().validate_scripts_values_and_sigops(&share, &chain_store_handle);
        assert!(
            result.is_ok(),
            "Valid P2SH OP_TRUE spend should pass: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_validate_scripts_fails_for_invalid_script() {
        let mut chain_store_handle = ChainStoreHandle::default();

        // Build a spent output with P2SH wrapping OP_TRUE
        let redeem_script = bitcoin::Script::builder()
            .push_opcode(bitcoin::opcodes::all::OP_PUSHNUM_1)
            .into_script();
        let script_pubkey = redeem_script.to_p2sh();

        let spent_output = bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(50_000),
            script_pubkey,
        };

        // Spending tx with EMPTY scriptSig -- does not push the redeem script
        let invalid_spending_tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: bitcoin::Txid::all_zeros(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(49_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };

        let spent_output_clone = spent_output.clone();
        chain_store_handle
            .expect_get_all_prevouts()
            .returning(move |_tx| Ok(vec![(0, spent_output_clone.clone())]));

        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .add_transaction(invalid_spending_tx)
            .build();

        let error = validator()
            .validate_scripts_values_and_sigops(&share, &chain_store_handle)
            .unwrap_err();
        assert!(
            error.to_string().contains("Script verification failed"),
            "Expected script verification failure, got: {error}"
        );
    }

    #[test]
    fn test_validate_scripts_fails_for_missing_utxo() {
        let mut chain_store_handle = ChainStoreHandle::default();

        let spending_tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: bitcoin::Txid::all_zeros(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(49_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };

        chain_store_handle
            .expect_get_all_prevouts()
            .returning(|_tx| Err(StoreError::NotFound("Output not found".to_string())));

        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .add_transaction(spending_tx)
            .build();

        let error = validator()
            .validate_scripts_values_and_sigops(&share, &chain_store_handle)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("Failed to look up spent outputs"),
            "Expected UTXO lookup failure, got: {error}"
        );
        assert_eq!(
            error.kind(),
            FailureKind::Consensus,
            "A prevout absent from the Outputs CF is a fact about the block"
        );
    }

    /// A RocksDB read failure says nothing about the block, so it must not
    /// mark it Invalid. Consensus here would let one transient disk fault
    /// permanently fork this node off a valid chain.
    #[test]
    fn test_validate_scripts_store_read_failure_is_store_access() {
        let mut chain_store_handle = ChainStoreHandle::default();

        let spending_tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: bitcoin::Txid::all_zeros(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(49_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };

        chain_store_handle
            .expect_get_all_prevouts()
            .returning(|_tx| {
                Err(StoreError::Database(
                    "IO error: No space left on device".to_string(),
                ))
            });

        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .add_transaction(spending_tx)
            .build();

        let error = validator()
            .validate_scripts_values_and_sigops(&share, &chain_store_handle)
            .unwrap_err();
        assert_eq!(
            error.kind(),
            FailureKind::StoreAccess,
            "A RocksDB failure must never mark the block Invalid, got: {error}"
        );
    }

    #[test]
    fn test_validate_prevouts_succeeds_for_coinbase_only() {
        // No non-coinbase inputs means no outpoints to check, so the store is
        // never read. Every expectation is left unset: any call would panic.
        let chain_store_handle = ChainStoreHandle::default();
        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        let result = validator().validate_prevouts(&share, &chain_store_handle);
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_prevouts_missing_output_is_a_consensus_failure() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let (_spent_output, spending_tx) = build_p2sh_op_true_spent_output_and_spending_tx();
        let missing = spending_tx.input[0].previous_output;

        chain_store_handle
            .expect_get_block_metadata()
            .returning(|_| Ok(metadata_at_height(99)));
        chain_store_handle.expect_check_prevouts().returning(
            move |_outpoints, _spending_height, _min_coinbase_root_height, _coinbase_maturity| {
                Ok(PrevoutCheck::Rejected(PrevoutRejection::MissingOutput(
                    missing,
                )))
            },
        );

        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .add_transaction(spending_tx)
            .build();

        let error = validator()
            .validate_prevouts(&share, &chain_store_handle)
            .unwrap_err();
        // A peer block spending an output this node does not have is invalid,
        // not a local fault: StoreAccess here would stop the node.
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error.to_string().contains("Output not found"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn test_validate_prevouts_expired_coinbase_root_is_a_consensus_failure() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let (_spent_output, spending_tx) = build_p2sh_op_true_spent_output_and_spending_tx();
        let outpoint = spending_tx.input[0].previous_output;

        chain_store_handle
            .expect_get_block_metadata()
            .returning(|_| Ok(metadata_at_height(99)));
        chain_store_handle.expect_check_prevouts().returning(
            move |_outpoints, _spending_height, _min_coinbase_root_height, _coinbase_maturity| {
                Ok(PrevoutCheck::Rejected(
                    PrevoutRejection::CoinbaseRootTooOld {
                        outpoint,
                        coinbase_root_height: 1,
                        minimum_height: 50,
                    },
                ))
            },
        );

        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .add_transaction(spending_tx)
            .build();

        let error = validator()
            .validate_prevouts(&share, &chain_store_handle)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error.to_string().contains("coinbase_root_height"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn test_validate_prevouts_store_read_failure_is_store_access() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let (_spent_output, spending_tx) = build_p2sh_op_true_spent_output_and_spending_tx();

        chain_store_handle
            .expect_get_block_metadata()
            .returning(|_| Ok(metadata_at_height(99)));
        chain_store_handle.expect_check_prevouts().returning(
            |_outpoints, _spending_height, _min_coinbase_root_height, _coinbase_maturity| {
                Err(StoreError::Database("rocksdb read failed".to_string()))
            },
        );

        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .add_transaction(spending_tx)
            .build();

        let error = validator()
            .validate_prevouts(&share, &chain_store_handle)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::StoreAccess);
    }

    #[test]
    fn test_validate_prevouts_exist_succeeds_when_confirmed_present_and_unspent() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let (_spent_output, spending_tx) = build_p2sh_op_true_spent_output_and_spending_tx();

        chain_store_handle
            .expect_get_block_metadata()
            .returning(|_| Ok(metadata_at_height(99)));
        chain_store_handle.expect_check_prevouts().returning(
            |_outpoints, _spending_height, _min_coinbase_root_height, _coinbase_maturity| {
                Ok(PrevoutCheck::Accepted)
            },
        );

        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .add_transaction(spending_tx)
            .build();

        let result = validator().validate_prevouts(&share, &chain_store_handle);
        assert!(result.is_ok(), "expected Ok, got {:?}", result.err());
    }

    #[test]
    fn test_validate_prevouts_exist_fails_when_prevout_missing() {
        let mut chain_store_handle = ChainStoreHandle::default();
        let (_spent_output, spending_tx) = build_p2sh_op_true_spent_output_and_spending_tx();

        chain_store_handle
            .expect_get_block_metadata()
            .returning(|_| Ok(metadata_at_height(99)));
        chain_store_handle.expect_check_prevouts().returning(
            |_outpoints, _spending_height, _min_coinbase_root_height, _coinbase_maturity| {
                Err(StoreError::NotFound("Output not found".to_string()))
            },
        );

        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .add_transaction(spending_tx)
            .build();

        let error = validator()
            .validate_prevouts(&share, &chain_store_handle)
            .unwrap_err();
        assert!(
            error.to_string().contains("Prevout check failed"),
            "got: {error}"
        );
    }

    #[test]
    fn test_validate_prevouts_exist_skips_in_block_source_tx() {
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_block_metadata()
            .returning(|_| Ok(metadata_at_height(99)));

        let producing_tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: bitcoin::Txid::all_zeros(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(50_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        let producing_txid = producing_tx.compute_txid();

        let in_block_spender = bitcoin::Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: producing_txid,
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(49_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };

        // The confirmation check sees only the producing tx's external
        // prevout (Txid::all_zeros) — the in-block source txid is
        // exempt. The existence and spent checks see *both* outpoints
        // because in-block prevouts must still be checked against the
        // Outputs CF (and harmlessly probed in SpendsIndex).
        let producing_txid_for_check = producing_txid;
        chain_store_handle
            .expect_check_prevouts()
            .withf(
                move |outpoints,
                      _spending_height,
                      _min_coinbase_root_height,
                      _coinbase_maturity| {
                    outpoints.len() == 2
                        && outpoints
                            .iter()
                            .any(|outpoint| outpoint.txid == bitcoin::Txid::all_zeros())
                        && outpoints
                            .iter()
                            .any(|outpoint| outpoint.txid == producing_txid_for_check)
                },
            )
            .returning(
                |_outpoints, _spending_height, _min_coinbase_root_height, _coinbase_maturity| {
                    Ok(PrevoutCheck::Accepted)
                },
            );

        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .add_transaction(producing_tx)
            .add_transaction(in_block_spender)
            .build();

        let result = validator().validate_prevouts(&share, &chain_store_handle);
        assert!(result.is_ok(), "expected Ok, got {:?}", result.err());
    }

    #[test]
    fn test_validate_prevouts_fails_when_in_block_spend_references_missing_vout() {
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_block_metadata()
            .returning(|_| Ok(metadata_at_height(99)));

        let producing_tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: bitcoin::Txid::all_zeros(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            // producer has only one output (vout 0).
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(50_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        let producing_txid = producing_tx.compute_txid();

        // spender references vout 5 — does not exist.
        let in_block_spender = bitcoin::Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: producing_txid,
                    vout: 5,
                },
                script_sig: ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(49_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };

        // Confirmation check passes for the external prevout.
        // Existence check fails because the in-block spender references
        // a non-existent vout.
        chain_store_handle.expect_check_prevouts().returning(
            |_outpoints, _spending_height, _min_coinbase_root_height, _coinbase_maturity| {
                Err(StoreError::NotFound("Output not found".to_string()))
            },
        );

        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .add_transaction(producing_tx)
            .add_transaction(in_block_spender)
            .build();

        let error = validator()
            .validate_prevouts(&share, &chain_store_handle)
            .unwrap_err();
        assert!(
            error.to_string().contains("Prevout check failed"),
            "got: {error}"
        );
    }

    #[test]
    fn test_validate_prevouts_fails_when_two_inputs_spend_same_prevout() {
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_block_metadata()
            .returning(|_| Ok(metadata_at_height(99)));

        let shared_prevout = bitcoin::OutPoint {
            txid: bitcoin::Txid::all_zeros(),
            vout: 0,
        };

        let spender_a = bitcoin::Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: shared_prevout,
                script_sig: ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(10_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        let spender_b = bitcoin::Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: shared_prevout,
                script_sig: ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(20_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };

        // No store mocks set: the duplicate-prevout check rejects the
        // share before any chain_store_handle method is called.
        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .add_transaction(spender_a)
            .add_transaction(spender_b)
            .build();

        let error = validator()
            .validate_prevouts(&share, &chain_store_handle)
            .unwrap_err();
        assert!(
            error.to_string().contains("Duplicate prevout"),
            "got: {error}"
        );
    }

    #[test]
    fn test_validate_prevouts_rejects_immature_coinbase_spend() {
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_block_metadata()
            .returning(|_| Ok(metadata_at_height(99)));

        let coinbase_outpoint = bitcoin::OutPoint::new(bitcoin::Txid::all_zeros(), 0);
        chain_store_handle.expect_check_prevouts().returning(
            move |_outpoints, spending_height, _min_coinbase_root_height, coinbase_maturity| {
                Ok(PrevoutCheck::Rejected(PrevoutRejection::ImmatureCoinbase {
                    outpoint: coinbase_outpoint,
                    coinbase_root_height: 1,
                    spending_height,
                    required_depth: coinbase_maturity,
                }))
            },
        );

        let spending_tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint::new(bitcoin::Txid::all_zeros(), 0),
                script_sig: ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(10_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };

        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .add_transaction(spending_tx)
            .build();

        let error = validator()
            .validate_prevouts(&share, &chain_store_handle)
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(error.to_string().contains("is not mature"), "got: {error}");
    }

    #[test]
    fn test_validate_prevouts_accepts_mature_coinbase_spend() {
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_block_metadata()
            .returning(|_| Ok(metadata_at_height(99)));

        chain_store_handle.expect_check_prevouts().returning(
            |_outpoints, _spending_height, _min_coinbase_root_height, _coinbase_maturity| {
                Ok(PrevoutCheck::Accepted)
            },
        );

        let spending_tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint::new(bitcoin::Txid::all_zeros(), 0),
                script_sig: ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(10_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };

        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .add_transaction(spending_tx)
            .build();

        let result = validator().validate_prevouts(&share, &chain_store_handle);
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_prevouts_uses_block_own_height_for_maturity() {
        // The maturity reference must be the spending block's OWN height
        // (parent height + 1), not the confirmed tip, so the check is
        // deterministic across nodes and stable across reorgs. The `withf`
        // guard makes the mock match only that exact spending height; any
        // other value would leave the call unmatched and panic.
        let parent_height = 50u32;
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_block_metadata()
            .returning(move |_| Ok(metadata_at_height(parent_height)));
        chain_store_handle
            .expect_check_prevouts()
            .withf(
                move |_outpoints, spending_height, _min_root, coinbase_maturity| {
                    *spending_height == parent_height + 1 && *coinbase_maturity == COINBASE_MATURITY
                },
            )
            .returning(
                |_outpoints, _spending_height, _min_coinbase_root_height, _coinbase_maturity| {
                    Ok(PrevoutCheck::Accepted)
                },
            );

        let spending_tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint::new(bitcoin::Txid::all_zeros(), 0),
                script_sig: ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(10_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };

        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .add_transaction(spending_tx)
            .build();

        let result = validator().validate_prevouts(&share, &chain_store_handle);
        assert!(result.is_ok(), "got: {result:?}");
    }

    #[test]
    fn test_validate_prevouts_expires_coinbase_roots_below_payout_depth() {
        // An output stays spendable for a full PPLNS window after it matures,
        // so the oldest allowed coinbase root is the spending height less
        // `PAYOUT_DEPTH`. The `withf` guard makes the mock match only that
        // exact minimum; any other value leaves the call unmatched and panics.
        let parent_height = 200_000u32;
        let spending_height = parent_height + 1;
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_block_metadata()
            .returning(move |_| Ok(metadata_at_height(parent_height)));
        chain_store_handle
            .expect_check_prevouts()
            .withf(
                move |_outpoints,
                      _spending_height,
                      min_coinbase_root_height,
                      _coinbase_maturity| {
                    *min_coinbase_root_height == spending_height - PAYOUT_DEPTH as u32
                },
            )
            .returning(
                |_outpoints, _spending_height, _min_coinbase_root_height, _coinbase_maturity| {
                    Ok(PrevoutCheck::Accepted)
                },
            );

        let spending_tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint::new(bitcoin::Txid::all_zeros(), 0),
                script_sig: ScriptBuf::new(),
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(10_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };

        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .add_transaction(spending_tx)
            .build();

        let result = validator().validate_prevouts(&share, &chain_store_handle);
        assert!(result.is_ok(), "got: {result:?}");
    }

    #[test]
    fn test_build_expected_outputs_rejects_donation_above_maximum() {
        let mut header = TestShareBlockBuilder::new().build().header;
        header.donation_address = Some(crate::test_utils::parse_address_from_string(
            "bc1q34aq5drpuwy3wgl9lhup9892qp6svr8ldzyy7c",
        ));
        header.donation = Some(201);
        let miner = crate::test_utils::parse_address_from_string(
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        );
        let difficulty_map = HashMap::from([(miner, 1000u128)]);

        let error =
            DefaultShareValidator::build_expected_outputs(&header, &difficulty_map, 5_000_000_000)
                .unwrap_err();

        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(error.to_string().contains("donation"));
    }

    #[test]
    fn test_build_expected_outputs_empty_distribution_returns_error() {
        let header = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build()
            .header;
        let empty_map = HashMap::new();
        let result =
            DefaultShareValidator::build_expected_outputs(&header, &empty_map, 5_000_000_000);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("empty distribution"),
        );
    }

    #[test]
    fn test_build_expected_outputs_proportional_no_donation_or_fee() {
        let header = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build()
            .header;

        let address_a = crate::test_utils::parse_address_from_string(
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        );
        let address_b = crate::test_utils::parse_address_from_string(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        );

        let mut difficulty_map = HashMap::with_capacity(2);
        difficulty_map.insert(address_a.clone(), 600u128);
        difficulty_map.insert(address_b.clone(), 400u128);

        let total_amount = 1_000_000_000;
        let outputs =
            DefaultShareValidator::build_expected_outputs(&header, &difficulty_map, total_amount)
                .unwrap();

        assert_eq!(outputs.len(), 2);
        let total_distributed: Amount = outputs.iter().map(|output| output.amount).sum();
        assert_eq!(total_distributed, Amount::from_sat(total_amount));

        assert!(outputs.contains(&OutputPair {
            address: address_a,
            amount: Amount::from_sat(600_000_000)
        }));
        assert!(outputs.contains(&OutputPair {
            address: address_b,
            amount: Amount::from_sat(400_000_000)
        }));
    }

    #[test]
    fn test_build_expected_outputs_with_donation_and_fee() {
        let address_a = crate::test_utils::parse_address_from_string(
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        );
        let donation_address = crate::test_utils::parse_address_from_string(
            "bc1q34aq5drpuwy3wgl9lhup9892qp6svr8ldzyy7c",
        );
        let fee_address = crate::test_utils::parse_address_from_string(
            "bc1qm34lsc65zpw79lxes69zkqmk6ee3ewf0j77s3h",
        );

        let mut header = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build()
            .header;

        header.donation_address = Some(donation_address.clone());
        header.donation = Some(100); // 1%
        header.fee_address = Some(fee_address.clone());
        header.fee = Some(100); // 1%

        let mut difficulty_map = HashMap::new();
        difficulty_map.insert(address_a.clone(), 1000u128);

        let total = 10_000_000_000;
        let outputs =
            DefaultShareValidator::build_expected_outputs(&header, &difficulty_map, total).unwrap();

        // 3 outputs: donation, fee, miner
        assert_eq!(outputs.len(), 3);

        // Donation: 1% of 10 BTC = 0.1 BTC
        assert_eq!(outputs[0].address, donation_address);
        assert_eq!(outputs[0].amount, Amount::from_sat(100_000_000));

        // Fee: 1% of (10 - 0.1) = 1% of 9.9 BTC = 0.099 BTC
        assert_eq!(outputs[1].address, fee_address);
        assert_eq!(outputs[1].amount, Amount::from_sat(99_000_000));

        // Miner gets remainder: 10 - 0.1 - 0.099 = 9.801 BTC
        assert_eq!(outputs[2].address, address_a);
        assert_eq!(outputs[2].amount, Amount::from_sat(9_801_000_000));

        let total_distributed: Amount = outputs.iter().map(|output| output.amount).sum();
        assert_eq!(total_distributed, Amount::from_sat(total));
    }

    #[test]
    fn test_validate_bitcoin_payout_with_matching_distribution() {
        let address_a = crate::test_utils::parse_address_from_string(
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        );
        let address_b = crate::test_utils::parse_address_from_string(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        );

        // Build share block first to get header fields for commitment
        let mut share_block = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share_block.header.bitcoin_height = 840_000;

        let commitment_hash = ShareCommitment::from_share_block(&share_block).hash();

        // Build coinbase matching how the validator reconstructs it
        let coinbase_tx = build_bitcoin_coinbase_transaction(
            Version::TWO,
            &[
                OutputPair {
                    address: address_a.clone(),
                    amount: Amount::from_sat(187_500_000),
                },
                OutputPair {
                    address: address_b.clone(),
                    amount: Amount::from_sat(125_000_000),
                },
            ],
            share_block.header.bitcoin_height as i64,
            PushBytesBuf::from(&[0u8]),
            None,
            b"P2Poolv2",
            Some(commitment_hash),
            TEST_COINBASE_NSECS,
            Some(&[0u8; EXTRANONCE1_SIZE + EXTRANONCE2_SIZE]),
        )
        .unwrap();

        share_block.header.bitcoin_header.merkle_root = coinbase_tx.compute_txid().into();
        share_block.bitcoin_coinbase = coinbase_tx;

        // Mock PplnsWindow returning matching 60/40 distribution
        let mut mock_window = PplnsWindow::default();
        let addr_a_clone = address_a.clone();
        let addr_b_clone = address_b.clone();
        mock_window
            .expect_get_distribution_from_start_hash()
            .returning(move |_, _| {
                let mut distribution = HashMap::with_capacity(2);
                distribution.insert(addr_a_clone.clone(), 600u128);
                distribution.insert(addr_b_clone.clone(), 400u128);
                Ok(distribution)
            });
        let pplns_window = Arc::new(RwLock::new(mock_window));

        let validator = DefaultShareValidator::new(PoolDifficulty::default());
        let result = validator.validate_bitcoin_payout(
            &share_block,
            &ChainStoreHandle::default(),
            pplns_window,
        );
        assert!(
            result.is_ok(),
            "Expected valid payout, got: {}",
            result.unwrap_err()
        );
    }

    #[test]
    fn test_validate_bitcoin_payout_with_wrong_amounts() {
        let address_a = crate::test_utils::parse_address_from_string(
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        );
        let address_b = crate::test_utils::parse_address_from_string(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        );

        // Build share block first to get header fields for commitment
        let mut share_block = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share_block.header.bitcoin_height = 840_000;

        let commitment_hash = ShareCommitment::from_share_block(&share_block).hash();

        // Build coinbase with 50/50 split (wrong for 60/40 distribution)
        let coinbase_tx = build_bitcoin_coinbase_transaction(
            Version::TWO,
            &[
                OutputPair {
                    address: address_a.clone(),
                    amount: Amount::from_sat(156_250_000),
                },
                OutputPair {
                    address: address_b.clone(),
                    amount: Amount::from_sat(156_250_000),
                },
            ],
            share_block.header.bitcoin_height as i64,
            PushBytesBuf::from(&[0u8]),
            None,
            b"P2Poolv2",
            Some(commitment_hash),
            TEST_COINBASE_NSECS,
            Some(&[0u8; EXTRANONCE1_SIZE + EXTRANONCE2_SIZE]),
        )
        .unwrap();

        share_block.header.bitcoin_header.merkle_root = coinbase_tx.compute_txid().into();
        share_block.bitcoin_coinbase = coinbase_tx;

        // Mock PplnsWindow returning 60/40 distribution
        let mut mock_window = PplnsWindow::default();
        let addr_a_clone = address_a.clone();
        let addr_b_clone = address_b.clone();
        mock_window
            .expect_get_distribution_from_start_hash()
            .returning(move |_, _| {
                let mut distribution = HashMap::with_capacity(2);
                distribution.insert(addr_a_clone.clone(), 600u128);
                distribution.insert(addr_b_clone.clone(), 400u128);
                Ok(distribution)
            });
        let pplns_window = Arc::new(RwLock::new(mock_window));

        // The reconstructed coinbase will have different outputs (60/40)
        // from the 50/50 coinbase the block carries
        let validator = DefaultShareValidator::new(PoolDifficulty::default());
        let error = validator
            .validate_bitcoin_payout(&share_block, &ChainStoreHandle::default(), pplns_window)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("PPLNS window and share fields imply"),
            "Expected coinbase mismatch error, got: {error}"
        );
    }

    #[test]
    fn test_validate_bitcoin_payout_empty_window_returns_error() {
        let mut share_block = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share_block.header.bitcoin_height = 840_000;

        // Mock PplnsWindow returning empty distribution
        let mut mock_window = PplnsWindow::default();
        mock_window
            .expect_get_distribution_from_start_hash()
            .returning(|_, _| Ok(HashMap::new()));
        let pplns_window = Arc::new(RwLock::new(mock_window));

        let error = validator()
            .validate_bitcoin_payout(&share_block, &ChainStoreHandle::default(), pplns_window)
            .unwrap_err();
        assert!(
            error.to_string().contains("empty distribution"),
            "Expected empty distribution error, got: {error}"
        );
    }

    #[test]
    fn test_validate_bitcoin_payout_fails_when_prev_share_blockhash_not_in_window() {
        let address_a = crate::test_utils::parse_address_from_string(
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        );

        let coinbase_tx = build_bitcoin_coinbase_transaction(
            Version(2),
            &[OutputPair {
                address: address_a,
                amount: Amount::from_sat(312_500_000),
            }],
            840_000,
            PushBytesBuf::from(&[0u8]),
            None,
            &[],
            None,
            TEST_COINBASE_NSECS,
            Some(&[0u8; EXTRANONCE1_SIZE + EXTRANONCE2_SIZE]),
        )
        .unwrap();

        let mut share_block = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share_block.header.bitcoin_height = 840_000;
        share_block.header.bitcoin_header.merkle_root = coinbase_tx.compute_txid().into();
        share_block.bitcoin_coinbase = coinbase_tx;

        let mut mock_window = PplnsWindow::default();
        mock_window
            .expect_get_distribution_from_start_hash()
            .returning(|_, _| {
                Err(WindowError::ReadFailure(
                    "prev_share_blockhash not found in PPLNS window".into(),
                ))
            });
        let pplns_window = Arc::new(RwLock::new(mock_window));

        let error = validator()
            .validate_bitcoin_payout(&share_block, &ChainStoreHandle::default(), pplns_window)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("prev_share_blockhash not found in PPLNS window"),
            "Expected PPLNS window miss error, got: {error}"
        );
        assert_eq!(
            error.kind(),
            FailureKind::Recoverable,
            "an unread anchor may still resolve, so the block is retried"
        );
    }

    /// An anchor the window can no longer cover is dropped, not retried: the
    /// window's oldest entry only moves forward, so no retry can decide it.
    #[test]
    fn test_validate_bitcoin_payout_truncated_window_is_unresolvable() {
        let mut share_block = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share_block.header.bitcoin_height = 840_000;

        let anchor = share_block.header.prev_share_blockhash;
        let mut mock_window = PplnsWindow::default();
        mock_window
            .expect_get_distribution_from_start_hash()
            .returning(move |_, _| {
                Err(WindowError::InsufficientEntries {
                    anchor,
                    oldest_cached_height: 5_000,
                    max_window_shares: PPLNS_WINDOW_SHARES,
                })
            });

        let error = validator()
            .validate_bitcoin_payout(
                &share_block,
                &ChainStoreHandle::default(),
                Arc::new(RwLock::new(mock_window)),
            )
            .unwrap_err();
        assert_eq!(error.kind(), FailureKind::Unresolvable);
        assert!(
            error.to_string().contains("truncated by eviction"),
            "unexpected error: {error}"
        );
    }

    /// The value payout validation divides is the coinbase's own output
    /// total, zero-valued commitment and padding outputs included.
    #[test]
    fn test_bitcoin_coinbase_value_sums_outputs() {
        let share_block = TestShareBlockBuilder::new().build();
        let expected: u64 = share_block
            .bitcoin_coinbase
            .output
            .iter()
            .map(|output| output.value.to_sat())
            .sum();

        assert_eq!(
            bitcoin_coinbase_value(&share_block.bitcoin_coinbase).unwrap(),
            expected
        );
        assert_eq!(expected, 5_000_000_000);
    }

    #[test]
    fn test_bitcoin_coinbase_value_rejects_total_above_money_supply() {
        let mut coinbase = TestShareBlockBuilder::new().build().bitcoin_coinbase;
        coinbase.output[0].value = Amount::MAX_MONEY + Amount::from_sat(1);

        let error = bitcoin_coinbase_value(&coinbase).unwrap_err();

        assert_eq!(error.kind(), FailureKind::Consensus);
    }

    #[test]
    fn test_bitcoin_coinbase_value_rejects_overflowing_total() {
        let mut coinbase = TestShareBlockBuilder::new().build().bitcoin_coinbase;
        coinbase.output[0].value = Amount::from_sat(u64::MAX);
        coinbase.output[1].value = Amount::from_sat(u64::MAX);

        let error = bitcoin_coinbase_value(&coinbase).unwrap_err();

        assert_eq!(error.kind(), FailureKind::Consensus);
    }

    /// The pool signature only tags a coinbase; it is read from the block, not
    /// from this node's config. A block another pool tagged differently is
    /// valid here too, or nodes with different configs would split.
    #[test]
    fn test_validate_bitcoin_payout_accepts_another_pools_signature() {
        let address_a = crate::test_utils::parse_address_from_string(
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        );
        let mut share_block = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share_block.header.bitcoin_height = 840_000;
        let commitment_hash = ShareCommitment::from_share_block(&share_block).hash();

        let coinbase_tx = build_bitcoin_coinbase_transaction(
            Version::TWO,
            &[OutputPair {
                address: address_a.clone(),
                amount: Amount::from_sat(312_500_000),
            }],
            share_block.header.bitcoin_height as i64,
            PushBytesBuf::from(&[0u8]),
            None,
            b"OtherPool",
            Some(commitment_hash),
            TEST_COINBASE_NSECS,
            Some(&[0u8; EXTRANONCE1_SIZE + EXTRANONCE2_SIZE]),
        )
        .unwrap();
        share_block.header.bitcoin_header.merkle_root = coinbase_tx.compute_txid().into();
        share_block.bitcoin_coinbase = coinbase_tx;

        let mut mock_window = PplnsWindow::default();
        let addr_a_clone = address_a.clone();
        mock_window
            .expect_get_distribution_from_start_hash()
            .returning(move |_, _| Ok(HashMap::from([(addr_a_clone.clone(), 1000u128)])));

        let result = validator().validate_bitcoin_payout(
            &share_block,
            &ChainStoreHandle::default(),
            Arc::new(RwLock::new(mock_window)),
        );
        assert!(
            result.is_ok(),
            "Expected valid payout, got: {}",
            result.unwrap_err()
        );
    }

    /// A node with no pool signature configured pushes an empty one, and its
    /// blocks are valid everywhere.
    #[test]
    fn test_validate_bitcoin_payout_accepts_empty_signature() {
        let address_a = crate::test_utils::parse_address_from_string(
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        );
        let mut share_block = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share_block.header.bitcoin_height = 840_000;
        let commitment_hash = ShareCommitment::from_share_block(&share_block).hash();

        let coinbase_tx = build_bitcoin_coinbase_transaction(
            Version::TWO,
            &[OutputPair {
                address: address_a.clone(),
                amount: Amount::from_sat(312_500_000),
            }],
            share_block.header.bitcoin_height as i64,
            PushBytesBuf::from(&[0u8]),
            None,
            b"",
            Some(commitment_hash),
            TEST_COINBASE_NSECS,
            Some(&[0u8; EXTRANONCE1_SIZE + EXTRANONCE2_SIZE]),
        )
        .unwrap();
        share_block.header.bitcoin_header.merkle_root = coinbase_tx.compute_txid().into();
        share_block.bitcoin_coinbase = coinbase_tx;

        let mut mock_window = PplnsWindow::default();
        let addr_a_clone = address_a.clone();
        mock_window
            .expect_get_distribution_from_start_hash()
            .returning(move |_, _| Ok(HashMap::from([(addr_a_clone.clone(), 1000u128)])));

        let result = validator().validate_bitcoin_payout(
            &share_block,
            &ChainStoreHandle::default(),
            Arc::new(RwLock::new(mock_window)),
        );
        assert!(
            result.is_ok(),
            "Expected valid payout, got: {}",
            result.unwrap_err()
        );
    }

    #[test]
    fn test_validate_bitcoin_payout_with_one_satoshi_coinbase() {
        let address_a = crate::test_utils::parse_address_from_string(
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        );

        let mut share_block = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share_block.header.bitcoin_height = 840_000;

        let commitment_hash = ShareCommitment::from_share_block(&share_block).hash();

        // Build a coinbase paying out 1 sat in total
        let coinbase_tx = build_bitcoin_coinbase_transaction(
            Version::TWO,
            &[OutputPair {
                address: address_a.clone(),
                amount: Amount::from_sat(1),
            }],
            share_block.header.bitcoin_height as i64,
            PushBytesBuf::from(&[0u8]),
            None,
            b"P2Poolv2",
            Some(commitment_hash),
            TEST_COINBASE_NSECS,
            Some(&[0u8; EXTRANONCE1_SIZE + EXTRANONCE2_SIZE]),
        )
        .unwrap();

        share_block.header.bitcoin_header.merkle_root = coinbase_tx.compute_txid().into();
        share_block.bitcoin_coinbase = coinbase_tx;

        let mut mock_window = PplnsWindow::default();
        let addr_a_clone = address_a.clone();
        mock_window
            .expect_get_distribution_from_start_hash()
            .returning(move |_, _| Ok(HashMap::from([(addr_a_clone.clone(), 100u128)])));
        let pplns_window = Arc::new(RwLock::new(mock_window));

        // The reconstructed coinbase will also have 1 sat to address_a,
        // so merkle roots should match and validation should pass
        let validator = DefaultShareValidator::new(PoolDifficulty::default());
        let result = validator.validate_bitcoin_payout(
            &share_block,
            &ChainStoreHandle::default(),
            pplns_window,
        );
        assert!(
            result.is_ok(),
            "Expected valid payout, got: {}",
            result.unwrap_err()
        );
    }

    #[test]
    fn test_validate_bitcoin_payout_with_transactions_donation_and_fees() {
        let miner_a = crate::test_utils::parse_address_from_string(
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        );
        let miner_b = crate::test_utils::parse_address_from_string(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        );
        let miner_c = crate::test_utils::parse_address_from_string(
            "bc1q34aq5drpuwy3wgl9lhup9892qp6svr8ldzyy7c",
        );
        let donation_address = crate::test_utils::parse_address_from_string(
            "bc1qm34lsc65zpw79lxes69zkqmk6ee3ewf0j77s3h",
        );
        let fee_address = crate::test_utils::parse_address_from_string(
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
        );

        // At height 840000 the subsidy is 3.125 BTC = 312_500_000 sats.
        // Two regular transactions contribute 100_000 sats total in fees.
        // Total coinbase value = 312_500_000 + 100_000 = 312_600_000
        let total_coinbase_sats: u64 = 312_600_000;

        // Donation: 1% (100 bp)
        let donation_bp: u16 = 100;
        let donation_amount = total_coinbase_sats * donation_bp as u64 / 10_000;
        // Fee: 1% (100 bp) of remainder after donation
        let fee_bp: u16 = 100;
        let after_donation = total_coinbase_sats - donation_amount;
        let fee_amount = after_donation * fee_bp as u64 / 10_000;
        let remaining = after_donation - fee_amount;

        // Three miners with difficulties 500, 300, 200 (total 1000).
        // append_proportional_distribution sorts by address string:
        //   miner_c (bc1q34..): diff 200 -> 61_275_852
        //   miner_a (bc1qar..): diff 500 -> 153_189_630
        //   miner_b (bc1qw5..): diff 300 -> remainder = 91_913_778
        let miner_c_amount = remaining * 200 / 1000;
        let miner_a_amount = remaining * 500 / 1000;
        let miner_b_amount = remaining - miner_c_amount - miner_a_amount;

        // Build share block header with donation/fee fields
        let mut share_block = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share_block.header.donation_address = Some(donation_address.clone());
        share_block.header.donation = Some(donation_bp);
        share_block.header.fee_address = Some(fee_address.clone());
        share_block.header.fee = Some(fee_bp);
        share_block.header.bitcoin_height = 840_000;

        let commitment_hash = ShareCommitment::from_share_block(&share_block).hash();

        // Build coinbase: donation, fee, then 3 miners in sorted address order
        let coinbase_tx = build_bitcoin_coinbase_transaction(
            Version::TWO,
            &[
                OutputPair {
                    address: donation_address.clone(),
                    amount: Amount::from_sat(donation_amount),
                },
                OutputPair {
                    address: fee_address.clone(),
                    amount: Amount::from_sat(fee_amount),
                },
                OutputPair {
                    address: miner_c.clone(),
                    amount: Amount::from_sat(miner_c_amount),
                },
                OutputPair {
                    address: miner_a.clone(),
                    amount: Amount::from_sat(miner_a_amount),
                },
                OutputPair {
                    address: miner_b.clone(),
                    amount: Amount::from_sat(miner_b_amount),
                },
            ],
            share_block.header.bitcoin_height as i64,
            PushBytesBuf::from(&[0u8]),
            None,
            b"P2Poolv2",
            Some(commitment_hash),
            TEST_COINBASE_NSECS,
            Some(&[0u8; EXTRANONCE1_SIZE + EXTRANONCE2_SIZE]),
        )
        .unwrap();

        share_block.header.bitcoin_header.merkle_root = coinbase_tx.compute_txid().into();
        share_block.bitcoin_coinbase = coinbase_tx;

        // Mock PplnsWindow returning 3 miners with difficulties 500, 300, 200
        let mut mock_window = PplnsWindow::default();
        let miner_a_clone = miner_a.clone();
        let miner_b_clone = miner_b.clone();
        let miner_c_clone = miner_c.clone();
        mock_window
            .expect_get_distribution_from_start_hash()
            .returning(move |_, _| {
                let mut distribution = HashMap::with_capacity(3);
                distribution.insert(miner_a_clone.clone(), 500u128);
                distribution.insert(miner_b_clone.clone(), 300u128);
                distribution.insert(miner_c_clone.clone(), 200u128);
                Ok(distribution)
            });
        let pplns_window = Arc::new(RwLock::new(mock_window));

        let validator = DefaultShareValidator::new(PoolDifficulty::default());
        let result = validator.validate_bitcoin_payout(
            &share_block,
            &ChainStoreHandle::default(),
            pplns_window,
        );
        assert!(
            result.is_ok(),
            "Expected valid payout with 3 miners, donation, fee, got: {}",
            result.unwrap_err()
        );

        // Verify the amounts sum correctly
        assert_eq!(donation_amount, 3_126_000);
        assert_eq!(fee_amount, 3_094_740);
        assert_eq!(miner_c_amount, 61_275_852);
        assert_eq!(miner_a_amount, 153_189_630);
        assert_eq!(miner_b_amount, 91_913_778);
        assert_eq!(
            donation_amount + fee_amount + miner_c_amount + miner_a_amount + miner_b_amount,
            total_coinbase_sats
        );
    }

    #[test]
    fn test_validate_bitcoin_payout_with_template_transactions() {
        let template: BlockTemplate = serde_json::from_str(include_str!(
            "../../../../p2poolv2_tests/test_data/validation/stratum/gbt_with_transactions.json"
        ))
        .expect("Failed to parse template JSON");

        let address_a = make_test_address(1);

        let mut share_block = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();
        share_block.header.bitcoin_height = template.height as u64;
        let aux_flags = template
            .coinbaseaux
            .get("flags")
            .and_then(|flags| hex::decode(flags).ok())
            .map(|bytes| PushBytesBuf::try_from(bytes).unwrap())
            .unwrap_or_else(|| PushBytesBuf::from(&[0u8]));
        let witness_commitment = template
            .default_witness_commitment
            .as_deref()
            .and_then(|hex_str| WitnessCommitment::from_hex(hex_str).ok());

        let commitment_hash = ShareCommitment::from_share_block(&share_block).hash();

        let coinbase_tx = build_bitcoin_coinbase_transaction(
            Version::TWO,
            &[OutputPair {
                address: address_a.clone(),
                amount: Amount::from_sat(template.coinbasevalue),
            }],
            template.height as i64,
            aux_flags,
            witness_commitment.as_ref(),
            b"P2Poolv2",
            Some(commitment_hash),
            TEST_COINBASE_NSECS,
            Some(&[0u8; EXTRANONCE1_SIZE + EXTRANONCE2_SIZE]),
        )
        .unwrap();

        // Build full bitcoin transaction list: coinbase + template transactions
        let template_transactions: Vec<bitcoin::Transaction> = template
            .transactions
            .iter()
            .map(bitcoin::Transaction::from)
            .collect();
        let mut all_bitcoin_txids = vec![coinbase_tx.compute_txid()];
        all_bitcoin_txids.extend(template_transactions.iter().map(|tx| tx.compute_txid()));

        // Compute the full merkle root from all txids
        let full_merkle_root: TxMerkleNode =
            bitcoin::merkle_tree::calculate_root(all_bitcoin_txids.into_iter())
                .unwrap()
                .into();
        share_block.header.bitcoin_header.merkle_root = full_merkle_root;
        share_block.bitcoin_coinbase = coinbase_tx;

        // Set merkle branches from template transactions
        share_block.template_merkle_branches = build_merkle_branches_for_template(&template)
            .into_iter()
            .map(TxMerkleNode::from_raw_hash)
            .collect();

        // Mock PplnsWindow returning 100% to address_a
        let mut mock_window = PplnsWindow::default();
        let addr_a_clone = address_a.clone();
        mock_window
            .expect_get_distribution_from_start_hash()
            .returning(move |_, _| Ok(HashMap::from([(addr_a_clone.clone(), 1000u128)])));
        let pplns_window = Arc::new(RwLock::new(mock_window));

        let validator = DefaultShareValidator::new(PoolDifficulty::default());
        let result = validator.validate_bitcoin_payout(
            &share_block,
            &ChainStoreHandle::default(),
            pplns_window,
        );
        assert!(
            result.is_ok(),
            "Expected valid payout with 4 template transactions, got: {}",
            result.unwrap_err()
        );

        // Verify we actually tested with non-empty merkle branches
        assert_eq!(
            share_block.template_merkle_branches.len(),
            3,
            "Expected 3 merkle branches for 4 template transactions"
        );
    }

    #[test]
    fn test_validate_header_on_arrival_rejects_donation_above_maximum() {
        let mut header = TestShareBlockBuilder::new().build().header;
        header.donation = Some(201);

        let error = validator().validate_header_on_arrival(&header).unwrap_err();

        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(error.to_string().contains("donation 201"));
        assert!(error.to_string().contains("200 basis points"));
    }

    #[test]
    fn test_validate_header_on_arrival_rejects_fee_above_maximum() {
        let mut header = TestShareBlockBuilder::new().build().header;
        header.fee = Some(201);

        let error = validator().validate_header_on_arrival(&header).unwrap_err();

        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(error.to_string().contains("fee 201"));
        assert!(error.to_string().contains("200 basis points"));
    }

    #[test]
    fn test_validate_header_on_arrival_rejects_donation_plus_fee_above_maximum() {
        let mut header = TestShareBlockBuilder::new().build().header;
        header.donation = Some(101);
        header.fee = Some(100);

        let error = validator().validate_header_on_arrival(&header).unwrap_err();

        //* Each cut is within the cap on its own; only the sum exceeds it.
        assert_eq!(error.kind(), FailureKind::Consensus);
        assert!(
            error
                .to_string()
                .contains("donation 101 plus fee 100 exceeds 200 basis points"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn test_validate_header_on_arrival_does_not_reject_maximum_single_cut() {
        let mut header = TestShareBlockBuilder::new().build().header;
        header.donation = Some(200);

        let error = validator().validate_header_on_arrival(&header).unwrap_err();

        //* The synthetic header still fails its target check, which shows the
        //* cut check accepted a 200 basis point donation with no fee.
        assert!(
            error
                .to_string()
                .contains("easier than maximum pool target"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn test_validate_header_on_arrival_does_not_reject_maximum_cuts() {
        let mut header = TestShareBlockBuilder::new().build().header;
        header.donation = Some(100);
        header.fee = Some(100);

        let error = validator().validate_header_on_arrival(&header).unwrap_err();

        // The synthetic header still fails its target check, which shows the
        // cut check accepted exactly 100%.
        assert!(
            error
                .to_string()
                .contains("easier than maximum pool target"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn test_validate_header_on_arrival_rejects_easy_target() {
        let share = TestShareBlockBuilder::new().build();
        // Default test shares use 0x1b4188f5 (genesis max target) which is
        // easier than MAX_POOL_TARGET (0x1b384bd7)
        let result = validator().validate_header_on_arrival(&share.header);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("easier than maximum pool target"),
        );
    }

    // Asserts PoW rejection, which the `sim` feature deliberately disables.
    #[cfg(not(feature = "sim"))]
    #[test]
    fn test_validate_header_on_arrival_rejects_invalid_pow() {
        let mut header = TestShareBlockBuilder::new().build().header;
        // Set bits to MAX_POOL_TARGET -- the bitcoin block hash from the
        // default test builder does not meet this target.
        header.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        let result = validator().validate_header_on_arrival(&header);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("does not meet declared target"),
        );
    }

    #[test]
    fn test_validate_header_on_arrival_rejects_too_many_uncles() {
        let mut header = TestShareBlockBuilder::new().build().header;
        header.bits = CompactTarget::from_consensus(MAX_POOL_TARGET);
        header.uncles = vec![BlockHash::all_zeros(); MAX_UNCLES + 1];
        let result = validator().validate_header_on_arrival(&header);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("Too many uncles"),);
    }

    #[test]
    fn test_validate_input_output_values_fails_when_outputs_exceed_inputs() {
        let mut chain_store_handle = ChainStoreHandle::default();

        let redeem_script = bitcoin::Script::builder()
            .push_opcode(bitcoin::opcodes::all::OP_PUSHNUM_1)
            .into_script();
        let mut script_sig_bytes = Vec::with_capacity(1 + redeem_script.len());
        script_sig_bytes.push(redeem_script.len() as u8);
        script_sig_bytes.extend_from_slice(redeem_script.as_bytes());
        let script_sig = ScriptBuf::from(script_sig_bytes);

        let spent_output = bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(50_000),
            script_pubkey: redeem_script.to_p2sh(),
        };

        // Output (100_000) exceeds the input (50_000)
        let overspending_tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: bitcoin::Txid::all_zeros(),
                    vout: 0,
                },
                script_sig,
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(100_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };

        let spent_output_clone = spent_output.clone();
        chain_store_handle
            .expect_get_all_prevouts()
            .returning(move |_tx| Ok(vec![(0, spent_output_clone.clone())]));

        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .add_transaction(overspending_tx)
            .build();

        let error = validator()
            .validate_scripts_values_and_sigops(&share, &chain_store_handle)
            .unwrap_err();
        assert!(
            error.to_string().contains("outputs") && error.to_string().contains("exceed inputs"),
            "Expected output-exceeds-input error, got: {error}"
        );
    }

    #[test]
    fn test_validate_input_output_values_fails_when_total_input_exceeds_max_money() {
        let mut chain_store_handle = ChainStoreHandle::default();

        let redeem_script = bitcoin::Script::builder()
            .push_opcode(bitcoin::opcodes::all::OP_PUSHNUM_1)
            .into_script();
        let mut script_sig_bytes = Vec::with_capacity(1 + redeem_script.len());
        script_sig_bytes.push(redeem_script.len() as u8);
        script_sig_bytes.extend_from_slice(redeem_script.as_bytes());
        let script_sig = ScriptBuf::from(script_sig_bytes);

        // Two inputs each worth MAX_MONEY, so total input exceeds MAX_MONEY
        let prevout_value = Amount::MAX_MONEY;
        let spent_output_a = bitcoin::TxOut {
            value: prevout_value,
            script_pubkey: redeem_script.to_p2sh(),
        };
        let spent_output_b = bitcoin::TxOut {
            value: Amount::from_sat(1),
            script_pubkey: redeem_script.to_p2sh(),
        };

        let spending_tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![
                bitcoin::TxIn {
                    previous_output: bitcoin::OutPoint {
                        txid: bitcoin::Txid::all_zeros(),
                        vout: 0,
                    },
                    script_sig: script_sig.clone(),
                    sequence: bitcoin::Sequence::MAX,
                    witness: bitcoin::Witness::new(),
                },
                bitcoin::TxIn {
                    previous_output: bitcoin::OutPoint {
                        txid: bitcoin::Txid::all_zeros(),
                        vout: 1,
                    },
                    script_sig,
                    sequence: bitcoin::Sequence::MAX,
                    witness: bitcoin::Witness::new(),
                },
            ],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };

        let spent_output_a_clone = spent_output_a.clone();
        let spent_output_b_clone = spent_output_b.clone();
        chain_store_handle
            .expect_get_all_prevouts()
            .returning(move |_tx| {
                Ok(vec![
                    (0, spent_output_a_clone.clone()),
                    (1, spent_output_b_clone.clone()),
                ])
            });

        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .add_transaction(spending_tx)
            .build();

        let error = validator()
            .validate_scripts_values_and_sigops(&share, &chain_store_handle)
            .unwrap_err();
        assert!(
            error.to_string().contains("total input value")
                && error.to_string().contains("exceeds maximum"),
            "Expected MAX_MONEY input error, got: {error}"
        );
    }

    #[test]
    fn test_validate_sigop_cost_fails_when_exceeding_limit() {
        let mut chain_store_handle = ChainStoreHandle::default();

        // Build a non-coinbase transaction whose outputs contain enough
        // OP_CHECKSIG opcodes to exceed MAX_BLOCK_SIGOPS_COST.
        // Each OP_CHECKSIG in an output scriptPubKey costs 4 sigop units
        // (legacy weight). MAX_BLOCK_SIGOPS_COST = 80_000, so
        // 20_001 OP_CHECKSIGs = 80_004 cost.
        let sigop_count = (MAX_BLOCK_SIGOPS_COST / 4) + 1;
        let mut script_bytes = Vec::with_capacity(sigop_count);
        for _ in 0..sigop_count {
            script_bytes.push(bitcoin::opcodes::all::OP_CHECKSIG.to_u8());
        }
        let heavy_script = ScriptBuf::from(script_bytes);

        // Use P2SH OP_TRUE so script validation passes; the heavy sigops
        // are in the output scriptPubKey, not the spending script.
        let redeem_script = bitcoin::Script::builder()
            .push_opcode(bitcoin::opcodes::all::OP_PUSHNUM_1)
            .into_script();
        let mut script_sig_bytes = Vec::with_capacity(1 + redeem_script.len());
        script_sig_bytes.push(redeem_script.len() as u8);
        script_sig_bytes.extend_from_slice(redeem_script.as_bytes());
        let script_sig = ScriptBuf::from(script_sig_bytes);

        let spent_output = bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(5_000_000_000),
            script_pubkey: redeem_script.to_p2sh(),
        };

        let heavy_tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::ONE,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                previous_output: bitcoin::OutPoint {
                    txid: bitcoin::Txid::all_zeros(),
                    vout: 0,
                },
                script_sig,
                sequence: bitcoin::Sequence::MAX,
                witness: bitcoin::Witness::new(),
            }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(4_999_000_000),
                script_pubkey: heavy_script,
            }],
        };

        let spent_output_clone = spent_output.clone();
        chain_store_handle
            .expect_get_all_prevouts()
            .returning(move |_tx| Ok(vec![(0, spent_output_clone.clone())]));

        let share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .add_transaction(heavy_tx)
            .build();

        let error = validator()
            .validate_scripts_values_and_sigops(&share, &chain_store_handle)
            .unwrap_err();
        assert!(
            error.to_string().contains("sigop cost")
                && error.to_string().contains("exceeds maximum"),
            "Expected sigop cost exceeded error, got: {error}"
        );
    }

    #[test]
    fn test_validate_body_matches_header_rejects_share_coinbase_with_tampered_commitment() {
        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();

        // Flip a byte inside the 32-byte commitment hash (after the 6-byte header).
        let mut script_bytes = share.transactions[0].output[1]
            .script_pubkey
            .as_bytes()
            .to_vec();
        script_bytes[10] ^= 0xFF;
        share.transactions[0].0.output[1].script_pubkey = ScriptBuf::from(script_bytes);

        let error = validator()
            .validate_body_matches_header(&share)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("coinbase this share's header implies"),
            "Expected share coinbase mismatch, got: {error}"
        );
    }

    #[test]
    fn test_validate_body_matches_header_rejects_share_coinbase_with_bad_bip141_header() {
        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();

        // Corrupt the BIP141 magic bytes in the commitment output.
        let mut script_bytes = share.transactions[0].output[1]
            .script_pubkey
            .as_bytes()
            .to_vec();
        script_bytes[2] = 0x00;
        share.transactions[0].0.output[1].script_pubkey = ScriptBuf::from(script_bytes);

        let error = validator()
            .validate_body_matches_header(&share)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("coinbase this share's header implies"),
            "Expected share coinbase mismatch, got: {error}"
        );
    }

    #[test]
    fn test_validate_body_matches_header_rejects_share_coinbase_with_bad_reserved_value() {
        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();

        // Replace the 32-byte reserved value with a 16-byte value.
        let mut witness = bitcoin::Witness::new();
        witness.push([0u8; 16]);
        share.transactions[0].0.input[0].witness = witness;

        let error = validator()
            .validate_body_matches_header(&share)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("coinbase this share's header implies"),
            "Expected share coinbase mismatch, got: {error}"
        );
    }

    #[test]
    fn test_validate_body_matches_header_rejects_share_coinbase_with_non_zero_commitment_value() {
        let mut share = TestShareBlockBuilder::new()
            .miner_pubkey("020202020202020202020202020202020202020202020202020202020202020202")
            .build();

        // Set a non-zero value on the commitment output (BIP141 requires
        // zero value so miners cannot burn funds into an unspendable output).
        share.transactions[0].0.output[1].value = bitcoin::Amount::from_sat(1);

        let error = validator()
            .validate_body_matches_header(&share)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("coinbase this share's header implies"),
            "Expected share coinbase mismatch, got: {error}"
        );
    }

    #[test]
    fn test_is_in_pplns_zone_at_tip() {
        // Block at tip height is in PPLNS zone
        assert!(is_within_payout_depth(300_000, 300_000));
    }

    #[test]
    fn test_is_in_pplns_zone_within_pplns_depth() {
        // Block just inside PPLNS zone
        let tip = 300_000u32;
        let pplns_boundary = tip - PAYOUT_DEPTH as u32;
        assert!(is_within_payout_depth(pplns_boundary + 1, tip));
    }

    #[test]
    fn test_is_in_pplns_zone_at_boundary_is_prune_zone() {
        // Block exactly at boundary is NOT in PPLNS zone (prune zone)
        let tip = 300_000u32;
        let pplns_boundary = tip - PAYOUT_DEPTH as u32;
        assert!(!is_within_payout_depth(pplns_boundary, tip));
    }

    #[test]
    fn test_is_in_pplns_zone_below_boundary_is_prune_zone() {
        let tip = 300_000u32;
        let pplns_boundary = tip - PAYOUT_DEPTH as u32;
        assert!(!is_within_payout_depth(pplns_boundary - 1, tip));
    }

    #[test]
    fn test_is_in_pplns_zone_short_chain() {
        // Chain shorter than PPLNS depth: all blocks are in PPLNS zone
        assert!(is_within_payout_depth(1, 100));
        assert!(is_within_payout_depth(50, 100));
    }

    #[test]
    fn test_is_in_pplns_zone_height_zero() {
        // Height 0 with any tip is NOT in PPLNS zone (0 > anything is false)
        assert!(!is_within_payout_depth(0, 0));
        assert!(!is_within_payout_depth(0, 300_000));
    }

    #[test]
    fn test_check_pplns_zone_defaults_to_pplns_when_metadata_not_found() {
        // Locally mined or recently received blocks may not have
        // metadata stored yet. check_pplns_zone should default to
        // PPLNS zone (full validation) rather than returning an error.
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_block_metadata()
            .returning(|_| Err(StoreError::NotFound("not found".into())));

        let blockhash = TestShareBlockBuilder::new().build().block_hash();
        let result = check_pplns_zone(&blockhash, &chain_store_handle);

        assert!(result.is_ok());
        assert!(
            result.unwrap(),
            "Expected PPLNS zone (true) for missing metadata"
        );
    }

    #[test]
    fn test_check_pplns_zone_defaults_to_pplns_when_height_is_none() {
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: None,
                    chain_work: Work::from_hex("0x00").unwrap(),
                    status: Status::HeaderValid,
                    chain: ChainMembership::Candidate,
                })
            });

        let blockhash = TestShareBlockBuilder::new().build().block_hash();
        let result = check_pplns_zone(&blockhash, &chain_store_handle);

        assert!(result.is_ok());
        assert!(
            result.unwrap(),
            "Expected PPLNS zone (true) for missing height"
        );
    }

    #[test]
    fn test_check_pplns_zone_propagates_real_store_errors() {
        let mut chain_store_handle = ChainStoreHandle::default();
        chain_store_handle
            .expect_get_block_metadata()
            .returning(|_| Err(StoreError::Database("disk failure".into())));

        let blockhash = TestShareBlockBuilder::new().build().block_hash();
        let result = check_pplns_zone(&blockhash, &chain_store_handle);

        assert!(result.is_err());
        assert!(
            result.unwrap_err().contains("disk failure"),
            "Expected database error to propagate"
        );
    }
}
