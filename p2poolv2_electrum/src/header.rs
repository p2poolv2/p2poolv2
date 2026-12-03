// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! The 80-byte header served for a confirmed share.
//!
//! Electrum clients decode every header as a bitcoin header, so each share
//! is served in that shape: the parent share hash, a merkle root over the
//! share's own transactions, and the share's time and target. The share's
//! proof of work stays in its `ShareHeader`, which nodes exchange over P2P.

use bitcoin::block::{Header, Version};
use bitcoin::merkle_tree;
use bitcoin::{BlockHash, TxMerkleNode};
use p2poolv2_lib::shares::chain::chain_store_handle::ChainStoreHandle;
use p2poolv2_lib::shares::share_block::ShareHeader;
use p2poolv2_lib::store::writer::StoreError;

/// Version of every served header. No proof of work covers the served
/// header, so the version carries no meaning.
const HEADER_VERSION: Version = Version::ONE;

/// Nonce of every served header, fixed for the same reason as the version.
const HEADER_NONCE: u32 = 0;

/// The served header of the share `share_hash`, whose share header is
/// `share_header`, or `None` when the share's body is not stored: pruned, or
/// confirmed from its header alone.
///
/// `merkle_root` is the bitcoin merkle root over the share's transactions,
/// coinbase first, so a merkle proof for a share transaction checks against
/// it. `prev_blockhash` is the parent share hash as stored, not the hash of
/// the parent's served header.
pub(crate) fn share_header_for_electrum(
    chain_store_handle: &ChainStoreHandle,
    share_hash: &BlockHash,
    share_header: &ShareHeader,
) -> Result<Option<Header>, StoreError> {
    let txids = chain_store_handle.get_block_txids(share_hash)?;
    let Some(merkle_root) = merkle_tree::calculate_root(txids.into_iter()) else {
        return Ok(None);
    };
    Ok(Some(Header {
        version: HEADER_VERSION,
        prev_blockhash: share_header.prev_share_blockhash,
        merkle_root: TxMerkleNode::from(merkle_root),
        time: share_header.time,
        bits: share_header.bits,
        nonce: HEADER_NONCE,
    }))
}
