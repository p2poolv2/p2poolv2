// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::store::block_tx_metadata::{ChainMembership, Status};
use crate::{
    shares::share_block::ShareHeader,
    store::{block_tx_metadata::BlockMetadata, writer::StoreError},
};
use bitcoin::BlockHash;
use tracing::{debug, info};

use super::{Height, Store, TopResult};

impl Store {
    /// Organise a share header into the candidate chain.
    ///
    /// Reads block metadata, top candidate, and top confirmed from the store,
    /// then extends or reorgs the candidate chain as needed. Also records the
    /// header as the nephew of each uncle it references in the uncles index.
    ///
    /// Returns the new candidate height and chain if the candidate chain
    /// changed, or None if unchanged.
    pub(crate) fn organise_header(
        &self,
        header: &ShareHeader,
        batch: &mut rocksdb::WriteBatch,
    ) -> Result<Option<Height>, StoreError> {
        let blockhash = header.block_hash();
        debug!(
            "organise_header called for {blockhash} with prev blockhash {}",
            header.prev_share_blockhash
        );

        let mut metadata = match self.get_block_metadata(&blockhash) {
            Ok(existing) => {
                debug!("Block {blockhash} already has metadata, skipping header setup");
                self.repair_height_index_if_needed(header, &blockhash, &existing, batch)?;
                existing
            }
            Err(_) => {
                let metadata = self.initialise_new_header(header, &blockhash, batch)?;
                // Commit the header and metadata now so that subsequent
                // reads in reorg_candidate -> get_branch_to_chain can
                // find this header in the database. Without this commit
                // the header only exists in the uncommitted WriteBatch
                // and the reorg walk fails with "branch point not found".
                self.commit_batch(std::mem::take(batch))
                    .map_err(|error| StoreError::Database(error.to_string()))?;
                *batch = Store::get_write_batch();
                metadata
            }
        };

        // A Confirmed or Invalid block must not be re-organised into the candidate
        // chain.
        if metadata.chain == ChainMembership::Confirmed || metadata.status == Status::Invalid {
            return Ok(None);
        }

        let top_candidate = self.get_top_candidate().ok();
        let Some(top_confirmed) = self.get_top_confirmed().ok() else {
            return Err(StoreError::Database(
                "organise_header called without a genesis block".into(),
            ));
        };

        debug!("top candidate {:?}", top_candidate);
        debug!("top confirmed {:?}", top_confirmed);

        if let Some(extended_height) =
            self.should_extend_candidates(header, &metadata, top_candidate.as_ref())?
        {
            return self.extend_candidate_chain(&blockhash, extended_height, &mut metadata, batch);
        }

        if self.should_reorg_candidate(&blockhash, &metadata, top_candidate.as_ref()) {
            // Refuse a reorg whose branch descends through an Invalid block.
            if self.reorg_branch_has_invalid(&blockhash)? {
                debug!(
                    "Refusing candidate reorg to {blockhash}: branch passes through an Invalid block"
                );
                return Ok(None);
            }
            // Refuse a reorg forking below the prune target: its fork point's
            // body is deleted, so it could never be confirmed.
            if self.reorg_branch_forks_below_prune_target(&blockhash)? {
                info!(
                    "Refusing candidate reorg to {blockhash}: branch forks below the prune target"
                );
                return Ok(None);
            }
            return self.reorg_candidate_chain(&blockhash, top_candidate.as_ref(), batch);
        }

        Ok(None)
    }

    /// Extend the candidate chain with a new block and walk forward
    /// to include any children that were waiting for this block.
    fn extend_candidate_chain(
        &self,
        blockhash: &BlockHash,
        extended_height: Height,
        metadata: &mut BlockMetadata,
        batch: &mut rocksdb::WriteBatch,
    ) -> Result<Option<Height>, StoreError> {
        debug!("Extending candidate");
        self.append_to_candidates(blockhash, extended_height, metadata, batch)?;

        let mut new_entries = vec![(extended_height, *blockhash)];
        let final_height = self.extend_candidates_with_children(
            extended_height,
            blockhash,
            &mut new_entries,
            batch,
            None,
        )?;
        debug!("new candidate height after extending candidates {final_height}");
        Ok(Some(final_height))
    }

    /// Reorg the candidate chain to a fork with more work, then walk
    /// forward to include any children beyond the new tip.
    fn reorg_candidate_chain(
        &self,
        blockhash: &BlockHash,
        top_candidate: Option<&TopResult>,
        batch: &mut rocksdb::WriteBatch,
    ) -> Result<Option<Height>, StoreError> {
        let (new_height, reorg_chain) = self.reorg_candidate(blockhash, top_candidate, batch)?;
        debug!("new candidate height after reorging candidates {new_height}");

        let reorg_tip_hash = reorg_chain.last().expect("reorg chain is non-empty").1;
        let mut new_entries = Vec::new();
        let final_height = self.extend_candidates_with_children(
            new_height,
            &reorg_tip_hash,
            &mut new_entries,
            batch,
            None,
        )?;
        debug!("new candidate height after reorg + forward walk {final_height}");
        Ok(Some(final_height))
    }

    /// Ensure the height-to-blockhash index contains this block.
    ///
    /// When a block's metadata already exists (e.g. from a previous
    /// gossip or partial sync), `initialise_new_header` is skipped.
    /// This means `set_height_to_blockhash` was never called for this
    /// height, leaving the block invisible to height-based scans such
    /// as `get_candidate_blocks_missing_data`. This function checks
    /// whether the block appears in the height index at its expected
    /// height and adds it if missing.
    fn repair_height_index_if_needed(
        &self,
        header: &ShareHeader,
        blockhash: &BlockHash,
        metadata: &BlockMetadata,
        batch: &mut rocksdb::WriteBatch,
    ) -> Result<(), StoreError> {
        let expected_height = match metadata.expected_height {
            Some(height) => height,
            None => return Ok(()),
        };

        let existing_hashes = self.get_blockhashes_for_height(expected_height);
        if existing_hashes.contains(blockhash) {
            return Ok(());
        }

        debug!("Repairing missing height index entry for {blockhash} at height {expected_height}");
        self.add_share_header(header, batch)?;
        self.set_height_to_blockhash(blockhash, expected_height, batch)?;
        Ok(())
    }

    /// Persist a new header and initialise its metadata.
    ///
    /// Stores the header, computes height and chain work from the
    /// parent, records uncle references in the block and uncles
    /// indexes, and writes initial metadata with HeaderValid status.
    ///
    /// Chain work is the parent's chain work plus the header's own work.
    /// Uncles are paid, but their work does not count: a share may name
    /// shares one to three heights below it as uncles whatever its own
    /// difficulty, so a private fork of light shares naming the public
    /// chain's shares would otherwise gain their work and outgrow the public
    /// chain. Errors if the parent is not in the store.
    fn initialise_new_header(
        &self,
        header: &ShareHeader,
        blockhash: &BlockHash,
        batch: &mut rocksdb::WriteBatch,
    ) -> Result<BlockMetadata, StoreError> {
        self.add_share_header(header, batch)?;

        let share_work = header.get_work();

        let prev_metadata = self
            .get_block_metadata(&header.prev_share_blockhash)
            .map_err(|_| {
                StoreError::NotFound(format!(
                    "Parent {} not found for block {}",
                    header.prev_share_blockhash, blockhash
                ))
            })?;
        let prev_height = prev_metadata.expected_height.ok_or_else(|| {
            StoreError::Database(format!(
                "Parent {} has no expected height for block {}",
                header.prev_share_blockhash, blockhash
            ))
        })?;
        let new_height = prev_height + 1;
        let new_chain_work = prev_metadata.chain_work + share_work;

        for uncle_blockhash in &header.uncles {
            self.update_block_index(uncle_blockhash, blockhash, batch)?;
            self.add_to_uncles_index(uncle_blockhash, blockhash, batch)?;
        }

        self.set_height_to_blockhash(blockhash, new_height, batch)?;
        let metadata = BlockMetadata {
            expected_height: Some(new_height),
            chain_work: new_chain_work,
            status: Status::HeaderValid,
            chain: ChainMembership::None,
        };
        self.update_block_metadata(blockhash, &metadata, batch)?;

        Ok(metadata)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::organise::TopResult;
    use crate::test_utils::TestShareBlockBuilder;
    use tempfile::tempdir;

    #[test]
    fn test_organise_header_extends_first_candidate() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Add a child share so its block data is stored
        let share = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&share, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // No top candidate before organising
        assert!(store.get_top_candidate().is_err());

        let mut batch = Store::get_write_batch();
        let result = store.organise_header(&share.header, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Candidate chain should be updated
        assert!(result.is_some());
        let height = result.unwrap();
        assert_eq!(height, 1);

        // Top candidate work is cumulative: genesis_work + share_work
        let cumulative_work = genesis.header.get_work() + share.header.get_work();
        assert_eq!(
            store.get_top_candidate().ok(),
            Some(TopResult {
                hash: share.block_hash(),
                height: 1,
                work: cumulative_work,
            })
        );
    }

    /// Pushing a share that neither extends nor reorgs the candidate
    /// chain leaves the chain unchanged.
    ///
    /// Scenario: genesis -> share1(h:1) -> share2(h:2) as candidates.
    /// Then organise orphan_share (unknown parent, h:1, low work) which
    /// cannot extend (parent is not top candidate) and cannot reorg
    /// (cumulative work is less than the top candidate).
    #[test]
    fn test_organise_header_noop_when_conditions_not_met() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Build candidate chain: share1(h:1) -> share2(h:2)
        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.push_to_candidate_chain(&share1).unwrap();

        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(0xe9695793)
            .build();
        store.push_to_candidate_chain(&share2).unwrap();

        let top_before = store.get_top_candidate().unwrap();
        assert_eq!(top_before.hash, share2.block_hash());
        assert_eq!(top_before.height, 2);

        // orphan_share has an unknown parent so organise_header
        // returns an error for missing parent.
        let orphan_share = TestShareBlockBuilder::new().nonce(0xe9695794).build();
        let mut batch = Store::get_write_batch();
        let result = store.organise_header(&orphan_share.header, &mut batch);

        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("not found"));
        let top_after = store.get_top_candidate().unwrap();
        assert_eq!(top_after.hash, share2.block_hash());
        assert_eq!(top_after.height, 2);
    }

    #[test]
    fn test_organise_header_reorgs_when_fork_has_more_work() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // share1: candidate at h:1.
        // Store block first so reorg chain walks can find its header.
        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&share1, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();
        store.push_to_candidate_chain(&share1).unwrap();

        // share2: candidate at h:2
        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(0xe9695793)
            .build();
        store.push_to_candidate_chain(&share2).unwrap();

        // fork_share: child of share1, h:2, MORE cumulative work.
        // Store block and create Valid metadata so reorg_candidate can
        // read the metadata from committed DB state (the WriteBatch
        // inside organise_header is not yet committed when reorg runs).
        let fork_share = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .work(2)
            .nonce(0xe9695794)
            .build();
        {
            let blockhash = fork_share.block_hash();
            let share_work = fork_share.header.get_work();
            let parent_metadata = store
                .get_block_metadata(&fork_share.header.prev_share_blockhash)
                .unwrap();
            let parent_height = parent_metadata.expected_height.unwrap_or_default();
            let height = parent_height + 1;
            let chain_work = parent_metadata.chain_work + share_work;
            let mut batch = Store::get_write_batch();
            store.add_share_block(&fork_share, &mut batch).unwrap();
            store
                .set_height_to_blockhash(&blockhash, height, &mut batch)
                .unwrap();
            let metadata = BlockMetadata {
                expected_height: Some(height),
                chain_work,
                status: Status::HeaderValid,
                chain: ChainMembership::None,
            };
            store
                .update_block_metadata(&blockhash, &metadata, &mut batch)
                .unwrap();
            store.commit_batch(batch).unwrap();
        }

        // Organise candidate with fork_share header
        let mut batch = Store::get_write_batch();
        let result = store
            .organise_header(&fork_share.header, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        // Candidate chain should be reorged
        assert!(result.is_some());

        // Top candidate should be fork_share
        let top = store.get_top_candidate().unwrap();
        assert_eq!(top.hash, fork_share.block_hash());
    }

    /// A share's chain work leaves out the work of the uncles it lists: a
    /// chain is weighed by its own shares' work.
    ///
    /// Scenario: genesis -> share1(h:1) -> share2(h:2), with uncle_block
    /// (work 2) as a fork child of genesis at h:1, listed by share2.
    #[test]
    fn test_organise_header_chain_work_leaves_out_uncle_work() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.push_to_candidate_chain(&share1).unwrap();

        let uncle_block = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .work(2)
            .nonce(0xe9695799)
            .build();
        store.store_with_valid_metadata(&uncle_block);

        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .uncles(vec![uncle_block.block_hash()])
            .nonce(0xe9695793)
            .build();
        store.push_to_candidate_chain(&share2).unwrap();

        let expected_work =
            genesis.header.get_work() + share1.header.get_work() + share2.header.get_work();
        assert_eq!(
            store
                .get_block_metadata(&share2.block_hash())
                .unwrap()
                .chain_work,
            expected_work
        );
    }

    /// Fork choice leaves out uncle work: a branch with less work of its own
    /// stays behind, whatever uncles it lists.
    ///
    /// Scenario: genesis -> share1(h:1), uncle_block (work 2) as a fork
    /// child of genesis at h:1. heavy_share (work 2) extends share1 and
    /// becomes the candidate tip. light_share (work 1) also extends share1
    /// and lists uncle_block. Both branches share genesis -> share1, so they
    /// differ only at h:2, where light_share's branch has less work (1 < 2);
    /// counting its uncle would have given it more (1 + 2 > 2).
    #[test]
    fn test_organise_header_keeps_branch_with_more_own_work() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.push_to_candidate_chain(&share1).unwrap();

        let uncle_block = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .work(2)
            .nonce(0xe9695799)
            .build();
        store.store_with_valid_metadata(&uncle_block);

        let heavy_share = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .work(2)
            .nonce(0xe9695793)
            .build();
        store.push_to_candidate_chain(&heavy_share).unwrap();
        assert_eq!(
            store.get_top_candidate().unwrap().hash,
            heavy_share.block_hash()
        );

        let light_share = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .uncles(vec![uncle_block.block_hash()])
            .nonce(0xe9695794)
            .build();

        let result = store.push_to_candidate_chain(&light_share).unwrap();

        assert!(result.is_none());
        assert_eq!(
            store.get_top_candidate().unwrap().hash,
            heavy_share.block_hash()
        );
    }

    /// A private fork of light shares, each naming the public share one
    /// height below it as an uncle, passes `validate_uncles` but stays behind
    /// the public tip at every height up to the public chain's length: it
    /// holds a tenth of the public chain's own work, and naming public shares
    /// adds none. Counting uncle work, the same fork took the tip at its 31st
    /// share.
    #[test]
    fn test_light_private_fork_naming_public_shares_stays_behind() {
        use crate::pool_difficulty::MockPoolDifficulty;
        use crate::shares::chain::chain_store_handle::MockChainStoreHandle;
        use crate::shares::share_block::ShareBlock;
        use crate::shares::validation::{DefaultShareValidator, ShareValidator};
        use bitcoin::CompactTarget;
        use std::sync::Arc;

        let temp_dir = tempdir().unwrap();
        let store =
            Arc::new(Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap());
        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // The real validator, reading the real store through the handle.
        let mut handle = MockChainStoreHandle::default();
        let metadata_store = Arc::clone(&store);
        handle
            .expect_get_block_metadata_batch()
            .returning(move |hashes| metadata_store.get_block_metadata_batch(hashes));
        let header_store = Arc::clone(&store);
        handle.expect_get_share_header().returning(move |hash| {
            header_store
                .get_share_headers(&[*hash])?
                .into_iter()
                .next()
                .map(|(_, header)| header)
                .ok_or(StoreError::NotFound(hash.to_string()))
        });
        let validator = DefaultShareValidator::new(MockPoolDifficulty::default());

        let add = |share: &ShareBlock| {
            validator
                .validate_uncles(&share.header, &handle)
                .unwrap_or_else(|error| panic!("uncles refused: {error}"));
            let mut batch = Store::get_write_batch();
            store.add_share_block(share, &mut batch).unwrap();
            store.commit_batch(batch).unwrap();
            store.push_to_candidate_chain(share).unwrap();
        };

        // Public chain: 33 shares at a tenth of the default target.
        let mut public = vec![genesis.block_hash()];
        for index in 0..33u32 {
            let share = TestShareBlockBuilder::new()
                .prev_share_blockhash(public.last().unwrap().to_string())
                .bits(CompactTarget::from_consensus(0x1d58c499))
                .nonce(0x1000_0000 + index)
                .build();
            add(&share);
            public.push(share.block_hash());
        }
        let public_tip = store.get_top_candidate().unwrap();
        assert_eq!(public_tip.hash, *public.last().unwrap());
        assert_eq!(public_tip.height, 33);

        // Private fork from genesis at the default target; from height 2 each
        // share names the public share one height below it.
        let mut private = genesis.block_hash();
        for height in 1..=33u32 {
            let uncles = if height >= 2 {
                vec![public[height as usize - 1]]
            } else {
                Vec::new()
            };
            let share = TestShareBlockBuilder::new()
                .prev_share_blockhash(private.to_string())
                .uncles(uncles)
                .nonce(0x2000_0000 + height)
                .build();
            add(&share);
            private = share.block_hash();
            assert_eq!(
                store.get_top_candidate().unwrap().hash,
                public_tip.hash,
                "fork took the tip at {height}"
            );
        }
        let fork_work = store.get_block_metadata(&private).unwrap().chain_work;
        let public_work = store
            .get_block_metadata(&public_tip.hash)
            .unwrap()
            .chain_work;
        assert!(fork_work < public_work);
    }

    /// Organising a header that references uncles should record the
    /// nephew for each of those uncles in the uncles index.
    ///
    /// Scenario: genesis -> share1(h:1, confirmed) with uncle_block as
    /// a fork at h:1. share2(h:2) includes uncle_block as an uncle.
    /// After organising share2, the uncles index should list share2 as
    /// uncle_block's nephew.
    #[test]
    fn test_organise_header_marks_uncles_in_uncles_index() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // share1: child of genesis, will be confirmed at h:1
        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.push_to_confirmed_chain(&share1).unwrap();

        // uncle_block: fork child of genesis (sibling of share1)
        let uncle_block = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695799)
            .build();
        store.store_with_valid_metadata(&uncle_block);

        // uncle_block should have no nephews yet
        assert!(store.get_nephews(&uncle_block.block_hash()).is_none());

        // share2: child of share1, includes uncle_block as uncle
        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .uncles(vec![uncle_block.block_hash()])
            .nonce(0xe9695793)
            .build();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&share2, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let mut batch = Store::get_write_batch();
        store.organise_header(&share2.header, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // The nephew recorded for uncle_block should be share2
        let nephews = store.get_nephews(&uncle_block.block_hash()).unwrap();
        assert_eq!(nephews.len(), 1);
        assert_eq!(nephews[0], share2.block_hash());
    }

    /// Organising a header with multiple uncles should record the nephew
    /// for all of them in the uncles index.
    #[test]
    fn test_organise_header_marks_multiple_uncles() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.push_to_confirmed_chain(&share1).unwrap();

        // Two fork blocks at h:1
        let uncle_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695801)
            .build();
        let uncle_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695802)
            .build();
        store.store_with_valid_metadata(&uncle_a);
        store.store_with_valid_metadata(&uncle_b);

        assert!(store.get_nephews(&uncle_a.block_hash()).is_none());
        assert!(store.get_nephews(&uncle_b.block_hash()).is_none());

        // share2 includes both uncles
        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .uncles(vec![uncle_a.block_hash(), uncle_b.block_hash()])
            .nonce(0xe9695793)
            .build();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&share2, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let mut batch = Store::get_write_batch();
        store.organise_header(&share2.header, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Both uncles should list share2 as their nephew
        assert_eq!(
            store.get_nephews(&uncle_a.block_hash()),
            Some(vec![share2.block_hash()])
        );
        assert_eq!(
            store.get_nephews(&uncle_b.block_hash()),
            Some(vec![share2.block_hash()])
        );
    }

    /// After organising a header with uncles, find_uncles should no
    /// longer return those uncles.
    #[test]
    fn test_organise_header_uncles_excluded_from_find_uncles() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        // Build: genesis -> share1(h:1) -> share2(h:2) -> share3(h:3)
        // with uncle_block as fork child of share1 (at h:2)
        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.push_to_confirmed_chain(&share1).unwrap();

        // uncle_block: fork child of genesis at h:1 (sibling of share1)
        let uncle_block = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695799)
            .build();
        store.store_with_valid_metadata(&uncle_block);

        // share2 includes uncle_block; push through organise_header
        // so the uncles index is updated
        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .uncles(vec![uncle_block.block_hash()])
            .nonce(0xe9695793)
            .build();
        store.push_to_confirmed_chain(&share2).unwrap();

        let share3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share2.block_hash().to_string())
            .nonce(0xe9695794)
            .build();
        store.push_to_confirmed_chain(&share3).unwrap();

        // find_uncles should not return uncle_block since share2, an
        // ancestor of the new share, already lists it
        let uncles = store.find_uncles(&store.get_chain_tip().unwrap()).unwrap();
        assert!(
            !uncles.contains(&uncle_block.block_hash()),
            "uncle_block should be excluded after being included by share2"
        );
    }

    /// Reorg candidate when the branch point is on the confirmed chain
    /// and no candidates exist above confirmed.
    ///
    /// Scenario: genesis -> share1(h:1) -> share2(h:2), all confirmed.
    /// top_candidate == top_confirmed == share2 at h:2.
    /// Then fork_share1 (child of genesis, h:1) is organised -- it has
    /// less work than top, so it becomes HeaderValid only.
    /// Then fork_share2 (child of fork_share1, h:2, higher work) is
    /// organised -- it should reorg the candidate chain. The walk back
    /// must pass through fork_share1 (HeaderValid) and reach genesis
    /// (Confirmed) as the branch point.
    #[test]
    fn test_organise_header_reorgs_when_branch_point_is_confirmed() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Build confirmed chain: genesis -> share1(h:1) -> share2(h:2)
        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.push_to_confirmed_chain(&share1).unwrap();

        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(0xe9695793)
            .build();
        store.push_to_confirmed_chain(&share2).unwrap();

        // Verify top_candidate == top_confirmed == share2 at h:2
        let top_confirmed = store.get_top_confirmed().unwrap();
        assert_eq!(top_confirmed.hash, share2.block_hash());
        assert_eq!(top_confirmed.height, 2);

        // fork_share1: child of genesis, h:1. Less cumulative work than
        // top, so organise_header leaves it as HeaderValid.
        let fork_share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695794)
            .build();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&fork_share1, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let mut batch = Store::get_write_batch();
        let result = store
            .organise_header(&fork_share1.header, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();
        assert!(
            result.is_none(),
            "fork_share1 should not extend or reorg (less work)"
        );

        // fork_share2: child of fork_share1, h:2, with extra work so
        // its cumulative chain_work exceeds the top candidate.
        // Pre-store block and metadata so reorg_candidate can read
        // from committed DB state (the WriteBatch inside
        // organise_header is not yet committed when reorg runs).
        let fork_share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(fork_share1.block_hash().to_string())
            .work(2)
            .nonce(0xe9695795)
            .build();
        {
            let blockhash = fork_share2.block_hash();
            let share_work = fork_share2.header.get_work();
            let parent_metadata = store
                .get_block_metadata(&fork_share2.header.prev_share_blockhash)
                .unwrap();
            let parent_height = parent_metadata.expected_height.unwrap_or_default();
            let height = parent_height + 1;
            let chain_work = parent_metadata.chain_work + share_work;
            let mut batch = Store::get_write_batch();
            store.add_share_block(&fork_share2, &mut batch).unwrap();
            store
                .set_height_to_blockhash(&blockhash, height, &mut batch)
                .unwrap();
            let metadata = BlockMetadata {
                expected_height: Some(height),
                chain_work,
                status: Status::HeaderValid,
                chain: ChainMembership::None,
            };
            store
                .update_block_metadata(&blockhash, &metadata, &mut batch)
                .unwrap();
            store.commit_batch(batch).unwrap();
        }

        // This should reorg candidates, walking back through
        // fork_share1 (HeaderValid) to genesis (Confirmed).
        let mut batch = Store::get_write_batch();
        let result = store
            .organise_header(&fork_share2.header, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        assert!(
            result.is_some(),
            "fork_share2 should trigger candidate reorg"
        );
        let height = result.unwrap();
        assert_eq!(height, 2);

        // Top candidate should be fork_share2
        let top = store.get_top_candidate().unwrap();
        assert_eq!(top.hash, fork_share2.block_hash());

        // Genesis should still be confirmed, not demoted
        assert!(store.is_confirmed(&genesis.block_hash()));
        //* share1 and share2 leave the candidate index but stay on the
        //* confirmed chain, so they keep Confirmed membership.
        assert!(store.is_confirmed(&share1.block_hash()));
        assert!(store.is_confirmed(&share2.block_hash()));
        assert_eq!(
            store.get_candidate_at_height(1).unwrap(),
            fork_share1.block_hash()
        );
    }

    /// Re-organising a header that is already confirmed must not
    /// overwrite its Confirmed status.
    ///
    /// Scenario: genesis -> share1(h:1, confirmed). Then call
    /// organise_header for share1 again (as happens when synced
    /// headers from a peer include a block we already confirmed).
    /// share1 must remain Confirmed.
    #[test]
    fn test_organise_header_preserves_confirmed_status() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.push_to_confirmed_chain(&share1).unwrap();

        assert!(store.is_confirmed(&share1.block_hash()));
        let metadata_before = store.get_block_metadata(&share1.block_hash()).unwrap();
        assert_eq!(metadata_before.chain, ChainMembership::Confirmed);

        // Re-organise the already-confirmed header, simulating what
        // happens when synced headers from a peer include share1.
        let mut batch = Store::get_write_batch();
        let result = store.organise_header(&share1.header, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Candidate chain must not change
        assert!(result.is_none());

        // share1 must still be Confirmed, not downgraded
        let metadata_after = store.get_block_metadata(&share1.block_hash()).unwrap();
        assert_eq!(
            metadata_after.chain,
            ChainMembership::Confirmed,
            "organise_header must not overwrite Confirmed chain membership"
        );
        assert!(store.is_confirmed(&share1.block_hash()));
    }

    /// Re-organising a confirmed block must not make it selectable
    /// as an uncle by find_uncles.
    ///
    /// Scenario: genesis -> share1(h:1) -> share2(h:2), both confirmed.
    /// Re-organise share1 (simulating sync). Then find_uncles must not
    /// return share1.
    #[test]
    fn test_organise_header_confirmed_block_not_selected_as_uncle() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.push_to_confirmed_chain(&share1).unwrap();

        let share2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share1.block_hash().to_string())
            .nonce(0xe9695793)
            .build();
        store.push_to_confirmed_chain(&share2).unwrap();

        assert!(store.is_confirmed(&share1.block_hash()));
        assert!(store.is_confirmed(&share2.block_hash()));

        // Re-organise share1 as if received during sync
        let mut batch = Store::get_write_batch();
        store.organise_header(&share1.header, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // share1 must still be confirmed
        assert!(
            store.is_confirmed(&share1.block_hash()),
            "share1 must remain confirmed after re-organise"
        );

        // find_uncles must not return share1
        let uncles = store.find_uncles(&store.get_chain_tip().unwrap()).unwrap();
        assert!(
            !uncles.contains(&share1.block_hash()),
            "confirmed share1 must not appear as uncle after re-organise"
        );
    }

    /// When a block has metadata but no height index entry,
    /// organise_header should repair the height index so that
    /// get_candidate_blocks_missing_data can find it.
    #[test]
    fn test_organise_header_repairs_missing_height_index() {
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

        // Simulate a previous partial sync: create metadata and header
        // but do NOT call set_height_to_blockhash, so the height index
        // is missing.
        let share_work = share.header.get_work();
        let genesis_metadata = store.get_block_metadata(&genesis.block_hash()).unwrap();
        let chain_work = genesis_metadata.chain_work + share_work;
        let metadata = BlockMetadata {
            expected_height: Some(1),
            chain_work,
            status: Status::HeaderValid,
            chain: ChainMembership::None,
        };
        let mut batch = Store::get_write_batch();
        store.add_share_header(&share.header, &mut batch).unwrap();
        store
            .update_block_metadata(&share.block_hash(), &metadata, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        // Height index should be empty at height 1 for this block
        let hashes_before = store.get_blockhashes_for_height(1);
        assert!(
            !hashes_before.contains(&share.block_hash()),
            "height index should not contain the share before repair"
        );

        // organise_header should repair the missing height index entry
        let mut batch = Store::get_write_batch();
        store.organise_header(&share.header, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // Height index should now contain the share at height 1
        let hashes_after = store.get_blockhashes_for_height(1);
        assert!(
            hashes_after.contains(&share.block_hash()),
            "height index should contain the share after repair"
        );
    }

    /// When a block already has metadata AND a height index entry,
    /// organise_header should not duplicate the entry.
    #[test]
    fn test_organise_header_does_not_duplicate_height_index() {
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

        // First organise creates metadata and height index
        let mut batch = Store::get_write_batch();
        store.organise_header(&share.header, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let hashes_after_first = store.get_blockhashes_for_height(1);
        let count_before = hashes_after_first
            .iter()
            .filter(|h| **h == share.block_hash())
            .count();
        assert_eq!(count_before, 1);

        // Second organise should not add a duplicate height entry
        let mut batch = Store::get_write_batch();
        store.organise_header(&share.header, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let hashes_after_second = store.get_blockhashes_for_height(1);
        let count_after = hashes_after_second
            .iter()
            .filter(|h| **h == share.block_hash())
            .count();
        assert_eq!(
            count_after, 1,
            "height index should contain exactly one entry, not duplicated"
        );
    }

    /// When a block has metadata with expected_height=None,
    /// repair_height_index_if_needed should be a no-op.
    #[test]
    fn test_organise_header_skips_repair_when_height_is_none() {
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

        // Create metadata with expected_height=None
        let metadata = BlockMetadata {
            expected_height: None,
            chain_work: share.header.get_work(),
            status: Status::HeaderValid,
            chain: ChainMembership::None,
        };
        let mut batch = Store::get_write_batch();
        store.add_share_header(&share.header, &mut batch).unwrap();
        store
            .update_block_metadata(&share.block_hash(), &metadata, &mut batch)
            .unwrap();
        store.commit_batch(batch).unwrap();

        // organise_header should not panic or error
        let mut batch = Store::get_write_batch();
        let result = store.organise_header(&share.header, &mut batch);
        store.commit_batch(batch).unwrap();
        assert!(result.is_ok());
    }

    /// A reorg whose branch descends through an Invalid block must be refused,
    /// so the Invalid block is never re-admitted to the candidate chain.
    ///
    /// Layout: genesis(confirmed) -> share_s(candidate h1) is the valid chain.
    /// share_a(h1, Invalid, detached) is a sibling; share_b(h2) is share_a's
    /// heavier child. Organising share_b's header makes should_reorg_candidate
    /// fire (share_b outweighs share_s), but the branch share_b -> share_a ->
    /// genesis passes through Invalid share_a, so the reorg is refused.
    ///
    /// Fail-first: before the fix, reorg_candidate re-wrote share_a (and
    /// share_b) as candidates because get_branch_to_chain walks straight through
    /// a detached Invalid block.
    #[test]
    fn test_organise_header_refuses_reorg_through_invalid_block() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // share_s: valid candidate chain at h1.
        let share_s = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.push_to_candidate_chain(&share_s).unwrap();

        // share_a: sibling of share_s at h1, Invalid and detached (chain = None).
        let share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695793)
            .build();
        let genesis_meta = store.get_block_metadata(&genesis.block_hash()).unwrap();
        let a_work = genesis_meta.chain_work + share_a.header.get_work();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&share_a, &mut batch).unwrap();
        store
            .set_height_to_blockhash(&share_a.block_hash(), 1, &mut batch)
            .unwrap();
        store
            .update_block_metadata(
                &share_a.block_hash(),
                &BlockMetadata {
                    expected_height: Some(1),
                    chain_work: a_work,
                    status: Status::Invalid,
                    chain: ChainMembership::None,
                },
                &mut batch,
            )
            .unwrap();
        store.commit_batch(batch).unwrap();

        // share_b: child of share_a at h2 with more cumulative work than
        // share_s, so it triggers a reorg. Stored HeaderValid and detached.
        let share_b = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_a.block_hash().to_string())
            .work(2)
            .nonce(0xe9695794)
            .build();
        let b_work = a_work + share_b.header.get_work();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&share_b, &mut batch).unwrap();
        store
            .set_height_to_blockhash(&share_b.block_hash(), 2, &mut batch)
            .unwrap();
        store
            .update_block_metadata(
                &share_b.block_hash(),
                &BlockMetadata {
                    expected_height: Some(2),
                    chain_work: b_work,
                    status: Status::HeaderValid,
                    chain: ChainMembership::None,
                },
                &mut batch,
            )
            .unwrap();
        store.commit_batch(batch).unwrap();

        // Organise share_b's header: the reorg must be refused.
        let mut batch = Store::get_write_batch();
        let result = store.organise_header(&share_b.header, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        assert!(
            result.is_none(),
            "reorg through Invalid share_a must be refused"
        );

        // share_a stays Invalid and off the candidate chain; share_b is not admitted.
        let a_meta = store.get_block_metadata(&share_a.block_hash()).unwrap();
        assert_eq!(a_meta.status, Status::Invalid);
        assert_ne!(a_meta.chain, ChainMembership::Candidate);
        assert_ne!(
            store
                .get_block_metadata(&share_b.block_hash())
                .unwrap()
                .chain,
            ChainMembership::Candidate
        );

        // Candidate tip is unchanged (still share_s at h1).
        assert_eq!(
            store.get_top_candidate().unwrap().hash,
            share_s.block_hash()
        );
    }

    /// An Invalid block re-gossiped as a header must not re-enter the candidate
    /// chain via the extend path.
    ///
    /// Layout: genesis(confirmed) -> share_p(candidate h1). share_a(h2) is
    /// share_p's child that was invalidated and detached. Re-organising
    /// share_a's header would otherwise extend the candidate chain (its parent
    /// share_p is the top candidate); the Invalid-status guard refuses it.
    ///
    /// Fail-first: before the fix the guard only checked Confirmed, so
    /// should_extend_candidates re-admitted share_a.
    #[test]
    fn test_organise_header_refuses_extend_of_invalid_block() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        // share_p: candidate tip at h1.
        let share_p = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        store.push_to_candidate_chain(&share_p).unwrap();

        // share_a: child of share_p at h2, invalidated and detached, but heavier
        // than share_p so it would extend the candidate chain without the guard.
        let share_a = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_p.block_hash().to_string())
            .work(2)
            .nonce(0xe9695793)
            .build();
        let p_meta = store.get_block_metadata(&share_p.block_hash()).unwrap();
        let a_work = p_meta.chain_work + share_a.header.get_work();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&share_a, &mut batch).unwrap();
        store
            .set_height_to_blockhash(&share_a.block_hash(), 2, &mut batch)
            .unwrap();
        store
            .update_block_metadata(
                &share_a.block_hash(),
                &BlockMetadata {
                    expected_height: Some(2),
                    chain_work: a_work,
                    status: Status::Invalid,
                    chain: ChainMembership::None,
                },
                &mut batch,
            )
            .unwrap();
        store.commit_batch(batch).unwrap();

        let mut batch = Store::get_write_batch();
        let result = store.organise_header(&share_a.header, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        assert!(
            result.is_none(),
            "extending with Invalid share_a must be refused"
        );
        let a_meta = store.get_block_metadata(&share_a.block_hash()).unwrap();
        assert_eq!(a_meta.status, Status::Invalid);
        assert_ne!(a_meta.chain, ChainMembership::Candidate);
        // Candidate tip unchanged (still share_p at h1).
        assert_eq!(
            store.get_top_candidate().unwrap().hash,
            share_p.block_hash()
        );
    }

    /// Header sync serves headers by height, so two equal-work branches from
    /// genesis arrive interleaved and the candidate chain flips between them.
    /// The candidate index must still hold one linked branch, and exactly its
    /// blocks may carry Candidate membership.
    ///
    /// Branches R and F are children of genesis, every share with equal
    /// work, organised in the order seen on testnet5:
    /// R1, F1, F2, R2, R3, F3, F4, R4, R5. R5 has the most work, so the
    /// candidate chain must end as R1..R5.
    ///
    /// Fail-first: a reorg whose walk reaches the confirmed chain left the
    /// displaced candidates marked Candidate. A later walk stopped at such a
    /// stale block mid-chain and replaced only the heights above it, leaving
    /// F1, F2 below R3 in the index.
    #[test]
    fn test_organise_header_interleaved_branches_keep_candidate_index_linked() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share_r1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695a01)
            .build();
        let share_r2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_r1.block_hash().to_string())
            .nonce(0xe9695a02)
            .build();
        let share_r3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_r2.block_hash().to_string())
            .nonce(0xe9695a03)
            .build();
        let share_r4 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_r3.block_hash().to_string())
            .nonce(0xe9695a04)
            .build();
        let share_r5 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_r4.block_hash().to_string())
            .nonce(0xe9695a05)
            .build();
        let share_f1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695b01)
            .build();
        let share_f2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_f1.block_hash().to_string())
            .nonce(0xe9695b02)
            .build();
        let share_f3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_f2.block_hash().to_string())
            .nonce(0xe9695b03)
            .build();
        let share_f4 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_f3.block_hash().to_string())
            .nonce(0xe9695b04)
            .build();

        //* R1 bootstraps the candidate chain; F2 then outweighs it and its
        //* walk reaches confirmed genesis.
        store.push_to_candidate_chain(&share_r1).unwrap();
        store.push_to_candidate_chain(&share_f1).unwrap();
        store.push_to_candidate_chain(&share_f2).unwrap();
        //* R3 takes the chain back, F4 again from genesis, then R5.
        store.push_to_candidate_chain(&share_r2).unwrap();
        store.push_to_candidate_chain(&share_r3).unwrap();
        store.push_to_candidate_chain(&share_f3).unwrap();
        store.push_to_candidate_chain(&share_f4).unwrap();
        store.push_to_candidate_chain(&share_r4).unwrap();
        store.push_to_candidate_chain(&share_r5).unwrap();

        //* The index holds R1..R5, so each candidate's parent is the one below.
        assert_eq!(store.get_top_candidate_height().unwrap(), 5);
        assert_eq!(
            store.get_candidate_at_height(1).unwrap(),
            share_r1.block_hash()
        );
        assert_eq!(
            store.get_candidate_at_height(2).unwrap(),
            share_r2.block_hash()
        );
        assert_eq!(
            store.get_candidate_at_height(3).unwrap(),
            share_r3.block_hash()
        );
        assert_eq!(
            store.get_candidate_at_height(4).unwrap(),
            share_r4.block_hash()
        );
        assert_eq!(
            store.get_candidate_at_height(5).unwrap(),
            share_r5.block_hash()
        );

        //* Only the index entries carry Candidate membership.
        assert!(store.is_candidate(&share_r1.block_hash()));
        assert!(store.is_candidate(&share_r5.block_hash()));
        assert!(!store.is_candidate(&share_f1.block_hash()));
        assert!(!store.is_candidate(&share_f2.block_hash()));
        assert!(!store.is_candidate(&share_f3.block_hash()));
        assert!(!store.is_candidate(&share_f4.block_hash()));
    }

    /// A short fork at the tip resolved after its fork point was confirmed,
    /// then reversed. The confirmed winner must keep Confirmed membership and
    /// the candidate index must stay linked.
    ///
    /// Layout: genesis -> C (confirmed h:1). Branch A: A1 (h:2), A2 (h:3) on
    /// the candidate chain, ahead of confirmed. Branch B: B1, B2, B3 from C;
    /// B3 outweighs A2, its walk reaches confirmed C, and B is then promoted.
    /// A3 (heavy) then outweighs B3, and A4 lets the confirmed chain follow.
    ///
    /// Fail-first: B's reorg left A1, A2 marked Candidate. A3's walk stopped
    /// at A2, so the candidate reorg replaced only h:3 and up and set B2, B3
    /// to chain None while they were still on the confirmed chain.
    #[test]
    fn test_organise_header_fork_reversal_keeps_confirmed_membership() {
        let temp_dir = tempdir().unwrap();
        let store = Store::new(temp_dir.path().to_str().unwrap().to_string(), false).unwrap();

        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let mut batch = Store::get_write_batch();
        store.setup_genesis(&genesis, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();

        let share_c = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695c01)
            .build();
        store.push_to_confirmed_chain(&share_c).unwrap();

        let share_a1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_c.block_hash().to_string())
            .nonce(0xe9695c11)
            .build();
        let share_a2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_a1.block_hash().to_string())
            .nonce(0xe9695c12)
            .build();
        let share_a3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_a2.block_hash().to_string())
            .work(2)
            .nonce(0xe9695c13)
            .build();
        let share_a4 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_a3.block_hash().to_string())
            .nonce(0xe9695c14)
            .build();
        let share_b1 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_c.block_hash().to_string())
            .nonce(0xe9695c21)
            .build();
        let share_b2 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_b1.block_hash().to_string())
            .nonce(0xe9695c22)
            .build();
        let share_b3 = TestShareBlockBuilder::new()
            .prev_share_blockhash(share_b2.block_hash().to_string())
            .nonce(0xe9695c23)
            .build();

        //* A runs ahead of confirmed C on the candidate chain.
        store.push_to_candidate_chain(&share_a1).unwrap();
        store.push_to_candidate_chain(&share_a2).unwrap();

        //* B3 outweighs A2; its walk passes B2, B1 and stops at confirmed C.
        store.push_to_candidate_chain(&share_b1).unwrap();
        store.push_to_candidate_chain(&share_b2).unwrap();
        store.push_to_candidate_chain(&share_b3).unwrap();
        assert_eq!(
            store.get_candidate_at_height(2).unwrap(),
            share_b1.block_hash()
        );
        assert_eq!(
            store.get_candidate_at_height(4).unwrap(),
            share_b3.block_hash()
        );
        assert!(!store.is_candidate(&share_a1.block_hash()));
        assert!(!store.is_candidate(&share_a2.block_hash()));

        //* Promote B: store bodies, mark validated, organise the block.
        let mut batch = Store::get_write_batch();
        store.add_share_block(&share_b1, &mut batch).unwrap();
        store.add_share_block(&share_b2, &mut batch).unwrap();
        store.add_share_block(&share_b3, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();
        store.mark_candidate_chain_block_valid();
        let mut batch = Store::get_write_batch();
        assert_eq!(store.organise_block(&mut batch).unwrap(), Some(4));
        store.commit_batch(batch).unwrap();

        //* A3 outweighs B3: the candidate chain goes back to A from C.
        store.push_to_candidate_chain(&share_a3).unwrap();

        //* B is still the confirmed chain, so it keeps Confirmed membership.
        assert!(store.is_confirmed(&share_b1.block_hash()));
        assert!(store.is_confirmed(&share_b2.block_hash()));
        assert!(store.is_confirmed(&share_b3.block_hash()));
        //* The candidate index holds A1..A3 above C, linked.
        assert_eq!(
            store.get_candidate_at_height(2).unwrap(),
            share_a1.block_hash()
        );
        assert_eq!(
            store.get_candidate_at_height(3).unwrap(),
            share_a2.block_hash()
        );
        assert_eq!(
            store.get_candidate_at_height(4).unwrap(),
            share_a3.block_hash()
        );
        assert!(store.is_candidate(&share_a1.block_hash()));
        assert!(store.is_candidate(&share_a3.block_hash()));

        //* A4 takes the candidate tip above the confirmed height, so the
        //* confirmed chain reorgs from C to A.
        store.push_to_candidate_chain(&share_a4).unwrap();
        let mut batch = Store::get_write_batch();
        store.add_share_block(&share_a1, &mut batch).unwrap();
        store.add_share_block(&share_a2, &mut batch).unwrap();
        store.add_share_block(&share_a3, &mut batch).unwrap();
        store.add_share_block(&share_a4, &mut batch).unwrap();
        store.commit_batch(batch).unwrap();
        store.mark_candidate_chain_block_valid();
        let mut batch = Store::get_write_batch();
        assert_eq!(store.organise_block(&mut batch).unwrap(), Some(5));
        store.commit_batch(batch).unwrap();

        assert_eq!(
            store.get_confirmed_at_height(2).unwrap(),
            share_a1.block_hash()
        );
        assert_eq!(
            store.get_confirmed_at_height(5).unwrap(),
            share_a4.block_hash()
        );
        assert!(!store.is_confirmed(&share_b1.block_hash()));
        assert!(!store.is_confirmed(&share_b3.block_hash()));
        assert!(!store.is_candidate(&share_b3.block_hash()));
    }
}
