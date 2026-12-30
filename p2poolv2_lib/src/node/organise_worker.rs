// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Organisation worker that updates candidate and confirmed indexes.
//!
//! Receives OrganiseEvent values and triggers atomic organisation of the
//! candidate/confirmed indexes in the chain store. Runs in a dedicated
//! tokio task, decoupled from share producers (emission worker, peer
//! handler, future validation worker).
//!
//! After promoting a block to confirmed, updates the PplnsWindow cache.

#[cfg(test)]
#[mockall_double::double]
use crate::accounting::payout::sharechain_pplns::PplnsWindow;
#[cfg(not(test))]
use crate::accounting::payout::sharechain_pplns::PplnsWindow;
use crate::accounting::stats::metrics::MetricsHandle;
use crate::monitoring_events::{MonitoringEvent, MonitoringEventSender};
use crate::node::validation_worker::{ValidationEvent, ValidationSender};
#[cfg(test)]
#[mockall_double::double]
use crate::shares::chain::chain_store_handle::ChainStoreHandle;
#[cfg(not(test))]
use crate::shares::chain::chain_store_handle::ChainStoreHandle;
use crate::shares::share_block::{ShareBlock, ShareHeader};
use crate::shares::validation::FailureKind;
use crate::shares::validation::ShareValidator;
use crate::shares::validation::check_pplns_zone;
use crate::store::block_tx_metadata::{ChainMembership, Status};
use crate::store::dag_store::ShareInfo;
use crate::store::writer::StoreError;
use crate::stratum::work::notify::{NotifyCmd, NotifySender};
use bitcoin::BlockHash;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Notify, mpsc};
use tracing::{debug, error, info, warn};

/// Channel capacity for shares pending organisation.
///
/// Both this and `PENDING_BLOCKS_CAPACITY` hold whole `ShareBlock`s, which
/// `handle_share_block` bounds at `BLOCK_TXS_SIZE_LIMIT` (200 KB) each, so the
/// capacities set the worst-case memory of the organise path. They are kept
/// small deliberately: this channel is pure backpressure between the parallel
/// validation tasks and the serial organise worker, so a deeper queue buys no
/// throughput -- the organise worker is the bottleneck either way -- and only
/// adds latency between a block's two `check_pplns_zone` reads, which is the
/// window in which its validation tier can flip (see the PPLNS zone tiering
/// notes in docs/architecture/share-processing-pipeline.md).
const ORGANISE_CHANNEL_CAPACITY: usize = 512;

/// Bound retries and side branches to two channels of out-of-order
/// arrivals. A waiting candidate remains in the store and uses no slot.
const PENDING_BLOCKS_CAPACITY: usize = 2 * ORGANISE_CHANNEL_CAPACITY;

/// Upper bound on how many stranded blocks the startup re-validation seed
/// emits at once.
///
/// Kept below `PENDING_BLOCKS_CAPACITY` so the seed alone cannot overflow the
/// pending buffer. Each full window triggers the next one when its last
/// block becomes valid.
const REVALIDATION_WINDOW: usize = 512;

/// Events for the organise worker.
// Block dominates the traffic and InvalidBlock is rare, so allow variant.
#[allow(clippy::large_enum_variant)]
pub enum OrganiseEvent {
    /// Promote candidates to confirmed after a block is validated.
    Block {
        /// The validated block.
        share_block: ShareBlock,
        /// Whether stage 1 ran full content validation (`validate_share_block`)
        /// rather than the below-zone `validate_below_pplns_depth`.
        ///
        /// The two stages read `check_pplns_zone` independently, and the
        /// candidate tip can shorten between them, so the organise worker
        /// cannot re-derive which checks actually ran. See
        /// `validate_mark_promote`.
        content_validated: bool,
    },
    /// Mark a block that failed pre-context validation Invalid.
    ///
    /// The validation worker detects these failures but does not mutate chain
    /// state, so it reports the verdict here.
    InvalidBlock(BlockHash),
}

/// Signal from header sync that the candidate chain changed.
///
/// A header-only reorg can move the candidate chain onto a branch whose blocks
/// are already BlockValid. No block event follows for those blocks, so the
/// organise worker must catch the confirmed chain up when told.
///
/// A `Notify` rather than an event on the organise channel: `notify_one`
/// never blocks the response worker that calls it, and a signal sent while
/// the worker is busy is kept as one stored permit, so it is never lost and
/// repeated changes collapse into one confirmation pass. An event could be
/// dropped by `try_send` on a full channel, and a full channel can hold only
/// events that never run `organise_block` (duplicates of BlockValid blocks).
pub type CandidateChangedSignal = Arc<Notify>;

/// Create the candidate changed signal shared by header sync and the organise
/// worker.
pub fn create_candidate_changed_signal() -> CandidateChangedSignal {
    Arc::new(Notify::new())
}

/// What woke the organise worker.
///
/// one value is alive at a time and Event is the common case, so
/// boxing it would only add an allocation per event
#[allow(clippy::large_enum_variant)]
enum OrganiseWakeup {
    /// An event from the organise channel.
    Event(OrganiseEvent),
    /// Header sync changed the candidate chain.
    CandidateChanged,
}

/// Sender half of the organise channel.
pub type OrganiseSender = mpsc::Sender<OrganiseEvent>;
/// Receiver half of the organise channel.
pub type OrganiseReceiver = mpsc::Receiver<OrganiseEvent>;

/// Create an organise channel with bounded capacity.
pub fn create_organise_channel() -> (OrganiseSender, OrganiseReceiver) {
    mpsc::channel(ORGANISE_CHANNEL_CAPACITY)
}

/// A block waiting for its parent, with the validation tier stage 1 gave it.
struct BufferedBlock {
    /// Carried rather than recomputed: `buffer_block` compares it against every
    /// entry already at the height
    block_hash: BlockHash,
    share_block: ShareBlock,
    content_validated: bool,
}

/// Count dropped arrivals per worker. The same stored block can be retried
/// many times while the buffer is full.
#[derive(Default)]
struct PendingDrops {
    last_report: Option<Instant>,
    unreported: u64,
}

impl PendingDrops {
    /// Report the first drop immediately and subsequent totals at most once
    /// per minute. Count the arrival that triggers each report.
    fn record(&mut self, now: Instant) -> Option<u64> {
        self.unreported = self.unreported.saturating_add(1);
        if self
            .last_report
            .is_some_and(|last| now.duration_since(last) < Duration::from_secs(60))
        {
            return None;
        }
        self.last_report = Some(now);
        Some(std::mem::take(&mut self.unreported))
    }
}

/// Fatal error from the organise worker.
///
/// Returned when the worker encounters an unrecoverable failure,
/// indicating the node should shut down.
#[derive(Debug)]
pub struct OrganiseError {
    message: String,
}

impl fmt::Display for OrganiseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OrganiseError: {}", self.message)
    }
}

impl std::error::Error for OrganiseError {}

/// Worker that triggers organisation of headers and blocks.
///
/// Receives `OrganiseEvent` values that have already been stored in the
/// chain and triggers atomic updates to the candidate/confirmed indexes
/// via `ChainStoreHandle`. After promoting a block, updates the shared
/// PplnsWindow cache.
pub struct OrganiseWorker {
    organise_rx: OrganiseReceiver,
    /// Re-drives validation of a stranded parent (a block whose body is stored
    /// but which never became `BlockValid`) when a descendant arrives on top of
    /// it. Best-effort via `try_send`, so a full channel defers the nudge to the
    /// next arrival rather than blocking the worker.
    validation_tx: ValidationSender,
    chain_store_handle: ChainStoreHandle,
    monitoring_event_sender: MonitoringEventSender,
    notify_tx: NotifySender,
    pplns_window: Arc<RwLock<PplnsWindow>>,
    share_validator: Arc<dyn ShareValidator + Send + Sync>,
    metrics: MetricsHandle,
    /// Set by header sync when the candidate chain changes; see
    /// `CandidateChangedSignal`.
    candidate_changed: CandidateChangedSignal,
    /// The mining base miners were last sent new work for; see
    /// `notify_if_mining_base_moved`.
    last_notified_mining_base: Option<BlockHash>,
    pending_drops: PendingDrops,
    /// Highest waiting candidate. The bodies stay in the store. A single
    /// height is eligible for revalidation at a time, even under backpressure.
    deferred_through: u32,
    next_deferred: Option<u32>,
    /// Side branches and transient retries keyed by the parent's expected
    /// height. Only the candidate chain can be recovered by height alone.
    pending_blocks: BTreeMap<u32, Vec<BufferedBlock>>,
    /// The last block queued when startup validation hit a limit. Once
    /// this block is valid, all its ancestors have passed the parent gate.
    revalidate_after: Option<BlockHash>,
}

/// Validation state of a block's parent, deciding how the block is handled.
///
/// Chain-context validation runs only when the parent is `Valid`; until then
/// the block is deferred. This keeps the `BlockValid` chain transitive from the
/// confirmed tip up, and guarantees that once we do validate, every dependency
/// is present in the store.
enum ParentState {
    /// Parent is `BlockValid` or on the confirmed chain. Carries its height.
    Valid(u32),
    /// Parent is `HeaderValid` and its body is stored, yet it never became
    /// `BlockValid` -- stranded (its validation event was lost on restart, or
    /// dropped). Re-drive its validation, then defer this block behind it.
    /// Carries the parent height used as the buffer key.
    Stranded(u32),
    /// Parent is only `HeaderValid` without its body yet, or `Pending`; defer
    /// the block and wait for the fetcher / the parent's own validation.
    /// Carries the parent height used as the buffer key.
    Pending(u32),
    /// Parent is `Invalid`; the block is invalid by descent.
    Invalid,
    /// Parent metadata is missing or has no height. This is an anomaly (the
    /// block receiver admits a block only after its parent is `HeaderValid`),
    /// so the block is dropped and left for re-delivery.
    Unknown,
}

/// An arrival may nudge a stranded parent. A drain can run at the same
/// height after every event, including the event the nudge just produced.
enum BlockOrigin {
    Arrival,
    Drain,
}

/// Outcome of processing one share block through organise.
enum ProcessOutcome {
    /// The block became `BlockValid` or was promoted. Carries the block's own
    /// height, from which dependent buffered blocks are drained.
    Advanced(u32),
    /// The block was deferred (parent not yet validated).
    Buffered,
    /// The block was dropped (invalid-by-descent or unknown parent).
    Dropped,
    /// The block failed chain-context validation and was marked Invalid, which
    /// reorged the candidate chain -- rebuilding it from the invalid block's
    /// parent onto the best surviving branch (a sibling if one remains, else the
    /// parent itself). Confirmation should try to advance onto the rebuilt chain.
    Invalidated,
    /// Validated with a valid parent but did not advance: an unexpected
    /// Recoverable error, or a failed BlockValid mark or promote.
    NotAdvanced,
}

impl OrganiseWorker {
    /// Creates a new organise worker.
    #[allow(clippy::too_many_arguments)] // wiring constructor: each parameter is a distinct collaborator, a params struct would only move the list
    pub fn new(
        organise_rx: OrganiseReceiver,
        validation_tx: ValidationSender,
        chain_store_handle: ChainStoreHandle,
        monitoring_event_sender: MonitoringEventSender,
        notify_tx: NotifySender,
        metrics: MetricsHandle,
        pplns_window: Arc<RwLock<PplnsWindow>>,
        share_validator: Arc<dyn ShareValidator + Send + Sync>,
        candidate_changed: CandidateChangedSignal,
    ) -> Self {
        Self {
            organise_rx,
            validation_tx,
            chain_store_handle,
            monitoring_event_sender,
            notify_tx,
            pplns_window,
            pending_drops: PendingDrops::default(),
            deferred_through: 0,
            next_deferred: None,
            share_validator,
            metrics,
            candidate_changed,
            last_notified_mining_base: None,
            pending_blocks: BTreeMap::new(),
            revalidate_after: None,
        }
    }

    /// Runs the organise worker until the channel closes or a fatal error occurs.
    ///
    /// Before the first event it re-drives stranded blocks and runs one
    /// confirmation pass: a restart between `mark_block_valid` and
    /// `promote_block` leaves a BlockValid candidate unconfirmed, and nothing
    /// else retries it, as validation and organise both skip BlockValid
    /// blocks.
    ///
    /// After that it handles organise channel events and candidate changed
    /// signals as they come (`next_wakeup`).
    ///
    /// Report remaining buffer drops on clean shutdown.
    /// Returns `Ok(())` on clean shutdown (channel closed).
    /// Returns `Err(OrganiseError)` on fatal failure (store writer dead).
    pub async fn run(mut self) -> Result<(), OrganiseError> {
        info!("Organise worker started");

        // Make sure pplns window is warmed up with current chain state in store
        self.update_pplns_window();

        // Resume any blocks stranded across a restart (body stored, still only
        // HeaderValid): nothing has arrived on top to trigger the inline
        // re-drive yet, so seed the cascade from the confirmed tip.
        self.seed_revalidation()?;

        // Confirm BlockValid candidates whose promotion a restart cut short.
        self.advance_confirmed_and_drain().await?;
        self.notify_if_mining_base_moved().await;

        while let Some(wakeup) = self.next_wakeup().await? {
            match wakeup {
                OrganiseWakeup::Event(OrganiseEvent::Block {
                    share_block,
                    content_validated,
                }) => {
                    self.handle_organise_block_event(share_block, content_validated)
                        .await?;
                }
                OrganiseWakeup::Event(OrganiseEvent::InvalidBlock(blockhash)) => {
                    self.handle_invalid_block_event(blockhash).await?;
                }
                OrganiseWakeup::CandidateChanged => {
                    self.restart_deferred()?;
                    self.advance_confirmed_and_drain().await?;
                }
            }
            self.notify_if_mining_base_moved().await;
        }
        if self.pending_drops.unreported > 0 {
            warn!(
                dropped_since_last_report = self.pending_drops.unreported,
                "Additional pending block drops before shutdown"
            );
        }
        info!("Organise worker stopped - channel closed");
        Ok(())
    }

    /// Wait for the next thing to handle: a candidate changed signal or an
    /// organise channel event. `None` once the channel closes.
    ///
    /// A pending candidate changed signal is taken first, so confirmation
    /// catches up before the events queued behind it. It holds one stored
    /// permit at most, so it cannot starve the channel.
    ///
    /// Reserve a validation slot alongside the receive. Waiting for a slot
    /// alone would deadlock when validation is waiting on this worker.
    async fn next_wakeup(&mut self) -> Result<Option<OrganiseWakeup>, OrganiseError> {
        loop {
            tokio::select! {
                biased;
                () = self.candidate_changed.notified() => return Ok(Some(OrganiseWakeup::CandidateChanged)),
                permit = self.validation_tx.reserve(), if self.next_deferred.is_some() => {
                    if let (Some(height), Ok(permit)) = (self.next_deferred.take(), permit)
                        && let Some(blockhash) = self.stored_candidate(height).map_err(|error| OrganiseError {
                            message: format!("Failed to read deferred candidate at {height}: {error}"),
                        })?
                    {
                        permit.send(ValidationEvent::ValidateBlockHash(blockhash));
                    }
                }
                event = self.organise_rx.recv() => return Ok(event.map(OrganiseWakeup::Event)),
            }
        }
    }

    /// Handle a single share block: gate it on its parent, then follow up.
    ///
    /// A fresh event for a block that is already BlockValid is dropped: it is
    /// a copy queued while an earlier one was still HeaderValid, and that copy
    /// has been organised. The check lives here rather than in
    /// `process_share_block`, which the drain shares, because a block marked
    /// BlockValid whose promotion then failed is re-buffered and must still be
    /// retried by the drain.
    ///
    /// A block that advances (becomes BlockValid or is promoted) drains its
    /// dependents. A buffered block opportunistically tries to advance the
    /// confirmed chain from the candidate chain (which may have reorged). Only
    /// `StoreError::ChannelClosed` (and, in Phase 2, a store error during
    /// validation) is propagated as a fatal `OrganiseError`.
    async fn handle_organise_block_event(
        &mut self,
        share_block: ShareBlock,
        content_validated: bool,
    ) -> Result<(), OrganiseError> {
        let blockhash = share_block.block_hash();
        if self
            .chain_store_handle
            .has_status(&blockhash, Status::BlockValid)
        {
            debug!("Block {blockhash} is already BlockValid, skipping duplicate organise event");
            return Ok(());
        }
        match self
            .process_share_block(share_block, content_validated)
            .await?
        {
            ProcessOutcome::Advanced(height) => {
                self.drain_pending_blocks(height).await?;
            }
            ProcessOutcome::Buffered | ProcessOutcome::Invalidated => {
                // The candidate and confirmed chains advance on different events:
                // Header events reorg the candidate chain (organise_header)
                // without touching confirmed. Buffered: a Header event may have
                // reorged the candidate onto an already-BlockValid fork since the
                // last organise_block. Invalidated: mark_invalid just rebuilt the
                // candidate chain from the invalid block's parent (best surviving
                // branch). Either way, catch the confirmed chain up.
                self.advance_confirmed_and_drain().await?;
            }
            ProcessOutcome::Dropped | ProcessOutcome::NotAdvanced => {}
        }
        Ok(())
    }

    /// Mark a block that failed pre-context validation Invalid, then catch the
    /// confirmed chain up.
    ///
    /// Without this the block keeps its `HeaderValid` status on the candidate
    /// chain, and `contiguous_candidates_with_block_data` stops there, so
    /// confirmation stalls at that height until some branch out-works it.
    /// Marking it Invalid rebuilds the candidate chain from its parent onto the
    /// best surviving branch, the same follow-up a chain-context Consensus
    /// failure needs.
    ///
    /// When the mark fails nothing was committed, so there is no rebuilt chain
    /// to advance onto and the follow-up is skipped. Only the hash arrives here,
    /// so the block cannot be re-buffered for a local retry: the retry is a peer
    /// re-delivering it, which re-runs validation and reports the verdict again.
    async fn handle_invalid_block_event(
        &mut self,
        blockhash: BlockHash,
    ) -> Result<(), OrganiseError> {
        if let Err(mark_error) = self.chain_store_handle.mark_invalid(blockhash).await {
            if matches!(mark_error, StoreError::ChannelClosed) {
                return Err(OrganiseError {
                    message: format!("Store writer channel closed marking {blockhash} Invalid"),
                });
            }
            error!(
                "Failed to mark {blockhash} Invalid, confirmation stops at its height: {mark_error}"
            );
            return Ok(());
        }
        self.restart_deferred()?;
        self.advance_confirmed_and_drain().await
    }

    /// Run organise_block to advance the confirmed chain, then drain the blocks
    /// buffered at each newly confirmed height.
    ///
    /// Reads the confirmed tip first so the drain covers every height the call
    /// confirms, not just the last one.
    async fn advance_confirmed_and_drain(&mut self) -> Result<(), OrganiseError> {
        let previous_tip = match self.chain_store_handle.get_tip_height() {
            Ok(tip) => tip,
            Err(error) => {
                error!("Error reading confirmed tip before drain: {error}");
                None
            }
        };
        match self.chain_store_handle.organise_block().await {
            Ok(Some(height)) => {
                self.confirmed_advanced(previous_tip, height).await;
                let from = previous_tip.map_or(height, |tip| (tip + 1).min(height));
                for drain_height in from..=height {
                    self.drain_pending_blocks(drain_height).await?;
                }
                Ok(())
            }
            Ok(None) => {
                // Confirmation did not advance, so something is wedging the
                // promotion prefix. That block's parent is valid -- which is
                // why it reached validation at all -- so confirmation stopped
                // exactly at the parent, and the block sits buffered under the
                // confirmed tip's own height. Draining here re-attempts it, and
                // drain_pending_blocks cascades upward if it now advances.
                if let Some(tip) = previous_tip {
                    self.drain_pending_blocks(tip).await?;
                }
                Ok(())
            }
            Err(StoreError::ChannelClosed) => Err(OrganiseError {
                message: "Store writer channel closed".to_string(),
            }),
            Err(error) => {
                error!("Error advancing confirmed chain: {error}");
                Ok(())
            }
        }
    }

    /// With no seed in flight, the store must supply the whole waiting
    /// range. The candidate chain may have changed since the startup scan.
    fn defer_startup(&mut self, from_height: u32) -> Result<(), OrganiseError> {
        let tip = self
            .chain_store_handle
            .get_candidate_tip_height()
            .map_err(|error| OrganiseError {
                message: format!("Cannot read candidate tip for deferred validation: {error}"),
            })?;
        self.deferred_through = tip.unwrap_or(0);
        self.next_deferred = (self.deferred_through >= from_height).then_some(from_height);
        Ok(())
    }

    /// Anchor a new backlog at the fork with confirmed, even on a shorter
    /// branch. A deferred child must not keep requesting its own parent.
    fn restart_deferred(&mut self) -> Result<(), OrganiseError> {
        if self.deferred_through == 0 {
            return Ok(());
        }
        let first = self
            .revalidation_start_height()
            .map_err(|error| OrganiseError {
                message: format!("Cannot find the start of deferred validation: {error}"),
            })?;
        self.next_deferred = Some(first);
        Ok(())
    }

    /// Progress, never a retry at the same tip, enables the next read.
    fn resume_after(&mut self, height: u32) {
        if height >= self.deferred_through {
            self.deferred_through = 0;
            self.next_deferred = None;
        } else {
            self.next_deferred = Some(height + 1);
        }
    }

    /// Resolve the current branch when a slot opens. A fork may have a
    /// BlockValid prefix below the confirmed tip. Stop at a missing body
    /// and let the fetcher supply it before considering its descendants.
    fn stored_candidate(&self, from: u32) -> Result<Option<BlockHash>, StoreError> {
        for height in from..=self.deferred_through {
            let blockhash = match self.chain_store_handle.get_candidate_at_height(height) {
                Ok(blockhash) => blockhash,
                Err(StoreError::NotFound(_)) => return Ok(None),
                Err(error) => return Err(error),
            };
            let metadata = self.chain_store_handle.get_block_metadata(&blockhash)?;
            if metadata.status != Status::BlockValid && metadata.chain != ChainMembership::Confirmed
            {
                let ready = metadata.chain == ChainMembership::Candidate
                    && metadata.status == Status::HeaderValid
                    && self.chain_store_handle.share_block_exists(&blockhash);
                return Ok(ready.then_some(blockhash));
            }
        }
        Ok(None)
    }

    /// Gate a block on its parent's state, then buffer, drop, or
    /// validate-and-promote it. Shared by fresh events and the drain path.
    async fn process_share_block(
        &mut self,
        share_block: ShareBlock,
        content_validated: bool,
    ) -> Result<ProcessOutcome, OrganiseError> {
        self.process_from(share_block, content_validated, BlockOrigin::Arrival)
            .await
    }

    /// Recheck the parent on both paths. Only a new arrival can request
    /// validation of a stored parent. A drain must not feed its own queue.
    async fn process_from(
        &mut self,
        share_block: ShareBlock,
        content_validated: bool,
        origin: BlockOrigin,
    ) -> Result<ProcessOutcome, OrganiseError> {
        let blockhash = share_block.block_hash();
        match self.parent_state(&share_block.header.prev_share_blockhash) {
            ParentState::Invalid => {
                debug!("Dropping {blockhash}: parent is Invalid (invalid by descent)");
                Ok(ProcessOutcome::Dropped)
            }
            ParentState::Unknown => {
                debug!("Dropping {blockhash}: parent metadata unavailable");
                Ok(ProcessOutcome::Dropped)
            }
            ParentState::Stranded(parent_height) | ParentState::Pending(parent_height)
                if matches!(origin, BlockOrigin::Arrival)
                    && self.chain_store_handle.is_candidate(&blockhash) =>
            {
                let first = self.deferred_through == 0;
                self.deferred_through = self.deferred_through.max(parent_height.saturating_add(1));
                if first {
                    self.restart_deferred()?;
                }
                Ok(ProcessOutcome::Buffered)
            }
            ParentState::Stranded(parent_height) => {
                if matches!(origin, BlockOrigin::Arrival) {
                    self.redrive_stranded_parent(&share_block.header.prev_share_blockhash);
                }
                self.buffer_block(parent_height, share_block, content_validated);
                Ok(ProcessOutcome::Buffered)
            }
            ParentState::Pending(parent_height) => {
                self.buffer_block(parent_height, share_block, content_validated);
                Ok(ProcessOutcome::Buffered)
            }
            ParentState::Valid(parent_height) => {
                self.validate_mark_promote(share_block, parent_height, content_validated)
                    .await
            }
        }
    }

    /// Re-drive one window of stranded blocks on the candidate
    /// chain where it leaves the confirmed chain -- blocks whose bodies are
    /// stored but which were left `HeaderValid` when their validation events
    /// were lost on restart.
    ///
    /// The inline re-drive (`redrive_stranded_parent`) only fires when a
    /// descendant arrives on top of a stranded block; on a fresh restart nothing
    /// has arrived yet, so this seeds the cascade. Best-effort via `try_send`
    /// and bounded by `REVALIDATION_WINDOW` so it cannot itself overflow the
    /// pending buffer. When the last block in a full window validates,
    /// queue the next window even if no new peer block arrives.
    ///
    /// The scan starts above the candidate chain's fork point with the
    /// confirmed chain (`revalidation_start_height`), not at confirmed tip + 1:
    /// after a candidate reorg onto a fork below the confirmed tip, a stranded
    /// block on that fork sits at or below the tip, and a shorter fork with
    /// more work lies below it entirely.
    ///
    /// If no hash fits, no completion can wake the worker. Resume from
    /// the store as soon as the first validation slot becomes available.
    ///
    /// A store read failure (the start height or the stranded scan) is fatal:
    /// it must not be mistaken for an empty chain, which would run a full-history
    /// recovery scan and continue past a real store fault. An empty chain scans
    /// from the first height.
    fn seed_revalidation(&mut self) -> Result<(), OrganiseError> {
        let from_height = self
            .revalidation_start_height()
            .map_err(|error| OrganiseError {
                message: format!("Failed to find the startup re-validation start height: {error}"),
            })?;
        let stranded = self
            .chain_store_handle
            .get_candidate_blocks_needing_validation(from_height, REVALIDATION_WINDOW)
            .map_err(|error| OrganiseError {
                message: format!("Failed to scan for stranded blocks at startup: {error}"),
            })?;
        if stranded.is_empty() {
            self.revalidate_after = None;
            return Ok(());
        }
        let first = stranded[0];
        info!(
            "Re-driving validation of {} stranded block(s) from candidate height {from_height} at startup",
            stranded.len()
        );
        let full_window = stranded.len() == REVALIDATION_WINDOW;
        let mut last_queued = None;
        for blockhash in stranded {
            if let Err(send_error) = self
                .validation_tx
                .try_send(ValidationEvent::ValidateBlockHash(blockhash))
            {
                if blockhash == first && matches!(send_error, TrySendError::Full(_)) {
                    self.defer_startup(from_height)?;
                }
                // A full or closed channel ends the seed but is not fatal: the
                // inline re-drive picks up the remainder as descendants arrive.
                debug!("Stopping startup re-validation seed at {blockhash}: {send_error}");
                self.revalidate_after = last_queued;
                return Ok(());
            }
            last_queued = Some(blockhash);
        }
        self.revalidate_after = if full_window { last_queued } else { None };
        Ok(())
    }

    /// First height to scan for stranded candidate blocks: one above the
    /// height where the candidate chain meets the confirmed chain.
    ///
    /// Walks to the fork point (`find_fork_point_height`) from the candidate
    /// block at the lower of the two tips, not from the candidate tip, which
    /// during headers-first catch-up runs far ahead of confirmed. When the
    /// candidate chain extends the confirmed tip, that block is the confirmed
    /// tip and the walk ends at once; otherwise it covers only the fork's part
    /// at or below the confirmed tip.
    ///
    /// Falls back to confirmed tip + 1 when there is no candidate chain, no
    /// candidate block at the lower tip (genesis is on the confirmed index
    /// only), or its ancestry does not reach the confirmed chain.
    fn revalidation_start_height(&self) -> Result<u32, StoreError> {
        let confirmed_height = match self.chain_store_handle.get_tip_height()? {
            Some(height) => height,
            // No confirmed tip yet (empty or genesis-only chain): scan from the
            // first height above genesis.
            None => return Ok(1),
        };
        let Some(candidate_height) = self.chain_store_handle.get_candidate_tip_height()? else {
            return Ok(confirmed_height + 1);
        };
        let lower_tip_candidate = match self
            .chain_store_handle
            .get_candidate_at_height(confirmed_height.min(candidate_height))
        {
            Ok(blockhash) => blockhash,
            Err(StoreError::NotFound(_)) => return Ok(confirmed_height + 1),
            Err(error) => return Err(error),
        };
        let fork_height = self
            .chain_store_handle
            .find_fork_point_height(&lower_tip_candidate)?;
        Ok(fork_height.map_or(confirmed_height + 1, |height| height + 1))
    }

    /// Re-drive validation of a stranded parent -- a block whose body is stored
    /// but which never became `BlockValid` (its validation event was lost on
    /// restart, or dropped). `ValidateBlockHash` re-reads the block from the
    /// store and runs the full pipeline, and validating an already-`BlockValid`
    /// block is a no-op, so the nudge is idempotent.
    ///
    /// Best-effort by `try_send`: a blocking send onto `validation_tx` could
    /// deadlock the cycle organise -> validation -> organise if both bounded
    /// channels fill, so a full channel defers the nudge. The next descendant to
    /// arrive re-drives it, and the startup seed covers a restart with no
    /// arrivals.
    ///
    /// A stranded parent found while the node is caught up (`is_current`) means
    /// an event was lost in normal operation -- a real bug -- so it is logged at
    /// `warn`; during catch-up it is an expected restart/sync artefact logged at
    /// `debug`.
    fn redrive_stranded_parent(&self, parent_hash: &BlockHash) {
        if self.chain_store_handle.is_current() {
            warn!(
                "Parent {parent_hash} has its body but is not BlockValid while current; re-validating (a validation event was lost)"
            );
        } else {
            debug!("Re-driving validation of stranded parent {parent_hash}");
        }
        match self
            .validation_tx
            .try_send(ValidationEvent::ValidateBlockHash(*parent_hash))
        {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                debug!(
                    "Validation channel full; deferring re-drive of stranded parent {parent_hash}"
                );
            }
            Err(TrySendError::Closed(_)) => {
                error!("Validation channel closed; cannot re-drive stranded parent {parent_hash}");
            }
        }
    }

    /// Validate a block whose parent is already valid, mark it BlockValid, and
    /// promote it.
    ///
    /// In the PPLNS zone the block runs chain-context validation here; because
    /// the parent is validated every dependency is present, so a failure is a
    /// genuine consensus violation (the block is marked Invalid). Below the zone
    /// (the prune window) the block was already ASERT/PoW-validated by the
    /// validation worker (`validate_below_pplns_depth`), so it is marked
    /// BlockValid without re-validation.
    ///
    /// `content_validated` says which of those two the validation worker
    /// actually ran. Both stages read `check_pplns_zone` independently against
    /// the candidate tip, and that tip can *shorten* -- a reorg onto a shorter
    /// branch, or a rebuild after an invalidation -- so a block tiered below the
    /// zone at stage 1 can be back inside it here. Re-deriving the tier would
    /// then mark it BlockValid having never had its merkle root, coinbase,
    /// witness commitment or scripts checked. When that flip happens the skipped
    /// checks are run now, before anything else. The opposite flip needs no
    /// handling: content validation already ran, and skipping chain context is
    /// exactly the treatment every below-zone block gets.
    ///
    /// Both tiers are marked BlockValid before promotion, so the
    /// promotion gate -- which requires BlockValid down to the prune
    /// depth -- can confirm them. Returns `Advanced(height)` when the
    /// block becomes BlockValid or is promoted, so its dependents can
    /// be drained. Marking the last block of a startup window valid
    /// also schedules another window, even before a fork can promote.
    async fn validate_mark_promote(
        &mut self,
        share_block: ShareBlock,
        parent_height: u32,
        content_validated: bool,
    ) -> Result<ProcessOutcome, OrganiseError> {
        let blockhash = share_block.block_hash();
        debug!("Organising block: {blockhash:?}");

        let in_pplns_zone = match check_pplns_zone(&blockhash, &self.chain_store_handle) {
            Ok(result) => result,
            Err(error_message) => {
                error!("Error checking for zone, will retry {blockhash}: {error_message}");
                self.buffer_block(parent_height, share_block, content_validated);
                return Ok(ProcessOutcome::NotAdvanced);
            }
        };

        let validation_result = if !in_pplns_zone {
            Ok(())
        } else if content_validated {
            self.share_validator.validate_with_chain_context(
                &share_block,
                &self.chain_store_handle,
                Arc::clone(&self.pplns_window),
            )
        } else {
            // The candidate tip shortened back across the boundary since stage
            // 1 tiered this block below the zone. Run the content checks it
            // skipped before the chain-context ones.
            self.share_validator
                .validate_share_block(&share_block, &self.chain_store_handle)
                .and_then(|()| {
                    self.share_validator.validate_with_chain_context(
                        &share_block,
                        &self.chain_store_handle,
                        Arc::clone(&self.pplns_window),
                    )
                })
        };

        if let Err(validation_error) = validation_result {
            match validation_error.kind() {
                FailureKind::Consensus => {
                    // The parent is validated, so all dependencies are present:
                    // this is a genuine consensus violation. Mark Invalid, which
                    // rebuilds the candidate chain from the invalid block's parent
                    // onto the best surviving branch, and return Invalidated so the
                    // caller advances confirmation onto it instead of waiting for
                    // the next event.
                    error!("Chain-context validation failed for {blockhash}: {validation_error}");
                    if let Err(mark_error) = self.chain_store_handle.mark_invalid(blockhash).await {
                        if matches!(mark_error, StoreError::ChannelClosed) {
                            return Err(OrganiseError {
                                message: format!(
                                    "Store writer channel closed marking {blockhash} Invalid"
                                ),
                            });
                        }
                        // The batch was dropped uncommitted, so the block still
                        // has its HeaderValid status and Candidate membership,
                        // and contiguous_candidates_with_block_data still stops
                        // at its height. Reporting Invalidated would send the
                        // caller to advance confirmation onto a rebuilt
                        // candidate chain that does not exist. Re-buffer so the
                        // verdict is re-attempted instead.
                        error!("Failed to mark {blockhash} Invalid, will retry: {mark_error}");
                        self.buffer_block(parent_height, share_block, content_validated);
                        return Ok(ProcessOutcome::NotAdvanced);
                    }
                    self.restart_deferred()?;
                    return Ok(ProcessOutcome::Invalidated);
                }
                FailureKind::StoreAccess => {
                    // The read against the store itself failed, or data whose
                    // absence can only mean corruption is gone. Verdicts a
                    // peer's block can provoke are classified Consensus or
                    // Recoverable, so reaching here is a local fault: fail fast
                    // rather than silently diverge.
                    error!(
                        "Fatal store error validating {blockhash} (parent is valid): {validation_error}"
                    );
                    return Err(OrganiseError {
                        message: format!(
                            "Store error validating {blockhash} with a valid parent: {validation_error}"
                        ),
                    });
                }
                FailureKind::Recoverable => {
                    // A chain-context check could not be decided because data
                    // it needs has not arrived yet (an ancestor header, a
                    // transient store read). The block may well be valid, so
                    // leave it for retry rather than marking it Invalid or
                    // crashing.
                    warn!(
                        "Recoverable validation error for {blockhash} at organise: {validation_error}"
                    );
                    self.buffer_block(parent_height, share_block, content_validated);
                    return Ok(ProcessOutcome::NotAdvanced);
                }
                FailureKind::Unresolvable => {
                    // What the check needs is gone rather than late -- an
                    // anchor below the confirmed entries the PPLNS window
                    // retains -- and the window's oldest entry only moves
                    // forward, so no retry can decide it.
                    warn!("Dropping {blockhash}, cannot be resolved: {validation_error}");
                    return Ok(ProcessOutcome::Dropped);
                }
            }
        }

        // Mark BlockValid for both promotion tiers before promoting.
        if let Err(mark_error) = self.chain_store_handle.mark_block_valid(blockhash).await {
            // A rejected transition means the block is Pending or already
            // Invalid, which no retry can change; anything else is a store
            // failure that may not recur.
            if matches!(mark_error, StoreError::InvalidStatusTransition(_)) {
                error!("Cannot mark {blockhash} BlockValid: {mark_error}");
            } else {
                error!("Failed to mark {blockhash} BlockValid, will retry: {mark_error}");
                self.buffer_block(parent_height, share_block, content_validated);
            }
            return Ok(ProcessOutcome::NotAdvanced);
        }

        if self.revalidate_after == Some(blockhash) {
            self.seed_revalidation()?;
        }

        // Read before promoting: promote_block returns the new confirmed tip,
        // and the follow-up needs the range it advanced over, not just its end.
        let previous_tip = self.chain_store_handle.get_tip_height().ok().flatten();
        match self
            .chain_store_handle
            .promote_block(share_block.header.clone())
            .await
        {
            Ok(Some(new_tip)) => {
                self.confirmed_advanced(previous_tip, new_tip).await;
                // Drain dependents from this block's own height, not the
                // confirmed height, so a promotion cascade doesn't skip them.
                Ok(ProcessOutcome::Advanced(parent_height + 1))
            }
            Ok(None) => {
                // Marked BlockValid above even if it did not promote to confirmed
                // yet (e.g. its parent is not confirmed), so its dependents can be
                // drained from its height.
                if self.deferred_through != 0 && self.chain_store_handle.is_candidate(&blockhash) {
                    self.resume_after(parent_height + 1);
                }
                Ok(ProcessOutcome::Advanced(parent_height + 1))
            }
            Err(StoreError::ChannelClosed) => {
                error!("Store writer channel closed during promote block");
                Err(OrganiseError {
                    message: "Store writer channel closed".to_string(),
                })
            }
            Err(error) => {
                error!("Error promoting block {blockhash}, will retry: {error}");
                self.buffer_block(parent_height, share_block, content_validated);
                Ok(ProcessOutcome::NotAdvanced)
            }
        }
    }

    /// Classify a block's parent for the organise gate.
    ///
    /// `Valid` (BlockValid, or confirmed for below-zone blocks that are only
    /// HeaderValid) lets the block be validated and marked; `Pending` defers
    /// it; `Invalid` drops it by descent; `Unknown` (missing metadata/height)
    /// drops it for re-delivery.
    fn parent_state(&self, parent_hash: &BlockHash) -> ParentState {
        let metadata = match self.chain_store_handle.get_block_metadata(parent_hash) {
            Ok(metadata) => metadata,
            Err(error) => {
                debug!("Parent {parent_hash} metadata unavailable, deferring: {error}");
                return ParentState::Unknown;
            }
        };
        if metadata.status == Status::Invalid {
            return ParentState::Invalid;
        }
        let Some(height) = metadata.expected_height else {
            return ParentState::Unknown;
        };
        if metadata.status == Status::BlockValid || metadata.chain == ChainMembership::Confirmed {
            ParentState::Valid(height)
        } else if metadata.status == Status::HeaderValid
            && self.chain_store_handle.share_block_exists(parent_hash)
        {
            // Body stored but never promoted to BlockValid: the parent is
            // stranded, not merely waiting on the fetcher.
            ParentState::Stranded(height)
        } else {
            ParentState::Pending(height)
        }
    }

    /// Follow-up for a promotion that advanced the confirmed chain from
    /// `previous_tip` to `new_tip`.
    ///
    /// Shared by both paths that confirm blocks -- `validate_mark_promote` via
    /// `promote_block`, and `advance_confirmed_and_drain` via `organise_block`
    /// -- so the two cannot drift.
    ///
    /// Split across two granularities, which is what an earlier per-share
    /// version conflated. The PPLNS window tracks the confirmed tip, which
    /// moves once per promotion, and updating it takes the write lock every
    /// stratum job build contends for; doing it per block would take that lock
    /// once per confirmed block to accomplish what one call does. It also has
    /// to run before dependents are drained, since `validate_bitcoin_payout`
    /// reads the shared window without updating it. The share feed and the
    /// effort numerator are per block: one promotion can confirm a whole
    /// prefix, and every block in it did real work.
    async fn confirmed_advanced(&mut self, previous_tip: Option<u32>, new_tip: u32) {
        self.resume_after(new_tip);
        self.update_pplns_window();

        let from = previous_tip.map_or(new_tip, |tip| (tip + 1).min(new_tip));
        for height in from..=new_tip {
            self.record_confirmed_block(height).await;
        }
    }

    /// Record one newly confirmed block: its work for the effort metric, a
    /// bitcoin block find if it is one, and a Share event for subscribers.
    ///
    /// Reads are current: the writer commits the confirmation batch before
    /// replying to `organise_block`, and the organise worker is the only thing
    /// driving it, so nothing moves the confirmed tip in between.
    ///
    /// A height inside a range just confirmed must resolve. If it does not,
    /// that is a store inconsistency rather than a fact about the chain, and a
    /// monitoring follow-up must not stop confirmation, so it is logged and
    /// skipped.
    async fn record_confirmed_block(&self, height: u32) {
        let header = match self
            .chain_store_handle
            .get_confirmed_at_height(height)
            .and_then(|blockhash| self.chain_store_handle.get_share_header(&blockhash))
        {
            Ok(header) => header,
            Err(error) => {
                warn!("No confirmed block to record at height {height}: {error}");
                return;
            }
        };

        // Feed the block effort accumulator with this confirmed share's pool
        // difficulty. Uncles are excluded so the effort numerator tracks the
        // same confirmed-chain work as the hashrate (derived from chain work).
        //
        // Skip while syncing: the confirmed chain replays the whole backlog,
        // and work_since_last_block never resets (no real bitcoin block is
        // found during replay), so it would balloon to the entire chain's work
        // and report an absurd effort. Only real-time confirmed shares count.
        if self.chain_store_handle.is_current() {
            let share_difficulty = bitcoin::Target::from_compact(header.bits).difficulty_float();
            let _ = self.metrics.record_confirmed_share(share_difficulty).await;

            // If this confirmed share is itself a bitcoin block (found by any
            // node's miners), reset the effort accumulator toward the next
            // block. The find itself is recorded in the store on confirmation.
            if header.meets_bitcoin_difficulty() {
                let _ = self.metrics.reset_block_effort().await;
            }
        }

        self.emit_share_monitoring_event(&header, height);
    }

    /// Insert a block into the pending buffer, keyed by its parent height.
    ///
    /// A block already buffered at that height is not added again.
    ///
    /// The check runs before the capacity check so a duplicate cannot trip it.
    ///
    /// Drops the block with an error log if the buffer is at capacity.
    /// The capacity check counts total blocks across all heights.
    /// Aggregate repeated drops so a stalled chain cannot flood the error log.
    fn buffer_block(
        &mut self,
        parent_height: u32,
        share_block: ShareBlock,
        content_validated: bool,
    ) {
        let block_hash = share_block.block_hash();
        if let Some(buffered) = self.pending_blocks.get(&parent_height)
            && buffered.iter().any(|entry| entry.block_hash == block_hash)
        {
            debug!("Block {block_hash} is already buffered at parent height {parent_height}");
            return;
        }

        let total_blocks: usize = self.pending_blocks.values().map(|v| v.len()).sum();
        if total_blocks >= PENDING_BLOCKS_CAPACITY {
            if let Some(dropped_since_last_report) = self.pending_drops.record(Instant::now()) {
                error!(
                    dropped_since_last_report,
                    "Pending block buffer full ({PENDING_BLOCKS_CAPACITY}), dropping block {block_hash}"
                );
            }
            return;
        }
        debug!(
            "Buffering block {block_hash} at parent height {parent_height} (confirmed tip not yet reached)"
        );
        self.pending_blocks
            .entry(parent_height)
            .or_insert_with(|| Vec::with_capacity(2))
            .push(BufferedBlock {
                block_hash,
                share_block,
                content_validated,
            });
    }

    /// Re-attempt buffered blocks whose parent just became valid, from
    /// `from_height` upward.
    ///
    /// Blocks are keyed in the buffer by their parent's height, so the children
    /// of a block that just became valid at height `h` sit under key `h`. The
    /// scan walks heights contiguously from `from_height`, advancing to the
    /// next height only when the current one advanced something -- so it follows
    /// the newly-validated frontier and stops as soon as nothing more proceeds.
    /// This keeps a full sync linear rather than quadratic. A re-attempted block
    /// whose parent is still pending cheaply re-buffers (a metadata read, not a
    /// full validation).
    async fn drain_pending_blocks(&mut self, from_height: u32) -> Result<(), OrganiseError> {
        let mut height = Some(from_height);
        while let Some(current) = height
            && let Some(blocks) = self.pending_blocks.remove(&current)
        {
            debug!(
                "Draining {} buffered blocks waiting on height {current}",
                blocks.len()
            );
            let mut next_height = None;
            for buffered in blocks {
                if let ProcessOutcome::Advanced(advanced_height) = self
                    .process_from(
                        buffered.share_block,
                        buffered.content_validated,
                        BlockOrigin::Drain,
                    )
                    .await?
                {
                    next_height = Some(advanced_height);
                }
            }
            height = next_height;
        }
        Ok(())
    }

    /// Update the shared PplnsWindow cache after a block is promoted.
    ///
    /// Acquires a write lock, calls update, and releases the lock before
    /// returning. This ensures the window reflects the latest confirmed
    /// chain state before dependents are scheduled for validation.
    fn update_pplns_window(&self) {
        let mut window = self
            .pplns_window
            .write()
            .expect("PPLNS window lock poisoned on write");
        if let Err(error) = window.update(&self.chain_store_handle) {
            error!("Failed to update PPLNS window: {error}");
        }
    }

    /// Send miners new work when the mining base has moved since they were
    /// last sent work. This keeps uncles from being generated, and keeps
    /// miners off a base so old that their shares would be dropped as never
    /// referenceable (`EmissionWorker::should_store_found_share`).
    ///
    /// The mining base is the best validated block above the confirmed tip,
    /// so it can move without the confirmed chain moving: while a header-only
    /// chain leads the candidate chain, this node's own shares become
    /// BlockValid and move the base while confirmation is frozen. New work is
    /// sent when the base moved and either it is a recent share
    /// (`ChainStoreHandle::is_share_recent`) or the confirmed chain has caught
    /// up with the candidate tip. The first covers live mining, including that
    /// header-only lead; the second covers the end of a sync on a quiet chain,
    /// whose last share may be old. During a sync neither holds, so the backlog
    /// does not send work for every block.
    ///
    /// Run after each organise event. A failed mining base read is logged and
    /// skipped; the next event retries.
    async fn notify_if_mining_base_moved(&mut self) {
        let mining_base = match self.chain_store_handle.get_mining_base() {
            Ok(mining_base) => mining_base.blockhash,
            Err(error) => {
                warn!("Cannot read the mining base to send new work: {error}");
                return;
            }
        };
        if self.last_notified_mining_base == Some(mining_base)
            || !self.should_extend_chain_with_new_work(&mining_base)
        {
            return;
        }
        self.last_notified_mining_base = Some(mining_base);
        debug!("Mining base moved to {mining_base}. Sending new work to miners.");
        if self.notify_tx.send(NotifyCmd::NewNotify).await.is_err() {
            error!("Notify channel closed. Cannot send new work to miners.");
        }
    }

    /// Whether miners should be sent work on a mining base that just moved:
    /// it is a recent share, or the confirmed chain has caught up with the
    /// candidate tip. See `notify_if_mining_base_moved`.
    fn should_extend_chain_with_new_work(&self, mining_base: &BlockHash) -> bool {
        self.is_confirmed_caught_up() || self.chain_store_handle.is_share_recent(mining_base)
    }

    /// Whether the confirmed chain has reached the candidate tip height.
    /// False when either tip cannot be read.
    fn is_confirmed_caught_up(&self) -> bool {
        let confirmed_height = self.chain_store_handle.get_tip_height();
        let candidate_height = self.chain_store_handle.get_candidate_tip_height();
        match (confirmed_height, candidate_height) {
            (Ok(Some(confirmed_height)), Ok(Some(candidate_height))) => {
                confirmed_height >= candidate_height
            }
            _ => false,
        }
    }

    /// Emits a Share monitoring event for a confirmed share.
    ///
    /// Looks up uncle details from the store so that subscribers receive
    /// full uncle information in a single event.
    fn emit_share_monitoring_event(&self, header: &ShareHeader, height: u32) {
        let uncle_infos = self.chain_store_handle.get_uncle_infos(&header.uncles);

        let share_info = ShareInfo {
            blockhash: header.block_hash(),
            prev_blockhash: header.prev_share_blockhash,
            height,
            miner_bitcoin_address: header.miner_bitcoin_address.to_string(),
            miner_address: header.miner_address,
            timestamp: header.time,
            bits: header.bits,
            uncles: uncle_infos,
        };
        let event = MonitoringEvent::Share(share_info);
        if self.monitoring_event_sender.send(event).is_err() {
            debug!("No monitoring subscribers for Share event");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounting::payout::sharechain_pplns::pplns_window::PAYOUT_DEPTH;
    use crate::monitoring_events::create_monitoring_event_channel;
    use crate::node::validation_worker::create_validation_channel;
    use crate::shares::chain::chain_store_handle::{MiningBase, MockChainStoreHandle};
    use crate::shares::validation::MockDefaultShareValidator;
    use crate::shares::validation::ValidationError;
    use crate::store::block_tx_metadata::Status;
    use crate::store::block_tx_metadata::{BlockMetadata, ChainMembership};
    use crate::stratum::work::notify::{NotifyCmd, NotifyReceiver};
    use crate::test_utils::TestShareBlockBuilder;
    use bitcoin::hashes::Hash;
    use std::collections::HashMap;

    #[test]
    fn pending_drops_report_first_then_count_until_the_next_minute() {
        let mut drops = PendingDrops::default();
        let start = Instant::now();
        assert_eq!(drops.record(start), Some(1));
        assert_eq!(drops.record(start), None);
        assert_eq!(drops.record(start + Duration::from_secs(59)), None);
        assert_eq!(drops.record(start + Duration::from_secs(60)), Some(3));
        assert_eq!(drops.record(start + Duration::from_secs(61)), None);
        assert_eq!(drops.record(start + Duration::from_secs(120)), Some(2));
        assert_eq!(drops.unreported, 0);
    }

    #[test]
    fn pending_drops_saturate_instead_of_wrapping() {
        let start = Instant::now();
        let mut drops = PendingDrops {
            last_report: Some(start),
            unreported: u64::MAX,
        };
        assert_eq!(
            drops.record(start + Duration::from_secs(60)),
            Some(u64::MAX)
        );
    }

    #[tokio::test]
    async fn pending_drops_ignore_duplicates_and_keep_the_buffer_intact() {
        let mut worker =
            worker_with_parent_metadata(Err(StoreError::NotFound("missing".to_string())), false);
        let buffered = TestShareBlockBuilder::new().nonce(1).build();
        let entries = Vec::from_iter(
            std::iter::repeat_with(|| BufferedBlock {
                block_hash: buffered.block_hash(),
                share_block: buffered.clone(),
                content_validated: true,
            })
            .take(PENDING_BLOCKS_CAPACITY),
        );
        worker.pending_blocks.insert(5, entries);
        worker.buffer_block(5, buffered, true);
        assert!(worker.pending_drops.last_report.is_none());

        let dropped = TestShareBlockBuilder::new().nonce(2).build();
        worker.buffer_block(6, dropped.clone(), true);
        assert!(worker.pending_drops.last_report.is_some());
        worker.buffer_block(6, dropped, true);
        assert_eq!(worker.pending_drops.unreported, 1);
        assert_eq!(worker.pending_blocks.len(), 1);
        assert_eq!(worker.pending_blocks[&5].len(), PENDING_BLOCKS_CAPACITY);
    }

    /// Create a notify channel for tests, returning the sender and receiver.
    fn create_test_notify_channel() -> (NotifySender, NotifyReceiver) {
        tokio::sync::mpsc::channel::<NotifyCmd>(10)
    }

    /// Create a mock PplnsWindow wrapped in Arc<RwLock<>> for tests.
    /// The mock expects `update` to succeed and return false (no change).
    fn create_test_pplns_window() -> Arc<RwLock<PplnsWindow>> {
        let mut mock_window = PplnsWindow::default();
        mock_window.expect_update().returning(|_| Ok(false));
        Arc::new(RwLock::new(mock_window))
    }

    /// Spawn a throwaway metrics actor and return its handle for tests.
    fn create_test_metrics_handle() -> MetricsHandle {
        crate::accounting::stats::metrics::spawn_test_metrics_handle()
    }

    /// Build a stub share validator that approves every chain-context check.
    fn stub_share_validator_with_success() -> Arc<dyn ShareValidator + Send + Sync> {
        let mut mock_validator = MockDefaultShareValidator::new();
        mock_validator
            .expect_validate_with_chain_context()
            .returning(|_, _, _| Ok(()));
        Arc::new(mock_validator)
    }

    /// Build an OrganiseWorker whose chain store returns `metadata_result`
    /// for any get_block_metadata call and `body_exists` for any
    /// share_block_exists call. Used to unit-test parent_state.
    fn worker_with_parent_metadata(
        metadata_result: Result<BlockMetadata, StoreError>,
        body_exists: bool,
    ) -> OrganiseWorker {
        let mut mock_chain_handle = MockChainStoreHandle::new();
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads each newly confirmed block
        // back; this test is not about the share feed, so let it find
        // nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(None));
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(move |_| metadata_result.clone());
        mock_chain_handle
            .expect_share_block_exists()
            .returning(move |_| body_exists);

        let (_organise_tx, organise_rx) = create_organise_channel();
        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        )
    }

    fn parent_metadata(status: Status, chain: ChainMembership) -> BlockMetadata {
        BlockMetadata {
            expected_height: Some(1),
            chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
            status,
            chain,
        }
    }

    #[tokio::test]
    async fn missing_candidate_body_stops_reads_until_progress() {
        let child = TestShareBlockBuilder::new().build();
        let parent = child.header.prev_share_blockhash;
        let mut worker = worker_with_parent_metadata(
            Ok(parent_metadata(
                Status::HeaderValid,
                ChainMembership::Candidate,
            )),
            false,
        );
        worker
            .chain_store_handle
            .expect_is_candidate()
            .return_const(true);
        worker
            .chain_store_handle
            .expect_get_candidate_at_height()
            .times(1)
            .return_once(move |height| {
                assert_eq!(height, 1);
                Ok(parent)
            });
        let (validation_tx, validation_rx) = create_validation_channel();
        worker.validation_tx = validation_tx;

        worker
            .process_share_block(child.clone(), true)
            .await
            .unwrap();
        assert!(worker.next_wakeup().await.unwrap().is_none());
        worker.process_share_block(child, true).await.unwrap();
        assert!(worker.next_wakeup().await.unwrap().is_none());
        assert!(worker.pending_blocks.is_empty());
        assert!(validation_rx.is_empty());
    }

    #[tokio::test]
    async fn full_startup_channel_resumes_after_the_valid_prefix_on_a_shorter_fork() {
        let prefix = BlockHash::hash(b"prefix");
        let next = BlockHash::hash(b"next");
        let mut chain = MockChainStoreHandle::new();
        chain.expect_get_tip_height().returning(|| Ok(Some(12)));
        chain
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(8)));
        chain
            .expect_get_candidate_at_height()
            .returning(move |height| match height {
                7 => Ok(prefix),
                8 => Ok(next),
                _ => Err(StoreError::NotFound("shorter candidate branch".into())),
            });
        chain
            .expect_find_fork_point_height()
            .returning(|_| Ok(Some(6)));
        chain.expect_get_block_metadata().returning(move |hash| {
            let status = if *hash == prefix {
                Status::BlockValid
            } else {
                Status::HeaderValid
            };
            Ok(parent_metadata(status, ChainMembership::Candidate))
        });
        chain.expect_share_block_exists().return_const(true);
        chain
            .expect_get_candidate_blocks_needing_validation()
            .returning(move |_, _| Ok(vec![next]));
        let (validation_tx, mut validation_rx) = mpsc::channel(1);
        let occupied = validation_tx.clone().reserve_owned().await.unwrap();
        let mut worker = OrganiseWorker::new(
            create_organise_channel().1,
            validation_tx,
            chain,
            create_monitoring_event_channel(),
            create_test_notify_channel().0,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );
        worker.seed_revalidation().unwrap();
        assert_eq!(worker.next_deferred, Some(7));
        assert_eq!(worker.deferred_through, 8);
        drop(occupied);
        assert!(worker.next_wakeup().await.unwrap().is_none());
        assert!(matches!(
            validation_rx.try_recv(),
            Ok(ValidationEvent::ValidateBlockHash(hash)) if hash == next
        ));
        assert!(validation_rx.is_empty());

        worker.deferred_through = 12;
        assert_eq!(worker.stored_candidate(9).unwrap(), None);
        worker.resume_after(12);
        assert_eq!(worker.stored_candidate(7).unwrap(), None);

        drop(validation_rx);
        worker.seed_revalidation().unwrap();
        assert_eq!(worker.next_deferred, None);
        assert_eq!(worker.deferred_through, 0);
    }

    #[tokio::test]
    async fn test_parent_state() {
        let parent = TestShareBlockBuilder::new()
            .nonce(0xe9695791)
            .build()
            .block_hash();

        // A BlockValid parent (even off-chain) is Valid.
        let worker = worker_with_parent_metadata(
            Ok(parent_metadata(Status::BlockValid, ChainMembership::None)),
            false,
        );
        assert!(matches!(
            worker.parent_state(&parent),
            ParentState::Valid(1)
        ));

        // A confirmed parent that is only HeaderValid (genesis, or a block
        // confirmed below the PPLNS zone) is also Valid.
        let worker = worker_with_parent_metadata(
            Ok(parent_metadata(
                Status::HeaderValid,
                ChainMembership::Confirmed,
            )),
            false,
        );
        assert!(matches!(
            worker.parent_state(&parent),
            ParentState::Valid(1)
        ));

        // A HeaderValid candidate parent without its body is Pending: still
        // waiting on the fetcher, defer the block.
        let worker = worker_with_parent_metadata(
            Ok(parent_metadata(
                Status::HeaderValid,
                ChainMembership::Candidate,
            )),
            false,
        );
        assert!(matches!(
            worker.parent_state(&parent),
            ParentState::Pending(1)
        ));

        // A HeaderValid candidate parent whose body is stored is Stranded: it
        // has everything it needs to be validated but never became BlockValid.
        let worker = worker_with_parent_metadata(
            Ok(parent_metadata(
                Status::HeaderValid,
                ChainMembership::Candidate,
            )),
            true,
        );
        assert!(matches!(
            worker.parent_state(&parent),
            ParentState::Stranded(1)
        ));

        // An Invalid parent is Invalid (block is invalid by descent).
        let worker = worker_with_parent_metadata(
            Ok(parent_metadata(Status::Invalid, ChainMembership::None)),
            false,
        );
        assert!(matches!(worker.parent_state(&parent), ParentState::Invalid));

        // Missing parent metadata is Unknown.
        let worker =
            worker_with_parent_metadata(Err(StoreError::NotFound("missing".to_string())), false);
        assert!(matches!(worker.parent_state(&parent), ParentState::Unknown));
    }

    #[tokio::test]
    async fn test_organise_worker_stops_on_channel_close() {
        let (_organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        //* New work is not under test: no mining base, so no NewNotify.
        mock_chain_handle
            .expect_get_mining_base()
            .returning(|| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup confirmation pass finds nothing to confirm.
        mock_chain_handle
            .expect_organise_block()
            .times(1)
            .returning(|| Ok(None));
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads each newly confirmed block
        // back; this test is not about the share feed, so let it find
        // nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(None));
        mock_chain_handle
            .expect_clone()
            .return_once(MockChainStoreHandle::new);
        mock_chain_handle
            .expect_mark_block_valid()
            .returning(|_| Ok(()));
        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        // Drop sender so recv() returns None immediately
        drop(_organise_tx);

        let result = worker.run().await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_organise_worker_calls_organise_block() {
        let (organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        //* New work is not under test: no mining base, so no NewNotify.
        mock_chain_handle
            .expect_get_mining_base()
            .returning(|| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup seed finds no candidate block at the lower tip, so it
        //* scans from confirmed tip + 1.
        mock_chain_handle
            .expect_get_candidate_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup confirmation pass finds nothing to confirm.
        mock_chain_handle
            .expect_organise_block()
            .times(1)
            .returning(|| Ok(None));
        //* Each event is a first delivery: the block is not BlockValid yet.
        mock_chain_handle
            .expect_has_status()
            .returning(|_, _| false);
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads each newly confirmed block
        // back; this test is not about the share feed, so let it find
        // nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_clone()
            .return_once(MockChainStoreHandle::new);
        // Successful chain-context validation must persist BlockValid.
        mock_chain_handle
            .expect_mark_block_valid()
            .times(1)
            .returning(|_| Ok(()));
        // Parent on the confirmed chain, so the transitivity gate lets the
        // block be marked BlockValid.
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(1),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::HeaderValid,
                    chain: ChainMembership::Confirmed,
                })
            });
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(1)));
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(Some(1)));
        mock_chain_handle
            .expect_promote_block()
            .returning(|_| Ok(None));

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        let share = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        organise_tx
            .send(OrganiseEvent::Block {
                share_block: share,
                content_validated: true,
            })
            .await
            .unwrap();
        drop(organise_tx);

        let result = worker.run().await;
        assert!(result.is_ok());
    }

    /// A fresh event for a block that is already BlockValid is a copy queued
    /// while the first one was still HeaderValid; the first copy has since been
    /// organised. Re-running chain-context validation, mark and promote for it
    /// is the repeated work that can stall the organise worker in a long queue
    #[tokio::test]
    async fn test_fresh_event_for_block_valid_block_does_no_validation_or_promote() {
        let (organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        //* New work is not under test: no mining base, so no NewNotify.
        mock_chain_handle
            .expect_get_mining_base()
            .returning(|| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup seed finds no candidate block at the lower tip, so it
        //* scans from confirmed tip + 1.
        mock_chain_handle
            .expect_get_candidate_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup confirmation pass finds nothing to confirm.
        mock_chain_handle
            .expect_organise_block()
            .times(1)
            .returning(|| Ok(None));
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_clone()
            .return_once(MockChainStoreHandle::new);
        //* The block itself is already BlockValid.
        mock_chain_handle
            .expect_has_status()
            .returning(|_, status| status == Status::BlockValid);
        //* Parent on the confirmed chain, so without the check the block would
        //* pass the parent gate and be validated, marked and promoted again.
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(1),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::BlockValid,
                    chain: ChainMembership::Confirmed,
                })
            });
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(1)));
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(Some(1)));
        mock_chain_handle.expect_mark_block_valid().never();
        mock_chain_handle.expect_promote_block().never();
        mock_chain_handle.expect_organise_block().never();

        let mut mock_validator = MockDefaultShareValidator::new();
        mock_validator.expect_validate_with_chain_context().never();
        mock_validator.expect_validate_share_block().never();

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            Arc::new(mock_validator),
            create_candidate_changed_signal(),
        );

        let share = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        organise_tx
            .send(OrganiseEvent::Block {
                share_block: share,
                content_validated: true,
            })
            .await
            .unwrap();
        drop(organise_tx);

        let result = worker.run().await;
        assert!(result.is_ok());
    }

    /// The fresh-event check must not reach the drain path: a block marked
    /// BlockValid whose promote_block then failed is re-buffered, and the drain
    /// has to retry its promotion even though it is already BlockValid.
    #[tokio::test]
    async fn test_rebuffered_block_valid_block_is_still_promoted_by_drain() {
        let (_organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(Some(5)));
        //* The block is BlockValid from the first attempt's mark.
        mock_chain_handle
            .expect_has_status()
            .returning(|_, status| status == Status::BlockValid);
        //* Parent confirmed at height 5.
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(5),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::BlockValid,
                    chain: ChainMembership::Confirmed,
                })
            });
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(6)));
        mock_chain_handle
            .expect_mark_block_valid()
            .returning(|_| Ok(()));
        //* First promote fails transiently, the retry succeeds.
        let mut promote_attempts = 0;
        mock_chain_handle
            .expect_promote_block()
            .times(2)
            .returning(move |_| {
                promote_attempts += 1;
                if promote_attempts == 1 {
                    Err(StoreError::Database("transient".to_string()))
                } else {
                    Ok(Some(6))
                }
            });

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let mut worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        let share = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let outcome = worker.process_share_block(share, true).await.unwrap();
        assert!(matches!(outcome, ProcessOutcome::NotAdvanced));

        //* Draining the parent height retries the buffered block.
        worker.drain_pending_blocks(5).await.unwrap();
        assert!(
            !worker.pending_blocks.contains_key(&5),
            "the retried block must leave the buffer once promoted"
        );
    }

    /// A prune-window block (below the PPLNS zone) must be marked BlockValid so
    /// the promotion gate -- which requires BlockValid down to the prune depth
    /// -- can confirm it. It was ASERT/PoW-validated by the validation worker,
    /// so chain-context validation must NOT run again here.
    #[tokio::test]
    async fn test_organise_worker_marks_prune_window_block_block_valid() {
        let (organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        //* New work is not under test: no mining base, so no NewNotify.
        mock_chain_handle
            .expect_get_mining_base()
            .returning(|| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup confirmation pass finds nothing to confirm.
        mock_chain_handle
            .expect_organise_block()
            .times(1)
            .returning(|| Ok(None));
        //* Each event is a first delivery: the block is not BlockValid yet.
        mock_chain_handle
            .expect_has_status()
            .returning(|_, _| false);
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads each newly confirmed block
        // back; this test is not about the share feed, so let it find
        // nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(None));
        mock_chain_handle
            .expect_clone()
            .return_once(MockChainStoreHandle::new);
        // Parent is confirmed (parent_state == Valid) and the block sits at
        // height 5, far below the candidate tip, so check_pplns_zone is false.
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(5),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::HeaderValid,
                    chain: ChainMembership::Confirmed,
                })
            });
        // Candidate tip more than one payout depth above height 5, so
        // is_in_pplns_zone(5, tip) is false (prune window).
        let candidate_tip = PAYOUT_DEPTH as u32 + 100;
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(move || Ok(Some(candidate_tip)));
        // The prune-window block must be marked BlockValid even though it is
        // below the zone.
        mock_chain_handle
            .expect_mark_block_valid()
            .times(1)
            .returning(|_| Ok(()));
        mock_chain_handle
            .expect_promote_block()
            .returning(|_| Ok(None));

        // Below the zone, chain-context validation must NOT run.
        let mut mock_validator = MockDefaultShareValidator::new();
        mock_validator.expect_validate_with_chain_context().never();
        let share_validator: Arc<dyn ShareValidator + Send + Sync> = Arc::new(mock_validator);

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            share_validator,
            create_candidate_changed_signal(),
        );

        let share = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        organise_tx
            .send(OrganiseEvent::Block {
                share_block: share,
                content_validated: true,
            })
            .await
            .unwrap();
        drop(organise_tx);

        let result = worker.run().await;
        assert!(result.is_ok());
    }

    /// Transitivity gate: a block whose parent is only HeaderValid on the
    /// candidate chain (not BlockValid, not confirmed) must NOT be validated or
    /// marked BlockValid. It is buffered until the parent is validated.
    #[tokio::test]
    async fn test_block_not_marked_valid_when_parent_unvalidated() {
        let (organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        mock_chain_handle.expect_is_candidate().returning(|_| false);
        //* New work is not under test: no mining base, so no NewNotify.
        mock_chain_handle
            .expect_get_mining_base()
            .returning(|| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup seed finds no candidate block at the lower tip, so it
        //* scans from confirmed tip + 1.
        mock_chain_handle
            .expect_get_candidate_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        //* Each event is a first delivery: the block is not BlockValid yet.
        mock_chain_handle
            .expect_has_status()
            .returning(|_, _| false);
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads each newly confirmed block
        // back; this test is not about the share feed, so let it find
        // nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_clone()
            .return_once(MockChainStoreHandle::new);
        // Parent is HeaderValid on the candidate chain -- not yet validated.
        mock_chain_handle
            .expect_share_block_exists()
            .returning(|_| false);
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(1),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::HeaderValid,
                    chain: ChainMembership::Candidate,
                })
            });
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(1)));
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(Some(1)));
        // The block is buffered (parent not validated): never validated, never
        // marked, never promoted. The worker opportunistically tries
        // organise_block from the buffer branch.
        mock_chain_handle.expect_mark_block_valid().never();
        mock_chain_handle.expect_promote_block().never();
        mock_chain_handle
            .expect_organise_block()
            .returning(|| Ok(None));

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        let share = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        organise_tx
            .send(OrganiseEvent::Block {
                share_block: share,
                content_validated: true,
            })
            .await
            .unwrap();
        drop(organise_tx);

        let result = worker.run().await;
        assert!(result.is_ok());
    }

    /// A Consensus validation failure marks the block Invalid (rebuilding the
    /// candidate chain from the invalid block's parent onto the best surviving
    /// branch) and then advances the confirmed chain onto it via organise_block
    /// -- it must not wait for the next event. The invalid block itself is never
    /// promoted.
    #[tokio::test]
    async fn test_organise_worker_advances_confirmed_after_consensus_invalidation() {
        let (organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        //* New work is not under test: no mining base, so no NewNotify.
        mock_chain_handle
            .expect_get_mining_base()
            .returning(|| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup seed finds no candidate block at the lower tip, so it
        //* scans from confirmed tip + 1.
        mock_chain_handle
            .expect_get_candidate_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup confirmation pass finds nothing to confirm.
        mock_chain_handle
            .expect_organise_block()
            .times(1)
            .returning(|| Ok(None));
        //* Each event is a first delivery: the block is not BlockValid yet.
        mock_chain_handle
            .expect_has_status()
            .returning(|_, _| false);
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads the block back; this test is
        // not about the share feed, so let it find nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_clone()
            .return_once(MockChainStoreHandle::new);
        // Validation failed -> the block must NOT be marked BlockValid.
        mock_chain_handle.expect_mark_block_valid().never();
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(10),
                    chain_work: bitcoin::Work::from_hex("0x00").unwrap(),
                    status: Status::BlockValid,
                    chain: ChainMembership::Confirmed,
                })
            });
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(10)));
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(Some(10)));
        // On chain-context validation failure the block must be marked Invalid
        // (so promotion never confirms it) and promote_block must NOT be called
        // for it. mark_invalid rebuilds the candidate chain from the invalid
        // block's parent onto the best surviving branch, and the worker then
        // calls organise_block to advance the confirmed chain onto it -- rather
        // than waiting for the next event.
        mock_chain_handle
            .expect_mark_invalid()
            .times(1)
            .returning(|_| Ok(()));
        mock_chain_handle.expect_promote_block().never();
        mock_chain_handle
            .expect_organise_block()
            .times(1)
            .returning(|| Ok(Some(6)));

        let mut mock_validator = MockDefaultShareValidator::new();
        mock_validator
            .expect_validate_with_chain_context()
            .returning(|_, _, _| Err(ValidationError::consensus("rejected for test")));
        let share_validator: Arc<dyn ShareValidator + Send + Sync> = Arc::new(mock_validator);

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            share_validator,
            create_candidate_changed_signal(),
        );

        let share = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        organise_tx
            .send(OrganiseEvent::Block {
                share_block: share,
                content_validated: true,
            })
            .await
            .unwrap();
        drop(organise_tx);

        let result = worker.run().await;
        assert!(result.is_ok());
    }

    /// An InvalidBlock event marks the named block Invalid, then runs
    /// organise_block so the confirmed chain can advance onto the surviving
    /// branch. The invalid block itself is never validated or promoted, and
    /// organise_block only promotes candidates that are already BlockValid, so
    /// nothing reaches the confirmed chain that skipped validation.
    ///
    /// The validation worker sends this when a pre-context check fails with all
    /// its dependencies present.
    #[tokio::test]
    async fn test_organise_worker_marks_invalid_block_event() {
        let (organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        //* New work is not under test: no mining base, so no NewNotify.
        mock_chain_handle
            .expect_get_mining_base()
            .returning(|| Err(StoreError::NotFound("not under test".to_string())));
        //* No candidate chain: the seed scans from confirmed tip + 1.
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(None));
        //* The startup confirmation pass finds nothing to confirm.
        mock_chain_handle
            .expect_organise_block()
            .times(1)
            .returning(|| Ok(None));
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads each newly confirmed block
        // back; this test is not about the share feed, so let it find
        // nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_clone()
            .return_once(MockChainStoreHandle::new);
        mock_chain_handle
            .expect_mark_invalid()
            .times(1)
            .returning(|_| Ok(()));
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(Some(10)));
        mock_chain_handle
            .expect_organise_block()
            .times(1)
            .returning(|| Ok(None));
        // The block failed validation, so it must never be marked valid or promoted.
        mock_chain_handle.expect_mark_block_valid().never();
        mock_chain_handle.expect_promote_block().never();

        let mut mock_validator = MockDefaultShareValidator::new();
        mock_validator.expect_validate_with_chain_context().never();
        let share_validator: Arc<dyn ShareValidator + Send + Sync> = Arc::new(mock_validator);

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            share_validator,
            create_candidate_changed_signal(),
        );

        let share = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        organise_tx
            .send(OrganiseEvent::InvalidBlock(share.block_hash()))
            .await
            .unwrap();
        drop(organise_tx);

        assert!(worker.run().await.is_ok());
    }

    /// A header-only reorg onto a branch that is already BlockValid raises the
    /// candidate changed signal, and that signal alone advances the confirmed
    /// chain: organise_block runs with no block event, and no block is
    /// validated, marked or promoted again.
    #[tokio::test]
    async fn test_candidate_changed_confirms_block_valid_branch_without_block_event() {
        let (organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        // After the startup lookup, the mining base is the recent branch tip,
        //* so confirming the branch sends miners new work.
        let mut mining_base_lookups = 0;
        mock_chain_handle
            .expect_get_mining_base()
            .returning(move || {
                mining_base_lookups += 1;
                if mining_base_lookups == 1 {
                    Err(StoreError::NotFound("startup".to_string()))
                } else {
                    Ok(MiningBase {
                        blockhash: TestShareBlockBuilder::new()
                            .nonce(0x0000ba5e)
                            .build()
                            .block_hash(),
                        unvalidated_above: 0,
                    })
                }
            });
        mock_chain_handle
            .expect_is_share_recent()
            .returning(|_| true);
        //* The startup seed finds no candidate block at the lower tip, so it
        //* scans from confirmed tip + 1.
        mock_chain_handle
            .expect_get_candidate_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup confirmation pass finds nothing to confirm.
        mock_chain_handle
            .expect_organise_block()
            .times(1)
            .returning(|| Ok(None));
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads each newly confirmed block
        // back; this test is not about the share feed, so let it find
        // nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_clone()
            .return_once(MockChainStoreHandle::new);
        //* The candidate branch is BlockValid up to 12; confirmed is at 10.
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(Some(10)));
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(12)));
        mock_chain_handle
            .expect_organise_block()
            .times(1)
            .returning(|| Ok(Some(12)));
        mock_chain_handle.expect_mark_block_valid().never();
        mock_chain_handle.expect_promote_block().never();

        let mut mock_validator = MockDefaultShareValidator::new();
        mock_validator.expect_validate_with_chain_context().never();
        let share_validator: Arc<dyn ShareValidator + Send + Sync> = Arc::new(mock_validator);

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, mut notify_rx) = create_test_notify_channel();
        let candidate_changed_signal = create_candidate_changed_signal();
        let worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            share_validator,
            candidate_changed_signal.clone(),
        );

        candidate_changed_signal.notify_one();
        drop(organise_tx);

        assert!(worker.run().await.is_ok());
        //* Confirmed caught up to the candidate tip, so miners get new work.
        assert!(matches!(notify_rx.try_recv(), Ok(NotifyCmd::NewNotify)));
    }

    /// Regression: the candidate changed signal is not lost behind queued
    /// events that never run organise_block.
    ///
    /// Duplicate events for blocks that are already BlockValid are skipped
    /// before any organise_block call, so a backlog of them cannot stand in
    /// for the signal; a `try_send` event dropped on a full channel used to
    /// rely on exactly that. The signal is raised while those events wait, and
    /// organise_block must still run for it.
    #[tokio::test]
    async fn test_candidate_changed_signal_runs_organise_block_behind_duplicate_events() {
        let (organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        //* New work is not under test: no mining base, so no NewNotify.
        mock_chain_handle
            .expect_get_mining_base()
            .returning(|| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup seed finds no candidate block at the lower tip, so it
        //* scans from confirmed tip + 1.
        mock_chain_handle
            .expect_get_candidate_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(Some(10)));
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(12)));
        mock_chain_handle
            .expect_clone()
            .return_once(MockChainStoreHandle::new);
        //* Every queued block is a duplicate of a BlockValid block.
        mock_chain_handle.expect_has_status().returning(|_, _| true);
        //* Once for the startup pass, once for the signal.
        mock_chain_handle
            .expect_organise_block()
            .times(2)
            .returning(|| Ok(None));
        mock_chain_handle.expect_mark_block_valid().never();
        mock_chain_handle.expect_promote_block().never();

        let mut mock_validator = MockDefaultShareValidator::new();
        mock_validator.expect_validate_with_chain_context().never();
        let share_validator: Arc<dyn ShareValidator + Send + Sync> = Arc::new(mock_validator);

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let candidate_changed_signal = create_candidate_changed_signal();
        let worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            share_validator,
            candidate_changed_signal.clone(),
        );

        //* Duplicate events wait in the channel when the candidate chain changes.
        organise_tx
            .send(OrganiseEvent::Block {
                share_block: TestShareBlockBuilder::new().nonce(0x0000d001).build(),
                content_validated: true,
            })
            .await
            .unwrap();
        organise_tx
            .send(OrganiseEvent::Block {
                share_block: TestShareBlockBuilder::new().nonce(0x0000d002).build(),
                content_validated: true,
            })
            .await
            .unwrap();
        candidate_changed_signal.notify_one();
        drop(organise_tx);

        assert!(worker.run().await.is_ok());
    }

    #[tokio::test]
    async fn test_organise_worker_fatal_on_channel_closed() {
        let (organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        //* New work is not under test: no mining base, so no NewNotify.
        mock_chain_handle
            .expect_get_mining_base()
            .returning(|| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup seed finds no candidate block at the lower tip, so it
        //* scans from confirmed tip + 1.
        mock_chain_handle
            .expect_get_candidate_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup confirmation pass finds nothing to confirm.
        mock_chain_handle
            .expect_organise_block()
            .times(1)
            .returning(|| Ok(None));
        //* Each event is a first delivery: the block is not BlockValid yet.
        mock_chain_handle
            .expect_has_status()
            .returning(|_, _| false);
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads each newly confirmed block
        // back; this test is not about the share feed, so let it find
        // nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_clone()
            .return_once(MockChainStoreHandle::new);
        mock_chain_handle
            .expect_mark_block_valid()
            .returning(|_| Ok(()));
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(1),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::BlockValid,
                    chain: ChainMembership::Confirmed,
                })
            });
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(1)));
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(Some(1)));
        mock_chain_handle
            .expect_promote_block()
            .returning(|_| Err(StoreError::ChannelClosed));

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        let share = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        organise_tx
            .send(OrganiseEvent::Block {
                share_block: share,
                content_validated: true,
            })
            .await
            .unwrap();
        drop(organise_tx);

        let result = worker.run().await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_organise_worker_continues_on_non_fatal_error() {
        let (tx, rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        //* New work is not under test: no mining base, so no NewNotify.
        mock_chain_handle
            .expect_get_mining_base()
            .returning(|| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup seed finds no candidate block at the lower tip, so it
        //* scans from confirmed tip + 1.
        mock_chain_handle
            .expect_get_candidate_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup confirmation pass finds nothing to confirm.
        mock_chain_handle
            .expect_organise_block()
            .times(1)
            .returning(|| Ok(None));
        //* Each event is a first delivery: the block is not BlockValid yet.
        mock_chain_handle
            .expect_has_status()
            .returning(|_, _| false);
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads each newly confirmed block
        // back; this test is not about the share feed, so let it find
        // nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_clone()
            .return_once(MockChainStoreHandle::new);
        mock_chain_handle
            .expect_mark_block_valid()
            .returning(|_| Ok(()));
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(1),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::BlockValid,
                    chain: ChainMembership::Confirmed,
                })
            });
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(1)));
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(Some(1)));
        mock_chain_handle
            .expect_promote_block()
            .returning(|_| Err(StoreError::Database("test error".to_string())));

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let worker = OrganiseWorker::new(
            rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        let share = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        tx.send(OrganiseEvent::Block {
            share_block: share,
            content_validated: true,
        })
        .await
        .unwrap();
        drop(tx);

        // Worker should continue past the non-fatal error and exit cleanly
        let result = worker.run().await;
        assert!(result.is_ok());
    }

    /// The mining base moved and the confirmed chain has caught up with the
    /// candidate tip: miners get new work, even though the base is not a
    /// recent share (the end of a sync on a quiet chain).
    #[tokio::test]
    async fn test_new_work_when_mining_base_moves_and_confirmed_caught_up() {
        let (organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        //* The startup seed finds no candidate block at the lower tip, so it
        //* scans from confirmed tip + 1.
        mock_chain_handle
            .expect_get_candidate_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup confirmation pass finds nothing to confirm.
        mock_chain_handle
            .expect_organise_block()
            .times(1)
            .returning(|| Ok(None));
        //* Each event is a first delivery: the block is not BlockValid yet.
        mock_chain_handle
            .expect_has_status()
            .returning(|_, _| false);
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads each newly confirmed block
        // back; this test is not about the share feed, so let it find
        // nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_clone()
            .return_once(MockChainStoreHandle::new);
        mock_chain_handle
            .expect_mark_block_valid()
            .returning(|_| Ok(()));
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(1),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::BlockValid,
                    chain: ChainMembership::Confirmed,
                })
            });
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(Some(5)));
        mock_chain_handle
            .expect_promote_block()
            .returning(|_| Ok(Some(5)));
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(5)));
        //* The startup lookup fails, so no work is sent before the event;
        //* after it the mining base is a block this test names.
        let mining_base = TestShareBlockBuilder::new()
            .nonce(0x0000ba5e)
            .build()
            .block_hash();
        let mut mining_base_lookups = 0;
        mock_chain_handle
            .expect_get_mining_base()
            .returning(move || {
                mining_base_lookups += 1;
                if mining_base_lookups == 1 {
                    Err(StoreError::NotFound("startup".to_string()))
                } else {
                    Ok(MiningBase {
                        blockhash: mining_base,
                        unvalidated_above: 0,
                    })
                }
            });
        mock_chain_handle
            .expect_is_share_recent()
            .returning(|_| false);
        mock_chain_handle.expect_is_current().returning(|| true);
        mock_chain_handle
            .expect_get_uncle_infos()
            .returning(|_| Vec::new());

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, mut notify_rx) = create_test_notify_channel();
        let worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        let share = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        organise_tx
            .send(OrganiseEvent::Block {
                share_block: share,
                content_validated: true,
            })
            .await
            .unwrap();
        drop(organise_tx);

        let result = worker.run().await;
        assert!(result.is_ok());

        assert!(matches!(notify_rx.try_recv(), Ok(NotifyCmd::NewNotify)));
        assert!(
            notify_rx.try_recv().is_err(),
            "new work once per mining base"
        );
    }
    /// While syncing, the mining base moves with every block but is an old
    /// share and confirmed is behind the candidate tip: no new work, so the
    /// backlog does not refresh jobs for every block.
    #[tokio::test]
    async fn test_no_new_work_while_syncing_behind_candidate_tip() {
        let (organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        //* The startup seed finds no candidate block at the lower tip, so it
        //* scans from confirmed tip + 1.
        mock_chain_handle
            .expect_get_candidate_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup confirmation pass finds nothing to confirm.
        mock_chain_handle
            .expect_organise_block()
            .times(1)
            .returning(|| Ok(None));
        //* Each event is a first delivery: the block is not BlockValid yet.
        mock_chain_handle
            .expect_has_status()
            .returning(|_, _| false);
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads each newly confirmed block
        // back; this test is not about the share feed, so let it find
        // nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_clone()
            .return_once(MockChainStoreHandle::new);
        mock_chain_handle
            .expect_mark_block_valid()
            .returning(|_| Ok(()));
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(1),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::BlockValid,
                    chain: ChainMembership::Confirmed,
                })
            });
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(Some(5)));
        mock_chain_handle
            .expect_promote_block()
            .returning(|_| Ok(Some(5)));
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(50)));
        //* The startup lookup fails, so no work is sent before the event;
        //* after it the mining base is a block this test names.
        let mining_base = TestShareBlockBuilder::new()
            .nonce(0x0000ba5e)
            .build()
            .block_hash();
        let mut mining_base_lookups = 0;
        mock_chain_handle
            .expect_get_mining_base()
            .returning(move || {
                mining_base_lookups += 1;
                if mining_base_lookups == 1 {
                    Err(StoreError::NotFound("startup".to_string()))
                } else {
                    Ok(MiningBase {
                        blockhash: mining_base,
                        unvalidated_above: 0,
                    })
                }
            });
        mock_chain_handle
            .expect_is_share_recent()
            .returning(|_| false);
        mock_chain_handle.expect_is_current().returning(|| true);
        mock_chain_handle
            .expect_get_uncle_infos()
            .returning(|_| Vec::new());

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, mut notify_rx) = create_test_notify_channel();
        let worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        let share = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        organise_tx
            .send(OrganiseEvent::Block {
                share_block: share,
                content_validated: true,
            })
            .await
            .unwrap();
        drop(organise_tx);

        let result = worker.run().await;
        assert!(result.is_ok());

        assert!(notify_rx.try_recv().is_err(), "no new work expected");
    }
    /// Regression: while a header-only chain leads, confirmed stays behind
    /// the candidate tip, but this node's recent shares move the mining base.
    /// Miners must get work on the new base, or their shares on the old one
    /// end up beyond uncle depth and are dropped.
    #[tokio::test]
    async fn test_new_work_when_mining_base_moves_during_header_only_lead() {
        let (organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        //* The startup seed finds no candidate block at the lower tip, so it
        //* scans from confirmed tip + 1.
        mock_chain_handle
            .expect_get_candidate_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup confirmation pass finds nothing to confirm.
        mock_chain_handle
            .expect_organise_block()
            .times(1)
            .returning(|| Ok(None));
        //* Each event is a first delivery: the block is not BlockValid yet.
        mock_chain_handle
            .expect_has_status()
            .returning(|_, _| false);
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads each newly confirmed block
        // back; this test is not about the share feed, so let it find
        // nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_clone()
            .return_once(MockChainStoreHandle::new);
        mock_chain_handle
            .expect_mark_block_valid()
            .returning(|_| Ok(()));
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(1),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::BlockValid,
                    chain: ChainMembership::Confirmed,
                })
            });
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(Some(5)));
        mock_chain_handle
            .expect_promote_block()
            .returning(|_| Ok(Some(5)));
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(50)));
        //* The startup lookup fails, so no work is sent before the event;
        //* after it the mining base is a block this test names.
        let mining_base = TestShareBlockBuilder::new()
            .nonce(0x0000ba5e)
            .build()
            .block_hash();
        let mut mining_base_lookups = 0;
        mock_chain_handle
            .expect_get_mining_base()
            .returning(move || {
                mining_base_lookups += 1;
                if mining_base_lookups == 1 {
                    Err(StoreError::NotFound("startup".to_string()))
                } else {
                    Ok(MiningBase {
                        blockhash: mining_base,
                        unvalidated_above: 0,
                    })
                }
            });
        mock_chain_handle
            .expect_is_share_recent()
            .returning(|_| true);
        mock_chain_handle.expect_is_current().returning(|| true);
        mock_chain_handle
            .expect_get_uncle_infos()
            .returning(|_| Vec::new());

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, mut notify_rx) = create_test_notify_channel();
        let worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        let share = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        organise_tx
            .send(OrganiseEvent::Block {
                share_block: share,
                content_validated: true,
            })
            .await
            .unwrap();
        drop(organise_tx);

        let result = worker.run().await;
        assert!(result.is_ok());

        assert!(matches!(notify_rx.try_recv(), Ok(NotifyCmd::NewNotify)));
        assert!(
            notify_rx.try_recv().is_err(),
            "new work once per mining base"
        );
    }
    /// Two events that leave the mining base where it is send new work once.
    #[tokio::test]
    async fn test_new_work_once_per_mining_base() {
        let (organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        //* The startup seed finds no candidate block at the lower tip, so it
        //* scans from confirmed tip + 1.
        mock_chain_handle
            .expect_get_candidate_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup confirmation pass finds nothing to confirm.
        mock_chain_handle
            .expect_organise_block()
            .times(1)
            .returning(|| Ok(None));
        //* Each event is a first delivery: the block is not BlockValid yet.
        mock_chain_handle
            .expect_has_status()
            .returning(|_, _| false);
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads each newly confirmed block
        // back; this test is not about the share feed, so let it find
        // nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_clone()
            .return_once(MockChainStoreHandle::new);
        mock_chain_handle
            .expect_mark_block_valid()
            .returning(|_| Ok(()));
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(1),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::BlockValid,
                    chain: ChainMembership::Confirmed,
                })
            });
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(Some(5)));
        mock_chain_handle
            .expect_promote_block()
            .returning(|_| Ok(Some(5)));
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(5)));
        //* The startup lookup fails, so no work is sent before the event;
        //* after it the mining base is a block this test names.
        let mining_base = TestShareBlockBuilder::new()
            .nonce(0x0000ba5e)
            .build()
            .block_hash();
        let mut mining_base_lookups = 0;
        mock_chain_handle
            .expect_get_mining_base()
            .returning(move || {
                mining_base_lookups += 1;
                if mining_base_lookups == 1 {
                    Err(StoreError::NotFound("startup".to_string()))
                } else {
                    Ok(MiningBase {
                        blockhash: mining_base,
                        unvalidated_above: 0,
                    })
                }
            });
        mock_chain_handle
            .expect_is_share_recent()
            .returning(|_| true);
        mock_chain_handle.expect_is_current().returning(|| true);
        mock_chain_handle
            .expect_get_uncle_infos()
            .returning(|_| Vec::new());

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, mut notify_rx) = create_test_notify_channel();
        let worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        let share = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        organise_tx
            .send(OrganiseEvent::Block {
                share_block: share,
                content_validated: true,
            })
            .await
            .unwrap();
        let second_share = TestShareBlockBuilder::new().nonce(0xe9695792).build();
        organise_tx
            .send(OrganiseEvent::Block {
                share_block: second_share,
                content_validated: true,
            })
            .await
            .unwrap();
        drop(organise_tx);

        let result = worker.run().await;
        assert!(result.is_ok());

        assert!(matches!(notify_rx.try_recv(), Ok(NotifyCmd::NewNotify)));
        assert!(
            notify_rx.try_recv().is_err(),
            "new work once per mining base"
        );
    }

    #[tokio::test]
    async fn test_organise_worker_buffers_block_when_parent_above_confirmed_tip() {
        let (organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        mock_chain_handle.expect_is_candidate().returning(|_| false);
        //* New work is not under test: no mining base, so no NewNotify.
        mock_chain_handle
            .expect_get_mining_base()
            .returning(|| Err(StoreError::NotFound("not under test".to_string())));
        //* No candidate chain: the seed scans from confirmed tip + 1.
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(None));
        //* Each event is a first delivery: the block is not BlockValid yet.
        mock_chain_handle
            .expect_has_status()
            .returning(|_, _| false);
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads each newly confirmed block
        // back; this test is not about the share feed, so let it find
        // nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_clone()
            .return_once(MockChainStoreHandle::new);
        mock_chain_handle
            .expect_mark_block_valid()
            .returning(|_| Ok(()));
        mock_chain_handle
            .expect_share_block_exists()
            .returning(|_| false);
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(10),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::HeaderValid,
                    chain: ChainMembership::Candidate,
                })
            });
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(Some(5)));
        mock_chain_handle.expect_promote_block().never();
        mock_chain_handle
            .expect_organise_block()
            .returning(|| Ok(None));

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        let share = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        organise_tx
            .send(OrganiseEvent::Block {
                share_block: share,
                content_validated: true,
            })
            .await
            .unwrap();
        drop(organise_tx);

        let result = worker.run().await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_organise_worker_does_not_buffer_when_parent_at_confirmed_tip() {
        let (organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        //* New work is not under test: no mining base, so no NewNotify.
        mock_chain_handle
            .expect_get_mining_base()
            .returning(|| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup seed finds no candidate block at the lower tip, so it
        //* scans from confirmed tip + 1.
        mock_chain_handle
            .expect_get_candidate_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup confirmation pass finds nothing to confirm.
        mock_chain_handle
            .expect_organise_block()
            .times(1)
            .returning(|| Ok(None));
        //* Each event is a first delivery: the block is not BlockValid yet.
        mock_chain_handle
            .expect_has_status()
            .returning(|_, _| false);
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads the block back; this test is
        // not about the share feed, so let it find nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_clone()
            .return_once(MockChainStoreHandle::new);
        mock_chain_handle
            .expect_mark_block_valid()
            .returning(|_| Ok(()));
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(5),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::BlockValid,
                    chain: ChainMembership::Confirmed,
                })
            });
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(Some(5)));
        mock_chain_handle
            .expect_promote_block()
            .returning(|_| Ok(Some(6)));
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(6)));
        mock_chain_handle.expect_is_current().returning(|| true);
        mock_chain_handle
            .expect_get_uncle_infos()
            .returning(|_| Vec::new());

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        let share = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        organise_tx
            .send(OrganiseEvent::Block {
                share_block: share,
                content_validated: true,
            })
            .await
            .unwrap();
        drop(organise_tx);

        let result = worker.run().await;
        assert!(result.is_ok());
    }

    /// A promotion that confirms several blocks at once reports every one of
    /// them, each at its own height.
    ///
    /// `promote_block` returns the new confirmed *tip*, not the height of the
    /// block that triggered it. Reporting once, for the triggering share, at
    /// that tip height published the wrong height for it and left the rest of
    /// the confirmed prefix out of the share feed and the effort numerator
    /// entirely. A prefix confirms at once whenever confirmation was stalled --
    /// blocks validated while a lower one still lacked its body -- and then
    /// catches up.
    #[tokio::test]
    async fn test_confirming_a_prefix_reports_every_block_at_its_own_height() {
        let (_organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));

        // Blocks 5, 6 and 7 all confirm in the promotion triggered by block 5.
        let confirmed: Vec<ShareBlock> = (5..=7u32)
            .map(|height| {
                TestShareBlockBuilder::new()
                    .nonce(0xe9690000 + height)
                    .build()
            })
            .collect();
        let by_height: HashMap<u32, ShareBlock> =
            (5..=7u32).zip(confirmed.iter().cloned()).collect();
        let by_hash: HashMap<BlockHash, ShareBlock> = confirmed
            .iter()
            .map(|share| (share.block_hash(), share.clone()))
            .collect();

        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(4),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::BlockValid,
                    chain: ChainMembership::Confirmed,
                })
            });
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(7)));
        // Confirmed tip is 4 before the promotion and 7 after it.
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(Some(4)));
        mock_chain_handle
            .expect_mark_block_valid()
            .returning(|_| Ok(()));
        mock_chain_handle
            .expect_promote_block()
            .returning(|_| Ok(Some(7)));
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(move |height| Ok(by_height[&height].block_hash()));
        mock_chain_handle
            .expect_get_share_header()
            .returning(move |hash| Ok(by_hash[hash].header.clone()));
        mock_chain_handle.expect_is_current().returning(|| true);
        mock_chain_handle
            .expect_get_uncle_infos()
            .returning(|_| Vec::new());

        let monitoring_tx = create_monitoring_event_channel();
        let mut monitoring_rx = monitoring_tx.subscribe();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let mut worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        worker
            .process_share_block(confirmed[0].clone(), true)
            .await
            .unwrap();

        let mut reported = Vec::new();
        while let Ok(MonitoringEvent::Share(share_info)) = monitoring_rx.try_recv() {
            reported.push((share_info.blockhash, share_info.height));
        }

        let expected: Vec<(BlockHash, u32)> = (5..=7u32)
            .map(|height| (by_height_hash(&confirmed, height), height))
            .collect();
        assert_eq!(
            reported, expected,
            "every block the promotion confirmed must be reported at its own height"
        );
    }

    /// The block confirmed at `height` in the fixture above.
    fn by_height_hash(confirmed: &[ShareBlock], height: u32) -> BlockHash {
        confirmed[(height - 5) as usize].block_hash()
    }

    #[tokio::test]
    async fn test_confirmed_block_skips_effort_while_syncing() {
        let (organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        //* New work is not under test: no mining base, so no NewNotify.
        mock_chain_handle
            .expect_get_mining_base()
            .returning(|| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup seed finds no candidate block at the lower tip, so it
        //* scans from confirmed tip + 1.
        mock_chain_handle
            .expect_get_candidate_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup confirmation pass finds nothing to confirm.
        mock_chain_handle
            .expect_organise_block()
            .times(1)
            .returning(|| Ok(None));
        //* Each event is a first delivery: the block is not BlockValid yet.
        mock_chain_handle
            .expect_has_status()
            .returning(|_, _| false);
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        let share = TestShareBlockBuilder::new().nonce(0xe9695791).build();

        // This test is about the follow-up, so the newly confirmed block has
        // to be readable back.
        let share_hash = share.block_hash();
        let share_header = share.header.clone();
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(move |_| Ok(share_hash));
        mock_chain_handle
            .expect_get_share_header()
            .returning(move |_| Ok(share_header.clone()));
        mock_chain_handle
            .expect_clone()
            .return_once(MockChainStoreHandle::new);
        mock_chain_handle
            .expect_mark_block_valid()
            .returning(|_| Ok(()));
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(5),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::BlockValid,
                    chain: ChainMembership::Confirmed,
                })
            });
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(Some(5)));
        mock_chain_handle
            .expect_promote_block()
            .returning(|_| Ok(Some(6)));
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(6)));
        // Not current: the node is still syncing, so effort must not be recorded.
        mock_chain_handle.expect_is_current().returning(|| false);
        mock_chain_handle
            .expect_get_uncle_infos()
            .returning(|_| Vec::new());

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        // Hold a metrics handle so we can inspect it after the worker runs.
        let metrics = create_test_metrics_handle();
        let worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            metrics.clone(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        organise_tx
            .send(OrganiseEvent::Block {
                share_block: share,
                content_validated: true,
            })
            .await
            .unwrap();
        drop(organise_tx);

        let result = worker.run().await;
        assert!(result.is_ok());

        // The block was promoted, but because the chain was not current no
        // confirmed-share work was accumulated into the effort numerator.
        let pool_metrics = metrics.get_metrics().await;
        assert_eq!(pool_metrics.work_since_last_block, 0.0);
    }

    #[tokio::test]
    async fn test_confirmed_bitcoin_block_resets_block_effort() {
        let (organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        //* New work is not under test: no mining base, so no NewNotify.
        mock_chain_handle
            .expect_get_mining_base()
            .returning(|| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup seed finds no candidate block at the lower tip, so it
        //* scans from confirmed tip + 1.
        mock_chain_handle
            .expect_get_candidate_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup confirmation pass finds nothing to confirm.
        mock_chain_handle
            .expect_organise_block()
            .times(1)
            .returning(|| Ok(None));
        //* Each event is a first delivery: the block is not BlockValid yet.
        mock_chain_handle
            .expect_has_status()
            .returning(|_, _| false);
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        let mut share = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        share.header.bitcoin_header =
            bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest).header;

        // This test is about the follow-up, so the newly confirmed block has
        // to be readable back.
        let share_hash = share.block_hash();
        let share_header = share.header.clone();
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(move |_| Ok(share_hash));
        mock_chain_handle
            .expect_get_share_header()
            .returning(move |_| Ok(share_header.clone()));
        mock_chain_handle
            .expect_clone()
            .return_once(MockChainStoreHandle::new);
        mock_chain_handle
            .expect_mark_block_valid()
            .returning(|_| Ok(()));
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(5),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::BlockValid,
                    chain: ChainMembership::Confirmed,
                })
            });
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(Some(5)));
        mock_chain_handle
            .expect_promote_block()
            .returning(|_| Ok(Some(6)));
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(6)));
        mock_chain_handle.expect_is_current().returning(|| true);
        mock_chain_handle
            .expect_get_uncle_infos()
            .returning(|_| Vec::new());

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let metrics = create_test_metrics_handle();
        let worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            metrics.clone(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        // Make the confirmed share a real bitcoin block: the regtest genesis
        // header meets its own target, so is_bitcoin_block() is true.
        organise_tx
            .send(OrganiseEvent::Block {
                share_block: share,
                content_validated: true,
            })
            .await
            .unwrap();
        drop(organise_tx);

        let result = worker.run().await;
        assert!(result.is_ok());

        // A pool-wide block find from the share chain resets the effort
        // accumulator.
        let pool_metrics = metrics.get_metrics().await;
        assert_eq!(pool_metrics.work_since_last_block, 0.0);
    }

    #[tokio::test]
    async fn test_organise_worker_drains_buffered_block_after_promotion() {
        let (organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        //* New work is not under test: no mining base, so no NewNotify.
        mock_chain_handle
            .expect_get_mining_base()
            .returning(|| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup seed finds no candidate block at the lower tip, so it
        //* scans from confirmed tip + 1.
        mock_chain_handle
            .expect_get_candidate_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        //* Each event is a first delivery: the block is not BlockValid yet.
        mock_chain_handle
            .expect_has_status()
            .returning(|_, _| false);
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads the block back; this test is
        // not about the share feed, so let it find nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_clone()
            .return_once(MockChainStoreHandle::new);
        mock_chain_handle
            .expect_mark_block_valid()
            .returning(|_| Ok(()));

        // First call: block A has parent at height 100, tip is 5 -> buffer.
        // Second call: block B has parent at height 5, tip is 5 -> proceed.
        // Third call (during drain): block A re-checked, parent at 100 still.
        let metadata_call_count = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let metadata_counter = metadata_call_count.clone();
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(move |_| {
                let count = metadata_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let height = if count == 0 { 100 } else { 5 };
                Ok(BlockMetadata {
                    expected_height: Some(height),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::BlockValid,
                    chain: ChainMembership::Confirmed,
                })
            });

        // First call (should_buffer for block A): tip is 5 -> buffer.
        // Second call (should_buffer for block B): tip is 5 -> proceed.
        // Third call (drain after B promotes): tip is 100 -> drain A.
        // Fourth call (drain loop re-check): tip is 100 -> empty, stop.
        let tip_call_count = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let tip_counter = tip_call_count.clone();
        mock_chain_handle
            .expect_get_tip_height()
            .returning(move || {
                let count = tip_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let tip = if count < 2 { 5 } else { 100 };
                Ok(Some(tip))
            });

        mock_chain_handle
            .expect_organise_block()
            .returning(|| Ok(None));
        mock_chain_handle
            .expect_promote_block()
            .returning(|_| Ok(Some(100)));
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(100)));
        mock_chain_handle.expect_is_current().returning(|| true);
        mock_chain_handle
            .expect_get_uncle_infos()
            .returning(|_| Vec::new());

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        // Block A: parent height 100, will be buffered
        let share_a = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        organise_tx
            .send(OrganiseEvent::Block {
                share_block: share_a,
                content_validated: true,
            })
            .await
            .unwrap();

        // Block B: parent height 5, will proceed and promote
        let share_b = TestShareBlockBuilder::new().nonce(0xe9695792).build();
        organise_tx
            .send(OrganiseEvent::Block {
                share_block: share_b,
                content_validated: true,
            })
            .await
            .unwrap();
        drop(organise_tx);

        let result = worker.run().await;
        assert!(result.is_ok());

        // promote_block was called at least twice: once for B, once for
        // drained A. The mock allows unlimited calls.
    }

    /// A transient failure after the parent gate must leave the block buffered
    /// for a later drain. Dropping it loses a block that is already stored, so
    /// nothing re-fetches it and its children wait on a parent that will never
    /// be marked BlockValid.
    /// End to end for the wedge: a block fails transiently, is re-buffered
    /// under its parent's height, and is retried when a later event finds
    /// confirmation stalled. Without the retry the confirmed tip cannot move
    /// -- this block is what blocks it -- so no confirm-driven drain ever
    /// reaches it and the node stays wedged until a peer happens to resend.
    #[tokio::test]
    async fn test_stalled_confirmation_retries_the_block_wedging_it() {
        let (_organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads each newly confirmed block
        // back; this test is not about the share feed, so let it find
        // nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));

        // Parent is confirmed at height 5, so the block reaches promotion and
        // is buffered under height 5 when that fails.
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(5),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::BlockValid,
                    chain: ChainMembership::Confirmed,
                })
            });
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(6)));
        mock_chain_handle
            .expect_mark_block_valid()
            .returning(|_| Ok(()));
        // The confirmed tip stays at 5: this block is what stops it advancing.
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(Some(5)));
        mock_chain_handle
            .expect_organise_block()
            .returning(|| Ok(None));
        mock_chain_handle.expect_is_current().returning(|| false);
        mock_chain_handle
            .expect_get_uncle_infos()
            .returning(|_| Vec::new());

        // Promotion fails once, then succeeds -- a transient store failure.
        let promote_attempts = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let attempts = promote_attempts.clone();
        mock_chain_handle
            .expect_promote_block()
            .returning(move |_| {
                if attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                    Err(StoreError::Database("transient".to_string()))
                } else {
                    Ok(Some(6))
                }
            });

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let mut worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        let share = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let outcome = worker.process_share_block(share, true).await.unwrap();
        assert!(matches!(outcome, ProcessOutcome::NotAdvanced));
        assert_eq!(worker.pending_blocks.get(&5).map(Vec::len), Some(1));

        // A later event finds confirmation stalled and retries the wedging
        // block, which now promotes.
        worker.advance_confirmed_and_drain().await.unwrap();

        assert_eq!(
            promote_attempts.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "the wedging block must be re-attempted"
        );
        assert!(
            worker.pending_blocks.is_empty(),
            "a block that advances must leave the buffer"
        );
    }

    /// One block delivered repeatedly takes one buffer slot, not one per
    /// delivery.
    ///
    /// `handle_share_block` re-queues an already-stored block for validation
    /// each time a peer sends it, and `validate_share_block` only
    /// short-circuits on `BlockValid`, so a `HeaderValid` block is re-validated
    /// and re-emitted every time. Undeduped, replaying one observed share fills
    /// the buffer and `buffer_block` starts dropping live blocks -- which are
    /// already stored with their bodies, so no missing-data scan re-requests
    /// them and confirmation stops at their height.
    #[tokio::test]
    async fn test_repeated_delivery_takes_one_buffer_slot() {
        const DELIVERIES: usize = 16;

        let (_organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        mock_chain_handle.expect_is_candidate().returning(|_| false);
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads each newly confirmed block
        // back; this test is not about the share feed, so let it find
        // nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(None));
        // Parent is stored but only HeaderValid, so the block is buffered.
        mock_chain_handle
            .expect_share_block_exists()
            .returning(|_| false);
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(5),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::HeaderValid,
                    chain: ChainMembership::Candidate,
                })
            });

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let mut worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        let share = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        for _ in 0..DELIVERIES {
            let outcome = worker
                .process_share_block(share.clone(), true)
                .await
                .unwrap();
            assert!(matches!(outcome, ProcessOutcome::Buffered));
        }

        let buffered = worker
            .pending_blocks
            .get(&5)
            .expect("the block must be buffered under its parent height");
        assert_eq!(
            buffered.len(),
            1,
            "every delivery of the same block must share one slot"
        );
        assert_eq!(buffered[0].block_hash, share.block_hash());
    }

    #[tokio::test]
    async fn test_transient_promote_failure_rebuffers_the_block() {
        let (_organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads each newly confirmed block
        // back; this test is not about the share feed, so let it find
        // nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(None));

        // Parent is confirmed at height 5, so the block passes the parent gate
        // and reaches promotion.
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(5),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::BlockValid,
                    chain: ChainMembership::Confirmed,
                })
            });
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(6)));
        mock_chain_handle
            .expect_mark_block_valid()
            .returning(|_| Ok(()));
        // A store failure that says nothing about the block itself.
        mock_chain_handle
            .expect_promote_block()
            .returning(|_| Err(StoreError::Database("transient".to_string())));

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let mut worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        let share = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let blockhash = share.block_hash();
        let outcome = worker.process_share_block(share, true).await.unwrap();

        assert!(matches!(outcome, ProcessOutcome::NotAdvanced));
        let buffered = worker
            .pending_blocks
            .get(&5)
            .expect("block must be buffered under its parent height for retry");
        assert_eq!(buffered.len(), 1);
        assert_eq!(buffered[0].share_block.block_hash(), blockhash);
    }

    /// Build a worker whose parent gate passes at height 5 and whose candidate
    /// tip puts the block inside the PPLNS zone, driving `validate_mark_promote`
    /// with the given validator.
    fn worker_in_pplns_zone(
        share_validator: Arc<dyn ShareValidator + Send + Sync>,
    ) -> OrganiseWorker {
        let mut mock_chain_handle = MockChainStoreHandle::new();
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(None));
        // The confirmed-block follow-up reads the block back; this test is
        // not about the share feed, so let it find nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(5),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::BlockValid,
                    chain: ChainMembership::Confirmed,
                })
            });
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(6)));
        mock_chain_handle
            .expect_mark_block_valid()
            .returning(|_| Ok(()));
        mock_chain_handle
            .expect_promote_block()
            .returning(|_| Ok(None));

        let (_organise_tx, organise_rx) = create_organise_channel();
        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            share_validator,
            create_candidate_changed_signal(),
        )
    }

    /// A block the validation worker tiered below the PPLNS zone, but which is
    /// back inside the zone by the time the organise worker sees it, has its
    /// skipped content checks run before it can be marked BlockValid.
    ///
    /// The candidate tip can shorten between the two `check_pplns_zone` reads --
    /// a reorg onto a shorter branch, or a rebuild after an invalidation -- so
    /// re-deriving the tier here would confirm a block whose merkle root,
    /// coinbase, witness commitment and scripts were never checked.
    #[tokio::test]
    async fn test_below_zone_block_back_in_zone_runs_the_skipped_content_checks() {
        let mut mock_validator = MockDefaultShareValidator::new();
        mock_validator
            .expect_validate_share_block()
            .times(1)
            .returning(|_, _| Ok(()));
        mock_validator
            .expect_validate_with_chain_context()
            .times(1)
            .returning(|_, _, _| Ok(()));

        let mut worker = worker_in_pplns_zone(Arc::new(mock_validator));
        let share = TestShareBlockBuilder::new().nonce(0xe9695791).build();

        // content_validated = false: stage 1 ran validate_below_pplns_depth.
        let outcome = worker.process_share_block(share, false).await.unwrap();
        assert!(matches!(outcome, ProcessOutcome::Advanced(_)));
    }

    /// A block stage 1 already content-validated is not validated twice.
    #[tokio::test]
    async fn test_content_validated_block_skips_the_full_content_checks() {
        let mut mock_validator = MockDefaultShareValidator::new();
        mock_validator.expect_validate_share_block().never();
        mock_validator
            .expect_validate_with_chain_context()
            .times(1)
            .returning(|_, _, _| Ok(()));

        let mut worker = worker_in_pplns_zone(Arc::new(mock_validator));
        let share = TestShareBlockBuilder::new().nonce(0xe9695791).build();

        let outcome = worker.process_share_block(share, true).await.unwrap();
        assert!(matches!(outcome, ProcessOutcome::Advanced(_)));
    }

    /// A failed mark_invalid must not be reported as an invalidation.
    ///
    /// The whole batch is dropped uncommitted, so the block keeps its
    /// HeaderValid status and Candidate membership and confirmation still stops
    /// at its height. Returning Invalidated would send the caller to advance
    /// onto a rebuilt candidate chain that was never written, leaving the
    /// height wedged with one error line. The block is re-buffered so the
    /// verdict is re-attempted.
    #[tokio::test]
    async fn test_failed_mark_invalid_rebuffers_instead_of_reporting_invalidated() {
        let (_organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads each newly confirmed block
        // back; this test is not about the share feed, so let it find
        // nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(None));
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(5),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::BlockValid,
                    chain: ChainMembership::Confirmed,
                })
            });
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(6)));
        mock_chain_handle
            .expect_mark_invalid()
            .times(1)
            .returning(|_| Err(StoreError::Database("transient".to_string())));
        mock_chain_handle.expect_mark_block_valid().never();
        mock_chain_handle.expect_promote_block().never();

        let mut mock_validator = MockDefaultShareValidator::new();
        mock_validator
            .expect_validate_with_chain_context()
            .returning(|_, _, _| Err(ValidationError::consensus("rejected for test")));

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let mut worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            Arc::new(mock_validator),
            create_candidate_changed_signal(),
        );

        let share = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let blockhash = share.block_hash();
        let outcome = worker.process_share_block(share, true).await.unwrap();

        assert!(
            matches!(outcome, ProcessOutcome::NotAdvanced),
            "an uncommitted invalidation must not be reported as Invalidated"
        );
        let buffered = worker
            .pending_blocks
            .get(&5)
            .expect("the block must be re-buffered so the verdict is retried");
        assert_eq!(buffered[0].share_block.block_hash(), blockhash);
    }

    /// A failed mark_invalid on the InvalidBlock event path skips the confirmed
    /// chain follow-up: nothing was committed, so there is no rebuilt candidate
    /// chain to advance onto.
    #[tokio::test]
    async fn test_failed_mark_invalid_event_does_not_advance_confirmed() {
        let (_organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads each newly confirmed block
        // back; this test is not about the share feed, so let it find
        // nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(None));
        mock_chain_handle
            .expect_mark_invalid()
            .times(1)
            .returning(|_| Err(StoreError::Database("transient".to_string())));
        mock_chain_handle.expect_organise_block().never();

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let mut worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        let blockhash = TestShareBlockBuilder::new()
            .nonce(0xe9695791)
            .build()
            .block_hash();
        worker.handle_invalid_block_event(blockhash).await.unwrap();
    }

    /// A closed store writer channel is fatal, not a retry.
    #[tokio::test]
    async fn test_mark_invalid_channel_closed_is_fatal() {
        let (_organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads each newly confirmed block
        // back; this test is not about the share feed, so let it find
        // nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(None));
        mock_chain_handle
            .expect_mark_invalid()
            .returning(|_| Err(StoreError::ChannelClosed));
        mock_chain_handle.expect_organise_block().never();

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let mut worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        let blockhash = TestShareBlockBuilder::new()
            .nonce(0xe9695791)
            .build()
            .block_hash();
        assert!(worker.handle_invalid_block_event(blockhash).await.is_err());
    }

    /// An unresolvable chain-context failure drops the block instead of
    /// buffering it, and records no verdict.
    ///
    /// The buffer is keyed by parent height and drains only reach heights at or
    /// above the confirmed tip, so an entry whose parent is far below is never
    /// revisited: it would hold its slot until the buffer starts dropping live
    /// blocks. Marking it Invalid is not an option either -- a node retaining
    /// more of its window may judge the same block valid, and the verdict would
    /// bar its branch forever.
    #[tokio::test]
    async fn test_unresolvable_validation_error_drops_without_buffering() {
        let (_organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads each newly confirmed block
        // back; this test is not about the share feed, so let it find
        // nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(None));

        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(5),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::BlockValid,
                    chain: ChainMembership::Confirmed,
                })
            });
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(6)));
        // Neither a verdict nor a promotion may follow a drop.
        mock_chain_handle.expect_mark_invalid().never();
        mock_chain_handle.expect_mark_block_valid().never();
        mock_chain_handle.expect_promote_block().never();

        let mut mock_validator = MockDefaultShareValidator::new();
        mock_validator
            .expect_validate_with_chain_context()
            .returning(|_, _, _| {
                Err(ValidationError::unresolvable(
                    "PPLNS window for anchor is truncated by eviction",
                ))
            });

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let mut worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            Arc::new(mock_validator),
            create_candidate_changed_signal(),
        );

        let share = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let outcome = worker.process_share_block(share, true).await.unwrap();

        assert!(matches!(outcome, ProcessOutcome::Dropped));
        assert!(
            worker.pending_blocks.is_empty(),
            "an unresolvable block must not occupy a buffer slot it can never leave"
        );
    }

    /// A rejected status transition means the block is Pending or already
    /// Invalid. No retry can change that, so it must not be re-buffered --
    /// otherwise it is re-attempted on every drain of its parent's height.
    #[tokio::test]
    async fn test_invalid_status_transition_does_not_rebuffer() {
        let (_organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads each newly confirmed block
        // back; this test is not about the share feed, so let it find
        // nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(None));

        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(5),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::BlockValid,
                    chain: ChainMembership::Confirmed,
                })
            });
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(6)));
        mock_chain_handle.expect_mark_block_valid().returning(|_| {
            Err(StoreError::InvalidStatusTransition(
                "block is Invalid".to_string(),
            ))
        });
        mock_chain_handle.expect_promote_block().never();

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let mut worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        let share = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let outcome = worker.process_share_block(share, true).await.unwrap();

        assert!(matches!(outcome, ProcessOutcome::NotAdvanced));
        assert!(
            worker.pending_blocks.is_empty(),
            "a permanently failing block must not be queued for retry"
        );
    }

    #[tokio::test]
    async fn test_drain_reattempts_all_blocks_sharing_a_parent_height() {
        // Two distinct blocks buffered under the same parent height must both be
        // re-attempted when that height is drained -- the buffer keeps a Vec per
        // height, not a single block.
        let (_organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(None));
        // The confirmed-block follow-up reads the block back; this test is
        // not about the share feed, so let it find nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));

        // Parent is confirmed (Valid); the blocks sit below the PPLNS zone, so
        // no chain-context validation runs. They are still marked BlockValid
        // (prune-window blocks) and then promote directly.
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(5),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::BlockValid,
                    chain: ChainMembership::Confirmed,
                })
            });
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(200_000)));
        mock_chain_handle
            .expect_mark_block_valid()
            .returning(|_| Ok(()));

        let promote_count = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let promote_counter = promote_count.clone();
        mock_chain_handle
            .expect_promote_block()
            .returning(move |_| {
                promote_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(Some(6))
            });
        mock_chain_handle.expect_is_current().returning(|| false);
        mock_chain_handle
            .expect_get_uncle_infos()
            .returning(|_| Vec::new());

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let mut worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        // Two distinct blocks buffered under the same parent height (5).
        let share_a = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        let share_b = TestShareBlockBuilder::new().nonce(0xe9695792).build();
        worker.buffer_block(5, share_a, true);
        worker.buffer_block(5, share_b, true);

        worker.drain_pending_blocks(5).await.unwrap();

        // Both buffered blocks were re-attempted and promoted (neither was
        // overwritten by the other).
        assert_eq!(
            promote_count.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "both blocks sharing a parent height must be drained"
        );
    }

    /// Fail-first regression for the out-of-order stranding. Validation
    /// runs one tokio task per block, so a child's OrganiseEvent can be handled
    /// before its parent's. The child must still become BlockValid once the
    /// parent does -- otherwise the contiguous promotion prefix wedges at the
    /// stranded child, and confirmation (which the child blocks) can never
    /// revisit it.
    ///
    /// Layout: GP is confirmed (height 2); P (height 3) and C (height 4) are a
    /// candidate fork at/below the confirmed tip. C is delivered before P. On
    /// the pre-fix code C is validated immediately, gate-blocked to HeaderValid,
    /// and never re-marked. Here the worker must accept P even when validation
    /// has no capacity, then request C from the store once a slot opens.
    #[tokio::test]
    async fn test_out_of_order_child_becomes_valid_after_parent() {
        use std::collections::HashSet;
        use std::sync::Mutex;

        let (organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        mock_chain_handle.expect_is_candidate().return_const(true);
        //* New work is not under test: no mining base, so no NewNotify.
        mock_chain_handle
            .expect_get_mining_base()
            .returning(|| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup seed finds no candidate block at the lower tip, so it
        //* scans from confirmed tip + 1.
        mock_chain_handle
            .expect_get_candidate_at_height()
            .withf(|height| *height == 2)
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        //* Neither block has a verdict when its event arrives.
        mock_chain_handle
            .expect_has_status()
            .returning(|_, _| false);
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads each newly confirmed block
        // back; this test is not about the share feed, so let it find
        // nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_clone()
            .return_once(MockChainStoreHandle::new);

        let gp = TestShareBlockBuilder::new().nonce(0xe9695790).build();
        let gp_hash = gp.block_hash();
        let p = TestShareBlockBuilder::new()
            .prev_share_blockhash(gp_hash.to_string())
            .nonce(0xe9695791)
            .build();
        let p_hash = p.block_hash();
        let c = TestShareBlockBuilder::new()
            .prev_share_blockhash(p_hash.to_string())
            .nonce(0xe9695792)
            .build();
        let c_hash = c.block_hash();
        mock_chain_handle
            .expect_get_candidate_at_height()
            .withf(|height| *height == 4)
            .times(1)
            .return_once(move |_| Ok(c_hash));

        // Records which blocks have been marked BlockValid; the metadata mock
        // reflects the transition so a drained child sees a now-valid parent.
        let marked: Arc<Mutex<HashSet<BlockHash>>> = Arc::new(Mutex::new(HashSet::new()));

        let marked_meta = marked.clone();
        mock_chain_handle
            .expect_share_block_exists()
            .return_const(true);
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(move |hash| {
                let hash = *hash;
                let (height, status, chain) = if hash == gp_hash {
                    (2, Status::BlockValid, ChainMembership::Confirmed)
                } else if hash == p_hash {
                    let status = if marked_meta.lock().unwrap().contains(&p_hash) {
                        Status::BlockValid
                    } else {
                        Status::HeaderValid
                    };
                    (3, status, ChainMembership::Candidate)
                } else if hash == c_hash {
                    let status = if marked_meta.lock().unwrap().contains(&c_hash) {
                        Status::BlockValid
                    } else {
                        Status::HeaderValid
                    };
                    (4, status, ChainMembership::Candidate)
                } else {
                    (0, Status::BlockValid, ChainMembership::Confirmed)
                };
                Ok(BlockMetadata {
                    expected_height: Some(height),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status,
                    chain,
                })
            });
        let marked_mark = marked.clone();
        mock_chain_handle
            .expect_mark_block_valid()
            .returning(move |hash| {
                marked_mark.lock().unwrap().insert(hash);
                Ok(())
            });
        // Small candidate tip so heights 3 and 4 are inside the PPLNS zone.
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(5)));
        // The fork is not promotable yet (candidate, off the confirmed chain).
        mock_chain_handle
            .expect_promote_block()
            .returning(|_| Ok(None));
        // Buffering C triggers an opportunistic organise_block.
        mock_chain_handle
            .expect_organise_block()
            .returning(|| Ok(None));
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(Some(2)));

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        //* Hold the only validation slot until the worker accepts both events.
        let (validation_tx, mut validation_rx) = mpsc::channel(1);
        let occupied = validation_tx.clone().reserve_owned().await.unwrap();
        let worker = OrganiseWorker::new(
            organise_rx,
            validation_tx,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        // Deliver the child before the parent (out of order).
        organise_tx
            .send(OrganiseEvent::Block {
                share_block: c.clone(),
                content_validated: true,
            })
            .await
            .unwrap();
        organise_tx
            .send(OrganiseEvent::Block {
                share_block: p,
                content_validated: true,
            })
            .await
            .unwrap();
        let worker_task = tokio::spawn(worker.run());
        drop(
            organise_tx
                .reserve_many(organise_tx.max_capacity())
                .await
                .unwrap(),
        );
        //* Release the slot and replay the child requested from the store.
        drop(occupied);
        assert!(matches!(
            validation_rx.recv().await,
            Some(ValidationEvent::ValidateBlockHash(hash)) if hash == c_hash
        ));
        organise_tx
            .send(OrganiseEvent::Block {
                share_block: c,
                content_validated: true,
            })
            .await
            .unwrap();
        drop(organise_tx);
        worker_task.await.unwrap().unwrap();
        assert!(validation_rx.is_empty());

        let marked = marked.lock().unwrap();
        assert!(marked.contains(&p_hash), "parent P must be BlockValid");
        assert!(
            marked.contains(&c_hash),
            "child C must become BlockValid after its parent, not be stranded"
        );
    }

    /// When organise_block confirms a contiguous range of
    /// heights at once (common during sync), the Buffered/Invalidated follow-up
    /// must drain dependents buffered under the intermediate heights, not only
    /// the new top.
    ///
    /// C is buffered under intermediate height 7; organise_block advances the
    /// confirmed tip from 5 to 10. The drain must visit height 7 and process C.
    /// On the pre-fix code the drain started at the top (10) and walked only
    /// upward, skipping 6..9 and stranding C.
    #[tokio::test]
    async fn test_buffered_follow_up_drains_intermediate_confirmed_heights() {
        let (_organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        mock_chain_handle.expect_is_candidate().returning(|_| false);
        //* Each event is a first delivery: the block is not BlockValid yet.
        mock_chain_handle
            .expect_has_status()
            .returning(|_, _| false);
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads the block back; this test is
        // not about the share feed, so let it find nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));

        // Distinct parent hashes so the metadata mock can give T a Pending parent
        // (T buffers, triggering the follow-up) and C a Valid parent (C promotes).
        let t_parent = TestShareBlockBuilder::new()
            .nonce(0x0000aaaa)
            .build()
            .block_hash();
        let c_parent = TestShareBlockBuilder::new()
            .nonce(0x0000bbbb)
            .build()
            .block_hash();
        let share_t = TestShareBlockBuilder::new()
            .prev_share_blockhash(t_parent.to_string())
            .nonce(0x0000cccc)
            .build();
        let share_c = TestShareBlockBuilder::new()
            .prev_share_blockhash(c_parent.to_string())
            .nonce(0x0000dddd)
            .build();
        let c_hash = share_c.block_hash();

        mock_chain_handle
            .expect_share_block_exists()
            .returning(|_| false);
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(move |hash| {
                let (height, status, chain) = if *hash == t_parent {
                    (5, Status::HeaderValid, ChainMembership::Candidate)
                } else if *hash == c_parent {
                    (7, Status::BlockValid, ChainMembership::Confirmed)
                } else if *hash == c_hash {
                    (7, Status::HeaderValid, ChainMembership::Candidate)
                } else {
                    (0, Status::BlockValid, ChainMembership::Confirmed)
                };
                Ok(BlockMetadata {
                    expected_height: Some(height),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status,
                    chain,
                })
            });
        // Previous confirmed tip 5; organise_block confirms up to 10 in one call.
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(Some(5)));
        mock_chain_handle
            .expect_organise_block()
            .returning(|| Ok(Some(10)));
        // Large candidate tip so C (height 7) is below the PPLNS zone and promotes
        // without chain-context validation.
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(200_000)));
        mock_chain_handle
            .expect_mark_block_valid()
            .returning(|_| Ok(()));
        mock_chain_handle
            .expect_promote_block()
            .returning(|_| Ok(None));

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let mut worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        // C buffered under intermediate height 7 (between old tip 5 and new tip 10).
        worker.buffer_block(7, share_c, true);
        // T buffers (Pending parent), triggering the organise_block + drain follow-up.
        worker
            .handle_organise_block_event(share_t, true)
            .await
            .unwrap();

        assert!(
            !worker.pending_blocks.contains_key(&7),
            "dependent buffered under an intermediate confirmed height must be drained"
        );
    }

    /// A StoreAccess validation failure with a valid parent is fatal (data that
    /// must exist could not be read -- corruption or a bug). The block must NOT
    /// be marked Invalid, and the worker must stop with an error rather than
    /// silently diverge.
    #[tokio::test]
    async fn test_organise_worker_fatal_on_store_access_validation_error() {
        let (organise_tx, organise_rx) = create_organise_channel();
        let mut mock_chain_handle = MockChainStoreHandle::new();
        //* New work is not under test: no mining base, so no NewNotify.
        mock_chain_handle
            .expect_get_mining_base()
            .returning(|| Err(StoreError::NotFound("not under test".to_string())));
        //* The startup confirmation pass finds nothing to confirm.
        mock_chain_handle
            .expect_organise_block()
            .times(1)
            .returning(|| Ok(None));
        //* Each event is a first delivery: the block is not BlockValid yet.
        mock_chain_handle
            .expect_has_status()
            .returning(|_, _| false);
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        // The confirmed-block follow-up reads each newly confirmed block
        // back; this test is not about the share feed, so let it find
        // nothing and skip.
        mock_chain_handle
            .expect_get_confirmed_at_height()
            .returning(|_| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(None));
        mock_chain_handle
            .expect_clone()
            .return_once(MockChainStoreHandle::new);
        // Parent is valid and the block is in the PPLNS zone, so validation runs.
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(10),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::BlockValid,
                    chain: ChainMembership::Confirmed,
                })
            });
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(10)));
        // Must not mark Invalid/BlockValid, must not promote.
        mock_chain_handle.expect_mark_invalid().never();
        mock_chain_handle.expect_mark_block_valid().never();
        mock_chain_handle.expect_promote_block().never();

        let mut mock_validator = MockDefaultShareValidator::new();
        mock_validator
            .expect_validate_with_chain_context()
            .returning(|_, _, _| Err(ValidationError::store_access("store read failed")));
        let share_validator: Arc<dyn ShareValidator + Send + Sync> = Arc::new(mock_validator);

        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            share_validator,
            create_candidate_changed_signal(),
        );

        let share = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        organise_tx
            .send(OrganiseEvent::Block {
                share_block: share,
                content_validated: true,
            })
            .await
            .unwrap();
        drop(organise_tx);

        let result = worker.run().await;
        assert!(
            result.is_err(),
            "a store error with a valid parent must be fatal"
        );
    }

    /// A block whose parent is HeaderValid with its body stored (stranded) is
    /// buffered, and the parent's validation is re-driven so it can be promoted.
    #[tokio::test]
    async fn test_stranded_parent_is_redriven_and_child_buffered() {
        let parent_hash = TestShareBlockBuilder::new()
            .nonce(0x11111111)
            .build()
            .block_hash();
        let child = TestShareBlockBuilder::new()
            .nonce(0x22222222)
            .prev_share_blockhash(parent_hash.to_string())
            .build();

        let mut mock_chain_handle = MockChainStoreHandle::new();
        mock_chain_handle.expect_is_candidate().returning(|_| false);
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(5),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::HeaderValid,
                    chain: ChainMembership::Candidate,
                })
            });
        mock_chain_handle
            .expect_share_block_exists()
            .returning(|_| true);
        mock_chain_handle.expect_is_current().returning(|| false);

        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(Some(5)));
        mock_chain_handle
            .expect_organise_block()
            .returning(|| Ok(None));

        let (_organise_tx, organise_rx) = create_organise_channel();
        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let (validation_tx, mut validation_rx) = create_validation_channel();
        let mut worker = OrganiseWorker::new(
            organise_rx,
            validation_tx,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        let outcome = worker
            .process_share_block(child, true)
            .await
            .expect("process_share_block");
        assert!(matches!(outcome, ProcessOutcome::Buffered));

        match validation_rx.try_recv() {
            Ok(ValidationEvent::ValidateBlockHash(hash)) => assert_eq!(hash, parent_hash),
            Ok(ValidationEvent::ValidateShareBlock(_)) => {
                panic!("expected ValidateBlockHash, got ValidateShareBlock")
            }
            Err(error) => {
                panic!("expected a re-drive event for the stranded parent, got {error:?}")
            }
        }
        assert_eq!(worker.pending_blocks.get(&5).map(Vec::len), Some(1));

        worker.advance_confirmed_and_drain().await.unwrap();
        assert_eq!(worker.pending_blocks.get(&5).map(Vec::len), Some(1));
        assert!(
            validation_rx.is_empty(),
            "a drain without progress must not queue the parent again"
        );
    }

    /// A block whose parent is HeaderValid but whose body has not arrived is
    /// buffered without re-driving: there is nothing yet to re-validate.
    #[tokio::test]
    async fn test_waiting_parent_is_not_redriven() {
        let parent_hash = TestShareBlockBuilder::new()
            .nonce(0x33333333)
            .build()
            .block_hash();
        let child = TestShareBlockBuilder::new()
            .nonce(0x44444444)
            .prev_share_blockhash(parent_hash.to_string())
            .build();

        let mut mock_chain_handle = MockChainStoreHandle::new();
        mock_chain_handle.expect_is_candidate().returning(|_| false);
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        mock_chain_handle
            .expect_get_block_metadata()
            .returning(|_| {
                Ok(BlockMetadata {
                    expected_height: Some(7),
                    chain_work: bitcoin::Work::from_be_bytes([0u8; 32]),
                    status: Status::HeaderValid,
                    chain: ChainMembership::Candidate,
                })
            });
        mock_chain_handle
            .expect_share_block_exists()
            .returning(|_| false);

        let (_organise_tx, organise_rx) = create_organise_channel();
        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let (validation_tx, mut validation_rx) = create_validation_channel();
        let mut worker = OrganiseWorker::new(
            organise_rx,
            validation_tx,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        let outcome = worker
            .process_share_block(child, true)
            .await
            .expect("process_share_block");
        assert!(matches!(outcome, ProcessOutcome::Buffered));
        assert!(
            validation_rx.try_recv().is_err(),
            "a waiting parent must not be re-driven"
        );
        assert_eq!(worker.pending_blocks.get(&7).map(Vec::len), Some(1));
    }

    /// At startup the worker re-drives validation for the stranded run from
    /// where the candidate chain leaves the confirmed chain, so a restart
    /// resumes promotion with no peer re-send.
    #[tokio::test]
    async fn test_startup_seed_redrives_stranded_run() {
        let stranded: Vec<BlockHash> = vec![
            TestShareBlockBuilder::new()
                .nonce(0x55555555)
                .build()
                .block_hash(),
            TestShareBlockBuilder::new()
                .nonce(0x66666666)
                .build()
                .block_hash(),
            TestShareBlockBuilder::new()
                .nonce(0x77777777)
                .build()
                .block_hash(),
        ];

        let mut mock_chain_handle = MockChainStoreHandle::new();
        //* New work is not under test: no mining base, so no NewNotify.
        mock_chain_handle
            .expect_get_mining_base()
            .returning(|| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(Some(10)));
        let seed = stranded.clone();
        //* The candidate chain is a shorter fork, tip at 9, below the confirmed
        //* tip at 10; walking down from its tip meets confirmed at height 6.
        let fork_tip = TestShareBlockBuilder::new()
            .nonce(0x88888888)
            .build()
            .block_hash();
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(9)));
        mock_chain_handle
            .expect_get_candidate_at_height()
            .withf(|height| *height == 9)
            .returning(move |_| Ok(fork_tip));
        mock_chain_handle
            .expect_find_fork_point_height()
            .withf(move |hash| *hash == fork_tip)
            .returning(|_| Ok(Some(6)));
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(move |from_height, limit| {
                assert_eq!(from_height, 7, "seed scans from above the fork point");
                assert_eq!(limit, REVALIDATION_WINDOW);
                Ok(seed.clone())
            });
        mock_chain_handle
            .expect_organise_block()
            .times(1)
            .returning(|| Ok(None));

        let (organise_tx, organise_rx) = create_organise_channel();
        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let (validation_tx, mut validation_rx) = create_validation_channel();
        let worker = OrganiseWorker::new(
            organise_rx,
            validation_tx,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        // Close the organise channel so run() exits once the seed has fired.
        drop(organise_tx);
        worker.run().await.expect("run");

        for expected in stranded {
            match validation_rx.try_recv() {
                Ok(ValidationEvent::ValidateBlockHash(hash)) => assert_eq!(hash, expected),
                Ok(ValidationEvent::ValidateShareBlock(_)) => {
                    panic!("expected ValidateBlockHash, got ValidateShareBlock")
                }
                Err(error) => panic!("expected a seeded re-drive event, got {error:?}"),
            }
        }
        assert!(
            validation_rx.try_recv().is_err(),
            "seed must emit exactly the stranded run"
        );
    }

    /// A quiet node must resume the next window without a new block from a peer.
    #[tokio::test]
    async fn test_startup_revalidation_continues_after_a_full_window() {
        let last = TestShareBlockBuilder::new().nonce(1).build();
        let next = TestShareBlockBuilder::new().nonce(2).build();
        let next_hash = next.block_hash();
        let remaining = TestShareBlockBuilder::new().nonce(3).build().block_hash();
        let mut window: Vec<_> = (0..REVALIDATION_WINDOW - 1)
            .map(|height| BlockHash::hash(&height.to_le_bytes()))
            .collect();
        window.push(last.block_hash());

        let mut chain = MockChainStoreHandle::new();
        chain.expect_get_tip_height().returning(|| Ok(None));
        chain
            .expect_get_candidate_blocks_needing_validation()
            .times(1)
            .return_once(move |_, _| Ok(window));
        chain
            .expect_get_candidate_blocks_needing_validation()
            .times(1)
            .return_once(move |_, _| Ok(vec![next_hash, remaining]));
        chain
            .expect_get_candidate_blocks_needing_validation()
            .times(1)
            .return_once(move |_, _| Ok(vec![remaining]));
        chain.expect_get_block_metadata().returning(|_| {
            Ok(parent_metadata(
                Status::HeaderValid,
                ChainMembership::Candidate,
            ))
        });
        chain
            .expect_get_candidate_tip_height()
            .returning(|| Ok(None));
        chain
            .expect_mark_block_valid()
            .times(2)
            .returning(|_| Ok(()));
        chain
            .expect_promote_block()
            .times(2)
            .returning(|_| Ok(None));

        let (validation_tx, mut validation_rx) = create_validation_channel();
        let mut worker = OrganiseWorker::new(
            create_organise_channel().1,
            validation_tx.clone(),
            chain,
            create_monitoring_event_channel(),
            create_test_notify_channel().0,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );
        worker.seed_revalidation().unwrap();
        let mut queued = Vec::with_capacity(REVALIDATION_WINDOW);
        assert_eq!(validation_rx.len(), REVALIDATION_WINDOW);
        validation_rx
            .recv_many(&mut queued, REVALIDATION_WINDOW)
            .await;

        let _all_but_one_slot = validation_tx
            .try_reserve_many(validation_tx.max_capacity() - 1)
            .unwrap();
        worker
            .validate_mark_promote(last, REVALIDATION_WINDOW as u32 - 1, true)
            .await
            .unwrap();
        assert!(matches!(
            validation_rx.try_recv(),
            Ok(ValidationEvent::ValidateBlockHash(hash)) if hash == next_hash
        ));

        worker
            .validate_mark_promote(next, REVALIDATION_WINDOW as u32, true)
            .await
            .unwrap();
        assert!(matches!(
            validation_rx.try_recv(),
            Ok(ValidationEvent::ValidateBlockHash(hash)) if hash == remaining
        ));
        assert!(validation_rx.is_empty());
    }

    /// A store read failure while reading the confirmed tip at startup is fatal:
    /// it must not be silently treated as an empty chain, which would run a
    /// full-history recovery scan and continue past a real store fault.
    #[tokio::test]
    async fn revalidation_propagates_store_read_errors() {
        let mut mock_chain_handle = MockChainStoreHandle::new();
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Err(StoreError::Database("simulated read failure".to_string())));

        let (_organise_tx, organise_rx) = create_organise_channel();
        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        mock_chain_handle
            .expect_get_candidate_at_height()
            .returning(|_| Err(StoreError::Database("candidate read failure".into())));
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Err(StoreError::Database("candidate tip read failure".into())));
        let (validation_tx, validation_rx) = create_validation_channel();
        let mut worker = OrganiseWorker::new(
            organise_rx,
            validation_tx,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        assert!(worker.defer_startup(1).is_err());
        worker.deferred_through = 2;
        assert!(worker.restart_deferred().is_err());
        worker.next_deferred = Some(1);
        assert!(worker.next_wakeup().await.is_err());
        assert!(validation_rx.is_empty());
        let result = worker.run().await;
        assert!(
            result.is_err(),
            "a confirmed-tip read error at startup must be fatal, not a full-history scan"
        );
    }

    /// At startup the worker runs one confirmation pass before any event: a
    /// restart between `mark_block_valid` and `promote_block` leaves a
    /// BlockValid candidate unconfirmed, and validation and organise both skip
    /// BlockValid blocks, so nothing else would retry it.
    #[tokio::test]
    async fn test_startup_runs_confirmation_pass() {
        let mut mock_chain_handle = MockChainStoreHandle::new();
        //* New work is not under test: no mining base, so no NewNotify.
        mock_chain_handle
            .expect_get_mining_base()
            .returning(|| Err(StoreError::NotFound("not under test".to_string())));
        mock_chain_handle
            .expect_get_tip_height()
            .returning(|| Ok(Some(10)));
        //* The candidate chain extends the confirmed tip: the fork point walk
        //* from the candidate block at height 10 ends at that block.
        let confirmed_tip = TestShareBlockBuilder::new()
            .nonce(0x99999999)
            .build()
            .block_hash();
        mock_chain_handle
            .expect_get_candidate_tip_height()
            .returning(|| Ok(Some(12)));
        mock_chain_handle
            .expect_get_candidate_at_height()
            .withf(|height| *height == 10)
            .returning(move |_| Ok(confirmed_tip));
        mock_chain_handle
            .expect_find_fork_point_height()
            .returning(|_| Ok(Some(10)));
        mock_chain_handle
            .expect_get_candidate_blocks_needing_validation()
            .returning(|_, _| Ok(Vec::new()));
        //* The pass asks the store to confirm, once, with no event received.
        mock_chain_handle
            .expect_organise_block()
            .times(1)
            .returning(|| Ok(None));

        let (organise_tx, organise_rx) = create_organise_channel();
        let monitoring_tx = create_monitoring_event_channel();
        let (notify_tx, _notify_rx) = create_test_notify_channel();
        let worker = OrganiseWorker::new(
            organise_rx,
            create_validation_channel().0,
            mock_chain_handle,
            monitoring_tx,
            notify_tx,
            create_test_metrics_handle(),
            create_test_pplns_window(),
            stub_share_validator_with_success(),
            create_candidate_changed_signal(),
        );

        //* No event is ever sent: the channel closes straight away.
        drop(organise_tx);
        worker.run().await.expect("run");
    }
}
