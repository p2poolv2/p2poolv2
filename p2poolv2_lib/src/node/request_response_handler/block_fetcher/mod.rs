// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Concurrent block fetcher for downloading blocks from peers.
//!
//! After header sync builds the candidate chain, the BlockFetcher
//! distributes `GetData::Block` requests across connected peers and
//! tracks in-flight requests with timeouts. When a block is received,
//! the corresponding in-flight entry is removed.

mod peer_selector;

use crate::node::SwarmSend;
use crate::node::messages::{GetData, Message};
use bitcoin::BlockHash;
use libp2p::PeerId;
use libp2p::request_response::ResponseChannel;
use peer_selector::PeerSelector;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

/// Maximum number of in-flight block requests per peer.
const MAX_IN_FLIGHT_PER_PEER: usize = 16;

/// Initial in flight tracker capacity
const INITIAL_IN_FLIGHT_CAPACITY: usize = 64;

/// Default timeout for a single block request before retrying.
/// Should remain same as libp2p request timeout.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// How often the fetcher checks for timed-out requests.
const TICK_INTERVAL: Duration = Duration::from_secs(5);

/// Channel capacity for block fetcher events.
const BLOCK_FETCHER_CHANNEL_CAPACITY: usize = 8192;

/// Number of blockhashes moved from the backlog into the pending
/// queue at a time. The next batch is loaded only after the current
/// batch is fully dispatched and all responses have been received,
/// bounding memory in the downstream block receiver.
pub(crate) const FETCH_BATCH_SIZE: usize = 1000;

/// A blockhash queued for fetching, with an optional preferred peer
/// that is known to have the block body (the inv/headers source).
/// When preferred_peer is Some, dispatch targets that peer first.
/// When None, round-robin is used for load distribution.
struct PendingBlock {
    blockhash: BlockHash,
    preferred_peer: Option<PeerId>,
    /// A retry after an overflow peer had no copy must wait for the source.
    source_only: bool,
}

/// Events sent to the block fetcher from p2p message handlers.
pub enum BlockFetcherEvent {
    /// Blocks identified by handle_share_headers.
    /// The peer_id is always added to the peer selector.
    /// When use_peer is true, blocks are fetched from this peer
    /// (steady-state: peer announced the block and has the body).
    /// When false, round-robin distributes across peers (initial sync).
    FetchBlocks {
        blockhashes: Vec<BlockHash>,
        peer_id: PeerId,
        use_peer: bool,
    },
    /// A block request completed (received or already stored) and can be removed from in-flight.
    BlockRequestCompleted(BlockHash),
    /// A peer answered without a usable block: NotFound, or a block that
    /// failed the arrival gates. Clears the request only when it is in
    /// flight to that same peer.
    BlockNotDelivered {
        blockhash: BlockHash,
        peer_id: PeerId,
    },
    /// Peers list updated -- used for round-robin distribution.
    PeersUpdated(Vec<PeerId>),
    /// A peer disconnected and should be removed from the selector.
    PeerRemoved(PeerId),
}

impl fmt::Display for BlockFetcherEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BlockFetcherEvent::FetchBlocks {
                blockhashes,
                peer_id,
                use_peer,
            } => write!(
                formatter,
                "FetchBlocks({} hashes, peer={}, use_peer={})",
                blockhashes.len(),
                peer_id,
                use_peer
            ),
            BlockFetcherEvent::BlockRequestCompleted(hash) => {
                write!(formatter, "BlockRequestCompleted({hash})")
            }
            BlockFetcherEvent::BlockNotDelivered { blockhash, peer_id } => {
                write!(formatter, "BlockNotDelivered({blockhash}, peer={peer_id})")
            }
            BlockFetcherEvent::PeersUpdated(peers) => {
                write!(formatter, "PeersUpdated({} peers)", peers.len())
            }
            BlockFetcherEvent::PeerRemoved(peer_id) => {
                write!(formatter, "PeerRemoved({peer_id})")
            }
        }
    }
}

/// Sender half of the block fetcher channel.
pub type BlockFetcherHandle = mpsc::Sender<BlockFetcherEvent>;

/// Receiver half of the block fetcher channel.
pub type BlockFetcherReceiver = mpsc::Receiver<BlockFetcherEvent>;

/// Create a block fetcher channel with bounded capacity.
pub fn create_block_fetcher_channel() -> (BlockFetcherHandle, BlockFetcherReceiver) {
    mpsc::channel(BLOCK_FETCHER_CHANNEL_CAPACITY)
}

/// Tracks a single in-flight block request.
struct InFlightRequest {
    peer_id: PeerId,
    requested_at: Instant,
    /// Present only for a request diverted to a different peer at capacity.
    retry_source: Option<PeerId>,
}

/// Error raised by block fetcher.
#[derive(Debug)]
pub struct BlockFetcherError {
    message: String,
}

impl fmt::Display for BlockFetcherError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "BlockFetcherError: {}", self.message)
    }
}

impl std::error::Error for BlockFetcherError {}

/// Concurrent block fetcher that distributes requests across peers.
///
/// Receives `BlockFetcherEvent` values and sends `GetData::Block`
/// requests to peers via `swarm_tx`. Tracks in-flight requests and
/// retries timed-out requests from different peers.
pub struct BlockFetcher {
    event_rx: BlockFetcherReceiver,
    swarm_tx: mpsc::Sender<SwarmSend<ResponseChannel<Message>>>,
    /// Blockhashes that have been requested -- inflight
    in_flight: HashMap<BlockHash, InFlightRequest>,
    /// Blocks waiting to be requested (not yet in-flight).
    /// Holds at most one batch of FETCH_BATCH_SIZE entries.
    pending: VecDeque<PendingBlock>,
    /// Blocks that have not yet been moved into `pending`.
    /// Batches of FETCH_BATCH_SIZE are promoted when the current
    /// batch is fully processed (pending and in_flight both empty).
    backlog: VecDeque<PendingBlock>,
    /// Membership index over `backlog` + `pending` + `in_flight`: a blockhash
    /// we still want to fetch. Kept so `is_known` and completion are O(1)
    /// instead of scanning the queues (an initial sync enqueues ~100k hashes;
    /// a linear scan per hash is quadratic). The `VecDeque`s remain the ordered
    /// source of truth; this set never dictates order. An entry may leave this
    /// set while a stale copy is still sitting in a queue -- such an entry is
    /// skipped when it reaches the front of `pending` (lazy deletion), so
    /// removal is O(1) too.
    queued: HashSet<BlockHash>,
    /// Peer selection with round-robin distribution and capacity tracking.
    peer_selector: PeerSelector,
}

impl BlockFetcher {
    /// Creates a new block fetcher.
    pub fn new(
        event_rx: BlockFetcherReceiver,
        swarm_tx: mpsc::Sender<SwarmSend<ResponseChannel<Message>>>,
    ) -> Self {
        Self {
            event_rx,
            swarm_tx,
            in_flight: HashMap::with_capacity(INITIAL_IN_FLIGHT_CAPACITY),
            pending: VecDeque::new(),
            backlog: VecDeque::new(),
            queued: HashSet::new(),
            peer_selector: PeerSelector::new(),
        }
    }

    /// Runs the block fetcher until the channel closes or a fatal error is encountered.
    pub async fn run(mut self) -> Result<(), BlockFetcherError> {
        info!("Block fetcher started");
        let mut tick_interval = tokio::time::interval(TICK_INTERVAL);

        loop {
            tokio::select! {
                event = self.event_rx.recv() => {
                    match event {
                        Some(BlockFetcherEvent::FetchBlocks { blockhashes, peer_id, use_peer }) => {
                            self.handle_fetch_blocks(blockhashes, peer_id, use_peer).await;
                        }
                        Some(BlockFetcherEvent::BlockRequestCompleted(blockhash)) => {
                            self.handle_block_request_completed(blockhash);
                            self.dispatch_pending_requests().await;
                            self.refill_pending_from_backlog().await;
                        }
                        Some(BlockFetcherEvent::BlockNotDelivered { blockhash, peer_id }) => {
                            self.handle_block_not_delivered(blockhash, peer_id);
                            self.dispatch_pending_requests().await;
                            self.refill_pending_from_backlog().await;
                        }
                        Some(BlockFetcherEvent::PeersUpdated(peers)) => {
                            debug!("Peers list updated in block fetcher");
                            self.peer_selector.update_peers(peers);
                        }
                        Some(BlockFetcherEvent::PeerRemoved(peer_id)) => {
                            self.handle_peer_removed(peer_id);
                        }
                        None => {
                            info!("Block fetcher stopped -- channel closed");
                            return Ok(());
                        }
                    }
                }
                _ = tick_interval.tick() => {
                    self.retry_timed_out_requests().await;
                    self.dispatch_pending_requests().await;
                    self.refill_pending_from_backlog().await;
                }
            }
        }
    }

    /// Check whether a blockhash is already tracked (backlog, pending, or
    /// in-flight). O(1) via the `queued` index. `FetchBlocks` re-sends the full
    /// missing set on every header-sync completion, so without this dedup the
    /// same hashes would be re-queued and re-requested repeatedly.
    fn is_known(&self, blockhash: &BlockHash) -> bool {
        self.queued.contains(blockhash)
    }

    /// Handle a FetchBlocks event by adding new blockhashes to the
    /// backlog and refilling pending if the current batch is done.
    async fn handle_fetch_blocks(
        &mut self,
        blockhashes: Vec<BlockHash>,
        peer_id: PeerId,
        use_peer: bool,
    ) {
        debug!(
            "Block fetcher received {} blockhashes to fetch from peer {}, use_peer: {}",
            blockhashes.len(),
            peer_id,
            use_peer
        );

        self.peer_selector.add_peer(peer_id);

        let preferred_peer = if use_peer { Some(peer_id) } else { None };

        for blockhash in blockhashes {
            if !self.is_known(&blockhash) {
                self.backlog.push_back(PendingBlock {
                    blockhash,
                    preferred_peer,
                    source_only: false,
                });
                self.queued.insert(blockhash);
            }
        }

        self.refill_pending_from_backlog().await;
    }

    /// Remove a blockhash from tracking when its request completes (received,
    /// not found, or arrived out of band via broadcast).
    ///
    /// Dropping it from `queued` is enough: any stale copy still sitting in
    /// `pending`/`backlog` is skipped when it reaches the front (see
    /// `dispatch_pending_requests`), so this stays O(1) rather than scanning
    /// the queues.
    fn handle_block_request_completed(&mut self, blockhash: BlockHash) {
        if let Some(request) = self.in_flight.remove(&blockhash) {
            debug!("Block request completed, removed from in-flight: {blockhash}");
            self.peer_selector.record_completion(request.peer_id);
        }
        self.queued.remove(&blockhash);
    }

    /// Handle an answer from `peer_id` that delivered no usable block for
    /// `blockhash`: a NotFound, or a block that failed the arrival gates.
    ///
    /// Only the peer the request is in flight to can clear it; header sync
    /// lists the hash again if it is still missing. An answer from any other
    /// peer, or for a hash not in flight, is ignored, so a peer cannot cancel
    /// a fetch it was never asked for. An ignored request still completes or
    /// times out on its own.
    ///
    /// A fallback peer can be on another branch. If it has no usable copy,
    /// try the announcing peer once without waiting for a new header.
    fn handle_block_not_delivered(&mut self, blockhash: BlockHash, peer_id: PeerId) {
        let Some(request) = self
            .in_flight
            .get(&blockhash)
            .filter(|request| request.peer_id == peer_id)
        else {
            debug!("Ignoring undelivered block {blockhash} from peer {peer_id} that was not asked");
            return;
        };
        let retry_source = request.retry_source;
        self.handle_block_request_completed(blockhash);
        if let Some(source) = retry_source.filter(|source| self.peer_selector.has_peer(source)) {
            debug!("Retrying undelivered block {blockhash} with its announcing peer");
            self.queued.insert(blockhash);
            self.pending.push_back(PendingBlock {
                blockhash,
                preferred_peer: Some(source),
                source_only: true,
            });
        }
    }

    /// Remove a disconnected peer from the selector and drop any
    /// in-flight requests that were assigned to it.
    ///
    /// In-flight requests are intentionally not re-queued to other
    /// peers. A peer may have sent cheap headers and then disconnected,
    /// and propagating those requests to other peers who do not have
    /// the blocks would waste their bandwidth.
    fn handle_peer_removed(&mut self, peer_id: PeerId) {
        debug!("Removing peer {peer_id} from block fetcher");
        self.peer_selector.remove_peer(&peer_id);

        let dropped: Vec<BlockHash> = self
            .in_flight
            .iter()
            .filter(|(_, request)| request.peer_id == peer_id)
            .map(|(blockhash, _)| *blockhash)
            .collect();

        for blockhash in &dropped {
            self.in_flight.remove(blockhash);
            // Drop from the membership index too, otherwise the block is
            // neither queued nor in-flight yet still counts as known, so a
            // later FetchBlocks could never re-request it. Not re-queued here
            // by design (see the doc comment above).
            self.queued.remove(blockhash);
        }

        if !dropped.is_empty() {
            debug!(
                "Dropped {} in-flight requests from removed peer {peer_id}",
                dropped.len()
            );
        }

        for entry in &mut self.pending {
            if entry.preferred_peer == Some(peer_id) {
                entry.preferred_peer = None;
            }
        }
        for entry in &mut self.backlog {
            if entry.preferred_peer == Some(peer_id) {
                entry.preferred_peer = None;
            }
        }
    }

    /// Move the next batch of blockhashes from the backlog into
    /// pending when the current batch is fully processed.
    async fn refill_pending_from_backlog(&mut self) {
        if !self.pending.is_empty() || !self.in_flight.is_empty() {
            return;
        }
        if self.backlog.is_empty() {
            return;
        }

        let batch_size = FETCH_BATCH_SIZE.min(self.backlog.len());
        self.pending.extend(self.backlog.drain(..batch_size));

        debug!(
            "Loaded batch of {} blocks from backlog ({} remaining)",
            self.pending.len(),
            self.backlog.len()
        );

        self.dispatch_pending_requests().await;
    }

    /// Send GetData::Block requests for pending blockhashes,
    /// respecting per-peer in-flight limits.  Send GetData::Block
    /// requests for pending blocks, respecting per-peer in-flight
    /// limits. When a pending block has a preferred peer
    /// (steady-state inv handling), dispatch to that peer.  Otherwise
    /// use round-robin (initial sync / retry).
    /// Only an unanswered fallback is pinned to the original source. Give
    /// other peers a turn if that source still has no capacity.
    async fn dispatch_pending_requests(&mut self) {
        if !self.peer_selector.has_peers() || self.pending.is_empty() {
            return;
        }

        let mut dispatch_count = 0usize;

        let mut remaining = self.pending.len();
        while remaining > 0
            && let Some(pending_block) = self.pending.front()
        {
            remaining -= 1;
            let blockhash = pending_block.blockhash;
            let preferred_peer = pending_block.preferred_peer;

            // Lazy deletion: skip an entry whose block already completed (no
            // longer in `queued`) or is already being fetched under another
            // entry (in `in_flight`). Popping it here is how completion stays
            // O(1) without scanning the queues.
            if !self.queued.contains(&blockhash) || self.in_flight.contains_key(&blockhash) {
                self.pending.pop_front();
                continue;
            }

            let peer_id = if pending_block.source_only {
                let Some(source) = preferred_peer.filter(|peer| self.peer_selector.has_peer(peer))
                else {
                    self.pending.pop_front();
                    self.queued.remove(&blockhash);
                    continue;
                };
                if !self.peer_selector.peer_has_capacity(&source) {
                    self.pending.rotate_left(1);
                    continue;
                }
                source
            } else {
                let Some(peer) = self.select_peer_for_block(preferred_peer) else {
                    return;
                };
                peer
            };

            let message = Message::GetData(GetData::Block(blockhash));
            debug!("Sending GetData for {blockhash}");
            if let Err(send_error) = self
                .swarm_tx
                .send(SwarmSend::Request(peer_id, message))
                .await
            {
                error!("Failed to send GetData::Block request: {send_error}");
                return;
            }

            self.pending.pop_front();
            self.in_flight.insert(
                blockhash,
                InFlightRequest {
                    peer_id,
                    requested_at: Instant::now(),
                    retry_source: preferred_peer.filter(|source| *source != peer_id),
                },
            );
            self.peer_selector.record_dispatch(peer_id);
            dispatch_count += 1;
        }

        if dispatch_count > 0 {
            debug!(
                "Dispatched {} block requests, {} remaining pending",
                dispatch_count,
                self.pending.len()
            );
        }
    }

    /// Requeue timed-out requests for the next dispatch. Preserve the
    /// announcer if the request timed out at a fallback peer.
    async fn retry_timed_out_requests(&mut self) {
        if self.in_flight.is_empty() {
            return;
        }

        let timed_out = self.collect_timed_out_requests();

        for blockhash in timed_out {
            let old_request = self.in_flight.remove(&blockhash).unwrap();
            warn!(
                "Block request timed out for {blockhash}, was sent to peer {}",
                old_request.peer_id
            );
            self.peer_selector.record_completion(old_request.peer_id);
            self.requeue_for_retry(blockhash, old_request.retry_source);
        }
    }

    /// Select a peer for a block request. Uses the preferred peer if
    /// available and has capacity, otherwise falls back to round-robin.
    /// Returns None if all peers are at capacity.
    fn select_peer_for_block(&mut self, preferred_peer: Option<PeerId>) -> Option<PeerId> {
        match preferred_peer {
            Some(preferred) if self.peer_selector.peer_has_capacity(&preferred) => Some(preferred),
            _ => self.peer_selector.select_peer(),
        }
    }

    /// Return blockhashes of in-flight requests that have exceeded
    /// the request timeout.
    fn collect_timed_out_requests(&self) -> Vec<BlockHash> {
        let now = Instant::now();
        self.in_flight
            .iter()
            .filter(|(_, request)| now.duration_since(request.requested_at) > REQUEST_TIMEOUT)
            .map(|(blockhash, _)| *blockhash)
            .collect()
    }

    /// Retry at the front of the queue. Prefer the original source when
    /// available and allow another fallback while that source is full.
    fn requeue_for_retry(&mut self, blockhash: BlockHash, preferred_peer: Option<PeerId>) {
        let already_pending = self
            .pending
            .iter()
            .any(|entry| entry.blockhash == blockhash);
        if !already_pending {
            self.pending.push_front(PendingBlock {
                blockhash,
                preferred_peer,
                source_only: false,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash;
    use tokio::sync::mpsc;

    fn random_blockhash() -> BlockHash {
        BlockHash::from_byte_array(rand::random())
    }

    #[tokio::test]
    async fn missing_on_overflow_peer_retries_once_at_the_announcer() {
        let (_sender, receiver) = create_block_fetcher_channel();
        let (swarm, _requests) = mpsc::channel(MAX_IN_FLIGHT_PER_PEER + 2);
        let mut fetcher = BlockFetcher::new(receiver, swarm);
        let announcer = PeerId::random();
        let overflow = PeerId::random();
        fetcher.peer_selector.add_peer(overflow);
        let hashes = Vec::from_iter(
            std::iter::repeat_with(random_blockhash).take(MAX_IN_FLIGHT_PER_PEER + 1),
        );
        let first = hashes[0];
        let last = hashes[MAX_IN_FLIGHT_PER_PEER];
        fetcher.handle_fetch_blocks(hashes, announcer, true).await;
        assert_eq!(fetcher.in_flight[&last].peer_id, overflow);

        //* A miss on the other branch must wait for capacity at the announcer.
        fetcher.handle_block_not_delivered(last, overflow);
        fetcher.dispatch_pending_requests().await;
        assert!(fetcher.queued.contains(&last));
        assert!(!fetcher.in_flight.contains_key(&last));
        fetcher.handle_block_request_completed(first);
        fetcher.dispatch_pending_requests().await;
        assert_eq!(fetcher.in_flight[&last].peer_id, announcer);

        //* Ignore a late answer from the first peer and stop after the second miss.
        fetcher.handle_block_not_delivered(last, overflow);
        assert_eq!(fetcher.in_flight[&last].peer_id, announcer);
        fetcher.handle_block_not_delivered(last, announcer);
        fetcher.dispatch_pending_requests().await;
        assert!(!fetcher.in_flight.contains_key(&last));
        assert!(!fetcher.queued.contains(&last));
        assert!(fetcher.pending.is_empty());
    }

    #[tokio::test]
    async fn fallback_timeout_keeps_the_announcer_for_a_later_miss() {
        let (_sender, receiver) = create_block_fetcher_channel();
        let (swarm, _requests) = mpsc::channel(MAX_IN_FLIGHT_PER_PEER + 3);
        let mut fetcher = BlockFetcher::new(receiver, swarm);
        let announcer = PeerId::random();
        fetcher
            .peer_selector
            .update_peers(vec![PeerId::random(), PeerId::random()]);
        let hashes = Vec::from_iter(
            std::iter::repeat_with(random_blockhash).take(MAX_IN_FLIGHT_PER_PEER + 1),
        );
        let first = hashes[0];
        let last = hashes[MAX_IN_FLIGHT_PER_PEER];
        fetcher.handle_fetch_blocks(hashes, announcer, true).await;

        //* Time out the overflow request while the announcer is still full.
        let request = fetcher.in_flight.get_mut(&last).unwrap();
        let original = request.peer_id;
        assert_ne!(original, announcer);
        request.requested_at -= REQUEST_TIMEOUT + Duration::from_secs(1);
        fetcher.retry_timed_out_requests().await;
        fetcher.dispatch_pending_requests().await;
        let fallback = fetcher.in_flight[&last].peer_id;
        assert_ne!(fallback, original);
        assert_ne!(fallback, announcer);

        //* The second peer has no copy. Free a slot at the original source.
        fetcher.handle_block_not_delivered(last, fallback);
        fetcher.handle_block_request_completed(first);
        fetcher.dispatch_pending_requests().await;
        assert_eq!(
            fetcher.in_flight.get(&last).map(|request| request.peer_id),
            Some(announcer)
        );
    }

    #[tokio::test]
    async fn removed_announcer_does_not_redirect_a_source_retry() {
        let (_sender, receiver) = create_block_fetcher_channel();
        let (swarm, mut requests) = mpsc::channel(2);
        let mut fetcher = BlockFetcher::new(receiver, swarm);
        let announcer = PeerId::random();
        let other = PeerId::random();
        fetcher.peer_selector.update_peers(vec![announcer, other]);
        let blockhash = random_blockhash();
        fetcher.queued.insert(blockhash);
        fetcher.pending.push_back(PendingBlock {
            blockhash,
            preferred_peer: Some(announcer),
            source_only: true,
        });
        fetcher.handle_peer_removed(announcer);
        fetcher.dispatch_pending_requests().await;
        assert!(requests.try_recv().is_err());
        assert!(!fetcher.queued.contains(&blockhash));
        assert!(fetcher.pending.is_empty());
    }

    #[tokio::test]
    async fn a_busy_source_does_not_block_another_source_or_refetch_a_broadcast() {
        let (_sender, receiver) = create_block_fetcher_channel();
        let (swarm, _requests) = mpsc::channel(MAX_IN_FLIGHT_PER_PEER + 2);
        let mut fetcher = BlockFetcher::new(receiver, swarm);
        let busy = PeerId::random();
        let ready = PeerId::random();
        let hashes =
            Vec::from_iter(std::iter::repeat_with(random_blockhash).take(MAX_IN_FLIGHT_PER_PEER));
        let first = hashes[0];
        fetcher.handle_fetch_blocks(hashes, busy, true).await;
        let waiting = random_blockhash();
        let next = random_blockhash();
        fetcher.peer_selector.add_peer(ready);
        fetcher.queued.extend([waiting, next]);
        fetcher.pending.push_back(PendingBlock {
            blockhash: waiting,
            preferred_peer: Some(busy),
            source_only: true,
        });
        fetcher.pending.push_back(PendingBlock {
            blockhash: next,
            preferred_peer: Some(ready),
            source_only: true,
        });
        fetcher.dispatch_pending_requests().await;
        assert_eq!(fetcher.in_flight[&next].peer_id, ready);
        assert!(!fetcher.in_flight.contains_key(&waiting));

        fetcher.handle_block_request_completed(waiting);
        fetcher.handle_block_request_completed(first);
        fetcher.dispatch_pending_requests().await;
        assert!(!fetcher.in_flight.contains_key(&waiting));
        assert!(!fetcher.queued.contains(&waiting));
        assert!(fetcher.pending.is_empty());
    }

    #[tokio::test]
    async fn test_block_fetcher_stops_on_channel_close() {
        let (block_fetcher_tx, block_fetcher_rx) = create_block_fetcher_channel();
        let (swarm_tx, _swarm_rx) = mpsc::channel(32);
        let fetcher = BlockFetcher::new(block_fetcher_rx, swarm_tx);

        drop(block_fetcher_tx);

        let result = fetcher.run().await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_block_fetcher_dispatches_to_peer() {
        let (block_fetcher_tx, block_fetcher_rx) = create_block_fetcher_channel();
        let (swarm_tx, mut swarm_rx) = mpsc::channel(32);
        let fetcher = BlockFetcher::new(block_fetcher_rx, swarm_tx);

        let peer_id = PeerId::random();
        let blockhash = random_blockhash();

        block_fetcher_tx
            .send(BlockFetcherEvent::FetchBlocks {
                blockhashes: vec![blockhash],
                peer_id,
                use_peer: true,
            })
            .await
            .unwrap();
        drop(block_fetcher_tx);

        let fetcher_handle = tokio::spawn(fetcher.run());

        // Check that a GetData::Block request was sent
        let message = swarm_rx.recv().await.unwrap();
        match message {
            SwarmSend::Request(
                sent_peer,
                Message::GetData(GetData::Block(requested_blockhash)),
            ) => {
                assert_eq!(sent_peer, peer_id);
                assert_eq!(requested_blockhash, blockhash);
            }
            other => panic!("Expected SwarmSend::Request with GetData::Block, got: {other:?}"),
        }

        let result = fetcher_handle.await.unwrap();
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_block_fetcher_removes_received_block() {
        let (block_fetcher_tx, block_fetcher_rx) = create_block_fetcher_channel();
        let (swarm_tx, mut swarm_rx) = mpsc::channel(32);
        let fetcher = BlockFetcher::new(block_fetcher_rx, swarm_tx);

        let peer_id = PeerId::random();
        let blockhash = random_blockhash();

        // Send fetch request, then immediately mark as received
        block_fetcher_tx
            .send(BlockFetcherEvent::FetchBlocks {
                blockhashes: vec![blockhash],
                peer_id,
                use_peer: true,
            })
            .await
            .unwrap();

        block_fetcher_tx
            .send(BlockFetcherEvent::BlockRequestCompleted(blockhash))
            .await
            .unwrap();
        drop(block_fetcher_tx);

        let fetcher_handle = tokio::spawn(fetcher.run());

        // Drain the GetData request
        let _request = swarm_rx.recv().await.unwrap();

        let result = fetcher_handle.await.unwrap();
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_block_fetcher_round_robin_across_peers() {
        let (block_fetcher_tx, block_fetcher_rx) = create_block_fetcher_channel();
        let (swarm_tx, mut swarm_rx) = mpsc::channel(64);
        let fetcher = BlockFetcher::new(block_fetcher_rx, swarm_tx);

        let peer_a = PeerId::random();
        let peer_b = PeerId::random();

        // Update peers list first
        block_fetcher_tx
            .send(BlockFetcherEvent::PeersUpdated(vec![peer_a, peer_b]))
            .await
            .unwrap();

        let blockhash_one = random_blockhash();
        let blockhash_two = random_blockhash();

        // No preferred peer -- round-robin should distribute across peers
        block_fetcher_tx
            .send(BlockFetcherEvent::FetchBlocks {
                blockhashes: vec![blockhash_one, blockhash_two],
                peer_id: peer_a,
                use_peer: false,
            })
            .await
            .unwrap();
        drop(block_fetcher_tx);

        let fetcher_handle = tokio::spawn(fetcher.run());

        // Collect the two requests
        let message_one = swarm_rx.recv().await.unwrap();
        let message_two = swarm_rx.recv().await.unwrap();

        // Requests should use the two different peers
        let mut peers_used = Vec::with_capacity(2);
        for message in [message_one, message_two] {
            match message {
                SwarmSend::Request(peer, Message::GetData(GetData::Block(_))) => {
                    peers_used.push(peer);
                }
                other => panic!("Expected GetData::Block request, got: {other:?}"),
            }
        }

        // Both peers should have been used (round-robin)
        assert!(
            peers_used.contains(&peer_a) && peers_used.contains(&peer_b),
            "Expected requests to both peers, got: {peers_used:?}"
        );

        let result = fetcher_handle.await.unwrap();
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_block_fetcher_uses_preferred_peer_when_use_peer_true() {
        let (block_fetcher_tx, block_fetcher_rx) = create_block_fetcher_channel();
        let (swarm_tx, mut swarm_rx) = mpsc::channel(64);
        let fetcher = BlockFetcher::new(block_fetcher_rx, swarm_tx);

        let peer_a = PeerId::random();
        let peer_b = PeerId::random();

        // Register both peers so round-robin has two options
        block_fetcher_tx
            .send(BlockFetcherEvent::PeersUpdated(vec![peer_a, peer_b]))
            .await
            .unwrap();

        let blockhash_one = random_blockhash();
        let blockhash_two = random_blockhash();

        // use_peer=true: both blocks should go to peer_a
        block_fetcher_tx
            .send(BlockFetcherEvent::FetchBlocks {
                blockhashes: vec![blockhash_one, blockhash_two],
                peer_id: peer_a,
                use_peer: true,
            })
            .await
            .unwrap();
        drop(block_fetcher_tx);

        let fetcher_handle = tokio::spawn(fetcher.run());

        let message_one = swarm_rx.recv().await.unwrap();
        let message_two = swarm_rx.recv().await.unwrap();

        for message in [message_one, message_two] {
            match message {
                SwarmSend::Request(peer, Message::GetData(GetData::Block(_))) => {
                    assert_eq!(peer, peer_a, "Expected preferred peer_a, got {peer}");
                }
                other => panic!("Expected GetData::Block request, got: {other:?}"),
            }
        }

        let result = fetcher_handle.await.unwrap();
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_block_fetcher_falls_back_to_round_robin_when_preferred_at_capacity() {
        let (block_fetcher_tx, block_fetcher_rx) = create_block_fetcher_channel();
        let (swarm_tx, mut swarm_rx) = mpsc::channel(64);
        let fetcher = BlockFetcher::new(block_fetcher_rx, swarm_tx);

        let peer_a = PeerId::random();
        let peer_b = PeerId::random();

        block_fetcher_tx
            .send(BlockFetcherEvent::PeersUpdated(vec![peer_a, peer_b]))
            .await
            .unwrap();

        // Fill peer_a to capacity + 1 overflow block, all preferring peer_a
        let all_hashes: Vec<BlockHash> = (0..MAX_IN_FLIGHT_PER_PEER + 1)
            .map(|_| random_blockhash())
            .collect();
        let overflow_hash = all_hashes[MAX_IN_FLIGHT_PER_PEER];

        block_fetcher_tx
            .send(BlockFetcherEvent::FetchBlocks {
                blockhashes: all_hashes.clone(),
                peer_id: peer_a,
                use_peer: true,
            })
            .await
            .unwrap();
        drop(block_fetcher_tx);

        let fetcher_handle = tokio::spawn(fetcher.run());

        // First MAX_IN_FLIGHT_PER_PEER requests go to peer_a
        for _ in 0..MAX_IN_FLIGHT_PER_PEER {
            let message = swarm_rx.recv().await.unwrap();
            match message {
                SwarmSend::Request(peer, Message::GetData(GetData::Block(_))) => {
                    assert_eq!(
                        peer, peer_a,
                        "Capacity requests should go to preferred peer_a"
                    );
                }
                other => panic!("Expected GetData::Block request, got: {other:?}"),
            }
        }

        // The overflow request should fall back to peer_b
        let message = swarm_rx.recv().await.unwrap();
        match message {
            SwarmSend::Request(peer, Message::GetData(GetData::Block(hash))) => {
                assert_eq!(hash, overflow_hash);
                assert_eq!(
                    peer, peer_b,
                    "Expected fallback to peer_b when peer_a is at capacity"
                );
            }
            other => panic!("Expected GetData::Block request, got: {other:?}"),
        }

        let result = fetcher_handle.await.unwrap();
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_block_fetcher_skips_duplicate_blockhashes() {
        let (block_fetcher_tx, block_fetcher_rx) = create_block_fetcher_channel();
        let (swarm_tx, mut swarm_rx) = mpsc::channel(32);
        let fetcher = BlockFetcher::new(block_fetcher_rx, swarm_tx);

        let peer_id = PeerId::random();
        let blockhash = random_blockhash();

        // Send the same blockhash twice
        block_fetcher_tx
            .send(BlockFetcherEvent::FetchBlocks {
                blockhashes: vec![blockhash],
                peer_id,
                use_peer: true,
            })
            .await
            .unwrap();

        block_fetcher_tx
            .send(BlockFetcherEvent::FetchBlocks {
                blockhashes: vec![blockhash],
                peer_id,
                use_peer: true,
            })
            .await
            .unwrap();
        drop(block_fetcher_tx);

        let fetcher_handle = tokio::spawn(fetcher.run());

        // Should only get one GetData request
        let _request = swarm_rx.recv().await.unwrap();

        // No more requests should follow
        let result = fetcher_handle.await.unwrap();
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_block_fetcher_fetch_blocks_adds_unknown_peer() {
        let (block_fetcher_tx, block_fetcher_rx) = create_block_fetcher_channel();
        let (swarm_tx, mut swarm_rx) = mpsc::channel(32);
        let fetcher = BlockFetcher::new(block_fetcher_rx, swarm_tx);

        let peer_id = PeerId::random();
        let blockhash = random_blockhash();

        // No PeersUpdated sent -- the peer comes only from FetchBlocks
        block_fetcher_tx
            .send(BlockFetcherEvent::FetchBlocks {
                blockhashes: vec![blockhash],
                peer_id,
                use_peer: true,
            })
            .await
            .unwrap();
        drop(block_fetcher_tx);

        let fetcher_handle = tokio::spawn(fetcher.run());

        // The block should be dispatched because FetchBlocks adds the peer
        let request = swarm_rx.recv().await.unwrap();
        match request {
            SwarmSend::Request(sent_peer, Message::GetData(GetData::Block(hash))) => {
                assert_eq!(sent_peer, peer_id);
                assert_eq!(hash, blockhash);
            }
            other => panic!("Expected GetData::Block, got: {other:?}"),
        }

        let result = fetcher_handle.await.unwrap();
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_block_fetcher_batches_from_backlog() {
        let (block_fetcher_tx, block_fetcher_rx) = create_block_fetcher_channel();
        let (swarm_tx, mut swarm_rx) = mpsc::channel(2048);
        let fetcher = BlockFetcher::new(block_fetcher_rx, swarm_tx);

        let peer_id = PeerId::random();
        let total_blocks = FETCH_BATCH_SIZE + 500;
        let blockhashes: Vec<BlockHash> = (0..total_blocks).map(|_| random_blockhash()).collect();

        block_fetcher_tx
            .send(BlockFetcherEvent::FetchBlocks {
                blockhashes: blockhashes.clone(),
                peer_id,
                use_peer: true,
            })
            .await
            .unwrap();

        let fetcher_handle = tokio::spawn(fetcher.run());

        // Yield to let the fetcher process the FetchBlocks event
        tokio::task::yield_now().await;

        // With 1 peer and MAX_IN_FLIGHT_PER_PEER=16, only 16 blocks
        // are dispatched at a time. Drain and complete them all,
        // counting the total dispatched across all batches.
        let mut total_dispatched = 0usize;
        loop {
            match swarm_rx.try_recv() {
                Ok(SwarmSend::Request(_, Message::GetData(GetData::Block(hash)))) => {
                    total_dispatched += 1;
                    block_fetcher_tx
                        .send(BlockFetcherEvent::BlockRequestCompleted(hash))
                        .await
                        .unwrap();
                    // Yield so the fetcher processes the completion
                    tokio::task::yield_now().await;
                }
                _ => {
                    // Yield and try once more in case the fetcher
                    // needs a cycle to refill from backlog
                    tokio::task::yield_now().await;
                    match swarm_rx.try_recv() {
                        Ok(SwarmSend::Request(_, Message::GetData(GetData::Block(hash)))) => {
                            total_dispatched += 1;
                            block_fetcher_tx
                                .send(BlockFetcherEvent::BlockRequestCompleted(hash))
                                .await
                                .unwrap();
                            tokio::task::yield_now().await;
                        }
                        _ => {
                            // Truly done
                            break;
                        }
                    }
                }
            }
        }

        assert_eq!(
            total_dispatched, total_blocks,
            "All blocks should be dispatched across batches"
        );

        drop(block_fetcher_tx);
        let result = fetcher_handle.await.unwrap();
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_block_fetcher_peer_removed_drops_in_flight() {
        let (block_fetcher_tx, block_fetcher_rx) = create_block_fetcher_channel();
        let (swarm_tx, mut swarm_rx) = mpsc::channel(64);
        let fetcher = BlockFetcher::new(block_fetcher_rx, swarm_tx);

        let peer_a = PeerId::random();
        let peer_b = PeerId::random();

        // Register both peers
        block_fetcher_tx
            .send(BlockFetcherEvent::PeersUpdated(vec![peer_a, peer_b]))
            .await
            .unwrap();

        let blockhash = random_blockhash();

        block_fetcher_tx
            .send(BlockFetcherEvent::FetchBlocks {
                blockhashes: vec![blockhash],
                peer_id: peer_a,
                use_peer: true,
            })
            .await
            .unwrap();

        let fetcher_handle = tokio::spawn(fetcher.run());

        // Drain the initial request
        let initial_request = swarm_rx.recv().await.unwrap();
        let initial_peer = match initial_request {
            SwarmSend::Request(peer, Message::GetData(GetData::Block(hash))) => {
                assert_eq!(hash, blockhash);
                peer
            }
            other => panic!("Expected GetData::Block, got: {other:?}"),
        };

        // Remove the peer that got the request -- in-flight should be
        // dropped, not re-queued to other peers
        block_fetcher_tx
            .send(BlockFetcherEvent::PeerRemoved(initial_peer))
            .await
            .unwrap();

        // Give the fetcher time to process the event
        tokio::task::yield_now().await;

        drop(block_fetcher_tx);

        // No retry request should be sent
        assert!(
            swarm_rx.try_recv().is_err(),
            "in-flight requests from removed peer should be dropped, not retried"
        );

        let result = fetcher_handle.await.unwrap();
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_block_fetcher_peer_removed_no_in_flight_is_noop() {
        let (block_fetcher_tx, block_fetcher_rx) = create_block_fetcher_channel();
        let (swarm_tx, mut swarm_rx) = mpsc::channel(32);
        let fetcher = BlockFetcher::new(block_fetcher_rx, swarm_tx);

        let peer_a = PeerId::random();
        let peer_b = PeerId::random();

        block_fetcher_tx
            .send(BlockFetcherEvent::PeersUpdated(vec![peer_a, peer_b]))
            .await
            .unwrap();

        // Remove a peer with nothing in-flight
        block_fetcher_tx
            .send(BlockFetcherEvent::PeerRemoved(peer_a))
            .await
            .unwrap();

        drop(block_fetcher_tx);

        let fetcher_handle = tokio::spawn(fetcher.run());

        // No requests should be sent
        assert!(
            swarm_rx.try_recv().is_err(),
            "no requests should be sent when removed peer has no in-flight"
        );

        let result = fetcher_handle.await.unwrap();
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_block_fetcher_dedups_across_overlapping_fetch_batches() {
        // FetchBlocks re-sends the full missing set each time, so consecutive
        // batches overlap heavily. Each block must be tracked exactly once
        // across backlog + pending + in_flight, and the `queued` index must
        // match -- no duplicate requests, no quadratic scan.
        let (_block_fetcher_tx, block_fetcher_rx) = create_block_fetcher_channel();
        let (swarm_tx, _swarm_rx) = mpsc::channel(1024);
        let mut fetcher = BlockFetcher::new(block_fetcher_rx, swarm_tx);

        let peer_id = PeerId::random();
        let hashes: Vec<BlockHash> = (0..4).map(|_| random_blockhash()).collect();

        fetcher
            .handle_fetch_blocks(hashes[0..3].to_vec(), peer_id, false)
            .await;
        fetcher
            .handle_fetch_blocks(hashes[1..4].to_vec(), peer_id, false)
            .await;

        assert_eq!(
            fetcher.queued.len(),
            4,
            "queued should hold the 4 distinct hashes"
        );
        let tracked = fetcher.backlog.len() + fetcher.pending.len() + fetcher.in_flight.len();
        assert_eq!(tracked, 4, "no block should be tracked twice");
    }

    #[tokio::test]
    async fn test_block_fetcher_not_delivered_from_asked_peer_clears_request() {
        let (_block_fetcher_tx, block_fetcher_rx) = create_block_fetcher_channel();
        let (swarm_tx, _swarm_rx) = mpsc::channel(32);
        let mut fetcher = BlockFetcher::new(block_fetcher_rx, swarm_tx);

        let peer_id = PeerId::random();
        let blockhash = random_blockhash();

        //* Dispatch puts the request in flight to the only peer
        fetcher
            .handle_fetch_blocks(vec![blockhash], peer_id, true)
            .await;
        assert_eq!(fetcher.in_flight[&blockhash].peer_id, peer_id);

        fetcher.handle_block_not_delivered(blockhash, peer_id);

        assert!(
            !fetcher.in_flight.contains_key(&blockhash),
            "the asked peer's NotFound must clear the in-flight request"
        );
        assert!(
            !fetcher.queued.contains(&blockhash),
            "the asked peer's NotFound must drop the hash from queued"
        );
    }

    #[tokio::test]
    async fn test_block_fetcher_not_delivered_from_unasked_peer_is_ignored() {
        let (_block_fetcher_tx, block_fetcher_rx) = create_block_fetcher_channel();
        let (swarm_tx, _swarm_rx) = mpsc::channel(32);
        let mut fetcher = BlockFetcher::new(block_fetcher_rx, swarm_tx);

        let asked_peer = PeerId::random();
        let other_peer = PeerId::random();
        let blockhash = random_blockhash();

        //* Dispatch puts the request in flight to the asked peer only
        fetcher
            .handle_fetch_blocks(vec![blockhash], asked_peer, true)
            .await;
        assert_eq!(fetcher.in_flight[&blockhash].peer_id, asked_peer);

        //* A peer that was never asked names the hash in a NotFound
        fetcher.handle_block_not_delivered(blockhash, other_peer);

        assert_eq!(
            fetcher.in_flight[&blockhash].peer_id, asked_peer,
            "an unasked peer's NotFound must leave the in-flight request intact"
        );
        assert!(
            fetcher.queued.contains(&blockhash),
            "an unasked peer's NotFound must leave the hash queued"
        );
    }

    #[tokio::test]
    async fn test_block_fetcher_lazy_skips_completed_block() {
        // A block that completed (e.g. arrived via broadcast) may still have a
        // stale entry sitting in a queue. Dispatch must skip it rather than
        // re-request it.
        let (_block_fetcher_tx, block_fetcher_rx) = create_block_fetcher_channel();
        let (swarm_tx, mut swarm_rx) = mpsc::channel(32);
        let mut fetcher = BlockFetcher::new(block_fetcher_rx, swarm_tx);

        let peer_id = PeerId::random();
        let blockhash = random_blockhash();
        fetcher.peer_selector.add_peer(peer_id);

        // Complete the block first, then leave a stale pending entry behind.
        fetcher.handle_block_request_completed(blockhash);
        fetcher.pending.push_back(PendingBlock {
            blockhash,
            preferred_peer: None,
            source_only: false,
        });

        fetcher.dispatch_pending_requests().await;

        assert!(
            swarm_rx.try_recv().is_err(),
            "a completed block must not be requested"
        );
        assert!(
            fetcher.pending.is_empty(),
            "the stale entry should be drained"
        );
    }
}
