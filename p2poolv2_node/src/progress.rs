// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Opt-in Stratum availability for an established P2Poolv2 network.

use bitcoin::Work;
use p2poolv2_lib::node::actor::NodeHandle;
use p2poolv2_lib::shares::chain::chain_store_handle::ChainStoreHandle;
use p2poolv2_lib::stratum::work::prepared_notify::PreparedNotifyParams;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio::task;
use tokio::time::{self, Instant};
use tracing::{info, warn};

/// Allow a full 60 second RPC attempt plus three normal polls.
const TEMPLATE_LIMIT: Duration = Duration::from_secs(90);
const POLL: Duration = Duration::from_secs(2);
const CONTACT_GRACE: Duration = Duration::from_secs(30);
const STALL_LIMIT: Duration = Duration::from_secs(300);

#[derive(Default)]
struct Progress {
    most_work: Option<Work>,
    last_contact: Option<Instant>,
    last_advance: Option<Instant>,
}

impl Progress {
    /// Do not let newly confirmed shares hide a loss of Bitcoin templates.
    fn ready(
        &mut self,
        now: Instant,
        sample: Option<(Work, bool)>,
        template_age: Option<Duration>,
    ) -> bool {
        let advancing = self.observe(now, sample);
        if template_age.is_none_or(|age| age >= TEMPLATE_LIMIT) {
            self.last_advance = None;
            return false;
        }
        advancing
    }

    /// Track a confirmed work high-water mark even during isolation. Reconnecting
    /// to a peer or replaying an old tip alone cannot reopen the listener.
    fn observe(&mut self, now: Instant, sample: Option<(Work, bool)>) -> bool {
        if let Some((work, connected_and_current)) = sample {
            let advanced = self.most_work.is_some_and(|previous| work > previous);
            self.most_work = self.most_work.max(Some(work));
            if connected_and_current {
                self.last_contact = Some(now);
                if advanced {
                    self.last_advance = Some(now);
                }
            }
        }
        let connected = self
            .last_contact
            .is_some_and(|last| now - last < CONTACT_GRACE);
        let advancing = self
            .last_advance
            .is_some_and(|last| now - last < STALL_LIMIT);
        if !connected || !advancing {
            self.last_advance = None;
        }
        self.last_advance.is_some()
    }
}

/// Read the confirmed branch off the async workers. A near-tip header
/// announcement must not count as validated work.
fn read_tip(chain: &ChainStoreHandle) -> Option<(Work, bool)> {
    let height = chain.get_tip_height().ok()??;
    let candidate = chain.get_candidate_tip_height().ok()??;
    let work = chain.get_total_work().ok()?;
    Some((work, height == candidate && chain.is_current()))
}

async fn sample(node: &NodeHandle, chain: &ChainStoreHandle) -> Option<(Work, bool)> {
    let connected = !node.get_peers().await.ok()?.is_empty();
    let store = chain.clone();
    let (work, current) = task::spawn_blocking(move || read_tip(&store))
        .await
        .ok()??;
    Some((work, connected && current))
}

fn publish(sender: &watch::Sender<bool>, ready: bool) {
    if *sender.borrow() != ready {
        if ready {
            info!("Share chain advancing with peers, enabling Stratum");
        } else {
            warn!("Share progress or Bitcoin template unavailable, pausing Stratum");
        }
        sender.send_replace(ready);
    }
}

/// Permit at most one in-flight sample, including when a database read stalls.
/// Closing the server's receiver stops the monitor. A new share cannot
/// refresh the timer for a cached Bitcoin template.
pub(super) async fn monitor(
    sender: watch::Sender<bool>,
    node: NodeHandle,
    chain: ChainStoreHandle,
    templates: watch::Receiver<Option<Arc<PreparedNotifyParams>>>,
) {
    let mut progress = Progress::default();
    while !sender.is_closed() {
        let probe = sample(&node, &chain);
        tokio::pin!(probe);
        let observation = tokio::select! {
            _ = sender.closed() => return,
            result = &mut probe => result,
            _ = time::sleep(CONTACT_GRACE) => {
                publish(&sender, false);
                progress.last_advance = None;
                tokio::select! {
                    _ = sender.closed() => return,
                    _ = probe => None,
                }
            }
        };
        let age = templates
            .borrow()
            .as_ref()
            .and_then(|job| job.bitcoin_template_age());
        publish(&sender, progress.ready(Instant::now(), observation, age));
        time::sleep(POLL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn share_progress_cannot_renew_an_expired_bitcoin_template() {
        let mut guard = Progress::default();
        let now = Instant::now();
        let first = Work::from_le_bytes([1; 32]);
        let second = Work::from_le_bytes([2; 32]);
        let third = Work::from_le_bytes([3; 32]);
        let fresh = Work::from_le_bytes([4; 32]);
        assert!(!guard.ready(now, Some((first, true)), None));
        assert!(guard.ready(now + POLL, Some((second, true)), Some(POLL)));
        assert!(!guard.ready(
            now + TEMPLATE_LIMIT,
            Some((third, true)),
            Some(TEMPLATE_LIMIT)
        ));
        assert!(!guard.ready(
            now + TEMPLATE_LIMIT + POLL,
            Some((third, true)),
            Some(Duration::ZERO)
        ));
        assert!(guard.ready(
            now + TEMPLATE_LIMIT + POLL * 2,
            Some((fresh, true)),
            Some(POLL)
        ));
    }

    #[test]
    fn a_cached_tip_is_not_evidence_of_progress() {
        let now = Instant::now();
        let previous = Work::from_le_bytes([1; 32]);
        let new = Work::from_le_bytes([2; 32]);
        let mut guard = Progress::default();
        assert!(!guard.observe(now, Some((previous, true))));
        assert!(!guard.observe(now + POLL, Some((previous, true))));
        assert!(guard.observe(now + POLL * 2, Some((new, true))));
    }

    #[test]
    fn losing_all_peers_pauses_even_if_local_work_increases() {
        let now = Instant::now();
        let mut guard = Progress::default();
        let first = Work::from_le_bytes([1; 32]);
        let second = Work::from_le_bytes([2; 32]);
        let offline = Work::from_le_bytes([3; 32]);
        let fresh = Work::from_le_bytes([4; 32]);
        assert!(!guard.observe(now, Some((first, true))));
        assert!(guard.observe(now, Some((second, true))));
        assert!(guard.observe(now + POLL, Some((offline, false))));
        assert!(!guard.observe(now + CONTACT_GRACE, Some((offline, false))));
        assert!(!guard.observe(now + CONTACT_GRACE + POLL, Some((offline, true))));
        assert!(guard.observe(now + CONTACT_GRACE + POLL * 2, Some((fresh, true))));
    }

    #[test]
    fn a_connected_peer_and_replaying_the_same_work_do_not_refresh_a_stall() {
        let now = Instant::now();
        let mut guard = Progress::default();
        let first = Work::from_le_bytes([1; 32]);
        let second = Work::from_le_bytes([2; 32]);
        let fresh = Work::from_le_bytes([3; 32]);
        assert!(!guard.observe(now, Some((first, true))));
        assert!(guard.observe(now, Some((second, true))));
        assert!(guard.observe(now + STALL_LIMIT - POLL, Some((first, true))));
        assert!(!guard.observe(now + STALL_LIMIT, Some((second, true))));
        assert!(guard.observe(now + STALL_LIMIT + POLL, Some((fresh, true))));
    }

    #[test]
    fn unavailable_samples_do_not_renew_contact() {
        let now = Instant::now();
        let mut guard = Progress::default();
        let first = Work::from_le_bytes([1; 32]);
        let second = Work::from_le_bytes([2; 32]);
        assert!(!guard.observe(now, Some((first, true))));
        assert!(guard.observe(now, Some((second, true))));
        assert!(guard.observe(now + POLL, None));
        assert!(!guard.observe(now + CONTACT_GRACE, None));
        assert!(!guard.observe(now + CONTACT_GRACE + POLL, Some((second, true))));
    }
}
