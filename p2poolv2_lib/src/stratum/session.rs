// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::address::Address as P2PoolAddress;
use crate::stratum::work::tracker::JobId;
use crate::utils::time_provider::SystemTimeProvider;
use crate::{
    stratum::difficulty_adjuster::DifficultyAdjusterTrait, utils::time_provider::TimeProvider,
};
use bitcoin::Address;
use bitcoin::secp256k1::rand::{self, Rng};
use std::time::SystemTime;

/// Use 4 byte extranonce1
pub const EXTRANONCE1_SIZE: usize = 4;
/// Use 8 byte extranonce2
pub const EXTRANONCE2_SIZE: usize = 8;
/// Most difficulty changes a session remembers for jobs already sent
const MAX_JOB_DIFFICULTIES: usize = 32;

/// Manages each sessions for each miner connection.
///
/// Stores the session ID, extranonce1, and other session-related data.
pub struct Session<D: DifficultyAdjusterTrait> {
    /// Unique session ID
    pub id: String,
    /// extranonce1 in le. Sent to the miner, computed from the session ID
    pub enonce1: u32,
    /// Extranonce1 in le, as a hex string. Sent to miner.
    pub enonce1_hex: String,
    /// Did the mine subscribe already?
    pub subscribed: bool,
    /// Optional username of the miner, supplied by the miner, we just store it in session
    pub username: Option<String>,
    /// bitcoin address used as user identifier
    pub btcaddress: Option<String>,
    /// Parsed and network-checked bitcoin Address, set once at authorization time
    pub parsed_address: Option<Address>,
    /// Share chain address from the `p2p=` password option, owning this miner's
    /// share coinbase outputs. Set once at authorization time. Distinct from
    /// `parsed_address`, which is the bitcoin payout address on the other chain.
    pub miner_address: Option<P2PoolAddress>,
    /// Worker name for the mining device
    pub workername: Option<String>,
    /// True once this connection has been counted as open for its worker.
    /// Cleanup counts a connection down only when this is set.
    pub worker_counted: bool,
    /// Optional password of the miner, supplied by the miner, we just store it in session
    pub password: Option<String>,
    /// User ID from the store
    pub user_id: Option<u64>,
    /// Worker ID from the store
    pub worker_id: Option<u64>,
    /// Difficulty adjuster for the session
    pub difficulty_adjuster: D,
    /// Difficulties this session's jobs were sent with, oldest first. Each one
    /// applies to jobs with an id above the one stored beside it.
    job_difficulties: Vec<(JobId, u64)>,
    /// version_mask used in this session, defaults to one provided from config
    pub version_mask: i32,
    /// Difficulty suggested by the client
    pub suggested_difficulty: Option<u64>,
    /// True when the miner set its difficulty with `d=` or `th=` in the
    /// authorize password. An explicit password difficulty takes precedence
    /// over a later mining.suggest_difficulty, which firmware often sends
    /// automatically.
    pub difficulty_from_password: bool,
    /// Instant when the session was created
    pub connected_at: SystemTime,
    /// Instant when the last valid share was submitted
    pub last_share_time: Option<SystemTime>,
    /// Authorization failed once
    pub auth_failed_once: bool,
    /// Set after authorization to trigger the first notify from the watch channel
    pub needs_first_notify: bool,
}

impl<D: DifficultyAdjusterTrait> Session<D> {
    /// Creates a new session with the given minimum difficulty.
    pub fn new(
        start_difficulty: u64,
        minimum_difficulty: u64,
        maximum_difficulty: Option<u64>,
        version_mask: i32,
    ) -> Self {
        let id = Session::<D>::generate_id();
        let enonce1 = id.to_le();
        let now = SystemTimeProvider.now();
        Self {
            id: hex::encode(id.to_be_bytes()),
            enonce1,
            enonce1_hex: hex::encode(enonce1.to_le_bytes()),
            subscribed: false,
            username: None,
            workername: None,
            worker_counted: false,
            btcaddress: None,
            parsed_address: None,
            miner_address: None,
            password: None,
            user_id: None,
            worker_id: None,
            difficulty_adjuster: D::new(start_difficulty, minimum_difficulty, maximum_difficulty),
            job_difficulties: Vec::new(),
            version_mask,
            suggested_difficulty: None,
            difficulty_from_password: false,
            connected_at: now,
            last_share_time: None,
            auth_failed_once: false,
            needs_first_notify: false,
        }
    }

    /// Remember the current difficulty for the job about to be sent.
    /// `latest_job_id` is the last id used before that job is built.
    pub(crate) fn record_job_difficulty(&mut self, latest_job_id: JobId) {
        let difficulty = self.difficulty_adjuster.get_current_difficulty();
        if self.job_difficulties.last().map(|(_, sent)| *sent) == Some(difficulty) {
            return;
        }
        if self.job_difficulties.len() == MAX_JOB_DIFFICULTIES {
            self.job_difficulties.remove(0);
        }
        self.job_difficulties.push((latest_job_id, difficulty));
    }

    /// Difficulty a share for `job_id` is checked and credited at: the lower
    /// of the difficulty the job was sent with and the current one.
    pub(crate) fn share_difficulty(&self, job_id: JobId) -> u64 {
        let current_difficulty = self.difficulty_adjuster.get_current_difficulty();
        self.job_difficulties
            .iter()
            .rev()
            .find(|(latest_job_id, _)| latest_job_id.0 < job_id.0)
            .map_or(current_difficulty, |(_, sent)| {
                current_difficulty.min(*sent)
            })
    }

    /// Generates a random session ID.
    fn generate_id() -> u32 {
        let mut rng = rand::thread_rng();
        rng.r#gen::<u32>()
    }
}

#[cfg(test)]
mod tests {
    use p2poolv2_config::DEFAULT_VERSION_MASK;

    use super::*;
    use crate::stratum::difficulty_adjuster::DifficultyAdjuster;

    #[test]
    fn test_new_session() {
        let min_difficulty = 1000;
        let start_difficulty = 100;
        let session = Session::<DifficultyAdjuster>::new(
            start_difficulty,
            min_difficulty,
            Some(2000),
            DEFAULT_VERSION_MASK,
        );

        assert_eq!(
            session.difficulty_adjuster.pool_minimum_difficulty,
            min_difficulty
        );
        assert_eq!(
            session.difficulty_adjuster.current_difficulty,
            start_difficulty
        );
        assert_ne!(session.id, "");

        // Verify that id and enonce1_hex are reverse encodings of each other
        let id_bytes = hex::decode(&session.id).unwrap();
        let enonce1_hex_bytes = hex::decode(&session.enonce1_hex).unwrap();
        assert_eq!(
            id_bytes,
            enonce1_hex_bytes.iter().rev().cloned().collect::<Vec<_>>()
        );

        // session.id is BE encoded
        assert_eq!(
            session.enonce1,
            u32::from_be_bytes(
                hex::decode(session.id)
                    .unwrap()
                    .as_slice()
                    .try_into()
                    .unwrap()
            )
        );

        // session.enonce1 is LE encoded
        assert_eq!(
            session.enonce1,
            u32::from_le_bytes(
                hex::decode(&session.enonce1_hex)
                    .unwrap()
                    .try_into()
                    .unwrap()
            )
        );
        assert!(!session.subscribed);
    }

    #[test]
    fn test_get_current_difficulty() {
        let session =
            Session::<DifficultyAdjuster>::new(100, 2000, Some(3000), DEFAULT_VERSION_MASK);

        assert_eq!(session.difficulty_adjuster.current_difficulty, 100);
    }

    #[test]
    fn test_share_difficulty_is_lower_of_job_and_current_difficulty() {
        let mut session = Session::<DifficultyAdjuster>::new(25, 1, None, DEFAULT_VERSION_MASK);
        session.record_job_difficulty(JobId(10));
        session.difficulty_adjuster.set_current_difficulty(50);
        session.record_job_difficulty(JobId(20));
        session.difficulty_adjuster.set_current_difficulty(100);

        //* No job of this session has an id of 10 or lower.
        assert_eq!(session.share_difficulty(JobId(10)), 100);
        assert_eq!(session.share_difficulty(JobId(11)), 25);
        assert_eq!(session.share_difficulty(JobId(20)), 25);
        assert_eq!(session.share_difficulty(JobId(21)), 50);

        session.difficulty_adjuster.set_current_difficulty(10);
        assert_eq!(session.share_difficulty(JobId(11)), 10);
        assert_eq!(session.share_difficulty(JobId(21)), 10);
    }

    #[test]
    fn test_record_job_difficulty_forgets_the_oldest() {
        let mut session = Session::<DifficultyAdjuster>::new(25, 1, None, DEFAULT_VERSION_MASK);
        session.job_difficulties = vec![(JobId(1), 2); MAX_JOB_DIFFICULTIES];
        session.job_difficulties[0] = (JobId(0), 1);
        session.record_job_difficulty(JobId(10));
        //* The difficulty is the same, so this adds nothing.
        session.record_job_difficulty(JobId(20));

        assert_eq!(session.share_difficulty(JobId(1)), 25);
        assert_eq!(session.share_difficulty(JobId(2)), 2);
        assert_eq!(session.job_difficulties.len(), MAX_JOB_DIFFICULTIES);
        assert_eq!(session.job_difficulties.last(), Some(&(JobId(10), 25)));
    }
}
