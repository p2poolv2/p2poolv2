// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::address::Address as P2PoolAddress;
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
    /// Effective version mask for this session: the BIP 310 intersection of
    /// `configured_version_mask` and the miner's offer, recomputed on every
    /// accepted `mining.configure`. Starts equal to the configured mask; a
    /// declined offer leaves it unchanged. Submit validation composes
    /// `nVersion` with this mask.
    pub version_mask: u32,
    /// Operator-configured server mask from `[stratum] version_mask`. Server
    /// side of the BIP 310 intersection; never changes for the session.
    pub configured_version_mask: u32,
    /// True only after a successful version-rolling `mining.configure`.
    /// A declined configure leaves this flag and `version_mask`
    /// unchanged, including after an earlier successful negotiation.
    pub version_rolling_active: bool,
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
    ///
    /// `version_mask` seeds both the effective `version_mask` and the
    /// immutable `configured_version_mask`. `version_rolling_active`
    /// starts false and becomes true only after a successful negotiation.
    pub fn new(
        start_difficulty: u64,
        minimum_difficulty: u64,
        maximum_difficulty: Option<u64>,
        version_mask: u32,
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
            version_mask,
            configured_version_mask: version_mask,
            version_rolling_active: false,
            suggested_difficulty: None,
            difficulty_from_password: false,
            connected_at: now,
            last_share_time: None,
            auth_failed_once: false,
            needs_first_notify: false,
        }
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
        assert!(!session.version_rolling_active);
        assert_eq!(session.version_mask, DEFAULT_VERSION_MASK);
        assert_eq!(session.configured_version_mask, DEFAULT_VERSION_MASK);
    }

    #[test]
    fn test_get_current_difficulty() {
        let session =
            Session::<DifficultyAdjuster>::new(100, 2000, Some(3000), DEFAULT_VERSION_MASK);

        assert_eq!(session.difficulty_adjuster.current_difficulty, 100);
    }
}
