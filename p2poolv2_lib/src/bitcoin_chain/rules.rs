// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Local validation of carried Bitcoin headers against a trusted header store.
//! Follow Bitcoin Core v32.1 GetNextWorkRequired and ContextualCheckBlockHeader.
//! Testnet5 follows the BIP95 reference branch at fjahr/bitcoin 2d6cb522,
//! including the two BIP54 timestamp rules active from block one.

use crate::config::Chain;
use bitcoin::block::Header;
use bitcoin::consensus::params::Params;
use bitcoin::{BlockHash, CompactTarget, Target};

const MAX_FUTURE_SECONDS: u64 = 2 * 60 * 60;
const MEDIAN_WINDOW: usize = 11;
const RETARGET_PERIOD: u32 = 2016;
const TESTNET5_LIMIT_BITS: u32 = 0x1a0fffff;

/// A missing ancestor or clock-dependent failure can become valid later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HeaderError {
    #[error("missing Bitcoin ancestor {0}")]
    MissingHistory(BlockHash),
    #[error("inconsistent Bitcoin header store")]
    InconsistentHistory,
    #[error("Bitcoin header more than two hours in the future")]
    FutureTime,
    #[error("Bitcoin header version below the active minimum")]
    ObsoleteVersion,
    #[error("Bitcoin header time does not exceed median time past")]
    MedianTime,
    #[error("Bitcoin header time violates a difficulty period boundary")]
    TimeWarp,
    #[error("incorrect Bitcoin difficulty bits")]
    InvalidBits,
    #[error("Bitcoin header fails proof of work")]
    InvalidProofOfWork,
}

impl HeaderError {
    /// Local storage and clock issues must not permanently invalidate a header.
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::MissingHistory(_) | Self::InconsistentHistory | Self::FutureTime
        )
    }
}

type Lookup<'a> = dyn Fn(&BlockHash) -> Option<(u32, Header)> + 'a;

#[derive(Clone, Copy)]
struct Ancestor {
    height: u32,
    header: Header,
}

impl Ancestor {
    fn read(hash: &BlockHash, lookup: &Lookup<'_>) -> Result<Self, HeaderError> {
        let (height, header) = lookup(hash).ok_or(HeaderError::MissingHistory(*hash))?;
        if header.block_hash() != *hash {
            return Err(HeaderError::InconsistentHistory);
        }
        Ok(Self { height, header })
    }

    fn previous(self, lookup: &Lookup<'_>) -> Result<Self, HeaderError> {
        let previous = Self::read(&self.header.prev_blockhash, lookup)?;
        if previous.height.checked_add(1) != Some(self.height) {
            return Err(HeaderError::InconsistentHistory);
        }
        Ok(previous)
    }

    fn median_time(mut self, lookup: &Lookup<'_>) -> Result<u32, HeaderError> {
        let mut times = [0; MEDIAN_WINDOW];
        let count = (self.height as usize).min(MEDIAN_WINDOW - 1) + 1;
        times[0] = self.header.time;
        for time in &mut times[1..count] {
            self = self.previous(lookup)?;
            *time = self.header.time;
        }
        times[..count].sort_unstable();
        Ok(times[count / 2])
    }

    fn period_start(mut self, lookup: &Lookup<'_>) -> Result<Header, HeaderError> {
        while !self.height.is_multiple_of(RETARGET_PERIOD) {
            self = self.previous(lookup)?;
        }
        Ok(self.header)
    }
}

/// P2Poolv2 uses Testnet4 address formats on Testnet5. Override those
/// difficulty settings and rust-bitcoin's older regtest version activations.
fn parameters(chain: Chain) -> Params {
    let mut params = Params::new(chain.bitcoin_network());
    match chain {
        Chain::Testnet5 => {
            params.max_attainable_target =
                CompactTarget::from_consensus(TESTNET5_LIMIT_BITS).into();
            params.allow_min_difficulty_blocks = false;
        }
        Chain::Regtest => {
            params.bip34_height = 1;
            params.bip66_height = 1;
            params.bip65_height = 1;
        }
        _ => {}
    }
    params
}

fn check_version(params: &Params, height: u32, version: i32) -> Result<(), HeaderError> {
    if (version < 2 && height >= params.bip34_height)
        || (version < 3 && height >= params.bip66_height)
        || (version < 4 && height >= params.bip65_height)
    {
        return Err(HeaderError::ObsoleteVersion);
    }
    Ok(())
}

fn retarget(chain: Chain, params: &Params, first: &Header, last: &Header) -> CompactTarget {
    let base = if chain == Chain::Testnet4 {
        first.bits
    } else {
        last.bits
    };
    let elapsed = last.time.saturating_sub(first.time);
    CompactTarget::from_next_work_required(base, u64::from(elapsed), params)
}

/// The first block of an adjustment interval never receives a delayed-block
/// exception. The last block on Testnet5 also needs the interval's start time.
fn required_bits(
    chain: Chain,
    params: &Params,
    mut parent: Ancestor,
    time: u32,
    lookup: &Lookup<'_>,
) -> Result<CompactTarget, HeaderError> {
    if params.no_pow_retargeting {
        return Ok(parent.header.bits);
    }

    let position = (parent.height % RETARGET_PERIOD + 1) % RETARGET_PERIOD;
    if position == 0 {
        let minimum_time = match chain {
            Chain::Testnet4 => parent.header.time.saturating_sub(600),
            Chain::Testnet5 => parent.header.time.saturating_sub(7200),
            _ => 0,
        };
        if time < minimum_time {
            return Err(HeaderError::TimeWarp);
        }
        let first = parent.period_start(lookup)?;
        return Ok(retarget(chain, params, &first, &parent.header));
    }

    if chain == Chain::Testnet5
        && position == RETARGET_PERIOD - 1
        && time < parent.period_start(lookup)?.time
    {
        return Err(HeaderError::TimeWarp);
    }

    if params.allow_min_difficulty_blocks {
        let limit = params.max_attainable_target.to_compact_lossy();
        if u64::from(time) > u64::from(parent.header.time) + 2 * params.pow_target_spacing {
            return Ok(limit);
        }
        while parent.header.bits == limit && !parent.height.is_multiple_of(RETARGET_PERIOD) {
            parent = parent.previous(lookup)?;
        }
    }
    Ok(parent.header.bits)
}

/// Check a non-genesis header and return its Bitcoin height. The caller
/// seeds a verified history for this chain. Follow the candidate's own
/// ancestry even when it is on a side branch. Block bodies and signet
/// challenge signatures are outside this header-only check.
pub fn check_header(
    chain: Chain,
    header: &Header,
    now: u64,
    lookup: impl Fn(&BlockHash) -> Option<(u32, Header)>,
) -> Result<u32, HeaderError> {
    if u64::from(header.time) > now.saturating_add(MAX_FUTURE_SECONDS) {
        return Err(HeaderError::FutureTime);
    }
    let parent = Ancestor::read(&header.prev_blockhash, &lookup)?;
    let height = parent
        .height
        .checked_add(1)
        .ok_or(HeaderError::InconsistentHistory)?;
    let params = parameters(chain);
    check_version(&params, height, header.version.to_consensus())?;

    if header.bits > params.max_attainable_target.to_compact_lossy() {
        return Err(HeaderError::InvalidBits);
    }
    let target = header.target();
    if target == Target::ZERO || target.to_compact_lossy() != header.bits {
        return Err(HeaderError::InvalidBits);
    }
    header
        .validate_pow(target)
        .map_err(|_| HeaderError::InvalidProofOfWork)?;

    if header.time <= parent.median_time(&lookup)? {
        return Err(HeaderError::MedianTime);
    }
    if header.bits != required_bits(chain, &params, parent, header.time, &lookup)? {
        return Err(HeaderError::InvalidBits);
    }
    Ok(height)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::Network;
    use bitcoin::block::Version;
    use bitcoin::blockdata::constants::genesis_block;
    use bitcoin::consensus::encode::deserialize_hex;
    use std::array;
    use std::cell::Cell;
    use std::collections::HashMap;

    const TESTNET5_GENESIS: &str = concat!(
        "00c030220000000000000000000000000000000000000000000000000000000000000000",
        "8de2a6b556ecb56779c34481ede767f09b2ae214f37ab1ad34085b5cb699588c91ebf76affff0f1a31913d65"
    );

    #[test]
    fn mainnet_block_one_accepts_exactly_two_hours_ahead() {
        let parent = genesis_block(Network::Bitcoin).header;
        let header: Header = deserialize_hex(concat!(
            "010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000",
            "982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e36299"
        )).unwrap();
        let lookup = |hash: &BlockHash| (*hash == parent.block_hash()).then_some((0, parent));
        let now = u64::from(header.time) - 7200;
        assert_eq!(check_header(Chain::Main, &header, now, lookup), Ok(1));
        assert_eq!(
            check_header(Chain::Main, &header, now - 1, lookup),
            Err(HeaderError::FutureTime)
        );
        assert!(HeaderError::FutureTime.is_retryable());
    }

    #[test]
    fn regtest_checks_proof_and_exact_bits_independently() {
        let parent = genesis_block(Network::Regtest).header;
        let lookup = |hash: &BlockHash| (*hash == parent.block_hash()).then_some((0, parent));
        let mut header = Header {
            prev_blockhash: parent.block_hash(),
            version: Version::from_consensus(4),
            time: parent.time + 1,
            nonce: 1,
            ..parent
        };
        assert_eq!(
            check_header(Chain::Regtest, &header, u64::MAX, lookup),
            Ok(1)
        );
        header.nonce = 0;
        assert_eq!(
            check_header(Chain::Regtest, &header, u64::MAX, lookup),
            Err(HeaderError::InvalidProofOfWork)
        );

        header.bits = CompactTarget::from_consensus(0x206fffff);
        header.nonce = 6;
        assert!(header.validate_pow(header.target()).is_ok());
        assert_eq!(
            check_header(Chain::Regtest, &header, u64::MAX, lookup),
            Err(HeaderError::InvalidBits)
        );
        header.bits = CompactTarget::from_consensus(0xff7fffff);
        assert_eq!(
            check_header(Chain::Regtest, &header, u64::MAX, lookup),
            Err(HeaderError::InvalidBits)
        );
        header.bits = CompactTarget::from_consensus(0);
        assert_eq!(
            check_header(Chain::Regtest, &header, u64::MAX, lookup),
            Err(HeaderError::InvalidBits)
        );
    }

    #[test]
    fn regtest_at_height_144_reads_only_the_eleven_median_ancestors() {
        let mut candidate = genesis_block(Network::Regtest).header;
        candidate.version = Version::from_consensus(4);
        let entries: [_; 11] = array::from_fn(|index| {
            let hash = candidate.block_hash();
            let entry = (hash, (133 + index as u32, candidate));
            candidate.prev_blockhash = hash;
            candidate.time += 1;
            entry
        });
        let history = HashMap::from(entries);
        let reads = Cell::new(0);
        let result = check_header(Chain::Regtest, &candidate, u64::MAX, |hash| {
            reads.set(reads.get() + 1);
            history.get(hash).copied()
        });
        assert_eq!(result, Ok(144));
        assert_eq!(reads.get(), 11);
    }

    #[test]
    fn regtest_rejects_timestamps_equal_to_median_time_past() {
        let parent = genesis_block(Network::Regtest).header;
        let header = Header {
            prev_blockhash: parent.block_hash(),
            version: Version::from_consensus(4),
            nonce: 2,
            ..parent
        };
        assert_eq!(
            check_header(Chain::Regtest, &header, u64::MAX, |_| Some((0, parent))),
            Err(HeaderError::MedianTime)
        );
        assert!(!HeaderError::MedianTime.is_retryable());
    }

    #[test]
    fn local_history_failures_do_not_condemn_the_candidate() {
        let parent = genesis_block(Network::Bitcoin).header;
        let hash = parent.block_hash();
        let header = Header {
            prev_blockhash: hash,
            ..parent
        };
        assert_eq!(
            check_header(Chain::Main, &header, u64::MAX, |_| None),
            Err(HeaderError::MissingHistory(hash))
        );
        assert!(HeaderError::MissingHistory(hash).is_retryable());
        assert_eq!(
            check_header(Chain::Main, &header, u64::MAX, |_| Some((0, header))),
            Err(HeaderError::InconsistentHistory)
        );
        assert_eq!(
            check_header(Chain::Main, &header, u64::MAX, |_| Some((u32::MAX, parent))),
            Err(HeaderError::InconsistentHistory)
        );
        assert!(HeaderError::InconsistentHistory.is_retryable());
    }

    #[test]
    fn median_requires_consecutive_ancestry_and_uses_the_upper_middle() {
        let first = genesis_block(Network::Bitcoin).header;
        let next = Header {
            prev_blockhash: first.block_hash(),
            time: first.time + 1,
            ..first
        };
        let tip = Ancestor {
            height: 1,
            header: next,
        };
        assert_eq!(
            tip.median_time(&|_| None),
            Err(HeaderError::MissingHistory(first.block_hash()))
        );
        assert_eq!(
            tip.median_time(&|_| Some((1, first))),
            Err(HeaderError::InconsistentHistory)
        );
        assert_eq!(tip.median_time(&|_| Some((0, first))), Ok(next.time));
    }

    #[test]
    fn mainnet_version_activations_include_the_boundary_height() {
        let params = parameters(Chain::Main);
        assert!(check_version(&params, 227930, 1).is_ok());
        assert_eq!(
            check_version(&params, 227931, 1),
            Err(HeaderError::ObsoleteVersion)
        );
        assert!(check_version(&params, 363724, 2).is_ok());
        assert_eq!(
            check_version(&params, 363725, 2),
            Err(HeaderError::ObsoleteVersion)
        );
        assert!(check_version(&params, 388380, 3).is_ok());
        assert_eq!(
            check_version(&params, 388381, 3),
            Err(HeaderError::ObsoleteVersion)
        );
        assert!(check_version(&params, 388381, 4).is_ok());
    }

    #[test]
    fn testnet3_version_activations_follow_its_own_history() {
        let params = parameters(Chain::Testnet3);
        assert!(check_version(&params, 21110, 1).is_ok());
        assert!(check_version(&params, 21111, 1).is_err());
        assert!(check_version(&params, 330775, 2).is_ok());
        assert!(check_version(&params, 330776, 2).is_err());
        assert!(check_version(&params, 581884, 3).is_ok());
        assert!(check_version(&params, 581885, 3).is_err());
    }

    #[test]
    fn default_modern_test_chains_require_version_four_from_block_one() {
        assert!(check_version(&parameters(Chain::Testnet4), 1, 3).is_err());
        assert!(check_version(&parameters(Chain::Testnet5), 1, 3).is_err());
        assert!(check_version(&parameters(Chain::Signet), 1, 3).is_err());
        assert!(check_version(&parameters(Chain::Regtest), 1, 3).is_err());
        assert!(check_version(&parameters(Chain::Regtest), 1, 4).is_ok());
    }

    #[test]
    fn retarget_matches_core_mainnet_height_32256_and_elapsed_time_clamps() {
        let params = parameters(Chain::Main);
        let mut first = genesis_block(Network::Bitcoin).header;
        first.time = 1261130161;
        let mut last = Header {
            time: 1262152739,
            ..first
        };
        assert_eq!(
            retarget(Chain::Main, &params, &first, &last).to_consensus(),
            0x1d00d86a
        );
        last.time = first.time - 1;
        last.bits = CompactTarget::from_consensus(0x1c05a3f4);
        assert_eq!(
            retarget(Chain::Main, &params, &first, &last).to_consensus(),
            0x1c0168fd
        );
        last.time = first.time + 6048000;
        last.bits = CompactTarget::from_consensus(0x1c387f6f);
        assert_eq!(
            retarget(Chain::Main, &params, &first, &last).to_consensus(),
            0x1d00e1fd
        );
    }

    #[test]
    fn testnet4_recovers_the_period_target_after_delayed_blocks() {
        let params = parameters(Chain::Testnet4);
        let mut first = genesis_block(Network::Testnet4).header;
        let limit = first.bits;
        first.bits = CompactTarget::from_consensus(0x1c0aaaaa);
        let parent = Ancestor {
            height: 2017,
            header: Header {
                prev_blockhash: first.block_hash(),
                time: first.time + 1201,
                bits: limit,
                ..first
            },
        };
        let lookup = |hash: &BlockHash| (*hash == first.block_hash()).then_some((2016, first));
        assert_eq!(
            required_bits(
                Chain::Testnet4,
                &params,
                parent,
                parent.header.time + 1200,
                &lookup
            ),
            Ok(first.bits)
        );
        assert_eq!(
            required_bits(
                Chain::Testnet4,
                &params,
                parent,
                parent.header.time + 1201,
                &|_| None
            ),
            Ok(limit)
        );
    }

    #[test]
    fn testnet4_retargets_from_first_bits_and_allows_exactly_ten_minutes_rollback() {
        let params = parameters(Chain::Testnet4);
        let mut first = genesis_block(Network::Testnet4).header;
        let last = Header {
            time: first.time + 1209600,
            ..first
        };
        first.bits = CompactTarget::from_consensus(0x1c0aaaaa);
        assert_eq!(
            retarget(Chain::Testnet4, &params, &first, &last),
            first.bits
        );
        assert_eq!(
            retarget(Chain::Testnet3, &parameters(Chain::Testnet3), &first, &last),
            last.bits
        );
        let parent = Ancestor {
            height: 2015,
            header: last,
        };
        assert_eq!(
            required_bits(Chain::Testnet4, &params, parent, last.time - 601, &|_| None),
            Err(HeaderError::TimeWarp)
        );
        assert_eq!(
            required_bits(Chain::Testnet4, &params, parent, last.time - 600, &|_| None),
            Err(HeaderError::MissingHistory(last.prev_blockhash))
        );
    }

    #[test]
    fn testnet5_genesis_limit_and_no_delayed_block_exception() {
        let params = parameters(Chain::Testnet5);
        let first: Header = deserialize_hex(TESTNET5_GENESIS).unwrap();
        let expected = "00000000000008c1637e7d3252dc1c333d4546fd6fff6a474b200d674a91d497"
            .parse::<BlockHash>()
            .unwrap();
        assert_eq!(
            first.validate_pow(params.max_attainable_target),
            Ok(expected)
        );
        let later = Header {
            time: first.time + 2 * 1209600,
            ..first
        };
        assert_eq!(
            retarget(Chain::Testnet5, &params, &first, &later),
            first.bits
        );
        let harder = Header {
            bits: CompactTarget::from_consensus(0x1a080000),
            ..later
        };
        let parent = Ancestor {
            height: 2017,
            header: harder,
        };
        assert_eq!(
            required_bits(
                Chain::Testnet5,
                &params,
                parent,
                harder.time + 1201,
                &|_| None
            ),
            Ok(harder.bits)
        );
    }

    #[test]
    fn testnet5_checks_both_ends_of_the_same_branch() {
        let params = parameters(Chain::Testnet5);
        let template: Header = deserialize_hex(TESTNET5_GENESIS).unwrap();
        let mut known = HashMap::with_capacity(2016);
        let mut previous = template.prev_blockhash;
        let period: [Header; 2016] = array::from_fn(|height| {
            let header = Header {
                prev_blockhash: previous,
                time: template.time + 600 * height as u32,
                bits: CompactTarget::from_consensus(0x1a0fffff),
                ..template
            };
            previous = header.block_hash();
            known.insert(previous, (height as u32, header));
            header
        });
        let lookup = |hash: &BlockHash| known.get(hash).copied();
        let penultimate = Ancestor {
            height: 2014,
            header: period[2014],
        };
        assert_eq!(
            required_bits(
                Chain::Testnet5,
                &params,
                penultimate,
                period[0].time - 1,
                &lookup
            ),
            Err(HeaderError::TimeWarp)
        );
        assert_eq!(
            required_bits(
                Chain::Testnet5,
                &params,
                penultimate,
                period[0].time,
                &lookup
            ),
            Ok(period[0].bits)
        );

        let last = Ancestor {
            height: 2015,
            header: period[2015],
        };
        assert_eq!(
            required_bits(
                Chain::Testnet5,
                &params,
                last,
                last.header.time - 7201,
                &lookup
            ),
            Err(HeaderError::TimeWarp)
        );
        assert_eq!(
            required_bits(
                Chain::Testnet5,
                &params,
                last,
                last.header.time - 7200,
                &lookup
            ),
            Ok(CompactTarget::from_consensus(0x1a0ffdf6))
        );
    }
}
