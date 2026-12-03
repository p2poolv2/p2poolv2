// SPDX-FileCopyrightText: 2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Options shared by descriptor wallet commands.

use p2poolv2_lib::config::Chain;
use p2poolv2_wallet::expected_hrp;

/// Accept the networks that have a share chain wallet, the ones with a share
/// chain address prefix: main, testnet4, testnet5, signet and regtest.
pub fn parse_wallet_chain(value: &str) -> Result<Chain, String> {
    value
        .parse::<Chain>()
        .ok()
        .filter(|chain| expected_hrp(chain.bitcoin_network()).is_ok())
        .ok_or_else(|| {
            format!(
                "unknown network '{value}', expected main, testnet4, testnet5, signet or regtest"
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_wallet_chain_accepts_main() {
        assert_eq!(parse_wallet_chain("main").unwrap(), Chain::Main);
    }

    #[test]
    fn parse_wallet_chain_refuses_testnet3() {
        assert!(parse_wallet_chain("test").is_err());
    }

    #[test]
    fn parse_wallet_chain_refuses_an_unknown_name() {
        assert!(parse_wallet_chain("mainnet").is_err());
    }
}
