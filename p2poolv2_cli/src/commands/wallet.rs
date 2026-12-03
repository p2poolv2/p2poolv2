// SPDX-FileCopyrightText: 2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Wallet file and network options shared by descriptor wallet commands.
//!
//! The wallet file is `--wallet`, else `P2POOLV2_WALLET`, else
//! `$XDG_DATA_HOME/p2poolv2/<network>/wallet.sqlite`, where an unset, empty or
//! relative `XDG_DATA_HOME` means `$HOME/.local/share`. macOS uses the same
//! paths.
//!
//! The network is `--network`, else `P2POOLV2_WALLET_NETWORK`, else testnet5,
//! also for a wallet file given by path: opening a wallet refuses a file that
//! belongs to another network.

use clap::{Args, ValueHint};
use p2poolv2_lib::config::Chain;
use p2poolv2_wallet::expected_hrp;
use std::env;
use std::error::Error;
use std::ffi::OsString;
use std::path::PathBuf;

/// Network used when none is given.
pub const DEFAULT_CHAIN: Chain = Chain::Testnet5;

/// Directory under the XDG data home that holds the wallets.
const DATA_DIRECTORY_NAME: &str = "p2poolv2";

/// File name of the default wallet in its network's directory.
const DEFAULT_WALLET_FILE_NAME: &str = "wallet.sqlite";

/// The wallet file and network options, for wallet commands to flatten.
#[derive(Args, Debug)]
pub struct WalletArgs {
    /// Wallet file (default: $XDG_DATA_HOME/p2poolv2/<network>/wallet.sqlite)
    #[arg(short, long, env = "P2POOLV2_WALLET", value_hint = ValueHint::FilePath)]
    pub wallet: Option<PathBuf>,
    /// Network of the wallet: main, testnet4, testnet5, signet or regtest
    /// (default: testnet5)
    #[arg(short, long, env = "P2POOLV2_WALLET_NETWORK", value_parser = parse_wallet_chain)]
    pub network: Option<Chain>,
}

/// The wallet file and network a wallet command uses.
#[derive(Debug)]
pub struct ResolvedWallet {
    /// Path of the wallet database file.
    pub path: PathBuf,
    /// Network the wallet must belong to.
    pub chain: Chain,
}

impl WalletArgs {
    /// The wallet file and network these options select. `XDG_DATA_HOME` and
    /// `HOME` are read only when no wallet file is given.
    pub fn resolve(&self) -> Result<ResolvedWallet, Box<dyn Error>> {
        let chain = self.network.unwrap_or(DEFAULT_CHAIN);
        let path = match &self.wallet {
            Some(path) => path.clone(),
            None => default_wallet_path(chain, env::var_os("XDG_DATA_HOME"), env::home_dir())
                .ok_or("home directory is unavailable. Pass --wallet.")?,
        };
        Ok(ResolvedWallet { path, chain })
    }
}

/// The XDG data home: `xdg_data_home` when it is an absolute path, else
/// `.local/share` under `home`, or `None` without either.
///
/// The environment is passed in rather than read, because setting a variable
/// in a test needs `unsafe`.
fn data_home(xdg_data_home: Option<OsString>, home: Option<PathBuf>) -> Option<PathBuf> {
    match xdg_data_home.map(PathBuf::from) {
        Some(path) if path.is_absolute() => Some(path),
        _ => home.map(|home| home.join(".local").join("share")),
    }
}

/// The default wallet file for `chain`,
/// `<data home>/p2poolv2/<network>/wallet.sqlite`, or `None` without a data
/// home.
fn default_wallet_path(
    chain: Chain,
    xdg_data_home: Option<OsString>,
    home: Option<PathBuf>,
) -> Option<PathBuf> {
    data_home(xdg_data_home, home).map(|data_home| {
        data_home
            .join(DATA_DIRECTORY_NAME)
            .join(chain.as_str())
            .join(DEFAULT_WALLET_FILE_NAME)
    })
}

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
    use clap::{CommandFactory, Parser};

    /// A command holding only the wallet options, to parse them as a wallet
    /// command flattens them.
    #[derive(Parser, Debug)]
    struct WalletCommand {
        #[command(flatten)]
        wallet_args: WalletArgs,
    }

    #[test]
    fn data_home_uses_an_absolute_xdg_data_home() {
        assert_eq!(
            data_home(Some("/xdg/data".into()), Some("/home/alice".into())).unwrap(),
            PathBuf::from("/xdg/data")
        );
    }

    #[test]
    fn data_home_ignores_a_relative_xdg_data_home() {
        assert_eq!(
            data_home(Some("xdg/data".into()), Some("/home/alice".into())).unwrap(),
            PathBuf::from("/home/alice/.local/share")
        );
    }

    #[test]
    fn data_home_ignores_an_empty_xdg_data_home() {
        assert_eq!(
            data_home(Some("".into()), Some("/home/alice".into())).unwrap(),
            PathBuf::from("/home/alice/.local/share")
        );
    }

    #[test]
    fn data_home_falls_back_to_local_share_under_home() {
        assert_eq!(
            data_home(None, Some("/home/alice".into())).unwrap(),
            PathBuf::from("/home/alice/.local/share")
        );
    }

    #[test]
    fn data_home_fails_without_xdg_data_home_or_home() {
        assert_eq!(data_home(None, None), None);
    }

    #[test]
    fn default_wallet_path_is_under_the_network_directory() {
        assert_eq!(
            default_wallet_path(Chain::Testnet4, None, Some("/home/alice".into())).unwrap(),
            PathBuf::from("/home/alice/.local/share/p2poolv2/testnet4/wallet.sqlite")
        );
    }

    #[test]
    fn resolve_uses_the_given_wallet_path() {
        let wallet_args = WalletArgs {
            wallet: Some("/wallets/alice.sqlite".into()),
            network: Some(Chain::Regtest),
        };

        assert_eq!(
            wallet_args.resolve().unwrap().path,
            PathBuf::from("/wallets/alice.sqlite")
        );
    }

    #[test]
    fn resolve_defaults_the_network_to_testnet5() {
        let wallet_args = WalletArgs {
            wallet: Some("/wallets/alice.sqlite".into()),
            network: None,
        };

        assert_eq!(wallet_args.resolve().unwrap().chain, Chain::Testnet5);
    }

    #[test]
    fn resolve_keeps_the_given_network() {
        let wallet_args = WalletArgs {
            wallet: Some("/wallets/alice.sqlite".into()),
            network: Some(Chain::Main),
        };

        assert_eq!(wallet_args.resolve().unwrap().chain, Chain::Main);
    }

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

    #[test]
    fn wallet_and_network_flags_are_parsed() {
        WalletCommand::command().debug_assert();

        let command = WalletCommand::try_parse_from([
            "wallet",
            "--wallet",
            "/wallets/alice.sqlite",
            "--network",
            "regtest",
        ])
        .unwrap();

        assert_eq!(
            command.wallet_args.wallet,
            Some(PathBuf::from("/wallets/alice.sqlite"))
        );
        assert_eq!(command.wallet_args.network, Some(Chain::Regtest));
    }
}
