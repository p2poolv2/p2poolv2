// SPDX-FileCopyrightText: 2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Read a wallet's chain identity from a P2Poolv2 Electrum server.

use crate::ChainIdentity;
use bitcoin::{BlockHash, Network};
use electrum_client::{Client, ConfigBuilder, ElectrumApi};
use serde::Deserialize;
use std::time::Duration;

/// Time limit for connecting to the Electrum server and for each read or
/// write on the connection.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(10);

/// Times a failed Electrum call is retried. Zero reports the first failure.
const CALL_RETRIES: u8 = 0;

/// Errors produced when reading the chain identity from an Electrum server.
#[derive(Debug, thiserror::Error)]
pub enum ElectrumError {
    /// The URL does not use the Electrum `tcp://` or `ssl://` scheme.
    #[error("Electrum URL {url} is not tcp://HOST:PORT or ssl://HOST:PORT")]
    InvalidUrl { url: String },
    /// The Electrum server could not be reached.
    #[error("Cannot connect to the Electrum server at {url}")]
    Connect {
        url: String,
        #[source]
        source: electrum_client::Error,
    },
    /// The `server.features` request failed or the server answered it with an
    /// error.
    #[error("The server.features request to the Electrum server at {url} failed")]
    Request {
        url: String,
        #[source]
        source: electrum_client::Error,
    },
    /// The `server.features` response does not have the expected fields.
    #[error(
        "The Electrum server at {url} sent a server.features response without the expected fields"
    )]
    Response {
        url: String,
        #[source]
        source: serde_json::Error,
    },
    /// The Electrum server serves a different network than the one requested.
    #[error(
        "The Electrum server at {url} uses {}, but the wallet selected {}",
        .actual.to_core_arg(),
        .expected.to_core_arg()
    )]
    NetworkMismatch {
        url: String,
        expected: Network,
        actual: Network,
    },
}

/// The `server.features` fields that identify the share chain.
#[derive(Deserialize)]
struct ServerFeatures {
    genesis_hash: BlockHash,
    p2pool: P2PoolFeatures,
}

/// The `p2pool` object of `server.features`.
#[derive(Deserialize)]
struct P2PoolFeatures {
    network: Network,
}

/// Read the network and genesis hash of a P2Poolv2 Electrum server, failing
/// unless the network is `expected`. The genesis hash is the hash an
/// Electrum client computes from the header the server serves at height 0.
pub fn fetch_chain_identity(url: &str, expected: Network) -> Result<ChainIdentity, ElectrumError> {
    //* Accept only Electrum URLs, and allow a single time-limited attempt.
    if !url.starts_with("tcp://") && !url.starts_with("ssl://") {
        return Err(ElectrumError::InvalidUrl {
            url: url.to_owned(),
        });
    }
    let config = ConfigBuilder::new()
        .timeout(Some(CONNECTION_TIMEOUT))
        .retry(CALL_RETRIES)
        .build();
    //* Connect, read `server.features` and require the expected network.
    let client = Client::from_config(url, config).map_err(|source| ElectrumError::Connect {
        url: url.to_owned(),
        source,
    })?;
    let response =
        client
            .raw_call("server.features", [])
            .map_err(|source| ElectrumError::Request {
                url: url.to_owned(),
                source,
            })?;
    let features: ServerFeatures =
        serde_json::from_value(response).map_err(|source| ElectrumError::Response {
            url: url.to_owned(),
            source,
        })?;
    if features.p2pool.network != expected {
        return Err(ElectrumError::NetworkMismatch {
            url: url.to_owned(),
            expected,
            actual: features.p2pool.network,
        });
    }
    Ok(ChainIdentity {
        network: features.p2pool.network,
        sharechain_genesis_hash: features.genesis_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    #[test]
    fn fetch_rejects_a_non_electrum_url_before_connecting() {
        assert!(matches!(
            fetch_chain_identity("http://127.0.0.1:50001", Network::Signet),
            Err(ElectrumError::InvalidUrl { .. })
        ));
    }

    #[test]
    fn fetch_reports_the_url_it_cannot_connect_to_with_the_cause() {
        //* Nothing listens on port 1, so the connection is refused.
        let error = fetch_chain_identity("tcp://127.0.0.1:1", Network::Signet).unwrap_err();
        assert!(matches!(
            &error,
            ElectrumError::Connect { url, .. } if url == "tcp://127.0.0.1:1"
        ));
        //* The message names the server, and the refusal is the source, not repeated in the message.
        let source = error.source().unwrap().to_string();
        assert!(!error.to_string().contains(&source));
    }
}
