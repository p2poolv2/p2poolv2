// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::api::endpoints::MAX_NUM_SHARES_IN_RESPONSE;
use crate::api::error::ApiError;
use crate::api::server::AppState;
use crate::api::store_read::run_store_read_json;
use axum::{
    extract::{Query, State},
    response::Response,
};
use p2poolv2_lib::address_display::ShareInfoDisplay;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Query parameters for the /shares endpoint.
#[derive(Deserialize)]
pub struct SharesQuery {
    /// Height to query up to (inclusive). Defaults to confirmed chain tip.
    pub to: Option<u32>,
    /// Number of shares going back from `to`. Defaults to 10.
    pub num: Option<u32>,
}

/// JSON response for the /shares endpoint.
#[derive(Serialize)]
pub struct SharesResponse {
    pub from_height: u32,
    pub to_height: u32,
    pub shares: Vec<ShareInfoDisplay>,
}

/// Returns confirmed shares and their uncles for a height range.
///
/// The response includes height and blockhash, to be used by block
/// explorers. The share_headers endpoint instead returns raw share
/// headers and optional transactions.
///
/// Reads the store on a blocking thread and answers 503 when the API
/// is at its store read limit.
pub(crate) async fn shares(
    State(state): State<Arc<AppState>>,
    Query(query): Query<SharesQuery>,
) -> Result<Response, ApiError> {
    let num = query.num.unwrap_or(10);

    if !(1..=MAX_NUM_SHARES_IN_RESPONSE).contains(&num) {
        return Err(ApiError::BadRequest(format!(
            "num must be between 1 and {MAX_NUM_SHARES_IN_RESPONSE}, got {num}"
        )));
    }

    let chain_store_handle = state.chain_store_handle.clone();
    let network = state.app_config.network();
    let requested_to = query.to;
    run_store_read_json(&state.store_reads, move || {
        let tip_height = chain_store_handle
            .get_tip_height()
            .map_err(|error| ApiError::ServerError(format!("Failed to get tip height: {error}")))?
            .ok_or_else(|| ApiError::NotFound("No confirmed chain tip found".to_string()))?;

        let to_height = match requested_to {
            Some(height) => {
                if height > tip_height {
                    tip_height
                } else {
                    height
                }
            }
            None => tip_height,
        };

        let from_height = to_height.saturating_sub(num.saturating_sub(1));

        let store = chain_store_handle.store_handle().store();
        let shares = store
            .query_shares(from_height, to_height)
            .map_err(|error| ApiError::ServerError(format!("Failed to query shares: {error}")))?;

        Ok(SharesResponse {
            from_height,
            to_height,
            shares: ShareInfoDisplay::from_share_infos(&shares, Some(network)),
        })
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::server::{AppConfig, AppState};
    use crate::api::store_read::{MAX_CONCURRENT_STORE_READS, STORE_READ_WAIT, StoreReadLimit};
    use crate::api::test_utils::response_json;
    use axum::extract::{Query, State};
    use bitcoin::Network;
    use p2poolv2_lib::accounting::stats::metrics;
    use p2poolv2_lib::address::witness_program_codec::to_address_string;
    use p2poolv2_lib::config::Chain;
    use p2poolv2_lib::monitoring_events::create_monitoring_event_channel;
    use p2poolv2_lib::node::actor::NodeHandle;
    use p2poolv2_lib::stratum::work::tracker::start_tracker_actor;
    use p2poolv2_lib::test_utils::{genesis_for_tests, setup_test_chain_store_handle};
    use std::time::Duration;

    async fn build_test_state(node_handle: NodeHandle) -> (Arc<AppState>, tempfile::TempDir) {
        let (chain_store_handle, temp_dir) = setup_test_chain_store_handle(true).await;
        let metrics_temp = tempfile::tempdir().unwrap();
        let metrics_handle =
            metrics::start_metrics(metrics_temp.path().to_str().unwrap().to_string())
                .await
                .unwrap();
        let tracker_handle = start_tracker_actor();
        let state = Arc::new(AppState {
            app_config: AppConfig {
                pool_signature_length: 0,
                chain: Chain::Signet,
                cors_allowed: false,
            },
            chain_store_handle,
            metrics_handle,
            tracker_handle,
            node_handle,
            monitoring_event_sender: create_monitoring_event_channel(),
            auth_user: None,
            auth_token: None,
            store_reads: StoreReadLimit::new(MAX_CONCURRENT_STORE_READS, STORE_READ_WAIT),
        });
        (state, temp_dir)
    }

    #[tokio::test]
    async fn test_shares_returns_503_when_store_reads_saturated() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;
        state
            .chain_store_handle
            .init_or_setup_genesis(genesis_for_tests())
            .await
            .unwrap();

        //* One read slot with a short wait, held by the test, as when the
        //* API is already serving its limit of reads.
        let mut saturated_state = (*state).clone();
        saturated_state.store_reads = StoreReadLimit::new(1, Duration::from_millis(10));
        let _held = saturated_state
            .store_reads
            .permits()
            .acquire_owned()
            .await
            .unwrap();

        let query = Query(SharesQuery {
            to: None,
            num: Some(1),
        });
        let result = shares(State(Arc::new(saturated_state)), query).await;

        assert!(matches!(result, Err(ApiError::ServiceUnavailable(_))));
    }

    #[tokio::test]
    async fn test_shares_rejects_num_zero() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let query = Query(SharesQuery {
            to: None,
            num: Some(0),
        });

        let result = shares(State(state), query).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_shares_rejects_num_above_max() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let query = Query(SharesQuery {
            to: None,
            num: Some(1001),
        });

        let result = shares(State(state), query).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_shares_accepts_num_at_max() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let genesis = genesis_for_tests();
        state
            .chain_store_handle
            .init_or_setup_genesis(genesis)
            .await
            .unwrap();

        let query = Query(SharesQuery {
            to: None,
            num: Some(100),
        });

        let result = shares(State(state), query).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_shares_returns_not_found_on_empty_store() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let query = Query(SharesQuery {
            to: None,
            num: None,
        });

        let result = shares(State(state), query).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_shares_with_genesis() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let genesis = genesis_for_tests();
        state
            .chain_store_handle
            .init_or_setup_genesis(genesis)
            .await
            .unwrap();

        let query = Query(SharesQuery {
            to: Some(0),
            num: Some(1),
        });

        let result = shares(State(state), query).await;
        assert!(result.is_ok());

        let response = response_json(result.unwrap()).await;
        assert_eq!(response["from_height"], 0);
        assert_eq!(response["to_height"], 0);
        assert!(!response["shares"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_shares_defaults_num_to_ten() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let genesis = genesis_for_tests();
        state
            .chain_store_handle
            .init_or_setup_genesis(genesis)
            .await
            .unwrap();

        let query = Query(SharesQuery {
            to: None,
            num: None,
        });

        let result = shares(State(state), query).await;
        assert!(result.is_ok());

        let response = response_json(result.unwrap()).await;
        assert_eq!(response["from_height"], 0);
        assert_eq!(response["to_height"], 0);
    }

    #[tokio::test]
    async fn test_shares_clamps_to_height_to_tip() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let genesis = genesis_for_tests();
        state
            .chain_store_handle
            .init_or_setup_genesis(genesis)
            .await
            .unwrap();

        let query = Query(SharesQuery {
            to: Some(9999),
            num: Some(1),
        });

        let result = shares(State(state), query).await;
        assert!(result.is_ok());

        let response = response_json(result.unwrap()).await;
        // to_height should be clamped to tip (0)
        assert_eq!(response["to_height"], 0);
    }
    /// The miner address must reach the wire in bech32m form for the pool's
    /// network, not as the witness program hex the store serializes. Nothing
    /// in the type system separates the two: both are strings, so only a test
    /// keeps the rendering from silently regressing.
    #[tokio::test]
    async fn test_shares_renders_miner_addresses() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let genesis = genesis_for_tests();
        let expected = to_address_string(&genesis.header.miner_address, Network::Signet);
        state
            .chain_store_handle
            .init_or_setup_genesis(genesis)
            .await
            .unwrap();

        let query = Query(SharesQuery {
            to: Some(0),
            num: Some(1),
        });

        let response = response_json(shares(State(state), query).await.unwrap()).await;
        let miner_address = response["shares"][0]["miner_address"].as_str().unwrap();

        assert_eq!(miner_address, expected);
        assert!(
            miner_address.starts_with("sp2pool1"),
            "expected a signet share address, got {miner_address}"
        );
    }
}
