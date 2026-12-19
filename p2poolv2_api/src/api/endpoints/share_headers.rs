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
use bitcoin::TxMerkleNode;
use p2poolv2_lib::address_display::render_header_addresses;
use p2poolv2_lib::shares::share_block::ShareHeader;
use p2poolv2_lib::shares::share_block::share_transaction::ShareTransaction;
use p2poolv2_lib::store::writer::StoreError;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Query parameters for the /share_headers endpoint.
#[derive(Deserialize)]
pub struct ShareHeadersQuery {
    /// Height to query up to (inclusive). Defaults to confirmed chain tip.
    pub to: Option<u32>,
    /// Number of headers going back from `to`. Defaults to 10.
    pub num: Option<u32>,
    /// Include share block transactions in the response.
    pub share_block_transactions: Option<bool>,
    /// Include template merkle branches in the response.
    pub template_merkle_branches: Option<bool>,
}

/// A share header entry with optional transaction and merkle branch data.
#[derive(Serialize)]
pub struct ShareHeaderEntry {
    #[serde(flatten)]
    pub header: ShareHeader,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transactions: Option<Vec<ShareTransaction>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub template_merkle_branches: Option<Vec<TxMerkleNode>>,
}

/// JSON response for the /share_headers endpoint.
#[derive(Serialize)]
pub struct ShareHeadersResponse {
    pub from_height: u32,
    pub to_height: u32,
    pub headers: Vec<ShareHeaderEntry>,
}

/// Returns raw share headers for a confirmed height range, ordered ascending.
///
/// This returns raw share headers and optional transactions.
///
/// The /shares response in contrast, includes height and blockhash,
/// to be used by block explorers.
///
/// Reads the store on a blocking thread and answers 503 when the API
/// is at its store read limit.
pub(crate) async fn share_headers(
    State(state): State<Arc<AppState>>,
    Query(query): Query<ShareHeadersQuery>,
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
    let share_block_transactions = query.share_block_transactions;
    let template_merkle_branches = query.template_merkle_branches;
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

        let include_share_txs = share_block_transactions.unwrap_or(false);
        let include_merkle_branches = template_merkle_branches.unwrap_or(false);
        let need_full_blocks = include_share_txs || include_merkle_branches;

        let store = chain_store_handle.store_handle().store();

        let headers: Vec<ShareHeaderEntry> = if need_full_blocks {
            let share_blocks =
                store
                    .query_share_blocks(from_height, to_height)
                    .map_err(|error| match &error {
                        StoreError::NotFound(_) => {
                            ApiError::NotFound(format!("Share blocks not found: {error}"))
                        }
                        _ => {
                            ApiError::ServerError(format!("Failed to query share blocks: {error}"))
                        }
                    })?;

            share_blocks
                .into_iter()
                .map(|share_block| ShareHeaderEntry {
                    header: share_block.header,
                    transactions: if include_share_txs {
                        Some(share_block.transactions)
                    } else {
                        None
                    },
                    template_merkle_branches: if include_merkle_branches {
                        Some(share_block.template_merkle_branches)
                    } else {
                        None
                    },
                })
                .collect()
        } else {
            let raw_headers = store.query_share_headers(from_height, to_height).map_err(
                |error| match &error {
                    StoreError::NotFound(_) => {
                        ApiError::NotFound(format!("Share headers not found: {error}"))
                    }
                    _ => ApiError::ServerError(format!("Failed to query share headers: {error}")),
                },
            )?;

            raw_headers
                .into_iter()
                .map(|header| ShareHeaderEntry {
                    header,
                    transactions: None,
                    template_merkle_branches: None,
                })
                .collect()
        };

        let response = ShareHeadersResponse {
            from_height,
            to_height,
            headers,
        };

        // ShareHeaderEntry flattens the header, so miner_address sits at the top
        // level of each entry rather than under a "header" key. Rendering it
        // needs both the serialized value and the typed source, so the response
        // is serialized here rather than by axum.
        let mut value = serde_json::to_value(&response).map_err(|error| {
            ApiError::ServerError(format!("Failed to serialize response: {error}"))
        })?;
        render_header_addresses(&mut value["headers"], &response.headers, network, |entry| {
            &entry.header
        });

        Ok(value)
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
    async fn test_share_headers_rejects_num_zero() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let query = Query(ShareHeadersQuery {
            to: None,
            num: Some(0),
            share_block_transactions: None,
            template_merkle_branches: None,
        });

        let result = share_headers(State(state), query).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_share_headers_rejects_num_above_max() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let query = Query(ShareHeadersQuery {
            to: None,
            num: Some(1001),
            share_block_transactions: None,
            template_merkle_branches: None,
        });

        let result = share_headers(State(state), query).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_share_headers_with_genesis() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let genesis = genesis_for_tests();
        state
            .chain_store_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        let query = Query(ShareHeadersQuery {
            to: Some(0),
            num: Some(1),
            share_block_transactions: None,
            template_merkle_branches: None,
        });

        let result = share_headers(State(state), query).await;
        assert!(result.is_ok());

        let response = response_json(result.unwrap()).await;
        assert_eq!(response["from_height"], 0);
        assert_eq!(response["to_height"], 0);
        assert_eq!(response["headers"].as_array().unwrap().len(), 1);
        // ShareHeaderEntry flattens the header, so its fields sit at the top
        // level of the entry.
        assert_eq!(
            response["headers"][0]["prev_share_blockhash"],
            genesis.header.prev_share_blockhash.to_string()
        );
        assert_eq!(
            response["headers"][0]["miner_address"],
            to_address_string(&genesis.header.miner_address, Network::Signet)
        );
        assert!(response["headers"][0]["transactions"].is_null());
    }

    #[tokio::test]
    async fn test_share_headers_with_share_block_transactions() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let genesis = genesis_for_tests();
        state
            .chain_store_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        let query = Query(ShareHeadersQuery {
            to: Some(0),
            num: Some(1),
            share_block_transactions: Some(true),
            template_merkle_branches: None,
        });

        let result = share_headers(State(state), query).await;
        assert!(result.is_ok());

        let response = response_json(result.unwrap()).await;
        assert_eq!(response["from_height"], 0);
        assert_eq!(response["to_height"], 0);
        assert_eq!(response["headers"].as_array().unwrap().len(), 1);
        assert_eq!(
            response["headers"][0]["prev_share_blockhash"],
            genesis.header.prev_share_blockhash.to_string()
        );
        assert_eq!(
            response["headers"][0]["transactions"],
            serde_json::to_value(&genesis.transactions).unwrap()
        );
    }
}
