// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::api::error::ApiError;
use crate::api::server::AppState;
use crate::api::store_read::run_store_read_json;
use axum::{extract::State, response::Response};
use p2poolv2_lib::VERSION;
use p2poolv2_lib::monitoring_events::ChainInfo;
use std::sync::Arc;

/// Returns chain state information including software version, tip height,
/// total work, and candidate info.
///
/// Reads the store on a blocking thread and answers 503 when the API
/// is at its store read limit.
pub(crate) async fn chain_info(State(state): State<Arc<AppState>>) -> Result<Response, ApiError> {
    let chain_store_handle = state.chain_store_handle.clone();
    run_store_read_json(&state.store_reads, move || {
        let genesis_blockhash = chain_store_handle
            .get_genesis_blockhash()
            .map(|hash| hash.to_string());

        let chain_tip_height = chain_store_handle
            .get_tip_height()
            .map_err(|error| ApiError::ServerError(format!("Failed to get tip height: {error}")))?;

        let chain_tip_blockhash = chain_store_handle
            .get_chain_tip()
            .map(|hash| Some(hash.to_string()))
            .map_err(|error| ApiError::ServerError(format!("Failed to get chain tip: {error}")))?;

        let total_work = format!(
            "{:#x}",
            chain_store_handle
                .get_total_work()
                .map_err(|error| ApiError::ServerError(format!(
                    "Failed to get total work: {error}"
                )))?
        );

        let top_candidate_height =
            chain_store_handle
                .get_candidate_tip_height()
                .map_err(|error| {
                    ApiError::ServerError(format!("Failed to get candidate tip height: {error}"))
                })?;

        let top_candidate_blockhash = top_candidate_height.and_then(|height| {
            chain_store_handle
                .store_handle()
                .store()
                .get_candidate_at_height(height)
                .ok()
                .map(|hash| hash.to_string())
        });

        let response = ChainInfo {
            version: VERSION,
            genesis_blockhash,
            chain_tip_height,
            total_work,
            chain_tip_blockhash,
            top_candidate_height,
            top_candidate_blockhash,
        };

        Ok(response)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::server::{AppConfig, AppState};
    use crate::api::store_read::{MAX_CONCURRENT_STORE_READS, STORE_READ_WAIT, StoreReadLimit};
    use crate::api::test_utils::response_json;
    use axum::extract::State;
    use p2poolv2_lib::accounting::stats::metrics;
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
    async fn test_chain_info_errors_on_empty_store() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let result = chain_info(State(state)).await;
        // Empty store has no total_work data, so handler returns ServerError
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_chain_info_after_genesis() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let genesis = genesis_for_tests();
        state
            .chain_store_handle
            .init_or_setup_genesis(genesis)
            .await
            .unwrap();

        let result = chain_info(State(state)).await;
        assert!(result.is_ok());

        let response = response_json(result.unwrap()).await;
        assert_eq!(response["version"], VERSION);
        assert!(response["genesis_blockhash"].is_string());
        assert_eq!(response["chain_tip_height"], 0);
        assert!(response["chain_tip_blockhash"].is_string());
        assert!(!response["total_work"].as_str().unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_chain_info_returns_none_when_no_genesis() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        // get_total_work errors on empty store, so this will return ServerError.
        // The key point is that it propagates the error rather than returning
        // fake defaults like height=0 and all-zero blockhash.
        let result = chain_info(State(state)).await;
        assert!(result.is_err());
    }
}
