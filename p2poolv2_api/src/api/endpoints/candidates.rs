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

/// Query parameters for the /candidates endpoint.
#[derive(Deserialize)]
pub struct CandidatesQuery {
    /// Height to query up to (inclusive). Defaults to candidate chain tip.
    pub to: Option<u32>,
    /// Number of candidates going back from `to`. Defaults to 10.
    pub num: Option<u32>,
}

/// JSON response for the /candidates endpoint.
#[derive(Serialize)]
pub struct CandidatesResponse {
    pub from_height: u32,
    pub to_height: u32,
    pub shares: Vec<ShareInfoDisplay>,
}

/// Returns candidate shares and their uncles for a height range.
///
/// Reads the store on a blocking thread and answers 503 when the API
/// is at its store read limit.
pub(crate) async fn candidates(
    State(state): State<Arc<AppState>>,
    Query(query): Query<CandidatesQuery>,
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
        let candidate_height = chain_store_handle
            .get_candidate_tip_height()
            .map_err(|error| {
                ApiError::ServerError(format!("Failed to get candidate tip height: {error}"))
            })?
            .ok_or_else(|| ApiError::NotFound("No candidate chain tip found".to_string()))?;

        let to_height = match requested_to {
            Some(height) => {
                if height > candidate_height {
                    candidate_height
                } else {
                    height
                }
            }
            None => candidate_height,
        };

        let from_height = to_height.saturating_sub(num.saturating_sub(1));

        let store = chain_store_handle.store_handle().store();
        let candidates = store
            .query_candidates(from_height, to_height)
            .map_err(|error| {
                ApiError::ServerError(format!("Failed to query candidates: {error}"))
            })?;

        Ok(CandidatesResponse {
            from_height,
            to_height,
            shares: ShareInfoDisplay::from_share_infos(&candidates, Some(network)),
        })
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::server::{AppConfig, AppState};
    use crate::api::store_read::{MAX_CONCURRENT_STORE_READS, STORE_READ_WAIT, StoreReadLimit};
    use axum::extract::{Query, State};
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
    async fn test_candidates_rejects_num_zero() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let query = Query(CandidatesQuery {
            to: None,
            num: Some(0),
        });

        let result = candidates(State(state), query).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_candidates_rejects_num_above_max() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let query = Query(CandidatesQuery {
            to: None,
            num: Some(1001),
        });

        let result = candidates(State(state), query).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_candidates_accepts_num_at_max() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let genesis = genesis_for_tests();
        state
            .chain_store_handle
            .init_or_setup_genesis(genesis)
            .await
            .unwrap();

        let query = Query(CandidatesQuery {
            to: None,
            num: Some(100),
        });

        let result = candidates(State(state), query).await;
        // Will return NotFound since genesis doesn't create candidate entries,
        // but the important thing is it doesn't reject num=100 as BadRequest
        match result {
            Ok(_) => {} // passed validation
            Err(ApiError::BadRequest(_)) => panic!("num=100 should not be rejected as BadRequest"),
            Err(_) => {} // NotFound or ServerError is fine, means validation passed
        }
    }

    #[tokio::test]
    async fn test_candidates_returns_not_found_on_empty_store() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let query = Query(CandidatesQuery {
            to: None,
            num: None,
        });

        let result = candidates(State(state), query).await;
        assert!(result.is_err());
    }
}
