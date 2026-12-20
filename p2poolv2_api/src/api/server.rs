// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::api::endpoints;
use crate::api::error::ApiError;
use crate::api::store_read::{
    MAX_CONCURRENT_STORE_READS, STORE_READ_WAIT, StoreReadLimit, run_store_read,
    run_store_read_json,
};
use crate::api::{auth::auth_middleware, websocket::websocket_handler};
use axum::{
    Extension, Json, Router,
    extract::{FromRef, Query, Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::Response,
    routing::{delete, get, post},
};
use p2poolv2_lib::monitoring_events::MonitoringEventSender;
use p2poolv2_lib::node::actor::NodeHandle;
use p2poolv2_lib::stratum::work::tracker::{JobTracker, parse_coinbase};
use p2poolv2_lib::utils::tcp_listener::bind_tcp_listeners;
use p2poolv2_lib::{
    accounting::stats::metrics::MetricsHandle,
    config::{ApiConfig, Chain},
    shares::chain::chain_store_handle::ChainStoreHandle,
    store::found_block::FoundBlock,
};
use serde::Deserialize;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use tower_http::cors::CorsLayer;
use tower_http::services::{ServeDir, ServeFile};
use tracing::{info, trace, warn};

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) app_config: AppConfig,
    pub(crate) chain_store_handle: ChainStoreHandle,
    pub(crate) metrics_handle: MetricsHandle,
    pub(crate) tracker_handle: Arc<JobTracker>,
    pub(crate) node_handle: NodeHandle,
    pub(crate) monitoring_event_sender: MonitoringEventSender,
    pub(crate) auth_user: Option<String>,
    pub(crate) auth_token: Option<String>,
    /// Read slots that keep store reads off the node's tokio workers.
    pub(crate) store_reads: StoreReadLimit,
}

/// Stores application config values that don't change across requests
/// Used with Extension axum framework
#[derive(Clone)]
pub struct AppConfig {
    pub pool_signature_length: usize,
    /// The chain the node mines on. Use `network()` for address rendering.
    pub chain: Chain,
    pub cors_allowed: bool,
}

impl AppConfig {
    /// The rust-bitcoin network for rendering addresses. Testnet5 maps to
    /// testnet4, whose address formats it shares.
    pub fn network(&self) -> bitcoin::Network {
        self.chain.bitcoin_network()
    }
}

/// Get AppConfig from AppState ref
impl FromRef<AppState> for AppConfig {
    fn from_ref(state: &AppState) -> Self {
        state.app_config.clone()
    }
}

#[derive(Deserialize)]
pub struct PplnsQuery {
    limit: Option<u32>,
    /// Unix seconds. Defaults to 0.
    start_time: Option<u64>,
    /// Unix seconds. Defaults to the current time.
    end_time: Option<u64>,
}

/// Build the axum router with REST routes (protected by auth middleware)
/// and the WebSocket route (which handles its own auth via query param).
fn build_router(app_state: Arc<AppState>, app_config: AppConfig) -> Router {
    async fn log_req(req: Request, next: Next) -> Result<Response, StatusCode> {
        let method = req.method().clone();
        let uri = req.uri().clone();

        // GET: /test
        trace!("{}: {}", method, uri);
        let dur = std::time::Instant::now();

        let res = next.run(req).await;

        // GET: /test 200 1ms
        trace!(
            "{}: {} {} {}ms",
            method,
            uri,
            res.status(),
            dur.elapsed().as_millis()
        );

        Ok(res)
    }

    let authenticated_routes = Router::new()
        .route("/health", get(health_check))
        .route("/metrics", get(metrics))
        .route("/pplns_shares", get(pplns_shares))
        .route("/peers", get(peers))
        .route("/chain_info", get(endpoints::chain_info::chain_info))
        .route("/shares", get(endpoints::shares::shares))
        .route("/candidates", get(endpoints::candidates::candidates))
        .route("/share", get(endpoints::share::share))
        .route("/dag", get(endpoints::dag::dag))
        .route("/found_blocks", get(endpoints::found_blocks::found_blocks))
        .route("/transaction", get(endpoints::transaction::transaction))
        .route(
            "/share_headers",
            get(endpoints::share_headers::share_headers),
        )
        .route("/blocked_ips", get(get_blocked_ips))
        .route("/blocked_ips", post(block_ip))
        .route("/blocked_ips", delete(unblock_ip))
        .layer(middleware::from_fn_with_state(
            app_state.clone(),
            auth_middleware,
        ));

    // Routes that handle their own auth or need none.
    // WebSocket validates credentials via query param in its handler.
    // Dashboard and static assets are served from disk via tower-http.
    let static_dir = std::env::var("P2POOL_STATIC_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("static"));

    let unauthenticated_routes = Router::new()
        .route("/ws", get(websocket_handler))
        .route_service(
            "/dashboard",
            ServeFile::new(static_dir.join("dashboard.html")),
        )
        .nest_service("/static", ServeDir::new(&static_dir));

    let mut router = authenticated_routes
        .merge(unauthenticated_routes)
        .layer(middleware::from_fn(log_req));

    if app_config.cors_allowed {
        router = router.layer(CorsLayer::permissive())
    }

    router.layer(Extension(app_config)).with_state(app_state)
}

/// Start the API server and return a shutdown channel and the actual bound port.
///
/// `config.hostname` may be an IP literal or a hostname. A hostname is
/// resolved and the server listens on every address it resolves to,
/// all on the same port. Addresses that fail to bind are logged as
/// warnings; startup fails only if no address could be bound. Sending
/// on (or dropping) the returned channel stops every listener.
#[allow(clippy::too_many_arguments)] // wiring constructor: each parameter is a distinct collaborator, a params struct would only move the list
pub async fn start_api_server(
    config: ApiConfig,
    chain_store_handle: ChainStoreHandle,
    metrics_handle: MetricsHandle,
    tracker_handle: Arc<JobTracker>,
    node_handle: NodeHandle,
    monitoring_event_sender: MonitoringEventSender,
    chain: Chain,
    pool_signature: Option<String>,
) -> Result<(oneshot::Sender<()>, u16), std::io::Error> {
    let app_config = AppConfig {
        pool_signature_length: pool_signature.unwrap_or_default().len(),
        chain,
        cors_allowed: config.cors_allowed,
    };

    let app_state = Arc::new(AppState {
        app_config: app_config.clone(),
        chain_store_handle,
        metrics_handle,
        tracker_handle,
        node_handle,
        monitoring_event_sender,
        auth_user: config.auth_user.clone(),
        auth_token: config.auth_token.clone(),
        store_reads: StoreReadLimit::new(MAX_CONCURRENT_STORE_READS, STORE_READ_WAIT),
    });

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let app = build_router(app_state, app_config);

    let (listeners, actual_port) =
        bind_tcp_listeners(&config.hostname, config.port, "API server").await?;

    //* Fan the single shutdown signal out to every listener.
    let (stop_sender, stop_receiver) = watch::channel(false);
    tokio::spawn(async move {
        let _ = shutdown_rx.await;
        info!("API server shutdown signal received");
        let _ = stop_sender.send(true);
    });

    for listener in listeners {
        tokio::spawn(serve_listener(listener, app.clone(), stop_receiver.clone()));
    }
    Ok((shutdown_tx, actual_port))
}

/// Serve the router on one listener until the stop signal is set.
async fn serve_listener(
    listener: TcpListener,
    app: Router,
    mut stop_receiver: watch::Receiver<bool>,
) -> Result<(), ApiError> {
    let local_address = listener
        .local_addr()
        .map_err(|error| ApiError::ServerError(error.to_string()))?;
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = stop_receiver.wait_for(|stopped| *stopped).await;
        })
        .await
        .map_err(|error| ApiError::ServerError(error.to_string()))?;

    info!("API server stopped listening on {local_address}");
    Ok(())
}

async fn health_check() -> String {
    "OK".into()
}

/// Returns pool metrics in grafana exposition format
///
/// The exposition also includes parsed coinbase outputs for showing
/// the current coinbase payout distribution
/// How long `/metrics` waits for the node's P2P health snapshot. The node
/// answers from its event loop, which never blocks, so this only trips if the
/// node has stopped; the scrape then omits the P2P series rather than hang.
const P2P_HEALTH_TIMEOUT: Duration = Duration::from_secs(1);

/// Maximum number of individual bitcoin blocks in a Prometheus scrape.
const MAX_FOUND_BLOCK_METRICS: usize = 100;

async fn metrics(State(state): State<Arc<AppState>>) -> String {
    //  Get base metrics
    let pool_metrics = state.metrics_handle.get_metrics().await;
    let mut exposition = pool_metrics.get_exposition();

    if let Some(coinbase_distribution) = parse_coinbase::get_distribution(
        &state.tracker_handle,
        state.app_config.pool_signature_length,
        state.app_config.network(),
    ) {
        exposition.push_str("# HELP coinbase_rewards_distribution Current coinbase rewards distribution between users\n");
        exposition.push_str(&coinbase_distribution);
    }

    if let Some(network_difficulty) = state.tracker_handle.get_network_difficulty() {
        exposition.push_str("# HELP network_difficulty Current bitcoin network difficulty\n");
        exposition.push_str("# TYPE network_difficulty gauge\n");
        exposition.push_str(&format!("network_difficulty {network_difficulty}\n"));
    }

    //* Both store-backed series come from one gated read on a blocking
    //* thread. When the API is at its read limit the scrape still answers,
    //* without these series, like the P2P health timeout below.
    //* Count every key for the lifetime counter, but decode only the
    //* most recent blocks for the individual gauges.
    let chain_store_handle = state.chain_store_handle.clone();
    let chain = state.app_config.chain;
    let store_series = run_store_read(&state.store_reads, move || {
        let total_work = chain_store_handle
            .is_current()
            .then(|| chain_store_handle.get_total_work());
        let found_blocks = chain_store_handle
            .get_latest_found_blocks(MAX_FOUND_BLOCK_METRICS, usize::MAX)
            .map(|blocks| found_blocks_exposition(&blocks.found_blocks, blocks.counted, chain));
        Ok((total_work, found_blocks))
    })
    .await;

    match store_series {
        Ok((total_work, found_blocks)) => {
            // Cumulative confirmed sharechain work at the tip. Read live from the store
            // so it is reorg- and restart-safe (it always reflects the canonical
            // confirmed chain). Pool hashrate on Grafana is rate(sharechain_work_total),
            // since chain work is measured in expected hashes.
            //
            // Only emitted while the chain is current. During sync the confirmed tip
            // advances by the whole backlog in a short wall-clock window, which would
            // make rate() report replay speed as an inflated hashrate. Suppressing the
            // sample during sync leaves a gap instead; Prometheus staleness then keeps
            // rate() from bridging the sync jump when work resumes.
            match total_work {
                Some(Ok(total_work)) => {
                    exposition.push_str(
                        "# HELP sharechain_work_total Cumulative confirmed sharechain work in expected hashes; pool hashrate is rate() of this\n",
                    );
                    exposition.push_str("# TYPE sharechain_work_total counter\n");
                    exposition.push_str(&format!(
                        "sharechain_work_total {}\n",
                        work_to_f64(total_work)
                    ));
                }
                Some(Err(error)) => warn!("Failed to read total work for /metrics: {error}"),
                None => {}
            }

            // Found bitcoin blocks are read live from the store, where they are
            // recorded on confirmation. Not gated on is_current: the list is derived
            // from the share chain and timestamped with bitcoin header times, so it is
            // correct during sync and the same on every node.
            match found_blocks {
                Ok(found_blocks_series) => exposition.push_str(&found_blocks_series),
                Err(error) => warn!("Failed to read found blocks for /metrics: {error}"),
            }
        }
        Err(error) => warn!("Skipped store-backed series for /metrics: {error}"),
    }

    match tokio::time::timeout(P2P_HEALTH_TIMEOUT, state.node_handle.get_p2p_health()).await {
        Ok(Ok(p2p_health)) => exposition.push_str(&p2p_health.exposition()),
        Ok(Err(error)) => warn!("Failed to read P2P health for /metrics: {error}"),
        Err(_) => warn!("Timed out reading P2P health for /metrics"),
    }

    exposition
}

/// Exposition for the bitcoin blocks found by the pool. The store
/// returns the newest blocks first. Emit them in ascending height order.
///
/// Emits a counter of all found blocks and one gauge per supplied block, set to
/// its bitcoin header time and labeled with blockhash, height, miner and the
/// bitcoin chain so Grafana can list the blocks and link each to the block
/// explorer for that chain. The network label uses bitcoin core's chain names
/// (main, testnet4, testnet5, signet, regtest), so testnet5 blocks are not
/// labeled testnet4. Entries are never deleted from the store, so the counter
/// is monotonic.
fn found_blocks_exposition(found_blocks: &[FoundBlock], total: usize, chain: Chain) -> String {
    let mut output = String::with_capacity(256 + found_blocks.len() * 256);
    output.push_str(
        "# HELP bitcoin_blocks_found_total Total number of bitcoin blocks found by the pool\n",
    );
    output.push_str("# TYPE bitcoin_blocks_found_total counter\n");
    output.push_str(&format!("bitcoin_blocks_found_total {total}\n"));
    output.push_str(
        "# HELP bitcoin_block_found_time_seconds Bitcoin header time of a block found by the pool, labeled with blockhash, height, miner and network\n",
    );
    output.push_str("# TYPE bitcoin_block_found_time_seconds gauge\n");
    let network_name = chain.as_str();
    for found_block in found_blocks.iter().rev() {
        output.push_str(&format!(
            "bitcoin_block_found_time_seconds{{blockhash=\"{}\",height=\"{}\",miner=\"{}\",network=\"{}\"}} {}\n",
            found_block.bitcoin_blockhash,
            found_block.bitcoin_height,
            found_block.miner_bitcoin_address,
            network_name,
            found_block.bitcoin_time
        ));
    }
    output
}

/// Convert 256-bit chain work to an f64 for Prometheus exposition. Lossy in the
/// low bits but monotonic, which is all rate() needs for a hashrate.
fn work_to_f64(work: bitcoin::Work) -> f64 {
    work.to_le_bytes()
        .iter()
        .rev()
        .fold(0.0_f64, |acc, &byte| acc * 256.0 + byte as f64)
}

/// Response type for the /peers endpoint.
///
use p2poolv2_lib::node::connection_tracker::PeerInfoResponse;

/// Returns enriched info for all connected peers including IP, direction,
/// and connection duration.
async fn peers(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<PeerInfoResponse>>, ApiError> {
    let peer_infos = state
        .node_handle
        .get_peer_infos()
        .await
        .map_err(|error| ApiError::ServerError(format!("Failed to get peer infos: {error}")))?;
    Ok(Json(peer_infos))
}

/// Request body for block/unblock IP endpoints.
#[derive(Deserialize)]
struct BlockIpRequest {
    ip: String,
}

/// List all blocked IPs.
async fn get_blocked_ips(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<String>>, ApiError> {
    let ips =
        state.node_handle.get_blocked_ips().await.map_err(|error| {
            ApiError::ServerError(format!("Failed to get blocked IPs: {error}"))
        })?;
    let ip_strings: Vec<String> = ips.iter().map(|ip| ip.to_string()).collect();
    Ok(Json(ip_strings))
}

/// Add an IP to the runtime blocklist.
async fn block_ip(
    State(state): State<Arc<AppState>>,
    Json(body): Json<BlockIpRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ip: std::net::IpAddr = body
        .ip
        .parse()
        .map_err(|error| ApiError::BadRequest(format!("Invalid IP address: {error}")))?;
    state
        .node_handle
        .block_ip(ip)
        .await
        .map_err(|error| ApiError::ServerError(format!("Failed to block IP: {error}")))?;
    Ok(Json(serde_json::json!({"blocked": body.ip})))
}

/// Remove an IP from the runtime blocklist.
async fn unblock_ip(
    State(state): State<Arc<AppState>>,
    Json(body): Json<BlockIpRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ip: std::net::IpAddr = body
        .ip
        .parse()
        .map_err(|error| ApiError::BadRequest(format!("Invalid IP address: {error}")))?;
    state
        .node_handle
        .unblock_ip(ip)
        .await
        .map_err(|error| ApiError::ServerError(format!("Failed to unblock IP: {error}")))?;
    Ok(Json(serde_json::json!({"unblocked": body.ip})))
}

/// Returns PPLNS shares with optional time filtering and limit. The
/// `start_time` and `end_time` query parameters are unix seconds; axum
/// rejects non-numeric values with 400 before this handler runs.
///
/// Reads the store on a blocking thread and answers 503 when the API
/// is at its store read limit.
async fn pplns_shares(
    State(state): State<Arc<AppState>>,
    Query(query): Query<PplnsQuery>,
) -> Result<Response, ApiError> {
    let limit = query.limit.unwrap_or(100);

    if !(1..=endpoints::MAX_NUM_SHARES_IN_RESPONSE).contains(&limit) {
        return Err(ApiError::BadRequest(format!(
            "limit must be between 1 and {}, got {limit}",
            endpoints::MAX_NUM_SHARES_IN_RESPONSE
        )));
    }

    let start_time = query.start_time.unwrap_or(0);

    let end_time = match query.end_time {
        Some(unix_seconds) => unix_seconds,
        None => {
            // Default to current time
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|error| ApiError::ServerError(error.to_string()))?
                .as_secs()
        }
    };

    if end_time < start_time {
        return Err(ApiError::BadRequest(
            "end_time must not be before start_time".into(),
        ));
    }

    let chain_store_handle = state.chain_store_handle.clone();
    run_store_read_json(&state.store_reads, move || {
        Ok(chain_store_handle.get_pplns_shares_filtered(
            Some(limit as usize),
            Some(start_time),
            Some(end_time),
        ))
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::State;

    #[test]
    fn test_work_to_f64() {
        // Little-endian bytes for 256 (0x0100).
        let mut le = [0u8; 32];
        le[1] = 1;
        assert_eq!(work_to_f64(bitcoin::Work::from_le_bytes(le)), 256.0);

        // 65536 (0x010000) is larger.
        let mut le_larger = [0u8; 32];
        le_larger[2] = 1;
        let larger = bitcoin::Work::from_le_bytes(le_larger);
        assert_eq!(work_to_f64(larger), 65536.0);
        assert!(work_to_f64(larger) > work_to_f64(bitcoin::Work::from_le_bytes(le)));
    }

    use base64::Engine;
    use bitcoin::blockdata::constants::genesis_block;
    use bitcoin::{Amount, Network, TxOut};
    use p2poolv2_lib::accounting::stats::metrics;
    use p2poolv2_lib::monitoring_events::create_monitoring_event_channel;
    use p2poolv2_lib::shares::share_block::ShareBlock;
    use p2poolv2_lib::stratum::work::block_template::BlockTemplate;
    use p2poolv2_lib::stratum::work::coinbase::parse_address;
    use p2poolv2_lib::stratum::work::tracker::start_tracker_actor;
    use p2poolv2_lib::test_utils::{
        TestShareBlockBuilder, build_confirmed_test_chain_with, setup_test_chain_store_handle,
    };
    use std::collections::HashMap;
    use std::str::FromStr;
    use std::sync::Arc;

    /// Helper to build an AppState with the given NodeHandle for endpoint tests.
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
    async fn test_metrics_endpoint_includes_p2p_health() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let exposition = metrics(State(state)).await;

        assert!(exposition.contains("# TYPE p2p_connected_peers gauge\np2p_connected_peers 0\n"));
        assert!(exposition.contains("p2p_connections_closed_unresponsive_total 0\n"));
    }

    #[tokio::test]
    async fn test_metrics_omits_store_series_when_store_reads_saturated() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;
        state
            .chain_store_handle
            .init_or_setup_genesis(TestShareBlockBuilder::new().nonce(0xe9695791).build())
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

        let exposition = metrics(State(Arc::new(saturated_state))).await;

        //* The scrape still answers with the series that need no store
        //* read, and leaves out the found blocks series it could not read.
        assert!(exposition.contains("p2p_connected_peers 0\n"));
        assert!(!exposition.contains("bitcoin_blocks_found_total"));
    }

    #[test]
    fn test_found_blocks_exposition_keeps_total_independent_of_rows() {
        let found_blocks = vec![FoundBlock {
            bitcoin_height: 840000,
            bitcoin_blockhash: bitcoin::BlockHash::from_str(
                "0000000000000000000320283a032748cef8227873ff4872689bf23f1cda83a5",
            )
            .unwrap(),
            share_blockhash: bitcoin::BlockHash::from_str(
                "00000000000000000001b4e3a8b6c1d2e3f405162738495a6b7c8d9e0f1a2b3c",
            )
            .unwrap(),
            bitcoin_time: 1713571767,
            miner_bitcoin_address: "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh".to_string(),
        }];

        let exposition = found_blocks_exposition(&found_blocks, 101, Chain::Main);

        assert!(exposition.contains(
            "# TYPE bitcoin_blocks_found_total counter\nbitcoin_blocks_found_total 101\n"
        ));
        assert!(exposition.contains("# TYPE bitcoin_block_found_time_seconds gauge\n"));
        assert!(exposition.contains(
            "bitcoin_block_found_time_seconds{blockhash=\"0000000000000000000320283a032748cef8227873ff4872689bf23f1cda83a5\",height=\"840000\",miner=\"bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh\",network=\"main\"} 1713571767\n"
        ));
    }

    /// Testnet5 renders addresses as testnet4, but its found blocks must be
    /// labeled testnet5 so Grafana does not link them to a testnet4 explorer.
    #[test]
    fn test_found_blocks_exposition_labels_testnet5_blocks_testnet5() {
        let found_blocks = vec![FoundBlock {
            bitcoin_height: 2843,
            bitcoin_blockhash: bitcoin::BlockHash::from_str(
                "0000000000000510b43c583c68c5c442e30630026c0b5f22bce907a28867c6db",
            )
            .unwrap(),
            share_blockhash: bitcoin::BlockHash::from_str(
                "00000000000000000001b4e3a8b6c1d2e3f405162738495a6b7c8d9e0f1a2b3c",
            )
            .unwrap(),
            bitcoin_time: 1794379121,
            miner_bitcoin_address: "tb1qpzjmukvv5vulz640jlust6j345ghw2p8hwl6e4".to_string(),
        }];

        let exposition = found_blocks_exposition(&found_blocks, 1, Chain::Testnet5);

        assert!(exposition.contains("network=\"testnet5\"} 1794379121\n"));
        assert!(!exposition.contains("network=\"testnet4\""));
    }

    #[test]
    fn test_found_blocks_exposition_with_no_blocks() {
        let exposition = found_blocks_exposition(&[], 0, Chain::Testnet4);

        assert!(exposition.contains("bitcoin_blocks_found_total 0\n"));
        assert!(!exposition.contains("bitcoin_block_found_time_seconds{"));
    }

    #[tokio::test]
    async fn test_metrics_exposes_all_100_found_blocks() {
        let (state, _temp_dir) = build_test_state(NodeHandle::new_for_test()).await;
        let header = genesis_block(Network::Regtest).header;
        build_confirmed_test_chain_with(&state.chain_store_handle, 100, |share, height| {
            share.header.bitcoin_header = header;
            share.header.bitcoin_height = height as u64;
        })
        .await;

        let exposition = metrics(State(state)).await;

        assert!(exposition.contains("bitcoin_blocks_found_total 100\n"));
        assert_eq!(
            exposition
                .matches("bitcoin_block_found_time_seconds{")
                .count(),
            100
        );
        let first = exposition.find("height=\"1\"").unwrap();
        let last = exposition.find("height=\"100\"").unwrap();
        assert!(first < last);
    }

    #[tokio::test]
    async fn test_metrics_limits_found_blocks_to_latest_100() {
        let (state, _temp_dir) = build_test_state(NodeHandle::new_for_test()).await;
        let header = genesis_block(Network::Regtest).header;
        build_confirmed_test_chain_with(&state.chain_store_handle, 101, |share, height| {
            share.header.bitcoin_header = header;
            share.header.bitcoin_height = height as u64;
        })
        .await;

        let exposition = metrics(State(state)).await;

        assert!(exposition.contains("bitcoin_blocks_found_total 101\n"));
        assert_eq!(
            exposition
                .matches("bitcoin_block_found_time_seconds{")
                .count(),
            100
        );
        assert!(!exposition.contains("height=\"1\""));
        assert!(exposition.contains("height=\"2\""));
        assert!(exposition.contains("height=\"101\""));
    }

    #[tokio::test]
    async fn test_metrics_endpoint_exposes_found_blocks() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;
        let genesis = TestShareBlockBuilder::new().nonce(0xe9695791).build();
        state
            .chain_store_handle
            .init_or_setup_genesis(genesis.clone())
            .await
            .unwrap();

        // The regtest genesis header meets its own target, so confirming
        // this share records a found bitcoin block.
        let mut share = TestShareBlockBuilder::new()
            .prev_share_blockhash(genesis.block_hash().to_string())
            .nonce(0xe9695792)
            .build();
        share.header.bitcoin_header = genesis_block(Network::Regtest).header;
        state
            .chain_store_handle
            .add_share_block_and_organise_header(share.clone())
            .await
            .unwrap();
        state
            .chain_store_handle
            .mark_block_valid(share.block_hash())
            .await
            .unwrap();
        state.chain_store_handle.organise_block().await.unwrap();

        let exposition = metrics(State(state)).await;

        assert!(exposition.contains("bitcoin_blocks_found_total 1\n"));
        assert!(exposition.contains(&format!(
            "bitcoin_block_found_time_seconds{{blockhash=\"{}\",height=\"{}\",miner=\"{}\",network=\"signet\"}} {}\n",
            share.header.bitcoin_header.block_hash(),
            share.header.bitcoin_height,
            share.header.miner_bitcoin_address,
            share.header.bitcoin_header.time
        )));
    }

    #[tokio::test]
    async fn test_peers_endpoint_returns_empty_list() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let response = peers(State(state)).await.unwrap();
        assert!(response.0.is_empty());
    }

    #[tokio::test]
    async fn test_peers_endpoint_returns_peer_list() {
        let (node_handle, expected_peer_ids) = NodeHandle::new_for_test_with_peer_count(3);
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let response = peers(State(state)).await.unwrap();
        let peer_responses = &response.0;

        assert_eq!(peer_responses.len(), 3);

        let returned_ids: Vec<&str> = peer_responses
            .iter()
            .map(|peer| peer.peer_id.as_str())
            .collect();
        for expected_id in &expected_peer_ids {
            assert!(
                returned_ids.contains(&expected_id.as_str()),
                "Expected peer ID {expected_id} not found in response"
            );
        }
    }

    #[tokio::test]
    async fn test_peers_endpoint_returns_round_trip_times_in_milliseconds() {
        let (node_handle, _) = NodeHandle::new_for_test_with_peer_count(2);
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let response = peers(State(state)).await.unwrap();
        let response_json = serde_json::to_value(response.0).unwrap();

        assert_eq!(
            response_json[0]["latest_round_trip_time_milliseconds"],
            serde_json::json!(24)
        );
        assert_eq!(
            response_json[0]["smoothed_round_trip_time_milliseconds"],
            serde_json::json!(16)
        );
        assert_eq!(
            response_json[1]["latest_round_trip_time_milliseconds"],
            serde_json::Value::Null
        );
        assert_eq!(
            response_json[1]["smoothed_round_trip_time_milliseconds"],
            serde_json::Value::Null
        );
    }

    #[tokio::test]
    async fn test_metrics_endpoint_exposes_coinbase_split() {
        let tracker_handle = start_tracker_actor();

        let temp_dir = tempfile::tempdir().unwrap();
        let metrics_handle = metrics::start_metrics(temp_dir.path().to_str().unwrap().to_string())
            .await
            .unwrap();

        //  Use Signet Addresses
        let address = parse_address(
            "tb1q3udk7r26qs32ltf9nmqrjaaa7tr55qmkk30q5d",
            Network::Signet,
        )
        .unwrap();

        let donation_address = parse_address(
            "tb1q0afww6y0kgl4tyjjyv6xlttvfwdfqxvrfzz35f",
            Network::Signet,
        )
        .unwrap();

        let template = BlockTemplate {
            default_witness_commitment: Some(
                "6a24aa21a9ed0100000000000000000000000000000000000000000000000000000000000000"
                    .to_string(),
            ),
            height: 100,
            version: 0x20000000,
            previousblockhash: "0000000000000000000000000000000000000000000000000000000000000000"
                .to_string(),
            bits: "1d00ffff".to_string(),
            curtime: 1234567890,
            transactions: vec![],
            coinbasevalue: 50_0000_0000,
            coinbaseaux: HashMap::new(),
            rules: vec![],
            vbavailable: HashMap::new(),
            vbrequired: 0,
            longpollid: "".to_string(),
            target: "".to_string(),
            mintime: 0,
            mutable: vec![],
            noncerange: "".to_string(),
            sigoplimit: 0,
            sizelimit: 0,
            weightlimit: 0,
        };

        let pool_signature = b"P2Poolv2";

        // Build outputs
        let outputs = vec![
            TxOut {
                value: Amount::from_str("49 BTC").unwrap(),
                script_pubkey: address.script_pubkey(),
            },
            TxOut {
                value: Amount::from_str("1 BTC").unwrap(),
                script_pubkey: donation_address.script_pubkey(),
            },
        ];

        // Manually construct coinbase2 hex matching the new scriptSig layout:
        // [nsecs_push][pool_sig_push][sequence][outputs][locktime]
        // No commitment hash push since share_commitment is None.
        let mut coinbase2_bytes = Vec::new();
        coinbase2_bytes.push(0x08); // push 8 bytes for nsecs
        coinbase2_bytes.extend_from_slice(&[0u8; 8]); // dummy nsecs
        coinbase2_bytes.push(pool_signature.len() as u8);
        coinbase2_bytes.extend_from_slice(pool_signature);
        coinbase2_bytes.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]); // Sequence
        coinbase2_bytes.extend_from_slice(&bitcoin::consensus::serialize(&outputs)); // Outputs
        coinbase2_bytes.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // LockTime

        let coinbase2_hex = hex::encode(coinbase2_bytes);

        //  Insert Job into Tracker
        let job_id = tracker_handle.get_next_job_id();
        tracker_handle.insert_job(
            Arc::new(template),
            "".to_string(),
            coinbase2_hex,
            None,
            p2poolv2_lib::test_utils::TEST_COINBASE_NSECS,
            vec![],
            job_id,
        );

        //  Mock ChainStore
        let _genesis = ShareBlock::build_genesis_for_network(Chain::Signet);
        let (chain_store_handle, _temp_dir) = setup_test_chain_store_handle(true).await;

        //  Prepare AppState
        let node_handle = NodeHandle::new_for_test();
        let state = Arc::new(AppState {
            app_config: AppConfig {
                pool_signature_length: 8,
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

        let response_body = metrics(State(state)).await;

        println!("{response_body}");

        //  Verify Output
        assert!(response_body.contains(
            "coinbase_output{index=\"0\",address=\"tb1q3udk7r26qs32ltf9nmqrjaaa7tr55qmkk30q5d\"} 4900000000"
        ));
        assert!(response_body.contains(
            "coinbase_output{index=\"1\",address=\"tb1q0afww6y0kgl4tyjjyv6xlttvfwdfqxvrfzz35f\"} 100000000"
        ));
    }

    #[tokio::test]
    async fn test_pplns_shares_rejects_limit_zero() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let query = Query(PplnsQuery {
            limit: Some(0),
            start_time: None,
            end_time: None,
        });

        let result = pplns_shares(State(state), query).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_pplns_shares_rejects_limit_above_max() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let query = Query(PplnsQuery {
            limit: Some(1001),
            start_time: None,
            end_time: None,
        });

        let result = pplns_shares(State(state), query).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_pplns_shares_rejects_end_before_start() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let query = Query(PplnsQuery {
            limit: None,
            // 2025-01-02T00:00:00Z
            start_time: Some(1_735_776_000),
            // 2025-01-01T00:00:00Z
            end_time: Some(1_735_689_600),
        });

        let result = pplns_shares(State(state), query).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_pplns_shares_defaults_limit() {
        let node_handle = NodeHandle::new_for_test();
        let (state, _temp_dir) = build_test_state(node_handle).await;

        let query = Query(PplnsQuery {
            limit: None,
            start_time: None,
            end_time: None,
        });

        let result = pplns_shares(State(state), query).await;
        assert!(result.is_ok());
    }

    /// Build an AppState with auth credentials configured.
    async fn build_auth_test_state() -> (Arc<AppState>, tempfile::TempDir, String) {
        let (chain_store_handle, temp_dir) = setup_test_chain_store_handle(true).await;
        let metrics_temp = tempfile::tempdir().unwrap();
        let metrics_handle =
            metrics::start_metrics(metrics_temp.path().to_str().unwrap().to_string())
                .await
                .unwrap();
        let tracker_handle = start_tracker_actor();
        let node_handle = NodeHandle::new_for_test();

        let username = "testuser";
        let password = "testpassword";
        let salt = "testsalt";
        let hmac = p2poolv2_lib::auth::password_to_hmac(salt, password).unwrap();
        let token = format!("{salt}${hmac}");

        let base64_credentials =
            base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));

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
            auth_user: Some(username.to_string()),
            auth_token: Some(token),
            store_reads: StoreReadLimit::new(MAX_CONCURRENT_STORE_READS, STORE_READ_WAIT),
        });
        (state, temp_dir, base64_credentials)
    }

    #[tokio::test]
    async fn test_rest_with_valid_auth_header_succeeds() {
        use tower::ServiceExt;

        let (state, _temp_dir, base64_credentials) = build_auth_test_state().await;
        let app = build_router(state.clone(), state.app_config.clone());

        let request = http::Request::builder()
            .uri("/health")
            .header("Authorization", format!("Basic {base64_credentials}"))
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
    }

    #[tokio::test]
    async fn test_rest_without_auth_header_returns_401() {
        use tower::ServiceExt;

        let (state, _temp_dir, _base64_credentials) = build_auth_test_state().await;
        let app = build_router(state.clone(), state.app_config.clone());

        let request = http::Request::builder()
            .uri("/health")
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_rest_with_token_param_returns_401() {
        use tower::ServiceExt;

        let (state, _temp_dir, base64_credentials) = build_auth_test_state().await;
        let app = build_router(state.clone(), state.app_config.clone());

        // Token query param should NOT authenticate REST routes
        let request = http::Request::builder()
            .uri(format!("/health?token={base64_credentials}"))
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), http::StatusCode::UNAUTHORIZED);
    }

    /// Start a real HTTP server on a random port and return (base_url, shutdown_tx).
    ///
    /// WebSocket upgrade tests need a real TCP connection because axum's
    /// WebSocketUpgrade extractor rejects non-upgradeable requests with 426.
    async fn start_test_server(state: Arc<AppState>) -> (String, oneshot::Sender<()>) {
        let app = build_router(state.clone(), state.app_config.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

        tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = shutdown_rx.await;
                })
                .await
                .unwrap();
        });

        (format!("http://{addr}"), shutdown_tx)
    }

    #[tokio::test]
    async fn test_ws_without_token_returns_401() {
        let (state, _temp_dir, _base64_credentials) = build_auth_test_state().await;
        let (base_url, _shutdown_tx) = start_test_server(state).await;

        let response = reqwest::Client::new()
            .get(format!("{base_url}/ws"))
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), 401);
    }

    #[tokio::test]
    async fn test_ws_with_valid_token_param_upgrades() {
        let (state, _temp_dir, base64_credentials) = build_auth_test_state().await;
        let (base_url, _shutdown_tx) = start_test_server(state).await;

        let response = reqwest::Client::new()
            .get(format!("{base_url}/ws?token={base64_credentials}"))
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
            .send()
            .await
            .unwrap();

        // 101 Switching Protocols means the upgrade succeeded
        assert_eq!(response.status(), 101);
    }

    #[tokio::test]
    async fn test_ws_with_auth_header_only_does_not_upgrade() {
        let (state, _temp_dir, base64_credentials) = build_auth_test_state().await;
        let (base_url, _shutdown_tx) = start_test_server(state).await;

        // Auth header alone should NOT authenticate the WebSocket route
        let response = reqwest::Client::new()
            .get(format!("{base_url}/ws"))
            .header("Authorization", format!("Basic {base64_credentials}"))
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
            .send()
            .await
            .unwrap();

        assert_ne!(
            response.status(),
            101,
            "WebSocket upgrade should not succeed with only an Authorization header"
        );
    }

    #[tokio::test]
    async fn test_cors_headers_present_when_enabled() {
        use tower::ServiceExt;

        let node_handle = NodeHandle::new_for_test();
        let (chain_store_handle, _temp_dir) =
            p2poolv2_lib::test_utils::setup_test_chain_store_handle(true).await;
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
                cors_allowed: true,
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

        let app = build_router(state.clone(), state.app_config.clone());

        let request = http::Request::builder()
            .uri("/health")
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .unwrap();

        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);

        let headers = response.headers();
        assert_eq!(
            headers.get("access-control-allow-origin"),
            Some(&"*".parse().unwrap()),
            "access-control-allow-origin header should be present"
        );
    }
}
