// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use base64::Engine;
use p2poolv2_api::api::error::ApiError;
use p2poolv2_api::start_api_server;
use p2poolv2_lib::accounting::{
    payout::simple_pplns::SimplePplnsShare, stats::metrics::start_metrics,
};
use p2poolv2_lib::config::{ApiConfig, Chain};
use p2poolv2_lib::monitoring_events::create_monitoring_event_channel;
use p2poolv2_lib::node::actor::NodeHandle;
use p2poolv2_lib::stratum::work::tracker::start_tracker_actor;
use p2poolv2_lib::test_utils::setup_test_chain_store_handle;
use reqwest::{Client, header};
use tokio::time::{Duration, sleep};

#[tokio::test]
async fn test_api_server_without_authentication() -> Result<(), ApiError> {
    let (chain_store_handle, temp_dir) = setup_test_chain_store_handle(true).await;

    let tracker_handle = start_tracker_actor();
    // Start metrics actor
    let metrics_handle = start_metrics(temp_dir.path().to_str().unwrap().to_string())
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;

    let api_config = ApiConfig {
        hostname: "127.0.0.1".into(),
        port: 0,
        auth_user: None,
        auth_token: None,
        auth_password: None,
        cors_allowed: false,
    };

    // Start API server with the new signature
    let node_handle = NodeHandle::new_for_test();
    let (shutdown_tx, actual_port) = start_api_server(
        api_config.clone(),
        chain_store_handle,
        metrics_handle,
        tracker_handle,
        node_handle,
        create_monitoring_event_channel(),
        Chain::Signet,
        Some("p2poolv2".to_string()),
    )
    .await
    .map_err(|e| ApiError::ServerError(e.to_string()))?;

    // Give server a moment to start
    sleep(Duration::from_millis(500)).await;

    let client = Client::new();

    // Check /health endpoint
    let response = client
        .get(format!("http://127.0.0.1:{actual_port}/health"))
        .send()
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;

    assert!(
        response.status().is_success(),
        "Health endpoint did not return 200 OK"
    );
    let body = response
        .text()
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;
    assert_eq!(body, "OK", "Health endpoint returned unexpected body");

    // Send shutdown signal
    let _ = shutdown_tx.send(());

    // Give server a moment to shut down
    sleep(Duration::from_millis(200)).await;

    let result = client
        .get(format!("http://127.0.0.1:{actual_port}/health"))
        .send()
        .await;

    assert!(
        result.is_err(),
        "API server should not respond after shutdown"
    );

    Ok(())
}

#[tokio::test]
async fn test_api_server_accepts_hostname() -> Result<(), ApiError> {
    let (chain_store_handle, temp_dir) = setup_test_chain_store_handle(true).await;
    let tracker_handle = start_tracker_actor();
    let metrics_handle = start_metrics(temp_dir.path().to_str().unwrap().to_string())
        .await
        .map_err(|error| ApiError::ServerError(error.to_string()))?;
    let api_config = ApiConfig {
        hostname: "localhost".into(),
        port: 0,
        auth_user: None,
        auth_token: None,
        auth_password: None,
        cors_allowed: false,
    };
    let node_handle = NodeHandle::new_for_test();

    let (shutdown_tx, actual_port) = start_api_server(
        api_config,
        chain_store_handle,
        metrics_handle,
        tracker_handle,
        node_handle,
        create_monitoring_event_channel(),
        Chain::Signet,
        Some("p2poolv2".to_string()),
    )
    .await
    .map_err(|error| ApiError::ServerError(error.to_string()))?;

    // Connect over IPv4 explicitly: where localhost resolves to ::1 first,
    // this fails unless the server listens on every resolved address.
    let response = Client::new()
        .get(format!("http://127.0.0.1:{actual_port}/health"))
        .send()
        .await
        .map_err(|error| ApiError::ServerError(error.to_string()))?;

    assert!(
        response.status().is_success(),
        "Health endpoint did not return 200 OK"
    );
    let body = response
        .text()
        .await
        .map_err(|error| ApiError::ServerError(error.to_string()))?;
    assert_eq!(body, "OK", "Health endpoint returned unexpected body");

    let _ = shutdown_tx.send(());
    Ok(())
}

#[tokio::test]
async fn test_api_server_with_authentication() -> Result<(), ApiError> {
    let (chain_store_handle, temp_dir) = setup_test_chain_store_handle(true).await;
    let tracker_handle = start_tracker_actor();
    // Start metrics actor
    let metrics_handle = start_metrics(temp_dir.path().to_str().unwrap().to_string())
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;

    // Known test credentials from gen_auth with fixed salt
    // Generated with: gen_auth testuser testpassword
    // This is a test token with salt=0123456789abcdef0123456789abcdef
    let test_salt = "0123456789abcdef0123456789abcdef";
    let test_password = "testpassword";

    // Pre-computed HMAC-SHA256 for salt=0123456789abcdef0123456789abcdef, password=testpassword
    let test_hmac = "ae9b643bfa9f224a9c11accafec1ab89c3851c54ac036af2ac7f5b7a7d064fcb";
    let test_token = format!("{test_salt}${test_hmac}");

    let api_config = ApiConfig {
        hostname: "127.0.0.1".into(),
        port: 0,
        auth_user: Some("testuser".to_string()),
        auth_token: Some(test_token),
        auth_password: None,
        cors_allowed: false,
    };

    // Start API server with authentication
    let node_handle = NodeHandle::new_for_test();
    let (shutdown_tx, actual_port) = start_api_server(
        api_config.clone(),
        chain_store_handle,
        metrics_handle,
        tracker_handle,
        node_handle,
        create_monitoring_event_channel(),
        Chain::Signet,
        Some("p2poolv2".to_string()),
    )
    .await
    .map_err(|e| ApiError::ServerError(e.to_string()))?;

    // Give server a moment to start
    sleep(Duration::from_millis(500)).await;

    let client = Client::new();

    // Test 1: Request without auth should fail
    let response = client
        .get(format!("http://127.0.0.1:{actual_port}/health"))
        .send()
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;

    assert_eq!(
        response.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "Request without auth should return 401"
    );

    // Test 2: Request with invalid credentials should fail
    let invalid_auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("testuser:wrongpassword")
    );
    let response = client
        .get(format!("http://127.0.0.1:{actual_port}/health"))
        .header(header::AUTHORIZATION, invalid_auth)
        .send()
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;

    assert_eq!(
        response.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "Request with invalid password should return 401"
    );

    // Test 3: Request with valid credentials should succeed
    let valid_auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("testuser:{test_password}"))
    );
    let response = client
        .get(format!("http://127.0.0.1:{actual_port}/health"))
        .header(header::AUTHORIZATION, valid_auth.clone())
        .send()
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;

    assert!(
        response.status().is_success(),
        "Request with valid auth should return 200 OK"
    );
    let body = response
        .text()
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;
    assert_eq!(body, "OK", "Health endpoint returned unexpected body");

    // Test 4: Metrics endpoint should also require auth
    let response = client
        .get(format!("http://127.0.0.1:{actual_port}/metrics"))
        .header(header::AUTHORIZATION, valid_auth)
        .send()
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;

    assert!(
        response.status().is_success(),
        "Metrics endpoint with valid auth should return 200 OK"
    );

    // Send shutdown signal
    let _ = shutdown_tx.send(());

    // Give server a moment to shut down
    sleep(Duration::from_millis(200)).await;

    Ok(())
}

#[tokio::test]
async fn test_pplns_shares_endpoint_get_all() -> Result<(), ApiError> {
    let (chain_store_handle, temp_dir) = setup_test_chain_store_handle(true).await;

    // Start tracker actor
    let tracker_handle = start_tracker_actor();
    // Start metrics actor
    let metrics_handle = p2poolv2_lib::accounting::stats::metrics::start_metrics(
        temp_dir.path().to_str().unwrap().to_string(),
    )
    .await
    .map_err(|e| ApiError::ServerError(e.to_string()))?;

    // API config without auth - port 0 lets OS assign a free port
    let api_config = p2poolv2_lib::config::ApiConfig {
        hostname: "127.0.0.1".into(),
        port: 0,
        auth_user: None,
        auth_token: None,
        auth_password: None,
        cors_allowed: false,
    };

    // Start API server
    let node_handle = NodeHandle::new_for_test();
    let (shutdown_tx, actual_port) = p2poolv2_api::start_api_server(
        api_config.clone(),
        chain_store_handle.clone(),
        metrics_handle,
        tracker_handle,
        node_handle,
        create_monitoring_event_channel(),
        Chain::Signet,
        Some("p2poolv2".to_string()),
    )
    .await
    .map_err(|e| ApiError::ServerError(e.to_string()))?;

    sleep(Duration::from_millis(500)).await;

    // Insert test shares
    let user_id = chain_store_handle
        .add_user("tb1qtestaddress".to_string())
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;

    // 2025-10-17T19:40:00Z
    let share1_timestamp: u64 = 1_760_730_000;
    // 2025-10-17T19:50:00Z
    let share2_timestamp: u64 = 1_760_730_600;

    let shares = vec![
        SimplePplnsShare::new(
            user_id,
            100,
            "tb1qtestaddress".to_string(),
            "worker1".to_string(),
            share1_timestamp,
            "job1".to_string(),
            "extra".to_string(),
            "nonce1".to_string(),
        ),
        SimplePplnsShare::new(
            user_id,
            101,
            "tb1qtestaddress".to_string(),
            "worker2".to_string(),
            share2_timestamp,
            "job2".to_string(),
            "extra".to_string(),
            "nonce2".to_string(),
        ),
    ];

    for share in &shares {
        chain_store_handle
            .add_pplns_share(share.clone())
            .await
            .map_err(|e| ApiError::ServerError(e.to_string()))?;
    }

    let client = Client::new();

    // 2025-10-17T19:39:59Z
    let start_time: u64 = 1_760_729_999;
    // 2025-10-17T19:55:00Z
    let end_time: u64 = 1_760_730_900;

    // Test: Get all shares
    let response = client
        .get(format!(
            "http://127.0.0.1:{actual_port}/pplns_shares?start_time={start_time}&end_time={end_time}&limit=10",
        ))
        .send()
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;
    assert!(response.status().is_success(), "Expected 200 OK");
    let body: Vec<SimplePplnsShare> = response
        .json()
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;
    assert_eq!(body.len(), 2, "Should return 2 shares");

    // Shutdown server
    let _ = shutdown_tx.send(());
    sleep(Duration::from_millis(200)).await;

    Ok(())
}

#[tokio::test]
async fn test_pplns_shares_endpoint_limit() -> Result<(), ApiError> {
    let (chain_store_handle, temp_dir) = setup_test_chain_store_handle(true).await;

    // Start tracker actor
    let tracker_handle = start_tracker_actor();
    // Start metrics actor
    let metrics_handle = p2poolv2_lib::accounting::stats::metrics::start_metrics(
        temp_dir.path().to_str().unwrap().to_string(),
    )
    .await
    .map_err(|e| ApiError::ServerError(e.to_string()))?;

    // API config without auth - port 0 lets OS assign a free port
    let api_config = p2poolv2_lib::config::ApiConfig {
        hostname: "127.0.0.1".into(),
        port: 0,
        auth_user: None,
        auth_token: None,
        auth_password: None,
        cors_allowed: false,
    };

    // Start API server
    let node_handle = NodeHandle::new_for_test();
    let (shutdown_tx, actual_port) = p2poolv2_api::start_api_server(
        api_config.clone(),
        chain_store_handle.clone(),
        metrics_handle,
        tracker_handle,
        node_handle,
        create_monitoring_event_channel(),
        Chain::Signet,
        Some("p2poolv2".to_string()),
    )
    .await
    .map_err(|e| ApiError::ServerError(e.to_string()))?;

    sleep(Duration::from_millis(500)).await;

    // Insert test shares
    let user_id = chain_store_handle
        .add_user("tb1qtestaddress".to_string())
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;

    // 2025-10-17T19:40:00Z
    let t1: u64 = 1_760_730_000;
    // 2025-10-17T19:50:00Z
    let t2: u64 = 1_760_730_600;

    let shares = vec![
        SimplePplnsShare::new(
            user_id,
            100,
            "tb1qtestaddress".to_string(),
            "worker1".to_string(),
            t1,
            "job1".to_string(),
            "extra".to_string(),
            "nonce1".to_string(),
        ),
        SimplePplnsShare::new(
            user_id,
            101,
            "tb1qtestaddress".to_string(),
            "worker2".to_string(),
            t2,
            "job2".to_string(),
            "extra".to_string(),
            "nonce2".to_string(),
        ),
    ];

    for share in &shares {
        chain_store_handle
            .add_pplns_share(share.clone())
            .await
            .map_err(|e| ApiError::ServerError(e.to_string()))?;
    }

    let client = Client::new();

    // Test: Limit filtering
    let response = client
        .get(format!(
            "http://127.0.0.1:{actual_port}/pplns_shares?limit=1",
        ))
        .send()
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;
    let limited: Vec<SimplePplnsShare> = response
        .json()
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;
    assert_eq!(limited.len(), 1, "Limit=1 should return 1 share");

    // Shutdown server
    let _ = shutdown_tx.send(());
    sleep(Duration::from_millis(200)).await;

    Ok(())
}

#[tokio::test]
async fn test_pplns_shares_endpoint_time_filter() -> Result<(), ApiError> {
    let (chain_store_handle, temp_dir) = setup_test_chain_store_handle(true).await;

    let tracker_handle = start_tracker_actor();
    // Start metrics actor
    let metrics_handle = p2poolv2_lib::accounting::stats::metrics::start_metrics(
        temp_dir.path().to_str().unwrap().to_string(),
    )
    .await
    .map_err(|e| ApiError::ServerError(e.to_string()))?;

    // API config without auth - port 0 lets OS assign a free port
    let api_config = p2poolv2_lib::config::ApiConfig {
        hostname: "127.0.0.1".into(),
        port: 0,
        auth_user: None,
        auth_token: None,
        auth_password: None,
        cors_allowed: false,
    };

    // Start API server
    let node_handle = NodeHandle::new_for_test();
    let (shutdown_tx, actual_port) = p2poolv2_api::start_api_server(
        api_config.clone(),
        chain_store_handle.clone(),
        metrics_handle,
        tracker_handle,
        node_handle,
        create_monitoring_event_channel(),
        Chain::Signet,
        Some("p2poolv2".to_string()),
    )
    .await
    .map_err(|e| ApiError::ServerError(e.to_string()))?;

    sleep(Duration::from_millis(500)).await;

    // Insert test shares
    let user_id = chain_store_handle
        .add_user("tb1qtestaddress".to_string())
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;

    // 2025-10-17T19:40:00Z
    let share1_timestamp: u64 = 1_760_730_000;
    // 2025-10-17T19:50:00Z
    let share2_timestamp: u64 = 1_760_730_600;

    let shares = vec![
        SimplePplnsShare::new(
            user_id,
            100,
            "tb1qtestaddress".to_string(),
            "worker1".to_string(),
            share1_timestamp,
            "job1".to_string(),
            "extra".to_string(),
            "nonce1".to_string(),
        ),
        SimplePplnsShare::new(
            user_id,
            101,
            "tb1qtestaddress".to_string(),
            "worker2".to_string(),
            share2_timestamp,
            "job2".to_string(),
            "extra".to_string(),
            "nonce2".to_string(),
        ),
    ];

    for share in &shares {
        chain_store_handle
            .add_pplns_share(share.clone())
            .await
            .map_err(|e| ApiError::ServerError(e.to_string()))?;
    }

    let client = Client::new();

    // Test: Time filtering
    let response = client
        .get(format!(
            "http://127.0.0.1:{actual_port}/pplns_shares?start_time={}&end_time={share2_timestamp}",
            share1_timestamp + 1
        ))
        .send()
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;
    let filtered: Vec<SimplePplnsShare> = response
        .json()
        .await
        .map_err(|e| ApiError::ServerError(e.to_string()))?;
    assert_eq!(filtered.len(), 1, "Time filter should return 1 share");
    assert_eq!(
        filtered[0].n_time, share2_timestamp,
        "Returned share should have correct timestamp"
    );

    // Shutdown server
    let _ = shutdown_tx.send(());
    sleep(Duration::from_millis(200)).await;

    Ok(())
}
