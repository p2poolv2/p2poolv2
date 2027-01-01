// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use base64::{Engine, engine::general_purpose::STANDARD};
use bitcoin::consensus::encode::serialize_hex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::error::Error;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::time::{sleep, timeout};
use tracing::{debug, error, warn};

#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils;

/// The signet template rule. Declared only when requesting signet templates.
const SIGNET_RULE: &str = "signet";

/// Template rules P2Poolv2 declares in `getblocktemplate` and builds valid
/// blocks for. bitcoind marks a rule it requires the client to understand
/// with a `!` prefix, and a template requiring any rule outside this list is
/// refused.
///
/// - `segwit`: the coinbase carries the BIP141 witness commitment.
/// - `signet`: declared so signet bitcoind serves templates. The coinbase
///   carries no signet solution, so found blocks are valid only on a signet
///   whose challenge needs none (such as `OP_TRUE`).
/// - `consensuscleanup`: BIP54. The coinbase always sets nLockTime to
///   `height - 1` and a non-final nSequence, and can never serialize to 64
///   bytes.
pub const SUPPORTED_RULES: [&str; 3] = ["segwit", SIGNET_RULE, "consensuscleanup"];

/// The rules to declare in a `getblocktemplate` request for `network`: every
/// supported rule, with `signet` only on signet.
fn getblocktemplate_rules(network: bitcoin::Network) -> Vec<&'static str> {
    SUPPORTED_RULES
        .iter()
        .copied()
        .filter(|rule| *rule != SIGNET_RULE || network == bitcoin::Network::Signet)
        .collect()
}

/// JSON-RPC 1.0 request structure (Bitcoin Core format)
#[derive(Serialize)]
struct JsonRpcRequest<'a> {
    method: &'a str,
    params: &'a [Value],
    id: u64,
}

/// JSON-RPC 1.0 response structure (Bitcoin Core format)
/// In JSON-RPC 1.0, both result and error are always present
/// One will be the actual value, the other will be null
#[derive(Deserialize, Debug)]
struct JsonRpcResponse<T> {
    result: T,
    error: Option<JsonRpcError>,
}

/// JSON-RPC 1.0 error structure
#[derive(Deserialize, Debug)]
struct JsonRpcError {
    code: i32,
    message: String,
}

/// The error part of a JSON-RPC 1.0 response, read from the body of a
/// non-success HTTP reply. Bitcoin Core answers a failed 1.0 request with
/// HTTP 500 (400 or 404 for some codes) and the error object in the body.
#[derive(Deserialize, Debug)]
struct JsonRpcErrorResponse {
    error: JsonRpcError,
}

/// Bitcoin Core `RPC_INVALID_PARAMETER`.
const RPC_INVALID_PARAMETER: i32 = -8;

/// Bitcoin Core is still starting up.
const RPC_IN_WARMUP: i32 = -28;

#[derive(Deserialize, Clone)]
#[allow(dead_code)]
pub struct BitcoinRpcConfig {
    pub url: String,
    pub username: String,
    pub password: String,
}

/// Custom Debug to redact passwords
impl std::fmt::Debug for BitcoinRpcConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("BitcoinRpcConfig")
            .field("url", &self.url)
            .field("username", &self.username)
            .field("password", &"[redacted]")
            .finish()
    }
}

/// Build the error for a non-success HTTP reply.
///
/// A body holding a JSON-RPC error object becomes `RpcError` with bitcoind's
/// code and message, so callers can tell RPC failures apart. Any other body,
/// such as a 401 from bad credentials, becomes `HttpError`.
fn error_from_failed_response(status_code: u16, body: String) -> BitcoindRpcError {
    match serde_json::from_str::<JsonRpcErrorResponse>(&body) {
        Ok(response) => BitcoindRpcError::RpcError {
            code: response.error.code,
            message: response.error.message,
        },
        Err(_) => BitcoindRpcError::HttpError {
            status_code,
            message: body,
        },
    }
}

/// Error type for the BitcoindRpcClient
#[derive(Debug)]
pub enum BitcoindRpcError {
    BlockRejected(String),
    TransportError { message: String },
    HttpError { status_code: u16, message: String },
    ParseError { message: String },
    RpcError { code: i32, message: String },
    Other(String),
}

impl Error for BitcoindRpcError {
    fn description(&self) -> &str {
        match self {
            BitcoindRpcError::TransportError { message } => message,
            BitcoindRpcError::HttpError { message, .. } => message,
            BitcoindRpcError::ParseError { message } => message,
            BitcoindRpcError::RpcError { message, .. } => message,
            BitcoindRpcError::BlockRejected(msg) | BitcoindRpcError::Other(msg) => msg,
        }
    }
}
impl BitcoindRpcError {
    /// An interrupted request may have reached Core. Sending the same
    /// block again is safe because Core can reply "duplicate".
    pub fn can_retry_submission(&self) -> bool {
        match self {
            Self::TransportError { .. } => true,
            Self::HttpError { status_code, .. } => matches!(status_code, 502..=504),
            Self::RpcError { code, .. } => *code == RPC_IN_WARMUP,
            Self::BlockRejected(_) | Self::ParseError { .. } | Self::Other(_) => false,
        }
    }

    /// True when bitcoind rejected the request parameters
    /// (`RPC_INVALID_PARAMETER`).
    ///
    /// Classified by code only: bitcoind's messages are free text and may
    /// differ between implementations and versions. Sending the same request
    /// again gets the same answer. For `getblocktemplate` this is how Bitcoin
    /// Core refuses a client that does not declare a rule it requires, such as
    /// an active deployment the client does not support.
    pub fn is_invalid_parameter(&self) -> bool {
        matches!(
            self,
            BitcoindRpcError::RpcError { code, .. } if *code == RPC_INVALID_PARAMETER
        )
    }
}

impl fmt::Display for BitcoindRpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BitcoindRpcError::TransportError { message } => write!(f, "{message}"),
            BitcoindRpcError::HttpError {
                status_code,
                message,
            } => {
                write!(f, "HTTP error {status_code}: {message}")
            }
            BitcoindRpcError::ParseError { message } => {
                write!(f, "Parse error: {message}")
            }
            BitcoindRpcError::RpcError { code, message } => {
                write!(f, "RPC error {code}: {message}")
            }
            BitcoindRpcError::BlockRejected(msg) | BitcoindRpcError::Other(msg) => {
                write!(f, "{msg}")
            }
        }
    }
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct GetBlockchainInfo {
    #[serde(rename = "initialblockdownload")]
    pub initial_block_download: bool,
}

/// The `getnetworkinfo` fields P2Poolv2 reads.
#[derive(Debug, Deserialize, PartialEq, Eq)]
pub struct GetNetworkInfo {
    /// Bitcoin Core version as an integer, e.g. 290000 for v29.0.0.
    pub version: u64,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct BitcoindRpcClient {
    client: reqwest::Client,
    url: String,
    request_id: Arc<AtomicU64>,
}

impl BitcoindRpcClient {
    pub fn new(url: &str, username: &str, password: &str) -> Result<Self, BitcoindRpcError> {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            reqwest::header::AUTHORIZATION,
            format!(
                "Basic {}",
                STANDARD.encode(format!("{username}:{password}"))
            )
            .parse()
            .map_err(|e| BitcoindRpcError::Other(format!("Invalid header: {e}")))?,
        );

        let client = reqwest::Client::builder()
            .default_headers(headers)
            .build()
            .map_err(|e| BitcoindRpcError::Other(format!("Failed to create HTTP client: {e}")))?;

        Ok(Self {
            client,
            url: url.to_string(),
            request_id: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Send one JSON-RPC request. Borrowing the parameters lets submitblock
    /// reuse a large block across attempts without cloning its hex string.
    pub async fn request<T: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        params: impl AsRef<[Value]>,
    ) -> Result<T, BitcoindRpcError> {
        let id = self.request_id.fetch_add(1, Ordering::SeqCst);

        let request = JsonRpcRequest {
            method,
            params: params.as_ref(),
            id,
        };

        let response = match self.client.post(&self.url).json(&request).send().await {
            Ok(resp) => resp,
            Err(e) => {
                let status_code = e.status().map(|s| s.as_u16());
                error!(
                    "HTTP request failed to bitcoin node: status={:?}, error={}",
                    status_code, e
                );
                let message = format!("HTTP request failed: {e}");
                return Err(if e.is_builder() {
                    BitcoindRpcError::Other(message)
                } else {
                    BitcoindRpcError::TransportError { message }
                });
            }
        };

        let status = response.status();

        // Check for non-success HTTP status codes
        if !status.is_success() {
            let status_code = status.as_u16();
            let error_body = response
                .text()
                .await
                .unwrap_or_else(|_| "Failed to read error body".to_string());
            error!(
                "Error reaching bitcoin node with status={:?}. Message={:?}",
                status_code, error_body
            );
            return Err(error_from_failed_response(status_code, error_body));
        }

        let body = response
            .bytes()
            .await
            .map_err(|error| BitcoindRpcError::TransportError {
                message: format!("Failed to read response: {error}"),
            })?;
        let rpc_response: JsonRpcResponse<T> =
            serde_json::from_slice(&body).map_err(|error| BitcoindRpcError::ParseError {
                message: format!("Failed to parse response: {error}"),
            })?;

        // JSON-RPC 1.0: check error first, then return result
        if let Some(error) = rpc_response.error {
            return Err(BitcoindRpcError::RpcError {
                code: error.code,
                message: error.message,
            });
        }

        // In JSON-RPC 1.0, result is always present (can be null for void methods like submitblock)
        Ok(rpc_response.result)
    }

    /// Get current bitcoin difficulty from bitcoind rpc
    /// Returns `BitcoindRpcError::ParseError` when the result is not a number.
    pub async fn get_difficulty(&self) -> Result<f64, BitcoindRpcError> {
        let params: Vec<serde_json::Value> = vec![];
        let result: serde_json::Value = self.request("getdifficulty", params).await?;
        result.as_f64().ok_or_else(|| BitcoindRpcError::ParseError {
            message: format!("getdifficulty returned a non-numeric result: {result}"),
        })
    }

    pub async fn getblockchaininfo(&self) -> Result<GetBlockchainInfo, BitcoindRpcError> {
        self.request("getblockchaininfo", vec![]).await
    }

    /// Get the bitcoind version and network state.
    pub async fn getnetworkinfo(&self) -> Result<GetNetworkInfo, BitcoindRpcError> {
        self.request("getnetworkinfo", vec![]).await
    }

    /// Get a block template from bitcoind rpc
    ///
    /// Declares the rules from `getblocktemplate_rules`. Signet adds the
    /// signet rule. Every network declares the BIP 54 `consensuscleanup`
    /// rule: testnet5 marks it required (`!consensuscleanup`) and refuses
    /// templates to clients that do not declare it, and the coinbase we build
    /// already follows BIP 54. Nodes that do not know the rule ignore it.
    ///
    /// Retries failed requests with backoff, except a rejection of the request
    /// parameters (see `BitcoindRpcError::is_invalid_parameter`), such as a
    /// rule we do not declare, which is returned at once because a retry gets
    /// the same answer.
    pub async fn getblocktemplate(
        &self,
        network: bitcoin::Network,
    ) -> Result<String, BitcoindRpcError> {
        let params = vec![serde_json::json!({
            "capabilities": ["coinbasetxn", "coinbase/append", "workid"],
            "rules": getblocktemplate_rules(network),
        })];
        debug!("Requesting getblocktemplate with params: {:?}", params);

        // Configure retry parameters
        const MAX_RETRIES: u32 = 5;
        const INITIAL_BACKOFF_MS: u64 = 10;
        const MAX_BACKOFF_MS: u64 = 160;

        let mut attempt = 0;
        let mut backoff_ms = INITIAL_BACKOFF_MS;
        let mut last_error = None;

        while attempt <= MAX_RETRIES {
            match self
                .request::<serde_json::Value>("getblocktemplate", params.clone())
                .await
            {
                Ok(result) => {
                    return Ok(result.to_string());
                }
                Err(e) => {
                    //* Rejected parameters are rejected the same way on every retry
                    if e.is_invalid_parameter() {
                        return Err(e);
                    }
                    attempt += 1;
                    last_error = Some(e);

                    if attempt > MAX_RETRIES {
                        break;
                    }

                    debug!(
                        "getblocktemplate attempt {} failed, retrying in {}ms",
                        attempt, backoff_ms
                    );

                    // Sleep with exponential backoff
                    tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;

                    // Double the backoff for next attempt (capped at max)
                    backoff_ms = std::cmp::min(backoff_ms * 2, MAX_BACKOFF_MS);
                }
            }
        }

        Err(last_error.unwrap_or(BitcoindRpcError::Other(
            "Failed to get block template after all retries".to_string(),
        )))
    }

    /// Decode a raw transaction using bitcoind RPC
    ///
    /// Sends the transaction serialized as hex to the Bitcoin Core RPC,
    /// then receives and parses the decoded transaction information.
    pub async fn decoderawtransaction(
        &self,
        tx: &bitcoin::Transaction,
    ) -> Result<bitcoin::Transaction, BitcoindRpcError> {
        // Serialize the transaction to hex string
        let tx_hex = serialize_hex(tx);

        // Prepare params for the RPC call
        let params = vec![serde_json::Value::String(tx_hex)];

        // Make the RPC request
        match self
            .request::<serde_json::Value>("decoderawtransaction", params)
            .await
        {
            Ok(result) => {
                // Parse the response into a bitcoin::Transaction
                let tx: bitcoin::Transaction = match serde_json::from_value(result) {
                    Ok(tx) => tx,
                    Err(e) => {
                        return Err(BitcoindRpcError::Other(format!(
                            "Failed to decode raw transaction: {e}"
                        )));
                    }
                };
                Ok(tx)
            }
            Err(e) => Err(BitcoindRpcError::Other(format!(
                "Failed to decode raw transaction: {e}",
            ))),
        }
    }

    /// Bound one attempt even if the connection stays open without a reply.
    async fn submit_block_once(&self, params: &[Value]) -> Result<Value, BitcoindRpcError> {
        const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(10);
        timeout(ATTEMPT_TIMEOUT, self.request("submitblock", params))
            .await
            .map_err(|_| BitcoindRpcError::TransportError {
                message: "Timed out waiting for submitblock".to_string(),
            })?
    }

    /// Submit a block and return the verdict, including inconclusive replies.
    ///
    /// Retry transient failures twice with a short backoff. Allow ten
    /// seconds per attempt. A rejection from bitcoind is final.
    ///
    /// Ok carries None when bitcoind returns null, or Some with the string
    /// bitcoind returned for "duplicate", "inconclusive" or
    /// "duplicate-inconclusive". Any other string, such as "high-hash" or
    /// "duplicate-invalid", is a rejection and is returned as
    /// `BitcoindRpcError::BlockRejected` carrying that reason.
    pub async fn submit_block(
        &self,
        block: &bitcoin::Block,
    ) -> Result<Option<String>, BitcoindRpcError> {
        // Serialize the block to hex string
        let block_hex = serialize_hex(block);

        // Prepare params for the RPC call
        let params = [Value::String(block_hex)];

        // Make the RPC request - submitblock returns null on success, or error string on failure
        let mut result = self.submit_block_once(&params).await;
        let mut delays_ms = [50, 150].into_iter();
        while let Err(error) = &result
            && error.can_retry_submission()
            && let Some(delay_ms) = delays_ms.next()
        {
            warn!(delay_ms, "Retrying submitblock");
            sleep(Duration::from_millis(delay_ms)).await;
            result = self.submit_block_once(&params).await;
        }

        match result? {
            Value::Null => Ok(None),
            Value::String(reason) if is_accepted_submitblock_result(&reason) => Ok(Some(reason)),
            Value::String(reason) => Err(BitcoindRpcError::BlockRejected(reason)),
            _ => Err(BitcoindRpcError::ParseError {
                message: "Expected null or a string from submitblock".to_string(),
            }),
        }
    }
}

/// Return true for the submitblock strings that mean bitcoind holds the
/// block as valid: it already had the block ("duplicate"), or accepted it
/// without making it the chain tip ("inconclusive",
/// "duplicate-inconclusive").
fn is_accepted_submitblock_result(reason: &str) -> bool {
    matches!(
        reason,
        "duplicate" | "inconclusive" | "duplicate-inconclusive"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::blockdata::constants::genesis_block;
    use bitcoin::{CompactTarget, Network};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::time::{advance, pause, resume};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_json, header, method, path},
    };

    #[tokio::test]
    async fn test_bitcoin_client() {
        // Start mock server
        let mock_server = MockServer::start().await;

        let auth_header = format!(
            "Basic {}",
            STANDARD.encode(format!("{}:{}", "testuser", "testpass"))
        );

        // Define expected request and response (JSON-RPC 1.0)
        Mock::given(method("POST"))
            .and(path("/"))
            .and(header("Authorization", auth_header))
            .and(body_json(serde_json::json!({
                "method": "test",
                "params": [],
                "id": 0
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": "test response",
                "error": null,
                "id": 0
            })))
            .mount(&mock_server)
            .await;

        let client = BitcoindRpcClient::new(&mock_server.uri(), "testuser", "testpass").unwrap();

        let params: Vec<serde_json::Value> = vec![];
        let result: String = client.request("test", params).await.unwrap();

        assert_eq!(result, "test response");
    }

    #[tokio::test]
    async fn test_bitcoin_client_with_invalid_credentials() {
        let mock_server = MockServer::start().await;

        let client =
            BitcoindRpcClient::new(&mock_server.uri(), "invaliduser", "invalidpass").unwrap();
        let params: Vec<serde_json::Value> = vec![];
        let result: Result<String, BitcoindRpcError> = client.request("test", params).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    #[ignore] // Ignore by default since we only use it to test the connection to a locally running bitcoind
    async fn test_bitcoin_client_real_connection() {
        let client = BitcoindRpcClient::new("http://localhost:38332", "p2pool", "p2pool").unwrap();

        let params: Vec<serde_json::Value> = vec![];
        let result: serde_json::Value = client.request("getblockchaininfo", params).await.unwrap();

        assert!(result.is_object());
        assert!(result.get("chain").is_some());
    }

    #[tokio::test]
    async fn test_get_difficulty() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/"))
            .and(header("Authorization", "Basic cDJwb29sOnAycG9vbA=="))
            .and(body_json(serde_json::json!({
                "method": "getdifficulty",
                "params": [],
                "id": 0
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": 1234.56,
                "error": null,
                "id": 0
            })))
            .mount(&mock_server)
            .await;

        let client = BitcoindRpcClient::new(&mock_server.uri(), "p2pool", "p2pool").unwrap();
        let difficulty = client.get_difficulty().await.unwrap();

        assert_eq!(difficulty, 1234.56);
    }

    #[tokio::test]
    async fn test_get_difficulty_rejects_null_result() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/"))
            .and(header("Authorization", "Basic cDJwb29sOnAycG9vbA=="))
            .and(body_json(serde_json::json!({
                "method": "getdifficulty",
                "params": [],
                "id": 0
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": null,
                "error": null,
                "id": 0
            })))
            .mount(&mock_server)
            .await;

        let client = BitcoindRpcClient::new(&mock_server.uri(), "p2pool", "p2pool").unwrap();
        let result = client.get_difficulty().await;

        assert!(matches!(
            result,
            Err(BitcoindRpcError::ParseError { message })
                if message == "getdifficulty returned a non-numeric result: null"
        ));
    }

    #[tokio::test]
    async fn test_getblockchaininfo() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/"))
            .and(header("Authorization", "Basic cDJwb29sOnAycG9vbA=="))
            .and(body_json(serde_json::json!({
                "method": "getblockchaininfo",
                "params": [],
                "id": 0
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": {
                    "initialblockdownload": true,
                },
                "error": null,
                "id": 0
            })))
            .mount(&mock_server)
            .await;

        let client = BitcoindRpcClient::new(&mock_server.uri(), "p2pool", "p2pool").unwrap();
        let info = client.getblockchaininfo().await.unwrap();

        assert_eq!(
            info,
            GetBlockchainInfo {
                initial_block_download: true,
            }
        );
    }

    #[tokio::test]
    async fn test_getnetworkinfo() {
        //* A trimmed Bitcoin Core 29.0 response; fields other than version
        //* are ignored.
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/"))
            .and(header("Authorization", "Basic cDJwb29sOnAycG9vbA=="))
            .and(body_json(serde_json::json!({
                "method": "getnetworkinfo",
                "params": [],
                "id": 0
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": {
                    "version": 290000,
                    "subversion": "/Satoshi:29.0.0/",
                    "protocolversion": 70016,
                    "localservices": "0000000000000c09",
                    "connections": 8,
                    "networkactive": true,
                },
                "error": null,
                "id": 0
            })))
            .mount(&mock_server)
            .await;

        let client = BitcoindRpcClient::new(&mock_server.uri(), "p2pool", "p2pool").unwrap();
        let info = client.getnetworkinfo().await.unwrap();

        assert_eq!(info, GetNetworkInfo { version: 290000 });
    }

    #[tokio::test]
    async fn test_getblocktemplate_mainnet() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/"))
            .and(header("Authorization", "Basic cDJwb29sOnAycG9vbA=="))
            .and(body_json(serde_json::json!({
                "method": "getblocktemplate",
                "params": [{
                    "capabilities": ["coinbasetxn", "coinbase/append", "workid"],
                    "rules": ["segwit", "consensuscleanup"],
                }],
                "id": 0
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": {
                    "version": 536870912,
                    "previousblockhash": "0000000000000000000b4d0b2e8e7e4e6b8e8e8e8e8e8e8e8e8e8e8e8e8e8e",
                    "transactions": [],
                    "coinbaseaux": {},
                    "coinbasevalue": 625000000,
                    "longpollid": "mockid",
                    "target": "0000000000000000000b4d0b2e8e7e4e6b8e8e8e8e8e8e8e8e8e8e8e8e8e8e",
                    "mintime": 1610000000,
                    "mutable": ["time", "transactions", "prevblock"],
                    "noncerange": "00000000ffffffff",
                    "sigoplimit": 80000,
                    "sizelimit": 4000000,
                    "curtime": 1610000000,
                    "bits": "170d6d54",
                    "height": 1000000,
                    "default_witness_commitment": "6a24aa21a9ed"
                },
                "error": null,
                "id": 0
            })))
            .mount(&mock_server)
            .await;

        let client = BitcoindRpcClient::new(&mock_server.uri(), "p2pool", "p2pool").unwrap();
        let result = client.getblocktemplate(bitcoin::Network::Bitcoin).await;
        let result = result.unwrap();

        let result = serde_json::from_str::<serde_json::Value>(&result).unwrap();

        assert!(result.get("version").is_some());
        assert_eq!(result.get("height").unwrap(), 1000000);
    }

    #[tokio::test]
    async fn test_getblocktemplate_signet() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/"))
            .and(header("Authorization", "Basic cDJwb29sOnAycG9vbA=="))
            .and(body_json(serde_json::json!({
                "method": "getblocktemplate",
                "params": [{
                    "capabilities": ["coinbasetxn", "coinbase/append", "workid"],
                    "rules": ["segwit", "signet", "consensuscleanup"],
                }],
                "id": 0
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": {
                    "version": 536870912,
                    "previousblockhash": "0000000000000000000b4d0b2e8e7e4e6b8e8e8e8e8e8e8e8e8e8e8e8e8e8e",
                    "transactions": [],
                    "coinbaseaux": {},
                    "coinbasevalue": 625000000,
                    "longpollid": "mockid",
                    "target": "0000000000000000000b4d0b2e8e7e4e6b8e8e8e8e8e8e8e8e8e8e8e8e8e8e",
                    "mintime": 1610000000,
                    "mutable": ["time", "transactions", "prevblock"],
                    "noncerange": "00000000ffffffff",
                    "sigoplimit": 80000,
                    "sizelimit": 4000000,
                    "curtime": 1610000000,
                    "bits": "170d6d54",
                    "height": 2000000,
                    "default_witness_commitment": "6a24aa21a9ed"
                },
                "error": null,
                "id": 0
            })))
            .mount(&mock_server)
            .await;

        let client = BitcoindRpcClient::new(&mock_server.uri(), "p2pool", "p2pool").unwrap();
        let result = client
            .getblocktemplate(bitcoin::Network::Signet)
            .await
            .unwrap();

        let result = serde_json::from_str::<serde_json::Value>(&result).unwrap();

        assert!(result.get("version").is_some());
        assert_eq!(result.get("height").unwrap(), 2000000);
    }

    #[tokio::test]
    async fn test_decoderawtransaction() {
        let mock_server = MockServer::start().await;
        let tx_hex = "0100000001000000000000000000000000000000000000000000000000000000\
                  0000000000ffffffff1c02fa01010004bdaf326804554ce1370c0101010101\
                  01010101010101ffffffff0300e1f50500000000160014fd8b1a0b2a4c387d\
                  0a418969c62f2812c76ee45d0011102401000000160014ca81d03f2707c355\
                  502622c7db77fdf79546926e0000000000000000266a24aa21a9eddd9e37e4\
                  20b1b58781dada016dfa5812f62133a381e1a58e83389735b2330ef700000000";
        let tx = bitcoin::consensus::encode::deserialize::<bitcoin::Transaction>(
            hex::decode(tx_hex).unwrap().as_slice(),
        )
        .unwrap();

        // Setup mock for decoderawtransaction (JSON-RPC 1.0)
        Mock::given(method("POST"))
            .and(path("/"))
            .and(header("Authorization", "Basic cDJwb29sOnAycG9vbA=="))
            .and(body_json(serde_json::json!({
                "method": "decoderawtransaction",
                "params": [tx_hex],
                "id": 0
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": serde_json::to_value(tx.clone()).unwrap(),
                "error": null,
                "id": 0
            })))
            .mount(&mock_server)
            .await;

        let client = BitcoindRpcClient::new(&mock_server.uri(), "p2pool", "p2pool").unwrap();

        let decoded_tx = client.decoderawtransaction(&tx).await.unwrap();

        assert_eq!(decoded_tx, tx);
    }

    #[tokio::test]
    async fn test_submit_block() {
        let mock_server = MockServer::start().await;

        // Create a simple block
        let block = bitcoin::Block {
            header: bitcoin::blockdata::block::Header {
                version: bitcoin::blockdata::block::Version::from_consensus(1),
                prev_blockhash: "5e9a183768460fbf56eab199a66057375b424bdca195e7ecc808374365a7ea67"
                    .parse()
                    .unwrap(),
                merkle_root: "277c298e9f1254a59411cfc29f1a88ec6ee12cf4c955044d8bb8a7242cfed919"
                    .parse()
                    .unwrap(),
                time: 1610000000,
                bits: CompactTarget::from_consensus(503543726),
                nonce: 12345,
            },
            txdata: vec![],
        };

        let block_hex = serialize_hex(&block);

        // Setup mock for submitblock (JSON-RPC 1.0)
        Mock::given(method("POST"))
            .and(path("/"))
            .and(header("Authorization", "Basic cDJwb29sOnAycG9vbA=="))
            .and(body_json(serde_json::json!({
                "method": "submitblock",
                "params": [block_hex],
                "id": 0
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": null,  // null indicates success in Bitcoin Core
                "error": null,
                "id": 0
            })))
            .mount(&mock_server)
            .await;

        let client = BitcoindRpcClient::new(&mock_server.uri(), "p2pool", "p2pool").unwrap();

        let result = client.submit_block(&block).await.unwrap();
        assert_eq!(result, None); // Successful submission returns null
    }

    #[tokio::test]
    async fn test_submit_block_retries_the_same_block_while_core_warms_up() {
        let mock_server = MockServer::start().await;
        let block = genesis_block(Network::Regtest);
        let block_hex = serialize_hex(&block);
        Mock::given(body_json(serde_json::json!({
            "method": "submitblock", "params": [block_hex], "id": 0
        })))
        .respond_with(ResponseTemplate::new(500).set_body_json(serde_json::json!({
            "result": null, "error": {"code": -28, "message": "Loading block index"}, "id": 0
        })))
        .expect(1)
        .mount(&mock_server)
        .await;
        Mock::given(body_json(serde_json::json!({
            "method": "submitblock", "params": [block_hex], "id": 1
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "result": null, "error": null, "id": 1
        })))
        .expect(1)
        .mount(&mock_server)
        .await;

        let client = BitcoindRpcClient::new(&mock_server.uri(), "p2pool", "p2pool").unwrap();
        assert_eq!(client.submit_block(&block).await.unwrap(), None);
    }

    #[tokio::test]
    async fn test_interrupted_response_body_is_retryable() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let client = BitcoindRpcClient::new(&url, "p2pool", "p2pool").unwrap();
        let interrupt_reply = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            assert!(stream.read(&mut [0; 1024]).await.unwrap() > 0);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 32\r\n\r\n{")
                .await
                .unwrap();
        };

        let (response, ()) = tokio::join!(
            client.request::<Value>("submitblock", vec![]),
            interrupt_reply
        );
        assert!(response.unwrap_err().can_retry_submission());
    }

    #[tokio::test]
    async fn test_submit_block_stops_retrying_when_core_stays_unavailable() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(503).set_body_string("Work queue depth exceeded"))
            .expect(3)
            .mount(&mock_server)
            .await;

        let client = BitcoindRpcClient::new(&mock_server.uri(), "p2pool", "p2pool").unwrap();
        let block = genesis_block(Network::Regtest);
        let error = client.submit_block(&block).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "HTTP error 503: Work queue depth exceeded"
        );
    }

    #[tokio::test]
    async fn test_submit_block_does_not_retry_a_decode_error() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500).set_body_json(serde_json::json!({
                "result": null, "error": {"code": -22, "message": "Block decode failed"}, "id": 0
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = BitcoindRpcClient::new(&mock_server.uri(), "p2pool", "p2pool").unwrap();
        let block = genesis_block(Network::Regtest);
        let error = client.submit_block(&block).await.unwrap_err();
        assert_eq!(error.to_string(), "RPC error -22: Block decode failed");
    }

    #[tokio::test]
    async fn test_submit_block_retries_when_the_first_reply_never_arrives() {
        let server = MockServer::start().await;
        let first = Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(60)))
            .up_to_n_times(1)
            .expect(1)
            .mount_as_scoped(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": "duplicate", "error": null, "id": 1
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = BitcoindRpcClient::new(&server.uri(), "p2pool", "p2pool").unwrap();
        let block = genesis_block(Network::Regtest);
        let stall = async {
            first.wait_until_satisfied().await;
            pause();
            advance(Duration::from_secs(11)).await;
            resume();
        };

        let (result, ()) = timeout(Duration::from_secs(15), async {
            tokio::join!(client.submit_block(&block), stall)
        })
        .await
        .expect("submission must not wait indefinitely for the first reply");
        assert_eq!(result.unwrap().as_deref(), Some("duplicate"));
    }

    #[tokio::test]
    async fn test_submit_block_missing_result() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "error": null,
                "id": 0
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = BitcoindRpcClient::new(&mock_server.uri(), "p2pool", "p2pool").unwrap();
        let block = genesis_block(Network::Regtest);
        let error = client.submit_block(&block).await.unwrap_err();
        assert!(matches!(error, BitcoindRpcError::ParseError { .. }));
    }

    #[tokio::test]
    async fn test_submit_block_reports_reason() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": "high-hash",
                "error": null,
                "id": 0
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = BitcoindRpcClient::new(&mock_server.uri(), "p2pool", "p2pool").unwrap();
        let block = genesis_block(Network::Regtest);
        let error = client.submit_block(&block).await.unwrap_err();
        assert!(matches!(error, BitcoindRpcError::BlockRejected(_)));
        assert_eq!(error.to_string(), "high-hash");
    }

    #[tokio::test]
    async fn test_submit_block_duplicate_is_accepted() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": "duplicate",
                "error": null,
                "id": 0
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = BitcoindRpcClient::new(&mock_server.uri(), "p2pool", "p2pool").unwrap();
        let block = genesis_block(Network::Regtest);
        let result = client.submit_block(&block).await.unwrap();
        assert_eq!(result.as_deref(), Some("duplicate"));
    }

    #[tokio::test]
    async fn test_submit_block_inconclusive_is_accepted() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": "inconclusive",
                "error": null,
                "id": 0
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = BitcoindRpcClient::new(&mock_server.uri(), "p2pool", "p2pool").unwrap();
        let block = genesis_block(Network::Regtest);
        let result = client.submit_block(&block).await.unwrap();
        assert_eq!(result.as_deref(), Some("inconclusive"));
    }

    #[tokio::test]
    async fn test_submit_block_duplicate_inconclusive_is_accepted() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": "duplicate-inconclusive",
                "error": null,
                "id": 0
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = BitcoindRpcClient::new(&mock_server.uri(), "p2pool", "p2pool").unwrap();
        let block = genesis_block(Network::Regtest);
        let result = client.submit_block(&block).await.unwrap();
        assert_eq!(result.as_deref(), Some("duplicate-inconclusive"));
    }

    #[tokio::test]
    async fn test_submit_block_duplicate_invalid_reports_reason() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": "duplicate-invalid",
                "error": null,
                "id": 0
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = BitcoindRpcClient::new(&mock_server.uri(), "p2pool", "p2pool").unwrap();
        let block = genesis_block(Network::Regtest);
        let error = client.submit_block(&block).await.unwrap_err();
        assert_eq!(error.to_string(), "duplicate-invalid");
    }

    #[tokio::test]
    async fn test_submit_block_unexpected_result() {
        let mock_server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": false,
                "error": null,
                "id": 0
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = BitcoindRpcClient::new(&mock_server.uri(), "p2pool", "p2pool").unwrap();
        let block = genesis_block(Network::Regtest);
        let error = client.submit_block(&block).await.unwrap_err();
        assert!(matches!(error, BitcoindRpcError::ParseError { .. }));
    }

    #[tokio::test]
    async fn test_getblocktemplate_retry_logic() {
        let mock_server = MockServer::start().await;
        let auth_header = "Basic cDJwb29sOnAycG9vbA==";

        // Mock 3 failed responses followed by a successful one (JSON-RPC 1.0)
        // First 3 calls fail
        for i in 0..3 {
            Mock::given(method("POST"))
                .and(path("/"))
                .and(header("Authorization", auth_header))
                .and(body_json(serde_json::json!({
                    "method": "getblocktemplate",
                    "params": [{
                        "capabilities": ["coinbasetxn", "coinbase/append", "workid"],
                        "rules": ["segwit", "consensuscleanup"],
                    }],
                    "id": i
                })))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "result": null,
                    "error": {
                        "code": -1,
                        "message": format!("Failed attempt {}", i)
                    },
                    "id": i
                })))
                .expect(1) // Each mock should be called exactly once
                .mount(&mock_server)
                .await;
        }

        // Fourth call succeeds
        Mock::given(method("POST"))
            .and(path("/"))
            .and(header("Authorization", auth_header))
            .and(body_json(serde_json::json!({
                "method": "getblocktemplate",
                "params": [{
                    "capabilities": ["coinbasetxn", "coinbase/append", "workid"],
                    "rules": ["segwit", "consensuscleanup"],
                }],
                "id": 3
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "result": {
                    "version": 536870912,
                    "height": 1000000,
                    "previousblockhash": "0000000000000000000b4d0b2e8e7e4e6b8e8e8e8e8e8e8e8e8e8e8e8e8e8e",
                    "bits": "1a01f56e"
                },
                "error": null,
                "id": 3
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = BitcoindRpcClient::new(&mock_server.uri(), "p2pool", "p2pool").unwrap();
        let result = client.getblocktemplate(bitcoin::Network::Bitcoin).await;

        assert!(result.is_ok());
        let result_value = serde_json::from_str::<serde_json::Value>(&result.unwrap()).unwrap();
        assert_eq!(result_value.get("height").unwrap(), 1000000);
    }

    #[tokio::test]
    async fn test_request_with_4xx_http_error() {
        let mock_server = MockServer::start().await;

        // Mock a 401 Unauthorized response
        Mock::given(method("POST"))
            .and(path("/"))
            .and(header("Authorization", "Basic cDJwb29sOnAycG9vbA=="))
            .and(body_json(serde_json::json!({
                "method": "getdifficulty",
                "params": [],
                "id": 0
            })))
            .respond_with(ResponseTemplate::new(401).set_body_string("Unauthorized"))
            .mount(&mock_server)
            .await;

        let client = BitcoindRpcClient::new(&mock_server.uri(), "p2pool", "p2pool").unwrap();
        let result: Result<f64, BitcoindRpcError> = client.get_difficulty().await;

        assert!(result.is_err());
        if let Err(BitcoindRpcError::HttpError {
            status_code,
            message,
        }) = result
        {
            assert_eq!(status_code, 401);
            assert_eq!(message, "Unauthorized");
        } else {
            panic!("Expected BitcoindRpcError::HttpError, got {result:?}");
        }
    }

    /// Bitcoin Core answers a failed JSON-RPC 1.0 request with HTTP 500 and
    /// the error object in the body. The client reports bitcoind's code and
    /// message rather than the raw body.
    #[tokio::test]
    async fn test_request_with_http_500_json_rpc_error_returns_rpc_error() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/"))
            .and(header("Authorization", "Basic cDJwb29sOnAycG9vbA=="))
            .respond_with(ResponseTemplate::new(500).set_body_json(serde_json::json!({
                "result": null,
                "error": {"code": -32601, "message": "Method not found"},
                "id": 0
            })))
            .mount(&mock_server)
            .await;

        let client = BitcoindRpcClient::new(&mock_server.uri(), "p2pool", "p2pool").unwrap();
        let result: Result<f64, BitcoindRpcError> = client.get_difficulty().await;

        if let Err(BitcoindRpcError::RpcError { code, message }) = result {
            assert_eq!(code, -32601);
            assert_eq!(message, "Method not found");
        } else {
            panic!("Expected BitcoindRpcError::RpcError, got {result:?}");
        }
    }

    /// Bitcoin Core refuses getblocktemplate with RPC_INVALID_PARAMETER when an
    /// active deployment requires a rule we did not declare. The refusal is
    /// reported as an invalid parameter and is not retried.
    #[tokio::test]
    async fn test_getblocktemplate_invalid_parameter_is_not_retried() {
        let mock_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/"))
            .and(header("Authorization", "Basic cDJwb29sOnAycG9vbA=="))
            .respond_with(ResponseTemplate::new(500).set_body_json(serde_json::json!({
                "result": null,
                "error": {
                    "code": -8,
                    "message": "Support for 'futurerule' rule requires explicit client support"
                },
                "id": 0
            })))
            .expect(1)
            .mount(&mock_server)
            .await;

        let client = BitcoindRpcClient::new(&mock_server.uri(), "p2pool", "p2pool").unwrap();
        let error = client
            .getblocktemplate(bitcoin::Network::Bitcoin)
            .await
            .unwrap_err();

        assert!(error.is_invalid_parameter());
        assert_eq!(
            error.to_string(),
            "RPC error -8: Support for 'futurerule' rule requires explicit client support"
        );
        //* Dropping the server checks the single expected request
        drop(mock_server);
    }

    /// Bitcoin Core in initial block download refuses getblocktemplate with
    /// RPC_CLIENT_IN_INITIAL_DOWNLOAD. That passes on its own and is not an
    /// invalid parameter.
    #[test]
    fn test_is_invalid_parameter_false_for_initial_download() {
        let error = BitcoindRpcError::RpcError {
            code: -10,
            message: "Bitcoin Core is in initial sync and waiting for blocks...".to_string(),
        };

        assert!(!error.is_invalid_parameter());
    }
}
