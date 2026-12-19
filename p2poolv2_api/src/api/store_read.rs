// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Runs REST API store reads off the node's tokio workers.
//!
//! The API shares its tokio runtime with share processing, so a
//! synchronous RocksDB read in a handler will hold a worker that
//! validation and organisation need. Every store read, and the JSON
//! serialisation of its response, runs here on a blocking thread
//! instead, at most `MAX_CONCURRENT_STORE_READS` at a time. A request
//! that cannot get a slot within the wait receives a 503, so a burst
//! of API traffic is shed rather than queued without bound.

use crate::api::error::ApiError;
use axum::{
    http::header,
    response::{IntoResponse, Response},
};
use serde::Serialize;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

/// Store reads the API runs at once. Bounds the CPU, block cache and
/// disk the API can take from the store writer and share processing.
pub(crate) const MAX_CONCURRENT_STORE_READS: usize = 4;

/// How long a request waits for a read slot before answering 503.
pub(crate) const STORE_READ_WAIT: Duration = Duration::from_secs(2);

/// The read slots shared by all API handlers, and how long a request
/// waits for one. Clones share the same slots.
#[derive(Clone)]
pub(crate) struct StoreReadLimit {
    permits: Arc<Semaphore>,
    wait: Duration,
}

impl StoreReadLimit {
    /// A limit of `permits` concurrent reads, each request waiting at
    /// most `wait` for a slot.
    pub(crate) fn new(permits: usize, wait: Duration) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(permits)),
            wait,
        }
    }

    /// Read slots free right now.
    #[cfg(test)]
    pub(crate) fn available_permits(&self) -> usize {
        self.permits.available_permits()
    }

    /// The semaphore behind the slots, so a test can hold them.
    #[cfg(test)]
    pub(crate) fn permits(&self) -> Arc<Semaphore> {
        self.permits.clone()
    }
}

/// Run `read` on a blocking thread once a read slot is free.
///
/// Returns `ApiError::ServiceUnavailable` when no slot frees up within
/// the limit's wait. The slot moves into the blocking task, so it is
/// released only when `read` returns, even if the client has gone and
/// the handler future was dropped. A failed blocking task is a
/// `ServerError`.
pub(crate) async fn run_store_read<T, F>(limit: &StoreReadLimit, read: F) -> Result<T, ApiError>
where
    F: FnOnce() -> Result<T, ApiError> + Send + 'static,
    T: Send + 'static,
{
    let permit = tokio::time::timeout(limit.wait, limit.permits.clone().acquire_owned())
        .await
        .map_err(|_| ApiError::ServiceUnavailable("API is busy, retry shortly".into()))?
        .map_err(|error| ApiError::ServerError(format!("Store read limit closed: {error}")))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        read()
    })
    .await
    .map_err(|error| ApiError::ServerError(format!("Store read task failed: {error}")))?
}

/// Run `read` as `run_store_read` does and serialise its value to a
/// JSON response.
///
/// Serialisation runs on the blocking thread while the slot is still
/// held, so large responses are never serialised on the node's
/// workers.
pub(crate) async fn run_store_read_json<T, F>(
    limit: &StoreReadLimit,
    read: F,
) -> Result<Response, ApiError>
where
    F: FnOnce() -> Result<T, ApiError> + Send + 'static,
    T: Serialize + Send + 'static,
{
    let body = run_store_read(limit, move || {
        let value = read()?;
        serde_json::to_vec(&value).map_err(|error| {
            ApiError::ServerError(format!("Failed to serialise response: {error}"))
        })
    })
    .await?;
    Ok(([(header::CONTENT_TYPE, "application/json")], body).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[tokio::test]
    async fn test_run_store_read_returns_value() {
        let limit = StoreReadLimit::new(1, Duration::from_millis(10));

        let value = run_store_read(&limit, || Ok(42u32)).await.unwrap();

        assert_eq!(value, 42);
        assert_eq!(limit.available_permits(), 1);
    }

    #[tokio::test]
    async fn test_run_store_read_returns_error_from_read() {
        let limit = StoreReadLimit::new(1, Duration::from_millis(10));

        let result: Result<u32, ApiError> =
            run_store_read(&limit, || Err(ApiError::NotFound("missing".into()))).await;

        assert!(matches!(result, Err(ApiError::NotFound(_))));
    }

    #[tokio::test]
    async fn test_run_store_read_returns_service_unavailable_when_all_permits_held() {
        let limit = StoreReadLimit::new(1, Duration::from_millis(10));
        //* The test holds the only slot, so the read cannot start.
        let _held = limit.permits().acquire_owned().await.unwrap();

        let result = run_store_read(&limit, || Ok(1u32)).await;

        assert!(matches!(result, Err(ApiError::ServiceUnavailable(_))));
    }

    #[tokio::test]
    async fn test_permit_held_until_blocking_read_finishes_after_caller_dropped() {
        let limit = Arc::new(StoreReadLimit::new(1, Duration::from_millis(10)));
        let (release_sender, release_receiver) = mpsc::channel::<()>();
        let (started_sender, started_receiver) = tokio::sync::oneshot::channel::<()>();

        //* A read that signals it started, then blocks until released.
        let caller_limit = limit.clone();
        let caller = tokio::spawn(async move {
            run_store_read(&caller_limit, move || {
                let _ = started_sender.send(());
                let _ = release_receiver.recv();
                Ok(())
            })
            .await
        });
        started_receiver.await.unwrap();

        //* Dropping the caller, as when a client disconnects, must not
        //* free the slot while the read still runs.
        caller.abort();
        let _ = caller.await;
        assert_eq!(limit.available_permits(), 0);

        //* Once the read returns, the slot comes back.
        release_sender.send(()).unwrap();
        let reacquired =
            tokio::time::timeout(Duration::from_secs(5), limit.permits().acquire_owned()).await;
        assert!(reacquired.is_ok());
    }

    #[tokio::test]
    async fn test_run_store_read_json_serialises_with_json_content_type() {
        let limit = StoreReadLimit::new(1, Duration::from_millis(10));

        let response = run_store_read_json(&limit, || Ok(serde_json::json!({"height": 7})))
            .await
            .unwrap();

        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value, serde_json::json!({"height": 7}));
    }
}
