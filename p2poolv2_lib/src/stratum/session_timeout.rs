// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use crate::stratum::difficulty_adjuster::DifficultyAdjuster;
use crate::stratum::error::Error;
use crate::stratum::session::Session;
use crate::utils::time_provider::TimeProvider;
use std::net::SocketAddr;
use tracing::error;

/// Timeout period to wait for first share (seconds)
pub const FIRST_SHARE_TIMEOUT: u64 = 900;
/// Timeout period between two shares (seconds)
pub const INACTIVITY_TIMEOUT: u64 = 900;
/// Check for timeout ever interval period (seconds)
pub const MONITOR_INTERVAL: u64 = 1;

/// Checks for session timeouts based on initialization and inactivity periods
///
/// This function evaluates the session's state to determine if it has exceeded
/// the allowed time for completing initialization and submitting a first share,
/// or for remaining inactive after submitting a share.
/// `client_address` is the remote stratum client, included in timeout logs.
pub fn check_session_timeouts<T: TimeProvider>(
    session: &Session<DifficultyAdjuster>,
    time_provider: &T,
    client_address: SocketAddr,
) -> Result<(), Error> {
    let now = time_provider.now();
    let Some(last_share_received_at) = session
        .last_share_time
        .filter(|_| session.subscribed && session.username.is_some())
    else {
        let time_since_connected = match now.duration_since(session.connected_at) {
            Ok(since_connect) => since_connect,
            Err(_) => {
                error!("Error retrieving the duration since the connection");
                return Err(Error::TimeoutError);
            }
        };
        if time_since_connected >= tokio::time::Duration::from_secs(FIRST_SHARE_TIMEOUT) {
            error!("First share timeout for {client_address}");
            return Err(Error::TimeoutError);
        }
        return Ok(());
    };

    let time_since_last_share = match now.duration_since(last_share_received_at) {
        Ok(since_last_share) => since_last_share,
        Err(_) => {
            error!("Error retrieving the duration since the last share sent");
            return Err(Error::TimeoutError);
        }
    };
    if time_since_last_share >= tokio::time::Duration::from_secs(INACTIVITY_TIMEOUT) {
        error!("Inactivity timeout for {client_address}");
        return Err(Error::TimeoutError);
    }

    Ok(())
}

#[cfg(test)]
mod timeout_test {
    use super::*;
    use crate::stratum::difficulty_adjuster::DifficultyAdjuster;
    use crate::stratum::error::Error;
    use crate::utils::time_provider::TestTimeProvider;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::SystemTime;

    const TEST_CLIENT_ADDRESS: SocketAddr =
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 3333);

    #[test]
    fn test_inactivity_timeout_not_subscribed() {
        let mut test_time_provider = TestTimeProvider::new(SystemTime::now());
        let connection_time = test_time_provider.now();

        let mut session = Session::<DifficultyAdjuster>::new(1, 1, None, 0);
        session.subscribed = false;
        session.username = Some("miner".to_string());
        session.connected_at = connection_time;
        session.last_share_time = None;

        test_time_provider.set_since_epoch(test_time_provider.seconds_since_epoch() + 901); // One second more than first share timeout
        let result = check_session_timeouts(&session, &test_time_provider, TEST_CLIENT_ADDRESS);

        assert!(matches!(result, Err(Error::TimeoutError)));
    }

    #[test]
    fn test_inactivity_timeout_not_authorized() {
        let mut test_time_provider = TestTimeProvider::new(SystemTime::now());
        let connection_time = test_time_provider.now();

        let mut session = Session::<DifficultyAdjuster>::new(1, 1, None, 0);
        session.subscribed = true;
        session.username = None;
        session.connected_at = connection_time;
        session.last_share_time = None;

        test_time_provider.set_since_epoch(test_time_provider.seconds_since_epoch() + 901); // One second more than first share timeout
        let result = check_session_timeouts(&session, &test_time_provider, TEST_CLIENT_ADDRESS);

        assert!(matches!(result, Err(Error::TimeoutError)));
    }

    #[test]
    fn test_first_share_timeout() {
        let mut test_time_provider = TestTimeProvider::new(SystemTime::now());
        let connection_time = test_time_provider.now();

        let mut session = Session::<DifficultyAdjuster>::new(1, 1, None, 0);
        session.subscribed = true;
        session.username = Some("miner".to_string());
        session.connected_at = connection_time;
        session.last_share_time = Some(connection_time);

        test_time_provider.set_since_epoch(test_time_provider.seconds_since_epoch() + 901); // One second more than inactivity timeout
        let result = check_session_timeouts(&session, &test_time_provider, TEST_CLIENT_ADDRESS);

        assert!(matches!(result, Err(Error::TimeoutError)));
    }

    #[test]
    fn test_first_share_timeout_after_authorize_without_shares() {
        let mut test_time_provider = TestTimeProvider::new(SystemTime::now());
        let connection_time = test_time_provider.now();

        let mut session = Session::<DifficultyAdjuster>::new(1, 1, None, 0);
        session.subscribed = true;
        session.username = Some("miner".to_string());
        session.connected_at = connection_time;
        session.last_share_time = None;

        test_time_provider.set_since_epoch(test_time_provider.seconds_since_epoch() + 901);
        let result = check_session_timeouts(&session, &test_time_provider, TEST_CLIENT_ADDRESS);

        assert!(matches!(result, Err(Error::TimeoutError)));
    }

    #[test]
    fn test_no_timeout_after_authorize_before_first_share_deadline() {
        let mut test_time_provider = TestTimeProvider::new(SystemTime::now());
        let connection_time = test_time_provider.now();

        let mut session = Session::<DifficultyAdjuster>::new(1, 1, None, 0);
        session.subscribed = true;
        session.username = Some("miner".to_string());
        session.connected_at = connection_time;
        session.last_share_time = None;

        test_time_provider.set_since_epoch(test_time_provider.seconds_since_epoch() + 899);
        let result = check_session_timeouts(&session, &test_time_provider, TEST_CLIENT_ADDRESS);

        assert!(result.is_ok());
    }
}
