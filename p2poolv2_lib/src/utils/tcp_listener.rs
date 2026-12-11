// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::io;
use std::net::SocketAddr;
use tokio::net::{TcpListener, lookup_host};
use tracing::{info, warn};

/// TCP listeners bound to every available address resolved from one
/// hostname, all on one shared port.
#[derive(Debug)]
pub struct TcpListenerSet {
    listeners: Vec<TcpListener>,
    port: u16,
}

impl TcpListenerSet {
    /// Resolve `hostname` and bind every available address on one shared port.
    pub async fn bind(hostname: &str, port: u16, server_name: &str) -> Result<Self, io::Error> {
        let (listeners, port) = bind_tcp_listeners(hostname, port, server_name).await?;
        Ok(Self { listeners, port })
    }

    /// Return the port shared by every bound listener.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Return the address of the first bound listener.
    pub fn first_local_addr(&self) -> io::Result<SocketAddr> {
        self.listeners[0].local_addr()
    }
}

/// Resolve `hostname` and bind every resolved address on one shared port.
///
/// See `resolve_addresses` and `bind_addresses` for how duplicates,
/// port 0 and addresses that fail to bind are handled.
pub async fn bind_tcp_listeners(
    hostname: &str,
    port: u16,
    server_name: &str,
) -> Result<(Vec<TcpListener>, u16), io::Error> {
    let addresses = resolve_addresses(hostname, port, server_name).await?;
    bind_addresses(&addresses, server_name).await
}

/// Resolve the configured hostname and port to the socket addresses to
/// bind, in resolver order with duplicates removed.
///
/// Resolvers can return the same address more than once (for example
/// when /etc/hosts lists localhost on two lines); binding it twice
/// would log a spurious bind failure. A lookup failure is returned with
/// the server name, hostname and port added, so the operator can tell
/// which configured hostname failed to resolve.
async fn resolve_addresses(
    hostname: &str,
    port: u16,
    server_name: &str,
) -> Result<Vec<SocketAddr>, io::Error> {
    let resolved = lookup_host((hostname, port)).await.map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("{server_name} could not resolve {hostname}:{port}: {error}"),
        )
    })?;
    let mut addresses = Vec::with_capacity(resolved.size_hint().0);
    for address in resolved {
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    Ok(addresses)
}

/// Bind a listener on each address and return the listeners with their
/// shared port. Log lines and errors name the server as `server_name`.
///
/// When the requested port is 0 (used by tests), the port the OS picks
/// for the first successful bind is reused for the remaining addresses,
/// so all listeners share one port. An address that fails to bind is
/// logged as a warning and skipped. If no address binds, returns the last
/// bind error with context added, or `AddrNotAvailable` when there are no
/// addresses.
///
/// Serving on a subset of the resolved addresses is intended policy,
/// matching Bitcoin Core's RPC server: startup succeeds as long as at
/// least one address binds, and each failed address is reported in the
/// log.
async fn bind_addresses(
    addresses: &[SocketAddr],
    server_name: &str,
) -> Result<(Vec<TcpListener>, u16), io::Error> {
    let mut listeners = Vec::with_capacity(addresses.len());
    let mut bound_port = addresses.first().map_or(0, SocketAddr::port);
    let mut last_error = None;
    for address in addresses {
        let mut address = *address;
        address.set_port(bound_port);
        match TcpListener::bind(address).await {
            Ok(listener) => {
                let local_address = listener.local_addr()?;
                info!("{server_name} listening on {local_address}");
                bound_port = local_address.port();
                listeners.push(listener);
            }
            Err(error) => {
                warn!("{server_name} could not bind {address}: {error}");
                last_error = Some(error);
            }
        }
    }
    if listeners.is_empty() {
        let error = last_error.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::AddrNotAvailable, "no addresses to bind")
        });
        return Err(io::Error::new(
            error.kind(),
            format!("{server_name} could not bind any address: {error}"),
        ));
    }
    Ok((listeners, bound_port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv6Addr};

    #[tokio::test]
    async fn test_bind_tcp_listeners_accepts_ipv6_literal() {
        let (listeners, port) = bind_tcp_listeners("::1", 0, "Test server").await.unwrap();

        assert_ne!(port, 0);
        assert_eq!(listeners.len(), 1);
        assert_eq!(
            listeners[0].local_addr().unwrap().ip(),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );
    }

    #[tokio::test]
    #[cfg_attr(target_os = "macos", ignore)] // macOS doesn't support two localhost addresses
    async fn test_bind_addresses_shares_ephemeral_port_across_addresses() {
        let addresses = [
            SocketAddr::from(([127, 0, 0, 1], 0)),
            SocketAddr::from(([127, 0, 0, 2], 0)),
        ];

        let (listeners, port) = bind_addresses(&addresses, "Test server").await.unwrap();

        //* Both addresses bound, and the second reused the port the OS picked for the first.
        assert_ne!(port, 0);
        assert_eq!(listeners.len(), 2);
        assert_eq!(
            listeners[0].local_addr().unwrap(),
            SocketAddr::from(([127, 0, 0, 1], port))
        );
        assert_eq!(
            listeners[1].local_addr().unwrap(),
            SocketAddr::from(([127, 0, 0, 2], port))
        );
    }

    #[tokio::test]
    async fn test_bind_addresses_skips_address_that_fails_to_bind() {
        //* 192.0.2.1 is TEST-NET-1, never assigned to a local interface.
        let addresses = [
            SocketAddr::from(([192, 0, 2, 1], 0)),
            SocketAddr::from(([127, 0, 0, 1], 0)),
        ];

        let (listeners, port) = bind_addresses(&addresses, "Test server").await.unwrap();

        assert_eq!(listeners.len(), 1);
        assert_eq!(
            listeners[0].local_addr().unwrap(),
            SocketAddr::from(([127, 0, 0, 1], port))
        );
    }

    #[tokio::test]
    async fn test_bind_addresses_fails_when_no_address_binds() {
        let addresses = [SocketAddr::from(([192, 0, 2, 1], 0))];

        let error = bind_addresses(&addresses, "Test server").await.unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::AddrNotAvailable);
        assert!(
            error
                .to_string()
                .starts_with("Test server could not bind any address")
        );
    }

    #[tokio::test]
    async fn test_bind_addresses_fails_with_no_addresses() {
        let error = bind_addresses(&[], "Test server").await.unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::AddrNotAvailable);
        assert!(error.to_string().contains("no addresses to bind"));
    }

    #[tokio::test]
    async fn test_resolve_addresses_adds_context_to_lookup_errors() {
        let error = resolve_addresses("invalid\0hostname", 0, "Test server")
            .await
            .unwrap_err();

        assert!(
            error
                .to_string()
                .starts_with("Test server could not resolve invalid\0hostname:0")
        );
    }

    #[tokio::test]
    async fn test_listener_set_binds_ipv6_literal() {
        let listeners = TcpListenerSet::bind("::1", 0, "Test server").await.unwrap();

        assert_ne!(listeners.port(), 0);
        assert_eq!(
            listeners.first_local_addr().unwrap(),
            SocketAddr::from((Ipv6Addr::LOCALHOST, listeners.port()))
        );
    }
}
