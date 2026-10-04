//! Refuse upstreams on private, loopback and link-local addresses.
//!
//! The proxy runs next to the agent and forwards wherever it is asked, so
//! without this it would be a way to reach the cloud metadata service or a
//! database on the local network. The host is resolved once here and the
//! connection goes to the address that was checked, so a DNS answer cannot
//! change between the check and the connect.

use std::io;
use std::net::SocketAddr;

pub use enveil_core::netguard::is_forbidden;

/// Resolve `host:port` and return an address that is safe to connect to.
///
/// Refused if *any* answer is forbidden: a name that resolves to both a
/// public and a private address is exactly the shape of a rebinding attempt.
pub async fn resolve(host: &str, port: u16) -> io::Result<SocketAddr> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await?.collect();
    if let Some(bad) = addrs.iter().find(|a| is_forbidden(a.ip())) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{host} resolves to {}, which the proxy will not reach",
                bad.ip()
            ),
        ));
    }
    addrs
        .into_iter()
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("{host} did not resolve")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn resolving_to_loopback_is_refused() {
        let error = resolve("localhost", 443).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }
}
