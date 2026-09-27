//! Hosts a secret may be sent to through the credential-injecting proxy.
//!
//! The list lives on the server, per secret, rather than in the repository: an
//! agent that can edit the project's files must not be able to add a host of
//! its own and have the proxy deliver the credential there.

use crate::error::{Error, Result};

/// Normalise one allowed host: a bare DNS name, lowercased.
///
/// No scheme, path, port or wildcard. Matching is exact, so anything that is
/// not a plain name would either never match or match more than was meant.
pub fn validate_host(host: &str) -> Result<String> {
    let host = host.trim().to_ascii_lowercase();
    let invalid = |why: &str| Err(Error::Validation(format!("Invalid host {host:?}: {why}")));
    if host.is_empty() || host.len() > 253 {
        return invalid("must be 1–253 characters");
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return invalid("each dot-separated part must be 1–63 characters");
        }
        if !label
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return invalid("use a bare host name like api.stripe.com");
        }
        if label.starts_with('-') || label.ends_with('-') {
            return invalid("a part may not start or end with '-'");
        }
    }
    Ok(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_and_normalises_host_names() {
        assert_eq!(validate_host(" API.Stripe.com ").unwrap(), "api.stripe.com");
        for host in ["localhost", "a.b-c.d", "x1.example.test"] {
            assert!(validate_host(host).is_ok(), "{host} should be valid");
        }
    }

    #[test]
    fn rejects_anything_but_a_bare_name() {
        for host in [
            "",
            "https://api.stripe.com",
            "api.stripe.com/v1",
            "api.stripe.com:443",
            "*.stripe.com",
            "api..stripe.com",
            ".stripe.com",
            "-bad.example",
            "under_score.example",
            "has space.example",
        ] {
            assert!(validate_host(host).is_err(), "{host:?} should be rejected");
        }
        assert!(validate_host(&format!("{}.com", "a".repeat(250))).is_err());
    }
}
