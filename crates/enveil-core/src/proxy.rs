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

/// Keep the existing string list. Each item is either a whole host or
/// "METHOD host/path". Older servers reject the latter as an invalid host.
pub fn validate_policy(entries: &[String]) -> Result<Vec<String>> {
    let mut clean = Vec::new();
    for entry in entries {
        let rule = if let Some((method, target)) = entry.trim().split_once(' ') {
            let invalid = || {
                Error::Validation(
                    "Use a bare host or an exact route like GET api.example.com/v1/status".into(),
                )
            };
            let (host, path) = target.split_once('/').ok_or_else(invalid)?;
            if !matches!(
                method,
                "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
            ) || host.trim() != host
                || path.len() > 2048
                || path.contains("__enveil_")
                || (!path.is_empty()
                    && path.split('/').any(|part| {
                        matches!(part, "" | "." | "..")
                            || !part
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"-_.~".contains(&b))
                    }))
            {
                return Err(invalid());
            }
            format!("{method} {}/{path}", validate_host(host)?)
        } else {
            validate_host(entry)?
        };
        if !clean.contains(&rule) {
            clean.push(rule);
        }
    }
    for rule in &clean {
        if rule.contains(' ') && clean.iter().any(|other| other == policy_host(rule)) {
            return Err(Error::Validation(
                "A bare host would override its exact routes. Remove the bare host.".into(),
            ));
        }
    }
    Ok(clean)
}

/// The adapter needs only the host to decide which TLS connections to relay.
pub fn policy_host(rule: &str) -> &str {
    rule.split_once(' ')
        .and_then(|(_, target)| target.split_once('/'))
        .map_or(rule, |(host, _)| host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_routes_preserve_case_and_cannot_be_shadowed() {
        let parse = |s: &str| validate_policy(&[s.into()]);
        let clean = validate_policy(&[
            "GET API.EXAMPLE.com/A".into(),
            "GET api.example.com/A".into(),
            "POST api.example.com/".into(),
            "other.example".into(),
        ])
        .unwrap();
        assert_eq!(
            clean,
            [
                "GET api.example.com/A",
                "POST api.example.com/",
                "other.example"
            ]
        );
        assert_eq!(policy_host(&clean[0]), "api.example.com");
        assert_eq!(policy_host(&clean[2]), "other.example");
        for bad in [
            "GET api.example.com",
            "GET  api.example.com/a",
            "GET api.example.com//x",
            "GET api.example.com/..",
            "GET api.example.com/a/./b",
            "GET api.example.com/%2f",
            "GET api.example.com/a?b",
            "GET api.example.com/a#b",
            "GET api.example.com/*",
            "GET api.example.com/__enveil_test",
            "GET api.example.com/a\\b",
            "GET https://api.example.com/a",
            "CONNECT api.example.com/a",
            "get api.example.com/a",
            "TRACE api.example.com/a",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        assert!(validate_policy(&[clean[0].clone(), "API.example.com".into()]).is_err());
    }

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
