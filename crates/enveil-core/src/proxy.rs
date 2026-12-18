//! Hosts a secret may be sent to through the credential-injecting proxy.
//!
//! The list lives on the server, per secret, rather than in the repository: an
//! agent that can edit the project's files must not be able to add a host of
//! its own and have the proxy deliver the credential there.

use crate::error::{Error, Result};

/// Project-wide changes. Omitted fields keep their current values.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyPolicyUpdate {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub hosts: Option<Vec<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub slots: Option<Vec<String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub approval: Option<bool>,
}

// Reject explicit nulls so a malformed field cannot silently drop out of a save.
fn present<'de, D: serde::Deserializer<'de>, T: serde::Deserialize<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

impl ProxyPolicyUpdate {
    pub fn validate(&mut self) -> Result<()> {
        if *self == Self::default() {
            return Err(Error::Validation("Choose a proxy setting to change".into()));
        }
        if let Some(hosts) = &mut self.hosts {
            let mut clean = Vec::with_capacity(hosts.len());
            for host in hosts.iter() {
                let host = validate_host(host)?;
                if !clean.contains(&host) {
                    clean.push(host);
                }
            }
            *hosts = clean;
        }
        if let Some(slots) = &mut self.slots {
            *slots = validate_slots(slots)?;
        }
        Ok(())
    }
}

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

pub const DEFAULT_SLOTS: [&str; 1] = ["auth"];
pub const LEGACY_SLOTS: [&str; 3] = ["header:*", "path", "query"];

const AUTH_HEADERS: &[&str] = &[
    "authorization",
    "x-api-key",
    "api-key",
    "x-goog-api-key",
    "x-auth-token",
    "private-token",
];

pub const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

fn injectable_header(name: &str) -> bool {
    !matches!(name, "host" | "content-length") && !HOP_BY_HOP.contains(&name)
}

pub fn validate_slots(slots: &[String]) -> Result<Vec<String>> {
    if slots.is_empty() {
        return Err(Error::Validation(
            "Choose at least one injection slot".into(),
        ));
    }
    let mut clean = Vec::new();
    for slot in slots {
        let slot = slot.trim().to_ascii_lowercase();
        let valid = match slot.as_str() {
            "auth" | "path" | "query" => true,
            _ => slot.strip_prefix("header:").is_some_and(|name| {
                // HTTP field names are non-empty tokens (RFC 9110).
                !name.is_empty()
                    && injectable_header(name)
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
            }),
        };
        if !valid {
            return Err(Error::Validation(format!(
                "Invalid injection slot {slot:?}"
            )));
        }
        if !clean.contains(&slot) {
            clean.push(slot);
        }
    }
    Ok(clean)
}

/// The concrete location of a placeholder, including decoded Basic credentials.
#[derive(Clone, Copy)]
pub enum Slot<'a> {
    Header(&'a str),
    Path,
    Query,
}

impl Slot<'_> {
    pub fn allowed_by(self, slots: &[String]) -> bool {
        slots.iter().any(|slot| match self {
            Self::Header(name) => {
                let name = name.to_ascii_lowercase();
                injectable_header(&name)
                    && match slot.as_str() {
                        "auth" => AUTH_HEADERS.contains(&name.as_str()),
                        "header:*" => true,
                        _ => slot.strip_prefix("header:") == Some(name.as_str()),
                    }
            }
            Self::Path => slot == "path",
            Self::Query => slot == "query",
        })
    }
}

impl std::fmt::Display for Slot<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Header(name) => write!(f, "header:{name}"),
            Self::Path => f.write_str("path"),
            Self::Query => f.write_str("query"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_are_normalised_and_deduplicated() {
        assert_eq!(
            validate_slots(
                &[
                    "auth",
                    " header:X-Key ",
                    "header:x-key",
                    "path",
                    "query",
                    "header:*"
                ]
                .map(String::from)
            )
            .unwrap(),
            ["auth", "header:x-key", "path", "query", "header:*"]
        );
    }

    #[test]
    fn rejects_empty_unknown_and_transport_slots() {
        assert!(validate_slots(&[]).is_err());
        for slot in [
            "",
            "body",
            "headers",
            "header:",
            "header:bad name",
            "header:x:y",
            "header:x\r\nY",
            "header:Höst",
            "header:Host",
            "header:Content-Length",
        ] {
            assert!(
                validate_slots(&["auth".into(), slot.into()]).is_err(),
                "{slot:?}"
            );
        }
        for name in HOP_BY_HOP {
            assert!(validate_slots(&[format!("header:{name}")]).is_err());
            assert!(!Slot::Header(name).allowed_by(&["header:*".into()]));
        }
    }

    #[test]
    fn default_allows_only_credential_headers() {
        let slots = DEFAULT_SLOTS.map(String::from);
        assert_eq!(slots, ["auth"]);
        for name in [
            "Authorization",
            "X-Api-Key",
            "api-key",
            "x-goog-api-key",
            "x-auth-token",
            "private-token",
        ] {
            assert!(Slot::Header(name).allowed_by(&slots));
        }
        for name in ["origin", "cookie", "x-request-id", "idempotency-key"] {
            assert!(!Slot::Header(name).allowed_by(&slots));
            assert!(Slot::Header(name).allowed_by(&["header:*".into()]));
        }
        assert!(!Slot::Path.allowed_by(&slots));
        assert!(!Slot::Query.allowed_by(&slots));
        assert!(Slot::Header("X-Key").allowed_by(&["header:x-key".into()]));
        assert!(!Slot::Header("x-other").allowed_by(&["header:x-key".into()]));
        assert!(Slot::Path.allowed_by(&["path".into()]));
        assert!(!Slot::Query.allowed_by(&["path".into()]));
        assert!(Slot::Query.allowed_by(&["query".into()]));
        assert!(!Slot::Path.allowed_by(&["query".into()]));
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
