//! Which placeholder becomes which value, on which hosts.
//!
//! Pure: no I/O, so the substitution rules can be tested on their own. Only
//! headers and the request target are rewritten. Bodies are left alone: a
//! value in a body is one the application chose to send somewhere, and
//! rewriting arbitrary payloads would put a credential into places — logs,
//! stored documents — that no allowed-host list could reason about.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use hyper::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use zeroize::{Zeroize, Zeroizing};

/// One secret the proxy may inject. Its decrypted value is zeroed on drop.
#[derive(Clone)]
pub struct Rule {
    pub key: String,
    pub placeholder: String,
    pub value: String,
    /// Exact host names, lowercased.
    pub hosts: Vec<String>,
}

impl Drop for Rule {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

impl Rule {
    fn allows(&self, host: &str) -> bool {
        self.hosts.iter().any(|h| h.eq_ignore_ascii_case(host))
    }
}

/// What the child sees instead of the value. Random per run, so a placeholder
/// that ends up in a log is not a stable identifier for anything.
pub fn placeholder(key: &str) -> String {
    let suffix: String = rand::random::<[u8; 8]>()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("__enveil_{key}_{suffix}__")
}

/// A request target and headers after substitution.
pub struct Rewritten {
    pub path_and_query: String,
    pub headers: HeaderMap,
    /// Keys whose value was injected.
    pub applied: Vec<String>,
    /// Keys whose placeholder was sent to a host not on their list, and left
    /// as it was.
    pub blocked: Vec<String>,
}

/// Everything but RFC 3986 unreserved characters, so a value lands in a path
/// segment or query parameter as data rather than as structure.
const COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

pub fn rewrite(host: &str, path_and_query: &str, headers: &HeaderMap, rules: &[Rule]) -> Rewritten {
    let mut out = Rewritten {
        path_and_query: path_and_query.to_string(),
        headers: headers.clone(),
        applied: Vec::new(),
        blocked: Vec::new(),
    };

    for rule in rules {
        let allowed = rule.allows(host);
        let mut seen = false;

        if out.path_and_query.contains(&rule.placeholder) {
            seen = true;
            if allowed {
                let encoded =
                    Zeroizing::new(utf8_percent_encode(&rule.value, COMPONENT).to_string());
                out.path_and_query = out.path_and_query.replace(&rule.placeholder, &encoded);
            }
        }

        for (name, value) in out.headers.iter_mut() {
            let Ok(text) = value.to_str() else { continue };
            let replaced = if text.contains(&rule.placeholder) {
                Some(Zeroizing::new(text.replace(&rule.placeholder, &rule.value)))
            } else if name == AUTHORIZATION {
                // SDKs base64 `user:pass` before the request reaches us, so
                // the placeholder is only visible after decoding.
                basic_auth(text, rule)
            } else {
                None
            };
            let Some(replaced) = replaced else { continue };
            if !allowed {
                seen = true;
                continue;
            }
            // A value that is not a legal header value (a newline, say) stays
            // out: injecting it would be header injection.
            if let Ok(new) = HeaderValue::from_str(&replaced) {
                *value = new;
                seen = true;
            }
        }

        if seen {
            if allowed {
                out.applied.push(rule.key.clone());
            } else {
                out.blocked.push(rule.key.clone());
            }
        }
    }
    out
}

/// `Basic <base64>` with the placeholder substituted inside, or `None` when
/// the header is not Basic or does not carry the placeholder.
fn basic_auth(header: &str, rule: &Rule) -> Option<Zeroizing<String>> {
    let (scheme, encoded) = header.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let raw = Zeroizing::new(STANDARD.decode(encoded.trim()).ok()?);
    let decoded = Zeroizing::new(String::from_utf8(raw.to_vec()).ok()?);
    if !decoded.contains(&rule.placeholder) {
        return None;
    }
    let replaced = Zeroizing::new(decoded.replace(&rule.placeholder, &rule.value));
    Some(Zeroizing::new(format!(
        "{scheme} {}",
        STANDARD.encode(replaced.as_bytes())
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule() -> Rule {
        Rule {
            key: "STRIPE_KEY".into(),
            placeholder: "__enveil_STRIPE_KEY_0123456789abcdef__".into(),
            value: "sk live/+&=".into(),
            hosts: vec!["api.stripe.com".into()],
        }
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(*name, HeaderValue::from_str(value).unwrap());
        }
        map
    }

    #[test]
    fn placeholders_are_random_and_carry_the_key() {
        let a = placeholder("STRIPE_KEY");
        assert!(a.starts_with("__enveil_STRIPE_KEY_") && a.ends_with("__"));
        assert_eq!(a.len(), "__enveil_STRIPE_KEY_".len() + 16 + 2);
        assert_ne!(a, placeholder("STRIPE_KEY"));
    }

    #[test]
    fn headers_are_substituted_on_an_allowed_host() {
        let r = rule();
        let h = headers(&[("authorization", &format!("Bearer {}", r.placeholder))]);
        let out = rewrite("API.stripe.com", "/v1/charges", &h, &[r]);
        assert_eq!(out.headers["authorization"], "Bearer sk live/+&=");
        assert_eq!(out.applied, vec!["STRIPE_KEY"]);
        assert!(out.blocked.is_empty());
    }

    #[test]
    fn path_and_query_get_the_value_percent_encoded() {
        let r = rule();
        let target = format!("/v1/{}/x?key={}", r.placeholder, r.placeholder);
        let out = rewrite("api.stripe.com", &target, &HeaderMap::new(), &[r]);
        assert_eq!(
            out.path_and_query,
            "/v1/sk%20live%2F%2B%26%3D/x?key=sk%20live%2F%2B%26%3D"
        );
    }

    #[test]
    fn basic_auth_is_decoded_substituted_and_reencoded() {
        let r = rule();
        let encoded = STANDARD.encode(format!("{}:", r.placeholder));
        let h = headers(&[("authorization", &format!("Basic {encoded}"))]);
        let out = rewrite("api.stripe.com", "/", &h, &[r]);
        let sent = out.headers["authorization"].to_str().unwrap();
        let decoded = STANDARD
            .decode(sent.strip_prefix("Basic ").unwrap())
            .unwrap();
        assert_eq!(decoded, b"sk live/+&=:");
        assert_eq!(out.applied, vec!["STRIPE_KEY"]);
    }

    #[test]
    fn another_host_gets_the_placeholder_and_is_reported() {
        let r = rule();
        let h = headers(&[("x-api-key", &r.placeholder)]);
        let target = format!("/?k={}", r.placeholder);
        let out = rewrite("evil.example", &target, &h, std::slice::from_ref(&r));
        assert_eq!(out.headers["x-api-key"], r.placeholder.as_str());
        assert_eq!(out.path_and_query, target);
        assert!(out.applied.is_empty());
        assert_eq!(out.blocked, vec!["STRIPE_KEY"]);
    }

    #[test]
    fn a_value_that_would_split_a_header_is_not_injected() {
        let mut r = rule();
        r.value = "a\r\nX-Injected: 1".into();
        let h = headers(&[("authorization", &r.placeholder)]);
        let out = rewrite("api.stripe.com", "/", &h, std::slice::from_ref(&r));
        assert_eq!(out.headers["authorization"], r.placeholder.as_str());
        assert!(out.applied.is_empty());
    }

    #[test]
    fn requests_without_a_placeholder_pass_untouched() {
        let h = headers(&[("authorization", "Bearer something-else")]);
        let out = rewrite("api.stripe.com", "/v1?x=1", &h, &[rule()]);
        assert_eq!(out.headers, h);
        assert_eq!(out.path_and_query, "/v1?x=1");
        assert!(out.applied.is_empty() && out.blocked.is_empty());
    }
}
