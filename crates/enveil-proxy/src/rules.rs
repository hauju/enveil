//! Which placeholder becomes which value, on which hosts.
//!
//! Pure: no I/O, so the substitution rules can be tested on their own. Only
//! headers and the request target are rewritten. Bodies are left alone: a
//! value in a body is one the application chose to send somewhere, and
//! rewriting arbitrary payloads would put a credential into places — logs,
//! stored documents — that no allowed-host list could reason about.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use enveil_core::proxy::Slot;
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
    pub slots: Vec<String>,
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

#[derive(Debug, PartialEq, Eq)]
pub struct SlotDenied {
    pub key: String,
    pub slot: String,
    pub slots: Vec<String>,
}

/// Locate a placeholder even if some or all of its ASCII bytes are escaped.
/// Keep offsets in the original target so unrelated escapes stay byte-for-byte intact.
fn url_matches(part: &str, placeholder: &str) -> Vec<std::ops::Range<usize>> {
    if !part.contains('%') {
        return part
            .match_indices(placeholder)
            .map(|(i, _)| i..i + placeholder.len())
            .collect();
    }
    let mut ranges = Vec::new();
    let mut end = 0;
    for (start, _) in part.match_indices(['_', '%']) {
        if start < end {
            continue;
        }
        let mut i = start;
        if placeholder.bytes().all(|byte| {
            if part.as_bytes().get(i) == Some(&byte) {
                i += 1;
            } else if part.as_bytes().get(i) == Some(&b'%')
                && part
                    .get(i + 1..i + 3)
                    .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                    == Some(byte)
            {
                i += 3;
            } else {
                return false;
            }
            true
        }) {
            ranges.push(start..i);
            end = i;
        }
    }
    ranges
}

/// Only valid keys from this run, never surrounding header or URL data.
pub(crate) fn placeholder_keys<'a>(text: &'a str, nonce: &str) -> impl Iterator<Item = &'a str> {
    let suffix = format!("_{nonce}__");
    text.match_indices("__enveil")
        .filter_map(move |(start, _)| {
            let after = text[start..].strip_prefix("__enveil_")?;
            let (key, _) = after.split_once(&suffix)?;
            (key == key.trim() && enveil_core::secret::validate_key(key).is_ok()).then_some(key)
        })
}

/// Redact before truncating so even a placeholder crossing the limit loses its nonce.
pub fn audit_path(target: &str, nonce: &str) -> String {
    let original = target.split('?').next().unwrap();
    let decoded = percent_encoding::percent_decode_str(original).decode_utf8_lossy();
    let mut path = original.to_owned();
    for key in placeholder_keys(&decoded, nonce) {
        let token = crate::relay::placeholder(key, nonce);
        for range in url_matches(&path, &token).into_iter().rev() {
            path.replace_range(range, &format!("{{{key}}}"));
        }
    }
    path.truncate(path.floor_char_boundary(1024));
    path
}

pub fn rewrite(
    host: &str,
    path_and_query: &str,
    headers: &HeaderMap,
    rules: &[Rule],
) -> Result<Rewritten, SlotDenied> {
    let (path, query) = path_and_query
        .split_once('?')
        .unwrap_or((path_and_query, ""));
    let mut path = path.to_owned();
    let mut query = query.to_owned();
    let mut headers = headers.clone();
    let mut applied = Vec::new();
    let mut blocked = Vec::new();
    for rule in rules {
        let allowed = rule.allows(host);
        let mut seen = false;
        let check = |slot: Slot<'_>| {
            if allowed && !slot.allowed_by(&rule.slots) {
                return Err(SlotDenied {
                    key: rule.key.clone(),
                    slot: slot.to_string(),
                    slots: rule.slots.clone(),
                });
            }
            Ok(())
        };

        for (slot, part) in [(Slot::Path, &mut path), (Slot::Query, &mut query)] {
            let ranges = url_matches(part, &rule.placeholder);
            if ranges.is_empty() {
                continue;
            }
            check(slot)?;
            seen = true;
            if allowed {
                let encoded =
                    Zeroizing::new(utf8_percent_encode(&rule.value, COMPONENT).to_string());
                for range in ranges.into_iter().rev() {
                    part.replace_range(range, &encoded);
                }
            }
        }

        for (name, value) in headers.iter_mut() {
            // Basic usernames and other header bytes need not be UTF-8.
            let basic = if name == AUTHORIZATION {
                basic_auth(value.as_bytes())
            } else {
                None
            };
            let mut input = match &basic {
                Some((_, raw)) => raw.as_slice(),
                None => value.as_bytes(),
            };
            let original_len = input.len();
            let placeholder = rule.placeholder.as_bytes();
            let mut replaced = Zeroizing::new(Vec::new());
            while let Some(i) = input
                .windows(placeholder.len())
                .position(|w| w == placeholder)
            {
                check(Slot::Header(name.as_str()))?;
                if !allowed {
                    seen = true;
                    break;
                }
                replaced.extend_from_slice(&input[..i]);
                replaced.extend_from_slice(rule.value.as_bytes());
                input = &input[i + placeholder.len()..];
            }
            if !allowed || input.len() == original_len {
                continue;
            }
            replaced.extend_from_slice(input);
            if let Some((scheme, _)) = basic {
                replaced = Zeroizing::new(
                    format!("{scheme} {}", STANDARD.encode(&*replaced)).into_bytes(),
                );
            }
            // A value that is not a legal header value (a newline, say) stays
            // out: injecting it would be header injection.
            if let Ok(new) = HeaderValue::from_bytes(&replaced) {
                *value = new;
                seen = true;
            }
        }

        if seen {
            if allowed {
                applied.push(rule.key.clone());
            } else {
                blocked.push(rule.key.clone());
            }
        }
    }
    if path_and_query.contains('?') {
        path.push('?');
        path.push_str(&query);
    }
    Ok(Rewritten {
        path_and_query: path,
        headers,
        applied,
        blocked,
    })
}

pub(crate) fn basic_auth(header: &[u8]) -> Option<(&str, Zeroizing<Vec<u8>>)> {
    let (scheme, encoded) = std::str::from_utf8(header).ok()?.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    Some((
        scheme,
        Zeroizing::new(STANDARD.decode(encoded.trim()).ok()?),
    ))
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
            slots: enveil_core::proxy::DEFAULT_SLOTS.map(String::from).into(),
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
    fn audit_paths_are_redacted_before_the_byte_limit() {
        let r = rule();
        let prefix = "/".repeat(1011);
        let target = format!("{prefix}{}é?private", r.placeholder);
        assert_eq!(
            audit_path(&target, "0123456789abcdef"),
            format!("{prefix}{{STRIPE_KEY}}")
        );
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
        let out = rewrite("API.stripe.com", "/v1/charges", &h, &[r]).unwrap();
        assert_eq!(out.headers["authorization"], "Bearer sk live/+&=");
        assert_eq!(out.applied, vec!["STRIPE_KEY"]);
        assert!(out.blocked.is_empty());
    }

    #[test]
    fn path_and_query_get_the_value_percent_encoded() {
        let mut r = rule();
        r.slots = vec!["path".into(), "query".into()];
        let target = format!("/v1/{}/x?key={}", r.placeholder, r.placeholder);
        let out = rewrite("api.stripe.com", &target, &HeaderMap::new(), &[r]).unwrap();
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
        let out = rewrite("api.stripe.com", "/", &h, &[r]).unwrap();
        let sent = out.headers["authorization"].to_str().unwrap();
        let decoded = STANDARD
            .decode(sent.strip_prefix("Basic ").unwrap())
            .unwrap();
        assert_eq!(decoded, b"sk live/+&=:");
        assert_eq!(out.applied, vec!["STRIPE_KEY"]);
    }

    #[test]
    fn basic_checks_and_preserves_non_utf8_usernames() {
        let mut r = rule();
        let raw = [b"\xff:".as_slice(), r.placeholder.as_bytes()].concat();
        let h = headers(&[("authorization", &format!("Basic {}", STANDARD.encode(raw)))]);
        let out = rewrite("api.stripe.com", "/", &h, std::slice::from_ref(&r)).unwrap();
        assert_eq!(
            out.headers["authorization"],
            format!("Basic {}", STANDARD.encode(b"\xff:sk live/+&="))
        );
        r.slots = vec!["path".into()];
        assert!(rewrite("api.stripe.com", "/", &h, &[r]).is_err());
    }

    #[test]
    fn header_slots_cover_exact_names_wildcards_and_decoded_basic() {
        let mut r = rule();
        let basic = format!(
            "Basic {}",
            STANDARD.encode(format!("user:{}", r.placeholder))
        );
        for (name, value, slot, allowed) in [
            ("authorization", &basic, "auth", true),
            ("authorization", &basic, "header:authorization", true),
            ("authorization", &basic, "query", false),
            ("x-api-key", &r.placeholder, "auth", true),
            ("origin", &r.placeholder, "auth", false),
            ("x-request-id", &r.placeholder, "header:x-request-id", true),
            ("x-request-id", &r.placeholder, "header:x-other", false),
            ("idempotency-key", &r.placeholder, "header:*", true),
        ] {
            r.slots = vec![slot.into()];
            let h = headers(&[(name, value)]);
            let out = rewrite("api.stripe.com", "/", &h, std::slice::from_ref(&r));
            if allowed {
                assert_ne!(out.unwrap().headers[name], h[name]);
            } else {
                assert_eq!(out.err().unwrap().slot, format!("header:{name}"));
            }
        }
    }

    #[test]
    fn path_and_query_are_independent_even_with_percent_escapes() {
        let mut r = rule();
        let mixed = r.placeholder.replace('_', "%5f").replace('T', "%54");
        let escaped: String = r.placeholder.bytes().map(|b| format!("%{b:02X}")).collect();
        let encoded = "sk%20live%2F%2B%26%3D";
        for (slot, target, expected) in [
            (
                "path",
                format!("/%3F/{mixed}/{escaped}?x=%26"),
                format!("/%3F/{encoded}/{encoded}?x=%26"),
            ),
            (
                "query",
                format!("/%2F?q={mixed}&k={escaped}"),
                format!("/%2F?q={encoded}&k={encoded}"),
            ),
        ] {
            for policy in ["auth", "header:*", "path", "query"] {
                r.slots = vec![policy.into()];
                let result = rewrite(
                    "api.stripe.com",
                    &target,
                    &HeaderMap::new(),
                    std::slice::from_ref(&r),
                );
                if slot == policy {
                    assert_eq!(result.unwrap().path_and_query, expected);
                } else {
                    assert_eq!(result.err().unwrap().slot, slot);
                }
            }
        }
    }

    #[test]
    fn one_forbidden_occurrence_refuses_the_whole_request() {
        let r = rule();
        let h = headers(&[
            ("authorization", &r.placeholder),
            ("origin", &r.placeholder),
        ]);
        let denied = rewrite("api.stripe.com", "/", &h, std::slice::from_ref(&r))
            .err()
            .unwrap();
        assert_eq!(denied.key, "STRIPE_KEY");
        assert_eq!(denied.slot, "header:origin");
        let target = format!("/{}?k={}", r.placeholder, r.placeholder);
        let mut r = r;
        r.slots = vec!["path".into()];
        let denied = rewrite("api.stripe.com", &target, &HeaderMap::new(), &[r])
            .err()
            .unwrap();
        assert_eq!(denied.slot, "query");
    }

    #[test]
    fn another_host_gets_the_placeholder_and_is_reported() {
        let r = rule();
        let h = headers(&[("x-api-key", &r.placeholder)]);
        let target = format!("/?k={}", r.placeholder);
        let out = rewrite("evil.example", &target, &h, std::slice::from_ref(&r)).unwrap();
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
        let out = rewrite("api.stripe.com", "/", &h, std::slice::from_ref(&r)).unwrap();
        assert_eq!(out.headers["authorization"], r.placeholder.as_str());
        assert!(out.applied.is_empty());
    }

    #[test]
    fn requests_without_a_placeholder_pass_untouched() {
        let h = headers(&[("authorization", "Bearer something-else")]);
        let out = rewrite("api.stripe.com", "/v1?x=1", &h, &[rule()]).unwrap();
        assert_eq!(out.headers, h);
        assert_eq!(out.path_and_query, "/v1?x=1");
        assert!(out.applied.is_empty() && out.blocked.is_empty());
    }
}
