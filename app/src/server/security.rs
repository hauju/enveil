//! Server-wide security middleware.
//!
//! Three independent pieces, all wired in `main.rs`:
//! - [`apply_security_headers`] — hardening response headers on every response.
//! - [`redacted_request_span`] — a tracing span that records the request path
//!   only, never the query string (so tokens carried in URLs never hit logs).
//! - [`IpRateLimiter`] / [`ip_rate_limit`] — a reusable per-IP rate limiter the
//!   main router uses as a global backstop and the API / OAuth / webhook
//!   sub-routers reuse with stricter quotas.

use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::Arc;

use axum::{
    Extension,
    extract::{ConnectInfo, Request},
    http::{HeaderMap, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use governor::{Quota, RateLimiter, state::keyed::DefaultKeyedStateStore};
use sqlx::PgPool;

use crate::server::rate_limit::SharedRateLimiter;

// ============================================================================
// Response headers
// ============================================================================

/// Apply hardening headers to a response.
///
/// `hsts` (true in production, mirrors `SECURE_COOKIES`) gates
/// `Strict-Transport-Security`, which must only be advertised over HTTPS.
///
/// `Content-Security-Policy: frame-ancestors 'none'` and `X-Frame-Options: DENY`
/// together block clickjacking; the app is never meant to be framed.
pub fn apply_security_headers(headers: &mut HeaderMap, hsts: bool) {
    use axum::http::HeaderValue;

    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("frame-ancestors 'none'"),
    );
    if hsts {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
}

// ============================================================================
// Request span (query-redacted)
// ============================================================================

/// Build a request span that records the method and path only.
///
/// OAuth and SSE endpoints carry tokens in the query string; recording the full
/// URI would leak them into logs regardless of log level. We record `path()`,
/// which excludes the query, and cut the token out of an invitation link.
pub fn redacted_request_span<B>(req: &axum::http::Request<B>) -> tracing::Span {
    tracing::info_span!(
        "request",
        method = %req.method(),
        path = %loggable_path(req.uri().path()),
    )
}

fn loggable_path(path: &str) -> &str {
    const INVITE: &str = "/invite/";
    if path.starts_with(INVITE) {
        INVITE
    } else {
        path
    }
}

/// Keeps only rmcp's warnings and errors, whatever `RUST_LOG` says: below them
/// it prints whole MCP messages, secret values included.
pub fn loggable(metadata: &tracing::Metadata<'_>) -> bool {
    !metadata.target().starts_with("rmcp") || *metadata.level() <= tracing::Level::WARN
}

// ============================================================================
// Same-origin check
// ============================================================================

/// Whether the browser sent this request from a page of this deployment.
///
/// `SameSite` does not answer that: every subdomain of one registrable domain
/// is the same site, so another app on it could act with the user's session.
pub fn is_same_origin(headers: &HeaderMap, base_url: &str) -> bool {
    let Some(value) = headers
        .get(header::ORIGIN)
        .or_else(|| headers.get(header::REFERER))
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    match (url::Url::parse(value), url::Url::parse(base_url)) {
        (Ok(o), Ok(b)) => {
            o.scheme() == b.scheme()
                && o.host() == b.host()
                && o.port_or_known_default() == b.port_or_known_default()
        }
        _ => false,
    }
}

/// Middleware for routes that act on the session cookie: refuse anything but
/// a read unless it passes [`is_same_origin`].
pub async fn require_same_origin(base_url: Arc<str>, request: Request, next: Next) -> Response {
    if !request.method().is_safe() && !is_same_origin(request.headers(), &base_url) {
        tracing::warn!(expected = %base_url, "refused a request from another origin");
        return (StatusCode::FORBIDDEN, "Bad origin").into_response();
    }
    next.run(request).await
}

// ============================================================================
// Per-IP rate limiter
// ============================================================================

/// Keyed rate limiter: one token bucket per client-IP string.
type KeyedLimiter =
    RateLimiter<String, DefaultKeyedStateStore<String>, governor::clock::DefaultClock>;

/// Past this many tracked clients, those with a full quota are forgotten.
const MAX_IDLE_KEYS: usize = 10_000;

/// Where the counters live.
#[derive(Clone)]
enum Backend {
    /// Per-process token buckets. No coordination, so an N-replica deployment
    /// allows up to N× the quota — acceptable for a coarse flood backstop.
    Local(Arc<KeyedLimiter>),
    /// Counters in PostgreSQL, shared by every replica. Costs one round-trip
    /// per request, so reserve it for low-volume routes.
    Shared(SharedRateLimiter),
}

/// A reusable per-IP rate limiter, paired with [`ip_rate_limit`] as middleware.
///
/// Insert one as an `Extension` next to the middleware on any router; nested
/// sub-routers can each carry their own quota.
#[derive(Clone)]
pub struct IpRateLimiter {
    backend: Backend,
    trust_proxy_headers: bool,
}

impl IpRateLimiter {
    /// Allow `per_minute` requests per client IP per minute, counted in-process.
    ///
    /// `trust_proxy_headers` mirrors `AuthConfig::trust_proxy_headers`: when set,
    /// the leftmost `X-Forwarded-For` hop is used as the client IP; otherwise the
    /// socket peer address is used.
    pub fn per_minute(per_minute: u32, trust_proxy_headers: bool) -> Self {
        let quota = Quota::per_minute(NonZeroU32::new(per_minute).expect("per_minute must be > 0"));
        Self {
            backend: Backend::Local(Arc::new(RateLimiter::keyed(quota))),
            trust_proxy_headers,
        }
    }

    /// Same quota, but counted in PostgreSQL so it holds across replicas.
    ///
    /// `scope` namespaces the keys, so routers with different quotas don't draw
    /// from the same bucket.
    pub fn shared_per_minute(
        pool: PgPool,
        scope: &str,
        per_minute: u32,
        trust_proxy_headers: bool,
    ) -> Self {
        Self {
            backend: Backend::Shared(SharedRateLimiter::per_minute(pool, scope, per_minute)),
            trust_proxy_headers,
        }
    }

    /// Takes `&String` rather than `&str` deliberately: governor's keyed limiter
    /// is keyed by `String`, so a `&str` here would allocate one on every
    /// request — including static assets, which is the hottest path in the app.
    /// The caller already owns the key.
    #[allow(clippy::ptr_arg)]
    async fn check(&self, key: &String) -> bool {
        match &self.backend {
            Backend::Local(limiter) => {
                // Keys are client addresses, so without this the map only grows.
                if limiter.len() > MAX_IDLE_KEYS {
                    limiter.retain_recent();
                }
                limiter.check_key(key).is_ok()
            }
            // Fail open on database errors: every route behind a shared limiter
            // needs the same database to serve a real response, so rejecting
            // here would convert a database blip into a hard outage while
            // denying an attacker nothing. The global in-process backstop still
            // applies.
            Backend::Shared(limiter) => match limiter.check(key).await {
                Ok(allowed) => allowed,
                Err(e) => {
                    tracing::error!("shared rate limit check failed, allowing request: {e}");
                    true
                }
            },
        }
    }
}

/// The client address reported by the reverse proxy in front of us: the
/// **last** `X-Forwarded-For` entry, the one that proxy appended. Everything
/// before it arrived inside the client's own request, so taking the first
/// would let a caller pick their rate-limit bucket and their audit-trail IP.
pub fn forwarded_ip(headers: &HeaderMap) -> Option<IpAddr> {
    headers
        .get("x-forwarded-for")?
        .to_str()
        .ok()?
        .split(',')
        .next_back()?
        .trim()
        .parse()
        .ok()
}

/// The address a quota belongs to. One IPv6 client usually holds a whole /64,
/// so counting single addresses would hand it 2^64 quotas.
fn client_network(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & !u128::from(u64::MAX)).into()),
        v4 => v4,
    }
}

pub fn rate_limit_key(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    trust_proxy_headers: bool,
) -> String {
    if trust_proxy_headers && let Some(ip) = forwarded_ip(headers) {
        return format!("fwd:{}", client_network(ip));
    }

    match peer {
        Some(addr) => format!("peer:{}", client_network(addr.ip())),
        None => "peer:unknown".to_string(),
    }
}

/// Axum middleware enforcing the [`IpRateLimiter`] found in request extensions.
///
/// Returns `429 Too Many Requests` when the per-IP quota is exhausted. The peer
/// address requires the server to be served with
/// `into_make_service_with_connect_info::<SocketAddr>()`.
pub async fn ip_rate_limit(
    Extension(limiter): Extension<IpRateLimiter>,
    request: Request,
    next: Next,
) -> Response {
    let key = rate_limit_key(
        request.headers(),
        request
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| *addr),
        limiter.trust_proxy_headers,
    );

    if limiter.check(&key).await {
        next.run(request).await
    } else {
        tracing::warn!(rate_limit_key = %key, "Rate limit exceeded");
        let mut response = (
            StatusCode::TOO_MANY_REQUESTS,
            "Too many requests. Please try again later.",
        )
            .into_response();
        if request
            .extensions()
            .get::<axum::extract::MatchedPath>()
            .is_some_and(|path| path.as_str() == super::proxy::ROUTE)
        {
            response.headers_mut().insert(
                enveil_proxy::relay::ERROR_HEADER,
                header::HeaderValue::from_static("rate_limit_exceeded"),
            );
        }
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_peer_when_proxy_not_trusted() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "198.51.100.1".parse().unwrap());
        let peer = "203.0.113.7:443".parse().unwrap();

        assert_eq!(
            rate_limit_key(&headers, Some(peer), false),
            "peer:203.0.113.7"
        );
        assert_eq!(
            rate_limit_key(&headers, Some(peer), true),
            "fwd:198.51.100.1"
        );
    }

    #[test]
    fn takes_the_hop_our_proxy_appended() {
        // The client sent "198.51.100.9" itself; our proxy appended 203.0.113.5.
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            "198.51.100.9, 203.0.113.5".parse().unwrap(),
        );
        assert_eq!(rate_limit_key(&headers, None, true), "fwd:203.0.113.5");
    }

    #[test]
    fn an_ipv6_client_is_counted_by_its_network() {
        let key = |ip: &str| {
            let peer = SocketAddr::new(ip.parse().unwrap(), 443);
            rate_limit_key(&HeaderMap::new(), Some(peer), false)
        };
        assert_eq!(key("2001:db8:1:2::1"), key("2001:db8:1:2:ffff::9"));
        assert_ne!(key("2001:db8:1:2::1"), key("2001:db8:1:3::1"));
        assert_eq!(key("::ffff:203.0.113.7"), "peer:203.0.113.7");
    }

    #[test]
    fn an_invitation_token_stays_out_of_the_request_span() {
        assert_eq!(loggable_path("/invite/secret-token"), "/invite/");
        assert_eq!(loggable_path("/settings"), "/settings");
    }

    #[test]
    fn mcp_payloads_are_not_logged_at_any_level() {
        use tracing_subscriber::prelude::*;

        #[derive(Clone, Default)]
        struct Buffer(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Buffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let buffer = Buffer::default();
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::registry()
            .with(tracing_subscriber::fmt::layer().with_writer(move || writer.clone()))
            .with(tracing_subscriber::EnvFilter::new(
                "trace,rmcp::service=trace",
            ))
            .with(tracing_subscriber::filter::filter_fn(loggable));
        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!(target: "rmcp::service", "a secret value");
            tracing::info!(target: "rmcp::service", "a secret value");
            tracing::warn!(target: "rmcp::service", "went wrong");
            tracing::debug!("our own");
        });
        let logged = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
        assert!(!logged.contains("a secret value"), "{logged}");
        assert!(logged.contains("went wrong") && logged.contains("our own"));
    }

    #[test]
    fn security_headers_gate_hsts() {
        let mut headers = HeaderMap::new();
        apply_security_headers(&mut headers, false);
        assert_eq!(headers.get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
        assert!(headers.get(header::STRICT_TRANSPORT_SECURITY).is_none());

        apply_security_headers(&mut headers, true);
        assert!(headers.get(header::STRICT_TRANSPORT_SECURITY).is_some());
    }
}
