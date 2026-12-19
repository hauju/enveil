//! A minimal self-hosted OAuth 2.1 authorization server for the MCP connector.
//!
//! It owns the consent flow (reusing the app's login session) and issues opaque
//! `oat_` tokens that the existing API-key path validates — so MCP clients ride
//! the same auth as the CLI. Endpoints:
//!
//! - `GET  /.well-known/oauth-protected-resource[/mcp]` — RFC 9728
//! - `GET  /.well-known/oauth-authorization-server`     — RFC 8414
//! - `GET  /.well-known/openid-configuration`           — RFC 8414 (alias)
//! - `POST /oauth/register`                             — RFC 7591 (DCR)
//! - `GET  /oauth/authorize` + `/resume`, `POST /oauth/authorize/decision`
//! - `POST /oauth/device_authorization`                 — RFC 8628
//! - `POST /oauth/token`
//! - `POST /oauth/revoke` (RFC 7009)

mod authorize;
pub mod device;
mod metadata;
mod register;
pub mod store;
pub mod token;

use axum::Extension;
use axum::Router;
use axum::routing::{get, post};

use crate::server::security::{IpRateLimiter, ip_rate_limit};

/// Is this `redirect_uri` allowed for dynamic client registration?
///
/// The `client_id` isn't a secret, so this allowlist is the real security
/// boundary: only known MCP callback hosts and loopback (local dev / inspector).
pub fn redirect_uri_allowed(uri: &str) -> bool {
    const EXACT: &[&str] = &[
        "https://claude.ai/api/mcp/auth_callback",
        "https://claude.com/api/mcp/auth_callback",
    ];
    if EXACT.contains(&uri) {
        return true;
    }
    let Ok(url) = url::Url::parse(uri) else {
        return false;
    };
    url.scheme() == "http"
        && matches!(
            url.host_str(),
            Some("localhost" | "127.0.0.1" | "::1" | "[::1]")
        )
}

/// The known part of a requested scope: `mcp`, `api` or both, `mcp` when none
/// was asked for, `None` when nothing known was. The token response names the
/// result, so a client that asked for more learns what it got.
fn granted_scope(requested: Option<&str>) -> Option<String> {
    let requested = requested.map(str::trim).filter(|s| !s.is_empty());
    let Some(requested) = requested else {
        return Some("mcp".to_string());
    };
    let known: Vec<_> = ["mcp", "api"]
        .into_iter()
        .filter(|known| requested.split_whitespace().any(|s| s == *known))
        .collect();
    (!known.is_empty()).then(|| known.join(" "))
}

/// No request to the token endpoints comes close to this.
const BODY_LIMIT: usize = 8 * 1024;

/// Build the OAuth router. `trust_proxy_headers` is forwarded to the per-IP
/// rate limiter so the client IP is read correctly behind a reverse proxy.
pub fn oauth_router(pool: sqlx::PgPool, trust_proxy_headers: bool) -> Router {
    // Discovery metadata is static JSON that touches no database, and a client
    // re-runs discovery freely. Keeping it on an in-process limiter avoids a
    // pointless round-trip per request, and — more importantly — stops discovery
    // traffic from draining the budget that protects token issuance below.
    let metadata_limiter = IpRateLimiter::per_minute(120, trust_proxy_headers);
    let metadata_routes = Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(metadata::protected_resource),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(metadata::protected_resource),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(metadata::authorization_server),
        )
        .route(
            "/.well-known/openid-configuration",
            get(metadata::authorization_server),
        )
        .layer(axum::middleware::from_fn(ip_rate_limit))
        .layer(Extension(metadata_limiter));

    // Shared counter: client registration and token issuance must not scale with
    // replica count.
    //
    // Registration has its own, tighter one: it needs no account and stores a
    // row each time (unused ones are dropped after a day, see `server::jobs`).
    let register_limiter =
        IpRateLimiter::shared_per_minute(pool.clone(), "oauth-register", 20, trust_proxy_headers);
    let register_routes = Router::new()
        .route("/oauth/register", post(register::register))
        .layer(axum::extract::DefaultBodyLimit::max(BODY_LIMIT))
        .layer(axum::middleware::from_fn(ip_rate_limit))
        .layer(Extension(register_limiter));

    let limiter = IpRateLimiter::shared_per_minute(pool, "oauth", 60, trust_proxy_headers);
    let server_routes = Router::new()
        .route("/oauth/authorize", get(authorize::authorize))
        .route("/oauth/authorize/resume", get(authorize::resume))
        .route("/oauth/authorize/decision", post(authorize::decision))
        .route(
            "/oauth/device_authorization",
            post(device::device_authorization),
        )
        .route("/oauth/token", post(token::token))
        .route("/oauth/revoke", post(token::revoke))
        .layer(axum::extract::DefaultBodyLimit::max(BODY_LIMIT))
        .layer(axum::middleware::from_fn(ip_rate_limit))
        .layer(Extension(limiter));

    metadata_routes.merge(register_routes).merge(server_routes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_claude_callbacks_and_loopback() {
        assert!(redirect_uri_allowed(
            "https://claude.ai/api/mcp/auth_callback"
        ));
        assert!(redirect_uri_allowed(
            "https://claude.com/api/mcp/auth_callback"
        ));
        assert!(redirect_uri_allowed("http://localhost:8765/callback"));
        assert!(redirect_uri_allowed("http://127.0.0.1/cb"));
    }

    #[test]
    fn only_known_scopes_are_granted() {
        for (requested, granted) in [
            (None, Some("mcp")),
            (Some(" "), Some("mcp")),
            (Some("api"), Some("api")),
            (Some("openid api mcp offline_access"), Some("mcp api")),
            (Some("admin"), None),
        ] {
            assert_eq!(granted_scope(requested).as_deref(), granted);
        }
    }

    #[test]
    fn rejects_arbitrary_and_https_non_claude() {
        assert!(!redirect_uri_allowed("https://evil.example.com/callback"));
        assert!(!redirect_uri_allowed(
            "https://claude.ai.evil.com/api/mcp/auth_callback"
        ));
        assert!(!redirect_uri_allowed("http://example.com/callback"));
        assert!(!redirect_uri_allowed("not-a-url"));
    }
}
