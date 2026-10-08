//! OAuth discovery metadata.
//!
//! - Protected Resource Metadata (RFC 9728) tells the MCP client which
//!   authorization server protects `/mcp`.
//! - Authorization Server Metadata (RFC 8414) describes our endpoints. We issue
//!   opaque `oat_` tokens (not JWTs), so there is no `jwks_uri`.

use axum::Json;
use axum::response::IntoResponse;
use serde_json::json;

use crate::server::state::AppState;

fn base(state: &AppState) -> String {
    state.config.base_url.trim_end_matches('/').to_string()
}

/// `GET /.well-known/oauth-protected-resource[/mcp]`
pub async fn protected_resource(state: AppState) -> impl IntoResponse {
    let base = base(&state);
    Json(json!({
        "resource": format!("{base}/mcp"),
        "authorization_servers": [base],
        "scopes_supported": ["mcp"],
        "bearer_methods_supported": ["header"],
    }))
}

/// `GET /.well-known/oauth-authorization-server` and `/.well-known/openid-configuration`
pub async fn authorization_server(state: AppState) -> impl IntoResponse {
    let base = base(&state);
    Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/oauth/authorize"),
        "token_endpoint": format!("{base}/oauth/token"),
        "registration_endpoint": format!("{base}/oauth/register"),
        "device_authorization_endpoint": format!("{base}/oauth/device_authorization"),
        "revocation_endpoint": format!("{base}/oauth/revoke"),
        "revocation_endpoint_auth_methods_supported": ["none"],
        "response_types_supported": ["code"],
        "grant_types_supported": [
            "authorization_code",
            "refresh_token",
            super::device::GRANT_TYPE,
        ],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": ["mcp"],
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::db::Database;
    use crate::server::test_support::test_state;

    #[sqlx::test]
    async fn advertises_the_device_authorization_endpoint(pool: sqlx::PgPool) {
        let res = authorization_server(test_state(Database::from_pool(pool)))
            .await
            .into_response();
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            body["device_authorization_endpoint"],
            "http://localhost:8099/oauth/device_authorization"
        );
        assert!(
            body["grant_types_supported"]
                .as_array()
                .unwrap()
                .contains(&json!(super::super::device::GRANT_TYPE))
        );
    }
}
