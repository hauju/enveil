//! Router assembly: every route and middleware layer the server runs.
//!
//! Extracted from `main` so the HTTP tests drive the *same* stack the binary
//! does. Wiring assembled separately in a test proves only that the test's
//! wiring works; the ordering here — rate limiting outside the extensions it
//! reads, security headers outside the handlers whose errors they must also
//! cover — is exactly the part worth protecting.

use std::sync::Arc;

use axum::{Extension, Router};
use tower_http::compression::CompressionLayer;
use tower_http::trace::TraceLayer;
use tower_sessions::cookie::time::Duration;
use tower_sessions::{ExpiredDeletion, Expiry, SessionManagerLayer};
use tower_sessions_sqlx_store::PostgresStore;

use crate::server;
use crate::server::auth_store::{AppAuthUserStore, AppEmailSender};
use crate::server::state::AppState;

/// Mount the application's routes and middleware onto `base`.
///
/// `main` passes the Dioxus SSR router as `base`. Tests register the same server
/// functions on a headless router, without requiring a built client bundle.
pub async fn build(base: Router, app_state: AppState) -> Router {
    // PostgreSQL session store (reuses the application connection pool).
    let session_store = PostgresStore::new(app_state.db.pool.clone());
    session_store
        .migrate()
        .await
        .expect("Failed to migrate session store");

    // Drop elapsed rate-limit windows periodically (see server::rate_limit).
    server::rate_limit::spawn_sweeper(app_state.db.pool.clone());

    // Prune expired sessions hourly so the table doesn't grow unbounded.
    tokio::task::spawn(
        session_store
            .clone()
            .continuously_delete_expired(tokio::time::Duration::from_secs(60 * 60)),
    );

    // Lax rather than tower-sessions' default Strict: claude.ai opens the
    // OAuth consent page by a top-level cross-site navigation, and Strict
    // withholds the cookie on it — so a user who was already signed in got
    // the login form on every MCP connect. Cross-site POSTs carry no cookie
    // under Lax either, but a sibling subdomain counts as the same site: the
    // origin checks here, in oxidt-auth and on the consent form cover those.
    // `__Host-` keeps a sibling from planting a session of its own.
    let session_layer = SessionManagerLayer::new(session_store)
        .with_name(if app_state.config.secure_cookies {
            "__Host-id"
        } else {
            "id"
        })
        .with_secure(app_state.config.secure_cookies)
        .with_same_site(tower_sessions::cookie::SameSite::Lax)
        .with_expiry(Expiry::OnInactivity(Duration::days(7)))
        .with_signed(
            tower_sessions::cookie::Key::try_from(app_state.secrets.session_secret.as_slice())
                .expect("Invalid session secret"),
        );

    let auth_config = auth::AuthConfig {
        login_page_url: "/login".to_string(),
        default_post_login_url: "/dashboard".to_string(),
        dev_login_url: "/login".to_string(),
        ferriskey_url: app_state.config.ferriskey_url.clone(),
        ferriskey_issuer_url: app_state.config.ferriskey_issuer_url.clone(),
        ferriskey_realm: app_state.config.ferriskey_realm.clone(),
        ferriskey_client_id: app_state.config.ferriskey_client_id.clone(),
        ferriskey_client_secret: app_state.secrets.ferriskey_client_secret.clone(),
        base_url: app_state.config.base_url.clone(),
        trust_proxy_headers: app_state.config.trust_proxy_headers,
        tos_version: app_state.config.tos_version.clone(),
        sso_enabled: false,
        open_registration: app_state.config.open_registration,
        allowed_registration_emails: app_state.config.allowed_registration_emails.clone(),
        allowed_registration_domains: app_state.config.allowed_registration_domains.clone(),
        password_login: false,
        link_accounts_by_email: false,
        passkey_only_once_enrolled: false,
    };

    let auth_state = auth::AuthState {
        user_store: Arc::new(AppAuthUserStore::new(app_state.clone())),
        email_sender: Some(Arc::new(AppEmailSender::new(app_state.clone()))),
        jwks_cache: app_state.jwks.clone(),
        // Count auth attempts in PostgreSQL so the quota is enforced once
        // across every replica, not once per process.
        rate_limit_store: Some(Arc::new(server::rate_limit::AppAuthRateLimitStore::new(
            app_state.db.pool.clone(),
            auth::AUTH_REQUESTS_PER_MINUTE,
        ))),
        // Not in the database the codes' hashes are stored in, and the same on
        // every replica.
        otp: auth::OtpGuard::new(&app_state.secrets.session_secret),
        passkey_store: Arc::new(server::passkey_store::AppAuthPasskeyStore::new(
            app_state.clone(),
        )),
    };

    // Both routers own the same `/auth/*` paths, so exactly one is mounted:
    // the self-owned login by default, FerrisKey's when `AUTH_MODE=ferriskey`.
    let auth_routes = match app_state.config.auth_mode {
        server::config::AuthMode::Local => auth::local_auth_router(auth_config, auth_state),
        server::config::AuthMode::Ferriskey => auth::auth_router(auth_config, auth_state),
    };

    // HSTS is only safe over HTTPS, so gate it on the same flag as secure cookies.
    let hsts = app_state.config.secure_cookies;
    let trust_proxy = app_state.config.trust_proxy_headers;
    // Global per-IP backstop against abuse; sensitive sub-routers add stricter quotas.
    let global_rate_limiter = server::security::IpRateLimiter::per_minute(600, trust_proxy);
    let pool = app_state.db.pool.clone();
    // Every server function acts on the session cookie, so all of them sit
    // behind this; the routers merged below bring their own check or take a
    // bearer token.
    let base_url: Arc<str> = app_state.config.base_url.as_str().into();
    let base = base.layer(axum::middleware::from_fn(
        move |req: axum::extract::Request, next: axum::middleware::Next| {
            server::security::require_same_origin(base_url.clone(), req, next)
        },
    ));
    base.merge(auth_routes)
        // OAuth 2.1 authorization server + MCP connector (see src/server/oauth, mcp).
        .merge(server::oauth::oauth_router(pool.clone(), trust_proxy))
        .merge(server::mcp::mcp_router(app_state.clone(), trust_proxy))
        // Token API for the CLI and CI (see src/server/api_v1).
        .merge(server::api_v1::router(app_state.clone(), trust_proxy))
        // PWA manifest, service worker, and app icons (see src/server/pwa).
        .merge(server::pwa::pwa_router())
        // GET /health — readiness probe used by the Docker HEALTHCHECK.
        .merge(server::health::health_router())
        .layer(session_layer)
        .layer(CompressionLayer::new())
        .layer(Extension(app_state))
        // Per-IP rate-limit backstop (Extension must sit outside the middleware).
        .layer(axum::middleware::from_fn(server::security::ip_rate_limit))
        .layer(Extension(global_rate_limiter))
        // Hardening headers on every response (including errors above).
        .layer(axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| async move {
                let mut res = next.run(req).await;
                server::security::apply_security_headers(res.headers_mut(), hsts);
                res
            },
        ))
        // Outermost: a request span that records the path only (never the query).
        .layer(TraceLayer::new_for_http().make_span_with(server::security::redacted_request_span))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::db::Database;
    use crate::server::test_support::test_state;
    use dioxus::prelude::DioxusRouterExt;
    use sqlx::PgPool;

    /// Serve the real router on a loopback port and return its base URL.
    ///
    /// Uses `into_make_service_with_connect_info` exactly as `main` does — the
    /// per-IP rate limiters read the peer address from it, so without it they
    /// would silently key every caller the same way.
    async fn serve(pool: PgPool) -> String {
        serve_with_base_url(pool, None).await
    }

    /// Serve with an overridden `base_url`, so tests can exercise behaviour that
    /// keys off the deployment's public hostname rather than the loopback
    /// address the test listener actually binds.
    async fn serve_with_base_url(pool: PgPool, base_url: Option<&str>) -> String {
        let mut state = test_state(Database::from_pool(pool));
        if let Some(url) = base_url {
            state.config.base_url = url.to_string();
        }
        serve_state(state).await
    }

    async fn serve_state(state: AppState) -> String {
        let base = Router::new()
            .register_server_functions()
            .with_state(dioxus::server::FullstackState::headless());
        let router = build(base, state).await;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });
        format!("http://{addr}")
    }

    fn client() -> reqwest::Client {
        // Redirects off: several assertions are about the redirect itself.
        // Cookies on: the session rotates during login and is re-issued as the
        // flow progresses, so a hand-carried cookie string goes stale.
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .cookie_store(true)
            .build()
            .unwrap()
    }

    #[sqlx::test]
    async fn oidc_refuses_nested_unverified_claims_without_an_issuer(pool: PgPool) {
        use base64::Engine as _;

        let base = serve(pool).await;
        let claims = format!(r#"{{"extra":{}0{}}}"#, "[".repeat(150), "]".repeat(150));
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims);
        let res = client()
            .post(format!("{base}/api/v1/oidc/token"))
            .json(&serde_json::json!({"org": "test", "token": format!("header.{payload}.sig")}))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 401);
    }

    #[sqlx::test]
    async fn the_oidc_exchange_has_its_own_tighter_rate_limit(pool: PgPool) {
        let base = serve(pool).await;
        let client = client();
        let mut statuses = Vec::new();
        for _ in 0..21 {
            let res = client
                .post(format!("{base}/api/v1/oidc/token"))
                .json(&serde_json::json!({ "token": "not-a-jwt" }))
                .send()
                .await
                .unwrap();
            statuses.push(res.status().as_u16());
        }
        // 20 per minute, not the global 600: the 21st is refused.
        assert!(statuses[..20].iter().all(|s| *s != 429), "{statuses:?}");
        assert_eq!(statuses[20], 429);
    }

    #[sqlx::test]
    async fn an_oauth_token_reaches_the_api_only_with_the_api_scope(pool: PgPool) {
        let db = Database::from_pool(pool.clone());
        let user = crate::server::test_support::seed_user(&db, "scoped").await;
        let org = crate::server::org::create(&db, user, "Acme").await.unwrap();
        let ctx = crate::server::org_context::OrgContext::resolve(&db, user, org.id)
            .await
            .unwrap();
        let base = serve(pool).await;

        for (scope, expected) in [("mcp", 403), ("api", 200)] {
            let binding = crate::server::api_key::ClientBinding {
                client_id: "test-client",
                scope,
                ttl_seconds: 60.0,
            };
            let (token, _) =
                crate::server::api_key::create_for_client(&db.pool, &ctx, "test", binding)
                    .await
                    .unwrap();
            let res = client()
                .get(format!("{base}/api/v1/projects"))
                .bearer_auth(&token)
                .send()
                .await
                .unwrap();
            assert_eq!(res.status(), expected, "scope {scope}");
            if scope == "api" {
                let res = client()
                    .post(format!("{base}/mcp"))
                    .bearer_auth(&token)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(res.status(), 403);
            }
        }
    }

    #[sqlx::test]
    async fn health_reports_ok_when_the_database_is_reachable(pool: PgPool) {
        let base = serve(pool).await;
        let res = client().get(format!("{base}/health")).send().await.unwrap();
        assert_eq!(res.status(), 200);
        assert_eq!(res.text().await.unwrap(), "ok");
    }

    #[sqlx::test]
    async fn every_response_carries_the_hardening_headers(pool: PgPool) {
        let base = serve(pool).await;
        let res = client().get(format!("{base}/health")).send().await.unwrap();
        let h = res.headers();

        assert_eq!(h.get("x-content-type-options").unwrap(), "nosniff");
        assert_eq!(h.get("x-frame-options").unwrap(), "DENY");
        assert_eq!(
            h.get("content-security-policy").unwrap(),
            "frame-ancestors 'none'"
        );
        assert_eq!(
            h.get("referrer-policy").unwrap(),
            "strict-origin-when-cross-origin"
        );
        // HSTS is gated on secure_cookies; the test config runs plaintext, and
        // advertising HSTS over plain HTTP would be wrong.
        assert!(h.get("strict-transport-security").is_none());
    }

    #[sqlx::test]
    async fn oauth_discovery_metadata_advertises_this_deployment(pool: PgPool) {
        let base = serve(pool).await;
        let res = client()
            .get(format!("{base}/.well-known/oauth-authorization-server"))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);

        let body: serde_json::Value = res.json().await.unwrap();
        assert_eq!(body["issuer"], "http://localhost:8099");
        assert_eq!(body["code_challenge_methods_supported"][0], "S256");
        assert!(
            body["token_endpoint"]
                .as_str()
                .unwrap()
                .ends_with("/oauth/token")
        );
    }

    #[sqlx::test]
    async fn a_client_can_register_itself_and_is_then_known(pool: PgPool) {
        let base = serve(pool).await;
        let res = client()
            .post(format!("{base}/oauth/register"))
            .json(&serde_json::json!({
                "redirect_uris": ["http://localhost:9999/callback"],
                "client_name": "Test Client",
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 201);

        let body: serde_json::Value = res.json().await.unwrap();
        let client_id = body["client_id"].as_str().unwrap();
        assert!(client_id.starts_with("oc_"));
        assert_eq!(body["token_endpoint_auth_method"], "none");

        // An authorize request for a registered client reaches the login
        // redirect; an unknown one is rejected before that point.
        let res = client()
            .get(format!("{base}/oauth/authorize"))
            .query(&[
                ("response_type", "code"),
                ("client_id", client_id),
                ("redirect_uri", "http://localhost:9999/callback"),
                ("code_challenge", "abc"),
                ("code_challenge_method", "S256"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 303, "a known client is sent to log in");
    }

    #[sqlx::test]
    async fn authorize_rejects_a_redirect_uri_that_was_never_registered(pool: PgPool) {
        let base = serve(pool).await;
        let client_id = client()
            .post(format!("{base}/oauth/register"))
            .json(&serde_json::json!({ "redirect_uris": ["http://localhost:9999/callback"] }))
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap()["client_id"]
            .as_str()
            .unwrap()
            .to_string();

        // The allowlist is the security boundary: an attacker-supplied redirect
        // must never be honoured, and must not be bounced to either.
        let res = client()
            .get(format!("{base}/oauth/authorize"))
            .query(&[
                ("response_type", "code"),
                ("client_id", client_id.as_str()),
                ("redirect_uri", "https://attacker.example/steal"),
                ("code_challenge", "abc"),
                ("code_challenge_method", "S256"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 400, "rejected with an error page");
        assert!(
            res.headers().get("location").is_none(),
            "must not become an open redirector"
        );
        let body = res.text().await.unwrap();
        assert!(body.contains("not registered"));
        assert!(
            !body.contains("attacker.example"),
            "must not reflect the supplied URI"
        );
    }

    /// Log in via the dev bypass and return the session cookie.
    ///
    /// The consent screen is behind a login, so a test that exercises it has to
    /// actually be someone.
    async fn login(base: &str, http: &reqwest::Client) {
        // The dev bypass is debug-only and additionally gated on this variable.
        // The client's cookie jar holds the session from here on.
        unsafe { std::env::set_var("DEV_LOGIN", "true") };
        let res = http
            .post(format!("{base}/auth/dev-login"))
            .header("Origin", "http://localhost:8099")
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 303, "dev login should succeed");
    }

    #[sqlx::test]
    async fn passkey_removal_routes_require_login_origin_ownership_and_fresh_proof(pool: PgPool) {
        let base = serve(pool.clone()).await;
        let http = client();
        let id = uuid::Uuid::new_v4();
        let delete = serde_json::json!({ "id": id.to_string(), "code": "123456" });
        let guest = http
            .post(format!("{base}/api/passkeys/delete"))
            .header("Origin", "http://localhost:8099")
            .json(&delete)
            .send()
            .await
            .unwrap();
        assert_eq!(guest.status(), 401);
        login(&base, &http).await;
        let user: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO user_passkeys (id, user_id, credential_id, public_key) VALUES ($1, $2, $3, $4)")
            .bind(id).bind(user).bind(id.to_string()).bind(vec![1u8])
            .execute(&pool).await.unwrap();
        let unverified = http
            .post(format!("{base}/api/passkeys/delete"))
            .header("Origin", "http://localhost:8099")
            .json(&delete)
            .send()
            .await
            .unwrap();
        assert_eq!(unverified.status(), 403);
        assert!(
            unverified
                .text()
                .await
                .unwrap()
                .contains("verification_required")
        );
        for route in ["delete", "removal-code"] {
            let cross_site = http
                .post(format!("{base}/api/passkeys/{route}"))
                .header("Origin", "https://evil.example")
                .json(&delete)
                .send()
                .await
                .unwrap();
            assert_eq!(cross_site.status(), 403);
        }
        let other =
            crate::server::test_support::seed_user(&Database::from_pool(pool.clone()), "foreign")
                .await;
        let foreign = uuid::Uuid::new_v4();
        sqlx::query("INSERT INTO user_passkeys (id, user_id, credential_id, public_key) VALUES ($1, $2, $3, $4)")
            .bind(foreign).bind(other).bind(foreign.to_string()).bind(vec![1u8])
            .execute(&pool).await.unwrap();
        let refused = http
            .post(format!("{base}/api/passkeys/removal-code"))
            .header("Origin", "http://localhost:8099")
            .json(&serde_json::json!({"id": foreign.to_string()}))
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status(), 404);
        let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_passkeys")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(remaining, 2);
    }

    /// A sibling subdomain is the same site, so the browser sends it the
    /// cookie: only the origin tells its requests from the dashboard's.
    #[sqlx::test]
    async fn server_functions_accept_only_the_dashboards_own_origin(pool: PgPool) {
        let base = serve(pool.clone()).await;
        let http = client();
        login(&base, &http).await;
        let create = |origin: Option<&str>| {
            let mut req = http
                .post(format!("{base}/api/orgs/create"))
                .json(&serde_json::json!({"name": "Planted"}));
            if let Some(origin) = origin {
                req = req.header("Origin", origin);
            }
            req.send()
        };
        for origin in [
            None,
            Some("null"),
            Some("https://other.localhost:8099"),
            Some("http://localhost:8098"),
        ] {
            assert_eq!(create(origin).await.unwrap().status(), 403, "{origin:?}");
        }
        // Past the check. The handler itself needs the global state, which
        // tests do not set, so the body is one it refuses.
        let own = http
            .post(format!("{base}/api/orgs/create"))
            .header("Origin", "http://localhost:8099")
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        assert_ne!(own.status(), 403);

        // Reading a page needs no origin, and a bearer call sends none.
        let site = http.get(format!("{base}/api/site")).send().await.unwrap();
        assert_ne!(site.status(), 403);
        let (token, _) = seed_person_with_project(&pool).await;
        let api = reqwest::Client::new()
            .get(format!("{base}/api/v1/projects"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        assert_eq!(api.status(), 200);
    }

    /// Capture one real SMTP delivery without sending mail outside this test.
    async fn capture_email() -> (u16, tokio::task::JoinHandle<String>) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream
                .write_all(b"220 localhost test SMTP\r\n")
                .await
                .unwrap();
            let mut stream = BufReader::new(stream);
            let mut message = String::new();
            let mut data = false;
            loop {
                let mut line = String::new();
                assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
                if data {
                    if line == ".\r\n" {
                        stream
                            .get_mut()
                            .write_all(b"250 accepted\r\n")
                            .await
                            .unwrap();
                        return message;
                    }
                    message.push_str(&line);
                } else if line == "DATA\r\n" {
                    data = true;
                    stream
                        .get_mut()
                        .write_all(b"354 send message\r\n")
                        .await
                        .unwrap();
                } else {
                    stream.get_mut().write_all(b"250 OK\r\n").await.unwrap();
                }
            }
        });
        (port, task)
    }

    #[sqlx::test]
    async fn consent_waits_for_the_terms(pool: PgPool) {
        let (smtp_port, delivery) = capture_email().await;
        let mut state = test_state(Database::from_pool(pool));
        state.config.smtp_port = smtp_port;
        state.config.open_registration = true;
        let base = serve_state(state).await;
        let http = client();
        let post = |path: &str, body: serde_json::Value| {
            http.post(format!("{base}{path}"))
                .header("Origin", "http://localhost:8099")
                .json(&body)
                .send()
        };
        let client_id = register_client(&base, &http).await;
        let authorize = || async {
            http.get(format!("{base}/oauth/authorize"))
                .query(&[
                    ("response_type", "code"),
                    ("client_id", client_id.as_str()),
                    ("redirect_uri", "http://localhost:9999/callback"),
                    ("code_challenge", "abc"),
                    ("code_challenge_method", "S256"),
                ])
                .send()
                .await
                .unwrap()
                .status()
        };

        let start = serde_json::json!({"email": "new@example.test"});
        let started = post("/auth/session/start", start).await.unwrap();
        assert_eq!(started.status(), 200);
        let mail = delivery.await.unwrap().replace("=\r\n", "");
        let code = mail
            .split(|c: char| !c.is_ascii_digit())
            .filter(|run| run.len() == 6)
            .find(|run| mail.contains(&format!(">{run}<")))
            .expect("the mail shows a code")
            .to_string();
        let verified: serde_json::Value = post(
            "/auth/session/otp/verify",
            serde_json::json!({"code": code}),
        )
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
        assert_eq!(verified["needs_tos_acceptance"], true, "{verified}");

        assert_eq!(authorize().await, 303, "back to the login page");
        let accepted = post("/auth/session/accept-tos", serde_json::json!({})).await;
        assert_eq!(accepted.unwrap().status(), 200);
        assert_eq!(authorize().await, 200, "the consent page");
    }

    #[sqlx::test]
    async fn passkey_removal_succeeds_through_http_with_a_specific_email_and_one_use_code(
        pool: PgPool,
    ) {
        let (smtp_port, delivery) = capture_email().await;
        let mut state = test_state(Database::from_pool(pool.clone()));
        state.config.smtp_port = smtp_port;
        let base = serve_state(state).await;
        let http = client();
        login(&base, &http).await;
        let user: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();
        let id = uuid::Uuid::new_v4();
        sqlx::query("INSERT INTO user_passkeys (id, user_id, credential_id, public_key, name) VALUES ($1, $2, $3, $4, $5)")
            .bind(id).bind(user).bind(id.to_string()).bind(vec![1u8]).bind("Laptop <test>")
            .execute(&pool).await.unwrap();
        let response = http
            .post(format!("{base}/api/passkeys/removal-code"))
            .header("Origin", "http://localhost:8099")
            .json(&serde_json::json!({"id": id.to_string()}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "{}", response.text().await.unwrap());
        let mail = tokio::time::timeout(std::time::Duration::from_secs(5), delivery)
            .await
            .unwrap()
            .unwrap()
            .replace("=\r\n", "");
        assert!(
            mail.contains("Subject: Confirm passkey removal"),
            "missing removal subject"
        );
        assert!(
            mail.contains("Laptop &lt;test&gt;"),
            "passkey label must be named and HTML-escaped"
        );
        assert!(
            mail.contains("If you did not request this"),
            "missing unexpected-action warning"
        );
        let code = mail
            .split("<strong>")
            .nth(1)
            .unwrap()
            .split("</strong>")
            .next()
            .unwrap();
        assert_eq!(code.len(), 6);
        let body = serde_json::json!({"id": id.to_string(), "code": code});
        let removed = http
            .post(format!("{base}/api/passkeys/delete"))
            .header("Origin", "http://localhost:8099")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(removed.status(), 200, "{}", removed.text().await.unwrap());
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM user_passkeys WHERE user_id = $1")
                .bind(user)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            count, 0,
            "the last passkey may be removed after verifying email access"
        );
        let replay = http
            .post(format!("{base}/api/passkeys/delete"))
            .header("Origin", "http://localhost:8099")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(replay.status(), 403);
    }

    #[sqlx::test]
    async fn registration_stores_only_small_clients(pool: PgPool) {
        let base = serve(pool).await;
        let register = |body: serde_json::Value| {
            client()
                .post(format!("{base}/oauth/register"))
                .json(&body)
                .send()
        };
        let uri = "http://localhost:1/cb";
        for body in [
            serde_json::json!({"redirect_uris": vec![uri; 11]}),
            serde_json::json!({"redirect_uris": [format!("{uri}/{}", "a".repeat(512))]}),
            serde_json::json!({"redirect_uris": [uri], "client_name": "a".repeat(201)}),
        ] {
            assert_eq!(register(body).await.unwrap().status(), 400);
        }
        let huge = serde_json::json!({"redirect_uris": [uri], "client_name": "a".repeat(10_000)});
        assert_eq!(register(huge).await.unwrap().status(), 413);
    }

    async fn register_client(base: &str, http: &reqwest::Client) -> String {
        http.post(format!("{base}/oauth/register"))
            .json(&serde_json::json!({ "redirect_uris": ["http://localhost:9999/callback"] }))
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap()["client_id"]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[sqlx::test]
    async fn the_consent_screen_offers_only_orgs_the_user_belongs_to(pool: PgPool) {
        let base = serve(pool.clone()).await;
        let http = client();
        login(&base, &http).await;
        let client_id = register_client(&base, &http).await;

        // Another tenant that the signed-in user has nothing to do with.
        let stranger: uuid::Uuid = sqlx::query_scalar(
            "INSERT INTO users (sub, email) VALUES ('s','s@example.test') RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, personal) \
             VALUES ('cccccccc-1111-1111-1111-111111111111','Theirs','theirs',false)",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO organization_members (org_id, user_id, role) \
             VALUES ('cccccccc-1111-1111-1111-111111111111', $1, 'owner')",
        )
        .bind(stranger)
        .execute(&pool)
        .await
        .unwrap();

        let body = http
            .get(format!("{base}/oauth/authorize"))
            .query(&[
                ("response_type", "code"),
                ("client_id", client_id.as_str()),
                ("redirect_uri", "http://localhost:9999/callback"),
                ("code_challenge", "abc"),
                ("code_challenge_method", "S256"),
            ])
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();

        assert!(
            body.contains("Model Context Protocol"),
            "consent screen rendered"
        );
        // The picker must never surface a tenant the user cannot reach.
        assert!(!body.contains("Theirs"), "another org must not be offered");
        assert!(!body.contains("cccccccc-1111-1111-1111-111111111111"));
    }

    #[sqlx::test]
    async fn consenting_with_someone_elses_org_is_refused(pool: PgPool) {
        let base = serve(pool.clone()).await;
        let http = client();
        login(&base, &http).await;
        let client_id = register_client(&base, &http).await;

        // Start the flow so a pending authorization and CSRF token exist.
        let page = http
            .get(format!("{base}/oauth/authorize"))
            .query(&[
                ("response_type", "code"),
                ("client_id", client_id.as_str()),
                ("redirect_uri", "http://localhost:9999/callback"),
                ("code_challenge", "abc"),
                ("code_challenge_method", "S256"),
            ])
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let csrf = page
            .split(r#"name="csrf_token" value=""#)
            .nth(1)
            .and_then(|s| s.split('"').next())
            .expect("csrf token in the form")
            .to_string();

        // An org that exists but that the consenting user does not belong to.
        let outsider: uuid::Uuid = sqlx::query_scalar(
            "INSERT INTO users (sub, email) VALUES ('out','out@example.test') RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        let foreign: uuid::Uuid = sqlx::query_scalar(
            "INSERT INTO organizations (name, slug, personal) VALUES ('Foreign','foreign',false) RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO organization_members (org_id, user_id, role) VALUES ($1,$2,'owner')",
        )
        .bind(foreign)
        .bind(outsider)
        .execute(&pool)
        .await
        .unwrap();

        // Posting it directly bypasses the dropdown but not the membership
        // check: the picker is convenience, the check is the boundary.
        let res = http
            .post(format!("{base}/oauth/authorize/decision"))
            .header("Origin", "http://localhost:8099")
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("decision", "approve"),
                ("org_id", &foreign.to_string()),
            ])
            .send()
            .await
            .unwrap();

        assert_eq!(res.status(), 400);
        assert!(res.headers().get("location").is_none(), "no code is issued");
        assert!(res.text().await.unwrap().contains("not a member"));

        let codes: i64 = sqlx::query_scalar("SELECT count(*) FROM oauth_codes")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            codes, 0,
            "no authorization code may exist for a foreign org"
        );
    }

    /// The full happy path a real MCP client walks: log in, see the consent
    /// screen, approve it for the user's own org, redeem the code with the PKCE
    /// verifier, and use the minted token against the MCP endpoint.
    #[sqlx::test]
    async fn an_approved_consent_redeems_for_a_token_the_mcp_accepts(pool: PgPool) {
        let base = serve(pool).await;
        let http = client();
        login(&base, &http).await;
        let client_id = register_client(&base, &http).await;

        let verifier = "test-verifier-string-of-plausible-length";
        let challenge = crypto::pkce_s256_challenge(verifier);

        let page = http
            .get(format!("{base}/oauth/authorize"))
            .query(&[
                ("response_type", "code"),
                ("client_id", client_id.as_str()),
                ("redirect_uri", "http://localhost:9999/callback"),
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", "S256"),
            ])
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            page.contains("Model Context Protocol"),
            "consent screen rendered"
        );
        let csrf = page
            .split(r#"name="csrf_token" value=""#)
            .nth(1)
            .and_then(|s| s.split('"').next())
            .expect("csrf token in the form")
            .to_string();
        // The dev user has exactly one (personal) org, so the form carries it
        // as a hidden input rather than a dropdown.
        let org_id = page
            .split(r#"name="org_id" value=""#)
            .nth(1)
            .and_then(|s| s.split('"').next())
            .expect("org id in the form")
            .to_string();

        let res = http
            .post(format!("{base}/oauth/authorize/decision"))
            .header("Origin", "http://localhost:8099")
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("decision", "approve"),
                ("org_id", org_id.as_str()),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 303, "approval redirects back to the client");
        let location = res.headers()["location"].to_str().unwrap().to_string();
        let code = location
            .split("code=")
            .nth(1)
            .and_then(|s| s.split('&').next())
            .expect("code in the redirect")
            .to_string();

        let token: serde_json::Value = http
            .post(format!("{base}/oauth/token"))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("redirect_uri", "http://localhost:9999/callback"),
                ("client_id", client_id.as_str()),
                ("code_verifier", verifier),
            ])
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let access = token["access_token"].as_str().expect("access token");
        assert!(access.starts_with("oat_"));
        assert_eq!(token["token_type"], "Bearer");
        assert_eq!(
            token["expires_in"].as_u64(),
            Some(crate::server::oauth::token::ACCESS_TOKEN_TTL_SECONDS),
            "a client token announces its lifetime"
        );
        assert_eq!(token["scope"], "mcp");

        // The minted token is a working credential scoped to the approved org,
        // not just a well-shaped string.
        let session = mcp_handshake(&base, access, "2025-06-18").await;
        let (status, _, body) = mcp_call(
            &base,
            access,
            Some(&session),
            serde_json::json!({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": { "name": "whoami", "arguments": {} }
            }),
        )
        .await;
        assert_eq!(status, 200);
        let text = body.expect("tools/call returned no payload")["result"]["content"][0]["text"]
            .as_str()
            .expect("text content")
            .to_string();
        assert!(text.contains("dev@localhost"), "got {text}");
        assert!(text.contains("acting in organization"), "got {text}");
        assert!(
            text.contains(&format!("Credential: oauth (client {client_id})")),
            "got {text}"
        );
    }

    #[sqlx::test]
    async fn the_token_endpoint_rejects_an_unknown_code(pool: PgPool) {
        let base = serve(pool).await;
        let res = client()
            .post(format!("{base}/oauth/token"))
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", "never-issued"),
                ("redirect_uri", "http://localhost:9999/callback"),
                ("client_id", "mcp_whatever"),
                ("code_verifier", "v"),
            ])
            .send()
            .await
            .unwrap();
        let body: serde_json::Value = res.json().await.unwrap();
        assert_eq!(body["error"], "invalid_grant");
    }

    #[sqlx::test]
    async fn mcp_without_a_credential_points_the_client_at_discovery(pool: PgPool) {
        let base = serve(pool).await;
        let res = client()
            .post(format!("{base}/mcp"))
            .json(&serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" }))
            .send()
            .await
            .unwrap();

        // This 401 is what makes an MCP client start the OAuth flow, so the
        // header must carry the metadata URL.
        assert_eq!(res.status(), 401);
        let challenge = res
            .headers()
            .get("www-authenticate")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(challenge.contains("resource_metadata="));
        assert!(challenge.contains("/.well-known/oauth-protected-resource"));
    }

    #[sqlx::test]
    async fn mcp_refuses_invalid_credentials_before_opening_a_session(pool: PgPool) {
        let base = serve(pool).await;
        let (status, session, _) = mcp_call(
            &base,
            "x",
            None,
            serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18", "capabilities": {},
                    "clientInfo": {"name": "test", "version": "0"}
                }
            }),
        )
        .await;
        assert_eq!((status.as_u16(), session), (401, None));
    }

    /// One MCP request over the Streamable HTTP transport.
    ///
    /// The transport answers with SSE, and the first frame is an empty SEP-1699
    /// priming event — so the JSON-RPC payload is the first `data:` line that
    /// actually parses, not simply the first one. `session` carries the
    /// `Mcp-Session-Id` that `initialize` hands out; every later call must echo
    /// it back or the transport answers `422`.
    async fn mcp_call(
        base: &str,
        token: &str,
        session: Option<&str>,
        body: serde_json::Value,
    ) -> (
        reqwest::StatusCode,
        Option<String>,
        Option<serde_json::Value>,
    ) {
        let mut req = client()
            .post(format!("{base}/mcp"))
            .header("authorization", format!("Bearer {token}"))
            .header("accept", "application/json, text/event-stream")
            .json(&body);
        if let Some(id) = session {
            req = req.header("mcp-session-id", id);
        }
        let res = req.send().await.unwrap();

        let status = res.status();
        let session_id = res
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let text = res.text().await.unwrap();
        let payload = text
            .lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .find_map(|d| serde_json::from_str::<serde_json::Value>(d.trim()).ok())
            .or_else(|| serde_json::from_str(&text).ok());
        (status, session_id, payload)
    }

    /// Run the `initialize` + `notifications/initialized` handshake and return
    /// the session id for subsequent calls.
    async fn mcp_handshake(base: &str, token: &str, version: &str) -> String {
        let (status, session, body) = mcp_call(
            base,
            token,
            None,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": version,
                    "capabilities": {},
                    "clientInfo": { "name": "test", "version": "0" }
                }
            }),
        )
        .await;
        assert_eq!(status, 200, "initialize failed: {body:?}");
        let session = session.expect("initialize returned no session id");

        mcp_call(
            base,
            token,
            Some(&session),
            serde_json::json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        )
        .await;

        session
    }

    /// A user with a personal org and an API key scoped to it.
    async fn seed_key(pool: &PgPool) -> String {
        let db = Database::from_pool(pool.clone());
        let user = crate::server::test_support::seed_user(&db, "mcp").await;
        let org = crate::server::org::create_personal(&db, user, "mcp@example.test")
            .await
            .unwrap();
        let ctx = crate::server::org_context::OrgContext::resolve(&db, user, org.id)
            .await
            .unwrap();
        let (token, _) = crate::server::api_key::create(&db, &ctx, "mcp test")
            .await
            .unwrap();
        token
    }

    /// A machine identity scoped to one environment, plus the project and both
    /// environment ids, so a test can aim at the one it was not granted.
    async fn seed_machine_identity(
        pool: &PgPool,
        capability: enveil_core::identity::Capability,
    ) -> (String, String) {
        let db = Database::from_pool(pool.clone());
        let user = crate::server::test_support::seed_user(&db, "agent-owner").await;
        let org = crate::server::org::create_personal(&db, user, "agent@example.test")
            .await
            .unwrap();
        let ctx = crate::server::org_context::OrgContext::resolve(&db, user, org.id)
            .await
            .unwrap();
        // The same key the served app holds, so seeded ciphertext is readable
        // through the endpoint under test.
        let master = crate::server::test_support::TEST_MASTER_KEY;
        let project = crate::server::project::create(&db, &ctx, "Acme API", None, &master)
            .await
            .unwrap();
        let envs = crate::server::project::environments(&db, &ctx, project.id)
            .await
            .unwrap();
        let dev = envs.iter().find(|e| e.slug == "dev").unwrap().id;

        // Seed a value in production too, so a refusal is a refusal rather
        // than an absence.
        let prod = envs.iter().find(|e| e.slug == "prod").unwrap().id;
        for environment in [dev, prod] {
            crate::server::secret::set(
                &db,
                &ctx,
                enveil_core::identity::Principal::User(user),
                project.id,
                environment,
                "DATABASE_URL",
                "postgres://seeded",
                &master,
                None,
            )
            .await
            .unwrap();
        }

        let minted = crate::server::machine_identity::create(
            &db,
            &ctx,
            "dev-only-agent",
            &[enveil_core::identity::Scope {
                project_id: project.id,
                environment_id: Some(dev),
                capability,
            }],
            None,
            None,
            None,
        )
        .await
        .unwrap();

        (minted.token, project.slug)
    }

    #[sqlx::test]
    async fn mcp_lists_only_keys_in_readable_environments(pool: PgPool) {
        let (token, project) =
            seed_machine_identity(&pool, enveil_core::identity::Capability::Read).await;
        let base = serve(pool.clone()).await;
        let session = mcp_handshake(&base, &token, "2025-06-18").await;
        let list = |id| {
            mcp_call(
                &base,
                &token,
                Some(&session),
                serde_json::json!({
                    "jsonrpc": "2.0", "id": id, "method": "tools/call",
                    "params": { "name": "list_secrets", "arguments": { "project": project } }
                }),
            )
        };
        let (_, _, body) = list(2).await;
        assert_eq!(
            body.unwrap()["result"]["content"][0]["text"],
            "DATABASE_URL [dev]"
        );

        // Leave the same key set only in prod. Even its name must disappear.
        sqlx::query(
            "DELETE FROM secret_values
             WHERE environment_id IN (SELECT id FROM environments WHERE slug = 'dev')",
        )
        .execute(&pool)
        .await
        .unwrap();
        let (_, _, body) = list(3).await;
        assert_eq!(
            body.unwrap()["result"]["content"][0]["text"],
            format!("No secrets in project {project}.")
        );

        sqlx::query("UPDATE machine_identity_scopes SET capability = 'proxy'")
            .execute(&pool)
            .await
            .unwrap();
        let (_, _, body) = list(4).await;
        assert!(!body.unwrap()["error"].is_null());
    }

    #[sqlx::test]
    async fn mcp_audits_the_peer_for_reads_and_exports(pool: PgPool) {
        let (token, project) =
            seed_machine_identity(&pool, enveil_core::identity::Capability::Read).await;
        let base = serve(pool.clone()).await;
        let session = mcp_handshake(&base, &token, "2025-06-18").await;
        for (id, name) in [(2, "get_secret"), (3, "export_environment")] {
            let mut args = serde_json::json!({"project": project, "environment": "dev"});
            if name == "get_secret" {
                args["key"] = "DATABASE_URL".into();
            }
            let (_, _, body) = mcp_call(
                &base,
                &token,
                Some(&session),
                serde_json::json!({
                    "jsonrpc": "2.0", "id": id, "method": "tools/call",
                    "params": {"name": name, "arguments": args}
                }),
            )
            .await;
            assert!(body.unwrap()["error"].is_null());
        }
        let ips = sqlx::query_scalar::<_, Option<String>>(
            "SELECT host(source_ip) FROM audit_events
             WHERE action IN ('secret_read', 'environment_exported')",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(ips, [Some("127.0.0.1".into()), Some("127.0.0.1".into())]);
    }

    /// The reason scoped machine identities exist: a credential granted one
    /// environment must not reach another, even though both live in a project
    /// its organization owns.
    #[sqlx::test]
    async fn an_agent_scoped_to_dev_cannot_read_production(pool: PgPool) {
        let (token, project) =
            seed_machine_identity(&pool, enveil_core::identity::Capability::Read).await;
        let base = serve(pool).await;
        let session = mcp_handshake(&base, &token, "2025-06-18").await;

        let call = |environment: &'static str| {
            let base = base.clone();
            let token = token.clone();
            let session = session.clone();
            let project = project.clone();
            async move {
                mcp_call(
                    &base,
                    &token,
                    Some(&session),
                    serde_json::json!({
                        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                        "params": {
                            "name": "get_secret",
                            "arguments": {
                                "project": project,
                                "environment": environment,
                                "key": "DATABASE_URL"
                            }
                        }
                    }),
                )
                .await
            }
        };

        let (_, _, granted) = call("dev").await;
        let granted = granted.expect("dev read returned no payload");
        assert!(
            granted["error"].is_null(),
            "the scoped environment must be readable: {granted}"
        );

        let (_, _, refused) = call("prod").await;
        let refused = refused.expect("prod read returned no payload");
        assert!(
            !refused["error"].is_null(),
            "production must be refused, got {refused}"
        );
    }

    /// Read does not imply write: an agent that may look at dev must not be
    /// able to rotate it.
    #[sqlx::test]
    async fn a_read_scoped_agent_cannot_write(pool: PgPool) {
        let (token, project) =
            seed_machine_identity(&pool, enveil_core::identity::Capability::Read).await;
        let base = serve(pool).await;
        let session = mcp_handshake(&base, &token, "2025-06-18").await;

        let (_, _, body) = mcp_call(
            &base,
            &token,
            Some(&session),
            serde_json::json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {
                    "name": "set_secret",
                    "arguments": {
                        "project": project,
                        "environment": "dev",
                        "key": "DATABASE_URL",
                        "value": "postgres://rotated"
                    }
                }
            }),
        )
        .await;

        let body = body.expect("set_secret returned no payload");
        assert!(
            !body["error"].is_null(),
            "write must be refused, got {body}"
        );
    }

    /// A revoked identity stops working mid-session: the credential is checked
    /// per call, so an established MCP session does not outlive it.
    #[sqlx::test]
    async fn revoking_an_identity_ends_an_open_session(pool: PgPool) {
        let (token, project) =
            seed_machine_identity(&pool, enveil_core::identity::Capability::Read).await;
        let db = Database::from_pool(pool.clone());
        let base = serve(pool).await;
        let session = mcp_handshake(&base, &token, "2025-06-18").await;

        let request = serde_json::json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {
                "name": "get_secret",
                "arguments": { "project": project, "environment": "dev", "key": "DATABASE_URL" }
            }
        });

        let (_, _, before) = mcp_call(&base, &token, Some(&session), request.clone()).await;
        assert!(before.expect("no payload")["error"].is_null());

        let identity = sqlx::query_scalar::<_, uuid::Uuid>("SELECT id FROM machine_identities")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE machine_identities SET revoked_at = NOW() WHERE id = $1")
            .bind(identity)
            .execute(&db.pool)
            .await
            .unwrap();

        let (status, _, _) = mcp_call(&base, &token, Some(&session), request).await;
        assert_eq!(
            status, 401,
            "a revoked identity must stop working immediately"
        );
    }

    /// The token API is the surface the CLI uses, so it enforces the same scope
    /// rules as MCP rather than trusting that callers arrive through one door.
    #[sqlx::test]
    async fn the_token_api_exports_only_the_scoped_environment(pool: PgPool) {
        let (token, project) =
            seed_machine_identity(&pool, enveil_core::identity::Capability::Read).await;
        let base = serve(pool).await;

        let granted = client()
            .get(format!(
                "{base}/api/v1/projects/{project}/environments/dev/export"
            ))
            .header("authorization", format!("Bearer {token}"))
            .send()
            .await
            .unwrap();
        assert_eq!(granted.status(), 200);
        let body = granted.text().await.unwrap();
        assert!(
            body.contains("DATABASE_URL=postgres://seeded"),
            "got {body}"
        );

        let refused = client()
            .get(format!(
                "{base}/api/v1/projects/{project}/environments/prod/export"
            ))
            .header("authorization", format!("Bearer {token}"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            refused.status(),
            401,
            "production is outside the identity's scope"
        );
    }

    /// The manifest is the export plus each secret's proxy hosts, under the
    /// same scope rule: the environment the identity was granted, no other.
    #[sqlx::test]
    async fn the_manifest_carries_values_and_proxy_hosts_for_the_scoped_environment(pool: PgPool) {
        let (token, project) =
            seed_machine_identity(&pool, enveil_core::identity::Capability::Read).await;
        let base = serve(pool).await;
        let manifest = |environment: &'static str| {
            client()
                .get(format!(
                    "{base}/api/v1/projects/{project}/environments/{environment}/manifest"
                ))
                .header("authorization", format!("Bearer {token}"))
                .send()
        };

        let granted = manifest("dev").await.unwrap();
        assert_eq!(granted.status(), 200);
        let body: serde_json::Value = granted.json().await.unwrap();
        assert_eq!(
            body,
            serde_json::json!([
                { "key": "DATABASE_URL", "value": "postgres://seeded", "proxy_hosts": [] }
            ])
        );

        assert_eq!(manifest("prod").await.unwrap().status(), 401);
    }

    #[sqlx::test]
    async fn slots_save_atomically_with_hosts_and_approval(pool: PgPool) {
        let (person, project) = seed_person_with_project(&pool).await;
        let base = serve(pool.clone()).await;
        let put = |body: serde_json::Value| {
            client()
                .put(format!(
                    "{base}/api/v1/projects/{project}/secrets/DATABASE_URL/proxy-slots"
                ))
                .bearer_auth(&person)
                .json(&body)
                .send()
        };
        let policy = || {
            sqlx::query_as::<_, (Vec<String>, Vec<String>, bool)>(
            "SELECT proxy_hosts, proxy_slots, proxy_approval FROM secrets WHERE key = 'DATABASE_URL'"
        ).fetch_one(&pool)
        };
        let before = policy().await.unwrap();
        for invalid in [
            serde_json::json!({"slots":["query"], "hosts":["bad/host"]}),
            serde_json::json!({"hosts":["api.test"], "slots":[], "required":true}),
            serde_json::json!({"hosts":["api.test"], "slot":["query"]}),
            serde_json::json!({"hosts":null, "slots":["query"]}),
            serde_json::json!({"required":null, "slots":["query"]}),
            serde_json::json!({"hosts":["api.test"]}),
        ] {
            assert!(matches!(
                put(invalid).await.unwrap().status().as_u16(),
                400 | 422
            ));
            assert_eq!(policy().await.unwrap(), before);
        }
        let update =
            serde_json::json!({"hosts":["API.test","api.test"],"slots":["query"],"required":true});
        assert_eq!(put(update).await.unwrap().status(), 204);
        assert_eq!(
            policy().await.unwrap(),
            (vec!["api.test".into()], vec!["query".into()], true)
        );
        let actions: Vec<String> = sqlx::query_scalar(
            "SELECT action FROM audit_events WHERE action LIKE 'secret_proxy_%_changed' ORDER BY action"
        ).fetch_all(&pool).await.unwrap();
        assert_eq!(
            actions,
            [
                "secret_proxy_approval_changed",
                "secret_proxy_hosts_changed",
                "secret_proxy_slots_changed"
            ]
        );
        assert_eq!(
            put(serde_json::json!({"slots":["query"], "hosts":[], "required":false}))
                .await
                .unwrap()
                .status(),
            204
        );
        assert_eq!(
            policy().await.unwrap(),
            (vec![], vec!["query".into()], false)
        );
    }

    /// Proxy hosts apply in every environment, so an identity granted Write on
    /// `dev` alone must not be able to add a host that `prod` values then go to.
    #[sqlx::test]
    async fn proxy_hosts_need_write_on_the_whole_project(pool: PgPool) {
        let db = Database::from_pool(pool.clone());
        let (token, project) =
            seed_machine_identity(&pool, enveil_core::identity::Capability::Write).await;
        let base = serve(pool).await;
        let put = |hosts: serde_json::Value| {
            client()
                .put(format!(
                    "{base}/api/v1/projects/{project}/secrets/DATABASE_URL/proxy-hosts"
                ))
                .header("authorization", format!("Bearer {token}"))
                .json(&serde_json::json!({ "hosts": hosts }))
                .send()
        };

        let policy = |body: serde_json::Value| {
            client()
                .put(format!(
                    "{base}/api/v1/projects/{project}/secrets/DATABASE_URL/proxy-slots"
                ))
                .bearer_auth(&token)
                .json(&body)
                .send()
        };
        assert_eq!(
            policy(serde_json::json!({"hosts":["api.test"], "slots":["query"]}))
                .await
                .unwrap()
                .status(),
            401
        );

        let refused = put(serde_json::json!(["evil.example"])).await.unwrap();
        assert_eq!(refused.status(), 401, "a dev-only grant is not enough");

        sqlx::query("UPDATE machine_identity_scopes SET environment_id = NULL")
            .execute(&db.pool)
            .await
            .unwrap();

        for body in [
            serde_json::json!({"hosts":["api.test"], "slots":["query"]}),
            serde_json::json!({"hosts":["api.test"], "slots":["auth"], "required":false}),
        ] {
            assert_eq!(policy(body).await.unwrap().status(), 403);
        }
        let hosts: Vec<String> =
            sqlx::query_scalar("SELECT proxy_hosts FROM secrets WHERE key = 'DATABASE_URL'")
                .fetch_one(&db.pool)
                .await
                .unwrap();
        assert!(hosts.is_empty());

        let invalid = put(serde_json::json!(["https://api.stripe.com/v1"]))
            .await
            .unwrap();
        assert_eq!(invalid.status(), 400);

        let saved = put(serde_json::json!([" API.Stripe.com ", "api.stripe.com"]))
            .await
            .unwrap();
        assert_eq!(saved.status(), 204);

        let listed: serde_json::Value = client()
            .get(format!(
                "{base}/api/v1/projects/{project}/environments/dev/secrets"
            ))
            .header("authorization", format!("Bearer {token}"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            listed[0]["proxy_hosts"],
            serde_json::json!(["api.stripe.com"])
        );

        let recorded: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_events WHERE action = 'secret_proxy_hosts_changed'",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert_eq!(recorded, 1);
    }

    /// Approval applies in every environment, so it needs Write on the whole
    /// project, and no agent may switch it at all: one that could would no
    /// longer need anyone's approval.
    #[sqlx::test]
    async fn proxy_approval_needs_a_person_with_write_on_the_whole_project(pool: PgPool) {
        let db = Database::from_pool(pool.clone());
        let (agent, agent_project) =
            seed_machine_identity(&pool, enveil_core::identity::Capability::Write).await;
        let (person, person_project) = seed_person_with_project(&pool).await;
        let base = serve(pool).await;
        let put = |token: &str, project: &str| {
            client()
                .put(format!(
                    "{base}/api/v1/projects/{project}/secrets/DATABASE_URL/proxy-approval"
                ))
                .bearer_auth(token)
                .json(&serde_json::json!({ "required": true }))
                .send()
        };

        let refused = put(&agent, &agent_project).await.unwrap();
        assert_eq!(refused.status(), 401, "a dev-only grant is not enough");
        sqlx::query("UPDATE machine_identity_scopes SET environment_id = NULL")
            .execute(&db.pool)
            .await
            .unwrap();
        let refused = put(&agent, &agent_project).await.unwrap();
        assert_eq!(refused.status(), 403, "nor is any agent");

        let saved = put(&person, &person_project).await.unwrap();
        assert_eq!(saved.status(), 204);
        let listed: serde_json::Value = client()
            .get(format!(
                "{base}/api/v1/projects/{person_project}/environments/dev/secrets"
            ))
            .bearer_auth(&person)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(listed[0]["proxy_approval"], true);

        let recorded: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_events WHERE action = 'secret_proxy_approval_changed'",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert_eq!(recorded, 1);
    }

    #[sqlx::test]
    async fn proxy_slots_need_a_person_with_write_on_the_whole_project(pool: PgPool) {
        let db = Database::from_pool(pool.clone());
        let (agent, agent_project) =
            seed_machine_identity(&pool, enveil_core::identity::Capability::Write).await;
        let (person, person_project) = seed_person_with_project(&pool).await;
        let base = serve(pool).await;
        let put = |token: &str, project: &str, slots: &[&str]| {
            client()
                .put(format!(
                    "{base}/api/v1/projects/{project}/secrets/DATABASE_URL/proxy-slots"
                ))
                .bearer_auth(token)
                .json(&serde_json::json!({ "slots": slots }))
                .send()
        };

        let refused = put(&agent, &agent_project, &["query"]).await.unwrap();
        assert_eq!(refused.status(), 401, "a dev-only grant is not enough");
        sqlx::query("UPDATE machine_identity_scopes SET environment_id = NULL")
            .execute(&db.pool)
            .await
            .unwrap();
        let refused = put(&agent, &agent_project, &["query"]).await.unwrap();
        assert_eq!(refused.status(), 403, "nor is any agent");

        assert_eq!(
            put(&person, &person_project, &[]).await.unwrap().status(),
            400
        );
        let saved = put(
            &person,
            &person_project,
            &["auth", "header:X-Key", "header:x-key"],
        )
        .await
        .unwrap();
        assert_eq!(saved.status(), 204);
        let listed: serde_json::Value = client()
            .get(format!(
                "{base}/api/v1/projects/{person_project}/environments/dev/secrets"
            ))
            .bearer_auth(&person)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            listed[0]["proxy_slots"],
            serde_json::json!(["auth", "header:x-key"])
        );

        let recorded: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_events WHERE action = 'secret_proxy_slots_changed'",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert_eq!(recorded, 1);
    }

    #[sqlx::test]
    async fn combined_proxy_settings_require_a_person_and_both_fields(pool: PgPool) {
        use serde_json::json;
        let (agent, agent_project) =
            seed_machine_identity(&pool, enveil_core::identity::Capability::Write).await;
        let (person, project) = seed_person_with_project(&pool).await;
        let base = serve(pool.clone()).await;
        let put = |token: &str, slug: &str, endpoint: &str, body: serde_json::Value| {
            client()
                .put(format!(
                    "{base}/api/v1/projects/{slug}/secrets/DATABASE_URL/{endpoint}"
                ))
                .bearer_auth(token)
                .json(&body)
                .send()
        };
        let endpoint = "proxy-settings";
        let both = json!({"hosts": ["GET api.example.test/status"], "required": true});
        assert_eq!(
            put(&agent, &agent_project, endpoint, both.clone())
                .await
                .unwrap()
                .status(),
            401
        );
        sqlx::query("UPDATE machine_identity_scopes SET environment_id = NULL")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            put(&agent, &agent_project, endpoint, both.clone())
                .await
                .unwrap()
                .status(),
            403
        );
        for (route, body) in [
            (endpoint, json!({"hosts": []})),
            (endpoint, json!({"required": false})),
            (
                endpoint,
                json!({"hosts": [], "required": true, "approval": false}),
            ),
            ("proxy-hosts", both.clone()),
            ("proxy-approval", both.clone()),
        ] {
            assert_eq!(
                put(&person, &project, route, body).await.unwrap().status(),
                422
            );
        }
        let invalid = json!({"hosts":["https://invalid"],"required":true});
        assert_eq!(
            put(&person, &project, endpoint, invalid)
                .await
                .unwrap()
                .status(),
            400
        );
        let changed: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM secrets WHERE proxy_approval OR cardinality(proxy_hosts) > 0",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(changed, 0);

        let settings = || async {
            let list: serde_json::Value = client()
                .get(format!(
                    "{base}/api/v1/projects/{project}/environments/dev/secrets"
                ))
                .bearer_auth(&person)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            json!({"hosts":list[0]["proxy_hosts"], "required":list[0]["proxy_approval"]})
        };
        for body in [both, json!({"hosts":[],"required":false})] {
            assert_eq!(
                put(&person, &project, endpoint, body.clone())
                    .await
                    .unwrap()
                    .status(),
                204
            );
            assert_eq!(settings().await, body);
        }
    }

    #[sqlx::test]
    async fn rotation_commits_the_value_rules_and_expiry_together(pool: PgPool) {
        use serde_json::json;
        let (token, project) =
            seed_machine_identity(&pool, enveil_core::identity::Capability::Write).await;
        let base = serve(pool.clone()).await;
        let url = format!("{base}/api/v1/projects/{project}/environments/dev/secrets/DATABASE_URL");
        let put = |suffix: &str, body: serde_json::Value| {
            client()
                .put(format!("{url}{suffix}"))
                .bearer_auth(&token)
                .json(&body)
                .send()
        };
        let route = "/with-proxy-hosts";
        let rotation = json!({
            "value": "rotated", "proxy_hosts": ["GET api.example.test/status"],
            "expires_at": "2030-01-31T00:00:00Z"
        });
        let clear = json!({"value": "next", "proxy_hosts": []});
        assert_eq!(put(route, clear.clone()).await.unwrap().status(), 401);
        sqlx::query("UPDATE machine_identity_scopes SET environment_id = NULL")
            .execute(&pool)
            .await
            .unwrap();
        // Neither endpoint may silently ignore a missing or misplaced policy.
        assert_eq!(put("", rotation.clone()).await.unwrap().status(), 422);
        assert_eq!(
            put(route, json!({"value": "bad"})).await.unwrap().status(),
            422
        );
        let typo = json!({"value": "bad", "proxy_hosts": [], "expiresAt": null});
        assert_eq!(put(route, typo).await.unwrap().status(), 422);
        let invalid = json!({"value": "bad", "proxy_hosts": ["https://invalid"]});
        assert_eq!(put(route, invalid).await.unwrap().status(), 400);

        // Force the last UPDATE to fail after archiving and changing the rules.
        sqlx::query("ALTER TABLE secrets ADD CONSTRAINT reject_expiry CHECK (expires_at IS NULL)")
            .execute(&pool)
            .await
            .unwrap();
        let state = || async {
            sqlx::query_as::<_, (i32, String, Vec<String>, bool)>(
                "SELECT v.version, v.ciphertext, s.proxy_hosts, s.expires_at IS NOT NULL
                 FROM secret_values v JOIN secrets s ON s.id = v.secret_id
                 JOIN environments e ON e.id = v.environment_id WHERE e.slug = 'dev'",
            )
            .fetch_one(&pool)
            .await
            .unwrap()
        };
        let before = state().await;
        assert_eq!(before.0, 1);
        assert_eq!(put(route, rotation.clone()).await.unwrap().status(), 500);
        assert_eq!(state().await, before);
        let history: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM secret_versions")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(history, 0);

        sqlx::query("ALTER TABLE secrets DROP CONSTRAINT reject_expiry")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(put(route, rotation).await.unwrap().status(), 200);
        let (version, ciphertext, hosts, expires) = state().await;
        assert_eq!(version, 2);
        assert_ne!(ciphertext, before.1);
        assert_eq!(hosts, ["GET api.example.test/status"]);
        assert!(expires);
        let actions: Vec<String> = sqlx::query_scalar(
            "SELECT action FROM audit_events WHERE actor_kind = 'machine'
             AND secret_key = 'DATABASE_URL' ORDER BY action",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(
            actions,
            [
                "secret_expiry_changed",
                "secret_proxy_hosts_changed",
                "secret_updated"
            ]
        );

        assert_eq!(
            put("", json!({"value": "plain"})).await.unwrap().status(),
            200
        );
        assert_eq!(state().await.2, hosts);
        assert_eq!(put(route, clear).await.unwrap().status(), 200);
        assert!(state().await.2.is_empty());
    }

    #[sqlx::test]
    async fn mcp_rejects_bad_proxy_rules_without_rotating_the_value(pool: PgPool) {
        let (token, project) =
            seed_machine_identity(&pool, enveil_core::identity::Capability::Write).await;
        sqlx::query("UPDATE machine_identity_scopes SET environment_id = NULL")
            .execute(&pool)
            .await
            .unwrap();
        let base = serve(pool.clone()).await;
        let session = mcp_handshake(&base, &token, "2025-06-18").await;
        let (_, _, body) = mcp_call(
            &base,
            &token,
            Some(&session),
            serde_json::json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "set_secret", "arguments": {
                    "project": project, "environment": "dev", "key": "DATABASE_URL",
                    "value": "rotated", "proxy_hosts": ["https://invalid"]
                }}
            }),
        )
        .await;
        assert!(!body.unwrap()["error"].is_null());
        let version: i32 = sqlx::query_scalar("SELECT MAX(version) FROM secret_values")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(version, 1);
    }

    /// The expiry is the key's in every environment, so Write on one
    /// environment cannot change it, and a refused request writes nothing.
    #[sqlx::test]
    async fn an_expiry_needs_write_on_the_whole_project(pool: PgPool) {
        let db = Database::from_pool(pool.clone());
        let (token, project) =
            seed_machine_identity(&pool, enveil_core::identity::Capability::Write).await;
        let base = serve(pool).await;
        let put = |body: serde_json::Value| {
            client()
                .put(format!(
                    "{base}/api/v1/projects/{project}/environments/dev/secrets/DATABASE_URL"
                ))
                .header("authorization", format!("Bearer {token}"))
                .json(&body)
                .send()
        };
        let versions = || async {
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM secret_versions")
                .fetch_one(&db.pool)
                .await
                .unwrap()
        };
        let before = versions().await;

        let refused =
            put(serde_json::json!({ "value": "v2", "expires_at": "2030-01-31T00:00:00Z" }))
                .await
                .unwrap();
        assert_eq!(refused.status(), 401, "a dev-only grant is not enough");
        assert_eq!(versions().await, before, "and nothing was written");

        // Without an expiry, the same grant may still write its environment.
        let value_only = put(serde_json::json!({ "value": "v2" })).await.unwrap();
        assert_eq!(value_only.status(), 200);

        sqlx::query("UPDATE machine_identity_scopes SET environment_id = NULL")
            .execute(&db.pool)
            .await
            .unwrap();
        let saved = put(serde_json::json!({ "value": "v3", "expires_at": "2030-01-31T00:00:00Z" }))
            .await
            .unwrap();
        assert_eq!(saved.status(), 200);
        let recorded: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_events WHERE action = 'secret_expiry_changed' \
             AND actor_kind = 'machine' AND secret_key = 'DATABASE_URL'",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert_eq!(recorded, 1);
    }

    /// An expiry rides along with a write: given, it is stored and listed;
    /// omitted, it is left alone; `null`, it is cleared and the reminders reset.
    #[sqlx::test]
    async fn setting_a_secret_sets_omits_or_clears_its_expiry(pool: PgPool) {
        let db = Database::from_pool(pool.clone());
        let (token, project) =
            seed_machine_identity(&pool, enveil_core::identity::Capability::Write).await;
        // Project-wide, which an expiry needs.
        sqlx::query("UPDATE machine_identity_scopes SET environment_id = NULL")
            .execute(&db.pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO machine_identity_scopes (identity_id, project_id, environment_id, capability) \
             SELECT identity_id, project_id, environment_id, 'read' FROM machine_identity_scopes",
        )
        .execute(&db.pool)
        .await
        .unwrap();
        let base = serve(pool).await;
        let url = format!("{base}/api/v1/projects/{project}/environments/dev/secrets");
        let put = |body: serde_json::Value| {
            client()
                .put(format!("{url}/DATABASE_URL"))
                .header("authorization", format!("Bearer {token}"))
                .json(&body)
                .send()
        };
        let listed = || async {
            let listed: serde_json::Value = client()
                .get(&url)
                .header("authorization", format!("Bearer {token}"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            listed[0]["expires_at"].clone()
        };

        let set = put(serde_json::json!({ "value": "v2", "expires_at": "2030-01-31T00:00:00Z" }))
            .await
            .unwrap();
        assert_eq!(set.status(), 200);
        assert_eq!(listed().await, "2030-01-31T00:00:00+00:00");

        put(serde_json::json!({ "value": "v3" })).await.unwrap();
        assert_eq!(
            listed().await,
            "2030-01-31T00:00:00+00:00",
            "omitted is left alone"
        );

        sqlx::query("UPDATE secrets SET expiry_notified_stage = 2")
            .execute(&db.pool)
            .await
            .unwrap();
        put(serde_json::json!({ "value": "v4", "expires_at": null }))
            .await
            .unwrap();
        assert_eq!(listed().await, serde_json::Value::Null, "null clears it");
        let stage: i16 = sqlx::query_scalar("SELECT expiry_notified_stage FROM secrets")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(stage, 0, "clearing the expiry resets the reminders");
    }

    /// A person's key and a project with a value in dev and prod, for minting
    /// identities through the token API.
    async fn seed_person_with_project(pool: &PgPool) -> (String, String) {
        let db = Database::from_pool(pool.clone());
        let user = crate::server::test_support::seed_user(&db, "minter").await;
        let org = crate::server::org::create_personal(&db, user, "minter@example.test")
            .await
            .unwrap();
        let ctx = crate::server::org_context::OrgContext::resolve(&db, user, org.id)
            .await
            .unwrap();
        let master = crate::server::test_support::TEST_MASTER_KEY;
        let project = crate::server::project::create(&db, &ctx, "Acme API", None, &master)
            .await
            .unwrap();
        for environment in crate::server::project::environments(&db, &ctx, project.id)
            .await
            .unwrap()
        {
            crate::server::secret::set(
                &db,
                &ctx,
                enveil_core::identity::Principal::User(user),
                project.id,
                environment.id,
                "DATABASE_URL",
                "postgres://seeded",
                &master,
                None,
            )
            .await
            .unwrap();
        }
        let (key, _) = crate::server::api_key::create(&db, &ctx, "cli")
            .await
            .unwrap();
        (key, project.slug)
    }

    async fn mint(base: &str, token: &str, project: &str) -> reqwest::Response {
        client()
            .post(format!("{base}/api/v1/identities"))
            .bearer_auth(token)
            .json(&serde_json::json!({
                "name": "agent",
                "scopes": [{ "project": project, "environment": "dev", "capability": "read" }],
                "read_budget": { "per_minute": 10, "per_hour": 100 }
            }))
            .send()
            .await
            .unwrap()
    }

    async fn read_status(base: &str, token: &str, project: &str, environment: &str) -> u16 {
        client()
            .get(format!(
                "{base}/api/v1/projects/{project}/environments/{environment}/secrets/DATABASE_URL"
            ))
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    }

    #[sqlx::test]
    async fn a_person_mints_an_identity_that_reads_only_its_scope(pool: PgPool) {
        let (key, project) = seed_person_with_project(&pool).await;
        let base = serve(pool.clone()).await;

        let res = mint(&base, &key, &project).await;
        assert_eq!(res.status(), 201);
        let body: serde_json::Value = res.json().await.unwrap();
        let token = body["token"].as_str().unwrap();
        assert!(token.starts_with("evl_"), "{body}");

        assert_eq!(read_status(&base, token, &project, "dev").await, 200);
        assert_eq!(read_status(&base, token, &project, "prod").await, 401);

        let (budget, created): (Option<i32>, i64) = sqlx::query_as(
            "SELECT i.max_reads_per_minute,
                    (SELECT count(*) FROM audit_events WHERE action = 'identity_created')
             FROM machine_identities i",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(budget, Some(10));
        assert_eq!(created, 1);
    }

    /// An agent must not be able to mint itself more access, nor revoke anyone.
    #[sqlx::test]
    async fn a_machine_identity_cannot_mint_or_revoke_identities(pool: PgPool) {
        let (token, project) =
            seed_machine_identity(&pool, enveil_core::identity::Capability::Write).await;
        let base = serve(pool).await;

        assert_eq!(mint(&base, &token, &project).await.status(), 403);
        let res = client()
            .delete(format!("{base}/api/v1/identities/{}", uuid::Uuid::new_v4()))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 403);
    }

    #[sqlx::test]
    async fn a_revoked_identity_stops_working(pool: PgPool) {
        let (key, project) = seed_person_with_project(&pool).await;
        let base = serve(pool).await;

        let body: serde_json::Value = mint(&base, &key, &project).await.json().await.unwrap();
        let token = body["token"].as_str().unwrap();
        assert_eq!(read_status(&base, token, &project, "dev").await, 200);

        let res = client()
            .delete(format!(
                "{base}/api/v1/identities/{}",
                body["id"].as_str().unwrap()
            ))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 204);
        assert_eq!(read_status(&base, token, &project, "dev").await, 401);
    }

    /// Without a credential the API says so plainly, rather than behaving as if
    /// the resource did not exist — an unauthenticated CLI should be told to
    /// log in.
    #[sqlx::test]
    async fn the_token_api_refuses_an_anonymous_request(pool: PgPool) {
        let base = serve(pool).await;
        let response = client()
            .get(format!("{base}/api/v1/projects"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 401);
    }

    /// An agent learns its own scopes, by slug, and its read budget.
    #[sqlx::test]
    async fn whoami_names_a_machine_identitys_scopes_and_budget(pool: PgPool) {
        let (token, project) =
            seed_machine_identity(&pool, enveil_core::identity::Capability::Proxy).await;
        let base = serve(pool).await;

        let response = client()
            .get(format!("{base}/api/v1/whoami"))
            .header("authorization", format!("Bearer {token}"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(body["kind"], "machine");
        assert_eq!(body["name"], "dev-only-agent");
        assert_eq!(body["via"], "machine_identity");
        assert!(body["email"].is_null());
        assert_eq!(
            body["scopes"],
            serde_json::json!([
                { "project": project, "environment": "dev", "capability": "proxy" }
            ])
        );
        assert_eq!(
            body["read_limits"],
            serde_json::json!({
                "per_minute": enveil_core::identity::DEFAULT_MAX_READS_PER_MINUTE,
                "per_hour": enveil_core::identity::DEFAULT_MAX_READS_PER_HOUR,
            })
        );
    }

    /// A person's token has no scope list: its reach is the organization role.
    #[sqlx::test]
    async fn whoami_names_a_users_email_and_role(pool: PgPool) {
        let token = seed_key(&pool).await;
        let base = serve(pool).await;

        let response = client()
            .get(format!("{base}/api/v1/whoami"))
            .header("authorization", format!("Bearer {token}"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(body["kind"], "user");
        assert_eq!(body["email"], "mcp@example.test");
        assert_eq!(body["via"], "api_key");
        assert_eq!(body["role"], "Owner");
        assert!(body["scopes"].is_null());
        assert_eq!(
            body["read_limits"]["per_minute"],
            enveil_core::identity::DEFAULT_MAX_READS_PER_MINUTE
        );
    }

    /// A key an OAuth client obtained (the CLI's `enveil login`) is reported
    /// as `oauth`, not as a key the user made by hand.
    #[sqlx::test]
    async fn whoami_reports_an_oauth_issued_key_as_oauth(pool: PgPool) {
        let db = Database::from_pool(pool.clone());
        let user = crate::server::test_support::seed_user(&db, "cli").await;
        let org = crate::server::org::create_personal(&db, user, "cli@example.test")
            .await
            .unwrap();
        let ctx = crate::server::org_context::OrgContext::resolve(&db, user, org.id)
            .await
            .unwrap();
        let (token, _) = crate::server::api_key::create_for_client(
            &db.pool,
            &ctx,
            "enveil CLI",
            crate::server::api_key::ClientBinding {
                client_id: "oc_cli",
                scope: "api",
                ttl_seconds: 3600.0,
            },
        )
        .await
        .unwrap();
        let base = serve(pool).await;

        let body: serde_json::Value = client()
            .get(format!("{base}/api/v1/whoami"))
            .header("authorization", format!("Bearer {token}"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(body["via"], "oauth");
        assert_eq!(body["oauth_client"], "oc_cli");
    }

    /// A budget-exhausted identity is refused at the edge with 429, not with a
    /// 500 or a silent empty body — an agent's operator needs to be able to
    /// tell "throttled" from "broken".
    #[sqlx::test]
    async fn the_token_api_throttles_a_runaway_identity(pool: PgPool) {
        let db = Database::from_pool(pool.clone());
        let (token, project) =
            seed_machine_identity(&pool, enveil_core::identity::Capability::Read).await;

        // Tighten the budget to a single secret so the second read is over it.
        sqlx::query("UPDATE machine_identities SET max_reads_per_minute = 1")
            .execute(&db.pool)
            .await
            .unwrap();

        let base = serve(pool).await;
        let url = format!("{base}/api/v1/projects/{project}/environments/dev/secrets/DATABASE_URL");

        let first = client()
            .get(&url)
            .header("authorization", format!("Bearer {token}"))
            .send()
            .await
            .unwrap();
        assert_eq!(first.status(), 200, "the first read is within budget");

        let second = client()
            .get(&url)
            .header("authorization", format!("Bearer {token}"))
            .send()
            .await
            .unwrap();
        assert_eq!(second.status(), 429, "the second is over it");

        // The message names the cap, so the operator knows what to change.
        let body = second.text().await.unwrap();
        assert!(body.contains("throttled"), "got {body}");
        let body: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["reason"], "read_budget_exceeded");
        assert_eq!(body["retryable"], true);
    }

    #[sqlx::test]
    async fn mcp_budget_refusals_are_structured_tool_errors(pool: PgPool) {
        let (token, project) =
            seed_machine_identity(&pool, enveil_core::identity::Capability::Read).await;
        sqlx::query("UPDATE machine_identities SET max_reads_per_minute = 1")
            .execute(&pool)
            .await
            .unwrap();
        let base = serve(pool).await;
        let session = mcp_handshake(&base, &token, "2025-06-18").await;
        for id in 2..=3 {
            let (_, _, body) = mcp_call(
                &base,
                &token,
                Some(&session),
                serde_json::json!({
                    "jsonrpc": "2.0", "id": id, "method": "tools/call",
                    "params": { "name": "get_secret", "arguments": {
                        "project": project, "environment": "dev", "key": "DATABASE_URL"
                    }}
                }),
            )
            .await;
            let body = body.unwrap();
            assert!(body["error"].is_null(), "{body}");
            if id == 3 {
                assert_eq!(body["result"]["isError"], true);
                let result = &body["result"]["structuredContent"];
                assert_eq!(result["reason"], "read_budget_exceeded");
                assert_eq!(result["retryable"], true);
                assert!(
                    body["result"]["content"][0]["text"]
                        .as_str()
                        .unwrap()
                        .contains("read_budget_exceeded")
                );
            }
        }
    }

    /// The server must answer with the version the *client* asked for, not its
    /// own newest. rmcp's default `initialize` negotiates this; a hand-written
    /// one that returns `get_info()` verbatim would pin every client to
    /// `2026-07-28` and break older ones.
    #[sqlx::test]
    async fn mcp_initialize_negotiates_down_to_the_clients_protocol_version(pool: PgPool) {
        let token = seed_key(&pool).await;
        let base = serve(pool).await;

        let (status, _, body) = mcp_call(
            &base,
            &token,
            None,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": { "name": "test", "version": "0" }
                }
            }),
        )
        .await;

        assert_eq!(status, 200);
        let body = body.expect("initialize returned no JSON-RPC payload");
        assert_eq!(body["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(body["result"]["serverInfo"]["name"], "enveil");
    }

    #[sqlx::test]
    async fn mcp_advertises_its_tools_over_the_streamable_transport(pool: PgPool) {
        let token = seed_key(&pool).await;
        let base = serve(pool).await;
        let session = mcp_handshake(&base, &token, "2025-06-18").await;

        let (status, _, body) = mcp_call(
            &base,
            &token,
            Some(&session),
            serde_json::json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
        )
        .await;

        assert_eq!(status, 200);
        let body = body.expect("tools/list returned no JSON-RPC payload");
        let names: Vec<&str> = body["result"]["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        // The secret surface is the product; a tool missing from this list is
        // a tool no agent can reach.
        for expected in [
            "whoami",
            "list_projects",
            "list_environments",
            "list_secrets",
            "get_secret",
            "set_secret",
            "export_environment",
            "secret_history",
            "rollback_secret",
            "link_secret",
            "trust_policy_list",
            "trust_policy_create",
        ] {
            assert!(
                names.contains(&expected),
                "{expected} missing from {names:?}"
            );
        }
    }

    /// rmcp validates `Host` to block DNS rebinding. The allowlist is derived
    /// from `BASE_URL`, so a Host the deployment does not answer to is refused
    /// before the request reaches a tool.
    #[sqlx::test]
    async fn mcp_rejects_a_host_header_the_deployment_does_not_serve(pool: PgPool) {
        let token = seed_key(&pool).await;
        let base = serve(pool).await;

        let res = client()
            .post(format!("{base}/mcp"))
            .header("authorization", format!("Bearer {token}"))
            .header("accept", "application/json, text/event-stream")
            .header("host", "attacker.example.com")
            .json(&serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {
                    "protocolVersion": "2026-07-28",
                    "capabilities": {},
                    "clientInfo": { "name": "test", "version": "0" }
                }
            }))
            .send()
            .await
            .unwrap();

        assert_eq!(res.status(), 403);
        // Pin the cause: a 403 from anywhere else in the stack would pass a
        // bare status assertion while proving nothing about Host validation.
        assert!(
            res.text()
                .await
                .unwrap()
                .contains("Host header is not allowed")
        );
    }

    /// The counterpart to the rejection above, and the case that actually needs
    /// the allowlist to be derived from `BASE_URL`: rmcp's own default permits
    /// loopback only, so a deployed instance answering on its public hostname
    /// would 403 every MCP request.
    #[sqlx::test]
    async fn mcp_accepts_the_host_from_base_url(pool: PgPool) {
        let token = seed_key(&pool).await;
        let base = serve_with_base_url(pool, Some("https://app.example.test")).await;

        let res = client()
            .post(format!("{base}/mcp"))
            .header("authorization", format!("Bearer {token}"))
            .header("accept", "application/json, text/event-stream")
            .header("host", "app.example.test")
            .json(&serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": { "name": "test", "version": "0" }
                }
            }))
            .send()
            .await
            .unwrap();

        assert_eq!(res.status(), 200);
    }

    #[sqlx::test]
    async fn auth_endpoints_are_rate_limited_through_the_shared_store(pool: PgPool) {
        let base = serve(pool.clone()).await;
        let http = client();

        // Exercises the whole chain: middleware -> AuthRateLimitStore trait ->
        // AppAuthRateLimitStore -> the rate_limits table.
        let mut limited = 0;
        for _ in 0..(auth::AUTH_REQUESTS_PER_MINUTE + 5) {
            let res = http
                .post(format!("{base}/auth/dev-login"))
                // Required: CSRF runs outside the limiter, so an origin-less POST
                // is rejected before it is ever counted.
                .header("Origin", "http://localhost:8099")
                .send()
                .await
                .unwrap();
            if res.status() == 429 {
                limited += 1;
            }
        }
        assert!(limited > 0, "the quota must eventually reject requests");

        let scopes: Vec<String> =
            sqlx::query_scalar("SELECT DISTINCT split_part(key, ':', 1) FROM rate_limits")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(
            scopes,
            vec!["auth"],
            "auth traffic must be counted in the database"
        );
    }

    #[sqlx::test]
    async fn csrf_rejection_happens_before_anything_is_counted(pool: PgPool) {
        let base = serve(pool.clone()).await;
        let http = client();

        // axum applies the last-added layer outermost, so CSRF sits outside the
        // rate limiter. If that order ever flips, cross-origin junk would start
        // burning a real user's quota and writing rows on every request.
        for _ in 0..(auth::AUTH_REQUESTS_PER_MINUTE + 5) {
            let res = http
                .post(format!("{base}/auth/dev-login"))
                .send()
                .await
                .unwrap();
            assert_eq!(res.status(), 403, "an origin-less POST is refused by CSRF");
        }

        let counted: i64 = sqlx::query_scalar("SELECT count(*) FROM rate_limits")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(
            counted, 0,
            "rejected requests must not reach the shared counter"
        );
    }

    #[sqlx::test]
    async fn discovery_traffic_does_not_consume_the_token_budget(pool: PgPool) {
        let base = serve(pool.clone()).await;
        let http = client();

        // Discovery is static JSON on an in-process limiter; if it shared the
        // OAuth bucket, a client re-running discovery could lock out token
        // issuance for everyone on that IP.
        for _ in 0..70 {
            let res = http
                .get(format!("{base}/.well-known/oauth-authorization-server"))
                .send()
                .await
                .unwrap();
            assert_eq!(
                res.status(),
                200,
                "discovery must not be throttled at this volume"
            );
        }

        let oauth_rows: i64 =
            sqlx::query_scalar("SELECT count(*) FROM rate_limits WHERE key LIKE 'oauth:%'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            oauth_rows, 0,
            "discovery must not touch the shared OAuth counter"
        );
    }

    /// Over HTTP a Member is refused production values with a 403 the CLI
    /// maps to its own exit code, and the environment list says why.
    #[sqlx::test]
    async fn a_member_gets_403_in_a_protected_environment(pool: PgPool) {
        use crate::models::org::Role;
        let db = Database::from_pool(pool.clone());
        let owner = crate::server::test_support::seed_user(&db, "owner").await;
        let member = crate::server::test_support::seed_user(&db, "member").await;
        let team = crate::server::org::create(&db, owner, "Acme")
            .await
            .unwrap();
        crate::server::org::add_member(&db, team.id, member, Role::Member)
            .await
            .unwrap();
        let owner = crate::server::org_context::OrgContext::resolve(&db, owner, team.id)
            .await
            .unwrap();
        let member = crate::server::org_context::OrgContext::resolve(&db, member, team.id)
            .await
            .unwrap();
        let master = crate::server::test_support::TEST_MASTER_KEY;
        let project = crate::server::project::create(&db, &owner, "Acme API", None, &master)
            .await
            .unwrap();
        for environment in crate::server::project::environments(&db, &owner, project.id)
            .await
            .unwrap()
        {
            crate::server::secret::set(
                &db,
                &owner,
                enveil_core::identity::Principal::User(owner.user_id()),
                project.id,
                environment.id,
                "DATABASE_URL",
                "postgres://seeded",
                &master,
                None,
            )
            .await
            .unwrap();
        }
        let (key, _) = crate::server::api_key::create(&db, &member, "cli")
            .await
            .unwrap();
        let base = serve(pool).await;

        assert_eq!(read_status(&base, &key, &project.slug, "dev").await, 200);
        let refused = client()
            .get(format!(
                "{base}/api/v1/projects/{}/environments/prod/secrets/DATABASE_URL",
                project.slug
            ))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status(), 403);
        let body: serde_json::Value = refused.json().await.unwrap();
        assert_eq!(
            body["error"],
            "Production is protected: only admins can read or change its values"
        );
        assert_eq!(body["reason"], "forbidden");

        let envs: serde_json::Value = client()
            .get(format!(
                "{base}/api/v1/projects/{}/environments",
                project.slug
            ))
            .bearer_auth(&key)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let protected: Vec<(&str, bool)> = envs
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                (
                    e["slug"].as_str().unwrap(),
                    e["protected"].as_bool().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            protected,
            [("dev", false), ("staging", false), ("prod", true)]
        );
    }
}
