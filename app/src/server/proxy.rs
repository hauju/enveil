//! Remote credential injection. Authentication and policy are checked anew for
//! every request; the agent receives metadata and upstream responses only.

use axum::{
    Json,
    body::Body,
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, Request, StatusCode},
    response::{IntoResponse, Response},
};
use enveil_core::identity::Capability;
use enveil_proxy::relay::{APPROVAL_HEADER, METADATA_HEADER, Metadata, REFUSED_HEADER};

use super::{
    access,
    api_v1::{caller, fail, source_ip},
    secret,
    state::AppState,
};
use crate::models::AppError;

pub async fn manifest(
    State(state): State<AppState>,
    Path((project_slug, environment_slug)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let caller = match caller(&state, &headers).await {
        Ok(caller) => caller,
        Err(response) => return response,
    };
    let (project, environment) = match access::environment_for(
        &state.db,
        &caller,
        &project_slug,
        &environment_slug,
        Capability::Proxy,
    )
    .await
    {
        Ok(pair) => pair,
        Err(error) => return fail(error),
    };
    // Refused here too, so `run --proxy` fails before the child starts rather
    // than on its first request.
    if let Err(error) = secret::require_unprotected(
        &state.db,
        caller.org(),
        caller.principal(),
        project.id,
        Some(environment.id),
    )
    .await
    {
        return fail(error);
    }
    match secret::list(&state.db, caller.org(), project.id).await {
        Ok(secrets) => Json(
            secrets
                .into_iter()
                .filter_map(|s| {
                    // A link is proxied to its source's hosts.
                    let (rules, approval) = if s.set_in.contains(&environment.id) {
                        (s.proxy_hosts, s.proxy_approval)
                    } else {
                        let link = s
                            .links
                            .into_iter()
                            .find(|l| l.environment_id == environment.id)?;
                        (link.proxy_hosts, link.proxy_approval)
                    };
                    if rules.is_empty() {
                        return None;
                    }
                    // Older adapters still need bare DNS names for CONNECT routing.
                    let hosts: std::collections::BTreeSet<_> = rules
                        .iter()
                        .map(|r| enveil_core::proxy::policy_host(r))
                        .collect();
                    Some(serde_json::json!({
                        "key": s.key, "proxy_hosts": hosts,
                        "proxy_rules": rules, "proxy_approval": approval
                    }))
                })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(error) => fail(error),
    }
}

pub async fn forward(
    State(state): State<AppState>,
    Path((project_slug, environment_slug)): Path<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let caller = match caller(&state, &headers).await {
        Ok(caller) => caller,
        Err(mut response) => {
            // Ours, not an upstream's: the relay renews its token only on this.
            response
                .headers_mut()
                .insert(REFUSED_HEADER, HeaderValue::from_static("1"));
            return response;
        }
    };
    let (project, environment) = match access::environment_for(
        &state.db,
        &caller,
        &project_slug,
        &environment_slug,
        Capability::Proxy,
    )
    .await
    {
        Ok(pair) => pair,
        Err(error) => return fail(error),
    };
    let Some(metadata) = headers
        .get(METADATA_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| Metadata::decode(s).ok())
    else {
        return fail(AppError::Validation("Invalid proxy metadata".into()));
    };
    let mut request = match metadata.request() {
        Ok(request) => request,
        Err(_) => return fail(AppError::Validation("Invalid proxy request".into())),
    };
    let ip = source_ip(&headers, state.config.trust_proxy_headers);
    let rules = match secret::proxy_rules(
        &state.db,
        caller.org(),
        caller.principal(),
        project.id,
        environment.id,
        &state.secrets.encryption_key,
        &metadata,
        &request,
        ip.as_deref(),
    )
    .await
    {
        Ok(rules) => rules,
        Err(AppError::ApprovalPending { id, key, host }) => {
            return approval_pending(
                &id,
                &key,
                &host,
                &state.config.base_url,
                caller.org().org_id(),
            );
        }
        Err(error) => return fail(error),
    };
    let rewritten =
        enveil_proxy::rules::rewrite(&metadata.host, &metadata.target, request.headers(), &rules);
    let Ok(uri) = rewritten.path_and_query.parse() else {
        return fail(AppError::Validation("Invalid proxy target".into()));
    };
    *request.uri_mut() = uri;
    *request.headers_mut() = rewritten.headers;
    let (parts, _) = request.into_parts();
    let request = Request::from_parts(parts, reqwest::Body::wrap_stream(body.into_data_stream()));
    match enveil_proxy::relay::forward(&metadata.host, request).await {
        Ok(response) => upstream_response(response),
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            (StatusCode::FORBIDDEN, "Upstream address is not allowed").into_response()
        }
        Err(_) => (StatusCode::BAD_GATEWAY, "Upstream request failed").into_response(),
    }
}

/// The refusal for a secret that waits for a person. Plain text the agent can
/// relay as it is. Without the refused marker: renewing the login would not
/// help, and the relay would send the request twice.
fn approval_pending(
    id: &str,
    key: &str,
    host: &str,
    base_url: &str,
    org_id: uuid::Uuid,
) -> Response {
    let mut response = (
        StatusCode::FORBIDDEN,
        format!(
            "Approval needed to use {key} at {host}: {}/approvals?request={id}&organization={org_id}",
            base_url.trim_end_matches('/')
        ),
    )
        .into_response();
    if let Ok(id) = HeaderValue::from_str(id) {
        response.headers_mut().insert(APPROVAL_HEADER, id);
    }
    response
}

/// An upstream's response, relayed back. The server's markers are its own, so
/// ones an upstream sends are dropped: the refused one must not make the relay
/// renew the login, nor the approval one claim a request that does not exist.
/// The relay strips the refused one too; this keeps the guarantee on this side.
fn upstream_response(mut response: axum::http::Response<enveil_proxy::relay::Body>) -> Response {
    response.headers_mut().remove(REFUSED_HEADER);
    response.headers_mut().remove(APPROVAL_HEADER);
    response.map(Body::new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::{
        db::Database,
        machine_identity, org,
        org_context::OrgContext,
        project,
        test_support::{TEST_MASTER_KEY, seed_user, test_state},
    };
    use enveil_core::identity::{Principal, Scope};
    use sqlx::PgPool;

    #[sqlx::test]
    async fn proxy_only_metadata_does_not_grant_plaintext_and_revocation_is_immediate(
        pool: PgPool,
    ) {
        let db = Database::from_pool(pool.clone());
        let user = seed_user(&db, "proxy").await;
        let org = org::create_personal(&db, user, "proxy@example.test")
            .await
            .unwrap();
        let ctx = OrgContext::resolve(&db, user, org.id).await.unwrap();
        let project = project::create(&db, &ctx, "Proxy Test", None, &TEST_MASTER_KEY)
            .await
            .unwrap();
        let envs = project::environments(&db, &ctx, project.id).await.unwrap();
        let dev = envs.iter().find(|e| e.slug == "dev").unwrap().id;
        for key in ["API_TOKEN", "UNPROXIED"] {
            secret::set(
                &db,
                &ctx,
                Principal::User(user),
                project.id,
                dev,
                key,
                "never-download-this",
                &TEST_MASTER_KEY,
                None,
            )
            .await
            .unwrap();
        }
        secret::set_proxy_hosts(
            &db,
            &ctx,
            Principal::User(user),
            project.id,
            "API_TOKEN",
            &["localhost".into()],
            None,
        )
        .await
        .unwrap();
        let minted = machine_identity::create(
            &db,
            &ctx,
            "proxy-only",
            &[Scope {
                project_id: project.id,
                environment_id: Some(dev),
                capability: Capability::Proxy,
            }],
            None,
            None,
            None,
        )
        .await
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!(
            "http://{}/api/v1/projects/{}/environments",
            listener.local_addr().unwrap(),
            project.slug
        );
        let router = crate::server::api_v1::router(test_state(db.clone()), false);
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let http = reqwest::Client::new();
        let read = |path: String| http.get(path).bearer_auth(&minted.token);
        let metadata = read(format!("{base}/dev/proxy")).send().await.unwrap();
        assert_eq!(metadata.status(), 200);
        let text = metadata.text().await.unwrap();
        assert!(text.contains("API_TOKEN"));
        assert!(!text.contains("never-download-this") && !text.contains("UNPROXIED"));
        assert!(!text.contains("\"value\""));
        for path in [
            "export",
            "manifest",
            "secrets/API_TOKEN",
            "secrets/API_TOKEN/versions",
        ] {
            let response = read(format!("{base}/dev/{path}")).send().await.unwrap();
            assert!(!response.status().is_success(), "{path}");
            assert!(
                !response
                    .text()
                    .await
                    .unwrap()
                    .contains("never-download-this")
            );
        }
        assert!(
            !read(format!("{base}/prod/proxy"))
                .send()
                .await
                .unwrap()
                .status()
                .is_success()
        );
        let nonce = enveil_proxy::relay::nonce();
        let mut meta = Metadata {
            host: "localhost".into(),
            method: "GET".into(),
            target: "/".into(),
            nonce: nonce.clone(),
            headers: vec![(
                "authorization".into(),
                enveil_proxy::relay::placeholder("API_TOKEN", &nonce).into_bytes(),
            )],
            keys: None,
        };
        // Authorised host, but its private address must never be contacted.
        let request = |meta: &Metadata| {
            http.post(format!("{base}/dev/proxy"))
                .bearer_auth(&minted.token)
                .header(METADATA_HEADER, meta.encode().unwrap())
        };
        assert_eq!(request(&meta).send().await.unwrap().status(), 403);
        meta.host = "not-allowed.example".into();
        assert!(!request(&meta).send().await.unwrap().status().is_success());
        // Host changes take effect without changing the token or nonce.
        secret::set_proxy_hosts(
            &db,
            &ctx,
            Principal::User(user),
            project.id,
            "API_TOKEN",
            &[],
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            read(format!("{base}/dev/proxy"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            "[]"
        );
        machine_identity::revoke(&db, &ctx, minted.identity.id)
            .await
            .unwrap();
        assert_eq!(
            read(format!("{base}/dev/proxy"))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        let refused = request(&meta).send().await.unwrap();
        assert_eq!(refused.status(), 401);
        // The relay renews its token on this marker only.
        assert!(refused.headers().contains_key(REFUSED_HEADER));
        server.abort();
    }

    /// The agent is told where to ask, and the relay is not told to renew its
    /// login: that would only send the same refused request twice.
    #[sqlx::test]
    async fn a_secret_awaiting_approval_is_refused_with_the_request_named(pool: PgPool) {
        let db = Database::from_pool(pool);
        let user = seed_user(&db, "approval").await;
        let org = org::create_personal(&db, user, "approval@example.test")
            .await
            .unwrap();
        let ctx = OrgContext::resolve(&db, user, org.id).await.unwrap();
        let project = project::create(&db, &ctx, "Approval", None, &TEST_MASTER_KEY)
            .await
            .unwrap();
        let envs = project::environments(&db, &ctx, project.id).await.unwrap();
        let dev = envs.iter().find(|e| e.slug == "dev").unwrap().id;
        let person = Principal::User(user);
        secret::set(
            &db,
            &ctx,
            person,
            project.id,
            dev,
            "API_TOKEN",
            "never-download-this",
            &TEST_MASTER_KEY,
            None,
        )
        .await
        .unwrap();
        secret::set_proxy_hosts(
            &db,
            &ctx,
            person,
            project.id,
            "API_TOKEN",
            &[
                "GET api.example.test/".into(),
                "POST api.example.test/status".into(),
            ],
            None,
        )
        .await
        .unwrap();
        secret::set_proxy_approval(&db, &ctx, person, project.id, "API_TOKEN", true, None)
            .await
            .unwrap();
        // A linked key follows its source policy, even for an identity with
        // access only to the destination environment.
        let prod = envs.iter().find(|e| e.slug == "prod").unwrap().id;
        secret::set(
            &db,
            &ctx,
            person,
            project.id,
            prod,
            "SOURCE",
            "private",
            &TEST_MASTER_KEY,
            None,
        )
        .await
        .unwrap();
        secret::set_proxy_hosts(
            &db,
            &ctx,
            person,
            project.id,
            "SOURCE",
            &["GET api.example.test/other".into()],
            None,
        )
        .await
        .unwrap();
        secret::set_proxy_approval(&db, &ctx, person, project.id, "SOURCE", true, None)
            .await
            .unwrap();
        secret::link(
            &db, &ctx, person, project.id, dev, "LINKED", project.id, prod, "SOURCE", false, None,
        )
        .await
        .unwrap();
        let minted = machine_identity::create(
            &db,
            &ctx,
            "agent",
            &[Scope {
                project_id: project.id,
                environment_id: Some(dev),
                capability: Capability::Proxy,
            }],
            None,
            None,
            None,
        )
        .await
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/api/v1/projects/{}/environments/dev/proxy",
            listener.local_addr().unwrap(),
            project.slug
        );
        let router = crate::server::api_v1::router(test_state(db.clone()), false);
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let nonce = enveil_proxy::relay::nonce();
        let mut meta = Metadata {
            host: "api.example.test".into(),
            method: "GET".into(),
            target: "/".into(),
            headers: vec![(
                "authorization".into(),
                enveil_proxy::relay::placeholder("API_TOKEN", &nonce).into_bytes(),
            )],
            nonce,
            keys: None,
        };

        let client = reqwest::Client::new();
        let manifest: serde_json::Value = client
            .get(&url)
            .bearer_auth(&minted.token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            manifest,
            serde_json::json!([{
                "key": "API_TOKEN",
                "proxy_hosts": ["api.example.test"],
                "proxy_rules": ["GET api.example.test/", "POST api.example.test/status"],
                "proxy_approval": true
            }, {
                "key": "LINKED",
                "proxy_hosts": ["api.example.test"],
                "proxy_rules": ["GET api.example.test/other"],
                "proxy_approval": true
            }])
        );
        for (method, target) in [
            ("POST", "/"),
            ("GET", "/status"),
            ("GET", "/?query=1"),
            ("GET", "/%2e"),
            ("GET", "/a/.."),
            ("GET", "/other"),
        ] {
            meta.method = method.into();
            meta.target = target.into();
            let response = client
                .post(&url)
                .bearer_auth(&minted.token)
                .header(METADATA_HEADER, meta.encode().unwrap())
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 403, "{method} {target}");
            assert!(!response.headers().contains_key(APPROVAL_HEADER));
        }
        // API_TOKEN alone would prompt. The denied linked key must stop
        // the whole request before the first approval or disclosure.
        meta.target = "/".into();
        meta.method = "GET".into();
        meta.headers.push((
            "x-other".into(),
            enveil_proxy::relay::placeholder("LINKED", &meta.nonce).into_bytes(),
        ));
        let blocked = client
            .post(&url)
            .bearer_auth(&minted.token)
            .header(METADATA_HEADER, meta.encode().unwrap())
            .send()
            .await
            .unwrap();
        assert_eq!(blocked.status(), 403);
        assert!(!blocked.headers().contains_key(APPROVAL_HEADER));
        let counts: (i64, i64) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM proxy_grants),
                    (SELECT COUNT(*) FROM audit_events WHERE action = 'secret_proxied')",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert_eq!(counts, (0, 0));
        meta.headers.pop();
        let refused = client
            .post(url)
            .bearer_auth(&minted.token)
            .header(METADATA_HEADER, meta.encode().unwrap())
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status(), 403);
        assert!(!refused.headers().contains_key(REFUSED_HEADER));
        let id: String = sqlx::query_scalar("SELECT id::text FROM proxy_grants")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(refused.headers()[APPROVAL_HEADER], id.as_str());
        assert_eq!(
            refused.text().await.unwrap(),
            format!(
                "Approval needed to use API_TOKEN at api.example.test: http://localhost:8099/approvals?request={id}&organization={}",
                org.id
            )
        );
        server.abort();
    }

    #[test]
    fn an_upstream_cannot_send_the_server_markers() {
        let upstream = axum::http::Response::builder()
            .status(401)
            .header(REFUSED_HEADER, "1")
            .header(APPROVAL_HEADER, "made-up")
            .header("www-authenticate", "Bearer")
            .body(enveil_proxy::relay::Body::default())
            .unwrap();
        let relayed = upstream_response(upstream);
        assert_eq!(relayed.status(), 401);
        assert!(!relayed.headers().contains_key(REFUSED_HEADER));
        assert!(!relayed.headers().contains_key(APPROVAL_HEADER));
        assert!(relayed.headers().contains_key("www-authenticate"));
    }

    #[sqlx::test]
    async fn server_decrypts_only_used_credentials_and_rechecks_rotation_and_hosts(pool: PgPool) {
        let db = Database::from_pool(pool);
        let user = seed_user(&db, "proxy-store").await;
        let org = org::create_personal(&db, user, "store@example.test")
            .await
            .unwrap();
        let ctx = OrgContext::resolve(&db, user, org.id).await.unwrap();
        let project = project::create(&db, &ctx, "Proxy Store", None, &TEST_MASTER_KEY)
            .await
            .unwrap();
        let envs = project::environments(&db, &ctx, project.id).await.unwrap();
        let dev = envs.iter().find(|e| e.slug == "dev").unwrap().id;
        let actor = Principal::User(user);
        for key in ["API_TOKEN", "UNUSED"] {
            secret::set(
                &db,
                &ctx,
                actor,
                project.id,
                dev,
                key,
                "original",
                &TEST_MASTER_KEY,
                None,
            )
            .await
            .unwrap();
            secret::set_proxy_hosts(
                &db,
                &ctx,
                actor,
                project.id,
                key,
                &["api.example.test".into()],
                None,
            )
            .await
            .unwrap();
        }
        let nonce = enveil_proxy::relay::nonce();
        let placeholder = enveil_proxy::relay::placeholder("API_TOKEN", &nonce);
        let meta = Metadata {
            host: "api.example.test".into(),
            method: "GET".into(),
            target: format!("/v1?key={placeholder}"),
            nonce: nonce.clone(),
            headers: vec![(
                "authorization".into(),
                format!("Bearer {placeholder}").into_bytes(),
            )],
            keys: None,
        };
        // A whole-host rule keeps its previous header behavior.
        let mut req = meta.request().unwrap();
        req.headers_mut()
            .insert("x-http-method-override", "DELETE".parse().unwrap());
        for value in ["original", "rotated"] {
            secret::set(
                &db,
                &ctx,
                actor,
                project.id,
                dev,
                "API_TOKEN",
                value,
                &TEST_MASTER_KEY,
                None,
            )
            .await
            .unwrap();
            let rules = secret::proxy_rules(
                &db,
                &ctx,
                actor,
                project.id,
                dev,
                &TEST_MASTER_KEY,
                &meta,
                &req,
                None,
            )
            .await
            .unwrap();
            assert_eq!(rules.len(), 1);
            let out = enveil_proxy::rules::rewrite(&meta.host, &meta.target, req.headers(), &rules);
            assert_eq!(out.headers["authorization"], format!("Bearer {value}"));
            assert_eq!(out.path_and_query, format!("/v1?key={value}"));
        }
        // A broad permission for UNUSED must not mask a denial for API_TOKEN.
        secret::set_proxy_hosts(
            &db,
            &ctx,
            actor,
            project.id,
            "API_TOKEN",
            &["GET api.example.test/v1".into()],
            None,
        )
        .await
        .unwrap();
        let mut meta = meta;
        meta.headers.push((
            "x-other".into(),
            enveil_proxy::relay::placeholder("UNUSED", &meta.nonce).into_bytes(),
        ));
        for (method, target, override_header) in [
            ("POST", "/v1", None),
            ("GET", "/v2", None),
            ("GET", "/v1", Some("x-http-method-override")),
            ("GET", "/v1", Some("x-http-method")),
            ("GET", "/v1", Some("x-method-override")),
            ("GET", "/v1", Some("x-original-url")),
            ("GET", "/v1", Some("x-rewrite-url")),
            ("GET", "/v1", Some("x-original-uri")),
            ("GET", "/v1", Some("x-forwarded-uri")),
        ] {
            meta.method = method.into();
            meta.target = target.into();
            let mut request = meta.request().unwrap();
            if let Some(name) = override_header {
                request
                    .headers_mut()
                    .insert(name, "override".parse().unwrap());
            }
            assert!(matches!(
                secret::proxy_rules(
                    &db,
                    &ctx,
                    actor,
                    project.id,
                    dev,
                    &TEST_MASTER_KEY,
                    &meta,
                    &request,
                    None
                )
                .await,
                Err(AppError::Forbidden(_))
            ));
        }
        meta.headers.pop();
        let req = meta.request().unwrap();
        let used: Vec<String> = sqlx::query_scalar(
            "SELECT secret_key FROM audit_events WHERE action = 'secret_proxied'",
        )
        .fetch_all(&db.pool)
        .await
        .unwrap();
        assert_eq!(used, vec!["API_TOKEN", "API_TOKEN"]);
        let reads: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE action IN ('secret_read','environment_exported')").fetch_one(&db.pool).await.unwrap();
        assert_eq!(reads, 0);
        let allowed = secret::proxy_rules(
            &db,
            &ctx,
            actor,
            project.id,
            dev,
            &TEST_MASTER_KEY,
            &meta,
            &req,
            None,
        )
        .await
        .unwrap();
        assert_eq!(allowed.len(), 1);
        assert_eq!(allowed[0].value, "rotated");

        // An exact route still respects the CLI's --only selection.
        meta.keys = Some(vec!["UNUSED".into()]);
        let narrowed = secret::proxy_rules(
            &db,
            &ctx,
            actor,
            project.id,
            dev,
            &TEST_MASTER_KEY,
            &meta,
            &req,
            None,
        )
        .await
        .unwrap();
        assert!(narrowed.is_empty());
        meta.keys = None;
        secret::set_proxy_hosts(&db, &ctx, actor, project.id, "API_TOKEN", &[], None)
            .await
            .unwrap();
        let rules = secret::proxy_rules(
            &db,
            &ctx,
            actor,
            project.id,
            dev,
            &TEST_MASTER_KEY,
            &meta,
            &req,
            None,
        )
        .await
        .unwrap();
        assert!(rules.is_empty());
    }
}
