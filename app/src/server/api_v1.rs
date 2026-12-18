//! Token-authenticated HTTP API.
//!
//! The surface the CLI and CI use. Browser server functions authenticate with a
//! session cookie and are not reachable with a token; the MCP endpoint speaks
//! JSON-RPC and is shaped for a model rather than a script. This is the third
//! front end onto the same store, and like the other two it resolves a
//! [`Caller`] and goes through [`access`], so the scope check is not something
//! each route remembers to do.
//!
//! Every response is JSON except the `.env` export, which is `text/plain` so
//! `curl … > .env` does the obvious thing.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use enveil_core::identity::{Capability, ReadLimits};
use serde::{Deserialize, Serialize};

use crate::models::AppError;
use crate::server::api_auth::{Caller, authenticate_caller};
use crate::server::security::{IpRateLimiter, ip_rate_limit};
use crate::server::state::AppState;
use crate::server::{access, project, secret};

#[derive(Deserialize)]
struct CreateProjectBody {
    name: String,
    description: Option<String>,
}

#[derive(Serialize)]
struct ProjectBody {
    slug: String,
    name: String,
    description: Option<String>,
}

#[derive(Serialize)]
struct EnvironmentBody {
    slug: String,
    name: String,
    /// Members may not read or change values here; admins and machine
    /// identities may.
    protected: bool,
}

#[derive(Serialize)]
struct SecretBody {
    key: String,
    note: Option<String>,
    proxy_hosts: Vec<String>,
    /// Whether a person must approve before the proxy injects it for an agent.
    proxy_approval: bool,
    proxy_slots: Vec<String>,
    expires_at: Option<String>,
    /// Set when the key is a link here: where its value is read from, as
    /// `project/environment:KEY`. Its proxy hosts, approval and expiry are
    /// the source's.
    #[serde(skip_serializing_if = "Option::is_none")]
    link: Option<String>,
}

/// Where a link points. The environment and key default to the linking ones.
#[derive(Deserialize)]
struct LinkBody {
    project: String,
    environment: Option<String>,
    key: Option<String>,
    /// Archive the key's own value here and link in one step.
    #[serde(default)]
    replace: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProxyHostsBody {
    hosts: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProxySlotsBody {
    slots: Vec<String>,
    /// Saved together with the slots, or left as they are when absent.
    #[serde(default, deserialize_with = "given")]
    hosts: Option<Vec<String>>,
    #[serde(default, deserialize_with = "given")]
    required: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProxyApprovalBody {
    required: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProxySettingsBody {
    hosts: Vec<String>,
    required: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetBody {
    value: String,
    /// Absent leaves the secret's expiry alone; `null` clears it.
    #[serde(default, deserialize_with = "present")]
    expires_at: Option<Option<DateTime<Utc>>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetWithHostsBody {
    value: String,
    proxy_hosts: Vec<String>,
    #[serde(default, deserialize_with = "present")]
    expires_at: Option<Option<DateTime<Utc>>>,
}

/// Tells an absent field (`None`, via `default`) from an explicit `null`
/// (`Some(None)`), which a plain `Option` folds together.
fn present<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// Refuses an explicit `null`, so a malformed field cannot silently drop out
/// of a combined save.
fn given<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
struct CreateIdentityBody {
    name: String,
    scopes: Vec<IdentityScopeBody>,
    expires_at: Option<DateTime<Utc>>,
    read_budget: Option<ReadBudgetBody>,
}

#[derive(Deserialize)]
struct IdentityScopeBody {
    project: String,
    /// `None` grants every environment in the project.
    environment: Option<String>,
    capability: Capability,
}

/// `None` on either leaves the identity on the deployment default.
#[derive(Deserialize)]
struct ReadBudgetBody {
    per_minute: Option<i32>,
    per_hour: Option<i32>,
}

#[derive(Serialize)]
struct NewIdentityBody {
    token: String,
    id: String,
    expires_at: Option<String>,
}

#[derive(Deserialize)]
struct RollbackBody {
    version: i32,
}

#[derive(Deserialize)]
struct ExchangeBody {
    /// The OIDC token the CI provider minted for this run.
    token: String,
    /// Slug of the organization whose trust policies apply. Optional in the
    /// body only so its absence gets a clear error instead of a parse failure.
    org: Option<String>,
}

#[derive(Serialize)]
struct ExchangeResponse {
    token: String,
    expires_at: Option<String>,
    identity: String,
}

#[derive(Serialize)]
struct VersionEntryBody {
    version: i32,
    created_at: String,
    actor_kind: String,
    actor_id: String,
    is_current: bool,
}

#[derive(Serialize)]
struct VersionBody {
    version: i32,
}

#[derive(Serialize)]
struct DeletedSecretBody {
    key: String,
    version: i32,
    deleted_at: String,
    purge_at: String,
    actor_kind: Option<String>,
    actor_id: Option<String>,
}

/// The token API's `whoami`, carrying what the MCP tool of that name says.
#[derive(Serialize)]
struct WhoamiBody {
    /// `user` or `machine`.
    kind: &'static str,
    id: String,
    /// A person's email; `None` for a machine identity.
    email: Option<String>,
    /// A machine identity's name; `None` for a person.
    name: Option<String>,
    /// `api_key`, `oauth`, `jwt` or `machine_identity`.
    via: &'static str,
    oauth_client: Option<String>,
    /// A person's organization role; a machine identity has scopes instead.
    role: Option<&'static str>,
    org: OrgBody,
    /// `None` for a person, whose reach is the organization role.
    scopes: Option<Vec<ScopeBody>>,
    expires_at: Option<String>,
    /// `None` for a caller whose reads are not metered.
    read_limits: Option<ReadLimitsBody>,
}

#[derive(Serialize)]
struct OrgBody {
    id: String,
    name: String,
    /// What `ENVEIL_ORG` takes.
    slug: String,
}

#[derive(Serialize)]
struct ScopeBody {
    project: String,
    /// `None` grants every environment of the project.
    environment: Option<String>,
    capability: Capability,
}

#[derive(Serialize)]
struct ReadLimitsBody {
    per_minute: i32,
    per_hour: i32,
}

pub fn router(state: AppState, trust_proxy: bool) -> Router {
    // Secret reads are the abuse-worthy path: a leaked token plus an unbounded
    // request rate is how an attacker enumerates an environment quickly.
    let limiter = IpRateLimiter::per_minute(120, trust_proxy);

    // The exchange is the one route here that is not bearer-authenticated:
    // the OIDC token in the body *is* the credential. It gets a tighter quota
    // than the rest because an unauthenticated endpoint that mints
    // credentials is the one worth hammering.
    let exchange_limiter = IpRateLimiter::per_minute(20, trust_proxy);
    let exchange = Router::new()
        .route("/api/v1/oidc/token", axum::routing::post(exchange_token))
        .layer(axum::middleware::from_fn(ip_rate_limit))
        .layer(axum::Extension(exchange_limiter))
        .with_state(state.clone());

    Router::new()
        .route(
            super::proxy::ROUTE,
            get(super::proxy::manifest).post(super::proxy::forward),
        )
        .route("/api/v1/whoami", get(whoami))
        .route("/api/v1/projects", get(list_projects).post(create_project))
        .route(
            "/api/v1/identities",
            axum::routing::post(create_identity),
        )
        .route(
            "/api/v1/identities/{id}",
            axum::routing::delete(revoke_identity),
        )
        .route(
            "/api/v1/projects/{project}/environments",
            get(list_environments),
        )
        .route(
            "/api/v1/projects/{project}/environments/{environment}/secrets",
            get(list_secrets),
        )
        .route(
            "/api/v1/projects/{project}/environments/{environment}/deleted",
            get(list_deleted_secrets),
        )
        .route(
            "/api/v1/projects/{project}/environments/{environment}/export",
            get(export_environment),
        )
        .route(
            "/api/v1/projects/{project}/environments/{environment}/manifest",
            get(environment_manifest),
        )
        .route(
            "/api/v1/projects/{project}/secrets/{key}/proxy-hosts",
            axum::routing::put(set_proxy_hosts),
        )
        .route(
            "/api/v1/projects/{project}/secrets/{key}/proxy-approval",
            axum::routing::put(set_proxy_approval),
        )
        .route(
            "/api/v1/projects/{project}/secrets/{key}/proxy-slots",
            axum::routing::put(set_proxy_slots),
        )
        .route(
            "/api/v1/projects/{project}/secrets/{key}/proxy-settings",
            axum::routing::put(set_proxy_settings),
        )
        .route(
            "/api/v1/projects/{project}/environments/{environment}/secrets/{key}",
            get(get_secret).put(set_secret).delete(delete_secret),
        )
        .route(
            "/api/v1/projects/{project}/environments/{environment}/secrets/{key}/with-proxy-hosts",
            axum::routing::put(set_secret_with_hosts),
        )
        .route(
            "/api/v1/projects/{project}/environments/{environment}/secrets/{key}/link",
            axum::routing::put(link_secret),
        )
        .route(
            "/api/v1/projects/{project}/environments/{environment}/secrets/{key}/versions",
            get(list_versions),
        )
        .route(
            "/api/v1/projects/{project}/environments/{environment}/secrets/{key}/versions/{version}",
            get(get_version),
        )
        .route(
            "/api/v1/projects/{project}/environments/{environment}/secrets/{key}/rollback",
            axum::routing::post(rollback_secret),
        )
        .route(
            "/api/v1/projects/{project}/environments/{environment}/secrets/{key}/undelete",
            axum::routing::post(undelete_secret),
        )
        .layer(axum::middleware::from_fn(ip_rate_limit))
        .layer(axum::Extension(limiter))
        .with_state(state)
        .merge(exchange)
}

/// Trade a CI provider's OIDC token for a short-lived machine identity.
async fn exchange_token(State(state): State<AppState>, Json(body): Json<ExchangeBody>) -> Response {
    let Some(org) = body.org.filter(|org| !org.trim().is_empty()) else {
        return fail(AppError::Validation(
            "Name the organization to exchange into: `org` in the request (ENVEIL_ORG or \
             `org` in .enveil.toml for the CLI)."
                .to_string(),
        ));
    };
    match crate::server::oidc::exchange(&state.db, &state.oidc_jwks, org.trim(), &body.token).await
    {
        Ok(minted) => Json(ExchangeResponse {
            token: minted.token,
            expires_at: minted.identity.expires_at.map(|t| t.to_rfc3339()),
            identity: minted.identity.id.to_string(),
        })
        .into_response(),
        // Deliberately one answer for every failure — an unknown issuer, a bad
        // signature, a wrong audience, an unmatched subject. Distinguishing
        // them would let a caller map which workflows an organization trusts.
        Err(AppError::Unauthorized) => (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": "No trust policy accepts this token."
            })),
        )
            .into_response(),
        Err(other) => fail(other),
    }
}

/// Resolve the caller, or the 401 an API client can act on.
pub(super) async fn caller(state: &AppState, headers: &HeaderMap) -> Result<Caller, Response> {
    let caller = authenticate_caller(state, headers).await.map_err(|_| {
        (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": "Missing or invalid credential. Send 'Authorization: Bearer <token>'."
            })),
        )
            .into_response()
    })?;
    // A token an OAuth client obtained works only for what it was granted: an
    // MCP connector's token is not also a key to this API.
    if let Caller::User(auth) = &caller
        && !auth.allows("api")
    {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "This token was not granted the 'api' scope." })),
        )
            .into_response());
    }
    Ok(caller)
}

/// Map a store error to a status, keeping NotFound and Unauthorized distinct
/// from anything internal.
pub(super) fn fail(error: AppError) -> Response {
    error.into_response()
}

/// The address a request came from, for the audit trail.
pub(super) fn source_ip(headers: &HeaderMap, trust_proxy: bool) -> Option<String> {
    if !trust_proxy {
        return None;
    }
    crate::server::security::forwarded_ip(headers).map(|ip| ip.to_string())
}

/// Create a project. People only: a machine identity is scoped to projects
/// that already exist, and minting new ones would be reach it was not given.
async fn create_project(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateProjectBody>,
) -> Response {
    let caller = match caller(&state, &headers).await {
        Ok(caller) => caller,
        Err(response) => return response,
    };
    if matches!(caller, Caller::Machine(_)) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "Machine identities cannot create projects." })),
        )
            .into_response();
    }
    match project::create(
        &state.db,
        caller.org(),
        &body.name,
        body.description.as_deref(),
        &state.secrets.encryption_key,
    )
    .await
    {
        Ok(p) => (
            StatusCode::CREATED,
            Json(ProjectBody {
                slug: p.slug,
                name: p.name,
                description: p.description,
            }),
        )
            .into_response(),
        Err(error) => fail(error),
    }
}

/// Refuse a machine identity: one that could mint or revoke identities could
/// grant itself more access, or cut off the people who could revoke it.
fn machine_refusal(caller: &Caller) -> Option<Response> {
    if matches!(caller, Caller::Machine(_)) {
        return Some(
            (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "error": "Machine identities cannot create or revoke identities. \
                              A person has to run this with their own login."
                })),
            )
                .into_response(),
        );
    }
    None
}

/// Mint a machine identity. The token is in this response and nowhere else.
async fn create_identity(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateIdentityBody>,
) -> Response {
    let caller = match caller(&state, &headers).await {
        Ok(caller) => caller,
        Err(response) => return response,
    };
    if let Some(response) = machine_refusal(&caller) {
        return response;
    }

    let mut scopes = Vec::with_capacity(body.scopes.len());
    for scope in &body.scopes {
        let project = match access::project_by_slug(&state.db, &caller, &scope.project).await {
            Ok(project) => project,
            Err(error) => return fail(error),
        };
        let environment_id = match &scope.environment {
            None => None,
            Some(slug) => {
                match project::environment_by_slug(&state.db, caller.org(), project.id, slug).await
                {
                    Ok(environment) => Some(environment.id),
                    Err(error) => return fail(error),
                }
            }
        };
        scopes.push(enveil_core::identity::Scope {
            project_id: project.id,
            environment_id,
            capability: scope.capability,
        });
    }

    // The store takes a lifetime and lets the database clock fix the instant.
    let ttl_seconds = match body.expires_at {
        None => None,
        Some(at) => {
            let ttl = (at - Utc::now()).num_milliseconds() as f64 / 1000.0;
            if ttl <= 0.0 {
                return fail(AppError::Validation(
                    "expires_at must be in the future".to_string(),
                ));
            }
            Some(ttl)
        }
    };
    let (per_minute, per_hour) = body
        .read_budget
        .map_or((None, None), |b| (b.per_minute, b.per_hour));

    let ip = source_ip(&headers, state.config.trust_proxy_headers);
    match crate::server::machine_identity::issue(
        &state.db,
        caller.org(),
        &body.name,
        &scopes,
        ttl_seconds,
        per_minute,
        per_hour,
        ip.as_deref(),
    )
    .await
    {
        Ok(minted) => (
            StatusCode::CREATED,
            Json(NewIdentityBody {
                token: minted.token,
                id: minted.identity.id.to_string(),
                expires_at: minted.identity.expires_at.map(|t| t.to_rfc3339()),
            }),
        )
            .into_response(),
        Err(error) => fail(error),
    }
}

async fn revoke_identity(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
    headers: HeaderMap,
) -> Response {
    let caller = match caller(&state, &headers).await {
        Ok(caller) => caller,
        Err(response) => return response,
    };
    if let Some(response) = machine_refusal(&caller) {
        return response;
    }
    let ip = source_ip(&headers, state.config.trust_proxy_headers);
    match crate::server::machine_identity::withdraw(&state.db, caller.org(), id, ip.as_deref())
        .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => fail(error),
    }
}

/// Who the credential is and what it may do, so a caller can learn its limits
/// without probing for them one refused request at a time.
async fn whoami(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let caller = match caller(&state, &headers).await {
        Ok(caller) => caller,
        Err(response) => return response,
    };
    match whoami_body(&state, &caller).await {
        Ok(body) => Json(body).into_response(),
        Err(error) => fail(error),
    }
}

async fn whoami_body(state: &AppState, caller: &Caller) -> Result<WhoamiBody, AppError> {
    let org = crate::server::org::get(&state.db, caller.org()).await?;
    let org = OrgBody {
        id: org.id.to_string(),
        name: org.name,
        slug: org.slug,
    };
    let limits = |limits: ReadLimits| ReadLimitsBody {
        per_minute: limits.per_minute,
        per_hour: limits.per_hour,
    };
    Ok(match caller {
        Caller::User(auth) => WhoamiBody {
            kind: "user",
            id: auth.user.id.to_string(),
            email: Some(auth.user.email.clone()),
            name: None,
            via: auth.via_label(),
            oauth_client: auth.client_id.clone(),
            role: Some(auth.org.role().label()),
            org,
            scopes: None,
            expires_at: None,
            // A token is metered against the defaults (see `OrgContext::metered`).
            read_limits: auth
                .org
                .read_meter()
                .map(|_| limits(ReadLimits::resolve(None, None))),
        },
        Caller::Machine(auth) => {
            // Scopes hold ids; a caller knows projects and environments by slug.
            let projects = project::list(&state.db, caller.org()).await?;
            let mut scopes = Vec::with_capacity(auth.identity.scopes.len());
            for scope in &auth.identity.scopes {
                let project_slug = projects
                    .iter()
                    .find(|p| p.id == scope.project_id)
                    .map_or_else(|| scope.project_id.to_string(), |p| p.slug.clone());
                let environment = match scope.environment_id {
                    None => None,
                    Some(id) => Some(
                        project::environments(&state.db, caller.org(), scope.project_id)
                            .await?
                            .into_iter()
                            .find(|e| e.id == id)
                            .map_or_else(|| id.to_string(), |e| e.slug),
                    ),
                };
                scopes.push(ScopeBody {
                    project: project_slug,
                    environment,
                    capability: scope.capability,
                });
            }
            WhoamiBody {
                kind: "machine",
                id: auth.identity.id.to_string(),
                email: None,
                name: Some(auth.identity.name.clone()),
                via: "machine_identity",
                oauth_client: None,
                role: None,
                org,
                scopes: Some(scopes),
                expires_at: auth.identity.expires_at.map(|t| t.to_rfc3339()),
                read_limits: Some(limits(auth.identity.read_limits())),
            }
        }
    })
}

async fn list_projects(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let caller = match caller(&state, &headers).await {
        Ok(caller) => caller,
        Err(response) => return response,
    };
    match project::list(&state.db, caller.org()).await {
        Ok(projects) => Json(
            projects
                .into_iter()
                .filter(|p| caller.can_see_project(p.id))
                .map(|p| ProjectBody {
                    slug: p.slug,
                    name: p.name,
                    description: p.description,
                })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(error) => fail(error),
    }
}

async fn list_environments(
    State(state): State<AppState>,
    Path(project_slug): Path<String>,
    headers: HeaderMap,
) -> Response {
    let caller = match caller(&state, &headers).await {
        Ok(caller) => caller,
        Err(response) => return response,
    };
    let project = match access::project_by_slug(&state.db, &caller, &project_slug).await {
        Ok(project) => project,
        Err(error) => return fail(error),
    };
    match project::environments(&state.db, caller.org(), project.id).await {
        Ok(envs) => Json(
            envs.into_iter()
                .map(|e| EnvironmentBody {
                    slug: e.slug,
                    name: e.name,
                    protected: e.protected,
                })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(error) => fail(error),
    }
}

/// Key names only. Listing discloses no value, so it needs Read on the
/// environment but writes no audit row.
async fn list_secrets(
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
        Capability::Read,
    )
    .await
    {
        Ok(pair) => pair,
        Err(error) => return fail(error),
    };

    match secret::list(&state.db, caller.org(), project.id).await {
        Ok(secrets) => Json(
            secrets
                .into_iter()
                .filter_map(|s| {
                    if s.set_in.contains(&environment.id) {
                        return Some(SecretBody {
                            key: s.key,
                            note: s.note,
                            proxy_hosts: s.proxy_hosts,
                            proxy_approval: s.proxy_approval,
                            proxy_slots: s.proxy_slots,
                            expires_at: s.expires_at.map(|t| t.to_rfc3339()),
                            link: None,
                        });
                    }
                    let link = s
                        .links
                        .into_iter()
                        .find(|l| l.environment_id == environment.id)?;
                    Some(SecretBody {
                        key: s.key,
                        note: s.note,
                        link: Some(link.source()),
                        proxy_hosts: link.proxy_hosts,
                        proxy_approval: link.proxy_approval,
                        proxy_slots: link.proxy_slots,
                        expires_at: link.expires_at.map(|t| t.to_rfc3339()),
                    })
                })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(error) => fail(error),
    }
}

/// Make a key a link to a value in another project of the organization. The
/// store decides who may: a person who is an admin or owner and may read the
/// source.
async fn link_secret(
    State(state): State<AppState>,
    Path((project_slug, environment_slug, key)): Path<(String, String, String)>,
    headers: HeaderMap,
    Json(body): Json<LinkBody>,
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
        Capability::Write,
    )
    .await
    {
        Ok(pair) => pair,
        Err(error) => return fail(error),
    };
    let (source_project, source_environment) = match access::environment_for(
        &state.db,
        &caller,
        &body.project,
        body.environment.as_deref().unwrap_or(&environment_slug),
        Capability::Read,
    )
    .await
    {
        Ok(pair) => pair,
        Err(error) => return fail(error),
    };

    let ip = source_ip(&headers, state.config.trust_proxy_headers);
    match secret::link(
        &state.db,
        caller.org(),
        caller.principal(),
        project.id,
        environment.id,
        &key,
        source_project.id,
        source_environment.id,
        body.key.as_deref().unwrap_or(&key),
        body.replace,
        ip.as_deref(),
    )
    .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => fail(error),
    }
}

/// `.env` text, so `enveil pull` and `curl … > .env` are the same operation.
async fn export_environment(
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
        Capability::Read,
    )
    .await
    {
        Ok(pair) => pair,
        Err(error) => return fail(error),
    };

    let ip = source_ip(&headers, state.config.trust_proxy_headers);
    match secret::export(
        &state.db,
        caller.org(),
        caller.principal(),
        project.id,
        environment.id,
        &state.secrets.encryption_key,
        ip.as_deref(),
    )
    .await
    {
        Ok(values) => {
            let body = values
                .iter()
                .map(|(key, value)| format!("{key}={}", dotenv_quote(value)))
                .collect::<Vec<_>>()
                .join("\n");
            (
                StatusCode::OK,
                [("content-type", "text/plain; charset=utf-8")],
                body,
            )
                .into_response()
        }
        Err(error) => fail(error),
    }
}

/// Plaintext manifest for older CLI clients; remote proxy mode does not use it.
/// Discloses what the export does and is recorded the same way.
async fn environment_manifest(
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
        Capability::Read,
    )
    .await
    {
        Ok(pair) => pair,
        Err(error) => return fail(error),
    };

    let ip = source_ip(&headers, state.config.trust_proxy_headers);
    match secret::manifest(
        &state.db,
        caller.org(),
        caller.principal(),
        project.id,
        environment.id,
        &state.secrets.encryption_key,
        ip.as_deref(),
    )
    .await
    {
        Ok(entries) => Json(entries).into_response(),
        Err(error) => fail(error),
    }
}

async fn set_proxy_hosts(
    State(state): State<AppState>,
    Path(path): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<ProxyHostsBody>,
) -> Response {
    write_proxy_settings(state, path, headers, Some(body.hosts), None, None).await
}

async fn set_proxy_approval(
    State(state): State<AppState>,
    Path(path): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<ProxyApprovalBody>,
) -> Response {
    write_proxy_settings(state, path, headers, None, None, Some(body.required)).await
}

async fn set_proxy_settings(
    State(state): State<AppState>,
    Path(path): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<ProxySettingsBody>,
) -> Response {
    write_proxy_settings(
        state,
        path,
        headers,
        Some(body.hosts),
        None,
        Some(body.required),
    )
    .await
}

async fn set_proxy_slots(
    State(state): State<AppState>,
    Path(path): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<ProxySlotsBody>,
) -> Response {
    write_proxy_settings(
        state,
        path,
        headers,
        body.hosts,
        Some(body.slots),
        body.required,
    )
    .await
}

/// These settings affect every environment. The store also refuses slot and
/// approval changes from machine identities, including in a combined write.
async fn write_proxy_settings(
    state: AppState,
    (project_slug, key): (String, String),
    headers: HeaderMap,
    hosts: Option<Vec<String>>,
    slots: Option<Vec<String>>,
    approval: Option<bool>,
) -> Response {
    let caller = match caller(&state, &headers).await {
        Ok(caller) => caller,
        Err(response) => return response,
    };
    let project =
        match access::project_for(&state.db, &caller, &project_slug, Capability::Write).await {
            Ok(project) => project,
            Err(error) => return fail(error),
        };

    let ip = source_ip(&headers, state.config.trust_proxy_headers);
    match secret::set_proxy_settings(
        &state.db,
        caller.org(),
        caller.principal(),
        project.id,
        &key,
        hosts.as_deref(),
        slots.as_deref(),
        approval,
        ip.as_deref(),
    )
    .await
    {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => fail(error),
    }
}

async fn get_secret(
    State(state): State<AppState>,
    Path((project_slug, environment_slug, key)): Path<(String, String, String)>,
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
        Capability::Read,
    )
    .await
    {
        Ok(pair) => pair,
        Err(error) => return fail(error),
    };

    let ip = source_ip(&headers, state.config.trust_proxy_headers);
    match secret::get(
        &state.db,
        caller.org(),
        caller.principal(),
        project.id,
        environment.id,
        &key,
        &state.secrets.encryption_key,
        ip.as_deref(),
    )
    .await
    {
        Ok(value) => Json(serde_json::json!({ "key": key, "value": value })).into_response(),
        Err(error) => fail(error),
    }
}

async fn set_secret(
    State(state): State<AppState>,
    Path(path): Path<(String, String, String)>,
    headers: HeaderMap,
    Json(body): Json<SetBody>,
) -> Response {
    let options = secret::SetOptions {
        proxy_hosts: None,
        expires_at: body.expires_at,
    };
    write_secret(state, path, headers, &body.value, options).await
}

async fn set_secret_with_hosts(
    State(state): State<AppState>,
    Path(path): Path<(String, String, String)>,
    headers: HeaderMap,
    Json(body): Json<SetWithHostsBody>,
) -> Response {
    let options = secret::SetOptions {
        proxy_hosts: Some(&body.proxy_hosts),
        expires_at: body.expires_at,
    };
    write_secret(state, path, headers, &body.value, options).await
}

async fn write_secret(
    state: AppState,
    (project_slug, environment_slug, key): (String, String, String),
    headers: HeaderMap,
    value: &str,
    options: secret::SetOptions<'_>,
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
        Capability::Write,
    )
    .await
    {
        Ok(pair) => pair,
        Err(error) => return fail(error),
    };
    // Both settings apply to the key in every environment.
    if (options.expires_at.is_some() || options.proxy_hosts.is_some())
        && let Err(error) =
            access::project_for(&state.db, &caller, &project_slug, Capability::Write).await
    {
        return fail(error);
    }

    let ip = source_ip(&headers, state.config.trust_proxy_headers);
    let version = match secret::set_with_options(
        &state.db,
        caller.org(),
        caller.principal(),
        project.id,
        environment.id,
        &key,
        value,
        &state.secrets.encryption_key,
        ip.as_deref(),
        options,
    )
    .await
    {
        Ok(version) => version,
        Err(error) => return fail(error),
    };
    Json(VersionBody { version }).into_response()
}

async fn delete_secret(
    State(state): State<AppState>,
    Path((project_slug, environment_slug, key)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Response {
    let caller = match caller(&state, &headers).await {
        Ok(caller) => caller,
        Err(response) => return response,
    };
    // Scoped to the environment named: Write on `dev` must not reach `prod`.
    let (project, environment) = match access::environment_for(
        &state.db,
        &caller,
        &project_slug,
        &environment_slug,
        Capability::Write,
    )
    .await
    {
        Ok(pair) => pair,
        Err(error) => return fail(error),
    };

    let ip = source_ip(&headers, state.config.trust_proxy_headers);
    match secret::delete(
        &state.db,
        caller.org(),
        caller.principal(),
        project.id,
        Some(environment.id),
        &key,
        ip.as_deref(),
    )
    .await
    {
        Ok(false) => StatusCode::NO_CONTENT.into_response(),
        Ok(true) => (
            StatusCode::NO_CONTENT,
            [(
                "x-enveil-soft-delete-days",
                secret::SOFT_DELETE_RETENTION_DAYS.to_string(),
            )],
        )
            .into_response(),
        Err(error) => fail(error),
    }
}

/// A secret's history. Metadata only, so it needs Read but discloses nothing.
async fn list_versions(
    State(state): State<AppState>,
    Path((project_slug, environment_slug, key)): Path<(String, String, String)>,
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
        Capability::Read,
    )
    .await
    {
        Ok(pair) => pair,
        Err(error) => return fail(error),
    };

    match secret::versions(&state.db, caller.org(), project.id, environment.id, &key).await {
        Ok(versions) => Json(
            versions
                .into_iter()
                .map(|v| VersionEntryBody {
                    version: v.version,
                    created_at: v.created_at.to_rfc3339(),
                    actor_kind: v.created_by.kind_str().to_string(),
                    actor_id: v.created_by.id().to_string(),
                    is_current: v.is_current,
                })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(error) => fail(error),
    }
}

/// One historical value. A disclosure, so it audits and meters like any read.
async fn get_version(
    State(state): State<AppState>,
    Path((project_slug, environment_slug, key, version)): Path<(String, String, String, i32)>,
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
        Capability::Read,
    )
    .await
    {
        Ok(pair) => pair,
        Err(error) => return fail(error),
    };

    let ip = source_ip(&headers, state.config.trust_proxy_headers);
    match secret::version_value(
        &state.db,
        caller.org(),
        caller.principal(),
        project.id,
        environment.id,
        &key,
        version,
        &state.secrets.encryption_key,
        ip.as_deref(),
    )
    .await
    {
        Ok(value) => Json(serde_json::json!({ "key": key, "version": version, "value": value }))
            .into_response(),
        Err(error) => fail(error),
    }
}

/// Restore a previous version. Needs Write, and discloses nothing.
async fn rollback_secret(
    State(state): State<AppState>,
    Path((project_slug, environment_slug, key)): Path<(String, String, String)>,
    headers: HeaderMap,
    Json(body): Json<RollbackBody>,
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
        Capability::Write,
    )
    .await
    {
        Ok(pair) => pair,
        Err(error) => return fail(error),
    };

    let ip = source_ip(&headers, state.config.trust_proxy_headers);
    match secret::rollback(
        &state.db,
        caller.org(),
        caller.principal(),
        project.id,
        environment.id,
        &key,
        body.version,
        ip.as_deref(),
    )
    .await
    {
        Ok(version) => Json(VersionBody { version }).into_response(),
        Err(error) => fail(error),
    }
}

/// Recently deleted secrets in one environment. Metadata only; discloses nothing.
async fn list_deleted_secrets(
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
        Capability::Read,
    )
    .await
    {
        Ok(pair) => pair,
        Err(error) => return fail(error),
    };

    match secret::deleted(&state.db, caller.org(), project.id, Some(environment.id)).await {
        Ok(list) => Json(
            list.into_iter()
                .map(|d| DeletedSecretBody {
                    key: d.key,
                    version: d.version,
                    deleted_at: d.deleted_at.to_rfc3339(),
                    purge_at: d.purge_at.to_rfc3339(),
                    actor_kind: d.deleted_by.map(|p| p.kind_str().to_string()),
                    actor_id: d.deleted_by.map(|p| p.id().to_string()),
                })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(error) => fail(error),
    }
}

/// Restore a soft-deleted secret in one environment. Needs Write; discloses nothing.
async fn undelete_secret(
    State(state): State<AppState>,
    Path((project_slug, environment_slug, key)): Path<(String, String, String)>,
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
        Capability::Write,
    )
    .await
    {
        Ok(pair) => pair,
        Err(error) => return fail(error),
    };

    let ip = source_ip(&headers, state.config.trust_proxy_headers);
    match secret::undelete(
        &state.db,
        caller.org(),
        caller.principal(),
        project.id,
        environment.id,
        &key,
        ip.as_deref(),
    )
    .await
    {
        Ok(version) => Json(VersionBody { version }).into_response(),
        Err(error) => fail(error),
    }
}

/// Quote a value for `.env` output when it would not survive unquoted.
pub fn dotenv_quote(value: &str) -> String {
    let needs_quotes = value.is_empty()
        || value
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '#' | '$' | '`' | '\\'));
    if !needs_quotes {
        return value.to_string();
    }
    let escaped = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n");
    format!("\"{escaped}\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_that_would_break_a_dotenv_file_are_quoted() {
        assert_eq!(dotenv_quote("simple"), "simple");
        assert_eq!(dotenv_quote("has space"), "\"has space\"");
        assert_eq!(dotenv_quote(""), "\"\"");
        assert_eq!(dotenv_quote("with\"quote"), "\"with\\\"quote\"");
        assert_eq!(dotenv_quote("line\nbreak"), "\"line\\nbreak\"");
        assert_eq!(dotenv_quote("a$b"), "\"a$b\"");
    }
}
