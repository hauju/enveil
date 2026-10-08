//! Dual-auth extractor for machine-to-machine API requests.
//!
//! Authenticates a request via **either** an `oat_` API key (sent as `X-API-Key`
//! or `Authorization: Bearer oat_…`) **or** a FerrisKey-issued JWT
//! (`Authorization: Bearer <jwt>`). Browser/session auth is handled separately by
//! [`auth::UserSession`]; this path is for API clients and the MCP connector.
//!
//! Every authenticated caller arrives with an [`OrgContext`]: the tenant they
//! are acting in. Where it comes from differs by credential, and the difference
//! is the security-relevant part:
//!
//! - **API key** — the org is the one recorded on the key. It is never taken
//!   from a header, so possessing a key for one organization cannot be turned
//!   into access to another by asking.
//! - **JWT** — a FerrisKey token identifies a person, not a tenant, and that
//!   person may belong to several. The optional `X-Org-Id` header selects one,
//!   and membership is verified before it is honoured; without it the caller
//!   acts in their personal org.

use axum::extract::FromRequestParts;
use axum::http::HeaderMap;
use axum::http::header;
use axum::http::request::Parts;

use crate::models::AppError;
use crate::models::user::UserEntity;
use crate::server::api_key;
use crate::server::org_context::OrgContext;
use crate::server::state::AppState;
use crate::server::user;

/// How a request authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthVia {
    ApiKey,
    Jwt,
}

/// An authenticated API caller: who they are, how they proved it, and which
/// organization they are acting in.
pub struct ApiAuth {
    pub user: UserEntity,
    /// Verified membership in the tenant this request operates on.
    pub org: OrgContext,
    pub via: AuthVia,
    /// Set when the credential was an API key an OAuth client obtained: the
    /// client and the space-separated scopes it was granted. `None` for a
    /// user-created key or a JWT, which are not scoped.
    pub client_id: Option<String>,
    pub scope: Option<String>,
}

impl ApiAuth {
    /// Whether this credential may use `scope`: unscoped credentials may use
    /// everything, a client's only what it was granted.
    pub fn allows(&self, scope: &str) -> bool {
        match &self.scope {
            None => true,
            Some(granted) => granted.split_whitespace().any(|s| s == scope),
        }
    }

    /// How this caller authenticated, as `whoami` reports it: `oauth` for a
    /// key an OAuth client obtained, `api_key` for one the user made, or `jwt`.
    pub fn via_label(&self) -> &'static str {
        match (self.via, &self.client_id) {
            (AuthVia::Jwt, _) => "jwt",
            (AuthVia::ApiKey, Some(_)) => "oauth",
            (AuthVia::ApiKey, None) => "api_key",
        }
    }
}

impl<S: Send + Sync> FromRequestParts<S> for ApiAuth {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, AppError> {
        let state = parts
            .extensions
            .get::<AppState>()
            .cloned()
            .ok_or_else(|| AppError::Internal("AppState not in extensions".to_string()))?;
        authenticate(&state, &parts.headers).await
    }
}

/// Authenticate from request headers: `X-API-Key`, `Authorization: Bearer oat_…`,
/// or `Authorization: Bearer <jwt>`. Shared by the [`ApiAuth`] extractor and the
/// MCP tools (which only have the request `Parts`, not an extractor context).
pub async fn authenticate(state: &AppState, headers: &HeaderMap) -> Result<ApiAuth, AppError> {
    // 1. Explicit API-key header.
    if let Some(key) = headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
        return resolve_api_key(state, key.trim()).await;
    }

    // 2. Authorization: Bearer <token> — oat_ keys and JWTs share this header.
    if let Some(token) = bearer_token(headers) {
        if token.starts_with("oat_") {
            return resolve_api_key(state, token).await;
        }
        return resolve_jwt(state, token, headers).await;
    }

    Err(AppError::Unauthorized)
}

/// Resolve which organization a token-authenticated user is acting in.
///
/// Split out from [`resolve_jwt`] so it can be tested without minting a signed
/// FerrisKey token: whether `X-Org-Id` is honoured *only* for orgs the caller
/// belongs to is the security-relevant half, and it should not be untestable
/// just because the other half needs an identity provider.
async fn resolve_requested_org(
    state: &AppState,
    user_id: uuid::Uuid,
    headers: &HeaderMap,
) -> Result<OrgContext, AppError> {
    // A requested org is only a request: `resolve_or_personal` verifies
    // membership, so naming someone else's org gets you nothing.
    let requested = headers
        .get("x-org-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(uuid::Uuid::parse_str)
        .transpose()
        .map_err(|_| AppError::Validation("Invalid X-Org-Id".to_string()))?;

    OrgContext::resolve_or_personal(&state.db, user_id, requested)
        .await
        .map_err(|_| AppError::Unauthorized)
}

/// Extract the bearer token, treating the scheme case-insensitively per RFC 7235.
fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}

async fn resolve_api_key(state: &AppState, token: &str) -> Result<ApiAuth, AppError> {
    let entity = api_key::verify(&state.db, token)
        .await?
        .ok_or(AppError::Unauthorized)?;

    let user = user::find_by_id(&state.db, entity.user_id)
        .await?
        .ok_or(AppError::Unauthorized)?;

    // The org comes from the key, never from the request. Note this also
    // re-checks membership: if the minter has since been removed from the org,
    // their key stops working, rather than outliving their access.
    let org = OrgContext::resolve(&state.db, entity.user_id, entity.org_id)
        .await
        .map_err(|_| AppError::Unauthorized)?
        .metered(format!("key:{}", entity.id));

    Ok(ApiAuth {
        user,
        org,
        via: AuthVia::ApiKey,
        client_id: entity.client_id,
        scope: entity.scope,
    })
}

async fn resolve_jwt(
    state: &AppState,
    token: &str,
    headers: &HeaderMap,
) -> Result<ApiAuth, AppError> {
    let claims = state
        .jwks
        .validate_token(token)
        .await
        .map_err(|_| AppError::Unauthorized)?;

    let user = user::find_by_sub(&state.db, &claims.sub)
        .await?
        .ok_or(AppError::Unauthorized)?;

    let org = resolve_requested_org(state, user.id, headers)
        .await?
        .metered(format!("user:{}", user.id));

    Ok(ApiAuth {
        user,
        org,
        via: AuthVia::Jwt,
        client_id: None,
        scope: None,
    })
}

// ============================================================================
// Machine identities
// ============================================================================

/// An authenticated machine identity and the tenant it acts in.
pub struct MachineAuth {
    pub identity: enveil_core::identity::MachineIdentity,
    /// Resolved through the member who minted the identity, so an agent loses
    /// access when its creator leaves the organization.
    pub org: OrgContext,
}

/// Who is calling: a person's credential, or a machine identity.
///
/// The distinction is not cosmetic. A person's API key carries that person's
/// reach across the whole organization; a machine identity carries only the
/// scopes it was issued. Tools ask [`Caller::require`] rather than branching on
/// the variant, so a new tool cannot forget that one of the two is bounded.
pub enum Caller {
    User(Box<ApiAuth>),
    Machine(Box<MachineAuth>),
}

impl Caller {
    pub fn org(&self) -> &OrgContext {
        match self {
            Self::User(auth) => &auth.org,
            Self::Machine(auth) => &auth.org,
        }
    }

    /// The principal recorded in secret versions and audit rows.
    pub fn principal(&self) -> enveil_core::identity::Principal {
        match self {
            Self::User(auth) => enveil_core::identity::Principal::User(auth.user.id),
            Self::Machine(auth) => enveil_core::identity::Principal::Machine(auth.identity.id),
        }
    }

    /// Human-readable description of the caller, for `whoami` and error text.
    pub fn label(&self) -> String {
        match self {
            Self::User(auth) => format!("user {} ({})", auth.user.email, auth.user.id),
            Self::Machine(auth) => format!(
                "machine identity '{}' ({}, {})",
                auth.identity.name, auth.identity.prefix, auth.identity.id
            ),
        }
    }

    /// Whether the caller may see that a project exists at all.
    ///
    /// A narrowly scoped agent should not be able to enumerate the rest of the
    /// organization's projects: the names alone say what the company is
    /// building and which vendors it uses.
    pub fn can_see_project(&self, project_id: uuid::Uuid) -> bool {
        match self {
            Self::User(_) => true,
            Self::Machine(auth) => {
                auth.identity.is_active(chrono::Utc::now())
                    && auth
                        .identity
                        .scopes
                        .iter()
                        .any(|scope| scope.project_id == project_id)
            }
        }
    }

    /// Whether the caller may perform `capability` on this environment.
    ///
    /// A person's credential is governed by organization role, checked in the
    /// store. A machine identity must additionally hold a matching scope —
    /// that is the whole reason for issuing one.
    pub fn require(
        &self,
        project_id: uuid::Uuid,
        environment_id: uuid::Uuid,
        capability: enveil_core::identity::Capability,
    ) -> Result<(), AppError> {
        match self {
            Self::User(_) => Ok(()),
            Self::Machine(auth) => {
                if auth
                    .identity
                    .permits(chrono::Utc::now(), project_id, environment_id, capability)
                {
                    Ok(())
                } else {
                    Err(AppError::Unauthorized)
                }
            }
        }
    }

    /// Whether the caller may perform `capability` on the whole project — for
    /// settings that apply to every environment at once, such as a secret's
    /// proxy hosts. A machine identity needs a project-wide scope; one narrowed
    /// to `dev` must not change how `prod` is used.
    pub fn require_project(
        &self,
        project_id: uuid::Uuid,
        capability: enveil_core::identity::Capability,
    ) -> Result<(), AppError> {
        match self {
            Self::User(_) => Ok(()),
            Self::Machine(auth) => {
                if auth
                    .identity
                    .permits_project(chrono::Utc::now(), project_id, capability)
                {
                    Ok(())
                } else {
                    Err(AppError::Unauthorized)
                }
            }
        }
    }
}

/// Authenticate an API caller that may be either a person or a machine.
///
/// The `evl_` prefix decides which path runs, before any lookup: the two
/// credential kinds live in different tables and a token is only ever valid in
/// one of them.
pub async fn authenticate_caller(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Caller, AppError> {
    let presented = headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| bearer_token(headers));

    if let Some(token) = presented
        && token.starts_with(enveil_core::identity::MACHINE_TOKEN_PREFIX)
    {
        let (identity, org) =
            crate::server::machine_identity::authenticate(&state.db, token).await?;
        return Ok(Caller::Machine(Box::new(MachineAuth { identity, org })));
    }

    authenticate(state, headers)
        .await
        .map(|auth| Caller::User(Box::new(auth)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::org::Role;
    use crate::server::db::Database;
    use crate::server::org;
    use crate::server::org_context::OrgContext;
    use crate::server::test_support::{seed_user, test_state};
    use axum::http::HeaderValue;
    use sqlx::PgPool;

    fn with_key(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("x-api-key", HeaderValue::from_str(token).unwrap());
        headers
    }

    #[sqlx::test]
    async fn a_key_authenticates_into_the_org_it_was_minted_in(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let team = org::create(&db, owner, "Acme").await.unwrap();
        let ctx = OrgContext::resolve(&db, owner, team.id).await.unwrap();
        let (token, _) = crate::server::api_key::create(&db, &ctx, "CLI")
            .await
            .unwrap();
        let state = test_state(db);

        let auth = authenticate(&state, &with_key(&token)).await.unwrap();
        assert_eq!(auth.via, AuthVia::ApiKey);
        assert_eq!(auth.user.id, owner);
        // The tenant comes from the key, so the caller had no say in it.
        assert_eq!(auth.org.org_id(), team.id);
        assert_eq!(auth.org.role(), Role::Owner);
    }

    #[sqlx::test]
    async fn removing_the_minter_from_the_org_kills_their_key(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let member = seed_user(&db, "member").await;
        let team = org::create(&db, owner, "Acme").await.unwrap();
        org::add_member(&db, team.id, member, Role::Member)
            .await
            .unwrap();

        let member_ctx = OrgContext::resolve(&db, member, team.id).await.unwrap();
        let (token, _) = crate::server::api_key::create(&db, &member_ctx, "theirs")
            .await
            .unwrap();

        let state = test_state(db);
        assert!(authenticate(&state, &with_key(&token)).await.is_ok());

        // Offboarding someone must take their machine credentials with it.
        // Without the membership re-check the key would keep working, which is
        // exactly how a departed contractor retains access.
        org::remove_member(&state.db, team.id, member)
            .await
            .unwrap();
        assert!(matches!(
            authenticate(&state, &with_key(&token)).await,
            Err(AppError::Unauthorized)
        ));
    }

    #[sqlx::test]
    async fn unknown_revoked_and_absent_credentials_are_refused(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let team = org::create(&db, owner, "Acme").await.unwrap();
        let ctx = OrgContext::resolve(&db, owner, team.id).await.unwrap();
        let (token, key) = crate::server::api_key::create(&db, &ctx, "CLI")
            .await
            .unwrap();

        let state = test_state(db);
        assert!(matches!(
            authenticate(&state, &HeaderMap::new()).await,
            Err(AppError::Unauthorized)
        ));
        assert!(matches!(
            authenticate(&state, &with_key("oat_nonsense")).await,
            Err(AppError::Unauthorized)
        ));

        crate::server::api_key::revoke(&state.db, &ctx, key.id)
            .await
            .unwrap();
        assert!(matches!(
            authenticate(&state, &with_key(&token)).await,
            Err(AppError::Unauthorized)
        ));
    }

    #[sqlx::test]
    async fn x_org_id_selects_an_org_only_when_you_belong_to_it(pool: PgPool) {
        let db = Database::from_pool(pool);
        let user = seed_user(&db, "member").await;
        org::create_personal(&db, user, "member@example.test")
            .await
            .unwrap();
        let mine = org::create(&db, user, "Mine").await.unwrap();

        let stranger = seed_user(&db, "stranger").await;
        let theirs = org::create(&db, stranger, "Theirs").await.unwrap();
        let state = test_state(db);

        let org_header = |id: String| {
            let mut h = HeaderMap::new();
            h.insert("x-org-id", HeaderValue::from_str(&id).unwrap());
            h
        };

        // No header: the caller's personal org.
        let ctx = resolve_requested_org(&state, user, &HeaderMap::new())
            .await
            .unwrap();
        let personal: bool = sqlx::query_scalar("SELECT personal FROM organizations WHERE id = $1")
            .bind(ctx.org_id())
            .fetch_one(&state.db.pool)
            .await
            .unwrap();
        assert!(personal, "defaults to the personal org");

        // An org they belong to: honoured.
        let ctx = resolve_requested_org(&state, user, &org_header(mine.id.to_string()))
            .await
            .unwrap();
        assert_eq!(ctx.org_id(), mine.id);

        // Someone else's org: naming it must grant nothing. Without the
        // membership check this header alone would be cross-tenant access.
        assert!(matches!(
            resolve_requested_org(&state, user, &org_header(theirs.id.to_string())).await,
            Err(AppError::Unauthorized)
        ));

        // Garbage is rejected rather than silently ignored, which would
        // otherwise quietly hand back the personal org.
        let mut bad = HeaderMap::new();
        bad.insert("x-org-id", HeaderValue::from_static("not-a-uuid"));
        assert!(matches!(
            resolve_requested_org(&state, user, &bad).await,
            Err(AppError::Validation(_))
        ));
    }

    #[sqlx::test]
    async fn a_bearer_oat_token_is_accepted_case_insensitively(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let team = org::create(&db, owner, "Acme").await.unwrap();
        let ctx = OrgContext::resolve(&db, owner, team.id).await.unwrap();
        let (token, _) = crate::server::api_key::create(&db, &ctx, "CLI")
            .await
            .unwrap();
        let state = test_state(db);

        // RFC 7235 makes the scheme case-insensitive; clients vary.
        for scheme in ["Bearer", "bearer", "BEARER"] {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::AUTHORIZATION,
                HeaderValue::from_str(&format!("{scheme} {token}")).unwrap(),
            );
            assert!(
                authenticate(&state, &headers).await.is_ok(),
                "scheme {scheme} should be accepted"
            );
        }
    }
}
