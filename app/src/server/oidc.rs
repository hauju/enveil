//! Exchanging a CI provider's OIDC token for a short-lived machine identity.
//!
//! A workflow proves who it is with a token its provider mints for that run,
//! and receives an identity that expires in minutes. Nothing durable is stored
//! in the provider's secret store, so there is nothing there to steal — which
//! is the point, since a long-lived `evl_` token sitting in GitHub Actions
//! secrets is the arrangement this product exists to replace.
//!
//! Verification is ordinary OIDC, with the order that matters spelled out:
//! signature first, then issuer, audience and expiry, and only then is the
//! subject compared against a registered policy. Nothing about the token is
//! trusted before its signature is.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use enveil_core::audit::AuditAction;
use enveil_core::identity::{Capability, Principal, Scope};
use enveil_core::netguard::is_forbidden;
use enveil_core::oidc::{SubjectPattern, TrustPolicy, clamp_ttl};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, jwk::JwkSet};
use serde::Deserialize;
use uuid::Uuid;

use crate::models::AppError;
use crate::server::audit;
use crate::server::db::Database;
use crate::server::machine_identity::{self, NewMachineIdentity};
use crate::server::org_context::OrgContext;

/// How long a fetched key set is reused before being refetched.
///
/// Providers rotate signing keys, and an unknown `kid` already forces a
/// refetch, so this only bounds how stale a *revocation* can be.
const JWKS_TTL: Duration = Duration::from_secs(15 * 60);

/// How old a key set must be before an unknown `kid` refetches it. Anyone can
/// send a token with a made-up `kid`, so without this each one is a request to
/// the provider.
const MIN_REFETCH: Duration = Duration::from_secs(10);

/// The whole of one request to an issuer, which a tenant chose and which may
/// answer slowly, or never stop answering.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_DOCUMENT_BYTES: usize = 256 * 1024;

/// Claims this exchange needs. Everything else in the token is ignored.
///
/// `iss`, `aud` and `exp` are absent here because they are checked by the
/// validator rather than read by this code; listing them in
/// `required_spec_claims` is what makes a token that omits one be refused.
#[derive(Debug, Deserialize)]
pub struct OidcClaims {
    pub sub: String,
    /// Token id, recorded so each token is exchanged at most once. Required:
    /// a token without one could not be protected from replay.
    pub jti: String,
    pub exp: i64,
}

#[derive(Deserialize)]
struct Discovery {
    jwks_uri: String,
}

/// One issuer: what it last answered, and who is asking it now.
#[derive(Default)]
struct Issuer {
    answers: std::sync::Mutex<Answers>,
    asking: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct Answers {
    keys: Option<(JwkSet, Instant)>,
    failure: Option<(String, Instant)>,
}

impl Issuer {
    /// The answer that is recent enough, if there is one.
    fn known(&self, force: bool) -> Option<Result<JwkSet, AppError>> {
        let max_age = if force { MIN_REFETCH } else { JWKS_TTL };
        let answers = self.answers.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((keys, at)) = &answers.keys
            && at.elapsed() < max_age
        {
            return Some(Ok(keys.clone()));
        }
        match &answers.failure {
            Some((reason, at)) if at.elapsed() < MIN_REFETCH => {
                Some(Err(AppError::Internal(reason.clone())))
            }
            _ => None,
        }
    }

    /// Time since the last answer, or failure to get one.
    fn age(&self) -> Duration {
        let answers = self.answers.lock().unwrap_or_else(|e| e.into_inner());
        let keys = answers.keys.as_ref().map(|(_, at)| at.elapsed());
        let failure = answers.failure.as_ref().map(|(_, at)| at.elapsed());
        keys.into_iter()
            .chain(failure)
            .min()
            .unwrap_or(Duration::MAX)
    }
}

/// Clock skew tolerated on `exp` and `nbf`. The replay record outlives `exp` by
/// the same margin, or a token would be accepted after its record was gone.
const LEEWAY_SECS: u64 = 60;

/// Per-issuer JWKS cache.
///
/// Issuers are registered by tenant admins, so every fetch is one a tenant
/// chose. Each URL must be https and every address it resolves to public, and
/// redirects are not followed — otherwise a discovery document could point the
/// server at the metadata service or a database on its own network.
#[derive(Clone)]
pub struct JwksCache {
    issuers: Arc<std::sync::Mutex<HashMap<String, Arc<Issuer>>>>,
    http: reqwest::Client,
    /// Off only in tests, whose fake provider is plain http on loopback.
    guarded: bool,
}

impl Default for JwksCache {
    fn default() -> Self {
        Self::new()
    }
}

impl JwksCache {
    pub fn new() -> Self {
        Self::with_guard(true)
    }

    #[cfg(test)]
    pub fn unguarded() -> Self {
        Self::with_guard(false)
    }

    fn with_guard(guarded: bool) -> Self {
        // A redirect would be a second URL that skipped `check_url`.
        let mut http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(FETCH_TIMEOUT);
        if guarded {
            http = http.dns_resolver(Arc::new(PublicOnly));
        }
        Self {
            issuers: Arc::default(),
            http: http.build().expect("static client configuration"),
            guarded,
        }
    }

    /// Refuse anything but https, and a host that is a private address.
    ///
    /// Names are checked as they resolve, by [`PublicOnly`]; reqwest does not
    /// consult the resolver for a literal address, so those are checked here.
    fn check_url(&self, url: &str) -> Result<(), AppError> {
        if !self.guarded {
            return Ok(());
        }
        let refused = || AppError::Internal(format!("{url} is not a URL this server will fetch"));
        let parsed = reqwest::Url::parse(url).map_err(|_| refused())?;
        let host = parsed.host_str().ok_or_else(refused)?;
        let literal = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>();
        if parsed.scheme() != "https" || literal.is_ok_and(is_forbidden) {
            return Err(refused());
        }
        Ok(())
    }

    /// Verify a token against `issuer`, requiring `audience`.
    ///
    /// The issuer is supplied by the caller from a *registered policy*, never
    /// taken from the token: letting the token name its own issuer would let
    /// anyone who can run an OIDC provider mint credentials here.
    pub async fn verify(
        &self,
        token: &str,
        issuer: &str,
        audience: &str,
    ) -> Result<OidcClaims, AppError> {
        let header = jsonwebtoken::decode_header(token).map_err(|_| AppError::Unauthorized)?;
        let kid = header.kid.ok_or(AppError::Unauthorized)?;

        let mut keys = self.keys_for(issuer, false).await?;
        let mut jwk = keys.find(&kid).cloned();
        if jwk.is_none() {
            // An unknown key id is the ordinary shape of a provider rotating
            // its keys, so refetch once before refusing.
            keys = self.keys_for(issuer, true).await?;
            jwk = keys.find(&kid).cloned();
        }
        let jwk = jwk.ok_or(AppError::Unauthorized)?;

        let key = DecodingKey::from_jwk(&jwk).map_err(|_| AppError::Unauthorized)?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.leeway = LEEWAY_SECS;
        validation.validate_nbf = true;
        validation.set_issuer(&[issuer]);
        validation.set_audience(&[audience]);
        // `exp` is validated by default; requiring it explicitly means a token
        // that simply omits the claim is refused rather than treated as
        // eternal.
        validation.required_spec_claims = ["exp", "iss", "aud", "sub"]
            .iter()
            .map(|c| c.to_string())
            .collect();

        let data = jsonwebtoken::decode::<OidcClaims>(token, &key, &validation)
            .map_err(|_| AppError::Unauthorized)?;
        Ok(data.claims)
    }

    /// The issuer's keys, at most [`JWKS_TTL`] old, or [`MIN_REFETCH`] with
    /// `force`.
    ///
    /// One request to an issuer at a time: whoever needs its answer waits for
    /// it, and whoever can use the cached keys does not. A failure is
    /// remembered as well, so an issuer that is down or slow is asked no more
    /// often than one that answers.
    async fn keys_for(&self, issuer: &str, force: bool) -> Result<JwkSet, AppError> {
        let entry = {
            let mut issuers = self.issuers.lock().unwrap_or_else(|e| e.into_inner());
            if !issuers.contains_key(issuer) {
                issuers.retain(|_, entry| Arc::strong_count(entry) > 1 || entry.age() < JWKS_TTL);
            }
            issuers.entry(issuer.to_string()).or_default().clone()
        };
        if let Some(known) = entry.known(force) {
            return known;
        }
        // Its own task, so a caller who hangs up does not lose the answer and
        // with it the limit on how often the issuer is asked.
        let (cache, issuer) = (self.clone(), issuer.to_string());
        tokio::spawn(async move {
            let _asking = entry.asking.lock().await;
            if let Some(known) = entry.known(force) {
                return known;
            }
            let answer = cache.fetch_keys(&issuer).await;
            let mut answers = entry.answers.lock().unwrap_or_else(|e| e.into_inner());
            match &answer {
                Ok(keys) => {
                    answers.keys = Some((keys.clone(), Instant::now()));
                    answers.failure = None;
                }
                Err(error) => answers.failure = Some((error.to_string(), Instant::now())),
            }
            answer
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
    }

    async fn fetch_keys(&self, issuer: &str) -> Result<JwkSet, AppError> {
        let discovery_url = format!(
            "{}/.well-known/openid-configuration",
            issuer.trim_end_matches('/')
        );
        self.check_url(&discovery_url)?;
        let discovery: Discovery = self.fetch(&discovery_url).await?;

        self.check_url(&discovery.jwks_uri)?;
        self.fetch(&discovery.jwks_uri).await
    }

    /// Fetch a JSON document, reading at most [`MAX_DOCUMENT_BYTES`] of it.
    async fn fetch<T: serde::de::DeserializeOwned>(&self, url: &str) -> Result<T, AppError> {
        let failed = |e: &dyn std::fmt::Display| AppError::Internal(format!("{url}: {e}"));
        let mut response = self
            .http
            .get(url)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|e| failed(&e))?;
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| failed(&e))? {
            if body.len() + chunk.len() > MAX_DOCUMENT_BYTES {
                return Err(failed(&"the document is too large"));
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&body).map_err(|e| failed(&e))
    }
}

/// DNS resolution for issuer fetches that refuses private answers.
///
/// Any forbidden answer refuses the name: one resolving to both a public and a
/// private address is the shape of a rebinding attempt. The client connects
/// to the addresses returned here, so the check and the connect agree.
struct PublicOnly;

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            if let Some(bad) = addrs.iter().find(|a| is_forbidden(a.ip())) {
                return Err(format!(
                    "{} resolves to {}, which this server will not reach",
                    name.as_str(),
                    bad.ip()
                )
                .into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Trade a verified OIDC token for a freshly minted, short-lived identity.
///
/// Only policies of the organization the caller names are considered. Matching
/// across every organization would let any tenant register a policy for
/// someone else's workflow — and either receive its CI or, refused as
/// ambiguous, break it.
///
/// Every candidate policy for the token's issuer is verified against before a
/// subject is compared, so a token that fails signature or audience checks is
/// refused without ever reaching the matching step.
pub async fn exchange(
    db: &Database,
    jwks: &JwksCache,
    org_slug: &str,
    token: &str,
) -> Result<NewMachineIdentity, AppError> {
    // The issuer is read unverified only to *select* which registered policies
    // could apply. It is then passed back into verification as the expected
    // issuer, so a forged `iss` selects policies whose keys will not validate
    // the token.
    let unverified = decode_issuer(token)?;

    // The policies share the issuer, so the answer depends on the audience
    // alone: verify once for each, not once per policy.
    let mut verified: HashMap<String, Option<OidcClaims>> = HashMap::new();
    for policy in policies_for_issuer(db, org_slug, &unverified).await? {
        if !verified.contains_key(&policy.audience) {
            let claims = match jwks.verify(token, &policy.issuer, &policy.audience).await {
                Ok(claims) => Some(claims),
                Err(AppError::Internal(reason)) => {
                    tracing::warn!(issuer = %policy.issuer, %reason, "could not get the issuer's keys");
                    break;
                }
                Err(_) => None,
            };
            verified.insert(policy.audience.clone(), claims);
        }
        if let Some(Some(claims)) = verified.get(&policy.audience)
            && policy.subject.matches(&claims.sub)
        {
            consume_token_id(db, &policy.issuer, claims).await?;
            return mint(db, &policy, claims).await;
        }
    }

    // One refusal for every failure — a bad signature, a wrong audience, an
    // unmatched subject, no policy at all. Telling them apart would let a
    // caller enumerate which subjects an organization trusts.
    Err(AppError::Unauthorized)
}

/// Record the token's `jti`, refusing one that has been exchanged before.
async fn consume_token_id(
    db: &Database,
    issuer: &str,
    claims: &OidcClaims,
) -> Result<(), AppError> {
    let expires_at = claims
        .exp
        .checked_add(LEEWAY_SECS as i64)
        .and_then(|t| chrono::DateTime::from_timestamp(t, 0))
        .ok_or(AppError::Unauthorized)?;
    sqlx::query("DELETE FROM oidc_used_tokens WHERE expires_at < NOW()")
        .execute(&db.pool)
        .await?;
    // Unchecked query: the macro maps TIMESTAMPTZ parameters to `time` here
    // (see the `Ts` note in `server::user`), and this binds a chrono value.
    let inserted = sqlx::query(
        "INSERT INTO oidc_used_tokens (issuer, jti, expires_at) VALUES ($1, $2, $3)
         ON CONFLICT DO NOTHING",
    )
    .bind(issuer)
    .bind(&claims.jti)
    .bind(expires_at)
    .execute(&db.pool)
    .await?
    .rows_affected();
    if inserted == 0 {
        tracing::warn!(%issuer, "OIDC token replayed; refusing");
        return Err(AppError::Unauthorized);
    }
    Ok(())
}

/// Read `iss` without verifying anything.
fn decode_issuer(token: &str) -> Result<String, AppError> {
    use base64::Engine as _;
    // Bound work before decoding any attacker-controlled claims.
    if token.len() > 64 * 1024 {
        return Err(AppError::Unauthorized);
    }
    #[derive(Deserialize)]
    struct IssuerClaim {
        iss: String,
    }
    let payload = token.split('.').nth(1).ok_or(AppError::Unauthorized)?;
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| AppError::Unauthorized)?;
    let claims: IssuerClaim =
        serde_json::from_slice(&decoded).map_err(|_| AppError::Unauthorized)?;
    Ok(claims.iss)
}

type Ts = chrono::DateTime<chrono::Utc>;

async fn policies_for_issuer(
    db: &Database,
    org_slug: &str,
    issuer: &str,
) -> Result<Vec<TrustPolicy>, AppError> {
    let rows = sqlx::query!(
        r#"SELECT p.id, p.org_id, p.name, p.issuer, p.subject, p.audience, p.ttl_seconds,
                  p.created_at as "created_at: Ts", p.created_by,
                  p.last_used_at as "last_used_at: Ts"
           FROM oidc_trust_policies p
           JOIN organizations o ON o.id = p.org_id
           WHERE o.slug = $1 AND p.issuer = $2
           ORDER BY p.created_at, p.id"#,
        org_slug,
        issuer
    )
    .fetch_all(&db.pool)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        // A stored pattern that no longer parses is skipped rather than
        // loosely re-interpreted: guessing what it meant would be guessing at
        // who is trusted.
        let subject = match SubjectPattern::parse(&row.subject) {
            Ok(subject) => subject,
            Err(reason) => {
                tracing::error!(
                    policy = %row.id,
                    %reason,
                    "trust policy's subject is no longer accepted; it matches nothing"
                );
                continue;
            }
        };
        out.push(TrustPolicy {
            id: row.id,
            org_id: row.org_id,
            name: row.name,
            issuer: row.issuer,
            subject,
            audience: row.audience,
            scopes: scopes_for(db, row.id).await?,
            ttl_seconds: row.ttl_seconds,
            created_at: row.created_at,
            created_by: row.created_by,
            last_used_at: row.last_used_at,
        });
    }
    Ok(out)
}

async fn scopes_for(db: &Database, policy_id: Uuid) -> Result<Vec<Scope>, AppError> {
    let rows = sqlx::query!(
        "SELECT project_id, environment_id, capability FROM oidc_policy_scopes WHERE policy_id = $1",
        policy_id
    )
    .fetch_all(&db.pool)
    .await?;

    Ok(rows
        .into_iter()
        .filter_map(|row| {
            Some(Scope {
                project_id: row.project_id,
                environment_id: row.environment_id,
                capability: match row.capability.as_str() {
                    "proxy" => Capability::Proxy,
                    "read" => Capability::Read,
                    "write" => Capability::Write,
                    _ => return None,
                },
            })
        })
        .collect())
}

async fn mint(
    db: &Database,
    policy: &TrustPolicy,
    claims: &OidcClaims,
) -> Result<NewMachineIdentity, AppError> {
    // The policy's creator is the member whose access anchors what it mints,
    // the same rule an ordinary identity follows.
    let ctx = OrgContext::resolve(db, policy.created_by, policy.org_id)
        .await
        .map_err(|_| AppError::Unauthorized)?;

    // Named for the subject it was minted for, so a listing says which
    // workflow is running rather than showing a row of identical rows.
    let name = truncate(&claims.sub, 64);
    let ttl = clamp_ttl(Some(policy.ttl_seconds)) as f64;

    let minted =
        machine_identity::create(db, &ctx, &name, &policy.scopes, Some(ttl), None, None).await?;

    sqlx::query!(
        "UPDATE machine_identities SET oidc_policy_id = $1 WHERE id = $2",
        policy.id,
        minted.identity.id
    )
    .execute(&db.pool)
    .await?;

    sqlx::query!(
        "UPDATE oidc_trust_policies SET last_used_at = NOW() WHERE id = $1",
        policy.id
    )
    .execute(&db.pool)
    .await?;

    tracing::info!(
        policy = %policy.id,
        subject = %claims.sub,
        identity = %minted.identity.id,
        "exchanged an OIDC token for a short-lived identity"
    );

    Ok(minted)
}

/// Register a trust policy.
///
/// Admin or above: a policy is a standing grant of access to whoever controls
/// the matching workflow, which is a larger act than minting one credential.
#[allow(clippy::too_many_arguments)]
pub async fn create_policy(
    db: &Database,
    ctx: &OrgContext,
    name: &str,
    issuer: &str,
    subject: &str,
    audience: &str,
    scopes: &[Scope],
    ttl_seconds: Option<i64>,
) -> Result<TrustPolicy, AppError> {
    use crate::models::org::Role;
    ctx.require_role(Role::Admin)?;

    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(AppError::Validation(
            "Policy name must be 1–64 characters".to_string(),
        ));
    }
    // An https issuer is not a nicety: discovery and key fetching happen over
    // it, and a plaintext one would let anyone on the path mint credentials.
    let issuer = issuer.trim().trim_end_matches('/');
    if !issuer.starts_with("https://") {
        return Err(AppError::Validation(
            "Issuer must be an https URL".to_string(),
        ));
    }
    let audience = audience.trim();
    if audience.is_empty() {
        return Err(AppError::Validation(
            "Audience is required; without it a token minted for another service would work here"
                .to_string(),
        ));
    }
    if scopes.is_empty() {
        return Err(AppError::Validation(
            "A policy needs at least one scope; it could otherwise mint nothing useful".to_string(),
        ));
    }
    let subject =
        SubjectPattern::parse(subject).map_err(|e| AppError::Validation(e.to_string()))?;
    let ttl = clamp_ttl(ttl_seconds);

    let mut tx = db.pool.begin().await?;

    let row = sqlx::query!(
        r#"INSERT INTO oidc_trust_policies
             (org_id, name, issuer, subject, audience, ttl_seconds, created_by)
           VALUES ($1, $2, $3, $4, $5, $6, $7)
           RETURNING id, created_at as "created_at: Ts""#,
        ctx.org_id(),
        name,
        issuer,
        subject.as_str(),
        audience,
        ttl,
        ctx.user_id(),
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref db_err) if db_err.is_unique_violation() => {
            AppError::Conflict("A policy for that issuer and subject already exists".to_string())
        }
        other => AppError::from(other),
    })?;

    for scope in scopes {
        // The scoped project must belong to this organization, for the same
        // reason it must when minting an identity directly.
        let owned: Option<Uuid> = sqlx::query_scalar!(
            "SELECT id FROM projects WHERE id = $1 AND org_id = $2",
            scope.project_id,
            ctx.org_id()
        )
        .fetch_optional(&mut *tx)
        .await?;
        if owned.is_none() {
            return Err(AppError::NotFound);
        }
        if let Some(environment_id) = scope.environment_id {
            let belongs: Option<Uuid> = sqlx::query_scalar!(
                "SELECT id FROM environments WHERE id = $1 AND project_id = $2",
                environment_id,
                scope.project_id
            )
            .fetch_optional(&mut *tx)
            .await?;
            if belongs.is_none() {
                return Err(AppError::NotFound);
            }
        }

        sqlx::query!(
            r#"INSERT INTO oidc_policy_scopes (policy_id, project_id, environment_id, capability)
               VALUES ($1, $2, $3, $4)
               ON CONFLICT DO NOTHING"#,
            row.id,
            scope.project_id,
            scope.environment_id,
            match scope.capability {
                Capability::Proxy => "proxy",
                Capability::Read => "read",
                Capability::Write => "write",
            },
        )
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;
    record(db, ctx, AuditAction::TrustPolicyCreated).await;

    Ok(TrustPolicy {
        id: row.id,
        org_id: ctx.org_id(),
        name: name.to_string(),
        issuer: issuer.to_string(),
        subject,
        audience: audience.to_string(),
        scopes: scopes.to_vec(),
        ttl_seconds: ttl,
        created_at: row.created_at,
        created_by: ctx.user_id(),
        last_used_at: None,
    })
}

/// A policy as stored, for the settings page.
///
/// `refused` explains a subject that no longer passes [`SubjectPattern::parse`]:
/// one registered before a rule tightened, such as `repo:*`. The exchange skips
/// it, so it matches nothing; listing it with the reason is how its owner finds
/// out, where dropping it from the list would make a working CI job stop for no
/// visible reason.
#[derive(Debug, Clone)]
pub struct StoredPolicy {
    pub id: Uuid,
    pub name: String,
    pub issuer: String,
    pub subject: String,
    pub audience: String,
    pub scopes: Vec<Scope>,
    pub ttl_seconds: i64,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub last_used_at: Option<chrono::DateTime<chrono::Utc>>,
    pub refused: Option<String>,
}

impl From<TrustPolicy> for StoredPolicy {
    fn from(policy: TrustPolicy) -> Self {
        Self {
            id: policy.id,
            name: policy.name,
            issuer: policy.issuer,
            subject: policy.subject.as_str().to_string(),
            audience: policy.audience,
            scopes: policy.scopes,
            ttl_seconds: policy.ttl_seconds,
            created_at: policy.created_at,
            last_used_at: policy.last_used_at,
            refused: None,
        }
    }
}

pub async fn list_policies(db: &Database, ctx: &OrgContext) -> Result<Vec<StoredPolicy>, AppError> {
    let rows = sqlx::query!(
        r#"SELECT id, org_id, name, issuer, subject, audience, ttl_seconds,
                  created_at as "created_at: Ts", created_by,
                  last_used_at as "last_used_at: Ts"
           FROM oidc_trust_policies WHERE org_id = $1 ORDER BY created_at DESC"#,
        ctx.org_id()
    )
    .fetch_all(&db.pool)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(StoredPolicy {
            id: row.id,
            name: row.name,
            issuer: row.issuer,
            refused: SubjectPattern::parse(&row.subject)
                .err()
                .map(|e| e.to_string()),
            subject: row.subject,
            audience: row.audience,
            scopes: scopes_for(db, row.id).await?,
            ttl_seconds: row.ttl_seconds,
            created_at: row.created_at,
            last_used_at: row.last_used_at,
        });
    }
    Ok(out)
}

/// Delete a policy, and revoke every identity it is still keeping alive.
///
/// Withdrawing trust has to stop what that trust already issued, or a workflow
/// carries on reading secrets for the rest of its token's lifetime after
/// someone believed they had cut it off.
pub async fn delete_policy(
    db: &Database,
    ctx: &OrgContext,
    policy_id: Uuid,
) -> Result<(), AppError> {
    use crate::models::org::Role;
    ctx.require_role(Role::Admin)?;

    let mut tx = db.pool.begin().await?;

    let revoked = sqlx::query!(
        "UPDATE machine_identities SET revoked_at = NOW()
         WHERE oidc_policy_id = $1 AND org_id = $2 AND revoked_at IS NULL",
        policy_id,
        ctx.org_id()
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();

    let deleted = sqlx::query!(
        "DELETE FROM oidc_trust_policies WHERE id = $1 AND org_id = $2",
        policy_id,
        ctx.org_id()
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();

    if deleted == 0 {
        return Err(AppError::NotFound);
    }
    tx.commit().await?;
    record(db, ctx, AuditAction::TrustPolicyDeleted).await;

    tracing::info!(policy = %policy_id, revoked, "deleted a trust policy and revoked what it issued");
    Ok(())
}

/// Written here rather than by each caller, so the dashboard and MCP cannot
/// change a trust policy unrecorded.
async fn record(db: &Database, ctx: &OrgContext, action: AuditAction) {
    audit::record(
        db,
        audit::Record {
            org_id: ctx.org_id(),
            actor: Principal::User(ctx.user_id()),
            action,
            project_id: None,
            environment_id: None,
            secret_key: None,
            secret_version: None,
            source_ip: None,
        },
    )
    .await;
}

fn truncate(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        return value.to_string();
    }
    value.chars().take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::{org, project, test_support::seed_user};
    use base64::Engine as _;
    use rsa::pkcs1::EncodeRsaPrivateKey;
    use rsa::traits::PublicKeyParts;
    use sqlx::PgPool;

    #[test]
    fn issuer_lookup_rejects_ambiguous_or_oversized_tokens() {
        let token = |payload| {
            format!(
                "header.{}.sig",
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload)
            )
        };
        for payload in [
            r#"{"iss":"one","iss":"two"}"#,
            &format!(r#"{{"iss":"one","extra":"{}"}}"#, "x".repeat(64 * 1024)),
        ] {
            assert!(matches!(
                decode_issuer(&token(payload)),
                Err(AppError::Unauthorized)
            ));
        }
    }

    /// A signing key plus a running OIDC discovery endpoint for it.
    ///
    /// The tests mint and verify real RS256 tokens against a real key set,
    /// because the parts worth testing here — signature, audience, expiry —
    /// are exactly the parts a stub would assume away.
    struct FakeProvider {
        issuer: String,
        encoding: jsonwebtoken::EncodingKey,
        kid: String,
    }

    async fn provider(kid: &str) -> FakeProvider {
        // 2048 is the smallest size jsonwebtoken will accept for RS256.
        let mut rng = rand::rng();
        let private = rsa::PrivateKey::new(&mut rng, 2048).expect("generate key");
        let public = private.to_public_key();

        let url_safe = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let n = url_safe.encode(public.n().to_be_bytes_trimmed_vartime());
        let e = url_safe.encode(public.e().to_be_bytes_trimmed_vartime());
        let jwks = serde_json::json!({
            "keys": [{
                "kty": "RSA", "use": "sig", "alg": "RS256",
                "kid": kid, "n": n, "e": e
            }]
        });

        let pem = private
            .to_pkcs1_pem(rsa::pkcs1::LineEnding::LF)
            .expect("pem");
        let encoding =
            jsonwebtoken::EncodingKey::from_rsa_pem(pem.as_bytes()).expect("encoding key");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());

        let discovery = serde_json::json!({ "jwks_uri": format!("{issuer}/jwks") });
        let router = axum::Router::new()
            .route(
                "/.well-known/openid-configuration",
                axum::routing::get(move || {
                    let discovery = discovery.clone();
                    async move { axum::Json(discovery) }
                }),
            )
            .route(
                "/jwks",
                axum::routing::get(move || {
                    let jwks = jwks.clone();
                    async move { axum::Json(jwks) }
                }),
            );
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        FakeProvider {
            issuer,
            encoding,
            kid: kid.to_string(),
        }
    }

    impl FakeProvider {
        fn token(&self, subject: &str, audience: &str, expires_in: i64) -> String {
            let claims = serde_json::json!({
                "iss": self.issuer,
                "sub": subject,
                "aud": audience,
                "exp": (chrono::Utc::now() + chrono::Duration::seconds(expires_in)).timestamp(),
                "iat": chrono::Utc::now().timestamp(),
                "jti": Uuid::new_v4().to_string(),
            });
            let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
            header.kid = Some(self.kid.clone());
            jsonwebtoken::encode(&header, &claims, &self.encoding).expect("sign")
        }
    }

    /// An org with a project, and a policy inserted directly.
    ///
    /// Inserted rather than created through [`create_policy`] because that
    /// requires an https issuer, and the fake provider above is loopback http.
    /// The validator's own rules are tested separately.
    async fn policy_for(
        db: &Database,
        issuer: &str,
        subject: &str,
        audience: &str,
    ) -> (OrgContext, Uuid, String) {
        let user = seed_user(db, "owner").await;
        let organization = org::create_personal(db, user, "owner@example.test")
            .await
            .unwrap();
        let ctx = OrgContext::resolve(db, user, organization.id)
            .await
            .unwrap();
        let master = crypto::encryption::generate_key();
        let project = project::create(db, &ctx, "Acme API", None, &master)
            .await
            .unwrap();
        let dev = project::environments(db, &ctx, project.id).await.unwrap()[0].id;

        let policy_id: Uuid = sqlx::query_scalar(
            "INSERT INTO oidc_trust_policies
               (org_id, name, issuer, subject, audience, ttl_seconds, created_by)
             VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id",
        )
        .bind(organization.id)
        .bind("ci")
        .bind(issuer)
        .bind(subject)
        .bind(audience)
        .bind(900_i64)
        .bind(user)
        .fetch_one(&db.pool)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO oidc_policy_scopes (policy_id, project_id, environment_id, capability)
             VALUES ($1,$2,$3,'read')",
        )
        .bind(policy_id)
        .bind(project.id)
        .bind(dev)
        .execute(&db.pool)
        .await
        .unwrap();

        (ctx, policy_id, organization.slug)
    }

    #[sqlx::test]
    async fn a_workflow_token_becomes_a_short_lived_identity(pool: PgPool) {
        let db = Database::from_pool(pool);
        let provider = provider("k1").await;
        let (ctx, policy_id, org) = policy_for(
            &db,
            &provider.issuer,
            "repo:acme/api:ref:refs/heads/main",
            "https://enveil.example",
        )
        .await;

        let token = provider.token(
            "repo:acme/api:ref:refs/heads/main",
            "https://enveil.example",
            600,
        );
        let minted = exchange(&db, &JwksCache::unguarded(), &org, &token)
            .await
            .unwrap();

        assert!(minted.token.starts_with("evl_"));
        // Short-lived is the whole point: nothing durable is left in the CI
        // provider's secret store.
        let expires = minted.identity.expires_at.expect("an exchange must expire");
        assert!(expires <= chrono::Utc::now() + chrono::Duration::seconds(901));
        assert_eq!(minted.identity.scopes.len(), 1);

        // Named for the workflow, and linked back to the policy that allowed it.
        assert_eq!(minted.identity.name, "repo:acme/api:ref:refs/heads/main");
        let linked: Option<Uuid> =
            sqlx::query_scalar("SELECT oidc_policy_id FROM machine_identities WHERE id = $1")
                .bind(minted.identity.id)
                .fetch_one(&db.pool)
                .await
                .unwrap();
        assert_eq!(linked, Some(policy_id));

        // And it works: the identity can actually reach what it was granted.
        let (identity, resolved) = machine_identity::authenticate(&db, &minted.token)
            .await
            .unwrap();
        assert_eq!(resolved.org_id(), ctx.org_id());
        assert!(identity.is_active(chrono::Utc::now()));
    }

    /// Serve `body` on every path and count the requests.
    async fn issuer_answering(body: String) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = hits.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let body = body.replace("ISSUER", &issuer);
        let router = axum::Router::new().fallback(move || {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let body = body.clone();
            async move { body }
        });
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (issuer, hits)
    }

    #[tokio::test]
    async fn an_endless_issuer_document_is_cut_off() {
        let padding = " ".repeat(MAX_DOCUMENT_BYTES);
        let (issuer, _) = issuer_answering(format!(
            r#"{{"jwks_uri":"ISSUER/jwks","keys":[]}}{padding}"#
        ))
        .await;
        let refused = JwksCache::unguarded().keys_for(&issuer, false).await;
        assert!(
            matches!(&refused, Err(AppError::Internal(m)) if m.contains("too large")),
            "{refused:?}"
        );
    }

    #[tokio::test]
    async fn made_up_key_ids_do_not_each_reach_the_issuer() {
        let (issuer, hits) =
            issuer_answering(r#"{"jwks_uri":"ISSUER/jwks","keys":[]}"#.to_string()).await;
        let cache = JwksCache::unguarded();
        for _ in 0..5 {
            cache.keys_for(&issuer, false).await.unwrap();
            cache.keys_for(&issuer, true).await.unwrap();
        }
        // Discovery and the key set, once.
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn parallel_exchanges_and_a_failing_issuer_cost_one_fetch() {
        let (issuer, hits) =
            issuer_answering(r#"{"jwks_uri":"ISSUER/jwks","keys":[]}"#.to_string()).await;
        let cache = JwksCache::unguarded();
        let asked: Vec<_> = (0..8)
            .map(|_| {
                let (cache, issuer) = (cache.clone(), issuer.clone());
                tokio::spawn(async move { cache.keys_for(&issuer, false).await.is_ok() })
            })
            .collect();
        for ok in asked {
            assert!(ok.await.unwrap());
        }
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);

        let (broken, hits) = issuer_answering("not json".to_string()).await;
        for _ in 0..5 {
            assert!(cache.keys_for(&broken, false).await.is_err());
        }
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_caller_who_hangs_up_leaves_the_answer_and_blocks_nobody() {
        let (issuer, hits) =
            issuer_answering(r#"{"jwks_uri":"ISSUER/jwks","keys":[]}"#.to_string()).await;
        let cache = JwksCache::unguarded();
        let entry = Arc::<Issuer>::default();
        let seeded = (issuer.clone(), entry.clone());
        cache.issuers.lock().unwrap().extend([seeded]);

        // The caller gives up before the issuer is even asked.
        let held = entry.asking.lock().await;
        let asked = tokio::time::timeout(Duration::from_millis(20), cache.keys_for(&issuer, false));
        assert!(asked.await.is_err());
        drop(held);
        tokio::time::timeout(Duration::from_secs(5), async {
            while entry.known(false).is_none() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the answer is kept");
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);

        // Someone else is asking the issuer: the cached keys still serve.
        let _asking = entry.asking.lock().await;
        let cached = cache.keys_for(&issuer, false);
        tokio::time::timeout(Duration::from_secs(1), cached)
            .await
            .expect("not blocked")
            .unwrap();
    }

    #[sqlx::test]
    async fn a_token_minted_for_another_service_is_refused(pool: PgPool) {
        let db = Database::from_pool(pool);
        let provider = provider("k1").await;
        let (_, _, org) = policy_for(
            &db,
            &provider.issuer,
            "repo:acme/api:ref:refs/heads/main",
            "https://enveil.example",
        )
        .await;

        // The audience is what stops a token the workflow legitimately holds
        // for some other service being replayed here.
        let token = provider.token(
            "repo:acme/api:ref:refs/heads/main",
            "https://somewhere-else.example",
            600,
        );
        assert!(matches!(
            exchange(&db, &JwksCache::unguarded(), &org, &token).await,
            Err(AppError::Unauthorized)
        ));
    }

    #[sqlx::test]
    async fn a_subject_outside_the_policy_is_refused(pool: PgPool) {
        let db = Database::from_pool(pool);
        let provider = provider("k1").await;
        let (_, _, org) = policy_for(
            &db,
            &provider.issuer,
            "repo:acme/api:ref:refs/heads/main",
            "https://enveil.example",
        )
        .await;

        for subject in [
            "repo:acme/api:ref:refs/heads/attacker",
            "repo:acme/api-staging:ref:refs/heads/main",
            "repo:evil/api:ref:refs/heads/main",
        ] {
            let token = provider.token(subject, "https://enveil.example", 600);
            assert!(
                matches!(
                    exchange(&db, &JwksCache::unguarded(), &org, &token).await,
                    Err(AppError::Unauthorized)
                ),
                "{subject} must not be accepted"
            );
        }
    }

    #[sqlx::test]
    async fn a_token_from_an_unregistered_issuer_is_refused(pool: PgPool) {
        let db = Database::from_pool(pool);
        let registered = provider("k1").await;
        let stranger = provider("k1").await;
        let (_, _, org) = policy_for(
            &db,
            &registered.issuer,
            "repo:acme/api:ref:refs/heads/main",
            "https://enveil.example",
        )
        .await;

        // Anyone can run an OIDC provider. Only registered ones count.
        let token = stranger.token(
            "repo:acme/api:ref:refs/heads/main",
            "https://enveil.example",
            600,
        );
        assert!(matches!(
            exchange(&db, &JwksCache::unguarded(), &org, &token).await,
            Err(AppError::Unauthorized)
        ));
    }

    #[sqlx::test]
    async fn a_token_signed_by_the_wrong_key_is_refused(pool: PgPool) {
        let db = Database::from_pool(pool);
        let real = provider("k1").await;
        let forger = provider("k1").await;
        let (_, _, org) = policy_for(
            &db,
            &real.issuer,
            "repo:acme/api:ref:refs/heads/main",
            "https://enveil.example",
        )
        .await;

        // Same issuer string, same key id, different key: the signature is the
        // only thing that decides, and it must be the thing that decides.
        let mut claims = serde_json::json!({
            "iss": real.issuer,
            "sub": "repo:acme/api:ref:refs/heads/main",
            "aud": "https://enveil.example",
            "exp": (chrono::Utc::now() + chrono::Duration::seconds(600)).timestamp(),
        });
        claims["iss"] = serde_json::Value::String(real.issuer.clone());
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        header.kid = Some("k1".to_string());
        let forged = jsonwebtoken::encode(&header, &claims, &forger.encoding).unwrap();

        assert!(matches!(
            exchange(&db, &JwksCache::unguarded(), &org, &forged).await,
            Err(AppError::Unauthorized)
        ));
    }

    #[sqlx::test]
    async fn an_expired_token_is_refused(pool: PgPool) {
        let db = Database::from_pool(pool);
        let provider = provider("k1").await;
        let (_, _, org) = policy_for(
            &db,
            &provider.issuer,
            "repo:acme/api:ref:refs/heads/main",
            "https://enveil.example",
        )
        .await;

        let token = provider.token(
            "repo:acme/api:ref:refs/heads/main",
            "https://enveil.example",
            -120,
        );
        assert!(matches!(
            exchange(&db, &JwksCache::unguarded(), &org, &token).await,
            Err(AppError::Unauthorized)
        ));
    }

    #[sqlx::test]
    async fn a_wildcard_policy_admits_every_branch_but_only_that_repository(pool: PgPool) {
        let db = Database::from_pool(pool);
        let provider = provider("k1").await;
        let (_, _, org) = policy_for(
            &db,
            &provider.issuer,
            "repo:acme/api:*",
            "https://enveil.example",
        )
        .await;

        for subject in [
            "repo:acme/api:ref:refs/heads/main",
            "repo:acme/api:environment:prod",
        ] {
            let token = provider.token(subject, "https://enveil.example", 600);
            assert!(
                exchange(&db, &JwksCache::unguarded(), &org, &token)
                    .await
                    .is_ok(),
                "{subject} is inside the policy"
            );
        }

        let token = provider.token(
            "repo:acme/api-staging:ref:refs/heads/main",
            "https://enveil.example",
            600,
        );
        assert!(
            matches!(
                exchange(&db, &JwksCache::unguarded(), &org, &token).await,
                Err(AppError::Unauthorized)
            ),
            "a neighbouring repository must not be admitted by a `:*` policy"
        );
    }

    impl FakeProvider {
        /// Signs whatever claims it is given.
        fn sign(&self, claims: &serde_json::Value) -> String {
            let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
            header.kid = Some(self.kid.clone());
            jsonwebtoken::encode(&header, claims, &self.encoding).expect("sign")
        }
    }

    /// A projected service account token as a k3s API server mints it: `aud`
    /// is a list, `nbf` is set, and a `kubernetes.io` object names the pod.
    fn service_account_claims(
        issuer: &str,
        subject: &str,
        audiences: &[&str],
        not_before: i64,
    ) -> serde_json::Value {
        let now = chrono::Utc::now().timestamp();
        serde_json::json!({
            "iss": issuer,
            "sub": subject,
            "aud": audiences,
            "exp": now + 600,
            "iat": now,
            "nbf": now + not_before,
            "jti": Uuid::new_v4().to_string(),
            "kubernetes.io": {
                "namespace": "smiet",
                "node": {"name": "worker-1", "uid": Uuid::new_v4().to_string()},
                "pod": {"name": "enveil-sync-29000000-abcde", "uid": Uuid::new_v4().to_string()},
                "serviceaccount": {"name": "enveil-sync", "uid": Uuid::new_v4().to_string()},
            },
        })
    }

    #[sqlx::test]
    async fn a_kubernetes_service_account_token_is_exchanged(pool: PgPool) {
        let db = Database::from_pool(pool);
        let provider = provider("k8s-key").await;
        let subject = "system:serviceaccount:smiet:enveil-sync";
        let audience = "https://enveil.example";
        let (_, _, org) = policy_for(&db, &provider.issuer, subject, audience).await;
        let jwks = JwksCache::unguarded();

        // `aud` is a list that names enveil among others.
        let token = provider.sign(&service_account_claims(
            &provider.issuer,
            subject,
            &["https://kubernetes.default.svc.cluster.local", audience],
            0,
        ));
        let minted = exchange(&db, &jwks, &org, &token).await.unwrap();
        assert_eq!(minted.identity.name, subject);
        assert!(minted.identity.expires_at.is_some());

        // The same file read again by a second process is a replay.
        assert!(matches!(
            exchange(&db, &jwks, &org, &token).await,
            Err(AppError::Unauthorized)
        ));

        let refused = [
            // Minted for the API server only.
            service_account_claims(
                &provider.issuer,
                subject,
                &["https://kubernetes.default.svc.cluster.local"],
                0,
            ),
            // Not valid yet, beyond the clock-skew leeway.
            service_account_claims(&provider.issuer, subject, &[audience], 600),
            // Another service account in the same namespace.
            service_account_claims(
                &provider.issuer,
                "system:serviceaccount:smiet:default",
                &[audience],
                0,
            ),
        ];
        for claims in refused {
            assert!(
                matches!(
                    exchange(&db, &jwks, &org, &provider.sign(&claims)).await,
                    Err(AppError::Unauthorized)
                ),
                "{claims} must be refused"
            );
        }
    }

    #[sqlx::test]
    async fn a_namespace_wildcard_admits_only_that_namespace(pool: PgPool) {
        let db = Database::from_pool(pool);
        let provider = provider("k8s-key").await;
        let audience = "https://enveil.example";
        let (_, _, org) = policy_for(
            &db,
            &provider.issuer,
            "system:serviceaccount:smiet:*",
            audience,
        )
        .await;
        let jwks = JwksCache::unguarded();

        let inside = service_account_claims(
            &provider.issuer,
            "system:serviceaccount:smiet:enveil-sync",
            &[audience],
            0,
        );
        assert!(
            exchange(&db, &jwks, &org, &provider.sign(&inside))
                .await
                .is_ok()
        );

        // A namespace whose name merely starts the same way.
        let neighbour = service_account_claims(
            &provider.issuer,
            "system:serviceaccount:smiet-staging:enveil-sync",
            &[audience],
            0,
        );
        assert!(matches!(
            exchange(&db, &jwks, &org, &provider.sign(&neighbour)).await,
            Err(AppError::Unauthorized)
        ));
    }

    #[sqlx::test]
    async fn a_policy_for_one_environment_reaches_only_that_environment(pool: PgPool) {
        use crate::server::mcp::{EnvironmentInput, McpTools};
        use crate::server::test_support::{TEST_MASTER_KEY, test_state};
        use crate::server::{api_v1, secret};
        use enveil_core::identity::Principal;

        let db = Database::from_pool(pool);
        let provider = provider("k8s-key").await;
        let user = seed_user(&db, "owner").await;
        let organization = org::create_personal(&db, user, "owner@example.test")
            .await
            .unwrap();
        let ctx = OrgContext::resolve(&db, user, organization.id)
            .await
            .unwrap();
        let project = project::create(&db, &ctx, "Smiet", None, &TEST_MASTER_KEY)
            .await
            .unwrap();
        let environments = project::environments(&db, &ctx, project.id).await.unwrap();
        let id_of = |slug: &str| environments.iter().find(|e| e.slug == slug).unwrap().id;
        for (slug, value) in [("dev", "dev-only-value"), ("prod", "prod-value")] {
            secret::set(
                &db,
                &ctx,
                Principal::User(user),
                project.id,
                id_of(slug),
                "API_KEY",
                value,
                &TEST_MASTER_KEY,
                None,
            )
            .await
            .unwrap();
        }

        // Registered through the same path the settings page uses, then
        // listed back: the stored policy keeps its one environment.
        let prod_only = [Scope {
            project_id: project.id,
            environment_id: Some(id_of("prod")),
            capability: Capability::Read,
        }];
        create_policy(
            &db,
            &ctx,
            "smiet sync",
            "https://k8s.example",
            "system:serviceaccount:smiet:enveil-sync",
            "https://enveil.example",
            &prod_only,
            None,
        )
        .await
        .unwrap();
        let listed = list_policies(&db, &ctx).await.unwrap();
        assert_eq!(listed[0].scopes, prod_only);
        assert_eq!(listed[0].refused, None);

        // The same scope under the fake provider's issuer, which
        // `create_policy` would refuse for being plain http.
        sqlx::query("UPDATE oidc_trust_policies SET issuer = $1 WHERE org_id = $2")
            .bind(&provider.issuer)
            .bind(organization.id)
            .execute(&db.pool)
            .await
            .unwrap();
        let token = provider.sign(&service_account_claims(
            &provider.issuer,
            "system:serviceaccount:smiet:enveil-sync",
            &["https://enveil.example"],
            0,
        ));
        let minted = exchange(&db, &JwksCache::unguarded(), &organization.slug, &token)
            .await
            .unwrap();
        assert_eq!(minted.identity.scopes, prod_only);

        // The token API: prod exports, dev is refused without a value.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!(
            "http://{}/api/v1/projects/{}/environments",
            listener.local_addr().unwrap(),
            project.slug
        );
        let router = api_v1::router(test_state(db.clone()), false);
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let http = reqwest::Client::new();
        let export = |environment: &str| {
            http.get(format!("{base}/{environment}/export"))
                .bearer_auth(&minted.token)
                .send()
        };
        let prod = export("prod").await.unwrap();
        assert_eq!(prod.status(), 200);
        assert!(prod.text().await.unwrap().contains("API_KEY=prod-value"));
        let dev = export("dev").await.unwrap();
        assert!(!dev.status().is_success(), "{}", dev.status());
        assert!(!dev.text().await.unwrap().contains("dev-only-value"));

        // MCP reaches secrets through the same check.
        let tools = McpTools::new(test_state(db.clone()));
        let parts = || {
            axum::http::Request::builder()
                .header("authorization", format!("Bearer {}", minted.token))
                .body(())
                .unwrap()
                .into_parts()
                .0
        };
        let call = |environment: &str| {
            tools.export_environment(
                rmcp::handler::server::tool::Extension(parts()),
                rmcp::handler::server::wrapper::Parameters(EnvironmentInput {
                    project: project.slug.clone(),
                    environment: environment.to_string(),
                }),
            )
        };
        assert!(call("prod").await.is_ok());
        let refused = call("dev").await.unwrap_err();
        assert!(!format!("{refused:?}").contains("dev-only-value"));
    }

    #[sqlx::test]
    async fn mcp_registers_a_policy_through_the_dashboards_path(pool: PgPool) {
        use crate::models::org::Role;
        use crate::server::api_key;
        use crate::server::mcp::{McpTools, TrustPolicyInput};
        use crate::server::test_support::{TEST_MASTER_KEY, test_state};
        use rmcp::handler::server::tool::Extension;
        use rmcp::handler::server::wrapper::Parameters;

        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let member = seed_user(&db, "member").await;
        // The owner's personal organization exists too, so a policy landing
        // there instead of in the team the key was minted for is caught.
        let personal = org::create_personal(&db, owner, "owner@example.test")
            .await
            .unwrap();
        let team = org::create(&db, owner, "Acme").await.unwrap();
        org::add_member(&db, team.id, member, Role::Member)
            .await
            .unwrap();
        let owner_ctx = OrgContext::resolve(&db, owner, team.id).await.unwrap();
        let member_ctx = OrgContext::resolve(&db, member, team.id).await.unwrap();
        let project = project::create(&db, &owner_ctx, "Smiet", None, &TEST_MASTER_KEY)
            .await
            .unwrap();
        let prod = project::environments(&db, &owner_ctx, project.id)
            .await
            .unwrap()
            .into_iter()
            .find(|e| e.slug == "prod")
            .unwrap()
            .id;
        let (owner_key, _) = api_key::create(&db, &owner_ctx, "agent").await.unwrap();
        let (member_key, _) = api_key::create(&db, &member_ctx, "agent").await.unwrap();

        let tools = McpTools::new(test_state(db.clone()));
        let parts = |token: &str| {
            axum::http::Request::builder()
                .header("authorization", format!("Bearer {token}"))
                .body(())
                .unwrap()
                .into_parts()
                .0
        };
        let create = |token: &str, subject: &str| {
            tools.trust_policy_create(
                Extension(parts(token)),
                Parameters(TrustPolicyInput {
                    issuer: "https://k8s.example".to_string(),
                    subject: subject.to_string(),
                    audience: "https://enveil.example".to_string(),
                    project: project.slug.clone(),
                    environment: Some("prod".to_string()),
                    access: None,
                    name: None,
                }),
            )
        };

        // A member may not register one: it is a standing grant.
        let refused = create(&member_key, "system:serviceaccount:smiet:enveil-sync")
            .await
            .unwrap_err();
        assert!(format!("{refused:?}").contains("admin"), "{refused:?}");
        // Nor may an owner register a wildcard that names no owner.
        assert!(create(&owner_key, "system:serviceaccount:*").await.is_err());
        assert!(list_policies(&db, &owner_ctx).await.unwrap().is_empty());

        create(&owner_key, "system:serviceaccount:smiet:enveil-sync")
            .await
            .unwrap();
        let listed = list_policies(&db, &owner_ctx).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(
            listed[0].scopes,
            [Scope {
                project_id: project.id,
                environment_id: Some(prod),
                capability: Capability::Read,
            }]
        );
        let personal_ctx = OrgContext::resolve(&db, owner, personal.id).await.unwrap();
        assert!(list_policies(&db, &personal_ctx).await.unwrap().is_empty());

        // Recorded in the team's trail, once: refusals write nothing.
        let recorded: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_events WHERE org_id = $1 AND action = 'trust_policy_created'",
        )
        .bind(team.id)
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert_eq!(recorded, 1);

        // Any member can see it, with the environment by slug.
        let shown = tools
            .trust_policy_list(Extension(parts(&member_key)))
            .await
            .unwrap();
        let shown = serde_json::to_string(&shown).unwrap();
        assert!(
            shown.contains(&format!("read on {}/prod", project.slug)),
            "{shown}"
        );
        assert!(shown.contains("refused: no"), "{shown}");
    }

    #[sqlx::test]
    async fn a_policy_naming_only_the_kind_of_subject_is_refused(pool: PgPool) {
        let db = Database::from_pool(pool);
        let provider = provider("k8s-key").await;
        let (ctx, _, org) = policy_for(
            &db,
            &provider.issuer,
            "system:serviceaccount:smiet:enveil-sync",
            "https://enveil.example",
        )
        .await;
        let scopes = scopes_for(&db, list_policies(&db, &ctx).await.unwrap()[0].id)
            .await
            .unwrap();

        for subject in ["repo:*", "system:serviceaccount:*", "system:*"] {
            let result = create_policy(
                &db,
                &ctx,
                "too broad",
                "https://k8s.example",
                subject,
                "https://enveil.example",
                &scopes,
                None,
            )
            .await;
            assert!(
                matches!(result, Err(AppError::Validation(_))),
                "{subject} must be refused"
            );
        }

        // One stored before the rule existed: it matches nothing now, and the
        // listing says why instead of hiding it.
        sqlx::query("UPDATE oidc_trust_policies SET subject = 'system:serviceaccount:*'")
            .execute(&db.pool)
            .await
            .unwrap();
        let token = provider.sign(&service_account_claims(
            &provider.issuer,
            "system:serviceaccount:smiet:enveil-sync",
            &["https://enveil.example"],
            0,
        ));
        assert!(matches!(
            exchange(&db, &JwksCache::unguarded(), &org, &token).await,
            Err(AppError::Unauthorized)
        ));
        let listed = list_policies(&db, &ctx).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].subject, "system:serviceaccount:*");
        assert!(
            listed[0]
                .refused
                .as_deref()
                .is_some_and(|reason| reason.contains("kind of subject")),
            "{:?}",
            listed[0].refused
        );
    }

    #[sqlx::test]
    async fn withdrawing_trust_revokes_what_it_issued(pool: PgPool) {
        let db = Database::from_pool(pool);
        let provider = provider("k1").await;
        let (ctx, policy_id, org) = policy_for(
            &db,
            &provider.issuer,
            "repo:acme/api:ref:refs/heads/main",
            "https://enveil.example",
        )
        .await;

        let token = provider.token(
            "repo:acme/api:ref:refs/heads/main",
            "https://enveil.example",
            600,
        );
        let minted = exchange(&db, &JwksCache::unguarded(), &org, &token)
            .await
            .unwrap();
        assert!(
            machine_identity::authenticate(&db, &minted.token)
                .await
                .is_ok()
        );

        delete_policy(&db, &ctx, policy_id).await.unwrap();

        // Deleting the policy has to stop the credentials it already handed
        // out, or "revoked" means "revoked in fifteen minutes".
        assert!(matches!(
            machine_identity::authenticate(&db, &minted.token).await,
            Err(AppError::Unauthorized)
        ));
    }

    #[sqlx::test]
    async fn policies_must_be_narrow_to_be_accepted(pool: PgPool) {
        let db = Database::from_pool(pool);
        let user = seed_user(&db, "owner").await;
        let organization = org::create_personal(&db, user, "owner@example.test")
            .await
            .unwrap();
        let ctx = OrgContext::resolve(&db, user, organization.id)
            .await
            .unwrap();
        let master = crypto::encryption::generate_key();
        let project = project::create(&db, &ctx, "Acme API", None, &master)
            .await
            .unwrap();
        let scopes = vec![Scope {
            project_id: project.id,
            environment_id: None,
            capability: Capability::Read,
        }];

        let cases: [(&str, &str, &str, &str); 4] = [
            (
                "http://token.actions.githubusercontent.com",
                "repo:acme/api:*",
                "https://enveil.example",
                "discovery and key fetching happen over the issuer URL",
            ),
            (
                "https://token.actions.githubusercontent.com",
                "repo:acme/api*",
                "https://enveil.example",
                "an unanchored wildcard also matches other repositories",
            ),
            (
                "https://token.actions.githubusercontent.com",
                "*",
                "https://enveil.example",
                "matching every subject is not a trust policy",
            ),
            (
                "https://token.actions.githubusercontent.com",
                "repo:acme/api:*",
                "",
                "without an audience a token for another service would work here",
            ),
        ];

        for (issuer, subject, audience, why) in cases {
            let result =
                create_policy(&db, &ctx, "ci", issuer, subject, audience, &scopes, None).await;
            assert!(result.is_err(), "should be refused: {why}");
        }

        // And the narrow form is accepted.
        create_policy(
            &db,
            &ctx,
            "ci",
            "https://token.actions.githubusercontent.com",
            "repo:acme/api:*",
            "https://enveil.example",
            &scopes,
            None,
        )
        .await
        .unwrap();
    }

    #[sqlx::test]
    async fn a_token_is_exchanged_only_once(pool: PgPool) {
        let db = Database::from_pool(pool);
        let provider = provider("k1").await;
        let subject = "repo:acme/api:ref:refs/heads/main";
        let (_, _, org) =
            policy_for(&db, &provider.issuer, subject, "https://enveil.example").await;

        let token = provider.token(subject, "https://enveil.example", 600);
        let jwks = JwksCache::unguarded();
        exchange(&db, &jwks, &org, &token).await.unwrap();
        assert!(matches!(
            exchange(&db, &jwks, &org, &token).await,
            Err(AppError::Unauthorized)
        ));
    }

    #[sqlx::test]
    async fn a_token_inside_the_leeway_is_still_exchanged_only_once(pool: PgPool) {
        let db = Database::from_pool(pool);
        let provider = provider("k1").await;
        let subject = "repo:acme/api:ref:refs/heads/main";
        let (_, _, org) =
            policy_for(&db, &provider.issuer, subject, "https://enveil.example").await;

        // Past `exp` but inside the clock-skew leeway, so still accepted once.
        // Its replay record must outlive `exp` too, or the second try passes.
        let token = provider.token(subject, "https://enveil.example", -30);
        let jwks = JwksCache::unguarded();
        exchange(&db, &jwks, &org, &token).await.unwrap();
        assert!(matches!(
            exchange(&db, &jwks, &org, &token).await,
            Err(AppError::Unauthorized)
        ));
    }

    #[sqlx::test]
    async fn another_organization_cannot_claim_or_block_a_workflow(pool: PgPool) {
        let db = Database::from_pool(pool);
        let provider = provider("k1").await;
        let subject = "repo:acme/api:ref:refs/heads/main";
        let (ctx, _, org) =
            policy_for(&db, &provider.issuer, subject, "https://enveil.example").await;

        // Another organization registers a policy for the same workflow.
        let other = seed_user(&db, "other").await;
        let other_org = org::create_personal(&db, other, "other@example.test")
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO oidc_trust_policies
               (org_id, name, issuer, subject, audience, ttl_seconds, created_by)
             VALUES ($1,'ci',$2,$3,'https://enveil.example',900,$4)",
        )
        .bind(other_org.id)
        .bind(&provider.issuer)
        .bind(subject)
        .bind(other)
        .execute(&db.pool)
        .await
        .unwrap();

        // The workflow names its own organization and still lands there.
        let token = provider.token(subject, "https://enveil.example", 600);
        let minted = exchange(&db, &JwksCache::unguarded(), &org, &token)
            .await
            .unwrap();
        let (_, resolved) = machine_identity::authenticate(&db, &minted.token)
            .await
            .unwrap();
        assert_eq!(resolved.org_id(), ctx.org_id());
    }

    #[sqlx::test]
    async fn an_organization_without_a_matching_policy_is_refused(pool: PgPool) {
        let db = Database::from_pool(pool);
        let provider = provider("k1").await;
        let subject = "repo:acme/api:ref:refs/heads/main";
        policy_for(&db, &provider.issuer, subject, "https://enveil.example").await;
        let other = seed_user(&db, "other").await;
        let other_org = org::create_personal(&db, other, "other@example.test")
            .await
            .unwrap();

        let token = provider.token(subject, "https://enveil.example", 600);
        for slug in [other_org.slug.as_str(), "no-such-org"] {
            assert!(matches!(
                exchange(&db, &JwksCache::unguarded(), slug, &token).await,
                Err(AppError::Unauthorized)
            ));
        }
    }

    #[test]
    fn issuer_urls_must_be_public_https() {
        let jwks = JwksCache::new();
        for url in [
            "http://token.actions.githubusercontent.com/.well-known/jwks",
            "https://127.0.0.1/jwks",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.5/jwks",
            "https://[::1]/jwks",
            "https://[::ffff:127.0.0.1]/jwks",
            "file:///etc/passwd",
        ] {
            assert!(jwks.check_url(url).is_err(), "{url} must be refused");
        }
        jwks.check_url("https://token.actions.githubusercontent.com/.well-known/jwks")
            .unwrap();
    }

    #[tokio::test]
    async fn a_name_resolving_to_a_private_address_is_refused() {
        use reqwest::dns::Resolve as _;
        use std::str::FromStr as _;

        let name = reqwest::dns::Name::from_str("localhost").unwrap();
        assert!(PublicOnly.resolve(name).await.is_err());
    }

    #[sqlx::test]
    async fn a_loopback_issuer_is_never_fetched(pool: PgPool) {
        let db = Database::from_pool(pool);
        let provider = provider("k1").await;
        let subject = "repo:acme/api:ref:refs/heads/main";
        let (_, _, org) =
            policy_for(&db, &provider.issuer, subject, "https://enveil.example").await;

        // The same setup that succeeds unguarded fails with the guard on.
        let token = provider.token(subject, "https://enveil.example", 600);
        assert!(matches!(
            exchange(&db, &JwksCache::new(), &org, &token).await,
            Err(AppError::Unauthorized)
        ));
    }
}
