//! Machine identity store: minting, authenticating and revoking agent
//! credentials.
//!
//! Authority is checked twice, and the two checks answer different questions.
//! The [`OrgContext`] answers "is this tenant still reachable at all" — it is
//! resolved through the member who minted the identity, so an agent stops
//! working when its creator leaves the organization, without anyone having to
//! remember to revoke it. The scope list then answers "may this identity touch
//! this environment", which membership alone cannot express.
//!
//! Neither check subsumes the other, so both run.

use chrono::{DateTime, Utc};
use oxconf_core::identity::{Capability, MACHINE_TOKEN_PREFIX, MachineIdentity, Scope};
use uuid::Uuid;

use crate::models::AppError;
use crate::models::org::Role;
use crate::server::db::Database;
use crate::server::org_context::OrgContext;

type Ts = DateTime<Utc>;

/// A freshly minted identity. The token is returned exactly once — only its
/// hash is stored, so it cannot be recovered afterwards.
pub struct NewMachineIdentity {
    pub token: String,
    pub identity: MachineIdentity,
}

/// Redacts the token rather than deriving `Debug`.
///
/// A derived one would put a live credential into any log line, panic message
/// or test failure that formats this struct — which is exactly the accident
/// this crate exists to prevent.
impl std::fmt::Debug for NewMachineIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewMachineIdentity")
            .field("token", &"<redacted>")
            .field("identity", &self.identity)
            .finish()
    }
}

/// Mint an identity with an explicit scope list.
///
/// Admin or above: issuing a credential that can read production secrets is an
/// administrative act, not something an ordinary member should do unattended.
/// `ttl_seconds` is a lifetime, not an instant: the expiry is computed by the
/// database clock, the way API keys already do it, so a client with a skewed
/// clock cannot mint a credential that outlives what was asked for. `None`
/// makes the identity permanent.
pub async fn create(
    db: &Database,
    ctx: &OrgContext,
    name: &str,
    scopes: &[Scope],
    ttl_seconds: Option<f64>,
) -> Result<NewMachineIdentity, AppError> {
    ctx.require_role(Role::Admin)?;

    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(AppError::Validation(
            "Identity name must be 1–64 characters".to_string(),
        ));
    }
    // An identity with no scopes can do nothing, which is more likely a
    // mistake in the calling form than a deliberate choice. Refusing beats
    // handing someone a token that silently fails on first use.
    if scopes.is_empty() {
        return Err(AppError::Validation(
            "An identity needs at least one scope; it could otherwise do nothing".to_string(),
        ));
    }

    let token = crypto::generate_prefixed_api_key(MACHINE_TOKEN_PREFIX)
        .map_err(|e| AppError::Internal(format!("Could not generate token: {e}")))?;
    let prefix = crypto::prefixed_api_key_prefix(&token, MACHINE_TOKEN_PREFIX)
        .ok_or_else(|| AppError::Internal("Generated token has no prefix".to_string()))?;
    let token_hash = crypto::hash_api_key(&token);

    let mut tx = db.pool.begin().await?;

    // A NULL ttl makes the interval NULL and the identity permanent.
    let row = sqlx::query!(
        r#"INSERT INTO machine_identities (org_id, name, prefix, token_hash, created_by, expires_at)
           VALUES ($1, $2, $3, $4, $5, NOW() + make_interval(secs => $6))
           RETURNING id,
                     created_at as "created_at: Ts",
                     expires_at as "expires_at: Ts""#,
        ctx.org_id(),
        name,
        prefix,
        token_hash,
        ctx.user_id(),
        ttl_seconds,
    )
    .fetch_one(&mut *tx)
    .await?;

    for scope in scopes {
        // Every scoped project must belong to this organization, or an admin
        // could mint an identity pointing at another tenant's project.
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

        // Likewise the environment must belong to the project it is scoped under.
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
            r#"INSERT INTO machine_identity_scopes
                 (identity_id, project_id, environment_id, capability)
               VALUES ($1, $2, $3, $4)
               ON CONFLICT DO NOTHING"#,
            row.id,
            scope.project_id,
            scope.environment_id,
            capability_str(scope.capability),
        )
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;

    Ok(NewMachineIdentity {
        token,
        identity: MachineIdentity {
            id: row.id,
            org_id: ctx.org_id(),
            name: name.to_string(),
            prefix,
            scopes: scopes.to_vec(),
            created_at: row.created_at,
            created_by: ctx.user_id(),
            expires_at: row.expires_at,
            last_used_at: None,
            revoked_at: None,
        },
    })
}

/// Resolve a presented token to a live identity and the tenant it acts in.
///
/// Returns `Unauthorized` for an unknown, revoked or expired token, and for one
/// whose creator is no longer a member — all four are the same answer from
/// outside, because distinguishing them tells a caller which of their guesses
/// was closest.
pub async fn authenticate(
    db: &Database,
    token: &str,
) -> Result<(MachineIdentity, OrgContext), AppError> {
    let token_hash = crypto::hash_api_key(token);

    let row = sqlx::query!(
        r#"SELECT id, org_id, name, prefix, created_by,
                  created_at as "created_at: Ts",
                  expires_at as "expires_at: Ts",
                  last_used_at as "last_used_at: Ts",
                  revoked_at as "revoked_at: Ts"
           FROM machine_identities WHERE token_hash = $1"#,
        token_hash
    )
    .fetch_optional(&db.pool)
    .await?
    .ok_or(AppError::Unauthorized)?;

    let scopes = load_scopes(db, row.id).await?;

    let identity = MachineIdentity {
        id: row.id,
        org_id: row.org_id,
        name: row.name,
        prefix: row.prefix,
        scopes,
        created_at: row.created_at,
        created_by: row.created_by,
        expires_at: row.expires_at,
        last_used_at: row.last_used_at,
        revoked_at: row.revoked_at,
    };

    if !identity.is_active(Utc::now()) {
        return Err(AppError::Unauthorized);
    }

    // The creator's membership is what keeps the identity inside a tenant, so
    // losing that membership takes the agent's access with it.
    let ctx = OrgContext::resolve(db, identity.created_by, identity.org_id)
        .await
        .map_err(|_| AppError::Unauthorized)?;

    // Best-effort: a failed touch must not fail the request it describes.
    if let Err(error) = sqlx::query!(
        "UPDATE machine_identities SET last_used_at = NOW() WHERE id = $1",
        identity.id
    )
    .execute(&db.pool)
    .await
    {
        tracing::warn!(%error, identity = %identity.id, "could not record identity use");
    }

    Ok((identity, ctx))
}

pub async fn list(db: &Database, ctx: &OrgContext) -> Result<Vec<MachineIdentity>, AppError> {
    let rows = sqlx::query!(
        r#"SELECT id, org_id, name, prefix, created_by,
                  created_at as "created_at: Ts",
                  expires_at as "expires_at: Ts",
                  last_used_at as "last_used_at: Ts",
                  revoked_at as "revoked_at: Ts"
           FROM machine_identities
           WHERE org_id = $1
           ORDER BY created_at DESC"#,
        ctx.org_id()
    )
    .fetch_all(&db.pool)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let scopes = load_scopes(db, row.id).await?;
        out.push(MachineIdentity {
            id: row.id,
            org_id: row.org_id,
            name: row.name,
            prefix: row.prefix,
            scopes,
            created_at: row.created_at,
            created_by: row.created_by,
            expires_at: row.expires_at,
            last_used_at: row.last_used_at,
            revoked_at: row.revoked_at,
        });
    }
    Ok(out)
}

/// Revoke an identity. Kept as a row with `revoked_at` set rather than deleted,
/// so the audit trail still resolves the actor id of everything it did.
pub async fn revoke(db: &Database, ctx: &OrgContext, identity_id: Uuid) -> Result<(), AppError> {
    ctx.require_role(Role::Admin)?;
    let affected = sqlx::query!(
        "UPDATE machine_identities SET revoked_at = NOW()
         WHERE id = $1 AND org_id = $2 AND revoked_at IS NULL",
        identity_id,
        ctx.org_id()
    )
    .execute(&db.pool)
    .await?
    .rows_affected();

    if affected == 0 {
        return Err(AppError::NotFound);
    }
    Ok(())
}

async fn load_scopes(db: &Database, identity_id: Uuid) -> Result<Vec<Scope>, AppError> {
    let rows = sqlx::query!(
        "SELECT project_id, environment_id, capability
         FROM machine_identity_scopes WHERE identity_id = $1",
        identity_id
    )
    .fetch_all(&db.pool)
    .await?;

    Ok(rows
        .into_iter()
        .filter_map(|row| {
            Some(Scope {
                project_id: row.project_id,
                environment_id: row.environment_id,
                // A capability the CHECK constraint should have prevented is
                // dropped rather than guessed at: guessing here would invent
                // authority.
                capability: capability_from_str(&row.capability)?,
            })
        })
        .collect())
}

fn capability_str(capability: Capability) -> &'static str {
    match capability {
        Capability::Read => "read",
        Capability::Write => "write",
    }
}

fn capability_from_str(value: &str) -> Option<Capability> {
    match value {
        "read" => Some(Capability::Read),
        "write" => Some(Capability::Write),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::{org, project, test_support::seed_user};
    use sqlx::PgPool;

    async fn fixture(db: &Database) -> (OrgContext, Uuid, Uuid, Uuid) {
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
        let envs = project::environments(db, &ctx, project.id).await.unwrap();
        let dev = envs.iter().find(|e| e.slug == "dev").unwrap().id;
        let prod = envs.iter().find(|e| e.slug == "prod").unwrap().id;
        (ctx, project.id, dev, prod)
    }

    fn scope(project_id: Uuid, environment_id: Option<Uuid>, capability: Capability) -> Scope {
        Scope {
            project_id,
            environment_id,
            capability,
        }
    }

    #[sqlx::test]
    async fn a_minted_identity_authenticates_and_carries_its_scopes(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (ctx, project, dev, _prod) = fixture(&db).await;

        let minted = create(
            &db,
            &ctx,
            "claude-code",
            &[scope(project, Some(dev), Capability::Read)],
            None,
        )
        .await
        .unwrap();

        assert!(minted.token.starts_with(MACHINE_TOKEN_PREFIX));

        let (identity, resolved) = authenticate(&db, &minted.token).await.unwrap();
        assert_eq!(identity.id, minted.identity.id);
        assert_eq!(resolved.org_id(), ctx.org_id());
        assert_eq!(identity.scopes.len(), 1);
        assert!(identity.permits(Utc::now(), project, dev, Capability::Read));
    }

    #[sqlx::test]
    async fn only_the_hash_is_stored(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (ctx, project, dev, _prod) = fixture(&db).await;
        let minted = create(
            &db,
            &ctx,
            "agent",
            &[scope(project, Some(dev), Capability::Read)],
            None,
        )
        .await
        .unwrap();

        let stored: Vec<String> = sqlx::query_scalar("SELECT token_hash FROM machine_identities")
            .fetch_all(&db.pool)
            .await
            .unwrap();
        assert_eq!(stored.len(), 1);
        assert_ne!(stored[0], minted.token);
        assert!(!stored[0].contains(&minted.token));
    }

    #[sqlx::test]
    async fn an_unknown_token_does_not_authenticate(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (ctx, project, dev, _prod) = fixture(&db).await;
        create(
            &db,
            &ctx,
            "agent",
            &[scope(project, Some(dev), Capability::Read)],
            None,
        )
        .await
        .unwrap();

        let err = authenticate(&db, "oxm_deadbeefnotreal").await.unwrap_err();
        assert!(matches!(err, AppError::Unauthorized));
    }

    #[sqlx::test]
    async fn revoking_stops_authentication_immediately(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (ctx, project, dev, _prod) = fixture(&db).await;
        let minted = create(
            &db,
            &ctx,
            "agent",
            &[scope(project, Some(dev), Capability::Write)],
            None,
        )
        .await
        .unwrap();
        assert!(authenticate(&db, &minted.token).await.is_ok());

        revoke(&db, &ctx, minted.identity.id).await.unwrap();

        // Credentials are checked per request, never cached, so revocation
        // takes effect on the next call rather than at some later expiry.
        assert!(matches!(
            authenticate(&db, &minted.token).await,
            Err(AppError::Unauthorized)
        ));

        // The row survives so the audit trail can still name what it did.
        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM machine_identities")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(rows, 1);
    }

    #[sqlx::test]
    async fn an_expired_identity_does_not_authenticate(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (ctx, project, dev, _prod) = fixture(&db).await;

        // A negative TTL lands the expiry in the past, which is what an agent
        // credential looks like the moment after it lapses.
        let minted = create(
            &db,
            &ctx,
            "short-lived",
            &[scope(project, Some(dev), Capability::Read)],
            Some(-1.0),
        )
        .await
        .unwrap();

        assert!(matches!(
            authenticate(&db, &minted.token).await,
            Err(AppError::Unauthorized)
        ));
    }

    #[sqlx::test]
    async fn an_identity_cannot_be_scoped_to_another_tenants_project(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (_ctx, foreign_project, foreign_dev, _prod) = fixture(&db).await;

        let outsider = seed_user(&db, "outsider").await;
        let other = org::create_personal(&db, outsider, "outsider@example.test")
            .await
            .unwrap();
        let other_ctx = OrgContext::resolve(&db, outsider, other.id).await.unwrap();

        // An admin of one tenant must not be able to point an identity at
        // another tenant's project, however valid the id they hold.
        let err = create(
            &db,
            &other_ctx,
            "cross-tenant",
            &[scope(foreign_project, Some(foreign_dev), Capability::Read)],
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AppError::NotFound));

        let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM machine_identities")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(rows, 0, "the whole mint must roll back, token included");
    }

    #[sqlx::test]
    async fn a_scope_cannot_name_an_environment_of_a_different_project(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (ctx, project, _dev, _prod) = fixture(&db).await;
        let master = crypto::encryption::generate_key();
        let other = project::create(&db, &ctx, "Other", None, &master)
            .await
            .unwrap();
        let other_dev = project::environments(&db, &ctx, other.id).await.unwrap()[0].id;

        let err = create(
            &db,
            &ctx,
            "mismatched",
            &[scope(project, Some(other_dev), Capability::Read)],
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AppError::NotFound));
    }

    #[sqlx::test]
    async fn an_identity_needs_at_least_one_scope(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (ctx, _project, _dev, _prod) = fixture(&db).await;

        let err = create(&db, &ctx, "useless", &[], None).await.unwrap_err();
        assert!(matches!(err, AppError::Validation(_)));
    }

    #[sqlx::test]
    async fn an_ordinary_member_cannot_mint_or_revoke(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let member = seed_user(&db, "member").await;
        let team = org::create(&db, owner, "Acme").await.unwrap();
        org::add_member(&db, team.id, member, Role::Member)
            .await
            .unwrap();

        let owner_ctx = OrgContext::resolve(&db, owner, team.id).await.unwrap();
        let master = crypto::encryption::generate_key();
        let project = project::create(&db, &owner_ctx, "Acme API", None, &master)
            .await
            .unwrap();
        let minted = create(
            &db,
            &owner_ctx,
            "agent",
            &[scope(project.id, None, Capability::Read)],
            None,
        )
        .await
        .unwrap();

        let member_ctx = OrgContext::resolve(&db, member, team.id).await.unwrap();
        assert!(matches!(
            create(
                &db,
                &member_ctx,
                "sneaky",
                &[scope(project.id, None, Capability::Write)],
                None
            )
            .await,
            Err(AppError::Unauthorized)
        ));
        assert!(matches!(
            revoke(&db, &member_ctx, minted.identity.id).await,
            Err(AppError::Unauthorized)
        ));
    }

    #[sqlx::test]
    async fn an_identity_dies_with_its_creators_membership(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let admin = seed_user(&db, "admin").await;
        let team = org::create(&db, owner, "Acme").await.unwrap();
        org::add_member(&db, team.id, admin, Role::Admin)
            .await
            .unwrap();

        let owner_ctx = OrgContext::resolve(&db, owner, team.id).await.unwrap();
        let master = crypto::encryption::generate_key();
        let project = project::create(&db, &owner_ctx, "Acme API", None, &master)
            .await
            .unwrap();

        let admin_ctx = OrgContext::resolve(&db, admin, team.id).await.unwrap();
        let minted = create(
            &db,
            &admin_ctx,
            "admins-agent",
            &[scope(project.id, None, Capability::Read)],
            None,
        )
        .await
        .unwrap();
        assert!(authenticate(&db, &minted.token).await.is_ok());

        // The agent's reach is anchored to a person's membership, so an
        // offboarded admin does not leave a live credential behind.
        org::remove_member(&db, team.id, admin).await.unwrap();
        assert!(matches!(
            authenticate(&db, &minted.token).await,
            Err(AppError::Unauthorized)
        ));
    }

    #[sqlx::test]
    async fn listing_is_scoped_to_the_organization(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (ctx, project, dev, _prod) = fixture(&db).await;
        create(
            &db,
            &ctx,
            "ours",
            &[scope(project, Some(dev), Capability::Read)],
            None,
        )
        .await
        .unwrap();

        let outsider = seed_user(&db, "outsider").await;
        let other = org::create_personal(&db, outsider, "outsider@example.test")
            .await
            .unwrap();
        let other_ctx = OrgContext::resolve(&db, outsider, other.id).await.unwrap();

        assert_eq!(list(&db, &ctx).await.unwrap().len(), 1);
        assert!(list(&db, &other_ctx).await.unwrap().is_empty());
    }

    #[sqlx::test]
    async fn using_an_identity_records_when_it_was_last_seen(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (ctx, project, dev, _prod) = fixture(&db).await;
        let minted = create(
            &db,
            &ctx,
            "agent",
            &[scope(project, Some(dev), Capability::Read)],
            None,
        )
        .await
        .unwrap();
        assert!(minted.identity.last_used_at.is_none());

        authenticate(&db, &minted.token).await.unwrap();

        // An unused credential is one an operator can revoke without asking.
        let listed = list(&db, &ctx).await.unwrap();
        assert!(listed[0].last_used_at.is_some());
    }
}
