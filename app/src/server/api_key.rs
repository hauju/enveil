//! API key store: mint, list, revoke, and verify `oat_` tokens.
//!
//! Only the Argon2 hash and an indexed lookup prefix are persisted. Verification
//! looks up candidates by prefix, then constant-time-verifies the hash — so a
//! leaked database never yields usable tokens.
//!
//! Keys are scoped to an organization: the key itself decides which tenant's
//! data a machine caller reaches. Minting and listing therefore require an
//! [`OrgContext`], and the org a key carries is the one it authenticates into —
//! never one supplied by the caller.
//!
//! Queries use the `query_as!` / `query!` macros, so column names and types are
//! checked against the schema at compile time. Timestamps are written by the
//! database (`DEFAULT NOW()`, `SET … = NOW()`) and read back with `as "col: Ts"`
//! — the session store forces sqlx's `time` feature on, so without the
//! annotation the macros would map `TIMESTAMPTZ` to `time::OffsetDateTime`.

use sqlx::PgExecutor;
use uuid::Uuid;

use crate::models::AppError;
use crate::models::api_key::ApiKeyEntity;
use crate::models::org::Role;
use crate::server::db::Database;
use crate::server::oauth;
use crate::server::org_context::OrgContext;

/// Timestamp type for `TIMESTAMPTZ` columns — see the module docs.
type Ts = chrono::DateTime<chrono::Utc>;

/// What a key is bound to when an OAuth client, not the user, asked for it.
pub struct ClientBinding<'a> {
    pub client_id: &'a str,
    /// Space-separated scopes granted at consent.
    pub scope: &'a str,
    /// Lifetime from now; the key stops verifying afterwards.
    pub ttl_seconds: f64,
}

/// Mint a new API key the user asked for: no client, every scope, no expiry.
/// Returns the plaintext token (shown once) alongside the stored entity.
pub async fn create(
    db: &Database,
    ctx: &OrgContext,
    name: &str,
) -> Result<(String, ApiKeyEntity), AppError> {
    issue(&db.pool, ctx, name, None).await
}

/// Mint a key on behalf of an OAuth client, bound to that client and its
/// granted scope, expiring after `ttl_seconds`. Still scoped to `ctx`: a
/// client's token reaches exactly the tenant consent was given in.
///
/// Takes any executor so the token endpoint can mint the key in the same
/// transaction as the refresh token issued with it.
pub async fn create_for_client<'e>(
    conn: impl PgExecutor<'e>,
    ctx: &OrgContext,
    name: &str,
    binding: ClientBinding<'_>,
) -> Result<(String, ApiKeyEntity), AppError> {
    issue(conn, ctx, name, Some(binding)).await
}

async fn issue<'e>(
    conn: impl PgExecutor<'e>,
    ctx: &OrgContext,
    name: &str,
    binding: Option<ClientBinding<'_>>,
) -> Result<(String, ApiKeyEntity), AppError> {
    let token = crypto::generate_api_key()
        .map_err(|e| AppError::Internal(format!("token generation failed: {e}")))?;
    let prefix = crypto::api_key_prefix(&token)
        .ok_or_else(|| AppError::Internal("generated token has no valid prefix".to_string()))?;
    let hash = crypto::hash_secret(&token)
        .map_err(|e| AppError::Internal(format!("hashing failed: {e}")))?;

    let id = Uuid::new_v4();
    let name = name.trim().to_string();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(AppError::Validation(
            "Key name must be 1–64 characters".to_string(),
        ));
    }
    let client_id = binding.as_ref().map(|b| b.client_id.to_string());
    let scope = binding.as_ref().map(|b| b.scope.to_string());
    let ttl_seconds = binding.as_ref().map(|b| b.ttl_seconds);

    // Both timestamps come from the database clock, keeping it authoritative
    // — see the module docs. A NULL ttl makes the interval NULL and the key
    // permanent.
    let row = sqlx::query!(
        r#"INSERT INTO api_keys (id, org_id, user_id, name, prefix, hash, client_id, scope, expires_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW() + make_interval(secs => $9))
           RETURNING created_at as "created_at: Ts", expires_at as "expires_at: Ts""#,
        id,
        ctx.org_id(),
        ctx.user_id(),
        name,
        prefix,
        hash,
        client_id,
        scope,
        ttl_seconds,
    )
    .fetch_one(conn)
    .await?;

    let entity = ApiKeyEntity {
        id,
        org_id: ctx.org_id(),
        user_id: ctx.user_id(),
        name,
        prefix,
        hash,
        created_at: row.created_at,
        last_used_at: None,
        revoked_at: None,
        client_id,
        scope,
        expires_at: row.expires_at,
    };

    Ok((token, entity))
}

/// List the organization's live API keys (not revoked, not expired), newest
/// first.
///
/// Scoped to the org rather than the caller: members share the org's data, so a
/// key that can reach it is the whole org's business, and a key nobody can see
/// is a key nobody will revoke.
pub async fn list(db: &Database, ctx: &OrgContext) -> Result<Vec<ApiKeyEntity>, AppError> {
    let rows = sqlx::query_as!(
        ApiKeyEntity,
        r#"SELECT id, org_id, user_id, name, prefix, hash,
                  created_at as "created_at: Ts",
                  last_used_at as "last_used_at: Ts",
                  revoked_at as "revoked_at: Ts",
                  client_id, scope,
                  expires_at as "expires_at: Ts"
           FROM api_keys
           WHERE org_id = $1 AND revoked_at IS NULL
             AND (expires_at IS NULL OR expires_at > NOW())
           ORDER BY created_at DESC"#,
        ctx.org_id()
    )
    .fetch_all(&db.pool)
    .await?;
    Ok(rows)
}

/// Revoke a key belonging to the caller's organization.
///
/// Admins may revoke any of the org's keys; a member may revoke only keys they
/// minted. The `org_id` predicate is what stops a key id from another tenant
/// being revoked — or probed for existence — from here.
///
/// A key an OAuth client holds ends with its whole refresh token family, the
/// older access tokens included, in the same transaction.
pub async fn revoke(db: &Database, ctx: &OrgContext, key_id: Uuid) -> Result<bool, AppError> {
    let admin = ctx.require_role(Role::Admin).is_ok();

    let mut tx = db.pool.begin().await?;
    // The family lock comes before the key's row lock, in the order a
    // rotation takes them, so the two cannot deadlock.
    let family = oauth::store::refresh_family_of_key(&mut *tx, key_id).await?;
    if let Some(family_id) = family {
        oauth::store::lock_refresh_family(&mut tx, family_id).await?;
    }
    let res = sqlx::query!(
        "UPDATE api_keys SET revoked_at = NOW() \
         WHERE id = $1 AND org_id = $2 AND revoked_at IS NULL \
           AND ($3 OR user_id = $4)",
        key_id,
        ctx.org_id(),
        admin,
        ctx.user_id(),
    )
    .execute(&mut *tx)
    .await?;
    if res.rows_affected() == 0 {
        return Ok(false);
    }

    // An OAuth client would otherwise use its refresh token to mint a
    // replacement for the key just revoked, so the key's family ends with it.
    if let Some(family_id) = family {
        oauth::store::revoke_refresh_family_in(&mut tx, family_id).await?;
    }
    tx.commit().await?;
    Ok(true)
}

/// Resolve a presented token to its (active) key entity, or `None` if it doesn't
/// match. Updates `last_used_at` on success (best-effort).
pub async fn verify(db: &Database, token: &str) -> Result<Option<ApiKeyEntity>, AppError> {
    let found = find(db, token).await?;
    if let Some(entity) = &found {
        // Best-effort usage stamp; never fail the request on this.
        if let Err(e) = sqlx::query!(
            "UPDATE api_keys SET last_used_at = NOW() WHERE id = $1",
            entity.id
        )
        .execute(&db.pool)
        .await
        {
            tracing::warn!("failed to update api key last_used_at: {e}");
        }
    }
    Ok(found)
}

/// [`verify`] without the usage stamp, for looking a key up without using it,
/// as revocation does. `last_used_at` is what tells a refresh's lost response
/// apart from a replay, so only a real use may set it.
pub async fn find(db: &Database, token: &str) -> Result<Option<ApiKeyEntity>, AppError> {
    let Some(prefix) = crypto::api_key_prefix(token) else {
        return Ok(None);
    };

    // Expiry is enforced here, in the one query every presented token goes
    // through, so an expired client token fails exactly like a revoked one.
    let rows = sqlx::query_as!(
        ApiKeyEntity,
        r#"SELECT id, org_id, user_id, name, prefix, hash,
                  created_at as "created_at: Ts",
                  last_used_at as "last_used_at: Ts",
                  revoked_at as "revoked_at: Ts",
                  client_id, scope,
                  expires_at as "expires_at: Ts"
           FROM api_keys
           WHERE prefix = $1 AND revoked_at IS NULL
             AND (expires_at IS NULL OR expires_at > NOW())"#,
        prefix
    )
    .fetch_all(&db.pool)
    .await?;

    Ok(rows
        .into_iter()
        .find(|entity| crypto::verify_secret(&entity.hash, token)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::org;
    use crate::server::org_context::OrgContext;
    use crate::server::test_support::seed_user;
    use sqlx::PgPool;

    /// A user with their own personal org, and a context for it.
    async fn solo(db: &Database, name: &str) -> (Uuid, OrgContext) {
        let user = seed_user(db, name).await;
        let org = org::create_personal(db, user, &format!("{name}@example.test"))
            .await
            .unwrap();
        (user, OrgContext::resolve(db, user, org.id).await.unwrap())
    }

    #[sqlx::test]
    async fn client_keys_carry_their_binding_and_stop_at_expiry(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (_, ctx) = solo(&db, "client-keys").await;

        let (live, entity) = create_for_client(
            &db.pool,
            &ctx,
            "Claude (MCP)",
            ClientBinding {
                client_id: "client-abc",
                scope: "mcp",
                ttl_seconds: 3600.0,
            },
        )
        .await
        .unwrap();
        assert_eq!(entity.org_id, ctx.org_id(), "still scoped to the tenant");
        assert_eq!(entity.client_id.as_deref(), Some("client-abc"));
        assert_eq!(entity.scope.as_deref(), Some("mcp"));
        assert!(entity.expires_at.is_some(), "a client key has an expiry");
        let found = verify(&db, &live)
            .await
            .unwrap()
            .expect("live key verifies");
        assert_eq!(found.scope.as_deref(), Some("mcp"));

        // Already past its lifetime: refused like a revoked key, and gone from
        // the org's list.
        let (expired, _) = create_for_client(
            &db.pool,
            &ctx,
            "Claude (MCP)",
            ClientBinding {
                client_id: "client-abc",
                scope: "mcp",
                ttl_seconds: -1.0,
            },
        )
        .await
        .unwrap();
        assert!(verify(&db, &expired).await.unwrap().is_none());
        assert_eq!(list(&db, &ctx).await.unwrap().len(), 1);

        // A user-created key has none of this.
        let (_, plain) = create(&db, &ctx, "CLI").await.unwrap();
        assert!(plain.client_id.is_none() && plain.scope.is_none() && plain.expires_at.is_none());
    }

    #[sqlx::test]
    async fn mints_a_token_scoped_to_the_org_without_storing_the_secret(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (user, ctx) = solo(&db, "mint").await;

        let (token, entity) = create(&db, &ctx, "CLI").await.unwrap();

        assert!(token.starts_with("oat_"));
        assert_eq!(entity.org_id, ctx.org_id(), "the key records its tenant");
        assert_eq!(entity.user_id, user, "and who minted it");
        assert!(
            !entity.hash.contains(&token),
            "the raw token must never be stored"
        );
        assert_eq!(entity.prefix, crypto::api_key_prefix(&token).unwrap());
    }

    #[sqlx::test]
    async fn names_are_validated(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (_, ctx) = solo(&db, "validate").await;
        assert!(matches!(
            create(&db, &ctx, "  ").await,
            Err(AppError::Validation(_))
        ));
        assert!(matches!(
            create(&db, &ctx, &"x".repeat(65)).await,
            Err(AppError::Validation(_))
        ));
    }

    #[sqlx::test]
    async fn verify_matches_the_right_key_and_stamps_usage(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (_, ctx) = solo(&db, "verify").await;
        let (token, entity) = create(&db, &ctx, "CLI").await.unwrap();
        assert!(entity.last_used_at.is_none());

        let found = verify(&db, &token)
            .await
            .unwrap()
            .expect("token should verify");
        assert_eq!(found.id, entity.id);
        assert_eq!(found.org_id, ctx.org_id());

        let stamped = verify(&db, &token).await.unwrap().unwrap();
        assert!(
            stamped.last_used_at.is_some(),
            "verify should stamp last_used_at"
        );
    }

    #[sqlx::test]
    async fn verify_rejects_unknown_and_tampered_tokens(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (_, ctx) = solo(&db, "reject").await;
        let (token, _) = create(&db, &ctx, "CLI").await.unwrap();

        assert!(verify(&db, "not-an-oat-token").await.unwrap().is_none());
        assert!(
            verify(&db, "oat_completelyBogusValue")
                .await
                .unwrap()
                .is_none()
        );

        // Same prefix, wrong secret: the prefix only narrows the search.
        let forged = format!("{}tampered", &token[..16]);
        assert!(verify(&db, &forged).await.unwrap().is_none());
    }

    #[sqlx::test]
    async fn a_key_reaches_only_the_org_it_was_minted_in(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let alpha = org::create(&db, owner, "Alpha").await.unwrap();
        let beta = org::create(&db, owner, "Beta").await.unwrap();

        let alpha_ctx = OrgContext::resolve(&db, owner, alpha.id).await.unwrap();
        let beta_ctx = OrgContext::resolve(&db, owner, beta.id).await.unwrap();
        let (alpha_token, alpha_key) = create(&db, &alpha_ctx, "alpha key").await.unwrap();

        // The same person owns both orgs, yet the key belongs to exactly one.
        // This is the whole point of scoping keys: possession must not imply
        // reach across every tenant the minter happens to belong to.
        assert_eq!(
            verify(&db, &alpha_token).await.unwrap().unwrap().org_id,
            alpha.id
        );

        let beta_keys = list(&db, &beta_ctx).await.unwrap();
        assert!(beta_keys.is_empty(), "the other org must not see it");
        assert_eq!(list(&db, &alpha_ctx).await.unwrap().len(), 1);

        // Nor can it be revoked from the other tenant.
        assert!(!revoke(&db, &beta_ctx, alpha_key.id).await.unwrap());
        assert!(
            verify(&db, &alpha_token).await.unwrap().is_some(),
            "still live"
        );
    }

    #[sqlx::test]
    async fn listing_is_scoped_to_the_org_not_the_minter(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let member = seed_user(&db, "member").await;
        let team = org::create(&db, owner, "Acme").await.unwrap();
        org::add_member(&db, team.id, member, Role::Member)
            .await
            .unwrap();

        let owner_ctx = OrgContext::resolve(&db, owner, team.id).await.unwrap();
        let member_ctx = OrgContext::resolve(&db, member, team.id).await.unwrap();
        create(&db, &owner_ctx, "owner key").await.unwrap();
        create(&db, &member_ctx, "member key").await.unwrap();

        // A key nobody can see is a key nobody will revoke, so members see all
        // of the org's keys — they already share its data.
        assert_eq!(list(&db, &member_ctx).await.unwrap().len(), 2);
        assert_eq!(list(&db, &owner_ctx).await.unwrap().len(), 2);
    }

    #[sqlx::test]
    async fn admins_revoke_any_key_members_only_their_own(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let member = seed_user(&db, "member").await;
        let team = org::create(&db, owner, "Acme").await.unwrap();
        org::add_member(&db, team.id, member, Role::Member)
            .await
            .unwrap();

        let owner_ctx = OrgContext::resolve(&db, owner, team.id).await.unwrap();
        let member_ctx = OrgContext::resolve(&db, member, team.id).await.unwrap();
        let (owner_token, owner_key) = create(&db, &owner_ctx, "owner key").await.unwrap();
        let (member_token, member_key) = create(&db, &member_ctx, "member key").await.unwrap();

        // A member cannot revoke a key they did not mint.
        assert!(!revoke(&db, &member_ctx, owner_key.id).await.unwrap());
        assert!(verify(&db, &owner_token).await.unwrap().is_some());

        // But can revoke their own.
        assert!(revoke(&db, &member_ctx, member_key.id).await.unwrap());
        assert!(verify(&db, &member_token).await.unwrap().is_none());

        // And an admin can revoke anyone's.
        assert!(revoke(&db, &owner_ctx, owner_key.id).await.unwrap());
        assert!(verify(&db, &owner_token).await.unwrap().is_none());
    }

    #[sqlx::test]
    async fn revoked_keys_stop_working_and_stop_listing(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (_, ctx) = solo(&db, "revoke").await;
        let (token, entity) = create(&db, &ctx, "CLI").await.unwrap();

        assert!(revoke(&db, &ctx, entity.id).await.unwrap());
        assert!(verify(&db, &token).await.unwrap().is_none());
        assert!(list(&db, &ctx).await.unwrap().is_empty());
        assert!(
            !revoke(&db, &ctx, entity.id).await.unwrap(),
            "already revoked"
        );
    }

    #[sqlx::test]
    async fn deleting_an_org_takes_its_keys(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let team = org::create(&db, owner, "Acme").await.unwrap();
        let ctx = OrgContext::resolve(&db, owner, team.id).await.unwrap();
        let (token, _) = create(&db, &ctx, "CLI").await.unwrap();

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(team.id)
            .execute(&db.pool)
            .await
            .unwrap();

        // No credential may outlive the tenant it reached.
        assert!(verify(&db, &token).await.unwrap().is_none());
    }
}
