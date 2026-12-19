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
use enveil_core::audit::AuditAction;
use enveil_core::identity::{
    Capability, LimitWindow, MACHINE_TOKEN_PREFIX, MachineIdentity, Principal, ReadLimits, Scope,
};
use uuid::Uuid;

use crate::models::AppError;
use crate::models::org::Role;
use crate::server::audit;
use crate::server::db::Database;
use crate::server::jobs;
use crate::server::org_context::OrgContext;
use crate::server::rate_limit::SharedRateLimiter;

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
    // `None` on either limit leaves the identity on the deployment defaults.
    max_reads_per_minute: Option<i32>,
    max_reads_per_hour: Option<i32>,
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
        r#"INSERT INTO machine_identities
             (org_id, name, prefix, token_hash, created_by, expires_at,
              max_reads_per_minute, max_reads_per_hour)
           VALUES ($1, $2, $3, $4, $5, NOW() + make_interval(secs => $6), $7, $8)
           RETURNING id,
                     created_at as "created_at: Ts",
                     expires_at as "expires_at: Ts""#,
        ctx.org_id(),
        name,
        prefix,
        token_hash,
        ctx.user_id(),
        ttl_seconds,
        max_reads_per_minute,
        max_reads_per_hour,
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
            max_reads_per_minute,
            max_reads_per_hour,
        },
    })
}

/// Resolve a presented token to a live identity and the tenant it acts in.
///
/// Returns `Unauthorized` for an unknown, revoked or expired token, and for one
/// whose creator is no longer an admin here — all four are the same answer from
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
                  revoked_at as "revoked_at: Ts",
                  max_reads_per_minute, max_reads_per_hour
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
        max_reads_per_minute: row.max_reads_per_minute,
        max_reads_per_hour: row.max_reads_per_hour,
    };

    if !identity.is_active(Utc::now()) {
        return Err(AppError::Unauthorized);
    }

    // The creator's role is what allowed the identity, and it reads protected
    // environments, so it ends with that role: otherwise someone demoted or
    // removed would keep an admin's reach through a token they minted.
    let ctx = OrgContext::resolve(db, identity.created_by, identity.org_id)
        .await
        .and_then(|ctx| ctx.require_role(Role::Admin).map(|()| ctx))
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

/// Charge `secrets` against an identity's read budget.
///
/// Returns `ReadBudgetExceeded` when the identity has just gone over, and the caller
/// must not disclose anything. The units are counted even when the call is
/// refused: a caller hammering the endpoint should stay refused rather than
/// getting a fresh allowance for every rejected attempt.
///
/// Fails **closed**, unlike the auth limiter next door, which fails open. The
/// reasoning differs because the stakes do: auth rate limiting blunts guessing,
/// and denying logins during a database blip would be the larger harm. Here the
/// budget is the only thing bounding how much an agent can take, a refused read
/// is recoverable, and an unbounded drain is not. The read itself needs the same
/// database anyway, so failing closed adds almost no new outage surface.
pub async fn consume_read_budget(
    db: &Database,
    identity_id: Uuid,
    secrets: i32,
) -> Result<(), AppError> {
    if secrets <= 0 {
        return Ok(());
    }

    let row = sqlx::query!(
        "SELECT max_reads_per_minute, max_reads_per_hour FROM machine_identities WHERE id = $1",
        identity_id
    )
    .fetch_optional(&db.pool)
    .await?
    .ok_or(AppError::Unauthorized)?;

    let limits = ReadLimits::resolve(row.max_reads_per_minute, row.max_reads_per_hour);
    consume(db, &identity_id.to_string(), limits, secrets).await
}

/// How long one throttle alert covers. An agent stuck in a loop is refused on
/// every attempt; one email a day says so, one per attempt would bury it.
pub const THROTTLE_ALERT_INTERVAL_HOURS: i32 = 24;

/// Queue the email telling an identity's organization that it was throttled,
/// unless one was queued within [`THROTTLE_ALERT_INTERVAL_HOURS`].
///
/// The check and the claim are one conditional UPDATE, so concurrent refusals
/// race on the row and exactly one of them queues the job. The job is queued
/// in the same transaction, so a claim never stands without its email.
/// Returns whether this call queued it.
pub async fn queue_throttle_alert(db: &Database, identity_id: Uuid) -> Result<bool, AppError> {
    let mut tx = db.pool.begin().await?;
    let claimed = sqlx::query!(
        r#"UPDATE machine_identities SET throttle_alerted_at = NOW()
           WHERE id = $1
             AND (throttle_alerted_at IS NULL
                  OR throttle_alerted_at <= NOW() - make_interval(hours => $2))"#,
        identity_id,
        THROTTLE_ALERT_INTERVAL_HOURS
    )
    .execute(&mut *tx)
    .await?
    .rows_affected()
        == 1;
    if claimed {
        jobs::enqueue(
            &mut tx,
            None,
            jobs::Task::IdentityThrottledAlert { identity_id },
            Utc::now(),
            None,
        )
        .await?;
    }
    tx.commit().await?;
    Ok(claimed)
}

/// Charge `secrets` against the budget counted under `key`, refusing once
/// either window is over `limits`. Shared by machine identities and by the
/// person's tokens metered through [`OrgContext::metered`].
pub async fn consume(
    db: &Database,
    key: &str,
    limits: ReadLimits,
    secrets: i32,
) -> Result<(), AppError> {
    if secrets <= 0 {
        return Ok(());
    }

    let minute = SharedRateLimiter::counter(db.pool.clone(), "identity-reads-minute", 60.0);
    let hour = SharedRateLimiter::counter(db.pool.clone(), "identity-reads-hour", 3600.0);

    // Both windows are charged even when the first is already blown, so the
    // hour counter stays a true account of what was attempted.
    let (_, minute_count) = minute.consume(key, secrets).await?;
    let (_, hour_count) = hour.consume(key, secrets).await?;

    match limits.exceeded(minute_count, hour_count) {
        None => Ok(()),
        Some(window) => {
            let (count, cap) = match window {
                LimitWindow::Minute => (minute_count, limits.per_minute),
                LimitWindow::Hour => (hour_count, limits.per_hour),
            };
            // At `warn`, not `info`: this is the signal that an agent is
            // looping, and it should be reachable from an alert rule.
            tracing::warn!(
                meter = %key,
                window = window.label(),
                count,
                cap,
                "credential is over its read budget; refusing"
            );
            Err(AppError::ReadBudgetExceeded(format!(
                "This credential has read {count} secrets in the last {}, over its limit of {cap}. It is being throttled; an organization admin can raise the limit or revoke it.",
                window.label()
            )))
        }
    }
}

pub async fn list(db: &Database, ctx: &OrgContext) -> Result<Vec<MachineIdentity>, AppError> {
    let rows = sqlx::query!(
        r#"SELECT id, org_id, name, prefix, created_by,
                  created_at as "created_at: Ts",
                  expires_at as "expires_at: Ts",
                  last_used_at as "last_used_at: Ts",
                  revoked_at as "revoked_at: Ts",
                  max_reads_per_minute, max_reads_per_hour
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
            max_reads_per_minute: row.max_reads_per_minute,
            max_reads_per_hour: row.max_reads_per_hour,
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

/// [`create`] on a person's behalf, with the audit record that goes with it.
/// Shared by the dashboard and the token API so neither can mint unrecorded.
#[allow(clippy::too_many_arguments)]
pub async fn issue(
    db: &Database,
    ctx: &OrgContext,
    name: &str,
    scopes: &[Scope],
    ttl_seconds: Option<f64>,
    max_reads_per_minute: Option<i32>,
    max_reads_per_hour: Option<i32>,
    source_ip: Option<&str>,
) -> Result<NewMachineIdentity, AppError> {
    let minted = create(
        db,
        ctx,
        name,
        scopes,
        ttl_seconds,
        max_reads_per_minute,
        max_reads_per_hour,
    )
    .await?;
    record(db, ctx, AuditAction::IdentityCreated, source_ip).await;
    Ok(minted)
}

/// [`revoke`] on a person's behalf, with its audit record.
pub async fn withdraw(
    db: &Database,
    ctx: &OrgContext,
    identity_id: Uuid,
    source_ip: Option<&str>,
) -> Result<(), AppError> {
    revoke(db, ctx, identity_id).await?;
    record(db, ctx, AuditAction::IdentityRevoked, source_ip).await;
    Ok(())
}

async fn record(db: &Database, ctx: &OrgContext, action: AuditAction, source_ip: Option<&str>) {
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
            source_ip,
        },
    )
    .await;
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
        Capability::Proxy => "proxy",
        Capability::Read => "read",
        Capability::Write => "write",
    }
}

fn capability_from_str(value: &str) -> Option<Capability> {
    match value {
        "proxy" => Some(Capability::Proxy),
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
            None,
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
            None,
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
            None,
            None,
        )
        .await
        .unwrap();

        let err = authenticate(&db, "evl_deadbeefnotreal").await.unwrap_err();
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
            None,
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
            None,
            None,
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
            None,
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
            None,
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

        let err = create(&db, &ctx, "useless", &[], None, None, None)
            .await
            .unwrap_err();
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
            None,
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
                None,
                None,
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
    async fn an_identity_dies_with_its_creators_admin_role(pool: PgPool) {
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
            None,
            None,
        )
        .await
        .unwrap();
        assert!(authenticate(&db, &minted.token).await.is_ok());

        // A Member cannot mint one or read a protected environment, so a
        // demoted admin does not keep either through the agent.
        org::set_role(&db, &owner_ctx, admin, Role::Member)
            .await
            .unwrap();
        assert!(matches!(
            authenticate(&db, &minted.token).await,
            Err(AppError::Unauthorized)
        ));
        org::set_role(&db, &owner_ctx, admin, Role::Admin)
            .await
            .unwrap();
        assert!(authenticate(&db, &minted.token).await.is_ok());

        // Nor does an offboarded admin leave a live credential behind.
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
            None,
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
            None,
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

#[cfg(test)]
mod budget_tests {
    use super::*;
    use crate::server::{org, project, secret, test_support::seed_user};
    use enveil_core::audit::AuditAction;
    use enveil_core::identity::Principal;
    use sqlx::PgPool;

    /// An org with a project, `count` secrets in dev, and an identity whose
    /// read budget is `per_minute`.
    async fn budgeted(
        db: &Database,
        count: usize,
        per_minute: Option<i32>,
    ) -> (OrgContext, Uuid, Uuid, Uuid, [u8; 32]) {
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

        for i in 0..count {
            secret::set(
                db,
                &ctx,
                Principal::User(user),
                project.id,
                dev,
                &format!("KEY_{i}"),
                "value",
                &master,
                None,
            )
            .await
            .unwrap();
        }

        let minted = create(
            db,
            &ctx,
            "agent",
            &[Scope {
                project_id: project.id,
                environment_id: Some(dev),
                capability: Capability::Read,
            }],
            None,
            per_minute,
            None,
        )
        .await
        .unwrap();

        (ctx, project.id, dev, minted.identity.id, master)
    }

    #[sqlx::test]
    async fn a_looping_agent_is_cut_off(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (ctx, project, dev, identity, master) = budgeted(&db, 1, Some(3)).await;
        let actor = Principal::Machine(identity);

        for i in 1..=3 {
            secret::get(&db, &ctx, actor, project, dev, "KEY_0", &master, None)
                .await
                .unwrap_or_else(|e| panic!("read {i} is within budget: {e}"));
        }

        let err = secret::get(&db, &ctx, actor, project, dev, "KEY_0", &master, None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, AppError::ReadBudgetExceeded(_)),
            "the 4th read exceeds a budget of 3, got {err:?}"
        );
    }

    #[sqlx::test]
    async fn an_export_is_charged_per_secret_not_per_call(pool: PgPool) {
        let db = Database::from_pool(pool);
        // Ten secrets, a budget of five: one export must not slip through as a
        // single unit.
        let (ctx, project, dev, identity, master) = budgeted(&db, 10, Some(5)).await;
        let actor = Principal::Machine(identity);

        let err = secret::export(&db, &ctx, actor, project, dev, &master, None)
            .await
            .unwrap_err();
        assert!(
            matches!(err, AppError::ReadBudgetExceeded(_)),
            "exporting 10 secrets on a budget of 5 must be refused, got {err:?}"
        );
    }

    #[sqlx::test]
    async fn a_refused_export_discloses_nothing(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (ctx, project, dev, identity, master) = budgeted(&db, 10, Some(5)).await;
        let actor = Principal::Machine(identity);

        assert!(
            secret::export(&db, &ctx, actor, project, dev, &master, None)
                .await
                .is_err()
        );

        // The refusal is recorded, and no export event is: the budget is
        // charged before anything is decrypted.
        let events = crate::server::audit::list(&db, &ctx, 100).await.unwrap();
        assert!(
            events
                .iter()
                .any(|e| e.action == AuditAction::IdentityThrottled),
            "a throttled agent must leave a trace, or nobody learns it happened"
        );
        assert!(
            !events
                .iter()
                .any(|e| e.action == AuditAction::EnvironmentExported),
            "a refused export must not be recorded as a disclosure"
        );
    }

    #[sqlx::test]
    async fn a_person_is_not_metered(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (ctx, project, dev, _identity, master) = budgeted(&db, 1, Some(1)).await;
        let actor = Principal::User(ctx.user_id());

        // A human clicking Reveal is bounded by being a human; the tight budget
        // above belongs to the identity, not to the organization.
        for _ in 0..5 {
            secret::get(&db, &ctx, actor, project, dev, "KEY_0", &master, None)
                .await
                .unwrap();
        }
    }

    #[sqlx::test]
    async fn a_persons_token_is_metered(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (ctx, project, dev, _identity, master) = budgeted(&db, 1, Some(1)).await;
        let actor = Principal::User(ctx.user_id());
        let token_ctx = ctx.clone().metered("key:test".to_string());

        // Spend the whole default minute budget, then one more read is refused.
        let limits = ReadLimits::resolve(None, None);
        consume(&db, "key:test", limits, limits.per_minute)
            .await
            .unwrap();
        let err = secret::get(&db, &token_ctx, actor, project, dev, "KEY_0", &master, None)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::ReadBudgetExceeded(_)), "{err:?}");

        // The same person in the browser is not held to the token's budget.
        secret::get(&db, &ctx, actor, project, dev, "KEY_0", &master, None)
            .await
            .unwrap();
    }

    #[sqlx::test]
    async fn identities_do_not_share_a_budget(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (ctx, project, dev, first, master) = budgeted(&db, 1, Some(1)).await;

        let second = create(
            &db,
            &ctx,
            "second-agent",
            &[Scope {
                project_id: project,
                environment_id: Some(dev),
                capability: Capability::Read,
            }],
            None,
            Some(1),
            None,
        )
        .await
        .unwrap();

        secret::get(
            &db,
            &ctx,
            Principal::Machine(first),
            project,
            dev,
            "KEY_0",
            &master,
            None,
        )
        .await
        .unwrap();
        assert!(
            secret::get(
                &db,
                &ctx,
                Principal::Machine(first),
                project,
                dev,
                "KEY_0",
                &master,
                None
            )
            .await
            .is_err(),
            "the first identity is exhausted"
        );

        // One runaway agent must not deny service to every other one.
        secret::get(
            &db,
            &ctx,
            Principal::Machine(second.identity.id),
            project,
            dev,
            "KEY_0",
            &master,
            None,
        )
        .await
        .unwrap();
    }

    #[sqlx::test]
    async fn the_default_budget_allows_a_full_export(pool: PgPool) {
        let db = Database::from_pool(pool);
        // No override: a legitimate caller pulling a whole environment must not
        // be refused by a default nobody tuned.
        let (ctx, project, dev, identity, master) = budgeted(&db, 50, None).await;

        let exported = secret::export(
            &db,
            &ctx,
            Principal::Machine(identity),
            project,
            dev,
            &master,
            None,
        )
        .await
        .unwrap();
        assert_eq!(exported.len(), 50);
    }

    async fn alerts_queued(db: &Database) -> i64 {
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM background_jobs WHERE kind = 'identity_throttled_alert'",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap()
    }

    #[sqlx::test]
    async fn a_throttled_identity_alerts_its_owners_once_a_day(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (ctx, project, dev, identity, master) = budgeted(&db, 1, Some(1)).await;
        let actor = Principal::Machine(identity);
        let read = || secret::get(&db, &ctx, actor, project, dev, "KEY_0", &master, None);

        read().await.unwrap();
        assert_eq!(alerts_queued(&db).await, 0, "a read within budget is quiet");

        assert!(read().await.is_err());
        assert_eq!(
            alerts_queued(&db).await,
            1,
            "the first refusal queues one alert"
        );

        assert!(read().await.is_err());
        assert_eq!(
            alerts_queued(&db).await,
            1,
            "a second within 24 hours queues none"
        );

        sqlx::query(
            "UPDATE machine_identities SET throttle_alerted_at = NOW() - INTERVAL '25 hours'",
        )
        .execute(&db.pool)
        .await
        .unwrap();
        assert!(read().await.is_err());
        assert_eq!(
            alerts_queued(&db).await,
            2,
            "after the window a new one is queued"
        );

        // The alert names what was refused and where, resolved from the trail.
        let alert = crate::server::notify::throttle_alert(&db, identity)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(alert.identity_name, "agent");
        assert_eq!(alert.project_name.as_deref(), Some("Acme API"));
        assert!(alert.environment_name.is_some());
        assert_eq!(alert.secret_key.as_deref(), Some("KEY_0"));
    }

    #[sqlx::test]
    async fn concurrent_refusals_queue_one_alert(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (_ctx, _project, _dev, identity, _master) = budgeted(&db, 0, Some(1)).await;

        // Collected, so all eight run before the first is awaited.
        let claims: Vec<_> = (0..8)
            .map(|_| {
                let db = db.clone();
                tokio::spawn(async move { queue_throttle_alert(&db, identity).await.unwrap() })
            })
            .collect();
        let mut won = 0;
        for claim in claims {
            won += usize::from(claim.await.unwrap());
        }
        assert_eq!(won, 1);
        assert_eq!(alerts_queued(&db).await, 1);
    }

    #[sqlx::test]
    async fn a_persons_throttled_token_queues_no_identity_alert(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (ctx, project, dev, _identity, master) = budgeted(&db, 1, Some(1)).await;
        let token_ctx = ctx.clone().metered("key:test".to_string());
        let limits = ReadLimits::resolve(None, None);
        consume(&db, "key:test", limits, limits.per_minute)
            .await
            .unwrap();

        let actor = Principal::User(ctx.user_id());
        assert!(
            secret::get(&db, &token_ctx, actor, project, dev, "KEY_0", &master, None)
                .await
                .is_err()
        );
        assert_eq!(alerts_queued(&db).await, 0);
    }
}
