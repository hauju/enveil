//! Organization store: orgs, membership, and invitations.
//!
//! Mutating functions that a request can reach take an
//! [`OrgContext`](crate::server::org_context::OrgContext) so membership is
//! always verified first. The few that don't — [`create`], [`create_personal`],
//! [`accept_invite`] — are the bootstrap cases, where no membership exists yet
//! by definition; each documents why.
//!
//! Timestamps are assigned by PostgreSQL, matching the rest of the app.

use sqlx::types::Json;
use uuid::Uuid;

use crate::models::AppError;
use crate::models::org::{OrgEntity, Role, slugify};
use crate::models::subscription::SubscriptionInfo;
use crate::server::db::Database;
use crate::server::org_context::OrgContext;

type Ts = chrono::DateTime<chrono::Utc>;

/// How long an invitation stays valid.
const INVITE_TTL_DAYS: i64 = 7;

// ---------------------------------------------------------------------------
// Organizations
// ---------------------------------------------------------------------------

/// Create an organization owned by `owner`.
///
/// No `OrgContext` because there is nothing to be a member of yet. Anyone
/// authenticated may create a team; they become its owner.
pub async fn create(db: &Database, owner: Uuid, name: &str) -> Result<OrgEntity, AppError> {
    create_inner(db, owner, name, false).await
}

/// Create the personal organization a user receives at signup.
///
/// Called from the auth store's `create_personal_organization` hook, before the
/// user has any membership — hence no `OrgContext`.
pub async fn create_personal(
    db: &Database,
    owner: Uuid,
    email: &str,
) -> Result<OrgEntity, AppError> {
    // Name it after the local part of the address; it is only ever shown to its
    // single member.
    let name = email.split('@').next().unwrap_or("Personal");
    create_inner(db, owner, name, true).await
}

async fn create_inner(
    db: &Database,
    owner: Uuid,
    name: &str,
    personal: bool,
) -> Result<OrgEntity, AppError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(AppError::Validation(
            "Organization name must be 1–64 characters".to_string(),
        ));
    }

    let mut tx = db.pool.begin().await?;

    // Slugs are user-visible and unique. Rather than failing on collision,
    // append a short suffix — a second "Acme" is ordinary, not an error.
    let base = slugify(name);
    let mut slug = base.clone();
    for attempt in 0..8 {
        let taken: Option<Uuid> =
            sqlx::query_scalar!("SELECT id FROM organizations WHERE slug = $1", slug)
                .fetch_optional(&mut *tx)
                .await?;
        if taken.is_none() {
            break;
        }
        let suffix = crypto::generate_url_safe_token(4)
            .map_err(|e| AppError::Internal(format!("slug suffix generation failed: {e}")))?;
        slug = format!("{base}-{}", suffix.to_lowercase());
        if attempt == 7 {
            return Err(AppError::Internal("could not allocate a slug".to_string()));
        }
    }

    // personal_owner_id is UNIQUE, so a second personal org for the same user
    // is rejected by the database rather than by a check the caller might skip.
    let row = sqlx::query!(
        r#"INSERT INTO organizations (name, slug, personal, personal_owner_id)
           VALUES ($1, $2, $3, $4)
           RETURNING id"#,
        name,
        slug,
        personal,
        if personal { Some(owner) } else { None },
    )
    .fetch_one(&mut *tx)
    .await?;

    // The org and its owner are written together: an org with no owner would
    // violate the single-owner invariant and be unadministrable.
    sqlx::query!(
        "INSERT INTO organization_members (org_id, user_id, role) VALUES ($1, $2, 'owner')",
        row.id,
        owner,
    )
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(OrgEntity {
        id: row.id,
        name: name.to_string(),
        slug,
        personal,
        subscription: None,
    })
}

/// Every org the user belongs to, personal first, then alphabetically.
pub async fn list_for_user(
    db: &Database,
    user_id: Uuid,
) -> Result<Vec<(OrgEntity, Role)>, AppError> {
    let rows = sqlx::query!(
        r#"SELECT o.id, o.name, o.slug, o.personal,
                  o.subscription as "subscription: Json<SubscriptionInfo>",
                  m.role
           FROM organizations o
           JOIN organization_members m ON m.org_id = o.id
           WHERE m.user_id = $1
           ORDER BY o.personal DESC, o.name ASC"#,
        user_id
    )
    .fetch_all(&db.pool)
    .await?;

    rows.into_iter()
        .map(|r| {
            let role = Role::from_db_str(&r.role)
                .ok_or_else(|| AppError::Internal(format!("unrecognised role: {}", r.role)))?;
            Ok((
                OrgEntity {
                    id: r.id,
                    name: r.name,
                    slug: r.slug,
                    personal: r.personal,
                    subscription: r.subscription.map(|j| j.0),
                },
                role,
            ))
        })
        .collect()
}

/// Read an org the caller belongs to.
pub async fn get(db: &Database, ctx: &OrgContext) -> Result<OrgEntity, AppError> {
    let row = sqlx::query!(
        r#"SELECT id, name, slug, personal,
                  subscription as "subscription: Json<SubscriptionInfo>"
           FROM organizations WHERE id = $1"#,
        ctx.org_id()
    )
    .fetch_optional(&db.pool)
    .await?
    .ok_or(AppError::NotFound)?;

    Ok(OrgEntity {
        id: row.id,
        name: row.name,
        slug: row.slug,
        personal: row.personal,
        subscription: row.subscription.map(|j| j.0),
    })
}

/// Rename an org. Admins and above.
pub async fn rename(db: &Database, ctx: &OrgContext, name: &str) -> Result<(), AppError> {
    ctx.require_role(Role::Admin)?;
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(AppError::Validation(
            "Organization name must be 1–64 characters".to_string(),
        ));
    }

    sqlx::query!(
        "UPDATE organizations SET name = $1, updated_at = NOW() WHERE id = $2",
        name,
        ctx.org_id()
    )
    .execute(&db.pool)
    .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Membership
// ---------------------------------------------------------------------------

/// Add a member directly, bypassing the invitation flow.
///
/// Test-only: invitations are how people actually join, and a production path
/// that skipped them would also skip the seat check. Un-gate it if you need
/// server-side provisioning.
#[cfg(test)]
pub async fn add_member(
    db: &Database,
    org_id: Uuid,
    user_id: Uuid,
    role: Role,
) -> Result<(), AppError> {
    if role == Role::Owner {
        // Ownership moves via transfer_ownership, which demotes the incumbent
        // in the same transaction. Adding a second owner would trip the
        // single-owner index anyway; failing here says why.
        return Err(AppError::Validation(
            "Use transfer_ownership to change owner".to_string(),
        ));
    }
    if is_personal(db, org_id).await? {
        return Err(AppError::Validation(
            "A personal organization cannot have additional members".to_string(),
        ));
    }

    sqlx::query!(
        "INSERT INTO organization_members (org_id, user_id, role) VALUES ($1, $2, $3) \
         ON CONFLICT (org_id, user_id) DO NOTHING",
        org_id,
        user_id,
        role.as_db_str(),
    )
    .execute(&db.pool)
    .await?;
    Ok(())
}

/// Members of the caller's org, owner first.
pub async fn list_members(
    db: &Database,
    ctx: &OrgContext,
) -> Result<Vec<(Uuid, String, Option<String>, Role, Ts)>, AppError> {
    let rows = sqlx::query!(
        r#"SELECT u.id, u.email, u.name, m.role, m.created_at as "created_at: Ts"
           FROM organization_members m
           JOIN users u ON u.id = m.user_id
           WHERE m.org_id = $1
           ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END,
                    u.email ASC"#,
        ctx.org_id()
    )
    .fetch_all(&db.pool)
    .await?;

    rows.into_iter()
        .map(|r| {
            let role = Role::from_db_str(&r.role)
                .ok_or_else(|| AppError::Internal(format!("unrecognised role: {}", r.role)))?;
            Ok((r.id, r.email, r.name, role, r.created_at))
        })
        .collect()
}

/// Change a member's role. Admins and above; the owner's role is not editable
/// this way.
pub async fn set_role(
    db: &Database,
    ctx: &OrgContext,
    user_id: Uuid,
    role: Role,
) -> Result<(), AppError> {
    ctx.require_role(Role::Admin)?;
    if role == Role::Owner {
        return Err(AppError::Validation(
            "Use transfer_ownership to change owner".to_string(),
        ));
    }

    let res = sqlx::query!(
        "UPDATE organization_members SET role = $1 \
         WHERE org_id = $2 AND user_id = $3 AND role <> 'owner'",
        role.as_db_str(),
        ctx.org_id(),
        user_id,
    )
    .execute(&db.pool)
    .await?;

    if res.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    Ok(())
}

/// Remove a member. Admins and above; the owner cannot be removed.
pub async fn remove_member_as(
    db: &Database,
    ctx: &OrgContext,
    user_id: Uuid,
) -> Result<(), AppError> {
    ctx.require_role(Role::Admin)?;
    if user_id == ctx.user_id() {
        return Err(AppError::Validation(
            "Use leave to remove yourself".to_string(),
        ));
    }
    remove_member_inner(db, ctx.org_id(), user_id).await
}

/// Remove a member without a context.
///
/// Test-only, for the same reason as [`add_member`]: requests go through
/// [`remove_member_as`], which checks the caller's role.
#[cfg(test)]
pub async fn remove_member(db: &Database, org_id: Uuid, user_id: Uuid) -> Result<(), AppError> {
    remove_member_inner(db, org_id, user_id).await
}

async fn remove_member_inner(db: &Database, org_id: Uuid, user_id: Uuid) -> Result<(), AppError> {
    let res = sqlx::query!(
        "DELETE FROM organization_members \
         WHERE org_id = $1 AND user_id = $2 AND role <> 'owner'",
        org_id,
        user_id,
    )
    .execute(&db.pool)
    .await?;

    if res.rows_affected() == 0 {
        // Either not a member, or the owner — who must transfer ownership
        // first, so an org is never left unadministrable.
        return Err(AppError::Validation(
            "That member cannot be removed".to_string(),
        ));
    }
    Ok(())
}

/// Hand ownership to another member, demoting the incumbent to admin.
///
/// Both writes happen in one transaction: the single-owner index would reject
/// any ordering that left two owners, and any ordering that left none would
/// strand the org.
pub async fn transfer_ownership(
    db: &Database,
    ctx: &OrgContext,
    to_user: Uuid,
) -> Result<(), AppError> {
    ctx.require_role(Role::Owner)?;
    if to_user == ctx.user_id() {
        return Ok(());
    }

    let mut tx = db.pool.begin().await?;

    let is_member: Option<String> = sqlx::query_scalar!(
        "SELECT role FROM organization_members WHERE org_id = $1 AND user_id = $2",
        ctx.org_id(),
        to_user
    )
    .fetch_optional(&mut *tx)
    .await?;
    if is_member.is_none() {
        return Err(AppError::Validation(
            "Ownership can only be transferred to a member".to_string(),
        ));
    }

    sqlx::query!(
        "UPDATE organization_members SET role = 'admin' WHERE org_id = $1 AND user_id = $2",
        ctx.org_id(),
        ctx.user_id()
    )
    .execute(&mut *tx)
    .await?;

    sqlx::query!(
        "UPDATE organization_members SET role = 'owner' WHERE org_id = $1 AND user_id = $2",
        ctx.org_id(),
        to_user
    )
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(())
}

async fn is_personal(db: &Database, org_id: Uuid) -> Result<bool, AppError> {
    Ok(
        sqlx::query_scalar!("SELECT personal FROM organizations WHERE id = $1", org_id)
            .fetch_optional(&db.pool)
            .await?
            .unwrap_or(false),
    )
}

// ---------------------------------------------------------------------------
// Invitations
// ---------------------------------------------------------------------------

/// Create an invitation and return the plaintext token, which is emailed once
/// and never stored.
pub async fn create_invite(
    db: &Database,
    ctx: &OrgContext,
    email: &str,
    role: Role,
) -> Result<String, AppError> {
    ctx.require_role(Role::Admin)?;
    if role == Role::Owner {
        return Err(AppError::Validation(
            "Cannot invite someone as owner".to_string(),
        ));
    }
    if is_personal(db, ctx.org_id()).await? {
        return Err(AppError::Validation(
            "A personal organization cannot have additional members".to_string(),
        ));
    }

    let email = email.trim().to_lowercase();
    if !email.contains('@') || email.len() > 254 {
        return Err(AppError::Validation("Invalid email address".to_string()));
    }

    // Checked before the invitation is created, so the org learns it is out of
    // seats now rather than when the invitee tries to accept.
    crate::server::billing::require_seat_available(db, ctx).await?;

    let token = crypto::generate_invitation_token()
        .map_err(|e| AppError::Internal(format!("token generation failed: {e}")))?;
    let hash = crypto::hash_secret(&token)
        .map_err(|e| AppError::Internal(format!("hashing failed: {e}")))?;
    let prefix: String = token.chars().take(12).collect();

    // Re-inviting replaces the open invitation rather than accumulating
    // duplicates, which also invalidates the previously emailed token.
    sqlx::query!(
        "DELETE FROM organization_invites \
         WHERE org_id = $1 AND lower(email) = $2 AND accepted_at IS NULL",
        ctx.org_id(),
        email,
    )
    .execute(&db.pool)
    .await?;

    sqlx::query!(
        "INSERT INTO organization_invites \
         (org_id, email, role, prefix, hash, invited_by, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, NOW() + make_interval(days => $7))",
        ctx.org_id(),
        email,
        role.as_db_str(),
        prefix,
        hash,
        ctx.user_id(),
        INVITE_TTL_DAYS as i32,
    )
    .execute(&db.pool)
    .await?;

    Ok(token)
}

/// Open invitations for the caller's org.
pub async fn list_invites(
    db: &Database,
    ctx: &OrgContext,
) -> Result<Vec<(Uuid, String, Role, Ts)>, AppError> {
    ctx.require_role(Role::Admin)?;
    let rows = sqlx::query!(
        r#"SELECT id, email, role, expires_at as "expires_at: Ts"
           FROM organization_invites
           WHERE org_id = $1 AND accepted_at IS NULL AND expires_at > NOW()
           ORDER BY created_at DESC"#,
        ctx.org_id()
    )
    .fetch_all(&db.pool)
    .await?;

    rows.into_iter()
        .map(|r| {
            let role = Role::from_db_str(&r.role)
                .ok_or_else(|| AppError::Internal(format!("unrecognised role: {}", r.role)))?;
            Ok((r.id, r.email, role, r.expires_at))
        })
        .collect()
}

/// Withdraw an invitation.
pub async fn revoke_invite(db: &Database, ctx: &OrgContext, id: Uuid) -> Result<(), AppError> {
    ctx.require_role(Role::Admin)?;
    let res = sqlx::query!(
        "DELETE FROM organization_invites WHERE id = $1 AND org_id = $2 AND accepted_at IS NULL",
        id,
        ctx.org_id(),
    )
    .execute(&db.pool)
    .await?;

    if res.rows_affected() == 0 {
        return Err(AppError::NotFound);
    }
    Ok(())
}

/// Redeem an invitation token, adding `user_id` to the org.
///
/// No `OrgContext`: the caller is by definition not yet a member — the token is
/// the authority. Returns the org joined.
pub async fn accept_invite(db: &Database, user_id: Uuid, token: &str) -> Result<Uuid, AppError> {
    let prefix: String = token.chars().take(12).collect();

    let candidates = sqlx::query!(
        r#"SELECT id, org_id, role, hash
           FROM organization_invites
           WHERE prefix = $1 AND accepted_at IS NULL AND expires_at > NOW()"#,
        prefix
    )
    .fetch_all(&db.pool)
    .await?;

    for candidate in candidates {
        if !crypto::verify_secret(&candidate.hash, token) {
            continue;
        }

        let role = Role::from_db_str(&candidate.role)
            .ok_or_else(|| AppError::Internal(format!("unrecognised role: {}", candidate.role)))?;

        let mut tx = db.pool.begin().await?;

        // Marking acceptance is conditional on it still being open, so two
        // simultaneous redemptions of the same token cannot both proceed.
        let claimed = sqlx::query!(
            "UPDATE organization_invites SET accepted_at = NOW() \
             WHERE id = $1 AND accepted_at IS NULL",
            candidate.id
        )
        .execute(&mut *tx)
        .await?;
        if claimed.rows_affected() == 0 {
            return Err(AppError::Validation(
                "That invitation has already been used".to_string(),
            ));
        }

        sqlx::query!(
            "INSERT INTO organization_members (org_id, user_id, role) VALUES ($1, $2, $3) \
             ON CONFLICT (org_id, user_id) DO NOTHING",
            candidate.org_id,
            user_id,
            role.as_db_str(),
        )
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        return Ok(candidate.org_id);
    }

    Err(AppError::Validation(
        "That invitation is invalid or has expired".to_string(),
    ))
}

// ---------------------------------------------------------------------------
// Seats
// ---------------------------------------------------------------------------

/// How many members currently occupy a seat.
///
/// Counted from membership rather than tracked as a column, so it cannot drift
/// out of sync with who is actually in the org.
pub async fn seats_used(db: &Database, org_id: Uuid) -> Result<i64, AppError> {
    let used = sqlx::query_scalar!(
        "SELECT count(*) FROM organization_members WHERE org_id = $1",
        org_id
    )
    .fetch_one(&db.pool)
    .await?
    .unwrap_or(0);
    Ok(used)
}

/// Seats already committed: current members plus invitations still outstanding.
///
/// Pending invites count. Otherwise an org at its limit could invite any number
/// of people, and the overage would only surface when they tried to accept —
/// after they had been told they were welcome.
pub async fn seats_committed(db: &Database, org_id: Uuid) -> Result<i64, AppError> {
    let committed = sqlx::query_scalar!(
        "SELECT (SELECT count(*) FROM organization_members WHERE org_id = $1) \
              + (SELECT count(*) FROM organization_invites \
                 WHERE org_id = $1 AND accepted_at IS NULL AND expires_at > NOW())",
        org_id
    )
    .fetch_one(&db.pool)
    .await?
    .unwrap_or(0);
    Ok(committed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::test_support::seed_user;
    use sqlx::PgPool;

    /// Give an org a plan with room to invite.
    ///
    /// Seats are enforced at invite time, so any test about invitations needs a
    /// paid org — on the free tier the owner already occupies the only seat.
    async fn grant_seats(db: &Database, org_id: Uuid) {
        sqlx::query("UPDATE organizations SET subscription = $1 WHERE id = $2")
            .bind(sqlx::types::Json(serde_json::json!({
                "subscription_id": "sub_test",
                "customer_id": "cus_test",
                "status": "active",
                "tier": "pro",
                "current_period_end": null,
                "updated_at": "2026-01-01T00:00:00Z"
            })))
            .bind(org_id)
            .execute(&db.pool)
            .await
            .unwrap();
    }

    async fn ctx_for(db: &Database, user: Uuid, org: Uuid) -> OrgContext {
        OrgContext::resolve(db, user, org).await.unwrap()
    }

    #[sqlx::test]
    async fn a_new_org_has_exactly_one_owner(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;

        let team = create(&db, owner, "Acme Corp").await.unwrap();
        assert_eq!(team.name, "Acme Corp");
        assert_eq!(team.slug, "acme-corp");
        assert!(!team.personal);

        let ctx = ctx_for(&db, owner, team.id).await;
        let members = list_members(&db, &ctx).await.unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].3, Role::Owner);
    }

    #[sqlx::test]
    async fn slugs_are_made_unique_rather_than_rejected(pool: PgPool) {
        let db = Database::from_pool(pool);
        let a = seed_user(&db, "a").await;
        let b = seed_user(&db, "b").await;

        let first = create(&db, a, "Acme").await.unwrap();
        let second = create(&db, b, "Acme").await.unwrap();

        // A second company called Acme is ordinary, not an error.
        assert_eq!(first.slug, "acme");
        assert_ne!(second.slug, first.slug);
        assert!(second.slug.starts_with("acme-"));
    }

    #[sqlx::test]
    async fn names_are_validated(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;

        assert!(matches!(
            create(&db, owner, "   ").await,
            Err(AppError::Validation(_))
        ));
        assert!(matches!(
            create(&db, owner, &"x".repeat(65)).await,
            Err(AppError::Validation(_))
        ));
    }

    #[sqlx::test]
    async fn a_personal_org_is_linked_to_its_user_and_stays_solo(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "solo").await;
        let other = seed_user(&db, "other").await;

        let personal = create_personal(&db, owner, "solo@example.test")
            .await
            .unwrap();
        assert!(personal.personal);
        assert_eq!(
            personal.name, "solo",
            "named from the local part of the address"
        );

        let linked: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM organizations WHERE personal_owner_id = $1")
                .bind(owner)
                .fetch_optional(&db.pool)
                .await
                .unwrap();
        assert_eq!(linked, Some(personal.id));

        // The one-code-path model depends on personal orgs never gaining members.
        assert!(matches!(
            add_member(&db, personal.id, other, Role::Member).await,
            Err(AppError::Validation(_))
        ));
    }

    #[sqlx::test]
    async fn a_user_can_hold_only_one_personal_org(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "solo").await;

        create_personal(&db, owner, "solo@example.test")
            .await
            .unwrap();
        // Enforced by the unique column, not merely by the caller checking first.
        let second = create_personal(&db, owner, "solo@example.test").await;
        assert!(
            second.is_err(),
            "the database must reject a second personal org"
        );
    }

    #[sqlx::test]
    async fn listing_shows_only_the_users_own_orgs_personal_first(pool: PgPool) {
        let db = Database::from_pool(pool);
        let user = seed_user(&db, "user").await;
        let stranger = seed_user(&db, "stranger").await;

        create_personal(&db, user, "user@example.test")
            .await
            .unwrap();
        create(&db, user, "Zebra").await.unwrap();
        create(&db, user, "Alpha").await.unwrap();
        create(&db, stranger, "Not Mine").await.unwrap();

        let orgs = list_for_user(&db, user).await.unwrap();
        assert_eq!(orgs.len(), 3, "must not include another user's org");
        assert!(orgs[0].0.personal, "personal org sorts first");
        assert_eq!(orgs[1].0.name, "Alpha");
        assert_eq!(orgs[2].0.name, "Zebra");
    }

    #[sqlx::test]
    async fn members_cannot_administer_and_admins_cannot_own(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let admin = seed_user(&db, "admin").await;
        let member = seed_user(&db, "member").await;
        let team = create(&db, owner, "Acme").await.unwrap();
        add_member(&db, team.id, admin, Role::Admin).await.unwrap();
        add_member(&db, team.id, member, Role::Member)
            .await
            .unwrap();

        let member_ctx = ctx_for(&db, member, team.id).await;
        assert!(matches!(
            rename(&db, &member_ctx, "Renamed").await,
            Err(AppError::Unauthorized)
        ));
        assert!(matches!(
            create_invite(&db, &member_ctx, "x@example.test", Role::Member).await,
            Err(AppError::Unauthorized)
        ));
        assert!(matches!(
            list_invites(&db, &member_ctx).await,
            Err(AppError::Unauthorized)
        ));

        // An admin can manage members but not seize ownership.
        let admin_ctx = ctx_for(&db, admin, team.id).await;
        assert!(rename(&db, &admin_ctx, "Renamed").await.is_ok());
        assert!(matches!(
            transfer_ownership(&db, &admin_ctx, admin).await,
            Err(AppError::Unauthorized)
        ));
        assert!(matches!(
            set_role(&db, &admin_ctx, member, Role::Owner).await,
            Err(AppError::Validation(_))
        ));
    }

    #[sqlx::test]
    async fn the_owner_cannot_be_removed_leaving_the_org_stranded(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let admin = seed_user(&db, "admin").await;
        let team = create(&db, owner, "Acme").await.unwrap();
        add_member(&db, team.id, admin, Role::Admin).await.unwrap();

        let admin_ctx = ctx_for(&db, admin, team.id).await;
        assert!(
            remove_member_as(&db, &admin_ctx, owner).await.is_err(),
            "an org must never be left without an owner"
        );
        assert!(OrgContext::resolve(&db, owner, team.id).await.is_ok());
    }

    #[sqlx::test]
    async fn ownership_transfers_atomically(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let successor = seed_user(&db, "successor").await;
        let team = create(&db, owner, "Acme").await.unwrap();
        add_member(&db, team.id, successor, Role::Member)
            .await
            .unwrap();

        let owner_ctx = ctx_for(&db, owner, team.id).await;
        transfer_ownership(&db, &owner_ctx, successor)
            .await
            .unwrap();

        assert_eq!(ctx_for(&db, successor, team.id).await.role(), Role::Owner);
        assert_eq!(ctx_for(&db, owner, team.id).await.role(), Role::Admin);

        let owners: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM organization_members WHERE org_id = $1 AND role = 'owner'",
        )
        .bind(team.id)
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert_eq!(owners, 1, "exactly one owner at all times");
    }

    #[sqlx::test]
    async fn ownership_cannot_be_transferred_to_an_outsider(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let outsider = seed_user(&db, "outsider").await;
        let team = create(&db, owner, "Acme").await.unwrap();

        let ctx = ctx_for(&db, owner, team.id).await;
        assert!(matches!(
            transfer_ownership(&db, &ctx, outsider).await,
            Err(AppError::Validation(_))
        ));
        assert_eq!(ctx_for(&db, owner, team.id).await.role(), Role::Owner);
    }

    #[sqlx::test]
    async fn an_invitation_is_redeemable_once(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let invitee = seed_user(&db, "invitee").await;
        let team = create(&db, owner, "Acme").await.unwrap();
        grant_seats(&db, team.id).await;
        let ctx = ctx_for(&db, owner, team.id).await;

        let token = create_invite(&db, &ctx, "Invitee@Example.test", Role::Member)
            .await
            .unwrap();

        // Stored hashed, exactly like API keys.
        let stored: String = sqlx::query_scalar("SELECT hash FROM organization_invites LIMIT 1")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_ne!(stored, token);
        assert!(!stored.contains(&token));

        let joined = accept_invite(&db, invitee, &token).await.unwrap();
        assert_eq!(joined, team.id);
        assert_eq!(ctx_for(&db, invitee, team.id).await.role(), Role::Member);

        // Replay must fail, so a leaked link cannot be reused.
        assert!(accept_invite(&db, invitee, &token).await.is_err());
    }

    #[sqlx::test]
    async fn a_forged_or_expired_invitation_is_refused(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let outsider = seed_user(&db, "outsider").await;
        let team = create(&db, owner, "Acme").await.unwrap();
        grant_seats(&db, team.id).await;
        let ctx = ctx_for(&db, owner, team.id).await;

        let token = create_invite(&db, &ctx, "invitee@example.test", Role::Member)
            .await
            .unwrap();

        assert!(
            accept_invite(&db, outsider, "totally-made-up")
                .await
                .is_err()
        );
        // Same prefix, different secret: the prefix only narrows the search.
        let forged = format!("{}tampered", &token[..12]);
        assert!(accept_invite(&db, outsider, &forged).await.is_err());
        assert!(matches!(
            OrgContext::resolve(&db, outsider, team.id).await,
            Err(AppError::NotFound)
        ));

        sqlx::query("UPDATE organization_invites SET expires_at = NOW() - interval '1 day'")
            .execute(&db.pool)
            .await
            .unwrap();
        assert!(
            accept_invite(&db, outsider, &token).await.is_err(),
            "an expired invitation must not be redeemable"
        );
    }

    #[sqlx::test]
    async fn re_inviting_replaces_the_open_invitation(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let invitee = seed_user(&db, "invitee").await;
        let team = create(&db, owner, "Acme").await.unwrap();
        grant_seats(&db, team.id).await;
        let ctx = ctx_for(&db, owner, team.id).await;

        let first = create_invite(&db, &ctx, "invitee@example.test", Role::Member)
            .await
            .unwrap();
        let second = create_invite(&db, &ctx, "invitee@example.test", Role::Admin)
            .await
            .unwrap();

        assert_eq!(
            list_invites(&db, &ctx).await.unwrap().len(),
            1,
            "no duplicates"
        );
        // Re-inviting invalidates the link already sent.
        assert!(accept_invite(&db, invitee, &first).await.is_err());
        accept_invite(&db, invitee, &second).await.unwrap();
        assert_eq!(ctx_for(&db, invitee, team.id).await.role(), Role::Admin);
    }

    #[sqlx::test]
    async fn revoking_an_invitation_kills_the_emailed_link(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let invitee = seed_user(&db, "invitee").await;
        let team = create(&db, owner, "Acme").await.unwrap();
        grant_seats(&db, team.id).await;
        let ctx = ctx_for(&db, owner, team.id).await;

        let token = create_invite(&db, &ctx, "invitee@example.test", Role::Member)
            .await
            .unwrap();
        let id = list_invites(&db, &ctx).await.unwrap()[0].0;
        revoke_invite(&db, &ctx, id).await.unwrap();

        assert!(accept_invite(&db, invitee, &token).await.is_err());
        assert!(list_invites(&db, &ctx).await.unwrap().is_empty());
    }

    #[sqlx::test]
    async fn deleting_an_org_takes_its_membership_and_invites(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let team = create(&db, owner, "Acme").await.unwrap();
        grant_seats(&db, team.id).await;
        let ctx = ctx_for(&db, owner, team.id).await;
        create_invite(&db, &ctx, "invitee@example.test", Role::Member)
            .await
            .unwrap();

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(team.id)
            .execute(&db.pool)
            .await
            .unwrap();

        // No membership or invitation may outlive the org it grants access to.
        let members: i64 = sqlx::query_scalar("SELECT count(*) FROM organization_members")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        let invites: i64 = sqlx::query_scalar("SELECT count(*) FROM organization_invites")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!((members, invites), (0, 0));
    }

    #[sqlx::test]
    async fn a_free_org_cannot_invite_anyone(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let team = create(&db, owner, "Acme").await.unwrap();
        let ctx = ctx_for(&db, owner, team.id).await;

        // No plan means one seat, already taken by the owner. Refusing here
        // rather than at acceptance means nobody is invited and then turned away.
        assert!(matches!(
            create_invite(&db, &ctx, "someone@example.test", Role::Member).await,
            Err(AppError::SubscriptionRequired(_))
        ));
    }
}
