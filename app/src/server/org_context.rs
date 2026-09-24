//! The tenant scoping seam.
//!
//! [`OrgContext`] is proof that a specific user is a member of a specific
//! organization, at a known role. It has no public constructor: the only way to
//! obtain one is [`OrgContext::resolve`], which reads membership from the
//! database and fails if there isn't any.
//!
//! Every tenant-scoped query takes an `&OrgContext` rather than a bare
//! `Uuid`, so "did anyone check that this user belongs to this org?" is
//! answered by the type system instead of by reviewer attention. That matters
//! more here than in most designs: a missing check in multi-tenant code does
//! not fail loudly, it silently serves one customer another customer's data.
//!
//! The private field is the mechanism — a struct with private fields cannot be
//! constructed outside this module even within the same crate, so no call site
//! can fabricate authority it wasn't granted.

use uuid::Uuid;

use crate::models::AppError;
use crate::models::org::Role;
use crate::server::db::Database;

/// Verified membership of `user_id` in `org_id`, at `role`.
#[derive(Debug, Clone)]
pub struct OrgContext {
    org_id: Uuid,
    user_id: Uuid,
    role: Role,
    /// Set when the request came in on a bearer token rather than a browser
    /// session: the key its secret reads are metered against. See
    /// [`metered`](Self::metered).
    read_meter: Option<String>,
    /// Blocks construction outside this module. Without it, any code in the
    /// crate could write `OrgContext { .. }` and invent access.
    _sealed: Sealed,
}

#[derive(Debug, Clone)]
struct Sealed;

impl OrgContext {
    /// Look up `user_id`'s membership in `org_id`.
    ///
    /// Returns [`AppError::NotFound`] — deliberately not `Unauthorized` — when
    /// there is no membership. A non-member should not be able to learn whether
    /// an organization exists by comparing error responses.
    pub async fn resolve(
        db: &Database,
        user_id: Uuid,
        org_id: Uuid,
    ) -> Result<OrgContext, AppError> {
        let role: Option<String> = sqlx::query_scalar!(
            "SELECT role FROM organization_members WHERE org_id = $1 AND user_id = $2",
            org_id,
            user_id
        )
        .fetch_optional(&db.pool)
        .await?;

        let Some(role) = role else {
            return Err(AppError::NotFound);
        };

        let role = Role::from_db_str(&role).ok_or_else(|| {
            // The CHECK constraint should make this unreachable; if it happens,
            // refuse rather than guess at a privilege level.
            AppError::Internal(format!("unrecognised role in database: {role}"))
        })?;

        Ok(OrgContext {
            org_id,
            user_id,
            role,
            read_meter: None,
            _sealed: Sealed,
        })
    }

    /// Resolve `org_id`, or the caller's personal org when none is given.
    ///
    /// Every user has exactly one personal org, so "no organization specified"
    /// has an unambiguous answer. That is what lets an endpoint accept an
    /// optional org without inventing a nullable-tenant code path.
    pub async fn resolve_or_personal(
        db: &Database,
        user_id: Uuid,
        org_id: Option<Uuid>,
    ) -> Result<OrgContext, AppError> {
        let org_id = match org_id {
            Some(id) => id,
            None => sqlx::query_scalar!(
                "SELECT id FROM organizations WHERE personal_owner_id = $1",
                user_id
            )
            .fetch_optional(&db.pool)
            .await?
            .ok_or(AppError::NotFound)?,
        };
        Self::resolve(db, user_id, org_id).await
    }

    /// Meter this context's secret reads against `key`.
    ///
    /// A token is how an agent acts as a person — the CLI login, an MCP
    /// connector — and it reaches everything its owner can. Metering it bounds
    /// how fast that reach can be drained, the way a machine identity's budget
    /// does; a person clicking Reveal in the browser is not metered.
    pub fn metered(mut self, key: String) -> Self {
        self.read_meter = Some(key);
        self
    }

    pub fn read_meter(&self) -> Option<&str> {
        self.read_meter.as_deref()
    }

    pub fn org_id(&self) -> Uuid {
        self.org_id
    }

    pub fn user_id(&self) -> Uuid {
        self.user_id
    }

    pub fn role(&self) -> Role {
        self.role
    }

    /// Require at least `required`, else [`AppError::Unauthorized`].
    ///
    /// Unlike [`resolve`](Self::resolve), leaking existence is fine here: the
    /// caller is already known to be a member.
    pub fn require_role(&self, required: Role) -> Result<(), AppError> {
        if self.role.at_least(required) {
            Ok(())
        } else {
            Err(AppError::Unauthorized)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::org;
    use crate::server::test_support::seed_user;
    use sqlx::PgPool;

    #[sqlx::test]
    async fn resolving_yields_the_members_role(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let org = org::create_personal(&db, owner, "owner@example.test")
            .await
            .unwrap();

        let ctx = OrgContext::resolve(&db, owner, org.id).await.unwrap();
        assert_eq!(ctx.org_id(), org.id);
        assert_eq!(ctx.user_id(), owner);
        assert_eq!(ctx.role(), Role::Owner);
    }

    #[sqlx::test]
    async fn a_non_member_cannot_resolve_a_context(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let outsider = seed_user(&db, "outsider").await;
        let org = org::create_personal(&db, owner, "owner@example.test")
            .await
            .unwrap();

        // The whole isolation guarantee in one assertion: without membership
        // there is no context, and without a context there is no scoped query.
        let err = OrgContext::resolve(&db, outsider, org.id)
            .await
            .unwrap_err();
        assert!(
            matches!(err, AppError::NotFound),
            "a non-member must not learn the org exists, so NotFound not Unauthorized"
        );
    }

    #[sqlx::test]
    async fn resolving_an_unknown_org_is_indistinguishable_from_not_belonging(pool: PgPool) {
        let db = Database::from_pool(pool);
        let user = seed_user(&db, "user").await;

        let err = OrgContext::resolve(&db, user, Uuid::new_v4())
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::NotFound));
    }

    #[sqlx::test]
    async fn role_requirements_are_enforced_in_both_directions(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let member = seed_user(&db, "member").await;
        let team = org::create(&db, owner, "Acme").await.unwrap();
        org::add_member(&db, team.id, member, Role::Member)
            .await
            .unwrap();

        let owner_ctx = OrgContext::resolve(&db, owner, team.id).await.unwrap();
        assert!(owner_ctx.require_role(Role::Owner).is_ok());
        assert!(owner_ctx.require_role(Role::Admin).is_ok());
        assert!(owner_ctx.require_role(Role::Member).is_ok());

        let member_ctx = OrgContext::resolve(&db, member, team.id).await.unwrap();
        assert!(member_ctx.require_role(Role::Member).is_ok());
        assert!(matches!(
            member_ctx.require_role(Role::Admin),
            Err(AppError::Unauthorized)
        ));
        assert!(matches!(
            member_ctx.require_role(Role::Owner),
            Err(AppError::Unauthorized)
        ));
    }

    #[sqlx::test]
    async fn removing_a_member_immediately_revokes_their_context(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let member = seed_user(&db, "member").await;
        let team = org::create(&db, owner, "Acme").await.unwrap();
        org::add_member(&db, team.id, member, Role::Member)
            .await
            .unwrap();

        assert!(OrgContext::resolve(&db, member, team.id).await.is_ok());
        org::remove_member(&db, team.id, member).await.unwrap();

        // Contexts are resolved per request, never cached, so revocation takes
        // effect on the next call rather than at some later expiry.
        assert!(matches!(
            OrgContext::resolve(&db, member, team.id).await,
            Err(AppError::NotFound)
        ));
    }
}
