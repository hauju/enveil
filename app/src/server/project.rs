//! Project and environment store.
//!
//! Every function takes an [`OrgContext`], so a caller cannot reach a project
//! without having proved membership of the organization that owns it. Project
//! ids are never trusted on their own: each query filters on `org_id` as well,
//! so a guessed id from another tenant resolves to `NotFound` rather than to
//! someone else's data.

use enveil_core::audit::AuditAction;
use enveil_core::identity::Principal;
use enveil_core::project::{DEFAULT_ENVIRONMENTS, Environment, Project, slugify, validate_name};
use uuid::Uuid;

use crate::models::AppError;
use crate::models::org::Role;
use crate::server::audit::{self, Record};
use crate::server::db::Database;
use crate::server::envelope::{ProjectKey, unwrap_data_key, wrap_new_data_key};
use crate::server::org_context::OrgContext;

type Ts = chrono::DateTime<chrono::Utc>;

/// Create a project, its data key and its default environments in one
/// transaction.
///
/// All three or none: a project whose data key failed to write cannot store a
/// secret, and a project with no environments has nowhere to put one.
pub async fn create(
    db: &Database,
    ctx: &OrgContext,
    name: &str,
    description: Option<&str>,
    master: &[u8; 32],
) -> Result<Project, AppError> {
    ctx.require_role(Role::Member)?;
    let name = validate_name(name).map_err(|e| AppError::Validation(e.to_string()))?;
    // The id is chosen here rather than by the database: the data key is
    // wrapped bound to it, before the row exists.
    let project_id = Uuid::new_v4();
    let wrapped = wrap_new_data_key(master, project_id)?;

    let mut tx = db.pool.begin().await?;

    // A second "API" in the same org is ordinary rather than an error, so
    // collisions take a suffix instead of failing the request.
    let base = slugify(&name);
    let mut slug = base.clone();
    for attempt in 1..=32 {
        let taken: Option<Uuid> = sqlx::query_scalar!(
            "SELECT id FROM projects WHERE org_id = $1 AND slug = $2",
            ctx.org_id(),
            slug
        )
        .fetch_optional(&mut *tx)
        .await?;
        if taken.is_none() {
            break;
        }
        slug = format!("{base}-{}", attempt + 1);
    }

    let row = sqlx::query!(
        r#"INSERT INTO projects (id, org_id, name, slug, description, wrapped_data_key)
           VALUES ($1, $2, $3, $4, $5, $6)
           RETURNING id, org_id, name, slug, description, created_at as "created_at: Ts""#,
        project_id,
        ctx.org_id(),
        name,
        slug,
        description,
        wrapped,
    )
    .fetch_one(&mut *tx)
    .await?;

    for (position, (env_name, env_slug, protected)) in DEFAULT_ENVIRONMENTS.iter().enumerate() {
        sqlx::query!(
            "INSERT INTO environments (project_id, name, slug, position, protected)
             VALUES ($1, $2, $3, $4, $5)",
            row.id,
            *env_name,
            *env_slug,
            position as i32,
            *protected,
        )
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;

    Ok(Project {
        id: row.id,
        org_id: row.org_id,
        name: row.name,
        slug: row.slug,
        description: row.description,
        created_at: row.created_at,
    })
}

pub async fn list(db: &Database, ctx: &OrgContext) -> Result<Vec<Project>, AppError> {
    let rows = sqlx::query!(
        r#"SELECT id, org_id, name, slug, description, created_at as "created_at: Ts"
           FROM projects WHERE org_id = $1 ORDER BY name"#,
        ctx.org_id()
    )
    .fetch_all(&db.pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|row| Project {
            id: row.id,
            org_id: row.org_id,
            name: row.name,
            slug: row.slug,
            description: row.description,
            created_at: row.created_at,
        })
        .collect())
}

pub struct ProjectSummary {
    pub project: Project,
    pub secrets: i64,
    pub environments: i64,
    pub protected: i64,
    pub expiring_secrets: i64,
}

pub async fn summaries(db: &Database, ctx: &OrgContext) -> Result<Vec<ProjectSummary>, AppError> {
    let rows = sqlx::query!(
        r#"SELECT p.id, p.org_id, p.name, p.slug, p.description, p.created_at as "created_at: Ts",
                  s.total as "secrets!", s.expiring as "expiring_secrets!",
                  e.total as "environments!", e.protected as "protected!"
           FROM projects p
           CROSS JOIN LATERAL (
               SELECT COUNT(*) AS total,
                      COUNT(*) FILTER (WHERE expires_at > NOW()
                           AND expires_at <= NOW() + make_interval(days => $2)) AS expiring
               FROM secrets k WHERE k.project_id = p.id
                 AND (EXISTS (SELECT 1 FROM secret_values v WHERE v.secret_id = k.id AND v.deleted_at IS NULL)
                      OR EXISTS (SELECT 1 FROM secret_links l WHERE l.secret_id = k.id))
           ) s
           CROSS JOIN LATERAL (
               SELECT COUNT(*) AS total, COUNT(*) FILTER (WHERE protected) AS protected
               FROM environments WHERE project_id = p.id
           ) e
           WHERE p.org_id = $1
           ORDER BY LOWER(p.name), p.slug"#,
        ctx.org_id(),
        crate::server::notify::EXPIRY_WARNING_DAYS,
    )
    .fetch_all(&db.pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|row| ProjectSummary {
            project: Project {
                id: row.id,
                org_id: row.org_id,
                name: row.name,
                slug: row.slug,
                description: row.description,
                created_at: row.created_at,
            },
            secrets: row.secrets,
            environments: row.environments,
            protected: row.protected,
            expiring_secrets: row.expiring_secrets,
        })
        .collect())
}

/// Look a project up by id, scoped to the caller's organization.
pub async fn get(db: &Database, ctx: &OrgContext, project_id: Uuid) -> Result<Project, AppError> {
    let row = sqlx::query!(
        r#"SELECT id, org_id, name, slug, description, created_at as "created_at: Ts"
           FROM projects WHERE id = $1 AND org_id = $2"#,
        project_id,
        ctx.org_id()
    )
    .fetch_optional(&db.pool)
    .await?
    .ok_or(AppError::NotFound)?;

    Ok(Project {
        id: row.id,
        org_id: row.org_id,
        name: row.name,
        slug: row.slug,
        description: row.description,
        created_at: row.created_at,
    })
}

/// Look a project up by its slug — what a CLI argument or an MCP tool call
/// carries, since neither has a UUID to hand.
pub async fn get_by_slug(db: &Database, ctx: &OrgContext, slug: &str) -> Result<Project, AppError> {
    let row = sqlx::query!(
        r#"SELECT id, org_id, name, slug, description, created_at as "created_at: Ts"
           FROM projects WHERE org_id = $1 AND slug = $2"#,
        ctx.org_id(),
        slug
    )
    .fetch_optional(&db.pool)
    .await?
    .ok_or(AppError::NotFound)?;

    Ok(Project {
        id: row.id,
        org_id: row.org_id,
        name: row.name,
        slug: row.slug,
        description: row.description,
        created_at: row.created_at,
    })
}

/// Change a project's display name and, when `slug` is given, its slug.
///
/// API paths, `.enveil.toml` files and the MCP tools address a project by
/// slug, so a new slug breaks whatever still uses the old one. That is why it
/// is opt-in and takes an Admin, while the name alone takes a Member.
pub async fn rename(
    db: &Database,
    ctx: &OrgContext,
    project_id: Uuid,
    name: &str,
    slug: Option<&str>,
) -> Result<Project, AppError> {
    ctx.require_role(if slug.is_some() {
        Role::Admin
    } else {
        Role::Member
    })?;
    let name = validate_name(name).map_err(|e| AppError::Validation(e.to_string()))?;
    if let Some(slug) = slug
        && (slug.is_empty() || slugify(slug) != slug)
    {
        return Err(AppError::Validation(
            "Slug must be lowercase letters, digits and single hyphens, up to 48 characters"
                .to_string(),
        ));
    }
    let row = sqlx::query!(
        r#"UPDATE projects SET name = $1, slug = COALESCE($2, slug), updated_at = NOW()
           WHERE id = $3 AND org_id = $4
           RETURNING id, org_id, name, slug, description, created_at as "created_at: Ts""#,
        name,
        slug,
        project_id,
        ctx.org_id()
    )
    .fetch_optional(&db.pool)
    .await
    .map_err(|e| match AppError::from(e) {
        AppError::Conflict(_) => {
            AppError::Conflict("Another project already uses that slug.".to_string())
        }
        other => other,
    })?
    .ok_or(AppError::NotFound)?;

    Ok(Project {
        id: row.id,
        org_id: row.org_id,
        name: row.name,
        slug: row.slug,
        description: row.description,
        created_at: row.created_at,
    })
}

/// Delete a project, and with it every secret it held.
///
/// Admin or above: this destroys credentials that running systems depend on.
pub async fn delete(db: &Database, ctx: &OrgContext, project_id: Uuid) -> Result<(), AppError> {
    ctx.require_role(Role::Admin)?;
    crate::server::secret::refuse_project_linked_to(db, ctx, project_id).await?;
    let deleted = sqlx::query!(
        "DELETE FROM projects WHERE id = $1 AND org_id = $2",
        project_id,
        ctx.org_id()
    )
    .execute(&db.pool)
    .await?
    .rows_affected();

    if deleted == 0 {
        return Err(AppError::NotFound);
    }
    Ok(())
}

pub async fn environments(
    db: &Database,
    ctx: &OrgContext,
    project_id: Uuid,
) -> Result<Vec<Environment>, AppError> {
    // Join through projects so the org filter still applies.
    let rows = sqlx::query!(
        r#"SELECT e.id, e.project_id, e.name, e.slug, e.position, e.protected,
                  e.created_at as "created_at: Ts"
           FROM environments e
           JOIN projects p ON p.id = e.project_id
           WHERE e.project_id = $1 AND p.org_id = $2
           ORDER BY e.position, e.name"#,
        project_id,
        ctx.org_id()
    )
    .fetch_all(&db.pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|row| Environment {
            id: row.id,
            project_id: row.project_id,
            name: row.name,
            slug: row.slug,
            position: row.position,
            protected: row.protected,
            created_at: row.created_at,
        })
        .collect())
}

/// Resolve an environment by slug within a project the caller may reach.
pub async fn environment_by_slug(
    db: &Database,
    ctx: &OrgContext,
    project_id: Uuid,
    slug: &str,
) -> Result<Environment, AppError> {
    let row = sqlx::query!(
        r#"SELECT e.id, e.project_id, e.name, e.slug, e.position, e.protected,
                  e.created_at as "created_at: Ts"
           FROM environments e
           JOIN projects p ON p.id = e.project_id
           WHERE e.project_id = $1 AND p.org_id = $2 AND e.slug = $3"#,
        project_id,
        ctx.org_id(),
        slug
    )
    .fetch_optional(&db.pool)
    .await?
    .ok_or(AppError::NotFound)?;

    Ok(Environment {
        id: row.id,
        project_id: row.project_id,
        name: row.name,
        slug: row.slug,
        position: row.position,
        protected: row.protected,
        created_at: row.created_at,
    })
}

/// Protect or unprotect an environment: in a protected one, a Member may see
/// keys and metadata but not read or change values.
///
/// Admin or above, and audited: it decides who can reach production values.
pub async fn set_environment_protected(
    db: &Database,
    ctx: &OrgContext,
    environment_id: Uuid,
    protected: bool,
) -> Result<(), AppError> {
    ctx.require_role(Role::Admin)?;
    // Through projects, so an environment of another tenant is `NotFound`.
    let project_id = sqlx::query_scalar!(
        r#"UPDATE environments e SET protected = $1
           FROM projects p
           WHERE p.id = e.project_id AND e.id = $2 AND p.org_id = $3
           RETURNING e.project_id"#,
        protected,
        environment_id,
        ctx.org_id()
    )
    .fetch_optional(&db.pool)
    .await?
    .ok_or(AppError::NotFound)?;

    audit::record(
        db,
        Record {
            org_id: ctx.org_id(),
            actor: Principal::User(ctx.user_id()),
            action: AuditAction::EnvironmentProtectionChanged,
            project_id: Some(project_id),
            environment_id: Some(environment_id),
            secret_key: None,
            secret_version: None,
            source_ip: None,
        },
    )
    .await;
    Ok(())
}

/// Unwrap a project's data key.
///
/// Scoped like every other read here: a project id from another tenant yields
/// `NotFound`, so this cannot be used to obtain a key the caller may not use.
pub async fn data_key(
    db: &Database,
    ctx: &OrgContext,
    project_id: Uuid,
    master: &[u8; 32],
) -> Result<ProjectKey, AppError> {
    let wrapped: String = sqlx::query_scalar!(
        "SELECT wrapped_data_key FROM projects WHERE id = $1 AND org_id = $2",
        project_id,
        ctx.org_id()
    )
    .fetch_optional(&db.pool)
    .await?
    .ok_or(AppError::NotFound)?;

    unwrap_data_key(&wrapped, master, project_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::test_support::seed_user;
    use crate::server::{org, secret};
    use sqlx::PgPool;

    #[sqlx::test]
    async fn overview_metadata_is_scoped_and_does_not_disclose_values(pool: PgPool) {
        let db = Database::from_pool(pool);
        let user = seed_user(&db, "owner").await;
        let org = org::create_personal(&db, user, "owner@example.test")
            .await
            .unwrap();
        let other = org::create(&db, user, "Other").await.unwrap();
        let ctx = OrgContext::resolve(&db, user, org.id).await.unwrap();
        let other_ctx = OrgContext::resolve(&db, user, other.id).await.unwrap();
        let master = [7u8; 32];
        let project = create(&db, &ctx, "api", None, &master).await.unwrap();
        let empty = create(&db, &ctx, "API", None, &master).await.unwrap();
        create(&db, &other_ctx, "Outside", None, &master)
            .await
            .unwrap();

        let actor = Principal::User(user);
        for slug in ["dev", "prod"] {
            let environment = environment_by_slug(&db, &ctx, project.id, slug)
                .await
                .unwrap();
            secret::set(
                &db,
                &ctx,
                actor,
                project.id,
                environment.id,
                "API_TOKEN",
                "credential",
                &master,
                None,
            )
            .await
            .unwrap();
        }
        sqlx::query(
            "UPDATE secrets SET expires_at = NOW() + INTERVAL '1 day' WHERE project_id = $1",
        )
        .bind(project.id)
        .execute(&db.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO secrets (project_id, key, expires_at) VALUES
             ($1, 'EXPIRED', NOW() - INTERVAL '1 day'),
             ($1, 'LATER', NOW() + INTERVAL '8 days'),
             ($1, 'NO_EXPIRY', NULL)",
        )
        .bind(project.id)
        .execute(&db.pool)
        .await
        .unwrap();

        let dev = environment_by_slug(&db, &ctx, project.id, "dev")
            .await
            .unwrap();
        for key in ["EXPIRED", "LATER", "NO_EXPIRY"] {
            secret::set(
                &db, &ctx, actor, project.id, dev.id, key, "fixture", &master, None,
            )
            .await
            .unwrap();
        }

        audit::record(
            &db,
            Record {
                org_id: ctx.org_id(),
                actor: Principal::User(Uuid::new_v4()),
                action: AuditAction::ProjectDeleted,
                project_id: None,
                environment_id: None,
                secret_key: None,
                secret_version: None,
                source_ip: None,
            },
        )
        .await;

        let events = audit::list(&db, &ctx, 100).await.unwrap();
        let projects = summaries(&db, &ctx).await.unwrap();
        assert_eq!(projects.len(), 2);
        let summary = &projects[0];
        assert_eq!(summary.project.id, project.id);
        assert_eq!(summary.secrets, 4);
        assert_eq!(summary.environments, 3);
        assert_eq!(summary.protected, 1);
        assert_eq!(summary.expiring_secrets, 1);
        assert_eq!(projects[1].project.id, empty.id);
        assert_eq!(projects[1].secrets, 0);

        let ids: Vec<_> = events.iter().map(|event| event.id).collect();
        let context = audit::activity_context(&db, &ctx, &ids).await.unwrap();
        let production = context
            .iter()
            .find(|entry| entry.environment_name.as_deref() == Some("Production"))
            .unwrap();
        assert_eq!(production.actor_name.as_deref(), Some("owner@example.test"));
        assert_eq!(
            production.project_slug.as_deref(),
            Some(project.slug.as_str())
        );
        assert!(production.secret_exists);
        let deleted = context
            .iter()
            .find(|entry| entry.project_slug.is_none())
            .unwrap();
        assert!(deleted.actor_name.is_none());
        assert!(deleted.environment_name.is_none());
        assert!(deleted.project_name.is_none());
        assert!(!deleted.secret_exists);
        assert!(
            audit::activity_context(&db, &other_ctx, &ids)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(audit::list(&db, &ctx, 100).await.unwrap(), events);
        assert!(events.iter().all(|event| !event.action.discloses_secrets()));

        secret::delete(&db, &ctx, actor, project.id, None, "API_TOKEN", None)
            .await
            .unwrap();
        let projects = summaries(&db, &ctx).await.unwrap();
        assert_eq!(projects[0].secrets, 3);
        assert_eq!(projects[0].expiring_secrets, 0);
        let context = audit::activity_context(&db, &ctx, &[production.id])
            .await
            .unwrap();
        assert!(!context[0].secret_exists);
    }

    #[sqlx::test]
    async fn a_new_project_starts_with_production_protected(pool: PgPool) {
        let db = Database::from_pool(pool);
        let user = seed_user(&db, "owner").await;
        let personal = org::create_personal(&db, user, "owner@example.test")
            .await
            .unwrap();
        let ctx = OrgContext::resolve(&db, user, personal.id).await.unwrap();
        let project = create(&db, &ctx, "Acme API", None, &[7u8; 32])
            .await
            .unwrap();

        let protected: Vec<(String, bool)> = environments(&db, &ctx, project.id)
            .await
            .unwrap()
            .into_iter()
            .map(|e| (e.slug, e.protected))
            .collect();
        assert_eq!(
            protected,
            [
                ("dev".to_string(), false),
                ("staging".to_string(), false),
                ("prod".to_string(), true)
            ]
        );
    }

    #[sqlx::test]
    async fn renaming_changes_the_name_and_keeps_the_slug(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let outsider = seed_user(&db, "outsider").await;
        let personal = org::create_personal(&db, owner, "owner@example.test")
            .await
            .unwrap();
        let other = org::create_personal(&db, outsider, "outsider@example.test")
            .await
            .unwrap();
        let ctx = OrgContext::resolve(&db, owner, personal.id).await.unwrap();
        let other_ctx = OrgContext::resolve(&db, outsider, other.id).await.unwrap();
        let project = create(&db, &ctx, "Acme API", None, &[7u8; 32])
            .await
            .unwrap();

        let renamed = rename(&db, &ctx, project.id, "  Billing  ", None)
            .await
            .unwrap();
        assert_eq!(renamed.name, "Billing");
        assert_eq!(renamed.slug, "acme-api");
        assert_eq!(get(&db, &ctx, project.id).await.unwrap().name, "Billing");

        assert!(matches!(
            rename(&db, &ctx, project.id, "   ", None).await,
            Err(AppError::Validation(_))
        ));
        // Another organization cannot rename it by guessing the id.
        assert!(matches!(
            rename(&db, &other_ctx, project.id, "Mine", None).await,
            Err(AppError::NotFound)
        ));
    }

    #[sqlx::test]
    async fn a_slug_changes_only_when_asked_and_stays_unique(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let member = seed_user(&db, "member").await;
        let team = org::create(&db, owner, "Acme").await.unwrap();
        org::add_member(&db, team.id, member, Role::Member)
            .await
            .unwrap();
        let ctx = OrgContext::resolve(&db, owner, team.id).await.unwrap();
        let member_ctx = OrgContext::resolve(&db, member, team.id).await.unwrap();
        let project = create(&db, &ctx, "Acme API", None, &[7u8; 32])
            .await
            .unwrap();
        create(&db, &ctx, "Billing", None, &[7u8; 32])
            .await
            .unwrap();

        let moved = rename(&db, &ctx, project.id, "Acme API", Some("acme"))
            .await
            .unwrap();
        assert_eq!(moved.slug, "acme");
        assert!(get_by_slug(&db, &ctx, "acme-api").await.is_err());

        for bad in ["", "Acme", "a b", "-a", "a--b"] {
            assert!(matches!(
                rename(&db, &ctx, project.id, "Acme API", Some(bad)).await,
                Err(AppError::Validation(_))
            ));
        }
        assert!(matches!(
            rename(&db, &ctx, project.id, "Acme API", Some("billing")).await,
            Err(AppError::Conflict(_))
        ));
        // A Member may rename, but moving the slug breaks running clients.
        assert!(
            rename(&db, &member_ctx, project.id, "Acme", None)
                .await
                .is_ok()
        );
        assert!(
            rename(&db, &member_ctx, project.id, "Acme", Some("other"))
                .await
                .is_err()
        );
    }

    #[sqlx::test]
    async fn only_admins_toggle_protection_and_it_is_audited(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let admin = seed_user(&db, "admin").await;
        let member = seed_user(&db, "member").await;
        let team = org::create(&db, owner, "Acme").await.unwrap();
        org::add_member(&db, team.id, admin, Role::Admin)
            .await
            .unwrap();
        org::add_member(&db, team.id, member, Role::Member)
            .await
            .unwrap();
        let admin = OrgContext::resolve(&db, admin, team.id).await.unwrap();
        let member = OrgContext::resolve(&db, member, team.id).await.unwrap();
        let project = create(&db, &admin, "Acme API", None, &[7u8; 32])
            .await
            .unwrap();
        let dev = environment_by_slug(&db, &admin, project.id, "dev")
            .await
            .unwrap();

        assert!(matches!(
            set_environment_protected(&db, &member, dev.id, true).await,
            Err(AppError::Unauthorized)
        ));
        set_environment_protected(&db, &admin, dev.id, true)
            .await
            .unwrap();
        assert!(
            environment_by_slug(&db, &admin, project.id, "dev")
                .await
                .unwrap()
                .protected
        );

        let events = audit::list(&db, &admin, 10).await.unwrap();
        let changed: Vec<_> = events
            .iter()
            .filter(|e| e.action == AuditAction::EnvironmentProtectionChanged)
            .collect();
        assert_eq!(changed.len(), 1, "only the admin's change is recorded");
        assert_eq!(changed[0].actor, Principal::User(admin.user_id()));
        assert_eq!(changed[0].environment_id, Some(dev.id));
    }
}
