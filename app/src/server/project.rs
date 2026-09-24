//! Project and environment store.
//!
//! Every function takes an [`OrgContext`], so a caller cannot reach a project
//! without having proved membership of the organization that owns it. Project
//! ids are never trusted on their own: each query filters on `org_id` as well,
//! so a guessed id from another tenant resolves to `NotFound` rather than to
//! someone else's data.

use oxconf_core::project::{DEFAULT_ENVIRONMENTS, Environment, Project, slugify, validate_name};
use uuid::Uuid;

use crate::models::AppError;
use crate::models::org::Role;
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

    for (position, (env_name, env_slug)) in DEFAULT_ENVIRONMENTS.iter().enumerate() {
        sqlx::query!(
            "INSERT INTO environments (project_id, name, slug, position) VALUES ($1, $2, $3, $4)",
            row.id,
            *env_name,
            *env_slug,
            position as i32,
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

/// Delete a project, and with it every secret it held.
///
/// Admin or above: this destroys credentials that running systems depend on.
pub async fn delete(db: &Database, ctx: &OrgContext, project_id: Uuid) -> Result<(), AppError> {
    ctx.require_role(Role::Admin)?;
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
        r#"SELECT e.id, e.project_id, e.name, e.slug, e.position, e.created_at as "created_at: Ts"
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
        r#"SELECT e.id, e.project_id, e.name, e.slug, e.position, e.created_at as "created_at: Ts"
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
        created_at: row.created_at,
    })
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
