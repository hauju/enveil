//! Resolving projects and environments for a [`Caller`], with the scope check
//! attached.
//!
//! Shared by the MCP tools and the token API so both reach secrets through one
//! path. Two front ends with their own copies of "resolve the slug, then check
//! the scope" is how one of them ends up missing the second half.

use enveil_core::identity::Capability;
use enveil_core::project::{Environment, Project};

use crate::models::AppError;
use crate::server::api_auth::Caller;
use crate::server::db::Database;
use crate::server::project;

/// Resolve a project slug the caller is allowed to see.
///
/// A project the caller holds no scope for is reported as absent rather than
/// forbidden: a caller that can tell the two apart can enumerate the
/// organization by guessing slugs.
pub async fn project_by_slug(
    db: &Database,
    caller: &Caller,
    slug: &str,
) -> Result<Project, AppError> {
    let project = project::get_by_slug(db, caller.org(), slug).await?;
    if !caller.can_see_project(project.id) {
        return Err(AppError::NotFound);
    }
    Ok(project)
}

/// Resolve a project and one of its environments, then confirm the caller holds
/// `capability` there.
pub async fn environment_for(
    db: &Database,
    caller: &Caller,
    project_slug: &str,
    environment_slug: &str,
    capability: Capability,
) -> Result<(Project, Environment), AppError> {
    let project = project_by_slug(db, caller, project_slug).await?;
    let environment =
        project::environment_by_slug(db, caller.org(), project.id, environment_slug).await?;
    caller.require(project.id, environment.id, capability)?;
    Ok((project, environment))
}

/// Resolve a project and confirm the caller holds `capability` on all of it.
pub async fn project_for(
    db: &Database,
    caller: &Caller,
    project_slug: &str,
    capability: Capability,
) -> Result<Project, AppError> {
    let project = project_by_slug(db, caller, project_slug).await?;
    caller.require_project(project.id, capability)?;
    Ok(project)
}
