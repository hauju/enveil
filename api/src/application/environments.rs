use crate::{application::Result, domain::AppState};
use futures::TryStreamExt;
use pilax_core::domain::{
    Environment, EnvironmentId, EnvironmentToCreateForProject, EnvironmentToDelete,
    EnvironmentToUpdate, ProjectId,
};
use tracing::info;

use super::Error;

/// Add a new environment
pub async fn add_environment_for_project(
    state: AppState,
    request: EnvironmentToCreateForProject,
) -> Result<EnvironmentId> {
    // Check if project exists
    let Ok(mut project) = state.db.get_project_by_id(&request.project_id).await else {
        return Err(Error::EntityNotFound("Project".into()));
    };

    // Insert new environment
    let environment_id = &state.db.insert_environment(request.new_environment).await?;

    // Add environment to project
    project.environment_ids.push(*environment_id);
    state.db.update_project(&project).await?;

    Ok(EnvironmentId {
        environment_id: environment_id.to_string(),
    })
}

// Get all environments for a project
pub async fn get_environments(state: AppState, req: ProjectId) -> Result<Vec<Environment>> {
    let project_id = req.project_id;
    info!("Get environments for project '{project_id}'");
    let cursor = state.db.get_environments_for_project(&project_id).await?;

    // TODO: get only environments that user has access to

    let environments: Vec<Environment> = cursor
        .and_then(|entity| async move { Ok(Environment::from(entity)) })
        .try_collect()
        .await?;

    Ok(environments)
}

/// Get an environment by id
pub async fn get_environment(state: AppState, req: EnvironmentId) -> Result<Option<Environment>> {
    let entity = state.db.get_environment_by_id(&req.environment_id).await?;
    Ok(entity.map(Environment::from))
}

/// Update an environment
pub async fn update_environment(state: AppState, req: EnvironmentToUpdate) -> Result<()> {
    let Some(mut entity) = state.db.get_environment_by_id(&req.environment_id).await? else {
        return Err(Error::EntityNotFound("Environment".into()));
    };

    entity.name = req.name;
    entity.slug = req.slug;
    state.db.update_environment(&entity).await?;

    Ok(())
}

/// Delete an environment
pub async fn delete_environment(state: AppState, req: EnvironmentToDelete) -> Result<()> {
    state
        .db
        .delete_environment_from_project(&req.project_id, &req.environment_id)
        .await?;
    state.db.delete_environment(&req.environment_id).await?;

    Ok(())
}
