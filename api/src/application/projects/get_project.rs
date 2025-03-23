use pilax_core::domain::{Project, ProjectId};

use crate::application::Result;
use crate::domain::AppState;

/// Get project by name
pub async fn get_project_by_name(state: AppState, project_name: &str) -> Result<Project> {
    let entity = state.db.get_project_by_name(project_name).await?;

    let project = Project::from(entity);

    Ok(project)
}

/// Get project by ID
pub async fn get_project_by_id(state: AppState, req: ProjectId) -> Result<Project> {
    let entity = state.db.get_project_by_id(&req.project_id).await?;

    let project = Project::from(entity);

    Ok(project)
}
