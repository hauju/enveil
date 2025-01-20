use pilax_core::domain::Project;

use crate::application::Result;
use crate::infrastructure::{self, Database};

/// Get project by name
pub async fn get_project_by_name(db: &Database, project_name: &str) -> Result<Project> {
    let entity = infrastructure::get_project_by_name(&db.projects, project_name).await?;

    let project = Project::from(entity);

    Ok(project)
}

/// Get project by ID
pub async fn get_project_by_id(db: &Database, project_id: &str) -> Result<Project> {
    let entity = infrastructure::get_project_by_id(&db.projects, project_id).await?;

    let project = Project::from(entity);

    Ok(project)
}
