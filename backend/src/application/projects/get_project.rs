use pilax_core::domain::Project;

use crate::application::Result;
use crate::infrastructure::{self, Database};

/// Get project
pub async fn get_project_by_name(db: &Database, project_name: &str) -> Result<Project> {
    let entity = infrastructure::get_project(&db.projects, project_name).await?;

    let project = Project::from(entity);

    Ok(project)
}
