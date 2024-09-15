use crate::domain::Project;
use crate::infrastructure::Database;
use pilax_core::Result;

/// Get project
pub async fn get_project_by_name(db: &Database, project_name: &str) -> Result<Project> {
    let entity = db.get_project(project_name).await?;

    let project = Project::from(entity);

    Ok(project)
}
