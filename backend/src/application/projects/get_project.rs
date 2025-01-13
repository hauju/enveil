use crate::application::Result;
use crate::domain::Project;
use crate::infrastructure::{get_project, Database};

/// Get project
pub async fn get_project_by_name(db: &Database, project_name: &str) -> Result<Project> {
    let entity = get_project(&db.projects, project_name).await?;

    let project = Project::from(entity);

    Ok(project)
}
