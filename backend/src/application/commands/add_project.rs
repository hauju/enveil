use crate::domain::{NewProject, ProjectEntity};
use crate::infrastructure::Database;
use pilax_core::Result;

/// Add a new project
pub async fn add_project(db: &Database, new_project: NewProject) -> Result<String> {
    let project = ProjectEntity {
        name: new_project.name,
        description: new_project.description.unwrap_or_else(|| "".to_string()),
        ..Default::default()
    };

    let project_id = db.insert_project(project).await?;
    Ok(project_id)
}
