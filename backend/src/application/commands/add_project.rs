
use mongodb::Collection;
use crate::infrastructure;
use crate::domain::{NewProject, ProjectEntity};
use crate::Result;

/// Add a new project
pub async fn add_project(
    projects: &Collection::<ProjectEntity>,
    new_project: NewProject
) -> Result<String> {

    let project = ProjectEntity {
        name: new_project.name,
        ..Default::default() 
    };
    
    let project_id = infrastructure::insert_project(projects, project).await?;
    Ok(project_id)
}
