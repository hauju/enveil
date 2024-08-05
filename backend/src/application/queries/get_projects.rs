use mongodb::Collection;

use crate::domain::{Project, ProjectEntity};
use crate::{infrastructure, Result};


pub async fn get_projects(
    projects: &Collection::<ProjectEntity>
) -> Result<Vec<Project>> {
    let projects = infrastructure::get_projects(projects).await?;

    let projects = projects
        .into_iter()
        .map(|project| Project::from(project))
        .collect::<Vec<Project>>();

    Ok(projects)

}