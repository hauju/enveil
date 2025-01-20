use crate::infrastructure::{self, Database};
use pilax_core::{domain::Project, Result};

pub async fn get_projects(db: &Database) -> Result<Vec<Project>> {
    let projects = infrastructure::get_projects(&db.projects).await?;

    let projects = projects
        .into_iter()
        .map(|project| Project::from(project))
        .collect::<Vec<Project>>();

    Ok(projects)
}
