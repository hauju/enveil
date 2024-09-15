use crate::domain::Project;
use crate::infrastructure::Database;
use pilax_core::Result;

pub async fn get_projects(db: &Database) -> Result<Vec<Project>> {
    let projects = db.get_projects().await?;

    let projects = projects
        .into_iter()
        .map(|project| Project::from(project))
        .collect::<Vec<Project>>();

    Ok(projects)
}
