use pilax_core::{domain::Project, Result};

use crate::domain::AppState;

pub async fn get_projects(state: AppState) -> Result<Vec<Project>> {
    let projects = state.db.get_projects().await?;

    let projects = projects
        .into_iter()
        .map(|project| Project::from(project))
        .collect::<Vec<Project>>();

    Ok(projects)
}
