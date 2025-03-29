use pilax_core::domain::{EnvironmentToCreate, ProjectId, ProjectToCreate};

use crate::application::Result;
use crate::domain::entities::ProjectEntity;
use crate::domain::AppState;

/// Add a new project
pub async fn add_project(state: AppState, new_project: ProjectToCreate) -> Result<ProjectId> {
    // Create default environments
    let environment_ids = state.db.create_default_environments().await?;

    let project = ProjectEntity {
        name: new_project.name,
        description: new_project.description.unwrap_or_else(|| "".to_string()),
        environment_ids,
        ..Default::default()
    };
    // TODO: Get user_id from token
    let user_id = "6783bfbc090efcaa8504e098";

    // Check if environment exists and create if not
    let _environment_id = match state.db.get_environment_by_id(&user_id).await? {
        Some(environment) => environment.id,
        None => {
            let environment = EnvironmentToCreate {
                name: user_id.to_string(),
                slug: user_id.to_string(),
            };
            state.db.insert_environment(environment).await?
        }
    };

    let project_id = state.db.insert_project(project).await?;

    Ok(ProjectId {
        project_id: project_id.clone(),
    })
}
