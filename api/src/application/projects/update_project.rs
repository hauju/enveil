use crate::domain::{entities::ProjectEntity, AppState};
use pilax_core::{domain::ProjectToUpdate, Result};

pub async fn update_project(state: AppState, req: ProjectToUpdate) -> Result<()> {
    let current_project = state.db.get_project_by_id(&req.project_id).await?;
    let updated_entity = ProjectEntity {
        name: req.name.unwrap_or(current_project.name),
        description: req.description.unwrap_or(current_project.description),
        ..current_project
    };
    state.db.update_project(&updated_entity).await?;

    Ok(())
}
