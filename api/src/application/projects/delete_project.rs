use crate::application::Result;
use crate::domain::AppState;
use pilax_core::domain::ProjectId;

/// Delete project by ID
pub async fn delete_project(state: AppState, req: ProjectId) -> Result<()> {
    state.db.delete_project(&req.project_id).await?;

    Ok(())
}
