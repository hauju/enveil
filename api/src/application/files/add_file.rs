use pilax_core::domain::FileId;
use pilax_core::domain::FileToCreate;

use crate::application::Error;
use crate::application::Result;
use crate::domain::entities::FileEntity;
use crate::domain::AppState;

/// Insert new file and add it to project
pub async fn add_file_to_project(state: AppState, req: FileToCreate) -> Result<FileId> {
    // Check if project exists
    let Ok(_project) = state.db.get_project_by_id(&req.project_id).await else {
        return Err(Error::EntityNotFound("Project".into()));
    };

    // Insert new file
    let entity = FileEntity::try_from(req)?;
    let file_id = &state.db.insert_file(entity).await?;

    Ok(FileId {
        file_id: file_id.to_string(),
    })
}
