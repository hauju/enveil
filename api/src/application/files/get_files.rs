use crate::domain::AppState;
use pilax_core::{
    domain::{File, ProjectId},
    Result,
};

pub async fn get_files(state: AppState, req: ProjectId) -> Result<Vec<File>> {
    let entities = state.db.get_files_for_project(&req.project_id).await?;

    let files = entities
        .into_iter()
        .map(|entity| File::from(entity))
        .collect::<Vec<File>>();

    Ok(files)
}
