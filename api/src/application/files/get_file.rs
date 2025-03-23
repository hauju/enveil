use crate::domain::AppState;
use pilax_core::{
    domain::{File, FileId},
    Result,
};

pub async fn get_file(state: AppState, req: FileId) -> Result<Option<File>> {
    let entity = state.db.get_file(&req.file_id).await?;
    Ok(entity.map(File::from))
}
