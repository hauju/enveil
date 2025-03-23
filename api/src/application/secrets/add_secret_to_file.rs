use crate::application::Error;
use crate::application::Result;
use crate::domain::AppState;
use pilax_core::domain::SecretAddToFile;
use tracing::info;

/// Create new secret
pub async fn add_secret_to_file(state: AppState, req: SecretAddToFile) -> Result<()> {
    // Check if file exists
    let Some(mut file) = state.db.get_file(&req.file_id).await? else {
        return Err(Error::EntityNotFound("File".into()));
    };
    info!("Adding secret {} to file: {}", &req.secret_id, &req.file_id);

    file.secret_ids.push(req.secret_id);
    state.db.update_file(&file).await?;

    Ok(())
}
