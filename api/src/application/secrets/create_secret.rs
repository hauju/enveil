use pilax_core::domain::SecretId;
use pilax_core::domain::SecretToCreate;

use crate::application::Error;
use crate::application::Result;

use crate::domain::entities::SecretEntity;
use crate::domain::AppState;

/// Create new secret
pub async fn create_secret(state: AppState, req: SecretToCreate) -> Result<SecretId> {
    // Check if project exists
    let Ok(_project) = state.db.get_project_by_id(&req.project_id).await else {
        return Err(Error::EntityNotFound("Project".into()));
    };

    let entity = SecretEntity::try_from(req)?;
    let secret_id = state.db.insert_secret(entity).await.unwrap();

    Ok(SecretId { secret_id })
}
