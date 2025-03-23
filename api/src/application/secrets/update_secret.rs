use crate::application::{Error, Result};
use crate::domain::AppState;
use pilax_core::domain::SecretToUpdate;

pub async fn update_secret(state: AppState, req: SecretToUpdate) -> Result<()> {
    let Some(mut entity) = state.db.get_secret(&req.secret_id).await? else {
        return Err(Error::EntityNotFound("Secret".into()));
    };

    entity.key = req.key.unwrap_or(entity.key);
    entity.note = req.note.unwrap_or(entity.note);

    state.db.update_secret(&req.secret_id, entity).await?;

    Ok(())
}
