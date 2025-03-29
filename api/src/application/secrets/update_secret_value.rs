use crate::application::{Error, Result};
use crate::domain::entities::SecretValueEntity;
use crate::domain::AppState;
use pilax_core::domain::SecretValueToUpdate;
use tracing::info;

pub async fn update_secret_value(state: AppState, req: SecretValueToUpdate) -> Result<()> {
    let db = &state.db;
    let Some(mut entity) = state.db.get_secret(&req.secret_id).await? else {
        return Err(Error::EntityNotFound("Secret".into()));
    };
    info!("Updating secret value with id: {}", &req.secret_id);

    entity.values = entity
        .values
        .into_iter()
        .map(|value| {
            if value.environment_id.to_string() == req.environment_id {
                SecretValueEntity {
                    value: req.value.clone(),
                    ..value
                }
            } else {
                tracing::warn!(
                    "Environment id does not match: {}. No update.",
                    value.environment_id
                );
                value
            }
        })
        .collect();

    db.update_secret(&req.secret_id, entity).await?;

    Ok(())
}
