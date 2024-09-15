use mongodb::bson::oid::ObjectId;

use crate::domain::{SecretEntity, UpdatedSecret};
use crate::infrastructure::Database;
use pilax_core::Result;

pub async fn update_secret(
    db: &Database,
    id: &ObjectId,
    updated_secret: UpdatedSecret,
) -> Result<()> {
    let secret = db.get_secret(id).await.unwrap();

    let secret = SecretEntity {
        value: updated_secret.value.unwrap_or(secret.value),
        key: updated_secret.key.unwrap_or(secret.key),
        note: updated_secret.note.unwrap_or(secret.note),
        environments: updated_secret.environments.unwrap_or(secret.environments),
        ..secret
    };

    db.update_secret(id, secret).await?;

    Ok(())
}
