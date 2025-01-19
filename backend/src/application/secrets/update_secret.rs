use crate::{domain::entities::SecretEntity, infrastructure::Database};
use mongodb::bson::oid::ObjectId;
use pilax_core::{domain::UpdatedSecret, Result};

pub async fn update_secret(
    db: &Database,
    id: &ObjectId,
    updated_secret: UpdatedSecret,
) -> Result<()> {
    let secret = db.get_secret(id).await.unwrap();

    let secret = SecretEntity {
        key: updated_secret.key.unwrap_or(secret.key),
        note: updated_secret.note.unwrap_or(secret.note),
        ..secret
    };

    db.update_secret(id, secret).await?;

    Ok(())
}
