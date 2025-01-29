use crate::{domain::entities::SecretEntity, infrastructure::Database};
use pilax_core::{domain::UpdatedSecret, Result};

pub async fn update_secret(
    db: &Database,
    secret_id: &str,
    updated_secret: UpdatedSecret,
) -> Result<()> {
    let secret = db.get_secret(secret_id).await?;

    let secret = SecretEntity {
        key: updated_secret.key.unwrap_or(secret.key),
        note: updated_secret.note.unwrap_or(secret.note),
        ..secret
    };

    db.update_secret(secret_id, secret).await?;

    Ok(())
}
