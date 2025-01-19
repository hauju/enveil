use crate::{domain::entities::SecretEntity, infrastructure::Database};
use pilax_core::{domain::NewSecret, Result};

pub async fn add_secret(db: &Database, new_secret: NewSecret) -> Result<String> {
    let entity = SecretEntity::from(new_secret.clone());
    let secret_id = db.insert_secret(entity).await?;

    Ok(secret_id.to_string())
}

// pub async fn add_secret_to_file(db: &Database, new_secret: NewSecret) -> Result<String> {
//     let entity = SecretEntity::from(new_secret.clone());
//     let secret_id = db.insert_secret(entity).await?;

//     Ok(secret_id.to_string())
// }
