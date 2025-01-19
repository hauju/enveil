use mongodb::bson::oid::ObjectId;

use crate::infrastructure::Database;
use pilax_core::domain::Secret;
use pilax_core::Result;

/// Get secret
pub async fn get_secret(db: &Database, id: &str) -> Result<Secret> {
    let object_id = ObjectId::parse_str(id)?;
    let entity = db.get_secret(&object_id).await?;
    let secret = Secret::try_from(entity)?;

    Ok(secret)
}
