use crate::infrastructure::Database;
use pilax_core::domain::Secret;
use pilax_core::Result;

/// Get secret
pub async fn get_secret(db: &Database, secret_id: &str) -> Result<Secret> {
    let entity = db.get_secret(secret_id).await?;
    let secret = Secret::try_from(entity)?;

    Ok(secret)
}
