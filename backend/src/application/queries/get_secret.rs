use mongodb::bson::oid::ObjectId;
use mongodb::Collection;

use crate::domain::{Project, Secret, SecretEntity};
use crate::{infrastructure, Result};

/// Get secret
pub async fn get_secret(
    secrets: &Collection::<SecretEntity>,
    project_name: &str,
    file_name: &str,
    id: &str
) -> Result<Secret> {
    let object_id = ObjectId::parse_str(id)?;
    let Some(secret) = infrastructure::get_secret(secrets, &object_id).await? else {
        return Err("Secret not found".into());
    };

    let secret = Secret::try_from(secret)?;

    Ok(secret)

}