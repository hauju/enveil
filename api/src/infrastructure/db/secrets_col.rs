use futures::TryStreamExt;
use mongodb::bson::doc;
use mongodb::bson::oid::ObjectId;

use crate::{
    domain::entities::SecretEntity,
    infrastructure::{Error, Result},
};

use super::Database;

impl Database {
    /// Get all secrets for a project
    pub async fn get_secrets_for_project(&self, project_id: &str) -> Result<Vec<SecretEntity>> {
        let id = ObjectId::parse_str(project_id).unwrap();
        let secrets = self
            .secrets
            .find(doc! { "project_id": id })
            .await?
            .try_collect()
            .await?;

        Ok(secrets)
    }

    /// Insert a new secret
    pub async fn insert_secret(&self, secret: SecretEntity) -> Result<ObjectId> {
        let result = self.secrets.insert_one(secret).await?;
        let object_id = result.inserted_id.as_object_id().unwrap();

        Ok(object_id)
    }

    /// Get secret by id
    pub async fn get_secret(&self, id: &str) -> Result<SecretEntity> {
        let id = ObjectId::parse_str(id).unwrap();
        let Some(secret) = self.secrets.find_one(doc! { "_id": id }).await? else {
            return Err(Error::EntityNotFound("Secret".into()));
        };
        Ok(secret)
    }

    /// Update secret
    pub async fn update_secret(&self, id: &str, secret: SecretEntity) -> Result<()> {
        let id = ObjectId::parse_str(id).unwrap();
        let query = doc! { "_id": id };
        self.secrets.replace_one(query, secret).await?;

        Ok(())
    }
}
