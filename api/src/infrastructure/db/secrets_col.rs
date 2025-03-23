use mongodb::bson::oid::ObjectId;
use mongodb::{bson::doc, Cursor};

use crate::{domain::entities::SecretEntity, infrastructure::Result};

use super::Database;

impl Database {
    /// Get all secrets for a project
    pub async fn get_secrets_of_project(&self, project_id: &str) -> Result<Cursor<SecretEntity>> {
        let id = ObjectId::parse_str(project_id).unwrap();
        let cursor = self.secrets.find(doc! { "project_id": id }).await?;

        Ok(cursor)
    }

    /// Insert a new secret
    pub async fn insert_secret(&self, secret: SecretEntity) -> Result<String> {
        let result = self.secrets.insert_one(secret).await?;
        let object_id = result
            .inserted_id
            .as_object_id()
            .unwrap_or_default()
            .to_string();

        Ok(object_id)
    }

    /// Get secret by id
    pub async fn get_secret(&self, id: &str) -> Result<Option<SecretEntity>> {
        let id = ObjectId::parse_str(id)?;
        let secret = self.secrets.find_one(doc! { "_id": id }).await?;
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
