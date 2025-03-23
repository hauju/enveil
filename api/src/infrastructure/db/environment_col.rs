use crate::domain::entities::EnvironmentEntity;
use crate::infrastructure::{Error, Result};
use mongodb::bson::doc;
use mongodb::bson::oid::ObjectId;
use mongodb::Cursor;
use pilax_core::domain::EnvironmentToCreate;

use super::Database;

impl Database {
    /// Insert a new environment
    pub async fn insert_environment(
        &self,
        new_environment: EnvironmentToCreate,
    ) -> Result<ObjectId> {
        let environment = EnvironmentEntity::from(new_environment);
        let result = &self.environments.insert_one(environment).await?;
        let object_id = result
            .inserted_id
            .as_object_id()
            .ok_or(Error::NotAnObjectId);
        object_id
    }

    /// Get environemnt by id
    pub async fn get_environment_by_id(
        &self,
        environment_id: &str,
    ) -> Result<Option<EnvironmentEntity>> {
        let environment_id = ObjectId::parse_str(environment_id)?;
        let environment = self
            .environments
            .find_one(doc! { "_id": environment_id })
            .await?;
        Ok(environment)
    }

    /// Create default environments
    pub async fn create_default_environments(&self) -> Result<Vec<ObjectId>> {
        let dev_env = EnvironmentToCreate {
            name: "Development".to_string(),
            slug: "dev".to_string(),
        };
        let dev_id = self.insert_environment(dev_env).await?;

        let prod_env = EnvironmentToCreate {
            name: "Production".to_string(),
            slug: "prod".to_string(),
        };
        let prod_id = self.insert_environment(prod_env).await?;

        Ok(vec![dev_id, prod_id])
    }

    // Get all environments for a project
    pub async fn get_environments_for_project(
        &self,
        project_id: &str,
    ) -> Result<Cursor<EnvironmentEntity>> {
        println!("Get project by id: {:?}", project_id);
        let project = self.get_project_by_id(project_id).await?;
        let environment_ids = project.environment_ids;
        println!("Get environments by ids: {:?}", environment_ids);
        let environments = self
            .environments
            .find(doc! { "_id": { "$in": environment_ids } })
            .await?;
        Ok(environments)
    }

    /// Update a environment
    pub async fn update_environment(&self, updated_entity: &EnvironmentEntity) -> Result<()> {
        let filter = doc! { "_id" : updated_entity.id };
        let update = doc! { "$set": mongodb::bson::to_bson(&updated_entity).unwrap() };
        self.environments.update_one(filter, update).await?;
        Ok(())
    }

    /// Delete an environment
    pub async fn delete_environment(&self, environment_id: &str) -> Result<()> {
        let entity_id = ObjectId::parse_str(environment_id).unwrap();
        self.environments
            .delete_one(doc! { "_id": entity_id })
            .await?;
        Ok(())
    }
}
