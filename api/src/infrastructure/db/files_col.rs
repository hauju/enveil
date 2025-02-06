use futures::TryStreamExt;
use mongodb::bson::doc;
use mongodb::bson::oid::ObjectId;

use crate::infrastructure::{Error, Result};

use super::{Database, FileEntity};

impl Database {
    /// Get all files for project
    pub async fn get_files_for_project(&self, project_id: &str) -> Result<Vec<FileEntity>> {
        let id = ObjectId::parse_str(project_id).unwrap();
        let files = self
            .files
            .find(doc! { "project_id": id })
            .await?
            .try_collect()
            .await?;

        Ok(files)
    }

    /// Insert a new file
    pub async fn insert_file(&self, file: FileEntity) -> Result<ObjectId> {
        let result = self.files.insert_one(file).await?;
        let object_id = result.inserted_id.as_object_id().unwrap();

        Ok(object_id)
    }

    /// Get file by id
    pub async fn get_file(&self, id: &str) -> Result<FileEntity> {
        let id = ObjectId::parse_str(id).unwrap();
        let Some(entity) = self.files.find_one(doc! { "_id": id }).await? else {
            return Err(Error::EntityNotFound("File".into()));
        };
        Ok(entity)
    }

    /// Update a file
    pub async fn update_file(&self, updated_entity: &FileEntity) -> Result<()> {
        let filter = doc! { "_id" : updated_entity.id };
        let update = doc! { "$set": mongodb::bson::to_bson(&updated_entity).unwrap() };
        self.files.update_one(filter, update).await?;
        Ok(())
    }
}
