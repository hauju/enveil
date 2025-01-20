mod environment_col;
mod projects_col;

pub use environment_col::*;
pub use projects_col::*;

use crate::domain::entities::*;
use crate::domain::*;
use crate::infrastructure::{Error, Result};
use futures::TryStreamExt;
use mongodb::bson::doc;
use mongodb::bson::oid::ObjectId;
use mongodb::Collection;

#[derive(Clone)]
pub struct Database {
    pub projects: Collection<ProjectEntity>,
    pub environments: Collection<EnvironmentEntity>,
    pub files: Collection<FileEntity>,
    pub secrets: Collection<SecretEntity>,
}

impl Database {
    pub fn new(
        projects: Collection<ProjectEntity>,
        environments: Collection<EnvironmentEntity>,
        files: Collection<FileEntity>,
        secrets: Collection<SecretEntity>,
    ) -> Self {
        Self {
            projects,
            environments,
            files,
            secrets,
        }
    }

    /// Add file to project
    pub async fn add_file_to_project(&self, project_name: &str, file_id: ObjectId) -> Result<()> {
        self.projects
            .update_one(
                doc! { "name": project_name },
                doc! {
                    "$push": {
                        "files": file_id,
                    }
                },
            )
            .await?;
        Ok(())
    }

    /// Insert a new file
    pub async fn insert_file(&self, file: FileEntity) -> Result<ObjectId> {
        let result = self.files.insert_one(file).await?;
        let object_id = result.inserted_id.as_object_id().unwrap();

        Ok(object_id)
    }

    /// Get files by project name
    pub async fn get_files_by_project(&self, project_name: &str) -> Result<Vec<FileEntity>> {
        let project = get_project_by_name(&self.projects, project_name).await?;
        let files = self
            .files
            .find(doc! { "_id": { "$in": project.file_ids } })
            .await?;
        let files: Vec<FileEntity> = files.try_collect().await?;
        Ok(files)
    }

    /// Get file by name
    pub async fn get_file(
        &self,
        project_name: &str,
        file_name: &str,
    ) -> Result<Option<FileEntity>> {
        let project = get_project_by_name(&self.projects, project_name).await?;
        let file = self
            .files
            .find_one(doc! { "_id": { "$in": project.file_ids }, "name": file_name })
            .await?;
        Ok(file)
    }

    /// Insert a new secret
    pub async fn insert_secret(&self, secret: SecretEntity) -> Result<ObjectId> {
        let result = self.secrets.insert_one(secret).await?;
        let object_id = result.inserted_id.as_object_id().unwrap();

        Ok(object_id)
    }

    /// Add secret to file
    pub async fn add_secret_to_file(
        &self,
        project_name: &str,
        file_name: &str,
        secret_id: ObjectId,
    ) -> Result<()> {
        let file = self.get_file(project_name, file_name).await?;
        if let Some(file) = file {
            self.files
                .update_one(
                    doc! { "_id": file.id },
                    doc! {
                        "$push": {
                            "secrets": secret_id,
                        }
                    },
                )
                .await?;
            Ok(())
        } else {
            Err(Error::EntityNotFound("File".into()))
        }
    }

    /// Get secrets from file
    pub async fn get_secrets_from_file(
        &self,
        project_name: &str,
        file_name: &str,
    ) -> Result<Vec<SecretEntity>> {
        let file = self.get_file(project_name, file_name).await?;
        if let Some(file) = file {
            let secrets = self
                .secrets
                .find(doc! { "_id": { "$in": file.secrets } })
                .await?;
            let secrets: Vec<SecretEntity> = secrets.try_collect().await?;
            Ok(secrets)
        } else {
            Err(Error::EntityNotFound("File".into()))
        }
    }

    /// Get secret by id
    pub async fn get_secret(&self, id: &ObjectId) -> Result<SecretEntity> {
        let Some(secret) = self.secrets.find_one(doc! { "_id": id }).await? else {
            return Err(Error::EntityNotFound("Secret".into()));
        };
        Ok(secret)
    }

    /// Update secret
    pub async fn update_secret(&self, id: &ObjectId, secret: SecretEntity) -> Result<()> {
        let query = doc! { "_id": id };
        self.secrets.replace_one(query, secret).await?;

        Ok(())
    }
}
