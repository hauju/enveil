use futures::TryStreamExt;
use mongodb::bson::doc;
use mongodb::bson::oid::ObjectId;

use crate::infrastructure::{Error, Result};

use super::{Database, ProjectEntity};

impl Database {
    /// Insert a new project
    pub async fn insert_project(&self, project: ProjectEntity) -> Result<String> {
        let result = self.projects.insert_one(project).await?;

        let project_id = result
            .inserted_id
            .as_object_id()
            .unwrap_or_default()
            .to_string();
        Ok(project_id)
    }

    /// Get all projects
    pub async fn get_projects(&self) -> Result<Vec<ProjectEntity>> {
        let cursor = self.projects.find(doc! {}).await?;
        let projects: Vec<ProjectEntity> = cursor.try_collect().await?;
        Ok(projects)
    }

    /// Get project by name
    pub async fn get_project_by_name(&self, project_name: &str) -> Result<ProjectEntity> {
        let project = self
            .projects
            .find_one(doc! { "name": project_name })
            .await?;
        match project {
            Some(project) => Ok(project),
            None => Err(Error::EntityNotFound("Project".to_string())),
        }
    }

    /// Get project by id
    pub async fn get_project_by_id(&self, project_id: &str) -> Result<ProjectEntity> {
        let id = ObjectId::parse_str(&project_id).unwrap();
        let project = self.projects.find_one(doc! { "_id": id }).await?;
        match project {
            Some(project) => Ok(project),
            None => Err(Error::EntityNotFound("Project".to_string())),
        }
    }

    /// Update a project
    pub async fn update_project(&self, updated_entity: &ProjectEntity) -> Result<()> {
        let filter = doc! { "_id" : updated_entity.id };
        let update = doc! { "$set": mongodb::bson::to_bson(&updated_entity).unwrap() };
        self.projects.update_one(filter, update).await?;
        Ok(())
    }

    /// Delete a project
    pub async fn delete_project(&self, project_id: &str) -> Result<()> {
        let id = ObjectId::parse_str(project_id).unwrap();
        self.projects.delete_one(doc! { "_id": id }).await?;
        Ok(())
    }

    /// Delete environment from project
    pub async fn delete_environment_from_project(
        &self,
        project_id: &str,
        environment_id: &str,
    ) -> Result<()> {
        let project_id = ObjectId::parse_str(project_id).unwrap();
        let environment_id = ObjectId::parse_str(environment_id).unwrap();
        let filter = doc! { "_id": project_id };
        let update = doc! { "$pull": { "environment_ids": environment_id } };
        self.projects.update_one(filter, update).await?;
        Ok(())
    }
}

// #[cfg(test)]
// mod tests {
//     use super::*;
//     use mongodb::Client;

//     #[tokio::test]
//     async fn test_get_projects() {
//         let client = Client::with_uri_str("mongodb://root:example@localhost:27017/")
//             .await
//             .unwrap();
//         let db = client.database("oxconf");
//         let col = db.collection::<ProjectEntity>("projects");

//         let projects = get_projects(&col).await.unwrap();
//         println!("{:?}", projects);
//         assert_eq!(projects.len(), 1);
//     }

//     #[tokio::test]
//     async fn test_get_project() {
//         let client = Client::with_uri_str("mongodb://root:example@localhost:27017/")
//             .await
//             .unwrap();
//         let db = client.database("oxconf");
//         let col = db.collection::<ProjectEntity>("projects");

//         let project = get_project_by_name(&col, "oxconf").await.unwrap();
//         assert_eq!(project.name, "oxconf");
//     }

//     #[tokio::test]
//     async fn test_get_project_by_id() {
//         let client = Client::with_uri_str("mongodb://root:example@localhost:27017/")
//             .await
//             .unwrap();
//         let db = client.database("oxconf");
//         let col = db.collection::<ProjectEntity>("projects");

//         let id = "67854496a0b2b91268834689";
//         let project = get_project_by_id(&col, &id).await.unwrap();
//         assert_eq!(project.name, "oxconf");
//     }
// }
