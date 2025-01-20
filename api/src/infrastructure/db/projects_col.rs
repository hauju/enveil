use futures::TryStreamExt;
use mongodb::bson::doc;
use mongodb::bson::oid::ObjectId;
use mongodb::Collection;

use crate::infrastructure::{Error, Result};

use super::ProjectEntity;

/// Insert a new project
pub async fn insert_project(
    col: &Collection<ProjectEntity>,
    project: ProjectEntity,
) -> Result<String> {
    let result = col.insert_one(project).await?;
    Ok(result.inserted_id.to_string())
}

/// Get all projects
pub async fn get_projects(col: &Collection<ProjectEntity>) -> Result<Vec<ProjectEntity>> {
    let cursor = col.find(doc! {}).await?;
    let projects: Vec<ProjectEntity> = cursor.try_collect().await?;
    Ok(projects)
}

/// Get project by name
pub async fn get_project_by_name(
    col: &Collection<ProjectEntity>,
    project_name: &str,
) -> Result<ProjectEntity> {
    let project = col.find_one(doc! { "name": project_name }).await?;
    match project {
        Some(project) => Ok(project),
        None => Err(Error::EntityNotFound("Project".to_string())),
    }
}

/// Get project by id
pub async fn get_project_by_id(
    col: &Collection<ProjectEntity>,
    project_id: &str,
) -> Result<ProjectEntity> {
    let id = ObjectId::parse_str(&project_id).unwrap();
    let project = col.find_one(doc! { "_id": id }).await?;
    match project {
        Some(project) => Ok(project),
        None => Err(Error::EntityNotFound("Project".to_string())),
    }
}

/// Update a project
pub async fn update_project(
    col: &Collection<ProjectEntity>,
    updated_entity: &ProjectEntity,
) -> Result<()> {
    let filter = doc! { "_id" : updated_entity.id };
    let update = doc! { "$set": mongodb::bson::to_bson(&updated_entity).unwrap() };
    col.update_one(filter, update).await?;
    Ok(())
}

/// Delete a project
pub async fn delete_project(col: &Collection<ProjectEntity>, project_id: &str) -> Result<()> {
    let id = ObjectId::parse_str(project_id).unwrap();
    col.delete_one(doc! { "_id": id }).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mongodb::Client;

    #[tokio::test]
    async fn test_get_projects() {
        let client = Client::with_uri_str("mongodb://root:example@localhost:27017/")
            .await
            .unwrap();
        let db = client.database("oxconf");
        let col = db.collection::<ProjectEntity>("projects");

        let projects = get_projects(&col).await.unwrap();
        println!("{:?}", projects);
        assert_eq!(projects.len(), 1);
    }

    #[tokio::test]
    async fn test_get_project() {
        let client = Client::with_uri_str("mongodb://root:example@localhost:27017/")
            .await
            .unwrap();
        let db = client.database("oxconf");
        let col = db.collection::<ProjectEntity>("projects");

        let project = get_project_by_name(&col, "oxconf").await.unwrap();
        assert_eq!(project.name, "oxconf");
    }

    #[tokio::test]
    async fn test_get_project_by_id() {
        let client = Client::with_uri_str("mongodb://root:example@localhost:27017/")
            .await
            .unwrap();
        let db = client.database("oxconf");
        let col = db.collection::<ProjectEntity>("projects");

        let id = "67854496a0b2b91268834689";
        let project = get_project_by_id(&col, &id).await.unwrap();
        assert_eq!(project.name, "oxconf");
    }
}
