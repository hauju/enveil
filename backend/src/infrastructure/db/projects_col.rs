use futures::TryStreamExt;
use mongodb::bson::doc;
use mongodb::bson::oid::ObjectId;
use mongodb::Collection;

use crate::domain::ProjectEntity;
use crate::infrastructure::{Error, Result};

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
pub async fn get_project(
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
    project_id: &ObjectId,
) -> Result<ProjectEntity> {
    let project = col.find_one(doc! { "_id": project_id }).await?;
    match project {
        Some(project) => Ok(project),
        None => Err(Error::EntityNotFound("Project".to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::ProjectEntity;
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

        let project = get_project(&col, "oxconf").await.unwrap();
        assert_eq!(project.name, "oxconf");
    }

    #[tokio::test]
    async fn test_get_project_by_id() {
        let client = Client::with_uri_str("mongodb://root:example@localhost:27017/")
            .await
            .unwrap();
        let db = client.database("oxconf");
        let col = db.collection::<ProjectEntity>("projects");

        let id = ObjectId::parse_str("67854496a0b2b91268834689").unwrap();
        let project = get_project_by_id(&col, &id).await.unwrap();
        assert_eq!(project.name, "oxconf");
    }
}
