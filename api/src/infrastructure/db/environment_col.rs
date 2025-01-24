use mongodb::bson::doc;
use mongodb::bson::oid::ObjectId;
use mongodb::{Collection, Cursor};
use pilax_core::domain::NewEnvironment;

use crate::domain::EnvironmentEntity;
use crate::infrastructure::{Error, Result};

use super::{get_project_by_id, ProjectEntity};

/// Insert a new environment
pub async fn insert_environment(
    col: &Collection<EnvironmentEntity>,
    new_environment: NewEnvironment,
) -> Result<ObjectId> {
    let environment = EnvironmentEntity::from(new_environment);
    let result = col.insert_one(environment).await?;
    let object_id = result
        .inserted_id
        .as_object_id()
        .ok_or(Error::NotAnObjectId);
    object_id
}

/// Get environemnt by id
pub async fn get_environment_by_id(
    col: &Collection<EnvironmentEntity>,
    environment_id: &str,
) -> Result<Option<EnvironmentEntity>> {
    let environment_id = ObjectId::parse_str(environment_id).unwrap();
    let environment = col.find_one(doc! { "_id": environment_id }).await?;
    Ok(environment)
}

/// Create default environments
pub async fn create_default_environments(
    col: &Collection<EnvironmentEntity>,
) -> Result<Vec<ObjectId>> {
    let dev_env = NewEnvironment {
        name: "Development".to_string(),
        slug: "dev".to_string(),
    };
    let dev_id = insert_environment(col, dev_env).await?;

    let prod_env = NewEnvironment {
        name: "Production".to_string(),
        slug: "prod".to_string(),
    };
    let prod_id = insert_environment(col, prod_env).await?;

    Ok(vec![dev_id, prod_id])
}

// Get all environments for a project
pub async fn get_environments_for_project(
    projects_col: &Collection<ProjectEntity>,
    envs_col: &Collection<EnvironmentEntity>,
    project_id: &str,
) -> Result<Cursor<EnvironmentEntity>> {
    println!("Get project by id: {:?}", project_id);
    let project = get_project_by_id(projects_col, project_id).await?;
    let environment_ids = project.environment_ids;
    println!("Get environments by ids: {:?}", environment_ids);
    let environments = envs_col
        .find(doc! { "_id": { "$in": environment_ids } })
        .await?;
    Ok(environments)
}

/// Update a environment
pub async fn update_environment(
    col: &Collection<EnvironmentEntity>,
    updated_entity: &EnvironmentEntity,
) -> Result<()> {
    let filter = doc! { "_id" : updated_entity.id };
    let update = doc! { "$set": mongodb::bson::to_bson(&updated_entity).unwrap() };
    col.update_one(filter, update).await?;
    Ok(())
}

/// Delete an environment
pub async fn delete_environment(
    col: &Collection<EnvironmentEntity>,
    environment_id: &str,
) -> Result<()> {
    let entity_id = ObjectId::parse_str(environment_id).unwrap();
    col.delete_one(doc! { "_id": entity_id }).await?;
    Ok(())
}
