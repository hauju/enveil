use crate::application::Result;
use crate::domain::{EnvironmentEntity, EnvironmentForCreate};
use crate::infrastructure::{
    get_environment_by_id, get_environments_for_project, insert_environment, Database,
};
use futures::TryStreamExt;
use mongodb::bson::oid::ObjectId;

/// Add a new environment
pub async fn add_environment(db: &Database, new_env: EnvironmentForCreate) -> Result<ObjectId> {
    // TODO: Get user_id from token
    let user_id = ObjectId::parse_str("6783bfbc090efcaa8504e098").unwrap();

    // Check if environment exists and create if not
    let environment_id = match get_environment_by_id(&db.environments, &user_id).await? {
        Some(environment) => {
            tracing::info!("Environment already exists: {}", environment.id);
            environment.id
        }
        None => insert_environment(&db.environments, new_env).await?,
    };

    Ok(environment_id)
}

// Get all environments for a project
pub async fn get_environments(db: &Database, project_id: &str) -> Result<Vec<EnvironmentEntity>> {
    let project_id = ObjectId::parse_str(project_id)?;
    println!("Get environments for project '{project_id}'");
    let cursor = get_environments_for_project(&db.projects, &db.environments, &project_id).await?;

    // TODO: get only environments that user has access to
    let environments: Vec<EnvironmentEntity> = cursor.try_collect().await?;

    Ok(environments)
}
