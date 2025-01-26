use crate::application::Result;
use crate::infrastructure::{self, get_environments_for_project, insert_environment, Database};
use futures::TryStreamExt;
use pilax_core::domain::{Environment, NewEnvironment, UpdatedEnvironment};

use super::Error;

/// Add a new environment
pub async fn add_environment_for_project(
    db: &Database,
    project_id: &str,
    new_env: NewEnvironment,
) -> Result<String> {
    // Insert new environment
    let environment_id = insert_environment(&db.environments, new_env).await?;

    // Add environment to project
    let mut project = infrastructure::get_project_by_id(&db.projects, project_id).await?;
    project.environment_ids.push(environment_id.clone());
    infrastructure::update_project(&db.projects, &project).await?;

    Ok(environment_id.to_string())
}

// /// Add a new environment
// pub async fn add_environment_for_project(
//     db: &Database,
//     project_id: &str,
//     new_env: NewEnvironment,
// ) -> Result<String> {
//     // TODO: Get user_id from token
//     let user_id = "6783bfbc090efcaa8504e098";

//     // Check if environment exists and create if not
//     let environment_id = match get_environment_by_id(&db.environments, &user_id).await? {
//         Some(environment) => {
//             tracing::info!("Environment already exists: {}", environment.id);
//             environment.id
//         }
//         None => insert_environment(&db.environments, new_env).await?,
//     };

//     Ok(environment_id.to_string())
// }

// Get all environments for a project
pub async fn get_environments(db: &Database, project_id: &str) -> Result<Vec<Environment>> {
    println!("Get environments for project '{project_id}'");
    let cursor = get_environments_for_project(&db.projects, &db.environments, &project_id).await?;

    // TODO: get only environments that user has access to

    let environments: Vec<Environment> = cursor
        .and_then(|entity| async move { Ok(Environment::from(entity)) })
        .try_collect()
        .await?;

    Ok(environments)
}

// Get an environment by id
pub async fn get_environment(db: &Database, environment_id: &str) -> Result<Option<Environment>> {
    let entity = infrastructure::get_environment_by_id(&db.environments, environment_id).await?;
    match entity {
        Some(entity) => {
            let environment = Environment::from(entity);
            Ok(Some(environment))
        }
        None => Ok(None),
    }
}

// Update an environment
pub async fn update_environment(
    db: &Database,
    environment_id: &str,
    updated_env: UpdatedEnvironment,
) -> Result<()> {
    let entity = infrastructure::get_environment_by_id(&db.environments, environment_id).await?;
    match entity {
        Some(mut entity) => {
            entity.name = updated_env.name;
            entity.slug = updated_env.slug;
            infrastructure::update_environment(&db.environments, &entity).await?;
            Ok(())
        }
        None => Err(Error::EntityNotFound("Environment".into())),
    }
}

// Delete an environment
pub async fn delete_environment(db: &Database, environment_id: &str) -> Result<()> {
    infrastructure::delete_environment(&db.environments, environment_id).await?;

    Ok(())
}
