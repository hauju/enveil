use mongodb::bson::oid::ObjectId;
use pilax_core::domain::NewProject;

use crate::application::Result;
use crate::domain::entities::ProjectEntity;
use crate::domain::NewEnvironment;
use crate::infrastructure::{
    create_default_environments, get_environment_by_id, insert_environment, insert_project,
    Database,
};

/// Add a new project
pub async fn add_project(db: &Database, new_project: NewProject) -> Result<String> {
    // Create default environments
    let environment_ids = create_default_environments(&db.environments).await?;

    let project = ProjectEntity {
        name: new_project.name,
        description: new_project.description.unwrap_or_else(|| "".to_string()),
        environment_ids,
        ..Default::default()
    };
    // TODO: Get user_id from token
    let user_id = ObjectId::parse_str("6783bfbc090efcaa8504e098").unwrap();

    // Check if environment exists and create if not
    let _environment_id = match get_environment_by_id(&db.environments, &user_id).await? {
        Some(environment) => environment.id,
        None => {
            let environment = NewEnvironment {
                name: user_id.to_string(),
                slug: user_id.to_string(),
            };
            insert_environment(&db.environments, environment).await?
        }
    };

    let project_id = insert_project(&db.projects, project).await?;
    Ok(project_id)
}
