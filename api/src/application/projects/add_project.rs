use pilax_core::domain::{NewEnvironment, NewProject};

use crate::application::Result;
use crate::domain::entities::ProjectEntity;
use crate::infrastructure::Database;

/// Add a new project
pub async fn add_project(db: &Database, new_project: NewProject) -> Result<String> {
    // Create default environments
    let environment_ids = db.create_default_environments().await?;

    let project = ProjectEntity {
        name: new_project.name,
        description: new_project.description.unwrap_or_else(|| "".to_string()),
        environment_ids,
        ..Default::default()
    };
    // TODO: Get user_id from token
    let user_id = "6783bfbc090efcaa8504e098";

    // Check if environment exists and create if not
    let _environment_id = match db.get_environment_by_id(&user_id).await? {
        Some(environment) => environment.id,
        None => {
            let environment = NewEnvironment {
                name: user_id.to_string(),
                slug: user_id.to_string(),
            };
            db.insert_environment(environment).await?
        }
    };

    let project_id = db.insert_project(project).await?;
    Ok(project_id)
}
