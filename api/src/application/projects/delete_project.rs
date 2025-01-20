use crate::application::Result;

use crate::infrastructure::{self, Database};

/// Delete project by ID
pub async fn delete_project(db: &Database, project_id: &str) -> Result<()> {
    infrastructure::delete_project(&db.projects, project_id).await?;

    Ok(())
}
