use crate::application::Result;

use crate::infrastructure::Database;

/// Delete project by ID
pub async fn delete_project(db: &Database, project_id: &str) -> Result<()> {
    db.delete_project(project_id).await?;

    Ok(())
}
