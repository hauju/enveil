use crate::application::Result;
use crate::domain::{FileEntity, NewFile};
use crate::infrastructure::Database;

/// Insert new file and add it to project
pub async fn add_file_to_project(
    db: &Database,
    project_name: &str,
    new_file: &NewFile,
) -> Result<String> {
    let file = FileEntity::from(new_file.clone());
    let file_id = db.insert_file(file).await?;

    db.add_file_to_project(project_name, file_id).await?;

    Ok(file_id.to_string())
}
