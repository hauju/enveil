use crate::domain::File;
use crate::infrastructure::Database;
use pilax_core::Result;

pub async fn get_files(db: &Database, project_name: &str) -> Result<Vec<File>> {
    let entities = db.get_files_by_project(project_name).await?;

    let files = entities
        .into_iter()
        .map(|entity| File::from(entity))
        .collect::<Vec<File>>();

    Ok(files)
}
