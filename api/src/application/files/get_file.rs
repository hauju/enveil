use crate::domain::File;
use crate::infrastructure::Database;
use pilax_core::Result;

pub async fn get_file(db: &Database, project_name: &str, file_name: &str) -> Result<File> {
    let Some(entity) = db.get_file(project_name, file_name).await? else {
        return Err("File not found".into());
    };

    let file = File::from(entity);

    Ok(file)
}
