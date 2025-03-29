use crate::infrastructure::Result;
use mongodb::bson::oid::ObjectId;
use pilax_core::domain::{File, FileToCreate, FileValue};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntity {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub project_id: ObjectId,
    pub name: String,
    pub path: String,
    pub note: String,
    pub value: FileValue,
    pub secret_ids: Vec<String>,
}

impl TryFrom<FileToCreate> for FileEntity {
    type Error = crate::infrastructure::Error;
    fn try_from(new_file: FileToCreate) -> Result<Self> {
        let project_id = ObjectId::parse_str(&new_file.project_id)?;

        Ok(FileEntity {
            id: ObjectId::new(),
            project_id,
            name: new_file.name.clone(),
            path: new_file.path.unwrap_or_else(|| new_file.name),
            note: new_file.note.unwrap_or_else(|| "".to_string()),
            value: new_file.value,
            secret_ids: vec![],
        })
    }
}

impl From<FileEntity> for File {
    fn from(entity: FileEntity) -> Self {
        File {
            id: entity.id.to_string(),
            name: entity.name,
            path: entity.path,
            note: entity.note,
            value: entity.value,
        }
    }
}
