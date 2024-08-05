use mongodb::bson::oid::ObjectId;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntity {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub name: String,
    pub path: String,
    pub note: String,
    pub extension: FileExtension,
    pub secrets: Vec<ObjectId>,
}

impl Default for FileEntity {
    fn default() -> Self {
        FileEntity {
            id: ObjectId::new(),
            name: "".to_string(),
            path: "".to_string(),
            note: "".to_string(),
            extension: FileExtension::Env,
            secrets: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct File {
    pub name: String,
    pub path: String,
    pub note: String,
    pub extension: FileExtension,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FileExtension {
    Env,
    Json,
    Toml,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewFile {
    pub project_name: String,
    pub file_name: String,
    /// File path, default: <workspace>/file_name
    pub path: Option<String>,
    /// Note, default: ""
    pub note: Option<String>,
    /// File extension, default: FileExtension::Env
    pub extension: Option<FileExtension>,
}

impl From<NewFile> for FileEntity {
    fn from(new_file: NewFile) -> Self {
        FileEntity {
            id: ObjectId::new(),
            name: new_file.file_name.clone(),
            path: new_file.path.unwrap_or_else(|| new_file.file_name),
            note: new_file.note.unwrap_or_else(|| "".to_string()),
            extension: new_file.extension.unwrap_or_else(|| FileExtension::Env),
            secrets: vec![],
        }
    }
}

impl From<FileEntity> for File {
    fn from(entity: FileEntity) -> Self {
        File {
            name: entity.name,
            path: entity.path,
            note: entity.note,
            extension: entity.extension,
        }
    }
}
