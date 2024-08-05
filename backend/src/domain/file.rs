

use mongodb::bson::oid::ObjectId;
use serde::{Deserialize, Serialize};

use super::Secret;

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct File {
    pub name: String,
    pub path: String,
    pub note: String,
    pub extension: FileExtension,
    pub secrets: Vec<Secret>,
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
    pub name: String,
    pub path: String,
    pub note: String,
    pub extension: FileExtension,
}

impl From<NewFile> for File {
    fn from(new_file: NewFile) -> Self {
        File {
            name: new_file.name,
            path: new_file.path,
            note: new_file.note,
            extension: new_file.extension,
            secrets: vec![],       
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileView {
    pub name: String,
    pub path: String,
    pub note: String,
    pub extension: FileExtension,
}

impl From<File> for FileView {
    fn from(file: File) -> Self {
        FileView {
            name: file.name,
            path: file.path,
            note: file.note,
            extension: file.extension,
        }
    }
}
