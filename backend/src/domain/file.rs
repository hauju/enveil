
use serde::{Deserialize, Serialize};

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
            
        }
    }
}