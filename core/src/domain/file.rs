use crate::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileId {
    pub file_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct File {
    pub id: String,
    pub name: String,
    pub path: String,
    pub note: String,
    pub value: FileValue,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileToCreate {
    pub project_id: String,
    pub name: String,
    /// File path, default: <workspace>/file_name
    pub path: Option<String>,
    /// Note, default: ""
    pub note: Option<String>,
    /// File value, default: FileValue::Env
    pub value: FileValue,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum FileValue {
    Env(String),
    Json(serde_json::Value),
    Toml(toml::Value),
}

impl FileValue {
    pub fn extension(&self) -> FileExtension {
        match self {
            FileValue::Env(_) => FileExtension::Env,
            FileValue::Json(_) => FileExtension::Json,
            FileValue::Toml(_) => FileExtension::Toml,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum FileExtension {
    Env,
    Json,
    Toml,
}

// Get file extension from file path
impl FileExtension {
    pub fn try_from_path(path: &str) -> Result<FileExtension> {
        let extension = path.split('.').last().ok_or("Invalid file path")?;
        match extension {
            "env" => Ok(FileExtension::Env),
            "json" => Ok(FileExtension::Json),
            "toml" => Ok(FileExtension::Toml),
            _ => Err("Invalid file extension".into()),
        }
    }
}
