use crate::Result;

use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug, Clone)]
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