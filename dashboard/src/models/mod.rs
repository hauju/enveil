use pilax_core::domain::{File, FileExtension, FileValue};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileModel {
    pub name: String,
    pub path: String,
    pub note: String,
    pub value: String,
    pub extension: FileExtension,
}

impl From<File> for FileModel {
    fn from(file: File) -> Self {
        FileModel {
            name: file.name,
            path: file.path,
            note: file.note,
            extension: file.value.extension(),
            value: match file.value {
                FileValue::Env(env) => env,
                FileValue::Json(json) => serde_json::to_string_pretty(&json)
                    .unwrap_or_else(|_| "Invalid JSON".to_string()),
                FileValue::Toml(toml) => {
                    toml::to_string_pretty(&toml).unwrap_or_else(|_| "Invalid TOML".to_string())
                }
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdatedProjectModel {
    pub name: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdatedEnvironmentModel {
    pub name: String,
    pub slug: String,
}
