use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretId {
    pub secret_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretAddToFile {
    pub secret_id: String,
    pub file_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretValue {
    pub environment_id: String,
    pub value: String,
    // pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Secret {
    pub id: String,
    pub key: String,
    pub note: String,
    pub values: Vec<SecretValue>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SecretToCreate {
    pub project_id: String,
    pub key: String,
    pub note: Option<String>,
    pub values: Vec<SecretValue>,
}

#[derive(Deserialize)]
pub struct SecretToUpdate {
    pub secret_id: String,
    pub key: Option<String>,
    pub note: Option<String>,
}

#[derive(Deserialize)]
pub struct SecretValueToUpdate {
    pub secret_id: String,
    pub environment_id: String,
    pub value: String,
}
