use serde::{Deserialize, Serialize};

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
pub struct NewSecret {
    pub project_id: String,
    pub key: String,
    pub note: Option<String>,
    pub values: Vec<SecretValue>,
}

#[derive(Deserialize)]
pub struct UpdatedSecret {
    pub key: Option<String>,
    pub note: Option<String>,
}

#[derive(Deserialize)]
pub struct UpdatedSecretValue {
    pub environment_id: String,
    pub value: String,
}
