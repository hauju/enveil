
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretEntity {
    // #[serde(rename = "_id")]
    pub id: String,
    pub key: String,
    pub value: String,
    pub note: String,
    pub environments: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Secret {
    // #[serde(rename = "_id")]
    pub id: String,
    pub key: String,
    pub value: String,
    pub note: String,
    pub environments: Vec<String>,
}

impl TryFrom<SecretEntity> for Secret {
    type Error = crate::Error;

    fn try_from(entity: SecretEntity) -> Result<Self, Self::Error> {
        Ok(Secret {
            id: entity.id,
            key: entity.key,
            value: entity.value,
            note: entity.note,
            environments: entity.environments,
        })
    }
}

#[derive(Deserialize)]
pub struct NewSecret {
    pub project_name: String,
    pub file_name: String,
    pub key: String,
    pub value: String,
}

#[derive(Deserialize)]
pub struct UpdatedSecret {
    pub project_name: String,
    pub file_name: String,
    pub key: String,
    pub value: String,
    pub note: String,
    pub environments: Vec<String>,
}