use mongodb::bson::oid::ObjectId;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretValue {
    pub environment_id: ObjectId,
    pub value: String,
    // pub labels: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretEntity {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub key: String,
    pub note: String,
    pub values: Vec<SecretValue>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Secret {
    pub id: ObjectId,
    pub key: String,
    pub note: String,
}

impl From<SecretEntity> for Secret {
    fn from(entity: SecretEntity) -> Self {
        Secret {
            id: entity.id,
            key: entity.key,
            note: entity.note,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct NewSecret {
    pub project_name: String,
    // pub file_name: String,
    /// Owner ID
    pub owner_id: ObjectId,
    pub key: String,
    pub value: String,
    pub note: Option<String>,
}

impl From<NewSecret> for SecretEntity {
    fn from(new_secret: NewSecret) -> Self {
        SecretEntity {
            id: ObjectId::new(),
            key: new_secret.key,
            note: new_secret.note.unwrap_or_else(|| "".to_string()),
            values: vec![SecretValue {
                environment_id: new_secret.owner_id,
                value: new_secret.value,
            }],
        }
    }
}

#[derive(Deserialize)]
pub struct UpdatedSecret {
    // pub project_name: String,
    // pub file_name: String,
    pub key: Option<String>,
    pub value: Option<String>,
    pub note: Option<String>,
    pub environments: Option<Vec<String>>,
}
