use std::str::FromStr;

use mongodb::bson::oid::ObjectId;
use pilax_core::domain::{NewSecret, Secret};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretEntity {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub key: String,
    pub note: String,
    pub values: Vec<SecretValue>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretValue {
    pub environment_id: ObjectId,
    pub value: String,
    // pub labels: Vec<String>,
}

impl From<SecretEntity> for Secret {
    fn from(entity: SecretEntity) -> Self {
        Secret {
            id: entity.id.to_string(),
            key: entity.key,
            note: entity.note,
        }
    }
}

impl From<NewSecret> for SecretEntity {
    fn from(new_secret: NewSecret) -> Self {
        let mut values = vec![];
        if let Ok(id) = ObjectId::from_str(&new_secret.owner_id) {
            values.push(SecretValue {
                environment_id: id,
                value: new_secret.value,
            });
        }

        SecretEntity {
            id: ObjectId::new(),
            key: new_secret.key,
            note: new_secret.note.unwrap_or_else(|| "".to_string()),
            values,
        }
    }
}
