use crate::infrastructure::Result;
use mongodb::bson::oid::ObjectId;
use pilax_core::domain::{Secret, SecretToCreate, SecretValue};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretEntity {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub project_id: ObjectId,
    pub key: String,
    pub note: String,
    pub values: Vec<SecretValueEntity>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretValueEntity {
    pub environment_id: ObjectId,
    pub value: String,
}

impl From<SecretEntity> for Secret {
    fn from(entity: SecretEntity) -> Self {
        Secret {
            id: entity.id.to_string(),
            key: entity.key,
            note: entity.note,
            values: entity
                .values
                .into_iter()
                .map(|value| SecretValue {
                    environment_id: value.environment_id.to_string(),
                    value: value.value,
                })
                .collect(),
        }
    }
}

impl TryFrom<SecretToCreate> for SecretEntity {
    type Error = crate::infrastructure::Error;
    fn try_from(new_secret: SecretToCreate) -> Result<Self> {
        let project_id = ObjectId::parse_str(&new_secret.project_id)?;
        let values = new_secret
            .values
            .into_iter()
            .map(|value| {
                Ok(SecretValueEntity {
                    environment_id: ObjectId::parse_str(&value.environment_id)?,
                    value: value.value,
                })
            })
            .collect::<Result<Vec<SecretValueEntity>>>()?;
        Ok(SecretEntity {
            id: ObjectId::new(),
            project_id,
            key: new_secret.key,
            note: new_secret.note.unwrap_or_else(|| "".to_string()),
            values,
        })
    }
}
