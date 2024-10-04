use mongodb::bson::oid::ObjectId;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretEntity {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub key: String,
    pub value: String,
    pub note: String,
    pub environments: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Secret {
    pub id: ObjectId,
    pub key: String,
    pub value: String,
    pub note: String,
    pub environments: Vec<String>,
}

impl From<SecretEntity> for Secret {
    fn from(entity: SecretEntity) -> Self {
        Secret {
            id: entity.id,
            key: entity.key,
            value: entity.value,
            note: entity.note,
            environments: entity.environments,
        }
    }
}

// impl TryFrom<SecretEntity> for Secret {
//     type Error = crate::Error;

//     fn try_from(entity: SecretEntity) -> Result<Self, Self::Error> {
//         Ok(Secret {
//             id: entity.id,
//             key: entity.key,
//             value: entity.value,
//             note: entity.note,
//             environments: entity.environments,
//         })
//     }
// }

#[derive(Clone, Serialize, Deserialize)]
pub struct NewSecret {
    pub project_name: String,
    pub file_name: String,
    pub key: String,
    pub value: String,
    pub note: Option<String>,
}

impl From<NewSecret> for SecretEntity {
    fn from(new_secret: NewSecret) -> Self {
        SecretEntity {
            id: ObjectId::new(),
            key: new_secret.key,
            value: new_secret.value,
            note: new_secret.note.unwrap_or_else(|| "".to_string()),
            // TODO: Set default environments dev, stage, prod
            environments: vec![],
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
