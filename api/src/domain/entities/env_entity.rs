use mongodb::bson::oid::ObjectId;
use pilax_core::domain::{Environment, EnvironmentToCreate};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvironmentEntity {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub name: String,
    pub slug: String,
}

impl From<EnvironmentToCreate> for EnvironmentEntity {
    fn from(environment: EnvironmentToCreate) -> Self {
        EnvironmentEntity {
            id: ObjectId::new(),
            name: environment.name,
            slug: environment.slug,
        }
    }
}

impl From<EnvironmentEntity> for Environment {
    fn from(env: EnvironmentEntity) -> Self {
        Environment {
            id: env.id.to_string(),
            name: env.name,
            slug: env.slug,
        }
    }
}
