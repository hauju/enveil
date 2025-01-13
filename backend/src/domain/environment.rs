use mongodb::bson::oid::ObjectId;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvironmentEntity {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub name: String,
    pub slug: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvironmentForCreate {
    pub name: String,
    pub slug: String,
}

impl From<EnvironmentForCreate> for EnvironmentEntity {
    fn from(environment: EnvironmentForCreate) -> Self {
        EnvironmentEntity {
            id: ObjectId::new(),
            name: environment.name,
            slug: environment.slug,
        }
    }
}
