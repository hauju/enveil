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
pub struct NewEnvironment {
    pub name: String,
    pub slug: String,
}

impl From<NewEnvironment> for EnvironmentEntity {
    fn from(environment: NewEnvironment) -> Self {
        EnvironmentEntity {
            id: ObjectId::new(),
            name: environment.name,
            slug: environment.slug,
        }
    }
}
