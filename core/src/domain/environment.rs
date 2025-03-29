use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvironmentId {
    pub environment_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Environment {
    pub id: String,
    pub name: String,
    pub slug: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvironmentToCreate {
    pub name: String,
    pub slug: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvironmentToUpdate {
    pub environment_id: String,
    pub name: String,
    pub slug: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvironmentToCreateForProject {
    pub project_id: String,
    pub new_environment: EnvironmentToCreate,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvironmentToDelete {
    pub project_id: String,
    pub environment_id: String,
}
