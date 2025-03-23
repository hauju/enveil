use pilax_core::domain::EnvironmentToCreate;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewEnvironmentForProject {
    pub project_id: String,
    pub new_environment: EnvironmentToCreate,
}
