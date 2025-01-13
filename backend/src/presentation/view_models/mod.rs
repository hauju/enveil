use serde::Serialize;

use crate::domain::EnvironmentEntity;

#[derive(Debug, Serialize)]
pub struct EnvironmentViewModel {
    name: String,
    slug: String,
}

impl From<EnvironmentEntity> for EnvironmentViewModel {
    fn from(env: EnvironmentEntity) -> Self {
        EnvironmentViewModel {
            name: env.name,
            slug: env.slug,
        }
    }
}
