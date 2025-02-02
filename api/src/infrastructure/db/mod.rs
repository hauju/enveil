mod environment_col;
mod files_col;
mod projects_col;
mod secrets_col;

use crate::domain::entities::*;
use crate::domain::*;
use mongodb::Collection;

#[derive(Clone)]
pub struct Database {
    pub projects: Collection<ProjectEntity>,
    pub environments: Collection<EnvironmentEntity>,
    pub files: Collection<FileEntity>,
    pub secrets: Collection<SecretEntity>,
}

impl Database {
    pub fn new(
        projects: Collection<ProjectEntity>,
        environments: Collection<EnvironmentEntity>,
        files: Collection<FileEntity>,
        secrets: Collection<SecretEntity>,
    ) -> Self {
        Self {
            projects,
            environments,
            files,
            secrets,
        }
    }
}
