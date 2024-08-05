use mongodb::Collection;

use super::{FileEntity, ProjectEntity, SecretEntity};

#[derive(Clone)]
pub struct AppState {
    pub projects: Collection<ProjectEntity>,
    pub files: Collection<FileEntity>,
    pub secrets: Collection<SecretEntity>,
}