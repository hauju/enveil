use mongodb::Collection;

use super::{Project, Secret};

#[derive(Clone)]
pub struct AppState {
    pub projects: Collection<Project>,
    pub secrets: Collection<Secret>,
}