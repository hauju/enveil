use serde::{Deserialize, Serialize};

use super::File;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Project {
    pub name: String,
    pub description: String,
    pub files: Vec<File>,
}

