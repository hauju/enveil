use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub struct ProjectIdQuery {
    pub project_id: String,
}

#[derive(Debug, Deserialize)]
pub struct FileIdQuery {
    pub file_id: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ProjectQuery {
    pub project_name: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct FileQuery {
    pub project_name: String,
    pub file_name: String,
}
