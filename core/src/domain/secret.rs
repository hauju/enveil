use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Secret {
    pub id: String,
    pub key: String,
    pub note: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct NewSecret {
    pub project_name: String,
    // pub file_name: String,
    /// Owner ID
    pub owner_id: String,
    pub key: String,
    pub value: String,
    pub note: Option<String>,
}

#[derive(Deserialize)]
pub struct UpdatedSecret {
    // pub project_name: String,
    // pub file_name: String,
    pub key: Option<String>,
    pub value: Option<String>,
    pub note: Option<String>,
    pub environments: Option<Vec<String>>,
}
