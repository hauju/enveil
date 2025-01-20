use mongodb::bson::oid::ObjectId;
use pilax_core::domain::Project;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectEntity {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub name: String,
    pub description: String,
    pub environment_ids: Vec<ObjectId>,
    pub file_ids: Vec<ObjectId>,
}

impl Default for ProjectEntity {
    fn default() -> Self {
        ProjectEntity {
            id: ObjectId::new(),
            name: "".to_string(),
            description: "".to_string(),
            environment_ids: vec![],
            file_ids: vec![],
        }
    }
}

impl From<ProjectEntity> for Project {
    fn from(project: ProjectEntity) -> Self {
        Project {
            id: project.id.to_string(),
            name: project.name,
            description: project.description,
            // files: project.files.into_iter().map(|file| file.into()).collect(),
        }
    }
}
