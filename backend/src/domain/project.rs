use mongodb::bson::oid::ObjectId;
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewProject {
    pub name: String,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Project {
    pub name: String,
    pub description: String,
    // pub files: Vec<File>,
}

impl From<ProjectEntity> for Project {
    fn from(project: ProjectEntity) -> Self {
        Project {
            name: project.name,
            description: project.description,
            // files: project.files.into_iter().map(|file| file.into()).collect(),
        }
    }
}
