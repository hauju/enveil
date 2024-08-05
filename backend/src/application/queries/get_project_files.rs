
use mongodb::bson::doc;
use mongodb::bson::oid::ObjectId;
use mongodb::Collection;

use crate::domain::{ProjectEntity, Secret};
use crate::{infrastructure, Result};
// New method to query all secrets of a file
pub async fn get_project_files(projects: &Collection::<ProjectEntity>, project_id: &ObjectId) -> Result<Vec<Secret>> {
    let project = infrastructure::get_project(projects, file_id).await?;
    
    if let Some(file) = file {
        let secret_ids: Vec<ObjectId> = file.secrets.iter().map(|sr| sr.secret_id).collect();
        let filter = doc! { "_id": { "$in": secret_ids } };
        let mut cursor = self.secrets.find(filter, None).await?;
        
        let mut secrets = Vec::new();
        while let Some(secret) = cursor.try_next().await? {
            secrets.push(secret);
        }
        
        Ok(secrets)
    } else {
        Ok(Vec::new())
    }
}