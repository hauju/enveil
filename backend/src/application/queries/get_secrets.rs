use mongodb::bson::doc;
use mongodb::Collection;

use crate::domain::{Project, Secret};
use crate::{infrastructure, Result};

/// Get secrets
pub async fn get_secrets(
    projects: &Collection::<Secret>,
    project_name: &str,
    file_name: &str
) -> Result<Vec<Secret>> {
    let filter = doc! {};
    let secrets = infrastructure::get_secrets(projects,filter).await?;

    Ok(secrets)

}