
use mongodb::Collection;

use crate::domain::{ Project, Secret};
use crate::{infrastructure, Result};

pub async fn update_secret(
    projects: &Collection::<Project>,
    project_name: &str,
    file_name: &str,
    id : &str,
    secret: Secret,
) -> Result<()> {

    infrastructure::update_secret(projects, project_name, file_name, id, secret).await.unwrap();

    Ok(())
}