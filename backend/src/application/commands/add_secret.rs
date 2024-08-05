
use mongodb::Collection;
use ::uuid::Uuid;

use crate::domain::{NewSecret, Project, Secret};
use crate::{infrastructure, Result};


pub async fn add_secret_to_file(
    projects: &Collection::<Project>,
    secrets: &Collection::<Secret>,
    new_secret: NewSecret
) -> Result<String> {

    let id = Uuid::new_v4().to_string();
    let secret = Secret {
        id: id.clone(),
        key: new_secret.key,
        value: new_secret.value,
        note: "".to_string(),
        environments: vec![]
    };
    // let secret_id = infrastructure::insert_secret(&secrets, secret).await.unwrap();
    infrastructure::insert_secret_to_file(projects, &new_secret.project_name, &new_secret.file_name, secret).await.unwrap();

    Ok(id)
}