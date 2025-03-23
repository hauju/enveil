use crate::application::Error;
use crate::application::Result;
use crate::domain::AppState;
use futures::TryStreamExt;
use pilax_core::domain::{FileId, ProjectId, Secret};
use tracing::info;

/// Query all secrets of a file
pub async fn get_secrets_of_file(state: AppState, req: FileId) -> Result<Vec<Secret>> {
    // Check if file exists
    let Some(file) = state.db.get_file(&req.file_id).await? else {
        return Err(Error::EntityNotFound("File".into()));
    };
    info!("Get secrets for file '{}'", &req.file_id);

    let secret_ids = file.secret_ids;

    // Get secrets for each secret id
    let mut secrets = vec![];
    for secret_id in secret_ids {
        if let Some(entity) = state.db.get_secret(&secret_id.to_string()).await? {
            let secret = Secret::try_from(entity).unwrap();
            secrets.push(secret);
        }
    }

    Ok(secrets)
}

/// Query all secrets of a project
pub async fn get_secrets_of_project(state: AppState, req: ProjectId) -> Result<Vec<Secret>> {
    let project_id = req.project_id;
    info!("Get secrets for project '{project_id}'");
    let cursor = state.db.get_secrets_of_project(&project_id).await?;

    // TODO: Get only secrets that user has access to

    let secrets: Vec<Secret> = cursor
        .and_then(|entity| async move { Ok(Secret::from(entity)) })
        .try_collect()
        .await?;

    Ok(secrets)
}
