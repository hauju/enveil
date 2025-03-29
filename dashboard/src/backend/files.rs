use dioxus::prelude::*;
use pilax_core::domain::{File, FileId, ProjectId};
use serde_json::to_value;

use crate::{backend::send_request, models::FileModel};

#[server(GetFiles)]
pub async fn get_files(project_id: String) -> Result<Vec<File>, ServerFnError> {
    tracing::info!("Fetching files...");
    let params = Some(to_value(ProjectId { project_id })?);
    let result = send_request::<Vec<File>>("get_files", params).await?;

    Ok(result)
}

#[server(GetFile)]
pub async fn get_file(file_id: String) -> Result<FileModel, ServerFnError> {
    tracing::info!("Fetching file...");
    let params = Some(to_value(FileId { file_id })?);
    let result = send_request::<File>("get_file", params).await?;

    let file = FileModel::from(result);

    Ok(file)
}
