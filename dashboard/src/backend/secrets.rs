use dioxus::prelude::*;
use pilax_core::domain::{ProjectId, Secret};
use serde_json::to_value;

use crate::backend::send_request;

#[server(GetSecrets)]
pub async fn get_secrets(project_id: String) -> Result<Vec<Secret>, ServerFnError> {
    tracing::info!("Fetching secrets...");
    let params = Some(to_value(ProjectId { project_id })?);
    let result = send_request::<Vec<Secret>>("get_secrets_of_project", params).await?;

    Ok(result)
}
