use dioxus::prelude::*;
use pilax_core::domain::{Environment, EnvironmentToDelete, ProjectId};
use serde_json::to_value;

use crate::backend::send_request;

#[server(GetEnvironments)]
pub async fn get_environments(project_id: String) -> Result<Vec<Environment>, ServerFnError> {
    tracing::info!("Fetching environments...");
    let params = Some(to_value(ProjectId { project_id })?);
    let result = send_request::<Vec<Environment>>("get_environments", params).await?;

    Ok(result)
}

#[server(DeleteEnvironment)]
pub async fn delete_environment(
    project_id: String,
    environment_id: String,
) -> Result<(), ServerFnError> {
    tracing::info!("Deleting environment...");
    let params = Some(to_value(EnvironmentToDelete {
        project_id,
        environment_id,
    })?);
    send_request::<()>("delete_environment", params).await?;

    Ok(())
}
