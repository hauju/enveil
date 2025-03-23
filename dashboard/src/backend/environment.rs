use dioxus::prelude::*;
use pilax_core::domain::Environment;

#[server(GetEnvironments)]
pub async fn get_environments(project_id: String) -> Result<Vec<Environment>, ServerFnError> {
    tracing::info!("Fetching environments...");
    let url = format!(
        "http://localhost:3000/environments?project_id={}",
        project_id
    );
    let result = reqwest::get(url)
        .await
        .unwrap()
        .json::<Vec<Environment>>()
        .await?;

    Ok(result)
}

#[server(DeleteEnvironment)]
pub async fn delete_environment(
    project_id: String,
    environment_id: String,
) -> Result<(), ServerFnError> {
    tracing::info!("Deleting environment...");
    let url = format!(
        "http://localhost:3000/environments/{}?project_id={}",
        environment_id, project_id
    );
    let client = reqwest::Client::new();
    let _result = client.delete(url).send().await?;

    Ok(())
}
