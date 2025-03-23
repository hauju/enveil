use dioxus::prelude::*;
use pilax_core::domain::Project;

#[server(GetProject)]
pub async fn get_project(project_id: String) -> Result<Project, ServerFnError> {
    tracing::info!("Fetching project...");
    let url = format!("http://localhost:3000/projects/{}", project_id);
    let result = reqwest::get(url).await.unwrap().json::<Project>().await?;

    Ok(result)
}
