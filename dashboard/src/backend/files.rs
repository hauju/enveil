use dioxus::prelude::*;
use pilax_core::domain::File;

#[server(GetFiles)]
pub async fn get_files(project_id: String) -> Result<Vec<File>, ServerFnError> {
    tracing::info!("Fetching files...");

    let url = format!("http://localhost:3000/files?project_id={}", project_id);
    let result = reqwest::get(url).await.unwrap().json::<Vec<File>>().await?;

    Ok(result)
}
