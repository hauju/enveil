use dioxus::prelude::*;
use pilax_core::domain::Secret;

#[server(GetSecrets)]
pub async fn get_secrets(project_id: String) -> Result<Vec<Secret>, ServerFnError> {
    tracing::info!("Fetching secrets...");

    let url = format!("http://localhost:3000/secrets?project_id={}", project_id);
    let result = reqwest::get(url)
        .await
        .unwrap()
        .json::<Vec<Secret>>()
        .await?;

    Ok(result)
}
