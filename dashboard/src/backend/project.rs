use dioxus::prelude::*;
use pilax_core::domain::{NewProject, Project, UpdatedProject};

use crate::models::UpdatedProjectModel;

#[server(CreateNewProject)]
pub async fn create_new_project(new_project: NewProject) -> Result<String, ServerFnError> {
    tracing::info!("Create new project");
    let url = format!("http://localhost:3000/projects");
    let client = reqwest::Client::new();
    let response = client
        .post(url)
        .header("Content-Type", "application/json")
        .json(&new_project)
        .send()
        .await?;

    let project_id = response.text().await?;
    tracing::info!("Project created with id: {}", project_id);

    Ok(project_id)
}

#[server(GetProject)]
pub async fn get_project(project_id: String) -> Result<Project, ServerFnError> {
    tracing::info!("Fetching project...");
    let url = format!("http://localhost:3000/projects/{}", project_id);
    let result = reqwest::get(url).await.unwrap().json::<Project>().await?;

    Ok(result)
}

#[server(UpdateProject)]
pub async fn update_project(
    project_id: String,
    updated_project: UpdatedProjectModel,
) -> Result<(), ServerFnError> {
    tracing::info!("Updating project...");
    let url = format!("http://localhost:3000/projects/{}", &project_id);
    let updated_project = UpdatedProject {
        project_id,
        name: updated_project.name,
        description: updated_project.description,
    };
    let client = reqwest::Client::new();
    let _result = client.patch(url).json(&updated_project).send().await?;

    Ok(())
}

#[server(DeleteProject)]
pub async fn delete_project(project_id: String) -> Result<(), ServerFnError> {
    tracing::info!("Deleting project...");
    let url = format!("http://localhost:3000/projects/{}", project_id);
    let client = reqwest::Client::new();
    let _result = client.delete(url).send().await?;

    Ok(())
}
