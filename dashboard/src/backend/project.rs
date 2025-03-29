use dioxus::prelude::*;
use pilax_core::domain::{
    Project, ProjectId, ProjectToCreate, ProjectToUpdate
};
use serde_json::to_value;

use crate::{backend::send_request, models::UpdatedProjectModel};

#[server(CreateNewProject)]
pub async fn create_new_project(new_project: ProjectToCreate) -> Result<String, ServerFnError> {
    tracing::info!("Create new project");

    let params = Some(to_value(ProjectToCreate {
        name: new_project.name,
        description: new_project.description,
    })?);
    let result = send_request::<ProjectId>("create_project", params).await?;
    tracing::info!("Project created with id: {}", result.project_id);

    Ok(result.project_id)
}

#[server(GetProjects)]
pub async fn get_projects() -> Result<Vec<Project>, ServerFnError> {
    tracing::info!("Fetching projects...");
    let result = send_request::<Vec<Project>>("get_projects", None).await?;
    Ok(result)
}

#[server(GetProject)]
pub async fn get_project(project_id: String) -> Result<Project, ServerFnError> {
    tracing::info!("Fetching project...");
    let params = Some(to_value(ProjectId {
        project_id: project_id.clone(),
    })?);
    let result = send_request::<Project>("get_project", params).await?;

    Ok(result)
}

#[server(UpdateProject)]
pub async fn update_project(
    project_id: String,
    updated_project: UpdatedProjectModel,
) -> Result<(), ServerFnError> {
    tracing::info!("Updating project...");
    let params = Some(to_value(ProjectToUpdate {
        project_id: project_id.clone(),
        name: updated_project.name,
        description: updated_project.description,
    })?);
    send_request::<()>("update_project", params).await?;

    Ok(())
}

#[server(DeleteProject)]
pub async fn delete_project(project_id: String) -> Result<(), ServerFnError> {
    tracing::info!("Deleting project...");
    let params = Some(to_value(ProjectId {
        project_id: project_id.clone(),
    })?);
    send_request::<()>("get_project", params).await?;

    Ok(())
}
