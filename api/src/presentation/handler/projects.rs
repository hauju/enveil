use crate::presentation::Result;
use crate::{application, domain::AppState};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use pilax_core::domain::{NewProject, UpdatedProject};

pub async fn create_project(
    State(state): State<AppState>,
    Json(new_project): Json<NewProject>,
) -> impl IntoResponse {
    println!("Creating project: {:?}", new_project);
    let project_id = application::add_project(&state.db, new_project)
        .await
        .unwrap();

    (StatusCode::CREATED, Json(project_id))
}

pub async fn list_projects(State(state): State<AppState>) -> impl IntoResponse {
    println!("Listing projects");
    let projects = application::get_projects(&state.db).await.unwrap();

    Json(projects)
}

pub async fn get_project_by_name(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<impl IntoResponse> {
    println!("Getting project with name: {}", name);
    let project = application::get_project_by_name(&state.db, &name).await?;

    Ok(Json(project))
}

pub async fn get_project_by_id(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse> {
    println!("Getting project with id: {}", id);
    let project = application::get_project_by_id(&state.db, &id).await?;

    Ok(Json(project))
}

pub async fn update_project(
    State(state): State<AppState>,
    Path(project_id): Path<String>,
    Json(updated_project): Json<UpdatedProject>,
) -> impl IntoResponse {
    println!("Updating project with id: {}", project_id);
    let project_id = application::update_project(&state.db, &project_id, updated_project)
        .await
        .unwrap();

    (StatusCode::OK, Json(project_id))
}

pub async fn delete_project(
    State(state): State<AppState>,
    Path(project_id): Path<String>,
) -> impl IntoResponse {
    println!("Deleting project with id: {}", project_id);
    application::delete_project(&state.db, &project_id)
        .await
        .unwrap();

    StatusCode::NO_CONTENT
}
