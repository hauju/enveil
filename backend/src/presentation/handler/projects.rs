use axum::{
    extract::{Path, State}, http::StatusCode, response::IntoResponse, Json
};
use crate::{application::{self, commands, queries}, domain::{AppState, Project}, infrastructure};

pub async fn list_projects(State(state): State<AppState>) -> impl IntoResponse {
    println!("Listing projects");
    let projects = queries::get_projects(&state.projects).await.unwrap();

    Json(projects)
}

pub async fn get_project(State(state): State<AppState>, Path(name): Path<String>) -> impl IntoResponse {
    println!("Getting project with id: {}", name);
    // let project = infrastructure::get_project(&state.projects, &id).await.unwrap();
    let project = infrastructure::get_project(&state.projects, &name).await.unwrap();
    Json(project)
}

pub async fn create_project(State(state): State<AppState>, Json(new_project): Json::<Project>) -> impl IntoResponse {
    println!("Creating project: {:?}", new_project);
    let project_id = commands::add_project(&state.projects, new_project).await.unwrap();

    (StatusCode::CREATED, Json(project_id))
}

pub async fn delete_project(State(state): State<AppState>, Path(id): Path<String>) -> impl IntoResponse {
    println!("Deleting project with id: {}", id);
    infrastructure::delete_project(&state.projects, &id).await.unwrap();

    StatusCode::NO_CONTENT
}

