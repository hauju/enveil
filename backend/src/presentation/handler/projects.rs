use crate::domain::EnvironmentForCreate;
use crate::presentation::Result;
use crate::{
    application::{environments, projects},
    domain::{AppState, NewProject},
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};

pub async fn create_project(
    State(state): State<AppState>,
    Json(new_project): Json<NewProject>,
) -> impl IntoResponse {
    println!("Creating project: {:?}", new_project);
    let project_id = projects::add_project(&state.db, new_project).await.unwrap();

    (StatusCode::CREATED, Json(project_id))
}

// pub async fn list_projects(State(state): State<AppState>) -> impl IntoResponse {
//     println!("Listing projects");
//     let projects = queries::get_projects(&state.db).await.unwrap();

//     Json(projects)
// }

pub async fn get_project_by_name(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<impl IntoResponse> {
    println!("Getting project with name: {}", name);
    let project = projects::get_project_by_name(&state.db, &name).await?;

    Ok(Json(project))
}

// pub async fn delete_project(State(state): State<AppState>, Path(id): Path<String>) -> impl IntoResponse {
//     println!("Deleting project with id: {}", id);
//     commands::delete_project(&state.db, &id).await.unwrap();

//     StatusCode::NO_CONTENT
// }
