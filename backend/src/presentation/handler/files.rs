use crate::{
    application::{commands, queries},
    domain::{AppState, NewFile},
};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use serde::Deserialize;
use tracing::info;

#[derive(Debug, Deserialize)]
pub struct ProjectQuery {
    pub project_name: String,
}

#[derive(Debug, Deserialize)]
pub struct FileQuery {
    pub project_name: String,
    pub file_name: String,
}

/// List all files for one project
pub async fn list_files(
    State(state): State<AppState>,
    Query(query): Query<ProjectQuery>,
) -> impl IntoResponse {
    let project_name = query.project_name;
    println!("Listing files for project '{}'", project_name);
    let files = queries::get_files(&state.db, &project_name).await.unwrap();

    Json(files)
}

/// Get file
pub async fn get_file(
    State(state): State<AppState>,
    Path(file_name): Path<String>,
    Query(query): Query<ProjectQuery>,
) -> impl IntoResponse {
    let project_name = query.project_name;
    println!(
        "Getting file: '{}', for project: '{}'",
        file_name, project_name
    );
    let file = queries::get_file(&state.db, &project_name, &file_name)
        .await
        .unwrap();

    Json(file)
}

// Create new file
pub async fn create_file(
    State(state): State<AppState>,
    Json(new_file): Json<NewFile>,
) -> impl IntoResponse {
    let project_name = &new_file.project_name;
    let file_name = &new_file.file_name;
    info!("Adding file '{}' to project '{}'", file_name, project_name);

    let file_id = commands::add_file_to_project(&state.db, &project_name, &new_file)
        .await
        .unwrap();

    (StatusCode::CREATED, file_id)
}
