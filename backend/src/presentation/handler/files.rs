use crate::{
    application,
    domain::{AppState, NewFile},
};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use pilax_core::queries::ProjectQuery;
use tracing::info;

/// List all files for one project
pub async fn list_files(
    State(state): State<AppState>,
    Query(query): Query<ProjectQuery>,
) -> impl IntoResponse {
    let project_name = query.project_name;
    println!("Listing files for project '{}'", project_name);
    let files = application::get_files(&state.db, &project_name)
        .await
        .unwrap();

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
    let file = application::get_file(&state.db, &project_name, &file_name)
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

    let file_id = application::add_file_to_project(&state.db, &project_name, &new_file)
        .await
        .unwrap();

    (StatusCode::CREATED, file_id)
}
