use crate::domain::entities::FileEntity;
use crate::domain::AppState;
use crate::presentation::Result;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use pilax_core::domain::NewFile;
use pilax_core::{domain::File, queries::ProjectIdQuery};
use tracing::info;

/// List all files for one project
pub async fn list_files(
    State(state): State<AppState>,
    Query(query): Query<ProjectIdQuery>,
) -> Result<impl IntoResponse> {
    let db = &state.db;
    let project_id = query.project_id;
    println!("Listing files for project '{}'", project_id);

    let entities = db.get_files_for_project(&project_id).await?;
    println!("Found {} files", entities.len());
    let files = entities
        .into_iter()
        .map(|entity| File::from(entity))
        .collect::<Vec<File>>();

    Ok((StatusCode::OK, Json(files)).into_response())
}

/// Get file
pub async fn get_file(
    State(state): State<AppState>,
    Path(file_id): Path<String>,
) -> Result<impl IntoResponse> {
    println!("Getting file: '{}'", file_id);
    let db = &state.db;

    let file = db.get_file(&file_id).await?;
    let file = File::from(file);

    Ok((StatusCode::OK, Json(file)))
}

// Create new file
pub async fn create_file(
    State(state): State<AppState>,
    Json(new_file): Json<NewFile>,
) -> Result<impl IntoResponse> {
    let project_id = &new_file.project_id;
    let file_name = &new_file.name;
    info!("Adding file '{}' to project '{}'", file_name, project_id);

    let db = &state.db;
    let entity = FileEntity::try_from(new_file)?;
    let file_id = db.insert_file(entity).await?;

    Ok((StatusCode::CREATED, Json(file_id)))
}
