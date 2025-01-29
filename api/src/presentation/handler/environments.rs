use crate::presentation::Result;
use crate::{application, domain::AppState};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use pilax_core::domain::{Environment, NewEnvironment, UpdatedEnvironment};
use pilax_core::queries::ProjectIdQuery;
use tracing::info;

pub async fn create_environment_for_project(
    State(state): State<AppState>,
    Query(query): Query<ProjectIdQuery>,
    Json(new_environment): Json<NewEnvironment>,
) -> Result<impl IntoResponse> {
    println!("Creating environment");
    let project_id = query.project_id;
    let environment_id =
        application::add_environment_for_project(&state.db, &project_id, new_environment).await?;

    Ok((StatusCode::CREATED, Json(environment_id)))
}

/// List all environments for one project
pub async fn list_environments(
    State(state): State<AppState>,
    Query(query): Query<ProjectIdQuery>,
) -> Result<impl IntoResponse> {
    let project_id = query.project_id;
    println!("Listing environments for project '{project_id}'");
    let environments = application::get_environments(&state.db, &project_id).await?;

    let env_vms = environments
        .into_iter()
        .map(Environment::from)
        .collect::<Vec<_>>();

    Ok(Json(env_vms))
}

/// Get an environment by id
pub async fn get_environment(
    State(state): State<AppState>,
    Path(environment_id): Path<String>,
) -> Result<impl IntoResponse> {
    let environment = application::get_environment(&state.db, &environment_id).await?;

    let Some(environment) = environment else {
        return Ok(StatusCode::NOT_FOUND.into_response());
    };

    Ok((StatusCode::OK, Json(environment)).into_response())
}

/// Update an environment
pub async fn update_environment(
    State(state): State<AppState>,
    Path(environment_id): Path<String>,
    Json(updated_env): Json<UpdatedEnvironment>,
) -> Result<impl IntoResponse> {
    let environment_id = environment_id.clone();

    application::update_environment(&state.db, &environment_id, updated_env).await?;

    Ok(StatusCode::ACCEPTED)
}

/// Delete an environment
pub async fn delete_environment(
    State(state): State<AppState>,
    Path(environment_id): Path<String>,
    Query(query): Query<ProjectIdQuery>,
) -> Result<impl IntoResponse> {
    let environment_id = environment_id.clone();
    let project_id = query.project_id;
    application::delete_environment(&state.db, &project_id, &environment_id).await?;

    info!("Deleting environment: {}", environment_id);
    Ok(StatusCode::NO_CONTENT)
}
