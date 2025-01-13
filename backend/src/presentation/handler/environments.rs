use crate::domain::{EnvironmentEntity, EnvironmentForCreate};
use crate::presentation::view_models::EnvironmentViewModel;
use crate::presentation::Result;
use crate::{
    application::{environments, files},
    domain::{AppState, NewFile},
};
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use pilax_core::queries::{ProjectIdQuery, ProjectQuery};
use tracing::info;

pub async fn create_environment(
    State(state): State<AppState>,
    Json(new_environment): Json<EnvironmentForCreate>,
) -> Result<impl IntoResponse> {
    println!("Creating environment");

    let environment_id = environments::add_environment(&state.db, new_environment).await?;

    Ok((StatusCode::CREATED, Json(environment_id)))
}

/// List all environments for one project
pub async fn list_environments(
    State(state): State<AppState>,
    Query(query): Query<ProjectIdQuery>,
) -> Result<impl IntoResponse> {
    let project_id = query.project_id;
    println!("Listing environments for project '{project_id}'");
    let environments = environments::get_environments(&state.db, &project_id).await?;

    let env_vms = environments
        .into_iter()
        .map(EnvironmentViewModel::from)
        .collect::<Vec<_>>();

    Ok(Json(env_vms))
}
