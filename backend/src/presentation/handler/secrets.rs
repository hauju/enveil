use axum::{
    extract::{Path, State}, http::StatusCode, response::IntoResponse, Json
};
use crate::{domain::{AppState, Project}, infrastructure};

pub async fn list_secrets(State(state): State<AppState>) -> impl IntoResponse {
    println!("Listing secrets");
    let projects = infrastructure::get_projects(&state.projects).await.unwrap();

    Json(projects)
}