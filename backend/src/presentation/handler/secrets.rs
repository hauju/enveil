use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use mongodb::bson::oid::ObjectId;
use serde::Deserialize;

use crate::{
    application::{commands, queries},
    domain::{AppState, NewSecret, UpdatedSecret},
};

#[derive(Debug, Deserialize)]
pub struct SecretQuery {
    pub project_name: String,
    pub file_name: String,
}

pub async fn create_secret(
    State(state): State<AppState>,
    Json(new_secret): Json<NewSecret>,
) -> impl IntoResponse {
    println!("Creating secret with key: {}", new_secret.key);

    let secret_id = commands::add_secret_to_file(&state.db, new_secret)
        .await
        .unwrap();

    (StatusCode::CREATED, Json(secret_id))
}

pub async fn list_secrets(
    State(state): State<AppState>,
    Query(query): Query<SecretQuery>,
) -> impl IntoResponse {
    println!("Listing secrets for file: {}", query.file_name);

    let projects = queries::get_secrets(&state.db, &query.project_name, &query.file_name)
        .await
        .unwrap();

    (StatusCode::OK, Json(projects))
}

pub async fn get_secret(
    State(state): State<AppState>,
    Path(id): Path<String>,
    // Query(query): Query<SecretQuery>,
) -> impl IntoResponse {
    println!("Getting secret with id: {}", id);
    let secret = queries::get_secret(&state.db, &id).await.unwrap();

    (StatusCode::OK, Json(secret))
}

pub async fn update_secret(
    State(state): State<AppState>,
    Path(id): Path<ObjectId>,
    Json(updated_secret): Json<UpdatedSecret>,
) -> impl IntoResponse {
    println!("Updating secret with id: {}", id);

    commands::update_secret(&state.db, &id, updated_secret)
        .await
        .unwrap();

    // (StatusCode::NO_CONTENT, Json(secret)),
    StatusCode::NO_CONTENT
}
