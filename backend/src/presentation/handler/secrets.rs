use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use serde::Deserialize;

use crate::{
    application::{commands, queries},
    domain::{AppState, NewSecret, Secret, UpdatedSecret},
};

#[derive(Debug, Deserialize)]
pub struct SecretQuery {
    pub project_name: String,
    pub file_name: String,
}

pub async fn list_secrets(
    State(state): State<AppState>,
    Query(query): Query<SecretQuery>,
) -> impl IntoResponse {
    println!("Listing secrets for file: {}", query.file_name);

    let projects = queries::get_secrets(&state.db, &query.project_name, &query.file_name)
        .await
        .unwrap();

    Json(projects)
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

// pub async fn get_secret(State(state): State<AppState>, Path(id): Path<String>, Query(query): Query<SecretQuery>) -> impl IntoResponse {
//     println!("Getting secret with id: {}", id);
//     let secret = queries::get_secret(&state.secrets, &query.project_name, &query.file_name, &id).await.unwrap();
//     Json(secret)
// }

// pub async fn update_secret(State(state): State<AppState>, Path(id): Path<String>, Json(updated_secret): Json::<UpdatedSecret>) -> impl IntoResponse {
//     println!("Updating secret with id: {}", id);
//     let secret = Secret {
//         id: id.clone(),
//         key: updated_secret.key,
//         value: updated_secret.value,
//         note: updated_secret.note,
//         environments: updated_secret.environments
//     };
//     commands::update_secret(&state.projects, &updated_secret.project_name, &updated_secret.file_name, &id, secret).await.unwrap();

//     StatusCode::NO_CONTENT
// }
