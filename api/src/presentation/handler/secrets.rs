use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};

use crate::{domain::entities::SecretValueEntity, presentation::Result};
use pilax_core::domain::{NewSecret, Secret, UpdatedSecret, UpdatedSecretValue};
use serde::Deserialize;

use crate::domain::{entities::SecretEntity, AppState};

#[derive(Debug, Deserialize)]
pub struct SecretQuery {
    pub project_id: String,
}

pub async fn create_secret(
    State(state): State<AppState>,
    // Query(query): Query<SecretQuery>,
    Json(new_secret): Json<NewSecret>,
) -> Result<impl IntoResponse> {
    println!("Creating secret with key: {}", new_secret.key);
    let db = &state.db;
    // let project_id = query.project_id;

    let entity = SecretEntity::try_from(new_secret)?;
    let secret_id = db.insert_secret(entity).await.unwrap();

    Ok((StatusCode::CREATED, Json(secret_id)))
}

pub async fn list_secrets_for_project(
    State(state): State<AppState>,
    Query(query): Query<SecretQuery>,
) -> Result<impl IntoResponse> {
    println!("Listing secrets for project: {}", query.project_id);
    let db = &state.db;

    let entities = db.get_secrets_for_project(&query.project_id).await?;
    println!("Entities: {:?}", entities);
    let secrets = entities
        .into_iter()
        .map(|entity| Secret::from(entity))
        .collect::<Vec<Secret>>();

    Ok((StatusCode::OK, Json(secrets)))
}

pub async fn get_secret(
    State(state): State<AppState>,
    Path(secret_id): Path<String>,
    // Query(_query): Query<SecretQuery>,
) -> Result<impl IntoResponse> {
    println!("Getting secret with id: {}", secret_id);
    let db = &state.db;
    let entity = db.get_secret(&secret_id).await?;
    let secret = Secret::try_from(entity).unwrap();

    Ok((StatusCode::OK, Json(secret)))
}

pub async fn update_secret(
    State(state): State<AppState>,
    Path(secret_id): Path<String>,
    Json(updated_secret): Json<UpdatedSecret>,
) -> Result<impl IntoResponse> {
    println!("Updating secret with id: {}", secret_id);
    let db = &state.db;

    let mut entity = db.get_secret(&secret_id).await?;
    entity.key = updated_secret.key.unwrap_or(entity.key);
    entity.note = updated_secret.note.unwrap_or(entity.note);

    db.update_secret(&secret_id, entity).await?;

    // (StatusCode::NO_CONTENT, Json(secret)),
    Ok(StatusCode::ACCEPTED)
}

pub async fn update_secret_value(
    State(state): State<AppState>,
    Path(secret_id): Path<String>,
    Json(updated_value): Json<UpdatedSecretValue>,
) -> Result<impl IntoResponse> {
    println!("Updating secret value with id: {}", secret_id);
    let db = &state.db;

    let mut entity = db.get_secret(&secret_id).await?;
    entity.values = entity
        .values
        .into_iter()
        .map(|value| {
            if value.environment_id.to_string() == updated_value.environment_id {
                SecretValueEntity {
                    value: updated_value.value.clone(),
                    ..value
                }
            } else {
                tracing::warn!(
                    "Environment id does not match: {}. No update.",
                    value.environment_id
                );
                value
            }
        })
        .collect();

    db.update_secret(&secret_id, entity).await?;

    Ok(StatusCode::ACCEPTED)
}
