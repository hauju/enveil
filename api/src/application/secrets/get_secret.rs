use crate::domain::AppState;
use pilax_core::domain::{Secret, SecretId};
use pilax_core::Result;

/// Get secret
pub async fn get_secret(state: AppState, req: SecretId) -> Result<Option<Secret>> {
    let entity = state.db.get_secret(&req.secret_id).await?;
    Ok(entity.map(Secret::from))
}
