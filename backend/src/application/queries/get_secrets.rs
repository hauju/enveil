use crate::domain::Secret;
use crate::infrastructure::Database;
use pilax_core::Result;

/// Get secrets
pub async fn get_secrets(
    db: &Database,
    project_name: &str,
    file_name: &str,
) -> Result<Vec<Secret>> {
    let entities = db.get_secrets_from_file(project_name, file_name).await?;
    let secrets = entities
        .into_iter()
        .map(|entity| Secret::from(entity))
        .collect::<Vec<Secret>>();

    Ok(secrets)
}
