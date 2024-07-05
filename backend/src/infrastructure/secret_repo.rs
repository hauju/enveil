use mongodb::{bson, Collection};
use mongodb::bson::doc;
use futures::TryStreamExt;
use crate::domain::{File, NewFile, Project, Secret};
use crate::Result;

/// List secrets
pub async fn get_secrets(collection: &Collection::<Secret>) -> Result<Vec<Secret>> {
    let cursor = collection.find(doc! {}, None).await.unwrap();
    let secrets: Vec<Secret> = cursor.try_collect().await?;
    Ok(secrets)
}

/// Insert new secret
pub async fn insert_secret(collection: &Collection::<Secret>, secret: Secret) -> Result<String> {
    let result = collection.insert_one(secret.clone(), None).await?;
    Ok(result.inserted_id.to_string())
}

/// Update secret
pub async fn update_secret(collection: &Collection::<Secret>, name: &str, updated_secret: Secret) -> Result<()> {
    let query = doc! { "name": name };
    collection.replace_one(query, updated_secret, None).await?;
    Ok(())
}