use mongodb::bson::oid::ObjectId;
use mongodb::{bson, Collection};
use mongodb::bson::doc;
use futures::TryStreamExt;
use crate::domain::SecretEntity;
use crate::Result;

/// List secrets
pub async fn get_secrets(collection: &Collection::<SecretEntity>, filter: bson::Document) -> Result<Vec<SecretEntity>> {
    let cursor = collection.find(filter).await.unwrap();
    let secrets: Vec<SecretEntity> = cursor.try_collect().await?;
    Ok(secrets)
}

/// Get secret
pub async fn get_secret(collection: &Collection::<SecretEntity>, id: &ObjectId) -> Result<Option<SecretEntity>> {
    let opt = collection.find_one(doc! { "_id": id }).await?;
    Ok(opt)
}

/// Insert new secret
pub async fn insert_secret(collection: &Collection::<SecretEntity>, secret: SecretEntity) -> Result<String> {
    let result = collection.insert_one(secret).await?;
    Ok(result.inserted_id.to_string())
}

/// Update secret
pub async fn update_secret(collection: &Collection::<SecretEntity>, name: &str, updated_secret: SecretEntity) -> Result<()> {
    let query = doc! { "name": name };
    collection.replace_one(query, updated_secret).await?;
    Ok(())
}

/// Delete secret
pub async fn delete_secret(collection: &Collection::<SecretEntity>, id: &ObjectId) -> Result<()> {
    collection.delete_one(doc! { "_id": id }).await?;
    Ok(())
}


// pub async fn update_secret(collection: &Collection::<Secret>, id: &ObjectId, update: Document) -> Result<UpdateResult, Error> {
//     collection
//         .update_one(doc! { "_id": id }, update)
//         .await
// }

