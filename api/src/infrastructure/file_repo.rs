use mongodb::bson::oid::ObjectId;
use mongodb::{bson, Collection};
use mongodb::bson::doc;
use futures::TryStreamExt;
use crate::domain::{File, Secret};
use crate::Result;

/// List files
pub async fn get_files(collection: &Collection::<File>, filter: bson::Document) -> Result<Vec<File>> {
    let cursor = collection.find(filter).await.unwrap();
    let files: Vec<File> = cursor.try_collect().await?;
    Ok(files)
}

pub async fn get_file(collection: &Collection::<File>, id: &ObjectId) -> Result<Option<File>> {
    let opt = collection.find_one(doc! { "_id": id }).await.unwrap();
    Ok(opt)
}

/// Insert new file
pub async fn insert_file(collection: &Collection::<File>, file: File) -> Result<String> {
    let result = collection.insert_one(file).await?;
    Ok(result.inserted_id.to_string())
}

/// Update file
pub async fn update_file(collection: &Collection::<File>, id: &ObjectId, updated_file: File) -> Result<()> {
    let query = doc! { "_id": id };
    collection.replace_one(query, updated_file).await?;
    Ok(())
}

pub async fn update(collection: &Collection::<File>, query: bson::Document, update: bson::Document) -> Result<()> {
    collection
        .update_one(
            query,
            update,
        )
        .await?;
        Ok(())
}

pub async fn insert_secret_to_file(collection: &Collection::<File>, file_id: &ObjectId, secret_id: &ObjectId) -> Result<()> {
    collection
        .update_one(
            doc! { "_id": file_id },
            doc! {
                "$push": {
                    "secrets": {
                        "secret_id": secret_id,
                    }
                }
            },
        )
        .await?;
        Ok(())
}

pub async fn delete_secret(collection: &Collection::<Secret>, id: &ObjectId) -> Result<()> {
    collection.delete_one(doc! { "_id": id }).await?;
    Ok(())
}


// pub async fn update_secret(collection: &Collection::<Secret>, id: &ObjectId, update: Document) -> Result<UpdateResult, Error> {
//     collection
//         .update_one(doc! { "_id": id }, update)
//         .await
// }

