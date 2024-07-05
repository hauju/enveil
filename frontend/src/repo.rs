
use futures::TryStreamExt;
use mongodb::{bson::{self, doc}, Collection};
use serde::{Deserialize, Serialize};
use crate::Result;

#[derive(Serialize, Deserialize, Debug)]
pub enum FileExtension {
    Env,
    Json,
    Toml,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct FileConfig {
    pub alias: String,
    pub path: String,
    pub extension: FileExtension,
    pub items: Vec<Item>,
    pub description: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Item {
    pub key: String,
    pub value: String,
    pub environment: Vec<String>,
    pub description: String,
}

pub async fn add_config(collection: &Collection<FileConfig>, config: FileConfig) -> Result<()> {
    collection.insert_one(config).await?;
    Ok(())
}


pub async fn add_item(collection: &Collection<FileConfig>, alias: &str, item: Item) -> Result<()> {
    // Add the item to the file config
    let filter = doc! { "alias": alias };
    let update = doc! { "$push": { "items": bson::to_document(&item)? } };
    collection
        .update_one(filter, update)
        .await?;
    
    Ok(())
}

// pub async fn list_items(collection: &Collection<FileConfig>, alias: &str) -> Result<Vec<Item>> {
//     let filter = doc! { "alias": alias };
//     let config = collection
//         .find_one(filter)
//         .await?;

//     let Some(config) = config else {
//         return Err(Error::new(kind));
//     };
    

//     Ok(config.items);
// }

pub async fn get_item(collection: &Collection<FileConfig>, key: &str) -> Result<Option<FileConfig>> {
    let filter = doc! { "items": { "key": key } };
    collection.find_one(filter).await.map_err(Into::into)
}

pub async fn remove_item(collection: &Collection<FileConfig>, key: &str) -> Result<()> {
    let filter = doc! { "items": { "key": key } };
    collection.delete_one(filter).await?;
    Ok(())
}

// pub async fn update_item(collection: &Collection<FileConfig>, key: &str, new_item: Item) -> Result<()> {
//     let filter = doc! { "key": key };
//     let update = doc! { "$set": bson::to_document(&new_item)? };
//     collection.update_one(filter, update).await?;
//     Ok(())
// }

pub async fn get_config_files(collection: &Collection<FileConfig>) -> Result<Vec<FileConfig>> {
    let filter = doc! {};
    let mut cursor = collection.find(filter).await?;
    let mut files = Vec::new();
    while let Some(file) = cursor.try_next().await? {
        files.push(file);
    }
    Ok(files)
}

// pub async fn get_files(collection: &Collection<FileConfig>) -> Result<Vec<FileConfig>> {
//     let field_name = "path";
//     let filter = doc! { };
//     let distinct_values = collection.distinct(field_name, filter).await?;

//     let mut files = Vec::new();
//     for value in distinct_values {
//         if let bson::Bson::String(file) = value {
//             files.push(file);
//         }
//     }
//     Ok(files)
// }

// pub async fn get_items_by_path(collection: &Collection<FileConfig>, path: &str) -> Result<Vec<FileConfig>> {
//     let filter = doc! { "file": {
//         "path": path

//     } };
//     let mut cursor = collection.find(filter).await?;
//     let mut items = Vec::new();
//     while let Some(item) = cursor.try_next().await? {
//         items.push(item);
//     }
//     Ok(items)
// }

pub async fn get_items_by_name(collection: &Collection<FileConfig>, name: &str) -> Result<Vec<FileConfig>> {
    let filter = doc! { "name": name };
    let mut cursor = collection.find(filter).await?;
    let mut items = Vec::new();
    while let Some(item) = cursor.try_next().await? {
        items.push(item);
    }
    Ok(items)
}
