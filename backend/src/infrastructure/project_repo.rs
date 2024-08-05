
use mongodb::{bson, Collection};
use mongodb::bson::doc;
use futures::TryStreamExt;
use crate::domain::{File, NewFile, ProjectEntity};
use crate::Result;

pub async fn get_projects(collection: &Collection::<ProjectEntity>) -> Result<Vec<ProjectEntity>> {
    let cursor = collection.find(doc! {}).await.unwrap();
    let projects: Vec<ProjectEntity> = cursor.try_collect().await?;
    Ok(projects)
}

/// Get a project by name
pub async fn get_project(collection: &Collection::<ProjectEntity>, name: &str) -> Result<ProjectEntity> {
    let project = collection.find_one(doc! { "name": name }).await?;
    match project {
        Some(project) => Ok(project),
        None => Err("Project not found".into())
    }
}

// /// Get a project by id
// pub async fn get_project(collection: &Collection::<Project>, id: &str) -> Result<Project> {
//     let id = bson::oid::ObjectId::parse_str(id)?;
//     let project = collection.find_one(doc! { "_id": id }, None).await?;
//     match project {
//         Some(project) => Ok(project),
//         None => Err("Project not found".into())
//     }
// }

/// Insert a new project
pub async fn insert_project(collection: &Collection::<ProjectEntity>, new_project: ProjectEntity) -> Result<String> {
    let result = collection.insert_one(new_project.clone()).await?;
    Ok(result.inserted_id.to_string())
}

/// Update a project
pub async fn update_project(collection: &Collection::<ProjectEntity>, name: &str, updated_project: ProjectEntity) -> Result<()> {
    let query = doc! { "name": name };
    collection.replace_one(query, updated_project).await?;
    Ok(())
}

/// Delete a project
pub async fn delete_project(collection: &Collection::<ProjectEntity>, name: &str) -> Result<()> {
    // let id = bson::oid::ObjectId::parse_str(id)?;
    collection.delete_one(doc! { "name": name }).await?;
    println!("Project deleted");
    Ok(())
}

// /// Get files
// pub async fn get_files(collection: &Collection::<ProjectEntity>, project: &str) -> Result<Vec<File>> {
//     let project = get_project(collection, project).await?;
//     Ok(project.files)
// }

// /// Get file
// pub async fn get_file(collection: &Collection::<ProjectEntity>, project: &str, file_name: &str) -> Result<File> {
//     let project = get_project(collection, project).await?;
//     let file = project.files.iter().find(|file| file.name == file_name);
//     match file {
//         Some(file) => Ok(file.clone()),
//         None => Err("File not found".into())
//     }
// }

// /// Insert a new file
// pub async fn insert_file(collection: &Collection<ProjectEntity>, new_file: NewFile) -> Result<()> {
//     let file = File::from(new_file.clone());
//     let filter = doc! { "name": &new_file.project_name };
//     let update = doc! { "$push": { "files": bson::to_bson(&file)? } };

//     collection.update_one(filter, update).await?;
//     Ok(())
// }

// /// Get secrets from file
// pub async fn get_secrets(collection: &Collection<Project>, project: &str, file_name: &str) -> Result<Vec<Secret>> {
//     let project = get_project(collection, project).await?;
//     let file = project.files.iter().find(|file| file.name == file_name);
//     match file {
//         Some(file) => Ok(file.secrets.clone()),
//         None => Err("File not found".into())
//     }
// }

// /// Get secret
// pub async fn get_secret(collection: &Collection::<Project>, project: &str, file_name: &str, id: &str) -> Result<Secret> {
//  let file = get_file(collection, project, file_name).await?;
//     let secret = file.secrets.iter().find(|secret| secret.id == id);
//     match secret {
//         Some(secret) => Ok(secret.clone()),
//         None => Err("Secret not found".into())
//     }
// }

// /// Upadate a secret
// pub async fn update_secret(collection: &Collection::<Project>, project: &str, file_name: &str, id: &str, updated_secret: Secret) -> Result<()> {
//     let file = get_file(collection, project, file_name).await?;
//     let secret = file.secrets.iter().find(|secret| secret.id == id);
//     match secret {
//         Some(_) => {
//             let filter = doc! { "name": project, "files.name": file_name, "files.secrets.id": id };
//             let update = doc! { "$set": { "files.$[file].secrets.$[secret]": bson::to_bson(&updated_secret)? } };
//             collection.update_one(filter, update, None).await?;
//             Ok(())
//         },
//         None => Err("Secret not found".into())
//     } 
// }

// /// Insert a new secret to file
// pub async fn insert_secret_to_file(
//     collection: &Collection<Project>,
//     project: &str,
//     file_name: &str,
//     secret: Secret
// ) -> Result<()> {
//     let secret = bson::to_bson(&secret)?;
    
//     let filter = doc! { "name": project, "files.name": file_name };
//     let update = doc! { "$push": { "files.$.secrets": secret } };

//     let result = collection.update_one(filter, update, None).await?;
//     match result.modified_count {
//         0 => Err("File not found".into()),
//         _ => Ok(())
        
//     }
// }

// /// Insert a new secret to file
// pub async fn insert_secret_id_to_file(
//     collection: &Collection<Project>,
//     project: &str,
//     file_name: &str,
//     secret: &str
// ) -> Result<()> {
//     let secret_id = ObjectId::parse_str(secret)?;
    
//     let filter = doc! { "name": project, "files.name": file_name };
//     let update = doc! { "$push": { "files.$.secrets": secret_id } };

//     let result = collection.update_one(filter, update, None).await?;

//     Ok(())
// }