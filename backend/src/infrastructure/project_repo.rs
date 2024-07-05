use mongodb::{bson, Collection};
use mongodb::bson::doc;
use futures::TryStreamExt;
use crate::domain::{File, NewFile, Project};
use crate::Result;

pub async fn get_projects(collection: &Collection::<Project>) -> Result<Vec<Project>> {
    let cursor = collection.find(doc! {}, None).await.unwrap();
    let projects: Vec<Project> = cursor.try_collect().await?;
    Ok(projects)
}

/// Get a project by name
pub async fn get_project(collection: &Collection::<Project>, name: &str) -> Result<Project> {
    let project = collection.find_one(doc! { "name": name }, None).await?;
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
pub async fn insert_project(collection: &Collection::<Project>, new_project: Project) -> Result<String> {
    let result = collection.insert_one(new_project.clone(), None).await?;
    Ok(result.inserted_id.to_string())
}

/// Update a project
pub async fn update_project(collection: &Collection::<Project>, name: &str, updated_project: Project) -> Result<()> {
    let query = doc! { "name": name };
    collection.replace_one(query, updated_project, None).await?;
    Ok(())
}

/// Delete a project
pub async fn delete_project(collection: &Collection::<Project>, name: &str) -> Result<()> {
    // let id = bson::oid::ObjectId::parse_str(id)?;
    collection.delete_one(doc! { "name": name }, None).await?;
    println!("Project deleted");
    Ok(())
}

/// Get files
pub async fn get_files(collection: &Collection::<Project>, project: &str) -> Result<Vec<File>> {
    let project = get_project(collection, project).await?;
    Ok(project.files)
}

/// Get file
pub async fn get_file(collection: &Collection::<Project>, project: &str, file_name: &str) -> Result<File> {
    let project = get_project(collection, project).await?;
    let file = project.files.iter().find(|file| file.name == file_name);
    match file {
        Some(file) => Ok(file.clone()),
        None => Err("File not found".into())
    }
}

/// Insert a new file
pub async fn insert_file(collection: &Collection<Project>, new_file: NewFile) -> Result<()> {
    let file = File::from(new_file.clone());
    let filter = doc! { "name": &new_file.project_name };
    let update = doc! { "$push": { "files": bson::to_bson(&file)? } };

    collection.update_one(filter, update, None).await?;
    Ok(())
}

