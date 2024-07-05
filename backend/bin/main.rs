use axum::{
     routing::get, Router
};
use mongodb::Database;
use oxconf::{domain::{AppState, Project, Secret},  presentation::*};

async fn hello_world() -> &'static str {
    "Hello, world!"
}


#[shuttle_runtime::main]
async fn main(#[shuttle_shared_db::MongoDb] db: Database) -> shuttle_axum::ShuttleAxum {
    let projects = db.collection::<Project>("projects");
    let secrets = db.collection::<Secret>("secrets");

    let state = AppState { projects, secrets};

    let router = Router::new()
    .route("/", get(hello_world))
    .route("/projects", get(list_projects).post(create_project))
    .route("/projects/:name", get(get_project).delete(delete_project))
    .route("/files", get(list_files).post(create_file))
    .route("/files/file", get(get_file))
    .with_state(state);
    Ok(router.into())
}

