use axum::{
     routing::{get, post}, Router
};
use mongodb::Database;
use oxconf::{ domain::{AppState, Project, Secret}, presentation::*};

async fn hello_world() -> &'static str {
    "Hello, world!"
}


#[tokio::main]
async fn main() -> Result<()> {
    // Replace the placeholder with your Atlas connection string
    let uri = "mongodb://root:example@mongo:27017/";
    // Create a new client and connect to the server
    let client = Client::with_uri_str(uri).await?;
    // Get a handle on the movies collection
    let database = client.database("oxconf");
    let my_coll: Collection<Document> = database.collection("movies");


    let projects = db.collection::<Project>("projects");
    let secrets = db.collection::<Secret>("secrets");

    let state = AppState { projects, secrets};

    let router = Router::new()
    .route("/", get(hello_world))
    .route("/projects", get(list_projects).post(create_project))
    .route("/projects/:name", get(get_project).delete(delete_project))
    .route("/files", get(list_files).post(create_file))
    .route("/files/:name", get(get_file))
    .route("/secrets", post(create_secret).get(list_secrets))
    .route("/secrets/:id", get(get_secret).put(update_secret))
    .with_state(state);
    Ok(router.into())
}

