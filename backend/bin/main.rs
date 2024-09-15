use axum::{
    routing::{get, post},
    Router,
};
use pilax_core::Result;
use pilax_backend::{
    domain::{AppState, FileEntity, ProjectEntity, SecretEntity},
    infrastructure::Database,
    presentation::*,
};
use tracing::info;
use tracing_subscriber::prelude::*;

async fn hello_world() -> &'static str {
    "Hello, world!"
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "example_error_handling=debug,tower_http=debug".into()),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();
    info!("Starting server...");

    // Replace the placeholder with your Atlas connection string
    let uri = "mongodb://root:example@localhost:27017/";
    // Create a new client and connect to the server
    let client = mongodb::Client::with_uri_str(uri).await?;

    let db = client.database("oxconf");
    let projects = db.collection::<ProjectEntity>("projects");
    let files = db.collection::<FileEntity>("files");
    let secrets = db.collection::<SecretEntity>("secrets");

    let db = Database::new(projects, files, secrets);

    let state = AppState { db };

    let app = Router::new()
        .route("/", get(hello_world))
        .route("/projects", get(list_projects).post(create_project))
        .route("/projects/:name", get(get_project)) //.delete(delete_project))
        .route("/files", get(list_files).post(create_file))
        .route("/files/:name", get(get_file))
        .route("/secrets", post(create_secret).get(list_secrets))
        .route("/secrets/:id", get(get_secret).put(update_secret))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    // tracing::debug!("listening on {}", listener.local_addr().unwrap());
    axum::serve(listener, app).await.unwrap();
    Ok(())
}
