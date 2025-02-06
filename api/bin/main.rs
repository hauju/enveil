use axum::{
    middleware,
    response::Response,
    routing::{get, patch, post},
    Router,
};
use pilax_api::{
    domain::{
        entities::{FileEntity, ProjectEntity, SecretEntity},
        AppState, EnvironmentEntity,
    },
    infrastructure::Database,
    presentation::handler::*,
};
use pilax_core::Result;
use tracing::info;
use tracing_subscriber::prelude::*;

async fn handle_hello() -> &'static str {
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
    let environments = db.collection::<EnvironmentEntity>("environments");
    let files = db.collection::<FileEntity>("files");
    let secrets = db.collection::<SecretEntity>("secrets");

    let db = Database::new(projects, environments, files, secrets);

    let state = AppState { db };

    // let routes_rpc = rpc::routes(state);
    // let app = Router::new()
    //     .route("/hello", get(handle_hello))
    //     .nest("/api", routes_rpc);

    let app = Router::new()
        .route("/", get(handle_hello))
        .route("/projects", get(list_projects).post(create_project))
        .route(
            "/projects/{id}",
            get(get_project_by_id)
                .patch(update_project)
                .delete(delete_project),
        )
        .route(
            "/environments",
            get(list_environments).post(create_environment_for_project),
        )
        .route(
            "/environments/{id}",
            get(get_environment)
                .patch(update_environment)
                .delete(delete_environment),
        )
        // .route("/projects/:name", get(get_project)) //.delete(delete_project))
        .route("/files", get(list_files).post(create_file))
        .route("/files/{id}", get(get_file))
        .route(
            "/secrets",
            post(create_secret).get(list_secrets_for_project),
        )
        .route("/secrets/by_file", get(list_secrets_for_file))
        .route("/secret/{id}/to_file", post(add_secret_to_file))
        .route("/secrets/{id}", get(get_secret).patch(update_secret))
        .route("/secrets/{id}/value", patch(update_secret_value))
        // .route("/secrets/:id", get(get_secret).put(update_secret))
        .layer(middleware::map_response(main_response_mapper))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    // tracing::debug!("listening on {}", listener.local_addr().unwrap());
    axum::serve(listener, app).await.unwrap();
    Ok(())
}

async fn main_response_mapper(response: Response) -> Response {
    // Audit log for all requests
    println!("Response: {:?}", response);
    println!();

    response
}
