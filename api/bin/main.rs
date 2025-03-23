use axum::{middleware, routing::get, Router};
use pilax_api::{
    config,
    domain::{
        entities::{EnvironmentEntity, FileEntity, ProjectEntity, SecretEntity},
        AppState,
    },
    infrastructure::Database,
    presentation::{
        middleware::response_mapper::main_response_mapper,
        rpc::{self},
    },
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
        .with(tracing_subscriber::fmt::layer().json())
        .init();
    info!("Starting server...");

    // Create a new client and connect to the server
    let client = mongodb::Client::with_uri_str(&config().db_url).await?;

    let db = client.database("oxconf");
    let projects = db.collection::<ProjectEntity>("projects");
    let environments = db.collection::<EnvironmentEntity>("environments");
    let files = db.collection::<FileEntity>("files");
    let secrets = db.collection::<SecretEntity>("secrets");

    let db = Database::new(projects, environments, files, secrets);

    let state = AppState { db };

    let routes_rpc = rpc::routes(state);
    let app = Router::new()
        .route("/hello", get(handle_hello))
        .merge(routes_rpc)
        .layer(middleware::map_response(main_response_mapper));

    // let app = Router::new()

    //     // .route("/projects/:name", get(get_project)) //.delete(delete_project))
    //     .route("/files", get(list_files).post(create_file))
    //     .route("/files/{id}", get(get_file))
    //     .route(
    //         "/secrets",
    //         post(create_secret).get(list_secrets_for_project),
    //     )
    //     .route("/secrets/by_file", get(list_secrets_for_file))
    //     .route("/secret/{id}/to_file", post(add_secret_to_file))
    //     .route("/secrets/{id}", get(get_secret).patch(update_secret))
    //     .route("/secrets/{id}/value", patch(update_secret_value))
    //     // .route("/secrets/:id", get(get_secret).put(update_secret))
    //     .layer(middleware::map_response(main_response_mapper))
    //     .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    // tracing::debug!("listening on {}", listener.local_addr().unwrap());
    axum::serve(listener, app).await.unwrap();
    Ok(())
}
