use axum::{
    async_trait,
    body::Body,
    extract::{FromRequest, Request},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use dioxus::prelude::{DioxusRouterExt, Element, ServeConfigBuilder};
use reqwest::StatusCode;
use stripe::{Event, EventObject, EventType};
use tracing::info;

pub fn server_start(app_fn: fn() -> Element) -> Result<(), Box<dyn std::error::Error>> {
    dotenvy::dotenv().unwrap();

    tokio::runtime::Runtime::new()?.block_on(async move {
        info!("Connecting to the database ...");

        // Build our application web api router.
        let router = Router::new()
            .route("/api/hello", get(hello_handler))
            .route("/stripe/webhook", post(handle_webhook))
            .serve_dioxus_application(ServeConfigBuilder::default(), app_fn)
            .layer(tower_http::trace::TraceLayer::new_for_http());

        // Start it.
        let addr = dioxus_cli_config::fullstack_address_or_localhost();
        info!("Server address: {}", addr);
        let listener = tokio::net::TcpListener::bind(&addr).await?;

        axum::serve(listener, router.into_make_service()).await?;
        Ok(())
    })
}

async fn hello_handler() -> &'static str {
    "Hello, World!"
}

struct StripeEvent(Event);

#[async_trait]
impl<S> FromRequest<S> for StripeEvent
where
    String: FromRequest<S>,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request(req: Request<Body>, state: &S) -> Result<Self, Self::Rejection> {
        let signature = if let Some(sig) = req.headers().get("stripe-signature") {
            sig.to_owned()
        } else {
            return Err(StatusCode::BAD_REQUEST.into_response());
        };

        let payload = String::from_request(req, state)
            .await
            .map_err(IntoResponse::into_response)?;

        Ok(Self(
            stripe::Webhook::construct_event(&payload, signature.to_str().unwrap(), "whsec_xxxxx")
                .map_err(|_| StatusCode::BAD_REQUEST.into_response())?,
        ))
    }
}

#[axum::debug_handler]
async fn handle_webhook(StripeEvent(event): StripeEvent) {
    match event.type_ {
        EventType::CheckoutSessionCompleted => {
            if let EventObject::CheckoutSession(session) = event.data.object {
                println!(
                    "Received checkout session completed webhook with id: {:?}",
                    session.id
                );
            }
        }
        EventType::AccountUpdated => {
            if let EventObject::Account(account) = event.data.object {
                println!(
                    "Received account updated webhook for account: {:?}",
                    account.id
                );
            }
        }
        _ => println!("Unknown event encountered in webhook: {:?}", event.type_),
    }
}
