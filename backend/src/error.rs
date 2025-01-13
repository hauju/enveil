use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
};
use tracing::debug;

use crate::{application, infrastructure, presentation};

pub type Result<T> = core::result::Result<T, Error>;

#[derive(thiserror::Error)]
pub enum Error {
    // -- Config
    #[error("Missing config environment variable '{0}'")]
    MissingConfigEnv(&'static str),

    // -- Auth errors
    #[error("Auth fail. No auth token cookie found.")]
    AuthFail,
    #[error("Auth fail. Wrong token format.")]
    WrongTokenFormat,
    #[error("Auth fail. No context found in request.")]
    ContextNotInRequest,

    // -- Modules
    #[error("Presentation error")]
    PresentationError(#[from] presentation::Error),
    #[error("Application error")]
    ApplicationError(#[from] application::Error),
    #[error("Infrastructure error")]
    InfrastructureError(#[from] infrastructure::Error),

    // -- External
    #[error("")]
    SerdeJson(#[from] serde_json::Error),
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        debug!("INTO_RES {self:?}");

        let err_txt = self.to_string();

        // Create a placeholder Axum response
        let mut response = StatusCode::INTERNAL_SERVER_ERROR.into_response();

        // Insert the Error into the response
        response.extensions_mut().insert(err_txt);

        response
    }
}

impl std::fmt::Debug for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        error_chain_fmt(self, f)
    }
}

pub fn error_chain_fmt(
    e: &impl std::error::Error,
    f: &mut std::fmt::Formatter<'_>,
) -> std::fmt::Result {
    write!(f, "{}", e)?;
    let mut current = e.source();
    while let Some(cause) = current {
        writeln!(f, "\n\nCaused by:\n\t{}", cause)?;
        current = cause.source();
    }
    Ok(())
}
