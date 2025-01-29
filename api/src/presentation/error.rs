use crate::{application, error::error_chain_fmt};
use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
};
use tracing::debug;

pub type Result<T> = core::result::Result<T, Error>;

#[derive(Clone, thiserror::Error)]
pub enum Error {
    #[error("LoginFail")]
    LoginFail,

    // -- RPC
    #[error("Rpc method unknown: {0}")]
    RpcMethodUnknown(String),
    #[error("Rpc missing params: {0}")]
    RpcMissingParams(String),
    #[error("Rpc fail json params: {0}")]
    RpcFailJsonParams(String),

    // -- Modules
    #[error("Infrastructure error")]
    InfrastructureError(#[from] crate::infrastructure::Error),

    #[error("Application error")]
    ApplicationError(#[from] application::Error),
}

impl std::fmt::Debug for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        error_chain_fmt(self, f)
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        debug!("INTO_RES {self:?}");

        // Create a placeholder Axum response
        let mut response = StatusCode::INTERNAL_SERVER_ERROR.into_response();

        // Insert the Error into the response
        response.extensions_mut().insert(self);

        response
    }
}
