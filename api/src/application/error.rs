use crate::{error::error_chain_fmt, infrastructure};
pub type Result<T> = core::result::Result<T, Error>;

#[derive(Clone, thiserror::Error)]
pub enum Error {
    #[error("Entity not found: {0}")]
    EntityNotFound(String),

    #[error("{0}")]
    MongoError(#[from] mongodb::error::Error),

    #[error("{0}")]
    ObjectIdError(#[from] mongodb::bson::oid::Error),

    // -- Modules
    #[error("Infrastructure error")]
    InfrastructureError(#[from] infrastructure::Error),
}

impl std::fmt::Debug for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        error_chain_fmt(self, f)
    }
}
