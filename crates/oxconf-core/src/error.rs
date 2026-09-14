/// Domain rule violations. Storage and transport errors belong to the caller.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Validation(String),
}

pub type Result<T> = core::result::Result<T, Error>;
