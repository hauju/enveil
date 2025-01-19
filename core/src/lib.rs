pub mod domain;
pub mod files;
pub mod queries;

pub type Result<T> = core::result::Result<T, Error>;
pub type Error = Box<dyn std::error::Error>;
