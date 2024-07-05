pub mod infrastructure;
pub mod domain;
pub mod presentation;

pub type Result<T> = core::result::Result<T, Error>;
pub type Error = Box<dyn std::error::Error>;