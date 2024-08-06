mod backend;
pub mod cli;
mod config;
mod files;
mod repo;

pub use backend::*;
pub use config::*;
pub use files::*;
pub use repo::*;

pub type Result<T> = core::result::Result<T, Error>;
pub type Error = Box<dyn std::error::Error>;
