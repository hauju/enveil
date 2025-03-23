pub mod application;
pub mod domain;
// pub mod error;
mod config;
mod error;
pub mod infrastructure;
pub mod presentation;

pub use config::config;
pub use error::{Error, Result};
