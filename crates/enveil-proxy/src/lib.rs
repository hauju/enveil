//! A credential-injecting HTTPS proxy.
//!
//! A child process is given a random placeholder instead of a secret, and
//! sends its requests through this proxy. On a request to one of the secret's
//! allowed hosts the proxy swaps the placeholder for the value; anywhere else
//! the placeholder goes out as it is, and is reported. The child can print its
//! environment all it likes: what it holds is not the credential.
//!
//! Library only, with no enveil client or server types, so the same proxy can
//! later run server-side.

pub mod ca;
pub mod netguard;
pub mod rules;
pub mod server;

pub use ca::Ca;
pub use rules::{Rule, placeholder};
#[doc(hidden)]
pub use server::Upstream;
pub use server::{Event, Proxy};
