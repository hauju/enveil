//! enveil domain: projects, environments, secrets, machine identities and the
//! audit trail.
//!
//! Storage-agnostic and transport-agnostic on purpose — no sqlx types, no axum
//! types, no Dioxus. The server crate owns persistence, HTTP and the
//! cryptography; this crate owns what the words mean and which combinations are
//! legal, so those rules can be tested without a database.
//!
//! Secret values are ciphertext everywhere in these types. Plaintext exists
//! only inside the server, between a decrypt and the response that carries it.

pub mod audit;
pub mod error;
pub mod identity;
pub mod netguard;
pub mod oidc;
pub mod project;
pub mod proxy;
pub mod secret;

pub use error::{Error, Result};
