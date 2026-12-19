//! Secrets and their versions.
//!
//! A secret is a key within a project. Its value is per-environment and
//! versioned: writing never overwrites, it appends a version and moves the
//! pointer, so a bad rotation can be read back and an audit trail has something
//! to point at.
//!
//! Values in this crate are always ciphertext. The domain never sees plaintext;
//! the server wraps and unwraps with the project data key.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Error, Result};
use crate::identity::Principal;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Secret {
    pub id: Uuid,
    pub project_id: Uuid,
    /// Unique per project, in `.env` variable shape.
    pub key: String,
    pub note: Option<String>,
    /// When the credential lapses, if it has a known lifetime. Per key, like
    /// `note`: it is the credential that expires, not one environment's copy.
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// One environment's current value for a secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretValue {
    pub secret_id: Uuid,
    pub environment_id: Uuid,
    /// AES-256-GCM ciphertext under the project data key, never plaintext.
    pub ciphertext: String,
    pub version: i32,
    pub updated_at: DateTime<Utc>,
    /// Principal that wrote this version — a user or a machine identity.
    pub updated_by: Uuid,
}

/// One entry in a secret's history: what changed, when, and by whom.
///
/// Carries no ciphertext, deliberately. Listing a history is not a disclosure
/// and should not be able to become one by accident — the value behind a
/// version is fetched through its own call, which audits and meters like any
/// other read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretVersion {
    pub version: i32,
    pub created_at: DateTime<Utc>,
    /// Who wrote it — a person or a machine identity.
    pub created_by: Principal,
    /// Whether this is the value currently in effect.
    pub is_current: bool,
}

/// A secret key as it will appear in a `.env` file or a process environment.
///
/// Restricted to the shell-identifier shape rather than arbitrary text: these
/// keys are written into `.env` files and exported into child processes, where
/// a key containing `=`, whitespace or a quote silently corrupts the file it
/// lands in.
pub fn validate_key(key: &str) -> Result<String> {
    let key = key.trim();
    if key.is_empty() || key.len() > 255 {
        return Err(Error::Validation(
            "Secret key must be 1–255 characters".to_string(),
        ));
    }
    let mut chars = key.chars();
    let first = chars.next().expect("non-empty");
    if !(first.is_ascii_alphabetic() || first == '_') {
        return Err(Error::Validation(
            "Secret key must start with a letter or underscore".to_string(),
        ));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(Error::Validation(
            "Secret key may contain only letters, digits and underscores".to_string(),
        ));
    }
    Ok(key.to_string())
}

/// Variables that make the loader, a shell or an interpreter run code of the
/// value's choosing. `enveil run` sets every key as an environment variable,
/// so whoever may write one secret could run code on each machine that uses
/// the environment. The common ones, not every tool's.
const RUNS_CODE: &[&str] = &[
    "PATH",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "DYLD_FALLBACK_LIBRARY_PATH",
    "DYLD_FALLBACK_FRAMEWORK_PATH",
    "BASH_ENV",
    "ZDOTDIR",
    "PROMPT_COMMAND",
    "NODE_OPTIONS",
    "NODE_PATH",
    "BUN_OPTIONS",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONSTARTUP",
    "PERL5OPT",
    "PERL5LIB",
    "PERL5DB",
    "RUBYOPT",
    "RUBYLIB",
    "JAVA_TOOL_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "_JAVA_OPTIONS",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_ASKPASS",
    "GIT_EXTERNAL_DIFF",
    "GIT_PROXY_COMMAND",
    "SSH_ASKPASS",
];

/// Whether a key names a variable that can make other programs run code.
/// Ignores case, as Windows does.
pub fn runs_code(key: &str) -> bool {
    RUNS_CODE.iter().any(|name| name.eq_ignore_ascii_case(key))
}

/// [`validate_key`] for a key that is being written. Reading, unlinking and
/// deleting keep working for a key stored before [`runs_code`] was refused.
pub fn validate_new_key(key: &str) -> Result<String> {
    let key = validate_key(key)?;
    if runs_code(&key) {
        return Err(Error::Validation(format!(
            "{key} cannot be a secret: it can make programs load other code"
        )));
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_key_cannot_make_programs_run_code() {
        for key in ["PATH", "LD_PRELOAD", "NODE_OPTIONS", "node_options"] {
            assert!(validate_key(key).is_ok(), "{key} is still readable");
            assert!(validate_new_key(key).is_err(), "{key}");
        }
        for key in [
            "DATABASE_URL",
            "LD_SDK_KEY",
            "GIT_TOKEN",
            "ENV",
            "PATH_PREFIX",
        ] {
            assert!(validate_new_key(key).is_ok(), "{key}");
        }
    }

    #[test]
    fn accepts_env_variable_shapes() {
        for key in ["DATABASE_URL", "_private", "A1", "x"] {
            assert!(validate_key(key).is_ok(), "{key} should be valid");
        }
        assert_eq!(validate_key("  STRIPE_KEY  ").unwrap(), "STRIPE_KEY");
    }

    #[test]
    fn rejects_keys_that_would_corrupt_a_dotenv_file() {
        for key in [
            "",
            "   ",
            "1LEADING_DIGIT",
            "HAS SPACE",
            "HAS=EQUALS",
            "HAS\"QUOTE",
            "HAS\nNEWLINE",
            "kebab-case",
        ] {
            assert!(validate_key(key).is_err(), "{key:?} should be rejected");
        }
        assert!(validate_key(&"A".repeat(256)).is_err());
    }
}
