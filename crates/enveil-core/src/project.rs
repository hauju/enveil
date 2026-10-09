//! Projects and environments.
//!
//! A project belongs to exactly one organization and holds the secrets for one
//! codebase. Environments (`dev`, `staging`, `prod`) partition a project's
//! secret values; a secret key exists once per project and carries one value
//! per environment.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Error, Result};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Project {
    pub id: Uuid,
    /// Owning organization. Every authority check starts here.
    pub org_id: Uuid,
    pub name: String,
    pub slug: String,
    pub description: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Environment {
    pub id: Uuid,
    pub project_id: Uuid,
    pub name: String,
    pub slug: String,
    /// Orders environments in the UI and in CLI output; lowest first.
    pub position: i32,
    /// A Member may see keys and metadata here but not read or change values;
    /// Admins, Owners and machine identities are unaffected.
    pub protected: bool,
    pub created_at: DateTime<Utc>,
}

/// The environments a new project starts with, as (name, slug, protected).
/// Production starts protected: it is the one a Member should not reach by default.
pub const DEFAULT_ENVIRONMENTS: [(&str, &str, bool); 3] = [
    ("Development", "dev", false),
    ("Staging", "staging", false),
    ("Production", "prod", true),
];

/// Lowercase, hyphenated, ASCII-only. Slugs appear in CLI arguments and MCP
/// tool calls, so they stay typeable.
///
/// Matches the organization slug rules the app already applies, including the
/// 48-character cap — a slug that differs by ruleset depending on what it names
/// is a bug waiting to be filed. Non-ASCII characters are dropped rather than
/// transliterated, so a name with no ASCII at all falls back to `project` and
/// the caller disambiguates with a suffix.
pub fn slugify(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut last_dash = true; // leading dashes are suppressed
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out.trim_end_matches('-');
    if trimmed.is_empty() {
        "project".to_string()
    } else {
        trimmed.chars().take(48).collect::<String>()
    }
}

/// Names are shown to people; slugs are typed by people. Both are bounded so a
/// project name cannot be used to pad a log line or a tool response.
pub fn validate_name(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(Error::Validation(
            "Name must be 1–64 characters".to_string(),
        ));
    }
    Ok(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs_are_typeable() {
        assert_eq!(slugify("Acme Customer API"), "acme-customer-api");
        assert_eq!(slugify("  spaced  out  "), "spaced-out");
        // Non-ASCII is dropped, not transliterated.
        assert_eq!(slugify("Ünïcødé 42"), "n-c-d-42");
        assert_eq!(slugify("!!!"), "project");
        assert_eq!(slugify(&"a".repeat(60)).len(), 48);
    }

    #[test]
    fn names_are_bounded_and_trimmed() {
        assert_eq!(validate_name("  Acme  ").unwrap(), "Acme");
        assert!(validate_name("   ").is_err());
        assert!(validate_name(&"x".repeat(65)).is_err());
        assert!(validate_name(&"x".repeat(64)).is_ok());
    }
}
