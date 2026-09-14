//! Organization types shared by client and server.
//!
//! An organization is the tenant boundary: every row that belongs to anyone
//! belongs to exactly one org, including the personal org each user receives at
//! signup.

use serde::{Deserialize, Serialize};

#[cfg(feature = "server")]
use uuid::Uuid;

/// What a member may do within an organization.
///
/// Ordered: `Owner > Admin > Member`. Comparisons go through
/// [`Role::at_least`] rather than deriving `Ord`, so adding a role later can't
/// silently reorder existing checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Exactly one per org. Can transfer ownership and delete the org.
    Owner,
    /// Can manage members and invitations, but not the org's existence.
    Admin,
    /// Can use the org, but not change who belongs to it.
    Member,
}

impl Role {
    /// Value stored in the `role` column. Must match the CHECK constraint.
    pub fn as_db_str(self) -> &'static str {
        match self {
            Role::Owner => "owner",
            Role::Admin => "admin",
            Role::Member => "member",
        }
    }

    pub fn from_db_str(s: &str) -> Option<Self> {
        match s {
            "owner" => Some(Role::Owner),
            "admin" => Some(Role::Admin),
            "member" => Some(Role::Member),
            _ => None,
        }
    }

    /// Rank used for privilege comparison; higher is more privileged.
    fn rank(self) -> u8 {
        match self {
            Role::Owner => 3,
            Role::Admin => 2,
            Role::Member => 1,
        }
    }

    /// Whether this role carries at least the privileges of `required`.
    pub fn at_least(self, required: Role) -> bool {
        self.rank() >= required.rank()
    }

    pub fn label(self) -> &'static str {
        match self {
            Role::Owner => "Owner",
            Role::Admin => "Admin",
            Role::Member => "Member",
        }
    }
}

/// An organization, as sent to the client.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OrgInfo {
    pub id: String,
    pub name: String,
    pub slug: String,
    /// Personal orgs are hidden from switchers that only list teams.
    pub personal: bool,
    /// The requesting user's role in this org.
    pub role: Role,
}

/// A member of an organization, as sent to the client.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemberInfo {
    pub user_id: String,
    pub email: String,
    pub name: Option<String>,
    pub role: Role,
    pub joined_at: String,
}

/// A pending invitation, as sent to the client. Never carries the token.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InviteInfo {
    pub id: String,
    pub email: String,
    pub role: Role,
    pub expires_at: String,
}

/// Organization row.
#[cfg(feature = "server")]
#[derive(Debug, Clone)]
pub struct OrgEntity {
    pub id: Uuid,
    pub name: String,
    pub slug: String,
    pub personal: bool,
    /// Current plan, synced from Polar webhooks. The org is what gets billed.
    pub subscription: Option<crate::models::subscription::SubscriptionInfo>,
}

/// Turn a display name into a URL-safe slug.
///
/// Collisions are expected and resolved by the caller (which appends a suffix),
/// so this only has to be deterministic and safe, not unique.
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
        "org".to_string()
    } else {
        trimmed.chars().take(48).collect::<String>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_are_ordered_by_privilege() {
        assert!(Role::Owner.at_least(Role::Admin));
        assert!(Role::Owner.at_least(Role::Member));
        assert!(Role::Admin.at_least(Role::Member));
        assert!(Role::Member.at_least(Role::Member));

        assert!(!Role::Member.at_least(Role::Admin));
        assert!(!Role::Admin.at_least(Role::Owner));
    }

    #[test]
    fn role_db_strings_round_trip() {
        for role in [Role::Owner, Role::Admin, Role::Member] {
            assert_eq!(Role::from_db_str(role.as_db_str()), Some(role));
        }
        assert_eq!(Role::from_db_str("superuser"), None);
    }

    #[test]
    fn slugs_are_url_safe() {
        assert_eq!(slugify("Acme Corp"), "acme-corp");
        assert_eq!(slugify("  Hello,  World!  "), "hello-world");
        assert_eq!(slugify("Ünïcödé Ltd"), "n-c-d-ltd");
        assert_eq!(slugify("---"), "org", "a slug is never empty");
        assert_eq!(slugify(""), "org");
        assert!(slugify(&"x".repeat(200)).len() <= 48, "slugs are bounded");
        assert!(!slugify("Trailing   ").ends_with('-'));
    }
}
