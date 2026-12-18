//! The audit trail.
//!
//! Every secret read is recorded, not just every write. For a secret manager
//! the read is the interesting event: a write is something a person did on
//! purpose, a read is how a credential actually escapes. Recording reads is
//! also what makes an agent's access reviewable after the fact, which is the
//! whole reason scoped machine identities are worth having.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::identity::Principal;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    SecretRead,
    /// A credential was prepared for an allowed upstream, not disclosed to the agent.
    SecretProxied,
    SecretCreated,
    SecretUpdated,
    SecretDeleted,
    /// A soft-deleted secret was restored before its retention window elapsed.
    SecretRestored,
    /// The hosts a secret may be sent to through the proxy changed. Recorded
    /// because adding a host widens where a credential can go.
    SecretProxyHostsChanged,
    /// When a secret's credential lapses was set or cleared. Recorded because
    /// it decides who is reminded, and when, for every environment at once.
    SecretExpiryChanged,
    /// Whether a secret needs a person's approval before the proxy injects it
    /// for an agent was switched. Recorded because switching it off lets every
    /// agent with proxy access use the key unasked.
    SecretProxyApprovalChanged,
    SecretProxySlotsChanged,
    /// A key in one environment was linked to a value in another project, or
    /// the link was pointed elsewhere. Recorded because a link is a standing
    /// grant: whoever may read the environment now reads the source's value.
    /// When the link replaced the key's own value, the event's version is
    /// that value's, now archived.
    SecretLinked,
    /// A link was removed. The source value is untouched.
    SecretUnlinked,
    /// An agent asked to use a secret that needs approval, and a request now
    /// waits for a person.
    ProxyApprovalRequested,
    ProxyApprovalGranted,
    ProxyApprovalDenied,
    /// An approved grant was withdrawn before it ran out.
    ProxyGrantRevoked,
    /// A whole environment was read at once — a CLI pull or an agent fetching
    /// a `.env`. Recorded separately so one bulk export is not indistinguishable
    /// from a hundred individual reads.
    EnvironmentExported,
    ProjectCreated,
    ProjectRenamed,
    ProjectDeleted,
    EnvironmentCreated,
    EnvironmentDeleted,
    /// An environment was protected or unprotected. Recorded because it
    /// decides whether Members can read and change its values.
    EnvironmentProtectionChanged,
    IdentityCreated,
    IdentityRevoked,
    /// An identity was refused a read because it was over its budget.
    IdentityThrottled,
    /// A federated trust policy was registered or withdrawn. Recorded because
    /// a policy is a standing grant to whoever controls a matching workflow.
    TrustPolicyCreated,
    TrustPolicyDeleted,
}

impl AuditAction {
    /// Value stored in the `action` column.
    pub fn as_db_str(self) -> &'static str {
        match self {
            Self::SecretRead => "secret_read",
            Self::SecretProxied => "secret_proxied",
            Self::SecretCreated => "secret_created",
            Self::SecretUpdated => "secret_updated",
            Self::SecretDeleted => "secret_deleted",
            Self::SecretRestored => "secret_restored",
            Self::SecretProxyHostsChanged => "secret_proxy_hosts_changed",
            Self::SecretExpiryChanged => "secret_expiry_changed",
            Self::SecretProxyApprovalChanged => "secret_proxy_approval_changed",
            Self::SecretProxySlotsChanged => "secret_proxy_slots_changed",
            Self::SecretLinked => "secret_linked",
            Self::SecretUnlinked => "secret_unlinked",
            Self::ProxyApprovalRequested => "proxy_approval_requested",
            Self::ProxyApprovalGranted => "proxy_approval_granted",
            Self::ProxyApprovalDenied => "proxy_approval_denied",
            Self::ProxyGrantRevoked => "proxy_grant_revoked",
            Self::EnvironmentExported => "environment_exported",
            Self::ProjectCreated => "project_created",
            Self::ProjectRenamed => "project_renamed",
            Self::ProjectDeleted => "project_deleted",
            Self::EnvironmentCreated => "environment_created",
            Self::EnvironmentDeleted => "environment_deleted",
            Self::EnvironmentProtectionChanged => "environment_protection_changed",
            Self::IdentityCreated => "identity_created",
            Self::IdentityRevoked => "identity_revoked",
            Self::IdentityThrottled => "identity_throttled",
            Self::TrustPolicyCreated => "trust_policy_created",
            Self::TrustPolicyDeleted => "trust_policy_deleted",
        }
    }

    pub fn from_db_str(value: &str) -> Option<Self> {
        Some(match value {
            "secret_read" => Self::SecretRead,
            "secret_proxied" => Self::SecretProxied,
            "secret_created" => Self::SecretCreated,
            "secret_updated" => Self::SecretUpdated,
            "secret_deleted" => Self::SecretDeleted,
            "secret_restored" => Self::SecretRestored,
            "secret_proxy_hosts_changed" => Self::SecretProxyHostsChanged,
            "secret_expiry_changed" => Self::SecretExpiryChanged,
            "secret_proxy_approval_changed" => Self::SecretProxyApprovalChanged,
            "secret_proxy_slots_changed" => Self::SecretProxySlotsChanged,
            "secret_linked" => Self::SecretLinked,
            "secret_unlinked" => Self::SecretUnlinked,
            "proxy_approval_requested" => Self::ProxyApprovalRequested,
            "proxy_approval_granted" => Self::ProxyApprovalGranted,
            "proxy_approval_denied" => Self::ProxyApprovalDenied,
            "proxy_grant_revoked" => Self::ProxyGrantRevoked,
            "environment_exported" => Self::EnvironmentExported,
            "project_created" => Self::ProjectCreated,
            "project_renamed" => Self::ProjectRenamed,
            "project_deleted" => Self::ProjectDeleted,
            "environment_created" => Self::EnvironmentCreated,
            "environment_deleted" => Self::EnvironmentDeleted,
            "environment_protection_changed" => Self::EnvironmentProtectionChanged,
            "identity_created" => Self::IdentityCreated,
            "identity_revoked" => Self::IdentityRevoked,
            "identity_throttled" => Self::IdentityThrottled,
            "trust_policy_created" => Self::TrustPolicyCreated,
            "trust_policy_deleted" => Self::TrustPolicyDeleted,
            _ => return None,
        })
    }

    /// Whether the action exposed secret material. Used to filter the trail
    /// down to "who has seen this" without enumerating every variant.
    pub fn discloses_secrets(self) -> bool {
        matches!(self, Self::SecretRead | Self::EnvironmentExported)
    }
}

/// One recorded action. Never carries secret values — only what was touched,
/// by whom, and from where.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: Uuid,
    pub org_id: Uuid,
    pub actor: Principal,
    pub action: AuditAction,
    pub project_id: Option<Uuid>,
    pub environment_id: Option<Uuid>,
    /// The secret key, when the action concerned one. The key is not secret;
    /// the value is, and it is never stored here.
    pub secret_key: Option<String>,
    /// Which version was read or written, where that is meaningful. Without it
    /// the trail can say a secret was seen but not which value — the question
    /// that matters once history and rollback exist.
    pub secret_version: Option<i32>,
    pub proxy_host: Option<String>,
    pub proxy_method: Option<String>,
    pub proxy_path: Option<String>,
    pub upstream_status: Option<i16>,
    pub source_ip: Option<String>,
    pub occurred_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_action_survives_a_round_trip_through_the_database() {
        // A variant added without a string mapping would otherwise be written
        // and then fail to read back.
        for action in [
            AuditAction::SecretRead,
            AuditAction::SecretProxied,
            AuditAction::SecretCreated,
            AuditAction::SecretUpdated,
            AuditAction::SecretDeleted,
            AuditAction::SecretRestored,
            AuditAction::SecretProxyHostsChanged,
            AuditAction::SecretExpiryChanged,
            AuditAction::SecretProxyApprovalChanged,
            AuditAction::SecretProxySlotsChanged,
            AuditAction::SecretLinked,
            AuditAction::SecretUnlinked,
            AuditAction::ProxyApprovalRequested,
            AuditAction::ProxyApprovalGranted,
            AuditAction::ProxyApprovalDenied,
            AuditAction::ProxyGrantRevoked,
            AuditAction::EnvironmentExported,
            AuditAction::ProjectCreated,
            AuditAction::ProjectRenamed,
            AuditAction::ProjectDeleted,
            AuditAction::EnvironmentCreated,
            AuditAction::EnvironmentDeleted,
            AuditAction::EnvironmentProtectionChanged,
            AuditAction::IdentityCreated,
            AuditAction::IdentityRevoked,
            AuditAction::IdentityThrottled,
            AuditAction::TrustPolicyCreated,
            AuditAction::TrustPolicyDeleted,
        ] {
            assert_eq!(AuditAction::from_db_str(action.as_db_str()), Some(action));
        }
        assert_eq!(AuditAction::from_db_str("nonsense"), None);
    }

    #[test]
    fn disclosing_actions_are_the_reads() {
        assert!(AuditAction::SecretRead.discloses_secrets());
        assert!(AuditAction::EnvironmentExported.discloses_secrets());
        assert!(!AuditAction::SecretUpdated.discloses_secrets());
        assert!(!AuditAction::IdentityRevoked.discloses_secrets());
    }

    #[test]
    fn an_event_distinguishes_an_agent_from_its_creator() {
        let machine = Uuid::new_v4();
        let event = AuditEvent {
            id: Uuid::new_v4(),
            org_id: Uuid::new_v4(),
            actor: Principal::Machine(machine),
            action: AuditAction::SecretRead,
            project_id: Some(Uuid::new_v4()),
            environment_id: Some(Uuid::new_v4()),
            secret_key: Some("DATABASE_URL".into()),
            secret_version: Some(3),
            proxy_host: None,
            proxy_method: None,
            proxy_path: None,
            upstream_status: None,
            source_ip: None,
            occurred_at: Utc::now(),
        };
        assert!(event.actor.is_machine());
        assert_eq!(event.actor.id(), machine);
    }
}
