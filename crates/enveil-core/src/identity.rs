//! Machine identities and the scopes that bound them.
//!
//! An agent is not a user. A user's API key inherits everything that user can
//! reach, which for a secret manager means every project in the organization —
//! too much to hand an autonomous caller. A machine identity instead carries an
//! explicit list of scopes, so "this agent may read staging on one project"
//! is expressible, auditable and revocable on its own.
//!
//! Scopes are additive and never subtract: an identity is permitted an action
//! if *any* scope allows it. There is no deny rule, because a deny rule that
//! can be shadowed by an unrelated grant is worse than no rule at all.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Token prefix for machine identities, distinct from the `oat_` user API keys
/// so a leaked token is identifiable on sight and in log scanners.
pub const MACHINE_TOKEN_PREFIX: &str = "evl_";

/// Secrets an identity may have disclosed to it per minute, unless its own row
/// says otherwise.
///
/// Generous on purpose: a legitimate caller exporting a large environment
/// pulls a few hundred secrets in one call, and a default that refused that
/// would be turned off rather than tuned. The minute window is there to stop a
/// runaway loop, not to ration ordinary use.
pub const DEFAULT_MAX_READS_PER_MINUTE: i32 = 600;

/// Secrets per hour. This is the window that bounds a sustained drain.
pub const DEFAULT_MAX_READS_PER_HOUR: i32 = 5_000;

/// How many secrets an identity may have disclosed to it, per window.
///
/// What this bounds is worth being precise about: it limits *repeated* mass
/// reads and slow enumeration, and it makes a runaway agent visible and
/// stoppable. It cannot prevent one authorised export of everything already in
/// scope — that is what the scope list is for. The two mechanisms answer
/// different questions and neither substitutes for the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadLimits {
    pub per_minute: i32,
    pub per_hour: i32,
}

/// Which window an identity ran out of budget in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitWindow {
    Minute,
    Hour,
}

impl LimitWindow {
    pub fn label(self) -> &'static str {
        match self {
            Self::Minute => "minute",
            Self::Hour => "hour",
        }
    }
}

impl ReadLimits {
    /// Resolve an identity's overrides against the defaults.
    ///
    /// A non-positive override is treated as absent rather than as "deny
    /// everything": a zero arriving from a form or a migration should not
    /// silently brick an agent, and an explicit block is what revocation is.
    pub fn resolve(per_minute: Option<i32>, per_hour: Option<i32>) -> Self {
        Self {
            per_minute: per_minute
                .filter(|value| *value > 0)
                .unwrap_or(DEFAULT_MAX_READS_PER_MINUTE),
            per_hour: per_hour
                .filter(|value| *value > 0)
                .unwrap_or(DEFAULT_MAX_READS_PER_HOUR),
        }
    }

    /// Whether the counts just recorded put the identity over budget.
    ///
    /// The minute window is reported first: it is the tighter signal and the
    /// one an operator can act on immediately.
    pub fn exceeded(&self, minute_count: i32, hour_count: i32) -> Option<LimitWindow> {
        if minute_count > self.per_minute {
            Some(LimitWindow::Minute)
        } else if hour_count > self.per_hour {
            Some(LimitWindow::Hour)
        } else {
            None
        }
    }
}

/// What a scope allows. Write includes Read; Read includes Proxy. Proxy alone
/// never permits fetching a value or modifying its allowed hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Capability {
    /// Use credentials through the server proxy without reading their values.
    Proxy,
    Read,
    Write,
}

impl Capability {
    /// Whether holding `self` is enough to perform `wanted`.
    pub fn permits(self, wanted: Capability) -> bool {
        self >= wanted
    }
}

/// One grant: a capability over a project, optionally narrowed to a single
/// environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scope {
    pub project_id: Uuid,
    /// `None` grants every environment in the project, including ones created
    /// after the scope was issued. Narrow to an id for production.
    pub environment_id: Option<Uuid>,
    pub capability: Capability,
}

impl Scope {
    /// Whether this grant covers `capability` on `environment_id` in `project_id`.
    pub fn allows(&self, project_id: Uuid, environment_id: Uuid, capability: Capability) -> bool {
        self.project_id == project_id
            && self
                .environment_id
                .is_none_or(|scoped| scoped == environment_id)
            && self.capability.permits(capability)
    }
}

/// A non-human principal. Only the token's hash is ever stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineIdentity {
    pub id: Uuid,
    /// Organization the identity acts within.
    pub org_id: Uuid,
    /// Human-friendly label, e.g. "claude-code" or "ci-deploy".
    pub name: String,
    /// Non-secret lookup prefix of the token.
    pub prefix: String,
    pub scopes: Vec<Scope>,
    pub created_at: DateTime<Utc>,
    /// User who minted it. Provenance only; authority comes from `scopes`.
    pub created_by: Uuid,
    /// Agent credentials are expected to be short-lived. `None` means no expiry.
    pub expires_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    /// Per-identity override of [`DEFAULT_MAX_READS_PER_MINUTE`].
    pub max_reads_per_minute: Option<i32>,
    /// Per-identity override of [`DEFAULT_MAX_READS_PER_HOUR`].
    pub max_reads_per_hour: Option<i32>,
}

impl MachineIdentity {
    /// Whether the identity may be used at `now`. Revocation beats expiry;
    /// both beat the scope list, which is only consulted for a live identity.
    pub fn is_active(&self, now: DateTime<Utc>) -> bool {
        if self.revoked_at.is_some() {
            return false;
        }
        self.expires_at.is_none_or(|expiry| expiry > now)
    }

    /// The read budget this identity is held to.
    pub fn read_limits(&self) -> ReadLimits {
        ReadLimits::resolve(self.max_reads_per_minute, self.max_reads_per_hour)
    }

    /// Whether this identity may perform `capability` on the given environment.
    ///
    /// Returns false for a revoked or expired identity regardless of scopes, so
    /// callers cannot accidentally check scopes against a dead credential.
    pub fn permits(
        &self,
        now: DateTime<Utc>,
        project_id: Uuid,
        environment_id: Uuid,
        capability: Capability,
    ) -> bool {
        self.is_active(now)
            && self
                .scopes
                .iter()
                .any(|scope| scope.allows(project_id, environment_id, capability))
    }

    /// Whether this identity holds `capability` on every environment of a
    /// project — what a project-wide setting such as a secret's proxy hosts
    /// needs. A grant narrowed to `dev` must not change how `prod` is used.
    pub fn permits_project(
        &self,
        now: DateTime<Utc>,
        project_id: Uuid,
        capability: Capability,
    ) -> bool {
        self.is_active(now)
            && self.scopes.iter().any(|scope| {
                scope.project_id == project_id
                    && scope.environment_id.is_none()
                    && scope.capability.permits(capability)
            })
    }
}

/// Who performed an action. Audit entries and secret versions attribute to this
/// rather than to a bare id, so a read by an agent is distinguishable from a
/// read by the person who created it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "lowercase")]
pub enum Principal {
    User(Uuid),
    Machine(Uuid),
}

impl Principal {
    pub fn id(self) -> Uuid {
        match self {
            Self::User(id) | Self::Machine(id) => id,
        }
    }

    pub fn is_machine(self) -> bool {
        matches!(self, Self::Machine(_))
    }

    /// Value stored in the `actor_kind` / `updated_by_kind` columns.
    pub fn kind_str(self) -> &'static str {
        match self {
            Self::User(_) => "user",
            Self::Machine(_) => "machine",
        }
    }

    pub fn from_db(kind: &str, id: Uuid) -> Option<Self> {
        match kind {
            "user" => Some(Self::User(id)),
            "machine" => Some(Self::Machine(id)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(scopes: Vec<Scope>) -> MachineIdentity {
        MachineIdentity {
            id: Uuid::nil(),
            org_id: Uuid::nil(),
            name: "agent".into(),
            prefix: "evl_abcd1234".into(),
            scopes,
            created_at: Utc::now(),
            created_by: Uuid::nil(),
            expires_at: None,
            last_used_at: None,
            revoked_at: None,
            max_reads_per_minute: None,
            max_reads_per_hour: None,
        }
    }

    #[test]
    fn principals_round_trip_through_the_database() {
        let id = Uuid::new_v4();
        for principal in [Principal::User(id), Principal::Machine(id)] {
            assert_eq!(
                Principal::from_db(principal.kind_str(), principal.id()),
                Some(principal)
            );
        }
        assert_eq!(Principal::from_db("other", Uuid::new_v4()), None);
    }

    #[test]
    fn limits_fall_back_to_the_defaults() {
        let limits = ReadLimits::resolve(None, None);
        assert_eq!(limits.per_minute, DEFAULT_MAX_READS_PER_MINUTE);
        assert_eq!(limits.per_hour, DEFAULT_MAX_READS_PER_HOUR);

        let tightened = ReadLimits::resolve(Some(10), Some(100));
        assert_eq!(tightened.per_minute, 10);
        assert_eq!(tightened.per_hour, 100);
    }

    #[test]
    fn a_nonsense_override_does_not_brick_an_identity() {
        // A zero arriving from a form or a backfill should not silently deny
        // everything; refusing outright is what revocation is for.
        let limits = ReadLimits::resolve(Some(0), Some(-5));
        assert_eq!(limits.per_minute, DEFAULT_MAX_READS_PER_MINUTE);
        assert_eq!(limits.per_hour, DEFAULT_MAX_READS_PER_HOUR);
    }

    #[test]
    fn the_budget_is_spent_only_once_it_is_passed() {
        let limits = ReadLimits::resolve(Some(10), Some(100));
        assert_eq!(limits.exceeded(10, 10), None, "exactly at the cap is fine");
        assert_eq!(limits.exceeded(11, 11), Some(LimitWindow::Minute));
        // The hour window catches a drain paced to stay under the minute cap.
        assert_eq!(limits.exceeded(1, 101), Some(LimitWindow::Hour));
        // The tighter window is the one reported when both are blown.
        assert_eq!(limits.exceeded(50, 500), Some(LimitWindow::Minute));
    }

    #[test]
    fn an_identity_reports_the_budget_it_is_held_to() {
        let mut id = identity(vec![]);
        assert_eq!(id.read_limits().per_minute, DEFAULT_MAX_READS_PER_MINUTE);
        id.max_reads_per_minute = Some(5);
        assert_eq!(id.read_limits().per_minute, 5);
    }

    #[test]
    fn a_project_wide_setting_needs_a_project_wide_grant() {
        let project = Uuid::new_v4();
        let narrowed = identity(vec![Scope {
            project_id: project,
            environment_id: Some(Uuid::new_v4()),
            capability: Capability::Write,
        }]);
        assert!(!narrowed.permits_project(Utc::now(), project, Capability::Write));

        let wide = identity(vec![Scope {
            project_id: project,
            environment_id: None,
            capability: Capability::Write,
        }]);
        assert!(wide.permits_project(Utc::now(), project, Capability::Write));
        assert!(!wide.permits_project(Utc::now(), Uuid::new_v4(), Capability::Write));
    }

    #[test]
    fn proxy_only_cannot_read_or_change_secrets() {
        assert!(Capability::Proxy.permits(Capability::Proxy));
        assert!(!Capability::Proxy.permits(Capability::Read));
        assert!(!Capability::Proxy.permits(Capability::Write));
        assert!(Capability::Read.permits(Capability::Proxy));
        assert!(Capability::Write.permits(Capability::Proxy));
    }

    #[test]
    fn write_implies_read_but_not_the_reverse() {
        assert!(Capability::Write.permits(Capability::Read));
        assert!(Capability::Write.permits(Capability::Write));
        assert!(Capability::Read.permits(Capability::Read));
        assert!(!Capability::Read.permits(Capability::Write));
    }

    #[test]
    fn a_project_wide_scope_covers_every_environment() {
        let project = Uuid::new_v4();
        let scope = Scope {
            project_id: project,
            environment_id: None,
            capability: Capability::Read,
        };
        assert!(scope.allows(project, Uuid::new_v4(), Capability::Read));
        assert!(scope.allows(project, Uuid::new_v4(), Capability::Read));
    }

    #[test]
    fn an_environment_scope_does_not_leak_to_its_siblings() {
        let project = Uuid::new_v4();
        let staging = Uuid::new_v4();
        let production = Uuid::new_v4();
        let scope = Scope {
            project_id: project,
            environment_id: Some(staging),
            capability: Capability::Write,
        };
        assert!(scope.allows(project, staging, Capability::Write));
        assert!(!scope.allows(project, production, Capability::Read));
    }

    #[test]
    fn a_scope_does_not_leak_across_projects() {
        let scope = Scope {
            project_id: Uuid::new_v4(),
            environment_id: None,
            capability: Capability::Write,
        };
        assert!(!scope.allows(Uuid::new_v4(), Uuid::new_v4(), Capability::Read));
    }

    #[test]
    fn scopes_are_additive() {
        let project = Uuid::new_v4();
        let dev = Uuid::new_v4();
        let prod = Uuid::new_v4();
        let id = identity(vec![
            Scope {
                project_id: project,
                environment_id: Some(dev),
                capability: Capability::Write,
            },
            Scope {
                project_id: project,
                environment_id: Some(prod),
                capability: Capability::Read,
            },
        ]);
        let now = Utc::now();
        assert!(id.permits(now, project, dev, Capability::Write));
        assert!(id.permits(now, project, prod, Capability::Read));
        assert!(!id.permits(now, project, prod, Capability::Write));
    }

    #[test]
    fn revoked_and_expired_identities_permit_nothing() {
        let project = Uuid::new_v4();
        let env = Uuid::new_v4();
        let scope = Scope {
            project_id: project,
            environment_id: None,
            capability: Capability::Write,
        };
        let now = Utc::now();

        let mut revoked = identity(vec![scope.clone()]);
        revoked.revoked_at = Some(now - chrono::Duration::hours(1));
        assert!(!revoked.is_active(now));
        assert!(!revoked.permits(now, project, env, Capability::Read));

        let mut expired = identity(vec![scope.clone()]);
        expired.expires_at = Some(now - chrono::Duration::seconds(1));
        assert!(!expired.is_active(now));
        assert!(!expired.permits(now, project, env, Capability::Read));

        let mut live = identity(vec![scope]);
        live.expires_at = Some(now + chrono::Duration::hours(1));
        assert!(live.permits(now, project, env, Capability::Write));
    }

    #[test]
    fn an_identity_with_no_scopes_permits_nothing() {
        let id = identity(vec![]);
        assert!(id.is_active(Utc::now()));
        assert!(!id.permits(Utc::now(), Uuid::new_v4(), Uuid::new_v4(), Capability::Read));
    }
}
