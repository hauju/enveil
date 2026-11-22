//! Federated trust: exchanging a CI provider's OIDC token for a short-lived
//! machine identity.
//!
//! The problem this removes is recursive. An `evl_` token stored in a CI
//! provider's secret store is a long-lived credential sitting in someone
//! else's database — exactly the arrangement enveil exists to replace. A
//! workflow can instead prove who it is with an OIDC token the provider mints
//! per run, and trade that for an identity that expires in minutes.
//!
//! The whole security of the exchange rests on which subjects a policy
//! accepts, so that matching lives here, in the crate that can test it without
//! a database or a network.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Error, Result};
use crate::identity::Scope;

/// Ceiling on how long an exchanged identity may live.
///
/// A federated credential exists because the run that asked for it is
/// happening now; if a job needs longer than an hour, it needs a different
/// kind of credential, not a longer-lived exchange.
pub const MAX_EXCHANGE_TTL_SECONDS: i64 = 3600;

/// Default lifetime when a policy does not set one.
pub const DEFAULT_EXCHANGE_TTL_SECONDS: i64 = 900;

/// Which token subjects a policy accepts.
///
/// Two forms, both deliberately narrow:
///
/// - an exact subject, matching one and only one workflow identity;
/// - a prefix ending in `:*`, matching that prefix followed by a colon and
///   anything.
///
/// The wildcard is anchored to a colon on purpose. GitHub subjects look like
/// `repo:acme/api:ref:refs/heads/main`, and a plain string prefix of
/// `repo:acme/api` would also match `repo:acme/api-staging` — a different
/// repository, quite possibly one a different set of people can push to.
/// Requiring the boundary makes that impossible rather than merely unlikely.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubjectPattern(String);

impl SubjectPattern {
    /// Validate and build a pattern.
    pub fn parse(pattern: &str) -> Result<Self> {
        let pattern = pattern.trim();
        if pattern.is_empty() {
            return Err(Error::Validation(
                "Subject pattern must not be empty".into(),
            ));
        }
        if pattern.len() > 512 {
            return Err(Error::Validation(
                "Subject pattern must be 512 characters or fewer".into(),
            ));
        }

        let literal = match pattern.strip_suffix('*') {
            None => {
                // An exact subject may not contain a wildcard anywhere else;
                // `repo:*:ref:main` would otherwise look precise and match far
                // more than it appears to.
                if pattern.contains('*') {
                    return Err(Error::Validation(
                        "A `*` is only allowed as the final character, after a `:`".into(),
                    ));
                }
                return Ok(Self(pattern.to_string()));
            }
            Some(literal) => literal,
        };

        if literal.contains('*') {
            return Err(Error::Validation(
                "Only one `*` is allowed, as the final character".into(),
            ));
        }
        if !literal.ends_with(':') {
            return Err(Error::Validation(
                "A wildcard must follow a `:` — `repo:acme/api:*` is allowed, `repo:acme/api*` \
                 is not, because it would also match other repositories"
                    .into(),
            ));
        }
        // `*` and `:*` accept everything the issuer can mint, which is every
        // repository on the provider.
        let prefix = literal.trim_end_matches(':');
        if prefix.trim_matches(':').is_empty() {
            return Err(Error::Validation(
                "A wildcard needs a prefix; matching every subject an issuer can mint is not a \
                 trust policy"
                    .into(),
            ));
        }
        // `repo:*` is the same thing with a word in front: the prefix names
        // what kind of subject it is, not whose, so it still admits every
        // repository on the provider, or every namespace of a cluster.
        if let Some(kind) = SUBJECT_KINDS
            .iter()
            .find(|kind| **kind == prefix || kind.starts_with(&format!("{prefix}:")))
        {
            return Err(Error::Validation(format!(
                "`{pattern}` names only the kind of subject (`{kind}`), not whose it is, so it \
                 would admit every one the issuer can mint. Add the owner before the wildcard, \
                 e.g. `repo:acme/api:*` or `system:serviceaccount:<namespace>:*`."
            )));
        }

        Ok(Self(pattern.to_string()))
    }

    /// Whether a token's `sub` claim is accepted by this pattern.
    pub fn matches(&self, subject: &str) -> bool {
        match self.0.strip_suffix('*') {
            None => self.0 == subject,
            // The literal keeps its trailing colon, so the match can only
            // continue at a segment boundary.
            Some(literal) => subject.starts_with(literal),
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Subject prefixes that say what kind of subject follows rather than whose
/// it is: GitHub (`repo:<owner>/<name>:…`), GitLab (`project_path:<group>/…`),
/// Buildkite and Terraform Cloud (`organization:<org>:…`) and Kubernetes
/// (`system:serviceaccount:<namespace>:<name>`). A wildcard has to come after
/// at least one segment past these, because only that segment names an owner.
/// Purely syntactic rules cannot tell `system:serviceaccount:*` (every
/// namespace) from `repo:acme/api:*` (one repository), hence the list.
pub const SUBJECT_KINDS: &[&str] = &[
    "repo",
    "project_path",
    "organization",
    "system:serviceaccount",
];

/// A registered trust relationship: tokens from `issuer` whose subject matches
/// `subject` may be exchanged for an identity holding `scopes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustPolicy {
    pub id: Uuid,
    pub org_id: Uuid,
    /// Human-friendly label, e.g. "acme/api main branch".
    pub name: String,
    /// Exact `iss` claim, e.g. `https://token.actions.githubusercontent.com`.
    pub issuer: String,
    pub subject: SubjectPattern,
    /// Required `aud` claim. A token minted for a different audience is a
    /// token minted for a different service, and must not work here.
    pub audience: String,
    pub scopes: Vec<Scope>,
    pub ttl_seconds: i64,
    pub created_at: DateTime<Utc>,
    pub created_by: Uuid,
    pub last_used_at: Option<DateTime<Utc>>,
}

/// Clamp a requested lifetime into what an exchange may grant.
pub fn clamp_ttl(requested: Option<i64>) -> i64 {
    requested
        .filter(|seconds| *seconds > 0)
        .unwrap_or(DEFAULT_EXCHANGE_TTL_SECONDS)
        .min(MAX_EXCHANGE_TTL_SECONDS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_exact_subject_matches_only_itself() {
        let pattern = SubjectPattern::parse("repo:acme/api:ref:refs/heads/main").unwrap();
        assert!(pattern.matches("repo:acme/api:ref:refs/heads/main"));
        assert!(!pattern.matches("repo:acme/api:ref:refs/heads/dev"));
        assert!(!pattern.matches("repo:acme/api:pull_request"));
    }

    #[test]
    fn a_wildcard_matches_only_at_a_segment_boundary() {
        let pattern = SubjectPattern::parse("repo:acme/api:*").unwrap();
        assert!(pattern.matches("repo:acme/api:ref:refs/heads/main"));
        assert!(pattern.matches("repo:acme/api:environment:prod"));

        // The whole reason the wildcard is anchored: a different repository
        // whose name merely starts the same way must not be admitted.
        assert!(!pattern.matches("repo:acme/api-staging:ref:refs/heads/main"));
        assert!(!pattern.matches("repo:acme/apifoo:ref:refs/heads/main"));
        assert!(!pattern.matches("repo:evil/api:ref:refs/heads/main"));
    }

    #[test]
    fn kubernetes_service_account_subjects_match_by_namespace_and_name() {
        let exact = SubjectPattern::parse("system:serviceaccount:smiet:enveil-sync").unwrap();
        assert!(exact.matches("system:serviceaccount:smiet:enveil-sync"));
        assert!(!exact.matches("system:serviceaccount:smiet:default"));
        assert!(!exact.matches("system:serviceaccount:smiet-staging:enveil-sync"));

        let namespace = SubjectPattern::parse("system:serviceaccount:smiet:*").unwrap();
        assert!(namespace.matches("system:serviceaccount:smiet:enveil-sync"));
        assert!(!namespace.matches("system:serviceaccount:smiet-staging:enveil-sync"));
        assert!(SubjectPattern::parse("system:serviceaccount:smiet*").is_err());
    }

    #[test]
    fn an_unanchored_wildcard_is_refused() {
        // This is the pattern someone reaches for first, and it is the one
        // that quietly admits `repo:acme/api-staging`.
        let err = SubjectPattern::parse("repo:acme/api*").unwrap_err();
        assert!(matches!(err, Error::Validation(_)));
    }

    #[test]
    fn a_wildcard_with_no_prefix_is_refused() {
        for pattern in ["*", ":*"] {
            assert!(
                SubjectPattern::parse(pattern).is_err(),
                "{pattern} accepts every subject the issuer can mint"
            );
        }
    }

    #[test]
    fn a_wildcard_that_names_only_the_kind_of_subject_is_refused() {
        for pattern in [
            "repo:*",
            "repo::*",
            "project_path:*",
            "organization:*",
            "system:*",
            "system:serviceaccount:*",
        ] {
            let err = SubjectPattern::parse(pattern).unwrap_err();
            assert!(
                err.to_string().contains("kind of subject"),
                "{pattern}: {err}"
            );
        }
        // One owner past the kind is a deliberate decision, and stays allowed.
        for pattern in [
            "repo:acme/api:*",
            "project_path:acme/api:*",
            "organization:acme:*",
            "system:serviceaccount:smiet:*",
            // Exact subjects are never broad.
            "repo:acme/api:ref:refs/heads/main",
        ] {
            assert!(SubjectPattern::parse(pattern).is_ok(), "{pattern}");
        }
        // Another provider's first segment may well be the owner.
        assert!(SubjectPattern::parse("acme:*").is_ok());
    }

    #[test]
    fn a_wildcard_in_the_middle_is_refused() {
        // Looks specific, matches every repository on the provider.
        assert!(SubjectPattern::parse("repo:*:ref:refs/heads/main").is_err());
        assert!(SubjectPattern::parse("repo:acme/*:*").is_err());
    }

    #[test]
    fn empty_and_oversized_patterns_are_refused() {
        assert!(SubjectPattern::parse("").is_err());
        assert!(SubjectPattern::parse("   ").is_err());
        assert!(SubjectPattern::parse(&"a".repeat(513)).is_err());
    }

    #[test]
    fn lifetimes_are_clamped_to_the_ceiling() {
        assert_eq!(clamp_ttl(None), DEFAULT_EXCHANGE_TTL_SECONDS);
        assert_eq!(clamp_ttl(Some(300)), 300);
        assert_eq!(clamp_ttl(Some(0)), DEFAULT_EXCHANGE_TTL_SECONDS);
        assert_eq!(clamp_ttl(Some(-1)), DEFAULT_EXCHANGE_TTL_SECONDS);
        // A federated credential outliving the run that asked for it is the
        // thing this whole exchange exists to avoid.
        assert_eq!(clamp_ttl(Some(86_400)), MAX_EXCHANGE_TTL_SECONDS);
    }
}
