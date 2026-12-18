//! Proxy approvals: a person decides before the proxy injects a secret for an
//! agent.
//!
//! Opt-in per secret. Only machine identities are asked: a person using their
//! own login is the one who would approve. A grant covers one identity using
//! one secret in one environment at one host.
//!
//! The agent is refused at once rather than held open: it relays the message,
//! a person decides on the approvals page, and the agent retries. Either way it
//! never sees the value.

use enveil_core::audit::AuditAction;
use enveil_core::identity::Principal;
use uuid::Uuid;

use crate::models::AppError;
use crate::models::org::Role;
use crate::server::audit::{self, Record};
use crate::server::db::Database;
use crate::server::org_context::OrgContext;
use crate::server::{project, secret};

type Ts = chrono::DateTime<chrono::Utc>;

/// A waiting request or a live grant, as the approvals page lists it.
#[derive(Debug, Clone)]
pub struct Grant {
    pub id: Uuid,
    pub project_name: String,
    pub environment_name: String,
    pub secret_key: String,
    pub identity_name: String,
    pub host: String,
    /// `pending` or `approved`; the list holds nothing else.
    pub status: String,
    pub requested_at: Ts,
    pub last_requested_at: Ts,
    /// On an approved grant, when it runs out. `None` means until revoked.
    pub expires_at: Option<Ts>,
    /// Whether the caller may decide or revoke it. The store checks again.
    pub can_decide: bool,
}

/// Let an agent's use of a secret through, or record that it waits for a
/// person and refuse it.
///
/// Called by [`secret::proxy_rules`] only for a secret that needs approval and
/// only for a machine identity, before anything is metered or decrypted. A
/// retry while the request waits bumps it rather than adding another, and is
/// not audited again.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn require(
    db: &Database,
    ctx: &OrgContext,
    identity_id: Uuid,
    project_id: Uuid,
    environment_id: Uuid,
    secret_id: Uuid,
    key: &str,
    host: &str,
    source_ip: Option<&str>,
) -> Result<(), AppError> {
    let approved = sqlx::query_scalar!(
        r#"SELECT EXISTS (
               SELECT 1 FROM proxy_grants
               WHERE secret_id = $1 AND environment_id = $2 AND identity_id = $3
                 AND host = $4 AND status = 'approved'
                 AND (expires_at IS NULL OR expires_at > NOW())
           ) AS "approved!""#,
        secret_id,
        environment_id,
        identity_id,
        host
    )
    .fetch_one(&db.pool)
    .await?;
    if approved {
        return Ok(());
    }

    // `xmax = 0` only on a freshly inserted row: tells a new request from a
    // retry in the same statement, so two concurrent first requests cannot
    // both be audited as new.
    let row = sqlx::query!(
        r#"INSERT INTO proxy_grants
               (org_id, project_id, secret_id, environment_id, identity_id, host, status)
           VALUES ($1, $2, $3, $4, $5, $6, 'pending')
           ON CONFLICT (secret_id, environment_id, identity_id, host) WHERE status = 'pending'
           DO UPDATE SET last_requested_at = NOW()
           RETURNING id, (xmax = 0) AS "created!""#,
        ctx.org_id(),
        project_id,
        secret_id,
        environment_id,
        identity_id,
        host
    )
    .fetch_one(&db.pool)
    .await?;

    if row.created {
        audit::record(
            db,
            Record {
                org_id: ctx.org_id(),
                actor: Principal::Machine(identity_id),
                action: AuditAction::ProxyApprovalRequested,
                project_id: Some(project_id),
                environment_id: Some(environment_id),
                secret_key: Some(key),
                secret_version: None,
                source_ip,
            },
        )
        .await;
    }

    Err(AppError::ApprovalPending {
        id: row.id.to_string(),
        key: key.to_string(),
        host: host.to_string(),
    })
}

/// Waiting requests and live grants in the organization, waiting first.
pub async fn list(db: &Database, ctx: &OrgContext) -> Result<Vec<Grant>, AppError> {
    let rows = sqlx::query!(
        r#"SELECT g.id, p.name AS project_name, e.name AS environment_name,
                  e.protected, s.key AS secret_key, i.name AS identity_name, g.host,
                  g.status, g.requested_at AS "requested_at: Ts",
                  g.last_requested_at AS "last_requested_at: Ts",
                  g.expires_at AS "expires_at: Ts"
           FROM proxy_grants g
           JOIN projects p ON p.id = g.project_id
           JOIN environments e ON e.id = g.environment_id
           JOIN secrets s ON s.id = g.secret_id
           JOIN machine_identities i ON i.id = g.identity_id
           WHERE g.org_id = $1
             AND (g.status = 'pending'
                  OR (g.status = 'approved' AND (g.expires_at IS NULL OR g.expires_at > NOW())))
           ORDER BY g.status DESC, g.last_requested_at DESC"#,
        ctx.org_id()
    )
    .fetch_all(&db.pool)
    .await?;

    // The same bar `decide` applies: a member may not decide for a protected
    // environment whose values they cannot read.
    let role = ctx.role();
    Ok(rows
        .into_iter()
        .map(|row| Grant {
            id: row.id,
            project_name: row.project_name,
            environment_name: row.environment_name,
            secret_key: row.secret_key,
            identity_name: row.identity_name,
            host: row.host,
            status: row.status,
            requested_at: row.requested_at,
            last_requested_at: row.last_requested_at,
            expires_at: row.expires_at,
            can_decide: !row.protected || role.at_least(Role::Admin),
        })
        .collect())
}

/// Let the agent use the secret at that host, for `valid_for` or until revoked.
pub async fn approve(
    db: &Database,
    ctx: &OrgContext,
    actor: Principal,
    id: Uuid,
    valid_for: Option<chrono::Duration>,
    source_ip: Option<&str>,
) -> Result<(), AppError> {
    let expires_at = valid_for.map(|d| chrono::Utc::now() + d);
    decide(
        db,
        ctx,
        actor,
        id,
        "pending",
        "approved",
        expires_at,
        AuditAction::ProxyApprovalGranted,
        source_ip,
    )
    .await
}

/// Refuse the request. The agent's next attempt asks again.
pub async fn deny(
    db: &Database,
    ctx: &OrgContext,
    actor: Principal,
    id: Uuid,
    source_ip: Option<&str>,
) -> Result<(), AppError> {
    decide(
        db,
        ctx,
        actor,
        id,
        "pending",
        "denied",
        None,
        AuditAction::ProxyApprovalDenied,
        source_ip,
    )
    .await
}

/// Withdraw an approved grant before it runs out.
pub async fn revoke(
    db: &Database,
    ctx: &OrgContext,
    actor: Principal,
    id: Uuid,
    source_ip: Option<&str>,
) -> Result<(), AppError> {
    decide(
        db,
        ctx,
        actor,
        id,
        "approved",
        "revoked",
        None,
        AuditAction::ProxyGrantRevoked,
        source_ip,
    )
    .await
}

/// Move a grant from `from` to `to`, if the caller may.
///
/// People only: an agent that could approve could approve itself. Otherwise
/// the bar is changing the secret's proxy settings, narrowed to the grant's
/// environment, so a member cannot let an agent use a protected value they
/// could not read themselves.
#[allow(clippy::too_many_arguments)]
async fn decide(
    db: &Database,
    ctx: &OrgContext,
    actor: Principal,
    id: Uuid,
    from: &str,
    to: &str,
    expires_at: Option<Ts>,
    action: AuditAction,
    source_ip: Option<&str>,
) -> Result<(), AppError> {
    if actor.is_machine() {
        return Err(AppError::Forbidden(
            "Machine identities cannot decide proxy approvals. A person has to.".to_string(),
        ));
    }
    ctx.require_role(Role::Member)?;
    let grant = sqlx::query!(
        r#"SELECT g.project_id, g.environment_id, g.status, s.key
           FROM proxy_grants g JOIN secrets s ON s.id = g.secret_id
           WHERE g.id = $1 AND g.org_id = $2"#,
        id,
        ctx.org_id()
    )
    .fetch_optional(&db.pool)
    .await?
    .ok_or(AppError::NotFound)?;
    project::get(db, ctx, grant.project_id).await?;
    secret::require_unprotected(db, ctx, actor, grant.project_id, Some(grant.environment_id))
        .await?;

    let updated = sqlx::query!(
        r#"UPDATE proxy_grants
           SET status = $1, decided_at = NOW(), decided_by = $2, expires_at = $3
           WHERE id = $4 AND status = $5"#,
        to,
        actor.id(),
        expires_at as Option<Ts>,
        id,
        from
    )
    .execute(&db.pool)
    .await?
    .rows_affected();
    if updated == 0 {
        return Err(AppError::Validation(format!(
            "This request is {}, not {from}.",
            grant.status
        )));
    }

    audit::record(
        db,
        Record {
            org_id: ctx.org_id(),
            actor,
            action,
            project_id: Some(grant.project_id),
            environment_id: Some(grant.environment_id),
            secret_key: Some(&grant.key),
            secret_version: None,
            source_ip,
        },
    )
    .await;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::machine_identity;
    use crate::server::org;
    use crate::server::test_support::{TEST_MASTER_KEY, seed_user};
    use enveil_core::identity::{Capability, Scope};
    use enveil_proxy::relay::Metadata;
    use sqlx::PgPool;

    const HOST: &str = "api.example.test";

    /// An owner and a member of one team, a secret proxied to [`HOST`] in dev
    /// and prod, and an agent allowed to use it through the proxy in both.
    struct Fixture {
        owner: OrgContext,
        member: OrgContext,
        project: Uuid,
        dev: Uuid,
        prod: Uuid,
        agent: Uuid,
    }

    async fn fixture(db: &Database, approval: bool) -> Fixture {
        let owner = seed_user(db, "owner").await;
        let member = seed_user(db, "member").await;
        let team = org::create(db, owner, "Acme").await.unwrap();
        org::add_member(db, team.id, member, Role::Member)
            .await
            .unwrap();
        let owner = OrgContext::resolve(db, owner, team.id).await.unwrap();
        let member = OrgContext::resolve(db, member, team.id).await.unwrap();
        let project = project::create(db, &owner, "Acme API", None, &TEST_MASTER_KEY)
            .await
            .unwrap();
        let envs = project::environments(db, &owner, project.id).await.unwrap();
        let dev = envs.iter().find(|e| e.slug == "dev").unwrap().id;
        let prod = envs.iter().find(|e| e.slug == "prod").unwrap().id;
        let person = Principal::User(owner.user_id());
        for environment in [dev, prod] {
            secret::set(
                db,
                &owner,
                person,
                project.id,
                environment,
                "API_TOKEN",
                "sk_live",
                &TEST_MASTER_KEY,
                None,
            )
            .await
            .unwrap();
        }
        secret::set_proxy_hosts(
            db,
            &owner,
            person,
            project.id,
            "API_TOKEN",
            &[HOST.into()],
            None,
        )
        .await
        .unwrap();
        secret::set_proxy_approval(db, &owner, person, project.id, "API_TOKEN", approval, None)
            .await
            .unwrap();
        let agent = machine_identity::create(
            db,
            &owner,
            "agent",
            &[Scope {
                project_id: project.id,
                environment_id: None,
                capability: Capability::Proxy,
            }],
            None,
            None,
            None,
        )
        .await
        .unwrap()
        .identity
        .id;
        Fixture {
            owner,
            member,
            project: project.id,
            dev,
            prod,
            agent,
        }
    }

    /// Run a request using the secret's placeholder through `proxy_rules`.
    async fn proxy(
        db: &Database,
        f: &Fixture,
        actor: Principal,
        environment: Uuid,
    ) -> Result<Vec<enveil_proxy::Rule>, AppError> {
        let nonce = enveil_proxy::relay::nonce();
        let meta = Metadata {
            host: HOST.into(),
            method: "GET".into(),
            target: "/".into(),
            headers: vec![(
                "authorization".into(),
                enveil_proxy::relay::placeholder("API_TOKEN", &nonce).into_bytes(),
            )],
            nonce,
            keys: None,
        };
        let request = meta.request().unwrap();
        secret::proxy_rules(
            db,
            &f.owner,
            actor,
            f.project,
            environment,
            &TEST_MASTER_KEY,
            &meta,
            &request,
            None,
        )
        .await
        .map(|(rules, _)| rules)
    }

    fn pending_id(result: Result<Vec<enveil_proxy::Rule>, AppError>) -> Uuid {
        match result {
            Err(AppError::ApprovalPending { id, key, host }) => {
                assert_eq!((key.as_str(), host.as_str()), ("API_TOKEN", HOST));
                id.parse().unwrap()
            }
            Err(other) => panic!("expected a pending approval, got {other:?}"),
            Ok(_) => panic!("expected a pending approval, got the value"),
        }
    }

    async fn count(db: &Database, sql: &str) -> i64 {
        sqlx::query_scalar(sql).fetch_one(&db.pool).await.unwrap()
    }

    #[sqlx::test]
    async fn without_the_flag_an_agent_is_not_asked(pool: PgPool) {
        let db = Database::from_pool(pool);
        let f = fixture(&db, false).await;
        let rules = proxy(&db, &f, Principal::Machine(f.agent), f.dev)
            .await
            .unwrap();
        assert_eq!(rules[0].value, "sk_live");
        assert_eq!(count(&db, "SELECT COUNT(*) FROM proxy_grants").await, 0);
    }

    #[sqlx::test]
    async fn an_agent_waits_without_anything_disclosed_until_a_person_approves(pool: PgPool) {
        let db = Database::from_pool(pool);
        let f = fixture(&db, true).await;
        let agent = Principal::Machine(f.agent);

        let first = pending_id(proxy(&db, &f, agent, f.dev).await);
        // A retry bumps the same request rather than adding one.
        assert_eq!(pending_id(proxy(&db, &f, agent, f.dev).await), first);
        assert_eq!(count(&db, "SELECT COUNT(*) FROM proxy_grants").await, 1);
        assert_eq!(
            count(
                &db,
                "SELECT COUNT(*) FROM audit_events WHERE action = 'proxy_approval_requested'"
            )
            .await,
            1
        );
        assert_eq!(
            count(
                &db,
                "SELECT COUNT(*) FROM audit_events WHERE action = 'secret_proxied'"
            )
            .await,
            0
        );
        let metered = || async {
            sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM rate_limits WHERE key LIKE '%' || $1 || '%'",
            )
            .bind(f.agent.to_string())
            .fetch_one(&db.pool)
            .await
            .unwrap()
        };
        assert_eq!(metered().await, 0, "nothing is charged to the read budget");

        let person = Principal::User(f.owner.user_id());
        approve(
            &db,
            &f.owner,
            person,
            first,
            Some(chrono::Duration::hours(1)),
            None,
        )
        .await
        .unwrap();
        let rules = proxy(&db, &f, agent, f.dev).await.unwrap();
        assert_eq!(rules[0].value, "sk_live");
        assert!(metered().await > 0);
        assert_eq!(
            count(
                &db,
                "SELECT COUNT(*) FROM audit_events WHERE action = 'secret_proxied'"
            )
            .await,
            1
        );
        // The grant is for that environment only.
        pending_id(proxy(&db, &f, agent, f.prod).await);

        // Deciding twice is refused.
        assert!(matches!(
            deny(&db, &f.owner, person, first, None).await,
            Err(AppError::Validation(_))
        ));
    }

    #[sqlx::test]
    async fn an_expired_denied_or_revoked_grant_asks_again(pool: PgPool) {
        let db = Database::from_pool(pool);
        let f = fixture(&db, true).await;
        let agent = Principal::Machine(f.agent);
        let person = Principal::User(f.owner.user_id());

        let first = pending_id(proxy(&db, &f, agent, f.dev).await);
        approve(
            &db,
            &f.owner,
            person,
            first,
            Some(chrono::Duration::hours(1)),
            None,
        )
        .await
        .unwrap();
        sqlx::query("UPDATE proxy_grants SET expires_at = NOW() - INTERVAL '1 second'")
            .execute(&db.pool)
            .await
            .unwrap();
        let second = pending_id(proxy(&db, &f, agent, f.dev).await);
        assert_ne!(second, first);

        deny(&db, &f.owner, person, second, None).await.unwrap();
        let third = pending_id(proxy(&db, &f, agent, f.dev).await);
        assert_ne!(third, second);

        approve(&db, &f.owner, person, third, None, None)
            .await
            .unwrap();
        proxy(&db, &f, agent, f.dev).await.unwrap();
        revoke(&db, &f.owner, person, third, None).await.unwrap();
        assert_ne!(pending_id(proxy(&db, &f, agent, f.dev).await), third);

        let listed = list(&db, &f.owner).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].status, "pending");
    }

    #[sqlx::test]
    async fn a_person_is_never_asked(pool: PgPool) {
        let db = Database::from_pool(pool);
        let f = fixture(&db, true).await;
        let rules = proxy(&db, &f, Principal::User(f.owner.user_id()), f.dev)
            .await
            .unwrap();
        assert_eq!(rules[0].value, "sk_live");
        assert_eq!(count(&db, "SELECT COUNT(*) FROM proxy_grants").await, 0);
    }

    #[sqlx::test]
    async fn an_agent_cannot_approve_or_switch_off_approval(pool: PgPool) {
        let db = Database::from_pool(pool);
        let f = fixture(&db, true).await;
        let agent = Principal::Machine(f.agent);
        let id = pending_id(proxy(&db, &f, agent, f.dev).await);

        assert!(matches!(
            approve(&db, &f.owner, agent, id, None, None).await,
            Err(AppError::Forbidden(_))
        ));
        assert!(matches!(
            secret::set_proxy_approval(&db, &f.owner, agent, f.project, "API_TOKEN", false, None)
                .await,
            Err(AppError::Forbidden(_))
        ));
        pending_id(proxy(&db, &f, agent, f.dev).await);
    }

    #[sqlx::test]
    async fn a_member_decides_only_where_they_could_read_the_value(pool: PgPool) {
        let db = Database::from_pool(pool);
        let f = fixture(&db, true).await;
        let agent = Principal::Machine(f.agent);
        let member = Principal::User(f.member.user_id());
        let dev = pending_id(proxy(&db, &f, agent, f.dev).await);
        let prod = pending_id(proxy(&db, &f, agent, f.prod).await);

        let listed = list(&db, &f.member).await.unwrap();
        let can = |id: Uuid| listed.iter().find(|g| g.id == id).unwrap().can_decide;
        assert!(can(dev) && !can(prod));

        approve(&db, &f.member, member, dev, None, None)
            .await
            .unwrap();
        assert!(matches!(
            approve(&db, &f.member, member, prod, None, None).await,
            Err(AppError::Forbidden(_))
        ));
    }
}
