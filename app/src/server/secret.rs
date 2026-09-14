//! Secret store: the only place plaintext exists.
//!
//! Two rules hold this module together.
//!
//! Reads audit themselves. Every function that decrypts also writes the audit
//! row, in the same call, so a new endpoint cannot return a secret without
//! recording who saw it. Leaving that to handlers is how a trail develops gaps
//! exactly where it matters.
//!
//! Writes append. A new value archives the one it replaces into
//! `secret_versions` and advances the version counter, so a rotation that broke
//! production can be read back and the audit row has a specific version to name.
//!
//! Reads also meter themselves, for the same reason they audit themselves: the
//! budget that stops a runaway agent belongs next to the decrypt, not in each
//! front end that might forget it.

use std::collections::BTreeMap;

use oxconf_core::audit::AuditAction;
use oxconf_core::identity::Principal;
use oxconf_core::secret::validate_key;
use uuid::Uuid;

use crate::models::AppError;
use crate::models::org::Role;
use crate::server::audit::{self, Record};
use crate::server::db::Database;
use crate::server::envelope::{decrypt_value, encrypt_value};
use crate::server::org_context::OrgContext;
use crate::server::{machine_identity, project};

/// Charge a machine identity's read budget before anything is disclosed, and
/// record the refusal if it is over.
///
/// A person's credential is not metered here: a human clicking Reveal is
/// bounded by being a human, and the organization role already governs what
/// they may reach.
/// `refusal` is the audit row to write if the budget is blown; it carries the
/// actor, so there is no separate principal argument to get out of step with it.
async fn meter(db: &Database, secrets: i32, refusal: Record<'_>) -> Result<(), AppError> {
    let Principal::Machine(identity_id) = refusal.actor else {
        return Ok(());
    };

    match machine_identity::consume_read_budget(db, identity_id, secrets).await {
        Ok(()) => Ok(()),
        Err(error) => {
            // Recorded, not just refused: an operator learns a runaway agent
            // happened from the trail, and a refusal that left no trace would
            // be the one nobody notices.
            audit::record(db, refusal).await;
            Err(error)
        }
    }
}

/// Metadata for one secret plus which environments currently hold a value.
/// Never carries the value itself — this is what a list view renders.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SecretSummary {
    pub id: Uuid,
    pub key: String,
    pub note: Option<String>,
    /// Environment ids that have a value, so the UI can show which cells are
    /// filled without decrypting anything.
    pub set_in: Vec<Uuid>,
}

/// Create or replace a secret's value in one environment.
///
/// Returns the new version number.
#[allow(clippy::too_many_arguments)]
pub async fn set(
    db: &Database,
    ctx: &OrgContext,
    actor: Principal,
    project_id: Uuid,
    environment_id: Uuid,
    key: &str,
    plaintext: &str,
    master: &[u8; 32],
    source_ip: Option<&str>,
) -> Result<i32, AppError> {
    ctx.require_role(Role::Member)?;
    let key = validate_key(key).map_err(|e| AppError::Validation(e.to_string()))?;

    // Resolves through the org filter, so an id from another tenant stops here.
    let dek = project::data_key(db, ctx, project_id, master).await?;
    let ciphertext = encrypt_value(plaintext, &dek)?;

    let mut tx = db.pool.begin().await?;

    // The environment must belong to this project, or a caller could write a
    // value into an environment of a project they do not hold.
    let environment_ok: Option<Uuid> = sqlx::query_scalar!(
        "SELECT id FROM environments WHERE id = $1 AND project_id = $2",
        environment_id,
        project_id
    )
    .fetch_optional(&mut *tx)
    .await?;
    if environment_ok.is_none() {
        return Err(AppError::NotFound);
    }

    let secret_id: Uuid = sqlx::query_scalar!(
        r#"INSERT INTO secrets (project_id, key) VALUES ($1, $2)
           ON CONFLICT (project_id, key) DO UPDATE SET updated_at = NOW()
           RETURNING id"#,
        project_id,
        key
    )
    .fetch_one(&mut *tx)
    .await?;

    // Lock the current row so two concurrent writers cannot both read version
    // N and both write N+1.
    let current = sqlx::query!(
        r#"SELECT ciphertext, version, updated_by_kind, updated_by
           FROM secret_values WHERE secret_id = $1 AND environment_id = $2 FOR UPDATE"#,
        secret_id,
        environment_id
    )
    .fetch_optional(&mut *tx)
    .await?;

    let (version, action) = match current {
        Some(previous) => {
            // Archive before overwriting: the old ciphertext is the rollback.
            sqlx::query!(
                r#"INSERT INTO secret_versions
                     (secret_id, environment_id, ciphertext, version, created_by_kind, created_by)
                   VALUES ($1, $2, $3, $4, $5, $6)
                   ON CONFLICT (secret_id, environment_id, version) DO NOTHING"#,
                secret_id,
                environment_id,
                previous.ciphertext,
                previous.version,
                previous.updated_by_kind,
                previous.updated_by,
            )
            .execute(&mut *tx)
            .await?;
            (previous.version + 1, AuditAction::SecretUpdated)
        }
        None => (1, AuditAction::SecretCreated),
    };

    sqlx::query!(
        r#"INSERT INTO secret_values
             (secret_id, environment_id, ciphertext, version, updated_by_kind, updated_by)
           VALUES ($1, $2, $3, $4, $5, $6)
           ON CONFLICT (secret_id, environment_id) DO UPDATE
             SET ciphertext = EXCLUDED.ciphertext,
                 version = EXCLUDED.version,
                 updated_at = NOW(),
                 updated_by_kind = EXCLUDED.updated_by_kind,
                 updated_by = EXCLUDED.updated_by"#,
        secret_id,
        environment_id,
        ciphertext,
        version,
        actor.kind_str(),
        actor.id(),
    )
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    audit::record(
        db,
        Record {
            org_id: ctx.org_id(),
            actor,
            action,
            project_id: Some(project_id),
            environment_id: Some(environment_id),
            secret_key: Some(&key),
            source_ip,
        },
    )
    .await;

    Ok(version)
}

/// Read one secret value. Records a `SecretRead` before returning.
#[allow(clippy::too_many_arguments)]
pub async fn get(
    db: &Database,
    ctx: &OrgContext,
    actor: Principal,
    project_id: Uuid,
    environment_id: Uuid,
    key: &str,
    master: &[u8; 32],
    source_ip: Option<&str>,
) -> Result<String, AppError> {
    let dek = project::data_key(db, ctx, project_id, master).await?;

    let ciphertext: String = sqlx::query_scalar!(
        r#"SELECT v.ciphertext
           FROM secret_values v
           JOIN secrets s ON s.id = v.secret_id
           WHERE s.project_id = $1 AND s.key = $2 AND v.environment_id = $3"#,
        project_id,
        key,
        environment_id
    )
    .fetch_optional(&db.pool)
    .await?
    .ok_or(AppError::NotFound)?;

    meter(
        db,
        1,
        Record {
            org_id: ctx.org_id(),
            actor,
            action: AuditAction::IdentityThrottled,
            project_id: Some(project_id),
            environment_id: Some(environment_id),
            secret_key: Some(key),
            source_ip,
        },
    )
    .await?;

    let plaintext = decrypt_value(&ciphertext, &dek)?;

    audit::record(
        db,
        Record {
            org_id: ctx.org_id(),
            actor,
            action: AuditAction::SecretRead,
            project_id: Some(project_id),
            environment_id: Some(environment_id),
            secret_key: Some(key),
            source_ip,
        },
    )
    .await;

    Ok(plaintext)
}

/// Every secret in one environment, decrypted — a CLI pull or an agent fetching
/// a `.env`.
///
/// Recorded as a single `EnvironmentExported` rather than one read per key, so
/// one bulk export is not indistinguishable from a hundred individual reads in
/// the trail.
pub async fn export(
    db: &Database,
    ctx: &OrgContext,
    actor: Principal,
    project_id: Uuid,
    environment_id: Uuid,
    master: &[u8; 32],
    source_ip: Option<&str>,
) -> Result<BTreeMap<String, String>, AppError> {
    let dek = project::data_key(db, ctx, project_id, master).await?;

    let rows = sqlx::query!(
        r#"SELECT s.key, v.ciphertext
           FROM secret_values v
           JOIN secrets s ON s.id = v.secret_id
           WHERE s.project_id = $1 AND v.environment_id = $2
           ORDER BY s.key"#,
        project_id,
        environment_id
    )
    .fetch_all(&db.pool)
    .await?;

    meter(
        db,
        // An export discloses as many secrets as it carries; charging it one
        // unit would make the cheapest way to drain a project the one the
        // budget barely notices.
        rows.len().try_into().unwrap_or(i32::MAX),
        Record {
            org_id: ctx.org_id(),
            actor,
            action: AuditAction::IdentityThrottled,
            project_id: Some(project_id),
            environment_id: Some(environment_id),
            secret_key: None,
            source_ip,
        },
    )
    .await?;

    let mut out = BTreeMap::new();
    for row in rows {
        out.insert(row.key, decrypt_value(&row.ciphertext, &dek)?);
    }

    audit::record(
        db,
        Record {
            org_id: ctx.org_id(),
            actor,
            action: AuditAction::EnvironmentExported,
            project_id: Some(project_id),
            environment_id: Some(environment_id),
            secret_key: None,
            source_ip,
        },
    )
    .await;

    Ok(out)
}

/// Secret metadata for a project. Decrypts nothing, so it is not an audited
/// read: listing key names discloses no secret material.
pub async fn list(
    db: &Database,
    ctx: &OrgContext,
    project_id: Uuid,
) -> Result<Vec<SecretSummary>, AppError> {
    // Confirms the project is the caller's before listing anything.
    project::get(db, ctx, project_id).await?;

    let rows = sqlx::query!(
        r#"SELECT s.id, s.key, s.note,
                  COALESCE(ARRAY_AGG(v.environment_id) FILTER (WHERE v.environment_id IS NOT NULL), '{}')
                    AS "set_in!: Vec<Uuid>"
           FROM secrets s
           LEFT JOIN secret_values v ON v.secret_id = s.id
           WHERE s.project_id = $1
           GROUP BY s.id, s.key, s.note
           ORDER BY s.key"#,
        project_id
    )
    .fetch_all(&db.pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|row| SecretSummary {
            id: row.id,
            key: row.key,
            note: row.note,
            set_in: row.set_in,
        })
        .collect())
}

/// Delete a secret and every value it held, across all environments.
pub async fn delete(
    db: &Database,
    ctx: &OrgContext,
    actor: Principal,
    project_id: Uuid,
    key: &str,
    source_ip: Option<&str>,
) -> Result<(), AppError> {
    ctx.require_role(Role::Member)?;
    project::get(db, ctx, project_id).await?;

    let deleted = sqlx::query!(
        "DELETE FROM secrets WHERE project_id = $1 AND key = $2",
        project_id,
        key
    )
    .execute(&db.pool)
    .await?
    .rows_affected();

    if deleted == 0 {
        return Err(AppError::NotFound);
    }

    audit::record(
        db,
        Record {
            org_id: ctx.org_id(),
            actor,
            action: AuditAction::SecretDeleted,
            project_id: Some(project_id),
            environment_id: None,
            secret_key: Some(key),
            source_ip,
        },
    )
    .await;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::org;
    use crate::server::test_support::seed_user;
    use oxconf_core::audit::AuditAction;
    use sqlx::PgPool;

    /// A project, its environments, and a context that may reach them.
    async fn fixture(db: &Database, master: &[u8; 32]) -> (OrgContext, Uuid, Uuid) {
        let user = seed_user(db, "owner").await;
        let org = org::create_personal(db, user, "owner@example.test")
            .await
            .unwrap();
        let ctx = OrgContext::resolve(db, user, org.id).await.unwrap();
        let project = project::create(db, &ctx, "Acme API", None, master)
            .await
            .unwrap();
        let envs = project::environments(db, &ctx, project.id).await.unwrap();
        let dev = envs.iter().find(|e| e.slug == "dev").unwrap().id;
        (ctx, project.id, dev)
    }

    #[sqlx::test]
    async fn a_secret_round_trips_through_the_store(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (ctx, project, dev) = fixture(&db, &master).await;
        let actor = Principal::User(ctx.user_id());

        let version = set(
            &db,
            &ctx,
            actor,
            project,
            dev,
            "DATABASE_URL",
            "postgres://user:pw@host/db",
            &master,
            None,
        )
        .await
        .unwrap();
        assert_eq!(version, 1);

        let value = get(
            &db,
            &ctx,
            actor,
            project,
            dev,
            "DATABASE_URL",
            &master,
            None,
        )
        .await
        .unwrap();
        assert_eq!(value, "postgres://user:pw@host/db");
    }

    #[sqlx::test]
    async fn the_database_never_holds_the_plaintext(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (ctx, project, dev) = fixture(&db, &master).await;

        set(
            &db,
            &ctx,
            Principal::User(ctx.user_id()),
            project,
            dev,
            "STRIPE_KEY",
            "sk_live_dont_leak_me",
            &master,
            None,
        )
        .await
        .unwrap();

        // The point of the whole envelope: a database dump is not a secret dump.
        let stored: Vec<String> = sqlx::query_scalar("SELECT ciphertext FROM secret_values")
            .fetch_all(&db.pool)
            .await
            .unwrap();
        assert_eq!(stored.len(), 1);
        assert!(!stored[0].contains("sk_live_dont_leak_me"));
    }

    #[sqlx::test]
    async fn every_read_lands_in_the_audit_trail(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (ctx, project, dev) = fixture(&db, &master).await;
        let agent = crate::server::machine_identity::create(
            &db,
            &ctx,
            "reader",
            &[oxconf_core::identity::Scope {
                project_id: project,
                environment_id: Some(dev),
                capability: oxconf_core::identity::Capability::Read,
            }],
            None,
            None,
            None,
        )
        .await
        .unwrap()
        .identity
        .id;

        set(
            &db,
            &ctx,
            Principal::User(ctx.user_id()),
            project,
            dev,
            "API_TOKEN",
            "value",
            &master,
            None,
        )
        .await
        .unwrap();

        // Read as a machine: the trail must distinguish it from its creator.
        get(
            &db,
            &ctx,
            Principal::Machine(agent),
            project,
            dev,
            "API_TOKEN",
            &master,
            Some("203.0.113.7"),
        )
        .await
        .unwrap();

        let events = crate::server::audit::list(&db, &ctx, 50).await.unwrap();
        let read = events
            .iter()
            .find(|e| e.action == AuditAction::SecretRead)
            .expect("the read was not recorded");
        assert_eq!(read.actor, Principal::Machine(agent));
        assert_eq!(read.secret_key.as_deref(), Some("API_TOKEN"));
        assert_eq!(read.source_ip.as_deref(), Some("203.0.113.7"));

        let readers = crate::server::audit::readers_of(&db, &ctx, project, "API_TOKEN", 50)
            .await
            .unwrap();
        assert_eq!(readers.len(), 1);
    }

    #[sqlx::test]
    async fn rewriting_a_value_archives_the_one_it_replaced(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (ctx, project, dev) = fixture(&db, &master).await;
        let actor = Principal::User(ctx.user_id());

        assert_eq!(
            set(&db, &ctx, actor, project, dev, "K", "first", &master, None)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            set(&db, &ctx, actor, project, dev, "K", "second", &master, None)
                .await
                .unwrap(),
            2
        );

        assert_eq!(
            get(&db, &ctx, actor, project, dev, "K", &master, None)
                .await
                .unwrap(),
            "second"
        );

        // The superseded value is still readable — that is what makes a bad
        // rotation recoverable.
        let dek = project::data_key(&db, &ctx, project, &master)
            .await
            .unwrap();
        let archived: String =
            sqlx::query_scalar("SELECT ciphertext FROM secret_versions WHERE version = 1")
                .fetch_one(&db.pool)
                .await
                .unwrap();
        assert_eq!(decrypt_value(&archived, &dek).unwrap(), "first");
    }

    #[sqlx::test]
    async fn another_organization_cannot_reach_the_project(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (_owner_ctx, project, dev) = fixture(&db, &master).await;

        let outsider = seed_user(&db, "outsider").await;
        let other_org = org::create_personal(&db, outsider, "outsider@example.test")
            .await
            .unwrap();
        let other_ctx = OrgContext::resolve(&db, outsider, other_org.id)
            .await
            .unwrap();

        // Holding a valid project id from another tenant must not be enough.
        assert!(matches!(
            project::get(&db, &other_ctx, project).await,
            Err(AppError::NotFound)
        ));
        assert!(matches!(
            get(
                &db,
                &other_ctx,
                Principal::User(outsider),
                project,
                dev,
                "ANY",
                &master,
                None
            )
            .await,
            Err(AppError::NotFound)
        ));
    }

    #[sqlx::test]
    async fn exporting_an_environment_records_one_event_not_one_per_key(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (ctx, project, dev) = fixture(&db, &master).await;
        let actor = Principal::User(ctx.user_id());

        for (key, value) in [("A", "1"), ("B", "2"), ("C", "3")] {
            set(&db, &ctx, actor, project, dev, key, value, &master, None)
                .await
                .unwrap();
        }

        let exported = export(&db, &ctx, actor, project, dev, &master, None)
            .await
            .unwrap();
        assert_eq!(exported.len(), 3);
        assert_eq!(exported.get("B").map(String::as_str), Some("2"));

        let events = crate::server::audit::list(&db, &ctx, 50).await.unwrap();
        let exports = events
            .iter()
            .filter(|e| e.action == AuditAction::EnvironmentExported)
            .count();
        assert_eq!(exports, 1, "a bulk export is one event, not one per key");
        assert_eq!(
            events
                .iter()
                .filter(|e| e.action == AuditAction::SecretRead)
                .count(),
            0
        );
    }

    #[sqlx::test]
    async fn values_are_per_environment(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (ctx, project, dev) = fixture(&db, &master).await;
        let actor = Principal::User(ctx.user_id());
        let prod = project::environment_by_slug(&db, &ctx, project, "prod")
            .await
            .unwrap()
            .id;

        set(
            &db, &ctx, actor, project, dev, "URL", "dev-url", &master, None,
        )
        .await
        .unwrap();
        set(
            &db, &ctx, actor, project, prod, "URL", "prod-url", &master, None,
        )
        .await
        .unwrap();

        assert_eq!(
            get(&db, &ctx, actor, project, dev, "URL", &master, None)
                .await
                .unwrap(),
            "dev-url"
        );
        assert_eq!(
            get(&db, &ctx, actor, project, prod, "URL", &master, None)
                .await
                .unwrap(),
            "prod-url"
        );

        // One key, two values: the list view shows it set in both.
        let summaries = list(&db, &ctx, project).await.unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].set_in.len(), 2);
    }

    #[sqlx::test]
    async fn an_invalid_key_is_refused_before_anything_is_written(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (ctx, project, dev) = fixture(&db, &master).await;

        let err = set(
            &db,
            &ctx,
            Principal::User(ctx.user_id()),
            project,
            dev,
            "HAS SPACE",
            "value",
            &master,
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AppError::Validation(_)));

        assert!(list(&db, &ctx, project).await.unwrap().is_empty());
    }

    #[sqlx::test]
    async fn a_deleted_secret_takes_its_values_but_not_its_audit_trail(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (ctx, project, dev) = fixture(&db, &master).await;
        let actor = Principal::User(ctx.user_id());

        set(
            &db, &ctx, actor, project, dev, "GONE", "value", &master, None,
        )
        .await
        .unwrap();
        delete(&db, &ctx, actor, project, "GONE", None)
            .await
            .unwrap();

        assert!(matches!(
            get(&db, &ctx, actor, project, dev, "GONE", &master, None).await,
            Err(AppError::NotFound)
        ));

        // The trail is evidence: deleting the secret must not erase who read it.
        let events = crate::server::audit::list(&db, &ctx, 50).await.unwrap();
        assert!(
            events
                .iter()
                .any(|e| e.secret_key.as_deref() == Some("GONE"))
        );
    }
}
