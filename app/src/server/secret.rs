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

use enveil_core::audit::AuditAction;
use enveil_core::identity::{Principal, ReadLimits};
use enveil_core::proxy::{policy_host, validate_policy, validate_slots};
use enveil_core::secret::{SecretVersion, validate_new_key};
use uuid::Uuid;

use crate::models::AppError;
use crate::models::org::Role;
use crate::server::audit::{self, LinkedFrom, Record};
use crate::server::db::Database;
use crate::server::envelope::{decrypt_value, encrypt_value};
use crate::server::org_context::OrgContext;
use crate::server::{approval, machine_identity, project};

type Ts = chrono::DateTime<chrono::Utc>;

/// How long a deleted secret stays recoverable via `undelete` before
/// maintenance purges it and its version history permanently.
pub const SOFT_DELETE_RETENTION_DAYS: i32 = 30;

/// Metadata for a soft-deleted secret value. Never carries the value itself.
#[derive(Debug, Clone)]
pub struct DeletedSecret {
    pub key: String,
    pub environment_id: Uuid,
    pub environment_slug: String,
    pub environment_name: String,
    pub protected: bool,
    pub version: i32,
    pub deleted_at: Ts,
    pub purge_at: Ts,
    pub deleted_by: Option<Principal>,
}

/// Charge the caller's read budget before anything is disclosed, and record the
/// refusal if it is over.
///
/// Machine identities are metered against their own limits; a person acting
/// through a token (see [`OrgContext::metered`]) against the defaults. A person
/// in the browser is not metered: a human clicking Reveal is bounded by being a
/// human, and the organization role already governs what they may reach.
/// `refusal` is the audit row to write if the budget is blown; it carries the
/// actor, so there is no separate principal argument to get out of step with it.
async fn meter(
    db: &Database,
    ctx: &OrgContext,
    secrets: i32,
    refusal: Record<'_>,
) -> Result<(), AppError> {
    let charged = match (refusal.actor, ctx.read_meter()) {
        (Principal::Machine(identity_id), _) => {
            machine_identity::consume_read_budget(db, identity_id, secrets).await
        }
        (Principal::User(_), Some(key)) => {
            machine_identity::consume(db, key, ReadLimits::resolve(None, None), secrets).await
        }
        (Principal::User(_), None) => return Ok(()),
    };

    match charged {
        Ok(()) => Ok(()),
        Err(error) => {
            // Recorded, not just refused: an operator learns a runaway agent
            // happened from the trail, and a refusal that left no trace would
            // be the one nobody notices.
            let actor = refusal.actor;
            audit::record(db, refusal).await;
            // And told: a row in the trail is found by whoever goes looking,
            // an email reaches the owners who did not know to look.
            if let Principal::Machine(identity_id) = actor
                && let Err(alert) = machine_identity::queue_throttle_alert(db, identity_id).await
            {
                tracing::error!(%alert, %identity_id, "could not queue the throttle alert");
            }
            Err(error)
        }
    }
}

/// Refuse a person below Admin the values of a protected environment.
///
/// With no environment, every environment of the project counts: a project-wide
/// change (deleting a key everywhere, its proxy hosts, its expiry) reaches the
/// protected ones too. Only people are checked: a machine identity holds
/// explicit scopes, and minting one is already Admin-only.
pub(crate) async fn require_unprotected(
    db: &Database,
    ctx: &OrgContext,
    actor: Principal,
    project_id: Uuid,
    environment_id: Option<Uuid>,
) -> Result<(), AppError> {
    if actor.is_machine() || ctx.role().at_least(Role::Admin) {
        return Ok(());
    }
    let protected: Option<String> = sqlx::query_scalar!(
        r#"SELECT e.name FROM environments e
           JOIN projects p ON p.id = e.project_id
           WHERE e.project_id = $1 AND p.org_id = $2 AND e.protected
             AND ($3::uuid IS NULL OR e.id = $3)
           ORDER BY e.position LIMIT 1"#,
        project_id,
        ctx.org_id(),
        environment_id as Option<Uuid>
    )
    .fetch_optional(&db.pool)
    .await?;
    match protected {
        Some(name) => Err(AppError::Forbidden(format!(
            "{name} is protected: only admins can read or change its values"
        ))),
        None => Ok(()),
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
    /// Hosts `enveil run --proxy` may send this secret to. Empty means the
    /// secret is omitted from remote proxy mode.
    pub proxy_hosts: Vec<String>,
    /// Whether a person must approve before the proxy injects it for an agent.
    pub proxy_approval: bool,
    pub proxy_slots: Vec<String>,
    /// When the credential lapses, if it has a known lifetime.
    pub expires_at: Option<Ts>,
    /// Environments where the key is a link to another value instead.
    pub links: Vec<SecretLink>,
}

/// One environment where a key is a link: reads return the source's current
/// value. Never carries the value.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SecretLink {
    pub environment_id: Uuid,
    pub source_project: String,
    pub source_environment: String,
    pub source_key: String,
    /// The source's: a linked key is proxied, approved and expires as its
    /// source is, so these are not kept twice.
    pub proxy_hosts: Vec<String>,
    pub proxy_approval: bool,
    pub proxy_slots: Vec<String>,
    pub expires_at: Option<Ts>,
}

impl SecretLink {
    /// `project/environment:KEY`, how a source is named everywhere.
    pub fn source(&self) -> String {
        format!(
            "{}/{}:{}",
            self.source_project, self.source_environment, self.source_key
        )
    }
}

/// A link as stored, with what it takes to read through it.
#[derive(sqlx::FromRow)]
struct Link {
    secret_id: Uuid,
    key: String,
    environment_id: Uuid,
    source_project_id: Uuid,
    source_project: String,
    source_environment_id: Uuid,
    source_environment: String,
    source_key: String,
    proxy_hosts: Vec<String>,
    proxy_approval: bool,
    proxy_slots: Vec<String>,
    expires_at: Option<Ts>,
    /// `None` only if the source value is gone, which the foreign key rules
    /// out; still an error rather than an empty value if it ever happens.
    ciphertext: Option<String>,
    version: Option<i32>,
}

impl Link {
    fn summary(&self) -> SecretLink {
        SecretLink {
            environment_id: self.environment_id,
            source_project: self.source_project.clone(),
            source_environment: self.source_environment.clone(),
            source_key: self.source_key.clone(),
            proxy_hosts: self.proxy_hosts.clone(),
            proxy_approval: self.proxy_approval,
            proxy_slots: self.proxy_slots.clone(),
            expires_at: self.expires_at,
        }
    }

    fn audit(&self) -> LinkedFrom {
        LinkedFrom {
            key: self.key.clone(),
            project_id: self.source_project_id,
            environment_id: self.source_environment_id,
            source_key: self.source_key.clone(),
        }
    }

    /// The source's current value and its version.
    async fn decrypt(
        &self,
        db: &Database,
        ctx: &OrgContext,
        master: &[u8; 32],
    ) -> Result<(String, i32), AppError> {
        let (Some(ciphertext), Some(version)) = (&self.ciphertext, self.version) else {
            return Err(AppError::Conflict(format!(
                "{} is a link to {}, which has no value",
                self.key,
                self.summary().source()
            )));
        };
        let dek = project::data_key(db, ctx, self.source_project_id, master).await?;
        let value = decrypt_value(
            ciphertext,
            &dek,
            self.source_environment_id,
            &self.source_key,
        )?;
        Ok((value, version))
    }
}

/// The links of a project, in one environment or all, of one key or all.
async fn links<'c>(
    executor: impl sqlx::PgExecutor<'c>,
    ctx: &OrgContext,
    project_id: Uuid,
    environment_id: Option<Uuid>,
    key: Option<&str>,
) -> Result<Vec<Link>, AppError> {
    Ok(sqlx::query_as(
        r#"SELECT l.secret_id, s.key, l.environment_id,
                  ss.project_id AS source_project_id, sp.slug AS source_project,
                  l.source_environment_id, se.slug AS source_environment,
                  ss.key AS source_key, ss.proxy_hosts, ss.proxy_slots, ss.proxy_approval, ss.expires_at,
                  v.ciphertext, v.version
           FROM secret_links l
           JOIN secrets s ON s.id = l.secret_id
           JOIN projects p ON p.id = s.project_id
           JOIN secrets ss ON ss.id = l.source_secret_id
           -- Links never cross organizations; this holds even if one did.
           JOIN projects sp ON sp.id = ss.project_id AND sp.org_id = p.org_id
           JOIN environments se ON se.id = l.source_environment_id
           LEFT JOIN secret_values v
             ON v.secret_id = l.source_secret_id AND v.environment_id = l.source_environment_id AND v.deleted_at IS NULL
           WHERE s.project_id = $1 AND p.org_id = $2
             AND ($3::uuid IS NULL OR l.environment_id = $3)
             AND ($4::text IS NULL OR s.key = $4)
           ORDER BY s.key"#,
    )
    .bind(project_id)
    .bind(ctx.org_id())
    .bind(environment_id)
    .bind(key)
    .fetch_all(executor)
    .await?)
}

/// The link at one key and environment, if it is one.
async fn link_at(
    db: &Database,
    ctx: &OrgContext,
    project_id: Uuid,
    environment_id: Uuid,
    key: &str,
) -> Result<Option<Link>, AppError> {
    Ok(
        links(&db.pool, ctx, project_id, Some(environment_id), Some(key))
            .await?
            .pop(),
    )
}

/// Refuse to act on a key's own value where the key is a link. `hint` says
/// what to do instead.
async fn refuse_linked(
    db: &Database,
    ctx: &OrgContext,
    project_id: Uuid,
    environment_id: Uuid,
    key: &str,
    hint: &str,
) -> Result<(), AppError> {
    match link_at(db, ctx, project_id, environment_id, key).await? {
        Some(link) => Err(AppError::Conflict(format!(
            "{key} is a link to {} here; {hint}",
            link.summary().source()
        ))),
        None => Ok(()),
    }
}

/// Refuse a project-wide setting on a key that is a link wherever it is set:
/// its proxy hosts, slots, approval and expiry are the source's.
async fn refuse_only_linked(db: &Database, project_id: Uuid, key: &str) -> Result<(), AppError> {
    let only_linked: bool = sqlx::query_scalar(
        r#"SELECT EXISTS (SELECT 1 FROM secret_links l WHERE l.secret_id = s.id)
                  AND NOT EXISTS (SELECT 1 FROM secret_values v WHERE v.secret_id = s.id AND v.deleted_at IS NULL)
           FROM secrets s WHERE s.project_id = $1 AND s.key = $2"#,
    )
    .bind(project_id)
    .bind(key)
    .fetch_optional(&db.pool)
    .await?
    .unwrap_or(false);
    if only_linked {
        return Err(AppError::Conflict(format!(
            "{key} is a link wherever it is set; its proxy hosts, slots, approval and expiry \
             follow the source, so change them there"
        )));
    }
    Ok(())
}

/// The links pointing at values of a project, narrowed to one environment or
/// key: the linking project and key, and the link as `project/environment:KEY`.
async fn links_into<'c>(
    executor: impl sqlx::PgExecutor<'c>,
    ctx: &OrgContext,
    source_project_id: Uuid,
    source_environment_id: Option<Uuid>,
    source_key: Option<&str>,
) -> Result<Vec<(Uuid, String, String)>, AppError> {
    Ok(sqlx::query_as(
        r#"SELECT p.id, s.key, p.slug || '/' || e.slug || ':' || s.key
           FROM secret_links l
           JOIN secrets s ON s.id = l.secret_id
           JOIN projects p ON p.id = s.project_id
           JOIN environments e ON e.id = l.environment_id
           JOIN secrets ss ON ss.id = l.source_secret_id
           JOIN projects sp ON sp.id = ss.project_id
           WHERE ss.project_id = $1 AND sp.org_id = $2
             AND ($3::uuid IS NULL OR l.source_environment_id = $3)
             AND ($4::text IS NULL OR ss.key = $4)
           ORDER BY 3"#,
    )
    .bind(source_project_id)
    .bind(ctx.org_id())
    .bind(source_environment_id)
    .bind(source_key)
    .fetch_all(executor)
    .await?)
}

/// Refuse to delete values that links still point at, naming every link: the
/// apps reading through them would otherwise lose the key.
fn refuse_linked_to(what: &str, linking: &[String]) -> Result<(), AppError> {
    if linking.is_empty() {
        return Ok(());
    }
    Err(AppError::Conflict(format!(
        "{what} is linked from {}; remove those links first",
        linking.join(", ")
    )))
}

/// Refuse to delete a project whose values other projects link to.
pub(crate) async fn refuse_project_linked_to(
    db: &Database,
    ctx: &OrgContext,
    project_id: Uuid,
) -> Result<(), AppError> {
    let linking: Vec<String> = links_into(&db.pool, ctx, project_id, None, None)
        .await?
        .into_iter()
        .filter(|(linking_project, _, _)| *linking_project != project_id)
        .map(|(_, _, link)| link)
        .collect();
    refuse_linked_to("This project", &linking)
}

/// Who may create, change or remove a link: a person, not a machine identity,
/// who is an admin or owner and may read the source environment.
///
/// A link is a standing grant: whoever may read the linking environment then
/// reads the source, without access to the source project. So it takes the
/// same person who could hand out that access some other way.
async fn require_link_admin(
    db: &Database,
    ctx: &OrgContext,
    actor: Principal,
    source_project_id: Uuid,
    source_environment_id: Uuid,
) -> Result<(), AppError> {
    if actor.is_machine() {
        return Err(AppError::Forbidden(
            "Machine identities cannot create or remove links. A person has to.".to_string(),
        ));
    }
    if !ctx.role().at_least(Role::Admin) {
        return Err(AppError::Forbidden(
            "Only an organization admin or owner can create or remove links".to_string(),
        ));
    }
    require_unprotected(
        db,
        ctx,
        actor,
        source_project_id,
        Some(source_environment_id),
    )
    .await
}

/// A plaintext manifest entry, retained for older CLI clients.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ManifestEntry {
    pub key: String,
    pub value: String,
    pub proxy_hosts: Vec<String>,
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
    set_with_options(
        db,
        ctx,
        actor,
        project_id,
        environment_id,
        key,
        plaintext,
        master,
        source_ip,
        SetOptions::default(),
    )
    .await
}

#[derive(Default)]
pub struct SetOptions<'a> {
    pub proxy_hosts: Option<&'a [String]>,
    /// Omit to keep the current expiry, pass Some(None) to clear it.
    pub expires_at: Option<Option<Ts>>,
}

/// The caller must authorize project-wide writes for either setting.
#[allow(clippy::too_many_arguments)]
pub async fn set_with_options(
    db: &Database,
    ctx: &OrgContext,
    actor: Principal,
    project_id: Uuid,
    environment_id: Uuid,
    key: &str,
    plaintext: &str,
    master: &[u8; 32],
    source_ip: Option<&str>,
    options: SetOptions<'_>,
) -> Result<i32, AppError> {
    ctx.require_role(Role::Member)?;
    let project_wide = options.proxy_hosts.is_some() || options.expires_at.is_some();
    require_unprotected(
        db,
        ctx,
        actor,
        project_id,
        (!project_wide).then_some(environment_id),
    )
    .await?;
    let key = validate_new_key(key).map_err(|e| AppError::Validation(e.to_string()))?;
    let hosts = options
        .proxy_hosts
        .map(validate_policy)
        .transpose()
        .map_err(|e| AppError::Validation(e.to_string()))?;

    // Resolves through the org filter, so an id from another tenant stops here.
    let dek = project::data_key(db, ctx, project_id, master).await?;
    let ciphertext = encrypt_value(plaintext, &dek, environment_id, &key)?;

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

    // After the upsert above, which holds the key's row, so a link created
    // concurrently cannot slip in beside the value. No write-through: the
    // value belongs to the source.
    let linked: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM secret_links WHERE secret_id = $1 AND environment_id = $2)",
    )
    .bind(secret_id)
    .bind(environment_id)
    .fetch_one(&mut *tx)
    .await?;
    if linked {
        drop(tx);
        refuse_linked(
            db,
            ctx,
            project_id,
            environment_id,
            &key,
            "change the value there, or delete the link first",
        )
        .await?;
        return Err(AppError::Conflict(format!("{key} is a link here")));
    }

    // Lock the current row so two concurrent writers cannot both read version
    // N and both write N+1.
    let current: Option<(i32, Option<Ts>, bool)> = sqlx::query_as(
        "SELECT version, deleted_at,
                (deleted_at IS NOT NULL AND deleted_at <= NOW() - make_interval(days => $3))
         FROM secret_values WHERE secret_id = $1 AND environment_id = $2 FOR UPDATE",
    )
    .bind(secret_id)
    .bind(environment_id)
    .bind(SOFT_DELETE_RETENTION_DAYS)
    .fetch_optional(&mut *tx)
    .await?;

    let (version, action) = match current {
        Some((_, _, true)) => {
            // An expired soft-deleted tombstone is past retention: drop its
            // expired history in this transaction and start fresh at v1 so
            // expired versions are never resurrected by a recreate.
            sqlx::query(
                "DELETE FROM secret_versions
                 WHERE secret_id = $1 AND environment_id = $2",
            )
            .bind(secret_id)
            .bind(environment_id)
            .execute(&mut *tx)
            .await?;
            (1, AuditAction::SecretCreated)
        }
        Some((previous_version, deleted_at, false)) => {
            // Archive before overwriting: the old ciphertext is the rollback.
            sqlx::query(
                // Copied row-for-row in SQL, `updated_at` included: that
                // column records when the value took effect, and defaulting
                // `created_at` here would stamp every archived row with the
                // moment of the *next* write, making the history's timestamps
                // quietly wrong.
                "INSERT INTO secret_versions
                     (secret_id, environment_id, ciphertext, version, created_at,
                      created_by_kind, created_by)
                 SELECT secret_id, environment_id, ciphertext, version, updated_at,
                        updated_by_kind, updated_by
                 FROM secret_values
                 WHERE secret_id = $1 AND environment_id = $2
                 ON CONFLICT (secret_id, environment_id, version) DO NOTHING",
            )
            .bind(secret_id)
            .bind(environment_id)
            .execute(&mut *tx)
            .await?;
            let action = if deleted_at.is_some() {
                AuditAction::SecretCreated
            } else {
                AuditAction::SecretUpdated
            };
            (previous_version + 1, action)
        }
        None => (
            next_version(&mut tx, secret_id, environment_id).await?,
            AuditAction::SecretCreated,
        ),
    };

    sqlx::query(
        "INSERT INTO secret_values
             (secret_id, environment_id, ciphertext, version, updated_by_kind, updated_by)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (secret_id, environment_id) DO UPDATE
           SET ciphertext = EXCLUDED.ciphertext,
               version = EXCLUDED.version,
               updated_at = NOW(),
               updated_by_kind = EXCLUDED.updated_by_kind,
               updated_by = EXCLUDED.updated_by,
               deleted_at = NULL,
               deleted_by_kind = NULL,
               deleted_by = NULL",
    )
    .bind(secret_id)
    .bind(environment_id)
    .bind(&ciphertext)
    .bind(version)
    .bind(actor.kind_str())
    .bind(actor.id())
    .execute(&mut *tx)
    .await?;

    if let Some(hosts) = &hosts {
        update_proxy_hosts(&mut *tx, project_id, &key, hosts).await?;
    }
    if let Some(expiry) = options.expires_at {
        update_expiry(&mut *tx, project_id, &key, expiry).await?;
    }
    tx.commit().await?;

    let event = |action, environment_id, secret_version| Record {
        org_id: ctx.org_id(),
        actor,
        action,
        project_id: Some(project_id),
        environment_id,
        secret_key: Some(&key),
        secret_version,
        source_ip,
    };
    audit::record(db, event(action, Some(environment_id), Some(version))).await;
    if hosts.is_some() {
        audit::record(db, event(AuditAction::SecretProxyHostsChanged, None, None)).await;
    }
    if options.expires_at.is_some() {
        audit::record(db, event(AuditAction::SecretExpiryChanged, None, None)).await;
    }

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
    require_unprotected(db, ctx, actor, project_id, Some(environment_id)).await?;
    let dek = project::data_key(db, ctx, project_id, master).await?;

    let current: Option<(String, i32)> = sqlx::query_as(
        "SELECT v.ciphertext, v.version
         FROM secret_values v
         JOIN secrets s ON s.id = v.secret_id
         WHERE s.project_id = $1 AND s.key = $2 AND v.environment_id = $3
           AND v.deleted_at IS NULL",
    )
    .bind(project_id)
    .bind(key)
    .bind(environment_id)
    .fetch_optional(&db.pool)
    .await?;
    let Some((ciphertext, version)) = current else {
        let link = link_at(db, ctx, project_id, environment_id, key)
            .await?
            .ok_or(AppError::NotFound)?;
        return get_linked(
            db,
            ctx,
            actor,
            project_id,
            environment_id,
            &link,
            master,
            source_ip,
        )
        .await;
    };

    meter(
        db,
        ctx,
        1,
        Record {
            org_id: ctx.org_id(),
            actor,
            action: AuditAction::IdentityThrottled,
            project_id: Some(project_id),
            environment_id: Some(environment_id),
            secret_key: Some(key),
            secret_version: None,
            source_ip,
        },
    )
    .await?;

    let plaintext = decrypt_value(&ciphertext, &dek, environment_id, key)?;

    audit::record_disclosure(
        db,
        Record {
            org_id: ctx.org_id(),
            actor,
            action: AuditAction::SecretRead,
            project_id: Some(project_id),
            environment_id: Some(environment_id),
            secret_key: Some(key),
            secret_version: Some(version),
            source_ip,
        },
    )
    .await?;

    Ok(plaintext)
}

/// [`get`] for a key that is a link: metered and recorded against the
/// environment that was read, with the source named, and decrypted from the
/// source. The caller's access to this environment is what is checked, not
/// to the source; that is what a link is for.
#[allow(clippy::too_many_arguments)]
async fn get_linked(
    db: &Database,
    ctx: &OrgContext,
    actor: Principal,
    project_id: Uuid,
    environment_id: Uuid,
    link: &Link,
    master: &[u8; 32],
    source_ip: Option<&str>,
) -> Result<String, AppError> {
    let project_id = Some(project_id);
    meter(
        db,
        ctx,
        1,
        Record {
            org_id: ctx.org_id(),
            actor,
            action: AuditAction::IdentityThrottled,
            project_id,
            environment_id: Some(environment_id),
            secret_key: Some(&link.key),
            secret_version: None,
            source_ip,
        },
    )
    .await?;

    let (plaintext, version) = link.decrypt(db, ctx, master).await?;

    audit::record_linked_disclosure(
        db,
        Record {
            org_id: ctx.org_id(),
            actor,
            action: AuditAction::SecretRead,
            project_id,
            environment_id: Some(environment_id),
            secret_key: Some(&link.key),
            secret_version: Some(version),
            source_ip,
        },
        &link.audit(),
    )
    .await?;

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
    let entries = manifest(
        db,
        ctx,
        actor,
        project_id,
        environment_id,
        master,
        source_ip,
    )
    .await?;
    Ok(entries.into_iter().map(|e| (e.key, e.value)).collect())
}

/// Plaintext export with host metadata, retained for older CLI clients.
/// Remote proxy mode uses metadata and `proxy_rules` instead.
///
/// The bulk read behind [`export`] too, so both are metered and recorded as
/// one `EnvironmentExported`.
pub async fn manifest(
    db: &Database,
    ctx: &OrgContext,
    actor: Principal,
    project_id: Uuid,
    environment_id: Uuid,
    master: &[u8; 32],
    source_ip: Option<&str>,
) -> Result<Vec<ManifestEntry>, AppError> {
    // Plaintext despite the name, so a protected environment refuses it too;
    // `export` goes through here.
    require_unprotected(db, ctx, actor, project_id, Some(environment_id)).await?;
    let dek = project::data_key(db, ctx, project_id, master).await?;

    let rows: Vec<(String, Vec<String>, String)> = sqlx::query_as(
        "SELECT s.key, s.proxy_hosts, v.ciphertext
         FROM secret_values v
         JOIN secrets s ON s.id = v.secret_id
         WHERE s.project_id = $1 AND v.environment_id = $2
           AND v.deleted_at IS NULL
         ORDER BY s.key",
    )
    .bind(project_id)
    .bind(environment_id)
    .fetch_all(&db.pool)
    .await?;
    let linked = links(&db.pool, ctx, project_id, Some(environment_id), None).await?;

    meter(
        db,
        ctx,
        // An export discloses as many secrets as it carries; charging it one
        // unit would make the cheapest way to drain a project the one the
        // budget barely notices.
        (rows.len() + linked.len()).try_into().unwrap_or(i32::MAX),
        Record {
            org_id: ctx.org_id(),
            actor,
            action: AuditAction::IdentityThrottled,
            project_id: Some(project_id),
            environment_id: Some(environment_id),
            secret_key: None,
            secret_version: None,
            source_ip,
        },
    )
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for (key, proxy_hosts, ciphertext) in rows {
        let value = decrypt_value(&ciphertext, &dek, environment_id, &key)?;
        out.push(ManifestEntry {
            key,
            value,
            proxy_hosts,
        });
    }
    // A link that cannot be resolved fails the whole export: a `k8s-sync`
    // that wrote a Secret without the key would remove it from the app.
    for link in &linked {
        let (value, _) = link.decrypt(db, ctx, master).await?;
        out.push(ManifestEntry {
            key: link.key.clone(),
            value,
            proxy_hosts: link.proxy_hosts.clone(),
        });
    }
    out.sort_by(|a, b| a.key.cmp(&b.key));

    let keys: Vec<String> = out.iter().map(|e| e.key.clone()).collect();
    let linked: Vec<LinkedFrom> = linked.iter().map(Link::audit).collect();
    audit::record_export(
        db,
        Record {
            org_id: ctx.org_id(),
            actor,
            action: AuditAction::EnvironmentExported,
            project_id: Some(project_id),
            environment_id: Some(environment_id),
            secret_key: None,
            secret_version: None,
            source_ip,
        },
        &keys,
        &linked,
    )
    .await?;

    Ok(out)
}

/// Replace the hosts a secret may be sent to through the proxy.
///
/// Project-wide, not per environment: the key is the same credential's name
/// everywhere. Audited because adding a host widens where a value can go.
#[cfg(test)]
pub async fn set_proxy_hosts(
    db: &Database,
    ctx: &OrgContext,
    actor: Principal,
    project_id: Uuid,
    key: &str,
    hosts: &[String],
    source_ip: Option<&str>,
) -> Result<(), AppError> {
    set_proxy_settings(
        db,
        ctx,
        actor,
        project_id,
        key,
        Some(hosts),
        None,
        None,
        source_ip,
    )
    .await
}

async fn update_proxy_hosts<'a>(
    executor: impl sqlx::PgExecutor<'a>,
    project_id: Uuid,
    key: &str,
    clean: &[String],
) -> Result<(), AppError> {
    let updated = sqlx::query!(
        r#"UPDATE secrets SET proxy_hosts = $1, updated_at = NOW()
           WHERE project_id = $2 AND key = $3"#,
        clean,
        project_id,
        key
    )
    .execute(executor)
    .await?
    .rows_affected();
    if updated == 0 {
        return Err(AppError::NotFound);
    }

    Ok(())
}

/// Require, or stop requiring, a person's approval before the proxy injects a
/// secret for an agent.
///
/// Project-wide, like the proxy hosts, and people only: an agent that could
/// switch it off would no longer need anyone's approval.
#[cfg(test)]
pub async fn set_proxy_approval(
    db: &Database,
    ctx: &OrgContext,
    actor: Principal,
    project_id: Uuid,
    key: &str,
    required: bool,
    source_ip: Option<&str>,
) -> Result<(), AppError> {
    set_proxy_settings(
        db,
        ctx,
        actor,
        project_id,
        key,
        None,
        None,
        Some(required),
        source_ip,
    )
    .await
}

#[cfg(test)]
pub async fn set_proxy_slots(
    db: &Database,
    ctx: &OrgContext,
    actor: Principal,
    project_id: Uuid,
    key: &str,
    slots: &[String],
    source_ip: Option<&str>,
) -> Result<(), AppError> {
    set_proxy_settings(
        db,
        ctx,
        actor,
        project_id,
        key,
        None,
        Some(slots),
        None,
        source_ip,
    )
    .await
}

/// Only the fields the user edited are written. A stale form must not undo
/// a concurrent change to another setting.
#[allow(clippy::too_many_arguments)]
pub async fn set_proxy_settings(
    db: &Database,
    ctx: &OrgContext,
    actor: Principal,
    project_id: Uuid,
    key: &str,
    hosts: Option<&[String]>,
    slots: Option<&[String]>,
    approval: Option<bool>,
    source_ip: Option<&str>,
) -> Result<(), AppError> {
    if slots.is_some() && actor.is_machine() {
        return Err(AppError::Forbidden(
            "Only a person can change proxy injection slots.".into(),
        ));
    }
    if approval.is_some() && actor.is_machine() {
        return Err(AppError::Forbidden(
            "Machine identities cannot change whether a secret needs approval. A person has to."
                .into(),
        ));
    }
    ctx.require_role(Role::Member)?;
    project::get(db, ctx, project_id).await?;
    require_unprotected(db, ctx, actor, project_id, None).await?;
    refuse_only_linked(db, project_id, key).await?;
    let clean = hosts
        .map(validate_policy)
        .transpose()
        .map_err(|e| AppError::Validation(e.to_string()))?;
    let slots = slots
        .map(validate_slots)
        .transpose()
        .map_err(|e| AppError::Validation(e.to_string()))?;
    let mut tx = db.pool.begin().await?;
    if let Some(hosts) = &clean {
        update_proxy_hosts(&mut *tx, project_id, key, hosts).await?;
    }
    if let Some(slots) = &slots {
        let updated = sqlx::query!(
            r#"UPDATE secrets SET proxy_slots = $1, updated_at = NOW()
           WHERE project_id = $2 AND key = $3"#,
            slots,
            project_id,
            key
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if updated == 0 {
            return Err(AppError::NotFound);
        }
    }
    if let Some(required) = approval {
        let updated = sqlx::query!(
            r#"UPDATE secrets SET proxy_approval = $1, updated_at = NOW()
           WHERE project_id = $2 AND key = $3"#,
            required,
            project_id,
            key
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if updated == 0 {
            return Err(AppError::NotFound);
        }
    }
    tx.commit().await?;

    let event = |action| Record {
        org_id: ctx.org_id(),
        actor,
        action,
        project_id: Some(project_id),
        environment_id: None,
        secret_key: Some(key),
        secret_version: None,
        source_ip,
    };
    if hosts.is_some() {
        audit::record(db, event(AuditAction::SecretProxyHostsChanged)).await;
    }
    if slots.is_some() {
        audit::record(db, event(AuditAction::SecretProxySlotsChanged)).await;
    }
    if approval.is_some() {
        audit::record(db, event(AuditAction::SecretProxyApprovalChanged)).await;
    }
    Ok(())
}

/// Set or clear when a secret's credential lapses.
///
/// Project-wide, like the proxy hosts. A changed expiry starts the reminders
/// over, so a renewed key is warned about again before its new date; writing
/// the same date leaves them where they were. Audited like the proxy hosts:
/// it discloses nothing, but it decides when people are reminded in every
/// environment at once.
pub async fn set_expiry(
    db: &Database,
    ctx: &OrgContext,
    actor: Principal,
    project_id: Uuid,
    key: &str,
    expires_at: Option<Ts>,
    source_ip: Option<&str>,
) -> Result<(), AppError> {
    ctx.require_role(Role::Member)?;
    project::get(db, ctx, project_id).await?;
    require_unprotected(db, ctx, actor, project_id, None).await?;
    refuse_only_linked(db, project_id, key).await?;

    update_expiry(&db.pool, project_id, key, expires_at).await?;

    audit::record(
        db,
        Record {
            org_id: ctx.org_id(),
            actor,
            action: AuditAction::SecretExpiryChanged,
            project_id: Some(project_id),
            environment_id: None,
            secret_key: Some(key),
            secret_version: None,
            source_ip,
        },
    )
    .await;

    Ok(())
}

async fn update_expiry<'a>(
    executor: impl sqlx::PgExecutor<'a>,
    project_id: Uuid,
    key: &str,
    expires_at: Option<Ts>,
) -> Result<(), AppError> {
    let updated = sqlx::query!(
        r#"UPDATE secrets
           SET expiry_notified_stage = CASE WHEN expires_at IS DISTINCT FROM $1
                                            THEN 0 ELSE expiry_notified_stage END,
               expires_at = $1, updated_at = NOW()
           WHERE project_id = $2 AND key = $3"#,
        expires_at as Option<Ts>,
        project_id,
        key
    )
    .execute(executor)
    .await?
    .rows_affected();
    if updated == 0 {
        return Err(AppError::NotFound);
    }

    Ok(())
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

    #[derive(sqlx::FromRow)]
    struct Row {
        id: Uuid,
        key: String,
        note: Option<String>,
        proxy_hosts: Vec<String>,
        proxy_approval: bool,
        proxy_slots: Vec<String>,
        expires_at: Option<Ts>,
        set_in: Vec<Uuid>,
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT s.id, s.key, s.note, s.proxy_hosts, s.proxy_slots, s.proxy_approval,
                s.expires_at,
                COALESCE(ARRAY_AGG(v.environment_id) FILTER (WHERE v.environment_id IS NOT NULL), '{}') AS set_in
         FROM secrets s
         LEFT JOIN secret_values v ON v.secret_id = s.id AND v.deleted_at IS NULL
         WHERE s.project_id = $1 AND (v.secret_id IS NOT NULL
             OR EXISTS (SELECT 1 FROM secret_links l WHERE l.secret_id = s.id))
         GROUP BY s.id, s.key, s.note, s.proxy_hosts, s.proxy_slots, s.proxy_approval, s.expires_at
         ORDER BY s.key",
    )
    .bind(project_id)
    .fetch_all(&db.pool)
    .await?;

    let links = links(&db.pool, ctx, project_id, None, None).await?;

    Ok(rows
        .into_iter()
        .map(|row| SecretSummary {
            links: links
                .iter()
                .filter(|l| l.secret_id == row.id)
                .map(Link::summary)
                .collect(),
            id: row.id,
            key: row.key,
            note: row.note,
            set_in: row.set_in,
            proxy_hosts: row.proxy_hosts,
            proxy_approval: row.proxy_approval,
            proxy_slots: row.proxy_slots,
            expires_at: row.expires_at,
        })
        .collect())
}

/// A secret's history in one environment, newest first.
///
/// Metadata only — who wrote each version and when. Listing a history is not a
/// disclosure, so it is neither audited nor metered, the same rule [`list`]
/// follows.
pub async fn versions(
    db: &Database,
    ctx: &OrgContext,
    project_id: Uuid,
    environment_id: Uuid,
    key: &str,
) -> Result<Vec<SecretVersion>, AppError> {
    project::get(db, ctx, project_id).await?;
    // Checked first: a link that replaced a value keeps that value's archive,
    // which comes back once the link is removed.
    refuse_linked(
        db,
        ctx,
        project_id,
        environment_id,
        key,
        "its history is the source's; the link's own changes are in the audit trail",
    )
    .await?;

    // The live row and the archive are one history with two homes; the UNION is
    // what makes "version 4 is current, 3 and 2 are behind it" a single answer.
    let rows: Vec<(i32, Ts, String, Uuid, bool)> = sqlx::query_as(
        "SELECT v.version, v.updated_at, v.updated_by_kind, v.updated_by, TRUE
         FROM secret_values v
         JOIN secrets s ON s.id = v.secret_id
         WHERE s.project_id = $1 AND s.key = $2 AND v.environment_id = $3
           AND v.deleted_at IS NULL
         UNION ALL
         SELECT a.version, a.created_at, a.created_by_kind, a.created_by, FALSE
         FROM secret_versions a
         JOIN secrets s ON s.id = a.secret_id
         LEFT JOIN secret_values v ON v.secret_id = a.secret_id AND v.environment_id = a.environment_id
         WHERE s.project_id = $1 AND s.key = $2 AND a.environment_id = $3
           AND v.deleted_at IS NULL
         ORDER BY 1 DESC",
    )
    .bind(project_id)
    .bind(key)
    .bind(environment_id)
    .fetch_all(&db.pool)
    .await?;

    if rows.is_empty() {
        return Err(AppError::NotFound);
    }

    Ok(rows
        .into_iter()
        .filter_map(|(version, created_at, kind, id, is_current)| {
            Some(SecretVersion {
                version,
                created_at,
                created_by: Principal::from_db(&kind, id)?,
                is_current,
            })
        })
        .collect())
}

/// Read one historical value. Audited and metered exactly like a current read.
///
/// An old credential is still a credential: it may well still be live on some
/// system nobody rotated, so reaching back into the archive is a disclosure and
/// is recorded as one, with the version it concerns.
#[allow(clippy::too_many_arguments)]
pub async fn version_value(
    db: &Database,
    ctx: &OrgContext,
    actor: Principal,
    project_id: Uuid,
    environment_id: Uuid,
    key: &str,
    version: i32,
    master: &[u8; 32],
    source_ip: Option<&str>,
) -> Result<String, AppError> {
    require_unprotected(db, ctx, actor, project_id, Some(environment_id)).await?;
    refuse_linked(
        db,
        ctx,
        project_id,
        environment_id,
        key,
        "read its past values at the source",
    )
    .await?;
    let dek = project::data_key(db, ctx, project_id, master).await?;
    let ciphertext = archived_ciphertext(db, project_id, environment_id, key, version).await?;

    meter(
        db,
        ctx,
        1,
        Record {
            org_id: ctx.org_id(),
            actor,
            action: AuditAction::IdentityThrottled,
            project_id: Some(project_id),
            environment_id: Some(environment_id),
            secret_key: Some(key),
            secret_version: Some(version),
            source_ip,
        },
    )
    .await?;

    let plaintext = decrypt_value(&ciphertext, &dek, environment_id, key)?;

    audit::record_disclosure(
        db,
        Record {
            org_id: ctx.org_id(),
            actor,
            action: AuditAction::SecretRead,
            project_id: Some(project_id),
            environment_id: Some(environment_id),
            secret_key: Some(key),
            secret_version: Some(version),
            source_ip,
        },
    )
    .await?;

    Ok(plaintext)
}

/// Restore a previous version as the current value.
///
/// Returns the new version number. Rolling back moves the old ciphertext
/// forward rather than resurrecting the row in place, so the history stays an
/// append-only account of what was in effect and when.
///
/// Notably this does **not** disclose anything: the value is copied without
/// being decrypted, so recovering from a bad rotation never requires anyone —
/// or any agent — to be shown the credential. It is a write, so it is not
/// metered against the read budget.
#[allow(clippy::too_many_arguments)]
pub async fn rollback(
    db: &Database,
    ctx: &OrgContext,
    actor: Principal,
    project_id: Uuid,
    environment_id: Uuid,
    key: &str,
    version: i32,
    source_ip: Option<&str>,
) -> Result<i32, AppError> {
    ctx.require_role(Role::Member)?;
    let key = &validate_new_key(key).map_err(|e| AppError::Validation(e.to_string()))?;
    project::get(db, ctx, project_id).await?;
    require_unprotected(db, ctx, actor, project_id, Some(environment_id)).await?;
    refuse_linked(
        db,
        ctx,
        project_id,
        environment_id,
        key,
        "roll back the source instead",
    )
    .await?;

    let ciphertext = archived_ciphertext(db, project_id, environment_id, key, version).await?;

    let mut tx = db.pool.begin().await?;

    let secret_id: Uuid =
        sqlx::query_scalar("SELECT id FROM secrets WHERE project_id = $1 AND key = $2 FOR UPDATE")
            .bind(project_id)
            .bind(key)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(AppError::NotFound)?;
    let current: Option<(i32, Option<Ts>)> = sqlx::query_as(
        "SELECT version, deleted_at FROM secret_values
         WHERE secret_id = $1 AND environment_id = $2 FOR UPDATE",
    )
    .bind(secret_id)
    .bind(environment_id)
    .fetch_optional(&mut *tx)
    .await?;

    let restored = match current {
        Some((_, Some(_))) => return Err(AppError::NotFound),
        Some((current_version, None)) => {
            if current_version == version {
                return Err(AppError::Validation(format!(
                    "Version {version} is already the current value"
                )));
            }

            // Archive what is being replaced, exactly as an ordinary write does.
            sqlx::query!(
                r#"INSERT INTO secret_versions
                     (secret_id, environment_id, ciphertext, version, created_at,
                      created_by_kind, created_by)
                   SELECT secret_id, environment_id, ciphertext, version, updated_at,
                          updated_by_kind, updated_by
                   FROM secret_values
                   WHERE secret_id = $1 AND environment_id = $2
                   ON CONFLICT (secret_id, environment_id, version) DO NOTHING"#,
                secret_id,
                environment_id,
            )
            .execute(&mut *tx)
            .await?;

            let restored = current_version + 1;
            sqlx::query!(
                r#"UPDATE secret_values
                   SET ciphertext = $1, version = $2, updated_at = NOW(),
                       updated_by_kind = $3, updated_by = $4
                   WHERE secret_id = $5 AND environment_id = $6"#,
                ciphertext,
                restored,
                actor.kind_str(),
                actor.id(),
                secret_id,
                environment_id,
            )
            .execute(&mut *tx)
            .await?;
            restored
        }
        // No current value, only the archive: a link replaced the value and
        // was removed since. The restored version becomes the value again,
        // numbered after the archive.
        None => {
            let linked: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM secret_links WHERE secret_id = $1 AND environment_id = $2)",
            )
            .bind(secret_id)
            .bind(environment_id)
            .fetch_one(&mut *tx)
            .await?;
            if linked {
                return Err(AppError::Conflict(format!("{key} is a link here")));
            }
            let restored = next_version(&mut tx, secret_id, environment_id).await?;
            sqlx::query(
                r#"INSERT INTO secret_values
                     (secret_id, environment_id, ciphertext, version, updated_by_kind, updated_by)
                   VALUES ($1, $2, $3, $4, $5, $6)"#,
            )
            .bind(secret_id)
            .bind(environment_id)
            .bind(&ciphertext)
            .bind(restored)
            .bind(actor.kind_str())
            .bind(actor.id())
            .execute(&mut *tx)
            .await?;
            restored
        }
    };

    tx.commit().await?;

    audit::record(
        db,
        Record {
            org_id: ctx.org_id(),
            actor,
            action: AuditAction::SecretUpdated,
            project_id: Some(project_id),
            environment_id: Some(environment_id),
            secret_key: Some(key),
            secret_version: Some(restored),
            source_ip,
        },
    )
    .await;

    Ok(restored)
}

/// The version a first value in an environment gets: 1, or the one after its
/// archive when a link replaced the value and was removed since. Numbering
/// from 1 again would collide with the archive and lose the next rotation.
async fn next_version(
    tx: &mut sqlx::PgConnection,
    secret_id: Uuid,
    environment_id: Uuid,
) -> Result<i32, AppError> {
    Ok(sqlx::query_scalar(
        "SELECT COALESCE(MAX(version), 0) + 1 FROM secret_versions \
         WHERE secret_id = $1 AND environment_id = $2",
    )
    .bind(secret_id)
    .bind(environment_id)
    .fetch_one(tx)
    .await?)
}

/// The ciphertext of one version, whether it is the live value or archived.
async fn archived_ciphertext(
    db: &Database,
    project_id: Uuid,
    environment_id: Uuid,
    key: &str,
    version: i32,
) -> Result<String, AppError> {
    sqlx::query_scalar(
        "SELECT ciphertext FROM (
             SELECT v.ciphertext, v.version, v.environment_id, v.secret_id
             FROM secret_values v
             WHERE v.deleted_at IS NULL
             UNION ALL
             SELECT a.ciphertext, a.version, a.environment_id, a.secret_id
             FROM secret_versions a
             LEFT JOIN secret_values v
               ON v.secret_id = a.secret_id AND v.environment_id = a.environment_id
             WHERE v.deleted_at IS NULL
         ) history
         JOIN secrets s ON s.id = history.secret_id
         WHERE s.project_id = $1 AND s.key = $2
           AND history.environment_id = $3 AND history.version = $4",
    )
    .bind(project_id)
    .bind(key)
    .bind(environment_id)
    .bind(version)
    .fetch_optional(&db.pool)
    .await?
    .ok_or(AppError::NotFound)
}

/// Soft-delete a secret's values. With an environment, only that environment's
/// value is marked deleted; without one, every live environment is marked
/// deleted. Values and history stay recoverable via [`undelete`] for
/// [`SOFT_DELETE_RETENTION_DAYS`] days before [`purge_deleted`] removes them.
/// Removing a link keeps its source and any replaced value's archive. Returns
/// true when at least one value entered the recovery window.
///
/// Callers authorised for a single environment must pass it: a token allowed to
/// write `dev` must not be able to erase `prod`.
pub async fn delete(
    db: &Database,
    ctx: &OrgContext,
    actor: Principal,
    project_id: Uuid,
    environment_id: Option<Uuid>,
    key: &str,
    source_ip: Option<&str>,
) -> Result<bool, AppError> {
    ctx.require_role(Role::Member)?;
    project::get(db, ctx, project_id).await?;
    require_unprotected(db, ctx, actor, project_id, environment_id).await?;

    let mut tx = db.pool.begin().await?;
    let secret_id: Uuid =
        sqlx::query_scalar("SELECT id FROM secrets WHERE project_id = $1 AND key = $2 FOR UPDATE")
            .bind(project_id)
            .bind(key)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(AppError::NotFound)?;
    // A value something links to is refused, naming the links. Deleting the
    // key everywhere also removes its own links, so one of those pointing at
    // another of its environments is no obstacle.
    let linking: Vec<String> = links_into(&mut *tx, ctx, project_id, environment_id, Some(key))
        .await?
        .into_iter()
        .filter(|(p, k, _)| environment_id.is_some() || !(*p == project_id && k == key))
        .map(|(_, _, link)| link)
        .collect();
    refuse_linked_to(key, &linking)?;
    // Removing a link is a link change, with the same rule as creating one.
    let own_links = links(&mut *tx, ctx, project_id, environment_id, Some(key)).await?;
    for link in &own_links {
        require_link_admin(
            db,
            ctx,
            actor,
            link.source_project_id,
            link.source_environment_id,
        )
        .await?;
    }

    let archived = sqlx::query(
        "DELETE FROM secret_versions a
         WHERE a.secret_id = $1 AND ($2::uuid IS NULL OR a.environment_id = $2)
           AND NOT EXISTS (SELECT 1 FROM secret_values v
               WHERE v.secret_id = a.secret_id AND v.environment_id = a.environment_id)
           AND NOT EXISTS (SELECT 1 FROM secret_links l
               WHERE l.secret_id = a.secret_id AND l.environment_id = a.environment_id)",
    )
    .bind(secret_id)
    .bind(environment_id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let unlinked = sqlx::query(
        "DELETE FROM secret_links WHERE secret_id = $1 AND ($2::uuid IS NULL OR environment_id = $2)",
    )
    .bind(secret_id)
    .bind(environment_id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let values_deleted = sqlx::query(
        "UPDATE secret_values v
         SET deleted_at = NOW(), deleted_by_kind = $4, deleted_by = $5
         FROM secrets s
         WHERE v.secret_id = s.id
           AND s.project_id = $1 AND s.key = $2
           AND ($3::uuid IS NULL OR v.environment_id = $3)
           AND v.deleted_at IS NULL",
    )
    .bind(project_id)
    .bind(key)
    .bind(environment_id)
    .bind(actor.kind_str())
    .bind(actor.id())
    .execute(&mut *tx)
    .await?
    .rows_affected();

    sqlx::query(
        "DELETE FROM secrets s WHERE id = $1
           AND NOT EXISTS (SELECT 1 FROM secret_values v WHERE v.secret_id = s.id)
           AND NOT EXISTS (SELECT 1 FROM secret_links l WHERE l.secret_id = s.id)
           AND NOT EXISTS (SELECT 1 FROM secret_versions a WHERE a.secret_id = s.id)",
    )
    .bind(secret_id)
    .execute(&mut *tx)
    .await?;
    let deleted = values_deleted + unlinked + archived;

    if deleted == 0 {
        return Err(AppError::NotFound);
    }

    tx.commit().await?;

    for link in &own_links {
        audit::record_link(
            db,
            Record {
                org_id: ctx.org_id(),
                actor,
                action: AuditAction::SecretUnlinked,
                project_id: Some(project_id),
                environment_id: Some(link.environment_id),
                secret_key: Some(key),
                secret_version: None,
                source_ip,
            },
            &[link.audit()],
        )
        .await;
    }
    if values_deleted + archived > 0 {
        audit::record(
            db,
            Record {
                org_id: ctx.org_id(),
                actor,
                action: AuditAction::SecretDeleted,
                project_id: Some(project_id),
                environment_id,
                secret_key: Some(key),
                secret_version: None,
                source_ip,
            },
        )
        .await;
    }

    Ok(values_deleted > 0)
}

/// Link a key in one environment to a value in a project of the same
/// organization: reads of the key return the source's current value, so a
/// credential several apps use is stored and rotated once. Linking again
/// points the link elsewhere.
///
/// Only a person who is an admin or owner and may read the source. The source
/// must be a value, not another link, so there are no chains. A key that holds
/// its own value here is refused unless `replace`: then, in one transaction,
/// the value is archived as `set` archives a replaced one and the link takes
/// its place, so no reader sees the key missing. Removing the link later
/// keeps that archive, and rolling back to it makes it the value again.
#[allow(clippy::too_many_arguments)]
pub async fn link(
    db: &Database,
    ctx: &OrgContext,
    actor: Principal,
    project_id: Uuid,
    environment_id: Uuid,
    key: &str,
    source_project_id: Uuid,
    source_environment_id: Uuid,
    source_key: &str,
    replace: bool,
    source_ip: Option<&str>,
) -> Result<(), AppError> {
    require_link_admin(db, ctx, actor, source_project_id, source_environment_id).await?;
    let key = validate_new_key(key).map_err(|e| AppError::Validation(e.to_string()))?;
    // Both through the org filter: a project of another tenant is not found.
    project::get(db, ctx, project_id).await?;
    let source_project = project::get(db, ctx, source_project_id).await?;

    let mut tx = db.pool.begin().await?;
    let source: Option<Uuid> = sqlx::query_scalar(
        r#"SELECT s.id FROM secret_values v
           JOIN secrets s ON s.id = v.secret_id
           WHERE s.project_id = $1 AND s.key = $2 AND v.environment_id = $3 AND v.deleted_at IS NULL
           FOR SHARE OF s, v"#,
    )
    .bind(source_project_id)
    .bind(source_key)
    .bind(source_environment_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(source_secret_id) = source else {
        drop(tx);
        if let Some(chained) = link_at(
            db,
            ctx,
            source_project_id,
            source_environment_id,
            source_key,
        )
        .await?
        {
            return Err(AppError::Validation(format!(
                "{source_key} in {} is itself a link to {}; link to that instead",
                source_project.slug,
                chained.summary().source()
            )));
        }
        return Err(AppError::Validation(format!(
            "{source_key} has no value in that environment of {}",
            source_project.slug
        )));
    };

    if replace {
        // The value being replaced must not be a source itself, or the link
        // would make a chain. The foreign key refuses it too, unreadably.
        let linking: Vec<String> =
            links_into(&mut *tx, ctx, project_id, Some(environment_id), Some(&key))
                .await?
                .into_iter()
                .map(|(_, _, link)| link)
                .collect();
        refuse_linked_to(&key, &linking)?;
    }

    let environment_ok: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM environments WHERE id = $1 AND project_id = $2")
            .bind(environment_id)
            .bind(project_id)
            .fetch_optional(&mut *tx)
            .await?;
    if environment_ok.is_none() {
        return Err(AppError::NotFound);
    }
    // The same upsert `set` starts with, so the two serialize on the key.
    let secret_id: Uuid = sqlx::query_scalar(
        r#"INSERT INTO secrets (project_id, key) VALUES ($1, $2)
           ON CONFLICT (project_id, key) DO UPDATE SET updated_at = NOW()
           RETURNING id"#,
    )
    .bind(project_id)
    .bind(&key)
    .fetch_one(&mut *tx)
    .await?;
    let replaced: Option<(i32, Option<Ts>)> = sqlx::query_as(
        "SELECT version, deleted_at FROM secret_values WHERE secret_id = $1 AND environment_id = $2 FOR UPDATE",
    )
    .bind(secret_id)
    .bind(environment_id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some((_, deleted_at)) = replaced {
        if deleted_at.is_some() {
            return Err(AppError::Conflict(format!(
                "{key} was deleted here; restore it before replacing it with a link"
            )));
        }
        if !replace {
            return Err(AppError::Conflict(format!(
                "{key} has its own value here; pass --replace (replace: true) to archive \
                 it and link in one step"
            )));
        }
        // Archived exactly as `set` archives a value it replaces.
        sqlx::query(
            r#"INSERT INTO secret_versions
                 (secret_id, environment_id, ciphertext, version, created_at,
                  created_by_kind, created_by)
               SELECT secret_id, environment_id, ciphertext, version, updated_at,
                      updated_by_kind, updated_by
               FROM secret_values
               WHERE secret_id = $1 AND environment_id = $2
               ON CONFLICT (secret_id, environment_id, version) DO NOTHING"#,
        )
        .bind(secret_id)
        .bind(environment_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM secret_values WHERE secret_id = $1 AND environment_id = $2")
            .bind(secret_id)
            .bind(environment_id)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query(
        r#"INSERT INTO secret_links
             (secret_id, environment_id, source_secret_id, source_environment_id,
              created_by_kind, created_by)
           VALUES ($1, $2, $3, $4, $5, $6)
           ON CONFLICT (secret_id, environment_id) DO UPDATE
             SET source_secret_id = EXCLUDED.source_secret_id,
                 source_environment_id = EXCLUDED.source_environment_id,
                 created_at = NOW(),
                 created_by_kind = EXCLUDED.created_by_kind,
                 created_by = EXCLUDED.created_by"#,
    )
    .bind(secret_id)
    .bind(environment_id)
    .bind(source_secret_id)
    .bind(source_environment_id)
    .bind(actor.kind_str())
    .bind(actor.id())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    audit::record_link(
        db,
        Record {
            org_id: ctx.org_id(),
            actor,
            action: AuditAction::SecretLinked,
            project_id: Some(project_id),
            environment_id: Some(environment_id),
            secret_key: Some(&key),
            // The value the link replaced, now in the archive.
            secret_version: replaced.map(|(version, _)| version),
            source_ip,
        },
        &[LinkedFrom {
            key: key.clone(),
            project_id: source_project_id,
            environment_id: source_environment_id,
            source_key: source_key.to_string(),
        }],
    )
    .await;

    Ok(())
}

/// Recently deleted secrets still within the recovery window. Metadata only —
/// never decrypts or discloses values.
pub async fn deleted(
    db: &Database,
    ctx: &OrgContext,
    project_id: Uuid,
    environment_id: Option<Uuid>,
) -> Result<Vec<DeletedSecret>, AppError> {
    project::get(db, ctx, project_id).await?;

    #[derive(sqlx::FromRow)]
    struct Row {
        key: String,
        environment_id: Uuid,
        environment_slug: String,
        environment_name: String,
        protected: bool,
        version: i32,
        deleted_at: Ts,
        purge_at: Ts,
        deleted_by_kind: Option<String>,
        deleted_by: Option<Uuid>,
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT s.key, e.id AS environment_id, e.slug AS environment_slug,
                e.name AS environment_name, e.protected, v.version,
                v.deleted_at,
                v.deleted_at + make_interval(days => $3) AS purge_at,
                v.deleted_by_kind, v.deleted_by
         FROM secret_values v
         JOIN secrets s ON s.id = v.secret_id
         JOIN environments e ON e.id = v.environment_id
         WHERE s.project_id = $1
           AND ($2::uuid IS NULL OR v.environment_id = $2)
           AND v.deleted_at IS NOT NULL
           AND v.deleted_at > NOW() - make_interval(days => $3)
         ORDER BY v.deleted_at DESC, s.key ASC",
    )
    .bind(project_id)
    .bind(environment_id)
    .bind(SOFT_DELETE_RETENTION_DAYS)
    .fetch_all(&db.pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(|row| DeletedSecret {
            key: row.key,
            environment_id: row.environment_id,
            environment_slug: row.environment_slug,
            environment_name: row.environment_name,
            protected: row.protected,
            version: row.version,
            deleted_at: row.deleted_at,
            purge_at: row.purge_at,
            deleted_by: match (row.deleted_by_kind, row.deleted_by) {
                (Some(kind), Some(id)) => Principal::from_db(&kind, id),
                _ => None,
            },
        })
        .collect())
}

/// Restore a soft-deleted secret in one environment without decrypting it.
///
/// Matches the safety property of [`rollback`]: undoing an accidental deletion
/// never discloses the value to whoever recovers it.
pub async fn undelete(
    db: &Database,
    ctx: &OrgContext,
    actor: Principal,
    project_id: Uuid,
    environment_id: Uuid,
    key: &str,
    source_ip: Option<&str>,
) -> Result<i32, AppError> {
    ctx.require_role(Role::Member)?;
    let key = &validate_new_key(key).map_err(|e| AppError::Validation(e.to_string()))?;
    project::get(db, ctx, project_id).await?;
    require_unprotected(db, ctx, actor, project_id, Some(environment_id)).await?;

    let version: Option<i32> = sqlx::query_scalar(
        "UPDATE secret_values v
         SET deleted_at = NULL, deleted_by_kind = NULL, deleted_by = NULL
         FROM secrets s
         WHERE v.secret_id = s.id
           AND s.project_id = $1 AND s.key = $2 AND v.environment_id = $3
           AND v.deleted_at IS NOT NULL
           AND v.deleted_at > NOW() - make_interval(days => $4)
         RETURNING v.version",
    )
    .bind(project_id)
    .bind(key)
    .bind(environment_id)
    .bind(SOFT_DELETE_RETENTION_DAYS)
    .fetch_optional(&db.pool)
    .await?;

    let version = version.ok_or(AppError::NotFound)?;

    audit::record(
        db,
        Record {
            org_id: ctx.org_id(),
            actor,
            action: AuditAction::SecretRestored,
            project_id: Some(project_id),
            environment_id: Some(environment_id),
            secret_key: Some(key),
            secret_version: Some(version),
            source_ip,
        },
    )
    .await;

    Ok(version)
}

/// Permanently remove soft-deleted secret values whose retention window has
/// passed, together with their archived versions and any orphaned key rows.
///
/// Runs in bounded batches and locks parent `secrets` rows before
/// `secret_values` (the same lock order as [`set`]) so concurrent writes
/// cannot deadlock with maintenance and large backlogs make forward progress
/// within the worker's timeout.
pub async fn purge_deleted(db: &Database) -> Result<u64, AppError> {
    const BATCH_PARENTS: i64 = 200;
    let mut total = 0u64;

    loop {
        let mut tx = db.pool.begin().await?;

        // Lock affected parent rows first in deterministic order.
        let parent_ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM secrets
             WHERE id IN (
                 SELECT DISTINCT secret_id FROM secret_values
                 WHERE deleted_at IS NOT NULL
                   AND deleted_at <= NOW() - make_interval(days => $1)
                 LIMIT $2
             )
             ORDER BY id
             FOR UPDATE",
        )
        .bind(SOFT_DELETE_RETENTION_DAYS)
        .bind(BATCH_PARENTS)
        .fetch_all(&mut *tx)
        .await?;

        if parent_ids.is_empty() {
            tx.commit().await?;
            break;
        }

        let purged: Vec<(Uuid, Uuid)> = sqlx::query_as(
            "DELETE FROM secret_values
             WHERE secret_id = ANY($1)
               AND deleted_at IS NOT NULL
               AND deleted_at <= NOW() - make_interval(days => $2)
             RETURNING secret_id, environment_id",
        )
        .bind(&parent_ids)
        .bind(SOFT_DELETE_RETENTION_DAYS)
        .fetch_all(&mut *tx)
        .await?;

        if !purged.is_empty() {
            let secret_ids: Vec<Uuid> = purged.iter().map(|(s, _)| *s).collect();
            let env_ids: Vec<Uuid> = purged.iter().map(|(_, e)| *e).collect();
            sqlx::query(
                "DELETE FROM secret_versions v
                 USING UNNEST($1::uuid[], $2::uuid[]) AS p(secret_id, environment_id)
                 WHERE v.secret_id = p.secret_id AND v.environment_id = p.environment_id",
            )
            .bind(&secret_ids)
            .bind(&env_ids)
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                "DELETE FROM secrets s
                 WHERE s.id = ANY($1)
                   AND NOT EXISTS (SELECT 1 FROM secret_values v WHERE v.secret_id = s.id)
                   AND NOT EXISTS (SELECT 1 FROM secret_links l WHERE l.secret_id = s.id)
                   AND NOT EXISTS (SELECT 1 FROM secret_versions a WHERE a.secret_id = s.id)",
            )
            .bind(&parent_ids)
            .execute(&mut *tx)
            .await?;

            total += purged.len() as u64;
        }

        tx.commit().await?;
        if (parent_ids.len() as i64) < BATCH_PARENTS {
            break;
        }
    }

    Ok(total)
}

/// `linked` keys get no command: it would name a source project the caller may
/// not be able to see.
pub(super) fn slot_denied(denied: enveil_proxy::rules::SlotDenied, linked: bool) -> AppError {
    let enveil_proxy::rules::SlotDenied {
        key,
        slot,
        mut slots,
    } = denied;
    let advice = if linked {
        "The key is linked. A person can review its slots at the source.".into()
    } else if slot == "header:*" {
        // A header literally named `*`. As a slot that would mean every header.
        "Remove that placement.".into()
    } else {
        slots.push(slot.clone());
        // HTTP field names may contain shell metacharacters, including single quotes.
        let args = slots.join(",");
        let args = if args
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_:,.".contains(&b))
        {
            args
        } else {
            format!("'{}'", args.replace('\'', "'\\''"))
        };
        format!("A person can allow it with: enveil hosts {key} --inject {args}")
    };
    AppError::ProxySlotDenied { key, slot, advice }
}

/// Decrypt only placeholders used on an allowed host. Host policy and values
/// come from the same database snapshot; no caller supplies either of them.
///
/// A secret that needs approval is checked for every placeholder in the
/// request before any is metered or decrypted, so a request refused for one
/// key discloses none, and a person sees every key it waits on at once.
#[allow(clippy::too_many_arguments)]
pub async fn proxy_rules(
    db: &Database,
    ctx: &OrgContext,
    actor: Principal,
    project_id: Uuid,
    environment_id: Uuid,
    master: &[u8; 32],
    metadata: &enveil_proxy::relay::Metadata,
    request: &axum::http::Request<()>,
    source_ip: Option<&str>,
) -> Result<(Vec<enveil_proxy::Rule>, Vec<Uuid>), AppError> {
    project::get(db, ctx, project_id).await?;
    // Not shown to the caller, but used on their behalf: still a value.
    require_unprotected(db, ctx, actor, project_id, Some(environment_id)).await?;
    // Include all rules for this host so a second, less restricted key cannot
    // cause a disallowed placeholder to be silently forwarded.
    let mut rows = sqlx::query_as::<_, (Uuid, String, bool, Vec<String>, String, i32, Vec<String>)>(
        "SELECT s.id, s.key, s.proxy_approval, s.proxy_slots, v.ciphertext, v.version, s.proxy_hosts FROM secrets s
         JOIN secret_values v ON v.secret_id = s.id
         WHERE s.project_id = $1 AND v.environment_id = $2
           AND v.deleted_at IS NULL
           AND ($3 = ANY(s.proxy_hosts) OR EXISTS (
               SELECT FROM unnest(s.proxy_hosts) AS rule WHERE rule LIKE '% ' || $3 || '/%'
           ))",
    )
    .bind(project_id)
    .bind(environment_id)
    .bind(&metadata.host)
    .fetch_all(&db.pool)
    .await?;
    // A link is proxied to its source's hosts, with its source's approval
    // rule, and decrypted from the source; its ciphertext is left empty here.
    let mut linked = Vec::new();
    for link in links(&db.pool, ctx, project_id, Some(environment_id), None).await? {
        if link
            .proxy_hosts
            .iter()
            .any(|rule| policy_host(rule) == metadata.host)
        {
            rows.push((
                link.secret_id,
                link.key.clone(),
                link.proxy_approval,
                link.proxy_slots.clone(),
                String::new(),
                0,
                link.proxy_hosts.clone(),
            ));
            linked.push(link);
        }
    }
    // Only consult the keys already selected for this host. Unknown and
    // off-host keys get exactly the same answer, even after the last removal.
    if let Some(key) = enveil_proxy::relay::disallowed_placeholder(
        &metadata.target,
        metadata
            .headers
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_slice())),
        &metadata.nonce,
        |key| rows.iter().any(|row| row.1 == key),
    ) {
        return Err(AppError::ProxyHostNotAllowed(
            enveil_proxy::relay::host_denied_message(&key, &metadata.host),
        ));
    }
    if rows.is_empty() {
        return Err(AppError::ProxyHostNotAllowed(format!(
            "No key may be used at {}. Ask a person to review allowed hosts and restart the command.",
            metadata.host
        )));
    }
    // Compare the entire original target. Exact routes admit no queries,
    // escapes or placeholders in the path. Only headers can be substituted.
    let route = format!("{} {}{}", request.method(), metadata.host, metadata.target);
    let overrides = [
        "x-http-method-override",
        "x-http-method",
        "x-method-override",
        "x-original-url",
        "x-rewrite-url",
        "x-original-uri",
        "x-forwarded-uri",
    ]
    .iter()
    .any(|name| request.headers().contains_key(*name));
    let denied = || AppError::Forbidden("Proxy policy does not allow this method and path".into());
    let mut allowed_host = false;
    let mut used = Vec::new();
    for (secret_id, key, proxy_approval, slots, ciphertext, version, policy) in rows {
        if let Some(allowed) = &metadata.keys
            && !allowed.iter().any(|k| k == &key)
        {
            continue;
        }
        let permitted = policy.contains(&metadata.host) || (!overrides && policy.contains(&route));
        allowed_host |= permitted;
        let rule = enveil_proxy::Rule {
            placeholder: enveil_proxy::relay::placeholder(&key, &metadata.nonce),
            key,
            value: String::new(),
            hosts: vec![metadata.host.clone()],
            slots,
        };
        let probe = enveil_proxy::rules::rewrite(
            &metadata.host,
            &metadata.target,
            request.headers(),
            std::slice::from_ref(&rule),
        );
        if probe
            .as_ref()
            .is_ok_and(|p| p.applied.is_empty() && p.unchanged.is_empty())
        {
            continue;
        }
        if !permitted {
            return Err(denied());
        }
        // Checked after the route: suggesting wider slots cannot help there.
        let probe = probe
            .map_err(|denied| slot_denied(denied, linked.iter().any(|l| l.key == rule.key)))?;
        if probe.applied.is_empty() {
            continue;
        }
        used.push((secret_id, proxy_approval, rule, ciphertext, version));
    }
    if !allowed_host {
        return Err(denied());
    }
    // Validate the entire request before opening even one approval prompt.
    let mut pending = None;
    for (secret_id, proxy_approval, rule, _, _) in &used {
        if *proxy_approval
            && let Principal::Machine(identity_id) = actor
            && let Err(error) = approval::require(
                db,
                ctx,
                identity_id,
                project_id,
                environment_id,
                *secret_id,
                &rule.key,
                &metadata.host,
                source_ip,
            )
            .await
        {
            pending.get_or_insert(error);
        }
    }
    if let Some(error) = pending {
        return Err(error);
    }
    let path = enveil_proxy::rules::audit_path(&metadata.target, &metadata.nonce);
    let destination = audit::Destination {
        host: &metadata.host,
        method: &metadata.method,
        path: &path,
    };
    let mut audit_ids = Vec::new();
    let mut rules = Vec::new();
    let mut dek = None;
    for (_, _, mut rule, ciphertext, mut version) in used {
        meter(
            db,
            ctx,
            1,
            Record {
                org_id: ctx.org_id(),
                actor,
                action: AuditAction::IdentityThrottled,
                project_id: Some(project_id),
                environment_id: Some(environment_id),
                secret_key: Some(&rule.key),
                secret_version: None,
                source_ip,
            },
        )
        .await?;
        let link = linked.iter().find(|l| l.key == rule.key);
        if let Some(link) = link {
            (rule.value, version) = link.decrypt(db, ctx, master).await?;
        } else {
            if dek.is_none() {
                dek = Some(project::data_key(db, ctx, project_id, master).await?);
            }
            rule.value = decrypt_value(
                &ciphertext,
                dek.as_ref().unwrap(),
                environment_id,
                &rule.key,
            )?;
        }
        // Fail closed if usage cannot be recorded, just like plaintext reads.
        let entry = Record {
            org_id: ctx.org_id(),
            actor,
            action: AuditAction::SecretProxied,
            project_id: Some(project_id),
            environment_id: Some(environment_id),
            secret_key: Some(&rule.key),
            secret_version: Some(version),
            source_ip,
        };
        audit_ids.push(audit::record_proxy(db, entry, link.map(Link::audit), &destination).await?);
        rules.push(rule);
    }
    Ok((rules, audit_ids))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::org;
    use crate::server::test_support::seed_user;
    use enveil_core::audit::AuditAction;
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

    #[test]
    fn a_header_named_star_never_suggests_every_header() {
        let advice = |slot: &str| {
            let denied = enveil_proxy::rules::SlotDenied {
                key: "KEY".into(),
                slot: slot.into(),
                slots: vec!["auth".into()],
            };
            slot_denied(denied, false).to_string()
        };
        assert!(advice("query").contains("enveil hosts KEY --inject auth,query"));
        assert!(!advice("header:*").contains("--inject"));
    }

    #[sqlx::test]
    async fn slot_migration_preserves_only_existing_proxy_integrations(pool: PgPool) {
        let mut conn = pool.acquire().await.unwrap();
        sqlx::raw_sql(
            "CREATE TEMP TABLE secrets (key TEXT, proxy_hosts TEXT[] NOT NULL DEFAULT '{}');
            INSERT INTO secrets VALUES ('existing', '{api.example.test}'), ('inactive', '{}');",
        )
        .execute(&mut *conn)
        .await
        .unwrap();
        sqlx::raw_sql(include_str!("../../migrations/0037_proxy_slots.sql"))
            .execute(&mut *conn)
            .await
            .unwrap();
        sqlx::query("INSERT INTO secrets VALUES ('new', '{api.example.test}')")
            .execute(&mut *conn)
            .await
            .unwrap();
        let rows: Vec<Vec<String>> =
            sqlx::query_scalar("SELECT proxy_slots FROM secrets ORDER BY key")
                .fetch_all(&mut *conn)
                .await
                .unwrap();
        assert_eq!(rows[0], ["header:*", "path", "query"]);
        assert_eq!(rows[1], ["auth"]);
        assert_eq!(rows[2], ["auth"]);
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
            &[enveil_core::identity::Scope {
                project_id: project,
                environment_id: Some(dev),
                capability: enveil_core::identity::Capability::Read,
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
    async fn an_export_counts_as_reading_each_key_it_carried(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (ctx, project, dev) = fixture(&db, &master).await;
        let actor = Principal::User(ctx.user_id());
        set(
            &db,
            &ctx,
            actor,
            project,
            dev,
            "API_TOKEN",
            "v",
            &master,
            None,
        )
        .await
        .unwrap();

        export(&db, &ctx, actor, project, dev, &master, None)
            .await
            .unwrap();

        let readers = crate::server::audit::readers_of(&db, &ctx, project, "API_TOKEN", 50)
            .await
            .unwrap();
        assert_eq!(readers.len(), 1);
        assert_eq!(readers[0].action, AuditAction::EnvironmentExported);

        // A key the export did not carry was not disclosed by it.
        let others = crate::server::audit::readers_of(&db, &ctx, project, "OTHER", 50)
            .await
            .unwrap();
        assert!(others.is_empty());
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
        assert_eq!(decrypt_value(&archived, &dek, dev, "K").unwrap(), "first");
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
    async fn proxy_settings_commit_and_audit_together(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (ctx, project, dev) = fixture(&db, &master).await;
        let actor = Principal::User(ctx.user_id());
        set(
            &db, &ctx, actor, project, dev, "KEY", "fixture", &master, None,
        )
        .await
        .unwrap();
        let rules = ["GET api.example.test/status".to_owned()];
        let change = |who| {
            set_proxy_settings(
                &db,
                &ctx,
                who,
                project,
                "KEY",
                Some(&rules),
                None,
                Some(true),
                None,
            )
        };
        let settings = || async {
            sqlx::query_as::<_, (Vec<String>, bool)>(
                "SELECT proxy_hosts, proxy_approval FROM secrets WHERE key = 'KEY'",
            )
            .fetch_one(&db.pool)
            .await
            .unwrap()
        };
        let before = audit::list(&db, &ctx, 10).await.unwrap();
        assert!(matches!(
            change(Principal::Machine(Uuid::new_v4())).await,
            Err(AppError::Forbidden(_))
        ));

        // Force the approval write to fail after the host list has changed.
        sqlx::query(
            "ALTER TABLE secrets ADD CONSTRAINT reject_approval CHECK (NOT proxy_approval)",
        )
        .execute(&db.pool)
        .await
        .unwrap();
        assert!(matches!(change(actor).await, Err(AppError::Internal(_))));
        assert_eq!(settings().await, (vec![], false));
        assert_eq!(audit::list(&db, &ctx, 10).await.unwrap(), before);

        sqlx::query("ALTER TABLE secrets DROP CONSTRAINT reject_approval")
            .execute(&db.pool)
            .await
            .unwrap();
        change(actor).await.unwrap();
        assert_eq!(settings().await, (rules.to_vec(), true));
        let events = audit::list(&db, &ctx, 10).await.unwrap();
        assert_eq!(events.len(), before.len() + 2);
        for action in [
            AuditAction::SecretProxyHostsChanged,
            AuditAction::SecretProxyApprovalChanged,
        ] {
            assert!(
                events
                    .iter()
                    .any(|e| e.action == action && e.secret_key.as_deref() == Some("KEY"))
            );
        }

        // An approval-only edit leaves the current rules intact.
        set_proxy_approval(&db, &ctx, actor, project, "KEY", false, None)
            .await
            .unwrap();
        assert_eq!(settings().await, (rules.to_vec(), false));
    }

    /// What the dashboard's expiry server function calls: a project id from
    /// another tenant changes nothing and records nothing.
    #[sqlx::test]
    async fn another_organization_cannot_set_an_expiry(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (ctx, project, dev) = fixture(&db, &master).await;
        let actor = Principal::User(ctx.user_id());
        set(&db, &ctx, actor, project, dev, "KEY", "v", &master, None)
            .await
            .unwrap();

        let outsider = seed_user(&db, "outsider").await;
        let other_org = org::create_personal(&db, outsider, "outsider@example.test")
            .await
            .unwrap();
        let other_ctx = OrgContext::resolve(&db, outsider, other_org.id)
            .await
            .unwrap();
        let soon = Some(chrono::Utc::now() + chrono::Duration::days(1));
        assert!(matches!(
            set_expiry(
                &db,
                &other_ctx,
                Principal::User(outsider),
                project,
                "KEY",
                soon,
                None
            )
            .await,
            Err(AppError::NotFound)
        ));
        let changed: (Option<Ts>, i64) = sqlx::query_as(
            "SELECT (SELECT expires_at FROM secrets), \
             (SELECT COUNT(*) FROM audit_events WHERE action = 'secret_expiry_changed')",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert_eq!(changed, (None, 0));

        // The owner can, and it is on the record.
        set_expiry(&db, &ctx, actor, project, "KEY", soon, None)
            .await
            .unwrap();
        let recorded = audit::list(&db, &ctx, 10).await.unwrap();
        assert_eq!(recorded[0].action, AuditAction::SecretExpiryChanged);
        assert_eq!(recorded[0].secret_key.as_deref(), Some("KEY"));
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
    async fn history_reports_every_version_with_the_current_one_marked(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (ctx, project, dev) = fixture(&db, &master).await;
        let actor = Principal::User(ctx.user_id());

        for value in ["first", "second", "third"] {
            set(&db, &ctx, actor, project, dev, "K", value, &master, None)
                .await
                .unwrap();
        }

        let history = versions(&db, &ctx, project, dev, "K").await.unwrap();
        assert_eq!(
            history.iter().map(|v| v.version).collect::<Vec<_>>(),
            vec![3, 2, 1],
            "newest first"
        );
        assert!(history[0].is_current);
        assert!(!history[1].is_current && !history[2].is_current);
        assert_eq!(history[0].created_by, actor);
    }

    #[sqlx::test]
    async fn a_version_is_dated_when_it_took_effect_not_when_it_was_replaced(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (ctx, project, dev) = fixture(&db, &master).await;
        let actor = Principal::User(ctx.user_id());

        set(&db, &ctx, actor, project, dev, "K", "first", &master, None)
            .await
            .unwrap();
        let after_first = chrono::Utc::now();

        // A gap the database clock can resolve, so "archived at" and "written
        // at" cannot be confused for one another.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        set(&db, &ctx, actor, project, dev, "K", "second", &master, None)
            .await
            .unwrap();

        let history = versions(&db, &ctx, project, dev, "K").await.unwrap();
        let v1 = history.iter().find(|v| v.version == 1).unwrap();
        assert!(
            v1.created_at <= after_first,
            "v1 is dated when it was written ({}), not when v2 replaced it",
            v1.created_at
        );
    }

    #[sqlx::test]
    async fn a_history_listing_discloses_nothing(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (ctx, project, dev) = fixture(&db, &master).await;
        let actor = Principal::User(ctx.user_id());
        set(
            &db, &ctx, actor, project, dev, "K", "sk_live", &master, None,
        )
        .await
        .unwrap();

        versions(&db, &ctx, project, dev, "K").await.unwrap();

        // Reading a history is not reading a secret, and the trail should not
        // claim otherwise.
        let events = crate::server::audit::list(&db, &ctx, 50).await.unwrap();
        assert!(
            !events.iter().any(|e| e.action == AuditAction::SecretRead),
            "listing versions must not record a disclosure"
        );
    }

    #[sqlx::test]
    async fn an_old_value_can_be_read_back_and_is_recorded_with_its_version(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (ctx, project, dev) = fixture(&db, &master).await;
        let actor = Principal::User(ctx.user_id());

        set(&db, &ctx, actor, project, dev, "K", "old", &master, None)
            .await
            .unwrap();
        set(&db, &ctx, actor, project, dev, "K", "new", &master, None)
            .await
            .unwrap();

        let recovered = version_value(&db, &ctx, actor, project, dev, "K", 1, &master, None)
            .await
            .unwrap();
        assert_eq!(recovered, "old");

        let events = crate::server::audit::list(&db, &ctx, 50).await.unwrap();
        let read = events
            .iter()
            .find(|e| e.action == AuditAction::SecretRead)
            .expect("reaching into the archive is a disclosure");
        assert_eq!(
            read.secret_version,
            Some(1),
            "the trail must say which value was seen, not just which key"
        );
    }

    #[sqlx::test]
    async fn rolling_back_restores_the_value_without_disclosing_it(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (ctx, project, dev) = fixture(&db, &master).await;
        let actor = Principal::User(ctx.user_id());

        set(&db, &ctx, actor, project, dev, "K", "good", &master, None)
            .await
            .unwrap();
        set(
            &db,
            &ctx,
            actor,
            project,
            dev,
            "K",
            "broke-prod",
            &master,
            None,
        )
        .await
        .unwrap();

        let restored = rollback(&db, &ctx, actor, project, dev, "K", 1, None)
            .await
            .unwrap();
        assert_eq!(restored, 3, "a rollback moves forward, it does not rewind");

        // Reading it back is a separate, audited act; the rollback itself
        // returned only a version number.
        assert_eq!(
            get(&db, &ctx, actor, project, dev, "K", &master, None)
                .await
                .unwrap(),
            "good"
        );

        let history = versions(&db, &ctx, project, dev, "K").await.unwrap();
        assert_eq!(
            history.iter().map(|v| v.version).collect::<Vec<_>>(),
            vec![3, 2, 1],
            "the broken value stays in the record rather than being erased"
        );
    }

    #[sqlx::test]
    async fn rolling_back_to_the_current_version_is_refused(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (ctx, project, dev) = fixture(&db, &master).await;
        let actor = Principal::User(ctx.user_id());
        set(&db, &ctx, actor, project, dev, "K", "only", &master, None)
            .await
            .unwrap();

        // Allowing it would append a version identical to the one before it and
        // make the history harder to read for no gain.
        let err = rollback(&db, &ctx, actor, project, dev, "K", 1, None)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Validation(_)), "got {err:?}");
    }

    #[sqlx::test]
    async fn another_organization_cannot_read_or_roll_back_a_history(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (ctx, project, dev) = fixture(&db, &master).await;
        let owner = Principal::User(ctx.user_id());
        set(&db, &ctx, owner, project, dev, "K", "a", &master, None)
            .await
            .unwrap();
        set(&db, &ctx, owner, project, dev, "K", "b", &master, None)
            .await
            .unwrap();

        let outsider = seed_user(&db, "outsider").await;
        let other = org::create_personal(&db, outsider, "outsider@example.test")
            .await
            .unwrap();
        let other_ctx = OrgContext::resolve(&db, outsider, other.id).await.unwrap();
        let intruder = Principal::User(outsider);

        assert!(matches!(
            versions(&db, &other_ctx, project, dev, "K").await,
            Err(AppError::NotFound)
        ));
        assert!(matches!(
            version_value(
                &db, &other_ctx, intruder, project, dev, "K", 1, &master, None
            )
            .await,
            Err(AppError::NotFound)
        ));
        assert!(matches!(
            rollback(&db, &other_ctx, intruder, project, dev, "K", 1, None).await,
            Err(AppError::NotFound)
        ));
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
        delete(&db, &ctx, actor, project, None, "GONE", None)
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

    #[sqlx::test]
    async fn deleting_in_one_environment_leaves_the_others(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (ctx, project, dev) = fixture(&db, &master).await;
        let prod = project::environments(&db, &ctx, project)
            .await
            .unwrap()
            .into_iter()
            .find(|e| e.slug == "prod")
            .unwrap()
            .id;
        let actor = Principal::User(ctx.user_id());

        for env in [dev, prod] {
            set(&db, &ctx, actor, project, env, "KEY", "v1", &master, None)
                .await
                .unwrap();
        }
        delete(&db, &ctx, actor, project, Some(dev), "KEY", None)
            .await
            .unwrap();

        assert!(matches!(
            get(&db, &ctx, actor, project, dev, "KEY", &master, None).await,
            Err(AppError::NotFound)
        ));
        let kept = get(&db, &ctx, actor, project, prod, "KEY", &master, None)
            .await
            .unwrap();
        assert_eq!(kept, "v1");

        // Deleting the last environment removes it from the active list, while
        // keeping both environments recoverable until the retention window passes.
        delete(&db, &ctx, actor, project, Some(prod), "KEY", None)
            .await
            .unwrap();
        assert!(list(&db, &ctx, project).await.unwrap().is_empty());
        assert_eq!(deleted(&db, &ctx, project, None).await.unwrap().len(), 2);

        // Once the retention window passes, maintenance purges both rows and
        // the orphaned key.
        sqlx::query("UPDATE secret_values SET deleted_at = NOW() - INTERVAL '31 days'")
            .execute(&db.pool)
            .await
            .unwrap();
        assert_eq!(purge_deleted(&db).await.unwrap(), 2);
        let keys: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM secrets WHERE project_id = $1")
            .bind(project)
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(keys, 0);
    }

    #[sqlx::test]
    async fn a_name_that_runs_code_can_be_deleted_but_not_brought_back(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (ctx, project, dev) = fixture(&db, &master).await;
        let actor = Principal::User(ctx.user_id());
        let refused = |result: Result<i32, AppError>| {
            assert!(matches!(result, Err(AppError::Validation(_))), "{result:?}");
        };

        refused(set(&db, &ctx, actor, project, dev, "PATH", "v", &master, None).await);

        // One that an earlier server stored. Values are bound to their key, so
        // only its listing and deletion are of interest here.
        for value in ["v1", "v2"] {
            set(&db, &ctx, actor, project, dev, "OLD", value, &master, None)
                .await
                .unwrap();
        }
        sqlx::query("UPDATE secrets SET key = 'PATH' WHERE key = 'OLD'")
            .execute(&db.pool)
            .await
            .unwrap();
        refused(rollback(&db, &ctx, actor, project, dev, "PATH", 1, None).await);
        delete(&db, &ctx, actor, project, Some(dev), "PATH", None)
            .await
            .unwrap();
        refused(undelete(&db, &ctx, actor, project, dev, "PATH", None).await);
    }

    #[sqlx::test]
    async fn a_deleted_secret_can_be_restored_without_disclosing_it(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (ctx, project, dev) = fixture(&db, &master).await;
        let actor = Principal::User(ctx.user_id());

        set(
            &db, &ctx, actor, project, dev, "API_KEY", "v1", &master, None,
        )
        .await
        .unwrap();
        set(
            &db, &ctx, actor, project, dev, "API_KEY", "v2", &master, None,
        )
        .await
        .unwrap();
        delete(&db, &ctx, actor, project, Some(dev), "API_KEY", None)
            .await
            .unwrap();

        assert!(matches!(
            get(&db, &ctx, actor, project, dev, "API_KEY", &master, None).await,
            Err(AppError::NotFound)
        ));
        let trash = deleted(&db, &ctx, project, Some(dev)).await.unwrap();
        assert_eq!(trash.len(), 1);
        assert_eq!(trash[0].key, "API_KEY");
        assert_eq!(trash[0].version, 2);

        let restored = undelete(&db, &ctx, actor, project, dev, "API_KEY", None)
            .await
            .unwrap();
        assert_eq!(restored, 2);
        assert!(
            deleted(&db, &ctx, project, Some(dev))
                .await
                .unwrap()
                .is_empty()
        );

        // Restoring did not record a disclosure; the history and current value
        // are both intact.
        let events = crate::server::audit::list(&db, &ctx, 50).await.unwrap();
        assert!(
            events
                .iter()
                .any(|e| e.action == AuditAction::SecretRestored)
        );
        assert!(!events.iter().any(|e| e.action.discloses_secrets()));
        assert_eq!(
            get(&db, &ctx, actor, project, dev, "API_KEY", &master, None)
                .await
                .unwrap(),
            "v2"
        );
        assert_eq!(
            versions(&db, &ctx, project, dev, "API_KEY")
                .await
                .unwrap()
                .len(),
            2
        );
    }

    #[sqlx::test]
    async fn setting_an_expired_deleted_secret_drops_its_expired_history(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (ctx, project, dev) = fixture(&db, &master).await;
        let actor = Principal::User(ctx.user_id());

        set(&db, &ctx, actor, project, dev, "OLD", "v1", &master, None)
            .await
            .unwrap();
        set(&db, &ctx, actor, project, dev, "OLD", "v2", &master, None)
            .await
            .unwrap();
        delete(&db, &ctx, actor, project, Some(dev), "OLD", None)
            .await
            .unwrap();

        // Past the 30-day retention window, before maintenance has purged it.
        sqlx::query("UPDATE secret_values SET deleted_at = NOW() - INTERVAL '31 days'")
            .execute(&db.pool)
            .await
            .unwrap();
        assert!(matches!(
            undelete(&db, &ctx, actor, project, dev, "OLD", None).await,
            Err(AppError::NotFound)
        ));

        // Recreating the key must start fresh at v1 and drop expired versions.
        let version = set(
            &db, &ctx, actor, project, dev, "OLD", "fresh", &master, None,
        )
        .await
        .unwrap();
        assert_eq!(version, 1);
        let history = versions(&db, &ctx, project, dev, "OLD").await.unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].version, 1);
        assert_eq!(
            get(&db, &ctx, actor, project, dev, "OLD", &master, None)
                .await
                .unwrap(),
            "fresh"
        );
    }

    #[sqlx::test]
    async fn concurrent_first_writes_each_get_their_own_version(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (ctx, project, dev) = fixture(&db, &master).await;
        let actor = Principal::User(ctx.user_id());

        let writes = (0..8).map(|i| {
            let (db, ctx) = (db.clone(), ctx.clone());
            tokio::spawn(async move {
                set(
                    &db,
                    &ctx,
                    actor,
                    project,
                    dev,
                    "RACE",
                    &format!("v{i}"),
                    &master,
                    None,
                )
                .await
                .unwrap()
            })
        });
        let mut versions = Vec::new();
        for write in writes {
            versions.push(write.await.unwrap());
        }
        versions.sort();
        // No value lost: every write got a distinct version, the others archived.
        assert_eq!(versions, (1..=8).collect::<Vec<_>>());
    }

    #[sqlx::test]
    async fn a_read_that_cannot_be_audited_is_refused(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (ctx, project, dev) = fixture(&db, &master).await;
        let actor = Principal::User(ctx.user_id());
        set(
            &db, &ctx, actor, project, dev, "KEY", "value", &master, None,
        )
        .await
        .unwrap();

        // Stand-in for a full disk or a failing audit table.
        sqlx::query("DROP TABLE audit_events CASCADE")
            .execute(&db.pool)
            .await
            .unwrap();

        assert!(
            get(&db, &ctx, actor, project, dev, "KEY", &master, None)
                .await
                .is_err()
        );
        assert!(
            export(&db, &ctx, actor, project, dev, &master, None)
                .await
                .is_err()
        );
    }

    /// A team project with a value in dev and prod, and a context per role.
    async fn team_fixture(
        db: &Database,
        master: &[u8; 32],
    ) -> (OrgContext, OrgContext, OrgContext, Uuid, Uuid, Uuid) {
        use crate::models::org::Role;
        let owner = seed_user(db, "owner").await;
        let admin = seed_user(db, "admin").await;
        let member = seed_user(db, "member").await;
        let team = org::create(db, owner, "Acme").await.unwrap();
        org::add_member(db, team.id, admin, Role::Admin)
            .await
            .unwrap();
        org::add_member(db, team.id, member, Role::Member)
            .await
            .unwrap();
        let owner = OrgContext::resolve(db, owner, team.id).await.unwrap();
        let admin = OrgContext::resolve(db, admin, team.id).await.unwrap();
        let member = OrgContext::resolve(db, member, team.id).await.unwrap();
        let project = project::create(db, &owner, "Acme API", None, master)
            .await
            .unwrap();
        let envs = project::environments(db, &owner, project.id).await.unwrap();
        let dev = envs.iter().find(|e| e.slug == "dev").unwrap().id;
        let prod = envs.iter().find(|e| e.slug == "prod").unwrap().id;
        for environment in [dev, prod] {
            set(
                db,
                &owner,
                Principal::User(owner.user_id()),
                project.id,
                environment,
                "DATABASE_URL",
                "postgres://seeded",
                master,
                None,
            )
            .await
            .unwrap();
        }
        (owner, admin, member, project.id, dev, prod)
    }

    fn assert_protected(result: Result<impl std::fmt::Debug, AppError>) {
        match result {
            Err(AppError::Forbidden(message)) => assert_eq!(
                message,
                "Production is protected: only admins can read or change its values"
            ),
            other => panic!("expected the protection refusal, got {other:?}"),
        }
    }

    #[sqlx::test]
    async fn a_member_sees_keys_but_not_values_in_a_protected_environment(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (_, _, member, project, dev, prod) = team_fixture(&db, &master).await;
        let actor = Principal::User(member.user_id());

        assert_protected(
            get(
                &db,
                &member,
                actor,
                project,
                prod,
                "DATABASE_URL",
                &master,
                None,
            )
            .await,
        );
        assert_protected(
            set(
                &db,
                &member,
                actor,
                project,
                prod,
                "DATABASE_URL",
                "x",
                &master,
                None,
            )
            .await,
        );
        assert_protected(export(&db, &member, actor, project, prod, &master, None).await);
        assert_protected(
            version_value(
                &db,
                &member,
                actor,
                project,
                prod,
                "DATABASE_URL",
                1,
                &master,
                None,
            )
            .await,
        );
        assert_protected(delete(&db, &member, actor, project, None, "DATABASE_URL", None).await);
        assert_protected(
            set_proxy_hosts(&db, &member, actor, project, "DATABASE_URL", &[], None).await,
        );

        assert_protected(
            set_proxy_slots(
                &db,
                &member,
                actor,
                project,
                "DATABASE_URL",
                &["query".into()],
                None,
            )
            .await,
        );

        // Metadata stays visible, and unprotected environments are untouched.
        assert_eq!(list(&db, &member, project).await.unwrap().len(), 1);
        assert_eq!(
            versions(&db, &member, project, prod, "DATABASE_URL")
                .await
                .unwrap()
                .len(),
            1
        );
        set(
            &db,
            &member,
            actor,
            project,
            dev,
            "DATABASE_URL",
            "dev",
            &master,
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            get(
                &db,
                &member,
                actor,
                project,
                dev,
                "DATABASE_URL",
                &master,
                None
            )
            .await
            .unwrap(),
            "dev"
        );
    }

    #[sqlx::test]
    async fn an_admin_reads_and_writes_a_protected_environment(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (_, admin, _, project, _, prod) = team_fixture(&db, &master).await;
        let actor = Principal::User(admin.user_id());

        set(
            &db,
            &admin,
            actor,
            project,
            prod,
            "DATABASE_URL",
            "rotated",
            &master,
            None,
        )
        .await
        .unwrap();
        let value = get(
            &db,
            &admin,
            actor,
            project,
            prod,
            "DATABASE_URL",
            &master,
            None,
        )
        .await
        .unwrap();
        assert_eq!(value, "rotated");
    }

    /// The check is on the actor: a machine identity is unaffected even when
    /// the context it acts through is a Member's.
    #[sqlx::test]
    async fn a_machine_identity_is_unaffected_by_protection(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (owner, _, member, project, _, prod) = team_fixture(&db, &master).await;
        let agent = crate::server::machine_identity::create(
            &db,
            &owner,
            "deployer",
            &[enveil_core::identity::Scope {
                project_id: project,
                environment_id: Some(prod),
                capability: enveil_core::identity::Capability::Write,
            }],
            None,
            None,
            None,
        )
        .await
        .unwrap()
        .identity
        .id;
        let actor = Principal::Machine(agent);

        set(
            &db,
            &member,
            actor,
            project,
            prod,
            "DATABASE_URL",
            "machine",
            &master,
            None,
        )
        .await
        .unwrap();
        let value = get(
            &db,
            &member,
            actor,
            project,
            prod,
            "DATABASE_URL",
            &master,
            None,
        )
        .await
        .unwrap();
        assert_eq!(value, "machine");
    }

    // ---- Linked secrets ----

    /// An organization with an app project and a `shared` project, an owner
    /// context, and the `prod` environment of each.
    struct Linked {
        ctx: OrgContext,
        master: [u8; 32],
        app: Uuid,
        app_prod: Uuid,
        shared: Uuid,
        shared_prod: Uuid,
    }

    async fn linked_fixture(db: &Database) -> Linked {
        let master = crypto::encryption::generate_key();
        let owner = seed_user(db, "owner").await;
        let team = org::create(db, owner, "Acme").await.unwrap();
        let ctx = OrgContext::resolve(db, owner, team.id).await.unwrap();
        let app = project::create(db, &ctx, "Smiet", None, &master)
            .await
            .unwrap()
            .id;
        let shared = project::create(db, &ctx, "Shared", None, &master)
            .await
            .unwrap()
            .id;
        let prod = |project| {
            let ctx = &ctx;
            async move {
                project::environment_by_slug(db, ctx, project, "prod")
                    .await
                    .unwrap()
                    .id
            }
        };
        let (app_prod, shared_prod) = (prod(app).await, prod(shared).await);
        set(
            db,
            &ctx,
            Principal::User(owner),
            shared,
            shared_prod,
            "SMTP_PASSWORD",
            "first",
            &master,
            None,
        )
        .await
        .unwrap();
        Linked {
            ctx,
            master,
            app,
            app_prod,
            shared,
            shared_prod,
        }
    }

    impl Linked {
        fn owner(&self) -> Principal {
            Principal::User(self.ctx.user_id())
        }

        /// Link `key` in app/prod to shared/prod:SMTP_PASSWORD.
        async fn link(&self, db: &Database, key: &str) -> Result<(), AppError> {
            link(
                db,
                &self.ctx,
                self.owner(),
                self.app,
                self.app_prod,
                key,
                self.shared,
                self.shared_prod,
                "SMTP_PASSWORD",
                false,
                None,
            )
            .await
        }
    }

    #[sqlx::test]
    async fn a_link_reads_the_source_and_follows_its_rotation(pool: PgPool) {
        let db = Database::from_pool(pool);
        let f = linked_fixture(&db).await;
        // The key may differ from the source's.
        f.link(&db, "MAIL_PASSWORD").await.unwrap();
        set(
            &db,
            &f.ctx,
            f.owner(),
            f.app,
            f.app_prod,
            "OWN",
            "mine",
            &f.master,
            None,
        )
        .await
        .unwrap();

        let get_it = || {
            get(
                &db,
                &f.ctx,
                f.owner(),
                f.app,
                f.app_prod,
                "MAIL_PASSWORD",
                &f.master,
                None,
            )
        };
        assert_eq!(get_it().await.unwrap(), "first");
        let exported = export(&db, &f.ctx, f.owner(), f.app, f.app_prod, &f.master, None)
            .await
            .unwrap();
        assert_eq!(exported.len(), 2);
        assert_eq!(exported["MAIL_PASSWORD"], "first");
        assert_eq!(exported["OWN"], "mine");

        // Rotated once, at the source; the app reads the new value.
        set(
            &db,
            &f.ctx,
            f.owner(),
            f.shared,
            f.shared_prod,
            "SMTP_PASSWORD",
            "second",
            &f.master,
            None,
        )
        .await
        .unwrap();
        assert_eq!(get_it().await.unwrap(), "second");

        // Nothing was copied into the app project.
        let copied: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM secret_values v JOIN secrets s ON s.id = v.secret_id \
             WHERE s.project_id = $1",
        )
        .bind(f.app)
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert_eq!(copied, 1, "only OWN holds a value in the app");

        // The listing names the source and holds no value.
        let listed = list(&db, &f.ctx, f.app).await.unwrap();
        let linked = listed.iter().find(|s| s.key == "MAIL_PASSWORD").unwrap();
        assert!(linked.set_in.is_empty());
        assert_eq!(linked.links.len(), 1);
        assert_eq!(linked.links[0].environment_id, f.app_prod);
        assert_eq!(linked.links[0].source(), "shared/prod:SMTP_PASSWORD");
        assert!(!format!("{listed:?}").contains("second"));
    }

    #[sqlx::test]
    async fn an_identity_scoped_to_the_app_reads_through_the_link_but_not_the_source(pool: PgPool) {
        use crate::server::api_auth::{Caller, MachineAuth};
        use enveil_core::identity::{Capability, Scope};

        let db = Database::from_pool(pool);
        let f = linked_fixture(&db).await;
        f.link(&db, "SMTP_PASSWORD").await.unwrap();
        let minted = machine_identity::create(
            &db,
            &f.ctx,
            "smiet-sync",
            &[Scope {
                project_id: f.app,
                environment_id: Some(f.app_prod),
                capability: Capability::Read,
            }],
            None,
            None,
            None,
        )
        .await
        .unwrap();
        let (identity, org) = machine_identity::authenticate(&db, &minted.token)
            .await
            .unwrap();
        let caller = Caller::Machine(Box::new(MachineAuth { identity, org }));

        // The front ends' scope check: the source project does not exist for it.
        assert!(matches!(
            crate::server::access::environment_for(
                &db,
                &caller,
                "shared",
                "prod",
                Capability::Read
            )
            .await,
            Err(AppError::NotFound)
        ));
        let (app, prod) =
            crate::server::access::environment_for(&db, &caller, "smiet", "prod", Capability::Read)
                .await
                .unwrap();
        let value = get(
            &db,
            caller.org(),
            caller.principal(),
            app.id,
            prod.id,
            "SMTP_PASSWORD",
            &f.master,
            Some("203.0.113.9"),
        )
        .await
        .unwrap();
        assert_eq!(value, "first");
        let exported = export(
            &db,
            caller.org(),
            caller.principal(),
            app.id,
            prod.id,
            &f.master,
            None,
        )
        .await
        .unwrap();
        assert_eq!(exported["SMTP_PASSWORD"], "first");

        // Recorded against the app's environment, with the source named...
        let (project_id, environment_id, linked_from): (Uuid, Uuid, serde_json::Value) =
            sqlx::query_as(
                "SELECT project_id, environment_id, linked_from FROM audit_events \
                 WHERE action = 'secret_read'",
            )
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!((project_id, environment_id), (f.app, f.app_prod));
        assert_eq!(
            linked_from,
            serde_json::json!([{
                "key": "SMTP_PASSWORD",
                "project_id": f.shared,
                "environment_id": f.shared_prod,
                "source_key": "SMTP_PASSWORD",
            }])
        );
        // ...so "who has read it" finds both reads under the source too.
        let readers = audit::readers_of(&db, &f.ctx, f.shared, "SMTP_PASSWORD", 50)
            .await
            .unwrap();
        assert_eq!(readers.len(), 2);
        assert!(
            readers
                .iter()
                .all(|r| r.actor == caller.principal() && r.project_id == Some(f.app))
        );
    }

    #[sqlx::test]
    async fn only_a_person_who_is_an_admin_can_link(pool: PgPool) {
        let db = Database::from_pool(pool);
        let f = linked_fixture(&db).await;

        let member = seed_user(&db, "member").await;
        org::add_member(&db, f.ctx.org_id(), member, Role::Member)
            .await
            .unwrap();
        let member_ctx = OrgContext::resolve(&db, member, f.ctx.org_id())
            .await
            .unwrap();
        // shared/dev is not protected, so this is the role alone refusing.
        let shared_dev = project::environment_by_slug(&db, &f.ctx, f.shared, "dev")
            .await
            .unwrap()
            .id;
        set(
            &db,
            &f.ctx,
            f.owner(),
            f.shared,
            shared_dev,
            "SMTP_PASSWORD",
            "dev",
            &f.master,
            None,
        )
        .await
        .unwrap();
        let app_dev = project::environment_by_slug(&db, &f.ctx, f.app, "dev")
            .await
            .unwrap()
            .id;
        let by_member = link(
            &db,
            &member_ctx,
            Principal::User(member),
            f.app,
            app_dev,
            "SMTP_PASSWORD",
            f.shared,
            shared_dev,
            "SMTP_PASSWORD",
            false,
            None,
        )
        .await;
        assert!(
            matches!(by_member, Err(AppError::Forbidden(_))),
            "{by_member:?}"
        );

        // A machine identity minted by the owner carries the owner's context,
        // and is still refused.
        let agent = machine_identity::create(
            &db,
            &f.ctx,
            "agent",
            &[enveil_core::identity::Scope {
                project_id: f.app,
                environment_id: None,
                capability: enveil_core::identity::Capability::Write,
            }],
            None,
            None,
            None,
        )
        .await
        .unwrap()
        .identity
        .id;
        let by_machine = link(
            &db,
            &f.ctx,
            Principal::Machine(agent),
            f.app,
            f.app_prod,
            "SMTP_PASSWORD",
            f.shared,
            f.shared_prod,
            "SMTP_PASSWORD",
            false,
            None,
        )
        .await;
        assert!(
            matches!(by_machine, Err(AppError::Forbidden(_))),
            "{by_machine:?}"
        );

        let links: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM secret_links")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(links, 0);
    }

    #[sqlx::test]
    async fn a_link_to_a_link_or_to_another_organization_is_refused(pool: PgPool) {
        let db = Database::from_pool(pool);
        let f = linked_fixture(&db).await;
        f.link(&db, "SMTP_PASSWORD").await.unwrap();

        // No chains: app/prod:SMTP_PASSWORD is a link, not a value.
        let other = project::create(&db, &f.ctx, "Entitle", None, &f.master)
            .await
            .unwrap()
            .id;
        let other_prod = project::environment_by_slug(&db, &f.ctx, other, "prod")
            .await
            .unwrap()
            .id;
        let chained = link(
            &db,
            &f.ctx,
            f.owner(),
            other,
            other_prod,
            "SMTP_PASSWORD",
            f.app,
            f.app_prod,
            "SMTP_PASSWORD",
            false,
            None,
        )
        .await;
        match chained {
            Err(AppError::Validation(message)) => {
                assert!(message.contains("shared/prod:SMTP_PASSWORD"), "{message}")
            }
            other => panic!("expected a refusal, got {other:?}"),
        }

        // Another organization's project is not found, from either end.
        let outsider = seed_user(&db, "outsider").await;
        let foreign = org::create(&db, outsider, "Other").await.unwrap();
        let foreign_ctx = OrgContext::resolve(&db, outsider, foreign.id)
            .await
            .unwrap();
        let theirs = project::create(&db, &foreign_ctx, "Theirs", None, &f.master)
            .await
            .unwrap()
            .id;
        let theirs_prod = project::environment_by_slug(&db, &foreign_ctx, theirs, "prod")
            .await
            .unwrap()
            .id;
        let into_foreign = link(
            &db,
            &foreign_ctx,
            Principal::User(outsider),
            theirs,
            theirs_prod,
            "SMTP_PASSWORD",
            f.shared,
            f.shared_prod,
            "SMTP_PASSWORD",
            false,
            None,
        )
        .await;
        assert!(
            matches!(into_foreign, Err(AppError::NotFound)),
            "{into_foreign:?}"
        );
        let from_foreign = link(
            &db,
            &f.ctx,
            f.owner(),
            f.app,
            f.app_prod,
            "OTHER",
            theirs,
            theirs_prod,
            "SMTP_PASSWORD",
            false,
            None,
        )
        .await;
        assert!(
            matches!(from_foreign, Err(AppError::NotFound)),
            "{from_foreign:?}"
        );
    }

    #[sqlx::test]
    async fn a_linked_key_takes_no_value_history_or_rollback_of_its_own(pool: PgPool) {
        let db = Database::from_pool(pool);
        let f = linked_fixture(&db).await;
        f.link(&db, "SMTP_PASSWORD").await.unwrap();

        let refused = set(
            &db,
            &f.ctx,
            f.owner(),
            f.app,
            f.app_prod,
            "SMTP_PASSWORD",
            "overwrite",
            &f.master,
            None,
        )
        .await;
        match refused {
            Err(AppError::Conflict(message)) => {
                assert!(message.contains("shared/prod:SMTP_PASSWORD"), "{message}")
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
        assert!(matches!(
            versions(&db, &f.ctx, f.app, f.app_prod, "SMTP_PASSWORD").await,
            Err(AppError::Conflict(_))
        ));
        assert!(matches!(
            rollback(
                &db,
                &f.ctx,
                f.owner(),
                f.app,
                f.app_prod,
                "SMTP_PASSWORD",
                1,
                None
            )
            .await,
            Err(AppError::Conflict(_))
        ));
        assert!(matches!(
            set_proxy_hosts(&db, &f.ctx, f.owner(), f.app, "SMTP_PASSWORD", &[], None).await,
            Err(AppError::Conflict(_))
        ));
        // And a link is not laid over a value: delete the value first.
        assert!(matches!(
            link(
                &db,
                &f.ctx,
                f.owner(),
                f.shared,
                f.shared_prod,
                "SMTP_PASSWORD",
                f.shared,
                f.shared_prod,
                "SMTP_PASSWORD",
                false,
                None
            )
            .await,
            Err(AppError::Conflict(_))
        ));
        // The source is untouched.
        assert_eq!(
            get(
                &db,
                &f.ctx,
                f.owner(),
                f.shared,
                f.shared_prod,
                "SMTP_PASSWORD",
                &f.master,
                None
            )
            .await
            .unwrap(),
            "first"
        );
    }

    #[sqlx::test]
    async fn a_linked_source_cannot_be_deleted_and_unlinking_leaves_it(pool: PgPool) {
        let db = Database::from_pool(pool);
        let f = linked_fixture(&db).await;
        f.link(&db, "SMTP_PASSWORD").await.unwrap();

        for environment in [Some(f.shared_prod), None] {
            match delete(
                &db,
                &f.ctx,
                f.owner(),
                f.shared,
                environment,
                "SMTP_PASSWORD",
                None,
            )
            .await
            {
                Err(AppError::Conflict(message)) => {
                    assert!(message.contains("smiet/prod:SMTP_PASSWORD"), "{message}")
                }
                other => panic!("expected a refusal, got {other:?}"),
            }
        }
        match project::delete(&db, &f.ctx, f.shared).await {
            Err(AppError::Conflict(message)) => {
                assert!(message.contains("smiet/prod:SMTP_PASSWORD"), "{message}")
            }
            other => panic!("expected a refusal, got {other:?}"),
        }

        // Unlinking removes the link only.
        delete(
            &db,
            &f.ctx,
            f.owner(),
            f.app,
            Some(f.app_prod),
            "SMTP_PASSWORD",
            None,
        )
        .await
        .unwrap();
        assert!(matches!(
            get(
                &db,
                &f.ctx,
                f.owner(),
                f.app,
                f.app_prod,
                "SMTP_PASSWORD",
                &f.master,
                None
            )
            .await,
            Err(AppError::NotFound)
        ));
        assert_eq!(
            get(
                &db,
                &f.ctx,
                f.owner(),
                f.shared,
                f.shared_prod,
                "SMTP_PASSWORD",
                &f.master,
                None
            )
            .await
            .unwrap(),
            "first"
        );
        assert!(list(&db, &f.ctx, f.app).await.unwrap().is_empty());

        // Both ends of the standing grant are on the record, naming the source.
        let rows: Vec<(String, Uuid, Uuid, serde_json::Value)> = sqlx::query_as(
            "SELECT action, project_id, environment_id, linked_from FROM audit_events \
             WHERE action IN ('secret_linked', 'secret_unlinked') ORDER BY occurred_at",
        )
        .fetch_all(&db.pool)
        .await
        .unwrap();
        let source = serde_json::json!([{
            "key": "SMTP_PASSWORD",
            "project_id": f.shared,
            "environment_id": f.shared_prod,
            "source_key": "SMTP_PASSWORD",
        }]);
        assert_eq!(
            rows,
            vec![
                ("secret_linked".into(), f.app, f.app_prod, source.clone()),
                ("secret_unlinked".into(), f.app, f.app_prod, source),
            ]
        );

        // With the link gone, the source can go.
        delete(
            &db,
            &f.ctx,
            f.owner(),
            f.shared,
            None,
            "SMTP_PASSWORD",
            None,
        )
        .await
        .unwrap();
        assert!(matches!(
            f.link(&db, "SMTP_PASSWORD").await,
            Err(AppError::Validation(_))
        ));
        undelete(
            &db,
            &f.ctx,
            f.owner(),
            f.shared,
            f.shared_prod,
            "SMTP_PASSWORD",
            None,
        )
        .await
        .unwrap();
        f.link(&db, "SMTP_PASSWORD").await.unwrap();
    }

    #[sqlx::test]
    async fn a_dangling_link_fails_the_read_and_the_whole_export(pool: PgPool) {
        let db = Database::from_pool(pool);
        let f = linked_fixture(&db).await;
        f.link(&db, "SMTP_PASSWORD").await.unwrap();
        set(
            &db,
            &f.ctx,
            f.owner(),
            f.app,
            f.app_prod,
            "OWN",
            "mine",
            &f.master,
            None,
        )
        .await
        .unwrap();

        // The foreign key keeps the source from going...
        assert!(
            sqlx::query("DELETE FROM secret_values WHERE environment_id = $1")
                .bind(f.shared_prod)
                .execute(&db.pool)
                .await
                .is_err()
        );
        // ...so take it away to see that a dangling link is an error, not an
        // empty value or a missing key.
        sqlx::query("ALTER TABLE secret_links DROP CONSTRAINT secret_links_source_secret_id_source_environment_id_fkey")
            .execute(&db.pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM secret_values WHERE environment_id = $1")
            .bind(f.shared_prod)
            .execute(&db.pool)
            .await
            .unwrap();

        let read = get(
            &db,
            &f.ctx,
            f.owner(),
            f.app,
            f.app_prod,
            "SMTP_PASSWORD",
            &f.master,
            None,
        )
        .await;
        match read {
            Err(AppError::Conflict(message)) => assert!(
                message.contains("SMTP_PASSWORD") && message.contains("shared/prod"),
                "{message}"
            ),
            other => panic!("expected an error, got {other:?}"),
        }
        // What `k8s-sync` reads: it must fail, not write a Secret without the key.
        assert!(matches!(
            export(&db, &f.ctx, f.owner(), f.app, f.app_prod, &f.master, None).await,
            Err(AppError::Conflict(_))
        ));
    }

    #[sqlx::test]
    async fn proxy_audits_the_original_path_or_refuses_injection(pool: PgPool) {
        let db = Database::from_pool(pool);
        let master = crypto::encryption::generate_key();
        let (ctx, project, dev) = fixture(&db, &master).await;
        let actor = Principal::User(ctx.user_id());
        let nonce = enveil_proxy::relay::nonce();
        let host = "api.example.test";
        for key in ["KEY", "SECOND"] {
            set(
                &db, &ctx, actor, project, dev, key, "private", &master, None,
            )
            .await
            .unwrap();
            set_proxy_hosts(&db, &ctx, actor, project, key, &[host.into()], None)
                .await
                .unwrap();
            set_proxy_slots(&db, &ctx, actor, project, key, &["path".into()], None)
                .await
                .unwrap();
        }
        let first = enveil_proxy::relay::placeholder("KEY", &nonce);
        let second = enveil_proxy::relay::placeholder("SECOND", &nonce).replace('_', "%5f");
        let meta = enveil_proxy::relay::Metadata {
            host: host.into(),
            method: "POST".into(),
            target: format!("/v1/{first}/{second}?token=private"),
            headers: vec![],
            nonce,
            keys: None,
        };
        let request = meta.request().unwrap();
        let inject = || {
            proxy_rules(
                &db, &ctx, actor, project, dev, &master, &meta, &request, None,
            )
        };
        let (_, ids) = inject().await.unwrap();
        assert_eq!(ids.len(), 2);
        for event in audit::list(&db, &ctx, 50).await.unwrap() {
            if ids.contains(&event.id) {
                assert_eq!(event.proxy_host.as_deref(), Some(host));
                assert_eq!(event.proxy_method.as_deref(), Some("POST"));
                assert_eq!(event.proxy_path.as_deref(), Some("/v1/{KEY}/{SECOND}"));
            } else {
                assert!(
                    event.proxy_host.is_none()
                        && event.proxy_method.is_none()
                        && event.proxy_path.is_none()
                );
            }
            assert_eq!(event.upstream_status, None);
        }
        audit::upstream_status(&db, &ids, 404).await;
        let events = audit::list(&db, &ctx, 50).await.unwrap();
        assert_eq!(
            events
                .iter()
                .filter(|e| e.upstream_status == Some(404))
                .count(),
            2
        );

        sqlx::query("DROP TABLE audit_events CASCADE")
            .execute(&db.pool)
            .await
            .unwrap();
        assert!(matches!(inject().await, Err(AppError::Internal(_))));
    }

    #[sqlx::test]
    async fn the_proxy_injects_a_link_with_its_sources_hosts(pool: PgPool) {
        let db = Database::from_pool(pool);
        let f = linked_fixture(&db).await;
        set_proxy_hosts(
            &db,
            &f.ctx,
            f.owner(),
            f.shared,
            "SMTP_PASSWORD",
            &["smtp.example.test".into()],
            None,
        )
        .await
        .unwrap();
        f.link(&db, "SMTP_PASSWORD").await.unwrap();

        let nonce = enveil_proxy::relay::nonce();
        let placeholder = enveil_proxy::relay::placeholder("SMTP_PASSWORD", &nonce);
        let mut meta = enveil_proxy::relay::Metadata {
            host: "smtp.example.test".into(),
            method: "GET".into(),
            target: "/".into(),
            nonce,
            keys: Some(vec!["SMTP_PASSWORD".into()]),
            headers: vec![(
                "authorization".into(),
                format!("Bearer {placeholder}").into_bytes(),
            )],
        };
        let req = meta.request().unwrap();
        set_proxy_slots(
            &db,
            &f.ctx,
            f.owner(),
            f.shared,
            "SMTP_PASSWORD",
            &["query".into()],
            None,
        )
        .await
        .unwrap();
        let listed = list(&db, &f.ctx, f.app).await.unwrap();
        assert_eq!(listed[0].links[0].proxy_slots, ["query"]);
        let refused = proxy_rules(
            &db,
            &f.ctx,
            f.owner(),
            f.app,
            f.app_prod,
            &f.master,
            &meta,
            &req,
            None,
        )
        .await;
        assert!(
            matches!(refused, Err(AppError::ProxySlotDenied { slot, advice, .. })
            if slot == "header:authorization" && advice.contains("linked") && !advice.contains("shared"))
        );
        set_proxy_slots(
            &db,
            &f.ctx,
            f.owner(),
            f.shared,
            "SMTP_PASSWORD",
            &["header:authorization".into()],
            None,
        )
        .await
        .unwrap();
        let (rules, ids) = proxy_rules(
            &db,
            &f.ctx,
            f.owner(),
            f.app,
            f.app_prod,
            &f.master,
            &meta,
            &req,
            None,
        )
        .await
        .unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].value, "first");
        audit::upstream_status(&db, &ids, 201).await;
        audit::upstream_status(&db, &ids, 500).await;
        let events = audit::list(&db, &f.ctx, 50).await.unwrap();
        let event = events.iter().find(|e| e.id == ids[0]).unwrap();
        assert_eq!(event.proxy_host.as_deref(), Some("smtp.example.test"));
        assert_eq!(event.proxy_method.as_deref(), Some("GET"));
        assert_eq!(event.proxy_path.as_deref(), Some("/"));
        assert_eq!(event.upstream_status, Some(201));
        let linked_from: serde_json::Value = sqlx::query_scalar(
            "SELECT linked_from FROM audit_events WHERE action = 'secret_proxied'",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert_eq!(linked_from[0]["project_id"], serde_json::json!(f.shared));
        // A changed source policy also governs the already linked target.
        set_proxy_hosts(
            &db,
            &f.ctx,
            f.owner(),
            f.shared,
            "SMTP_PASSWORD",
            &["POST smtp.example.test/send".into()],
            None,
        )
        .await
        .unwrap();
        assert!(matches!(
            proxy_rules(
                &db,
                &f.ctx,
                f.owner(),
                f.app,
                f.app_prod,
                &f.master,
                &meta,
                &req,
                None
            )
            .await,
            Err(AppError::Forbidden(_))
        ));
        meta.method = "POST".into();
        meta.target = "/send".into();
        let req = meta.request().unwrap();
        let (rules, _) = proxy_rules(
            &db,
            &f.ctx,
            f.owner(),
            f.app,
            f.app_prod,
            &f.master,
            &meta,
            &req,
            None,
        )
        .await
        .unwrap();
        assert_eq!(rules[0].value, "first");
    }

    #[sqlx::test]
    async fn replacing_a_value_with_a_link_never_leaves_the_key_missing(pool: PgPool) {
        let db = Database::from_pool(pool);
        let f = linked_fixture(&db).await;
        for value in ["older", "copied"] {
            set(
                &db,
                &f.ctx,
                f.owner(),
                f.app,
                f.app_prod,
                "SMTP_PASSWORD",
                value,
                &f.master,
                None,
            )
            .await
            .unwrap();
        }
        let read = || {
            get(
                &db,
                &f.ctx,
                f.owner(),
                f.app,
                f.app_prod,
                "SMTP_PASSWORD",
                &f.master,
                None,
            )
        };
        let exported = || export(&db, &f.ctx, f.owner(), f.app, f.app_prod, &f.master, None);

        // Without the flag: refused, naming it, and nothing changed.
        match f.link(&db, "SMTP_PASSWORD").await {
            Err(AppError::Conflict(message)) => assert!(message.contains("--replace"), "{message}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
        assert_eq!(read().await.unwrap(), "copied");
        assert_eq!(exported().await.unwrap()["SMTP_PASSWORD"], "copied");

        // With it, readers racing the swap see the old value or the source's,
        // never an error or a missing key.
        let replace = link(
            &db,
            &f.ctx,
            f.owner(),
            f.app,
            f.app_prod,
            "SMTP_PASSWORD",
            f.shared,
            f.shared_prod,
            "SMTP_PASSWORD",
            true,
            None,
        );
        let readers = async {
            let mut seen = Vec::new();
            for _ in 0..40 {
                let value = exported().await.unwrap().remove("SMTP_PASSWORD");
                seen.push(value.expect("the key went missing during the swap"));
            }
            seen
        };
        let (linked, seen) = tokio::join!(replace, readers);
        linked.unwrap();
        assert!(
            seen.iter().all(|v| v == "copied" || v == "first"),
            "{seen:?}"
        );
        assert_eq!(read().await.unwrap(), "first");
        assert_eq!(exported().await.unwrap()["SMTP_PASSWORD"], "first");

        // The record says which value the link replaced.
        let (version, linked_from): (Option<i32>, serde_json::Value) = sqlx::query_as(
            "SELECT secret_version, linked_from FROM audit_events WHERE action = 'secret_linked'",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert_eq!(version, Some(2));
        assert_eq!(linked_from[0]["project_id"], serde_json::json!(f.shared));

        // While linked, the archive is out of reach...
        assert!(matches!(
            versions(&db, &f.ctx, f.app, f.app_prod, "SMTP_PASSWORD").await,
            Err(AppError::Conflict(_))
        ));
        // ...and unlinking keeps it, so the replaced value can be restored.
        delete(
            &db,
            &f.ctx,
            f.owner(),
            f.app,
            Some(f.app_prod),
            "SMTP_PASSWORD",
            None,
        )
        .await
        .unwrap();
        let history = versions(&db, &f.ctx, f.app, f.app_prod, "SMTP_PASSWORD")
            .await
            .unwrap();
        assert_eq!(
            history
                .iter()
                .map(|v| (v.version, v.is_current))
                .collect::<Vec<_>>(),
            [(2, false), (1, false)]
        );
        assert!(matches!(read().await, Err(AppError::NotFound)));
        assert_eq!(
            rollback(
                &db,
                &f.ctx,
                f.owner(),
                f.app,
                f.app_prod,
                "SMTP_PASSWORD",
                2,
                None
            )
            .await
            .unwrap(),
            3
        );
        assert_eq!(read().await.unwrap(), "copied");
        // And numbering carries on from the archive rather than colliding.
        assert_eq!(
            set(
                &db,
                &f.ctx,
                f.owner(),
                f.app,
                f.app_prod,
                "SMTP_PASSWORD",
                "newer",
                &f.master,
                None
            )
            .await
            .unwrap(),
            4
        );
    }

    #[sqlx::test]
    async fn a_value_others_link_to_cannot_be_replaced_by_a_link(pool: PgPool) {
        let db = Database::from_pool(pool);
        let f = linked_fixture(&db).await;
        set(
            &db,
            &f.ctx,
            f.owner(),
            f.app,
            f.app_prod,
            "SMTP_PASSWORD",
            "copied",
            &f.master,
            None,
        )
        .await
        .unwrap();
        // Another app links to the app's own value.
        let other = project::create(&db, &f.ctx, "Entitle", None, &f.master)
            .await
            .unwrap()
            .id;
        let other_prod = project::environment_by_slug(&db, &f.ctx, other, "prod")
            .await
            .unwrap()
            .id;
        link(
            &db,
            &f.ctx,
            f.owner(),
            other,
            other_prod,
            "SMTP_PASSWORD",
            f.app,
            f.app_prod,
            "SMTP_PASSWORD",
            false,
            None,
        )
        .await
        .unwrap();

        let replaced = link(
            &db,
            &f.ctx,
            f.owner(),
            f.app,
            f.app_prod,
            "SMTP_PASSWORD",
            f.shared,
            f.shared_prod,
            "SMTP_PASSWORD",
            true,
            None,
        )
        .await;
        match replaced {
            Err(AppError::Conflict(message)) => {
                assert!(message.contains("entitle/prod:SMTP_PASSWORD"), "{message}")
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
        assert_eq!(
            get(
                &db,
                &f.ctx,
                f.owner(),
                other,
                other_prod,
                "SMTP_PASSWORD",
                &f.master,
                None
            )
            .await
            .unwrap(),
            "copied"
        );
    }
}
