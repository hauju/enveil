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
use enveil_core::proxy::validate_host;
use enveil_core::secret::{SecretVersion, validate_key};
use uuid::Uuid;

use crate::models::AppError;
use crate::models::org::Role;
use crate::server::audit::{self, Record};
use crate::server::db::Database;
use crate::server::envelope::{decrypt_value, encrypt_value};
use crate::server::org_context::OrgContext;
use crate::server::{approval, machine_identity, project};

type Ts = chrono::DateTime<chrono::Utc>;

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
    /// When the credential lapses, if it has a known lifetime.
    pub expires_at: Option<Ts>,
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
    ctx.require_role(Role::Member)?;
    require_unprotected(db, ctx, actor, project_id, Some(environment_id)).await?;
    let key = validate_key(key).map_err(|e| AppError::Validation(e.to_string()))?;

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

    // Lock the current row so two concurrent writers cannot both read version
    // N and both write N+1.
    let current = sqlx::query!(
        r#"SELECT version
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
                // Copied row-for-row in SQL, `updated_at` included: that
                // column records when the value took effect, and defaulting
                // `created_at` here would stamp every archived row with the
                // moment of the *next* write, making the history's timestamps
                // quietly wrong.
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
            secret_version: Some(version),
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
    require_unprotected(db, ctx, actor, project_id, Some(environment_id)).await?;
    let dek = project::data_key(db, ctx, project_id, master).await?;

    let current = sqlx::query!(
        r#"SELECT v.ciphertext, v.version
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

    let plaintext = decrypt_value(&current.ciphertext, &dek, environment_id, key)?;

    audit::record_disclosure(
        db,
        Record {
            org_id: ctx.org_id(),
            actor,
            action: AuditAction::SecretRead,
            project_id: Some(project_id),
            environment_id: Some(environment_id),
            secret_key: Some(key),
            secret_version: Some(current.version),
            source_ip,
        },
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

    let rows = sqlx::query!(
        r#"SELECT s.key, s.proxy_hosts, v.ciphertext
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
        ctx,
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
            secret_version: None,
            source_ip,
        },
    )
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let value = decrypt_value(&row.ciphertext, &dek, environment_id, &row.key)?;
        out.push(ManifestEntry {
            key: row.key,
            value,
            proxy_hosts: row.proxy_hosts,
        });
    }

    let keys: Vec<String> = out.iter().map(|e| e.key.clone()).collect();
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
    )
    .await?;

    Ok(out)
}

/// Replace the hosts a secret may be sent to through the proxy.
///
/// Project-wide, not per environment: the key is the same credential's name
/// everywhere. Audited because adding a host widens where a value can go.
pub async fn set_proxy_hosts(
    db: &Database,
    ctx: &OrgContext,
    actor: Principal,
    project_id: Uuid,
    key: &str,
    hosts: &[String],
    source_ip: Option<&str>,
) -> Result<(), AppError> {
    ctx.require_role(Role::Member)?;
    project::get(db, ctx, project_id).await?;
    require_unprotected(db, ctx, actor, project_id, None).await?;

    let mut clean: Vec<String> = Vec::with_capacity(hosts.len());
    for host in hosts {
        let host = validate_host(host).map_err(|e| AppError::Validation(e.to_string()))?;
        if !clean.contains(&host) {
            clean.push(host);
        }
    }

    let updated = sqlx::query!(
        r#"UPDATE secrets SET proxy_hosts = $1, updated_at = NOW()
           WHERE project_id = $2 AND key = $3"#,
        &clean,
        project_id,
        key
    )
    .execute(&db.pool)
    .await?
    .rows_affected();
    if updated == 0 {
        return Err(AppError::NotFound);
    }

    audit::record(
        db,
        Record {
            org_id: ctx.org_id(),
            actor,
            action: AuditAction::SecretProxyHostsChanged,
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

/// Require, or stop requiring, a person's approval before the proxy injects a
/// secret for an agent.
///
/// Project-wide, like the proxy hosts, and people only: an agent that could
/// switch it off would no longer need anyone's approval.
pub async fn set_proxy_approval(
    db: &Database,
    ctx: &OrgContext,
    actor: Principal,
    project_id: Uuid,
    key: &str,
    required: bool,
    source_ip: Option<&str>,
) -> Result<(), AppError> {
    if actor.is_machine() {
        return Err(AppError::Forbidden(
            "Machine identities cannot change whether a secret needs approval. \
             A person has to."
                .to_string(),
        ));
    }
    ctx.require_role(Role::Member)?;
    project::get(db, ctx, project_id).await?;
    require_unprotected(db, ctx, actor, project_id, None).await?;

    let updated = sqlx::query!(
        r#"UPDATE secrets SET proxy_approval = $1, updated_at = NOW()
           WHERE project_id = $2 AND key = $3"#,
        required,
        project_id,
        key
    )
    .execute(&db.pool)
    .await?
    .rows_affected();
    if updated == 0 {
        return Err(AppError::NotFound);
    }

    audit::record(
        db,
        Record {
            org_id: ctx.org_id(),
            actor,
            action: AuditAction::SecretProxyApprovalChanged,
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
    .execute(&db.pool)
    .await?
    .rows_affected();
    if updated == 0 {
        return Err(AppError::NotFound);
    }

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
        r#"SELECT s.id, s.key, s.note, s.proxy_hosts, s.proxy_approval,
                  s.expires_at as "expires_at: Ts",
                  COALESCE(ARRAY_AGG(v.environment_id) FILTER (WHERE v.environment_id IS NOT NULL), '{}')
                    AS "set_in!: Vec<Uuid>"
           FROM secrets s
           LEFT JOIN secret_values v ON v.secret_id = s.id
           WHERE s.project_id = $1
           GROUP BY s.id, s.key, s.note, s.proxy_hosts, s.proxy_approval, s.expires_at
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
            proxy_hosts: row.proxy_hosts,
            proxy_approval: row.proxy_approval,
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

    // The live row and the archive are one history with two homes; the UNION is
    // what makes "version 4 is current, 3 and 2 are behind it" a single answer.
    let rows = sqlx::query!(
        // sqlx cannot prove non-nullability through a UNION, hence the `!`
        // assertions: every column here is NOT NULL in both branches.
        r#"SELECT v.version as "version!", v.updated_at as "created_at!: Ts",
                  v.updated_by_kind as "created_by_kind!", v.updated_by as "created_by!",
                  TRUE as "is_current!"
           FROM secret_values v
           JOIN secrets s ON s.id = v.secret_id
           WHERE s.project_id = $1 AND s.key = $2 AND v.environment_id = $3
           UNION ALL
           SELECT a.version as "version!", a.created_at as "created_at!: Ts",
                  a.created_by_kind as "created_by_kind!", a.created_by as "created_by!",
                  FALSE as "is_current!"
           FROM secret_versions a
           JOIN secrets s ON s.id = a.secret_id
           WHERE s.project_id = $1 AND s.key = $2 AND a.environment_id = $3
           ORDER BY "version!" DESC"#,
        project_id,
        key,
        environment_id
    )
    .fetch_all(&db.pool)
    .await?;

    if rows.is_empty() {
        return Err(AppError::NotFound);
    }

    Ok(rows
        .into_iter()
        .filter_map(|row| {
            Some(SecretVersion {
                version: row.version,
                created_at: row.created_at,
                created_by: Principal::from_db(&row.created_by_kind, row.created_by)?,
                is_current: row.is_current,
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
    project::get(db, ctx, project_id).await?;
    require_unprotected(db, ctx, actor, project_id, Some(environment_id)).await?;

    let ciphertext = archived_ciphertext(db, project_id, environment_id, key, version).await?;

    let mut tx = db.pool.begin().await?;

    let current = sqlx::query!(
        r#"SELECT v.secret_id, v.version
           FROM secret_values v
           JOIN secrets s ON s.id = v.secret_id
           WHERE s.project_id = $1 AND s.key = $2 AND v.environment_id = $3
           FOR UPDATE OF v"#,
        project_id,
        key,
        environment_id
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(AppError::NotFound)?;

    if current.version == version {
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
        current.secret_id,
        environment_id,
    )
    .execute(&mut *tx)
    .await?;

    let restored = current.version + 1;
    sqlx::query!(
        r#"UPDATE secret_values
           SET ciphertext = $1, version = $2, updated_at = NOW(),
               updated_by_kind = $3, updated_by = $4
           WHERE secret_id = $5 AND environment_id = $6"#,
        ciphertext,
        restored,
        actor.kind_str(),
        actor.id(),
        current.secret_id,
        environment_id,
    )
    .execute(&mut *tx)
    .await?;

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

/// The ciphertext of one version, whether it is the live value or archived.
async fn archived_ciphertext(
    db: &Database,
    project_id: Uuid,
    environment_id: Uuid,
    key: &str,
    version: i32,
) -> Result<String, AppError> {
    sqlx::query_scalar!(
        // Same reason for the `!`: ciphertext is NOT NULL in both branches.
        r#"SELECT ciphertext as "ciphertext!" FROM (
               SELECT v.ciphertext, v.version, v.environment_id, v.secret_id
               FROM secret_values v
               UNION ALL
               SELECT a.ciphertext, a.version, a.environment_id, a.secret_id
               FROM secret_versions a
           ) history
           JOIN secrets s ON s.id = history.secret_id
           WHERE s.project_id = $1 AND s.key = $2
             AND history.environment_id = $3 AND history.version = $4"#,
        project_id,
        key,
        environment_id,
        version
    )
    .fetch_optional(&db.pool)
    .await?
    .ok_or(AppError::NotFound)
}

/// Delete a secret's values. With an environment, only that environment's
/// current and archived values go, and the key itself only once no environment
/// holds a value; without one, the key goes from every environment.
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
) -> Result<(), AppError> {
    ctx.require_role(Role::Member)?;
    project::get(db, ctx, project_id).await?;
    require_unprotected(db, ctx, actor, project_id, environment_id).await?;

    let deleted = match environment_id {
        None => sqlx::query!(
            "DELETE FROM secrets WHERE project_id = $1 AND key = $2",
            project_id,
            key
        )
        .execute(&db.pool)
        .await?
        .rows_affected(),
        Some(environment_id) => {
            let mut tx = db.pool.begin().await?;
            let deleted = sqlx::query!(
                r#"DELETE FROM secret_values v USING secrets s
                   WHERE v.secret_id = s.id AND s.project_id = $1 AND s.key = $2
                     AND v.environment_id = $3"#,
                project_id,
                key,
                environment_id
            )
            .execute(&mut *tx)
            .await?
            .rows_affected();
            sqlx::query!(
                r#"DELETE FROM secret_versions v USING secrets s
                   WHERE v.secret_id = s.id AND s.project_id = $1 AND s.key = $2
                     AND v.environment_id = $3"#,
                project_id,
                key,
                environment_id
            )
            .execute(&mut *tx)
            .await?;
            sqlx::query!(
                r#"DELETE FROM secrets s
                   WHERE s.project_id = $1 AND s.key = $2
                     AND NOT EXISTS (SELECT 1 FROM secret_values v WHERE v.secret_id = s.id)"#,
                project_id,
                key
            )
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            deleted
        }
    };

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
            environment_id,
            secret_key: Some(key),
            secret_version: None,
            source_ip,
        },
    )
    .await;

    Ok(())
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
) -> Result<Vec<enveil_proxy::Rule>, AppError> {
    project::get(db, ctx, project_id).await?;
    // Not shown to the caller, but used on their behalf: still a value.
    require_unprotected(db, ctx, actor, project_id, Some(environment_id)).await?;
    let rows: Vec<(Uuid, String, bool, String, i32)> = sqlx::query_as(
        "SELECT s.id, s.key, s.proxy_approval, v.ciphertext, v.version FROM secrets s
         JOIN secret_values v ON v.secret_id = s.id
         WHERE s.project_id = $1 AND v.environment_id = $2 AND $3 = ANY(s.proxy_hosts)",
    )
    .bind(project_id)
    .bind(environment_id)
    .bind(&metadata.host)
    .fetch_all(&db.pool)
    .await?;
    if rows.is_empty() {
        return Err(AppError::Unauthorized);
    }
    let mut used = Vec::new();
    let mut pending = None;
    for (secret_id, key, proxy_approval, ciphertext, version) in rows {
        let rule = enveil_proxy::Rule {
            placeholder: enveil_proxy::relay::placeholder(&key, &metadata.nonce),
            key,
            value: String::new(),
            hosts: vec![metadata.host.clone()],
        };
        let probe = enveil_proxy::rules::rewrite(
            &metadata.host,
            &metadata.target,
            request.headers(),
            std::slice::from_ref(&rule),
        );
        if probe.applied.is_empty() {
            continue;
        }
        if proxy_approval
            && let Principal::Machine(identity_id) = actor
            && let Err(error) = approval::require(
                db,
                ctx,
                identity_id,
                project_id,
                environment_id,
                secret_id,
                &rule.key,
                &metadata.host,
                source_ip,
            )
            .await
        {
            pending.get_or_insert(error);
            continue;
        }
        used.push((rule, ciphertext, version));
    }
    if let Some(error) = pending {
        return Err(error);
    }
    let mut rules = Vec::new();
    let mut dek = None;
    for (mut rule, ciphertext, version) in used {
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
        if dek.is_none() {
            dek = Some(project::data_key(db, ctx, project_id, master).await?);
        }
        rule.value = decrypt_value(
            &ciphertext,
            dek.as_ref().unwrap(),
            environment_id,
            &rule.key,
        )?;
        // Fail closed if usage cannot be recorded, just like plaintext reads.
        audit::record_disclosure(
            db,
            Record {
                org_id: ctx.org_id(),
                actor,
                action: AuditAction::SecretProxied,
                project_id: Some(project_id),
                environment_id: Some(environment_id),
                secret_key: Some(&rule.key),
                secret_version: Some(version),
                source_ip,
            },
        )
        .await?;
        rules.push(rule);
    }
    Ok(rules)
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

        // The last environment's delete takes the key itself.
        delete(&db, &ctx, actor, project, Some(prod), "KEY", None)
            .await
            .unwrap();
        let keys: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM secrets WHERE project_id = $1")
            .bind(project)
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(keys, 0);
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
}
