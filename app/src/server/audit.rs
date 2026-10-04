//! Writing and reading the audit trail.
//!
//! Two ways in, by what is at stake:
//!
//! - [`record_disclosure`] fails the operation when the row cannot be written.
//!   A read is how a credential leaves the system; one that cannot be recorded
//!   is refused, so there is no unrecorded disclosure.
//! - [`record`] is infallible from the caller's point of view, for everything
//!   else. A write has already committed by the time it is recorded, and
//!   reporting it as failed would be a lie; the failure is logged at `error`.
//!
//! The counterpart rule lives at the call sites: audit is written inside the
//! same function that decrypts, never left to the handler, so a new endpoint
//! cannot read a secret without also recording it.

use enveil_core::audit::{AuditAction, AuditEvent};
use enveil_core::identity::Principal;
use uuid::Uuid;

use crate::models::AppError;
use crate::server::db::Database;
use crate::server::org_context::OrgContext;

type Ts = chrono::DateTime<chrono::Utc>;

/// One audit row to write.
pub struct Record<'a> {
    pub org_id: Uuid,
    pub actor: Principal,
    pub action: AuditAction,
    pub project_id: Option<Uuid>,
    pub environment_id: Option<Uuid>,
    pub secret_key: Option<&'a str>,
    /// The version read or written, where the action has one.
    pub secret_version: Option<i32>,
    pub source_ip: Option<&'a str>,
}

/// Append an event. Never fails the operation it describes.
pub async fn record(db: &Database, entry: Record<'_>) {
    let action = entry.action.as_db_str();
    let org_id = entry.org_id;
    if let Err(error) = insert(db, entry, None).await {
        tracing::error!(
            %error,
            action,
            org_id = %org_id,
            "audit write failed; the action itself succeeded"
        );
    }
}

/// Append the event for a disclosure, or fail: the caller must not hand out
/// the value unless this returned `Ok`.
pub async fn record_disclosure(db: &Database, entry: Record<'_>) -> Result<(), AppError> {
    disclose(db, entry, None).await
}

/// [`record_disclosure`] for a bulk export, naming every key it carried so
/// [`readers_of`] finds the export under each of them.
pub async fn record_export(
    db: &Database,
    entry: Record<'_>,
    keys: &[String],
) -> Result<(), AppError> {
    disclose(db, entry, Some(keys)).await
}

async fn disclose(
    db: &Database,
    entry: Record<'_>,
    keys: Option<&[String]>,
) -> Result<(), AppError> {
    let action = entry.action.as_db_str();
    let org_id = entry.org_id;
    insert(db, entry, keys).await.map_err(|error| {
        tracing::error!(
            %error,
            action,
            org_id = %org_id,
            "audit write failed; refusing the disclosure"
        );
        AppError::Internal("could not record this read, so it was refused".to_string())
    })
}

async fn insert(
    db: &Database,
    entry: Record<'_>,
    disclosed_keys: Option<&[String]>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"INSERT INTO audit_events
             (org_id, actor_kind, actor_id, action, project_id, environment_id, secret_key,
              secret_version, source_ip, disclosed_keys)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::TEXT::INET, $10)"#,
    )
    .bind(entry.org_id)
    .bind(entry.actor.kind_str())
    .bind(entry.actor.id())
    .bind(entry.action.as_db_str())
    .bind(entry.project_id)
    .bind(entry.environment_id)
    .bind(entry.secret_key)
    .bind(entry.secret_version)
    .bind(entry.source_ip)
    .bind(disclosed_keys)
    .execute(&db.pool)
    .await?;
    Ok(())
}

/// Most recent events for an organization, newest first.
pub async fn list(
    db: &Database,
    ctx: &OrgContext,
    limit: i64,
) -> Result<Vec<AuditEvent>, AppError> {
    let limit = limit.clamp(1, 500);
    let rows = sqlx::query!(
        r#"SELECT id, org_id, actor_kind, actor_id, action, project_id, environment_id,
                  secret_key, secret_version,
                  host(source_ip) as "source_ip?", occurred_at as "occurred_at: Ts"
           FROM audit_events
           WHERE org_id = $1
           ORDER BY occurred_at DESC
           LIMIT $2"#,
        ctx.org_id(),
        limit
    )
    .fetch_all(&db.pool)
    .await?;

    Ok(rows
        .into_iter()
        .filter_map(|row| {
            // A row whose action or actor kind no longer parses is skipped
            // rather than failing the whole listing: one unreadable historical
            // row should not hide the rest of the trail.
            Some(AuditEvent {
                id: row.id,
                org_id: row.org_id,
                actor: Principal::from_db(&row.actor_kind, row.actor_id)?,
                action: AuditAction::from_db_str(&row.action)?,
                project_id: row.project_id,
                environment_id: row.environment_id,
                secret_key: row.secret_key,
                secret_version: row.secret_version,
                source_ip: row.source_ip,
                occurred_at: row.occurred_at,
            })
        })
        .collect())
}

/// Everyone who has read a specific secret key, newest first — the question an
/// incident starts with.
pub async fn readers_of(
    db: &Database,
    ctx: &OrgContext,
    project_id: Uuid,
    secret_key: &str,
    limit: i64,
) -> Result<Vec<AuditEvent>, AppError> {
    let limit = limit.clamp(1, 500);
    let rows = sqlx::query!(
        r#"SELECT a.id, a.org_id, a.actor_kind, a.actor_id, a.action, a.project_id,
                  a.environment_id, a.secret_key, a.secret_version,
                  host(a.source_ip) as "source_ip?", a.occurred_at as "occurred_at: Ts"
           FROM audit_events a
           JOIN projects p ON p.id = a.project_id
           WHERE a.org_id = $1 AND a.project_id = $2 AND p.org_id = $1
             AND ((a.action = 'secret_read' AND a.secret_key = $3)
                  -- An export from before `disclosed_keys` may have carried
                  -- it; an incident list that leaves out a possible reader
                  -- is the worse mistake.
                  OR (a.action = 'environment_exported'
                      AND (a.disclosed_keys IS NULL OR $3 = ANY(a.disclosed_keys))))
           ORDER BY a.occurred_at DESC
           LIMIT $4"#,
        ctx.org_id(),
        project_id,
        secret_key,
        limit
    )
    .fetch_all(&db.pool)
    .await?;

    Ok(rows
        .into_iter()
        .filter_map(|row| {
            Some(AuditEvent {
                id: row.id,
                org_id: row.org_id,
                actor: Principal::from_db(&row.actor_kind, row.actor_id)?,
                action: AuditAction::from_db_str(&row.action)?,
                project_id: row.project_id,
                environment_id: row.environment_id,
                secret_key: row.secret_key,
                secret_version: row.secret_version,
                source_ip: row.source_ip,
                occurred_at: row.occurred_at,
            })
        })
        .collect())
}
