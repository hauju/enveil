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

/// A key of the audited environment that is a link, and where it points.
#[derive(Debug, Clone, serde::Serialize)]
pub struct LinkedFrom {
    pub key: String,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub source_key: String,
}

/// Append an event. Never fails the operation it describes.
pub async fn record(db: &Database, entry: Record<'_>) {
    record_link(db, entry, &[]).await
}

/// [`record`] for an action on a link, naming the link it concerns.
pub async fn record_link(db: &Database, entry: Record<'_>, linked: &[LinkedFrom]) {
    let action = entry.action.as_db_str();
    let org_id = entry.org_id;
    if let Err(error) = insert(db, entry, None, linked).await {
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
    disclose(db, entry, None, &[]).await
}

/// [`record_disclosure`] for a value read through a link, naming its source so
/// [`readers_of`] finds the read under the source too.
pub async fn record_linked_disclosure(
    db: &Database,
    entry: Record<'_>,
    linked: &LinkedFrom,
) -> Result<(), AppError> {
    disclose(db, entry, None, std::slice::from_ref(linked)).await
}

/// [`record_disclosure`] for a bulk export, naming every key it carried so
/// [`readers_of`] finds the export under each of them.
/// `linked` names the keys among them that were read through a link.
pub async fn record_export(
    db: &Database,
    entry: Record<'_>,
    keys: &[String],
    linked: &[LinkedFrom],
) -> Result<(), AppError> {
    disclose(db, entry, Some(keys), linked).await
}

async fn disclose(
    db: &Database,
    entry: Record<'_>,
    keys: Option<&[String]>,
    linked: &[LinkedFrom],
) -> Result<(), AppError> {
    let action = entry.action.as_db_str();
    let org_id = entry.org_id;
    insert(db, entry, keys, linked).await.map_err(|error| {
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
    linked: &[LinkedFrom],
) -> Result<(), sqlx::Error> {
    let linked = (!linked.is_empty()).then_some(sqlx::types::Json(linked));
    sqlx::query(
        r#"INSERT INTO audit_events
             (org_id, actor_kind, actor_id, action, project_id, environment_id, secret_key,
              secret_version, source_ip, disclosed_keys, linked_from)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::TEXT::INET, $10, $11)"#,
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
    .bind(linked)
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

pub struct ActivityContext {
    pub id: Uuid,
    pub actor_name: Option<String>,
    pub environment_name: Option<String>,
    pub project_name: Option<String>,
    pub project_slug: Option<String>,
    pub secret_exists: bool,
}

pub async fn activity_context(
    db: &Database,
    ctx: &OrgContext,
    event_ids: &[Uuid],
) -> Result<Vec<ActivityContext>, AppError> {
    Ok(sqlx::query_as!(
        ActivityContext,
        r#"SELECT a.id, COALESCE(i.name, NULLIF(u.name, ''), u.email) AS "actor_name?",
                  e.name AS "environment_name?", p.name AS "project_name?",
                  p.slug AS "project_slug?",
                  (s.id IS NOT NULL) AS "secret_exists!"
           FROM audit_events a
           LEFT JOIN machine_identities i
             ON a.actor_kind = 'machine' AND i.id = a.actor_id AND i.org_id = a.org_id
           LEFT JOIN organization_members m
             ON a.actor_kind = 'user' AND m.user_id = a.actor_id AND m.org_id = a.org_id
           LEFT JOIN users u ON u.id = m.user_id
           LEFT JOIN projects p ON p.id = a.project_id AND p.org_id = a.org_id
           LEFT JOIN environments e ON e.id = a.environment_id AND e.project_id = p.id
           LEFT JOIN secrets s ON s.project_id = p.id AND s.key = a.secret_key
             AND (EXISTS (SELECT 1 FROM secret_values v WHERE v.secret_id = s.id AND v.deleted_at IS NULL)
                  OR EXISTS (SELECT 1 FROM secret_links l WHERE l.secret_id = s.id))
           WHERE a.org_id = $1 AND a.id = ANY($2)"#,
        ctx.org_id(),
        event_ids,
    )
    .fetch_all(&db.pool)
    .await?)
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
           WHERE a.org_id = $1 AND p.org_id = $1
             AND ((a.project_id = $2
                   AND ((a.action = 'secret_read' AND a.secret_key = $3)
                        -- An export from before `disclosed_keys` may have
                        -- carried it; an incident list that leaves out a
                        -- possible reader is the worse mistake.
                        OR (a.action = 'environment_exported'
                            AND (a.disclosed_keys IS NULL OR $3 = ANY(a.disclosed_keys)))))
                  -- Read in another project through a link to this key.
                  OR (a.action IN ('secret_read', 'environment_exported')
                      AND a.linked_from @> jsonb_build_array(
                            jsonb_build_object('project_id', $2::uuid, 'source_key', $3::text))))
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
