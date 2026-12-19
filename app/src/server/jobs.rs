//! Durable, at-least-once jobs. Add application handlers to `execute`.
//! Claims use SKIP LOCKED; a lease token fences acknowledgements from old workers.
use super::notify;
use super::state::AppState;
use crate::models::AppError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Task {
    /// Recipient is resolved from owner_id at execution time, never supplied by a browser.
    ExampleEmail,
    Maintenance,
    /// Daily: email owners and admins about secrets expiring within a week or expired.
    SecretExpirySweep,
    /// An identity went over its read budget; queued at most once a day per identity.
    IdentityThrottledAlert {
        identity_id: Uuid,
    },
}
impl Task {
    fn kind(&self) -> &'static str {
        match self {
            Self::ExampleEmail => "example_email",
            Self::Maintenance => "maintenance",
            Self::SecretExpirySweep => "secret_expiry_sweep",
            Self::IdentityThrottledAlert { .. } => "identity_throttled_alert",
        }
    }
}

/// Accepts a connection so callers can enqueue in their domain transaction.
pub async fn enqueue(
    conn: &mut PgConnection,
    owner: Option<Uuid>,
    task: Task,
    run_at: DateTime<Utc>,
    dedupe_key: Option<&str>,
) -> Result<(), AppError> {
    sqlx::query("INSERT INTO background_jobs (id, owner_id, kind, payload, run_at, dedupe_key) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (dedupe_key) DO NOTHING")
        .bind(Uuid::new_v4()).bind(owner).bind(task.kind()).bind(serde_json::to_value(task).map_err(|_| AppError::Internal("Invalid job".into()))?)
        .bind(run_at).bind(dedupe_key).execute(conn).await?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct Claimed {
    id: Uuid,
    owner_id: Option<Uuid>,
    payload: serde_json::Value,
    lease_token: Uuid,
}
async fn claim(pool: &PgPool) -> Result<Option<Claimed>, AppError> {
    // A crash on the final attempt must become visible as a failure too.
    sqlx::query("UPDATE background_jobs SET status='failed', last_error='Worker lease expired', finished_at=NOW(), lease_token=NULL, lease_until=NULL WHERE status='running' AND lease_until < NOW() AND attempts >= max_attempts")
        .execute(pool).await?;
    Ok(sqlx::query_as::<_, Claimed>(
        r#"
        WITH candidate AS (
            SELECT id FROM background_jobs
            WHERE attempts < max_attempts AND
              ((status='pending' AND run_at <= NOW()) OR (status='running' AND lease_until < NOW()))
            ORDER BY run_at, created_at FOR UPDATE SKIP LOCKED LIMIT 1
        )
        UPDATE background_jobs j SET status='running', attempts=attempts+1,
            lease_until=NOW()+INTERVAL '90 seconds', lease_token=$1
        FROM candidate WHERE j.id=candidate.id
        RETURNING j.id, j.owner_id, j.payload, j.lease_token
    "#,
    )
    .bind(Uuid::new_v4())
    .fetch_optional(pool)
    .await?)
}
async fn finish(pool: &PgPool, job: &Claimed, error: Option<&str>) -> Result<(), AppError> {
    // Error is a safe handler category, never SMTP responses, payloads or credentials.
    sqlx::query(r#"UPDATE background_jobs SET
        status=CASE WHEN $3::TEXT IS NULL THEN 'completed' WHEN attempts >= max_attempts THEN 'failed' ELSE 'pending' END,
        last_error=$3,
        run_at=CASE WHEN $3::TEXT IS NOT NULL AND attempts < max_attempts THEN NOW()+make_interval(secs => LEAST(3600, 5 * power(2, attempts))::INT) ELSE run_at END,
        finished_at=CASE WHEN $3::TEXT IS NULL OR attempts >= max_attempts THEN NOW() ELSE NULL END,
        payload=CASE WHEN $3::TEXT IS NULL THEN '{}'::JSONB ELSE payload END,
        lease_until=NULL, lease_token=NULL
        WHERE id=$1 AND lease_token=$2 AND status='running'"#)
        .bind(job.id).bind(job.lease_token).bind(error).execute(pool).await?;
    Ok(())
}
async fn execute(state: &AppState, job: &Claimed) -> Result<(), &'static str> {
    let task: Task =
        serde_json::from_value(job.payload.clone()).map_err(|_| "Invalid job payload")?;
    match task {
        Task::ExampleEmail => {
            let owner = job.owner_id.ok_or("Missing recipient")?;
            let email: Option<String> = sqlx::query_scalar("SELECT email FROM users WHERE id=$1")
                .bind(owner)
                .fetch_optional(&state.db.pool)
                .await
                .map_err(|_| "Recipient lookup failed")?;
            let Some(email) = email else {
                return Ok(());
            };
            let config = smtp::SmtpConfig {
                from: state.config.smtp_from.clone(),
                host: state.config.smtp_host.clone(),
                port: state.config.smtp_port,
                user: state.secrets.smtp_user.clone(),
                password: state.secrets.smtp_password.clone(),
                security: state.config.smtp_security,
            };
            let client =
                smtp::AsyncSmtpClientImpl::new(config).map_err(|_| "Email configuration failed")?;
            let to = email.parse().map_err(|_| "Invalid recipient")?;
            let message = smtp::Email::builder(to)
                .subject("Your background job completed")
                .body("<p>Your scheduled email was delivered by the background worker.</p>")
                .build();
            smtp::AsyncSmtpClient::send_email(&client, message)
                .await
                .map_err(|_| "Email delivery failed")?;
        }
        Task::Maintenance => {
            sqlx::query("DELETE FROM passkey_removals WHERE expires_at < NOW()")
                .execute(&state.db.pool)
                .await
                .map_err(|_| "Maintenance failed")?;
            // Rotation leaves a revoked row per refresh. Once expired it can no
            // longer be replayed into a family revocation, so it can go.
            sqlx::query("DELETE FROM oauth_refresh_tokens WHERE expires_at < NOW()")
                .execute(&state.db.pool)
                .await
                .map_err(|_| "Maintenance failed")?;
            super::oauth::store::prune_unused_clients(&state.db)
                .await
                .map_err(|_| "Maintenance failed")?;
            sqlx::query("DELETE FROM background_jobs WHERE status='completed' AND finished_at < NOW()-INTERVAL '7 days'")
                .execute(&state.db.pool).await.map_err(|_| "Maintenance failed")?;
            super::secret::purge_deleted(&state.db)
                .await
                .map_err(|_| "Maintenance failed")?;
        }
        Task::SecretExpirySweep => {
            let client = notify::smtp_client(state)?;
            // Marked per project as each email goes out, so a failure part way
            // through retries only the projects still unsent, and a project
            // nobody could be emailed does not hold up the ones after it.
            notify::send_expiry_notices(&state.db, &state.config.base_url, |to, subject, body| {
                notify::smtp_send(&client, to, subject, body)
            })
            .await
            .map_err(|_| "Expiry sweep failed")?;
        }
        Task::IdentityThrottledAlert { identity_id } => {
            let alert = notify::throttle_alert(&state.db, identity_id)
                .await
                .map_err(|_| "Identity lookup failed")?;
            let Some(alert) = alert else {
                return Ok(());
            };
            let (subject, body) = notify::throttle_email(&alert, &state.config.base_url);
            notify::send_to_admins(state, alert.org_id, &subject, &body).await?;
        }
    }
    Ok(())
}
async fn schedule(pool: &PgPool) -> Result<(), AppError> {
    // The database clock and unique key make this safe with multiple replicas.
    sqlx::query(r#"INSERT INTO background_jobs (id,kind,payload,dedupe_key)
        VALUES ($1,'maintenance','{"type":"maintenance"}', 'maintenance:' || to_char(NOW() AT TIME ZONE 'UTC','YYYY-MM-DD'))
        ON CONFLICT (dedupe_key) DO NOTHING"#).bind(Uuid::new_v4()).execute(pool).await?;
    sqlx::query(r#"INSERT INTO background_jobs (id,kind,payload,dedupe_key)
        VALUES ($1,'secret_expiry_sweep','{"type":"secret_expiry_sweep"}', 'secret_expiry_sweep:' || to_char(NOW() AT TIME ZONE 'UTC','YYYY-MM-DD'))
        ON CONFLICT (dedupe_key) DO NOTHING"#).bind(Uuid::new_v4()).execute(pool).await?;
    Ok(())
}
/// Start only in main, not router assembly (HTTP tests must not start workers).
/// A running attempt gets up to 60 seconds, shorter than the 90 second lease.
pub fn spawn(
    state: AppState,
) -> (
    tokio::sync::watch::Sender<bool>,
    tokio::task::JoinHandle<()>,
) {
    let (stop, mut stopping) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(async move {
        loop {
            if *stopping.borrow() {
                break;
            }
            if let Err(error) = schedule(&state.db.pool).await {
                tracing::error!(%error, "Job scheduler failed");
            }
            match claim(&state.db.pool).await {
                Ok(Some(job)) => {
                    let result = tokio::time::timeout(
                        std::time::Duration::from_secs(60),
                        execute(&state, &job),
                    )
                    .await;
                    let error = match result {
                        Ok(Ok(())) => None,
                        Ok(Err(e)) => Some(e),
                        Err(_) => Some("Job timed out"),
                    };
                    if let Some(reason) = error {
                        tracing::warn!(job_id=%job.id, reason, "Job attempt failed");
                    }
                    if let Err(error) = finish(&state.db.pool, &job, error).await {
                        tracing::error!(%error, job_id=%job.id, "Job acknowledgement failed");
                    }
                    continue;
                }
                Ok(None) => {}
                Err(error) => tracing::error!(%error, "Job claim failed"),
            }
            tokio::select! { _ = stopping.changed() => break, _ = tokio::time::sleep(std::time::Duration::from_secs(2)) => {} }
        }
    });
    (stop, handle)
}

#[cfg(test)]
mod tests {
    use super::*;
    async fn add(pool: &PgPool, when: DateTime<Utc>) {
        enqueue(
            &mut pool.acquire().await.unwrap(),
            None,
            Task::Maintenance,
            when,
            None,
        )
        .await
        .unwrap();
    }
    #[sqlx::test]
    async fn concurrent_workers_claim_once_and_respect_schedule(pool: PgPool) {
        add(&pool, Utc::now()).await;
        let (a, b) = tokio::join!(claim(&pool), claim(&pool));
        assert_eq!(
            usize::from(a.unwrap().is_some()) + usize::from(b.unwrap().is_some()),
            1
        );
        add(&pool, Utc::now() + chrono::Duration::hours(1)).await;
        assert!(claim(&pool).await.unwrap().is_none());
    }
    #[sqlx::test]
    async fn expired_leases_retry_and_fence_old_workers(pool: PgPool) {
        add(&pool, Utc::now()).await;
        let first = claim(&pool).await.unwrap().unwrap();
        sqlx::query("UPDATE background_jobs SET lease_until=NOW()-INTERVAL '1 second'")
            .execute(&pool)
            .await
            .unwrap();
        let second = claim(&pool).await.unwrap().unwrap();
        finish(&pool, &first, None).await.unwrap();
        let status: String = sqlx::query_scalar("SELECT status FROM background_jobs")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(status, "running");
        finish(&pool, &second, Some("Email delivery failed"))
            .await
            .unwrap();
        assert!(claim(&pool).await.unwrap().is_none());
        sqlx::query("UPDATE background_jobs SET attempts=max_attempts-1, run_at=NOW()")
            .execute(&pool)
            .await
            .unwrap();
        let last = claim(&pool).await.unwrap().unwrap();
        finish(&pool, &last, Some("Email delivery failed"))
            .await
            .unwrap();
        let status: String = sqlx::query_scalar("SELECT status FROM background_jobs")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(status, "failed");
    }
    #[sqlx::test]
    async fn enqueue_rolls_back_and_scheduler_deduplicates(pool: PgPool) {
        let mut tx = pool.begin().await.unwrap();
        enqueue(&mut tx, None, Task::Maintenance, Utc::now(), None)
            .await
            .unwrap();
        tx.rollback().await.unwrap();
        assert!(claim(&pool).await.unwrap().is_none());
        let (a, b) = tokio::join!(schedule(&pool), schedule(&pool));
        a.unwrap();
        b.unwrap();
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM background_jobs")
            .fetch_one(&pool)
            .await
            .unwrap();
        // One maintenance run and one expiry sweep, not two of each.
        assert_eq!(count, 2);
    }
}
