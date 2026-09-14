use crate::i18n::{date, number, tr};
use dioxus::prelude::*;
#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "server", derive(sqlx::FromRow))]
pub struct JobInfo {
    id: String,
    kind: String,
    status: String,
    attempts: i32,
    run_at: String,
    last_error: Option<String>,
}
#[cfg(feature = "server")]
fn owner(session: auth::UserSession) -> Result<uuid::Uuid, crate::models::AppError> {
    session
        .data()
        .ok()
        .and_then(|u| uuid::Uuid::parse_str(&u.id).ok())
        .ok_or(crate::models::AppError::Unauthorized)
}
#[post("/api/jobs/list", session: auth::UserSession, state: crate::server::state::AppState)]
async fn list_jobs() -> Result<Vec<JobInfo>, ServerFnError> {
    let rows = sqlx::query_as::<_, (String,String,String,i32,chrono::DateTime<chrono::Utc>,Option<String>)>(
        "SELECT id::TEXT,kind,status,attempts,run_at,last_error FROM background_jobs WHERE owner_id=$1 ORDER BY created_at DESC LIMIT 50")
        .bind(owner(session)?).fetch_all(&state.db.pool).await.map_err(crate::models::AppError::from)?;
    Ok(rows
        .into_iter()
        .map(|(id, kind, status, attempts, run_at, last_error)| JobInfo {
            id,
            kind,
            status,
            attempts,
            run_at: run_at.to_rfc3339(),
            last_error,
        })
        .collect())
}
#[post("/api/jobs/email", session: auth::UserSession, state: crate::server::state::AppState)]
async fn schedule_email(delay_seconds: u32) -> Result<(), ServerFnError> {
    use crate::models::AppError;
    if ![0, 60, 3600].contains(&delay_seconds) {
        return Err(AppError::Validation("Invalid delay".into()).into());
    }
    let owner = owner(session)?;
    let mut tx = state.db.pool.begin().await.map_err(AppError::from)?;
    // Serialize quota checks across requests and replicas.
    sqlx::query("SELECT id FROM users WHERE id=$1 FOR UPDATE")
        .bind(owner)
        .fetch_one(&mut *tx)
        .await
        .map_err(AppError::from)?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM background_jobs WHERE owner_id=$1 AND created_at > NOW()-INTERVAL '1 hour'")
        .bind(owner).fetch_one(&mut *tx).await.map_err(AppError::from)?;
    if count >= 5 {
        return Err(AppError::LimitExceeded("Five example emails per hour".into()).into());
    }
    crate::server::jobs::enqueue(
        &mut tx,
        Some(owner),
        crate::server::jobs::Task::ExampleEmail,
        chrono::Utc::now() + chrono::Duration::seconds(delay_seconds.into()),
        None,
    )
    .await?;
    tx.commit().await.map_err(AppError::from)?;
    Ok(())
}
#[cfg(feature = "server")]
async fn retry_owned(
    pool: &sqlx::PgPool,
    owner: uuid::Uuid,
    id: uuid::Uuid,
) -> Result<(), crate::models::AppError> {
    let result = sqlx::query("UPDATE background_jobs SET status='pending',attempts=0,run_at=NOW(),finished_at=NULL,last_error=NULL WHERE id=$1 AND owner_id=$2 AND status='failed'")
        .bind(id).bind(owner).execute(pool).await?;
    if result.rows_affected() == 0 {
        return Err(crate::models::AppError::NotFound);
    }
    Ok(())
}
#[post("/api/jobs/retry", session: auth::UserSession, state: crate::server::state::AppState)]
async fn retry_job(id: String) -> Result<(), ServerFnError> {
    retry_owned(
        &state.db.pool,
        owner(session)?,
        uuid::Uuid::parse_str(&id).map_err(|_| crate::models::AppError::NotFound)?,
    )
    .await?;
    Ok(())
}
#[component]
pub fn JobsCard() -> Element {
    let mut jobs = use_resource(list_jobs);
    let mut delay = use_signal(|| 0_u32);
    let mut busy = use_signal(|| false);
    let mut notice = use_signal(String::new);
    rsx! {
        section { class: "card bg-base-200 border border-base-300 mt-6",
            div { class: "card-body",
                h2 { class: "card-title", {tr("Background jobs")} }
                p { {tr("Schedule an email to yourself to try the background worker. Up to five per hour.")} }
                div { class: "flex flex-wrap items-center gap-2",
                    select { class: "select select-bordered", aria_label: tr("Delivery time"), value: "{delay}", onchange: move |e| delay.set(e.value().parse().unwrap_or(0)),
                        option { value: "0", {tr("Now")} }
                        option { value: "60", {tr("In one minute")} }
                        option { value: "3600", {tr("In one hour")} }
                    }
                    button { class: "btn btn-primary", disabled: busy(), onclick: move |_| async move {
                        busy.set(true); notice.set(String::new());
                        match schedule_email(delay()).await {
                            Ok(()) => { notice.set("Email scheduled.".into()); jobs.restart(); },
                            Err(_) => notice.set("Could not schedule email. Check your connection or hourly limit.".into()),
                        }
                        busy.set(false);
                    }, {tr("Schedule email")} }
                    button { class: "btn btn-ghost", onclick: move |_| jobs.restart(), {tr("Refresh")} }
                }
                if !notice().is_empty() { p { role: "status", {tr(&notice())} } }
                match &*jobs.read() {
                    None => rsx! { p { role: "status", {tr("Loading jobs…")} } },
                    Some(Err(_)) => rsx! { p { role: "alert", {tr("Could not load jobs.")} } },
                    Some(Ok(rows)) => rsx! {
                        if rows.is_empty() { p { {tr("No jobs yet.")} } }
                        for job in rows {
                            div { key: "{job.id}", class: "border-t border-base-300 py-3",
                                p { strong { {tr(&job.kind)} } " · " {tr(&job.status)} }
                                p { class: "text-sm", {date(&job.run_at)} " · " {tr("Attempts")} ": " {number(job.attempts as usize)} }
                                if let Some(error) = &job.last_error { p { class: "text-sm text-error", {tr(error)} } }
                                if job.status == "failed" {
                                    button { class: "btn btn-outline btn-sm mt-2", disabled: busy(), onclick: {
                                        let id = job.id.clone();
                                        move |_| { let id = id.clone(); async move {
                                            busy.set(true);
                                            match retry_job(id).await { Ok(()) => { notice.set(String::new()); jobs.restart(); }, Err(_) => notice.set("Could not retry job.".into()) }
                                            busy.set(false);
                                        } }
                                    }, {tr("Retry")} }
                                }
                            }
                        }
                    },
                }
            }
        }
    }
}
#[cfg(all(test, feature = "server"))]
mod tests {
    use super::*;
    #[sqlx::test]
    async fn retry_is_owner_scoped_and_only_failed_jobs(pool: sqlx::PgPool) {
        let db = crate::server::db::Database::from_pool(pool.clone());
        let alice = crate::server::test_support::seed_user(&db, "jobs-alice").await;
        let bob = crate::server::test_support::seed_user(&db, "jobs-bob").await;
        crate::server::jobs::enqueue(
            &mut pool.acquire().await.unwrap(),
            Some(alice),
            crate::server::jobs::Task::Maintenance,
            chrono::Utc::now(),
            None,
        )
        .await
        .unwrap();
        let id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM background_jobs")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(retry_owned(&pool, alice, id).await.is_err());
        sqlx::query("UPDATE background_jobs SET status='failed'")
            .execute(&pool)
            .await
            .unwrap();
        assert!(retry_owned(&pool, bob, id).await.is_err());
        retry_owned(&pool, alice, id).await.unwrap();
    }
}
