//! Emails to an organization's owners and admins: secrets about to expire, and
//! machine identities that hit their read budget.
//!
//! Both are sent from background jobs, so recipients and details are resolved
//! when the job runs, never carried in its payload. They name keys, projects
//! and identities, and never a value: an inbox is not a place a credential
//! should land.
//!
//! Choosing what to send is kept apart from sending it, so the selection and
//! the bookkeeping can be tested without an SMTP server.

use uuid::Uuid;

use crate::models::AppError;
use crate::server::db::Database;
use crate::server::org_email::html_escape;
use crate::server::state::AppState;

type Ts = chrono::DateTime<chrono::Utc>;

/// How far ahead of its expiry a secret is first warned about. A week leaves
/// time to rotate a key through whoever issues it before anything breaks.
pub const EXPIRY_WARNING_DAYS: i32 = 7;

/// Reminder stages in `secrets.expiry_notified_stage`.
pub const STAGE_WARNED: i16 = 1;
pub const STAGE_EXPIRED: i16 = 2;

/// One secret named in an expiry email.
#[derive(Debug, Clone, PartialEq)]
pub struct ExpiringSecret {
    pub id: Uuid,
    pub key: String,
    pub expires_at: Ts,
}

/// One email's worth of expiry reminders: one project, one stage.
#[derive(Debug, Clone, PartialEq)]
pub struct ExpiryNotice {
    pub project_id: Uuid,
    pub org_id: Uuid,
    pub project_name: String,
    pub project_slug: String,
    /// [`STAGE_WARNED`] or [`STAGE_EXPIRED`]: the stage sending this reaches.
    pub stage: i16,
    pub secrets: Vec<ExpiringSecret>,
}

/// Reminders due now: secrets expiring within [`EXPIRY_WARNING_DAYS`] that were
/// not yet warned about, and expired secrets not yet reported as expired.
///
/// A secret that is already past its date when first seen skips the warning
/// and goes straight to the expired notice; warning that something "expires
/// soon" after it has expired would be wrong.
pub async fn expiry_due(db: &Database) -> Result<Vec<ExpiryNotice>, AppError> {
    let rows = sqlx::query!(
        r#"SELECT s.id, s.key, s.expires_at as "expires_at!: Ts",
                  p.id as project_id, p.org_id, p.name as project_name, p.slug as project_slug,
                  (CASE WHEN s.expires_at <= NOW() THEN $3::SMALLINT ELSE $2::SMALLINT END) as "stage!"
           FROM secrets s
           JOIN projects p ON p.id = s.project_id
           WHERE (s.expires_at <= NOW() AND s.expiry_notified_stage < $3)
              OR (s.expires_at > NOW()
                  AND s.expires_at <= NOW() + make_interval(days => $1)
                  AND s.expiry_notified_stage < $2)
           ORDER BY p.id, s.expires_at <= NOW(), s.key"#,
        EXPIRY_WARNING_DAYS,
        STAGE_WARNED,
        STAGE_EXPIRED
    )
    .fetch_all(&db.pool)
    .await?;

    let mut notices: Vec<ExpiryNotice> = Vec::new();
    for row in rows {
        let secret = ExpiringSecret {
            id: row.id,
            key: row.key,
            expires_at: row.expires_at,
        };
        match notices.last_mut() {
            Some(last) if last.project_id == row.project_id && last.stage == row.stage => {
                last.secrets.push(secret);
            }
            _ => notices.push(ExpiryNotice {
                project_id: row.project_id,
                org_id: row.org_id,
                project_name: row.project_name,
                project_slug: row.project_slug,
                stage: row.stage,
                secrets: vec![secret],
            }),
        }
    }
    Ok(notices)
}

/// Record that `notice` went out, so the next sweep does not send it again.
///
/// Matches on the expiry the notice was about: if someone renewed the key
/// between the sweep reading it and this write, the new date keeps stage 0
/// and gets its own reminders.
pub async fn mark_expiry_sent(db: &Database, notice: &ExpiryNotice) -> Result<(), AppError> {
    let ids: Vec<Uuid> = notice.secrets.iter().map(|s| s.id).collect();
    let dates: Vec<Ts> = notice.secrets.iter().map(|s| s.expires_at).collect();
    sqlx::query!(
        r#"UPDATE secrets s SET expiry_notified_stage = $1
           FROM UNNEST($2::UUID[], $3::TIMESTAMPTZ[]) AS sent(id, expires_at)
           WHERE s.id = sent.id AND s.expires_at = sent.expires_at
             AND s.expiry_notified_stage < $1"#,
        notice.stage,
        &ids,
        &dates as &[Ts]
    )
    .execute(&db.pool)
    .await?;
    Ok(())
}

/// Subject and HTML body of an expiry reminder. Key names and dates only.
pub fn expiry_email(notice: &ExpiryNotice, base_url: &str) -> (String, String) {
    let expired = notice.stage == STAGE_EXPIRED;
    let subject = if expired {
        format!("Secrets in {} have expired", notice.project_name)
    } else {
        format!("Secrets in {} expire soon", notice.project_name)
    };
    let project = html_escape(&notice.project_name);
    let intro = if expired {
        format!("These secrets in <b>{project}</b> have passed their expiry date:")
    } else {
        format!("These secrets in <b>{project}</b> expire within {EXPIRY_WARNING_DAYS} days:")
    };
    let items: String = notice
        .secrets
        .iter()
        .map(|s| {
            format!(
                "<li><code>{}</code>, {}</li>",
                html_escape(&s.key),
                s.expires_at.format("%Y-%m-%d %H:%M UTC")
            )
        })
        .collect();
    let link = html_escape(&format!(
        "{}/projects/{}",
        base_url.trim_end_matches('/'),
        notice.project_slug
    ));
    let body = format!(
        "<p>{intro}</p><ul>{items}</ul><p>Rotate them with whoever issued them, then store the new value and its new expiry with <code>enveil set KEY --expires</code> or in the <a href=\"{link}\">dashboard</a>.</p>"
    );
    (subject, body)
}

/// What an identity throttle alert says. Resolved from the newest refusal in
/// the audit trail, so the job payload carries nothing but the identity.
#[derive(Debug, Clone, PartialEq)]
pub struct ThrottleAlert {
    pub org_id: Uuid,
    pub identity_name: String,
    pub project_name: Option<String>,
    pub environment_name: Option<String>,
    /// The key it was refused, or `None` for an export of the environment.
    pub secret_key: Option<String>,
}

/// The alert for `identity_id`, or `None` if the identity is gone or already
/// revoked, in which case there is nothing left for anyone to do.
pub async fn throttle_alert(
    db: &Database,
    identity_id: Uuid,
) -> Result<Option<ThrottleAlert>, AppError> {
    let row = sqlx::query!(
        r#"SELECT i.org_id, i.name,
                  p.name as "project_name?", e.name as "environment_name?",
                  refusal.secret_key as "secret_key?"
           FROM machine_identities i
           LEFT JOIN LATERAL (
               SELECT a.project_id, a.environment_id, a.secret_key
               FROM audit_events a
               WHERE a.actor_kind = 'machine' AND a.actor_id = i.id AND a.action = $2
               ORDER BY a.occurred_at DESC
               LIMIT 1
           ) refusal ON TRUE
           LEFT JOIN projects p ON p.id = refusal.project_id
           LEFT JOIN environments e ON e.id = refusal.environment_id
           WHERE i.id = $1 AND i.revoked_at IS NULL"#,
        identity_id,
        enveil_core::audit::AuditAction::IdentityThrottled.as_db_str()
    )
    .fetch_optional(&db.pool)
    .await?;
    Ok(row.map(|row| ThrottleAlert {
        org_id: row.org_id,
        identity_name: row.name,
        project_name: row.project_name,
        environment_name: row.environment_name,
        secret_key: row.secret_key,
    }))
}

/// Subject and HTML body of a throttle alert. Names only, never a value.
pub fn throttle_email(alert: &ThrottleAlert, base_url: &str) -> (String, String) {
    let subject = format!("{} was throttled", alert.identity_name);
    let identity = html_escape(&alert.identity_name);
    let refused = match &alert.secret_key {
        Some(key) => format!("a read of <code>{}</code>", html_escape(key)),
        None => "an export of every secret".to_string(),
    };
    let place = match (&alert.project_name, &alert.environment_name) {
        (Some(project), Some(environment)) => format!(
            " in <b>{}/{}</b>",
            html_escape(project),
            html_escape(environment)
        ),
        (Some(project), None) => format!(" in <b>{}</b>", html_escape(project)),
        _ => String::new(),
    };
    let link = html_escape(&format!("{}/identities", base_url.trim_end_matches('/')));
    let hours = crate::server::machine_identity::THROTTLE_ALERT_INTERVAL_HOURS;
    let body = format!(
        "<p>The machine identity <b>{identity}</b> was refused {refused}{place} because it went over its read budget. Nothing was disclosed by the refused request.</p>\
         <p>The budget is intentional: it stops a looping or compromised agent from draining secrets. If this is not expected, revoke the identity in the <a href=\"{link}\">dashboard</a>.</p>\
         <p>Further refusals for this identity in the next {hours} hours will not send another email.</p>"
    );
    (subject, body)
}

/// Email addresses of the organization's owners and admins.
pub async fn admin_emails(db: &Database, org_id: Uuid) -> Result<Vec<String>, AppError> {
    Ok(sqlx::query_scalar!(
        r#"SELECT u.email FROM organization_members m
           JOIN users u ON u.id = m.user_id
           WHERE m.org_id = $1 AND m.role IN ('owner', 'admin')
           ORDER BY u.email"#,
        org_id
    )
    .fetch_all(&db.pool)
    .await?)
}

/// Send one email to every owner and admin of `org_id`.
///
/// Errors are the job runner's safe categories, never SMTP responses.
pub async fn send_to_admins(
    state: &AppState,
    org_id: Uuid,
    subject: &str,
    body: &str,
) -> Result<(), &'static str> {
    let recipients = admin_emails(&state.db, org_id)
        .await
        .map_err(|_| "Recipient lookup failed")?;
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
    for email in recipients {
        let to = email.parse().map_err(|_| "Invalid recipient")?;
        let message = smtp::Email::builder(to).subject(subject).body(body).build();
        smtp::AsyncSmtpClient::send_email(&client, message)
            .await
            .map_err(|_| "Email delivery failed")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::org_context::OrgContext;
    use crate::server::test_support::seed_user;
    use crate::server::{org, project, secret};
    use enveil_core::identity::Principal;
    use sqlx::PgPool;

    /// A project holding `keys` in dev, each expiring `days` from now (`None`
    /// for never).
    async fn project_with(db: &Database, keys: &[(&str, Option<i64>)]) -> (OrgContext, Uuid) {
        let user = seed_user(db, "owner").await;
        let organization = org::create_personal(db, user, "owner@example.test")
            .await
            .unwrap();
        let ctx = OrgContext::resolve(db, user, organization.id)
            .await
            .unwrap();
        let master = crypto::encryption::generate_key();
        let project = project::create(db, &ctx, "Acme API", None, &master)
            .await
            .unwrap();
        let dev = project::environments(db, &ctx, project.id).await.unwrap()[0].id;
        for (key, days) in keys {
            secret::set(
                db,
                &ctx,
                Principal::User(user),
                project.id,
                dev,
                key,
                "sk_live_never_in_an_email",
                &master,
                None,
            )
            .await
            .unwrap();
            let expires_at = days.map(|d| chrono::Utc::now() + chrono::Duration::days(d));
            secret::set_expiry(db, &ctx, project.id, key, expires_at)
                .await
                .unwrap();
        }
        (ctx, project.id)
    }

    fn keys(notice: &ExpiryNotice) -> Vec<&str> {
        notice.secrets.iter().map(|s| s.key.as_str()).collect()
    }

    #[sqlx::test]
    async fn the_sweep_warns_once_then_reports_the_expiry_once(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (_ctx, project) = project_with(
            &db,
            &[
                ("SOON", Some(3)),
                ("GONE", Some(-1)),
                ("LATER", Some(30)),
                ("FOREVER", None),
            ],
        )
        .await;

        let due = expiry_due(&db).await.unwrap();
        assert_eq!(due.len(), 2, "one email per project and stage: {due:?}");
        assert_eq!((due[0].stage, keys(&due[0])), (STAGE_WARNED, vec!["SOON"]));
        assert_eq!((due[1].stage, keys(&due[1])), (STAGE_EXPIRED, vec!["GONE"]));
        assert!(due.iter().all(|n| n.project_id == project));

        for notice in &due {
            mark_expiry_sent(&db, notice).await.unwrap();
        }
        assert!(
            expiry_due(&db).await.unwrap().is_empty(),
            "a second sweep sends nothing"
        );

        // Once the warned secret lapses, it is reported again, as expired.
        sqlx::query(
            "UPDATE secrets SET expires_at = NOW() - INTERVAL '1 minute' WHERE key = 'SOON'",
        )
        .execute(&db.pool)
        .await
        .unwrap();
        let due = expiry_due(&db).await.unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!((due[0].stage, keys(&due[0])), (STAGE_EXPIRED, vec!["SOON"]));
    }

    #[sqlx::test]
    async fn a_renewed_expiry_starts_the_reminders_over(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (ctx, project) = project_with(&db, &[("KEY", Some(-1))]).await;
        let notice = expiry_due(&db).await.unwrap().remove(0);

        // Renewed between the sweep reading it and marking it sent: the new
        // date keeps its own reminders.
        let renewed = chrono::Utc::now() + chrono::Duration::days(2);
        secret::set_expiry(&db, &ctx, project, "KEY", Some(renewed))
            .await
            .unwrap();
        mark_expiry_sent(&db, &notice).await.unwrap();
        let due = expiry_due(&db).await.unwrap();
        assert_eq!((due[0].stage, keys(&due[0])), (STAGE_WARNED, vec!["KEY"]));
    }

    #[test]
    fn expiry_emails_name_keys_and_dates_only() {
        let notice = ExpiryNotice {
            project_id: Uuid::nil(),
            org_id: Uuid::nil(),
            project_name: "Acme <API>".into(),
            project_slug: "acme-api".into(),
            stage: STAGE_WARNED,
            secrets: vec![ExpiringSecret {
                id: Uuid::nil(),
                key: "STRIPE_KEY".into(),
                expires_at: "2026-10-10T08:00:00Z".parse().unwrap(),
            }],
        };
        let (subject, body) = expiry_email(&notice, "https://enveil.example/");
        assert_eq!(subject, "Secrets in Acme <API> expire soon");
        assert!(body.contains("<code>STRIPE_KEY</code>, 2026-10-10 08:00 UTC"));
        assert!(body.contains("Acme &lt;API&gt;"), "names are escaped");
        assert!(body.contains("https://enveil.example/projects/acme-api"));

        let expired = ExpiryNotice {
            stage: STAGE_EXPIRED,
            ..notice
        };
        assert_eq!(
            expiry_email(&expired, "").0,
            "Secrets in Acme <API> have expired"
        );
    }

    #[test]
    fn a_throttle_email_says_what_was_refused_and_how_to_stop_it() {
        let alert = ThrottleAlert {
            org_id: Uuid::nil(),
            identity_name: "ci-deploy".into(),
            project_name: Some("Acme API".into()),
            environment_name: Some("Production".into()),
            secret_key: None,
        };
        let (subject, body) = throttle_email(&alert, "https://enveil.example");
        assert_eq!(subject, "ci-deploy was throttled");
        assert!(body.contains("an export of every secret in <b>Acme API/Production</b>"));
        assert!(body.contains("The budget is intentional"));
        assert!(body.contains("revoke the identity"));
        assert!(body.contains("https://enveil.example/identities"));
    }
}
