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

use std::future::Future;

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
    #[derive(sqlx::FromRow)]
    struct Row {
        id: Uuid,
        key: String,
        expires_at: Ts,
        project_id: Uuid,
        org_id: Uuid,
        project_name: String,
        project_slug: String,
        stage: i16,
    }
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT s.id, s.key, s.expires_at,
                p.id AS project_id, p.org_id, p.name AS project_name, p.slug AS project_slug,
                (CASE WHEN s.expires_at <= NOW() THEN $3::SMALLINT ELSE $2::SMALLINT END) AS stage
         FROM secrets s
         JOIN projects p ON p.id = s.project_id
         WHERE EXISTS (
             SELECT 1 FROM secret_values v
             WHERE v.secret_id = s.id AND v.deleted_at IS NULL
         )
           AND ((s.expires_at <= NOW() AND s.expiry_notified_stage < $3)
             OR (s.expires_at > NOW()
                 AND s.expires_at <= NOW() + make_interval(days => $1)
                 AND s.expiry_notified_stage < $2))
         ORDER BY p.id, s.expires_at <= NOW(), s.key",
    )
    .bind(EXPIRY_WARNING_DAYS)
    .bind(STAGE_WARNED)
    .bind(STAGE_EXPIRED)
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
    let name = header_safe(&notice.project_name);
    let subject = if expired {
        format!("Secrets in {name} have expired")
    } else {
        format!("Secrets in {name} expire soon")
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
    let subject = format!("{} was throttled", header_safe(&alert.identity_name));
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

/// `name` with control characters removed, for an email subject. Names are
/// chosen by users, and a newline in a header would let one add headers of
/// its own.
fn header_safe(name: &str) -> String {
    name.chars().filter(|c| !c.is_control()).collect()
}

/// Send every expiry reminder that is due, one project at a time, through
/// `send(to, subject, body)`.
///
/// A notice is marked sent once any recipient got it. One that reached nobody
/// is logged and stays due for the next sweep, and the projects after it are
/// still sent: a bad address in one organization must not hold up the rest.
pub async fn send_expiry_notices<F, Fut>(
    db: &Database,
    base_url: &str,
    mut send: F,
) -> Result<(), AppError>
where
    F: FnMut(String, String, String) -> Fut,
    Fut: Future<Output = Result<(), &'static str>>,
{
    for notice in expiry_due(db).await? {
        let (subject, body) = expiry_email(&notice, base_url);
        let recipients = admin_emails(db, notice.org_id).await?;
        if !recipients.is_empty() && send_each(recipients, &subject, &body, &mut send).await == 0 {
            tracing::warn!(project_id = %notice.project_id, "no admin could be sent the expiry reminder");
            continue;
        }
        mark_expiry_sent(db, &notice).await?;
    }
    Ok(())
}

/// Send `subject` and `body` to each recipient in turn through `send`, and
/// return how many it reached. A failed recipient is logged and skipped, so
/// one bad address does not keep the email from everyone else.
pub async fn send_each<F, Fut>(
    recipients: Vec<String>,
    subject: &str,
    body: &str,
    send: &mut F,
) -> usize
where
    F: FnMut(String, String, String) -> Fut,
    Fut: Future<Output = Result<(), &'static str>>,
{
    let mut delivered = 0;
    for to in recipients {
        match send(to, subject.to_string(), body.to_string()).await {
            Ok(()) => delivered += 1,
            Err(reason) => tracing::warn!(subject, reason, "an admin email failed, sending on"),
        }
    }
    delivered
}

/// The configured SMTP client.
///
/// Errors are the job runner's safe categories, never SMTP responses.
pub fn smtp_client(state: &AppState) -> Result<smtp::AsyncSmtpClientImpl, &'static str> {
    let config = smtp::SmtpConfig {
        from: state.config.smtp_from.clone(),
        host: state.config.smtp_host.clone(),
        port: state.config.smtp_port,
        user: state.secrets.smtp_user.clone(),
        password: state.secrets.smtp_password.clone(),
        security: state.config.smtp_security,
    };
    smtp::AsyncSmtpClientImpl::new(config).map_err(|_| "Email configuration failed")
}

/// Send one email through `client`.
pub async fn smtp_send(
    client: &smtp::AsyncSmtpClientImpl,
    to: String,
    subject: String,
    body: String,
) -> Result<(), &'static str> {
    let to = to.parse().map_err(|_| "Invalid recipient")?;
    let message = smtp::Email::builder(to)
        .subject(&subject)
        .body(&body)
        .build();
    smtp::AsyncSmtpClient::send_email(client, message)
        .await
        .map_err(|_| "Email delivery failed")
}

/// Send one email to every owner and admin of `org_id`, skipping any that
/// fail. An error only when there were recipients and none was reached.
pub async fn send_to_admins(
    state: &AppState,
    org_id: Uuid,
    subject: &str,
    body: &str,
) -> Result<(), &'static str> {
    let recipients = admin_emails(&state.db, org_id)
        .await
        .map_err(|_| "Recipient lookup failed")?;
    if recipients.is_empty() {
        return Ok(());
    }
    let client = smtp_client(state)?;
    let mut send = |to, subject, body| smtp_send(&client, to, subject, body);
    if send_each(recipients, subject, body, &mut send).await == 0 {
        return Err("Email delivery failed");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::org::Role;
    use crate::server::org_context::OrgContext;
    use crate::server::test_support::seed_user;
    use crate::server::{org, project, secret};
    use enveil_core::identity::Principal;
    use sqlx::PgPool;

    /// A project holding `keys` in dev, each expiring `days` from now (`None`
    /// for never).
    async fn project_with(db: &Database, keys: &[(&str, Option<i64>)]) -> (OrgContext, Uuid) {
        owned_project_with(db, "owner", keys).await
    }

    /// [`project_with`], in a team organization of its own for `owner`, so
    /// admins can be added.
    async fn owned_project_with(
        db: &Database,
        owner: &str,
        keys: &[(&str, Option<i64>)],
    ) -> (OrgContext, Uuid) {
        let user = seed_user(db, owner).await;
        let organization = org::create(db, user, owner).await.unwrap();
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
            secret::set_expiry(
                db,
                &ctx,
                Principal::User(user),
                project.id,
                key,
                expires_at,
                None,
            )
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
        secret::set_expiry(
            &db,
            &ctx,
            Principal::User(ctx.user_id()),
            project,
            "KEY",
            Some(renewed),
            None,
        )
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

    #[sqlx::test]
    async fn one_bad_address_does_not_stop_the_sweep(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (alpha, _) = owned_project_with(&db, "alpha", &[("A_KEY", Some(-1))]).await;
        // Sorts after the owner, so the failing address is tried first.
        let admin = seed_user(&db, "zed-alpha").await;
        org::add_member(&db, alpha.org_id(), admin, Role::Admin)
            .await
            .unwrap();
        owned_project_with(&db, "beta", &[("B_KEY", Some(-1))]).await;
        owned_project_with(&db, "gamma", &[("C_KEY", Some(-1))]).await;

        let mut attempts = Vec::new();
        send_expiry_notices(&db, "", |to: String, _subject, _body| {
            let result = if to == "alpha@example.test" || to == "gamma@example.test" {
                Err("Invalid recipient")
            } else {
                Ok(())
            };
            attempts.push(to);
            std::future::ready(result)
        })
        .await
        .unwrap();

        attempts.sort();
        assert_eq!(
            attempts,
            [
                "alpha@example.test",
                "beta@example.test",
                "gamma@example.test",
                "zed-alpha@example.test"
            ],
            "every recipient of every project is tried"
        );
        // Sent where anyone got it; still due where nobody did.
        let due = expiry_due(&db).await.unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(keys(&due[0]), vec!["C_KEY"]);
    }

    #[sqlx::test]
    async fn only_the_orgs_owners_and_admins_are_emailed(pool: PgPool) {
        let db = Database::from_pool(pool);
        let owner = seed_user(&db, "owner").await;
        let team = org::create(&db, owner, "Acme").await.unwrap();
        for (name, role) in [("admin", Role::Admin), ("member", Role::Member)] {
            let user = seed_user(&db, name).await;
            org::add_member(&db, team.id, user, role).await.unwrap();
        }
        let outsider = seed_user(&db, "outsider").await;
        org::create(&db, outsider, "Elsewhere").await.unwrap();

        assert_eq!(
            admin_emails(&db, team.id).await.unwrap(),
            vec!["admin@example.test", "owner@example.test"]
        );
    }

    #[test]
    fn names_cannot_add_email_headers() {
        let alert = ThrottleAlert {
            org_id: Uuid::nil(),
            identity_name: "ci\r\nBcc: someone@example.test".into(),
            project_name: None,
            environment_name: None,
            secret_key: None,
        };
        let (subject, _) = throttle_email(&alert, "");
        assert_eq!(subject, "ciBcc: someone@example.test was throttled");

        let notice = ExpiryNotice {
            project_id: Uuid::nil(),
            org_id: Uuid::nil(),
            project_name: "Acme\nAPI".into(),
            project_slug: "acme-api".into(),
            stage: STAGE_WARNED,
            secrets: vec![],
        };
        assert_eq!(
            expiry_email(&notice, "").0,
            "Secrets in AcmeAPI expire soon"
        );
    }
}
