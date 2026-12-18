//! Secret management server functions.
//!
//! Every endpoint resolves an `OrgContext` before touching anything, so a
//! project id from the client is a request, not authority. Values are returned
//! only by [`reveal_secret`], which is the one function here that discloses a
//! credential — and which audits itself in the store rather than here, so a
//! future caller cannot skip the record.

use dioxus::prelude::*;
use serde::{Deserialize, Serialize};

#[cfg(feature = "server")]
use crate::models::AppError;

/// A project, as the browser sees it. Carries no key material.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProjectInfo {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub description: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProjectSummary {
    pub project: ProjectInfo,
    pub secrets: i64,
    pub environments: i64,
    pub protected: i64,
    pub expiring_secrets: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnvironmentInfo {
    pub id: String,
    pub slug: String,
    pub name: String,
    /// Members may see keys here but not read or change values.
    pub protected: bool,
    /// Whether the caller is an admin: may toggle protection and is not held
    /// back by it. The server enforces both; this only shapes the page.
    pub can_manage: bool,
}

impl EnvironmentInfo {
    /// Values here are out of the caller's reach.
    pub fn locked(&self) -> bool {
        self.protected && !self.can_manage
    }
}

/// A secret's metadata and where it has a value. Never the value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecretInfo {
    pub key: String,
    pub note: Option<String>,
    /// Environment ids that hold a value.
    pub set_in: Vec<String>,
    /// Hosts `enveil run --proxy` may send this secret to.
    pub proxy_hosts: Vec<String>,
    /// Whether a person must approve before the proxy injects it for an agent.
    pub proxy_approval: bool,
    pub proxy_slots: Vec<String>,
    /// RFC 3339, when the credential lapses.
    pub expires_at: Option<String>,
    /// Environments where the key is a link to a value in another project.
    pub links: Vec<LinkInfo>,
}

impl SecretInfo {
    /// None means missing. A linked value uses the source's policy.
    pub fn policy_in(&self, environment_id: &str) -> Option<(&[String], bool)> {
        if self.set_in.iter().any(|id| id == environment_id) {
            Some((&self.proxy_hosts, self.proxy_approval))
        } else {
            self.links
                .iter()
                .find(|l| l.environment_id == environment_id)
                .map(|l| (l.proxy_hosts.as_slice(), l.proxy_approval))
        }
    }
}

/// One environment where a key is a link. Never the value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LinkInfo {
    pub environment_id: String,
    /// `project/environment:KEY`, where reads take the value from.
    pub source: String,
    pub proxy_hosts: Vec<String>,
    pub proxy_approval: bool,
    pub proxy_slots: Vec<String>,
}

#[cfg(all(test, feature = "server"))]
#[test]
fn settings_show_source_policy_and_only_edit_local_values() {
    use crate::{orgs::SelectedOrg, pages::projects::SecretSettings};

    fn render(mixed: bool) -> Element {
        use_context_provider(|| SelectedOrg(Signal::new(None)));
        let secret = SecretInfo {
            key: "TOKEN".into(),
            note: None,
            expires_at: None,
            set_in: if mixed { vec!["local".into()] } else { vec![] },
            proxy_hosts: vec!["local.test".into()],
            proxy_slots: vec!["auth".into()],
            proxy_approval: false,
            links: vec![LinkInfo {
                environment_id: "prod".into(),
                source: "shared/live:KEY".into(),
                proxy_hosts: vec!["source.test".into()],
                proxy_slots: vec!["query".into()],
                proxy_approval: true,
            }],
        };
        rsx! { SecretSettings { project_id: "project", secret, on_close: |_| {}, on_changed: |_| {} } }
    }

    for mixed in [false, true] {
        let mut dom = VirtualDom::new_with_props(render, mixed);
        dom.rebuild_in_place();
        let html = dioxus::ssr::render(&dom);
        for text in [
            "shared/live:KEY",
            "source.test",
            "query",
            "approval required",
        ] {
            assert!(html.contains(text), "{text} missing from {html}");
        }
        assert_eq!(html.contains("local.test"), mixed);
        assert_eq!(html.contains("Save settings"), mixed);
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// "user" or "machine".
    pub actor_kind: String,
    pub actor_id: String,
    pub action: String,
    pub project_id: Option<String>,
    pub environment_id: Option<String>,
    pub secret_key: Option<String>,
    pub secret_version: Option<i32>,
    pub proxy_host: Option<String>,
    pub proxy_method: Option<String>,
    pub proxy_path: Option<String>,
    pub upstream_status: Option<i16>,
    pub source_ip: Option<String>,
    pub occurred_at: String,
    /// Whether this action disclosed secret material.
    pub disclosing: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DashboardActivity {
    pub disclosures: usize,
    pub entries: Vec<ActivityEntry>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActivityEntry {
    pub id: String,
    pub action: String,
    pub actor_kind: String,
    pub actor_id: String,
    pub actor_name: Option<String>,
    pub environment_name: Option<String>,
    pub project_name: Option<String>,
    pub project_slug: Option<String>,
    pub secret_key: Option<String>,
    pub secret_exists: bool,
    pub occurred_at: String,
}

/// Resolve the caller and the organization they are acting in.
#[cfg(feature = "server")]
pub(crate) async fn caller_org(
    session: auth::UserSession,
    org_id: Option<String>,
) -> Result<
    (
        &'static crate::server::state::AppState,
        crate::server::org_context::OrgContext,
    ),
    ServerFnError,
> {
    let data = session
        .data()
        .map_err(|_| ServerFnError::from(AppError::Unauthorized))?;
    let state = crate::server::state::AppState::global();
    let user_id = uuid::Uuid::parse_str(&data.id)
        .map_err(|e| ServerFnError::from(AppError::Validation(format!("invalid user id: {e}"))))?;
    let org_id = org_id
        .map(|id| uuid::Uuid::parse_str(&id))
        .transpose()
        .map_err(|e| {
            ServerFnError::from(AppError::Validation(format!(
                "invalid organization id: {e}"
            )))
        })?;

    let ctx =
        crate::server::org_context::OrgContext::resolve_or_personal(&state.db, user_id, org_id)
            .await
            .map_err(ServerFnError::from)?;
    Ok((state, ctx))
}

#[cfg(feature = "server")]
pub(crate) fn parse_id(label: &str, value: &str) -> Result<uuid::Uuid, ServerFnError> {
    uuid::Uuid::parse_str(value)
        .map_err(|e| ServerFnError::from(AppError::Validation(format!("invalid {label}: {e}"))))
}

/// The principal behind a browser session.
#[cfg(feature = "server")]
pub(crate) fn actor(
    ctx: &crate::server::org_context::OrgContext,
) -> enveil_core::identity::Principal {
    enveil_core::identity::Principal::User(ctx.user_id())
}

#[post("/api/projects", session: auth::UserSession)]
pub async fn list_projects(org_id: Option<String>) -> Result<Vec<ProjectInfo>, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let projects = crate::server::project::list(&state.db, &ctx).await?;
    Ok(projects.into_iter().map(project_info).collect())
}

#[cfg(feature = "server")]
fn project_info(project: enveil_core::project::Project) -> ProjectInfo {
    ProjectInfo {
        id: project.id.to_string(),
        slug: project.slug,
        name: project.name,
        description: project.description,
        created_at: project.created_at.to_rfc3339(),
    }
}

#[post("/api/projects/summaries", session: auth::UserSession)]
pub async fn project_summaries(
    org_id: Option<String>,
) -> Result<Vec<ProjectSummary>, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let summaries = crate::server::project::summaries(&state.db, &ctx).await?;
    Ok(summaries
        .into_iter()
        .map(|summary| ProjectSummary {
            project: project_info(summary.project),
            secrets: summary.secrets,
            environments: summary.environments,
            protected: summary.protected,
            expiring_secrets: summary.expiring_secrets,
        })
        .collect())
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExpiryInfo {
    pub project: String,
    pub key: String,
    pub expires_at: String,
}

#[post("/api/secrets/expiring", session: auth::UserSession)]
pub async fn expiring_secrets(org_id: Option<String>) -> Result<Vec<ExpiryInfo>, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let rows = sqlx::query_as::<_, (String, String, chrono::DateTime<chrono::Utc>)>(
        "SELECT p.slug, s.key, s.expires_at
         FROM secrets s JOIN projects p ON p.id = s.project_id
         WHERE p.org_id = $1 AND s.expires_at <= NOW() + make_interval(days => $2)
           AND EXISTS (SELECT 1 FROM secret_values v
                       WHERE v.secret_id = s.id AND v.deleted_at IS NULL)
         ORDER BY s.expires_at, p.slug, s.key",
    )
    .bind(ctx.org_id())
    .bind(crate::server::notify::EXPIRY_WARNING_DAYS)
    .fetch_all(&state.db.pool)
    .await
    .map_err(AppError::from)?;
    Ok(rows
        .into_iter()
        .map(|(project, key, at)| ExpiryInfo {
            project,
            key,
            expires_at: at.to_rfc3339(),
        })
        .collect())
}

#[post("/api/projects/create", session: auth::UserSession)]
pub async fn create_project(
    org_id: Option<String>,
    name: String,
    description: Option<String>,
) -> Result<ProjectInfo, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let project = crate::server::project::create(
        &state.db,
        &ctx,
        &name,
        description.as_deref(),
        &state.secrets.encryption_key,
    )
    .await?;

    crate::server::audit::record(
        &state.db,
        crate::server::audit::Record {
            org_id: ctx.org_id(),
            actor: actor(&ctx),
            action: enveil_core::audit::AuditAction::ProjectCreated,
            project_id: Some(project.id),
            environment_id: None,
            secret_key: None,
            secret_version: None,
            source_ip: None,
        },
    )
    .await;

    Ok(ProjectInfo {
        id: project.id.to_string(),
        slug: project.slug,
        name: project.name,
        description: project.description,
        created_at: project.created_at.to_rfc3339(),
    })
}

#[post("/api/projects/rename", session: auth::UserSession)]
pub async fn rename_project(
    org_id: Option<String>,
    project_id: String,
    name: String,
    slug: Option<String>,
) -> Result<ProjectInfo, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let project_id = parse_id("project id", &project_id)?;
    let project =
        crate::server::project::rename(&state.db, &ctx, project_id, &name, slug.as_deref()).await?;

    crate::server::audit::record(
        &state.db,
        crate::server::audit::Record {
            org_id: ctx.org_id(),
            actor: actor(&ctx),
            action: enveil_core::audit::AuditAction::ProjectRenamed,
            project_id: Some(project.id),
            environment_id: None,
            secret_key: None,
            secret_version: None,
            source_ip: None,
        },
    )
    .await;

    Ok(ProjectInfo {
        id: project.id.to_string(),
        slug: project.slug,
        name: project.name,
        description: project.description,
        created_at: project.created_at.to_rfc3339(),
    })
}

#[post("/api/projects/delete", session: auth::UserSession)]
pub async fn delete_project(
    org_id: Option<String>,
    project_id: String,
) -> Result<(), ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let project_id = parse_id("project id", &project_id)?;
    crate::server::project::delete(&state.db, &ctx, project_id).await?;

    crate::server::audit::record(
        &state.db,
        crate::server::audit::Record {
            org_id: ctx.org_id(),
            actor: actor(&ctx),
            action: enveil_core::audit::AuditAction::ProjectDeleted,
            project_id: None,
            environment_id: None,
            secret_key: None,
            secret_version: None,
            source_ip: None,
        },
    )
    .await;
    Ok(())
}

#[post("/api/projects/environments", session: auth::UserSession)]
pub async fn list_environments(
    org_id: Option<String>,
    project_id: String,
) -> Result<Vec<EnvironmentInfo>, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let project_id = parse_id("project id", &project_id)?;
    let envs = crate::server::project::environments(&state.db, &ctx, project_id).await?;
    let can_manage = ctx.role().at_least(crate::models::org::Role::Admin);
    Ok(envs
        .into_iter()
        .map(|e| EnvironmentInfo {
            id: e.id.to_string(),
            slug: e.slug,
            name: e.name,
            protected: e.protected,
            can_manage,
        })
        .collect())
}

/// Protect or unprotect an environment. Admin or above; audited in the store.
#[post("/api/projects/environments/protected", session: auth::UserSession)]
pub async fn set_environment_protected(
    org_id: Option<String>,
    environment_id: String,
    protected: bool,
) -> Result<(), ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let environment_id = parse_id("environment id", &environment_id)?;
    crate::server::project::set_environment_protected(&state.db, &ctx, environment_id, protected)
        .await?;
    Ok(())
}

#[post("/api/secrets", session: auth::UserSession)]
pub async fn list_secrets(
    org_id: Option<String>,
    project_id: String,
) -> Result<Vec<SecretInfo>, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let project_id = parse_id("project id", &project_id)?;
    let secrets = crate::server::secret::list(&state.db, &ctx, project_id).await?;
    Ok(secrets
        .into_iter()
        .map(|s| SecretInfo {
            key: s.key,
            note: s.note,
            set_in: s.set_in.iter().map(uuid::Uuid::to_string).collect(),
            proxy_hosts: s.proxy_hosts,
            proxy_approval: s.proxy_approval,
            proxy_slots: s.proxy_slots,
            expires_at: s.expires_at.map(|t| t.to_rfc3339()),
            links: s
                .links
                .iter()
                .map(|l| LinkInfo {
                    environment_id: l.environment_id.to_string(),
                    source: l.source(),
                    proxy_hosts: l.proxy_hosts.clone(),
                    proxy_approval: l.proxy_approval,
                    proxy_slots: l.proxy_slots.clone(),
                })
                .collect(),
        })
        .collect())
}

/// The date input sends an empty string to clear the expiry. An omitted
/// field preserves the existing timestamp, including its time of day.
#[cfg(feature = "server")]
fn expiry_change(
    date: Option<&str>,
) -> Result<Option<Option<chrono::DateTime<chrono::Utc>>>, AppError> {
    match date {
        None => Ok(None),
        Some("") => Ok(Some(None)),
        Some(date) => {
            let day = chrono::NaiveDate::parse_from_str(date, "%Y-%m-%d")
                .map_err(|e| AppError::Validation(format!("invalid expiry: {e}")))?;
            Ok(Some(Some(day.and_time(chrono::NaiveTime::MIN).and_utc())))
        }
    }
}

#[cfg(all(test, feature = "server"))]
#[test]
fn web_expiry_distinguishes_unchanged_cleared_and_midnight_utc() {
    assert_eq!(expiry_change(None).unwrap(), None);
    assert_eq!(expiry_change(Some("")).unwrap(), Some(None));
    let date = "2030-01-31T00:00:00Z".parse().unwrap();
    assert_eq!(expiry_change(Some("2030-01-31")).unwrap(), Some(Some(date)));
    assert!(expiry_change(Some("2030-02-31")).is_err());
}

#[post("/api/secrets/save", session: auth::UserSession)]
pub async fn set_secret(
    org_id: Option<String>,
    project_id: String,
    environment_id: String,
    key: String,
    value: String,
    expiry_date: Option<String>,
) -> Result<i32, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let project_id = parse_id("project id", &project_id)?;
    let environment_id = parse_id("environment id", &environment_id)?;
    let version = crate::server::secret::set_with_options(
        &state.db,
        &ctx,
        actor(&ctx),
        project_id,
        environment_id,
        &key,
        &value,
        &state.secrets.encryption_key,
        None,
        crate::server::secret::SetOptions {
            expires_at: expiry_change(expiry_date.as_deref())?,
            proxy_hosts: None,
        },
    )
    .await?;
    Ok(version)
}

/// Change where the proxy may send and inject a secret, all or nothing.
///
/// Not `proxy-settings`: v0.5.1 serves that, ignores `slots` and reports success.
#[post("/api/secrets/proxy-policy", session: auth::UserSession)]
pub async fn set_proxy_settings(
    org_id: Option<String>,
    project_id: String,
    key: String,
    hosts: Option<Vec<String>>,
    slots: Option<Vec<String>>,
    approval: Option<bool>,
) -> Result<(), ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let project_id = parse_id("project id", &project_id)?;
    crate::server::secret::set_proxy_settings(
        &state.db,
        &ctx,
        actor(&ctx),
        project_id,
        &key,
        hosts.as_deref(),
        slots.as_deref(),
        approval,
        None,
    )
    .await?;
    Ok(())
}

/// Set (RFC 3339) or clear (`None`) when a secret's credential lapses.
#[post("/api/secrets/expiry", session: auth::UserSession)]
pub async fn set_secret_expiry(
    org_id: Option<String>,
    project_id: String,
    key: String,
    expires_at: Option<String>,
) -> Result<(), ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let project_id = parse_id("project id", &project_id)?;
    let expires_at = expires_at
        .map(|t| chrono::DateTime::parse_from_rfc3339(&t))
        .transpose()
        .map_err(|e| ServerFnError::from(AppError::Validation(format!("invalid expiry: {e}"))))?
        .map(|t| t.with_timezone(&chrono::Utc));
    crate::server::secret::set_expiry(
        &state.db,
        &ctx,
        actor(&ctx),
        project_id,
        &key,
        expires_at,
        None,
    )
    .await?;
    Ok(())
}

/// Reveal one secret value.
///
/// Separate from [`list_secrets`] on purpose: the list view renders without
/// ever fetching a value, so opening the dashboard does not read every
/// credential in the project into the browser — and does not fill the audit
/// trail with reads nobody asked for.
#[post("/api/secrets/reveal", session: auth::UserSession)]
pub async fn reveal_secret(
    org_id: Option<String>,
    project_id: String,
    environment_id: String,
    key: String,
) -> Result<String, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let project_id = parse_id("project id", &project_id)?;
    let environment_id = parse_id("environment id", &environment_id)?;
    let value = crate::server::secret::get(
        &state.db,
        &ctx,
        actor(&ctx),
        project_id,
        environment_id,
        &key,
        &state.secrets.encryption_key,
        None,
    )
    .await?;
    Ok(value)
}

/// One entry in a secret's history, as the browser sees it. No value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VersionInfo {
    pub version: i32,
    pub created_at: String,
    /// "user" or "machine".
    pub actor_kind: String,
    pub actor_id: String,
    pub is_current: bool,
}

#[post("/api/secrets/versions", session: auth::UserSession)]
pub async fn list_versions(
    org_id: Option<String>,
    project_id: String,
    environment_id: String,
    key: String,
) -> Result<Vec<VersionInfo>, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let project_id = parse_id("project id", &project_id)?;
    let environment_id = parse_id("environment id", &environment_id)?;
    let versions =
        match crate::server::secret::versions(&state.db, &ctx, project_id, environment_id, &key)
            .await
        {
            // No value in this environment is an empty history, not a failure.
            Err(AppError::NotFound) => vec![],
            result => result?,
        };
    Ok(versions
        .into_iter()
        .map(|v| VersionInfo {
            version: v.version,
            created_at: v.created_at.to_rfc3339(),
            actor_kind: v.created_by.kind_str().to_string(),
            actor_id: v.created_by.id().to_string(),
            is_current: v.is_current,
        })
        .collect())
}

/// Reveal one historical value.
///
/// Separate from listing for the same reason [`reveal_secret`] is: opening a
/// history should not disclose every value a secret has ever held.
#[post("/api/secrets/versions/reveal", session: auth::UserSession)]
pub async fn reveal_version(
    org_id: Option<String>,
    project_id: String,
    environment_id: String,
    key: String,
    version: i32,
) -> Result<String, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let project_id = parse_id("project id", &project_id)?;
    let environment_id = parse_id("environment id", &environment_id)?;
    Ok(crate::server::secret::version_value(
        &state.db,
        &ctx,
        actor(&ctx),
        project_id,
        environment_id,
        &key,
        version,
        &state.secrets.encryption_key,
        None,
    )
    .await?)
}

/// Restore a previous version. Never shows the value it restores.
#[post("/api/secrets/versions/rollback", session: auth::UserSession)]
pub async fn rollback_secret(
    org_id: Option<String>,
    project_id: String,
    environment_id: String,
    key: String,
    version: i32,
) -> Result<i32, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let project_id = parse_id("project id", &project_id)?;
    let environment_id = parse_id("environment id", &environment_id)?;
    Ok(crate::server::secret::rollback(
        &state.db,
        &ctx,
        actor(&ctx),
        project_id,
        environment_id,
        &key,
        version,
        None,
    )
    .await?)
}

/// A soft-deleted secret still within its recovery window. Never carries the value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeletedSecretInfo {
    pub key: String,
    pub environment_id: String,
    pub environment_slug: String,
    pub environment_name: String,
    pub version: i32,
    pub deleted_at: String,
    pub purge_at: String,
    /// Whether the caller can restore it (false for a Member on a protected env).
    pub can_restore: bool,
}

#[post("/api/secrets/deleted", session: auth::UserSession)]
pub async fn list_deleted_secrets(
    org_id: Option<String>,
    project_id: String,
) -> Result<Vec<DeletedSecretInfo>, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let project_id = parse_id("project id", &project_id)?;
    let is_admin = ctx.role().at_least(crate::models::org::Role::Admin);
    let deleted = crate::server::secret::deleted(&state.db, &ctx, project_id, None).await?;
    Ok(deleted
        .into_iter()
        .map(|d| DeletedSecretInfo {
            key: d.key,
            environment_id: d.environment_id.to_string(),
            environment_slug: d.environment_slug,
            environment_name: d.environment_name,
            version: d.version,
            deleted_at: d.deleted_at.to_rfc3339(),
            purge_at: d.purge_at.to_rfc3339(),
            can_restore: !d.protected || is_admin,
        })
        .collect())
}

#[post("/api/secrets/undelete", session: auth::UserSession)]
pub async fn undelete_secret(
    org_id: Option<String>,
    project_id: String,
    environment_id: String,
    key: String,
) -> Result<i32, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let project_id = parse_id("project id", &project_id)?;
    let environment_id = parse_id("environment id", &environment_id)?;
    Ok(crate::server::secret::undelete(
        &state.db,
        &ctx,
        actor(&ctx),
        project_id,
        environment_id,
        &key,
        None,
    )
    .await?)
}

#[post("/api/secrets/delete", session: auth::UserSession)]
pub async fn delete_secret(
    org_id: Option<String>,
    project_id: String,
    key: String,
) -> Result<(), ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let project_id = parse_id("project id", &project_id)?;
    crate::server::secret::delete(&state.db, &ctx, actor(&ctx), project_id, None, &key, None)
        .await?;
    Ok(())
}

/// Export one environment as `.env` text.
#[post("/api/secrets/export", session: auth::UserSession)]
pub async fn export_environment(
    org_id: Option<String>,
    project_id: String,
    environment_id: String,
) -> Result<String, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let project_id = parse_id("project id", &project_id)?;
    let environment_id = parse_id("environment id", &environment_id)?;
    let values = crate::server::secret::export(
        &state.db,
        &ctx,
        actor(&ctx),
        project_id,
        environment_id,
        &state.secrets.encryption_key,
        None,
    )
    .await?;
    Ok(values
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("\n"))
}

#[post("/api/audit", session: auth::UserSession)]
pub async fn recent_audit(
    org_id: Option<String>,
    limit: i64,
) -> Result<Vec<AuditEntry>, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let events = crate::server::audit::list(&state.db, &ctx, limit).await?;
    Ok(events.into_iter().map(to_entry).collect())
}

#[post("/api/audit/dashboard", session: auth::UserSession)]
pub async fn dashboard_activity(
    org_id: Option<String>,
) -> Result<DashboardActivity, ServerFnError> {
    use crate::server::audit;

    let (state, ctx) = caller_org(session, org_id).await?;
    let events = audit::list(&state.db, &ctx, 100).await?;
    let disclosures = events
        .iter()
        .filter(|event| event.action.discloses_secrets())
        .count();
    let ids: Vec<_> = events.iter().take(5).map(|event| event.id).collect();
    let context = audit::activity_context(&state.db, &ctx, &ids).await?;
    let entries = events
        .into_iter()
        .take(5)
        .map(|event| {
            let context = context.iter().find(|row| row.id == event.id);
            ActivityEntry {
                id: event.id.to_string(),
                action: event.action.as_db_str().to_string(),
                actor_kind: event.actor.kind_str().to_string(),
                actor_id: event.actor.id().to_string(),
                actor_name: context.and_then(|row| row.actor_name.clone()),
                environment_name: context.and_then(|row| row.environment_name.clone()),
                project_name: context.and_then(|row| row.project_name.clone()),
                project_slug: context.and_then(|row| row.project_slug.clone()),
                secret_key: event.secret_key,
                secret_exists: context.is_some_and(|row| row.secret_exists),
                occurred_at: event.occurred_at.to_rfc3339(),
            }
        })
        .collect();
    Ok(DashboardActivity {
        disclosures,
        entries,
    })
}

/// Who has read one secret — the question an incident starts with.
#[post("/api/audit/readers", session: auth::UserSession)]
pub async fn secret_readers(
    org_id: Option<String>,
    project_id: String,
    key: String,
    limit: i64,
) -> Result<Vec<AuditEntry>, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let project_id = parse_id("project id", &project_id)?;
    let events = crate::server::audit::readers_of(&state.db, &ctx, project_id, &key, limit).await?;
    Ok(events.into_iter().map(to_entry).collect())
}

#[cfg(feature = "server")]
fn to_entry(event: enveil_core::audit::AuditEvent) -> AuditEntry {
    AuditEntry {
        actor_kind: event.actor.kind_str().to_string(),
        actor_id: event.actor.id().to_string(),
        action: event.action.as_db_str().to_string(),
        project_id: event.project_id.map(|id| id.to_string()),
        environment_id: event.environment_id.map(|id| id.to_string()),
        secret_key: event.secret_key,
        secret_version: event.secret_version,
        proxy_host: event.proxy_host,
        proxy_method: event.proxy_method,
        proxy_path: event.proxy_path,
        upstream_status: event.upstream_status,
        source_ip: event.source_ip,
        occurred_at: event.occurred_at.to_rfc3339(),
        disclosing: event.action.discloses_secrets(),
    }
}

// ============================================================================
// Machine identities
// ============================================================================

/// One grant on an identity, as the browser sends and receives it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScopeInput {
    pub project_id: String,
    /// `None` grants every environment in the project.
    pub environment_id: Option<String>,
    /// The environment's slug, filled in when a scope is listed so the page
    /// can say which one; ignored on input.
    #[serde(default)]
    pub environment: Option<String>,
    /// "read" or "write".
    pub capability: String,
}

/// A machine identity without its token, which exists only at creation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdentityInfo {
    pub id: String,
    pub name: String,
    pub prefix: String,
    pub scopes: Vec<ScopeInput>,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub last_used_at: Option<String>,
    pub revoked_at: Option<String>,
    /// Effective read budget, defaults already resolved, so the UI shows what
    /// the identity is actually held to rather than a blank meaning "default".
    pub max_reads_per_minute: i32,
    pub max_reads_per_hour: i32,
}

/// Returned once, at creation. `token` is not recoverable afterwards.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NewIdentity {
    pub token: String,
    pub identity: IdentityInfo,
}

#[cfg(feature = "server")]
fn to_identity_info(identity: enveil_core::identity::MachineIdentity) -> IdentityInfo {
    let limits = identity.read_limits();
    IdentityInfo {
        id: identity.id.to_string(),
        name: identity.name,
        prefix: identity.prefix,
        scopes: identity
            .scopes
            .into_iter()
            .map(|scope| ScopeInput {
                project_id: scope.project_id.to_string(),
                environment_id: scope.environment_id.map(|id| id.to_string()),
                environment: None,
                capability: match scope.capability {
                    enveil_core::identity::Capability::Proxy => "proxy".to_string(),
                    enveil_core::identity::Capability::Read => "read".to_string(),
                    enveil_core::identity::Capability::Write => "write".to_string(),
                },
            })
            .collect(),
        created_at: identity.created_at.to_rfc3339(),
        expires_at: identity.expires_at.map(|t| t.to_rfc3339()),
        last_used_at: identity.last_used_at.map(|t| t.to_rfc3339()),
        revoked_at: identity.revoked_at.map(|t| t.to_rfc3339()),
        max_reads_per_minute: limits.per_minute,
        max_reads_per_hour: limits.per_hour,
    }
}

#[cfg(feature = "server")]
fn to_scope(input: &ScopeInput) -> Result<enveil_core::identity::Scope, ServerFnError> {
    let capability = match input.capability.as_str() {
        "proxy" => enveil_core::identity::Capability::Proxy,
        "read" => enveil_core::identity::Capability::Read,
        "write" => enveil_core::identity::Capability::Write,
        other => {
            return Err(ServerFnError::from(AppError::Validation(format!(
                "unknown capability '{other}'; expected proxy, read or write"
            ))));
        }
    };
    Ok(enveil_core::identity::Scope {
        project_id: parse_id("project id", &input.project_id)?,
        environment_id: input
            .environment_id
            .as_deref()
            .map(|id| parse_id("environment id", id))
            .transpose()?,
        capability,
    })
}

/// Mint a machine identity. The token is shown once and never again.
#[post("/api/identities/create", session: auth::UserSession)]
pub async fn create_identity(
    org_id: Option<String>,
    name: String,
    scopes: Vec<ScopeInput>,
    ttl_seconds: Option<f64>,
    max_reads_per_minute: Option<i32>,
    max_reads_per_hour: Option<i32>,
) -> Result<NewIdentity, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let parsed = scopes
        .iter()
        .map(to_scope)
        .collect::<Result<Vec<_>, ServerFnError>>()?;

    let minted = crate::server::machine_identity::issue(
        &state.db,
        &ctx,
        &name,
        &parsed,
        ttl_seconds,
        max_reads_per_minute,
        max_reads_per_hour,
        None,
    )
    .await?;

    Ok(NewIdentity {
        token: minted.token,
        identity: to_identity_info(minted.identity),
    })
}

#[post("/api/identities", session: auth::UserSession)]
pub async fn list_identities(org_id: Option<String>) -> Result<Vec<IdentityInfo>, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let identities = crate::server::machine_identity::list(&state.db, &ctx).await?;
    let mut identities: Vec<IdentityInfo> = identities.into_iter().map(to_identity_info).collect();
    name_environments(
        &state.db,
        &ctx,
        identities.iter_mut().flat_map(|i| i.scopes.iter_mut()),
    )
    .await?;
    Ok(identities)
}

/// Fill in each scope's environment slug: "read on smiet/prod" is what someone
/// deciding whether to revoke a credential can recognise; an id is not.
#[cfg(feature = "server")]
async fn name_environments<'a>(
    db: &crate::server::db::Database,
    ctx: &crate::server::org_context::OrgContext,
    scopes: impl Iterator<Item = &'a mut ScopeInput>,
) -> Result<(), ServerFnError> {
    let mut slugs = std::collections::HashMap::<String, String>::new();
    for scope in scopes {
        let Some(environment_id) = scope.environment_id.clone() else {
            continue;
        };
        if !slugs.contains_key(&environment_id) {
            let project_id = parse_id("project id", &scope.project_id)?;
            for environment in crate::server::project::environments(db, ctx, project_id).await? {
                slugs.insert(environment.id.to_string(), environment.slug);
            }
        }
        scope.environment = slugs.get(&environment_id).cloned();
    }
    Ok(())
}

#[post("/api/identities/revoke", session: auth::UserSession)]
pub async fn revoke_identity(
    org_id: Option<String>,
    identity_id: String,
) -> Result<(), ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let identity_id = parse_id("identity id", &identity_id)?;
    crate::server::machine_identity::withdraw(&state.db, &ctx, identity_id, None).await?;
    Ok(())
}

// ============================================================================
// Federated trust policies
// ============================================================================

/// A registered trust relationship, as the browser sees it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyInfo {
    pub id: String,
    pub name: String,
    pub issuer: String,
    pub subject: String,
    pub audience: String,
    pub scopes: Vec<ScopeInput>,
    pub ttl_seconds: i64,
    pub created_at: String,
    pub last_used_at: Option<String>,
    /// Why the stored subject is no longer accepted, if it is not. Such a
    /// policy matches nothing until it is replaced.
    #[serde(default)]
    pub refused: Option<String>,
}

#[cfg(feature = "server")]
fn to_policy_info(policy: crate::server::oidc::StoredPolicy) -> PolicyInfo {
    PolicyInfo {
        id: policy.id.to_string(),
        name: policy.name,
        issuer: policy.issuer,
        subject: policy.subject,
        refused: policy.refused,
        audience: policy.audience,
        scopes: policy
            .scopes
            .into_iter()
            .map(|scope| ScopeInput {
                project_id: scope.project_id.to_string(),
                environment_id: scope.environment_id.map(|id| id.to_string()),
                environment: None,
                capability: match scope.capability {
                    enveil_core::identity::Capability::Proxy => "proxy".to_string(),
                    enveil_core::identity::Capability::Read => "read".to_string(),
                    enveil_core::identity::Capability::Write => "write".to_string(),
                },
            })
            .collect(),
        ttl_seconds: policy.ttl_seconds,
        created_at: policy.created_at.to_rfc3339(),
        last_used_at: policy.last_used_at.map(|t| t.to_rfc3339()),
    }
}

#[post("/api/policies", session: auth::UserSession)]
pub async fn list_policies(org_id: Option<String>) -> Result<Vec<PolicyInfo>, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let policies = crate::server::oidc::list_policies(&state.db, &ctx).await?;
    let mut policies: Vec<PolicyInfo> = policies.into_iter().map(to_policy_info).collect();
    name_environments(
        &state.db,
        &ctx,
        policies.iter_mut().flat_map(|p| p.scopes.iter_mut()),
    )
    .await?;
    Ok(policies)
}

/// A policy to register. Grouped rather than passed as loose arguments — the
/// fields only mean anything together, and a trust relationship described by
/// six positional parameters is one that gets mis-wired.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NewPolicy {
    pub name: String,
    pub issuer: String,
    pub subject: String,
    pub audience: String,
    pub scopes: Vec<ScopeInput>,
    pub ttl_seconds: Option<i64>,
}

#[post("/api/policies/create", session: auth::UserSession)]
pub async fn create_policy(
    org_id: Option<String>,
    policy: NewPolicy,
) -> Result<PolicyInfo, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let parsed = policy
        .scopes
        .iter()
        .map(to_scope)
        .collect::<Result<Vec<_>, ServerFnError>>()?;
    let created = crate::server::oidc::create_policy(
        &state.db,
        &ctx,
        &policy.name,
        &policy.issuer,
        &policy.subject,
        &policy.audience,
        &parsed,
        policy.ttl_seconds,
    )
    .await?;
    Ok(to_policy_info(created.into()))
}

#[post("/api/policies/delete", session: auth::UserSession)]
pub async fn delete_policy(org_id: Option<String>, policy_id: String) -> Result<(), ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let policy_id = parse_id("policy id", &policy_id)?;
    crate::server::oidc::delete_policy(&state.db, &ctx, policy_id).await?;
    Ok(())
}
