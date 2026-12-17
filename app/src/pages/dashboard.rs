use dioxus::prelude::*;

use crate::approvals::list_approvals;
use crate::orgs::SelectedOrg;
use crate::pages::identities::MintForm;
use crate::pages::projects::{ProjectCounts, ProjectCreateForm};
use crate::routes::Route;
use crate::secrets::{
    ActivityEntry, IdentityInfo, dashboard_activity, expiring_secrets, list_identities,
    project_summaries,
};

/// Dashboard page — main authenticated landing page.
#[component]
pub fn Dashboard() -> Element {
    let org = use_context::<SelectedOrg>().0;
    let mut projects = use_resource(move || async move { project_summaries(org()).await });
    let mut identities = use_resource(move || async move { list_identities(org()).await });
    let mut events = use_resource(move || async move { dashboard_activity(org()).await });
    let mut approvals = use_resource(move || async move { list_approvals(org()).await });
    let mut expiry = use_resource(move || async move { expiring_secrets(org()).await });
    let mut adding_project = use_signal(|| false);
    let mut adding_identity = use_signal(|| false);

    let projects_result = projects.read();
    let identities_result = identities.read();
    let events_result = events.read();
    let approvals_result = approvals.read();
    let project_list = projects_result
        .as_ref()
        .and_then(|result| result.as_ref().ok());
    let identity_list = identities_result
        .as_ref()
        .and_then(|result| result.as_ref().ok());
    let now = chrono::Utc::now();
    let project_count = project_list.map(Vec::len);
    let live_identities = identity_list.map(|list| {
        list.iter()
            .filter(|identity| identity_is_active(identity, now))
            .count()
    });
    let disclosures = events_result
        .as_ref()
        .and_then(|result| result.as_ref().ok())
        .map(|activity| activity.disclosures);
    let expiring_identities = identity_list.map_or(0, |list| {
        list.iter()
            .filter(|identity| identity_expires_soon(identity, now))
            .count()
    });
    let mut recent = project_list.into_iter().flatten().collect::<Vec<_>>();
    if let Some(Ok(activity)) = &*events_result {
        recent.sort_by_key(|summary| {
            activity
                .entries
                .iter()
                .position(|entry| entry.project_slug.as_ref() == Some(&summary.project.slug))
                .unwrap_or(usize::MAX)
        });
    }
    let project_failed = matches!(&*projects_result, Some(Err(_)));
    let identities_failed = matches!(&*identities_result, Some(Err(_)));
    let events_failed = matches!(&*events_result, Some(Err(_)));
    let approvals_failed = matches!(&*approvals_result, Some(Err(_)));

    rsx! {
        div { class: "max-w-4xl",
            div { class: "flex flex-wrap items-center justify-between gap-4 mb-2",
                h1 { class: "text-3xl font-bold", {crate::i18n::tr("Dashboard")} }
                div { class: "flex flex-wrap gap-2",
                    if !adding_project() && project_count != Some(0) {
                        button { class: "btn btn-primary", onclick: move |_| adding_project.set(true), "New project" }
                    }
                    if !adding_identity() && project_count.is_some_and(|count| count > 0) {
                        button { class: "btn", onclick: move |_| adding_identity.set(true), "New identity" }
                    }
                }
            }
            p { class: "text-base-content/70 mb-6", "Your projects, agent access, and recent activity." }

            if project_failed || identities_failed || events_failed || approvals_failed || matches!(&*expiry.read(), Some(Err(_))) {
                div { role: "alert", class: "alert alert-error mb-6",
                    span { "Some dashboard data could not be loaded." }
                    button { class: "btn btn-sm", onclick: move |_| {
                        projects.restart(); identities.restart(); events.restart(); approvals.restart(); expiry.restart();
                    }, "Try again" }
                }
            }
            if project_count == Some(0) && !adding_project() {
                section { class: "card bg-base-200 border border-base-300 mb-6",
                    div { class: "card-body items-start",
                        h2 { class: "card-title", "Start with a project" }
                        p { class: "text-base-content/70 mb-3", "Create a project, add secrets, then give your agents access with a machine identity." }
                        button { class: "btn btn-primary", onclick: move |_| adding_project.set(true), "Create your first project" }
                    }
                }
            }
            if adding_project() {
                ProjectCreateForm {
                    cancellable: true,
                    on_close: move |_| adding_project.set(false),
                    on_created: move |_| {
                        adding_project.set(false);
                        projects.restart();
                        events.restart();
                    },
                }
            }
            if adding_identity() {
                if let Some(list) = project_list && !list.is_empty() {
                    MintForm {
                        projects: list.iter().map(|summary| summary.project.clone()).collect(),
                        on_created: move |_| { identities.restart(); events.restart(); },
                        on_close: move |_| adding_identity.set(false),
                    }
                }
            }
            if let Some(Ok(list)) = &*approvals_result && list.iter().any(|g| g.status == "pending") {
                section { class: "mb-6",
                    h2 { class: "text-lg font-semibold mb-2", "Pending approvals" }
                    for grant in list.iter().filter(|g| g.status == "pending") {
                        Link {
                            to: Route::Approvals { request: grant.id.clone(), organization: org().unwrap_or_default() },
                            class: "flex flex-wrap justify-between gap-2 py-2 text-sm link-hover",
                            span { class: "break-all", "{grant.identity_name} · {grant.project_name} / {grant.environment_name} · " code { "{grant.secret_key}" } " → {grant.host}" }
                            span { class: "text-primary", "Review →" }
                        }
                    }
                }
            }
            if let Some(Ok(list)) = &*expiry.read() && !list.is_empty() {
                section { class: "mb-6",
                    h2 { class: "text-lg font-semibold mb-2", "Expired or due within 7 days" }
                    for item in list {
                        Link {
                            to: Route::SecretDetail { slug: item.project.clone(), secret: item.key.clone() },
                            class: "flex flex-wrap justify-between gap-2 py-2 text-sm link-hover",
                            span { class: "break-all", "{item.project} / " code { "{item.key}" } }
                            time { class: "text-warning", datetime: "{item.expires_at}", {crate::i18n::date(&item.expires_at)} }
                        }
                    }
                }
            }
            if expiring_identities > 0 {
                div { class: "mb-6 text-sm",
                    Link { to: Route::Identities {}, class: "link link-hover",
                        if expiring_identities == 1 { "1 identity expires within 7 days" } else { "{expiring_identities} identities expire within 7 days" }
                    }
                }
            }
            div { class: "grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4",
                StatCard {
                    title: "Projects",
                    description: "Manage secrets and environments",
                    failed: project_failed,
                    value: project_count,
                    to: Route::Projects {},
                }
                StatCard {
                    title: "Active identities",
                    description: "Unexpired credentials with access",
                    failed: identities_failed,
                    value: live_identities,
                    to: Route::Identities {},
                }
                StatCard {
                    title: "Secret access",
                    description: "Among the latest 100 audit events",
                    failed: events_failed,
                    value: disclosures,
                    to: Route::Audit { secret_key: String::new(), project: String::new() },
                }
            }
            if !recent.is_empty() {
                section { class: "mt-8",
                    div { class: "flex items-center justify-between gap-4 mb-3",
                        h2 { class: "text-lg font-semibold", "Recent projects" }
                        Link { to: Route::Projects {}, class: "link link-hover text-sm", "View all projects" }
                    }
                    div { class: "grid grid-cols-1 sm:grid-cols-2 gap-3",
                        for summary in recent.into_iter().take(6) {
                            Link {
                                key: "{summary.project.id}",
                                to: Route::ProjectDetail { slug: summary.project.slug.clone() },
                                class: "card link-card group flex-row items-center justify-between gap-3 p-4",
                                div {
                                    span { class: "font-medium break-all", "{summary.project.name}" }
                                    ProjectCounts { secrets: summary.secrets, environments: summary.environments, protected: summary.protected, expiring_secrets: summary.expiring_secrets }
                                }
                                span { class: "link-card-arrow text-sm shrink-0", "→" }
                            }
                        }
                    }
                }
            }
            section { class: "mt-8",
                div { class: "flex items-center justify-between gap-4 mb-3",
                    h2 { class: "text-lg font-semibold", "Recent activity" }
                    Link { to: Route::Audit { secret_key: String::new(), project: String::new() }, class: "link link-hover text-sm", "View audit trail" }
                }
                match &*events_result {
                    Some(Ok(activity)) if activity.entries.is_empty() => rsx! { p { class: "text-sm text-base-content/70 py-4", "Activity will appear here when you add or access secrets." } },
                    Some(Ok(activity)) => rsx! {
                        ul { class: "divide-y divide-base-300",
                            for entry in &activity.entries {
                                ActivityRow { key: "{entry.id}", entry: entry.clone() }
                            }
                        }
                    },
                    Some(Err(_)) => rsx! { p { class: "text-sm text-error", "Activity is unavailable. Try again above." } },
                    None => rsx! { p { role: "status", class: "text-sm text-base-content/70", "Loading activity…" } },
                }
            }
        }
    }
}

#[component]
fn ActivityRow(entry: ActivityEntry) -> Element {
    let actor_kind = if entry.actor_kind == "machine" {
        "Identity"
    } else {
        "User"
    };
    let actor_name = entry.actor_name.as_deref().unwrap_or(&entry.actor_id);
    rsx! {
        li { class: "flex flex-wrap items-center justify-between gap-2 py-3 text-sm",
            div { class: "min-w-0",
                div { class: "flex flex-wrap items-baseline gap-2",
                    span { {crate::pages::audit::humanize(&entry.action)} }
                    if let Some(key) = &entry.secret_key {
                        if let Some(slug) = entry.project_slug.as_ref().filter(|_| entry.secret_exists) {
                            Link { to: Route::SecretDetail { slug: slug.clone(), secret: key.clone() }, class: "link link-hover font-mono break-all", "{key}" }
                        } else {
                            code { class: "font-mono break-all", "{key}" }
                        }
                    }
                    if let (Some(slug), Some(name)) = (&entry.project_slug, &entry.project_name) {
                        Link { to: Route::ProjectDetail { slug: slug.clone() }, class: "link link-hover break-all", "{name}" }
                    }
                }
                p { class: "text-xs text-base-content/70 mt-1 break-all",
                    "{actor_kind} · {actor_name}"
                    if let Some(environment) = &entry.environment_name { " · {environment}" }
                }
            }
            time { class: "text-base-content/60 text-xs", datetime: "{entry.occurred_at}", {crate::i18n::date(&entry.occurred_at)} }
        }
    }
}

#[component]
fn StatCard(
    title: &'static str,
    description: &'static str,
    value: Option<usize>,
    failed: bool,
    to: Route,
) -> Element {
    rsx! {
        Link {
            to,
            class: "card link-card group",
            div { class: "card-body p-5",
                div { class: "eyebrow", {crate::i18n::tr(title)} }
                div { class: "stat-value mt-2",
                    match value {
                        Some(value) => rsx! { {crate::i18n::number(value)} },
                        None if failed => rsx! { span { class: "text-sm text-error", "Unavailable" } },
                        None => rsx! { span { role: "status", aria_label: "Loading", class: "loading loading-spinner loading-sm" } },
                    }
                }
                p { class: "text-sm text-base-content/70 mt-2", "{description}" }
            }
        }
    }
}

fn identity_is_active(identity: &IdentityInfo, now: chrono::DateTime<chrono::Utc>) -> bool {
    identity.revoked_at.is_none()
        && identity.expires_at.as_ref().is_none_or(|expires| {
            chrono::DateTime::parse_from_rfc3339(expires).is_ok_and(|expires| expires > now)
        })
}

fn identity_expires_soon(identity: &IdentityInfo, now: chrono::DateTime<chrono::Utc>) -> bool {
    identity.revoked_at.is_none()
        && identity.expires_at.as_ref().is_some_and(|expires| {
            chrono::DateTime::parse_from_rfc3339(expires)
                .is_ok_and(|expires| expires > now && expires <= now + chrono::Duration::days(7))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_count_excludes_expired_and_revoked_credentials() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-10-01T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let mut identity = IdentityInfo {
            id: "test".into(),
            name: "test".into(),
            prefix: "test".into(),
            scopes: vec![],
            created_at: String::new(),
            expires_at: None,
            last_used_at: None,
            revoked_at: None,
            max_reads_per_minute: 600,
            max_reads_per_hour: 5000,
        };
        assert!(identity_is_active(&identity, now));
        assert!(!identity_expires_soon(&identity, now));
        identity.expires_at = Some("2026-10-02T12:00:00Z".into());
        assert!(identity_is_active(&identity, now));
        assert!(identity_expires_soon(&identity, now));
        identity.expires_at = Some("2026-10-08T12:00:00Z".into());
        assert!(identity_expires_soon(&identity, now));
        identity.expires_at = Some("2026-10-08T12:00:01Z".into());
        assert!(!identity_expires_soon(&identity, now));
        identity.expires_at = Some("2026-10-01T12:00:00Z".into());
        assert!(!identity_is_active(&identity, now));
        assert!(!identity_expires_soon(&identity, now));
        identity.expires_at = Some("2026-09-30T12:00:00Z".into());
        assert!(!identity_is_active(&identity, now));
        assert!(!identity_expires_soon(&identity, now));
        identity.expires_at = Some("2026-10-02T12:00:00Z".into());
        identity.revoked_at = Some("2026-09-30T12:00:00Z".into());
        assert!(!identity_is_active(&identity, now));
        assert!(!identity_expires_soon(&identity, now));
    }
}
