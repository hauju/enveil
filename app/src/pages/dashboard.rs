use dioxus::prelude::*;

use crate::orgs::SelectedOrg;

use crate::routes::Route;
use crate::secrets::{list_identities, list_projects, recent_audit};

/// Dashboard page — main authenticated landing page.
#[component]
pub fn Dashboard() -> Element {
    rsx! {
        div { class: "max-w-4xl",
            h1 { class: "text-3xl font-bold mb-2", {crate::i18n::tr("Dashboard")} }
            p { class: "text-base-content/70 mb-6", "Your projects, agent access, and recent activity." }

            Stats {}
        }
    }
}

#[component]
fn Stats() -> Element {
    let org = use_context::<SelectedOrg>().0;
    let mut projects = use_resource(move || async move { list_projects(org()).await });
    let mut identities = use_resource(move || async move { list_identities(org()).await });
    let mut events = use_resource(move || async move { recent_audit(org(), 100).await });

    let project_count = count(&projects.read_unchecked());
    let live_identities = identities
        .read_unchecked()
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .map(|list| {
            list.iter()
                .filter(|i| identity_is_active(i, chrono::Utc::now()))
                .count()
        });
    // Disclosures, not total events: the number worth glancing at is how often
    // credentials have actually left the system.
    let disclosures = events
        .read_unchecked()
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .map(|list| list.iter().filter(|e| e.disclosing).count());

    let project_failed = matches!(&*projects.read_unchecked(), Some(Err(_)));
    let identities_failed = matches!(&*identities.read_unchecked(), Some(Err(_)));
    let events_failed = matches!(&*events.read_unchecked(), Some(Err(_)));

    rsx! {
        if project_failed || identities_failed || events_failed {
            div { role: "alert", class: "alert alert-error mb-6",
                span { "Some dashboard data could not be loaded." }
                button { class: "btn btn-sm", onclick: move |_| {
                    projects.restart(); identities.restart(); events.restart();
                }, "Try again" }
            }
        }
        if project_count == Some(0) {
            section { class: "card bg-base-200 border border-base-300 mb-6",
                div { class: "card-body items-start",
                    h2 { class: "card-title", "Start with a project" }
                    p { class: "text-base-content/70 mb-3", "Create a project, add secrets, then give your agents access with a machine identity." }
                    Link { to: Route::Projects {}, class: "btn btn-primary", "Create your first project" }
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
        if let Some(Ok(list)) = &*projects.read() {
            if !list.is_empty() {
                section { class: "mt-8",
                    div { class: "flex items-center justify-between gap-4 mb-3",
                        h2 { class: "text-lg font-semibold", "Your projects" }
                        Link { to: Route::Projects {}, class: "link link-hover text-sm", "View all projects" }
                    }
                    div { class: "grid grid-cols-1 sm:grid-cols-2 gap-3",
                        for project in list.iter().take(6) {
                            Link {
                                to: Route::ProjectDetail { slug: project.slug.clone() },
                                class: "flex items-center justify-between gap-3 rounded-lg border border-base-300 bg-base-200 p-4 hover:border-primary",
                                span { class: "font-medium break-all", "{project.name}" }
                                span { class: "text-primary text-sm shrink-0", "Open →" }
                            }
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
            match &*events.read() {
                Some(Ok(list)) if list.is_empty() => rsx! { p { class: "text-sm text-base-content/70 py-4", "Activity will appear here when you add or access secrets." } },
                Some(Ok(list)) => rsx! {
                    ul { class: "divide-y divide-base-300",
                        for event in list.iter().take(5) {
                            li { class: "flex flex-wrap items-center justify-between gap-2 py-3 text-sm",
                                div {
                                    span { {crate::pages::audit::humanize(&event.action)} }
                                    if let Some(key) = &event.secret_key { code { class: "ml-2 font-mono break-all", "{key}" } }
                                    if let Some(name) = projects.read().as_ref().and_then(|r| r.as_ref().ok()).and_then(|list| list.iter().find(|p| Some(&p.id) == event.project_id.as_ref())).map(|p| p.name.clone()) {
                                        span { class: "text-base-content/60 ml-2", "· {name}" }
                                    }
                                }
                                time { class: "text-base-content/60 text-xs", datetime: "{event.occurred_at}", {crate::i18n::date(&event.occurred_at)} }
                            }
                        }
                    }
                },
                Some(Err(_)) => rsx! { p { class: "text-sm text-error", "Activity is unavailable. Try again above." } },
                None => rsx! { p { role: "status", class: "text-sm text-base-content/70", "Loading activity…" } },
            }
        }

    }
}

fn count<T, E>(resource: &Option<Result<Vec<T>, E>>) -> Option<usize> {
    resource
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .map(Vec::len)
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
            class: "card bg-base-200 border border-base-300 hover:border-primary transition-colors",
            div { class: "card-body p-4",
                div { class: "text-sm text-base-content/60", {crate::i18n::tr(title)} }
                div { class: "text-2xl font-bold mt-1",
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

fn identity_is_active(
    identity: &crate::secrets::IdentityInfo,
    now: chrono::DateTime<chrono::Utc>,
) -> bool {
    identity.revoked_at.is_none()
        && identity.expires_at.as_ref().is_none_or(|expires| {
            chrono::DateTime::parse_from_rfc3339(expires).is_ok_and(|expires| expires > now)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::IdentityInfo;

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
        identity.expires_at = Some("2026-10-02T12:00:00Z".into());
        assert!(identity_is_active(&identity, now));
        identity.expires_at = Some("2026-10-01T12:00:00Z".into());
        assert!(!identity_is_active(&identity, now));
        identity.expires_at = Some("2026-09-30T12:00:00Z".into());
        assert!(!identity_is_active(&identity, now));
        identity.expires_at = None;
        identity.revoked_at = Some("2026-09-30T12:00:00Z".into());
        assert!(!identity_is_active(&identity, now));
    }
}
