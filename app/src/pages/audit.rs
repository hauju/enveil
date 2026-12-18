//! The audit trail.
//!
//! Two views of the same table. Unfiltered, it is the recent activity feed.
//! With a secret key, it answers "who has seen this" — the question an incident
//! starts with, and the reason reads are recorded at all.

use dioxus::prelude::*;

use crate::orgs::SelectedOrg;

use crate::secrets::{AuditEntry, ProjectInfo, list_projects, recent_audit, secret_readers};

#[component]
pub fn Audit(secret_key: String, project: String) -> Element {
    let org = use_context::<SelectedOrg>().0;
    let filtered = !secret_key.is_empty() && !project.is_empty();

    let projects = use_resource(move || async move { list_projects(org()).await });
    let project_list = projects
        .read_unchecked()
        .as_ref()
        .and_then(|r| r.as_ref().ok().cloned())
        .unwrap_or_default();

    let filter = use_memo(use_reactive!(|secret_key, project| (secret_key, project)));
    let events = use_resource(move || {
        let (secret_key, project_slug) = filter();
        let loaded_projects = projects.read().clone();
        async move {
            if secret_key.is_empty() || project_slug.is_empty() {
                return recent_audit(org(), 100).await;
            }
            let Some(loaded_projects) = loaded_projects else {
                return Ok(Vec::new());
            };
            let loaded_projects = loaded_projects?;
            let project = loaded_projects
                .iter()
                .find(|p| p.slug == project_slug)
                .ok_or_else(|| ServerFnError::new("Project not found"))?;
            secret_readers(org(), project.id.clone(), secret_key, 100).await
        }
    });

    rsx! {
        div { class: "max-w-5xl",
            if filtered {
                Link { to: crate::routes::Route::Audit { secret_key: String::new(), project: String::new() }, class: "link link-hover text-sm inline-block mb-3", "← All activity" }
            }
            h1 { class: "text-3xl font-bold mb-2",
                if filtered {
                    {crate::i18n::tr("Who has read this secret")}
                } else {
                    {crate::i18n::tr("Audit trail")}
                }
            }
            p { class: "text-base-content/70 mb-6",
                if filtered {
                    "{secret_key} in {project}"
                } else {
                    {crate::i18n::tr("Review the latest 100 events. Secret disclosures are highlighted.")}
                }
            }

            match &*events.read_unchecked() {
                Some(Ok(_)) if filtered && projects.read_unchecked().is_none() => rsx! { p { role: "status", "Loading activity…" } },
                Some(Ok(list)) if list.is_empty() => rsx! {
                    div { class: "text-base-content/60 py-8 text-center",
                        {crate::i18n::tr("Nothing recorded yet.")}
                    }
                },
                Some(Ok(list)) => rsx! {
                    div { class: "overflow-x-auto",
                        table { class: "table table-sm record-table",
                            thead {
                                tr {
                                    th { {crate::i18n::tr("When")} }
                                    th { {crate::i18n::tr("Who")} }
                                    th { {crate::i18n::tr("Action")} }
                                    th { {crate::i18n::tr("Secret")} }
                                    th { {crate::i18n::tr("From")} }
                                }
                            }
                            tbody {
                                for event in list.clone() {
                                    AuditRow { entry: event.clone(), projects: project_list.clone() }
                                }
                            }
                        }
                    }
                },
                Some(Err(e)) => rsx! { div { class: "alert alert-error", span { {crate::models::error::error_text(e)} } } },
                None => rsx! { div { class: "loading loading-spinner" } },
            }
        }
    }
}

#[component]
fn AuditRow(entry: AuditEntry, projects: Vec<ProjectInfo>) -> Element {
    let project = entry
        .project_id
        .as_ref()
        .and_then(|id| projects.iter().find(|p| &p.id == id))
        .map(|p| p.slug.clone());

    rsx! {
        tr {
            td { "data-label": "When", class: "text-xs whitespace-nowrap", {crate::i18n::date(&entry.occurred_at)} }
            td { "data-label": "Who",
                // An agent's read and its author's read are different events,
                // and the trail is worth little if it cannot tell them apart.
                if entry.actor_kind == "machine" {
                    span { class: "badge badge-secondary badge-sm", {crate::i18n::tr("agent")} }
                } else {
                    span { class: "badge badge-ghost badge-sm", {crate::i18n::tr("person")} }
                }
            }
            td { "data-label": "Action",
                span {
                    class: if entry.disclosing { "text-warning font-medium" } else { "" },
                    "{humanize(&entry.action)}"
                }
                if let Some(slug) = project {
                    span { class: "text-base-content/50 text-xs ml-2", "{slug}" }
                }
                if let (Some(method), Some(host), Some(path)) = (&entry.proxy_method, &entry.proxy_host, &entry.proxy_path) {
                    div { class: "font-mono text-xs text-base-content/70 break-all",
                        "{method} {host}{path}"
                        if let Some(status) = entry.upstream_status {
                            " · {status}"
                        }
                    }
                }
            }
            td { "data-label": "Secret",
                match entry.secret_key.clone() {
                    Some(key) => rsx! {
                        code { class: "font-mono text-xs", "{key}" }
                        // Which value, not just which key: after a rotation
                        // those are different facts.
                        if let Some(version) = entry.secret_version {
                            span { class: "text-base-content/50 text-xs ml-1", "v{version}" }
                        }
                    },
                    None => rsx! { span { class: "text-base-content/30", "—" } },
                }
            }
            td { "data-label": "From", class: "text-xs text-base-content/60",
                {entry.source_ip.clone().unwrap_or_else(|| "—".to_string())}
            }
        }
    }
}

pub(crate) fn humanize(action: &str) -> String {
    match action {
        "secret_read" => "read secret",
        "secret_created" => "created secret",
        "secret_updated" => "updated secret",
        "secret_deleted" => "deleted secret",
        "secret_proxied" => "used through proxy",
        "secret_proxy_hosts_changed" => "changed proxy hosts",
        "secret_expiry_changed" => "changed expiry",
        "secret_proxy_slots_changed" => "changed proxy injection slots",
        "secret_proxy_approval_changed" => "changed proxy approval",
        "secret_linked" => "linked secret",
        "secret_unlinked" => "unlinked secret",
        "proxy_approval_requested" => "asked for proxy approval",
        "proxy_approval_granted" => "approved proxy use",
        "proxy_approval_denied" => "denied proxy use",
        "proxy_grant_revoked" => "revoked proxy approval",
        "environment_exported" => "exported environment",
        "project_created" => "created project",
        "project_renamed" => "renamed project",
        "project_deleted" => "deleted project",
        "environment_created" => "created environment",
        "environment_deleted" => "deleted environment",
        "environment_protection_changed" => "changed environment protection",
        "identity_created" => "created identity",
        "identity_revoked" => "revoked identity",
        "identity_throttled" => "throttled — over read budget",
        "trust_policy_created" => "created trust policy",
        "trust_policy_deleted" => "deleted trust policy",
        other => other,
    }
    .to_string()
}
