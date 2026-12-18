//! Projects: the list, and one project's secrets across its environments.
//!
//! The detail view renders the full grid of keys × environments without
//! fetching a single value. Values arrive only when someone presses Reveal, so
//! opening the page does not read every credential in the project into the
//! browser — and does not fill the audit trail with reads nobody asked for.

use dioxus::prelude::*;
use dioxus_free_icons::{
    Icon,
    icons::ld_icons::{
        LdArrowRight, LdBot, LdCircleCheck, LdCircleMinus, LdEye, LdFolderLock, LdLink, LdLock,
        LdLockOpen, LdPencil, LdSettings, LdTerminal,
    },
};

use super::identities::MintForm;
use super::secret_detail::VersionList;
use crate::components::workspace::{CommandBlock, SecretField, WorkspacePanel};
use crate::orgs::SelectedOrg;

use crate::components::confirm_action::ConfirmAction;
use crate::components::toast::{ToastLevel, show_toast};
use crate::routes::Route;
use crate::secrets::{
    DeletedSecretInfo, EnvironmentInfo, ProjectInfo, ProjectSummary, SecretInfo, create_project,
    delete_secret, list_deleted_secrets, list_environments, list_projects, list_secrets,
    project_summaries, rename_project, reveal_secret, set_environment_protected,
    set_proxy_settings, set_secret, set_secret_expiry, undelete_secret,
};

#[component]
pub fn Projects() -> Element {
    let org = use_context::<SelectedOrg>().0;
    let mut projects = use_resource(move || async move { project_summaries(org()).await });
    let mut adding = use_signal(|| false);
    let mut search = use_signal(String::new);
    let nav = use_navigator();
    let empty = matches!(&*projects.read(), Some(Ok(list)) if list.is_empty());

    rsx! {
        div { class: "max-w-4xl",
            div { class: "flex flex-wrap justify-between items-center gap-4 mb-2",
                h1 { class: "text-3xl font-bold", "Projects" }
                if !adding() && matches!(&*projects.read(), Some(Ok(list)) if !list.is_empty()) {
                    button { class: "btn btn-primary", onclick: move |_| adding.set(true), "New project" }
                }
            }
            p { class: "text-base-content/70 mb-6",
                {crate::i18n::tr("Organize secrets by project, with separate dev, staging and prod environments.")}
            }

            if adding() || empty {
                ProjectCreateForm {
                    cancellable: !empty,
                    on_close: move |_| adding.set(false),
                    on_created: move |project: ProjectInfo| {
                        projects.restart();
                        nav.push(Route::ProjectDetail { slug: project.slug });
                    },
                }
            }

            match &*projects.read() {
                Some(Ok(list)) if list.is_empty() => rsx! {
                    div { class: "empty-state text-base-content/60 py-10 text-center",
                        {crate::i18n::tr("No projects yet. Create one above.")}
                    }
                },
                Some(Ok(list)) => {
                    let query = if list.len() > 1 { search().trim().to_lowercase() } else { String::new() };
                    let matches: Vec<_> = list.iter().filter(|summary| project_matches(&summary.project, &query)).collect();
                    rsx! {
                        if list.len() > 1 {
                            div { role: "search", class: "form-control mb-4",
                                label { r#for: "project-search", class: "label-text", "Search projects" }
                                input {
                                    id: "project-search", r#type: "search", name: "query",
                                    class: "input input-bordered", autocapitalize: "none", spellcheck: "false",
                                    value: "{search}", oninput: move |e| search.set(e.value()),
                                }
                            }
                        }
                        if matches.is_empty() {
                            p { role: "status", class: "text-base-content/60 py-10 text-center", "No projects match your search." }
                        } else {
                            div { class: "grid grid-cols-1 md:grid-cols-2 gap-4",
                                for summary in matches {
                                    ProjectCard { key: "{summary.project.id}", summary: summary.clone() }
                                }
                            }
                        }
                    }
                },
                Some(Err(e)) => rsx! {
                    div { role: "alert", class: "alert alert-error",
                        span { {crate::models::error::error_text(e)} }
                        button { class: "btn btn-sm", onclick: move |_| projects.restart(), "Try again" }
                    }
                },
                None => rsx! {
                    div { role: "status", aria_label: "Loading projects", class: "loading loading-spinner" }
                },
            }
        }
    }
}

fn project_matches(project: &ProjectInfo, query: &str) -> bool {
    query.is_empty()
        || project.name.to_lowercase().contains(query)
        || project.slug.to_lowercase().contains(query)
        || project
            .description
            .as_ref()
            .is_some_and(|description| description.to_lowercase().contains(query))
}

#[component]
pub(super) fn ProjectCreateForm(
    cancellable: bool,
    on_close: EventHandler<()>,
    on_created: EventHandler<ProjectInfo>,
) -> Element {
    let org = use_context::<SelectedOrg>().0;
    let mut name = use_signal(String::new);
    let mut creating = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);

    let create = move |event: FormEvent| {
        event.prevent_default();
        let label = name.peek().trim().to_string();
        if creating() {
            return;
        }
        if label.is_empty() {
            error.set(Some("Enter a project name.".into()));
            return;
        }
        creating.set(true);
        error.set(None);
        spawn(async move {
            let result = create_project(org(), label, None).await;
            creating.set(false);
            match result {
                Ok(project) => {
                    name.set(String::new());
                    show_toast(
                        format!("Created {} with dev, staging and prod", project.name),
                        ToastLevel::Success,
                    );
                    on_created.call(project);
                }
                Err(e) => error.set(Some(crate::models::error::error_text(&e))),
            }
        });
    };

    rsx! {
        form { class: "flex flex-col sm:flex-row sm:items-end gap-3 mb-6", onsubmit: create,
            label { class: "form-control flex-1",
                span { class: "label-text", "Project name" }
                input {
                    r#type: "text", required: true,
                    class: "input input-bordered", placeholder: "e.g. Acme API",
                    value: "{name}", oninput: move |e| name.set(e.value()),
                }
            }
            if cancellable {
                button { r#type: "button", class: "btn btn-ghost", disabled: creating(), onclick: move |_| on_close.call(()), "Cancel" }
            }
            button {
                r#type: "submit", class: "btn btn-primary", disabled: creating(),
                if creating() { "Creating…" } else { "Create project" }
            }
        }
        if let Some(message) = error() {
            div { role: "alert", class: "alert alert-error mb-4", span { "{message}" } }
        }
    }
}

#[component]
fn ProjectCard(summary: ProjectSummary) -> Element {
    let project = &summary.project;
    rsx! {
        Link {
            to: Route::ProjectDetail { slug: project.slug.clone() },
            class: "card link-card group",
            div { class: "card-body flex-row items-center gap-4",
                span { class: "icon-tile", Icon { icon: LdFolderLock, width: 18, height: 18 } }
                div { class: "min-w-0 flex-1",
                    h2 { class: "font-medium truncate", "{project.name}" }
                    if project.slug != project.name { code { class: "text-xs text-base-content/60", "{project.slug}" } }
                    if let Some(description) = &project.description {
                        p { class: "text-sm text-base-content/70 mt-1", "{description}" }
                    }
                    ProjectCounts { secrets: summary.secrets, environments: summary.environments, protected: summary.protected, expiring_secrets: summary.expiring_secrets }
                }
                Icon { icon: LdArrowRight, width: 16, height: 16, class: "link-card-arrow" }
            }
        }
    }
}

#[component]
pub(super) fn ProjectCounts(
    secrets: i64,
    environments: i64,
    protected: i64,
    expiring_secrets: i64,
) -> Element {
    rsx! {
        p { class: "text-xs text-base-content/70 mt-1",
            "{secrets} "
            if secrets == 1 { "secret" } else { "secrets" }
            " · {environments} "
            if environments == 1 { "environment" } else { "environments" }
            if protected > 0 { " ({protected} protected)" }
        }
        if expiring_secrets > 0 {
            span { class: "badge badge-warning badge-sm mt-2", "{expiring_secrets} expiring soon" }
        }
    }
}

#[component]
pub fn ProjectDetail(slug: String) -> Element {
    let org = use_context::<SelectedOrg>().0;
    // Reactive on the slug: changing a project's slug moves this page to a new
    // URL without remounting it.
    let mut lookup = use_resource(use_reactive!(|slug| async move {
        let projects = list_projects(org()).await?;
        projects
            .into_iter()
            .find(|p| p.slug == slug)
            .ok_or_else(|| ServerFnError::new("Project not found"))
    }));

    rsx! {
        div { class: "max-w-5xl",
            match &*lookup.read_unchecked() {
                Some(Ok(project)) => rsx! {
                    SecretGrid { key: "{project.id}", project: project.clone(), on_renamed: move |_| lookup.restart() }
                },
                Some(Err(e)) => rsx! {
                    div { class: "alert alert-error", span { {crate::models::error::error_text(e)} } }
                },
                None => rsx! { div { class: "loading loading-spinner" } },
            }
        }
    }
}

/// The project name as a heading that turns into a form for the name and the
/// slug. The slug is what the CLI, the API and agents address, so changing it
/// is a separate field with a warning.
#[component]
fn ProjectTitle(project: ProjectInfo, on_renamed: EventHandler<()>) -> Element {
    let org = use_context::<SelectedOrg>().0;
    let nav = use_navigator();
    let mut editing = use_signal(|| false);
    let mut name = use_signal(|| project.name.clone());
    let mut slug = use_signal(|| project.slug.clone());
    let mut busy = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    use_effect(move || {
        if editing() {
            document::eval("document.getElementById('project-name')?.select();");
        }
    });

    let save = {
        let id = project.id.clone();
        let current_name = project.name.clone();
        let current_slug = project.slug.clone();
        move |event: FormEvent| {
            event.prevent_default();
            if busy() {
                return;
            }
            let wanted = name().trim().to_string();
            let new_slug = Some(slug().trim().to_string()).filter(|s| *s != current_slug);
            if wanted == current_name && new_slug.is_none() {
                editing.set(false);
                return;
            }
            let id = id.clone();
            busy.set(true);
            error.set(None);
            spawn(async move {
                let moved = new_slug.is_some();
                match rename_project(org(), id, wanted, new_slug).await {
                    Ok(project) => {
                        editing.set(false);
                        show_toast(format!("Saved {}", project.name), ToastLevel::Success);
                        if moved {
                            nav.replace(Route::ProjectDetail { slug: project.slug });
                        } else {
                            on_renamed.call(());
                        }
                    }
                    Err(e) => error.set(Some(crate::models::error::error_text(&e))),
                }
                busy.set(false);
            });
        }
    };

    rsx! {
        div { class: "min-w-0",
            if editing() {
                form { class: "flex flex-col gap-3 w-full sm:w-96", onsubmit: save,
                    onkeydown: move |e| { if e.key() == Key::Escape { e.stop_propagation(); editing.set(false); error.set(None); } },
                    label { class: "form-control",
                        span { class: "label-text", "Project name" }
                        input {
                            id: "project-name", r#type: "text", required: true, maxlength: 64,
                            class: "input", disabled: busy(),
                            value: "{name}", oninput: move |e| name.set(e.value()),
                        }
                    }
                    label { class: "form-control",
                        span { class: "label-text", "Slug" }
                        input {
                            id: "project-slug", r#type: "text", required: true, maxlength: 48,
                            pattern: "[a-z0-9]+(-[a-z0-9]+)*", title: "Lowercase letters, digits and single hyphens",
                            class: "input font-mono", disabled: busy(),
                            value: "{slug}", oninput: move |e| slug.set(e.value()),
                        }
                    }
                    if slug().trim() != project.slug {
                        p { class: "text-sm text-warning",
                            "Changing the slug breaks .enveil.toml files, commands and agents that still use "
                            code { class: "font-mono", "{project.slug}" }
                            ". Only admins can change it."
                        }
                    }
                    div { class: "flex gap-2",
                        button { r#type: "submit", class: "btn btn-primary", disabled: busy(),
                            if busy() { "Saving…" } else { "Save" }
                        }
                        button { r#type: "button", class: "btn btn-ghost", disabled: busy(),
                            onclick: move |_| { editing.set(false); error.set(None); }, "Cancel"
                        }
                    }
                    if let Some(message) = error() { p { role: "alert", class: "text-error text-sm", "{message}" } }
                }
            } else {
                div { class: "flex items-center gap-1 min-w-0",
                    h1 { class: "text-3xl font-bold break-all", "{project.name}" }
                    button {
                        r#type: "button", class: "btn btn-ghost btn-sm btn-square text-base-content/60",
                        title: "Rename project", aria_label: "Rename project",
                        onclick: {
                            let (current_name, current_slug) = (project.name.clone(), project.slug.clone());
                            move |_| { name.set(current_name.clone()); slug.set(current_slug.clone()); editing.set(true); }
                        },
                        Icon { icon: LdPencil, width: 14, height: 14 }
                    }
                }
                if project.slug != project.name {
                    code { class: "text-sm text-base-content/60", "{project.slug}" }
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
struct SecretTarget {
    key: String,
    environment_id: String,
    replacing: bool,
}

#[derive(Clone, PartialEq)]
enum Panel {
    Connect(bool),
    Add,
    Edit(SecretTarget),
    Settings(SecretInfo),
    Inspect(SecretInfo, EnvironmentInfo),
    Agent(Option<String>),
}

fn matches_filter(secret: &SecretInfo, envs: &[EnvironmentInfo], filter: &str) -> bool {
    match filter {
        "Missing" => envs.iter().any(|e| secret.policy_in(&e.id).is_none()),
        "Proxy" => envs.iter().any(|e| {
            secret
                .policy_in(&e.id)
                .is_some_and(|(hosts, _)| !hosts.is_empty())
        }),
        "Linked" => !secret.links.is_empty(),
        _ => true,
    }
}

#[component]
fn SecretGrid(project: ProjectInfo, on_renamed: EventHandler<()>) -> Element {
    let org = use_context::<SelectedOrg>().0;
    let mut refresh = use_signal(|| 0u32);
    let mut panel = use_signal(|| None::<Panel>);
    let mut filter = use_signal(|| "All keys");
    let mut search = use_signal(String::new);
    let query = search().trim().to_lowercase();
    let environments = use_resource({
        let id = project.id.clone();
        move || {
            let id = id.clone();
            async move {
                refresh();
                list_environments(org(), id).await
            }
        }
    });
    let secrets = use_resource({
        let id = project.id.clone();
        move || {
            let id = id.clone();
            async move {
                refresh();
                list_secrets(org(), id).await
            }
        }
    });
    let deleted = use_resource({
        let id = project.id.clone();
        move || {
            let id = id.clone();
            async move {
                refresh();
                list_deleted_secrets(org(), id).await
            }
        }
    });
    let envs = environments
        .read()
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .cloned()
        .unwrap_or_default();
    let mut close = move |_| {
        if let Some(Panel::Edit(target)) = &*panel.peek() {
            let focus = document::eval(
                "const id = await dioxus.recv(); requestAnimationFrame(() => document.getElementById(id)?.focus())",
            );
            let _ = focus.send(format!("edit-{}-{}", target.key, target.environment_id));
        }
        panel.set(None);
    };
    let saved = move |_| {
        close(());
        refresh += 1;
    };

    rsx! {
        Link { to: Route::Projects {}, class: "link link-hover text-sm", "← Projects" }
        div { class: "flex flex-wrap items-center justify-between gap-4 mt-2 mb-6",
            ProjectTitle { project: project.clone(), on_renamed }
            if let (Some(Ok(_)), Some(Ok(list))) = (&*environments.read(), &*secrets.read()) && !list.is_empty() {
                div { class: "project-actions flex flex-wrap gap-2",
                    button { class: "btn btn-sm", onclick: move |_| panel.set(Some(Panel::Connect(false))),
                        Icon { icon: LdTerminal, width: 16, height: 16 } "Connect CLI"
                    }
                    if envs.iter().any(|e| e.can_manage) {
                        button { class: "btn btn-sm", onclick: move |_| panel.set(Some(Panel::Agent(None))),
                            Icon { icon: LdBot, width: 16, height: 16 } "Give agent access"
                        }
                    }
                    button { class: "btn btn-sm btn-primary", onclick: move |_| panel.set(Some(Panel::Add)), "Add secret" }
                }
            }
        }

        if let Some(active) = panel() {
            match active {
                Panel::Edit(_) => rsx! {},
                Panel::Add => rsx! {
                    SecretEditor {
                        project_id: project.id.clone(), environments: envs.clone(),
                        secrets: secrets.read().as_ref().and_then(|r| r.as_ref().ok()).cloned().unwrap_or_default(),
                        on_cancel: close, on_saved: saved,
                    }
                },
                Panel::Settings(secret) => rsx! {
                    SecretSettings { project_id: project.id.clone(), secret, on_close: close, on_changed: saved }
                },
                Panel::Inspect(secret, env) => rsx! {
                    InspectSecret { project: project.clone(), secret, env, panel }
                },
                Panel::Connect(import) => rsx! {
                    ConnectCli { project: project.clone(), environments: envs.clone(), import, on_close: saved }
                },
                Panel::Agent(environment) => rsx! {
                    MintForm { projects: vec![project.clone()], initial_environment: environment, on_created: move |_| {}, on_close: close }
                },
            }
        }

        match (&*environments.read(), &*secrets.read()) {
            (Some(Err(e)), _) | (_, Some(Err(e))) => rsx! { div { role: "alert", class: "alert alert-error", "Could not load secrets: " {crate::models::error::error_text(e)} } },
            (Some(Ok(_)), Some(Ok(list))) if list.is_empty() => rsx! {
                section { class: "card bg-base-200 border border-base-300",
                    div { class: "card-body",
                        h2 { class: "card-title", "Set up {project.name}" }
                        p { class: "text-base-content/70", "Import existing .env files from your terminal or add the first key here." }
                        div { class: "flex flex-wrap gap-2 mt-3",
                            button { class: "btn btn-primary", onclick: move |_| panel.set(Some(Panel::Connect(true))), "Import .env" }
                            button { class: "btn", onclick: move |_| panel.set(Some(Panel::Connect(false))), "Connect CLI" }
                            button { class: "btn", onclick: move |_| panel.set(Some(Panel::Add)), "Add secret" }
                        }
                    }
                }
            },
            (Some(Ok(_)), Some(Ok(list))) => {
                let visible: Vec<_> = list.iter().filter(|s| matches_filter(s, &envs, filter()) &&
                    (s.key.to_lowercase().contains(&query) || envs.iter().any(|e| s.policy_in(&e.id)
                        .is_some_and(|(hosts, _)| hosts.iter().any(|h| h.to_lowercase().contains(&query)))))).collect();
                rsx! {
                    div { class: "secret-filters",
                        div {
                            for label in ["All keys", "Missing", "Proxy", "Linked"] {
                                button { aria_pressed: filter() == label, onclick: move |_| filter.set(label),
                                    "{label} "
                                    span { class: "text-base-content/60",
                                        "{list.iter().filter(|s| matches_filter(s, &envs, label)).count()}"
                                    }
                                }
                            }
                        }
                        input {
                            r#type: "search", class: "input input-sm w-full sm:w-64", placeholder: "Find a key or host",
                            aria_label: "Find a key or host", value: "{search}", oninput: move |e| search.set(e.value()),
                        }
                    }
                    if envs.iter().any(EnvironmentInfo::locked) {
                        p { class: "text-sm text-base-content/70 mb-3", "Values in protected environments need an admin to read or change." }
                    }
                    if visible.is_empty() {
                        div { class: "text-center py-8", role: "status",
                            p { "No matching secrets" }
                            button { class: "btn btn-ghost text-primary", onclick: move |_| { search.set(String::new()); filter.set("All keys"); }, "Clear filters" }
                        }
                    } else {
                        div { class: "overflow-x-auto",
                            table { class: "table table-sm secret-table",
                                thead { tr {
                                    th { class: "w-[34%]", "Secret" }
                                    for environment in &envs {
                                        th {
                                            class: if matches!(&*panel.read(), Some(Panel::Edit(t)) if t.environment_id == environment.id) { "active-environment" },
                                            "{environment.name} "
                                            if environment.can_manage {
                                                ProtectionToggle { environment: environment.clone(), on_changed: move |_| refresh += 1 }
                                            } else if environment.protected {
                                                span { class: "text-base-content/60", title: "Protected", aria_label: "Protected",
                                                    Icon { icon: LdLock, width: 12, height: 12 }
                                                }
                                                " "
                                            }
                                            span { class: "font-normal text-base-content/60",
                                                "{list.iter().filter(|s| s.policy_in(&environment.id).is_some()).count()}/{list.len()}"
                                            }
                                        }
                                    }
                                } }
                                tbody {
                                    for secret in visible {
                                        SecretRow {
                                            key: "{secret.key}", project_id: project.id.clone(), project_slug: project.slug.clone(),
                                            secret: secret.clone(), environments: envs.clone(), panel, on_cancel: close, on_saved: saved,
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            },
            _ => rsx! { p { role: "status", class: "py-6 text-base-content/70", "Loading secrets…" } },
        }

        if let Some(Ok(trash)) = &*deleted.read() && !trash.is_empty() {
            RecentlyDeleted {
                project_id: project.id.clone(),
                entries: trash.clone(),
                on_restored: move |_| refresh += 1,
            }
        }
    }
}

#[component]
fn RecentlyDeleted(
    project_id: String,
    entries: Vec<DeletedSecretInfo>,
    on_restored: EventHandler<()>,
) -> Element {
    let org = use_context::<SelectedOrg>().0;
    let mut busy = use_signal(|| None::<String>);

    rsx! {
        details { class: "mt-8 border-t border-base-300 pt-4",
            summary { class: "cursor-pointer text-sm font-medium text-base-content/70 select-none",
                "Recently deleted · {entries.len()} (purged after 30 days)"
            }
            div { class: "overflow-x-auto mt-3",
                table { class: "table table-sm record-table",
                    thead {
                        tr {
                            th { "Secret" }
                            th { "Environment" }
                            th { "Deleted" }
                            th {}
                        }
                    }
                    tbody {
                        for item in entries {
                            {
                                let row_key = format!("{}-{}", item.environment_id, item.key);
                                let restoring = busy().as_deref() == Some(row_key.as_str());
                                let project_id = project_id.clone();
                                let environment_id = item.environment_id.clone();
                                let secret_key = item.key.clone();
                                let env_name = item.environment_name.clone();
                                let restore = move |_| {
                                    if busy().is_some() {
                                        return;
                                    }
                                    busy.set(Some(row_key.clone()));
                                    let project_id = project_id.clone();
                                    let environment_id = environment_id.clone();
                                    let secret_key = secret_key.clone();
                                    let env_name = env_name.clone();
                                    spawn(async move {
                                        match undelete_secret(org(), project_id, environment_id, secret_key.clone()).await {
                                            Ok(_) => {
                                                show_toast(format!("Restored {secret_key} in {env_name}"), ToastLevel::Success);
                                                on_restored.call(());
                                            }
                                            Err(e) => show_toast(crate::models::error::error_text(&e), ToastLevel::Error),
                                        }
                                        busy.set(None);
                                    });
                                };
                                rsx! {
                                    tr { key: "{item.environment_id}-{item.key}",
                                        td { "data-label": "Secret",
                                            code { class: "font-mono text-sm break-all", "{item.key}" }
                                            span { class: "text-xs text-base-content/60 ml-2", "v{item.version}" }
                                        }
                                        td { "data-label": "Environment", "{item.environment_name}" }
                                        td { "data-label": "Deleted", class: "text-xs text-base-content/70",
                                            {crate::i18n::date(&item.deleted_at)}
                                        }
                                        td { class: "text-right",
                                            if item.can_restore {
                                                button {
                                                    class: "btn btn-ghost btn-xs",
                                                    disabled: busy().is_some(),
                                                    onclick: restore,
                                                    if restoring { "Restoring…" } else { "Restore" }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn SecretEditor(
    project_id: String,
    environments: Vec<EnvironmentInfo>,
    secrets: Vec<SecretInfo>,
    target: Option<SecretTarget>,
    on_cancel: EventHandler<()>,
    on_saved: EventHandler<()>,
) -> Element {
    let org = use_context::<SelectedOrg>().0;
    let mut name = use_signal(|| target.as_ref().map(|t| t.key.clone()).unwrap_or_default());
    let mut environment = use_signal(|| {
        target
            .as_ref()
            .map(|t| t.environment_id.clone())
            .unwrap_or_else(|| {
                environments
                    .iter()
                    .find(|e| !e.locked())
                    .map(|e| e.id.clone())
                    .unwrap_or_default()
            })
    });
    let mut value = use_signal(String::new);
    // The stored value, once someone asks to see it. Opening the editor alone
    // must not read it: every read is in the audit trail.
    let mut stored = use_signal(|| None::<String>);
    let mut revealing = use_signal(|| false);
    let initial_expiry = use_hook(|| current_expiry(&secrets, &name.peek()));
    let mut expiry = use_signal(|| initial_expiry.clone().unwrap_or_default());
    let mut saving = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    let fixed = target.is_some();
    let replacing = target.as_ref().is_some_and(|t| t.replacing);
    let expiry_changed = expiry() != initial_expiry.clone().unwrap_or_default();
    // Saving the stored value again would add a version that changes nothing.
    let value_changed = !value().is_empty() && stored().as_ref() != Some(&value());
    let show_stored = {
        let project_id = project_id.clone();
        move |_| {
            if !replacing
                || *revealing.peek()
                || !value.peek().is_empty()
                || stored.peek().is_some()
            {
                return;
            }
            let project_id = project_id.clone();
            revealing.set(true);
            spawn(async move {
                match reveal_secret(org(), project_id, environment(), name()).await {
                    Ok(current) => {
                        value.set(current.clone());
                        stored.set(Some(current));
                    }
                    Err(e) => error.set(Some(crate::models::error::error_text(&e))),
                }
                revealing.set(false);
            });
        }
    };
    let environment_name = environments
        .iter()
        .find(|e| e.id == environment())
        .map(|e| e.name.clone())
        .unwrap_or_default();
    let save = move |event: FormEvent| {
        event.prevent_default();
        if saving() || !(value_changed || replacing && expiry_changed) {
            return;
        }
        let key = name().trim().to_string();
        let env = environment();
        if key.is_empty() || env.is_empty() {
            error.set(Some("Enter a secret key and choose an environment.".into()));
            return;
        }
        if !fixed && secret_is_set(&secrets, &key, &env) {
            error.set(Some("This secret already has a value in that environment. Cancel and choose Edit beside its value.".into()));
            return;
        }
        let project_id = project_id.clone();
        let new_value = value();
        // Sent only when the field was changed, so saving a value, or adding
        // one to a key that already expires, leaves the expiry alone.
        let wanted = expiry();
        let changed_expiry =
            (wanted != initial_expiry.as_deref().unwrap_or_default()).then_some(wanted);
        saving.set(true);
        error.set(None);
        spawn(async move {
            let saved = if value_changed {
                set_secret(
                    org(),
                    project_id,
                    env,
                    key.clone(),
                    new_value,
                    changed_expiry,
                )
                .await
                .map(|_| ())
            } else {
                let date = changed_expiry.unwrap_or_default();
                let at = (!date.is_empty()).then(|| format!("{date}T00:00:00Z"));
                set_secret_expiry(org(), project_id, key.clone(), at).await
            };
            if let Err(e) = saved {
                error.set(Some(crate::models::error::error_text(&e)));
                saving.set(false);
                return;
            }
            value.set(String::new());
            show_toast(format!("{key} saved"), ToastLevel::Success);
            on_saved.call(());
        });
    };

    let form = rsx! {
        form {
            class: if fixed { "inline-secret-editor" } else { "flex flex-col gap-4" },
            onsubmit: save,
            onkeydown: move |event| {
                if fixed && event.key() == Key::Escape && !saving() {
                    event.prevent_default();
                    on_cancel.call(());
                }
            },
            if !fixed {
                div { class: "grid grid-cols-1 md:grid-cols-2 gap-4",
                    label { class: "form-control",
                        span { class: "label-text", "Secret key" }
                        input { autofocus: true, class: "input font-mono", required: true, disabled: saving(),
                            placeholder: "DATABASE_URL", value: "{name}", oninput: move |e| name.set(e.value()), }
                    }
                    label { class: "form-control",
                        span { class: "label-text", "Environment" }
                        select { class: "select", required: true, disabled: saving(), value: "{environment}", onchange: move |e| environment.set(e.value()),
                            for env in environments.iter().filter(|e| !e.locked()) { option { value: "{env.id}", "{env.name}" } }
                        }
                    }
                }
            }
            label { r#for: "secret-draft", class: "label-text",
                if fixed { span { class: "secret-destination", "{environment_name}" } " " }
                "Secret value"
            }
            SecretField {
                id: "secret-draft", value: value(), focus: fixed,
                // A value typed while the stored one loads would be overwritten.
                disabled: saving() || revealing(),
                placeholder: if replacing { "Show the current value or type a new one" } else { "" },
                multiline: stored().is_some_and(|v| v.contains('\n')),
                oninput: move |text| value.set(text), onshow: show_stored,
            }
            details { class: "secret-expiry",
                summary {
                    if expiry().is_empty() { "Add expiry" } else { "Expires {expiry}" }
                }
                label { class: "form-control",
                    span { class: "label-text", "Expiry for all environments (UTC)" }
                    input { r#type: "date", class: "input", disabled: saving(),
                        value: "{expiry}", oninput: move |e| expiry.set(e.value()),
                    }
                }
            }
            div { class: "secret-editor-actions",
                button { r#type: "button", class: "btn btn-ghost", disabled: saving(), onclick: move |_| on_cancel.call(()), "Cancel" }
                button { r#type: "submit", class: "btn btn-primary", disabled: saving() || environment().is_empty() || !(value_changed || replacing && expiry_changed),
                    if saving() { "Saving…" } else if fixed { "Save to {environment_name}" } else { "Save secret" }
                }
            }
            if let Some(message) = error() { p { role: "alert", class: "text-error text-sm", "{message}" } }
        }
    };
    if fixed {
        form
    } else {
        rsx! {
            WorkspacePanel { title: "Add secret", on_close: on_cancel, busy: saving(), {form} }
        }
    }
}

/// The stored expiry of `key` as a date input value (`YYYY-MM-DD`, UTC).
fn current_expiry(secrets: &[SecretInfo], key: &str) -> Option<String> {
    let expires_at = secrets
        .iter()
        .find(|s| s.key == key.trim())?
        .expires_at
        .as_deref()?;
    let at = chrono::DateTime::parse_from_rfc3339(expires_at).ok()?;
    Some(
        at.with_timezone(&chrono::Utc)
            .format("%Y-%m-%d")
            .to_string(),
    )
}

/// The expiry line under a key and its tone: muted, orange within a week, red
/// once past.
fn expiry_label(
    expires_at: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Option<(String, &'static str)> {
    let at = chrono::DateTime::parse_from_rfc3339(expires_at)
        .ok()?
        .with_timezone(&chrono::Utc);
    let date = at.format("%Y-%m-%d");
    Some(if at <= now {
        (format!("Expired {date}"), "text-error")
    } else if at - now <= chrono::Duration::days(7) {
        (format!("Expires {date}"), "text-warning")
    } else {
        (format!("Expires {date}"), "text-base-content/60")
    })
}

fn secret_is_set(secrets: &[SecretInfo], key: &str, environment_id: &str) -> bool {
    secrets
        .iter()
        .any(|s| s.key == key && s.policy_in(environment_id).is_some())
}

mod workspace;
use workspace::{ConnectCli, InspectSecret, SecretRow};

fn comma_list(text: &str) -> Vec<String> {
    text.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

#[component]
pub(crate) fn SecretSettings(
    project_id: String,
    secret: SecretInfo,
    on_close: EventHandler<()>,
    on_changed: EventHandler<()>,
) -> Element {
    let org = use_context::<SelectedOrg>().0;
    let linked = !secret.links.is_empty();
    let local = !linked || !secret.set_in.is_empty();
    let environments = use_resource({
        let project_id = project_id.clone();
        move || {
            let project_id = project_id.clone();
            async move {
                if linked {
                    list_environments(org(), project_id)
                        .await
                        .unwrap_or_default()
                } else {
                    Vec::new()
                }
            }
        }
    });
    let mut hosts = use_signal(|| secret.proxy_hosts.join(", "));
    let mut slots = use_signal(|| secret.proxy_slots.join(", "));
    let stored_approval = secret.proxy_approval;
    let mut approval = use_signal(|| stored_approval);
    let mut busy = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    // Hosts, slots, approval: part of a save whose answer never arrived, so
    // possibly stored. The next save repeats those, and only those.
    let mut unsure = use_signal(|| [false; 3]);
    let save = {
        let project_id = project_id.clone();
        let key = secret.key.clone();
        let stored_hosts = secret.proxy_hosts.clone();
        let stored_slots = secret.proxy_slots.clone();
        move |e: FormEvent| {
            e.prevent_default();
            if busy() {
                return;
            }
            let project_id = project_id.clone();
            let key = key.clone();
            let [hosts_sent, slots_sent, approval_sent] = *unsure.peek();
            let new_hosts = comma_list(&hosts());
            let new_slots = comma_list(&slots());
            let changed_hosts = (hosts_sent || new_hosts != stored_hosts).then_some(new_hosts);
            let changed_slots = (slots_sent || new_slots != stored_slots).then_some(new_slots);
            let changed_approval =
                (approval_sent || approval() != stored_approval).then_some(approval());
            let sent = [
                changed_hosts.is_some(),
                changed_slots.is_some(),
                changed_approval.is_some(),
            ];
            if sent == [false; 3] {
                on_close.call(());
                return;
            }
            busy.set(true);
            error.set(None);
            spawn(async move {
                let saved = set_proxy_settings(
                    org(),
                    project_id,
                    key,
                    changed_hosts,
                    changed_slots,
                    changed_approval,
                )
                .await;
                match saved {
                    Ok(()) => {
                        show_toast("Secret settings saved", ToastLevel::Success);
                        on_changed.call(());
                    }
                    Err(e) => {
                        // A refusal is certain: nothing was stored.
                        let refused = matches!(&e, ServerFnError::ServerError { code, .. }
                            if (400..500).contains(code));
                        if !refused {
                            unsure.set(sent);
                        }
                        error.set(Some(crate::models::error::error_text(&e)));
                    }
                }
                busy.set(false);
            });
        }
    };
    let remove = {
        let key = secret.key.clone();
        move |_| {
            if busy() {
                return;
            }
            let project_id = project_id.clone();
            let key = key.clone();
            busy.set(true);
            error.set(None);
            spawn(async move {
                match delete_secret(org(), project_id, key.clone()).await {
                    Ok(()) => {
                        show_toast(format!("{key} deleted"), ToastLevel::Success);
                        on_changed.call(());
                    }
                    Err(e) => error.set(Some(crate::models::error::error_text(&e))),
                }
                busy.set(false);
            });
        }
    };
    rsx! {
        WorkspacePanel { title: "Settings · {secret.key}", on_close, busy: busy(),
            div { class: "flex flex-col gap-4",
                if linked {
                    div { class: "text-sm text-base-content/70 space-y-2",
                        p {
                            if local { "Settings below apply only to local values. " }
                            "Change linked settings at the source."
                        }
                        for link in &secret.links {
                            {
                                let env = environments.read().as_ref()
                                    .and_then(|envs| envs.iter().find(|e| e.id == link.environment_id))
                                    .map(|e| e.slug.clone()).unwrap_or_else(|| link.environment_id.clone());
                                let hosts = if link.proxy_hosts.is_empty() { "no hosts".into() } else { link.proxy_hosts.join(", ") };
                                let slots = link.proxy_slots.join(", ");
                                let approval = if link.proxy_approval { "approval required" } else { "no approval required" };
                                rsx! {
                                    div { class: "break-all",
                                        code { "{env} → {link.source}" }
                                        p { "Hosts · {hosts} / Slots · {slots} / {approval}" }
                                    }
                                }
                            }
                        }
                    }
                }
                if local {
                    form { onsubmit: save,
                        label { class: "form-control",
                            span { class: "label-text", "Allowed proxy hosts or exact routes" }
                            input { autofocus: true, class: "input font-mono", placeholder: "GET api.stripe.com/v1/balance", value: "{hosts}", disabled: busy(), oninput: move |e| hosts.set(e.value()), }
                        }
                        p { class: "text-sm text-base-content/70 mt-2", "Separate rules with commas. A bare host allows all routes. Use METHOD host/path for an exact route without a query string." }
                        label { class: "form-control mt-3",
                            span { class: "label-text", "Injection slots" }
                            input { class: "input font-mono", value: "{slots}", disabled: busy(), oninput: move |e| slots.set(e.value()) }
                        }
                        p { class: "text-sm text-base-content/70 mt-1", "Separate slots with commas. Use auth for credential headers, header:NAME for one header, header:* for all, path or query." }
                        label { class: "label cursor-pointer justify-start gap-3 mt-3",
                            input { r#type: "checkbox", class: "checkbox checkbox-sm", checked: approval(), disabled: busy(), onchange: move |e| approval.set(e.checked()) }
                            span { class: "label-text", "Require approval for machine identities" }
                        }
                        p { class: "text-sm text-base-content/70 mt-1", "Each agent asks once per environment and host; a person approves it under Approvals." }
                        button { r#type: "submit", class: "btn btn-primary mt-3", disabled: busy(), "Save settings" }
                    }
                }
                div { class: "border-t border-base-300 pt-4",
                    ConfirmAction { label: "Delete secret", disabled: busy(), on_confirm: remove,
                        consequence: format!("Delete {} from every environment?", secret.key), }
                    p { class: "text-sm text-base-content/70 mt-2", "Values and their history stay recoverable for 30 days. Links are removed immediately and their source values are kept." }
                }
                if let Some(message) = error() { p { role: "alert", class: "text-sm text-error", "{message}" } }
            }
        }
    }
}

/// Lock or unlock an environment's values for Members. Admins only; the
/// server refuses anyone else.
#[component]
fn ProtectionToggle(environment: EnvironmentInfo, on_changed: EventHandler<()>) -> Element {
    let org = use_context::<SelectedOrg>().0;
    let mut busy = use_signal(|| false);
    let protect = !environment.protected;
    let (title, label) = if environment.protected {
        (
            "Protected: only admins can read or change values. Click to unprotect.",
            format!("Unprotect {}", environment.name),
        )
    } else {
        (
            "Not protected. Click to protect: members lose access to values.",
            format!("Protect {}", environment.name),
        )
    };
    rsx! {
        button {
            class: if environment.protected { "btn btn-ghost btn-xs btn-square text-warning" } else { "btn btn-ghost btn-xs btn-square text-base-content/40" },
            title, aria_label: label, disabled: busy(),
            onclick: move |_| {
                let id = environment.id.clone();
                let name = environment.name.clone();
                busy.set(true);
                spawn(async move {
                    match set_environment_protected(org(), id, protect).await {
                        Ok(()) => {
                            let state = if protect { "protected" } else { "unprotected" };
                            show_toast(format!("{name} {state}"), ToastLevel::Success);
                            on_changed.call(());
                        }
                        Err(e) => show_toast(crate::models::error::error_text(&e), ToastLevel::Error),
                    }
                    busy.set(false);
                });
            },
            if environment.protected {
                Icon { icon: LdLock, width: 12, height: 12 }
            } else {
                Icon { icon: LdLockOpen, width: 12, height: 12 }
            }
        }
    }
}

#[component]
fn RevealButton(
    project_id: String,
    secret_key: String,
    environment_id: String,
    revealed: Signal<Option<(String, String)>>,
) -> Element {
    let org = use_context::<SelectedOrg>().0;
    rsx! {
        button {
            class: "btn btn-ghost btn-xs btn-square",
            title: crate::i18n::tr("Reveal"),
            aria_label: format!("{} {secret_key}", crate::i18n::tr("Reveal")),
            onclick: move |_| {
                let project_id = project_id.clone();
                let secret_key = secret_key.clone();
                let environment_id = environment_id.clone();
                let mut revealed = revealed;
                spawn(async move {
                    match reveal_secret(org(), project_id, environment_id.clone(), secret_key).await {
                        Ok(value) => revealed.set(Some((environment_id, value))),
                        Err(e) => show_toast(crate::models::error::error_text(&e), ToastLevel::Error),
                    }
                });
            },
            Icon { icon: LdEye, width: 14, height: 14 }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_search_matches_name_slug_and_description() {
        let mut project = ProjectInfo {
            id: "project".into(),
            name: "Billing API".into(),
            slug: "payments".into(),
            description: Some("Handles Invoices".into()),
            created_at: String::new(),
        };
        for query in ["billing", "payments", "invoices", "", "  BILLING  "] {
            assert!(project_matches(&project, &query.trim().to_lowercase()));
        }
        assert!(!project_matches(&project, "accounts"));
        project.description = None;
        assert!(!project_matches(&project, "invoices"));
    }

    #[test]
    fn adding_a_secret_only_conflicts_with_the_same_key_and_environment() {
        let secrets = vec![SecretInfo {
            key: "DATABASE_URL".into(),
            note: None,
            set_in: vec!["dev".into()],
            proxy_hosts: vec![],
            proxy_approval: false,
            proxy_slots: vec!["auth".into()],
            expires_at: None,
            links: vec![],
        }];
        assert!(secret_is_set(&secrets, "DATABASE_URL", "dev"));
        assert!(!secret_is_set(&secrets, "DATABASE_URL", "prod"));
        assert!(!secret_is_set(&secrets, "API_KEY", "dev"));
    }

    #[test]
    fn linked_values_are_present_and_use_the_source_proxy_policy() {
        let secret = SecretInfo {
            key: "PAYMENTS".into(),
            note: None,
            set_in: vec!["dev".into()],
            proxy_hosts: vec![],
            proxy_approval: false,
            proxy_slots: vec!["auth".into()],
            expires_at: None,
            links: vec![crate::secrets::LinkInfo {
                environment_id: "prod".into(),
                source: "shared/prod:PAYMENTS".into(),
                proxy_hosts: vec!["api.example.test".into()],
                proxy_approval: true,
                proxy_slots: vec!["auth".into()],
            }],
        };
        let envs = ["dev", "prod"].map(|id| EnvironmentInfo {
            id: id.into(),
            name: id.into(),
            slug: id.into(),
            protected: false,
            can_manage: true,
        });
        assert!(!matches_filter(&secret, &envs, "Missing"));
        assert!(matches_filter(&secret, &envs, "Linked"));
        assert!(matches_filter(&secret, &envs, "Proxy"));
        assert_eq!(secret.policy_in("staging"), None);
        assert_eq!(secret.policy_in("dev"), Some(([].as_slice(), false)));
        assert_eq!(
            secret.policy_in("prod"),
            Some((secret.links[0].proxy_hosts.as_slice(), true))
        );
    }

    #[test]
    fn an_expiry_turns_orange_within_a_week_and_red_once_past() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-10-01T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        assert_eq!(
            expiry_label("2026-12-01T00:00:00Z", now),
            Some(("Expires 2026-12-01".into(), "text-base-content/60"))
        );
        assert_eq!(
            expiry_label("2026-10-05T00:00:00+00:00", now),
            Some(("Expires 2026-10-05".into(), "text-warning"))
        );
        assert_eq!(
            expiry_label("2026-09-30T00:00:00Z", now),
            Some(("Expired 2026-09-30".into(), "text-error"))
        );
    }
}
