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
        LdArrowRight, LdEye, LdEyeOff, LdFolderLock, LdHistory, LdLink, LdLock, LdLockOpen,
        LdPencil, LdPlus, LdSettings,
    },
};

use crate::orgs::SelectedOrg;

use crate::components::confirm_action::ConfirmAction;
use crate::components::toast::{ToastLevel, show_toast};
use crate::routes::Route;
use crate::secrets::{
    DeletedSecretInfo, EnvironmentInfo, ProjectInfo, SecretInfo, create_project, delete_secret,
    list_deleted_secrets, list_environments, list_projects, list_secrets, rename_project,
    reveal_secret, set_environment_protected, set_proxy_approval, set_proxy_hosts, set_secret,
    set_secret_expiry, undelete_secret,
};

#[component]
pub fn Projects() -> Element {
    let org = use_context::<SelectedOrg>().0;
    let mut refresh = use_signal(|| 0u32);
    let projects = use_resource(move || async move {
        refresh();
        list_projects(org()).await
    });

    let mut adding = use_signal(|| false);
    let nav = use_navigator();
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
            match create_project(org(), label, None).await {
                Ok(project) => {
                    name.set(String::new());
                    refresh += 1;
                    nav.push(Route::ProjectDetail {
                        slug: project.slug.clone(),
                    });
                    show_toast(
                        format!("Created {} with dev, staging and prod", project.name),
                        ToastLevel::Success,
                    );
                }
                Err(e) => error.set(Some(e.to_string())),
            }
            creating.set(false);
        });
    };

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

            if adding() || matches!(&*projects.read(), Some(Ok(list)) if list.is_empty()) {
                form { class: "flex flex-col sm:flex-row sm:items-end gap-3 mb-6", onsubmit: create,
                    label { class: "form-control flex-1",
                        span { class: "label-text", "Project name" }
                        input {
                            r#type: "text", required: true,
                            class: "input input-bordered", placeholder: "e.g. Acme API",
                            value: "{name}", oninput: move |e| name.set(e.value()),
                        }
                    }
                    if matches!(&*projects.read(), Some(Ok(list)) if !list.is_empty()) {
                        button { r#type: "button", class: "btn btn-ghost", disabled: creating(), onclick: move |_| { adding.set(false); error.set(None); }, "Cancel" }
                    }
                    button {
                        r#type: "submit", class: "btn btn-primary", disabled: creating(),
                        if creating() { "Creating…" } else { "Create project" }
                    }
                }

            }
            if let Some(message) = error() {
                div { class: "alert alert-error mb-4", span { "{message}" } }
            }

            match &*projects.read_unchecked() {
                Some(Ok(list)) if list.is_empty() => rsx! {
                    div { class: "empty-state text-base-content/60 py-10 text-center",
                        {crate::i18n::tr("No projects yet. Create one above.")}
                    }
                },
                Some(Ok(list)) => rsx! {
                    div { class: "grid grid-cols-1 md:grid-cols-2 gap-4",
                        for project in list.clone() {
                            ProjectCard { project }
                        }
                    }
                },
                Some(Err(e)) => rsx! {
                    div { class: "alert alert-error", span { "{e}" } }
                },
                None => rsx! {
                    div { class: "loading loading-spinner" }
                },
            }
        }
    }
}

#[component]
fn ProjectCard(project: ProjectInfo) -> Element {
    rsx! {
        Link {
            to: Route::ProjectDetail { slug: project.slug.clone() },
            class: "card link-card group",
            div { class: "card-body flex-row items-center gap-4",
                span { class: "icon-tile", Icon { icon: LdFolderLock, width: 18, height: 18 } }
                div { class: "min-w-0 flex-1",
                    h2 { class: "font-medium truncate", "{project.name}" }
                    if project.slug != project.name { code { class: "text-xs text-base-content/60", "{project.slug}" } }
                    if let Some(description) = project.description.clone() {
                        p { class: "text-sm text-base-content/70 mt-1", "{description}" }
                    }
                }
                Icon { icon: LdArrowRight, width: 16, height: 16, class: "link-card-arrow" }
            }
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
                    div { class: "alert alert-error", span { "{e}" } }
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
                    Err(e) => error.set(Some(e.to_string())),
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

#[component]
fn SecretGrid(project: ProjectInfo, on_renamed: EventHandler<()>) -> Element {
    let org = use_context::<SelectedOrg>().0;
    let mut refresh = use_signal(|| 0u32);
    let mut adding = use_signal(|| false);
    let mut editing = use_signal(|| None::<SecretTarget>);
    let mut settings = use_signal(|| None::<SecretInfo>);
    let mut filter = use_signal(String::new);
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
    let empty = matches!(&*secrets.read(), Some(Ok(list)) if list.is_empty());
    let loaded =
        matches!(&*secrets.read(), Some(Ok(_))) && matches!(&*environments.read(), Some(Ok(_)));
    let show_editor = loaded && (adding() || editing().is_some() || empty);

    rsx! {
        Link { to: Route::Projects {}, class: "link link-hover text-sm", "← Projects" }
        div { class: "flex flex-wrap items-center justify-between gap-4 mt-2 mb-6",
            ProjectTitle { project: project.clone(), on_renamed }
            if loaded && !show_editor {
                button { class: "btn btn-primary", onclick: move |_| { settings.set(None); adding.set(true); }, "Add secret" }
            }
        }

        if show_editor {
            SecretEditor {
                key: "{editing():?}", project_id: project.id.clone(), environments: envs.clone(),
                target: editing(), secrets: secrets.read().as_ref().and_then(|r| r.as_ref().ok()).cloned().unwrap_or_default(),
                can_cancel: !empty,
                on_cancel: move |_| { adding.set(false); editing.set(None); },
                on_saved: move |_| { adding.set(false); editing.set(None); refresh += 1; },
            }
        }
        if let Some(secret) = settings() {
            SecretSettings {
                key: "{secret.key}", project_id: project.id.clone(), secret,
                on_close: move |_| settings.set(None),
                on_changed: move |_| { settings.set(None); refresh += 1; },
            }
        }

        match (&*environments.read(), &*secrets.read()) {
            (Some(Err(e)), _) | (_, Some(Err(e))) => rsx! { div { role: "alert", class: "alert alert-error", "Could not load secrets: {e}" } },
            (Some(Ok(_)), Some(Ok(list))) if list.is_empty() => rsx! {},
            (Some(Ok(_)), Some(Ok(list))) => rsx! {
                div { class: "flex flex-wrap items-center justify-between gap-3 mb-3",
                    div {
                        p { class: "text-sm text-base-content/70", "Secrets · {list.len()}" }
                        if envs.iter().any(EnvironmentInfo::locked) {
                            p { class: "text-sm text-base-content/70", "Values in protected environments need an admin to read or change." }
                        }
                    }
                    input {
                        r#type: "search", class: "input input-sm w-full sm:w-64", placeholder: "Filter secrets",
                        aria_label: "Filter secrets", value: "{filter}", oninput: move |e| filter.set(e.value()),
                    }
                }
                div { class: "overflow-x-auto",
                    table { class: "table table-sm secret-table",
                        thead { tr {
                            th { class: "w-[34%]", "Secret" }
                            for environment in &envs {
                                th {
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
                                        "{list.iter().filter(|s| s.set_in.contains(&environment.id) || s.links.iter().any(|l| l.environment_id == environment.id)).count()}/{list.len()}"
                                    }
                                }
                            }
                        } }
                        tbody {
                            for secret in list.iter().filter(|s| s.key.to_lowercase().contains(&filter().trim().to_lowercase())) {
                                SecretRow {
                                    key: "{secret.key}-{refresh()}", secret: secret.clone(), environments: envs.clone(),
                                    project_id: project.id.clone(), project_slug: project.slug.clone(),
                                    on_edit: move |target| { settings.set(None); adding.set(false); editing.set(Some(target)); },
                                    on_settings: move |secret| { adding.set(false); editing.set(None); settings.set(Some(secret)); },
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
                                            Err(e) => show_toast(e.to_string(), ToastLevel::Error),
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
    can_cancel: bool,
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
    let initial_expiry = use_hook(|| current_expiry(&secrets, &name.peek()));
    let mut expiry = use_signal(|| initial_expiry.clone().unwrap_or_default());
    let mut visible = use_signal(|| false);
    let mut saving = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    let fixed = target.is_some();
    let replacing = target.as_ref().is_some_and(|t| t.replacing);
    let title = if replacing {
        "Edit secret"
    } else if fixed {
        "Set secret"
    } else {
        "Add secret"
    };
    let environment_name = environments
        .iter()
        .find(|e| e.id == environment())
        .map(|e| e.name.clone())
        .unwrap_or_default();
    use_effect(move || {
        document::eval(
            "document.getElementById('secret-editor')?.scrollIntoView({block:'nearest'}); document.getElementById('secret-editor-focus')?.focus({preventScroll:true});",
        );
    });

    let save = move |event: FormEvent| {
        event.prevent_default();
        if saving() {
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
        let wanted = Some(expiry().trim().to_string()).filter(|d| !d.is_empty());
        let changed_expiry = (wanted != initial_expiry).then_some(wanted);
        saving.set(true);
        error.set(None);
        spawn(async move {
            let mut saved = set_secret(org(), project_id.clone(), env, key.clone(), new_value)
                .await
                .map(|_| ());
            if let (Ok(()), Some(date)) = (&saved, changed_expiry) {
                saved = set_secret_expiry(
                    org(),
                    project_id,
                    key.clone(),
                    date.map(|d| format!("{d}T00:00:00Z")),
                )
                .await;
            }
            match saved {
                Ok(()) => {
                    value.set(String::new());
                    visible.set(false);
                    on_saved.call(());
                    show_toast(format!("{key} saved"), ToastLevel::Success);
                }
                Err(e) => error.set(Some(e.to_string())),
            }
            saving.set(false);
        });
    };

    rsx! {
        form { id: "secret-editor", class: "card bg-base-200 border border-base-300 mb-6", onsubmit: save,
            div { class: "card-body gap-4",
                h2 { class: "card-title text-lg", "{title}" }
                if fixed {
                    p { class: "text-sm", code { class: "font-mono break-all", "{name}" } " · {environment_name}" }
                } else {
                    div { class: "grid grid-cols-1 md:grid-cols-2 gap-4",
                        label { class: "form-control",
                            span { class: "label-text", "Secret key" }
                            input { id: "secret-editor-focus", class: "input font-mono", required: true, disabled: saving(),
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
                label { class: "form-control",
                    span { class: "label-text", if replacing { "New value" } else { "Secret value" } }
                    input { id: if fixed { "secret-editor-focus" } else { "secret-editor-value" },
                        r#type: if visible() { "text" } else { "password" }, autocomplete: "new-password",
                        class: "input font-mono", required: true, disabled: saving(),
                        value: "{value}", oninput: move |e| value.set(e.value()),
                    }
                }
                label { class: "form-control",
                    span { class: "label-text", "Expires (optional)" }
                    input { r#type: "date", class: "input w-full sm:w-48", disabled: saving(),
                        value: "{expiry}", oninput: move |e| expiry.set(e.value()),
                    }
                }
                div { class: "flex flex-wrap items-center justify-between gap-3",
                    label { class: "flex items-center gap-2 text-sm cursor-pointer",
                        input { r#type: "checkbox", class: "checkbox checkbox-sm", checked: visible(), onchange: move |e| visible.set(e.checked()), }
                        "Show value"
                    }
                    div { class: "flex gap-2",
                        if can_cancel { button { r#type: "button", class: "btn btn-ghost", disabled: saving(), onclick: move |_| on_cancel.call(()), "Cancel" } }
                        button { r#type: "submit", class: "btn btn-primary", disabled: saving() || environment().is_empty(),
                            if saving() { "Saving…" } else { "Save secret" }
                        }
                    }
                }
                if replacing { p { class: "text-sm text-base-content/70", "The previous value stays in version history." } }
                if let Some(message) = error() { p { role: "alert", class: "text-error text-sm", "{message}" } }
            }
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
        .any(|s| s.key == key && s.set_in.iter().any(|id| id == environment_id))
}

#[component]
fn SecretRow(
    secret: SecretInfo,
    environments: Vec<EnvironmentInfo>,
    project_id: String,
    project_slug: String,
    on_edit: EventHandler<SecretTarget>,
    on_settings: EventHandler<SecretInfo>,
) -> Element {
    let mut revealed = use_signal(|| None::<(String, String)>);
    rsx! {
        tr {
            td { class: "secret-name",
                div { class: "flex items-center gap-1 min-w-0",
                    code { class: "font-mono text-sm [overflow-wrap:anywhere] font-medium mr-auto",
                        // Long names wrap after an underscore, not mid-word.
                        for part in secret.key.split_inclusive('_') { "{part}" wbr {} }
                    }
                    Link { to: Route::SecretDetail { slug: project_slug.clone(), secret: secret.key.clone() },
                        class: "btn btn-ghost btn-xs btn-square text-base-content/60", title: "History", aria_label: "History of {secret.key}",
                        Icon { icon: LdHistory, width: 14, height: 14 }
                    }
                    button { class: "btn btn-ghost btn-xs btn-square text-base-content/60", title: "Settings", aria_label: "Settings for {secret.key}",
                        onclick: { let secret = secret.clone(); move |_| on_settings.call(secret.clone()) },
                        Icon { icon: LdSettings, width: 14, height: 14 }
                    }
                }
                if let Some(note) = &secret.note { p { class: "text-xs text-base-content/70", "{note}" } }
                if let Some((label, tone)) = secret.expires_at.as_deref().and_then(|t| expiry_label(t, chrono::Utc::now())) {
                    p { class: "text-xs {tone}", "{label}" }
                }
            }
            for (env, link) in environments.into_iter().map(|e| { let link = secret.links.iter().find(|l| l.environment_id == e.id).cloned(); (e, link) }) {
                td { "data-label": "{env.name}",
                    // A revealed value flows as text, so the hide and edit buttons trail its
                    // last line instead of dropping onto a line of their own.
                    div { class: if revealed().is_some_and(|(id, _)| id == env.id) { "secret-value min-w-0 leading-6 space-x-1" } else { "flex flex-wrap items-center gap-1 min-w-0" },
                        // A link shows where its value lives; reading it reads the source,
                        // and it is changed there, so it has no edit button here.
                        if let Some(link) = &link {
                            span { class: "inline-flex items-center gap-1 text-xs text-base-content/70 [overflow-wrap:anywhere]", title: "Linked: reads return the value of {link.source}",
                                Icon { icon: LdLink, width: 12, height: 12 }
                                "{link.source}"
                            }
                            if !env.locked() {
                                if revealed().is_some_and(|(id, _)| id == env.id) {
                                    code { class: "font-mono text-xs break-all", {revealed().map(|(_, value)| value).unwrap_or_default()} }
                                    button { class: "btn btn-ghost btn-xs btn-square", title: "Hide", aria_label: format!("Hide {} in {}", secret.key, env.name), onclick: move |_| revealed.set(None),
                                        Icon { icon: LdEyeOff, width: 14, height: 14 }
                                    }
                                } else {
                                    RevealButton { project_id: project_id.clone(), secret_key: secret.key.clone(), environment_id: env.id.clone(), revealed }
                                }
                            }
                        } else if env.locked() {
                            if secret.set_in.contains(&env.id) {
                                span { class: "font-mono text-sm text-base-content/60", "aria-hidden": "true", "••••••" }
                            } else { span { class: "text-sm text-base-content/40", "aria-hidden": "true", "—" } }
                        } else if secret.set_in.contains(&env.id) {
                            if revealed().is_some_and(|(id, _)| id == env.id) {
                                code { class: "font-mono text-xs break-all", {revealed().map(|(_, value)| value).unwrap_or_default()} }
                                button { class: "btn btn-ghost btn-xs btn-square", title: "Hide", aria_label: format!("Hide {} in {}", secret.key, env.name), onclick: move |_| revealed.set(None),
                                    Icon { icon: LdEyeOff, width: 14, height: 14 }
                                }
                            } else {
                                span { class: "font-mono text-sm text-base-content/60", "aria-hidden": "true", "••••••" }
                                RevealButton { project_id: project_id.clone(), secret_key: secret.key.clone(), environment_id: env.id.clone(), revealed }
                            }
                        } else { span { class: "text-sm text-base-content/40", "aria-hidden": "true", "—" } }
                        if !env.locked() && link.is_none() { button {
                            class: if secret.set_in.contains(&env.id) { "btn btn-ghost btn-xs btn-square" } else { "btn btn-ghost btn-xs text-primary" },
                            title: if secret.set_in.contains(&env.id) { "Edit" } else { "Set value" },
                            aria_label: format!("{} {} in {}", if secret.set_in.contains(&env.id) { "Edit" } else { "Set" }, secret.key, env.name),
                            onclick: { let target = SecretTarget { key: secret.key.clone(), environment_id: env.id.clone(), replacing: secret.set_in.contains(&env.id) }; move |_| on_edit.call(target.clone()) },
                            if secret.set_in.contains(&env.id) {
                                Icon { icon: LdPencil, width: 14, height: 14 }
                            } else {
                                Icon { icon: LdPlus, width: 14, height: 14 }
                                "Set"
                            }
                        } }
                    }
                }
            }
        }
    }
}

#[component]
fn SecretSettings(
    project_id: String,
    secret: SecretInfo,
    on_close: EventHandler<()>,
    on_changed: EventHandler<()>,
) -> Element {
    let org = use_context::<SelectedOrg>().0;
    let mut hosts = use_signal(|| secret.proxy_hosts.join(", "));
    let mut approval = use_signal(|| secret.proxy_approval);
    let stored_approval = secret.proxy_approval;
    let mut busy = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    use_effect(move || {
        document::eval(
            "document.getElementById('secret-settings')?.scrollIntoView({block:'nearest'}); document.getElementById('proxy-hosts')?.focus({preventScroll:true});",
        );
    });
    let save = {
        let project_id = project_id.clone();
        let key = secret.key.clone();
        move |e: FormEvent| {
            e.prevent_default();
            if busy() {
                return;
            }
            let project_id = project_id.clone();
            let key = key.clone();
            let allowed_hosts = hosts()
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();
            busy.set(true);
            error.set(None);
            spawn(async move {
                let mut saved =
                    set_proxy_hosts(org(), project_id.clone(), key.clone(), allowed_hosts).await;
                if saved.is_ok() && approval() != stored_approval {
                    saved = set_proxy_approval(org(), project_id, key, approval()).await;
                }
                match saved {
                    Ok(()) => {
                        show_toast("Secret settings saved", ToastLevel::Success);
                        on_changed.call(());
                    }
                    Err(e) => error.set(Some(e.to_string())),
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
                    Err(e) => error.set(Some(e.to_string())),
                }
                busy.set(false);
            });
        }
    };
    rsx! {
        section { id: "secret-settings", class: "card bg-base-200 border border-base-300 mb-6",
            div { class: "card-body gap-4",
                div { class: "flex flex-wrap justify-between items-center gap-3",
                    h2 { class: "card-title text-lg break-all", "Settings · {secret.key}" }
                    button { class: "btn btn-ghost btn-sm", disabled: busy(), onclick: move |_| on_close.call(()), "Close" }
                }
                form { onsubmit: save,
                    label { class: "form-control",
                        span { class: "label-text", "Allowed proxy hosts" }
                        input { id: "proxy-hosts", class: "input font-mono", placeholder: "api.stripe.com, api.example.com", value: "{hosts}", disabled: busy(), oninput: move |e| hosts.set(e.value()), }
                    }
                    p { class: "text-sm text-base-content/70 mt-2", "Hosts that enveil run --proxy may send this secret to. Separate hosts with commas." }
                    label { class: "label cursor-pointer justify-start gap-3 mt-3",
                        input { r#type: "checkbox", class: "checkbox checkbox-sm", checked: approval(), disabled: busy(), onchange: move |e| approval.set(e.checked()) }
                        span { class: "label-text", "Require approval for machine identities" }
                    }
                    p { class: "text-sm text-base-content/70 mt-1", "Each agent asks once per environment and host; a person approves it under Approvals." }
                    button { r#type: "submit", class: "btn btn-primary mt-3", disabled: busy(), "Save settings" }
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
                        Err(e) => show_toast(e.to_string(), ToastLevel::Error),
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
                        Err(e) => show_toast(e.to_string(), ToastLevel::Error),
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
    fn adding_a_secret_only_conflicts_with_the_same_key_and_environment() {
        let secrets = vec![SecretInfo {
            key: "DATABASE_URL".into(),
            note: None,
            set_in: vec!["dev".into()],
            proxy_hosts: vec![],
            proxy_approval: false,
            expires_at: None,
            links: vec![],
        }];
        assert!(secret_is_set(&secrets, "DATABASE_URL", "dev"));
        assert!(!secret_is_set(&secrets, "DATABASE_URL", "prod"));
        assert!(!secret_is_set(&secrets, "API_KEY", "dev"));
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
