//! Projects: the list, and one project's secrets across its environments.
//!
//! The detail view renders the full grid of keys × environments without
//! fetching a single value. Values arrive only when someone presses Reveal, so
//! opening the page does not read every credential in the project into the
//! browser — and does not fill the audit trail with reads nobody asked for.

use dioxus::prelude::*;

use crate::components::toast::{ToastLevel, show_toast};
use crate::routes::Route;
use crate::secrets::{
    EnvironmentInfo, ProjectInfo, SecretInfo, create_project, delete_secret, list_environments,
    list_projects, list_secrets, reveal_secret, set_proxy_hosts, set_secret,
};

#[component]
pub fn Projects() -> Element {
    let mut refresh = use_signal(|| 0u32);
    let projects = use_resource(move || async move {
        refresh();
        list_projects(None).await
    });

    let mut name = use_signal(String::new);
    let mut creating = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);

    let create = move |_| {
        let label = name.peek().trim().to_string();
        if label.is_empty() || creating() {
            return;
        }
        creating.set(true);
        error.set(None);
        spawn(async move {
            match create_project(None, label, None).await {
                Ok(project) => {
                    name.set(String::new());
                    refresh += 1;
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
            h1 { class: "text-3xl font-bold mb-2", {crate::i18n::tr("Projects")} }
            p { class: "text-base-content/70 mb-6",
                {crate::i18n::tr("Each project holds its own encryption key and a set of environments.")}
            }

            div { class: "flex gap-2 mb-6",
                input {
                    r#type: "text",
                    class: "input input-bordered flex-1",
                    placeholder: crate::i18n::tr("Project name (e.g. Acme API)"),
                    value: "{name}",
                    oninput: move |e| name.set(e.value()),
                }
                button {
                    class: "btn btn-primary",
                    disabled: creating(),
                    onclick: create,
                    if creating() { {crate::i18n::tr("Creating…")} } else { {crate::i18n::tr("Create")} }
                }
            }

            if let Some(message) = error() {
                div { class: "alert alert-error mb-4", span { "{message}" } }
            }

            match &*projects.read_unchecked() {
                Some(Ok(list)) if list.is_empty() => rsx! {
                    div { class: "text-base-content/60 py-8 text-center",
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
            class: "card bg-base-200 border border-base-300 hover:border-primary transition-colors",
            div { class: "card-body",
                h2 { class: "card-title text-lg", "{project.name}" }
                code { class: "text-xs text-base-content/60", "{project.slug}" }
                if let Some(description) = project.description.clone() {
                    p { class: "text-sm text-base-content/70 mt-2", "{description}" }
                }
            }
        }
    }
}

#[component]
pub fn ProjectDetail(slug: String) -> Element {
    let slug_for_lookup = slug.clone();
    let project = use_resource(move || {
        let slug = slug_for_lookup.clone();
        async move {
            let projects = list_projects(None).await?;
            projects
                .into_iter()
                .find(|p| p.slug == slug)
                .ok_or_else(|| ServerFnError::new("Project not found"))
        }
    });

    rsx! {
        div { class: "max-w-5xl",
            match &*project.read_unchecked() {
                Some(Ok(project)) => rsx! {
                    div { class: "mb-6",
                        Link { to: Route::Projects {}, class: "link link-hover text-sm",
                            {crate::i18n::tr("← Projects")}
                        }
                        h1 { class: "text-3xl font-bold mt-2", "{project.name}" }
                        code { class: "text-sm text-base-content/60", "{project.slug}" }
                    }
                    SecretGrid { project_id: project.id.clone(), project_slug: project.slug.clone() }
                },
                Some(Err(e)) => rsx! {
                    div { class: "alert alert-error", span { "{e}" } }
                },
                None => rsx! { div { class: "loading loading-spinner" } },
            }
        }
    }
}

#[component]
fn SecretGrid(project_id: String, project_slug: String) -> Element {
    let mut refresh = use_signal(|| 0u32);

    let environments = use_resource({
        let project_id = project_id.clone();
        move || {
            let project_id = project_id.clone();
            async move { list_environments(None, project_id).await }
        }
    });

    let secrets = use_resource({
        let project_id = project_id.clone();
        move || {
            let project_id = project_id.clone();
            async move {
                refresh();
                list_secrets(None, project_id).await
            }
        }
    });

    let mut new_key = use_signal(String::new);
    let mut new_value = use_signal(String::new);
    let mut new_environment = use_signal(String::new);
    let mut saving = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);

    let envs = environments
        .read_unchecked()
        .as_ref()
        .and_then(|r| r.as_ref().ok().cloned())
        .unwrap_or_default();

    // Default the environment picker to the first environment once they load.
    //
    // The resource is read *inside* the effect on purpose: that read is what
    // registers the dependency. Closing over a Vec computed outside would make
    // the effect run once, while the list is still empty, and leave the picker
    // — and so the write — with no environment selected.
    use_effect(move || {
        if let Some(Ok(list)) = &*environments.read()
            && new_environment.peek().is_empty()
            && let Some(first) = list.first()
        {
            new_environment.set(first.id.clone());
        }
    });

    let save = {
        let project_id = project_id.clone();
        move |_| {
            let key = new_key.peek().trim().to_string();
            let value = new_value.peek().clone();
            let environment = new_environment.peek().clone();
            if key.is_empty() || environment.is_empty() || saving() {
                return;
            }
            let project_id = project_id.clone();
            saving.set(true);
            error.set(None);
            spawn(async move {
                match set_secret(None, project_id, environment, key.clone(), value).await {
                    Ok(version) => {
                        new_key.set(String::new());
                        new_value.set(String::new());
                        refresh += 1;
                        show_toast(
                            format!("{key} saved as version {version}"),
                            ToastLevel::Success,
                        );
                    }
                    Err(e) => error.set(Some(e.to_string())),
                }
                saving.set(false);
            });
        }
    };

    rsx! {
        div { class: "card bg-base-200 border border-base-300 mb-6",
            div { class: "card-body",
                h2 { class: "card-title text-lg mb-1", {crate::i18n::tr("Add or replace a secret")} }
                p { class: "text-sm text-base-content/70 mb-4",
                    {crate::i18n::tr("Writing a value archives the one it replaces; nothing is overwritten in place.")}
                }
                div { class: "flex flex-col md:flex-row gap-2",
                    input {
                        r#type: "text",
                        class: "input input-bordered md:w-64 font-mono",
                        placeholder: "DATABASE_URL",
                        value: "{new_key}",
                        oninput: move |e| new_key.set(e.value()),
                    }
                    select {
                        class: "select select-bordered md:w-40",
                        value: "{new_environment}",
                        onchange: move |e| new_environment.set(e.value()),
                        for environment in envs.clone() {
                            option { value: "{environment.id}", "{environment.name}" }
                        }
                    }
                    input {
                        r#type: "password",
                        class: "input input-bordered flex-1 font-mono",
                        placeholder: crate::i18n::tr("Value"),
                        value: "{new_value}",
                        oninput: move |e| new_value.set(e.value()),
                    }
                    button {
                        class: "btn btn-primary",
                        disabled: saving(),
                        onclick: save,
                        if saving() { {crate::i18n::tr("Saving…")} } else { {crate::i18n::tr("Save")} }
                    }
                }
                if let Some(message) = error() {
                    div { class: "alert alert-error mt-4", span { "{message}" } }
                }
            }
        }

        match &*secrets.read_unchecked() {
            Some(Ok(list)) if list.is_empty() => rsx! {
                div { class: "text-base-content/60 py-8 text-center",
                    {crate::i18n::tr("No secrets in this project yet.")}
                }
            },
            Some(Ok(list)) => rsx! {
                div { class: "overflow-x-auto",
                    table { class: "table",
                        thead {
                            tr {
                                th { {crate::i18n::tr("Key")} }
                                for environment in envs.clone() {
                                    th { "{environment.name}" }
                                }
                                th {}
                            }
                        }
                        tbody {
                            for secret in list.clone() {
                                SecretRow {
                                    key: "{secret.key}",
                                    secret: secret.clone(),
                                    environments: envs.clone(),
                                    project_id: project_id.clone(),
                                    project_slug: project_slug.clone(),
                                    on_changed: move |_| refresh += 1,
                                }
                            }
                        }
                    }
                }
            },
            Some(Err(e)) => rsx! { div { class: "alert alert-error", span { "{e}" } } },
            None => rsx! { div { class: "loading loading-spinner" } },
        }
    }
}

#[component]
fn SecretRow(
    secret: SecretInfo,
    environments: Vec<EnvironmentInfo>,
    project_id: String,
    project_slug: String,
    on_changed: EventHandler<()>,
) -> Element {
    // Revealed values are held per row and dropped when the row re-renders, so
    // a plaintext secret does not linger on screen after a refresh.
    let revealed = use_signal(|| None::<(String, String)>);
    // The comma-separated draft while the proxy hosts are being edited.
    let mut hosts_draft = use_signal(|| None::<String>);

    let save_hosts = {
        let project_id = project_id.clone();
        let key = secret.key.clone();
        move |_| {
            let Some(draft) = hosts_draft.peek().clone() else {
                return;
            };
            let hosts: Vec<String> = draft
                .split(',')
                .map(|h| h.trim().to_string())
                .filter(|h| !h.is_empty())
                .collect();
            let project_id = project_id.clone();
            let key = key.clone();
            spawn(async move {
                match set_proxy_hosts(None, project_id, key.clone(), hosts).await {
                    Ok(()) => {
                        hosts_draft.set(None);
                        show_toast(format!("{key} proxy hosts saved"), ToastLevel::Success);
                        on_changed.call(());
                    }
                    Err(e) => show_toast(e.to_string(), ToastLevel::Error),
                }
            });
        }
    };

    let remove = {
        let project_id = project_id.clone();
        let key = secret.key.clone();
        move |_| {
            let project_id = project_id.clone();
            let key = key.clone();
            spawn(async move {
                match delete_secret(None, project_id, key.clone()).await {
                    Ok(()) => {
                        show_toast(format!("{key} deleted"), ToastLevel::Success);
                        on_changed.call(());
                    }
                    Err(e) => show_toast(e.to_string(), ToastLevel::Error),
                }
            });
        }
    };

    rsx! {
        tr {
            td {
                code { class: "font-mono text-sm", "{secret.key}" }
                if let Some(note) = secret.note.clone() {
                    div { class: "text-xs text-base-content/60", "{note}" }
                }
                if let Some(draft) = hosts_draft() {
                    div { class: "flex gap-1 mt-1",
                        input {
                            r#type: "text",
                            class: "input input-bordered input-xs font-mono w-56",
                            placeholder: "api.stripe.com, api.example.com",
                            value: "{draft}",
                            oninput: move |e| hosts_draft.set(Some(e.value())),
                        }
                        button { class: "btn btn-primary btn-xs", onclick: save_hosts,
                            {crate::i18n::tr("Save")}
                        }
                        button {
                            class: "btn btn-ghost btn-xs",
                            onclick: move |_| hosts_draft.set(None),
                            {crate::i18n::tr("Cancel")}
                        }
                    }
                } else {
                    div { class: "flex flex-wrap items-center gap-1 mt-1",
                        for host in secret.proxy_hosts.clone() {
                            span { class: "badge badge-ghost badge-sm font-mono", "{host}" }
                        }
                        button {
                            class: "btn btn-ghost btn-xs",
                            title: crate::i18n::tr("Hosts enveil run --proxy may send this secret to"),
                            onclick: {
                                let joined = secret.proxy_hosts.join(", ");
                                move |_| hosts_draft.set(Some(joined.clone()))
                            },
                            if secret.proxy_hosts.is_empty() {
                                {crate::i18n::tr("Proxy hosts")}
                            } else {
                                {crate::i18n::tr("Edit")}
                            }
                        }
                    }
                }
            }
            for environment in environments.clone() {
                td {
                    if secret.set_in.contains(&environment.id) {
                        if revealed().is_some_and(|(shown, _)| shown == environment.id) {
                            code { class: "font-mono text-xs break-all",
                                {revealed().map(|(_, value)| value).unwrap_or_default()}
                            }
                        } else {
                            RevealButton {
                                project_id: project_id.clone(),
                                secret_key: secret.key.clone(),
                                environment_id: environment.id.clone(),
                                revealed,
                            }
                        }
                    } else {
                        span { class: "text-base-content/30", "—" }
                    }
                }
            }
            td {
                Link {
                    to: Route::SecretDetail {
                        slug: project_slug.clone(),
                        secret: secret.key.clone(),
                    },
                    class: "btn btn-ghost btn-xs",
                    {crate::i18n::tr("History")}
                }
                button { class: "btn btn-ghost btn-xs text-error", onclick: remove,
                    {crate::i18n::tr("Delete")}
                }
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
    rsx! {
        button {
            class: "btn btn-ghost btn-xs",
            onclick: move |_| {
                let project_id = project_id.clone();
                let secret_key = secret_key.clone();
                let environment_id = environment_id.clone();
                let mut revealed = revealed;
                spawn(async move {
                    match reveal_secret(None, project_id, environment_id.clone(), secret_key).await {
                        Ok(value) => revealed.set(Some((environment_id, value))),
                        Err(e) => show_toast(e.to_string(), ToastLevel::Error),
                    }
                });
            },
            {crate::i18n::tr("Reveal")}
        }
    }
}
