//! One secret's history in one environment: what changed, when, by whom — and
//! rollback.
//!
//! Split from the project grid because the questions differ. The grid answers
//! "what is set where"; this answers "what did this used to be, and can I put
//! it back". Both avoid fetching values until someone asks for one.

use dioxus::prelude::*;
use dioxus_free_icons::{Icon, icons::ld_icons::LdEye};

use crate::orgs::SelectedOrg;

use crate::components::confirm_action::ConfirmAction;
use crate::components::toast::{ToastLevel, show_toast};
use crate::components::workspace::RevealedValue;
use crate::routes::Route;
use crate::secrets::{
    EnvironmentInfo, VersionInfo, list_environments, list_projects, list_secrets, list_versions,
    reveal_version, rollback_secret,
};

#[component]
pub fn SecretDetail(slug: String, secret: String) -> Element {
    let org = use_context::<SelectedOrg>().0;
    let lookup = slug.clone();
    let project = use_resource(move || {
        let slug = lookup.clone();
        async move {
            list_projects(org())
                .await?
                .into_iter()
                .find(|p| p.slug == slug)
                .ok_or_else(|| ServerFnError::new("Project not found"))
        }
    });

    rsx! {
        div { class: "max-w-4xl",
            match &*project.read_unchecked() {
                Some(Ok(project)) => rsx! {
                    div { class: "mb-6",
                        Link {
                            to: Route::ProjectDetail { slug: project.slug.clone() },
                            class: "link link-hover text-sm",
                            {crate::i18n::tr("← ")}
                            "{project.name}"
                        }
                        h1 { class: "text-3xl font-bold mt-2 font-mono break-all", "{secret}" }
                        p { class: "text-base-content/70 mt-1",
                            {crate::i18n::tr("Every value this secret has held, newest first.")}
                        }
                    }
                    History {
                        project_id: project.id.clone(),
                        project_slug: project.slug.clone(),
                        secret_key: secret.clone(),
                    }
                },
                Some(Err(e)) => rsx! { div { class: "alert alert-error", span { {crate::models::error::error_text(e)} } } },
                None => rsx! { div { class: "loading loading-spinner" } },
            }
        }
    }
}

#[component]
fn History(project_id: String, project_slug: String, secret_key: String) -> Element {
    let org = use_context::<SelectedOrg>().0;
    let mut environment_id = use_signal(String::new);

    let environments = use_resource({
        let project_id = project_id.clone();
        move || {
            let project_id = project_id.clone();
            async move { list_environments(org(), project_id).await }
        }
    });

    let secrets = use_resource({
        let project_id = project_id.clone();
        move || {
            let project_id = project_id.clone();
            async move { list_secrets(org(), project_id).await }
        }
    });

    // Open on an environment that has the key, so a production-only secret
    // does not start out looking empty.
    use_effect({
        let secret_key = secret_key.clone();
        move || {
            if let Some(Ok(list)) = &*environments.read()
                && let Some(secrets) = &*secrets.read()
                && environment_id.peek().is_empty()
            {
                let secret = secrets
                    .iter()
                    .flatten()
                    .find(|secret| secret.key == secret_key);
                // A link has no history of its own, so a local value comes first.
                let local = list
                    .iter()
                    .find(|e| secret.is_some_and(|s| s.set_in.contains(&e.id)));
                let linked = list
                    .iter()
                    .find(|e| secret.is_some_and(|s| s.policy_in(&e.id).is_some()));
                if let Some(environment) = local.or(linked).or(list.first()) {
                    environment_id.set(environment.id.clone());
                }
            }
        }
    });

    let env_list: Vec<EnvironmentInfo> = environments
        .read_unchecked()
        .as_ref()
        .and_then(|r| r.as_ref().ok().cloned())
        .unwrap_or_default();
    let locked = env_list
        .iter()
        .any(|e| e.id == environment_id() && e.locked());

    rsx! {
        div { class: "flex flex-wrap items-end gap-3 mb-4",
            label { class: "form-control",
                span { class: "label-text", "Environment" }
                select {
                    class: "select select-bordered select-sm",
                    value: "{environment_id}",
                    onchange: move |e| environment_id.set(e.value()),
                    for environment in env_list.clone() {
                        option { value: "{environment.id}", "{environment.name}" }
                    }
                }
            }
            Link {
                to: Route::Audit { secret_key: secret_key.clone(), project: project_slug.clone() },
                class: "btn btn-ghost btn-sm ml-auto",
                {crate::i18n::tr("View access log")}
            }
        }
        if locked {
            p { class: "text-sm text-base-content/70 mb-4",
                {crate::i18n::tr("This environment is protected: an admin is needed to read or restore its values.")}
            }
        }

        if !environment_id().is_empty() {
            VersionList { key: "{environment_id}", project_id, environment_id: environment_id(), secret_key, locked }
        }
    }
}

#[component]
pub(super) fn VersionList(
    project_id: String,
    environment_id: String,
    secret_key: String,
    locked: bool,
) -> Element {
    let org = use_context::<SelectedOrg>().0;
    let mut refresh = use_signal(|| 0u32);
    let versions = use_resource({
        let project_id = project_id.clone();
        let secret_key = secret_key.clone();
        let environment_id = environment_id.clone();
        move || {
            refresh();
            list_versions(
                org(),
                project_id.clone(),
                environment_id.clone(),
                secret_key.clone(),
            )
        }
    });
    rsx! {
        match &*versions.read_unchecked() {
            Some(Ok(list)) if list.is_empty() => rsx! {
                div { class: "text-base-content/60 py-8 text-center",
                    {crate::i18n::tr("This secret has no value in that environment.")}
                }
            },
            Some(Ok(list)) => rsx! {
                div { class: "overflow-x-auto",
                    table { class: "table record-table",
                        thead {
                            tr {
                                th { {crate::i18n::tr("Version")} }
                                th { {crate::i18n::tr("Written")} }
                                th { {crate::i18n::tr("By")} }
                                th { {crate::i18n::tr("Value")} }
                                th {}
                            }
                        }
                        tbody {
                            for entry in list.clone() {
                                VersionRow {
                                    key: "{entry.version}-{refresh()}",
                                    entry: entry.clone(),
                                    project_id: project_id.clone(),
                                    environment_id: environment_id.clone(),
                                    secret_key: secret_key.clone(),
                                    locked,
                                    on_changed: move |_| refresh += 1,
                                }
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

#[component]
fn VersionRow(
    entry: VersionInfo,
    project_id: String,
    environment_id: String,
    secret_key: String,
    locked: bool,
    on_changed: EventHandler<()>,
) -> Element {
    let org = use_context::<SelectedOrg>().0;
    let mut revealed = use_signal(|| None::<String>);
    let mut busy = use_signal(|| false);

    let reveal = {
        let project_id = project_id.clone();
        let environment_id = environment_id.clone();
        let secret_key = secret_key.clone();
        let version = entry.version;
        move |_| {
            if busy() {
                return;
            }
            busy.set(true);
            let project_id = project_id.clone();
            let environment_id = environment_id.clone();
            let secret_key = secret_key.clone();
            spawn(async move {
                match reveal_version(org(), project_id, environment_id, secret_key, version).await {
                    Ok(value) => revealed.set(Some(value)),
                    Err(e) => show_toast(crate::models::error::error_text(&e), ToastLevel::Error),
                }
                busy.set(false);
            });
        }
    };

    let restore = {
        let project_id = project_id.clone();
        let environment_id = environment_id.clone();
        let secret_key = secret_key.clone();
        let version = entry.version;
        move |_| {
            if busy() {
                return;
            }
            let project_id = project_id.clone();
            let environment_id = environment_id.clone();
            let secret_key = secret_key.clone();
            busy.set(true);
            spawn(async move {
                match rollback_secret(org(), project_id, environment_id, secret_key, version).await
                {
                    Ok(restored) => {
                        show_toast(
                            format!("Restored v{version} as v{restored}"),
                            ToastLevel::Success,
                        );
                        on_changed.call(());
                    }
                    Err(e) => show_toast(crate::models::error::error_text(&e), ToastLevel::Error),
                }
                busy.set(false);
            });
        }
    };

    rsx! {
        tr {
            td { "data-label": "Version",
                span { class: "font-mono", "v{entry.version}" }
                if entry.is_current {
                    span { class: "badge badge-primary badge-sm ml-2", {crate::i18n::tr("current")} }
                }
            }
            td { "data-label": "Written", class: "text-xs", {crate::i18n::date(&entry.created_at)} }
            td { "data-label": "By",
                if entry.actor_kind == "machine" {
                    span { class: "badge badge-secondary badge-sm", {crate::i18n::tr("agent")} }
                } else {
                    span { class: "badge badge-ghost badge-sm", {crate::i18n::tr("person")} }
                }
            }
            td { "data-label": "Value",
                match revealed() {
                    None if locked => rsx! {
                        span { class: "font-mono text-sm text-base-content/60", "aria-hidden": "true", "••••••" }
                    },
                    Some(value) => rsx! {
                        RevealedValue { value, label: "Hide version {entry.version}", on_hide: move |_| revealed.set(None) }
                    },
                    None => rsx! {
                        button { class: "btn btn-ghost btn-xs btn-square", title: crate::i18n::tr("Reveal"), aria_label: "Reveal version {entry.version}", disabled: busy(), onclick: reveal,
                            Icon { icon: LdEye, width: 14, height: 14 }
                        }
                    },
                }
            }
            td {
                // Restoring does not reveal: recovering from a bad rotation
                // should not require being shown the credential.
                if !entry.is_current && !locked {
                    ConfirmAction {
                        label: "Restore", disabled: busy(), on_confirm: restore,
                        consequence: format!("Make version {} the current value in this environment?", entry.version),
                    }
                }
            }
        }
    }
}
