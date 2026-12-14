//! Machine identities: mint, review and revoke the credentials agents use.
//!
//! The form makes the scope an explicit choice rather than a default, because
//! the whole value of an identity over a personal key is that its reach is
//! narrower than its author's.

use dioxus::prelude::*;

use crate::orgs::SelectedOrg;

use crate::components::confirm_action::ConfirmAction;
use crate::components::toast::{ToastLevel, show_toast};
use crate::components::workspace::{CommandBlock, WorkspacePanel};
use crate::routes::Route;
use crate::secrets::{
    EnvironmentInfo, IdentityInfo, NewPolicy, PolicyInfo, ProjectInfo, ScopeInput, create_identity,
    create_policy, delete_policy, list_environments, list_identities, list_policies, list_projects,
    revoke_identity,
};
use crate::secrets::{SecretInfo, list_secrets};
use enveil_core::identity::{DEFAULT_MAX_READS_PER_HOUR, DEFAULT_MAX_READS_PER_MINUTE};

/// TTL choices. "Never" is last and not the default: an agent credential that
/// outlives the task it was minted for is the one that turns up in a leak.
const TTL_CHOICES: [(&str, Option<f64>); 5] = [
    ("1 hour", Some(3_600.0)),
    ("1 day", Some(86_400.0)),
    ("30 days", Some(2_592_000.0)),
    ("90 days", Some(7_776_000.0)),
    ("Never", None),
];

#[component]
pub fn Identities() -> Element {
    let org = use_context::<SelectedOrg>().0;
    let mut refresh = use_signal(|| 0u32);
    let mut creating = use_signal(|| false);
    let identities = use_resource(move || async move {
        refresh();
        list_identities(org()).await
    });
    let projects = use_resource(move || async move { list_projects(org()).await });

    let project_list = projects
        .read_unchecked()
        .as_ref()
        .and_then(|r| r.as_ref().ok().cloned())
        .unwrap_or_default();

    rsx! {
        div { class: "max-w-4xl",
            div { class: "flex flex-wrap items-center justify-between gap-4 mb-2",
                h1 { class: "text-3xl font-bold", "Machine identities" }
                if !creating() && !project_list.is_empty() {
                    button { class: "btn btn-primary", onclick: move |_| creating.set(true), "New identity" }
                }
            }
            p { class: "text-base-content/70 mb-6",
                {crate::i18n::tr("Give agents and automation access to specific projects and environments.")}
            }

            match &*projects.read_unchecked() {
                Some(Ok(list)) if list.is_empty() => rsx! {
                    div { class: "card bg-base-200 border border-base-300 mb-6",
                        div { class: "card-body items-start",
                            h2 { class: "card-title text-lg", "Create a project first" }
                            p { class: "text-base-content/70 mb-3", "An identity needs a project to access." }
                            Link { to: Route::Projects {}, class: "btn btn-primary", "Go to projects" }
                        }
                    }
                },
                Some(Ok(list)) => rsx! {
                    if creating() {
                        MintForm { projects: list.clone(), on_created: move |_| refresh += 1, on_close: move |_| creating.set(false) }
                    }
                },
                Some(Err(e)) => rsx! { div { role: "alert", class: "alert alert-error mb-6", "Could not load projects: {e}" } },
                None => rsx! { p { role: "status", class: "py-6 text-base-content/70", "Loading projects…" } },
            }

            h2 { class: "text-lg font-semibold mb-3", "Your identities" }

            match &*identities.read_unchecked() {
                Some(Ok(list)) if list.is_empty() => rsx! {
                    if !creating() && !project_list.is_empty() {
                        div { class: "py-8",
                            p { class: "font-medium mb-2", "No identities yet" }
                            p { class: "text-sm text-base-content/70", "Create an identity when an agent or CI job needs access to your secrets." }
                        }
                    }
                },
                Some(Ok(list)) => rsx! {
                    div { class: "overflow-x-auto",
                        table { class: "table record-table",
                            thead {
                                tr {
                                    th { {crate::i18n::tr("Name")} }
                                    th { {crate::i18n::tr("Token")} }
                                    th { {crate::i18n::tr("Scopes")} }
                                    th { {crate::i18n::tr("Budget")} }
                                    th { {crate::i18n::tr("Last used")} }
                                    th { {crate::i18n::tr("Expires")} }
                                    th {}
                                }
                            }
                            tbody {
                                for identity in list.clone() {
                                    IdentityRow {
                                        key: "{identity.id}",
                                        identity: identity.clone(),
                                        projects: project_list.clone(),
                                        on_revoked: move |_| refresh += 1,
                                    }
                                }
                            }
                        }
                    }
                },
                Some(Err(e)) => rsx! { div { class: "alert alert-error", span { "{e}" } } },
                None => rsx! { div { class: "loading loading-spinner" } },
            }

            if !project_list.is_empty() {
                details { class: "mt-8 border-t border-base-300 pt-4",
                    summary { class: "cursor-pointer font-medium py-2", "CI federation" }
                    TrustPolicies { projects: project_list }
                }
            }
        }
    }
}

/// Federated trust: let a CI workflow prove who it is instead of holding a
/// stored token.
#[component]
fn TrustPolicies(projects: Vec<ProjectInfo>) -> Element {
    let org = use_context::<SelectedOrg>().0;
    let mut refresh = use_signal(|| 0u32);
    let policies = use_resource(move || async move {
        refresh();
        list_policies(org()).await
    });
    // The exchange names its organization, so the workflow needs this slug.
    let orgs = use_resource(crate::orgs::list_orgs);
    let slug = match (orgs(), org()) {
        (Some(Ok(list)), selected) => list
            .into_iter()
            .find(|o| selected.as_ref().map_or(o.personal, |id| &o.id == id))
            .map(|o| o.slug),
        _ => None,
    };

    let mut name = use_signal(String::new);
    let mut issuer = use_signal(|| "https://token.actions.githubusercontent.com".to_string());
    let mut subject = use_signal(String::new);
    let mut audience = use_signal(String::new);
    let mut project_id = use_signal(String::new);
    let mut environment_id = use_signal(String::new);
    let mut capability = use_signal(|| "proxy".to_string());
    let mut creating = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);

    let first_project = use_memo(use_reactive!(|projects| projects
        .first()
        .map(|p: &ProjectInfo| p.id.clone())));
    use_effect(move || {
        if project_id.peek().is_empty()
            && let Some(first) = first_project()
        {
            project_id.set(first);
        }
    });

    let environments = use_resource(move || async move {
        let id = project_id();
        if id.is_empty() {
            return Ok(Vec::<EnvironmentInfo>::new());
        }
        list_environments(org(), id).await
    });
    let environments_ready = matches!(&*environments.read_unchecked(), Some(Ok(_)));
    let env_list = environments
        .read_unchecked()
        .as_ref()
        .and_then(|r| r.as_ref().ok().cloned())
        .unwrap_or_default();

    let create = move |event: FormEvent| {
        event.prevent_default();
        let label = name.peek().trim().to_string();
        let subject_pattern = subject.peek().trim().to_string();
        let aud = audience.peek().trim().to_string();
        let project = project_id.peek().clone();
        let environment = environment_id.peek().clone();
        if environment.is_empty()
            || label.is_empty()
            || subject_pattern.is_empty()
            || aud.is_empty()
            || project.is_empty()
        {
            return;
        }
        if creating() {
            return;
        }
        creating.set(true);
        error.set(None);
        spawn(async move {
            let scope = ScopeInput {
                project_id: project,
                environment_id: (environment != "*").then_some(environment),
                environment: None,
                capability: capability.peek().clone(),
            };
            match create_policy(
                org(),
                NewPolicy {
                    name: label,
                    issuer: issuer.peek().trim().to_string(),
                    subject: subject_pattern,
                    audience: aud,
                    scopes: vec![scope],
                    ttl_seconds: None,
                },
            )
            .await
            {
                Ok(_) => {
                    name.set(String::new());
                    subject.set(String::new());
                    refresh += 1;
                    show_toast("Trust policy created", ToastLevel::Success);
                }
                Err(e) => error.set(Some(e.to_string())),
            }
            creating.set(false);
        });
    };

    rsx! {
        div { class: "mt-4",
            h2 { class: "text-2xl font-bold mb-2", {crate::i18n::tr("Federated trust")} }
            p { class: "text-base-content/70 mb-6",
                {crate::i18n::tr("Let CI workflows request short-lived credentials without storing a token. In GitHub Actions, set permissions: id-token: write.")}
                if let Some(slug) = slug {
                    " "
                    {crate::i18n::tr("Also set ENVEIL_ORG: {slug} in the workflow's env.").replace("{slug}", &slug)}
                }
            }

            form { class: "card bg-base-200 border border-base-300 mb-6", onsubmit: create,
                div { class: "card-body",
                    div { class: "grid grid-cols-1 md:grid-cols-2 gap-4",
                        label { class: "form-control",
                            span { class: "label-text mb-1", {crate::i18n::tr("Name")} }
                            input {
                                r#type: "text",
                                required: true,
                                class: "input input-bordered",
                                placeholder: crate::i18n::tr("e.g. acme/api main branch"),
                                value: "{name}",
                                oninput: move |e| name.set(e.value()),
                            }
                        }
                        label { class: "form-control",
                            span { class: "label-text mb-1", {crate::i18n::tr("Issuer")} }
                            input {
                                r#type: "text",
                                required: true,
                                class: "input input-bordered font-mono text-xs",
                                value: "{issuer}",
                                oninput: move |e| issuer.set(e.value()),
                            }
                        }
                        label { class: "form-control",
                            span { class: "label-text mb-1", {crate::i18n::tr("Subject")} }
                            input {
                                r#type: "text",
                                required: true,
                                class: "input input-bordered font-mono text-xs",
                                placeholder: "repo:acme/api:ref:refs/heads/main",
                                value: "{subject}",
                                oninput: move |e| subject.set(e.value()),
                            }
                        }
                        label { class: "form-control",
                            span { class: "label-text mb-1", {crate::i18n::tr("Audience")} }
                            input {
                                r#type: "text",
                                required: true,
                                class: "input input-bordered font-mono text-xs",
                                placeholder: "https://enveil.example",
                                value: "{audience}",
                                oninput: move |e| audience.set(e.value()),
                            }
                        }
                        label { class: "form-control",
                            span { class: "label-text mb-1", {crate::i18n::tr("Project")} }
                            select {
                                class: "select select-bordered",
                                value: "{project_id}",
                                onchange: move |e| {
                                    project_id.set(e.value());
                                    environment_id.set(String::new());
                                },
                                for project in projects.clone() {
                                    option { value: "{project.id}", "{project.name}" }
                                }
                            }
                        }
                        label { class: "form-control",
                            span { class: "label-text mb-1", {crate::i18n::tr("Environment")} }
                            select {
                                class: "select select-bordered",
                                value: "{environment_id}",
                                disabled: !environments_ready,
                                onchange: move |e| environment_id.set(e.value()),
                                option { value: "", disabled: true, if environments_ready { "Choose an environment" } else { "Loading environments…" } }
                                for environment in env_list.clone() {
                                    option { value: "{environment.id}", "{environment.name}" }
                                }
                                option { value: "*", "All environments (including future ones)" }
                            }
                        }
                        label { class: "form-control",
                            span { class: "label-text mb-1", {crate::i18n::tr("Capability")} }
                            select {
                                class: "select select-bordered",
                                value: "{capability}",
                                onchange: move |e| capability.set(e.value()),
                                option { value: "proxy", "Proxy only" }
                                option { value: "read", {crate::i18n::tr("Read")} }
                                option { value: "write", {crate::i18n::tr("Read and write")} }
                            }
                        }
                    }

                    div { class: "flex justify-end mt-3",
                        button {
                            class: "btn btn-primary",
                            disabled: creating() || !environments_ready || environment_id().is_empty(),
                            r#type: "submit",
                            if creating() { {crate::i18n::tr("Creating…")} } else { {crate::i18n::tr("Add policy")} }
                        }
                    }

                    p { class: "text-xs text-base-content/60 mt-2",
                        {crate::i18n::tr("A subject may end in `:*` to cover every branch of one repository, or every service account of one Kubernetes namespace. It may not end in a bare `*` — `repo:acme/api*` would also match repo:acme/api-staging — and the wildcard must follow an owner: `repo:*` or `system:serviceaccount:*` would admit every repository or namespace.")}
                    }
                    p { class: "text-xs text-base-content/60",
                        {crate::i18n::tr("All environments includes current and future environments in this project. Choose one to keep, say, a production sync away from dev.")}
                    }
                    if let Some(Err(e)) = &*environments.read_unchecked() {
                        p { role: "alert", class: "text-error", "Could not load environments: {e}" }
                    }

                    if let Some(message) = error() {
                        div { role: "alert", class: "alert alert-error mt-4", span { "{message}" } }
                    }
                }
            }

            match &*policies.read_unchecked() {
                Some(Ok(list)) if list.is_empty() => rsx! {
                    div { class: "text-base-content/60 py-6 text-center",
                        {crate::i18n::tr("No trust policies yet.")}
                    }
                },
                Some(Ok(list)) => rsx! {
                    div { class: "overflow-x-auto",
                        table { class: "table record-table",
                            thead {
                                tr {
                                    th { {crate::i18n::tr("Name")} }
                                    th { {crate::i18n::tr("Subject")} }
                                    th { {crate::i18n::tr("Access")} }
                                    th { {crate::i18n::tr("Lifetime")} }
                                    th { {crate::i18n::tr("Last used")} }
                                    th {}
                                }
                            }
                            tbody {
                                for policy in list.clone() {
                                    PolicyRow {
                                        key: "{policy.id}",
                                        policy: policy.clone(),
                                        projects: projects.clone(),
                                        on_deleted: move |_| refresh += 1,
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
}

#[component]
fn PolicyRow(
    policy: PolicyInfo,
    projects: Vec<ProjectInfo>,
    on_deleted: EventHandler<()>,
) -> Element {
    let org = use_context::<SelectedOrg>().0;
    let mut busy = use_signal(|| false);
    let remove = {
        let id = policy.id.clone();
        let name = policy.name.clone();
        move |_| {
            if busy() {
                return;
            }
            let id = id.clone();
            let name = name.clone();
            busy.set(true);
            spawn(async move {
                match delete_policy(org(), id).await {
                    Ok(()) => {
                        show_toast(
                            format!("{name} removed; anything it issued is revoked"),
                            ToastLevel::Success,
                        );
                        on_deleted.call(());
                    }
                    Err(e) => show_toast(e.to_string(), ToastLevel::Error),
                }
                busy.set(false);
            });
        }
    };

    rsx! {
        tr {
            td {
                span { class: "font-medium", "{policy.name}" }
                div { class: "text-xs text-base-content/50 font-mono", "{policy.issuer}" }
            }
            td { "data-label": "Subject",
                code { class: "font-mono text-xs", "{policy.subject}" }
                if let Some(reason) = policy.refused.clone() {
                    // Stored before a rule tightened: say so, rather than let a
                    // CI job stop with nothing on this page to explain it.
                    div { role: "alert", class: "text-xs text-error mt-1",
                        span { class: "badge badge-error badge-sm mr-1", {crate::i18n::tr("matches nothing")} }
                        "{reason} Remove it and add a narrower one."
                    }
                }
            }
            td { "data-label": "Access", class: "text-xs", {describe_scopes(&policy.scopes, &projects)} }
            td { "data-label": "Lifetime", class: "text-xs", "{policy.ttl_seconds}s" }
            td { "data-label": "Last used", class: "text-xs",
                match policy.last_used_at.clone() {
                    Some(at) => rsx! { {crate::i18n::date(&at)} },
                    None => rsx! { span { class: "text-base-content/50", {crate::i18n::tr("never")} } },
                }
            }
            td {
                ConfirmAction {
                    label: "Remove", disabled: busy(), on_confirm: remove,
                    consequence: format!("Remove {}? All identities issued by this policy will lose access.", policy.name),
                }
            }
        }
    }
}

fn access_preview(env: &EnvironmentInfo, secrets: &[SecretInfo], proxy: bool) -> Element {
    let (available, omitted): (Vec<_>, Vec<_>) = secrets.iter().partition(|s| {
        s.policy_in(&env.id)
            .is_some_and(|(hosts, _)| !proxy || !hosts.is_empty())
    });
    rsx! {
        section { class: "border-t border-base-300 pt-4 text-sm", aria_live: "polite",
            h3 { class: "font-semibold mb-2", "{env.name} · {available.len()} " if available.len() == 1 { "key" } else { "keys" }
                if env.protected { span { class: "text-warning", " · Protected" } }
            }
            if proxy && available.is_empty() {
                p { class: "text-warning", "No keys have allowed hosts here. Configure a host in key settings before running the agent." }
            }
            for secret in available {
                div { class: "flex flex-wrap justify-between gap-2 py-2",
                    code { class: "break-all", "{secret.key}" }
                    if proxy && let Some((hosts, approval)) = secret.policy_in(&env.id) {
                        span { class: "text-base-content/70 break-all",
                            {hosts.join(", ")}
                            if approval { span { class: "text-warning", " · Approval required" } }
                        }
                    }
                }
            }
            if !omitted.is_empty() {
                details { class: "mt-2 text-base-content/70",
                    summary { class: "cursor-pointer", "Unavailable · {omitted.len()}" }
                    for secret in omitted {
                        p { class: "break-all", code { "{secret.key}" }
                            if secret.policy_in(&env.id).is_none() { " · Missing" } else { " · No allowed hosts" }
                        }
                    }
                }
            }
            p { class: "text-base-content/70 mt-2", "Access also applies to future keys in this environment." }
        }
    }
}

#[component]
pub(super) fn MintForm(
    projects: Vec<ProjectInfo>,
    initial_environment: Option<String>,
    on_created: EventHandler<()>,
    on_close: EventHandler<()>,
) -> Element {
    let org = use_context::<SelectedOrg>().0;
    let mut name = use_signal(String::new);
    let mut project_id = use_signal(|| projects[0].id.clone());
    let mut environment_id = use_signal(|| initial_environment.unwrap_or_default());
    let mut capability = use_signal(|| "proxy".to_string());
    let mut ttl_label = use_signal(|| "30 days".to_string());
    let mut reads_per_minute = use_signal(String::new);
    let mut reads_per_hour = use_signal(String::new);
    let mut minting = use_signal(|| false);
    let mut minted = use_signal(|| None::<String>);
    let mut token_copy = use_signal(|| "Copy token");
    let mut error = use_signal(|| None::<String>);

    let metadata = use_resource(move || async move {
        let id = project_id();
        let envs = list_environments(org(), id.clone()).await?;
        let secrets = list_secrets(org(), id.clone()).await?;
        Ok::<_, ServerFnError>((id, envs, secrets))
    });
    let data = metadata.read();
    let loaded = data
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .filter(|(id, _, _)| *id == project_id());
    let env_list = loaded
        .map(|(_, envs, _)| envs.as_slice())
        .unwrap_or_default();
    let selected = env_list.iter().find(|e| e.id == environment_id());
    let ready = loaded.is_some() && (selected.is_some() || environment_id() == "*");
    let slug = projects
        .iter()
        .find(|p| p.id == project_id())
        .map(|p| p.slug.as_str())
        .unwrap_or_default();

    let mint = move |event: FormEvent| {
        event.prevent_default();
        let label = name.peek().trim().to_string();
        let project = project_id.peek().clone();
        if !ready || minting() || minted().is_some() {
            return;
        }
        if label.is_empty() || project.is_empty() {
            error.set(Some("Enter a name and choose a project.".into()));
            return;
        }
        let environment = environment_id.peek().clone();
        let capability = capability.peek().clone();
        let ttl = TTL_CHOICES
            .iter()
            .find(|(label, _)| *label == ttl_label.peek().as_str())
            .and_then(|(_, seconds)| *seconds);
        let (per_minute, per_hour) = match (
            parse_read_limit(&reads_per_minute.peek()),
            parse_read_limit(&reads_per_hour.peek()),
        ) {
            (Ok(minute), Ok(hour)) => (minute, hour),
            _ => {
                error.set(Some("Enter a positive whole number for each read limit, or leave it blank to use the default.".into()));
                return;
            }
        };

        minting.set(true);
        error.set(None);
        spawn(async move {
            let scope = ScopeInput {
                project_id: project,
                environment_id: (environment != "*").then_some(environment),
                environment: None,
                capability,
            };
            match create_identity(org(), label, vec![scope], ttl, per_minute, per_hour).await {
                Ok(created) => {
                    minted.set(Some(created.token));
                    on_created.call(());
                    show_toast("Identity created — copy the token now", ToastLevel::Success);
                }
                Err(e) => error.set(Some(e.to_string())),
            }
            minting.set(false);
        });
    };

    rsx! {
        WorkspacePanel {
            title: if minted().is_some() { "Save agent token" } else { "Give agent access" },
            on_close, busy: minting() || minted().is_some(),
            if minted().is_none() {
                form { class: "flex flex-col gap-4", onsubmit: mint,
                    fieldset { class: "grid grid-cols-1 md:grid-cols-2 gap-4", disabled: minting(),
                        legend { class: "font-semibold text-sm mb-3", "Identity details" }
                        label { class: "form-control",
                            span { class: "label-text", "Name" }
                            input {
                                r#type: "text", required: true, autofocus: true, maxlength: 64,
                                class: "input input-bordered", placeholder: "e.g. claude-code",
                                value: "{name}", oninput: move |e| name.set(e.value()),
                            }
                        }
                        label { class: "form-control",
                            span { class: "label-text", "Expires after" }
                            select {
                                class: "select select-bordered", value: "{ttl_label}",
                                onchange: move |e| ttl_label.set(e.value()),
                                for (label, _) in TTL_CHOICES {
                                    option { value: "{label}", {crate::i18n::tr(label)} }
                                }
                            }
                        }
                    }

                    fieldset { class: "grid grid-cols-1 md:grid-cols-2 gap-4", disabled: minting(),
                        legend { class: "font-semibold text-sm mb-3", "Access" }
                        label { class: "form-control",
                            span { class: "label-text", "Project" }
                            select {
                                class: "select select-bordered", required: true, value: "{project_id}",
                                onchange: move |e| {
                                    project_id.set(e.value());
                                    environment_id.set(String::new());
                                },
                                for project in projects.clone() {
                                    option { value: "{project.id}", "{project.name}" }
                                }
                            }
                        }
                        label { class: "form-control",
                            span { class: "label-text", "Environment" }
                            select {
                                class: "select select-bordered", value: "{environment_id}",
                                required: true, disabled: loaded.is_none(),
                                onchange: move |e| environment_id.set(e.value()),
                                option { value: "", disabled: true, if loaded.is_some() { "Choose an environment" } else { "Loading environments…" } }
                                for environment in env_list {
                                    option { value: "{environment.id}", selected: environment.id == environment_id(), "{environment.name}" }
                                }
                                option { value: "*", "All environments" }
                            }
                        }
                        label { class: "form-control",
                            span { class: "label-text", "Permissions" }
                            select {
                                class: "select select-bordered", value: "{capability}",
                                onchange: move |e| capability.set(e.value()),
                                option { value: "proxy", "Proxy only" }
                                option { value: "read", "Read only" }
                                option { value: "write", "Read and write" }
                            }
                        }
                        p { class: "text-sm text-base-content/70 self-end",
                            match capability().as_str() {
                                "proxy" => "Use allowed hosts without seeing credentials.",
                                "read" => "The agent can read and export secret values.",
                                _ => "The agent can read, export and change secret values.",
                            }
                        }
                    }
                    if let Some(Err(e)) = &*data {
                        p { role: "alert", class: "text-error", "Could not load access preview: {e}" }
                    }
                    if let Some((_, envs, secrets)) = loaded && ready {
                        if environment_id() == "*" {
                            p { class: "text-warning text-sm", "This grants access to all current and future environments, including protected ones." }
                        }
                        for env in envs.iter().filter(|e| environment_id() == "*" || e.id == environment_id()) {
                            {access_preview(env, secrets, capability() == "proxy")}
                        }
                    }

                    details {
                        summary { class: "cursor-pointer text-sm font-medium py-2", "Read limits · optional" }
                        fieldset { class: "grid grid-cols-1 md:grid-cols-2 gap-4 mt-3", disabled: minting(),
                            legend { class: "sr-only", "Read limits" }
                            label { class: "form-control",
                                span { class: "label-text", "Secrets per minute" }
                                input {
                                    r#type: "number", min: "1", max: "2147483647", step: "1",
                                    class: "input input-bordered", placeholder: "{DEFAULT_MAX_READS_PER_MINUTE}",
                                    value: "{reads_per_minute}", oninput: move |e| reads_per_minute.set(e.value()),
                                    aria_describedby: "read-limits-help",
                                }
                            }
                            label { class: "form-control",
                                span { class: "label-text", "Secrets per hour" }
                                input {
                                    r#type: "number", min: "1", max: "2147483647", step: "1",
                                    class: "input input-bordered", placeholder: "{DEFAULT_MAX_READS_PER_HOUR}",
                                    value: "{reads_per_hour}", oninput: move |e| reads_per_hour.set(e.value()),
                                    aria_describedby: "read-limits-help",
                                }
                            }
                            p { id: "read-limits-help", class: "text-sm text-base-content/70 md:col-span-2",
                                "Leave blank for {DEFAULT_MAX_READS_PER_MINUTE} per minute and {DEFAULT_MAX_READS_PER_HOUR} per hour. Limits cap repeated reads; choose a specific environment to restrict access."
                            }
                        }
                    }
                    div { class: "flex flex-wrap justify-end gap-2 border-t border-base-300 pt-4",
                        button { r#type: "button", class: "btn btn-ghost", disabled: minting(), onclick: move |_| on_close.call(()), "Cancel" }
                        button {
                            r#type: "submit", class: "btn btn-primary w-full sm:w-auto",
                            disabled: minting() || !ready || name().trim().is_empty(),
                            if minting() { "Creating…" } else { "Create identity" }
                        }
                    }

                    if let Some(message) = error() {
                        div { role: "alert", class: "alert alert-error mt-4", span { "{message}" } }
                    }
                }
            } else if let Some(token) = minted() {
                p { class: "font-medium break-all", "{name} · {slug} · {capability}" }
                if let Some(env) = selected {
                    p { class: "text-sm mt-2", "Set ENVEIL_TOKEN in the agent’s environment. Try this example from the connected repository." }
                    if capability() == "proxy" {
                        CommandBlock { command: "enveil -p {slug} -e {env.slug} run --proxy -- bun run test" }
                    } else {
                        CommandBlock { command: "enveil -p {slug} -e {env.slug} list" }
                    }
                }
                // One child, not four: a DaisyUI alert lays multiple
                // children out in a row, which squeezes the token into a
                // narrow column exactly when it needs to be readable.
                div { class: "alert alert-success mt-4",
                    div { class: "flex flex-col items-start gap-2 w-full",
                        span { class: "font-semibold",
                            {crate::i18n::tr("Copy this token now — it is not stored and will not be shown again:")}
                        }
                        code { class: "font-mono text-xs break-all w-full", "{token}" }
                        span { class: "text-xs",
                            {crate::i18n::tr("Give it to the agent as ENVEIL_TOKEN.")}
                        }
                        div { class: "flex flex-wrap gap-2",
                            button {
                                r#type: "button", class: "btn btn-sm",
                                onclick: move |_| {
                                    let mut eval = document::eval("const token = await dioxus.recv(); try { await navigator.clipboard.writeText(token); dioxus.send(true); } catch (_) { dioxus.send(false); }");
                                    if eval.send(token.clone()).is_ok() {
                                        spawn(async move {
                                            if eval.recv::<bool>().await.unwrap_or(false) {
                                                token_copy.set("Copied");
                                            } else {
                                                token_copy.set("Copy failed. Select the token manually.");
                                            }
                                        });
                                    }
                                },
                                "{token_copy}"
                            }
                            button { r#type: "button", class: "btn btn-ghost btn-sm", onclick: move |_| { minted.set(None); on_close.call(()); },
                                "I’ve saved the token"
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn IdentityRow(
    identity: IdentityInfo,
    projects: Vec<ProjectInfo>,
    on_revoked: EventHandler<()>,
) -> Element {
    let org = use_context::<SelectedOrg>().0;
    let mut revoking = use_signal(|| false);
    let revoked = identity.revoked_at.is_some();

    let revoke = {
        let id = identity.id.clone();
        let name = identity.name.clone();
        move |_| {
            if revoking() {
                return;
            }
            let id = id.clone();
            let name = name.clone();
            revoking.set(true);
            spawn(async move {
                match revoke_identity(org(), id).await {
                    Ok(()) => {
                        show_toast(format!("{name} revoked"), ToastLevel::Success);
                        on_revoked.call(());
                    }
                    Err(e) => show_toast(e.to_string(), ToastLevel::Error),
                }
                revoking.set(false);
            });
        }
    };

    let scopes = describe_scopes(&identity.scopes, &projects);

    rsx! {
        tr {
            td {
                span { class: "font-medium", "{identity.name}" }
                if revoked {
                    span { class: "badge badge-ghost badge-sm ml-2", {crate::i18n::tr("revoked")} }
                }
            }
            td { "data-label": "Token", code { class: "font-mono text-xs", "{identity.prefix}…" } }
            td { "data-label": "Access", class: "text-xs", "{scopes}" }
            td { "data-label": "Read limits", class: "text-xs whitespace-nowrap",
                "{identity.max_reads_per_minute}/min · {identity.max_reads_per_hour}/h"
            }
            td { "data-label": "Last used", class: "text-xs",
                match identity.last_used_at.clone() {
                    Some(at) => rsx! { {crate::i18n::date(&at)} },
                    // An identity nobody has used is one that can be revoked
                    // without asking around first.
                    None => rsx! { span { class: "text-base-content/50", {crate::i18n::tr("never")} } },
                }
            }
            td { "data-label": "Expires", class: "text-xs",
                match identity.expires_at.clone() {
                    Some(at) => rsx! { {crate::i18n::date(&at)} },
                    None => rsx! { span { class: "text-warning", {crate::i18n::tr("never")} } },
                }
            }
            td {
                if !revoked {
                    ConfirmAction {
                        label: "Revoke", disabled: revoking(), on_confirm: revoke,
                        consequence: format!("Revoke {}? Agents using this token will immediately lose access.", identity.name),
                    }
                }
            }
        }
    }
}

/// Render scopes with project names rather than ids — an operator deciding
/// whether to revoke something needs to recognise what it can reach.
fn describe_scopes(scopes: &[ScopeInput], projects: &[ProjectInfo]) -> String {
    if scopes.is_empty() {
        return "none".to_string();
    }
    scopes
        .iter()
        .map(|scope| {
            let project = projects
                .iter()
                .find(|p| p.id == scope.project_id)
                .map(|p| p.slug.clone())
                .unwrap_or_else(|| "unknown project".to_string());
            let environment = match (&scope.environment_id, &scope.environment) {
                (Some(_), Some(slug)) => slug.as_str(),
                (Some(_), None) => "one environment",
                (None, _) => "all environments",
            };
            format!("{} on {project}/{environment}", scope.capability)
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Blank keeps the server default; invalid input must not silently broaden a limit.
fn parse_read_limit(value: &str) -> Result<Option<i32>, ()> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    value
        .parse::<i32>()
        .ok()
        .filter(|value| *value > 0)
        .map(Some)
        .ok_or(())
}

#[cfg(test)]
mod tests {
    use super::parse_read_limit;

    #[test]
    fn read_limits_preserve_defaults_and_reject_invalid_overrides() {
        assert_eq!(parse_read_limit(" "), Ok(None));
        assert_eq!(parse_read_limit(" 25 "), Ok(Some(25)));
        for invalid in ["0", "-1", "1.5", "2147483648", "abc"] {
            assert_eq!(parse_read_limit(invalid), Err(()));
        }
    }
}
