//! Machine identities: mint, review and revoke the credentials agents use.
//!
//! The form makes the scope an explicit choice rather than a default, because
//! the whole value of an identity over a personal key is that its reach is
//! narrower than its author's.

use dioxus::prelude::*;

use crate::components::toast::{ToastLevel, show_toast};
use crate::secrets::{
    EnvironmentInfo, IdentityInfo, NewPolicy, PolicyInfo, ProjectInfo, ScopeInput, create_identity,
    create_policy, delete_policy, list_environments, list_identities, list_policies, list_projects,
    revoke_identity,
};
use oxconf_core::identity::{DEFAULT_MAX_READS_PER_HOUR, DEFAULT_MAX_READS_PER_MINUTE};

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
    let mut refresh = use_signal(|| 0u32);
    let identities = use_resource(move || async move {
        refresh();
        list_identities(None).await
    });
    let projects = use_resource(move || async move { list_projects(None).await });

    let project_list = projects
        .read_unchecked()
        .as_ref()
        .and_then(|r| r.as_ref().ok().cloned())
        .unwrap_or_default();

    rsx! {
        div { class: "max-w-4xl",
            h1 { class: "text-3xl font-bold mb-2", {crate::i18n::tr("Machine identities")} }
            p { class: "text-base-content/70 mb-6",
                {crate::i18n::tr("Credentials for agents and automation. Each one reaches only the environments you grant it, and can be revoked without touching anyone's account.")}
            }

            MintForm {
                projects: project_list.clone(),
                on_created: move |_| refresh += 1,
            }

            match &*identities.read_unchecked() {
                Some(Ok(list)) if list.is_empty() => rsx! {
                    div { class: "text-base-content/60 py-8 text-center",
                        {crate::i18n::tr("No machine identities yet.")}
                    }
                },
                Some(Ok(list)) => rsx! {
                    div { class: "overflow-x-auto",
                        table { class: "table",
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

            TrustPolicies { projects: project_list }
        }
    }
}

/// Federated trust: let a CI workflow prove who it is instead of holding a
/// stored token.
#[component]
fn TrustPolicies(projects: Vec<ProjectInfo>) -> Element {
    let mut refresh = use_signal(|| 0u32);
    let policies = use_resource(move || async move {
        refresh();
        list_policies(None).await
    });

    let mut name = use_signal(String::new);
    let mut issuer = use_signal(|| "https://token.actions.githubusercontent.com".to_string());
    let mut subject = use_signal(String::new);
    let mut audience = use_signal(String::new);
    let mut project_id = use_signal(String::new);
    let mut capability = use_signal(|| "read".to_string());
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

    let create = move |_| {
        let label = name.peek().trim().to_string();
        let subject_pattern = subject.peek().trim().to_string();
        let aud = audience.peek().trim().to_string();
        let project = project_id.peek().clone();
        if label.is_empty() || subject_pattern.is_empty() || aud.is_empty() || project.is_empty() {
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
                environment_id: None,
                capability: capability.peek().clone(),
            };
            match create_policy(
                None,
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
        div { class: "mt-12",
            h2 { class: "text-2xl font-bold mb-2", {crate::i18n::tr("Federated trust")} }
            p { class: "text-base-content/70 mb-6",
                {crate::i18n::tr("Let a CI workflow prove who it is and receive a short-lived identity, instead of storing a token in someone else's secret store. Grant `permissions: id-token: write` in the workflow; no secret is needed on that side.")}
            }

            div { class: "card bg-base-200 border border-base-300 mb-6",
                div { class: "card-body",
                    div { class: "grid grid-cols-1 md:grid-cols-2 gap-3",
                        label { class: "form-control",
                            span { class: "label-text mb-1", {crate::i18n::tr("Name")} }
                            input {
                                r#type: "text",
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
                                class: "input input-bordered font-mono text-xs",
                                value: "{issuer}",
                                oninput: move |e| issuer.set(e.value()),
                            }
                        }
                        label { class: "form-control",
                            span { class: "label-text mb-1", {crate::i18n::tr("Subject")} }
                            input {
                                r#type: "text",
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
                                class: "input input-bordered font-mono text-xs",
                                placeholder: "https://oxconf.example",
                                value: "{audience}",
                                oninput: move |e| audience.set(e.value()),
                            }
                        }
                        label { class: "form-control",
                            span { class: "label-text mb-1", {crate::i18n::tr("Project")} }
                            select {
                                class: "select select-bordered",
                                value: "{project_id}",
                                onchange: move |e| project_id.set(e.value()),
                                for project in projects.clone() {
                                    option { value: "{project.id}", "{project.name}" }
                                }
                            }
                        }
                        label { class: "form-control",
                            span { class: "label-text mb-1", {crate::i18n::tr("Capability")} }
                            select {
                                class: "select select-bordered",
                                value: "{capability}",
                                onchange: move |e| capability.set(e.value()),
                                option { value: "read", {crate::i18n::tr("Read")} }
                                option { value: "write", {crate::i18n::tr("Read and write")} }
                            }
                        }
                    }

                    div { class: "flex justify-end mt-3",
                        button {
                            class: "btn btn-primary",
                            disabled: creating(),
                            onclick: create,
                            if creating() { {crate::i18n::tr("Creating…")} } else { {crate::i18n::tr("Add policy")} }
                        }
                    }

                    p { class: "text-xs text-base-content/60 mt-2",
                        {crate::i18n::tr("A subject may end in `:*` to cover every branch of one repository. It may not end in a bare `*` — `repo:acme/api*` would also match repo:acme/api-staging.")}
                    }

                    if let Some(message) = error() {
                        div { class: "alert alert-error mt-4", span { "{message}" } }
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
                        table { class: "table",
                            thead {
                                tr {
                                    th { {crate::i18n::tr("Name")} }
                                    th { {crate::i18n::tr("Subject")} }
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
fn PolicyRow(policy: PolicyInfo, on_deleted: EventHandler<()>) -> Element {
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
                match delete_policy(None, id).await {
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
            td { code { class: "font-mono text-xs", "{policy.subject}" } }
            td { class: "text-xs", "{policy.ttl_seconds}s" }
            td { class: "text-xs",
                match policy.last_used_at.clone() {
                    Some(at) => rsx! { {crate::i18n::date(&at)} },
                    None => rsx! { span { class: "text-base-content/50", {crate::i18n::tr("never")} } },
                }
            }
            td {
                button {
                    class: "btn btn-ghost btn-xs text-error",
                    disabled: busy(),
                    onclick: remove,
                    {crate::i18n::tr("Remove")}
                }
            }
        }
    }
}

#[component]
fn MintForm(projects: Vec<ProjectInfo>, on_created: EventHandler<()>) -> Element {
    let mut name = use_signal(String::new);
    let mut project_id = use_signal(String::new);
    let mut environment_id = use_signal(String::new);
    let mut capability = use_signal(|| "read".to_string());
    let mut ttl_label = use_signal(|| "30 days".to_string());
    let mut reads_per_minute = use_signal(String::new);
    let mut reads_per_hour = use_signal(String::new);
    let mut minting = use_signal(|| false);
    let mut minted = use_signal(|| None::<String>);
    let mut error = use_signal(|| None::<String>);

    // `projects` is a prop, so it is not reactive on its own; re-running when it
    // changes is what a memo of it gives us.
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
        list_environments(None, id).await
    });

    let env_list = environments
        .read_unchecked()
        .as_ref()
        .and_then(|r| r.as_ref().ok().cloned())
        .unwrap_or_default();

    let mint = move |_| {
        let label = name.peek().trim().to_string();
        let project = project_id.peek().clone();
        if label.is_empty() || project.is_empty() || minting() {
            return;
        }
        let environment = environment_id.peek().clone();
        let capability = capability.peek().clone();
        let ttl = TTL_CHOICES
            .iter()
            .find(|(label, _)| *label == ttl_label.peek().as_str())
            .and_then(|(_, seconds)| *seconds);
        // Blank means "leave it on the default", which is why these are
        // parsed leniently rather than validated into an error.
        let per_minute = reads_per_minute.peek().trim().parse::<i32>().ok();
        let per_hour = reads_per_hour.peek().trim().parse::<i32>().ok();

        minting.set(true);
        error.set(None);
        spawn(async move {
            let scope = ScopeInput {
                project_id: project,
                // An empty picker value means "every environment".
                environment_id: (!environment.is_empty()).then_some(environment),
                capability,
            };
            match create_identity(None, label, vec![scope], ttl, per_minute, per_hour).await {
                Ok(created) => {
                    minted.set(Some(created.token));
                    name.set(String::new());
                    on_created.call(());
                    show_toast("Identity created — copy the token now", ToastLevel::Success);
                }
                Err(e) => error.set(Some(e.to_string())),
            }
            minting.set(false);
        });
    };

    rsx! {
        div { class: "card bg-base-200 border border-base-300 mb-6",
            div { class: "card-body",
                h2 { class: "card-title text-lg mb-4", {crate::i18n::tr("New identity")} }

                div { class: "grid grid-cols-1 md:grid-cols-2 gap-3",
                    label { class: "form-control",
                        span { class: "label-text mb-1", {crate::i18n::tr("Name")} }
                        input {
                            r#type: "text",
                            class: "input input-bordered",
                            placeholder: crate::i18n::tr("e.g. claude-code"),
                            value: "{name}",
                            oninput: move |e| name.set(e.value()),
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
                            onchange: move |e| environment_id.set(e.value()),
                            option { value: "", {crate::i18n::tr("All environments")} }
                            for environment in env_list.clone() {
                                option { value: "{environment.id}", "{environment.name}" }
                            }
                        }
                    }
                    label { class: "form-control",
                        span { class: "label-text mb-1", {crate::i18n::tr("Capability")} }
                        select {
                            class: "select select-bordered",
                            value: "{capability}",
                            onchange: move |e| capability.set(e.value()),
                            option { value: "read", {crate::i18n::tr("Read")} }
                            option { value: "write", {crate::i18n::tr("Read and write")} }
                        }
                    }
                    label { class: "form-control",
                        span { class: "label-text mb-1", {crate::i18n::tr("Expires")} }
                        select {
                            class: "select select-bordered",
                            value: "{ttl_label}",
                            onchange: move |e| ttl_label.set(e.value()),
                            for (label, _) in TTL_CHOICES {
                                option { value: "{label}", {crate::i18n::tr(label)} }
                            }
                        }
                    }
                    label { class: "form-control",
                        span { class: "label-text mb-1", {crate::i18n::tr("Secrets per minute")} }
                        input {
                            r#type: "number",
                            class: "input input-bordered",
                            placeholder: "{DEFAULT_MAX_READS_PER_MINUTE}",
                            value: "{reads_per_minute}",
                            oninput: move |e| reads_per_minute.set(e.value()),
                        }
                    }
                    label { class: "form-control",
                        span { class: "label-text mb-1", {crate::i18n::tr("Secrets per hour")} }
                        input {
                            r#type: "number",
                            class: "input input-bordered",
                            placeholder: "{DEFAULT_MAX_READS_PER_HOUR}",
                            value: "{reads_per_hour}",
                            oninput: move |e| reads_per_hour.set(e.value()),
                        }
                    }
                    div { class: "form-control justify-end",
                        button {
                            class: "btn btn-primary",
                            disabled: minting(),
                            onclick: mint,
                            if minting() { {crate::i18n::tr("Creating…")} } else { {crate::i18n::tr("Create identity")} }
                        }
                    }
                }

                p { class: "text-xs text-base-content/60 mt-3",
                    {crate::i18n::tr("The read budget bounds repeated mass reads and makes a runaway agent visible. It does not prevent one authorised export of what is already in scope — that is what the scope above is for.")}
                }

                if let Some(token) = minted() {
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
                                {crate::i18n::tr("Give it to the agent as OXCONF_TOKEN.")}
                            }
                            button { class: "btn btn-xs", onclick: move |_| minted.set(None),
                                {crate::i18n::tr("Dismiss")}
                            }
                        }
                    }
                }

                if let Some(message) = error() {
                    div { class: "alert alert-error mt-4", span { "{message}" } }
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
                match revoke_identity(None, id).await {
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

    let scopes = describe_scopes(&identity, &projects);

    rsx! {
        tr { class: if revoked { "opacity-50" } else { "" },
            td {
                span { class: "font-medium", "{identity.name}" }
                if revoked {
                    span { class: "badge badge-ghost badge-sm ml-2", {crate::i18n::tr("revoked")} }
                }
            }
            td { code { class: "font-mono text-xs", "{identity.prefix}…" } }
            td { class: "text-xs", "{scopes}" }
            td { class: "text-xs whitespace-nowrap",
                "{identity.max_reads_per_minute}/min · {identity.max_reads_per_hour}/h"
            }
            td { class: "text-xs",
                match identity.last_used_at.clone() {
                    Some(at) => rsx! { {crate::i18n::date(&at)} },
                    // An identity nobody has used is one that can be revoked
                    // without asking around first.
                    None => rsx! { span { class: "text-base-content/50", {crate::i18n::tr("never")} } },
                }
            }
            td { class: "text-xs",
                match identity.expires_at.clone() {
                    Some(at) => rsx! { {crate::i18n::date(&at)} },
                    None => rsx! { span { class: "text-warning", {crate::i18n::tr("never")} } },
                }
            }
            td {
                if !revoked {
                    button {
                        class: "btn btn-ghost btn-xs text-error",
                        disabled: revoking(),
                        onclick: revoke,
                        {crate::i18n::tr("Revoke")}
                    }
                }
            }
        }
    }
}

/// Render scopes with project names rather than ids — an operator deciding
/// whether to revoke something needs to recognise what it can reach.
fn describe_scopes(identity: &IdentityInfo, projects: &[ProjectInfo]) -> String {
    if identity.scopes.is_empty() {
        return "none".to_string();
    }
    identity
        .scopes
        .iter()
        .map(|scope| {
            let project = projects
                .iter()
                .find(|p| p.id == scope.project_id)
                .map(|p| p.slug.clone())
                .unwrap_or_else(|| "unknown project".to_string());
            let environment = match &scope.environment_id {
                Some(_) => "one environment",
                None => "all environments",
            };
            format!("{} on {project}/{environment}", scope.capability)
        })
        .collect::<Vec<_>>()
        .join(", ")
}
