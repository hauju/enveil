use super::*;
use crate::components::workspace::RevealedValue;

#[component]
pub(super) fn ConnectCli(
    project: ProjectInfo,
    environments: Vec<EnvironmentInfo>,
    import: bool,
    on_close: EventHandler<()>,
) -> Element {
    let mut env = use_signal(|| "dev".to_owned());
    let origin = use_resource(|| async {
        document::eval("return window.location.origin")
            .join::<String>()
            .await
    });
    rsx! {
        WorkspacePanel { title: "Connect CLI · {project.name}", on_close,
            p { class: "text-sm mb-4", "Run these commands in the repository. Check the organization before importing. A team project may require an organization API key." }
            label { class: "form-control",
                span { class: "label-text", "Default environment" }
                select { class: "select", value: "{env}", onchange: move |e| env.set(e.value()),
                    for e in environments {
                        option { value: "{e.slug}", "{e.name}" }
                    }
                }
            }
            match &*origin.read() {
                Some(Ok(server)) => rsx! {
                    p { class: "text-sm mb-2", "Using CLI v0.3.1 or earlier? Follow the manual steps below." }
                    CommandBlock { command: "enveil setup --server {server} -p {project.slug} -e {env}" }
                    if import {
                        p { class: "text-sm mb-4", "Setup asks before comparing files and again before writing changes. .env goes to {env}. Named files like .env.production can target other environments." }
                    }
                    h3 { class: "font-semibold", "Check the connection" }
                    CommandBlock { command: "enveil doctor" }
                    details {
                        summary { class: "cursor-pointer text-sm font-medium", "Manual steps for older CLIs and existing projects" }
                        p { class: "text-sm mt-3", "Skip init if the repository already has a .enveil.toml for this project." }
                        CommandBlock { command: "enveil init --server {server} -p {project.slug} -e {env}" }
                        CommandBlock { command: "enveil login\nenveil whoami\nenveil -p {project.slug} -e {env} list" }
                        p { class: "text-sm", "Optional import preview reads existing values to compare them without printing or writing them." }
                        CommandBlock { command: "enveil -p {project.slug} -e {env} import --dry-run" }
                        p { class: "text-sm", "After checking every destination, apply the changes." }
                        CommandBlock { command: "enveil -p {project.slug} -e {env} import" }
                    }
                },
                Some(Err(_)) => rsx! { p { role: "alert", "Could not detect the server URL. Run enveil setup and enter this site's address." } },
                None => rsx! { p { role: "status", "Loading commands…" } },
            }
            button { class: "btn btn-primary mt-4", onclick: move |_| on_close.call(()), "Refresh secrets" }
        }
    }
}

#[component]
pub(super) fn SecretRow(
    project_id: String,
    on_cancel: EventHandler<()>,
    on_saved: EventHandler<()>,
    project_slug: String,
    secret: SecretInfo,
    environments: Vec<EnvironmentInfo>,
    mut panel: Signal<Option<Panel>>,
) -> Element {
    rsx! {
        tr {
            td { class: "secret-name",
                div { class: "flex items-center gap-1 min-w-0",
                    Link {
                        to: Route::SecretDetail { slug: project_slug.clone(), secret: secret.key.clone() },
                        class: "font-mono text-sm break-all font-medium mr-auto link link-hover",
                        title: "History of {secret.key}", "{secret.key}"
                    }
                    button { class: "btn btn-ghost btn-xs btn-square text-base-content/60", title: "Settings", aria_label: "Settings for {secret.key}",
                        onclick: { let secret = secret.clone(); move |_| panel.set(Some(Panel::Settings(secret.clone()))) },
                        oxidt_icons::Icon { name: "settings", size: 14 }
                    }
                }
                if let Some(note) = &secret.note { p { class: "text-xs text-base-content/70", "{note}" } }
                if !secret.set_in.is_empty() && !secret.proxy_hosts.is_empty() {
                    p { class: "text-xs text-base-content/70 break-all",
                        {secret.proxy_hosts.join(", ")}
                        if secret.proxy_approval { " · Approval required" }
                    }
                }
                if let Some((label, tone)) = secret.expires_at.as_deref().and_then(|t| expiry_label(t, chrono::Utc::now())) {
                    p { class: "text-xs {tone}", "{label}" }
                }
            }
            if let Some(Panel::Edit(target)) = &*panel.read() && target.key == secret.key {
                td { colspan: "{environments.len()}", class: "secret-edit-cell",
                    SecretEditor {
                        key: "{target.environment_id}", project_id, environments: environments.clone(),
                        target: target.clone(), secrets: vec![secret.clone()],
                        on_cancel, on_saved,
                    }
                }
            } else {
                for env in environments {
                    td { "data-label": "{env.name}",
                        if let Some(link) = secret.links.iter().find(|l| l.environment_id == env.id) {
                            button { class: "secret-cell text-primary", title: "{link.source}", aria_label: "{secret.key} in {env.name}, linked to {link.source}",
                                onclick: { let secret = secret.clone(); let env = env.clone(); move |_| panel.set(Some(Panel::Inspect(secret.clone(), env.clone()))) },
                                oxidt_icons::Icon { name: "link", size: 15 } "Linked"
                            }
                        } else if secret.set_in.contains(&env.id) {
                            div { class: "secret-cell-actions",
                                button { class: "secret-cell", aria_label: "Inspect {secret.key} in {env.name}",
                                    onclick: { let secret = secret.clone(); let env = env.clone(); move |_| panel.set(Some(Panel::Inspect(secret.clone(), env.clone()))) },
                                    oxidt_icons::Icon { name: "circle-check", class: "text-success", size: 15 } "Set"
                                }
                                if !env.locked() {
                                    button {
                                        id: "edit-{secret.key}-{env.id}", class: "secret-icon", title: "Edit value", aria_label: "Edit {secret.key} in {env.name}",
                                        onclick: {
                                            let target = SecretTarget { key: secret.key.clone(), environment_id: env.id.clone(), replacing: true };
                                            move |_| panel.set(Some(Panel::Edit(target.clone())))
                                        },
                                        oxidt_icons::Icon { name: "edit", size: 15 }
                                    }
                                }
                            }
                        } else {
                            button { id: "edit-{secret.key}-{env.id}", class: "secret-cell text-warning", disabled: env.locked(), aria_label: "Set {secret.key} in {env.name}",
                                onclick: {
                                    let key = secret.key.clone();
                                    move |_| panel.set(Some(Panel::Edit(SecretTarget { key: key.clone(), environment_id: env.id.clone(), replacing: false })))
                                },
                                oxidt_icons::Icon { name: "circle-alert", size: 15 } "Missing"
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
pub(super) fn InspectSecret(
    project: ProjectInfo,
    secret: SecretInfo,
    env: EnvironmentInfo,
    mut panel: Signal<Option<Panel>>,
) -> Element {
    let link = secret.links.iter().find(|l| l.environment_id == env.id);
    let mut revealed = use_signal(|| None::<(String, String)>);
    rsx! {
        WorkspacePanel { title: "{secret.key} · {env.name}", on_close: move |_| panel.set(None),
            div { class: "flex flex-wrap gap-2 mb-4",
                if !env.locked() && link.is_none() {
                    button { class: "btn btn-primary btn-sm",
                        onclick: {
                            let target = SecretTarget { key: secret.key.clone(), environment_id: env.id.clone(), replacing: true };
                            move |_| panel.set(Some(Panel::Edit(target.clone())))
                        },
                        "Edit value"
                    }
                }
                button { class: "btn btn-sm", onclick: { let secret = secret.clone(); move |_| panel.set(Some(Panel::Settings(secret.clone()))) }, "Key settings" }
                Link { to: Route::Audit { project: project.slug.clone(), secret_key: secret.key.clone() }, class: "btn btn-sm", "Access log" }
            }
            if env.locked() {
                p { class: "text-sm mb-3", "Only an admin can read or change values in this environment." }
            }
            if let Some(link) = link {
                p { class: "text-sm break-all", "Linked to " code { "{link.source}" } ". Manage the value and proxy rules at the source." }
                if !env.locked() {
                    if let Some((_, value)) = revealed() {
                        RevealedValue { value, label: "Hide linked value", on_hide: move |_| revealed.set(None) }
                    } else {
                        RevealButton { project_id: project.id.clone(), secret_key: secret.key.clone(), environment_id: env.id.clone(), revealed }
                    }
                }
            }
            if let Some((hosts, approval)) = secret.policy_in(&env.id) {
                h3 { class: "font-semibold mt-4", "Proxy access" }
                p { class: "text-sm mb-3 break-all",
                    if hosts.is_empty() { "No allowed hosts. Proxy mode skips this key." }
                    else { {hosts.join(", ")} if approval { " · Approval required" } }
                }
                if env.can_manage && !hosts.is_empty() {
                    button { class: "btn btn-sm", onclick: { let id = env.id.clone(); move |_| panel.set(Some(Panel::Agent(Some(id.clone())))) }, "Review agent access for {env.name}" }
                }
            }
            if link.is_none() {
                h3 { class: "font-semibold mt-4 mb-2", "Version history" }
                VersionList { project_id: project.id, environment_id: env.id.clone(), secret_key: secret.key.clone(), locked: env.locked() }
            }
        }
    }
}
