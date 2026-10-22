//! Proxy approvals: decide whether an agent may use a secret through the
//! proxy, and withdraw what was allowed.
//!
//! A request appears here when an agent first uses a secret that needs
//! approval. The agent was refused and retries once someone decides.

use dioxus::prelude::*;

use crate::approvals::{DURATIONS, GrantInfo, approve, deny, list_approvals, revoke};
use crate::components::confirm_action::ConfirmAction;
use crate::components::toast::{ToastLevel, show_toast};
use crate::orgs::SelectedOrg;

#[component]
pub fn Approvals() -> Element {
    let org = use_context::<SelectedOrg>().0;
    let mut refresh = use_signal(|| 0u32);
    let grants = use_resource(move || async move {
        refresh();
        list_approvals(org()).await
    });

    rsx! {
        div { class: "max-w-5xl",
            h1 { class: "text-3xl font-bold mb-2", "Approvals" }
            p { class: "text-base-content/70 mb-6",
                {crate::i18n::tr("Agents ask here before the proxy injects a secret that needs approval. They never see the value either way.")}
            }
            match &*grants.read_unchecked() {
                Some(Ok(list)) => {
                    let pending: Vec<GrantInfo> = list.iter().filter(|g| g.status == "pending").cloned().collect();
                    let active: Vec<GrantInfo> = list.iter().filter(|g| g.status == "approved").cloned().collect();
                    rsx! {
                        h2 { class: "text-lg font-semibold mb-3", "Pending" }
                        if pending.is_empty() {
                            p { class: "text-sm text-base-content/70 mb-8", "Nothing is waiting." }
                        } else {
                            div { class: "overflow-x-auto mb-8",
                                table { class: "table record-table",
                                    thead {
                                        tr {
                                            th { {crate::i18n::tr("Identity")} }
                                            th { {crate::i18n::tr("Secret")} }
                                            th { {crate::i18n::tr("Host")} }
                                            th { {crate::i18n::tr("Requested")} }
                                            th {}
                                        }
                                    }
                                    tbody {
                                        for grant in pending {
                                            PendingRow { key: "{grant.id}", grant: grant.clone(), on_changed: move |_| refresh += 1 }
                                        }
                                    }
                                }
                            }
                        }
                        h2 { class: "text-lg font-semibold mb-3", "Active grants" }
                        if active.is_empty() {
                            p { class: "text-sm text-base-content/70", "No agent holds an approval." }
                        } else {
                            div { class: "overflow-x-auto",
                                table { class: "table record-table",
                                    thead {
                                        tr {
                                            th { {crate::i18n::tr("Identity")} }
                                            th { {crate::i18n::tr("Secret")} }
                                            th { {crate::i18n::tr("Host")} }
                                            th { {crate::i18n::tr("Expires")} }
                                            th {}
                                        }
                                    }
                                    tbody {
                                        for grant in active {
                                            ActiveRow { key: "{grant.id}", grant: grant.clone(), on_changed: move |_| refresh += 1 }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Some(Err(e)) => rsx! { div { class: "alert alert-error", span { "{e}" } } },
                None => rsx! { div { class: "loading loading-spinner" } },
            }
        }
    }
}

/// Which secret, where: the key, its project and environment.
#[component]
fn SecretCell(grant: GrantInfo) -> Element {
    rsx! {
        td { "data-label": "Secret",
            code { class: "font-mono text-sm break-all", "{grant.secret_key}" }
            p { class: "text-xs text-base-content/70", "{grant.project_name} · {grant.environment_name}" }
        }
    }
}

#[component]
fn PendingRow(grant: GrantInfo, on_changed: EventHandler<()>) -> Element {
    let org = use_context::<SelectedOrg>().0;
    let mut busy = use_signal(|| false);
    // An index into DURATIONS; the shortest is the default.
    let mut duration = use_signal(|| 0usize);

    let mut decide = move |id: String, approving: bool| {
        if busy() {
            return;
        }
        busy.set(true);
        spawn(async move {
            let result = if approving {
                approve(org(), id, DURATIONS[duration()].1).await
            } else {
                deny(org(), id).await
            };
            match result {
                Ok(()) => {
                    let state = if approving { "Approved" } else { "Denied" };
                    show_toast(state, ToastLevel::Success);
                    on_changed.call(());
                }
                Err(e) => show_toast(e.to_string(), ToastLevel::Error),
            }
            busy.set(false);
        });
    };

    rsx! {
        tr {
            td { "data-label": "Identity", span { class: "font-medium", "{grant.identity_name}" } }
            SecretCell { grant: grant.clone() }
            td { "data-label": "Host", code { class: "font-mono text-xs", "{grant.host}" } }
            td { "data-label": "Requested", class: "text-xs",
                p { "First " {crate::i18n::date(&grant.requested_at)} }
                p { class: "text-base-content/70", "Last " {crate::i18n::date(&grant.last_requested_at)} }
            }
            td {
                if grant.can_decide {
                    div { class: "flex flex-wrap items-center gap-2",
                        select {
                            class: "select select-bordered select-xs", aria_label: "Approve for",
                            disabled: busy(),
                            onchange: move |e| duration.set(e.value().parse().unwrap_or(0)),
                            for (i, (label, _)) in DURATIONS.iter().enumerate() {
                                option { value: "{i}", selected: i == duration(), "{label}" }
                            }
                        }
                        button {
                            class: "btn btn-primary btn-xs", disabled: busy(),
                            onclick: { let id = grant.id.clone(); move |_| decide(id.clone(), true) },
                            "Approve"
                        }
                        button {
                            class: "btn btn-ghost btn-xs text-error", disabled: busy(),
                            onclick: { let id = grant.id.clone(); move |_| decide(id.clone(), false) },
                            "Deny"
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn ActiveRow(grant: GrantInfo, on_changed: EventHandler<()>) -> Element {
    let org = use_context::<SelectedOrg>().0;
    let mut busy = use_signal(|| false);
    let withdraw = {
        let id = grant.id.clone();
        move |_| {
            if busy() {
                return;
            }
            let id = id.clone();
            busy.set(true);
            spawn(async move {
                match revoke(org(), id).await {
                    Ok(()) => {
                        show_toast("Approval revoked", ToastLevel::Success);
                        on_changed.call(());
                    }
                    Err(e) => show_toast(e.to_string(), ToastLevel::Error),
                }
                busy.set(false);
            });
        }
    };

    rsx! {
        tr {
            td { "data-label": "Identity", span { class: "font-medium", "{grant.identity_name}" } }
            SecretCell { grant: grant.clone() }
            td { "data-label": "Host", code { class: "font-mono text-xs", "{grant.host}" } }
            td { "data-label": "Expires", class: "text-xs",
                match grant.expires_at.clone() {
                    Some(at) => rsx! { {crate::i18n::date(&at)} },
                    None => rsx! { span { class: "text-warning", {crate::i18n::tr("until revoked")} } },
                }
            }
            td {
                if grant.can_decide {
                    ConfirmAction {
                        label: "Revoke", disabled: busy(), on_confirm: withdraw,
                        consequence: format!("Revoke {}'s use of {} at {}? Its next request asks again.", grant.identity_name, grant.secret_key, grant.host),
                    }
                }
            }
        }
    }
}
