//! Device sign-in approval: `enveil login --device` prints a code and this
//! page's address. A signed-in user enters the code, sees which client asks
//! for what, and approves or denies. Anyone not signed in is sent to log in
//! and returned here with the code kept.

use dioxus::prelude::*;

use crate::UserAuthState;
use crate::device::{DeviceRequestInfo, decide_device_code, lookup_device_code};
use crate::i18n::tr;
use crate::orgs::list_orgs;
use crate::routes::Route;

#[component]
pub fn DevicePage(user_code: String) -> Element {
    let user_auth = use_context::<Memo<UserAuthState>>();
    let mut code = use_signal(|| user_code.clone());
    let mut step = use_signal(|| Step::Enter);
    let mut error = use_signal(|| None::<String>);
    let mut busy = use_signal(|| false);
    let mut org_id = use_signal(|| None::<String>);

    let authenticated = matches!(&*user_auth.read(), UserAuthState::Authenticated(_));
    let still_loading = matches!(&*user_auth.read(), UserAuthState::Loading);

    // Read inside the resource, so it reruns once the session is known.
    let orgs = use_resource(move || async move {
        if matches!(&*user_auth.read(), UserAuthState::Authenticated(_)) {
            list_orgs().await.ok()
        } else {
            None
        }
    });
    // The first organization, personal first, until the user picks another.
    use_effect(move || {
        let first = orgs
            .read()
            .as_ref()
            .and_then(|list| list.as_ref()?.first().map(|org| org.id.clone()));
        if org_id.peek().is_none() && first.is_some() {
            org_id.set(first);
        }
    });

    let mut lookup = move || {
        busy.set(true);
        error.set(None);
        spawn(async move {
            match lookup_device_code(code()).await {
                Ok(info) => step.set(Step::Confirm(info)),
                Err(e) => error.set(Some(crate::models::error::error_text(&e))),
            }
            busy.set(false);
        });
    };
    let mut decide = move |approve: bool| {
        let Step::Confirm(info) = step() else { return };
        busy.set(true);
        error.set(None);
        spawn(async move {
            match decide_device_code(info.user_code, approve, org_id()).await {
                Ok(()) => step.set(Step::Done { approved: approve }),
                Err(e) => error.set(Some(crate::models::error::error_text(&e))),
            }
            busy.set(false);
        });
    };

    rsx! {
        div { class: "min-h-screen flex items-center justify-center p-4",
            div { class: "card bg-base-200 border border-base-300 w-full max-w-md",
                div { class: "card-body",
                    if still_loading {
                        span { class: "loading loading-spinner self-center" }
                    } else if !authenticated {
                        h1 { class: "card-title", {tr("Sign in to approve a device")} }
                        p { class: "text-base-content/70",
                            {tr("A device is asking to sign in to enveil as you. Sign in and you'll come straight back here.")}
                        }
                        Link {
                            class: "btn btn-primary mt-4",
                            to: Route::LoginPage {
                                redirect_url: if user_code.is_empty() {
                                    "/device".to_string()
                                } else {
                                    format!("/device?user_code={user_code}")
                                },
                            },
                            {tr("Sign in")}
                        }
                    } else {
                        match step() {
                            Step::Enter => rsx! {
                                h1 { class: "card-title", {tr("Sign in a device")} }
                                p { class: "text-base-content/70",
                                    {tr("Enter the code your terminal shows.")}
                                }
                                input {
                                    r#type: "text",
                                    class: "input input-bordered w-full mt-2 font-mono text-lg tracking-widest uppercase",
                                    placeholder: "XXXX-XXXX",
                                    autocomplete: "off",
                                    aria_label: tr("Device code"),
                                    value: "{code}",
                                    oninput: move |e| code.set(e.value()),
                                    onkeydown: move |e| if e.key() == Key::Enter && !busy() { lookup() },
                                }
                                button {
                                    class: "btn btn-primary mt-4",
                                    disabled: busy() || code.read().trim().is_empty(),
                                    onclick: move |_| lookup(),
                                    {tr("Continue")}
                                }
                            },
                            Step::Confirm(info) => rsx! {
                                h1 { class: "card-title", {tr("Approve {app}?").replace("{app}", &info.client_name)} }
                                p { class: "text-base-content/70",
                                    {tr("Only approve if you started this sign-in and your terminal shows this code:")}
                                }
                                p { class: "font-mono text-2xl tracking-widest text-center my-2", "{info.user_code}" }
                                div { class: "bg-base-300 rounded-box p-3 text-sm",
                                    {tr("Requested scope:")}
                                    " "
                                    code { class: "font-mono", "{info.scope}" }
                                    p { class: "mt-1 text-base-content/70",
                                        {tr("It acts as you in the organization below, and its administrators can revoke it.")}
                                    }
                                }
                                if let Some(Some(list)) = orgs.read().as_ref() {
                                    if list.len() > 1 {
                                        select {
                                            class: "select select-bordered w-full mt-2",
                                            aria_label: tr("Organization"),
                                            value: org_id().unwrap_or_default(),
                                            onchange: move |e| org_id.set(Some(e.value())),
                                            for org in list.iter() {
                                                option { key: "{org.id}", value: "{org.id}", "{org.name}" }
                                            }
                                        }
                                    } else if let Some(org) = list.first() {
                                        p { class: "text-sm text-base-content/70 mt-2",
                                            {tr("Connecting to")}
                                            " "
                                            strong { "{org.name}" }
                                        }
                                    }
                                }
                                div { class: "flex gap-3 mt-4",
                                    button {
                                        class: "btn flex-1",
                                        disabled: busy(),
                                        onclick: move |_| decide(false),
                                        {tr("Deny")}
                                    }
                                    button {
                                        class: "btn btn-primary flex-1",
                                        disabled: busy(),
                                        onclick: move |_| decide(true),
                                        {tr("Approve")}
                                    }
                                }
                            },
                            Step::Done { approved: true } => rsx! {
                                h1 { class: "card-title", {tr("Device signed in")} }
                                p { class: "text-base-content/70", {tr("You can close this tab and return to your terminal.")} }
                            },
                            Step::Done { approved: false } => rsx! {
                                h1 { class: "card-title", {tr("Sign-in denied")} }
                                p { class: "text-base-content/70", {tr("The device was not signed in.")} }
                            },
                        }
                        if let Some(err) = error() {
                            div { class: "alert alert-error mt-4", {tr(&err)} }
                        }
                    }
                }
            }
        }
    }
}

#[derive(Clone, PartialEq)]
enum Step {
    Enter,
    Confirm(DeviceRequestInfo),
    Done { approved: bool },
}
