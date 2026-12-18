use dioxus::prelude::*;
use dioxus_free_icons::{
    Icon,
    icons::ld_icons::{LdEye, LdEyeOff},
};

#[component]
pub fn WorkspacePanel(
    title: String,
    on_close: EventHandler<()>,
    #[props(default)] busy: bool,
    children: Element,
) -> Element {
    rsx! {
        dialog {
            id: "workspace-panel", aria_labelledby: "panel-title",
            "closedby": "none",
            onmounted: move |_| {
                document::eval("document.getElementById('workspace-panel')?.showModal()");
            },
            onkeydown: move |event| {
                if event.key() == Key::Escape {
                    event.prevent_default();
                    event.stop_propagation();
                    if !busy { on_close.call(()); }
                }
            },
            div { class: "panel-header",
                h2 { id: "panel-title", class: "text-lg font-semibold break-all", "{title}" }
                if !busy {
                    button { class: "btn btn-sm btn-ghost", onclick: move |_| on_close.call(()), "Close" }
                }
            }
            {children}
        }
    }
}

#[component]
pub fn CommandBlock(command: String) -> Element {
    rsx! {
        div { class: "command-block",
            code { "{command}" }
            CopyButton { text: command, label: "Copy command" }
        }
    }
}

#[component]
pub fn CopyButton(text: String, label: &'static str) -> Element {
    let mut feedback = use_signal(|| "Copy");
    use_effect(use_reactive!(|text| {
        let _ = text;
        feedback.set("Copy");
    }));
    rsx! {
        button {
            r#type: "button", class: "btn btn-sm btn-ghost",
            aria_label: if feedback() == "Copy" { label } else { feedback() }, aria_live: "polite",
            onclick: move |_| {
                let mut eval = document::eval("const text = await dioxus.recv(); try { await navigator.clipboard.writeText(text); dioxus.send(true) } catch { dioxus.send(false) }");
                if eval.send(text.clone()).is_err() {
                    feedback.set("Select manually");
                    return;
                }
                spawn(async move {
                    feedback.set(if eval.recv::<bool>().await.unwrap_or(false) { "Copied" } else { "Select manually" });
                });
            },
            "{feedback}"
        }
    }
}

#[component]
pub fn SecretField(
    id: &'static str,
    value: String,
    #[props(default)] focus: bool,
    #[props(default)] disabled: bool,
    #[props(default)] placeholder: String,
    /// An `input` would strip the line breaks of a key or certificate.
    #[props(default)]
    multiline: bool,
    oninput: Option<EventHandler<String>>,
    /// Called when the value is made visible, to load one that is not here yet.
    onshow: Option<EventHandler<()>>,
) -> Element {
    let mut visible = use_signal(|| false);
    use_effect(move || {
        if visible()
            && let Some(show) = onshow
        {
            show.call(());
        }
    });
    let action = if visible() {
        "Hide value"
    } else {
        "Show value"
    };
    rsx! {
        div { class: "secret-field",
            if multiline {
                textarea {
                    id, class: "textarea font-mono w-full", rows: "6",
                    autocomplete: "off", spellcheck: "false", autocapitalize: "none",
                    // A textarea cannot mask its text, so hidden means not rendered.
                    readonly: oninput.is_none() || !visible(), disabled,
                    value: if visible() || value.is_empty() { "{value}" } else { "••••••••" },
                    oninput: move |event| {
                        if let Some(update) = oninput { update.call(event.value()); }
                    },
                }
            } else {
                input {
                    id, class: "input font-mono", placeholder,
                    r#type: if visible() { "text" } else { "password" },
                    autocomplete: "new-password", spellcheck: "false", autocapitalize: "none", autocorrect: "off",
                    readonly: oninput.is_none(), disabled,
                    value: "{value}",
                    onmounted: move |event| async move {
                        if focus { let _ = event.set_focus(true).await; }
                    },
                    oninput: move |event| {
                        if let Some(update) = oninput { update.call(event.value()); }
                    },
                }
            }
            button {
                r#type: "button", class: "secret-icon", title: action, aria_label: action, disabled,
                onmousedown: move |e| e.prevent_default(),
                onclick: move |_| visible.toggle(),
                if visible() { Icon { icon: LdEyeOff, width: 18, height: 18 } }
                else { Icon { icon: LdEye, width: 18, height: 18 } }
            }
        }
    }
}

#[component]
pub fn RevealedValue(value: String, on_hide: EventHandler<()>, label: String) -> Element {
    rsx! {
        div { class: "revealed-value",
            code { "{value}" }
            button { r#type: "button", class: "secret-icon", aria_label: "{label}", title: "{label}",
                onclick: move |_| on_hide.call(()),
                Icon { icon: LdEyeOff, width: 16, height: 16 }
            }
            CopyButton { text: value, label: "Copy value" }
        }
    }
}
