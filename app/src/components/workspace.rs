use dioxus::prelude::*;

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
    let mut feedback = use_signal(|| "Copy");
    use_effect(use_reactive!(|command| {
        let _ = command;
        feedback.set("Copy");
    }));
    rsx! {
        div { class: "command-block",
            code { "{command}" }
            button {
                r#type: "button", class: "btn btn-sm btn-ghost",
                aria_label: "Copy command", aria_live: "polite",
                onclick: move |_| {
                    let mut eval = document::eval("const text = await dioxus.recv(); try { await navigator.clipboard.writeText(text); dioxus.send(true) } catch { dioxus.send(false) }");
                    let _ = eval.send(command.clone());
                    spawn(async move {
                        feedback.set(if eval.recv::<bool>().await.unwrap_or(false) { "Copied" } else { "Select manually" });
                    });
                },
                "{feedback}"
            }
        }
    }
}
