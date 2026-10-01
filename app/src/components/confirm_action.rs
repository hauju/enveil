use dioxus::prelude::*;

/// Keep the trigger in place so keyboard focus survives the confirmation step.
#[component]
pub fn ConfirmAction(
    label: &'static str,
    consequence: String,
    on_confirm: EventHandler<()>,
    #[props(default = false)] disabled: bool,
) -> Element {
    let mut confirming = use_signal(|| false);
    let confirm_label = format!("Confirm {}", label.to_lowercase());

    rsx! {
        div { class: "inline-flex flex-col items-start gap-2",
            if confirming() {
                p { role: "status", class: "text-sm max-w-xs whitespace-normal", "{consequence}" }
            }
            div { class: "flex flex-wrap gap-2",
                button {
                    r#type: "button", class: "btn btn-ghost btn-xs text-error", disabled,
                    onclick: move |_| {
                        if confirming() {
                            on_confirm.call(());
                            confirming.set(false);
                        } else {
                            confirming.set(true);
                        }
                    },
                    if confirming() { "{confirm_label}" } else { "{label}" }
                }
                if confirming() {
                    button {
                        r#type: "button", class: "btn btn-ghost btn-xs", disabled,
                        onclick: move |_| confirming.set(false),
                        "Cancel"
                    }
                }
            }
        }
    }
}
