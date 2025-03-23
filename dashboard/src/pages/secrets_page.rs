use dioxus::prelude::*;

use crate::backend;

#[derive(Debug, Clone, Props, PartialEq)]
struct MaskedFieldProps {
    value: String,
}

#[component]
fn MaskedField(props: MaskedFieldProps) -> Element {
    let mut show_content = use_signal(|| false);

    let displayed_text = if *show_content.read() {
        props.value.clone()
    } else {
        "*".repeat(props.value.len())
    };

    rsx! {
        div { class: "form-control w-full max-w-xs",
            div { class: "relative",
                input {
                    class: "input input-bordered w-full",
                    readonly: true,
                    value: "{displayed_text}",
                    onclick: move |_| show_content.toggle(),
                }
            }
        }
    }
}

#[component]
pub fn SecretsPage(project_id: String) -> Element {
    let project_id = use_signal(|| project_id);
    let mut environments_signal = use_signal(Vec::new);
    let mut secrets_signal = use_signal(Vec::new);

    let _fetch_environments = use_resource(move || async move {
        let result = backend::get_environments(project_id()).await;
        tracing::info!("Fetching environments...");
        if let Ok(environmenets) = result {
            environments_signal.set(environmenets.clone());
        }
    });

    let _fetch_secrets = use_resource(move || async move {
        let result = backend::get_secrets(project_id()).await;
        tracing::info!("Fetching secrets...");
        if let Ok(secrets) = result {
            secrets_signal.set(secrets.clone());
        }
    });

    rsx! {
        div { class: "border-1 rounded-lg border-gray-300 bg-base-200 mb-4 p-4",
            div { class: "flex justify-between mb-4",
                h2 { class: "text-2xl font-bold", "Secrets" }
            }
            div { class: "overflow-x-auto",
                table { class: "table",
                    thead {
                        tr { class: "bg-base-100",
                            th { "Key" }
                            for environment in environments_signal() {
                                th { {environment.name} }
                            }
                        }
                    }
                    tbody {
                        for secret in secrets_signal() {
                            tr { class: "bg-base-100",
                                td { {secret.key} }
                                for environment in environments_signal() {
                                    td {
                                        MaskedField {
                                            value: secret
                                                .values
                                                .iter()
                                                .find(|v| v.environment_id == environment.id)
                                                .map(|v| v.value.as_str())
                                                .unwrap_or(""),
                                        }
                                    }
                                }
                            }
                        }
                    
                    }
                }
            }
        }
    }
}
