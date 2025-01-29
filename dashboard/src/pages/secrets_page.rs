use dioxus::prelude::*;
use dioxus_free_icons::{icons::bs_icons::BsPencil, Icon};
use pilax_core::domain::Secret;

use crate::{app::Route, pages::get_environments};

#[component]
pub fn SecretsPage(project_id: String) -> Element {
    let project_id = use_signal(|| project_id);
    let mut environments_signal = use_signal(Vec::new);
    let fetch_environments = use_resource(move || get_environments(project_id()));
    use_effect(move || {
        tracing::info!("Fetching environments...");
        if let Some(Ok(environmenets)) = fetch_environments() {
            environments_signal.set(environmenets.clone());
        }
    });

    let mut secrets_signal = use_signal(Vec::new);
    let fetch_secrets = use_resource(move || get_secrets(project_id()));
    use_effect(move || {
        tracing::info!("Fetching secrets...");
        if let Some(Ok(secrets)) = fetch_secrets() {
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
                                        {
                                            secret
                                                .values
                                                .iter()
                                                .find(|v| v.environment_id == environment.id)
                                                .map(|v| v.value.as_str())
                                                .unwrap_or("")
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

#[server(GetSecrets)]
pub async fn get_secrets(project_id: String) -> Result<Vec<Secret>, ServerFnError> {
    tracing::info!("Fetching secrets...");

    let result = vec![
        MySecret {
            id: "123".to_string(),
            key: "USER_NAME".to_string(),
            note: "User name".to_string(),
            values: vec![
                MySecretValue {
                    environment_id: "67967a39e230e524c85cec3d".to_string(),
                    value: "admin".to_string(),
                },
                MySecretValue {
                    environment_id: "67967a39e230e524c85cec3e".to_string(),
                    value: "root".to_string(),
                },
            ],
        },
        MySecret {
            id: "2".to_string(),
            key: "MY_PASSWORD".to_string(),
            note: "passsword".to_string(),
            values: vec![
                MySecretValue {
                    environment_id: "67967a39e230e524c85cec3d".to_string(),
                    value: "12234".to_string(),
                },
                MySecretValue {
                    environment_id: "67967a39e230e524c85cec3e".to_string(),
                    value: "password".to_string(),
                },
            ],
        },
        MySecret {
            id: "3".to_string(),
            key: "BASE_URL".to_string(),
            note: "url".to_string(),
            values: vec![MySecretValue {
                environment_id: "67967a39e230e524c85cec3d".to_string(),
                value: "http://localhost:9090".to_string(),
            }],
        },
    ];

    Ok(result)
}
