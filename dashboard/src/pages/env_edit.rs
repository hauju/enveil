use dioxus::prelude::*;
use pilax_core::domain::{Environment, EnvironmentToUpdate};

use crate::{models::UpdatedEnvironmentModel, router::Route};

#[component]
pub fn EditEnvironmentPage(project_id: String, environment_id: String) -> Element {
    let navigator = use_navigator();
    let project_id = use_signal(|| project_id);
    let env_id = use_signal(|| environment_id);

    let mut env_signal: Signal<Option<Environment>> = use_signal(|| None);
    let mut updated_environment = use_signal(|| UpdatedEnvironmentModel {
        name: String::new(),
        slug: String::new(),
    });

    let _fetch_environment = use_resource(move || async move {
        let result = get_environment(env_id()).await;
        tracing::info!("Fetching environments...");
        if let Ok(env) = result {
            env_signal.set(Some(env.clone()));
            updated_environment.write().name = env.name.clone();
            updated_environment.write().slug = env.slug.clone();
        }
    });

    let onsubmit_save = move |_| {
        let updated_env = updated_environment();
        async move {
            tracing::info!("Updating env for id {:?}", env_id());
            let result = update_environment(env_id(), updated_env).await;
            match result {
                Ok(_) => {
                    tracing::info!("Environment updated successfully");
                    navigator.push(Route::ProjectSettingsPage {
                        project_id: project_id(),
                    });
                }
                Err(err) => {
                    tracing::error!("Error updating env: {:?}", err);
                }
            }
        }
    };

    rsx! {
        div { class: "border-1 rounded-lg border-gray-300 bg-base-200 mb-4 p-4",
            h1 { class: "text-2xl font-bold mb-4", "Edit Environment" }
            if let Some(environment) = &env_signal() {
                form { onsubmit: onsubmit_save,
                    div { class: "form-control",
                        fieldset { class: "fieldset",
                            legend { class: "fieldset-legend", "Name" }
                            input {
                                placeholder: "Name",
                                r#type: "text",
                                class: "input",
                                name: "name",
                                value: environment.name.clone(),
                                oninput: move |evt| {
                                    updated_environment.write().name = evt.value();
                                },
                            }
                        }
                        fieldset { class: "fieldset",
                            legend { class: "fieldset-legend", "Slug" }
                            input {
                                placeholder: "Slug",
                                r#type: "text",
                                class: "input",
                                name: "slug",
                                value: environment.slug.clone(),
                                oninput: move |evt| {
                                    updated_environment.write().slug = evt.value();
                                },
                            }
                        }
                    
                    }
                    div { class: "flex mt-5 gap-4",
                        button { class: "btn btn-primary", r#type: "submit", "Save" }
                        Link {
                            class: "btn btn-neutral",
                            to: Route::ProjectSettingsPage {
                                project_id: project_id(),
                            },
                            "Cancel"
                        }
                    }
                }
            }
        }
    }
}

#[server(GetEnvironment)]
async fn get_environment(environment_id: String) -> Result<Environment, ServerFnError> {
    tracing::info!("Fetching environment...");
    let url = format!("http://localhost:3000/environments/{}", environment_id);
    let result = reqwest::get(url)
        .await
        .unwrap()
        .json::<Environment>()
        .await?;

    Ok(result)
}

#[server(UpdateEnvironment)]
async fn update_environment(
    environment_id: String,
    updated_environment: UpdatedEnvironmentModel,
) -> Result<(), ServerFnError> {
    tracing::info!("Updating environment...");
    let url = format!("http://localhost:3000/environments/{}", &environment_id);
    let req = EnvironmentToUpdate {
        environment_id,
        name: updated_environment.name,
        slug: updated_environment.slug,
    };
    let client = reqwest::Client::new();
    let _result = client.patch(url).json(&req).send().await?;

    Ok(())
}
