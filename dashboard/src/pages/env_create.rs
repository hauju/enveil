use dioxus::prelude::*;
use pilax_core::domain::NewEnvironment;

use crate::router::Route;

#[component]
pub fn CreateEnvironmentPage(project_id: String) -> Element {
    let navigator = use_navigator();
    let project_id = use_signal(|| project_id);
    let mut config = use_signal(|| NewEnvironment {
        name: String::new(),
        slug: String::new(),
    });

    let onsubmit_create = move |_event| {
        let new_env = config();
        async move {
            let result = create_environment_for(project_id(), new_env).await;
            match result {
                Ok(_) => {
                    tracing::info!("Environment created successfully");
                    navigator.push(Route::ProjectSettingsPage {
                        project_id: project_id(),
                    });
                }
                Err(err) => {
                    tracing::error!("Error creating project: {:?}", err);
                }
            }
        }
    };

    rsx! {
        div { class: "border-1 rounded-lg border-gray-300 bg-base-200 mb-4 p-4",
            h3 { class: "text-lg font-bold mb-4", "Create new Environment" }
            form { onsubmit: onsubmit_create,
                div { class: "form-control",
                    fieldset { class: "fieldset",
                        legend { class: "fieldset-legend", "Name" }
                        input {
                            placeholder: "Name",
                            r#type: "text",
                            class: "input",
                            name: "name",
                            value: config().name,
                            oninput: move |evt| {
                                config.write().name = evt.value();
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
                            value: config().slug,
                            oninput: move |evt| {
                                config.write().slug = evt.value();
                            },
                        }
                    }
                
                }
                div { class: "flex mt-5 gap-4",
                    button { class: "btn btn-primary", r#type: "submit", "Create" }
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

#[server(CreateEnvironmentForProject)]
async fn create_environment_for(
    project_id: String,
    new_environment: NewEnvironment,
) -> Result<(), ServerFnError> {
    tracing::info!("Creating environment for project '{}'.", project_id);
    let url = format!(
        "http://localhost:3000/environments?project_id={}",
        project_id
    );
    let client = reqwest::Client::new();
    let _result = client.post(url).json(&new_environment).send().await?;

    Ok(())
}
