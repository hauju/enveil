use dioxus::prelude::*;
use pilax_core::domain::NewEnvironment;

use crate::app::Route;

#[component]
fn ConfigEditor(mut config: Signal<NewEnvironment>) -> Element {
    let current_config = &*config.read();

    rsx! {
        div { class: "form-control mt-4",
            label { r#for: "name", class: "label",
                span { class: "label-text", "Name" }
                input {
                    placeholder: "Enter environment name",
                    r#type: "text",
                    class: "input input-bordered",
                    name: "name",
                    id: "name",
                    value: "{current_config.name}",
                    oninput: move |evt| {
                        config.write().name = evt.value();
                    },
                }
            }

            label { r#for: "slug", class: "label",
                span { class: "label-text", "Slug" }
                input {
                    placeholder: "Enter environment slug",
                    r#type: "text",
                    class: "input input-bordered",
                    name: "slug",
                    id: "slug",
                    value: "{current_config.slug}",
                    oninput: move |evt| {
                        config.write().slug = evt.value();
                    },
                }
            }
        
        }
    }
}

#[component]
pub fn CreateEnvironmentPage(project_id: String) -> Element {
    let project_id = use_signal(|| project_id);
    let navigator = use_navigator();
    let config = use_signal(|| NewEnvironment {
        name: String::new(),
        slug: String::new(),
    });

    let event_onsubmit = move |event| {
        tracing::warn!("Event: {:?}", event);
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
        div { class: "container px-4",
            form { onsubmit: event_onsubmit,
                h3 { class: "text-lg font-bold", "Create new Environment" }
                ConfigEditor { config }
                div { class: "flex mt-5 gap-4",
                    input {
                        class: "btn btn-primary",
                        r#type: "submit",
                        value: "Create",
                    }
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
