use dioxus::prelude::*;
use pilax_core::domain::ProjectToCreate;

use crate::{backend, router::Route};

#[component]
pub fn CreateProject() -> Element {
    let config = use_signal(|| ProjectToCreate {
        name: String::new(),
        description: None,
    });

    rsx! {
        div { class: "container px-4",
            form {
                onsubmit: move |event| {
                    tracing::warn!("Event: {:?}", event);
                    let config = config();
                    async move {
                        let result = backend::create_new_project(config).await;
                        match result {
                            Ok(project_id) => {
                                tracing::info!("Project created successfully");
                                tracing::info!("Project ID: {}", project_id);
                                let nav = use_navigator();
                                nav.push(Route::Dashboard {});
                            }
                            Err(err) => {
                                tracing::error!("Error creating project: {:?}", err);
                            }
                        }
                    }
                },

                h3 { class: "text-lg font-bold", "Create New Project" }
                ConfigEditor { config }
                div { class: "flex mt-5 gap-4",
                    input {
                        class: "btn btn-primary",
                        r#type: "submit",
                        value: "Create",
                    }
                    Link { class: "btn btn-neutral", to: Route::Dashboard {}, "Cancel" }
                }
            }
        }
    }
}

#[component]
fn ConfigEditor(mut config: Signal<ProjectToCreate>) -> Element {
    let current_config = &*config.read();

    rsx! {

        div { class: "form-control mt-4",
            label { r#for: "name", class: "label",
                span { class: "label-text", "Project Name" }
            }
            input {
                placeholder: "Enter project name",
                r#type: "text",
                class: "input input-bordered",
                name: "name",
                id: "name",
                value: "{current_config.name}",
                disabled: false,
                oninput: move |evt| {
                    config.write().name = evt.value();
                },
            }
        }
    }
}
