use dioxus::prelude::*;
use pilax_core::domain::{Project, UpdatedProject};

use crate::app::Route;

#[component]
pub fn ProjectSettingsPage(project_id: String) -> Element {
    let mut project_signal: Signal<Option<Project>> = use_signal(|| None);
    let project_id_signal = use_signal(|| project_id.clone());
    let mut updated_project = use_signal(|| UpdatedProject {
        name: None,
        description: None,
    });

    let fetch_project = use_resource(move || get_project(project_id.clone()));

    use_effect(move || {
        let fetch = &fetch_project();
        if let Some(Ok(project)) = fetch {
            project_signal.set(Some(project.clone()));
        }
    });

    let event_update_project = move |_| async move {
        if let Ok(()) =
            update_project(project_id_signal().clone(), updated_project.read().clone()).await
        {
            tracing::info!("Project updated");
            tracing::debug!("Add toast notification, that project was updated");
        }
    };

    let event_delete_project = move |_| async move {
        tracing::info!("Deleting project...");
        if let Ok(()) = delete_project(project_id_signal()).await {
            tracing::info!("Project deleted");
            tracing::debug!("Add toast notification, that project was deleted");
            let navigator = use_navigator();
            navigator.push(Route::Dashboard {});
        }
    };

    rsx! {
        div { class: "border-2 border-dashed rounded-lg border-gray-300 h-96 mb-4",
            div { class: "p-4",
                h2 { class: "text-2xl font-bold", "Project Settings" }
                if let Some(project) = &project_signal() {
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
                            value: "{project.name}",
                            disabled: false,
                            oninput: move |evt| {
                                updated_project.write().name = Some(evt.value());
                            },
                        }
                    }
                    div { class: "flex mt-5 gap-4",
                        button {
                            class: "btn btn-secondary",
                            onclick: event_update_project,
                            "Save"
                        }
                    }
                }
                button {
                    class: "btn btn-error mr-4",
                    "onclick": "modal_delete_project.showModal()",
                    "Delete Project"
                }
                dialog { class: "modal", id: "modal_delete_project",
                    form { method: "dialog",
                        div { class: "modal-box text-center",
                            button { class: "btn btn-sm btn-circle btn-ghost absolute right-2 top-2",
                                "✕"
                            }
                            svg {
                                "fill": "currentColor",
                                "viewBox": "0 0 20 20",
                                class: "w-11 h-11 text-gray-400 mx-auto mb-3.5",
                                path {
                                    "fill-rule": "evenodd",
                                    "d": "M9 2a1 1 0 00-.894.553L7.382 4H4a1 1 0 000 2v10a2 2 0 002 2h8a2 2 0 002-2V6a1 1 0 100-2h-3.382l-.724-1.447A1 1 0 0011 2H9zM7 8a1 1 0 012 0v6a1 1 0 11-2 0V8zm5-1a1 1 0 00-1 1v6a1 1 0 102 0V8a1 1 0 00-1-1z",
                                    "clip-rule": "evenodd",
                                }
                            }
                            p { class: "mb-4 text-gray-500",
                                "Are you sure you want to delete this project?"
                            }
                            div { class: "modal-action",
                                button { class: "btn btn-neutral btn-outline", "No, cancel" }
                                button {
                                    class: "btn btn-error",
                                    onclick: event_delete_project,
                                }
                                "Yes, I'm sure"
                            
                            }
                        }
                    }
                }
            }
        }
    }
}

#[server(GetProject)]
async fn get_project(project_id: String) -> Result<Project, ServerFnError> {
    tracing::info!("Fetching project...");
    let url = format!("http://localhost:3000/projects/{}", project_id);
    let result = reqwest::get(url).await.unwrap().json::<Project>().await?;

    Ok(result)
}

#[server(UpdateProject)]
async fn update_project(
    project_id: String,
    updated_project: UpdatedProject,
) -> Result<(), ServerFnError> {
    tracing::info!("Updating project...");
    let url = format!("http://localhost:3000/projects/{}", project_id);
    let client = reqwest::Client::new();
    let _result = client.patch(url).json(&updated_project).send().await?;

    Ok(())
}

#[server(DeleteProject)]
async fn delete_project(project_id: String) -> Result<(), ServerFnError> {
    tracing::info!("Deleting project...");
    let url = format!("http://localhost:3000/projects/{}", project_id);
    let client = reqwest::Client::new();
    let _result = client.delete(url).send().await?;

    Ok(())
}
