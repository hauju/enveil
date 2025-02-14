use dioxus::prelude::*;
use dioxus_free_icons::{
    icons::bs_icons::{BsPencil, BsPlus, BsTrash},
    Icon,
};
use pilax_core::domain::{Environment, Project, UpdatedProject};

use crate::router::Route;

#[component]
pub fn DangerZone(project_id: Signal<String>) -> Element {
    let navigator = use_navigator();
    let onclick_delete_project = move |_| async move {
        tracing::info!("Deleting project...");
        if let Ok(()) = delete_project(project_id()).await {
            tracing::info!("Project deleted");
            tracing::debug!("Add toast notification, that project was deleted");
            navigator.replace(Route::Dashboard {});
        }
    };

    rsx! {
        dialog { class: "modal", id: "modal_delete_project",
            form { method: "dialog",
                div { class: "modal-box",
                    button { class: "btn btn-sm btn-circle btn-ghost absolute right-2 top-2",
                        "✕"
                    }
                    div { class: "flex gap-2",
                        Icon { icon: BsTrash }
                        h2 { class: "text font-bold", "Delete Project" }
                    }
                    div { class: "text-center p-4",
                        p { class: "mb-4 text-gray-500",
                            "Are you sure you want to delete this project?"
                        }
                        div { class: "flex gap-4 modal-action",
                            button { class: "btn btn-neutral btn-outline", "No, cancel" }
                            button {
                                class: "btn btn-error",
                                onclick: onclick_delete_project,
                                "Yes, I'm sure"
                            }
                        }
                    }
                }
            }
        }
        div { class: "border-1 rounded-lg border-gray-300 bg-base-200 mb-4 p-4",
            h2 { class: "text-2xl font-bold mb-4", "Danger Zone" }
            button {
                class: "btn btn-error mr-4",
                "onclick": "modal_delete_project.showModal()",
                "Delete Project"
            }
        }
    }
}

#[component]
pub fn EnvironmentSettings(project_id: Signal<String>) -> Element {
    let mut environments_signal = use_signal(Vec::new);

    let mut fetch_environments = use_resource(move || async move {
        let result = get_environments(project_id()).await;
        tracing::info!("Fetching environments...");
        if let Ok(environmenets) = result {
            environments_signal.set(environmenets.clone());
        }
    });

    rsx! {
        div { class: "border-1 rounded-lg border-gray-300 bg-base-200 mb-4 p-4",
            div { class: "flex justify-between mb-4",
                h2 { class: "text-2xl font-bold", "Environments" }
                Link {
                    class: "btn btn-primary",
                    to: Route::CreateEnvironmentPage {
                        project_id: project_id(),
                    },
                    Icon { icon: BsPlus }
                    "Add new Environment"
                }
            }
            // Table
            div { class: "overflow-x-auto",
                table { class: "table",
                    thead {
                        tr { class: "bg-base-100",
                            th { "Name" }
                            th { "Slug" }
                            th {}
                        }
                    }
                    tbody {
                        for environment in environments_signal() {
                            tr { class: "bg-base-100",
                                td { {environment.name} }
                                td { {environment.slug} }
                                td { class: "flex gap-4 justify-end",
                                    Link {
                                        class: "btn btn-sm btn-ghost btn-square",
                                        to: Route::EditEnvironmentPage {
                                            project_id: project_id(),
                                            environment_id: environment.id.clone(),
                                        },
                                        Icon { icon: BsPencil }
                                    }

                                    button {
                                        class: "btn btn-sm btn-ghost btn-square",
                                        onclick: move |_| {
                                            tracing::info!("Deleting env id {}", environment.id);
                                            let env_id = environment.id.clone();
                                            async move {
                                                if let Ok(()) = delete_environment(project_id(), env_id).await {
                                                    tracing::info!("Environment deleted");
                                                    tracing::debug!("Add toast notification, that environment was deleted");
                                                    fetch_environments.restart();
                                                }
                                            }
                                        },
                                        Icon { icon: BsTrash }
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

#[component]
pub fn ProjectSettingsPage(project_id: String) -> Element {
    let project_id = use_signal(|| project_id);

    let mut project_signal: Signal<Option<Project>> = use_signal(|| None);
    let mut updated_project = use_signal(|| UpdatedProject {
        name: None,
        description: None,
    });

    let _fetch_project = use_resource(move || async move {
        let result = get_project(project_id()).await;
        tracing::info!("Fetching environments...");
        if let Ok(project) = result {
            project_signal.set(Some(project));
        }
    });

    let event_update_project = move |_| async move {
        if let Ok(()) = update_project(project_id(), updated_project.read().clone()).await {
            tracing::info!("Project updated");
            tracing::debug!("Add toast notification, that project was updated");
        }
    };

    rsx! {
        div { class: "border-1 rounded-lg border-gray-300 bg-base-200 mb-4 p-4",
            h2 { class: "text-2xl font-bold", "Project Settings" }
            if let Some(project) = &project_signal() {
                div { class: "form-control mt-4 flex flex-col",

                    fieldset { class: "fieldset",
                        legend { class: "fieldset-legend", "Name" }
                        input {
                            placeholder: "Project Name",
                            r#type: "text",
                            class: "input",
                            value: "{project.name}",
                            oninput: move |evt| {
                                updated_project.write().name = Some(evt.value());
                            },
                        }
                    }
                    fieldset { class: "fieldset",
                        legend { class: "fieldset-legend", "Description" }
                        textarea {
                            placeholder: "Project Description",
                            // r#type: "text",
                            class: "textarea",
                            value: "{project.description}",
                            oninput: move |evt| {
                                updated_project.write().description = Some(evt.value());
                            },
                        }
                    }
                
                }
                div { class: "flex mt-5 gap-4",
                    button {
                        class: "btn btn-primary",
                        onclick: event_update_project,
                        "Save"
                    }
                }
            }
        
        }

        EnvironmentSettings { project_id }
        DangerZone { project_id }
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

#[server(GetEnvironments)]
pub async fn get_environments(project_id: String) -> Result<Vec<Environment>, ServerFnError> {
    tracing::info!("Fetching environments...");
    let url = format!(
        "http://localhost:3000/environments?project_id={}",
        project_id
    );
    let result = reqwest::get(url)
        .await
        .unwrap()
        .json::<Vec<Environment>>()
        .await?;

    Ok(result)
}

#[server(DeleteEnvironment)]
async fn delete_environment(
    project_id: String,
    environment_id: String,
) -> Result<(), ServerFnError> {
    tracing::info!("Deleting environment...");
    let url = format!(
        "http://localhost:3000/environments/{}?project_id={}",
        environment_id, project_id
    );
    let client = reqwest::Client::new();
    let _result = client.delete(url).send().await?;

    Ok(())
}
