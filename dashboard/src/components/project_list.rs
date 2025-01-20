use dioxus::prelude::*;
use dioxus_free_icons::{
    icons::bs_icons::{BsJournal, BsPlus, BsSearch, BsStar},
    Icon,
};
use pilax_core::domain::Project;

use crate::app::Route;

#[component]
pub fn ProjectList() -> Element {
    let projects = use_resource(|| async move {
        let response = get_projects().await;
        response
    });
    match &*projects.read_unchecked() {
        Some(Ok(response)) => rsx! {
            // button {
            //     class: "btn btn-primary items-right",
            //     onclick: move |_| projects.restart(),
            //     "Create new project"
            // }
            // Add a button on the right side of the page
            div { class: "mb-4 flex justify-between",

                label { class: "input",
                    Icon { icon: BsSearch }
                    input {
                        placeholder: "Search",
                        r#type: "search",
                        class: "grow",
                    }
                    kbd { class: "kbd kbd-sm", "⌘" }
                    kbd { class: "kbd kbd-sm", "K" }
                }
                Link { class: "btn btn-primary", to: Route::NewProjectPage {},
                    Icon { icon: BsPlus }
                    "Add new Project"
                }
            }
            ul { class: "list bg-base-100 rounded-box shadow-md",
                for project in response.iter() {
                    Link {
                        to: Route::ProjectPage {
                            project_id: project.id.clone(),
                        },
                        li { class: "list-row hover:bg-gray-800",
                            div { class: "flex items-center",
                                Icon { class: "size-7", icon: BsJournal }
                            }
                            div {
                                div { class: "uppercase font-semibold", "{project.name}" }
                                div { class: "text-xs opacity-60", "{project.description}" }
                            }
                            // Prevent the Link from being clicked on button click
                            button {
                                class: "btn btn-square btn-ghost z-30",
                                onclick: |e| {
                                    e.stop_propagation();
                                    tracing::info!("Clicked on Dio Lupa");
                                    println!("Clicked on Dio Lupa");
                                },
                                Icon { class: "size-6", icon: BsStar }
                            }
                        }
                    }
                }
            }
        },
        Some(Err(_)) => rsx! {
            div { "Loading projects failed" }
        },
        None => rsx! {
            div { "Loading projects..." }
        },
    }
}

#[server(GetProjects)]
async fn get_projects() -> Result<Vec<Project>, ServerFnError> {
    tracing::info!("Fetching projects...");
    let result = reqwest::get("http://localhost:3000/projects")
        .await
        .unwrap()
        .json::<Vec<Project>>()
        .await?;

    Ok(result)
}
