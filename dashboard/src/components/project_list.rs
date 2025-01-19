use dioxus::prelude::*;
use dioxus_free_icons::{
    icons::{
        bs_icons::{BsCheck, BsPlus, BsSearch},
        fi_icons::FiCheck,
    },
    Icon,
};
use pilax_core::domain::Project;

use crate::app::Route;

#[component]
pub fn ProjectList() -> Element {
    let mut projects = use_resource(|| async move {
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
                Link { class: "btn btn-primary", to: Route::Home {},
                    Icon { icon: BsPlus }
                    "Add new Project"
                }
            }
            ul { class: "list bg-base-300 rounded-box shadow-md",
                for project in response.iter() {
                    Link { to: Route::Home {},
                        li { class: "list-row",
                            div {
                                div { class: "uppercase font-semibold", "{project.name}" }
                                div { class: "text-xs opacity-60", "{project.description}" }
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

    // rsx!(
    //     ul { class: "list bg-base-300 rounded-box shadow-md",
    //         a { href: "https://dioxuslabs.com/learn/0.6/",
    //             li { class: "list-row",
    //                 div {
    //                     img {
    //                         src: "https://img.daisyui.com/images/profile/demo/1@94.webp",
    //                         class: "size-10 rounded-box",
    //                     }
    //                 }
    //                 div {
    //                     div { class: "uppercase font-semibold", "Pilea" }
    //                     div { class: "text-xs opacity-60", "My project description..." }
    //                 }
    //                 button {
    //                     class: "btn btn-square btn-ghost z-10",
    //                     onclick: |_| {
    //                         tracing::info!("Clicked on Dio Lupa");
    //                         println!("Clicked on Dio Lupa");
    //                     },
    //                     svg {
    //                         "viewBox": "0 0 24 24",
    //                         xmlns: "http://www.w3.org/2000/svg",
    //                         class: "size-[1.2em]",
    //                         g {
    //                             "stroke-linecap": "round",
    //                             fill: "none",
    //                             "stroke-linejoin": "round",
    //                             stroke: "currentColor",
    //                             "stroke-width": "2",
    //                             path { d: "M6 3L20 12 6 21 6 3z" }
    //                         }
    //                     }
    //                 }
    //                 button { class: "btn btn-square btn-ghost",
    //                     svg {
    //                         xmlns: "http://www.w3.org/2000/svg",
    //                         "viewBox": "0 0 24 24",
    //                         class: "size-[1.2em]",
    //                         g {
    //                             fill: "none",
    //                             stroke: "currentColor",
    //                             "stroke-width": "2",
    //                             "stroke-linecap": "round",
    //                             "stroke-linejoin": "round",
    //                             path { d: "M19 14c1.49-1.46 3-3.21 3-5.5A5.5 5.5 0 0 0 16.5 3c-1.76 0-3 .5-4.5 2-1.5-1.5-2.74-2-4.5-2A5.5 5.5 0 0 0 2 8.5c0 2.3 1.5 4.05 3 5.5l7 7Z" }
    //                         }
    //                     }
    //                 }
    //             }
    //         }
    //         li { class: "list-row",
    //             div {
    //                 img {
    //                     src: "https://img.daisyui.com/images/profile/demo/4@94.webp",
    //                     class: "size-10 rounded-box",
    //                 }
    //             }
    //             div {
    //                 div { "OXIDT" }
    //                 div { class: "text-xs uppercase font-semibold opacity-60", "Bears of a fever" }
    //             }
    //             button { class: "btn btn-square btn-ghost",
    //                 svg {
    //                     xmlns: "http://www.w3.org/2000/svg",
    //                     "viewBox": "0 0 24 24",
    //                     class: "size-[1.2em]",
    //                     g {
    //                         "stroke-linecap": "round",
    //                         "stroke-linejoin": "round",
    //                         stroke: "currentColor",
    //                         "stroke-width": "2",
    //                         fill: "none",
    //                         path { d: "M6 3L20 12 6 21 6 3z" }
    //                     }
    //                 }
    //             }
    //             button { class: "btn btn-square btn-ghost",
    //                 svg {
    //                     xmlns: "http://www.w3.org/2000/svg",
    //                     "viewBox": "0 0 24 24",
    //                     class: "size-[1.2em]",
    //                     g {
    //                         stroke: "currentColor",
    //                         "stroke-linejoin": "round",
    //                         "stroke-width": "2",
    //                         "stroke-linecap": "round",
    //                         fill: "none",
    //                         path { d: "M19 14c1.49-1.46 3-3.21 3-5.5A5.5 5.5 0 0 0 16.5 3c-1.76 0-3 .5-4.5 2-1.5-1.5-2.74-2-4.5-2A5.5 5.5 0 0 0 2 8.5c0 2.3 1.5 4.05 3 5.5l7 7Z" }
    //                     }
    //                 }
    //             }
    //         }
    //         li { class: "list-row",
    //             div {
    //                 img {
    //                     src: "https://img.daisyui.com/images/profile/demo/3@94.webp",
    //                     class: "size-10 rounded-box",
    //                 }
    //             }
    //             div {
    //                 div { "Sabrino Gardener" }
    //                 div { class: "text-xs uppercase font-semibold opacity-60", "Cappuccino" }
    //             }
    //             button { class: "btn btn-square btn-ghost",
    //                 svg {
    //                     "viewBox": "0 0 24 24",
    //                     xmlns: "http://www.w3.org/2000/svg",
    //                     class: "size-[1.2em]",
    //                     g {
    //                         "stroke-width": "2",
    //                         fill: "none",
    //                         stroke: "currentColor",
    //                         "stroke-linejoin": "round",
    //                         "stroke-linecap": "round",
    //                         path { d: "M6 3L20 12 6 21 6 3z" }
    //                     }
    //                 }
    //             }
    //             button { class: "btn btn-square btn-ghost",
    //                 svg {
    //                     xmlns: "http://www.w3.org/2000/svg",
    //                     "viewBox": "0 0 24 24",
    //                     class: "size-[1.2em]",
    //                     g {
    //                         "stroke-linejoin": "round",
    //                         fill: "none",
    //                         stroke: "currentColor",
    //                         "stroke-linecap": "round",
    //                         "stroke-width": "2",
    //                         path { d: "M19 14c1.49-1.46 3-3.21 3-5.5A5.5 5.5 0 0 0 16.5 3c-1.76 0-3 .5-4.5 2-1.5-1.5-2.74-2-4.5-2A5.5 5.5 0 0 0 2 8.5c0 2.3 1.5 4.05 3 5.5l7 7Z" }
    //                     }
    //                 }
    //             }
    //         }
    //     }
    // )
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

#[server(CreateNewProject)]
async fn create_new_project() -> Result<String, ServerFnError> {
    tracing::info!("Create new project");

    Ok(String::from("Project created"))
}
