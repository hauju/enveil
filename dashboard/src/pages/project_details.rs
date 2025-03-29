use dioxus::prelude::*;

use crate::backend;

#[component]
pub fn ProjectPage(project_id: String) -> Element {
    let fetch_project = use_resource(move || backend::get_project(project_id.clone()));

    let details = match &*fetch_project.read_unchecked() {
        Some(Ok(project)) => rsx! {
            p {
                "Project Name: "
                {project.name.clone()}
            }
            p {
                "Description: "
                {project.description.clone()}
            }
        },
        Some(Err(_)) => rsx! {
            div { class: "alert alert-error", "Error fetching project details" }
        },
        None => rsx! {
            div { class: "alert alert-info", "Fetching project details..." }
        },
    };

    rsx! {

        h1 { class: "text-2xl font-bold", "Project Details" }
        {details}
    }
}
