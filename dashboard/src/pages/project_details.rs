use dioxus::prelude::*;
use pilax_core::domain::Project;

#[component]
pub fn ProjectPage(project_id: String) -> Element {
    let fetch_project = use_resource(move || get_project(project_id.clone()));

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
        Some(Err(err)) => rsx! {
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

#[server(GetProject)]
async fn get_project(project_id: String) -> Result<Project, ServerFnError> {
    tracing::info!("Fetching project...");
    let url = format!("http://localhost:3000/projects/{}", project_id);
    let result = reqwest::get(url).await.unwrap().json::<Project>().await?;

    Ok(result)
}
