use dioxus::prelude::*;

use crate::backend;

#[component]
pub fn FilesDetailsPage(project_id: String, file_id: String) -> Element {
    let _project_id = use_signal(|| project_id);
    let file_id = use_signal(|| file_id);
    let mut signal_file = use_signal(|| None);

    let _fetch_file = use_resource(move || async move {
        let result = backend::get_file(file_id()).await;
        tracing::info!("Fetching file...");
        if let Ok(file) = result {
            signal_file.set(Some(file));
        }
    });

    rsx! {
        div { class: "border-1 rounded-lg border-gray-300 bg-base-200 mb-4 p-4",
            div { class: "flex justify-between mb-4",
                h2 { class: "text-2xl font-bold", "File Details" }
            }
            div { class: "",
                if let Some(file) = signal_file() {
                    p { "File Name: {file.name}" }
                    p { "File Path: {file.path}" }
                    p { "Note: {file.note}" }
                }
            }
        }

        div { class: "border-1 rounded-lg border-gray-300 bg-base-200 mb-4 p-4",
            div { class: "flex justify-between mb-4",
                h2 { class: "text-2xl font-bold", "File Content" }
            }
            fieldset { class: "fieldset",
                legend { class: "fieldset-legend", "config.toml" }
                if let Some(file) = signal_file() {
                    textarea { class: "textarea h-52 w-full code", {file.value} }
                }
                div { class: "fieldset-label", "Optional" }
            
            }
        }

        // Linked secrets
        div { class: "border-1 rounded-lg border-gray-300 bg-base-200 mb-4 p-4",
            p { "TBD..." }
        }
    }
}
