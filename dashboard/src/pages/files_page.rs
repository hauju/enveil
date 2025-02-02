use dioxus::prelude::*;
use dioxus_free_icons::{icons::bs_icons::BsFileEarmarkText, Icon};
use pilax_core::domain::{File, FileExtension};

use crate::{app::Route, components::StripePricingCard};

#[component]
pub fn FilesPage(project_id: String) -> Element {
    let project_id = use_signal(|| project_id);

    let mut files_signal = use_signal(Vec::new);
    let fetch_files = use_resource(move || get_files(project_id()));
    use_effect(move || {
        tracing::info!("Fetching files...");
        if let Some(Ok(files)) = fetch_files() {
            files_signal.set(files.clone());
        }
    });

    rsx! {
        div { class: "border-1 rounded-lg border-gray-300 bg-base-200 mb-4 p-4",
            div { class: "flex justify-between mb-4",
                h2 { class: "text-2xl font-bold", "Testspace" }
            }
            StripePricingCard {}
            div { class: "flex justify-between mb-4",
                h2 { class: "text-2xl font-bold", "Files" }
            }
            ul { class: "list bg-base-100 rounded-box shadow-md",
                for file in files_signal() {
                    Link { to: Route::Home {},
                        li { class: "list-row hover:bg-gray-800",
                            div { class: "flex items-center",
                                Icon { class: "size-7", icon: BsFileEarmarkText }
                            }

                            div { class: "w-80",
                                div { class: "uppercase font-semibold", {file.name} }
                                div { class: "text-xs opacity-60", {file.path} }
                            
                            }

                            div { class: "flex items-center",
                                ExtensionBadge { extension: file.extension }
                            }
                        }
                    }
                }
            }
        
        }
    }
}

#[component]
pub fn ExtensionBadge(extension: FileExtension) -> Element {
    match extension {
        FileExtension::Env => rsx! {
            div { class: "badge badge-neutral", "Env" }
        },
        FileExtension::Json => rsx! {

            div { class: "badge badge-neutral", "Json" }
        },
        FileExtension::Toml => rsx! {

            div { class: "badge badge-neutral", "Toml" }
        },
    }
}

#[server(GetFiles)]
pub async fn get_files(project_id: String) -> Result<Vec<File>, ServerFnError> {
    tracing::info!("Fetching files...");

    let url = format!("http://localhost:3000/files?project_id={}", project_id);
    let result = reqwest::get(url).await.unwrap().json::<Vec<File>>().await?;

    Ok(result)
}
