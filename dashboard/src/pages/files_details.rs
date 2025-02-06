use dioxus::prelude::*;
use dioxus_free_icons::{icons::bs_icons::BsFileEarmarkText, Icon};
use pilax_core::domain::{File, FileExtension};

use crate::router::Route;

#[component]
pub fn FilesDetailsPage(project_id: String, file_id: String) -> Element {
    let project_id = use_signal(|| project_id);

    rsx! {
        div { class: "border-1 rounded-lg border-gray-300 bg-base-200 mb-4 p-4",
            div { class: "flex justify-between mb-4",
                h2 { class: "text-2xl font-bold", "File Details" }
            }
            div { class: "flex items-center",
                Icon { class: "size-7", icon: BsFileEarmarkText }
                h3 { class: "text-xl font-bold ml-2", "File Name" }
            }
            div { class: "flex items-center",
                Icon { class: "size-7", icon: BsFileEarmarkText }
                h3 { class: "text-xl font-bold ml-2", "File Path" }
            }
            div { class: "flex items-center",
                Icon { class: "size-7", icon: BsFileEarmarkText }
                h3 { class: "text-xl font-bold ml-2", "File Extension" }
            }
        }

        // Linked secrets
        div { class: "border-1 rounded-lg border-gray-300 bg-base-200 mb-4 p-4",
            p { "TBD..." }
        }
    }
}
