use dioxus::prelude::*;
use dioxus_free_icons::{icons::bs_icons::BsFileEarmarkText, Icon};
use pilax_core::domain::FileExtension;

use crate::{backend, components::FeedbackTable, router::Route};

#[component]
pub fn FeedbackPage() -> Element {
    //let project_id = use_signal(|| project_id);

    rsx! {
        div { class: "border-1 rounded-lg border-gray-300 bg-base-200 mb-4 p-4",
            div { class: "flex justify-between mb-4", FeedbackTable {} }
        }
    }
}
