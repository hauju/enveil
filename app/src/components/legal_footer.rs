use dioxus::prelude::*;

use crate::company::COMPANY;
use crate::routes::Route;

/// Reuse in public, authentication and application layouts.
#[component]
pub fn LegalFooter() -> Element {
    rsx! {
        footer { class: "border-t border-base-300 bg-base-100 px-4 py-6 text-center text-xs text-base-content/70",
            // Hidden until src/company.rs has the real name, so the placeholder never ships.
            if !COMPANY.business_name.starts_with('[') {
                p { class: "mb-3 break-words", "{COMPANY.business_name}" }
            }
            nav { "aria-label": crate::i18n::tr("Legal"), class: "flex flex-wrap justify-center gap-x-4 gap-y-2",
                Link { to: Route::Impressum {}, class: "link link-hover py-2", {crate::i18n::tr("Impressum")} }
                Link { to: Route::Terms {}, class: "link link-hover py-2", {crate::i18n::tr("Terms")} }
                Link { to: Route::Privacy {}, class: "link link-hover py-2", {crate::i18n::tr("Privacy")} }
            }
        }
    }
}
