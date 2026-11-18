use dioxus::prelude::*;

use crate::routes::Route;

/// The legally required links, as one quiet line rather than a footer band.
#[component]
pub fn LegalLinks() -> Element {
    rsx! {
        nav { "aria-label": crate::i18n::tr("Legal"), class: "legal-links",
            Link { to: Route::Impressum {}, {crate::i18n::tr("Impressum")} }
            Link { to: Route::Terms {}, {crate::i18n::tr("Terms")} }
            Link { to: Route::Privacy {}, {crate::i18n::tr("Privacy")} }
        }
    }
}
