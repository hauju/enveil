use dioxus::prelude::*;

/// Shared presentation; each page owns its content and publication metadata.
#[component]
pub fn LegalPage(
    title: &'static str,
    #[props(default)] updated: Option<&'static str>,
    #[props(default = false)] placeholder: bool,
    children: Element,
) -> Element {
    rsx! {
        document::Title { {crate::i18n::tr(title)} }
        div { class: "container mx-auto px-4 py-16 max-w-3xl",
            if placeholder {
                div { class: "alert alert-warning rounded-xl mb-8 text-sm",
                    span { {crate::i18n::tr("Template preview. The operator has not yet published their legal information.")} }
                }
            }
            article { class: "prose max-w-none text-base-content",
                h1 { {crate::i18n::tr(title)} }
                if let Some(date) = updated {
                    p { class: "text-sm text-base-content/60", {crate::i18n::tr("Last updated: {date}").replace("{date}", date)} }
                }
                {children}
            }
        }
    }
}
