use dioxus::prelude::*;

/// Decorative mark beside the app name. Replace assets/oxidt-logo.svg to rebrand.
#[component]
pub fn BrandLogo(#[props(default = 32)] size: u32) -> Element {
    rsx! {
        img {
            src: crate::BRAND_LOGO,
            alt: "",
            width: size,
            height: size,
            style: "object-fit: contain; flex-shrink: 0;",
        }
    }
}
