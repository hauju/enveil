use dioxus::prelude::*;
use dioxus_free_icons::{icons::bs_icons::BsCode, Icon};

#[component]
pub fn Footer() -> Element {
    rsx! {
        footer { class: "footer footer-vertical sm:footer-horizontal bg-base-200 text-base-content p-10",
            aside {
                // TODO : Replace with logo
                Icon { icon: BsCode, height: 30, width: 30 }
                p {
                    "OXIDT"
                    br {}
                    "Made with ❤ and Rust 🦀"
                }
            }
            nav {
                h6 { class: "footer-title", "Services" }
                a { class: "link link-hover", "Branding" }
                a { class: "link link-hover", "Design" }
                a { class: "link link-hover", "Marketing" }
                a { class: "link link-hover", "Advertisement" }
            }
            nav {
                h6 { class: "footer-title", "Company" }
                a { class: "link link-hover", "About us" }
                a { class: "link link-hover", "Contact" }
            }
            nav {
                h6 { class: "footer-title", "Legal" }
                a { class: "link link-hover", "Terms of use" }
                a { class: "link link-hover", "Privacy policy" }
                a { class: "link link-hover", "Cookie policy" }
            }
        }
    }
}
