use dioxus::prelude::*;
use dioxus_free_icons::{icons::bs_icons::BsAppIndicator, Icon};

use crate::router::Route;

#[component]
pub fn Navbar() -> Element {
    rsx! {
        div { class: "navbar bg-gray-800 border-b border-base-200 sticky top-0 z-50 px-4 shadow-sm",
            div { class: "flex-1",
                Link {
                    to: Route::Home {},
                    class: "btn btn-ghost normal-case text-xl",
                    img {
                        src: "https://flowbite.s3.amazonaws.com/logo.svg",
                        class: "mr-3 h-8",
                        alt: "Flowbite Logo",
                    }
                    span { "PILEA" }
                }
            }
            div { class: "flex-none",
                Link {
                    to: Route::Dashboard {},
                    class: "btn btn-ghost btn-circle",
                    button {
                        class: "btn btn-ghost btn-circle",
                        "data-dropdown-toggle": "notification-dropdown",
                        Icon { icon: BsAppIndicator }
                    
                    }
                }
            
            }
        }
        Outlet::<Route> {}
    }
}
