use dioxus::prelude::*;

use crate::router::Route;

#[component]
pub fn NotFound(route: Vec<String>) -> Element {
    rsx! {
        section { class: "bg-base-100",
            div { class: "container flex items-center min-h-screen px-6 py-12 mx-auto",
                div { class: "flex flex-col items-center max-w-sm mx-auto text-center",
                    p { class: "text-sm font-medium text-blue-500 dark:text-blue-400",
                        "404 error"
                    }
                    h1 { class: "mt-3 text-2xl font-semibold text-neutral dark:text-white md:text-3xl",
                        "Page not found"
                    }
                    p { class: "mt-4 text-neutral dark:text-gray-400",
                        "The page you are looking for doesn't exist. Here are some helpful links:"
                    }
                    div { class: "flex items-center w-full mt-6 gap-x-3 shrink-0 sm:w-auto",
                        Link { to: Route::Home {},
                            button { class: "btn btn-outline btn-neutral dark:btn-dark",
                                svg {
                                    xmlns: "http://www.w3.org/2000/svg",
                                    stroke: "currentColor",
                                    view_box: "0 0 24 24",
                                    fill: "none",
                                    stroke_width: "1.5",
                                    class: "w-5 h-5 rtl:rotate-180",
                                    path {
                                        "stroke-linecap": "round",
                                        "stroke-linejoin": "round",
                                        "d": "M6.75 15.75L3 12m0 0l3.75-3.75M3 12h18",
                                    }
                                }
                                span { "Go home" }
                            }
                        }
                    }
                }
            }
        }
    }
}
