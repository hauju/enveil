use dioxus::prelude::*;
use dioxus_free_icons::{icons::fi_icons::FiCheck, Icon};

#[derive(PartialEq, Clone, Props)]
pub struct PricingCardProps {
    pub title: String,
    pub badge: Option<String>,
    pub price: String,
    pub features: Vec<String>,
}

#[component]
pub fn PricingCard(props: PricingCardProps) -> Element {
    rsx! {

        div { class: "card w-96 bg-base-300 shadow-sm",
            div { class: "card-body",
                if let Some(badge) = &props.badge {
                    span { class: "badge badge-xs badge-warning", "{badge}" }
                }
                div { class: "flex justify-between",
                    h2 { class: "text-3xl font-bold", {props.title} }
                    span { class: "text-xl", {props.price} }
                }
                ul { class: "mt-6 flex flex-col gap-2 text-xs",
                    for feature in props.features.iter() {
                        li { class: "join gap-2",
                            Icon {
                                class: "size-4",
                                fill: "green",
                                icon: FiCheck,
                            }
                            span { "{feature}" }
                        }
                    }
                    li {
                        svg {
                            fill: "none",
                            stroke: "currentColor",
                            xmlns: "http://www.w3.org/2000/svg",
                            "viewBox": "0 0 24 24",
                            class: "size-4 me-2 inline-block text-success",
                            path {
                                "stroke-width": "2",
                                "stroke-linejoin": "round",
                                "stroke-linecap": "round",
                                d: "M5 13l4 4L19 7",
                            }
                        }
                        span { "AI-driven image enhancements" }
                    }
                    li { class: "opacity-50",
                        svg {
                            xmlns: "http://www.w3.org/2000/svg",
                            "viewBox": "0 0 24 24",
                            fill: "none",
                            stroke: "currentColor",
                            class: "size-4 me-2 inline-block text-base-content/50",
                            path {
                                d: "M5 13l4 4L19 7",
                                "stroke-linecap": "round",
                                "stroke-linejoin": "round",
                                "stroke-width": "2",
                            }
                        }
                        span { class: "line-through", "Seamless cloud integration" }
                    }
                    li { class: "opacity-50",
                        svg {
                            "viewBox": "0 0 24 24",
                            fill: "none",
                            xmlns: "http://www.w3.org/2000/svg",
                            stroke: "currentColor",
                            class: "size-4 me-2 inline-block text-base-content/50",
                            path {
                                "stroke-linejoin": "round",
                                "stroke-width": "2",
                                "stroke-linecap": "round",
                                d: "M5 13l4 4L19 7",
                            }
                        }
                        span { class: "line-through", "Real-time collaboration tools" }
                    }
                }
                div { class: "mt-6",
                    button { class: "btn btn-primary btn-block", "Subscribe" }
                }
            }
        }
    }
}
