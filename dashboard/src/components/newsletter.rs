use dioxus::prelude::*;

#[component]
pub fn Newsletter() -> Element {
    rsx! {
        section { class: "bg-base-100",
            div { class: "container mx-auto py-8 px-4 lg:py-16 lg:px-6",
                div { class: "max-w-md mx-auto text-center",
                    h2 { class: "text-3xl font-bold mb-4 text-base-content",
                        "Sign up for our newsletter"
                    }
                    p { class: "text-lg mb-8 text-base-content/70",
                        "Stay up to date with the roadmap progress, announcements and exclusive discounts feel free to sign up with your email."
                    }
                    form { class: "form-control",
                        div { class: "input-group",
                            div { class: "relative w-full",
                                span { class: "absolute inset-y-0 left-0 flex items-center pl-3 pointer-events-none",
                                    svg {
                                        class: "w-5 h-5 text-base-content/50",
                                        fill: "currentColor",
                                        view_box: "0 0 20 20",
                                        xmlns: "http://www.w3.org/2000/svg",
                                        path { d: "M2.003 5.884L10 9.882l7.997-3.998A2 2 0 0016 4H4a2 2 0 00-1.997 1.884z" }
                                        path { d: "M18 8.118l-8 4-8-4V14a2 2 0 002 2h12a2 2 0 002-2V8.118z" }
                                    }
                                }
                                div { class: "flex gap-0",
                                    input {
                                        class: "input input-bordered w-full pl-10 rounded-r-none",
                                        placeholder: "Enter your email",
                                        r#type: "email",
                                        required: true,
                                    }
                                    button {
                                        r#type: "submit",
                                        class: "btn btn-primary rounded-l-none",
                                        "Subscribe"
                                    }
                                }
                            }
                        }
                        div { class: "mt-4 text-sm text-base-content/70",
                            "We care about the protection of your data. "
                            a { class: "link link-primary", href: "#", "Read our Privacy Policy" }
                            "."
                        }
                    }
                }
            }
        }
    }
}
