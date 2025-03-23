use dioxus::prelude::*;

#[component]
pub fn Hero() -> Element {
    rsx! {
        section { class: "bg-base-100",
            div { class: "container mx-auto px-4 py-8 lg:py-16",
                div { class: "grid lg:grid-cols-12 lg:gap-8 xl:gap-0",
                    div { class: "lg:col-span-7 place-self-center",
                        h1 { class: "text-4xl md:text-5xl xl:text-6xl font-extrabold mb-4 text-base-content",
                            "Secret and Config management for"
                            mark { class: "px-2 text-white bg-blue-600 rounded-sm", "control" }
                            "developers"
                        }
                        p { class: "text-lg lg:text-xl mb-6 lg:mb-8 text-base-content/70",
                            "From checkout to global sales tax compliance, companies around the world use Flowbite to simplify their payment stack."
                        }
                        div { class: "flex flex-wrap gap-4",
                            a { href: "#", class: "btn btn-primary",
                                "Get started"
                                svg {
                                    class: "w-5 h-5 ml-2",
                                    fill: "currentColor",
                                    view_box: "0 0 20 20",
                                    xmlns: "http://www.w3.org/2000/svg",
                                    path {
                                        fill_rule: "evenodd",
                                        d: "M10.293 3.293a1 1 0 011.414 0l6 6a1 1 0 010 1.414l-6 6a1 1 0 01-1.414-1.414L14.586 11H3a1 1 0 110-2h11.586l-4.293-4.293a1 1 0 010-1.414z",
                                        clip_rule: "evenodd",
                                    }
                                }
                            }
                            a { href: "#", class: "btn btn-outline", "Speak to Sales" }
                        }
                    }
                    div { class: "hidden lg:flex lg:col-span-5 lg:mt-0",
                        img {
                            src: "https://flowbite.s3.amazonaws.com/blocks/marketing-ui/hero/phone-mockup.png",
                            alt: "mockup",
                            class: "w-full",
                        }
                    }
                }
            }
        }
    }
}
