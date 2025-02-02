use crate::components::*;
use crate::pages::*;
use dioxus::prelude::*;

#[derive(Debug, Clone, Routable, PartialEq)]
#[rustfmt::skip]
#[allow(clippy::empty_line_after_outer_attr)]
pub enum Route {
    #[layout(Navbar)]
        #[route("/")]
        Home {},
    #[end_layout]
    #[layout(ApplicationShell)]
        #[route("/dashboard")]
        Dashboard {},
        #[route("/projects/new")]
        NewProjectPage {},
        #[route("/subscription")]
        SubscriptionPage {},
    #[end_layout]
    #[layout(ProjectShell)]
        #[route("/projects/:project_id")]
        ProjectPage { project_id: String },
        #[route("/projects/:project_id/settings")]
        ProjectSettingsPage { project_id: String },
        #[route("/projects/:project_id/envs/new")]
        CreateEnvironmentPage { project_id: String },
        #[route("/projects/:project_id/envs/:environment_id")]
        EditEnvironmentPage { project_id: String, environment_id: String },
        #[route("/projects/:project_id/secrets")]
        SecretsPage { project_id: String },
        #[route("/projects/:project_id/files")]
        FilesPage { project_id: String },
    #[end_layout]
    #[route("/:..route")]
    PageNotFound { route: Vec<String> },
}

const FAVICON: Asset = asset!("/assets/favicon.ico");
const TAILWIND_CSS: Asset = asset!("/assets/tailwind.css");

#[derive(Clone)]
pub struct ActiveProject {
    pub id: String,
}

#[component]
pub fn App() -> Element {
    use_context_provider(|| Signal::new(ActiveProject { id: "".to_string() }));
    rsx! {
        document::Link { rel: "icon", href: FAVICON }
        document::Link { rel: "stylesheet", href: TAILWIND_CSS }
        Router::<Route> {}
    }
}

/// Home page
#[component]
fn Home() -> Element {
    rsx! {
        Hero {}
        section { class: "bg-base-100", id: "pricing",
            div { class: "container mx-auto px-4 py-8 lg:py-16",
                div { class: "text-center mb-8 lg:mb-12 max-w-3xl mx-auto",
                    h2 { class: "mb-4 text-4xl font-bold text-base-content",
                        "Designed for business teams like yours"
                    }
                    p { class: "mb-5 text-xl text-base-content/70",
                        "Here at Flowbite we focus on markets where technology, innovation, and capital can unlock long-term value and drive economic growth."
                    }
                }
                div { class: "space-y-8 lg:grid lg:grid-cols-3 sm:gap-6 xl:gap-10 lg:space-y-0",
                    PricingCard {
                        title: "Basic",
                        price: "9€/mo",
                        features: vec![
                            "High-resolution image generation".to_string(),
                            "Customizable style templates".to_string(),
                            "Batch processing capabilities".to_string(),
                        ],
                    }
                    PricingCard {
                        title: "Premium",
                        price: "29€/mo",
                        badge: Some("Most Popular".to_string()),
                        features: vec![
                            "High-resolution image generation".to_string(),
                            "Customizable style templates".to_string(),
                            "Batch processing capabilities".to_string(),
                            "AI-driven image enhancements".to_string(),
                        ],
                    }
                    PricingCard {
                        title: "Enterprise",
                        price: "99€/mo",
                        features: vec![
                            "High-resolution image generation".to_string(),
                            "Customizable style templates".to_string(),
                            "Batch processing capabilities".to_string(),
                            "AI-driven image enhancements".to_string(),
                            "Seamless cloud integration".to_string(),
                            "Real-time collaboration tools".to_string(),
                        ],
                    }
                
                }
            }
        }
        Newsletter {}
        Footer {}
    }
}

/// Dashboard page
#[component]
fn Dashboard() -> Element {
    rsx! {
        div { class: "mb-4 p-4",
            h2 { class: "text-2xl font-bold mb-4", "Projects" }
            ProjectList {}
        }
    }
}

#[component]
fn NewProjectPage() -> Element {
    rsx! {
        CreateProject {}
    }
}

#[component]
fn PageNotFound(route: Vec<String>) -> Element {
    tracing::warn!("attemped to navigate to: {route:?}");
    rsx! {
        NotFound { route }
    }
}

/// Echo component that demonstrates fullstack server functions.
#[component]
fn Echo() -> Element {
    let mut response = use_signal(|| String::new());

    rsx! {
        div { id: "echo",
            h4 { "ServerFn Echo" }
            input {
                placeholder: "Type here to echo...",
                oninput: move |event| async move {
                    let data = echo_server(event.value()).await.unwrap();
                    response.set(data);
                },
            }

            if !response().is_empty() {
                p {
                    "Server echoed: "
                    i { "{response}" }
                }
            }
        }
    }
}

/// Echo the user input on the server.
#[server(EchoServer)]
async fn echo_server(input: String) -> Result<String, ServerFnError> {
    Ok(input)
}
