use crate::app::ActiveProject;
use crate::router::Route;
use dioxus::prelude::*;
use dioxus_free_icons::{icons::bs_icons::*, Icon};

#[component]
pub fn AppNavbar() -> Element {
    rsx! {
        div { class: "navbar bg-gray-800 sticky top-0 z-50 px-4",
            div { class: "flex-none",
                label {
                    r#for: "my-drawer",
                    class: "btn btn-square btn-ghost lg:hidden",
                    Icon { icon: BsList }
                }
            }
            div { class: "flex-1 gap-4",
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
            div { class: "flex-none gap-4",
                div { class: "dropdown dropdown-end",
                    label {
                        tabindex: "0",
                        class: "btn btn-ghost btn-circle avatar",
                        div { class: "w-10 rounded-full",
                            img { src: "https://flowbite.s3.amazonaws.com/blocks/marketing-ui/avatars/michael-gough.png" }
                        }
                    }
                    ul {
                        tabindex: "0",
                        class: "menu menu-compact dropdown-content mt-3 p-2 shadow bg-base-100 rounded-box w-52",
                        li {
                            a { class: "justify-between",
                                "Profile"
                                span { class: "badge", "New" }
                            }
                        }
                        li {
                            a { "Settings" }
                        }
                        li {
                            a { "Logout" }
                        }
                    }
                }
            }
        }
    }
}

#[component]
pub fn AppSidebar(props: ContentProps) -> Element {
    rsx! {
        div { class: "min-h-screen flex flex-col",
            // Drawer and main content
            div { class: "drawer lg:drawer-open flex-grow",
                input {
                    id: "my-drawer",
                    r#type: "checkbox",
                    class: "drawer-toggle",
                }
                div { class: "drawer-content flex flex-col bg-base-300",
                    // Page content here
                    main { class: "flex-1 p-4", Outlet::<Route> {} }
                }
                div { class: "drawer-side lg:drawer-open h-[calc(100vh-64px)] top-16",
                    label { r#for: "my-drawer", class: "drawer-overlay lg:hidden" }
                    div { class: "h-full w-80 bg-gray-800", {props.children} }
                    SidebarFooter {}
                }
            }
        }
    }
}

#[component]
pub fn SidebarFooter() -> Element {
    rsx! {
        div { class: "flex flex-col absolute bottom-0 left-0 p-4 w-full z-20",
            div { class: "flex justify-center space-x-4",
                a {
                    href: "#",
                    target: "_blank",
                    class: "inline-flex justify-center p-2 text-gray-400 rounded btn-ghost",
                    Icon { width: 22, height: 22, icon: BsGithub }
                }
                a {
                    href: "#",
                    target: "_blank",
                    class: "inline-flex justify-center p-2 text-gray-400 rounded btn-ghost",
                    Icon { width: 22, height: 22, icon: BsDiscord }
                }
            }
            div { class: "flex justify-center",
                p { class: "text-xs text-gray-400", "© 2025 OXIDT" }
            }
        }
    }
}

#[derive(PartialEq, Clone, Props)]
pub struct ContentProps {
    pub children: Element,
}

#[component]
pub fn ApplicationShell() -> Element {
    let content = rsx! {
        ul { class: "menu p-4 w-80 text-base-content",
            li {
                Link {
                    to: Route::Home {},
                    class: "flex items-center p-2 text-base font-medium rounded-lg btn-ghost  group",
                    Icon { width: 22, height: 22, icon: BsAppIndicator }
                    span { class: "ml-3", "Overview" }
                }
            }
            li {
                Link {
                    to: Route::Home {},
                    class: "flex items-center p-2 text-base font-medium rounded-lg btn-ghost group",
                    Icon { width: 22, height: 22, icon: BsShieldShaded }
                    span { class: "ml-3", "Audit Log" }
                }
            }
            li {
                Link {
                    to: Route::SubscriptionPage {},
                    class: "flex items-center p-2 text-base font-medium rounded-lg btn-ghost group",
                    Icon { width: 22, height: 22, icon: BsCashCoin }
                    span { class: "ml-3", "Subscription" }
                }
            }
            div { class: "divider" }
            li {
                a {
                    href: "#",
                    target: "_blank",
                    class: "flex items-center p-2 text-base font-medium rounded-lg btn-ghost group",
                    Icon { width: 22, height: 22, icon: BsFileEarmarkText }
                    span { class: "ml-3", "Documentation" }
                }
            }
            li {
                a {
                    href: "#",
                    target: "_blank",
                    class: "flex items-center p-2 text-base font-medium rounded-lg btn-ghost group",
                    Icon { width: 22, height: 22, icon: BsQuestionOctagon }
                    span { class: "ml-3", "Support" }
                }
            }
        }
    };

    rsx! {
        div { class: "min-h-screen flex flex-col",
            AppNavbar {}
            AppSidebar { children: content }
        }
    }
}

#[component]
pub fn ProjectShell() -> Element {
    let mut active_project = use_context::<Signal<ActiveProject>>();

    use_effect(move || {
        let project_id = match use_route::<Route>() {
            Route::ProjectPage { project_id } => project_id,
            Route::ProjectSettingsPage { project_id } => project_id,
            Route::CreateEnvironmentPage { project_id } => project_id,
            Route::EditEnvironmentPage { project_id, .. } => project_id,
            Route::SecretsPage { project_id } => project_id,
            Route::FilesPage { project_id } => project_id,
            Route::FilesDetailsPage { project_id, .. } => project_id,
            _ => {
                tracing::error!("No project ID found.");
                String::new()
            }
        };
        active_project.write().id = project_id.clone();
        tracing::info!("Active project: {:#?}", active_project.read().id);
    });

    // let fetch_project = use_resource(move || get_project(project_id.clone()));

    // use_effect(move || {
    //     let fetch = &*fetch_project.read();
    //     if let Some(Ok(project)) = fetch {
    //         project_signal.set(Some(project.clone()));
    //     }
    // });

    let content = rsx! {
        ul { class: "menu p-4 w-80 text-base-content",
            li {
                Link {
                    to: Route::Dashboard {},
                    class: "flex items-center p-2 text-base font-medium rounded-lg btn-ghost  group",
                    Icon { icon: BsArrowLeft }
                    span { class: "ml-3", "Dashboard" }
                }
            }
            li {
                Link {
                    to: Route::ProjectPage {
                        project_id: active_project().id,
                    },
                    class: "flex items-center p-2 text-base font-medium rounded-lg btn-ghost  group",
                    Icon { icon: BsAppIndicator }
                    span { class: "ml-3", "Project Details" }
                }
            }
            li {
                Link {
                    to: Route::SecretsPage {
                        project_id: active_project().id,
                    },
                    class: "flex items-center p-2 text-base font-medium rounded-lg btn-ghost group",
                    Icon { icon: BsSafe }
                    span { class: "ml-3", "Secrets" }
                }
            }
            li {
                Link {
                    to: Route::FilesPage {
                        project_id: active_project().id,
                    },
                    class: "flex items-center p-2 text-base font-medium rounded-lg btn-ghost group",
                    Icon { width: 22, height: 22, icon: BsFileLock }
                    span { class: "ml-3", "Files" }
                }
            }
            li {
                Link {
                    to: Route::ProjectSettingsPage {
                        project_id: active_project().id,
                    },
                    class: "flex items-center p-2 text-base font-medium rounded-lg btn-ghost group",
                    Icon { width: 22, height: 22, icon: BsGear }
                    span { class: "ml-3", "Project Settings" }
                }
            }

            div { class: "divider" }
            li {
                a {
                    href: "#",
                    target: "_blank",
                    class: "flex items-center p-2 text-base font-medium rounded-lg btn-ghost group",
                    Icon { width: 22, height: 22, icon: BsFileEarmarkText }
                    span { class: "ml-3", "Documentation" }
                }
            }
            li {
                a {
                    href: "#",
                    target: "_blank",
                    class: "flex items-center p-2 text-base font-medium rounded-lg btn-ghost group",
                    Icon { width: 22, height: 22, icon: BsQuestionOctagon }
                    span { class: "ml-3", "Support" }
                }
            }
        }
    };

    rsx! {
        div { class: "min-h-screen flex flex-col",
            AppNavbar {}
            AppSidebar { children: content }
        }
    }
}
