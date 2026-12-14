use dioxus::prelude::*;
use dioxus_free_icons::{Icon, icons::ld_icons::*};

use crate::UserAuthState;
use crate::components::theme_toggle::ThemeToggle;
use crate::routes::Route;

/// Auth-gated dashboard layout with sidebar navigation.
/// Redirects to login when user is not authenticated.
#[component]
pub fn DashboardShell() -> Element {
    let user_auth = use_context::<Memo<UserAuthState>>();
    let nav = use_navigator();
    let mut drawer_open = use_signal(|| false);
    let route = use_route::<Route>();
    let linked_org = match &route {
        Route::Approvals { organization, .. } if !organization.is_empty() => {
            Some(organization.clone())
        }
        _ => None,
    };
    let mut selected =
        use_context_provider(|| crate::orgs::SelectedOrg(Signal::new(linked_org.clone()))).0;
    let orgs = use_resource(move || async move {
        if matches!(&*user_auth.read(), UserAuthState::Authenticated(_)) {
            crate::orgs::list_orgs().await
        } else {
            Ok(Vec::new())
        }
    });
    use_context_provider(|| orgs);
    let redirect = route.to_string();
    use_effect(use_reactive!(|linked_org| {
        if linked_org.is_some() {
            selected.set(linked_org);
        }
    }));
    use_effect(use_reactive!(|route| {
        let _ = route;
        drawer_open.set(false);
    }));

    // Redirect to login when not authenticated
    use_effect(move || {
        if matches!(&*user_auth.read(), UserAuthState::NotAuthenticated) {
            nav.push(Route::LoginPage {
                redirect_url: redirect.clone(),
            });
        }
    });

    match &*user_auth.read() {
        UserAuthState::Loading => rsx! {
            div { class: "flex items-center justify-center min-h-screen",
                span { class: "loading loading-spinner loading-lg text-primary" }
            }
        },
        // The effect above sends the browser to the login page once hydrated;
        // until then (or without JavaScript) give the visitor the same way out.
        UserAuthState::NotAuthenticated => rsx! {
            div { class: "flex items-center justify-center min-h-screen",
                Link {
                    to: Route::LoginPage { redirect_url: route.to_string() },
                    class: "link link-primary",
                    {crate::i18n::tr("Sign in to continue")}
                }
            }
        },
        UserAuthState::Authenticated(user) => {
            let username = user.username.clone();
            let email = user.email.clone();
            let avatar_url = user.avatar_url.clone();
            rsx! {
                div { class: "drawer lg:drawer-open admin-shell",
                    onkeydown: move |e| { if e.key() == Key::Escape { drawer_open.set(false); } },
                    a { href: "#dashboard-main", class: "skip-link btn btn-primary", "Skip to content" }
                    input {
                        id: "dashboard-drawer",
                        r#type: "checkbox",
                        class: "drawer-toggle",
                        aria_hidden: true,
                        tabindex: -1,
                        checked: drawer_open(),
                        onchange: move |e| drawer_open.set(e.checked()),
                    }

                    // Main content
                    div { class: "drawer-content flex flex-col",
                        // Top bar (mobile drawer toggle)
                        div { class: "navbar glass-panel border-b border-base-300 lg:hidden",
                            div { class: "flex-none",
                                button {
                                    r#type: "button",
                                    class: "btn btn-square btn-ghost",
                                    aria_label: "Open navigation",
                                    aria_expanded: drawer_open(),
                                    aria_controls: "dashboard-navigation",
                                    onclick: move |_| drawer_open.set(!drawer_open()),
                                    Icon { icon: LdMenu, width: 20, height: 20 }
                                }
                            }
                            div { class: "flex-1",
                                span { class: "inline-flex items-center gap-2 text-lg font-semibold tracking-tight",
                                    crate::components::brand_logo::BrandLogo { size: 28 }
                                    "enveil"
                                }
                            }
                        }

                        // Page content
                        main { id: "dashboard-main", tabindex: -1, class: "flex-1 min-w-0 px-4 py-6 lg:px-10 lg:py-10",
                            div { class: "page-frame", Outlet::<Route> {} }
                        }
                    }

                    // Sidebar
                    div { class: "drawer-side z-40",
                        button {
                            r#type: "button", class: "drawer-overlay lg:hidden",
                            aria_label: "Close navigation", tabindex: -1,
                            onclick: move |_| drawer_open.set(false),
                        }
                        aside { class: "border-r border-base-300 w-60 min-h-full flex flex-col",
                            button {
                                r#type: "button", class: "btn btn-ghost self-end m-2 lg:hidden",
                                onclick: move |_| drawer_open.set(false),
                                "Close navigation"
                            }
                            // Logo / brand
                            div { class: "px-5 pt-5 pb-1",
                                Link {
                                    to: Route::Home {},
                                    class: "inline-flex items-center gap-2 text-base font-semibold tracking-tight",
                                    crate::components::brand_logo::BrandLogo { size: 24 }
                                    "enveil"
                                }
                            }

                            OrganizationPicker { on_switch: move |_| drawer_open.set(false) }

                            // Navigation
                            nav { id: "dashboard-navigation", aria_label: "Dashboard", class: "flex-1 flex flex-col gap-0.5 px-3 py-4",
                                NavItem {
                                    to: Route::Dashboard {},
                                    icon: rsx! { Icon { icon: LdLayoutDashboard, width: 16, height: 16 } },
                                    label: "Dashboard",
                                }
                                NavItem {
                                    to: Route::Projects {},
                                    icon: rsx! { Icon { icon: LdFolderLock, width: 16, height: 16 } },
                                    label: "Projects",
                                }
                                p { class: "nav-section", "Access" }
                                NavItem {
                                    to: Route::Identities {},
                                    icon: rsx! { Icon { icon: LdBot, width: 16, height: 16 } },
                                    label: "Identities",
                                }
                                NavItem {
                                    to: Route::Approvals { request: String::new(), organization: String::new() },
                                    icon: rsx! { Icon { icon: LdShieldCheck, width: 16, height: 16 } },
                                    label: "Approvals",
                                }
                                NavItem {
                                    to: Route::Audit { secret_key: String::new(), project: String::new() },
                                    icon: rsx! { Icon { icon: LdScrollText, width: 16, height: 16 } },
                                    label: "Audit",
                                }
                                div { class: "flex-1" }
                                NavItem {
                                    to: Route::Settings {},
                                    icon: rsx! { Icon { icon: LdSettings, width: 16, height: 16 } },
                                    label: "Settings",
                                }
                            }

                            // User menu at bottom
                            div { class: "p-3 border-t border-base-300",
                                UserMenu { username, email, avatar_url }
                                crate::components::legal_links::LegalLinks {}
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn OrganizationPicker(on_switch: EventHandler<()>) -> Element {
    let mut selected = use_context::<crate::orgs::SelectedOrg>().0;
    let nav = use_navigator();
    let orgs = use_context::<crate::orgs::Organizations>();
    rsx! {
        if let Some(Ok(list)) = &*orgs.read() {
            div { class: "px-3 mt-3",
                select {
                    aria_label: "Switch organization", class: "select select-sm w-full",
                    onchange: move |e| {
                        selected.set(Some(e.value()));
                        nav.push(Route::Dashboard {});
                        on_switch.call(());
                    },
                    for org in list {
                        option {
                            value: "{org.id}", selected: selected().as_ref().map_or(org.personal, |id| id == &org.id),
                            "{org.name}"
                        }
                    }
                }
            }
        }
    }
}

/// Sidebar navigation link with icon + active-route highlighting.
#[component]
fn NavItem(to: Route, icon: Element, label: &'static str) -> Element {
    let current = use_route::<Route>();
    let active = current == to
        || matches!(
            (&to, &current),
            (
                Route::Projects {},
                Route::ProjectDetail { .. } | Route::SecretDetail { .. }
            ) | (Route::Audit { .. }, Route::Audit { .. })
                | (Route::Approvals { .. }, Route::Approvals { .. })
        );
    rsx! {
        Link {
            to,
            class: if active { "nav-link active flex items-center text-sm font-medium text-base-content/70" } else { "nav-link flex items-center text-sm font-medium text-base-content/70" },
            aria_current: if active { "page" } else { "false" },
            {icon}
            {crate::i18n::tr(label)}
        }
    }
}

/// User dropdown at the foot of the sidebar: avatar + identity trigger opening a
/// menu with Settings and Logout.
#[component]
fn UserMenu(username: String, email: String, avatar_url: Option<String>) -> Element {
    let initial = username
        .chars()
        .next()
        .unwrap_or('?')
        .to_uppercase()
        .to_string();

    rsx! {
        div { class: "dropdown dropdown-top w-full",
            // Trigger
            button {
                r#type: "button",
                aria_label: "Account menu",
                class: "btn btn-ghost w-full justify-start gap-3 px-2 h-auto py-2 rounded-xl",
                if let Some(url) = avatar_url.clone() {
                    img {
                        src: "{url}",
                        alt: "Avatar",
                        class: "w-8 h-8 rounded-full shrink-0 object-cover",
                    }
                } else {
                    div { class: "w-8 h-8 rounded-full bg-primary/15 text-primary flex items-center justify-center text-xs font-semibold shrink-0",
                        "{initial}"
                    }
                }
                div { class: "min-w-0 flex-1 text-left",
                    div { class: "text-sm font-medium truncate", "{username}" }
                    div { class: "text-xs text-base-content/50 truncate", "{email}" }
                }
                Icon {
                    icon: LdChevronUp,
                    width: 16,
                    height: 16,
                    class: "shrink-0 opacity-50",
                }
            }
            // Menu
            ul {
                tabindex: 0,
                class: "dropdown-content menu bg-base-100 rounded-box w-full p-2 shadow-lg border border-base-300 mb-2",
                li {
                    Link {
                        to: Route::Settings {},
                        Icon { icon: LdSettings, width: 16, height: 16 }
                        {crate::i18n::tr("Settings")}
                    }
                }
                li {
                    ThemeToggle {}
                }
                div { class: "divider my-0" }
                li {
                    button {
                        onclick: move |_| {
                            // Full-page POST + reload: flushes the session server-side
                            // and drops all client auth state. CSRF passes (same origin).
                            let _ = document::eval(
                                "fetch('/auth/logout', { method: 'POST' })\
                                 .finally(function () { window.location.href = '/'; });",
                            );
                        },
                        Icon { icon: LdLogOut, width: 16, height: 16 }
                        "Logout"
                    }
                }
            }
        }
    }
}
