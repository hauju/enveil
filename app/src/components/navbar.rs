use dioxus::prelude::*;
use dioxus_free_icons::{Icon, icons::ld_icons::LdGithub};

use crate::UserAuthState;
use crate::routes::Route;
use crate::waitlist::use_site_flags;

/// Floating public navbar. Hidden on a coming-soon site,
/// where the only thing to do is join the waitlist.
#[component]
pub fn Navbar() -> Element {
    let user_auth = use_context::<Memo<UserAuthState>>();
    let coming_soon = use_site_flags().coming_soon;

    rsx! {
        if !coming_soon {
        div { class: "sticky top-0 z-30 px-2 pt-3 sm:px-4",
            nav {
                class: "public-navbar mx-auto flex max-w-2xl items-center gap-1 rounded-2xl border border-base-300 bg-base-200/90 py-1.5 pr-1.5 pl-2 shadow-sm backdrop-blur sm:gap-2 sm:py-2 sm:pr-2 sm:pl-4",
                "aria-label": "Main navigation",
                Link {
                    to: Route::Home {},
                    class: "inline-flex min-h-11 shrink-0 items-center gap-1.5 text-base font-semibold tracking-tight transition-opacity hover:opacity-80 sm:gap-2 sm:text-lg",
                    "aria-label": "enveil home",
                    crate::components::brand_logo::BrandLogo { size: 24 }
                    "enveil"
                }

                div { class: "flex-1" }
                div { class: "flex shrink-0 items-center sm:gap-1",
                    Link {
                        to: Route::DocsPage { slug: vec!["getting-started".into(), "introduction".into()] },
                        class: "inline-flex min-h-11 items-center rounded-lg px-2 text-sm font-medium text-base-content/70 transition-colors hover:text-base-content sm:px-3",
                        {crate::i18n::tr("Docs")}
                    }
                    a {
                        href: "https://github.com/hauju/enveil",
                        class: "inline-flex min-h-11 min-w-11 items-center justify-center rounded-lg px-2 text-sm font-medium text-base-content/70 transition-colors hover:text-base-content sm:px-3",
                        "aria-label": "enveil on GitHub",
                        span { class: "sm:hidden",
                            Icon { icon: LdGithub, width: 18, height: 18 }
                        }
                        span { class: "hidden sm:inline", "GitHub" }
                    }
                }
                div { class: "flex-1" }

                match &*user_auth.read() {
                    UserAuthState::Authenticated(_) => rsx! {
                        Link {
                            to: Route::Dashboard {},
                            class: "btn btn-primary btn-sm btn-strong min-h-11 shrink-0 rounded-xl px-2 text-xs font-medium sm:px-4 sm:text-sm",
                            {crate::i18n::tr("Dashboard")}
                        }
                    },
                    _ => rsx! {
                        Link {
                            to: Route::LoginPage { redirect_url: "/dashboard".to_string() },
                            class: "btn btn-primary btn-sm btn-strong min-h-11 shrink-0 rounded-xl px-2 text-xs font-medium sm:px-4 sm:text-sm",
                            {crate::i18n::tr("Sign In")}
                        }
                    },
                }
            }
        }
        }

        main { class: "min-h-screen bg-base-100",
            Outlet::<Route> {}
        }

        div { class: "bg-base-100 pb-6", crate::components::legal_links::LegalLinks {} }
    }
}
