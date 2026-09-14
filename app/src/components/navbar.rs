use dioxus::prelude::*;

use crate::UserAuthState;
use crate::routes::Route;
use crate::waitlist::use_site_flags;

/// Public navbar with login/signup buttons. Hidden on a coming-soon site,
/// where the only thing to do is join the waitlist.
#[component]
pub fn Navbar() -> Element {
    let user_auth = use_context::<Memo<UserAuthState>>();
    let coming_soon = use_site_flags().coming_soon;

    rsx! {
        if !coming_soon {
        div { class: "navbar flex-wrap gap-y-1 glass-panel border-b border-base-300 px-4 lg:px-8 sticky top-0 z-30",
            div { class: "flex-1",
                Link {
                    to: Route::Home {},
                    class: "inline-flex whitespace-nowrap items-center gap-2 text-xl font-semibold tracking-tight hover:opacity-80 transition-opacity",
                    crate::components::brand_logo::BrandLogo { size: 28 }
                    "oxconf"
                }
            }
            div { class: "flex-none w-full sm:w-auto",
                ul { class: "menu menu-horizontal gap-1 items-center justify-center",
                    li {
                        Link {
                            to: Route::Home {},
                            class: "btn btn-ghost btn-sm rounded-lg font-medium",
                            {crate::i18n::tr("Home")}
                        }
                    }
                    li {
                        Link {
                            to: Route::DocsPage { slug: vec!["getting-started".into(), "introduction".into()] },
                            class: "btn btn-ghost btn-sm rounded-lg font-medium",
                            {crate::i18n::tr("Docs")}
                        }
                    }
                    match &*user_auth.read() {
                        UserAuthState::Authenticated(_) => rsx! {
                            li {
                                Link {
                                    to: Route::Dashboard {},
                                    class: "btn btn-primary btn-sm btn-strong rounded-lg font-medium",
                                    {crate::i18n::tr("Dashboard")}
                                }
                            }
                        },
                        _ => rsx! {
                            li {
                                Link {
                                    to: Route::LoginPage { redirect_url: "/dashboard".to_string() },
                                    class: "btn btn-primary btn-sm btn-strong rounded-lg font-medium",
                                    {crate::i18n::tr("Sign In")}
                                }
                            }
                        },
                    }
                }
            }
        }
        }

        main { class: "min-h-screen bg-base-100",
            Outlet::<Route> {}
        }

        crate::components::legal_footer::LegalFooter {}
    }
}
