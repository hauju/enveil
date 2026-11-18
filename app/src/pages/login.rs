use dioxus::prelude::*;

use crate::UserAuthState;
use crate::routes::Route;
use crate::waitlist::use_site_flags;

/// Bollwark widget config for the login page, or `None` when no captcha is
/// deployed. Its own endpoint because the page cannot read the environment,
/// and `None` has to be a first-class answer: the form then mounts no widget.
#[post("/api/captcha")]
pub async fn get_captcha_config() -> Result<Option<(String, String)>, ServerFnError> {
    Ok(crate::server::state::AppState::global()
        .config
        .captcha
        .clone())
}

/// Login page that wraps the auth crate's LoginPage component.
#[component]
pub fn LoginPage(redirect_url: String) -> Element {
    let user_auth = use_context::<Memo<UserAuthState>>();
    let nav = use_navigator();

    // The captcha in front of new-account registration. oxidt-auth reads the same
    // CAPTCHA_* variables server-side, so the widget this mounts and the token
    // the server verifies cannot come from different deployments. With none
    // configured and OPEN_REGISTRATION=true, nothing gates account creation.
    let captcha = use_server_future(move || async move { get_captcha_config().await })?;
    let captcha_config = match captcha() {
        Some(Ok(cfg)) => cfg,
        _ => None,
    };

    // If already authenticated, redirect to dashboard
    use_effect(move || {
        if matches!(&*user_auth.read(), UserAuthState::Authenticated(_)) {
            nav.push(Route::Dashboard {});
        }
    });

    // The crate hands back the validated destination; navigating is the
    // host app's job. A full page load, not a router push: the MCP connect
    // flow resumes at /oauth/authorize/resume, an Axum route the router
    // would treat as a 404 — and a handler that dropped the URL stranded
    // every connect on the dashboard instead of the consent page.
    let on_success = move |url: String| {
        nav.push(NavigationTarget::<Route>::External(url));
    };

    // AUTH_MODE=local: oxidt-auth's self-owned page brings its own chrome (styled
    // through the `.auth-bg` / `.auth-card` hooks in main.css), so it is
    // rendered whole rather than embedded in the card below. Same tree on the
    // server and the client, or hydration desynchronises.
    if use_site_flags().local_login {
        return rsx! {
            div { class: "login-local",
                auth::LocalLoginPage {
                    redirect_url: redirect_url.clone(),
                    on_success,
                    captcha_config,
                    logo_src: crate::BRAND_LOGO.to_string(),
                    app_name: "enveil".to_string(),
                }
                div { class: "px-4 pb-3",
                    div { class: "mx-auto w-full max-w-md", DevLoginButton {} }
                    crate::components::legal_links::LegalLinks {}
                }
            }
        };
    }

    rsx! {
        div { class: "relative min-h-screen overflow-hidden flex items-center justify-center p-4",
            // Background layer — gradient mesh
            div { class: "absolute inset-0 bg-gradient-to-br from-base-100 via-base-100 to-primary/5" }
            div { class: "absolute top-20 right-20 w-[28rem] h-[28rem] bg-primary/8 rounded-full blur-[100px]" }
            div { class: "absolute bottom-40 left-10 w-80 h-80 bg-secondary/8 rounded-full blur-[80px]" }
            div { class: "absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[40rem] h-[40rem] bg-primary/5 rounded-full blur-[120px]" }

            // Back to home (subtle, floating)
            div { class: "absolute top-4 left-4 z-20",
                Link {
                    to: Route::Home {},
                    class: "btn btn-ghost btn-sm gap-2",
                    svg {
                        xmlns: "http://www.w3.org/2000/svg",
                        class: "h-4 w-4",
                        fill: "none",
                        view_box: "0 0 24 24",
                        stroke: "currentColor",
                        path {
                            stroke_linecap: "round",
                            stroke_linejoin: "round",
                            stroke_width: "2",
                            d: "M15 19l-7-7 7-7",
                        }
                    }
                    {crate::i18n::tr("Back")}
                }
            }

            // Login card
            div { class: "relative z-10 w-full max-w-md",
                div { class: "relative rounded-2xl bg-base-200/60 backdrop-blur-xl border border-base-300/50 shadow-2xl overflow-hidden",
                    // Top accent line
                    div { class: "absolute top-0 left-8 right-8 h-px bg-gradient-to-r from-transparent via-primary/50 to-transparent" }

                    div { class: "p-8",
                        // Logo / brand
                        div { class: "text-center mb-6",
                            div { class: "flex justify-center mb-4",
                                crate::components::brand_logo::BrandLogo { size: 64 }
                            }
                            h1 { class: "text-2xl font-semibold tracking-tight", "enveil" }
                            p { class: "text-sm text-base-content/60 mt-1", {crate::i18n::tr("Sign in or create an account")} }
                        }

                        // Auth crate's LoginPage (embedded — no wrapper/header)
                        auth::LoginPage {
                            redirect_url: redirect_url.clone(),
                            captcha_config,
                            on_success,
                            embed: true,
                        }

                        DevLoginButton {}

                        // Reassurance for new signups
                        p { class: "mt-6 text-center text-xs text-base-content/50",
                            {crate::i18n::tr("New here? Free to start · no credit card required.")}
                        }
                    }
                }
                div { class: "mt-4", crate::components::legal_links::LegalLinks {} }
            }
        }
    }
}

/// Development-only shortcut that signs in as the local dev user without an
/// email or passkey. Rendered only in debug builds (compiled out of `--release`); the
/// server also requires `DEV_LOGIN=true` for the underlying endpoint to work.
#[component]
fn DevLoginButton() -> Element {
    #[cfg(not(debug_assertions))]
    return rsx! {};

    #[cfg(debug_assertions)]
    rsx! {
        div { class: "mt-4 pt-4 border-t border-base-300/50",
            button {
                r#type: "button",
                class: "btn btn-outline btn-sm btn-block gap-2",
                onclick: move |_| {
                    // Full-page POST + reload so the new session cookie is applied.
                    let _ = document::eval(
                        "fetch('/auth/dev-login', { method: 'POST' })\
                         .finally(function () { window.location.href = '/dashboard'; });",
                    );
                },
                "Dev login (local only)"
            }
        }
    }
}
