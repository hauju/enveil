//! Invitation redemption page.
//!
//! The link in the email lands here. Redemption needs a signed-in user, so an
//! unauthenticated visitor is sent to log in and returned here afterwards —
//! the token stays in the URL across that round trip.

use dioxus::prelude::*;

use crate::UserAuthState;
use crate::orgs::accept_invite;
use crate::routes::Route;

#[component]
pub fn InvitePage(token: String) -> Element {
    let user_auth = use_context::<Memo<UserAuthState>>();
    let mut state = use_signal(|| RedeemState::Idle);

    let authenticated = matches!(&*user_auth.read(), UserAuthState::Authenticated(_));
    let still_loading = matches!(&*user_auth.read(), UserAuthState::Loading);

    // Where login should send them back to. Derived from the route's own
    // parameter rather than the browser's location, so it is identical under
    // server rendering and needs no web-only API.
    let return_path = {
        let token = token.clone();
        move || format!("/invite/{token}")
    };

    // Redeem once, as soon as we know who the visitor is. Guarded on Idle so a
    // re-render cannot spend the token twice.
    use_effect(move || {
        if !authenticated || !matches!(*state.read(), RedeemState::Idle) {
            return;
        }
        state.set(RedeemState::Working);
        let token = token.clone();
        spawn(async move {
            match accept_invite(token).await {
                Ok(org) => state.set(RedeemState::Joined(org.name)),
                Err(e) => state.set(RedeemState::Failed(e.to_string())),
            }
        });
    });

    rsx! {
        div { class: "min-h-screen flex items-center justify-center p-4",
            div { class: "card bg-base-200 border border-base-300 w-full max-w-md",
                div { class: "card-body items-center text-center",
                    if still_loading {
                        span { class: "loading loading-spinner" }
                    } else if !authenticated {
                        h1 { class: "card-title", {crate::i18n::tr("Sign in to accept")} }
                        p { class: "text-base-content/70",
                            {crate::i18n::tr("You've been invited to join an organization. Sign in and you'll come straight back here.")}
                        }
                        Link {
                            class: "btn btn-primary mt-4",
                            to: Route::LoginPage { redirect_url: return_path() },
                            {crate::i18n::tr("Sign in")}
                        }
                    } else {
                        match &*state.read() {
                            RedeemState::Idle | RedeemState::Working => rsx! {
                                span { class: "loading loading-spinner" }
                                p { class: "mt-4 text-base-content/70", {crate::i18n::tr("Accepting your invitation…")} }
                            },
                            RedeemState::Joined(name) => rsx! {
                                h1 { class: "card-title", {crate::i18n::tr("Welcome to {name}").replace("{name}", name)} }
                                p { class: "text-base-content/70", {crate::i18n::tr("You're now a member.")} }
                                Link { class: "btn btn-primary mt-4", to: Route::Settings { billing_org: String::new() }, {crate::i18n::tr("Go to settings")} }
                            },
                            RedeemState::Failed(err) => rsx! {
                                h1 { class: "card-title", {crate::i18n::tr("That invitation didn't work")} }
                                // Expired, already used, or revoked — the store
                                // deliberately doesn't say which.
                                p { class: "text-base-content/70", {crate::i18n::tr(err)} }
                                Link { class: "btn mt-4", to: Route::Dashboard {}, {crate::i18n::tr("Go to dashboard")} }
                            },
                        }
                    }
                }
            }
        }
    }
}

#[derive(Clone, PartialEq)]
enum RedeemState {
    Idle,
    Working,
    Joined(String),
    Failed(String),
}
