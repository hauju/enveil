use dioxus::prelude::*;

use crate::UserAuthState;
use crate::api_keys::ApiKeysCard;
use crate::orgs::OrganizationCard;
use crate::passkeys::PasskeysCard;

/// Settings page — user account settings.
#[component]
pub fn Settings() -> Element {
    let user_auth = use_context::<Memo<UserAuthState>>();

    let (email, username) = match &*user_auth.read() {
        UserAuthState::Authenticated(data) => (data.email.clone(), data.username.clone()),
        _ => (String::new(), String::new()),
    };

    let mut section = use_signal(|| "Account");

    rsx! {
        div { class: "max-w-2xl",
            h1 { class: "text-3xl font-bold mb-2", {crate::i18n::tr("Settings")} }
            nav { aria_label: "Settings sections", class: "flex flex-wrap gap-2 my-6",
                for label in ["Account", "Organization", "API keys"] {
                    button {
                        r#type: "button", aria_pressed: section() == label,
                        class: if section() == label { "btn btn-sm btn-primary" } else { "btn btn-sm btn-ghost" },
                        onclick: move |_| section.set(label), "{label}"
                    }
                }
            }
            match section() {
                "Organization" => rsx! { OrganizationCard {} },
                "API keys" => rsx! { ApiKeysCard {} },
                _ => rsx! {
                    section { class: "card bg-base-200 border border-base-300",
                        div { class: "card-body",
                            h2 { class: "card-title text-lg", "Profile" }
                            dl { class: "grid grid-cols-1 sm:grid-cols-2 gap-4 mt-2",
                                div { dt { class: "text-sm text-base-content/70", "Username" } dd { class: "mt-1 break-all", "{username}" } }
                                div { dt { class: "text-sm text-base-content/70", "Email" } dd { class: "mt-1 break-all", "{email}" } }
                            }
                        }
                    }
                    PasskeysCard {}
                    // Keep the template's worker diagnostic out of normal account settings.
                    if cfg!(debug_assertions) {
                        details { class: "mt-6",
                            summary { class: "cursor-pointer text-sm text-base-content/70 py-3", "Developer tools" }
                            crate::jobs::JobsCard {}
                        }
                    }
                },
            }
        }
    }
}
