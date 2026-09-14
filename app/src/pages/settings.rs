use dioxus::prelude::*;

use crate::UserAuthState;
use crate::api_keys::ApiKeysCard;
use crate::orgs::OrganizationCard;
use crate::passkeys::PasskeysCard;

/// Settings page — user account settings.
#[component]
pub fn Settings(billing_org: String) -> Element {
    let user_auth = use_context::<Memo<UserAuthState>>();

    let (email, username) = match &*user_auth.read() {
        UserAuthState::Authenticated(data) => (data.email.clone(), data.username.clone()),
        _ => (String::new(), String::new()),
    };

    rsx! {
        div { class: "max-w-2xl",
            h1 { class: "text-3xl font-bold mb-2", {crate::i18n::tr("Settings")} }
            p { class: "text-base-content/70 mb-8", {crate::i18n::tr("Manage your account settings.")} }

            // Profile section
            div { class: "card bg-base-200 border border-base-300",
                div { class: "card-body",
                    h2 { class: "card-title text-lg mb-4", {crate::i18n::tr("Profile")} }

                    div { class: "space-y-4",
                        div {
                            label { class: "label", span { class: "label-text", {crate::i18n::tr("Username")} } }
                            input {
                                r#type: "text",
                                class: "input input-bordered w-full",
                                value: "{username}",
                                disabled: true,
                            }
                        }
                        div {
                            label { class: "label", span { class: "label-text", {crate::i18n::tr("Email")} } }
                            input {
                                r#type: "email",
                                class: "input input-bordered w-full",
                                value: "{email}",
                                disabled: true,
                            }
                        }
                    }
                }
            }

            OrganizationCard { initial_org: billing_org }
            PasskeysCard {}
            crate::jobs::JobsCard {}
            ApiKeysCard {}
        }
    }
}
