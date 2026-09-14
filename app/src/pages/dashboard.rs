use dioxus::prelude::*;

use crate::UserAuthState;
use crate::routes::Route;
use crate::secrets::{list_identities, list_projects, recent_audit};

/// Dashboard page — main authenticated landing page.
#[component]
pub fn Dashboard() -> Element {
    let user_auth = use_context::<Memo<UserAuthState>>();

    let username = match &*user_auth.read() {
        UserAuthState::Authenticated(data) => data.username.clone(),
        _ => String::new(),
    };

    rsx! {
        div { class: "max-w-4xl",
            h1 { class: "text-3xl font-bold mb-2", {crate::i18n::tr("Dashboard")} }
            p { class: "text-base-content/70 mb-8",
                {crate::i18n::tr("Welcome back, {username}!").replace("{username}", &username)}
            }

            Stats {}
        }
    }
}

#[component]
fn Stats() -> Element {
    let projects = use_resource(move || async move { list_projects(None).await });
    let identities = use_resource(move || async move { list_identities(None).await });
    let events = use_resource(move || async move { recent_audit(None, 100).await });

    let project_count = count(&projects.read_unchecked());
    let live_identities = identities
        .read_unchecked()
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .map(|list| list.iter().filter(|i| i.revoked_at.is_none()).count());
    // Disclosures, not total events: the number worth glancing at is how often
    // credentials have actually left the system.
    let disclosures = events
        .read_unchecked()
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .map(|list| list.iter().filter(|e| e.disclosing).count());

    rsx! {
        div { class: "grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4",
            StatCard {
                title: "Projects",
                value: project_count,
                to: Route::Projects {},
            }
            StatCard {
                title: "Active identities",
                value: live_identities,
                to: Route::Identities {},
            }
            StatCard {
                title: "Recent disclosures",
                value: disclosures,
                to: Route::Audit { secret_key: String::new(), project: String::new() },
            }
        }
    }
}

fn count<T, E>(resource: &Option<Result<Vec<T>, E>>) -> Option<usize> {
    resource
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .map(Vec::len)
}

#[component]
fn StatCard(title: &'static str, value: Option<usize>, to: Route) -> Element {
    rsx! {
        Link {
            to,
            class: "card bg-base-200 border border-base-300 hover:border-primary transition-colors",
            div { class: "card-body",
                div { class: "text-sm text-base-content/60", {crate::i18n::tr(title)} }
                div { class: "text-2xl font-bold mt-1",
                    match value {
                        Some(value) => rsx! { {crate::i18n::number(value)} },
                        None => rsx! { span { class: "loading loading-spinner loading-sm" } },
                    }
                }
            }
        }
    }
}
