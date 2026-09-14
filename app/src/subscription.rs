//! Subscription status + a gated example endpoint, demonstrating how Polar
//! webhook state drives premium access.

use dioxus::prelude::*;

#[cfg(feature = "server")]
use crate::models::AppError;

use crate::models::subscription::SubscriptionInfo;

// ============================================================================
// Server functions
// ============================================================================

/// Subscription for `org_id`, or the caller's personal org when omitted.
///
/// The plan belongs to the organization, so this needs to know which one; every
/// user has a personal org, which is the sensible default until an org switcher
/// exists.
#[post("/api/subscription", session: auth::UserSession)]
pub async fn subscription_status(
    org_id: Option<String>,
) -> Result<Option<SubscriptionInfo>, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let org = crate::server::org::get(&state.db, &ctx)
        .await
        .map_err(|e| ServerFnError::from(AppError::Internal(format!("db error: {e}"))))?;
    Ok(org.subscription)
}

/// Resolve the caller and the organization they are acting in.
///
/// Membership is verified here, so an org id supplied by the client grants
/// nothing on its own.
#[cfg(feature = "server")]
async fn caller_org(
    session: auth::UserSession,
    org_id: Option<String>,
) -> Result<
    (
        &'static crate::server::state::AppState,
        crate::server::org_context::OrgContext,
    ),
    ServerFnError,
> {
    let data = session
        .data()
        .map_err(|_| ServerFnError::from(AppError::Unauthorized))?;
    let state = crate::server::state::AppState::global();
    let user_id = uuid::Uuid::parse_str(&data.id)
        .map_err(|e| ServerFnError::from(AppError::Validation(format!("invalid user id: {e}"))))?;
    let org_id = org_id
        .map(|id| uuid::Uuid::parse_str(&id))
        .transpose()
        .map_err(|e| {
            ServerFnError::from(AppError::Validation(format!(
                "invalid organization id: {e}"
            )))
        })?;

    let ctx =
        crate::server::org_context::OrgContext::resolve_or_personal(&state.db, user_id, org_id)
            .await
            .map_err(ServerFnError::from)?;
    Ok((state, ctx))
}

/// Example premium endpoint gated by an active subscription. Returns
/// `402 Payment Required` when the user has no active subscription.
#[post("/api/premium/ping", session: auth::UserSession)]
pub async fn premium_ping(org_id: Option<String>) -> Result<String, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    crate::server::billing::require_active(&state.db, &ctx).await?;
    Ok("pong — premium access confirmed".to_string())
}

#[post("/api/billing/options", session: auth::UserSession)]
pub async fn billing_options(org_id: Option<String>) -> Result<(bool, Vec<String>), ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    Ok((
        ctx.role() == crate::models::org::Role::Owner,
        state
            .billing
            .catalog
            .iter()
            .map(|entry| entry.plan.key().to_string())
            .collect(),
    ))
}

#[post("/api/billing/checkout", session: auth::UserSession)]
pub async fn billing_checkout(
    org_id: Option<String>,
    plan: String,
) -> Result<String, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    Ok(crate::server::billing_provider::checkout(state, &ctx, &plan).await?)
}

#[post("/api/billing/portal", session: auth::UserSession)]
pub async fn billing_portal(org_id: Option<String>) -> Result<String, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    Ok(crate::server::billing_provider::portal(state, &ctx).await?)
}

#[component]
pub fn SubscriptionCard(org_id: Option<String>) -> Element {
    let status_org = org_id.clone();
    let options_org = org_id.clone();
    let mut status = use_resource(move || subscription_status(status_org.clone()));
    let options = use_resource(move || billing_options(options_org.clone()));
    rsx! {
        section { class: "card bg-base-200 border border-base-300 mt-6", aria_label: crate::i18n::tr("Organization billing"),
            div { class: "card-body",
                h3 { class: "card-title text-lg", {crate::i18n::tr("Billing")} }
                p { class: "text-sm text-base-content/70", {crate::i18n::tr("One subscription covers this organization. Changes appear after payment is confirmed.")} }
                match status() {
                    Some(Ok(Some(sub))) => rsx! {
                        p { class: "text-sm my-2", {crate::i18n::tr("Plan: {tier} · {status}").replace("{tier}", &crate::i18n::tr(sub.tier.as_deref().unwrap_or("Unrecognized"))).replace("{status}", &crate::i18n::tr(&sub.status))} }
                    },
                    Some(Ok(None)) => rsx! { p { class: "text-sm my-2", {crate::i18n::tr("Free plan · 1 seat")} } },
                    Some(Err(e)) => rsx! { p { class: "text-error text-sm", "{e}" } },
                    None => rsx! { p { class: "text-sm", {crate::i18n::tr("Loading subscription…")} } },
                }
                match options() {
                    Some(Ok((true, plans))) if !plans.is_empty() => rsx! {
                        div { class: "flex flex-wrap gap-2",
                            if matches!(status(), Some(Ok(Some(_)))) {
                                BillingAction { org_id: org_id.clone(), label: crate::i18n::tr("Manage subscription") }
                            }
                            if matches!(status(), Some(Ok(None))) || matches!(status(), Some(Ok(Some(ref s))) if matches!(s.status.as_str(), "canceled" | "incomplete_expired")) {
                                for plan in plans {
                                    BillingAction { key: "{plan}", org_id: org_id.clone(), plan: plan.clone(), label: crate::i18n::tr("Choose {plan}").replace("{plan}", &plan) }
                                }
                            }
                        }
                    },
                    Some(Ok((_, plans))) if plans.is_empty() => rsx! { p { class: "text-sm text-base-content/60", {crate::i18n::tr("Paid plans are not available yet.")} } },
                    Some(Ok(_)) => rsx! { p { class: "text-sm text-base-content/60", {crate::i18n::tr("Your organization owner manages billing.")} } },
                    Some(Err(e)) => rsx! { p { class: "text-sm text-error", "{e}" } },
                    None => rsx! {},
                }
                button { class: "btn btn-sm btn-ghost w-fit", onclick: move |_| status.restart(), {crate::i18n::tr("Refresh status")} }
            }
        }
    }
}

#[component]
fn BillingAction(org_id: Option<String>, plan: Option<String>, label: String) -> Element {
    let mut busy = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);
    rsx! {
        div {
            button { class: "btn btn-sm btn-primary", disabled: busy(),
                onclick: move |_| {
                    if busy() { return; }
                    busy.set(true); error.set(None);
                    let org_id = org_id.clone(); let plan = plan.clone();
                    spawn(async move {
                        let result = match plan {
                            Some(plan) => billing_checkout(org_id, plan).await,
                            None => billing_portal(org_id).await,
                        };
                        match result {
                            Ok(url) => { navigator().push(NavigationTarget::<crate::routes::Route>::External(url)); },
                            Err(e) => error.set(Some(e.to_string())),
                        }
                        busy.set(false);
                    });
                },
                if busy() { {crate::i18n::tr("Opening…")} } else { "{label}" }
            }
            if let Some(message) = error() { p { class: "text-sm text-error mt-2", role: "alert", {crate::i18n::tr(&message)} } }
        }
    }
}
