//! Organization management: server functions + the Settings card.
//!
//! Every endpoint resolves an [`OrgContext`](crate::server::org_context::OrgContext)
//! before touching anything, so an organization id from the client is only ever
//! a request — membership is what grants access, and role checks live in the
//! store. Nothing here decides authority on its own.

use dioxus::prelude::*;

#[cfg(feature = "server")]
use crate::models::AppError;

use crate::models::org::{InviteInfo, MemberInfo, OrgInfo, Role};

// ============================================================================
// Server functions
// ============================================================================

/// Resolve the caller and the organization they are acting in.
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

/// Organizations the caller belongs to, personal first.
#[post("/api/orgs", session: auth::UserSession)]
pub async fn list_orgs() -> Result<Vec<OrgInfo>, ServerFnError> {
    let data = session
        .data()
        .map_err(|_| ServerFnError::from(AppError::Unauthorized))?;
    let state = crate::server::state::AppState::global();
    let user_id = uuid::Uuid::parse_str(&data.id)
        .map_err(|e| ServerFnError::from(AppError::Validation(format!("invalid user id: {e}"))))?;

    let orgs = crate::server::org::list_for_user(&state.db, user_id).await?;
    Ok(orgs
        .into_iter()
        .map(|(org, role)| OrgInfo {
            id: org.id.to_string(),
            name: org.name,
            slug: org.slug,
            personal: org.personal,
            role,
        })
        .collect())
}

/// Create a team. The caller becomes its owner.
#[post("/api/orgs/create", session: auth::UserSession)]
pub async fn create_org(name: String) -> Result<OrgInfo, ServerFnError> {
    let data = session
        .data()
        .map_err(|_| ServerFnError::from(AppError::Unauthorized))?;
    let state = crate::server::state::AppState::global();
    let user_id = uuid::Uuid::parse_str(&data.id)
        .map_err(|e| ServerFnError::from(AppError::Validation(format!("invalid user id: {e}"))))?;

    let org = crate::server::org::create(&state.db, user_id, &name).await?;
    Ok(OrgInfo {
        id: org.id.to_string(),
        name: org.name,
        slug: org.slug,
        personal: org.personal,
        role: Role::Owner,
    })
}

#[post("/api/orgs/rename", session: auth::UserSession)]
pub async fn rename_org(org_id: String, name: String) -> Result<(), ServerFnError> {
    let (state, ctx) = caller_org(session, Some(org_id)).await?;
    crate::server::org::rename(&state.db, &ctx, &name).await?;
    Ok(())
}

#[post("/api/orgs/members", session: auth::UserSession)]
pub async fn list_members(org_id: Option<String>) -> Result<Vec<MemberInfo>, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let members = crate::server::org::list_members(&state.db, &ctx).await?;
    Ok(members
        .into_iter()
        .map(|(user_id, email, name, role, joined_at)| MemberInfo {
            user_id: user_id.to_string(),
            email,
            name,
            role,
            joined_at: joined_at.to_rfc3339(),
        })
        .collect())
}

#[post("/api/orgs/members/role", session: auth::UserSession)]
pub async fn set_member_role(
    org_id: String,
    user_id: String,
    role: Role,
) -> Result<(), ServerFnError> {
    let (state, ctx) = caller_org(session, Some(org_id)).await?;
    let target = uuid::Uuid::parse_str(&user_id)
        .map_err(|e| ServerFnError::from(AppError::Validation(format!("invalid user id: {e}"))))?;
    crate::server::org::set_role(&state.db, &ctx, target, role).await?;
    Ok(())
}

#[post("/api/orgs/members/remove", session: auth::UserSession)]
pub async fn remove_member(org_id: String, user_id: String) -> Result<(), ServerFnError> {
    let (state, ctx) = caller_org(session, Some(org_id)).await?;
    let target = uuid::Uuid::parse_str(&user_id)
        .map_err(|e| ServerFnError::from(AppError::Validation(format!("invalid user id: {e}"))))?;
    crate::server::org::remove_member_as(&state.db, &ctx, target).await?;
    Ok(())
}

#[post("/api/orgs/transfer", session: auth::UserSession)]
pub async fn transfer_ownership(org_id: String, user_id: String) -> Result<(), ServerFnError> {
    let (state, ctx) = caller_org(session, Some(org_id)).await?;
    let target = uuid::Uuid::parse_str(&user_id)
        .map_err(|e| ServerFnError::from(AppError::Validation(format!("invalid user id: {e}"))))?;
    crate::server::org::transfer_ownership(&state.db, &ctx, target).await?;
    Ok(())
}

/// Seats used and included in the current plan.
#[post("/api/orgs/seats", session: auth::UserSession)]
pub async fn seat_usage(org_id: Option<String>) -> Result<(i64, Option<i64>), ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let org = crate::server::org::get(&state.db, &ctx).await?;
    let used = crate::server::org::seats_used(&state.db, ctx.org_id()).await?;
    Ok((used, crate::server::billing::seat_limit(&org.subscription)))
}

#[post("/api/orgs/invites", session: auth::UserSession)]
pub async fn list_invites(org_id: Option<String>) -> Result<Vec<InviteInfo>, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let invites = crate::server::org::list_invites(&state.db, &ctx).await?;
    Ok(invites
        .into_iter()
        .map(|(id, email, role, expires_at)| InviteInfo {
            id: id.to_string(),
            email,
            role,
            expires_at: expires_at.to_rfc3339(),
        })
        .collect())
}

/// Invite someone by email. The link is emailed; it is never returned to the
/// caller, so an admin's browser history and logs never carry a live invitation.
#[post("/api/orgs/invites/create", session: auth::UserSession)]
pub async fn create_invite(org_id: String, email: String, role: Role) -> Result<(), ServerFnError> {
    let (state, ctx) = caller_org(session, Some(org_id)).await?;
    let token = crate::server::org::create_invite(&state.db, &ctx, &email, role).await?;
    let org = crate::server::org::get(&state.db, &ctx).await?;

    crate::server::org_email::send_invitation(
        state,
        &org.name,
        &email,
        &token,
    )
    .await
    .map_err(|e| {
        // The invitation exists but nobody was told. Say so rather than
        // reporting success — an admin who thinks the mail went out will
        // wait instead of resending.
        ServerFnError::from(AppError::Internal(format!(
            "Invitation created, but the email could not be sent: {e}"
        )))
    })?;
    Ok(())
}

#[post("/api/orgs/invites/revoke", session: auth::UserSession)]
pub async fn revoke_invite(org_id: String, invite_id: String) -> Result<(), ServerFnError> {
    let (state, ctx) = caller_org(session, Some(org_id)).await?;
    let id = uuid::Uuid::parse_str(&invite_id).map_err(|e| {
        ServerFnError::from(AppError::Validation(format!("invalid invitation id: {e}")))
    })?;
    crate::server::org::revoke_invite(&state.db, &ctx, id).await?;
    Ok(())
}

/// Redeem an invitation. No organization id: the token is the authority, and
/// the caller is by definition not yet a member.
#[post("/api/orgs/invites/accept", session: auth::UserSession)]
pub async fn accept_invite(token: String) -> Result<OrgInfo, ServerFnError> {
    let data = session
        .data()
        .map_err(|_| ServerFnError::from(AppError::Unauthorized))?;
    let state = crate::server::state::AppState::global();
    let user_id = uuid::Uuid::parse_str(&data.id)
        .map_err(|e| ServerFnError::from(AppError::Validation(format!("invalid user id: {e}"))))?;

    let org_id = crate::server::org::accept_invite(&state.db, user_id, &token).await?;
    let ctx = crate::server::org_context::OrgContext::resolve(&state.db, user_id, org_id)
        .await
        .map_err(ServerFnError::from)?;
    let org = crate::server::org::get(&state.db, &ctx).await?;

    Ok(OrgInfo {
        id: org.id.to_string(),
        name: org.name,
        slug: org.slug,
        personal: org.personal,
        role: ctx.role(),
    })
}

// ============================================================================
// UI
// ============================================================================

/// Settings card: switch organization, manage members and invitations.
#[component]
pub fn OrganizationCard(initial_org: String) -> Element {
    let mut refresh = use_signal(|| 0u32);
    let mut selected = use_signal(|| {
        if initial_org.is_empty() {
            None
        } else {
            Some(initial_org)
        }
    });
    let mut error = use_signal(|| None::<String>);
    let mut notice = use_signal(|| None::<String>);

    let orgs = use_resource(move || async move {
        let _ = refresh();
        list_orgs().await
    });

    // Default to the first organization once the list arrives.
    use_effect(move || {
        if selected.peek().is_none()
            && let Some(Ok(list)) = orgs()
            && let Some(first) = list.first()
        {
            selected.set(Some(first.id.clone()));
        }
    });

    let current: Option<OrgInfo> = match (orgs(), selected()) {
        (Some(Ok(list)), Some(id)) => list.iter().find(|o| o.id == id).cloned(),
        _ => None,
    };

    rsx! {
        div { class: "card bg-base-200 border border-base-300 mt-6",
            div { class: "card-body",
                h2 { class: "card-title text-lg mb-1", {crate::i18n::tr("Organization")} }
                p { class: "text-sm text-base-content/70 mb-4",
                    {crate::i18n::tr("Your data, API keys, and subscription belong to an organization.")}
                }

                match orgs() {
                    None => rsx! { span { class: "loading loading-spinner loading-sm" } },
                    Some(Err(e)) => rsx! {
                        div { class: "alert alert-error", {crate::i18n::tr("Could not load organizations: {e}").replace("{e}", &format!("{e}"))} }
                    },
                    Some(Ok(list)) => rsx! {
                        OrgSwitcher {
                            orgs: list.clone(),
                            selected: selected(),
                            on_select: move |id| selected.set(Some(id)),
                            on_created: move |_| refresh += 1,
                            on_error: move |e| error.set(Some(e)),
                        }
                    },
                }

                if let Some(err) = error() {
                    div { class: "alert alert-error mt-4", {crate::i18n::tr(&err)} }
                }
                if let Some(msg) = notice() {
                    div { class: "alert alert-success mt-4", {crate::i18n::tr(&msg)} }
                }

                if let Some(org) = current {
                    crate::subscription::SubscriptionCard { key: "billing-{org.id}", org_id: org.id.clone() }
                    if org.personal {
                        div { class: "alert alert-info mt-4 text-sm",
                            {crate::i18n::tr("This is your personal organization. Create a team to invite others.")}
                        }
                    } else {
                        MembersPanel {
                            org: org.clone(),
                            on_error: move |e| error.set(Some(e)),
                            on_notice: move |m| notice.set(Some(m)),
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn OrgSwitcher(
    orgs: Vec<OrgInfo>,
    selected: Option<String>,
    on_select: EventHandler<String>,
    on_created: EventHandler<()>,
    on_error: EventHandler<String>,
) -> Element {
    let mut new_name = use_signal(String::new);
    let mut creating = use_signal(|| false);
    let selected_value = selected.unwrap_or_default();

    let mut create = move || {
        let name = new_name.peek().trim().to_string();
        if name.is_empty() || creating() {
            return;
        }
        creating.set(true);
        spawn(async move {
            match create_org(name).await {
                Ok(_) => {
                    new_name.set(String::new());
                    on_created.call(());
                }
                Err(e) => on_error.call(e.to_string()),
            }
            creating.set(false);
        });
    };

    rsx! {
        div { class: "flex flex-col sm:flex-row gap-2",
            select {
                class: "select select-bordered flex-1",
                aria_label: crate::i18n::tr("Organization"),
                value: "{selected_value}",
                onchange: move |e| on_select.call(e.value()),
                for org in orgs.iter() {
                    option { key: "{org.id}", value: "{org.id}",
                        if org.personal {
                            "{org.name} (" {crate::i18n::tr("personal")} ")"
                        } else {
                            "{org.name} — " {crate::i18n::tr(org.role.label())}
                        }
                    }
                }
            }
        }
        div { class: "flex gap-2 mt-2",
            input {
                r#type: "text",
                class: "input input-bordered flex-1",
                placeholder: crate::i18n::tr("New team name"),
                value: "{new_name}",
                oninput: move |e| new_name.set(e.value()),
                onkeydown: move |e| if e.key() == Key::Enter { create() },
            }
            button {
                class: "btn btn-primary",
                disabled: creating(),
                onclick: move |_| create(),
                if creating() { {crate::i18n::tr("Creating…")} } else { {crate::i18n::tr("Create team")} }
            }
        }
    }
}

#[component]
fn MembersPanel(
    org: OrgInfo,
    on_error: EventHandler<String>,
    on_notice: EventHandler<String>,
) -> Element {
    let mut refresh = use_signal(|| 0u32);
    let org_id = org.id.clone();

    let members = use_resource({
        let org_id = org_id.clone();
        move || {
            let org_id = org_id.clone();
            async move {
                let _ = refresh();
                list_members(Some(org_id)).await
            }
        }
    });
    let invites = use_resource({
        let org_id = org_id.clone();
        move || {
            let org_id = org_id.clone();
            async move {
                let _ = refresh();
                list_invites(Some(org_id)).await
            }
        }
    });

    let seats = use_resource({
        let org_id = org_id.clone();
        move || {
            let org_id = org_id.clone();
            async move {
                let _ = refresh();
                seat_usage(Some(org_id)).await
            }
        }
    });

    // Only admins and owners can manage people; members see the roster read-only.
    let can_manage = org.role.at_least(Role::Admin);

    rsx! {
        div { class: "mt-6",
            div { class: "flex items-baseline justify-between mb-2",
                h3 { class: "font-semibold", {crate::i18n::tr("Members")} }
                // Shown before the limit bites, so upgrading is a decision
                // rather than a surprise when an invitation is refused.
                if let Some(Ok((used, limit))) = seats() {
                    span { class: "text-xs text-base-content/60",
                        match limit {
                            Some(limit) => rsx! { {crate::i18n::tr("{used} of {limit} seats").replace("{used}", &crate::i18n::number(used as usize)).replace("{limit}", &crate::i18n::number(limit as usize))} },
                            None => rsx! { {crate::i18n::tr("{used} seats").replace("{used}", &crate::i18n::number(used as usize))} },
                        }
                    }
                }
            }
            match members() {
                None => rsx! { span { class: "loading loading-spinner loading-sm" } },
                Some(Err(e)) => rsx! { p { class: "text-sm text-error", "{e}" } },
                Some(Ok(list)) => rsx! {
                    div { class: "space-y-2",
                        for member in list {
                            MemberRow {
                                key: "{member.user_id}",
                                org_id: org.id.clone(),
                                member: member.clone(),
                                can_manage,
                                on_changed: move |_| refresh += 1,
                                on_error: move |e| on_error.call(e),
                            }
                        }
                    }
                },
            }

            if can_manage {
                InviteForm {
                    org_id: org.id.clone(),
                    on_sent: move |_| {
                        refresh += 1;
                        on_notice.call("Invitation sent.".to_string());
                    },
                    on_error: move |e| on_error.call(e),
                }

                match invites() {
                    Some(Ok(list)) if !list.is_empty() => rsx! {
                        h3 { class: "font-semibold mt-6 mb-2", {crate::i18n::tr("Pending invitations")} }
                        div { class: "space-y-2",
                            for invite in list {
                                div {
                                    key: "{invite.id}",
                                    class: "flex items-center justify-between gap-3 p-3 rounded-lg bg-base-100 border border-base-300",
                                    div { class: "min-w-0",
                                        div { class: "truncate", "{invite.email}" }
                                        div { class: "text-xs text-base-content/60", {crate::i18n::tr(invite.role.label())} }
                                    }
                                    RevokeInviteButton {
                                        org_id: org.id.clone(),
                                        invite_id: invite.id.clone(),
                                        on_revoked: move |_| refresh += 1,
                                        on_error: move |e| on_error.call(e),
                                    }
                                }
                            }
                        }
                    },
                    _ => rsx! {},
                }
            }
        }
    }
}

#[component]
fn MemberRow(
    org_id: String,
    member: MemberInfo,
    can_manage: bool,
    on_changed: EventHandler<()>,
    on_error: EventHandler<String>,
) -> Element {
    let is_owner = member.role == Role::Owner;
    let label = member.name.clone().unwrap_or_else(|| member.email.clone());

    let remove = {
        let org_id = org_id.clone();
        let user_id = member.user_id.clone();
        move |_| {
            let (org_id, user_id) = (org_id.clone(), user_id.clone());
            spawn(async move {
                match remove_member(org_id, user_id).await {
                    Ok(()) => on_changed.call(()),
                    Err(e) => on_error.call(e.to_string()),
                }
            });
        }
    };

    let change_role = {
        let org_id = org_id.clone();
        let user_id = member.user_id.clone();
        move |e: Event<FormData>| {
            let role = match e.value().as_str() {
                "admin" => Role::Admin,
                _ => Role::Member,
            };
            let (org_id, user_id) = (org_id.clone(), user_id.clone());
            spawn(async move {
                match set_member_role(org_id, user_id, role).await {
                    Ok(()) => on_changed.call(()),
                    Err(e) => on_error.call(e.to_string()),
                }
            });
        }
    };

    rsx! {
        div { class: "flex items-center justify-between gap-3 p-3 rounded-lg bg-base-100 border border-base-300",
            div { class: "min-w-0",
                div { class: "font-medium truncate", "{label}" }
                div { class: "text-xs text-base-content/60 truncate", "{member.email}" }
            }
            div { class: "flex items-center gap-2 shrink-0",
                // The owner's role is not editable here — ownership moves by
                // transfer, so an org is never left without one.
                if is_owner || !can_manage {
                    span { class: "badge badge-ghost", {crate::i18n::tr(member.role.label())} }
                } else {
                    select {
                        class: "select select-bordered select-sm",
                        value: "{member.role.as_db_str()}",
                        onchange: change_role,
                        option { value: "member", {crate::i18n::tr("Member")} }
                        option { value: "admin", {crate::i18n::tr("Admin")} }
                    }
                    button {
                        class: "btn btn-ghost btn-sm text-error",
                        onclick: remove,
                        {crate::i18n::tr("Remove")}
                    }
                }
            }
        }
    }
}

#[component]
fn InviteForm(
    org_id: String,
    on_sent: EventHandler<()>,
    on_error: EventHandler<String>,
) -> Element {
    let mut email = use_signal(String::new);
    let mut role = use_signal(|| Role::Member);
    let mut sending = use_signal(|| false);
    // Held in a signal so the closure below stays `Copy` and can be used by both
    // the button and the Enter key; a captured String would move on first use.
    let org_id = use_signal(|| org_id);

    let mut send = move || {
        let address = email.peek().trim().to_string();
        if address.is_empty() || sending() {
            return;
        }
        sending.set(true);
        let org_id = org_id();
        let chosen = role();
        spawn(async move {
            match create_invite(org_id, address, chosen).await {
                Ok(()) => {
                    email.set(String::new());
                    on_sent.call(());
                }
                Err(e) => on_error.call(e.to_string()),
            }
            sending.set(false);
        });
    };

    rsx! {
        h3 { class: "font-semibold mt-6 mb-2", {crate::i18n::tr("Invite someone")} }
        div { class: "flex flex-col sm:flex-row gap-2",
            input {
                r#type: "email",
                class: "input input-bordered flex-1",
                placeholder: "teammate@example.com",
                value: "{email}",
                oninput: move |e| email.set(e.value()),
                onkeydown: move |e| if e.key() == Key::Enter { send() },
            }
            select {
                class: "select select-bordered",
                onchange: move |e| role.set(if e.value() == "admin" { Role::Admin } else { Role::Member }),
                option { value: "member", {crate::i18n::tr("Member")} }
                option { value: "admin", {crate::i18n::tr("Admin")} }
            }
            button {
                class: "btn btn-primary",
                disabled: sending(),
                onclick: move |_| send(),
                if sending() { {crate::i18n::tr("Sending…")} } else { {crate::i18n::tr("Send invite")} }
            }
        }
    }
}

#[component]
fn RevokeInviteButton(
    org_id: String,
    invite_id: String,
    on_revoked: EventHandler<()>,
    on_error: EventHandler<String>,
) -> Element {
    let revoke = move |_| {
        let (org_id, invite_id) = (org_id.clone(), invite_id.clone());
        spawn(async move {
            match revoke_invite(org_id, invite_id).await {
                Ok(()) => on_revoked.call(()),
                Err(e) => on_error.call(e.to_string()),
            }
        });
    };

    rsx! {
        button { class: "btn btn-ghost btn-sm text-error", onclick: revoke, {crate::i18n::tr("Revoke")} }
    }
}
