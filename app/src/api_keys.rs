//! API key management: server functions + a Settings card to mint/list/revoke
//! `oat_` keys. The plaintext token is returned once and shown to the user; only
//! its hash is stored server-side.

use dioxus::prelude::*;
use dioxus_free_icons::{Icon, icons::ld_icons::*};

#[cfg(feature = "server")]
use crate::models::AppError;

use crate::components::toast::{ToastLevel, show_toast};
use crate::models::api_key::{ApiKeyInfo, NewApiKey};
use crate::orgs::SelectedOrg;

// ============================================================================
// Server functions
// ============================================================================

#[post("/api/keys/list", session: auth::UserSession)]
pub async fn list_api_keys(org_id: Option<String>) -> Result<Vec<ApiKeyInfo>, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let keys = crate::server::api_key::list(&state.db, &ctx).await?;
    Ok(keys.into_iter().map(ApiKeyInfo::from).collect())
}

/// Resolve the caller and the organization they are acting in.
///
/// Membership is verified here, so an organization id supplied by the client
/// grants nothing on its own.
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

#[post("/api/keys/create", session: auth::UserSession)]
pub async fn create_api_key(
    name: String,
    org_id: Option<String>,
) -> Result<NewApiKey, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let (token, entity) = crate::server::api_key::create(&state.db, &ctx, &name).await?;
    Ok(NewApiKey {
        token,
        info: entity.into(),
    })
}

#[post("/api/keys/revoke", session: auth::UserSession)]
pub async fn revoke_api_key(id: String, org_id: Option<String>) -> Result<(), ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let key_id = uuid::Uuid::parse_str(&id)
        .map_err(|e| ServerFnError::from(AppError::Validation(format!("invalid key id: {e}"))))?;

    // Report a refusal rather than silently succeeding: a member trying to
    // revoke someone else's key should be told, not left believing it worked.
    if !crate::server::api_key::revoke(&state.db, &ctx, key_id).await? {
        return Err(ServerFnError::from(AppError::Unauthorized));
    }
    Ok(())
}

// ============================================================================
// UI
// ============================================================================

/// Settings card to create, list, and revoke API keys.
#[component]
pub fn ApiKeysCard() -> Element {
    let org = use_context::<SelectedOrg>().0;
    let mut refresh = use_signal(|| 0u32);
    let keys = use_resource(move || async move {
        refresh();
        list_api_keys(org()).await
    });

    let mut name = use_signal(String::new);
    let mut new_token = use_signal(|| None::<String>);
    let mut error = use_signal(|| None::<String>);
    let mut creating = use_signal(|| false);

    let create = move |event: FormEvent| {
        event.prevent_default();
        let label = name.peek().trim().to_string();
        if label.is_empty() || creating() || new_token().is_some() {
            return;
        }
        creating.set(true);
        error.set(None);
        spawn(async move {
            match create_api_key(label, org()).await {
                Ok(created) => {
                    new_token.set(Some(created.token));
                    name.set(String::new());
                    refresh += 1;
                    show_toast("New API key created — copy it now", ToastLevel::Success);
                }
                Err(e) => error.set(Some(crate::models::error::error_text(&e))),
            }
            creating.set(false);
        });
    };

    rsx! {
        div { class: "card bg-base-200 border border-base-300 mt-6",
            div { class: "card-body",
                h2 { class: "card-title text-lg mb-1", {crate::i18n::tr("API keys")} }
                p { class: "text-sm text-base-content/70 mb-4",
                    {crate::i18n::tr("Authenticate the CLI, integrations, and MCP clients. Keys are shown once.")}
                }

                form { class: "flex flex-col sm:flex-row sm:items-end gap-3 mb-4", onsubmit: create,
                    label { class: "form-control flex-1",
                        span { class: "label-text", "Key name" }
                        input { r#type: "text", required: true, class: "input", placeholder: "e.g. CLI",
                            value: "{name}", oninput: move |e| name.set(e.value()), }
                    }
                    button { r#type: "submit", class: "btn btn-primary", disabled: creating() || new_token().is_some(),
                        if creating() { "Creating…" } else { "Create API key" }
                    }
                }

                // Freshly minted token (shown once)
                if let Some(token) = new_token() {
                    NewKeyReveal { token, on_dismiss: move |_| new_token.set(None) }
                }

                if let Some(err) = error() {
                    div { class: "alert alert-error mb-4", {crate::i18n::tr(&err)} }
                }

                // Existing keys
                match keys() {
                    Some(Ok(list)) if !list.is_empty() => rsx! {
                        div { class: "space-y-2",
                            for key in list {
                                ApiKeyRow {
                                    key_id: key.id.clone(),
                                    name: key.name.clone(),
                                    prefix: key.prefix.clone(),
                                    created_at: key.created_at.clone(),
                                    expires_at: key.expires_at.clone(),
                                    on_revoked: move |_| refresh += 1,
                                }
                            }
                        }
                    },
                    Some(Ok(_)) => rsx! {
                        p { class: "text-sm text-base-content/50", {crate::i18n::tr("No API keys yet.")} }
                    },
                    Some(Err(e)) => rsx! {
                        p { class: "text-sm text-error", {crate::i18n::tr("Failed to load keys: {e}").replace("{e}", &crate::models::error::error_text(&e))} }
                    },
                    None => rsx! {
                        span { class: "loading loading-spinner loading-sm" }
                    },
                }
            }
        }
    }
}

/// One-time reveal of a freshly created plaintext key. It is never retrievable
/// again, so the panel nudges the user to copy it before dismissing.
#[component]
fn NewKeyReveal(token: String, on_dismiss: EventHandler<()>) -> Element {
    rsx! {
        div { class: "mb-4 p-4 rounded-xl bg-primary/5 border border-primary/30",
            div { class: "flex items-start gap-2 mb-3",
                Icon {
                    icon: LdTriangleAlert,
                    width: 16,
                    height: 16,
                    class: "text-primary mt-0.5 shrink-0",
                }
                p { class: "text-sm text-base-content/70",
                    {crate::i18n::tr("Copy your new key now — it won't be shown again.")}
                }
            }
            CopyField { value: token }
            div { class: "flex justify-end mt-3",
                button {
                    class: "btn btn-sm btn-ghost",
                    onclick: move |_| on_dismiss.call(()),
                    {crate::i18n::tr("I've saved it")}
                }
            }
        }
    }
}

/// Readonly mono field with a copy-to-clipboard button that flips to a
/// checkmark for a moment after a successful write.
#[component]
fn CopyField(value: String) -> Element {
    let mut copied = use_signal(|| false);
    let value_for_copy = value.clone();

    let copy = move |_| {
        let value = value_for_copy.clone();
        spawn(async move {
            // `navigator.clipboard` is undefined outside a secure context, so
            // the flag follows the actual write and clears itself after 2s.
            let mut eval = document::eval(
                "const text = await dioxus.recv();
                 if (!navigator.clipboard) { throw new Error('clipboard unavailable'); }
                 await navigator.clipboard.writeText(text);
                 dioxus.send(true);
                 await new Promise((done) => setTimeout(done, 2000));
                 dioxus.send(false);",
            );
            if eval.send(value).is_err() {
                return;
            }
            while let Ok(state) = eval.recv::<bool>().await {
                copied.set(state);
            }
            copied.set(false);
        });
    };

    rsx! {
        div { class: "join w-full",
            input {
                r#type: "text",
                class: "input input-sm input-bordered join-item flex-1 font-mono text-xs",
                readonly: true,
                value: "{value}",
                onfocus: move |_| {
                    let _ = document::eval("document.activeElement?.select?.()");
                },
            }
            button {
                class: "btn btn-sm btn-ghost join-item",
                "aria-label": crate::i18n::tr("Copy to clipboard"),
                onclick: copy,
                if copied() {
                    Icon { icon: LdCheck, width: 14, height: 14, class: "text-success" }
                } else {
                    Icon { icon: LdCopy, width: 14, height: 14 }
                }
            }
        }
    }
}

#[component]
fn ApiKeyRow(
    key_id: String,
    name: String,
    prefix: String,
    created_at: String,
    expires_at: Option<String>,
    on_revoked: EventHandler<()>,
) -> Element {
    let org = use_context::<SelectedOrg>().0;
    let mut revoking = use_signal(|| false);
    let id_for_click = key_id.clone();

    let revoke = move |_| {
        if revoking() {
            return;
        }
        revoking.set(true);
        let id = id_for_click.clone();
        spawn(async move {
            if revoke_api_key(id, org()).await.is_ok() {
                on_revoked.call(());
                show_toast("API key revoked", ToastLevel::Success);
            }
            revoking.set(false);
        });
    };

    rsx! {
        div { class: "flex items-center justify-between gap-3 p-3 rounded-lg bg-base-100 border border-base-300",
            div { class: "min-w-0",
                div { class: "font-medium truncate", "{name}" }
                div { class: "text-xs text-base-content/60 font-mono", "{prefix}…" }
            }
            div { class: "flex items-center gap-3 shrink-0",
                span { class: "text-xs text-base-content/50", "{created_at}" }
                if let Some(expires) = expires_at {
                    span { class: "badge badge-outline badge-xs",
                        "expires {expires.get(..10).unwrap_or(&expires)}"
                    }
                }
                button {
                    class: "btn btn-ghost btn-xs text-error",
                    disabled: revoking(),
                    onclick: revoke,
                    {crate::i18n::tr("Revoke")}
                }
            }
        }
    }
}
