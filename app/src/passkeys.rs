//! Passkey management: server functions to list and remove a user's passkeys
//! (`AUTH_MODE=local`, where this app is the WebAuthn Relying Party) and the
//! Settings card that also enrolls a new one through oxidt-auth's browser helper.
//! Dual-target like `api_keys`.

use dioxus::prelude::*;

#[cfg(feature = "server")]
use crate::models::AppError;

use crate::components::toast::{ToastLevel, show_toast};
use crate::models::passkey::PasskeySummary;
use crate::waitlist::use_site_flags;

// ============================================================================
// Server functions
// ============================================================================

#[post("/api/passkeys/list", session: auth::UserSession)]
pub async fn list_passkeys() -> Result<Vec<PasskeySummary>, ServerFnError> {
    let data = session
        .data()
        .map_err(|_| ServerFnError::from(AppError::Unauthorized))?;
    let state = crate::server::state::AppState::global();
    let user_id = uuid::Uuid::parse_str(&data.id)
        .map_err(|e| ServerFnError::from(AppError::Validation(format!("invalid user id: {e}"))))?;
    Ok(crate::server::passkey_store::list_summaries(&state.db, user_id).await?)
}

#[post("/api/passkeys/removal-code", session: auth::UserSession, browser: tower_sessions::Session, headers: axum::http::HeaderMap, state: axum::Extension<crate::server::state::AppState>)]
pub async fn request_removal_code(id: String) -> Result<(), ServerFnError> {
    let data = session
        .data()
        .map_err(|_| ServerFnError::from(AppError::Unauthorized))?;
    let state = &state.0;
    let session_hash = crate::server::passkey_removal::session_hash(state, &browser, &headers)?;
    crate::server::passkey_removal::request(
        state,
        &crate::server::auth_store::AppEmailSender::new(state.clone()),
        data.id.parse().map_err(AppError::from)?,
        &session_hash,
        id.parse().map_err(AppError::from)?,
    )
    .await?;
    Ok(())
}

/// Removal consumes fresh, session-bound email proof, including for the last
/// passkey: email OTP remains the account's sign-in fallback.
#[post("/api/passkeys/delete", session: auth::UserSession, browser: tower_sessions::Session, headers: axum::http::HeaderMap, state: axum::Extension<crate::server::state::AppState>)]
pub async fn delete_passkey(id: String, code: String) -> Result<(), ServerFnError> {
    let data = session
        .data()
        .map_err(|_| ServerFnError::from(AppError::Unauthorized))?;
    let state = &state.0;
    let session_hash = crate::server::passkey_removal::session_hash(state, &browser, &headers)?;
    crate::server::passkey_removal::confirm(
        state,
        data.id.parse().map_err(AppError::from)?,
        &session_hash,
        id.parse().map_err(AppError::from)?,
        code,
    )
    .await?;
    Ok(())
}

// ============================================================================
// UI
// ============================================================================

/// Settings card: the user's passkeys, with removal and labelled enrollment.
///
/// Renders nothing outside local auth mode: in FerrisKey mode passkeys belong
/// to the identity provider. The hooks run either way so their order does not
/// change when the site flags resolve.
#[component]
pub fn PasskeysCard() -> Element {
    let local = use_site_flags().local_login;
    let mut refresh = use_signal(|| 0u32);
    let passkeys = use_resource(move || async move {
        refresh();
        list_passkeys().await
    });

    let mut name = use_signal(String::new);
    let mut error = use_signal(|| None::<String>);
    let mut enrolling = use_signal(|| false);

    let enroll = move |_| {
        if enrolling() {
            return;
        }
        enrolling.set(true);
        error.set(None);
        let label = name.peek().trim().to_string();
        spawn(async move {
            #[cfg(feature = "web")]
            {
                let label = (!label.is_empty()).then_some(label);
                match auth::webauthn_helpers::enroll_passkey_named(label.as_deref()).await {
                    Ok(()) => {
                        name.set(String::new());
                        refresh += 1;
                        show_toast("Passkey added", ToastLevel::Success);
                    }
                    Err(e) => error.set(Some(e)),
                }
            }
            #[cfg(not(feature = "web"))]
            {
                let _ = label;
            }
            enrolling.set(false);
        });
    };

    if !local {
        return rsx! {};
    }

    rsx! {
        div { class: "card bg-base-200 border border-base-300 mt-6",
            div { class: "card-body",
                h2 { class: "card-title text-lg mb-1", {crate::i18n::tr("Passkeys")} }
                p { class: "text-sm text-base-content/70 mb-4",
                    {crate::i18n::tr("Sign in with your fingerprint, face, or screen lock. Passkeys live on your ")}
                    {crate::i18n::tr("devices; the email code always works as a fallback.")}
                }

                div { class: "flex flex-col sm:flex-row sm:items-end gap-3 mb-4",
                    label { class: "form-control flex-1",
                        span { class: "label-text", "Device name" }
                        input {
                            r#type: "text",
                            class: "input input-bordered",
                            placeholder: "e.g. Laptop",
                            value: "{name}",
                            oninput: move |e| name.set(e.value()),
                        }
                    }
                    button {
                        class: "btn btn-primary",
                        disabled: enrolling(),
                        onclick: enroll,
                        if enrolling() { {crate::i18n::tr("Waiting for device…")} } else { {crate::i18n::tr("Add passkey")} }
                    }
                }

                if let Some(err) = error() {
                    div { class: "alert alert-error mb-4", {crate::i18n::tr(&err)} }
                }

                match passkeys() {
                    Some(Ok(list)) if !list.is_empty() => rsx! {
                        div { class: "space-y-2",
                            for passkey in list {
                                PasskeyRow {
                                    key: "{passkey.id}",
                                    passkey: passkey.clone(),
                                    on_removed: move |_| refresh += 1,
                                }
                            }
                        }
                    },
                    Some(Ok(_)) => rsx! {
                        p { class: "text-sm text-base-content/50", {crate::i18n::tr("No passkeys yet.")} }
                    },
                    Some(Err(e)) => rsx! {
                        p { class: "text-sm text-error", {crate::i18n::tr("Failed to load passkeys: {e}").replace("{e}", &crate::models::error::error_text(&e))} }
                    },
                    None => rsx! {
                        span { class: "loading loading-spinner loading-sm" }
                    },
                }
            }
        }
    }
}

#[component]
fn PasskeyRow(passkey: PasskeySummary, on_removed: EventHandler<()>) -> Element {
    let mut removing = use_signal(|| false);
    let mut code_sent = use_signal(|| false);
    let mut code = use_signal(String::new);
    let mut error = use_signal(|| None::<String>);
    let id_for_click = passkey.id.clone();
    let id_for_confirm = passkey.id.clone();

    let remove = move |_| {
        if removing() {
            return;
        }
        removing.set(true);
        error.set(None);
        let id = id_for_click.clone();
        spawn(async move {
            match request_removal_code(id).await {
                Ok(()) => code_sent.set(true),
                Err(e) => error.set(Some(crate::models::error::error_text(&e))),
            }
            removing.set(false);
        });
    };

    let confirm = move |event: FormEvent| {
        event.prevent_default();
        if removing() {
            return;
        }
        removing.set(true);
        error.set(None);
        let id = id_for_confirm.clone();
        let submitted_code = code();
        code.set(String::new());
        spawn(async move {
            match delete_passkey(id, submitted_code).await {
                Ok(()) => {
                    on_removed.call(());
                    show_toast("Passkey removed", ToastLevel::Success);
                }
                Err(e) => error.set(Some(crate::models::error::error_text(&e))),
            }
            removing.set(false);
        });
    };

    let label = if passkey.name.is_empty() {
        crate::i18n::tr("Unnamed passkey")
    } else {
        passkey.name.clone()
    };
    let added = day(&passkey.created_at);
    let used = match &passkey.last_used_at {
        Some(at) => crate::i18n::tr("last used {date}").replace("{date}", day(at)),
        None => crate::i18n::tr("never used"),
    };

    rsx! {
        div { class: "flex items-center justify-between gap-3 p-3 rounded-lg bg-base-100 border border-base-300",
            div { class: "min-w-0",
                div { class: "font-medium truncate flex items-center gap-2",
                    "{label}"
                    if passkey.backed_up {
                        span { class: "badge badge-outline badge-xs", {crate::i18n::tr("synced")} }
                    }
                }
                div { class: "text-xs text-base-content/60", {crate::i18n::tr("Added {added} · {used}").replace("{added}", added).replace("{used}", &used)} }
            }
            button {
                class: "btn btn-ghost btn-xs text-error shrink-0",
                disabled: removing(),
                onclick: remove,
                if code_sent() { "Send new code" } else { {crate::i18n::tr("Remove")} }
            }
        }
        if code_sent() {
            form { class: "space-y-2", onsubmit: confirm,
                label { class: "form-control",
                    span { class: "label-text", "Enter the code sent to your email to remove this passkey." }
                    input {
                        class: "input input-bordered", r#type: "text", inputmode: "numeric",
                        autocomplete: "one-time-code", pattern: "[0-9]{6}", maxlength: "6",
                        required: true, value: "{code}",
                        oninput: move |event| code.set(event.value()),
                    }
                }
                div { class: "flex gap-2",
                    button { r#type: "submit", class: "btn btn-error btn-sm", disabled: removing(), "Confirm removal" }
                    button {
                        r#type: "button", class: "btn btn-ghost btn-sm", disabled: removing(),
                        onclick: move |_| { code_sent.set(false); code.set(String::new()); error.set(None); },
                        "Cancel"
                    }
                }
            }
        }
        if let Some(message) = error() {
            p { role: "alert", class: "text-sm text-error", "{message}" }
        }
    }
}

/// The calendar day of an RFC 3339 timestamp, which is all a settings row needs.
fn day(rfc3339: &str) -> &str {
    rfc3339.get(..10).unwrap_or(rfc3339)
}
