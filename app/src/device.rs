//! Server functions behind the `/device` page, where a signed-in user approves
//! a device sign-in (RFC 8628) by its user code. See `server/oauth/device.rs`.

use dioxus::prelude::*;
use serde::{Deserialize, Serialize};

#[cfg(feature = "server")]
use crate::models::AppError;

/// A pending device sign-in, as the page shows it before approval.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceRequestInfo {
    /// `XXXX-XXXX`.
    pub user_code: String,
    pub client_name: String,
    pub scope: String,
}

/// The signed-in caller, charged one attempt against their budget for
/// entering user codes. A code is short enough to guess given unlimited tries;
/// ten a minute over its ten minutes is not.
#[cfg(feature = "server")]
async fn caller(
    session: auth::UserSession,
) -> Result<(&'static crate::server::state::AppState, uuid::Uuid), ServerFnError> {
    let data = session
        .data()
        .map_err(|_| ServerFnError::from(AppError::Unauthorized))?;
    let state = crate::server::state::AppState::global();
    let user_id = uuid::Uuid::parse_str(&data.id)
        .map_err(|e| ServerFnError::from(AppError::Validation(format!("invalid user id: {e}"))))?;
    let limiter = crate::server::rate_limit::SharedRateLimiter::per_minute(
        state.db.pool.clone(),
        "device-verify",
        10,
    );
    if !limiter.check(&user_id.to_string()).await? {
        return Err(AppError::LimitExceeded(
            "Too many codes entered. Wait a minute and try again.".to_string(),
        )
        .into());
    }
    Ok((state, user_id))
}

/// Look up a pending device sign-in by the code the user typed.
#[post("/api/device/lookup", session: auth::UserSession)]
pub async fn lookup_device_code(user_code: String) -> Result<DeviceRequestInfo, ServerFnError> {
    use crate::server::oauth::device::{display_user_code, normalize_user_code};

    let (state, _) = caller(session).await?;
    let code = normalize_user_code(&user_code);
    let request = crate::server::oauth::store::pending_device_code(&state.db, &code)
        .await?
        .ok_or(AppError::VerificationRequired)?;
    Ok(DeviceRequestInfo {
        user_code: display_user_code(&code),
        client_name: request.client_name.unwrap_or(request.client_id),
        scope: request.scope,
    })
}

/// Approve or deny a pending device sign-in. An approval connects the
/// organization chosen on the page, checked against membership like the
/// browser consent screen's.
#[post("/api/device/decide", session: auth::UserSession)]
pub async fn decide_device_code(
    user_code: String,
    approve: bool,
    org_id: Option<String>,
) -> Result<(), ServerFnError> {
    let (state, user_id) = caller(session).await?;
    let approval = if approve {
        let chosen = org_id
            .map(|id| uuid::Uuid::parse_str(&id))
            .transpose()
            .map_err(|e| AppError::Validation(format!("invalid organization id: {e}")))?;
        let ctx =
            crate::server::org_context::OrgContext::resolve_or_personal(&state.db, user_id, chosen)
                .await?;
        Some((user_id, ctx.org_id()))
    } else {
        None
    };
    let code = crate::server::oauth::device::normalize_user_code(&user_code);
    if !crate::server::oauth::store::decide_device_code(&state.db, &code, approval).await? {
        return Err(AppError::VerificationRequired.into());
    }
    Ok(())
}
