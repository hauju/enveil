//! Proxy approval server functions.
//!
//! Every endpoint resolves an `OrgContext` first, like the secret functions;
//! the store decides who may decide.

use dioxus::prelude::*;
use serde::{Deserialize, Serialize};

#[cfg(feature = "server")]
use crate::models::AppError;
#[cfg(feature = "server")]
use crate::secrets::{actor, caller_org, parse_id};

/// How long an approval lasts, in hours. `None` is until revoked, and last so
/// it is never the one picked without looking.
pub const DURATIONS: [(&str, Option<i64>); 4] = [
    ("1 hour", Some(1)),
    ("1 day", Some(24)),
    ("30 days", Some(720)),
    ("Until revoked", None),
];

/// A waiting request or a live grant, as the browser sees it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GrantInfo {
    pub id: String,
    pub project_name: String,
    pub environment_name: String,
    pub secret_key: String,
    pub identity_name: String,
    pub host: String,
    /// `pending` or `approved`.
    pub status: String,
    pub requested_at: String,
    pub last_requested_at: String,
    /// RFC 3339; `None` on an approved grant means until revoked.
    pub expires_at: Option<String>,
    /// Whether the caller may decide or revoke it. The server checks again.
    pub can_decide: bool,
}

#[post("/api/approvals", session: auth::UserSession)]
pub async fn list_approvals(org_id: Option<String>) -> Result<Vec<GrantInfo>, ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let grants = crate::server::approval::list(&state.db, &ctx).await?;
    Ok(grants
        .into_iter()
        .map(|g| GrantInfo {
            id: g.id.to_string(),
            project_name: g.project_name,
            environment_name: g.environment_name,
            secret_key: g.secret_key,
            identity_name: g.identity_name,
            host: g.host,
            status: g.status,
            requested_at: g.requested_at.to_rfc3339(),
            last_requested_at: g.last_requested_at.to_rfc3339(),
            expires_at: g.expires_at.map(|t| t.to_rfc3339()),
            can_decide: g.can_decide,
        })
        .collect())
}

/// Approve a waiting request for one of [`DURATIONS`].
#[post("/api/approvals/approve", session: auth::UserSession)]
pub async fn approve(
    org_id: Option<String>,
    grant_id: String,
    hours: Option<i64>,
) -> Result<(), ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let grant_id = parse_id("request id", &grant_id)?;
    if !DURATIONS.iter().any(|(_, choice)| *choice == hours) {
        return Err(AppError::Validation("Pick one of the offered durations.".into()).into());
    }
    crate::server::approval::approve(
        &state.db,
        &ctx,
        actor(&ctx),
        grant_id,
        hours.map(chrono::Duration::hours),
        None,
    )
    .await?;
    Ok(())
}

#[post("/api/approvals/deny", session: auth::UserSession)]
pub async fn deny(org_id: Option<String>, grant_id: String) -> Result<(), ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let grant_id = parse_id("request id", &grant_id)?;
    crate::server::approval::deny(&state.db, &ctx, actor(&ctx), grant_id, None).await?;
    Ok(())
}

#[post("/api/approvals/revoke", session: auth::UserSession)]
pub async fn revoke(org_id: Option<String>, grant_id: String) -> Result<(), ServerFnError> {
    let (state, ctx) = caller_org(session, org_id).await?;
    let grant_id = parse_id("grant id", &grant_id)?;
    crate::server::approval::revoke(&state.db, &ctx, actor(&ctx), grant_id, None).await?;
    Ok(())
}
