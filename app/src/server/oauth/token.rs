//! Token endpoint: exchange an authorization code (+ PKCE verifier), a device
//! code (see `device.rs`) or a refresh token for an opaque `oat_` access token
//! minted through the API-key store, plus a fresh refresh token. Also the revocation endpoint (RFC 7009),
//! which ends the session those tokens belong to.

use axum::Form;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use sqlx::PgConnection;
use uuid::Uuid;

use super::store;
use crate::models::AppError;
use crate::server::api_key::{self, ClientBinding};
use crate::server::org_context::OrgContext;
use crate::server::state::AppState;

/// How long an access token minted for an MCP client stays valid. When it
/// expires the client gets a 401 and trades its refresh token for a new one.
/// Membership is re-resolved on every request, so this does not bound how
/// long a removed member keeps access; it bounds how long a leaked access
/// token works on its own.
pub const ACCESS_TOKEN_TTL_SECONDS: u64 = 30 * 24 * 60 * 60;

/// How long a refresh token stays valid. Every refresh rotates it and starts
/// the clock again, so only a client unused for this long has to re-run the
/// OAuth flow.
pub const REFRESH_TOKEN_TTL_SECONDS: u64 = 90 * 24 * 60 * 60;

/// How long after its rotation a refresh token may come back from its own
/// client without ending the session.
///
/// The server rotates before the response reaches the client. If it never
/// arrives (a timeout, a failed keychain write), the client still holds only
/// the old token and presents it again, which would otherwise look like a
/// replay and log the user out. Within this window, and only while the pair
/// issued in that rotation has never been used, the old token is answered by
/// retiring that pair and issuing a fresh one. A stolen token replayed inside
/// the window costs the real client only its unused successor, and the next
/// time that client presents the successor it is a replay and the family is
/// revoked as before. Kept short because it is a window in which a rotated
/// token still works.
pub const REFRESH_GRACE_SECONDS: u64 = 60;

/// Dashboard label for a key whose client registered without a name.
const DEFAULT_KEY_LABEL: &str = "Claude (MCP)";

#[derive(Debug, Deserialize)]
pub struct TokenForm {
    pub grant_type: Option<String>,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub client_id: Option<String>,
    pub code_verifier: Option<String>,
    pub refresh_token: Option<String>,
    pub device_code: Option<String>,
}

/// OAuth error responses must be JSON with `Cache-Control: no-store`.
pub(super) fn token_error(code: StatusCode, error: &str) -> Response {
    (
        code,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({ "error": error })),
    )
        .into_response()
}

use axum::Json;

pub async fn token(state: AppState, Form(form): Form<TokenForm>) -> Response {
    match form.grant_type.as_deref() {
        Some("authorization_code") => {}
        Some("refresh_token") => return refresh(&state, &form).await,
        Some(super::device::GRANT_TYPE) => return super::device::poll(&state, &form).await,
        _ => return token_error(StatusCode::BAD_REQUEST, "unsupported_grant_type"),
    }
    let (Some(code), Some(verifier)) = (form.code.as_deref(), form.code_verifier.as_deref()) else {
        return token_error(StatusCode::BAD_REQUEST, "invalid_request");
    };

    let entry = match store::take_code(&state.db, code).await {
        Ok(Some(e)) => e,
        Ok(None) => return token_error(StatusCode::BAD_REQUEST, "invalid_grant"),
        Err(_) => return token_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
    };

    // Defense in depth: the TTL index reaps expired codes, but check explicitly.
    if entry.expires_at < chrono::Utc::now() {
        return token_error(StatusCode::BAD_REQUEST, "invalid_grant");
    }
    if form
        .client_id
        .as_deref()
        .is_some_and(|c| c != entry.client_id)
    {
        return token_error(StatusCode::BAD_REQUEST, "invalid_grant");
    }
    if form
        .redirect_uri
        .as_deref()
        .is_some_and(|r| r != entry.redirect_uri)
    {
        return token_error(StatusCode::BAD_REQUEST, "invalid_grant");
    }
    if !crypto::verify_pkce_s256(verifier, &entry.code_challenge) {
        return token_error(StatusCode::BAD_REQUEST, "invalid_grant");
    }

    // Mint a long-lived opaque token that the API/MCP dual-auth path validates.
    // Re-resolve rather than trusting the code: membership may have changed
    // between consent and redemption, and a revoked member must not walk away
    // with a working key.
    let ctx = match crate::server::org_context::OrgContext::resolve(
        &state.db,
        entry.user_id,
        entry.org_id,
    )
    .await
    {
        Ok(ctx) => ctx,
        Err(_) => return token_error(StatusCode::BAD_REQUEST, "invalid_grant"),
    };
    let client = match store::find_client(&state.db, &entry.client_id).await {
        Ok(Some(client)) => client,
        Ok(None) => return token_error(StatusCode::BAD_REQUEST, "invalid_grant"),
        Err(_) => return token_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
    };

    // A new consent starts a new refresh token family.
    let issued = async {
        let mut tx = state.db.pool.begin().await?;
        let granted = mint(&mut tx, &ctx, &client, &entry.scope, Uuid::new_v4()).await?;
        tx.commit().await?;
        Ok::<_, AppError>(granted)
    }
    .await;
    match issued {
        Ok(granted) => granted.into_response(),
        Err(e) => {
            tracing::error!("failed to issue OAuth tokens: {e}");
            token_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error")
        }
    }
}

/// `grant_type=refresh_token`: rotate the presented token and mint a new access
/// token with the scope and tenant of the original consent.
async fn refresh(state: &AppState, form: &TokenForm) -> Response {
    let Some(presented) = form.refresh_token.as_deref() else {
        return token_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    // A public client authenticates only by naming itself, so an absent or
    // unknown client_id is a failed client authentication.
    let Some(client_id) = form.client_id.as_deref() else {
        return token_error(StatusCode::UNAUTHORIZED, "invalid_client");
    };
    let client = match store::find_client(&state.db, client_id).await {
        Ok(Some(client)) => client,
        Ok(None) => return token_error(StatusCode::UNAUTHORIZED, "invalid_client"),
        Err(_) => return token_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
    };

    let token_hash = crypto::hash_api_key(presented);
    let found = match store::find_refresh_token(&state.db.pool, &token_hash).await {
        Ok(Some(found)) => found,
        Ok(None) => return token_error(StatusCode::BAD_REQUEST, "invalid_grant"),
        Err(_) => return token_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
    };

    // Same reasoning as at the code exchange: a member removed since consent
    // must not be able to renew their way back in.
    let ctx = match OrgContext::resolve(&state.db, found.user_id, found.org_id).await {
        Ok(ctx) => ctx,
        Err(_) => return token_error(StatusCode::BAD_REQUEST, "invalid_grant"),
    };

    match rotate(state, &ctx, &client, &token_hash, found.family_id).await {
        Ok(Some(granted)) => granted.into_response(),
        Ok(None) => token_error(StatusCode::BAD_REQUEST, "invalid_grant"),
        Err(e) => {
            tracing::error!("failed to rotate a refresh token: {e}");
            token_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error")
        }
    }
}

/// Decide on a presented refresh token in one transaction, under its family's
/// lock: rotate it, recover a lost response under [`REFRESH_GRACE_SECONDS`],
/// or revoke the family of a replayed token. `None` is an invalid grant.
///
/// Rotating, minting and storing the new pair commit together, so a replay or
/// a revocation waiting on the lock sees the new pair and ends it too.
async fn rotate(
    state: &AppState,
    ctx: &OrgContext,
    client: &store::OAuthClientEntity,
    token_hash: &str,
    family_id: Uuid,
) -> Result<Option<Granted>, AppError> {
    let mut tx = state.db.pool.begin().await?;
    store::lock_refresh_family(&mut tx, family_id).await?;
    // Read again under the lock: whoever held it may have rotated or revoked
    // this token in the meantime.
    let Some(presented) = store::find_refresh_token(&mut *tx, token_hash).await? else {
        return Ok(None);
    };
    let own = presented.client_id == client.client_id;

    if !presented.revoked {
        // Another client's live token is refused and left alone.
        if !own {
            return Ok(None);
        }
        store::retire_refresh_token(&mut tx, presented.id).await?;
    } else {
        let successor = if own {
            store::unused_successor(&mut tx, presented.id, REFRESH_GRACE_SECONDS as f64).await?
        } else {
            None
        };
        let Some(successor) = successor else {
            // A token that was already rotated away coming back means two
            // parties hold the chain, and we cannot tell which is legitimate.
            store::revoke_refresh_family_in(&mut tx, family_id).await?;
            tx.commit().await?;
            return Ok(None);
        };
        // The response carrying the successor never reached the client.
        store::retire_refresh_token(&mut tx, successor).await?;
    }

    let granted = mint(&mut tx, ctx, client, &presented.scope, family_id).await?;
    store::set_successor(&mut tx, presented.id, granted.refresh_id).await?;
    tx.commit().await?;
    Ok(Some(granted))
}

#[derive(Debug, Deserialize)]
pub struct RevokeForm {
    pub token: Option<String>,
    pub token_type_hint: Option<String>,
    pub client_id: Option<String>,
}

/// `POST /oauth/revoke`: end the refresh token family a refresh or access
/// token belongs to, or just the access token when it has no family.
///
/// Answers 200 with an empty body whether or not anything was revoked, as RFC
/// 7009 asks: an unknown or already revoked token is the outcome the caller
/// wanted, and a different answer would tell a guesser which tokens exist.
pub async fn revoke(state: AppState, Form(form): Form<RevokeForm>) -> Response {
    // The hint only orders the lookups, and both are cheap, so it is checked
    // but not followed.
    if !matches!(
        form.token_type_hint.as_deref(),
        None | Some("refresh_token" | "access_token")
    ) {
        return token_error(StatusCode::BAD_REQUEST, "unsupported_token_type");
    }
    let Some(presented) = form.token.as_deref() else {
        return token_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    // Same client authentication as a refresh: a public client names itself.
    let Some(client_id) = form.client_id.as_deref() else {
        return token_error(StatusCode::UNAUTHORIZED, "invalid_client");
    };
    match store::find_client(&state.db, client_id).await {
        Ok(Some(_)) => {}
        Ok(None) => return token_error(StatusCode::UNAUTHORIZED, "invalid_client"),
        Err(_) => return token_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
    }

    match revoke_token(&state, presented, client_id).await {
        Ok(()) => StatusCode::OK.into_response(),
        Err(e) => {
            tracing::error!("failed to revoke an OAuth token: {e}");
            token_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error")
        }
    }
}

/// Look `presented` up as a refresh token, then as an access token, and revoke
/// it only if it was issued to `client_id`.
async fn revoke_token(state: &AppState, presented: &str, client_id: &str) -> Result<(), AppError> {
    let token_hash = crypto::hash_api_key(presented);
    if let Some(family_id) = store::refresh_family(&state.db, &token_hash, client_id).await? {
        return store::revoke_refresh_family(&state.db, family_id).await;
    }
    // Looked up, not used: revoking must not stamp the key as used.
    let Some(key) = api_key::find(&state.db, presented).await? else {
        return Ok(());
    };
    if key.client_id.as_deref() != Some(client_id) {
        return Ok(());
    }
    match store::refresh_family_of_key(&state.db.pool, key.id).await? {
        Some(family_id) => store::revoke_refresh_family(&state.db, family_id).await,
        None => store::revoke_access_token(&state.db, key.id).await,
    }
}

/// An access token and refresh token just minted, not yet sent.
pub(super) struct Granted {
    access_token: String,
    refresh_token: String,
    /// Row id of the refresh token, to link its predecessor to it.
    refresh_id: Uuid,
    scope: String,
}

impl IntoResponse for Granted {
    fn into_response(self) -> Response {
        (
            [(header::CACHE_CONTROL, "no-store")],
            Json(json!({
                "access_token": self.access_token,
                "token_type": "Bearer",
                "expires_in": ACCESS_TOKEN_TTL_SECONDS,
                "refresh_token": self.refresh_token,
                "scope": self.scope,
            })),
        )
            .into_response()
    }
}

/// How a key minted for `client` is labeled in the dashboard: the name it
/// registered with, cut to the 64 characters a key name allows.
fn key_label(client: &store::OAuthClientEntity) -> String {
    client
        .client_name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(|name| name.chars().take(64).collect())
        .unwrap_or_else(|| DEFAULT_KEY_LABEL.to_string())
}

/// Mint an access token and a refresh token in `family_id`, in the caller's
/// transaction.
pub(super) async fn mint(
    conn: &mut PgConnection,
    ctx: &OrgContext,
    client: &store::OAuthClientEntity,
    scope: &str,
    family_id: Uuid,
) -> Result<Granted, AppError> {
    let binding = ClientBinding {
        client_id: &client.client_id,
        scope,
        ttl_seconds: ACCESS_TOKEN_TTL_SECONDS as f64,
    };
    let (access_token, key) =
        api_key::create_for_client(&mut *conn, ctx, &key_label(client), binding).await?;

    let refresh_token = crypto::generate_invitation_token()
        .map_err(|_| AppError::Internal("refresh token generation failed".to_string()))?;
    let refresh_id = store::insert_refresh_token(
        conn,
        store::NewRefreshToken {
            token_hash: &crypto::hash_api_key(&refresh_token),
            family_id,
            client_id: &client.client_id,
            user_id: ctx.user_id(),
            org_id: ctx.org_id(),
            scope,
            api_key_id: key.id,
            ttl_seconds: REFRESH_TOKEN_TTL_SECONDS as f64,
        },
    )
    .await?;

    Ok(Granted {
        access_token,
        refresh_token,
        refresh_id,
        scope: scope.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::db::Database;
    use crate::server::test_support::{seed_user, test_state};
    use sqlx::PgPool;

    const CLIENT: &str = "mcp_test_cli";
    const REDIRECT: &str = "http://localhost:9999/callback";
    const VERIFIER: &str = "test-verifier-string-of-plausible-length";

    /// Two registered clients, a user, and an authorization code they approved
    /// for the first.
    async fn approved(pool: PgPool) -> AppState {
        let state = test_state(Database::from_pool(pool));
        let user = seed_user(&state.db, "refresh").await;
        let org = crate::server::org::create_personal(&state.db, user, "refresh@example.test")
            .await
            .unwrap();
        for client_id in [CLIENT, "mcp_test_other"] {
            store::insert_client(
                &state.db,
                Uuid::new_v4(),
                client_id,
                &[REDIRECT.to_string()],
                None,
            )
            .await
            .unwrap();
        }
        store::insert_code(
            &state.db,
            store::NewAuthorizationCode {
                id: Uuid::new_v4(),
                code: "code",
                client_id: CLIENT,
                redirect_uri: REDIRECT,
                code_challenge: &crypto::pkce_s256_challenge(VERIFIER),
                user_id: user,
                org_id: org.id,
                scope: "mcp",
                ttl_seconds: 60.0,
            },
        )
        .await
        .unwrap();
        state
    }

    async fn post(state: &AppState, form: serde_json::Value) -> (StatusCode, serde_json::Value) {
        let res = token(state.clone(), Form(serde_json::from_value(form).unwrap())).await;
        let status = res.status();
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    async fn exchange(state: &AppState) -> serde_json::Value {
        let (status, body) = post(
            state,
            json!({
                "grant_type": "authorization_code",
                "code": "code",
                "redirect_uri": REDIRECT,
                "client_id": CLIENT,
                "code_verifier": VERIFIER,
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn refresh_with(
        state: &AppState,
        client_id: &str,
        refresh_token: &str,
    ) -> (StatusCode, serde_json::Value) {
        post(
            state,
            json!({
                "grant_type": "refresh_token",
                "refresh_token": refresh_token,
                "client_id": client_id,
            }),
        )
        .await
    }

    fn refresh_of(body: &serde_json::Value) -> String {
        body["refresh_token"]
            .as_str()
            .expect("a refresh token")
            .to_string()
    }

    async fn revoke_with(state: &AppState, form: serde_json::Value) -> (StatusCode, String) {
        let res = revoke(state.clone(), Form(serde_json::from_value(form).unwrap())).await;
        let status = res.status();
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    /// Whether API auth would accept the access token. Looks it up without
    /// stamping it as used, which would end the refresh grace period.
    async fn access_verifies(state: &AppState, body: &serde_json::Value) -> bool {
        api_key::find(&state.db, body["access_token"].as_str().unwrap())
            .await
            .unwrap()
            .is_some()
    }

    #[sqlx::test]
    async fn the_code_exchange_returns_a_hashed_refresh_token(pool: PgPool) {
        let state = approved(pool).await;
        let refresh = refresh_of(&exchange(&state).await);

        // Only the hash is stored, so a leaked table yields nothing usable.
        let hashes: Vec<String> = sqlx::query_scalar("SELECT token_hash FROM oauth_refresh_tokens")
            .fetch_all(&state.db.pool)
            .await
            .unwrap();
        assert_eq!(hashes, vec![crypto::hash_api_key(&refresh)]);
    }

    #[sqlx::test]
    async fn a_refresh_mints_a_new_access_token_and_rotates_the_refresh_token(pool: PgPool) {
        let state = approved(pool).await;
        let first = exchange(&state).await;

        let (status, second) = refresh_with(&state, CLIENT, &refresh_of(&first)).await;
        assert_eq!(status, StatusCode::OK, "{second}");
        assert_ne!(second["access_token"], first["access_token"]);
        assert_ne!(refresh_of(&second), refresh_of(&first));
        assert_eq!(
            second["expires_in"].as_u64(),
            Some(ACCESS_TOKEN_TTL_SECONDS)
        );

        // Same binding as the original consent, not just a fresh string.
        let key = api_key::verify(&state.db, second["access_token"].as_str().unwrap())
            .await
            .unwrap()
            .expect("the new access token verifies");
        assert_eq!(key.client_id.as_deref(), Some(CLIENT));
        assert_eq!(key.scope.as_deref(), Some("mcp"));

        // A refresh leaves one working access token, not two.
        assert!(!access_verifies(&state, &first).await);
    }

    #[sqlx::test]
    async fn replaying_a_rotated_refresh_token_revokes_the_family(pool: PgPool) {
        let state = approved(pool).await;
        let first = exchange(&state).await;
        let (_, second) = refresh_with(&state, CLIENT, &refresh_of(&first)).await;
        // The new pair is in use, so its response was not lost and the grace
        // rule does not apply.
        assert!(
            api_key::verify(&state.db, second["access_token"].as_str().unwrap())
                .await
                .unwrap()
                .is_some()
        );

        let (status, body) = refresh_with(&state, CLIENT, &refresh_of(&first)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_grant");

        // Whoever held the newer token loses it too, with its access token.
        let (status, body) = refresh_with(&state, CLIENT, &refresh_of(&second)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_grant");
        assert!(
            api_key::verify(&state.db, second["access_token"].as_str().unwrap())
                .await
                .unwrap()
                .is_none()
        );
    }

    #[sqlx::test]
    async fn an_expired_refresh_token_is_rejected(pool: PgPool) {
        let state = approved(pool).await;
        let first = exchange(&state).await;
        sqlx::query("UPDATE oauth_refresh_tokens SET expires_at = NOW() - INTERVAL '1 second'")
            .execute(&state.db.pool)
            .await
            .unwrap();

        let (status, body) = refresh_with(&state, CLIENT, &refresh_of(&first)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_grant");
    }

    #[sqlx::test]
    async fn another_client_cannot_use_the_refresh_token(pool: PgPool) {
        let state = approved(pool).await;
        let first = exchange(&state).await;

        let (status, body) = refresh_with(&state, "mcp_test_other", &refresh_of(&first)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_grant");

        let (status, body) =
            refresh_with(&state, "mcp_never_registered", &refresh_of(&first)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], "invalid_client");

        // Neither attempt spent the token for the client it was issued to.
        let (status, _) = refresh_with(&state, CLIENT, &refresh_of(&first)).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[sqlx::test]
    async fn revoking_the_access_token_ends_its_refresh_token(pool: PgPool) {
        let state = approved(pool).await;
        let first = exchange(&state).await;
        let key = api_key::verify(&state.db, first["access_token"].as_str().unwrap())
            .await
            .unwrap()
            .unwrap();
        let ctx = OrgContext::resolve(&state.db, key.user_id, key.org_id)
            .await
            .unwrap();
        assert!(api_key::revoke(&state.db, &ctx, key.id).await.unwrap());

        // Otherwise revoking a client's key in the dashboard would last only
        // until its next refresh.
        let (status, body) = refresh_with(&state, CLIENT, &refresh_of(&first)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_grant");
    }

    #[sqlx::test]
    async fn revoking_the_refresh_token_ends_the_session(pool: PgPool) {
        let state = approved(pool).await;
        let first = exchange(&state).await;

        let (status, body) = revoke_with(
            &state,
            json!({
                "token": refresh_of(&first),
                "token_type_hint": "refresh_token",
                "client_id": CLIENT,
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "");

        let (status, body) = refresh_with(&state, CLIENT, &refresh_of(&first)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_grant");
        assert!(!access_verifies(&state, &first).await);
    }

    #[sqlx::test]
    async fn revoking_the_access_token_ends_its_family(pool: PgPool) {
        let state = approved(pool).await;
        let first = exchange(&state).await;

        let (status, _) = revoke_with(
            &state,
            json!({ "token": first["access_token"], "client_id": CLIENT }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        assert!(!access_verifies(&state, &first).await);
        let (status, body) = refresh_with(&state, CLIENT, &refresh_of(&first)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_grant");
    }

    #[sqlx::test]
    async fn revoking_an_unknown_token_succeeds(pool: PgPool) {
        let state = approved(pool).await;

        let (status, body) = revoke_with(
            &state,
            json!({ "token": "never-issued", "client_id": CLIENT }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "");
    }

    #[sqlx::test]
    async fn another_client_cannot_revoke_the_session(pool: PgPool) {
        let state = approved(pool).await;
        let first = exchange(&state).await;

        // Indistinguishable from an unknown token, and nothing changes.
        for token in [&refresh_of(&first), first["access_token"].as_str().unwrap()] {
            let (status, _) = revoke_with(
                &state,
                json!({ "token": token, "client_id": "mcp_test_other" }),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
        }
        let (status, body) = revoke_with(
            &state,
            json!({ "token": refresh_of(&first), "client_id": "mcp_never_registered" }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(body.contains("invalid_client"), "{body}");

        assert!(access_verifies(&state, &first).await);
        let (status, _) = refresh_with(&state, CLIENT, &refresh_of(&first)).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[sqlx::test]
    async fn an_unknown_token_type_hint_is_rejected(pool: PgPool) {
        let state = approved(pool).await;
        let first = exchange(&state).await;

        let (status, body) = revoke_with(
            &state,
            json!({
                "token": refresh_of(&first),
                "token_type_hint": "id_token",
                "client_id": CLIENT,
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("unsupported_token_type"), "{body}");
        assert!(access_verifies(&state, &first).await);
    }

    /// Live rows: (access tokens, refresh tokens).
    async fn live(state: &AppState) -> (i64, i64) {
        let keys: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM api_keys WHERE revoked_at IS NULL")
                .fetch_one(&state.db.pool)
                .await
                .unwrap();
        let refresh: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM oauth_refresh_tokens WHERE revoked_at IS NULL",
        )
        .fetch_one(&state.db.pool)
        .await
        .unwrap();
        (keys, refresh)
    }

    #[sqlx::test]
    async fn concurrent_refreshes_of_one_token_leave_one_chain(pool: PgPool) {
        let state = approved(pool).await;
        let first = exchange(&state).await;
        let token = refresh_of(&first);

        let ((a_status, a), (b_status, b)) = tokio::join!(
            refresh_with(&state, CLIENT, &token),
            refresh_with(&state, CLIENT, &token)
        );
        // The loser waits on the family lock, then finds the winner's pair
        // unused and takes its place under the grace rule.
        assert_eq!((a_status, b_status), (StatusCode::OK, StatusCode::OK));
        assert_eq!(live(&state).await, (1, 1), "exactly one chain survives");
        let live_access = [
            access_verifies(&state, &a).await,
            access_verifies(&state, &b).await,
        ];
        assert_eq!(live_access.iter().filter(|l| **l).count(), 1);

        let survivor = if live_access[0] { &a } else { &b };
        let (status, _) = refresh_with(&state, CLIENT, &refresh_of(survivor)).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[sqlx::test]
    async fn a_revocation_racing_a_refresh_leaves_nothing_live(pool: PgPool) {
        let state = approved(pool).await;
        let first = exchange(&state).await;
        let token = refresh_of(&first);

        let (_, (status, _)) = tokio::join!(
            refresh_with(&state, CLIENT, &token),
            revoke_with(&state, json!({ "token": token, "client_id": CLIENT }))
        );
        assert_eq!(status, StatusCode::OK);
        // Whichever ran first, the family lock makes the other see its work.
        assert_eq!(live(&state).await, (0, 0));
    }

    #[sqlx::test]
    async fn a_lost_refresh_response_is_recovered_within_the_grace_period(pool: PgPool) {
        let state = approved(pool).await;
        let first = exchange(&state).await;
        // Rotated, but the client never saw `lost`.
        let (_, lost) = refresh_with(&state, CLIENT, &refresh_of(&first)).await;

        let (status, third) = refresh_with(&state, CLIENT, &refresh_of(&first)).await;
        assert_eq!(status, StatusCode::OK, "{third}");
        assert!(access_verifies(&state, &third).await);
        assert!(
            !access_verifies(&state, &lost).await,
            "the stale pair is dead"
        );
        let stale_live: bool = sqlx::query_scalar(
            "SELECT revoked_at IS NULL FROM oauth_refresh_tokens WHERE token_hash = $1",
        )
        .bind(crypto::hash_api_key(&refresh_of(&lost)))
        .fetch_one(&state.db.pool)
        .await
        .unwrap();
        assert!(!stale_live);
        assert_eq!(live(&state).await, (1, 1));

        let (status, _) = refresh_with(&state, CLIENT, &refresh_of(&third)).await;
        assert_eq!(status, StatusCode::OK, "the recovered chain keeps working");
    }

    #[sqlx::test]
    async fn a_replay_after_the_grace_period_revokes_the_family(pool: PgPool) {
        let state = approved(pool).await;
        let first = exchange(&state).await;
        let (_, second) = refresh_with(&state, CLIENT, &refresh_of(&first)).await;
        sqlx::query(
            "UPDATE oauth_refresh_tokens SET revoked_at = NOW() - make_interval(secs => $1) \
             WHERE token_hash = $2",
        )
        .bind(REFRESH_GRACE_SECONDS as f64 + 1.0)
        .bind(crypto::hash_api_key(&refresh_of(&first)))
        .execute(&state.db.pool)
        .await
        .unwrap();

        let (status, body) = refresh_with(&state, CLIENT, &refresh_of(&first)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_grant");
        assert!(!access_verifies(&state, &second).await);
        assert_eq!(live(&state).await, (0, 0));
    }

    #[sqlx::test]
    async fn a_replay_from_another_client_gets_no_grace(pool: PgPool) {
        let state = approved(pool).await;
        let first = exchange(&state).await;
        let (_, second) = refresh_with(&state, CLIENT, &refresh_of(&first)).await;

        let (status, _) = refresh_with(&state, "mcp_test_other", &refresh_of(&first)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(!access_verifies(&state, &second).await);
        assert_eq!(live(&state).await, (0, 0));
    }

    #[sqlx::test]
    async fn revoking_a_key_in_the_dashboard_ends_its_whole_family(pool: PgPool) {
        let state = approved(pool).await;
        let first = exchange(&state).await;
        let (_, second) = refresh_with(&state, CLIENT, &refresh_of(&first)).await;
        let key = api_key::find(&state.db, second["access_token"].as_str().unwrap())
            .await
            .unwrap()
            .unwrap();
        let ctx = OrgContext::resolve(&state.db, key.user_id, key.org_id)
            .await
            .unwrap();

        assert!(api_key::revoke(&state.db, &ctx, key.id).await.unwrap());
        assert_eq!(live(&state).await, (0, 0));
        for body in [&first, &second] {
            assert!(!access_verifies(&state, body).await);
            let (status, _) = refresh_with(&state, CLIENT, &refresh_of(body)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
    }

    #[sqlx::test]
    async fn a_member_removed_from_the_org_cannot_refresh(pool: PgPool) {
        let state = approved(pool).await;
        let first = exchange(&state).await;
        sqlx::query("DELETE FROM organization_members")
            .execute(&state.db.pool)
            .await
            .unwrap();

        let (status, body) = refresh_with(&state, CLIENT, &refresh_of(&first)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_grant");
    }

    #[sqlx::test]
    async fn keys_carry_the_name_the_client_registered(pool: PgPool) {
        let state = approved(pool).await;
        sqlx::query("UPDATE oauth_clients SET client_name = ' enveil CLI ' WHERE client_id = $1")
            .bind(CLIENT)
            .execute(&state.db.pool)
            .await
            .unwrap();
        let first = exchange(&state).await;
        let named = api_key::find(&state.db, first["access_token"].as_str().unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(named.name, "enveil CLI");

        sqlx::query("UPDATE oauth_clients SET client_name = NULL")
            .execute(&state.db.pool)
            .await
            .unwrap();
        let (_, second) = refresh_with(&state, CLIENT, &refresh_of(&first)).await;
        let unnamed = api_key::find(&state.db, second["access_token"].as_str().unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(unnamed.name, DEFAULT_KEY_LABEL);
    }

    #[sqlx::test]
    async fn revoking_an_access_token_does_not_count_as_using_it(pool: PgPool) {
        let state = approved(pool).await;
        let first = exchange(&state).await;

        revoke_with(
            &state,
            json!({ "token": first["access_token"], "client_id": "mcp_test_other" }),
        )
        .await;
        let used: Option<chrono::DateTime<chrono::Utc>> =
            sqlx::query_scalar("SELECT last_used_at FROM api_keys")
                .fetch_one(&state.db.pool)
                .await
                .unwrap();
        assert!(used.is_none());
    }
}
