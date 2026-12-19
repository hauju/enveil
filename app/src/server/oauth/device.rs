//! Device Authorization Grant (RFC 8628), for `enveil login --device` where no
//! browser can reach a loopback port: a VPS, an SSH session, a cloud agent.
//!
//! The device asks `POST /oauth/device_authorization` for a device code and a
//! short user code, shows the user code, and polls `/oauth/token` with the
//! device code. The person enters the user code on the dashboard's `/device`
//! page, signed in as usual, and approves. The next poll gets the same token
//! response as the authorization-code path: an access token and a new refresh
//! token family for the client.

use axum::Form;
use axum::Json;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use super::store;
use super::token::{TokenForm, mint, token_error};
use crate::models::AppError;
use crate::server::org_context::OrgContext;
use crate::server::state::AppState;

pub const GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// How long the person has to enter the code.
const EXPIRES_IN_SECONDS: u64 = 10 * 60;

/// The poll interval handed out; each `slow_down` adds five seconds to it.
const INTERVAL_SECONDS: i32 = 5;

/// No vowels, so a code cannot spell a word, and none of 0/O, 1/I/L to
/// confuse (RFC 8628 §6.1). Eight characters give 20^8, about 2.6e10 codes,
/// against a rate-limited guesser with ten minutes.
const USER_CODE_ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";
const USER_CODE_LEN: usize = 8;

/// Upper case without separators or spaces, as stored.
pub fn normalize_user_code(input: &str) -> String {
    input
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// `XXXX-XXXX`, as shown to the person.
pub fn display_user_code(code: &str) -> String {
    if code.len() == USER_CODE_LEN {
        format!("{}-{}", &code[..4], &code[4..])
    } else {
        code.to_string()
    }
}

fn generate_user_code() -> Result<String, AppError> {
    let mut code = String::with_capacity(USER_CODE_LEN);
    // Rejection sampling: 240 is the largest multiple of 20 below 256, so
    // every letter is equally likely.
    while code.len() < USER_CODE_LEN {
        let bytes = crypto::generate_random_bytes(16)
            .map_err(|_| AppError::Internal("user code generation failed".to_string()))?;
        code.extend(
            bytes
                .into_iter()
                .filter(|b| *b < 240)
                .map(|b| USER_CODE_ALPHABET[usize::from(b) % USER_CODE_ALPHABET.len()] as char)
                .take(USER_CODE_LEN - code.len()),
        );
    }
    Ok(code)
}

#[derive(Debug, Deserialize)]
pub struct DeviceAuthorizationForm {
    pub client_id: Option<String>,
    pub scope: Option<String>,
}

/// `POST /oauth/device_authorization`
pub async fn device_authorization(
    state: AppState,
    Form(form): Form<DeviceAuthorizationForm>,
) -> Response {
    let Some(client_id) = form.client_id.as_deref() else {
        return token_error(StatusCode::UNAUTHORIZED, "invalid_client");
    };
    match store::find_client(&state.db, client_id).await {
        Ok(Some(_)) => {}
        Ok(None) => return token_error(StatusCode::UNAUTHORIZED, "invalid_client"),
        Err(_) => return token_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
    }
    let Some(scope) = super::granted_scope(form.scope.as_deref()) else {
        return token_error(StatusCode::BAD_REQUEST, "invalid_scope");
    };

    let (Ok(device_code), Ok(user_code)) =
        (crypto::generate_invitation_token(), generate_user_code())
    else {
        return token_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    };
    if let Err(e) = store::insert_device_code(
        &state.db,
        store::NewDeviceCode {
            device_code_hash: &crypto::hash_api_key(&device_code),
            user_code: &user_code,
            client_id,
            scope: &scope,
            poll_interval: INTERVAL_SECONDS,
            ttl_seconds: EXPIRES_IN_SECONDS as f64,
        },
    )
    .await
    {
        tracing::error!("failed to start a device authorization: {e}");
        return token_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    }

    let base = state.config.base_url.trim_end_matches('/');
    let shown = display_user_code(&user_code);
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "device_code": device_code,
            "user_code": shown,
            "verification_uri": format!("{base}/device"),
            "verification_uri_complete": format!("{base}/device?user_code={shown}"),
            "expires_in": EXPIRES_IN_SECONDS,
            "interval": INTERVAL_SECONDS,
        })),
    )
        .into_response()
}

/// `grant_type=urn:ietf:params:oauth:grant-type:device_code` at the token
/// endpoint.
pub(super) async fn poll(state: &AppState, form: &TokenForm) -> Response {
    let Some(device_code) = form.device_code.as_deref() else {
        return token_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let Some(client_id) = form.client_id.as_deref() else {
        return token_error(StatusCode::UNAUTHORIZED, "invalid_client");
    };
    let client = match store::find_client(&state.db, client_id).await {
        Ok(Some(client)) => client,
        Ok(None) => return token_error(StatusCode::UNAUTHORIZED, "invalid_client"),
        Err(_) => return token_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
    };

    match redeem(state, &client, &crypto::hash_api_key(device_code)).await {
        Ok(Ok(granted)) => granted.into_response(),
        Ok(Err(error)) => token_error(StatusCode::BAD_REQUEST, error),
        Err(e) => {
            tracing::error!("failed to answer a device code poll: {e}");
            token_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error")
        }
    }
}

/// Decide a poll in one transaction holding the row: tokens for an approved
/// code, deleting it so they are issued once, or the RFC 8628 error to send.
async fn redeem(
    state: &AppState,
    client: &store::OAuthClientEntity,
    device_code_hash: &str,
) -> Result<Result<super::token::Granted, &'static str>, AppError> {
    let mut tx = state.db.pool.begin().await?;
    let Some(found) = store::poll_device_code(&mut tx, device_code_hash).await? else {
        return Ok(Err("invalid_grant"));
    };
    if found.client_id != client.client_id {
        return Ok(Err("invalid_grant"));
    }
    if found.expired {
        return Ok(Err("expired_token"));
    }
    if found.too_fast {
        tx.commit().await?;
        return Ok(Err("slow_down"));
    }
    let outcome = match (found.status.as_str(), found.user_id, found.org_id) {
        ("approved", Some(user_id), Some(org_id)) => {
            store::delete_device_code(&mut tx, found.id).await?;
            // Re-resolved, as at the code exchange: a member removed since
            // approving gets nothing.
            match OrgContext::resolve(&state.db, user_id, org_id).await {
                Ok(ctx) => Ok(mint(&mut tx, &ctx, client, &found.scope, Uuid::new_v4()).await?),
                Err(_) => Err("invalid_grant"),
            }
        }
        ("denied", ..) => Err("access_denied"),
        _ => Err("authorization_pending"),
    };
    tx.commit().await?;
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::api_key;
    use crate::server::db::Database;
    use crate::server::test_support::{seed_user, test_state};
    use sqlx::PgPool;

    const CLIENT: &str = "mcp_test_cli";

    /// A registered client, a user with an org, and a device authorization
    /// the client started. Returns the device code and the user code.
    async fn started(pool: PgPool) -> (AppState, Uuid, Uuid, String, String) {
        let state = test_state(Database::from_pool(pool));
        let user = seed_user(&state.db, "device").await;
        let org = crate::server::org::create_personal(&state.db, user, "device@example.test")
            .await
            .unwrap();
        store::insert_client(&state.db, Uuid::new_v4(), CLIENT, &[], Some("enveil CLI"))
            .await
            .unwrap();
        let res = device_authorization(
            state.clone(),
            Form(DeviceAuthorizationForm {
                client_id: Some(CLIENT.to_string()),
                scope: Some("api".to_string()),
            }),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        let body: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        let user_code = body["user_code"].as_str().unwrap().to_string();
        assert_eq!(
            body["verification_uri_complete"],
            format!("http://localhost:8099/device?user_code={user_code}")
        );
        assert_eq!(body["interval"], INTERVAL_SECONDS);
        assert_eq!(body["expires_in"], EXPIRES_IN_SECONDS);
        let device_code = body["device_code"].as_str().unwrap().to_string();
        (state, user, org.id, device_code, user_code)
    }

    async fn poll_with(state: &AppState, device_code: &str) -> (StatusCode, serde_json::Value) {
        let res = super::super::token::token(
            state.clone(),
            Form(
                serde_json::from_value(json!({
                    "grant_type": GRANT_TYPE,
                    "device_code": device_code,
                    "client_id": CLIENT,
                }))
                .unwrap(),
            ),
        )
        .await;
        let status = res.status();
        let body = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    /// Let the next poll through without waiting out the interval.
    async fn wait_interval(state: &AppState) {
        sqlx::query("UPDATE oauth_device_codes SET last_polled_at = NOW() - INTERVAL '1 hour'")
            .execute(&state.db.pool)
            .await
            .unwrap();
    }

    fn error_of(body: &serde_json::Value) -> &str {
        body["error"].as_str().unwrap_or_default()
    }

    #[sqlx::test]
    async fn an_approved_code_issues_tokens_once(pool: PgPool) {
        let (state, user, org, device_code, user_code) = started(pool).await;

        let (status, body) = poll_with(&state, &device_code).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(error_of(&body), "authorization_pending");

        // The page accepts the code as typed, in any case and spacing.
        let typed = normalize_user_code(&user_code.to_lowercase());
        let request = store::pending_device_code(&state.db, &typed)
            .await
            .unwrap()
            .expect("the code is pending");
        assert_eq!(request.client_name.as_deref(), Some("enveil CLI"));
        assert_eq!(request.scope, "api");
        assert!(
            store::decide_device_code(&state.db, &typed, Some((user, org)))
                .await
                .unwrap()
        );

        wait_interval(&state).await;
        let (status, body) = poll_with(&state, &device_code).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body["refresh_token"].is_string());
        let key = api_key::find(&state.db, body["access_token"].as_str().unwrap())
            .await
            .unwrap()
            .expect("the access token verifies");
        assert_eq!(key.client_id.as_deref(), Some(CLIENT));
        assert_eq!(key.scope.as_deref(), Some("api"));
        assert_eq!(key.org_id, org);

        // Spent: the next poll finds nothing, and no second token is minted.
        wait_interval(&state).await;
        let (status, body) = poll_with(&state, &device_code).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(error_of(&body), "invalid_grant");
        let keys: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM api_keys")
            .fetch_one(&state.db.pool)
            .await
            .unwrap();
        assert_eq!(keys, 1);
    }

    #[sqlx::test]
    async fn polling_faster_than_the_interval_slows_down(pool: PgPool) {
        let (state, _, _, device_code, _) = started(pool).await;

        let (_, body) = poll_with(&state, &device_code).await;
        assert_eq!(error_of(&body), "authorization_pending");
        let (_, body) = poll_with(&state, &device_code).await;
        assert_eq!(error_of(&body), "slow_down");

        let interval: i32 = sqlx::query_scalar("SELECT poll_interval FROM oauth_device_codes")
            .fetch_one(&state.db.pool)
            .await
            .unwrap();
        assert_eq!(interval, INTERVAL_SECONDS + 5);
    }

    #[sqlx::test]
    async fn an_expired_code_is_refused(pool: PgPool) {
        let (state, user, org, device_code, user_code) = started(pool).await;
        sqlx::query("UPDATE oauth_device_codes SET expires_at = NOW() - INTERVAL '1 second'")
            .execute(&state.db.pool)
            .await
            .unwrap();

        // Neither the page nor the device can use it any more.
        let typed = normalize_user_code(&user_code);
        assert!(
            store::pending_device_code(&state.db, &typed)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            !store::decide_device_code(&state.db, &typed, Some((user, org)))
                .await
                .unwrap()
        );
        let (status, body) = poll_with(&state, &device_code).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(error_of(&body), "expired_token");
    }

    #[sqlx::test]
    async fn a_denied_code_issues_nothing(pool: PgPool) {
        let (state, user, org, device_code, user_code) = started(pool).await;
        let typed = normalize_user_code(&user_code);
        assert!(
            store::decide_device_code(&state.db, &typed, None)
                .await
                .unwrap()
        );
        // Decided once; a later approval does not overturn it.
        assert!(
            !store::decide_device_code(&state.db, &typed, Some((user, org)))
                .await
                .unwrap()
        );

        let (status, body) = poll_with(&state, &device_code).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(error_of(&body), "access_denied");
    }

    #[sqlx::test]
    async fn a_wrong_code_is_refused(pool: PgPool) {
        let (state, user, org, device_code, user_code) = started(pool).await;

        // A user code nobody was given.
        let wrong = if normalize_user_code(&user_code) == "BBBBBBBB" {
            "CCCCCCCC"
        } else {
            "BBBBBBBB"
        };
        assert!(
            store::pending_device_code(&state.db, wrong)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            !store::decide_device_code(&state.db, wrong, Some((user, org)))
                .await
                .unwrap()
        );

        // A device code nobody was given, or one from another client.
        let (status, body) = poll_with(&state, "never-issued").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(error_of(&body), "invalid_grant");
        store::insert_client(&state.db, Uuid::new_v4(), "mcp_test_other", &[], None)
            .await
            .unwrap();
        let res = super::super::token::token(
            state.clone(),
            Form(
                serde_json::from_value(json!({
                    "grant_type": GRANT_TYPE,
                    "device_code": device_code,
                    "client_id": "mcp_test_other",
                }))
                .unwrap(),
            ),
        )
        .await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn user_codes_use_the_unambiguous_alphabet() {
        for _ in 0..100 {
            let code = generate_user_code().unwrap();
            assert_eq!(code.len(), USER_CODE_LEN);
            assert!(code.bytes().all(|b| USER_CODE_ALPHABET.contains(&b)));
        }
        assert_eq!(display_user_code("BCDFGHJK"), "BCDF-GHJK");
        assert_eq!(normalize_user_code(" bcdf-ghjk "), "BCDFGHJK");
    }
}
