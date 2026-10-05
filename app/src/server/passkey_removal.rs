//! Fresh email proof for a single passkey removal. Local login always offers
//! email OTP, so proving mailbox access also prevents removal-induced lockout.
//! Proofs are session-, user- and target-bound, expire, and are consumed in the
//! same transaction as deletion. No reusable elevation token is needed here.

use smtp::AsyncSmtpClient;
use uuid::Uuid;

use super::{config::AuthMode, rate_limit::SharedRateLimiter, state::AppState};
use crate::models::AppError;

/// Only a local, authenticated browser session can manage local passkeys.
pub fn session_hash(
    state: &AppState,
    session: &tower_sessions::Session,
    headers: &axum::http::HeaderMap,
) -> Result<String, AppError> {
    if state.config.auth_mode != AuthMode::Local {
        return Err(AppError::NotFound);
    }
    let origin = headers
        .get(axum::http::header::ORIGIN)
        .or_else(|| headers.get(axum::http::header::REFERER))
        .and_then(|value| value.to_str().ok())
        .and_then(|value| url::Url::parse(value).ok());
    let expected = url::Url::parse(&state.config.base_url).map_err(|_| AppError::Unauthorized)?;
    if !origin.is_some_and(|value| value.origin() == expected.origin()) {
        return Err(AppError::Unauthorized);
    }
    let id = session.id().ok_or(AppError::Unauthorized)?;
    Ok(crypto::hash_api_key(&id.to_string()))
}

pub async fn request(
    state: &AppState,
    sender: &(impl AsyncSmtpClient + Sync),
    user_id: Uuid,
    session_hash: &str,
    passkey_id: Uuid,
) -> Result<(), AppError> {
    if !SharedRateLimiter::per_minute(state.db.pool.clone(), "passkey-removal-send", 3)
        .check(&user_id.to_string())
        .await?
    {
        return Err(AppError::LimitExceeded(
            "Wait a minute before requesting another code.".into(),
        ));
    }
    // Resending resets the per-code attempt count. Bound how many codes an
    // account can obtain across sessions, even after minute windows reset.
    if !SharedRateLimiter::per_window(
        state.db.pool.clone(),
        "passkey-removal-send-daily",
        10,
        86_400.0,
    )
    .check(&user_id.to_string())
    .await?
    {
        return Err(AppError::LimitExceeded(
            "Daily verification-code limit reached. Try again tomorrow.".into(),
        ));
    }
    // Resolve the recipient from the account, never from request input or a
    // potentially stale session email. The join also checks target ownership.
    let (email, name): (String, String) = sqlx::query_as(
        "SELECT u.email, p.name FROM users u JOIN user_passkeys p ON p.user_id = u.id
         WHERE u.id = $1 AND p.id = $2",
    )
    .bind(user_id)
    .bind(passkey_id)
    .fetch_optional(&state.db.pool)
    .await?
    .ok_or(AppError::NotFound)?;
    let code = crypto::generate_numeric_otp(6)
        .map_err(|_| AppError::Internal("Could not generate verification code".into()))?;
    let to_hash = code.clone();
    let code_hash = tokio::task::spawn_blocking(move || crypto::hash_secret(&to_hash))
        .await
        .map_err(|_| AppError::Internal("Verification unavailable".into()))?
        .map_err(|_| AppError::Internal("Verification unavailable".into()))?;
    sqlx::query(
        "INSERT INTO passkey_removals (user_id, session_hash, passkey_id, email, code_hash)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (user_id, session_hash) DO UPDATE SET passkey_id = $3,
             email = $4, code_hash = $5, attempts = 0, expires_at = NOW() + INTERVAL '5 minutes'",
    )
    .bind(user_id)
    .bind(session_hash)
    .bind(passkey_id)
    .bind(&email)
    .bind(&code_hash)
    .execute(&state.db.pool)
    .await?;
    let name = super::org_email::html_escape(if name.trim().is_empty() {
        "Unnamed passkey"
    } else {
        &name
    });
    let message = smtp::Email::builder(email.parse().map_err(|_| AppError::Internal("Invalid account email".into()))?)
        .subject("Confirm passkey removal")
        .body(format!(
            "<h2>Confirm passkey removal</h2>\n\
             <p>A request was made to remove the passkey &quot;{name}&quot; from your Enveil account.</p>\n\
             <p>Your removal code is: <strong>{code}</strong></p>\n\
             <p>This code expires in 5 minutes. It does not sign you in.</p>\n\
             <p>If you did not request this, do not share or enter this code. Your passkey will remain in place.</p>"
        )).build();
    if sender.send_email(message).await.is_err() {
        // Do not erase a newer request if sending this one raced a resend.
        sqlx::query("DELETE FROM passkey_removals WHERE user_id = $1 AND session_hash = $2 AND code_hash = $3")
            .bind(user_id).bind(session_hash).bind(code_hash).execute(&state.db.pool).await?;
        return Err(AppError::Internal(
            "Could not send the verification email. Try again.".into(),
        ));
    }
    Ok(())
}

pub async fn confirm(
    state: &AppState,
    user_id: Uuid,
    session_hash: &str,
    passkey_id: Uuid,
    code: String,
) -> Result<(), AppError> {
    if !SharedRateLimiter::per_minute(state.db.pool.clone(), "passkey-removal-verify", 10)
        .check(&user_id.to_string())
        .await?
    {
        return Err(AppError::LimitExceeded(
            "Wait a minute before trying another code.".into(),
        ));
    }
    // Charge attempts atomically across replicas, including malformed input.
    let hash: String = sqlx::query_scalar(
        "UPDATE passkey_removals SET attempts = attempts + 1
         WHERE user_id = $1 AND session_hash = $2 AND passkey_id = $3
           AND expires_at > NOW() AND attempts < 5 RETURNING code_hash",
    )
    .bind(user_id)
    .bind(session_hash)
    .bind(passkey_id)
    .fetch_optional(&state.db.pool)
    .await?
    .ok_or(AppError::VerificationRequired)?;
    if code.len() != 6 || !code.bytes().all(|c| c.is_ascii_digit()) {
        return Err(AppError::VerificationRequired);
    }
    let verify_hash = hash.clone();
    let verified = tokio::task::spawn_blocking(move || crypto::verify_secret(&verify_hash, &code))
        .await
        .map_err(|_| AppError::Internal("Verification unavailable".into()))?;
    if !verified {
        return Err(AppError::VerificationRequired);
    }
    let mut tx = state.db.pool.begin().await?;
    // The hash pins the exact request we verified. Expiry and current email
    // are rechecked; concurrent confirms can spend a proof only once.
    let consumed = sqlx::query(
        "DELETE FROM passkey_removals r USING users u
         WHERE r.user_id = $1 AND r.session_hash = $2 AND r.passkey_id = $3
           AND r.code_hash = $4 AND r.expires_at > NOW()
           AND u.id = r.user_id AND u.email = r.email",
    )
    .bind(user_id)
    .bind(session_hash)
    .bind(passkey_id)
    .bind(hash)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if consumed != 1 {
        return Err(AppError::VerificationRequired);
    }
    let deleted = sqlx::query("DELETE FROM user_passkeys WHERE id = $1 AND user_id = $2")
        .bind(passkey_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if deleted != 1 {
        return Err(AppError::NotFound);
    }
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::{
        db::Database,
        test_support::{seed_user, test_state},
    };
    use std::sync::Mutex;

    #[sqlx::test]
    async fn browser_proof_requires_local_mode_same_origin_and_an_existing_session(
        pool: sqlx::PgPool,
    ) {
        use axum::http::{HeaderMap, HeaderValue, header};
        let (mut state, _, _) = fixture(pool).await;
        let browser = tower_sessions::Session::new(
            None,
            std::sync::Arc::new(tower_sessions::MemoryStore::default()),
            None,
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://localhost:8099"),
        );
        assert!(matches!(
            session_hash(&state, &browser, &headers),
            Err(AppError::Unauthorized)
        ));
        browser.insert("test", true).await.unwrap();
        browser.save().await.unwrap();
        let hash = session_hash(&state, &browser, &headers).unwrap();
        assert_ne!(hash, browser.id().unwrap().to_string());
        browser.cycle_id().await.unwrap();
        browser.save().await.unwrap();
        assert_ne!(hash, session_hash(&state, &browser, &headers).unwrap());
        for origin in ["https://evil.example", "null", "http://localhost:9000"] {
            headers.insert(header::ORIGIN, HeaderValue::from_str(origin).unwrap());
            assert!(matches!(
                session_hash(&state, &browser, &headers),
                Err(AppError::Unauthorized)
            ));
        }
        headers.clear();
        assert!(matches!(
            session_hash(&state, &browser, &headers),
            Err(AppError::Unauthorized)
        ));
        headers.insert(
            header::REFERER,
            HeaderValue::from_static("http://localhost:8099/settings"),
        );
        assert!(session_hash(&state, &browser, &headers).is_ok());
        state.config.auth_mode = AuthMode::Ferriskey;
        assert!(matches!(
            session_hash(&state, &browser, &headers),
            Err(AppError::NotFound)
        ));
    }

    #[derive(Default)]
    struct Mail {
        sent: Mutex<Option<smtp::Email>>,
        fail: bool,
    }

    impl AsyncSmtpClient for Mail {
        async fn send_email(&self, email: smtp::Email) -> smtp::error::Result<()> {
            if self.fail {
                // A deterministic transport failure, without contacting SMTP.
                return Err(smtp::error::Error::from(
                    "invalid".parse::<smtp::Mailbox>().unwrap_err(),
                ));
            }
            *self.sent.lock().unwrap() = Some(email);
            Ok(())
        }
    }

    async fn fixture(pool: sqlx::PgPool) -> (AppState, Uuid, Uuid) {
        let state = test_state(Database::from_pool(pool));
        let user = seed_user(&state.db, "removal").await;
        let key = Uuid::new_v4();
        sqlx::query("INSERT INTO user_passkeys (id, user_id, credential_id, public_key) VALUES ($1, $2, $3, $4)")
            .bind(key).bind(user).bind(key.to_string()).bind(vec![1u8])
            .execute(&state.db.pool).await.unwrap();
        (state, user, key)
    }

    async fn issue(state: &AppState, user: Uuid, key: Uuid) -> String {
        let mail = Mail::default();
        request(state, &mail, user, "browser-a", key).await.unwrap();
        let email = mail.sent.lock().unwrap().take().unwrap();
        assert_eq!(email.to.to_string(), "removal@example.test");
        assert_eq!(email.subject, "Confirm passkey removal");
        assert!(email.body.contains("If you did not request this"));
        email
            .body
            .split("<strong>")
            .nth(1)
            .unwrap()
            .split("</strong>")
            .next()
            .unwrap()
            .to_string()
    }

    async fn remains(state: &AppState, key: Uuid) -> bool {
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM user_passkeys WHERE id = $1)")
            .bind(key)
            .fetch_one(&state.db.pool)
            .await
            .unwrap()
    }

    #[sqlx::test]
    async fn removal_requires_fresh_proof_and_proves_the_last_keys_email_fallback(
        pool: sqlx::PgPool,
    ) {
        let (state, user, key) = fixture(pool).await;
        assert!(matches!(
            confirm(&state, user, "browser-a", key, "123456".into()).await,
            Err(AppError::VerificationRequired)
        ));
        assert!(remains(&state, key).await);
        let code = issue(&state, user, key).await;
        confirm(&state, user, "browser-a", key, code.clone())
            .await
            .unwrap();
        assert!(!remains(&state, key).await);
        assert!(matches!(
            confirm(&state, user, "browser-a", key, code).await,
            Err(AppError::VerificationRequired)
        ));
    }

    #[sqlx::test]
    async fn proof_is_bound_to_user_session_and_target(pool: sqlx::PgPool) {
        let (state, user, key) = fixture(pool).await;
        let code = issue(&state, user, key).await;
        for (who, browser, target) in [
            (Uuid::new_v4(), "browser-a", key),
            (user, "browser-b", key),
            (user, "browser-a", Uuid::new_v4()),
        ] {
            assert!(matches!(
                confirm(&state, who, browser, target, code.clone()).await,
                Err(AppError::VerificationRequired)
            ));
            assert!(remains(&state, key).await);
        }
        confirm(&state, user, "browser-a", key, code).await.unwrap();
    }

    #[sqlx::test]
    async fn expired_or_wrong_codes_cannot_remove_a_key(pool: sqlx::PgPool) {
        let (state, user, key) = fixture(pool).await;
        let code = issue(&state, user, key).await;
        let wrong = if code == "000000" { "111111" } else { "000000" };
        assert!(matches!(
            confirm(&state, user, "browser-a", key, wrong.into()).await,
            Err(AppError::VerificationRequired)
        ));
        sqlx::query("UPDATE passkey_removals SET expires_at = NOW() - INTERVAL '1 second'")
            .execute(&state.db.pool)
            .await
            .unwrap();
        assert!(matches!(
            confirm(&state, user, "browser-a", key, code).await,
            Err(AppError::VerificationRequired)
        ));
        assert!(remains(&state, key).await);
    }

    #[sqlx::test]
    async fn concurrent_guesses_cannot_exceed_five_attempts(pool: sqlx::PgPool) {
        let (state, user, key) = fixture(pool).await;
        let code = issue(&state, user, key).await;
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let state = state.clone();
            tasks.spawn(async move { confirm(&state, user, "browser-a", key, "bad".into()).await });
        }
        while let Some(result) = tasks.join_next().await {
            assert!(matches!(
                result.unwrap(),
                Err(AppError::VerificationRequired)
            ));
        }
        let attempts: i32 = sqlx::query_scalar("SELECT attempts FROM passkey_removals")
            .fetch_one(&state.db.pool)
            .await
            .unwrap();
        assert_eq!(attempts, 5);
        assert!(matches!(
            confirm(&state, user, "browser-a", key, code).await,
            Err(AppError::VerificationRequired)
        ));
        assert!(remains(&state, key).await);
    }

    #[sqlx::test]
    async fn concurrent_valid_confirms_consume_the_proof_once(pool: sqlx::PgPool) {
        let (state, user, key) = fixture(pool).await;
        let code = issue(&state, user, key).await;
        let (first, second) = tokio::join!(
            confirm(&state, user, "browser-a", key, code.clone()),
            confirm(&state, user, "browser-a", key, code),
        );
        assert_ne!(first.is_ok(), second.is_ok());
        assert!(!remains(&state, key).await);
    }

    #[sqlx::test]
    async fn changed_email_invalidates_a_proof(pool: sqlx::PgPool) {
        let (state, user, key) = fixture(pool).await;
        let code = issue(&state, user, key).await;
        sqlx::query("UPDATE users SET email = 'changed@example.test' WHERE id = $1")
            .bind(user)
            .execute(&state.db.pool)
            .await
            .unwrap();
        assert!(matches!(
            confirm(&state, user, "browser-a", key, code).await,
            Err(AppError::VerificationRequired)
        ));
        assert!(remains(&state, key).await);
    }

    #[sqlx::test]
    async fn foreign_keys_never_send_mail_and_delivery_failure_leaves_no_proof(pool: sqlx::PgPool) {
        let (state, user, key) = fixture(pool).await;
        let mail = Mail::default();
        assert!(matches!(
            request(&state, &mail, Uuid::new_v4(), "browser-a", key).await,
            Err(AppError::NotFound)
        ));
        assert!(mail.sent.lock().unwrap().is_none());
        let broken = Mail {
            fail: true,
            ..Mail::default()
        };
        assert!(matches!(
            request(&state, &broken, user, "browser-a", key).await,
            Err(AppError::Internal(_))
        ));
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM passkey_removals")
            .fetch_one(&state.db.pool)
            .await
            .unwrap();
        assert_eq!(count, 0);
        assert!(remains(&state, key).await);
    }

    #[sqlx::test]
    async fn resend_replaces_proof_and_requests_are_limited_across_sessions(pool: sqlx::PgPool) {
        let (state, user, key) = fixture(pool).await;
        issue(&state, user, key).await;
        let old_hash: String = sqlx::query_scalar("SELECT code_hash FROM passkey_removals")
            .fetch_one(&state.db.pool)
            .await
            .unwrap();
        let code = issue(&state, user, key).await;
        let new_hash: String = sqlx::query_scalar("SELECT code_hash FROM passkey_removals")
            .fetch_one(&state.db.pool)
            .await
            .unwrap();
        assert_ne!(old_hash, new_hash);
        // Pin the rate-limit counter above its cap; the test must not depend
        // on whether execution straddles a wall-clock minute boundary.
        SharedRateLimiter::per_minute(state.db.pool.clone(), "passkey-removal-send", 3)
            .consume(&user.to_string(), 100)
            .await
            .unwrap();
        assert!(matches!(
            request(&state, &Mail::default(), user, "browser-b", key).await,
            Err(AppError::LimitExceeded(_))
        ));
        confirm(&state, user, "browser-a", key, code).await.unwrap();
    }

    #[sqlx::test]
    async fn daily_limit_survives_resends_and_new_sessions(pool: sqlx::PgPool) {
        let (state, user, key) = fixture(pool).await;
        let code = issue(&state, user, key).await;
        SharedRateLimiter::per_window(
            state.db.pool.clone(),
            "passkey-removal-send-daily",
            10,
            86_400.0,
        )
        .consume(&user.to_string(), 9)
        .await
        .unwrap();
        let mail = Mail::default();
        for browser in ["browser-a", "browser-b"] {
            assert!(matches!(
                request(&state, &mail, user, browser, key).await,
                Err(AppError::LimitExceeded(_))
            ));
        }
        assert!(mail.sent.lock().unwrap().is_none());
        // Being unable to resend must not invalidate an already-delivered code.
        confirm(&state, user, "browser-a", key, code).await.unwrap();
    }
}
