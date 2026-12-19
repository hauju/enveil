//! Persistence for the OAuth authorization server: registered clients,
//! single-use authorization codes and rotating refresh tokens.
//!
//! Queries use the `query_as!` / `query!` macros, so column names and types are
//! checked against the schema at compile time.
//!
//! Timestamps are assigned by PostgreSQL (`DEFAULT NOW()` on insert, and
//! `make_interval` for code expiry) rather than bound from Rust. That keeps the
//! database clock authoritative — replicas with skewed clocks can't disagree
//! about when a code expires — and sidesteps a binding wrinkle: the session
//! store forces sqlx's `time` feature on, and because Cargo unifies features
//! the macros would otherwise want `time::OffsetDateTime` for every
//! `TIMESTAMPTZ` parameter. Reads use `as "col: Ts"` to pin the same columns
//! back to chrono.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgExecutor};
use uuid::Uuid;

use crate::models::AppError;
use crate::server::db::Database;

/// Timestamp type for `TIMESTAMPTZ` columns — see the module docs.
type Ts = DateTime<Utc>;

/// A dynamically-registered OAuth client (RFC 7591).
///
/// `client_id` is public, not a secret — the security boundary is the
/// registered `redirect_uris` allowlist.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthClientEntity {
    pub id: Uuid,
    pub client_id: String,
    pub redirect_uris: Vec<String>,
    pub client_name: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// A short-lived, single-use authorization code bound to a PKCE challenge.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthCodeEntity {
    pub id: Uuid,
    /// Organization the user consented to connect. The key minted at the token
    /// endpoint is scoped to it.
    pub org_id: Uuid,
    pub code: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    pub user_id: Uuid,
    pub scope: String,
    pub expires_at: DateTime<Utc>,
}

/// Register a client. `created_at` is assigned by the database and returned.
pub async fn insert_client(
    db: &Database,
    id: Uuid,
    client_id: &str,
    redirect_uris: &[String],
    client_name: Option<&str>,
) -> Result<OAuthClientEntity, AppError> {
    let created_at = sqlx::query_scalar!(
        r#"INSERT INTO oauth_clients (id, client_id, redirect_uris, client_name)
           VALUES ($1, $2, $3, $4)
           RETURNING created_at as "created_at: Ts""#,
        id,
        client_id,
        redirect_uris,
        client_name,
    )
    .fetch_one(&db.pool)
    .await?;

    Ok(OAuthClientEntity {
        id,
        client_id: client_id.to_string(),
        redirect_uris: redirect_uris.to_vec(),
        client_name: client_name.map(str::to_string),
        created_at,
    })
}

pub async fn find_client(
    db: &Database,
    client_id: &str,
) -> Result<Option<OAuthClientEntity>, AppError> {
    let row = sqlx::query_as!(
        OAuthClientEntity,
        r#"SELECT id, client_id, redirect_uris, client_name,
                  created_at as "created_at: Ts"
           FROM oauth_clients WHERE client_id = $1"#,
        client_id
    )
    .fetch_optional(&db.pool)
    .await?;
    Ok(row)
}

/// Drop clients that registered a day ago and never got a token. Registering
/// needs no account, so anyone can add rows; a client that was used once has
/// its keys, kept after they are revoked, and stays known.
pub async fn prune_unused_clients(db: &Database) -> Result<u64, AppError> {
    // Expired codes otherwise wait for the next one to be issued.
    sqlx::query("DELETE FROM oauth_codes WHERE expires_at < NOW()")
        .execute(&db.pool)
        .await?;
    sqlx::query("DELETE FROM oauth_device_codes WHERE expires_at < NOW()")
        .execute(&db.pool)
        .await?;
    let dropped = sqlx::query(
        "DELETE FROM oauth_clients c
         WHERE c.created_at < NOW() - INTERVAL '1 day'
           AND NOT EXISTS (SELECT 1 FROM api_keys k WHERE k.client_id = c.client_id)
           AND NOT EXISTS (SELECT 1 FROM oauth_codes o WHERE o.client_id = c.client_id)
           AND NOT EXISTS (SELECT 1 FROM oauth_device_codes d WHERE d.client_id = c.client_id)",
    )
    .execute(&db.pool)
    .await?
    .rows_affected();
    Ok(dropped)
}

/// A code about to be issued.
///
/// A struct rather than a positional argument list: four of these fields are
/// adjacent `&str`s, and swapping `redirect_uri` with `code_challenge` at a
/// call site would compile, pass tests that don't exercise the full exchange,
/// and quietly break PKCE. Named fields make that transposition impossible.
pub struct NewAuthorizationCode<'a> {
    pub id: Uuid,
    pub code: &'a str,
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub code_challenge: &'a str,
    pub user_id: Uuid,
    /// Organization the user consented to connect.
    pub org_id: Uuid,
    pub scope: &'a str,
    /// How long the code stays valid; applied against the database clock.
    pub ttl_seconds: f64,
}

/// Mint an authorization code.
pub async fn insert_code(db: &Database, new: NewAuthorizationCode<'_>) -> Result<(), AppError> {
    // Codes are deleted on consumption, but an authorization the user abandons
    // leaves its row behind. Sweep expired rows here (cheap, and this endpoint
    // is rarely hit) so the table stays bounded without a background task.
    sqlx::query!("DELETE FROM oauth_codes WHERE expires_at < NOW()")
        .execute(&db.pool)
        .await?;

    sqlx::query!(
        "INSERT INTO oauth_codes \
         (id, code, client_id, redirect_uri, code_challenge, user_id, org_id, scope, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW() + make_interval(secs => $9::float8))",
        new.id,
        new.code,
        new.client_id,
        new.redirect_uri,
        new.code_challenge,
        new.user_id,
        new.org_id,
        new.scope,
        new.ttl_seconds,
    )
    .execute(&db.pool)
    .await?;
    Ok(())
}

/// Atomically consume an authorization code (delete-and-return), enforcing
/// single use even under concurrent token requests.
pub async fn take_code(db: &Database, code: &str) -> Result<Option<OAuthCodeEntity>, AppError> {
    let row = sqlx::query_as!(
        OAuthCodeEntity,
        r#"DELETE FROM oauth_codes WHERE code = $1
           RETURNING id, org_id, code, client_id, redirect_uri, code_challenge, user_id, scope,
                     expires_at as "expires_at: Ts""#,
        code
    )
    .fetch_optional(&db.pool)
    .await?;
    Ok(row)
}

/// A refresh token as presented, live or not, as found by
/// [`find_refresh_token`].
#[derive(Debug, Clone)]
pub struct RefreshTokenEntity {
    pub id: Uuid,
    pub family_id: Uuid,
    pub client_id: String,
    pub user_id: Uuid,
    pub org_id: Uuid,
    pub scope: String,
    /// Rotated away or revoked. Presenting it again is a replay unless the
    /// grace rule in `token.rs` applies.
    pub revoked: bool,
}

/// A refresh token about to be issued. Named fields for the same reason as
/// [`NewAuthorizationCode`].
pub struct NewRefreshToken<'a> {
    /// SHA-256 of the token (`crypto::hash_api_key`); the token itself is never
    /// stored.
    pub token_hash: &'a str,
    /// Shared by every token rotated from the same consent.
    pub family_id: Uuid,
    pub client_id: &'a str,
    pub user_id: Uuid,
    pub org_id: Uuid,
    pub scope: &'a str,
    /// The access token issued alongside.
    pub api_key_id: Uuid,
    /// How long the token stays valid; applied against the database clock.
    pub ttl_seconds: f64,
}

/// Store a refresh token in the caller's transaction, which also minted its
/// access token, and return its id.
///
/// Rotation leaves a revoked row per use; the daily maintenance job sweeps
/// them once expired, when they can no longer be replayed.
pub async fn insert_refresh_token(
    conn: &mut PgConnection,
    new: NewRefreshToken<'_>,
) -> Result<Uuid, AppError> {
    let id = sqlx::query_scalar!(
        "INSERT INTO oauth_refresh_tokens \
         (token_hash, family_id, client_id, user_id, org_id, scope, api_key_id, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, NOW() + make_interval(secs => $8::float8)) \
         RETURNING id",
        new.token_hash,
        new.family_id,
        new.client_id,
        new.user_id,
        new.org_id,
        new.scope,
        new.api_key_id,
        new.ttl_seconds,
    )
    .fetch_one(conn)
    .await?;
    Ok(id)
}

/// The unexpired refresh token with this hash, whichever client it belongs to
/// and whether or not it was already revoked. Read once to find the family to
/// lock, and again under [`lock_refresh_family`] to decide.
pub async fn find_refresh_token<'e>(
    conn: impl PgExecutor<'e>,
    token_hash: &str,
) -> Result<Option<RefreshTokenEntity>, AppError> {
    let row = sqlx::query_as!(
        RefreshTokenEntity,
        r#"SELECT id, family_id, client_id, user_id, org_id, scope,
                  revoked_at IS NOT NULL as "revoked!"
           FROM oauth_refresh_tokens
           WHERE token_hash = $1 AND expires_at > NOW()"#,
        token_hash,
    )
    .fetch_optional(conn)
    .await?;
    Ok(row)
}

/// Hold the family's lock until the caller's transaction ends.
///
/// Every path that rotates or revokes in a family takes it first: without it a
/// replay that loses the race to a rotation revokes the family as it stands,
/// and the winner's new tokens land afterwards, unrevoked. An advisory lock
/// rather than row locks, so it also covers rows inserted while it is held.
pub async fn lock_refresh_family(conn: &mut PgConnection, family_id: Uuid) -> Result<(), AppError> {
    // The function returns `void`, which the query macros cannot type.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, 0))")
        .bind(family_id)
        .execute(conn)
        .await?;
    Ok(())
}

/// Revoke a refresh token and the access token issued with it: the presented
/// token at rotation, so a refresh leaves one working access token and not
/// two, and a stale successor under the grace rule.
pub async fn retire_refresh_token(conn: &mut PgConnection, id: Uuid) -> Result<(), AppError> {
    sqlx::query!(
        "UPDATE api_keys SET revoked_at = NOW() \
         WHERE revoked_at IS NULL \
           AND id = (SELECT api_key_id FROM oauth_refresh_tokens WHERE id = $1)",
        id,
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query!(
        "UPDATE oauth_refresh_tokens SET revoked_at = NOW() WHERE id = $1 AND revoked_at IS NULL",
        id,
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Record that `id` was rotated into `successor_id`.
pub async fn set_successor(
    conn: &mut PgConnection,
    id: Uuid,
    successor_id: Uuid,
) -> Result<(), AppError> {
    sqlx::query!(
        "UPDATE oauth_refresh_tokens SET successor_id = $2 WHERE id = $1",
        id,
        successor_id,
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// The successor of `id`, if `id` was rotated within the last `grace_seconds`
/// and the successor was never used: its refresh token is still live and its
/// access token was never presented.
pub async fn unused_successor(
    conn: &mut PgConnection,
    id: Uuid,
    grace_seconds: f64,
) -> Result<Option<Uuid>, AppError> {
    let successor = sqlx::query_scalar!(
        "SELECT s.id FROM oauth_refresh_tokens p \
         JOIN oauth_refresh_tokens s ON s.id = p.successor_id \
         JOIN api_keys k ON k.id = s.api_key_id \
         WHERE p.id = $1 \
           AND p.revoked_at > NOW() - make_interval(secs => $2::float8) \
           AND s.revoked_at IS NULL AND s.expires_at > NOW() \
           AND k.revoked_at IS NULL AND k.last_used_at IS NULL",
        id,
        grace_seconds,
    )
    .fetch_optional(conn)
    .await?;
    Ok(successor)
}

/// The family of an unexpired refresh token issued to `client_id`, whether or
/// not it was already rotated away.
pub async fn refresh_family(
    db: &Database,
    token_hash: &str,
    client_id: &str,
) -> Result<Option<Uuid>, AppError> {
    let family = sqlx::query_scalar!(
        "SELECT family_id FROM oauth_refresh_tokens \
         WHERE token_hash = $1 AND client_id = $2 AND expires_at > NOW()",
        token_hash,
        client_id,
    )
    .fetch_optional(&db.pool)
    .await?;
    Ok(family)
}

/// The family an access token was issued in. Tokens minted before refresh
/// tokens existed have none.
pub async fn refresh_family_of_key<'e>(
    conn: impl PgExecutor<'e>,
    api_key_id: Uuid,
) -> Result<Option<Uuid>, AppError> {
    let family = sqlx::query_scalar!(
        "SELECT family_id FROM oauth_refresh_tokens WHERE api_key_id = $1 LIMIT 1",
        api_key_id,
    )
    .fetch_optional(conn)
    .await?;
    Ok(family)
}

/// Revoke a single access token, for one that has no refresh token family.
pub async fn revoke_access_token(db: &Database, api_key_id: Uuid) -> Result<(), AppError> {
    sqlx::query!(
        "UPDATE api_keys SET revoked_at = NOW() WHERE id = $1 AND revoked_at IS NULL",
        api_key_id,
    )
    .execute(&db.pool)
    .await?;
    Ok(())
}

/// Revoke every refresh token in a family and the access tokens issued with
/// them. A replayed token means the chain leaked, so nothing minted from it
/// should keep working.
pub async fn revoke_refresh_family(db: &Database, family_id: Uuid) -> Result<(), AppError> {
    let mut tx = db.pool.begin().await?;
    revoke_refresh_family_in(&mut tx, family_id).await?;
    tx.commit().await?;
    Ok(())
}

/// [`revoke_refresh_family`] in the caller's transaction. Takes the family
/// lock first, so a rotation in flight either lands before this and is
/// revoked with the rest, or runs after it and finds the family revoked.
pub async fn revoke_refresh_family_in(
    conn: &mut PgConnection,
    family_id: Uuid,
) -> Result<(), AppError> {
    lock_refresh_family(conn, family_id).await?;
    sqlx::query!(
        "UPDATE api_keys SET revoked_at = NOW() \
         WHERE revoked_at IS NULL \
           AND id IN (SELECT api_key_id FROM oauth_refresh_tokens WHERE family_id = $1)",
        family_id,
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query!(
        "UPDATE oauth_refresh_tokens SET revoked_at = NOW() \
         WHERE family_id = $1 AND revoked_at IS NULL",
        family_id,
    )
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// A device authorization about to be issued (RFC 8628). Named fields for the
/// same reason as [`NewAuthorizationCode`].
pub struct NewDeviceCode<'a> {
    /// SHA-256 of the device code; the code itself is never stored.
    pub device_code_hash: &'a str,
    /// Normalized: upper case, no separator.
    pub user_code: &'a str,
    pub client_id: &'a str,
    pub scope: &'a str,
    pub poll_interval: i32,
    /// How long the codes stay valid; applied against the database clock.
    pub ttl_seconds: f64,
}

/// Start a device authorization.
pub async fn insert_device_code(db: &Database, new: NewDeviceCode<'_>) -> Result<(), AppError> {
    // An authorization nobody finishes leaves its row behind; sweep them here,
    // as `insert_code` does.
    sqlx::query!("DELETE FROM oauth_device_codes WHERE expires_at < NOW()")
        .execute(&db.pool)
        .await?;

    sqlx::query!(
        "INSERT INTO oauth_device_codes \
         (device_code_hash, user_code, client_id, scope, poll_interval, expires_at) \
         VALUES ($1, $2, $3, $4, $5, NOW() + make_interval(secs => $6::float8))",
        new.device_code_hash,
        new.user_code,
        new.client_id,
        new.scope,
        new.poll_interval,
        new.ttl_seconds,
    )
    .execute(&db.pool)
    .await?;
    Ok(())
}

/// A pending device authorization, as the verification page shows it.
#[derive(Debug, Clone)]
pub struct DeviceRequest {
    pub client_id: String,
    pub client_name: Option<String>,
    pub scope: String,
}

/// The unexpired, undecided authorization with this user code.
pub async fn pending_device_code(
    db: &Database,
    user_code: &str,
) -> Result<Option<DeviceRequest>, AppError> {
    let row = sqlx::query_as!(
        DeviceRequest,
        r#"SELECT d.client_id, c.client_name as "client_name?", d.scope
           FROM oauth_device_codes d
           LEFT JOIN oauth_clients c ON c.client_id = d.client_id
           WHERE d.user_code = $1 AND d.status = 'pending' AND d.expires_at > NOW()"#,
        user_code,
    )
    .fetch_optional(&db.pool)
    .await?;
    Ok(row)
}

/// Approve a pending authorization for `user_id` in `org_id`, or deny it with
/// `None`. Returns whether there was one to decide.
pub async fn decide_device_code(
    db: &Database,
    user_code: &str,
    approval: Option<(Uuid, Uuid)>,
) -> Result<bool, AppError> {
    let (status, user_id, org_id) = match approval {
        Some((user_id, org_id)) => ("approved", Some(user_id), Some(org_id)),
        None => ("denied", None, None),
    };
    let result = sqlx::query!(
        "UPDATE oauth_device_codes SET status = $2, user_id = $3, org_id = $4 \
         WHERE user_code = $1 AND status = 'pending' AND expires_at > NOW()",
        user_code,
        status,
        user_id,
        org_id,
    )
    .execute(&db.pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// A device authorization as its device finds it when polling.
#[derive(Debug, Clone)]
pub struct DevicePoll {
    pub id: Uuid,
    pub client_id: String,
    pub scope: String,
    pub status: String,
    pub user_id: Option<Uuid>,
    pub org_id: Option<Uuid>,
    pub expired: bool,
    /// Polled again before its interval passed.
    pub too_fast: bool,
}

/// Record a poll of the device code with this hash, in the caller's
/// transaction, and return the authorization as it stood.
///
/// Leaves the row locked until the transaction ends, so two polls of one
/// approved code cannot both issue tokens. A poll that came too early raises
/// the interval by five seconds, as RFC 8628 asks of `slow_down`.
pub async fn poll_device_code(
    conn: &mut PgConnection,
    device_code_hash: &str,
) -> Result<Option<DevicePoll>, AppError> {
    let row = sqlx::query_as!(
        DevicePoll,
        r#"UPDATE oauth_device_codes d
           SET last_polled_at = NOW(),
               poll_interval = d.poll_interval + CASE WHEN prev.too_fast THEN 5 ELSE 0 END
           FROM (SELECT id,
                        COALESCE(last_polled_at > NOW() - make_interval(secs => poll_interval::float8),
                                 FALSE) AS too_fast
                 FROM oauth_device_codes
                 WHERE device_code_hash = $1
                 FOR UPDATE) prev
           WHERE d.id = prev.id
           RETURNING d.id as "id!", d.client_id as "client_id!", d.scope as "scope!",
                     d.status as "status!", d.user_id as "user_id?", d.org_id as "org_id?",
                     d.expires_at <= NOW() as "expired!", prev.too_fast as "too_fast!""#,
        device_code_hash,
    )
    .fetch_optional(&mut *conn)
    .await?;
    Ok(row)
}

/// Delete a device authorization whose tokens are being issued, in the
/// transaction that issues them.
pub async fn delete_device_code(conn: &mut PgConnection, id: Uuid) -> Result<(), AppError> {
    sqlx::query!("DELETE FROM oauth_device_codes WHERE id = $1", id)
        .execute(conn)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::test_support::seed_user;
    use sqlx::PgPool;

    /// A user plus the personal organization an authorization would target.
    async fn seed_user_with_org(db: &Database, name: &str) -> (Uuid, Uuid) {
        let user = seed_user(db, name).await;
        let org = crate::server::org::create_personal(db, user, &format!("{name}@example.test"))
            .await
            .unwrap();
        (user, org.id)
    }

    fn client_id(n: &str) -> String {
        format!("mcp_test_{n}")
    }

    #[sqlx::test]
    async fn registers_a_client_and_round_trips_the_redirect_uri_array(pool: PgPool) {
        let db = Database::from_pool(pool);
        let uris = vec![
            "http://localhost:9999/callback".to_string(),
            "https://claude.ai/api/mcp/auth_callback".to_string(),
        ];

        let created = insert_client(
            &db,
            Uuid::new_v4(),
            &client_id("a"),
            &uris,
            Some("Test Client"),
        )
        .await
        .unwrap();
        assert!(
            created.created_at.timestamp() > 0,
            "created_at comes from the DB default"
        );

        let found = find_client(&db, &client_id("a")).await.unwrap().unwrap();
        // The allowlist is the security boundary for the whole OAuth flow, so
        // the TEXT[] must survive the round trip exactly — order included.
        assert_eq!(found.redirect_uris, uris);
        assert_eq!(found.client_name.as_deref(), Some("Test Client"));
        assert_eq!(found.id, created.id);
    }

    #[sqlx::test]
    async fn unknown_client_is_none(pool: PgPool) {
        let db = Database::from_pool(pool);
        assert!(
            find_client(&db, "mcp_never_registered")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[sqlx::test]
    async fn a_code_can_be_consumed_exactly_once(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (user, org) = seed_user_with_org(&db, "code").await;
        insert_code(
            &db,
            NewAuthorizationCode {
                id: Uuid::new_v4(),
                code: "code-1",
                client_id: &client_id("b"),
                redirect_uri: "http://cb",
                code_challenge: "challenge",
                user_id: user,
                org_id: org,
                scope: "mcp",
                ttl_seconds: 60.0,
            },
        )
        .await
        .unwrap();

        let first = take_code(&db, "code-1").await.unwrap();
        assert!(first.is_some(), "the first exchange succeeds");
        assert_eq!(first.unwrap().code_challenge, "challenge");

        // Replay must find nothing — this is what stops a stolen code being
        // redeemed twice.
        assert!(take_code(&db, "code-1").await.unwrap().is_none());
    }

    #[sqlx::test]
    async fn concurrent_exchanges_of_one_code_yield_exactly_one_winner(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (user, org) = seed_user_with_org(&db, "race").await;
        insert_code(
            &db,
            NewAuthorizationCode {
                id: Uuid::new_v4(),
                code: "code-race",
                client_id: &client_id("c"),
                redirect_uri: "http://cb",
                code_challenge: "challenge",
                user_id: user,
                org_id: org,
                scope: "mcp",
                ttl_seconds: 60.0,
            },
        )
        .await
        .unwrap();

        // DELETE … RETURNING is atomic, so racing token requests can't both win.
        let (a, b) = tokio::join!(take_code(&db, "code-race"), take_code(&db, "code-race"));
        let winners = [a.unwrap().is_some(), b.unwrap().is_some()]
            .iter()
            .filter(|w| **w)
            .count();
        assert_eq!(winners, 1, "exactly one concurrent exchange may succeed");
    }

    #[sqlx::test]
    async fn only_clients_that_were_never_used_are_pruned(pool: PgPool) {
        let db = Database::from_pool(pool);
        let user = crate::server::test_support::seed_user(&db, "prune").await;
        let org = crate::server::org::create(&db, user, "Acme").await.unwrap();
        let ctx = crate::server::org_context::OrgContext::resolve(&db, user, org.id)
            .await
            .unwrap();
        for id in ["fresh", "unused", "used"] {
            insert_client(&db, Uuid::new_v4(), id, &[], None)
                .await
                .unwrap();
        }
        // A code nobody redeemed does not keep its client.
        insert_code(
            &db,
            NewAuthorizationCode {
                id: Uuid::new_v4(),
                code: "expired",
                client_id: "unused",
                redirect_uri: "http://localhost/cb",
                code_challenge: "c",
                user_id: user,
                org_id: org.id,
                scope: "mcp",
                ttl_seconds: -1.0,
            },
        )
        .await
        .unwrap();
        let binding = crate::server::api_key::ClientBinding {
            client_id: "used",
            scope: "mcp",
            ttl_seconds: 60.0,
        };
        let (_, key) = crate::server::api_key::create_for_client(&db.pool, &ctx, "k", binding)
            .await
            .unwrap();
        crate::server::api_key::revoke(&db, &ctx, key.id)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE oauth_clients SET created_at = NOW() - INTERVAL '2 days'
             WHERE client_id <> 'fresh'",
        )
        .execute(&db.pool)
        .await
        .unwrap();

        assert_eq!(prune_unused_clients(&db).await.unwrap(), 1);
        assert!(find_client(&db, "unused").await.unwrap().is_none());
        assert!(find_client(&db, "used").await.unwrap().is_some());
        assert!(find_client(&db, "fresh").await.unwrap().is_some());
    }

    #[sqlx::test]
    async fn inserting_a_code_sweeps_expired_ones(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (user, org) = seed_user_with_org(&db, "sweep").await;

        // A negative TTL lands in the past, standing in for a code whose
        // authorization was started and then abandoned.
        insert_code(
            &db,
            NewAuthorizationCode {
                id: Uuid::new_v4(),
                code: "stale",
                client_id: &client_id("d"),
                redirect_uri: "http://cb",
                code_challenge: "ch",
                user_id: user,
                org_id: org,
                scope: "mcp",
                ttl_seconds: -1.0,
            },
        )
        .await
        .unwrap();
        insert_code(
            &db,
            NewAuthorizationCode {
                id: Uuid::new_v4(),
                code: "fresh",
                client_id: &client_id("d"),
                redirect_uri: "http://cb",
                code_challenge: "ch",
                user_id: user,
                org_id: org,
                scope: "mcp",
                ttl_seconds: 60.0,
            },
        )
        .await
        .unwrap();

        // Mongo's TTL index used to reap these; the sweep on insert replaces it.
        let remaining: Vec<String> = sqlx::query_scalar("SELECT code FROM oauth_codes")
            .fetch_all(&db.pool)
            .await
            .unwrap();
        assert_eq!(
            remaining,
            vec!["fresh"],
            "the abandoned code must not accumulate"
        );
    }

    #[sqlx::test]
    async fn deleting_a_user_takes_their_codes_with_them(pool: PgPool) {
        let db = Database::from_pool(pool);
        let (user, org) = seed_user_with_org(&db, "cascade").await;
        insert_code(
            &db,
            NewAuthorizationCode {
                id: Uuid::new_v4(),
                code: "c",
                client_id: &client_id("e"),
                redirect_uri: "http://cb",
                code_challenge: "ch",
                user_id: user,
                org_id: org,
                scope: "mcp",
                ttl_seconds: 60.0,
            },
        )
        .await
        .unwrap();

        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user)
            .execute(&db.pool)
            .await
            .unwrap();

        // ON DELETE CASCADE: no orphaned credentials outliving their owner.
        assert!(take_code(&db, "c").await.unwrap().is_none());
    }
}
