//! User store: read helpers shared by auth, API auth, billing, and the
//! subscription endpoints. Centralises the `users` row → [`UserEntity`] mapping
//! (including the JSONB `subscription` column) so it lives in one place.
//!
//! Queries use the `query_as!` macro, so column names and types are checked
//! against the schema at compile time. The `: Ts` annotations pin `TIMESTAMPTZ`
//! to chrono: the session store enables sqlx's `time` feature, and because
//! Cargo unifies features the macro would otherwise map timestamps to
//! `time::OffsetDateTime`.
//!
//! Subscriptions are not here — they belong to the organization (see
//! `server::org`), because a team buys one plan covering its members.

use uuid::Uuid;

use crate::models::AppError;
use crate::models::user::UserEntity;
use crate::server::db::Database;

/// Timestamp type for `TIMESTAMPTZ` columns — see the module docs.
type Ts = chrono::DateTime<chrono::Utc>;

pub async fn find_by_id(db: &Database, id: Uuid) -> Result<Option<UserEntity>, AppError> {
    let row = sqlx::query_as!(
        UserEntity,
        r#"SELECT id, sub, email, name, avatar_url,
                  tos_version, tos_accepted_at as "tos_accepted_at: Ts",
                  created_at as "created_at: Ts", updated_at as "updated_at: Ts"
           FROM users WHERE id = $1"#,
        id
    )
    .fetch_optional(&db.pool)
    .await?;
    Ok(row)
}

/// Record acceptance of a TOS version. The timestamp comes from the database
/// clock like every other one here; `accepted == false` clears it, which
/// oxidt-auth reads as "must accept again".
pub async fn set_tos_acceptance(
    db: &Database,
    id: Uuid,
    version: &str,
    accepted: bool,
) -> Result<(), AppError> {
    sqlx::query!(
        r#"UPDATE users
           SET tos_version = $1,
               tos_accepted_at = CASE WHEN $2::bool THEN NOW() END,
               updated_at = NOW()
           WHERE id = $3"#,
        version,
        accepted,
        id
    )
    .execute(&db.pool)
    .await?;
    Ok(())
}

/// Whether any user exists yet — oxidt-auth's first-run bootstrap check.
pub async fn any_exist(db: &Database) -> Result<bool, AppError> {
    let exists = sqlx::query_scalar!(r#"SELECT EXISTS(SELECT 1 FROM users) AS "exists!""#)
        .fetch_one(&db.pool)
        .await?;
    Ok(exists)
}

pub async fn find_by_sub(db: &Database, sub: &str) -> Result<Option<UserEntity>, AppError> {
    let row = sqlx::query_as!(
        UserEntity,
        r#"SELECT id, sub, email, name, avatar_url,
                  tos_version, tos_accepted_at as "tos_accepted_at: Ts",
                  created_at as "created_at: Ts", updated_at as "updated_at: Ts"
           FROM users WHERE sub = $1"#,
        sub
    )
    .fetch_optional(&db.pool)
    .await?;
    Ok(row)
}

pub async fn find_by_email(db: &Database, email: &str) -> Result<Option<UserEntity>, AppError> {
    let row = sqlx::query_as!(
        UserEntity,
        r#"SELECT id, sub, email, name, avatar_url,
                  tos_version, tos_accepted_at as "tos_accepted_at: Ts",
                  created_at as "created_at: Ts", updated_at as "updated_at: Ts"
           FROM users WHERE email = $1"#,
        email
    )
    .fetch_optional(&db.pool)
    .await?;
    Ok(row)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::test_support::seed_user;
    use sqlx::PgPool;

    #[sqlx::test]
    async fn finds_a_user_by_id_sub_and_email(pool: PgPool) {
        let db = Database::from_pool(pool);
        let id = seed_user(&db, "lookup").await;

        let by_id = find_by_id(&db, id).await.unwrap().expect("found by id");
        assert_eq!(by_id.sub, "sub-lookup");
        assert_eq!(by_id.email, "lookup@example.test");
        // Subscriptions live on the organization now, not here.

        assert_eq!(
            find_by_sub(&db, "sub-lookup").await.unwrap().unwrap().id,
            id
        );
        assert_eq!(
            find_by_email(&db, "lookup@example.test")
                .await
                .unwrap()
                .unwrap()
                .id,
            id
        );
    }

    #[sqlx::test]
    async fn missing_users_are_none_not_errors(pool: PgPool) {
        let db = Database::from_pool(pool);
        assert!(find_by_id(&db, Uuid::new_v4()).await.unwrap().is_none());
        assert!(find_by_sub(&db, "nobody").await.unwrap().is_none());
        assert!(
            find_by_email(&db, "nobody@example.test")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[sqlx::test]
    async fn sub_and_email_are_unique(pool: PgPool) {
        let db = Database::from_pool(pool);
        seed_user(&db, "dupe").await;

        // The constraints behind the login-race handling in auth_store.
        let same_email = sqlx::query("INSERT INTO users (id, sub, email) VALUES ($1, $2, $3)")
            .bind(Uuid::new_v4())
            .bind("sub-other")
            .bind("dupe@example.test")
            .execute(&db.pool)
            .await;
        assert!(same_email.is_err(), "a duplicate email must be rejected");

        let same_sub = sqlx::query("INSERT INTO users (id, sub, email) VALUES ($1, $2, $3)")
            .bind(Uuid::new_v4())
            .bind("sub-dupe")
            .bind("other@example.test")
            .execute(&db.pool)
            .await;
        assert!(same_sub.is_err(), "a duplicate sub must be rejected");
    }

    #[sqlx::test]
    async fn a_unique_violation_maps_to_conflict_not_internal(pool: PgPool) {
        let db = Database::from_pool(pool);
        seed_user(&db, "conflict").await;

        let err = sqlx::query("INSERT INTO users (id, sub, email) VALUES ($1, $2, $3)")
            .bind(Uuid::new_v4())
            .bind("sub-conflict")
            .bind("other@example.test")
            .execute(&db.pool)
            .await
            .unwrap_err();

        // 409, not 500 — the caller asked for something that already exists.
        assert!(matches!(AppError::from(err), AppError::Conflict(_)));
    }
}
