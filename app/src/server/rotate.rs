//! `oxconf-server rotate-master-key`: re-wrap every project's data key under a
//! new `ENCRYPTION_KEY`.
//!
//! This is the recovery path for a leaked master key. Only the wrapped keys
//! change — one column per project, in one transaction — so either every
//! project moves to the new key or none does. Values are never decrypted.
//!
//! Running servers still hold the old key and will fail to unwrap once this
//! commits, so stop the app, rotate, set `ENCRYPTION_KEY` to the new key, and
//! start it again.

use crypto::encryption::KEY_LENGTH;

use crate::models::AppError;
use crate::server::db::Database;
use crate::server::envelope::{master_key_id, rewrap_data_key};

/// Re-wrap all project keys from `old` to `new`. Returns how many changed.
///
/// Rows already under `new` are skipped, so running it again after it
/// succeeded is harmless.
pub async fn rotate_master_key(
    db: &Database,
    old: &[u8; KEY_LENGTH],
    new: &[u8; KEY_LENGTH],
) -> Result<usize, AppError> {
    let new_prefix = format!("v2:{}:", master_key_id(new));
    let mut tx = db.pool.begin().await?;
    let rows: Vec<(uuid::Uuid, String)> =
        sqlx::query_as("SELECT id, wrapped_data_key FROM projects FOR UPDATE")
            .fetch_all(&mut *tx)
            .await?;

    let mut rotated = 0;
    for (id, wrapped) in rows {
        if wrapped.starts_with(&new_prefix) {
            continue;
        }
        let rewrapped = rewrap_data_key(&wrapped, id, old, new)?;
        sqlx::query("UPDATE projects SET wrapped_data_key = $1 WHERE id = $2")
            .bind(rewrapped)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        rotated += 1;
    }
    tx.commit().await?;
    Ok(rotated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::org_context::OrgContext;
    use crate::server::test_support::seed_user;
    use crate::server::{org, project, secret};
    use oxconf_core::identity::Principal;
    use sqlx::PgPool;

    #[sqlx::test]
    async fn values_survive_rotation_and_the_old_key_stops_working(pool: PgPool) {
        let db = Database::from_pool(pool);
        let old = crypto::encryption::generate_key();
        let new = crypto::encryption::generate_key();
        let user = seed_user(&db, "owner").await;
        let team = org::create(&db, user, "Acme").await.unwrap();
        let ctx = OrgContext::resolve(&db, user, team.id).await.unwrap();
        let actor = Principal::User(user);

        let mut projects = Vec::new();
        for name in ["One", "Two"] {
            let p = project::create(&db, &ctx, name, None, &old).await.unwrap();
            let dev = project::environments(&db, &ctx, p.id).await.unwrap()[0].id;
            secret::set(&db, &ctx, actor, p.id, dev, "KEY", name, &old, None)
                .await
                .unwrap();
            projects.push((p.id, dev, name));
        }

        assert_eq!(rotate_master_key(&db, &old, &new).await.unwrap(), 2);
        // Idempotent: a second run finds nothing left to move.
        assert_eq!(rotate_master_key(&db, &old, &new).await.unwrap(), 0);

        for (id, dev, name) in projects {
            let value = secret::get(&db, &ctx, actor, id, dev, "KEY", &new, None)
                .await
                .unwrap();
            assert_eq!(value, name);
            assert!(
                secret::get(&db, &ctx, actor, id, dev, "KEY", &old, None)
                    .await
                    .is_err()
            );
        }
    }
}
