use sqlx::postgres::PgPoolOptions;
use sqlx::{Executor, PgPool, Row};

use crate::models::AppError;

/// Typed PostgreSQL pool wrapper.
#[derive(Clone)]
pub struct Database {
    pub pool: PgPool,
}

/// sqlx 0.8 forgets a transaction when `begin()` is dropped while BEGIN is on
/// the wire (a visitor leaving mid-request). The connection then goes back to
/// the pool inside it, and the next borrower's writes are never committed. Such
/// a connection is closed here instead. sqlx 0.9 fixes this; drop it then.
fn pool_options() -> PgPoolOptions {
    PgPoolOptions::new().after_release(|conn, _| {
        Box::pin(async move {
            // Equal unless an earlier statement opened the transaction. Sent as
            // a simple query, since binding would move the statement's clock.
            conn.fetch_one("SELECT transaction_timestamp() = statement_timestamp()")
                .await?
                .try_get(0)
        })
    })
}

impl Database {
    pub async fn new(db_url: &str) -> Result<Self, AppError> {
        let pool = pool_options()
            .max_connections(10)
            .connect(db_url)
            .await
            .map_err(|e| AppError::Internal(format!("Failed to connect to PostgreSQL: {e}")))?;

        // Ping to verify connection.
        sqlx::query("SELECT 1")
            .execute(&pool)
            .await
            .map_err(|e| AppError::Internal(format!("Failed to ping PostgreSQL: {e}")))?;

        tracing::info!("Connected to database successfully");

        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .map_err(|e| AppError::Internal(format!("Failed to run migrations: {e}")))?;

        tracing::info!("Database migrations applied");

        Ok(Self { pool })
    }

    /// Wrap an already-connected pool.
    ///
    /// Used by tests, where `#[sqlx::test]` hands each case its own freshly
    /// migrated database and there is no URL to connect to.
    #[cfg(test)]
    pub fn from_pool(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::task::{Context, Waker};

    use sqlx::postgres::PgConnectOptions;
    use sqlx::{Connection, PgPool};

    use super::*;

    /// A request dropped while its BEGIN is on the wire must not leave the
    /// next borrower writing inside a transaction nobody commits.
    #[sqlx::test(migrations = false)]
    async fn a_cancelled_begin_does_not_swallow_later_writes(
        _: PgPoolOptions,
        options: PgConnectOptions,
    ) {
        let pool = pool_options()
            .max_connections(1)
            .connect_with(options.clone())
            .await
            .unwrap();
        sqlx::raw_sql("CREATE TABLE kept (id int)")
            .execute(&pool)
            .await
            .unwrap();

        let mut conn = pool.acquire().await.unwrap();
        // One poll sends BEGIN; dropping the future is the cancellation. Again if
        // the server was quick enough to answer within that poll.
        loop {
            let mut begin = Box::pin(conn.begin());
            let polled = begin.as_mut().poll(&mut Context::from_waker(Waker::noop()));
            if polled.is_pending() {
                break;
            }
        }
        drop(conn);

        sqlx::raw_sql("INSERT INTO kept VALUES (1)")
            .execute(&pool)
            .await
            .unwrap();
        let other = PgPool::connect_with(options).await.unwrap();
        let kept: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM kept")
            .fetch_one(&other)
            .await
            .unwrap();
        assert_eq!(kept, 1);
    }

    /// The check must not cost healthy connections their place in the pool.
    #[sqlx::test(migrations = false)]
    async fn healthy_connections_are_reused(_: PgPoolOptions, options: PgConnectOptions) {
        let pool = pool_options()
            .max_connections(1)
            .connect_with(options)
            .await
            .unwrap();
        let pid = || sqlx::query_scalar::<_, i32>("SELECT pg_backend_pid()").fetch_one(&pool);
        let first = pid().await.unwrap();
        pool.begin().await.unwrap().commit().await.unwrap();
        drop(pool.begin().await.unwrap());
        assert_eq!(pid().await.unwrap(), first);
    }
}
