use diesel_async::AsyncPgConnection;
use diesel_async::pooled_connection::AsyncDieselConnectionManager;
use diesel_async::pooled_connection::deadpool::{Object, Pool};

pub type DbPool = Pool<AsyncPgConnection>;
pub type DbConnection = Object<AsyncPgConnection>;

/// Longest wait for a free connection. Past it the caller is told that the
/// database is busy, instead of waiting for requests that wait for it.
pub const POOL_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

/// Longest run of one statement, in milliseconds: a row somebody keeps
/// locked must not hold every connection. With [`POOL_WAIT`] it
/// stays under the 10 seconds a proxy waits for an answer.
const STATEMENT_TIMEOUT_MS: u32 = 6_000;

/// Connections whose statements end by themselves. A limit the operator gave
/// (in the URL, or to the role) is kept.
fn manager(url: &str) -> AsyncDieselConnectionManager<AsyncPgConnection> {
    use diesel_async::{AsyncConnection, RunQueryDsl};
    let mut config = diesel_async::pooled_connection::ManagerConfig::default();
    config.custom_setup = Box::new(|url| {
        Box::pin(async move {
            let mut conn = AsyncPgConnection::establish(url).await?;
            diesel::sql_query(
                "SELECT set_config('statement_timeout', $1, false) \
                 WHERE current_setting('statement_timeout') = '0'",
            )
            .bind::<diesel::sql_types::Text, _>(STATEMENT_TIMEOUT_MS.to_string())
            .execute(&mut conn)
            .await
            .map_err(diesel::result::ConnectionError::CouldntSetupConfiguration)?;
            Ok(conn)
        })
    });
    AsyncDieselConnectionManager::new_with_config(url, config)
}

/// Create a database connection pool for Capsicum sandbox mode.
///
/// All connections are pre-established before entering capability mode.
/// After `cap_enter()`, no new connections can be opened.
pub fn create_pool_sandboxed(database_url: &str, pool_size: usize) -> anyhow::Result<DbPool> {
    let pool = Pool::builder(manager(database_url))
        .runtime(deadpool::Runtime::Tokio1)
        .wait_timeout(Some(POOL_WAIT))
        .max_size(pool_size)
        .build()
        .map_err(|e| anyhow::anyhow!("Failed to create database pool: {}", e))?;

    Ok(pool)
}

/// Force creation of all connections by borrowing them simultaneously.
///
/// Must be called BEFORE `cap_enter()` since no new connections can be created
/// after entering the Capsicum sandbox.
pub async fn force_create_all_connections(pool: &DbPool, count: usize) -> anyhow::Result<()> {
    tracing::debug!("Force-creating {} database connections...", count);

    let mut connections = Vec::with_capacity(count);
    for i in 0..count {
        let conn = pool.get().await.map_err(|e| {
            anyhow::anyhow!(
                "Failed to establish DB connection {}/{}: {}",
                i + 1,
                count,
                e
            )
        })?;
        connections.push(conn);
    }

    tracing::debug!("All {} database connections created and validated", count);
    drop(connections);

    Ok(())
}

/// Get a connection from the pool.
pub async fn get_connection(pool: &DbPool) -> anyhow::Result<DbConnection> {
    pool.get()
        .await
        .map_err(|e| anyhow::anyhow!("Failed to get database connection: {}", e))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A proxy gives up after 10 seconds and cuts the session: the wait and
    /// the statement end before.
    #[test]
    fn a_blocked_check_is_answered_before_its_proxy_gives_up() {
        let statement = std::time::Duration::from_millis(STATEMENT_TIMEOUT_MS.into());
        assert!(POOL_WAIT + statement < shared::access_guard::RBAC_RECHECK_TIMEOUT);
    }

    /// A row somebody keeps locked, and every connection taken: both are
    /// answered.
    #[tokio::test]
    async fn battle_a_taken_pool_and_a_long_statement_are_answered() {
        use diesel_async::RunQueryDsl;
        let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
            "postgresql://vauban_test:vauban_test@localhost/vauban_test".to_string()
        });
        let hurried = format!("{url}?options=-cstatement_timeout%3D200");
        let pool = create_pool_sandboxed(&hurried, 1).unwrap();
        let mut only = pool.get().await.unwrap();
        let started = std::time::Instant::now();
        let long = diesel::sql_query("SELECT pg_sleep(20)").execute(&mut only);
        let (long, second) = tokio::join!(long, get_connection(&pool));
        assert!(long.is_err() && second.is_err());
        assert!(started.elapsed() < POOL_WAIT * 2);
        drop(only);
        assert!(get_connection(&pool).await.is_ok());
    }
}
