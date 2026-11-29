#![allow(dead_code)] // Binaries that customize the pool use migrated() directly.
use super::database::DisposableDatabase;
use sqlx::{PgPool, postgres::PgPoolOptions};

pub struct TestDb {
    pub pool: PgPool,
    pub url: String,
    _database: DisposableDatabase,
}

impl TestDb {
    pub async fn new() -> Self {
        Self::migrated("githearth_fixture", PgPoolOptions::new().max_connections(8)).await
    }

    pub async fn migrated(prefix: &str, pool_options: PgPoolOptions) -> Self {
        let database = DisposableDatabase::fresh(prefix).await;
        Self::migrate(database, pool_options).await
    }

    pub async fn migrate(database: DisposableDatabase, pool_options: PgPoolOptions) -> Self {
        let url = database.url.clone();
        let pool = pool_options
            .connect_with(database.options().clone())
            .await
            .unwrap();
        githearth_server::MIGRATOR.run(&pool).await.unwrap();
        Self {
            pool,
            url,
            _database: database,
        }
    }
}
