#![allow(dead_code)] // Binaries that customize the pool use migrated() directly.
use super::database::DisposableDatabase;
use sqlx::{
    ConnectOptions, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};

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
        let options = url
            .parse::<PgConnectOptions>()
            .unwrap()
            .disable_statement_logging();
        let pool = pool_options.connect_with(options).await.unwrap();
        githearth_server::MIGRATOR.run(&pool).await.unwrap();
        Self {
            pool,
            url,
            _database: database,
        }
    }
}
