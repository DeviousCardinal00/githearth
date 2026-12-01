// Each integration test binary uses a subset of these fixtures.
#![allow(dead_code)]

use anyhow::Context;
use sqlx::{
    ConnectOptions, PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use std::{io::Write, thread::JoinHandle, time::Duration};
use url::{Url, form_urlencoded};
use uuid::Uuid;

const CLEANUP_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_IDENTIFIER_BYTES: usize = 63;

/// Owns a database name on the test server and drops it before the fixture exits.
pub struct DisposableDatabase {
    admin: PgConnectOptions,
    options: PgConnectOptions,
    name: String,
    pub url: String,
    keep: bool,
    name_taken: bool,
    creation: Option<JoinHandle<anyhow::Result<()>>>,
}

impl DisposableDatabase {
    pub async fn fresh(prefix: &str) -> Self {
        Self::fresh_with_options(prefix, "").await
    }

    /// Uses a trusted SQL clause to configure the new database.
    pub async fn fresh_with_options(prefix: &str, options: &'static str) -> Self {
        let base = std::env::var("GITHEARTH_TEST_DATABASE_URL")
            .expect("set GITHEARTH_TEST_DATABASE_URL to a disposable PostgreSQL database");
        let mut database = Self::reserve(&base, Self::unique_name(prefix));
        database.create_reserved_with_options(options).await;
        database
    }

    pub fn unique_name(prefix: &str) -> String {
        let suffix = format!("_{}", Uuid::new_v4().simple());
        let mut prefix_len = prefix.len().min(MAX_IDENTIFIER_BYTES - suffix.len());
        while !prefix.is_char_boundary(prefix_len) {
            prefix_len -= 1;
        }
        format!("{}{suffix}", &prefix[..prefix_len])
    }

    pub async fn create(admin_url: &str, name: String) -> Self {
        let mut database = Self::reserve(admin_url, name);
        database.create_reserved().await;
        database
    }

    /// Own a unique name before a restore or setup command might create it.
    pub fn reserve(admin_url: &str, name: String) -> Self {
        assert!(
            name.len() <= MAX_IDENTIFIER_BYTES,
            "test database name exceeds PostgreSQL's identifier limit"
        );
        // CREATE and DROP connect to the configured database. Resolve pgpass
        // there before deriving the options for the disposable database.
        let admin = admin_url
            .parse::<PgConnectOptions>()
            .unwrap()
            .disable_statement_logging();
        let options = admin.clone().database(&name);
        let mut url = Url::parse(admin_url).expect("parse the test database URL");
        replace_database(&mut url, &name);
        // App and command-line entry points still need a URL. Preserve their
        // connection parameters and carry over any password resolved by SQLx.
        if url.password().is_none()
            && !url.query_pairs().any(|(key, _)| key == "password")
            && let Some(password) = encoded_password(&options)
        {
            if url.host_str().is_some() {
                url.set_password(Some(&password))
                    .expect("set the test database URL password");
            } else {
                let query = match url.query() {
                    Some(query) => format!("{query}&password={password}"),
                    None => format!("password={password}"),
                };
                url.set_query(Some(&query));
            }
        }
        Self {
            admin,
            options,
            name,
            url: url.into(),
            keep: false,
            name_taken: false,
            creation: None,
        }
    }

    pub async fn create_reserved(&mut self) {
        self.create_reserved_with_options("").await;
    }

    async fn create_reserved_with_options(&mut self, options: &'static str) {
        self.finish_creation()
            .expect("create the disposable test database");
        let admin = self.admin.clone();
        let name = self.name.clone();
        let (finished, wait) = tokio::sync::oneshot::channel();

        // Keep the query alive if its caller stops waiting. A separate runtime
        // lets Drop join the worker even inside a current-thread Tokio test.
        self.creation = Some(
            std::thread::Builder::new()
                .spawn(move || {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?;
                    let result = runtime.block_on(Self::create_database(&admin, &name, options));
                    let _ = finished.send(());
                    result
                })
                .expect("start the test database creation thread"),
        );
        let _ = wait.await;
        self.finish_creation()
            .expect("create the disposable test database");
    }

    fn finish_creation(&mut self) -> anyhow::Result<()> {
        let Some(creation) = self.creation.take() else {
            return Ok(());
        };
        let result = creation
            .join()
            .map_err(|_| anyhow::anyhow!("test database creation thread panicked"))?;
        match &result {
            Ok(()) => self.name_taken = false,
            Err(error)
                if error
                    .downcast_ref::<sqlx::Error>()
                    .and_then(sqlx::Error::as_database_error)
                    .is_some_and(|error| error.code().as_deref() == Some("42P04")) =>
            {
                self.name_taken = true;
            }
            Err(_) => {}
        }
        result
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn options(&self) -> &PgConnectOptions {
        &self.options
    }

    pub async fn exists(&self) -> bool {
        let mut connection = self.admin.connect().await.unwrap();
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname = $1)")
            .bind(&self.name)
            .fetch_one(&mut connection)
            .await
            .unwrap()
    }

    pub fn keep(&mut self) {
        self.keep = true;
    }

    async fn create_database(
        admin: &PgConnectOptions,
        name: &str,
        create_options: &str,
    ) -> anyhow::Result<()> {
        // Bound the server's work without dropping an unacknowledged CREATE.
        let options = admin.clone().options([("statement_timeout", "60s")]);
        let mut connection =
            tokio::time::timeout(Duration::from_secs(15), options.connect()).await??;
        let mut statement = format!("CREATE DATABASE {}", quote_ident(name));
        if !create_options.is_empty() {
            statement.push(' ');
            statement.push_str(create_options);
        }
        sqlx::query(&statement).execute(&mut connection).await?;
        Ok(())
    }
}

impl Drop for DisposableDatabase {
    fn drop(&mut self) {
        // If the caller cancelled its wait, let CREATE settle before cleanup.
        let _ = self.finish_creation();
        if self.name_taken {
            return;
        }
        if self.keep {
            let _ = writeln!(std::io::stderr(), "keeping test database {}", self.name);
            return;
        }

        // Drop can run inside a current-thread Tokio test, including on panic.
        // Join a separate runtime so cleanup finishes before unwinding continues.
        // Allow time for PostgreSQL to finish DROP (including checkpoint work)
        // under parallel CI load. Bound the server statement as well as the
        // total time spent connecting and waiting for its response.
        let admin = self.admin.clone().options([("statement_timeout", "90s")]);
        // PostgreSQL 13+ terminates any remaining backends as part of FORCE.
        let statement = format!(
            "DROP DATABASE IF EXISTS {} WITH (FORCE)",
            quote_ident(&self.name)
        );
        let cleanup = std::thread::Builder::new().spawn(move || -> anyhow::Result<()> {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            runtime.block_on(async {
                tokio::time::timeout(CLEANUP_TIMEOUT, async {
                    let mut connection = admin.connect().await?;
                    sqlx::query(&statement).execute(&mut connection).await?;
                    Ok::<_, sqlx::Error>(())
                })
                .await
                .with_context(|| {
                    format!("cleanup timed out after {}s", CLEANUP_TIMEOUT.as_secs())
                })??;
                Ok(())
            })
        });
        let result = cleanup.map_err(anyhow::Error::from).and_then(|thread| {
            thread
                .join()
                .map_err(|_| anyhow::anyhow!("database cleanup thread panicked"))?
        });
        if let Err(error) = result {
            let message = format!("could not drop test database {}: {error:#}", self.name);
            if std::thread::panicking() {
                let _ = writeln!(std::io::stderr(), "{message}");
            } else {
                panic!("{message}");
            }
        }
    }
}

fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

pub fn encoded_password(options: &PgConnectOptions) -> Option<String> {
    // SQLx exposes the password through URL serialization. Use a simple
    // authority so connection-specific host and user values need no encoding.
    options
        .clone()
        .host("localhost")
        .username("fixture")
        .to_url_lossy()
        .password()
        .map(str::to_owned)
}

/// Replaces the database name while preserving connection parameters.
pub fn with_database(base: &str, database: &str) -> String {
    let mut url = Url::parse(base).expect("parse the test database URL");
    replace_database(&mut url, database);
    url.into()
}

fn replace_database(url: &mut Url, database: &str) {
    url.path_segments_mut()
        .expect("test database URL supports a path")
        .clear()
        .push(database);
    if let Some(query) = url.query() {
        // Decode keys as SQLx does and preserve the original encoding for libpq.
        let query = query
            .split('&')
            .filter(|pair| !form_urlencoded::parse(pair.as_bytes()).any(|(key, _)| key == "dbname"))
            .collect::<Vec<_>>()
            .join("&");
        url.set_query((!query.is_empty()).then_some(query.as_str()));
    }
}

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

    pub async fn drop_db(self) {
        self.pool.close().await;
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
