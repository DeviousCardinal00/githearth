use sqlx::{ConnectOptions, postgres::PgConnectOptions, postgres::PgPoolOptions};
use std::str::FromStr;
use uuid::Uuid;

/// A login on the disposable test cluster, with no cluster-wide privileges
/// except `CREATEDB` when a test explicitly grants it.
pub struct RecoveryLogin {
    admin_url: String,
    role: String,
    password: String,
}

impl RecoveryLogin {
    pub fn create(admin_url: &str) -> Self {
        let login = Self {
            admin_url: admin_url.to_owned(),
            role: format!("gh_recovery_{}", Uuid::new_v4().simple()),
            password: Uuid::new_v4().simple().to_string(),
        };
        execute(
            admin_url,
            &format!(
                "CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB PASSWORD '{}'",
                login.role, login.password
            ),
        )
        .expect("create the disposable recovery login");
        login
    }

    pub fn url_for(&self, endpoint: &str) -> String {
        let (scheme, rest) = endpoint
            .split_once("://")
            .expect("PostgreSQL fixture connection URL");
        let location = rest.split_once('@').map_or(rest, |(_, location)| location);
        format!("{scheme}://{}:{}@{location}", self.role, self.password)
    }

    pub fn allow_database_creation(&self) {
        execute(
            &self.admin_url,
            &format!("ALTER ROLE {} CREATEDB", self.role),
        )
        .expect("allow the recovery login to create its own databases");
    }

    pub fn set_login_available(&self, available: bool) {
        let permission = if available { "LOGIN" } else { "NOLOGIN" };
        execute(
            &self.admin_url,
            &format!("ALTER ROLE {} {permission}", self.role),
        )
        .expect("change availability of the disposable recovery login");
    }

    pub fn assert_redacts_password(&self, diagnostic: &str) {
        assert!(
            !diagnostic.contains(&self.password),
            "diagnostic exposes the recovery login password"
        );
    }

    pub fn allow_export_reads(&self, source: &str) {
        execute(
            source,
            &format!(
                "GRANT SELECT ON ALL TABLES IN SCHEMA public TO {}",
                self.role
            ),
        )
        .expect("allow read-only access to the source fixture");
    }
}

impl Drop for RecoveryLogin {
    fn drop(&mut self) {
        if let Err(error) = execute(
            &self.admin_url,
            &format!("DROP ROLE IF EXISTS {}", self.role),
        ) {
            eprintln!(
                "could not drop disposable recovery role {}: {error}",
                self.role
            );
        }
    }
}

fn execute(url: &str, statement: &str) -> Result<(), sqlx::Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let options = PgConnectOptions::from_str(url)?.disable_statement_logging();
            let pool = PgPoolOptions::new()
                .max_connections(1)
                .connect_with(options)
                .await?;
            let result = sqlx::query(statement).execute(&pool).await;
            pool.close().await;
            result.map(|_| ())
        })
}
