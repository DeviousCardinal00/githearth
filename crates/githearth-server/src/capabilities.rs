use axum::{Json, extract::State, http::header::CACHE_CONTROL, response::IntoResponse};
use serde::Serialize;
use std::sync::atomic::Ordering;

use crate::{AppState, config::InstallationMode};

#[derive(Serialize)]
struct Capabilities {
    installation_mode: InstallationMode,
    revision_formats: &'static [RevisionFormat],
    transports: &'static [&'static str],
    workflow_scheduling: bool,
}

#[derive(Serialize)]
struct RevisionFormat {
    format: &'static str,
    algorithms: &'static [&'static str],
}

pub(crate) fn transports(mode: InstallationMode, ssh: bool) -> &'static [&'static str] {
    match mode {
        InstallationMode::Hybrid if ssh => &["git-smart-http", "git-ssh"],
        InstallationMode::Hybrid => &["git-smart-http"],
        InstallationMode::ScionOnly => &["scion-source-api-v1"],
    }
}

pub(crate) async fn discover(State(state): State<AppState>) -> impl IntoResponse {
    let installation_mode = state.config.installation_mode;
    let ssh = state.config.ssh_enabled && state.ssh_listeners.load(Ordering::Relaxed) > 0;
    let revision_formats: &[_] = match installation_mode {
        InstallationMode::Hybrid => &[RevisionFormat {
            format: "git",
            algorithms: &["sha1", "sha256"],
        }],
        InstallationMode::ScionOnly => &[RevisionFormat {
            format: "scion",
            algorithms: &["sha256"],
        }],
    };
    (
        [(CACHE_CONTROL, "no-store")],
        Json(Capabilities {
            installation_mode,
            revision_formats,
            transports: transports(installation_mode, ssh),
            workflow_scheduling: installation_mode.supports_workflow_scheduling(),
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::Config, router, ssh};
    use axum::{
        Router,
        body::{Body, to_bytes},
        http::{Request, StatusCode, header::CONTENT_TYPE},
    };
    use serde_json::{Value, json};
    use sqlx::postgres::PgPoolOptions;
    use std::{sync::Arc, time::Duration};
    use tokio::net::TcpListener;
    use tower::ServiceExt;

    async fn test_state(config: Config) -> AppState {
        let pool = PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(100))
            .connect_lazy(&config.database_url)
            .unwrap();
        AppState::new(pool, config).await.unwrap()
    }

    async fn capabilities(app: Router) -> Value {
        let response = app
            .oneshot(
                Request::get("/api/v1/capabilities")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[CONTENT_TYPE], "application/json");
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test]
    async fn legacy_config_exposes_anonymous_hybrid_discovery_without_ssh() {
        let installation = tempfile::tempdir_in("/tmp").unwrap();
        let mut config: Config = toml::from_str(
            r#"database_url = "postgres://githearth:secret@127.0.0.1:1/unused"
public_url = "https://operator.example"
ssh_enabled = false"#,
        )
        .unwrap();
        config.storage_root = installation.path().join("storage");
        let actual = capabilities(router(test_state(config).await)).await;
        assert_eq!(
            actual,
            json!({
                "installation_mode": "hybrid",
                "revision_formats": [{"format": "git", "algorithms": ["sha1", "sha256"]}],
                "transports": ["git-smart-http"],
                "workflow_scheduling": true
            })
        );
    }

    #[tokio::test]
    async fn discovery_tracks_an_enabled_ssh_listener_that_can_bind() {
        let installation = tempfile::tempdir_in("/tmp").unwrap();
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = Config {
            database_url: "postgres://127.0.0.1:1/unused".into(),
            storage_root: installation.path().join("storage"),
            ssh_enabled: true,
            ssh_bind: "127.0.0.1:0".parse().unwrap(),
            ssh_host_key_path: installation.path().join("ssh_host_key"),
            ..Config::default()
        };
        ssh::generate_host_key(&config.ssh_host_key_path).unwrap();
        let state = test_state(config).await;
        let app = router(state.clone());
        let authenticate: ssh::Authenticate = Arc::new(|_| Box::pin(async { Ok(None) }));

        let mut blocked_state = state.clone();
        blocked_state.config.ssh_bind = occupied.local_addr().unwrap();
        let (failed, bound) = ssh::spawn(blocked_state, authenticate.clone());
        assert!(
            bound.await.is_err(),
            "an occupied port must refuse the bind"
        );
        failed.await.unwrap();
        assert_eq!(
            capabilities(app.clone()).await["transports"],
            json!(["git-smart-http"])
        );

        // Let the kernel allocate and bind the successful listener in one step.
        let (running, bound) = ssh::spawn(state, authenticate);
        let address = bound.await.unwrap();
        assert_eq!(
            TcpListener::bind(address).await.unwrap_err().kind(),
            std::io::ErrorKind::AddrInUse
        );
        assert_eq!(
            capabilities(app.clone()).await["transports"],
            json!(["git-smart-http", "git-ssh"])
        );
        running.abort();
        assert!(running.await.unwrap_err().is_cancelled());
        assert_eq!(
            capabilities(app).await["transports"],
            json!(["git-smart-http"])
        );
    }
}
