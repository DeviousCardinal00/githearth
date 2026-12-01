use super::{Database, Installation, PASSWORD, insert_account, store_secret};
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use githearth_git::object_store::{ObjectKey, TenantId};
use githearth_server::{
    AppState, audit, backup,
    config::Config,
    connect, data_keys, export,
    git_admission::{self, CredentialRef, Want},
    outbox, pushes, router, secrets, ssh, ssh_keys,
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use std::{collections::HashMap, fs, path::PathBuf, process::Command};
use tower::ServiceExt;
use uuid::Uuid;

const TOKENS: &str = "/api/v1/user/tokens";
const ORGANIZATIONS: &str = "/api/v1/organizations";

async fn send(
    app: &Router,
    method: &str,
    path: &str,
    authorization: Option<String>,
    cookie: Option<&str>,
    body: Value,
) -> (StatusCode, String) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json");
    if path.ends_with("/edits") {
        request = request.header("idempotency-key", "identity-service-acceptance");
    }
    if let Some(authorization) = authorization {
        request = request.header("authorization", authorization);
    }
    if let Some(cookie) = cookie {
        request = request.header("cookie", format!("githearth_session={cookie}"));
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

async fn api(
    app: &Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Value,
    expected: StatusCode,
) -> Value {
    let (status, body) = send(
        app,
        method,
        path,
        token.map(|token| format!("Bearer {token}")),
        None,
        body,
    )
    .await;
    assert_eq!(status, expected, "{method} {path}: {body}");
    serde_json::from_str(&body).unwrap_or(Value::Null)
}

async fn login(app: &Router, username: &str, password: &str) -> String {
    api(
        app,
        "POST",
        "/api/v1/login",
        None,
        json!({"username": username, "password": password}),
        StatusCode::OK,
    )
    .await["token"]
        .as_str()
        .unwrap()
        .to_owned()
}

async fn admin(installation: &Installation, pool: &PgPool) -> (AppState, String, Uuid) {
    let id = githearth_server::bootstrap_admin(pool, "local-admin", PASSWORD.to_owned())
        .await
        .unwrap();
    let state = AppState::new(pool.clone(), installation.config.clone())
        .await
        .unwrap();
    let token = login(&router(state.clone()), "local-admin", PASSWORD).await;
    (state, token, id)
}

async fn org(app: &Router, token: &str, slug: &str) -> Uuid {
    id(&api(
        app,
        "POST",
        ORGANIZATIONS,
        Some(token),
        json!({"slug": slug, "name": slug}),
        StatusCode::CREATED,
    )
    .await)
}

async fn repo(app: &Router, token: &str, slug: &str, name: &str) -> Uuid {
    id(&api(
        app,
        "POST",
        &format!("{ORGANIZATIONS}/{slug}/repositories"),
        Some(token),
        json!({"name": name}),
        StatusCode::CREATED,
    )
    .await)
}

fn id(value: &Value) -> Uuid {
    value["id"].as_str().unwrap().parse().unwrap()
}

async fn token(app: &Router, session: &str, subject: Value, repository: Uuid) -> (Uuid, String) {
    let body = api(
        app,
        "POST",
        TOKENS,
        Some(session),
        json!({
            "name": "automation",
            "subject": subject,
            "resource_set": [{"type": "repository", "id": repository}],
            "scopes": ["repo:read", "repo:write"],
            "audience": ["api", "git"],
            "expires_in_seconds": 3600
        }),
        StatusCode::CREATED,
    )
    .await;
    (id(&body), body["token"].as_str().unwrap().to_owned())
}

fn command(program: &str, args: &[&str]) -> String {
    let output = Command::new(program).args(args).output().unwrap();
    assert!(
        output.status.success(),
        "{program} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn seed(state: &AppState, repository: Uuid, installation: &Installation) -> String {
    let work = installation
        .path
        .join(format!("source-{}", repository.simple()));
    fs::create_dir(&work).unwrap();
    let w = work.to_str().unwrap();
    command("git", &["-C", w, "init", "-b", "main"]);
    fs::write(work.join("README.md"), "original content\n").unwrap();
    command("git", &["-C", w, "add", "README.md"]);
    command(
        "git",
        &[
            "-C",
            w,
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-m",
            "initial",
        ],
    );
    let bare = state.storage.repository_path(repository);
    command(
        "git",
        &[
            "-c",
            "core.hooksPath=/dev/null",
            "--git-dir",
            bare.to_str().unwrap(),
            "fetch",
            w,
            "refs/heads/main:refs/heads/main",
        ],
    );
    command("git", &["-C", w, "rev-parse", "HEAD"])
}

fn client_key(installation: &Installation, name: &str) -> (PathBuf, String) {
    let path = installation.path.join(name);
    command(
        "ssh-keygen",
        &[
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-f",
            path.to_str().unwrap(),
        ],
    );
    let public = fs::read_to_string(path.with_extension("pub")).unwrap();
    (path, public)
}

async fn ssh_probe(state: &AppState, private_key: &std::path::Path, path: &str, allowed: bool) {
    let (server, port) = ssh::spawn(state.clone(), ssh_keys::authenticator(state.pool.clone()));
    let port = port.await.unwrap().port();
    let output = tokio::process::Command::new("git")
        .env("GIT_SSH_COMMAND", format!(
            "ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -i {}",
            private_key.display()
        ))
        .args(["ls-remote", &format!("ssh://git@127.0.0.1:{port}/{path}.git")])
        .output().await.unwrap();
    server.abort();
    let _ = server.await;
    assert_eq!(
        output.status.success(),
        allowed,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

async fn git_http(
    app: &Router,
    path: &str,
    username: &str,
    credential: &str,
    expected: StatusCode,
) {
    let auth = STANDARD.encode(format!("{username}:{credential}"));
    let (status, _) = send(
        app,
        "GET",
        &format!("/{path}.git/info/refs?service=git-upload-pack"),
        Some(format!("Basic {auth}")),
        None,
        Value::Null,
    )
    .await;
    assert_eq!(status, expected, "Git HTTP {path}");
}

async fn browser(app: &Router, path: &str, session: &str, expected: StatusCode) -> String {
    let (status, body) = send(app, "GET", path, None, Some(session), Value::Null).await;
    assert_eq!(status, expected, "browser {path}");
    body
}

async fn restored_state(installation: &Installation, label: &str) -> (Database, AppState) {
    let archive = installation.backup().await;
    restore_archive(installation, &archive, label).await
}

async fn restore_archive(
    installation: &Installation,
    archive: &std::path::Path,
    label: &str,
) -> (Database, AppState) {
    let db = Database::for_restore(label);
    let options = installation.restore_options(archive, &db, label);
    backup::run_restore(&options).await.unwrap();
    let mut config = Config::load(Some(&options.config_path)).unwrap();
    config.database_url = db.url.clone();
    config.ssh_bind = "127.0.0.1:0".parse().unwrap();
    config.hook_program = installation.config.hook_program.clone();
    let pool = connect(&config).await.unwrap();
    assert!(backup::require_restored_access_clear(&pool).await.is_err());
    backup::recover_restored_access(&pool).await.unwrap();
    backup::require_restored_access_clear(&pool).await.unwrap();
    (db, AppState::new(pool, config).await.unwrap())
}

fn edit(commit: &str) -> Value {
    json!({
        "base": commit,
        "target_ref": "refs/heads/main",
        "expected_target": commit,
        "message": "Automation edit",
        "edits": [{"op": "modify", "path": "README.md", "content": STANDARD.encode("updated\n")}]
    })
}

struct ServiceProbe<'a> {
    token: &'a str,
    key: &'a std::path::Path,
    commit: &'a str,
}

impl ServiceProbe<'_> {
    async fn denied(&self, state: &AppState) {
        let app = router(state.clone());
        let base = format!("{ORGANIZATIONS}/service-org/repositories/target");
        for (method, endpoint, body) in [
            ("GET", base.clone(), Value::Null),
            (
                "POST",
                format!("{base}/batch-read"),
                json!({"commit": self.commit, "paths":["README.md"]}),
            ),
            ("POST", format!("{base}/edits"), edit(self.commit)),
        ] {
            api(
                &app,
                method,
                &endpoint,
                Some(self.token),
                body,
                StatusCode::UNAUTHORIZED,
            )
            .await;
        }
        git_http(
            &app,
            "service-org/target",
            "automation",
            self.token,
            StatusCode::UNAUTHORIZED,
        )
        .await;
        ssh_probe(state, self.key, "service-org/target", false).await;
    }
}

#[tokio::test]
#[ignore = "requires Docker PostgreSQL, git and ssh-keygen"]
async fn portable_import_keeps_erased_codeowner_reserved_and_service_grant_usable() {
    let installation = Installation::new("portable-identity").await;
    let pool = installation.pool().await;
    let (state, admin, admin_id) = admin(&installation, &pool).await;
    let app = router(state.clone());
    let org_id = org(&app, &admin, "portable-org").await;
    let repository = repo(&app, &admin, "portable-org", "target").await;
    seed(&state, repository, &installation);
    let erased = insert_account(&pool, "erased-owner", "erased@example.com").await;
    let work = installation
        .path
        .join(format!("source-{}", repository.simple()));
    let git = |args: &[&str]| {
        let mut command_args = vec![
            "-C",
            work.to_str().unwrap(),
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=test@example.invalid",
        ];
        command_args.extend_from_slice(args);
        command("git", &command_args)
    };
    fs::write(work.join("CODEOWNERS"), "README.md @erased-owner\n").unwrap();
    git(&["add", "CODEOWNERS"]);
    git(&["commit", "-m", "Declare code owner"]);
    git(&["checkout", "-b", "feature"]);
    fs::write(work.join("README.md"), "proposed change\n").unwrap();
    git(&["commit", "-am", "Update owned file"]);
    let feature_head = git(&["rev-parse", "HEAD"]);
    let bare = state.storage.repository_path(repository);
    command(
        "git",
        &[
            "-c",
            "core.hooksPath=/dev/null",
            "--git-dir",
            bare.to_str().unwrap(),
            "fetch",
            work.to_str().unwrap(),
            "refs/heads/main:refs/heads/main",
            "refs/heads/feature:refs/heads/feature",
        ],
    );
    let base = format!("{ORGANIZATIONS}/portable-org/repositories/target");
    let pull = api(
        &app,
        "POST",
        &format!("{base}/pulls"),
        Some(&admin),
        json!({"title": "Owned change", "source_branch": "feature", "target_branch": "main"}),
        StatusCode::CREATED,
    )
    .await;
    let pull_path = format!("{base}/pulls/{}", pull["number"]);
    let reviewer_path = format!("{pull_path}/requested_reviewers");
    let pull_id: Uuid = sqlx::query_scalar("SELECT id FROM pull_requests WHERE repository_id = $1")
        .bind(repository)
        .fetch_one(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO pull_request_review_requests (pull_request_id, reviewer_id, requested_by)
         VALUES ($1, $2, $3)",
    )
    .bind(pull_id)
    .bind(erased)
    .bind(admin_id)
    .execute(&pool)
    .await
    .unwrap();
    let reviewers = api(
        &app,
        "GET",
        &reviewer_path,
        Some(&admin),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(reviewers[0]["username"], "erased-owner");
    api(
        &app,
        "DELETE",
        &format!("/api/v1/admin/accounts/{erased}"),
        Some(&admin),
        Value::Null,
        StatusCode::NO_CONTENT,
    )
    .await;

    assert_eq!(
        api(
            &app,
            "GET",
            &reviewer_path,
            Some(&admin),
            Value::Null,
            StatusCode::OK
        )
        .await,
        json!([])
    );
    let requests: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pull_request_review_requests WHERE reviewer_id = $1",
    )
    .bind(erased)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(requests, 0);

    let services = format!("{ORGANIZATIONS}/portable-org/service-accounts");
    let service = id(&api(
        &app,
        "POST",
        &services,
        Some(&admin),
        json!({"name": "automation"}),
        StatusCode::CREATED,
    )
    .await);
    let grant = id(&api(
        &app,
        "POST",
        &format!("{services}/{service}/grants"),
        Some(&admin),
        json!({"repository_id": repository, "role": "write"}),
        StatusCode::CREATED,
    )
    .await);
    let key_path = format!("{services}/{service}/ssh-keys");
    let (_, public) = client_key(&installation, "portable-service-key");
    let key = api(
        &app,
        "POST",
        &key_path,
        Some(&admin),
        json!({"name": "automation", "public_key": public}),
        StatusCode::CREATED,
    )
    .await;
    let subject = json!({"kind": "service_account", "id": service});
    let (_, old_token) = token(&app, &admin, subject.clone(), repository).await;
    api(
        &app,
        "GET",
        &base,
        Some(&old_token),
        Value::Null,
        StatusCode::OK,
    )
    .await;

    let required = org(&app, &admin, "portable-federated").await;
    repo(&app, &admin, "portable-federated", "target").await;
    sqlx::query(
        "INSERT INTO organization_identity_policies (organization_id, policy)
         VALUES ($1, 'required')",
    )
    .bind(required)
    .execute(&pool)
    .await
    .unwrap();

    let archive = installation.path.join("portable-export");
    let key_file = installation.path.join("reservation-key");
    let mut options = export::ExportOptions {
        archive: archive.clone(),
        reservation_key_file: None,
        database_url: installation.database.url.clone(),
        storage_root: installation.config.storage_root.clone(),
        installation_mode: installation.config.installation_mode,
    };
    let error = export::run_export(&options).await.err().unwrap();
    assert!(error.to_string().contains("--reservation-key-file"));
    assert!(!archive.exists());
    // An external spelling of the key path must not let it into the archive.
    let archive_alias = installation.path.join("archive-alias");
    std::os::unix::fs::symlink(&installation.path, &archive_alias).unwrap();
    options.reservation_key_file = Some(archive_alias.join("portable-export"));
    let error = export::run_export(&options).await.err().unwrap();
    assert_eq!(
        error.to_string(),
        "reservation key file must be outside the export directory"
    );
    assert!(!archive.exists());

    // A previous operator key must survive even when export reaches publication.
    fs::write(&key_file, "previous operator key").unwrap();
    options.reservation_key_file = Some(key_file.clone());
    let error = export::run_export(&options).await.err().unwrap();
    assert!(
        error
            .to_string()
            .contains("cannot write reservation key file"),
        "{error:#}"
    );
    assert_eq!(
        fs::read_to_string(&key_file).unwrap(),
        "previous operator key"
    );
    assert!(!archive.exists());
    fs::remove_file(&key_file).unwrap();
    export::run_export(&options).await.unwrap();
    let reservation_key = fs::read_to_string(&key_file).unwrap();
    let metadata = fs::read_to_string(archive.join("metadata.jsonl")).unwrap();
    assert!(!metadata.contains(&reservation_key));
    assert!(
        !fs::read_to_string(archive.join("manifest.json"))
            .unwrap()
            .contains(&reservation_key)
    );
    let destination = Database::for_restore("portable-identity");
    let config = Config {
        database_url: destination.url.clone(),
        storage_root: installation.path.join("imported-storage"),
        data_key_directory: installation.path.join("imported-data-keys"),
        ..installation.config.clone()
    };
    let mut options = export::ImportOptions {
        archive,
        reservation_key_file: None,
        database_url: config.database_url.clone(),
        storage_root: config.storage_root.clone(),
    };
    let wrong_key = installation.path.join("wrong-key");
    fs::write(&wrong_key, "00".repeat(32)).unwrap();
    let malformed_key = installation.path.join("malformed-key");
    fs::write(&malformed_key, "1234").unwrap();
    for (path, expected) in [
        (None, "--reservation-key-file"),
        (
            Some(installation.path.join("missing-key")),
            "cannot read reservation key file",
        ),
        (Some(malformed_key), "invalid reservation key file"),
        (Some(wrong_key), "does not match the export"),
    ] {
        options.reservation_key_file = path;
        let error = export::run_import(&options).await.err().unwrap();
        assert!(error.to_string().contains(expected), "{error}");
        assert!(!destination.exists().await);
        assert!(!config.storage_root.exists());
    }
    options.reservation_key_file = Some(key_file);
    export::run_import(&options).await.unwrap();
    let imported_pool = connect(&config).await.unwrap();
    let imported = router(AppState::new(imported_pool.clone(), config).await.unwrap());
    let reset = githearth_server::reset_admin(&imported_pool, "local-admin")
        .await
        .unwrap();
    api(
        &imported,
        "POST",
        "/api/v1/password-reset/redeem",
        None,
        json!({"username": "local-admin", "code": reset.code, "new_password": PASSWORD}),
        StatusCode::NO_CONTENT,
    )
    .await;
    let admin = login(&imported, "local-admin", PASSWORD).await;
    let (suspended, policy): (bool, String) = sqlx::query_as(
        "SELECT o.suspended, p.policy FROM organizations o
         JOIN organization_identity_policies p ON p.organization_id = o.id WHERE o.id = $1",
    )
    .bind(required)
    .fetch_one(&imported_pool)
    .await
    .unwrap();
    assert!(suspended);
    assert_eq!(policy, "required");
    api(
        &imported,
        "GET",
        &format!("{ORGANIZATIONS}/{required}"),
        Some(&admin),
        Value::Null,
        StatusCode::SERVICE_UNAVAILABLE,
    )
    .await;
    git_http(
        &imported,
        "portable-federated/target",
        "local-admin",
        PASSWORD,
        StatusCode::SERVICE_UNAVAILABLE,
    )
    .await;

    api(
        &imported,
        "POST",
        "/api/v1/admin/accounts",
        Some(&admin),
        json!({"username": "erased-owner", "password": PASSWORD}),
        StatusCode::CONFLICT,
    )
    .await;
    let reviewer = insert_account(&imported_pool, "new-reviewer", "reviewer@example.com").await;
    sqlx::query(
        "INSERT INTO memberships (organization_id, account_id, role) VALUES ($1, $2, 'member')",
    )
    .bind(org_id)
    .bind(reviewer)
    .execute(&imported_pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO grants (id, role, subject_kind, subject_id, scope_kind, scope_id, granted_by)
         VALUES (gen_random_uuid(), 'write', 'account', $1, 'organization', $2, $3)",
    )
    .bind(reviewer)
    .bind(org_id)
    .bind(admin_id)
    .execute(&imported_pool)
    .await
    .unwrap();
    api(
        &imported,
        "POST",
        &format!("{base}/protection"),
        Some(&admin),
        json!({"pattern": "main", "require_code_owner_review": true}),
        StatusCode::CREATED,
    )
    .await;
    let reviewer = login(&imported, "new-reviewer", PASSWORD).await;
    api(
        &imported,
        "POST",
        &format!("{pull_path}/reviews"),
        Some(&reviewer),
        json!({"verdict": "approved", "commit_id": feature_head}),
        StatusCode::CREATED,
    )
    .await;
    let detail = api(
        &imported,
        "GET",
        &pull_path,
        Some(&admin),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(detail["code_owner_review_satisfied"], false);
    assert_eq!(detail["required_code_owners"][0]["name"], "@erased-owner");
    api(
        &imported,
        "POST",
        &format!("{pull_path}/merge"),
        Some(&admin),
        json!({"method": "merge", "expected_head_oid": feature_head}),
        StatusCode::FORBIDDEN,
    )
    .await;

    let imported_grant = sqlx::query_as::<_, (Uuid, Uuid, String)>(
        "SELECT subject_id, repository_id, role FROM grants
         WHERE id = $1 AND subject_kind = 'service_account' AND revoked_at IS NULL",
    )
    .bind(grant)
    .fetch_one(&imported_pool)
    .await
    .unwrap();
    assert_eq!(imported_grant, (service, repository, "write".to_owned()));
    api(
        &imported,
        "GET",
        &base,
        Some(&old_token),
        Value::Null,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    let mut conn = imported_pool.acquire().await.unwrap();
    assert!(
        ssh_keys::authenticate(&mut conn, key["fingerprint"].as_str().unwrap())
            .await
            .unwrap()
            .is_none()
    );
    drop(conn);
    let (_, new_token) = token(&imported, &admin, subject, repository).await;
    api(
        &imported,
        "GET",
        &base,
        Some(&new_token),
        Value::Null,
        StatusCode::OK,
    )
    .await;
}

#[tokio::test]
#[ignore = "requires Docker PostgreSQL, git, ssh and backup programs"]
async fn service_lifecycle_denies_all_protocols_after_restart_and_restore() {
    let mut installation = Installation::new("identity-service").await;
    installation.config.ssh_bind = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    installation.config.hook_program = PathBuf::from(env!("CARGO_BIN_EXE_githearth-server"));
    let pool = installation.pool().await;
    let (state, admin, _) = admin(&installation, &pool).await;
    let app = router(state.clone());
    let org_id = org(&app, &admin, "service-org").await;
    let repository = repo(&app, &admin, "service-org", "target").await;
    let commit = seed(&state, repository, &installation);
    let services = format!("{ORGANIZATIONS}/service-org/service-accounts");
    let service = id(&api(
        &app,
        "POST",
        &services,
        Some(&admin),
        json!({"name": "automation"}),
        StatusCode::CREATED,
    )
    .await);
    let service_path = format!("{services}/{service}");
    let (key, public) = client_key(&installation, "service-key");
    let key_record = api(
        &app,
        "POST",
        &format!("{service_path}/ssh-keys"),
        Some(&admin),
        json!({"name":"service-key", "public_key": public}),
        StatusCode::CREATED,
    )
    .await;
    let mut conn = pool.acquire().await.unwrap();
    let ssh_identity =
        ssh_keys::authenticate(&mut conn, key_record["fingerprint"].as_str().unwrap())
            .await
            .unwrap()
            .unwrap();
    drop(conn);
    let (token_id, original) = token(
        &app,
        &admin,
        json!({"kind":"service_account", "id": service}),
        repository,
    )
    .await;
    let base = format!("{ORGANIZATIONS}/service-org/repositories/target");
    api(
        &app,
        "GET",
        &base,
        Some(&original),
        Value::Null,
        StatusCode::NOT_FOUND,
    )
    .await;
    api(
        &app,
        "POST",
        &format!("{service_path}/grants"),
        Some(&admin),
        json!({"repository_id": repository, "role": "write"}),
        StatusCode::CREATED,
    )
    .await;
    api(
        &app,
        "GET",
        &base,
        Some(&original),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        "authorization",
        format!(
            "Basic {}",
            STANDARD.encode(format!("automation:{original}"))
        )
        .parse()
        .unwrap(),
    );
    let admitted = git_admission::admit(&state, &headers, "service-org", "target", Want::Fetch)
        .await
        .unwrap();
    let rotated = api(
        &app,
        "POST",
        &format!("{TOKENS}/{token_id}/rotate"),
        Some(&admin),
        Value::Null,
        StatusCode::CREATED,
    )
    .await;
    api(
        &app,
        "GET",
        &base,
        Some(&original),
        Value::Null,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    assert_eq!(
        git_admission::reload(&state, &admitted)
            .await
            .unwrap_err()
            .0,
        StatusCode::UNAUTHORIZED
    );
    let active = rotated["token"].as_str().unwrap();
    api(
        &app,
        "GET",
        &base,
        Some(active),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    api(
        &app,
        "POST",
        &format!("{base}/batch-read"),
        Some(active),
        json!({"commit": commit, "paths": ["README.md"]}),
        StatusCode::OK,
    )
    .await;
    git_http(
        &app,
        "service-org/target",
        "automation",
        active,
        StatusCode::OK,
    )
    .await;
    ssh_probe(&state, &key, "service-org/target", true).await;
    let bare = state.storage.repository_path(repository);
    let work = installation
        .path
        .join(format!("source-{}", repository.simple()));
    let (listener, port) = ssh::spawn(state.clone(), ssh_keys::authenticator(pool.clone()));
    let remote = format!(
        "ssh://git@127.0.0.1:{}/service-org/target.git",
        port.await.unwrap().port()
    );
    let push = || {
        let mut git = tokio::process::Command::new("git");
        git.current_dir(&work)
            .env("GIT_SSH_COMMAND", format!(
                "ssh -F /dev/null -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -i {}",
                key.display()
            ))
            .args(["push", &remote, "HEAD:refs/heads/via-ssh"]);
        git
    };
    sqlx::raw_sql(
        "CREATE FUNCTION reject_admission() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'fixture refuses the audit write'; END $$;
         CREATE TRIGGER reject_admission BEFORE INSERT ON audit_events
         FOR EACH ROW WHEN (NEW.kind = 'repository.push_admitted')
         EXECUTE FUNCTION reject_admission();",
    )
    .execute(&pool)
    .await
    .unwrap();
    let refused = push().output().await.unwrap();
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("cannot audit push admission"));
    assert!(
        !Command::new("git")
            .arg("--git-dir")
            .arg(&bare)
            .args(["show-ref", "--verify", "--quiet", "refs/heads/via-ssh"])
            .status()
            .unwrap()
            .success()
    );
    sqlx::query("DROP TRIGGER reject_admission ON audit_events")
        .execute(&pool)
        .await
        .unwrap();
    let pushed = push().output().await.unwrap();
    assert!(
        pushed.status.success(),
        "{}",
        String::from_utf8_lossy(&pushed.stderr)
    );
    listener.abort();
    let _ = listener.await;
    let repo_lock = state.storage.lock_repository(repository).await.unwrap();
    let journal = githearth_git::journal::Journal::open(&bare).unwrap();
    let prepared = journal
        .records_after(0)
        .find(|record| {
            record
                .updates
                .iter()
                .any(|update| update.reference == "refs/heads/via-ssh")
        })
        .unwrap();
    assert_eq!(prepared.actor, Some(service));
    assert_eq!(
        prepared.principal,
        Some(githearth_git::journal::Principal::ServiceAccount)
    );
    pushes::replay(&state, repository).await.unwrap();
    let push_events: Vec<(String, Uuid, String, Option<Uuid>)> = sqlx::query_as(
        "SELECT a.kind, a.actor_id, a.actor_kind, a.actor_account_id
         FROM audit_events a JOIN outbox_events e ON e.id = a.id
         WHERE e.payload->>'operation_id' = $1 ORDER BY a.seq",
    )
    .bind(prepared.operation.to_string())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        push_events,
        [
            (
                "repository.push_admitted".to_owned(),
                service,
                "service_account".to_owned(),
                None
            ),
            (
                "repository.pushed".to_owned(),
                service,
                "service_account".to_owned(),
                None
            ),
        ]
    );
    drop(repo_lock);

    api(
        &app,
        "POST",
        &format!("{base}/edits"),
        Some(active),
        edit(&commit),
        StatusCode::CREATED,
    )
    .await;
    let before_revocation = installation.backup().await;
    api(
        &app,
        "DELETE",
        &service_path,
        Some(&admin),
        Value::Null,
        StatusCode::NO_CONTENT,
    )
    .await;

    assert_eq!(
        git_admission::admit_identity(
            &state,
            &ssh_identity,
            CredentialRef::SshKey(ssh_identity.key_id),
            "service-org",
            "target",
            Want::Fetch,
        )
        .await
        .unwrap_err()
        .0,
        StatusCode::UNAUTHORIZED,
    );

    let probe = ServiceProbe {
        token: active,
        key: &key,
        commit: &commit,
    };
    probe.denied(&state).await;
    drop(app);
    drop(state);
    let restarted = AppState::new(pool.clone(), installation.config.clone())
        .await
        .unwrap();
    probe.denied(&restarted).await;
    let (_db, restored) = restore_archive(&installation, &before_revocation, "service").await;
    probe.denied(&restored).await;
    api(
        &router(restored.clone()),
        "GET",
        &base,
        Some(&admin),
        Value::Null,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    let audit_events: Vec<String> = sqlx::query_scalar(
        "SELECT e.kind FROM audit_events e JOIN service_accounts s ON s.id = e.actor_id
         WHERE s.id = $1 AND e.actor_kind = 'service_account' AND e.actor_account_id IS NULL
         ORDER BY e.seq",
    )
    .bind(service)
    .fetch_all(&restarted.pool)
    .await
    .unwrap();
    for kind in [
        "service_account.created",
        "token.rotated",
        "service_account.deleted",
    ] {
        assert!(
            audit_events.iter().any(|event| event == kind),
            "missing {kind}"
        );
    }
    let mut conn = restarted.pool.acquire().await.unwrap();
    assert!(audit::verify(&mut conn, Some(org_id)).await.unwrap().ok);
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn account_erasure_clears_member_add_receipts_and_event_copies() {
    let installation = Installation::new("identity-member").await;
    let pool = installation.pool().await;
    let (state, admin, admin_id) = admin(&installation, &pool).await;
    let app = router(state.clone());
    let erased = insert_account(&pool, "erased-member", "erased@example.com").await;
    let retained = insert_account(&pool, "retained-member", "retained@example.com").await;
    let org_id = org(&app, &admin, "member-erasure").await;
    outbox::register(
        &pool,
        &outbox::Consumer::new("member-erasure-test", "test.member")
            .with_kinds(&["organization.member_added"]),
    )
    .await
    .unwrap();

    let add = |key: &'static str, username: &'static str| {
        let request = Request::post(format!("{ORGANIZATIONS}/member-erasure/members"))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {admin}"))
            .header("idempotency-key", key)
            .body(Body::from(
                json!({"username": username, "role": "member"}).to_string(),
            ))
            .unwrap();
        app.clone().oneshot(request)
    };
    for (key, username) in [("erased", "erased-member"), ("retained", "retained-member")] {
        let response = add(key, username).await.unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        assert!(
            String::from_utf8_lossy(&response.into_body().collect().await.unwrap().to_bytes())
                .contains(username)
        );
    }
    assert_eq!(outbox::fan_out_batch(&state, 10).await.unwrap(), 2);

    api(
        &app,
        "DELETE",
        &format!("/api/v1/admin/accounts/{erased}"),
        Some(&admin),
        Value::Null,
        StatusCode::NO_CONTENT,
    )
    .await;
    let receipt_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM operations WHERE actor_id = $1 AND key = 'erased')",
    )
    .bind(admin_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!receipt_exists);
    let response = add("erased", "erased-member").await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        add("retained", "retained-member").await.unwrap().status(),
        StatusCode::CREATED
    );

    for (account, username) in [(erased, None), (retained, Some("retained-member"))] {
        let (event, job): (Value, Value) = sqlx::query_as(
            "SELECT e.payload, j.payload FROM audit_events a JOIN outbox_events e ON e.id = a.id
             JOIN jobs j ON j.payload->>'event_id' = e.id::text
             WHERE a.organization_id = $1 AND a.kind = 'organization.member_added'
               AND e.payload->>'account_id' = $2",
        )
        .bind(org_id)
        .bind(account.to_string())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(event["account_id"], json!(account));
        assert_eq!(event.get("username").and_then(Value::as_str), username);
        assert_eq!(job["event"], event);
    }
    let mut conn = pool.acquire().await.unwrap();
    assert!(audit::verify(&mut conn, Some(org_id)).await.unwrap().ok);
}

#[tokio::test]
#[ignore = "requires Docker PostgreSQL and backup programs"]
async fn restored_access_recovery_retains_request_addresses_for_erasure() {
    let installation = Installation::new("restore-addresses").await;
    let pool = installation.pool().await;
    let (state, admin, admin_id) = admin(&installation, &pool).await;
    let app = router(state);
    let account = insert_account(&pool, "restored-owner", "current@example.com").await;
    sqlx::query(
        "INSERT INTO email_verifications (id, account_id, email, requested_by, expires_at, used_at)
         VALUES (gen_random_uuid(), $1, 'superseded@example.com', $2, now(), now())",
    )
    .bind(account)
    .bind(admin_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO email_changes (id, account_id, previous_email, new_email, requested_by, expires_at)
         VALUES (gen_random_uuid(), $1, 'previous@example.com', 'pending@example.com', $2, now())",
    )
    .bind(account)
    .bind(admin_id)
    .execute(&pool)
    .await
    .unwrap();
    org(&app, &admin, "restored-addresses").await;
    let offer = api(
        &app,
        "POST",
        &format!("{ORGANIZATIONS}/restored-addresses/invitations"),
        Some(&admin),
        json!({"email": "pending@example.com", "role": "member"}),
        StatusCode::CREATED,
    )
    .await;

    let archive = installation.backup().await;
    let db = Database::for_restore("addresses");
    let options = installation.restore_options(&archive, &db, "addresses");
    backup::run_restore(&options).await.unwrap();
    let config = Config::load(Some(&options.config_path)).unwrap();
    let pool = connect(&config).await.unwrap();

    let command = "recover-restored-access";
    let output = installation.command(&config, &[command]).await;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--confirm-access-reviewed"));
    assert!(backup::require_restored_access_clear(&pool).await.is_err());

    // Force a late failure after the isolation marker and email requests were
    // deleted. Recovery must roll back both and preserve the pending offer.
    sqlx::raw_sql(
        "CREATE FUNCTION fail_recovery() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'private fixture error'; END $$;
         CREATE TRIGGER fail_recovery BEFORE UPDATE ON invitations FOR EACH ROW
         EXECUTE FUNCTION fail_recovery();",
    )
    .execute(&pool)
    .await
    .unwrap();
    let args = [command, "--confirm-access-reviewed"];
    let output = installation.command(&config, &args).await;
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(
        error.contains("restored access recovery failed; inspect the database"),
        "{error}"
    );
    assert!(!error.contains("private fixture error"));
    assert!(backup::require_restored_access_clear(&pool).await.is_err());
    let (requests, retained, offer_is_live): (i64, i64, bool) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM email_changes WHERE account_id = $1),
                (SELECT count(*) FROM restored_email_history WHERE account_id = $1),
                EXISTS (SELECT 1 FROM invitations WHERE id = $2 AND expires_at > now())",
    )
    .bind(account)
    .bind(id(&offer))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((requests, retained, offer_is_live), (1, 0, true));
    sqlx::query("DROP TRIGGER fail_recovery ON invitations")
        .execute(&pool)
        .await
        .unwrap();

    let output = installation.command(&config, &args).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("restored credentials invalidated"));
    backup::require_restored_access_clear(&pool).await.unwrap();
    let output = installation.command(&config, &args).await;
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("no restored access recovery is pending")
    );

    let app = router(AppState::new(pool.clone(), config).await.unwrap());
    let (requests_gone, addresses): (bool, Vec<String>) = sqlx::query_as(
        "SELECT NOT EXISTS (SELECT 1 FROM email_verifications)
             AND NOT EXISTS (SELECT 1 FROM email_changes),
         ARRAY(SELECT email FROM restored_email_history WHERE account_id = $1 ORDER BY email)",
    )
    .bind(account)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(requests_gone);
    assert_eq!(
        addresses,
        [
            "pending@example.com",
            "previous@example.com",
            "superseded@example.com"
        ]
    );
    let reset = githearth_server::reset_admin(&pool, "local-admin")
        .await
        .unwrap();
    api(
        &app,
        "POST",
        "/api/v1/password-reset/redeem",
        None,
        json!({"username": "local-admin", "code": reset.code, "new_password": PASSWORD}),
        StatusCode::NO_CONTENT,
    )
    .await;
    let admin = login(&app, "local-admin", PASSWORD).await;
    api(
        &app,
        "DELETE",
        &format!("/api/v1/admin/accounts/{account}"),
        Some(&admin),
        Value::Null,
        StatusCode::NO_CONTENT,
    )
    .await;
    let scrubbed: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT 1 FROM restored_email_history WHERE account_id = $1)
             AND NOT EXISTS (SELECT 1 FROM invitations WHERE id = $2)",
    )
    .bind(account)
    .bind(id(&offer))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(scrubbed);
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn account_erasure_removes_invitations_issued_before_verification() {
    let installation = Installation::new("identity-unverified").await;
    let pool = installation.pool().await;
    let (state, admin, _) = admin(&installation, &pool).await;
    let app = router(state);
    org(&app, &admin, "unverified-erasure").await;
    let invitations = format!("{ORGANIZATIONS}/unverified-erasure/invitations");
    let address = "unverified@example.com";
    let former_holder = insert_account(&pool, "former-holder", address).await;
    sqlx::query("UPDATE accounts SET email_verified_at = now() WHERE id = $1")
        .bind(former_holder)
        .execute(&pool)
        .await
        .unwrap();
    let invite = async || {
        api(
            &app,
            "POST",
            &invitations,
            Some(&admin),
            json!({"email": address, "role": "member"}),
            StatusCode::CREATED,
        )
        .await
    };
    let bound = invite().await;
    sqlx::query("UPDATE accounts SET email = 'holder@example.com' WHERE id = $1")
        .bind(former_holder)
        .execute(&pool)
        .await
        .unwrap();

    let account = insert_account(&pool, "unverified", "initial@example.com").await;
    let account_path = format!("/api/v1/admin/accounts/{account}");
    api(
        &app,
        "POST",
        &format!("{account_path}/email-verification"),
        Some(&admin),
        json!({"email": address}),
        StatusCode::ACCEPTED,
    )
    .await;
    let unbound = invite().await;
    let recipient: Option<Uuid> = sqlx::query_scalar(
        "SELECT recipient_account_id FROM invitations WHERE id = $1 AND expires_at > now()",
    )
    .bind(id(&unbound))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(recipient, None);
    api(
        &app,
        "DELETE",
        &account_path,
        Some(&admin),
        Value::Null,
        StatusCode::NO_CONTENT,
    )
    .await;
    let listed = api(
        &app,
        "GET",
        &invitations,
        Some(&admin),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    let remaining = listed.as_array().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0]["id"], bound["id"]);
    assert_eq!(remaining[0]["email"], address);
    let recipient: Option<Uuid> =
        sqlx::query_scalar("SELECT recipient_account_id FROM invitations WHERE id = $1")
            .bind(id(&bound))
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(recipient, Some(former_holder));
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn account_erasure_preserves_unbound_invitations_for_current_address_holders() {
    let installation = Installation::new("identity-current-holders").await;
    let pool = installation.pool().await;
    let (state, admin, _) = admin(&installation, &pool).await;
    let app = router(state);
    org(&app, &admin, "current-holders").await;
    let invitations = format!("{ORGANIZATIONS}/current-holders/invitations");
    let request_address = async |account: Uuid, email: &str| {
        api(
            &app,
            "POST",
            &format!("/api/v1/admin/accounts/{account}/email-verification"),
            Some(&admin),
            json!({"email": email}),
            StatusCode::ACCEPTED,
        )
        .await;
    };

    for status in ["verified", "unverified"] {
        let address = format!("{status}@example.com");
        let alice = insert_account(&pool, &format!("alice-{status}"), "alice@example.com").await;
        request_address(alice, &address).await;
        request_address(alice, "corrected@example.com").await;
        let username = format!("bob-{status}");
        let bob = insert_account(&pool, &username, "bob@example.com").await;
        request_address(bob, &address).await;
        let offer = api(
            &app,
            "POST",
            &invitations,
            Some(&admin),
            json!({"email": address, "role": "member"}),
            StatusCode::CREATED,
        )
        .await;
        let recipient: Option<Uuid> =
            sqlx::query_scalar("SELECT recipient_account_id FROM invitations WHERE id = $1")
                .bind(id(&offer))
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(recipient, None);

        let token = format!("{:064x}", bob.as_u128());
        sqlx::query(
            "UPDATE email_verifications SET token_hash = sha256(convert_to($2, 'UTF8'))
             WHERE account_id = $1 AND used_at IS NULL",
        )
        .bind(bob)
        .bind(&token)
        .execute(&pool)
        .await
        .unwrap();
        let verify = async || {
            api(
                &app,
                "POST",
                "/api/v1/email-verification/redeem",
                None,
                json!({"token": token}),
                StatusCode::NO_CONTENT,
            )
            .await;
        };
        if status == "verified" {
            verify().await;
        }
        api(
            &app,
            "DELETE",
            &format!("/api/v1/admin/accounts/{alice}"),
            Some(&admin),
            Value::Null,
            StatusCode::NO_CONTENT,
        )
        .await;
        if status == "unverified" {
            verify().await;
        }
        let bob_session = login(&app, &username, PASSWORD).await;
        api(
            &app,
            "POST",
            &format!("/api/v1/invitations/{}", offer["token"].as_str().unwrap()),
            Some(&bob_session),
            Value::Null,
            StatusCode::OK,
        )
        .await;
    }
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn account_erasure_covers_address_bearing_tables() {
    let installation = Installation::new("identity-address-schema").await;
    let pool = installation.pool().await;
    // Review this inventory against the erasure query whenever the migrated
    // schema adds a column that can store an email address.
    let columns: Vec<String> = sqlx::query_scalar(
        "SELECT table_name || '.' || column_name AS address_column
         FROM information_schema.columns
         WHERE table_schema = current_schema()
           AND column_name ~* '(email|e_mail|mailbox|address|recipient)'
           AND data_type IN ('text', 'character varying', 'character', 'USER-DEFINED',
                             'ARRAY', 'json', 'jsonb', 'bytea')
         ORDER BY address_column",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        columns,
        [
            "accounts.email",
            // Empty table used to test the account email format constraint.
            "accounts_email_format_check.email",
            "email_changes.new_email",
            "email_changes.previous_email",
            "email_verifications.email",
            "external_identities.email",
            "invitations.email",
            "password_reset_tokens.email",
            "restored_email_history.email",
            // Synthetic .invalid Git author identity from the publication
            // principal, retained with authored history for deterministic replay.
            "scion_changesets.publication_email",
            "verified_email_history.email",
        ],
        "review the erasure address sources and cleanup for schema changes"
    );
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL"]
async fn account_erasure_scrubs_superseded_unverified_invitation_addresses() {
    let installation = Installation::new("identity-superseded").await;
    let pool = installation.pool().await;
    let (state, admin, _) = admin(&installation, &pool).await;
    let app = router(state.clone());
    let org_id = org(&app, &admin, "superseded-erasure").await;
    let invitations = format!("{ORGANIZATIONS}/superseded-erasure/invitations");
    outbox::register(
        &pool,
        &outbox::Consumer::new("superseded-erasure-test", "test.invitation")
            .with_kinds(&["organization.invitation_created"]),
    )
    .await
    .unwrap();

    let address = "superseded@example.com";
    let holder = insert_account(&pool, "earlier-holder", address).await;
    sqlx::query("UPDATE accounts SET email_verified_at = now() WHERE id = $1")
        .bind(holder)
        .execute(&pool)
        .await
        .unwrap();
    let invite = async || {
        id(&api(
            &app,
            "POST",
            &invitations,
            Some(&admin),
            json!({"email": address, "role": "member"}),
            StatusCode::CREATED,
        )
        .await)
    };
    let bound = invite().await;
    sqlx::query("UPDATE accounts SET email = 'moved@example.com' WHERE id = $1")
        .bind(holder)
        .execute(&pool)
        .await
        .unwrap();

    let account = insert_account(&pool, "superseded", "initial@example.com").await;
    let account_path = format!("/api/v1/admin/accounts/{account}");
    let request_address = async |email: &str| {
        api(
            &app,
            "POST",
            &format!("{account_path}/email-verification"),
            Some(&admin),
            json!({"email": email}),
            StatusCode::ACCEPTED,
        )
        .await;
    };
    request_address(address).await;
    let unbound = invite().await;
    let orphan = invite().await;
    request_address("current@example.com").await;

    // Recreate legacy email payloads in both queues, including one whose
    // invitation row is gone. That copy must be found by address alone.
    assert_eq!(outbox::fan_out_batch(&state, 10).await.unwrap(), 3);
    let events: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE outbox_events SET payload = payload || jsonb_build_object('email', $2::text)
         WHERE organization_id = $1 AND kind = 'organization.invitation_created' RETURNING id",
    )
    .bind(org_id)
    .bind(address)
    .fetch_all(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE jobs SET payload = jsonb_set(payload, '{event,email}', to_jsonb($2::text))
         WHERE (payload->>'event_id')::uuid = ANY($1)",
    )
    .bind(&events)
    .bind(address)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("DELETE FROM invitations WHERE id = $1")
        .bind(orphan)
        .execute(&pool)
        .await
        .unwrap();

    api(
        &app,
        "DELETE",
        &account_path,
        Some(&admin),
        Value::Null,
        StatusCode::NO_CONTENT,
    )
    .await;
    let listed = api(
        &app,
        "GET",
        &invitations,
        Some(&admin),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    let remaining = listed.as_array().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(id(&remaining[0]), bound);
    assert_eq!(remaining[0]["email"], address);

    let copies: Vec<(Uuid, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT (e.payload->>'invitation_id')::uuid, e.payload->>'email', j.payload#>>'{event,email}'
         FROM outbox_events e JOIN jobs j ON j.payload->>'event_id' = e.id::text
         WHERE e.id = ANY($1)",
    )
    .bind(&events)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(copies.len(), 3);
    for (invitation, event_email, job_email) in copies {
        assert!([bound, unbound, orphan].contains(&invitation));
        let expected = (invitation == bound).then_some(address);
        assert_eq!(event_email.as_deref(), expected);
        assert_eq!(job_email.as_deref(), expected);
    }
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn account_erasure_permanently_blocks_workflow_retries() {
    use githearth_server::workflows::{self as ci, Dispatch, Event, ExecutionOutcome};
    use std::time::Duration;

    let installation = Installation::new("workflow-erasure").await;
    let pool = installation.pool().await;
    let (state, admin, admin_id) = admin(&installation, &pool).await;
    let app = router(state);
    let account = insert_account(&pool, "workflow-author", "workflow-author@example.com").await;
    let org = org(&app, &admin, "workflow-erasure").await;
    let repository = repo(&app, &admin, "workflow-erasure", "target").await;
    let (_, credential) = ci::enroll(&pool, org, admin_id, Duration::from_secs(60))
        .await
        .unwrap();
    let workflow = ci::parse(include_str!("../fixtures/workflows/manual.yaml"), &[]).unwrap();
    let dispatch = |id| Dispatch {
        id,
        repository_id: repository,
        triggered_by: account,
        event: Event::WorkflowDispatch,
        commit: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        branch: "main",
        pull_request_id: None,
        delay: Duration::ZERO,
    };
    let failed = Uuid::new_v4();
    assert!(
        ci::dispatch(&pool, dispatch(failed), &workflow)
            .await
            .unwrap()
    );
    let claim = ci::claim(&pool, &credential).await.unwrap().unwrap();
    assert!(
        ci::finish(&pool, &credential, &claim, ExecutionOutcome::Failed)
            .await
            .unwrap()
    );
    let cancelled = Uuid::new_v4();
    assert!(
        ci::dispatch(&pool, dispatch(cancelled), &workflow)
            .await
            .unwrap()
    );
    let active = ci::claim(&pool, &credential).await.unwrap().unwrap();

    api(
        &app,
        "DELETE",
        &format!("/api/v1/admin/accounts/{account}"),
        Some(&admin),
        Value::Null,
        StatusCode::NO_CONTENT,
    )
    .await;
    let delayed = Uuid::new_v4();
    let delayed_dispatch = Dispatch {
        event: Event::Schedule,
        delay: Duration::from_secs(1),
        ..dispatch(delayed)
    };
    let schedule = ci::parse(
        &include_str!("../fixtures/workflows/manual.yaml").replace("workflow_dispatch", "schedule"),
        &[],
    )
    .unwrap();
    assert!(matches!(
        ci::dispatch(&pool, delayed_dispatch, &schedule).await,
        Err(ci::Error::Refused(error)) if error.reason == "account_unavailable"
    ));
    assert!(!ci::renew(&pool, &credential, &active).await.unwrap());
    assert!(
        !ci::finish(&pool, &credential, &active, ExecutionOutcome::Succeeded)
            .await
            .unwrap()
    );
    for (run, expected) in [(failed, "failed"), (cancelled, "cancelled")] {
        assert!(
            !ci::retry_failed(&pool, org, run, &claim.name)
                .await
                .unwrap()
        );
        let (status, job, lease_cleared): (String, String, bool) = sqlx::query_as(
            "SELECT r.status, j.state, j.lease_holder IS NULL AND j.lease_expires_at IS NULL
             FROM ci_runs r
             JOIN ci_workflow_jobs w ON w.run_id = r.id JOIN jobs j ON j.id = w.job_id
             WHERE r.id = $1",
        )
        .bind(run)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(status, expected);
        assert_eq!(job, "dead");
        assert!(lease_cleared);
    }
    assert!(ci::claim(&pool, &credential).await.unwrap().is_none());
}

async fn wait_for_blocked_backend(pool: &PgPool, blocker: i32) -> i32 {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            if let Some(pid) = sqlx::query_scalar(
                "SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))",
            )
            .bind(blocker)
            .fetch_optional(pool)
            .await
            .unwrap()
            {
                break pid;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("request reached the expected lock")
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn account_erasure_waits_for_invitation_recipient_binding() {
    use std::time::Duration;

    let installation = Installation::new("erasure-invitation-race").await;
    let pool = installation.pool().await;
    let (state, admin, _) = admin(&installation, &pool).await;
    let app = router(state);
    org(&app, &admin, "erasure-invitation-race").await;
    let address = "recipient@example.com";
    let account = insert_account(&pool, "recipient", address).await;
    sqlx::query("UPDATE accounts SET email_verified_at = now() WHERE id = $1")
        .bind(account)
        .execute(&pool)
        .await
        .unwrap();

    // PostgreSQL fires BEFORE INSERT triggers alphabetically. Pause after
    // bind_invitation_recipient takes the email lock and before the FK check.
    sqlx::raw_sql(
        "CREATE FUNCTION pause_invitation_insert() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             PERFORM pg_advisory_xact_lock(77964);
             RETURN NEW;
         END $$;
         CREATE TRIGGER pause_invitation_insert BEFORE INSERT ON invitations
         FOR EACH ROW EXECUTE FUNCTION pause_invitation_insert();",
    )
    .execute(&pool)
    .await
    .unwrap();
    let mut gate = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(77964)")
        .execute(&mut *gate)
        .await
        .unwrap();
    let gate_pid = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *gate)
        .await
        .unwrap();

    let inviting = tokio::spawn({
        let app = app.clone();
        let admin = admin.clone();
        async move {
            api(
                &app,
                "POST",
                &format!("{ORGANIZATIONS}/erasure-invitation-race/invitations"),
                Some(&admin),
                json!({"email": address, "role": "member"}),
                StatusCode::CREATED,
            )
            .await
        }
    });
    let inviting_pid = wait_for_blocked_backend(&pool, gate_pid).await;
    let erasing = tokio::spawn(async move {
        api(
            &app,
            "DELETE",
            &format!("/api/v1/admin/accounts/{account}"),
            Some(&admin),
            Value::Null,
            StatusCode::NO_CONTENT,
        )
        .await
    });
    wait_for_blocked_backend(&pool, inviting_pid).await;
    gate.commit().await.unwrap();

    let (invitation, erased) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(inviting, erasing)
    })
    .await
    .expect("invitation issuance and erasure both finish");
    let invitation = invitation.unwrap();
    erased.unwrap();
    let retained: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM invitations WHERE id = $1)")
            .bind(id(&invitation))
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!retained);
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn legacy_run_token_issuance_waits_for_organization_erasure() {
    use std::time::Duration;

    let installation = Installation::new("run-token-erasure").await;
    let pool = installation.pool().await;
    let (state, admin, admin_id) = admin(&installation, &pool).await;
    let app = router(state);
    let organization = org(&app, &admin, "run-token-erasure").await;
    let repository = repo(&app, &admin, "run-token-erasure", "target").await;
    let run = Uuid::new_v4();
    sqlx::query("INSERT INTO ci_runs (id, organization_id, triggered_by) VALUES ($1, $2, $3)")
        .bind(run)
        .bind(organization)
        .bind(admin_id)
        .execute(&pool)
        .await
        .unwrap();

    // Erasure first locks the organization, then waits here before it can
    // invalidate the run. Issuance must wait without holding a run lock.
    let mut gate = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM repositories WHERE id = $1 FOR NO KEY UPDATE")
        .bind(repository)
        .execute(&mut *gate)
        .await
        .unwrap();
    let gate_pid = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *gate)
        .await
        .unwrap();
    let erasing = tokio::spawn({
        let app = app.clone();
        let auth = format!("Bearer {admin}");
        async move {
            send(
                &app,
                "DELETE",
                &format!("{ORGANIZATIONS}/{organization}"),
                Some(auth),
                None,
                Value::Null,
            )
            .await
        }
    });
    let erasing_pid = wait_for_blocked_backend(&pool, gate_pid).await;
    let issuing = tokio::spawn(async move {
        send(
            &app,
            "POST",
            TOKENS,
            Some(format!("Bearer {admin}")),
            None,
            json!({
                "name": "run token",
                "scopes": ["repo:read"],
                "subject": {"kind": "run", "id": run},
                "resource_set": [{"type": "repository", "id": repository}],
            }),
        )
        .await
    });
    wait_for_blocked_backend(&pool, erasing_pid).await;
    gate.commit().await.unwrap();
    let (erased, issued) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(erasing, issuing)
    })
    .await
    .expect("both requests completed");
    let (status, body) = erased.unwrap();
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, body) = issued.unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, tokens): (String, i64) = sqlx::query_as(
        "SELECT status, (SELECT count(*) FROM access_tokens WHERE run_id = $1)
         FROM ci_runs WHERE id = $1",
    )
    .bind(run)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(status, "cancelled");
    assert_eq!(tokens, 0);
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn service_token_issuance_waits_for_organization_erasure() {
    let installation = Installation::new("service-token-erasure").await;
    let pool = installation.pool().await;
    let (state, admin, _) = admin(&installation, &pool).await;
    let app = router(state);
    let organization = org(&app, &admin, "service-token-erasure").await;
    let repository = repo(&app, &admin, "service-token-erasure", "target").await;
    let service = id(&api(
        &app,
        "POST",
        &format!("{ORGANIZATIONS}/service-token-erasure/service-accounts"),
        Some(&admin),
        json!({"name": "CI"}),
        StatusCode::CREATED,
    )
    .await);

    // Pause erasure after its organization lock and before it reaches the
    // service account. Issuance must wait with the service row still free.
    sqlx::raw_sql(
        "CREATE FUNCTION pause_organization_erasure() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             PERFORM pg_advisory_xact_lock(77963);
             RETURN NEW;
         END $$;
         CREATE TRIGGER pause_organization_erasure BEFORE UPDATE OF deleted_at ON organizations
         FOR EACH ROW WHEN (NEW.deleted_at IS NOT NULL) EXECUTE FUNCTION pause_organization_erasure();",
    )
    .execute(&pool)
    .await
    .unwrap();
    let mut gate = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(77963)")
        .execute(&mut *gate)
        .await
        .unwrap();
    let gate_pid = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *gate)
        .await
        .unwrap();
    let erasing = tokio::spawn({
        let app = app.clone();
        let auth = format!("Bearer {admin}");
        async move {
            send(
                &app,
                "DELETE",
                &format!("{ORGANIZATIONS}/{organization}"),
                Some(auth),
                None,
                Value::Null,
            )
            .await
        }
    });
    let erasing_pid = wait_for_blocked_backend(&pool, gate_pid).await;
    let issuing = tokio::spawn(async move {
        send(
            &app,
            "POST",
            TOKENS,
            Some(format!("Bearer {admin}")),
            None,
            json!({
                "name": "service token",
                "scopes": ["repo:read"],
                "subject": {"kind": "service_account", "id": service},
                "resource_set": [{"type": "repository", "id": repository}],
            }),
        )
        .await
    });
    wait_for_blocked_backend(&pool, erasing_pid).await;
    sqlx::query("SELECT id FROM service_accounts WHERE id = $1 FOR NO KEY UPDATE NOWAIT")
        .bind(service)
        .execute(&mut *gate)
        .await
        .expect("issuance is waiting without locking the service account");
    gate.commit().await.unwrap();

    let (erased, issued) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(erasing, issuing)
    })
    .await
    .expect("both requests completed");
    let (status, body) = erased.unwrap();
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, body) = issued.unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (disabled, tokens): (bool, i64) = sqlx::query_as(
        "SELECT disabled_at IS NOT NULL,
                (SELECT count(*) FROM access_tokens WHERE service_account_id = $1)
         FROM service_accounts WHERE id = $1",
    )
    .bind(service)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(disabled);
    assert_eq!(tokens, 0);
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn organization_erasure_fences_workflows_and_revokes_runners() {
    use githearth_server::workflows::{self as ci, Dispatch, Event, ExecutionOutcome};
    use std::time::Duration;

    let installation = Installation::new("org-workflow-erasure").await;
    let pool = installation.pool().await;
    let (state, admin, admin_id) = admin(&installation, &pool).await;
    let app = router(state);
    let organization = org(&app, &admin, "org-workflow-erasure").await;
    let repository = repo(&app, &admin, "org-workflow-erasure", "target").await;
    let (runner, credential) = ci::enroll(&pool, organization, admin_id, Duration::from_secs(60))
        .await
        .unwrap();
    let workflow = ci::parse(
        concat!(
            include_str!("../fixtures/workflows/manual.yaml"),
            "  downstream:\n    needs: [check]\n    runs-on: dedicated\n    steps:\n      - run: echo downstream\n"
        ),
        &[],
    )
    .unwrap();
    let dispatch = |id| Dispatch {
        id,
        repository_id: repository,
        triggered_by: admin_id,
        event: Event::WorkflowDispatch,
        commit: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        branch: "main",
        pull_request_id: None,
        delay: Duration::ZERO,
    };

    let failed = Uuid::new_v4();
    assert!(
        ci::dispatch(&pool, dispatch(failed), &workflow)
            .await
            .unwrap()
    );
    let claim = ci::claim(&pool, &credential).await.unwrap().unwrap();
    assert!(
        ci::finish(&pool, &credential, &claim, ExecutionOutcome::Failed)
            .await
            .unwrap()
    );
    let leased = Uuid::new_v4();
    assert!(
        ci::dispatch(&pool, dispatch(leased), &workflow)
            .await
            .unwrap()
    );
    let active = ci::claim(&pool, &credential).await.unwrap().unwrap();
    let queued = Uuid::new_v4();
    assert!(
        ci::dispatch(&pool, dispatch(queued), &workflow)
            .await
            .unwrap()
    );

    api(
        &app,
        "DELETE",
        &format!("/api/v1/organizations/{organization}"),
        Some(&admin),
        Value::Null,
        StatusCode::NO_CONTENT,
    )
    .await;

    assert!(
        !ci::retry_failed(&pool, organization, failed, &claim.name)
            .await
            .unwrap()
    );
    assert!(ci::claim(&pool, &credential).await.unwrap().is_none());
    assert!(!ci::renew(&pool, &credential, &active).await.unwrap());
    assert!(
        !ci::finish(&pool, &credential, &active, ExecutionOutcome::Succeeded)
            .await
            .unwrap()
    );
    assert!(matches!(
        ci::dispatch(&pool, dispatch(Uuid::new_v4()), &workflow).await,
        Err(ci::Error::Refused(error)) if error.reason == "repository_unavailable"
    ));
    let revoked: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM ci_runners WHERE id = $1")
            .bind(runner)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(revoked);
    let cancelled: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM ci_runs r JOIN ci_workflow_jobs w ON w.run_id = r.id
         JOIN jobs j ON j.id = w.job_id
         WHERE ((r.id IN ($1, $2) AND r.status = 'cancelled')
                OR (r.id = $3 AND r.status = 'failed' AND w.name = 'downstream'))
           AND j.state = 'dead' AND j.last_error = 'cancelled'
           AND j.lease_holder IS NULL AND j.lease_expires_at IS NULL",
    )
    .bind(leased)
    .bind(queued)
    .bind(failed)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(cancelled, 5);
}

#[tokio::test]
#[ignore = "requires Docker PostgreSQL, git, ssh and backup programs"]
async fn account_erasure_keeps_an_auditable_tombstone_and_shreds_the_older_backup() {
    let installation = Installation::new("identity-account").await;
    let pool = installation.pool().await;
    let (state, admin, admin_id) = admin(&installation, &pool).await;
    let app = router(state.clone());
    let account = insert_account(&pool, "erased-owner", "erased@example.com").await;
    sqlx::query("UPDATE accounts SET email_verified_at = now() WHERE id = $1")
        .bind(account)
        .execute(&pool)
        .await
        .unwrap();
    let account_session = login(&app, "erased-owner", PASSWORD).await;
    let invitation_org = org(&app, &admin, "erase-invitations").await;
    outbox::register(
        &pool,
        &outbox::Consumer::new("invitation-erasure-test", "test.invitation")
            .with_kinds(&["organization.invitation_created"]),
    )
    .await
    .unwrap();
    let invitations = format!("{ORGANIZATIONS}/erase-invitations/invitations");
    let invitation = api(
        &app,
        "POST",
        &invitations,
        Some(&admin),
        json!({"email": "erased@example.com", "role": "member"}),
        StatusCode::CREATED,
    )
    .await;
    let resent = api(
        &app,
        "POST",
        &invitations,
        Some(&admin),
        json!({"email": "erased@example.com", "role": "member"}),
        StatusCode::CREATED,
    )
    .await;
    let resent_path = format!("/api/v1/invitations/{}", resent["token"].as_str().unwrap());
    let invitation_token = invitation["token"].as_str().unwrap();
    api(
        &app,
        "POST",
        &format!("/api/v1/invitations/{invitation_token}"),
        Some(&account_session),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    let listed = api(
        &app,
        "GET",
        &invitations,
        Some(&admin),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    assert_eq!(listed.as_array().unwrap().len(), 2);
    assert!(listed.as_array().unwrap().iter().any(|row| {
        row["id"] == resent["id"]
            && row["email"] == "erased@example.com"
            && row["used_at"].is_null()
    }));
    // Simulate legacy invitation events and their durable deliveries.
    let invitation_events: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE outbox_events SET payload = payload || jsonb_build_object('email', 'erased@example.com')
         WHERE organization_id = $1 AND kind = 'organization.invitation_created' RETURNING id",
    ).bind(invitation_org).fetch_all(&pool).await.unwrap();
    assert_eq!(invitation_events.len(), 2);
    assert_eq!(outbox::fan_out_batch(&state, 10).await.unwrap(), 2);
    let legacy_jobs = sqlx::query(
        "UPDATE jobs SET payload = jsonb_set(payload, '{event,email}', to_jsonb($2::text))
         WHERE (payload->>'event_id')::uuid = ANY($1) AND NOT ((payload->'event') ? 'email')",
    )
    .bind(&invitation_events)
    .bind("erased@example.com")
    .execute(&pool)
    .await
    .unwrap()
    .rows_affected();
    assert_eq!(legacy_jobs, 2, "new fan-out must omit the legacy email");
    let org_id = org(&app, &account_session, "owner-fixture").await;
    let repository = repo(&app, &account_session, "owner-fixture", "target").await;
    let run = Uuid::new_v4();
    sqlx::query("INSERT INTO ci_runs (id, organization_id, triggered_by) VALUES ($1,$2,$3)")
        .bind(run)
        .bind(org_id)
        .bind(account)
        .execute(&pool)
        .await
        .unwrap();
    let (_, run_token) = token(
        &app,
        &account_session,
        json!({"kind": "run", "id": run}),
        repository,
    )
    .await;
    let (_, personal_token) = token(
        &app,
        &account_session,
        json!({"kind": "account"}),
        repository,
    )
    .await;
    let (_, key) = client_key(&installation, "owner-key");
    api(
        &app,
        "POST",
        "/api/v1/user/ssh-keys",
        Some(&account_session),
        json!({"name": "owner-key", "public_key": key}),
        StatusCode::CREATED,
    )
    .await;
    let app_path = format!("{ORGANIZATIONS}/owner-fixture/repositories/target");
    api(
        &app,
        "GET",
        &app_path,
        Some(&run_token),
        Value::Null,
        StatusCode::OK,
    )
    .await;

    let path = format!("/api/v1/admin/accounts/{account}");
    api(
        &app,
        "DELETE",
        &format!("/api/v1/admin/accounts/{admin_id}"),
        Some(&admin),
        Value::Null,
        StatusCode::CONFLICT,
    )
    .await;
    let blocked = api(
        &app,
        "DELETE",
        &path,
        Some(&admin),
        Value::Null,
        StatusCode::CONFLICT,
    )
    .await;
    assert_eq!(blocked["organizations"], json!(["owner-fixture"]));
    api(
        &app,
        "POST",
        &format!("{ORGANIZATIONS}/owner-fixture/members"),
        Some(&account_session),
        json!({"username": "local-admin", "role": "owner"}),
        StatusCode::CREATED,
    )
    .await;
    api(
        &app,
        "POST",
        &format!("{path}/disable"),
        Some(&admin),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    api(
        &app,
        "GET",
        &app_path,
        Some(&run_token),
        Value::Null,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    git_http(
        &app,
        "owner-fixture/target",
        "run",
        &run_token,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    api(
        &app,
        "POST",
        &format!("{path}/enable"),
        Some(&admin),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    let account_session = login(&app, "erased-owner", PASSWORD).await;

    let keys = installation.keys();
    let secret = store_secret(
        &pool,
        &keys,
        &installation.data_key_directory,
        data_keys::OwnerKind::Account,
        account,
        "identity-fixture-seed",
        b"owner specific authenticator seed",
    )
    .await;
    githearth_server::identity::bind_account_data_key(&pool, account)
        .await
        .unwrap();
    sqlx::query("INSERT INTO totp_secrets (account_id, secret_id) VALUES ($1,$2)")
        .bind(account)
        .bind(secret)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO webauthn_credentials (id, account_id, credential_id, public_key, rp_id)
        VALUES ($1,$2,decode('01','hex'),decode('01','hex'),'fixture.invalid')",
    )
    .bind(Uuid::new_v4())
    .bind(account)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO recovery_codes (id, account_id, code_hash)
        VALUES ($1,$2,sha256('fixture recovery'::bytea))",
    )
    .bind(Uuid::new_v4())
    .bind(account)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        secrets::load_secret_with_data_keys(
            &pool,
            secret,
            &keys,
            Some(&installation.data_key_directory)
        )
        .await
        .unwrap(),
        b"owner specific authenticator seed"
    );

    let issue = api(
        &app,
        "POST",
        &format!("{app_path}/issues"),
        Some(&account_session),
        json!({"title": "Retained history", "body": "Authored before account erasure."}),
        StatusCode::CREATED,
    )
    .await;
    let issue_page = format!(
        "/organizations/owner-fixture/repositories/target/issues/{}",
        issue["number"]
    );
    let key_id = data_keys::account_data_key_id(account);
    let temporary_key = installation
        .data_key_directory
        .join(format!(".{key_id}.key.tmp-fixture"));
    fs::copy(
        installation
            .data_key_directory
            .join(format!("{key_id}.key")),
        &temporary_key,
    )
    .unwrap();

    let before = installation.backup().await;
    let before_copy = installation.path.join("before-deletion.ghbackup");
    fs::rename(before, &before_copy).unwrap();
    // The original address is now unclaimed. Another former address has
    // since been verified by a different account.
    let reassigned = "reassigned@example.com";
    sqlx::query("UPDATE accounts SET email = $2, email_verified_at = now() WHERE id = $1")
        .bind(account)
        .bind(reassigned)
        .execute(&pool)
        .await
        .unwrap();
    let former_owner_invitation = api(
        &app,
        "POST",
        &invitations,
        Some(&admin),
        json!({"email": reassigned, "role": "owner"}),
        StatusCode::CREATED,
    )
    .await;
    sqlx::query("UPDATE accounts SET email = 'current@example.com', email_verified_at = now() WHERE id = $1")
        .bind(account)
        .execute(&pool)
        .await
        .unwrap();
    let ambiguous_invitation = api(
        &app,
        "POST",
        &invitations,
        Some(&admin),
        json!({"email": reassigned, "role": "owner"}),
        StatusCode::CREATED,
    )
    .await;
    let holder = insert_account(&pool, "reassigned-holder", reassigned).await;
    sqlx::query("UPDATE accounts SET email_verified_at = now() WHERE id = $1")
        .bind(holder)
        .execute(&pool)
        .await
        .unwrap();
    let holder_session = login(&app, "reassigned-holder", PASSWORD).await;
    for invitation in [&former_owner_invitation, &ambiguous_invitation] {
        let invitation_path = format!(
            "/api/v1/invitations/{}",
            invitation["token"].as_str().unwrap()
        );
        for method in ["GET", "POST"] {
            api(
                &app,
                method,
                &invitation_path,
                Some(&holder_session),
                Value::Null,
                StatusCode::NOT_FOUND,
            )
            .await;
        }
        let expired: bool = sqlx::query_scalar(
            "SELECT expires_at <= clock_timestamp() FROM invitations WHERE id = $1",
        )
        .bind(id(invitation))
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(expired);
    }
    let reassigned_invitation = api(
        &app,
        "POST",
        &invitations,
        Some(&admin),
        json!({"email": reassigned, "role": "member"}),
        StatusCode::CREATED,
    )
    .await;
    api(
        &app,
        "DELETE",
        &path,
        Some(&admin),
        Value::Null,
        StatusCode::NO_CONTENT,
    )
    .await;
    api(
        &app,
        "DELETE",
        &path,
        Some(&admin),
        Value::Null,
        StatusCode::NO_CONTENT,
    )
    .await;
    api(
        &app,
        "POST",
        &format!("{path}/enable"),
        Some(&admin),
        Value::Null,
        StatusCode::NOT_FOUND,
    )
    .await;
    for credential in [&account_session, &run_token, &personal_token] {
        api(
            &app,
            "GET",
            &app_path,
            Some(credential),
            Value::Null,
            StatusCode::UNAUTHORIZED,
        )
        .await;
    }
    assert!(
        githearth_server::reset_admin(&pool, "erased-owner")
            .await
            .is_err()
    );
    // CODEOWNERS resolves names exactly, so no new account can inherit this
    // name even if it would later be granted access to the repository.
    api(
        &app,
        "POST",
        "/api/v1/admin/accounts",
        Some(&admin),
        json!({"username": "erased-owner", "password": PASSWORD}),
        StatusCode::CONFLICT,
    )
    .await;
    let listed = api(
        &app,
        "GET",
        &invitations,
        Some(&admin),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    let remaining = listed.as_array().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0]["id"], reassigned_invitation["id"]);
    assert_eq!(remaining[0]["email"], reassigned);
    let history: i64 =
        sqlx::query_scalar("SELECT count(*) FROM verified_email_history WHERE account_id = $1")
            .bind(account)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(history, 0);
    let reassigned_token = reassigned_invitation["token"].as_str().unwrap();
    api(
        &app,
        "POST",
        &format!("/api/v1/invitations/{reassigned_token}"),
        Some(&holder_session),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    let deliveries: Vec<(Value, Value)> = sqlx::query_as(
        "SELECT e.payload, j.payload FROM audit_events a
         JOIN outbox_events e ON e.id = a.id
         JOIN jobs j ON j.payload->>'event_id' = e.id::text WHERE a.id = ANY($1)",
    )
    .bind(&invitation_events)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(deliveries.len(), 2);
    for (event, job) in deliveries {
        assert!(
            event["invitation_id"] == invitation["id"] || event["invitation_id"] == resent["id"]
        );
        assert_eq!(job["event"], event);
        assert!(event.get("email").is_none());
    }
    let replacement = insert_account(&pool, "new-email-holder", "erased@example.com").await;
    sqlx::query("UPDATE accounts SET email_verified_at = now() WHERE id = $1")
        .bind(replacement)
        .execute(&pool)
        .await
        .unwrap();
    let replacement_session = login(&app, "new-email-holder", PASSWORD).await;
    api(
        &app,
        "POST",
        &resent_path,
        Some(&replacement_session),
        Value::Null,
        StatusCode::NOT_FOUND,
    )
    .await;
    let mut audit_conn = pool.acquire().await.unwrap();
    assert!(
        audit::verify(&mut audit_conn, Some(invitation_org))
            .await
            .unwrap()
            .ok
    );
    drop(audit_conn);
    assert!(!temporary_key.exists(), "orphaned wrapped key copy");
    let history = browser(&app, &issue_page, &admin, StatusCode::OK).await;
    assert!(history.contains("Retained history"));
    assert!(!history.contains("erased-owner"));
    assert!(
        !installation
            .data_key_directory
            .join(format!("{key_id}.key"))
            .exists()
    );

    let older = Database::for_restore("before");
    let options = installation.restore_options(&before_copy, &older, "before");
    let restored = backup::run_restore(&options).await.unwrap();
    assert_eq!(restored.shredded_data_keys, 1);
    let older_pool = PgPool::connect(&older.url).await.unwrap();
    let profile: (String, Option<String>) =
        sqlx::query_as("SELECT username, email FROM accounts WHERE id = $1")
            .bind(account)
            .fetch_one(&older_pool)
            .await
            .unwrap();
    assert_eq!(
        profile,
        (
            "erased-owner".to_owned(),
            Some("erased@example.com".to_owned())
        )
    );
    let error = secrets::load_secret_with_data_keys(
        &older_pool,
        secret,
        &keys,
        Some(&installation.data_key_directory),
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("shredded"), "{error:#}");

    drop(app);
    drop(state);
    let restarted = AppState::new(pool, installation.config.clone())
        .await
        .unwrap();
    assert_account_tombstone(&restarted.pool, account, secret).await;
    let (_database, restored) = restored_state(&installation, "after-account").await;
    assert_account_tombstone(&restored.pool, account, secret).await;
    api(
        &router(restored.clone()),
        "GET",
        &app_path,
        Some(&run_token),
        Value::Null,
        StatusCode::UNAUTHORIZED,
    )
    .await;
}

async fn assert_account_tombstone(pool: &PgPool, account: Uuid, secret: Uuid) {
    let row = sqlx::query(
        "SELECT username, email, password_hash, suspended, is_admin, deleted_at IS NOT NULL AS deleted,
                erasure_completed_at IS NOT NULL AS completed FROM accounts WHERE id = $1",
    ).bind(account).fetch_one(pool).await.unwrap();
    for column in ["username", "email", "password_hash"] {
        assert_eq!(row.get::<Option<String>, _>(column), None);
    }
    assert!(row.get::<bool, _>("suspended"));
    assert!(row.get::<bool, _>("deleted"));
    assert!(row.get::<bool, _>("completed"));
    assert!(!row.get::<bool, _>("is_admin"));
    for table in [
        "sessions",
        "access_tokens",
        "ssh_keys",
        "totp_secrets",
        "webauthn_credentials",
        "recovery_codes",
    ] {
        let count: i64 = sqlx::query_scalar(&format!(
            "SELECT count(*) FROM {table} WHERE account_id = $1"
        ))
        .bind(account)
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(count, 0, "{table}");
    }
    let ciphertext: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM stored_secrets WHERE id = $1)")
            .bind(secret)
            .fetch_one(pool)
            .await
            .unwrap();
    assert!(!ciphertext);
    let mut conn = pool.acquire().await.unwrap();
    assert!(audit::verify(&mut conn, None).await.unwrap().ok);
    let actor: Uuid = sqlx::query_scalar(
        "SELECT a.id FROM audit_events e JOIN accounts a ON a.id = e.actor_id
         WHERE a.id = $1 AND a.deleted_at IS NOT NULL AND e.kind = 'session.created' LIMIT 1",
    )
    .bind(account)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(actor, account);
    let deletions: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events
         WHERE kind = 'account.deleted' AND metadata->>'account_id' = $1",
    )
    .bind(account.to_string())
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    assert_eq!(deletions, 1);
}

#[tokio::test]
#[ignore = "requires Docker PostgreSQL, git, ssh and backup programs"]
async fn organization_erasure_denies_admission_and_retries_physical_cleanup() {
    let mut installation = Installation::new("identity-org").await;
    installation.config.ssh_bind = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let pool = installation.pool().await;
    let (state, admin, admin_id) = admin(&installation, &pool).await;
    let app = router(state.clone());
    let org_id = org(&app, &admin, "erase-org").await;
    let repository = repo(&app, &admin, "erase-org", "inside").await;
    let _commit = seed(&state, repository, &installation);
    let path = format!("{ORGANIZATIONS}/erase-org/repositories/inside");
    let fork = id(&api(
        &app,
        "POST",
        &format!("{path}/forks"),
        Some(&admin),
        json!({"organization": "erase-org", "name":"fork"}),
        StatusCode::CREATED,
    )
    .await);
    let trash = repo(&app, &admin, "erase-org", "trash").await;
    api(
        &app,
        "DELETE",
        &format!("{ORGANIZATIONS}/erase-org/repositories/trash"),
        Some(&admin),
        Value::Null,
        StatusCode::NO_CONTENT,
    )
    .await;
    assert!(state.storage.find_trash(trash).unwrap().is_some());
    let tenant = TenantId::new(org_id);
    let object = ObjectKey::parse("packages/release").unwrap();
    let upload = state.objects.create_multipart(tenant, &object).unwrap();
    state
        .objects
        .upload_part(tenant, &object, &upload, 1, b"pending")
        .unwrap();
    state.objects.put(tenant, &object, b"payload").unwrap();
    assert!(state.objects.usage(tenant).unwrap().bytes > 0);
    let stored_secret = store_secret(
        &pool,
        &installation.keys(),
        &installation.data_key_directory,
        data_keys::OwnerKind::Organization,
        org_id,
        "organization-fixture-secret",
        b"organization-owned secret",
    )
    .await;
    let run = Uuid::new_v4();
    sqlx::query("INSERT INTO ci_runs (id, organization_id, triggered_by) VALUES ($1,$2,$3)")
        .bind(run)
        .bind(org_id)
        .bind(admin_id)
        .execute(&pool)
        .await
        .unwrap();
    let (_, run_token) = token(&app, &admin, json!({"kind": "run", "id": run}), repository).await;
    let (_, pat) = token(&app, &admin, json!({"kind": "account"}), repository).await;
    let (private, public) = client_key(&installation, "human-key");
    api(
        &app,
        "POST",
        "/api/v1/user/ssh-keys",
        Some(&admin),
        json!({"name":"human-key", "public_key": public}),
        StatusCode::CREATED,
    )
    .await;
    api(
        &app,
        "GET",
        &path,
        Some(&run_token),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    api(&app, "GET", &path, Some(&pat), Value::Null, StatusCode::OK).await;
    browser(&app, "/organizations/erase-org", &admin, StatusCode::OK).await;
    git_http(
        &app,
        "erase-org/inside",
        "local-admin",
        PASSWORD,
        StatusCode::OK,
    )
    .await;
    ssh_probe(&state, &private, "erase-org/inside", true).await;
    // A damaged trash path forces an interruption after the SQL tombstone.
    // Replace it with its intact directory and simulate the next startup's pass.
    let entry = state.storage.find_trash(trash).unwrap().unwrap();
    let saved = installation.path.join("original-trash");
    fs::rename(&entry.path, &saved).unwrap();
    fs::write(&entry.path, b"damaged trash path").unwrap();
    let deletion = format!("{ORGANIZATIONS}/{org_id}");
    api(
        &app,
        "DELETE",
        &deletion,
        Some(&admin),
        Value::Null,
        StatusCode::SERVICE_UNAVAILABLE,
    )
    .await;
    api(
        &app,
        "GET",
        &path,
        Some(&run_token),
        Value::Null,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    api(
        &app,
        "GET",
        &path,
        Some(&pat),
        Value::Null,
        StatusCode::NOT_FOUND,
    )
    .await;
    browser(
        &app,
        "/organizations/erase-org",
        &admin,
        StatusCode::NOT_FOUND,
    )
    .await;
    git_http(
        &app,
        "erase-org/inside",
        "local-admin",
        PASSWORD,
        StatusCode::NOT_FOUND,
    )
    .await;
    ssh_probe(&state, &private, "erase-org/inside", false).await;
    fs::remove_file(&entry.path).unwrap();
    fs::rename(&saved, &entry.path).unwrap();
    drop(app);
    drop(state);

    let restarted = AppState::new(pool, installation.config.clone())
        .await
        .unwrap();
    let pass = githearth_server::reconcile::reconcile_once(&restarted, &mut HashMap::new())
        .await
        .unwrap();
    assert_eq!(pass.errors, 0);
    let app = router(restarted.clone());
    api(
        &app,
        "DELETE",
        &deletion,
        Some(&admin),
        Value::Null,
        StatusCode::NO_CONTENT,
    )
    .await;
    api(
        &app,
        "POST",
        &format!("{ORGANIZATIONS}/erase-org/repositories/trash/restore"),
        Some(&admin),
        Value::Null,
        StatusCode::NOT_FOUND,
    )
    .await;
    assert!(
        secrets::load_secret_with_data_keys(
            &restarted.pool,
            stored_secret,
            &installation.keys(),
            Some(&installation.data_key_directory)
        )
        .await
        .is_err()
    );
    assert!(
        !installation
            .data_key_directory
            .join(format!(
                "{}.key",
                data_keys::organization_data_key_id(org_id)
            ))
            .exists()
    );
    let (_database, restored) = restored_state(&installation, "after-org").await;
    for state in [&restarted, &restored] {
        for id in [repository, fork, trash] {
            assert!(!state.storage.repository_path(id).exists());
            assert!(state.storage.find_trash(id).unwrap().is_none());
        }
        assert!(state.objects.get(tenant, &object, None).is_err());
        assert!(state.objects.list_parts(tenant, &object, &upload).is_err());
        assert_eq!(state.objects.usage(tenant).unwrap().bytes, 0);
        assert!(state.objects.put(tenant, &object, b"stale upload").is_err());
        let mut conn = state.pool.acquire().await.unwrap();
        assert!(audit::verify(&mut conn, Some(org_id)).await.unwrap().ok);
        let erased: bool = sqlx::query_scalar(
            "SELECT suspended AND deleted_at IS NOT NULL AND erasure_completed_at IS NOT NULL
             FROM organizations WHERE id = $1",
        )
        .bind(org_id)
        .fetch_one(&mut *conn)
        .await
        .unwrap();
        assert!(erased);
        api(
            &router(state.clone()),
            "GET",
            &path,
            Some(&run_token),
            Value::Null,
            StatusCode::UNAUTHORIZED,
        )
        .await;
    }
}

#[tokio::test]
#[ignore = "requires Docker PostgreSQL and the server binary"]
async fn federation_required_organization_fails_closed_while_local_recovery_is_audited() {
    let installation = Installation::new("identity-outage").await;
    let pool = installation.pool().await;
    let (state, old_session, admin_id) = admin(&installation, &pool).await;
    let app = router(state);
    let required = org(&app, &old_session, "federated").await;
    let local = org(&app, &old_session, "local").await;
    let _repo = repo(&app, &old_session, "federated", "target").await;
    browser(
        &app,
        "/organizations/federated",
        &old_session,
        StatusCode::OK,
    )
    .await;
    sqlx::query("INSERT INTO organization_identity_policies (organization_id, policy) VALUES ($1,'required')")
        .bind(required).execute(&pool).await.unwrap();

    // No federated proof is available. The host command and explicit local
    // redemption path must run without discovering or contacting an issuer.
    let output = installation
        .command(
            &installation.config,
            &["reset-admin", "--username", "local-admin"],
        )
        .await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    let code = stdout
        .lines()
        .find_map(|line| line.strip_prefix("single-use credential (shown once): "))
        .unwrap();
    api(
        &app,
        "GET",
        "/api/v1/me",
        Some(&old_session),
        Value::Null,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    let new_password = "local recovery password for the outage";
    let redemption = json!({"username":"local-admin", "code":code, "new_password": new_password});
    api(
        &app,
        "POST",
        "/api/v1/password-reset/redeem",
        None,
        redemption.clone(),
        StatusCode::NO_CONTENT,
    )
    .await;
    api(
        &app,
        "POST",
        "/api/v1/password-reset/redeem",
        None,
        redemption,
        StatusCode::UNAUTHORIZED,
    )
    .await;
    let fresh = login(&app, "local-admin", new_password).await;
    assert_eq!(
        id(&api(
            &app,
            "GET",
            "/api/v1/me",
            Some(&fresh),
            Value::Null,
            StatusCode::OK
        )
        .await),
        admin_id
    );
    api(
        &app,
        "GET",
        &format!("{ORGANIZATIONS}/{local}"),
        Some(&fresh),
        Value::Null,
        StatusCode::OK,
    )
    .await;
    let unavailable = api(
        &app,
        "GET",
        &format!("{ORGANIZATIONS}/{required}"),
        Some(&fresh),
        Value::Null,
        StatusCode::SERVICE_UNAVAILABLE,
    )
    .await;
    assert_eq!(
        unavailable["error"],
        "federation-required organization is unavailable"
    );
    let body = browser(
        &app,
        "/organizations/federated",
        &fresh,
        StatusCode::SERVICE_UNAVAILABLE,
    )
    .await;
    assert!(body.contains("Federation-required organization is unavailable"));
    git_http(
        &app,
        "federated/target",
        "local-admin",
        new_password,
        StatusCode::SERVICE_UNAVAILABLE,
    )
    .await;

    let mut conn = pool.acquire().await.unwrap();
    let kinds: Vec<String> = sqlx::query_scalar(
        "SELECT kind FROM audit_events WHERE actor_id = $1 AND organization_id IS NULL ORDER BY seq",
    ).bind(admin_id).fetch_all(&mut *conn).await.unwrap();
    assert!(
        kinds.iter().any(|kind| kind == "administrator.reset"),
        "{kinds:?}"
    );
    assert!(
        kinds
            .iter()
            .any(|kind| kind == "account.password_reset_redeemed"),
        "{kinds:?}"
    );
    assert!(audit::verify(&mut conn, None).await.unwrap().ok);
}

#[tokio::test]
#[ignore = "requires Docker PostgreSQL and ssh-keygen"]
async fn service_accounts_isolate_grants_and_revoke_individual_keys() {
    let installation = Installation::new("service-management").await;
    let pool = installation.pool().await;
    let (state, admin, _) = admin(&installation, &pool).await;
    let app = router(state);
    org(&app, &admin, "services").await;
    org(&app, &admin, "unrelated").await;
    let local = repo(&app, &admin, "services", "target").await;
    let remote = repo(&app, &admin, "unrelated", "target").await;
    let services = format!("{ORGANIZATIONS}/services/service-accounts");
    let other = format!("{ORGANIZATIONS}/unrelated/service-accounts");
    let mut entries = Vec::new();
    for name in ["first", "second"] {
        let record = api(
            &app,
            "POST",
            &services,
            Some(&admin),
            json!({"name": name}),
            StatusCode::CREATED,
        )
        .await;
        assert_eq!(
            record,
            json!({"id": id(&record), "name": name, "disabled": false})
        );
        entries.push(record);
    }
    entries.sort_by_key(id);
    for (path, expected) in [
        (format!("{services}?limit=1"), json!([entries[0]])),
        (
            format!("{services}?after={}&limit=1", id(&entries[0])),
            json!([entries[1]]),
        ),
        (other.clone(), json!([])),
    ] {
        assert_eq!(
            api(
                &app,
                "GET",
                &path,
                Some(&admin),
                Value::Null,
                StatusCode::OK
            )
            .await,
            expected
        );
    }
    assert_eq!(
        api(
            &app,
            "GET",
            &format!("{services}?limit=101"),
            Some(&admin),
            Value::Null,
            StatusCode::BAD_REQUEST
        )
        .await["error"],
        "invalid input"
    );
    assert_eq!(
        api(
            &app,
            "POST",
            &services,
            Some(&admin),
            json!({"name": ""}),
            StatusCode::BAD_REQUEST
        )
        .await["error"],
        "invalid input"
    );

    let service = id(&entries[0]);
    let service_path = format!("{services}/{service}");
    let grants = format!("{service_path}/grants");
    for (repository, role, status, message) in [
        (local, "owner", StatusCode::BAD_REQUEST, "invalid input"),
        (
            remote,
            "read",
            StatusCode::NOT_FOUND,
            "repository not found",
        ),
    ] {
        assert_eq!(
            api(
                &app,
                "POST",
                &grants,
                Some(&admin),
                json!({"repository_id": repository, "role": role}),
                status
            )
            .await["error"],
            message
        );
    }
    assert_eq!(
        api(
            &app,
            "DELETE",
            &format!("{other}/{service}"),
            Some(&admin),
            Value::Null,
            StatusCode::NOT_FOUND
        )
        .await["error"],
        "service account not found"
    );
    let (_, public) = client_key(&installation, "service-management-key");
    let key = api(
        &app,
        "POST",
        &format!("{service_path}/ssh-keys"),
        Some(&admin),
        json!({"name": "automation", "public_key": public}),
        StatusCode::CREATED,
    )
    .await;
    let key_id = id(&key);
    let key_path = format!("{service_path}/ssh-keys/{key_id}");
    let sibling_key_path = format!("{services}/{}/ssh-keys/{key_id}", id(&entries[1]));
    let fingerprint = key["fingerprint"].as_str().unwrap();
    assert_eq!(
        api(
            &app,
            "DELETE",
            &sibling_key_path,
            Some(&admin),
            Value::Null,
            StatusCode::NOT_FOUND
        )
        .await["error"],
        "ssh key not found"
    );
    let mut conn = pool.acquire().await.unwrap();
    assert!(
        ssh_keys::authenticate(&mut conn, fingerprint)
            .await
            .unwrap()
            .is_some()
    );
    drop(conn);
    api(
        &app,
        "DELETE",
        &key_path,
        Some(&admin),
        Value::Null,
        StatusCode::NO_CONTENT,
    )
    .await;
    let mut conn = pool.acquire().await.unwrap();
    assert!(
        ssh_keys::authenticate(&mut conn, fingerprint)
            .await
            .unwrap()
            .is_none()
    );
    drop(conn);
    assert_eq!(
        api(
            &app,
            "DELETE",
            &key_path,
            Some(&admin),
            Value::Null,
            StatusCode::NOT_FOUND
        )
        .await["error"],
        "ssh key not found"
    );
    for _ in 0..2 {
        api(
            &app,
            "DELETE",
            &service_path,
            Some(&admin),
            Value::Null,
            StatusCode::NO_CONTENT,
        )
        .await;
    }
    entries[0]["disabled"] = json!(true);
    assert_eq!(
        api(
            &app,
            "GET",
            &services,
            Some(&admin),
            Value::Null,
            StatusCode::OK
        )
        .await,
        json!(entries)
    );
    assert_eq!(
        api(
            &app,
            "POST",
            &grants,
            Some(&admin),
            json!({"repository_id": local, "role": "read"}),
            StatusCode::NOT_FOUND
        )
        .await["error"],
        "service account not found"
    );
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE actor_id = $1 AND actor_kind = 'service_account'
         AND kind = 'service_account.deleted'",
    )
    .bind(service)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audit_count, 1);
}

#[tokio::test]
#[ignore = "requires Docker PostgreSQL and ssh-keygen"]
async fn erasure_without_custody_completes_only_for_owners_without_keys() {
    let installation = Installation::new("missing-custody").await;
    let pool = installation.pool().await;
    let (state, admin, _) = admin(&installation, &pool).await;
    let config = Config {
        installation_key_file: PathBuf::new(),
        data_key_directory: PathBuf::new(),
        ..installation.config.clone()
    };
    let keyless = AppState::new(pool.clone(), config).await.unwrap();
    let app = router(keyless.clone());
    let account = insert_account(&pool, "without-key", "without@example.com").await;
    let organization = org(&app, &admin, "with-key").await;
    let stored_secret = store_secret(
        &pool,
        &installation.keys(),
        &installation.data_key_directory,
        data_keys::OwnerKind::Organization,
        organization,
        "custody-fixture",
        b"organization fixture",
    )
    .await;
    assert_eq!(
        githearth_server::identity::bind_organization_data_key(&pool, organization)
            .await
            .unwrap(),
        Some(data_keys::organization_data_key_id(organization))
    );
    api(
        &app,
        "DELETE",
        &format!("/api/v1/admin/accounts/{account}"),
        Some(&admin),
        Value::Null,
        StatusCode::NO_CONTENT,
    )
    .await;
    let complete: bool =
        sqlx::query_scalar("SELECT erasure_completed_at IS NOT NULL FROM accounts WHERE id = $1")
            .bind(account)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(complete);

    let path = format!("{ORGANIZATIONS}/{organization}");
    assert_eq!(
        api(
            &app,
            "DELETE",
            &path,
            Some(&admin),
            Value::Null,
            StatusCode::SERVICE_UNAVAILABLE
        )
        .await["error"],
        "identity erasure cleanup pending"
    );
    let (erased, complete, envelope_gone): (bool, bool, bool) = sqlx::query_as(
        "SELECT deleted_at IS NOT NULL, erasure_completed_at IS NOT NULL,
                NOT EXISTS (SELECT 1 FROM stored_secrets WHERE id = $2)
         FROM organizations WHERE id = $1",
    )
    .bind(organization)
    .bind(stored_secret)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((erased, complete, envelope_gone), (true, false, true));
    assert_eq!(
        githearth_server::reconcile::reconcile_once(&keyless, &mut HashMap::new())
            .await
            .unwrap()
            .errors,
        1
    );
    assert_eq!(
        githearth_server::reconcile::reconcile_once(&state, &mut HashMap::new())
            .await
            .unwrap()
            .errors,
        0
    );
    let complete: bool = sqlx::query_scalar(
        "SELECT erasure_completed_at IS NOT NULL FROM organizations WHERE id = $1",
    )
    .bind(organization)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(complete);
    assert!(
        data_keys::records(&installation.data_key_directory)
            .unwrap()
            .iter()
            .any(|key| { key.owner_id == organization && key.shredded && key.had_key })
    );
}

#[tokio::test]
#[ignore = "requires Docker PostgreSQL and ssh-keygen"]
async fn account_erasure_rechecks_ownership_added_while_waiting_for_organization_lock() {
    let installation = Installation::new("erasure-ownership-race").await;
    let pool = installation.pool().await;
    let (state, admin, admin_id) = admin(&installation, &pool).await;
    let app = router(state);
    let first = org(&app, &admin, "already-member").await;
    let second = org(&app, &admin, "new-owner").await;
    let account = insert_account(&pool, "pending-erasure", "owner@example.com").await;
    sqlx::query(
        "INSERT INTO memberships (organization_id, account_id, role) VALUES ($1, $2, 'member')",
    )
    .bind(first)
    .bind(account)
    .execute(&pool)
    .await
    .unwrap();

    let mut blocker = pool.begin().await.unwrap();
    let blocker_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *blocker)
        .await
        .unwrap();
    sqlx::query("SELECT id FROM organizations WHERE id = $1 FOR NO KEY UPDATE")
        .bind(first)
        .execute(&mut *blocker)
        .await
        .unwrap();
    let path = format!("/api/v1/admin/accounts/{account}");
    let task = tokio::spawn(async move {
        api(
            &app,
            "DELETE",
            &path,
            Some(&admin),
            Value::Null,
            StatusCode::CONFLICT,
        )
        .await
    });
    wait_for_blocked_backend(&pool, blocker_pid).await;
    let mut membership = pool.begin().await.unwrap();
    sqlx::query("UPDATE grants SET revoked_at = now(), revoked_by = $2 WHERE scope_id = $1 AND role = 'owner'")
        .bind(second)
        .bind(admin_id)
        .execute(&mut *membership)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO memberships (organization_id, account_id, role) VALUES ($1, $2, 'owner')",
    )
    .bind(second)
    .bind(account)
    .execute(&mut *membership)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO grants (id, role, subject_kind, subject_id, scope_kind, scope_id, granted_by)
         VALUES (gen_random_uuid(), 'owner', 'account', $1, 'organization', $2, $1)",
    )
    .bind(account)
    .bind(second)
    .execute(&mut *membership)
    .await
    .unwrap();
    membership.commit().await.unwrap();
    blocker.commit().await.unwrap();

    let result = tokio::time::timeout(std::time::Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        result,
        json!({
            "error": "transfer ownership before deleting the last owner",
            "organizations": ["new-owner"]
        })
    );
    let (username, erased): (String, bool) =
        sqlx::query_as("SELECT username, deleted_at IS NOT NULL FROM accounts WHERE id = $1")
            .bind(account)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((username.as_str(), erased), ("pending-erasure", false));
}
