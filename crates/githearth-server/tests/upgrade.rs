//! Upgrade drill integration tests — `#[ignore]`.
//! Requires a disposable PostgreSQL database and the compiled binary.
#[path = "support/database.rs"]
mod database;
use database::DisposableDatabase;

use sqlx::PgPool;
use std::{
    fs,
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use uuid::Uuid;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn nonce() -> usize {
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

fn server() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_githearth-server"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("GITHEARTH_") {
            command.env_remove(name);
        }
    }
    command
}

fn run(mut command: Command) -> std::process::Output {
    command.stdin(Stdio::null());
    command.stderr(Stdio::piped());
    command.stdout(Stdio::piped());
    command.output().unwrap()
}

fn stdout(output: &std::process::Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

fn temp_storage_root() -> PathBuf {
    std::env::temp_dir().join(format!(
        "githearth-upgrade-storage-{}-{}",
        std::process::id(),
        nonce()
    ))
}

fn temp_file(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "githearth-upgrade-{}-{}-{name}",
        std::process::id(),
        nonce()
    ))
}

fn write_config(path: &PathBuf, database_url: &str, storage_root: &str) {
    let content = format!(
        "database_url = \"{database_url}\"\nstorage_root = \"{storage_root}\"\ndatabase_timeout_seconds = 5\n"
    );
    std::fs::write(path, content).unwrap();
}

async fn bootstrap_admin(pool: &PgPool) -> Uuid {
    let id = Uuid::new_v4();
    let hash = githearth_server::hash_password("twelve-chars12").unwrap();
    sqlx::query(
        "INSERT INTO accounts (id, username, password_hash, is_admin) VALUES ($1,$2,$3,true)",
    )
    .bind(id)
    .bind("admin")
    .bind(&hash)
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn query_admin_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM accounts WHERE is_admin")
        .fetch_one(pool)
        .await
        .unwrap()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn previous_release_schema_upgrades_and_keeps_data() {
    verify_previous_schema_upgrade(false).await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn previous_scion_schema_upgrades_without_git() {
    verify_previous_schema_upgrade(true).await;
}

async fn verify_previous_schema_upgrade(scion: bool) {
    let database = DisposableDatabase::fresh("githearth_tupg_prev").await;
    let database_url = database.url.clone();
    let storage_root = temp_storage_root();
    fs::create_dir_all(&storage_root).unwrap();
    let storage_root = storage_root.canonicalize().unwrap();
    let root_str = storage_root.to_str().unwrap();

    let config_path = temp_file("prev.toml");
    write_config(&config_path, &database_url, root_str);
    if scion {
        use std::io::Write;
        fs::OpenOptions::new()
            .append(true)
            .open(&config_path)
            .unwrap()
            .write_all(
                b"installation_mode = \"scion_only\"\nsmtp_host = \"unused-relay.invalid\"\n\
                  smtp_from = \"sender@example.test\"\nsmtp_username = \"preview\"\n\
                  smtp_password_file = \"missing-credential\"\n",
            )
            .unwrap();
        fs::create_dir(storage_root.join("scion-v1")).unwrap();
        fs::write(
            storage_root.join(".githearth-installation-mode"),
            "scion_only\n",
        )
        .unwrap();
    }
    let command = || {
        let mut command = server();
        command.arg("--config").arg(&config_path);
        if scion {
            command.env("PATH", &storage_root);
        }
        command
    };

    let pool = sqlx::PgPool::connect(&database_url).await.unwrap();

    // Build "previous release" migrator: all but the newest migration
    let all_but_last: Vec<sqlx::migrate::Migration> = githearth_server::MIGRATOR
        .iter()
        .take(githearth_server::MIGRATOR.iter().count().saturating_sub(1))
        .cloned()
        .collect();
    let prev_migrator = sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(all_but_last),
        ..githearth_server::MIGRATOR
    };
    prev_migrator.run(&pool).await.unwrap();

    // Create representative data at that schema
    let admin = bootstrap_admin(&pool).await;
    assert_eq!(query_admin_count(&pool).await, 1);

    pool.close().await;

    // serve must exit 1 with mismatch
    let mut serve_cmd = command();
    serve_cmd.arg("serve");
    serve_cmd.stdin(Stdio::null());
    serve_cmd.stderr(Stdio::piped());
    serve_cmd.stdout(Stdio::piped());
    let serve_output = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::task::spawn_blocking(move || serve_cmd.output().unwrap())
            .await
            .unwrap()
    })
    .await
    .expect("serve did not exit within timeout");
    assert!(!serve_output.status.success());
    let serve_stderr = String::from_utf8(serve_output.stderr).unwrap();
    assert!(
        serve_stderr.contains("database schema does not match this binary"),
        "stderr: {serve_stderr}"
    );
    assert!(serve_stderr.contains("pending"), "stderr: {serve_stderr}");

    // doctor reports fail schema: 1 pending migrations
    let mut doctor_cmd = command();
    doctor_cmd.arg("doctor");
    let doctor_output = run(doctor_cmd);
    let doctor_out = stdout(&doctor_output);
    assert!(
        doctor_out.contains("fail schema: 1 pending migrations"),
        "doctor stdout: {doctor_out}"
    );

    if scion {
        assert!(!doctor_out.contains(" email"), "{doctor_out}");
    }

    // migrate
    let mut migrate_cmd = command();
    migrate_cmd.arg("migrate");
    let migrate_output = run(migrate_cmd);
    assert!(
        migrate_output.status.success(),
        "migrate failed: {}",
        stderr(&migrate_output)
    );

    // doctor schema is ok
    let mut doctor2_cmd = command();
    doctor2_cmd.arg("doctor");
    let doctor2_output = run(doctor2_cmd);
    let doctor2_out = stdout(&doctor2_output);
    assert!(doctor2_output.status.success(), "{doctor2_out}");
    let profile = if scion {
        "Scion only (scion_only)"
    } else {
        "Hybrid (hybrid)"
    };
    assert!(
        doctor2_out.contains(&format!("profile: {profile}")),
        "{doctor2_out}"
    );
    assert!(
        doctor2_out.contains("ok   schema:"),
        "doctor2 stdout: {doctor2_out}"
    );

    // data created before is still there
    let pool2 = sqlx::PgPool::connect(&database_url).await.unwrap();
    let preserved: Uuid = sqlx::query_scalar("SELECT id FROM accounts WHERE is_admin")
        .fetch_one(&pool2)
        .await
        .unwrap();
    assert_eq!(preserved, admin);
    pool2.close().await;

    let _ = fs::remove_file(&config_path);
    let _ = fs::remove_dir_all(&storage_root);
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn require_checks_true_rules_still_gate_merges_after_upgrade() {
    let database = DisposableDatabase::fresh("githearth_tupg_checks").await;
    let database_url = database.url.clone();

    // Build the schema just before 0023 (the commit statuses migration), where
    // branch_protection_rules still carries the bare `require_checks` boolean.
    let pre_0023: Vec<sqlx::migrate::Migration> = githearth_server::MIGRATOR
        .iter()
        .filter(|m| m.version < 23)
        .cloned()
        .collect();
    let prev_migrator = sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(pre_0023),
        ..githearth_server::MIGRATOR
    };

    let pool = sqlx::PgPool::connect(&database_url).await.unwrap();
    prev_migrator.run(&pool).await.unwrap();

    let account = Uuid::new_v4();
    sqlx::query("INSERT INTO accounts (id, username, password_hash) VALUES ($1,$2,'unused')")
        .bind(account)
        .bind(format!("a-{}", Uuid::new_v4().simple()))
        .execute(&pool)
        .await
        .unwrap();
    let org = Uuid::new_v4();
    sqlx::query("INSERT INTO organizations (id,slug,name) VALUES ($1,$2,'Fixture Org')")
        .bind(org)
        .bind(format!("o-{}", Uuid::new_v4().simple()))
        .execute(&pool)
        .await
        .unwrap();
    let repo = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO repositories (id,organization_id,name,created_by,operation_id,status,visibility) \
         VALUES ($1,$2,'r',$3,$4,'active','private')",
    )
    .bind(repo)
    .bind(org)
    .bind(account)
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await
    .unwrap();

    let gated = Uuid::new_v4();
    let open = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO branch_protection_rules \
         (id, repository_id, pattern, allow_force_push, allow_deletion, require_pull_request, required_approvals, require_checks, created_by) \
         VALUES ($1,$2,'main',false,false,true,0,true,$3)",
    )
    .bind(gated)
    .bind(repo)
    .bind(account)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO branch_protection_rules \
         (id, repository_id, pattern, allow_force_push, allow_deletion, require_pull_request, required_approvals, require_checks, created_by) \
         VALUES ($1,$2,'release/*',false,false,false,0,false,$3)",
    )
    .bind(open)
    .bind(repo)
    .bind(account)
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    // Apply 0023 on top.
    let pool = sqlx::PgPool::connect(&database_url).await.unwrap();
    githearth_server::MIGRATOR.run(&pool).await.unwrap();

    // A rule that required checks must keep gating: it is mapped to the
    // reserved, un-satisfiable context (a non-empty list), never to the empty
    // no-gate list. A rule that did not require checks maps to the empty list.
    let gated_checks: Vec<String> = sqlx::query_scalar(
        "SELECT required_status_checks FROM branch_protection_rules WHERE id = $1",
    )
    .bind(gated)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        gated_checks,
        vec!["githearth/legacy-require-checks".to_owned()]
    );

    let open_checks: Vec<String> = sqlx::query_scalar(
        "SELECT required_status_checks FROM branch_protection_rules WHERE id = $1",
    )
    .bind(open)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(open_checks.is_empty());

    // The old toggle column is gone.
    let has_require_checks: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.columns \
         WHERE table_name = 'branch_protection_rules' AND column_name = 'require_checks')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!has_require_checks);

    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn producer_binding_upgrade_preserves_legacy_rules_and_status_attribution() {
    use githearth_server::MIGRATOR;
    use serde_json::{Value, json};

    let database = DisposableDatabase::fresh("githearth_tupg_producers").await;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_with(database.options().clone())
        .await
        .unwrap();
    let through_66 = sqlx::migrate::Migrator {
        migrations: MIGRATOR
            .iter()
            .filter(|m| m.version <= 66)
            .cloned()
            .collect(),
        ..MIGRATOR
    };
    through_66.run(&pool).await.unwrap();

    let account_id = bootstrap_admin(&pool).await;
    let org_id = Uuid::new_v4();
    sqlx::query("INSERT INTO organizations (id, slug, name) VALUES ($1, 'fixture', 'Fixture')")
        .bind(org_id)
        .execute(&pool)
        .await
        .unwrap();
    let repo_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO repositories (id, organization_id, name, created_by, operation_id, status, visibility) \
         VALUES ($1, $2, 'r', $3, $4, 'active', 'private')",
    )
    .bind(repo_id)
    .bind(org_id)
    .bind(account_id)
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await
    .unwrap();

    let rule_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO branch_protection_rules (id, repository_id, pattern, required_status_checks, created_by) \
         VALUES ($1, $2, 'main', ARRAY['ci/build'], $3)",
    )
    .bind(rule_id)
    .bind(repo_id)
    .bind(account_id)
    .execute(&pool)
    .await
    .unwrap();
    let status_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO commit_statuses (id, repository_id, commit_id, context, state, creator_id) \
         VALUES ($1, $2, repeat('a', 40), 'ci/build', 'success', $3)",
    )
    .bind(status_id)
    .bind(repo_id)
    .bind(account_id)
    .execute(&pool)
    .await
    .unwrap();

    let through_67 = sqlx::migrate::Migrator {
        migrations: MIGRATOR
            .iter()
            .filter(|m| m.version <= 67)
            .cloned()
            .collect(),
        ..MIGRATOR
    };
    through_67.run(&pool).await.unwrap();

    let (checks, bindings): (Vec<String>, Value) = sqlx::query_as(
        "SELECT required_status_checks, required_check_producers FROM branch_protection_rules WHERE id = $1",
    )
    .bind(rule_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(checks, ["ci/build"]);
    assert_eq!(bindings, json!({}));

    let (creator_kind, creator_id): (String, Uuid) =
        sqlx::query_as("SELECT creator_kind, creator_id FROM commit_statuses WHERE id = $1")
            .bind(status_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(creator_kind, "account");
    assert_eq!(creator_id, account_id);
    pool.close().await;
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn newer_schema_is_refused_by_older_binary() {
    let database = DisposableDatabase::fresh("githearth_tupg_newer").await;
    let database_url = database.url.clone();
    let storage_root = temp_storage_root();
    fs::create_dir_all(&storage_root).unwrap();
    let root_str = storage_root.to_str().unwrap();

    let config_path = temp_file("newer.toml");
    write_config(&config_path, &database_url, root_str);

    let pool = sqlx::PgPool::connect(&database_url).await.unwrap();
    githearth_server::MIGRATOR.run(&pool).await.unwrap();

    // insert a fake row with a version above every embedded one
    let max_version: i64 = githearth_server::MIGRATOR
        .iter()
        .map(|m| m.version)
        .max()
        .unwrap_or(0);
    sqlx::query(
        "INSERT INTO _sqlx_migrations (version, description, installed_on, success, checksum, execution_time) VALUES ($1, 'future', now(), true, $2, 0)",
    )
    .bind(max_version + 1)
    .bind(vec![0u8; 32])
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    let mut serve_cmd = server();
    serve_cmd.args(["--config", config_path.to_str().unwrap(), "serve"]);
    serve_cmd.env("GITHEARTH_DATABASE_URL", &database_url);
    serve_cmd.env("GITHEARTH_STORAGE_ROOT", root_str);
    serve_cmd.stdin(Stdio::null());
    serve_cmd.stderr(Stdio::piped());
    serve_cmd.stdout(Stdio::piped());
    let serve_output = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::task::spawn_blocking(move || serve_cmd.output().unwrap())
            .await
            .unwrap()
    })
    .await
    .expect("serve did not exit within timeout");
    assert!(!serve_output.status.success());
    let serve_stderr = String::from_utf8(serve_output.stderr).unwrap();
    assert!(
        serve_stderr.contains("database schema does not match this binary"),
        "stderr: {serve_stderr}"
    );
    assert!(
        serve_stderr.contains("newer than this binary"),
        "stderr: {serve_stderr}"
    );

    let _ = fs::remove_file(&config_path);
    let _ = fs::remove_dir_all(&storage_root);
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn serve_starts_on_a_matching_schema() {
    let database = DisposableDatabase::fresh("githearth_tupg_match").await;
    let database_url = database.url.clone();
    let storage_root = temp_storage_root();
    fs::create_dir_all(&storage_root).unwrap();
    let root_str = storage_root.to_str().unwrap();

    let config_path = temp_file("match.toml");
    write_config(&config_path, &database_url, root_str);

    let pool = sqlx::PgPool::connect(&database_url).await.unwrap();
    let config = githearth_server::config::Config {
        database_url: database_url.clone(),
        storage_root: storage_root.clone(),
        ..Default::default()
    };
    githearth_server::installation::migrate(&pool, &config, |_| Ok(()))
        .await
        .unwrap();
    pool.close().await;

    let exe = env!("CARGO_BIN_EXE_githearth-server");
    let mut child = tokio::process::Command::new(exe)
        .args(["--config", config_path.to_str().unwrap(), "serve"])
        .env("GITHEARTH_DATABASE_URL", &database_url)
        .env("GITHEARTH_STORAGE_ROOT", root_str)
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    let child_exit = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;

    match child_exit {
        Err(_elapsed) => {
            // serve is still running — good. Kill it.
            child.kill().await.ok();
            let _ = child.wait().await;
        }
        Ok(Ok(status)) => {
            panic!("serve exited unexpectedly with status {status:?} — schema should match");
        }
        Ok(Err(e)) => {
            panic!("serve process error: {e}");
        }
    }

    let _ = fs::remove_file(&config_path);
    let _ = fs::remove_dir_all(&storage_root);
}
