//! Upgrade drill integration tests — `#[ignore]`.
//! Requires a disposable PostgreSQL database and the compiled binary.
#[path = "support/database.rs"]
mod database;
use database::DisposableDatabase;

use sha2::{Digest, Sha256};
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
const INSTALLATION_IDENTITY_VERSION: i64 = 79;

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

async fn migrate_before_installation_identity(pool: &PgPool) {
    let previous = sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            githearth_server::MIGRATOR
                .iter()
                .filter(|migration| migration.version < INSTALLATION_IDENTITY_VERSION)
                .cloned()
                .collect(),
        ),
        ..githearth_server::MIGRATOR
    };
    previous.run(pool).await.unwrap();
}

async fn insert_repository(pool: &PgPool, admin: Uuid, status: &str) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "WITH org AS (
             INSERT INTO organizations (id, slug, name) VALUES ($1, $2, 'Upgrade fixture')
             RETURNING id
         )
         INSERT INTO repositories (id, organization_id, name, status, operation_id, created_by)
         SELECT $1, id, 'fixture', $4, gen_random_uuid(), $3 FROM org",
    )
    .bind(id)
    .bind(format!("org-{}", id.simple()))
    .bind(admin)
    .bind(status)
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn assert_unbound(pool: &PgPool) {
    let untouched: bool = sqlx::query_scalar(
        "SELECT to_regclass('installation_identity') IS NULL
         AND NOT EXISTS (SELECT 1 FROM _sqlx_migrations WHERE version >= $1)",
    )
    .bind(INSTALLATION_IDENTITY_VERSION)
    .fetch_one(pool)
    .await
    .unwrap();
    assert!(untouched);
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

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn legacy_hybrid_rejects_swapped_roots_without_binding_or_moving_repositories() {
    let first = DisposableDatabase::fresh("githearth_tupg_first").await;
    let second = DisposableDatabase::fresh("githearth_tupg_second").await;
    let first_pool = PgPool::connect(&first.url).await.unwrap();
    let second_pool = PgPool::connect(&second.url).await.unwrap();
    let temp = tempfile::tempdir().unwrap();
    let mut installations = Vec::new();
    for (name, db, pool) in [
        ("first", &first, &first_pool),
        ("second", &second, &second_pool),
    ] {
        migrate_before_installation_identity(pool).await;
        let id = insert_repository(pool, bootstrap_admin(pool).await, "active").await;
        let root = temp.path().join(name);
        let storage = githearth_git::layout::Storage::open(&root).unwrap();
        let repository = storage
            .create(id, Uuid::new_v4(), githearth_core::GitObjectFormat::Sha1)
            .unwrap();
        installations.push((db, pool, root, repository, id));
    }

    for (index, (db, _, _, _, _)) in installations.iter().enumerate() {
        let (_, _, wrong_root, _, _) = &installations[1 - index];
        let mut command = server();
        command
            .env("GITHEARTH_DATABASE_URL", &db.url)
            .env("GITHEARTH_STORAGE_ROOT", wrong_root)
            .arg("migrate");
        let output = run(command);
        assert!(!output.status.success());
        assert!(
            stderr(&output).contains("without a live database row"),
            "{}",
            stderr(&output)
        );
    }
    for (_, pool, root, repository, id) in &installations {
        assert_unbound(pool).await;
        assert!(!root.join(".githearth-storage-id").exists());
        assert!(!root.join(".githearth-installation-mode").exists());
        assert_eq!(fs::read_dir(root.join("orphans")).unwrap().count(), 0);
        assert_eq!(
            fs::read_to_string(repository.join("HEAD")).unwrap(),
            "ref: refs/heads/main\n"
        );
        let rows: Vec<(Uuid, String)> = sqlx::query_as("SELECT id, status FROM repositories")
            .fetch_all(*pool)
            .await
            .unwrap();
        assert_eq!(rows, vec![(*id, "active".into())]);
    }
    let (db, pool, _, _, _) = &installations[0];
    let empty = temp.path().join("empty");
    fs::create_dir(&empty).unwrap();
    let mut command = server();
    command
        .env("GITHEARTH_DATABASE_URL", &db.url)
        .env("GITHEARTH_STORAGE_ROOT", &empty)
        .arg("migrate");
    let output = run(command);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("missing from legacy Git storage"),
        "{}",
        stderr(&output)
    );
    assert_unbound(pool).await;
    assert_eq!(fs::read_dir(empty).unwrap().count(), 0);
    for (db, _, root, _, _) in &installations {
        let mut command = server();
        command
            .env("GITHEARTH_DATABASE_URL", &db.url)
            .env("GITHEARTH_STORAGE_ROOT", root)
            .arg("migrate");
        let output = run(command);
        assert!(output.status.success(), "{}", stderr(&output));
    }
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn legacy_hybrid_accepts_unpublished_lifecycle_rows_but_rejects_foreign_trash() {
    let database = DisposableDatabase::fresh("githearth_tupg_lifecycle").await;
    let pool = PgPool::connect(&database.url).await.unwrap();
    migrate_before_installation_identity(&pool).await;
    let admin = bootstrap_admin(&pool).await;
    let root = tempfile::tempdir().unwrap();
    let storage = githearth_git::layout::Storage::open(root.path()).unwrap();
    let active = insert_repository(&pool, admin, "active").await;
    for status in ["creating", "failed", "deleting", "restoring", "deleted"] {
        let id = insert_repository(&pool, admin, status).await;
        assert!(!storage.has_repository(id));
    }
    let foreign = Uuid::new_v4();
    for id in [active, foreign] {
        storage
            .create(id, Uuid::new_v4(), githearth_core::GitObjectFormat::Sha1)
            .unwrap();
    }
    let trash = storage.trash(foreign).unwrap();
    let migrate = || {
        let mut command = server();
        command
            .env("GITHEARTH_DATABASE_URL", &database.url)
            .env("GITHEARTH_STORAGE_ROOT", root.path())
            .arg("migrate");
        run(command)
    };
    let rejected = migrate();
    assert!(!rejected.status.success());
    assert!(
        stderr(&rejected).contains(&format!("Git trash contains repository {foreign}")),
        "{}",
        stderr(&rejected)
    );
    assert_unbound(&pool).await;
    assert!(!root.path().join(".githearth-storage-id").exists());

    fs::remove_dir_all(trash).unwrap();
    let accepted = migrate();
    assert!(accepted.status.success(), "{}", stderr(&accepted));
    assert!(root.path().join(".githearth-storage-id").is_file());
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn legacy_hybrid_reconciles_pending_organization_erasure_after_binding() {
    let database = DisposableDatabase::fresh("githearth_tupg_erasure").await;
    let pool = PgPool::connect(&database.url).await.unwrap();
    migrate_before_installation_identity(&pool).await;
    let repository = insert_repository(&pool, bootstrap_admin(&pool).await, "active").await;
    // This fixture uses the same UUID for the repository and organization.
    let organization = repository;
    let root = tempfile::tempdir().unwrap();
    let storage = githearth_git::layout::Storage::open(root.path()).unwrap();
    let foreign = Uuid::new_v4();
    for id in [repository, foreign] {
        storage
            .create(id, Uuid::new_v4(), githearth_core::GitObjectFormat::Sha1)
            .unwrap();
    }

    // Model the committed tombstones before physical storage cleanup.
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("UPDATE organizations SET deleted_at = now(), suspended = true WHERE id = $1")
        .bind(organization)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE repositories SET status = 'deleted', deleted_at = now() WHERE id = $1")
        .bind(repository)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let config = githearth_server::config::Config {
        database_url: database.url.clone(),
        storage_root: root.path().to_path_buf(),
        ssh_enabled: false,
        ..Default::default()
    };
    let rejected = githearth_server::installation::migrate(&pool, &config, |_| Ok(()))
        .await
        .unwrap_err();
    assert!(
        rejected
            .to_string()
            .contains(&format!("repository {foreign}"))
    );
    assert_unbound(&pool).await;
    fs::remove_dir_all(storage.repository_path(foreign)).unwrap();

    githearth_server::installation::migrate(&pool, &config, |_| Ok(()))
        .await
        .unwrap();
    githearth_server::installation::verify(&pool, &config)
        .await
        .unwrap();
    assert!(storage.has_repository(repository));

    let state = githearth_server::AppState::for_command(pool.clone(), config)
        .await
        .unwrap();
    let pass = githearth_server::reconcile::reconcile_once(&state, &mut Default::default())
        .await
        .unwrap();
    assert_eq!(pass.errors, 0);
    assert!(!storage.repository_path(repository).exists());
    assert!(storage.find_trash(repository).unwrap().is_none());
    let completed: bool = sqlx::query_scalar(
        "SELECT erasure_completed_at IS NOT NULL FROM organizations WHERE id = $1",
    )
    .bind(organization)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(completed);
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL database via GITHEARTH_TEST_DATABASE_URL; see docs/foundation.md"]
async fn legacy_scion_checks_published_blobs_before_binding() {
    let database = DisposableDatabase::fresh("githearth_tupg_scion_blobs").await;
    let pool = PgPool::connect(&database.url).await.unwrap();
    migrate_before_installation_identity(&pool).await;
    let repository = insert_repository(&pool, bootstrap_admin(&pool).await, "active").await;
    let temp = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let original = temp.path().join("original");
    let stale = temp.path().join("stale");
    let objects =
        |root: &std::path::Path| root.join("scion-v1").join(repository.simple().to_string());
    for root in [&original, &stale] {
        fs::create_dir_all(objects(root)).unwrap();
        githearth_git::layout::Storage::open(root).unwrap();
        fs::write(root.join(".githearth-installation-mode"), "scion_only\n").unwrap();
    }

    let mut parents = Vec::new();
    let mut latest_digest = String::new();
    for (bytes, copy_to_stale) in [("original text", true), ("later edit", false)] {
        let digest = hex::encode(Sha256::digest(bytes));
        let manifest = serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "repository": repository,
            "parents": parents,
            "changes": { "readme": [&digest, false] },
        }))
        .unwrap();
        let revision = hex::encode(Sha256::digest(&manifest));
        sqlx::query(
            "INSERT INTO scion_changesets (repository_id, revision, manifest) VALUES ($1, $2, $3)",
        )
        .bind(repository)
        .bind(&revision)
        .bind(&manifest)
        .execute(&pool)
        .await
        .unwrap();
        fs::write(objects(&original).join(&digest), bytes).unwrap();
        if copy_to_stale {
            fs::copy(
                objects(&original).join(&digest),
                objects(&stale).join(&digest),
            )
            .unwrap();
        }
        parents = vec![revision];
        latest_digest = digest;
    }
    sqlx::query(
        "INSERT INTO scion_refs (repository_id, name, revision) VALUES ($1, 'refs/heads/main', $2)",
    )
    .bind(repository)
    .bind(&parents[0])
    .execute(&pool)
    .await
    .unwrap();

    let config_path = temp.path().join("scion.toml");
    let address = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let migrate = |root: &std::path::Path, confirm: bool| {
        fs::write(
            &config_path,
            format!(
                "database_url = {:?}\nstorage_root = {:?}\ninstallation_mode = \"scion_only\"\n",
                database.url, root
            ),
        )
        .unwrap();
        let mut command = server();
        command
            .arg("--config")
            .arg(&config_path)
            .env("GITHEARTH_BIND", address.to_string())
            .arg("migrate");
        if confirm {
            command.arg("--confirm-original-scion-preview-pairing");
        }
        run(command)
    };
    for confirm in [false, true] {
        let missing = migrate(&stale, confirm);
        assert!(!missing.status.success());
        assert!(
            stderr(&missing).contains(&latest_digest),
            "{}",
            stderr(&missing)
        );
        assert_unbound(&pool).await;
    }
    fs::write(objects(&stale).join(&latest_digest), "wrong bytes").unwrap();
    for confirm in [false, true] {
        let corrupt = migrate(&stale, confirm);
        assert!(!corrupt.status.success());
        assert!(
            stderr(&corrupt).contains("Scion file digest mismatch"),
            "{}",
            stderr(&corrupt)
        );
        assert_unbound(&pool).await;
    }
    assert!(!stale.join(".githearth-storage-id").exists());
    let accepted = migrate(&original, false);
    assert!(accepted.status.success(), "{}", stderr(&accepted));
    let (id, pending): (Uuid, Option<String>) =
        sqlx::query_as("SELECT storage_id, pending_root FROM installation_identity")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(pending.is_none());
    assert_eq!(
        fs::read_to_string(original.join(".githearth-storage-id")).unwrap(),
        format!("{id}\n")
    );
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
    let legacy_git = if scion {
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
        // The preview startup initialized Git storage even in Scion mode.
        Some(githearth_git::layout::Storage::open(&storage_root).unwrap())
    } else {
        None
    };
    let preview_listener = scion.then(|| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    let preview_bind = preview_listener
        .as_ref()
        .map(|listener| listener.local_addr().unwrap());
    let command = || {
        let mut command = server();
        command.arg("--config").arg(&config_path);
        if scion {
            command
                .env("PATH", &storage_root)
                .env("GITHEARTH_BIND", preview_bind.unwrap().to_string());
        }
        command
    };

    let pool = sqlx::PgPool::connect(&database_url).await.unwrap();

    migrate_before_installation_identity(&pool).await;
    let admin = bootstrap_admin(&pool).await;
    assert_eq!(query_admin_count(&pool).await, 1);
    let empty_repository = if scion {
        Some(insert_repository(&pool, admin, "active").await)
    } else {
        None
    };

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

    // Doctor reports every migration after the fixture's schema.
    let pending = githearth_server::MIGRATOR
        .iter()
        .filter(|migration| migration.version >= INSTALLATION_IDENTITY_VERSION)
        .count();
    let mut doctor_cmd = command();
    doctor_cmd.arg("doctor");
    let doctor_output = run(doctor_cmd);
    let doctor_out = stdout(&doctor_output);
    assert!(
        doctor_out.contains(&format!("fail schema: {pending} pending migrations")),
        "doctor stdout: {doctor_out}"
    );

    if scion {
        assert!(!doctor_out.contains(" email"), "{doctor_out}");
    }

    assert!(doctor_out.contains("skip installation identity: schema validation failed"));
    if let (Some(empty_repository), Some(legacy_git)) = (empty_repository, legacy_git) {
        let preview = storage_root.join("scion-v1");
        let plain_migrate = run({
            let mut cmd = command();
            cmd.arg("migrate");
            cmd
        });
        assert!(!plain_migrate.status.success());
        assert!(stderr(&plain_migrate).contains("legacy repositories without Scion history"));

        let confirmed_migrate = || {
            let mut cmd = command();
            cmd.args(["migrate", "--confirm-original-scion-preview-pairing"]);
            cmd
        };
        let running = run(confirmed_migrate());
        assert!(!running.status.success());
        drop(preview_listener);

        legacy_git
            .create(
                empty_repository,
                Uuid::new_v4(),
                githearth_core::GitObjectFormat::Sha1,
            )
            .unwrap();
        let reject_git = |directory: &str| {
            let result = run(confirmed_migrate());
            assert!(!result.status.success());
            assert!(
                stderr(&result).contains(&format!("Git repository layout in {directory}/")),
                "{}",
                stderr(&result)
            );
        };
        reject_git("repositories");
        let trashed = legacy_git.trash(empty_repository).unwrap();
        // Git storage's repository fan-out directories are also inventory.
        // Restore the original preview layout before testing the empty roots.
        fs::remove_dir_all(storage_root.join("repositories")).unwrap();
        fs::create_dir(storage_root.join("repositories")).unwrap();
        reject_git("trash");
        let orphaned = storage_root
            .join("orphans")
            .join(trashed.file_name().unwrap());
        fs::rename(trashed, &orphaned).unwrap();
        reject_git("orphans");
        let staged = storage_root
            .join("tmp")
            .join(Uuid::new_v4().simple().to_string());
        fs::rename(orphaned, &staged).unwrap();
        reject_git("tmp");
        fs::remove_dir_all(staged).unwrap();

        let foreign = preview.join(Uuid::new_v4().simple().to_string());
        fs::create_dir(&foreign).unwrap();
        let wrong = run(confirmed_migrate());
        assert!(!wrong.status.success());
        assert!(
            stderr(&wrong).contains("without a database row"),
            "{}",
            stderr(&wrong)
        );
        assert!(foreign.is_dir());
        let pool = PgPool::connect(&database_url).await.unwrap();
        assert_unbound(&pool).await;
        assert!(!storage_root.join(".githearth-storage-id").exists());
        fs::remove_dir(foreign).unwrap();
        assert!(!preview.join(empty_repository.simple().to_string()).exists());
    }

    // migrate
    let mut migrate_cmd = command();
    migrate_cmd.arg("migrate");
    if scion {
        migrate_cmd.arg("--confirm-original-scion-preview-pairing");
    }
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
    if let Some(repository) = empty_repository {
        let (preserved, revisions): (bool, i64) = sqlx::query_as(
            "SELECT EXISTS(SELECT 1 FROM repositories WHERE id = $1 AND status = 'active'),
                    (SELECT count(*) FROM scion_changesets)",
        )
        .bind(repository)
        .fetch_one(&pool2)
        .await
        .unwrap();
        assert!(preserved);
        assert_eq!(revisions, 0);
        assert!(
            !storage_root
                .join("scion-v1")
                .join(repository.simple().to_string())
                .exists()
        );
    }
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

#[tokio::test]
#[ignore = "requires disposable PostgreSQL via GITHEARTH_TEST_DATABASE_URL"]
async fn main_schema_applies_cutover_migrations_after_journal_erasure() {
    const MAIN_VERSION: i64 = 82;

    let database = DisposableDatabase::fresh("upgrade_main_cutover").await;
    let pool = PgPool::connect(&database.url).await.unwrap();
    let main = sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            githearth_server::MIGRATOR
                .iter()
                .filter(|migration| migration.version <= MAIN_VERSION)
                .cloned()
                .collect(),
        ),
        ..githearth_server::MIGRATOR
    };
    main.run(&pool).await.unwrap();
    let owner = bootstrap_admin(&pool).await;

    let storage = tempfile::tempdir().unwrap();
    let storage = storage.path().canonicalize().unwrap();
    let config = githearth_server::config::Config {
        database_url: database.url.clone(),
        storage_root: storage.clone(),
        ..Default::default()
    };
    let storage_id = Uuid::new_v4();
    sqlx::query("INSERT INTO installation_identity (profile, storage_id) VALUES ('hybrid', $1)")
        .bind(storage_id)
        .execute(&pool)
        .await
        .unwrap();
    fs::write(storage.join(".githearth-installation-mode"), "hybrid\n").unwrap();
    fs::write(
        storage.join(".githearth-storage-id"),
        format!("{storage_id}\n"),
    )
    .unwrap();

    githearth_server::installation::migrate(&pool, &config, |_| Ok(()))
        .await
        .unwrap();
    githearth_server::installation::verify(&pool, &config)
        .await
        .unwrap();
    githearth_server::doctor::schema_check(&pool).await.unwrap();

    let applied: Vec<i64> = sqlx::query_scalar(
        "SELECT version FROM _sqlx_migrations WHERE version > $1 ORDER BY version",
    )
    .bind(MAIN_VERSION)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(applied, [83, 84, 85]);
    assert_eq!(
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM accounts WHERE is_admin")
            .fetch_one(&pool)
            .await
            .unwrap(),
        owner
    );
}
